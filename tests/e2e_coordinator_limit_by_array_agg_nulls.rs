//! End-to-end 3-shard coordinator vs single-node parity tests covering:
//! 1. `LIMIT n BY <exprs>` combined with outer `LIMIT`/`OFFSET` (on both `spans` and custom tables).
//! 2. Unclamped distributed `groupArray`, `groupArray(N)`, `groupUniqArray`, `groupArraySorted`,
//!    and `string_agg` over 120,000 rows plus HTTP 429 refusal when exceeding the coordinator
//!    working-memory budget (`--coordinator-memory-limit-mb`).
//! 3. `ORDER BY ... ASC|DESC NULLS FIRST|LAST` across `DISTINCT`, `GROUP BY`, plain scans,
//!    unprojected `ORDER BY`, derived subqueries, and set operations with and without `LIMIT`/`OFFSET`.

use super::cluster_http_common::*;

use std::fmt::Write as _;
use std::thread;
use trajectdb::codec::json::{self, JsonValue};

fn run_sql_status(addr: &str, sql: &str) -> (u16, String) {
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.into()).to_canonical_string()
    );
    http_request(addr, "POST", "/api/v1/query", &body)
}

fn run_sql_ok(addr: &str, sql: &str) -> JsonValue {
    let (st, resp) = run_sql_status(addr, sql);
    assert_eq!(st, 200, "query `{sql}` on {addr} failed ({st}): {resp}");
    json::parse(&resp).unwrap_or_else(|e| panic!("invalid JSON ({e}) for `{sql}`: {resp}"))
}

fn extract_rows(doc: &JsonValue, sql: &str) -> Vec<Vec<JsonValue>> {
    let cols: Vec<String> = doc
        .get("columns")
        .and_then(|c| c.as_array())
        .unwrap_or_else(|| panic!("missing columns for `{sql}`: {doc:?}"))
        .iter()
        .map(|c| c.as_str().unwrap_or("").to_string())
        .collect();
    let rows = doc
        .get("rows")
        .and_then(|r| r.as_array())
        .unwrap_or_else(|| panic!("missing rows for `{sql}`: {doc:?}"));
    rows.iter()
        .map(|r| match r {
            JsonValue::Array(arr) => arr.clone(),
            JsonValue::Object(map) => cols
                .iter()
                .map(|c| map.get(c).cloned().unwrap_or(JsonValue::Null))
                .collect(),
            other => vec![other.clone()],
        })
        .collect()
}

fn exact_eq_val(a: &JsonValue, b: &JsonValue) -> bool {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => true,
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x == y,
        (JsonValue::String(x), JsonValue::String(y)) => x == y,
        (JsonValue::Int(x), JsonValue::Int(y)) => x == y,
        (JsonValue::Float(x), JsonValue::Float(y)) => {
            if x.is_nan() && y.is_nan() {
                true
            } else {
                (x - y).abs() <= 1e-6 * x.abs().max(y.abs()).max(1.0)
            }
        }
        (JsonValue::Array(xs), JsonValue::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| exact_eq_val(x, y))
        }
        (JsonValue::Object(xm), JsonValue::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| exact_eq_val(xv, yv)))
        }
        _ => false,
    }
}

fn assert_rows_parity(
    coord_addr: &str,
    single_addr: &str,
    sql: &str,
    label: &str,
) -> Vec<Vec<JsonValue>> {
    let c_rows = extract_rows(&run_sql_ok(coord_addr, sql), sql);
    let s_rows = extract_rows(&run_sql_ok(single_addr, sql), sql);
    assert_eq!(
        c_rows.len(),
        s_rows.len(),
        "{label}: row count mismatch for `{sql}`\n  coordinator: {c_rows:?}\n  single_node: {s_rows:?}"
    );
    for (ri, (cr, sr)) in c_rows.iter().zip(s_rows.iter()).enumerate() {
        assert_eq!(
            cr.len(),
            sr.len(),
            "{label}: col count mismatch at row {ri} for `{sql}`\n  coordinator: {cr:?}\n  single_node: {sr:?}"
        );
        for (ci, (cv, sv)) in cr.iter().zip(sr.iter()).enumerate() {
            assert!(
                exact_eq_val(cv, sv),
                "{label}: value mismatch at row {ri} col {ci} for `{sql}`\n  coordinator: {cv:?}\n  single_node: {sv:?}\n  all coord: {c_rows:?}\n  all single: {s_rows:?}"
            );
        }
    }
    c_rows
}

fn post_json_each_row(addr: &str, table: &str, ndjson: &str) {
    let path = format!("/?query=INSERT%20INTO%20{table}%20FORMAT%20JSONEachRow");
    let (st, _, body) = http_raw(
        addr,
        "POST",
        &path,
        &[("Content-Type", "text/plain")],
        ndjson.as_bytes(),
    );
    assert!(
        (200..300).contains(&st),
        "JSONEachRow insert into `{table}` on {addr} failed ({st}): {}",
        String::from_utf8_lossy(&body)
    );
}

#[test]
fn coordinator_limit_by_with_outer_limit_offset_matches_single_node() {
    let dir = make_temp_dir("coord_limit_by_outer_page");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    // 1. Ingest 30 traces x 10 spans = 300 spans into both coordinator and single-node reference.
    //    Use 1..=30 so trace_id is never all-zeros (which ingest treats as unset/auto-generated).
    let mut span_objs = Vec::with_capacity(300);
    for t in 1..=30u64 {
        let tid = format!("{t:032x}");
        for s in 0..10u64 {
            let sid = format!("{:016x}", t * 100 + s + 1);
            let dur = ((t * 7 + s * 13) % 100) + 1;
            let start_ns = 1_700_000_000_000_000_000u64 + (t * 100 + s) * 1_000_000;
            span_objs.push(format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"op_{t:03}_{s:02}","start_ns":{start_ns},"duration_ms":{dur}}}"#
            ));
        }
    }
    let span_batch = format!("[{}]", span_objs.join(","));
    for target in [&coord, &single] {
        let (st, resp) = http_request(target, "POST", "/api/v1/spans/batch", &span_batch);
        assert!((200..300).contains(&st), "spans batch ingest to {target} failed ({st}): {resp}");
    }

    // Confirm all 3 shards hold spans so coordinator queries genuinely merge across shards.
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM spans"), "cnt")[0]
            [0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must have > 0 spans");
    }

    // 2. Create custom table `events` with 30 logical keys x 10 rows scattered across all 3 shards
    //    (each key spans multiple shards because `trace_id` differs from `k`).
    let ddl = "CREATE TABLE events (\
        trace_id String, \
        k String, \
        seq Int64, \
        grp String, \
        sub String, \
        score Int64\
    ) ENGINE = MergeTree() ORDER BY (k, seq)";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    let mut ev_rows = String::new();
    for k_idx in 0..30i64 {
        let k = format!("k{k_idx:03}");
        let grp = format!("g{:02}", k_idx % 6);
        for seq in 0..10i64 {
            let tid = format!("{:032x}", 0x50000 + (k_idx * 10 + seq) * 7919);
            let sub = format!("sub_{}", seq % 4);
            let score = ((k_idx * 11 + seq * 17) % 97) + 1;
            let _ = writeln!(
                ev_rows,
                r#"{{"trace_id":"{tid}","k":"{k}","seq":{seq},"grp":"{grp}","sub":"{sub}","score":{score}}}"#
            );
        }
    }
    post_json_each_row(&coord, "events", &ev_rows);
    post_json_each_row(&single, "events", &ev_rows);

    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt =
            extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM events"), "cnt")[0][0]
                .as_i64()
                .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must have > 0 rows in `events`");
    }

    // 3. Spans parity: LIMIT n BY with and without outer LIMIT/OFFSET (plus controls & unprojected BY).
    let span_queries = [
        (
            "spans_limit_2_by_limit_6",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id LIMIT 6",
            6usize,
        ),
        (
            "spans_limit_2_by_limit_6_offset_20",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id LIMIT 6 OFFSET 20",
            6usize,
        ),
        (
            "spans_limit_1_by_limit_12",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 1 BY trace_id LIMIT 12",
            12usize,
        ),
        (
            "spans_limit_2_by_comma_offset_limit",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id LIMIT 20, 6",
            6usize,
        ),
        (
            "spans_limit_2_by_pg_offset_limit",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id OFFSET 20 LIMIT 6",
            6usize,
        ),
        (
            "spans_limit_2_by_offset_only",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id OFFSET 50",
            10usize,
        ),
        (
            "spans_limit_2_by_only_control",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id",
            60usize,
        ),
        (
            "spans_plain_limit_offset_control",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 6 OFFSET 20",
            6usize,
        ),
        (
            "spans_limit_by_non_key_order",
            "SELECT trace_id, span_id, duration_ms FROM spans ORDER BY duration_ms DESC, trace_id ASC, span_id ASC LIMIT 2 BY trace_id LIMIT 8 OFFSET 4",
            8usize,
        ),
        (
            "spans_limit_by_unprojected_key",
            "SELECT span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id LIMIT 6 OFFSET 4",
            6usize,
        ),
    ];

    for (label, sql, expected_len) in span_queries {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        assert_eq!(rows.len(), expected_len, "{label}: expected {expected_len} rows");
    }

    // 4. Custom table parity: cross-shard keys split across shards + grouped LIMIT n BY.
    let custom_queries = [
        (
            "custom_limit_2_by_limit_6",
            "SELECT k, seq FROM events ORDER BY k, seq LIMIT 2 BY k LIMIT 6",
            6usize,
        ),
        (
            "custom_limit_2_by_limit_6_offset_20",
            "SELECT k, seq FROM events ORDER BY k, seq LIMIT 2 BY k LIMIT 6 OFFSET 20",
            6usize,
        ),
        (
            "custom_limit_1_by_limit_12",
            "SELECT k, seq FROM events ORDER BY k, seq LIMIT 1 BY k LIMIT 12",
            12usize,
        ),
        (
            "custom_limit_2_by_only",
            "SELECT k, seq FROM events ORDER BY k, seq LIMIT 2 BY k",
            60usize,
        ),
        (
            "custom_limit_2_by_non_key_sort",
            "SELECT k, seq, score FROM events ORDER BY score DESC, k ASC, seq ASC LIMIT 2 BY k LIMIT 10 OFFSET 5",
            10usize,
        ),
        (
            "custom_grouped_limit_2_by_limit_6_offset_2",
            "SELECT grp, sub, count(*) AS c FROM events GROUP BY grp, sub ORDER BY grp ASC, c DESC, sub ASC LIMIT 2 BY grp LIMIT 6 OFFSET 2",
            6usize,
        ),
        (
            "custom_grouped_limit_1_by_only",
            "SELECT grp, sub, count(*) AS c FROM events GROUP BY grp, sub ORDER BY grp ASC, c DESC, sub ASC LIMIT 1 BY grp",
            6usize,
        ),
        (
            "custom_unprojected_limit_by_comment_before_from",
            "SELECT seq/*c*/FROM events ORDER BY k, seq LIMIT 1 BY k LIMIT 6",
            6usize,
        ),
        (
            "custom_unprojected_order_by_comment_before_from",
            "SELECT k/*c*/FROM events ORDER BY score DESC, k ASC, seq ASC LIMIT 5",
            5usize,
        ),
    ];

    for (label, sql, expected_len) in custom_queries {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        assert_eq!(rows.len(), expected_len, "{label}: expected {expected_len} rows");
    }

    // 5. Comment directly before `FROM` on spans with unprojected `ORDER BY` must preserve user
    //    column count (never strip real columns) and match single-node output.
    let comment_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT span_id/*c*/FROM spans ORDER BY start_time DESC, span_id ASC LIMIT 5",
        "spans_comment_before_from_unprojected_order_by",
    );
    assert_eq!(comment_rows.len(), 5);
    assert!(
        comment_rows.iter().all(|r| r.len() == 1),
        "comment before FROM must preserve single projected column, got {comment_rows:?}"
    );

    // 6. Unprojected `LIMIT n BY` on DISTINCT, GROUP BY, or SELECT * expression must fail closed
    //    with HTTP 400 rather than collapsing all rows into one empty bucket.
    for (label, sql) in [
        (
            "distinct_unprojected_limit_by_fail_closed",
            "SELECT DISTINCT grp FROM events ORDER BY grp LIMIT 1 BY sub",
        ),
        (
            "grouped_unprojected_limit_by_fail_closed",
            "SELECT grp, count(*) AS c FROM events GROUP BY grp ORDER BY grp LIMIT 1 BY sub",
        ),
        (
            "wildcard_expr_limit_by_fail_closed",
            "SELECT * FROM events ORDER BY k, seq LIMIT 1 BY seq + 1",
        ),
    ] {
        let (st, body) = run_sql_status(&coord, sql);
        assert_eq!(
            st, 400,
            "{label}: expected HTTP 400 fail-closed, got {st}: {body}"
        );
    }
}

#[test]
fn coordinator_array_and_string_aggs_over_100k_and_memory_budget() {
    let dir = make_temp_dir("coord_array_120k_budget");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c_default, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_c_tight, coord_tight) = spawn_coordinator(
        &[a0.clone(), a1.clone(), a2.clone()],
        &["--coordinator-memory-limit-mb", "1"],
    );
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE big_arr (\
        id Int64, \
        s String\
    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Populate 120,000 rows: 40,000 per shard (exact disjoint partitions) and all 120,000 on single.
    let per_shard = 40_000i64;
    let build_ndjson = |start: i64, count: i64| -> String {
        let mut buf = String::with_capacity((count as usize) * 32);
        for id in start..start + count {
            let _ = writeln!(buf, r#"{{"id":{id},"s":"r{id:07}"}}"#);
        }
        buf
    };

    let shard_addrs = [a0.clone(), a1.clone(), a2.clone()];
    let single_addr = single.clone();
    thread::scope(|scope| {
        for (idx, addr) in shard_addrs.iter().enumerate() {
            let start = (idx as i64) * per_shard;
            scope.spawn(move || {
                // Split into two 20k batches per shard so each HTTP request stays small and fast.
                let b1 = build_ndjson(start, 20_000);
                let b2 = build_ndjson(start + 20_000, 20_000);
                post_json_each_row(addr, "big_arr", &b1);
                post_json_each_row(addr, "big_arr", &b2);
            });
        }
        scope.spawn(move || {
            for chunk in 0..6i64 {
                let b = build_ndjson(chunk * 20_000, 20_000);
                post_json_each_row(&single_addr, "big_arr", &b);
            }
        });
    });

    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM big_arr"), "cnt")
            [0][0]
            .as_i64()
            .unwrap_or(0);
        assert_eq!(cnt, per_shard, "shard {idx} row count");
    }

    // 1. Default 256 MiB coordinator must match single-node lengths across all 120,000 rows.
    for (label, sql, expected) in [
        ("group_array_all", "SELECT length(groupArray(id)) AS n FROM big_arr", 120_000i64),
        (
            "group_array_explicit_150k",
            "SELECT length(groupArray(150000)(id)) AS n FROM big_arr",
            120_000i64,
        ),
        (
            "group_array_explicit_50",
            "SELECT length(groupArray(50)(id)) AS n FROM big_arr",
            50i64,
        ),
        (
            "group_uniq_array_all",
            "SELECT length(groupUniqArray(id)) AS n FROM big_arr",
            120_000i64,
        ),
        (
            "group_array_sorted_150k",
            "SELECT length(groupArraySorted(150000)(id)) AS n FROM big_arr",
            120_000i64,
        ),
        (
            "string_agg_all",
            "SELECT length(string_agg(s, ',')) AS n FROM big_arr",
            120_000 * 9 - 1,
        ),
        ("control_count", "SELECT count() AS n FROM big_arr", 120_000i64),
        (
            "control_uniq_exact",
            "SELECT uniqExact(id) AS n FROM big_arr",
            120_000i64,
        ),
        (
            "control_quantile_exact",
            "SELECT quantileExact(0.5)(id) AS n FROM big_arr",
            60_000i64,
        ),
    ] {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        let got = rows[0][0]
            .as_f64()
            .unwrap_or_else(|| panic!("{label}: non-numeric result {:?}", rows[0][0]));
        assert_eq!(got as i64, expected, "{label}: unexpected length for `{sql}`");
    }

    // 2. Tight 1 MiB coordinator budget must fail with HTTP 429 memory-budget error, NEVER a
    //    silently truncated array or string.
    for (label, sql) in [
        ("budget_group_array", "SELECT length(groupArray(id)) AS n FROM big_arr"),
        (
            "budget_group_array_150k",
            "SELECT length(groupArray(150000)(id)) AS n FROM big_arr",
        ),
        (
            "budget_group_uniq_array",
            "SELECT length(groupUniqArray(id)) AS n FROM big_arr",
        ),
        (
            "budget_group_array_sorted_150k",
            "SELECT length(groupArraySorted(150000)(id)) AS n FROM big_arr",
        ),
        (
            "budget_string_agg",
            "SELECT length(string_agg(s, ',')) AS n FROM big_arr",
        ),
    ] {
        let (st, resp) = run_sql_status(&coord_tight, sql);
        assert_eq!(
            st, 429,
            "{label}: expected HTTP 429 budget error on 1 MiB coordinator for `{sql}`, got {st}: {resp}"
        );
        assert!(
            resp.contains("coordinator_memory_limit_bytes"),
            "{label}: expected budget error message for `{sql}`, got: {resp}"
        );
    }

    // Small explicit N=50 stays well within the 1 MiB coordinator budget and still succeeds.
    let small_rows = assert_rows_parity(
        &coord_tight,
        &single,
        "SELECT length(groupArray(50)(id)) AS n FROM big_arr",
        "budget_small_explicit_n_succeeds",
    );
    assert_eq!(small_rows[0][0].as_i64(), Some(50));
}

#[test]
fn coordinator_nulls_first_last_merge_sort_matches_single_node() {
    let dir = make_temp_dir("coord_nulls_order_parity");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE null_t (\
        trace_id String, \
        id Int64, \
        nk Nullable(String), \
        grp String, \
        val Nullable(Int64)\
    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Put both NULLs and non-NULL keys onto every shard explicitly so cross-shard merge always
    // encounters NULLs from multiple shards.
    type NullsRow = (i64, Option<&'static str>, &'static str, Option<i64>);
    let shard_data: [&[NullsRow]; 3] = [
        &[
            (1, None, "g_null_a", None),
            (2, Some("charlie"), "g_30", Some(30)),
            (3, Some("alpha"), "g_10", Some(10)),
            (4, None, "g_null_b", None),
            (5, Some("echo"), "g_50", Some(50)),
        ],
        &[
            (6, None, "g_null_a", None),
            (7, Some("bravo"), "g_20", Some(20)),
            (8, Some("delta"), "g_40", Some(40)),
            (9, Some("alpha"), "g_10", Some(12)),
            (10, None, "g_null_c", None),
        ],
        &[
            (11, None, "g_null_b", None),
            (12, Some("foxtrot"), "g_60", Some(60)),
            (13, Some("charlie"), "g_30", Some(35)),
            (14, None, "g_null_c", None),
            (15, Some("bravo"), "g_20", Some(25)),
        ],
    ];

    let build_rows = |rows: &[NullsRow]| -> String {
        let mut out = String::new();
        for &(id, nk, grp, val) in rows {
            let tid = format!("{:032x}", 0x90000 + id * 101);
            let nk_json = match nk {
                Some(s) => format!(r#""{s}""#),
                None => "null".to_string(),
            };
            let val_json = match val {
                Some(v) => v.to_string(),
                None => "null".to_string(),
            };
            let _ = writeln!(
                out,
                r#"{{"trace_id":"{tid}","id":{id},"nk":{nk_json},"grp":"{grp}","val":{val_json}}}"#
            );
        }
        out
    };

    for (shard_addr, rows) in [&a0, &a1, &a2].iter().zip(shard_data.iter()) {
        let ndjson = build_rows(rows);
        post_json_each_row(shard_addr, "null_t", &ndjson);
        post_json_each_row(&single, "null_t", &ndjson);
    }

    // Verify every shard holds both NULL and non-NULL rows in `nk`.
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let nulls = extract_rows(
            &run_sql_ok(shard_addr, "SELECT count(*) AS n FROM null_t WHERE nk IS NULL"),
            "nulls",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        let non_nulls = extract_rows(
            &run_sql_ok(shard_addr, "SELECT count(*) AS n FROM null_t WHERE nk IS NOT NULL"),
            "non_nulls",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        assert!(nulls > 0 && non_nulls > 0, "shard {idx} must hold both NULL and non-NULL rows");
    }

    let order_variants = [
        ("asc_default", "ASC"),
        ("asc_nulls_first", "ASC NULLS FIRST"),
        ("asc_nulls_last", "ASC NULLS LAST"),
        ("desc_default", "DESC"),
        ("desc_nulls_first", "DESC NULLS FIRST"),
        ("desc_nulls_last", "DESC NULLS LAST"),
    ];

    // 1. DISTINCT (full + paginated)
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT DISTINCT nk FROM null_t ORDER BY nk {ord}"),
            &format!("distinct_{tag}"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT DISTINCT nk FROM null_t ORDER BY nk {ord} LIMIT 3 OFFSET 1"),
            &format!("distinct_{tag}_page"),
        );
    }

    // 2. GROUP BY on nullable key (full + LIMIT 2 + LIMIT 2 OFFSET 2)
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT nk, count(*) AS c FROM null_t GROUP BY nk ORDER BY nk {ord}"),
            &format!("groupby_nk_{tag}"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT nk, count(*) AS c FROM null_t GROUP BY nk ORDER BY nk {ord} LIMIT 2"),
            &format!("groupby_nk_{tag}_lim2"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!(
                "SELECT nk, count(*) AS c FROM null_t GROUP BY nk ORDER BY nk {ord} LIMIT 2 OFFSET 2"
            ),
            &format!("groupby_nk_{tag}_lim2_off2"),
        );
    }

    // 3. GROUP BY on non-null string key ordered by nullable aggregate (`min(val)` -> raw TDBR inline Top-K path)
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!(
                "SELECT grp, min(val) AS mv FROM null_t GROUP BY grp ORDER BY mv {ord}, grp ASC LIMIT 3"
            ),
            &format!("groupby_min_val_{tag}_lim3"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!(
                "SELECT grp, avg(val) AS av FROM null_t GROUP BY grp ORDER BY av {ord}, grp ASC LIMIT 3 OFFSET 1"
            ),
            &format!("groupby_avg_val_{tag}_lim3_off1"),
        );
    }

    // 4. Plain scan with secondary tiebreaker (full + LIMIT/OFFSET + unprojected ORDER BY)
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT id, nk FROM null_t ORDER BY nk {ord}, id ASC"),
            &format!("scan_{tag}"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT id, nk FROM null_t ORDER BY nk {ord}, id ASC LIMIT 5 OFFSET 3"),
            &format!("scan_{tag}_lim5_off3"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT id FROM null_t ORDER BY nk {ord}, id ASC LIMIT 5 OFFSET 2"),
            &format!("scan_unprojected_{tag}_lim5_off2"),
        );
    }

    // 5. Derived subquery outer ORDER BY with NULLS FIRST / NULLS LAST
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!(
                "SELECT nk, c FROM (SELECT nk, count(*) AS c FROM null_t GROUP BY nk) sub ORDER BY nk {ord} LIMIT 4 OFFSET 1"
            ),
            &format!("derived_{tag}"),
        );
    }

    // 6. Set operation (UNION ALL) trailing ORDER BY with NULLS FIRST / NULLS LAST
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!(
                "SELECT id, nk FROM null_t WHERE id <= 7 UNION ALL SELECT id, nk FROM null_t WHERE id > 7 ORDER BY nk {ord}, id ASC LIMIT 6 OFFSET 2"
            ),
            &format!("union_all_{tag}"),
        );
    }
}

#[test]
fn coordinator_dotted_attribute_order_by_limit_matches_single_node() {
    let dir = make_temp_dir("coord_dotted_attr_orderby_limit");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    // 40 traces x 5 spans = 200 spans spread across both shards so each shard holds > LIMIT rows.
    let mut span_objs = Vec::with_capacity(200);
    for idx in 1..=200u64 {
        let trace_num = ((idx - 1) / 5) + 1;
        let tid = format!("{trace_num:032x}");
        let sid = format!("{idx:016x}");
        let start_ns = 1_790_000_000_000_000_000u64 + idx * 1_000_000;
        let rev = 201 - idx;
        let status_msg = format!(r#"{{\"cost\":{rev}}}"#);
        span_objs.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"op_{idx:03}","start_ns":{start_ns},"duration_ms":10,"cost_usd":{idx},"status_message":"{status_msg}","attributes":{{"priority":{idx},"cost":{rev},"COST_USD":{rev}}}}}"#
        ));
    }
    let span_batch = format!("[{}]", span_objs.join(","));
    for target in [&coord, &single] {
        let (st, resp) = http_request(target, "POST", "/api/v1/spans/batch", &span_batch);
        assert!(
            (200..300).contains(&st),
            "spans batch ingest to {target} failed ({st}): {resp}"
        );
    }
    for (idx, shard_addr) in [&a0, &a1].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM spans"), "cnt")[0]
            [0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt >= 20, "shard {idx} must have >= 20 spans, got {cnt}");
    }

    let queries = [
        (
            "bare_priority_desc",
            "SELECT span_id, attributes.priority FROM spans ORDER BY attributes.priority DESC LIMIT 10",
            (191..=200).rev().collect::<Vec<u64>>(),
        ),
        (
            "aliased_source_priority_desc",
            "SELECT s.span_id, s.attributes.priority FROM spans s ORDER BY s.attributes.priority DESC LIMIT 10",
            (191..=200).rev().collect::<Vec<u64>>(),
        ),
        (
            "unaliased_short_priority_desc",
            "SELECT span_id, attributes.priority FROM spans ORDER BY priority DESC LIMIT 10",
            (191..=200).rev().collect::<Vec<u64>>(),
        ),
        (
            "explicit_alias_priority_desc",
            "SELECT span_id, attributes.priority AS priority FROM spans ORDER BY priority DESC LIMIT 10",
            (191..=200).rev().collect::<Vec<u64>>(),
        ),
        (
            "attr_named_like_core_cost_desc",
            "SELECT span_id, attributes.cost FROM spans ORDER BY attributes.cost DESC LIMIT 5",
            (1..=5).collect::<Vec<u64>>(),
        ),
        (
            "unaliased_short_attr_cost_desc",
            "SELECT span_id, attributes.cost FROM spans ORDER BY cost DESC LIMIT 5",
            (1..=5).collect::<Vec<u64>>(),
        ),
        (
            "case_distinct_core_cost_usd_desc",
            "SELECT span_id, attributes.COST_USD FROM spans ORDER BY cost_usd DESC LIMIT 5",
            (196..=200).rev().collect::<Vec<u64>>(),
        ),
        (
            "json_text_status_message_cost_desc",
            "SELECT span_id, status_message.cost FROM spans ORDER BY status_message.cost DESC LIMIT 5",
            (1..=5).collect::<Vec<u64>>(),
        ),
    ];

    for (label, sql, expected_ids) in queries {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        let got_ids: Vec<String> = rows
            .iter()
            .map(|r| r[0].as_str().unwrap_or("").to_string())
            .collect();
        let want_ids: Vec<String> = expected_ids.iter().map(|id| format!("{id:016x}")).collect();
        assert_eq!(got_ids, want_ids, "{label}: exact top-N mismatch for `{sql}`");
    }
}


fn extract_column_strings(doc: &JsonValue, col_name: &str, sql: &str) -> Vec<String> {
    let cols: Vec<&str> = doc
        .get("columns")
        .and_then(|c| c.as_array())
        .unwrap_or_else(|| panic!("missing columns for `{sql}`: {doc:?}"))
        .iter()
        .map(|c| c.as_str().unwrap_or(""))
        .collect();
    let col_idx = cols
        .iter()
        .position(|c| c.eq_ignore_ascii_case(col_name))
        .unwrap_or_else(|| panic!("missing column `{col_name}` in {cols:?} for `{sql}`"));
    extract_rows(doc, sql)
        .into_iter()
        .map(|r| r[col_idx].as_str().unwrap_or("").to_string())
        .collect()
}

#[test]
fn coordinator_wildcard_order_by_matches_single_node() {
    let dir = make_temp_dir("coord_wildcard_orderby");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    // 40 traces x 5 spans = 200 spans spread across both shards so top-N results require exact
    // cross-shard merge behind wildcard projections.
    let mut span_objs = Vec::with_capacity(200);
    for idx in 1..=200u64 {
        let trace_num = ((idx - 1) / 5) + 1;
        let tid = format!("{trace_num:032x}");
        let sid = format!("{idx:016x}");
        let start_ns = 1_790_000_000_000_000_000u64 + idx * 1_000_000;
        let rev = 201 - idx;
        span_objs.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"op_{idx:03}","start_ns":{start_ns},"duration_ms":10,"cost_usd":{idx},"attributes":{{"priority":{idx},"cost":{rev}}}}}"#
        ));
    }
    let span_batch = format!("[{}]", span_objs.join(","));
    for target in [&coord, &single] {
        let (st, resp) = http_request(target, "POST", "/api/v1/spans/batch", &span_batch);
        assert!(
            (200..300).contains(&st),
            "spans batch ingest to {target} failed ({st}): {resp}"
        );
    }
    for (idx, shard_addr) in [&a0, &a1].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM spans"), "cnt")[0]
            [0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt >= 20, "shard {idx} must have >= 20 spans, got {cnt}");
    }
    // Verify the top-20 highest-cost spans (spans 1..=20) actually reside on BOTH shards so a
    // missing or mis-indexed coordinator sort cannot pass by reading a single shard.
    let top20_s0 = extract_rows(
        &run_sql_ok(
            &a0,
            "SELECT count(*) AS n FROM spans WHERE attributes.cost >= 181",
        ),
        "top20_s0",
    )[0][0]
        .as_i64()
        .unwrap_or(0);
    let top20_s1 = extract_rows(
        &run_sql_ok(
            &a1,
            "SELECT count(*) AS n FROM spans WHERE attributes.cost >= 181",
        ),
        "top20_s1",
    )[0][0]
        .as_i64()
        .unwrap_or(0);
    assert!(
        top20_s0 > 0 && top20_s1 > 0,
        "top-20 spans must be split across both shards (s0={top20_s0}, s1={top20_s1})"
    );

    let want_top5: Vec<String> = (1..=5u64).map(|id| format!("{id:016x}")).collect();
    let want_top20: Vec<String> = (1..=20u64).map(|id| format!("{id:016x}")).collect();

    let queries = [
        (
            "plain_star_attr_cost_desc",
            "SELECT *, attributes.cost FROM spans ORDER BY attributes.cost DESC LIMIT 5",
            &want_top5,
        ),
        (
            "qualified_star_attr_cost_desc",
            "SELECT s.*, s.attributes.cost FROM spans s ORDER BY s.attributes.cost DESC LIMIT 5",
            &want_top5,
        ),
        (
            "qualified_star_hidden_expr_desc",
            "SELECT s.* FROM spans s ORDER BY s.attributes.cost * 2 DESC LIMIT 5",
            &want_top5,
        ),
        (
            "star_except_attr_cost_desc",
            "SELECT * EXCEPT (events), attributes.cost FROM spans ORDER BY attributes.cost DESC LIMIT 5",
            &want_top5,
        ),
        (
            "qualified_star_except_attr_cost_desc",
            "SELECT s.* EXCEPT (events), s.attributes.cost FROM spans s ORDER BY s.attributes.cost DESC LIMIT 5",
            &want_top5,
        ),
        (
            "plain_star_flanked_attr_cost_desc",
            "SELECT *, attributes.cost, * FROM spans ORDER BY attributes.cost DESC LIMIT 5",
            &want_top5,
        ),
        (
            "qualified_star_flanked_attr_cost_desc",
            "SELECT s.*, s.attributes.cost, s.* FROM spans s ORDER BY s.attributes.cost DESC LIMIT 5",
            &want_top5,
        ),
        (
            "qualified_star_flanked_aliased_attr_cost_desc",
            "SELECT s.*, s.attributes.cost AS c, s.* FROM spans s ORDER BY s.attributes.cost DESC LIMIT 5",
            &want_top5,
        ),
        (
            "star_except_and_trailing_star_attr_cost_desc",
            "SELECT * EXCEPT (events), attributes.cost, * FROM spans ORDER BY attributes.cost DESC LIMIT 5",
            &want_top5,
        ),
        (
            "qualified_star_with_secondary_hidden_order_col",
            "SELECT s.*, s.attributes.cost FROM spans s ORDER BY s.attributes.cost DESC, s.span_id ASC LIMIT 5",
            &want_top5,
        ),
        (
            "plain_star_attr_cost_desc_top20",
            "SELECT *, attributes.cost FROM spans ORDER BY attributes.cost DESC LIMIT 20",
            &want_top20,
        ),
        (
            "qualified_star_attr_cost_desc_top20",
            "SELECT s.*, s.attributes.cost FROM spans s ORDER BY s.attributes.cost DESC LIMIT 20",
            &want_top20,
        ),
        (
            "qualified_star_hidden_expr_desc_top20",
            "SELECT s.* FROM spans s ORDER BY s.attributes.cost * 2 DESC LIMIT 20",
            &want_top20,
        ),
        (
            "plain_star_flanked_attr_cost_desc_top20",
            "SELECT *, attributes.cost, * FROM spans ORDER BY attributes.cost DESC LIMIT 20",
            &want_top20,
        ),
        (
            "qualified_star_flanked_attr_cost_desc_top20",
            "SELECT s.*, s.attributes.cost, s.* FROM spans s ORDER BY s.attributes.cost DESC LIMIT 20",
            &want_top20,
        ),
        (
            "star_except_and_trailing_star_attr_cost_desc_top20",
            "SELECT * EXCEPT (events), attributes.cost, * FROM spans ORDER BY attributes.cost DESC LIMIT 20",
            &want_top20,
        ),
    ];

    for (label, sql, want_ids) in queries {
        assert_rows_parity(&coord, &single, sql, label);
        let doc = run_sql_ok(&coord, sql);
        let got_ids = extract_column_strings(&doc, "span_id", sql);
        assert_eq!(got_ids, *want_ids, "{label}: exact top-N mismatch for `{sql}`");
    }

    let want_top5_off2: Vec<String> = (3..=7u64).map(|id| format!("{id:016x}")).collect();
    let want_bottom5: Vec<String> = (196..=200u64).rev().map(|id| format!("{id:016x}")).collect();
    let mut want_union_desc_asc = want_top5.clone();
    want_union_desc_asc.extend(want_bottom5);

    let paren_queries = [
        (
            "paren_single_qualified_flanked_order_by",
            "(SELECT s.*, s.attributes.cost, s.* FROM spans s ORDER BY s.attributes.cost DESC LIMIT 5)",
            &want_top5,
        ),
        (
            "paren_nested_qualified_flanked_order_by",
            "((SELECT s.*, s.attributes.cost, s.* FROM spans s ORDER BY s.attributes.cost DESC LIMIT 5))",
            &want_top5,
        ),
        (
            "paren_single_qualified_flanked_order_by_offset",
            "(SELECT s.*, s.attributes.cost, s.* FROM spans s ORDER BY s.attributes.cost DESC LIMIT 5 OFFSET 2)",
            &want_top5_off2,
        ),
        (
            "paren_single_plain_star_flanked_order_by",
            "(SELECT *, attributes.cost, * FROM spans ORDER BY attributes.cost DESC LIMIT 5)",
            &want_top5,
        ),
        (
            "paren_single_qualified_star_hidden_expr_order_by",
            "(SELECT s.* FROM spans s ORDER BY s.attributes.cost * 2 DESC LIMIT 5)",
            &want_top5,
        ),
        (
            "paren_union_all_qualified_flanked_order_by",
            "(SELECT s.*, s.attributes.cost, s.* FROM spans s ORDER BY s.attributes.cost DESC LIMIT 5) UNION ALL (SELECT s.*, s.attributes.cost, s.* FROM spans s ORDER BY s.attributes.cost ASC LIMIT 5)",
            &want_union_desc_asc,
        ),
        (
            "paren_union_all_plain_star_flanked_order_by",
            "(SELECT *, attributes.cost, * FROM spans ORDER BY attributes.cost DESC LIMIT 5) UNION ALL (SELECT *, attributes.cost, * FROM spans ORDER BY attributes.cost ASC LIMIT 5)",
            &want_union_desc_asc,
        ),
        (
            "paren_union_all_qualified_star_hidden_expr_order_by",
            "(SELECT s.* FROM spans s ORDER BY s.attributes.cost * 2 DESC LIMIT 5) UNION ALL (SELECT s.* FROM spans s ORDER BY s.attributes.cost * 2 ASC LIMIT 5)",
            &want_union_desc_asc,
        ),
    ];

    for (label, sql, want_ids) in paren_queries {
        assert_rows_parity(&coord, &single, sql, label);
        let doc = run_sql_ok(&coord, sql);
        let got_ids = extract_column_strings(&doc, "span_id", sql);
        assert_eq!(got_ids, *want_ids, "{label}: exact top-N mismatch for `{sql}`");
    }
}

#[test]
fn coordinator_wildcard_limit_by_matches_single_node() {
    let dir = make_temp_dir("coord_wildcard_limit_by");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    // Pick two trace IDs that route to distinct shards so the two `team = "a"` spans (span 1 and
    // span 2) live on opposite shards, forcing global cross-shard `LIMIT 1 BY` deduplication.
    let mut ring = trajectdb::cluster::sharding::ConsistentHashRing::new(
        trajectdb::cluster::sharding::DEFAULT_VNODES_PER_SHARD,
    );
    ring.add_shard(0, vec![a0.clone()]);
    ring.add_shard(1, vec![a1.clone()]);
    let mut tid_s0 = None;
    let mut tid_s1 = None;
    let mut tid_third = None;
    for n in 1..=100u64 {
        let tid = format!("{n:032x}");
        let shard = ring
            .route_span(Some(&tid), None)
            .expect("ring has 2 shards")
            .shard_id;
        if shard == 0 && tid_s0.is_none() {
            tid_s0 = Some(tid);
        } else if shard == 1 && tid_s1.is_none() {
            tid_s1 = Some(tid);
        } else if tid_s0.is_some() && tid_s1.is_some() && tid_third.is_none() {
            tid_third = Some(tid);
            break;
        }
    }
    let tid1 = tid_s0.expect("trace for shard 0");
    let tid2 = tid_s1.expect("trace for shard 1");
    let tid3 = tid_third.expect("third trace");

    let span_batch = format!(
        r#"[
            {{"trace_id":"{tid1}","span_id":"0000000000000001","name":"op_1","start_ns":1790000000001000000,"duration_ms":10,"attributes":{{"team":"a"}}}},
            {{"trace_id":"{tid2}","span_id":"0000000000000002","name":"op_2","start_ns":1790000000002000000,"duration_ms":10,"attributes":{{"team":"a"}}}},
            {{"trace_id":"{tid3}","span_id":"0000000000000003","name":"op_3","start_ns":1790000000003000000,"duration_ms":10,"attributes":{{"team":"b"}}}}
        ]"#
    );
    for target in [&coord, &single] {
        let (st, resp) = http_request(target, "POST", "/api/v1/spans/batch", &span_batch);
        assert!(
            (200..300).contains(&st),
            "spans batch ingest to {target} failed ({st}): {resp}"
        );
    }
    let s0_cnt = extract_rows(&run_sql_ok(&a0, "SELECT count(*) AS n FROM spans"), "s0")[0][0]
        .as_i64()
        .unwrap_or(0);
    let s1_cnt = extract_rows(&run_sql_ok(&a1, "SELECT count(*) AS n FROM spans"), "s1")[0][0]
        .as_i64()
        .unwrap_or(0);
    assert!(
        s0_cnt >= 1 && s1_cnt >= 1 && s0_cnt + s1_cnt == 3,
        "3 spans must be spread across both shards (s0={s0_cnt}, s1={s1_cnt})"
    );

    let want_ids = vec![
        "0000000000000001".to_string(),
        "0000000000000003".to_string(),
    ];
    let queries = [
        (
            "qualified_star_limit_by_aliased_attr",
            "SELECT s.*, s.attributes.team AS t FROM spans s ORDER BY s.span_id LIMIT 1 BY s.attributes.team",
        ),
        (
            "plain_star_limit_by_aliased_attr",
            "SELECT *, attributes.team AS t FROM spans ORDER BY span_id LIMIT 1 BY attributes.team",
        ),
        (
            "star_except_limit_by_aliased_attr",
            "SELECT * EXCEPT (events), attributes.team AS t FROM spans ORDER BY span_id LIMIT 1 BY attributes.team",
        ),
        (
            "qualified_star_flanked_limit_by_aliased_attr",
            "SELECT s.*, s.attributes.team AS t, s.* FROM spans s ORDER BY s.span_id LIMIT 1 BY s.attributes.team",
        ),
        (
            "plain_star_flanked_limit_by_aliased_attr",
            "SELECT *, attributes.team AS t, * FROM spans ORDER BY span_id LIMIT 1 BY attributes.team",
        ),
        (
            "qualified_star_flanked_limit_by_unaliased_attr",
            "SELECT s.*, s.attributes.team, s.* FROM spans s ORDER BY s.span_id LIMIT 1 BY s.attributes.team",
        ),
    ];

    for (label, sql) in queries {
        assert_rows_parity(&coord, &single, sql, label);
        let doc = run_sql_ok(&coord, sql);
        let got_ids = extract_column_strings(&doc, "span_id", sql);
        assert_eq!(got_ids, want_ids, "{label}: exact LIMIT BY mismatch for `{sql}`");
    }

    let mut want_union_ids = want_ids.clone();
    want_union_ids.extend(want_ids.clone());
    let paren_limit_by_queries = [
        (
            "paren_single_qualified_flanked_limit_by",
            "(SELECT s.*, s.attributes.team, s.* FROM spans s ORDER BY s.span_id LIMIT 1 BY s.attributes.team)",
            &want_ids,
        ),
        (
            "paren_nested_qualified_flanked_limit_by",
            "((SELECT s.*, s.attributes.team, s.* FROM spans s ORDER BY s.span_id LIMIT 1 BY s.attributes.team))",
            &want_ids,
        ),
        (
            "paren_single_plain_star_flanked_limit_by",
            "(SELECT *, attributes.team, * FROM spans ORDER BY span_id LIMIT 1 BY attributes.team)",
            &want_ids,
        ),
        (
            "paren_union_all_qualified_flanked_limit_by",
            "(SELECT s.*, s.attributes.team, s.* FROM spans s ORDER BY s.span_id LIMIT 1 BY s.attributes.team) UNION ALL (SELECT s.*, s.attributes.team, s.* FROM spans s ORDER BY s.span_id LIMIT 1 BY s.attributes.team)",
            &want_union_ids,
        ),
        (
            "paren_union_all_plain_star_flanked_limit_by",
            "(SELECT *, attributes.team, * FROM spans ORDER BY span_id LIMIT 1 BY attributes.team) UNION ALL (SELECT *, attributes.team, * FROM spans ORDER BY span_id LIMIT 1 BY attributes.team)",
            &want_union_ids,
        ),
    ];

    for (label, sql, expected) in paren_limit_by_queries {
        assert_rows_parity(&coord, &single, sql, label);
        let doc = run_sql_ok(&coord, sql);
        let got_ids = extract_column_strings(&doc, "span_id", sql);
        assert_eq!(got_ids, *expected, "{label}: exact LIMIT BY mismatch for `{sql}`");
    }

    // Exact unordered UNION ALL parenthesized LIMIT 1 BY form: both branches must succeed and
    // return 1 row per team (2 rows per branch, 4 rows total) matching single-node team counts.
    for (label, sql) in [
        (
            "paren_union_all_qualified_flanked_limit_by_no_order",
            "(SELECT s.*, s.attributes.team, s.* FROM spans s LIMIT 1 BY s.attributes.team) UNION ALL (SELECT s.*, s.attributes.team, s.* FROM spans s LIMIT 1 BY s.attributes.team)",
        ),
        (
            "paren_union_all_plain_star_flanked_limit_by_no_order",
            "(SELECT *, attributes.team, * FROM spans LIMIT 1 BY attributes.team) UNION ALL (SELECT *, attributes.team, * FROM spans LIMIT 1 BY attributes.team)",
        ),
    ] {
        let c_doc = run_sql_ok(&coord, sql);
        let s_doc = run_sql_ok(&single, sql);
        let mut c_teams = extract_column_strings(&c_doc, "team", sql);
        let mut s_teams = extract_column_strings(&s_doc, "team", sql);
        c_teams.sort();
        s_teams.sort();
        assert_eq!(
            c_teams,
            vec!["a", "a", "b", "b"],
            "{label}: coordinator team counts mismatch for `{sql}`"
        );
        assert_eq!(
            c_teams, s_teams,
            "{label}: coordinator vs single-node team counts mismatch for `{sql}`"
        );
    }
}

#[test]
fn coordinator_distinct_flanked_wildcard_order_by_matches_single_node() {
    let dir = make_temp_dir("coord_distinct_flanked_wildcard");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE t (a Int64, b Int64) ENGINE = MergeTree() ORDER BY a";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Place interleaved rows (plus cross-shard duplicates) directly on shard 0 and shard 1 so
    // DISTINCT must deduplicate across shards and an unsorted merge cannot match ORDER BY.
    let mut s0_ndjson = String::new();
    let mut s1_ndjson = String::new();
    for a in 1..=20i64 {
        let b = 100 + a;
        let line = format!(r#"{{"a":{a},"b":{b}}}"#);
        if a % 2 == 1 {
            let _ = writeln!(s0_ndjson, "{line}");
            if a == 1 || a == 11 {
                let _ = writeln!(s1_ndjson, "{line}");
            }
        } else {
            let _ = writeln!(s1_ndjson, "{line}");
            if a == 2 || a == 10 {
                let _ = writeln!(s0_ndjson, "{line}");
            }
        }
    }
    post_json_each_row(&a0, "t", &s0_ndjson);
    post_json_each_row(&a1, "t", &s1_ndjson);
    post_json_each_row(&single, "t", &format!("{s0_ndjson}{s1_ndjson}"));

    let s0_bounds = extract_rows(
        &run_sql_ok(&a0, "SELECT count(*) AS n, min(a) AS lo, max(a) AS hi FROM t"),
        "s0_bounds",
    );
    let s1_bounds = extract_rows(
        &run_sql_ok(&a1, "SELECT count(*) AS n, min(a) AS lo, max(a) AS hi FROM t"),
        "s1_bounds",
    );
    let (s0_n, s0_lo, s0_hi) = (
        s0_bounds[0][0].as_i64().unwrap_or(0),
        s0_bounds[0][1].as_i64().unwrap_or(0),
        s0_bounds[0][2].as_i64().unwrap_or(0),
    );
    let (s1_n, s1_lo, s1_hi) = (
        s1_bounds[0][0].as_i64().unwrap_or(0),
        s1_bounds[0][1].as_i64().unwrap_or(0),
        s1_bounds[0][2].as_i64().unwrap_or(0),
    );
    assert!(
        s0_n >= 10 && s1_n >= 10 && s0_hi > s1_lo && s1_hi > s0_lo,
        "rows must be interleaved across both shards: s0=({s0_n},{s0_lo}..={s0_hi}), s1=({s1_n},{s1_lo}..={s1_hi})"
    );

    let queries = [
        (
            "distinct_flanked_expr_asc",
            "SELECT DISTINCT * EXCEPT (b), a * 2, * FROM t ORDER BY a * 2",
        ),
        (
            "distinct_flanked_expr_desc",
            "SELECT DISTINCT * EXCEPT (b), a * 2, * FROM t ORDER BY a * 2 DESC",
        ),
        (
            "distinct_flanked_expr_desc_limit5",
            "SELECT DISTINCT * EXCEPT (b), a * 2, * FROM t ORDER BY a * 2 DESC LIMIT 5",
        ),
        (
            "distinct_flanked_expr_aliased_desc",
            "SELECT DISTINCT * EXCEPT (b), a * 2 AS doubled, * FROM t ORDER BY a * 2 DESC",
        ),
        (
            "distinct_flanked_neg_expr_asc",
            "SELECT DISTINCT * EXCEPT (b), -a, * FROM t ORDER BY -a",
        ),
        (
            "distinct_flanked_expr_limit_by",
            "SELECT DISTINCT * EXCEPT (b), a % 3, * FROM t ORDER BY a LIMIT 1 BY a % 3",
        ),
    ];

    for (label, sql) in queries {
        assert_rows_parity(&coord, &single, sql, label);
    }

    // Ambiguous duplicate output column name (`a` from `* EXCEPT (b)` and `a % 3 AS a`) must not
    // guess the wrong column for `LIMIT 1 BY a % 3`; fail closed with 400.
    let (ambig_st, ambig_resp) = run_sql_status(
        &coord,
        "SELECT DISTINCT * EXCEPT (b), a % 3 AS a, * FROM t ORDER BY a LIMIT 1 BY a % 3",
    );
    assert_eq!(
        ambig_st, 400,
        "ambiguous duplicate output name in LIMIT BY must fail closed (got {ambig_st}): {ambig_resp}"
    );
}

#[test]
fn coordinator_three_shards_limit_by_attribute_name_and_qualified_keys() {
    let dir = make_temp_dir("coord_3shard_lb_attr_name");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    // Spread spans across all 3 shards (trigger-5 spans n1, n2, n3 plus missing-attr n4 and
    // attr='OK' n5, plus filler spans) so every shard holds live spans.
    let base_ns: u64 = 1_700_000_000_000_000_000;
    let mut span_objs: Vec<String> = Vec::new();
    let specs = [
        ("n1", "m1", Some("a"), Some("a"), 0x1001),
        ("n2", "m1", Some("a"), Some("a"), 0x2002),
        ("n3", "m2", Some("b"), Some("b"), 0x3003),
        ("n4", "m2", None, None, 0x4004),
        ("n5", "m3", Some("OK"), Some("c"), 0x5005),
    ];
    for (idx, (name, model, attr_status, attr_team, seed)) in specs.into_iter().enumerate() {
        let tid = format!("{seed:032x}");
        let sid = format!("{:016x}", 0x9000 + idx as u64);
        let start_ns = base_ns + (idx as u64) * 1_000_000;
        let mut attrs_parts = Vec::new();
        if let Some(st) = attr_status {
            attrs_parts.push(format!(r#""status":"{st}""#));
        }
        if let Some(tm) = attr_team {
            attrs_parts.push(format!(r#""team":"{tm}""#));
        }
        let attrs_json = format!("{{{}}}", attrs_parts.join(","));
        span_objs.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"{name}","model":"{model}","status":"OK","start_ns":{start_ns},"duration_ms":5,"attributes":{attrs_json}}}"#
        ));
    }
    for extra in 0..12u64 {
        let tid = format!("{:032x}", 0x90000 + extra * 1009);
        let sid = format!("{:016x}", 0xa000 + extra);
        let start_ns = base_ns + (10 + extra) * 1_000_000;
        let model = if extra % 2 == 0 { "m1" } else { "m2" };
        let st = if extra % 3 == 0 { "a" } else { "b" };
        span_objs.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"z_{extra:02}","model":"{model}","status":"OK","start_ns":{start_ns},"duration_ms":5,"attributes":{{"status":"{st}","team":"{st}"}}}}"#
        ));
    }
    let span_batch = format!("[{}]", span_objs.join(","));
    for target in [&coord, &single] {
        let (st, resp) = http_request(target, "POST", "/api/v1/spans/batch", &span_batch);
        assert!((200..300).contains(&st), "spans batch ingest to {target} failed ({st}): {resp}");
    }
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM spans"), "cnt")[0]
            [0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must hold spans");
    }

    // Create custom table `events` scattered across all 3 shards.
    let ddl = "CREATE TABLE events (trace_id String, k String, seq Int64) ENGINE = MergeTree() ORDER BY (k, seq)";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);
    let mut ev_ndjson = String::new();
    for seq in 1..=18i64 {
        let tid = format!("{:032x}", 0x70000 + (seq as u64) * 3571);
        let k = format!("k{}", seq % 3);
        let _ = writeln!(ev_ndjson, r#"{{"trace_id":"{tid}","k":"{k}","seq":{seq}}}"#);
    }
    post_json_each_row(&coord, "events", &ev_ndjson);
    post_json_each_row(&single, "events", &ev_ndjson);
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM events"), "ev_cnt")[0]
            [0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must hold events");
    }

    // 1. Trigger 5: SELECT name, status ... LIMIT 1 BY attributes.status (plus missing attr + 'OK' attr).
    let trig5 = assert_rows_parity(
        &coord,
        &single,
        "SELECT name, status FROM spans WHERE name IN ('n1', 'n2', 'n3') ORDER BY name LIMIT 1 BY attributes.status",
        "trigger_5_attributes_status",
    );
    assert_eq!(
        trig5,
        vec![
            vec![JsonValue::String("n1".into()), JsonValue::String("OK".into())],
            vec![JsonValue::String("n3".into()), JsonValue::String("OK".into())],
        ]
    );

    let missing_vs_ok = assert_rows_parity(
        &coord,
        &single,
        "SELECT name, status FROM spans WHERE name IN ('n4', 'n5') ORDER BY name LIMIT 1 BY attributes.status",
        "trigger_5_missing_vs_ok_attr",
    );
    assert_eq!(
        missing_vs_ok,
        vec![
            vec![JsonValue::String("n4".into()), JsonValue::String("OK".into())],
            vec![JsonValue::String("n5".into()), JsonValue::String("OK".into())],
        ]
    );

    assert_rows_parity(
        &coord,
        &single,
        "SELECT name, status FROM spans WHERE name IN ('n1', 'n2', 'n3', 'n4', 'n5') ORDER BY name LIMIT 1 BY attrs_string.status",
        "coord_attrs_string_status",
    );

    // 2. Qualified plain columns on spans and aliased events table (both projected and unprojected).
    let spans_model_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT model, name FROM spans WHERE name IN ('n1', 'n2', 'n3') ORDER BY name LIMIT 1 BY spans.model",
        "coord_limit_by_spans_model_projected",
    );
    assert_eq!(
        spans_model_rows,
        vec![
            vec![JsonValue::String("m1".into()), JsonValue::String("n1".into())],
            vec![JsonValue::String("m2".into()), JsonValue::String("n3".into())],
        ]
    );
    assert_rows_parity(
        &coord,
        &single,
        "SELECT name FROM spans WHERE name IN ('n1', 'n2', 'n3') ORDER BY name LIMIT 1 BY spans.model",
        "coord_limit_by_spans_model_unprojected",
    );
    assert_rows_parity(
        &coord,
        &single,
        "SELECT k, seq FROM events e ORDER BY seq LIMIT 1 BY events.k",
        "coord_limit_by_events_k_projected",
    );
    assert_rows_parity(
        &coord,
        &single,
        "SELECT seq FROM events e ORDER BY seq LIMIT 1 BY events.k",
        "coord_limit_by_events_k_unprojected",
    );

    // 3. Grouped s.attributes.team AS team with LIMIT 1 BY attributes.team.
    let grp_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT s.attributes.team AS team, count() FROM spans s WHERE s.name IN ('n1', 'n2', 'n3') GROUP BY s.attributes.team ORDER BY team LIMIT 1 BY attributes.team",
        "coord_grouped_s_attributes_team_limit_by_attributes_team",
    );
    assert_eq!(
        grp_rows,
        vec![
            vec![JsonValue::String("a".into()), JsonValue::Int(2)],
            vec![JsonValue::String("b".into()), JsonValue::Int(1)],
        ]
    );

    // 4. Plain `*` with `spans.model` stays allowed and matches single node.
    assert_rows_parity(
        &coord,
        &single,
        "SELECT * FROM spans WHERE name IN ('n1', 'n2', 'n3') ORDER BY name LIMIT 1 BY spans.model",
        "coord_star_limit_by_spans_model",
    );

    // 5. Trigger 5 with DISTINCT (and plain `*` with `attributes.status`) must return HTTP 400.
    let (st_dist, resp_dist) = run_sql_status(
        &coord,
        "SELECT DISTINCT name, status FROM spans ORDER BY name LIMIT 1 BY attributes.status",
    );
    assert_eq!(
        st_dist, 400,
        "trigger 5 with DISTINCT must return 400 (got {st_dist}): {resp_dist}"
    );
    let (st_star, resp_star) = run_sql_status(
        &coord,
        "SELECT * FROM spans ORDER BY name LIMIT 1 BY attributes.status",
    );
    assert_eq!(
        st_star, 400,
        "SELECT * with LIMIT 1 BY attributes.status must return 400 (got {st_star}): {resp_star}"
    );
}


fn run_sql_status_with_db(addr: &str, sql: &str, db: &str) -> (u16, String) {
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.into()).to_canonical_string()
    );
    let (st, _, raw) = http_raw(
        addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("X-ClickHouse-Database", db),
        ],
        body.as_bytes(),
    );
    (st, String::from_utf8_lossy(&raw).into_owned())
}

fn run_sql_ok_with_db(addr: &str, sql: &str, db: &str) -> JsonValue {
    let (st, resp) = run_sql_status_with_db(addr, sql, db);
    assert_eq!(
        st, 200,
        "query `{sql}` (db={db}) on {addr} failed ({st}): {resp}"
    );
    json::parse(&resp).unwrap_or_else(|e| panic!("invalid JSON ({e}) for `{sql}`: {resp}"))
}

fn assert_rows_parity_with_db(
    coord_addr: &str,
    single_addr: &str,
    sql: &str,
    db: &str,
    label: &str,
) -> Vec<Vec<JsonValue>> {
    let c_rows = extract_rows(&run_sql_ok_with_db(coord_addr, sql, db), sql);
    let s_rows = extract_rows(&run_sql_ok_with_db(single_addr, sql, db), sql);
    assert_eq!(
        c_rows.len(),
        s_rows.len(),
        "{label}: row count mismatch for `{sql}` (db={db})\n  coordinator: {c_rows:?}\n  single_node: {s_rows:?}"
    );
    for (ri, (cr, sr)) in c_rows.iter().zip(s_rows.iter()).enumerate() {
        assert_eq!(
            cr.len(),
            sr.len(),
            "{label}: col count mismatch at row {ri} for `{sql}` (db={db})\n  coordinator: {cr:?}\n  single_node: {sr:?}"
        );
        for (ci, (cv, sv)) in cr.iter().zip(sr.iter()).enumerate() {
            assert!(
                exact_eq_val(cv, sv),
                "{label}: value mismatch at row {ri} col {ci} for `{sql}` (db={db})\n  coordinator: {cv:?}\n  single_node: {sv:?}\n  all coord: {c_rows:?}\n  all single: {s_rows:?}"
            );
        }
    }
    c_rows
}

fn post_json_each_row_with_db(addr: &str, table: &str, db: &str, ndjson: &str) {
    let path = format!("/?query=INSERT%20INTO%20{table}%20FORMAT%20JSONEachRow");
    let (st, _, body) = http_raw(
        addr,
        "POST",
        &path,
        &[
            ("Content-Type", "text/plain"),
            ("X-ClickHouse-Database", db),
        ],
        ndjson.as_bytes(),
    );
    assert!(
        (200..300).contains(&st),
        "JSONEachRow insert into `{table}` (db={db}) on {addr} failed ({st}): {}",
        String::from_utf8_lossy(&body)
    );
}

#[test]
fn coordinator_three_shards_limit_by_session_db_join_and_json_alias() {
    let dir = make_temp_dir("coord_3shard_lb_db_join_json");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    // ------------------------------------------------------------------------
    // 1. Session database (`X-ClickHouse-Database: mydb`) with `mydb.events.k`
    //    (with and without alias; plain, GROUP BY, DISTINCT, `*`).
    // ------------------------------------------------------------------------
    for target in [&coord, &single] {
        run_sql_ok(target, "CREATE DATABASE mydb");
        run_sql_ok(
            target,
            "CREATE TABLE mydb.events (trace_id String, k String, seq Int64) ENGINE = MergeTree() ORDER BY (k, seq)",
        );
    }
    let mut mydb_ev = String::new();
    for seq in 1..=18i64 {
        let tid = format!("{:032x}", 0x60000 + (seq as u64) * 4099);
        let k = format!("k{}", seq % 3);
        let _ = writeln!(mydb_ev, r#"{{"trace_id":"{tid}","k":"{k}","seq":{seq}}}"#);
    }
    post_json_each_row_with_db(&coord, "events", "mydb", &mydb_ev);
    post_json_each_row_with_db(&single, "events", "mydb", &mydb_ev);
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt = extract_rows(
            &run_sql_ok_with_db(shard_addr, "SELECT count(*) AS n FROM events", "mydb"),
            "mydb_ev_cnt",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must hold mydb.events rows");
    }

    for (label, sql) in [
        ("db_plain_unproj_no_alias", "SELECT seq FROM events ORDER BY seq LIMIT 1 BY mydb.events.k"),
        ("db_plain_unproj_alias", "SELECT seq FROM events e ORDER BY seq LIMIT 1 BY mydb.events.k"),
        ("db_plain_proj_no_alias", "SELECT k, seq FROM events ORDER BY seq LIMIT 1 BY mydb.events.k"),
        ("db_plain_proj_alias", "SELECT k, seq FROM events e ORDER BY seq LIMIT 1 BY mydb.events.k"),
        ("db_groupby_no_alias", "SELECT k, count() FROM events GROUP BY k ORDER BY k LIMIT 1 BY mydb.events.k"),
        ("db_groupby_alias", "SELECT k, count() FROM events e GROUP BY k ORDER BY k LIMIT 1 BY mydb.events.k"),
        ("db_distinct_no_alias", "SELECT DISTINCT k, seq FROM events ORDER BY seq LIMIT 1 BY mydb.events.k"),
        ("db_distinct_alias", "SELECT DISTINCT k, seq FROM events e ORDER BY seq LIMIT 1 BY mydb.events.k"),
        ("db_star_no_alias", "SELECT * FROM events ORDER BY seq LIMIT 1 BY mydb.events.k"),
        ("db_star_alias", "SELECT * FROM events e ORDER BY seq LIMIT 1 BY mydb.events.k"),
    ] {
        let rows = assert_rows_parity_with_db(&coord, &single, sql, "mydb", label);
        assert_eq!(rows.len(), 3, "{label}: expected 3 distinct k buckets for `{sql}`");
    }

    // ------------------------------------------------------------------------
    // 2. Three-shard JOINs:
    //    - Trace-colocated `spans s1 JOIN spans s2` with non-alias `spans.model`
    //      (plain, GROUP BY, DISTINCT, `*`) and strict alias `s2.model` / `s1.model`.
    //    - Non-colocated `orders o JOIN customers c` with `c.id` and `orders.customer_id`.
    // ------------------------------------------------------------------------
    let base_ns: u64 = 1_700_000_000_000_000_000;
    let mut span_objs: Vec<String> = Vec::new();
    // Create 9 traces scattered across all 3 shards; each trace has 2 spans with distinct models
    // so s1.model != s2.model pairs exist alongside s1.span_id = s2.span_id pairs.
    for t in 1..=9u64 {
        let tid = format!("{:032x}", 0x80000 + t * 7919);
        let m_a = match t % 3 {
            0 => "m1",
            1 => "m2",
            _ => "m3",
        };
        let m_b = match (t + 1) % 3 {
            0 => "m1",
            1 => "m2",
            _ => "m3",
        };
        let sid_a = format!("{:016x}", 0xb000 + t * 2);
        let sid_b = format!("{:016x}", 0xb000 + t * 2 + 1);
        let ns_a = base_ns + (t * 2) * 1_000_000;
        let ns_b = base_ns + (t * 2 + 1) * 1_000_000;
        span_objs.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_a}","name":"j_{t:02}_a","model":"{m_a}","status":"OK","start_ns":{ns_a},"duration_ms":5}}"#
        ));
        span_objs.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_b}","name":"j_{t:02}_b","model":"{m_b}","status":"OK","start_ns":{ns_b},"duration_ms":5}}"#
        ));
    }
    let span_batch = format!("[{}]", span_objs.join(","));
    for target in [&coord, &single] {
        let (st, resp) = http_request(target, "POST", "/api/v1/spans/batch", &span_batch);
        assert!((200..300).contains(&st), "spans batch ingest to {target} failed ({st}): {resp}");
    }
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM spans"), "sp_cnt")
            [0][0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must hold spans for join tests");
    }

    for (label, sql, want_len) in [
        (
            "join_plain_proj_spans_model",
            "SELECT model, name FROM spans s1 JOIN spans s2 ON s1.trace_id = s2.trace_id WHERE s1.span_id = s2.span_id ORDER BY name LIMIT 1 BY spans.model",
            3,
        ),
        (
            "join_plain_unproj_spans_model",
            "SELECT name FROM spans s1 JOIN spans s2 ON s1.trace_id = s2.trace_id WHERE s1.span_id = s2.span_id ORDER BY name LIMIT 1 BY spans.model",
            3,
        ),
        (
            "join_groupby_spans_model",
            "SELECT model, count() FROM spans s1 JOIN spans s2 ON s1.trace_id = s2.trace_id WHERE s1.span_id = s2.span_id GROUP BY model ORDER BY model LIMIT 1 BY spans.model",
            3,
        ),
        (
            "join_distinct_spans_model",
            "SELECT DISTINCT model, name FROM spans s1 JOIN spans s2 ON s1.trace_id = s2.trace_id WHERE s1.span_id = s2.span_id ORDER BY name LIMIT 1 BY spans.model",
            3,
        ),
        (
            "join_star_spans_model",
            "SELECT * FROM spans s1 JOIN spans s2 ON s1.trace_id = s2.trace_id WHERE s1.span_id = s2.span_id ORDER BY s1.name LIMIT 1 BY spans.model",
            3,
        ),
        (
            "join_strict_s2_model_differs_from_s1",
            "SELECT s1.model, s1.name, s2.name FROM spans s1 JOIN spans s2 ON s1.trace_id = s2.trace_id WHERE s1.span_id != s2.span_id ORDER BY s1.name, s2.name LIMIT 1 BY s2.model",
            3,
        ),
        (
            "join_star_from_alias_s1_model",
            "SELECT * FROM spans s1 JOIN spans s2 ON s1.trace_id = s2.trace_id WHERE s1.span_id = s2.span_id ORDER BY s1.name LIMIT 1 BY s1.model",
            3,
        ),
    ] {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        assert_eq!(rows.len(), want_len, "{label}: unexpected row count for `{sql}`");
    }

    // Non-colocated 3-shard custom-table join (`orders o JOIN customers c`).
    for target in [&coord, &single] {
        run_sql_ok(
            target,
            "CREATE TABLE customers (trace_id String, id Int64) ENGINE = MergeTree() ORDER BY id",
        );
        run_sql_ok(
            target,
            "CREATE TABLE orders (trace_id String, id Int64, customer_id Int64) ENGINE = MergeTree() ORDER BY id",
        );
    }
    let cust_ndjson = format!(
        "{}\n{}\n",
        r#"{"trace_id":"00000000000000000000000000000107","id":7}"#,
        r#"{"trace_id":"00000000000000000000000000000208","id":8}"#,
    );
    let ord_ndjson = format!(
        "{}\n{}\n{}\n",
        r#"{"trace_id":"00000000000000000000000000000301","id":1,"customer_id":7}"#,
        r#"{"trace_id":"00000000000000000000000000000402","id":2,"customer_id":7}"#,
        r#"{"trace_id":"00000000000000000000000000000503","id":3,"customer_id":8}"#,
    );
    post_json_each_row(&coord, "customers", &cust_ndjson);
    post_json_each_row(&single, "customers", &cust_ndjson);
    post_json_each_row(&coord, "orders", &ord_ndjson);
    post_json_each_row(&single, "orders", &ord_ndjson);

    for (label, sql) in [
        (
            "join_orders_customers_c_id",
            "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id ORDER BY o.id LIMIT 1 BY c.id",
        ),
        (
            "join_orders_customers_orders_customer_id",
            "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id ORDER BY o.id LIMIT 1 BY orders.customer_id",
        ),
        (
            "join_orders_customers_grouped_c_id",
            "SELECT o.id, c.id, count(*) FROM orders o JOIN customers c ON o.customer_id = c.id GROUP BY 1, 2 ORDER BY o.id LIMIT 1 BY c.id",
        ),
    ] {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        assert_eq!(rows.len(), 2, "{label}: expected 2 customer buckets for `{sql}`");
    }

    // ------------------------------------------------------------------------
    // 3. Custom table whose alias (`ev payload`) or unaliased table name (`payload`)
    //    is also a JSON column: plain, GROUP BY, DISTINCT, and `*`.
    // ------------------------------------------------------------------------
    for target in [&coord, &single] {
        run_sql_ok(
            target,
            "CREATE TABLE ev (trace_id String, id Int64, payload String) ENGINE = MergeTree() ORDER BY id",
        );
        run_sql_ok(
            target,
            "CREATE TABLE payload (trace_id String, id Int64, payload String) ENGINE = MergeTree() ORDER BY id",
        );
    }
    let mut json_rows = String::new();
    for id in 1..=18i64 {
        let tid = format!("{:032x}", 0x50000 + (id as u64) * 6151);
        let user = format!("u{}", id % 3);
        let _ = writeln!(
            json_rows,
            r#"{{"trace_id":"{tid}","id":{id},"payload":"{{\"user\":\"{user}\"}}"}}"#
        );
    }
    for tbl in ["ev", "payload"] {
        post_json_each_row(&coord, tbl, &json_rows);
        post_json_each_row(&single, tbl, &json_rows);
        for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
            let cnt = extract_rows(
                &run_sql_ok(shard_addr, &format!("SELECT count(*) AS n FROM {tbl}")),
                "json_tbl_cnt",
            )[0][0]
                .as_i64()
                .unwrap_or(0);
            assert!(cnt > 0, "shard {idx} must hold `{tbl}` rows");
        }
    }

    for (label, sql, want_len) in [
        // Alias `payload` == JSON column `payload`
        ("json_alias_plain_unproj", "SELECT id FROM ev payload ORDER BY id LIMIT 1 BY payload.user", 3),
        ("json_alias_plain_proj", "SELECT id, payload.user FROM ev payload ORDER BY id LIMIT 1 BY payload.user", 3),
        ("json_alias_groupby", "SELECT payload.user AS u, count() FROM ev payload GROUP BY payload.user ORDER BY u LIMIT 1 BY payload.user", 3),
        ("json_alias_distinct", "SELECT DISTINCT id, payload.user FROM ev payload ORDER BY id LIMIT 1 BY payload.user", 3),
        ("json_alias_star_proj", "SELECT *, payload.user FROM ev payload ORDER BY id LIMIT 1 BY payload.user", 3),
        ("json_alias_star_real_col", "SELECT * FROM ev payload ORDER BY id LIMIT 1 BY payload.id", 18),
        // Table name `payload` (no alias) == JSON column `payload`
        ("json_table_plain_unproj", "SELECT id FROM payload ORDER BY id LIMIT 1 BY payload.user", 3),
        ("json_table_plain_proj", "SELECT id, payload.user FROM payload ORDER BY id LIMIT 1 BY payload.user", 3),
        ("json_table_groupby", "SELECT payload.user AS u, count() FROM payload GROUP BY payload.user ORDER BY u LIMIT 1 BY payload.user", 3),
        ("json_table_distinct", "SELECT DISTINCT id, payload.user FROM payload ORDER BY id LIMIT 1 BY payload.user", 3),
        ("json_table_star_proj", "SELECT *, payload.user FROM payload ORDER BY id LIMIT 1 BY payload.user", 3),
        ("json_table_star_real_col", "SELECT * FROM payload ORDER BY id LIMIT 1 BY payload.id", 18),
    ] {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        assert_eq!(rows.len(), want_len, "{label}: unexpected row count for `{sql}`");
    }

    // Fail-closed 400 when `payload.user` is unprojected under GROUP BY, DISTINCT, or plain `*`.
    for (label, sql) in [
        ("json_alias_groupby_400", "SELECT id, count() FROM ev payload GROUP BY id ORDER BY id LIMIT 1 BY payload.user"),
        ("json_alias_distinct_400", "SELECT DISTINCT id FROM ev payload ORDER BY id LIMIT 1 BY payload.user"),
        ("json_alias_star_400", "SELECT * FROM ev payload ORDER BY id LIMIT 1 BY payload.user"),
        ("json_table_groupby_400", "SELECT id, count() FROM payload GROUP BY id ORDER BY id LIMIT 1 BY payload.user"),
        ("json_table_distinct_400", "SELECT DISTINCT id FROM payload ORDER BY id LIMIT 1 BY payload.user"),
        ("json_table_star_400", "SELECT * FROM payload ORDER BY id LIMIT 1 BY payload.user"),
    ] {
        let (st, resp) = run_sql_status(&coord, sql);
        assert_eq!(
            st, 400,
            "{label}: expected 400 fail-closed for `{sql}` (got {st}): {resp}"
        );
    }
}
