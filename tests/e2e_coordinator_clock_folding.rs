//! End-to-end 3-shard coordinator tests for single-evaluation clock folding (`now()`, `now64()`,
//! `today()`, `yesterday()`), non-key aggregate-free projection handling, post-merge expression
//! argument shipping, header restoration, Arrow pure scans, and wire protocol parity (REST,
//! ClickHouse HTTP, ClickHouse native TCP, and PostgreSQL wire).

use super::cluster_http_common::*;

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::coordinator::{
    CoordinatorClickHouseHandler, CoordinatorConfig, parse_shard_spec,
    spawn_coordinator_with_config,
};
use trajectdb::cluster::sharding::canonical_shard_key;
use trajectdb::cluster::shuffle::decode_arrow_ipc_to_rows;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::clickhouse_tcp::ClickHouseTcpHandler;
use trajectdb::server::http::spawn_server;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_coord_clock_fold_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn post_raw(addr: &str, path: &str, body: &[u8], content_type: &str) -> (u16, Vec<u8>) {
    for attempt in 0..5 {
        let (st, out) = post_raw_once(addr, path, body, content_type);
        if st == 503
            && attempt + 1 < 5
            && String::from_utf8_lossy(&out).contains("query concurrency limit reached")
        {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        return (st, out);
    }
    unreachable!()
}

fn post_raw_once(addr: &str, path: &str, body: &[u8], content_type: &str) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response separator");
    let head = String::from_utf8_lossy(&raw[..sep]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status");
    let rest = &raw[sep + 4..];
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        while pos < rest.len() {
            let Some(crlf) = rest[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let sz = usize::from_str_radix(
                String::from_utf8_lossy(&rest[pos..pos + crlf])
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or("0"),
                16,
            )
            .unwrap_or(0);
            pos += crlf + 2;
            if sz == 0 || pos + sz > rest.len() {
                break;
            }
            decoded.extend_from_slice(&rest[pos..pos + sz]);
            pos += sz + 2;
        }
        (status, decoded)
    } else {
        (status, rest.to_vec())
    }
}

fn post_sql_json(addr: &str, sql: &str) -> (u16, String) {
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.to_string()).to_canonical_string()
    );
    let (st, bytes) = post_raw(addr, "/api/v1/query", body.as_bytes(), "application/json");
    (st, String::from_utf8_lossy(&bytes).into_owned())
}

fn parse_cols_and_rows(body: &str) -> (Vec<String>, Vec<Vec<JsonValue>>) {
    let doc = json::parse(body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
    let cols: Vec<String> = doc
        .get("columns")
        .and_then(JsonValue::as_array)
        .unwrap_or_else(|| panic!("missing columns: {body}"))
        .iter()
        .map(|c| c.as_str().unwrap_or("").to_string())
        .collect();
    let rows: Vec<Vec<JsonValue>> = doc
        .get("rows")
        .and_then(JsonValue::as_array)
        .unwrap_or_else(|| panic!("missing rows: {body}"))
        .iter()
        .map(|r| match r {
            JsonValue::Array(arr) => arr.clone(),
            JsonValue::Object(m) => cols
                .iter()
                .map(|c| m.get(c).cloned().unwrap_or(JsonValue::Null))
                .collect(),
            other => vec![other.clone()],
        })
        .collect();
    (cols, rows)
}

fn seed_span(trace_hex: &str, span_num: u8, model: &str, start_ns: u64, dur_ms: u64) -> Span {
    Span {
        trace_id: TraceId::from_hex(trace_hex).unwrap(),
        span_id: SpanId([span_num; 8]),
        name: format!("op-{span_num}"),
        model: model.into(),
        start_ns,
        end_ns: start_ns + dur_ms * 1_000_000,
        ..Default::default()
    }
}

/// Minimal PostgreSQL v3 simple-query client returning text rows.
fn pg_simple_query(addr: &str, sql: &str) -> Result<Vec<Vec<Option<String>>>, String> {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    // StartupMessage (protocol 3.0)
    let mut startup = 196_608u32.to_be_bytes().to_vec();
    startup.extend_from_slice(b"user\0default\0database\0trajectdb\0\0");
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();

    let read_msg = |s: &mut TcpStream| -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).expect("read pg hdr");
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len.saturating_sub(4)];
        s.read_exact(&mut body).expect("read pg body");
        (hdr[0], body)
    };
    loop {
        match read_msg(&mut s) {
            (b'E', body) => return Err(String::from_utf8_lossy(&body).into_owned()),
            (b'Z', _) => break,
            _ => {}
        }
    }

    // Simple Query ('Q')
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    s.write_all(b"Q").unwrap();
    s.write_all(&((payload.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&payload).unwrap();
    s.flush().unwrap();

    let mut rows = Vec::new();
    let mut err_msg: Option<String> = None;
    loop {
        match read_msg(&mut s) {
            (b'D', body) => {
                let ncols = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2usize;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let flen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if flen < 0 {
                        row.push(None);
                    } else {
                        let end = pos + flen as usize;
                        row.push(Some(String::from_utf8_lossy(&body[pos..end]).into_owned()));
                        pos = end;
                    }
                }
                rows.push(row);
            }
            (b'E', body) => {
                err_msg = Some(String::from_utf8_lossy(&body).into_owned());
            }
            (b'Z', _) => break,
            _ => {}
        }
    }
    match err_msg {
        Some(e) => Err(e),
        None => Ok(rows),
    }
}

#[test]
fn coord_clock_folding_and_non_key_projections_match_single_node() {
    let base = temp_dir("3shard");
    let gt_db = TrajectDb::open(DbConfig::new(base.join("single"))).unwrap();

    let mut shard_dbs = Vec::new();
    let mut shard_srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..3u32 {
        let db = TrajectDb::open(DbConfig::new(base.join(format!("s{sid}")))).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        shard_dbs.push(db);
        shard_srvs.push(srv);
    }
    let spec = spec_parts.join(",");
    let ring = parse_shard_spec(&spec).unwrap();
    let mut cfg = CoordinatorConfig::new("127.0.0.1:0");
    cfg.enable_query_cache = true;
    let coord = spawn_coordinator_with_config(ring.clone(), cfg).unwrap();
    let coord_addr = coord.addr.clone();

    // Place one m1 span and one m2 span on EVERY shard with past start_ns (2024-06-01 UTC).
    let base_ts: u64 = 1_717_200_000_000_000_000;
    let mut seed_counter = 1u128;
    let mut span_num = 1u8;
    for target_shard in 0..3u32 {
        for (mi, model) in ["m1", "m2"].iter().enumerate() {
            let trace_hex = loop {
                let cand = format!("{:032x}", 0x7c00_0000_0000_0000_0000_0000_0000_0000u128 + seed_counter);
                seed_counter += 1;
                let routed = ring.route(&canonical_shard_key(&cand)).unwrap().shard_id;
                if routed == target_shard {
                    break cand;
                }
            };
            let sp = seed_span(
                &trace_hex,
                span_num,
                model,
                base_ts + u64::from(span_num) * 1_000_000_000,
                10 + u64::from(target_shard) * 10 + (mi as u64) * 5,
            );
            shard_dbs[target_shard as usize]
                .ingest_spans(vec![sp.clone()])
                .unwrap();
            gt_db.ingest_spans(vec![sp]).unwrap();
            span_num += 1;
        }
    }

    let query_ok = |sql: &str| -> (Vec<String>, Vec<Vec<JsonValue>>) {
        let (st, body) = post_sql_json(&coord_addr, sql);
        assert_eq!(st, 200, "coordinator HTTP {st} for `{sql}`: {body}");
        parse_cols_and_rows(&body)
    };

    // 1. GROUP BY model with now(): 2 rows (full counts = 3 each), single shared timestamp.
    let (_, r1) = query_ok("SELECT model, count(*) AS n, now() AS ts FROM spans GROUP BY model ORDER BY model");
    assert_eq!(r1.len(), 2, "q1 expected 2 rows, got {r1:?}");
    assert_eq!(r1[0][0], JsonValue::String("m1".into()));
    assert_eq!(r1[0][1], JsonValue::Int(3));
    assert_eq!(r1[1][0], JsonValue::String("m2".into()));
    assert_eq!(r1[1][1], JsonValue::Int(3));
    assert_eq!(r1[0][2], r1[1][2], "q1 both groups must share one folded now()");

    // 2. Scalar avg + now(): 1 row, matching single-node avg.
    let gt2 = gt_db.query("SELECT avg(latency_ms) AS a, now() AS ts FROM spans").unwrap();
    let (_, r2) = query_ok("SELECT avg(latency_ms) AS a, now() AS ts FROM spans");
    assert_eq!(r2.len(), 1, "q2 expected 1 row, got {r2:?}");
    assert!((r2[0][0].as_f64().unwrap() - gt2.rows[0][0].as_f64().unwrap()).abs() < 1e-6);
    assert!(r2[0][1].as_i64().unwrap() > base_ts as i64);

    // 3. now() - max(start_ns): positive integer lag (not NULL).
    let (_, r3) = query_ok("SELECT now() - max(start_ns) AS lag FROM spans");
    assert_eq!(r3.len(), 1, "q3 expected 1 row, got {r3:?}");
    let lag = r3[0][0]
        .as_i64()
        .unwrap_or_else(|| panic!("q3 expected positive i64 lag, got {:?}", r3[0][0]));
    assert!(lag > 0, "q3 lag must be positive, got {lag}");

    // 4. if(now() - max(start_ns) > 0, 'stale', 'ok'): 'stale' matching single node.
    let gt4 = gt_db
        .query("SELECT if(now() - max(start_ns) > 0, 'stale', 'ok') AS s FROM spans")
        .unwrap();
    let (_, r4) = query_ok("SELECT if(now() - max(start_ns) > 0, 'stale', 'ok') AS s FROM spans");
    assert_eq!(r4, gt4.rows, "q4 must return 'stale'");
    assert_eq!(r4[0][0], JsonValue::String("stale".into()));

    // 5. max(start_ns) - toDateTime('2024-01-01 00:00:00'): exact match with single node (not NULL).
    let gt5 = gt_db
        .query("SELECT max(start_ns) - toDateTime('2024-01-01 00:00:00') AS d FROM spans")
        .unwrap();
    let (_, r5) = query_ok("SELECT max(start_ns) - toDateTime('2024-01-01 00:00:00') AS d FROM spans");
    assert_eq!(r5, gt5.rows, "q5 max(start_ns) - toDateTime(...) must match single node");

    // 6. Qualified column in PostExpr under bare GROUP BY: exact match with single node (not NULL).
    let gt6 = gt_db
        .query("SELECT concat(s.model, toString(count(*))) AS t FROM spans s GROUP BY model ORDER BY t")
        .unwrap();
    let (_, r6) = query_ok("SELECT concat(s.model, toString(count(*))) AS t FROM spans s GROUP BY model ORDER BY t");
    assert_eq!(r6, gt6.rows, "q6 concat(s.model, toString(count(*))) must match single node");

    // 6b. PostExpr referencing a Direct aggregate alias (`max(start_ns) AS latest`) alongside an
    // unresolved qualified column (`s.model`): must evaluate `concat`/`toString(latest)` post-merge
    // on the coordinator (not per-shard) and match single-node ground truth.
    let q6b = "SELECT model, max(start_ns) AS latest, if(count(*) > 0, concat(s.model, ':', toString(latest)), '') AS tag FROM spans s GROUP BY model ORDER BY model";
    let gt6b = gt_db.query(q6b).unwrap();
    let (_, r6b) = query_ok(q6b);
    assert_eq!(
        r6b, gt6b.rows,
        "q6b PostExpr referencing Direct agg alias `latest` must match single node"
    );

    // 6c. Unsupported scalar call over a Direct aggregate alias (`toDateTime(latest) - min(start_ns)`)
    // must fail closed rather than shipping `toDateTime(latest)` to shards or returning NULL.
    let (st6c, body6c) = post_sql_json(
        &coord_addr,
        "SELECT model, max(start_ns) AS latest, toDateTime(latest) - min(start_ns) AS diff FROM spans GROUP BY model",
    );
    assert_eq!(
        st6c, 400,
        "q6c unsupported scalar over Direct agg alias must fail closed with 400: {body6c}"
    );

    // 7. generateUUIDv4() beside GROUP BY model: 2 rows (full counts = 3), not 6 split rows.
    let (_, r7) = query_ok("SELECT model, generateUUIDv4() AS id, count(*) AS n FROM spans GROUP BY model ORDER BY model");
    assert_eq!(r7.len(), 2, "q7 expected 2 rows, got {r7:?}");
    assert_eq!(r7[0][2], JsonValue::Int(3));
    assert_eq!(r7[1][2], JsonValue::Int(3));
    assert!(r7[0][1].as_str().is_some_and(|u| u.len() == 36));

    // 8. count(*) + now() without GROUP BY: HTTP 200, 1 row with n = 6 (not 400).
    let (_, r8) = query_ok("SELECT count(*) AS n, now() AS ts FROM spans");
    assert_eq!(r8.len(), 1, "q8 expected 1 row, got {r8:?}");
    assert_eq!(r8[0][0], JsonValue::Int(6));
    assert!(r8[0][1].as_i64().unwrap() > base_ts as i64);

    // 9. SELECT DISTINCT now() AS ts: 1 row (not 3).
    let (_, r9) = query_ok("SELECT DISTINCT now() AS ts FROM spans");
    assert_eq!(r9.len(), 1, "q9 expected 1 row, got {r9:?}");

    // 10. HAVING max(start_ns) < now(): HTTP 200, 2 rows (not 400).
    let (_, r10) = query_ok("SELECT model FROM spans GROUP BY model HAVING max(start_ns) < now() ORDER BY model");
    assert_eq!(
        r10,
        vec![
            vec![JsonValue::String("m1".into())],
            vec![JsonValue::String("m2".into())],
        ],
        "q10 HAVING max(start_ns) < now()"
    );

    // 11. SELECT now(), now64(), avg(latency_ms): 1 row and three distinct headers.
    let (c11, r11) = query_ok("SELECT now(), now64(), avg(latency_ms) FROM spans");
    assert_eq!(r11.len(), 1, "q11 expected 1 row, got {r11:?}");
    let uniq_headers: HashSet<&String> = c11.iter().collect();
    assert_eq!(
        uniq_headers.len(),
        3,
        "q11 must restore three distinct headers, got {c11:?}"
    );
    assert!(
        !c11[0].to_ascii_uppercase().starts_with("CAST(")
            && !c11[1].to_ascii_uppercase().starts_with("CAST("),
        "q11 headers must not expose synthetic CAST text: {c11:?}"
    );

    // Derived table SELECT * header restoration + SetOp header restoration & single clock.
    let (c_der, r_der) = query_ok("SELECT * FROM (SELECT now(), now64() FROM spans LIMIT 1) AS sub");
    assert_eq!(r_der.len(), 1);
    assert_eq!(c_der.len(), 2);
    assert_ne!(c_der[0], c_der[1], "derived SELECT * must keep distinct headers: {c_der:?}");

    let (c_set, r_set) = query_ok("SELECT now() FROM spans WHERE name = 'op-1' UNION ALL SELECT now64() FROM spans WHERE name = 'op-5'");
    assert_eq!(r_set.len(), 2);
    assert_eq!(r_set[0][0], r_set[1][0], "UNION ALL branches must observe one clock");
    assert!(
        !c_set[0].to_ascii_uppercase().starts_with("CAST("),
        "SetOp header must be restored: {c_set:?}"
    );

    // Coordinator query cache skip on clock queries (`enable_query_cache = true`):
    // both `SELECT now()` and a folded query with whitespace before `(` (`now ()`, where the
    // substring check in `sql_is_coord_cacheable` alone would not match) must advance over time.
    let (_, r_now_a) = query_ok("SELECT now()");
    std::thread::sleep(Duration::from_millis(5));
    let (_, r_now_b) = query_ok("SELECT now()");
    let now_a = r_now_a[0][0].as_i64().expect("SELECT now() first timestamp");
    let now_b = r_now_b[0][0].as_i64().expect("SELECT now() second timestamp");
    assert!(
        now_b > now_a,
        "SELECT now() must skip coordinator query cache and advance: {now_a} -> {now_b}"
    );

    let (_, r_fold_a) = query_ok("SELECT count(*) AS n, now () AS ts FROM spans");
    std::thread::sleep(Duration::from_millis(5));
    let (_, r_fold_b) = query_ok("SELECT count(*) AS n, now () AS ts FROM spans");
    assert_eq!(r_fold_a[0][0], JsonValue::Int(6));
    assert_eq!(r_fold_b[0][0], JsonValue::Int(6));
    let fold_a = r_fold_a[0][1].as_i64().expect("folded now () first timestamp");
    let fold_b = r_fold_b[0][1].as_i64().expect("folded now () second timestamp");
    assert!(
        fold_b > fold_a,
        "folded clock query must skip coordinator query cache and advance: {fold_a} -> {fold_b}"
    );

    // Controls: non-aggregate queries keep every row (never collapsed to 1 row).
    let (_, r_ctrl1) = query_ok("SELECT span_id, name FROM spans");
    assert_eq!(r_ctrl1.len(), 6, "control 1 must keep all 6 spans");
    let (_, r_ctrl2) = query_ok("SELECT span_id, generateUUIDv4() AS id FROM spans");
    assert_eq!(r_ctrl2.len(), 6, "control 2 must keep all 6 spans");
    let uuids: HashSet<String> = r_ctrl2
        .iter()
        .filter_map(|row| row[1].as_str().map(str::to_string))
        .collect();
    assert_eq!(uuids.len(), 6, "control 2 must keep distinct per-row UUIDs");

    // Arrow pure scan: SELECT span_id, now() AS ts FROM spans -> 6 rows, 1 distinct ts across 3 shards.
    let (fst, fbytes) = post_raw(
        &coord_addr,
        "/api/v1/flight/query",
        br#"{"query":"SELECT span_id, now() AS ts FROM spans"}"#,
        "application/json",
    );
    assert_eq!(
        fst,
        200,
        "Arrow flight pure scan failed ({fst}): {}",
        String::from_utf8_lossy(&fbytes)
    );
    let (_fcols, frows) = decode_arrow_ipc_to_rows(&fbytes).expect("decode Arrow IPC");
    assert_eq!(frows.len(), 6, "Arrow pure scan must return all 6 rows");
    let arrow_ts: HashSet<i64> = frows.iter().filter_map(|r| r[1].as_i64()).collect();
    assert_eq!(
        arrow_ts.len(),
        1,
        "Arrow pure scan must freeze now() across all 3 shards, got {arrow_ts:?}"
    );

    // ClickHouse HTTP wire: q1 and q3.
    let (ch_st1, ch_b1) = post_raw(
        &coord_addr,
        "/",
        b"SELECT model, count(*) AS n, now() AS ts FROM spans GROUP BY model ORDER BY model FORMAT TabSeparated",
        "text/plain",
    );
    let ch_s1 = String::from_utf8_lossy(&ch_b1);
    assert_eq!(ch_st1, 200, "CH HTTP q1 failed: {ch_s1}");
    let ch_lines1: Vec<&str> = ch_s1.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(ch_lines1.len(), 2, "CH HTTP q1 expected 2 lines: {ch_s1}");

    let (ch_st3, ch_b3) = post_raw(
        &coord_addr,
        "/",
        b"SELECT now() - max(start_ns) AS lag FROM spans FORMAT TabSeparated",
        "text/plain",
    );
    let ch_s3 = String::from_utf8_lossy(&ch_b3);
    assert_eq!(ch_st3, 200, "CH HTTP q3 failed: {ch_s3}");
    let ch_lag: i64 = ch_s3
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("CH HTTP q3 expected positive i64, got `{ch_s3}` ({e})"));
    assert!(ch_lag > 0);

    // ClickHouse Native TCP handler on coordinator: q1 and q3.
    let tcp_handler = CoordinatorClickHouseHandler::new(coord.state().clone());
    let principal = tcp_handler.authenticate(None).expect("open auth");
    let tcp_r1 = tcp_handler
        .execute_query(
            "SELECT model, count(*) AS n, now() AS ts FROM spans GROUP BY model ORDER BY model",
            &principal,
        )
        .expect("CH TCP q1");
    assert_eq!(tcp_r1.rows.len(), 2, "CH TCP q1 expected 2 rows: {:?}", tcp_r1.rows);
    assert_eq!(tcp_r1.rows[0][1], JsonValue::Int(3));
    assert_eq!(tcp_r1.rows[1][1], JsonValue::Int(3));
    assert_eq!(tcp_r1.rows[0][2], tcp_r1.rows[1][2]);

    let tcp_r3 = tcp_handler
        .execute_query("SELECT now() - max(start_ns) AS lag FROM spans", &principal)
        .expect("CH TCP q3");
    assert_eq!(tcp_r3.rows.len(), 1);
    assert!(
        tcp_r3.rows[0][0].as_i64().is_some_and(|v| v > 0),
        "CH TCP q3 expected positive lag, got {:?}",
        tcp_r3.rows
    );

    // Verify folded clock queries never populate the shard local result cache (ClickHouse HTTP,
    // Arrow Flight, and REST all send `X-TrajectDB-No-Query-Cache: 1`), while an unfolded
    // ClickHouse HTTP query DOES populate the shard cache as a positive control.
    for (sid, db) in shard_dbs.iter().enumerate() {
        assert_eq!(
            db.query_cache_entry_count(),
            0,
            "shard {sid} query cache must remain empty after folded clock queries"
        );
    }
    let (ch_ctrl_st, ch_ctrl_body) = post_raw(
        &coord_addr,
        "/",
        b"SELECT count(*) AS n FROM spans FORMAT TabSeparated",
        "text/plain",
    );
    assert_eq!(
        ch_ctrl_st,
        200,
        "unfolded CH HTTP control failed: {}",
        String::from_utf8_lossy(&ch_ctrl_body)
    );
    assert!(
        shard_dbs.iter().any(|db| db.query_cache_entry_count() > 0),
        "positive control: unfolded ClickHouse HTTP query should populate shard query cache"
    );

    coord.stop();
    for srv in shard_srvs {
        srv.stop();
    }
    drop(shard_dbs);
    drop(gt_db);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn coord_clock_folding_over_pgwire_matches_single_node() {
    let dir = make_temp_dir("coord_clock_pgwire");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let pg_addr = format!("127.0.0.1:{}", free_port());
    let (_coord, coord_addr) =
        spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &["--pg-bind", &pg_addr]);

    let ring = parse_shard_spec(&format!("0=http://{a0},1=http://{a1},2=http://{a2}")).unwrap();
    let base_ts: u64 = 1_717_200_000_000_000_000;
    let mut spans_json = Vec::new();
    let mut seed_counter = 1u128;
    let mut span_num = 1u8;
    for target_shard in 0..3u32 {
        for model in ["m1", "m2"] {
            let trace_hex = loop {
                let cand = format!(
                    "{:032x}",
                    0x7d00_0000_0000_0000_0000_0000_0000_0000u128 + seed_counter
                );
                seed_counter += 1;
                if ring.route(&canonical_shard_key(&cand)).unwrap().shard_id == target_shard {
                    break cand;
                }
            };
            let start_ns = base_ts + u64::from(span_num) * 1_000_000_000;
            let end_ns = start_ns + 25_000_000;
            spans_json.push(format!(
                r#"{{"trace_id":"{trace_hex}","span_id":"{span_num:016x}","name":"op-{span_num}","model":"{model}","start_ns":{start_ns},"end_ns":{end_ns}}}"#
            ));
            span_num += 1;
        }
    }
    let ingest_body = format!(r#"{{"spans":[{}]}}"#, spans_json.join(","));
    let (st, resp) = http_request(&coord_addr, "POST", "/api/v1/spans", &ingest_body);
    assert!((200..300).contains(&st), "ingest spans via coordinator: {st} {resp}");

    // PGwire q1: GROUP BY model with now() -> 2 rows, count = 3 each, single ts.
    let pg_r1 = pg_simple_query(
        &pg_addr,
        "SELECT model, count(*) AS n, now() AS ts FROM spans GROUP BY model ORDER BY model",
    )
    .expect("PGwire q1");
    assert_eq!(pg_r1.len(), 2, "PGwire q1 expected 2 rows: {pg_r1:?}");
    assert_eq!(pg_r1[0][0].as_deref(), Some("m1"));
    assert_eq!(pg_r1[0][1].as_deref(), Some("3"));
    assert_eq!(pg_r1[1][0].as_deref(), Some("m2"));
    assert_eq!(pg_r1[1][1].as_deref(), Some("3"));
    assert_eq!(pg_r1[0][2], pg_r1[1][2]);

    // PGwire q3: now() - max(start_ns) -> positive integer lag.
    let pg_r3 = pg_simple_query(
        &pg_addr,
        "SELECT now() - max(start_ns) AS lag FROM spans",
    )
    .expect("PGwire q3");
    assert_eq!(pg_r3.len(), 1, "PGwire q3 expected 1 row: {pg_r3:?}");
    let pg_lag: i64 = pg_r3[0][0]
        .as_deref()
        .expect("PGwire q3 lag must not be NULL")
        .parse()
        .expect("PGwire q3 lag must be i64");
    assert!(pg_lag > 0, "PGwire q3 lag must be positive, got {pg_lag}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coord_transitive_agg_aliases_match_single_node_with_skewed_shards() {
    let base = temp_dir("3shard_agg_aliases");
    let gt_db = TrajectDb::open(DbConfig::new(base.join("single"))).unwrap();

    let mut shard_dbs = Vec::new();
    let mut shard_srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..3u32 {
        let db = TrajectDb::open(DbConfig::new(base.join(format!("s{sid}")))).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        shard_dbs.push(db);
        shard_srvs.push(srv);
    }
    let spec = spec_parts.join(",");
    let ring = parse_shard_spec(&spec).unwrap();
    let coord = spawn_coordinator_with_config(ring.clone(), CoordinatorConfig::new("127.0.0.1:0"))
        .unwrap();
    let coord_addr = coord.addr.clone();

    // Seed VERY different row counts, timestamps, and costs on each shard so any shard-local
    // `AnyVal` evaluation diverges sharply from the true cross-shard merge:
    //   shard 0: 1x m1 (ts +10s, cost 1.0), 2x m2 (ts +1..2s, cost 0.5)
    //   shard 1: 3x m1 (ts +100..300s, cost 2/4/6), 1x m2 (ts +50s, cost 10.0)
    //   shard 2: 5x m1 (ts +1000..5000s, cost 3..15), 4x m2 (ts +600..900s, cost 20..50)
    let base_ts: u64 = 1_717_200_000_000_000_000;
    let plan_rows: &[(u32, &str, u64, f64)] = &[
        // shard 0
        (0, "m1", 10, 1.0),
        (0, "m2", 1, 0.5),
        (0, "m2", 2, 0.5),
        // shard 1
        (1, "m1", 100, 2.0),
        (1, "m1", 200, 4.0),
        (1, "m1", 300, 6.0),
        (1, "m2", 50, 10.0),
        // shard 2 (holds the true global max(start_ns) = base_ts + 5000s!)
        (2, "m1", 1000, 3.0),
        (2, "m1", 2000, 6.0),
        (2, "m1", 3000, 9.0),
        (2, "m1", 4000, 12.0),
        (2, "m1", 5000, 15.0),
        (2, "m2", 600, 20.0),
        (2, "m2", 700, 30.0),
        (2, "m2", 800, 40.0),
        (2, "m2", 900, 50.0),
    ];

    let mut seed_counter = 1u128;
    for (idx, &(target_shard, model, offset_sec, cost_usd)) in plan_rows.iter().enumerate() {
        let trace_hex = loop {
            let cand = format!(
                "{:032x}",
                0x7e00_0000_0000_0000_0000_0000_0000_0000u128 + seed_counter
            );
            seed_counter += 1;
            if ring.route(&canonical_shard_key(&cand)).unwrap().shard_id == target_shard {
                break cand;
            }
        };
        let mut sp = seed_span(
            &trace_hex,
            (idx + 1) as u8,
            model,
            base_ts + offset_sec * 1_000_000_000,
            25,
        );
        sp.cost_usd = cost_usd;
        shard_dbs[target_shard as usize]
            .ingest_spans(vec![sp.clone()])
            .unwrap();
        gt_db.ingest_spans(vec![sp]).unwrap();
    }

    let query_ok = |sql: &str| -> (Vec<String>, Vec<Vec<JsonValue>>) {
        let (st, body) = post_sql_json(&coord_addr, sql);
        assert_eq!(st, 200, "coordinator HTTP {st} for `{sql}`: {body}");
        parse_cols_and_rows(&body)
    };

    // 1. `SELECT max(start_ns) AS last_ns, now() - last_ns AS lag_ns FROM spans`:
    //    `last_ns` must equal the global max (on shard 2, 4990s newer than shard 0), and
    //    `last_ns + lag_ns` must equal the coordinator's folded `now()` within [before, after].
    let gt_max = gt_db
        .query("SELECT max(start_ns) AS last_ns FROM spans")
        .unwrap();
    let expected_last_ns = gt_max.rows[0][0].as_i64().unwrap();
    assert_eq!(expected_last_ns, (base_ts + 5000 * 1_000_000_000) as i64);

    let before_ns = trajectdb::model::ids::now_unix_nanos() as i64;
    let (_, r_lag) = query_ok("SELECT max(start_ns) AS last_ns, now() - last_ns AS lag_ns FROM spans");
    let after_ns = trajectdb::model::ids::now_unix_nanos() as i64;
    assert_eq!(r_lag.len(), 1, "expected 1 row for lag query: {r_lag:?}");
    let got_last_ns = r_lag[0][0].as_i64().expect("last_ns i64");
    let got_lag_ns = r_lag[0][1].as_i64().expect("lag_ns i64");
    assert_eq!(got_last_ns, expected_last_ns, "last_ns must match global max");
    let reconstructed_now = got_last_ns + got_lag_ns;
    assert!(
        reconstructed_now >= before_ns && reconstructed_now <= after_ns,
        "lag_ns must be computed from global last_ns (not a single shard):          got last_ns={got_last_ns}, lag_ns={got_lag_ns}, sum={reconstructed_now},          window=[{before_ns}, {after_ns}]"
    );

    // 2. `SELECT sum(cost_usd) AS c, count(*) AS n, c / n AS avg_cost FROM spans`:
    let q_cost = "SELECT sum(cost_usd) AS c, count(*) AS n, c / n AS avg_cost FROM spans";
    let gt_cost = gt_db.query(q_cost).unwrap();
    let (_, r_cost) = query_ok(q_cost);
    assert_eq!(r_cost.len(), 1, "expected 1 row for avg_cost: {r_cost:?}");
    assert!((r_cost[0][0].as_f64().unwrap() - gt_cost.rows[0][0].as_f64().unwrap()).abs() < 1e-6);
    assert_eq!(r_cost[0][1], gt_cost.rows[0][1]);
    assert!(
        (r_cost[0][2].as_f64().unwrap() - gt_cost.rows[0][2].as_f64().unwrap()).abs() < 1e-6,
        "c / n avg_cost mismatch: coord={:?} vs single={:?}",
        r_cost[0][2],
        gt_cost.rows[0][2]
    );

    // 3. `SELECT model, count(*) AS n, n * 2 AS d FROM spans GROUP BY model ORDER BY model`:
    let q_mul = "SELECT model, count(*) AS n, n * 2 AS d FROM spans GROUP BY model ORDER BY model";
    let gt_mul = gt_db.query(q_mul).unwrap();
    let (_, r_mul) = query_ok(q_mul);
    assert_eq!(r_mul, gt_mul.rows, "n * 2 must match single node");
    assert_eq!(r_mul[0][1], JsonValue::Int(9));
    assert_eq!(r_mul[0][2], JsonValue::Int(18));
    assert_eq!(r_mul[1][1], JsonValue::Int(7));
    assert_eq!(r_mul[1][2], JsonValue::Int(14));

    // 4. Multi-step transitive chain (`n -> d -> d2`):
    let q_chain =
        "SELECT model, count(*) AS n, n * 2 AS d, d + 1 AS d2 FROM spans GROUP BY model ORDER BY model";
    let gt_chain = gt_db.query(q_chain).unwrap();
    let (_, r_chain) = query_ok(q_chain);
    assert_eq!(r_chain, gt_chain.rows, "multi-step transitive chain must match single node");
    assert_eq!(r_chain[0][3], JsonValue::Int(19));
    assert_eq!(r_chain[1][3], JsonValue::Int(15));

    // 5. Unsupported scalar over transitive aggregate alias fails closed with HTTP 400:
    let (st_bad, body_bad) = post_sql_json(
        &coord_addr,
        "SELECT model, count(*) AS n, n * 2 AS d, toDateTime(d) AS dt FROM spans GROUP BY model",
    );
    assert_eq!(
        st_bad, 400,
        "unsupported scalar over transitive agg alias must return 400: {body_bad}"
    );

    coord.stop();
    for srv in shard_srvs {
        srv.stop();
    }
    drop(shard_dbs);
    drop(gt_db);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn coord_group_keys_column_name_reuse_trace_id_and_deep_alias_chain_match_single_node() {
    let base = temp_dir("3shard_rules_and_chain");
    let gt_db = TrajectDb::open(DbConfig::new(base.join("single"))).unwrap();

    let mut shard_dbs = Vec::new();
    let mut shard_srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..3u32 {
        let db = TrajectDb::open(DbConfig::new(base.join(format!("s{sid}")))).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        shard_dbs.push(db);
        shard_srvs.push(srv);
    }
    let spec = spec_parts.join(",");
    let ring = parse_shard_spec(&spec).unwrap();
    let coord = spawn_coordinator_with_config(ring.clone(), CoordinatorConfig::new("127.0.0.1:0"))
        .unwrap();
    let coord_addr = coord.addr.clone();

    // Seed spans across all 3 shards:
    // - Multiple fast spans (latency_ms = 201..203 <= 1000) whose cross-shard SUM exceeds 1000
    //   so any post-merge re-evaluation of `CASE WHEN latency_ms > 1000` on `sum(latency_ms)`
    //   would mislabel the 'fast' bucket as 'slow'!
    // - Multiple slow spans (latency_ms = 1501..1503 > 1000).
    // - Multiple distinct hours (base_ts + 0h / +1h / +2h) for `toStartOfHour(start_ns)`.
    // - Multi-span traces on every shard with 15s..45s span ranges for `dateDiff('second', t0, t1)`.
    let base_ts: u64 = 1_717_200_000_000_000_000; // exact hour boundary (2024-06-01 00:00:00 UTC)
    let hour_ns: u64 = 3_600_000_000_000;
    let sec_ns: u64 = 1_000_000_000;

    let mut seed_counter = 1u128;
    let mut span_num = 1u8;
    for target_shard in 0..3u32 {
        // Two traces per shard: one fast (3 spans, 201/202/203 ms, 20s apart) and one slow
        // (2 spans, 1501/1502 ms, 35s apart).
        let mut next_trace = || loop {
            let cand = format!(
                "{:032x}",
                0x7f00_0000_0000_0000_0000_0000_0000_0000u128 + seed_counter
            );
            seed_counter += 1;
            if ring.route(&canonical_shard_key(&cand)).unwrap().shard_id == target_shard {
                return cand;
            }
        };

        let fast_tid = next_trace();
        for (i, dur_ms) in [201u64, 202, 203].iter().enumerate() {
            let start_ns = base_ts + u64::from(target_shard) * hour_ns + (i as u64) * 10 * sec_ns;
            let mut sp = seed_span(&fast_tid, span_num, if i == 2 { "m1b" } else { "m1" }, start_ns, *dur_ms);
            // Bucket total_tokens % 10 == 3 (sum across spans in bucket has sum % 10 != 3).
            sp.input_tokens = 10 + u64::from(target_shard) * 10;
            sp.output_tokens = 3;
            sp.cost_usd = 0.0125 * (i as f64 + 1.0) + f64::from(target_shard) * 0.005;
            shard_dbs[target_shard as usize]
                .ingest_spans(vec![sp.clone()])
                .unwrap();
            gt_db.ingest_spans(vec![sp]).unwrap();
            span_num += 1;
        }

        let slow_tid = next_trace();
        for (i, dur_ms) in [1501u64, 1502].iter().enumerate() {
            let start_ns =
                base_ts + u64::from(target_shard) * hour_ns + (100 + (i as u64) * 35) * sec_ns;
            let mut sp = seed_span(&slow_tid, span_num, "m2", start_ns, *dur_ms);
            // Bucket total_tokens % 10 == 7 (sum across 6 spans = 6*27 = 162 -> 162 % 10 == 2 != 7).
            sp.input_tokens = 20 + u64::from(target_shard) * 10;
            sp.output_tokens = 7;
            sp.cost_usd = 0.04 * (i as f64 + 1.0) + f64::from(target_shard) * 0.01;
            shard_dbs[target_shard as usize]
                .ingest_spans(vec![sp.clone()])
                .unwrap();
            gt_db.ingest_spans(vec![sp]).unwrap();
            span_num += 1;
        }
    }

    let assert_matches_gt = |sql: &str| {
        let gt = gt_db
            .query(sql)
            .unwrap_or_else(|e| panic!("single-node failed for `{sql}`: {e}"));
        let (st, body) = post_sql_json(&coord_addr, sql);
        assert_eq!(st, 200, "coordinator HTTP {st} for `{sql}`: {body}");
        let (_, rows) = parse_cols_and_rows(&body);
        assert_eq!(
            rows, gt.rows,
            "coordinator mismatch vs single-node for `{sql}`"
        );
        rows
    };

    // 1. CASE key reusing column name `sum(latency_ms) AS latency_ms` — GROUP BY expr, alias, 1:
    let r_case_expr = assert_matches_gt(
        "SELECT CASE WHEN latency_ms > 1000 THEN 'slow' ELSE 'fast' END AS bucket,          sum(latency_ms) AS latency_ms FROM spans          GROUP BY CASE WHEN latency_ms > 1000 THEN 'slow' ELSE 'fast' END ORDER BY bucket",
    );
    assert_eq!(r_case_expr.len(), 2, "must keep both fast and slow buckets");
    assert_eq!(r_case_expr[0][0], JsonValue::String("fast".into()));
    assert!(
        r_case_expr[0][1].as_f64().unwrap() > 1000.0,
        "fast group sum must exceed 1000 to verify base-column evaluation: {r_case_expr:?}"
    );
    assert_eq!(r_case_expr[1][0], JsonValue::String("slow".into()));

    assert_matches_gt(
        "SELECT CASE WHEN latency_ms > 1000 THEN 'slow' ELSE 'fast' END AS bucket,          sum(latency_ms) AS latency_ms FROM spans GROUP BY bucket ORDER BY bucket",
    );
    assert_matches_gt(
        "SELECT CASE WHEN latency_ms > 1000 THEN 'slow' ELSE 'fast' END AS bucket,          sum(latency_ms) AS latency_ms FROM spans GROUP BY 1 ORDER BY bucket",
    );

    // 2. `latency_ms % 10 AS d` beside `sum(latency_ms) AS latency_ms`:
    let r_mod = assert_matches_gt(
        "SELECT latency_ms % 10 AS d, sum(latency_ms) AS latency_ms          FROM spans GROUP BY d ORDER BY d",
    );
    assert_eq!(r_mod.len(), 3, "expected 3 modulo buckets (1, 2, 3): {r_mod:?}");
    assert_matches_gt(
        "SELECT latency_ms % 10 AS d, sum(latency_ms) AS latency_ms          FROM spans GROUP BY 1 ORDER BY d",
    );

    // 3. `toStartOfHour(start_ns) AS hour` beside `min(start_ns) AS start_ns`:
    let r_hour = assert_matches_gt(
        "SELECT toStartOfHour(start_ns) AS hour, min(start_ns) AS start_ns, count(*) AS n          FROM spans GROUP BY hour ORDER BY hour",
    );
    assert_eq!(r_hour.len(), 3, "expected 3 distinct hours: {r_hour:?}");

    // 4. `GROUP BY trace_id` with `dateDiff('second', t0, t1)` — both WITH and WITHOUT LIMIT:
    let r_tid_lim = assert_matches_gt(
        "SELECT trace_id, min(start_ns) AS t0, max(end_ns) AS t1,          dateDiff('second', t0, t1) AS secs          FROM spans GROUP BY trace_id ORDER BY t0 DESC LIMIT 20",
    );
    assert_eq!(r_tid_lim.len(), 6, "expected 6 traces with LIMIT 20");
    assert!(
        r_tid_lim.iter().all(|r| r[3].as_i64().is_some_and(|s| s >= 20)),
        "each multi-span trace must report >= 20s duration: {r_tid_lim:?}"
    );

    let r_tid_nolim = assert_matches_gt(
        "SELECT trace_id, min(start_ns) AS t0, max(end_ns) AS t1,          dateDiff('second', t0, t1) AS secs          FROM spans GROUP BY trace_id ORDER BY t0 DESC",
    );
    assert_eq!(r_tid_nolim, r_tid_lim);

    // 5. Direct GROUP BY trace_id with avg/uniq/p95 and alias arithmetic, with & without LIMIT:
    let r_tid_avg = assert_matches_gt(
        "SELECT trace_id, avg(latency_ms) AS a, a / 1000 AS secs          FROM spans GROUP BY trace_id ORDER BY trace_id",
    );
    assert_eq!(r_tid_avg.len(), 6);
    assert!(
        r_tid_avg.iter().all(|r| r[2].as_f64().is_some_and(|v| v > 0.0)),
        "a / 1000 must be non-NULL positive seconds for every trace: {r_tid_avg:?}"
    );

    let r_tid_stats_nolim = assert_matches_gt(
        "SELECT trace_id, avg(latency_ms) AS a, uniq(model) AS u, p95(latency_ms) AS p          FROM spans GROUP BY trace_id ORDER BY p DESC, trace_id ASC",
    );
    assert_eq!(r_tid_stats_nolim.len(), 6);
    let r_tid_stats_lim = assert_matches_gt(
        "SELECT trace_id, avg(latency_ms) AS a, uniq(model) AS u, p95(latency_ms) AS p          FROM spans GROUP BY trace_id ORDER BY p DESC, trace_id ASC LIMIT 4",
    );
    assert_eq!(r_tid_stats_lim.len(), 4);
    assert_eq!(r_tid_stats_lim.as_slice(), &r_tid_stats_nolim[..4]);

    // 6. Aliased `model AS trace_id` must NOT use the trace_id direct path; shards must merge:
    let r_model_as_tid = assert_matches_gt(
        "SELECT model AS trace_id, count(*) AS cnt FROM spans GROUP BY trace_id ORDER BY trace_id",
    );
    assert_eq!(
        r_model_as_tid.len(),
        3,
        "model AS trace_id must merge across all 3 shards into 3 models: {r_model_as_tid:?}"
    );

    // 7. GROUP BY key subexpressions win over later aggregate aliases of the same column name:
    let r_tok_key = assert_matches_gt(
        "SELECT total_tokens % 10 AS d, sum(total_tokens) AS total_tokens,          toString(total_tokens % 10) AS ds FROM spans GROUP BY d ORDER BY d",
    );
    assert_eq!(r_tok_key.len(), 2);
    assert_eq!(r_tok_key[0][0], JsonValue::Int(3));
    assert_eq!(r_tok_key[0][2], JsonValue::String("3".into()));
    assert_eq!(r_tok_key[1][0], JsonValue::Int(7));
    assert_eq!(r_tok_key[1][2], JsonValue::String("7".into()));

    let r_fmt_hour = assert_matches_gt(
        "SELECT toStartOfHour(start_ns) AS hour, min(start_ns) AS start_ns,          formatDateTime(toStartOfHour(start_ns), '%H:00') AS h          FROM spans GROUP BY hour ORDER BY hour",
    );
    assert_eq!(r_fmt_hour.len(), 3);

    // 8. Total standing BEFORE a GROUP BY key with the same column name (with Dremel avg):
    let r_agg_before_key = assert_matches_gt(
        "SELECT min(start_ns) AS start_ns, toStartOfHour(start_ns) AS hour,          formatDateTime(toStartOfHour(start_ns), '%H:00') AS h, avg(latency_ms) AS avg_lat          FROM spans GROUP BY hour ORDER BY hour",
    );
    assert_eq!(r_agg_before_key.len(), 3);

    // 9. Lambda parameter shadowing an earlier aggregate alias (`n -> n * 2` beside `count(*) AS n`):
    let r_lambda = assert_matches_gt(
        "SELECT model, count(*) AS n, arrayMap(n -> n * 2, [1, 2]) AS arr          FROM spans GROUP BY model ORDER BY model",
    );
    assert_eq!(r_lambda.len(), 3);
    assert_eq!(
        r_lambda[0][2],
        JsonValue::Array(vec![JsonValue::Int(2), JsonValue::Int(4)])
    );

    // 10. Non-agg redefinition clears an earlier aggregate alias:
    let r_redef = assert_matches_gt(
        "SELECT model, count(*) AS x, x * 2 AS d, 1 AS x, d + x AS both          FROM spans GROUP BY model ORDER BY model",
    );
    assert_eq!(r_redef.len(), 3);

    // 11. `sum(cost_usd) AS cost_usd, cost_usd * 1000 AS milli` with GROUP BY model, and quoted alias:
    let r_cost_milli = assert_matches_gt(
        "SELECT model, sum(cost_usd) AS cost_usd, cost_usd * 1000 AS milli          FROM spans GROUP BY model ORDER BY model",
    );
    assert_eq!(r_cost_milli.len(), 3);
    assert!(
        r_cost_milli.iter().all(|r| r[2].as_f64().is_some_and(|v| v > 0.0)),
        "milli must equal sum(cost_usd) * 1000: {r_cost_milli:?}"
    );

    let q_quoted_alias =
        r#"SELECT model, sum(cost_usd) AS "total cost", avg(latency_ms) AS avg_lat FROM spans GROUP BY model ORDER BY model"#;
    let gt_quoted = gt_db.query(q_quoted_alias).unwrap();
    let (st_q, body_q) = post_sql_json(&coord_addr, q_quoted_alias);
    assert_eq!(st_q, 200, "quoted alias HTTP {st_q}: {body_q}");
    let (cols_q, rows_q) = parse_cols_and_rows(&body_q);
    assert_eq!(cols_q, gt_quoted.columns);
    assert_eq!(cols_q[1], "total cost");
    assert_eq!(rows_q, gt_quoted.rows);

    assert_matches_gt(
        r#"SELECT model, sum(cost_usd) AS "total cost", "total cost" * 1000 AS milli FROM spans GROUP BY model ORDER BY model"#,
    );

    // 12. 25-step transitive aggregate-alias chains with HAVING (both `+ 1` and `round(a * 1.01 + 1, 4)`):
    let mut chain_items = vec!["count(*) AS a0".to_string()];
    for i in 1..=25 {
        chain_items.push(format!("a{} + 1 AS a{i}", i - 1));
    }
    let q_deep = format!("SELECT {} FROM spans HAVING a25 > 0", chain_items.join(", "));
    let r_deep = assert_matches_gt(&q_deep);
    assert_eq!(r_deep.len(), 1);
    assert_eq!(r_deep[0][0], JsonValue::Int(15));
    assert_eq!(
        r_deep[0][25],
        JsonValue::Int(40),
        "25-step alias chain with HAVING must evaluate to 15 + 25 = 40"
    );

    let q_deep_empty = format!(
        "SELECT {} FROM spans HAVING a25 > 1000",
        chain_items.join(", ")
    );
    let r_deep_empty = assert_matches_gt(&q_deep_empty);
    assert!(r_deep_empty.is_empty());

    let mut round_items = vec!["model".to_string(), "count(*) AS a0".to_string()];
    for i in 1..=25 {
        round_items.push(format!("round(a{} * 1.01 + 1, 4) AS a{i}", i - 1));
    }
    let q_round_having = format!(
        "SELECT {} FROM spans GROUP BY model HAVING a25 > 0 ORDER BY model",
        round_items.join(", ")
    );
    let r_round_having = assert_matches_gt(&q_round_having);
    assert_eq!(
        r_round_having.len(),
        3,
        "25-step round() chain with HAVING must return all 3 models"
    );

    let mut round_ungrouped = vec!["count(*) AS a0".to_string()];
    for i in 1..=25 {
        round_ungrouped.push(format!("round(a{} * 1.01 + 1, 4) AS a{i}", i - 1));
    }
    let q_round_ungrouped = format!(
        "SELECT {} FROM spans HAVING a25 > 0",
        round_ungrouped.join(", ")
    );
    let r_round_ungrouped = assert_matches_gt(&q_round_ungrouped);
    assert_eq!(r_round_ungrouped.len(), 1);

    coord.stop();
    for srv in shard_srvs {
        srv.stop();
    }
    drop(shard_dbs);
    drop(gt_db);
    let _ = std::fs::remove_dir_all(&base);
}
#[test]
fn coord_trace_colocation_stored_col_window_totypename_and_flight_parity() {
    let base = temp_dir("3shard_r2_parity");
    let gt_db = TrajectDb::open(DbConfig::new(base.join("single"))).unwrap();

    let mut shard_dbs = Vec::new();
    let mut shard_srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..3u32 {
        let db = TrajectDb::open(DbConfig::new(base.join(format!("s{sid}")))).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        shard_dbs.push(db);
        shard_srvs.push(srv);
    }
    let spec = spec_parts.join(",");
    let ring = parse_shard_spec(&spec).unwrap();
    let coord = spawn_coordinator_with_config(ring.clone(), CoordinatorConfig::new("127.0.0.1:0"))
        .unwrap();
    let coord_addr = coord.addr.clone();

    let exec_all = |sql: &str| {
        gt_db
            .query(sql)
            .unwrap_or_else(|e| panic!("gt_db failed for `{sql}`: {e}"));
        for (sid, db) in shard_dbs.iter().enumerate() {
            db.query(sql)
                .unwrap_or_else(|e| panic!("shard {sid} failed for `{sql}`: {e}"));
        }
    };

    // 1. Seed spans and matching scores on every shard (2 traces per shard, 2 spans + 2 scores each).
    let base_ts: u64 = 1_717_200_000_000_000_000; // 2024-06-01 00:00:00 UTC
    let hour_ns: u64 = 3_600_000_000_000;
    let mut seed_counter = 1u128;
    let mut span_num = 1u8;
    let mut trace_hexes: Vec<(u32, String)> = Vec::new();

    for target_shard in 0..3u32 {
        for t_idx in 0..2u64 {
            let trace_hex = loop {
                let cand = format!(
                    "{:032x}",
                    0x8a00_0000_0000_0000_0000_0000_0000_0000u128 + seed_counter
                );
                seed_counter += 1;
                if ring.route(&canonical_shard_key(&cand)).unwrap().shard_id == target_shard {
                    break cand;
                }
            };
            trace_hexes.push((target_shard, trace_hex.clone()));

            for s_idx in 0..2u64 {
                let start_ns = base_ts
                    + (u64::from(target_shard) * 2 + t_idx) * hour_ns
                    + s_idx * 15_000_000_000;
                let sp = seed_span(
                    &trace_hex,
                    span_num,
                    if t_idx == 0 { "m1" } else { "m2" },
                    start_ns,
                    100 + u64::from(target_shard) * 50 + s_idx * 25,
                );
                shard_dbs[target_shard as usize]
                    .ingest_spans(vec![sp.clone()])
                    .unwrap();
                gt_db.ingest_spans(vec![sp]).unwrap();
                span_num += 1;
            }

            let score_insert = format!(
                "INSERT INTO scores (trace_id, name, value_num, created_ns) VALUES \
                 ('{trace_hex}', 'quality', {}, {}), \
                 ('{trace_hex}', 'safety', {}, {})",
                0.5 + f64::from(target_shard) * 0.1 + (t_idx as f64) * 0.05,
                base_ts + (u64::from(target_shard) * 2 + t_idx) * hour_ns,
                0.8 + f64::from(target_shard) * 0.05,
                base_ts + (u64::from(target_shard) * 2 + t_idx) * hour_ns + 5_000_000_000,
            );
            shard_dbs[target_shard as usize]
                .query(&score_insert)
                .unwrap();
            gt_db.query(&score_insert).unwrap();
        }
    }

    // 2. Real customer table `tracer_eval_logger` with untraceable (NULL and '') rows on every
    //    shard AND one trace split across two shards (shard 0 and shard 1).
    exec_all(
        "CREATE TABLE tracer_eval_logger (id String, trace_id Nullable(String), output_float Float64) \
         ENGINE = MergeTree ORDER BY id",
    );
    let split_tid = "0000000000000000000000000000aaaa";
    let eval_rows: &[(usize, &str)] = &[
        // Untraceable NULL and '' rows on every shard
        (0, "('e_null_0', NULL, 1.0), ('e_empty_0', '', 10.0)"),
        (1, "('e_null_1', NULL, 3.0), ('e_empty_1', '', 20.0)"),
        (2, "('e_null_2', NULL, 5.0), ('e_empty_2', '', 30.0)"),
        // One trace split across shard 0 and shard 1 (simulating shard addition)
        (0, "('e_split_0a', '0000000000000000000000000000aaaa', 2.0), ('e_split_0b', '0000000000000000000000000000aaaa', 4.0)"),
        (1, "('e_split_1a', '0000000000000000000000000000aaaa', 6.0)"),
        // Normal per-shard traces
        (0, "('e_t0', '00000000000000000000000000000001', 7.5)"),
        (2, "('e_t2', '00000000000000000000000000000002', 9.5)"),
    ];
    for &(sid, vals) in eval_rows {
        let ins = format!("INSERT INTO tracer_eval_logger (id, trace_id, output_float) VALUES {vals}");
        shard_dbs[sid].query(&ins).unwrap();
        gt_db.query(&ins).unwrap();
    }

    // 3. Non-default database `analytics.traces` with a trace split across shard 0 and shard 2.
    exec_all("CREATE DATABASE analytics");
    exec_all(
        "CREATE TABLE analytics.traces (id String, trace_id String, latency_ms Float64) \
         ENGINE = MergeTree ORDER BY id",
    );
    let analytics_rows: &[(usize, &str)] = &[
        (0, "('a0', 'split_analytics_trace', 100.0)"),
        (2, "('a2', 'split_analytics_trace', 300.0)"),
        (1, "('a1', 'single_analytics_trace', 50.0)"),
    ];
    for &(sid, vals) in analytics_rows {
        let ins = format!("INSERT INTO analytics.traces (id, trace_id, latency_ms) VALUES {vals}");
        shard_dbs[sid].query(&ins).unwrap();
        gt_db.query(&ins).unwrap();
    }

    // 4. Customer table with `trace_id` (each trace colocated on its routed shard) for Correction 2
    //    and a 3-column table for ARRAY JOIN / column-alias list shadowing tests.
    exec_all(
        "CREATE TABLE custom_trace_events (id String, trace_id String, end_ns Int64, latency_ms Float64) \
         ENGINE = MergeTree ORDER BY id",
    );
    for (idx, (sid, tid)) in trace_hexes.iter().enumerate() {
        let e1 = base_ts + (idx as u64 + 1) * hour_ns;
        let e2 = e1 + 30_000_000_000;
        let ins = format!(
            "INSERT INTO custom_trace_events (id, trace_id, end_ns, latency_ms) VALUES \
             ('c{idx}a', '{tid}', {e1}, {}), ('c{idx}b', '{tid}', {e2}, {})",
            10.0 + (idx as f64) * 5.0,
            20.0 + (idx as f64) * 5.0
        );
        shard_dbs[*sid as usize].query(&ins).unwrap();
        gt_db.query(&ins).unwrap();
    }

    exec_all(
        "CREATE TABLE shadow_events (id String, orig_tid String, grp_key String, tags Array(String)) \
         ENGINE = MergeTree ORDER BY id",
    );
    for (sid, db) in shard_dbs.iter().enumerate() {
        let ins = format!(
            "INSERT INTO shadow_events (id, orig_tid, grp_key, tags) VALUES \
             ('sh{sid}', 'tid_{sid}', 'shared_grp', ['shared_tag', 'only_{sid}'])"
        );
        db.query(&ins).unwrap();
        gt_db.query(&ins).unwrap();
    }

    let assert_matches_gt = |sql: &str| -> (Vec<String>, Vec<Vec<JsonValue>>) {
        let gt = gt_db
            .query(sql)
            .unwrap_or_else(|e| panic!("single-node failed for `{sql}`: {e}"));
        let (st, body) = post_sql_json(&coord_addr, sql);
        assert_eq!(st, 200, "coordinator HTTP {st} for `{sql}`: {body}");
        let (cols, rows) = parse_cols_and_rows(&body);
        assert_eq!(
            rows, gt.rows,
            "coordinator mismatch vs single-node for `{sql}`"
        );
        (cols, rows)
    };

    // --- Correction 1 tests (3 shards vs 1 server, with and without LIMIT) ---

    // 1a. `toString(trace_id) AS trace_id ... GROUP BY trace_id` (with and without LIMIT).
    for lim in ["", " LIMIT 20"] {
        let sql = format!(
            "SELECT toString(trace_id) AS trace_id, min(start_ns) AS t0, max(end_ns) AS t1, \
             dateDiff('second', t0, t1) AS secs FROM spans GROUP BY trace_id ORDER BY t0 DESC{lim}"
        );
        let (_, rows) = assert_matches_gt(&sql);
        assert_eq!(rows.len(), 6, "expected 6 traces for `{sql}`");
    }

    // 1b. Real customer table `tracer_eval_logger` with NULL, '', and split trace across shards.
    let (_, eval_res) = assert_matches_gt(
        "SELECT trace_id, count(*) AS cnt, avg(output_float) AS avg_out \
         FROM tracer_eval_logger GROUP BY trace_id ORDER BY trace_id",
    );
    assert_eq!(
        eval_res.len(),
        5,
        "tracer_eval_logger must merge NULL, '', split trace, and 2 normal traces into 5 rows: {eval_res:?}"
    );
    let split_rows: Vec<&Vec<JsonValue>> = eval_res
        .iter()
        .filter(|r| r[0].as_str() == Some(split_tid))
        .collect();
    assert_eq!(
        split_rows.len(),
        1,
        "split trace must appear once (merged across shard 0 and shard 1): {eval_res:?}"
    );
    assert_eq!(split_rows[0][1], JsonValue::Int(3));
    assert!((split_rows[0][2].as_f64().unwrap() - 4.0).abs() < 1e-6);

    // 1c. Non-default DB `analytics.traces` without LIMIT must merge split trace across shards.
    let (_, analytics_res) = assert_matches_gt(
        "SELECT trace_id, count(*) AS cnt, avg(latency_ms) AS a \
         FROM analytics.traces GROUP BY trace_id ORDER BY trace_id",
    );
    assert_eq!(analytics_res.len(), 2, "analytics.traces must merge split trace: {analytics_res:?}");

    // 1d. ARRAY JOIN and column-list alias shadowing `trace_id` (with and without LIMIT).
    for lim in ["", " LIMIT 10"] {
        let q_aj_spans = format!(
            "SELECT trace_id, count(*) AS cnt FROM spans ARRAY JOIN ['shared_tag'] AS trace_id \
             GROUP BY trace_id ORDER BY trace_id{lim}"
        );
        let (_, r_aj_spans) = assert_matches_gt(&q_aj_spans);
        assert_eq!(r_aj_spans.len(), 1);
        assert_eq!(r_aj_spans[0][1], JsonValue::Int(12));

        let q_aj_tbl = format!(
            "SELECT trace_id, count(*) AS cnt FROM shadow_events ARRAY JOIN tags AS trace_id \
             GROUP BY trace_id ORDER BY trace_id{lim}"
        );
        let (_, r_aj_tbl) = assert_matches_gt(&q_aj_tbl);
        let shared = r_aj_tbl
            .iter()
            .find(|r| r[0].as_str() == Some("shared_tag"))
            .expect("shared_tag row");
        assert_eq!(shared[1], JsonValue::Int(3));

        let q_col_list = format!(
            "SELECT trace_id, count(*) AS cnt FROM shadow_events AS s(id, orig_tid, trace_id, tags) \
             GROUP BY trace_id ORDER BY trace_id{lim}"
        );
        let (_, r_col_list) = assert_matches_gt(&q_col_list);
        assert_eq!(r_col_list.len(), 1);
        assert_eq!(r_col_list[0][0], JsonValue::String("shared_grp".into()));
        assert_eq!(r_col_list[0][1], JsonValue::Int(3));
    }

    // 1e. Window functions in IN, NOT IN, and lambdas -> HTTP 400 (with and without LIMIT).
    for sql_win in [
        "SELECT trace_id, row_number() OVER (ORDER BY trace_id) IN (1, 2, 3) AS top3 FROM spans GROUP BY trace_id",
        "SELECT trace_id, row_number() OVER (ORDER BY trace_id) IN (1, 2, 3) AS top3 FROM spans GROUP BY trace_id LIMIT 20",
        "SELECT trace_id, row_number() OVER (ORDER BY trace_id) NOT IN (1, 2, 3) AS rest FROM spans GROUP BY trace_id",
        "SELECT trace_id, row_number() OVER (ORDER BY trace_id) NOT IN (1, 2, 3) AS rest FROM spans GROUP BY trace_id LIMIT 20",
        "SELECT trace_id, arrayMap(x -> row_number() OVER (ORDER BY trace_id) + x, [1, 2]) AS arr FROM spans GROUP BY trace_id LIMIT 20",
        "SELECT trace_id FROM spans WHERE row_number() OVER (ORDER BY trace_id) IN (1, 2, 3)",
    ] {
        let (st, body) = post_sql_json(&coord_addr, sql_win);
        assert_eq!(
            st, 400,
            "window query must return HTTP 400 for `{sql_win}`: {body}"
        );
    }

    // --- Correction 2 tests (`toDateTime(e)` with LIMIT BY, custom table, and spans JOIN scores) ---
    for lim in ["", " LIMIT 20"] {
        // spans with LIMIT BY (both simple-agg and Dremel with avg)
        assert_matches_gt(&format!(
            "SELECT trace_id, max(end_ns) AS e, toDateTime(e) AS t \
             FROM spans GROUP BY trace_id ORDER BY trace_id LIMIT 1 BY trace_id{lim}"
        ));
        assert_matches_gt(&format!(
            "SELECT trace_id, max(end_ns) AS e, toDateTime(e) AS t, avg(latency_ms) AS a \
             FROM spans GROUP BY trace_id ORDER BY trace_id LIMIT 1 BY trace_id{lim}"
        ));

        // customer table with trace_id (plain, toString, CAST, with & without LIMIT BY / avg)
        assert_matches_gt(&format!(
            "SELECT trace_id, max(end_ns) AS e, toDateTime(e) AS t \
             FROM custom_trace_events GROUP BY trace_id ORDER BY trace_id{lim}"
        ));
        assert_matches_gt(&format!(
            "SELECT trace_id, max(end_ns) AS e, toDateTime(e) AS t \
             FROM custom_trace_events GROUP BY trace_id ORDER BY trace_id LIMIT 1 BY trace_id{lim}"
        ));
        assert_matches_gt(&format!(
            "SELECT toString(trace_id) AS trace_id, max(end_ns) AS e, toDateTime(e) AS t, avg(latency_ms) AS a \
             FROM custom_trace_events GROUP BY trace_id ORDER BY trace_id LIMIT 1 BY trace_id{lim}"
        ));
        assert_matches_gt(&format!(
            "SELECT CAST(trace_id AS String) AS tid, max(end_ns) AS e, toDateTime(e) AS t \
             FROM custom_trace_events GROUP BY tid ORDER BY tid{lim}"
        ));

        // spans JOIN scores on trace_id (with & without LIMIT BY and avg)
        assert_matches_gt(&format!(
            "SELECT s.trace_id, max(s.end_ns) AS e, toDateTime(e) AS t \
             FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id \
             GROUP BY s.trace_id ORDER BY s.trace_id{lim}"
        ));
        assert_matches_gt(&format!(
            "SELECT s.trace_id, max(s.end_ns) AS e, toDateTime(e) AS t \
             FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id \
             GROUP BY s.trace_id ORDER BY s.trace_id LIMIT 1 BY s.trace_id{lim}"
        ));
        assert_matches_gt(&format!(
            "SELECT s.trace_id, max(s.end_ns) AS e, toDateTime(e) AS t, avg(sc.value_num) AS a \
             FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id \
             GROUP BY s.trace_id ORDER BY s.trace_id LIMIT 1 BY s.trace_id{lim}"
        ));

        // Negative control: group can span multiple shards -> HTTP 400
        let sql_bad = format!(
            "SELECT model, max(end_ns) AS e, toDateTime(e) AS t FROM spans GROUP BY model{lim}"
        );
        let (st_bad, body_bad) = post_sql_json(&coord_addr, &sql_bad);
        assert_eq!(
            st_bad, 400,
            "non-trace group with unsupported alias scalar must return 400 for `{sql_bad}`: {body_bad}"
        );
    }

    // --- Correction 3 tests (`min(start_ns) AS start_ns, toHour(start_ns) AS h`) ---
    for lim in ["", " LIMIT 20"] {
        let (_, r_c3) = assert_matches_gt(&format!(
            "SELECT toStartOfHour(start_ns) AS hour, min(start_ns) AS start_ns, toHour(start_ns) AS h \
             FROM spans GROUP BY hour ORDER BY hour{lim}"
        ));
        assert_eq!(r_c3.len(), 6);

        let (_, r_c3_dremel) = assert_matches_gt(&format!(
            "SELECT toStartOfHour(start_ns) AS hour, min(start_ns) AS start_ns, toHour(start_ns) AS h, \
             avg(latency_ms) AS a FROM spans GROUP BY hour ORDER BY hour{lim}"
        ));
        assert_eq!(r_c3_dremel.len(), 6);
    }

    // --- Join Rule 5: `toTypeName(now())`, `toTypeName(today())`, `toTypeName(yesterday())` ---
    for lim in ["", " LIMIT 1"] {
        assert_matches_gt(&format!(
            "SELECT toTypeName(now()) AS t_now, toTypeName(today()) AS t_today, \
             toTypeName(yesterday()) AS t_yest FROM spans{lim}"
        ));
    }
    let gt_mixed_tt = gt_db
        .query("SELECT now() AS ts, toTypeName(now()) AS t_now, toTypeName(today()) AS t_today, toTypeName(yesterday()) AS t_yest FROM spans LIMIT 1")
        .unwrap();
    let (st_mtt, body_mtt) = post_sql_json(
        &coord_addr,
        "SELECT now() AS ts, toTypeName(now()) AS t_now, toTypeName(today()) AS t_today, toTypeName(yesterday()) AS t_yest FROM spans LIMIT 1",
    );
    assert_eq!(st_mtt, 200, "mixed toTypeName HTTP {st_mtt}: {body_mtt}");
    let (_, rows_mtt) = parse_cols_and_rows(&body_mtt);
    assert_eq!(rows_mtt.len(), 1);
    assert!(rows_mtt[0][0].as_i64().is_some_and(|v| v > base_ts as i64));
    assert_eq!(rows_mtt[0][1..], gt_mixed_tt.rows[0][1..]);

    // --- Small Item 3: Arrow/Flight path restores folded `now('UTC')` column name ---
    for sql_flight in [
        "SELECT span_id, now('UTC') FROM spans",
        "SELECT span_id, now64(3, 'UTC') FROM spans",
    ] {
        let gt_flight = gt_db.query(sql_flight).unwrap();
        let req_body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql_flight.to_string()).to_canonical_string()
        );
        let (fst, fbytes) = post_raw(
            &coord_addr,
            "/api/v1/flight/query",
            req_body.as_bytes(),
            "application/json",
        );
        assert_eq!(
            fst,
            200,
            "Arrow flight failed ({fst}) for `{sql_flight}`: {}",
            String::from_utf8_lossy(&fbytes)
        );
        let (fcols, frows) = decode_arrow_ipc_to_rows(&fbytes).expect("decode Arrow IPC");
        assert_eq!(frows.len(), 12, "Arrow flight must return all 12 spans");
        assert_eq!(
            fcols, gt_flight.columns,
            "Arrow flight must restore folded clock column name for `{sql_flight}`"
        );
        let uniq_ts: HashSet<i64> = frows.iter().filter_map(|r| r[1].as_i64()).collect();
        assert_eq!(
            uniq_ts.len(),
            1,
            "Arrow flight must freeze clock across all 3 shards for `{sql_flight}`, got {uniq_ts:?}"
        );
    }

    coord.stop();
    for srv in shard_srvs {
        srv.stop();
    }
    drop(shard_dbs);
    drop(gt_db);
    let _ = std::fs::remove_dir_all(&base);
}
