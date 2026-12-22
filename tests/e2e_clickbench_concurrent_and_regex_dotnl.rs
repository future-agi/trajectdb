//! End-to-end regression tests for concurrent analytical query throughput/reliability
//! and ClickHouse-dialect regex `dot_nl` (`REGEXP_REPLACE`, `match`, `REGEXP`, `extract*`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{ApplyLevelScope, LEVEL_CLICKHOUSE_REGEX_DOT_NL};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::TraceId;
use trajectdb::model::span::Span;
use trajectdb::query::morsel::ScopedWorkerPool;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::storage::custom_tables::{
    ct_heavy_scan_gate_acquisitions, ct_heavy_scan_gate_waits, q28_radix_execution_count,
};
use trajectdb::{DbConfig, SpanId, TrajectDb};

fn make_temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_cb_conc_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create temp dir");
    p
}

struct SimpleHttpResp {
    status: u16,
    body: String,
}

fn read_http_response(reader: &mut BufReader<TcpStream>) -> SimpleHttpResp {
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .expect("read HTTP status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("invalid HTTP status line: {status_line:?}"));

    let mut content_len = 0usize;
    let mut is_chunked = false;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read HTTP header");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_len = val.parse().unwrap_or(0);
            } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    let body = if is_chunked {
        let mut out = Vec::new();
        loop {
            let mut sz_line = String::new();
            reader.read_line(&mut sz_line).expect("read chunk size");
            let sz = usize::from_str_radix(
                sz_line.trim().split(';').next().unwrap_or("0").trim(),
                16,
            )
            .unwrap_or(0);
            if sz == 0 {
                let mut tail = String::new();
                let _ = reader.read_line(&mut tail);
                break;
            }
            let mut chunk = vec![0u8; sz];
            reader.read_exact(&mut chunk).expect("read chunk body");
            out.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
        String::from_utf8_lossy(&out).into_owned()
    } else {
        let mut buf = vec![0u8; content_len];
        reader.read_exact(&mut buf).expect("read HTTP body");
        String::from_utf8_lossy(&buf).into_owned()
    };

    SimpleHttpResp { status, body }
}

fn send_http(
    reader: &mut BufReader<TcpStream>,
    method: &str,
    path: &str,
    host: &str,
    content_type: &str,
    body: &str,
    keep_alive: bool,
) -> SimpleHttpResp {
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: {conn_hdr}\r\n\r\n\
         {body}",
        body.len()
    );
    reader
        .get_mut()
        .write_all(req.as_bytes())
        .expect("write HTTP request");
    reader.get_mut().flush().expect("flush HTTP request");
    read_http_response(reader)
}

fn post_ch_sql(addr: &str, sql: &str) -> SimpleHttpResp {
    let stream = TcpStream::connect(addr).expect("connect CH HTTP");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    send_http(&mut reader, "POST", "/", addr, "text/plain", sql, false)
}

#[test]
fn clickbench_q28_dot_nl_parity_clickhouse_vs_standard_memtable_and_ctseg() {
    let dir = make_temp_dir("q28_dotnl");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");

    db.query(
        "CREATE TABLE hits (
            WatchID Int64,
            CounterID Int64,
            Referer String
        ) ENGINE = MergeTree()
        ORDER BY (CounterID, WatchID)",
    )
    .expect("create hits table");

    // Seed 4 flushed .ctseg segments so the multi-segment Q28 radix path executes,
    // including rows with embedded `\n` in the URL path after `/`.
    let mut next_id: i64 = 1;
    let mut svpressa_clean_flushed = 0i64;
    let mut svpressa_nl_flushed = 0i64;
    for seg in 0..4 {
        let mut rows = Vec::new();
        for i in 0..40 {
            let referer = if i < 15 {
                svpressa_clean_flushed += 1;
                format!("http://svpressa.ru/society/article/{seg}/{i}/")
            } else if i < 20 {
                svpressa_nl_flushed += 1;
                format!("https://www.svpressa.ru/long_path_with_newline_segment_{seg}_{i}\nextra_line=1")
            } else if i < 30 {
                format!("https://www.example.org/page/{seg}/{i}")
            } else {
                String::new()
            };
            rows.push(format!("({next_id}, {}, '{}')", seg + 1, referer));
            next_id += 1;
        }
        let insert_sql = format!("INSERT INTO hits (WatchID, CounterID, Referer) VALUES {}", rows.join(", "));
        db.query(&insert_sql).expect("insert segment batch");
        db.custom_tables().flush_table("hits").expect("flush hits segment");
    }

    // Q28 query over flushed .ctseg segments ONLY (exercises multi-segment Q28 radix path).
    // ClickHouse dialect uses backslash escaping inside single-quoted string literals (`\\.` -> `\.`, `\\1` -> `\1`).
    let q28_ch_sql = "SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\\\.)?([^/]+)/.*$', '\\\\1') AS k, \
                      AVG(length(Referer)) AS l, COUNT(*) AS c, MIN(Referer) AS m \
                      FROM hits WHERE Referer <> '' GROUP BY k HAVING COUNT(*) > 10 ORDER BY k ASC";
    // Standard SQL dialect treats backslashes literally inside `'...'`.
    let q28_std_sql = "SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, \
                       AVG(length(Referer)) AS l, COUNT(*) AS c, MIN(Referer) AS m \
                       FROM hits WHERE Referer <> '' GROUP BY k HAVING COUNT(*) > 10 ORDER BY k ASC";

    let before_radix = q28_radix_execution_count();
    let ch_flushed = db
        .query_as_role_clickhouse_dialect(q28_ch_sql, None)
        .expect("ClickHouse Q28 on flushed segments");
    let after_radix = q28_radix_execution_count();
    assert!(
        after_radix > before_radix,
        "flushed 4-segment Q28 must run the multi-segment Q28 radix path ({before_radix} -> {after_radix})"
    );

    let std_flushed = db
        .query(q28_std_sql)
        .expect("Standard Q28 on flushed segments");

    let find_domain_count = |rows: &[Vec<JsonValue>], dom: &str| -> Option<i64> {
        rows.iter()
            .find(|r| r[0].as_str() == Some(dom))
            .and_then(|r| r[2].as_i64())
    };
    assert_eq!(
        find_domain_count(&ch_flushed.rows, "svpressa.ru"),
        Some(svpressa_clean_flushed + svpressa_nl_flushed),
        "ClickHouse dialect Q28 must match embedded-newline URLs (dot_nl=true): {:?}",
        ch_flushed.rows
    );
    assert_eq!(
        find_domain_count(&std_flushed.rows, "svpressa.ru"),
        Some(svpressa_clean_flushed),
        "Standard dialect Q28 must preserve dot_nl=false: {:?}",
        std_flushed.rows
    );

    // Now add unflushed memtable rows (including embedded `\n`) and verify BOTH memtable + .ctseg
    // over live ClickHouse HTTP (`POST /`) and Standard SQL!
    let mut mem_rows = Vec::new();
    let mut svpressa_clean_mem = 0i64;
    let mut svpressa_nl_mem = 0i64;
    for i in 0..10 {
        let referer = if i < 6 {
            svpressa_clean_mem += 1;
            format!("http://svpressa.ru/mem/{i}/")
        } else {
            svpressa_nl_mem += 1;
            format!("http://svpressa.ru/mem_nl/{i}\ntrailing")
        };
        mem_rows.push(format!("({next_id}, 99, '{referer}')"));
        next_id += 1;
    }
    db.query(&format!(
        "INSERT INTO hits (WatchID, CounterID, Referer) VALUES {}",
        mem_rows.join(", ")
    ))
    .expect("insert memtable rows");

    let mut http_cfg = HttpServerConfig::new("127.0.0.1:0");
    http_cfg.workers = 8;
    let srv = spawn_server_with_config(db.clone(), http_cfg).expect("spawn server");

    let ch_http_resp = post_ch_sql(&srv.addr, &format!("{q28_ch_sql} FORMAT JSONCompact"));
    assert_eq!(
        ch_http_resp.status, 200,
        "ClickHouse HTTP Q28 failed: {}",
        ch_http_resp.body
    );
    let parsed = json::parse(&ch_http_resp.body).expect("parse JSONCompact response");
    let data = parsed
        .get("data")
        .and_then(|v| match v {
            JsonValue::Array(arr) => Some(arr),
            _ => None,
        })
        .expect("data array in JSONCompact");
    let sv_http_cnt = data
        .iter()
        .find_map(|row| match row {
            JsonValue::Array(cols) if cols.first().and_then(JsonValue::as_str) == Some("svpressa.ru") => {
                cols.get(2).and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()))
            }
            _ => None,
        });
    let total_sv_all = svpressa_clean_flushed + svpressa_nl_flushed + svpressa_clean_mem + svpressa_nl_mem;
    assert_eq!(
        sv_http_cnt,
        Some(total_sv_all),
        "ClickHouse HTTP Q28 over memtable + .ctseg must include all embedded-newline rows: {}",
        ch_http_resp.body
    );

    let std_mixed = db
        .query(q28_std_sql)
        .expect("Standard Q28 over memtable + .ctseg");
    assert_eq!(
        find_domain_count(&std_mixed.rows, "svpressa.ru"),
        Some(svpressa_clean_flushed + svpressa_clean_mem),
        "Standard Q28 over memtable + .ctseg must keep dot_nl=false"
    );

    // Scalar ClickHouse regex functions (`match`, `REGEXP`, `extract`, `extractAll`, `countMatches`,
    // `REGEXP_REPLACE`) over ClickHouse HTTP vs Standard SQL.
    let scalar_ch = post_ch_sql(
        &srv.addr,
        "SELECT match('a\\nb', 'a.b'), 'a\\nb' REGEXP 'a.b', extract('a\\nb', 'a(.)b'), \
         countMatches('a\\nb', 'a.b'), \
         REGEXP_REPLACE('http://svpressa.ru/p\\nq', '^https?://(?:www\\\\.)?([^/]+)/.*$', '\\\\1') \
         FORMAT TabSeparated",
    );
    assert_eq!(scalar_ch.status, 200, "scalar CH HTTP failed: {}", scalar_ch.body);
    assert_eq!(
        scalar_ch.body, "1\t1\t\\n\t1\tsvpressa.ru\n",
        "ClickHouse HTTP scalar regex functions must use dot_nl=true"
    );

    let scalar_std = db
        .query(
            "SELECT match('a\nb', 'a.b'), 'a\nb' REGEXP 'a.b', extract('a\nb', 'a(.)b'), \
             countMatches('a\nb', 'a.b')",
        )
        .expect("Standard scalar regex");
    assert_eq!(
        scalar_std.rows[0],
        vec![
            JsonValue::Bool(false),
            JsonValue::Bool(false),
            JsonValue::String(String::new()),
            JsonValue::Int(0),
        ],
        "Standard SQL scalar regex functions must keep dot_nl=false"
    );

    // Inline (?-s) opt-out in ClickHouse dialect; Standard SQL keeps pre-change (?i)-only
    // inline flag handling and rejects extended (?s)/(?-s)/(?-i) prefixes.
    let ch_opt_out = post_ch_sql(
        &srv.addr,
        "SELECT match('a\\nb', '(?-s)a.b'), \
         REGEXP_REPLACE('http://svpressa.ru/p\\nq', '(?-s)^https?://(?:www\\\\.)?([^/]+)/.*$', '\\\\1') \
         FORMAT TabSeparated",
    );
    assert_eq!(ch_opt_out.status, 200, "CH (?-s) opt-out failed: {}", ch_opt_out.body);
    assert_eq!(
        ch_opt_out.body, "0\thttp://svpressa.ru/p\\nq\n",
        "ClickHouse inline (?-s) must disable dot_nl per pattern"
    );
    assert!(
        db.query("SELECT match('a\nb', '(?s)a.b')").is_err(),
        "Standard SQL must preserve pre-change compile error for (?s)"
    );
    assert!(
        db.query("SELECT match('abc', '(?-i)abc')").is_err(),
        "Standard SQL must preserve pre-change compile error for (?-i)"
    );

    // Persisted custom-table TTL DELETE WHERE predicates are re-parsed later without the
    // originating query dialect during compaction, catalog load, and schema checks, so
    // ClickHouse-only inline regex flags must be refused at DDL time while dialect-neutral
    // regexes remain accepted and compact cleanly from Standard SQL.
    for bad_flag in ["(?s)a.b", "(?-s)a.b", "(?is)a.b"] {
        let ddl = format!(
            "CREATE TABLE ttl_bad_flag (ts DateTime, msg String) ENGINE = MergeTree() ORDER BY ts TTL ts + INTERVAL 1 DAY DELETE WHERE msg REGEXP '{bad_flag}'"
        );
        let resp = post_ch_sql(&srv.addr, &ddl);
        assert_eq!(
            resp.status, 400,
            "ClickHouse HTTP TTL DDL with persisted inline flag `{bad_flag}` must be rejected: {}",
            resp.body
        );
    }
    let ok_ttl = post_ch_sql(
        &srv.addr,
        "CREATE TABLE ttl_ok_regex (ts DateTime, msg String) ENGINE = MergeTree() ORDER BY ts TTL ts + INTERVAL 1 DAY DELETE WHERE msg REGEXP '^tmp_[0-9]+$'",
    );
    assert_eq!(
        ok_ttl.status, 200,
        "dialect-neutral TTL regex over ClickHouse HTTP must succeed: {}",
        ok_ttl.body
    );
    db.query("INSERT INTO ttl_ok_regex (ts, msg) VALUES (1000000, 'tmp_42'), (1000000, 'keep_1')")
        .expect("insert into ttl_ok_regex");
    db.custom_tables()
        .flush_table("ttl_ok_regex")
        .expect("flush ttl_ok_regex");
    db.query("OPTIMIZE TABLE ttl_ok_regex")
        .expect("Standard SQL compaction of table with persisted TTL regex must succeed");

    // Multi-Raft apply-level gating: level 1 preserves dot_nl=false AND rejects extended inline
    // flags ((?s), (?-s), (?-i)) identically to dev/v1.12.0; level 2 adopts dot_nl=true and
    // ClickHouse inline flags.
    let apply_sql = "SELECT REGEXP_REPLACE('http://svpressa.ru/p\\nq', '^https?://(?:www\\\\.)?([^/]+)/.*$', '\\\\1')";
    let lvl1_res = {
        let _lvl = ApplyLevelScope::enter(LEVEL_CLICKHOUSE_REGEX_DOT_NL - 1);
        assert!(
            db.query_as_role_clickhouse_dialect("SELECT match('a\\nb', '(?s)a.b')", None)
                .is_err(),
            "apply level 1 must reject (?s) identically to dev/v1.12.0"
        );
        assert!(
            db.query_as_role_clickhouse_dialect("SELECT match('a\\nb', '(?-s)a.b')", None)
                .is_err(),
            "apply level 1 must reject (?-s) identically to dev/v1.12.0"
        );
        assert!(
            db.query_as_role_clickhouse_dialect("SELECT match('abc', '(?-i)abc')", None)
                .is_err(),
            "apply level 1 must reject (?-i) identically to dev/v1.12.0"
        );
        db.query_as_role_clickhouse_dialect(apply_sql, None)
            .expect("level-1 ClickHouse apply query")
    };
    assert_eq!(
        lvl1_res.rows[0][0],
        JsonValue::String("http://svpressa.ru/p\nq".into()),
        "apply level 1 must preserve pre-change dot_nl=false"
    );
    let lvl2_res = {
        let _lvl = ApplyLevelScope::enter(LEVEL_CLICKHOUSE_REGEX_DOT_NL);
        let opt_out = db
            .query_as_role_clickhouse_dialect("SELECT match('a\\nb', '(?-s)a.b')", None)
            .expect("apply level 2 must accept ClickHouse (?-s)");
        assert_eq!(opt_out.rows[0][0], JsonValue::Bool(false));
        db.query_as_role_clickhouse_dialect(apply_sql, None)
            .expect("level-2 ClickHouse apply query")
    };
    assert_eq!(
        lvl2_res.rows[0][0],
        JsonValue::String("svpressa.ru".into()),
        "apply level 2 must enable ClickHouse dot_nl=true"
    );

    // Multi-segment spans evaluation on ScopedWorkerPool helper threads: flush 4 distinct .tseg
    // segments so parallel_decode_segments_fast_rows dispatches row predicates onto pool workers,
    // and verify level-1 apply forwards dot_nl=false AND rejects (?s) on every helper thread.
    for seg in 0..4 {
        for i in 0..6 {
            let name = if i % 2 == 0 {
                format!("alpha\\nbeta_{seg}_{i}")
            } else {
                format!("alphaXbeta_{seg}_{i}")
            };
            let raw = format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","kind":"LLM","status":"OK","start_ns":{},"end_ns":{}}}"#,
                TraceId::new_random().to_hex(),
                SpanId::new_random().to_hex(),
                1_710_000_000_000_000_000i64 + (seg * 10 + i) as i64 * 1_000_000,
                1_710_000_000_500_000_000i64 + (seg * 10 + i) as i64 * 1_000_000,
            );
            let span = Span::from_json(&json::parse(&raw).expect("parse span json"))
                .expect("build span");
            db.ingest_span(span).expect("ingest span");
        }
        db.flush().expect("flush span segment");
    }
    let span_sql = "SELECT COUNT(*) FROM spans WHERE match(name, 'alpha.beta')";
    let span_lvl1 = {
        let _lvl = ApplyLevelScope::enter(LEVEL_CLICKHOUSE_REGEX_DOT_NL - 1);
        assert!(
            db.query_as_role_clickhouse_dialect(
                "SELECT COUNT(*) FROM spans WHERE match(name, '(?s)alpha.beta')",
                None,
            )
            .is_err(),
            "level-1 multi-segment span scan must reject (?s) identically to dev"
        );
        db.query_as_role_clickhouse_dialect(span_sql, None)
            .expect("level-1 multi-segment span regex query")
    };
    assert_eq!(
        span_lvl1.rows[0][0].as_i64(),
        Some(12),
        "level-1 multi-segment span scan on pool helpers must match only the 12 clean rows (dot_nl=false)"
    );
    let span_lvl2 = {
        let _lvl = ApplyLevelScope::enter(LEVEL_CLICKHOUSE_REGEX_DOT_NL);
        db.query_as_role_clickhouse_dialect(span_sql, None)
            .expect("level-2 multi-segment span regex query")
    };
    assert_eq!(
        span_lvl2.rows[0][0].as_i64(),
        Some(24),
        "level-2 multi-segment span scan on pool helpers must match all 24 rows (dot_nl=true)"
    );

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clickbench_twelve_concurrent_connections_zero_error_rate_http_and_ch_http() {
    let dir = make_temp_dir("conc_12");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");

    db.query(
        "CREATE TABLE hits (
            WatchID Int64,
            UserID Int64,
            CounterID Int64,
            EventTime Int64,
            ResolutionWidth Int64,
            MetricVal Float64,
            DecVal Decimal(18, 4),
            SearchPhrase String,
            URL String,
            Referer String
        ) ENGINE = MergeTree()
        ORDER BY (CounterID, EventTime, UserID)",
    )
    .expect("create hits");

    // 6 flushed .ctseg segments x 800 rows = 4,800 rows (multi-segment parallel paths active).
    let mut watch_id: i64 = 1;
    for seg in 0..6 {
        let mut vals = Vec::with_capacity(800);
        for i in 0..800 {
            let uid = 10_000 + ((seg * 800 + i) % 97) as i64;
            let cid = 1 + ((seg * 800 + i) % 12) as i64;
            let et = 1_372_636_800 + (seg * 800 + i) as i64 * 17;
            let rw = [1024, 1280, 1440, 1920][i % 4];
            // Non-dyadic values spanning 13 orders of magnitude so floating-point merge-order
            // drift is genuinely detected if worker count varies under concurrent load.
            let mv = [0.1_f64, 0.3_f64, 1e-7_f64, 1e6_f64, 0.7_f64][(seg * 800 + i) % 5];
            let dv = [0.1_f64, 0.3_f64, 0.7_f64, 1.3_f64, 2.9_f64][(seg * 800 + i) % 5];
            let sp = if i % 3 == 0 {
                ""
            } else if i % 3 == 1 {
                "rust analytics"
            } else {
                "google search"
            };
            let url = if i % 4 == 0 {
                format!("https://search.google.com/q?id={watch_id}")
            } else {
                format!("https://example.org/p/{watch_id}")
            };
            let referer = if i % 10 == 0 {
                format!("https://www.svpressa.ru/story/{watch_id}\nref=1")
            } else if i % 5 == 0 {
                String::new()
            } else {
                format!("http://svpressa.ru/story/{watch_id}")
            };
            vals.push(format!(
                "({watch_id}, {uid}, {cid}, {et}, {rw}, {mv}, {dv}, '{sp}', '{url}', '{referer}')"
            ));
            watch_id += 1;
        }
        db.query(&format!(
            "INSERT INTO hits (WatchID, UserID, CounterID, EventTime, ResolutionWidth, MetricVal, DecVal, SearchPhrase, URL, Referer) VALUES {}",
            vals.join(", ")
        ))
        .expect("insert hits batch");
        db.custom_tables().flush_table("hits").expect("flush segment");
    }

    // Lower the per-store heavy-scan threshold to 1,000 rows so the 4,800-row 6-segment table
    // exercises CtHeavyScanGate on every non-metadata multi-segment analytical scan.
    db.custom_tables().set_heavy_scan_min_rows(1_000);

    let mut http_cfg = HttpServerConfig::new("127.0.0.1:0");
    http_cfg.workers = 16;
    let srv = spawn_server_with_config(db.clone(), http_cfg).expect("spawn server");

    // Representative analytical workload mix across ClickHouse HTTP and REST SQL, including
    // non-dyadic Float64 and Decimal SUM/AVG queries verified under 12-connection concurrency.
    let ch_queries: [&str; 6] = [
        "SELECT COUNT(*) FROM hits FORMAT TabSeparated",
        "SELECT CounterID, COUNT(*) AS c, COUNT(DISTINCT UserID) AS u, AVG(ResolutionWidth), SUM(MetricVal), AVG(MetricVal), SUM(DecVal), AVG(DecVal) FROM hits GROUP BY CounterID ORDER BY c DESC, CounterID ASC LIMIT 10 FORMAT TabSeparated",
        "SELECT COUNT(*) FROM hits WHERE URL LIKE '%google%' FORMAT TabSeparated",
        "SELECT SearchPhrase, COUNT(*) AS c FROM hits WHERE URL LIKE '%google%' AND SearchPhrase <> '' GROUP BY SearchPhrase ORDER BY c DESC, SearchPhrase ASC LIMIT 5 FORMAT TabSeparated",
        "SELECT WatchID, EventTime FROM hits WHERE URL LIKE '%google%' ORDER BY EventTime ASC, WatchID ASC LIMIT 5 FORMAT TabSeparated",
        "SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\\\.)?([^/]+)/.*$', '\\\\1') AS k, COUNT(*) AS c FROM hits WHERE Referer <> '' GROUP BY k HAVING COUNT(*) > 5 ORDER BY c DESC, k ASC LIMIT 5 FORMAT TabSeparated",
    ];

    // Establish single-stream ground-truth responses first, verifying metadata-only COUNT(*)
    // bypasses CtHeavyScanGate while full multi-segment analytical scans acquire it.
    let acq_before_meta = ct_heavy_scan_gate_acquisitions();
    let meta_resp = post_ch_sql(&srv.addr, ch_queries[0]);
    assert_eq!(meta_resp.status, 200, "metadata COUNT(*) failed: {}", meta_resp.body);
    let acq_after_meta = ct_heavy_scan_gate_acquisitions();
    assert_eq!(
        acq_after_meta, acq_before_meta,
        "metadata-only COUNT(*) must bypass CtHeavyScanGate"
    );

    let mut expected_ch = vec![meta_resp.body];
    for q in &ch_queries[1..] {
        let before = ct_heavy_scan_gate_acquisitions();
        let r = post_ch_sql(&srv.addr, q);
        assert_eq!(r.status, 200, "baseline query failed: {q} -> {}", r.body);
        assert!(
            ct_heavy_scan_gate_acquisitions() > before,
            "heavy multi-segment query must engage CtHeavyScanGate: {q}"
        );
        expected_ch.push(r.body);
    }

    // Verify Q28 ground truth includes all embedded-newline svpressa.ru rows
    // (`i % 10 == 5` is empty = 480 rows; remaining 9/10 of 4800 = 4320 rows, incl. 480 with `\n`).
    assert_eq!(
        expected_ch[5], "svpressa.ru\t4320\n",
        "baseline CH HTTP Q28 must include embedded-newline rows"
    );

    let rest_sql = r#"{"query":"SELECT CounterID, COUNT(*) AS c FROM hits GROUP BY CounterID ORDER BY CounterID ASC"}"#;
    let expected_rest = {
        let s = TcpStream::connect(&srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut r = BufReader::new(s);
        let resp = send_http(&mut r, "POST", "/api/v1/query", &srv.addr, "application/json", rest_sql, false);
        assert_eq!(resp.status, 200, "baseline REST query failed: {}", resp.body);
        json::parse(&resp.body)
            .expect("parse REST JSON")
            .get("rows")
            .cloned()
            .expect("REST rows")
    };

    // Launch 12 concurrent connections executing 18 queries each (216 total requests) over
    // persistent keep-alive and fresh connections, verifying 0 errors, exact equality on
    // integer/string/count/distinct/regex columns, <= 1e-12 relative parity on non-dyadic
    // Float64/Decimal SUM/AVG columns, and that CtHeavyScanGate actively gated the concurrent scans.
    const CONNS: usize = 12;
    const ITERS_PER_CONN: usize = 18;
    let gate_acq_before_conc = ct_heavy_scan_gate_acquisitions();
    let gate_waits_before_conc = ct_heavy_scan_gate_waits();
    let barrier = Arc::new(Barrier::new(CONNS));
    let expected_ch = Arc::new(expected_ch);
    let expected_rest = Arc::new(expected_rest);
    let mut handles = Vec::with_capacity(CONNS);

    for tid in 0..CONNS {
        let addr = srv.addr.clone();
        let b = Arc::clone(&barrier);
        let exp_ch = Arc::clone(&expected_ch);
        let exp_rest = Arc::clone(&expected_rest);
        handles.push(thread::spawn(move || {
            let stream = TcpStream::connect(&addr).expect("connect concurrent client");
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            let mut reader = BufReader::new(stream);
            b.wait();
            for iter in 0..ITERS_PER_CONN {
                let keep_alive = iter + 1 < ITERS_PER_CONN;
                if (tid + iter) % 7 == 0 {
                    let resp = send_http(
                        &mut reader,
                        "POST",
                        "/api/v1/query",
                        &addr,
                        "application/json",
                        rest_sql,
                        keep_alive,
                    );
                    assert_eq!(
                        resp.status, 200,
                        "conn {tid} iter {iter} REST query failed: {}",
                        resp.body
                    );
                    let got_rows = json::parse(&resp.body)
                        .expect("parse concurrent REST JSON")
                        .get("rows")
                        .cloned()
                        .expect("concurrent REST rows");
                    assert_eq!(got_rows, *exp_rest, "conn {tid} iter {iter} REST parity mismatch");
                } else {
                    let qidx = (tid + iter) % ch_queries.len();
                    let resp = send_http(
                        &mut reader,
                        "POST",
                        "/",
                        &addr,
                        "text/plain",
                        ch_queries[qidx],
                        keep_alive,
                    );
                    assert_eq!(
                        resp.status, 200,
                        "conn {tid} iter {iter} q{qidx} CH HTTP failed: {}",
                        resp.body
                    );
                    if qidx == 1 {
                        // Columns 0..4 (CounterID, COUNT(*), COUNT(DISTINCT UserID), and
                        // integer-input AVG(ResolutionWidth)) are checked for exact string
                        // equality; columns 4..8 are non-dyadic Float64/Decimal SUM/AVG checked
                        // within 1e-12 relative tolerance (accounting for 1-2 ULP segment
                        // work-stealing associativity).
                        let got_lines: Vec<&str> = resp.body.lines().collect();
                        let exp_lines: Vec<&str> = exp_ch[qidx].lines().collect();
                        assert_eq!(
                            got_lines.len(),
                            exp_lines.len(),
                            "conn {tid} iter {iter} q1 row count mismatch"
                        );
                        for (row_idx, (gl, el)) in got_lines.iter().zip(exp_lines.iter()).enumerate() {
                            let gc: Vec<&str> = gl.split('\t').collect();
                            let ec: Vec<&str> = el.split('\t').collect();
                            assert_eq!(gc.len(), 8, "conn {tid} iter {iter} q1 col count");
                            assert_eq!(
                                gc[..4],
                                ec[..4],
                                "conn {tid} iter {iter} q1 row {row_idx} exact cols mismatch"
                            );
                            for cidx in 4..8 {
                                let a: f64 = gc[cidx].parse().expect("parse got float");
                                let b: f64 = ec[cidx].parse().expect("parse exp float");
                                let tol = 1e-12 * b.abs().max(1e-12);
                                assert!(
                                    (a - b).abs() <= tol,
                                    "conn {tid} iter {iter} q1 row {row_idx} col {cidx} float mismatch: got {a} vs exp {b}"
                                );
                            }
                        }
                    } else {
                        assert_eq!(
                            resp.body, exp_ch[qidx],
                            "conn {tid} iter {iter} q{qidx} CH HTTP parity mismatch"
                        );
                    }
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("concurrent client thread panicked");
    }

    let gate_acq_delta = ct_heavy_scan_gate_acquisitions().saturating_sub(gate_acq_before_conc);
    let gate_waits_delta = ct_heavy_scan_gate_waits().saturating_sub(gate_waits_before_conc);
    assert!(
        gate_acq_delta >= 150,
        "concurrent workload must actively execute through CtHeavyScanGate (expected >=150 acquisitions, got {gate_acq_delta})"
    );
    assert!(
        gate_waits_delta > 0,
        "12 concurrent analytical connections must queue and wait in CtHeavyScanGate (got {gate_waits_delta} waits)"
    );

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scoped_worker_pool_shares_helpers_fairly_across_concurrent_jobs() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // Two-worker pool creates an exact contention state where head-of-queue picking fails:
    //   1. Job 0 occupies 1 pool helper (`max_helpers = 1`), leaving 1 helper free.
    //   2. Job 1 requests `max_helpers = 2` (`run_scoped_limited(3, 6)`), so the 1 free helper
    //      attaches to Job 1 (`active_workers = 1 < max_helpers = 2`), leaving Job 1 unsaturated
    //      at the head of the queue with remaining tasks (`num_tasks = 6`).
    //   3. Job 2 is queued behind Job 1 with `max_helpers = 2` (`active_workers = 0 < 2`).
    //   4. Job 0 finishes and releases its helper. A head-of-queue picker gives that helper to
    //      unsaturated Job 1 (0 helpers for Job 2); least-active-helpers gives it to Job 2.
    let pool = Arc::new(ScopedWorkerPool::new(2));

    let job0_helper_ready = Arc::new(Barrier::new(2));
    let job0_release = Arc::new((Mutex::new(false), Condvar::new()));

    let job1_helper_ready = Arc::new(Barrier::new(2));
    let job1_caller_ready = Arc::new(Barrier::new(2));
    let job1_release = Arc::new((Mutex::new(false), Condvar::new()));

    let job2_queued = Arc::new(Barrier::new(2));
    let job2_helped = Arc::new(AtomicUsize::new(0));
    let job2_done = Arc::new((Mutex::new(false), Condvar::new()));
    let job1_second_helper = Arc::new(AtomicBool::new(false));

    // Start Job 0: pins 1 pool helper thread until `job0_release`.
    // The caller thread also waits on `job0_release` while holding task 0 so it cannot finish
    // task 1 before a pool helper attaches.
    let p0 = Arc::clone(&pool);
    let j0_ready = Arc::clone(&job0_helper_ready);
    let j0_rel = Arc::clone(&job0_release);
    let h0 = thread::spawn(move || {
        let caller = thread::current().id();
        p0.run_scoped_limited(2, 2, |_| {
            if thread::current().id() != caller {
                j0_ready.wait();
            }
            let (lock, cv) = &*j0_rel;
            let mut done = lock.lock().unwrap();
            while !*done {
                done = cv.wait(done).unwrap();
            }
        });
    });
    job0_helper_ready.wait();

    // Start Job 1: unsaturated head-of-queue job (`max_helpers = 2`, 1 helper attached, 6 tasks).
    let p1 = Arc::clone(&pool);
    let j1_h_ready = Arc::clone(&job1_helper_ready);
    let j1_c_ready = Arc::clone(&job1_caller_ready);
    let j1_rel = Arc::clone(&job1_release);
    let j1_second = Arc::clone(&job1_second_helper);
    let j1_helpers_entered = Arc::new(AtomicUsize::new(0));
    let j1_he = Arc::clone(&j1_helpers_entered);
    let h1 = thread::spawn(move || {
        let caller = thread::current().id();
        let caller_signaled = AtomicBool::new(false);
        p1.run_scoped_limited(3, 6, |_| {
            if thread::current().id() == caller {
                if !caller_signaled.swap(true, Ordering::AcqRel) {
                    j1_c_ready.wait();
                    let (lock, cv) = &*j1_rel;
                    let mut done = lock.lock().unwrap();
                    while !*done {
                        done = cv.wait(done).unwrap();
                    }
                }
            } else {
                let prev = j1_he.fetch_add(1, Ordering::AcqRel);
                if prev == 0 {
                    j1_h_ready.wait();
                    let (lock, cv) = &*j1_rel;
                    let mut done = lock.lock().unwrap();
                    while !*done {
                        done = cv.wait(done).unwrap();
                    }
                } else {
                    j1_second.store(true, Ordering::Release);
                    let (lock, cv) = &*j1_rel;
                    let mut done = lock.lock().unwrap();
                    while !*done {
                        done = cv.wait(done).unwrap();
                    }
                }
            }
        });
    });
    job1_caller_ready.wait();
    job1_helper_ready.wait();

    // Queue Job 2 behind unsaturated Job 1 (`active_workers = 0 < max_helpers = 2`).
    let p2 = Arc::clone(&pool);
    let j2_q = Arc::clone(&job2_queued);
    let j2_h = Arc::clone(&job2_helped);
    let j2_d = Arc::clone(&job2_done);
    let j1_second_at_j2 = Arc::new(AtomicBool::new(false));
    let j1_second_obs = Arc::clone(&j1_second_at_j2);
    let j1_second_chk = Arc::clone(&job1_second_helper);
    let h2 = thread::spawn(move || {
        let caller = thread::current().id();
        let caller_waited = AtomicBool::new(false);
        p2.run_scoped_limited(3, 4, |_| {
            if thread::current().id() == caller {
                if !caller_waited.swap(true, Ordering::AcqRel) {
                    j2_q.wait();
                    let (lock, cv) = &*j2_d;
                    let deadline = Instant::now() + Duration::from_millis(500);
                    let mut got = lock.lock().unwrap();
                    while !*got {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        let (next, _) = cv.wait_timeout(got, rem).unwrap();
                        got = next;
                    }
                }
            } else {
                if j1_second_chk.load(Ordering::Acquire) {
                    j1_second_obs.store(true, Ordering::Release);
                }
                j2_h.fetch_add(1, Ordering::AcqRel);
                let (lock, cv) = &*j2_d;
                *lock.lock().unwrap() = true;
                cv.notify_all();
            }
        });
    });
    job2_queued.wait();

    // Release Job 0 so the 2nd pool worker chooses between unsaturated Job 1 (active=1)
    // and queued Job 2 (active=0).
    {
        let (lock, cv) = &*job0_release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    h0.join().expect("job 0 finished");

    h2.join().expect("job 2 finished");

    {
        let (lock, cv) = &*job1_release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    h1.join().expect("job 1 finished");

    assert!(
        job2_helped.load(Ordering::Acquire) > 0,
        "freed pool helper must pick queued Job 2 (active=0) over unsaturated head Job 1 (active=1)"
    );
    assert!(
        !j1_second_at_j2.load(Ordering::Acquire),
        "unsaturated head Job 1 (active=1) must not steal the helper before Job 2 (active=0) gets its first helper"
    );
}

#[test]
fn cli_serve_max_query_ms_zero_disables_deadline() {
    use std::net::TcpListener;
    use std::process::{Command, Stdio};

    let dir = make_temp_dir("max_query_ms_zero");
    let port = TcpListener::bind("127.0.0.1:0")
        .expect("bind free port")
        .local_addr()
        .unwrap()
        .port();
    let bind = format!("127.0.0.1:{port}");
    let mut child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "serve",
            "--data-dir",
            dir.to_str().unwrap(),
            "--bind",
            &bind,
            "--max-query-ms",
            "0",
            "--disable-query-cache",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb serve --max-query-ms 0");

    // Wait for /health readiness.
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(stream) = TcpStream::connect(&bind) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut r = BufReader::new(stream);
            let resp = send_http(&mut r, "GET", "/health", &bind, "text/plain", "", false);
            if resp.status == 200 {
                ready = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "trajectdb serve --max-query-ms 0 did not become ready");

    // On base, --max-query-ms 0 set Some(0) so queries failed immediately with timeout;
    // with 0 disabling the deadline (None), analytical queries succeed cleanly.
    let resp = post_ch_sql(
        &bind,
        "SELECT length(range(20000)) FORMAT TabSeparated",
    );
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        resp.status, 200,
        "--max-query-ms 0 must disable the per-query deadline instead of timing out: {}",
        resp.body
    );
    assert_eq!(resp.body, "20000\n");
}
