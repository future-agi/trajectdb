//! End-to-end regression tests for concurrent analytical query throughput/reliability
//! and ClickHouse-dialect regex `dot_nl` (`REGEXP_REPLACE`, `match`, `REGEXP`, `extract*`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use trajectdb::cluster::apply_level::{ApplyLevelScope, LEVEL_CLICKHOUSE_REGEX_DOT_NL};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::query::morsel::ScopedWorkerPool;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::storage::custom_tables::q28_radix_execution_count;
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

    // Multi-Raft apply-level gating: level 1 preserves dot_nl=false, level 2 adopts dot_nl=true.
    let apply_sql = "SELECT REGEXP_REPLACE('http://svpressa.ru/p\\nq', '^https?://(?:www\\\\.)?([^/]+)/.*$', '\\\\1')";
    let lvl1_res = {
        let _lvl = ApplyLevelScope::enter(LEVEL_CLICKHOUSE_REGEX_DOT_NL - 1);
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
        db.query_as_role_clickhouse_dialect(apply_sql, None)
            .expect("level-2 ClickHouse apply query")
    };
    assert_eq!(
        lvl2_res.rows[0][0],
        JsonValue::String("svpressa.ru".into()),
        "apply level 2 must enable ClickHouse dot_nl=true"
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
            SearchPhrase String,
            URL String,
            Referer String
        ) ENGINE = MergeTree()
        ORDER BY (CounterID, EventTime, UserID)",
    )
    .expect("create hits");

    // 6 flushed .ctseg segments x 400 rows = 2,400 rows (multi-segment parallel paths active).
    let mut watch_id: i64 = 1;
    for seg in 0..6 {
        let mut vals = Vec::with_capacity(400);
        for i in 0..400 {
            let uid = 10_000 + ((seg * 400 + i) % 97) as i64;
            let cid = 1 + ((seg * 400 + i) % 12) as i64;
            let et = 1_372_636_800 + (seg * 400 + i) as i64 * 17;
            let rw = [1024, 1280, 1440, 1920][i % 4];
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
                "({watch_id}, {uid}, {cid}, {et}, {rw}, '{sp}', '{url}', '{referer}')"
            ));
            watch_id += 1;
        }
        db.query(&format!(
            "INSERT INTO hits (WatchID, UserID, CounterID, EventTime, ResolutionWidth, SearchPhrase, URL, Referer) VALUES {}",
            vals.join(", ")
        ))
        .expect("insert hits batch");
        db.custom_tables().flush_table("hits").expect("flush segment");
    }

    let mut http_cfg = HttpServerConfig::new("127.0.0.1:0");
    http_cfg.workers = 16;
    let srv = spawn_server_with_config(db.clone(), http_cfg).expect("spawn server");

    // Representative analytical workload mix across ClickHouse HTTP and REST SQL.
    let ch_queries: [&str; 6] = [
        "SELECT COUNT(*) FROM hits FORMAT TabSeparated",
        "SELECT CounterID, COUNT(*) AS c, COUNT(DISTINCT UserID) AS u, AVG(ResolutionWidth) FROM hits GROUP BY CounterID ORDER BY c DESC, CounterID ASC LIMIT 10 FORMAT TabSeparated",
        "SELECT COUNT(*) FROM hits WHERE URL LIKE '%google%' FORMAT TabSeparated",
        "SELECT SearchPhrase, COUNT(*) AS c FROM hits WHERE URL LIKE '%google%' AND SearchPhrase <> '' GROUP BY SearchPhrase ORDER BY c DESC, SearchPhrase ASC LIMIT 5 FORMAT TabSeparated",
        "SELECT WatchID, EventTime FROM hits WHERE URL LIKE '%google%' ORDER BY EventTime ASC, WatchID ASC LIMIT 5 FORMAT TabSeparated",
        "SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\\\.)?([^/]+)/.*$', '\\\\1') AS k, COUNT(*) AS c FROM hits WHERE Referer <> '' GROUP BY k HAVING COUNT(*) > 5 ORDER BY c DESC, k ASC LIMIT 5 FORMAT TabSeparated",
    ];

    // Establish single-stream ground-truth responses first.
    let expected_ch: Vec<String> = ch_queries
        .iter()
        .map(|q| {
            let r = post_ch_sql(&srv.addr, q);
            assert_eq!(r.status, 200, "baseline query failed: {q} -> {}", r.body);
            r.body
        })
        .collect();

    // Verify Q28 ground truth includes all embedded-newline svpressa.ru rows
    // (`i % 10 == 5` is empty = 240 rows; remaining 9/10 of 2400 = 2160 rows, incl. 240 with `\n`).
    assert_eq!(
        expected_ch[5], "svpressa.ru\t2160\n",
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
    // persistent keep-alive and fresh connections, verifying 0 errors and exact parity.
    const CONNS: usize = 12;
    const ITERS_PER_CONN: usize = 18;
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
                    assert_eq!(
                        resp.body, exp_ch[qidx],
                        "conn {tid} iter {iter} q{qidx} CH HTTP parity mismatch"
                    );
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("concurrent client thread panicked");
    }

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scoped_worker_pool_shares_helpers_fairly_across_concurrent_jobs() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let pool = Arc::new(ScopedWorkerPool::new(4));
    let job1_running = Arc::new(AtomicUsize::new(0));
    let job2_helped = Arc::new(AtomicUsize::new(0));
    let release_job1 = Arc::new(Barrier::new(2));
    let job2_started = Arc::new(Barrier::new(2));

    let p1 = Arc::clone(&pool);
    let j1_run = Arc::clone(&job1_running);
    let rel1 = Arc::clone(&release_job1);
    let j2_go = Arc::clone(&job2_started);
    let h1 = thread::spawn(move || {
        // Submit a long-running job that requests up to 3 helpers (4 total), leaving at least 1
        // pool worker free to pick up a concurrent second job without starvation.
        p1.run_scoped_limited(3, 6, |idx| {
            let prev = j1_run.fetch_add(1, Ordering::AcqRel);
            if prev == 0 {
                j2_go.wait();
                rel1.wait();
            } else if idx < 3 {
                thread::sleep(Duration::from_millis(20));
            }
        });
    });

    job2_started.wait();
    let p2 = Arc::clone(&pool);
    let j2_h = Arc::clone(&job2_helped);
    let h2 = thread::spawn(move || {
        let caller = thread::current().id();
        p2.run_scoped_limited(4, 8, |_| {
            if thread::current().id() != caller {
                j2_h.fetch_add(1, Ordering::AcqRel);
            }
            thread::sleep(Duration::from_millis(10));
        });
    });

    h2.join().expect("job 2 finished");
    release_job1.wait();
    h1.join().expect("job 1 finished");
    assert!(
        job2_helped.load(Ordering::Acquire) > 0,
        "concurrent second job must receive pool helper workers rather than starving"
    );
}
