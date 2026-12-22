//! `TRA-21` standalone shipped-binary E2E tests covering ClickHouse string/LIKE dialect across:
//! 1. Flushed span planner needle pruning (`name LIKE '%foo\\_bar%'`).
//! 2. DML (`ALTER TABLE DELETE`, `DELETE FROM`, `UPDATE`, `DELETE FROM spans`) under ClickHouse LIKE.
//! 3. `CREATE VIEW v AS SELECT 'it\'s' AS s` + `SELECT s FROM v` & `?database=d1` `'x\'database()'`.
//! 4. Coordinator + 2 shards: ClickHouse HTTP escapes and `?param_s=a%5Cb` (`SELECT {s:String}`).

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use trajectdb::codec::json;

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn new(c: Child) -> Self {
        Self(Some(c))
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_{prefix}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, String), String> {
    let mut s = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(3))
        .map_err(|e| format!("connect: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(raw.as_bytes()).map_err(|e| e.to_string())?;
    if !body.is_empty() {
        s.write_all(body).map_err(|e| e.to_string())?;
    }
    s.flush().map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_str))
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, desc: &str, mut f: F) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {desc}");
}

#[test]
fn test_tra21_flushed_like_needles_dml_views_database_rewrite_and_cluster() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tra21_full");

    let s0_addr = format!("127.0.0.1:{}", free_port());
    let s1_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());

    let spawn_shard = |name: &str, addr: &str| {
        ChildGuard::new(
            Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    dir.join(name).to_str().unwrap(),
                    "--bind",
                    addr,
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn serve"),
        )
    };
    let _s0 = spawn_shard("s0", &s0_addr);
    let _s1 = spawn_shard("s1", &s1_addr);
    let _coord = ChildGuard::new(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--shards",
                &format!("0=http://{s0_addr},1=http://{s1_addr}"),
                "--workers",
                "4",
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coord"),
    );

    for addr in [&s0_addr, &s1_addr] {
        wait_until(Duration::from_secs(10), "shard healthy", || {
            http_req(addr, "GET", "/health", &[]).is_ok_and(|(c, _)| c == 200)
        });
    }
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[]).is_ok_and(|(c, _)| c == 200)
    });

    // 1. Flushed span planner needle check: `name LIKE '%foo\\_bar%'` MUST return 1 (not pruned!)
    let t0 = 1_760_000_000_000_000_000u64;
    let spans_body = format!(
        r#"[{{"trace_id":"00000000000000000000000000002101","span_id":"0000000000002101","name":"foo_bar","start_ns":{t0},"end_ns":{}}},{{"trace_id":"00000000000000000000000000002102","span_id":"0000000000002102","name":"fooXbar","start_ns":{},"end_ns":{}}}]"#,
        t0 + 1000,
        t0 + 2000,
        t0 + 3000
    );
    let (st, b) = http_req(&s0_addr, "POST", "/api/v1/spans/batch", spans_body.as_bytes()).unwrap();
    assert!(st == 200 || st == 201, "ingest spans: {st} {b}");
    let (st, _) = http_req(&s0_addr, "POST", "/api/v1/admin/flush", b"{}").unwrap();
    assert_eq!(st, 200);

    let (st, b) = http_req(
        &s0_addr,
        "POST",
        "/",
        b"SELECT count() FROM spans WHERE name LIKE '%foo\\\\_bar%' FORMAT JSONCompactEachRow",
    )
    .unwrap();
    assert_eq!(st, 200, "flushed LIKE query failed: {b}");
    assert_eq!(json::parse(b.trim()).unwrap().as_array().unwrap()[0].as_i64(), Some(1));

    // 2. ClickHouse LIKE DML on spans (`DELETE FROM spans WHERE name LIKE '%\\_%'`) deletes ONLY `foo_bar`!
    let (st, b) = http_req(
        &s0_addr,
        "POST",
        "/",
        b"DELETE FROM spans WHERE name LIKE '%\\\\_%'",
    )
    .unwrap();
    assert_eq!(st, 200, "DELETE FROM spans LIKE failed: {b}");
    let (st, b) = http_req(
        &s0_addr,
        "POST",
        "/",
        b"SELECT count() FROM spans FORMAT JSONCompactEachRow",
    )
    .unwrap();
    assert_eq!(st, 200);
    assert_eq!(
        json::parse(b.trim()).unwrap().as_array().unwrap()[0].as_i64(),
        Some(1),
        "only foo_bar should be deleted; fooXbar must remain"
    );

    // 3. ClickHouse DML (`UPDATE`, `DELETE FROM`, `ALTER TABLE DELETE`) on custom table
    for sql in [
        "CREATE TABLE t_ch (id Int64, s String, v Int64) ENGINE=MergeTree ORDER BY id",
        "INSERT INTO t_ch VALUES (1, 'a_b', 1), (2, 'aXb', 1), (3, 'c_d', 1)",
    ] {
        let (st, b) = http_req(&s0_addr, "POST", "/", sql.as_bytes()).unwrap();
        assert_eq!(st, 200, "{sql}: {b}");
    }
    let (st, b) = http_req(
        &s0_addr,
        "POST",
        "/",
        b"UPDATE t_ch SET v = 9 WHERE s LIKE '%\\\\_%'",
    )
    .unwrap();
    assert_eq!(st, 200, "UPDATE LIKE: {b}");
    let (st, b) = http_req(
        &s0_addr,
        "POST",
        "/",
        b"SELECT count() FROM t_ch WHERE v = 9 FORMAT JSONCompactEachRow",
    )
    .unwrap();
    assert_eq!(st, 200);
    assert_eq!(json::parse(b.trim()).unwrap().as_array().unwrap()[0].as_i64(), Some(2));

    let (st, b) = http_req(
        &s0_addr,
        "POST",
        "/",
        b"ALTER TABLE t_ch DELETE WHERE s LIKE '%\\\\_%'",
    )
    .unwrap();
    assert_eq!(st, 200, "ALTER DELETE LIKE: {b}");
    let (st, b) = http_req(
        &s0_addr,
        "POST",
        "/",
        b"SELECT count() FROM t_ch FORMAT JSONCompactEachRow",
    )
    .unwrap();
    assert_eq!(st, 200);
    assert_eq!(json::parse(b.trim()).unwrap().as_array().unwrap()[0].as_i64(), Some(1));

    // 4. CREATE VIEW with ClickHouse backslash escape + ?database=d1 rewrite guard
    let (st, b) = http_req(&s0_addr, "POST", "/", b"CREATE DATABASE d1").unwrap();
    assert_eq!(st, 200, "CREATE DATABASE d1: {b}");
    let (st, b) = http_req(
        &s0_addr,
        "POST",
        "/",
        b"CREATE VIEW v_ch AS SELECT 'it\\'s' AS s",
    )
    .unwrap();
    assert_eq!(st, 200, "CREATE VIEW: {b}");
    let (st, b) = http_req(
        &s0_addr,
        "POST",
        "/",
        b"SELECT s FROM v_ch FORMAT JSONCompactEachRow",
    )
    .unwrap();
    assert_eq!(st, 200, "SELECT FROM v_ch: {b}");
    assert_eq!(json::parse(b.trim()).unwrap().as_array().unwrap()[0].as_str(), Some("it's"));

    let (st, b) = http_req(
        &s0_addr,
        "POST",
        "/?database=d1",
        b"SELECT 'x\\'database()' AS s FORMAT JSONCompactEachRow",
    )
    .unwrap();
    assert_eq!(st, 200, "database rewrite guard: {b}");
    assert_eq!(
        json::parse(b.trim()).unwrap().as_array().unwrap()[0].as_str(),
        Some("x'database()")
    );

    // 5. Coordinator with 2 shards: ClickHouse HTTP escapes + `?param_s=a%5Cb` (`SELECT {s:String}`)!
    let (st, b) = http_req(
        &coord_addr,
        "POST",
        "/",
        b"SELECT 'it\\'s' AS a, 'a\\\\b' AS b FORMAT JSONCompact",
    )
    .unwrap();
    assert_eq!(st, 200, "coord CH escapes failed: {b}");
    let row = json::parse(b.trim()).unwrap();
    let arr = row.get("data").unwrap().as_array().unwrap()[0]
        .as_array()
        .unwrap();
    assert_eq!(arr[0].as_str(), Some("it's"));
    assert_eq!(arr[1].as_str(), Some("a\\b"));

    let (st, b) = http_req(
        &coord_addr,
        "POST",
        "/?param_s=a%5C%5Cb",
        b"SELECT {s:String} AS s FORMAT JSONCompact",
    )
    .unwrap();
    assert_eq!(st, 200, "coord param_s failed: {b}");
    let row_p = json::parse(b.trim()).unwrap();
    let arr_p = row_p.get("data").unwrap().as_array().unwrap()[0]
        .as_array()
        .unwrap();
    assert_eq!(
        arr_p[0].as_str(),
        Some("a\\b"),
        "cluster param_s must NOT double backslashes"
    );

    let _ = fs::remove_dir_all(&dir);
}
