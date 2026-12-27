//! End-to-end tests covering dictionary LIFETIME auto-refresh for table sources,
//! atomic `CREATE OR REPLACE DICTIONARY` (zero empty window + rollback on failure),
//! `dictGet*`/`dictHas`/`dictGetOrDefault` error surfacing across HTTP/ClickHouse/PGwire,
//! query result cache invalidation across every dictionary write/DDL/reload/auto-refresh path,
//! `DateTime64` attributes & `dictGetDateTime` precision + legacy quote repair,
//! `trajectdb serve --dictionary-allowed-file-dirs` / env enforcement,
//! `RELOAD DICTIONARY` over missing/dropped/renamed source tables,
//! and `DESCRIBE TABLE <dict>` + Multi-Raft coordinator SQL `INSERT INTO <dict>`.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig};
use trajectdb::{DbConfig, DbError, TrajectDb};

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard {
    child: Child,
    stderr_path: PathBuf,
}
impl ChildGuard {
    fn spawn(mut cmd: Command, stderr_path: PathBuf, label: &str) -> Self {
        let stderr_file = File::create(&stderr_path).expect("create child stderr log");
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {label}: {e}"));
        Self { child, stderr_path }
    }

    fn stderr_text(&self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn make_temp_dir(tag: &str) -> DirGuard {
    let dir = std::env::temp_dir().join(format!(
        "tdb_dicts_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    DirGuard(dir)
}

fn reserve_distinct_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind free port"))
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect()
}

fn is_addr_in_use_text(stderr: &str) -> bool {
    let low = stderr.to_ascii_lowercase();
    low.contains("address already in use")
        || low.contains("addrinuse")
        || low.contains("os error 98")
        || low.contains("os error 48")
}

fn http_raw(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    let mut has_ct = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ct {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn http_sql(addr: &str, sql: &str, extra_headers: &[(&str, &str)]) -> (u16, String) {
    let mut obj = std::collections::BTreeMap::new();
    obj.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(obj).to_canonical_string();
    http_raw(addr, "POST", "/api/v1/query", extra_headers, body.as_bytes())
}

enum ReadyOutcome {
    Ready,
    AddrInUse(String),
    Failed(String),
}

fn wait_ready_children(nodes: &mut [(String, ChildGuard)], timeout: Duration) -> ReadyOutcome {
    let deadline = Instant::now() + timeout;
    let mut ready = vec![false; nodes.len()];
    while Instant::now() < deadline {
        let mut all_ready = true;
        for (idx, (addr, guard)) in nodes.iter_mut().enumerate() {
            if let Ok(Some(status)) = guard.child.try_wait() {
                let stderr = guard.stderr_text();
                let detail = format!(
                    "child for {addr} exited early with {status}; stderr:\n{stderr}"
                );
                if is_addr_in_use_text(&stderr) {
                    return ReadyOutcome::AddrInUse(detail);
                }
                return ReadyOutcome::Failed(detail);
            }
            if ready[idx] {
                continue;
            }
            if let Ok(mut s) = TcpStream::connect(addr.as_str()) {
                let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                let req =
                    format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
                if s.write_all(req.as_bytes()).is_ok() {
                    let mut buf = String::new();
                    if s.read_to_string(&mut buf).is_ok() && buf.contains(" 200 ") {
                        ready[idx] = true;
                        continue;
                    }
                }
            }
            all_ready = false;
        }
        if all_ready {
            return ReadyOutcome::Ready;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let mut diagnostics = String::new();
    for (idx, (addr, guard)) in nodes.iter().enumerate() {
        if !ready[idx] {
            diagnostics.push_str(&format!(
                "\n--- {addr} (not ready) stderr ---\n{}",
                guard.stderr_text()
            ));
        }
    }
    ReadyOutcome::Failed(format!(
        "timed out after {}s waiting for /healthz{diagnostics}",
        timeout.as_secs()
    ))
}

fn spawn_and_wait_with_retries(
    label: &str,
    max_attempts: usize,
    mut spawn_once: impl FnMut(usize) -> Vec<(String, ChildGuard)>,
) -> Vec<(String, ChildGuard)> {
    let mut last_err = String::new();
    for attempt in 0..max_attempts {
        let mut nodes = spawn_once(attempt);
        match wait_ready_children(&mut nodes, Duration::from_secs(60)) {
            ReadyOutcome::Ready => return nodes,
            ReadyOutcome::AddrInUse(err) => {
                last_err = err;
                drop(nodes);
                thread::sleep(Duration::from_millis(100));
            }
            ReadyOutcome::Failed(err) => {
                drop(nodes);
                panic!("{label} failed to start (attempt {}): {err}", attempt + 1);
            }
        }
    }
    panic!(
        "{label} failed to bind free ports after {max_attempts} attempts: {last_err}"
    );
}

fn query_rows_from_json(body: &str) -> Vec<Vec<String>> {
    let v = json::parse(body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
    let cols: Vec<String> = v
        .get("columns")
        .and_then(|c| c.as_array())
        .unwrap_or_else(|| panic!("missing columns: {body}"))
        .iter()
        .map(|c| c.as_str().unwrap_or("").to_string())
        .collect();
    let rows = v
        .get("rows")
        .and_then(|r| r.as_array())
        .unwrap_or_else(|| panic!("missing rows: {body}"));
    rows.iter()
        .map(|r| {
            if let Some(arr) = r.as_array() {
                arr.iter()
                    .map(|c| c.as_str().map(str::to_string).unwrap_or_else(|| c.to_canonical_string()))
                    .collect()
            } else {
                cols.iter()
                    .map(|col| {
                        r.get(col)
                            .map(|c| {
                                c.as_str()
                                    .map(str::to_string)
                                    .unwrap_or_else(|| c.to_canonical_string())
                            })
                            .unwrap_or_default()
                    })
                    .collect()
            }
        })
        .collect()
}

fn pgwire_simple_query_status(addr: &str, user: &str, password: Option<&str>, sql: &str) -> (bool, String) {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut params = Vec::new();
    params.extend_from_slice(format!("user\0{user}\0database\0trajectdb\0\0").as_bytes());
    let total = (8 + params.len()) as u32;
    let mut startup = Vec::new();
    startup.extend_from_slice(&total.to_be_bytes());
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(&params);
    s.write_all(&startup).unwrap();

    let read_pg_msg = |st: &mut TcpStream| -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        st.read_exact(&mut hdr).unwrap();
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0u8; len.saturating_sub(4)];
        st.read_exact(&mut payload).unwrap();
        (hdr[0], payload)
    };

    loop {
        let (tag, payload) = read_pg_msg(&mut s);
        if tag == b'R' && payload.len() >= 4 {
            let auth_code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if auth_code == 3 {
                let pw = format!("{}\0", password.unwrap_or(""));
                let mut msg = vec![b'p'];
                msg.extend_from_slice(&((4 + pw.len()) as u32).to_be_bytes());
                msg.extend_from_slice(pw.as_bytes());
                s.write_all(&msg).unwrap();
            }
        } else if tag == b'Z' {
            break;
        } else if tag == b'E' {
            return (false, String::from_utf8_lossy(&payload).into_owned());
        }
    }

    let q_bytes = format!("{sql}\0");
    let mut q_msg = vec![b'Q'];
    q_msg.extend_from_slice(&((4 + q_bytes.len()) as u32).to_be_bytes());
    q_msg.extend_from_slice(q_bytes.as_bytes());
    s.write_all(&q_msg).unwrap();

    let mut had_error = false;
    let mut err_text = String::new();
    loop {
        let (tag, payload) = read_pg_msg(&mut s);
        match tag {
            b'E' => {
                had_error = true;
                err_text = String::from_utf8_lossy(&payload).into_owned();
            }
            b'Z' => break,
            _ => {}
        }
    }
    (!had_error, err_text)
}

#[test]
fn clickhouse_table_dictionary_lifetime_auto_refresh_and_rls() {
    let dir = make_temp_dir("lifetime_table");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.query(
        "CREATE TABLE live_src (id String, val String, ver UInt64) \
         ENGINE = ReplacingMergeTree(ver) ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO live_src VALUES ('k1', 'v1', 1)").unwrap();

    // 1. LIFETIME(1) and LIFETIME(MIN 1 MAX 2) auto-refresh; LIFETIME(0) NEVER auto-refreshes.
    db.query(
        "CREATE DICTIONARY d_ttl_1 (id String, val String DEFAULT 'def') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'live_src')) LAYOUT(HASHED()) LIFETIME(1)",
    )
    .unwrap();
    db.query(
        "CREATE DICTIONARY d_ttl_minmax (id String, val String DEFAULT 'def') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'live_src')) LAYOUT(HASHED()) LIFETIME(MIN 1 MAX 2)",
    )
    .unwrap();
    db.query(
        "CREATE DICTIONARY d_ttl_zero (id String, val String DEFAULT 'def') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'live_src')) LAYOUT(HASHED()) LIFETIME(0)",
    )
    .unwrap();

    assert_eq!(
        db.query("SELECT dictGet('d_ttl_1', 'val', 'k1')").unwrap().rows[0][0],
        JsonValue::String("v1".into())
    );
    assert_eq!(
        db.query("SELECT dictGet('d_ttl_minmax', 'val', 'k1')").unwrap().rows[0][0],
        JsonValue::String("v1".into())
    );
    assert_eq!(
        db.query("SELECT dictGet('d_ttl_zero', 'val', 'k1')").unwrap().rows[0][0],
        JsonValue::String("v1".into())
    );

    // Update source table with a newer version and a new key k2.
    db.query("INSERT INTO live_src VALUES ('k1', 'v2', 2), ('k2', 'added', 1)")
        .unwrap();

    // Sleep past 1s boundary so LIFETIME(1) and LIFETIME(MIN 1 MAX 2) expire.
    thread::sleep(Duration::from_millis(1200));

    // dictGet triggers auto-refresh for LIFETIME(1).
    assert_eq!(
        db.query("SELECT dictGet('d_ttl_1', 'val', 'k1')").unwrap().rows[0][0],
        JsonValue::String("v2".into())
    );
    assert_eq!(
        db.query("SELECT dictHas('d_ttl_1', 'k2')").unwrap().rows[0][0],
        JsonValue::Int(1)
    );

    // system.dictionaries triggers auto-refresh for LIFETIME(MIN 1 MAX 2) and reports 2 entries.
    let sys = db
        .query("SELECT element_count FROM system.dictionaries WHERE name = 'd_ttl_minmax'")
        .unwrap();
    assert_eq!(sys.rows[0][0], JsonValue::Int(2));
    assert_eq!(
        db.query("SELECT dictGet('d_ttl_minmax', 'val', 'k2')").unwrap().rows[0][0],
        JsonValue::String("added".into())
    );

    // LIFETIME(0) must NEVER auto-refresh on lookup or system.dictionaries.
    assert_eq!(
        db.query("SELECT dictGet('d_ttl_zero', 'val', 'k1')").unwrap().rows[0][0],
        JsonValue::String("v1".into())
    );
    assert_eq!(
        db.query("SELECT dictHas('d_ttl_zero', 'k2')").unwrap().rows[0][0],
        JsonValue::Int(0)
    );
    let sys_zero = db
        .query("SELECT element_count FROM system.dictionaries WHERE name = 'd_ttl_zero'")
        .unwrap();
    assert_eq!(sys_zero.rows[0][0], JsonValue::Int(1));

    // Explicit RELOAD still refreshes a LIFETIME(0) dictionary.
    db.query("RELOAD DICTIONARY d_ttl_zero").unwrap();
    assert_eq!(
        db.query("SELECT dictGet('d_ttl_zero', 'val', 'k1')").unwrap().rows[0][0],
        JsonValue::String("v2".into())
    );

    // 2. RLS & owner scoping is honored during automatic LIFETIME refresh.
    db.query(
        "CREATE TABLE rls_src (id String, region String, label String) \
         ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO rls_src VALUES ('r1', 'us', 'us_v1'), ('r2', 'eu', 'eu_v1')")
        .unwrap();
    db.query("CREATE ROLE us_owner WRITE API_KEY 'k_us_owner_life'")
        .unwrap();
    db.query("GRANT WRITE ON * TO us_owner").unwrap();
    db.query("CREATE POLICY us_only ON rls_src FOR us_owner USING region = 'us'")
        .unwrap();

    db.query_as_role(
        "CREATE DICTIONARY rls_dict (id String, region String DEFAULT '', label String DEFAULT 'none') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'rls_src')) LAYOUT(HASHED()) LIFETIME(1)",
        Some("us_owner"),
    )
    .unwrap();
    assert_eq!(
        db.query_as_role("SELECT dictHas('rls_dict', 'r1'), dictHas('rls_dict', 'r2')", Some("us_owner"))
            .unwrap()
            .rows[0],
        vec![JsonValue::Int(1), JsonValue::Int(0)]
    );

    // Insert one more 'us' row and one more 'eu' row, wait for LIFETIME(1) to expire.
    db.query("INSERT INTO rls_src VALUES ('r3', 'us', 'us_v2'), ('r4', 'eu', 'eu_v2')")
        .unwrap();
    thread::sleep(Duration::from_millis(1200));

    // Auto-refresh must pick up r3 ('us') while still excluding r4 ('eu')!
    assert_eq!(
        db.query_as_role("SELECT dictGet('rls_dict', 'label', 'r3'), dictHas('rls_dict', 'r4')", Some("us_owner"))
            .unwrap()
            .rows[0],
        vec![JsonValue::String("us_v2".into()), JsonValue::Int(0)]
    );
}

#[test]
fn atomic_create_or_replace_dictionary_zero_empty_window_and_rollback() {
    let dir = make_temp_dir("atomic_replace");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.query(
        "CREATE TABLE atomic_src (id String, val String, ver UInt64) \
         ENGINE = ReplacingMergeTree(ver) ORDER BY id",
    )
    .unwrap();
    for i in 0..80 {
        db.query(&format!(
            "INSERT INTO atomic_src VALUES ('k{i}', 'v1', 1)"
        ))
        .unwrap();
    }

    db.query(
        "CREATE DICTIONARY d_atomic (id String, val String DEFAULT 'EMPTY_WINDOW') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'atomic_src')) LAYOUT(HASHED()) LIFETIME(60)",
    )
    .unwrap();
    assert_eq!(
        db.query("SELECT dictGet('d_atomic', 'val', 'k0')").unwrap().rows[0][0],
        JsonValue::String("v1".into())
    );

    // Concurrent readers during repeated CREATE OR REPLACE must NEVER observe defaults or dictHas=0.
    let stop = Arc::new(AtomicBool::new(false));
    let empty_seen = Arc::new(AtomicUsize::new(0));
    let reads_done = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let db_c = db.clone();
        let stop_c = Arc::clone(&stop);
        let empty_c = Arc::clone(&empty_seen);
        let reads_c = Arc::clone(&reads_done);
        handles.push(thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                if let Ok(res) = db_c.query(
                    "SELECT dictGet('d_atomic', 'val', 'k0'), dictHas('d_atomic', 'k79')",
                ) {
                    reads_c.fetch_add(1, Ordering::Relaxed);
                    let v = res.rows[0][0].as_str().unwrap_or("");
                    let has = res.rows[0][1].as_i64().unwrap_or(0);
                    if v == "EMPTY_WINDOW" || has == 0 {
                        empty_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    for round in 2..=6u64 {
        db.query(&format!(
            "INSERT INTO atomic_src VALUES ('k0', 'v{round}', {round})"
        ))
        .unwrap();
        db.query(
            "CREATE OR REPLACE DICTIONARY d_atomic (id String, val String DEFAULT 'EMPTY_WINDOW') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'atomic_src')) LAYOUT(HASHED()) LIFETIME(60)",
        )
        .unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().unwrap();
    }
    assert!(
        reads_done.load(Ordering::Relaxed) > 0,
        "concurrent readers must have executed queries"
    );
    assert_eq!(
        empty_seen.load(Ordering::Relaxed),
        0,
        "concurrent readers observed an empty dictionary window during CREATE OR REPLACE"
    );
    assert_eq!(
        db.query("SELECT dictGet('d_atomic', 'val', 'k0')").unwrap().rows[0][0],
        JsonValue::String("v6".into())
    );

    // Failing CREATE OR REPLACE (FLAT layout on non-UInt64 string keys) must return InvalidArgument
    // and leave the previous dictionary completely intact in memory AND on disk.
    let err = db
        .query(
            "CREATE OR REPLACE DICTIONARY d_atomic (id UInt64, val String DEFAULT 'BROKEN') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'atomic_src')) LAYOUT(FLAT()) LIFETIME(60)",
        )
        .expect_err("FLAT over string keys must fail");
    assert!(
        matches!(err, DbError::InvalidArgument(_)),
        "expected InvalidArgument, got {err:?}"
    );
    assert_eq!(
        db.query("SELECT dictGet('d_atomic', 'val', 'k0'), dictHas('d_atomic', 'k79')")
            .unwrap()
            .rows[0],
        vec![JsonValue::String("v6".into()), JsonValue::Int(1)]
    );

    // Reopen from disk and confirm the previous dictionary survived untouched.
    drop(db);
    let reopened = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert_eq!(
        reopened
            .query("SELECT dictGet('d_atomic', 'val', 'k0'), dictHas('d_atomic', 'k79')")
            .unwrap()
            .rows[0],
        vec![JsonValue::String("v6".into()), JsonValue::Int(1)]
    );
    let cnt = reopened
        .query("SELECT element_count FROM system.dictionaries WHERE name = 'd_atomic'")
        .unwrap();
    assert_eq!(cnt.rows[0][0], JsonValue::Int(80));
}

#[test]
fn dict_lookup_errors_surface_across_http_clickhouse_and_pgwire() {
    let dir = make_temp_dir("lookup_errors");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.query(
        "CREATE DICTIONARY d_hash (id String, label String DEFAULT 'decl_default') \
         PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(60)",
    )
    .unwrap();
    db.query("INSERT INTO d_hash VALUES ('k1', 'hello')").unwrap();

    db.query(
        "CREATE DICTIONARY d_flat (id UInt64, score Int64 DEFAULT 99) \
         PRIMARY KEY id LAYOUT(FLAT()) LIFETIME(60)",
    )
    .unwrap();
    db.query("INSERT INTO d_flat VALUES (42, 777)").unwrap();

    db.query(
        "CREATE DICTIONARY d_comp (k1 String, k2 String, val String DEFAULT 'cdef') \
         PRIMARY KEY k1, k2 LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(60)",
    )
    .unwrap();
    db.query("INSERT INTO d_comp VALUES ('a', 'b', 'ab_val')")
        .unwrap();

    // Missing key in an EXISTING dictionary must still return declared default / caller default / NULL / 0.
    assert_eq!(
        db.query("SELECT dictGet('d_hash', 'label', 'absent')").unwrap().rows[0][0],
        JsonValue::String("decl_default".into())
    );
    assert_eq!(
        db.query("SELECT dictGetOrDefault('d_hash', 'label', 'absent', 'custom_def')")
            .unwrap()
            .rows[0][0],
        JsonValue::String("custom_def".into())
    );
    assert_eq!(
        db.query("SELECT dictGetOrNull('d_hash', 'label', 'absent')")
            .unwrap()
            .rows[0][0],
        JsonValue::Null
    );
    assert_eq!(
        db.query("SELECT dictHas('d_hash', 'absent')").unwrap().rows[0][0],
        JsonValue::Int(0)
    );
    assert_eq!(
        db.query("SELECT dictGetInt64('d_flat', 'score', 42)").unwrap().rows[0][0],
        JsonValue::Int(777)
    );

    let http_srv =
        spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let pg_cfg = PgWireConfig::new("127.0.0.1:0");
    let pg_srv = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();

    let bad_queries = [
        // Unknown dictionary
        "SELECT dictGet('ghost_dict', 'label', 'k1')",
        "SELECT dictHas('ghost_dict', 'k1')",
        "SELECT dictGetOrDefault('ghost_dict', 'label', 'k1', 'fallback')",
        "SELECT dictGetOrNull('ghost_dict', 'label', 'k1')",
        // Unknown attribute
        "SELECT dictGet('d_hash', 'ghost_attr', 'k1')",
        "SELECT dictGetOrDefault('d_hash', 'ghost_attr', 'k1', 'fallback')",
        "SELECT dictGetOrNull('d_hash', 'ghost_attr', 'k1')",
        // Unparseable FLAT UInt64 key
        "SELECT dictGet('d_flat', 'score', 'not_a_number')",
        "SELECT dictHas('d_flat', 'not_a_number')",
        "SELECT dictGetOrDefault('d_flat', 'score', 'not_a_number', 0)",
        // Wrong key arity
        "SELECT dictGet('d_comp', 'val', 'only_one_part')",
        "SELECT dictHas('d_comp', ('a', 'b', 'extra'))",
        "SELECT dictGet('d_hash', 'label', ('k1', 'extra'))",
    ];

    for q in bad_queries {
        // 1. Direct engine SQL
        assert!(
            db.query(q).is_err(),
            "direct db.query must fail for invalid dictionary lookup: {q}"
        );
        // 2. REST /api/v1/query
        let (st_api, body_api) = http_sql(&http_srv.addr, q, &[]);
        assert!(
            st_api >= 400,
            "/api/v1/query must return non-200 for `{q}`, got {st_api}: {body_api}"
        );
        // 3. ClickHouse HTTP POST /
        let (st_ch, body_ch) = http_raw(
            &http_srv.addr,
            "POST",
            "/",
            &[("Content-Type", "text/plain")],
            q.as_bytes(),
        );
        assert!(
            st_ch >= 400,
            "ClickHouse HTTP must return non-200 for `{q}`, got {st_ch}: {body_ch}"
        );
        // 4. PGwire
        let (ok_pg, err_pg) = pgwire_simple_query_status(&pg_srv.addr, "admin", None, q);
        assert!(
            !ok_pg && !err_pg.is_empty(),
            "PGwire must return an error for `{q}`"
        );
    }

    // Tenant PermissionDenied still returns PermissionDenied (403).
    db.query("CREATE ROLE role_a WRITE API_KEY 'k_err_role_a'")
        .unwrap();
    db.query("GRANT WRITE ON * TO role_a").unwrap();
    db.query("CREATE ROLE role_b WRITE API_KEY 'k_err_role_b'")
        .unwrap();
    db.query("GRANT WRITE ON * TO role_b").unwrap();
    db.query("CREATE POLICY pol_a ON spans FOR role_a USING project_id = 'ta'")
        .unwrap();
    db.query("CREATE POLICY pol_b ON spans FOR role_b USING project_id = 'tb'")
        .unwrap();
    db.query_as_role(
        "CREATE DICTIONARY priv_a (id String, v String DEFAULT '') PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(60)",
        Some("role_a"),
    )
    .unwrap();
    let perm_err = db
        .query_as_role("SELECT dictGet('priv_a', 'v', 'k1')", Some("role_b"))
        .expect_err("cross-tenant dictGet must be denied");
    assert!(
        matches!(perm_err, DbError::PermissionDenied(_)),
        "expected PermissionDenied, got {perm_err:?}"
    );
}

#[test]
fn dictionary_writes_ddl_reload_and_lifetime_invalidate_query_cache() {
    let dir = make_temp_dir("cache_inval");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = true;
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    db.query(
        "CREATE DICTIONARY d_cache (id String, val String DEFAULT 'def') \
         PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(60)",
    )
    .unwrap();
    db.query("INSERT INTO d_cache VALUES ('k1', 'v1')").unwrap();

    let prime_and_assert = |expected: &str| {
        let q = "SELECT dictGet('d_cache', 'val', 'k1')";
        let r1 = db.query(q).unwrap();
        assert_eq!(r1.rows[0][0], JsonValue::String(expected.into()));
        let hits_before = db.stats().unwrap().query_cache_hits;
        let r2 = db.query(q).unwrap();
        assert_eq!(r2.rows[0][0], JsonValue::String(expected.into()));
        assert!(
            db.stats().unwrap().query_cache_hits > hits_before,
            "query cache should hit on repeated identical dictGet"
        );
    };

    // 1. Prime cache with v1, then update via REST POST /api/v1/dictionaries/<name>/rows.
    prime_and_assert("v1");
    let (st, b) = http_raw(
        &srv.addr,
        "POST",
        "/api/v1/dictionaries/d_cache/rows",
        &[],
        br#"[{"id":"k1","val":"v2_rest"}]"#,
    );
    assert_eq!(st, 200, "REST dict upsert failed: {b}");
    prime_and_assert("v2_rest");

    // 2. Update via ClickHouse HTTP INSERT INTO <dict> FORMAT JSONEachRow.
    let ch_body = "INSERT INTO d_cache FORMAT JSONEachRow\n{\"id\":\"k1\",\"val\":\"v3_ch\"}\n";
    let (st, b) = http_raw(
        &srv.addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        ch_body.as_bytes(),
    );
    assert_eq!(st, 200, "ClickHouse HTTP dict insert failed: {b}");
    prime_and_assert("v3_ch");

    // 3. Update via SQL INSERT INTO <dict>.
    db.query("INSERT INTO d_cache VALUES ('k1', 'v4_sql')")
        .unwrap();
    prime_and_assert("v4_sql");

    // 4. Replace via CREATE OR REPLACE DICTIONARY backed by a table.
    db.query(
        "CREATE TABLE cache_src (id String, val String, ver UInt64) \
         ENGINE = ReplacingMergeTree(ver) ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO cache_src VALUES ('k1', 'v5_replace', 1)")
        .unwrap();
    db.query(
        "CREATE OR REPLACE DICTIONARY d_cache (id String, val String DEFAULT 'def') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'cache_src')) LAYOUT(HASHED()) LIFETIME(60)",
    )
    .unwrap();
    prime_and_assert("v5_replace");

    // 5. Update source table (does not update dict yet), re-prime cache with v5_replace,
    //    then RELOAD DICTIONARY must invalidate cache and return v6_reload.
    db.query("INSERT INTO cache_src VALUES ('k1', 'v6_reload', 2)")
        .unwrap();
    prime_and_assert("v5_replace");
    db.query("RELOAD DICTIONARY d_cache").unwrap();
    prime_and_assert("v6_reload");

    // 6. DROP DICTIONARY must invalidate cache so subsequent SELECT returns an error (not cached v6_reload).
    db.query("DROP DICTIONARY d_cache").unwrap();
    assert!(
        db.query("SELECT dictGet('d_cache', 'val', 'k1')").is_err(),
        "dropped dictionary must not be served from query cache"
    );

    // 7. LIFETIME auto-refresh must not be masked by a pre-expiry cached SELECT!
    db.query(
        "CREATE DICTIONARY d_ttl_cache (id String, val String DEFAULT 'def') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'cache_src')) LAYOUT(HASHED()) LIFETIME(2)",
    )
    .unwrap();
    // Update source table right after creation, then cache the pre-expiry answer ('v6_reload').
    db.query("INSERT INTO cache_src VALUES ('k1', 'v7_lifetime', 3)")
        .unwrap();
    let q_ttl = "SELECT dictGet('d_ttl_cache', 'val', 'k1')";
    assert_eq!(
        db.query(q_ttl).unwrap().rows[0][0],
        JsonValue::String("v6_reload".into())
    );
    let hits_pre = db.stats().unwrap().query_cache_hits;
    assert_eq!(
        db.query(q_ttl).unwrap().rows[0][0],
        JsonValue::String("v6_reload".into())
    );
    assert!(db.stats().unwrap().query_cache_hits > hits_pre);

    // Wait for LIFETIME(2) to expire; identical query must refresh and return 'v7_lifetime'!
    thread::sleep(Duration::from_millis(2200));
    assert_eq!(
        db.query(q_ttl).unwrap().rows[0][0],
        JsonValue::String("v7_lifetime".into())
    );
}

#[test]
fn datetime64_dictionary_attributes_dictgetdatetime_restart_and_legacy_repair() {
    let dir = make_temp_dir("datetime64");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query(
            "CREATE TABLE ts_src ( \
                id String, \
                ts3 DateTime64(3), \
                ts6 DateTime64(6), \
                ts9 DateTime64(9), \
                dt DateTime \
             ) ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
        db.query(
            "INSERT INTO ts_src VALUES ( \
                'e1', \
                '2026-04-19 12:34:56.789', \
                '2026-04-19 12:34:56.789123', \
                '2026-04-19 12:34:56.789123456', \
                '2026-04-19 12:34:56' \
             )",
        )
        .unwrap();
        db.query(
            "CREATE DICTIONARY ts_dict ( \
                id String, \
                ts3 DateTime64(3), \
                ts6 DateTime64(6), \
                ts9 DateTime64(9), \
                dt DateTime \
             ) PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'ts_src')) LAYOUT(HASHED()) LIFETIME(60)",
        )
        .unwrap();

        let r = db
            .query(
                "SELECT \
                    dictGet('ts_dict', 'ts3', 'e1'), \
                    dictGet('ts_dict', 'ts6', 'e1'), \
                    dictGet('ts_dict', 'ts9', 'e1'), \
                    dictGet('ts_dict', 'dt', 'e1'), \
                    toYear(dictGet('ts_dict', 'ts3', 'e1')), \
                    dictGetDateTime('ts_dict', 'ts3', 'e1'), \
                    dictGetDateTime('ts_dict', 'ts6', 'e1'), \
                    dictGetDateTime('ts_dict', 'ts9', 'e1'), \
                    dictGetDateTime('ts_dict', 'dt', 'e1'), \
                    toYear(dictGetDateTime('ts_dict', 'ts6', 'e1'))",
            )
            .unwrap();
        assert_eq!(r.rows[0][0], JsonValue::String("2026-04-19 12:34:56.789".into()));
        assert_eq!(r.rows[0][1], JsonValue::String("2026-04-19 12:34:56.789123".into()));
        assert_eq!(r.rows[0][2], JsonValue::String("2026-04-19 12:34:56.789123456".into()));
        assert_eq!(r.rows[0][3], JsonValue::String("2026-04-19 12:34:56".into()));
        assert_eq!(r.rows[0][4], JsonValue::Int(2026));
        assert_eq!(r.rows[0][5], JsonValue::Int(1_776_602_096_789));
        assert_eq!(r.rows[0][6], JsonValue::Int(1_776_602_096_789_123));
        assert_eq!(r.rows[0][7], JsonValue::Int(1_776_602_096_789_123_456));
        assert_eq!(r.rows[0][8], JsonValue::Int(1_776_602_096));
        assert_eq!(r.rows[0][9], JsonValue::Int(2026));

        // Equality against source table DateTime64 columns must match cleanly.
        let eq_r = db
            .query("SELECT id FROM ts_src WHERE dictGet('ts_dict', 'ts3', id) = ts3 AND dictGet('ts_dict', 'ts6', id) = ts6")
            .unwrap();
        assert_eq!(eq_r.rows.len(), 1);
    }

    // Reopen 3 times (triggering reload/persist) and verify zero nested escaping!
    for _ in 0..3 {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let r = db
            .query(
                "SELECT dictGet('ts_dict', 'ts3', 'e1'), dictGetDateTime('ts_dict', 'ts3', 'e1'), toYear(dictGet('ts_dict', 'ts3', 'e1'))",
            )
            .unwrap();
        assert_eq!(r.rows[0][0], JsonValue::String("2026-04-19 12:34:56.789".into()));
        assert_eq!(r.rows[0][1], JsonValue::Int(1_776_602_096_789));
        assert_eq!(r.rows[0][2], JsonValue::Int(2026));
        // Force a re-persist via RELOAD to ensure persistence stays clean.
        db.query("RELOAD DICTIONARY ts_dict").unwrap();
    }

    let persisted = fs::read_to_string(dir.0.join("dictionaries").join("ts_dict.json")).unwrap();
    assert!(
        persisted.contains(r#""ts3":"2026-04-19 12:34:56.789""#),
        "persisted DateTime64 must not be double-quoted: {persisted}"
    );
    assert!(
        !persisted.contains(r#"\"2026-04-19"#),
        "persisted DateTime64 must have zero nested escaping: {persisted}"
    );

    // Simulate a legacy broken persisted file with nested JSON quotes and verify clean repair on open!
    let legacy_broken = persisted.replace(
        r#""ts3":"2026-04-19 12:34:56.789""#,
        r#""ts3":"\"\\\"2026-04-19 12:34:56.789\\\"\"" "#.trim(),
    );
    assert_ne!(legacy_broken, persisted);
    fs::write(dir.0.join("dictionaries").join("ts_dict.json"), legacy_broken).unwrap();

    let repaired_db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let r = repaired_db
        .query(
            "SELECT dictGet('ts_dict', 'ts3', 'e1'), dictGetDateTime('ts_dict', 'ts3', 'e1'), toYear(dictGet('ts_dict', 'ts3', 'e1'))",
        )
        .unwrap();
    assert_eq!(r.rows[0][0], JsonValue::String("2026-04-19 12:34:56.789".into()));
    assert_eq!(r.rows[0][1], JsonValue::Int(1_776_602_096_789));
    assert_eq!(r.rows[0][2], JsonValue::Int(2026));
}

#[test]
fn serve_cli_dictionary_allowed_file_dirs_flag_and_env_enforcement() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 1. `serve --help` must document `--dictionary-allowed-file-dirs`.
    let help = Command::new(bin)
        .args(["serve", "--help"])
        .output()
        .expect("run serve --help");
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_text.contains("--dictionary-allowed-file-dirs"),
        "serve --help must document --dictionary-allowed-file-dirs:\n{help_text}"
    );

    let dir = make_temp_dir("serve_file_dirs");
    let allowed_dir = dir.0.join("allowed");
    let outside_dir = dir.0.join("outside");
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let good_json = allowed_dir.join("good.json");
    fs::write(&good_json, r#"[{"id":"k1","val":"from_file"}]"#).unwrap();

    let outside_json = outside_dir.join("secret.json");
    fs::write(&outside_json, r#"[{"id":"k1","val":"leaked"}]"#).unwrap();

    let big_json = allowed_dir.join("too_big.json");
    {
        let f = File::create(&big_json).unwrap();
        f.set_len(33 * 1024 * 1024).unwrap();
    }

    let keys_file = dir.0.join("api_keys.txt");
    fs::write(&keys_file, "admin:k_admin_fd\nwriter:k_user_fd\n").unwrap();

    // 2. Start `trajectdb serve` with `--dictionary-allowed-file-dirs <allowed_dir>`.
    let srv_nodes = spawn_and_wait_with_retries("serve --dictionary-allowed-file-dirs", 5, |attempt| {
        let addr = format!("127.0.0.1:{}", reserve_distinct_ports(1)[0]);
        let data_dir = dir.0.join(format!("data_flag_{attempt}"));
        let mut cmd = Command::new(bin);
        cmd.args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--bind",
            &addr,
            "--api-keys-file",
            keys_file.to_str().unwrap(),
            "--dictionary-allowed-file-dirs",
            allowed_dir.to_str().unwrap(),
        ]);
        let guard = ChildGuard::spawn(
            cmd,
            dir.0.join(format!("stderr_flag_{attempt}.log")),
            "serve with --dictionary-allowed-file-dirs",
        );
        vec![(addr, guard)]
    });
    let addr = srv_nodes[0].0.clone();
    let _srv = srv_nodes;

    let admin_hdr = [("X-API-Key", "k_admin_fd")];
    let user_hdr = [("X-API-Key", "k_user_fd")];

    // Admin allowed file succeeds!
    let (st, body) = http_sql(
        &addr,
        &format!(
            "CREATE DICTIONARY f_good (id String, val String DEFAULT '') \
             PRIMARY KEY id SOURCE(FILE(PATH '{}')) LAYOUT(HASHED()) LIFETIME(60)",
            good_json.display()
        ),
        &admin_hdr,
    );
    assert_eq!(st, 200, "allowed FILE dictionary should succeed: {body}");
    let (st, body) = http_sql(&addr, "SELECT dictGet('f_good', 'val', 'k1')", &admin_hdr);
    assert_eq!(st, 200, "dictGet f_good: {body}");
    assert_eq!(query_rows_from_json(&body), vec![vec!["from_file".to_string()]]);

    // Non-allowed path rejected with 403!
    let (st, body) = http_sql(
        &addr,
        &format!(
            "CREATE DICTIONARY f_out (id String, val String DEFAULT '') \
             PRIMARY KEY id SOURCE(FILE(PATH '{}')) LAYOUT(HASHED()) LIFETIME(60)",
            outside_json.display()
        ),
        &admin_hdr,
    );
    assert_eq!(st, 403, "outside-allowlist FILE dict must be 403, got {st}: {body}");

    // Non-admin role rejected with 403!
    let (st, body) = http_sql(
        &addr,
        &format!(
            "CREATE DICTIONARY f_nonadmin (id String, val String DEFAULT '') \
             PRIMARY KEY id SOURCE(FILE(PATH '{}')) LAYOUT(HASHED()) LIFETIME(60)",
            good_json.display()
        ),
        &user_hdr,
    );
    assert_eq!(st, 403, "non-admin FILE dict must be 403, got {st}: {body}");

    // >32 MiB file rejected (413 Payload Too Large)!
    let (st, body) = http_sql(
        &addr,
        &format!(
            "CREATE DICTIONARY f_big (id String, val String DEFAULT '') \
             PRIMARY KEY id SOURCE(FILE(PATH '{}')) LAYOUT(HASHED()) LIFETIME(60)",
            big_json.display()
        ),
        &admin_hdr,
    );
    assert!(
        st == 413 || st == 403,
        ">32 MiB FILE dict must be rejected (413/403), got {st}: {body}"
    );

    // FIFO inside allowed dir rejected with 403!
    #[cfg(unix)]
    {
        let fifo = allowed_dir.join("pipe.json");
        if Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success())
        {
            let (st, body) = http_sql(
                &addr,
                &format!(
                    "CREATE DICTIONARY f_fifo (id String, val String DEFAULT '') \
                     PRIMARY KEY id SOURCE(FILE(PATH '{}')) LAYOUT(HASHED()) LIFETIME(60)",
                    fifo.display()
                ),
                &admin_hdr,
            );
            assert_eq!(st, 403, "FIFO FILE dict must be 403, got {st}: {body}");
        }
    }

    // 3. Also verify TRAJECTDB_DICTIONARY_ALLOWED_FILE_DIRS env var works!
    let env_nodes = spawn_and_wait_with_retries("serve TRAJECTDB_DICTIONARY_ALLOWED_FILE_DIRS", 5, |attempt| {
        let addr_env = format!("127.0.0.1:{}", reserve_distinct_ports(1)[0]);
        let data_dir = dir.0.join(format!("data_env_{attempt}"));
        let mut cmd = Command::new(bin);
        cmd.args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--bind",
            &addr_env,
        ])
        .env(
            "TRAJECTDB_DICTIONARY_ALLOWED_FILE_DIRS",
            allowed_dir.to_str().unwrap(),
        );
        let guard = ChildGuard::spawn(
            cmd,
            dir.0.join(format!("stderr_env_{attempt}.log")),
            "serve with TRAJECTDB_DICTIONARY_ALLOWED_FILE_DIRS",
        );
        vec![(addr_env, guard)]
    });
    let addr_env = env_nodes[0].0.clone();
    let _srv_env = env_nodes;
    let (st, body) = http_sql(
        &addr_env,
        &format!(
            "CREATE DICTIONARY f_env (id String, val String DEFAULT '') \
             PRIMARY KEY id SOURCE(FILE(PATH '{}')) LAYOUT(HASHED()) LIFETIME(60)",
            good_json.display()
        ),
        &[],
    );
    assert_eq!(st, 200, "env-configured FILE dict should succeed: {body}");
    let (st, body) = http_sql(&addr_env, "SELECT dictGet('f_env', 'val', 'k1')", &[]);
    assert_eq!(st, 200, "dictGet f_env: {body}");
    assert_eq!(query_rows_from_json(&body), vec![vec!["from_file".to_string()]]);
}

#[test]
fn reload_dictionary_missing_dropped_or_renamed_source_table_returns_not_found() {
    let dir = make_temp_dir("reload_missing");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // 1. Dropped source table -> RELOAD DICTIONARY and SYSTEM RELOAD DICTIONARY fail with NotFound naming table.
    db.query("CREATE TABLE drop_src (id String, v String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO drop_src VALUES ('k1', 'v1')").unwrap();
    db.query(
        "CREATE DICTIONARY d_drop (id String, v String DEFAULT '') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'drop_src')) LAYOUT(HASHED()) LIFETIME(60)",
    )
    .unwrap();
    db.query("DROP TABLE drop_src").unwrap();

    let err1 = db
        .query("RELOAD DICTIONARY d_drop")
        .expect_err("RELOAD over dropped source table must fail");
    assert!(
        matches!(err1, DbError::NotFound(ref m) if m.contains("drop_src")),
        "expected NotFound naming drop_src, got {err1:?}"
    );
    let err2 = db
        .query("SYSTEM RELOAD DICTIONARY d_drop")
        .expect_err("SYSTEM RELOAD over dropped source table must fail");
    assert!(
        matches!(err2, DbError::NotFound(ref m) if m.contains("drop_src")),
        "expected NotFound naming drop_src, got {err2:?}"
    );

    // 2. Renamed source table -> RELOAD DICTIONARY fails with NotFound naming old table.
    db.query("CREATE TABLE ren_old (id String, v String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO ren_old VALUES ('k1', 'v1')").unwrap();
    db.query(
        "CREATE DICTIONARY d_ren (id String, v String DEFAULT '') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'ren_old')) LAYOUT(HASHED()) LIFETIME(60)",
    )
    .unwrap();
    db.query("RENAME TABLE ren_old TO ren_new").unwrap();
    let err3 = db
        .query("RELOAD DICTIONARY d_ren")
        .expect_err("RELOAD over renamed source table must fail");
    assert!(
        matches!(err3, DbError::NotFound(ref m) if m.contains("ren_old")),
        "expected NotFound naming ren_old, got {err3:?}"
    );

    // 3. Qualified CLICKHOUSE(TABLE 'asrc' DB 'analytics') works cleanly while present, then fails NotFound when dropped.
    db.query("CREATE DATABASE analytics").unwrap();
    db.query("CREATE TABLE analytics.asrc (id String, v String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO analytics.asrc VALUES ('k1', 'from_analytics')")
        .unwrap();
    db.query(
        "CREATE DICTIONARY adict (id String, v String DEFAULT '') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'asrc' DB 'analytics')) LAYOUT(HASHED()) LIFETIME(60)",
    )
    .unwrap();
    assert_eq!(
        db.query("SELECT dictGet('adict', 'v', 'k1')").unwrap().rows[0][0],
        JsonValue::String("from_analytics".into())
    );
    db.query("INSERT INTO analytics.asrc VALUES ('k2', 'second_row')")
        .unwrap();
    db.query("RELOAD DICTIONARY adict").unwrap();
    assert_eq!(
        db.query("SELECT dictGet('adict', 'v', 'k2')").unwrap().rows[0][0],
        JsonValue::String("second_row".into())
    );

    db.query("DROP TABLE analytics.asrc").unwrap();
    let err4 = db
        .query("RELOAD DICTIONARY adict")
        .expect_err("RELOAD over dropped analytics.asrc must fail");
    assert!(
        matches!(err4, DbError::NotFound(ref m) if m.contains("asrc") && m.contains("adict")),
        "expected NotFound naming asrc and adict, got {err4:?}"
    );
}

#[test]
fn describe_table_dictionary_and_coordinator_sql_insert_into_dictionary() {
    let dir = make_temp_dir("describe_coord_insert");

    // 1. Standalone DESCRIBE TABLE <dict> reports actual key + attribute columns (not placeholder `column String`).
    {
        let db = TrajectDb::open(DbConfig::new(dir.0.join("standalone"))).unwrap();
        db.query(
            "CREATE DICTIONARY desc_flat ( \
                id UInt64, \
                label String DEFAULT '', \
                ts DateTime64(3), \
                opt Nullable(Int64) \
             ) PRIMARY KEY id LAYOUT(FLAT()) LIFETIME(60)",
        )
        .unwrap();
        let desc = db.query("DESCRIBE TABLE desc_flat").unwrap();
        let cols: Vec<(String, String)> = desc
            .rows
            .iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap_or("").to_string(),
                    r[1].as_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        assert_eq!(
            cols,
            vec![
                ("id".to_string(), "UInt64".to_string()),
                ("label".to_string(), "String".to_string()),
                ("ts".to_string(), "DateTime64(3)".to_string()),
                ("opt".to_string(), "Nullable(Int64)".to_string()),
            ]
        );
    }

    // 2. Multi-Raft 2-shard cluster + coordinator: DESCRIBE TABLE <dict>, positional SQL INSERT,
    //    explicit-column SQL INSERT, and ClickHouse HTTP JSONEachRow INSERT fan out to EVERY shard!
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let mut http0 = String::new();
    let mut http1 = String::new();
    let mut raft0 = String::new();
    let mut raft1 = String::new();
    let _shards = spawn_and_wait_with_retries("2-shard Multi-Raft cluster", 5, |attempt| {
        let ports = reserve_distinct_ports(4);
        http0 = format!("127.0.0.1:{}", ports[0]);
        raft0 = format!("127.0.0.1:{}", ports[1]);
        http1 = format!("127.0.0.1:{}", ports[2]);
        raft1 = format!("127.0.0.1:{}", ports[3]);

        let spawn_mr_shard = |name: &str, shard_id: &str, node_id: &str, http_addr: &str, raft_addr: &str| {
            let peers = format!("{node_id}={raft_addr}");
            let data_dir = Path::new(&dir.0).join(format!("{name}_{attempt}"));
            let mut cmd = Command::new(bin);
            cmd.args([
                "serve",
                "--bind",
                http_addr,
                "--data",
                data_dir.to_str().unwrap(),
                "--multi-raft-shard-id",
                shard_id,
                "--multi-raft-node-id",
                node_id,
                "--multi-raft-bind",
                raft_addr,
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "40",
                "--multi-raft-election-timeout-ms",
                "160",
            ]);
            ChildGuard::spawn(
                cmd,
                dir.0.join(format!("stderr_{name}_{attempt}.log")),
                "Multi-Raft shard",
            )
        };

        let s0 = spawn_mr_shard("mr_s0", "0", "1", &http0, &raft0);
        let s1 = spawn_mr_shard("mr_s1", "1", "2", &http1, &raft1);
        vec![(http0.clone(), s0), (http1.clone(), s1)]
    });

    let mr_spec = format!("0=1@http://{http0}|{raft0},1=2@http://{http1}|{raft1}");
    let coord_nodes = spawn_and_wait_with_retries("2-shard Multi-Raft coordinator", 5, |attempt| {
        let coord_addr = format!("127.0.0.1:{}", reserve_distinct_ports(1)[0]);
        let mut cmd = Command::new(bin);
        cmd.args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--multi-raft-shards",
            &mr_spec,
        ]);
        let guard = ChildGuard::spawn(
            cmd,
            dir.0.join(format!("stderr_coord_2s_{attempt}.log")),
            "Multi-Raft coordinator",
        );
        vec![(coord_addr, guard)]
    });
    let coord_addr = coord_nodes[0].0.clone();
    let _coord = coord_nodes;

    // Wait briefly for both single-node Raft groups to elect themselves leader.
    let create_sql = "CREATE DICTIONARY coord_dict (id String, label String DEFAULT '', score Int64 DEFAULT 0) \
                      PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(60)";
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut created = false;
    while Instant::now() < deadline {
        let (st, _) = http_sql(&coord_addr, create_sql, &[]);
        if st == 200 {
            created = true;
            break;
        }
        thread::sleep(Duration::from_millis(120));
    }
    assert!(created, "CREATE DICTIONARY via Multi-Raft coordinator failed to succeed");

    // DESCRIBE TABLE <dict> through coordinator returns real schema columns.
    let (st, body) = http_sql(&coord_addr, "DESCRIBE TABLE coord_dict", &[]);
    assert_eq!(st, 200, "coordinator DESCRIBE TABLE coord_dict: {body}");
    assert_eq!(
        query_rows_from_json(&body),
        vec![
            vec!["id".to_string(), "String".to_string()],
            vec!["label".to_string(), "String".to_string()],
            vec!["score".to_string(), "Int64".to_string()],
        ]
    );

    // Positional SQL INSERT INTO <dict> VALUES (...) through coordinator.
    let (st, body) = http_sql(
        &coord_addr,
        "INSERT INTO coord_dict VALUES ('k1', 'alpha', 10)",
        &[],
    );
    assert_eq!(st, 200, "positional SQL INSERT INTO coord_dict failed: {body}");

    // Explicit-column SQL INSERT INTO <dict> (cols) VALUES (...) through coordinator.
    let (st, body) = http_sql(
        &coord_addr,
        "INSERT INTO coord_dict (id, score, label) VALUES ('k2', 20, 'beta')",
        &[],
    );
    assert_eq!(st, 200, "explicit-column SQL INSERT INTO coord_dict failed: {body}");

    // ClickHouse HTTP INSERT INTO <dict> FORMAT JSONEachRow through coordinator.
    let ch_payload =
        "INSERT INTO coord_dict FORMAT JSONEachRow\n{\"id\":\"k3\",\"label\":\"gamma\",\"score\":30}\n";
    let (st, body) = http_raw(
        &coord_addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        ch_payload.as_bytes(),
    );
    assert_eq!(st, 200, "ClickHouse HTTP INSERT INTO coord_dict failed: {body}");

    // Every shard individually AND the coordinator must see ALL 3 rows identically!
    let verify_sql = "SELECT \
        dictGet('coord_dict', 'label', 'k1'), dictGetInt64('coord_dict', 'score', 'k1'), \
        dictGet('coord_dict', 'label', 'k2'), dictGetInt64('coord_dict', 'score', 'k2'), \
        dictGet('coord_dict', 'label', 'k3'), dictGetInt64('coord_dict', 'score', 'k3')";
    let expected = vec![vec![
        "alpha".to_string(),
        "10".to_string(),
        "beta".to_string(),
        "20".to_string(),
        "gamma".to_string(),
        "30".to_string(),
    ]];
    for addr in [&coord_addr, &http0, &http1] {
        let (st, body) = http_sql(addr, verify_sql, &[]);
        assert_eq!(st, 200, "verify dictGet on {addr}: {body}");
        assert_eq!(
            query_rows_from_json(&body),
            expected,
            "mismatch on {addr}: {body}"
        );
    }

    // Table-vs-dictionary collision (case-insensitive custom table `prices` vs dictionary `Prices`):
    // coordinator must match shard resolution order and route inserts into the custom table.
    let (st, body) = http_sql(
        &coord_addr,
        "CREATE TABLE prices (k String, v Float64) ENGINE = MergeTree() ORDER BY k",
        &[],
    );
    assert_eq!(st, 200, "CREATE TABLE prices failed: {body}");
    let (st, body) = http_sql(
        &coord_addr,
        "CREATE DICTIONARY Prices (k String, v Float64 DEFAULT 0.0) PRIMARY KEY k LAYOUT(HASHED()) LIFETIME(0)",
        &[],
    );
    assert_eq!(st, 200, "CREATE DICTIONARY Prices failed: {body}");

    let (st, body) = http_sql(&coord_addr, "INSERT INTO prices VALUES ('k1', 1.5)", &[]);
    assert_eq!(st, 200, "SQL INSERT INTO prices via coordinator failed: {body}");
    let (st, body) = http_raw(
        &coord_addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        b"INSERT INTO prices FORMAT JSONEachRow\n{\"k\":\"k2\",\"v\":2.5}\n",
    );
    assert_eq!(st, 200, "JSONEachRow INSERT INTO prices via coordinator failed: {body}");

    let (st, body) = http_sql(&coord_addr, "SELECT count() FROM prices", &[]);
    assert_eq!(st, 200, "count prices: {body}");
    assert_eq!(query_rows_from_json(&body), vec![vec!["2".to_string()]]);
    let (st, body) = http_sql(
        &coord_addr,
        "SELECT dictHas('Prices', 'k1'), dictHas('Prices', 'k2')",
        &[],
    );
    assert_eq!(st, 200, "dictHas Prices: {body}");
    assert_eq!(
        query_rows_from_json(&body),
        vec![vec!["0".to_string(), "0".to_string()]]
    );
}

#[test]
fn multi_raft_two_replica_table_dictionary_no_unreplicated_refresh_divergence() {
    let dir = make_temp_dir("mr_two_rep_table_dict");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let mut http1 = String::new();
    let mut raft1 = String::new();
    let mut http2 = String::new();
    let mut raft2 = String::new();
    let _replicas = spawn_and_wait_with_retries("2-replica Multi-Raft shard", 5, |attempt| {
        let ports = reserve_distinct_ports(4);
        http1 = format!("127.0.0.1:{}", ports[0]);
        raft1 = format!("127.0.0.1:{}", ports[1]);
        http2 = format!("127.0.0.1:{}", ports[2]);
        raft2 = format!("127.0.0.1:{}", ports[3]);
        let peers = format!("1={raft1},2={raft2}");

        let spawn_replica = |name: &str, node_id: &str, http_addr: &str, raft_addr: &str| {
            let data_dir = Path::new(&dir.0).join(format!("{name}_{attempt}"));
            let mut cmd = Command::new(bin);
            cmd.args([
                "serve",
                "--bind",
                http_addr,
                "--data",
                data_dir.to_str().unwrap(),
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                node_id,
                "--multi-raft-bind",
                raft_addr,
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "40",
                "--multi-raft-election-timeout-ms",
                "160",
            ]);
            ChildGuard::spawn(
                cmd,
                dir.0.join(format!("stderr_{name}_{attempt}.log")),
                "Multi-Raft replica",
            )
        };

        let r1 = spawn_replica("rep1", "1", &http1, &raft1);
        let r2 = spawn_replica("rep2", "2", &http2, &raft2);
        vec![(http1.clone(), r1), (http2.clone(), r2)]
    });

    let mr_spec = format!("0=1@http://{http1}|{raft1}+2@http://{http2}|{raft2}");
    let coord_nodes = spawn_and_wait_with_retries("2-replica Multi-Raft coordinator", 5, |attempt| {
        let coord_addr = format!("127.0.0.1:{}", reserve_distinct_ports(1)[0]);
        let mut cmd = Command::new(bin);
        cmd.args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--multi-raft-shards",
            &mr_spec,
        ]);
        let guard = ChildGuard::spawn(
            cmd,
            dir.0.join(format!("stderr_coord_2r_{attempt}.log")),
            "Multi-Raft coordinator",
        );
        vec![(coord_addr, guard)]
    });
    let coord_addr = coord_nodes[0].0.clone();
    let _coord = coord_nodes;

    // Wait for Raft leader election and create source + destination tables.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut ready = false;
    while Instant::now() < deadline {
        let (st, _) = http_sql(
            &coord_addr,
            "CREATE TABLE mr_src (id String, v String) ENGINE = MergeTree() ORDER BY id",
            &[],
        );
        if st == 200 {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(120));
    }
    assert!(ready, "Multi-Raft 2-replica shard failed to elect leader");

    let (st, body) = http_sql(
        &coord_addr,
        "CREATE TABLE mr_dst (id String, v String) ENGINE = MergeTree() ORDER BY id",
        &[],
    );
    assert_eq!(st, 200, "CREATE TABLE mr_dst: {body}");
    let (st, body) = http_sql(
        &coord_addr,
        "INSERT INTO mr_src VALUES ('k1', 'v1')",
        &[],
    );
    assert_eq!(st, 200, "INSERT k1 into mr_src: {body}");
    let (st, body) = http_sql(
        &coord_addr,
        "CREATE DICTIONARY mr_dict (id String, v String DEFAULT 'unset') PRIMARY KEY id \
         SOURCE(CLICKHOUSE(TABLE 'mr_src')) LAYOUT(HASHED()) LIFETIME(1)",
        &[],
    );
    assert_eq!(st, 200, "CREATE DICTIONARY mr_dict: {body}");
    let (st, body) = http_sql(
        &coord_addr,
        "INSERT INTO mr_src VALUES ('k2', 'v2')",
        &[],
    );
    assert_eq!(st, 200, "INSERT k2 into mr_src: {body}");

    // Confirm both replicas have applied mr_dict and both mr_src rows before testing expiry.
    for addr in [&http1, &http2] {
        let sync_deadline = Instant::now() + Duration::from_secs(20);
        let mut synced = false;
        while Instant::now() < sync_deadline {
            let (st_d, body_d) = http_sql(addr, "SELECT dictGet('mr_dict', 'v', 'k1')", &[]);
            let (st_c, body_c) = http_sql(addr, "SELECT count() FROM mr_src", &[]);
            if st_d == 200
                && query_rows_from_json(&body_d) == vec![vec!["v1".to_string()]]
                && st_c == 200
                && query_rows_from_json(&body_c) == vec![vec!["2".to_string()]]
            {
                synced = true;
                break;
            }
            thread::sleep(Duration::from_millis(80));
        }
        assert!(synced, "replica {addr} did not apply mr_dict and mr_src rows");
    }

    // Wait past LIFETIME(1), then query replica 1 ONLY. Multi-Raft replicas must NOT refresh
    // table dictionaries outside replicated Raft commands.
    thread::sleep(Duration::from_millis(1500));
    let (st, body) = http_sql(&http1, "SELECT dictGet('mr_dict', 'v', 'k2')", &[]);
    assert_eq!(st, 200, "replica 1 dictGet after expiry: {body}");
    assert_eq!(
        query_rows_from_json(&body),
        vec![vec!["unset".to_string()]],
        "replica 1 must not auto-refresh table dictionary outside Raft"
    );

    // Replicated write referencing dictGet must store identical rows on BOTH replicas.
    let (st, body) = http_sql(
        &coord_addr,
        "INSERT INTO mr_dst VALUES ('k2', dictGet('mr_dict', 'v', 'k2'))",
        &[],
    );
    assert_eq!(st, 200, "replicated INSERT with dictGet: {body}");

    // Wait briefly for follower catch-up and compare both replicas directly.
    let expected_dst = vec![vec!["k2".to_string(), "unset".to_string()]];
    for addr in [&http1, &http2] {
        let catchup_deadline = Instant::now() + Duration::from_secs(20);
        let mut matched = false;
        let mut last_body = String::new();
        while Instant::now() < catchup_deadline {
            let (st, body) = http_sql(addr, "SELECT id, v FROM mr_dst ORDER BY id", &[]);
            if st == 200 && query_rows_from_json(&body) == expected_dst {
                matched = true;
                break;
            }
            last_body = body;
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            matched,
            "replica {addr} diverged or failed to apply mr_dst: {last_body}"
        );
    }

    // Explicit replicated RELOAD DICTIONARY updates BOTH replicas identically.
    let (st, body) = http_sql(&coord_addr, "RELOAD DICTIONARY mr_dict", &[]);
    assert_eq!(st, 200, "RELOAD DICTIONARY mr_dict: {body}");
    for addr in [&http1, &http2] {
        let catchup_deadline = Instant::now() + Duration::from_secs(20);
        let mut matched = false;
        let mut last_body = String::new();
        while Instant::now() < catchup_deadline {
            let (st, body) = http_sql(addr, "SELECT dictGet('mr_dict', 'v', 'k2')", &[]);
            if st == 200 && query_rows_from_json(&body) == vec![vec!["v2".to_string()]] {
                matched = true;
                break;
            }
            last_body = body;
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            matched,
            "replica {addr} did not apply RELOAD DICTIONARY mr_dict: {last_body}"
        );
    }
}

#[test]
fn multiraft_migration_split_source_and_seeded_source() {
    let dir = make_temp_dir("mr_mig_split_dict");
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let mut http0 = String::new();
    let mut http1 = String::new();
    let mut raft0 = String::new();
    let mut raft1 = String::new();
    let _shards = spawn_and_wait_with_retries("2-shard Multi-Raft cluster", 5, |attempt| {
        let ports = reserve_distinct_ports(4);
        http0 = format!("127.0.0.1:{}", ports[0]);
        raft0 = format!("127.0.0.1:{}", ports[1]);
        http1 = format!("127.0.0.1:{}", ports[2]);
        raft1 = format!("127.0.0.1:{}", ports[3]);

        let spawn_mr_shard =
            |name: &str, shard_id: &str, node_id: &str, http_addr: &str, raft_addr: &str| {
                let peers = format!("{node_id}={raft_addr}");
                let data_dir = Path::new(&dir.0).join(format!("{name}_{attempt}"));
                let mut cmd = Command::new(bin);
                cmd.args([
                    "serve",
                    "--bind",
                    http_addr,
                    "--data",
                    data_dir.to_str().unwrap(),
                    "--multi-raft-shard-id",
                    shard_id,
                    "--multi-raft-node-id",
                    node_id,
                    "--multi-raft-bind",
                    raft_addr,
                    "--multi-raft-peers",
                    &peers,
                    "--multi-raft-heartbeat-ms",
                    "40",
                    "--multi-raft-election-timeout-ms",
                    "160",
                ]);
                ChildGuard::spawn(
                    cmd,
                    dir.0.join(format!("stderr_{name}_{attempt}.log")),
                    "Multi-Raft shard",
                )
            };

        let s0 = spawn_mr_shard("mr_s0", "0", "1", &http0, &raft0);
        let s1 = spawn_mr_shard("mr_s1", "1", "2", &http1, &raft1);
        vec![(http0.clone(), s0), (http1.clone(), s1)]
    });

    let mr_spec = format!("0=1@http://{http0}|{raft0},1=2@http://{http1}|{raft1}");
    let coord_nodes = spawn_and_wait_with_retries("2-shard Multi-Raft coordinator", 5, |attempt| {
        let coord_addr = format!("127.0.0.1:{}", reserve_distinct_ports(1)[0]);
        let mut cmd = Command::new(bin);
        cmd.args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--multi-raft-shards",
            &mr_spec,
        ]);
        let guard = ChildGuard::spawn(
            cmd,
            dir.0.join(format!("stderr_coord_mr_{attempt}.log")),
            "Multi-Raft coordinator",
        );
        vec![(coord_addr, guard)]
    });
    let coord_addr = coord_nodes[0].0.clone();
    let _coord = coord_nodes;

    // Wait for both single-node Raft groups to elect leader via CREATE TABLE.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut ready = false;
    while Instant::now() < deadline {
        let (st, _) = http_sql(
            &coord_addr,
            "CREATE TABLE IF NOT EXISTS accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
            &[],
        );
        if st == 200 {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(120));
    }
    assert!(ready, "Multi-Raft coordinator failed to elect leaders");

    let (st, body) = http_sql(&coord_addr, "INSERT INTO accounts VALUES ('u1','pro')", &[]);
    assert_eq!(st, 200, "insert accounts: {body}");

    let post_mig = |version: &str, name: &str, statements: &[&str]| -> (u16, String) {
        let mut m = std::collections::BTreeMap::new();
        m.insert("version".to_string(), JsonValue::String(version.to_string()));
        m.insert("name".to_string(), JsonValue::String(name.to_string()));
        m.insert(
            "checksum".to_string(),
            JsonValue::String(format!("abcd{version}")),
        );
        m.insert(
            "statements".to_string(),
            JsonValue::Array(
                statements
                    .iter()
                    .map(|s| JsonValue::String((*s).to_string()))
                    .collect(),
            ),
        );
        let payload = JsonValue::Object(m).to_canonical_string();
        http_raw(
            &coord_addr,
            "POST",
            "/api/v1/admin/migrations/record",
            &[],
            payload.as_bytes(),
        )
    };

    // Split source migration on Multi-Raft must NOT be refused; it returns 200 with a warning.
    let (st, body) = post_mig(
        "301",
        "mr_split_acc_dict",
        &[
            "CREATE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        ],
    );
    assert_eq!(
        st, 200,
        "Multi-Raft migration creating dictionary over split table must return 200 with warning: {body}"
    );
    let mig_doc = json::parse(&body).expect("parse migration json");
    let warnings = mig_doc
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("expected warnings array on split-source Multi-Raft migration");
    assert!(
        warnings.iter().filter_map(|v| v.as_str()).any(|w| {
            w.contains("dictionary 'acc'")
                && w.contains("accounts")
                && w.contains("is not complete on every shard")
                && !w.contains("could not be compared")
        }),
        "warnings must state accounts is not complete on every shard (and not 'could not be compared'): {warnings:?}"
    );
    assert!(
        !warnings
            .iter()
            .filter_map(|v| v.as_str())
            .any(|w| w.contains("could not be compared")),
        "Multi-Raft split-source migration must not emit 'could not be compared': {warnings:?}"
    );

    for addr in [&http0, &http1] {
        let (st, raw) = http_raw(addr, "GET", "/api/v1/admin/migrations", &[], &[]);
        assert_eq!(st, 200);
        let doc = json::parse(&raw).unwrap();
        assert_eq!(
            doc.get("count").and_then(|v| v.as_u64()),
            Some(1),
            "migration 301 must be recorded on {addr}"
        );
    }

    // Migration-seeded source on Multi-Raft must still succeed (both 1-step and 2-step).
    let (st, body) = post_mig(
        "302",
        "mr_seeded_one",
        &[
            "CREATE TABLE mr_seeded (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
            "INSERT INTO mr_seeded VALUES ('u1','pro')",
            "CREATE DICTIONARY mr_seeded_dict (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'mr_seeded')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        ],
    );
    assert_eq!(st, 200, "Multi-Raft seeded migration must succeed: {body}");
    assert!(
        json::parse(&body).unwrap().get("warnings").is_none(),
        "Multi-Raft seeded migration with equal rows must omit warnings: {body}"
    );
    for addr in [&http0, &http1] {
        let (st, resp) = http_sql(addr, "SELECT dictGetString('mr_seeded_dict','plan','u1')", &[]);
        assert_eq!(st, 200, "dictGetString on {addr}: {resp}");
        assert_eq!(
            query_rows_from_json(&resp),
            vec![vec!["pro".to_string()]],
            "Multi-Raft shard {addr} must have mr_seeded_dict populated: {resp}"
        );
    }
}


#[test]
fn multiraft_three_replicas_leader_not_first_no_false_400() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorConfig,
    };
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::engine::{DbConfig, TrajectDb};
    use trajectdb::server::http::spawn_server;

    let dir = make_temp_dir("mr_3rep_leader_not_first");

    let spawn_3rep_shard = |shard_id: u32, base_node_id: u64| {
        let mut nodes = Vec::new();
        let mut dbs = Vec::new();
        let mut http_srvs = Vec::new();
        let mut http_addrs = Vec::new();
        for i in 0..3u64 {
            let nid = base_node_id + i;
            let data = dir.0.join(format!("s{shard_id}_n{nid}"));
            let mut ncfg = MultiRaftNodeConfig::new(nid, "127.0.0.1:0", &data);
            ncfg.heartbeat_ms = 40;
            ncfg.election_timeout_ms = 160;
            let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn MultiRaftClusterNode");
            let db = Arc::new(TrajectDb::open(DbConfig::new(&data)).expect("open TrajectDb"));
            let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).expect("spawn http server");
            let http_addr = format!("http://{}", srv.addr);
            nodes.push(node);
            dbs.push(db);
            http_srvs.push(srv);
            http_addrs.push(http_addr);
        }
        for i in 0..3usize {
            let self_id = nodes[i].node_id();
            let peers: HashMap<u64, String> = nodes
                .iter()
                .filter(|n| n.node_id() != self_id)
                .map(|n| (n.node_id(), n.addr().to_string()))
                .collect();
            nodes[i]
                .add_shard(shard_id, peers, dbs[i].clone(), None)
                .expect("add shard");
        }
        // Wait for elected leader to commit its initial no-op.
        let deadline = Instant::now() + Duration::from_secs(15);
        let leader_idx = loop {
            if let Some(pos) = nodes.iter().position(|n| {
                n.shard_status(shard_id)
                    .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
            }) {
                break pos;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for shard {shard_id} leader"
            );
            thread::sleep(Duration::from_millis(30));
        };
        (nodes, dbs, http_srvs, http_addrs, leader_idx)
    };

    let (s0_nodes, s0_dbs, s0_srvs, s0_http, s0_leader) = spawn_3rep_shard(0, 1);
    let (s1_nodes, s1_dbs, s1_srvs, s1_http, s1_leader) = spawn_3rep_shard(1, 11);

    // Order BOTH shards so a follower is FIRST and the leader is LAST in the configured list.
    let s0_lag = (s0_leader + 1) % 3;
    let s0_other = (s0_leader + 2) % 3;
    let s0_order = [s0_lag, s0_other, s0_leader];

    let s1_lag = (s1_leader + 1) % 3;
    let s1_other = (s1_leader + 2) % 3;
    let s1_order = [s1_lag, s1_other, s1_leader];

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, s0_order.iter().map(|&i| s0_http[i].clone()).collect());
    ring.add_shard(1, s1_order.iter().map(|&i| s1_http[i].clone()).collect());

    let mut replicas: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    replicas.insert(
        0,
        s0_order
            .iter()
            .map(|&i| {
                ShardReplicaEndpoint::new(
                    s0_nodes[i].node_id(),
                    0,
                    s0_http[i].clone(),
                    s0_nodes[i].addr().to_string(),
                )
            })
            .collect(),
    );
    replicas.insert(
        1,
        s1_order
            .iter()
            .map(|&i| {
                ShardReplicaEndpoint::new(
                    s1_nodes[i].node_id(),
                    1,
                    s1_http[i].clone(),
                    s1_nodes[i].addr().to_string(),
                )
            })
            .collect(),
    );
    let router = Arc::new(ShardLeaderRouter::with_replicas(replicas, None, "localhost"));
    let cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_multi_raft_router(router)
        .with_broadcast_dimension_tables(["accounts"]);
    let coord = spawn_coordinator_with_config(ring, cfg).expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    // 1. Create `accounts` across all replicas of both shards, and wait until the first-listed
    //    follower on shard 0 has applied the physical table.
    let (st, body) = http_sql(
        &coord_addr,
        "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
        &[],
    );
    assert_eq!(st, 200, "create accounts: {body}");
    let lag0_http_addr = s0_http[s0_lag].strip_prefix("http://").unwrap().to_string();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, resp) = http_sql(&lag0_http_addr, "SELECT count() FROM accounts FINAL", &[]);
        if st == 200 && query_rows_from_json(&resp) == vec![vec!["0".to_string()]] {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "first-listed follower did not apply CREATE TABLE accounts: {st} {resp}"
        );
        thread::sleep(Duration::from_millis(40));
    }

    // 2. Stop ONLY the Raft node of the first-listed follower (`s0_lag`) while keeping its HTTP
    //    server live so it continues answering HTTP 200 with 0 rows for `accounts`!
    s0_nodes[s0_lag].stop();

    // 3. Insert a row through the coordinator (broadcast to both shards; shard 0 commits via
    //    quorum `{s0_other, s0_leader}` while `s0_lag` stays at 0 rows).
    let (st, body) = http_sql(&coord_addr, "INSERT INTO accounts VALUES ('u1','pro')", &[]);
    assert_eq!(st, 200, "insert accounts: {body}");

    // Confirm the first server in shard 0's configured list is still live AND behind (0 rows).
    let (st, stale_resp) = http_sql(&lag0_http_addr, "SELECT count() FROM accounts FINAL", &[]);
    assert_eq!(st, 200, "lagging follower HTTP must still answer 200: {stale_resp}");
    assert_eq!(
        query_rows_from_json(&stale_resp),
        vec![vec!["0".to_string()]],
        "first-listed follower must still hold 0 rows: {stale_resp}"
    );

    // 4. CREATE DICTIONARY through coordinator must ask the leader first (not the stale first
    //    server in the list) -> 200, no false 400!
    let (st, body) = http_sql(
        &coord_addr,
        "CREATE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        &[],
    );
    assert_eq!(
        st, 200,
        "3-replica Multi-Raft CREATE DICTIONARY with leader not first must not return false 400: {body}"
    );
    assert!(
        !body.contains("warnings"),
        "complete listed table must not warn: {body}"
    );

    // Confirm lookups succeed on both shards' leaders.
    let s0_leader_addr = s0_http[s0_leader].strip_prefix("http://").unwrap();
    let s1_leader_addr = s1_http[s1_leader].strip_prefix("http://").unwrap();
    for addr in [s0_leader_addr, s1_leader_addr] {
        let (st, resp) = http_sql(addr, "SELECT dictGetString('acc','plan','u1')", &[]);
        assert_eq!(st, 200, "dictGetString on leader {addr}: {resp}");
        assert_eq!(
            query_rows_from_json(&resp),
            vec![vec!["pro".to_string()]],
            "leader {addr} must resolve u1 -> pro: {resp}"
        );
    }

    drop(coord);
    for n in &s0_nodes {
        n.stop();
    }
    for n in &s1_nodes {
        n.stop();
    }
    drop(s0_srvs);
    drop(s1_srvs);
    drop(s0_dbs);
    drop(s1_dbs);
}
