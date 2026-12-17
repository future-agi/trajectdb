use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::error::{DbError, Result};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{
    StatelessDurability, StatelessS3Config, StatelessS3ServerEngine,
};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tra346_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct FaultyObjectStore {
    inner: InMemoryObjectStore,
    fail_put: AtomicBool,
    fail_cas: AtomicBool,
}

impl FaultyObjectStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            fail_put: AtomicBool::new(false),
            fail_cas: AtomicBool::new(false),
        }
    }
}

impl ObjectStore for FaultyObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if self.fail_put.load(Ordering::Acquire) {
            return Err(DbError::Storage("simulated S3 PutObject 503".into()));
        }
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if self.fail_put.load(Ordering::Acquire) || self.fail_cas.load(Ordering::Acquire) {
            return Err(DbError::Storage("simulated S3 CAS failure".into()));
        }
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, offset, len)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
}

fn make_span(idx: u64) -> Span {
    let start_ns = 1_745_000_000_000_000_000u64 + idx * 1_000_000;
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("span_{idx}"),
        kind: SpanKind::Llm,
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        start_ns,
        end_ns: start_ns + 500_000,
        status: SpanStatus::Ok,
        input_tokens: 10,
        output_tokens: 5,
        ..Default::default()
    }
}

fn parse_metric(prom: &str, name: &str) -> u64 {
    for line in prom.lines() {
        if let Some(rest) = line.strip_prefix(name)
            && (rest.starts_with(' ') || rest.starts_with('{'))
            && let Some(val_str) = rest.split_whitespace().last()
            && let Ok(v) = val_str.parse::<u64>()
        {
            return v;
        }
    }
    0
}

fn http_req(addr: &str, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().unwrap(),
        Duration::from_secs(3),
    )
    .unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let payload = body.unwrap_or("");
    let hdr = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    };
    stream.write_all(hdr.as_bytes()).unwrap();
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, resp_body)
}

#[test]
fn stateless_s3_sync_put_cas_and_dedup_failures_increment_s3_errors_total() {
    let tmp = DirGuard::new("sync_err");
    let store = Arc::new(FaultyObjectStore::new());
    let mut scfg = StatelessS3Config::new("tra346-sync", tmp.0.join("cache"));
    scfg.durability = StatelessDurability::Sync;
    scfg.flush_interval_ms = 60_000;
    let s3_eng = Arc::new(StatelessS3ServerEngine::new(store.clone(), scfg, None).unwrap());
    let mut db = TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap();
    db.attach_stateless_s3(s3_eng);

    // Positive control: healthy ingest keeps s3_errors_total == 0
    db.ingest_spans(vec![make_span(0)]).unwrap();
    let prom0 = db.prometheus_metrics().unwrap();
    assert_eq!(parse_metric(&prom0, "trajectdb_s3_errors_total"), 0);
    assert!(parse_metric(&prom0, "trajectdb_ingests_total") >= 1);

    // 1. Fail put 4 times
    store.fail_put.store(true, Ordering::Release);
    for i in 1..=4 {
        assert!(db.ingest_spans(vec![make_span(i)]).is_err());
    }
    let prom1 = db.prometheus_metrics().unwrap();
    let c1 = parse_metric(&prom1, "trajectdb_s3_errors_total");
    assert!(c1 >= 4, "expected >= 4 after 4 put failures, got {c1}");

    // 2. Fail only CAS (put succeeds) 4 times
    store.fail_put.store(false, Ordering::Release);
    store.fail_cas.store(true, Ordering::Release);
    for i in 5..=8 {
        assert!(db.ingest_spans(vec![make_span(i)]).is_err());
    }
    let prom2 = db.prometheus_metrics().unwrap();
    let c2 = parse_metric(&prom2, "trajectdb_s3_errors_total");
    assert!(c2 >= c1 + 4, "expected >= {} after 4 CAS failures, got {c2}", c1 + 4);

    // 3. Dedup ingest failure
    store.fail_cas.store(false, Ordering::Release);
    store.fail_put.store(true, Ordering::Release);
    assert!(db.ingest_spans_dedup(vec![make_span(9)]).is_err());
    let prom3 = db.prometheus_metrics().unwrap();
    let c3 = parse_metric(&prom3, "trajectdb_s3_errors_total");
    assert!(c3 > c2, "expected dedup failure to increment counter ({c2} -> {c3})");
}

#[test]
fn stateless_s3_sync_explicit_flush_state_put_failure_increments_s3_errors_total() {
    let tmp = DirGuard::new("sync_state_put");
    let store = Arc::new(FaultyObjectStore::new());
    let mut scfg = StatelessS3Config::new("tra346-sync-state", tmp.0.join("cache"));
    scfg.durability = StatelessDurability::Sync;
    scfg.flush_interval_ms = 60_000;
    let s3_eng = Arc::new(StatelessS3ServerEngine::new(store.clone(), scfg, None).unwrap());
    let mut db = TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap();
    db.attach_stateless_s3(s3_eng);

    db.ingest_spans(vec![make_span(0)]).unwrap();
    let before = parse_metric(&db.prometheus_metrics().unwrap(), "trajectdb_s3_errors_total");

    // Sync mode leaves no buffered spans, so the first failing write is a state-object PUT.
    store.fail_put.store(true, Ordering::Release);
    assert!(db.flush().is_err());
    let after = parse_metric(&db.prometheus_metrics().unwrap(), "trajectdb_s3_errors_total");
    assert!(
        after > before,
        "expected a failed state-object PUT on flush to increment s3_errors_total ({before} -> {after})"
    );
}

fn s3_errors(db: &TrajectDb) -> u64 {
    parse_metric(&db.prometheus_metrics().unwrap(), "trajectdb_s3_errors_total")
}

fn user_span(idx: u64, user: &str) -> Span {
    Span {
        user_id: user.to_string(),
        ..make_span(idx)
    }
}

/// DELETE/erasure and segment compaction rewrite segments through `commit_replacement`, not the
/// span-flush path. A failed replacement upload or manifest CAS commit there must reach
/// `trajectdb_s3_errors_total` too.
#[test]
fn stateless_s3_delete_and_compaction_write_failures_increment_s3_errors_total() {
    let tmp = DirGuard::new("replace_err");
    let store = Arc::new(FaultyObjectStore::new());
    let dyn_store: Arc<dyn ObjectStore> = store.clone();
    let cfg =
        StatelessS3Config::new("tra346-replace", tmp.0.join("db")).with_manifest_poll_ttl_ms(0);
    let db = TrajectDb::open_stateless_s3(dyn_store, cfg, None).unwrap();

    // alice and bob share one segment, so deleting alice rewrites it with bob as the survivor.
    // carol's segment gives compaction a second input.
    db.ingest_spans(vec![user_span(0, "alice"), user_span(1, "bob")]).unwrap();
    db.ingest_spans(vec![user_span(2, "carol")]).unwrap();
    assert_eq!(s3_errors(&db), 0, "positive control: healthy ingest counts no S3 error");

    // 1. DELETE whose manifest CAS commit fails. The replacement segment PUT succeeds and no
    //    state object is written on this path, so only the rewrite itself can count.
    let before_delete = s3_errors(&db);
    store.fail_cas.store(true, Ordering::Release);
    assert!(db.query("DELETE FROM spans WHERE user_id = 'alice'").is_err());
    store.fail_cas.store(false, Ordering::Release);
    let after_delete = s3_errors(&db);
    assert!(
        after_delete > before_delete,
        "a DELETE whose manifest CAS failed must increment s3_errors_total ({before_delete} -> {after_delete})"
    );

    // 2. Compaction whose output segment PUT fails.
    store.fail_put.store(true, Ordering::Release);
    assert!(db.compact_stateless_if_needed(2).is_err());
    store.fail_put.store(false, Ordering::Release);
    let after_compact_put = s3_errors(&db);
    assert!(
        after_compact_put > after_delete,
        "a compaction whose segment PUT failed must increment s3_errors_total ({after_delete} -> {after_compact_put})"
    );

    // 3. Compaction whose manifest CAS commit fails.
    store.fail_cas.store(true, Ordering::Release);
    assert!(db.compact_stateless_if_needed(2).is_err());
    store.fail_cas.store(false, Ordering::Release);
    let after_compact_cas = s3_errors(&db);
    assert!(
        after_compact_cas > after_compact_put,
        "a compaction whose manifest CAS failed must increment s3_errors_total ({after_compact_put} -> {after_compact_cas})"
    );

    // 4. Positive controls: with the store healthy, the same DELETE and a compaction both commit
    //    and add no S3 error.
    let res = db.query("DELETE FROM spans WHERE user_id = 'alice'").unwrap();
    assert_eq!(
        res.rows[0][1].as_i64(),
        Some(1),
        "DELETE must remove alice's row once the store recovers"
    );
    db.compact_stateless_if_needed(2).unwrap();
    assert_eq!(
        s3_errors(&db),
        after_compact_cas,
        "successful DELETE and compaction must not increment s3_errors_total"
    );
    let remaining = db.query("SELECT count() FROM spans").unwrap();
    assert_eq!(remaining.rows[0][0].as_i64(), Some(2), "bob and carol survive the DELETE");
}

#[test]
fn stateless_s3_async_flush_and_http_metrics_report_s3_errors() {
    // 4a. Async explicit flush failure
    let tmp = DirGuard::new("async_err");
    let store = Arc::new(FaultyObjectStore::new());
    let mut scfg = StatelessS3Config::new("tra346-async", tmp.0.join("cache"));
    scfg.durability = StatelessDurability::Async;
    scfg.flush_interval_ms = 60_000;
    scfg.max_retry_bytes = 1024 * 1024;
    let s3_eng = Arc::new(StatelessS3ServerEngine::new(store.clone(), scfg, None).unwrap());
    let mut db = TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap();
    db.attach_stateless_s3(s3_eng);

    db.ingest_spans(vec![make_span(1)]).unwrap();
    store.fail_put.store(true, Ordering::Release);
    assert!(db.flush().is_err());
    let c_flush = parse_metric(&db.prometheus_metrics().unwrap(), "trajectdb_s3_errors_total");
    assert!(c_flush >= 1, "expected explicit flush failure to increment counter");

    // 4b. Background timer flush failure
    let tmp_bg = DirGuard::new("bg_err");
    let store_bg = Arc::new(FaultyObjectStore::new());
    let mut scfg_bg = StatelessS3Config::new("tra346-bg", tmp_bg.0.join("cache"));
    scfg_bg.durability = StatelessDurability::Async;
    scfg_bg.flush_interval_ms = 20;
    scfg_bg.max_retry_bytes = 1024 * 1024;
    let s3_bg = Arc::new(StatelessS3ServerEngine::new(store_bg.clone(), scfg_bg, None).unwrap());
    let mut db_bg = TrajectDb::open(DbConfig::new(tmp_bg.0.join("db"))).unwrap();
    db_bg.attach_stateless_s3(s3_bg);

    store_bg.fail_put.store(true, Ordering::Release);
    db_bg.ingest_spans(vec![make_span(1)]).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let c = parse_metric(&db_bg.prometheus_metrics().unwrap(), "trajectdb_s3_errors_total");
        if c >= 1 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "bg flush did not increment s3_errors_total");
        std::thread::sleep(Duration::from_millis(25));
    }

    // 5. Over HTTP: POST /api/v1/spans returns 500 under fault, both main and health /metrics show increment
    let tmp_http = DirGuard::new("http_err");
    let store_http = Arc::new(FaultyObjectStore::new());
    let mut scfg_http = StatelessS3Config::new("tra346-http", tmp_http.0.join("cache"));
    scfg_http.durability = StatelessDurability::Sync;
    scfg_http.flush_interval_ms = 60_000;
    let s3_http = Arc::new(StatelessS3ServerEngine::new(store_http.clone(), scfg_http, None).unwrap());
    let mut db_http = TrajectDb::open(DbConfig::new(tmp_http.0.join("db"))).unwrap();
    db_http.attach_stateless_s3(s3_http);

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.health_bind_addr = Some("127.0.0.1:0".into());
    let srv = spawn_server_with_config(db_http, hcfg).unwrap();
    let api_addr = srv.addr.clone();
    let health_addr = srv.health_addr.clone().unwrap();

    store_http.fail_put.store(true, Ordering::Release);
    let span_json = r#"{"spans":[{"trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"1112131415161718","name":"op","start_ns":1700000000000000000,"end_ns":1700000001000000000}]}"#;
    let (code, body) = http_req(&api_addr, "POST", "/api/v1/spans", Some(span_json));
    assert_eq!(code, 500, "body: {body}");

    let (m1_code, m1_body) = http_req(&api_addr, "GET", "/metrics", None);
    let (m2_code, m2_body) = http_req(&health_addr, "GET", "/metrics", None);
    assert_eq!(m1_code, 200);
    assert_eq!(m2_code, 200);
    assert!(parse_metric(&m1_body, "trajectdb_s3_errors_total") >= 1);
    assert!(parse_metric(&m2_body, "trajectdb_s3_errors_total") >= 1);

    srv.stop();
}
