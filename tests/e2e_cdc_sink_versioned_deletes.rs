//! Outbound CDC sinks receive the delete record of a span that was deleted with a versioned write
//! (`is_deleted = true` at a winning `_version`), in commit order after the insert, on a single
//! server with local storage as well as in stateless S3 mode.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
use trajectdb::streaming::cdc_sink::{CdcSinkDef, CdcSinkTarget};
use trajectdb::{DbConfig, TrajectDb};

fn unique_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "tdb_cdc_vdel_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ))
}

/// `(op, span name or empty, tenant)` of every record a webhook sink received, in order.
type Received = Arc<Mutex<Vec<(String, String, String)>>>;

struct Webhook {
    addr: String,
    received: Received,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Webhook {
    fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let received: Received = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (out, stop_flag) = (Arc::clone(&received), Arc::clone(&stop));
        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let body = loop {
                    let n = stream.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break Vec::new();
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let len: usize = String::from_utf8_lossy(&buf[..pos])
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse().ok())
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + len {
                        break buf[pos + 4..pos + 4 + len].to_vec();
                    }
                };
                let envelope = json::parse(std::str::from_utf8(&body).unwrap_or("{}")).unwrap();
                let records = envelope.get("records").and_then(|r| r.as_array());
                let text = |r: &JsonValue, k: &str| {
                    r.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
                };
                for rec in records.into_iter().flatten() {
                    let name = rec.get("payload").map(|p| text(p, "name")).unwrap_or_default();
                    out.lock().unwrap().push((text(rec, "op"), name, text(rec, "tenant_id")));
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        Self {
            addr,
            received,
            stop,
            handle: Some(handle),
        }
    }

    fn ops(&self) -> Vec<String> {
        self.received.lock().unwrap().iter().map(|(op, _, _)| op.clone()).collect()
    }
}

impl Drop for Webhook {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn register(db: &TrajectDb, hook: &Webhook, sink_id: &str, tenant: &str) {
    db.register_cdc_sink(CdcSinkDef {
        sink_id: sink_id.into(),
        tenant_id: tenant.into(),
        target: CdcSinkTarget::Webhook {
            url: format!("http://{}/cdc", hook.addr),
            hmac_secret: None,
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            timeout_ms: 2_000,
            max_retries: 1,
            initial_backoff_ms: 10,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 10,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

fn span(id: u64, tenant: &str, version: i64, deleted: bool) -> Span {
    let mut attributes = BTreeMap::new();
    attributes.insert("_version".into(), JsonValue::Int(version));
    if !tenant.is_empty() {
        attributes.insert("project_id".into(), JsonValue::String(tenant.into()));
    }
    if deleted {
        attributes.insert("is_deleted".into(), JsonValue::Bool(true));
    }
    Span {
        trace_id: TraceId((id as u128 + 7_000).to_be_bytes()),
        span_id: SpanId(id.to_be_bytes()),
        name: if deleted { String::new() } else { format!("span_{id}") },
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 1_760_000_000_000_000_000 + id * 1_000_000,
        end_ns: 1_760_000_000_500_000_000 + id * 1_000_000,
        attributes,
        ..Default::default()
    }
}

fn check_insert_then_delete(db: &TrajectDb) {
    let hook = Webhook::spawn();
    register(db, &hook, "cs_order", "");

    db.ingest_spans_lww(vec![span(1, "", 1, false)]).unwrap();
    db.ingest_spans_lww(vec![span(1, "", 2, true)]).unwrap();
    db.drain_cdc_sinks_once().unwrap();
    assert_eq!(hook.ops(), ["INSERT", "DELETE"], "insert first, then the delete of the same span");

    // One batch with a live row and a delete feeds both.
    db.ingest_spans_lww(vec![span(2, "", 5, false)]).unwrap();
    db.ingest_spans_lww(vec![span(2, "", 6, true), span(3, "", 1, false)]).unwrap();
    db.drain_cdc_sinks_once().unwrap();
    let mut tail: Vec<String> = hook.ops().split_off(3);
    tail.sort();
    assert_eq!(tail, ["DELETE", "INSERT"], "one mixed batch");
}

#[test]
fn versioned_delete_reaches_outbound_sinks_with_local_storage() {
    let dir = unique_dir("local");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    check_insert_then_delete(&db);

    // After a flush the live row sits in a segment instead of the memtable.
    let hook = Webhook::spawn();
    register(&db, &hook, "cs_flushed", "");
    db.ingest_spans_lww(vec![span(10, "", 1, false)]).unwrap();
    db.flush().unwrap();
    db.ingest_spans_lww(vec![span(10, "", 2, true)]).unwrap();
    db.drain_cdc_sinks_once().unwrap();
    assert_eq!(hook.ops(), ["INSERT", "DELETE"], "delete of a flushed span");

    // A stale delete loses against the newer live version: nothing changed, so no sink sees it.
    db.ingest_spans_lww(vec![span(11, "", 5, false)]).unwrap();
    db.ingest_spans_lww(vec![span(11, "", 3, true)]).unwrap();
    db.drain_cdc_sinks_once().unwrap();
    assert_eq!(hook.ops(), ["INSERT", "DELETE", "INSERT"], "a losing delete is not a change");

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn versioned_delete_reaches_outbound_sinks_in_stateless_mode() {
    let dir = unique_dir("s3");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let cfg = StatelessS3Config::new("cdc-vdel", dir.join("cache"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let db = TrajectDb::open(DbConfig::new(&dir).with_stateless_s3(store, cfg)).unwrap();
    check_insert_then_delete(&db);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn versioned_delete_respects_the_tenant_of_a_sink_and_the_replica_guard() {
    let dir = unique_dir("tenant");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let (hook_a, hook_b) = (Webhook::spawn(), Webhook::spawn());
    register(&db, &hook_a, "cs_a", "tenant_a");
    register(&db, &hook_b, "cs_b", "tenant_b");

    db.ingest_spans_lww(vec![span(21, "tenant_a", 1, false), span(22, "tenant_b", 1, false)])
        .unwrap();
    db.ingest_spans_lww(vec![span(21, "tenant_a", 2, true)]).unwrap();
    db.drain_cdc_sinks_once().unwrap();
    assert_eq!(hook_a.ops(), ["INSERT", "DELETE"]);
    assert_eq!(hook_b.ops(), ["INSERT"], "tenant_b must not see tenant_a's delete");
    assert!(hook_a.received.lock().unwrap().iter().all(|(_, _, t)| t == "tenant_a"));

    // A Multi-Raft replica feeds no sink, for deletes as for live rows.
    db.set_multi_raft_replica_guard(true);
    db.ingest_spans_lww(vec![span(22, "tenant_b", 2, true)]).unwrap();
    assert_eq!(db.drain_cdc_sinks_once().unwrap().records_drained, 0);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
