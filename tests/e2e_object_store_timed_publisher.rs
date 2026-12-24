//! Timed object-store publication (`serve --object-store-publish-interval-ms`, 1,000 ms by default; 0 disables).
//!
//! With `--object-store-primary`, readers only see what a flush has published. A quiet writer
//! may never reach the size-triggered flush threshold, so without a timer its spans stay
//! invisible to read replicas until a manual flush. These tests cover the engine half of the
//! timer: a small batch reaches a read-only replica on its own, an idle publisher publishes
//! nothing, and the thread stops promptly when asked.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId, now_unix_nanos};
use trajectdb::model::span::Span;
use trajectdb::storage::object_store::InMemoryObjectStore;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_timed_publish_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp test dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn quiet_spans(ids: std::ops::RangeInclusive<u64>) -> Vec<Span> {
    let now = now_unix_nanos();
    ids.map(|i| Span {
        trace_id: TraceId::parse_flexible(&format!("{i:032x}")).expect("trace id"),
        span_id: SpanId::parse_flexible(&format!("{i:016x}")).expect("span id"),
        name: format!("quiet-{i}"),
        start_ns: now,
        end_ns: now + 1_000_000,
        ..Default::default()
    })
    .collect()
}

/// Name and size of every entry in `dir`, without in-progress `.tmp.` staging files and the
/// `ARCHIVE_INDEX.tmp` rewrite; empty when `dir` does not exist.
fn dir_listing(dir: &Path) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp.") || name.ends_with(".tmp") {
                continue;
            }
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            out.insert(name, len);
        }
    }
    out
}

fn span_count(db: &TrajectDb) -> i64 {
    let res = db.query("SELECT COUNT(*) FROM spans").expect("count spans");
    match res.rows.first().and_then(|row| row.first()) {
        Some(JsonValue::Int(n)) => *n,
        Some(JsonValue::Float(f)) => *f as i64,
        other => panic!("unexpected COUNT(*) cell: {other:?}"),
    }
}

#[test]
fn quiet_object_store_writer_reaches_reader_without_manual_flush() {
    let store = Arc::new(InMemoryObjectStore::new());
    let prefix = "timed-publish/shard-0";
    let writer_dir = TempDir::new("writer");
    let reader_dir = TempDir::new("reader");

    let mut w_cfg = DbConfig::new(writer_dir.path());
    w_cfg.cold_store = Some(store.clone());
    w_cfg.object_store_primary = true;
    w_cfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(w_cfg).expect("open writer");
    writer.ingest_spans(quiet_spans(1..=3)).expect("ingest first batch");
    writer.flush().expect("publish first batch");
    assert!(
        !writer.has_unflushed_writes(),
        "a successful flush must leave nothing to publish"
    );

    let mut r_cfg = DbConfig::new(reader_dir.path())
        .with_read_only(true)
        .with_manifest_poll_interval_ms(40);
    r_cfg.cold_store = Some(store.clone());
    r_cfg.object_store_prefix = prefix.to_string();
    let reader = TrajectDb::open(r_cfg).expect("open reader");
    assert_eq!(span_count(&reader), 3, "reader must mount the published batch");
    assert!(
        !reader.has_unflushed_writes(),
        "a read-only replica never has writes to publish"
    );

    // Two spans stay far below the size-triggered flush threshold.
    writer.ingest_spans(quiet_spans(4..=5)).expect("ingest quiet batch");
    assert!(
        writer.has_unflushed_writes(),
        "spans in the active memtable are pending publication"
    );
    let archive_dir = writer_dir.path().join("wal_archive");
    let archive_before_publish = dir_listing(&archive_dir);

    let shutdown = Arc::new(AtomicBool::new(false));
    let publisher =
        writer.spawn_object_store_publisher(Duration::from_millis(100), shutdown.clone());
    let tailer = reader.spawn_manifest_tailer(Duration::from_millis(40), shutdown.clone());

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut observed = span_count(&reader);
    while observed != 5 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        observed = span_count(&reader);
    }
    let published = observed == 5;

    // Once published, an idle publisher must not commit further manifests or archive WAL.
    let mut idle_epoch_stable = true;
    let mut idle_archive = None;
    if published {
        // The timed flush archives its WAL segment after committing the manifest the reader
        // saw. Wait for that archive write, then for the listing to settle, so the idle
        // window below starts after the publishing flush has finished.
        let settle_deadline = Instant::now() + Duration::from_secs(10);
        // Appending to `ARCHIVE_INDEX` is the archive's last write, so wait for it to grow.
        let index_before = archive_before_publish.get("ARCHIVE_INDEX").copied().unwrap_or(0);
        let mut settled = dir_listing(&archive_dir);
        while settled.get("ARCHIVE_INDEX").copied().unwrap_or(0) <= index_before
            && Instant::now() < settle_deadline
        {
            std::thread::sleep(Duration::from_millis(50));
            settled = dir_listing(&archive_dir);
        }
        loop {
            std::thread::sleep(Duration::from_millis(150));
            let next = dir_listing(&archive_dir);
            let stable = next == settled;
            settled = next;
            if stable || Instant::now() >= settle_deadline {
                break;
            }
        }
        let epoch = reader.reader_manifest_epoch();
        std::thread::sleep(Duration::from_millis(600));
        idle_epoch_stable = reader.reader_manifest_epoch() == epoch;
        idle_archive = Some((settled, dir_listing(&archive_dir)));
    }
    let pending_after = writer.has_unflushed_writes();

    shutdown.store(true, Ordering::Release);
    publisher.join().expect("publisher thread panicked");
    tailer.join().expect("tailer thread panicked");

    assert!(
        published,
        "read replica must observe a quiet writer's spans without a manual flush (saw {observed})"
    );
    assert!(
        !pending_after,
        "the timed flush must leave nothing pending once the reader sees the rows"
    );
    assert!(
        idle_epoch_stable,
        "an idle publisher must not publish new manifests"
    );
    if let Some((before_idle, after_idle)) = idle_archive {
        assert_eq!(
            after_idle, before_idle,
            "an idle publisher must not archive WAL segments (wal_archive names and sizes)"
        );
    }
}

/// Custom-table manifests published under `prefix` (one per publish that carried custom tables).
fn custom_table_manifests(store: &InMemoryObjectStore, prefix: &str) -> usize {
    trajectdb::storage::object_store::ObjectStore::list(store, &format!("{prefix}/custom_tables/"))
        .expect("list custom-table objects")
        .iter()
        .filter(|key| key.contains("custom_tables/manifest_e"))
        .count()
}

/// Wait until `dir`'s listing stops changing for 150 ms (at most 10 s) and return it.
fn settled_listing(dir: &Path) -> BTreeMap<String, u64> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut listing = dir_listing(dir);
    loop {
        std::thread::sleep(Duration::from_millis(150));
        let next = dir_listing(dir);
        let stable = next == listing;
        listing = next;
        if stable || Instant::now() >= deadline {
            return listing;
        }
    }
}

/// custom tables log to their own WALs, never to the span WAL, so the publisher used
/// to see nothing pending after a custom-table-only write and never published it. The write
/// must reach the object store in exactly one timed publish, and the publisher must then go
/// idle again with a custom table present.
#[test]
fn custom_table_only_write_triggers_exactly_one_publish_then_idles() {
    let store = Arc::new(InMemoryObjectStore::new());
    let prefix = "timed-publish-ct/shard-0";
    let writer_dir = TempDir::new("ct_writer");

    let mut w_cfg = DbConfig::new(writer_dir.path());
    w_cfg.cold_store = Some(store.clone());
    w_cfg.object_store_primary = true;
    w_cfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(w_cfg).expect("open writer");
    writer
        .query("CREATE TABLE tra392_ct (id Int64, note String) ENGINE = MergeTree ORDER BY id")
        .expect("create custom table");
    writer.flush().expect("publish the new table");
    assert!(
        !writer.has_unflushed_writes(),
        "a successful flush must publish the new custom table"
    );
    let before = custom_table_manifests(&store, prefix);
    assert!(before >= 1, "the flush must publish a custom-table manifest");

    writer
        .query("INSERT INTO tra392_ct VALUES (1, 'a'), (2, 'b')")
        .expect("insert into the custom table");
    assert!(
        writer.has_unflushed_writes(),
        "a custom-table-only write must be pending publication"
    );
    assert_eq!(custom_table_manifests(&store, prefix), before, "nothing published yet");

    let shutdown = Arc::new(AtomicBool::new(false));
    let publisher =
        writer.spawn_object_store_publisher(Duration::from_millis(100), shutdown.clone());

    let deadline = Instant::now() + Duration::from_secs(10);
    while (custom_table_manifests(&store, prefix) == before || writer.has_unflushed_writes())
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(25));
    }
    let after_publish = custom_table_manifests(&store, prefix);
    let pending_after_publish = writer.has_unflushed_writes();

    // Let the publishing flush finish its WAL checkpoint, then watch six idle intervals.
    let archive_dir = writer_dir.path().join("wal_archive");
    let archive_before_idle = settled_listing(&archive_dir);
    let manifests_before_idle = custom_table_manifests(&store, prefix);
    std::thread::sleep(Duration::from_millis(600));
    let manifests_after_idle = custom_table_manifests(&store, prefix);
    let archive_after_idle = dir_listing(&archive_dir);
    let pending_after_idle = writer.has_unflushed_writes();

    shutdown.store(true, Ordering::Release);
    publisher.join().expect("publisher thread panicked");

    assert_eq!(
        after_publish,
        before + 1,
        "the timed publisher must publish a custom-table-only write exactly once"
    );
    assert!(!pending_after_publish, "the publish must leave nothing pending");
    assert_eq!(
        manifests_after_idle, manifests_before_idle,
        "an idle publisher must not publish custom tables again"
    );
    assert_eq!(manifests_after_idle, before + 1, "exactly one publish in total");
    assert_eq!(
        archive_after_idle, archive_before_idle,
        "an idle publisher must not archive WAL segments (wal_archive names and sizes)"
    );
    assert!(!pending_after_idle, "nothing may become pending while idle");
}

/// a custom table created before a restart, with no rows in any memtable, may never
/// have been published. A reopened writer must report it as pending so the timed publisher
/// publishes once, and a flush must then clear it.
#[test]
fn custom_table_from_before_restart_is_pending_until_published() {
    let store = Arc::new(InMemoryObjectStore::new());
    let prefix = "timed-publish-ct-reopen/shard-0";
    let writer_dir = TempDir::new("ct_reopen");
    let open_writer = || {
        let mut cfg = DbConfig::new(writer_dir.path());
        cfg.cold_store = Some(store.clone());
        cfg.object_store_primary = true;
        cfg.object_store_prefix = prefix.to_string();
        TrajectDb::open(cfg).expect("open writer")
    };

    {
        let writer = open_writer();
        writer
            .query("CREATE TABLE tra392_reopen (id Int64) ENGINE = MergeTree ORDER BY id")
            .expect("create custom table");
    }

    let writer = open_writer();
    assert!(
        writer.has_unflushed_writes(),
        "a custom table from before the restart must be pending publication"
    );
    writer.flush().expect("publish after reopen");
    assert!(
        !writer.has_unflushed_writes(),
        "a successful flush must leave nothing to publish"
    );
    assert!(
        custom_table_manifests(&store, prefix) >= 1,
        "the flush must publish a custom-table manifest"
    );
}

#[test]
fn publisher_tracks_pending_writes_and_stops_promptly() {
    let dir = TempDir::new("local");
    let db = TrajectDb::open(DbConfig::new(dir.path())).expect("open db");

    db.ingest_spans(quiet_spans(1..=1)).expect("ingest one span");
    assert!(db.has_unflushed_writes());
    db.flush().expect("flush");
    assert!(!db.has_unflushed_writes(), "a flush empties the memtables");

    // A long interval must not delay shutdown: the thread checks the flag between short sleeps.
    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = db.spawn_object_store_publisher(Duration::from_secs(3_600), shutdown.clone());
    std::thread::sleep(Duration::from_millis(50));
    let stop_requested = Instant::now();
    shutdown.store(true, Ordering::Release);
    handle.join().expect("publisher thread panicked");
    assert!(
        stop_requested.elapsed() < Duration::from_secs(5),
        "publisher took {:?} to stop",
        stop_requested.elapsed()
    );
}

#[cfg(unix)]
struct ChildGuard(Option<std::process::Child>);

#[cfg(unix)]
impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn take(&mut self) -> std::process::Child {
        self.0.take().expect("child already consumed")
    }
}

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[cfg(unix)]
#[test]
fn serve_starts_default_publisher_without_publish_interval_flag() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::process::{Command, Stdio};
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    let data_dir = TempDir::new("serve_data");
    let obj_dir = TempDir::new("serve_obj");
    let reader_dir = TempDir::new("serve_reader");
    let prefix = "timed-publish-default/shard-0";

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local addr")
        .port();
    let bind_addr = format!("127.0.0.1:{port}");

    let mut child = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .env_remove("TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS")
            .args([
                "serve",
                "--data",
                data_dir.path().to_str().unwrap(),
                "--bind",
                &bind_addr,
                "--object-store-dir",
                obj_dir.path().to_str().unwrap(),
                "--object-store-primary",
                "--object-store-prefix",
                prefix,
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb serve"),
    );

    let ready_deadline = Instant::now() + Duration::from_secs(15);
    let mut ready = false;
    while Instant::now() < ready_deadline {
        if let Ok(mut stream) = TcpStream::connect(&bind_addr) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let req = format!("GET /readyz HTTP/1.1\r\nHost: {bind_addr}\r\nConnection: close\r\n\r\n");
            if stream.write_all(req.as_bytes()).is_ok() {
                let mut resp = String::new();
                let _ = stream.read_to_string(&mut resp);
                if resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.0 200") {
                    ready = true;
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "trajectdb serve never became ready on {bind_addr}");

    let payload = format!(
        "{{\"spans\":[{{\"trace_id\":\"{:032x}\",\"span_id\":\"{:016x}\",\"name\":\"default-serve-quiet-1\"}},{{\"trace_id\":\"{:032x}\",\"span_id\":\"{:016x}\",\"name\":\"default-serve-quiet-2\"}}]}}",
        101u64, 101u64, 102u64, 102u64
    );
    let mut post = TcpStream::connect(&bind_addr).expect("connect ingest");
    post.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!(
        "POST /api/v1/spans HTTP/1.1\r\nHost: {bind_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    post.write_all(req.as_bytes()).expect("write ingest request");
    let mut post_resp = String::new();
    post.read_to_string(&mut post_resp).expect("read ingest response");
    assert!(
        post_resp.starts_with("HTTP/1.1 200") || post_resp.starts_with("HTTP/1.1 201"),
        "ingest failed: {post_resp}"
    );
    drop(post);

    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(obj_dir.path()).expect("open local fs store"));
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut observed = 0i64;
    while Instant::now() < deadline {
        if store
            .list(prefix)
            .map(|keys| keys.iter().any(|k| k.contains("CURRENT") || k.ends_with(".tseg")))
            .unwrap_or(false)
        {
            let mut r_cfg = DbConfig::new(reader_dir.path())
                .with_read_only(true)
                .with_manifest_poll_interval_ms(50);
            r_cfg.cold_store = Some(store.clone());
            r_cfg.object_store_prefix = prefix.to_string();
            if let Ok(reader) = TrajectDb::open(r_cfg) {
                observed = span_count(&reader);
                if observed >= 2 {
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let child = child.take();
    unsafe {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let _ = kill(child.id() as i32, 15);
    }
    let out = child.wait_with_output().expect("wait child");
    assert!(out.status.success(), "serve exit failed: {} stderr={}", out.status, String::from_utf8_lossy(&out.stderr));
    assert_eq!(observed, 2, "reader must observe both quiet spans without --object-store-publish-interval-ms (saw {observed})");
}
