use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::error::Result;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tra370_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct CountingDelayedStore {
    inner: Arc<dyn ObjectStore>,
    delay_enabled: Arc<AtomicBool>,
    delay: Duration,
    get_range_calls: Arc<AtomicUsize>,
}

impl ObjectStore for CountingDelayedStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }
    fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        if self.delay_enabled.load(Ordering::Acquire) {
            self.get_range_calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.delay);
        }
        self.inner.get_range(key, offset, len)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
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

#[test]
fn background_scrubber_cancels_promptly_and_preserves_corruption_gauge() {
    let tmp = DirGuard::new("cancel");
    let store_dir = tmp.path().join("store");
    let seed_data = tmp.path().join("seed-data");
    let reopen_data = tmp.path().join("reopen-data");

    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    {
        let mut cfg = DbConfig::new(&seed_data);
        cfg.cold_store = Some(Arc::clone(&raw_store));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "scrub-p0".to_string();
        let db = TrajectDb::open(cfg).unwrap();
        for i in 0..40 {
            db.ingest_spans(vec![make_span(i)]).unwrap();
            db.flush().unwrap();
        }
    }

    let delay_enabled = Arc::new(AtomicBool::new(false));
    let get_range_calls = Arc::new(AtomicUsize::new(0));
    let slow_store: Arc<dyn ObjectStore> = Arc::new(CountingDelayedStore {
        inner: raw_store,
        delay_enabled: Arc::clone(&delay_enabled),
        delay: Duration::from_millis(350),
        get_range_calls: Arc::clone(&get_range_calls),
    });

    let mut cfg = DbConfig::new(&reopen_data);
    cfg.cold_store = Some(slow_store);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "scrub-p0".to_string();
    cfg.block_cache_bytes = 0;
    let db = TrajectDb::open(cfg).unwrap();

    // Plant 1 local corrupt .tseg and run a full pass -> gauge must become 1
    let segs_dir = reopen_data.join("segments");
    fs::create_dir_all(&segs_dir).unwrap();
    fs::write(segs_dir.join("corrupt_0001.tseg"), b"NOT_A_VALID_TSEG_FILE_AT_ALL_0000000").unwrap();
    let full_rep = db.verify_integrity().unwrap();
    assert!(!full_rep.corruptions_found.is_empty());
    assert_eq!(
        parse_metric(&db.prometheus_metrics().unwrap(), "trajectdb_scrub_corrupted_objects"),
        1
    );

    // Enable 350 ms get_range delay (40 segments * 3+ gets * 350ms > 42s full pass)
    get_range_calls.store(0, Ordering::SeqCst);
    delay_enabled.store(true, Ordering::Release);

    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = db.spawn_background_scrubber(Duration::from_secs(5), Arc::clone(&shutdown));

    // Wait for the background pass to hit the first remote get_range
    let wait_deadline = Instant::now() + Duration::from_secs(12);
    while get_range_calls.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < wait_deadline, "scrubber never started remote pass");
        std::thread::sleep(Duration::from_millis(50));
    }

    // Signal shutdown and measure join latency (must finish within 3s, not 42s!)
    let t_cancel = Instant::now();
    shutdown.store(true, Ordering::Release);
    handle.join().unwrap();
    let elapsed = t_cancel.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "background scrubber took {elapsed:?} to cancel (expected < 3s)"
    );

    // Cancelled pass must NOT reset the previously recorded corruption gauge!
    assert_eq!(
        parse_metric(&db.prometheus_metrics().unwrap(), "trajectdb_scrub_corrupted_objects"),
        1,
        "cancelled pass must preserve previous corruption gauge"
    );

    // Positive control: VERIFY INTEGRITY still detects the planted corruption
    delay_enabled.store(false, Ordering::Release);
    let rep2 = db.verify_integrity().unwrap();
    assert!(!rep2.corruptions_found.is_empty());
}

#[test]
fn serve_binary_sigterm_shuts_down_cleanly_with_scrubber_enabled() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    // "0" is the control: serve spawns no scrubber at all.
    for interval in ["5", "0"] {
        let tmp = DirGuard::new("bin_sigterm");
        let data_dir = tmp.path().join("data");
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{port}"),
                "--scrub-interval-secs",
                interval,
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        // Wait briefly for server to listen
        std::thread::sleep(Duration::from_millis(800));
        let t0 = Instant::now();
        #[cfg(unix)]
        unsafe {
            unsafe extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            let _ = kill(child.id() as i32, 15);
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "--scrub-interval-secs {interval}: shutdown took too long"
        );
        assert!(
            out.status.success(),
            "--scrub-interval-secs {interval}: exit status: {}",
            out.status
        );
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains("flushing memtable"),
            "--scrub-interval-secs {interval}: output: {combined}"
        );
        assert!(
            combined.contains("shutdown complete."),
            "--scrub-interval-secs {interval}: output: {combined}"
        );
    }
}
