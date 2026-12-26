use std::{
    collections::HashMap,
    fs,
    process::Command,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, SystemTime},
};
use trajectdb::{
    DbConfig, Result, Span, SpanId, TraceId, TrajectDb,
    server::{http::HttpRequest, routes::handle_request},
    storage::{
        object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore},
        stateless_ingest::{
            ManifestFormat, StatelessManifestEntry, StatelessS3Config, StatelessS3ServerEngine,
            stateless_segments_prefix,
        },
    },
};

fn sample(i: usize) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("test-{i}"),
        start_ns: i as u64 + 1,
        end_ns: i as u64 + 2,
        ..Default::default()
    }
}

#[test]
fn sync_callers_share_commits_after_they_land() {
    let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let eng =
        StatelessS3ServerEngine::new(store.clone(), StatelessS3Config::new("test", &dir), None)
            .unwrap();
    let gate = Barrier::new(32);
    thread::scope(|s| {
        for worker in 0..32 {
            let eng = &eng;
            let gate = &gate;
            s.spawn(move || {
                for round in 0..50 {
                    let row = sample(worker * 50 + round);
                    gate.wait();
                    assert_eq!(eng.ingest(vec![row]).unwrap(), 1);
                }
            });
        }
    });
    let version = eng.refresh_manifest().unwrap().unwrap().version;
    let mut names = eng
        .read_all_spans(None, None)
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect::<Vec<_>>();
    names.sort();
    names.dedup();
    eprintln!(
        "1600 calls: {version} committed manifests; {} distinct rows",
        names.len()
    );
    assert_eq!(names.len(), 1600);
    assert!(version < 1600);
    fs::remove_dir_all(dir).unwrap();
}

#[derive(Default)]
struct OtherWriter {
    inner: InMemoryObjectStore,
    puts: AtomicUsize,
    hints: AtomicUsize,
}
impl ObjectStore for OtherWriter {
    fn put(&self, k: &str, d: &[u8]) -> Result<()> {
        self.inner.put(k, d)
    }
    fn put_if_none_match(&self, k: &str, d: &[u8]) -> Result<bool> {
        self.puts.fetch_add(1, Ordering::Relaxed);
        let mut winner = StatelessManifestEntry::from_json_bytes(d)?;
        winner.commit_nonce = "other".into();
        winner.format = ManifestFormat::Full { segments: vec![] };
        self.inner.put(k, &winner.to_json_bytes())?;
        Ok(false)
    }
    fn get(&self, k: &str) -> Result<Vec<u8>> {
        if k.ends_with("/CURRENT") {
            self.hints.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.get(k)
    }
    fn get_range(&self, k: &str, a: u64, b: u64) -> Result<Vec<u8>> {
        self.inner.get_range(k, a, b)
    }
    fn exists(&self, k: &str) -> Result<bool> {
        self.inner.exists(k)
    }
    fn delete(&self, k: &str) -> Result<()> {
        self.inner.delete(k)
    }
    fn list(&self, k: &str) -> Result<Vec<String>> {
        self.inner.list(k)
    }
}

#[test]
fn confirmed_losses_obey_config_and_reclaim_uploads() {
    if std::env::var_os("GROUP_COMMIT_CHILD").is_none() {
        let exact = match module_path!().split_once("::") {
            Some((_, mod_path)) => {
                format!("{mod_path}::confirmed_losses_obey_config_and_reclaim_uploads")
            }
            None => "confirmed_losses_obey_config_and_reclaim_uploads".to_string(),
        };
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &exact, "--nocapture"])
            .env("GROUP_COMMIT_CHILD", "yes")
            .env("TRAJECTDB_STATELESS_MAX_CAS_RETRIES", "4")
            .status()
            .unwrap();
        assert!(result.success());
        return;
    }
    let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let store = Arc::new(OtherWriter::default());
    let mut cfg = StatelessS3Config::from_env();
    cfg.local_cache_dir = dir.clone();
    cfg.prefix = "test".into();
    let eng = StatelessS3ServerEngine::new(store.clone(), cfg, None).unwrap();
    let err = eng.ingest(vec![sample(0)]).unwrap_err();
    let attempts = store.puts.load(Ordering::Relaxed);
    let hints = store.hints.load(Ordering::Relaxed);
    let orphans = store.list("test/stateless_segments/").unwrap();
    eprintln!(
        "{err}: attempts={attempts} CURRENT reads={hints} uploads left={}",
        orphans.len()
    );
    assert!(err.to_string().contains("CAS"));
    assert_eq!((attempts, hints, orphans.len()), (4, 1, 0));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn single_caller_receives_durable_receipt() {
    let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let eng = StatelessS3ServerEngine::new(
        Arc::new(InMemoryObjectStore::default()),
        StatelessS3Config::new("test", &dir),
        None,
    )
    .unwrap();
    let row = sample(1);
    let receipt = eng.ingest_sync(vec![row.clone()]).unwrap();
    assert_eq!(receipt.spans_accepted, 1);
    assert_eq!(
        eng.read_trace_spans(row.trace_id).unwrap()[0].span_id,
        row.span_id
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn gc_cli_and_admin_vacuum_delete_only_old_unreferenced_stateless_objects() {
    let tmp = std::env::temp_dir().join(format!("tdb-gc-{}", SpanId::new_random().to_hex()));
    let store_dir = tmp.join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());

    // One referenced segment, so the compaction step inside gc has nothing to merge.
    {
        let eng = StatelessS3ServerEngine::new(
            store.clone(),
            StatelessS3Config::new("lake", tmp.join("c1")),
            None,
        )
        .unwrap();
        eng.ingest(vec![sample(0)]).unwrap();
    }
    let referenced: Vec<String> = store
        .list(&stateless_segments_prefix("lake"))
        .unwrap()
        .into_iter()
        .filter(|k| k.ends_with(".tseg") || k.ends_with(".tidx"))
        .collect();
    assert!(
        referenced.iter().any(|k| k.ends_with(".tseg")),
        "seed must leave one referenced .tseg: {referenced:?}"
    );

    let orphan_old = "lake/stateless_segments/seg_00000000000000aa.tseg";
    let orphan_young = "lake/stateless_segments/seg_00000000000000bb.tseg";
    store.put(orphan_old, b"orphan-old").unwrap();
    store.put(orphan_young, b"orphan-young").unwrap();
    let old_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let backdate = |key: &str| {
        fs::File::options()
            .write(true)
            .open(store_dir.join(key))
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    };
    for key in &referenced {
        backdate(key);
    }
    backdate(orphan_old);

    let out = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .env_remove("TRAJECTDB_OBJECT_STORE_PREFIXES")
        .env_remove("TRAJECTDB_OBJECT_STORE_PREFIX")
        .env_remove("TRAJECTDB_GC_GRACE_SECS")
        .args([
            "gc",
            "--object-store-dir",
            store_dir.to_str().unwrap(),
            "--object-store-prefix",
            "lake",
            "--gc-grace-secs",
            "60",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("stateless_orphans_deleted=1"),
        "gc must delete exactly the old orphan: {stdout}"
    );
    assert!(!store.exists(orphan_old).unwrap(), "old orphan must be deleted");
    assert!(store.exists(orphan_young).unwrap(), "young orphan must be kept");
    for key in &referenced {
        assert!(store.exists(key).unwrap(), "referenced {key} must be kept");
    }

    // Admin vacuum reaches the same orphan GC through db.vacuum().
    let db = TrajectDb::open(
        DbConfig::new(tmp.join("data"))
            .with_stateless_s3(store.clone(), StatelessS3Config::new("lake", tmp.join("c2"))),
    )
    .unwrap();
    let orphan_vacuum = "lake/stateless_segments/seg_00000000000000cc.tseg";
    store.put(orphan_vacuum, b"orphan-vacuum").unwrap();
    backdate(orphan_vacuum);
    let resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/admin/vacuum".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(
        resp.status,
        200,
        "admin vacuum failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert!(!store.exists(orphan_vacuum).unwrap(), "admin vacuum must delete the old orphan");
    assert!(store.exists(orphan_young).unwrap(), "admin vacuum must keep the young orphan");
    assert_eq!(
        db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(1)
    );
    drop(db);
    let _ = fs::remove_dir_all(&tmp);
}
