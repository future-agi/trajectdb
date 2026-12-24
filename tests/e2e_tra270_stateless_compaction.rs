use std::{
    collections::{HashMap, HashSet},
    fs,
    process::Command,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use trajectdb::{
    DbConfig, Span, SpanId, TraceId, TrajectDb,
    codec::json::JsonValue,
    server::{http::HttpRequest, routes::handle_request},
    storage::{
        object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore},
        stateless_ingest::{StatelessS3Config, StatelessS3ServerEngine, stateless_segments_prefix},
    },
};

fn span(i: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        start_ns: i + 1,
        end_ns: i + 2,
        name: format!("span-{i}"),
        ..Default::default()
    }
}

#[test]
fn partial_compaction_preserves_manifest_rank() {
    let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let cfg = StatelessS3Config::new("lake", &dir).with_manifest_poll_ttl_ms(0);
    let eng = StatelessS3ServerEngine::new(store, cfg, None).unwrap();
    let mut update = span(0);
    let mut delete = span(1);
    eng.ingest(vec![update.clone()]).unwrap();
    eng.ingest(vec![delete.clone()]).unwrap();
    for i in 2..308 {
        eng.ingest(vec![span(i)]).unwrap();
    }
    update.name = "newer".into();
    delete
        .attributes
        .insert("is_deleted".into(), JsonValue::Int(1));
    eng.ingest(vec![update.clone()]).unwrap();
    eng.ingest(vec![delete.clone()]).unwrap();
    let check = || {
        assert_eq!(
            eng.read_trace_spans(update.trace_id).unwrap()[0].name,
            "newer"
        );
        assert!(eng.read_trace_spans(delete.trace_id).unwrap().is_empty());
    };
    check();
    let pass = eng.compact_segments(2).unwrap().unwrap();
    assert_eq!(pass.input_segments, 256);
    assert_eq!(eng.list_active_segments().unwrap().len(), 55);
    check();
    eng.compact_segments(2).unwrap().unwrap();
    check();
    assert_eq!(eng.read_all_spans(None, None).unwrap().len(), 307);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn vacuum_merges_multiple_passes_and_refreshes_the_live_reader() {
    let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let cfg = StatelessS3Config::new("lake", dir.join("cache")).with_snapshot_every(64);
    let db = TrajectDb::open(
        DbConfig::new(dir.join("data")).with_stateless_s3(Arc::clone(&store), cfg),
    )
    .unwrap();
    let eng = db.stateless_s3().unwrap();
    for i in 0..300 {
        eng.ingest(vec![span(i)]).unwrap();
    }
    assert_eq!(eng.list_active_segments().unwrap().len(), 300);
    assert_eq!(
        db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(300)
    );
    let result = db.query("VACUUM").unwrap();
    assert!(result.rows[0][0].as_i64().unwrap() >= 300);
    assert!(!dir.join("data/indexes").exists(), "stateless VACUUM wrote indexes to the configured local data path");
    assert_eq!(eng.list_active_segments().unwrap().len(), 1);
    assert_eq!(
        db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(300)
    );
    let after = eng.refresh_manifest().unwrap().unwrap();
    assert!(after.version >= 302);
    assert_eq!(eng.reader().last_full_snapshot_version(), after.version);

    // Retired segments are orphans once the newest Full manifest lists only the merged one.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let gc = eng
        .gc_orphans_with_last_modified(60, now_secs, |_| Some(0))
        .unwrap();
    assert!(gc.tseg_deleted >= 300, "GC must delete every retired segment: {gc:?}");
    let active = eng.list_active_segments().unwrap();
    assert_eq!(active.len(), 1);
    let active_keys: HashSet<String> = active.iter().map(|s| s.object_key.clone()).collect();
    let listed = store.list(&stateless_segments_prefix("lake")).unwrap();
    let tseg_left: HashSet<String> = listed
        .iter()
        .filter(|k| k.ends_with(".tseg"))
        .cloned()
        .collect();
    assert_eq!(tseg_left, active_keys, "only the active segment may remain");
    let tidx_left = listed.iter().filter(|k| k.ends_with(".tidx")).count();
    assert!(
        tidx_left <= active.len(),
        "at most one .tidx per active segment may remain, got {tidx_left}: {listed:?}"
    );
    assert_eq!(
        db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(300)
    );
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn other_maintenance_paths_merge_stateless_segments() {
    for action in [
        "VACUUM spans",
        "OPTIMIZE TABLE spans",
        "OPTIMIZE TABLE spans FINAL",
        "POST /api/v1/admin/compact",
    ] {
        let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
        let cfg = StatelessS3Config::new("lake", dir.join("cache")).with_snapshot_every(64);
        let db = TrajectDb::open(DbConfig::new(dir.join("data")).with_stateless_s3(store, cfg))
            .unwrap();
        let eng = db.stateless_s3().unwrap();
        for i in 0..300 {
            eng.ingest(vec![span(i)]).unwrap();
        }
        assert_eq!(eng.list_active_segments().unwrap().len(), 300, "{action}");
        let before = eng.refresh_manifest().unwrap().unwrap().version;

        if let Some(path) = action.strip_prefix("POST ") {
            let resp = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: path.into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: b"{}".to_vec(),
                },
            );
            assert_eq!(
                resp.status,
                200,
                "{action}: {}",
                String::from_utf8_lossy(&resp.body)
            );
        } else {
            db.query(action)
                .unwrap_or_else(|e| panic!("{action} failed: {e}"));
        }

        let active = eng.list_active_segments().unwrap().len();
        assert!(active <= 2, "{action} left {active} active segments");
        assert_eq!(
            db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
            Some(300),
            "{action}"
        );
        let after = eng.refresh_manifest().unwrap().unwrap();
        assert!(
            after.version > before,
            "{action} wrote no new manifest ({before} -> {})",
            after.version
        );
        assert_eq!(
            eng.reader().last_full_snapshot_version(),
            after.version,
            "{action}"
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn compactor_once_merges_stateless_segments_on_a_file_store() {
    let tmp = std::env::temp_dir().join(format!("tra270-cli-{}", SpanId::new_random().to_hex()));
    let store_dir = tmp.join("store");
    let scratch = tmp.join("scratch");
    fs::create_dir_all(&store_dir).unwrap();
    fs::create_dir_all(&scratch).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    {
        let eng = StatelessS3ServerEngine::new(
            store.clone(),
            StatelessS3Config::new("lake", tmp.join("cache")),
            None,
        )
        .unwrap();
        for i in 0..300 {
            eng.ingest(vec![span(i)]).unwrap();
        }
        assert_eq!(eng.list_active_segments().unwrap().len(), 300);
    }

    let out = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .env_remove("TRAJECTDB_OBJECT_STORE_PREFIXES")
        .env_remove("TRAJECTDB_OBJECT_STORE_PREFIX")
        .env_remove("TRAJECTDB_STATELESS_PREFIX")
        .args([
            "compactor",
            "--once",
            "--object-store",
            &format!("file://{}", store_dir.display()),
            "--object-store-prefix",
            "lake",
            "--scratch-dir",
            scratch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let merged: usize = stdout
        .lines()
        .find(|l| l.contains("cycle complete"))
        .and_then(|l| l.split_once("merged_segments="))
        .and_then(|(_, rest)| rest.split(',').next())
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or_else(|| panic!("no merged_segments=N in cycle complete line: {stdout}"));
    assert!(merged > 0, "compactor --once merged nothing: {stdout}");

    let eng = StatelessS3ServerEngine::new(
        store.clone(),
        StatelessS3Config::new("lake", tmp.join("cache2")).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let active = eng.list_active_segments().unwrap().len();
    assert!(active <= 2, "compactor --once left {active} active segments");
    assert_eq!(eng.read_all_spans(None, None).unwrap().len(), 300);
    drop(eng);
    let _ = fs::remove_dir_all(&tmp);
}

/// serve resolves its stateless namespace from `TRAJECTDB_STATELESS_PREFIX` first. With only
/// that variable set (no prefix flag), compactor and gc must still find and merge it, and keep
/// maintaining the prefix they resolved from the object-store settings.
#[test]
fn compactor_and_gc_honour_the_stateless_prefix_variable() {
    for command in ["compactor", "gc"] {
        let tmp = std::env::temp_dir().join(format!(
            "tra270-env-{command}-{}",
            SpanId::new_random().to_hex()
        ));
        let store_dir = tmp.join("store");
        let scratch = tmp.join("scratch");
        fs::create_dir_all(&store_dir).unwrap();
        fs::create_dir_all(&scratch).unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
        {
            let eng = StatelessS3ServerEngine::new(
                store.clone(),
                StatelessS3Config::new("env-lake", tmp.join("cache")),
                None,
            )
            .unwrap();
            for i in 0..300 {
                eng.ingest(vec![span(i)]).unwrap();
            }
            assert_eq!(eng.list_active_segments().unwrap().len(), 300);
        }

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
        cmd.env_remove("TRAJECTDB_OBJECT_STORE_PREFIXES")
            .env_remove("TRAJECTDB_OBJECT_STORE_PREFIX")
            .env("TRAJECTDB_STATELESS_PREFIX", "env-lake")
            .args([
                command,
                "--object-store",
                &format!("file://{}", store_dir.display()),
            ]);
        if command == "compactor" {
            cmd.args(["--once", "--scratch-dir", scratch.to_str().unwrap()]);
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{command} stdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("prefix='trajectdb'"),
            "{command} stopped maintaining the resolved object-store prefix: {stdout}"
        );
        let key = if command == "compactor" {
            "merged_segments="
        } else {
            "stateless_merged_segments="
        };
        let merged: usize = stdout
            .lines()
            .find(|l| l.contains("prefix='env-lake'"))
            .and_then(|l| l.split_once(key))
            .and_then(|(_, rest)| rest.split(',').next())
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or_else(|| panic!("{command}: no {key}N for prefix 'env-lake': {stdout}"));
        assert!(merged > 0, "{command} merged nothing under TRAJECTDB_STATELESS_PREFIX: {stdout}");

        let eng = StatelessS3ServerEngine::new(
            store.clone(),
            StatelessS3Config::new("env-lake", tmp.join("cache2")).with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap();
        let active = eng.list_active_segments().unwrap().len();
        assert!(active <= 2, "{command} left {active} active segments");
        assert_eq!(eng.read_all_spans(None, None).unwrap().len(), 300, "{command}");
        drop(eng);
        let _ = fs::remove_dir_all(&tmp);
    }
}

#[test]
fn stateless_compaction_size_tiered_bounds_rewrite_bytes_per_cycle() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use trajectdb::model::ids::Rng64;

    struct CountingStore {
        inner: InMemoryObjectStore,
        get_bytes: AtomicU64,
        put_bytes: AtomicU64,
    }
    impl CountingStore {
        fn new() -> Self {
            Self {
                inner: InMemoryObjectStore::default(),
                get_bytes: AtomicU64::new(0),
                put_bytes: AtomicU64::new(0),
            }
        }
        fn reset_counts(&self) -> (u64, u64) {
            (
                self.get_bytes.swap(0, Ordering::SeqCst),
                self.put_bytes.swap(0, Ordering::SeqCst),
            )
        }
    }
    impl ObjectStore for CountingStore {
        fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
            self.put_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
            self.put_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
            let v = self.inner.get(key)?;
            self.get_bytes.fetch_add(v.len() as u64, Ordering::Relaxed);
            Ok(v)
        }
        fn head_size(&self, key: &str) -> trajectdb::Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> trajectdb::Result<Vec<u8>> {
            let v = self.inner.get_range(key, start, end_inclusive)?;
            self.get_bytes.fetch_add(v.len() as u64, Ordering::Relaxed);
            Ok(v)
        }
        fn exists(&self, key: &str) -> trajectdb::Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> trajectdb::Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> trajectdb::Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let dir = std::env::temp_dir().join(format!(
        "tdb_stateless_tiered_compact_{}",
        SpanId::new_random().to_hex()
    ));
    let counting = Arc::new(CountingStore::new());
    let store: Arc<dyn ObjectStore> = counting.clone();
    let cfg = StatelessS3Config::new("tiered-lake", dir.join("cache"))
        .with_manifest_poll_ttl_ms(0)
        .with_snapshot_every(64);
    let db = TrajectDb::open(
        DbConfig::new(dir.join("data")).with_stateless_s3(store, cfg),
    )
    .unwrap();
    let eng = db.stateless_s3().unwrap();

    // Generate incompressible base64-like payloads (~32 KiB per span) via db.ingest_spans
    // so each cycle's compacted segment exceeds the 16 MiB sealed target size.
    let mut rng = Rng64::from_seed(0x57A7_E1E5_0001);
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut make_heavy_span = |idx: u64| -> Span {
        let mut s = String::with_capacity(32_768);
        for _ in 0..3_276 {
            let mut v = rng.next_u64();
            for _ in 0..10 {
                s.push(ALPHABET[(v & 63) as usize] as char);
                v >>= 6;
            }
        }
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            start_ns: idx + 1,
            end_ns: idx + 2,
            name: format!("heavy-{idx}"),
            output_text: s,
            ..Default::default()
        }
    };

    let mut cycle_stats = Vec::new();
    let mut next_idx = 0u64;
    let batches_per_cycle = 16usize;
    let spans_per_batch = 32usize; // 512 spans ~= 18+ MiB per cycle (< 32 MiB pass budget)
    for _cycle in 0..3usize {
        for _ in 0..batches_per_cycle {
            let batch: Vec<Span> = (0..spans_per_batch)
                .map(|_| {
                    let sp = make_heavy_span(next_idx);
                    next_idx += 1;
                    sp
                })
                .collect();
            db.ingest_spans(batch).unwrap();
        }
        let _ = counting.reset_counts();
        db.compact_stateless_if_needed(8).unwrap();
        let (get_b, put_b) = counting.reset_counts();
        cycle_stats.push((get_b, put_b, eng.list_active_segments().unwrap().len()));
    }

    let (get1, put1, segs1) = cycle_stats[0];
    let (get3, put3, segs3) = cycle_stats[2];

    // Positive control: cycle 1 actually compacted the 16 micro-segments into 1 sealed segment.
    assert!(
        put1 > 16 * 1024 * 1024 && get1 > 16 * 1024 * 1024,
        "cycle 1 must compact a >16 MiB segment: {cycle_stats:?}"
    );
    assert!(segs1 <= 2, "cycle 1 should compact into at most 2 segments: {cycle_stats:?}");
    assert_eq!(
        eng.read_all_spans(None, None).unwrap().len() as u64,
        next_idx,
        "all ingested spans must remain readable after tiered compaction"
    );

    // Cycle 3 must NOT re-read and re-write Cycles 1 & 2 (would be ~3x cycle 1!).
    assert!(
        put3 < put1.saturating_mul(2),
        "cycle 3 compaction rewrote prior sealed segments (put1={put1}, put3={put3}, stats={cycle_stats:?})"
    );
    assert!(
        get3 < get1.saturating_mul(2),
        "cycle 3 compaction re-read prior sealed segments (get1={get1}, get3={get3}, stats={cycle_stats:?})"
    );
    assert!(
        (3..=6).contains(&segs3),
        "sealed segments must remain bounded across cycles: {cycle_stats:?}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn partial_compaction_preserves_delete_barrier_over_older_segment() {
    use trajectdb::codec::json::JsonValue as J;

    let dir = std::env::temp_dir().join(format!(
        "tdb_compact_del_barrier_{}",
        SpanId::new_random().to_hex()
    ));
    let store = Arc::new(InMemoryObjectStore::new());
    let cfg = StatelessS3Config {
        prefix: "compact-del-barrier".into(),
        local_cache_dir: dir.clone(),
        manifest_poll_ttl_ms: 0,
        ..StatelessS3Config::default()
    };
    let db = TrajectDb::open_stateless_s3(
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        cfg,
        None,
    )
    .unwrap();
    let eng = db.stateless_s3().unwrap();

    let parse_span = |raw: &str| -> Span {
        let j = trajectdb::codec::json::parse(raw).unwrap();
        Span::from_json(&j).unwrap()
    };

    // Build a sealed Segment 0 (> 16 MiB) containing the initial live span for BOTH an
    // unversioned key K_unver and a versioned key K_ver (`_version = 1`), with `user_id = "alice"`.
    let tid_u = TraceId::new_random();
    let sid_u = SpanId::new_random();
    let tid_v = TraceId::new_random();
    let sid_v = SpanId::new_random();

    let base_u = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","model":"gpt-old","name":"base","start_ns":1730000000000000000}}"#,
        tid_u.to_hex(),
        sid_u.to_hex()
    ));
    let mut base_v = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","model":"gpt-old","name":"base","start_ns":1730000000000000000}}"#,
        tid_v.to_hex(),
        sid_v.to_hex()
    ));
    base_v.attributes.insert("_version".into(), J::Int(1));

    // Pad Segment 0 with incompressible payloads so Segment 0 is sealed (>= 16 MiB) and excluded
    // from the subsequent compaction run `1..3`!
    let mut rng_state: u64 = 0xD31E_7E01;
    let mut next_u64 = || {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut seg0_batch = vec![base_u, base_v];
    for idx in 0..550u64 {
        let mut s = String::with_capacity(32_768);
        for _ in 0..3_276 {
            let mut v = next_u64();
            for _ in 0..10 {
                s.push(ALPHABET[(v & 63) as usize] as char);
                v >>= 6;
            }
        }
        seg0_batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            start_ns: 1_730_000_000_000_000_100 + idx,
            end_ns: 1_730_000_000_000_000_200 + idx,
            name: format!("pad-{idx}"),
            output_text: s,
            ..Default::default()
        });
    }
    db.ingest_spans(seg0_batch).unwrap();
    assert!(
        eng.list_active_segments().unwrap()[0].file_size_bytes >= 16 * 1024 * 1024,
        "segment 0 must be sealed so compaction runs on segments 1..3 only"
    );

    // Segment 1: delete tombstones for K_unver (ver=0) and K_ver (ver=2).
    let mut tomb_u = Span {
        trace_id: tid_u,
        span_id: sid_u,
        start_ns: 1_730_000_000_000_001_000,
        ..Default::default()
    };
    tomb_u.attributes.insert("_peerdb_is_deleted".into(), J::Bool(true));
    let mut tomb_v = Span {
        trace_id: tid_v,
        span_id: sid_v,
        start_ns: 1_730_000_000_000_001_000,
        ..Default::default()
    };
    tomb_v.attributes.insert("_version".into(), J::Int(2));
    tomb_v.attributes.insert("_peerdb_is_deleted".into(), J::Bool(true));
    db.ingest_spans(vec![tomb_u, tomb_v]).unwrap();

    // Segment 2: partial re-writes omitting `user_id` and `model` for K_unver (ver=0) and K_ver (ver=3).
    let partial_u = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","output":"fresh-u"}}"#,
        tid_u.to_hex(),
        sid_u.to_hex()
    ));
    let mut partial_v = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","output":"fresh-v"}}"#,
        tid_v.to_hex(),
        sid_v.to_hex()
    ));
    partial_v.attributes.insert("_version".into(), J::Int(3));
    db.ingest_spans(vec![partial_u, partial_v]).unwrap();
    assert_eq!(eng.list_active_segments().unwrap().len(), 3);

    // Compact unsealed run `1..3` while sealed Segment 0 stays untouched!
    let stats = eng.compact_all_segments().unwrap().expect("run 1..3 must compact");
    assert_eq!(stats.input_segments, 2);
    assert_eq!(eng.list_active_segments().unwrap().len(), 2);

    // For K_unver (ver=0), `(0, deleted=true)` beats `(0, deleted=false)` in LWW ordering, so
    // preserving the delete tombstone across partial compaction keeps the span deleted (neither
    // Seg 0's `base_u` nor Seg 2's `partial_u` may resurrect).
    let got_u = db.get_trace_spans(&tid_u).unwrap();
    assert!(
        got_u.is_empty(),
        "unversioned partial compaction must preserve delete tombstone over older segment 0"
    );

    // For K_ver (ver=1 -> ver=2 del -> ver=3 partial), partial compaction must keep the ver=2
    // delete barrier so ver=3 does not resurrect deleted `user_id`/`model` from older segment 0.
    let got_v = db.get_trace_spans(&tid_v).unwrap();
    assert_eq!(got_v.len(), 1);
    assert_eq!(got_v[0].output_text, "fresh-v");
    assert_eq!(
        got_v[0].user_id, "",
        "versioned partial compaction must preserve delete barrier over older segment 0"
    );
    assert_eq!(got_v[0].model, "");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn middle_run_compaction_does_not_fill_partial_update_from_wrong_older_version() {
    use trajectdb::codec::json::JsonValue as J;

    let dir = std::env::temp_dir().join(format!(
        "tdb_compact_mid_ver_{}",
        SpanId::new_random().to_hex()
    ));
    let store = Arc::new(InMemoryObjectStore::new());
    let cfg = StatelessS3Config {
        prefix: "compact-mid-ver".into(),
        local_cache_dir: dir.clone(),
        manifest_poll_ttl_ms: 0,
        ..StatelessS3Config::default()
    };
    let db = TrajectDb::open_stateless_s3(
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        cfg,
        None,
    )
    .unwrap();
    let eng = db.stateless_s3().unwrap();

    let parse_span = |raw: &str| -> Span {
        let j = trajectdb::codec::json::parse(raw).unwrap();
        Span::from_json(&j).unwrap()
    };

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    // Sealed Segment 0 holds `_version = 2` with `user_id = "v2_correct"`.
    let mut v2_seg0 = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","user_id":"v2_correct","model":"model-v2","name":"chat","start_ns":1730000000000000000}}"#,
        tid.to_hex(),
        sid.to_hex()
    ));
    v2_seg0.attributes.insert("_version".into(), J::Int(2));
    let mut rng_state: u64 = 0xB1DD_1E02;
    let mut next_u64 = || {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut seg0_batch = vec![v2_seg0];
    for idx in 0..550u64 {
        let mut s = String::with_capacity(32_768);
        for _ in 0..3_276 {
            let mut v = next_u64();
            for _ in 0..10 {
                s.push(ALPHABET[(v & 63) as usize] as char);
                v >>= 6;
            }
        }
        seg0_batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            start_ns: 1_730_000_000_000_000_100 + idx,
            end_ns: 1_730_000_000_000_000_200 + idx,
            name: format!("pad-{idx}"),
            output_text: s,
            ..Default::default()
        });
    }
    db.ingest_spans(seg0_batch).unwrap();
    assert!(eng.list_active_segments().unwrap()[0].file_size_bytes >= 16 * 1024 * 1024);

    // Unsealed Segment 1 arrives out-of-order with `_version = 1`, `user_id = "v1_stale"`.
    let mut v1_seg1 = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","user_id":"v1_stale","model":"model-v1","name":"chat","start_ns":1730000000000000000}}"#,
        tid.to_hex(),
        sid.to_hex()
    ));
    v1_seg1.attributes.insert("_version".into(), J::Int(1));
    db.ingest_spans(vec![v1_seg1]).unwrap();

    // Unsealed Segment 2 holds `_version = 3` partial update omitting `user_id` and `model`.
    let mut v3_seg2 = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","output":"v3_out"}}"#,
        tid.to_hex(),
        sid.to_hex()
    ));
    v3_seg2.attributes.insert("_version".into(), J::Int(3));
    db.ingest_spans(vec![v3_seg2]).unwrap();

    // Compact unsealed run `1..3`: MUST NOT fold `_version = 1` into `_version = 3` over Seg 0's `_version = 2`!
    let stats = eng.compact_all_segments().unwrap().expect("run 1..3 must compact");
    assert_eq!(stats.input_segments, 2);

    let got = db.get_trace_spans(&tid).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].output_text, "v3_out");
    assert_eq!(
        got[0].user_id, "v2_correct",
        "middle-run compaction must not fill partial v3 from stale v1 instead of v2 in uncompacted segment 0"
    );
    assert_eq!(got[0].model, "model-v2");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
