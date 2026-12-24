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

fn build_incompressible_padding_spans(count: usize, seed: u64, start_ns_base: u64) -> Vec<Span> {
    let mut rng_state: u64 = seed;
    let mut next_u64 = || {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity(count);
    for idx in 0..count as u64 {
        let mut s = String::with_capacity(32_768);
        for _ in 0..3_276 {
            let mut v = next_u64();
            for _ in 0..10 {
                s.push(ALPHABET[(v & 63) as usize] as char);
                v >>= 6;
            }
        }
        out.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            start_ns: start_ns_base + idx,
            end_ns: start_ns_base + idx + 100,
            name: format!("pad-{idx}"),
            output_text: s,
            ..Default::default()
        });
    }
    out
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

    // Generate incompressible payloads (~32 KiB per span) so each cycle's compacted segment
    // exceeds the 16 MiB sealed target size.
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
    let spans_per_batch = 32usize;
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

    let mut seg0_batch = vec![base_u, base_v];
    seg0_batch.extend(build_incompressible_padding_spans(
        550,
        0xD31E_7E01,
        1_730_000_000_000_000_100,
    ));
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

    // Segment 2: partial re-writes omitting `user_id` and `model`.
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

    let stats = eng.compact_all_segments().unwrap().expect("run 1..3 must compact");
    assert_eq!(stats.input_segments, 2);
    assert_eq!(eng.list_active_segments().unwrap().len(), 2);

    let got_u = db.get_trace_spans(&tid_u).unwrap();
    assert!(
        got_u.is_empty(),
        "unversioned partial compaction must preserve delete tombstone over older segment 0"
    );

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
    let mut seg0_batch = vec![v2_seg0];
    seg0_batch.extend(build_incompressible_padding_spans(
        550,
        0xB1DD_1E02,
        1_730_000_000_000_000_100,
    ));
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

#[test]
fn partial_compaction_merges_versioned_json_spans_and_drops_tombstones_when_absent_from_sealed_bloom()
{
    use trajectdb::codec::json::JsonValue as J;

    let dir = std::env::temp_dir().join(format!(
        "tdb_compact_bloom_merge_{}",
        SpanId::new_random().to_hex()
    ));
    let store = Arc::new(InMemoryObjectStore::new());
    let cfg = StatelessS3Config {
        prefix: "compact-bloom-merge".into(),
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

    // Sealed Segment 0 holds ~550 unrelated padding spans (well within the inline TraceId Bloom
    // capacity of 1,600 so its Bloom filter cleanly proves absence of unrelated new traces).
    let seg0_batch = build_incompressible_padding_spans(550, 0xB100_0001, 1_730_000_000_000_000_100);
    db.ingest_spans(seg0_batch).unwrap();
    let seg0_meta = eng.list_active_segments().unwrap()[0].clone();
    assert!(seg0_meta.file_size_bytes >= 16 * 1024 * 1024);

    // Pick two fresh traces guaranteed absent from seg0's TraceId Bloom filter.
    let mut tid_merge = TraceId::new_random();
    while seg0_meta.may_contain_trace(&tid_merge) {
        tid_merge = TraceId::new_random();
    }
    let mut tid_del = TraceId::new_random();
    while tid_del == tid_merge || seg0_meta.may_contain_trace(&tid_del) {
        tid_del = TraceId::new_random();
    }
    let sid_merge = SpanId::new_random();
    let sid_del = SpanId::new_random();

    // Segment 1: `_version = 1` JSON spans for both `tid_merge` and `tid_del`.
    let mut m_v1 = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","model":"gpt-5","name":"chat","start_ns":1730000000000001000}}"#,
        tid_merge.to_hex(),
        sid_merge.to_hex()
    ));
    m_v1.attributes.insert("_version".into(), J::Int(1));
    let mut d_v1 = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","user_id":"bob","name":"to-delete","start_ns":1730000000000001001}}"#,
        tid_del.to_hex(),
        sid_del.to_hex()
    ));
    d_v1.attributes.insert("_version".into(), J::Int(1));
    db.ingest_spans(vec![m_v1, d_v1]).unwrap();

    // Segment 2: `_version = 2` JSON partial update for `tid_merge`, and `_version = 2` delete
    // tombstone for `tid_del`.
    let mut m_v2 = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","output":"merged-v2"}}"#,
        tid_merge.to_hex(),
        sid_merge.to_hex()
    ));
    m_v2.attributes.insert("_version".into(), J::Int(2));
    let mut d_v2 = Span {
        trace_id: tid_del,
        span_id: sid_del,
        start_ns: 1_730_000_000_000_002_000,
        ..Default::default()
    };
    d_v2.attributes.insert("_version".into(), J::Int(2));
    d_v2.attributes.insert("_peerdb_is_deleted".into(), J::Bool(true));
    db.ingest_spans(vec![m_v2, d_v2]).unwrap();
    assert_eq!(eng.list_active_segments().unwrap().len(), 3);

    // Compact unsealed run `1..3` while sealed Segment 0 stays untouched!
    let stats = eng.compact_all_segments().unwrap().expect("run 1..3 must compact");
    assert_eq!(stats.input_segments, 2);
    assert_eq!(stats.input_rows, 4);
    assert_eq!(
        stats.output_rows, 1,
        "Bloom-guided partial compaction must merge JSON _version spans into 1 row and drop the safe tombstone: {stats:?}"
    );
    assert_eq!(stats.tombstones_retained, 0);

    // Inspect the compacted segment physically: only 1 merged span for `tid_merge`, 0 tombstones!
    let active = eng.list_active_segments().unwrap();
    assert_eq!(active.len(), 2);
    let compacted_rows = eng.read_spans(&active[1], None).unwrap();
    assert_eq!(compacted_rows.len(), 1);
    assert_eq!(compacted_rows[0].trace_id, tid_merge);
    assert_eq!(compacted_rows[0].user_id, "alice");
    assert_eq!(compacted_rows[0].model, "gpt-5");
    let live_merge = db.get_trace_spans(&tid_merge).unwrap();
    assert_eq!(live_merge.len(), 1);
    assert_eq!(live_merge[0].user_id, "alice");
    assert_eq!(live_merge[0].model, "gpt-5");
    assert_eq!(live_merge[0].output_text, "merged-v2");
    assert!(db.get_trace_spans(&tid_del).unwrap().is_empty());

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vacuum_reclaims_superseded_versions_and_tombstones_in_sealed_segments() {
    use trajectdb::codec::json::JsonValue as J;

    let dir = std::env::temp_dir().join(format!(
        "tdb_vacuum_sealed_reclaim_{}",
        SpanId::new_random().to_hex()
    ));
    let store = Arc::new(InMemoryObjectStore::new());
    let cfg = StatelessS3Config {
        prefix: "vacuum-sealed-reclaim".into(),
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

    let tid_a = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();
    let tid_c = TraceId::new_random();
    let sid_c = SpanId::new_random();

    // Sealed Segment 0 holds:
    // - A v1 (old version to be superseded by partial A v2 in Sealed Segment 1)
    // - B v1 (old version to be deleted by tombstone B v2 in Sealed Segment 1)
    // - C tombstone (standalone winning tombstone inside a sealed segment)
    // - 550 padding spans so Segment 0 is sealed (>= 16 MiB).
    let mut a_v1 = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","model":"gpt-5","name":"chat-a","output":"old-a-secret","start_ns":1730000000000000001}}"#,
        tid_a.to_hex(),
        sid_a.to_hex()
    ));
    a_v1.attributes.insert("_version".into(), J::Int(1));

    let mut b_v1 = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","user_id":"bob","name":"chat-b","output":"deleted-b-secret","start_ns":1730000000000000002}}"#,
        tid_b.to_hex(),
        sid_b.to_hex()
    ));
    b_v1.attributes.insert("_version".into(), J::Int(1));

    let mut c_tomb = Span {
        trace_id: tid_c,
        span_id: sid_c,
        start_ns: 1_730_000_000_000_000_003,
        ..Default::default()
    };
    c_tomb.attributes.insert("_version".into(), J::Int(1));
    c_tomb.attributes.insert("_peerdb_is_deleted".into(), J::Bool(true));

    let mut seg0_batch = vec![a_v1, b_v1, c_tomb];
    seg0_batch.extend(build_incompressible_padding_spans(
        550,
        0x5EA1_0001,
        1_730_000_000_000_000_100,
    ));
    db.ingest_spans(seg0_batch).unwrap();

    // Sealed Segment 1 holds:
    // - A v2 (partial update omitting user_id, model, name)
    // - B v2 (winning delete tombstone for B)
    // - 550 padding spans so Segment 1 is ALSO sealed (>= 16 MiB).
    let mut a_v2 = parse_span(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","output":"new-a-live"}}"#,
        tid_a.to_hex(),
        sid_a.to_hex()
    ));
    a_v2.attributes.insert("_version".into(), J::Int(2));

    let mut b_v2_tomb = Span {
        trace_id: tid_b,
        span_id: sid_b,
        start_ns: 1_730_000_000_000_005_000,
        ..Default::default()
    };
    b_v2_tomb.attributes.insert("_version".into(), J::Int(2));
    b_v2_tomb
        .attributes
        .insert("_peerdb_is_deleted".into(), J::Bool(true));

    let mut seg1_batch = vec![a_v2, b_v2_tomb];
    seg1_batch.extend(build_incompressible_padding_spans(
        550,
        0x5EA1_0002,
        1_730_000_000_000_010_000,
    ));
    db.ingest_spans(seg1_batch).unwrap();

    let segs_before = eng.list_active_segments().unwrap();
    assert_eq!(segs_before.len(), 2);
    assert!(segs_before.iter().all(|s| s.file_size_bytes >= 16 * 1024 * 1024));

    // Routine compaction skips both sealed segments.
    assert!(eng.compact_all_segments().unwrap().is_none());

    // Explicit VACUUM must remove superseded old versions (`old-a-secret`, `deleted-b-secret`)
    // and ALL delete tombstones (`b_v2_tomb`, `c_tomb`) even inside sealed segments while
    // materializing `A v2`'s inherited fields!
    db.vacuum().unwrap();

    let mut all_phys = Vec::new();
    for seg in eng.list_active_segments().unwrap() {
        all_phys.extend(eng.read_spans(&seg, None).unwrap());
    }
    assert!(
        all_phys.iter().all(|s| !s.is_lww_deleted()),
        "VACUUM must remove all delete markers from sealed segments"
    );
    assert!(
        all_phys.iter().all(|s| {
            let raw = s.to_json().to_canonical_string();
            !raw.contains("old-a-secret") && !raw.contains("deleted-b-secret")
        }),
        "VACUUM must physically remove superseded old versions and their inline payloads from sealed segments"
    );
    // 550 + 550 padding spans + 1 materialized A v2 = 1,101 physical rows total!
    assert_eq!(all_phys.len(), 1_101);
    let live_a = db.get_trace_spans(&tid_a).unwrap();
    assert_eq!(live_a.len(), 1);
    assert_eq!(live_a[0].user_id, "alice");
    assert_eq!(live_a[0].model, "gpt-5");
    assert_eq!(live_a[0].name, "chat-a");
    assert_eq!(live_a[0].output_text, "new-a-live");
    assert!(db.get_trace_spans(&tid_b).unwrap().is_empty());
    assert!(db.get_trace_spans(&tid_c).unwrap().is_empty());

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_compactor_and_gc_refuse_cleanup_when_sealed_segment_is_unreadable() {
    use trajectdb::storage::stateless_ingest::{
        ManifestFormat, StatelessManifestEntry, StatelessManifestSegment, stateless_manifest_key,
        stateless_segment_key_with_ts,
    };

    for command in ["compactor", "gc"] {
        let tmp = std::env::temp_dir().join(format!(
            "stateless-unreadable-{command}-{}",
            SpanId::new_random().to_hex()
        ));
        let store_dir = tmp.join("store");
        let scratch = tmp.join("scratch");
        fs::create_dir_all(&store_dir).unwrap();
        fs::create_dir_all(&scratch).unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());

        let prefix = "unreadable-lake";
        let sealed_key = stateless_segment_key_with_ts(prefix, 1_700_000_000, 1);
        store.put(&sealed_key, b"corrupt-not-a-valid-tseg").unwrap();
        let old_input_key = stateless_segment_key_with_ts(prefix, 1_600_000_000, 2);
        store.put(&old_input_key, b"readable-older-input").unwrap();

        // Backdate the old input file's mtime well past the 60s GC grace period so a missing
        // guard would immediately delete it.
        let old_input_path = store_dir.join(&old_input_key);
        assert!(old_input_path.exists());
        let old_time = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        fs::File::options()
            .write(true)
            .open(&old_input_path)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let manifest = StatelessManifestEntry {
            version: 1,
            parent_version: 0,
            created_ns: 1_700_000_000_000_000_000,
            writer_pod_id: "pod-1".into(),
            commit_nonce: "nonce-1".into(),
            format: ManifestFormat::Full {
                segments: vec![StatelessManifestSegment {
                    segment_id: 1,
                    object_key: sealed_key.clone(),
                    tidx_object_key: None,
                    file_size_bytes: 16 * 1024 * 1024,
                    row_count: 100,
                    min_ts: 1,
                    max_ts: 100,
                    pod_id: "pod-1".into(),
                    created_ns: 1_700_000_000_000_000_000,
                    models: vec![],
                    providers: vec![],
                    agents: vec![],
                    tools: vec![],
                    experiments: vec![],
                    min_duration_ns: 0,
                    max_duration_ns: 1,
                    trace_bloom_b64: None,
                    has_tombstones: false,
                    has_lww: false,
                }],
            },
        };
        store
            .put(&stateless_manifest_key(prefix, 1), &manifest.to_json_bytes())
            .unwrap();

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
        cmd.env_remove("TRAJECTDB_OBJECT_STORE_PREFIXES")
            .env_remove("TRAJECTDB_OBJECT_STORE_PREFIX")
            .env_remove("TRAJECTDB_STATELESS_PREFIX")
            .args([
                command,
                "--object-store",
                &format!("file://{}", store_dir.display()),
                "--object-store-prefix",
                prefix,
                "--gc-grace-secs",
                "60",
            ]);
        if command == "compactor" {
            cmd.args(["--once", "--scratch-dir", scratch.to_str().unwrap()]);
        }
        let out = cmd.output().unwrap();
        assert!(
            !out.status.success(),
            "trajectdb {command} must fail closed when a listed sealed segment is unreadable (stdout: {}, stderr: {})",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            store.exists(&old_input_key).unwrap(),
            "trajectdb {command} must NOT delete older readable input files when a sealed segment is unreadable"
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
