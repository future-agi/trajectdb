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
