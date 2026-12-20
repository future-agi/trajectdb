//! End-to-end regression tests for stateless-S3 versioned point-in-time rollback, rollback
//! write/compaction/GC fencing, and normal-mode lagging-CURRENT recovery safety.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::security::OidcConfig;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{
    StatelessDurability, StatelessS3Config, StatelessS3Reader, StatelessS3ServerEngine,
    gc_orphan_segments, gc_orphan_segments_with_last_modified, load_latest_stateless_manifest,
    stateless_current_key, stateless_manifest_key, stateless_state_key,
};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, TraceId, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_stateless_rb_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(name: &str, ts_offset: u64) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String("dr-rollback".into()));
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns: 1_760_000_000_000_000_000 + ts_offset * 1_000_000,
        end_ns: 1_760_000_000_000_500_000 + ts_offset * 1_000_000,
        attributes: attrs,
        ..Span::default()
    }
}

fn rollback_pin_key(prefix: &str) -> String {
    format!("{prefix}/stateless_manifests/ROLLBACK_PIN")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[test]
fn stateless_s3_versioned_rollback_serves_restored_point_in_time_and_pins_current() {
    let dir = TempDirGuard::new("pitr_pin");
    let prefix = "dr-cluster/prod";
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    // 1. Pod 1 writes T1 state: 3 spans + a custom table row persisted under `stateless_state/`.
    let pod1_cfg = StatelessS3Config::new(prefix, dir.0.join("cache_pod1"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let pod1 = TrajectDb::open(
        DbConfig::new(dir.0.join("pod1_data")).with_stateless_s3(Arc::clone(&store), pod1_cfg),
    )
    .expect("open stateless pod 1");

    pod1.ingest_spans(vec![
        make_span("t1_alpha", 1),
        make_span("t1_beta", 2),
        make_span("t1_gamma", 3),
    ])
    .expect("insert T1 spans");
    pod1.query("CREATE TABLE dr_notes (id UInt64, note String) ENGINE = MergeTree ORDER BY id")
        .expect("create custom table at T1");
    pod1.query("INSERT INTO dr_notes (id, note) VALUES (1, 'at_t1')")
        .expect("insert custom row at T1");

    assert_eq!(
        pod1.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(3)
    );
    assert_eq!(
        pod1.query("SELECT COUNT(*) FROM dr_notes").unwrap().rows[0][0].as_i64(),
        Some(1)
    );

    // Snapshot T1 S3 versions of `stateless_manifests/CURRENT` and every `stateless_state/*` blob.
    let current_key = stateless_current_key(prefix);
    let t1_current_bytes = store
        .get(&current_key)
        .expect("CURRENT must exist at T1");
    let t1_version: u64 = std::str::from_utf8(&t1_current_bytes)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(t1_version >= 1);

    let state_prefix = format!("{prefix}/stateless_state/");
    let mut t1_state_snapshot: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for key in store.list(&state_prefix).expect("list T1 stateless_state") {
        t1_state_snapshot.insert(key.clone(), store.get(&key).expect("read T1 state blob"));
    }

    // 2. Advance to T2: insert 2 more spans, delete one T1 span, and insert another custom row.
    pod1.ingest_spans(vec![make_span("t2_delta", 4), make_span("t2_epsilon", 5)])
        .expect("insert T2 spans");
    pod1.query("DELETE FROM spans WHERE name = 't1_alpha'")
        .expect("delete t1_alpha at T2");
    pod1.query("INSERT INTO dr_notes (id, note) VALUES (2, 'at_t2')")
        .expect("insert custom row at T2");

    assert_eq!(
        pod1.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(4)
    );
    assert_eq!(
        pod1.query("SELECT COUNT(*) FROM dr_notes").unwrap().rows[0][0].as_i64(),
        Some(2)
    );

    let t2_current_bytes = store.get(&current_key).expect("CURRENT must exist at T2");
    let t2_version: u64 = std::str::from_utf8(&t2_current_bytes)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        t2_version > t1_version,
        "expected T2 manifest version ({t2_version}) > T1 ({t1_version})"
    );

    // Stop Pod 1 before rolling back.
    drop(pod1);

    // 3. Simulate S3 Versioning rollback: restore prior `CURRENT` and `stateless_state/*`
    //    AND write `stateless_manifests/ROLLBACK_PIN` (`CURRENT`), WITHOUT deleting newer
    //    manifest objects `v(T1+1)..=v(T2)`.
    store
        .put(&current_key, &t1_current_bytes)
        .expect("restore T1 CURRENT");
    store
        .put(&rollback_pin_key(prefix), b"CURRENT")
        .expect("write ROLLBACK_PIN");
    for key in store.list(&state_prefix).expect("list T2 stateless_state") {
        if !t1_state_snapshot.contains_key(&key) {
            store.delete(&key).expect("delete post-T1 state blob");
        }
    }
    for (key, bytes) in &t1_state_snapshot {
        store.put(key, bytes).expect("restore T1 state blob");
    }
    assert!(
        store.exists(&stateless_manifest_key(prefix, t2_version)).unwrap(),
        "newer T2 manifest object must remain in bucket to mirror S3 Versioning restore"
    );

    // 4. Start a fresh DR pod (Pod 2) against the rolled-back bucket.
    let pod2_cfg = StatelessS3Config::new(prefix, dir.0.join("cache_pod2"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let pod2 = TrajectDb::open(
        DbConfig::new(dir.0.join("pod2_data")).with_stateless_s3(Arc::clone(&store), pod2_cfg),
    )
    .expect("open fresh DR pod 2");

    // Pod 2 MUST serve exact T1 counts and rows (NOT T2).
    assert_eq!(
        pod2.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(3),
        "DR pod must serve T1 span count (3), not T2 (4)"
    );
    let names: Vec<String> = pod2
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        names,
        vec!["t1_alpha", "t1_beta", "t1_gamma"],
        "DR pod must serve exact T1 spans including t1_alpha and excluding t2_*"
    );
    assert_eq!(
        pod2.query("SELECT COUNT(*) FROM dr_notes").unwrap().rows[0][0].as_i64(),
        Some(1),
        "DR pod must serve restored T1 stateless_state custom table count"
    );

    // `CURRENT` MUST stay pinned at T1 (never rewritten forward to T2!).
    let current_after_pod2 = String::from_utf8(store.get(&current_key).unwrap()).unwrap();
    assert_eq!(
        current_after_pod2.trim(),
        t1_version.to_string(),
        "CURRENT must remain pinned at T1 version {t1_version}, not rewritten forward"
    );

    // Standalone reader and direct manifest loader MUST also stay at T1 and leave CURRENT pinned.
    let loaded = load_latest_stateless_manifest(store.as_ref(), prefix, 0)
        .unwrap()
        .expect("manifest at T1");
    assert_eq!(loaded.version, t1_version);

    let reader = StatelessS3Reader::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, dir.0.join("cache_reader")).with_manifest_poll_ttl_ms(0),
    )
    .unwrap();
    assert_eq!(reader.scan_all().unwrap().len(), 3);
    let current_after_reader = String::from_utf8(store.get(&current_key).unwrap()).unwrap();
    assert_eq!(current_after_reader.trim(), t1_version.to_string());
}

#[test]
fn stateless_s3_rollback_pin_fences_writers_compactor_and_gc() {
    let dir = TempDirGuard::new("fence_writers");
    let prefix = "dr-cluster/fenced";
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    let cfg = StatelessS3Config::new(prefix, dir.0.join("cache_w1"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let eng1 = StatelessS3ServerEngine::new(Arc::clone(&store), cfg, None).unwrap();

    // Write v1..=v4 (T1), then v5..=v8 (superseded T2).
    for i in 1..=4u64 {
        let r = eng1.ingest_sync(vec![make_span(&format!("t1_{i}"), i)]).unwrap();
        assert_eq!(r.manifest_version, i);
    }
    for i in 5..=8u64 {
        let r = eng1.ingest_sync(vec![make_span(&format!("t2_{i}"), i)]).unwrap();
        assert_eq!(r.manifest_version, i);
    }
    drop(eng1);

    // Pin rollback at v4 while v5..=v8 still exist in the bucket.
    store.put(&stateless_current_key(prefix), b"4").unwrap();
    store.put(&rollback_pin_key(prefix), b"4").unwrap();

    let eng2 = StatelessS3ServerEngine::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, dir.0.join("cache_w2"))
            .with_durability(StatelessDurability::Sync)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();

    // Reads see v4 (4 spans).
    assert_eq!(eng2.read_all_spans(None, None).unwrap().len(), 4);

    // Writer MUST fail closed and NEVER jump onto superseded timeline (v9)!
    let write_err = eng2
        .ingest_sync(vec![make_span("must_not_commit", 99)])
        .expect_err("writer must fail closed while ROLLBACK_PIN is active");
    assert!(
        write_err.to_string().contains("rollback fence"),
        "expected rollback fence error on write, got: {write_err}"
    );

    // Compactor MUST fail closed and NEVER jump onto superseded timeline (v9)!
    let compact_err = eng2
        .compact_segments(2)
        .expect_err("compaction must fail closed while ROLLBACK_PIN is active");
    assert!(
        compact_err.to_string().contains("rollback fence"),
        "expected rollback fence error on compaction, got: {compact_err}"
    );

    // Orphan GC MUST fail closed without deleting segments while pinned!
    let gc_err = gc_orphan_segments(store.as_ref(), prefix, 60)
        .expect_err("orphan GC must fail closed while ROLLBACK_PIN is active");
    assert!(
        gc_err.to_string().contains("rollback fence"),
        "expected rollback fence error on GC, got: {gc_err}"
    );

    // State object writes MUST fail closed while pinned!
    assert!(
        eng2.put_state_object("scores_state.json", b"{}").is_err(),
        "stateless_state writes must fail closed while ROLLBACK_PIN is active"
    );

    // Superseded timeline was NEVER extended (`v9` does not exist) and `CURRENT` stays at `4`!
    assert!(!store.exists(&stateless_manifest_key(prefix, 9)).unwrap());
    assert_eq!(
        String::from_utf8(store.get(&stateless_current_key(prefix)).unwrap())
            .unwrap()
            .trim(),
        "4"
    );

    // After operator prunes superseded manifests v5..=v8 and removes ROLLBACK_PIN, writes resume
    // cleanly at v5 on top of v4 (without resurrecting t2_5..t2_8)!
    for ver in 5..=8u64 {
        store.delete(&stateless_manifest_key(prefix, ver)).unwrap();
    }
    store.delete(&rollback_pin_key(prefix)).unwrap();

    let post_unpin = eng2
        .ingest_sync(vec![make_span("post_unpin_5", 100)])
        .expect("writes must resume cleanly after pruning superseded manifests and deleting ROLLBACK_PIN");
    assert_eq!(post_unpin.manifest_version, 5);
    let spans_after = eng2.read_all_spans(None, None).unwrap();
    assert_eq!(spans_after.len(), 5);
    assert!(spans_after.iter().all(|s| !s.name.starts_with("t2_")));
}

#[test]
fn stateless_s3_lagging_current_in_normal_mode_preserves_live_commits_and_gc() {
    let dir = TempDirGuard::new("lagging_current");
    let prefix = "dr-cluster/normal-lag";
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    let eng = StatelessS3ServerEngine::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, dir.0.join("cache_w"))
            .with_durability(StatelessDurability::Sync)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let r1 = eng.ingest_sync(vec![make_span("live_1", 1)]).unwrap();
    let r2 = eng.ingest_sync(vec![make_span("live_2", 2)]).unwrap();
    let r3 = eng.ingest_sync(vec![make_span("live_3", 3)]).unwrap();
    assert_eq!((r1.manifest_version, r2.manifest_version, r3.manifest_version), (1, 2, 3));
    let seg2 = r2.segment_key.expect("seg2 key");
    let seg3 = r3.segment_key.expect("seg3 key");

    // Simulate a lagging best-effort `CURRENT` pointer (e.g., delayed put from v1 writer) in
    // normal operation (NO `ROLLBACK_PIN`).
    store.put(&stateless_current_key(prefix), b"1").unwrap();

    // GC past the grace period MUST still discover v3 via tail probe and NEVER delete v2/v3 segments!
    let future_now = now_secs().saturating_add(7_200);
    let gc = gc_orphan_segments_with_last_modified(store.as_ref(), prefix, 60, future_now, |_| {
        None
    })
    .expect("GC with lagging CURRENT must succeed");
    assert_eq!(gc.manifest_version, 3);
    assert_eq!(gc.orphans_deleted, 0);
    assert!(store.exists(&seg2).unwrap(), "GC must keep live segment v2");
    assert!(store.exists(&seg3).unwrap(), "GC must keep live segment v3");

    // Set CURRENT back to "1" again and verify a fresh reader still discovers v3 and all 3 spans!
    store.put(&stateless_current_key(prefix), b"1").unwrap();
    let reader = StatelessS3Reader::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, dir.0.join("cache_r")).with_manifest_poll_ttl_ms(0),
    )
    .unwrap();
    assert_eq!(reader.scan_all().unwrap().len(), 3);
    assert_eq!(
        String::from_utf8(store.get(&stateless_current_key(prefix)).unwrap())
            .unwrap()
            .trim(),
        "3"
    );
}

#[test]
fn stateless_s3_missing_current_still_recovers_highest_manifest() {
    let dir = TempDirGuard::new("missing_current");
    let prefix = "dr-cluster/missing-current";
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    let cfg = StatelessS3Config::new(prefix, dir.0.join("cache_w"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let db = TrajectDb::open(
        DbConfig::new(dir.0.join("db_w")).with_stateless_s3(Arc::clone(&store), cfg),
    )
    .unwrap();
    db.ingest_spans(vec![make_span("s1", 1)]).unwrap();
    db.ingest_spans(vec![make_span("s2", 2)]).unwrap();
    db.ingest_spans(vec![make_span("s3", 3)]).unwrap();
    drop(db);

    // Delete CURRENT to simulate missing pointer after crash before CURRENT write.
    store.delete(&stateless_current_key(prefix)).unwrap();

    let recovered = load_latest_stateless_manifest(store.as_ref(), prefix, 0)
        .unwrap()
        .expect("must recover highest manifest when CURRENT is absent");
    assert_eq!(recovered.version, 3);
    assert_eq!(recovered.segments.len(), 3);
}

#[test]
fn stateless_s3_rollback_pin_fences_oidc_settings_mutations() {
    let dir = TempDirGuard::new("oidc_pin_fence");
    let prefix = "dr-cluster/oidc-pinned";
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    // Write v1..v4 on the stateless prefix.
    let cfg_w = StatelessS3Config::new(prefix, dir.0.join("cache_w"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let db_w = TrajectDb::open(
        DbConfig::new(dir.0.join("db_w")).with_stateless_s3(Arc::clone(&store), cfg_w),
    )
    .unwrap();
    for i in 1..=4 {
        db_w.ingest_spans(vec![make_span(&format!("s{i}"), i)])
            .unwrap();
    }
    drop(db_w);

    let oidc_key = stateless_state_key(prefix, "oidc_settings.bin").unwrap();
    let before = store.get(&oidc_key).ok();

    // Pin the prefix to v4 with ROLLBACK_PIN.
    store.put(&rollback_pin_key(prefix), b"4").unwrap();
    store.put(&stateless_current_key(prefix), b"4").unwrap();

    // Open a stateless TrajectDb on the pinned prefix and attempt to mutate OIDC settings.
    let cfg_p = StatelessS3Config::new(prefix, dir.0.join("cache_p"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let db_p = TrajectDb::open(
        DbConfig::new(dir.0.join("db_p")).with_stateless_s3(Arc::clone(&store), cfg_p),
    )
    .unwrap();
    let oidc_cfg = OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: "customer_org".into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    };
    let err = db_p
        .configure_oidc(oidc_cfg)
        .expect_err("configure_oidc must fail closed when ROLLBACK_PIN is active");
    assert!(
        err.to_string().contains("rollback fence"),
        "expected rollback fence error, got: {err}"
    );
    assert_eq!(
        store.get(&oidc_key).ok(),
        before,
        "stateless_state/oidc_settings.bin must remain unchanged under ROLLBACK_PIN"
    );
}
