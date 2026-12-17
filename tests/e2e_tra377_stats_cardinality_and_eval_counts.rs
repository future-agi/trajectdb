//! TRA-377 Regression & Acceptance Tests:
//! Verifies that `/metrics`, `GET /api/v1/stats` (WITHOUT any rebalance header), and SQL `STATS`
//! stay accurate above 16 span segments, across cold remote segments, and above 8 Eval LSM SSTs
//! (including 524,289 distinct scores + memory + dataset), plus positive controls and cold reopen.
//! Also checks the Eval inventory count when a compaction or publish unlinks a snapshotted
//! `.tsst` before the off-lock count reads it, over published (remote-only) SSTs above 8, and
//! after deletes and re-grades with a warm cache above 8 SSTs.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::eval_lsm::{EvalInventoryCounts, EvalLsmStore};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;
use trajectdb::storage::wal::SyncMode;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra377_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn post_json(db: &TrajectDb, path: &str, body: &str) -> (u16, String) {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let req = HttpRequest {
        method: "POST".into(),
        path: path.into(),
        query: String::new(),
        headers,
        body: body.as_bytes().to_vec(),
    };
    let resp = handle_request(db, &req);
    (resp.status, String::from_utf8_lossy(&resp.body).into_owned())
}

fn get_json(db: &TrajectDb, path: &str) -> (u16, JsonValue) {
    let req = HttpRequest {
        method: "GET".into(),
        path: path.into(),
        query: String::new(),
        headers: HashMap::new(),
        body: Vec::new(),
    };
    let resp = handle_request(db, &req);
    let body = String::from_utf8_lossy(&resp.body).into_owned();
    let v = json::parse(&body).unwrap_or_else(|e| panic!("invalid JSON from {path}: {e} ({body})"));
    (resp.status, v)
}

fn get_metrics_map(db: &TrajectDb) -> HashMap<String, f64> {
    let req = HttpRequest {
        method: "GET".into(),
        path: "/metrics".into(),
        query: String::new(),
        headers: HashMap::new(),
        body: Vec::new(),
    };
    let resp = handle_request(db, &req);
    assert_eq!(resp.status, 200, "/metrics must return 200");
    let text = String::from_utf8_lossy(&resp.body);
    let mut map = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(' ')
            && let Ok(num) = v.trim().parse::<f64>()
        {
            map.insert(k.to_string(), num);
        }
    }
    map
}

fn sql_stats_map(db: &TrajectDb) -> HashMap<String, i64> {
    let qr = db.query("STATS").expect("SQL STATS");
    let mut map = HashMap::new();
    for row in qr.rows {
        if let (Some(JsonValue::String(k)), Some(v)) = (row.first(), row.get(1)) {
            match v {
                JsonValue::Int(n) => {
                    map.insert(k.clone(), *n);
                }
                JsonValue::Float(f) => {
                    map.insert(k.clone(), *f as i64);
                }
                _ => {}
            }
        }
    }
    map
}

fn json_u64(v: &JsonValue, key: &str) -> u64 {
    v.get(key)
        .and_then(|x| x.as_u64())
        .unwrap_or_else(|| panic!("missing/non-u64 field '{key}' in {v:?}"))
}

fn make_span_json(i: usize, start_ns: u64) -> String {
    let tid = format!("{i:032x}");
    let sid = format!("{i:016x}");
    format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"op_{i}","user_id":"u{i}","conversation_id":"c{i}","start_ns":{start_ns},"duration_ns":1000}}"#
    )
}

#[test]
fn test_01_span_cardinality_above_16_segments_and_reopen() {
    let dir = make_temp_dir("part_a_spans");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // Stop background merges for deterministic segment counts.
    let (st, body) = post_json(&db, "/api/v1/query", r#"{"query":"SYSTEM STOP MERGES"}"#);
    assert_eq!(st, 200, "SYSTEM STOP MERGES failed: {body}");

    let base_ns = 1_700_000_000_000_000_000u64;
    for i in 1..=16usize {
        let (s, b) = post_json(&db, "/api/v1/spans", &make_span_json(i, base_ns + i as u64));
        assert!(s == 200 || s == 201, "ingest span {i} failed ({s}): {b}");
        let (fs, fb) = post_json(&db, "/api/v1/admin/flush", "{}");
        assert_eq!(fs, 200, "flush {i} failed: {fb}");
    }

    // Positive control at 16 segments.
    let (s16, stats16) = get_json(&db, "/api/v1/stats");
    assert_eq!(s16, 200);
    assert_eq!(json_u64(&stats16, "columnar_segments"), 16);
    assert_eq!(json_u64(&stats16, "total_spans"), 16);
    assert_eq!(json_u64(&stats16, "total_traces"), 16);
    assert_eq!(json_u64(&stats16, "unique_users"), 16);
    assert_eq!(json_u64(&stats16, "unique_conversations"), 16);
    let m16 = get_metrics_map(&db);
    assert_eq!(m16.get("trajectdb_traces_total"), Some(&16.0));
    assert_eq!(m16.get("trajectdb_users_total"), Some(&16.0));
    assert_eq!(m16.get("trajectdb_conversations_total"), Some(&16.0));

    // Flush 17th segment: MUST stay 17 (never drop to 0!) across /api/v1/stats, /metrics, and SQL STATS.
    let (s, b) = post_json(&db, "/api/v1/spans", &make_span_json(17, base_ns + 17));
    assert!(s == 200 || s == 201, "ingest span 17 failed ({s}): {b}");
    let (fs, fb) = post_json(&db, "/api/v1/admin/flush", "{}");
    assert_eq!(fs, 200, "flush 17 failed: {fb}");

    let (s17, stats17) = get_json(&db, "/api/v1/stats");
    assert_eq!(s17, 200);
    assert_eq!(json_u64(&stats17, "columnar_segments"), 17);
    assert_eq!(json_u64(&stats17, "total_spans"), 17);
    assert_eq!(json_u64(&stats17, "total_traces"), 17);
    assert_eq!(json_u64(&stats17, "unique_users"), 17);
    assert_eq!(json_u64(&stats17, "unique_conversations"), 17);

    let m17 = get_metrics_map(&db);
    assert_eq!(m17.get("trajectdb_columnar_segments"), Some(&17.0));
    assert_eq!(m17.get("trajectdb_spans_total"), Some(&17.0));
    assert_eq!(m17.get("trajectdb_traces_total"), Some(&17.0));
    assert_eq!(m17.get("trajectdb_users_total"), Some(&17.0));
    assert_eq!(m17.get("trajectdb_conversations_total"), Some(&17.0));

    let sql17 = sql_stats_map(&db);
    assert_eq!(sql17.get("total_traces"), Some(&17));
    assert_eq!(sql17.get("unique_users"), Some(&17));
    assert_eq!(sql17.get("unique_conversations"), Some(&17));

    // Flush up to 40 single-span segments: all 3 outputs must report 40.
    for i in 18..=40usize {
        let (s, b) = post_json(&db, "/api/v1/spans", &make_span_json(i, base_ns + i as u64));
        assert!(s == 200 || s == 201, "ingest span {i} failed ({s}): {b}");
        let (fs, fb) = post_json(&db, "/api/v1/admin/flush", "{}");
        assert_eq!(fs, 200, "flush {i} failed: {fb}");
    }

    let (_, stats40) = get_json(&db, "/api/v1/stats");
    assert_eq!(json_u64(&stats40, "columnar_segments"), 40);
    assert_eq!(json_u64(&stats40, "total_spans"), 40);
    assert_eq!(json_u64(&stats40, "total_traces"), 40);
    assert_eq!(json_u64(&stats40, "unique_users"), 40);
    assert_eq!(json_u64(&stats40, "unique_conversations"), 40);

    let m40 = get_metrics_map(&db);
    assert_eq!(m40.get("trajectdb_traces_total"), Some(&40.0));
    assert_eq!(m40.get("trajectdb_users_total"), Some(&40.0));
    assert_eq!(m40.get("trajectdb_conversations_total"), Some(&40.0));

    let sql40 = sql_stats_map(&db);
    assert_eq!(sql40.get("total_traces"), Some(&40));
    assert_eq!(sql40.get("unique_users"), Some(&40));
    assert_eq!(sql40.get("unique_conversations"), Some(&40));

    // Reopen from disk (cold cardinality cache) and verify counts remain 40 across all 3 surfaces.
    drop(db);
    let reopened = TrajectDb::open(DbConfig::new(&dir)).expect("reopen db");
    let (_, rstats) = get_json(&reopened, "/api/v1/stats");
    assert_eq!(json_u64(&rstats, "columnar_segments"), 40);
    assert_eq!(json_u64(&rstats, "total_traces"), 40);
    assert_eq!(json_u64(&rstats, "unique_users"), 40);
    assert_eq!(json_u64(&rstats, "unique_conversations"), 40);
    let rm = get_metrics_map(&reopened);
    assert_eq!(rm.get("trajectdb_traces_total"), Some(&40.0));
    assert_eq!(rm.get("trajectdb_users_total"), Some(&40.0));
    assert_eq!(rm.get("trajectdb_conversations_total"), Some(&40.0));

    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_02_cold_remote_segment_preserves_cardinality() {
    let dir = make_temp_dir("cold_tier");
    let cold_dir = dir.join("cold_s3");
    let cold_store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(&cold_dir).expect("cold store"));

    let mut cfg = DbConfig::new(dir.join("db"));
    cfg.cold_store = Some(cold_store.clone());
    let db = TrajectDb::open(cfg).expect("open db");

    // 1 old segment (1h old -> offloaded to cold) + 2 recent hot segments.
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let old_ns = now_ns - 3_600_000_000_000u64;
    for (i, ts) in [(1usize, old_ns), (2, now_ns - 2_000), (3, now_ns - 1_000)] {
        let (s, b) = post_json(&db, "/api/v1/spans", &make_span_json(i, ts));
        assert!(s == 200 || s == 201, "ingest span {i} ({s}): {b}");
        let (fs, fb) = post_json(&db, "/api/v1/admin/flush", "{}");
        assert_eq!(fs, 200, "flush {i}: {fb}");
    }

    db.set_retention_policy(RetentionPolicy {
        cold_after_secs: Some(60),
        tape_after_secs: None,
        expire_after_secs: None,
        ..Default::default()
    })
    .expect("set_retention_policy");
    let _report = db
        .apply_retention(None, None, Some(now_ns))
        .expect("apply_retention");

    // Verify at least one local .tseg was actually removed and moved to cold tier.
    let seg_dir = dir.join("db").join("segments");
    let local_tseg_files = std::fs::read_dir(&seg_dir)
        .expect("read segments dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "tseg"))
        .count();
    assert!(
        local_tseg_files <= 2,
        "expected <=2 local .tseg files after offloading 1 of 3 segments to cold tier, found {local_tseg_files}"
    );

    let (_, st) = get_json(&db, "/api/v1/stats");
    assert!(
        json_u64(&st, "cold_segments_count") >= 1,
        "expected >=1 cold segment in stats, got {st:?}"
    );
    assert_eq!(json_u64(&st, "total_spans"), 3);
    assert_eq!(json_u64(&st, "total_traces"), 3);
    assert_eq!(json_u64(&st, "unique_users"), 3);
    assert_eq!(json_u64(&st, "unique_conversations"), 3);

    let m = get_metrics_map(&db);
    assert_eq!(m.get("trajectdb_traces_total"), Some(&3.0));
    assert_eq!(m.get("trajectdb_users_total"), Some(&3.0));
    assert_eq!(m.get("trajectdb_conversations_total"), Some(&3.0));

    let sql = sql_stats_map(&db);
    assert_eq!(sql.get("total_traces"), Some(&3));
    assert_eq!(sql.get("unique_users"), Some(&3));
    assert_eq!(sql.get("unique_conversations"), Some(&3));

    // Reopen with cold store attached and confirm cold-opened segment still counts!
    drop(db);
    let mut rcfg = DbConfig::new(dir.join("db"));
    rcfg.cold_store = Some(cold_store);
    let reopened = TrajectDb::open(rcfg).expect("reopen cold db");
    let (_, rst) = get_json(&reopened, "/api/v1/stats");
    assert_eq!(json_u64(&rst, "total_spans"), 3);
    assert_eq!(json_u64(&rst, "total_traces"), 3);
    assert_eq!(json_u64(&rst, "unique_users"), 3);
    assert_eq!(json_u64(&rst, "unique_conversations"), 3);

    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

fn build_score(i: usize, base_ns: u64) -> EvalScore {
    let tid = TraceId::from_hex(&format!("{:032x}", (i % 1024) + 1)).unwrap();
    EvalScore {
        score_id: format!("sc_{i:07}"),
        trace_id: tid,
        span_id: Some(SpanId::from_hex(&format!("{:016x}", i + 1)).unwrap()),
        name: "accuracy".to_string(),
        value_num: Some(0.95),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: "v1".to_string(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: base_ns + i as u64,
        version_ns: base_ns + i as u64,
    }
}

#[test]
fn test_03_eval_counts_above_8_ssts_and_positive_control() {
    // Positive control: 100,000 scores -> <= 8 SSTs -> eval_scores_count == 100,000.
    let dir_ctrl = make_temp_dir("part_b_ctrl");
    let mut cfg_ctrl = DbConfig::new(&dir_ctrl);
    cfg_ctrl.wal_sync_mode = SyncMode::Buffered;
    cfg_ctrl.eval_lsm_flush_bytes = 32 * 1024 * 1024;
    let db_ctrl = TrajectDb::open(cfg_ctrl).expect("open ctrl db");
    let base_ns = 1_700_000_000_000_000_000u64;
    for chunk_start in (0..100_000usize).step_by(10_000) {
        let batch: Vec<EvalScore> = (chunk_start..chunk_start + 10_000)
            .map(|i| build_score(i, base_ns))
            .collect();
        db_ctrl.put_scores(batch).expect("put ctrl batch");
    }
    let (cs, cb) = post_json(&db_ctrl, "/api/v1/admin/compact", "{}");
    assert_eq!(cs, 200, "compact ctrl: {cb}");
    let (_, st_ctrl) = get_json(&db_ctrl, "/api/v1/stats");
    assert!(
        json_u64(&st_ctrl, "eval_lsm_ssts") <= 8,
        "positive control expected <=8 SSTs, got {}",
        json_u64(&st_ctrl, "eval_lsm_ssts")
    );
    assert_eq!(json_u64(&st_ctrl, "eval_scores_count"), 100_000);
    drop(db_ctrl);
    let _ = std::fs::remove_dir_all(&dir_ctrl);

    // Part B: 524,289 distinct scores + 1 memory + 1 dataset -> >= 9 Eval SSTs!
    let dir = make_temp_dir("part_b_gt8_ssts");
    let mut cfg = DbConfig::new(&dir);
    cfg.wal_sync_mode = SyncMode::Buffered;
    cfg.eval_lsm_flush_bytes = 32 * 1024 * 1024;
    let db = TrajectDb::open(cfg).expect("open part B db");
    const TOTAL_SCORES: usize = 524_289;
    let mut start = 0usize;
    while start < TOTAL_SCORES {
        let end = (start + 10_000).min(TOTAL_SCORES);
        let batch: Vec<EvalScore> = (start..end).map(|i| build_score(i, base_ns)).collect();
        db.put_scores(batch).expect("put score batch");
        start = end;
    }

    // Add 1 memory and 1 dataset via HTTP routes.
    let (ms, mb) = post_json(
        &db,
        "/api/v1/memories",
        r#"{"memory_id":"mem_tra377","user_id":"u1","agent_name":"a1","kind":"semantic","content":"remember this"}"#,
    );
    assert!(ms == 200 || ms == 201, "post memory failed ({ms}): {mb}");
    let (ds, db_body) = post_json(
        &db,
        "/api/v1/datasets",
        r#"{"name":"ds_tra377","version":1,"description":"tra377 dataset","items":[]}"#,
    );
    assert!(ds == 200 || ds == 201, "post dataset failed ({ds}): {db_body}");

    let (cs, cb) = post_json(&db, "/api/v1/admin/compact", "{}");
    assert_eq!(cs, 200, "compact part B failed: {cb}");

    // Check /api/v1/stats (no rebalance header!), /metrics, and SQL STATS.
    let (s, st) = get_json(&db, "/api/v1/stats");
    assert_eq!(s, 200);
    let ssts = json_u64(&st, "eval_lsm_ssts");
    assert!(
        ssts >= 9,
        "Part B requires >=9 Eval SSTs after compacting 524,289 scores, got {ssts}"
    );
    assert_eq!(json_u64(&st, "eval_scores_count"), TOTAL_SCORES as u64);
    assert_eq!(json_u64(&st, "memories_count"), 1);
    assert_eq!(json_u64(&st, "datasets_count"), 1);

    let m = get_metrics_map(&db);
    assert_eq!(
        m.get("trajectdb_eval_scores_total"),
        Some(&(TOTAL_SCORES as f64))
    );
    assert_eq!(m.get("trajectdb_memories_total"), Some(&1.0));

    let sql = sql_stats_map(&db);
    assert_eq!(sql.get("eval_scores_count"), Some(&(TOTAL_SCORES as i64)));
    assert_eq!(sql.get("memories_count"), Some(&1));
    assert_eq!(sql.get("datasets_count"), Some(&1));

    // Reopen from disk (cold inventory_cache miss across >=9 SSTs) -> streaming K-way count off-lock!
    drop(db);
    let reopened = TrajectDb::open(DbConfig::new(&dir)).expect("reopen part B db");
    let (_, rst) = get_json(&reopened, "/api/v1/stats");
    assert!(json_u64(&rst, "eval_lsm_ssts") >= 9);
    assert_eq!(json_u64(&rst, "eval_scores_count"), TOTAL_SCORES as u64);
    assert_eq!(json_u64(&rst, "memories_count"), 1);
    assert_eq!(json_u64(&rst, "datasets_count"), 1);
    let rm = get_metrics_map(&reopened);
    assert_eq!(
        rm.get("trajectdb_eval_scores_total"),
        Some(&(TOTAL_SCORES as f64))
    );
    assert_eq!(rm.get("trajectdb_memories_total"), Some(&1.0));

    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Write `n` new scores and flush them into one new local L0 `.tsst`.
fn flush_l0_scores(store: &mut EvalLsmStore, next: &mut usize, n: usize, base_ns: u64) {
    for _ in 0..n {
        store
            .put_score(&build_score(*next, base_ns))
            .expect("put score");
        *next += 1;
    }
    assert!(
        store.flush().expect("flush Eval memtable"),
        "flush must write an L0 .tsst"
    );
}

/// Upload every local `.tsst` and mark it published, which unlinks the local file.
fn publish_local_ssts(store: &mut EvalLsmStore, remote: &Arc<dyn ObjectStore>) -> usize {
    let uploaded = store
        .upload_local_ssts_to_object_store(remote, "tra377")
        .expect("upload local Eval SSTs");
    store
        .mark_ssts_published(&uploaded, Arc::clone(remote))
        .expect("publish Eval SSTs");
    uploaded.len()
}

fn local_tsst_files(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .expect("read Eval dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "tsst"))
        .count()
}

/// Full recount over every SST and the memtable, bypassing the cache.
fn full_eval_recount(store: &EvalLsmStore) -> EvalInventoryCounts {
    store
        .snapshot_for_inventory_counts()
        .compute_and_cache()
        .expect("full Eval inventory recount")
}

/// What `stats()` publishes: the cached counts when current, else a full recount.
fn published_eval_counts(store: &EvalLsmStore) -> EvalInventoryCounts {
    store
        .cached_inventory_counts()
        .unwrap_or_else(|| full_eval_recount(store))
}

#[test]
fn test_04_eval_counts_survive_compaction_and_publish_above_8_ssts() {
    let dir = make_temp_dir("eval_unlink_race");
    let eval_dir = dir.join("eval");
    let remote: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(dir.join("s3")).expect("remote store"));
    let mut store = EvalLsmStore::open(&eval_dir, 1 << 20).expect("open Eval store");
    let base_ns = 1_700_000_000_000_000_000u64;
    let mut next = 0usize;

    // Nine published (remote-only) SSTs. Auto-compaction counts local L0 files only.
    for _ in 0..3 {
        for _ in 0..3 {
            flush_l0_scores(&mut store, &mut next, 20, base_ns);
        }
        assert_eq!(publish_local_ssts(&mut store, &remote), 3);
    }
    assert_eq!(store.sst_count(), 9);
    assert_eq!(local_tsst_files(&eval_dir), 0);

    // Three more local L0 files: 12 SSTs holding 240 scores.
    for _ in 0..3 {
        flush_l0_scores(&mut store, &mut next, 20, base_ns);
    }
    assert_eq!(store.sst_count(), 12);
    assert_eq!(local_tsst_files(&eval_dir), 3);

    // A scrape takes its snapshot under the lock. A compaction then unlinks the three L0
    // files before the off-lock count reads them.
    let snap = store.snapshot_for_inventory_counts();
    assert_eq!(store.compact().expect("compact local L0"), 3);
    assert_eq!(
        local_tsst_files(&eval_dir),
        1,
        "compaction must unlink the retired L0 files"
    );
    let counts = snap
        .compute_and_cache()
        .expect("a compaction that unlinks snapshotted SSTs must not fail the count");
    assert_eq!(counts.scores, 240);

    // The same race with a publish, which unlinks the local L1 file.
    assert_eq!(store.sst_count(), 10);
    let snap = store.snapshot_for_inventory_counts();
    assert_eq!(publish_local_ssts(&mut store, &remote), 1);
    assert_eq!(local_tsst_files(&eval_dir), 0);
    let counts = snap
        .compute_and_cache()
        .expect("a publish that unlinks a snapshotted SST must not fail the count");
    assert_eq!(counts.scores, 240);

    // Ten remote-only SSTs: a full recount reads every block through the object store.
    assert_eq!(store.sst_count(), 10);
    let counts = full_eval_recount(&store);
    assert_eq!(counts.scores, 240);
    assert_eq!(
        store.cached_inventory_counts(),
        Some(counts),
        "a current recount must warm the cache"
    );

    // Warm cache above 8 SSTs: a delete or re-grade of a key that lives in an SST clears
    // the cache, and the next scrape recounts.
    let victim = build_score(5, base_ns);
    store
        .delete_score(&victim.lsm_key(), base_ns + 1_000_000_000)
        .expect("delete SST-resident score");
    assert!(
        store.cached_inventory_counts().is_none(),
        "deleting an SST-resident key must clear the cache"
    );
    assert_eq!(published_eval_counts(&store).scores, 239);

    let mut regrade = build_score(6, base_ns);
    regrade.version_ns = base_ns + 2_000_000_000;
    regrade.value_num = Some(0.25);
    store
        .put_score(&regrade)
        .expect("re-grade SST-resident score");
    assert!(
        store.cached_inventory_counts().is_none(),
        "re-grading an SST-resident key must clear the cache"
    );
    assert_eq!(published_eval_counts(&store).scores, 239);
    assert_eq!(
        store.cached_inventory_counts().map(|c| c.scores),
        Some(239)
    );

    // A key above every SST's key range updates the warm cache in place.
    let fresh = build_score(1000, base_ns);
    store.put_score(&fresh).expect("put new score");
    assert_eq!(
        store.cached_inventory_counts().map(|c| c.scores),
        Some(240)
    );
    assert_eq!(full_eval_recount(&store).scores, 240);
    store
        .delete_score(&fresh.lsm_key(), base_ns + 3_000_000_000)
        .expect("delete new score");
    assert_eq!(
        store.cached_inventory_counts().map(|c| c.scores),
        Some(239)
    );
    assert_eq!(published_eval_counts(&store), full_eval_recount(&store));
    assert_eq!(full_eval_recount(&store).scores, 239);

    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
