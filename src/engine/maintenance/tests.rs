use super::*;
use std::sync::{LazyLock, mpsc};
use std::time::Duration;

type Hook = (mpsc::Sender<()>, mpsc::Receiver<()>);
static HOOKS: LazyLock<Mutex<HashMap<(u64, &'static str), Hook>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) fn pause(id: u64, phase: &'static str) {
    let hook = HOOKS.lock().unwrap().remove(&(id, phase));
    if let Some((entered, release)) = hook {
        entered.send(()).unwrap();
        release.recv_timeout(Duration::from_secs(30)).unwrap();
    }
}

pub(in crate::engine) fn hook(db: &TrajectDb, phase: &'static str) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (entered, wait) = mpsc::channel();
    let (release, hold) = mpsc::channel();
    HOOKS
        .lock()
        .unwrap()
        .insert((db.instance_id, phase), (entered, hold));
    (wait, release)
}

fn span(id: u64, version: i64, name: &str) -> Span {
    Span {
        trace_id: TraceId((id as u128).to_be_bytes()),
        span_id: SpanId(id.to_be_bytes()),
        start_ns: id + 1,
        end_ns: id + 2,
        attributes: [
            ("_version".into(), JsonValue::Int(version)),
            ("tenant_id".into(), JsonValue::String("lab".into())),
        ]
        .into(),
        name: name.into(),
        ..Span::default()
    }
}
fn seed() -> (PathBuf, TrajectDb) {
    let dir = std::env::temp_dir().join(format!("tra285-{}", TraceId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.span_memtable_flush_rows = 8;
    let db = TrajectDb::open(cfg).unwrap();
    let mut tombstone = span(2, 2, "deleted");
    tombstone
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    for rows in [
        vec![
            span(1, 1, "older"),
            span(2, 1, "hidden"),
            span(3, 1, "victim"),
        ],
        vec![span(1, 2, "winner"), span(4, 1, "four")],
        vec![tombstone, span(5, 1, "five"), span(6, 1, "six")],
    ] {
        db.ingest_spans(rows).unwrap();
        db.flush().unwrap();
    }
    assert!(dir.join("lww_unreconciled").exists());
    assert_eq!(count(&db), 5);
    assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 3);
    (dir, db)
}
fn count(db: &TrajectDb) -> i64 {
    db.query("SELECT count() FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap()
}

fn verify(db: &TrajectDb) {
    assert_eq!(count(db), 5);
    let rows = db.query("SELECT name FROM spans").unwrap().rows;
    let mut names = rows
        .iter()
        .map(|r| r[0].as_str().unwrap())
        .collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(names, ["five", "four", "new", "six", "winner"]);
}

// VACUUM swaps in the full-text index it rebuilt. That index must hold the
// span ingested during the hold and must not hold the span deleted during it.
fn verify_rebuilt_fulltext(db: &TrajectDb) {
    let inner = db.inner.read().unwrap();
    let indexes = inner.indexes.read().unwrap();
    assert_eq!(
        indexes.fulltext.matching_docs("new"),
        [(TraceId(7u128.to_be_bytes()), SpanId(7u64.to_be_bytes()))]
    );
    assert!(indexes.fulltext.matching_docs("victim").is_empty());
}

// In-process HTTP/1.1 client: one request, `Connection: close`, no external tool.
fn http_post(addr: &str, path: &str) -> (u16, String) {
    let mut conn = std::net::TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    std::io::Write::write_all(&mut conn, request.as_bytes()).unwrap();
    let mut raw = String::new();
    std::io::Read::read_to_string(&mut conn, &mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, body.to_owned())
}

fn paused_pass(action: &'static str, phase: &'static str) {
    let (dir, db) = seed();
    let (entered, release) = hook(&db, phase);
    let a = db.clone();
    let worker = std::thread::spawn(move || match action {
        "sql" => {
            let result = a.query("OPTIMIZE TABLE spans").unwrap();
            assert!(result.rows[0][2].as_i64().unwrap() > 0);
        }
        "vacuum" => {
            let result = a.vacuum().unwrap();
            assert!(result.get("segments_compacted").unwrap().as_i64().unwrap() > 0);
            assert_eq!(result.get("indexes_rebuilt").unwrap().as_bool(), Some(true));
        }
        "http" => {
            let srv = crate::server::http::spawn_server(a, "127.0.0.1:0", 4).unwrap();
            let (status, body) = http_post(&srv.addr, "/api/v1/admin/compact");
            srv.stop();
            assert_eq!(status, 200, "{body}");
            let parsed = crate::codec::json::parse(&body).unwrap();
            assert!(parsed.get("segments_compacted").unwrap().as_i64().unwrap() > 0);
        }
        _ => unreachable!(),
    });
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    let b = db.clone();
    let (done, wait) = mpsc::channel();
    let foreground = std::thread::spawn(move || {
        b.ingest_spans(vec![span(7, 3, "new")]).unwrap();
        b.query("SELECT 1").unwrap();
        assert_eq!(count(&b), 6);
        b.query("DELETE FROM spans WHERE span_id = '0000000000000003'")
            .unwrap();
        assert_eq!(count(&b), 5);
        done.send(()).unwrap();
    });
    let completed = wait.recv_timeout(Duration::from_secs(5));
    release.send(()).unwrap();
    foreground.join().unwrap();
    worker.join().unwrap();
    completed.expect("foreground ingest, reads and .tdv delete must finish before release");
    assert!(dir.join("lww_unreconciled").exists());
    if action == "vacuum" {
        verify_rebuilt_fulltext(&db);
    }
    verify(&db);
    db.flush().unwrap();
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    verify(&db);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn optimize_allows_concurrent_changes() {
    paused_pass("sql", "merge");
}
#[test]
fn http_allows_concurrent_changes() {
    paused_pass("http", "merge");
}
#[test]
fn vacuum_allows_concurrent_changes() {
    paused_pass("vacuum", "merge");
}
#[test]
fn vacuum_index_retries() {
    paused_pass("vacuum", "index");
}

// VACUUM's Merkle reclaim scans every payload root. Hold it after its rows
// are captured: ingest and reads must not wait, and the shared payload of a
// surviving eval row must outlive the repack.
#[test]
fn vacuum_reclaim_scan_allows_concurrent_changes() {
    let dir = std::env::temp_dir().join(format!("tra285-reclaim-{}", TraceId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let asset = |user: &str| {
        crate::multimodal::MediaAsset::from_json(
            &crate::codec::json::parse(&format!(r#"{{"user_id":"{user}"}}"#)).unwrap(),
        )
        .unwrap()
    };
    let erased = db.put_media_blob(b"alice only", asset("alice")).unwrap().blob_hash;
    let shared = db.put_media_blob(b"alice and bob", asset("alice")).unwrap().blob_hash;
    assert_eq!(db.put_media_blob(b"alice and bob", asset("bob")).unwrap().blob_hash, shared);
    db.ingest_spans(vec![span(1, 1, "before")]).unwrap();
    db.delete_user_data("alice").unwrap();
    assert!(dir.join("chunks/purge.pending").exists());

    let (entered, release) = hook(&db, "reclaim");
    let a = db.clone();
    let worker = std::thread::spawn(move || a.vacuum().unwrap());
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    let b = db.clone();
    let (done, wait) = mpsc::channel();
    let foreground = std::thread::spawn(move || {
        b.ingest_spans(vec![span(2, 1, "during")]).unwrap();
        b.query("SELECT 1").unwrap();
        assert_eq!(count(&b), 2);
        // VACUUM flushed span 1 into a segment before the reclaim captured it.
        b.query("DELETE FROM spans WHERE span_id = '0000000000000001'")
            .unwrap();
        assert_eq!(count(&b), 1);
        done.send(()).unwrap();
    });
    let completed = wait.recv_timeout(Duration::from_secs(5));
    release.send(()).unwrap();
    foreground.join().unwrap();
    let report = worker.join().unwrap();
    completed.expect("ingest, reads and DELETE must finish while the reclaim scan is held");
    assert_eq!(
        report.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let check = |db: &TrajectDb| {
        assert_eq!(count(db), 1);
        let rows = db.query("SELECT name FROM spans").unwrap().rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0].as_str(), Some("during"));
        assert_eq!(db.get_media_blob(shared).unwrap(), b"alice and bob");
        assert!(db.get_media_blob(erased).is_err());
    };
    check(&db);
    drop(db);
    let db = TrajectDb::open(cfg).unwrap();
    check(&db);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pins_and_partial_tombstones() {
    let (dir, db) = seed();
    let (entered, release) = hook(&db, "merge");
    let a = db.clone();
    let worker = std::thread::spawn(move || a.compact().unwrap());
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    db.create_branch("snapshot", None, "lab", "hold").unwrap();
    release.send(()).unwrap();
    assert_eq!(worker.join().unwrap().0, 0);
    assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 3);
    let mut del = span(1, 3, "delete winner");
    del.attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    db.ingest_spans(vec![del]).unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![span(8, 2, "other")]).unwrap();
    assert_eq!(db.compact().unwrap().0, 2);
    assert!(dir.join("lww_unreconciled").exists());
    assert_eq!(count(&db), 5);
    assert!(
        db.query("SELECT name FROM spans WHERE span_id='0000000000000001'")
            .unwrap()
            .rows
            .is_empty()
    );
    db.drop_branch("snapshot", "lab").unwrap();
    assert_eq!(db.compact().unwrap().0, 4);
    assert!(!dir.join("lww_unreconciled").exists());
    assert_eq!(count(&db), 5);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

fn score(id: u64) -> EvalScore {
    EvalScore {
        score_id: format!("s{id}"),
        trace_id: TraceId((id as u128).to_be_bytes()),
        span_id: None,
        name: "reward".into(),
        value_num: Some(id as f64),
        value_bool: None,
        value_cat: None,
        source: crate::ScoreSource::UnitTest,
        evaluator_version: "1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: id,
        version_ns: id,
    }
}

fn score_count(db: &TrajectDb) -> usize {
    db.inner
        .read()
        .unwrap()
        .eval_lsm
        .all_scores()
        .unwrap()
        .len()
}

// Hold every attempt of a routine pass at `phase` and change its inputs with
// `conflict(attempt)` before releasing it. The pass must give up with an error.
fn hold_every_attempt(
    db: &TrajectDb,
    phase: &'static str,
    conflict: impl Fn(usize),
) -> DbError {
    let mut held = Some(hook(db, phase));
    let a = db.clone();
    let worker = std::thread::spawn(move || a.compact());
    for attempt in 0..MAX_ATTEMPTS {
        let (entered, release) = held.take().unwrap();
        entered.recv_timeout(Duration::from_secs(10)).unwrap();
        conflict(attempt);
        // Arm the next attempt before this one resumes. The last attempt
        // leaves no hook behind, so later passes on this store do not wait.
        if attempt + 1 < MAX_ATTEMPTS {
            held = Some(hook(db, phase));
        }
        release.send(()).unwrap();
    }
    worker
        .join()
        .unwrap()
        .expect_err("a pass whose inputs change on every attempt must give up")
}

#[test]
fn eval_snapshot_retries_new_flush() {
    let (dir, db) = seed();
    for id in 1..=2 {
        db.put_score(score(id)).unwrap();
        db.flush().unwrap();
    }
    let (entered, release) = hook(&db, "eval");
    let a = db.clone();
    let worker = std::thread::spawn(move || a.compact().unwrap());
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    db.put_score(score(3)).unwrap();
    db.flush().unwrap();
    release.send(()).unwrap();
    assert!(worker.join().unwrap().1 >= 2);
    assert_eq!(
        db.inner
            .read()
            .unwrap()
            .eval_lsm
            .all_scores()
            .unwrap()
            .len(),
        3
    );
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    assert_eq!(
        db.inner
            .read()
            .unwrap()
            .eval_lsm
            .all_scores()
            .unwrap()
            .len(),
        3
    );
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

// A `.tdv` delete during every hot merge attempt replaces an input. compact()
// must give up after MAX_ATTEMPTS without publishing a merge, keep every
// delete, discard the staged outputs and leave the store usable.
#[test]
fn hot_merge_retry_exhaustion_errors_and_keeps_deletes() {
    let (dir, db) = seed();
    // Spans 3, 4, 5 and 6 sit in the first, second and third input segments.
    let err = hold_every_attempt(&db, "merge", |attempt| {
        let id = 3 + attempt as u64;
        db.query(&format!("DELETE FROM spans WHERE span_id = '{id:016x}'"))
            .unwrap();
    });
    assert!(
        err.to_string().contains("compaction inputs kept changing"),
        "{err}"
    );
    assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 3);
    assert_eq!(count(&db), 1);
    let segments = dir.join("segments");
    let live: HashSet<String> = fs::read_to_string(segments.join("MANIFEST"))
        .unwrap()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("seg="))
        .map(str::to_owned)
        .collect();
    for entry in fs::read_dir(&segments).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".tseg") || live.contains(&name),
            "staged output {name} outlived the aborted merge"
        );
    }
    // Nothing waits any more, so the next routine pass publishes.
    assert!(db.compact().unwrap().0 > 0);
    assert_eq!(count(&db), 1);
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    assert_eq!(count(&db), 1);
    let rows = db.query("SELECT name FROM spans").unwrap().rows;
    assert_eq!(rows[0][0].as_str(), Some("winner"));
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

// A score write during every eval merge attempt leaves the eval memtable
// non-empty, and each retry flushes it into a new L0 SST. compact() must give
// up after MAX_ATTEMPTS without publishing, lose no score and leave the store
// usable. No flush here passes the 4-table L0 auto-compaction trigger, so
// every attempt has a plan to hold.
#[test]
fn eval_merge_retry_exhaustion_errors_and_keeps_scores() {
    let dir = std::env::temp_dir().join(format!("tra285-eval-{}", TraceId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg.clone()).unwrap();
    for id in 1..=2 {
        db.put_score(score(id)).unwrap();
        db.flush().unwrap();
    }
    let err = hold_every_attempt(&db, "eval", |attempt| {
        db.put_score(score(3 + attempt as u64)).unwrap();
    });
    assert!(
        err.to_string().contains("evaluation SSTs kept changing"),
        "{err}"
    );
    let total = 2 + MAX_ATTEMPTS;
    assert_eq!(score_count(&db), total);
    assert!(db.compact().unwrap().1 > 0);
    assert_eq!(score_count(&db), total);
    drop(db);
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(score_count(&db), total);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

thread_local! {
    static FLUSH_PROBE: std::cell::Cell<Option<mpsc::Sender<bool>>> = const { std::cell::Cell::new(None) };
}

// Called immediately before the TDE read. Only the instrumented flush has a
// probe, and the sole competing publisher is paused before taking the mutex.
// Abort a reversed acquisition instead of permanently deadlocking a test.
pub(super) fn observe_rollup_read(db: &TrajectDb) -> Result<()> {
    if let Some(observed) = FLUSH_PROBE.take() {
        let free = db.s3_publish_lock.try_lock().is_ok();
        observed.send(free).unwrap();
        if !free {
            return Err(DbError::Storage(
                "flush holds publication while requesting TDE".into(),
            ));
        }
    }
    Ok(())
}

fn rotate_during_rollup_flush(phase: &'static str) {
    use crate::storage::object_store::InMemoryObjectStore;
    use std::sync::TryLockError;
    const WAIT: Duration = Duration::from_secs(15);
    let dir = std::env::temp_dir().join(format!("tra285-rotate-{}", SpanId::new_random().to_hex()));
    let keys = KeyRing::new(1, [41; 32]);
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(keys.clone());
    cfg.auto_sketch_embeddings = false;
    if phase == "eval" {
        // Exercise the ordinary object-store-primary path without any network I/O.
        cfg.cold_store = Some(Arc::new(InMemoryObjectStore::new()));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "test".into();
    }
    if phase == "auto_eval" {
        cfg.auto_tenant_compaction =
            AutoTenantCompactorConfig::default().with_check_interval(Duration::from_secs(120));
    }
    let db = TrajectDb::open(cfg.clone()).unwrap();
    db.query("CREATE ROLLUP VIEW models BUCKET 60s GROUP BY model METRICS COUNT")
        .unwrap();
    for i in 1u64..=2 {
        db.ingest_spans(vec![Span {
            trace_id: TraceId((i as u128).to_be_bytes()),
            span_id: SpanId(i.to_be_bytes()),
            model: "sample".into(),
            name: "step".into(),
            start_ns: 1_760_000_040_000_001_000 + i,
            end_ns: 1_760_000_040_000_002_000 + i,
            ..Span::default()
        }])
        .unwrap();
        if phase == "merge" {
            db.flush().unwrap();
        }
    }
    let score = EvalScore::from_json(
        &crate::codec::json::parse(r#"{"trace_id":"run","name":"result","value_num":0.75}"#)
            .unwrap(),
    )
    .unwrap();
    db.put_score(score).unwrap();
    if phase == "auto_eval" {
        db.flush().unwrap();
    }

    let (entered, release) = hook(&db, phase);
    let worker = db.clone();
    let maintenance = std::thread::spawn(move || match phase {
        "merge" => worker.merge_hot_segments().unwrap(),
        "eval" => worker.compact_eval_lsm().unwrap(),
        "auto_eval" => {
            assert!(worker.trigger_auto_tenant_compaction_and_wait(WAIT));
            worker
                .auto_tenant_compactor_stats()
                .unwrap()
                .score_ssts_upgraded as usize
        }
        _ => unreachable!(),
    });
    entered.recv_timeout(WAIT).unwrap();
    assert!(matches!(
        db.tde_transition_lock.try_write(),
        Err(TryLockError::WouldBlock)
    ));
    assert!(db.s3_publish_lock.try_lock().is_ok());

    // Queue a real rotation behind the merge's TDE read. RwLock writer
    // preference is platform dependent, so check lock order independently.
    let rotate = db.clone();
    let (attempting, started) = mpsc::channel();
    let rotation = std::thread::spawn(move || {
        assert!(matches!(
            rotate.tde_transition_lock.try_write(),
            Err(TryLockError::WouldBlock)
        ));
        attempting.send(()).unwrap();
        rotate.rotate_encryption_key(2, [73; 32]).unwrap();
    });
    started.recv_timeout(WAIT).unwrap();
    let until = Instant::now() + Duration::from_secs(1);
    while db.tde_transition_lock.try_read().is_ok() && Instant::now() < until {
        std::thread::yield_now();
    }
    let blocks_readers = matches!(
        db.tde_transition_lock.try_read(),
        Err(TryLockError::WouldBlock)
    );
    let (probe, observed) = mpsc::channel();
    let flush_db = db.clone();
    let flush = std::thread::spawn(move || {
        FLUSH_PROBE.set(Some(probe));
        flush_db.flush()
    });
    let free = observed.recv_timeout(WAIT);
    release.send(()).unwrap();
    let merged = maintenance.join().unwrap();
    rotation.join().unwrap();
    let result = flush.join().unwrap();
    eprintln!(
        "phase={phase} writer_blocks_readers={blocks_readers} publication_free={free:?} flush={result:?}"
    );
    assert!(merged > 0);
    assert_eq!(keys.active_kid().unwrap(), 2);
    assert!(free.unwrap());
    result.unwrap();
    drop(db);
    let reopened = TrajectDb::open(cfg).unwrap();
    assert_eq!(count(&reopened), 2);
    let rows = reopened
        .query("SELECT count FROM rollup('models')")
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0].as_u64(), Some(2));
    assert_eq!(
        reopened.query("SELECT count(*) FROM scores").unwrap().rows[0][0].as_u64(),
        Some(1)
    );
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rollup_lock_hot_merge() {
    rotate_during_rollup_flush("merge");
}

#[test]
fn rollup_lock_eval_merge() {
    rotate_during_rollup_flush("eval");
}

#[test]
fn rollup_lock_auto_upgrade() {
    rotate_during_rollup_flush("auto_eval");
}

#[test]
fn rollup_lock_no_views() {
    let dir = std::env::temp_dir().join(format!("tra285-empty-{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open_path(&dir).unwrap();
    db.ingest_spans(vec![span(1, 1, "control")]).unwrap();
    let transition = db.tde_transition_lock.write().unwrap();
    let worker = db.clone();
    let (done, wait) = mpsc::channel();
    let flush = std::thread::spawn(move || {
        let _ = done.send(worker.flush());
    });
    let outcome = wait.recv_timeout(Duration::from_secs(5));
    drop(transition);
    flush.join().unwrap();
    outcome.unwrap().unwrap();
    drop(db);
    assert_eq!(count(&TrajectDb::open_path(&dir).unwrap()), 1);
    fs::remove_dir_all(dir).unwrap();
}

// An online backup taken while a merge holds staged outputs in segments/ must
// succeed and capture exactly the catalog-live segment files, including the
// `.tdv` deletion vectors of live segments, so a restore keeps deleted rows
// deleted. Staged and retired files can be unlinked at any time without a lock.
#[test]
fn online_backup_during_merge_captures_only_catalog_live_segments() {
    let (dir, db) = seed();
    db.query("DELETE FROM spans WHERE span_id = '0000000000000003'")
        .unwrap();
    assert_eq!(count(&db), 4);
    let (entered, release) = hook(&db, "merge_built");
    let a = db.clone();
    let worker = std::thread::spawn(move || {
        a.query("OPTIMIZE TABLE spans").unwrap();
    });
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    let names = |path: &std::path::Path| -> HashSet<String> {
        fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    };
    let manifest_segments = |segments: &std::path::Path| -> HashSet<String> {
        fs::read_to_string(segments.join("MANIFEST"))
            .unwrap()
            .lines()
            .filter_map(|line| line.trim().strip_prefix("seg="))
            .map(str::to_owned)
            .collect()
    };
    let live = manifest_segments(&dir.join("segments"));
    let on_disk = names(&dir.join("segments"));
    let staged: HashSet<String> = on_disk
        .iter()
        .filter(|n| n.ends_with(".tseg") && !live.contains(*n))
        .cloned()
        .collect();
    assert!(
        !staged.is_empty(),
        "the paused merge must have staged unpublished segments: {on_disk:?}"
    );
    let live_tdvs: Vec<String> = on_disk
        .iter()
        .filter(|n| n.strip_suffix(".tdv").is_some_and(|seg| live.contains(seg)))
        .cloned()
        .collect();
    assert!(!live_tdvs.is_empty(), "the DELETE must have written a deletion vector");

    let backup = dir.with_extension("backup");
    let result = db.backup_to(&backup);
    release.send(()).unwrap();
    worker.join().unwrap();
    result.unwrap();
    let captured = names(&backup.join("segments"));
    let captured_segments: HashSet<String> = captured
        .iter()
        .filter(|n| n.ends_with(".tseg"))
        .cloned()
        .collect();
    // Exactly the segments of the catalog captured with them, never a staged output.
    let backup_live = manifest_segments(&backup.join("segments"));
    assert_eq!(captured_segments, backup_live);
    assert!(staged.iter().all(|n| !captured.contains(n)), "{captured:?}");
    for tdv in &live_tdvs {
        if backup_live.contains(tdv.strip_suffix(".tdv").unwrap()) {
            assert!(captured.contains(tdv), "missing {tdv} in {captured:?}");
        }
    }
    TrajectDb::verify_backup(&backup).unwrap();

    let restored = dir.with_extension("restored");
    TrajectDb::restore_from_backup(&backup, &restored).unwrap();
    let copy = TrajectDb::open(DbConfig::new(&restored)).unwrap();
    assert_eq!(count(&copy), 4);
    let rows = copy.query("SELECT name FROM spans").unwrap().rows;
    assert!(rows.iter().all(|row| row[0].as_str() != Some("victim")));
    drop(copy);
    drop(db);
    for path in [dir, backup, restored] {
        let _ = fs::remove_dir_all(path);
    }
}

// The read-only latch can be set while VACUUM builds its Merkle repack off-lock (a failed tape
// restore or TDE transition). The publish re-checks it under the write lock and never swaps
// `chunks/` for a latched store.
#[test]
fn vacuum_reclaim_refuses_publish_after_read_only_latch() {
    let dir = std::env::temp_dir().join(format!(
        "tra19-reclaim-latch-{}",
        TraceId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let asset = |user: &str| {
        crate::multimodal::MediaAsset::from_json(
            &crate::codec::json::parse(&format!(r#"{{"user_id":"{user}"}}"#)).unwrap(),
        )
        .unwrap()
    };
    let erased = db.put_media_blob(b"alice only", asset("alice")).unwrap().blob_hash;
    let shared = db.put_media_blob(b"alice and bob", asset("alice")).unwrap().blob_hash;
    assert_eq!(db.put_media_blob(b"alice and bob", asset("bob")).unwrap().blob_hash, shared);
    db.ingest_spans(vec![span(1, 1, "before")]).unwrap();
    db.delete_user_data("alice").unwrap();
    assert!(dir.join("chunks/purge.pending").exists());
    let chunk_files = || {
        let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(dir.join("chunks"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file())
            .map(|path| {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, fs::read(&path).unwrap())
            })
            .collect();
        files.sort();
        files
    };

    let (entered, release) = hook(&db, "reclaim");
    let a = db.clone();
    let worker = std::thread::spawn(move || a.vacuum());
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    let before = chunk_files();
    // Stand-in for a latch setter that runs while the repack is built without any lock.
    db.forced_read_only.store(true, Ordering::Release);
    release.send(()).unwrap();
    let err = worker
        .join()
        .unwrap()
        .expect_err("VACUUM must not publish a repack after the read-only latch is set");
    assert!(err.to_string().contains("read-only"), "{err}");
    assert_eq!(
        chunk_files(),
        before,
        "the refused publish must leave every chunks/ file in place"
    );
    assert!(dir.join("chunks/purge.pending").exists());

    // Positive control: the latch is in memory only. After a reopen the same reclaim publishes.
    drop(db);
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(count(&db), 1);
    assert_eq!(db.get_media_blob(shared).unwrap(), b"alice and bob");
    let report = db.vacuum().unwrap();
    assert_eq!(
        report.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    assert_eq!(db.get_media_blob(shared).unwrap(), b"alice and bob");
    assert!(db.get_media_blob(erased).is_err());
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

// A local scrub reopens pack files by path and holds the Merkle generation it
// scans until its encrypted index checks finish. A VACUUM reclaim during that
// window must neither wait for the scrub nor swap the packs under it: it
// defers with `deferred_busy` and keeps the purge journal. A retry after the
// scrub reclaims.
#[test]
fn local_scrub_keeps_one_merkle_generation_until_rechecks_finish() {
    let wait = Duration::from_secs(20);
    let dir = std::env::temp_dir().join(format!("tra204-scrub-{}", TraceId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    let span = |trace_id, user: &str, output: &str| Span {
        trace_id,
        span_id: SpanId::new_random(),
        user_id: user.into(),
        output_text: output.into(),
        ..Span::default()
    };
    let kept = TraceId::new_random();
    db.ingest_spans(vec![
        span(TraceId::new_random(), "gone", "private"),
        span(kept, "live", "surviving"),
    ])
    .unwrap();
    db.flush().unwrap();
    db.delete_user_data("gone").unwrap();
    assert!(dir.join("chunks/purge.pending").exists());

    // Hold a real scrub after its preflight flush and file scan, before the
    // encrypted index checks, with the generation guard still held.
    let (entered, release) = hook(&db, "scrub");
    let reader = db.clone();
    let scan = std::thread::spawn(move || reader.verify_integrity());
    entered.recv_timeout(wait).unwrap();
    let writer = db.clone();
    let (sent, result) = mpsc::channel();
    let sweep = std::thread::spawn(move || {
        sent.send(writer.reclaim_payloads()).unwrap();
    });
    let state = result.recv_timeout(wait);
    release.send(()).unwrap();
    sweep.join().unwrap();
    let report = scan.join().unwrap().unwrap();
    let state = state.expect("reclaim stalled behind the scrub").unwrap();
    assert_eq!(state, "deferred_busy", "swapped packs during a scrub");
    assert!(report.is_healthy(), "{report:?}");
    assert!(report.chunks_blake3_verified >= 2, "{report:?}");
    assert!(dir.join("chunks/purge.pending").exists());

    // Positive control: with no scrub running, the same reclaim publishes.
    let retry = db.vacuum().unwrap();
    assert_eq!(
        retry.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    assert!(!dir.join("chunks/purge.pending").exists());
    let current = db.verify_integrity().unwrap();
    assert!(current.is_healthy(), "{current:?}");
    assert!(current.chunks_blake3_verified > 0, "{current:?}");
    assert!(
        current.chunks_blake3_verified < report.chunks_blake3_verified,
        "{current:?} {report:?}"
    );
    assert_eq!(db.get_trace_spans_hydrated(&kept).unwrap()[0].output_text, "surviving");
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hot_merge_carries_forward_concurrent_lww_updates_and_tombstones() {
    let dir = std::env::temp_dir().join(format!(
        "hot-merge-lww-delta-{}",
        TraceId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    let db = TrajectDb::open(cfg.clone()).unwrap();

    let make_span = |id: u64, version: i64, name: &str, org: &str, deleted: bool| {
        let mut sp = span(id, version, name);
        sp.attributes
            .insert("project_id".into(), JsonValue::String("proj-a".into()));
        sp.attributes
            .insert("org_id".into(), JsonValue::String(org.into()));
        if deleted {
            sp.attributes
                .insert("is_deleted".into(), JsonValue::Bool(true));
        }
        sp
    };

    // 3 segments with distinct org_id ordering to exercise write-time row reordering.
    db.ingest_spans_lww(vec![
        make_span(1, 1, "s1-v1", "org-z", false),
        make_span(2, 1, "s2-v1", "org-a", false),
        make_span(3, 1, "s3-v1", "org-m", false),
    ])
    .unwrap();
    db.flush().unwrap();
    db.ingest_spans_lww(vec![
        make_span(4, 1, "s4-v1", "org-b", false),
        make_span(5, 1, "s5-v1", "org-y", false),
    ])
    .unwrap();
    db.flush().unwrap();
    db.ingest_spans_lww(vec![
        make_span(6, 1, "s6-v1", "org-c", false),
        make_span(7, 1, "s7-v1", "org-x", false),
    ])
    .unwrap();
    db.flush().unwrap();
    assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 3);
    let expected_first_id = db.inner.read().unwrap().columnar.next_segment_id();

    // Pause AFTER staged output segment is built, BEFORE commit lock.
    let (entered, release) = hook(&db, "merge_built");
    let worker_db = db.clone();
    let worker = std::thread::spawn(move || worker_db.query("OPTIMIZE TABLE spans"));
    entered.recv_timeout(Duration::from_secs(10)).unwrap();

    // Concurrent LWW live updates across segments 1 & 2 and an LWW tombstone in segment 3.
    db.ingest_spans_lww(vec![
        make_span(1, 2, "s1-v2", "org-z", false),
        make_span(4, 2, "s4-v2", "org-b", false),
        make_span(6, 2, "s6-deleted", "org-c", true),
    ])
    .unwrap();

    release.send(()).unwrap();
    let res = worker
        .join()
        .unwrap()
        .expect("OPTIMIZE TABLE spans must succeed by carrying forward LWW .tdv deltas");
    assert_eq!(res.rows[0][2].as_i64(), Some(3));
    {
        let inner = db.inner.read().unwrap();
        assert_eq!(
            inner.columnar.segments.len(),
            1,
            "all 3 input segments must merge into 1 compacted segment"
        );
        assert_eq!(
            inner.columnar.segments[0].zonemap.segment_id, expected_first_id,
            "merge must commit on attempt 0 via LWW .tdv delta carry-forward without retrying"
        );
        assert_eq!(
            inner.columnar.segments[0].deleted_row_count(),
            3,
            "published compacted segment must carry forward all 3 concurrent LWW delta deletes"
        );
    }

    let check_state = |store: &TrajectDb| {
        let rows = store
            .query("SELECT span_id, name FROM spans ORDER BY span_id")
            .unwrap()
            .rows;
        let got: Vec<(String, String)> = rows
            .into_iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_owned(),
                    r[1].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("0000000000000001".to_owned(), "s1-v2".to_owned()),
                ("0000000000000002".to_owned(), "s2-v1".to_owned()),
                ("0000000000000003".to_owned(), "s3-v1".to_owned()),
                ("0000000000000004".to_owned(), "s4-v2".to_owned()),
                ("0000000000000005".to_owned(), "s5-v1".to_owned()),
                ("0000000000000007".to_owned(), "s7-v1".to_owned()),
            ]
        );
    };

    check_state(&db);
    drop(db);

    // Reopen BEFORE flushing memtable updates: carried-forward .tdv must persist across restart.
    let reopened = TrajectDb::open(cfg.clone()).unwrap();
    check_state(&reopened);
    reopened.flush().unwrap();
    check_state(&reopened);
    drop(reopened);

    // Reopen again after flushing updates.
    let reopened2 = TrajectDb::open(cfg).unwrap();
    check_state(&reopened2);
    drop(reopened2);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hot_merge_reclaim_carries_forward_concurrent_lww_updates() {
    let dir = std::env::temp_dir().join(format!(
        "hot-merge-reclaim-lww-delta-{}",
        TraceId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    let db = TrajectDb::open(cfg.clone()).unwrap();

    db.ingest_spans_lww(vec![
        span(1, 1, "s1-v1"),
        span(2, 1, "s2-v1"),
        span(3, 1, "s3-v1"),
        span(4, 1, "s4-v1"),
    ])
    .unwrap();
    db.flush().unwrap();
    // Create one `.tdv` deletion in the single segment so `plan_hot_merge` selects it for reclaim.
    db.ingest_spans_lww(vec![span(1, 2, "s1-v2")]).unwrap();
    // Keep memtable unflushed? No, `merge_hot_segments()` directly triggers single-segment reclaim.
    assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 1);
    assert_eq!(
        db.inner.read().unwrap().columnar.segments[0].deleted_row_count(),
        1
    );
    let expected_first_id = db.inner.read().unwrap().columnar.next_segment_id();

    let (entered, release) = hook(&db, "merge_built");
    let worker_db = db.clone();
    let worker = std::thread::spawn(move || worker_db.merge_hot_segments());
    entered.recv_timeout(Duration::from_secs(10)).unwrap();

    // Concurrent LWW update to another row in the reclaimed segment while staged output is paused.
    db.ingest_spans_lww(vec![span(3, 2, "s3-v2")]).unwrap();

    release.send(()).unwrap();
    let compacted = worker
        .join()
        .unwrap()
        .expect("single-segment reclaim must carry forward concurrent LWW .tdv deltas");
    assert_eq!(compacted, 1);
    {
        let inner = db.inner.read().unwrap();
        assert_eq!(inner.columnar.segments.len(), 1);
        assert_eq!(
            inner.columnar.segments[0].zonemap.segment_id, expected_first_id,
            "reclaim must commit on attempt 0 via LWW .tdv delta carry-forward without retrying"
        );
        assert_eq!(
            inner.columnar.segments[0].deleted_row_count(),
            1,
            "carried-forward delta must mark only the concurrently superseded row"
        );
    }

    let rows = db
        .query("SELECT span_id, name FROM spans ORDER BY span_id")
        .unwrap()
        .rows;
    let got: Vec<(String, String)> = rows
        .into_iter()
        .map(|r| {
            (
                r[0].as_str().unwrap().to_owned(),
                r[1].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("0000000000000001".to_owned(), "s1-v2".to_owned()),
            ("0000000000000002".to_owned(), "s2-v1".to_owned()),
            ("0000000000000003".to_owned(), "s3-v2".to_owned()),
            ("0000000000000004".to_owned(), "s4-v1".to_owned()),
        ]
    );
    drop(db);
    let reopened = TrajectDb::open(cfg).unwrap();
    assert_eq!(count(&reopened), 4);
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

const HOT_MERGE_TDV_CRASH_DIR_ENV: &str = "TRAJECTDB_HOT_MERGE_TDV_CRASH_DIR";

#[test]
fn hot_merge_tdv_crash_child() {
    let Some(dir) = std::env::var_os(HOT_MERGE_TDV_CRASH_DIR_ENV) else {
        return;
    };
    let mut cfg = DbConfig::new(PathBuf::from(dir));
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.wal_sync_mode = crate::storage::wal::SyncMode::Always;
    let db = TrajectDb::open(cfg).expect("open crash child db");
    let (entered, release) = hook(&db, "merge_built");
    let worker_db = db.clone();
    let worker = std::thread::spawn(move || worker_db.query("OPTIMIZE TABLE spans"));
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    db.ingest_spans_lww(vec![span(1, 2, "s1-v2"), span(4, 2, "s4-v2")])
        .expect("concurrent LWW updates");
    release.send(()).unwrap();
    let _ = worker.join();
    panic!("armed hot_merge crash point was not reached");
}

fn run_hot_merge_tdv_crash_child(dir: &std::path::Path, point: &str) {
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::hot_merge_tdv_crash_child"),
        None => "hot_merge_tdv_crash_child".to_string(),
    };
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(HOT_MERGE_TDV_CRASH_DIR_ENV, dir)
        .env(crate::fault_hooks::ABORT_AT_ENV, point)
        .output()
        .expect("spawn hot_merge crash child");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(&format!("crash point '{point}' reached")),
        "child must abort at '{point}'; status={:?}, stderr={stderr}",
        out.status
    );
}

#[test]
fn hot_merge_crash_before_manifest_never_hides_reused_segment_rows() {
    let dir = std::env::temp_dir().join(format!(
        "hot-merge-tdv-crash-pre-manifest-{}",
        TraceId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.wal_sync_mode = crate::storage::wal::SyncMode::Always;
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans_lww(vec![span(1, 1, "s1-v1"), span(2, 1, "s2-v1")])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans_lww(vec![span(3, 1, "s3-v1"), span(4, 1, "s4-v1")])
            .unwrap();
        db.flush().unwrap();
        assert_eq!(db.inner.read().unwrap().columnar.next_segment_id(), 3);
    }

    run_hot_merge_tdv_crash_child(&dir, "hot_merge_after_tdv_before_manifest");

    let segs_dir = dir.join("segments");
    let seg3_tdv = segs_dir.join("seg_00000003.tseg.tdv");
    let seg3_staged_tdv = segs_dir.join("seg_00000003.tseg.tdv.staged");
    assert!(
        !seg3_tdv.exists(),
        "pre-MANIFEST crash must never leave an active .tdv for unpublished seg 3"
    );
    assert!(
        seg3_staged_tdv.exists(),
        "pre-MANIFEST crash must have written staged .tdv.staged for seg 3"
    );

    // Reopen must sweep orphan .tdv.staged so reusing segment ID 3 never hides live rows.
    let db = TrajectDb::open(cfg.clone()).unwrap();
    assert!(
        !seg3_staged_tdv.exists(),
        "open must delete orphan .tdv.staged not referenced by MANIFEST"
    );
    assert_eq!(db.inner.read().unwrap().columnar.next_segment_id(), 3);
    db.ingest_spans_lww(vec![
        span(10, 1, "reused-a"),
        span(11, 1, "reused-b"),
        span(12, 1, "reused-c"),
        span(13, 1, "reused-d"),
    ])
    .unwrap();
    db.flush().unwrap();
    assert!(
        db.inner
            .read()
            .unwrap()
            .columnar
            .segments
            .iter()
            .any(|s| s.zonemap.segment_id == 3),
        "flush after restart must reuse segment ID 3"
    );
    drop(db);

    // Plant a legacy unreferenced orphan `.tdv` for next ID 4 and verify open sweeps it too.
    let mut orphan_dv = crate::storage::deletion_vec::DeletionVector::new(4);
    orphan_dv.bitmap.insert(0);
    orphan_dv.bitmap.insert(1);
    let seg4_tdv = segs_dir.join("seg_00000004.tseg.tdv");
    orphan_dv.save_atomic(&seg4_tdv).unwrap();
    assert!(seg4_tdv.exists());

    let reopened = TrajectDb::open(cfg.clone()).unwrap();
    assert!(
        !seg4_tdv.exists(),
        "open must delete unreferenced orphan .tdv for seg 4"
    );
    reopened
        .ingest_spans_lww(vec![span(14, 1, "reused-e"), span(15, 1, "reused-f")])
        .unwrap();
    reopened.flush().unwrap();
    drop(reopened);

    let final_db = TrajectDb::open(cfg).unwrap();
    let rows = final_db
        .query("SELECT span_id, name FROM spans ORDER BY span_id")
        .unwrap()
        .rows;
    let got: Vec<(String, String)> = rows
        .into_iter()
        .map(|r| {
            (
                r[0].as_str().unwrap().to_owned(),
                r[1].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("0000000000000001".to_owned(), "s1-v2".to_owned()),
            ("0000000000000002".to_owned(), "s2-v1".to_owned()),
            ("0000000000000003".to_owned(), "s3-v1".to_owned()),
            ("0000000000000004".to_owned(), "s4-v2".to_owned()),
            ("000000000000000a".to_owned(), "reused-a".to_owned()),
            ("000000000000000b".to_owned(), "reused-b".to_owned()),
            ("000000000000000c".to_owned(), "reused-c".to_owned()),
            ("000000000000000d".to_owned(), "reused-d".to_owned()),
            ("000000000000000e".to_owned(), "reused-e".to_owned()),
            ("000000000000000f".to_owned(), "reused-f".to_owned()),
        ]
    );
    drop(final_db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hot_merge_crash_after_manifest_promotes_staged_tdv() {
    let dir = std::env::temp_dir().join(format!(
        "hot-merge-tdv-crash-post-manifest-{}",
        TraceId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.wal_sync_mode = crate::storage::wal::SyncMode::Always;
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans_lww(vec![span(1, 1, "s1-v1"), span(2, 1, "s2-v1")])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans_lww(vec![span(3, 1, "s3-v1"), span(4, 1, "s4-v1")])
            .unwrap();
        db.flush().unwrap();
        assert_eq!(db.inner.read().unwrap().columnar.next_segment_id(), 3);
    }

    run_hot_merge_tdv_crash_child(&dir, "hot_merge_after_manifest_before_tdv_activate");

    let segs_dir = dir.join("segments");
    let seg3_tdv = segs_dir.join("seg_00000003.tseg.tdv");
    let seg3_staged_tdv = segs_dir.join("seg_00000003.tseg.tdv.staged");
    assert!(
        seg3_staged_tdv.exists() && !seg3_tdv.exists(),
        "post-MANIFEST pre-activate crash must leave .tdv.staged pending activation"
    );

    let read_rows = |db: &TrajectDb| -> Vec<(String, String)> {
        db.query("SELECT span_id, name FROM spans ORDER BY span_id")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_owned(),
                    r[1].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };

    // Read-only open skips WAL replay (where unflushed `s1-v2`/`s4-v2` live), so it reads
    // only flushed seg 3 and must still honour `.tdv.staged` (never resurrecting `s1-v1`/`s4-v1`).
    let mut ro_cfg = cfg.clone();
    ro_cfg.read_only = true;
    let ro_db = TrajectDb::open(ro_cfg).unwrap();
    assert_eq!(
        read_rows(&ro_db),
        vec![
            ("0000000000000002".to_owned(), "s2-v1".to_owned()),
            ("0000000000000003".to_owned(), "s3-v1".to_owned()),
        ]
    );
    drop(ro_db);

    // Writable open promotes `.tdv.staged` -> `.tdv` atomically before opening seg 3 and
    // replays the WAL (`s1-v2`, `s4-v2`).
    let rw_db = TrajectDb::open(cfg).unwrap();
    assert!(
        seg3_tdv.exists() && !seg3_staged_tdv.exists(),
        "writable open must promote .tdv.staged to .tdv for MANIFEST-referenced seg 3"
    );
    assert_eq!(
        read_rows(&rw_db),
        vec![
            ("0000000000000001".to_owned(), "s1-v2".to_owned()),
            ("0000000000000002".to_owned(), "s2-v1".to_owned()),
            ("0000000000000003".to_owned(), "s3-v1".to_owned()),
            ("0000000000000004".to_owned(), "s4-v2".to_owned()),
        ]
    );
    drop(rw_db);
    fs::remove_dir_all(dir).unwrap();
}

const HOT_MERGE_TDV_ACTIVATE_FAIL_DIR_ENV: &str = "TRAJECTDB_HOT_MERGE_TDV_ACTIVATE_FAIL_DIR";

#[test]
fn hot_merge_tdv_activate_fail_child() {
    let Some(dir) = std::env::var_os(HOT_MERGE_TDV_ACTIVATE_FAIL_DIR_ENV) else {
        return;
    };
    let mut cfg = DbConfig::new(PathBuf::from(dir));
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.wal_sync_mode = crate::storage::wal::SyncMode::Always;
    let db = TrajectDb::open(cfg).expect("open activate-fail child db");

    let (entered, release) = hook(&db, "merge_built");
    let worker_db = db.clone();
    let worker = std::thread::spawn(move || worker_db.query("OPTIMIZE TABLE spans"));
    entered.recv_timeout(Duration::from_secs(10)).unwrap();

    let mut del_span2 = span(2, 2, "s2-deleted");
    del_span2
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    db.ingest_spans_lww(vec![span(1, 2, "s1-v2"), del_span2])
        .expect("concurrent LWW update + tombstone");
    release.send(()).unwrap();
    worker
        .join()
        .unwrap()
        .expect("OPTIMIZE must finish even when post-MANIFEST .tdv activation rename fails");

    // Subsequent SQL DELETE writes a newer superset `.tdv` on the compacted segment while the
    // injected fail point leaves the older `.tdv.staged` alongside it on disk.
    db.query("DELETE FROM spans WHERE span_id = '0000000000000004'")
        .expect("DELETE span 4 after merge");
    // Flush memtable so `s1-v2` is persisted in a segment (seg 4) while seg 3 keeps its `.tdv`
    // and stale `.tdv.staged`.
    db.flush().expect("flush after delete");
}

#[test]
fn hot_merge_tdv_activation_rename_failure_never_resurrects_later_deletes() {
    let dir = std::env::temp_dir().join(format!(
        "hot-merge-tdv-activate-fail-{}",
        TraceId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.wal_sync_mode = crate::storage::wal::SyncMode::Always;
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans_lww(vec![
            span(1, 1, "s1-v1"),
            span(2, 1, "s2-v1"),
            span(3, 1, "s3-v1"),
        ])
        .unwrap();
        db.flush().unwrap();
        db.ingest_spans_lww(vec![
            span(4, 1, "s4-v1"),
            span(5, 1, "s5-v1"),
            span(6, 1, "s6-v1"),
        ])
        .unwrap();
        db.flush().unwrap();
        assert_eq!(db.inner.read().unwrap().columnar.next_segment_id(), 3);
    }

    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::hot_merge_tdv_activate_fail_child"),
        None => "hot_merge_tdv_activate_fail_child".to_string(),
    };
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(HOT_MERGE_TDV_ACTIVATE_FAIL_DIR_ENV, &dir)
        .env(
            crate::fault_hooks::FAIL_ONCE_AT_ENV,
            "hot_merge_tdv_activate_rename,hot_merge_tdv_remove_staged",
        )
        .output()
        .expect("spawn activate-fail child");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "activate-fail child must succeed; status={:?}, stderr={stderr}",
        out.status
    );
    assert!(
        stderr.contains("fail point 'hot_merge_tdv_activate_rename' reached"),
        "expected injected activation rename failure in stderr: {stderr}"
    );

    let segs_dir = dir.join("segments");
    let seg3_tdv = segs_dir.join("seg_00000003.tseg.tdv");
    let seg3_staged_tdv = segs_dir.join("seg_00000003.tseg.tdv.staged");
    assert!(
        seg3_tdv.exists() && seg3_staged_tdv.exists(),
        "both newer .tdv and stale .tdv.staged must coexist on disk before reopen"
    );

    let read_rows = |db: &TrajectDb| -> Vec<(String, String)> {
        db.query("SELECT span_id, name FROM spans ORDER BY span_id")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_owned(),
                    r[1].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };

    let expected_after_delete = vec![
        ("0000000000000001".to_owned(), "s1-v2".to_owned()),
        ("0000000000000003".to_owned(), "s3-v1".to_owned()),
        ("0000000000000005".to_owned(), "s5-v1".to_owned()),
        ("0000000000000006".to_owned(), "s6-v1".to_owned()),
    ];

    // 1. Read-only open must union `.tdv` and `.tdv.staged` (zero resurrections).
    let mut ro_cfg = cfg.clone();
    ro_cfg.read_only = true;
    let ro_db = TrajectDb::open(ro_cfg.clone()).unwrap();
    assert_eq!(read_rows(&ro_db), expected_after_delete);
    drop(ro_db);

    // 2. Writable open must union `.tdv` and `.tdv.staged` (NEVER overwrite `.tdv` with stale
    //    `.tdv.staged`!), remove `.tdv.staged`, and agree 100% with read-only open.
    let rw_db = TrajectDb::open(cfg.clone()).unwrap();
    assert!(
        seg3_tdv.exists() && !seg3_staged_tdv.exists(),
        "writable open must union .tdv + .tdv.staged and remove .tdv.staged"
    );
    assert_eq!(read_rows(&rw_db), expected_after_delete);

    // 3. Disjoint-mask check: locate span 5's physical row in seg 3, stage a `.tdv.staged`
    //    masking ONLY span 5 alongside `.tdv` masking spans 1, 2, 4, and verify BOTH read-only
    //    and writable opens union both masks identically.
    let span5_row = {
        let inner = rw_db.inner.read().unwrap();
        let seg3 = inner
            .columnar
            .segments
            .iter()
            .find(|s| s.zonemap.segment_id == 3)
            .expect("seg 3 live");
        let mut found = None;
        seg3.visit_live_span_bytes(|row_idx, bytes| {
            let sp = Span::decode_bin(bytes)?;
            if sp.span_id == SpanId(5u64.to_be_bytes()) {
                found = Some(row_idx as u32);
            }
            Ok(())
        })
        .unwrap();
        found.expect("span 5 row in seg 3")
    };
    drop(rw_db);

    let seg3_path = segs_dir.join("seg_00000003.tseg");
    let (seg3_len, seg3_fp) =
        crate::storage::columnar_seg::segment_incarnation_fingerprint(&seg3_path)
            .unwrap()
            .expect("seg 3 incarnation fingerprint");
    let mut extra_staged = crate::storage::deletion_vec::DeletionVector::new(3);
    extra_staged.bitmap.insert(span5_row);
    extra_staged
        .save_staged_atomic(&seg3_staged_tdv, seg3_len, seg3_fp)
        .unwrap();
    assert!(seg3_tdv.exists() && seg3_staged_tdv.exists());

    let expected_unioned = vec![
        ("0000000000000001".to_owned(), "s1-v2".to_owned()),
        ("0000000000000003".to_owned(), "s3-v1".to_owned()),
        ("0000000000000006".to_owned(), "s6-v1".to_owned()),
    ];

    let ro_db2 = TrajectDb::open(ro_cfg).unwrap();
    assert_eq!(
        read_rows(&ro_db2),
        expected_unioned,
        "read-only open must union bits from both .tdv and .tdv.staged"
    );
    drop(ro_db2);

    let rw_db2 = TrajectDb::open(cfg).unwrap();
    assert!(seg3_tdv.exists() && !seg3_staged_tdv.exists());
    assert_eq!(
        read_rows(&rw_db2),
        expected_unioned,
        "writable open must union bits from both .tdv and .tdv.staged and agree with read-only"
    );
    drop(rw_db2);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hot_merge_orphan_staged_tdv_from_prior_incarnation_is_ignored_and_cleaned() {
    let dir = std::env::temp_dir().join(format!(
        "hot-merge-tdv-incarnation-mismatch-{}",
        TraceId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.wal_sync_mode = crate::storage::wal::SyncMode::Always;
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans_lww(vec![span(1, 1, "s1-v1"), span(2, 1, "s2-v1")])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans_lww(vec![span(3, 1, "s3-v1"), span(4, 1, "s4-v1")])
            .unwrap();
        db.flush().unwrap();
        assert_eq!(db.inner.read().unwrap().columnar.next_segment_id(), 3);
    }

    // 1. Crash BEFORE MANIFEST commits seg 3 (incarnation A), leaving a valid `.tdv.staged`
    //    bound to incarnation A on disk.
    run_hot_merge_tdv_crash_child(&dir, "hot_merge_after_tdv_before_manifest");
    let segs_dir = dir.join("segments");
    let seg3_tdv = segs_dir.join("seg_00000003.tseg.tdv");
    let seg3_staged_tdv = segs_dir.join("seg_00000003.tseg.tdv.staged");
    let prior_incarnation_staged_bytes = fs::read(&seg3_staged_tdv).unwrap();

    // 2. Reopen and flush a brand-new segment reusing ID 3 (incarnation B, simulating a node
    //    that rolled back to an older version that ignored `.tdv.staged` and reused ID 3).
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert!(!seg3_staged_tdv.exists());
        assert_eq!(db.inner.read().unwrap().columnar.next_segment_id(), 3);
        db.ingest_spans_lww(vec![
            span(10, 1, "inc-b-0"),
            span(11, 1, "inc-b-1"),
            span(12, 1, "inc-b-2"),
            span(13, 1, "inc-b-3"),
        ])
        .unwrap();
        db.flush().unwrap();
        assert!(
            db.inner
                .read()
                .unwrap()
                .columnar
                .segments
                .iter()
                .any(|s| s.zonemap.segment_id == 3),
            "flush must reuse segment ID 3 for incarnation B"
        );
    }

    // 3. Re-plant incarnation A's `.tdv.staged` beside live incarnation B's `seg_00000003.tseg`.
    fs::write(&seg3_staged_tdv, &prior_incarnation_staged_bytes).unwrap();
    assert!(seg3_staged_tdv.exists() && !seg3_tdv.exists());

    let read_rows = |db: &TrajectDb| -> Vec<(String, String)> {
        db.query("SELECT span_id, name FROM spans ORDER BY span_id")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_owned(),
                    r[1].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };

    let expected = vec![
        ("0000000000000001".to_owned(), "s1-v2".to_owned()),
        ("0000000000000002".to_owned(), "s2-v1".to_owned()),
        ("0000000000000003".to_owned(), "s3-v1".to_owned()),
        ("0000000000000004".to_owned(), "s4-v2".to_owned()),
        ("000000000000000a".to_owned(), "inc-b-0".to_owned()),
        ("000000000000000b".to_owned(), "inc-b-1".to_owned()),
        ("000000000000000c".to_owned(), "inc-b-2".to_owned()),
        ("000000000000000d".to_owned(), "inc-b-3".to_owned()),
    ];

    // Read-only open must ignore the incarnation-mismatched `.tdv.staged` (zero live rows hidden).
    let mut ro_cfg = cfg.clone();
    ro_cfg.read_only = true;
    let ro_db = TrajectDb::open(ro_cfg).unwrap();
    assert_eq!(
        read_rows(&ro_db),
        expected,
        "read-only open must ignore orphan .tdv.staged from a prior incarnation of seg 3"
    );
    assert!(
        seg3_staged_tdv.exists(),
        "read-only open must not mutate files on disk"
    );
    drop(ro_db);

    // Writable open must unlink the mismatched `.tdv.staged` without creating `.tdv` or hiding rows.
    let rw_db = TrajectDb::open(cfg.clone()).unwrap();
    assert!(
        !seg3_staged_tdv.exists() && !seg3_tdv.exists(),
        "writable open must discard incarnation-mismatched .tdv.staged without creating .tdv"
    );
    assert_eq!(
        read_rows(&rw_db),
        expected,
        "writable open must hide zero live rows of incarnation B"
    );
    drop(rw_db);

    // Reopen again to confirm persistence.
    let rw_db2 = TrajectDb::open(cfg).unwrap();
    assert_eq!(read_rows(&rw_db2), expected);
    drop(rw_db2);
    fs::remove_dir_all(dir).unwrap();
}


fn make_aged_span(seed: u64, name: &str, start_ns: u64) -> Span {
    Span {
        trace_id: TraceId((seed as u128).to_be_bytes()),
        span_id: SpanId(seed.to_be_bytes()),
        name: name.to_string(),
        kind: SpanKind::Llm,
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        start_ns,
        end_ns: start_ns + 500_000,
        status: SpanStatus::Ok,
        input_tokens: 10,
        output_tokens: 5,
        ..Span::default()
    }
}

fn log_retention_delete_for_spans(
    db: &mut DbInner,
    seg_id: u64,
    drop_ids: Option<&HashSet<[u8; 24]>>,
) {
    let mut expired_ids = HashSet::new();
    let mut plan = SpanDeletePlan {
        ids: &mut expired_ids,
        frames: Vec::new(),
        current: vec![DELETE_ROWS_RETENTION],
        local_actions: Vec::new(),
        prev_journal_snap: None,
        wal_written: false,
    };
    let seg = db
        .columnar
        .segments
        .iter()
        .find(|s| s.zonemap.segment_id == seg_id)
        .expect("target segment must exist");
    seg.visit_live_span_bytes(|_, row| {
        let row_key = *span_row_id(row)?;
        if drop_ids.is_none_or(|set| set.contains(&row_key)) {
            plan.add_row(row_key, row);
        }
        Ok(())
    })
    .unwrap();
    assert!(!plan.ids.is_empty(), "expected at least one expired row");
    plan.persist(&mut db.wal, &db.config).unwrap();
}

#[test]
fn object_store_primary_missing_manifest_segment_mixed_retention_recovery() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "missing-seg-mixed-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let prefix = "p";
    let old_start = now_unix_nanos().saturating_sub(2 * 86_400 * 1_000_000_000);

    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "node-mixed-1".to_string();
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;

    let mut keep_spans = Vec::new();
    let mut expire_ids = HashSet::new();
    let mut all_spans = Vec::new();
    for i in 1u64..=5 {
        let s = make_aged_span(i, &format!("keep_{i}"), old_start + i * 1_000);
        keep_spans.push(s.clone());
        all_spans.push(s);
    }
    for i in 6u64..=10 {
        let s = make_aged_span(i, &format!("expired_{i}"), old_start + i * 1_000);
        let mut row_key = [0u8; 24];
        row_key[..16].copy_from_slice(&s.trace_id.0);
        row_key[16..].copy_from_slice(&s.span_id.0);
        expire_ids.insert(row_key);
        all_spans.push(s);
    }

    let missing_key = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(all_spans).unwrap();
        db.flush().unwrap();

        let mut inner = db.inner.write().unwrap();
        assert_eq!(inner.columnar.segments.len(), 1);
        let old_seg = Arc::clone(&inner.columnar.segments[0]);
        let old_sid = old_seg.zonemap.segment_id;
        let old_key = old_seg
            .remote_key
            .clone()
            .expect("flushed object_store_primary segment must have remote_key");
        let min_lsn = old_seg.zonemap.min_lsn;
        let max_lsn = old_seg.zonemap.max_lsn;

        // Hand-construct the mixed-segment retention state: DELETE_ROWS_RETENTION log record,
        // local kept-spans segment only in data_dir, no tier record for the old segment,
        // tier_manager.save(), and remove_segment_by_id_ex(old_sid, true) which deletes the
        // remote object while leaving the remote manifest listing it.
        log_retention_delete_for_spans(&mut inner, old_sid, Some(&expire_ids));
        let db_ref = &mut *inner;
        let new_seg = db_ref
            .columnar
            .flush_spans_with_merkle(&keep_spans, min_lsn, max_lsn, Some(&db_ref.merkle))
            .unwrap();
        let new_sid = new_seg.zonemap.segment_id;
        let new_fname = new_seg
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("seg.tseg")
            .to_string();
        let (min_s, max_s, fsz, rcnt) = (
            new_seg.zonemap.min_start_ns,
            new_seg.zonemap.max_start_ns,
            new_seg.file_size_bytes,
            new_seg.zonemap.row_count,
        );
        db_ref
            .tier_manager
            .register_hot_segment(new_sid, new_fname, min_s, max_s, fsz, rcnt);
        db_ref.tier_manager.records.remove(&old_sid);
        db_ref.tier_manager.save().unwrap();
        assert!(db_ref.columnar.remove_segment_by_id_ex(old_sid, true).unwrap());
        old_key
    };

    assert!(!store.exists(&missing_key).unwrap());

    // Startup must fail with NotFound naming the missing object key, prefix, and docs section.
    let err = match TrajectDb::open(cfg.clone()) {
        Ok(_) => panic!("reopen must fail while remote manifest lists missing segment"),
        Err(e) => e,
    };
    match &err {
        DbError::NotFound(msg) => {
            assert!(msg.contains(&missing_key), "missing key absent: {msg}");
            assert!(
                msg.contains(&format!("for prefix '{prefix}'")),
                "prefix absent: {msg}"
            );
            assert!(
                msg.contains("docs/operations/troubleshooting.md#missing-manifest-segment"),
                "docs section absent: {msg}"
            );
        }
        other => panic!("expected DbError::NotFound, got {other:?}"),
    }

    // Step 1 recovery: drop_missing_segments commits once preserving owner & flushed_lsn.
    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let before = catalog.load_latest().unwrap().unwrap();
    let dropped = catalog
        .drop_missing_segments(std::slice::from_ref(&missing_key))
        .unwrap();
    assert_eq!(dropped.len(), 1);
    assert_eq!(dropped[0].object_key, missing_key);
    let after = catalog.load_latest().unwrap().unwrap();
    assert_eq!(after.epoch, before.epoch + 1);
    assert_eq!(after.storage_owner(), before.storage_owner());
    assert_eq!(after.flushed_lsn, before.flushed_lsn);

    // Reopen must recover all 5 kept spans (from data_dir) and 0 expired spans.
    let db = TrajectDb::open(cfg).unwrap();
    let kept_cnt = db
        .query("SELECT COUNT(*) FROM spans WHERE name LIKE 'keep_%'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let expired_cnt = db
        .query("SELECT COUNT(*) FROM spans WHERE name LIKE 'expired_%'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(kept_cnt, 5);
    assert_eq!(expired_cnt, 0);
    drop(db);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn object_store_primary_missing_manifest_segment_after_compaction_recovery() {
    use crate::storage::compactor::{ManifestCatalog, StatelessCompactor};
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "missing-seg-compacted-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    let scratch_dir = root.join("scratch");
    fs::create_dir_all(&store_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let prefix = "p";
    let old_start = now_unix_nanos().saturating_sub(2 * 86_400 * 1_000_000_000);

    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "node-compact-1".to_string();
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;

    let missing_key = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(vec![make_aged_span(1, "old_1", old_start)])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![make_aged_span(2, "old_2", old_start + 1_000)])
            .unwrap();
        db.flush().unwrap();

        let compactor =
            StatelessCompactor::new("c1", Arc::clone(&store), prefix, &scratch_dir, None).unwrap();
        let report = compactor.compact_once(16, 250_000).unwrap();
        assert!(report.committed, "expected compaction to commit");
        let compacted_key = report
            .output_key
            .expect("compaction must produce an output segment key");

        db.refresh_object_store_manifest().unwrap();

        let mut inner = db.inner.write().unwrap();
        let seg = inner
            .columnar
            .segments
            .iter()
            .find(|s| s.remote_key.as_deref() == Some(compacted_key.as_str()))
            .cloned()
            .expect("refreshed db must mount the compacted segment");
        let sid = seg.zonemap.segment_id;
        assert!(
            !inner.tier_manager.records.contains_key(&sid),
            "compactor-created segment must have no tier record"
        );
        log_retention_delete_for_spans(&mut inner, sid, None);
        inner.tier_manager.save().unwrap();
        assert!(inner.columnar.remove_segment_by_id_ex(sid, true).unwrap());
        compacted_key
    };

    assert!(!store.exists(&missing_key).unwrap());

    let err = match TrajectDb::open(cfg.clone()) {
        Ok(_) => panic!("reopen must fail while compacted segment is missing"),
        Err(e) => e,
    };
    match &err {
        DbError::NotFound(msg) => {
            assert!(msg.contains(&missing_key), "missing key absent: {msg}");
            assert!(
                msg.contains(&format!("for prefix '{prefix}'")),
                "prefix absent: {msg}"
            );
            assert!(
                msg.contains("docs/operations/troubleshooting.md#missing-manifest-segment"),
                "docs section absent: {msg}"
            );
        }
        other => panic!("expected DbError::NotFound, got {other:?}"),
    }

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let dropped = catalog
        .drop_missing_segments(std::slice::from_ref(&missing_key))
        .unwrap();
    assert_eq!(dropped.len(), 1);
    assert_eq!(dropped[0].object_key, missing_key);

    let db = TrajectDb::open(cfg).unwrap();
    let total = db
        .query("SELECT COUNT(*) FROM spans")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(total, 0);
    drop(db);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn object_store_primary_drop_missing_segments_guards() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::object_store::LocalFsObjectStore;
    use crate::storage::tiering::StorageTier;

    struct FailSegmentExistsStore {
        inner: Arc<dyn ObjectStore>,
    }

    impl ObjectStore for FailSegmentExistsStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            if key.contains("/segments/") {
                return Err(DbError::Storage(format!(
                    "injected exists failure for '{key}'"
                )));
            }
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let root = std::env::temp_dir().join(format!(
        "missing-seg-guards-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let prefix = "p";
    let kr = KeyRing::new(1, [0x42; 32]);
    let old_start = now_unix_nanos().saturating_sub(2 * 86_400 * 1_000_000_000);

    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "node-guard-1".to_string();
    cfg.key_ring = Some(kr.clone());
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;

    let seg_key = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(vec![make_aged_span(1, "old_1", old_start)])
            .unwrap();
        db.flush().unwrap();

        let mut inner = db.inner.write().unwrap();
        let seg = Arc::clone(&inner.columnar.segments[0]);
        let sid = seg.zonemap.segment_id;
        let key = seg.remote_key.clone().unwrap();
        log_retention_delete_for_spans(&mut inner, sid, None);
        if let Some(rec) = inner.tier_manager.records.get_mut(&sid) {
            rec.tier = StorageTier::Expired;
        }
        inner.tier_manager.save().unwrap();
        // Object is STILL present in bucket here.
        key
    };

    // Guard 1: with object present, drop_missing_segments does not commit and server starts cleanly.
    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix).with_key_ring(Some(kr.clone()));
    let epoch_guard1 = catalog.load_latest().unwrap().unwrap().epoch;
    let dropped_present = catalog
        .drop_missing_segments(std::slice::from_ref(&seg_key))
        .unwrap();
    assert!(dropped_present.is_empty());
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_guard1);

    // Reopen starts cleanly when the object is still present; then flush a second segment and
    // create missing-object damage while keeping it listed in the remote manifest for Guards 2 & 3.
    let seg_key = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(vec![make_aged_span(2, "old_2", old_start + 1_000)])
            .unwrap();
        db.flush().unwrap();

        let mut inner = db.inner.write().unwrap();
        let seg = inner
            .columnar
            .segments
            .iter()
            .find(|s| s.remote_key.is_some())
            .cloned()
            .expect("flushed encrypted segment must have remote_key");
        let sid = seg.zonemap.segment_id;
        let key = seg.remote_key.clone().unwrap();
        log_retention_delete_for_spans(&mut inner, sid, None);
        if let Some(rec) = inner.tier_manager.records.get_mut(&sid) {
            rec.tier = StorageTier::Expired;
        }
        inner.tier_manager.save().unwrap();
        assert!(inner.columnar.remove_segment_by_id_ex(sid, true).unwrap());
        key
    };
    let epoch_before = catalog.load_latest().unwrap().unwrap().epoch;
    assert!(!store.exists(&seg_key).unwrap());

    // Guard 2: failing `exists` must abort with error and leave manifest epoch unchanged.
    let failing_store: Arc<dyn ObjectStore> = Arc::new(FailSegmentExistsStore {
        inner: Arc::clone(&store),
    });
    let failing_catalog =
        ManifestCatalog::new(failing_store, prefix).with_key_ring(Some(kr.clone()));
    let fail_err = failing_catalog
        .drop_missing_segments(std::slice::from_ref(&seg_key))
        .unwrap_err();
    assert!(
        matches!(fail_err, DbError::Storage(_)),
        "expected Storage error on failing exists, got {fail_err:?}"
    );
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    // Guard 3: encrypted prefix without KeyRing on ManifestCatalog must refuse the commit.
    let keyless_catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let keyless_err = keyless_catalog
        .drop_missing_segments(std::slice::from_ref(&seg_key))
        .unwrap_err();
    assert!(
        matches!(keyless_err, DbError::PermissionDenied(_)),
        "expected PermissionDenied without KeyRing on encrypted prefix, got {keyless_err:?}"
    );
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    // With KeyRing attached, drop_missing_segments commits cleanly and encrypted server reopens.
    let dropped = catalog
        .drop_missing_segments(std::slice::from_ref(&seg_key))
        .unwrap();
    assert_eq!(dropped.len(), 1);
    assert_eq!(
        catalog.load_latest().unwrap().unwrap().epoch,
        epoch_before + 1
    );
    let db = TrajectDb::open(cfg).unwrap();
    let total = db
        .query("SELECT COUNT(*) FROM spans")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(total, 0);
    drop(db);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn object_store_primary_missing_segment_diagnostic_in_attach_cold_store_and_refresh() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "missing-seg-attach-refresh-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let reader_dir = root.join("reader");
    let store_dir = root.join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let prefix = "p";
    let base_start = now_unix_nanos().saturating_sub(3600 * 1_000_000_000);

    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "node-attach-refresh-1".to_string();
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;

    // Part A1: Case 1 (segments/MANIFEST still names key) with pending.len() == 1 -> attach_cold_store enriches NotFound.
    let (key1, bytes1) = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(vec![make_aged_span(1, "s1", base_start)])
            .unwrap();
        db.flush().unwrap();
        let inner = db.inner.read().unwrap();
        let key = inner.columnar.segments[0]
            .remote_key
            .clone()
            .expect("flushed primary segment must have remote_key");
        let raw = store.get(&key).unwrap();
        (key, raw)
    };
    store.delete(&key1).unwrap();
    match TrajectDb::open(cfg.clone()) {
        Ok(_) => panic!("reopen must fail when Case-1 segment is missing (1 pending)"),
        Err(DbError::NotFound(msg)) => {
            assert!(msg.contains(&key1), "missing key absent: {msg}");
            assert!(
                msg.contains(&format!("for prefix '{prefix}'")),
                "prefix absent: {msg}"
            );
            assert!(
                msg.contains("docs/operations/troubleshooting.md#missing-manifest-segment"),
                "docs section absent: {msg}"
            );
        }
        Err(other) => panic!("expected DbError::NotFound, got {other:?}"),
    }

    // Restore key1, flush a 2nd segment so pending.len() == 2 exercises the parallel worker path in attach_cold_store.
    store.put(&key1, &bytes1).unwrap();
    let (key2, bytes2) = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(vec![make_aged_span(2, "s2", base_start + 1_000)])
            .unwrap();
        db.flush().unwrap();
        let inner = db.inner.read().unwrap();
        let key = inner
            .columnar
            .segments
            .iter()
            .filter_map(|s| s.remote_key.clone())
            .find(|k| k != &key1)
            .expect("second flushed primary segment must have remote_key");
        let raw = store.get(&key).unwrap();
        (key, raw)
    };
    store.delete(&key2).unwrap();
    match TrajectDb::open(cfg.clone()) {
        Ok(_) => panic!("reopen must fail when Case-1 segment is missing (2 pending)"),
        Err(DbError::NotFound(msg)) => {
            assert!(msg.contains(&key2), "missing key absent: {msg}");
            assert!(
                msg.contains(&format!("for prefix '{prefix}'")),
                "prefix absent: {msg}"
            );
            assert!(
                msg.contains("docs/operations/troubleshooting.md#missing-manifest-segment"),
                "docs section absent: {msg}"
            );
        }
        Err(other) => panic!("expected DbError::NotFound, got {other:?}"),
    }

    // Part B: Manifest refresh path (open_manifest_remote_segments_and_catalog_excluding) enriches NotFound.
    store.put(&key2, &bytes2).unwrap();
    let mut reader_cfg = DbConfig::new(&reader_dir);
    reader_cfg.cold_store = Some(Arc::clone(&store));
    reader_cfg.read_only = true;
    reader_cfg.object_store_prefix = prefix.to_string();
    reader_cfg.auto_sketch_embeddings = false;
    reader_cfg.auto_tenant_compaction.enabled = false;
    let reader = TrajectDb::open(reader_cfg).unwrap();
    assert_eq!(
        reader.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap(),
        2
    );

    let key3 = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(vec![make_aged_span(3, "s3", base_start + 2_000)])
            .unwrap();
        db.flush().unwrap();
        let inner = db.inner.read().unwrap();
        inner
            .columnar
            .segments
            .iter()
            .filter_map(|s| s.remote_key.clone())
            .find(|k| k != &key1 && k != &key2)
            .expect("third flushed primary segment must have remote_key")
    };
    store.delete(&key3).unwrap();
    match reader.refresh_object_store_manifest() {
        Ok(_) => panic!("manifest refresh must fail when newly listed segment is missing"),
        Err(DbError::NotFound(msg)) => {
            assert!(msg.contains(&key3), "missing key absent: {msg}");
            assert!(
                msg.contains(&format!("for prefix '{prefix}'")),
                "prefix absent: {msg}"
            );
            assert!(
                msg.contains("docs/operations/troubleshooting.md#missing-manifest-segment"),
                "docs section absent: {msg}"
            );
        }
        Err(other) => panic!("expected DbError::NotFound on refresh, got {other:?}"),
    }
    drop(reader);

    // Case 1 last-way-out: dropping key3 from remote manifest reconciles local segments/MANIFEST on reopen.
    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let dropped = catalog
        .drop_missing_segments(std::slice::from_ref(&key3))
        .unwrap();
    assert_eq!(dropped.len(), 1);
    let reopened = TrajectDb::open(cfg).unwrap();
    assert_eq!(
        reopened.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap(),
        2
    );
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

struct ToggleFaultObjectStore {
    inner: Arc<dyn ObjectStore>,
    fail_reads: Arc<AtomicBool>,
    fail_writes: Arc<AtomicBool>,
}

impl ObjectStore for ToggleFaultObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if self.fail_writes.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!("injected write failure for '{key}'")));
        }
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if self.fail_writes.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!(
                "injected conditional write failure for '{key}'"
            )));
        }
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!("injected read failure for '{key}'")));
        }
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!(
                "injected range read failure for '{key}'"
            )));
        }
        self.inner.get_range(key, start, end_inclusive)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[test]
fn object_store_primary_missing_segment_recovery_with_unpublished_local_flush() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::object_store::LocalFsObjectStore;

    for (tag, prefix) in [("named", "p"), ("root_slash", "/")] {
        let root = std::env::temp_dir().join(format!(
            "missing-seg-unpublished-{tag}-{}",
            TraceId::new_random().to_hex()
        ));
        let data_dir = root.join("data");
        let reader_dir = root.join("reader");
        let store_dir = root.join("store");
        fs::create_dir_all(&store_dir).unwrap();
        let raw_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
        let fail_writes = Arc::new(AtomicBool::new(false));
        let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
            inner: Arc::clone(&raw_store),
            fail_reads: Arc::new(AtomicBool::new(false)),
            fail_writes: Arc::clone(&fail_writes),
        });
        let base_start = now_unix_nanos().saturating_sub(3600 * 1_000_000_000);

        let mut cfg = DbConfig::new(&data_dir);
        cfg.cold_store = Some(Arc::clone(&faulty_store));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = prefix.to_string();
        cfg.node_id = format!("node-unpub-{tag}");
        cfg.auto_sketch_embeddings = false;
        cfg.auto_tenant_compaction.enabled = false;

        let key_k = {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            db.ingest_spans(vec![make_aged_span(1, "span_1", base_start)])
                .unwrap();
            db.flush().unwrap();

            let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
            let segs = catalog
                .load_latest()
                .unwrap()
                .unwrap()
                .all_segments(raw_store.as_ref())
                .unwrap();
            assert_eq!(segs.len(), 1);
            let key_k = segs[0].object_key.clone();

            // Uploads now fail; flush span 2 locally so local flushed_lsn advances ahead of remote.
            fail_writes.store(true, Ordering::Release);
            db.ingest_spans(vec![make_aged_span(2, "span_2", base_start + 1_000)])
                .unwrap();
            assert!(
                db.flush().is_err(),
                "flush must fail when object-store upload fails"
            );
            key_k
        };

        fail_writes.store(false, Ordering::Release);
        raw_store.delete(&key_k).unwrap();
        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        let dropped = catalog
            .drop_missing_segments(std::slice::from_ref(&key_k))
            .unwrap();
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].object_key, key_k);

        // Start must succeed and serve only the unpublished local span.
        {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            let res = db.query("SELECT name FROM spans ORDER BY name").unwrap();
            assert_eq!(res.rows.len(), 1, "expected 1 row after restart ({tag})");
            assert_eq!(res.rows[0][0].as_str(), Some("span_2"));

            // Flushing publishes the unpublished local span so the manifest lists 1 key.
            db.flush().unwrap();
            let segs_after = catalog
                .load_latest()
                .unwrap()
                .unwrap()
                .all_segments(raw_store.as_ref())
                .unwrap();
            assert_eq!(
                segs_after.len(),
                1,
                "manifest must list 1 key after flush ({tag})"
            );

            // A read-only reader sees 1 row.
            let mut reader_cfg = DbConfig::new(&reader_dir);
            reader_cfg.cold_store = Some(Arc::clone(&raw_store));
            reader_cfg.read_only = true;
            reader_cfg.object_store_prefix = prefix.to_string();
            reader_cfg.auto_sketch_embeddings = false;
            reader_cfg.auto_tenant_compaction.enabled = false;
            let reader = TrajectDb::open(reader_cfg).unwrap();
            let reader_res = reader.query("SELECT name FROM spans ORDER BY name").unwrap();
            assert_eq!(reader_res.rows.len(), 1, "reader must see 1 row ({tag})");
            assert_eq!(reader_res.rows[0][0].as_str(), Some("span_2"));
            drop(reader);
        }

        // A second start also shows 1 row.
        {
            let db2 = TrajectDb::open(cfg).unwrap();
            let res2 = db2.query("SELECT name FROM spans ORDER BY name").unwrap();
            assert_eq!(res2.rows.len(), 1, "second start must see 1 row ({tag})");
            assert_eq!(res2.rows[0][0].as_str(), Some("span_2"));
        }

        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn object_store_primary_reopen_after_failed_third_upload_compaction_and_gc() {
    use crate::storage::compactor::{ManifestCatalog, StatelessCompactor};
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "reopen-failed-third-compact-gc-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    let scratch_dir = root.join("scratch");
    fs::create_dir_all(&store_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();
    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let fail_writes = Arc::new(AtomicBool::new(false));
    let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
        inner: Arc::clone(&raw_store),
        fail_reads: Arc::new(AtomicBool::new(false)),
        fail_writes: Arc::clone(&fail_writes),
    });
    let prefix = "p";
    let base_start = now_unix_nanos().saturating_sub(3600 * 1_000_000_000);

    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&faulty_store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "node-compact-gc-1".to_string();
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;

    let initial_keys = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(vec![make_aged_span(1, "s1", base_start)])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![make_aged_span(2, "s2", base_start + 1_000)])
            .unwrap();
        db.flush().unwrap();

        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(raw_store.as_ref())
            .unwrap();
        assert_eq!(segs.len(), 2);

        fail_writes.store(true, Ordering::Release);
        db.ingest_spans(vec![make_aged_span(3, "s3", base_start + 2_000)])
            .unwrap();
        assert!(
            db.flush().is_err(),
            "third flush upload must fail when writes fail"
        );
        segs.into_iter().map(|s| s.object_key).collect::<Vec<_>>()
    };

    fail_writes.store(false, Ordering::Release);
    let compactor =
        StatelessCompactor::new("c1", Arc::clone(&raw_store), prefix, &scratch_dir, None).unwrap();
    let report = compactor.compact_once(16, 250_000).unwrap();
    assert!(report.committed, "compaction of first two files must commit");
    let deleted = compactor.gc_retired_segments(0).unwrap();
    assert!(
        deleted.len() >= 2,
        "gc with grace 0 must delete both retired files, deleted={deleted:?}"
    );
    for k in &initial_keys {
        assert!(
            !raw_store.exists(k).unwrap(),
            "retired key {k} must be deleted"
        );
    }

    let db = TrajectDb::open(cfg).unwrap();
    let res = db.query("SELECT name FROM spans ORDER BY name").unwrap();
    let names: Vec<String> = res
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, vec!["s1", "s2", "s3"]);
    drop(db);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn object_store_primary_reopen_with_deferred_user_purge_and_superseded_bucket_segment() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "reopen-deferred-purge-k2-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let fail_reads = Arc::new(AtomicBool::new(false));
    let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
        inner: Arc::clone(&raw_store),
        fail_reads: Arc::clone(&fail_reads),
        fail_writes: Arc::new(AtomicBool::new(false)),
    });
    let prefix = "p";
    let base_start = now_unix_nanos().saturating_sub(3600 * 1_000_000_000);

    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&faulty_store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "node-purge-k2-1".to_string();
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;

    let mut spans = Vec::new();
    for i in 1u64..=5 {
        let mut s = make_aged_span(i, &format!("u1_{i}"), base_start + i * 1_000);
        s.user_id = "u1".to_string();
        spans.push(s);
    }
    for i in 1u64..=5 {
        let mut s = make_aged_span(100 + i, &format!("u2_{i}"), base_start + (100 + i) * 1_000);
        s.user_id = "u2".to_string();
        spans.push(s);
    }

    let entry_k = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();

        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(raw_store.as_ref())
            .unwrap();
        assert_eq!(segs.len(), 1);
        let entry_k = segs[0].clone();

        // Fail cold reads so delete_user_data("u1") logs the purge in WAL before failing.
        fail_reads.store(true, Ordering::Release);
        assert!(
            db.delete_user_data("u1").is_err(),
            "delete_user_data must fail when cold reads fail"
        );
        entry_k
    };

    // Reopen detached so WAL replay persists the waiting user purge in deferred_gdpr_purges.ledger
    // while local segments/MANIFEST still references K.
    {
        let mut detached_cfg = DbConfig::new(&data_dir);
        detached_cfg.auto_sketch_embeddings = false;
        detached_cfg.auto_tenant_compaction.enabled = false;
        let detached = TrajectDb::open(detached_cfg).unwrap();
        assert!(
            data_dir
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists(),
            "detached open must persist deferred_gdpr_purges.ledger"
        );
        drop(detached);
    }

    // Put K2 (with the same 5 u1 + 5 u2 rows) on the remote manifest while keeping old K in the bucket.
    fail_reads.store(false, Ordering::Release);
    let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
    let mut entry_k2 = entry_k.clone();
    entry_k2.object_key = format!("{prefix}/segments/superseded_k2.tseg");
    let raw_k = raw_store.get(&entry_k.object_key).unwrap();
    raw_store.put(&entry_k2.object_key, &raw_k).unwrap();
    let old_tidx = crate::storage::fst_index::tidx_key_for_segment_key(&entry_k.object_key);
    if raw_store.exists(&old_tidx).unwrap() {
        let tidx_bytes = raw_store.get(&old_tidx).unwrap();
        let new_tidx = crate::storage::fst_index::tidx_key_for_segment_key(&entry_k2.object_key);
        raw_store.put(&new_tidx, &tidx_bytes).unwrap();
    }
    catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&entry_k.object_key),
            std::slice::from_ref(&entry_k2),
            0,
            16,
        )
        .unwrap();
    assert!(
        raw_store.exists(&entry_k.object_key).unwrap(),
        "old K must remain in the bucket"
    );
    assert!(
        raw_store.exists(&entry_k2.object_key).unwrap(),
        "K2 must exist in the bucket"
    );

    // Reopen in object_store_primary mode: must see only the 5 rows of u2, each once.
    let db = TrajectDb::open(cfg).unwrap();
    let res = db
        .query("SELECT user_id, name FROM spans ORDER BY name")
        .unwrap();
    let rows: Vec<(String, String)> = res
        .rows
        .iter()
        .map(|r| {
            (
                r[0].as_str().unwrap().to_string(),
                r[1].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            ("u2".to_string(), "u2_1".to_string()),
            ("u2".to_string(), "u2_2".to_string()),
            ("u2".to_string(), "u2_3".to_string()),
            ("u2".to_string(), "u2_4".to_string()),
            ("u2".to_string(), "u2_5".to_string()),
        ]
    );
    drop(db);
    fs::remove_dir_all(root).unwrap();
}


const ARCHIVE_TAPE_CRASH_DIR_ENV: &str = "TRAJECTDB_ARCHIVE_TAPE_CRASH_DIR";

fn unversioned_span(id: u64, user_id: &str, name: &str) -> Span {
    let start_ns = 1_700_000_000_000_000_000u64 + id * 1_000;
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: user_id.into(),
        name: name.into(),
        start_ns,
        end_ns: start_ns + 500,
        ..Span::default()
    }
}

fn archive_crash_config(dir: &std::path::Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.copy_allowed_dir = Some(dir.to_path_buf());
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.enable_query_cache = false;
    cfg.wal_sync_mode = crate::storage::wal::SyncMode::Always;
    cfg
}

fn count_tseg_files(dir: &std::path::Path) -> usize {
    fs::read_dir(dir.join("segments"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("tseg"))
        .count()
}

fn sql_path(p: &std::path::Path) -> String {
    // `validate_local_admin_path` rejects backslashes; normalize Windows separators
    // and escape single quotes so SQL path literals stay valid on every platform.
    let raw = p.display().to_string();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.replace('\\', "/").replace('\'', "''")
}

#[test]
fn archive_to_tape_crash_child() {
    let Some(dir) = std::env::var_os(ARCHIVE_TAPE_CRASH_DIR_ENV) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let db = TrajectDb::open(archive_crash_config(&dir)).expect("open archive crash child db");
    let tape = dir.join("archive.ttape");
    match db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape))) {
        Ok(_) => panic!("armed archive_to_tape crash point was not reached (query succeeded)"),
        Err(err) => {
            panic!("armed archive_to_tape crash point was not reached (query error: {err:?})")
        }
    }
}

fn run_archive_to_tape_crash_child(dir: &std::path::Path, point: &str) {
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::archive_to_tape_crash_child"),
        None => "archive_to_tape_crash_child".to_string(),
    };
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(ARCHIVE_TAPE_CRASH_DIR_ENV, dir)
        .env(crate::fault_hooks::ABORT_AT_ENV, point)
        .output()
        .expect("spawn archive_to_tape crash child");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(&format!("crash point '{point}' reached")),
        "child must abort at '{point}'; status={:?}, stderr={stderr}",
        out.status
    );
}

fn assert_archive_to_tape_crash_recovery(point: &str, expect_rewritten_segment: bool) {
    let dir = std::env::temp_dir().join(format!(
        "archive-tape-crash-{point}-{}",
        TraceId::new_random().to_hex()
    ));
    let cfg = archive_crash_config(&dir);
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let spans: Vec<Span> = (0..10u64)
            .map(|i| {
                let user = if i == 0 { "drop" } else { "keep" };
                let sp = unversioned_span(i + 1, user, &format!("sp_{i}"));
                assert!(
                    !sp.attributes.contains_key("_version"),
                    "test spans must not carry _version"
                );
                sp
            })
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        assert!(!dir.join("lww_unreconciled").exists());
        db.query("DELETE FROM spans WHERE user_id = 'drop'")
            .unwrap();
        assert_eq!(count(&db), 9);
        assert_eq!(count_tseg_files(&dir), 1);
        assert_eq!(
            db.inner.read().unwrap().columnar.segments[0].deleted_row_count(),
            1
        );
    }

    run_archive_to_tape_crash_child(&dir, point);

    // Reopen must sweep any unreferenced segment and preserve exactly 9 spans in 1 `.tseg` file.
    let reopened = TrajectDb::open(cfg.clone()).unwrap();
    assert!(
        !dir.join("lww_unreconciled").exists(),
        "store must stay unmarked so any duplicated rows are not hidden by LWW dedup"
    );
    assert_eq!(
        count(&reopened),
        9,
        "reopen after crash at {point} must keep 9 spans without duplication"
    );
    let keep_count = reopened
        .query("SELECT count() FROM spans WHERE user_id = 'keep'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let drop_count = reopened
        .query("SELECT count() FROM spans WHERE user_id = 'drop'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(keep_count, 9);
    assert_eq!(drop_count, 0);
    assert_eq!(
        count_tseg_files(&dir),
        1,
        "reopen after crash at {point} must leave exactly 1 .tseg file"
    );
    {
        let inner = reopened.inner.read().unwrap();
        assert_eq!(inner.columnar.segments.len(), 1);
        if expect_rewritten_segment {
            assert_eq!(inner.columnar.segments[0].zonemap.segment_id, 2);
            assert_eq!(inner.columnar.segments[0].deleted_row_count(), 0);
        } else {
            assert_eq!(inner.columnar.segments[0].zonemap.segment_id, 1);
            assert_eq!(inner.columnar.segments[0].deleted_row_count(), 1);
        }
    }

    // A subsequent ARCHIVE TO TAPE must complete cleanly and still hold 9 spans in 1 `.tseg` file.
    let tape = dir.join("after_recovery.ttape");
    reopened
        .query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
        .unwrap();
    assert_eq!(count(&reopened), 9);
    assert_eq!(count_tseg_files(&dir), 1);
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn archive_to_tape_crash_before_manifest_keeps_live_spans_and_one_segment() {
    assert_archive_to_tape_crash_recovery("hot_merge_after_tdv_before_manifest", false);
}

#[test]
fn archive_to_tape_crash_after_manifest_keeps_live_spans_and_one_segment() {
    assert_archive_to_tape_crash_recovery("hot_merge_after_manifest_before_tdv_activate", true);
}

/// Guards the failed-swap clean-up in `ColumnarStore::replace_segment`: when `MANIFEST` commit
/// fails, the unlisted replacement `.tseg` is cleaned up and the original segment and tier
/// records stay intact.
#[test]
fn archive_to_tape_manifest_swap_error_preserves_segment_and_tier_records() {
    let dir = std::env::temp_dir().join(format!(
        "archive-tape-swap-err-{}",
        TraceId::new_random().to_hex()
    ));
    let cfg = archive_crash_config(&dir);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let spans: Vec<Span> = (0..10u64)
        .map(|i| unversioned_span(i + 1, if i == 0 { "drop" } else { "keep" }, &format!("sp_{i}")))
        .collect();
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    db.query("DELETE FROM spans WHERE user_id = 'drop'")
        .unwrap();
    assert!(!dir.join("lww_unreconciled").exists());

    // Cause MANIFEST swap inside replace_segment to fail.
    let manifest_tmp = dir.join("segments").join("MANIFEST.tmp");
    fs::create_dir(&manifest_tmp).unwrap();
    let tape = dir.join("blocked.ttape");
    let swap_err = db
        .query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
        .expect_err("MANIFEST swap must fail when MANIFEST.tmp is a directory");
    // `write_manifest_refs` opens `MANIFEST.tmp` via `File::create`, which fails with
    // `IsADirectory` on Unix and `PermissionDenied` on Windows (never `InvalidArgument`).
    assert!(
        matches!(
            swap_err,
            crate::error::DbError::Io(ref io_err)
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::IsADirectory | std::io::ErrorKind::PermissionDenied
                )
        ),
        "expected MANIFEST.tmp swap I/O error (IsADirectory/PermissionDenied), got {swap_err:?}"
    );
    assert!(
        !tape.exists(),
        "failed MANIFEST swap must abort before writing the tape file"
    );
    assert_eq!(
        count(&db),
        9,
        "failed MANIFEST swap must not duplicate rows"
    );
    assert_eq!(
        count_tseg_files(&dir),
        1,
        "failed MANIFEST swap must delete unlisted replacement .tseg"
    );
    {
        let inner = db.inner.read().unwrap();
        assert!(
            !inner.tier_manager.records.contains_key(&2),
            "tier_manager must not register an uncommitted segment ID"
        );
        assert!(inner.tier_manager.records.contains_key(&1));
    }

    // After unblocking MANIFEST commits, ARCHIVE TO TAPE commits segment 2 with an accurate tier record.
    fs::remove_dir(&manifest_tmp).unwrap();
    db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
        .unwrap();
    assert_eq!(count(&db), 9);
    assert_eq!(count_tseg_files(&dir), 1);
    {
        let inner = db.inner.read().unwrap();
        assert!(!inner.tier_manager.records.contains_key(&1));
        let rec = inner
            .tier_manager
            .records
            .get(&2)
            .expect("committed replacement segment must be registered in tier_manager");
        assert_eq!(rec.row_count, 9);
    }
    drop(db);

    let reopened = TrajectDb::open(cfg).unwrap();
    assert_eq!(count(&reopened), 9);
    assert_eq!(count_tseg_files(&dir), 1);
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}


fn plain_restore_race_db(tag: &str) -> (PathBuf, DbConfig, TrajectDb) {
    let dir = std::env::temp_dir().join(format!(
        "tdb-restore-beside-write-{tag}-{}",
        TraceId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    let mut cfg = DbConfig::new(dir.join("data"));
    cfg.copy_allowed_dir = Some(dir.clone());
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg.clone()).unwrap();
    (dir, cfg, db)
}

fn plain_restore_race_span(tid: TraceId, sid: SpanId, name: &str) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.into(),
        user_id: "bob".into(),
        start_ns: 1_700_000_000_000_000_001,
        end_ns: 1_700_000_000_000_000_101,
        ..Span::default()
    }
}

#[test]
fn restore_waits_for_concurrent_lww_write_with_version() {
    let (dir, cfg, db) = plain_restore_race_db("lww-ver");
    let data_dir = dir.join("data");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let orig = plain_restore_race_span(tid, sid, "orig_name");
    db.ingest_span(orig.clone()).unwrap();
    let tape = dir.join("offload.ttape");
    db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", sql_path(&tape)))
        .unwrap();
    assert_eq!(count(&db), 0);
    assert!(!data_dir.join("lww_unreconciled").exists());

    let mut updated = orig;
    updated.name = "newer_name".into();
    updated
        .attributes
        .insert("_version".into(), JsonValue::Int(1));

    let (entered, release) = hook(&db, "lww_files_read");
    let writer_db = db.clone();
    let writer = std::thread::spawn(move || writer_db.ingest_spans_lww(vec![updated]));
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(!data_dir.join("lww_unreconciled").exists());

    let (restore_done_tx, restore_done_rx) = mpsc::channel();
    let restorer_db = db.clone();
    let tape_clone = tape.clone();
    let restorer = std::thread::spawn(move || {
        let res = restorer_db.restore_from_tape(&tape_clone);
        let _ = restore_done_tx.send(res);
    });

    assert!(
        restore_done_rx.recv_timeout(Duration::from_secs(3)).is_err(),
        "restore must still wait after 3s while ingest_spans_lww holds dedup_import_lock"
    );
    assert_eq!(count(&db), 0);

    release.send(()).unwrap();
    writer.join().unwrap().unwrap();
    restore_done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("restore must finish after write releases")
        .unwrap();
    restorer.join().unwrap();

    let check = |d: &TrajectDb, stage: &str| {
        assert_eq!(count(d), 1, "expected count 1 ({stage})");
        let rows = d.query("SELECT name FROM spans").unwrap().rows;
        assert_eq!(rows.len(), 1, "expected 1 row ({stage})");
        assert_eq!(rows[0][0].as_str(), Some("newer_name"), "expected newer name ({stage})");
    };
    check(&db, "after restore");
    db.flush().unwrap();
    check(&db, "after flush");
    drop(db);

    let reopened = TrajectDb::open(cfg).unwrap();
    check(&reopened, "after reopen");
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn restore_waits_for_concurrent_sql_insert_without_version() {
    let (dir, cfg, db) = plain_restore_race_db("sql-plain");
    let data_dir = dir.join("data");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let orig = plain_restore_race_span(tid, sid, "plain_name");
    db.ingest_span(orig.clone()).unwrap();
    let tape = dir.join("offload.ttape");
    db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", sql_path(&tape)))
        .unwrap();
    assert_eq!(count(&db), 0);
    assert!(!data_dir.join("lww_unreconciled").exists());

    let insert_sql = format!(
        "INSERT INTO spans (trace_id, span_id, name, user_id, start_ns, end_ns) VALUES ('{}', '{}', 'plain_name', 'bob', {}, {})",
        tid.to_hex(),
        sid.to_hex(),
        orig.start_ns,
        orig.end_ns,
    );
    let (entered, release) = hook(&db, "lww_files_read");
    let writer_db = db.clone();
    let writer = std::thread::spawn(move || writer_db.query(&insert_sql));
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(!data_dir.join("lww_unreconciled").exists());

    let (restore_done_tx, restore_done_rx) = mpsc::channel();
    let restorer_db = db.clone();
    let tape_clone = tape.clone();
    let restorer = std::thread::spawn(move || {
        let res = restorer_db.restore_from_tape(&tape_clone);
        let _ = restore_done_tx.send(res);
    });

    assert!(
        restore_done_rx.recv_timeout(Duration::from_secs(3)).is_err(),
        "restore must still wait after 3s while SQL INSERT holds dedup_import_lock"
    );
    assert_eq!(count(&db), 0);

    release.send(()).unwrap();
    writer.join().unwrap().unwrap();
    restore_done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("restore must finish after SQL INSERT releases")
        .unwrap();
    restorer.join().unwrap();

    assert_eq!(count(&db), 1, "expected count 1 after restore");
    db.flush().unwrap();
    assert_eq!(count(&db), 1, "expected count 1 after flush");
    drop(db);

    let reopened = TrajectDb::open(cfg).unwrap();
    assert_eq!(count(&reopened), 1, "expected count 1 after reopen");
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn restore_waiting_on_scrub_does_not_block_lww_write() {
    let (dir, _cfg, db) = plain_restore_race_db("scrub-lock-order");
    let data_dir = dir.join("data");
    let orig = plain_restore_race_span(TraceId::new_random(), SpanId::new_random(), "scrub_orig");
    db.ingest_span(orig).unwrap();
    let tape = dir.join("offload.ttape");
    db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", sql_path(&tape)))
        .unwrap();
    assert_eq!(count(&db), 0);
    assert!(!data_dir.join("lww_unreconciled").exists());

    let (scrub_entered, scrub_release) = hook(&db, "scrub");
    let scrub_db = db.clone();
    let scrubber = std::thread::spawn(move || scrub_db.verify_integrity());
    scrub_entered.recv_timeout(Duration::from_secs(10)).unwrap();

    let (restore_done_tx, restore_done_rx) = mpsc::channel();
    let restorer_db = db.clone();
    let tape_clone = tape.clone();
    let restorer = std::thread::spawn(move || {
        let res = restorer_db.restore_from_tape(&tape_clone);
        let _ = restore_done_tx.send(res);
    });

    assert!(
        restore_done_rx.recv_timeout(Duration::from_secs(3)).is_err(),
        "restore must still wait after 3s while integrity scrub holds merkle_generation"
    );

    let (write_done_tx, write_done_rx) = mpsc::channel();
    let writer_db = db.clone();
    let fresh = plain_restore_race_span(TraceId::new_random(), SpanId::new_random(), "concurrent_write");
    let writer = std::thread::spawn(move || {
        let res = writer_db.ingest_spans_lww(vec![fresh]);
        let _ = write_done_tx.send(res);
    });

    let write_res = write_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("ingest_spans_lww must return within 5s before scrub is released");
    write_res.unwrap();

    scrub_release.send(()).unwrap();
    restore_done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("restore must finish after scrub releases")
        .unwrap();
    writer.join().unwrap();
    restorer.join().unwrap();
    let scrub_report = scrubber.join().unwrap().unwrap();
    assert!(scrub_report.is_healthy(), "{scrub_report:?}");
    assert_eq!(count(&db), 2);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

const APPLY_RETENTION_CRASH_DIR_ENV: &str = "TRAJECTDB_APPLY_RETENTION_CRASH_DIR";

fn unversioned_span_at(start_ns: u64, user_id: &str, name: &str) -> Span {
    let sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: user_id.into(),
        name: name.into(),
        start_ns,
        end_ns: start_ns + 500,
        ..Span::default()
    };
    assert!(
        !sp.attributes.contains_key("_version"),
        "test spans must not carry _version"
    );
    sp
}

fn retention_crash_config(dir: &std::path::Path) -> DbConfig {
    let mut cfg = archive_crash_config(dir);
    cfg.vector_dim = 8;
    cfg.auto_sketch_embeddings = false;
    cfg
}

fn copy_dir_without_lock(src: &std::path::Path, dst: &std::path::Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        // Lock files are held without sharing on Windows, and an open creates them again.
        if name.to_string_lossy().ends_with(".lock") {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let ft = entry.file_type().unwrap();
        if ft.is_dir() {
            copy_dir_without_lock(&from, &to);
        } else if ft.is_file() {
            fs::copy(&from, &to).unwrap();
        }
    }
}

#[test]
fn apply_retention_crash_child() {
    let Some(dir) = std::env::var_os(APPLY_RETENTION_CRASH_DIR_ENV) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let db = TrajectDb::open(retention_crash_config(&dir)).expect("open retention crash child db");
    match db.query("APPLY RETENTION") {
        Ok(_) => panic!("armed apply_retention crash point was not reached (query succeeded)"),
        Err(err) => {
            panic!("armed apply_retention crash point was not reached (query error: {err:?})")
        }
    }
}

fn run_apply_retention_crash_child(dir: &std::path::Path, point: &str) {
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::apply_retention_crash_child"),
        None => "apply_retention_crash_child".to_string(),
    };
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(APPLY_RETENTION_CRASH_DIR_ENV, dir)
        .env(crate::fault_hooks::ABORT_AT_ENV, point)
        .output()
        .expect("spawn apply_retention crash child");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(&format!("crash point '{point}' reached")),
        "child must abort at '{point}'; status={:?}, stderr={stderr}",
        out.status
    );
}

fn assert_apply_retention_crash_recovery(point: &str, expect_rewritten_segment: bool) {
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("apply-retention-crash-{point}-{nonce}"));
    let dir_l2 = std::env::temp_dir().join(format!("apply-retention-crash-l2-{point}-{nonce}"));
    let dir_l3 = std::env::temp_dir().join(format!("apply-retention-crash-l3-{point}-{nonce}"));
    let dir_pf = std::env::temp_dir().join(format!("apply-retention-crash-pf-{point}-{nonce}"));
    let dir_pf_reopen =
        std::env::temp_dir().join(format!("apply-retention-crash-pf2-{point}-{nonce}"));
    let cfg = retention_crash_config(&dir);
    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let keep_vec = vec![1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let old_vec = vec![0.0f32, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let extra_vec = vec![0.0f32, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let mut keep_ids: HashSet<(TraceId, SpanId)> = HashSet::new();
    let mut old_ids: HashSet<(TraceId, SpanId)> = HashSet::new();
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let mut spans = Vec::with_capacity(10);
        for i in 0..5u64 {
            let mut sp = unversioned_span_at(old_ns + i * 1_000, "keep", &format!("keep_{i}"));
            sp.embedding = Some(keep_vec.clone());
            keep_ids.insert((sp.trace_id, sp.span_id));
            spans.push(sp);
        }
        for i in 0..5u64 {
            let mut sp =
                unversioned_span_at(old_ns + (5 + i) * 1_000, "old", &format!("old_{i}"));
            sp.embedding = Some(old_vec.clone());
            old_ids.insert((sp.trace_id, sp.span_id));
            spans.push(sp);
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        assert!(!dir.join("lww_unreconciled").exists());
        assert_eq!(count_tseg_files(&dir), 1);
        db.set_retention_policy(RetentionPolicy {
            policy_id: "default_retention".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "keep_user".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .unwrap();
    }

    run_apply_retention_crash_child(&dir, point);

    // Shard at level 2: unchanged (replayed retention record still leaves expired IDs in HNSW).
    copy_dir_without_lock(&dir, &dir_l2);
    fs::write(
        dir_l2.join(RAFT_APPLY_LEVEL_STATE_FILE),
        crate::cluster::apply_level::encode_apply_level_state(2),
    )
    .unwrap();
    {
        let reopened_l2 = TrajectDb::open(retention_crash_config(&dir_l2)).unwrap();
        let l2_hits = reopened_l2.search_vector_raw(&old_vec, 10).unwrap();
        assert!(
            l2_hits
                .iter()
                .any(|h| old_ids.contains(&(h.trace_id, h.span_id))),
            "shard at level 2 must preserve v1.13.2 behavior after crash at {point}"
        );
    }

    // Shard at level 3: fixed (expired IDs are cleaned on reopen and stay gone after publisher flush).
    copy_dir_without_lock(&dir, &dir_l3);
    fs::write(
        dir_l3.join(RAFT_APPLY_LEVEL_STATE_FILE),
        crate::cluster::apply_level::encode_apply_level_state(3),
    )
    .unwrap();
    {
        let reopened_l3 = TrajectDb::open(retention_crash_config(&dir_l3)).unwrap();
        let l3_old_hits = reopened_l3.search_vector_raw(&old_vec, 10).unwrap();
        assert!(
            l3_old_hits
                .iter()
                .all(|h| !old_ids.contains(&(h.trace_id, h.span_id))),
            "shard at level 3 must return no expired IDs after crash at {point}"
        );
        let l3_keep_hits = reopened_l3.search_vector_raw(&keep_vec, 10).unwrap();
        assert_eq!(
            l3_keep_hits
                .iter()
                .filter(|h| keep_ids.contains(&(h.trace_id, h.span_id)))
                .count(),
            5
        );
    }

    // Copy crashed directory to test one ingest + flush_with_mode(false) + reopen without flush.
    copy_dir_without_lock(&dir, &dir_pf);
    {
        let pf_db = TrajectDb::open(retention_crash_config(&dir_pf)).unwrap();
        let mut extra = unversioned_span_at(now, "keep", "extra_after_crash");
        extra.embedding = Some(extra_vec.clone());
        pf_db.ingest_spans(vec![extra]).unwrap();
        pf_db.flush_with_mode(false).unwrap();
        copy_dir_without_lock(&dir_pf, &dir_pf_reopen);
    }
    {
        let pf_reopened = TrajectDb::open(retention_crash_config(&dir_pf_reopen)).unwrap();
        let pf_old_hits = pf_reopened.search_vector_raw(&old_vec, 10).unwrap();
        assert!(
            pf_old_hits
                .iter()
                .all(|h| !old_ids.contains(&(h.trace_id, h.span_id))),
            "reopen after ingest + flush_with_mode(false) must return no expired IDs ({point})"
        );
        let pf_keep_hits = pf_reopened.search_vector_raw(&keep_vec, 10).unwrap();
        assert_eq!(
            pf_keep_hits
                .iter()
                .filter(|h| keep_ids.contains(&(h.trace_id, h.span_id)))
                .count(),
            5,
            "reopen after ingest + flush_with_mode(false) must keep all living vectors ({point})"
        );
    }

    // Reopen must sweep any unlisted segment, replay logged expiry if needed, and keep 5 `keep`
    // spans, 0 `old` spans, and 1 `.tseg` file.
    let reopened = TrajectDb::open(cfg.clone()).unwrap();
    let old_hits = reopened.search_vector_raw(&old_vec, 10).unwrap();
    assert!(
        old_hits
            .iter()
            .all(|h| !old_ids.contains(&(h.trace_id, h.span_id))),
        "reopen after retention crash at {point} must return no expired ID from search_vector_raw"
    );
    let keep_hits = reopened.search_vector_raw(&keep_vec, 10).unwrap();
    assert_eq!(
        keep_hits
            .iter()
            .filter(|h| keep_ids.contains(&(h.trace_id, h.span_id)))
            .count(),
        5,
        "reopen after retention crash at {point} must still find all 5 kept vectors"
    );
    assert!(
        !dir.join("lww_unreconciled").exists(),
        "store must stay unmarked so any duplicated rows are not hidden by LWW dedup"
    );
    assert_eq!(
        count(&reopened),
        5,
        "reopen after retention crash at {point} must keep 5 spans without duplication"
    );
    let keep_count = reopened
        .query("SELECT count() FROM spans WHERE user_id = 'keep'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let old_count = reopened
        .query("SELECT count() FROM spans WHERE user_id = 'old'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(keep_count, 5);
    assert_eq!(old_count, 0);
    assert_eq!(
        count_tseg_files(&dir),
        1,
        "reopen after retention crash at {point} must leave exactly 1 .tseg file"
    );
    {
        let inner = reopened.inner.read().unwrap();
        assert_eq!(inner.columnar.segments.len(), 1);
        if expect_rewritten_segment {
            assert_eq!(inner.columnar.segments[0].zonemap.segment_id, 2);
            assert_eq!(inner.columnar.segments[0].deleted_row_count(), 0);
            assert!(
                inner.tier_manager.records.contains_key(&2),
                "startup must register replacement segment in tier_manager"
            );
        } else {
            assert_eq!(inner.columnar.segments[0].zonemap.segment_id, 1);
            assert_eq!(inner.columnar.segments[0].deleted_row_count(), 5);
        }
    }

    // A follow-up APPLY RETENTION must succeed cleanly and keep 5 `keep`, 0 `old`, 1 `.tseg`.
    reopened.query("APPLY RETENTION").unwrap();
    assert_eq!(count(&reopened), 5);
    assert_eq!(count_tseg_files(&dir), 1);
    drop(reopened);
    let _ = fs::remove_dir_all(dir);
    let _ = fs::remove_dir_all(dir_l2);
    let _ = fs::remove_dir_all(dir_l3);
    let _ = fs::remove_dir_all(dir_pf);
    let _ = fs::remove_dir_all(dir_pf_reopen);
}

#[test]
fn apply_retention_crash_before_manifest_keeps_live_spans_and_one_segment() {
    assert_apply_retention_crash_recovery("hot_merge_after_tdv_before_manifest", false);
}

#[test]
fn apply_retention_crash_after_manifest_keeps_live_spans_and_one_segment() {
    assert_apply_retention_crash_recovery("hot_merge_after_manifest_before_tdv_activate", true);
}

#[test]
fn reclaim_tdv_deletes_old_remote_and_respects_remote_manifest() {
    use crate::storage::fst_index::tidx_key_for_segment_key;
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use std::sync::atomic::AtomicBool;

    struct ToggleFailDeleteStore {
        inner: Arc<InMemoryObjectStore>,
        fail_delete: AtomicBool,
    }

    impl ObjectStore for ToggleFailDeleteStore {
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
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            if self.fail_delete.load(Ordering::Acquire) {
                return Err(DbError::Storage(format!("simulated delete error for {key}")));
            }
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    // 1. Standalone store (`!follows_remote_manifest()`): a segment with both local file and
    //    stale remote copy (as after a crash inside `mark_segment_cold`) has its remote object
    //    and `.tidx` deleted after `reclaim_tdv_segments_matching` replaces the segment.
    {
        let dir = std::env::temp_dir().join(format!(
            "reclaim-old-remote-del-{}",
            TraceId::new_random().to_hex()
        ));
        let mem = Arc::new(InMemoryObjectStore::new());
        let store = Arc::new(ToggleFailDeleteStore {
            inner: Arc::clone(&mem),
            fail_delete: AtomicBool::new(false),
        });
        let mut cfg = archive_crash_config(&dir);
        cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        let db = TrajectDb::open(cfg).unwrap();
        let spans: Vec<Span> = (0..10u64)
            .map(|i| unversioned_span(i + 1, if i == 0 { "drop" } else { "keep" }, &format!("sp_{i}")))
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();

        let rkey = "cold/test-node/segments/seg_00000001.tseg".to_string();
        let tidx_key = tidx_key_for_segment_key(&rkey);
        {
            let mut inner = db.inner.write().unwrap();
            assert!(!inner.columnar.follows_remote_manifest());
            let local_path = inner.columnar.segments[0].path.clone();
            let local_bytes = fs::read(&local_path).unwrap();
            store.put(&rkey, &local_bytes).unwrap();
            store.put(&tidx_key, b"dummy-tidx").unwrap();
            inner
                .columnar
                .mark_segment_cold(1, rkey.clone(), Arc::clone(&store) as Arc<dyn ObjectStore>)
                .unwrap();
            // Restore local `.tseg` to simulate a crash inside `mark_segment_cold` after
            // `commit_manifest` and before unlinking the local file.
            fs::write(&local_path, &local_bytes).unwrap();
            assert!(!inner.columnar.segments[0].is_cold_remote());
        }
        db.query("DELETE FROM spans WHERE user_id = 'drop'").unwrap();
        let tape = dir.join("reclaim_remote.ttape");
        db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
            .unwrap();
        assert_eq!(count(&db), 9);
        assert_eq!(count_tseg_files(&dir), 1);
        assert!(
            !mem.exists(&rkey).unwrap(),
            "reclaim_tdv_segments_matching must delete replaced old remote .tseg"
        );
        assert!(
            !mem.exists(&tidx_key).unwrap(),
            "reclaim_tdv_segments_matching must delete replaced old remote .tidx"
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    // 2. Delete error in `reclaim_tdv_segments_matching` is logged only and does not fail reclaim.
    {
        let dir = std::env::temp_dir().join(format!(
            "reclaim-old-remote-err-{}",
            TraceId::new_random().to_hex()
        ));
        let mem = Arc::new(InMemoryObjectStore::new());
        let store = Arc::new(ToggleFailDeleteStore {
            inner: Arc::clone(&mem),
            fail_delete: AtomicBool::new(true),
        });
        let mut cfg = archive_crash_config(&dir);
        cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        let db = TrajectDb::open(cfg).unwrap();
        let spans: Vec<Span> = (0..10u64)
            .map(|i| unversioned_span(i + 1, if i == 0 { "drop" } else { "keep" }, &format!("sp_{i}")))
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();

        let rkey = "cold/test-node/segments/seg_00000001.tseg".to_string();
        let tidx_key = tidx_key_for_segment_key(&rkey);
        {
            let mut inner = db.inner.write().unwrap();
            let local_path = inner.columnar.segments[0].path.clone();
            let local_bytes = fs::read(&local_path).unwrap();
            store.put(&rkey, &local_bytes).unwrap();
            store.put(&tidx_key, b"dummy-tidx").unwrap();
            inner
                .columnar
                .mark_segment_cold(1, rkey.clone(), Arc::clone(&store) as Arc<dyn ObjectStore>)
                .unwrap();
            fs::write(&local_path, &local_bytes).unwrap();
            assert!(!inner.columnar.segments[0].is_cold_remote());
        }
        db.query("DELETE FROM spans WHERE user_id = 'drop'").unwrap();
        let tape = dir.join("reclaim_remote_err.ttape");
        db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
            .unwrap();
        assert_eq!(count(&db), 9);
        assert_eq!(count_tseg_files(&dir), 1);
        assert!(mem.exists(&rkey).unwrap());
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    // 3. Store following a remote manifest (`follows_remote_manifest() == true`): `old_remote`
    //    and its `.tidx` must NOT be deleted directly.
    {
        let dir = std::env::temp_dir().join(format!(
            "reclaim-old-remote-manifest-{}",
            TraceId::new_random().to_hex()
        ));
        let mem = Arc::new(InMemoryObjectStore::new());
        let store = Arc::new(ToggleFailDeleteStore {
            inner: Arc::clone(&mem),
            fail_delete: AtomicBool::new(false),
        });
        let mut cfg = archive_crash_config(&dir);
        cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "reclaim_remote_guard".into();
        let db = TrajectDb::open(cfg).unwrap();
        let spans: Vec<Span> = (0..10u64)
            .map(|i| unversioned_span(i + 1, if i == 0 { "drop" } else { "keep" }, &format!("sp_{i}")))
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();

        let (rkey, tidx_key) = {
            let inner = db.inner.read().unwrap();
            assert!(inner.columnar.follows_remote_manifest());
            let seg = &inner.columnar.segments[0];
            let rkey = seg.remote_key.clone().expect("object_store_primary remote key");
            let tidx_key = tidx_key_for_segment_key(&rkey);
            // Ensure local `.tseg` exists alongside remote copy so `!seg.is_cold_remote()`.
            if !seg.path.exists() {
                let bytes = store.get(&rkey).unwrap();
                fs::write(&seg.path, bytes).unwrap();
            }
            if !store.exists(&tidx_key).unwrap() {
                store.put(&tidx_key, b"dummy-tidx").unwrap();
            }
            assert!(!seg.is_cold_remote());
            (rkey, tidx_key)
        };
        db.query("DELETE FROM spans WHERE user_id = 'drop'").unwrap();
        let tape = dir.join("reclaim_remote_manifest.ttape");
        db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
            .unwrap();
        assert_eq!(count(&db), 9);
        assert!(
            mem.exists(&rkey).unwrap(),
            "reclaim_tdv_segments_matching must NOT delete old remote .tseg when follows_remote_manifest() is true"
        );
        assert!(
            mem.exists(&tidx_key).unwrap(),
            "reclaim_tdv_segments_matching must NOT delete old remote .tidx when follows_remote_manifest() is true"
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }
}


#[test]
fn reclaim_tdv_zero_live_deletes_old_remote_and_respects_remote_manifest() {
    use crate::storage::fst_index::tidx_key_for_segment_key;
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use std::sync::atomic::AtomicBool;

    struct ToggleFailDeleteStore {
        inner: Arc<InMemoryObjectStore>,
        fail_delete: AtomicBool,
    }

    impl ObjectStore for ToggleFailDeleteStore {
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
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            if self.fail_delete.load(Ordering::Acquire) {
                return Err(DbError::Storage(format!("simulated delete error for {key}")));
            }
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    // 1. Standalone store (`!follows_remote_manifest()`): a 0-live segment with both local file
    //    and remote copy has its remote `.tseg` and `.tidx` deleted when reclaimed.
    {
        let dir = std::env::temp_dir().join(format!(
            "reclaim-zero-live-remote-del-{}",
            TraceId::new_random().to_hex()
        ));
        let mem = Arc::new(InMemoryObjectStore::new());
        let store = Arc::new(ToggleFailDeleteStore {
            inner: Arc::clone(&mem),
            fail_delete: AtomicBool::new(false),
        });
        let mut cfg = archive_crash_config(&dir);
        cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        let db = TrajectDb::open(cfg).unwrap();

        let drop_spans: Vec<Span> = (0..4u64)
            .map(|i| unversioned_span(i + 1, "drop", &format!("drop_{i}")))
            .collect();
        db.ingest_spans(drop_spans).unwrap();
        db.flush().unwrap();

        let keep_spans: Vec<Span> = (0..3u64)
            .map(|i| unversioned_span(10 + i, "keep", &format!("keep_{i}")))
            .collect();
        db.ingest_spans(keep_spans).unwrap();
        db.flush().unwrap();

        let rkey = "cold/test-node/segments/seg_00000001.tseg".to_string();
        let tidx_key = tidx_key_for_segment_key(&rkey);
        {
            let mut inner = db.inner.write().unwrap();
            assert!(!inner.columnar.follows_remote_manifest());
            let local_path = inner.columnar.segments[0].path.clone();
            let local_bytes = fs::read(&local_path).unwrap();
            store.put(&rkey, &local_bytes).unwrap();
            store.put(&tidx_key, b"dummy-tidx").unwrap();
            inner
                .columnar
                .mark_segment_cold(1, rkey.clone(), Arc::clone(&store) as Arc<dyn ObjectStore>)
                .unwrap();
            fs::write(&local_path, &local_bytes).unwrap();
            assert!(!inner.columnar.segments[0].is_cold_remote());
        }

        // Soft-delete every row in segment 1 via `.tdv` so it remains mounted with 0 live rows.
        db.inner.write().unwrap().columnar.soft_delete_rows_in_segment(1, &[0, 1, 2, 3]).unwrap();
        {
            let inner = db.inner.read().unwrap();
            assert_eq!(inner.columnar.segments[0].live_row_count(), 0);
            assert_eq!(inner.columnar.segments[0].deleted_row_count(), 4);
        }

        let tape = dir.join("reclaim_zero_live.ttape");
        db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
            .unwrap();
        assert_eq!(count(&db), 3);
        assert_eq!(count_tseg_files(&dir), 1);
        assert!(
            !mem.exists(&rkey).unwrap(),
            "zero-live reclaim must delete replaced old remote .tseg"
        );
        assert!(
            !mem.exists(&tidx_key).unwrap(),
            "zero-live reclaim must delete replaced old remote .tidx"
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    // 2. Delete error on 0-live remote cleanup is logged only and does not fail reclaim.
    {
        let dir = std::env::temp_dir().join(format!(
            "reclaim-zero-live-remote-err-{}",
            TraceId::new_random().to_hex()
        ));
        let mem = Arc::new(InMemoryObjectStore::new());
        let store = Arc::new(ToggleFailDeleteStore {
            inner: Arc::clone(&mem),
            fail_delete: AtomicBool::new(true),
        });
        let mut cfg = archive_crash_config(&dir);
        cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        let db = TrajectDb::open(cfg).unwrap();

        let drop_spans: Vec<Span> = (0..4u64)
            .map(|i| unversioned_span(i + 1, "drop", &format!("drop_{i}")))
            .collect();
        db.ingest_spans(drop_spans).unwrap();
        db.flush().unwrap();

        let keep_spans: Vec<Span> = (0..3u64)
            .map(|i| unversioned_span(10 + i, "keep", &format!("keep_{i}")))
            .collect();
        db.ingest_spans(keep_spans).unwrap();
        db.flush().unwrap();

        let rkey = "cold/test-node/segments/seg_00000001.tseg".to_string();
        let tidx_key = tidx_key_for_segment_key(&rkey);
        {
            let mut inner = db.inner.write().unwrap();
            let local_path = inner.columnar.segments[0].path.clone();
            let local_bytes = fs::read(&local_path).unwrap();
            store.put(&rkey, &local_bytes).unwrap();
            store.put(&tidx_key, b"dummy-tidx").unwrap();
            inner
                .columnar
                .mark_segment_cold(1, rkey.clone(), Arc::clone(&store) as Arc<dyn ObjectStore>)
                .unwrap();
            fs::write(&local_path, &local_bytes).unwrap();
        }
        db.inner.write().unwrap().columnar.soft_delete_rows_in_segment(1, &[0, 1, 2, 3]).unwrap();
        let tape = dir.join("reclaim_zero_live_err.ttape");
        db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
            .unwrap();
        assert_eq!(count(&db), 3);
        assert_eq!(count_tseg_files(&dir), 1);
        assert!(mem.exists(&rkey).unwrap());
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    // 3. Store following a remote manifest (`follows_remote_manifest() == true`): 0-live reclaim
    //    must NOT delete remote `.tseg` or `.tidx` directly.
    {
        let dir = std::env::temp_dir().join(format!(
            "reclaim-zero-live-remote-manifest-{}",
            TraceId::new_random().to_hex()
        ));
        let mem = Arc::new(InMemoryObjectStore::new());
        let store = Arc::new(ToggleFailDeleteStore {
            inner: Arc::clone(&mem),
            fail_delete: AtomicBool::new(false),
        });
        let mut cfg = archive_crash_config(&dir);
        cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "reclaim_zero_live_guard".into();
        let db = TrajectDb::open(cfg).unwrap();

        let drop_spans: Vec<Span> = (0..4u64)
            .map(|i| unversioned_span(i + 1, "drop", &format!("drop_{i}")))
            .collect();
        db.ingest_spans(drop_spans).unwrap();
        db.flush().unwrap();

        let keep_spans: Vec<Span> = (0..3u64)
            .map(|i| unversioned_span(10 + i, "keep", &format!("keep_{i}")))
            .collect();
        db.ingest_spans(keep_spans).unwrap();
        db.flush().unwrap();

        let (rkey, tidx_key) = {
            let inner = db.inner.read().unwrap();
            assert!(inner.columnar.follows_remote_manifest());
            for s in &inner.columnar.segments {
                if !s.path.exists()
                    && let Some(ref k) = s.remote_key
                {
                    let bytes = store.get(k).unwrap();
                    fs::write(&s.path, bytes).unwrap();
                }
            }
            let seg = &inner.columnar.segments[0];
            let rkey = seg.remote_key.clone().expect("object_store_primary remote key");
            let tidx_key = tidx_key_for_segment_key(&rkey);
            if !store.exists(&tidx_key).unwrap() {
                store.put(&tidx_key, b"dummy-tidx").unwrap();
            }
            assert!(!seg.is_cold_remote());
            (rkey, tidx_key)
        };
        db.inner.write().unwrap().columnar.soft_delete_rows_in_segment(1, &[0, 1, 2, 3]).unwrap();
        let tape = dir.join("reclaim_zero_live_manifest.ttape");
        db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
            .unwrap();
        assert_eq!(count(&db), 3);
        assert!(
            mem.exists(&rkey).unwrap(),
            "zero-live reclaim must NOT delete remote .tseg when follows_remote_manifest() is true"
        );
        assert!(
            mem.exists(&tidx_key).unwrap(),
            "zero-live reclaim must NOT delete remote .tidx when follows_remote_manifest() is true"
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }
}


fn mount_duplicate_id_local_segment(
    db: &TrajectDb,
    dir: &std::path::Path,
    seg_id: u64,
    peer_fname: &str,
    spans: &[Span],
) -> PathBuf {
    use crate::storage::columnar_seg::ColumnarSegment;
    use crate::storage::fst_index::tidx_path_for_segment;

    let stage = dir.join(format!("dup_stage_{peer_fname}"));
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).unwrap();
    let max_lsn = db.flushed_lsn().max(1);
    let written = ColumnarSegment::write(&stage, seg_id, 1, max_lsn, spans).unwrap();
    let src_path = written.path.clone();
    drop(written);

    let dest = dir.join("segments").join(peer_fname);
    fs::copy(&src_path, &dest).unwrap();
    let src_tidx = tidx_path_for_segment(&src_path);
    if src_tidx.exists() {
        fs::copy(&src_tidx, tidx_path_for_segment(&dest)).unwrap();
    }
    let _ = fs::remove_dir_all(&stage);

    let peer_seg = ColumnarSegment::open(&dest).unwrap();
    assert_eq!(peer_seg.zonemap.segment_id, seg_id);
    db.inner
        .write()
        .unwrap()
        .columnar
        .swap_segments(vec![peer_seg], &[], 0)
        .unwrap();
    dest
}

#[test]
fn apply_retention_duplicate_segment_id_preserves_sibling_segment() {
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let fresh_ns = now.saturating_sub(60 * 1_000_000_000);

    // Run both orderings:
    // - `replace_first = true`:  segments = [mixed(id=1), peer(id=1)]
    // - `replace_first = false`: segments = [peer(id=1),  mixed(id=1)]
    for replace_first in [true, false] {
        let dir = std::env::temp_dir().join(format!(
            "ret-dup-seg-id-{replace_first}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let mixed_spans = vec![
            unversioned_span_at(old_ns + 1_000, "keep", "keep_0"),
            unversioned_span_at(old_ns + 2_000, "keep", "keep_1"),
            unversioned_span_at(old_ns + 3_000, "old", "old_0"),
            unversioned_span_at(old_ns + 4_000, "old", "old_1"),
        ];
        let peer_spans = vec![
            unversioned_span_at(fresh_ns + 1_000, "peer", "peer_0"),
            unversioned_span_at(fresh_ns + 2_000, "peer", "peer_1"),
            unversioned_span_at(fresh_ns + 3_000, "peer", "peer_2"),
        ];

        let peer_fname = if replace_first {
            db.ingest_spans(mixed_spans).unwrap();
            db.flush().unwrap();
            mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_peer.tseg", &peer_spans);
            "seg_00000001_peer.tseg"
        } else {
            db.ingest_spans(peer_spans).unwrap();
            db.flush().unwrap();
            mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_mixed.tseg", &mixed_spans);
            "seg_00000001.tseg"
        };

        {
            let inner = db.inner.read().unwrap();
            assert_eq!(inner.columnar.segments.len(), 2);
            assert_eq!(inner.columnar.segments[0].zonemap.segment_id, 1);
            assert_eq!(inner.columnar.segments[1].zonemap.segment_id, 1);
        }
        assert_eq!(count(&db), 7);

        db.set_retention_policy(RetentionPolicy {
            policy_id: "default_retention".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "keep_user".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .unwrap();

        let rep = db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(rep.get("expired").and_then(JsonValue::as_i64), Some(1));

        // Sibling segment with the same numeric segment_id must remain in MANIFEST and answers!
        let manifest_txt = fs::read_to_string(dir.join("segments").join("MANIFEST")).unwrap();
        assert!(
            manifest_txt.contains(peer_fname),
            "MANIFEST must keep sibling segment {peer_fname} (replace_first={replace_first}); manifest={manifest_txt}"
        );
        assert_eq!(count(&db), 5, "replace_first={replace_first}");
        let peer_cnt = db
            .query("SELECT count() FROM spans WHERE user_id = 'peer'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        let keep_cnt = db
            .query("SELECT count() FROM spans WHERE user_id = 'keep'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        let old_cnt = db
            .query("SELECT count() FROM spans WHERE user_id = 'old'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(peer_cnt, 3, "sibling rows must survive retention");
        assert_eq!(keep_cnt, 2);
        assert_eq!(old_cnt, 0);
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(count(&reopened), 5);
        assert_eq!(
            reopened
                .query("SELECT count() FROM spans WHERE user_id = 'peer'")
                .unwrap()
                .rows[0][0]
                .as_i64()
                .unwrap(),
            3
        );
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn archive_to_tape_duplicate_segment_id_preserves_sibling_segment() {
    let dir = std::env::temp_dir().join(format!(
        "archive-dup-seg-id-{}",
        TraceId::new_random().to_hex()
    ));
    let cfg = archive_crash_config(&dir);
    let db = TrajectDb::open(cfg.clone()).unwrap();

    // Segment A (id=1): 3 spans, 1 soft-deleted via `.tdv`.
    let seg_a_spans = vec![
        unversioned_span(1, "drop", "drop_0"),
        unversioned_span(2, "keep", "keep_0"),
        unversioned_span(3, "keep", "keep_1"),
    ];
    db.ingest_spans(seg_a_spans).unwrap();
    db.flush().unwrap();

    // Segment B (also id=1): 3 live `"peer"` spans, 0 deleted.
    let seg_b_spans = vec![
        unversioned_span(10, "peer", "peer_0"),
        unversioned_span(11, "peer", "peer_1"),
        unversioned_span(12, "peer", "peer_2"),
    ];
    mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_peer.tseg", &seg_b_spans);

    // Soft-delete the `drop` span in Segment A via SQL DELETE (creates `.tdv` on Segment A only).
    db.query("DELETE FROM spans WHERE user_id = 'drop'").unwrap();
    {
        let inner = db.inner.read().unwrap();
        assert_eq!(inner.columnar.segments[0].deleted_row_count(), 1);
        assert_eq!(inner.columnar.segments[1].deleted_row_count(), 0);
    }
    assert_eq!(count(&db), 5);

    let tape = dir.join("dup_id_archive.ttape");
    db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
        .unwrap();

    let manifest_txt = fs::read_to_string(dir.join("segments").join("MANIFEST")).unwrap();
    assert!(
        manifest_txt.contains("seg_00000001_peer.tseg"),
        "ARCHIVE TO TAPE must keep sibling segment seg_00000001_peer.tseg in MANIFEST; manifest={manifest_txt}"
    );
    assert_eq!(count(&db), 5);
    assert_eq!(
        db.query("SELECT count() FROM spans WHERE user_id = 'peer'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        3
    );
    assert_eq!(
        db.query("SELECT count() FROM spans WHERE user_id = 'keep'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        2
    );
    drop(db);

    let reopened = TrajectDb::open(cfg).unwrap();
    assert_eq!(count(&reopened), 5);
    assert_eq!(
        reopened
            .query("SELECT count() FROM spans WHERE user_id = 'peer'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        3
    );
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn retention_and_reclaim_execute_bucket_deletes_outside_write_lock() {
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};
    use std::sync::atomic::AtomicUsize;

    struct LockCheckingStore {
        inner: Arc<InMemoryObjectStore>,
        db_inner: Arc<std::sync::RwLock<Option<Arc<std::sync::RwLock<DbInner>>>>>,
        deletes_seen: AtomicUsize,
    }

    impl ObjectStore for LockCheckingStore {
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
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            if let Some(ref inner_lock) = *self.db_inner.read().unwrap() {
                assert!(
                    inner_lock.try_read().is_ok(),
                    "DB write lock must be released before deleting bucket object {key}"
                );
            }
            self.deletes_seen.fetch_add(1, Ordering::Relaxed);
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    // 1. `apply_retention` (both mixed and fully expired cold segments) deletes bucket objects
    //    only after releasing `db.inner` write lock.
    {
        let dir = std::env::temp_dir().join(format!(
            "ret-lockfree-del-{}",
            TraceId::new_random().to_hex()
        ));
        let mem = Arc::new(InMemoryObjectStore::new());
        let db_inner_slot = Arc::new(std::sync::RwLock::new(None));
        let store = Arc::new(LockCheckingStore {
            inner: Arc::clone(&mem),
            db_inner: Arc::clone(&db_inner_slot),
            deletes_seen: AtomicUsize::new(0),
        });
        let mut cfg = archive_crash_config(&dir);
        cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        let db = TrajectDb::open(cfg).unwrap();
        *db_inner_slot.write().unwrap() = Some(Arc::clone(&db.inner));

        let now = crate::model::ids::now_unix_nanos();
        let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
        db.ingest_spans(vec![
            unversioned_span_at(old_ns + 1_000, "keep", "k1"),
            unversioned_span_at(old_ns + 2_000, "old", "o1"),
        ])
        .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![unversioned_span_at(old_ns + 3_000, "old", "o2")])
            .unwrap();
        db.flush().unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "tier_cold".into(),
            warm_after_secs: None,
            cold_after_secs: Some(60),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .unwrap();
        db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(mem.list("cold/").unwrap().len(), 2);

        db.set_retention_policy(RetentionPolicy {
            policy_id: "expire_keep".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "keep_user".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .unwrap();
        db.apply_retention(None, None, Some(now)).unwrap();
        assert!(
            store.deletes_seen.load(Ordering::Relaxed) >= 2,
            "expected bucket deletes for both cold segments"
        );
        assert!(mem.list("cold/").unwrap().is_empty());
        *db_inner_slot.write().unwrap() = None;
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    // 2. `reclaim_tdv_segments_matching` (via `ARCHIVE TO TAPE`) deletes bucket objects only
    //    after releasing `db.inner` write lock.
    {
        let dir = std::env::temp_dir().join(format!(
            "reclaim-lockfree-del-{}",
            TraceId::new_random().to_hex()
        ));
        let mem = Arc::new(InMemoryObjectStore::new());
        let db_inner_slot = Arc::new(std::sync::RwLock::new(None));
        let store = Arc::new(LockCheckingStore {
            inner: Arc::clone(&mem),
            db_inner: Arc::clone(&db_inner_slot),
            deletes_seen: AtomicUsize::new(0),
        });
        let mut cfg = archive_crash_config(&dir);
        cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        let db = TrajectDb::open(cfg).unwrap();
        *db_inner_slot.write().unwrap() = Some(Arc::clone(&db.inner));

        db.ingest_spans(vec![
            unversioned_span(1, "drop", "d1"),
            unversioned_span(2, "keep", "k1"),
        ])
        .unwrap();
        db.flush().unwrap();

        let rkey = "cold/test-node/segments/seg_00000001.tseg".to_string();
        {
            let mut inner = db.inner.write().unwrap();
            let local_path = inner.columnar.segments[0].path.clone();
            let local_bytes = fs::read(&local_path).unwrap();
            store.put(&rkey, &local_bytes).unwrap();
            inner
                .columnar
                .mark_segment_cold(1, rkey.clone(), Arc::clone(&store) as Arc<dyn ObjectStore>)
                .unwrap();
            fs::write(&local_path, &local_bytes).unwrap();
        }
        db.query("DELETE FROM spans WHERE user_id = 'drop'").unwrap();
        let tape = dir.join("lockfree_reclaim.ttape");
        db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape)))
            .unwrap();
        assert!(
            store.deletes_seen.load(Ordering::Relaxed) >= 1,
            "expected deferred remote delete after reclaim"
        );
        assert!(!mem.exists(&rkey).unwrap());
        *db_inner_slot.write().unwrap() = None;
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }
}


#[test]
fn apply_retention_skips_missing_duplicate_id_segment_without_error() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use crate::storage::tiering::{RetentionPolicy, RetentionRule, StorageTier};

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let cold_ns = now.saturating_sub(120 * 1_000_000_000);
    let fresh_ns = now.saturating_sub(10 * 1_000_000_000);

    let keep_rule = || RetentionRule {
        rule_id: "keep_user".into(),
        match_field: "user_id".into(),
        match_value: Some("keep".into()),
        warm_after_secs: None,
        cold_after_secs: None,
        tape_after_secs: None,
        expire_after_secs: None,
        never_expire: true,
    };

    // Case 1: Cold tier with unattached store, attached store, and no store (metadata-only).
    // A duplicate-ID cold candidate must stay where it is so Segment A is rewritten cleanly
    // (keep=1, old_0=0, peer=2) both before and after reopen.
    for mode in ["unattached_cold", "attached_cold", "meta_only_cold"] {
      for apply_level in [None, Some(1u32), Some(2u32), Some(3u32)] {
        let level_label = match apply_level {
            None => "direct".to_string(),
            Some(lvl) => format!("level-{lvl}"),
        };
        let label = format!("{mode}-{level_label}");
        let dir = std::env::temp_dir().join(format!(
            "ret-dup-id-{label}-{}",
            TraceId::new_random().to_hex()
        ));
        let attached_store = Arc::new(InMemoryObjectStore::new());
        let mut cfg = archive_crash_config(&dir);
        if mode == "attached_cold" {
            cfg.cold_store = Some(Arc::clone(&attached_store) as Arc<dyn ObjectStore>);
        }
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let mixed_spans = vec![
            unversioned_span_at(old_ns + 1_000, "keep", "keep_0"),
            unversioned_span_at(old_ns + 2_000, "old", "old_0"),
        ];
        db.ingest_spans(mixed_spans).unwrap();
        db.flush().unwrap();

        let peer_spans = vec![
            unversioned_span_at(cold_ns + 1_000, "peer", "peer_0"),
            unversioned_span_at(cold_ns + 2_000, "peer", "peer_1"),
        ];
        mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_cold.tseg", &peer_spans);

        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_and_expire".into(),
            warm_after_secs: None,
            cold_after_secs: Some(60),
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![keep_rule()],
            created_ns: now,
        })
        .unwrap();

        let unattached_store = InMemoryObjectStore::new();
        let rep = {
            let _scope = apply_level.map(ApplyLevelScope::enter);
            match mode {
                "unattached_cold" => db.apply_retention(Some(&unattached_store), None, Some(now)),
                _ => db.apply_retention(None, None, Some(now)),
            }
        }
        .unwrap_or_else(|e| panic!("{label}: apply_retention failed: {e}"));

        assert_eq!(
            rep.get("moved_cold").and_then(JsonValue::as_i64),
            Some(0),
            "{mode}: duplicate-ID segment must not move to cold: {rep:?}"
        );
        assert_eq!(
            rep.get("expired").and_then(JsonValue::as_i64),
            Some(1),
            "{mode}: mixed Segment A must be rewritten without being removed by cold offload: {rep:?}"
        );
        assert!(
            unattached_store.list("cold/").unwrap().is_empty()
                && attached_store.list("cold/").unwrap().is_empty(),
            "{mode}: duplicate-ID segment must not upload a cold object"
        );
        if mode == "meta_only_cold" {
            let rec1 = db
                .tier_records()
                .unwrap()
                .into_iter()
                .find(|r| r.segment_id == 1)
                .expect("tier record for surviving segment_id=1");
            assert_ne!(
                rec1.tier,
                StorageTier::Cold,
                "{mode}: duplicate-ID segment must not change tier record to Cold"
            );
        }

        let manifest_txt = fs::read_to_string(dir.join("segments").join("MANIFEST")).unwrap();
        assert!(
            manifest_txt.contains("seg_00000001_cold.tseg"),
            "{mode}: sibling seg_00000001_cold.tseg must remain in MANIFEST; manifest={manifest_txt}"
        );
        assert_eq!(
            query_span_names(&db),
            vec!["keep_0", "peer_0", "peer_1"],
            "{mode}: keep=1, old_0=0, peer=2 before reopen"
        );
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(
            query_span_names(&reopened),
            vec!["keep_0", "peer_0", "peer_1"],
            "{mode}: keep=1, old_0=0, peer=2 after reopen"
        );
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
      }
    }

    // Case 2: Tape tier in `apply_retention` with duplicate-ID sibling across direct & levels 1..=3.
    for apply_level in [None, Some(1u32), Some(2u32), Some(3u32)] {
        let level_label = match apply_level {
            None => "direct".to_string(),
            Some(lvl) => format!("level-{lvl}"),
        };
        let dir = std::env::temp_dir().join(format!(
            "ret-dup-id-tape-{level_label}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let mixed_spans = vec![
            unversioned_span_at(old_ns + 1_000, "keep", "keep_0"),
            unversioned_span_at(old_ns + 2_000, "old", "old_0"),
        ];
        db.ingest_spans(mixed_spans).unwrap();
        db.flush().unwrap();

        let peer_spans = vec![
            unversioned_span_at(cold_ns + 1_000, "peer", "peer_0"),
            unversioned_span_at(cold_ns + 2_000, "peer", "peer_1"),
        ];
        mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_tape.tseg", &peer_spans);

        db.set_retention_policy(RetentionPolicy {
            policy_id: "tape_and_expire".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: Some(60),
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![keep_rule()],
            created_ns: now,
        })
        .unwrap();

        let tape_dir = dir.join("retention_tapes");
        fs::create_dir_all(&tape_dir).unwrap();
        let rep = {
            let _scope = apply_level.map(ApplyLevelScope::enter);
            db.apply_retention(None, Some(&tape_dir), Some(now))
        }
        .unwrap_or_else(|e| panic!("{level_label}: tape retention with duplicate-ID sibling must succeed: {e}"));
        assert_eq!(
            rep.get("moved_tape").and_then(JsonValue::as_i64),
            Some(0),
            "duplicate-ID segment must not move to tape: {rep:?}"
        );
        assert_eq!(
            rep.get("expired").and_then(JsonValue::as_i64),
            Some(1),
            "mixed Segment A must rewrite cleanly: {rep:?}"
        );
        let manifest_txt = fs::read_to_string(dir.join("segments").join("MANIFEST")).unwrap();
        assert!(
            manifest_txt.contains("seg_00000001_tape.tseg"),
            "sibling seg_00000001_tape.tseg must remain in MANIFEST; manifest={manifest_txt}"
        );
        assert_eq!(
            query_span_names(&db),
            vec!["keep_0", "peer_0", "peer_1"],
            "tape retention: keep=1, old_0=0, peer=2 before reopen"
        );
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(
            query_span_names(&reopened),
            vec!["keep_0", "peer_0", "peer_1"],
            "tape retention: keep=1, old_0=0, peer=2 after reopen"
        );
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    // Case 3: `ARCHIVE TO TAPE ... OFFLOAD` writes duplicate-ID segment to tape without
    // offloading/removing either duplicate-ID file, while still offloading a unique-ID file.
    {
        let dir = std::env::temp_dir().join(format!(
            "ret-dup-id-archive-offload-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let keep_spans = vec![
            unversioned_span_at(fresh_ns + 1_000, "keep", "keep_0"),
            unversioned_span_at(fresh_ns + 2_000, "keep", "keep_1"),
        ];
        db.ingest_spans(keep_spans).unwrap();
        db.flush().unwrap();

        let solo_spans = vec![unversioned_span_at(old_ns + 1_000, "solo", "solo_0")];
        db.ingest_spans(solo_spans).unwrap();
        db.flush().unwrap();

        let peer_spans = vec![
            unversioned_span_at(old_ns + 2_000, "peer", "peer_0"),
            unversioned_span_at(old_ns + 3_000, "peer", "peer_1"),
        ];
        mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_old.tseg", &peer_spans);

        let tape = dir.join("dup_offload.ttape");
        let cutoff = now.saturating_sub(3_600 * 1_000_000_000);
        db.archive_to_tape(&tape, Some(cutoff), true)
            .expect("ARCHIVE TO TAPE ... OFFLOAD must succeed");
        assert!(tape.exists(), "tape archive must be created");

        let manifest_txt = fs::read_to_string(dir.join("segments").join("MANIFEST")).unwrap();
        assert!(
            manifest_txt.contains("seg_00000001.tseg")
                && manifest_txt.contains("seg_00000001_old.tseg"),
            "duplicate-ID files must stay mounted after ARCHIVE TO TAPE ... OFFLOAD; manifest={manifest_txt}"
        );
        assert!(
            !manifest_txt.contains("seg_00000002.tseg"),
            "unique-ID archived segment 2 should still offload; manifest={manifest_txt}"
        );
        let recs = db.tier_records().unwrap();
        let rec1 = recs.iter().find(|r| r.segment_id == 1).expect("record 1");
        assert!(
            rec1.tape_path.is_none() && rec1.tier != StorageTier::ArchiveTape,
            "duplicate-ID segment 1 tier record must not be marked offloaded to tape: {rec1:?}"
        );
        let rec2 = recs.iter().find(|r| r.segment_id == 2).expect("record 2");
        assert_eq!(rec2.tier, StorageTier::ArchiveTape);

        assert_eq!(
            query_span_names(&db),
            vec!["keep_0", "keep_1", "peer_0", "peer_1"]
        );
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(
            query_span_names(&reopened),
            vec!["keep_0", "keep_1", "peer_0", "peer_1"]
        );
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    // Case 3b: `ARCHIVE TO TAPE` WITHOUT `OFFLOAD` still sets `tape_path` when two files share
    // a numeric segment_id, while keeping both mounted files intact.
    {
        let dir = std::env::temp_dir().join(format!(
            "ret-dup-id-archive-no-offload-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let keep_spans = vec![
            unversioned_span_at(fresh_ns + 1_000, "keep", "keep_0"),
            unversioned_span_at(fresh_ns + 2_000, "keep", "keep_1"),
        ];
        db.ingest_spans(keep_spans).unwrap();
        db.flush().unwrap();

        let peer_spans = vec![
            unversioned_span_at(old_ns + 2_000, "peer", "peer_0"),
            unversioned_span_at(old_ns + 3_000, "peer", "peer_1"),
        ];
        mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_old.tseg", &peer_spans);

        // First archive only `seg_00000001_old.tseg` (below cutoff): record 1 names
        // `seg_00000001.tseg` (not archived here), so its `tape_path` must stay untouched.
        let tape_old_only = dir.join("dup_no_offload_old_only.ttape");
        let cutoff = now.saturating_sub(3_600 * 1_000_000_000);
        db.archive_to_tape(&tape_old_only, Some(cutoff), false)
            .expect("ARCHIVE TO TAPE without OFFLOAD (old only) must succeed");
        assert!(tape_old_only.exists(), "old-only tape archive must be created");
        let rec1_before = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == 1)
            .expect("record 1");
        assert_eq!(
            rec1_before.tape_path, None,
            "record whose file_name was not archived must not get tape_path updated: {rec1_before:?}"
        );

        // Now archive without cutoff (includes `seg_00000001.tseg`, matching record 1's file_name):
        // without OFFLOAD, record 1 must record `tape_path` even though segment_id 1 is mounted twice.
        let tape = dir.join("dup_no_offload.ttape");
        db.archive_to_tape(&tape, None, false)
            .expect("ARCHIVE TO TAPE without OFFLOAD must succeed");
        assert!(tape.exists(), "tape archive must be created");

        let expected_tape = fs::canonicalize(&tape).unwrap_or_else(|_| tape.clone());
        let norm_tape = |opt: Option<&str>| {
            opt.map(std::path::PathBuf::from)
                .map(|p| fs::canonicalize(&p).unwrap_or(p))
        };
        let rec1 = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == 1)
            .expect("record 1");
        assert_eq!(
            norm_tape(rec1.tape_path.as_deref()),
            Some(expected_tape.clone()),
            "ARCHIVE TO TAPE without OFFLOAD must record tape_path when file_name matches even for duplicate-ID segment: {rec1:?}"
        );
        assert_ne!(rec1.tier, StorageTier::ArchiveTape);
        assert_eq!(
            query_span_names(&db),
            vec!["keep_0", "keep_1", "peer_0", "peer_1"]
        );
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        let rec1 = reopened
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == 1)
            .expect("record 1 after reopen");
        assert_eq!(
            norm_tape(rec1.tape_path.as_deref()),
            Some(expected_tape),
            "tape_path must persist across reopen: {rec1:?}"
        );
        assert_eq!(
            query_span_names(&reopened),
            vec!["keep_0", "keep_1", "peer_0", "peer_1"]
        );
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    // Case 4: Write-lock recheck catches a duplicate-ID sibling mounted during Phase 2 cold upload
    // and cleans up the stale uploaded object without moving either file to cold.
    {
        use std::sync::atomic::AtomicBool;
        struct DupInjectingPutStore {
            inner: Arc<InMemoryObjectStore>,
            injected: AtomicBool,
            db_slot: Arc<std::sync::RwLock<Option<TrajectDb>>>,
            dir: PathBuf,
            peer_spans: Vec<Span>,
        }
        impl ObjectStore for DupInjectingPutStore {
            fn put(&self, key: &str, data: &[u8]) -> Result<()> {
                self.inner.put(key, data)?;
                if !self.injected.swap(true, Ordering::SeqCst)
                    && let Some(ref db) = *self.db_slot.read().unwrap()
                {
                    mount_duplicate_id_local_segment(
                        db,
                        &self.dir,
                        1,
                        "seg_00000001_race.tseg",
                        &self.peer_spans,
                    );
                }
                Ok(())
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
            fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
                self.inner.last_modified_secs(key)
            }
            fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
                self.inner.get_range(key, start, end_inclusive)
            }
            fn exists(&self, key: &str) -> Result<bool> {
                self.inner.exists(key)
            }
            fn delete(&self, key: &str) -> Result<()> {
                self.inner.delete(key)
            }
            fn list(&self, prefix: &str) -> Result<Vec<String>> {
                self.inner.list(prefix)
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "ret-dup-id-writelock-recheck-{}",
            TraceId::new_random().to_hex()
        ));
        let mem = Arc::new(InMemoryObjectStore::new());
        let db_slot = Arc::new(std::sync::RwLock::new(None));
        let store = Arc::new(DupInjectingPutStore {
            inner: Arc::clone(&mem),
            injected: AtomicBool::new(false),
            db_slot: Arc::clone(&db_slot),
            dir: dir.clone(),
            peer_spans: vec![unversioned_span_at(fresh_ns + 1_000, "race", "race_0")],
        });
        let mut cfg = archive_crash_config(&dir);
        cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        *db_slot.write().unwrap() = Some(db.clone());

        db.ingest_spans(vec![unversioned_span_at(cold_ns + 1_000, "orig", "orig_0")])
            .unwrap();
        db.flush().unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_only".into(),
            warm_after_secs: None,
            cold_after_secs: Some(60),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .unwrap();

        let rep = db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(
            rep.get("moved_cold").and_then(JsonValue::as_i64),
            Some(0),
            "write-lock recheck must skip cold transition once a duplicate ID is mounted: {rep:?}"
        );
        assert!(
            mem.list("cold/").unwrap().is_empty(),
            "stale cold upload must be cleaned up when write-lock recheck rejects duplicate ID"
        );
        assert_eq!(query_span_names(&db), vec!["orig_0", "race_0"]);
        *db_slot.write().unwrap() = None;
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(query_span_names(&reopened), vec!["orig_0", "race_0"]);
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    // Case 5: Write-lock recheck catches a duplicate-ID sibling mounted while the retention tape
    // is written, deletes the stale `.ttape`, and keeps both files mounted.
    {
        let dir = std::env::temp_dir().join(format!(
            "ret-dup-id-tape-writelock-recheck-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        db.ingest_spans(vec![unversioned_span_at(cold_ns + 1_000, "orig", "orig_0")])
            .unwrap();
        db.flush().unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "tape_only".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: Some(60),
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .unwrap();

        let tape_dir = dir.join("retention_tapes");
        fs::create_dir_all(&tape_dir).unwrap();
        let (entered, resume) = db.maintenance_hook("retention_before_phase3");
        let db_bg = db.clone();
        let tape_dir_bg = tape_dir.clone();
        let worker = std::thread::spawn(move || {
            db_bg.apply_retention(None, Some(&tape_dir_bg), Some(now))
        });

        entered
            .recv_timeout(Duration::from_secs(10))
            .expect("retention must pause after writing tape and before Phase 3 write lock");
        let tapes_written: Vec<_> = fs::read_dir(&tape_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("ttape"))
            .collect();
        assert_eq!(
            tapes_written.len(),
            1,
            "Phase 2 must have written a .ttape file before the concurrent mount"
        );

        mount_duplicate_id_local_segment(
            &db,
            &dir,
            1,
            "seg_00000001_race.tseg",
            &[unversioned_span_at(fresh_ns + 1_000, "race", "race_0")],
        );
        resume.send(()).unwrap();

        let rep = worker.join().unwrap().unwrap();
        assert_eq!(
            rep.get("moved_tape").and_then(JsonValue::as_i64),
            Some(0),
            "write-lock recheck must skip tape offload once a duplicate ID is mounted: {rep:?}"
        );
        let remaining_tapes: Vec<_> = fs::read_dir(&tape_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("ttape"))
            .collect();
        assert!(
            remaining_tapes.is_empty(),
            "stale retention .ttape must be removed when write-lock recheck rejects duplicate ID"
        );
        let rec1 = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == 1)
            .expect("record 1");
        assert!(
            rec1.tier != StorageTier::ArchiveTape && rec1.tape_path.is_none(),
            "duplicate-ID segment must not be recorded as ArchiveTape: {rec1:?}"
        );
        let manifest_txt = fs::read_to_string(dir.join("segments").join("MANIFEST")).unwrap();
        assert!(
            manifest_txt.contains("seg_00000001.tseg")
                && manifest_txt.contains("seg_00000001_race.tseg"),
            "both duplicate-ID files must stay mounted: {manifest_txt}"
        );
        assert_eq!(query_span_names(&db), vec!["orig_0", "race_0"]);
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(query_span_names(&reopened), vec!["orig_0", "race_0"]);
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    // Case 6: Write-lock recheck catches a duplicate-ID sibling mounted in the no-store
    // (metadata-only cold) case and leaves the tier record Hot.
    {
        let dir = std::env::temp_dir().join(format!(
            "ret-dup-id-meta-only-writelock-recheck-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        db.ingest_spans(vec![unversioned_span_at(cold_ns + 1_000, "orig", "orig_0")])
            .unwrap();
        db.flush().unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_meta_only".into(),
            warm_after_secs: None,
            cold_after_secs: Some(60),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .unwrap();

        let (entered, resume) = db.maintenance_hook("retention_before_phase3");
        let db_bg = db.clone();
        let worker = std::thread::spawn(move || db_bg.apply_retention(None, None, Some(now)));

        entered
            .recv_timeout(Duration::from_secs(10))
            .expect("retention must pause before Phase 3 write lock");
        mount_duplicate_id_local_segment(
            &db,
            &dir,
            1,
            "seg_00000001_race.tseg",
            &[unversioned_span_at(fresh_ns + 1_000, "race", "race_0")],
        );
        resume.send(()).unwrap();

        let rep = worker.join().unwrap().unwrap();
        assert_eq!(
            rep.get("moved_cold").and_then(JsonValue::as_i64),
            Some(0),
            "write-lock recheck must skip metadata-only cold transition once duplicate ID is mounted: {rep:?}"
        );
        let rec1 = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == 1)
            .expect("record 1");
        assert_eq!(
            rec1.tier,
            StorageTier::Hot,
            "tier record must stay Hot when write-lock recheck drops cold_meta_only entry: {rec1:?}"
        );
        assert_eq!(query_span_names(&db), vec!["orig_0", "race_0"]);
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        let rec1 = reopened
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == 1)
            .expect("record 1 after reopen");
        assert_eq!(rec1.tier, StorageTier::Hot);
        assert_eq!(query_span_names(&reopened), vec!["orig_0", "race_0"]);
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }
}


fn query_span_names(db: &TrajectDb) -> Vec<String> {
    let res = db
        .query("SELECT name FROM spans ORDER BY name")
        .expect("query span names");
    res.rows
        .into_iter()
        .map(|row| match row.into_iter().next() {
            Some(JsonValue::String(name)) => name,
            other => panic!("unexpected span name cell: {other:?}"),
        })
        .collect()
}

#[test]
fn apply_retention_two_mixed_duplicate_id_files_across_apply_levels() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    for apply_level in [None, Some(1u32), Some(2u32), Some(3u32)] {
        let label = match apply_level {
            None => "direct".to_string(),
            Some(lvl) => format!("level-{lvl}"),
        };
        let dir = std::env::temp_dir().join(format!(
            "ret-two-mixed-dup-id-{label}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let file_a_spans = vec![
            unversioned_span_at(old_ns + 1_000, "keep", "keep_a_0"),
            unversioned_span_at(old_ns + 2_000, "keep", "keep_a_1"),
            unversioned_span_at(old_ns + 3_000, "old", "old_a_0"),
            unversioned_span_at(old_ns + 4_000, "old", "old_a_1"),
        ];
        let file_b_spans = vec![
            unversioned_span_at(old_ns + 5_000, "keep", "keep_b_0"),
            unversioned_span_at(old_ns + 6_000, "keep", "keep_b_1"),
            unversioned_span_at(old_ns + 7_000, "old", "old_b_0"),
            unversioned_span_at(old_ns + 8_000, "old", "old_b_1"),
        ];

        db.ingest_spans(file_a_spans).unwrap();
        db.flush().unwrap();
        mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_peer.tseg", &file_b_spans);

        {
            let inner = db.inner.read().unwrap();
            assert_eq!(inner.columnar.segments.len(), 2, "{label}: expected 2 mounted files");
            assert_eq!(inner.columnar.segments[0].zonemap.segment_id, 1);
            assert_eq!(inner.columnar.segments[1].zonemap.segment_id, 1);
            assert_ne!(
                inner.columnar.segments[0].path,
                inner.columnar.segments[1].path
            );
        }
        assert!(!dir.join("lww_unreconciled").exists());

        db.set_retention_policy(RetentionPolicy {
            policy_id: "default_retention".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "keep_user".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .unwrap();

        let rep = {
            let _scope = apply_level.map(ApplyLevelScope::enter);
            db.apply_retention(None, None, Some(now))
                .unwrap_or_else(|e| panic!("{label}: apply_retention must not error: {e}"))
        };

        if matches!(apply_level, None | Some(3)) {
            assert_eq!(
                rep.get("expired").and_then(JsonValue::as_i64),
                Some(2),
                "{label}: expected both mixed files replaced: {rep:?}"
            );
            assert_eq!(
                rep.get("expired_spans").and_then(JsonValue::as_i64),
                Some(4),
                "{label}: expected 4 expired spans across both files: {rep:?}"
            );
            assert_eq!(
                rep.get("protected_spans").and_then(JsonValue::as_i64),
                Some(4),
                "{label}: expected 4 protected spans across both files: {rep:?}"
            );
            assert_eq!(
                query_span_names(&db),
                vec!["keep_a_0", "keep_a_1", "keep_b_0", "keep_b_1"],
                "{label}: kept spans of both files must appear once each"
            );
        } else {
            assert_eq!(
                rep.get("expired").and_then(JsonValue::as_i64),
                Some(1),
                "{label}: path-based exchange must skip the duplicate rewrite without error: {rep:?}"
            );
            assert_eq!(
                rep.get("expired_spans").and_then(JsonValue::as_i64),
                Some(2),
                "{label}: below level 3 numeric segment_id decides logged rows: {rep:?}"
            );
            assert_eq!(
                query_span_names(&db),
                vec![
                    "keep_a_0", "keep_a_1", "keep_b_0", "keep_b_1", "old_b_0", "old_b_1"
                ],
                "{label}: below level 3 file A is replaced cleanly while file B remains intact"
            );
        }

        assert!(
            !dir.join("lww_unreconciled").exists(),
            "{label}: store must remain unmarked so duplicates cannot be hidden"
        );
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        if matches!(apply_level, None | Some(3)) {
            assert_eq!(
                query_span_names(&reopened),
                vec!["keep_a_0", "keep_a_1", "keep_b_0", "keep_b_1"],
                "{label}: reopen must preserve kept spans of both files once each"
            );
        } else {
            assert_eq!(
                query_span_names(&reopened),
                vec![
                    "keep_a_0", "keep_a_1", "keep_b_0", "keep_b_1", "old_b_0", "old_b_1"
                ],
                "{label}: reopen below level 3 must match post-run state"
            );
        }
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn apply_retention_old_and_new_duplicate_id_files_across_apply_levels() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::tiering::RetentionPolicy;

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let fresh_ns = now.saturating_sub(60 * 1_000_000_000);

    for old_first in [true, false] {
        for apply_level in [None, Some(1u32), Some(2u32), Some(3u32)] {
            let label = format!(
                "old_first={old_first}-{}",
                match apply_level {
                    None => "direct".to_string(),
                    Some(lvl) => format!("level-{lvl}"),
                }
            );
            let dir = std::env::temp_dir().join(format!(
                "ret-old-new-dup-id-{label}-{}",
                TraceId::new_random().to_hex()
            ));
            let cfg = archive_crash_config(&dir);
            let db = TrajectDb::open(cfg.clone()).unwrap();

            let old_spans = vec![
                unversioned_span_at(old_ns + 1_000, "old", "old_0"),
                unversioned_span_at(old_ns + 2_000, "old", "old_1"),
            ];
            let fresh_spans = vec![unversioned_span_at(fresh_ns + 1_000, "fresh", "fresh_0")];

            if old_first {
                db.ingest_spans(old_spans).unwrap();
                db.flush().unwrap();
                mount_duplicate_id_local_segment(
                    &db,
                    &dir,
                    1,
                    "seg_00000001_fresh.tseg",
                    &fresh_spans,
                );
            } else {
                db.ingest_spans(fresh_spans).unwrap();
                db.flush().unwrap();
                mount_duplicate_id_local_segment(
                    &db,
                    &dir,
                    1,
                    "seg_00000001_old.tseg",
                    &old_spans,
                );
            }

            {
                let inner = db.inner.read().unwrap();
                assert_eq!(inner.columnar.segments.len(), 2);
                assert_eq!(inner.columnar.segments[0].zonemap.segment_id, 1);
                assert_eq!(inner.columnar.segments[1].zonemap.segment_id, 1);
            }
            assert_eq!(count(&db), 3);

            db.set_retention_policy(RetentionPolicy {
                policy_id: "expire_1d".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: Some(86_400),
                keep_eval_scores_forever: true,
                rules: Vec::new(),
                created_ns: now,
            })
            .unwrap();

            let rep = {
                let _scope = apply_level.map(ApplyLevelScope::enter);
                db.apply_retention(None, None, Some(now))
                    .unwrap_or_else(|e| panic!("{label}: apply_retention failed: {e}"))
            };

            if matches!(apply_level, None | Some(3)) {
                assert_eq!(
                    rep.get("expired").and_then(JsonValue::as_i64),
                    Some(1),
                    "{label}: expected expired=1: {rep:?}"
                );
                assert_eq!(
                    rep.get("expired_spans").and_then(JsonValue::as_i64),
                    Some(2),
                    "{label}: level 3 must log only the 2 old spans: {rep:?}"
                );
                assert_eq!(
                    query_span_names(&db),
                    vec!["fresh_0"],
                    "{label}: only the new span must remain after retention"
                );
                let rec1 = db
                    .tier_records()
                    .unwrap()
                    .into_iter()
                    .find(|r| r.segment_id == 1)
                    .expect("tier record for living sibling segment_id=1");
                assert_ne!(
                    rec1.tier,
                    crate::storage::tiering::StorageTier::Expired,
                    "{label}: living sibling tier record must not be marked EXPIRED: {rec1:?}"
                );
            } else {
                assert_eq!(
                    rep.get("expired_spans").and_then(JsonValue::as_i64),
                    Some(3),
                    "{label}: below level 3 numeric segment_id logs all 3 rows across both files: {rep:?}"
                );
                let expected_before_reopen = if old_first {
                    vec!["fresh_0"]
                } else {
                    vec!["old_0", "old_1"]
                };
                assert_eq!(
                    query_span_names(&db),
                    expected_before_reopen,
                    "{label}: below level 3 remove_segment_by_id removes segments[0] before reopen"
                );
                let rec1 = db
                    .tier_records()
                    .unwrap()
                    .into_iter()
                    .find(|r| r.segment_id == 1)
                    .expect("tier record for segment_id=1");
                assert_eq!(
                    rec1.tier,
                    crate::storage::tiering::StorageTier::Expired,
                    "{label}: below level 3 keeps v1.13.2 tier record update: {rec1:?}"
                );
            }
            drop(db);

            let reopened = TrajectDb::open(cfg).unwrap();
            if matches!(apply_level, None | Some(3)) {
                assert_eq!(
                    query_span_names(&reopened),
                    vec!["fresh_0"],
                    "{label}: only the new span must remain after reopen"
                );
                let rec1 = reopened
                    .tier_records()
                    .unwrap()
                    .into_iter()
                    .find(|r| r.segment_id == 1)
                    .expect("tier record for living sibling after reopen");
                assert_ne!(
                    rec1.tier,
                    crate::storage::tiering::StorageTier::Expired,
                    "{label}: living sibling tier record must stay non-EXPIRED after reopen: {rec1:?}"
                );
            } else {
                assert_eq!(
                    count(&reopened),
                    0,
                    "{label}: below level 3 WAL replay removes all 3 logged rows"
                );
            }
            drop(reopened);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    // When EVERY mounted file sharing segment_id=1 expires at level 3, tier_records() marks it EXPIRED.
    {
        let dir = std::env::temp_dir().join(format!(
            "ret-both-old-dup-id-tier-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(vec![unversioned_span_at(old_ns + 1_000, "old", "old_a")])
            .unwrap();
        db.flush().unwrap();
        mount_duplicate_id_local_segment(
            &db,
            &dir,
            1,
            "seg_00000001_old_b.tseg",
            &[unversioned_span_at(old_ns + 2_000, "old", "old_b")],
        );
        db.set_retention_policy(RetentionPolicy {
            policy_id: "expire_1d".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .unwrap();
        {
            let _scope = ApplyLevelScope::enter(3);
            db.apply_retention(None, None, Some(now)).unwrap();
        }
        let rec1 = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == 1)
            .expect("tier record for segment_id=1");
        assert_eq!(rec1.tier, crate::storage::tiering::StorageTier::Expired);
        assert_eq!(count(&db), 0);
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn apply_retention_branch_pinned_and_phase0_duplicate_id_files_by_path_at_level_3() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::object_store::InMemoryObjectStore;
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let fresh_ns = now.saturating_sub(60 * 1_000_000_000);

    // Case 1 & 2: branch-pinned duplicate-ID segments where segments[0] is fresh and segments[1]
    // is either fully expired or mixed across direct and apply levels 1, 2, 3.
    for is_mixed in [false, true] {
      for apply_level in [None, Some(1u32), Some(2u32), Some(3u32)] {
        let label = format!(
            "mixed={is_mixed}-{}",
            match apply_level {
                None => "direct".to_string(),
                Some(lvl) => format!("level-{lvl}"),
            }
        );
        let dir = std::env::temp_dir().join(format!(
            "ret-pinned-dup-id-{label}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let with_tenant = |mut sp: Span| {
            sp.attributes
                .insert("tenant_id".into(), JsonValue::String("t-pin".into()));
            sp
        };
        let fresh_spans = vec![
            with_tenant(unversioned_span_at(fresh_ns + 1_000, "peer", "peer_0")),
            with_tenant(unversioned_span_at(fresh_ns + 2_000, "peer", "peer_1")),
        ];
        db.ingest_spans(fresh_spans).unwrap();
        db.flush().unwrap();

        let second_spans = if is_mixed {
            vec![
                with_tenant(unversioned_span_at(old_ns + 1_000, "keep", "keep_0")),
                with_tenant(unversioned_span_at(old_ns + 2_000, "old", "old_0")),
            ]
        } else {
            vec![
                with_tenant(unversioned_span_at(old_ns + 1_000, "old", "old_0")),
                with_tenant(unversioned_span_at(old_ns + 2_000, "old", "old_1")),
            ]
        };
        mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_old.tseg", &second_spans);
        db.create_branch("pin_dup", None, "t-pin", "pin duplicate id")
            .unwrap();
        assert!(
            db.branches.is_segment_pinned(1),
            "segment 1 must be pinned by branch"
        );
        {
            let inner = db.inner.read().unwrap();
            assert_eq!(inner.columnar.segments.len(), 2);
            assert_eq!(
                inner.columnar.segments[0].path.file_name().unwrap(),
                "seg_00000001.tseg",
                "fresh sibling must sit at segments[0] ahead of expired duplicate-ID sibling"
            );
        }

        let rules = if is_mixed {
            vec![RetentionRule {
                rule_id: "keep_user".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }]
        } else {
            Vec::new()
        };
        db.set_retention_policy(RetentionPolicy {
            policy_id: "pinned_dup".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules,
            created_ns: now,
        })
        .unwrap();

        let rep = {
            let _scope = apply_level.map(ApplyLevelScope::enter);
            db.apply_retention(None, None, Some(now)).unwrap()
        };
        let (expected_expired_spans, expected_before, expected_after): (i64, Vec<&str>, Vec<&str>) =
            match apply_level {
                None | Some(3) => {
                    let names = if is_mixed {
                        vec!["keep_0", "peer_0", "peer_1"]
                    } else {
                        vec!["peer_0", "peer_1"]
                    };
                    (if is_mixed { 1 } else { 2 }, names.clone(), names)
                }
                Some(1) => {
                    let all = if is_mixed {
                        vec!["keep_0", "old_0", "peer_0", "peer_1"]
                    } else {
                        vec!["old_0", "old_1", "peer_0", "peer_1"]
                    };
                    (0, all.clone(), all)
                }
                Some(2) => {
                    if is_mixed {
                        let all = vec!["keep_0", "old_0", "peer_0", "peer_1"];
                        (0, all.clone(), all)
                    } else {
                        (4, vec!["old_0", "old_1"], Vec::new())
                    }
                }
                Some(other) => panic!("unexpected apply level {other}"),
            };
        assert_eq!(
            rep.get("expired_spans").and_then(JsonValue::as_i64),
            Some(expected_expired_spans),
            "{label}: unexpected expired_spans: {rep:?}"
        );
        assert_eq!(
            query_span_names(&db),
            expected_before,
            "{label}: unexpected spans before reopen"
        );
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(
            query_span_names(&reopened),
            expected_after,
            "{label}: unexpected spans after reopen"
        );
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
      }
    }

    // Case 3: Phase 0 zero-live cold segment sharing segment_id=1 with a live local segment
    // mounted earlier in `segments`. Level 3 must remove only the zero-live cold segment.
    let dir = std::env::temp_dir().join(format!(
        "ret-phase0-zero-live-cold-dup-{}",
        TraceId::new_random().to_hex()
    ));
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let mut cfg = archive_crash_config(&dir);
    cfg.cold_store = Some(Arc::clone(&store));
    let db = TrajectDb::open(cfg.clone()).unwrap();

    let live_local = vec![
        unversioned_span_at(fresh_ns + 1_000, "live", "live_0"),
        unversioned_span_at(fresh_ns + 2_000, "live", "live_1"),
    ];
    db.ingest_spans(live_local).unwrap();
    db.flush().unwrap();

    let cold_dead = vec![unversioned_span_at(old_ns + 1_000, "dead", "dead_0")];
    let cold_key = "cold/test/segments/seg_00000001_dead.tseg".to_string();
    let stage = dir.join("stage_cold_dead");
    fs::create_dir_all(&stage).unwrap();
    let written = crate::storage::columnar_seg::ColumnarSegment::write(
        &stage,
        1,
        1,
        1,
        &cold_dead,
    )
    .unwrap();
    let raw = fs::read(&written.path).unwrap();
    drop(written);
    let _ = fs::remove_dir_all(&stage);
    store.put(&cold_key, &raw).unwrap();
    let mut cold_seg = crate::storage::columnar_seg::ColumnarSegment::open_remote_with_keyring(
        dir.join("segments").join("seg_00000001_dead.tseg"),
        cold_key.clone(),
        raw.len() as u64,
        Arc::clone(&store),
        None,
    )
    .unwrap();
    cold_seg.mark_deleted_rows(&[0]).unwrap();
    db.inner
        .write()
        .unwrap()
        .columnar
        .swap_segments(vec![cold_seg], &[], 0)
        .unwrap();

    db.set_retention_policy(RetentionPolicy {
        policy_id: "phase0_dup".into(),
        warm_after_secs: None,
        cold_after_secs: None,
        tape_after_secs: None,
        expire_after_secs: Some(86_400),
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: now,
    })
    .unwrap();

    {
        let _scope = ApplyLevelScope::enter(3);
        db.apply_retention(None, None, Some(now)).unwrap();
    }
    assert!(
        !store.exists(&cold_key).unwrap(),
        "zero-live cold segment remote object must be deleted"
    );
    assert_eq!(query_span_names(&db), vec!["live_0", "live_1"]);
    drop(db);

    let reopened = TrajectDb::open(cfg).unwrap();
    assert_eq!(query_span_names(&reopened), vec!["live_0", "live_1"]);
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}


#[test]
fn apply_retention_pinned_duplicate_id_mixed_and_unequal_lengths() {
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let with_tenant = |mut sp: Span| {
        sp.attributes
            .insert("tenant_id".into(), JsonValue::String("t-pin-dup".into()));
        sp
    };

    // Case 1: A = [keep, keep, old, old], B = [old, old, keep, keep], branch pins id=1,
    // rule `never_expire` for `keep`: 4 `keep`, 0 `old`, in BOTH orders and after reopen.
    for a_first in [true, false] {
        let dir = std::env::temp_dir().join(format!(
            "ret-pin-dup-mixed-order-{a_first}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let file_a = vec![
            with_tenant(unversioned_span_at(old_ns + 1_000, "keep", "keep_a_0")),
            with_tenant(unversioned_span_at(old_ns + 2_000, "keep", "keep_a_1")),
            with_tenant(unversioned_span_at(old_ns + 3_000, "old", "old_a_0")),
            with_tenant(unversioned_span_at(old_ns + 4_000, "old", "old_a_1")),
        ];
        let file_b = vec![
            with_tenant(unversioned_span_at(old_ns + 5_000, "old", "old_b_0")),
            with_tenant(unversioned_span_at(old_ns + 6_000, "old", "old_b_1")),
            with_tenant(unversioned_span_at(old_ns + 7_000, "keep", "keep_b_0")),
            with_tenant(unversioned_span_at(old_ns + 8_000, "keep", "keep_b_1")),
        ];

        if a_first {
            db.ingest_spans(file_a).unwrap();
            db.flush().unwrap();
            mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_b.tseg", &file_b);
        } else {
            db.ingest_spans(file_b).unwrap();
            db.flush().unwrap();
            mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_a.tseg", &file_a);
        }
        db.create_branch("pin_mixed", None, "t-pin-dup", "pin dup id")
            .unwrap();
        assert!(db.branches.is_segment_pinned(1));

        db.set_retention_policy(RetentionPolicy {
            policy_id: "keep_rule".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "keep_user".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .unwrap();

        let rep = db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(rep.get("expired").and_then(JsonValue::as_i64), Some(2));
        let expected = vec!["keep_a_0", "keep_a_1", "keep_b_0", "keep_b_1"];
        assert_eq!(query_span_names(&db), expected, "a_first={a_first}");
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(
            query_span_names(&reopened),
            expected,
            "a_first={a_first} after reopen"
        );
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    // Case 2: no rule, all expired, A has 2 rows, B has 5 rows, pinned: OK twice, 0 rows, + reopen.
    for short_first in [true, false] {
        let dir = std::env::temp_dir().join(format!(
            "ret-pin-dup-unequal-{short_first}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let seg_short = vec![
            with_tenant(unversioned_span_at(old_ns + 1_000, "old", "s_0")),
            with_tenant(unversioned_span_at(old_ns + 2_000, "old", "s_1")),
        ];
        let seg_long = (0..5)
            .map(|i| {
                with_tenant(unversioned_span_at(
                    old_ns + 10_000 + i * 1_000,
                    "old",
                    &format!("l_{i}"),
                ))
            })
            .collect::<Vec<_>>();

        if short_first {
            db.ingest_spans(seg_short).unwrap();
            db.flush().unwrap();
            mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_long.tseg", &seg_long);
        } else {
            db.ingest_spans(seg_long).unwrap();
            db.flush().unwrap();
            mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_short.tseg", &seg_short);
        }
        db.create_branch("pin_unequal", None, "t-pin-dup", "pin dup id")
            .unwrap();
        assert!(db.branches.is_segment_pinned(1));

        db.set_retention_policy(RetentionPolicy {
            policy_id: "expire_all".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .unwrap();

        db.apply_retention(None, None, Some(now))
            .unwrap_or_else(|e| panic!("first run failed (short_first={short_first}): {e}"));
        db.apply_retention(None, None, Some(now))
            .unwrap_or_else(|e| panic!("second run failed (short_first={short_first}): {e}"));
        assert_eq!(count(&db), 0, "short_first={short_first}");
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(count(&reopened), 0, "short_first={short_first} after reopen");
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn apply_retention_concurrent_runs_serialized_keep_cold_object() {
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use crate::storage::tiering::RetentionPolicy;
    use std::sync::{Condvar, Mutex};
    use std::sync::atomic::AtomicUsize;

    struct HoldingPutState {
        put_calls: usize,
        first_put_entered: bool,
        first_run_done: bool,
    }
    struct HoldingPutStore {
        inner: Arc<InMemoryObjectStore>,
        state: Mutex<HoldingPutState>,
        cv: Condvar,
        deletes_seen: AtomicUsize,
    }
    impl ObjectStore for HoldingPutStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            let call_num = {
                let mut st = self.state.lock().unwrap();
                st.put_calls += 1;
                let n = st.put_calls;
                if n == 1 {
                    st.first_put_entered = true;
                }
                self.cv.notify_all();
                n
            };
            if call_num == 1 {
                self.inner.put(key, data)?;
                // Give a concurrent unserialized second run time to enter `put` before run 1 finishes.
                let st = self.state.lock().unwrap();
                let _ = self
                    .cv
                    .wait_timeout_while(st, Duration::from_millis(200), |s| s.put_calls < 2)
                    .unwrap();
                return Ok(());
            }
            // If a second run concurrently reached `put`, hold it until run 1 finishes so it
            // sees the segment already marked cold and exercises the stale-key delete race.
            let st = self.state.lock().unwrap();
            let _ = self
                .cv
                .wait_timeout_while(st, Duration::from_secs(5), |s| !s.first_run_done)
                .unwrap();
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
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.deletes_seen.fetch_add(1, Ordering::SeqCst);
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(120 * 1_000_000_000);
    let dir = std::env::temp_dir().join(format!(
        "ret-concurrent-serialized-{}",
        TraceId::new_random().to_hex()
    ));
    let mem = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(HoldingPutStore {
        inner: Arc::clone(&mem),
        state: Mutex::new(HoldingPutState {
            put_calls: 0,
            first_put_entered: false,
            first_run_done: false,
        }),
        cv: Condvar::new(),
        deletes_seen: AtomicUsize::new(0),
    });

    let mut cfg = archive_crash_config(&dir);
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    let db = TrajectDb::open(cfg.clone()).unwrap();

    db.ingest_spans(vec![
        unversioned_span_at(cold_ns + 1_000, "u", "cold_0"),
        unversioned_span_at(cold_ns + 2_000, "u", "cold_1"),
    ])
    .unwrap();
    db.flush().unwrap();

    db.set_retention_policy(RetentionPolicy {
        policy_id: "cold_only".into(),
        warm_after_secs: None,
        cold_after_secs: Some(60),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: now,
    })
    .unwrap();

    let db1 = db.clone();
    let store1 = Arc::clone(&store);
    let t1 = std::thread::spawn(move || {
        let res = db1.apply_retention(None, None, Some(now));
        let mut st = store1.state.lock().unwrap();
        st.first_run_done = true;
        store1.cv.notify_all();
        res
    });

    // Wait until run 1 is inside `put`, then launch run 2 concurrently.
    {
        let st = store.state.lock().unwrap();
        let (st, _) = store
            .cv
            .wait_timeout_while(st, Duration::from_secs(5), |s| !s.first_put_entered)
            .unwrap();
        assert!(st.first_put_entered, "run 1 must enter cold put");
    }

    let db2 = db.clone();
    let t2 = std::thread::spawn(move || db2.apply_retention(None, None, Some(now)));

    let rep1 = t1.join().unwrap().unwrap();
    let rep2 = t2.join().unwrap().unwrap();
    assert_eq!(rep1.get("moved_cold").and_then(JsonValue::as_i64), Some(1));
    assert_eq!(rep2.get("moved_cold").and_then(JsonValue::as_i64), Some(0));
    assert_eq!(
        store.state.lock().unwrap().put_calls,
        1,
        "retention_run_lock must serialize runs so the cold segment is uploaded once"
    );
    assert_eq!(
        store.deletes_seen.load(Ordering::SeqCst),
        0,
        "serialized runs must not delete the live cold object"
    );
    let keys = mem.list("cold/").unwrap();
    assert_eq!(keys.len(), 1, "live cold object must remain in bucket: {keys:?}");
    assert!(mem.exists(&keys[0]).unwrap());
    assert_eq!(count(&db), 2);
    assert_eq!(query_span_names(&db), vec!["cold_0", "cold_1"]);
    drop(db);

    let reopened = TrajectDb::open(cfg).unwrap();
    assert_eq!(count(&reopened), 2);
    assert_eq!(query_span_names(&reopened), vec!["cold_0", "cold_1"]);
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn apply_retention_phase0_cold_delete_error_does_not_abort_at_level_3() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use crate::storage::tiering::RetentionPolicy;

    struct RefusingDeleteStore {
        inner: Arc<InMemoryObjectStore>,
        refuse_substring: String,
    }
    impl ObjectStore for RefusingDeleteStore {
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
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            if key.contains(&self.refuse_substring) {
                return Err(DbError::Io(std::io::Error::other(format!(
                    "refused delete for {key}"
                ))));
            }
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    for apply_level in [None, Some(2u32), Some(3u32)] {
        let label = match apply_level {
            None => "direct".to_string(),
            Some(lvl) => format!("level-{lvl}"),
        };
        let dir = std::env::temp_dir().join(format!(
            "ret-phase0-del-err-{label}-{}",
            TraceId::new_random().to_hex()
        ));
        let mem = Arc::new(InMemoryObjectStore::new());
        let store: Arc<dyn ObjectStore> = Arc::new(RefusingDeleteStore {
            inner: Arc::clone(&mem),
            refuse_substring: "seg_00000009_dead.tseg".into(),
        });
        let mut cfg = archive_crash_config(&dir);
        cfg.cold_store = Some(Arc::clone(&store));
        let db = TrajectDb::open(cfg.clone()).unwrap();

        // Expired local segment that must still expire at level 3 / direct even if Phase 0 cold delete fails.
        db.ingest_spans(vec![
            unversioned_span_at(old_ns + 1_000, "old", "old_0"),
            unversioned_span_at(old_ns + 2_000, "old", "old_1"),
        ])
        .unwrap();
        db.flush().unwrap();

        // Mount a zero-live cold segment whose bucket delete is refused.
        let cold_dead = vec![unversioned_span_at(old_ns + 3_000, "dead", "dead_0")];
        let cold_key = "cold/test/segments/seg_00000009_dead.tseg".to_string();
        let stage = dir.join("stage_cold_dead");
        fs::create_dir_all(&stage).unwrap();
        let written = crate::storage::columnar_seg::ColumnarSegment::write(
            &stage,
            9,
            1,
            1,
            &cold_dead,
        )
        .unwrap();
        let raw = fs::read(&written.path).unwrap();
        drop(written);
        let _ = fs::remove_dir_all(&stage);
        mem.put(&cold_key, &raw).unwrap();
        let mut cold_seg = crate::storage::columnar_seg::ColumnarSegment::open_remote_with_keyring(
            dir.join("segments").join("seg_00000009_dead.tseg"),
            cold_key.clone(),
            raw.len() as u64,
            Arc::clone(&store),
            None,
        )
        .unwrap();
        cold_seg.mark_deleted_rows(&[0]).unwrap();
        db.inner
            .write()
            .unwrap()
            .columnar
            .swap_segments(vec![cold_seg], &[], 0)
            .unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "expire_1d".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .unwrap();

        let res = {
            let _scope = apply_level.map(ApplyLevelScope::enter);
            db.apply_retention(None, None, Some(now))
        };

        if matches!(apply_level, None | Some(3)) {
            let rep = res.unwrap_or_else(|e| {
                panic!("{label}: refused Phase 0 cold delete must not abort run: {e}")
            });
            assert_eq!(rep.get("expired").and_then(JsonValue::as_i64), Some(1));
            assert_eq!(count(&db), 0, "{label}: local expired segment must be removed");
            drop(db);
            let reopened = TrajectDb::open(cfg).unwrap();
            assert_eq!(count(&reopened), 0, "{label}: stays empty after reopen");
            drop(reopened);
        } else {
            assert!(
                res.is_err(),
                "{label}: below level 3 keeps returning Phase 0 cold delete error"
            );
            assert_eq!(
                count(&db),
                2,
                "{label}: run aborted before expiring local segment below level 3"
            );
            drop(db);
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn span_delete_replay_segments_matches_duplicate_id_by_path() {
    use crate::engine::span_delete::{DELETE_ROWS_RETENTION, SpanDeletePlan, span_row_id};

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let fresh_ns = now.saturating_sub(60 * 1_000_000_000);

    // Repeat with an equal-length old file (2 rows) and an old file LONGER than the new one (5 rows).
    for old_rows in [2usize, 5usize] {
        let dir = std::env::temp_dir().join(format!(
            "span-delete-replay-by-path-old{old_rows}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = archive_crash_config(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        // Mount the NEW file first at segments[0] with segment_id = 1.
        let new_spans = vec![
            unversioned_span_at(fresh_ns + 1_000, "fresh", "new_0"),
            unversioned_span_at(fresh_ns + 2_000, "fresh", "new_1"),
        ];
        db.ingest_spans(new_spans).unwrap();
        db.flush().unwrap();

        // Mount the OLD file second at segments[1] with the SAME numeric segment_id = 1.
        let old_spans = (0..old_rows)
            .map(|i| {
                unversioned_span_at(
                    old_ns + (i as u64 + 1) * 1_000,
                    "old",
                    &format!("old_{i}"),
                )
            })
            .collect::<Vec<_>>();
        let old_path =
            mount_duplicate_id_local_segment(&db, &dir, 1, "seg_00000001_old.tseg", &old_spans);

        // Log a durable SpanDelete WAL record targeting ONLY the rows of the OLD file, then
        // drop the DB before any `.tdv` sidecar is written so reopen must replay from WAL.
        {
            let mut inner = db.inner.write().unwrap();
            assert_eq!(inner.columnar.segments.len(), 2);
            assert_eq!(inner.columnar.segments[0].zonemap.segment_id, 1);
            assert_eq!(inner.columnar.segments[1].zonemap.segment_id, 1);
            assert_eq!(inner.columnar.segments[1].path, old_path);
            let old_seg = Arc::clone(&inner.columnar.segments[1]);

            let mut deleted_ids: HashSet<[u8; 24]> = HashSet::new();
            let mut plan = SpanDeletePlan {
                ids: &mut deleted_ids,
                frames: Vec::new(),
                current: vec![DELETE_ROWS_RETENTION],
                local_actions: Vec::new(),
                prev_journal_snap: None,
                wal_written: false,
            };
            old_seg
                .visit_live_span_bytes(|_, row| {
                    let id = *span_row_id(row)?;
                    plan.add_row(id, row);
                    Ok(())
                })
                .unwrap();
            assert_eq!(plan.ids.len(), old_rows);
            let inner_ref = &mut *inner;
            plan.persist(&mut inner_ref.wal, &inner_ref.config).unwrap();
        }
        drop(db);

        let new_path = dir.join("segments").join("seg_00000001.tseg");
        assert!(
            !crate::storage::deletion_vec::tdv_path_for_segment(&old_path).exists(),
            "test must stop before any .tdv is written"
        );

        let reopened = TrajectDb::open(cfg)
            .unwrap_or_else(|e| panic!("old_rows={old_rows}: reopen replay must not fail: {e}"));
        assert!(
            crate::storage::deletion_vec::tdv_path_for_segment(&old_path).exists(),
            "reopen replay must write the .tdv sidecar for the old file"
        );
        assert!(
            !crate::storage::deletion_vec::tdv_path_for_segment(&new_path).exists(),
            "reopen replay must not write a .tdv sidecar for the living new file"
        );
        {
            let inner = reopened.inner.read().unwrap();
            assert_eq!(inner.columnar.segments.len(), 2);
            assert_eq!(
                inner.columnar.segments[0].path.file_name().unwrap(),
                "seg_00000001.tseg",
                "new file must stay first in segments"
            );
            assert_eq!(
                inner.columnar.segments[1].path.file_name().unwrap(),
                "seg_00000001_old.tseg",
                "old file must stay second in segments"
            );
        }
        assert_eq!(
            query_span_names(&reopened),
            vec!["new_0", "new_1"],
            "old_rows={old_rows}: all new rows must survive and all old rows must be deleted on replay"
        );
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }
}


#[test]
fn archive_to_tape_crash_after_link_after_save_and_failed_save_retry_in_same_process() {
    use crate::storage::tiering::{read_and_verify_tape_archive, StorageTier};

    let temp_dir = |label: &str| {
        let p = std::env::temp_dir().join(format!("{label}_{}", SpanId::new_random().to_hex()));
        fs::create_dir_all(&p).unwrap();
        p
    };
    let make_span = |label: &str, ts: u64| Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: label.to_string(),
        output_text: format!("payload-{label}"),
        start_ns: ts,
        end_ns: ts + 10,
        ..Span::default()
    };

    // 1. Crash after hard link (before TierManager::save), then second run in reopened DB.
    {
        let dir = temp_dir("tape_crash_after_link");
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let s1 = make_span("link_s1", 1_700_000_000_000_000_001);
        let s2 = make_span("link_s2", 1_700_000_000_000_000_002);
        let tape = backups.join("link.ttape");
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.ingest_span(s1.clone()).unwrap();
            db.archive_to_tape(&tape, None, true).unwrap();
            db.ingest_span(s2.clone()).unwrap();
            db.flush().unwrap();

            let err = crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 7, || {
                crate::engine::with_after_tape_put_aside_link_hook_for_test(
                    |_| Err(DbError::Io(std::io::Error::other("simulated crash after link"))),
                    || db.query("ARCHIVE TO TAPE 'link.ttape' OFFLOAD"),
                )
            })
            .expect_err("crash after link must fail");
            assert!(matches!(err, DbError::Io(_)));

            // Link exists and is the exact same file, while TIER_MANIFEST still points at link.ttape.
            let linked = backups.join("link.before-7-1025.ttape");
            assert!(linked.is_file());
            assert!(crate::storage::backup::same_file(&tape, &linked).unwrap());
            let recs = db.tier_records().unwrap();
            assert!(
                recs.iter()
                    .any(|r| r.tier == StorageTier::ArchiveTape
                        && r.tape_path.as_deref() == Some(tape.to_string_lossy().as_ref())),
                "TIER_MANIFEST must still point at original link.ttape before save"
            );
        }
        // Reopen and replay the exact same log entry/statement.
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let res = crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 7, || {
            db2.query("ARCHIVE TO TAPE 'link.ttape' OFFLOAD")
        })
        .unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        assert_eq!(res.rows[0][prev_col].as_str(), Some("link.before-7-1025.ttape"));
        assert!(
            !backups.join("link.before-7-1025.1.ttape").exists(),
            "replay after link crash must reuse same_file without creating .1"
        );
        db2.query("RESTORE FROM TAPE 'link.ttape'").unwrap();
        assert_eq!(db2.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(1));
        assert_eq!(db2.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text, s2.output_text);
        db2.query("RESTORE FROM TAPE 'link.before-7-1025.ttape'").unwrap();
        assert_eq!(db2.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
        assert_eq!(db2.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text, s1.output_text);
        drop(db2);
        let _ = fs::remove_dir_all(&dir);
    }

    // 2. Crash after TierManager::save (before writer overwrites target), then second run.
    {
        let dir = temp_dir("tape_crash_after_save");
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let s1 = make_span("save_s1", 1_700_000_000_000_000_001);
        let s2 = make_span("save_s2", 1_700_000_000_000_000_002);
        let tape = backups.join("save.ttape");
        let saved_aside = backups.join("save.before-9-1025.ttape");
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.ingest_span(s1.clone()).unwrap();
            db.archive_to_tape(&tape, None, true).unwrap();
            db.ingest_span(s2.clone()).unwrap();
            db.flush().unwrap();

            let err = crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 9, || {
                crate::engine::with_after_tape_put_aside_save_hook_for_test(
                    |_| Err(DbError::Io(std::io::Error::other("simulated crash after save"))),
                    || db.query("ARCHIVE TO TAPE 'save.ttape' OFFLOAD"),
                )
            })
            .expect_err("crash after save must fail");
            assert!(matches!(err, DbError::Io(_)));
            assert!(saved_aside.is_file());
        }
        // Reopen and replay: s1 already points to save.before-9-1025.ttape, so writer runs cleanly
        // AND the second run still answers previous_tape_path = save.before-9-1025.ttape.
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let res2 = crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 9, || {
            db2.query("ARCHIVE TO TAPE 'save.ttape' OFFLOAD")
        })
        .unwrap();
        let prev_col = res2.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        assert_eq!(
            res2.rows[0][prev_col].as_str(),
            Some("save.before-9-1025.ttape"),
            "second run must report previous_tape_path when a record names <stem>.before-<index>-<step>"
        );
        assert!(!backups.join("save.before-9-1025.1.ttape").exists());
        read_and_verify_tape_archive(&tape).unwrap();
        read_and_verify_tape_archive(&saved_aside).unwrap();
        db2.query("RESTORE FROM TAPE 'save.ttape'").unwrap();
        assert_eq!(db2.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(1));
        assert_eq!(db2.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text, s2.output_text);
        db2.query("RESTORE FROM TAPE 'save.before-9-1025.ttape'").unwrap();
        assert_eq!(db2.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
        assert_eq!(db2.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text, s1.output_text);
        drop(db2);
        let _ = fs::remove_dir_all(&dir);
    }

    // 3. Failed TierManager::save followed by a second try in the SAME process.
    {
        let dir = temp_dir("tape_failed_save_same_proc");
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let s1 = make_span("fsave_s1", 1_700_000_000_000_000_001);
        let s2 = make_span("fsave_s2", 1_700_000_000_000_000_002);
        let tape = backups.join("fsave.ttape");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.ingest_span(s1.clone()).unwrap();
        db.archive_to_tape(&tape, None, true).unwrap();
        let orig_bytes = fs::read(&tape).unwrap();
        db.ingest_span(s2.clone()).unwrap();
        db.flush().unwrap();

        // Force TierManager::save to fail by placing a directory at TIER_MANIFEST.json.tmp.
        let blocker = dir.join("TIER_MANIFEST.json.tmp");
        fs::create_dir(&blocker).unwrap();
        let err = db
            .query("ARCHIVE TO TAPE 'fsave.ttape' OFFLOAD")
            .expect_err("failed TierManager::save must return error");
        assert!(matches!(err, DbError::Io(_)));
        // Original tape is untouched AND in-memory tape_path was restored to fsave.ttape!
        assert_eq!(fs::read(&tape).unwrap(), orig_bytes);
        let recs_after_fail = db.tier_records().unwrap();
        assert!(
            recs_after_fail.iter().any(|r| {
                r.tier == StorageTier::ArchiveTape
                    && r.tape_path.as_deref() == Some(tape.to_string_lossy().as_ref())
            }),
            "failed save must restore old tape_path in memory"
        );

        // Remove blocker and retry in the SAME process.
        fs::remove_dir(&blocker).unwrap();
        let res = db.query("ARCHIVE TO TAPE 'fsave.ttape' OFFLOAD").unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let prev = res.rows[0][prev_col]
            .as_str()
            .expect("retry in same process must put aside previous tape")
            .to_string();
        assert!(prev.starts_with("fsave.before-"));
        db.query("BACKUP TO 'snap_after_retry'").unwrap();
        crate::storage::backup::verify_backup(backups.join("snap_after_retry")).unwrap();
        db.query("RESTORE FROM TAPE 'fsave.ttape'").unwrap();
        db.query(&format!("RESTORE FROM TAPE '{prev}'")).unwrap();
        assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
        assert_eq!(db.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text, s1.output_text);
        assert_eq!(db.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text, s2.output_text);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    // 4. Unmounted ArchiveTape record WITHOUT offload_hash AND duplicate segment_id with a
    //    different mounted file name both still trigger put-aside.
    {
        let dir = temp_dir("tape_no_hash_and_dup_sid");
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let s1 = make_span("nh_s1", 1_700_000_000_000_000_001);
        let s2 = make_span("nh_s2", 1_700_000_000_000_000_002);
        let tape = backups.join("legacy_nh.ttape");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.ingest_span(s1.clone()).unwrap();
        db.archive_to_tape(&tape, None, true).unwrap();
        db.ingest_span(s2.clone()).unwrap();
        db.flush().unwrap();

        // Strip offload_hash from the unmounted record AND adjust its segment_id to match the
        // currently mounted segment while keeping its distinct offloaded file_name.
        {
            let mut inner = db.inner.write().unwrap();
            let mounted_sid = inner.columnar.segments[0].zonemap.segment_id;
            let mounted_fname = inner.columnar.segments[0]
                .path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            let off_sid = *inner
                .tier_manager
                .records
                .values()
                .find(|r| r.tier == StorageTier::ArchiveTape)
                .map(|r| &r.segment_id)
                .unwrap();
            let mut rec = inner.tier_manager.records.remove(&off_sid).unwrap();
            inner.tier_manager.tape_hashes.remove(&off_sid);
            assert_ne!(rec.file_name, mounted_fname);
            rec.segment_id = mounted_sid;
            inner.tier_manager.records.insert(mounted_sid, rec);
            inner.tier_manager.save().unwrap();
        }
        let res = db.query("ARCHIVE TO TAPE 'legacy_nh.ttape'").unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let prev_nh = res.rows[0][prev_col]
            .as_str()
            .expect("unmounted ArchiveTape record without hash and with distinct file_name must still put old tape aside");
        assert!(prev_nh.starts_with("legacy_nh.before-"), "{prev_nh}");
        let recs_after_nh = db.tier_records().unwrap();
        let unmounted_rec = recs_after_nh
            .iter()
            .find(|r| r.tier == StorageTier::ArchiveTape)
            .expect("unmounted ArchiveTape record");
        assert!(
            unmounted_rec
                .tape_path
                .as_deref()
                .is_some_and(|p| p.ends_with(prev_nh)),
            "record update loop must NOT overwrite tape_path of a record whose file_name differs: {unmounted_rec:?}"
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn apply_retention_tier_record_expired_next_to_mixed_and_pinned_across_runs() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::tiering::{RetentionPolicy, RetentionRule, StorageTier};

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let fresh_ns = now.saturating_sub(60 * 1_000_000_000);

    // Case 1: Expired file next to a mixed file sharing segment_id = 1, in BOTH orders,
    // at direct and apply level 3. Once the expired file is unlinked and the mixed file is
    // rewritten under a new segment_id, segment_id = 1 has no living file left and its tier
    // record must be StorageTier::Expired (not left Hot forever).
    for expired_first in [true, false] {
        for apply_level in [None, Some(3u32)] {
            let label = format!(
                "expired_first={expired_first}-{}",
                match apply_level {
                    None => "direct".to_string(),
                    Some(lvl) => format!("level-{lvl}"),
                }
            );
            let dir = std::env::temp_dir().join(format!(
                "ret-tier-exp-mixed-{label}-{}",
                TraceId::new_random().to_hex()
            ));
            let cfg = archive_crash_config(&dir);
            let db = TrajectDb::open(cfg.clone()).unwrap();

            let expired_spans = vec![
                unversioned_span_at(old_ns + 1_000, "old", "old_a_0"),
                unversioned_span_at(old_ns + 2_000, "old", "old_a_1"),
            ];
            let mixed_spans = vec![
                unversioned_span_at(old_ns + 3_000, "keep", "keep_b_0"),
                unversioned_span_at(old_ns + 4_000, "old", "old_b_0"),
            ];

            if expired_first {
                db.ingest_spans(expired_spans).unwrap();
                db.flush().unwrap();
                mount_duplicate_id_local_segment(
                    &db,
                    &dir,
                    1,
                    "seg_00000001_mixed.tseg",
                    &mixed_spans,
                );
            } else {
                db.ingest_spans(mixed_spans).unwrap();
                db.flush().unwrap();
                mount_duplicate_id_local_segment(
                    &db,
                    &dir,
                    1,
                    "seg_00000001_expired.tseg",
                    &expired_spans,
                );
            }

            db.set_retention_policy(RetentionPolicy {
                policy_id: "expire_with_keep".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: Some(86_400),
                keep_eval_scores_forever: true,
                rules: vec![RetentionRule {
                    rule_id: "keep_user".into(),
                    match_field: "user_id".into(),
                    match_value: Some("keep".into()),
                    warm_after_secs: None,
                    cold_after_secs: None,
                    tape_after_secs: None,
                    expire_after_secs: None,
                    never_expire: true,
                }],
                created_ns: now,
            })
            .unwrap();

            {
                let _scope = apply_level.map(ApplyLevelScope::enter);
                db.apply_retention(None, None, Some(now))
                    .unwrap_or_else(|e| panic!("{label}: apply_retention failed: {e}"));
            }

            assert_eq!(query_span_names(&db), vec!["keep_b_0"], "{label}");
            let recs = db.tier_records().unwrap();
            let rec1 = recs
                .iter()
                .find(|r| r.segment_id == 1)
                .expect("tier record for expired segment_id=1");
            assert_eq!(
                rec1.tier,
                StorageTier::Expired,
                "{label}: segment_id=1 has no living file left after expired+mixed run: {recs:?}"
            );
            let new_rec = recs
                .iter()
                .find(|r| r.segment_id != 1)
                .expect("tier record for rewritten mixed segment");
            assert_ne!(
                new_rec.tier,
                StorageTier::Expired,
                "{label}: rewritten mixed segment must stay non-Expired: {new_rec:?}"
            );
            drop(db);

            let reopened = TrajectDb::open(cfg).unwrap();
            assert_eq!(query_span_names(&reopened), vec!["keep_b_0"], "{label} reopen");
            let recs = reopened.tier_records().unwrap();
            let rec1 = recs
                .iter()
                .find(|r| r.segment_id == 1)
                .expect("tier record for segment_id=1 after reopen");
            assert_eq!(
                rec1.tier,
                StorageTier::Expired,
                "{label}: segment_id=1 must remain Expired after reopen: {recs:?}"
            );
            drop(reopened);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    // Case 2: Pinned duplicate-ID pair whose two files expire in different retention runs,
    // in BOTH orders, at direct and apply level 3. Run 1 empties only the older file (leaving
    // the tier record non-Expired while the newer sibling lives); Run 2 empties the newer file
    // while the first file stays mounted with 0 live rows, so the tier record must become
    // StorageTier::Expired.
    let with_tenant = |mut sp: Span| {
        sp.attributes
            .insert("tenant_id".into(), JsonValue::String("t-pin-runs".into()));
        sp
    };
    let later_now = now.saturating_add(2 * 86_400 * 1_000_000_000);
    for older_first in [true, false] {
        for apply_level in [None, Some(3u32)] {
            let label = format!(
                "older_first={older_first}-{}",
                match apply_level {
                    None => "direct".to_string(),
                    Some(lvl) => format!("level-{lvl}"),
                }
            );
            let dir = std::env::temp_dir().join(format!(
                "ret-tier-pin-runs-{label}-{}",
                TraceId::new_random().to_hex()
            ));
            let cfg = archive_crash_config(&dir);
            let db = TrajectDb::open(cfg.clone()).unwrap();

            let older_spans = vec![
                with_tenant(unversioned_span_at(old_ns + 1_000, "old", "old_a_0")),
                with_tenant(unversioned_span_at(old_ns + 2_000, "old", "old_a_1")),
            ];
            let newer_spans = vec![
                with_tenant(unversioned_span_at(fresh_ns + 1_000, "later", "later_b_0")),
                with_tenant(unversioned_span_at(fresh_ns + 2_000, "later", "later_b_1")),
            ];

            if older_first {
                db.ingest_spans(older_spans).unwrap();
                db.flush().unwrap();
                mount_duplicate_id_local_segment(
                    &db,
                    &dir,
                    1,
                    "seg_00000001_newer.tseg",
                    &newer_spans,
                );
            } else {
                db.ingest_spans(newer_spans).unwrap();
                db.flush().unwrap();
                mount_duplicate_id_local_segment(
                    &db,
                    &dir,
                    1,
                    "seg_00000001_older.tseg",
                    &older_spans,
                );
            }

            db.create_branch("pin_two_runs", None, "t-pin-runs", "pin dup id")
                .unwrap();
            assert!(db.branches.is_segment_pinned(1));

            db.set_retention_policy(RetentionPolicy {
                policy_id: "expire_1d".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: Some(86_400),
                keep_eval_scores_forever: true,
                rules: Vec::new(),
                created_ns: now,
            })
            .unwrap();

            // Run 1: only the older file expires; newer sibling stays live, so tier record stays non-Expired.
            {
                let _scope = apply_level.map(ApplyLevelScope::enter);
                db.apply_retention(None, None, Some(now))
                    .unwrap_or_else(|e| panic!("{label}: run 1 failed: {e}"));
            }
            assert_eq!(
                query_span_names(&db),
                vec!["later_b_0", "later_b_1"],
                "{label}: run 1 must keep newer sibling"
            );
            let rec1_after_run1 = db
                .tier_records()
                .unwrap()
                .into_iter()
                .find(|r| r.segment_id == 1)
                .expect("record 1 after run 1");
            assert_ne!(
                rec1_after_run1.tier,
                StorageTier::Expired,
                "{label}: run 1 must keep tier record non-Expired while newer sibling lives: {rec1_after_run1:?}"
            );

            // Run 2: newer sibling now expires too; older file is still mounted under the branch pin
            // with 0 live rows, so no living file remains and tier record must become Expired.
            {
                let _scope = apply_level.map(ApplyLevelScope::enter);
                db.apply_retention(None, None, Some(later_now))
                    .unwrap_or_else(|e| panic!("{label}: run 2 failed: {e}"));
            }
            assert_eq!(count(&db), 0, "{label}: run 2 must expire remaining sibling");
            let rec1_after_run2 = db
                .tier_records()
                .unwrap()
                .into_iter()
                .find(|r| r.segment_id == 1)
                .expect("record 1 after run 2");
            assert_eq!(
                rec1_after_run2.tier,
                StorageTier::Expired,
                "{label}: run 2 must mark tier record Expired once no living file remains: {rec1_after_run2:?}"
            );
            drop(db);

            let reopened = TrajectDb::open(cfg).unwrap();
            assert_eq!(count(&reopened), 0, "{label}: reopen after run 2");
            let rec1_reopen = reopened
                .tier_records()
                .unwrap()
                .into_iter()
                .find(|r| r.segment_id == 1)
                .expect("record 1 after reopen");
            assert_eq!(
                rec1_reopen.tier,
                StorageTier::Expired,
                "{label}: tier record must remain Expired after reopen: {rec1_reopen:?}"
            );
            drop(reopened);
            fs::remove_dir_all(dir).unwrap();
        }
    }
}

const APPLY_RETENTION_OSP_CRASH_DIR_ENV: &str = "TRAJECTDB_TEST_APPLY_RETENTION_OSP_CRASH_DIR";
const APPLY_RETENTION_OSP_CRASH_STORE_ENV: &str = "TRAJECTDB_TEST_APPLY_RETENTION_OSP_CRASH_STORE";

fn osp_retention_crash_config(dir: &std::path::Path, store_dir: &std::path::Path) -> DbConfig {
    let mut cfg = retention_crash_config(dir);
    cfg.manifest_poll_interval_ms = 60_000;
    cfg.cold_store = Some(Arc::new(
        crate::storage::object_store::LocalFsObjectStore::new(store_dir)
            .expect("open LocalFsObjectStore"),
    ));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "retention-osp-crash".to_string();
    cfg
}

#[test]
fn apply_retention_osp_crash_child() {
    let (Some(dir), Some(store_dir)) = (
        std::env::var_os(APPLY_RETENTION_OSP_CRASH_DIR_ENV),
        std::env::var_os(APPLY_RETENTION_OSP_CRASH_STORE_ENV),
    ) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let store_dir = PathBuf::from(store_dir);
    let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir))
        .expect("open osp retention crash child db");
    match db.query("APPLY RETENTION") {
        Ok(_) => panic!("armed osp apply_retention crash point was not reached (query succeeded)"),
        Err(err) => {
            panic!("armed osp apply_retention crash point was not reached (query error: {err:?})")
        }
    }
}

fn run_apply_retention_osp_crash_child(
    dir: &std::path::Path,
    store_dir: &std::path::Path,
    point: &str,
) {
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::apply_retention_osp_crash_child"),
        None => "apply_retention_osp_crash_child".to_string(),
    };
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(APPLY_RETENTION_OSP_CRASH_DIR_ENV, dir)
        .env(APPLY_RETENTION_OSP_CRASH_STORE_ENV, store_dir)
        .env(crate::fault_hooks::ABORT_AT_ENV, point)
        .output()
        .expect("spawn osp apply_retention crash child");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(&format!("crash point '{point}' reached")),
        "child must abort at '{point}'; status={:?}, stderr={stderr}",
        out.status
    );
}

fn assert_apply_retention_osp_crash_recovery(point: &str) {
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("ret-osp-crash-{point}-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("ret-osp-store-{point}-{nonce}"));
    let reader_dir = std::env::temp_dir().join(format!("ret-osp-reader-{point}-{nonce}"));
    let dir_l2 = std::env::temp_dir().join(format!("ret-osp-crash-l2-{point}-{nonce}"));
    let store_l2 = std::env::temp_dir().join(format!("ret-osp-store-l2-{point}-{nonce}"));
    let dir_l3 = std::env::temp_dir().join(format!("ret-osp-crash-l3-{point}-{nonce}"));
    let store_l3 = std::env::temp_dir().join(format!("ret-osp-store-l3-{point}-{nonce}"));
    let dir_pf = std::env::temp_dir().join(format!("ret-osp-crash-pf-{point}-{nonce}"));
    let store_pf = std::env::temp_dir().join(format!("ret-osp-store-pf-{point}-{nonce}"));
    let dir_pf_reopen = std::env::temp_dir().join(format!("ret-osp-crash-pf2-{point}-{nonce}"));
    let store_pf_reopen = std::env::temp_dir().join(format!("ret-osp-store-pf2-{point}-{nonce}"));
    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let keep_vec = vec![1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let old_vec = vec![0.0f32, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let extra_vec = vec![0.0f32, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let mut keep_ids: HashSet<(TraceId, SpanId)> = HashSet::new();
    let mut old_ids: HashSet<(TraceId, SpanId)> = HashSet::new();

    {
        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
        let mut spans = Vec::with_capacity(10);
        for i in 0..5u64 {
            let mut sp = unversioned_span_at(old_ns + i * 1_000, "keep", &format!("keep_{i}"));
            sp.embedding = Some(keep_vec.clone());
            keep_ids.insert((sp.trace_id, sp.span_id));
            spans.push(sp);
        }
        for i in 0..5u64 {
            let mut sp =
                unversioned_span_at(old_ns + (5 + i) * 1_000, "old", &format!("old_{i}"));
            sp.embedding = Some(old_vec.clone());
            old_ids.insert((sp.trace_id, sp.span_id));
            spans.push(sp);
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "default_retention".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "keep_user".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .unwrap();
    }

    run_apply_retention_osp_crash_child(&dir, &store_dir, point);

    // Shard at level 2: unchanged (expired IDs remain in HNSW after reopen).
    copy_dir_without_lock(&dir, &dir_l2);
    copy_dir_without_lock(&store_dir, &store_l2);
    fs::write(
        dir_l2.join(RAFT_APPLY_LEVEL_STATE_FILE),
        crate::cluster::apply_level::encode_apply_level_state(2),
    )
    .unwrap();
    {
        let reopened_l2 = TrajectDb::open(osp_retention_crash_config(&dir_l2, &store_l2)).unwrap();
        let l2_hits = reopened_l2.search_vector_raw(&old_vec, 10).unwrap();
        assert!(
            l2_hits
                .iter()
                .any(|h| old_ids.contains(&(h.trace_id, h.span_id))),
            "OSP shard at level 2 must preserve v1.13.2 behavior after crash at {point}"
        );
    }

    // Shard at level 3: fixed.
    copy_dir_without_lock(&dir, &dir_l3);
    copy_dir_without_lock(&store_dir, &store_l3);
    fs::write(
        dir_l3.join(RAFT_APPLY_LEVEL_STATE_FILE),
        crate::cluster::apply_level::encode_apply_level_state(3),
    )
    .unwrap();
    {
        let reopened_l3 = TrajectDb::open(osp_retention_crash_config(&dir_l3, &store_l3)).unwrap();
        let l3_old_hits = reopened_l3.search_vector_raw(&old_vec, 10).unwrap();
        assert!(
            l3_old_hits
                .iter()
                .all(|h| !old_ids.contains(&(h.trace_id, h.span_id))),
            "OSP shard at level 3 must return no expired IDs after crash at {point}"
        );
        let l3_keep_hits = reopened_l3.search_vector_raw(&keep_vec, 10).unwrap();
        assert_eq!(
            l3_keep_hits
                .iter()
                .filter(|h| keep_ids.contains(&(h.trace_id, h.span_id)))
                .count(),
            5
        );
    }

    // One ingest + flush_with_mode(false) + reopen without flush.
    copy_dir_without_lock(&dir, &dir_pf);
    copy_dir_without_lock(&store_dir, &store_pf);
    {
        let pf_db = TrajectDb::open(osp_retention_crash_config(&dir_pf, &store_pf)).unwrap();
        let mut extra = unversioned_span_at(now, "keep", "extra_osp_after_crash");
        extra.embedding = Some(extra_vec.clone());
        pf_db.ingest_spans(vec![extra]).unwrap();
        pf_db.flush_with_mode(false).unwrap();
        copy_dir_without_lock(&dir_pf, &dir_pf_reopen);
        copy_dir_without_lock(&store_pf, &store_pf_reopen);
    }
    {
        let pf_reopened =
            TrajectDb::open(osp_retention_crash_config(&dir_pf_reopen, &store_pf_reopen)).unwrap();
        let pf_old_hits = pf_reopened.search_vector_raw(&old_vec, 10).unwrap();
        assert!(
            pf_old_hits
                .iter()
                .all(|h| !old_ids.contains(&(h.trace_id, h.span_id))),
            "OSP reopen after ingest + flush_with_mode(false) must return no expired IDs ({point})"
        );
        let pf_keep_hits = pf_reopened.search_vector_raw(&keep_vec, 10).unwrap();
        assert_eq!(
            pf_keep_hits
                .iter()
                .filter(|h| keep_ids.contains(&(h.trace_id, h.span_id)))
                .count(),
            5,
            "OSP reopen after ingest + flush_with_mode(false) must keep all 5 living vectors ({point})"
        );
    }

    let reopened = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir))
        .unwrap_or_else(|e| panic!("reopen after crash at {point} failed: {e}"));
    let old_hits = reopened.search_vector_raw(&old_vec, 10).unwrap();
    assert!(
        old_hits
            .iter()
            .all(|h| !old_ids.contains(&(h.trace_id, h.span_id))),
        "OSP reopen after crash at {point} must return no expired ID from search_vector_raw"
    );
    let keep_hits = reopened.search_vector_raw(&keep_vec, 10).unwrap();
    assert_eq!(
        keep_hits
            .iter()
            .filter(|h| keep_ids.contains(&(h.trace_id, h.span_id)))
            .count(),
        5,
        "OSP reopen after crash at {point} must keep all 5 living vectors"
    );
    let keep_count = reopened
        .query("SELECT count() FROM spans WHERE user_id = 'keep'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let old_count = reopened
        .query("SELECT count() FROM spans WHERE user_id = 'old'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(keep_count, 5, "reopen after {point} must keep 5 spans");
    assert_eq!(old_count, 0, "reopen after {point} must remove 5 old spans");

    let mut rcfg = osp_retention_crash_config(&reader_dir, &store_dir);
    rcfg.read_only = true;
    rcfg.object_store_primary = false;
    let reader = TrajectDb::open(rcfg)
        .unwrap_or_else(|e| panic!("reader open after {point} failed: {e}"));
    let r_keep = reader
        .query("SELECT count() FROM spans WHERE user_id = 'keep'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let r_old = reader
        .query("SELECT count() FROM spans WHERE user_id = 'old'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(r_keep, 5, "reader after {point} must see 5 kept spans");
    assert_eq!(r_old, 0, "reader after {point} must see 0 expired spans");
    drop(reader);

    reopened.query("APPLY RETENTION").unwrap();
    assert_eq!(count(&reopened), 5);
    drop(reopened);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&reader_dir);
    let _ = fs::remove_dir_all(&dir_l2);
    let _ = fs::remove_dir_all(&store_l2);
    let _ = fs::remove_dir_all(&dir_l3);
    let _ = fs::remove_dir_all(&store_l3);
    let _ = fs::remove_dir_all(&dir_pf);
    let _ = fs::remove_dir_all(&store_pf);
    let _ = fs::remove_dir_all(&dir_pf_reopen);
    let _ = fs::remove_dir_all(&store_pf_reopen);
}

#[test]
fn apply_retention_osp_crash_before_remote_manifest_keeps_five_and_zero() {
    assert_apply_retention_osp_crash_recovery("purge_mounted_before_remote_manifest_commit");
}

#[test]
fn apply_retention_osp_crash_after_remote_manifest_keeps_five_and_zero() {
    assert_apply_retention_osp_crash_recovery("purge_mounted_after_remote_manifest_commit");
}

#[test]
fn duplicate_segment_id_delete_user_table_across_apply_levels() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::compactor::StatelessCompactor;
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use crate::storage::tiering::{SegmentTierRecord, StorageTier};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct TogglePutFailStore {
        inner: InMemoryObjectStore,
        fail_puts: AtomicBool,
    }

    impl ObjectStore for TogglePutFailStore {
        fn uri_root(&self) -> Result<Option<String>> {
            self.inner.uri_root()
        }
        fn put(&self, key: &str, bytes: &[u8]) -> Result<()> {
            if self.fail_puts.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected put failure".into()));
            }
            self.inner.put(key, bytes)
        }
        fn put_if_none_match(&self, key: &str, bytes: &[u8]) -> Result<bool> {
            if self.fail_puts.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cas failure".into()));
            }
            self.inner.put_if_none_match(key, bytes)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let base_ns = crate::model::ids::now_unix_nanos().saturating_sub(10_000_000_000);
    let mk_spans = |nums: &[u64], u_spans: &[u64]| -> Vec<Span> {
        nums.iter()
            .map(|&n| Span {
                trace_id: TraceId::parse_flexible(&format!("{n:032x}")).unwrap(),
                span_id: SpanId::parse_flexible(&format!("{n:016x}")).unwrap(),
                name: format!("span-{n:02}"),
                user_id: if u_spans.contains(&n) { "u" } else { "other" }.to_string(),
                start_ns: base_ns + n * 1_000_000,
                end_ns: base_ns + n * 1_000_000 + 500_000,
                ..Default::default()
            })
            .collect()
    };
    let expected_names = |nums: &[u64]| -> Vec<String> {
        let mut v: Vec<String> = nums.iter().map(|n| format!("span-{n:02}")).collect();
        v.sort();
        v
    };

    let cases: &[(&str, &[u64], i64, &[u64])] = &[
        ("u_5", &[5], 1, &[1, 2, 3, 4, 6]),
        ("u_5_6", &[5, 6], 2, &[1, 2, 3, 4]),
        ("u_4_5", &[4, 5], 2, &[1, 2, 3, 6]),
        ("u_4_5_6", &[4, 5, 6], 3, &[1, 2, 3]),
    ];

    for apply_level in [1u32, 2u32, 3u32] {
        for &(case_name, u_spans, want_answer, want_surviving) in cases {
            let label = format!("level_{apply_level}_{case_name}");
            let root = std::env::temp_dir().join(format!(
                "dup-id-delete-apply-{label}-{}",
                TraceId::new_random().to_hex()
            ));
            let writer_dir = root.join("writer");
            let comp_dir = root.join("comp");
            let reader_dir = root.join("reader");
            let prefix = format!("maint/dup-id-delete-{label}");

            let inner_store = Arc::new(TogglePutFailStore {
                inner: InMemoryObjectStore::new(),
                fail_puts: AtomicBool::new(false),
            });
            let store: Arc<dyn ObjectStore> = inner_store.clone();

            let open_writer = || {
                let mut cfg = DbConfig::new(&writer_dir).with_manifest_poll_interval_ms(60_000);
                cfg.cold_store = Some(Arc::clone(&store));
                cfg.object_store_primary = true;
                cfg.object_store_prefix = prefix.clone();
                TrajectDb::open(cfg).unwrap()
            };

            let writer = open_writer();
            writer.ingest_spans(mk_spans(&[1, 2], u_spans)).unwrap();
            writer.flush().unwrap();
            writer.ingest_spans(mk_spans(&[3, 4], u_spans)).unwrap();
            writer.flush().unwrap();

            writer.ingest_spans(mk_spans(&[5, 6], u_spans)).unwrap();
            inner_store.fail_puts.store(true, Ordering::SeqCst);
            assert!(writer.flush().is_err());
            inner_store.fail_puts.store(false, Ordering::SeqCst);

            let compactor = StatelessCompactor::new(
                "comp-maint",
                Arc::clone(&store),
                &prefix,
                &comp_dir,
                None,
            )
            .unwrap();
            let rep = compactor.compact_once(8, 100_000).unwrap();
            assert!(rep.committed);
            assert_eq!(compactor.gc_retired_segments(0).unwrap().len(), 2);

            writer.refresh_object_store_manifest().unwrap();

            {
                let mut inner = writer.inner.write().unwrap();
                assert_eq!(inner.columnar.segments.len(), 2, "{label}: expected 2 mounted files");
                assert_eq!(inner.columnar.segments[0].zonemap.segment_id, 3);
                assert_eq!(inner.columnar.segments[1].zonemap.segment_id, 3);
                assert!(inner.columnar.segments[0].is_cold_remote());
                assert!(!inner.columnar.segments[1].is_cold_remote());
                assert_ne!(
                    inner.columnar.segments[0].path,
                    inner.columnar.segments[1].path
                );
                // Seed a tier record for segment_id=3 to verify it is retained whenever a
                // duplicate-ID sibling remains mounted after dropping the local file.
                inner.tier_manager.records.entry(3).or_insert(SegmentTierRecord {
                    segment_id: 3,
                    file_name: "seg_00000003.tseg".to_string(),
                    tier: StorageTier::Hot,
                    min_start_ns: base_ns,
                    max_start_ns: base_ns + 10_000_000,
                    size_bytes: 1024,
                    row_count: 2,
                    cold_key: None,
                    tape_path: None,
                    updated_ns: base_ns,
                });
            }

            let answer = {
                let _scope = ApplyLevelScope::enter(apply_level);
                let res = writer
                    .query("DELETE FROM spans WHERE user_id = 'u'")
                    .unwrap();
                res.rows[0][1].as_i64().unwrap()
            };
            assert_eq!(answer, want_answer, "{label}: unexpected deleted row count");

            if u_spans == [5, 6] {
                let inner = writer.inner.read().unwrap();
                assert_eq!(
                    inner.columnar.segments.len(),
                    1,
                    "{label}: only the bucket segment 3 must remain mounted"
                );
                assert!(
                    inner.columnar.segments[0].is_cold_remote(),
                    "{label}: surviving segment 3 must be the bucket file"
                );
                assert!(
                    inner.tier_manager.records.contains_key(&3),
                    "{label}: tier record for segment_id=3 must stay while bucket file is still mounted"
                );
            }

            let want = expected_names(want_surviving);
            assert_eq!(
                query_span_names(&writer),
                want,
                "{label}: surviving spans mismatch before flush"
            );
            writer.flush().unwrap();
            assert_eq!(
                query_span_names(&writer),
                want,
                "{label}: surviving spans mismatch after flush"
            );
            drop(writer);

            let reopened = open_writer();
            assert_eq!(
                query_span_names(&reopened),
                want,
                "{label}: surviving spans mismatch after reopen"
            );
            drop(reopened);

            let mut rcfg = DbConfig::new(&reader_dir)
                .with_read_only(true)
                .with_manifest_poll_interval_ms(60_000);
            rcfg.cold_store = Some(Arc::clone(&store));
            rcfg.object_store_primary = true;
            rcfg.object_store_prefix = prefix;
            let reader = TrajectDb::open(rcfg).unwrap();
            assert_eq!(
                query_span_names(&reader),
                want,
                "{label}: surviving spans mismatch in new reader"
            );
            drop(reader);

            fs::remove_dir_all(root).unwrap();
        }
    }

    // Also verify the converse: when a fully deleted local segment is the ONLY mounted file with
    // its segment_id, its tier record IS removed.
    let solo_dir = std::env::temp_dir().join(format!(
        "dup-id-delete-solo-tier-{}",
        TraceId::new_random().to_hex()
    ));
    let solo_db = TrajectDb::open(archive_crash_config(&solo_dir)).unwrap();
    solo_db.ingest_spans(mk_spans(&[1, 2], &[1, 2])).unwrap();
    solo_db.flush().unwrap();
    {
        let mut inner = solo_db.inner.write().unwrap();
        assert_eq!(inner.columnar.segments.len(), 1);
        let sid = inner.columnar.segments[0].zonemap.segment_id;
        inner.tier_manager.records.entry(sid).or_insert(SegmentTierRecord {
            segment_id: sid,
            file_name: format!("seg_{sid:08}.tseg"),
            tier: StorageTier::Hot,
            min_start_ns: base_ns,
            max_start_ns: base_ns + 10_000_000,
            size_bytes: 1024,
            row_count: 2,
            cold_key: None,
            tape_path: None,
            updated_ns: base_ns,
        });
    }
    let deleted = solo_db
        .query("DELETE FROM spans WHERE user_id = 'u'")
        .unwrap()
        .rows[0][1]
        .as_i64()
        .unwrap();
    assert_eq!(deleted, 2);
    {
        let inner = solo_db.inner.read().unwrap();
        assert!(inner.columnar.segments.is_empty());
        assert!(
            inner.tier_manager.records.is_empty(),
            "tier record must be removed once no mounted file carries that segment_id"
        );
    }
    drop(solo_db);
    fs::remove_dir_all(solo_dir).unwrap();
}

struct HotMergeTogglePutFailStore {
    inner: crate::storage::object_store::InMemoryObjectStore,
    fail_puts: std::sync::atomic::AtomicBool,
}

impl crate::storage::object_store::ObjectStore for HotMergeTogglePutFailStore {
    fn uri_root(&self) -> Result<Option<String>> {
        self.inner.uri_root()
    }
    fn put(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if self.fail_puts.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(DbError::Storage("injected put failure".into()));
        }
        self.inner.put(key, bytes)
    }
    fn put_if_none_match(&self, key: &str, bytes: &[u8]) -> Result<bool> {
        if self.fail_puts.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(DbError::Storage("injected cas failure".into()));
        }
        self.inner.put_if_none_match(key, bytes)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }
    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

struct ReleaseHookOnDrop(Option<mpsc::Sender<()>>);

impl ReleaseHookOnDrop {
    fn release(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for ReleaseHookOnDrop {
    fn drop(&mut self) {
        self.release();
    }
}

fn dup_id_hot_merge_span(base_ns: u64, n: u64, version: Option<i64>, name: &str) -> Span {
    let mut attributes = BTreeMap::new();
    if let Some(v) = version {
        attributes.insert("_version".to_string(), JsonValue::Int(v));
    }
    Span {
        trace_id: TraceId::parse_flexible(&format!("{n:032x}")).unwrap(),
        span_id: SpanId::parse_flexible(&format!("{n:016x}")).unwrap(),
        name: name.to_string(),
        start_ns: base_ns + n * 1_000_000 + version.unwrap_or(0) as u64 * 1_000,
        end_ns: base_ns + n * 1_000_000 + version.unwrap_or(0) as u64 * 1_000 + 500,
        attributes,
        ..Default::default()
    }
}

fn dup_id_hot_merge_span_names(db: &TrajectDb) -> Vec<String> {
    let rows = db.query("SELECT name FROM spans").unwrap().rows;
    let mut names: Vec<String> = rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

struct DupIdHotMergeFixture {
    root: PathBuf,
    writer: TrajectDb,
    base_ns: u64,
    local_3_path: PathBuf,
    local_4_path: PathBuf,
}

fn setup_dup_id_hot_merge_fixture(
    label: &str,
    lww: bool,
    compact_bucket: bool,
    mount_bucket_now: bool,
) -> DupIdHotMergeFixture {
    use crate::storage::compactor::StatelessCompactor;
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use std::sync::atomic::{AtomicBool, Ordering};

    let root = std::env::temp_dir().join(format!(
        "dup-id-hot-merge-{label}-{}",
        TraceId::new_random().to_hex()
    ));
    let writer_dir = root.join("writer");
    let comp_dir = root.join("comp");
    let prefix = format!("maint/dup-id-hot-merge-{label}");
    let base_ns = crate::model::ids::now_unix_nanos().saturating_sub(10_000_000_000);

    let inner_store = Arc::new(HotMergeTogglePutFailStore {
        inner: InMemoryObjectStore::new(),
        fail_puts: AtomicBool::new(false),
    });
    let store: Arc<dyn ObjectStore> = inner_store.clone();

    let mut cfg = DbConfig::new(&writer_dir).with_manifest_poll_interval_ms(60_000);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.clone();
    let writer = TrajectDb::open(cfg).unwrap();

    let ver = lww.then_some(1i64);
    let ingest = |nums: &[u64]| {
        let batch: Vec<Span> = nums
            .iter()
            .map(|&n| dup_id_hot_merge_span(base_ns, n, ver, &format!("span-{n:02}")))
            .collect();
        if lww {
            writer.ingest_spans_lww(batch).unwrap();
        } else {
            writer.ingest_spans(batch).unwrap();
        }
    };

    // Bucket files 1 (traces 1, 2) and 2 (traces 3, 4).
    ingest(&[1, 2]);
    writer.flush().unwrap();
    ingest(&[3, 4]);
    writer.flush().unwrap();

    // Two failed uploads leave local files 3 (traces 5, 6) and 4 (traces 7, 8).
    inner_store.fail_puts.store(true, Ordering::SeqCst);
    ingest(&[5, 6]);
    assert!(writer.flush().is_err(), "{label}: upload 3 must fail");
    ingest(&[7, 8]);
    assert!(writer.flush().is_err(), "{label}: upload 4 must fail");
    inner_store.fail_puts.store(false, Ordering::SeqCst);

    if compact_bucket {
        let compactor = StatelessCompactor::new(
            format!("comp-hot-merge-{label}"),
            Arc::clone(&store),
            &prefix,
            &comp_dir,
            None,
        )
        .unwrap();
        let rep = compactor.compact_once(8, 100_000).unwrap();
        assert!(
            rep.committed,
            "{label}: compaction must commit bucket file 3"
        );
        assert_eq!(compactor.gc_retired_segments(0).unwrap().len(), 2);
        if mount_bucket_now {
            writer.refresh_object_store_manifest().unwrap();
        }
    }

    let (local_3_path, local_4_path) = {
        let inner = writer.inner.read().unwrap();
        let local_3 = inner
            .columnar
            .segments
            .iter()
            .find(|s| !s.is_cold_remote() && s.zonemap.segment_id == 3)
            .expect("local segment 3 mounted")
            .path
            .clone();
        let local_4 = inner
            .columnar
            .segments
            .iter()
            .find(|s| !s.is_cold_remote() && s.zonemap.segment_id == 4)
            .expect("local segment 4 mounted")
            .path
            .clone();
        if compact_bucket && mount_bucket_now {
            let bucket_3 = inner
                .columnar
                .segments
                .iter()
                .find(|s| s.is_cold_remote() && s.zonemap.segment_id == 3)
                .expect("bucket segment 3 mounted");
            assert_ne!(bucket_3.path, local_3);
            assert_eq!(inner.columnar.segments.len(), 3);
        }
        (local_3, local_4)
    };

    DupIdHotMergeFixture {
        root,
        writer,
        base_ns,
        local_3_path,
        local_4_path,
    }
}

#[test]
fn hot_merge_preserves_duplicate_id_bucket_segment_across_apply_levels() {
    use crate::cluster::apply_level::ApplyLevelScope;

    let want: Vec<String> = (1u64..=8).map(|n| format!("span-{n:02}")).collect();
    for apply_level in [None, Some(1u32), Some(2u32), Some(3u32)] {
        let label = match apply_level {
            None => "direct".to_string(),
            Some(lvl) => format!("level_{lvl}"),
        };
        let fix = setup_dup_id_hot_merge_fixture(&label, false, true, true);
        let merged = {
            let _scope = apply_level.map(ApplyLevelScope::enter);
            fix.writer.merge_hot_segments().unwrap()
        };
        assert_eq!(merged, 2, "{label}: expected both local inputs to merge");
        assert_eq!(
            count(&fix.writer),
            8,
            "{label}: bucket segment 3 must survive local hot merge"
        );
        assert_eq!(dup_id_hot_merge_span_names(&fix.writer), want);
        {
            let inner = fix.writer.inner.read().unwrap();
            assert!(
                inner
                    .columnar
                    .segments
                    .iter()
                    .any(|s| s.is_cold_remote() && s.zonemap.segment_id == 3),
                "{label}: bucket file 3 must remain mounted"
            );
            assert!(
                !inner
                    .columnar
                    .segments
                    .iter()
                    .any(|s| s.path == fix.local_3_path || s.path == fix.local_4_path),
                "{label}: merged local inputs must be unmounted"
            );
        }
        drop(fix.writer);
        fs::remove_dir_all(&fix.root).unwrap();
    }
}

#[test]
fn hot_merge_preserves_bucket_segment_mounted_at_merge_built() {
    let want: Vec<String> = (1u64..=8).map(|n| format!("span-{n:02}")).collect();
    for bucket_last in [false, true] {
        let label = if bucket_last {
            "at_merge_built_bucket_last"
        } else {
            "at_merge_built"
        };
        let fix = setup_dup_id_hot_merge_fixture(label, false, true, false);

        let (entered, release) = hook(&fix.writer, "merge_built");
        let mut release_guard = ReleaseHookOnDrop(Some(release));
        let worker_db = fix.writer.clone();
        let worker = std::thread::spawn(move || worker_db.merge_hot_segments());

        entered.recv_timeout(Duration::from_secs(10)).unwrap();

        // Mount bucket file 3 while hot_merge is paused after building its staged output.
        fix.writer.refresh_object_store_manifest().unwrap();
        {
            let mut inner = fix.writer.inner.write().unwrap();
            let pos = inner
                .columnar
                .segments
                .iter()
                .position(|s| s.is_cold_remote() && s.zonemap.segment_id == 3)
                .expect("bucket file 3 must be mounted at merge_built");
            if bucket_last {
                let bucket_seg = inner.columnar.segments.remove(pos);
                inner.columnar.segments.push(bucket_seg);
            }
        }

        release_guard.release();
        let merged = worker.join().unwrap().unwrap();
        assert_eq!(merged, 2, "{label}: expected both local inputs to merge");
        assert_eq!(
            count(&fix.writer),
            8,
            "{label}: bucket segment 3 mounted at merge_built must survive commit"
        );
        assert_eq!(dup_id_hot_merge_span_names(&fix.writer), want);
        {
            let inner = fix.writer.inner.read().unwrap();
            assert!(
                inner
                    .columnar
                    .segments
                    .iter()
                    .any(|s| s.is_cold_remote() && s.zonemap.segment_id == 3),
                "{label}: bucket file 3 must remain mounted after commit"
            );
            assert!(
                !inner
                    .columnar
                    .segments
                    .iter()
                    .any(|s| s.path == fix.local_3_path || s.path == fix.local_4_path),
                "{label}: merged local inputs must be unmounted"
            );
        }

        drop(fix.writer);
        fs::remove_dir_all(&fix.root).unwrap();
    }
}

#[test]
fn hot_merge_removes_lww_replaced_local_input_and_keeps_duplicate_id_bucket_segment() {
    let fix = setup_dup_id_hot_merge_fixture("lww_arc_replace", true, true, true);

    let (entered, release) = hook(&fix.writer, "merge_built");
    let mut release_guard = ReleaseHookOnDrop(Some(release));
    let worker_db = fix.writer.clone();
    let worker = std::thread::spawn(move || worker_db.merge_hot_segments());

    entered.recv_timeout(Duration::from_secs(10)).unwrap();

    // Writing version 2 of trace 5 marks trace 5 v1 deleted in local file 3 via Arc::make_mut,
    // replacing the mounted Arc for local file 3 while hot_merge holds the pre-update Arc.
    fix.writer
        .ingest_spans_lww(vec![dup_id_hot_merge_span(
            fix.base_ns,
            5,
            Some(2),
            "span-05-v2",
        )])
        .unwrap();

    release_guard.release();
    let merged = worker.join().unwrap().unwrap();
    assert_eq!(merged, 2, "expected both local inputs to merge");
    assert_eq!(
        count(&fix.writer),
        8,
        "all 8 traces must remain visible once each after concurrent LWW update"
    );
    let mut want: Vec<String> = (1u64..=8)
        .map(|n| {
            if n == 5 {
                "span-05-v2".to_string()
            } else {
                format!("span-{n:02}")
            }
        })
        .collect();
    want.sort();
    assert_eq!(dup_id_hot_merge_span_names(&fix.writer), want);
    {
        let inner = fix.writer.inner.read().unwrap();
        assert!(
            inner
                .columnar
                .segments
                .iter()
                .any(|s| s.is_cold_remote() && s.zonemap.segment_id == 3),
            "bucket file 3 must remain mounted"
        );
        assert!(
            !inner
                .columnar
                .segments
                .iter()
                .any(|s| s.path == fix.local_3_path || s.path == fix.local_4_path),
            "neither local input may remain mounted after its Arc is replaced during merge"
        );
    }

    drop(fix.writer);
    fs::remove_dir_all(&fix.root).unwrap();
}

#[test]
fn hot_merge_tier_record_kept_with_duplicate_id_bucket_and_removed_without() {
    use crate::storage::tiering::{SegmentTierRecord, StorageTier};

    let seed_tier_3 = |db: &TrajectDb, base_ns: u64| {
        let mut inner = db.inner.write().unwrap();
        inner
            .tier_manager
            .records
            .entry(3)
            .or_insert(SegmentTierRecord {
                segment_id: 3,
                file_name: "seg_00000003.tseg".to_string(),
                tier: StorageTier::Hot,
                min_start_ns: base_ns,
                max_start_ns: base_ns + 10_000_000,
                size_bytes: 1024,
                row_count: 2,
                cold_key: None,
                tape_path: None,
                updated_ns: base_ns,
            });
    };

    // Case A: bucket file 3 shares segment_id 3 -> tier record 3 stays after hot merge.
    let with_bucket = setup_dup_id_hot_merge_fixture("tier_with_bucket", false, true, true);
    seed_tier_3(&with_bucket.writer, with_bucket.base_ns);
    assert_eq!(with_bucket.writer.merge_hot_segments().unwrap(), 2);
    assert_eq!(count(&with_bucket.writer), 8);
    assert!(
        with_bucket
            .writer
            .inner
            .read()
            .unwrap()
            .tier_manager
            .records
            .contains_key(&3),
        "tier record 3 must remain while bucket file 3 is still mounted"
    );
    drop(with_bucket.writer);
    fs::remove_dir_all(&with_bucket.root).unwrap();

    // Case B: no bucket file 3 is mounted -> tier record 3 is removed after hot merge.
    let without_bucket = setup_dup_id_hot_merge_fixture("tier_without_bucket", false, false, false);
    seed_tier_3(&without_bucket.writer, without_bucket.base_ns);
    assert_eq!(without_bucket.writer.merge_hot_segments().unwrap(), 2);
    assert_eq!(count(&without_bucket.writer), 8);
    assert!(
        !without_bucket
            .writer
            .inner
            .read()
            .unwrap()
            .tier_manager
            .records
            .contains_key(&3),
        "tier record 3 must be removed once no mounted file carries segment_id 3"
    );
    drop(without_bucket.writer);
    fs::remove_dir_all(&without_bucket.root).unwrap();
}


fn copy_dir_recursive_for_test(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive_for_test(&from, &to);
        } else {
            fs::copy(&from, &to).unwrap();
        }
    }
}

fn list_dir_file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn make_tape_test_span(label: &str, ts: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: label.to_string(),
        output_text: format!("payload-{label}"),
        start_ns: ts,
        end_ns: ts + 10,
        ..Span::default()
    }
}

fn tape_only_retention_policy() -> crate::storage::tiering::RetentionPolicy {
    crate::storage::tiering::RetentionPolicy {
        policy_id: "tape_only_r2".into(),
        warm_after_secs: Some(1),
        cold_after_secs: Some(1),
        tape_after_secs: Some(2),
        expire_after_secs: Some(100_000),
        keep_eval_scores_forever: true,
        created_ns: 0,
        rules: Vec::new(),
    }
}

#[test]
fn tape_r2_1_stamped_retry_three_failures_then_success_leaves_one_tape() {
    let old_ts = 1_700_000_000_000_000_000u64;
    let ret_now = old_ts + 10_000_000_000;

    // 1A: Stamped APPLY RETENTION fails 3 times due to a folder at tape_<sid>.digest, then works.
    {
        let dir = std::env::temp_dir().join(format!(
            "tape_r2_t1_ret_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.set_retention_policy(tape_only_retention_policy()).unwrap();
        let s1 = make_tape_test_span("t1_ret_s1", old_ts);
        db.ingest_span(s1.clone()).unwrap();
        db.flush().unwrap();
        let sid1 = db.inner.read().unwrap().columnar.segments[0].zonemap.segment_id;
        let digest_blocker = dir.join(format!("tape_{sid1}.digest"));
        fs::create_dir(&digest_blocker).unwrap();

        for attempt in 1..=3 {
            let res = crate::cluster::multi_raft::with_raft_apply_compaction_entry_for_test(
                0,
                21,
                ret_now,
                true,
                || db.query("APPLY RETENTION"),
            );
            assert!(res.is_err(), "attempt {attempt} must fail at digest blocker");
            assert_eq!(
                list_dir_file_names(&dir.join("tapes")),
                vec![format!("retention_{ret_now}.ttape")],
                "attempt {attempt} must leave exactly one retention tape"
            );
        }

        fs::remove_dir(&digest_blocker).unwrap();
        crate::cluster::multi_raft::with_raft_apply_compaction_entry_for_test(
            0,
            21,
            ret_now,
            true,
            || db.query("APPLY RETENTION"),
        )
        .unwrap();

        let expected = format!("retention_{ret_now}.ttape");
        assert_eq!(list_dir_file_names(&dir.join("tapes")), vec![expected.clone()]);
        assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(0));
        db.restore_from_tape(dir.join("tapes").join(&expected)).unwrap();
        assert_eq!(
            db.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text,
            s1.output_text
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    // 1B: Stamped ARCHIVE TO TAPE 'dec/spans.ttape' OFFLOAD after nov/spans.ttape was taken away,
    //     failing 3 times at tape_<sid>.digest, then working: still exactly one tape in dec/.
    {
        let dir = std::env::temp_dir().join(format!(
            "tape_r2_t1_arch_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(dir.join("backups/nov")).unwrap();
        fs::create_dir_all(dir.join("backups/dec")).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let s0 = make_tape_test_span("t1_nov_s0", old_ts);
        let s1 = make_tape_test_span("t1_dec_s1", old_ts + 100);
        db.ingest_span(s0).unwrap();
        db.query("ARCHIVE TO TAPE 'nov/spans.ttape' OFFLOAD").unwrap();
        // Take nov/spans.ttape away.
        fs::remove_file(dir.join("backups/nov/spans.ttape")).unwrap();

        db.ingest_span(s1.clone()).unwrap();
        db.flush().unwrap();
        let sid1 = db.inner.read().unwrap().columnar.segments[0].zonemap.segment_id;
        let digest_blocker = dir.join(format!("tape_{sid1}.digest"));
        fs::create_dir(&digest_blocker).unwrap();

        for attempt in 1..=3 {
            let res = crate::cluster::multi_raft::with_raft_apply_compaction_entry_for_test(
                0,
                22,
                ret_now,
                true,
                || db.query("ARCHIVE TO TAPE 'dec/spans.ttape' OFFLOAD"),
            );
            assert!(res.is_err(), "archive attempt {attempt} must fail at digest blocker");
            assert_eq!(
                list_dir_file_names(&dir.join("backups/dec")),
                vec!["spans.ttape".to_string()],
                "archive attempt {attempt} must overwrite its own tape, not multiply .before- files"
            );
        }

        fs::remove_dir(&digest_blocker).unwrap();
        let res = crate::cluster::multi_raft::with_raft_apply_compaction_entry_for_test(
            0,
            22,
            ret_now,
            true,
            || db.query("ARCHIVE TO TAPE 'dec/spans.ttape' OFFLOAD"),
        )
        .unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        assert!(res.rows[0][prev_col].as_str().is_none());
        assert_eq!(
            list_dir_file_names(&dir.join("backups/dec")),
            vec!["spans.ttape".to_string()]
        );
        db.query("RESTORE FROM TAPE 'dec/spans.ttape'").unwrap();
        assert_eq!(
            db.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text,
            s1.output_text
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn tape_r2_2_apply_retention_panic_between_sync_and_rename_then_reopen_same_entry() {
    let old_ts = 1_700_000_000_000_000_000u64;
    let ret_now = old_ts + 10_000_000_000;
    let dir = std::env::temp_dir().join(format!(
        "tape_r2_t2_panic_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    let s1 = make_tape_test_span("t2_panic_s1", old_ts);

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.set_retention_policy(tape_only_retention_policy()).unwrap();
        db.ingest_span(s1.clone()).unwrap();
        db.flush().unwrap();

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::cluster::multi_raft::with_raft_apply_compaction_entry_for_test(
                0,
                31,
                ret_now,
                true,
                || {
                    crate::storage::tiering::with_after_tape_atomic_sync_hook_for_test(
                        |_, _| panic!("simulated kill between sync and rename"),
                        || db.query("APPLY RETENTION"),
                    )
                },
            )
        }));
        assert!(panicked.is_err(), "hook panic must unwind past apply_retention");
        let tapes_dir = dir.join("tapes");
        assert!(
            !tapes_dir.join(format!("retention_{ret_now}.ttape")).exists(),
            "final tape must not exist before rename"
        );
        let names = list_dir_file_names(&tapes_dir);
        assert_eq!(names.len(), 1, "only the atomic temp file should exist: {names:?}");
        assert!(
            names[0].starts_with(".tape-") && names[0].ends_with(".tmp"),
            "unexpected temp file: {names:?}"
        );
    }

    // Reopen and replay the exact same stamped entry: one tape, right name, zero leftover tmp!
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    crate::cluster::multi_raft::with_raft_apply_compaction_entry_for_test(
        0,
        31,
        ret_now,
        true,
        || db2.query("APPLY RETENTION"),
    )
    .unwrap();
    let expected = format!("retention_{ret_now}.ttape");
    assert_eq!(list_dir_file_names(&dir.join("tapes")), vec![expected.clone()]);
    assert_eq!(db2.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(0));
    db2.restore_from_tape(dir.join("tapes").join(&expected)).unwrap();
    assert_eq!(
        db2.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text,
        s1.output_text
    );
    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tape_r2_3_kill_between_two_segments_both_statements_in_place_moved_and_copied() {
    use crate::storage::tiering::StorageTier;

    let old_ts = 1_700_000_000_000_000_000u64;
    let ret_now = old_ts + 10_000_000_000;

    #[derive(Clone, Copy)]
    enum Mode {
        InPlace,
        Moved,
        CopiedKeepOld,
    }
    #[derive(Clone, Copy)]
    enum Stmt {
        Archive,
        Retention,
    }

    for stmt in [Stmt::Archive, Stmt::Retention] {
        for mode in [Mode::InPlace, Mode::Moved, Mode::CopiedKeepOld] {
            let root = std::env::temp_dir().join(format!(
                "tape_r2_t3_{}",
                SpanId::new_random().to_hex()
            ));
            let dir1 = root.join("dir1");
            let dir2 = root.join("dir2");
            fs::create_dir_all(dir1.join("backups")).unwrap();

            let s1 = make_tape_test_span("t3_s1", old_ts);
            let s2 = make_tape_test_span("t3_s2", old_ts + 100);
            let primary_rel = match stmt {
                Stmt::Archive => PathBuf::from("backups/k.ttape"),
                Stmt::Retention => PathBuf::from(format!("tapes/retention_{ret_now}.ttape")),
            };
            let again_rel = match stmt {
                Stmt::Archive => PathBuf::from("backups/k.again-41-1025.ttape"),
                Stmt::Retention => {
                    PathBuf::from(format!("tapes/retention_{ret_now}.again-41-1025.ttape"))
                }
            };

            let run_stmt = |db: &TrajectDb| {
                crate::cluster::multi_raft::with_raft_apply_compaction_entry_for_test(
                    0,
                    41,
                    ret_now,
                    true,
                    || match stmt {
                        Stmt::Archive => db.query("ARCHIVE TO TAPE 'k.ttape' OFFLOAD"),
                        Stmt::Retention => db.query("APPLY RETENTION"),
                    },
                )
            };

            let orig_tape_bytes = {
                let db = TrajectDb::open(DbConfig::new(&dir1)).unwrap();
                db.set_retention_policy(tape_only_retention_policy()).unwrap();
                db.ingest_span(s1.clone()).unwrap();
                db.flush().unwrap();
                db.ingest_span(s2.clone()).unwrap();
                db.flush().unwrap();

                let mut removed = 0usize;
                let err = crate::engine::with_after_tape_offload_remove_hook_for_test(
                    move |_| {
                        removed += 1;
                        if removed == 1 {
                            return Err(DbError::Io(std::io::Error::other(
                                "simulated kill between segment 1 and segment 2",
                            )));
                        }
                        Ok(())
                    },
                    || run_stmt(&db),
                )
                .expect_err("simulated kill between two segments must return Err");
                assert!(matches!(err, DbError::Io(_)));
                fs::read(dir1.join(&primary_rel)).unwrap()
            };

            let active_dir = match mode {
                Mode::InPlace => dir1.clone(),
                Mode::Moved => {
                    fs::rename(&dir1, &dir2).unwrap();
                    dir2.clone()
                }
                Mode::CopiedKeepOld => {
                    copy_dir_recursive_for_test(&dir1, &dir2);
                    dir2.clone()
                }
            };

            let db2 = TrajectDb::open(DbConfig::new(&active_dir)).unwrap();
            run_stmt(&db2).unwrap();

            let primary_path = active_dir.join(&primary_rel);
            let again_path = active_dir.join(&again_rel);
            assert_eq!(
                fs::read(&primary_path).unwrap(),
                orig_tape_bytes,
                "first tape must remain byte-for-byte untouched"
            );
            assert!(again_path.is_file(), "remaining segment must go to .again- file");
            if matches!(mode, Mode::CopiedKeepOld) {
                assert_eq!(fs::read(dir1.join(&primary_rel)).unwrap(), orig_tape_bytes);
            }

            // Every unmounted ArchiveTape record must now point inside active_dir (never dir1 when copied/moved).
            let active_canon = fs::canonicalize(&active_dir).unwrap();
            for rec in db2
                .tier_records()
                .unwrap()
                .into_iter()
                .filter(|r| r.tier == StorageTier::ArchiveTape)
            {
                let tp = PathBuf::from(rec.tape_path.as_deref().unwrap());
                assert!(
                    fs::canonicalize(&tp).unwrap().starts_with(&active_canon),
                    "record tape_path must point inside active_dir: {rec:?}"
                );
            }

            // BACKUP TO succeeds cleanly on active_dir.
            db2.query("BACKUP TO 'snap_t3'").unwrap();
            crate::storage::backup::verify_backup(active_dir.join("backups/snap_t3")).unwrap();

            assert_eq!(db2.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(0));
            drop(db2);

            // Restoring primary tape recovers both spans (s1 + s2) with hydrated payloads.
            // (Retention tapes hold segments only and hydrate from the database's chunks/, so copy active_dir.)
            let restore_primary_dir = root.join("restore_primary");
            copy_dir_recursive_for_test(&active_dir, &restore_primary_dir);
            let rdb1 = TrajectDb::open(DbConfig::new(&restore_primary_dir)).unwrap();
            rdb1.restore_from_tape(restore_primary_dir.join(&primary_rel)).unwrap();
            assert_eq!(rdb1.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
            assert_eq!(rdb1.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text, s1.output_text);
            assert_eq!(rdb1.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text, s2.output_text);

            // Restoring .again- tape recovers the remaining segment with hydrated payload.
            let restore_again_dir = root.join("restore_again");
            copy_dir_recursive_for_test(&active_dir, &restore_again_dir);
            let rdb2 = TrajectDb::open(DbConfig::new(&restore_again_dir)).unwrap();
            rdb2.restore_from_tape(restore_again_dir.join(&again_rel)).unwrap();
            assert_eq!(rdb2.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(1));
            let hydrated_again = rdb2
                .get_trace_spans_hydrated(&s2.trace_id)
                .ok()
                .filter(|v| !v.is_empty())
                .or_else(|| rdb2.get_trace_spans_hydrated(&s1.trace_id).ok().filter(|v| !v.is_empty()))
                .expect("restored .again- segment must hydrate cleanly");
            assert!(
                hydrated_again[0].output_text == s1.output_text
                    || hydrated_again[0].output_text == s2.output_text
            );

            drop(rdb1);
            drop(rdb2);
            let _ = fs::remove_dir_all(&root);
        }
    }
}

#[test]
fn tape_r2_4_migration_apply_retention_drop_branch_apply_retention() {
    let old_ts = 1_700_000_000_000_000_000u64;
    let ret_now = old_ts + 10_000_000_000;
    let dir = std::env::temp_dir().join(format!(
        "tape_r2_t4_mig_ret_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_retention_policy(tape_only_retention_policy()).unwrap();
    let s1 = make_tape_test_span("t4_pinned_s1", old_ts);
    let s2 = make_tape_test_span("t4_unpinned_s2", old_ts + 100);
    db.ingest_span(s1.clone()).unwrap();
    db.flush().unwrap();
    // Pin s1 on a branch before ingesting s2.
    db.query("CREATE BRANCH 'pin_b'").unwrap();
    db.ingest_span(s2.clone()).unwrap();
    db.flush().unwrap();

    // Run APPLY RETENTION -> DROP BRANCH -> APPLY RETENTION inside one stamped log entry.
    crate::cluster::multi_raft::with_raft_apply_compaction_entry_for_test(
        0,
        51,
        ret_now,
        true,
        || {
            db.query("APPLY RETENTION").unwrap();
            db.query("DROP BRANCH 'pin_b'").unwrap();
            db.query("APPLY RETENTION").unwrap();
        },
    );

    let tapes_dir = dir.join("tapes");
    let main_tape = tapes_dir.join(format!("retention_{ret_now}.ttape"));
    let before_tape = tapes_dir.join(format!("retention_{ret_now}.before-51-3073.ttape"));
    assert!(main_tape.is_file());
    assert!(before_tape.is_file());
    assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(0));

    // retention_<now>.ttape holds s1 (exact v1.13.2 content).
    db.restore_from_tape(&main_tape).unwrap();
    assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(1));
    assert_eq!(db.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text, s1.output_text);

    // Put-aside tape holds s2.
    db.restore_from_tape(&before_tape).unwrap();
    assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
    assert_eq!(db.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text, s2.output_text);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tape_r2_5_moved_nov_to_dec_then_dec_used_with_and_without_rewritten_nov() {
    use crate::storage::tiering::StorageTier;

    for rewrite_nov_in_between in [false, true] {
        let dir = std::env::temp_dir().join(format!(
            "tape_r2_t5_move_{rewrite_nov_in_between}_{}",
            SpanId::new_random().to_hex()
        ));
        let backups = dir.join("backups");
        fs::create_dir_all(backups.join("nov")).unwrap();
        fs::create_dir_all(backups.join("dec")).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        let s1 = make_tape_test_span("t5_s1", 1_700_000_000_000_000_001);
        let s_mid = make_tape_test_span("t5_mid", 1_700_000_000_000_000_002);
        let s2 = make_tape_test_span("t5_s2", 1_700_000_000_000_000_003);

        db.ingest_span(s1.clone()).unwrap();
        db.query("ARCHIVE TO TAPE 'nov/spans.ttape' OFFLOAD").unwrap();
        let sid1 = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.tier == StorageTier::ArchiveTape)
            .unwrap()
            .segment_id;

        // Move nov/spans.ttape -> dec/spans.ttape.
        fs::rename(backups.join("nov/spans.ttape"), backups.join("dec/spans.ttape")).unwrap();

        if rewrite_nov_in_between {
            db.ingest_span(s_mid.clone()).unwrap();
            db.query("ARCHIVE TO TAPE 'nov/spans.ttape' OFFLOAD").unwrap();
        }

        // Now archive s2 to dec/spans.ttape -> must put moved tape aside AND update s1's record!
        db.ingest_span(s2.clone()).unwrap();
        let res = db.query("ARCHIVE TO TAPE 'dec/spans.ttape' OFFLOAD").unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let dec_prev = res.rows[0][prev_col]
            .as_str()
            .expect("moved nov/spans.ttape at dec/spans.ttape must be put aside")
            .to_string();
        assert!(dec_prev.starts_with("dec/spans.before-"), "{dec_prev}");

        let rec1 = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == sid1)
            .expect("s1 tier record");
        assert!(
            rec1.tape_path
                .as_deref()
                .is_some_and(|p| p.replace('\\', "/").ends_with(&format!("/{dec_prev}"))),
            "s1 record must now name the put-aside file {dec_prev}: {rec1:?}"
        );

        // BACKUP TO succeeds cleanly!
        db.query("BACKUP TO 'snap_t5'").unwrap();
        crate::storage::backup::verify_backup(backups.join("snap_t5")).unwrap();

        // RESTORE brings back every span!
        db.query(&format!("RESTORE FROM TAPE '{dec_prev}'")).unwrap();
        db.query("RESTORE FROM TAPE 'dec/spans.ttape'").unwrap();
        if rewrite_nov_in_between {
            db.query("RESTORE FROM TAPE 'nov/spans.ttape'").unwrap();
            assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(3));
            assert_eq!(
                db.get_trace_spans_hydrated(&s_mid.trace_id).unwrap()[0].output_text,
                s_mid.output_text
            );
        } else {
            assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
        }
        assert_eq!(db.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text, s1.output_text);
        assert_eq!(db.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text, s2.output_text);

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn tape_r2_6_three_copy_only_archives_to_dec_while_nov_away_no_additional_file() {
    let dir = std::env::temp_dir().join(format!(
        "tape_r2_t6_copy_{}",
        SpanId::new_random().to_hex()
    ));
    let backups = dir.join("backups");
    fs::create_dir_all(backups.join("nov")).unwrap();
    fs::create_dir_all(backups.join("dec")).unwrap();
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let s1 = make_tape_test_span("t6_nov", 1_700_000_000_000_000_001);
    let s2 = make_tape_test_span("t6_dec", 1_700_000_000_000_000_002);
    db.ingest_span(s1).unwrap();
    db.query("ARCHIVE TO TAPE 'nov/spans.ttape' OFFLOAD").unwrap();
    fs::remove_file(backups.join("nov/spans.ttape")).unwrap();

    db.ingest_span(s2).unwrap();
    db.flush().unwrap();
    for i in 1..=3 {
        let res = db.query("ARCHIVE TO TAPE 'dec/spans.ttape'").unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        assert!(
            res.rows[0][prev_col].as_str().is_none(),
            "copy-only archive #{i} must not put aside dec/spans.ttape"
        );
        assert_eq!(
            list_dir_file_names(&backups.join("dec")),
            vec!["spans.ttape".to_string()],
            "copy-only archive #{i} must leave no additional file"
        );
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tape_r2_7_flipped_byte_16_17_and_hashless_foreign_tape_put_aside_record_unchanged() {
    use crate::storage::tiering::{write_tape_archive, StorageTier};

    // 7A: nov.ttape moved to dec.ttape, byte 16 or byte 17 flipped -> put aside, record unchanged.
    for flip_pos in [16usize, 17usize] {
        let dir = std::env::temp_dir().join(format!(
            "tape_r2_t7_flip_{flip_pos}_{}",
            SpanId::new_random().to_hex()
        ));
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        let s1 = make_tape_test_span("t7_s1", 1_700_000_000_000_000_001);
        let s2 = make_tape_test_span("t7_s2", 1_700_000_000_000_000_002);
        db.ingest_span(s1).unwrap();
        db.query("ARCHIVE TO TAPE 'nov.ttape' OFFLOAD").unwrap();
        let orig_rec = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.tier == StorageTier::ArchiveTape)
            .unwrap();
        let orig_tp = orig_rec.tape_path.clone().unwrap();

        let mut raw = fs::read(backups.join("nov.ttape")).unwrap();
        fs::remove_file(backups.join("nov.ttape")).unwrap();
        raw[flip_pos] ^= 0x01;
        fs::write(backups.join("dec.ttape"), &raw).unwrap();

        db.ingest_span(s2).unwrap();
        let res = db.query("ARCHIVE TO TAPE 'dec.ttape' OFFLOAD").unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let prev = res.rows[0][prev_col]
            .as_str()
            .expect("unreadable moved tape with missing nov.ttape must be put aside")
            .to_string();
        assert!(prev.starts_with("dec.before-"), "flip_pos={flip_pos}: {prev}");
        assert_eq!(fs::read(backups.join(&prev)).unwrap(), raw);

        let after_rec = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == orig_rec.segment_id)
            .unwrap();
        assert_eq!(
            after_rec.tape_path.as_deref(),
            Some(orig_tp.as_str()),
            "unsure put-aside must leave nov.ttape record unchanged"
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    // 7B: Record without a saved hash + missing own file + foreign tape with same entry name at target:
    //     put aside, record unchanged.
    {
        let dir = std::env::temp_dir().join(format!(
            "tape_r2_t7_hashless_{}",
            SpanId::new_random().to_hex()
        ));
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        let s1 = make_tape_test_span("t7_hl_s1", 1_700_000_000_000_000_001);
        let s2 = make_tape_test_span("t7_hl_s2", 1_700_000_000_000_000_002);
        db.ingest_span(s1).unwrap();
        db.query("ARCHIVE TO TAPE 'nov.ttape' OFFLOAD").unwrap();
        let (sid1, fname1, orig_tp) = {
            let mut inner = db.inner.write().unwrap();
            let rec = inner
                .tier_manager
                .records
                .values()
                .find(|r| r.tier == StorageTier::ArchiveTape)
                .unwrap()
                .clone();
            inner.tier_manager.tape_hashes.remove(&rec.segment_id);
            inner.tier_manager.save().unwrap();
            (rec.segment_id, rec.file_name, rec.tape_path.unwrap())
        };
        fs::remove_file(backups.join("nov.ttape")).unwrap();

        let foreign_dec = backups.join("dec.ttape");
        write_tape_archive(
            &foreign_dec,
            &[(format!("segments/{fname1}"), b"foreign-segment-bytes".to_vec())],
        )
        .unwrap();
        let foreign_bytes = fs::read(&foreign_dec).unwrap();

        db.ingest_span(s2).unwrap();
        let res = db.query("ARCHIVE TO TAPE 'dec.ttape' OFFLOAD").unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let prev = res.rows[0][prev_col]
            .as_str()
            .expect("foreign tape matching hashless missing record name must be put aside")
            .to_string();
        assert!(prev.starts_with("dec.before-"), "{prev}");
        assert_eq!(fs::read(backups.join(&prev)).unwrap(), foreign_bytes);

        let after_rec = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == sid1)
            .unwrap();
        assert_eq!(
            after_rec.tape_path.as_deref(),
            Some(orig_tp.as_str()),
            "hashless record must stay unchanged on unsure foreign-tape put-aside"
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn tape_r2_8_forced_copy_kill_and_failed_save_twice_leaves_one_before_file() {
    let dir = std::env::temp_dir().join(format!(
        "tape_r2_t8_fcopy_{}",
        SpanId::new_random().to_hex()
    ));
    let backups = dir.join("backups");
    fs::create_dir_all(&backups).unwrap();
    let s1 = make_tape_test_span("t8_s1", 1_700_000_000_000_000_001);
    let s2 = make_tape_test_span("t8_s2", 1_700_000_000_000_000_002);

    // 1. Setup s1 offloaded to fc.ttape, s2 mounted, then kill during forced copy (between sync & rename).
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.ingest_span(s1.clone()).unwrap();
        db.query("ARCHIVE TO TAPE 'fc.ttape' OFFLOAD").unwrap();
        db.ingest_span(s2.clone()).unwrap();
        db.flush().unwrap();

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::storage::tiering::with_forced_tape_hard_link_error_for_test(
                std::io::ErrorKind::Unsupported,
                || {
                    crate::storage::tiering::with_after_tape_atomic_sync_hook_for_test(
                        |_, _| panic!("simulated kill in forced copy"),
                        || db.query("ARCHIVE TO TAPE 'fc.ttape' OFFLOAD"),
                    )
                },
            )
        }));
        assert!(panicked.is_err(), "panic in forced copy must unwind");
        let names = list_dir_file_names(&backups);
        assert!(
            names.iter().all(|n| !n.contains(".before-")),
            "no .before- file may appear before rename: {names:?}"
        );
        assert!(
            names.iter().any(|n| n.starts_with(".tape-") && n.ends_with(".tmp")),
            "atomic temp file expected after kill between sync and rename: {names:?}"
        );
    }

    // 2. Reopen, fail TierManager::save TWICE under forced copy, then remove blocker and succeed.
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let blocker = dir.join("TIER_MANIFEST.json.tmp");
    fs::create_dir(&blocker).unwrap();
    for attempt in 1..=2 {
        let err = crate::storage::tiering::with_forced_tape_hard_link_error_for_test(
            std::io::ErrorKind::Unsupported,
            || db2.query("ARCHIVE TO TAPE 'fc.ttape' OFFLOAD"),
        )
        .expect_err("failed save must error");
        assert!(matches!(err, DbError::Io(_)), "attempt {attempt}: {err:?}");
    }
    fs::remove_dir(&blocker).unwrap();

    let res = crate::storage::tiering::with_forced_tape_hard_link_error_for_test(
        std::io::ErrorKind::Unsupported,
        || db2.query("ARCHIVE TO TAPE 'fc.ttape' OFFLOAD"),
    )
    .unwrap();
    let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
    let prev = res.rows[0][prev_col]
        .as_str()
        .expect("put-aside file must be reported")
        .to_string();

    let all_files = list_dir_file_names(&backups);
    let before_files: Vec<&String> = all_files.iter().filter(|n| n.contains(".before-")).collect();
    assert_eq!(
        before_files.len(),
        1,
        "must leave exactly ONE .before- file across kill + 2 failed saves + success: {all_files:?}"
    );
    assert!(
        all_files.iter().all(|n| !n.ends_with(".tmp")),
        "no leftover .tmp files allowed: {all_files:?}"
    );
    assert_eq!(before_files[0].as_str(), prev.as_str());

    db2.query("BACKUP TO 'snap_t8'").unwrap();
    crate::storage::backup::verify_backup(backups.join("snap_t8")).unwrap();
    db2.query("RESTORE FROM TAPE 'fc.ttape'").unwrap();
    db2.query(&format!("RESTORE FROM TAPE '{prev}'")).unwrap();
    assert_eq!(db2.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
    assert_eq!(db2.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text, s1.output_text);
    assert_eq!(db2.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text, s2.output_text);

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tape_r2_9_230_byte_name_dot_at_cut_and_trailing_slash_backup_to() {
    // 9A: 230-byte name used twice, then BACKUP TO.
    {
        let dir = std::env::temp_dir().join(format!(
            "tape_r2_t9_230_{}",
            SpanId::new_random().to_hex()
        ));
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let name_230 = format!("{}.ttape", "a".repeat(224));
        assert_eq!(name_230.len(), 230);

        let s1 = make_tape_test_span("t9_230_s1", 1_700_000_000_000_000_001);
        let s2 = make_tape_test_span("t9_230_s2", 1_700_000_000_000_000_002);
        db.ingest_span(s1.clone()).unwrap();
        db.query(&format!("ARCHIVE TO TAPE '{name_230}' OFFLOAD")).unwrap();
        db.ingest_span(s2.clone()).unwrap();
        let res = db.query(&format!("ARCHIVE TO TAPE '{name_230}' OFFLOAD")).unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let prev = res.rows[0][prev_col].as_str().expect("put-aside path");
        assert!(prev.len() <= 235, "len={}", prev.len());
        assert!(!prev.contains(".."), "must not contain ..: {prev}");

        db.query("BACKUP TO 'snap_230'").unwrap();
        crate::storage::backup::verify_backup(backups.join("snap_230")).unwrap();
        db.query(&format!("RESTORE FROM TAPE '{name_230}'")).unwrap();
        db.query(&format!("RESTORE FROM TAPE '{prev}'")).unwrap();
        assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    // 9B: Name whose shortened stem cut lands directly on a `.`, used twice, then BACKUP TO.
    //     Tag `.before-11-1025` (15) + `.ttape` (6) = 21 -> max_stem = 214 -> byte 213 is `.`.
    {
        let dir = std::env::temp_dir().join(format!(
            "tape_r2_t9_dotcut_{}",
            SpanId::new_random().to_hex()
        ));
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let dot_cut_name = format!("{}.{}.ttape", "b".repeat(213), "c".repeat(10));
        assert_eq!(dot_cut_name.len(), 230);

        let s1 = make_tape_test_span("t9_dot_s1", 1_700_000_000_000_000_001);
        let s2 = make_tape_test_span("t9_dot_s2", 1_700_000_000_000_000_002);
        db.ingest_span(s1.clone()).unwrap();
        db.query(&format!("ARCHIVE TO TAPE '{dot_cut_name}' OFFLOAD")).unwrap();
        db.ingest_span(s2.clone()).unwrap();
        let res = crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 11, || {
            db.query(&format!("ARCHIVE TO TAPE '{dot_cut_name}' OFFLOAD"))
        })
        .unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let prev = res.rows[0][prev_col].as_str().expect("put-aside path");
        assert!(prev.len() <= 235, "len={}", prev.len());
        assert!(!prev.contains(".."), "dot at cut must not produce ..: {prev}");

        db.query("BACKUP TO 'snap_dotcut'").unwrap();
        crate::storage::backup::verify_backup(backups.join("snap_dotcut")).unwrap();
        db.query(&format!("RESTORE FROM TAPE '{dot_cut_name}'")).unwrap();
        db.query(&format!("RESTORE FROM TAPE '{prev}'")).unwrap();
        assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    // 9C: Trailing slash in SQL path (`trail.ttape/`) reports `trail.before-...` (not `trail.ttape/trail.before-...`).
    {
        let dir = std::env::temp_dir().join(format!(
            "tape_r2_t9_slash_{}",
            SpanId::new_random().to_hex()
        ));
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let s1 = make_tape_test_span("t9_sl_s1", 1_700_000_000_000_000_001);
        let s2 = make_tape_test_span("t9_sl_s2", 1_700_000_000_000_000_002);
        db.ingest_span(s1).unwrap();
        db.query("ARCHIVE TO TAPE 'trail.ttape' OFFLOAD").unwrap();
        db.ingest_span(s2).unwrap();
        let res = db.query("ARCHIVE TO TAPE 'trail.ttape/' OFFLOAD").unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let prev = res.rows[0][prev_col].as_str().expect("put-aside path");
        assert!(
            prev.starts_with("trail.before-") && !prev.contains('/'),
            "trailing-slash statement must report sibling without bogus directory prefix: {prev}"
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn tape_direct_record_put_aside_on_hash_bitflip_name_digit_and_mismatched_hash() {
    use crate::storage::tiering::{StorageTier, tape_segment_entries};

    // A1: One bit of the saved hash flipped inside a readable tape -> put aside and record updated.
    {
        let dir = std::env::temp_dir().join(format!(
            "tape_direct_bit_hash_{}",
            SpanId::new_random().to_hex()
        ));
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        let s1 = make_tape_test_span("direct_hash_s1", 1_700_000_000_000_000_001);
        let s2 = make_tape_test_span("direct_hash_s2", 1_700_000_000_000_000_002);
        db.ingest_span(s1).unwrap();
        db.query("ARCHIVE TO TAPE 'bit_hash.ttape' OFFLOAD").unwrap();

        let (sid1, fname1, saved_hash) = {
            let inner = db.inner.read().unwrap();
            let rec = inner
                .tier_manager
                .records
                .values()
                .find(|r| r.tier == StorageTier::ArchiveTape)
                .unwrap();
            let h = *inner.tier_manager.tape_hashes.get(&rec.segment_id).unwrap();
            (rec.segment_id, rec.file_name.clone(), h)
        };

        let tape_path = backups.join("bit_hash.ttape");
        let mut raw = fs::read(&tape_path).unwrap();
        let entry_name = format!("segments/{fname1}");
        assert!(entry_name.len() < 128);
        assert_eq!(raw[16] as usize, entry_name.len());
        assert_eq!(&raw[17..17 + entry_name.len()], entry_name.as_bytes());
        let hash_off = 17 + entry_name.len();
        assert_eq!(&raw[hash_off..hash_off + 32], &saved_hash.0);
        raw[hash_off] ^= 0x01;
        fs::write(&tape_path, &raw).unwrap();

        // Tape header remains readable, with a 1-bit different hash.
        let entries = tape_segment_entries(&tape_path).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, fname1);
        assert_ne!(entries[0].1, saved_hash);

        db.ingest_span(s2).unwrap();
        let res = db.query("ARCHIVE TO TAPE 'bit_hash.ttape' OFFLOAD").unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let prev = res.rows[0][prev_col]
            .as_str()
            .expect("tape named directly by record must be put aside on 1-bit hash flip")
            .to_string();
        assert!(prev.starts_with("bit_hash.before-"), "{prev}");
        assert_eq!(fs::read(backups.join(&prev)).unwrap(), raw);

        let rec1 = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == sid1)
            .unwrap();
        assert!(
            rec1.tape_path.as_deref().is_some_and(|p| p.ends_with(&prev)),
            "record must name put-aside file {prev}: {rec1:?}"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    // A2: One digit of the entry name flipped inside a readable tape (both with and without saved hash).
    for drop_saved_hash in [false, true] {
        let dir = std::env::temp_dir().join(format!(
            "tape_direct_digit_name_{drop_saved_hash}_{}",
            SpanId::new_random().to_hex()
        ));
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        let s1 = make_tape_test_span("direct_name_s1", 1_700_000_000_000_000_001);
        let s2 = make_tape_test_span("direct_name_s2", 1_700_000_000_000_000_002);
        db.ingest_span(s1).unwrap();
        db.query("ARCHIVE TO TAPE 'digit_name.ttape' OFFLOAD").unwrap();

        let (sid1, fname1) = {
            let mut inner = db.inner.write().unwrap();
            let rec = inner
                .tier_manager
                .records
                .values()
                .find(|r| r.tier == StorageTier::ArchiveTape)
                .unwrap()
                .clone();
            if drop_saved_hash {
                inner.tier_manager.tape_hashes.remove(&rec.segment_id);
                inner.tier_manager.save().unwrap();
            }
            (rec.segment_id, rec.file_name)
        };

        let tape_path = backups.join("digit_name.ttape");
        let mut raw = fs::read(&tape_path).unwrap();
        let entry_name = format!("segments/{fname1}");
        assert!(entry_name.len() < 128);
        assert_eq!(raw[16] as usize, entry_name.len());
        assert_eq!(&raw[17..17 + entry_name.len()], entry_name.as_bytes());
        let digit_off = 17 + entry_name.len() - ".tseg".len() - 1;
        assert!(raw[digit_off].is_ascii_digit());
        raw[digit_off] = if raw[digit_off] == b'9' {
            b'8'
        } else {
            raw[digit_off] + 1
        };
        fs::write(&tape_path, &raw).unwrap();

        // Tape header remains readable with the altered segment name.
        let entries = tape_segment_entries(&tape_path).unwrap();
        assert_eq!(entries.len(), 1);
        assert_ne!(entries[0].0, fname1);

        db.ingest_span(s2).unwrap();
        let res = db.query("ARCHIVE TO TAPE 'digit_name.ttape' OFFLOAD").unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let prev = res.rows[0][prev_col]
            .as_str()
            .expect("tape named directly by record must be put aside on entry name digit flip")
            .to_string();
        assert!(prev.starts_with("digit_name.before-"), "{prev}");
        assert_eq!(fs::read(backups.join(&prev)).unwrap(), raw);

        let rec1 = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == sid1)
            .unwrap();
        assert!(
            rec1.tape_path.as_deref().is_some_and(|p| p.ends_with(&prev)),
            "record must name put-aside file {prev} (drop_saved_hash={drop_saved_hash}): {rec1:?}"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    // A3: Record naming file A while holding the saved hash of file B -> put aside and record updated.
    {
        let dir = std::env::temp_dir().join(format!(
            "tape_direct_file_a_hash_b_{}",
            SpanId::new_random().to_hex()
        ));
        let backups = dir.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        let s1 = make_tape_test_span("file_a_span", 1_700_000_000_000_000_001);
        let s2 = make_tape_test_span("file_b_span", 1_700_000_000_000_000_002);
        let s3 = make_tape_test_span("file_a_new_span", 1_700_000_000_000_000_003);

        db.ingest_span(s1.clone()).unwrap();
        db.query("ARCHIVE TO TAPE 'file_a.ttape' OFFLOAD").unwrap();
        let (sid_a, fname_a, hash_a) = {
            let inner = db.inner.read().unwrap();
            let rec = inner
                .tier_manager
                .records
                .values()
                .find(|r| r.tier == StorageTier::ArchiveTape)
                .unwrap();
            let h = *inner.tier_manager.tape_hashes.get(&rec.segment_id).unwrap();
            (rec.segment_id, rec.file_name.clone(), h)
        };

        db.ingest_span(s2).unwrap();
        db.query("ARCHIVE TO TAPE 'file_b.ttape' OFFLOAD").unwrap();
        let hash_b = {
            let inner = db.inner.read().unwrap();
            let rec = inner
                .tier_manager
                .records
                .values()
                .find(|r| r.tier == StorageTier::ArchiveTape && r.segment_id != sid_a)
                .unwrap();
            *inner.tier_manager.tape_hashes.get(&rec.segment_id).unwrap()
        };
        assert_ne!(hash_a, hash_b);

        {
            let mut inner = db.inner.write().unwrap();
            inner.tier_manager.tape_hashes.insert(sid_a, hash_b);
            inner.tier_manager.save().unwrap();
        }

        let file_a_path = backups.join("file_a.ttape");
        let file_a_bytes = fs::read(&file_a_path).unwrap();
        assert_eq!(tape_segment_entries(&file_a_path).unwrap(), vec![(fname_a, hash_a)]);

        db.ingest_span(s3).unwrap();
        let res = db.query("ARCHIVE TO TAPE 'file_a.ttape' OFFLOAD").unwrap();
        let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
        let prev = res.rows[0][prev_col]
            .as_str()
            .expect("file A named directly by record with file B hash must be put aside")
            .to_string();
        assert!(prev.starts_with("file_a.before-"), "{prev}");
        assert_eq!(fs::read(backups.join(&prev)).unwrap(), file_a_bytes);

        let rec_a = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == sid_a)
            .unwrap();
        assert!(
            rec_a.tape_path.as_deref().is_some_and(|p| p.ends_with(&prev)),
            "record A must name put-aside file {prev}: {rec_a:?}"
        );

        // Restoring into `db` while record A still holds `hash_b != hash_a` is refused with
        // InvalidArgument; restoring the put-aside tape into an empty database recovers `s1`.
        let err = db
            .query(&format!("RESTORE FROM TAPE '{prev}'"))
            .expect_err("mismatched saved offload_hash must refuse restore into db");
        assert!(matches!(err, DbError::InvalidArgument(_)), "expected InvalidArgument, got {err:?}");
        let restore_dir = std::env::temp_dir().join(format!(
            "tape_direct_file_a_restore_{}",
            SpanId::new_random().to_hex()
        ));
        let mut rcfg = DbConfig::new(&restore_dir);
        rcfg.copy_allowed_dir = Some(dir.clone());
        let restore_db = TrajectDb::open(rcfg).unwrap();
        restore_db.restore_from_tape(backups.join(&prev)).unwrap();
        assert_eq!(
            restore_db.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text,
            s1.output_text
        );

        drop(restore_db);
        drop(db);
        let _ = fs::remove_dir_all(&restore_dir);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn tape_copied_data_dir_new_statement_puts_aside_and_updates_copy_record() {
    use crate::storage::tiering::StorageTier;

    let base = std::env::temp_dir().join(format!(
        "tape_copied_dir_new_stmt_{}",
        SpanId::new_random().to_hex()
    ));
    let dir1 = base.join("orig");
    let dir2 = base.join("copy");
    fs::create_dir_all(dir1.join("backups")).unwrap();

    let s1 = make_tape_test_span("copied_orig_s1", 1_700_000_000_000_000_001);
    let s2 = make_tape_test_span("copied_new_s2", 1_700_000_000_000_000_002);

    let (sid1, orig_tape_bytes) = {
        let db1 = TrajectDb::open(DbConfig::new(&dir1)).unwrap();
        db1.ingest_span(s1.clone()).unwrap();
        db1.query("ARCHIVE TO TAPE 'nov.ttape' OFFLOAD").unwrap();
        let sid1 = db1
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.tier == StorageTier::ArchiveTape)
            .unwrap()
            .segment_id;
        let orig_bytes = fs::read(dir1.join("backups/nov.ttape")).unwrap();
        (sid1, orig_bytes)
    };

    // Copy the entire data directory while keeping the original directory intact.
    copy_dir_recursive_for_test(&dir1, &dir2);
    assert_eq!(fs::read(dir1.join("backups/nov.ttape")).unwrap(), orig_tape_bytes);
    assert_eq!(fs::read(dir2.join("backups/nov.ttape")).unwrap(), orig_tape_bytes);

    // Run a new statement reusing the same tape name inside the copy.
    let db2 = TrajectDb::open(DbConfig::new(&dir2)).unwrap();
    db2.ingest_span(s2.clone()).unwrap();
    let res = db2.query("ARCHIVE TO TAPE 'nov.ttape' OFFLOAD").unwrap();
    let prev_col = res.columns.iter().position(|c| c == "previous_tape_path").unwrap();
    let prev = res.rows[0][prev_col]
        .as_str()
        .expect("reused tape inside copied data directory must be put aside")
        .to_string();
    assert!(
        prev.starts_with("nov.before-") && prev.ends_with(".ttape"),
        "unexpected put-aside name: {prev}"
    );

    let before_files: Vec<String> = list_dir_file_names(&dir2.join("backups"))
        .into_iter()
        .filter(|n| n.contains(".before-"))
        .collect();
    assert_eq!(before_files, vec![prev.clone()], "expected exactly one .before- file");
    assert_eq!(fs::read(dir2.join("backups").join(&prev)).unwrap(), orig_tape_bytes);
    assert_eq!(fs::read(dir1.join("backups/nov.ttape")).unwrap(), orig_tape_bytes);

    let rec1 = db2
        .tier_records()
        .unwrap()
        .into_iter()
        .find(|r| r.segment_id == sid1)
        .expect("copied offloaded record");
    let rec1_tp = rec1.tape_path.as_deref().expect("updated tape_path");
    let dir2_canon = fs::canonicalize(&dir2).unwrap();
    let rec1_canon = fs::canonicalize(rec1_tp).unwrap();
    assert!(
        rec1_canon.starts_with(&dir2_canon) && rec1_tp.ends_with(&prev),
        "record in copy must point to put-aside file inside copy: {rec1_tp}"
    );

    db2.query(&format!("RESTORE FROM TAPE '{prev}'")).unwrap();
    db2.query("RESTORE FROM TAPE 'nov.ttape'").unwrap();
    assert_eq!(db2.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
    assert_eq!(db2.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text, s1.output_text);
    assert_eq!(db2.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text, s2.output_text);

    drop(db2);
    let _ = fs::remove_dir_all(&base);
}

fn assert_apply_retention_osp_crash_recovery_with_branch(point: &str) {
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("ret-osp-br-crash-{point}-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("ret-osp-br-store-{point}-{nonce}"));
    let reader_dir = std::env::temp_dir().join(format!("ret-osp-br-reader-{point}-{nonce}"));
    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    {
        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
        let mut spans = Vec::with_capacity(10);
        for i in 0..5u64 {
            spans.push(unversioned_span_at(
                old_ns + i * 1_000,
                "keep",
                &format!("keep_{i}"),
            ));
        }
        for i in 0..5u64 {
            spans.push(unversioned_span_at(
                old_ns + (5 + i) * 1_000,
                "alice",
                &format!("alice_{i}"),
            ));
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "default_retention".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "keep_user".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .unwrap();
        db.query("CREATE BRANCH b").unwrap();
    }

    run_apply_retention_osp_crash_child(&dir, &store_dir, point);

    let reopened = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir))
        .unwrap_or_else(|e| panic!("reopen with branch after crash at {point} failed: {e}"));
    let keep_count = reopened
        .query("SELECT count() FROM spans WHERE user_id = 'keep'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let alice_count = reopened
        .query("SELECT count() FROM spans WHERE user_id = 'alice'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(keep_count, 5, "reopen with branch after {point} must keep 5 spans");
    assert_eq!(alice_count, 0, "reopen with branch after {point} must remove 5 alice spans");
    let branch_keep = reopened
        .query_as_role_on_branch(
            "SELECT count() FROM spans WHERE user_id = 'keep'",
            Some("b"),
            None,
        )
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(branch_keep, 5, "branch after {point} must keep 5 spans");

    let mut rcfg = osp_retention_crash_config(&reader_dir, &store_dir);
    rcfg.read_only = true;
    rcfg.object_store_primary = false;
    let reader = TrajectDb::open(rcfg)
        .unwrap_or_else(|e| panic!("reader open with branch after {point} failed: {e}"));
    let r_keep = reader
        .query("SELECT count() FROM spans WHERE user_id = 'keep'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let r_alice = reader
        .query("SELECT count() FROM spans WHERE user_id = 'alice'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(r_keep, 5, "reader with branch after {point} must see 5 kept spans");
    assert_eq!(r_alice, 0, "reader with branch after {point} must see 0 expired spans");
    drop(reader);

    reopened.query("APPLY RETENTION").unwrap();
    assert_eq!(count(&reopened), 5);
    drop(reopened);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&reader_dir);
}

#[test]
fn apply_retention_osp_crash_before_remote_manifest_with_branch_keeps_five_and_zero() {
    assert_apply_retention_osp_crash_recovery_with_branch(
        "purge_mounted_before_remote_manifest_commit",
    );
}

#[test]
fn apply_retention_osp_crash_after_remote_manifest_with_branch_keeps_five_and_zero() {
    assert_apply_retention_osp_crash_recovery_with_branch(
        "purge_mounted_after_remote_manifest_commit",
    );
}

#[test]
fn apply_retention_osp_crash_before_remote_manifest_after_old_run_waits_for_next_run() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};

    let point = "purge_mounted_before_remote_manifest_commit";
    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("ret-osp-oldrun-crash-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("ret-osp-oldrun-store-{nonce}"));
    let reader_dir_before = std::env::temp_dir().join(format!("ret-osp-oldrun-r1-{nonce}"));
    let reader_dir_after = std::env::temp_dir().join(format!("ret-osp-oldrun-r2-{nonce}"));
    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    {
        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
        let mut spans = Vec::with_capacity(10);
        for i in 0..5u64 {
            spans.push(unversioned_span_at(
                old_ns + i * 1_000,
                "keep",
                &format!("keep_{i}"),
            ));
        }
        for i in 0..5u64 {
            spans.push(unversioned_span_at(
                old_ns + (5 + i) * 1_000,
                "alice",
                &format!("alice_{i}"),
            ));
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "default_retention".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "keep_user".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .unwrap();
        db.query("CREATE BRANCH b").unwrap();
        {
            let _scope = ApplyLevelScope::enter(2);
            db.apply_retention(None, None, Some(now)).unwrap();
        }
        db.flush().unwrap();
    }

    run_apply_retention_osp_crash_child(&dir, &store_dir, point);

    // Phase 3 cleanup of a previously marked segment writes no SpanDelete WAL record, so crashing
    // before the remote manifest commit leaves the reader at 5 and 5 until the next APPLY RETENTION
    // run (the exchange happens in phase 3 now).
    let mut rcfg1 = osp_retention_crash_config(&reader_dir_before, &store_dir);
    rcfg1.read_only = true;
    rcfg1.object_store_primary = false;
    let reader_before = TrajectDb::open(rcfg1).unwrap();
    let r1_keep = reader_before
        .query("SELECT count() FROM spans WHERE user_id = 'keep'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let r1_alice = reader_before
        .query("SELECT count() FROM spans WHERE user_id = 'alice'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(r1_keep, 5, "reader before next run must see 5 keep");
    assert_eq!(r1_alice, 5, "reader before next run must still see 5 alice");
    drop(reader_before);

    let reopened = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
    assert_eq!(
        reopened
            .query("SELECT count() FROM spans WHERE user_id = 'keep'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        5
    );
    assert_eq!(
        reopened
            .query("SELECT count() FROM spans WHERE user_id = 'alice'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        0
    );

    reopened.query("APPLY RETENTION").unwrap();
    assert_eq!(
        reopened
            .query("SELECT count() FROM spans WHERE user_id = 'keep'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        5
    );
    assert_eq!(
        reopened
            .query("SELECT count() FROM spans WHERE user_id = 'alice'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        0
    );
    drop(reopened);

    let reopened2 = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
    assert_eq!(
        reopened2
            .query("SELECT count() FROM spans WHERE user_id = 'keep'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        5
    );
    assert_eq!(
        reopened2
            .query("SELECT count() FROM spans WHERE user_id = 'alice'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        0
    );
    drop(reopened2);

    let mut rcfg2 = osp_retention_crash_config(&reader_dir_after, &store_dir);
    rcfg2.read_only = true;
    rcfg2.object_store_primary = false;
    let reader_after = TrajectDb::open(rcfg2).unwrap();
    assert_eq!(
        reader_after
            .query("SELECT count() FROM spans WHERE user_id = 'keep'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        5,
        "reader after next run must see 5 keep"
    );
    assert_eq!(
        reader_after
            .query("SELECT count() FROM spans WHERE user_id = 'alice'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        0,
        "reader after next run must see 0 alice"
    );
    drop(reader_after);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&reader_dir_before);
    let _ = fs::remove_dir_all(&reader_dir_after);
}

const APPLY_RETENTION_CASE11_LOG_DIR_ENV: &str = "TRAJECTDB_TEST_APPLY_RETENTION_CASE11_LOG_DIR";
const APPLY_RETENTION_CASE11_LOG_STORE_ENV: &str =
    "TRAJECTDB_TEST_APPLY_RETENTION_CASE11_LOG_STORE";

#[test]
fn apply_retention_case11_not_due_log_child() {
    let Ok(dir_str) = std::env::var(APPLY_RETENTION_CASE11_LOG_DIR_ENV) else {
        return;
    };
    let store_str = std::env::var(APPLY_RETENTION_CASE11_LOG_STORE_ENV).unwrap();
    let dir = std::path::PathBuf::from(dir_str);
    let store_dir = std::path::PathBuf::from(store_str);
    let now = crate::model::ids::now_unix_nanos();
    let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
    db.apply_retention(None, None, Some(now)).unwrap();
}

#[test]
fn apply_retention_case11_wrong_mark_emits_single_not_due_log_line() {
    use crate::storage::columnar_seg::ColumnarSegment;
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::deletion_vec::{DeletionVector, tdv_path_for_segment};
    use crate::storage::object_store::{LocalFsObjectStore, ObjectStore};
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("ret-c11-log-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("ret-c11-log-store-{nonce}"));
    let reader_dir = std::env::temp_dir().join(format!("ret-c11-log-reader-{nonce}"));
    let inspect_dir = std::env::temp_dir().join(format!("ret-c11-log-inspect-{nonce}"));
    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    let trace1 = TraceId::parse_flexible(&format!("{:032x}", 1u64)).unwrap();
    let entry = {
        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
        let make_sp = |n: u64, user: &str| Span {
            trace_id: TraceId::parse_flexible(&format!("{n:032x}")).unwrap(),
            span_id: SpanId::parse_flexible(&format!("{n:016x}")).unwrap(),
            name: format!("c11-span-{n}"),
            user_id: user.to_string(),
            start_ns: old_ns + n * 1_000,
            end_ns: old_ns + n * 1_000 + 500,
            ..Default::default()
        };
        db.ingest_spans(vec![
            make_sp(1, "keep"),
            make_sp(2, ""),
            make_sp(3, ""),
            make_sp(4, ""),
        ])
        .unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "p_1d_keep".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "keep_user".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .unwrap();
        db.query("CREATE BRANCH b").unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
        let catalog = ManifestCatalog::new(Arc::clone(&store), "retention-osp-crash");
        catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(store.as_ref())
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
    };

    fs::create_dir_all(&inspect_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let inspect_path = inspect_dir.join("inspect.tseg");
    fs::write(&inspect_path, store.get(&entry.object_key).unwrap()).unwrap();
    let seg = ColumnarSegment::open(&inspect_path).unwrap();
    let row_idx = seg
        .read_all_spans()
        .unwrap()
        .iter()
        .position(|sp| sp.trace_id == trace1)
        .unwrap() as u32;
    let tdv_path = tdv_path_for_segment(&dir.join("segments").join(&entry.filename));
    DeletionVector::from_rows(entry.segment_id, &[row_idx])
        .save_atomic(&tdv_path)
        .unwrap();

    let exe = std::env::current_exe().unwrap();
    let out = std::process::Command::new(exe)
        .arg("--exact")
        .arg("engine::maintenance::tests::apply_retention_case11_not_due_log_child")
        .arg("--nocapture")
        .env(APPLY_RETENTION_CASE11_LOG_DIR_ENV, &dir)
        .env(APPLY_RETENTION_CASE11_LOG_STORE_ENV, &store_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "case11 log child failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    let matched_lines: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("hidden on this server only, neither due nor erased"))
        .collect();
    assert_eq!(
        matched_lines.len(),
        1,
        "expected exactly one not-due log line, got: {stderr}"
    );
    assert!(
        matched_lines[0].contains(&entry.object_key) && matched_lines[0].contains("1 hidden"),
        "not-due log line must name file '{}' and hidden row count 1, got: {}",
        entry.object_key,
        matched_lines[0]
    );

    assert!(
        store.exists(&entry.object_key).unwrap(),
        "case11 log test: bucket object must remain"
    );
    let reopened = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
    assert_eq!(
        reopened
            .query("SELECT count() FROM spans")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        0
    );
    let mut rcfg = osp_retention_crash_config(&reader_dir, &store_dir);
    rcfg.read_only = true;
    rcfg.object_store_primary = false;
    let reader = TrajectDb::open(rcfg).unwrap();
    assert_eq!(
        reader
            .query("SELECT count() FROM spans")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        4
    );

    drop(reader);
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&reader_dir);
    let _ = fs::remove_dir_all(&inspect_dir);
}


fn lww_deleted_span(id: u64, version: i64, name: &str) -> Span {
    let mut sp = span(id, version, name);
    sp.attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    sp
}

fn stored_segment_rows(db: &TrajectDb) -> usize {
    let inner = db.inner.read().unwrap();
    inner
        .columnar
        .segments
        .iter()
        .map(|s| s.zonemap.row_count as usize)
        .sum()
}

fn lww_tombstone_test_cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg
}

fn seed_late_copy_after_lww_delete(db: &TrajectDb, use_lww_dedup: bool, vacuum_before_late: bool) {
    let s_v1 = span(101, 1, "deleted_target");
    let s_del_v2 = lww_deleted_span(101, 2, "deleted_target");
    let other = unversioned_span(102, "u_other", "survivor");

    db.ingest_spans(vec![s_v1.clone()]).unwrap();
    if !use_lww_dedup {
        db.flush().unwrap();
    }
    if use_lww_dedup {
        db.ingest_spans_lww(vec![s_del_v2]).unwrap();
    } else {
        db.ingest_spans(vec![s_del_v2]).unwrap();
        db.flush().unwrap();
    }
    if vacuum_before_late {
        db.query("VACUUM").unwrap();
    }
    db.ingest_spans(vec![s_v1]).unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![other]).unwrap();
    db.flush().unwrap();
}

fn assert_fully_reconciled_single_survivor(dir: &Path, db: &TrajectDb, label: &str) {
    assert_eq!(count(db), 1, "{label}: visible span count must be 1");
    assert_eq!(
        stored_segment_rows(db),
        1,
        "{label}: stored segment row count must be 1"
    );
    assert_eq!(
        db.inner.read().unwrap().columnar.total_rows(),
        1,
        "{label}: live segment row count must be 1"
    );
    assert!(
        dir.join("lww_reconciled").exists(),
        "{label}: lww_reconciled marker must exist on disk"
    );
    assert!(
        !dir.join("lww_unreconciled").exists(),
        "{label}: lww_unreconciled marker must be absent on disk"
    );
    assert!(
        !db.inner
            .read()
            .unwrap()
            .lww_read_dedup_needed
            .load(Ordering::Acquire),
        "{label}: lww_read_dedup_needed must be cleared"
    );
}

#[test]
fn lww_tombstone_late_copy_reconciled_across_full_compactions() {
    for mode in ["vacuum", "compact", "final", "compact_tenant_partitioned"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-reconcile-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = lww_tombstone_test_cfg(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        seed_late_copy_after_lww_delete(&db, true, false);
        assert_eq!(count(&db), 1, "{mode}: pre-compaction count must be 1");

        match mode {
            "vacuum" => {
                db.query("VACUUM").unwrap();
            }
            "compact" => {
                db.compact().unwrap();
            }
            "final" => {
                db.query("OPTIMIZE TABLE spans FINAL").unwrap();
            }
            "compact_tenant_partitioned" => {
                db.compact_tenant_partitioned(16_384).unwrap();
            }
            _ => unreachable!(),
        }
        assert_fully_reconciled_single_survivor(&dir, &db, mode);
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_fully_reconciled_single_survivor(&dir, &reopened, &format!("{mode} after reopen"));
        drop(reopened);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn lww_tombstone_late_copy_without_dedup_param_after_prior_vacuum() {
    for mode in ["vacuum", "compact", "final", "compact_tenant_partitioned"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-plain-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = lww_tombstone_test_cfg(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        seed_late_copy_after_lww_delete(&db, false, true);
        assert_eq!(count(&db), 1, "{mode}: pre-compaction count must be 1");

        match mode {
            "vacuum" => {
                db.query("VACUUM").unwrap();
            }
            "compact" => {
                db.compact().unwrap();
            }
            "final" => {
                db.query("OPTIMIZE TABLE spans FINAL").unwrap();
            }
            "compact_tenant_partitioned" => {
                db.compact_tenant_partitioned(16_384).unwrap();
            }
            _ => unreachable!(),
        }
        assert_fully_reconciled_single_survivor(&dir, &db, mode);
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_fully_reconciled_single_survivor(&dir, &reopened, &format!("{mode} after reopen"));
        drop(reopened);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn lww_tombstone_lookup_failure_during_merge_keeps_rows_and_unreconciled_flag() {
    let dir = std::env::temp_dir().join(format!(
        "lww-tomb-lookup-fail-{}",
        TraceId::new_random().to_hex()
    ));
    let cfg = lww_tombstone_test_cfg(&dir);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    seed_late_copy_after_lww_delete(&db, true, false);
    assert_eq!(count(&db), 1);

    let (entered, release) = hook(&db, "merge");
    let worker_db = db.clone();
    let worker = std::thread::spawn(move || worker_db.query("VACUUM"));

    entered.recv_timeout(Duration::from_secs(30)).unwrap();
    {
        let mut inner = db.inner.write().unwrap();
        inner.lww_tombstones.checkpoint(None, true).unwrap();
    }
    release.send(()).unwrap();
    worker.join().unwrap().unwrap();

    // A stale tombstone snapshot retries with a fresh snapshot without clearing `allow_reconcile`,
    // so the second attempt reconciles cleanly to a single stored row and turns dedup off.
    assert_fully_reconciled_single_survivor(&dir, &db, "retry after stale mark snapshot");
    drop(db);

    let reopened = TrajectDb::open(cfg).unwrap();
    assert_fully_reconciled_single_survivor(&dir, &reopened, "retry after reopen");
    drop(reopened);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn lww_tombstone_compaction_guards_newer_version_and_multi_raft_final() {
    // Guard 1: A live version 3 of S (above delete mark v2) is shown once across VACUUM and FINAL,
    // including when the v2 delete mark is still present in the tombstone store.
    for mode in ["vacuum", "final"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-guard-v3-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = lww_tombstone_test_cfg(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let s_v1 = span(201, 1, "old_v1");
        let s_del_v2 = lww_deleted_span(201, 2, "del_v2");
        let s_v3 = span(201, 3, "live_v3");

        db.ingest_spans(vec![s_v1.clone()]).unwrap();
        db.ingest_spans_lww(vec![s_del_v2.clone()]).unwrap();
        db.ingest_spans(vec![s_v1]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![s_v3.clone()]).unwrap();
        db.flush().unwrap();
        // Ensure a v2 delete mark is present while v3 is on disk so lookup_many exercises ver > tv.
        {
            let mut inner = db.inner.write().unwrap();
            let lsn = inner.wal.last_lsn();
            inner
                .lww_tombstones
                .record_tombstone(&s_del_v2.lww_key(), 2, lsn, None)
                .unwrap();
            inner.lww_tombstones.checkpoint(None, false).unwrap();
        }
        assert_eq!(count(&db), 1);

        match mode {
            "vacuum" => {
                db.query("VACUUM").unwrap();
            }
            "final" => {
                db.query("OPTIMIZE TABLE spans FINAL").unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(count(&db), 1, "{mode}: live version 3 must be shown once");
        let rows = db.query("SELECT name FROM spans").unwrap().rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0].as_str(), Some("live_v3"));
        assert_eq!(stored_segment_rows(&db), 1);
        assert!(dir.join("lww_reconciled").exists());
        assert!(!dir.join("lww_unreconciled").exists());
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(count(&reopened), 1);
        let rows = reopened.query("SELECT name FROM spans").unwrap().rows;
        assert_eq!(rows[0][0].as_str(), Some("live_v3"));
        drop(reopened);
        fs::remove_dir_all(&dir).unwrap();
    }

    // Guard 1b: A genuine zero span_id row (written directly via `columnar.flush_spans` because
    // `ingest_spans` assigns a random ID) is never dropped by an LWW delete mark, even in a pass
    // that actively drops another marked non-zero span_id row.
    for mode in ["vacuum", "final"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-guard-zero-sid-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = lww_tombstone_test_cfg(&dir);
        let db = TrajectDb::open(cfg).unwrap();
        let mut zero_sp = span(202, 1, "zero_sid_row");
        zero_sp.span_id = SpanId::ZERO;
        let marked_nonzero = span(204, 1, "marked_nonzero");
        let other = unversioned_span(203, "u_other", "survivor");
        {
            let mut inner = db.inner.write().unwrap();
            let lsn = inner.wal.last_lsn().saturating_add(1);
            inner
                .columnar
                .flush_spans(std::slice::from_ref(&zero_sp), lsn, lsn)
                .unwrap();
            inner
                .columnar
                .flush_spans(&[marked_nonzero.clone(), other], lsn + 1, lsn + 1)
                .unwrap();
            inner
                .lww_tombstones
                .record_tombstone(&zero_sp.lww_key(), 2, lsn + 2, None)
                .unwrap();
            inner
                .lww_tombstones
                .record_tombstone(&marked_nonzero.lww_key(), 2, lsn + 2, None)
                .unwrap();
            inner.lww_tombstones.checkpoint(None, false).unwrap();
            super::set_lww_dedup_needed_durable(&inner);
        }
        assert!(
            segment_contains_span_id(&db, zero_sp.trace_id, SpanId::ZERO),
            "{mode}: pre-compaction segment must hold a genuine zero span_id row"
        );
        assert_eq!(stored_segment_rows(&db), 3);

        match mode {
            "vacuum" => {
                db.query("VACUUM").unwrap();
            }
            "final" => {
                db.query("OPTIMIZE TABLE spans FINAL").unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            segment_contains_span_id(&db, zero_sp.trace_id, SpanId::ZERO),
            "{mode}: genuine zero span_id row must remain stored after compaction"
        );
        assert!(
            !segment_contains_span_id(&db, marked_nonzero.trace_id, marked_nonzero.span_id),
            "{mode}: positive control marked non-zero span_id row must be dropped"
        );
        assert_eq!(
            count(&db),
            2,
            "{mode}: zero span_id row and survivor must stay visible"
        );
        assert_eq!(stored_segment_rows(&db), 2);
        drop(db);
        fs::remove_dir_all(&dir).unwrap();
    }

    // Guard 2: FINAL with multi_raft_member = true keeps the late row on disk.
    {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-guard-mr-final-{}",
            TraceId::new_random().to_hex()
        ));
        let mut cfg = lww_tombstone_test_cfg(&dir);
        cfg.multi_raft_member = true;
        let db = TrajectDb::open(cfg).unwrap();
        assert!(!db.inner.read().unwrap().columnar.write_order());
        seed_late_copy_after_lww_delete(&db, true, false);
        assert_eq!(count(&db), 1);

        db.query("OPTIMIZE TABLE spans FINAL").unwrap();
        assert_eq!(
            stored_segment_rows(&db),
            2,
            "FINAL with multi_raft_member=true must keep the late row on disk"
        );
        let mut has_late_target = false;
        {
            let inner = db.inner.read().unwrap();
            let target_tid = TraceId((101u128).to_be_bytes());
            let target_sid = SpanId(101u64.to_be_bytes());
            for seg in &inner.columnar.segments {
                seg.visit_live_span_bytes(|_, bytes| {
                    let sp = Span::decode_bin(bytes)?;
                    if sp.trace_id == target_tid && sp.span_id == target_sid {
                        has_late_target = true;
                    }
                    Ok(())
                })
                .unwrap();
            }
        }
        assert!(
            has_late_target,
            "FINAL with multi_raft_member=true must retain the late span row in storage"
        );
        assert_eq!(
            count(&db),
            1,
            "FINAL with multi_raft_member=true at default level 3 must still hide the late row"
        );
        assert!(
            db.inner
                .read()
                .unwrap()
                .lww_read_dedup_needed
                .load(Ordering::Acquire),
            "FINAL with multi_raft_member=true at default level 3 must keep lww_read_dedup_needed ON"
        );
        assert!(dir.join("lww_unreconciled").exists());
        assert!(!dir.join("lww_reconciled").exists());
        drop(db);
        fs::remove_dir_all(&dir).unwrap();
    }

    // Guard 2b: Shard at apply level 3 (write_order() == true, in_shard() == true) MUST ALSO keep
    // the late row on disk during both FINAL and VACUUM (hot_merge).
    for mode in ["final", "vacuum"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-guard-mr-l3-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("raft_apply_level.state"),
            crate::cluster::apply_level::encode_apply_level_state(3),
        )
        .unwrap();
        let mut cfg = lww_tombstone_test_cfg(&dir);
        cfg.multi_raft_member = true;
        let db = TrajectDb::open(cfg).unwrap();
        {
            let inner = db.inner.read().unwrap();
            assert!(inner.columnar.write_order(), "{mode}: level-3 shard uses write_order");
            assert!(inner.columnar.in_shard(), "{mode}: level-3 shard reports in_shard()");
        }
        seed_late_copy_after_lww_delete(&db, true, false);
        assert_eq!(count(&db), 1);

        if mode == "final" {
            db.query("OPTIMIZE TABLE spans FINAL").unwrap();
        } else {
            db.query("VACUUM").unwrap();
        }
        assert_eq!(
            stored_segment_rows(&db),
            2,
            "{mode}: level-3 shard must keep the late row on disk"
        );
        assert!(
            segment_contains_span_id(
                &db,
                TraceId((101u128).to_be_bytes()),
                SpanId(101u64.to_be_bytes()),
            ),
            "{mode}: level-3 shard must retain the late span row in storage"
        );
        drop(db);
        fs::remove_dir_all(&dir).unwrap();
    }
}

fn segment_contains_span_id(db: &TrajectDb, target_tid: TraceId, target_sid: SpanId) -> bool {
    let mut found = false;
    let inner = db.inner.read().unwrap();
    for seg in &inner.columnar.segments {
        seg.visit_live_span_bytes(|_, bytes| {
            let sp = Span::decode_bin(bytes)?;
            if sp.trace_id == target_tid && sp.span_id == target_sid {
                found = true;
            }
            Ok(())
        })
        .unwrap();
    }
    found
}

#[test]
fn lww_tombstone_wan_mesh_keeps_marked_row_and_dedup_flag() {
    use crate::cluster::geo_replication::{
        GeoResidencyPolicy, GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh,
        WanStreamConfig,
    };

    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let make_reg = || {
        let reg = Arc::new(GeoResidencyRegistry::new());
        reg.upsert_policy(
            GeoResidencyPolicy::active_active("default", us.clone(), vec![eu.clone()]).unwrap(),
        )
        .unwrap();
        reg
    };
    let count_name = |db: &TrajectDb, name: &str| -> i64 {
        db.query(&format!("SELECT COUNT(*) FROM spans WHERE name = '{name}'"))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap()
    };

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            // Lock files are held without sharing on Windows, and an open creates them again.
            if name.to_string_lossy().ends_with(".lock") {
                continue;
            }
            let from = entry.path();
            let to = dst.join(name);
            if entry.file_type().unwrap().is_dir() {
                copy_dir_recursive(&from, &to);
            } else {
                fs::copy(&from, &to).unwrap();
            }
        }
    }

    for mode in ["vacuum", "compact", "final", "compact_tenant_partitioned"] {
        let suffix = TraceId::new_random().to_hex();
        let dir_a = std::env::temp_dir().join(format!("lww-tomb-wan-a-{mode}-{suffix}"));
        let dir_b = std::env::temp_dir().join(format!("lww-tomb-wan-b-{mode}-{suffix}"));
        let cfg_a = lww_tombstone_test_cfg(&dir_a);
        let cfg_b = lww_tombstone_test_cfg(&dir_b);
        let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
        let db_b = Arc::new(TrajectDb::open(cfg_b.clone()).unwrap());

        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                make_reg(),
                WanStreamConfig::new(us.clone())
                    .with_outbound_log_dir(dir_a.join("cluster").join("wan_outbound")),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                make_reg(),
                WanStreamConfig::new(eu.clone())
                    .with_outbound_log_dir(dir_b.join("cluster").join("wan_outbound")),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu.clone(),
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        mesh_b
            .add_peer(
                us.clone(),
                mesh_a.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

        let s = Span {
            trace_id: TraceId((501u128).to_be_bytes()),
            span_id: SpanId(501u64.to_be_bytes()),
            start_ns: 1_760_000_050_000_000_000,
            end_ns: 1_760_000_050_000_001_000,
            attributes: [("tenant_id".into(), JsonValue::String("default".into()))].into(),
            name: "wan_target".into(),
            ..Span::default()
        };
        let other = Span {
            trace_id: TraceId((502u128).to_be_bytes()),
            span_id: SpanId(502u64.to_be_bytes()),
            start_ns: 1_760_000_050_000_002_000,
            end_ns: 1_760_000_050_000_003_000,
            attributes: [("tenant_id".into(), JsonValue::String("default".into()))].into(),
            name: "wan_other".into(),
            ..Span::default()
        };

        // S in A -> sync -> DELETE FROM spans WHERE trace_id = .. in A -> sync.
        db_a.ingest_spans(vec![s.clone()]).unwrap();
        db_a.flush().unwrap();
        mesh_a.sync_peer(&eu).unwrap();
        db_b.flush().unwrap();
        assert_eq!(count_name(&db_a, "wan_target"), 1);
        assert_eq!(count_name(&db_b, "wan_target"), 1);

        db_a.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            s.trace_id.to_hex()
        ))
        .unwrap();
        mesh_a.sync_peer(&eu).unwrap();
        db_b.flush().unwrap();
        assert_eq!(count_name(&db_a, "wan_target"), 0);
        assert_eq!(count_name(&db_b, "wan_target"), 0);

        // S again in B without `_version`, flush, another span, flush, sync B -> A.
        db_b.ingest_spans(vec![s.clone()]).unwrap();
        db_b.flush().unwrap();
        db_b.ingest_spans(vec![other]).unwrap();
        db_b.flush().unwrap();
        mesh_b.sync_peer(&us).unwrap();
        db_a.flush().unwrap();

        assert_eq!(
            count_name(&db_a, "wan_target"),
            1,
            "{mode}: region A must show resent span once before B compacts"
        );
        assert_eq!(
            count_name(&db_b, "wan_target"),
            0,
            "{mode}: region B must hide resent span against remote delete mark"
        );
        assert!(
            segment_contains_span_id(&db_b, s.trace_id, s.span_id),
            "{mode}: region B must hold S in a segment file before compaction"
        );

        match mode {
            "vacuum" => {
                db_b.query("VACUUM").unwrap();
            }
            "compact" => {
                db_b.compact().unwrap();
            }
            "final" => {
                db_b.query("OPTIMIZE TABLE spans FINAL").unwrap();
            }
            "compact_tenant_partitioned" => {
                db_b.compact_tenant_partitioned(16_384).unwrap();
            }
            _ => unreachable!(),
        }

        assert!(
            segment_contains_span_id(&db_b, s.trace_id, s.span_id),
            "{mode}: WAN-attached region B must keep S in a segment file after compaction"
        );
        assert!(
            db_b.inner
                .read()
                .unwrap()
                .lww_read_dedup_needed
                .load(Ordering::Acquire),
            "{mode}: WAN-attached region B must leave lww_read_dedup_needed on"
        );
        assert!(
            dir_b.join("lww_unreconciled").exists(),
            "{mode}: WAN-attached region B must keep lww_unreconciled on disk"
        );
        assert!(
            !dir_b.join("lww_reconciled").exists(),
            "{mode}: WAN-attached region B must not write lww_reconciled"
        );
        assert_eq!(
            count_name(&db_b, "wan_target"),
            0,
            "{mode}: region B must still hide S on SELECT"
        );
        assert_eq!(
            count_name(&db_a, "wan_target"),
            1,
            "{mode}: region A must still show S once"
        );

        db_a.detach_wan_mesh();
        db_b.detach_wan_mesh();
        drop(mesh_a);
        drop(mesh_b);
        drop(db_a);
        drop(db_b);

        let reopened_b = TrajectDb::open(cfg_b).unwrap();
        assert!(
            segment_contains_span_id(&reopened_b, s.trace_id, s.span_id),
            "{mode} after reopen: S must remain in B's segment file"
        );
        assert!(
            dir_b.join("lww_unreconciled").exists(),
            "{mode} after reopen: lww_unreconciled must remain on disk"
        );
        assert_eq!(count_name(&reopened_b, "wan_target"), 0);
        drop(reopened_b);
        fs::remove_dir_all(&dir_a).unwrap();
        fs::remove_dir_all(&dir_b).unwrap();
    }

    // Stopped-region / reopened-without-mesh coverage: after the WAN mesh is gone and B is
    // reopened on its data directory (with `<dir>/cluster/wan_outbound` written as `serve` does),
    // each compaction path on a fresh copy must keep the marked row on disk and leave
    // `lww_unreconciled` in place (`lww_reconciled` absent). Also verify `<dir>/cluster/wan_checkpoint.twnc`
    // alone preserves the row, while a control copy without WAN state drops the late copy.
    {
        let suffix = TraceId::new_random().to_hex();
        let dir_a = std::env::temp_dir().join(format!("lww-tomb-wan-stopped-a-{suffix}"));
        let dir_b = std::env::temp_dir().join(format!("lww-tomb-wan-stopped-b-{suffix}"));
        let cfg_a = lww_tombstone_test_cfg(&dir_a);
        let cfg_b = lww_tombstone_test_cfg(&dir_b);
        let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
        let db_b = Arc::new(TrajectDb::open(cfg_b).unwrap());

        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                make_reg(),
                WanStreamConfig::new(us.clone())
                    .with_outbound_log_dir(dir_a.join("cluster").join("wan_outbound")),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                make_reg(),
                WanStreamConfig::new(eu.clone())
                    .with_outbound_log_dir(dir_b.join("cluster").join("wan_outbound")),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu.clone(),
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        mesh_b
            .add_peer(
                us.clone(),
                mesh_a.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

        let s = Span {
            trace_id: TraceId((505u128).to_be_bytes()),
            span_id: SpanId(505u64.to_be_bytes()),
            start_ns: 1_760_000_050_000_000_000,
            end_ns: 1_760_000_050_000_001_000,
            attributes: [("tenant_id".into(), JsonValue::String("default".into()))].into(),
            name: "wan_target".into(),
            ..Span::default()
        };
        let other = Span {
            trace_id: TraceId((506u128).to_be_bytes()),
            span_id: SpanId(506u64.to_be_bytes()),
            start_ns: 1_760_000_050_000_002_000,
            end_ns: 1_760_000_050_000_003_000,
            attributes: [("tenant_id".into(), JsonValue::String("default".into()))].into(),
            name: "wan_other".into(),
            ..Span::default()
        };

        db_a.ingest_spans(vec![s.clone()]).unwrap();
        db_a.flush().unwrap();
        mesh_a.sync_peer(&eu).unwrap();
        db_b.flush().unwrap();

        db_a.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            s.trace_id.to_hex()
        ))
        .unwrap();
        mesh_a.sync_peer(&eu).unwrap();
        db_b.flush().unwrap();

        db_b.ingest_spans(vec![s.clone()]).unwrap();
        db_b.flush().unwrap();
        db_b.ingest_spans(vec![other]).unwrap();
        db_b.flush().unwrap();
        mesh_b.sync_peer(&us).unwrap();
        db_a.flush().unwrap();

        assert_eq!(count_name(&db_a, "wan_target"), 1);
        assert_eq!(count_name(&db_b, "wan_target"), 0);
        assert!(segment_contains_span_id(&db_b, s.trace_id, s.span_id));

        db_a.detach_wan_mesh();
        db_b.detach_wan_mesh();
        drop(mesh_a);
        drop(mesh_b);
        drop(db_a);
        drop(db_b);

        assert!(
            dir_b.join("cluster").join("wan_outbound").exists(),
            "serve-layout outbound log directory must exist on disk after shutdown"
        );

        for mode in ["compact_tenant_partitioned", "compact", "vacuum", "final"] {
            let copy_dir =
                std::env::temp_dir().join(format!("lww-tomb-wan-reopened-{mode}-{suffix}"));
            copy_dir_recursive(&dir_b, &copy_dir);
            let copy_cfg = lww_tombstone_test_cfg(&copy_dir);
            let reopened_b = TrajectDb::open(copy_cfg.clone()).unwrap();
            assert!(reopened_b.attached_wan_mesh().is_none());

            match mode {
                "compact_tenant_partitioned" => {
                    reopened_b.compact_tenant_partitioned(16_384).unwrap();
                }
                "compact" => {
                    reopened_b.compact().unwrap();
                }
                "vacuum" => {
                    reopened_b.query("VACUUM").unwrap();
                }
                "final" => {
                    reopened_b.query("OPTIMIZE TABLE spans FINAL").unwrap();
                }
                _ => unreachable!(),
            }

            assert!(
                segment_contains_span_id(&reopened_b, s.trace_id, s.span_id),
                "stopped region ({mode}): S must remain in a segment file without attached mesh"
            );
            assert!(
                reopened_b
                    .inner
                    .read()
                    .unwrap()
                    .lww_read_dedup_needed
                    .load(Ordering::Acquire),
                "stopped region ({mode}): lww_read_dedup_needed must stay on"
            );
            assert!(
                copy_dir.join("lww_unreconciled").exists(),
                "stopped region ({mode}): lww_unreconciled must remain on disk"
            );
            assert!(
                !copy_dir.join("lww_reconciled").exists(),
                "stopped region ({mode}): lww_reconciled must not exist"
            );
            assert_eq!(
                count_name(&reopened_b, "wan_target"),
                0,
                "stopped region ({mode}): S must remain hidden on SELECT"
            );

            drop(reopened_b);
            let reopened_again = TrajectDb::open(copy_cfg).unwrap();
            assert!(segment_contains_span_id(
                &reopened_again,
                s.trace_id,
                s.span_id
            ));
            assert!(copy_dir.join("lww_unreconciled").exists());
            assert!(!copy_dir.join("lww_reconciled").exists());
            assert_eq!(count_name(&reopened_again, "wan_target"), 0);
            drop(reopened_again);
            fs::remove_dir_all(&copy_dir).unwrap();
        }

        // Checkpoint-only region state (`<dir>/cluster/wan_checkpoint.twnc` without `wan_outbound`)
        // must also keep the marked row and leave `lww_unreconciled` in place.
        {
            let ckpt_dir = std::env::temp_dir().join(format!("lww-tomb-wan-ckpt-only-{suffix}"));
            copy_dir_recursive(&dir_b, &ckpt_dir);
            fs::remove_dir_all(ckpt_dir.join("cluster").join("wan_outbound")).unwrap();
            fs::write(
                ckpt_dir.join("cluster").join("wan_checkpoint.twnc"),
                b"twnc",
            )
            .unwrap();
            let reopened_b = TrajectDb::open(lww_tombstone_test_cfg(&ckpt_dir)).unwrap();
            assert!(reopened_b.attached_wan_mesh().is_none());
            reopened_b.compact_tenant_partitioned(16_384).unwrap();
            assert!(segment_contains_span_id(&reopened_b, s.trace_id, s.span_id));
            assert!(
                reopened_b
                    .inner
                    .read()
                    .unwrap()
                    .lww_read_dedup_needed
                    .load(Ordering::Acquire)
            );
            assert!(ckpt_dir.join("lww_unreconciled").exists());
            assert!(!ckpt_dir.join("lww_reconciled").exists());
            drop(reopened_b);
            fs::remove_dir_all(&ckpt_dir).unwrap();
        }

        // Control: when the store has neither an attached mesh nor WAN region files under
        // `<dir>/cluster/`, full compaction drops the late copy and clears read-time dedup.
        {
            let control_dir =
                std::env::temp_dir().join(format!("lww-tomb-wan-control-noregion-{suffix}"));
            copy_dir_recursive(&dir_b, &control_dir);
            fs::remove_dir_all(control_dir.join("cluster").join("wan_outbound")).unwrap();
            let reopened_b = TrajectDb::open(lww_tombstone_test_cfg(&control_dir)).unwrap();
            assert!(reopened_b.attached_wan_mesh().is_none());
            reopened_b.compact_tenant_partitioned(16_384).unwrap();
            assert!(
                !segment_contains_span_id(&reopened_b, s.trace_id, s.span_id),
                "non-region control must drop late copy below active delete mark"
            );
            assert!(
                !reopened_b
                    .inner
                    .read()
                    .unwrap()
                    .lww_read_dedup_needed
                    .load(Ordering::Acquire)
            );
            assert!(control_dir.join("lww_reconciled").exists());
            assert!(!control_dir.join("lww_unreconciled").exists());
            drop(reopened_b);
            fs::remove_dir_all(&control_dir).unwrap();
        }

        fs::remove_dir_all(&dir_a).unwrap();
        fs::remove_dir_all(&dir_b).unwrap();
    }

    // Negative control: with a WAN mesh attached and active marks on disk, if NO live row matches
    // a mark, full compaction must still clear lww_read_dedup_needed and write lww_reconciled.
    for mode in ["vacuum", "final"] {
        let suffix = TraceId::new_random().to_hex();
        let dir_b = std::env::temp_dir().join(format!("lww-tomb-wan-nomatch-{mode}-{suffix}"));
        let cfg_b = lww_tombstone_test_cfg(&dir_b);
        let db_b = Arc::new(TrajectDb::open(cfg_b).unwrap());
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                make_reg(),
                WanStreamConfig::new(eu.clone())
                    .with_outbound_log_dir(dir_b.join("cluster").join("wan_outbound")),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

        let s_v1 = span(510, 1, "deleted_target");
        let s_del_v2 = lww_deleted_span(510, 2, "deleted_target");
        let live_a = unversioned_span(511, "u_a", "live_a");
        let live_b = unversioned_span(512, "u_b", "live_b");
        db_b.ingest_spans(vec![s_v1, live_a]).unwrap();
        db_b.flush().unwrap();
        db_b.ingest_spans(vec![s_del_v2, live_b]).unwrap();
        db_b.flush().unwrap();
        assert!(db_b.inner.read().unwrap().has_active_lww_tombstones());
        assert!(
            db_b.inner
                .read()
                .unwrap()
                .lww_read_dedup_needed
                .load(Ordering::Acquire)
        );

        match mode {
            "vacuum" => {
                db_b.query("VACUUM").unwrap();
            }
            "final" => {
                db_b.query("OPTIMIZE TABLE spans FINAL").unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(count(&db_b), 2, "{mode}: unmatched live rows must remain");
        assert!(
            !db_b
                .inner
                .read()
                .unwrap()
                .lww_read_dedup_needed
                .load(Ordering::Acquire),
            "{mode}: WAN-attached compaction must clear lww_read_dedup_needed when no live row matched a mark"
        );
        assert!(dir_b.join("lww_reconciled").exists());
        assert!(!dir_b.join("lww_unreconciled").exists());

        db_b.detach_wan_mesh();
        drop(mesh_b);
        drop(db_b);
        fs::remove_dir_all(&dir_b).unwrap();
    }
}

#[test]
fn lww_tombstone_ignored_when_lww_read_dedup_needed_is_false() {
    for mode in ["vacuum", "compact", "final", "compact_tenant_partitioned"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-dedup-off-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = lww_tombstone_test_cfg(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let s_v1 = span(601, 1, "upgraded_visible");
        let s_del_v2 = lww_deleted_span(601, 2, "upgraded_visible");
        let other = unversioned_span(602, "u_other", "survivor");

        db.ingest_spans(vec![s_v1.clone()]).unwrap();
        db.ingest_spans_lww(vec![s_del_v2]).unwrap();
        db.query("VACUUM").unwrap();

        // Simulate a v1.13.2 store where a late copy was resent and a prior VACUUM cleared
        // `lww_read_dedup_needed` while the durable delete mark stayed on disk, making the row
        // visible to SELECT.
        db.ingest_spans(vec![s_v1.clone()]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![other]).unwrap();
        db.flush().unwrap();
        {
            let inner = db.inner.read().unwrap();
            super::clear_lww_dedup_if_fully_reconciled(&inner, true);
        }
        assert!(
            db.inner.read().unwrap().has_active_lww_tombstones(),
            "{mode}: stale active delete mark must still exist on disk"
        );
        assert!(
            !db.inner
                .read()
                .unwrap()
                .lww_read_dedup_needed
                .load(Ordering::Acquire),
            "{mode}: lww_read_dedup_needed must start false"
        );
        assert_eq!(
            count(&db),
            2,
            "{mode}: both rows must be visible before merge"
        );

        match mode {
            "vacuum" => {
                db.query("VACUUM").unwrap();
            }
            "compact" => {
                db.compact().unwrap();
            }
            "final" => {
                db.query("OPTIMIZE TABLE spans FINAL").unwrap();
            }
            "compact_tenant_partitioned" => {
                db.compact_tenant_partitioned(16_384).unwrap();
            }
            _ => unreachable!(),
        }

        assert_eq!(
            count(&db),
            2,
            "{mode}: full merge with lww_read_dedup_needed=false must leave the visible row visible"
        );
        assert_eq!(
            stored_segment_rows(&db),
            2,
            "{mode}: full merge with lww_read_dedup_needed=false must keep both rows on disk"
        );
        assert!(
            segment_contains_span_id(&db, s_v1.trace_id, s_v1.span_id),
            "{mode}: visible row must still be stored after merge"
        );
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(count(&reopened), 2);
        assert_eq!(stored_segment_rows(&reopened), 2);
        drop(reopened);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn lww_tombstone_lookup_failure_in_tenant_partitioned_keeps_rows_and_unreconciled_flag() {
    for mode in ["compact_tenant_partitioned", "final"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-tp-lookup-fail-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = lww_tombstone_test_cfg(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        seed_late_copy_after_lww_delete(&db, true, false);
        assert_eq!(count(&db), 1);

        // Ensure active marks live in on-disk `.rrun` file(s), then remove them temporarily so
        // `lookup_many` returns an I/O error during the tenant-partitioned merge pass.
        {
            let mut inner = db.inner.write().unwrap();
            inner.lww_tombstones.checkpoint(None, false).unwrap();
        }
        let tomb_dir = dir.join("lww_tombstones");
        let mut saved_runs: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        for entry in fs::read_dir(&tomb_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) == Some("rrun") {
                saved_runs.push((path.clone(), fs::read(&path).unwrap()));
                fs::remove_file(&path).unwrap();
            }
        }
        assert!(
            !saved_runs.is_empty(),
            "{mode}: expected at least one checkpointed .rrun mark file"
        );

        match mode {
            "compact_tenant_partitioned" => {
                db.compact_tenant_partitioned(16_384).unwrap();
            }
            "final" => {
                db.query("OPTIMIZE TABLE spans FINAL").unwrap();
            }
            _ => unreachable!(),
        }

        let target_tid = TraceId((101u128).to_be_bytes());
        let target_sid = SpanId(101u64.to_be_bytes());
        assert_eq!(
            stored_segment_rows(&db),
            2,
            "{mode}: late row must be retained on disk when mark lookup fails"
        );
        assert!(
            segment_contains_span_id(&db, target_tid, target_sid),
            "{mode}: marked row must stay stored when mark lookup fails"
        );
        assert!(
            dir.join("lww_unreconciled").exists(),
            "{mode}: lww_unreconciled marker must remain on disk when mark lookup fails"
        );
        assert!(
            !dir.join("lww_reconciled").exists(),
            "{mode}: lww_reconciled marker must not be written when mark lookup fails"
        );
        assert!(
            db.inner
                .read()
                .unwrap()
                .lww_read_dedup_needed
                .load(Ordering::Acquire),
            "{mode}: lww_read_dedup_needed must stay true when mark lookup fails"
        );

        // Restore the `.rrun` file(s) so SELECT and reopen can read the active mark again.
        for (path, bytes) in saved_runs {
            fs::write(path, bytes).unwrap();
        }
        assert_eq!(count(&db), 1);
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(count(&reopened), 1);
        assert!(dir.join("lww_unreconciled").exists());
        drop(reopened);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn lww_tombstone_multi_batch_lookup_reconciles_across_batch_boundary() {
    const TOTAL_KEYS: u64 = 9_000;
    const HALF_KEYS: u64 = 4_500;
    // Keys spanning batch 1 (1..=8_192) and batch 2 (8_193..=9_000), including exact boundary.
    const MARKED_DROP_IDS: &[u64] = &[1, 4_000, 8_192, 8_193, 8_500, 9_000];
    const BATCH2_V3_SURVIVOR_ID: u64 = 8_600;

    for mode in ["vacuum", "compact_tenant_partitioned"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-multibatch-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        let mut cfg = lww_tombstone_test_cfg(&dir);
        cfg.span_memtable_flush_rows = 16_384;
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let make_row = |id: u64| {
            let ver = if id == BATCH2_V3_SURVIVOR_ID { 3 } else { 1 };
            let name = match id {
                1 => "mark_b1_first",
                8_192 => "mark_b1_last",
                8_193 => "mark_b2_first",
                9_000 => "mark_b2_last",
                BATCH2_V3_SURVIVOR_ID => "batch2_survivor_v3",
                _ => "live_row",
            };
            span(id, ver, name)
        };

        let seg1: Vec<Span> = (1..=HALF_KEYS).map(make_row).collect();
        let seg2: Vec<Span> = ((HALF_KEYS + 1)..=TOTAL_KEYS).map(make_row).collect();
        {
            let mut inner = db.inner.write().unwrap();
            let lsn = inner.wal.last_lsn().saturating_add(1);
            inner.columnar.flush_spans(&seg1, lsn, lsn).unwrap();
            inner.columnar.flush_spans(&seg2, lsn + 1, lsn + 1).unwrap();
            for &id in MARKED_DROP_IDS {
                let k = span(id, 2, "del").lww_key();
                inner
                    .lww_tombstones
                    .record_tombstone(&k, 2, lsn + 2, None)
                    .unwrap();
            }
            let surv_key = span(BATCH2_V3_SURVIVOR_ID, 2, "del").lww_key();
            inner
                .lww_tombstones
                .record_tombstone(&surv_key, 2, lsn + 2, None)
                .unwrap();
            inner.lww_tombstones.checkpoint(None, false).unwrap();
            super::set_lww_dedup_needed_durable(&inner);
        }

        let expected_live = (TOTAL_KEYS as usize) - MARKED_DROP_IDS.len();
        assert_eq!(stored_segment_rows(&db), TOTAL_KEYS as usize);
        assert_eq!(count(&db), expected_live as i64);

        match mode {
            "vacuum" => {
                db.query("VACUUM").unwrap();
            }
            "compact_tenant_partitioned" => {
                db.compact_tenant_partitioned(16_384).unwrap();
            }
            _ => unreachable!(),
        }

        assert_eq!(
            count(&db),
            expected_live as i64,
            "{mode}: visible count must exclude all marked rows across both 8,192-key batches"
        );
        assert_eq!(
            stored_segment_rows(&db),
            expected_live,
            "{mode}: stored rows must drop all marked rows across both 8,192-key batches"
        );
        for &id in MARKED_DROP_IDS {
            assert!(
                !segment_contains_span_id(
                    &db,
                    TraceId((id as u128).to_be_bytes()),
                    SpanId(id.to_be_bytes()),
                ),
                "{mode}: marked key id={id} must be dropped from storage"
            );
        }
        assert!(
            segment_contains_span_id(
                &db,
                TraceId((BATCH2_V3_SURVIVOR_ID as u128).to_be_bytes()),
                SpanId(BATCH2_V3_SURVIVOR_ID.to_be_bytes()),
            ),
            "{mode}: batch-2 live v3 row above v2 mark must survive"
        );
        assert!(dir.join("lww_reconciled").exists());
        assert!(!dir.join("lww_unreconciled").exists());
        assert!(
            !db.inner
                .read()
                .unwrap()
                .lww_read_dedup_needed
                .load(Ordering::Acquire)
        );
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(count(&reopened), expected_live as i64);
        assert_eq!(stored_segment_rows(&reopened), expected_live);
        drop(reopened);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn pin_export_snapshot_after_paused_merge_joins_to_one_new_row() {
    for apply_level in [1u32, 2, 3] {
        let dir = std::env::temp_dir().join(format!(
            "pin-export-merge-joined-l{apply_level}-{}",
            TraceId::new_random().to_hex()
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        cfg.auto_tenant_compaction.enabled = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.note_raft_apply_level(0, apply_level).unwrap();

        let tid = TraceId([0x71; 16]);
        let sid = SpanId([0x72; 8]);
        let other_sid = SpanId([0x73; 8]);
        let make_row = |span_id: SpanId, name: &str| Span {
            trace_id: tid,
            span_id,
            name: name.into(),
            start_ns: 1_760_000_000_000_000_000,
            end_ns: 1_760_000_001_000_000_000,
            ..Span::default()
        };

        // Flush `old` and another span as two separate segment files.
        db.ingest_spans(vec![make_row(sid, "old")]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![make_row(other_sid, "other")]).unwrap();
        db.flush().unwrap();

        // Pause a hot merge, flush `new` concurrently, then let the merge finish.
        let (entered, release) = hook(&db, "merge");
        let worker_db = db.clone();
        let worker = std::thread::spawn(move || {
            let res = worker_db.query("OPTIMIZE TABLE spans").unwrap();
            assert!(res.rows[0][2].as_i64().unwrap() > 0);
        });
        entered.recv_timeout(Duration::from_secs(10)).unwrap();

        db.ingest_spans(vec![make_row(sid, "new")]).unwrap();
        db.flush().unwrap();

        release.send(()).unwrap();
        worker.join().unwrap();

        // Verify catalog order holds the concurrently flushed segment before the older merged one.
        {
            let inner = db.inner.read().unwrap();
            let seg_ids: Vec<u64> = inner
                .columnar
                .segments
                .iter()
                .map(|s| s.zonemap.segment_id)
                .collect();
            assert_eq!(
                seg_ids.len(),
                2,
                "expected 2 segments after merge + concurrent flush"
            );
            assert!(
                seg_ids[0] > seg_ids[1],
                "catalog order must place concurrently flushed segment before merged segment: {seg_ids:?}"
            );
        }

        let total = db.pin_export_snapshot("paused-merge-export").unwrap();
        assert_eq!(total, 3);
        let mut exported = Vec::new();
        let stats = db
            .export_pinned_spans_joined(
                "paused-merge-export",
                None,
                None,
                apply_level,
                || false,
                |ev| {
                    if let crate::engine::JoinedSpanEvent::Batch(b) = ev {
                        exported.extend(b);
                    }
                    Ok(())
                },
            )
            .unwrap();
        db.release_export_snapshot("paused-merge-export");

        assert_eq!(stats.rows_read, 3);
        assert_eq!(stats.partition_rows_in, 2);
        assert_eq!(stats.partition_rows_out, 2);
        assert!(!stats.stopped);
        assert_eq!(
            exported.len(),
            2,
            "l{apply_level}: joined export must emit one row for sid plus other_sid"
        );
        let sid_rows: Vec<&Span> = exported.iter().filter(|s| s.span_id == sid).collect();
        assert_eq!(sid_rows.len(), 1, "l{apply_level}: sid must be emitted once");
        assert_eq!(sid_rows[0].name, "new", "l{apply_level}: sid winner must be `new`");

        let tid_hex = tid.to_hex();
        let sid_hex = sid.to_hex();
        let query_name = |target: &TrajectDb| -> String {
            let rows = target
                .query(&format!(
                    "SELECT name FROM spans WHERE trace_id = '{tid_hex}' AND span_id = '{sid_hex}'"
                ))
                .unwrap()
                .rows;
            assert_eq!(rows.len(), 1);
            rows[0][0].as_str().unwrap().to_string()
        };

        let dir_target = std::env::temp_dir().join(format!(
            "pin-export-merge-joined-target-l{apply_level}-{}",
            TraceId::new_random().to_hex()
        ));
        {
            let target = TrajectDb::open(DbConfig::new(&dir_target)).unwrap();
            let _l1 = crate::cluster::apply_level::ApplyLevelScope::enter(1);
            target
                .import_stored_spans_for_snapshot(exported, false, apply_level)
                .unwrap();
            assert_eq!(
                query_name(&target),
                "new",
                "live l{apply_level}: imported row must be `new`"
            );
        }
        {
            let reopened = TrajectDb::open(DbConfig::new(&dir_target)).unwrap();
            assert_eq!(
                query_name(&reopened),
                "new",
                "reopen l{apply_level}: imported row must remain `new`"
            );
        }

        drop(db);
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(dir_target);
    }
}


fn tape_1h_no_expiry_retention_policy() -> crate::storage::tiering::RetentionPolicy {
    crate::storage::tiering::RetentionPolicy {
        policy_id: "tape_1h_no_expiry".into(),
        warm_after_secs: None,
        cold_after_secs: None,
        tape_after_secs: Some(3600),
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        created_ns: 0,
        rules: Vec::new(),
    }
}

fn list_tapes_dir_entries(tapes_dir: &Path) -> Vec<String> {
    if !tapes_dir.exists() {
        return Vec::new();
    }
    let mut names: Vec<String> = fs::read_dir(tapes_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn moved_tape_from_query_result(res: &QueryResult) -> i64 {
    let idx = res
        .columns
        .iter()
        .position(|c| c == "moved_tape")
        .expect("APPLY RETENTION result must have moved_tape column");
    res.rows[0][idx]
        .as_i64()
        .expect("moved_tape must be integer")
}

fn setup_two_old_segments_for_unrecorded_tape_test(
    label: &str,
) -> (PathBuf, TrajectDb, Span, Span, u64) {
    let dir = std::env::temp_dir().join(format!(
        "unrecorded_tape_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_retention_policy(tape_1h_no_expiry_retention_policy())
        .unwrap();

    let two_hours_ago_ns = now_unix_nanos().saturating_sub(2 * 3600 * 1_000_000_000);
    let s1 = make_tape_test_span(&format!("{label}_s1"), two_hours_ago_ns);
    let s2 = make_tape_test_span(&format!("{label}_s2"), two_hours_ago_ns + 1_000);
    db.ingest_span(s1.clone()).unwrap();
    db.flush().unwrap();
    db.ingest_span(s2.clone()).unwrap();
    db.flush().unwrap();

    let sid2 = {
        let inner = db.inner.read().unwrap();
        assert_eq!(inner.columnar.segments.len(), 2, "expected two segments");
        inner.columnar.segments[1].zonemap.segment_id
    };
    (dir, db, s1, s2, sid2)
}

#[test]
fn apply_retention_failed_digest_removes_unrecorded_tape_and_succeeds_after_clear() {
    let (dir, db, s1, s2, sid2) =
        setup_two_old_segments_for_unrecorded_tape_test("direct");
    let digest_blocker = dir.join(format!("tape_{sid2}.digest"));
    fs::create_dir(&digest_blocker).unwrap();

    for attempt in 1..=3 {
        let res = db.query("APPLY RETENTION");
        assert!(res.is_err(), "attempt {attempt} must fail at digest blocker");
        assert!(
            list_tapes_dir_entries(&dir.join("tapes")).is_empty(),
            "attempt {attempt} must leave tapes/ empty, found {:?}",
            list_tapes_dir_entries(&dir.join("tapes"))
        );
    }

    fs::remove_dir(&digest_blocker).unwrap();
    let res = db
        .query("APPLY RETENTION")
        .expect("APPLY RETENTION must succeed once digest blocker is removed");
    assert_eq!(moved_tape_from_query_result(&res), 2);

    let tapes = list_tapes_dir_entries(&dir.join("tapes"));
    assert_eq!(tapes.len(), 1, "expected exactly one tape, got {tapes:?}");
    assert_eq!(
        db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0)
    );
    db.restore_from_tape(dir.join("tapes").join(&tapes[0])).unwrap();
    assert_eq!(
        db.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text,
        s1.output_text
    );
    assert_eq!(
        db.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text,
        s2.output_text
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_retention_replicated_migration_and_unstamped_entry_remove_unrecorded_tape() {
    // 1. Single-server migration path (`query_in_session_replicated_apply`, where
    //    `is_in_replicated_apply_scope()` is true but no stamped compaction cutoff is set).
    {
        let (dir, db, s1, s2, sid2) =
            setup_two_old_segments_for_unrecorded_tape_test("replicated_apply");
        let digest_blocker = dir.join(format!("tape_{sid2}.digest"));
        fs::create_dir(&digest_blocker).unwrap();

        for attempt in 1..=3 {
            let sess = format!("unrecorded_mig_fail_{attempt}");
            let res = db.query_in_session_replicated_apply("APPLY RETENTION", None, &sess);
            assert!(
                res.is_err(),
                "migration attempt {attempt} must fail at digest blocker"
            );
            assert!(
                list_tapes_dir_entries(&dir.join("tapes")).is_empty(),
                "migration attempt {attempt} must leave tapes/ empty, found {:?}",
                list_tapes_dir_entries(&dir.join("tapes"))
            );
        }

        fs::remove_dir(&digest_blocker).unwrap();
        let res = db
            .query_in_session_replicated_apply("APPLY RETENTION", None, "unrecorded_mig_ok")
            .expect("migration APPLY RETENTION must succeed once digest blocker is removed");
        assert_eq!(moved_tape_from_query_result(&res), 2);
        let tapes = list_tapes_dir_entries(&dir.join("tapes"));
        assert_eq!(tapes.len(), 1, "expected exactly one tape, got {tapes:?}");
        db.restore_from_tape(dir.join("tapes").join(&tapes[0])).unwrap();
        assert_eq!(
            db.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text,
            s1.output_text
        );
        assert_eq!(
            db.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text,
            s2.output_text
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    // 2. Unstamped Multi-Raft compaction entry (`with_raft_apply_compaction_entry_for_test`
    //    with `stamped = false`).
    {
        let (dir, db, s1, s2, sid2) =
            setup_two_old_segments_for_unrecorded_tape_test("unstamped_raft");
        let digest_blocker = dir.join(format!("tape_{sid2}.digest"));
        fs::create_dir(&digest_blocker).unwrap();

        for attempt in 1..=3 {
            let floor_ns = now_unix_nanos();
            let res = crate::cluster::multi_raft::with_raft_apply_compaction_entry_for_test(
                0,
                40 + attempt as u64,
                floor_ns,
                false,
                || db.query("APPLY RETENTION"),
            );
            assert!(
                res.is_err(),
                "unstamped raft attempt {attempt} must fail at digest blocker"
            );
            assert!(
                list_tapes_dir_entries(&dir.join("tapes")).is_empty(),
                "unstamped raft attempt {attempt} must leave tapes/ empty, found {:?}",
                list_tapes_dir_entries(&dir.join("tapes"))
            );
        }

        fs::remove_dir(&digest_blocker).unwrap();
        let floor_ns = now_unix_nanos();
        let res = crate::cluster::multi_raft::with_raft_apply_compaction_entry_for_test(
            0,
            44,
            floor_ns,
            false,
            || db.query("APPLY RETENTION"),
        )
        .expect("unstamped raft APPLY RETENTION must succeed once digest blocker is removed");
        assert_eq!(moved_tape_from_query_result(&res), 2);
        let tapes = list_tapes_dir_entries(&dir.join("tapes"));
        assert_eq!(tapes.len(), 1, "expected exactly one tape, got {tapes:?}");
        db.restore_from_tape(dir.join("tapes").join(&tapes[0])).unwrap();
        assert_eq!(
            db.get_trace_spans_hydrated(&s1.trace_id).unwrap()[0].output_text,
            s1.output_text
        );
        assert_eq!(
            db.get_trace_spans_hydrated(&s2.trace_id).unwrap()[0].output_text,
            s2.output_text
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn apply_retention_tier_manifest_save_failure_keeps_recorded_tape() {
    let (dir, db, _s1, _s2, _sid2) =
        setup_two_old_segments_for_unrecorded_tape_test("manifest_save_fail");
    let manifest_tmp_blocker = dir.join("TIER_MANIFEST.json.tmp");
    fs::create_dir(&manifest_tmp_blocker).unwrap();

    let res = db.query("APPLY RETENTION");
    assert!(
        res.is_err(),
        "APPLY RETENTION must fail when TIER_MANIFEST.json.tmp is a directory"
    );
    let tapes = list_tapes_dir_entries(&dir.join("tapes"));
    assert_eq!(
        tapes.len(),
        1,
        "tape must stay once offloads are installed even if TIER_MANIFEST.json save fails: {tapes:?}"
    );
    assert!(
        tapes[0].starts_with("retention_") && tapes[0].ends_with(".ttape"),
        "unexpected tape filename: {:?}",
        tapes[0]
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}


fn restore_running_query_config(dir: &std::path::Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.copy_allowed_dir = Some(dir.to_path_buf());
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.enable_query_cache = false;
    cfg
}

fn ingest_named_spans(db: &TrajectDb, names: &[&str], base_id: u64) {
    for (idx, name) in names.iter().enumerate() {
        db.ingest_span(span(base_id + idx as u64, 1, name)).unwrap();
    }
    db.flush().unwrap();
}

#[test]
fn restore_from_tape_during_running_query_case1_offload_and_restore() {
    for delete_after_restore in [false, true] {
        let dir = std::env::temp_dir().join(format!(
            "tdb_restore_running_query_c1_{delete_after_restore}_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tape1 = dir.join("1.ttape");

        let db = TrajectDb::open(restore_running_query_config(&dir)).unwrap();
        ingest_named_spans(&db, &["a", "b", "c"], 1);
        assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 1);

        let query_hold = db.inner.read().unwrap().columnar.segments.clone();
        db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", sql_path(&tape1)))
            .unwrap();
        assert_eq!(count(&db), 0);

        db.query(&format!("RESTORE FROM TAPE '{}'", sql_path(&tape1)))
            .unwrap();
        assert_eq!(count(&db), 3);

        if delete_after_restore {
            db.query("DELETE FROM spans WHERE name = 'b'").unwrap();
            assert_eq!(count(&db), 2);
        }

        drop(query_hold);
        let expected = if delete_after_restore { 2 } else { 3 };
        assert_eq!(count(&db), expected);
        drop(db);

        let reopened = TrajectDb::open(restore_running_query_config(&dir)).unwrap();
        assert_eq!(count(&reopened), expected);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn restore_from_tape_during_running_query_case2_delete_offload_restore_earlier_tape() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_restore_running_query_c2_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let tape1 = dir.join("1.ttape");
    let tape2 = dir.join("2.ttape");

    let db = TrajectDb::open(restore_running_query_config(&dir)).unwrap();
    ingest_named_spans(&db, &["a", "b", "c"], 1);
    assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 1);

    db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape1)))
        .unwrap();
    let query_hold = db.inner.read().unwrap().columnar.segments.clone();
    db.query("DELETE FROM spans WHERE name = 'b'").unwrap();
    assert_eq!(count(&db), 2);

    db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", sql_path(&tape2)))
        .unwrap();
    assert_eq!(count(&db), 0);

    db.query(&format!("RESTORE FROM TAPE '{}'", sql_path(&tape1)))
        .unwrap();
    assert_eq!(count(&db), 3, "count must be 3 while running query still holds old handle");

    drop(query_hold);
    assert_eq!(count(&db), 3, "count must remain 3 after running query ends");
    drop(db);

    let reopened = TrajectDb::open(restore_running_query_config(&dir)).unwrap();
    assert_eq!(count(&reopened), 3, "count must remain 3 after reopening");
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn restore_from_tape_during_running_query_case2_resend_b_after_offload() {
    let plain = |id: u64, name: &str| {
        let mut s = span(id, 1, name);
        s.attributes.remove("_version");
        s
    };
    let dir = std::env::temp_dir().join(format!(
        "tdb_restore_running_query_c2_resend_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let tape1 = dir.join("1.ttape");
    let tape2 = dir.join("2.ttape");

    let db = TrajectDb::open(restore_running_query_config(&dir)).unwrap();
    db.ingest_span(plain(1, "a")).unwrap();
    db.ingest_span(plain(2, "b")).unwrap();
    db.ingest_span(plain(3, "c")).unwrap();
    db.flush().unwrap();
    assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 1);

    db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape1)))
        .unwrap();
    let query_hold = db.inner.read().unwrap().columnar.segments.clone();
    db.query("DELETE FROM spans WHERE name = 'b'").unwrap();
    assert_eq!(count(&db), 2);

    db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", sql_path(&tape2)))
        .unwrap();
    assert_eq!(count(&db), 0);

    // Resend `b` with the exact same trace_id and span_id after OFFLOAD.
    db.ingest_span(plain(2, "b")).unwrap();
    assert_eq!(count(&db), 1);
    assert!(!db.inner.read().unwrap().lww_read_dedup_needed.load(Ordering::Acquire));

    db.query(&format!("RESTORE FROM TAPE '{}'", sql_path(&tape1)))
        .unwrap();
    assert_eq!(
        count(&db),
        3,
        "count must be 3 (deduplicated) while running query still holds old handle"
    );

    drop(query_hold);
    assert_eq!(count(&db), 3, "count must remain 3 after running query ends");
    drop(db);

    let reopened = TrajectDb::open(restore_running_query_config(&dir)).unwrap();
    assert_eq!(count(&reopened), 3, "count must remain 3 after reopening");
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Waiting erasures on object-store-primary mount (Tests 2 through 10)
// ============================================================================

fn waiting_erasure_base_hour_ns() -> u64 {
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    let now = crate::model::ids::now_unix_nanos();
    ((now.saturating_sub(2 * hour_ns)) / hour_ns) * hour_ns + 1_000_000
}

fn waiting_erasure_span(
    seed: u64,
    user_id: &str,
    name: &str,
    start_ns: u64,
    trace_id_override: Option<TraceId>,
) -> Span {
    let mut s = make_aged_span(seed, name, start_ns);
    s.user_id = user_id.to_string();
    if let Some(tid) = trace_id_override {
        s.trace_id = tid;
    }
    s
}

fn waiting_erasure_primary_cfg(
    data_dir: &Path,
    store: Arc<dyn ObjectStore>,
    prefix: &str,
    node_id: &str,
    key_ring: Option<KeyRing>,
) -> DbConfig {
    let mut cfg = DbConfig::new(data_dir);
    cfg.cold_store = Some(store);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = node_id.to_string();
    cfg.key_ring = key_ring;
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.enable_query_cache = false;
    cfg.manifest_poll_interval_ms = 60_000;
    cfg
}

fn waiting_erasure_detached_cfg(data_dir: &Path, node_id: &str, key_ring: Option<KeyRing>) -> DbConfig {
    let mut cfg = DbConfig::new(data_dir);
    cfg.node_id = node_id.to_string();
    cfg.key_ring = key_ring;
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.enable_query_cache = false;
    cfg
}

fn waiting_erasure_reader_cfg(
    reader_dir: &Path,
    store: Arc<dyn ObjectStore>,
    prefix: &str,
    key_ring: Option<KeyRing>,
) -> DbConfig {
    let mut cfg = DbConfig::new(reader_dir);
    cfg.cold_store = Some(store);
    cfg.read_only = true;
    cfg.object_store_primary = false;
    cfg.object_store_prefix = prefix.to_string();
    cfg.key_ring = key_ring;
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.enable_query_cache = false;
    cfg.manifest_poll_interval_ms = 60_000;
    cfg
}

fn waiting_erasure_query_rows(db: &TrajectDb) -> Vec<(String, String)> {
    let res = db
        .query("SELECT user_id, name FROM spans ORDER BY name")
        .unwrap();
    res.rows
        .iter()
        .map(|r| {
            (
                r[0].as_str().unwrap().to_string(),
                r[1].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn expected_right_rows() -> Vec<(String, String)> {
    vec![
        ("u1".to_string(), "u1_post".to_string()),
        ("u2".to_string(), "u2_1".to_string()),
        ("u2".to_string(), "u2_2".to_string()),
        ("u2".to_string(), "u2_3".to_string()),
        ("u2".to_string(), "u2_4".to_string()),
        ("u2".to_string(), "u2_5".to_string()),
        ("u3".to_string(), "u3_1".to_string()),
    ]
}

#[allow(clippy::too_many_arguments)]
fn assert_right_rows_everywhere(
    label: &str,
    data_dir: &Path,
    reader_dir: &Path,
    store: Arc<dyn ObjectStore>,
    prefix: &str,
    node_id: &str,
    key_ring: Option<KeyRing>,
    expected: &[(String, String)],
    expected_bucket_before_flush: &[(String, String)],
) {
    let note_path = data_dir.join("segments").join("deferred_gdpr_purges.ledger");
    let cfg = waiting_erasure_primary_cfg(data_dir, Arc::clone(&store), prefix, node_id, key_ring.clone());
    let db = TrajectDb::open(cfg.clone())
        .unwrap_or_else(|e| panic!("{label}: primary open failed: {e}"));
    assert!(
        !note_path.exists(),
        "{label}: deferred_gdpr_purges.ledger must be removed after open"
    );
    assert_eq!(
        waiting_erasure_query_rows(&db),
        expected,
        "{label}: writer rows mismatch on first start"
    );

    // Reader before flush must never see any erased rows.
    let rdir1 = reader_dir.join("before_flush");
    let r1 = TrajectDb::open(waiting_erasure_reader_cfg(
        &rdir1,
        Arc::clone(&store),
        prefix,
        key_ring.clone(),
    ))
    .unwrap_or_else(|e| panic!("{label}: reader before flush failed: {e}"));
    assert_eq!(
        waiting_erasure_query_rows(&r1),
        expected_bucket_before_flush,
        "{label}: reader before flush rows mismatch"
    );
    drop(r1);

    // Second start before flush keeps the exact same rows and note stays gone.
    drop(db);
    let db2 = TrajectDb::open(cfg.clone())
        .unwrap_or_else(|e| panic!("{label}: second start failed: {e}"));
    assert!(!note_path.exists(), "{label}: note must stay gone on second start");
    assert_eq!(
        waiting_erasure_query_rows(&db2),
        expected,
        "{label}: writer rows mismatch on second start"
    );

    // Flush publishes local post-purge rows so a reader sees all expected rows too.
    db2.flush()
        .unwrap_or_else(|e| panic!("{label}: post-open flush failed: {e}"));
    let rdir2 = reader_dir.join("after_flush");
    let r2 = TrajectDb::open(waiting_erasure_reader_cfg(
        &rdir2,
        Arc::clone(&store),
        prefix,
        key_ring.clone(),
    ))
    .unwrap_or_else(|e| panic!("{label}: reader after flush failed: {e}"));
    assert_eq!(
        waiting_erasure_query_rows(&r2),
        expected,
        "{label}: reader after flush rows mismatch"
    );
    drop(r2);
    drop(db2);

    // Final restart after flush confirms exact rows and note gone.
    let db3 = TrajectDb::open(cfg)
        .unwrap_or_else(|e| panic!("{label}: third start after flush failed: {e}"));
    assert!(!note_path.exists());
    assert_eq!(waiting_erasure_query_rows(&db3), expected);
    drop(db3);
}

struct SetupSState {
    root: PathBuf,
    data_dir: PathBuf,
    reader_dir: PathBuf,
    raw_store: Arc<dyn ObjectStore>,
    prefix: String,
    node_id: String,
    key_ring: Option<KeyRing>,
    old_k_key: String,
    k2_key: String,
}

fn build_setup_s(
    tag: &str,
    delete_old_k: bool,
    use_purge_trace: bool,
    key_ring: Option<KeyRing>,
    saved_apply_level: Option<u32>,
) -> SetupSState {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::fst_index::tidx_key_for_segment_key;
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "we-s-{tag}-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    let reader_dir = root.join("reader");
    fs::create_dir_all(&store_dir).unwrap();
    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let fail_reads = Arc::new(AtomicBool::new(false));
    let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
        inner: Arc::clone(&raw_store),
        fail_reads: Arc::clone(&fail_reads),
        fail_writes: Arc::new(AtomicBool::new(false)),
    });
    let prefix = "p".to_string();
    let node_id = "n1".to_string();
    let base_start = waiting_erasure_base_hour_ns();
    let trace_u1 = TraceId(11_111u128.to_be_bytes());
    let trace_u2 = TraceId(22_222u128.to_be_bytes());

    let mut spans = Vec::with_capacity(10);
    for i in 1u64..=5 {
        spans.push(waiting_erasure_span(
            i,
            "u1",
            &format!("u1_{i}"),
            base_start + i * 1_000,
            use_purge_trace.then_some(trace_u1),
        ));
    }
    for i in 1u64..=5 {
        spans.push(waiting_erasure_span(
            100 + i,
            "u2",
            &format!("u2_{i}"),
            base_start + (100 + i) * 1_000,
            use_purge_trace.then_some(trace_u2),
        ));
    }

    let entry_k = {
        let cfg = waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&faulty_store),
            &prefix,
            &node_id,
            key_ring.clone(),
        );
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();

        let catalog =
            ManifestCatalog::new(Arc::clone(&raw_store), &prefix).with_key_ring(key_ring.clone());
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(raw_store.as_ref())
            .unwrap();
        assert_eq!(segs.len(), 1);
        let entry_k = segs[0].clone();

        fail_reads.store(true, Ordering::Release);
        if use_purge_trace {
            assert!(
                db.purge_trace(&trace_u1).is_err(),
                "{tag}: purge_trace must fail when cold reads fail"
            );
        } else {
            assert!(
                db.delete_user_data("u1").is_err(),
                "{tag}: delete_user_data must fail when cold reads fail"
            );
        }
        entry_k
    };

    // Open without bucket: WAL replay saves the waiting erasure note; ingest u1_post & u3_1 and flush.
    {
        let dcfg = waiting_erasure_detached_cfg(&data_dir, &node_id, key_ring.clone());
        let detached = TrajectDb::open(dcfg).unwrap();
        assert!(
            data_dir
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists(),
            "{tag}: detached open must persist deferred_gdpr_purges.ledger"
        );
        let post_spans = vec![
            waiting_erasure_span(
                501,
                "u1",
                "u1_post",
                base_start + 500_000,
                use_purge_trace.then_some(TraceId(33_333u128.to_be_bytes())),
            ),
            waiting_erasure_span(
                502,
                "u3",
                "u3_1",
                base_start + 501_000,
                use_purge_trace.then_some(TraceId(44_444u128.to_be_bytes())),
            ),
        ];
        detached.ingest_spans(post_spans).unwrap();
        detached.flush().unwrap();
        drop(detached);
    }

    if let Some(level) = saved_apply_level {
        let content = crate::cluster::apply_level::encode_apply_level_state(level);
        fs::write(data_dir.join(RAFT_APPLY_LEVEL_STATE_FILE), &content).unwrap();
        let shard_dir = data_dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&shard_dir).unwrap();
        fs::write(
            shard_dir.join(crate::cluster::apply_level::APPLY_LEVEL_STATE_FILE),
            &content,
        )
        .unwrap();
    }

    // Replace K by its copy K2 in the bucket manifest.
    fail_reads.store(false, Ordering::Release);
    let catalog =
        ManifestCatalog::new(Arc::clone(&raw_store), &prefix).with_key_ring(key_ring.clone());
    let mut entry_k2 = entry_k.clone();
    entry_k2.object_key = format!("{prefix}/segments/seg_{:08}_k2.tseg", entry_k.segment_id);
    let raw_k = raw_store.get(&entry_k.object_key).unwrap();
    raw_store.put(&entry_k2.object_key, &raw_k).unwrap();
    let old_tidx = tidx_key_for_segment_key(&entry_k.object_key);
    if raw_store.exists(&old_tidx).unwrap() {
        let tidx_bytes = raw_store.get(&old_tidx).unwrap();
        let new_tidx = tidx_key_for_segment_key(&entry_k2.object_key);
        raw_store.put(&new_tidx, &tidx_bytes).unwrap();
    }
    catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&entry_k.object_key),
            std::slice::from_ref(&entry_k2),
            0,
            16,
        )
        .unwrap();

    if delete_old_k {
        let _ = raw_store.delete(&entry_k.object_key);
        let _ = raw_store.delete(&old_tidx);
        assert!(!raw_store.exists(&entry_k.object_key).unwrap());
    } else {
        assert!(raw_store.exists(&entry_k.object_key).unwrap());
    }

    SetupSState {
        root,
        data_dir,
        reader_dir,
        raw_store,
        prefix,
        node_id,
        key_ring,
        old_k_key: entry_k.object_key,
        k2_key: entry_k2.object_key,
    }
}

#[test]
fn waiting_erasure_cleans_list() {
    use crate::storage::fst_index::tidx_key_for_segment_key;

    let kr = KeyRing::new(1, [0x42; 32]);
    let expected = expected_right_rows();
    let expected_bucket: Vec<(String, String)> = (1..=5)
        .map(|i| ("u2".to_string(), format!("u2_{i}")))
        .collect();

    let cases = [
        ("k_deleted", true, false, None, None),
        ("k_kept", false, false, None, None),
        ("purge_trace", false, true, None, None),
        ("encrypted", false, false, Some(kr), None),
        ("level_1", false, false, None, Some(1)),
        ("level_2", false, false, None, Some(2)),
    ];

    for (label, delete_old_k, use_purge_trace, key_ring, saved_level) in cases {
        let st = build_setup_s(label, delete_old_k, use_purge_trace, key_ring, saved_level);
        if st.key_ring.is_some() {
            let ledger_bytes =
                fs::read(st.data_dir.join("segments").join("deferred_gdpr_purges.ledger"))
                    .unwrap();
            assert!(
                crate::crypto::aead::is_aead_envelope(&ledger_bytes),
                "{label}: deferred ledger must be AEAD-encrypted"
            );
        }
        assert_right_rows_everywhere(
            label,
            &st.data_dir,
            &st.reader_dir,
            Arc::clone(&st.raw_store),
            &st.prefix,
            &st.node_id,
            st.key_ring.clone(),
            &expected,
            &expected_bucket,
        );
        // Both the replaced copy K2 and any kept retired K (with `.tidx`) must be deleted.
        assert!(
            !st.raw_store.exists(&st.k2_key).unwrap(),
            "{label}: old K2 must be deleted after commit"
        );
        assert!(
            !st.raw_store.exists(&st.old_k_key).unwrap(),
            "{label}: retired old K dropped by reconcile must be deleted before removing the note"
        );
        assert!(
            !st.raw_store
                .exists(&tidx_key_for_segment_key(&st.old_k_key))
                .unwrap(),
            "{label}: retired old K .tidx must be deleted"
        );
        let _ = fs::remove_dir_all(&st.root);
    }
}

struct SetupDState {
    root: PathBuf,
    data_dir: PathBuf,
    store_dir: PathBuf,
    reader_dir: PathBuf,
    raw_store: Arc<dyn ObjectStore>,
    prefix: String,
    node_id: String,
    d_key: String,
    old_k_key: String,
    k2_key: String,
}

fn build_setup_d(tag: &str, k_has_u1: bool, delete_old_k: bool) -> SetupDState {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::fst_index::tidx_key_for_segment_key;
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "we-d-{tag}-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    let reader_dir = root.join("reader");
    fs::create_dir_all(&store_dir).unwrap();
    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let fail_reads = Arc::new(AtomicBool::new(false));
    let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
        inner: Arc::clone(&raw_store),
        fail_reads: Arc::clone(&fail_reads),
        fail_writes: Arc::new(AtomicBool::new(false)),
    });
    let prefix = "p".to_string();
    let node_id = "n1".to_string();
    let base_start = waiting_erasure_base_hour_ns();
    let d_key = format!("cold/{node_id}/segments/seg_00000001.tseg");

    // 1. Run with `--object-store` only (without `--object-store-primary`) and offload file D
    //    holding rows of u1 and u2 to `cold/n1/segments/...`.
    {
        let mut cfg = waiting_erasure_detached_cfg(&data_dir, &node_id, None);
        cfg.cold_store = Some(Arc::clone(&raw_store));
        let db = TrajectDb::open(cfg).unwrap();
        let d_spans = vec![
            waiting_erasure_span(1, "u1", "d_u1_1", base_start + 1_000, None),
            waiting_erasure_span(2, "u1", "d_u1_2", base_start + 2_000, None),
            waiting_erasure_span(101, "u2", "d_u2_1", base_start + 101_000, None),
            waiting_erasure_span(102, "u2", "d_u2_2", base_start + 102_000, None),
        ];
        db.ingest_spans(d_spans).unwrap();
        db.flush().unwrap();
        {
            let mut inner = db.inner.write().unwrap();
            assert_eq!(inner.columnar.segments.len(), 1);
            let seg_id = inner.columnar.segments[0].zonemap.segment_id;
            let local_path = inner.columnar.segments[0].path.clone();
            let raw_seg = fs::read(&local_path).unwrap();
            raw_store.put(&d_key, &raw_seg).unwrap();
            let tidx_local = inner.columnar.segments[0].tidx_path();
            if tidx_local.exists() {
                raw_store
                    .put(&tidx_key_for_segment_key(&d_key), &fs::read(&tidx_local).unwrap())
                    .unwrap();
            }
            assert!(
                inner
                    .columnar
                    .mark_segment_cold(seg_id, d_key.clone(), Arc::clone(&raw_store))
                    .unwrap()
            );
        }
        drop(db);
    }

    // 2. Run as primary under prefix `P` (publishing K) while local MANIFEST still names D,
    //    then make the bucket unreadable and run `DELETE USER u1`.
    let entry_k = {
        let cfg = waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&faulty_store),
            &prefix,
            &node_id,
            None,
        );
        let db = TrajectDb::open(cfg).unwrap();
        let mut k_spans = Vec::new();
        if k_has_u1 {
            k_spans.push(waiting_erasure_span(11, "u1", "k_u1_1", base_start + 11_000, None));
            k_spans.push(waiting_erasure_span(12, "u1", "k_u1_2", base_start + 12_000, None));
        }
        k_spans.push(waiting_erasure_span(111, "u2", "k_u2_1", base_start + 111_000, None));
        k_spans.push(waiting_erasure_span(112, "u2", "k_u2_2", base_start + 112_000, None));
        db.ingest_spans(k_spans).unwrap();
        db.flush().unwrap();

        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), &prefix);
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(raw_store.as_ref())
            .unwrap();
        assert_eq!(segs.len(), 1);
        let entry_k = segs[0].clone();

        let manifest_txt = fs::read_to_string(data_dir.join("segments").join("MANIFEST")).unwrap();
        assert!(
            manifest_txt.contains(&entry_k.object_key) && manifest_txt.contains(&d_key),
            "{tag}: local MANIFEST must name both K and D: {manifest_txt}"
        );

        fail_reads.store(true, Ordering::Release);
        assert!(
            db.delete_user_data("u1").is_err(),
            "{tag}: delete_user_data must fail when bucket cannot be read"
        );
        entry_k
    };

    // 3. Start without the bucket, write a flush, and verify the note and both cold refs stay.
    {
        let detached = TrajectDb::open(waiting_erasure_detached_cfg(&data_dir, &node_id, None))
            .unwrap();
        assert!(
            data_dir
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists(),
            "{tag}: detached start must keep waiting erasure note"
        );
        detached
            .ingest_spans(vec![waiting_erasure_span(
                502,
                "u3",
                "u3_1",
                base_start + 501_000,
                None,
            )])
            .unwrap();
        detached.flush().unwrap();
        drop(detached);

        assert!(
            data_dir
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists(),
            "{tag}: note must stay after detached flush"
        );
        let manifest_txt = fs::read_to_string(data_dir.join("segments").join("MANIFEST")).unwrap();
        assert!(
            manifest_txt.contains(&entry_k.object_key) && manifest_txt.contains(&d_key),
            "{tag}: local MANIFEST must still name K and D after detached flush: {manifest_txt}"
        );
    }

    // 4. Bucket readable again: retire K into K2 in prefix P's manifest list.
    fail_reads.store(false, Ordering::Release);
    let catalog = ManifestCatalog::new(Arc::clone(&raw_store), &prefix);
    let mut entry_k2 = entry_k.clone();
    entry_k2.object_key = format!("{prefix}/segments/seg_{:08}_k2.tseg", entry_k.segment_id);
    raw_store
        .put(&entry_k2.object_key, &raw_store.get(&entry_k.object_key).unwrap())
        .unwrap();
    let old_tidx = tidx_key_for_segment_key(&entry_k.object_key);
    if raw_store.exists(&old_tidx).unwrap() {
        raw_store
            .put(
                &tidx_key_for_segment_key(&entry_k2.object_key),
                &raw_store.get(&old_tidx).unwrap(),
            )
            .unwrap();
    }
    catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&entry_k.object_key),
            std::slice::from_ref(&entry_k2),
            0,
            16,
        )
        .unwrap();
    if delete_old_k {
        let _ = raw_store.delete(&entry_k.object_key);
        let _ = raw_store.delete(&old_tidx);
        assert!(!raw_store.exists(&entry_k.object_key).unwrap());
    }

    SetupDState {
        root,
        data_dir,
        store_dir,
        reader_dir,
        raw_store,
        prefix,
        node_id,
        d_key,
        old_k_key: entry_k.object_key,
        k2_key: entry_k2.object_key,
    }
}

fn expected_setup_d_rows() -> Vec<(String, String)> {
    vec![
        ("u2".to_string(), "d_u2_1".to_string()),
        ("u2".to_string(), "d_u2_2".to_string()),
        ("u2".to_string(), "k_u2_1".to_string()),
        ("u2".to_string(), "k_u2_2".to_string()),
        ("u3".to_string(), "u3_1".to_string()),
    ]
}

#[test]
fn waiting_erasure_plain_cold_tier_cleans_both() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::fst_index::tidx_key_for_segment_key;

    let st = build_setup_d("case1", true, true);
    let note_path = st.data_dir.join("segments").join("deferred_gdpr_purges.ledger");
    let manifest_path = st.data_dir.join("segments").join("MANIFEST");

    let cfg = waiting_erasure_primary_cfg(
        &st.data_dir,
        Arc::clone(&st.raw_store),
        &st.prefix,
        &st.node_id,
        None,
    );
    let db = TrajectDb::open(cfg.clone()).unwrap();
    assert!(!note_path.exists(), "case 1: note must be gone after primary start");
    assert_eq!(
        waiting_erasure_query_rows(&db),
        expected_setup_d_rows(),
        "case 1: no row of u1 from K2 or D; u2 rows of D visible once"
    );
    assert!(
        !st.raw_store.exists(&st.d_key).unwrap(),
        "case 1: object D must be deleted from bucket"
    );
    assert!(
        !st.raw_store.exists(&tidx_key_for_segment_key(&st.d_key)).unwrap(),
        "case 1: object D .tidx must be deleted from bucket"
    );
    let manifest_txt = fs::read_to_string(&manifest_path).unwrap();
    assert!(
        !manifest_txt.contains(&st.old_k_key) && !manifest_txt.contains(&st.d_key),
        "case 1: local MANIFEST must name neither K nor D: {manifest_txt}"
    );
    let catalog = ManifestCatalog::new(Arc::clone(&st.raw_store), &st.prefix);
    let listed = catalog
        .load_latest()
        .unwrap()
        .unwrap()
        .all_segments(st.raw_store.as_ref())
        .unwrap();
    assert_eq!(listed.len(), 1, "case 1: K2' must be in list");
    assert_ne!(listed[0].object_key, st.k2_key, "case 1: list must hold cleaned K2', not K2");
    assert!(!st.raw_store.exists(&st.k2_key).unwrap(), "case 1: replaced K2 must be deleted");

    let reader = TrajectDb::open(waiting_erasure_reader_cfg(
        &st.reader_dir,
        Arc::clone(&st.raw_store),
        &st.prefix,
        None,
    ))
    .unwrap();
    assert_eq!(
        waiting_erasure_query_rows(&reader),
        vec![
            ("u2".to_string(), "k_u2_1".to_string()),
            ("u2".to_string(), "k_u2_2".to_string()),
        ]
    );
    drop(reader);
    drop(db);

    let db2 = TrajectDb::open(cfg).unwrap();
    assert!(!note_path.exists());
    assert_eq!(waiting_erasure_query_rows(&db2), expected_setup_d_rows());
    drop(db2);
    let _ = fs::remove_dir_all(&st.root);
}

#[test]
fn waiting_erasure_plain_cold_tier_clean_list() {
    let st = build_setup_d("case2", false, false);
    let note_path = st.data_dir.join("segments").join("deferred_gdpr_purges.ledger");
    let manifest_path = st.data_dir.join("segments").join("MANIFEST");

    let db = TrajectDb::open(waiting_erasure_primary_cfg(
        &st.data_dir,
        Arc::clone(&st.raw_store),
        &st.prefix,
        &st.node_id,
        None,
    ))
    .unwrap();
    assert!(!note_path.exists(), "case 2: note must be gone");
    assert_eq!(
        waiting_erasure_query_rows(&db),
        expected_setup_d_rows(),
        "case 2: D cleaned, u2 rows visible once, zero u1 rows"
    );
    assert!(
        !st.raw_store.exists(&st.d_key).unwrap(),
        "case 2: object D must be deleted"
    );
    assert!(
        !st.raw_store.exists(&st.old_k_key).unwrap(),
        "case 2: retired old K must be deleted from waiting_erasure_refs"
    );
    let manifest_txt = fs::read_to_string(&manifest_path).unwrap();
    assert!(
        !manifest_txt.contains(&st.old_k_key) && !manifest_txt.contains(&st.d_key),
        "case 2: local MANIFEST must name neither K nor D: {manifest_txt}"
    );
    drop(db);

    // Start with `--object-store` only (without `--object-store-primary`): no row of u1.
    let mut cold_only_cfg = waiting_erasure_detached_cfg(&st.data_dir, &st.node_id, None);
    cold_only_cfg.cold_store = Some(Arc::clone(&st.raw_store));
    let cold_only = TrajectDb::open(cold_only_cfg).unwrap();
    assert!(!note_path.exists());
    assert_eq!(
        waiting_erasure_query_rows(&cold_only),
        expected_setup_d_rows(),
        "case 2: cold-only restart must show zero rows of u1"
    );
    drop(cold_only);
    let _ = fs::remove_dir_all(&st.root);
}

#[test]
fn waiting_erasure_plain_cold_tier_unreadable_d() {
    use crate::storage::compactor::ManifestCatalog;

    struct FailKeyReadStore {
        inner: Arc<dyn ObjectStore>,
        blocked_key: String,
        fail: Arc<AtomicBool>,
    }
    impl ObjectStore for FailKeyReadStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            if key == self.blocked_key && self.fail.load(Ordering::Acquire) {
                return Err(DbError::Storage(format!("injected read error on {key}")));
            }
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> Result<Option<u64>> {
            if key == self.blocked_key && self.fail.load(Ordering::Acquire) {
                return Err(DbError::Storage(format!("injected head error on {key}")));
            }
            self.inner.head_size(key)
        }
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            if key == self.blocked_key && self.fail.load(Ordering::Acquire) {
                return Err(DbError::Storage(format!("injected range error on {key}")));
            }
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let st = build_setup_d("case5", true, true);
    let note_path = st.data_dir.join("segments").join("deferred_gdpr_purges.ledger");
    let manifest_path = st.data_dir.join("segments").join("MANIFEST");
    let fail_d = Arc::new(AtomicBool::new(true));
    let blocked_store: Arc<dyn ObjectStore> = Arc::new(FailKeyReadStore {
        inner: Arc::clone(&st.raw_store),
        blocked_key: st.d_key.clone(),
        fail: Arc::clone(&fail_d),
    });

    // D cannot be read -> primary start must fail, keeping note and both D and K in MANIFEST.
    assert!(
        TrajectDb::open(waiting_erasure_primary_cfg(
            &st.data_dir,
            Arc::clone(&blocked_store),
            &st.prefix,
            &st.node_id,
            None,
        ))
        .is_err(),
        "case 5: primary start must fail when D cannot be read"
    );
    assert!(note_path.exists(), "case 5: note must stay after unreadable D");
    let manifest_after_fail = fs::read_to_string(&manifest_path).unwrap();
    assert!(
        manifest_after_fail.contains(&st.d_key) && manifest_after_fail.contains(&st.old_k_key),
        "case 5: MANIFEST must still name D and K after failure: {manifest_after_fail}"
    );

    // Next start with readable D succeeds as in case 1.
    fail_d.store(false, Ordering::Release);
    let db = TrajectDb::open(waiting_erasure_primary_cfg(
        &st.data_dir,
        Arc::clone(&blocked_store),
        &st.prefix,
        &st.node_id,
        None,
    ))
    .unwrap();
    assert!(!note_path.exists(), "case 5: note must be gone after recovery");
    assert_eq!(waiting_erasure_query_rows(&db), expected_setup_d_rows());
    assert!(!st.raw_store.exists(&st.d_key).unwrap(), "case 5: object D must be gone");
    let manifest_after_ok = fs::read_to_string(&manifest_path).unwrap();
    assert!(
        !manifest_after_ok.contains(&st.old_k_key) && !manifest_after_ok.contains(&st.d_key),
        "case 5: MANIFEST must name neither K nor D after recovery: {manifest_after_ok}"
    );
    let catalog = ManifestCatalog::new(Arc::clone(&st.raw_store), &st.prefix);
    let listed = catalog
        .load_latest()
        .unwrap()
        .unwrap()
        .all_segments(st.raw_store.as_ref())
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_ne!(listed[0].object_key, st.k2_key, "case 5: K2' must be in list");
    drop(db);
    let _ = fs::remove_dir_all(&st.root);
}

#[test]
fn waiting_erasure_attach_crash_child() {
    use crate::storage::object_store::LocalFsObjectStore;

    let (Some(dir), Some(store_dir)) = (
        std::env::var_os(WAITING_ERASURE_CRASH_DIR_ENV),
        std::env::var_os(WAITING_ERASURE_CRASH_STORE_ENV),
    ) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let store_dir = PathBuf::from(store_dir);
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let cfg = waiting_erasure_primary_cfg(&dir, store, "p", "n1", None);
    match TrajectDb::open(cfg) {
        Ok(_) => panic!("armed attach crash point was not reached (open succeeded)"),
        Err(e) => panic!("armed attach crash point was not reached (open error: {e:?})"),
    }
}

#[test]
fn waiting_erasure_plain_cold_tier_stop_after_attach_manifest() {
    use crate::storage::compactor::ManifestCatalog;

    let st = build_setup_d("case6", true, true);
    let note_path = st.data_dir.join("segments").join("deferred_gdpr_purges.ledger");
    let manifest_path = st.data_dir.join("segments").join("MANIFEST");
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::waiting_erasure_attach_crash_child"),
        None => "waiting_erasure_attach_crash_child".to_string(),
    };

    // Stop directly after attach has written MANIFEST (before step 8 finishes).
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(WAITING_ERASURE_CRASH_DIR_ENV, &st.data_dir)
        .env(WAITING_ERASURE_CRASH_STORE_ENV, &st.store_dir)
        .env(crate::fault_hooks::ABORT_AT_ENV, "attach_cold_after_manifest")
        .output()
        .expect("spawn attach crash child");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && stderr.contains("crash point 'attach_cold_after_manifest' reached"),
        "case 6: child must abort after attach MANIFEST write; status={:?}, stderr={stderr}",
        out.status
    );
    assert!(note_path.exists(), "case 6: note must stay after crash");
    let manifest_after_crash = fs::read_to_string(&manifest_path).unwrap();
    assert!(
        manifest_after_crash.contains(&st.old_k_key) && !manifest_after_crash.contains(&st.d_key),
        "case 6: post-attach MANIFEST must still name K (via waiting_erasure_refs) and drop D: {manifest_after_crash}"
    );

    // Start without the bucket: note stays, u1 stays absent from every answer.
    {
        let detached = TrajectDb::open(waiting_erasure_detached_cfg(
            &st.data_dir,
            &st.node_id,
            None,
        ))
        .unwrap();
        assert!(note_path.exists(), "case 6: detached start must keep waiting erasure note");
        let rows = waiting_erasure_query_rows(&detached);
        assert!(
            rows.iter().all(|(u, _)| u != "u1"),
            "case 6: u1 must stay away from every answer in detached start: {rows:?}"
        );
        assert_eq!(
            rows,
            vec![
                ("u2".to_string(), "d_u2_1".to_string()),
                ("u2".to_string(), "d_u2_2".to_string()),
                ("u3".to_string(), "u3_1".to_string()),
            ],
            "case 6: detached start must show cleaned D's u2 rows and local flush"
        );
        drop(detached);
        assert!(note_path.exists(), "case 6: note must remain after detached close");
    }

    // Primary start finishes cleanly as in case 1 (nothing names D even if D stayed in bucket).
    let db = TrajectDb::open(waiting_erasure_primary_cfg(
        &st.data_dir,
        Arc::clone(&st.raw_store),
        &st.prefix,
        &st.node_id,
        None,
    ))
    .unwrap();
    assert!(!note_path.exists(), "case 6: note must be gone after primary start");
    assert_eq!(
        waiting_erasure_query_rows(&db),
        expected_setup_d_rows(),
        "case 6: u2 rows of D must appear once, zero u1 rows"
    );
    let manifest_final = fs::read_to_string(&manifest_path).unwrap();
    assert!(
        !manifest_final.contains(&st.old_k_key) && !manifest_final.contains(&st.d_key),
        "case 6: final MANIFEST must name neither K nor D: {manifest_final}"
    );
    let catalog = ManifestCatalog::new(Arc::clone(&st.raw_store), &st.prefix);
    let listed = catalog
        .load_latest()
        .unwrap()
        .unwrap()
        .all_segments(st.raw_store.as_ref())
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_ne!(listed[0].object_key, st.k2_key, "case 6: K2' must be in list");
    drop(db);
    let _ = fs::remove_dir_all(&st.root);
}

#[test]
fn waiting_erasure_bg_refresh_mounts_concurrent_compact() {
    use crate::storage::compactor::{ManifestCatalog, StatelessCompactor};
    use crate::storage::object_store::LocalFsObjectStore;

    type CasHook = Arc<dyn Fn(&str) + Send + Sync>;
    struct CleanCompactHookStore {
        inner: Arc<dyn ObjectStore>,
        on_before_manifest_cas: Mutex<Option<CasHook>>,
    }
    impl ObjectStore for CleanCompactHookStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            let is_manifest = key.contains("/manifests/v") && key.ends_with(".json");
            if is_manifest {
                let hook = self.on_before_manifest_cas.lock().unwrap().clone();
                if let Some(h) = hook {
                    h(key);
                }
            }
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let root = std::env::temp_dir().join(format!(
        "we-case11-bg-refresh-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    let comp_dir = root.join("compactor");
    fs::create_dir_all(&store_dir).unwrap();
    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let fail_reads = Arc::new(AtomicBool::new(false));
    let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
        inner: Arc::clone(&raw_store),
        fail_reads: Arc::clone(&fail_reads),
        fail_writes: Arc::new(AtomicBool::new(false)),
    });
    let prefix = "p";
    let node_id = "n1";
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    let h1_start = waiting_erasure_base_hour_ns();
    let h2_start = h1_start + hour_ns;

    // Publish two clean files in hour H1 and one dirty file (holding u1 + u2) in hour H2 so
    // `compact_once(2, 250_000)` deterministically compacts ONLY the two clean files!
    let (clean_keys, dirty_key) = {
        let cfg = waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&faulty_store),
            prefix,
            node_id,
            None,
        );
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(vec![
            waiting_erasure_span(101, "u2", "u2_c1_1", h1_start + 1_000, None),
            waiting_erasure_span(102, "u2", "u2_c1_2", h1_start + 2_000, None),
        ])
        .unwrap();
        db.flush().unwrap();

        db.ingest_spans(vec![
            waiting_erasure_span(103, "u2", "u2_c2_1", h1_start + 3_000, None),
            waiting_erasure_span(104, "u2", "u2_c2_2", h1_start + 4_000, None),
        ])
        .unwrap();
        db.flush().unwrap();

        db.ingest_spans(vec![
            waiting_erasure_span(1, "u1", "u1_1", h2_start + 1_000, None),
            waiting_erasure_span(2, "u1", "u1_2", h2_start + 2_000, None),
            waiting_erasure_span(201, "u2", "u2_d1_1", h2_start + 3_000, None),
            waiting_erasure_span(202, "u2", "u2_d1_2", h2_start + 4_000, None),
        ])
        .unwrap();
        db.flush().unwrap();

        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(raw_store.as_ref())
            .unwrap();
        assert_eq!(segs.len(), 3);
        let clean_keys: HashSet<String> = segs
            .iter()
            .filter(|s| s.min_start_ns < h2_start)
            .map(|s| s.object_key.clone())
            .collect();
        assert_eq!(clean_keys.len(), 2);
        let dirty_key = segs
            .iter()
            .find(|s| s.min_start_ns >= h2_start)
            .unwrap()
            .object_key
            .clone();

        fail_reads.store(true, Ordering::Release);
        assert!(db.delete_user_data("u1").is_err());
        (clean_keys, dirty_key)
    };

    // Detached open notes waiting erasure and flushes u3_1 locally.
    {
        let detached = TrajectDb::open(waiting_erasure_detached_cfg(&data_dir, node_id, None))
            .unwrap();
        detached
            .ingest_spans(vec![waiting_erasure_span(
                502,
                "u3",
                "u3_1",
                h2_start + 500_000,
                None,
            )])
            .unwrap();
        detached.flush().unwrap();
        drop(detached);
    }

    fail_reads.store(false, Ordering::Release);
    let compactor = Arc::new(
        StatelessCompactor::new("c1", Arc::clone(&raw_store), prefix, &comp_dir, None).unwrap(),
    );
    let hook_fired = Arc::new(AtomicBool::new(false));
    let compactor_output_key: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let compactor_retired_keys: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hook_store = Arc::new(CleanCompactHookStore {
        inner: Arc::clone(&raw_store),
        on_before_manifest_cas: Mutex::new(None),
    });
    {
        let comp = Arc::clone(&compactor);
        let fired = Arc::clone(&hook_fired);
        let out_slot = Arc::clone(&compactor_output_key);
        let ret_slot = Arc::clone(&compactor_retired_keys);
        *hook_store.on_before_manifest_cas.lock().unwrap() = Some(Arc::new(move |_| {
            if !fired.swap(true, Ordering::AcqRel) {
                let rep = comp.compact_once(2, 250_000).unwrap();
                assert!(rep.committed, "case 11: compact_once over two clean files must commit");
                *out_slot.lock().unwrap() = rep.output_key;
                *ret_slot.lock().unwrap() = rep.retired_keys;
            }
        }));
    }

    // Open primary with short background refresh poll interval so the background tailer picks up
    // the compactor's merged clean file automatically after open finishes.
    let hook_arc: Arc<dyn ObjectStore> = hook_store;
    let mut cfg = waiting_erasure_primary_cfg(&data_dir, hook_arc, prefix, node_id, None);
    cfg.manifest_poll_interval_ms = 25;
    let db = TrajectDb::open(cfg).unwrap();
    assert!(hook_fired.load(Ordering::Acquire), "case 11: compactor hook must have fired");
    assert!(
        !data_dir
            .join("segments")
            .join("deferred_gdpr_purges.ledger")
            .exists(),
        "case 11: note must be gone"
    );

    let merged_key = compactor_output_key
        .lock()
        .unwrap()
        .clone()
        .expect("case 11: compactor must produce output key");
    let retired_set: HashSet<String> = compactor_retired_keys
        .lock()
        .unwrap()
        .iter()
        .cloned()
        .collect();
    assert_eq!(
        retired_set, clean_keys,
        "case 11: compactor must have merged the two clean files, not the dirty file ({dirty_key})"
    );

    let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
    let final_manifest = catalog.load_latest().unwrap().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while db.reader_manifest_epoch() < final_manifest.epoch
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(
        db.reader_manifest_epoch(),
        final_manifest.epoch,
        "case 11: background refresh must advance to the newest epoch"
    );

    let mounted_remote_keys: HashSet<String> = {
        let inner = db.inner.read().unwrap();
        inner
            .columnar
            .segments
            .iter()
            .filter_map(|s| s.remote_key.clone())
            .collect()
    };
    assert!(
        mounted_remote_keys.contains(&merged_key),
        "case 11: background refresh must mount compactor's output {merged_key}; mounted={mounted_remote_keys:?}"
    );
    for old_clean in &clean_keys {
        assert!(
            !mounted_remote_keys.contains(old_clean),
            "case 11: retired clean file {old_clean} must be unmounted after background refresh"
        );
    }

    let expected = vec![
        ("u2".to_string(), "u2_c1_1".to_string()),
        ("u2".to_string(), "u2_c1_2".to_string()),
        ("u2".to_string(), "u2_c2_1".to_string()),
        ("u2".to_string(), "u2_c2_2".to_string()),
        ("u2".to_string(), "u2_d1_1".to_string()),
        ("u2".to_string(), "u2_d1_2".to_string()),
        ("u3".to_string(), "u3_1".to_string()),
    ];
    assert_eq!(
        waiting_erasure_query_rows(&db),
        expected,
        "case 11: no row twice, none missing, zero u1 rows"
    );
    drop(db);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn waiting_erasure_same_name() {
    use crate::storage::compactor::{ManifestCatalog, StatelessCompactor};
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "we-same-name-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    let reader_dir = root.join("reader");
    let comp_dir = root.join("compactor");
    fs::create_dir_all(&store_dir).unwrap();
    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let fail_reads = Arc::new(AtomicBool::new(false));
    let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
        inner: Arc::clone(&raw_store),
        fail_reads: Arc::clone(&fail_reads),
        fail_writes: Arc::new(AtomicBool::new(false)),
    });
    let prefix = "p";
    let node_id = "n1";
    let base_start = waiting_erasure_base_hour_ns();

    {
        let cfg = waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&faulty_store),
            prefix,
            node_id,
            None,
        );
        let db = TrajectDb::open(cfg).unwrap();
        let batch1: Vec<Span> = (1u64..=3)
            .map(|i| waiting_erasure_span(i, "u1", &format!("u1_{i}"), base_start + i * 1_000, None))
            .chain((1u64..=3).map(|i| {
                waiting_erasure_span(
                    100 + i,
                    "u2",
                    &format!("u2_{i}"),
                    base_start + (100 + i) * 1_000,
                    None,
                )
            }))
            .collect();
        db.ingest_spans(batch1).unwrap();
        db.flush().unwrap();

        let batch2: Vec<Span> = (4u64..=5)
            .map(|i| waiting_erasure_span(i, "u1", &format!("u1_{i}"), base_start + i * 1_000, None))
            .chain((4u64..=5).map(|i| {
                waiting_erasure_span(
                    100 + i,
                    "u2",
                    &format!("u2_{i}"),
                    base_start + (100 + i) * 1_000,
                    None,
                )
            }))
            .collect();
        db.ingest_spans(batch2).unwrap();
        db.flush().unwrap();

        fail_reads.store(true, Ordering::Release);
        assert!(db.delete_user_data("u1").is_err());
    }

    // Detached open: notes waiting erasure and flushes local seg_00000003.tseg.
    let local_tseg_name = {
        let detached = TrajectDb::open(waiting_erasure_detached_cfg(&data_dir, node_id, None)).unwrap();
        detached
            .ingest_spans(vec![
                waiting_erasure_span(501, "u1", "u1_post", base_start + 500_000, None),
                waiting_erasure_span(502, "u3", "u3_1", base_start + 501_000, None),
            ])
            .unwrap();
        detached.flush().unwrap();
        drop(detached);

        let local_files: Vec<String> = fs::read_dir(data_dir.join("segments"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let n = e.file_name().to_str()?.to_string();
                n.ends_with(".tseg").then_some(n)
            })
            .collect();
        assert_eq!(local_files.len(), 1, "expected exactly 1 local .tseg file: {local_files:?}");
        local_files[0].clone()
    };

    // Merge K's two files via compact_once; output filename must match the local file's name.
    fail_reads.store(false, Ordering::Release);
    let compactor =
        StatelessCompactor::new("c1", Arc::clone(&raw_store), prefix, &comp_dir, None).unwrap();
    let report = compactor.compact_once(16, 250_000).unwrap();
    assert!(report.committed, "compact_once must commit: {report:?}");
    let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
    let segs = catalog
        .load_latest()
        .unwrap()
        .unwrap()
        .all_segments(raw_store.as_ref())
        .unwrap();
    assert_eq!(segs.len(), 1);
    assert_eq!(
        segs[0].filename, local_tseg_name,
        "compacted output filename must equal local file's filename"
    );

    let expected = expected_right_rows();
    let expected_bucket: Vec<(String, String)> = (1..=5)
        .map(|i| ("u2".to_string(), format!("u2_{i}")))
        .collect();
    assert_right_rows_everywhere(
        "waiting_erasure_same_name",
        &data_dir,
        &reader_dir,
        Arc::clone(&raw_store),
        prefix,
        node_id,
        None,
        &expected,
        &expected_bucket,
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn waiting_erasure_list_changes() {
    use crate::storage::compactor::StatelessCompactor;
    use crate::storage::object_store::LocalFsObjectStore;

    type CasHook = Arc<dyn Fn(&str) + Send + Sync>;
    struct CompactionHookStore {
        inner: Arc<dyn ObjectStore>,
        on_before_manifest_cas: Mutex<Option<CasHook>>,
        on_after_manifest_cas_ok: Mutex<Option<CasHook>>,
    }
    impl ObjectStore for CompactionHookStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            let is_manifest = key.contains("/manifests/v") && key.ends_with(".json");
            if is_manifest {
                let hook = self.on_before_manifest_cas.lock().unwrap().clone();
                if let Some(h) = hook {
                    h(key);
                }
            }
            let ok = self.inner.put_if_none_match(key, data)?;
            if ok && is_manifest {
                let hook = self.on_after_manifest_cas_ok.lock().unwrap().clone();
                if let Some(h) = hook {
                    h(key);
                }
            }
            Ok(ok)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let root = std::env::temp_dir().join(format!(
        "we-list-changes-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    let reader_dir = root.join("reader");
    let comp_dir = root.join("compactor");
    fs::create_dir_all(&store_dir).unwrap();
    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let fail_reads = Arc::new(AtomicBool::new(false));
    let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
        inner: Arc::clone(&raw_store),
        fail_reads: Arc::clone(&fail_reads),
        fail_writes: Arc::new(AtomicBool::new(false)),
    });
    let prefix = "p";
    let node_id = "n1";
    let base_start = waiting_erasure_base_hour_ns();

    // Flush 4 separate files holding u1_1..u1_5 and u2_1..u2_5 in the same hour.
    {
        let cfg = waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&faulty_store),
            prefix,
            node_id,
            None,
        );
        let db = TrajectDb::open(cfg).unwrap();
        let batches = [
            vec![
                waiting_erasure_span(1, "u1", "u1_1", base_start + 1_000, None),
                waiting_erasure_span(101, "u2", "u2_1", base_start + 2_000, None),
            ],
            vec![
                waiting_erasure_span(2, "u1", "u1_2", base_start + 3_000, None),
                waiting_erasure_span(102, "u2", "u2_2", base_start + 4_000, None),
            ],
            vec![
                waiting_erasure_span(3, "u1", "u1_3", base_start + 5_000, None),
                waiting_erasure_span(103, "u2", "u2_3", base_start + 6_000, None),
            ],
            vec![
                waiting_erasure_span(4, "u1", "u1_4", base_start + 7_000, None),
                waiting_erasure_span(5, "u1", "u1_5", base_start + 8_000, None),
                waiting_erasure_span(104, "u2", "u2_4", base_start + 9_000, None),
                waiting_erasure_span(105, "u2", "u2_5", base_start + 10_000, None),
            ],
        ];
        for b in batches {
            db.ingest_spans(b).unwrap();
            db.flush().unwrap();
        }
        fail_reads.store(true, Ordering::Release);
        assert!(db.delete_user_data("u1").is_err());
    }

    // Detached open: notes waiting erasure and flushes u1_post & u3_1.
    {
        let detached = TrajectDb::open(waiting_erasure_detached_cfg(&data_dir, node_id, None)).unwrap();
        detached
            .ingest_spans(vec![
                waiting_erasure_span(501, "u1", "u1_post", base_start + 500_000, None),
                waiting_erasure_span(502, "u3", "u3_1", base_start + 501_000, None),
            ])
            .unwrap();
        detached.flush().unwrap();
        drop(detached);
    }

    fail_reads.store(false, Ordering::Release);
    let compactor = Arc::new(
        StatelessCompactor::new("c1", Arc::clone(&raw_store), prefix, &comp_dir, None).unwrap(),
    );
    let before_fired = Arc::new(AtomicBool::new(false));
    let after_fired = Arc::new(AtomicBool::new(false));
    let hook_store = Arc::new(CompactionHookStore {
        inner: Arc::clone(&raw_store),
        on_before_manifest_cas: Mutex::new(None),
        on_after_manifest_cas_ok: Mutex::new(None),
    });
    {
        let comp = Arc::clone(&compactor);
        let fired = Arc::clone(&before_fired);
        *hook_store.on_before_manifest_cas.lock().unwrap() = Some(Arc::new(move |_| {
            if !fired.swap(true, Ordering::AcqRel) {
                let rep = comp.compact_once(2, 250_000).unwrap();
                assert!(rep.committed, "before-first-write compact_once must commit");
            }
        }));
    }
    {
        let comp = Arc::clone(&compactor);
        let fired = Arc::clone(&after_fired);
        *hook_store.on_after_manifest_cas_ok.lock().unwrap() = Some(Arc::new(move |_| {
            if !fired.swap(true, Ordering::AcqRel) {
                let rep = comp.compact_once(2, 250_000).unwrap();
                assert!(rep.committed, "after-first-commit compact_once must commit");
            }
        }));
    }

    let expected = expected_right_rows();
    let expected_bucket: Vec<(String, String)> = (1..=5)
        .map(|i| ("u2".to_string(), format!("u2_{i}")))
        .collect();
    let hook_arc: Arc<dyn ObjectStore> = hook_store.clone();
    {
        let db = TrajectDb::open(waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&hook_arc),
            prefix,
            node_id,
            None,
        ))
        .unwrap();
        assert!(before_fired.load(Ordering::Acquire), "before hook must fire");
        assert!(after_fired.load(Ordering::Acquire), "after hook must fire");
        assert!(!data_dir.join("segments").join("deferred_gdpr_purges.ledger").exists());
        assert_eq!(waiting_erasure_query_rows(&db), expected);
        drop(db);
    }
    assert_right_rows_everywhere(
        "waiting_erasure_list_changes",
        &data_dir,
        &reader_dir,
        Arc::clone(&raw_store),
        prefix,
        node_id,
        None,
        &expected,
        &expected_bucket,
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn waiting_erasure_later_row() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::fst_index::tidx_key_for_segment_key;
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "we-later-row-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    let reader_dir = root.join("reader");
    fs::create_dir_all(&store_dir).unwrap();
    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let fail_reads = Arc::new(AtomicBool::new(false));
    let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
        inner: Arc::clone(&raw_store),
        fail_reads: Arc::clone(&fail_reads),
        fail_writes: Arc::new(AtomicBool::new(false)),
    });
    let prefix = "p";
    let node_id = "n1";
    let base_start = waiting_erasure_base_hour_ns();

    let entry_k = {
        let cfg = waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&faulty_store),
            prefix,
            node_id,
            None,
        );
        let db = TrajectDb::open(cfg).unwrap();
        let spans: Vec<Span> = (1u64..=5)
            .map(|i| waiting_erasure_span(i, "u1", &format!("u1_{i}"), base_start + i * 1_000, None))
            .chain((1u64..=5).map(|i| {
                waiting_erasure_span(
                    100 + i,
                    "u2",
                    &format!("u2_{i}"),
                    base_start + (100 + i) * 1_000,
                    None,
                )
            }))
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();

        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        let entry_k = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(raw_store.as_ref())
            .unwrap()[0]
            .clone();

        // Unflushed u2_late BEFORE the DELETE USER 'u1' so the detached flush writes one local
        // segment whose min_lsn < purge_lsn and max_lsn > purge_lsn containing u1_post!
        db.ingest_spans(vec![waiting_erasure_span(
            200,
            "u2",
            "u2_late",
            base_start + 200_000,
            None,
        )])
        .unwrap();

        fail_reads.store(true, Ordering::Release);
        assert!(db.delete_user_data("u1").is_err());
        entry_k
    };

    // Detached open replays u2_late, notes waiting erasure, ingests u1_post + u3_1, flushes!
    {
        let detached = TrajectDb::open(waiting_erasure_detached_cfg(&data_dir, node_id, None)).unwrap();
        detached
            .ingest_spans(vec![
                waiting_erasure_span(501, "u1", "u1_post", base_start + 500_000, None),
                waiting_erasure_span(502, "u3", "u3_1", base_start + 501_000, None),
            ])
            .unwrap();
        detached.flush().unwrap();
        drop(detached);
    }

    fail_reads.store(false, Ordering::Release);
    let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
    let mut entry_k2 = entry_k.clone();
    entry_k2.object_key = format!("{prefix}/segments/seg_{:08}_k2.tseg", entry_k.segment_id);
    raw_store
        .put(&entry_k2.object_key, &raw_store.get(&entry_k.object_key).unwrap())
        .unwrap();
    let old_tidx = tidx_key_for_segment_key(&entry_k.object_key);
    if raw_store.exists(&old_tidx).unwrap() {
        raw_store
            .put(
                &tidx_key_for_segment_key(&entry_k2.object_key),
                &raw_store.get(&old_tidx).unwrap(),
            )
            .unwrap();
    }
    catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&entry_k.object_key),
            std::slice::from_ref(&entry_k2),
            0,
            16,
        )
        .unwrap();

    let mut expected = expected_right_rows();
    expected.push(("u2".to_string(), "u2_late".to_string()));
    expected.sort_by(|a, b| a.1.cmp(&b.1));
    let expected_bucket: Vec<(String, String)> = (1..=5)
        .map(|i| ("u2".to_string(), format!("u2_{i}")))
        .collect();
    assert_right_rows_everywhere(
        "waiting_erasure_later_row",
        &data_dir,
        &reader_dir,
        Arc::clone(&raw_store),
        prefix,
        node_id,
        None,
        &expected,
        &expected_bucket,
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn waiting_erasure_older_disk() {
    use crate::storage::compactor::{ManifestCatalog, StatelessCompactor};
    use crate::storage::object_store::LocalFsObjectStore;

    for with_compact in [false, true] {
        let label = if with_compact { "mixed_compact" } else { "uncompacted" };
        let root = std::env::temp_dir().join(format!(
            "we-older-disk-{label}-{}",
            TraceId::new_random().to_hex()
        ));
        let old_dir = root.join("old_dir");
        let new_dir = root.join("new_dir");
        let store_dir = root.join("store");
        let comp_dir = root.join("compactor");
        fs::create_dir_all(&store_dir).unwrap();
        let raw_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
        let fail_reads = Arc::new(AtomicBool::new(false));
        let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
            inner: Arc::clone(&raw_store),
            fail_reads: Arc::clone(&fail_reads),
            fail_writes: Arc::new(AtomicBool::new(false)),
        });
        let prefix = "p";
        let node_id = "n1";
        let base_start = waiting_erasure_base_hour_ns();

        // 1. Old directory flushes K (u1_1..u1_5, u2_1..u2_5), fails reads, calls delete_user_data("u1").
        {
            let cfg = waiting_erasure_primary_cfg(
                &old_dir,
                Arc::clone(&faulty_store),
                prefix,
                node_id,
                None,
            );
            let db = TrajectDb::open(cfg).unwrap();
            let spans: Vec<Span> = (1u64..=5)
                .map(|i| {
                    waiting_erasure_span(i, "u1", &format!("u1_{i}"), base_start + i * 1_000, None)
                })
                .chain((1u64..=5).map(|i| {
                    waiting_erasure_span(
                        100 + i,
                        "u2",
                        &format!("u2_{i}"),
                        base_start + (100 + i) * 1_000,
                        None,
                    )
                }))
                .collect();
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();

            fail_reads.store(true, Ordering::Release);
            assert!(db.delete_user_data("u1").is_err());
        }

        // Detached open on old_dir notes waiting erasure and flushes u1_post + u3_1 locally.
        {
            let detached =
                TrajectDb::open(waiting_erasure_detached_cfg(&old_dir, node_id, None)).unwrap();
            detached
                .ingest_spans(vec![
                    waiting_erasure_span(501, "u1", "u1_post", base_start + 500_000, None),
                    waiting_erasure_span(502, "u3", "u3_1", base_start + 501_000, None),
                ])
                .unwrap();
            detached.flush().unwrap();
            drop(detached);
        }

        // 2. Empty directory as n1 publishes 20 u4 rows, then u1_new in the same hour.
        fail_reads.store(false, Ordering::Release);
        {
            let ncfg = waiting_erasure_primary_cfg(
                &new_dir,
                Arc::clone(&raw_store),
                prefix,
                node_id,
                None,
            );
            let ndb = TrajectDb::open(ncfg).unwrap();
            let u4_spans: Vec<Span> = (1u64..=20)
                .map(|i| {
                    waiting_erasure_span(
                        600 + i,
                        "u4",
                        &format!("u4_{i:02}"),
                        base_start + (600 + i) * 1_000,
                        None,
                    )
                })
                .collect();
            ndb.ingest_spans(u4_spans).unwrap();
            ndb.flush().unwrap();

            ndb.ingest_spans(vec![waiting_erasure_span(
                700,
                "u1",
                "u1_new",
                base_start + 700_000,
                None,
            )])
            .unwrap();
            ndb.flush().unwrap();
            drop(ndb);
        }

        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        if with_compact {
            let compactor =
                StatelessCompactor::new("c1", Arc::clone(&raw_store), prefix, &comp_dir, None)
                    .unwrap();
            let rep = compactor.compact_once(16, 250_000).unwrap();
            assert!(rep.committed, "compact_once must merge K + u4 + u1_new");
            let before_manifest = catalog.load_latest().unwrap().unwrap();
            let before_keys: Vec<String> = before_manifest
                .all_segments(raw_store.as_ref())
                .unwrap()
                .into_iter()
                .map(|s| s.object_key)
                .collect();
            assert_eq!(before_keys.len(), 1, "merged mixed segment should be 1 file");

            // Opening old_dir must refuse without changing the manifest or printing user IDs!
            let ocfg = waiting_erasure_primary_cfg(
                &old_dir,
                Arc::clone(&raw_store),
                prefix,
                node_id,
                None,
            );
            let err = match TrajectDb::open(ocfg.clone()) {
                Ok(_) => panic!("mixed segment must refuse startup"),
                Err(e) => e,
            };
            assert!(
                matches!(err, DbError::InvalidArgument(_)),
                "expected InvalidArgument for mixed segment, got {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("deferred_gdpr_purges.ledger")
                    && msg.contains("troubleshooting.md#waiting-erasure-on-mount"),
                "error must include step 3 recovery guidance: {msg}"
            );
            assert!(
                !msg.contains("u1"),
                "error message must never print user IDs: {msg}"
            );

            let after_manifest = catalog.load_latest().unwrap().unwrap();
            assert_eq!(after_manifest.epoch, before_manifest.epoch, "list epoch must be unchanged");
            let after_keys: Vec<String> = after_manifest
                .all_segments(raw_store.as_ref())
                .unwrap()
                .into_iter()
                .map(|s| s.object_key)
                .collect();
            assert_eq!(after_keys, before_keys, "list segments must be unchanged");
            let note_path = old_dir.join("segments").join("deferred_gdpr_purges.ledger");
            assert!(note_path.exists(), "note must stay on disk after refusal");

            // Step 3 recovery: move ledger aside, start server, repeat delete_user_data("u1").
            let aside_path = old_dir
                .join("segments")
                .join("deferred_gdpr_purges.ledger.aside");
            fs::rename(&note_path, &aside_path).unwrap();
            let recovered = TrajectDb::open(ocfg).unwrap();
            recovered.delete_user_data("u1").unwrap();
            let rows = waiting_erasure_query_rows(&recovered);
            assert!(
                rows.iter().all(|(u, _)| u != "u1"),
                "repeated erasure must erase all u1 rows (including newer u1_new): {rows:?}"
            );
            assert_eq!(rows.len(), 26, "u2(5) + u3(1) + u4(20) = 26 rows must survive");
            drop(recovered);
        } else {
            let ocfg = waiting_erasure_primary_cfg(
                &old_dir,
                Arc::clone(&raw_store),
                prefix,
                node_id,
                None,
            );
            let opened = TrajectDb::open(ocfg).unwrap();
            assert!(!old_dir.join("segments").join("deferred_gdpr_purges.ledger").exists());
            let rows = waiting_erasure_query_rows(&opened);
            assert!(
                rows.contains(&("u1".to_string(), "u1_new".to_string())),
                "u1_new published after erasure must stay: {rows:?}"
            );
            assert!(
                rows.contains(&("u1".to_string(), "u1_post".to_string())),
                "u1_post must stay: {rows:?}"
            );
            for i in 1..=5 {
                assert!(
                    !rows.contains(&("u1".to_string(), format!("u1_{i}"))),
                    "pre-erasure u1_{i} must be removed"
                );
                assert!(
                    rows.contains(&("u2".to_string(), format!("u2_{i}"))),
                    "u2_{i} must stay"
                );
            }
            assert_eq!(rows.len(), 28, "u1_new(1) + u1_post(1) + u2(5) + u3(1) + u4(20) = 28");
            drop(opened);
        }

        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn waiting_erasure_other_node() {
    use crate::storage::compactor::ManifestCatalog;

    let st = build_setup_s("other-node", false, false, None, None);
    let catalog = ManifestCatalog::new(Arc::clone(&st.raw_store), &st.prefix);
    let epoch_before = catalog.load_latest().unwrap().unwrap().epoch;

    let wrong_node_cfg = waiting_erasure_primary_cfg(
        &st.data_dir,
        Arc::clone(&st.raw_store),
        &st.prefix,
        "n2",
        None,
    );
    let err = match TrajectDb::open(wrong_node_cfg) {
        Ok(_) => panic!("opening with different node_id while erasure waits must fail"),
        Err(e) => e,
    };
    assert!(
        matches!(err, DbError::InvalidArgument(_)),
        "expected InvalidArgument for foreign node_id, got {err:?}"
    );
    assert!(
        !err.to_string().contains("u1"),
        "error must not print user IDs: {err}"
    );
    assert_eq!(
        catalog.load_latest().unwrap().unwrap().epoch,
        epoch_before,
        "epoch must remain unchanged on foreign node_id refusal"
    );
    assert!(
        st.data_dir
            .join("segments")
            .join("deferred_gdpr_purges.ledger")
            .exists(),
        "note must remain after foreign node_id refusal"
    );

    let expected = expected_right_rows();
    let expected_bucket: Vec<(String, String)> = (1..=5)
        .map(|i| ("u2".to_string(), format!("u2_{i}")))
        .collect();
    assert_right_rows_everywhere(
        "waiting_erasure_other_node",
        &st.data_dir,
        &st.reader_dir,
        Arc::clone(&st.raw_store),
        &st.prefix,
        &st.node_id,
        None,
        &expected,
        &expected_bucket,
    );
    let _ = fs::remove_dir_all(&st.root);
}

const WAITING_ERASURE_CRASH_DIR_ENV: &str = "TRAJECTDB_TEST_WAITING_ERASURE_CRASH_DIR";
const WAITING_ERASURE_CRASH_STORE_ENV: &str = "TRAJECTDB_TEST_WAITING_ERASURE_CRASH_STORE";

#[test]
fn waiting_erasure_stops_crash_child() {
    use crate::storage::object_store::LocalFsObjectStore;

    let (Some(dir), Some(store_dir)) = (
        std::env::var_os(WAITING_ERASURE_CRASH_DIR_ENV),
        std::env::var_os(WAITING_ERASURE_CRASH_STORE_ENV),
    ) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let store_dir = PathBuf::from(store_dir);
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let mut cfg = waiting_erasure_primary_cfg(&dir, store, "p", "n1", None);
    cfg.vector_dim = 16;
    match TrajectDb::open(cfg) {
        Ok(_) => panic!("armed waiting_erasure crash point was not reached (open succeeded)"),
        Err(e) => panic!("armed waiting_erasure crash point was not reached (open error: {e:?})"),
    }
}

#[test]
fn waiting_erasure_stops() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::fst_index::tidx_key_for_segment_key;
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::object_store::LocalFsObjectStore;
    use crate::storage::vector::DistanceMetric;

    let points = [
        "purge_mounted_before_remote_manifest_commit",
        "purge_mounted_after_remote_manifest_commit",
        "waiting_erasure_after_note_removed",
    ];
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::waiting_erasure_stops_crash_child"),
        None => "waiting_erasure_stops_crash_child".to_string(),
    };

    for point in points {
        let root = std::env::temp_dir().join(format!(
            "we-stops-{point}-{}",
            TraceId::new_random().to_hex()
        ));
        let data_dir = root.join("data");
        let store_dir = root.join("store");
        let reader_dir = root.join("reader");
        let saved_idx_dir = root.join("saved_idx");
        fs::create_dir_all(&store_dir).unwrap();
        fs::create_dir_all(&saved_idx_dir).unwrap();
        let raw_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
        let fail_reads = Arc::new(AtomicBool::new(false));
        let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
            inner: Arc::clone(&raw_store),
            fail_reads: Arc::clone(&fail_reads),
            fail_writes: Arc::new(AtomicBool::new(false)),
        });
        let prefix = "p";
        let node_id = "n1";
        let base_start = waiting_erasure_base_hour_ns();

        let mut u1_vec = vec![0.0f32; 16];
        u1_vec[0] = 1.0;
        let mut u2_vec = vec![0.0f32; 16];
        u2_vec[1] = 1.0;
        let mut u1_post_vec = vec![0.0f32; 16];
        u1_post_vec[2] = 1.0;
        let mut u3_vec = vec![0.0f32; 16];
        u3_vec[3] = 1.0;

        let mut u1_ids: HashSet<(TraceId, SpanId)> = HashSet::new();
        let entry_k = {
            let mut cfg = waiting_erasure_primary_cfg(
                &data_dir,
                Arc::clone(&faulty_store),
                prefix,
                node_id,
                None,
            );
            cfg.vector_dim = 16;
            let db = TrajectDb::open(cfg).unwrap();
            let mut spans = Vec::with_capacity(10);
            let mut ivf_items = Vec::with_capacity(10);
            for i in 1u64..=5 {
                let mut s = waiting_erasure_span(
                    i,
                    "u1",
                    &format!("u1_{i}"),
                    base_start + i * 1_000,
                    None,
                );
                s.output_text = format!("alphauoneonly item_{i}");
                s.embedding = Some(u1_vec.clone());
                u1_ids.insert((s.trace_id, s.span_id));
                ivf_items.push(IvfVectorItem {
                    trace_id: s.trace_id,
                    span_id: s.span_id,
                    tenant_id: String::new(),
                    vector: u1_vec.clone(),
                });
                spans.push(s);
            }
            for i in 1u64..=5 {
                let mut s = waiting_erasure_span(
                    100 + i,
                    "u2",
                    &format!("u2_{i}"),
                    base_start + (100 + i) * 1_000,
                    None,
                );
                s.output_text = format!("betautwoonly item_{i}");
                s.embedding = Some(u2_vec.clone());
                ivf_items.push(IvfVectorItem {
                    trace_id: s.trace_id,
                    span_id: s.span_id,
                    tenant_id: String::new(),
                    vector: u2_vec.clone(),
                });
                spans.push(s);
            }
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
            db.build_ivf_vector_index(
                &ivf_items,
                &IvfBuildConfig {
                    dim: 16,
                    metric: DistanceMetric::Cosine,
                    nlist: 2,
                    store_exact_f32: true,
                    ..IvfBuildConfig::default()
                },
            )
            .unwrap();

            // Verify both text index and .tivf hold u1 before the erasure.
            let pre_ft = db
                .query("SELECT name FROM spans WHERE SEARCH_TEXT('alphauoneonly')")
                .unwrap();
            assert_eq!(pre_ft.rows.len(), 5, "{point}: pre-delete text index must hold 5 u1 rows");
            let (pre_ivf_hits, _, idx_kind) =
                db.search_vector_ivf_reporting_index(&u1_vec, 20, 2, None).unwrap();
            assert_eq!(idx_kind, "ivf");
            assert!(
                pre_ivf_hits.iter().any(|h| u1_ids.contains(&(h.trace_id, h.span_id))),
                "{point}: pre-delete .tivf must hold u1 vectors"
            );

            // Preserve pre-delete fulltext.tidx & vectors.thnsw so the persisted secondary index
            // files demonstrably still contain u1_1..u1_5 when the primary open runs.
            let idx_dir = data_dir.join("indexes");
            fs::copy(idx_dir.join("fulltext.tidx"), saved_idx_dir.join("fulltext.tidx")).unwrap();
            fs::copy(idx_dir.join("vectors.thnsw"), saved_idx_dir.join("vectors.thnsw")).unwrap();

            let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
            let entry_k = catalog
                .load_latest()
                .unwrap()
                .unwrap()
                .all_segments(raw_store.as_ref())
                .unwrap()[0]
                .clone();

            fail_reads.store(true, Ordering::Release);
            assert!(db.delete_user_data("u1").is_err());
            entry_k
        };

        // Detached open notes waiting erasure, ingests u1_post & u3_1, flushes.
        {
            let mut dcfg = waiting_erasure_detached_cfg(&data_dir, node_id, None);
            dcfg.vector_dim = 16;
            let detached = TrajectDb::open(dcfg).unwrap();
            let mut s_post =
                waiting_erasure_span(501, "u1", "u1_post", base_start + 500_000, None);
            s_post.output_text = "postuonekept".to_string();
            s_post.embedding = Some(u1_post_vec.clone());
            let mut s_u3 = waiting_erasure_span(502, "u3", "u3_1", base_start + 501_000, None);
            s_u3.output_text = "gammathreeonly".to_string();
            s_u3.embedding = Some(u3_vec.clone());
            detached.ingest_spans(vec![s_post, s_u3]).unwrap();
            detached.flush().unwrap();
            drop(detached);
        }

        // Restore pre-delete fulltext.tidx & vectors.thnsw containing u1_1..u1_5 (while
        // vectors.tivf already still holds u1_1..u1_5) so crash point 3 tests cleaning saved
        // indexes after the note has already been removed!
        {
            let idx_dir = data_dir.join("indexes");
            fs::copy(saved_idx_dir.join("fulltext.tidx"), idx_dir.join("fulltext.tidx")).unwrap();
            fs::copy(saved_idx_dir.join("vectors.thnsw"), idx_dir.join("vectors.thnsw")).unwrap();
        }

        // Replace K by K2 in the bucket.
        fail_reads.store(false, Ordering::Release);
        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        let mut entry_k2 = entry_k.clone();
        entry_k2.object_key = format!("{prefix}/segments/seg_{:08}_k2.tseg", entry_k.segment_id);
        raw_store
            .put(&entry_k2.object_key, &raw_store.get(&entry_k.object_key).unwrap())
            .unwrap();
        let old_tidx = tidx_key_for_segment_key(&entry_k.object_key);
        if raw_store.exists(&old_tidx).unwrap() {
            raw_store
                .put(
                    &tidx_key_for_segment_key(&entry_k2.object_key),
                    &raw_store.get(&old_tidx).unwrap(),
                )
                .unwrap();
        }
        catalog
            .replace_segments_cas(
                None,
                std::slice::from_ref(&entry_k.object_key),
                std::slice::from_ref(&entry_k2),
                0,
                16,
            )
            .unwrap();

        // Spawn crash child armed at `point`.
        let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
            .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
            .env(WAITING_ERASURE_CRASH_DIR_ENV, &data_dir)
            .env(WAITING_ERASURE_CRASH_STORE_ENV, &store_dir)
            .env(crate::fault_hooks::ABORT_AT_ENV, point)
            .output()
            .expect("spawn waiting_erasure crash child");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(&format!("crash point '{point}' reached")),
            "child must abort at '{point}'; status={:?}, stderr={stderr}",
            out.status
        );

        // Reopen cleanly after the crash and verify right rows AND clean text + .tivf searches!
        let mut cfg = waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&raw_store),
            prefix,
            node_id,
            None,
        );
        cfg.vector_dim = 16;
        let recovered = TrajectDb::open(cfg.clone())
            .unwrap_or_else(|e| panic!("{point}: recovery open failed: {e}"));
        assert!(
            !data_dir
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists(),
            "{point}: note must be gone after recovery"
        );
        assert_eq!(
            waiting_erasure_query_rows(&recovered),
            expected_right_rows(),
            "{point}: right rows mismatch after recovery"
        );

        // Text search (both SQL SEARCH_TEXT and in-memory FullTextIndex) must return 0 u1_1..u1_5.
        let ft_sql = recovered
            .query("SELECT name FROM spans WHERE SEARCH_TEXT('alphauoneonly')")
            .unwrap();
        assert_eq!(
            ft_sql.rows.len(),
            0,
            "{point}: SEARCH_TEXT must return 0 erased u1 rows, got {:?}",
            ft_sql.rows
        );
        {
            let inner = recovered.inner.read().unwrap();
            let idx = inner.indexes.read().unwrap();
            let direct_ft_hits = idx.fulltext.search("alphauoneonly", 20);
            assert!(
                direct_ft_hits.is_empty(),
                "{point}: fulltext index itself must hold 0 erased u1 docs: {direct_ft_hits:?}"
            );
            let surviving_ft_hits = idx.fulltext.search("betautwoonly", 20);
            assert_eq!(
                surviving_ft_hits.len(),
                5,
                "{point}: fulltext index must retain all 5 u2 docs"
            );
        }

        // .tivf vector search must answer from "ivf" and return 0 u1_1..u1_5 IDs!
        let (ivf_hits, _, idx_kind) = recovered
            .search_vector_ivf_reporting_index(&u1_vec, 20, 2, None)
            .unwrap();
        assert_eq!(idx_kind, "ivf", "{point}: vector search must use .tivf");
        assert!(
            ivf_hits.iter().all(|h| !u1_ids.contains(&(h.trace_id, h.span_id))),
            "{point}: .tivf search must return no erased u1_1..u1_5 IDs: {ivf_hits:?}"
        );
        drop(recovered);

        // Also check second start and reader after flush.
        let expected = expected_right_rows();
        let expected_bucket: Vec<(String, String)> = (1..=5)
            .map(|i| ("u2".to_string(), format!("u2_{i}")))
            .collect();
        assert_right_rows_everywhere(
            point,
            &data_dir,
            &reader_dir,
            Arc::clone(&raw_store),
            prefix,
            node_id,
            None,
            &expected,
            &expected_bucket,
        );
        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn waiting_erasure_busy_store() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::object_store::LocalFsObjectStore;

    struct BusyStore {
        inner: Arc<dyn ObjectStore>,
        /// Remaining manifest `put_if_none_match` calls where a competing writer takes the epoch
        /// with the same segment list and a different `commit_nonce` (returning `Ok(false)`).
        lose_manifest_writes: AtomicUsize,
        /// Optional segment key whose data-block `get_range` reads (`start < 128`) fail.
        unreadable_data_key: Mutex<Option<String>>,
        /// Recorded `get_range` start offsets per `.tseg` key.
        range_starts: Mutex<HashMap<String, Vec<u64>>>,
    }
    impl ObjectStore for BusyStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            let is_manifest = key.contains("/manifests/v") && key.ends_with(".json");
            if is_manifest {
                let prev = self.lose_manifest_writes.load(Ordering::Acquire);
                if prev > 0
                    && self
                        .lose_manifest_writes
                        .compare_exchange(prev, prev - 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    // Simulate a competing writer winning this epoch while keeping the previous
                    // manifest's segment list (different commit_nonce) so CAS sees `Taken`.
                    if let Some((prefix, _)) = key.split_once("/manifests/") {
                        let catalog = ManifestCatalog::new(Arc::clone(&self.inner), prefix);
                        if let Ok(Some(mut competitor)) = catalog.load_latest() {
                            competitor.parent_epoch = competitor.epoch;
                            competitor.epoch += 1;
                            competitor.commit_nonce =
                                format!("competitor-{}", SpanId::new_random().to_hex());
                            let comp_key = catalog.manifest_key(competitor.epoch);
                            let _ = self
                                .inner
                                .put_if_none_match(&comp_key, &competitor.to_json_bytes());
                            return Ok(false);
                        }
                    }
                }
            }
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            if key.ends_with(".tseg") {
                self.range_starts
                    .lock()
                    .unwrap()
                    .entry(key.to_string())
                    .or_default()
                    .push(start);
                if start < 128
                    && self.unreadable_data_key.lock().unwrap().as_deref() == Some(key)
                {
                    return Err(DbError::Storage(format!(
                        "simulated unreadable segment payload for '{key}'"
                    )));
                }
            }
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let setup_eight_files = |tag: &str| {
        let root = std::env::temp_dir().join(format!(
            "we-busy-{tag}-{}",
            TraceId::new_random().to_hex()
        ));
        let data_dir = root.join("data");
        let store_dir = root.join("store");
        let reader_dir = root.join("reader");
        fs::create_dir_all(&store_dir).unwrap();
        let raw_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
        let fail_reads = Arc::new(AtomicBool::new(false));
        let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
            inner: Arc::clone(&raw_store),
            fail_reads: Arc::clone(&fail_reads),
            fail_writes: Arc::new(AtomicBool::new(false)),
        });
        let prefix = "p";
        let node_id = "n1";
        let base_start = waiting_erasure_base_hour_ns();

        {
            let cfg = waiting_erasure_primary_cfg(
                &data_dir,
                Arc::clone(&faulty_store),
                prefix,
                node_id,
                None,
            );
            let db = TrajectDb::open(cfg).unwrap();
            for i in 1u64..=8 {
                db.ingest_spans(vec![
                    waiting_erasure_span(
                        i,
                        "u1",
                        &format!("u1_{i}"),
                        base_start + i * 1_000,
                        None,
                    ),
                    waiting_erasure_span(
                        100 + i,
                        "u2",
                        &format!("u2_{i}"),
                        base_start + (100 + i) * 1_000,
                        None,
                    ),
                ])
                .unwrap();
                db.flush().unwrap();
            }
            fail_reads.store(true, Ordering::Release);
            assert!(db.delete_user_data("u1").is_err());
        }
        {
            let detached =
                TrajectDb::open(waiting_erasure_detached_cfg(&data_dir, node_id, None)).unwrap();
            detached
                .ingest_spans(vec![
                    waiting_erasure_span(501, "u1", "u1_post", base_start + 500_000, None),
                    waiting_erasure_span(502, "u3", "u3_1", base_start + 501_000, None),
                ])
                .unwrap();
            detached.flush().unwrap();
            drop(detached);
        }
        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        let keys: Vec<String> = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(raw_store.as_ref())
            .unwrap()
            .into_iter()
            .map(|s| s.object_key)
            .collect();
        assert_eq!(keys.len(), 8);
        (root, data_dir, reader_dir, raw_store, keys)
    };

    let mut expected_eight: Vec<(String, String)> = (1..=8)
        .map(|i| ("u2".to_string(), format!("u2_{i}")))
        .collect();
    expected_eight.push(("u1".to_string(), "u1_post".to_string()));
    expected_eight.push(("u3".to_string(), "u3_1".to_string()));
    expected_eight.sort_by(|a, b| a.1.cmp(&b.1));
    let expected_bucket_eight: Vec<(String, String)> = (1..=8)
        .map(|i| ("u2".to_string(), format!("u2_{i}")))
        .collect();

    // 1. One lost manifest write: opens cleanly, and each of the 8 files is read once.
    {
        let (root, data_dir, reader_dir, raw_store, keys) = setup_eight_files("one-lost");
        let busy = Arc::new(BusyStore {
            inner: Arc::clone(&raw_store),
            lose_manifest_writes: AtomicUsize::new(1),
            unreadable_data_key: Mutex::new(None),
            range_starts: Mutex::new(HashMap::new()),
        });
        let busy_arc: Arc<dyn ObjectStore> = busy.clone();
        let db = TrajectDb::open(waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&busy_arc),
            "p",
            "n1",
            None,
        ))
        .unwrap();
        assert_eq!(busy.lose_manifest_writes.load(Ordering::Acquire), 0);
        assert!(!data_dir.join("segments").join("deferred_gdpr_purges.ledger").exists());
        assert_eq!(waiting_erasure_query_rows(&db), expected_eight);

        let starts_map = busy.range_starts.lock().unwrap();
        for key in &keys {
            let starts = starts_map
                .get(key)
                .unwrap_or_else(|| panic!("expected range reads for {key}"));
            let min_start = *starts.iter().min().unwrap();
            assert!(
                min_start < 128,
                "expected payload read for {key}, min_start={min_start}, starts={starts:?}"
            );
            let payload_read_count = starts.iter().filter(|&&s| s == min_start).count();
            assert_eq!(
                payload_read_count, 1,
                "segment {key} must be read exactly once on one lost manifest write, starts={starts:?}"
            );
        }
        drop(starts_map);
        drop(db);

        assert_right_rows_everywhere(
            "busy_one_lost",
            &data_dir,
            &reader_dir,
            Arc::clone(&raw_store),
            "p",
            "n1",
            None,
            &expected_eight,
            &expected_bucket_eight,
        );
        let _ = fs::remove_dir_all(&root);
    }

    // 2. 16 lost manifest writes: error, note kept, next start succeeds with right rows.
    {
        let (root, data_dir, reader_dir, raw_store, _keys) = setup_eight_files("16-lost");
        let busy = Arc::new(BusyStore {
            inner: Arc::clone(&raw_store),
            lose_manifest_writes: AtomicUsize::new(16),
            unreadable_data_key: Mutex::new(None),
            range_starts: Mutex::new(HashMap::new()),
        });
        let busy_arc: Arc<dyn ObjectStore> = busy.clone();
        let err = match TrajectDb::open(waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&busy_arc),
            "p",
            "n1",
            None,
        )) {
            Ok(_) => panic!("16 lost manifest writes must return an error"),
            Err(e) => e,
        };
        assert!(
            matches!(err, DbError::Storage(_)),
            "expected Storage error after 16 lost manifest writes, got {err:?}"
        );
        assert!(
            data_dir
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists(),
            "note must be kept after 16 lost manifest writes"
        );
        assert_right_rows_everywhere(
            "busy_16_lost_retry",
            &data_dir,
            &reader_dir,
            Arc::clone(&raw_store),
            "p",
            "n1",
            None,
            &expected_eight,
            &expected_bucket_eight,
        );
        let _ = fs::remove_dir_all(&root);
    }

    // 3. Unreadable file: error, note kept, next start succeeds with right rows.
    {
        let (root, data_dir, reader_dir, raw_store, keys) = setup_eight_files("unreadable");
        let busy = Arc::new(BusyStore {
            inner: Arc::clone(&raw_store),
            lose_manifest_writes: AtomicUsize::new(0),
            unreadable_data_key: Mutex::new(Some(keys[4].clone())),
            range_starts: Mutex::new(HashMap::new()),
        });
        let busy_arc: Arc<dyn ObjectStore> = busy.clone();
        let err = match TrajectDb::open(waiting_erasure_primary_cfg(
            &data_dir,
            Arc::clone(&busy_arc),
            "p",
            "n1",
            None,
        )) {
            Ok(_) => panic!("unreadable segment payload must return an error"),
            Err(e) => e,
        };
        assert!(
            matches!(err, DbError::Storage(_)),
            "expected Storage error on unreadable file, got {err:?}"
        );
        assert!(
            data_dir
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists(),
            "note must be kept after unreadable file error"
        );
        assert_right_rows_everywhere(
            "busy_unreadable_retry",
            &data_dir,
            &reader_dir,
            Arc::clone(&raw_store),
            "p",
            "n1",
            None,
            &expected_eight,
            &expected_bucket_eight,
        );
        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn waiting_erasure_wrong_start() {
    use crate::storage::compactor::ManifestCatalog;

    let st = build_setup_s("wrong-start", false, false, None, None);
    let note_path = st.data_dir.join("segments").join("deferred_gdpr_purges.ledger");
    let note_before = fs::read(&note_path).unwrap();

    // 1. Bucket later without --object-store-primary (Step 6): error, note & K unchanged.
    {
        let mut cfg = waiting_erasure_detached_cfg(&st.data_dir, &st.node_id, None);
        cfg.cold_store = Some(Arc::clone(&st.raw_store));
        cfg.object_store_primary = false;
        let err = match TrajectDb::open(cfg) {
            Ok(_) => panic!("start with bucket but without --object-store-primary must fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, DbError::InvalidArgument(_)),
            "expected InvalidArgument, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("--object-store-primary") && msg.contains(&st.prefix),
            "error must ask for --object-store-primary and the right prefix: {msg}"
        );
        assert!(!msg.contains("u1"), "error must not print user IDs: {msg}");
        assert_eq!(fs::read(&note_path).unwrap(), note_before, "note must be unchanged");
        assert!(st.raw_store.exists(&st.old_k_key).unwrap(), "K must be unchanged");
    }

    // 2. --object-store-primary with wrong prefix that has NO list of its own (Step 4 First):
    //    error, note & K unchanged.
    {
        let wrong_empty_cfg = waiting_erasure_primary_cfg(
            &st.data_dir,
            Arc::clone(&st.raw_store),
            "wrong_empty",
            &st.node_id,
            None,
        );
        let err = match TrajectDb::open(wrong_empty_cfg) {
            Ok(_) => panic!("wrong prefix (empty) must fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, DbError::InvalidArgument(_)),
            "expected InvalidArgument for wrong empty prefix, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("--object-store-primary") && msg.contains(&st.prefix),
            "error must ask for --object-store-primary and the right prefix: {msg}"
        );
        assert!(!msg.contains("u1"), "error must not print user IDs: {msg}");
        assert_eq!(fs::read(&note_path).unwrap(), note_before, "note must be unchanged");
        assert!(st.raw_store.exists(&st.old_k_key).unwrap(), "K must be unchanged");
    }

    // 3. --object-store-primary with wrong prefix that HAS a list owned by n1 of its own (Step 4 First):
    //    error, note, K, and wrong prefix's own list all unchanged.
    {
        let other_dir = st.root.join("other_prefix_dir");
        let other_prefix = "wrong_owned";
        let other_cfg = waiting_erasure_primary_cfg(
            &other_dir,
            Arc::clone(&st.raw_store),
            other_prefix,
            &st.node_id,
            None,
        );
        let odb = TrajectDb::open(other_cfg).unwrap();
        odb.ingest_spans(vec![waiting_erasure_span(
            900,
            "other_u",
            "other_1",
            waiting_erasure_base_hour_ns() + 900_000,
            None,
        )])
        .unwrap();
        odb.flush().unwrap();
        drop(odb);

        let other_catalog = ManifestCatalog::new(Arc::clone(&st.raw_store), other_prefix);
        let other_epoch_before = other_catalog.load_latest().unwrap().unwrap().epoch;

        let wrong_owned_cfg = waiting_erasure_primary_cfg(
            &st.data_dir,
            Arc::clone(&st.raw_store),
            other_prefix,
            &st.node_id,
            None,
        );
        let err = match TrajectDb::open(wrong_owned_cfg) {
            Ok(_) => panic!("wrong prefix with its own n1 list must fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, DbError::InvalidArgument(_)),
            "expected InvalidArgument for wrong owned prefix, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("--object-store-primary") && msg.contains(&st.prefix),
            "error must ask for --object-store-primary and the right prefix: {msg}"
        );
        assert!(!msg.contains("u1"), "error must not print user IDs: {msg}");
        assert_eq!(fs::read(&note_path).unwrap(), note_before, "note must be unchanged");
        assert!(st.raw_store.exists(&st.old_k_key).unwrap(), "K must be unchanged");
        assert_eq!(
            other_catalog.load_latest().unwrap().unwrap().epoch,
            other_epoch_before,
            "wrong prefix's own manifest must remain unchanged"
        );
    }

    // 4. Right start with --object-store-primary and the right prefix succeeds with right rows!
    let expected = expected_right_rows();
    let expected_bucket: Vec<(String, String)> = (1..=5)
        .map(|i| ("u2".to_string(), format!("u2_{i}")))
        .collect();
    assert_right_rows_everywhere(
        "waiting_erasure_wrong_start_then_right",
        &st.data_dir,
        &st.reader_dir,
        Arc::clone(&st.raw_store),
        &st.prefix,
        &st.node_id,
        None,
        &expected,
        &expected_bucket,
    );
    assert!(
        !st.raw_store.exists(&st.old_k_key).unwrap(),
        "retired old K must be deleted once right start succeeds"
    );
    let _ = fs::remove_dir_all(&st.root);
}

#[test]
fn restore_from_tape_during_running_query_two_tape_offload_restore_cycle() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_restore_running_query_c3_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let tape1 = dir.join("1.ttape");
    let tape2 = dir.join("2.ttape");

    let db = TrajectDb::open(restore_running_query_config(&dir)).unwrap();
    ingest_named_spans(&db, &["a", "b", "c"], 1);
    assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 1);

    let query_hold = db.inner.read().unwrap().columnar.segments.clone();
    db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", sql_path(&tape1)))
        .unwrap();
    db.query(&format!("RESTORE FROM TAPE '{}'", sql_path(&tape1)))
        .unwrap();
    assert_eq!(count(&db), 3);

    db.query("DELETE FROM spans WHERE name = 'b'").unwrap();
    assert_eq!(count(&db), 2);

    db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", sql_path(&tape2)))
        .unwrap();
    assert_eq!(count(&db), 0);

    db.query(&format!("RESTORE FROM TAPE '{}'", sql_path(&tape1)))
        .unwrap();
    assert_eq!(count(&db), 3, "count must be 3 while running query still holds old handle");

    drop(query_hold);
    assert_eq!(count(&db), 3, "count must remain 3 after running query ends");
    drop(db);

    let reopened = TrajectDb::open(restore_running_query_config(&dir)).unwrap();
    assert_eq!(count(&reopened), 3, "count must remain 3 after reopening");
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn restore_from_tape_during_running_query_after_optimize_matches_without_query() {
    fn run_case(hold_query: bool) -> i64 {
        let dir = std::env::temp_dir().join(format!(
            "tdb_restore_running_query_opt_{hold_query}_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tape1 = dir.join("1.ttape");

        let db = TrajectDb::open(restore_running_query_config(&dir)).unwrap();
        ingest_named_spans(&db, &["a", "b"], 1);
        ingest_named_spans(&db, &["c"], 3);
        assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 2);

        db.query(&format!("ARCHIVE TO TAPE '{}'", sql_path(&tape1)))
            .unwrap();
        let query_hold = hold_query.then(|| db.inner.read().unwrap().columnar.segments.clone());

        db.query("OPTIMIZE TABLE spans").unwrap();
        assert_eq!(db.inner.read().unwrap().columnar.segments.len(), 1);

        db.query(&format!("RESTORE FROM TAPE '{}'", sql_path(&tape1)))
            .unwrap();
        drop(query_hold);
        drop(db);

        let reopened = TrajectDb::open(restore_running_query_config(&dir)).unwrap();
        let total = count(&reopened);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
        total
    }

    let without_clone = run_case(false);
    let with_clone = run_case(true);
    assert_eq!(with_clone, without_clone);
    assert!(with_clone > 0);
}

#[test]
fn retention_crash_keeps_living_version() {
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::tiering::RetentionPolicy;

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("ret-crash-living-ver-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("ret-crash-living-ver-store-{nonce}"));
    let dir_r1 = std::env::temp_dir().join(format!("ret-crash-living-ver-r1-{nonce}"));
    let store_r1 = std::env::temp_dir().join(format!("ret-crash-living-ver-store-r1-{nonce}"));
    let dir_r2 = std::env::temp_dir().join(format!("ret-crash-living-ver-r2-{nonce}"));
    let store_r2 = std::env::temp_dir().join(format!("ret-crash-living-ver-store-r2-{nonce}"));

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let vec1 = vec![1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let vec2 = vec![0.0f32, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let vec_recent = vec![0.0f32, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let vec_anchor = vec![0.0f32, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];

    let s_tid = TraceId::new_random();
    let s_sid = SpanId::new_random();
    let recent_tid = TraceId::new_random();
    let recent_sid = SpanId::new_random();
    let anchor_tid = TraceId::new_random();
    let anchor_sid = SpanId::new_random();

    {
        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();

        // Segment 1 (bucket-only): S version 1 beside recent spans so this segment does not expire.
        let mut s_v1 = Span {
            trace_id: s_tid,
            span_id: s_sid,
            user_id: "u1".into(),
            name: "s_v1".into(),
            start_ns: old_ns,
            end_ns: old_ns + 500,
            embedding: Some(vec1.clone()),
            ..Span::default()
        };
        s_v1.attributes
            .insert("_version".into(), JsonValue::Int(1));
        let recent = Span {
            trace_id: recent_tid,
            span_id: recent_sid,
            user_id: "u1".into(),
            name: "recent".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(vec_recent.clone()),
            ..Span::default()
        };
        let anchor = Span {
            trace_id: anchor_tid,
            span_id: anchor_sid,
            user_id: "u1".into(),
            name: "anchor_v2_dir".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(vec_anchor.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![s_v1, recent, anchor]).unwrap();
        db.flush().unwrap();

        // Segment 2 (bucket-only): S version 2 alone in an old file that expires.
        let mut s_v2 = Span {
            trace_id: s_tid,
            span_id: s_sid,
            user_id: "u1".into(),
            name: "s_v2".into(),
            start_ns: old_ns,
            end_ns: old_ns + 500,
            embedding: Some(vec2.clone()),
            ..Span::default()
        };
        s_v2.attributes
            .insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans(vec![s_v2]).unwrap();
        db.flush().unwrap();

        let ivf_items = vec![
            IvfVectorItem {
                trace_id: s_tid,
                span_id: s_sid,
                tenant_id: String::new(),
                vector: vec2.clone(),
            },
            IvfVectorItem {
                trace_id: recent_tid,
                span_id: recent_sid,
                tenant_id: String::new(),
                vector: vec_recent.clone(),
            },
            IvfVectorItem {
                trace_id: anchor_tid,
                span_id: anchor_sid,
                tenant_id: String::new(),
                vector: vec_anchor.clone(),
            },
        ];
        db.build_ivf_vector_index(
            &ivf_items,
            &IvfBuildConfig {
                dim: 8,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                store_exact_f32: true,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        // Sanity check: before expiry, S is indexed by vector 2 in `.tivf`.
        let (pre_hits, _) = db.search_vector_ivf(&vec2, 5, 4, None).unwrap();
        assert!(
            pre_hits
                .iter()
                .any(|h| h.trace_id == s_tid && h.span_id == s_sid && h.similarity > 0.99),
            "before expiry, S must match vector 2 in IVF"
        );

        db.set_retention_policy(RetentionPolicy {
            policy_id: "expire_old_only".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();
    }

    // Crash after writing the retention WAL record and before remote manifest commit.
    run_apply_retention_osp_crash_child(
        &dir,
        &store_dir,
        "purge_mounted_before_remote_manifest_commit",
    );

    let assert_s_is_v1 = |db: &TrajectDb, stage: &str| {
        let (hits_v1, _) = db.search_vector_ivf(&vec1, 5, 4, None).unwrap();
        let s_v1_hit = hits_v1
            .iter()
            .find(|h| h.trace_id == s_tid && h.span_id == s_sid);
        assert!(
            s_v1_hit.is_some_and(|h| h.similarity > 0.99),
            "{stage}: S must be found by vector 1 (hits={hits_v1:?})"
        );
        let (hits_v2, _) = db.search_vector_ivf(&vec2, 5, 4, None).unwrap();
        let s_v2_high = hits_v2
            .iter()
            .any(|h| h.trace_id == s_tid && h.span_id == s_sid && h.similarity > 0.5);
        assert!(
            !s_v2_high,
            "{stage}: S must NOT match vector 2 after version 2 expired (hits={hits_v2:?})"
        );
        assert_eq!(
            hits_v2[0].span_id, anchor_sid,
            "{stage}: top hit for vector 2 must be anchor, not S"
        );
    };

    // Reopen #1 on a copy without flush.
    copy_dir_without_lock(&dir, &dir_r1);
    copy_dir_without_lock(&store_dir, &store_r1);
    {
        let r1 = TrajectDb::open(osp_retention_crash_config(&dir_r1, &store_r1)).unwrap();
        assert_s_is_v1(&r1, "reopen 1");
        // Snapshot directory for reopen #2 without flushing.
        copy_dir_without_lock(&dir_r1, &dir_r2);
        copy_dir_without_lock(&store_r1, &store_r2);
    }

    // Reopen #2 without flush.
    {
        let r2 = TrajectDb::open(osp_retention_crash_config(&dir_r2, &store_r2)).unwrap();
        assert_s_is_v1(&r2, "reopen 2");
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&dir_r1);
    let _ = fs::remove_dir_all(&store_r1);
    let _ = fs::remove_dir_all(&dir_r2);
    let _ = fs::remove_dir_all(&store_r2);
}

#[test]
fn retention_pr1_bucket_no_tivf_crash_before_flush_keeps_s2() {
    use crate::storage::tiering::RetentionPolicy;

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("ret-pr1-bucket-guard-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("ret-pr1-bucket-guard-store-{nonce}"));
    let dir_reopen = std::env::temp_dir().join(format!("ret-pr1-bucket-guard-reopen-{nonce}"));
    let store_reopen =
        std::env::temp_dir().join(format!("ret-pr1-bucket-guard-store-reopen-{nonce}"));

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let vec_s2 = vec![1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let vec_x = vec![0.0f32, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];

    let s2_tid = TraceId::new_random();
    let s2_sid = SpanId::new_random();
    let x_tid = TraceId::new_random();
    let x_sid = SpanId::new_random();

    {
        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
        let s2 = Span {
            trace_id: s2_tid,
            span_id: s2_sid,
            user_id: "u_keep".into(),
            name: "s2".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(vec_s2.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![s2]).unwrap();
        db.flush().unwrap();

        let x = Span {
            trace_id: x_tid,
            span_id: x_sid,
            user_id: "u_old".into(),
            name: "x".into(),
            start_ns: old_ns,
            end_ns: old_ns + 500,
            embedding: Some(vec_x.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![x]).unwrap();
        db.flush().unwrap();

        // Confirm bucket-only files are mounted and no `.tivf` exists.
        assert!(!dir.join("indexes").join("vectors.tivf").exists());
        {
            let inner = db.inner.read().unwrap();
            assert!(
                inner.columnar.segments.iter().any(|s| s.is_cold_remote()),
                "fixture must mount bucket-only cold segments"
            );
        }

        db.set_retention_policy(RetentionPolicy {
            policy_id: "expire_x_only".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();

        // APPLY RETENTION expires X; with bucket files mounted, PR 1 must NOT overwrite
        // `vectors.thnsw` on disk with an index missing bucket files.
        db.query("APPLY RETENTION").unwrap();

        // Simulate kill before next flush: copy directory without calling flush().
        copy_dir_without_lock(&dir, &dir_reopen);
        copy_dir_without_lock(&store_dir, &store_reopen);
    }

    {
        let reopened = TrajectDb::open(osp_retention_crash_config(&dir_reopen, &store_reopen))
            .unwrap();
        let hits_s2 = reopened.search_vector_raw(&vec_s2, 5).unwrap();
        assert!(
            hits_s2
                .iter()
                .any(|h| h.trace_id == s2_tid && h.span_id == s2_sid && h.similarity > 0.99),
            "reopen after kill before next flush must still find S2 (hits={hits_s2:?})"
        );
        let hits_x = reopened.search_vector_raw(&vec_x, 5).unwrap();
        assert!(
            hits_x
                .iter()
                .all(|h| !(h.trace_id == x_tid && h.span_id == x_sid)),
            "reopen must not return expired span X (hits={hits_x:?})"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&dir_reopen);
    let _ = fs::remove_dir_all(&store_reopen);
}

fn unit_vec_dim8(axis: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; 8];
    v[axis % 8] = 1.0;
    v
}

fn plain_cold_tier_config(dir: &std::path::Path, store_dir: &std::path::Path) -> DbConfig {
    let mut cfg = retention_crash_config(dir);
    cfg.cold_store = Some(Arc::new(
        crate::storage::object_store::LocalFsObjectStore::new(store_dir)
            .expect("open LocalFsObjectStore"),
    ));
    cfg.object_store_primary = false;
    cfg
}

#[test]
fn retention_keeps_updated_vector_in_bucket() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::tiering::RetentionPolicy;

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let v_s1 = unit_vec_dim8(0);
    let v_s2 = unit_vec_dim8(1);
    let v_s3 = unit_vec_dim8(2);
    let v_x = unit_vec_dim8(3);
    let v_q = unit_vec_dim8(4);

    for (label, apply_level, expect_kept) in [
        ("direct", None, true),
        ("level_3", Some(3u32), true),
        ("level_2", Some(2u32), false),
        ("level_1", Some(1u32), false),
    ] {
        let nonce = TraceId::new_random().to_hex();
        let dir = std::env::temp_dir().join(format!("ret-keep-upd-{label}-{nonce}"));
        let store_dir = std::env::temp_dir().join(format!("ret-keep-upd-store-{label}-{nonce}"));
        let dir_reopen = std::env::temp_dir().join(format!("ret-keep-upd-reopen-{label}-{nonce}"));
        let store_reopen =
            std::env::temp_dir().join(format!("ret-keep-upd-store-reopen-{label}-{nonce}"));

        let s1_tid = TraceId::new_random();
        let s1_sid = SpanId::new_random();
        let s2_tid = TraceId::new_random();
        let s2_sid = SpanId::new_random();
        let s3_tid = TraceId::new_random();
        let s3_sid = SpanId::new_random();
        let x_tid = TraceId::new_random();
        let x_sid = SpanId::new_random();

        {
            let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
            let mk = |tid, sid, name: &str, ts, ver: Option<i64>, emb: Vec<f32>| {
                let mut sp = Span {
                    trace_id: tid,
                    span_id: sid,
                    user_id: "u1".into(),
                    name: name.into(),
                    start_ns: ts,
                    end_ns: ts + 500,
                    embedding: Some(emb),
                    ..Span::default()
                };
                if let Some(v) = ver {
                    sp.attributes.insert("_version".into(), JsonValue::Int(v));
                }
                sp
            };

            // S1, S2, S3 -> FLUSH (bucket-only)
            db.ingest_spans_lww(vec![
                mk(s1_tid, s1_sid, "s1_v1", now, Some(1), v_s1.clone()),
                mk(s2_tid, s2_sid, "s2", now, Some(1), v_s2.clone()),
                mk(s3_tid, s3_sid, "s3", now, Some(1), v_s3.clone()),
            ])
            .unwrap();
            db.flush().unwrap();

            // Old X -> FLUSH (bucket-only)
            db.ingest_spans(vec![mk(x_tid, x_sid, "old_x", old_ns, None, v_x.clone())])
                .unwrap();
            db.flush().unwrap();

            // Build .tivf with all four.
            let ivf_items = vec![
                IvfVectorItem {
                    trace_id: s1_tid,
                    span_id: s1_sid,
                    tenant_id: String::new(),
                    vector: v_s1.clone(),
                },
                IvfVectorItem {
                    trace_id: s2_tid,
                    span_id: s2_sid,
                    tenant_id: String::new(),
                    vector: v_s2.clone(),
                },
                IvfVectorItem {
                    trace_id: s3_tid,
                    span_id: s3_sid,
                    tenant_id: String::new(),
                    vector: v_s3.clone(),
                },
                IvfVectorItem {
                    trace_id: x_tid,
                    span_id: x_sid,
                    tenant_id: String::new(),
                    vector: v_x.clone(),
                },
            ];
            db.build_ivf_vector_index(
                &ivf_items,
                &IvfBuildConfig {
                    dim: 8,
                    metric: DistanceMetric::Cosine,
                    nlist: 1,
                    store_exact_f32: true,
                    ..IvfBuildConfig::default()
                },
            )
            .unwrap();

            // S1 version 2 with vector q -> FLUSH (bucket-only).
            db.ingest_spans_lww(vec![mk(
                s1_tid,
                s1_sid,
                "s1_v2",
                now,
                Some(2),
                v_q.clone(),
            )])
            .unwrap();
            db.flush().unwrap();

            let (pre_q, _) = db.search_vector_ivf(&v_q, 5, 4, None).unwrap();
            assert!(
                pre_q
                    .iter()
                    .any(|h| h.trace_id == s1_tid && h.span_id == s1_sid && h.similarity > 0.99),
                "{label}: S1 must match q before expiry"
            );

            db.set_retention_policy(RetentionPolicy {
                policy_id: "expire_x_only".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: Some(86_400),
                keep_eval_scores_forever: true,
                rules: vec![],
                created_ns: now,
            })
            .unwrap();

            {
                let _scope = apply_level.map(ApplyLevelScope::enter);
                db.apply_retention(None, None, Some(now)).unwrap();
            }

            let (hits_q, _) = db.search_vector_ivf(&v_q, 5, 4, None).unwrap();
            let (hits_x, _) = db.search_vector_ivf(&v_x, 5, 4, None).unwrap();
            assert!(
                hits_x.iter().all(|h| h.span_id != x_sid),
                "{label}: expired X must never be returned by search_vector_ivf (hits={hits_x:?})"
            );
            assert!(
                hits_q.iter().all(|h| h.span_id != x_sid),
                "{label}: expired X must never be returned for q (hits={hits_q:?})"
            );
            let s1_found = hits_q
                .iter()
                .any(|h| h.trace_id == s1_tid && h.span_id == s1_sid && h.similarity > 0.99);
            assert_eq!(
                s1_found, expect_kept,
                "{label}: live search_vector_ivf(q) S1 presence mismatch (hits={hits_q:?})"
            );

            // Reopen = copy directory without flush.
            copy_dir_without_lock(&dir, &dir_reopen);
            copy_dir_without_lock(&store_dir, &store_reopen);
        }

        if expect_kept {
            let reopened =
                TrajectDb::open(osp_retention_crash_config(&dir_reopen, &store_reopen)).unwrap();
            let (hits_q, _) = reopened.search_vector_ivf(&v_q, 5, 4, None).unwrap();
            let (hits_x, _) = reopened.search_vector_ivf(&v_x, 5, 4, None).unwrap();
            assert!(
                hits_q
                    .iter()
                    .any(|h| h.trace_id == s1_tid && h.span_id == s1_sid && h.similarity > 0.99),
                "{label}: after reopen, search_vector_ivf(q) must return S1 (hits={hits_q:?})"
            );
            assert!(
                hits_x.iter().all(|h| h.span_id != x_sid)
                    && hits_q.iter().all(|h| h.span_id != x_sid),
                "{label}: after reopen, expired X must never be returned"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
        let _ = fs::remove_dir_all(&dir_reopen);
        let _ = fs::remove_dir_all(&store_reopen);
    }
}

#[test]
fn retention_keeps_bucket_vectors_without_tivf_osp_and_plain_cold() {
    use crate::storage::tiering::RetentionPolicy;

    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let v_s1 = unit_vec_dim8(0);
    let v_s2 = unit_vec_dim8(1);
    let v_s3 = unit_vec_dim8(2);
    let v_x = unit_vec_dim8(3);

    for (label, use_osp) in [("object_store_primary", true), ("plain_cold_tier", false)] {
        let nonce = TraceId::new_random().to_hex();
        let dir = std::env::temp_dir().join(format!("ret-no-tivf-{label}-{nonce}"));
        let store_dir = std::env::temp_dir().join(format!("ret-no-tivf-store-{label}-{nonce}"));
        let dir_reopen = std::env::temp_dir().join(format!("ret-no-tivf-reopen-{label}-{nonce}"));
        let store_reopen =
            std::env::temp_dir().join(format!("ret-no-tivf-store-reopen-{label}-{nonce}"));

        let open_cfg = |d: &std::path::Path, s: &std::path::Path| {
            if use_osp {
                osp_retention_crash_config(d, s)
            } else {
                plain_cold_tier_config(d, s)
            }
        };

        let s1_tid = TraceId::new_random();
        let s1_sid = SpanId::new_random();
        let s2_tid = TraceId::new_random();
        let s2_sid = SpanId::new_random();
        let s3_tid = TraceId::new_random();
        let s3_sid = SpanId::new_random();
        let x_tid = TraceId::new_random();
        let x_sid = SpanId::new_random();

        {
            let db = TrajectDb::open(open_cfg(&dir, &store_dir)).unwrap();
            let mk = |tid, sid, name: &str, ts, emb: Vec<f32>| Span {
                trace_id: tid,
                span_id: sid,
                user_id: "u1".into(),
                name: name.into(),
                start_ns: ts,
                end_ns: ts + 500,
                embedding: Some(emb),
                ..Span::default()
            };

            let keep_ts = if use_osp { now } else { cold_ns };
            db.ingest_spans(vec![
                mk(s1_tid, s1_sid, "s1", keep_ts, v_s1.clone()),
                mk(s2_tid, s2_sid, "s2", keep_ts, v_s2.clone()),
                mk(s3_tid, s3_sid, "s3", keep_ts, v_s3.clone()),
            ])
            .unwrap();
            db.flush().unwrap();

            if !use_osp {
                // Offload S1/S2/S3 segment into the plain cold tier before adding old X.
                db.set_retention_policy(RetentionPolicy {
                    policy_id: "offload_cold".into(),
                    warm_after_secs: None,
                    cold_after_secs: Some(3_600),
                    tape_after_secs: None,
                    expire_after_secs: None,
                    keep_eval_scores_forever: true,
                    rules: vec![],
                    created_ns: now,
                })
                .unwrap();
                db.apply_retention(None, None, Some(now)).unwrap();
            }

            {
                let inner = db.inner.read().unwrap();
                assert!(
                    inner.columnar.segments.iter().any(|s| s.is_cold_remote()),
                    "{label}: fixture must have mounted bucket-only cold segment"
                );
            }

            db.ingest_spans(vec![mk(x_tid, x_sid, "old_x", old_ns, v_x.clone())])
                .unwrap();
            db.flush().unwrap();
            assert!(!dir.join("indexes").join("vectors.tivf").exists());

            db.set_retention_policy(RetentionPolicy {
                policy_id: "expire_x_only".into(),
                warm_after_secs: None,
                cold_after_secs: if use_osp { None } else { Some(3_600) },
                tape_after_secs: None,
                expire_after_secs: Some(86_400),
                keep_eval_scores_forever: true,
                rules: vec![],
                created_ns: now,
            })
            .unwrap();
            db.apply_retention(None, None, Some(now)).unwrap();

            let hits_s2 = db.search_vector_raw(&v_s2, 5).unwrap();
            let hits_x = db.search_vector_raw(&v_x, 5).unwrap();
            assert!(
                hits_s2
                    .iter()
                    .any(|h| h.trace_id == s2_tid && h.span_id == s2_sid && h.similarity > 0.99),
                "{label}: search_vector_raw must still find S2 (hits={hits_s2:?})"
            );
            assert!(
                hits_x.iter().all(|h| h.span_id != x_sid),
                "{label}: search_vector_raw must not return expired X (hits={hits_x:?})"
            );

            copy_dir_without_lock(&dir, &dir_reopen);
            copy_dir_without_lock(&store_dir, &store_reopen);
        }

        {
            let reopened = TrajectDb::open(open_cfg(&dir_reopen, &store_reopen)).unwrap();
            let hits_s2 = reopened.search_vector_raw(&v_s2, 5).unwrap();
            let hits_x = reopened.search_vector_raw(&v_x, 5).unwrap();
            assert!(
                hits_s2
                    .iter()
                    .any(|h| h.trace_id == s2_tid && h.span_id == s2_sid && h.similarity > 0.99),
                "{label}: after reopen, search_vector_raw must still find S2 (hits={hits_s2:?})"
            );
            assert!(
                hits_x.iter().all(|h| h.span_id != x_sid),
                "{label}: after reopen, expired X must remain absent"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
        let _ = fs::remove_dir_all(&dir_reopen);
        let _ = fs::remove_dir_all(&store_reopen);
    }
}

#[test]
fn vacuum_keeps_bucket_vectors_with_and_without_tivf_http_and_detached_cold() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::server::http::HttpRequest;
    use crate::server::routes::handle_request;
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::tiering::RetentionPolicy;

    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let v_s1 = unit_vec_dim8(0);
    let v_s2 = unit_vec_dim8(1);
    let v_s3 = unit_vec_dim8(2);
    let v_x = unit_vec_dim8(3);
    let v_q = unit_vec_dim8(4);

    let post_admin_vacuum = |db: &TrajectDb| {
        let mut headers = HashMap::new();
        headers.insert("content-type".into(), "application/json".into());
        let req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/admin/vacuum".into(),
            query: String::new(),
            headers,
            body: b"{}".to_vec(),
        };
        let resp = handle_request(db, &req);
        let text = String::from_utf8_lossy(&resp.body).into_owned();
        assert_eq!(
            resp.status, 200,
            "POST /api/v1/admin/vacuum must return 200, got {}: {text}",
            resp.status
        );
        let parsed = crate::codec::json::parse(&text).expect("parse vacuum JSON");
        assert_eq!(
            parsed.get("indexes_rebuilt"),
            Some(&JsonValue::Bool(true)),
            "POST /api/v1/admin/vacuum must report indexes_rebuilt=true: {text}"
        );
    };

    // Part A: Test 3 fixture with VACUUM (direct, HTTP /api/v1/admin/vacuum, level 3, and levels 1 & 2).
    for (label, via_http, apply_level, expect_kept) in [
        ("direct_vacuum", false, None, true),
        ("http_admin_vacuum", true, None, true),
        ("level_3_vacuum", false, Some(3u32), true),
        ("level_2_vacuum", false, Some(2u32), false),
        ("level_1_vacuum", false, Some(1u32), false),
    ] {
        let nonce = TraceId::new_random().to_hex();
        let dir = std::env::temp_dir().join(format!("vac-tivf-{label}-{nonce}"));
        let store_dir = std::env::temp_dir().join(format!("vac-tivf-store-{label}-{nonce}"));
        let dir_reopen = std::env::temp_dir().join(format!("vac-tivf-reopen-{label}-{nonce}"));
        let store_reopen =
            std::env::temp_dir().join(format!("vac-tivf-store-reopen-{label}-{nonce}"));

        let s1_tid = TraceId::new_random();
        let s1_sid = SpanId::new_random();
        let s2_tid = TraceId::new_random();
        let s2_sid = SpanId::new_random();
        let s3_tid = TraceId::new_random();
        let s3_sid = SpanId::new_random();
        let x_tid = TraceId::new_random();
        let x_sid = SpanId::new_random();

        {
            let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
            let mk = |tid, sid, name: &str, ver: i64, emb: Vec<f32>| {
                let mut sp = Span {
                    trace_id: tid,
                    span_id: sid,
                    user_id: "u1".into(),
                    name: name.into(),
                    start_ns: now,
                    end_ns: now + 500,
                    embedding: Some(emb),
                    ..Span::default()
                };
                sp.attributes.insert("_version".into(), JsonValue::Int(ver));
                sp
            };

            db.ingest_spans_lww(vec![
                mk(s1_tid, s1_sid, "s1_v1", 1, v_s1.clone()),
                mk(s2_tid, s2_sid, "s2", 1, v_s2.clone()),
                mk(s3_tid, s3_sid, "s3", 1, v_s3.clone()),
            ])
            .unwrap();
            db.flush().unwrap();

            db.ingest_spans_lww(vec![mk(x_tid, x_sid, "x", 1, v_x.clone())])
                .unwrap();
            db.flush().unwrap();

            let ivf_items = vec![
                IvfVectorItem {
                    trace_id: s1_tid,
                    span_id: s1_sid,
                    tenant_id: String::new(),
                    vector: v_s1.clone(),
                },
                IvfVectorItem {
                    trace_id: s2_tid,
                    span_id: s2_sid,
                    tenant_id: String::new(),
                    vector: v_s2.clone(),
                },
                IvfVectorItem {
                    trace_id: s3_tid,
                    span_id: s3_sid,
                    tenant_id: String::new(),
                    vector: v_s3.clone(),
                },
                IvfVectorItem {
                    trace_id: x_tid,
                    span_id: x_sid,
                    tenant_id: String::new(),
                    vector: v_x.clone(),
                },
            ];
            db.build_ivf_vector_index(
                &ivf_items,
                &IvfBuildConfig {
                    dim: 8,
                    metric: DistanceMetric::Cosine,
                    nlist: 1,
                    store_exact_f32: true,
                    ..IvfBuildConfig::default()
                },
            )
            .unwrap();

            db.ingest_spans_lww(vec![mk(s1_tid, s1_sid, "s1_v2", 2, v_q.clone())])
                .unwrap();
            db.flush().unwrap();

            {
                let _scope = apply_level.map(ApplyLevelScope::enter);
                if via_http {
                    post_admin_vacuum(&db);
                } else {
                    let rep = db.vacuum().unwrap();
                    assert_eq!(
                        rep.get("indexes_rebuilt"),
                        Some(&JsonValue::Bool(true)),
                        "{label}: vacuum must report indexes_rebuilt=true"
                    );
                }
            }

            let (hits_q, _) = db.search_vector_ivf(&v_q, 5, 4, None).unwrap();
            let s1_found = hits_q
                .iter()
                .any(|h| h.trace_id == s1_tid && h.span_id == s1_sid && h.similarity > 0.99);
            assert_eq!(
                s1_found, expect_kept,
                "{label}: live search_vector_ivf(q) S1 presence mismatch (hits={hits_q:?})"
            );

            copy_dir_without_lock(&dir, &dir_reopen);
            copy_dir_without_lock(&store_dir, &store_reopen);
        }

        if expect_kept {
            let reopened =
                TrajectDb::open(osp_retention_crash_config(&dir_reopen, &store_reopen)).unwrap();
            let (hits_q, _) = reopened.search_vector_ivf(&v_q, 5, 4, None).unwrap();
            assert!(
                hits_q
                    .iter()
                    .any(|h| h.trace_id == s1_tid && h.span_id == s1_sid && h.similarity > 0.99),
                "{label}: after reopen, search_vector_ivf(q) must return S1 (hits={hits_q:?})"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
        let _ = fs::remove_dir_all(&dir_reopen);
        let _ = fs::remove_dir_all(&store_reopen);
    }

    // Part B: Test 4 fixture (no .tivf, search_vector_raw) with VACUUM & HTTP /api/v1/admin/vacuum
    // on both --object-store-primary and plain cold tier, PLUS open without cold store -> VACUUM -> reopen with cold store.
    for (label, use_osp) in [("osp", true), ("plain_cold", false)] {
        let nonce = TraceId::new_random().to_hex();
        let dir = std::env::temp_dir().join(format!("vac-raw-{label}-{nonce}"));
        let store_dir = std::env::temp_dir().join(format!("vac-raw-store-{label}-{nonce}"));
        let dir_reopen = std::env::temp_dir().join(format!("vac-raw-reopen-{label}-{nonce}"));
        let store_reopen =
            std::env::temp_dir().join(format!("vac-raw-store-reopen-{label}-{nonce}"));
        let dir_detached = std::env::temp_dir().join(format!("vac-raw-det-{label}-{nonce}"));
        let store_detached =
            std::env::temp_dir().join(format!("vac-raw-det-store-{label}-{nonce}"));
        let dir_reattached = std::env::temp_dir().join(format!("vac-raw-reatt-{label}-{nonce}"));
        let store_reattached =
            std::env::temp_dir().join(format!("vac-raw-reatt-store-{label}-{nonce}"));

        let open_cfg = |d: &std::path::Path, s: &std::path::Path| {
            if use_osp {
                osp_retention_crash_config(d, s)
            } else {
                plain_cold_tier_config(d, s)
            }
        };

        let s2_tid = TraceId::new_random();
        let s2_sid = SpanId::new_random();

        {
            let db = TrajectDb::open(open_cfg(&dir, &store_dir)).unwrap();
            let sp = Span {
                trace_id: s2_tid,
                span_id: s2_sid,
                user_id: "u1".into(),
                name: "s2".into(),
                start_ns: if use_osp { now } else { cold_ns },
                end_ns: (if use_osp { now } else { cold_ns }) + 500,
                embedding: Some(v_s2.clone()),
                ..Span::default()
            };
            db.ingest_spans(vec![sp]).unwrap();
            db.flush().unwrap();

            if !use_osp {
                db.set_retention_policy(RetentionPolicy {
                    policy_id: "offload_cold".into(),
                    warm_after_secs: None,
                    cold_after_secs: Some(3_600),
                    tape_after_secs: None,
                    expire_after_secs: None,
                    keep_eval_scores_forever: true,
                    rules: vec![],
                    created_ns: now,
                })
                .unwrap();
                db.apply_retention(None, None, Some(now)).unwrap();
            }

            // Snapshot directory for the detached-cold-store subtest.
            copy_dir_without_lock(&dir, &dir_detached);
            copy_dir_without_lock(&store_dir, &store_detached);

            // Live POST /api/v1/admin/vacuum with bucket files mounted.
            post_admin_vacuum(&db);
            let hits = db.search_vector_raw(&v_s2, 5).unwrap();
            assert!(
                hits.iter()
                    .any(|h| h.trace_id == s2_tid && h.span_id == s2_sid && h.similarity > 0.99),
                "{label}: POST /api/v1/admin/vacuum must keep bucket S2 (hits={hits:?})"
            );
            copy_dir_without_lock(&dir, &dir_reopen);
            copy_dir_without_lock(&store_dir, &store_reopen);
        }

        {
            let reopened = TrajectDb::open(open_cfg(&dir_reopen, &store_reopen)).unwrap();
            let hits = reopened.search_vector_raw(&v_s2, 5).unwrap();
            assert!(
                hits.iter()
                    .any(|h| h.trace_id == s2_tid && h.span_id == s2_sid && h.similarity > 0.99),
                "{label}: reopen after VACUUM must still find bucket S2 (hits={hits:?})"
            );
        }

        // Opened WITHOUT the cold store -> VACUUM -> reopen WITH the cold store -> vector found!
        {
            let mut det_cfg = retention_crash_config(&dir_detached);
            det_cfg.cold_store = None;
            det_cfg.object_store_primary = false;
            let det_db = TrajectDb::open(det_cfg).unwrap();
            assert!(
                det_db.has_pending_cold_segments().unwrap(),
                "{label}: opening without cold store must leave pending cold segments"
            );
            let rep = det_db.vacuum().unwrap();
            assert_eq!(
                rep.get("indexes_rebuilt"),
                Some(&JsonValue::Bool(true)),
                "{label}: detached VACUUM must report indexes_rebuilt=true"
            );
            copy_dir_without_lock(&dir_detached, &dir_reattached);
            copy_dir_without_lock(&store_detached, &store_reattached);
        }

        {
            let reattached = TrajectDb::open(open_cfg(&dir_reattached, &store_reattached)).unwrap();
            let hits = reattached.search_vector_raw(&v_s2, 5).unwrap();
            assert!(
                hits.iter()
                    .any(|h| h.trace_id == s2_tid && h.span_id == s2_sid && h.similarity > 0.99),
                "{label}: reopen WITH cold store after detached VACUUM must still find S2 (hits={hits:?})"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
        let _ = fs::remove_dir_all(&dir_reopen);
        let _ = fs::remove_dir_all(&store_reopen);
        let _ = fs::remove_dir_all(&dir_detached);
        let _ = fs::remove_dir_all(&store_detached);
        let _ = fs::remove_dir_all(&dir_reattached);
        let _ = fs::remove_dir_all(&store_reattached);
    }

    // Part C: Remote `.tivf` stays attached and masked across VACUUM when bucket files are mounted.
    {
        let nonce = TraceId::new_random().to_hex();
        let build_dir = std::env::temp_dir().join(format!("vac-rem-ivf-build-{nonce}"));
        let dir = std::env::temp_dir().join(format!("vac-rem-ivf-db-{nonce}"));
        let store_dir = std::env::temp_dir().join(format!("vac-rem-ivf-store-{nonce}"));
        let store = Arc::new(
            crate::storage::object_store::LocalFsObjectStore::new(&store_dir).unwrap(),
        );
        let k_tid = TraceId::new_random();
        let k_sid = SpanId::new_random();
        let x_tid = TraceId::new_random();
        let x_sid = SpanId::new_random();
        let remote_bytes = {
            let src = TrajectDb::open(retention_crash_config(&build_dir)).unwrap();
            src.build_ivf_vector_index(
                &[
                    IvfVectorItem {
                        trace_id: k_tid,
                        span_id: k_sid,
                        tenant_id: String::new(),
                        vector: v_s2.clone(),
                    },
                    IvfVectorItem {
                        trace_id: x_tid,
                        span_id: x_sid,
                        tenant_id: String::new(),
                        vector: v_x.clone(),
                    },
                ],
                &IvfBuildConfig {
                    dim: 8,
                    metric: DistanceMetric::Cosine,
                    nlist: 1,
                    store_exact_f32: true,
                    ..IvfBuildConfig::default()
                },
            )
            .unwrap();
            IvfVectorIndex::publish_file_to_object_store(
                &build_dir.join("indexes").join("vectors.tivf"),
                store.as_ref(),
                "remote/vacuum_keep_bucket.tivf",
            )
            .unwrap()
        };

        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
        let mut sp_k = Span {
            trace_id: k_tid,
            span_id: k_sid,
            user_id: "u1".into(),
            name: "k".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(v_s2.clone()),
            ..Span::default()
        };
        sp_k.attributes.insert("_version".into(), JsonValue::Int(1));
        let mut sp_x = Span {
            trace_id: x_tid,
            span_id: x_sid,
            user_id: "u1".into(),
            name: "x".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(v_x.clone()),
            ..Span::default()
        };
        sp_x.attributes.insert("_version".into(), JsonValue::Int(1));
        db.ingest_spans_lww(vec![sp_k, sp_x]).unwrap();
        db.flush().unwrap();
        db.attach_remote_ivf_vector_index(
            "remote/vacuum_keep_bucket.tivf",
            remote_bytes,
            store.clone(),
        )
        .unwrap();

        let mut del_x = Span {
            trace_id: x_tid,
            span_id: x_sid,
            user_id: "u1".into(),
            name: "x_del".into(),
            start_ns: now + 1_000,
            end_ns: now + 1_500,
            ..Span::default()
        };
        del_x.attributes.insert("_version".into(), JsonValue::Int(2));
        del_x
            .attributes
            .insert("is_deleted".into(), JsonValue::Bool(true));
        db.ingest_spans_lww(vec![del_x]).unwrap();

        let rep = db.vacuum().unwrap();
        assert_eq!(rep.get("indexes_rebuilt"), Some(&JsonValue::Bool(true)));
        assert!(
            db.ivf_vector_summary().unwrap().is_some_and(|s| s.is_remote),
            "VACUUM with bucket files must leave remote .tivf attached and masked"
        );
        let (hits_k, _) = db.search_vector_ivf(&v_s2, 5, 4, None).unwrap();
        assert!(
            hits_k
                .iter()
                .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
            "remote .tivf after VACUUM must still find living k (hits={hits_k:?})"
        );
        let (hits_x, _) = db.search_vector_ivf(&v_x, 5, 4, None).unwrap();
        assert!(
            hits_x.iter().all(|h| h.span_id != x_sid),
            "remote .tivf after VACUUM must keep deleted x masked (hits={hits_x:?})"
        );

        drop(db);
        let _ = fs::remove_dir_all(&build_dir);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
    }
}

#[test]
fn retention_without_crash_keeps_living_version() {
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::tiering::RetentionPolicy;

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("ret-nocrash-living-ver-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("ret-nocrash-living-ver-store-{nonce}"));
    let dir_r1 = std::env::temp_dir().join(format!("ret-nocrash-living-ver-r1-{nonce}"));
    let store_r1 = std::env::temp_dir().join(format!("ret-nocrash-living-ver-store-r1-{nonce}"));
    let dir_r2 = std::env::temp_dir().join(format!("ret-nocrash-living-ver-r2-{nonce}"));
    let store_r2 = std::env::temp_dir().join(format!("ret-nocrash-living-ver-store-r2-{nonce}"));

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let vec1 = unit_vec_dim8(0);
    let vec2 = unit_vec_dim8(1);
    let vec_recent = unit_vec_dim8(2);
    let vec_anchor = unit_vec_dim8(1);

    let s_tid = TraceId::new_random();
    let s_sid = SpanId::new_random();
    let recent_tid = TraceId::new_random();
    let recent_sid = SpanId::new_random();
    let anchor_tid = TraceId::new_random();
    let anchor_sid = SpanId::new_random();

    let assert_s_is_v1 = |db: &TrajectDb, stage: &str| {
        let (hits_v1, _) = db.search_vector_ivf(&vec1, 5, 4, None).unwrap();
        let s_v1_hit = hits_v1
            .iter()
            .find(|h| h.trace_id == s_tid && h.span_id == s_sid);
        assert!(
            s_v1_hit.is_some_and(|h| h.similarity > 0.99),
            "{stage}: S must be found by vector 1 (hits={hits_v1:?})"
        );
        let (hits_v2, _) = db.search_vector_ivf(&vec2, 5, 4, None).unwrap();
        let s_v2_high = hits_v2
            .iter()
            .any(|h| h.trace_id == s_tid && h.span_id == s_sid && h.similarity > 0.5);
        assert!(
            !s_v2_high,
            "{stage}: S must NOT match vector 2 after version 2 expired (hits={hits_v2:?})"
        );
        assert_eq!(
            hits_v2[0].span_id, anchor_sid,
            "{stage}: top hit for vector 2 must be anchor, not S"
        );
    };

    {
        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();

        let mut s_v1 = Span {
            trace_id: s_tid,
            span_id: s_sid,
            user_id: "u1".into(),
            name: "s_v1".into(),
            start_ns: old_ns,
            end_ns: old_ns + 500,
            embedding: Some(vec1.clone()),
            ..Span::default()
        };
        s_v1.attributes.insert("_version".into(), JsonValue::Int(1));
        let recent = Span {
            trace_id: recent_tid,
            span_id: recent_sid,
            user_id: "u1".into(),
            name: "recent".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(vec_recent.clone()),
            ..Span::default()
        };
        let anchor = Span {
            trace_id: anchor_tid,
            span_id: anchor_sid,
            user_id: "u1".into(),
            name: "anchor_v2_dir".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(vec_anchor.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![s_v1, recent, anchor]).unwrap();
        db.flush().unwrap();

        let mut s_v2 = Span {
            trace_id: s_tid,
            span_id: s_sid,
            user_id: "u1".into(),
            name: "s_v2".into(),
            start_ns: old_ns,
            end_ns: old_ns + 500,
            embedding: Some(vec2.clone()),
            ..Span::default()
        };
        s_v2.attributes.insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans(vec![s_v2]).unwrap();
        db.flush().unwrap();

        let ivf_items = vec![
            IvfVectorItem {
                trace_id: s_tid,
                span_id: s_sid,
                tenant_id: String::new(),
                vector: vec2.clone(),
            },
            IvfVectorItem {
                trace_id: recent_tid,
                span_id: recent_sid,
                tenant_id: String::new(),
                vector: vec_recent.clone(),
            },
            IvfVectorItem {
                trace_id: anchor_tid,
                span_id: anchor_sid,
                tenant_id: String::new(),
                vector: vec_anchor.clone(),
            },
        ];
        db.build_ivf_vector_index(
            &ivf_items,
            &IvfBuildConfig {
                dim: 8,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                store_exact_f32: true,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "expire_old_only".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();

        db.query("APPLY RETENTION").unwrap();
        assert_s_is_v1(&db, "live after APPLY RETENTION");

        copy_dir_without_lock(&dir, &dir_r1);
        copy_dir_without_lock(&store_dir, &store_r1);
    }

    {
        let r1 = TrajectDb::open(osp_retention_crash_config(&dir_r1, &store_r1)).unwrap();
        assert_s_is_v1(&r1, "reopen 1");
        copy_dir_without_lock(&dir_r1, &dir_r2);
        copy_dir_without_lock(&store_r1, &store_r2);
    }

    {
        let r2 = TrajectDb::open(osp_retention_crash_config(&dir_r2, &store_r2)).unwrap();
        assert_s_is_v1(&r2, "reopen 2");
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&dir_r1);
    let _ = fs::remove_dir_all(&store_r1);
    let _ = fs::remove_dir_all(&dir_r2);
    let _ = fs::remove_dir_all(&store_r2);
}

#[test]
fn retention_unreadable_other_version_file_succeeds_and_removes_id() {
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::tiering::RetentionPolicy;

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("ret-unread-other-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("ret-unread-other-store-{nonce}"));

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let vec_keep = unit_vec_dim8(0);
    let vec1 = unit_vec_dim8(1);
    let vec2 = unit_vec_dim8(2);
    let vec_recent = unit_vec_dim8(3);

    let keep_tid = TraceId::new_random();
    let keep_sid = SpanId::new_random();
    let s_tid = TraceId::new_random();
    let s_sid = SpanId::new_random();
    let recent_tid = TraceId::new_random();
    let recent_sid = SpanId::new_random();

    {
        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();

        // Segment 0: unrelated living span in a readable bucket file.
        let keep_sp = Span {
            trace_id: keep_tid,
            span_id: keep_sid,
            user_id: "u1".into(),
            name: "keep_other".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(vec_keep.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![keep_sp]).unwrap();
        db.flush().unwrap();

        // Segment 1: S version 1 beside a recent span (does not expire).
        let mut s_v1 = Span {
            trace_id: s_tid,
            span_id: s_sid,
            user_id: "u1".into(),
            name: "s_v1".into(),
            start_ns: old_ns,
            end_ns: old_ns + 500,
            embedding: Some(vec1.clone()),
            ..Span::default()
        };
        s_v1.attributes.insert("_version".into(), JsonValue::Int(1));
        let recent = Span {
            trace_id: recent_tid,
            span_id: recent_sid,
            user_id: "u1".into(),
            name: "recent".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(vec_recent.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![s_v1, recent]).unwrap();
        db.flush().unwrap();

        let seg1_remote_key = {
            let inner = db.inner.read().unwrap();
            inner
                .columnar
                .segments
                .iter()
                .find(|s| {
                    s.zonemap.may_match_trace(&s_tid) && s.zonemap.may_match_span(&s_sid)
                })
                .and_then(|s| s.remote_key.clone())
                .expect("segment 1 must have a remote_key")
        };

        // Segment 2: S version 2 alone in an old file (expires).
        let mut s_v2 = Span {
            trace_id: s_tid,
            span_id: s_sid,
            user_id: "u1".into(),
            name: "s_v2".into(),
            start_ns: old_ns,
            end_ns: old_ns + 500,
            embedding: Some(vec2.clone()),
            ..Span::default()
        };
        s_v2.attributes.insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans(vec![s_v2]).unwrap();
        db.flush().unwrap();

        let ivf_items = vec![
            IvfVectorItem {
                trace_id: keep_tid,
                span_id: keep_sid,
                tenant_id: String::new(),
                vector: vec_keep.clone(),
            },
            IvfVectorItem {
                trace_id: s_tid,
                span_id: s_sid,
                tenant_id: String::new(),
                vector: vec2.clone(),
            },
            IvfVectorItem {
                trace_id: recent_tid,
                span_id: recent_sid,
                tenant_id: String::new(),
                vector: vec_recent.clone(),
            },
        ];
        db.build_ivf_vector_index(
            &ivf_items,
            &IvfBuildConfig {
                dim: 8,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                store_exact_f32: true,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        // Make segment 1 (the other version's file) unreadable in the bucket.
        let store =
            crate::storage::object_store::LocalFsObjectStore::new(&store_dir).unwrap();
        store.delete(&seg1_remote_key).unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "expire_old_only".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();

        // Run must succeed and remove S from both HNSW and IVF while keeping keep_other.
        db.apply_retention(None, None, Some(now)).unwrap();

        for (label, q) in [("vec1", &vec1), ("vec2", &vec2)] {
            let raw = db.search_vector_raw(q, 5).unwrap();
            assert!(
                raw.iter().all(|h| h.span_id != s_sid),
                "live raw({label}): S must be gone when other version's file is unreadable (hits={raw:?})"
            );
            let (ivf, _) = db.search_vector_ivf(q, 5, 4, None).unwrap();
            assert!(
                ivf.iter().all(|h| h.span_id != s_sid),
                "live ivf({label}): S must be gone when other version's file is unreadable (hits={ivf:?})"
            );
        }
        let raw_keep = db.search_vector_raw(&vec_keep, 5).unwrap();
        assert!(
            raw_keep
                .iter()
                .any(|h| h.trace_id == keep_tid && h.span_id == keep_sid && h.similarity > 0.99),
            "live raw: keep_other must stay indexed"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
}

#[test]
fn retention_lost_answer_unversioned_keeps_living_s2_in_ivf() {
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::object_store::ObjectStore;
    use crate::storage::tiering::{RetentionPolicy, RetentionRule};
    use std::sync::atomic::AtomicBool;

    struct LostCasAnswerStore {
        inner: crate::storage::object_store::LocalFsObjectStore,
        fail_next_manifest_cas: AtomicBool,
    }

    impl ObjectStore for LostCasAnswerStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            if key.contains("/manifests/")
                && self.fail_next_manifest_cas.swap(false, Ordering::AcqRel)
            {
                return Err(DbError::Io(std::io::Error::other(
                    "simulated lost manifest CAS reply",
                )));
            }
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("ret-lost-ans-unver-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("ret-lost-ans-unver-store-{nonce}"));
    let dir_reopen = std::env::temp_dir().join(format!("ret-lost-ans-unver-reopen-{nonce}"));
    let store_reopen =
        std::env::temp_dir().join(format!("ret-lost-ans-unver-store-reopen-{nonce}"));

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let v1 = unit_vec_dim8(0);
    let v2 = unit_vec_dim8(1);
    let v3 = unit_vec_dim8(2);

    let s1_tid = TraceId::new_random();
    let s1_sid = SpanId::new_random();
    let s2_tid = TraceId::new_random();
    let s2_sid = SpanId::new_random();
    let s3_tid = TraceId::new_random();
    let s3_sid = SpanId::new_random();

    let hook_store = Arc::new(LostCasAnswerStore {
        inner: crate::storage::object_store::LocalFsObjectStore::new(&store_dir).unwrap(),
        fail_next_manifest_cas: AtomicBool::new(false),
    });

    {
        let mut cfg = retention_crash_config(&dir);
        cfg.manifest_poll_interval_ms = 60_000;
        cfg.cold_store = Some(hook_store.clone() as Arc<dyn ObjectStore>);
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "retention-lost-ans-unver".to_string();
        let db = TrajectDb::open(cfg).unwrap();

        // All spans are strictly unversioned (no `_version` attribute anywhere).
        let s1 = Span {
            trace_id: s1_tid,
            span_id: s1_sid,
            user_id: "keep".into(),
            name: "s1".into(),
            start_ns: old_ns,
            end_ns: old_ns + 500,
            embedding: Some(v1.clone()),
            ..Span::default()
        };
        let s2 = Span {
            trace_id: s2_tid,
            span_id: s2_sid,
            user_id: "old".into(),
            name: "s2".into(),
            start_ns: old_ns + 1_000,
            end_ns: old_ns + 1_500,
            embedding: Some(v2.clone()),
            ..Span::default()
        };
        let s3 = Span {
            trace_id: s3_tid,
            span_id: s3_sid,
            user_id: "old".into(),
            name: "s3".into(),
            start_ns: old_ns + 2_000,
            end_ns: old_ns + 2_500,
            embedding: Some(v3.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![s1, s2]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![s3]).unwrap();
        db.flush().unwrap();

        db.build_ivf_vector_index(
            &[
                IvfVectorItem {
                    trace_id: s1_tid,
                    span_id: s1_sid,
                    tenant_id: String::new(),
                    vector: v1.clone(),
                },
                IvfVectorItem {
                    trace_id: s2_tid,
                    span_id: s2_sid,
                    tenant_id: String::new(),
                    vector: v2.clone(),
                },
                IvfVectorItem {
                    trace_id: s3_tid,
                    span_id: s3_sid,
                    tenant_id: String::new(),
                    vector: v3.clone(),
                },
            ],
            &IvfBuildConfig {
                dim: 8,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                store_exact_f32: true,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "keep_user_keep".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "keep_rule".into(),
                match_field: "user_id".into(),
                match_value: Some("keep".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .unwrap();

        // Run 1: lose the manifest CAS reply after `remote_manifest_attempted = true`
        // so s2 & s3 stay in `ivf_exclusions.bin` and `retention_unconfirmed_ids`, while s2
        // remains alive in storage.
        hook_store
            .fail_next_manifest_cas
            .store(true, Ordering::Release);
        let err = db
            .apply_retention(None, None, Some(now))
            .expect_err("lost answer must fail first retention run");
        assert!(matches!(err, DbError::Storage(_)), "got {err:?}");

        // Before run 2, protect s2's trace with another unversioned span (still no `_version`!).
        let protector = Span {
            trace_id: s2_tid,
            span_id: SpanId::new_random(),
            user_id: "keep".into(),
            name: "protect_s2_trace".into(),
            start_ns: now,
            end_ns: now + 500,
            ..Span::default()
        };
        db.ingest_spans(vec![protector]).unwrap();
        db.flush().unwrap();

        // Verify no LWW dedup is active (pure unversioned store: Step 7 fast-skip path applies
        // to newly expired s3, while Step 7 & Step 8 still search `retention_unconfirmed_ids` and
        // restore living s2 into `ivf_delta`).
        {
            let inner = db.inner.read().unwrap();
            assert!(!inner.lww_read_dedup_needed.load(Ordering::Acquire));
            assert!(!store_may_hold_lww_rows(&inner.columnar));
            assert!(!inner.has_active_lww_tombstones());
        }

        // Run 2 succeeds: expires s3, keeps living s2 searchable via search_vector_ivf!
        db.apply_retention(None, None, Some(now)).unwrap();

        let (hits_s2, _) = db.search_vector_ivf(&v2, 5, 4, None).unwrap();
        assert!(
            hits_s2
                .iter()
                .any(|h| h.trace_id == s2_tid && h.span_id == s2_sid && h.similarity > 0.99),
            "live: search_vector_ivf must still find surviving s2 (hits={hits_s2:?})"
        );
        let (hits_s3, _) = db.search_vector_ivf(&v3, 5, 4, None).unwrap();
        assert!(
            hits_s3.iter().all(|h| h.span_id != s3_sid),
            "live: expired s3 must be gone from search_vector_ivf (hits={hits_s3:?})"
        );

        copy_dir_without_lock(&dir, &dir_reopen);
        copy_dir_without_lock(&store_dir, &store_reopen);
    }

    {
        let mut rcfg = retention_crash_config(&dir_reopen);
        rcfg.manifest_poll_interval_ms = 60_000;
        rcfg.cold_store = Some(Arc::new(
            crate::storage::object_store::LocalFsObjectStore::new(&store_reopen).unwrap(),
        ));
        rcfg.object_store_primary = true;
        rcfg.object_store_prefix = "retention-lost-ans-unver".to_string();
        let reopened = TrajectDb::open(rcfg).unwrap();

        let (hits_s2, _) = reopened.search_vector_ivf(&v2, 5, 4, None).unwrap();
        assert!(
            hits_s2
                .iter()
                .any(|h| h.trace_id == s2_tid && h.span_id == s2_sid && h.similarity > 0.99),
            "reopen: search_vector_ivf must still find surviving s2 (hits={hits_s2:?})"
        );
        let (hits_s3, _) = reopened.search_vector_ivf(&v3, 5, 4, None).unwrap();
        assert!(
            hits_s3.iter().all(|h| h.span_id != s3_sid),
            "reopen: expired s3 must remain gone from search_vector_ivf (hits={hits_s3:?})"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&dir_reopen);
    let _ = fs::remove_dir_all(&store_reopen);
}

#[test]
fn vacuum_leftovers_sweep_cleans_level2_crash_after_level3_adoption() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::tiering::RetentionPolicy;

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("vac-leftover-l2-l3-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("vac-leftover-l2-l3-store-{nonce}"));
    let dir_reopen = std::env::temp_dir().join(format!("vac-leftover-l2-l3-reopen-{nonce}"));
    let store_reopen =
        std::env::temp_dir().join(format!("vac-leftover-l2-l3-store-reopen-{nonce}"));

    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let keep_vec = unit_vec_dim8(0);
    let old_vec = unit_vec_dim8(1);
    let mut keep_ids: HashSet<(TraceId, SpanId)> = HashSet::new();
    let mut old_ids: HashSet<(TraceId, SpanId)> = HashSet::new();

    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(RAFT_APPLY_LEVEL_STATE_FILE),
        crate::cluster::apply_level::encode_apply_level_state(2),
    )
    .unwrap();

    {
        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
        let mut keep_spans = Vec::new();
        for i in 0..3u64 {
            let mut sp = unversioned_span_at(now + i * 1_000, "keep", &format!("keep_{i}"));
            sp.embedding = Some(keep_vec.clone());
            keep_ids.insert((sp.trace_id, sp.span_id));
            keep_spans.push(sp);
        }
        db.ingest_spans(keep_spans).unwrap();
        db.flush().unwrap();

        let mut old_spans = Vec::new();
        for i in 0..3u64 {
            let mut sp = unversioned_span_at(old_ns + i * 1_000, "old", &format!("old_{i}"));
            sp.embedding = Some(old_vec.clone());
            old_ids.insert((sp.trace_id, sp.span_id));
            old_spans.push(sp);
        }
        db.ingest_spans(old_spans).unwrap();
        db.flush().unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "expire_old_only".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();
    }

    // Crash at level 2 right after the retention WAL record.
    run_apply_retention_osp_crash_child(
        &dir,
        &store_dir,
        "purge_mounted_before_remote_manifest_commit",
    );

    // Reopen at level 2, apply the entry again at level 2, adopt level 3, FLUSH (pruning the WAL
    // so no log record names the expired IDs any more), then VACUUM.
    {
        let db = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir)).unwrap();
        {
            let _l2 = ApplyLevelScope::enter(2);
            db.query("APPLY RETENTION").unwrap();
        }
        db.note_raft_apply_level(0, 3).unwrap();
        db.flush().unwrap();

        // Before VACUUM, the level-2 leftover expired IDs are still present in HNSW.
        let before_old = db.search_vector_raw(&old_vec, 10).unwrap();
        assert!(
            before_old
                .iter()
                .any(|h| old_ids.contains(&(h.trace_id, h.span_id))),
            "before VACUUM, level-2 crash leftovers must still be present in HNSW (hits={before_old:?})"
        );

        let rep = db.vacuum().unwrap();
        assert_eq!(
            rep.get("indexes_rebuilt"),
            Some(&JsonValue::Bool(true)),
            "VACUUM must report indexes_rebuilt=true"
        );

        let after_old = db.search_vector_raw(&old_vec, 10).unwrap();
        assert!(
            after_old
                .iter()
                .all(|h| !old_ids.contains(&(h.trace_id, h.span_id))),
            "after VACUUM, expired leftover IDs must be gone from search_vector_raw (hits={after_old:?})"
        );
        let after_keep = db.search_vector_raw(&keep_vec, 10).unwrap();
        assert_eq!(
            after_keep
                .iter()
                .filter(|h| keep_ids.contains(&(h.trace_id, h.span_id)))
                .count(),
            3,
            "after VACUUM, all 3 living bucket vectors must stay in search_vector_raw (hits={after_keep:?})"
        );

        copy_dir_without_lock(&dir, &dir_reopen);
        copy_dir_without_lock(&store_dir, &store_reopen);
    }

    {
        let reopened =
            TrajectDb::open(osp_retention_crash_config(&dir_reopen, &store_reopen)).unwrap();
        let old_hits = reopened.search_vector_raw(&old_vec, 10).unwrap();
        assert!(
            old_hits
                .iter()
                .all(|h| !old_ids.contains(&(h.trace_id, h.span_id))),
            "after reopen, expired leftover IDs must stay gone (hits={old_hits:?})"
        );
        let keep_hits = reopened.search_vector_raw(&keep_vec, 10).unwrap();
        assert_eq!(
            keep_hits
                .iter()
                .filter(|h| keep_ids.contains(&(h.trace_id, h.span_id)))
                .count(),
            3,
            "after reopen, all 3 living bucket vectors must remain (hits={keep_hits:?})"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&dir_reopen);
    let _ = fs::remove_dir_all(&store_reopen);
}

#[test]
fn retention_plain_cold_v3_above_delete_mark_survives_two_reopens() {
    use crate::server::http::HttpRequest;
    use crate::server::routes::handle_request;
    use crate::storage::tiering::RetentionPolicy;

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("ret-cold-wm-v3-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("ret-cold-wm-v3-store-{nonce}"));
    let dir_r1 = std::env::temp_dir().join(format!("ret-cold-wm-v3-r1-{nonce}"));
    let store_r1 = std::env::temp_dir().join(format!("ret-cold-wm-v3-store-r1-{nonce}"));
    let dir_r2 = std::env::temp_dir().join(format!("ret-cold-wm-v3-r2-{nonce}"));
    let store_r2 = std::env::temp_dir().join(format!("ret-cold-wm-v3-store-r2-{nonce}"));

    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let v3_vec = unit_vec_dim8(0);
    let old_vec = unit_vec_dim8(1);
    let victim_vec = unit_vec_dim8(2);

    let v3_tid = TraceId::new_random();
    let v3_sid = SpanId::new_random();
    let v3_tid_hex = v3_tid.to_hex();
    let v3_sid_hex = v3_sid.to_hex();
    let old_tid = TraceId::new_random();
    let old_sid = SpanId::new_random();
    let victim_tid = TraceId::new_random();
    let victim_sid = SpanId::new_random();

    let tomb_lsn: u64;
    {
        let db = TrajectDb::open(plain_cold_tier_config(&dir, &store_dir)).unwrap();
        let post_span = |body: &str, label: &str| {
            let mut headers = HashMap::new();
            headers.insert("content-type".into(), "application/json".into());
            let req = HttpRequest {
                method: "POST".into(),
                path: "/api/v1/spans".into(),
                query: String::new(),
                headers,
                body: body.as_bytes().to_vec(),
            };
            let resp = handle_request(&db, &req);
            let txt = String::from_utf8_lossy(&resp.body);
            assert!(
                (200..300).contains(&resp.status),
                "{label}: status={} body={txt}",
                resp.status
            );
        };

        // V1 -> D (version 2) -> partial V3 (version 3, living above active delete mark)
        // paired with a companion span at `cold_ns` so this segment moves to the cold bucket.
        post_span(
            &format!(
                r#"{{"trace_id":"{v3_tid_hex}","span_id":"{v3_sid_hex}","name":"chat","output":"old","start_ns":{cold_ns},"end_ns":{},"_version":1}}"#,
                cold_ns + 500
            ),
            "v1",
        );
        post_span(
            &format!(
                r#"{{"trace_id":"{v3_tid_hex}","span_id":"{v3_sid_hex}","is_deleted":true,"_version":2}}"#
            ),
            "d",
        );
        post_span(
            &format!(
                r#"{{"trace_id":"{v3_tid_hex}","span_id":"{v3_sid_hex}","status":"OK","_version":3,"embedding":[1.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0]}}"#
            ),
            "v3",
        );
        let cold_anchor = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: "u1".into(),
            name: "cold_anchor".into(),
            start_ns: cold_ns,
            end_ns: cold_ns + 500,
            ..Span::default()
        };
        db.ingest_spans(vec![cold_anchor]).unwrap();
        db.flush().unwrap();

        // Separate old segment that will expire during APPLY RETENTION.
        let old_sp = Span {
            trace_id: old_tid,
            span_id: old_sid,
            user_id: "u1".into(),
            name: "old_x".into(),
            start_ns: old_ns,
            end_ns: old_ns + 500,
            embedding: Some(old_vec.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![old_sp]).unwrap();
        db.flush().unwrap();

        // Another indexed span that is flushed, then deleted with `_version`, advancing
        // `lww_tombstones.last_mutation_lsn()` and `indexes/watermark.lsn` strictly above
        // `columnar.flushed_lsn`.
        let mut victim = Span {
            trace_id: victim_tid,
            span_id: victim_sid,
            user_id: "u1".into(),
            name: "victim".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(victim_vec.clone()),
            ..Span::default()
        };
        victim
            .attributes
            .insert("_version".into(), JsonValue::Int(1));
        db.ingest_spans_lww(vec![victim]).unwrap();
        db.flush().unwrap();

        let mut victim_del = Span {
            trace_id: victim_tid,
            span_id: victim_sid,
            user_id: "u1".into(),
            start_ns: now + 1_000,
            end_ns: now + 1_500,
            ..Span::default()
        };
        victim_del
            .attributes
            .insert("_version".into(), JsonValue::Int(2));
        victim_del
            .attributes
            .insert("is_deleted".into(), JsonValue::Bool(true));
        db.ingest_spans_lww(vec![victim_del]).unwrap();
        db.flush().unwrap();

        let (flushed_lsn, persisted_wm, has_v3_mark) = {
            let inner = db.inner.read().unwrap();
            let kr = inner.config.resolved_key_ring();
            let mut found_mark = false;
            inner
                .for_each_active_lww_tombstone_key(kr.as_ref(), |k, _| {
                    if k.trace_id == v3_tid && k.span_id == v3_sid {
                        found_mark = true;
                    }
                })
                .unwrap();
            let wm_on_disk: u64 = fs::read_to_string(dir.join("indexes").join("watermark.lsn"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            (
                inner.columnar.flushed_lsn,
                wm_on_disk,
                found_mark,
            )
        };
        tomb_lsn = {
            let inner = db.inner.read().unwrap();
            inner.lww_tombstones.last_mutation_lsn()
        };
        assert!(has_v3_mark, "fixture must keep V3's delete mark active");
        assert!(
            tomb_lsn > flushed_lsn && persisted_wm >= tomb_lsn,
            "fixture must advance tombstone & index watermark strictly above columnar.flushed_lsn \
             (flushed_lsn={flushed_lsn}, tomb_lsn={tomb_lsn}, persisted_wm={persisted_wm})"
        );

        // APPLY RETENTION moves V3's segment to the cold bucket and expires old_x.
        let apply_now = now.saturating_add(2 * 3_600 * 1_000_000_000);
        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_and_expire".into(),
            warm_after_secs: None,
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();
        db.apply_retention(None, None, Some(apply_now)).unwrap();

        {
            let inner = db.inner.read().unwrap();
            assert!(
                inner.columnar.segments.iter().any(|s| s.is_cold_remote()),
                "V3's segment must have moved to the cold bucket"
            );
        }
        let wm_after_ret: u64 = fs::read_to_string(dir.join("indexes").join("watermark.lsn"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            wm_after_ret >= tomb_lsn,
            "clean_indexes_after_expiry must not regress watermark.lsn below tomb_lsn \
             (wm_after_ret={wm_after_ret}, tomb_lsn={tomb_lsn})"
        );

        // Simulate crash without flushing after APPLY RETENTION.
        copy_dir_without_lock(&dir, &dir_r1);
        copy_dir_without_lock(&store_dir, &store_r1);
    }

    // Start #1 (reopen without flush): replays retention record & runs Step 4 cleanup.
    {
        let r1 = TrajectDb::open(plain_cold_tier_config(&dir_r1, &store_r1)).unwrap();
        let hits = r1.search_vector_raw(&v3_vec, 5).unwrap();
        assert!(
            hits.iter()
                .any(|h| h.trace_id == v3_tid && h.span_id == v3_sid && h.similarity > 0.99),
            "start 1: search_vector_raw must find V3 (hits={hits:?})"
        );
        let wm_after_r1: u64 = fs::read_to_string(dir_r1.join("indexes").join("watermark.lsn"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            wm_after_r1 >= tomb_lsn,
            "start 1 must not regress watermark.lsn below tomb_lsn \
             (wm_after_r1={wm_after_r1}, tomb_lsn={tomb_lsn})"
        );

        // Copy again without flushing for Start #2.
        copy_dir_without_lock(&dir_r1, &dir_r2);
        copy_dir_without_lock(&store_r1, &store_r2);
    }

    // Start #2 (second reopen without flush): V3 must STILL be found by search_vector_raw!
    {
        let r2 = TrajectDb::open(plain_cold_tier_config(&dir_r2, &store_r2)).unwrap();
        let hits_v3 = r2.search_vector_raw(&v3_vec, 5).unwrap();
        assert!(
            hits_v3
                .iter()
                .any(|h| h.trace_id == v3_tid && h.span_id == v3_sid && h.similarity > 0.99),
            "start 2: search_vector_raw must STILL find V3 in bucket (hits={hits_v3:?})"
        );
        let hits_old = r2.search_vector_raw(&old_vec, 5).unwrap();
        assert!(
            hits_old.iter().all(|h| h.span_id != old_sid),
            "start 2: expired old_x must stay gone (hits={hits_old:?})"
        );
        let hits_victim = r2.search_vector_raw(&victim_vec, 5).unwrap();
        assert!(
            hits_victim.iter().all(|h| h.span_id != victim_sid),
            "start 2: deleted victim must stay gone (hits={hits_victim:?})"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&dir_r1);
    let _ = fs::remove_dir_all(&store_r1);
    let _ = fs::remove_dir_all(&dir_r2);
    let _ = fs::remove_dir_all(&store_r2);
}

#[test]
fn vacuum_leftovers_keeps_remote_ivf_attached_for_tape_and_unstored_voice() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::multimodal::{VoiceSpeaker, VoiceTurn};
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::tiering::RetentionPolicy;

    let now = crate::model::ids::now_unix_nanos();
    let tape_ns = now.saturating_sub(4 * 3_600 * 1_000_000_000);
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let v_tape = unit_vec_dim8(0);
    let v_bucket = unit_vec_dim8(1);
    let v_voice = unit_vec_dim8(2);

    // Part 1: Remote `.tivf`, one span moved to tape, one file only in the bucket, level 3.
    // VACUUM twice: remote `.tivf` stays attached after both and `search_vector_index` with
    // `require_ivf = true` answers from IVF.
    {
        let nonce = TraceId::new_random().to_hex();
        let build_dir = std::env::temp_dir().join(format!("vac-rem-tape-build-{nonce}"));
        let dir = std::env::temp_dir().join(format!("vac-rem-tape-db-{nonce}"));
        let store_dir = std::env::temp_dir().join(format!("vac-rem-tape-store-{nonce}"));
        let store = Arc::new(
            crate::storage::object_store::LocalFsObjectStore::new(&store_dir).unwrap(),
        );

        let tape_tid = TraceId::new_random();
        let tape_sid = SpanId::new_random();
        let bucket_tid = TraceId::new_random();
        let bucket_sid = SpanId::new_random();

        let remote_bytes = {
            let src = TrajectDb::open(retention_crash_config(&build_dir)).unwrap();
            src.build_ivf_vector_index(
                &[
                    IvfVectorItem {
                        trace_id: tape_tid,
                        span_id: tape_sid,
                        tenant_id: String::new(),
                        vector: v_tape.clone(),
                    },
                    IvfVectorItem {
                        trace_id: bucket_tid,
                        span_id: bucket_sid,
                        tenant_id: String::new(),
                        vector: v_bucket.clone(),
                    },
                ],
                &IvfBuildConfig {
                    dim: 8,
                    metric: DistanceMetric::Cosine,
                    nlist: 1,
                    store_exact_f32: true,
                    ..IvfBuildConfig::default()
                },
            )
            .unwrap();
            IvfVectorIndex::publish_file_to_object_store(
                &build_dir.join("indexes").join("vectors.tivf"),
                store.as_ref(),
                "remote/vacuum_tape_leftover.tivf",
            )
            .unwrap()
        };

        let db = TrajectDb::open(plain_cold_tier_config(&dir, &store_dir)).unwrap();
        let sp_tape = Span {
            trace_id: tape_tid,
            span_id: tape_sid,
            user_id: "u1".into(),
            name: "tape_span".into(),
            start_ns: tape_ns,
            end_ns: tape_ns + 500,
            embedding: Some(v_tape.clone()),
            ..Span::default()
        };
        let sp_bucket = Span {
            trace_id: bucket_tid,
            span_id: bucket_sid,
            user_id: "u1".into(),
            name: "bucket_span".into(),
            start_ns: cold_ns,
            end_ns: cold_ns + 500,
            embedding: Some(v_bucket.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![sp_tape]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![sp_bucket]).unwrap();
        db.flush().unwrap();

        db.attach_remote_ivf_vector_index(
            "remote/vacuum_tape_leftover.tivf",
            remote_bytes,
            store.clone(),
        )
        .unwrap();

        let tape = dir.join("taped_span.ttape");
        db.archive_to_tape(&tape, Some(tape_ns + 1_000), true)
            .unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_bucket_only".into(),
            warm_after_secs: None,
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();
        db.apply_retention(None, None, Some(now)).unwrap();

        {
            let inner = db.inner.read().unwrap();
            assert_eq!(
                inner.columnar.segments.len(),
                1,
                "fixture must have exactly one segment"
            );
            assert!(
                inner.columnar.segments[0].is_cold_remote(),
                "fixture's single segment must lie only in the bucket"
            );
        }
        assert!(
            db.search_vector_raw(&v_tape, 5)
                .unwrap()
                .iter()
                .any(|h| h.trace_id == tape_tid && h.span_id == tape_sid),
            "taped span must still be in HNSW before VACUUM"
        );

        for pass in 1..=2 {
            let rep = {
                let _l3 = ApplyLevelScope::enter(3);
                db.vacuum().unwrap()
            };
            assert_eq!(
                rep.get("indexes_rebuilt"),
                Some(&JsonValue::Bool(true)),
                "tape pass {pass}: VACUUM must report indexes_rebuilt=true"
            );
            assert!(
                db.ivf_vector_summary().unwrap().is_some_and(|s| s.is_remote),
                "tape pass {pass}: remote .tivf must stay attached after VACUUM"
            );
            let out_bucket = db
                .search_vector_index(&v_bucket, 5, 4, None, true)
                .unwrap()
                .expect("tape pass: require_ivf must answer from IVF for bucket span");
            assert_eq!(out_bucket.index, VectorSearchIndex::Ivf);
            assert!(
                out_bucket
                    .hits
                    .iter()
                    .any(|h| h.trace_id == bucket_tid && h.span_id == bucket_sid && h.similarity > 0.99),
                "tape pass {pass}: IVF must return bucket span (hits={:?})",
                out_bucket.hits
            );
            let out_tape = db
                .search_vector_index(&v_tape, 5, 4, None, true)
                .unwrap()
                .expect("tape pass: require_ivf must answer from IVF for taped span");
            assert_eq!(out_tape.index, VectorSearchIndex::Ivf);
            assert!(
                out_tape
                    .hits
                    .iter()
                    .any(|h| h.trace_id == tape_tid && h.span_id == tape_sid && h.similarity > 0.99),
                "tape pass {pass}: remote .tivf must keep taped span unmasked (hits={:?})",
                out_tape.hits
            );
            assert!(
                !db.inner
                    .read()
                    .unwrap()
                    .indexes
                    .read()
                    .unwrap()
                    .contains_span_vector(tape_tid, tape_sid),
                "tape pass {pass}: taped span leaves HNSW at VACUUM"
            );
        }

        drop(db);
        let _ = fs::remove_dir_all(&build_dir);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
    }

    // Part 2: Remote `.tivf`, voice turn naming an unstored span, one file only in the bucket,
    // level 3. VACUUM twice: remote `.tivf` stays attached after both, `search_vector_index`
    // with `require_ivf = true` answers from IVF, and the voice turn is still found by its vector.
    {
        let nonce = TraceId::new_random().to_hex();
        let build_dir = std::env::temp_dir().join(format!("vac-rem-voice-build-{nonce}"));
        let dir = std::env::temp_dir().join(format!("vac-rem-voice-db-{nonce}"));
        let store_dir = std::env::temp_dir().join(format!("vac-rem-voice-store-{nonce}"));
        let store = Arc::new(
            crate::storage::object_store::LocalFsObjectStore::new(&store_dir).unwrap(),
        );

        let bucket_tid = TraceId::new_random();
        let bucket_sid = SpanId::new_random();
        let voice_tid = TraceId::new_random();
        let unstored_sid = SpanId::new_random();

        let remote_bytes = {
            let src = TrajectDb::open(retention_crash_config(&build_dir)).unwrap();
            src.build_ivf_vector_index(
                &[IvfVectorItem {
                    trace_id: bucket_tid,
                    span_id: bucket_sid,
                    tenant_id: String::new(),
                    vector: v_bucket.clone(),
                }],
                &IvfBuildConfig {
                    dim: 8,
                    metric: DistanceMetric::Cosine,
                    nlist: 1,
                    store_exact_f32: true,
                    ..IvfBuildConfig::default()
                },
            )
            .unwrap();
            IvfVectorIndex::publish_file_to_object_store(
                &build_dir.join("indexes").join("vectors.tivf"),
                store.as_ref(),
                "remote/vacuum_voice_leftover.tivf",
            )
            .unwrap()
        };

        let db = TrajectDb::open(plain_cold_tier_config(&dir, &store_dir)).unwrap();
        let sp_bucket = Span {
            trace_id: bucket_tid,
            span_id: bucket_sid,
            user_id: "u1".into(),
            name: "bucket_span".into(),
            start_ns: cold_ns,
            end_ns: cold_ns + 500,
            embedding: Some(v_bucket.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![sp_bucket]).unwrap();
        db.flush().unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_bucket_only".into(),
            warm_after_secs: None,
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();
        db.apply_retention(None, None, Some(now)).unwrap();

        {
            let inner = db.inner.read().unwrap();
            assert_eq!(
                inner.columnar.segments.len(),
                1,
                "voice fixture must have exactly one segment"
            );
            assert!(
                inner.columnar.segments[0].is_cold_remote(),
                "voice fixture's single segment must lie only in the bucket"
            );
        }

        db.attach_remote_ivf_vector_index(
            "remote/vacuum_voice_leftover.tivf",
            remote_bytes,
            store.clone(),
        )
        .unwrap();

        let v_voice_own = unit_vec_dim8(3);
        let voice_own_tid = TraceId::new_random();
        let voice_own_sid = crate::engine::synthetic_multimodal_span_id("voice", "vt_spanless_own");
        let mut voice_attrs = BTreeMap::new();
        voice_attrs.insert("tenant_id".into(), JsonValue::String("t_voice".into()));
        db.put_voice_turn(VoiceTurn {
            turn_id: "vt_unstored_span".into(),
            session_id: "sess_unstored".into(),
            trace_id: voice_tid,
            span_id: Some(unstored_sid),
            user_id: "u_voice".into(),
            turn_index: 0,
            speaker: VoiceSpeaker::User,
            speech_start_ns: now,
            speech_end_ns: now + 500,
            spoken_text: "unstored voice turn transcript".into(),
            embedding: Some(v_voice.clone()),
            attributes: voice_attrs.clone(),
            ..VoiceTurn::default()
        })
        .unwrap();
        db.put_voice_turn(VoiceTurn {
            turn_id: "vt_spanless_own".into(),
            session_id: "sess_unstored".into(),
            trace_id: voice_own_tid,
            span_id: None,
            user_id: "u_voice".into(),
            turn_index: 1,
            speaker: VoiceSpeaker::User,
            speech_start_ns: now + 1_000,
            speech_end_ns: now + 1_500,
            spoken_text: "spanless own voice turn transcript".into(),
            embedding: Some(v_voice_own.clone()),
            attributes: voice_attrs,
            ..VoiceTurn::default()
        })
        .unwrap();

        assert!(
            db.search_vector_raw(&v_voice, 5)
                .unwrap()
                .iter()
                .any(|h| h.trace_id == voice_tid && h.span_id == unstored_sid && h.similarity > 0.99),
            "voice turn must be indexed in HNSW before VACUUM"
        );

        for pass in 1..=2 {
            let rep = {
                let _l3 = ApplyLevelScope::enter(3);
                db.vacuum().unwrap()
            };
            assert_eq!(
                rep.get("indexes_rebuilt"),
                Some(&JsonValue::Bool(true)),
                "voice pass {pass}: VACUUM must report indexes_rebuilt=true"
            );
            assert!(
                db.ivf_vector_summary().unwrap().is_some_and(|s| s.is_remote),
                "voice pass {pass}: remote .tivf must stay attached after VACUUM"
            );
            let out_bucket = db
                .search_vector_index(&v_bucket, 5, 4, None, true)
                .unwrap()
                .expect("voice pass: require_ivf must answer from IVF");
            assert_eq!(out_bucket.index, VectorSearchIndex::Ivf);
            assert!(
                out_bucket
                    .hits
                    .iter()
                    .any(|h| h.trace_id == bucket_tid && h.span_id == bucket_sid && h.similarity > 0.99),
                "voice pass {pass}: IVF must return bucket span (hits={:?})",
                out_bucket.hits
            );
            let voice_hits = db.search_vector_raw(&v_voice, 5).unwrap();
            assert!(
                voice_hits
                    .iter()
                    .any(|h| h.trace_id == voice_tid && h.span_id == unstored_sid && h.similarity > 0.99),
                "voice pass {pass}: voice turn naming unstored span must still be found by its vector (hits={voice_hits:?})"
            );
            let (unscoped_hits, _, _) = db
                .search_vector_hnsw_fallback(&v_voice, 5, None)
                .unwrap();
            assert!(
                unscoped_hits
                    .iter()
                    .any(|h| h.trace_id == voice_tid && h.span_id == unstored_sid && h.similarity > 0.99),
                "voice pass {pass}: unscoped vector search must still find voice turn naming unstored span (hits={unscoped_hits:?})"
            );
            // Under #311, a voice turn naming a span_id is matched under tenant_id only through
            // that span's row, whereas a span-less voice turn is matched by its own tenant tag.
            let (linked_tenant_hits, _, _) = db
                .search_vector_hnsw_fallback(&v_voice, 5, Some("t_voice"))
                .unwrap();
            assert!(
                linked_tenant_hits
                    .iter()
                    .all(|h| !(h.trace_id == voice_tid && h.span_id == unstored_sid)),
                "voice pass {pass}: tenant-filtered search must not match unstored span via linked turn (#311, hits={linked_tenant_hits:?})"
            );
            let (own_tenant_hits, _, _) = db
                .search_vector_hnsw_fallback(&v_voice_own, 5, Some("t_voice"))
                .unwrap();
            assert!(
                own_tenant_hits
                    .iter()
                    .any(|h| h.trace_id == voice_own_tid && h.span_id == voice_own_sid && h.similarity > 0.99),
                "voice pass {pass}: tenant-filtered search must still find span-less voice turn after VACUUM (hits={own_tenant_hits:?})"
            );
        }

        drop(db);
        let _ = fs::remove_dir_all(&build_dir);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
    }
}

#[test]
fn vacuum_leftovers_local_ivf_preserves_taped_span_across_restore_and_reopen() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::tiering::RetentionPolicy;

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("vac-loc-tape-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("vac-loc-tape-store-{nonce}"));
    let dir_reopen = std::env::temp_dir().join(format!("vac-loc-tape-reopen-{nonce}"));
    let store_reopen = std::env::temp_dir().join(format!("vac-loc-tape-store-reopen-{nonce}"));

    let now = crate::model::ids::now_unix_nanos();
    let tape_ns = now.saturating_sub(4 * 3_600 * 1_000_000_000);
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let v_tape = unit_vec_dim8(0);
    let v_bucket = unit_vec_dim8(1);

    let tape_tid = TraceId::new_random();
    let tape_sid = SpanId::new_random();
    let bucket_tid = TraceId::new_random();
    let bucket_sid = SpanId::new_random();

    {
        let db = TrajectDb::open(plain_cold_tier_config(&dir, &store_dir)).unwrap();
        let sp_tape = Span {
            trace_id: tape_tid,
            span_id: tape_sid,
            user_id: "u1".into(),
            name: "tape_span".into(),
            start_ns: tape_ns,
            end_ns: tape_ns + 500,
            embedding: Some(v_tape.clone()),
            ..Span::default()
        };
        let sp_bucket = Span {
            trace_id: bucket_tid,
            span_id: bucket_sid,
            user_id: "u1".into(),
            name: "bucket_span".into(),
            start_ns: cold_ns,
            end_ns: cold_ns + 500,
            embedding: Some(v_bucket.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![sp_tape]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![sp_bucket]).unwrap();
        db.flush().unwrap();

        db.build_ivf_vector_index(
            &[
                IvfVectorItem {
                    trace_id: tape_tid,
                    span_id: tape_sid,
                    tenant_id: String::new(),
                    vector: v_tape.clone(),
                },
                IvfVectorItem {
                    trace_id: bucket_tid,
                    span_id: bucket_sid,
                    tenant_id: String::new(),
                    vector: v_bucket.clone(),
                },
            ],
            &IvfBuildConfig {
                dim: 8,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                store_exact_f32: true,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        let tape = dir.join("local_ivf_offload.ttape");
        db.archive_to_tape(&tape, Some(tape_ns + 1_000), true)
            .unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_bucket_only".into(),
            warm_after_secs: None,
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();
        db.apply_retention(None, None, Some(now)).unwrap();

        {
            let inner = db.inner.read().unwrap();
            assert_eq!(inner.columnar.segments.len(), 1);
            assert!(inner.columnar.segments[0].is_cold_remote());
        }
        assert!(
            db.search_vector_raw(&v_tape, 5)
                .unwrap()
                .iter()
                .any(|h| h.trace_id == tape_tid && h.span_id == tape_sid),
            "taped span must still be in HNSW before VACUUM"
        );

        let rep = {
            let _l3 = ApplyLevelScope::enter(3);
            db.vacuum().unwrap()
        };
        assert_eq!(rep.get("indexes_rebuilt"), Some(&JsonValue::Bool(true)));
        assert!(
            !db.inner
                .read()
                .unwrap()
                .indexes
                .read()
                .unwrap()
                .contains_span_vector(tape_tid, tape_sid),
            "taped span leaves HNSW at VACUUM"
        );
        assert_eq!(
            db.ivf_vector_summary().unwrap().map(|s| s.masked_vectors),
            Some(0),
            "VACUUM leftovers sweep must not mask local .tivf"
        );

        db.query(&format!("RESTORE FROM TAPE '{}'", sql_path(&tape)))
            .unwrap();

        let (hits_live, _) = db.search_vector_ivf(&v_tape, 5, 4, None).unwrap();
        assert!(
            hits_live
                .iter()
                .any(|h| h.trace_id == tape_tid && h.span_id == tape_sid && h.similarity > 0.99),
            "live after RESTORE FROM TAPE: search_vector_ivf must find restored span (hits={hits_live:?})"
        );
        let out_live = db
            .search_vector_index(&v_tape, 5, 4, None, true)
            .unwrap()
            .expect("local .tivf must stay attached after restore");
        assert_eq!(out_live.index, VectorSearchIndex::Ivf);

        copy_dir_without_lock(&dir, &dir_reopen);
        copy_dir_without_lock(&store_dir, &store_reopen);
    }

    {
        let reopened =
            TrajectDb::open(plain_cold_tier_config(&dir_reopen, &store_reopen)).unwrap();
        let (hits_reopen, _) = reopened.search_vector_ivf(&v_tape, 5, 4, None).unwrap();
        assert!(
            hits_reopen
                .iter()
                .any(|h| h.trace_id == tape_tid && h.span_id == tape_sid && h.similarity > 0.99),
            "after reopen: search_vector_ivf must still find restored span (hits={hits_reopen:?})"
        );
        let (hits_bucket, _) = reopened.search_vector_ivf(&v_bucket, 5, 4, None).unwrap();
        assert!(
            hits_bucket
                .iter()
                .any(|h| h.trace_id == bucket_tid && h.span_id == bucket_sid && h.similarity > 0.99),
            "after reopen: search_vector_ivf must still find bucket span (hits={hits_bucket:?})"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&dir_reopen);
    let _ = fs::remove_dir_all(&store_reopen);
}

#[test]
fn vacuum_leftovers_keeps_span_reingested_between_scan_and_lock() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::tiering::RetentionPolicy;

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("vac-race-reingest-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("vac-race-reingest-store-{nonce}"));
    let dir_reopen = std::env::temp_dir().join(format!("vac-race-reingest-reopen-{nonce}"));
    let store_reopen =
        std::env::temp_dir().join(format!("vac-race-reingest-store-reopen-{nonce}"));

    let now = crate::model::ids::now_unix_nanos();
    let tape_ns = now.saturating_sub(4 * 3_600 * 1_000_000_000);
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let v_race_old = unit_vec_dim8(0);
    let v_bucket = unit_vec_dim8(1);
    let v_race_new = unit_vec_dim8(2);
    let v_gone = unit_vec_dim8(3);

    let race_tid = TraceId::new_random();
    let race_sid = SpanId::new_random();
    let gone_tid = TraceId::new_random();
    let gone_sid = SpanId::new_random();
    let bucket_tid = TraceId::new_random();
    let bucket_sid = SpanId::new_random();

    {
        let db = TrajectDb::open(plain_cold_tier_config(&dir, &store_dir)).unwrap();
        let sp_race = Span {
            trace_id: race_tid,
            span_id: race_sid,
            user_id: "u1".into(),
            name: "race_span".into(),
            output_text: "race_old_token".into(),
            start_ns: tape_ns,
            end_ns: tape_ns + 500,
            embedding: Some(v_race_old.clone()),
            ..Span::default()
        };
        let sp_gone = Span {
            trace_id: gone_tid,
            span_id: gone_sid,
            user_id: "u1".into(),
            name: "gone_span".into(),
            output_text: "gone_taped_token".into(),
            start_ns: tape_ns + 100,
            end_ns: tape_ns + 600,
            embedding: Some(v_gone.clone()),
            ..Span::default()
        };
        let sp_bucket = Span {
            trace_id: bucket_tid,
            span_id: bucket_sid,
            user_id: "u1".into(),
            name: "bucket_span".into(),
            start_ns: cold_ns,
            end_ns: cold_ns + 500,
            embedding: Some(v_bucket.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![sp_race, sp_gone]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![sp_bucket]).unwrap();
        db.flush().unwrap();

        let tape = dir.join("race_offload.ttape");
        db.archive_to_tape(&tape, Some(tape_ns + 1_000), true)
            .unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_bucket_only".into(),
            warm_after_secs: None,
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();
        db.apply_retention(None, None, Some(now)).unwrap();

        {
            let inner = db.inner.read().unwrap();
            assert_eq!(inner.columnar.segments.len(), 1);
            assert!(inner.columnar.segments[0].is_cold_remote());
        }
        assert!(
            db.search_vector_raw(&v_race_old, 5)
                .unwrap()
                .iter()
                .any(|h| h.trace_id == race_tid && h.span_id == race_sid),
            "swept candidate span must be in HNSW before VACUUM"
        );

        let (entered, release) = hook(&db, "vacuum_leftovers_before_lock");
        let worker_db = db.clone();
        let worker = std::thread::spawn(move || {
            let _l3 = ApplyLevelScope::enter(3);
            worker_db.vacuum()
        });
        entered
            .recv_timeout(Duration::from_secs(10))
            .expect("VACUUM must reach vacuum_leftovers_before_lock hook");

        // Re-ingest the exact same (trace_id, span_id) between the off-lock file scan and the
        // write lock.
        let sp_race_again = Span {
            trace_id: race_tid,
            span_id: race_sid,
            user_id: "u1".into(),
            name: "race_span_reingested".into(),
            output_text: "reingested_between_scan_and_lock_tok".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(v_race_new.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![sp_race_again]).unwrap();

        release.send(()).unwrap();
        let rep = worker.join().unwrap().unwrap();
        assert_eq!(rep.get("indexes_rebuilt"), Some(&JsonValue::Bool(true)));

        let hits_race = db.search_vector_raw(&v_race_new, 5).unwrap();
        assert!(
            hits_race
                .iter()
                .any(|h| h.trace_id == race_tid && h.span_id == race_sid && h.similarity > 0.99),
            "re-ingested span must still be found by vector after VACUUM (hits={hits_race:?})"
        );
        let ft_rows = db
            .query(
                "SELECT span_id FROM spans WHERE SEARCH_TEXT('reingested_between_scan_and_lock_tok')",
            )
            .unwrap()
            .rows;
        assert!(
            ft_rows
                .iter()
                .any(|r| r[0].as_str() == Some(race_sid.to_hex().as_str())),
            "re-ingested span must still be found by full-text search after VACUUM (rows={ft_rows:?})"
        );
        let hits_gone = db.search_vector_raw(&v_gone, 5).unwrap();
        assert!(
            hits_gone.iter().all(|h| h.span_id != gone_sid),
            "non-reingested taped span must still be swept from HNSW (hits={hits_gone:?})"
        );

        copy_dir_without_lock(&dir, &dir_reopen);
        copy_dir_without_lock(&store_dir, &store_reopen);
    }

    {
        let reopened =
            TrajectDb::open(plain_cold_tier_config(&dir_reopen, &store_reopen)).unwrap();
        let hits_race = reopened.search_vector_raw(&v_race_new, 5).unwrap();
        assert!(
            hits_race
                .iter()
                .any(|h| h.trace_id == race_tid && h.span_id == race_sid && h.similarity > 0.99),
            "after reopen: re-ingested span must still be found by vector (hits={hits_race:?})"
        );
        let ft_rows = reopened
            .query(
                "SELECT span_id FROM spans WHERE SEARCH_TEXT('reingested_between_scan_and_lock_tok')",
            )
            .unwrap()
            .rows;
        assert!(
            ft_rows
                .iter()
                .any(|r| r[0].as_str() == Some(race_sid.to_hex().as_str())),
            "after reopen: re-ingested span must still be found by full-text search (rows={ft_rows:?})"
        );
        let hits_gone = reopened.search_vector_raw(&v_gone, 5).unwrap();
        assert!(
            hits_gone.iter().all(|h| h.span_id != gone_sid),
            "after reopen: non-reingested taped span must stay swept (hits={hits_gone:?})"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&dir_reopen);
    let _ = fs::remove_dir_all(&store_reopen);
}


#[test]
fn bucket_index_repair_drops_stale_entry_and_local_delete_above_bucket_version() {
    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("bucket-idx-stale-del-t5-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("bucket-idx-stale-del-t5-store-{nonce}"));
    let now = crate::model::ids::now_unix_nanos();

    let open_osp = |d: &std::path::Path, s: &std::path::Path| {
        let mut cfg = DbConfig::new(d);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.manifest_poll_interval_ms = 60_000;
        cfg.cold_store = Some(Arc::new(
            crate::storage::object_store::LocalFsObjectStore::new(s).unwrap(),
        ));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = format!("bucket-idx-t5-{nonce}");
        TrajectDb::open(cfg).unwrap()
    };

    let k_tid = TraceId::new_random();
    let k_sid = SpanId::new_random();
    let d_tid = TraceId::new_random();
    let d_sid = SpanId::new_random();
    let phantom_tid = TraceId::new_random();
    let phantom_sid = SpanId::new_random();
    let phantom_part_tid = TraceId::new_random();
    let phantom_part_sid = SpanId::new_random();

    {
        let db = open_osp(&dir, &store_dir);
        let mut sp_k = Span {
            trace_id: k_tid,
            span_id: k_sid,
            user_id: "bob".into(),
            name: "k".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(vec![0.0, 1.0, 0.0, 0.0]),
            ..Span::default()
        };
        sp_k.attributes.insert("_version".into(), JsonValue::Int(1));
        let mut sp_d = Span {
            trace_id: d_tid,
            span_id: d_sid,
            user_id: "bob".into(),
            name: "d_v1".into(),
            start_ns: now + 100,
            end_ns: now + 600,
            embedding: Some(vec![0.0, 0.0, 1.0, 0.0]),
            ..Span::default()
        };
        sp_d.attributes.insert("_version".into(), JsonValue::Int(1));
        db.ingest_spans(vec![sp_k, sp_d]).unwrap();
        db.flush().unwrap();

        // Inject loaded HNSW entries without any stored row (primary and dim-2 partition).
        {
            let inner = db.inner.read().unwrap();
            let mut idx = inner.indexes.write().unwrap();
            idx.vector
                .insert(phantom_tid, phantom_sid, &[1.0, 0.0, 0.0, 0.0]);
            let mut part = HnswIndex::new(2, DistanceMetric::Cosine);
            part.insert(phantom_part_tid, phantom_part_sid, &[1.0, 0.0]);
            idx.vector_partitions.insert(2, part);
            idx.vector_partition_dims
                .insert((phantom_part_tid, phantom_part_sid), 2);
            idx.dirty = true;
        }
        db.flush().unwrap();
    }

    let synth_stamp = dir.join("indexes").join(MULTIMODAL_SYNTH_ID_STAMP_FILE);
    assert!(synth_stamp.exists());
    fs::remove_file(&synth_stamp).unwrap();

    {
        let db = open_osp(&dir, &store_dir);
        // Write a local delete row above the older bucket version of D (without an IVF index or
        // durable tombstone so Sources::collect_exclusions must collect the delete marker), and
        // restore D in the loaded HNSW graph before Scenario A triggers the rebuild.
        let mut d_del = Span {
            trace_id: d_tid,
            span_id: d_sid,
            user_id: "bob".into(),
            name: "d_del".into(),
            start_ns: now + 200,
            end_ns: now + 700,
            ..Span::default()
        };
        d_del.attributes.insert("_version".into(), JsonValue::Int(2));
        d_del
            .attributes
            .insert("is_deleted".into(), JsonValue::Bool(true));
        db.ingest_spans(vec![d_del]).unwrap();
        {
            let inner = db.inner.read().unwrap();
            let mut idx = inner.indexes.write().unwrap();
            assert!(idx.ivf_vector.is_none(), "fixture must have no IVF index");
            idx.vector.insert(d_tid, d_sid, &[0.0, 0.0, 1.0, 0.0]);
            assert!(idx.vector.contains(phantom_tid, phantom_sid));
            assert!(idx.vector.contains(d_tid, d_sid));
        }

        db.delete_user_data("nobody").unwrap();

        let inner = db.inner.read().unwrap();
        let idx = inner.indexes.read().unwrap();
        assert!(
            idx.vector.contains(k_tid, k_sid),
            "living bucket span K must stay in HNSW"
        );
        assert!(
            !idx.vector.contains(phantom_tid, phantom_sid),
            "stale loaded entry without a row must be removed from primary HNSW"
        );
        assert!(
            !idx.vector_partition_dims
                .contains_key(&(phantom_part_tid, phantom_part_sid)),
            "stale loaded partition entry without a row must be removed from vector_partition_dims"
        );
        assert!(
            idx.vector_partitions
                .get(&2)
                .is_none_or(|p| !p.contains(phantom_part_tid, phantom_part_sid)),
            "stale loaded partition entry without a row must be removed from vector_partitions"
        );
        assert!(
            !idx.vector.contains(d_tid, d_sid),
            "entry with a local delete row above an older bucket version must be removed"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
}

#[test]
fn bucket_index_delete_user_level2_loses_k_level3_keeps_k() {
    use crate::cluster::apply_level::ApplyLevelScope;

    let now = crate::model::ids::now_unix_nanos();
    for (label, level, expect_kept) in [("level_2", 2u32, false), ("level_3", 3u32, true)] {
        let nonce = TraceId::new_random().to_hex();
        let dir = std::env::temp_dir().join(format!("bucket-idx-{label}-t6-{nonce}"));
        let store_dir = std::env::temp_dir().join(format!("bucket-idx-{label}-t6-store-{nonce}"));

        let open_osp = |d: &std::path::Path, s: &std::path::Path| {
            let mut cfg = DbConfig::new(d);
            cfg.vector_dim = 4;
            cfg.auto_sketch_embeddings = false;
            cfg.async_secondary_indexing = false;
            cfg.manifest_poll_interval_ms = 60_000;
            cfg.cold_store = Some(Arc::new(
                crate::storage::object_store::LocalFsObjectStore::new(s).unwrap(),
            ));
            cfg.object_store_primary = true;
            cfg.object_store_prefix = format!("bucket-idx-t6-{label}-{nonce}");
            TrajectDb::open(cfg).unwrap()
        };

        let k_tid = TraceId::new_random();
        let k_sid = SpanId::new_random();

        {
            let db = open_osp(&dir, &store_dir);
            db.ingest_spans(vec![Span {
                trace_id: k_tid,
                span_id: k_sid,
                user_id: "bob".into(),
                name: "k".into(),
                start_ns: now,
                end_ns: now + 500,
                embedding: Some(vec![0.0, 1.0, 0.0, 0.0]),
                ..Span::default()
            }])
            .unwrap();
            db.flush().unwrap();
        }

        let synth_stamp = dir.join("indexes").join(MULTIMODAL_SYNTH_ID_STAMP_FILE);
        assert!(synth_stamp.exists());
        fs::remove_file(&synth_stamp).unwrap();

        {
            let db = open_osp(&dir, &store_dir);
            {
                let _scope = ApplyLevelScope::enter(level);
                db.delete_user_data("nobody").unwrap();
            }
            let hits = db.search_vector_raw(&[0.0, 1.0, 0.0, 0.0], 5).unwrap();
            let found = hits
                .iter()
                .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99);
            assert_eq!(
                found, expect_kept,
                "{label}: expected K presence={expect_kept}, got hits={hits:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
    }
}

#[test]
fn bucket_index_follower_without_store_replicated_delete_user_hides_mounted_and_detached() {
    use crate::storage::tiering::RetentionPolicy;

    let nonce = TraceId::new_random().to_hex();
    let leader_dir = std::env::temp_dir().join(format!("bucket-idx-foll-ldr-t8-{nonce}"));
    let follower_dir = std::env::temp_dir().join(format!("bucket-idx-foll-flw-t8-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("bucket-idx-foll-store-t8-{nonce}"));
    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);

    let open_plain = |d: &std::path::Path, store: Option<&std::path::Path>| {
        let mut cfg = DbConfig::new(d);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.cold_store = store.map(|s| {
            Arc::new(crate::storage::object_store::LocalFsObjectStore::new(s).unwrap())
                as Arc<dyn crate::storage::object_store::ObjectStore>
        });
        cfg.object_store_primary = false;
        TrajectDb::open(cfg).unwrap()
    };

    let alice_det_tid = TraceId::new_random();
    let alice_det_sid = SpanId::new_random();
    let bob_det_tid = TraceId::new_random();
    let bob_det_sid = SpanId::new_random();
    let alice_mnt_tid = TraceId::new_random();
    let alice_mnt_sid = SpanId::new_random();
    let bob_mnt_tid = TraceId::new_random();
    let bob_mnt_sid = SpanId::new_random();

    let v_alice_det = vec![1.0_f32, 0.0, 0.0, 0.0];
    let v_alice_mnt = vec![0.0_f32, 1.0, 0.0, 0.0];
    let v_bob_mnt = vec![0.0_f32, 0.0, 1.0, 0.0];

    let leader = open_plain(&leader_dir, None);
    let mut replicated_lsn;

    {
        let follower = open_plain(&follower_dir, Some(&store_dir));

        // 1. Alice span 1 + Bob cold span -> replicate -> follower flushes and moves them to the bucket.
        leader
            .ingest_spans(vec![
                Span {
                    trace_id: alice_det_tid,
                    span_id: alice_det_sid,
                    user_id: "alice".into(),
                    name: "alice_detached".into(),
                    start_ns: cold_ns,
                    end_ns: cold_ns + 500,
                    embedding: Some(v_alice_det.clone()),
                    ..Span::default()
                },
                Span {
                    trace_id: bob_det_tid,
                    span_id: bob_det_sid,
                    user_id: "bob".into(),
                    name: "bob_detached".into(),
                    start_ns: cold_ns + 100,
                    end_ns: cold_ns + 600,
                    embedding: Some(vec![0.0, 0.0, 0.0, 1.0]),
                    ..Span::default()
                },
            ])
            .unwrap();
        let batch1 = leader.wal_entries_since(0, 1_000).unwrap();
        replicated_lsn = batch1.last().map(|e| e.lsn).unwrap_or(0);
        follower.apply_replicated_wal_entries(batch1).unwrap();
        follower.flush().unwrap();
        follower
            .set_retention_policy(RetentionPolicy {
                policy_id: "move_cold".into(),
                warm_after_secs: None,
                cold_after_secs: Some(3_600),
                tape_after_secs: None,
                expire_after_secs: None,
                keep_eval_scores_forever: true,
                rules: vec![],
                created_ns: now,
            })
            .unwrap();
        follower.apply_retention(None, None, Some(now)).unwrap();

        // 2. Alice span 2 + Bob span -> replicate -> follower flushes into a local mounted file.
        leader
            .ingest_spans(vec![
                Span {
                    trace_id: alice_mnt_tid,
                    span_id: alice_mnt_sid,
                    user_id: "alice".into(),
                    name: "alice_mounted".into(),
                    start_ns: now,
                    end_ns: now + 500,
                    embedding: Some(v_alice_mnt.clone()),
                    ..Span::default()
                },
                Span {
                    trace_id: bob_mnt_tid,
                    span_id: bob_mnt_sid,
                    user_id: "bob".into(),
                    name: "bob_mounted".into(),
                    start_ns: now + 100,
                    end_ns: now + 600,
                    embedding: Some(v_bob_mnt.clone()),
                    ..Span::default()
                },
            ])
            .unwrap();
        let batch2 = leader.wal_entries_since(replicated_lsn, 1_000).unwrap();
        replicated_lsn = batch2.last().map(|e| e.lsn).unwrap_or(replicated_lsn);
        follower.apply_replicated_wal_entries(batch2).unwrap();
        follower.flush().unwrap();
    }

    // Reopen follower WITHOUT the cold store so alice's first file is detached and second is mounted.
    let follower = open_plain(&follower_dir, None);
    assert!(
        follower.has_pending_cold_segments().unwrap(),
        "follower must have detached pending cold segment"
    );
    assert!(
        follower
            .search_vector_raw(&v_alice_det, 5)
            .unwrap()
            .iter()
            .any(|h| h.span_id == alice_det_sid),
        "before purge, detached alice span is in loaded HNSW"
    );
    assert!(
        follower
            .search_vector_raw(&v_alice_mnt, 5)
            .unwrap()
            .iter()
            .any(|h| h.span_id == alice_mnt_sid),
        "before purge, mounted alice span is in loaded HNSW"
    );

    // Leader runs DELETE USER 'alice'; replicate WAL purge to follower without the store.
    leader.delete_user_data("alice").unwrap();
    let purge_entries = leader.wal_entries_since(replicated_lsn, 1_000).unwrap();
    assert!(!purge_entries.is_empty(), "leader must emit GdprPurgeUser WAL record");
    follower.apply_replicated_wal_entries(purge_entries).unwrap();

    let assert_alice_gone = |db: &TrajectDb, stage: &str| {
        let hits_det = db.search_vector_raw(&v_alice_det, 5).unwrap();
        assert!(
            hits_det.iter().all(|h| h.span_id != alice_det_sid),
            "{stage}: detached alice span must not be found in vector search: {hits_det:?}"
        );
        let hits_mnt = db.search_vector_raw(&v_alice_mnt, 5).unwrap();
        assert!(
            hits_mnt.iter().all(|h| h.span_id != alice_mnt_sid),
            "{stage}: mounted alice span must not be found in vector search: {hits_mnt:?}"
        );
        let hits_bob = db.search_vector_raw(&v_bob_mnt, 5).unwrap();
        assert!(
            hits_bob
                .iter()
                .any(|h| h.trace_id == bob_mnt_tid && h.span_id == bob_mnt_sid && h.similarity > 0.99),
            "{stage}: bob's mounted span must remain searchable: {hits_bob:?}"
        );
        let sql = db
            .query("SELECT span_id FROM spans WHERE user_id = 'alice'")
            .unwrap();
        assert!(
            sql.rows.is_empty(),
            "{stage}: SQL must return zero rows for alice, got {:?}",
            sql.rows
        );
    };

    assert_alice_gone(&follower, "before_attach");

    let mounted = follower
        .attach_cold_object_store(Arc::new(
            crate::storage::object_store::LocalFsObjectStore::new(&store_dir).unwrap(),
        ))
        .unwrap();
    assert_eq!(mounted, 1, "expected 1 detached cold segment to mount on attach");
    assert!(
        !follower.has_pending_cold_segments().unwrap(),
        "no pending cold segments should remain after attach"
    );
    assert_alice_gone(&follower, "after_attach");
    let bob_det_sql = follower
        .query(&format!(
            "SELECT span_id FROM spans WHERE span_id = '{}'",
            bob_det_sid.to_hex()
        ))
        .unwrap();
    assert_eq!(
        bob_det_sql.rows.len(),
        1,
        "bob span in the reattached cold file must remain queryable in SQL"
    );

    drop(follower);
    drop(leader);
    let _ = fs::remove_dir_all(&leader_dir);
    let _ = fs::remove_dir_all(&follower_dir);
    let _ = fs::remove_dir_all(&store_dir);
}

#[test]
fn bucket_index_follower_replicated_delete_user_removes_linked_voice_turn_vectors() {
    use crate::VoiceSpeaker;
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::tiering::RetentionPolicy;

    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);

    let cases = [
        ("same_dim_with_alice_span", 4usize, false, true),
        ("same_dim_without_alice_span", 4usize, false, false),
        ("other_dim_no_ivf_with_alice_span", 8usize, false, true),
        ("other_dim_no_ivf_without_alice_span", 8usize, false, false),
        ("other_dim_with_s_vec_ivf_with_alice_span", 8usize, true, true),
        ("other_dim_with_s_vec_ivf_without_alice_span", 8usize, true, false),
    ];

    for (label, turn_dim, s_has_own_vec_with_ivf, alice_has_living_span) in cases {
        let nonce = TraceId::new_random().to_hex();
        let leader_dir =
            std::env::temp_dir().join(format!("bucket-idx-foll-vt-ldr-{label}-{nonce}"));
        let follower_dir =
            std::env::temp_dir().join(format!("bucket-idx-foll-vt-flw-{label}-{nonce}"));
        let store_dir =
            std::env::temp_dir().join(format!("bucket-idx-foll-vt-store-{label}-{nonce}"));

        let open_plain = |d: &std::path::Path, store: Option<&std::path::Path>| {
            let mut cfg = DbConfig::new(d);
            cfg.vector_dim = 4;
            cfg.auto_sketch_embeddings = false;
            cfg.async_secondary_indexing = false;
            cfg.cold_store = store.map(|s| {
                Arc::new(crate::storage::object_store::LocalFsObjectStore::new(s).unwrap())
                    as Arc<dyn crate::storage::object_store::ObjectStore>
            });
            cfg.object_store_primary = false;
            TrajectDb::open(cfg).unwrap()
        };

        let s_tid = TraceId::new_random();
        let s_sid = SpanId::new_random();
        let k_tid = TraceId::new_random();
        let k_sid = SpanId::new_random();
        let a_tid = TraceId::new_random();
        let a_sid = SpanId::new_random();

        let v_s = vec![0.0_f32, 1.0, 0.0, 0.0];
        let v_k = vec![0.0_f32, 0.0, 1.0, 0.0];
        let v_a = vec![1.0_f32, 0.0, 0.0, 0.0];
        let v_vt: Vec<f32> = if turn_dim == 4 {
            vec![0.0_f32, 0.0, 0.0, 1.0]
        } else {
            vec![1.0_f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
        };

        let leader = open_plain(&leader_dir, None);
        let follower = open_plain(&follower_dir, Some(&store_dir));

        // 1. Ingest Bob's spans S and K, replicate to follower, flush, and move the segment to
        //    the mounted bucket store so S lives in a mounted bucket file.
        leader
            .ingest_spans(vec![
                Span {
                    trace_id: s_tid,
                    span_id: s_sid,
                    user_id: "bob".into(),
                    name: "bob_s".into(),
                    start_ns: cold_ns,
                    end_ns: cold_ns + 500,
                    embedding: s_has_own_vec_with_ivf.then(|| v_s.clone()),
                    ..Span::default()
                },
                Span {
                    trace_id: k_tid,
                    span_id: k_sid,
                    user_id: "bob".into(),
                    name: "bob_k".into(),
                    start_ns: cold_ns + 100,
                    end_ns: cold_ns + 600,
                    embedding: Some(v_k.clone()),
                    ..Span::default()
                },
            ])
            .unwrap();
        let batch1 = leader.wal_entries_since(0, 1_000).unwrap();
        let mut replicated_lsn = batch1.last().map(|e| e.lsn).unwrap_or(0);
        follower.apply_replicated_wal_entries(batch1).unwrap();
        follower.flush().unwrap();
        follower
            .set_retention_policy(RetentionPolicy {
                policy_id: "move_cold".into(),
                warm_after_secs: None,
                cold_after_secs: Some(3_600),
                tape_after_secs: None,
                expire_after_secs: None,
                keep_eval_scores_forever: true,
                rules: vec![],
                created_ns: now,
            })
            .unwrap();
        follower.apply_retention(None, None, Some(now)).unwrap();

        {
            let inner = follower.inner.read().unwrap();
            assert!(
                !inner.columnar.has_pending_cold(),
                "{label}: bucket segment must stay mounted"
            );
            assert!(
                inner.columnar.segments.iter().any(|s| s.is_cold_remote())
                    && inner.columnar.segments.iter().all(|s| s.is_cold_remote()),
                "{label}: bob's S and K must reside only in a mounted bucket segment"
            );
        }

        // 2. Write Alice's voice turn naming Bob's span S, plus an optional living span for Alice,
        //    and replicate to the follower.
        leader
            .put_voice_turn(VoiceTurn {
                turn_id: format!("alice_turn_{label}"),
                session_id: format!("sess_alice_{label}"),
                trace_id: s_tid,
                span_id: Some(s_sid),
                user_id: "alice".into(),
                turn_index: 0,
                speaker: VoiceSpeaker::User,
                speech_start_ns: now,
                speech_end_ns: now + 500,
                spoken_text: "alice linked voice turn".into(),
                embedding: Some(v_vt.clone()),
                ..VoiceTurn::default()
            })
            .unwrap();
        if alice_has_living_span {
            leader
                .ingest_spans(vec![Span {
                    trace_id: a_tid,
                    span_id: a_sid,
                    user_id: "alice".into(),
                    name: "alice_living".into(),
                    start_ns: now,
                    end_ns: now + 500,
                    embedding: Some(v_a.clone()),
                    ..Span::default()
                }])
                .unwrap();
        }
        let batch2 = leader.wal_entries_since(replicated_lsn, 1_000).unwrap();
        replicated_lsn = batch2.last().map(|e| e.lsn).unwrap_or(replicated_lsn);
        follower.apply_replicated_wal_entries(batch2).unwrap();

        if s_has_own_vec_with_ivf {
            let mut ivf_items = vec![
                IvfVectorItem {
                    trace_id: s_tid,
                    span_id: s_sid,
                    tenant_id: String::new(),
                    vector: v_s.clone(),
                },
                IvfVectorItem {
                    trace_id: k_tid,
                    span_id: k_sid,
                    tenant_id: String::new(),
                    vector: v_k.clone(),
                },
            ];
            if alice_has_living_span {
                ivf_items.push(IvfVectorItem {
                    trace_id: a_tid,
                    span_id: a_sid,
                    tenant_id: String::new(),
                    vector: v_a.clone(),
                });
            }
            follower
                .build_ivf_vector_index(
                    &ivf_items,
                    &IvfBuildConfig {
                        dim: 4,
                        metric: DistanceMetric::Cosine,
                        nlist: 1,
                        store_exact_f32: true,
                        ..IvfBuildConfig::default()
                    },
                )
                .unwrap();
        }

        // Confirm pre-erasure search visibility on the follower.
        let pre_vt = follower.search_vector_raw(&v_vt, 5).unwrap();
        assert!(
            pre_vt
                .iter()
                .any(|h| h.trace_id == s_tid && h.span_id == s_sid && h.similarity > 0.99),
            "{label}: before purge, alice's linked voice turn vector must be searchable: {pre_vt:?}"
        );
        if s_has_own_vec_with_ivf {
            let pre_s = follower.search_vector_raw(&v_s, 5).unwrap();
            assert!(
                pre_s
                    .iter()
                    .any(|h| h.trace_id == s_tid && h.span_id == s_sid && h.similarity > 0.99),
                "{label}: before purge, bob's S must be searchable by its own vector: {pre_s:?}"
            );
        }

        // 3. Replicate DELETE USER 'alice' from leader to follower.
        leader.delete_user_data("alice").unwrap();
        let purge_entries = leader.wal_entries_since(replicated_lsn, 1_000).unwrap();
        assert!(
            !purge_entries.is_empty(),
            "{label}: leader must emit GdprPurgeUser WAL record"
        );
        follower.apply_replicated_wal_entries(purge_entries).unwrap();

        // 4. Verify Alice's voice turn vector finds nothing, Alice's living span (if any) is gone,
        //    Bob's bucket span K remains in HNSW, and S remains findable by its own vector when it
        //    has one without adding extra_lsm_ids to IVF exclusions.
        let post_vt = follower.search_vector_raw(&v_vt, 5).unwrap();
        if turn_dim == 4 {
            assert!(
                post_vt
                    .iter()
                    .all(|h| h.span_id != s_sid && h.similarity < 0.5),
                "{label}: erased alice voice turn vector must find nothing: {post_vt:?}"
            );
        } else {
            assert!(
                post_vt.is_empty(),
                "{label}: erased alice other-dim voice turn vector must find nothing: {post_vt:?}"
            );
        }

        let post_k = follower.search_vector_raw(&v_k, 5).unwrap();
        assert!(
            post_k
                .iter()
                .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
            "{label}: bob's mounted bucket span K must remain searchable: {post_k:?}"
        );

        if s_has_own_vec_with_ivf {
            let post_s_raw = follower.search_vector_raw(&v_s, 5).unwrap();
            assert!(
                post_s_raw
                    .iter()
                    .any(|h| h.trace_id == s_tid && h.span_id == s_sid && h.similarity > 0.99),
                "{label}: bob's S must stay searchable by its own vector (raw): {post_s_raw:?}"
            );
            let (post_s_ivf, _, which) = follower
                .search_vector_ivf_reporting_index(&v_s, 5, 0, None)
                .unwrap();
            assert_eq!(which, "ivf", "{label}: IVF index must answer for S");
            assert!(
                post_s_ivf
                    .iter()
                    .any(|h| h.trace_id == s_tid && h.span_id == s_sid && h.similarity > 0.99),
                "{label}: bob's S must stay searchable by its own vector (ivf): {post_s_ivf:?}"
            );
        }

        if alice_has_living_span {
            let post_a = follower.search_vector_raw(&v_a, 5).unwrap();
            assert!(
                post_a.iter().all(|h| h.span_id != a_sid),
                "{label}: erased alice living span must not be searchable: {post_a:?}"
            );
            if s_has_own_vec_with_ivf {
                let (post_a_ivf, _) = follower.search_vector_ivf(&v_a, 5, 0, None).unwrap();
                assert!(
                    post_a_ivf.iter().all(|h| h.span_id != a_sid),
                    "{label}: erased alice living span must be excluded from IVF: {post_a_ivf:?}"
                );
            }
        }

        {
            let inner = follower.inner.read().unwrap();
            let idx = inner.indexes.read().unwrap();
            assert!(
                idx.vector.contains(k_tid, k_sid),
                "{label}: bucket span K must remain in primary HNSW"
            );
            assert!(
                !idx.vector.contains(s_tid, s_sid),
                "{label}: linked voice turn ID must be removed from primary HNSW"
            );
            if turn_dim != 4 {
                assert!(
                    idx.vector_partitions
                        .get(&turn_dim)
                        .is_none_or(|p| !p.contains(s_tid, s_sid)),
                    "{label}: linked voice turn ID must be removed from width-{turn_dim} partition"
                );
                assert!(
                    !idx.vector_partition_dims.contains_key(&(s_tid, s_sid)),
                    "{label}: vector_partition_dims must drop linked voice turn ID"
                );
            }
            if alice_has_living_span {
                assert!(
                    !idx.vector.contains(a_tid, a_sid),
                    "{label}: erased alice living span must be removed from primary HNSW"
                );
            }
            if s_has_own_vec_with_ivf {
                let ivf = idx.ivf_vector.as_ref().expect("IVF index must stay attached");
                assert!(
                    !ivf.is_deleted(s_tid, s_sid),
                    "{label}: extra_lsm_ids must not be added to IVF exclusions"
                );
                assert!(
                    !ivf.is_deleted(k_tid, k_sid),
                    "{label}: living K must not be excluded from IVF"
                );
            }
        }

        let alice_sql = follower
            .query("SELECT span_id FROM spans WHERE user_id = 'alice'")
            .unwrap();
        assert!(
            alice_sql.rows.is_empty(),
            "{label}: SQL must return zero rows for alice: {:?}",
            alice_sql.rows
        );
        let bob_s_sql = follower
            .query(&format!(
                "SELECT span_id FROM spans WHERE span_id = '{}'",
                s_sid.to_hex()
            ))
            .unwrap();
        assert_eq!(
            bob_s_sql.rows.len(),
            1,
            "{label}: bob's bucket span S must remain queryable in SQL"
        );

        drop(follower);
        drop(leader);
        let _ = fs::remove_dir_all(&leader_dir);
        let _ = fs::remove_dir_all(&follower_dir);
        let _ = fs::remove_dir_all(&store_dir);
    }
}

#[test]
fn bucket_index_delete_user_removes_extra_lsm_ids_without_adding_ivf_exclusions() {
    use crate::VoiceSpeaker;
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("bucket-idx-extra-lsm-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("bucket-idx-extra-lsm-store-{nonce}"));
    let now = crate::model::ids::now_unix_nanos();

    let open_osp = |d: &std::path::Path, s: &std::path::Path| {
        let mut cfg = DbConfig::new(d);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.manifest_poll_interval_ms = 60_000;
        cfg.cold_store = Some(Arc::new(
            crate::storage::object_store::LocalFsObjectStore::new(s).unwrap(),
        ));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = format!("bucket-idx-extra-lsm-{nonce}");
        TrajectDb::open(cfg).unwrap()
    };

    let k_tid = TraceId::new_random();
    let k_sid = SpanId::new_random();
    let vt_tid = TraceId::new_random();
    let vt_turn_id = "alice_voice_turn_1";
    let vt_synth_sid = synthetic_multimodal_span_id("voice", vt_turn_id);
    let v_k = vec![0.0_f32, 1.0, 0.0, 0.0];
    let v_vt = vec![1.0_f32, 0.0, 0.0, 0.0];

    {
        let db = open_osp(&dir, &store_dir);
        db.ingest_spans(vec![Span {
            trace_id: k_tid,
            span_id: k_sid,
            user_id: "bob".into(),
            name: "k".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(v_k.clone()),
            ..Span::default()
        }])
        .unwrap();
        db.put_voice_turn(VoiceTurn {
            turn_id: vt_turn_id.into(),
            session_id: "sess_alice".into(),
            trace_id: vt_tid,
            span_id: None,
            user_id: "alice".into(),
            turn_index: 0,
            speaker: VoiceSpeaker::User,
            speech_start_ns: now,
            speech_end_ns: now + 500,
            spoken_text: "alice voice turn".into(),
            embedding: Some(v_vt.clone()),
            ..VoiceTurn::default()
        })
        .unwrap();
        db.flush().unwrap();

        // Build an IVF index carrying both K and the synthetic voice-turn ID so we can confirm
        // DELETE USER removes `extra_lsm_ids` from HNSW without adding them to IVF exclusions.
        db.build_ivf_vector_index(
            &[
                IvfVectorItem {
                    trace_id: k_tid,
                    span_id: k_sid,
                    tenant_id: String::new(),
                    vector: v_k.clone(),
                },
                IvfVectorItem {
                    trace_id: vt_tid,
                    span_id: vt_synth_sid,
                    tenant_id: String::new(),
                    vector: v_vt.clone(),
                },
            ],
            &IvfBuildConfig {
                dim: 4,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                store_exact_f32: true,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();
    }

    let synth_stamp = dir.join("indexes").join(MULTIMODAL_SYNTH_ID_STAMP_FILE);
    assert!(synth_stamp.exists());
    fs::remove_file(&synth_stamp).unwrap();

    {
        let db = open_osp(&dir, &store_dir);
        db.delete_user_data("alice").unwrap();

        let inner = db.inner.read().unwrap();
        let idx = inner.indexes.read().unwrap();
        assert!(
            idx.vector.contains(k_tid, k_sid),
            "bucket span K must remain in HNSW"
        );
        assert!(
            !idx.vector.contains(vt_tid, vt_synth_sid),
            "erased user's extra_lsm_ids entry must be removed from HNSW"
        );
        let ivf = idx.ivf_vector.as_ref().expect("IVF index must stay attached");
        assert!(
            !ivf.is_deleted(vt_tid, vt_synth_sid),
            "extra_lsm_ids must not be added to IVF exclusions"
        );
        assert!(
            !ivf.is_deleted(k_tid, k_sid),
            "living K must not be excluded from IVF"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
}

#[test]
fn bucket_index_legacy_crc_pending_leaves_synth_stamp_false_and_blocks_strict_repair() {
    use crate::storage::columnar_seg::{ColumnarSegment, SegmentWriteOptions};
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};

    let nonce = TraceId::new_random().to_hex();
    let base = std::env::temp_dir().join(format!("bucket-idx-leg-crc-{nonce}"));
    let build_dir = base.join("build");
    let db_dir = base.join("db");
    fs::create_dir_all(&build_dir).unwrap();
    fs::create_dir_all(&db_dir).unwrap();

    let now = crate::model::ids::now_unix_nanos();
    let k_tid = TraceId::new_random();
    let k_sid = SpanId::new_random();
    let k_span = Span {
        trace_id: k_tid,
        span_id: k_sid,
        user_id: "bob".into(),
        name: "k_legacy".into(),
        start_ns: now,
        end_ns: now + 500,
        embedding: Some(vec![0.0, 1.0, 0.0, 0.0]),
        ..Span::default()
    };

    let built = ColumnarSegment::write_with_segment_options(
        &build_dir,
        7,
        std::slice::from_ref(&k_span),
        SegmentWriteOptions {
            min_lsn: 1,
            max_lsn: 10,
            key_ring: None,
            merkle_handle: None,
            allow_mmap: false,
            build_fst: false,
            profile: crate::codec::compress::CompressionProfile::Fast,
            replaces_segment_id: None,
        },
    )
    .unwrap();
    let legacy_bytes = built.strip_section_crcs_bytes_for_test().unwrap();
    let _ = fs::remove_file(&built.path);

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let key = "cold/seg_00000007.tseg".to_string();
    store.put(&key, &legacy_bytes).unwrap();

    let mut cfg = DbConfig::new(&db_dir);
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let cold_seg = Arc::new(
        ColumnarSegment::open_remote_with_keyring(
            db_dir.join("segments").join("seg_00000007.tseg"),
            key,
            legacy_bytes.len() as u64,
            Arc::clone(&store),
            None,
        )
        .unwrap(),
    );
    assert!(cold_seg.is_cold_remote());
    assert!(cold_seg.legacy_crc_pending());

    {
        let mut inner = db.inner.write().unwrap();
        inner.columnar.segments.push(Arc::clone(&cold_seg));
        inner.columnar.reserve_segment_id_past(8);
        let mut idx = inner.indexes.write().unwrap();
        idx.vector.insert(k_tid, k_sid, &[0.0, 1.0, 0.0, 0.0]);
        idx.sketches_current = false;
        idx.multimodal_synth_ids_current = false;
    }

    {
        let inner = db.inner.read().unwrap();
        assert!(
            db.should_preserve_bucket_vectors_on_rebuild(&inner, false),
            "non-strict rebuild (open/explicit) should still repair with legacy_crc_pending bucket file"
        );
        assert!(
            !db.should_preserve_bucket_vectors_on_rebuild(&inner, true),
            "DELETE USER / WAL follower must keep local-only rebuild while a bucket file has legacy_crc_pending"
        );
    }

    db.rebuild_secondary_indexes().unwrap();

    {
        let inner = db.inner.read().unwrap();
        let idx = inner.indexes.read().unwrap();
        assert!(
            idx.vector.contains(k_tid, k_sid),
            "explicit rebuild must keep K from legacy_crc_pending bucket file"
        );
        assert!(
            !idx.sketches_current,
            "sketches_current must remain unchanged when bucket file kept an entry"
        );
        assert!(
            !idx.multimodal_synth_ids_current,
            "multimodal_synth_ids_current must remain unchanged when a bucket file has legacy_crc_pending"
        );
        assert!(
            cold_seg.legacy_crc_pending(),
            "rebuild must not download the bucket file"
        );
    }

    drop(db);
    let _ = fs::remove_dir_all(&base);
}


#[test]
fn bucket_index_snapshot_purge_keeps_k_across_upload_and_reopen() {
    use crate::cluster::apply_level::ApplyLevelScope;

    let now = crate::model::ids::now_unix_nanos();
    let v_k = vec![0.0_f32, 1.0, 0.0, 0.0];
    let v_other = vec![1.0_f32, 0.0, 0.0, 0.0];
    let v_new = vec![0.0_f32, 0.0, 1.0, 0.0];

    for (label, level, expect_kept) in [("level_2", 2u32, false), ("level_3", 3u32, true)] {
        let nonce = TraceId::new_random().to_hex();
        let dir = std::env::temp_dir().join(format!("bucket-idx-snap-{label}-t7-{nonce}"));
        let store_dir =
            std::env::temp_dir().join(format!("bucket-idx-snap-{label}-t7-store-{nonce}"));
        let dir_copy =
            std::env::temp_dir().join(format!("bucket-idx-snap-{label}-t7-copy-{nonce}"));
        let store_copy =
            std::env::temp_dir().join(format!("bucket-idx-snap-{label}-t7-store-copy-{nonce}"));

        let open_osp = |d: &std::path::Path, s: &std::path::Path| {
            let mut cfg = DbConfig::new(d);
            cfg.vector_dim = 4;
            cfg.auto_sketch_embeddings = false;
            cfg.async_secondary_indexing = false;
            cfg.manifest_poll_interval_ms = 60_000;
            cfg.cold_store = Some(Arc::new(
                crate::storage::object_store::LocalFsObjectStore::new(s).unwrap(),
            ));
            cfg.object_store_primary = true;
            cfg.object_store_prefix = format!("bucket-idx-t7-{label}-{nonce}");
            TrajectDb::open(cfg).unwrap()
        };

        let k_tid = TraceId::new_random();
        let k_sid = SpanId::new_random();
        let other_tid = TraceId::new_random();
        let other_sid = SpanId::new_random();

        {
            let db = open_osp(&dir, &store_dir);
            db.ingest_spans(vec![
                Span {
                    trace_id: k_tid,
                    span_id: k_sid,
                    user_id: "bob".into(),
                    name: "k".into(),
                    start_ns: now,
                    end_ns: now + 500,
                    embedding: Some(v_k.clone()),
                    ..Span::default()
                },
                Span {
                    trace_id: other_tid,
                    span_id: other_sid,
                    user_id: "alice".into(),
                    name: "other".into(),
                    start_ns: now + 100,
                    end_ns: now + 600,
                    embedding: Some(v_other.clone()),
                    ..Span::default()
                },
            ])
            .unwrap();
            db.flush().unwrap();

            assert!(
                !db.inner
                    .read()
                    .unwrap()
                    .indexes
                    .read()
                    .unwrap()
                    .has_unpersisted_erasure,
                "{label}: clean flush must clear has_unpersisted_erasure"
            );

            {
                let _scope = ApplyLevelScope::enter(level);
                db.purge_trace_except(&other_tid, Some(&HashSet::new()))
                    .unwrap();
            }

            let hits_k = db.search_vector_raw(&v_k, 5).unwrap();
            let found_k = hits_k
                .iter()
                .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99);
            assert_eq!(
                found_k, expect_kept,
                "{label}: live after snapshot purge expected K presence={expect_kept}, got hits={hits_k:?}"
            );
            let hits_other = db.search_vector_raw(&v_other, 5).unwrap();
            assert!(
                hits_other.iter().all(|h| h.trace_id != other_tid),
                "{label}: purged trace must be gone from HNSW (hits={hits_other:?})"
            );

            if expect_kept {
                assert!(
                    !db.inner
                        .read()
                        .unwrap()
                        .indexes
                        .read()
                        .unwrap()
                        .has_unpersisted_erasure,
                    "{label}: snapshot purge must restore prior has_unpersisted_erasure=false"
                );

                // Ingest a new span, run flush_with_mode(false) (upload without saving secondary
                // indexes), and open a copy without flushing: saved vectors.thnsw must stay on
                // disk so K is still found after reopen.
                db.ingest_spans(vec![Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    user_id: "carol".into(),
                    name: "post_purge".into(),
                    start_ns: now + 200,
                    end_ns: now + 700,
                    embedding: Some(v_new.clone()),
                    ..Span::default()
                }])
                .unwrap();
                db.flush_with_mode(false).unwrap();
                assert!(
                    dir.join("indexes").join("vectors.thnsw").exists(),
                    "{label}: flush_with_mode(false) must not delete saved vectors.thnsw"
                );
                let hits_after_upload = db.search_vector_raw(&v_k, 5).unwrap();
                assert!(
                    hits_after_upload
                        .iter()
                        .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
                    "{label}: K must remain searchable after ingest + flush_with_mode(false)"
                );

                copy_dir_without_lock(&dir, &dir_copy);
                copy_dir_without_lock(&store_dir, &store_copy);
            }
        }

        if expect_kept {
            let reopened = open_osp(&dir_copy, &store_copy);
            let hits_reopen = reopened.search_vector_raw(&v_k, 5).unwrap();
            assert!(
                hits_reopen
                    .iter()
                    .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
                "{label}: K must still be found after opening a copy (hits={hits_reopen:?})"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
        let _ = fs::remove_dir_all(&dir_copy);
        let _ = fs::remove_dir_all(&store_copy);
    }
}

#[test]
fn bucket_index_snapshot_purge_restores_unpersisted_erasure_on_error() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("bucket-idx-snap-err-t7-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("bucket-idx-snap-err-t7-store-{nonce}"));
    let now = crate::model::ids::now_unix_nanos();

    let mut cfg = DbConfig::new(&dir);
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    cfg.manifest_poll_interval_ms = 60_000;
    cfg.cold_store = Some(Arc::new(
        crate::storage::object_store::LocalFsObjectStore::new(&store_dir).unwrap(),
    ));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = format!("bucket-idx-snap-err-t7-{nonce}");
    let db = TrajectDb::open(cfg).unwrap();

    let k_tid = TraceId::new_random();
    let k_sid = SpanId::new_random();
    let o_tid = TraceId::new_random();
    let o_sid = SpanId::new_random();
    let d_tid = TraceId::new_random();
    let d_sid = SpanId::new_random();
    let v_k = vec![0.0_f32, 1.0, 0.0, 0.0];
    let v_o = vec![1.0_f32, 0.0, 0.0, 0.0];
    let v_d = vec![0.0_f32, 0.0, 1.0, 0.0];

    let mut sp_d = Span {
        trace_id: d_tid,
        span_id: d_sid,
        user_id: "bob".into(),
        name: "d_v1".into(),
        start_ns: now + 200,
        end_ns: now + 700,
        embedding: Some(v_d.clone()),
        ..Span::default()
    };
    sp_d.attributes.insert("_version".into(), JsonValue::Int(1));

    db.ingest_spans(vec![
        Span {
            trace_id: k_tid,
            span_id: k_sid,
            user_id: "bob".into(),
            name: "k".into(),
            start_ns: now,
            end_ns: now + 500,
            embedding: Some(v_k.clone()),
            ..Span::default()
        },
        Span {
            trace_id: o_tid,
            span_id: o_sid,
            user_id: "alice".into(),
            name: "o".into(),
            start_ns: now + 100,
            end_ns: now + 600,
            embedding: Some(v_o.clone()),
            ..Span::default()
        },
        sp_d,
    ])
    .unwrap();
    db.flush().unwrap();

    // Attach a local .tivf index and persist an LWW tombstone run file, then corrupt the run file
    // so `prune_secondary_indexes_for_erasure` fails AFTER setting `has_unpersisted_erasure = true`.
    db.build_ivf_vector_index(
        &[
            IvfVectorItem {
                trace_id: k_tid,
                span_id: k_sid,
                tenant_id: String::new(),
                vector: v_k.clone(),
            },
            IvfVectorItem {
                trace_id: o_tid,
                span_id: o_sid,
                tenant_id: String::new(),
                vector: v_o.clone(),
            },
            IvfVectorItem {
                trace_id: d_tid,
                span_id: d_sid,
                tenant_id: String::new(),
                vector: v_d.clone(),
            },
        ],
        &IvfBuildConfig {
            dim: 4,
            metric: DistanceMetric::Cosine,
            nlist: 1,
            store_exact_f32: true,
            ..IvfBuildConfig::default()
        },
    )
    .unwrap();

    let mut d_del = Span {
        trace_id: d_tid,
        span_id: d_sid,
        user_id: "bob".into(),
        name: "d_del".into(),
        start_ns: now + 300,
        end_ns: now + 800,
        ..Span::default()
    };
    d_del.attributes.insert("_version".into(), JsonValue::Int(2));
    d_del
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    db.ingest_spans_lww(vec![d_del]).unwrap();
    db.flush().unwrap();

    let tomb_dir = dir.join(LWW_TOMBSTONE_DIR);
    let mut corrupted = 0usize;
    for entry in fs::read_dir(&tomb_dir).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("rrun") {
            fs::write(&p, b"corrupt-lww-tombstone-run-bytes").unwrap();
            corrupted += 1;
        }
    }
    assert!(corrupted > 0, "expected at least one .rrun file to corrupt");

    // Case 1: prior value is false -> must still be false after prune returns Err.
    assert!(
        !db.inner
            .read()
            .unwrap()
            .indexes
            .read()
            .unwrap()
            .has_unpersisted_erasure
    );
    {
        let _scope = ApplyLevelScope::enter(3);
        let err = db
            .purge_trace_except(&o_tid, Some(&HashSet::new()))
            .expect_err("corrupted LWW tombstone run must cause prune to fail");
        let _ = err;
    }
    {
        let inner = db.inner.read().unwrap();
        let idx = inner.indexes.read().unwrap();
        assert!(
            !idx.has_unpersisted_erasure,
            "has_unpersisted_erasure must be restored to false even after a prune error"
        );
        assert!(
            idx.vector.contains(k_tid, k_sid),
            "bucket span K must remain in HNSW"
        );
        assert!(
            !idx.vector.contains(o_tid, o_sid),
            "purged trace O must already be removed from HNSW"
        );
    }

    // Case 2: prior value is true -> must stay true after prune returns Err.
    db.inner
        .read()
        .unwrap()
        .indexes
        .write()
        .unwrap()
        .has_unpersisted_erasure = true;
    {
        let _scope = ApplyLevelScope::enter(3);
        assert!(
            db.purge_trace_except(&o_tid, Some(&HashSet::new())).is_err(),
            "corrupted LWW tombstone run must fail again"
        );
    }
    assert!(
        db.inner
            .read()
            .unwrap()
            .indexes
            .read()
            .unwrap()
            .has_unpersisted_erasure,
        "has_unpersisted_erasure must be restored to true when previously true"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
}

#[test]
fn bucket_index_vacuum_with_missing_synth_stamp_keeps_k() {
    use crate::cluster::apply_level::ApplyLevelScope;

    let now = crate::model::ids::now_unix_nanos();
    let v_k = vec![0.0_f32, 1.0, 0.0, 0.0];

    for (label, level, expect_kept) in [("level_2", 2u32, false), ("level_3", 3u32, true)] {
        let nonce = TraceId::new_random().to_hex();
        let dir = std::env::temp_dir().join(format!("bucket-idx-vac-{label}-t9-{nonce}"));
        let store_dir =
            std::env::temp_dir().join(format!("bucket-idx-vac-{label}-t9-store-{nonce}"));
        let dir_reopen =
            std::env::temp_dir().join(format!("bucket-idx-vac-{label}-t9-reopen-{nonce}"));
        let store_reopen =
            std::env::temp_dir().join(format!("bucket-idx-vac-{label}-t9-store-reopen-{nonce}"));

        let open_osp = |d: &std::path::Path, s: &std::path::Path| {
            let mut cfg = DbConfig::new(d);
            cfg.vector_dim = 4;
            cfg.auto_sketch_embeddings = false;
            cfg.async_secondary_indexing = false;
            cfg.manifest_poll_interval_ms = 60_000;
            cfg.cold_store = Some(Arc::new(
                crate::storage::object_store::LocalFsObjectStore::new(s).unwrap(),
            ));
            cfg.object_store_primary = true;
            cfg.object_store_prefix = format!("bucket-idx-t9-{label}-{nonce}");
            TrajectDb::open(cfg).unwrap()
        };

        let k_tid = TraceId::new_random();
        let k_sid = SpanId::new_random();

        // Trigger A step 1: write K (user bob) with embedding, FLUSH, stop.
        {
            let db = open_osp(&dir, &store_dir);
            db.ingest_spans(vec![Span {
                trace_id: k_tid,
                span_id: k_sid,
                user_id: "bob".into(),
                name: "k".into(),
                start_ns: now,
                end_ns: now + 500,
                embedding: Some(v_k.clone()),
                ..Span::default()
            }])
            .unwrap();
            db.flush().unwrap();
        }

        // Trigger A step 2: delete indexes/multimodal_synth_ids.version, start.
        let synth_stamp = dir.join("indexes").join(MULTIMODAL_SYNTH_ID_STAMP_FILE);
        assert!(synth_stamp.exists(), "{label}: stamp must exist after flush");
        fs::remove_file(&synth_stamp).unwrap();

        // Trigger A step 3: VACUUM.
        {
            let db = open_osp(&dir, &store_dir);
            assert!(
                !db.inner
                    .read()
                    .unwrap()
                    .indexes
                    .read()
                    .unwrap()
                    .multimodal_synth_ids_current,
                "{label}: missing stamp must mark multimodal_synth_ids_current=false on open"
            );

            let rep = {
                let _scope = ApplyLevelScope::enter(level);
                db.vacuum().unwrap()
            };
            assert_eq!(
                rep.get("indexes_rebuilt"),
                Some(&JsonValue::Bool(true)),
                "{label}: VACUUM must report indexes_rebuilt=true"
            );

            let hits_live = db.search_vector_raw(&v_k, 5).unwrap();
            let found_live = hits_live
                .iter()
                .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99);
            assert_eq!(
                found_live, expect_kept,
                "{label}: live after VACUUM expected K presence={expect_kept}, got hits={hits_live:?}"
            );

            if expect_kept {
                assert!(
                    db.inner
                        .read()
                        .unwrap()
                        .indexes
                        .read()
                        .unwrap()
                        .multimodal_synth_ids_current,
                    "{label}: repaired VACUUM must mark multimodal_synth_ids_current=true"
                );
                assert!(
                    synth_stamp.exists(),
                    "{label}: repaired VACUUM must persist multimodal_synth_ids.version"
                );
                copy_dir_without_lock(&dir, &dir_reopen);
                copy_dir_without_lock(&store_dir, &store_reopen);
            }
        }

        if expect_kept {
            let reopened = open_osp(&dir_reopen, &store_reopen);
            let hits_reopen = reopened.search_vector_raw(&v_k, 5).unwrap();
            assert!(
                hits_reopen
                    .iter()
                    .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
                "{label}: after reopen, K must still be found (hits={hits_reopen:?})"
            );
            assert!(
                reopened
                    .inner
                    .read()
                    .unwrap()
                    .indexes
                    .read()
                    .unwrap()
                    .multimodal_synth_ids_current,
                "{label}: after reopen, multimodal_synth_ids_current must be true"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
        let _ = fs::remove_dir_all(&dir_reopen);
        let _ = fs::remove_dir_all(&store_reopen);
    }
}

#[test]
fn bucket_index_vacuum_missing_synth_stamp_detached_cold_keeps_k_without_stamping() {
    use crate::storage::tiering::RetentionPolicy;

    let nonce = TraceId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("bucket-idx-vac-det-t9-{nonce}"));
    let store_dir = std::env::temp_dir().join(format!("bucket-idx-vac-det-t9-store-{nonce}"));
    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let v_k = vec![0.0_f32, 1.0, 0.0, 0.0];

    let open_plain = |d: &std::path::Path, store: Option<&std::path::Path>| {
        let mut cfg = DbConfig::new(d);
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.cold_store = store.map(|s| {
            Arc::new(crate::storage::object_store::LocalFsObjectStore::new(s).unwrap())
                as Arc<dyn crate::storage::object_store::ObjectStore>
        });
        cfg.object_store_primary = false;
        TrajectDb::open(cfg).unwrap()
    };

    let k_tid = TraceId::new_random();
    let k_sid = SpanId::new_random();

    {
        let db = open_plain(&dir, Some(&store_dir));
        db.ingest_spans(vec![Span {
            trace_id: k_tid,
            span_id: k_sid,
            user_id: "bob".into(),
            name: "k_cold".into(),
            start_ns: cold_ns,
            end_ns: cold_ns + 500,
            embedding: Some(v_k.clone()),
            ..Span::default()
        }])
        .unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "move_cold".into(),
            warm_after_secs: None,
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();
        db.apply_retention(None, None, Some(now)).unwrap();
        db.flush().unwrap();
    }

    let synth_stamp = dir.join("indexes").join(MULTIMODAL_SYNTH_ID_STAMP_FILE);
    assert!(synth_stamp.exists());
    fs::remove_file(&synth_stamp).unwrap();

    // Open WITHOUT cold_store (detached cold segment + missing stamp), then run VACUUM.
    {
        let db = open_plain(&dir, None);
        assert!(db.has_pending_cold_segments().unwrap());
        assert!(
            !db.inner
                .read()
                .unwrap()
                .indexes
                .read()
                .unwrap()
                .multimodal_synth_ids_current
        );

        let rep = db.vacuum().unwrap();
        assert_eq!(rep.get("indexes_rebuilt"), Some(&JsonValue::Bool(true)));
        assert!(
            db.inner
                .read()
                .unwrap()
                .indexes
                .read()
                .unwrap()
                .vector
                .contains(k_tid, k_sid),
            "detached cold K must survive VACUUM with missing stamp"
        );
        assert!(
            !db.inner
                .read()
                .unwrap()
                .indexes
                .read()
                .unwrap()
                .multimodal_synth_ids_current,
            "multimodal_synth_ids_current must stay false while cold segments are detached"
        );
        assert!(
            !synth_stamp.exists(),
            "multimodal_synth_ids.version must not be stamped while cold segments are detached"
        );

        let mounted = db
            .attach_cold_object_store(Arc::new(
                crate::storage::object_store::LocalFsObjectStore::new(&store_dir).unwrap(),
            ))
            .unwrap();
        assert_eq!(mounted, 1);
        let hits = db.search_vector_raw(&v_k, 5).unwrap();
        assert!(
            hits.iter()
                .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
            "after attaching cold store, K must still be found (hits={hits:?})"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
}

fn corrupt_lww_tombstone_run_files(dir: &Path) {
    let tomb_dir = dir.join("lww_tombstones");
    let mut corrupted = 0usize;
    for entry in fs::read_dir(&tomb_dir).expect("lww_tombstones dir must exist") {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("rrun") {
            fs::write(&p, b"corrupt-lww-mark-file").unwrap();
            corrupted += 1;
        }
    }
    assert!(
        corrupted >= 1,
        "expected at least one .rrun file under {}",
        tomb_dir.display()
    );
}

fn seed_delete_mark_under_newer_part_partial_layout(
    db: &TrajectDb,
    tid_hex: &str,
    sid_hex: &str,
    add_mixed_tenants: bool,
) {
    let other = Span::from_json(
        &crate::codec::json::parse(
            r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1","span_id":"aaaaaaaaaaaaaaa1","name":"pin_anchor","status":"OK","start_ns":1700000100000000000,"end_ns":1700000100100000000}"#,
        )
        .unwrap(),
    )
    .unwrap();
    let v1 = Span::from_json(
        &crate::codec::json::parse(&format!(
            r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"chat","output_text":"old","status":"OK","start_ns":1700000101000000000,"end_ns":1700000101100000000,"_version":1}}"#
        ))
        .unwrap(),
    )
    .unwrap();
    let del_v2 = Span::from_json(
        &crate::codec::json::parse(&format!(
            r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","is_deleted":true,"_version":2}}"#
        ))
        .unwrap(),
    )
    .unwrap();
    let v3_part = Span::from_json(
        &crate::codec::json::parse(&format!(
            r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","status":"OK","_version":3}}"#
        ))
        .unwrap(),
    )
    .unwrap();
    assert!(v3_part.has_incomplete_partial_mask());

    db.ingest_spans(vec![other]).unwrap();
    db.flush().unwrap();
    db.query("CREATE BRANCH b").unwrap();

    db.ingest_spans(vec![v1.clone()]).unwrap();
    db.ingest_spans_lww(vec![del_v2]).unwrap();
    db.ingest_spans(vec![v1]).unwrap();
    if add_mixed_tenants {
        let p_a = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2","span_id":"aaaaaaaaaaaaaaa2","name":"mix_a1","status":"OK","attributes":{"project_id":"proj_alpha"},"start_ns":1700000102000000000,"end_ns":1700000102100000000}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let p_b = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3","span_id":"aaaaaaaaaaaaaaa3","name":"mix_b1","status":"OK","attributes":{"project_id":"proj_beta"},"start_ns":1700000103000000000,"end_ns":1700000103100000000}"#,
            )
            .unwrap(),
        )
        .unwrap();
        db.ingest_spans(vec![p_a, p_b]).unwrap();
    }
    db.flush().unwrap();

    db.ingest_spans(vec![v3_part]).unwrap();
    if add_mixed_tenants {
        let p_a2 = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa4","span_id":"aaaaaaaaaaaaaaa4","name":"mix_a2","status":"OK","attributes":{"project_id":"proj_alpha"},"start_ns":1700000104000000000,"end_ns":1700000104100000000}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let p_b2 = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa5","span_id":"aaaaaaaaaaaaaaa5","name":"mix_b2","status":"OK","attributes":{"project_id":"proj_beta"},"start_ns":1700000105000000000,"end_ns":1700000105100000000}"#,
            )
            .unwrap(),
        )
        .unwrap();
        db.ingest_spans(vec![p_a2, p_b2]).unwrap();
    }
    db.flush().unwrap();
}

#[test]
fn lww_delete_mark_under_newer_part_partial_merges_single_server() {
    let tid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb1";
    let sid = "bbbbbbbbbbbbbbb1";
    let query_fields = |db: &TrajectDb| -> Vec<(String, String, String)> {
        db.query(&format!(
            "SELECT name, output_text, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        ))
        .unwrap()
        .rows
        .into_iter()
        .map(|r| {
            (
                r[0].as_str().unwrap_or("").to_string(),
                r[1].as_str().unwrap_or("").to_string(),
                r[2].as_str().unwrap_or("").to_string(),
            )
        })
        .collect()
    };

    for mode in ["vacuum", "compact_tenant_partitioned", "auto_compactor"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-del-mark-part-single-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        let mut cfg = lww_tombstone_test_cfg(&dir);
        if mode == "auto_compactor" {
            cfg = cfg.with_auto_tenant_compaction(
                crate::storage::compactor::AutoTenantCompactorConfig::default()
                    .with_enabled(true)
                    .with_check_interval(Duration::from_secs(3600))
                    .with_min_mixed_segments(2),
            );
        }
        let db = TrajectDb::open(cfg.clone()).unwrap();
        seed_delete_mark_under_newer_part_partial_layout(&db, tid, sid, mode == "auto_compactor");
        assert_eq!(
            db.inner.read().unwrap().columnar.segments.len(),
            3,
            "{mode}: expected 3 segments (1 pinned + 2 unpinned)"
        );
        assert_eq!(
            query_fields(&db),
            vec![(String::new(), String::new(), "OK".to_string())],
            "{mode}: pre-merge fields must be empty name/output and OK status"
        );
        let seg_ids_before: Vec<u64> = db
            .inner
            .read()
            .unwrap()
            .columnar
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();

        match mode {
            "vacuum" => {
                db.query("VACUUM").unwrap();
                let segs_after = db.inner.read().unwrap().columnar.segments.len();
                assert_eq!(
                    segs_after, 2,
                    "vacuum: expected unpinned pair to merge into 1 segment next to pinned file"
                );
            }
            "compact_tenant_partitioned" => {
                let (compacted, _) = db.compact_tenant_partitioned(16_384).unwrap();
                assert!(
                    compacted >= 2,
                    "compact_tenant_partitioned: expected >= 2 unpinned segments merged, got {compacted}"
                );
            }
            "auto_compactor" => {
                assert!(
                    db.trigger_auto_tenant_compaction_and_wait(Duration::from_secs(15)),
                    "auto_compactor: background compaction pass must complete"
                );
                let stats = db.auto_tenant_compactor_stats().unwrap();
                assert!(
                    stats.segments_repacked >= 2,
                    "auto_compactor: expected >= 2 segments repacked, got {}",
                    stats.segments_repacked
                );
            }
            _ => unreachable!(),
        }

        let seg_ids_after: Vec<u64> = db
            .inner
            .read()
            .unwrap()
            .columnar
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();
        assert_ne!(
            seg_ids_before, seg_ids_after,
            "{mode}: partial merge must rewrite unpinned segments"
        );
        assert_eq!(
            query_fields(&db),
            vec![(String::new(), String::new(), "OK".to_string())],
            "{mode}: deleted fields must stay empty after partial merge"
        );
        assert!(
            dir.join("lww_unreconciled").exists(),
            "{mode}: partial merge must leave lww_unreconciled on disk"
        );
        assert!(
            db.inner
                .read()
                .unwrap()
                .lww_read_dedup_needed
                .load(Ordering::Acquire),
            "{mode}: partial merge must keep read-time dedup enabled"
        );
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert_eq!(
            query_fields(&reopened),
            vec![(String::new(), String::new(), "OK".to_string())],
            "{mode}: deleted fields must stay empty after reopen"
        );
        drop(reopened);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn lww_tombstone_unreadable_mark_file_publishes_nothing() {
    for mode in ["compact", "compact_tenant_partitioned", "final"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-unreadable-full-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        let cfg = lww_tombstone_test_cfg(&dir);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        seed_late_copy_after_lww_delete(&db, true, false);
        let seg_ids_before: Vec<u64> = db
            .inner
            .read()
            .unwrap()
            .columnar
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();
        let rows_before = stored_segment_rows(&db);
        assert_eq!(rows_before, 2);

        corrupt_lww_tombstone_run_files(&dir);

        match mode {
            "compact" => {
                let (segs, _) = db.compact().unwrap();
                assert_eq!(segs, 0);
            }
            "compact_tenant_partitioned" => {
                let (segs, _) = db.compact_tenant_partitioned(16_384).unwrap();
                assert_eq!(segs, 0);
            }
            "final" => {
                db.query("OPTIMIZE TABLE spans FINAL").unwrap();
            }
            _ => unreachable!(),
        }

        let seg_ids_after: Vec<u64> = db
            .inner
            .read()
            .unwrap()
            .columnar
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();
        assert_eq!(seg_ids_before, seg_ids_after);
        assert_eq!(stored_segment_rows(&db), rows_before);
        assert!(dir.join("lww_unreconciled").exists());
        assert!(!dir.join("lww_reconciled").exists());
        assert!(
            db.inner
                .read()
                .unwrap()
                .lww_read_dedup_needed
                .load(Ordering::Acquire)
        );
        drop(db);
        fs::remove_dir_all(&dir).unwrap();
    }

    let tid = "ccccccccccccccccccccccccccccccc1";
    let sid = "ccccccccccccccc1";
    for mode in ["compact", "compact_tenant_partitioned", "auto_compactor"] {
        let dir = std::env::temp_dir().join(format!(
            "lww-tomb-unreadable-part-{mode}-{}",
            TraceId::new_random().to_hex()
        ));
        let mut cfg = lww_tombstone_test_cfg(&dir);
        if mode == "auto_compactor" {
            cfg = cfg.with_auto_tenant_compaction(
                crate::storage::compactor::AutoTenantCompactorConfig::default()
                    .with_enabled(true)
                    .with_check_interval(Duration::from_secs(3600))
                    .with_min_mixed_segments(2),
            );
        }
        let db = TrajectDb::open(cfg).unwrap();
        seed_delete_mark_under_newer_part_partial_layout(&db, tid, sid, mode == "auto_compactor");
        let seg_ids_before: Vec<u64> = db
            .inner
            .read()
            .unwrap()
            .columnar
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();
        let rows_before = stored_segment_rows(&db);

        corrupt_lww_tombstone_run_files(&dir);

        match mode {
            "compact" => {
                let (segs, _) = db.compact().unwrap();
                assert_eq!(segs, 0);
            }
            "compact_tenant_partitioned" => {
                let (segs, _) = db.compact_tenant_partitioned(16_384).unwrap();
                assert_eq!(segs, 0);
            }
            "auto_compactor" => {
                assert!(db.trigger_auto_tenant_compaction_and_wait(Duration::from_secs(15)));
                assert_eq!(db.auto_tenant_compactor_stats().unwrap().segments_repacked, 0);
            }
            _ => unreachable!(),
        }

        let seg_ids_after: Vec<u64> = db
            .inner
            .read()
            .unwrap()
            .columnar
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();
        assert_eq!(seg_ids_before, seg_ids_after);
        assert_eq!(stored_segment_rows(&db), rows_before);
        assert!(dir.join("lww_unreconciled").exists());
        assert!(
            db.inner
                .read()
                .unwrap()
                .lww_read_dedup_needed
                .load(Ordering::Acquire)
        );
        drop(db);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn ivf_delta_restore_overflow_falls_back_to_hnsw_on_reopen_and_vacuum() {
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

    let dir = std::env::temp_dir().join(format!(
        "ivf-delta-restore-overflow-{}",
        TraceId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;

    let targets: [(TraceId, SpanId, [f32; 4]); 3] = [
        (TraceId::new_random(), SpanId::new_random(), [1.0, 0.0, 0.0, 0.0]),
        (TraceId::new_random(), SpanId::new_random(), [0.0, 1.0, 0.0, 0.0]),
        (TraceId::new_random(), SpanId::new_random(), [0.0, 0.0, 1.0, 0.0]),
    ];
    let anchor: (TraceId, SpanId, [f32; 4]) = (
        TraceId::new_random(),
        SpanId::new_random(),
        [0.6, 0.0, 0.8, 0.0],
    );
    let fillers: [(TraceId, SpanId, [f32; 4], [f32; 4]); 2] = [
        (
            TraceId::new_random(),
            SpanId::new_random(),
            [0.0, 0.0, 0.0, 1.0],
            [0.2, 0.2, 0.0, 0.95],
        ),
        (
            TraceId::new_random(),
            SpanId::new_random(),
            [0.5, 0.5, 0.5, 0.5],
            [0.0, 0.2, 0.2, 0.95],
        ),
    ];

    let make_ivf_items = || -> Vec<IvfVectorItem> {
        let mut items = Vec::with_capacity(3);
        items.push(IvfVectorItem {
            trace_id: anchor.0,
            span_id: anchor.1,
            tenant_id: String::new(),
            vector: anchor.2.to_vec(),
        });
        for &(tid, sid, emb, _) in &fillers {
            items.push(IvfVectorItem {
                trace_id: tid,
                span_id: sid,
                tenant_id: String::new(),
                vector: emb.to_vec(),
            });
        }
        items
    };
    let ivf_cfg = IvfBuildConfig {
        dim: 4,
        nlist: 1,
        metric: crate::storage::vector::DistanceMetric::Cosine,
        kmeans_iters: 2,
        seed: 7,
        ..IvfBuildConfig::default()
    };

    let assert_all_three_found = |db: &TrajectDb, stage: &str| {
        assert!(
            db.is_ivf_delta_overflowed().unwrap(),
            "{stage}: ivf_delta_overflowed must be true after restore cap exceeded"
        );
        for (i, &(tid, sid, emb)) in targets.iter().enumerate() {
            let (hits, _, idx_name) = db
                .search_vector_ivf_reporting_index(&emb, 5, 1, None)
                .unwrap();
            assert_eq!(
                idx_name, "hnsw",
                "{stage}/span_{i}: overflowed IVF search must fall back to HNSW"
            );
            assert!(
                hits.iter().any(|h| h.trace_id == tid && h.span_id == sid),
                "{stage}/span_{i}: search_vector_ivf must find deleted-then-partial span: {hits:?}"
            );
        }
    };

    // Seed 3 spans: V1, delete v2, partial V3 with embedding (keeps active delete mark v2),
    // plus 2 filler spans, flush, and build a fresh IVF index (empty delta, overflowed = false).
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        for &(tid, sid, emb) in &targets {
            let tid_hex = tid.to_hex();
            let sid_hex = sid.to_hex();
            let v1 = Span::from_json(
                &crate::codec::json::parse(&format!(
                    r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"old","_version":1,"embedding":[0.25,0.25,0.25,0.25]}}"#
                ))
                .unwrap(),
            )
            .unwrap();
            let del_v2 = Span::from_json(
                &crate::codec::json::parse(&format!(
                    r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","is_deleted":true,"_version":2}}"#
                ))
                .unwrap(),
            )
            .unwrap();
            let v3_part = Span::from_json(
                &crate::codec::json::parse(&format!(
                    r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","status":"OK","_version":3,"embedding":[{},{},{},{}]}}"#,
                    emb[0], emb[1], emb[2], emb[3]
                ))
                .unwrap(),
            )
            .unwrap();
            assert!(v3_part.has_incomplete_partial_mask());
            db.ingest_spans(vec![v1]).unwrap();
            db.ingest_spans(vec![del_v2]).unwrap();
            db.ingest_spans(vec![v3_part]).unwrap();
        }
        let anchor_sp = Span::from_json(
            &crate::codec::json::parse(&format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"anchor","status":"OK","_version":1,"embedding":[{},{},{},{}]}}"#,
                anchor.0.to_hex(),
                anchor.1.to_hex(),
                anchor.2[0],
                anchor.2[1],
                anchor.2[2],
                anchor.2[3]
            ))
            .unwrap(),
        )
        .unwrap();
        db.ingest_spans(vec![anchor_sp]).unwrap();
        for &(tid, sid, emb, _) in &fillers {
            let fsp = Span::from_json(
                &crate::codec::json::parse(&format!(
                    r#"{{"trace_id":"{}","span_id":"{}","name":"filler","status":"OK","_version":1,"embedding":[{},{},{},{}]}}"#,
                    tid.to_hex(),
                    sid.to_hex(),
                    emb[0],
                    emb[1],
                    emb[2],
                    emb[3]
                ))
                .unwrap(),
            )
            .unwrap();
            db.ingest_spans(vec![fsp]).unwrap();
        }
        db.flush().unwrap();
        db.build_ivf_vector_index(&make_ivf_items(), &ivf_cfg)
            .unwrap();
        assert!(!db.is_ivf_delta_overflowed().unwrap());
    }

    // Case 1: Empty delta at start, cap = 2, 3 marked partial spans -> reopen & VACUUM both set
    // `ivf_delta_overflowed` and `search_vector_ivf` finds all 3 spans.
    {
        let _cap = crate::engine::ivf_delta::IvfDeltaCapTestGuard::set(2);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert_all_three_found(&db, "reopen_from_empty_delta");

        // Fresh IVF build clears overflowed, then VACUUM hits the cap via `restore_marked_ivf_delta`.
        db.build_ivf_vector_index(&make_ivf_items(), &ivf_cfg)
            .unwrap();
        assert!(!db.is_ivf_delta_overflowed().unwrap());
        db.vacuum().unwrap();
        assert_all_three_found(&db, "vacuum_from_empty_delta");

        // Fresh IVF build clears overflowed, then secondary index rebuild hits the cap too.
        db.build_ivf_vector_index(&make_ivf_items(), &ivf_cfg)
            .unwrap();
        assert!(!db.is_ivf_delta_overflowed().unwrap());
        db.rebuild_secondary_indexes().unwrap();
        assert_all_three_found(&db, "rebuild_secondary_from_empty_delta");
    }

    // Case 2: Zero remaining room at start (`existing_delta.len() == 2 == cap`, `overflowed == false`):
    // update the 2 filler spans under the normal cap so `ivf_delta` holds 2 entries with
    // `overflowed == false`, then lower cap to 2 and verify reopen AND VACUUM both report overflow.
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.build_ivf_vector_index(&make_ivf_items(), &ivf_cfg)
            .unwrap();
        for &(tid, sid, _, emb2) in &fillers {
            let upd = Span::from_json(
                &crate::codec::json::parse(&format!(
                    r#"{{"trace_id":"{}","span_id":"{}","name":"filler_v2","status":"OK","_version":2,"embedding":[{},{},{},{}]}}"#,
                    tid.to_hex(),
                    sid.to_hex(),
                    emb2[0],
                    emb2[1],
                    emb2[2],
                    emb2[3]
                ))
                .unwrap(),
            )
            .unwrap();
            db.ingest_spans(vec![upd]).unwrap();
        }
        db.flush().unwrap();
        assert_eq!(db.inner.read().unwrap().indexes.read().unwrap().ivf_delta.len(), 2);
        assert!(!db.is_ivf_delta_overflowed().unwrap());
    }
    {
        let _cap = crate::engine::ivf_delta::IvfDeltaCapTestGuard::set(2);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert_all_three_found(&db, "reopen_with_zero_remaining_room");
    }
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.build_ivf_vector_index(&make_ivf_items(), &ivf_cfg)
            .unwrap();
        for &(tid, sid, _, emb2) in &fillers {
            let upd = Span::from_json(
                &crate::codec::json::parse(&format!(
                    r#"{{"trace_id":"{}","span_id":"{}","name":"filler_v3","status":"OK","_version":3,"embedding":[{},{},{},{}]}}"#,
                    tid.to_hex(),
                    sid.to_hex(),
                    emb2[0],
                    emb2[1],
                    emb2[2],
                    emb2[3]
                ))
                .unwrap(),
            )
            .unwrap();
            db.ingest_spans(vec![upd]).unwrap();
        }
        db.flush().unwrap();
        assert_eq!(db.inner.read().unwrap().indexes.read().unwrap().ivf_delta.len(), 2);
        assert!(!db.is_ivf_delta_overflowed().unwrap());

        let _cap = crate::engine::ivf_delta::IvfDeltaCapTestGuard::set(2);
        db.vacuum().unwrap();
        assert_all_three_found(&db, "vacuum_with_zero_remaining_room");
    }

    fs::remove_dir_all(&dir).unwrap();
}


fn hnsw_oversize_test_cfg(
    dir: &Path,
    vector_dim: usize,
    key_ring: Option<KeyRing>,
) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.vector_dim = vector_dim;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    cfg.key_ring = key_ring;
    cfg
}

fn hnsw_oversize_test_spans(
    base_ns: u64,
    first_start_ns: u64,
    first_user: &str,
) -> (Vec<Span>, Vec<f32>, Vec<f32>) {
    let mut out = Vec::with_capacity(9);
    let mut first_v3 = Vec::new();
    for i in 0..8usize {
        let angle = (i as f32) * 0.37 + 0.1;
        let emb = vec![angle.cos(), angle.sin(), 0.25 + (i as f32) * 0.1];
        if i == 0 {
            first_v3 = emb.clone();
        }
        let start = if i == 0 {
            first_start_ns
        } else {
            base_ns + (i as u64) * 1_000
        };
        out.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("hnsw_v3_{i}"),
            user_id: if i == 0 {
                first_user.to_string()
            } else {
                "bob".to_string()
            },
            start_ns: start,
            end_ns: start + 500,
            embedding: Some(emb),
            ..Span::default()
        });
    }
    let v4 = vec![0.4, 0.5, 0.6, 0.7];
    out.push(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "hnsw_v4_0".to_string(),
        user_id: "bob".to_string(),
        start_ns: base_ns + 10_000,
        end_ns: base_ns + 10_500,
        embedding: Some(v4.clone()),
        ..Span::default()
    });
    (out, first_v3, v4)
}

fn assert_all_nine_vectors_found(db: &TrajectDb, spans: &[Span], q3: &[f32], q4: &[f32], label: &str) {
    let hits3 = db.search_vector_raw(q3, 20).unwrap();
    let ids3: HashSet<(TraceId, SpanId)> =
        hits3.iter().map(|h| (h.trace_id, h.span_id)).collect();
    for sp in &spans[..8] {
        assert!(
            ids3.contains(&(sp.trace_id, sp.span_id)),
            "{label}: missing 3-wide span {} after reopen (got {} hits)",
            sp.name,
            hits3.len()
        );
    }
    let hits4 = db.search_vector_raw(q4, 20).unwrap();
    assert!(
        hits4
            .iter()
            .any(|h| h.trace_id == spans[8].trace_id && h.span_id == spans[8].span_id),
        "{label}: missing 4-wide span after reopen (got {} hits)",
        hits4.len()
    );
}

#[test]
fn hnsw_oversize_marker_flush_vacuum_backup_verify_and_reopen() {
    use crate::storage::vector::TestHnswGraphLimitGuard;

    const KEY: [u8; 32] = [0x4B; 32];
    let now = crate::model::ids::now_unix_nanos();

    for vector_dim in [128usize, 3usize] {
        for with_key in [false, true] {
            let label = format!("dim={vector_dim} key={with_key}");
            let nonce = TraceId::new_random().to_hex();
            let dir = std::env::temp_dir().join(format!("hnsw-oversize-ops-{vector_dim}-{nonce}"));
            let backup = dir.with_extension("backup");
            let kr = || with_key.then(|| KeyRing::new(1, KEY));
            let (spans, q3, q4) = hnsw_oversize_test_spans(now, now, "alice");

            {
                let _limit = TestHnswGraphLimitGuard::enter(200);
                let db = TrajectDb::open(hnsw_oversize_test_cfg(&dir, vector_dim, kr())).unwrap();
                db.ingest_spans(spans.clone()).unwrap();
                db.flush().unwrap();
                db.vacuum().unwrap();
                db.backup_to(&backup).unwrap();
                TrajectDb::verify_backup(&backup).unwrap();
                let scrub = db.verify_integrity().unwrap();
                assert!(
                    scrub.corruptions_found.is_empty(),
                    "{label}: verify_integrity found corruptions: {:?}",
                    scrub.corruptions_found
                );
            }

            let reopened = TrajectDb::open(hnsw_oversize_test_cfg(&dir, vector_dim, kr())).unwrap();
            assert_all_nine_vectors_found(&reopened, &spans, &q3, &q4, &label);
            drop(reopened);

            let _ = fs::remove_dir_all(&dir);
            let _ = fs::remove_dir_all(&backup);
        }
    }
}

#[test]
fn hnsw_oversize_marker_delete_user_does_not_resurrect_on_reopen() {
    use crate::storage::vector::TestHnswGraphLimitGuard;

    let now = crate::model::ids::now_unix_nanos();

    for vector_dim in [128usize, 3usize] {
        for drop_multimodal_stamp in [false, true] {
            let label = format!("dim={vector_dim} drop_stamp={drop_multimodal_stamp}");
            let nonce = TraceId::new_random().to_hex();
            let dir = std::env::temp_dir().join(format!(
                "hnsw-oversize-deluser-{vector_dim}-{drop_multimodal_stamp}-{nonce}"
            ));
            let (spans, alice_v3, v4) = hnsw_oversize_test_spans(now, now, "alice");
            let alice_tid = spans[0].trace_id;
            let alice_sid = spans[0].span_id;

            // Step 1: Save full graphs under the normal limit.
            {
                let db = TrajectDb::open(hnsw_oversize_test_cfg(&dir, vector_dim, None)).unwrap();
                db.ingest_spans(spans.clone()).unwrap();
                db.flush().unwrap();
            }

            if drop_multimodal_stamp {
                let stamp = dir.join("indexes").join(MULTIMODAL_SYNTH_ID_STAMP_FILE);
                assert!(stamp.exists(), "{label}: precondition stamp exists");
                fs::remove_file(&stamp).unwrap();
            }

            // Step 2: Reopen, apply limit 200, DELETE USER 'alice', flush(), flush_with_mode(false).
            {
                let db = TrajectDb::open(hnsw_oversize_test_cfg(&dir, vector_dim, None)).unwrap();
                if drop_multimodal_stamp {
                    assert!(
                        !db.inner
                            .read()
                            .unwrap()
                            .indexes
                            .read()
                            .unwrap()
                            .multimodal_synth_ids_current,
                        "{label}: expected multimodal_synth_ids_current=false after deleting stamp"
                    );
                }
                let _limit = TestHnswGraphLimitGuard::enter(200);
                db.query("DELETE USER 'alice'").unwrap();
                db.flush().unwrap();
                db.flush_with_mode(false).unwrap();
            }

            // Step 3: Reopen and verify Alice's 3-wide vector is gone while surviving 8 remain.
            let reopened = TrajectDb::open(hnsw_oversize_test_cfg(&dir, vector_dim, None)).unwrap();
            let hits3 = reopened.search_vector_raw(&alice_v3, 20).unwrap();
            let ids3: HashSet<(TraceId, SpanId)> =
                hits3.iter().map(|h| (h.trace_id, h.span_id)).collect();
            assert!(
                !ids3.contains(&(alice_tid, alice_sid)),
                "{label}: erased user's 3-wide vector resurrected after reopen"
            );
            for sp in &spans[1..8] {
                assert!(
                    ids3.contains(&(sp.trace_id, sp.span_id)),
                    "{label}: surviving 3-wide span {} missing after reopen",
                    sp.name
                );
            }
            let hits4 = reopened.search_vector_raw(&v4, 20).unwrap();
            assert!(
                hits4
                    .iter()
                    .any(|h| h.trace_id == spans[8].trace_id && h.span_id == spans[8].span_id),
                "{label}: surviving 4-wide span missing after reopen"
            );
            drop(reopened);

            let _ = fs::remove_dir_all(&dir);
        }
    }
}

#[test]
fn hnsw_oversize_marker_readonly_and_object_store_primary_startup() {
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use crate::storage::vector::TestHnswGraphLimitGuard;

    const KEY: [u8; 32] = [0x6D; 32];
    let now = crate::model::ids::now_unix_nanos();

    for vector_dim in [128usize, 3usize] {
        for with_key in [false, true] {
            let label = format!("dim={vector_dim} key={with_key}");
            let nonce = TraceId::new_random().to_hex();
            let kr = || with_key.then(|| KeyRing::new(1, KEY));
            let (spans, q3, q4) = hnsw_oversize_test_spans(now, now, "alice");

            // 1. Read-only reopen after flushing an oversize marker for width 3.
            let ro_dir = std::env::temp_dir().join(format!("hnsw-oversize-ro-{vector_dim}-{nonce}"));
            {
                let _limit = TestHnswGraphLimitGuard::enter(200);
                let db = TrajectDb::open(hnsw_oversize_test_cfg(&ro_dir, vector_dim, kr())).unwrap();
                db.ingest_spans(spans.clone()).unwrap();
                db.flush().unwrap();
            }
            {
                let mut ro_cfg = hnsw_oversize_test_cfg(&ro_dir, vector_dim, kr());
                ro_cfg.read_only = true;
                let ro_db = TrajectDb::open(ro_cfg).unwrap();
                let hits4 = ro_db.search_vector_raw(&q4, 10).unwrap();
                assert!(
                    hits4
                        .iter()
                        .any(|h| h.trace_id == spans[8].trace_id && h.span_id == spans[8].span_id),
                    "{label} read_only: expected 4-wide vector to load"
                );
                let hits3 = ro_db.search_vector_raw(&q3, 10).unwrap();
                assert!(
                    hits3.is_empty(),
                    "{label} read_only: expected empty results for oversized width 3, got {}",
                    hits3.len()
                );
            }
            let _ = fs::remove_dir_all(&ro_dir);

            // 2. Object-store-primary reopen after flushing an oversize marker for width 3.
            let osp_dir =
                std::env::temp_dir().join(format!("hnsw-oversize-osp-{vector_dim}-{nonce}"));
            let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let prefix = format!("hnsw-oversize-{vector_dim}-{nonce}");
            let make_osp_cfg = || {
                let mut cfg = hnsw_oversize_test_cfg(&osp_dir, vector_dim, kr())
                    .with_manifest_poll_interval_ms(60_000);
                cfg.cold_store = Some(Arc::clone(&store));
                cfg.object_store_primary = true;
                cfg.object_store_prefix = prefix.clone();
                cfg
            };
            {
                let _limit = TestHnswGraphLimitGuard::enter(200);
                let db = TrajectDb::open(make_osp_cfg()).unwrap();
                db.ingest_spans(spans.clone()).unwrap();
                db.flush().unwrap();
            }
            {
                let osp_db = TrajectDb::open(make_osp_cfg()).unwrap();
                let hits4 = osp_db.search_vector_raw(&q4, 10).unwrap();
                assert!(
                    hits4
                        .iter()
                        .any(|h| h.trace_id == spans[8].trace_id && h.span_id == spans[8].span_id),
                    "{label} osp: expected 4-wide vector to load"
                );
                let hits3 = osp_db.search_vector_raw(&q3, 10).unwrap();
                assert!(
                    hits3.is_empty(),
                    "{label} osp: expected empty results for oversized width 3, got {}",
                    hits3.len()
                );
            }
            let _ = fs::remove_dir_all(&osp_dir);
        }
    }
}

#[test]
fn hnsw_oversize_marker_apply_retention_respects_apply_level() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::tiering::RetentionPolicy;
    use crate::storage::vector::TestHnswGraphLimitGuard;

    let now = crate::model::ids::now_unix_nanos();
    let expired_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    for vector_dim in [128usize, 3usize] {
        let label = format!("dim={vector_dim}");
        let nonce = TraceId::new_random().to_hex();
        let dir =
            std::env::temp_dir().join(format!("hnsw-oversize-retention-{vector_dim}-{nonce}"));
        let (spans, _q3, _q4) = hnsw_oversize_test_spans(now, expired_ns, "expired_user");
        let expired_tid = spans[0].trace_id;

        let _limit = TestHnswGraphLimitGuard::enter(200);
        let db = TrajectDb::open(hnsw_oversize_test_cfg(&dir, vector_dim, None)).unwrap();
        // Flush expired span into its own segment and surviving spans into another so retention
        // cleanly expires the old span without disturbing the rest.
        db.ingest_spans(vec![spans[0].clone()]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(spans[1..].to_vec()).unwrap();
        db.flush().unwrap();

        db.set_retention_policy(RetentionPolicy {
            policy_id: "hnsw_oversize_ret".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .unwrap();

        // After level-3 flush (marker written, dirty stays true), a level-2 retention run must
        // fail with Codec and keep the expired span, matching v1.13.2.
        {
            let _scope = ApplyLevelScope::enter(2);
            let err = db
                .apply_retention(None, None, Some(now))
                .expect_err("level-2 apply_retention must return Codec error on oversized HNSW");
            assert!(
                matches!(err, DbError::Codec(_)),
                "{label}: expected DbError::Codec at level 2, got {err:?}"
            );
        }
        assert_eq!(
            db.get_trace_spans(&expired_tid).unwrap().len(),
            1,
            "{label}: expired span must remain after level-2 Codec failure"
        );

        // At apply level 3, apply_retention writes the oversize marker and deletes the expired span.
        {
            let _scope = ApplyLevelScope::enter(3);
            db.apply_retention(None, None, Some(now)).unwrap();
        }
        assert!(
            db.get_trace_spans(&expired_tid).unwrap().is_empty(),
            "{label}: expired span must be deleted at apply level 3"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

// ============================================================================
// Bucket-backed living spans above active delete marks & snapshot refill tests
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedObjectRead {
    key: String,
    range: Option<(u64, u64)>,
}

struct CountingObjectStore {
    inner: Arc<crate::storage::object_store::LocalFsObjectStore>,
    reads: Arc<Mutex<Vec<RecordedObjectRead>>>,
}

impl CountingObjectStore {
    fn new(root: &std::path::Path) -> Self {
        Self {
            inner: Arc::new(
                crate::storage::object_store::LocalFsObjectStore::new(root)
                    .expect("open LocalFsObjectStore"),
            ),
            reads: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn clear_reads(&self) {
        self.reads.lock().unwrap().clear();
    }

    fn reads_for_key(&self, key: &str) -> Vec<RecordedObjectRead> {
        self.reads
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.key == key)
            .cloned()
            .collect()
    }

    fn total_reads_for_key(&self, key: &str) -> usize {
        self.reads_for_key(key).len()
    }

    fn record(&self, key: &str, range: Option<(u64, u64)>) {
        self.reads.lock().unwrap().push(RecordedObjectRead {
            key: key.to_string(),
            range,
        });
    }
}

impl crate::storage::object_store::ObjectStore for CountingObjectStore {
    fn uri_root(&self) -> Result<Option<String>> {
        self.inner.uri_root()
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.record(key, None);
        self.inner.get(key)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }

    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        self.record(key, None);
        self.inner.get_bounded(key, max_bytes)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.record(key, Some((start, end_inclusive)));
        self.inner.get_range(key, start, end_inclusive)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BucketTierMode {
    PlainCold,
    ObjectStorePrimary,
}

impl BucketTierMode {
    fn label(self) -> &'static str {
        match self {
            Self::PlainCold => "plain_cold",
            Self::ObjectStorePrimary => "osp",
        }
    }
}

fn bucket_living_db_cfg(
    dir: &std::path::Path,
    store: Arc<dyn crate::storage::object_store::ObjectStore>,
    tier: BucketTierMode,
    prefix: &str,
    vector_dim: usize,
    auto_sketch: bool,
) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.vector_dim = vector_dim;
    cfg.auto_sketch_embeddings = auto_sketch;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    cfg.block_cache_bytes = 0;
    cfg.manifest_poll_interval_ms = 60_000;
    cfg.cold_store = Some(store);
    cfg.object_store_primary = tier == BucketTierMode::ObjectStorePrimary;
    if tier == BucketTierMode::ObjectStorePrimary {
        cfg.object_store_prefix = prefix.to_string();
    }
    cfg
}

fn post_span_http_for_bucket_test(db: &TrajectDb, query: &str, body: &str, label: &str) {
    use crate::server::http::HttpRequest;
    use crate::server::routes::handle_request;

    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/spans".into(),
        query: query.to_string(),
        headers,
        body: body.as_bytes().to_vec(),
    };
    let resp = handle_request(db, &req);
    let txt = String::from_utf8_lossy(&resp.body);
    assert!(
        (200..300).contains(&resp.status),
        "{label}: HTTP POST /api/v1/spans?{query} failed: status={} body={txt}",
        resp.status
    );
}

fn move_current_segments_to_bucket(db: &TrajectDb, tier: BucketTierMode, now: u64) {
    use crate::storage::tiering::RetentionPolicy;

    db.flush().unwrap();
    if tier == BucketTierMode::PlainCold {
        let apply_now = now.saturating_add(2 * 3_600 * 1_000_000_000);
        db.set_retention_policy(RetentionPolicy {
            policy_id: "move_to_cold_bucket".into(),
            warm_after_secs: None,
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: vec![],
            created_ns: now,
        })
        .unwrap();
        db.apply_retention(None, None, Some(apply_now)).unwrap();
    }
}

fn assert_span_marked_and_cold_remote(
    db: &TrajectDb,
    tid: TraceId,
    sid: SpanId,
    expected_seg_id: Option<u64>,
    label: &str,
) -> String {
    let inner = db.inner.read().unwrap();
    let kr = inner.config.resolved_key_ring();
    let mut has_mark = false;
    inner
        .for_each_active_lww_tombstone_key(kr.as_ref(), |k, _| {
            if k.trace_id == tid && k.span_id == sid {
                has_mark = true;
            }
        })
        .unwrap();
    assert!(has_mark, "{label}: span must have an active delete mark");
    assert!(
        !inner
            .span_memtable
            .snapshot_all()
            .iter()
            .any(|s| s.trace_id == tid && s.span_id == sid),
        "{label}: span must be flushed out of memtable"
    );
    let seg = if let Some(seg_id) = expected_seg_id {
        inner
            .columnar
            .segments
            .iter()
            .find(|s| s.zonemap.segment_id == seg_id)
            .unwrap_or_else(|| panic!("{label}: expected segment {seg_id} not found"))
    } else {
        inner
            .columnar
            .segments
            .iter()
            .find(|s| s.is_cold_remote())
            .unwrap_or_else(|| panic!("{label}: expected cold-remote segment not found"))
    };
    assert!(
        seg.is_cold_remote(),
        "{label}: span's segment {} must be cold_remote",
        seg.zonemap.segment_id
    );
    seg.remote_key
        .clone()
        .unwrap_or_else(|| panic!("{label}: cold-remote segment missing remote_key"))
}

fn assert_ivf_search_result(
    db: &TrajectDb,
    query_vec: &[f32],
    tid: TraceId,
    sid: SpanId,
    expect_found: bool,
    label: &str,
) {
    assert!(
        !db.is_ivf_delta_overflowed().unwrap(),
        "{label}: ivf_delta must not be overflowed"
    );
    let outcome = db
        .search_vector_index(query_vec, 5, 4, None, true)
        .unwrap()
        .unwrap_or_else(|| panic!("{label}: require_ivf=true returned None"));
    assert_eq!(
        outcome.index,
        VectorSearchIndex::Ivf,
        "{label}: search must be answered by IVF, got {:?} (degraded={:?})",
        outcome.index,
        outcome.degraded_reason
    );
    let found = outcome
        .hits
        .iter()
        .any(|h| h.trace_id == tid && h.span_id == sid && h.similarity > 0.99);
    if expect_found {
        assert!(
            found,
            "{label}: IVF must find expected span ({tid:?}/{sid:?}), got hits={:?}",
            outcome.hits
        );
    } else {
        assert!(
            !outcome.hits.iter().any(|h| h.trace_id == tid && h.span_id == sid),
            "{label}: IVF must not return span ({tid:?}/{sid:?}), got hits={:?}",
            outcome.hits
        );
    }
}

fn fmt_vec4(v: &[f32; 4]) -> String {
    format!("[{},{},{},{}]", v[0], v[1], v[2], v[3])
}

/// Test 1: Crash after another span is deleted with `_version` keeps bucket-backed resent span S
/// searchable in HNSW on open and across a subsequent FLUSH + reopen.
#[test]
fn bucket_living_span_crash_after_other_delete_keeps_s_in_hnsw() {
    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let emb_s = [1.0_f32, 0.0, 0.0, 0.0];
    let emb_x = [0.0_f32, 1.0, 0.0, 0.0];

    for (mode, query) in [("plain", ""), ("merged", "dedup_span_id=1")] {
        for tier in [BucketTierMode::PlainCold, BucketTierMode::ObjectStorePrimary] {
            let label = format!("{mode}_{}", tier.label());
            let nonce = TraceId::new_random().to_hex();
            let dir = std::env::temp_dir().join(format!("bvl-t1-{label}-{nonce}"));
            let store_dir = std::env::temp_dir().join(format!("bvl-t1-st-{label}-{nonce}"));
            let dir_copy = std::env::temp_dir().join(format!("bvl-t1-cp-{label}-{nonce}"));
            let store_copy = std::env::temp_dir().join(format!("bvl-t1-stcp-{label}-{nonce}"));
            let prefix = format!("bvl-t1-{label}-{nonce}");

            let open_db = |d: &std::path::Path, s: &std::path::Path| {
                let st: Arc<dyn crate::storage::object_store::ObjectStore> =
                    Arc::new(crate::storage::object_store::LocalFsObjectStore::new(s).unwrap());
                TrajectDb::open(bucket_living_db_cfg(d, st, tier, &prefix, 4, false)).unwrap()
            };

            let s_tid = TraceId::new_random();
            let s_sid = SpanId::new_random();
            let x_tid = TraceId::new_random();
            let x_sid = SpanId::new_random();

            {
                let db = open_db(&dir, &store_dir);
                post_span_http_for_bucket_test(
                    &db,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","name":"s_v1","output":"old","start_ns":{cold_ns},"end_ns":{},"_version":1}}"#,
                        s_tid.to_hex(),
                        s_sid.to_hex(),
                        cold_ns + 500
                    ),
                    &format!("{label}/v1"),
                );
                post_span_http_for_bucket_test(
                    &db,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","is_deleted":true,"_version":2}}"#,
                        s_tid.to_hex(),
                        s_sid.to_hex()
                    ),
                    &format!("{label}/del"),
                );
                post_span_http_for_bucket_test(
                    &db,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","status":"OK","_version":3,"embedding":{}}}"#,
                        s_tid.to_hex(),
                        s_sid.to_hex(),
                        fmt_vec4(&emb_s)
                    ),
                    &format!("{label}/v3"),
                );
                post_span_http_for_bucket_test(
                    &db,
                    "",
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","name":"cold_anchor","start_ns":{cold_ns},"end_ns":{},"_version":1}}"#,
                        TraceId::new_random().to_hex(),
                        SpanId::new_random().to_hex(),
                        cold_ns + 500
                    ),
                    &format!("{label}/anchor"),
                );
                move_current_segments_to_bucket(&db, tier, now);
                let s_seg_id = db.inner.read().unwrap().columnar.segments[0].zonemap.segment_id;
                assert_span_marked_and_cold_remote(&db, s_tid, s_sid, Some(s_seg_id), &label);

                post_span_http_for_bucket_test(
                    &db,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","name":"x_live","start_ns":{now},"end_ns":{},"_version":1,"embedding":{}}}"#,
                        x_tid.to_hex(),
                        x_sid.to_hex(),
                        now + 500,
                        fmt_vec4(&emb_x)
                    ),
                    &format!("{label}/x_v1"),
                );
                db.flush().unwrap();

                // Delete X with `_version`, then copy without flush.
                post_span_http_for_bucket_test(
                    &db,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","is_deleted":true,"_version":2}}"#,
                        x_tid.to_hex(),
                        x_sid.to_hex()
                    ),
                    &format!("{label}/x_del"),
                );
                copy_dir_without_lock(&dir, &dir_copy);
                copy_dir_without_lock(&store_dir, &store_copy);
            }

            {
                let reopened = open_db(&dir_copy, &store_copy);
                let hits_s = reopened.search_vector_raw(&emb_s, 5).unwrap();
                assert!(
                    hits_s
                        .iter()
                        .any(|h| h.trace_id == s_tid && h.span_id == s_sid && h.similarity > 0.99),
                    "{label}: crash open must find S (hits={hits_s:?})"
                );
                let hits_x = reopened.search_vector_raw(&emb_x, 5).unwrap();
                assert!(
                    !hits_x.iter().any(|h| h.trace_id == x_tid && h.span_id == x_sid),
                    "{label}: crash open must not find deleted X (hits={hits_x:?})"
                );
                reopened.flush().unwrap();
            }

            {
                let reopened2 = open_db(&dir_copy, &store_copy);
                let hits_s = reopened2.search_vector_raw(&emb_s, 5).unwrap();
                assert!(
                    hits_s
                        .iter()
                        .any(|h| h.trace_id == s_tid && h.span_id == s_sid && h.similarity > 0.99),
                    "{label}: second open after FLUSH must find S (hits={hits_s:?})"
                );
                let hits_x = reopened2.search_vector_raw(&emb_x, 5).unwrap();
                assert!(
                    !hits_x.iter().any(|h| h.trace_id == x_tid && h.span_id == x_sid),
                    "{label}: second open after FLUSH must not find deleted X (hits={hits_x:?})"
                );
            }

            let _ = fs::remove_dir_all(&dir);
            let _ = fs::remove_dir_all(&store_dir);
            let _ = fs::remove_dir_all(&dir_copy);
            let _ = fs::remove_dir_all(&store_copy);
        }
    }
}

/// Test 3: `DELETE FROM spans` with an IVF index built after V3 keeps bucket-backed S searchable
/// through IVF at once, after a second DELETE, and after reopen, without reading S's bucket file.
#[test]
fn bucket_living_span_sql_delete_with_ivf_keeps_s_without_bucket_reads() {
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let emb_s = [1.0_f32, 0.0, 0.0, 0.0];
    let emb_a = [0.0_f32, 1.0, 0.0, 0.0];
    let emb_d1 = [0.0_f32, 0.0, 1.0, 0.0];
    let emb_d2 = [0.0_f32, 0.0, 0.0, 1.0];

    let ivf_cfg = IvfBuildConfig {
        dim: 4,
        metric: DistanceMetric::Cosine,
        nlist: 1,
        store_exact_f32: true,
        ..IvfBuildConfig::default()
    };

    for (mode, query) in [("plain", ""), ("merged", "dedup_span_id=1")] {
        for tier in [BucketTierMode::PlainCold, BucketTierMode::ObjectStorePrimary] {
            let label = format!("{mode}_{}", tier.label());
            let nonce = TraceId::new_random().to_hex();
            let dir = std::env::temp_dir().join(format!("bvl-t3-{label}-{nonce}"));
            let store_dir = std::env::temp_dir().join(format!("bvl-t3-st-{label}-{nonce}"));
            let prefix = format!("bvl-t3-{label}-{nonce}");

            let s_tid = TraceId::new_random();
            let s_sid = SpanId::new_random();
            let a_tid = TraceId::new_random();
            let a_sid = SpanId::new_random();
            let d1_tid = TraceId::new_random();
            let d1_sid = SpanId::new_random();
            let d2_tid = TraceId::new_random();
            let d2_sid = SpanId::new_random();

            let store = Arc::new(CountingObjectStore::new(&store_dir));
            let s_key: String;
            {
                let db = TrajectDb::open(bucket_living_db_cfg(
                    &dir,
                    store.clone(),
                    tier,
                    &prefix,
                    4,
                    false,
                ))
                .unwrap();

                post_span_http_for_bucket_test(
                    &db,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","name":"s_v1","output":"old","start_ns":{cold_ns},"end_ns":{},"_version":1}}"#,
                        s_tid.to_hex(),
                        s_sid.to_hex(),
                        cold_ns + 500
                    ),
                    &format!("{label}/v1"),
                );
                post_span_http_for_bucket_test(
                    &db,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","is_deleted":true,"_version":2}}"#,
                        s_tid.to_hex(),
                        s_sid.to_hex()
                    ),
                    &format!("{label}/del"),
                );
                post_span_http_for_bucket_test(
                    &db,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","status":"OK","_version":3,"embedding":{}}}"#,
                        s_tid.to_hex(),
                        s_sid.to_hex(),
                        fmt_vec4(&emb_s)
                    ),
                    &format!("{label}/v3"),
                );
                post_span_http_for_bucket_test(
                    &db,
                    "",
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","name":"anchor","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                        a_tid.to_hex(),
                        a_sid.to_hex(),
                        cold_ns + 500,
                        fmt_vec4(&emb_a)
                    ),
                    &format!("{label}/anchor"),
                );
                move_current_segments_to_bucket(&db, tier, now);
                let s_seg_id = db.inner.read().unwrap().columnar.segments[0].zonemap.segment_id;
                s_key = assert_span_marked_and_cold_remote(&db, s_tid, s_sid, Some(s_seg_id), &label);

                post_span_http_for_bucket_test(
                    &db,
                    "",
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","name":"d1","start_ns":{now},"end_ns":{},"_version":1,"embedding":{}}}"#,
                        d1_tid.to_hex(),
                        d1_sid.to_hex(),
                        now + 500,
                        fmt_vec4(&emb_d1)
                    ),
                    &format!("{label}/d1"),
                );
                post_span_http_for_bucket_test(
                    &db,
                    "",
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","name":"d2","start_ns":{now},"end_ns":{},"_version":1,"embedding":{}}}"#,
                        d2_tid.to_hex(),
                        d2_sid.to_hex(),
                        now + 500,
                        fmt_vec4(&emb_d2)
                    ),
                    &format!("{label}/d2"),
                );
                db.flush().unwrap();

                let items = vec![
                    IvfVectorItem {
                        trace_id: s_tid,
                        span_id: s_sid,
                        tenant_id: String::new(),
                        vector: emb_s.to_vec(),
                    },
                    IvfVectorItem {
                        trace_id: a_tid,
                        span_id: a_sid,
                        tenant_id: String::new(),
                        vector: emb_a.to_vec(),
                    },
                    IvfVectorItem {
                        trace_id: d1_tid,
                        span_id: d1_sid,
                        tenant_id: String::new(),
                        vector: emb_d1.to_vec(),
                    },
                    IvfVectorItem {
                        trace_id: d2_tid,
                        span_id: d2_sid,
                        tenant_id: String::new(),
                        vector: emb_d2.to_vec(),
                    },
                ];
                db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();
                assert_ivf_search_result(&db, &emb_s, s_tid, s_sid, true, &format!("{label}/pre_del"));

                store.clear_reads();
                db.query(&format!(
                    "DELETE FROM spans WHERE trace_id = '{}'",
                    d1_tid.to_hex()
                ))
                .unwrap();
                assert_eq!(
                    store.total_reads_for_key(&s_key),
                    0,
                    "{label}: first DELETE must not read S's bucket file ({s_key}): {:?}",
                    store.reads_for_key(&s_key)
                );
                assert_ivf_search_result(&db, &emb_s, s_tid, s_sid, true, &format!("{label}/after_del1"));
                assert_ivf_search_result(&db, &emb_d1, d1_tid, d1_sid, false, &format!("{label}/d1_gone"));

                store.clear_reads();
                db.query(&format!(
                    "DELETE FROM spans WHERE trace_id = '{}'",
                    d2_tid.to_hex()
                ))
                .unwrap();
                assert_eq!(
                    store.total_reads_for_key(&s_key),
                    0,
                    "{label}: second DELETE must not read S's bucket file ({s_key}): {:?}",
                    store.reads_for_key(&s_key)
                );
                assert_ivf_search_result(&db, &emb_s, s_tid, s_sid, true, &format!("{label}/after_del2"));
                assert_ivf_search_result(&db, &emb_d2, d2_tid, d2_sid, false, &format!("{label}/d2_gone"));
                db.flush().unwrap();
            }

            {
                let reopened = TrajectDb::open(bucket_living_db_cfg(
                    &dir,
                    store.clone(),
                    tier,
                    &prefix,
                    4,
                    false,
                ))
                .unwrap();
                assert_ivf_search_result(&reopened, &emb_s, s_tid, s_sid, true, &format!("{label}/reopen"));
                assert_ivf_search_result(&reopened, &emb_d1, d1_tid, d1_sid, false, &format!("{label}/reopen_d1"));
                assert_ivf_search_result(&reopened, &emb_d2, d2_tid, d2_sid, false, &format!("{label}/reopen_d2"));
            }

            let _ = fs::remove_dir_all(&dir);
            let _ = fs::remove_dir_all(&store_dir);
        }
    }
}

/// Test 4: Two clean restarts without VACUUM with an IVF index (built once before V3 and once
/// after V3, plus remote IVF reattach) keep bucket-backed S searchable through IVF each time
/// without reading S's bucket file for put-back.
#[test]
fn bucket_living_span_restart_with_ivf_keeps_s_without_bucket_reads() {
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let emb_v1 = [0.0_f32, 0.0, 1.0, 0.0];
    let emb_s = [1.0_f32, 0.0, 0.0, 0.0];
    let emb_a = [0.0_f32, 1.0, 0.0, 0.0];

    let ivf_cfg = IvfBuildConfig {
        dim: 4,
        metric: DistanceMetric::Cosine,
        nlist: 1,
        store_exact_f32: true,
        ..IvfBuildConfig::default()
    };

    for (mode, query) in [("plain", ""), ("merged", "dedup_span_id=1")] {
        for tier in [BucketTierMode::PlainCold, BucketTierMode::ObjectStorePrimary] {
            for build_after_v3 in [false, true] {
                let phase = if build_after_v3 { "after_v3" } else { "before_v3" };
                let label = format!("{mode}_{}_{phase}", tier.label());
                let nonce = TraceId::new_random().to_hex();
                let dir = std::env::temp_dir().join(format!("bvl-t4-{label}-{nonce}"));
                let store_dir = std::env::temp_dir().join(format!("bvl-t4-st-{label}-{nonce}"));
                let prefix = format!("bvl-t4-{label}-{nonce}");

                let s_tid = TraceId::new_random();
                let s_sid = SpanId::new_random();
                let a_tid = TraceId::new_random();
                let a_sid = SpanId::new_random();

                let store = Arc::new(CountingObjectStore::new(&store_dir));
                let s_key: String;
                let s_file_bytes: u64;
                {
                    let db = TrajectDb::open(bucket_living_db_cfg(
                        &dir,
                        store.clone(),
                        tier,
                        &prefix,
                        4,
                        false,
                    ))
                    .unwrap();

                    post_span_http_for_bucket_test(
                        &db,
                        "",
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","name":"anchor","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                            a_tid.to_hex(),
                            a_sid.to_hex(),
                            cold_ns + 500,
                            fmt_vec4(&emb_a)
                        ),
                        &format!("{label}/anchor"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        query,
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","name":"s_v1","output":"old","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                            s_tid.to_hex(),
                            s_sid.to_hex(),
                            cold_ns + 500,
                            fmt_vec4(&emb_v1)
                        ),
                        &format!("{label}/v1"),
                    );

                    if !build_after_v3 {
                        db.flush().unwrap();
                        db.build_ivf_vector_index(
                            &[
                                IvfVectorItem {
                                    trace_id: a_tid,
                                    span_id: a_sid,
                                    tenant_id: String::new(),
                                    vector: emb_a.to_vec(),
                                },
                                IvfVectorItem {
                                    trace_id: s_tid,
                                    span_id: s_sid,
                                    tenant_id: String::new(),
                                    vector: emb_v1.to_vec(),
                                },
                            ],
                            &ivf_cfg,
                        )
                        .unwrap();
                    }

                    post_span_http_for_bucket_test(
                        &db,
                        query,
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","is_deleted":true,"_version":2}}"#,
                            s_tid.to_hex(),
                            s_sid.to_hex()
                        ),
                        &format!("{label}/del"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        query,
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","status":"OK","_version":3,"embedding":{}}}"#,
                            s_tid.to_hex(),
                            s_sid.to_hex(),
                            fmt_vec4(&emb_s)
                        ),
                        &format!("{label}/v3"),
                    );
                    if !build_after_v3 {
                        post_span_http_for_bucket_test(
                            &db,
                            "",
                            &format!(
                                r#"{{"trace_id":"{}","span_id":"{}","name":"cold_pin","start_ns":{cold_ns},"end_ns":{},"_version":1}}"#,
                                TraceId::new_random().to_hex(),
                                SpanId::new_random().to_hex(),
                                cold_ns + 500
                            ),
                            &format!("{label}/cold_pin"),
                        );
                    }
                    move_current_segments_to_bucket(&db, tier, now);
                    let s_seg_id = db
                        .inner
                        .read()
                        .unwrap()
                        .columnar
                        .segments
                        .last()
                        .unwrap()
                        .zonemap
                        .segment_id;
                    s_key = assert_span_marked_and_cold_remote(&db, s_tid, s_sid, Some(s_seg_id), &label);
                    s_file_bytes = crate::storage::object_store::ObjectStore::head_size(
                        store.as_ref(),
                        &s_key,
                    )
                    .unwrap()
                    .expect("cold segment object exists");

                    if build_after_v3 {
                        db.build_ivf_vector_index(
                            &[
                                IvfVectorItem {
                                    trace_id: a_tid,
                                    span_id: a_sid,
                                    tenant_id: String::new(),
                                    vector: emb_a.to_vec(),
                                },
                                IvfVectorItem {
                                    trace_id: s_tid,
                                    span_id: s_sid,
                                    tenant_id: String::new(),
                                    vector: emb_s.to_vec(),
                                },
                            ],
                            &ivf_cfg,
                        )
                        .unwrap();
                    }

                    db.flush().unwrap();
                    assert_ivf_search_result(&db, &emb_s, s_tid, s_sid, true, &format!("{label}/live"));
                }

                store.clear_reads();
                let _baseline_seg =
                    crate::storage::columnar_seg::ColumnarSegment::open_remote_with_keyring(
                        dir.join("segments").join("baseline_open.tseg"),
                        s_key.clone(),
                        s_file_bytes,
                        store.clone(),
                        None,
                    )
                    .unwrap();
                let baseline_open_reads = store.reads_for_key(&s_key);
                assert!(
                    !baseline_open_reads.is_empty()
                        && baseline_open_reads.iter().all(|r| r.range.is_some()),
                    "{label}: baseline remote segment open should issue footer/metadata Range GETs; reads={baseline_open_reads:?}"
                );

                for restart in 1..=2 {
                    store.clear_reads();
                    let db = TrajectDb::open(bucket_living_db_cfg(
                        &dir,
                        store.clone(),
                        tier,
                        &prefix,
                        4,
                        false,
                    ))
                    .unwrap();
                    let s_reads = store.reads_for_key(&s_key);
                    // Restart must issue only the exact footer/metadata Range GETs of
                    // `ColumnarSegment::open_remote_with_keyring`, with zero full GETs and
                    // zero extra Range GETs for span payload data during put-back.
                    assert_eq!(
                        s_reads, baseline_open_reads,
                        "{label}/restart_{restart}: S's bucket file ({s_key}, {s_file_bytes}B) must not be read beyond footer/metadata open"
                    );
                    assert_ivf_search_result(
                        &db,
                        &emb_s,
                        s_tid,
                        s_sid,
                        true,
                        &format!("{label}/restart_{restart}"),
                    );
                }

                // Also verify remote IVF attach after restart keeps S in ivf_delta without
                // reading S's bucket segment file (Step 5).
                if build_after_v3 {
                    let r_dir = std::env::temp_dir().join(format!("bvl-t4r-{label}-{nonce}"));
                    let r_store_dir = std::env::temp_dir().join(format!("bvl-t4r-st-{label}-{nonce}"));
                    let r_prefix = format!("bvl-t4r-{label}-{nonce}");
                    let r_store = Arc::new(CountingObjectStore::new(&r_store_dir));
                    let tivf_bytes = fs::read(dir.join("indexes").join("vectors.tivf")).unwrap();
                    let remote_ivf_key = format!("remote/t4_{label}_{nonce}.tivf");
                    crate::storage::object_store::ObjectStore::put(
                        r_store.as_ref(),
                        &remote_ivf_key,
                        &tivf_bytes,
                    )
                    .unwrap();
                    let remote_len = tivf_bytes.len() as u64;

                    let rs_key: String;
                    {
                        let rdb = TrajectDb::open(bucket_living_db_cfg(
                            &r_dir,
                            r_store.clone(),
                            tier,
                            &r_prefix,
                            4,
                            false,
                        ))
                        .unwrap();
                        post_span_http_for_bucket_test(
                            &rdb,
                            "",
                            &format!(
                                r#"{{"trace_id":"{}","span_id":"{}","name":"anchor","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                                a_tid.to_hex(),
                                a_sid.to_hex(),
                                cold_ns + 500,
                                fmt_vec4(&emb_a)
                            ),
                            &format!("{label}/r_anchor"),
                        );
                        post_span_http_for_bucket_test(
                            &rdb,
                            query,
                            &format!(
                                r#"{{"trace_id":"{}","span_id":"{}","name":"s_v1","output":"old","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                                s_tid.to_hex(),
                                s_sid.to_hex(),
                                cold_ns + 500,
                                fmt_vec4(&emb_v1)
                            ),
                            &format!("{label}/r_v1"),
                        );
                        rdb.flush().unwrap();
                        rdb.attach_remote_ivf_vector_index(
                            &remote_ivf_key,
                            remote_len,
                            r_store.clone(),
                        )
                        .unwrap();

                        post_span_http_for_bucket_test(
                            &rdb,
                            query,
                            &format!(
                                r#"{{"trace_id":"{}","span_id":"{}","is_deleted":true,"_version":2}}"#,
                                s_tid.to_hex(),
                                s_sid.to_hex()
                            ),
                            &format!("{label}/r_del"),
                        );
                        post_span_http_for_bucket_test(
                            &rdb,
                            query,
                            &format!(
                                r#"{{"trace_id":"{}","span_id":"{}","status":"OK","_version":3,"embedding":{}}}"#,
                                s_tid.to_hex(),
                                s_sid.to_hex(),
                                fmt_vec4(&emb_s)
                            ),
                            &format!("{label}/r_v3"),
                        );
                        post_span_http_for_bucket_test(
                            &rdb,
                            "",
                            &format!(
                                r#"{{"trace_id":"{}","span_id":"{}","name":"cold_pin","start_ns":{cold_ns},"end_ns":{},"_version":1}}"#,
                                TraceId::new_random().to_hex(),
                                SpanId::new_random().to_hex(),
                                cold_ns + 500
                            ),
                            &format!("{label}/r_cold_pin"),
                        );
                        move_current_segments_to_bucket(&rdb, tier, now);
                        let rs_seg_id = rdb
                            .inner
                            .read()
                            .unwrap()
                            .columnar
                            .segments
                            .last()
                            .unwrap()
                            .zonemap
                            .segment_id;
                        rs_key = assert_span_marked_and_cold_remote(
                            &rdb,
                            s_tid,
                            s_sid,
                            Some(rs_seg_id),
                            &format!("{label}/remote"),
                        );
                        rdb.flush().unwrap();
                    }
                    {
                        let rdb = TrajectDb::open(bucket_living_db_cfg(
                            &r_dir,
                            r_store.clone(),
                            tier,
                            &r_prefix,
                            4,
                            false,
                        ))
                        .unwrap();
                        r_store.clear_reads();
                        rdb.attach_remote_ivf_vector_index(
                            &remote_ivf_key,
                            remote_len,
                            r_store.clone(),
                        )
                        .unwrap();
                        assert_eq!(
                            r_store.total_reads_for_key(&rs_key),
                            0,
                            "{label}/remote_reattach: must not read S's bucket file"
                        );
                        assert_ivf_search_result(
                            &rdb,
                            &emb_s,
                            s_tid,
                            s_sid,
                            true,
                            &format!("{label}/remote_reattach"),
                        );
                    }
                    let _ = fs::remove_dir_all(&r_dir);
                    let _ = fs::remove_dir_all(&r_store_dir);
                }

                let _ = fs::remove_dir_all(&dir);
                let _ = fs::remove_dir_all(&store_dir);
            }
        }
    }
}

/// Test 6: Span G has an embedding only in V1, then delete v2 and partial V3 without an embedding.
/// With automatic sketches off and with sketches on (`vector_dim == IVF width`), V1's vector never
/// finds G live, after DELETE of another span, after restart, after VACUUM, or when an IVF build
/// receives G's old V1 vector as an item.
#[test]
fn bucket_living_span_old_v1_vector_never_returns_when_v3_has_no_embedding() {
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let emb_v1 = [1.0_f32, 0.0, 0.0, 0.0];
    let emb_near = [0.98_f32, 0.199, 0.0, 0.0];
    let emb_a = [0.0_f32, 1.0, 0.0, 0.0];
    let emb_x = [0.0_f32, 0.0, 1.0, 0.0];

    let ivf_cfg = IvfBuildConfig {
        dim: 4,
        metric: DistanceMetric::Cosine,
        nlist: 1,
        store_exact_f32: true,
        ..IvfBuildConfig::default()
    };

    for (mode, query) in [("plain", ""), ("merged", "dedup_span_id=1")] {
        for tier in [BucketTierMode::PlainCold, BucketTierMode::ObjectStorePrimary] {
            for auto_sketch in [false, true] {
                let sk_label = if auto_sketch { "sketch_on" } else { "sketch_off" };
                let label = format!("{mode}_{}_{sk_label}", tier.label());
                let nonce = TraceId::new_random().to_hex();
                let dir = std::env::temp_dir().join(format!("bvl-t6-{label}-{nonce}"));
                let store_dir = std::env::temp_dir().join(format!("bvl-t6-st-{label}-{nonce}"));
                let prefix = format!("bvl-t6-{label}-{nonce}");

                let open_db = |d: &std::path::Path, s: &std::path::Path| {
                    let st: Arc<dyn crate::storage::object_store::ObjectStore> =
                        Arc::new(crate::storage::object_store::LocalFsObjectStore::new(s).unwrap());
                    TrajectDb::open(bucket_living_db_cfg(d, st, tier, &prefix, 4, auto_sketch))
                        .unwrap()
                };

                let g_tid = TraceId::new_random();
                let g_sid = SpanId::new_random();
                let a_tid = TraceId::new_random();
                let a_sid = SpanId::new_random();
                let n_tid = TraceId::new_random();
                let n_sid = SpanId::new_random();
                let x_tid = TraceId::new_random();
                let x_sid = SpanId::new_random();

                let assert_v1_never_finds_g = |db: &TrajectDb, stage: &str| {
                    let raw = db.search_vector_raw(&emb_v1, 5).unwrap();
                    if !auto_sketch {
                        assert!(
                            !raw.iter().any(|h| h.trace_id == g_tid && h.span_id == g_sid),
                            "{label}/{stage}: raw HNSW must not contain G when sketches off (hits={raw:?})"
                        );
                    } else {
                        assert!(
                            !raw.iter().any(|h| {
                                h.trace_id == g_tid && h.span_id == g_sid && h.similarity > 0.95
                            }),
                            "{label}/{stage}: raw HNSW must not match G with V1 vector (hits={raw:?})"
                        );
                        let top1 = db.search_vector_raw(&emb_v1, 1).unwrap();
                        assert!(
                            !top1.iter().any(|h| h.trace_id == g_tid && h.span_id == g_sid),
                            "{label}/{stage}: raw HNSW top-1 for V1 vector must not be G (hits={top1:?})"
                        );
                    }
                    assert_ivf_search_result(
                        db,
                        &emb_v1,
                        g_tid,
                        g_sid,
                        false,
                        &format!("{label}/{stage}"),
                    );
                };

                {
                    let db = open_db(&dir, &store_dir);
                    post_span_http_for_bucket_test(
                        &db,
                        query,
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","name":"g_v1","kind":"LLM","output":"old","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                            g_tid.to_hex(),
                            g_sid.to_hex(),
                            cold_ns + 500,
                            fmt_vec4(&emb_v1)
                        ),
                        &format!("{label}/g_v1"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        "",
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","name":"anchor","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                            a_tid.to_hex(),
                            a_sid.to_hex(),
                            cold_ns + 500,
                            fmt_vec4(&emb_a)
                        ),
                        &format!("{label}/anchor"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        "",
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","name":"near","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                            n_tid.to_hex(),
                            n_sid.to_hex(),
                            cold_ns + 500,
                            fmt_vec4(&emb_near)
                        ),
                        &format!("{label}/near"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        "",
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","name":"victim_x","start_ns":{now},"end_ns":{},"_version":1,"embedding":{}}}"#,
                            x_tid.to_hex(),
                            x_sid.to_hex(),
                            now + 500,
                            fmt_vec4(&emb_x)
                        ),
                        &format!("{label}/x"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        query,
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","is_deleted":true,"_version":2}}"#,
                            g_tid.to_hex(),
                            g_sid.to_hex()
                        ),
                        &format!("{label}/g_del"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        query,
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","kind":"LLM","status":"OK","output":"cobalt quartz nebula velvet","_version":3}}"#,
                            g_tid.to_hex(),
                            g_sid.to_hex()
                        ),
                        &format!("{label}/g_v3_no_emb"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        "",
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","name":"cold_pin","start_ns":{cold_ns},"end_ns":{},"_version":1}}"#,
                            TraceId::new_random().to_hex(),
                            SpanId::new_random().to_hex(),
                            cold_ns + 500
                        ),
                        &format!("{label}/cold_pin"),
                    );
                    move_current_segments_to_bucket(&db, tier, now);
                    let g_seg_id = db
                        .inner
                        .read()
                        .unwrap()
                        .columnar
                        .segments
                        .last()
                        .unwrap()
                        .zonemap
                        .segment_id;
                    assert_span_marked_and_cold_remote(&db, g_tid, g_sid, Some(g_seg_id), &label);

                    // Build IVF over the live embeddings (G's V3 has no explicit embedding).
                    db.build_ivf_vector_index(
                        &[
                            IvfVectorItem {
                                trace_id: a_tid,
                                span_id: a_sid,
                                tenant_id: String::new(),
                                vector: emb_a.to_vec(),
                            },
                            IvfVectorItem {
                                trace_id: n_tid,
                                span_id: n_sid,
                                tenant_id: String::new(),
                                vector: emb_near.to_vec(),
                            },
                            IvfVectorItem {
                                trace_id: x_tid,
                                span_id: x_sid,
                                tenant_id: String::new(),
                                vector: emb_x.to_vec(),
                            },
                        ],
                        &ivf_cfg,
                    )
                    .unwrap();

                    if auto_sketch {
                        let inner = db.inner.read().unwrap();
                        let idx = inner.indexes.read().unwrap();
                        let sk = idx
                            .vector
                            .get_exact_vector_for_span(g_tid, g_sid)
                            .expect("G must have a sketch in HNSW");
                        let sim = crate::storage::vector::cosine_similarity(sk, &emb_v1);
                        assert!(
                            sim < 0.9,
                            "{label}: test sketch must be distinct from emb_v1 (sim={sim})"
                        );
                    }

                    assert_v1_never_finds_g(&db, "live");

                    db.query(&format!(
                        "DELETE FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                        x_tid.to_hex(),
                        x_sid.to_hex()
                    ))
                    .unwrap();
                    assert_v1_never_finds_g(&db, "after_delete_other");
                    db.flush().unwrap();
                }

                {
                    let db = open_db(&dir, &store_dir);
                    assert_v1_never_finds_g(&db, "after_restart");
                    db.vacuum().unwrap();
                    assert_v1_never_finds_g(&db, "after_vacuum");

                    if auto_sketch {
                        let inner = db.inner.read().unwrap();
                        let idx = inner.indexes.read().unwrap();
                        let sk = idx
                            .vector
                            .get_exact_vector_for_span(g_tid, g_sid)
                            .expect("G must have a sketch in HNSW");
                        let sim = crate::storage::vector::cosine_similarity(sk, &emb_v1);
                        assert!(
                            sim < 0.9,
                            "{label}/before_stale_ivf: test sketch must be distinct from emb_v1 (sim={sim})"
                        );
                    }

                    // IVF build explicitly given G's old V1 vector: must NOT enter ivf_delta,
                    // and after restart V1's vector must not find G.
                    db.build_ivf_vector_index(
                        &[
                            IvfVectorItem {
                                trace_id: g_tid,
                                span_id: g_sid,
                                tenant_id: String::new(),
                                vector: emb_v1.to_vec(),
                            },
                            IvfVectorItem {
                                trace_id: a_tid,
                                span_id: a_sid,
                                tenant_id: String::new(),
                                vector: emb_a.to_vec(),
                            },
                            IvfVectorItem {
                                trace_id: n_tid,
                                span_id: n_sid,
                                tenant_id: String::new(),
                                vector: emb_near.to_vec(),
                            },
                        ],
                        &ivf_cfg,
                    )
                    .unwrap();
                    let g_in_delta = db
                        .inner
                        .read()
                        .unwrap()
                        .indexes
                        .read()
                        .unwrap()
                        .ivf_delta
                        .contains(&pack_ivf_id(g_tid, g_sid));
                    assert!(
                        !g_in_delta,
                        "{label}/stale_item_build: G with old V1 vector must not enter ivf_delta"
                    );
                    db.flush().unwrap();
                }

                {
                    let db = open_db(&dir, &store_dir);
                    assert_v1_never_finds_g(&db, "after_stale_item_build_restart");
                }

                let _ = fs::remove_dir_all(&dir);
                let _ = fs::remove_dir_all(&store_dir);
            }
        }
    }
}

/// Test 9: Secondary-index rebuild triggered by missing `indexes/multimodal_synth_ids.version`
/// (via `DELETE USER 'nobody'` and in a second run via `VACUUM`) keeps bucket-backed resent S and
/// ordinary bucket span K searchable in HNSW and IVF (live and after reopen), while `DELETE USER`
/// of S's owner removes S everywhere; verified both directly and on a WAL follower at level 3.
#[test]
fn bucket_living_span_rebuild_and_follower_preserve_s_until_owner_delete() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

    let now = crate::model::ids::now_unix_nanos();
    let cold_ns = now.saturating_sub(2 * 3_600 * 1_000_000_000);
    let emb_s = [1.0_f32, 0.0, 0.0, 0.0];
    let emb_k = [0.0_f32, 1.0, 0.0, 0.0];

    let ivf_cfg = IvfBuildConfig {
        dim: 4,
        metric: DistanceMetric::Cosine,
        nlist: 1,
        store_exact_f32: true,
        ..IvfBuildConfig::default()
    };

    let assert_s_and_k = |db: &TrajectDb,
                          s_tid: TraceId,
                          s_sid: SpanId,
                          k_tid: TraceId,
                          k_sid: SpanId,
                          expect_s: bool,
                          stage: &str| {
        let raw_k = db.search_vector_raw(&emb_k, 5).unwrap();
        assert!(
            raw_k
                .iter()
                .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
            "{stage}: raw HNSW must find K (hits={raw_k:?})"
        );
        assert_ivf_search_result(db, &emb_k, k_tid, k_sid, true, &format!("{stage}/ivf_k"));

        let raw_s = db.search_vector_raw(&emb_s, 5).unwrap();
        if expect_s {
            assert!(
                raw_s
                    .iter()
                    .any(|h| h.trace_id == s_tid && h.span_id == s_sid && h.similarity > 0.99),
                "{stage}: raw HNSW must find S (hits={raw_s:?})"
            );
        } else {
            assert!(
                !raw_s.iter().any(|h| h.trace_id == s_tid && h.span_id == s_sid),
                "{stage}: raw HNSW must not find erased S (hits={raw_s:?})"
            );
        }
        assert_ivf_search_result(db, &emb_s, s_tid, s_sid, expect_s, &format!("{stage}/ivf_s"));
    };

    for (mode, query) in [("plain", ""), ("merged", "dedup_span_id=1")] {
        for tier in [BucketTierMode::PlainCold, BucketTierMode::ObjectStorePrimary] {
            // --- Part A: Direct server ---
            {
                let label = format!("direct_{mode}_{}", tier.label());
                let nonce = TraceId::new_random().to_hex();
                let dir_a = std::env::temp_dir().join(format!("bvl-t9a-{label}-{nonce}"));
                let store_a = std::env::temp_dir().join(format!("bvl-t9a-st-{label}-{nonce}"));
                let dir_b = std::env::temp_dir().join(format!("bvl-t9b-{label}-{nonce}"));
                let store_b = std::env::temp_dir().join(format!("bvl-t9b-st-{label}-{nonce}"));
                let prefix = format!("bvl-t9-{label}-{nonce}");

                let open_db = |d: &std::path::Path, s: &std::path::Path| {
                    let st: Arc<dyn crate::storage::object_store::ObjectStore> =
                        Arc::new(crate::storage::object_store::LocalFsObjectStore::new(s).unwrap());
                    TrajectDb::open(bucket_living_db_cfg(d, st, tier, &prefix, 4, false)).unwrap()
                };

                let s_tid = TraceId::new_random();
                let s_sid = SpanId::new_random();
                let k_tid = TraceId::new_random();
                let k_sid = SpanId::new_random();

                {
                    let db = open_db(&dir_a, &store_a);
                    post_span_http_for_bucket_test(
                        &db,
                        query,
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","name":"s_v1","output":"old","start_ns":{cold_ns},"end_ns":{},"_version":1}}"#,
                            s_tid.to_hex(),
                            s_sid.to_hex(),
                            cold_ns + 500
                        ),
                        &format!("{label}/s_v1"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        query,
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","is_deleted":true,"_version":2}}"#,
                            s_tid.to_hex(),
                            s_sid.to_hex()
                        ),
                        &format!("{label}/s_del"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        query,
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","status":"OK","_version":3,"embedding":{}}}"#,
                            s_tid.to_hex(),
                            s_sid.to_hex(),
                            fmt_vec4(&emb_s)
                        ),
                        &format!("{label}/s_v3"),
                    );
                    post_span_http_for_bucket_test(
                        &db,
                        "",
                        &format!(
                            r#"{{"trace_id":"{}","span_id":"{}","user_id":"bob","name":"k","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                            k_tid.to_hex(),
                            k_sid.to_hex(),
                            cold_ns + 500,
                            fmt_vec4(&emb_k)
                        ),
                        &format!("{label}/k"),
                    );
                    move_current_segments_to_bucket(&db, tier, now);
                    let s_seg_id = db.inner.read().unwrap().columnar.segments[0].zonemap.segment_id;
                    assert_span_marked_and_cold_remote(&db, s_tid, s_sid, Some(s_seg_id), &label);
                    db.build_ivf_vector_index(
                        &[
                            IvfVectorItem {
                                trace_id: s_tid,
                                span_id: s_sid,
                                tenant_id: String::new(),
                                vector: emb_s.to_vec(),
                            },
                            IvfVectorItem {
                                trace_id: k_tid,
                                span_id: k_sid,
                                tenant_id: String::new(),
                                vector: emb_k.to_vec(),
                            },
                        ],
                        &ivf_cfg,
                    )
                    .unwrap();
                    db.flush().unwrap();
                }

                copy_dir_without_lock(&dir_a, &dir_b);
                copy_dir_without_lock(&store_a, &store_b);

                // Run A: remove stamp, open, DELETE USER 'nobody'.
                let stamp_a = dir_a.join("indexes").join(MULTIMODAL_SYNTH_ID_STAMP_FILE);
                assert!(stamp_a.exists(), "{label}/run_a: stamp must exist");
                fs::remove_file(&stamp_a).unwrap();
                {
                    let db = open_db(&dir_a, &store_a);
                    db.delete_user_data("nobody").unwrap();
                    assert_s_and_k(&db, s_tid, s_sid, k_tid, k_sid, true, &format!("{label}/del_nobody_live"));
                }
                {
                    let db = open_db(&dir_a, &store_a);
                    assert_s_and_k(&db, s_tid, s_sid, k_tid, k_sid, true, &format!("{label}/del_nobody_reopen"));
                    db.delete_user_data("alice").unwrap();
                    assert_s_and_k(&db, s_tid, s_sid, k_tid, k_sid, false, &format!("{label}/del_alice_live"));
                }
                {
                    let db = open_db(&dir_a, &store_a);
                    assert_s_and_k(&db, s_tid, s_sid, k_tid, k_sid, false, &format!("{label}/del_alice_reopen"));
                }

                // Run B: remove stamp, open, VACUUM.
                let stamp_b = dir_b.join("indexes").join(MULTIMODAL_SYNTH_ID_STAMP_FILE);
                assert!(stamp_b.exists(), "{label}/run_b: stamp must exist");
                fs::remove_file(&stamp_b).unwrap();
                {
                    let db = open_db(&dir_b, &store_b);
                    db.vacuum().unwrap();
                    assert_s_and_k(&db, s_tid, s_sid, k_tid, k_sid, true, &format!("{label}/vacuum_live"));
                }
                {
                    let db = open_db(&dir_b, &store_b);
                    assert_s_and_k(&db, s_tid, s_sid, k_tid, k_sid, true, &format!("{label}/vacuum_reopen"));
                    db.delete_user_data("alice").unwrap();
                    assert_s_and_k(&db, s_tid, s_sid, k_tid, k_sid, false, &format!("{label}/vac_del_alice_live"));
                }
                {
                    let db = open_db(&dir_b, &store_b);
                    assert_s_and_k(&db, s_tid, s_sid, k_tid, k_sid, false, &format!("{label}/vac_del_alice_reopen"));
                }

                let _ = fs::remove_dir_all(&dir_a);
                let _ = fs::remove_dir_all(&store_a);
                let _ = fs::remove_dir_all(&dir_b);
                let _ = fs::remove_dir_all(&store_b);
            }

            // --- Part B: WAL follower at level 3 ---
            {
                let label = format!("follower_l3_{mode}_{}", tier.label());
                let nonce = TraceId::new_random().to_hex();
                let ldr_dir = std::env::temp_dir().join(format!("bvl-t9f-ldr-{label}-{nonce}"));
                let flw_a = std::env::temp_dir().join(format!("bvl-t9f-a-{label}-{nonce}"));
                let st_a = std::env::temp_dir().join(format!("bvl-t9f-sta-{label}-{nonce}"));
                let flw_b = std::env::temp_dir().join(format!("bvl-t9f-b-{label}-{nonce}"));
                let st_b = std::env::temp_dir().join(format!("bvl-t9f-stb-{label}-{nonce}"));
                let prefix = format!("bvl-t9f-{label}-{nonce}");

                let open_follower = |d: &std::path::Path, s: &std::path::Path| {
                    let st: Arc<dyn crate::storage::object_store::ObjectStore> =
                        Arc::new(crate::storage::object_store::LocalFsObjectStore::new(s).unwrap());
                    TrajectDb::open(bucket_living_db_cfg(d, st, tier, &prefix, 4, false)).unwrap()
                };

                let mut lcfg = DbConfig::new(&ldr_dir);
                lcfg.vector_dim = 4;
                lcfg.auto_sketch_embeddings = false;
                lcfg.async_secondary_indexing = false;
                let leader = TrajectDb::open(lcfg).unwrap();

                let s_tid = TraceId::new_random();
                let s_sid = SpanId::new_random();
                let k_tid = TraceId::new_random();
                let k_sid = SpanId::new_random();
                let c_tid = TraceId::new_random();
                let c_sid = SpanId::new_random();
                let emb_c = [0.0_f32, 0.0, 1.0, 0.0];

                post_span_http_for_bucket_test(
                    &leader,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","name":"s_v1","output":"old","start_ns":{cold_ns},"end_ns":{},"_version":1}}"#,
                        s_tid.to_hex(),
                        s_sid.to_hex(),
                        cold_ns + 500
                    ),
                    &format!("{label}/ldr_s_v1"),
                );
                post_span_http_for_bucket_test(
                    &leader,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","is_deleted":true,"_version":2}}"#,
                        s_tid.to_hex(),
                        s_sid.to_hex()
                    ),
                    &format!("{label}/ldr_s_del"),
                );
                post_span_http_for_bucket_test(
                    &leader,
                    query,
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","status":"OK","_version":3,"embedding":{}}}"#,
                        s_tid.to_hex(),
                        s_sid.to_hex(),
                        fmt_vec4(&emb_s)
                    ),
                    &format!("{label}/ldr_s_v3"),
                );
                post_span_http_for_bucket_test(
                    &leader,
                    "",
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","user_id":"bob","name":"k","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                        k_tid.to_hex(),
                        k_sid.to_hex(),
                        cold_ns + 500,
                        fmt_vec4(&emb_k)
                    ),
                    &format!("{label}/ldr_k"),
                );
                post_span_http_for_bucket_test(
                    &leader,
                    "",
                    &format!(
                        r#"{{"trace_id":"{}","span_id":"{}","user_id":"carol","name":"c","start_ns":{cold_ns},"end_ns":{},"_version":1,"embedding":{}}}"#,
                        c_tid.to_hex(),
                        c_sid.to_hex(),
                        cold_ns + 500,
                        fmt_vec4(&emb_c)
                    ),
                    &format!("{label}/ldr_c"),
                );
                let batch1 = leader.wal_entries_since(0, 1_000).unwrap();
                let mut repl_lsn = batch1.last().map(|e| e.lsn).unwrap_or(0);

                {
                    let follower = open_follower(&flw_a, &st_a);
                    {
                        let _scope = ApplyLevelScope::enter(3);
                        follower.apply_replicated_wal_entries(batch1).unwrap();
                    }
                    move_current_segments_to_bucket(&follower, tier, now);
                    let s_seg_id = follower.inner.read().unwrap().columnar.segments[0]
                        .zonemap
                        .segment_id;
                    assert_span_marked_and_cold_remote(&follower, s_tid, s_sid, Some(s_seg_id), &label);
                    follower
                        .build_ivf_vector_index(
                            &[
                                IvfVectorItem {
                                    trace_id: s_tid,
                                    span_id: s_sid,
                                    tenant_id: String::new(),
                                    vector: emb_s.to_vec(),
                                },
                                IvfVectorItem {
                                    trace_id: k_tid,
                                    span_id: k_sid,
                                    tenant_id: String::new(),
                                    vector: emb_k.to_vec(),
                                },
                                IvfVectorItem {
                                    trace_id: c_tid,
                                    span_id: c_sid,
                                    tenant_id: String::new(),
                                    vector: emb_c.to_vec(),
                                },
                            ],
                            &ivf_cfg,
                        )
                        .unwrap();
                    follower.flush().unwrap();
                }

                copy_dir_without_lock(&flw_a, &flw_b);
                copy_dir_without_lock(&st_a, &st_b);

                fs::remove_file(flw_a.join("indexes").join(MULTIMODAL_SYNTH_ID_STAMP_FILE)).unwrap();
                leader.delete_user_data("nobody").unwrap();
                let nobody_wal = leader.wal_entries_since(repl_lsn, 1_000).unwrap();
                repl_lsn = nobody_wal.last().map(|e| e.lsn).unwrap_or(repl_lsn);
                {
                    let follower = open_follower(&flw_a, &st_a);
                    let _scope = ApplyLevelScope::enter(3);
                    follower.apply_replicated_wal_entries(nobody_wal).unwrap();
                    assert_s_and_k(&follower, s_tid, s_sid, k_tid, k_sid, true, &format!("{label}/del_nobody_live"));
                }
                {
                    let follower = open_follower(&flw_a, &st_a);
                    assert_s_and_k(&follower, s_tid, s_sid, k_tid, k_sid, true, &format!("{label}/del_nobody_reopen"));
                    leader.delete_user_data("carol").unwrap();
                    let carol_wal = leader.wal_entries_since(repl_lsn, 1_000).unwrap();
                    assert!(!carol_wal.is_empty(), "{label}/del_carol: expected replicated WAL entries for carol");
                    repl_lsn = carol_wal.last().map(|e| e.lsn).unwrap_or(repl_lsn);
                    {
                        let _scope = ApplyLevelScope::enter(3);
                        follower.apply_replicated_wal_entries(carol_wal).unwrap();
                    }
                    assert_s_and_k(&follower, s_tid, s_sid, k_tid, k_sid, true, &format!("{label}/del_carol_live"));
                    assert_ivf_search_result(&follower, &emb_c, c_tid, c_sid, false, &format!("{label}/del_carol_live_c_gone"));
                }
                let alice_wal;
                {
                    let follower = open_follower(&flw_a, &st_a);
                    assert_s_and_k(&follower, s_tid, s_sid, k_tid, k_sid, true, &format!("{label}/del_carol_reopen"));
                    assert_ivf_search_result(&follower, &emb_c, c_tid, c_sid, false, &format!("{label}/del_carol_reopen_c_gone"));
                    leader.delete_user_data("alice").unwrap();
                    alice_wal = leader.wal_entries_since(repl_lsn, 1_000).unwrap();
                    {
                        let _scope = ApplyLevelScope::enter(3);
                        follower.apply_replicated_wal_entries(alice_wal.clone()).unwrap();
                    }
                    assert_s_and_k(&follower, s_tid, s_sid, k_tid, k_sid, false, &format!("{label}/del_alice_live"));
                    follower.flush().unwrap();
                }
                {
                    let follower = open_follower(&flw_a, &st_a);
                    assert_s_and_k(&follower, s_tid, s_sid, k_tid, k_sid, false, &format!("{label}/del_alice_reopen"));
                }

                fs::remove_file(flw_b.join("indexes").join(MULTIMODAL_SYNTH_ID_STAMP_FILE)).unwrap();
                {
                    let follower = open_follower(&flw_b, &st_b);
                    {
                        let _scope = ApplyLevelScope::enter(3);
                        follower.vacuum().unwrap();
                    }
                    assert_s_and_k(&follower, s_tid, s_sid, k_tid, k_sid, true, &format!("{label}/vacuum_live"));
                }
                {
                    let follower = open_follower(&flw_b, &st_b);
                    assert_s_and_k(&follower, s_tid, s_sid, k_tid, k_sid, true, &format!("{label}/vacuum_reopen"));
                    {
                        let _scope = ApplyLevelScope::enter(3);
                        follower.apply_replicated_wal_entries(alice_wal).unwrap();
                    }
                    assert_s_and_k(&follower, s_tid, s_sid, k_tid, k_sid, false, &format!("{label}/vac_del_alice_live"));
                    follower.flush().unwrap();
                }
                {
                    let follower = open_follower(&flw_b, &st_b);
                    assert_s_and_k(&follower, s_tid, s_sid, k_tid, k_sid, false, &format!("{label}/vac_del_alice_reopen"));
                }

                drop(leader);
                let _ = fs::remove_dir_all(&ldr_dir);
                let _ = fs::remove_dir_all(&flw_a);
                let _ = fs::remove_dir_all(&st_a);
                let _ = fs::remove_dir_all(&flw_b);
                let _ = fs::remove_dir_all(&st_b);
            }
        }
    }
}

/// Test 10: `purge_trace_spans_for_snapshot_refill` preserves the saved vector index across upload
/// and reopen at levels 2 and 3, preserves pre-existing `has_unpersisted_erasure = true`, and
/// keeps setting the flag for plain `purge_trace_spans_batch` and level-1 refills.
#[test]
fn bucket_index_snapshot_refill_keeps_k_across_upload_and_reopen() {
    use crate::cluster::apply_level::ApplyLevelScope;

    let now = crate::model::ids::now_unix_nanos();
    let v_k = vec![0.0_f32, 1.0, 0.0, 0.0];
    let v_other = vec![1.0_f32, 0.0, 0.0, 0.0];
    let v_new = vec![0.0_f32, 0.0, 1.0, 0.0];

    for (label, level) in [("level_2", 2u32), ("level_3", 3u32)] {
        let nonce = TraceId::new_random().to_hex();
        let dir = std::env::temp_dir().join(format!("bvl-t10-{label}-{nonce}"));
        let store_dir = std::env::temp_dir().join(format!("bvl-t10-st-{label}-{nonce}"));
        let dir_copy = std::env::temp_dir().join(format!("bvl-t10-cp-{label}-{nonce}"));
        let store_copy = std::env::temp_dir().join(format!("bvl-t10-stcp-{label}-{nonce}"));
        let prefix = format!("bvl-t10-{label}-{nonce}");

        let open_osp = |d: &std::path::Path, s: &std::path::Path| {
            let st: Arc<dyn crate::storage::object_store::ObjectStore> =
                Arc::new(crate::storage::object_store::LocalFsObjectStore::new(s).unwrap());
            TrajectDb::open(bucket_living_db_cfg(
                d,
                st,
                BucketTierMode::ObjectStorePrimary,
                &prefix,
                4,
                false,
            ))
            .unwrap()
        };

        let k_tid = TraceId::new_random();
        let k_sid = SpanId::new_random();
        let other_tid = TraceId::new_random();
        let other_sid = SpanId::new_random();
        let third_tid = TraceId::new_random();
        let third_sid = SpanId::new_random();
        let fourth_tid = TraceId::new_random();
        let fourth_sid = SpanId::new_random();

        {
            let db = open_osp(&dir, &store_dir);
            db.set_multi_raft_apply_level(level).unwrap();
            db.note_raft_apply_level(0, level).unwrap();
            db.ingest_spans(vec![
                Span {
                    trace_id: k_tid,
                    span_id: k_sid,
                    user_id: "bob".into(),
                    name: "k".into(),
                    start_ns: now,
                    end_ns: now + 500,
                    embedding: Some(v_k.clone()),
                    ..Span::default()
                },
                Span {
                    trace_id: other_tid,
                    span_id: other_sid,
                    user_id: "alice".into(),
                    name: "other".into(),
                    start_ns: now + 100,
                    end_ns: now + 600,
                    embedding: Some(v_other.clone()),
                    ..Span::default()
                },
                Span {
                    trace_id: third_tid,
                    span_id: third_sid,
                    user_id: "alice".into(),
                    name: "third".into(),
                    start_ns: now + 150,
                    end_ns: now + 650,
                    embedding: Some(v_other.clone()),
                    ..Span::default()
                },
                Span {
                    trace_id: fourth_tid,
                    span_id: fourth_sid,
                    user_id: "alice".into(),
                    name: "fourth".into(),
                    start_ns: now + 180,
                    end_ns: now + 680,
                    embedding: Some(v_other.clone()),
                    ..Span::default()
                },
            ])
            .unwrap();
            db.flush().unwrap();

            assert!(
                !db.inner
                    .read()
                    .unwrap()
                    .indexes
                    .read()
                    .unwrap()
                    .has_unpersisted_erasure,
                "{label}: clean flush must clear has_unpersisted_erasure"
            );

            {
                let _scope = ApplyLevelScope::enter(level);
                db.purge_trace_spans_for_snapshot_refill(&[other_tid])
                    .unwrap();
            }

            let hits_k = db.search_vector_raw(&v_k, 5).unwrap();
            assert!(
                hits_k
                    .iter()
                    .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
                "{label}: live after snapshot refill must find K (hits={hits_k:?})"
            );
            let hits_other = db.search_vector_raw(&v_other, 5).unwrap();
            assert!(
                hits_other.iter().all(|h| h.trace_id != other_tid),
                "{label}: purged trace must be gone from HNSW (hits={hits_other:?})"
            );
            assert!(
                !db.inner
                    .read()
                    .unwrap()
                    .indexes
                    .read()
                    .unwrap()
                    .has_unpersisted_erasure,
                "{label}: snapshot refill must keep has_unpersisted_erasure=false"
            );

            db.ingest_spans(vec![Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                user_id: "carol".into(),
                name: "post_refill".into(),
                start_ns: now + 200,
                end_ns: now + 700,
                embedding: Some(v_new.clone()),
                ..Span::default()
            }])
            .unwrap();
            db.flush_with_mode(false).unwrap();
            assert!(
                dir.join("indexes").join("vectors.thnsw").exists(),
                "{label}: flush_with_mode(false) must not delete saved vectors.thnsw"
            );
            let hits_after_upload = db.search_vector_raw(&v_k, 5).unwrap();
            assert!(
                hits_after_upload
                    .iter()
                    .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
                "{label}: K must remain searchable after ingest + flush_with_mode(false)"
            );

            copy_dir_without_lock(&dir, &dir_copy);
            copy_dir_without_lock(&store_dir, &store_copy);

            db.inner
                .read()
                .unwrap()
                .indexes
                .write()
                .unwrap()
                .has_unpersisted_erasure = true;
            {
                let _scope = ApplyLevelScope::enter(level);
                db.purge_trace_spans_for_snapshot_refill(&[third_tid])
                    .unwrap();
            }
            assert!(
                db.inner
                    .read()
                    .unwrap()
                    .indexes
                    .read()
                    .unwrap()
                    .has_unpersisted_erasure,
                "{label}: pre-existing has_unpersisted_erasure=true must remain true"
            );

            db.inner
                .read()
                .unwrap()
                .indexes
                .write()
                .unwrap()
                .has_unpersisted_erasure = false;
            {
                let _scope = ApplyLevelScope::enter(level);
                db.purge_trace_spans_batch(&[fourth_tid]).unwrap();
            }
            assert!(
                db.inner
                    .read()
                    .unwrap()
                    .indexes
                    .read()
                    .unwrap()
                    .has_unpersisted_erasure,
                "{label}: plain purge_trace_spans_batch must set has_unpersisted_erasure=true"
            );
        }

        {
            let reopened = open_osp(&dir_copy, &store_copy);
            let hits_reopen = reopened.search_vector_raw(&v_k, 5).unwrap();
            assert!(
                hits_reopen
                    .iter()
                    .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
                "{label}: K must still be found after opening copy (hits={hits_reopen:?})"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
        let _ = fs::remove_dir_all(&dir_copy);
        let _ = fs::remove_dir_all(&store_copy);
    }

    // Level 1 shard: refill must set has_unpersisted_erasure=true as before.
    {
        let nonce = TraceId::new_random().to_hex();
        let dir = std::env::temp_dir().join(format!("bvl-t10-l1-{nonce}"));
        let store_dir = std::env::temp_dir().join(format!("bvl-t10-l1-st-{nonce}"));
        let prefix = format!("bvl-t10-l1-{nonce}");
        let st: Arc<dyn crate::storage::object_store::ObjectStore> =
            Arc::new(crate::storage::object_store::LocalFsObjectStore::new(&store_dir).unwrap());
        let db = TrajectDb::open(bucket_living_db_cfg(
            &dir,
            st,
            BucketTierMode::ObjectStorePrimary,
            &prefix,
            4,
            false,
        ))
        .unwrap();
        db.set_multi_raft_apply_level(1).unwrap();
        db.note_raft_apply_level(0, 1).unwrap();
        let k_tid = TraceId::new_random();
        let other_tid = TraceId::new_random();
        db.ingest_spans(vec![
            Span {
                trace_id: k_tid,
                span_id: SpanId::new_random(),
                name: "k".into(),
                start_ns: now,
                end_ns: now + 500,
                embedding: Some(v_k.clone()),
                ..Span::default()
            },
            Span {
                trace_id: other_tid,
                span_id: SpanId::new_random(),
                name: "other".into(),
                start_ns: now + 100,
                end_ns: now + 600,
                embedding: Some(v_other.clone()),
                ..Span::default()
            },
        ])
        .unwrap();
        db.flush().unwrap();
        assert!(
            !db.inner
                .read()
                .unwrap()
                .indexes
                .read()
                .unwrap()
                .has_unpersisted_erasure
        );
        {
            let _scope = ApplyLevelScope::enter(1);
            db.purge_trace_spans_for_snapshot_refill(&[other_tid])
                .unwrap();
        }
        assert!(
            db.inner
                .read()
                .unwrap()
                .indexes
                .read()
                .unwrap()
                .has_unpersisted_erasure,
            "level_1: refill on a level-1 shard must set has_unpersisted_erasure=true"
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&store_dir);
    }
}

/// Test 11: Real snapshot refill with a deleted neighbour at levels 2 and 3 on
/// `--object-store-primary`: trace T holds old S and living S2 locally, while the snapshot carries
/// new S and S2 only as deleted. After install, upload (`flush_with_mode(false)`), and opening a
/// copy, S2 is never found by `search_vector_raw`, K is found, and the behavior of S's old vector
/// is observed.
#[test]
fn bucket_index_snapshot_refill_with_deleted_neighbour_hides_s2_and_keeps_k() {
    let now = crate::model::ids::now_unix_nanos();
    let emb_k = [0.0_f32, 1.0, 0.0, 0.0];
    let emb_s_old = [1.0_f32, 0.0, 0.0, 0.0];
    let emb_s_new = [0.0_f32, 0.0, 0.0, 1.0];
    let emb_s2 = [0.0_f32, 0.0, 1.0, 0.0];
    let emb_extra = [0.5_f32, 0.5, 0.5, 0.5];

    for apply_level in [2u32, 3u32] {
        let label = format!("level_{apply_level}");
        let nonce = TraceId::new_random().to_hex();
        let root = std::env::temp_dir().join(format!("bvl-t11-{label}-{nonce}"));
        let leader_db_dir = root.join("leader_db");
        let leader_raft_dir = root.join("leader_raft");
        let follower_db_dir = root.join("follower_db");
        let follower_raft_dir = root.join("follower_raft");
        let follower_store_dir = root.join("follower_store");
        let follower_copy_dir = root.join("follower_copy");
        let follower_store_copy = root.join("follower_store_copy");
        let prefix = format!("bvl-t11-{label}-{nonce}");

        let open_follower_osp = |d: &std::path::Path, s: &std::path::Path| {
            let st: Arc<dyn crate::storage::object_store::ObjectStore> =
                Arc::new(crate::storage::object_store::LocalFsObjectStore::new(s).unwrap());
            Arc::new(
                TrajectDb::open(bucket_living_db_cfg(
                    d,
                    st,
                    BucketTierMode::ObjectStorePrimary,
                    &prefix,
                    4,
                    false,
                ))
                .unwrap(),
            )
        };

        let k_tid = TraceId::new_random();
        let k_sid = SpanId::new_random();
        let t_tid = TraceId::new_random();
        let s_sid = SpanId::new_random();
        let s2_sid = SpanId::new_random();

        let k_body = format!(
            r#"{{"trace_id":"{}","span_id":"{}","user_id":"bob","name":"k","start_ns":{now},"end_ns":{},"_version":1,"embedding":{}}}"#,
            k_tid.to_hex(),
            k_sid.to_hex(),
            now + 500,
            fmt_vec4(&emb_k)
        );
        let s_old_body = format!(
            r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","name":"s_old","output":"old","start_ns":{now},"end_ns":{},"_version":1,"embedding":{}}}"#,
            t_tid.to_hex(),
            s_sid.to_hex(),
            now + 500,
            fmt_vec4(&emb_s_old)
        );
        let s_new_body = format!(
            r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","name":"s_new","output":"new","start_ns":{now},"end_ns":{},"_version":1,"embedding":{}}}"#,
            t_tid.to_hex(),
            s_sid.to_hex(),
            now + 500,
            fmt_vec4(&emb_s_new)
        );
        let s2_live_body = format!(
            r#"{{"trace_id":"{}","span_id":"{}","user_id":"alice","name":"s2_live","start_ns":{now},"end_ns":{},"_version":1,"embedding":{}}}"#,
            t_tid.to_hex(),
            s2_sid.to_hex(),
            now + 500,
            fmt_vec4(&emb_s2)
        );
        let s2_del_body = format!(
            r#"{{"trace_id":"{}","span_id":"{}","is_deleted":true,"start_ns":{now},"end_ns":{},"_version":2}}"#,
            t_tid.to_hex(),
            s2_sid.to_hex(),
            now + 500
        );

        let mut lcfg = DbConfig::new(&leader_db_dir);
        lcfg.vector_dim = 4;
        lcfg.auto_sketch_embeddings = false;
        lcfg.async_secondary_indexing = false;
        let leader_db = Arc::new(TrajectDb::open(lcfg).unwrap());

        {
            let follower_db = open_follower_osp(&follower_db_dir, &follower_store_dir);
            post_span_http_for_bucket_test(&follower_db, "", &k_body, &format!("{label}/flw_k"));
            post_span_http_for_bucket_test(&follower_db, "", &s_old_body, &format!("{label}/flw_s_old"));
            post_span_http_for_bucket_test(&follower_db, "", &s2_live_body, &format!("{label}/flw_s2"));
            follower_db.flush().unwrap();
            assert!(
                follower_db
                    .inner
                    .read()
                    .unwrap()
                    .columnar
                    .segments
                    .iter()
                    .all(|s| s.is_cold_remote()),
                "{label}: follower initial segments must lie only in the bucket"
            );

            crate::cluster::multi_raft::run_snapshot_install_between_dbs_for_test(
                &leader_raft_dir,
                leader_db.clone(),
                &follower_raft_dir,
                follower_db.clone(),
                apply_level,
                &[k_body.clone(), s_new_body.clone(), s2_del_body.clone()],
            )
            .unwrap();

            assert!(
                !follower_db
                    .inner
                    .read()
                    .unwrap()
                    .indexes
                    .read()
                    .unwrap()
                    .has_unpersisted_erasure,
                "{label}: refill must keep has_unpersisted_erasure=false"
            );

            let check_live = |stage: &str| {
                let hits_s2 = follower_db.search_vector_raw(&emb_s2, 5).unwrap();
                assert!(
                    !hits_s2.iter().any(|h| h.trace_id == t_tid && h.span_id == s2_sid),
                    "{label}/{stage}: deleted neighbour S2 must not be found (hits={hits_s2:?})"
                );
                let hits_k = follower_db.search_vector_raw(&emb_k, 5).unwrap();
                assert!(
                    hits_k
                        .iter()
                        .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
                    "{label}/{stage}: bucket span K must be found (hits={hits_k:?})"
                );
                let hits_s_old = follower_db.search_vector_raw(&emb_s_old, 5).unwrap();
                let old_s_matched = hits_s_old
                    .iter()
                    .any(|h| h.trace_id == t_tid && h.span_id == s_sid && h.similarity > 0.99);
                eprintln!(
                    "[test11 {label}/{stage}] old_S_matched={old_s_matched} hits_s_old={hits_s_old:?}"
                );
                assert!(
                    !old_s_matched,
                    "{label}/{stage}: live HNSW must replace old S vector (hits={hits_s_old:?})"
                );
            };
            check_live("after_install");

            follower_db
                .ingest_spans(vec![Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    user_id: "carol".into(),
                    name: "post_install".into(),
                    start_ns: now + 200,
                    end_ns: now + 700,
                    embedding: Some(emb_extra.to_vec()),
                    ..Span::default()
                }])
                .unwrap();
            follower_db.flush_with_mode(false).unwrap();
            assert!(
                follower_db_dir.join("indexes").join("vectors.thnsw").exists(),
                "{label}: flush_with_mode(false) must preserve saved vectors.thnsw"
            );
            check_live("after_upload");

            copy_dir_without_lock(&follower_db_dir, &follower_copy_dir);
            copy_dir_without_lock(&follower_store_dir, &follower_store_copy);
        }

        {
            let reopened = open_follower_osp(&follower_copy_dir, &follower_store_copy);
            let hits_s2 = reopened.search_vector_raw(&emb_s2, 5).unwrap();
            assert!(
                !hits_s2.iter().any(|h| h.trace_id == t_tid && h.span_id == s2_sid),
                "{label}/reopen: deleted neighbour S2 must not be found (hits={hits_s2:?})"
            );
            let hits_k = reopened.search_vector_raw(&emb_k, 5).unwrap();
            assert!(
                hits_k
                    .iter()
                    .any(|h| h.trace_id == k_tid && h.span_id == k_sid && h.similarity > 0.99),
                "{label}/reopen: bucket span K must be found (hits={hits_k:?})"
            );
            let hits_s_old = reopened.search_vector_raw(&emb_s_old, 5).unwrap();
            let old_s_matched = hits_s_old
                .iter()
                .any(|h| h.trace_id == t_tid && h.span_id == s_sid && h.similarity > 0.99);
            eprintln!(
                "[test11 {label}/reopen] old_S_matched={old_s_matched} hits_s_old={hits_s_old:?}"
            );
        }

        drop(leader_db);
        let _ = fs::remove_dir_all(&root);
    }
}

/// Change every byte behind the first `skip` bytes of the files below `dir` that `matches` picks.
fn damage_files(dir: &Path, skip: usize, matches: impl Fn(&Path) -> bool) {
    let mut damaged = 0usize;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() && matches(&path) {
            let mut bytes = fs::read(&path).unwrap();
            for byte in bytes.iter_mut().skip(skip) {
                *byte ^= 0xFF;
                damaged += 1;
            }
            fs::write(&path, &bytes).unwrap();
        }
    }
    assert!(damaged > 0, "expected stored bytes below {}", dir.display());
}

/// Replacing the long values of several unreadable rows releases the database lock in between, so
/// other shard groups do not wait until every value is stored.
#[test]
fn unreadable_values_are_replaced_in_bounded_batches() {
    let dir = std::env::temp_dir().join(format!("replace_batch_{}", TraceId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    let rows: Vec<Span> = (1..=3u64)
        .map(|n| Span {
            output_text: n.to_string().repeat(5 * 1024 * 1024),
            ..span(n, 1, "row")
        })
        .collect();
    db.ingest_spans(rows.clone()).unwrap();
    db.flush().unwrap();
    damage_files(&dir.join("chunks"), 44, |path| path.extension().is_some_and(|e| e == "pak"));
    db.inner.read().unwrap().merkle.clear_solid_block_cache();
    let readable = || -> Vec<bool> {
        rows.iter()
            .map(|sp| db.get_trace_spans_hydrated_by_str(&sp.trace_id.to_hex()).is_ok())
            .collect()
    };
    assert_eq!(readable(), [false; 3]);

    let copies: Vec<&Span> = rows.iter().collect();
    let (entered, resume) = db.maintenance_hook("replace_long_values");
    let outcome = std::thread::scope(|scope| {
        let compare = scope.spawn(|| db.snapshot_rows_to_refill(&copies, 1));
        entered.recv_timeout(Duration::from_secs(30)).unwrap();
        assert!(db.inner.try_write().is_ok(), "the lock must be free between two batches");
        assert_eq!(readable(), [true, true, false]);
        resume.send(()).unwrap();
        compare.join().unwrap().unwrap()
    });
    assert_eq!((outcome.refill.len(), outcome.kept.len()), (3, 0));
    assert_eq!(readable(), [true; 3]);
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

/// With a damaged index of stored values nothing can be stored again under the same address. The
/// row that needs it is kept, and the comparison goes on with the next one.
#[test]
fn an_unreadable_row_is_kept_while_the_value_index_is_damaged() {
    let dir = std::env::temp_dir().join(format!("replace_index_{}", TraceId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    let unreadable = Span { output_text: "a".repeat(5_000), ..span(1, 1, "unreadable") };
    db.ingest_spans(vec![unreadable.clone()]).unwrap();
    db.flush().unwrap();
    db.inner.write().unwrap().merkle.spill_ram_index_to_disk().unwrap();
    db.inner.read().unwrap().merkle.clear_solid_block_cache();
    damage_files(&dir.join("chunks").join("merkle_idx").join("chunks"), 0, |_| true);
    db.ingest_spans(vec![span(2, 1, "local")]).unwrap();

    let differing = span(2, 1, "leader");
    let outcome = db.snapshot_rows_to_refill(&[&unreadable, &differing], 1).unwrap();
    let kept: Vec<TraceId> = outcome.kept.iter().map(|(_, tid)| *tid).collect();
    let refill: Vec<TraceId> = outcome.refill.iter().map(|(_, tid, _)| *tid).collect();
    assert_eq!((kept, refill), (vec![unreadable.trace_id], vec![differing.trace_id]));
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

/// A row that is kept because its messages cannot be stored again does not affect the next one:
/// the values of that row are written while they still replace the damaged record.
#[test]
fn a_row_after_a_kept_one_gets_its_values_back() {
    let dir = std::env::temp_dir().join(format!("replace_after_{}", TraceId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    let message = crate::model::span::ChatMessage::new("user", "q".repeat(5_000));
    let kept = Span { input_messages: vec![message], ..span(1, 1, "kept") };
    db.ingest_spans(vec![kept.clone()]).unwrap();
    db.flush().unwrap();
    db.inner.write().unwrap().merkle.spill_ram_index_to_disk().unwrap();
    let repaired = Span { output_text: "r".repeat(5_000), ..span(2, 1, "repaired") };
    db.ingest_spans(vec![repaired.clone()]).unwrap();
    db.flush().unwrap();
    let chunks = dir.join("chunks");
    damage_files(&chunks, 44, |path| path.extension().is_some_and(|e| e == "pak"));
    damage_files(&chunks.join("merkle_idx").join("chunks"), 0, |_| true);
    db.inner.read().unwrap().merkle.clear_solid_block_cache();
    let read = || db.get_trace_spans_hydrated_by_str(&repaired.trace_id.to_hex());
    assert!(read().is_err());

    let outcome = db.snapshot_rows_to_refill(&[&kept, &repaired], 1).unwrap();
    let kept_traces: Vec<TraceId> = outcome.kept.iter().map(|(_, tid)| *tid).collect();
    let refill: Vec<TraceId> = outcome.refill.iter().map(|(_, tid, _)| *tid).collect();
    assert_eq!((kept_traces, refill), (vec![kept.trace_id], vec![repaired.trace_id]));
    assert_eq!(read().unwrap()[0].output_text, repaired.output_text);
    drop(db);
    let _ = fs::remove_dir_all(dir);
}
