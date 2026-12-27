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
        if name == ".trajectdb.lock" {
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

        let tape = dir.join("dup_no_offload.ttape");
        let cutoff = now.saturating_sub(3_600 * 1_000_000_000);
        db.archive_to_tape(&tape, Some(cutoff), false)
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
            "ARCHIVE TO TAPE without OFFLOAD must record tape_path even for duplicate-ID segment: {rec1:?}"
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
            let (tenant_hits, _) = db
                .search_vector_hnsw_fallback(&v_voice, 5, Some("t_voice"))
                .unwrap();
            assert!(
                tenant_hits
                    .iter()
                    .any(|h| h.trace_id == voice_tid && h.span_id == unstored_sid && h.similarity > 0.99),
                "voice pass {pass}: tenant-filtered vector search must still find voice turn (hits={tenant_hits:?})"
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
