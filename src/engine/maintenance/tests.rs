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

#[test]
fn apply_retention_crash_child() {
    let Some(dir) = std::env::var_os(APPLY_RETENTION_CRASH_DIR_ENV) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let db = TrajectDb::open(archive_crash_config(&dir)).expect("open retention crash child db");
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

    let dir = std::env::temp_dir().join(format!(
        "apply-retention-crash-{point}-{}",
        TraceId::new_random().to_hex()
    ));
    let cfg = archive_crash_config(&dir);
    let now = crate::model::ids::now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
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
                "old",
                &format!("old_{i}"),
            ));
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

    // Reopen must sweep any unlisted segment, replay logged expiry if needed, and keep 5 `keep`
    // spans, 0 `old` spans, and 1 `.tseg` file.
    let reopened = TrajectDb::open(cfg.clone()).unwrap();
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
    fs::remove_dir_all(dir).unwrap();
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

        let expected_tape = tape.to_string_lossy().into_owned();
        let rec1 = db
            .tier_records()
            .unwrap()
            .into_iter()
            .find(|r| r.segment_id == 1)
            .expect("record 1");
        assert_eq!(
            rec1.tape_path.as_deref(),
            Some(expected_tape.as_str()),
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
            rec1.tape_path.as_deref(),
            Some(expected_tape.as_str()),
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
    let mut cfg = archive_crash_config(dir);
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
                "old",
                &format!("old_{i}"),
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
    }

    run_apply_retention_osp_crash_child(&dir, &store_dir, point);

    let reopened = TrajectDb::open(osp_retention_crash_config(&dir, &store_dir))
        .unwrap_or_else(|e| panic!("reopen after crash at {point} failed: {e}"));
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
}

#[test]
fn apply_retention_osp_crash_before_remote_manifest_keeps_five_and_zero() {
    assert_apply_retention_osp_crash_recovery("purge_mounted_before_remote_manifest_commit");
}

#[test]
fn apply_retention_osp_crash_after_remote_manifest_keeps_five_and_zero() {
    assert_apply_retention_osp_crash_recovery("purge_mounted_after_remote_manifest_commit");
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
