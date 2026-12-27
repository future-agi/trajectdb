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

struct CompetingManifestObjectStore {
    inner: Arc<dyn ObjectStore>,
    prefix: String,
    trigger_k2_key: String,
    compacted_k3: crate::storage::compactor::ManifestSegmentEntry,
    injected: AtomicBool,
}

impl ObjectStore for CompetingManifestObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        let manifest_prefix = format!("{}/manifests/v", self.prefix);
        if key.starts_with(&manifest_prefix)
            && key.ends_with(".json")
            && !self.injected.swap(true, Ordering::AcqRel)
        {
            let catalog = crate::storage::compactor::ManifestCatalog::new(
                Arc::clone(&self.inner),
                &self.prefix,
            );
            catalog.replace_segments_cas(
                None,
                std::slice::from_ref(&self.trigger_k2_key),
                std::slice::from_ref(&self.compacted_k3),
                0,
                16,
            )?;
        }
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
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
fn object_store_primary_reopen_applies_deferred_user_and_trace_purges_after_detached_flush_and_gc() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::object_store::LocalFsObjectStore;
    use crate::storage::wal::{SyncMode, WalRecordType, WriteAheadLog};

    let root = std::env::temp_dir().join(format!(
        "reopen-deferred-purge-flushed-gc-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    let ro_dir_1 = root.join("ro1");
    let ro_dir_2 = root.join("ro2");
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
    let trace_x = TraceId((9001u128).to_be_bytes());

    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&faulty_store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "node-purge-flushed-1".to_string();
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;

    let mut spans = Vec::new();
    for i in 1u64..=5 {
        let mut s = make_aged_span(i, &format!("u1_{i}"), base_start + i * 1_000);
        s.user_id = "u1".to_string();
        spans.push(s);
    }
    for i in 1u64..=3 {
        let mut s = make_aged_span(50 + i, &format!("tx_{i}"), base_start + (50 + i) * 1_000);
        s.trace_id = trace_x;
        s.user_id = "u2".to_string();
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

        // Fail cold reads so both user and trace purges log in WAL before failing.
        fail_reads.store(true, Ordering::Release);
        assert!(
            db.delete_user_data("u1").is_err(),
            "delete_user_data must fail when cold reads fail"
        );
        assert!(
            db.purge_trace(&trace_x).is_err(),
            "purge_trace must fail when cold reads fail"
        );
        entry_k
    };

    // Reopen detached, persist deferred_gdpr_purges.ledger, ingest post-purge spans (u3_1 and a
    // post-purge re-ingestion u1_post), and flush() so WAL is pruned past both purge LSNs.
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
        let mut u3_span = make_aged_span(201, "u3_1", base_start + 201_000);
        u3_span.user_id = "u3".to_string();
        let mut u1_post = make_aged_span(202, "u1_post", base_start + 202_000);
        u1_post.user_id = "u1".to_string();
        detached.ingest_spans(vec![u3_span, u1_post]).unwrap();
        detached.flush().unwrap();
        drop(detached);
    }

    // Confirm WAL was pruned past both purge records so deferred_gdpr_purges.ledger is the sole
    // durable record of the pending erasures.
    {
        let (_wal, wal_entries, _) =
            WriteAheadLog::open(data_dir.join("wal"), 64 * 1024 * 1024, SyncMode::Buffered).unwrap();
        assert!(
            !wal_entries.iter().any(|e| matches!(
                e.record_type,
                WalRecordType::GdprPurgeUser | WalRecordType::GdprPurgeTrace
            )),
            "detached flush must have pruned purge records from WAL"
        );
    }

    // Compactor replaces K with K2 (still carrying u1_1..u1_5 and tx_1..tx_3) and GC deletes K.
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
    let pre_reopen_manifest = catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&entry_k.object_key),
            std::slice::from_ref(&entry_k2),
            0,
            16,
        )
        .unwrap();
    raw_store.delete(&entry_k.object_key).unwrap();
    let _ = raw_store.delete(&old_tidx);
    assert!(
        !raw_store.exists(&entry_k.object_key).unwrap(),
        "GC must have removed retired K"
    );

    let ledger_path = data_dir.join("segments").join("deferred_gdpr_purges.ledger");
    let expected_all = vec![
        ("u1".to_string(), "u1_post".to_string()),
        ("u2".to_string(), "u2_1".to_string()),
        ("u2".to_string(), "u2_2".to_string()),
        ("u2".to_string(), "u2_3".to_string()),
        ("u2".to_string(), "u2_4".to_string()),
        ("u2".to_string(), "u2_5".to_string()),
        ("u3".to_string(), "u3_1".to_string()),
    ];
    let query_rows = |db: &TrajectDb| -> Vec<(String, String)> {
        db.query("SELECT user_id, name FROM spans ORDER BY name")
            .unwrap()
            .rows
            .iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_string(),
                    r[1].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };

    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert_eq!(query_rows(&db), expected_all);
        assert!(
            !ledger_path.exists(),
            "deferred_gdpr_purges.ledger must be removed after durable CAS manifest update"
        );
        let post_reopen_manifest = catalog.load_latest().unwrap().unwrap();
        assert!(
            post_reopen_manifest.epoch > pre_reopen_manifest.epoch,
            "remote manifest epoch must advance after purging K2"
        );
        let post_keys: Vec<String> = post_reopen_manifest
            .all_segments(raw_store.as_ref())
            .unwrap()
            .into_iter()
            .map(|s| s.object_key)
            .collect();
        assert!(
            !post_keys.contains(&entry_k2.object_key),
            "superseded unpurged K2 must be retired from primary manifest"
        );

        // Fresh read-only reader BEFORE flush sees 0 erased rows and all u2_1..u2_5.
        {
            let mut ro_cfg = DbConfig::new(&ro_dir_1);
            ro_cfg.cold_store = Some(Arc::clone(&raw_store));
            ro_cfg.object_store_primary = true;
            ro_cfg.object_store_prefix = prefix.to_string();
            ro_cfg.read_only = true;
            ro_cfg.auto_sketch_embeddings = false;
            ro_cfg.auto_tenant_compaction.enabled = false;
            let reader = TrajectDb::open(ro_cfg).unwrap();
            assert_eq!(
                query_rows(&reader),
                vec![
                    ("u2".to_string(), "u2_1".to_string()),
                    ("u2".to_string(), "u2_2".to_string()),
                    ("u2".to_string(), "u2_3".to_string()),
                    ("u2".to_string(), "u2_4".to_string()),
                    ("u2".to_string(), "u2_5".to_string()),
                ]
            );
        }

        // Flush local post-purge segment so a fresh read-only reader sees u2 + u3 + u1_post and
        // 0 erased u1_1..u1_5 / tx_1..tx_3 rows.
        db.flush().unwrap();
        {
            let mut ro_cfg = DbConfig::new(&ro_dir_2);
            ro_cfg.cold_store = Some(Arc::clone(&raw_store));
            ro_cfg.object_store_primary = true;
            ro_cfg.object_store_prefix = prefix.to_string();
            ro_cfg.read_only = true;
            ro_cfg.auto_sketch_embeddings = false;
            ro_cfg.auto_tenant_compaction.enabled = false;
            let reader = TrajectDb::open(ro_cfg).unwrap();
            assert_eq!(query_rows(&reader), expected_all);
        }
    }

    // Second restart stays clean.
    {
        let db = TrajectDb::open(cfg).unwrap();
        assert!(!ledger_path.exists());
        assert_eq!(query_rows(&db), expected_all);
    }

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn object_store_primary_deferred_purge_fails_closed_on_read_only_and_write_errors() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "reopen-deferred-purge-fail-closed-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let fail_reads = Arc::new(AtomicBool::new(false));
    let fail_writes = Arc::new(AtomicBool::new(false));
    let faulty_store: Arc<dyn ObjectStore> = Arc::new(ToggleFaultObjectStore {
        inner: Arc::clone(&raw_store),
        fail_reads: Arc::clone(&fail_reads),
        fail_writes: Arc::clone(&fail_writes),
    });
    let prefix = "p";
    let base_start = now_unix_nanos().saturating_sub(3600 * 1_000_000_000);

    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&faulty_store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "node-purge-fc-1".to_string();
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;

    let entry_k = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let mut s1 = make_aged_span(1, "u1_1", base_start + 1_000);
        s1.user_id = "u1".to_string();
        let mut s2 = make_aged_span(2, "u2_1", base_start + 2_000);
        s2.user_id = "u2".to_string();
        db.ingest_spans(vec![s1, s2]).unwrap();
        db.flush().unwrap();

        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(raw_store.as_ref())
            .unwrap();
        fail_reads.store(true, Ordering::Release);
        assert!(db.delete_user_data("u1").is_err());
        segs[0].clone()
    };

    // Detached open + post-purge flush so ledger is sole record of the deferred purge.
    {
        let mut detached_cfg = DbConfig::new(&data_dir);
        detached_cfg.auto_sketch_embeddings = false;
        detached_cfg.auto_tenant_compaction.enabled = false;
        let detached = TrajectDb::open(detached_cfg).unwrap();
        let mut s3 = make_aged_span(3, "u3_1", base_start + 3_000);
        s3.user_id = "u3".to_string();
        detached.ingest_spans(vec![s3]).unwrap();
        detached.flush().unwrap();
    }

    fail_reads.store(false, Ordering::Release);
    let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
    let mut entry_k2 = entry_k.clone();
    entry_k2.object_key = format!("{prefix}/segments/superseded_k2.tseg");
    raw_store
        .put(&entry_k2.object_key, &raw_store.get(&entry_k.object_key).unwrap())
        .unwrap();
    let pre_manifest = catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&entry_k.object_key),
            std::slice::from_ref(&entry_k2),
            0,
            16,
        )
        .unwrap();
    raw_store.delete(&entry_k.object_key).unwrap();

    let ledger_path = data_dir.join("segments").join("deferred_gdpr_purges.ledger");
    assert!(ledger_path.exists());

    // 1a. Remote read-only open uses an ephemeral scratch root and never mutates the remote
    // manifest or removes the local deferred ledger.
    {
        let mut ro_cfg = cfg.clone();
        ro_cfg.read_only = true;
        let _ro = TrajectDb::open(ro_cfg).unwrap();
        assert!(ledger_path.exists());
        assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, pre_manifest.epoch);
    }

    // 1b. Local read-only handle on data_dir refuses attaching/mounting while deferred ledger is
    // pending without mutating the remote manifest or losing the ledger.
    {
        let mut ro_local_cfg = DbConfig::new(&data_dir);
        ro_local_cfg.read_only = true;
        ro_local_cfg.auto_sketch_embeddings = false;
        ro_local_cfg.auto_tenant_compaction.enabled = false;
        let ro_local = TrajectDb::open(ro_local_cfg).unwrap();
        assert!(
            ro_local.attach_cold_object_store(Arc::clone(&raw_store)).is_err(),
            "read-only attach with pending deferred ledger must fail closed"
        );
        drop(ro_local);

        let mut ro_col = ColumnarStore::open_with_lazy_catalog_mode(
            data_dir.join("segments"),
            None,
            64,
            64,
            true,
            true,
        )
        .unwrap();
        assert!(
            ro_col
                .mount_object_store_manifest(Arc::clone(&raw_store), prefix)
                .is_err(),
            "read-only manifest mount with pending deferred ledger must fail closed"
        );
        assert!(ledger_path.exists());
        assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, pre_manifest.epoch);
    }

    // 2. Write failure during primary reopen fails closed and keeps ledger intact.
    fail_writes.store(true, Ordering::Release);
    assert!(
        TrajectDb::open(cfg.clone()).is_err(),
        "primary reopen must fail closed when remote purge writes fail"
    );
    assert!(ledger_path.exists());
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, pre_manifest.epoch);

    // 3. Recovery once writes succeed purges K2 and clears ledger.
    fail_writes.store(false, Ordering::Release);
    let db = TrajectDb::open(cfg).unwrap();
    assert!(!ledger_path.exists());
    let rows: Vec<String> = db
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(rows, vec!["u2_1".to_string(), "u3_1".to_string()]);
    drop(db);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn object_store_primary_deferred_purge_retries_on_concurrent_manifest_compaction() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "reopen-deferred-purge-cas-race-{}",
        TraceId::new_random().to_hex()
    ));
    let data_dir = root.join("data");
    let store_dir = root.join("store");
    let ro_dir = root.join("ro");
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
    cfg.node_id = "node-purge-cas-1".to_string();
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;

    let entry_k = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let mut s1 = make_aged_span(1, "u1_1", base_start + 1_000);
        s1.user_id = "u1".to_string();
        let mut s2 = make_aged_span(2, "u2_1", base_start + 2_000);
        s2.user_id = "u2".to_string();
        db.ingest_spans(vec![s1, s2]).unwrap();
        db.flush().unwrap();

        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(raw_store.as_ref())
            .unwrap();
        fail_reads.store(true, Ordering::Release);
        assert!(db.delete_user_data("u1").is_err());
        segs[0].clone()
    };

    {
        let mut detached_cfg = DbConfig::new(&data_dir);
        detached_cfg.auto_sketch_embeddings = false;
        detached_cfg.auto_tenant_compaction.enabled = false;
        let detached = TrajectDb::open(detached_cfg).unwrap();
        let mut s3 = make_aged_span(3, "u3_1", base_start + 3_000);
        s3.user_id = "u3".to_string();
        detached.ingest_spans(vec![s3]).unwrap();
        detached.flush().unwrap();
    }

    fail_reads.store(false, Ordering::Release);
    let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
    let raw_k = raw_store.get(&entry_k.object_key).unwrap();
    let mut entry_k2 = entry_k.clone();
    entry_k2.object_key = format!("{prefix}/segments/superseded_k2.tseg");
    raw_store.put(&entry_k2.object_key, &raw_k).unwrap();
    let mut entry_k3 = entry_k.clone();
    entry_k3.object_key = format!("{prefix}/segments/compacted_k3.tseg");
    raw_store.put(&entry_k3.object_key, &raw_k).unwrap();
    let pre_manifest = catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&entry_k.object_key),
            std::slice::from_ref(&entry_k2),
            0,
            16,
        )
        .unwrap();
    raw_store.delete(&entry_k.object_key).unwrap();

    // Inject a competing compaction K2 -> K3 right before the first manifest CAS commit.
    let racing_store: Arc<dyn ObjectStore> = Arc::new(CompetingManifestObjectStore {
        inner: Arc::clone(&raw_store),
        prefix: prefix.to_string(),
        trigger_k2_key: entry_k2.object_key.clone(),
        compacted_k3: entry_k3.clone(),
        injected: AtomicBool::new(false),
    });
    let mut race_cfg = cfg.clone();
    race_cfg.cold_store = Some(racing_store);

    let db = TrajectDb::open(race_cfg).unwrap();
    let ledger_path = data_dir.join("segments").join("deferred_gdpr_purges.ledger");
    assert!(!ledger_path.exists());
    let final_manifest = catalog.load_latest().unwrap().unwrap();
    assert_eq!(
        final_manifest.epoch,
        pre_manifest.epoch + 2,
        "competing compaction (epoch+1) plus retry purge commit (epoch+2) must both advance epoch"
    );
    let final_segs = final_manifest.all_segments(raw_store.as_ref()).unwrap();
    assert_eq!(
        final_segs.len(),
        1,
        "retry must replace K3 cleanly without duplicating segments"
    );
    assert_ne!(final_segs[0].object_key, entry_k2.object_key);
    assert_ne!(final_segs[0].object_key, entry_k3.object_key);

    let rows: Vec<String> = db
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(rows, vec!["u2_1".to_string(), "u3_1".to_string()]);

    let mut ro_cfg = DbConfig::new(&ro_dir);
    ro_cfg.cold_store = Some(Arc::clone(&raw_store));
    ro_cfg.object_store_primary = true;
    ro_cfg.object_store_prefix = prefix.to_string();
    ro_cfg.read_only = true;
    ro_cfg.auto_sketch_embeddings = false;
    ro_cfg.auto_tenant_compaction.enabled = false;
    let reader = TrajectDb::open(ro_cfg).unwrap();
    let ro_rows: Vec<String> = reader
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ro_rows, vec!["u2_1".to_string()]);

    drop(reader);
    drop(db);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn object_store_primary_reopen_preserves_deferred_ledger_when_local_pending_cold_empty() {
    use crate::storage::compactor::ManifestCatalog;
    use crate::storage::object_store::LocalFsObjectStore;

    let root = std::env::temp_dir().join(format!(
        "reopen-deferred-purge-empty-pending-{}",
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
    cfg.node_id = "node-purge-empty-pending-1".to_string();
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;

    let entry_k = {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let mut s1 = make_aged_span(1, "u1_1", base_start + 1_000);
        s1.user_id = "u1".to_string();
        let mut s2 = make_aged_span(2, "u2_1", base_start + 2_000);
        s2.user_id = "u2".to_string();
        db.ingest_spans(vec![s1, s2]).unwrap();
        db.flush().unwrap();

        let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(raw_store.as_ref())
            .unwrap();
        fail_reads.store(true, Ordering::Release);
        assert!(db.delete_user_data("u1").is_err());
        segs[0].clone()
    };

    // Persist deferred ledger and prune WAL via detached flush.
    {
        let mut detached_cfg = DbConfig::new(&data_dir);
        detached_cfg.auto_sketch_embeddings = false;
        detached_cfg.auto_tenant_compaction.enabled = false;
        let detached = TrajectDb::open(detached_cfg).unwrap();
        let mut s3 = make_aged_span(3, "u3_1", base_start + 3_000);
        s3.user_id = "u3".to_string();
        detached.ingest_spans(vec![s3]).unwrap();
        detached.flush().unwrap();
    }

    // Model a crash after local MANIFEST cleared `pending_cold` (leaving only local hot segments)
    // while `deferred_gdpr_purges.ledger` is still pending and remote K2 still holds u1_1.
    let manifest_path = data_dir.join("segments").join("MANIFEST");
    let raw_manifest = fs::read_to_string(&manifest_path).unwrap();
    let stripped_body: String = raw_manifest
        .lines()
        .filter(|l| !l.starts_with("cold_seg=") && !l.starts_with("checksum"))
        .map(|l| format!("{l}\n"))
        .collect();
    let rewritten = crate::storage::columnar_seg::append_manifest_checksum(&stripped_body);
    fs::write(&manifest_path, rewritten).unwrap();

    fail_reads.store(false, Ordering::Release);
    let catalog = ManifestCatalog::new(Arc::clone(&raw_store), prefix);
    let mut entry_k2 = entry_k.clone();
    entry_k2.object_key = format!("{prefix}/segments/superseded_k2.tseg");
    raw_store
        .put(&entry_k2.object_key, &raw_store.get(&entry_k.object_key).unwrap())
        .unwrap();
    catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&entry_k.object_key),
            std::slice::from_ref(&entry_k2),
            0,
            16,
        )
        .unwrap();
    raw_store.delete(&entry_k.object_key).unwrap();

    let db = TrajectDb::open(cfg).unwrap();
    let rows: Vec<String> = db
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(rows, vec!["u2_1".to_string(), "u3_1".to_string()]);
    assert!(!data_dir
        .join("segments")
        .join("deferred_gdpr_purges.ledger")
        .exists());
    drop(db);
    fs::remove_dir_all(root).unwrap();
}
