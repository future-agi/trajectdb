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
            if name == ".trajectdb.lock" {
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
        let mut items = Vec::with_capacity(6);
        items.push(IvfVectorItem {
            trace_id: anchor.0,
            span_id: anchor.1,
            tenant_id: String::new(),
            vector: anchor.2.to_vec(),
        });
        for &(tid, sid, emb) in &targets {
            items.push(IvfVectorItem {
                trace_id: tid,
                span_id: sid,
                tenant_id: String::new(),
                vector: emb.to_vec(),
            });
        }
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
