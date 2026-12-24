//! E2E regression tests for Merkle payload chunk reclamation of superseded LWW
//! span versions, PITR and lagging WAL-pull follower safety, legacy/ACL upload
//! preservation, shared/deduped chunk survival, and non-increasing `chunks/`
//! size across `PURGE TRACE` + `VACUUM`.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{Rng64, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span};
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::{DbConfig, Result, TrajectDb};

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!("{tag}_{}", SpanId::new_random())))
    }

    fn config(&self) -> DbConfig {
        let mut cfg = DbConfig::new(&self.0);
        cfg.auto_sketch_embeddings = false;
        cfg
    }

    fn fast_config(&self) -> DbConfig {
        let mut cfg = self.config();
        cfg.disable_inmem_secondary_indexes = true;
        cfg
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Simulate WAL archive retention rollover without mutating process-global env vars:
/// drop older archived `wal_*.log` segments (keeping only the latest archived segment)
/// and clear any stale `pitr_base/` snapshot so superseded payloads outside the active
/// retention window become reclaimable on the next `VACUUM`.
fn roll_over_wal_archive(data_dir: &Path) -> Result<()> {
    let archive = data_dir.join("wal_archive");
    if archive.is_dir() {
        let mut logs: Vec<PathBuf> = fs::read_dir(&archive)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("wal_") && n.ends_with(".log"))
            })
            .collect();
        logs.sort();
        if logs.len() > 1 {
            for old in &logs[..logs.len() - 1] {
                fs::remove_file(old)?;
            }
        }
    }
    let pitr_base = data_dir.join("pitr_base");
    if pitr_base.is_dir() {
        fs::remove_dir_all(&pitr_base)?;
    }
    Ok(())
}

fn pseudo_payload(seed: u64, words: usize) -> String {
    let mut rng = Rng64::from_seed(seed);
    let mut out = String::with_capacity(words * 17);
    for _ in 0..words {
        let v = rng.next_u64();
        out.push_str(&format!("{v:016x} "));
    }
    out
}

fn make_lww_span(
    trace_id: TraceId,
    span_id: SpanId,
    idx: usize,
    round: u64,
    output_words: usize,
    msg_words: usize,
) -> Span {
    let seed = (round.wrapping_mul(1_000_003)) ^ (idx as u64).wrapping_mul(2_654_435_761);
    let mut attrs = BTreeMap::new();
    attrs.insert("_version".into(), JsonValue::Int(round as i64));
    attrs.insert("round".into(), JsonValue::Int(round as i64));
    Span {
        trace_id,
        span_id,
        user_id: format!("user_{}", idx % 16),
        name: format!("op_{idx}_v{round}"),
        input_messages: vec![ChatMessage::new(
            "user",
            format!("usr-{idx}-r{round}-{}", pseudo_payload(seed ^ 1, msg_words)),
        )],
        output_text: format!("out-{idx}-r{round}-{}", pseudo_payload(seed ^ 2, output_words)),
        attributes: attrs,
        start_ns: 1_700_000_000_000_000_000 + round * 1_000_000 + idx as u64,
        end_ns: 1_700_000_000_000_000_500 + round * 1_000_000 + idx as u64,
        ..Span::default()
    }
}

fn sibling_lww_journal_bytes(data_dir: &Path) -> u64 {
    let mut total = 0u64;
    for name in [
        "lww_reclaim.pending",
        "lww_reclaim.owners",
        "lww_reclaim.owners.migrated",
        "lww_reclaim.repacked",
        "lww_reclaim.epoch",
        "lww_reclaim.seal",
        "lww_reclaim.erased",
        "lww_reclaim.dropped",
        "legacy_uploads.refs",
        "legacy_uploads.migrated",
    ] {
        if let Ok(meta) = fs::metadata(data_dir.join(name)) {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

#[test]
fn lww_100_rounds_2000_keys_reclaims_after_wal_rollover_and_purge_never_grows() -> Result<()> {
    // Re-exec this test in a child process with the documented `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS=1`
    // knob so parallel tests never race on process-global env vars and NO archive/pitr_base files
    // are deleted manually. Use `module_path!()` so `--exact` matches inside `suite_storage`.
    if std::env::var("TRAJECTDB_LWW_CHILD_RUN").ok().as_deref() != Some("1") {
        let exact = match module_path!().split_once("::") {
            Some((_, module)) => format!(
                "{module}::lww_100_rounds_2000_keys_reclaims_after_wal_rollover_and_purge_never_grows"
            ),
            None => {
                "lww_100_rounds_2000_keys_reclaims_after_wal_rollover_and_purge_never_grows"
                    .to_string()
            }
        };
        let exe = std::env::current_exe()?;
        let out = std::process::Command::new(exe)
            .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
            .env("TRAJECTDB_LWW_CHILD_RUN", "1")
            .env("TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS", "1")
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success()
                && stdout.contains("1 passed")
                && stdout.contains("LWW_100X2000_CHILD_VERIFIED_OK"),
            "child test must actually execute and pass (filter={exact}): status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            out.status
        );
        return Ok(());
    }

    let f = Fixture::new("merkle_lww_100x2000");
    let chunks_dir = f.0.join("chunks");
    let db = TrajectDb::open(f.fast_config())?;

    const KEYS: usize = 2_000;
    const ROUNDS: u64 = 100;
    const OUT_WORDS: usize = 12;
    const MSG_WORDS: usize = 6;
    let keys: Vec<(TraceId, SpanId)> = (0..KEYS)
        .map(|_| (TraceId::new_random(), SpanId::new_random()))
        .collect();

    // Standalone blob pinned independently must remain readable across every vacuum.
    let standalone_bytes = b"unaffected standalone payload across 100x2000 lww vacuum and purge";
    let standalone_hash = db.intern_multimodal_blob(standalone_bytes)?;

    // Round 1 establishes the single-round live chunks/ baseline.
    let round1: Vec<Span> = keys
        .iter()
        .enumerate()
        .map(|(i, &(tid, sid))| make_lww_span(tid, sid, i, 1, OUT_WORDS, MSG_WORDS))
        .collect();
    db.ingest_spans(round1)?;
    db.flush()?;
    let baseline_bytes = dir_size_bytes(&chunks_dir);
    assert!(baseline_bytes > 0, "round 1 must write merkle payload chunks");

    // Rounds 2..=100 supersede all 2,000 fixed keys repeatedly (200,000 total span writes).
    for round in 2..=ROUNDS {
        let batch: Vec<Span> = keys
            .iter()
            .enumerate()
            .map(|(i, &(tid, sid))| make_lww_span(tid, sid, i, round, OUT_WORDS, MSG_WORDS))
            .collect();
        db.ingest_spans(batch)?;
        db.flush()?;
    }

    let pre_reclaim_bytes = dir_size_bytes(&chunks_dir);
    assert!(
        pre_reclaim_bytes > baseline_bytes * 20,
        "expected uncompacted chunks/ ({pre_reclaim_bytes}) to grow across {ROUNDS} rounds vs baseline ({baseline_bytes})"
    );

    // OPTIMIZE TABLE spans resolves all 100 LWW rounds down to the 2,000 winning spans.
    // One follow-up flush with `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS=1` naturally rotates
    // `wal_archive/` and refreshes `pitr_base/` with the post-OPTIMIZE segments — zero manual
    // file deletions!
    db.query("OPTIMIZE TABLE spans")?;
    let keepalive_tid = TraceId::new_random();
    db.ingest_spans(vec![Span {
        trace_id: keepalive_tid,
        span_id: SpanId::new_random(),
        name: "keepalive_rotate".into(),
        output_text: "rotate pitr_base after optimize".into(),
        start_ns: 1_700_000_000_999_000_000,
        end_ns: 1_700_000_000_999_000_500,
        ..Span::default()
    }])?;
    db.flush()?;

    let vac = db.vacuum()?;
    assert_eq!(
        vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );

    let post_reclaim_bytes = dir_size_bytes(&chunks_dir);
    let sibling_bytes = sibling_lww_journal_bytes(&f.0);
    assert!(
        !f.0.join("lww_reclaim.dropped").exists(),
        "unbounded lww_reclaim.dropped file must not exist"
    );
    assert!(
        sibling_bytes <= 1024,
        "sibling LWW journals must remain O(1) bounded after 100x2000 VACUUM, got {sibling_bytes} B"
    );
    assert!(
        post_reclaim_bytes.saturating_add(sibling_bytes)
            <= baseline_bytes.saturating_mul(3).saturating_add(64 * 1024),
        "chunks/ + sibling LWW journals after 100x2000 OPTIMIZE + VACUUM ({post_reclaim_bytes} + {sibling_bytes} B) must stay bounded near one round's live payload ({baseline_bytes} B)"
    );
    assert!(
        post_reclaim_bytes.saturating_mul(10) < pre_reclaim_bytes,
        "chunks/ must shrink dramatically after reclaiming 99 superseded rounds: pre={pre_reclaim_bytes}, post={post_reclaim_bytes}"
    );

    // Second immediate VACUUM with no further rewrites or purges must be a no-op.
    let vac_noop = db.vacuum()?;
    assert_eq!(
        vac_noop.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("not_needed")
    );

    let verify_sample = |db: &TrajectDb, start_idx: usize| -> Result<()> {
        assert_eq!(db.read_multimodal_blob(standalone_hash)?, standalone_bytes);
        let cnt = db.query("SELECT count(*) FROM spans")?;
        assert_eq!(
            cnt.rows[0][0],
            JsonValue::Int((KEYS - start_idx + 1) as i64)
        );
        // Verify boundaries and dense stride across all live keys.
        for i in (start_idx..KEYS).step_by(23).chain([start_idx, KEYS - 1]) {
            let (tid, sid) = keys[i];
            let expected = make_lww_span(tid, sid, i, ROUNDS, OUT_WORDS, MSG_WORDS);
            let spans = db.get_trace_spans_hydrated(&tid)?;
            assert_eq!(spans.len(), 1, "trace {i} must have exactly 1 live span");
            assert_eq!(spans[0].span_id, sid);
            assert_eq!(spans[0].name, expected.name);
            assert_eq!(spans[0].output_text, expected.output_text);
            assert_eq!(spans[0].input_messages.len(), 1);
            assert_eq!(
                spans[0].input_messages[0].content,
                expected.input_messages[0].content
            );
        }
        Ok(())
    };
    verify_sample(&db, 0)?;

    // PURGE TRACE + VACUUM must NEVER increase chunks/ size!
    const PURGE_COUNT: usize = 20;
    for &(tid, _) in keys.iter().take(PURGE_COUNT) {
        db.query(&format!("PURGE TRACE '{}'", tid.to_hex()))?;
    }
    let purge_vac = db.vacuum()?;
    assert_eq!(
        purge_vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let post_purge_bytes = dir_size_bytes(&chunks_dir);
    assert!(
        post_purge_bytes <= post_reclaim_bytes,
        "PURGE TRACE + VACUUM must NOT increase chunks/ size: before={post_reclaim_bytes}, after={post_purge_bytes}"
    );

    for &(tid, _) in keys.iter().take(PURGE_COUNT) {
        assert!(db.get_trace_spans_hydrated(&tid)?.is_empty());
    }
    verify_sample(&db, PURGE_COUNT)?;

    // Reopen and verify persistence and storage integrity.
    drop(db);
    let db = TrajectDb::open(f.fast_config())?;
    for &(tid, _) in keys.iter().take(PURGE_COUNT) {
        assert!(db.get_trace_spans_hydrated(&tid)?.is_empty());
    }
    verify_sample(&db, PURGE_COUNT)?;
    let report = db.verify_integrity()?;
    assert!(
        report.is_healthy(),
        "integrity check failed after reopen: {report:?}"
    );
    println!("LWW_100X2000_CHILD_VERIFIED_OK");
    Ok(())
}

#[test]
fn pitr_before_lww_rewrite_succeeds_after_routine_vacuum() -> Result<()> {
    let f = Fixture::new("merkle_lww_pitr");
    let src_dir = f.0.join("src");
    let restored_dir = f.0.join("restored");
    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg)?;

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let v1 = make_lww_span(tid, sid, 7, 1, 24, 12);
    let v2 = make_lww_span(tid, sid, 7, 2, 24, 12);

    db.ingest_spans_lww(vec![v1.clone()])?;
    db.flush()?;
    let lsn_v1 = db.wal_last_lsn();

    // Rewrite to v2, compact, and run routine VACUUM while wal_archive still holds v1.
    db.ingest_spans_lww(vec![v2.clone()])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;
    db.vacuum()?;

    // Live DB must show v2.
    let live_spans = db.get_trace_spans_hydrated(&tid)?;
    assert_eq!(live_spans.len(), 1);
    assert_eq!(live_spans[0].output_text, v2.output_text);

    // PITR to before the rewrite MUST succeed and hydrate the exact v1 payload!
    TrajectDb::restore_pitr(&src_dir, &restored_dir, lsn_v1)?;
    let mut rcfg = DbConfig::new(&restored_dir);
    rcfg.auto_sketch_embeddings = false;
    let restored = TrajectDb::open(rcfg)?;
    let pitr_spans = restored.get_trace_spans_hydrated(&tid)?;
    assert_eq!(pitr_spans.len(), 1);
    assert_eq!(pitr_spans[0].output_text, v1.output_text);
    assert_eq!(
        pitr_spans[0].input_messages[0].content,
        v1.input_messages[0].content
    );
    drop(restored);

    // Once WAL archive retention rolls past v1, the next VACUUM reclaims v1's superseded chunks.
    roll_over_wal_archive(&src_dir)?;
    let vac_after = db.vacuum()?;
    assert_eq!(
        vac_after.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let live_after = db.get_trace_spans_hydrated(&tid)?;
    assert_eq!(live_after.len(), 1);
    assert_eq!(live_after[0].output_text, v2.output_text);
    Ok(())
}

#[test]
fn lagging_wal_pull_follower_catches_up_across_lww_rewrite_and_vacuum() -> Result<()> {
    let f = Fixture::new("merkle_lww_follower");
    let leader_dir = f.0.join("leader");
    let follower_dir = f.0.join("follower");
    let follower2_dir = f.0.join("follower2");

    let mut lcfg = DbConfig::new(&leader_dir);
    lcfg.auto_sketch_embeddings = false;
    let leader = TrajectDb::open(lcfg)?;

    let tid_a = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();

    let a_v1 = make_lww_span(tid_a, sid_a, 1, 1, 24, 12);
    let a_v2 = make_lww_span(tid_a, sid_a, 1, 2, 24, 12);
    let b_span = make_lww_span(tid_b, sid_b, 2, 1, 24, 12);

    leader.ingest_spans_lww(vec![a_v1, b_span.clone()])?;
    leader.flush()?;
    leader.ingest_spans_lww(vec![a_v2.clone()])?;
    leader.flush()?;
    leader.query("OPTIMIZE TABLE spans")?;
    let vac_retained = leader.vacuum()?;
    assert_eq!(
        vac_retained.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("not_needed"),
        "while wal_archive retains a_v1, routine VACUUM must keep a_v1 pinned for lagging WAL pulls"
    );

    // Lagging follower pulls full WAL history from LSN 0 across the LWW rewrite + VACUUM.
    let entries = leader.wal_entries_since(0, 5000)?;
    assert!(!entries.is_empty());

    let mut fcfg = DbConfig::new(&follower_dir);
    fcfg.auto_sketch_embeddings = false;
    let follower = TrajectDb::open(fcfg)?;
    follower.apply_replicated_wal_entries(entries)?;
    let got_a = follower.get_trace_spans_hydrated(&tid_a)?;
    assert_eq!(got_a.len(), 1);
    assert_eq!(got_a[0].output_text, a_v2.output_text);
    let got_b = follower.get_trace_spans_hydrated(&tid_b)?;
    assert_eq!(got_b.len(), 1);
    assert_eq!(got_b[0].output_text, b_span.output_text);

    // Now roll WAL archive past a_v1 so leader performs a REAL LWW drop (`reclaimed_local`),
    // ingest a follow-up span `c_span`, and verify the caught-up follower pulls & applies the
    // WAL delta across the real drop cleanly.
    let lsn_before_drop = leader.wal_last_lsn();
    roll_over_wal_archive(&leader_dir)?;
    let vac_dropped = leader.vacuum()?;
    assert_eq!(
        vac_dropped.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let tid_c = TraceId::new_random();
    let c_span = make_lww_span(tid_c, SpanId::new_random(), 3, 1, 24, 12);
    leader.ingest_spans_lww(vec![c_span.clone()])?;
    leader.flush()?;
    let delta_entries = leader.wal_entries_since(lsn_before_drop, 5000)?;
    assert!(!delta_entries.is_empty());
    follower.apply_replicated_wal_entries(delta_entries)?;
    assert_eq!(
        follower.get_trace_spans_hydrated(&tid_a)?[0].output_text,
        a_v2.output_text
    );
    assert_eq!(
        follower.get_trace_spans_hydrated(&tid_c)?[0].output_text,
        c_span.output_text
    );

    // Explicit GDPR PURGE TRACE + VACUUM must still sweep & redact erased trace B on WAL pull!
    leader.query(&format!("PURGE TRACE '{}'", tid_b.to_hex()))?;
    let purge_vac = leader.vacuum()?;
    assert_eq!(
        purge_vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let post_purge_entries = leader.wal_entries_since(0, 5000)?;
    for entry in &post_purge_entries {
        assert!(
            !String::from_utf8_lossy(&entry.payload).contains(&b_span.output_text),
            "GDPR-purged payload must not be leaked in WAL pull after PURGE TRACE + VACUUM"
        );
    }
    let mut f2cfg = DbConfig::new(&follower2_dir);
    f2cfg.auto_sketch_embeddings = false;
    let follower2 = TrajectDb::open(f2cfg)?;
    follower2.apply_replicated_wal_entries(post_purge_entries)?;
    assert_eq!(
        follower2.get_trace_spans_hydrated(&tid_a)?[0].output_text,
        a_v2.output_text
    );
    assert!(follower2.get_trace_spans_hydrated(&tid_b)?.is_empty());
    Ok(())
}

#[test]
fn legacy_unpinned_and_media_acl_uploads_survive_routine_vacuum() -> Result<()> {
    let f = Fixture::new("merkle_lww_legacy_acl");
    let chunks_dir = f.0.join("chunks");

    // Pre-seed an older store's independent uploads with NO standalone.refs, NO span, NO ACL:
    //  - `legacy_bytes`: unreferenced legacy upload
    //  - `legacy_dedup_bytes`: unpinned legacy upload (no ACL!) whose exact bytes will later
    //    be deduplicated against a span output that gets LWW-rewritten and vacuumed
    //  - `acl_bytes`: upload protected by `media_acl` whose exact bytes also deduplicate
    //    against a rewritten span output
    let legacy_bytes = b"pre-registry independent legacy upload without standalone pin or acl";
    let legacy_dedup_bytes =
        b"pre-registry legacy upload sharing exact domain-0 bytes with a superseded span";
    let acl_bytes = b"media-acl protected upload that also matches a rewritten span output";
    let (legacy_hash, legacy_dedup_hash, acl_hash) = {
        let mut raw_store = MerkleDagStore::open(&chunks_dir)?;
        let h1 = raw_store.intern_blob(legacy_bytes)?;
        let h2 = raw_store.intern_blob(legacy_dedup_bytes)?;
        let h3 = raw_store.intern_blob(acl_bytes)?;
        raw_store.flush_local_batch(true)?;
        (h1, h2, h3)
    };
    assert!(!chunks_dir.join("standalone.refs").exists());

    let db = TrajectDb::open(f.config())?;
    db.media_acl().grant_owner(&acl_hash.to_hex(), "tenant_a")?;

    // Ingest two spans whose outputs deduplicate with `acl_bytes` and `legacy_dedup_bytes`
    // (plus unshared input messages), then rewrite both so their v1 hashes are queued.
    let tid1 = TraceId::new_random();
    let sid1 = SpanId::new_random();
    let tid2 = TraceId::new_random();
    let sid2 = SpanId::new_random();
    let mut v1_acl = make_lww_span(tid1, sid1, 42, 1, 16, 16);
    v1_acl.output_text = String::from_utf8(acl_bytes.to_vec()).unwrap();
    let mut v1_legacy = make_lww_span(tid2, sid2, 43, 1, 16, 16);
    v1_legacy.output_text = String::from_utf8(legacy_dedup_bytes.to_vec()).unwrap();

    let v2_acl = make_lww_span(tid1, sid1, 42, 2, 16, 16);
    let v2_legacy = make_lww_span(tid2, sid2, 43, 2, 16, 16);

    db.ingest_spans_lww(vec![v1_acl, v1_legacy])?;
    let v1_unshared_head = db.get_trace_spans(&tid1)?[0].context_dag_head.unwrap();
    db.flush()?;
    db.ingest_spans_lww(vec![v2_acl.clone(), v2_legacy.clone()])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;
    roll_over_wal_archive(&f.0)?;

    let vac = db.vacuum()?;
    assert_eq!(
        vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );

    // All three independent uploads (legacy unreferenced, legacy deduped, and media_acl)
    // MUST survive, while the superseded unshared v1 DAG head is reclaimed!
    let verify = |db: &TrajectDb| -> Result<()> {
        assert_eq!(db.read_multimodal_blob(legacy_hash)?, legacy_bytes);
        assert_eq!(
            db.read_multimodal_blob(legacy_dedup_hash)?,
            legacy_dedup_bytes
        );
        assert_eq!(db.read_multimodal_blob(acl_hash)?, acl_bytes);
        assert!(
            db.reconstruct_messages(v1_unshared_head).is_err(),
            "superseded unshared v1 DAG head must be reclaimed"
        );
        let live1 = db.get_trace_spans_hydrated(&tid1)?;
        assert_eq!(live1.len(), 1);
        assert_eq!(live1[0].output_text, v2_acl.output_text);
        let live2 = db.get_trace_spans_hydrated(&tid2)?;
        assert_eq!(live2.len(), 1);
        assert_eq!(live2[0].output_text, v2_legacy.output_text);
        Ok(())
    };
    verify(&db)?;
    drop(db);

    let db = TrajectDb::open(f.config())?;
    verify(&db)?;
    let report = db.verify_integrity()?;
    assert!(report.is_healthy(), "integrity check failed: {report:?}");
    Ok(())
}

#[test]
fn pitr_base_backup_outside_data_dir_succeeds_after_lww_vacuum() -> Result<()> {
    let f = Fixture::new("merkle_lww_pitr_base");
    let src_dir = f.0.join("src");
    let external_backup = f.0.join("external_backup");
    let restored_dir = f.0.join("restored");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());
    let db = TrajectDb::open(cfg)?;

    let tid_a = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();
    let tid_c = TraceId::new_random();
    let sid_c = SpanId::new_random();

    let a_v1 = make_lww_span(tid_a, sid_a, 10, 1, 24, 12);
    let a_v2 = make_lww_span(tid_a, sid_a, 10, 2, 24, 12);
    let b_span = make_lww_span(tid_b, sid_b, 11, 1, 24, 12);
    let c_span = make_lww_span(tid_c, sid_c, 12, 1, 24, 12);

    // Segment 1 holds A v1; segment 2 holds C (backup's lineage anchor).
    db.ingest_spans_lww(vec![a_v1.clone()])?;
    db.flush()?;
    db.ingest_spans_lww(vec![c_span.clone()])?;
    db.flush()?;

    // Take a BASE backup OUTSIDE `src_dir`.
    db.backup_to(&external_backup)?;

    // Post-backup write B (PITR target LSN), then rewrite A -> v2.
    db.ingest_spans_lww(vec![b_span.clone()])?;
    db.flush()?;
    let target_lsn = db.wal_last_lsn();

    db.ingest_spans_lww(vec![a_v2.clone()])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;

    // Prune ONLY the earliest archived WAL segment (`wal_00000001.log`, which held A v1),
    // keeping segments 2..=4 so lineage to the external backup and replay through `target_lsn`
    // are intact while A v1's chunks become eligible for routine LWW VACUUM!
    let first_archive = src_dir.join("wal_archive").join("wal_00000001.log");
    assert!(first_archive.is_file());
    fs::remove_file(&first_archive)?;

    let vac = db.vacuum()?;
    assert_eq!(
        vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );

    // RESTORE PITR ... BASE from the external backup MUST succeed and recover A v1 + B + C!
    TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &external_backup,
        &restored_dir,
        target_lsn,
        None,
    )?;
    let mut rcfg = DbConfig::new(&restored_dir);
    rcfg.auto_sketch_embeddings = false;
    let restored = TrajectDb::open(rcfg)?;
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_a)?[0].output_text,
        a_v1.output_text
    );
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_b)?[0].output_text,
        b_span.output_text
    );
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_c)?[0].output_text,
        c_span.output_text
    );
    let report = restored.verify_integrity()?;
    assert!(report.is_healthy(), "restored PITR base unhealthy: {report:?}");
    Ok(())
}

#[test]
fn tape_restore_offloaded_and_non_offloaded_after_purge_free_lww_sweep() -> Result<()> {
    let f = Fixture::new("merkle_lww_tape");
    let data_dir = f.0.join("data");
    let offloaded_tape = f.0.join("offloaded.ttape");
    let local_tape = f.0.join("local.ttape");

    let mut cfg = DbConfig::new(&data_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());
    let db = TrajectDb::open(cfg.clone())?;

    let offloaded_tid = TraceId::new_random();
    let offloaded_sid = SpanId::new_random();
    let local_tid = TraceId::new_random();
    let local_sid = SpanId::new_random();

    let offloaded_span = make_lww_span(offloaded_tid, offloaded_sid, 1, 1, 24, 12);
    let local_v1 = make_lww_span(local_tid, local_sid, 2, 1, 24, 12);
    let local_v2 = make_lww_span(local_tid, local_sid, 2, 2, 24, 12);

    // 1. Archive & offload `offloaded_span` to tape.
    db.ingest_spans_lww(vec![offloaded_span.clone()])?;
    db.flush()?;
    db.archive_to_tape(&offloaded_tape, None, true)?;
    assert!(db.get_trace_spans(&offloaded_tid)?.is_empty());

    // 2. Archive `local_v1` to a non-offloaded tape and capture its pre-sweep `pack_0000.pak`.
    db.ingest_spans_lww(vec![local_v1])?;
    db.flush()?;
    let tape_pack0 = fs::read(data_dir.join("chunks").join("pack_000001.pak"))?;
    db.archive_to_tape(&local_tape, None, false)?;

    // 3. Rewrite `local_tid` to v2, compact, roll over WAL archive, and run purge-free VACUUM.
    db.ingest_spans_lww(vec![local_v2.clone()])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;
    roll_over_wal_archive(&data_dir)?;
    let vac = db.vacuum()?;
    assert_eq!(
        vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    assert!(
        !data_dir.join("chunks").join("repacked").exists(),
        "purge-free LWW sweep must not write GDPR repacked marker"
    );
    assert!(
        data_dir.join("lww_reclaim.repacked").is_file(),
        "purge-free LWW sweep must record sibling lww_reclaim.repacked marker outside chunks/"
    );
    let repacked_pack0 = fs::read(data_dir.join("chunks").join("pack_000001.pak"))?;
    assert!(
        !repacked_pack0.starts_with(&tape_pack0),
        "routine LWW repack rewrites pack_0000.pak so it is no longer a byte prefix of earlier tapes"
    );

    // 4. Both offloaded AND non-offloaded tapes must restore cleanly after purge-free LWW sweep!
    db.restore_from_tape(&offloaded_tape)?;
    db.restore_from_tape(&local_tape)?;

    let verify = |db: &TrajectDb| -> Result<()> {
        let off = db.get_trace_spans_hydrated(&offloaded_tid)?;
        assert_eq!(off.len(), 1);
        assert_eq!(off[0].output_text, offloaded_span.output_text);
        let loc = db.get_trace_spans_hydrated(&local_tid)?;
        assert_eq!(loc.len(), 1);
        assert_eq!(loc[0].output_text, local_v2.output_text);
        Ok(())
    };
    verify(&db)?;
    drop(db);

    let db = TrajectDb::open(cfg)?;
    verify(&db)?;
    let report = db.verify_integrity()?;
    assert!(report.is_healthy(), "integrity check failed after tape restore: {report:?}");
    Ok(())
}

#[test]
fn chunks_dir_preserves_legacy_known_file_whitelist_for_rollback() -> Result<()> {
    let f = Fixture::new("merkle_lww_rollback");
    let chunks_dir = f.0.join("chunks");
    let db = TrajectDb::open(f.config())?;

    let check_dev_whitelist = |dir: &Path| -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let kind = entry.file_type()?;
            let ok = if kind.is_dir() {
                name == "merkle_idx"
            } else {
                kind.is_file()
                    && (matches!(
                        name.as_ref(),
                        "dag_nodes.log"
                            | "compaction_edges.log"
                            | "purge.pending"
                            | "standalone.refs"
                            | "repacked"
                    ) || name
                        .strip_prefix("pack_")
                        .and_then(|s| s.split_once('.'))
                        .is_some_and(|(id, ext)| {
                            id.parse::<u32>().is_ok() && matches!(ext, "pak" | "idx" | "idx.tmp")
                        }))
            };
            assert!(
                ok,
                "unexpected file '{name}' inside chunks/ would break rollback to earlier builds"
            );
        }
        Ok(())
    };

    let tid1 = TraceId::new_random();
    let sid1 = SpanId::new_random();
    let tid2 = TraceId::new_random();
    let sid2 = SpanId::new_random();

    db.ingest_spans_lww(vec![
        make_lww_span(tid1, sid1, 1, 1, 16, 8),
        make_lww_span(tid2, sid2, 2, 1, 16, 8),
    ])?;
    db.flush()?;
    db.ingest_spans_lww(vec![make_lww_span(tid1, sid1, 1, 2, 16, 8)])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;
    // Pending LWW journal must sit OUTSIDE `chunks/`.
    check_dev_whitelist(&chunks_dir)?;

    roll_over_wal_archive(&f.0)?;
    assert_eq!(
        db.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    check_dev_whitelist(&chunks_dir)?;

    // Follow-up GDPR PURGE TRACE + VACUUM must also succeed and keep `chunks/` compliant.
    db.query(&format!("PURGE TRACE '{}'", tid2.to_hex()))?;
    assert_eq!(
        db.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    check_dev_whitelist(&chunks_dir)?;
    Ok(())
}

#[test]
fn shared_deduped_chunk_survives_when_one_owner_rewritten_and_vacuumed() -> Result<()> {
    let f = Fixture::new("merkle_lww_shared_dedup");
    let db = TrajectDb::open(f.config())?;

    let shared_output = format!("shared-output-{}", pseudo_payload(777, 32));
    let shared_msg = format!("shared-msg-{}", pseudo_payload(888, 24));

    let tid_a = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();

    let mut span_a_v1 = make_lww_span(tid_a, sid_a, 1, 1, 16, 12);
    span_a_v1.output_text = shared_output.clone();
    span_a_v1.input_messages = vec![
        ChatMessage::new("system", shared_msg.clone()),
        ChatMessage::new("user", format!("a-only-v1-{}", pseudo_payload(111, 24))),
    ];
    let mut span_b = make_lww_span(tid_b, sid_b, 2, 1, 16, 12);
    span_b.output_text = shared_output.clone();
    span_b.input_messages = vec![ChatMessage::new("system", shared_msg.clone())];

    db.ingest_spans_lww(vec![span_a_v1, span_b])?;
    let a_v1_head = db.get_trace_spans(&tid_a)?[0].context_dag_head.unwrap();
    db.flush()?;

    // Rewrite trace A to completely new content while trace B stays untouched.
    let span_a_v2 = make_lww_span(tid_a, sid_a, 1, 2, 24, 16);
    db.ingest_spans_lww(vec![span_a_v2.clone()])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;
    roll_over_wal_archive(&f.0)?;

    let vac = db.vacuum()?;
    assert_eq!(
        vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );

    // Second VACUUM must be a no-op.
    assert_eq!(
        db.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("not_needed")
    );

    let verify = |db: &TrajectDb| -> Result<()> {
        // Trace A's unshared v1 leaf DAG node is reclaimed.
        assert!(db.reconstruct_messages(a_v1_head).is_err());
        // Trace A reads its exact v2 payload.
        let got_a = db.get_trace_spans_hydrated(&tid_a)?;
        assert_eq!(got_a.len(), 1);
        assert_eq!(got_a[0].output_text, span_a_v2.output_text);
        // Trace B still reads the exact shared deduped output & DAG prefix!
        let got_b = db.get_trace_spans_hydrated(&tid_b)?;
        assert_eq!(got_b.len(), 1);
        assert_eq!(got_b[0].output_text, shared_output);
        assert_eq!(got_b[0].input_messages.len(), 1);
        assert_eq!(got_b[0].input_messages[0].content, shared_msg);
        Ok(())
    };
    verify(&db)?;
    drop(db);

    let db = TrajectDb::open(f.config())?;
    verify(&db)?;
    let report = db.verify_integrity()?;
    assert!(report.is_healthy(), "integrity check failed: {report:?}");
    Ok(())
}

fn list_wal_archive_files(data_dir: &Path) -> Result<Vec<PathBuf>> {
    let archive = data_dir.join("wal_archive");
    if !archive.is_dir() {
        return Ok(Vec::new());
    }
    let mut logs: Vec<PathBuf> = fs::read_dir(&archive)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("wal_") && n.ends_with(".log"))
        })
        .collect();
    logs.sort();
    Ok(logs)
}

#[test]
fn pitr_base_backup_after_past_gdpr_erasure_and_lww_vacuum() -> Result<()> {
    let f = Fixture::new("merkle_lww_pitr_after_gdpr");
    let src_dir = f.0.join("src");
    let backup_after_a_erasure = f.0.join("backup_after_a_erasure");
    let restored_ok = f.0.join("restored_ok");
    let backup_before_c_erasure = f.0.join("backup_before_c_erasure");
    let restored_fail = f.0.join("restored_fail");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());
    let db = TrajectDb::open(cfg)?;

    let tid_a = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();
    let tid_c = TraceId::new_random();
    let sid_c = SpanId::new_random();
    let tid_d = TraceId::new_random();
    let sid_d = SpanId::new_random();
    let tid_e = TraceId::new_random();
    let sid_e = SpanId::new_random();

    let mut span_a = make_lww_span(tid_a, sid_a, 1, 1, 24, 12);
    span_a.user_id = "user-a".into();
    let mut span_b_v1 = make_lww_span(tid_b, sid_b, 2, 1, 24, 12);
    span_b_v1.user_id = "user-b".into();
    let mut span_b_v2 = make_lww_span(tid_b, sid_b, 2, 2, 24, 12);
    span_b_v2.user_id = "user-b".into();
    let mut span_c = make_lww_span(tid_c, sid_c, 3, 1, 24, 12);
    span_c.user_id = "user-c".into();
    let mut span_d = make_lww_span(tid_d, sid_d, 4, 1, 24, 12);
    span_d.user_id = "user-d".into();
    let mut span_e = make_lww_span(tid_e, sid_e, 5, 1, 24, 12);
    span_e.user_id = "user-e".into();

    // 1. Historical GDPR erasure of user A + VACUUM (sets `chunks/repacked`).
    db.ingest_spans_lww(vec![span_a])?;
    db.flush()?;
    db.delete_user_data("user-a")?;
    let vac_a = db.vacuum()?;
    assert_eq!(
        vac_a.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    assert!(src_dir.join("chunks").join("repacked").is_file());
    assert!(!src_dir.join("gdpr_erased.hashes").exists());

    // 2. Write user B v1 (flushed into its own WAL segment) and user C (backup lineage anchor).
    db.ingest_spans_lww(vec![span_b_v1.clone()])?;
    db.flush()?;
    let logs_through_b_v1 = list_wal_archive_files(&src_dir)?;
    assert!(!logs_through_b_v1.is_empty());

    db.ingest_spans_lww(vec![span_c.clone()])?;
    db.flush()?;

    // 3. Take an external BASE backup AFTER user A was erased.
    db.backup_to(&backup_after_a_erasure)?;

    // 4. Write post-backup user D (PITR target), then LWW-rewrite user B -> v2.
    db.ingest_spans_lww(vec![span_d.clone()])?;
    db.flush()?;
    let target_lsn = db.wal_last_lsn();

    db.ingest_spans_lww(vec![span_b_v2.clone()])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;

    // Prune archived WAL segments up through `span_b_v1` while keeping `span_c` (lineage anchor)
    // and `span_d` (post-backup replay) intact, so `span_b_v1` chunks become eligible for LWW VACUUM.
    for old_wal in &logs_through_b_v1 {
        if old_wal.exists() {
            fs::remove_file(old_wal)?;
        }
    }
    let vac_b = db.vacuum()?;
    assert_eq!(
        vac_b.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    assert!(src_dir.join("lww_reclaim.epoch").is_file());
    assert!(src_dir.join("lww_reclaim.seal").is_file());
    assert!(!src_dir.join("lww_reclaim.dropped").exists());

    // 5. Positive control: RESTORE PITR ... BASE must recover user B v1 + C + D even though
    // `src/chunks/repacked` exists from the historical GDPR erasure of user A!
    TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_after_a_erasure,
        &restored_ok,
        target_lsn,
        None,
    )?;
    let mut rcfg = DbConfig::new(&restored_ok);
    rcfg.auto_sketch_embeddings = false;
    let restored = TrajectDb::open(rcfg)?;
    assert!(restored.get_trace_spans(&tid_a)?.is_empty());
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_b)?[0].output_text,
        span_b_v1.output_text
    );
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_c)?[0].output_text,
        span_c.output_text
    );
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_d)?[0].output_text,
        span_d.output_text
    );
    assert!(restored.verify_integrity()?.is_healthy());
    drop(restored);

    // 6. Negative control: backup BEFORE GDPR erasure of user C -> GDPR erase + VACUUM user C ->
    // RESTORE PITR ... BASE to pre-erasure LSN MUST fail closed and never resurrect user C!
    db.backup_to(&backup_before_c_erasure)?;
    db.ingest_spans_lww(vec![span_e])?;
    db.flush()?;
    let target_before_c_erasure = db.wal_last_lsn();

    db.delete_user_data("user-c")?;
    let vac_c = db.vacuum()?;
    assert_eq!(
        vac_c.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let err = TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_before_c_erasure,
        &restored_fail,
        target_before_c_erasure,
        None,
    )
    .unwrap_err();
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("chunk") || msg.contains("blob") || msg.contains("not found") || msg.contains("missing"),
        "expected missing chunk/blob hydration failure for GDPR-erased user C, got: {err}"
    );
    assert!(
        !restored_fail.exists(),
        "failed GDPR-erased PITR restore must not publish target directory"
    );
    Ok(())
}

#[test]
fn pitr_base_succeeds_after_unjournaled_v112_erasure_and_plain_pitr_copy() -> Result<()> {
    let f = Fixture::new("merkle_lww_unjournaled_pitr");
    let src_dir = f.0.join("src");
    let backup_v1 = f.0.join("backup_v1");
    let restored_a = f.0.join("restored_a");
    let plain_copy = f.0.join("plain_copy");
    let backup_v2 = f.0.join("backup_v2");
    let restored_b = f.0.join("restored_b");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());
    let db = TrajectDb::open(cfg.clone())?;

    let tid_g = TraceId::new_random();
    let sid_g = SpanId::new_random();
    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_anc = TraceId::new_random();
    let sid_anc = SpanId::new_random();
    let tid_post = TraceId::new_random();
    let sid_post = SpanId::new_random();

    // (a) Run PURGE TRACE + VACUUM to simulate a v1.12.0 erasure (`chunks/repacked`, no LWW journal),
    // then reopen on this release (simulating upgrading from v1.12.0).
    db.ingest_spans_lww(vec![make_lww_span(tid_g, sid_g, 1, 1, 16, 8)])?;
    db.flush()?;
    db.query(&format!("PURGE TRACE '{}'", tid_g.to_hex()))?;
    assert_eq!(
        db.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    assert!(src_dir.join("chunks").join("repacked").is_file());
    drop(db);
    for stale in [src_dir.join("lww_reclaim.epoch"), src_dir.join("lww_reclaim.seal")] {
        if stale.exists() {
            fs::remove_file(stale)?;
        }
    }
    let db = TrajectDb::open(cfg)?;
    assert!(src_dir.join("lww_reclaim.epoch").is_file());
    assert!(src_dir.join("lww_reclaim.seal").is_file());

    let x_v1 = make_lww_span(tid_x, sid_x, 2, 1, 24, 12);
    let x_v2 = make_lww_span(tid_x, sid_x, 2, 2, 24, 12);
    let anc = make_lww_span(tid_anc, sid_anc, 3, 1, 16, 8);
    let post = make_lww_span(tid_post, sid_post, 4, 1, 16, 8);

    db.ingest_spans_lww(vec![x_v1.clone()])?;
    db.flush()?;
    let logs_through_v1 = list_wal_archive_files(&src_dir)?;
    db.ingest_spans_lww(vec![anc])?;
    db.flush()?;
    db.backup_to(&backup_v1)?;
    db.ingest_spans_lww(vec![post])?;
    db.flush()?;
    let target_v1 = db.wal_last_lsn();

    // (b) Create a plain RESTORE PITR copy while full WAL history 1..=target_v1 is intact.
    TrajectDb::restore_pitr(&src_dir, &plain_copy, target_v1)?;
    assert!(plain_copy.join("chunks").join("repacked").is_file());

    db.ingest_spans_lww(vec![x_v2])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;
    for old_wal in &logs_through_v1 {
        if old_wal.exists() {
            fs::remove_file(old_wal)?;
        }
    }
    assert_eq!(
        db.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );

    TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_v1,
        &restored_a,
        target_v1,
        None,
    )?;
    let r_a = TrajectDb::open(DbConfig::new(&restored_a))?;
    assert_eq!(
        r_a.get_trace_spans_hydrated(&tid_x)?[0].output_text,
        x_v1.output_text
    );
    drop(r_a);
    drop(db);

    // Finish (b): on the plain PITR copy (which holds `chunks/repacked` from the v1.12.0 erasure),
    // take a BASE backup with x_v1, rewrite x_v1 -> x_v2, compact, roll archive, VACUUM, and verify
    // `RESTORE PITR ... BASE` succeeds and hydrates x_v1.
    let mut pcfg = DbConfig::new(&plain_copy);
    pcfg.auto_sketch_embeddings = false;
    pcfg.copy_allowed_dir = Some(f.0.clone());
    let pdb = TrajectDb::open(pcfg)?;
    let logs_before_v2_anc = list_wal_archive_files(&plain_copy)?;
    let anc2 = make_lww_span(TraceId::new_random(), SpanId::new_random(), 5, 1, 16, 8);
    pdb.ingest_spans_lww(vec![anc2])?;
    pdb.flush()?;
    pdb.backup_to(&backup_v2)?;
    let target_v2 = pdb.wal_last_lsn();

    pdb.ingest_spans_lww(vec![make_lww_span(tid_x, sid_x, 2, 2, 24, 12)])?;
    pdb.flush()?;
    pdb.query("OPTIMIZE TABLE spans")?;
    for old_wal in &logs_before_v2_anc {
        if old_wal.exists() {
            fs::remove_file(old_wal)?;
        }
    }
    let pitr_base = plain_copy.join("pitr_base");
    if pitr_base.is_dir() {
        fs::remove_dir_all(&pitr_base)?;
    }
    assert_eq!(
        pdb.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    assert!(plain_copy.join("lww_reclaim.epoch").is_file());
    assert!(plain_copy.join("lww_reclaim.seal").is_file());
    TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &plain_copy,
        &backup_v2,
        &restored_b,
        target_v2,
        None,
    )?;
    let r_b = TrajectDb::open(DbConfig::new(&restored_b))?;
    assert_eq!(
        r_b.get_trace_spans_hydrated(&tid_x)?[0].output_text,
        x_v1.output_text
    );
    Ok(())
}

#[test]
fn pitr_base_fails_closed_after_rollback_erasure_and_unsealed_chunks() -> Result<()> {
    let f = Fixture::new("merkle_lww_rollback_erasure");
    let src_dir = f.0.join("src");
    let backup_before_u = f.0.join("backup_before_u");
    let restored_fail_1 = f.0.join("restored_fail_1");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());
    let db = TrajectDb::open(cfg.clone())?;

    // First run a routine LWW sweep so `lww_reclaim.epoch` and `lww_reclaim.seal` exist.
    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_u = TraceId::new_random();
    let sid_u = SpanId::new_random();
    let tid_anc = TraceId::new_random();
    let sid_anc = SpanId::new_random();
    let x_v1 = make_lww_span(tid_x, sid_x, 1, 1, 24, 12);
    let x_v2 = make_lww_span(tid_x, sid_x, 1, 2, 24, 12);
    let mut u_span = make_lww_span(tid_u, sid_u, 2, 1, 24, 12);
    u_span.user_id = "erased-u".into();
    let anc = make_lww_span(tid_anc, sid_anc, 3, 1, 16, 8);

    db.ingest_spans_lww(vec![x_v1.clone(), u_span])?;
    db.flush()?;
    let logs_through_v1 = list_wal_archive_files(&src_dir)?;
    db.ingest_spans_lww(vec![anc])?;
    db.flush()?;
    db.backup_to(&backup_before_u)?;
    let target_before_u = db.wal_last_lsn();

    db.ingest_spans_lww(vec![x_v2])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;
    // Prune only WAL segments through `x_v1` so `anc` (backup_before_u's last data record)
    // remains in `wal_archive/` for lineage verification while `x_v1` becomes reclaimable.
    for old_wal in &logs_through_v1 {
        if old_wal.exists() {
            fs::remove_file(old_wal)?;
        }
    }
    let pitr_base = src_dir.join("pitr_base");
    if pitr_base.is_dir() {
        fs::remove_dir_all(&pitr_base)?;
    }
    assert_eq!(
        db.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let saved_epoch_path = f.0.join("saved_lww_reclaim.epoch");
    let saved_epoch_bytes = fs::read(src_dir.join("lww_reclaim.epoch"))?;
    let saved_seal = fs::read(src_dir.join("lww_reclaim.seal"))?;
    fs::hard_link(src_dir.join("lww_reclaim.epoch"), &saved_epoch_path)?;

    // (a) Simulate a 1.12.0 erasure that leaves `lww_reclaim.epoch` (same file ID) and `.seal`
    //     stale (and does not write `lww_reclaim.erased`).
    db.delete_user_data("erased-u")?;
    assert_eq!(
        db.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    fs::rename(&saved_epoch_path, src_dir.join("lww_reclaim.epoch"))?;
    fs::write(src_dir.join("lww_reclaim.seal"), &saved_seal)?;
    let _ = fs::remove_file(src_dir.join("lww_reclaim.erased"));
    drop(db);

    let err1 = TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_before_u,
        &restored_fail_1,
        target_before_u,
        None,
    )
    .unwrap_err();
    let msg1 = err1.to_string().to_lowercase();
    assert!(
        msg1.contains("chunk") || msg1.contains("blob") || msg1.contains("not found") || msg1.contains("missing"),
        "expected missing chunk/blob error for erased user U after rollback erasure, got: {err1}"
    );
    assert!(!restored_fail_1.exists());

    // (b) Even copying the entire dirty directory (`cp -r` / `robocopy`) after a rolled-back
    //     1.12.0 erasure must STILL fail closed (caught by `had_repacked` + content fingerprints).
    let copied_dirty = f.0.join("copied_dirty");
    let restored_fail_copy = f.0.join("restored_fail_copy");
    fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let to = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&entry.path(), &to)?;
            } else if ty.is_file() {
                fs::copy(entry.path(), &to)?;
            }
        }
        Ok(())
    }
    copy_dir_recursive(&src_dir, &copied_dirty)?;
    let err_copy = TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &copied_dirty,
        &backup_before_u,
        &restored_fail_copy,
        target_before_u,
        None,
    )
    .unwrap_err();
    let msg_copy = err_copy.to_string().to_lowercase();
    assert!(
        msg_copy.contains("chunk")
            || msg_copy.contains("blob")
            || msg_copy.contains("not found")
            || msg_copy.contains("missing"),
        "expected missing chunk/blob error even after copying rollback-erased dir, got: {err_copy}"
    );
    assert!(!restored_fail_copy.exists());

    // (c) Simulate an in-place `chunks/` replacement leaving `lww_reclaim.epoch` untouched
    //     (invalidating `lww_reclaim.seal` on both Unix AND Windows). Even `x_v1` must NOT be
    //     merged from the backup, and writable reopen must rotate `lww_reclaim.epoch`.
    {
        let restored_fail_2 = f.0.join("restored_fail_2");
        let chunks_dir = src_dir.join("chunks");
        let chunks_tmp = src_dir.join("chunks_replaced_tmp");
        let chunks_old = src_dir.join("chunks_old_ino");
        fs::create_dir(&chunks_tmp)?;
        for entry in fs::read_dir(&chunks_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs::copy(entry.path(), chunks_tmp.join(entry.file_name()))?;
            }
        }
        fs::rename(&chunks_dir, &chunks_old)?;
        fs::rename(&chunks_tmp, &chunks_dir)?;
        let _ = fs::remove_dir_all(&chunks_old);
        let err2 = TrajectDb::restore_point_in_time_from_backup_with_keyring(
            &src_dir,
            &backup_before_u,
            &restored_fail_2,
            target_before_u,
            None,
        )
        .unwrap_err();
        let msg2 = err2.to_string().to_lowercase();
        assert!(
            msg2.contains("chunk") || msg2.contains("blob") || msg2.contains("not found") || msg2.contains("missing"),
            "expected missing chunk/blob error after unsealed chunks/ replacement, got: {err2}"
        );
        assert!(!restored_fail_2.exists());
        // Opening writable must detect the invalidated seal and rotate to a fresh epoch.
        let reopened = TrajectDb::open(cfg)?;
        let rotated_epoch_bytes = fs::read(src_dir.join("lww_reclaim.epoch"))?;
        assert_ne!(
            rotated_epoch_bytes, saved_epoch_bytes,
            "writable open after invalidated seal must rotate lww_reclaim.epoch"
        );
        drop(reopened);
    }
    Ok(())
}

#[test]
fn pitr_base_assembled_source_outside_retention_fails_closed_characterization() -> Result<()> {
    let f = Fixture::new("merkle_lww_pitr_assembled_miss");
    let src_dir = f.0.join("src");
    let backup_b = f.0.join("backup_b");
    let shipped = f.0.join("shipped_wal");
    let assembled = f.0.join("assembled");
    let restored = f.0.join("restored");
    fs::create_dir_all(&shipped)?;

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());
    let db = TrajectDb::open(cfg)?;

    let tid_anc = TraceId::new_random();
    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let anc = make_lww_span(tid_anc, SpanId::new_random(), 1, 1, 16, 8);
    let x_v1 = make_lww_span(tid_x, sid_x, 2, 1, 24, 12);
    let x_v2 = make_lww_span(tid_x, sid_x, 2, 2, 24, 12);

    // Backup B precedes X v1 (so X v1 is not in B).
    db.ingest_spans_lww(vec![anc])?;
    db.flush()?;
    db.backup_to(&backup_b)?;

    db.ingest_spans_lww(vec![x_v1])?;
    db.flush()?;
    let target_v1 = db.wal_last_lsn();
    fs::create_dir_all(shipped.join("wal_archive"))?;
    fs::create_dir_all(shipped.join("wal"))?;
    for seg in list_wal_archive_files(&src_dir)? {
        fs::copy(
            &seg,
            shipped.join("wal_archive").join(seg.file_name().unwrap()),
        )?;
    }
    if src_dir.join("wal").is_dir() {
        for entry in fs::read_dir(src_dir.join("wal"))? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs::copy(entry.path(), shipped.join("wal").join(entry.file_name()))?;
            }
        }
    }

    // Rewrite X -> v2, compact, roll local archive past X v1, and VACUUM.
    db.ingest_spans_lww(vec![x_v2])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;
    roll_over_wal_archive(&src_dir)?;
    assert_eq!(
        db.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    drop(db);

    // Assemble an off-host WAL source combining shipped WAL + live chunks/kms/journals.
    for subdir in ["wal_archive", "wal"] {
        let from = shipped.join(subdir);
        let to = assembled.join(subdir);
        fs::create_dir_all(&to)?;
        for entry in fs::read_dir(&from)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs::copy(entry.path(), to.join(entry.file_name()))?;
            }
        }
    }
    for subdir in ["chunks", "kms"] {
        let from = src_dir.join(subdir);
        if from.is_dir() {
            let to = assembled.join(subdir);
            fs::create_dir_all(&to)?;
            for entry in fs::read_dir(&from)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    fs::copy(entry.path(), to.join(entry.file_name()))?;
                }
            }
        }
    }
    for name in [
        "lww_reclaim.epoch",
        "lww_reclaim.seal",
        "lww_reclaim.repacked",
        "legacy_uploads.refs",
        "legacy_uploads.migrated",
    ] {
        let from = src_dir.join(name);
        if from.is_file() {
            fs::copy(&from, assembled.join(name))?;
        }
    }

    let err = TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &assembled,
        &backup_b,
        &restored,
        target_v1,
        None,
    )
    .unwrap_err();
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("chunk") || msg.contains("blob") || msg.contains("not found") || msg.contains("missing"),
        "expected missing chunk/blob error when routine LWW VACUUM reclaimed post-backup payload outside local retention, got: {err}"
    );
    assert!(!restored.exists());
    Ok(())
}

#[test]
fn rolled_back_v112_base_restore_refuses_backup_older_than_lww_sweep() -> Result<()> {
    let f = Fixture::new("merkle_lww_v112_base");
    let src_dir = f.0.join("src");
    let backup_v1 = f.0.join("backup_v1");
    let stage = f.0.join("v112_stage");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());
    let db = TrajectDb::open(cfg)?;

    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let x_v1 = make_lww_span(tid_x, sid_x, 1, 1, 24, 12);
    let x_v2 = make_lww_span(tid_x, sid_x, 1, 2, 24, 12);

    db.ingest_spans_lww(vec![x_v1])?;
    db.flush()?;
    db.backup_to(&backup_v1)?;

    db.ingest_spans_lww(vec![x_v2])?;
    db.flush()?;
    db.query("OPTIMIZE TABLE spans")?;
    roll_over_wal_archive(&src_dir)?;
    assert_eq!(
        db.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    drop(db);

    // Simulate 1.12.0 `RESTORE PITR ... BASE`: restore backup into `stage`, unconditionally
    // replace `stage/chunks` with `src/chunks` without merging missing chunks from the backup.
    fs::create_dir_all(&stage)?;
    trajectdb::storage::backup::restore_backup(&backup_v1, &stage)?;
    fs::remove_dir_all(stage.join("chunks"))?;
    fs::create_dir(stage.join("chunks"))?;
    for entry in fs::read_dir(src_dir.join("chunks"))? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            fs::copy(entry.path(), stage.join("chunks").join(entry.file_name()))?;
        }
    }
    let old_db = TrajectDb::open(DbConfig::new(&stage))?;
    let err = old_db.get_trace_spans_hydrated(&tid_x).unwrap_err();
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("chunk") || msg.contains("blob") || msg.contains("not found") || msg.contains("missing"),
        "expected v1.12.0 hydration failure after head LWW sweep without chunk merge, got: {err}"
    );
    Ok(())
}

#[test]
fn pre_upgrade_superseded_spans_reclaimed_while_raw_orphan_upload_survives() -> Result<()> {
    let f = Fixture::new("merkle_lww_preupgrade_reclaim");
    let src_dir = f.0.join("src");
    let chunks_dir = src_dir.join("chunks");
    let plain_copy = f.0.join("plain_copy");
    let src_cfg = || {
        let mut cfg = DbConfig::new(&src_dir);
        cfg.auto_sketch_embeddings = false;
        cfg
    };
    const KEYS: usize = 10;
    const ROUNDS: u64 = 10;

    let keys: Vec<(TraceId, SpanId)> = (0..KEYS)
        .map(|_| (TraceId::new_random(), SpanId::new_random()))
        .collect();
    let mut old_output_hashes = Vec::new();
    let baseline_bytes;
    let raw_bytes = b"true pre-upgrade unpinned raw upload with zero span or acl reference";

    {
        let db = TrajectDb::open(src_cfg())?;
        let r1: Vec<Span> = keys
            .iter()
            .enumerate()
            .map(|(i, &(tid, sid))| make_lww_span(tid, sid, i, 1, 24, 12))
            .collect();
        db.ingest_spans_lww(r1)?;
        db.flush()?;
        baseline_bytes = dir_size_bytes(&chunks_dir);
        for &(tid, _) in &keys {
            old_output_hashes.push(db.get_trace_spans(&tid)?[0].output_blob_ref.unwrap());
        }
        for round in 2..=ROUNDS {
            let batch: Vec<Span> = keys
                .iter()
                .enumerate()
                .map(|(i, &(tid, sid))| make_lww_span(tid, sid, i, round, 24, 12))
                .collect();
            db.ingest_spans_lww(batch)?;
            db.flush()?;
            if round < ROUNDS {
                for &(tid, _) in &keys {
                    old_output_hashes.push(db.get_trace_spans(&tid)?[0].output_blob_ref.unwrap());
                }
            }
        }
        drop(db);
    }

    // Intern a true unpinned independent upload directly into `chunks/` with no span/ACL.
    let raw_hash = {
        let mut store = MerkleDagStore::open(&chunks_dir)?;
        let h = store.intern_blob(raw_bytes)?;
        store.flush_local_batch(true)?;
        h
    };

    // Simulate a pre-upgrade store (no migration markers or standalone pin log).
    for stale in [
        src_dir.join("legacy_uploads.migrated"),
        src_dir.join("legacy_uploads.refs"),
        chunks_dir.join("standalone.refs"),
    ] {
        if stale.exists() {
            fs::remove_file(stale)?;
        }
    }

    let db = TrajectDb::open(src_cfg())?;
    assert!(src_dir.join("legacy_uploads.migrated").is_file());
    let lsn_before_copy = db.wal_last_lsn();
    // Plain RESTORE PITR copy of a head store must NOT re-pin superseded payloads on open.
    TrajectDb::restore_pitr(&src_dir, &plain_copy, lsn_before_copy)?;
    assert!(plain_copy.join("legacy_uploads.migrated").is_file());

    db.query("OPTIMIZE TABLE spans")?;
    roll_over_wal_archive(&src_dir)?;
    assert_eq!(
        db.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let post_reclaim_bytes = dir_size_bytes(&chunks_dir);
    assert!(
        post_reclaim_bytes <= baseline_bytes.saturating_mul(3).saturating_add(64 * 1024),
        "pre-upgrade superseded payloads must be reclaimed: post={post_reclaim_bytes}, baseline={baseline_bytes}"
    );
    for h in &old_output_hashes {
        assert!(
            db.read_multimodal_blob(*h).is_err(),
            "pre-upgrade superseded round output hash {h:?} must be reclaimed"
        );
    }
    assert_eq!(db.read_multimodal_blob(raw_hash)?, raw_bytes);
    for (i, &(tid, _)) in keys.iter().enumerate() {
        let expected = make_lww_span(tid, keys[i].1, i, ROUNDS, 24, 12);
        assert_eq!(
            db.get_trace_spans_hydrated(&tid)?[0].output_text,
            expected.output_text
        );
    }
    drop(db);

    // Variant: plain RESTORE PITR target reclaims pre-restore superseded payloads too.
    // `restore_pitr` replays all WAL entries into a single flushed segment and a single
    // archived WAL segment, so reconcile intra-segment LWW duplicates with `FINAL` and
    // rotate a newer WAL segment before rolling the archive past the replayed history.
    let pdb = TrajectDb::open(DbConfig::new(&plain_copy))?;
    pdb.query("OPTIMIZE TABLE spans FINAL")?;
    let post_restore = make_lww_span(TraceId::new_random(), SpanId::new_random(), 99, 1, 8, 4);
    pdb.ingest_spans_lww(vec![post_restore])?;
    pdb.flush()?;
    roll_over_wal_archive(&plain_copy)?;
    assert_eq!(
        pdb.vacuum()?.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    for h in &old_output_hashes {
        assert!(pdb.read_multimodal_blob(*h).is_err());
    }
    assert_eq!(pdb.read_multimodal_blob(raw_hash)?, raw_bytes);
    Ok(())
}

#[test]
fn pre_upgrade_v112_already_compacted_store_reclaims_superseded_payloads_on_upgrade() -> Result<()> {
    // Variant A: a v1.12.0 store ALREADY compacted by `OPTIMIZE TABLE spans` before upgrade
    // (segments contain only round 10, no `lww_reclaim.pending` existed on v1.12.0, while
    // `wal_archive/` / `pitr_base/` still held historical rounds 1..9). On upgrade, the
    // migration must queue rounds 1..9 into `lww_reclaim.pending` so once WAL retention rolls
    // over, `VACUUM` reclaims ALL superseded outputs AND DAG nodes while preserving true
    // unreferenced orphan uploads.
    {
        let f = Fixture::new("merkle_lww_v112_already_compacted_a");
        let src_dir = f.0.join("src");
        let chunks_dir = src_dir.join("chunks");
        let src_cfg = || {
            let mut cfg = DbConfig::new(&src_dir);
            cfg.auto_sketch_embeddings = false;
            cfg
        };
        const KEYS: usize = 15;
        const ROUNDS: u64 = 10;
        let keys: Vec<(TraceId, SpanId)> = (0..KEYS)
            .map(|_| (TraceId::new_random(), SpanId::new_random()))
            .collect();
        let mut old_outputs = Vec::new();
        let mut old_heads = Vec::new();
        let baseline_bytes;
        let raw_bytes = b"pre-upgrade independent orphan upload in already-compacted v112 store";

        {
            let db = TrajectDb::open(src_cfg())?;
            let r1: Vec<Span> = keys
                .iter()
                .enumerate()
                .map(|(i, &(tid, sid))| make_lww_span(tid, sid, i, 1, 24, 12))
                .collect();
            db.ingest_spans_lww(r1)?;
            db.flush()?;
            baseline_bytes = dir_size_bytes(&chunks_dir);
            for &(tid, _) in &keys {
                let sp = &db.get_trace_spans(&tid)?[0];
                old_outputs.push(sp.output_blob_ref.unwrap());
                old_heads.push(sp.context_dag_head.unwrap());
            }
            for round in 2..=ROUNDS {
                let batch: Vec<Span> = keys
                    .iter()
                    .enumerate()
                    .map(|(i, &(tid, sid))| make_lww_span(tid, sid, i, round, 24, 12))
                    .collect();
                db.ingest_spans_lww(batch)?;
                db.flush()?;
                if round < ROUNDS {
                    for &(tid, _) in &keys {
                        let sp = &db.get_trace_spans(&tid)?[0];
                        old_outputs.push(sp.output_blob_ref.unwrap());
                        old_heads.push(sp.context_dag_head.unwrap());
                    }
                }
            }
            // Compact BEFORE upgrade (simulating v1.12.0 `OPTIMIZE` / auto-compactor LWW merge).
            db.query("OPTIMIZE TABLE spans")?;
            drop(db);
        }

        let raw_hash = {
            let mut store = MerkleDagStore::open(&chunks_dir)?;
            let h = store.intern_blob(raw_bytes)?;
            store.flush_local_batch(true)?;
            h
        };
        // Strip all new-release markers to reproduce an exact v1.12.0 post-OPTIMIZE disk state.
        for stale in [
            src_dir.join("lww_reclaim.pending"),
            src_dir.join("lww_reclaim.repacked"),
            src_dir.join("lww_reclaim.epoch"),
            src_dir.join("lww_reclaim.seal"),
            src_dir.join("legacy_uploads.migrated"),
            src_dir.join("legacy_uploads.refs"),
            chunks_dir.join("standalone.refs"),
        ] {
            if stale.exists() {
                fs::remove_file(stale)?;
            }
        }

        // Upgrade open: must queue pre-upgrade superseded payloads without pinning them as legacy uploads.
        let db = TrajectDb::open(src_cfg())?;
        assert!(src_dir.join("legacy_uploads.migrated").is_file());
        assert!(
            src_dir.join("lww_reclaim.pending").is_file(),
            "upgrade open of already-compacted v1.12.0 store must queue historical superseded payloads"
        );

        roll_over_wal_archive(&src_dir)?;
        let vac = db.vacuum()?;
        assert_eq!(
            vac.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        let post_bytes = dir_size_bytes(&chunks_dir);
        let sibling_bytes = sibling_lww_journal_bytes(&src_dir);
        assert!(
            post_bytes.saturating_add(sibling_bytes)
                <= baseline_bytes.saturating_mul(3).saturating_add(64 * 1024),
            "already-compacted v1.12.0 store must reclaim superseded rounds: post={post_bytes}, sibling={sibling_bytes}, baseline={baseline_bytes}"
        );
        for h in &old_outputs {
            assert!(
                db.read_multimodal_blob(*h).is_err(),
                "superseded v1.12.0 output {h:?} must be reclaimed"
            );
        }
        for h in &old_heads {
            assert!(
                db.reconstruct_messages(*h).is_err(),
                "superseded v1.12.0 DAG head {h:?} must be reclaimed"
            );
        }
        assert_eq!(db.read_multimodal_blob(raw_hash)?, raw_bytes);
        for (i, &(tid, sid)) in keys.iter().enumerate() {
            let expected = make_lww_span(tid, sid, i, ROUNDS, 24, 12);
            assert_eq!(
                db.get_trace_spans_hydrated(&tid)?[0].output_text,
                expected.output_text
            );
        }
        assert!(db.verify_integrity()?.is_healthy());
    }

    // Variant B: v1.12.0 store ALREADY compacted AND whose WAL archive + pitr_base ALSO rotated
    // before upgrade — unreachable pre-upgrade `dag_nodes.log` entries and their message chunks
    // must still be queued and reclaimed on upgrade while preserving unreferenced orphan blobs.
    {
        let f = Fixture::new("merkle_lww_v112_already_compacted_b");
        let src_dir = f.0.join("src");
        let chunks_dir = src_dir.join("chunks");
        let src_cfg = || {
            let mut cfg = DbConfig::new(&src_dir);
            cfg.auto_sketch_embeddings = false;
            cfg
        };
        const KEYS: usize = 8;
        const ROUNDS: u64 = 6;
        let keys: Vec<(TraceId, SpanId)> = (0..KEYS)
            .map(|_| (TraceId::new_random(), SpanId::new_random()))
            .collect();
        let mut old_heads = Vec::new();
        let raw_bytes = b"pre-upgrade raw orphan upload after wal rotation";

        {
            let db = TrajectDb::open(src_cfg())?;
            for round in 1..=ROUNDS {
                let batch: Vec<Span> = keys
                    .iter()
                    .enumerate()
                    .map(|(i, &(tid, sid))| make_lww_span(tid, sid, i, round, 16, 12))
                    .collect();
                db.ingest_spans_lww(batch)?;
                db.flush()?;
                if round < ROUNDS {
                    for &(tid, _) in &keys {
                        old_heads.push(db.get_trace_spans(&tid)?[0].context_dag_head.unwrap());
                    }
                }
            }
            db.query("OPTIMIZE TABLE spans")?;
            drop(db);
        }

        let raw_hash = {
            let mut store = MerkleDagStore::open(&chunks_dir)?;
            let h = store.intern_blob(raw_bytes)?;
            store.flush_local_batch(true)?;
            h
        };
        roll_over_wal_archive(&src_dir)?;
        for stale in [
            src_dir.join("lww_reclaim.pending"),
            src_dir.join("lww_reclaim.repacked"),
            src_dir.join("lww_reclaim.epoch"),
            src_dir.join("lww_reclaim.seal"),
            src_dir.join("legacy_uploads.migrated"),
            src_dir.join("legacy_uploads.refs"),
            chunks_dir.join("standalone.refs"),
        ] {
            if stale.exists() {
                fs::remove_file(stale)?;
            }
        }

        let db = TrajectDb::open(src_cfg())?;
        let vac = db.vacuum()?;
        assert_eq!(
            vac.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        for h in &old_heads {
            assert!(
                db.reconstruct_messages(*h).is_err(),
                "unreachable pre-upgrade DAG head {h:?} must be reclaimed even after WAL rotation"
            );
        }
        assert_eq!(db.read_multimodal_blob(raw_hash)?, raw_bytes);
        for (i, &(tid, sid)) in keys.iter().enumerate() {
            let expected = make_lww_span(tid, sid, i, ROUNDS, 16, 12);
            assert_eq!(
                db.get_trace_spans_hydrated(&tid)?[0].output_text,
                expected.output_text
            );
        }
        assert!(db.verify_integrity()?.is_healthy());
    }
    Ok(())
}

/// Regression test: an unrelated GDPR `DELETE USER` between `BACKUP TO B` and routine LWW
/// `VACUUM` must NOT disable `RESTORE PITR ... BASE` for unrelated LWW-reclaimed spans, while
/// still strictly excluding the erased user's chunks and DAG nodes from the merged backup.
/// Also verifies that WAL-replayed purges at open do not rotate `lww_reclaim.epoch`.
#[test]
fn pitr_base_restore_succeeds_after_unrelated_gdpr_erasure_and_lww_vacuum() -> Result<()> {
    let f = Fixture::new("lww_pitr_base_unrelated_gdpr");
    fs::create_dir_all(&f.0)?;
    let src_dir = f.0.join("src");
    let backup_dir = f.0.join("backup_b");
    let restored_ok = f.0.join("restored_x_v1");
    let restored_pre_del = f.0.join("restored_pre_del");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());

    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_anchor = TraceId::new_random();
    let sid_anchor = SpanId::new_random();
    let tid_other = TraceId::new_random();
    let sid_other = SpanId::new_random();

    let mut x_v1 = make_lww_span(tid_x, sid_x, 1, 1, 24, 12);
    x_v1.user_id = "alice".into();
    let mut x_v2 = make_lww_span(tid_x, sid_x, 1, 2, 24, 12);
    x_v2.user_id = "alice".into();
    let mut anchor = make_lww_span(tid_anchor, sid_anchor, 2, 1, 24, 12);
    anchor.user_id = "anchor".into();
    let mut other_span = make_lww_span(tid_other, sid_other, 3, 1, 24, 12);
    other_span.user_id = "someone-else".into();

    let (
        lsn_before_other_del,
        lsn_after_other_del,
        x_v1_out_hash,
        other_out_hash,
        other_dag_head,
    ) = {
        let db = TrajectDb::open(cfg.clone())?;
        // 1. Write X v1 into its own flushed WAL segment so only X v1's WAL can roll out later.
        db.ingest_spans_lww(vec![x_v1.clone()])?;
        db.flush()?;
        let logs_through_x_v1 = list_wal_archive_files(&src_dir)?;
        assert!(!logs_through_x_v1.is_empty());
        let x_hash = db.get_trace_spans(&tid_x)?[0]
            .output_blob_ref
            .expect("x v1 output ref");

        // 2. Write lineage anchor + `someone-else` into a later WAL segment, then BACKUP TO B.
        db.ingest_spans_lww(vec![anchor.clone(), other_span.clone()])?;
        db.flush()?;
        let o_stored = db.get_trace_spans(&tid_other)?[0].clone();
        let o_hash = o_stored.output_blob_ref.expect("other output ref");
        let o_head = o_stored.context_dag_head.expect("other dag head");
        db.backup_to(&backup_dir)?;
        let lsn_before_del = db.wal_last_lsn();
        let ep = fs::read(src_dir.join("lww_reclaim.epoch"))?;

        // 3. Unrelated GDPR erasure `DELETE USER 'someone-else'` while X is still at v1.
        db.delete_user_data("someone-else")?;
        let lsn_after_del = db.wal_last_lsn();
        assert_eq!(
            fs::read(src_dir.join("lww_reclaim.epoch"))?,
            ep,
            "erasure within journal cap must preserve lww_reclaim.epoch"
        );
        assert!(
            src_dir.join("chunks").join("purge.pending").is_file(),
            "erasure must write chunks/purge.pending to block BASE merge until GDPR VACUUM publishes"
        );
        assert!(
            !src_dir.join("lww_reclaim.erased").exists(),
            "queue_purge must not eagerly populate lww_reclaim.erased before sweep publish"
        );
        drop(db);

        // 4. Reopen (WAL-replaying purge record if above flushed_lsn): must NOT rotate epoch!
        let db = TrajectDb::open(cfg.clone())?;
        assert_eq!(
            fs::read(src_dir.join("lww_reclaim.epoch"))?,
            ep,
            "reopen/WAL replay after purge must not rotate lww_reclaim.epoch"
        );

        // 5. Rewrite X to v2, OPTIMIZE, let X v1's WAL segment rotate out, then VACUUM.
        db.ingest_spans_lww(vec![x_v2.clone()])?;
        db.flush()?;
        db.query("OPTIMIZE TABLE spans")?;
        for old_wal in &logs_through_x_v1 {
            if old_wal.exists() {
                fs::remove_file(old_wal)?;
            }
        }
        let vac = db.vacuum()?;
        assert_eq!(
            vac.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert_eq!(
            fs::read(src_dir.join("lww_reclaim.epoch"))?,
            ep,
            "VACUUM sweeping unrelated erasure + LWW must keep lww_reclaim.epoch"
        );
        assert!(
            src_dir.join("lww_reclaim.erased").is_file(),
            "VACUUM publish must append dropped_purge hashes to lww_reclaim.erased"
        );
        assert!(db.read_multimodal_blob(x_hash).is_err());
        assert!(db.read_multimodal_blob(o_hash).is_err());
        assert!(db.reconstruct_messages(o_head).is_err());
        drop(db);
        (lsn_before_del, lsn_after_del, x_hash, o_hash, o_head)
    };

    // Negative GDPR control: restoring to `lsn_before_other_del` where `someone-else` was still
    // live MUST refuse to resurrect `someone-else`'s erased payloads from backup B.
    let err_pre_del = TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_dir,
        &restored_pre_del,
        lsn_before_other_del,
        None,
    );
    assert!(
        err_pre_del.is_err(),
        "restoring to an LSN where the GDPR-erased user was still live must refuse to resurrect erased payloads"
    );
    assert!(!restored_pre_del.exists());

    // Positive availability control: restoring to `lsn_after_other_del` (where `someone-else` is
    // already deleted and Alice's span X is still at v1) MUST SUCCEED by merging X v1 from B
    // while strictly excluding `someone-else`'s GDPR-erased chunks and DAG nodes!
    let _ = x_v1_out_hash;
    TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_dir,
        &restored_ok,
        lsn_after_other_del,
        None,
    )?;
    let mut rcfg = DbConfig::new(&restored_ok);
    rcfg.auto_sketch_embeddings = false;
    let restored = TrajectDb::open(rcfg)?;
    let got_x = restored.get_trace_spans_hydrated(&tid_x)?;
    assert_eq!(got_x.len(), 1);
    assert_eq!(got_x[0].output_text, x_v1.output_text);
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_anchor)?[0].output_text,
        anchor.output_text
    );
    assert!(
        restored.get_trace_spans(&tid_other)?.is_empty(),
        "erased user must stay deleted in restored target"
    );
    assert!(
        restored.read_multimodal_blob(other_out_hash).is_err(),
        "GDPR-erased output chunk must NOT be merged from backup into restored target"
    );
    assert!(
        restored.reconstruct_messages(other_dag_head).is_err(),
        "GDPR-erased DAG node must NOT be merged from backup into restored target"
    );
    assert!(restored.verify_integrity()?.is_healthy());
    Ok(())
}

/// Regression test (content-shared hashes across GDPR erasure + subsequent LWW reclaim):
/// Alice and Bob share identical output bytes AND identical context DAG messages (`h_out`, `h_dag`),
/// while Bob also owns an unshared payload (`b_out`, `b_dag`).
/// 1. Backup BASE B.
/// 2. `DELETE USER 'bob'` + GDPR `VACUUM`: keeps `h_out`/`h_dag` live for Alice and physically
///    drops only Bob's unshared `b_out`/`b_dag`, so ONLY `b_out`/`b_dag` enter `lww_reclaim.erased`.
/// 3. Alice later rewrites `X` from `v1` to `v2` and routine LWW `VACUUM` reclaims `h_out`/`h_dag`.
/// 4. `RESTORE PITR ... BASE B` to an LSN where Bob is deleted and Alice's `X` is still `v1`
///    MUST SUCCEED and hydrate Alice's `X=v1` output + context messages while keeping Bob's
///    unshared erased payloads (`b_out`/`b_dag`) excluded.
#[test]
fn pitr_base_restore_preserves_content_shared_chunks_and_dag_after_gdpr_and_lww_vacuum()
-> Result<()> {
    let f = Fixture::new("lww_pitr_base_shared_hash_gdpr");
    fs::create_dir_all(&f.0)?;
    let src_dir = f.0.join("src");
    let backup_dir = f.0.join("backup_b");
    let restored_ok = f.0.join("restored_alice_x_v1");
    let restored_pre_bob = f.0.join("restored_pre_bob");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());

    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_anchor = TraceId::new_random();
    let sid_anchor = SpanId::new_random();
    let tid_bob_shared = TraceId::new_random();
    let sid_bob_shared = SpanId::new_random();
    let tid_bob_unique = TraceId::new_random();
    let sid_bob_unique = SpanId::new_random();

    // Alice's X=v1 and Bob's `bob_shared` have byte-identical output AND context messages.
    let mut x_v1 = make_lww_span(tid_x, sid_x, 10, 1, 24, 12);
    x_v1.user_id = "alice".into();
    let mut x_v2 = make_lww_span(tid_x, sid_x, 10, 2, 24, 12);
    x_v2.user_id = "alice".into();

    let mut bob_shared = make_lww_span(tid_bob_shared, sid_bob_shared, 10, 1, 24, 12);
    bob_shared.user_id = "bob".into();
    bob_shared.output_text = x_v1.output_text.clone();
    bob_shared.input_messages = x_v1.input_messages.clone();

    let mut bob_unique = make_lww_span(tid_bob_unique, sid_bob_unique, 11, 1, 24, 12);
    bob_unique.user_id = "bob".into();

    let mut anchor = make_lww_span(tid_anchor, sid_anchor, 12, 1, 24, 12);
    anchor.user_id = "anchor".into();

    let (lsn_before_bob_del, lsn_after_bob_del, bob_unique_out, bob_unique_dag) = {
        let db = TrajectDb::open(cfg.clone())?;

        // 1. Write Alice's X=v1 + Bob's shared & unique spans in WAL segment #1 so all WAL
        //    references to the shared content can roll out together after backup.
        db.ingest_spans_lww(vec![x_v1.clone(), bob_shared.clone(), bob_unique.clone()])?;
        db.flush()?;
        let logs_through_shared = list_wal_archive_files(&src_dir)?;
        assert!(!logs_through_shared.is_empty());
        let x_v1_stored = db.get_trace_spans(&tid_x)?[0].clone();
        let shared_out_hash = x_v1_stored.output_blob_ref.expect("shared output hash");
        let shared_dag_head = x_v1_stored.context_dag_head.expect("shared dag head");
        let bob_shared_stored = db.get_trace_spans(&tid_bob_shared)?[0].clone();
        assert_eq!(
            bob_shared_stored.output_blob_ref,
            Some(shared_out_hash),
            "test precondition: Alice and Bob must share the exact same output chunk hash"
        );
        assert_eq!(
            bob_shared_stored.context_dag_head,
            Some(shared_dag_head),
            "test precondition: Alice and Bob must share the exact same context DAG head"
        );
        let bob_unique_stored = db.get_trace_spans(&tid_bob_unique)?[0].clone();
        let b_out = bob_unique_stored.output_blob_ref.expect("bob unique output");
        let b_dag = bob_unique_stored.context_dag_head.expect("bob unique dag");
        assert_ne!(b_out, shared_out_hash);
        assert_ne!(b_dag, shared_dag_head);

        // 2. Write unrelated lineage anchor in WAL segment #2, then BACKUP TO B.
        db.ingest_spans_lww(vec![anchor.clone()])?;
        db.flush()?;

        db.backup_to(&backup_dir)?;
        let lsn_before_del = db.wal_last_lsn();
        let ep = fs::read(src_dir.join("lww_reclaim.epoch"))?;

        // 3. `DELETE USER 'bob'` while Alice's X=v1 is still live, then GDPR `VACUUM`.
        db.delete_user_data("bob")?;
        let lsn_after_del = db.wal_last_lsn();
        assert!(src_dir.join("chunks").join("purge.pending").is_file());
        assert!(!src_dir.join("lww_reclaim.erased").exists());

        let vac_gdpr = db.vacuum()?;
        assert_eq!(
            vac_gdpr.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert_eq!(fs::read(src_dir.join("lww_reclaim.epoch"))?, ep);
        assert!(!src_dir.join("chunks").join("purge.pending").exists());
        assert!(src_dir.join("lww_reclaim.erased").is_file());

        // Bob's unique payloads were physically dropped; Alice's shared payloads stayed live.
        assert!(db.read_multimodal_blob(b_out).is_err());
        assert!(db.reconstruct_messages(b_dag).is_err());
        assert!(db.read_multimodal_blob(shared_out_hash).is_ok());
        assert!(db.reconstruct_messages(shared_dag_head).is_ok());

        // 4. Alice rewrites X to v2 (different output & context), WAL segment #1 rotates out
        //    (keeping anchor's WAL segment #2 for backup lineage), then routine LWW `VACUUM`
        //    physically reclaims `shared_out_hash` & `shared_dag_head`.
        db.ingest_spans_lww(vec![x_v2.clone()])?;
        db.flush()?;
        db.query("OPTIMIZE TABLE spans")?;
        for old_wal in &logs_through_shared {
            if old_wal.exists() {
                fs::remove_file(old_wal)?;
            }
        }
        let vac_lww = db.vacuum()?;
        assert_eq!(
            vac_lww.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert_eq!(fs::read(src_dir.join("lww_reclaim.epoch"))?, ep);
        assert!(
            db.read_multimodal_blob(shared_out_hash).is_err(),
            "LWW VACUUM must reclaim Alice's superseded output chunk"
        );
        assert!(
            db.reconstruct_messages(shared_dag_head).is_err(),
            "LWW VACUUM must reclaim Alice's superseded context DAG head"
        );
        drop(db);
        (lsn_before_del, lsn_after_del, b_out, b_dag)
    };

    // Negative GDPR control: restoring to `lsn_before_bob_del` must refuse to resurrect Bob's
    // unshared erased payload `b_out`/`b_dag`.
    let err_pre_bob = TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_dir,
        &restored_pre_bob,
        lsn_before_bob_del,
        None,
    );
    let err_msg = err_pre_bob
        .expect_err("restoring before DELETE USER bob must refuse to resurrect Bob's unshared erased payloads")
        .to_string()
        .to_ascii_lowercase();
    assert!(
        err_msg.contains("not found") || err_msg.contains("missing"),
        "expected missing-payload hydration error for erased Bob payload, got: {err_msg}"
    );
    assert!(!restored_pre_bob.exists());

    // Positive availability control: restoring to `lsn_after_bob_del` (where Bob is deleted and
    // Alice's X is still at v1) MUST SUCCEED by merging the content-shared chunks & DAG nodes
    // from backup B while strictly excluding Bob's unshared erased payloads!
    TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_dir,
        &restored_ok,
        lsn_after_bob_del,
        None,
    )?;
    let mut rcfg = DbConfig::new(&restored_ok);
    rcfg.auto_sketch_embeddings = false;
    let restored = TrajectDb::open(rcfg)?;
    let got_x = restored.get_trace_spans_hydrated(&tid_x)?;
    assert_eq!(got_x.len(), 1);
    assert_eq!(
        got_x[0].output_text, x_v1.output_text,
        "Alice's X=v1 output must hydrate cleanly from backup B even though it was content-shared with erased Bob"
    );
    assert_eq!(
        got_x[0].input_messages, x_v1.input_messages,
        "Alice's X=v1 context DAG messages must hydrate cleanly from backup B"
    );
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_anchor)?[0].output_text,
        anchor.output_text
    );
    assert!(restored.get_trace_spans(&tid_bob_shared)?.is_empty());
    assert!(restored.get_trace_spans(&tid_bob_unique)?.is_empty());
    assert!(
        restored.read_multimodal_blob(bob_unique_out).is_err(),
        "Bob's unshared erased output chunk must NOT be merged from backup"
    );
    assert!(
        restored.reconstruct_messages(bob_unique_dag).is_err(),
        "Bob's unshared erased DAG node must NOT be merged from backup"
    );
    assert!(restored.verify_integrity()?.is_healthy());
    drop(restored);
    // Verify at the physical chunk-store layer (independent of replayed DELETE USER visibility)
    // that Bob's unshared erased payloads were never merged into `restored_ok/chunks/`.
    let restored_merkle = MerkleDagStore::open(restored_ok.join("chunks"))?;
    assert!(
        restored_merkle.read_blob(bob_unique_out).is_err(),
        "Bob's unshared erased output chunk must be physically absent from restored chunks/"
    );
    assert!(
        restored_merkle.reconstruct_messages(bob_unique_dag).is_err(),
        "Bob's unshared erased DAG node must be physically absent from restored chunks/"
    );
    Ok(())
}

/// Regression test: a `BACKUP TO B` taken *while* `chunks/purge.pending` exists (after
/// `DELETE USER bob`, before GDPR `VACUUM` runs) captures Bob's full expanded closure—including
/// hashes content-shared with Alice—in `B/chunks/purge.pending`. Once GDPR `VACUUM` keeps those
/// shared hashes live for Alice (recording only Bob's unshared `dropped_purge` in
/// `src/lww_reclaim.erased`) and a later LWW `VACUUM` reclaims Alice's superseded `X=v1`,
/// `RESTORE PITR ... BASE B` MUST still merge the shared hashes from `B` (not blindly exclude
/// `B/chunks/purge.pending`) while keeping Bob's unshared erased payloads physically excluded.
#[test]
fn pitr_base_backup_taken_during_pending_purge_preserves_content_shared_hashes() -> Result<()> {
    let f = Fixture::new("lww_pitr_base_pending_purge_backup");
    fs::create_dir_all(&f.0)?;
    let src_dir = f.0.join("src");
    let backup_dir = f.0.join("backup_pending_purge");
    let restored_ok = f.0.join("restored_alice_x_v1");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());

    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_anchor = TraceId::new_random();
    let sid_anchor = SpanId::new_random();
    let tid_post_bak = TraceId::new_random();
    let sid_post_bak = SpanId::new_random();
    let tid_bob_shared = TraceId::new_random();
    let sid_bob_shared = SpanId::new_random();
    let tid_bob_unique = TraceId::new_random();
    let sid_bob_unique = SpanId::new_random();

    let mut x_v1 = make_lww_span(tid_x, sid_x, 20, 1, 24, 12);
    x_v1.user_id = "alice".into();
    let mut x_v2 = make_lww_span(tid_x, sid_x, 20, 2, 24, 12);
    x_v2.user_id = "alice".into();

    let mut bob_shared = make_lww_span(tid_bob_shared, sid_bob_shared, 20, 1, 24, 12);
    bob_shared.user_id = "bob".into();
    bob_shared.output_text = x_v1.output_text.clone();
    bob_shared.input_messages = x_v1.input_messages.clone();

    let mut bob_unique = make_lww_span(tid_bob_unique, sid_bob_unique, 21, 1, 24, 12);
    bob_unique.user_id = "bob".into();

    let mut anchor = make_lww_span(tid_anchor, sid_anchor, 22, 1, 24, 12);
    anchor.user_id = "anchor".into();

    let mut post_bak = make_lww_span(tid_post_bak, sid_post_bak, 23, 1, 24, 12);
    post_bak.user_id = "anchor".into();

    let (target_lsn, bob_unique_out, bob_unique_dag) = {
        let db = TrajectDb::open(cfg.clone())?;

        // WAL segment #1 holds Alice X=v1 + Bob's shared & unique spans.
        db.ingest_spans_lww(vec![x_v1.clone(), bob_shared.clone(), bob_unique.clone()])?;
        db.flush()?;
        let logs_through_shared = list_wal_archive_files(&src_dir)?;
        assert!(!logs_through_shared.is_empty());

        let x_v1_stored = db.get_trace_spans(&tid_x)?[0].clone();
        let shared_out = x_v1_stored.output_blob_ref.expect("shared output");
        let shared_dag = x_v1_stored.context_dag_head.expect("shared dag");
        let bob_shared_stored = db.get_trace_spans(&tid_bob_shared)?[0].clone();
        assert_eq!(bob_shared_stored.output_blob_ref, Some(shared_out));
        assert_eq!(bob_shared_stored.context_dag_head, Some(shared_dag));
        let bob_unique_stored = db.get_trace_spans(&tid_bob_unique)?[0].clone();
        let b_out = bob_unique_stored.output_blob_ref.expect("bob unique out");
        let b_dag = bob_unique_stored.context_dag_head.expect("bob unique dag");

        // WAL segment #2 holds lineage anchor + `DELETE USER 'bob'` (leaving purge.pending!).
        db.ingest_spans_lww(vec![anchor.clone()])?;
        db.delete_user_data("bob")?;
        assert!(src_dir.join("chunks").join("purge.pending").is_file());

        // Take BACKUP TO B *while* chunks/purge.pending exists (it contains `shared_out` & `shared_dag`!).
        db.backup_to(&backup_dir)?;
        assert!(
            backup_dir.join("chunks").join("purge.pending").is_file(),
            "test precondition: backup B must capture chunks/purge.pending"
        );

        // Write a post-backup span so RESTORE PITR exercises WAL replay after `base_lsn`.
        db.ingest_spans_lww(vec![post_bak.clone()])?;
        db.flush()?;
        let lsn_target = db.wal_last_lsn();

        // GDPR VACUUM keeps shared hashes live for Alice and drops only Bob's unshared hashes.
        let vac_gdpr = db.vacuum()?;
        assert_eq!(
            vac_gdpr.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert!(!src_dir.join("chunks").join("purge.pending").exists());
        assert!(db.read_multimodal_blob(b_out).is_err());
        assert!(db.read_multimodal_blob(shared_out).is_ok());
        assert!(db.reconstruct_messages(shared_dag).is_ok());

        // Alice rewrites X to v2, WAL segment #1 rotates out, routine LWW VACUUM reclaims shared hashes.
        db.ingest_spans_lww(vec![x_v2.clone()])?;
        db.flush()?;
        db.query("OPTIMIZE TABLE spans")?;
        for old_wal in &logs_through_shared {
            if old_wal.exists() {
                fs::remove_file(old_wal)?;
            }
        }
        let vac_lww = db.vacuum()?;
        assert_eq!(
            vac_lww.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert!(db.read_multimodal_blob(shared_out).is_err());
        assert!(db.reconstruct_messages(shared_dag).is_err());
        drop(db);
        (lsn_target, b_out, b_dag)
    };

    TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_dir,
        &restored_ok,
        target_lsn,
        None,
    )?;
    let mut rcfg = DbConfig::new(&restored_ok);
    rcfg.auto_sketch_embeddings = false;
    let restored = TrajectDb::open(rcfg)?;
    let got_x = restored.get_trace_spans_hydrated(&tid_x)?;
    assert_eq!(got_x.len(), 1);
    assert_eq!(got_x[0].output_text, x_v1.output_text);
    assert_eq!(got_x[0].input_messages, x_v1.input_messages);
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_post_bak)?[0].output_text,
        post_bak.output_text
    );
    assert!(restored.get_trace_spans(&tid_bob_unique)?.is_empty());
    assert!(restored.verify_integrity()?.is_healthy());
    drop(restored);

    let restored_merkle = MerkleDagStore::open(restored_ok.join("chunks"))?;
    assert!(
        restored_merkle.read_blob(bob_unique_out).is_err(),
        "Bob's unshared erased output chunk must stay physically excluded"
    );
    assert!(
        restored_merkle.reconstruct_messages(bob_unique_dag).is_err(),
        "Bob's unshared erased DAG node must stay physically excluded"
    );
    Ok(())
}

/// Regression test: if Bob is the sole holder of content-addressed chunks and multi-message DAG
/// nodes (e.g. a shared system prompt prefix + output) captured in a pre-erasure `BACKUP TO B`,
/// Bob is GDPR-erased and swept (recording those hashes in `lww_reclaim.erased`), and later Alice
/// durably writes byte-identical content (re-interning and syncing those hashes),
/// `lww_reclaim.erased` MUST durably prune only the re-created hashes (across restart) so a
/// subsequent Alice overwrite + LWW `VACUUM` + `RESTORE PITR ... BASE B` succeeds for Alice's
/// live LSN while Bob's unshared erased payloads—which ARE physically present in backup B—stay
/// strictly excluded (both pre-delete and post-recreate).
#[test]
fn pitr_base_restore_succeeds_after_gdpr_erased_content_is_recreated_by_another_user()
-> Result<()> {
    let f = Fixture::new("lww_pitr_base_recreated_gdpr_hash");
    fs::create_dir_all(&f.0)?;
    let src_dir = f.0.join("src");
    let backup_dir = f.0.join("backup_pre_gdpr");
    let assembled_src = f.0.join("assembled_src");
    let restored_pre_bob = f.0.join("restored_pre_bob");
    let restored_ok = f.0.join("restored_alice_v1");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());

    let tid_bob_prompt = TraceId::new_random();
    let sid_bob_prompt = SpanId::new_random();
    let tid_bob_other = TraceId::new_random();
    let sid_bob_other = SpanId::new_random();
    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let tid_anchor = TraceId::new_random();
    let sid_anchor = SpanId::new_random();

    let shared_msgs = vec![
        ChatMessage::new(
            "system",
            format!("sys-prompt-{}", pseudo_payload(777_001, 16)),
        ),
        ChatMessage::new("user", format!("user-turn-{}", pseudo_payload(777_002, 16))),
    ];
    let shared_output = format!("shared-out-{}", pseudo_payload(777_003, 24));

    let mut bob_prompt = make_lww_span(tid_bob_prompt, sid_bob_prompt, 30, 1, 24, 12);
    bob_prompt.user_id = "bob".into();
    bob_prompt.input_messages = shared_msgs.clone();
    bob_prompt.output_text = shared_output.clone();

    let mut bob_other = make_lww_span(tid_bob_other, sid_bob_other, 31, 1, 24, 12);
    bob_other.user_id = "bob".into();

    let mut alice_v1 = make_lww_span(tid_alice, sid_alice, 32, 1, 24, 12);
    alice_v1.user_id = "alice".into();
    alice_v1.input_messages = shared_msgs.clone();
    alice_v1.output_text = shared_output.clone();

    let mut alice_v2 = make_lww_span(tid_alice, sid_alice, 32, 2, 24, 12);
    alice_v2.user_id = "alice".into();

    let mut anchor = make_lww_span(tid_anchor, sid_anchor, 33, 1, 24, 12);
    anchor.user_id = "anchor".into();

    let (lsn_before_bob_del, lsn_alice_v1, bob_other_out, bob_other_dag) = {
        let db = TrajectDb::open(cfg.clone())?;

        // 1. Bob is the sole holder of `shared_msgs` (2-node DAG) + `shared_output` + `bob_other`.
        db.ingest_spans_lww(vec![bob_prompt.clone(), bob_other.clone()])?;
        db.flush()?;
        let bp_stored = db.get_trace_spans(&tid_bob_prompt)?[0].clone();
        let prompt_out = bp_stored.output_blob_ref.expect("prompt out");
        let prompt_dag = bp_stored.context_dag_head.expect("prompt dag");
        let bo_stored = db.get_trace_spans(&tid_bob_other)?[0].clone();
        let b_other_out = bo_stored.output_blob_ref.expect("bob other out");
        let b_other_dag = bo_stored.context_dag_head.expect("bob other dag");

        // Write lineage anchor, then take pre-GDPR `BACKUP TO backup_dir` so `bob_other_out` and
        // `bob_other_dag` ARE physically inside `backup_dir` (non-vacuous exclusion test!).
        db.ingest_spans_lww(vec![anchor.clone()])?;
        db.flush()?;
        db.backup_to(&backup_dir)?;
        let lsn_pre_del = db.wal_last_lsn();
        let bak_merkle = MerkleDagStore::open(backup_dir.join("chunks"))?;
        assert!(
            bak_merkle.read_blob(b_other_out).is_ok()
                && bak_merkle.reconstruct_messages(b_other_dag).is_ok(),
            "test precondition: backup_dir must physically contain Bob's unshared payloads"
        );
        drop(bak_merkle);

        // 2. GDPR-erase Bob and VACUUM so ALL of Bob's hashes enter `lww_reclaim.erased`.
        db.delete_user_data("bob")?;
        let vac_gdpr = db.vacuum()?;
        assert_eq!(
            vac_gdpr.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert!(db.read_multimodal_blob(prompt_out).is_err());
        assert!(db.reconstruct_messages(prompt_dag).is_err());
        assert!(db.read_multimodal_blob(b_other_out).is_err());
        assert!(src_dir.join("lww_reclaim.erased").is_file());
        let ep = fs::read(src_dir.join("lww_reclaim.epoch"))?;

        // 3. Alice later writes byte-identical `shared_msgs` + `shared_output` (durably
        //    re-interning and syncing the output chunk, both message chunks, and both DAG nodes).
        db.ingest_spans_lww(vec![alice_v1.clone()])?;
        let lsn_v1 = db.wal_last_lsn();
        db.flush()?;
        let alice_stored = db.get_trace_spans(&tid_alice)?[0].clone();
        assert_eq!(alice_stored.output_blob_ref, Some(prompt_out));
        assert_eq!(alice_stored.context_dag_head, Some(prompt_dag));
        drop(db);

        // 4. Reopen across restart to verify durable `lww_reclaim.erased` pruning on disk, and
        //    ship WAL segments through `lsn_v1` into `assembled_src/wal_archive/`.
        let db = TrajectDb::open(cfg.clone())?;
        assert_eq!(fs::read(src_dir.join("lww_reclaim.epoch"))?, ep);
        fs::create_dir_all(assembled_src.join("wal_archive"))?;
        fs::create_dir_all(assembled_src.join("wal"))?;
        let shipped_logs = list_wal_archive_files(&src_dir)?;
        assert!(!shipped_logs.is_empty());
        for log_path in &shipped_logs {
            fs::copy(
                log_path,
                assembled_src
                    .join("wal_archive")
                    .join(log_path.file_name().unwrap()),
            )?;
        }

        // 5. Alice rewrites to v2, local WAL archive segments rotate out on live `src`, and
        //    routine LWW VACUUM physically reclaims the re-created chunks & DAG nodes.
        db.ingest_spans_lww(vec![alice_v2.clone()])?;
        db.flush()?;
        db.query("OPTIMIZE TABLE spans")?;
        for old_wal in &shipped_logs {
            if old_wal.exists() {
                fs::remove_file(old_wal)?;
            }
        }
        let vac_lww = db.vacuum()?;
        assert_eq!(
            vac_lww.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert_eq!(fs::read(src_dir.join("lww_reclaim.epoch"))?, ep);
        assert!(db.read_multimodal_blob(prompt_out).is_err());
        assert!(db.reconstruct_messages(prompt_dag).is_err());
        drop(db);

        // Assemble WAL source with post-LWW-VACUUM `chunks/`, `kms/`, and `lww_reclaim.*`.
        fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
            fs::create_dir_all(dst)?;
            for entry in fs::read_dir(src)? {
                let entry = entry?;
                let to = dst.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    copy_tree(&entry.path(), &to)?;
                } else {
                    fs::copy(entry.path(), &to)?;
                }
            }
            Ok(())
        }
        copy_tree(&src_dir.join("chunks"), &assembled_src.join("chunks"))?;
        if src_dir.join("kms").is_dir() {
            copy_tree(&src_dir.join("kms"), &assembled_src.join("kms"))?;
        }
        for name in [
            "lww_reclaim.repacked",
            "lww_reclaim.epoch",
            "lww_reclaim.seal",
            "lww_reclaim.erased",
            "legacy_uploads.refs",
            "legacy_uploads.migrated",
        ] {
            let p = src_dir.join(name);
            if p.is_file() {
                fs::copy(&p, assembled_src.join(name))?;
            }
        }
        (lsn_pre_del, lsn_v1, b_other_out, b_other_dag)
    };

    // Negative GDPR control: restoring to `lsn_before_bob_del` MUST fail closed because Bob's
    // unshared `bob_other_out`/`bob_other_dag` (physically present in `backup_dir`!) remain
    // excluded in `lww_reclaim.erased`.
    let err_pre_bob = TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &assembled_src,
        &backup_dir,
        &restored_pre_bob,
        lsn_before_bob_del,
        None,
    );
    let err_msg = err_pre_bob
        .expect_err("restoring before DELETE USER bob must refuse to resurrect Bob's unshared erased payloads")
        .to_string()
        .to_ascii_lowercase();
    assert!(
        err_msg.contains("not found") || err_msg.contains("missing"),
        "expected missing-payload hydration error for erased Bob payload, got: {err_msg}"
    );
    assert!(!restored_pre_bob.exists());

    // Positive availability control: RESTORE PITR ... BASE to `lsn_alice_v1` MUST SUCCEED and
    // hydrate Alice's full 2-turn context DAG and output text cleanly, while `bob_other` stays
    // physically absent despite being physically present in `backup_dir`!
    TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &assembled_src,
        &backup_dir,
        &restored_ok,
        lsn_alice_v1,
        None,
    )?;
    let mut rcfg = DbConfig::new(&restored_ok);
    rcfg.auto_sketch_embeddings = false;
    let restored = TrajectDb::open(rcfg)?;
    let got_alice = restored.get_trace_spans_hydrated(&tid_alice)?;
    assert_eq!(got_alice.len(), 1);
    assert_eq!(got_alice[0].output_text, shared_output);
    assert_eq!(got_alice[0].input_messages, shared_msgs);
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_anchor)?[0].output_text,
        anchor.output_text
    );
    assert!(restored.get_trace_spans(&tid_bob_prompt)?.is_empty());
    assert!(restored.get_trace_spans(&tid_bob_other)?.is_empty());
    assert!(restored.verify_integrity()?.is_healthy());
    drop(restored);

    let restored_merkle = MerkleDagStore::open(restored_ok.join("chunks"))?;
    assert!(
        restored_merkle.read_blob(bob_other_out).is_err(),
        "Bob's unshared erased output chunk must remain physically excluded even though it is in backup_dir"
    );
    assert!(
        restored_merkle.reconstruct_messages(bob_other_dag).is_err(),
        "Bob's unshared erased DAG node must remain physically excluded even though it is in backup_dir"
    );
    Ok(())
}

/// Security regression test: a dangling client-supplied reference (e.g. `put_sensor_frame` with
/// `modal_blob_refs` naming Bob's GDPR-erased hash while another user's purge is pending so
/// `needs_reference_tracking()` is active) MUST NOT prune that hash from `lww_reclaim.erased`,
/// and `RESTORE PITR ... BASE B` (to either a pre-delete LSN or a post-frame LSN) MUST NEVER
/// restore Bob's erased bytes from a pre-erasure backup B.
#[test]
fn dangling_sensor_frame_ref_cannot_prune_gdpr_erased_hash_from_base_restore() -> Result<()> {
    let f = Fixture::new("lww_pitr_base_dangling_sensor_ref");
    fs::create_dir_all(&f.0)?;
    let src_dir = f.0.join("src");
    let backup_dir = f.0.join("backup_pre_bob");
    let restored_pre_bob = f.0.join("restored_pre_bob");
    let restored_post_frame = f.0.join("restored_post_frame");
    let restored_alice_ok = f.0.join("restored_alice_ok");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());

    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_bob = TraceId::new_random();
    let sid_bob = SpanId::new_random();
    let tid_charlie = TraceId::new_random();
    let sid_charlie = SpanId::new_random();
    let tid_anchor = TraceId::new_random();
    let sid_anchor = SpanId::new_random();

    let mut x_v1 = make_lww_span(tid_x, sid_x, 40, 1, 24, 12);
    x_v1.user_id = "alice".into();
    let mut x_v2 = make_lww_span(tid_x, sid_x, 40, 2, 24, 12);
    x_v2.user_id = "alice".into();
    let mut bob_span = make_lww_span(tid_bob, sid_bob, 41, 1, 24, 12);
    bob_span.user_id = "bob".into();
    let mut charlie_span = make_lww_span(tid_charlie, sid_charlie, 42, 1, 24, 12);
    charlie_span.user_id = "charlie".into();
    let mut anchor = make_lww_span(tid_anchor, sid_anchor, 43, 1, 24, 12);
    anchor.user_id = "anchor".into();

    let (lsn_before_bob_del, lsn_after_charlie_del, lsn_after_frame, bob_out) = {
        let db = TrajectDb::open(cfg.clone())?;

        // 1. Write Alice X=v1 in WAL segment #1 so it can roll out for LWW VACUUM later.
        db.ingest_spans_lww(vec![x_v1.clone()])?;
        db.flush()?;
        let logs_through_x_v1 = list_wal_archive_files(&src_dir)?;
        assert!(!logs_through_x_v1.is_empty());

        // 2. Write Bob, Charlie, and lineage anchor in WAL segment #2, then BACKUP TO B.
        db.ingest_spans_lww(vec![bob_span.clone(), charlie_span.clone(), anchor.clone()])?;
        db.flush()?;
        let bob_out_hash = db.get_trace_spans(&tid_bob)?[0]
            .output_blob_ref
            .expect("bob output ref");
        db.backup_to(&backup_dir)?;
        let lsn_pre_del = db.wal_last_lsn();
        let bak_merkle = MerkleDagStore::open(backup_dir.join("chunks"))?;
        assert!(
            bak_merkle.read_blob(bob_out_hash).is_ok(),
            "test precondition: backup B must physically contain Bob's erased output chunk"
        );
        drop(bak_merkle);

        // 3. GDPR-erase Bob and VACUUM so `bob_out_hash` is physically dropped and journaled in
        //    `lww_reclaim.erased`.
        db.delete_user_data("bob")?;
        let vac_bob = db.vacuum()?;
        assert_eq!(
            vac_bob.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert!(db.read_multimodal_blob(bob_out_hash).is_err());

        // 4. Trigger another pending purge (`DELETE USER 'charlie'`) so
        //    `db.merkle.needs_reference_tracking()` is `true`, then submit a dangling
        //    `SensorFrame` referencing Bob's physically absent `bob_out_hash`.
        db.delete_user_data("charlie")?;
        let lsn_post_charlie_del = db.wal_last_lsn();
        assert!(src_dir.join("chunks").join("purge.pending").is_file());
        let mut modal_blob_refs = BTreeMap::new();
        modal_blob_refs.insert("cam_rgb".to_string(), bob_out_hash);
        db.put_sensor_frame(trajectdb::SensorFrame {
            frame_id: "dangling-frame-1".to_string(),
            embodiment_id: "bot-1".to_string(),
            episode_id: "ep-1".to_string(),
            trace_id: TraceId::new_random(),
            step_index: 0,
            timestamp_ns: 1_700_000_005_000_000_000,
            control_hz: 30.0,
            joint_positions: vec![0.0],
            joint_velocities: vec![0.0],
            joint_torques: vec![0.0],
            ee_pose: [0.0; 7],
            action_chunk: vec![0.0],
            modal_blob_refs,
            task_instruction: "probe dangling ref".to_string(),
            vla_latency_ms: 1.0,
            safety_interlock_triggered: false,
            battery_pct: 95.0,
            thermal_c: 35.0,
            reward: None,
            is_terminal: false,
            attributes: BTreeMap::new(),
        })?;
        db.flush()?;
        let lsn_post_frame = db.wal_last_lsn();

        // 5. Sweep Charlie's purge + Alice's LWW overwrite (`X=v2`), rotate out `X=v1`'s WAL,
        //    and run VACUUM so `lww_reclaim.repacked` is present and `chunks/purge.pending` is
        //    cleared while `bob_out_hash` MUST remain in `lww_reclaim.erased`.
        db.ingest_spans_lww(vec![x_v2.clone()])?;
        db.flush()?;
        db.query("OPTIMIZE TABLE spans")?;
        for old_wal in &logs_through_x_v1 {
            if old_wal.exists() {
                fs::remove_file(old_wal)?;
            }
        }
        let vac_final = db.vacuum()?;
        assert_eq!(
            vac_final.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert!(!src_dir.join("chunks").join("purge.pending").exists());
        let erased_bytes = fs::read(src_dir.join("lww_reclaim.erased"))?;
        assert!(
            erased_bytes
                .as_chunks::<36>()
                .0
                .iter()
                .any(|rec| rec[..32] == bob_out_hash.0),
            "dangling SensorFrame reference MUST NOT prune Bob's GDPR-erased hash from lww_reclaim.erased"
        );
        drop(db);
        (lsn_pre_del, lsn_post_charlie_del, lsn_post_frame, bob_out_hash)
    };

    // 1. Pre-delete RESTORE PITR ... BASE B must refuse to resurrect Bob's erased bytes.
    let err_pre_bob = TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_dir,
        &restored_pre_bob,
        lsn_before_bob_del,
        None,
    );
    let err_msg = err_pre_bob
        .expect_err("pre-delete BASE restore must refuse after dangling SensorFrame ref")
        .to_string()
        .to_ascii_lowercase();
    assert!(
        err_msg.contains("not found") || err_msg.contains("missing"),
        "expected missing-payload hydration error for erased Bob payload, got: {err_msg}"
    );
    assert!(!restored_pre_bob.exists());

    // 2. Post-frame RESTORE PITR ... BASE B must NEVER merge or expose Bob's erased bytes to the
    //    dangling SensorFrame (whether PITR refuses the dangling ref or succeeds without merging).
    match TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_dir,
        &restored_post_frame,
        lsn_after_frame,
        None,
    ) {
        Err(_) => assert!(!restored_post_frame.exists()),
        Ok(_) => {
            let mut rcfg = DbConfig::new(&restored_post_frame);
            rcfg.auto_sketch_embeddings = false;
            let restored = TrajectDb::open(rcfg)?;
            assert!(
                restored.read_multimodal_blob(bob_out).is_err(),
                "post-frame BASE restore must NOT expose Bob's erased bytes via dangling ref"
            );
            drop(restored);
            let rm = MerkleDagStore::open(restored_post_frame.join("chunks"))?;
            assert!(
                rm.read_blob(bob_out).is_err(),
                "Bob's erased chunk must be physically absent from post-frame restored chunks/"
            );
        }
    }

    // 3. Positive control: Alice's unrelated X=v1 at `lsn_after_charlie_del` (where both Bob and
    //    Charlie are erased and Alice's X is still v1) still restores cleanly while Bob's erased
    //    chunk stays physically absent.
    TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_dir,
        &restored_alice_ok,
        lsn_after_charlie_del,
        None,
    )?;
    let mut rcfg = DbConfig::new(&restored_alice_ok);
    rcfg.auto_sketch_embeddings = false;
    let restored = TrajectDb::open(rcfg)?;
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_x)?[0].output_text,
        x_v1.output_text
    );
    drop(restored);
    let rm = MerkleDagStore::open(restored_alice_ok.join("chunks"))?;
    assert!(rm.read_blob(bob_out).is_err());
    Ok(())
}

/// Regression test: open-time epoch rotation (`sync_lww_epoch_on_open`, e.g. after an in-place
/// rollback to 1.12.0 that ingested content-identical bytes `H` and replaced `chunks/` while
/// leaving the old `lww_reclaim.erased`/`epoch`/`seal` untouched) MUST clear the live
/// `MerkleDagStore`'s in-memory `erased_journal` when it unlinks `lww_reclaim.erased`.
/// Otherwise, re-erasing `H` in the new epoch without restarting would skip journaling `H`
/// (seeing the stale in-memory entry) and allow a same-epoch `RESTORE PITR ... BASE` to merge
/// the GDPR-erased payload back.
#[test]
fn open_time_epoch_rotation_clears_in_memory_erased_journal_for_new_epoch_erasure() -> Result<()> {
    fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let to = dst.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                copy_tree(&entry.path(), &to)?;
            } else {
                fs::copy(entry.path(), &to)?;
            }
        }
        Ok(())
    }

    let f = Fixture::new("lww_open_rot_clears_mem_erased");
    fs::create_dir_all(&f.0)?;
    let src_dir = f.0.join("src");
    let backup_e2 = f.0.join("backup_e2");
    let restored_pre_dave = f.0.join("restored_pre_dave");
    let restored_after_dave = f.0.join("restored_after_dave");

    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());

    let tid_bob = TraceId::new_random();
    let sid_bob = SpanId::new_random();
    let tid_dave = TraceId::new_random();
    let sid_dave = SpanId::new_random();
    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_anchor = TraceId::new_random();
    let sid_anchor = SpanId::new_random();

    let mut bob_span = make_lww_span(tid_bob, sid_bob, 50, 1, 24, 12);
    bob_span.user_id = "bob".into();
    let mut dave_span = make_lww_span(tid_dave, sid_dave, 50, 1, 24, 12);
    dave_span.user_id = "dave".into();
    dave_span.output_text = bob_span.output_text.clone();
    dave_span.input_messages = bob_span.input_messages.clone();

    let mut x_v1 = make_lww_span(tid_x, sid_x, 51, 1, 24, 12);
    x_v1.user_id = "alice".into();
    let mut x_v2 = make_lww_span(tid_x, sid_x, 51, 2, 24, 12);
    x_v2.user_id = "alice".into();
    let mut anchor = make_lww_span(tid_anchor, sid_anchor, 52, 1, 24, 12);
    anchor.user_id = "anchor".into();

    // 1. Under this release, Bob is GDPR-erased and swept so `H` (`h_out`, `h_dag`) enters
    //    `lww_reclaim.erased` under epoch `ep1`.
    let (h_out, h_dag, ep1_bytes, seal1_bytes, erased1_bytes) = {
        let db = TrajectDb::open(cfg.clone())?;
        db.ingest_spans_lww(vec![bob_span.clone()])?;
        db.flush()?;
        let stored = db.get_trace_spans(&tid_bob)?[0].clone();
        let ho = stored.output_blob_ref.expect("bob output");
        let hd = stored.context_dag_head.expect("bob dag");
        db.delete_user_data("bob")?;
        let vac = db.vacuum()?;
        assert_eq!(
            vac.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        let ep1 = fs::read(src_dir.join("lww_reclaim.epoch"))?;
        let seal1 = fs::read(src_dir.join("lww_reclaim.seal"))?;
        let erased1 = fs::read(src_dir.join("lww_reclaim.erased"))?;
        assert!(erased1.as_chunks::<36>().0.iter().any(|r| r[..32] == ho.0));
        drop(db);
        (ho, hd, ep1, seal1, erased1)
    };

    // 2. Simulate an in-place rollback to 1.12.0: Dave ingests content identical to `H` (and
    //    Alice writes `X=v1`), 1.12.0 replaces `chunks/` in place, and 1.12.0 leaves the old
    //    sibling `lww_reclaim.{epoch,seal,erased}` untouched on disk (seal now invalid because
    //    `chunks/` changed file identity while `lww_reclaim.epoch` kept its old identity).
    let logs_through_x_v1 = {
        let db = TrajectDb::open(cfg.clone())?;
        db.ingest_spans_lww(vec![x_v1.clone(), dave_span.clone()])?;
        db.flush()?;
        let d_stored = db.get_trace_spans(&tid_dave)?[0].clone();
        assert_eq!(d_stored.output_blob_ref, Some(h_out));
        assert_eq!(d_stored.context_dag_head, Some(h_dag));
        let logs = list_wal_archive_files(&src_dir)?;
        drop(db);

        // Restore pre-rollback sibling `lww_reclaim.*` files first (preserving epoch file id),
        // then replace `chunks/` with a fresh directory copy so `chunks_id` changes while
        // `epoch_id` matches `seal1` (exact in-place 1.12.0 repack signature).
        fs::write(src_dir.join("lww_reclaim.epoch"), &ep1_bytes)?;
        fs::write(src_dir.join("lww_reclaim.seal"), &seal1_bytes)?;
        fs::write(src_dir.join("lww_reclaim.erased"), &erased1_bytes)?;
        let chunks_dir = src_dir.join("chunks");
        let chunks_tmp = src_dir.join(".chunks-sim-112");
        let chunks_old = src_dir.join(".chunks-sim-old");
        copy_tree(&chunks_dir, &chunks_tmp)?;
        fs::rename(&chunks_dir, &chunks_old)?;
        fs::rename(&chunks_tmp, &chunks_dir)?;
        fs::remove_dir_all(&chunks_old)?;
        logs
    };

    // 3. Re-upgrade open: loads `{h_out, h_dag}` from old `lww_reclaim.erased`, then
    //    `sync_lww_epoch_on_open` detects the invalid seal, rotates to `ep2 != ep1`, unlinks
    //    `lww_reclaim.erased`, and MUST clear in-memory `erased_journal`!
    let (lsn_before_dave_del, lsn_after_dave_del) = {
        let db = TrajectDb::open(cfg.clone())?;
        let ep2 = fs::read(src_dir.join("lww_reclaim.epoch"))?;
        assert_ne!(
            ep2, ep1_bytes,
            "open-time seal mismatch must rotate lww_reclaim.epoch to a fresh epoch"
        );
        assert!(
            !src_dir.join("lww_reclaim.erased").exists(),
            "open-time epoch rotation must remove old-epoch lww_reclaim.erased"
        );

        // 4. In the SAME live process (no restart!), take same-epoch `BACKUP TO backup_e2`
        //    (containing Dave's `H` and epoch `ep2`), then GDPR-erase Dave and VACUUM!
        db.ingest_spans_lww(vec![anchor.clone()])?;
        db.flush()?;
        db.backup_to(&backup_e2)?;
        let lsn_pre_del = db.wal_last_lsn();
        let bak_m = MerkleDagStore::open(backup_e2.join("chunks"))?;
        assert!(bak_m.read_blob(h_out).is_ok() && bak_m.reconstruct_messages(h_dag).is_ok());
        drop(bak_m);

        db.delete_user_data("dave")?;
        let lsn_post_del = db.wal_last_lsn();
        let vac_dave = db.vacuum()?;
        assert_eq!(
            vac_dave.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert_eq!(fs::read(src_dir.join("lww_reclaim.epoch"))?, ep2);
        // Critical: `h_out` and `h_dag` MUST be written to the new on-disk `lww_reclaim.erased`!
        let new_erased = fs::read(src_dir.join("lww_reclaim.erased"))?;
        assert!(
            new_erased.as_chunks::<36>().0.iter().any(|r| r[..32] == h_out.0),
            "re-erased hash h_out MUST be journaled into new-epoch lww_reclaim.erased"
        );
        assert!(
            new_erased.as_chunks::<36>().0.iter().any(|r| r[..32] == h_dag.0),
            "re-erased hash h_dag MUST be journaled into new-epoch lww_reclaim.erased"
        );

        // Also run a routine LWW VACUUM on Alice's X so `lww_reclaim.repacked` is present.
        db.ingest_spans_lww(vec![x_v2.clone()])?;
        db.flush()?;
        db.query("OPTIMIZE TABLE spans")?;
        for old_wal in &logs_through_x_v1 {
            if old_wal.exists() {
                fs::remove_file(old_wal)?;
            }
        }
        let vac_lww = db.vacuum()?;
        assert_eq!(
            vac_lww.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert_eq!(fs::read(src_dir.join("lww_reclaim.epoch"))?, ep2);
        drop(db);
        (lsn_pre_del, lsn_post_del)
    };

    // 5. Negative GDPR control: restoring to `lsn_before_dave_del` from same-epoch `backup_e2`
    //    MUST fail closed and refuse to resurrect Dave's erased `H`!
    let err_pre_dave = TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_e2,
        &restored_pre_dave,
        lsn_before_dave_del,
        None,
    );
    let err_msg = err_pre_dave
        .expect_err("same-epoch BASE restore before DELETE USER dave must refuse to resurrect H")
        .to_string()
        .to_ascii_lowercase();
    assert!(
        err_msg.contains("not found") || err_msg.contains("missing"),
        "expected missing-payload hydration refusal for Dave's erased H, got: {err_msg}"
    );
    assert!(!restored_pre_dave.exists());

    // Positive availability control: restoring to `lsn_after_dave_del` hydrates Alice's X=v1
    // while Dave's erased `H` stays physically absent from `restored_after_dave/chunks/`.
    TrajectDb::restore_point_in_time_from_backup_with_keyring(
        &src_dir,
        &backup_e2,
        &restored_after_dave,
        lsn_after_dave_del,
        None,
    )?;
    let mut rcfg = DbConfig::new(&restored_after_dave);
    rcfg.auto_sketch_embeddings = false;
    let restored = TrajectDb::open(rcfg)?;
    assert_eq!(
        restored.get_trace_spans_hydrated(&tid_x)?[0].output_text,
        x_v1.output_text
    );
    assert!(restored.get_trace_spans(&tid_dave)?.is_empty());
    drop(restored);
    let rm = MerkleDagStore::open(restored_after_dave.join("chunks"))?;
    assert!(rm.read_blob(h_out).is_err());
    assert!(rm.reconstruct_messages(h_dag).is_err());
    Ok(())
}

#[test]
fn gdpr_erasure_sweeps_superseded_lww_span_payloads_and_redacts_wal() -> Result<()> {
    let f = Fixture::new("gdpr_superseded_lww_erase");
    let db = TrajectDb::open(f.config())?;

    // 1. User erasure path: v1 with unique output (no shared input) -> flush -> v2 overwrite -> flush.
    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let v1_secret = format!("alice-v1-secret-{}", pseudo_payload(0x1111_2222, 32));
    let v2_text = format!("alice-v2-latest-{}", pseudo_payload(0x3333_4444, 32));
    let mut alice_v1 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: v1_secret.clone(),
        start_ns: 1_730_000_000_000_000_001,
        end_ns: 1_730_000_000_000_000_002,
        ..Span::default()
    };
    alice_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    db.ingest_spans_lww(vec![alice_v1])?;
    db.flush()?;

    let h_alice_v1 = db
        .get_trace_spans(&tid_alice)?
        .into_iter()
        .next()
        .and_then(|s| s.output_blob_ref)
        .expect("v1 output must be offloaded to Merkle chunk");

    let mut alice_v2 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: v2_text.clone(),
        start_ns: 1_730_000_000_000_000_003,
        end_ns: 1_730_000_000_000_000_004,
        ..Span::default()
    };
    alice_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![alice_v2])?;
    db.flush()?;

    // 2. Trace purge sibling path: separate trace with v1 -> v2 overwrite.
    let tid_trace_purge = TraceId::new_random();
    let sid_trace_purge = SpanId::new_random();
    let tp_v1_secret = format!("tracepurge-v1-secret-{}", pseudo_payload(0x5555_6666, 32));
    let tp_v2_text = format!("tracepurge-v2-latest-{}", pseudo_payload(0x7777_8888, 32));
    let mut tp_v1 = Span {
        trace_id: tid_trace_purge,
        span_id: sid_trace_purge,
        user_id: "charlie".into(),
        name: "chat".into(),
        output_text: tp_v1_secret.clone(),
        start_ns: 1_730_000_000_000_000_005,
        end_ns: 1_730_000_000_000_000_006,
        ..Span::default()
    };
    tp_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    db.ingest_spans_lww(vec![tp_v1])?;
    db.flush()?;
    let h_tp_v1 = db
        .get_trace_spans(&tid_trace_purge)?
        .into_iter()
        .next()
        .and_then(|s| s.output_blob_ref)
        .expect("trace-purge v1 output must be offloaded");
    let mut tp_v2 = Span {
        trace_id: tid_trace_purge,
        span_id: sid_trace_purge,
        user_id: "charlie".into(),
        name: "chat".into(),
        output_text: tp_v2_text.clone(),
        start_ns: 1_730_000_000_000_000_007,
        end_ns: 1_730_000_000_000_000_008,
        ..Span::default()
    };
    tp_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![tp_v2])?;
    db.flush()?;

    // 3. Positive control: unrelated live user 'bob' whose payload must remain readable.
    let tid_bob = TraceId::new_random();
    let bob_text = format!("bob-live-payload-{}", pseudo_payload(0x9999_AAAA, 32));
    let bob_span = Span {
        trace_id: tid_bob,
        span_id: SpanId::new_random(),
        user_id: "bob".into(),
        name: "chat".into(),
        output_text: bob_text.clone(),
        start_ns: 1_730_000_000_000_000_009,
        end_ns: 1_730_000_000_000_000_010,
        ..Span::default()
    };
    db.ingest_spans_lww(vec![bob_span])?;
    db.flush()?;
    let h_bob = db
        .get_trace_spans(&tid_bob)?
        .into_iter()
        .next()
        .and_then(|s| s.output_blob_ref)
        .expect("bob output must be offloaded");

    // Erase user 'alice' and purge trace `tid_trace_purge`, then VACUUM (while WAL still retains v1!).
    db.delete_user_data("alice")?;
    db.query(&format!("PURGE TRACE '{}'", tid_trace_purge.to_hex()))?;
    let vac = db.vacuum()?;
    assert_eq!(
        vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );

    // WAL replication pull must redact BOTH v1 and v2 payloads of erased user and purged trace,
    // while continuing to serve bob's live payload.
    let wal_entries = db.wal_entries_since(0, 5000)?;
    let mut saw_bob = false;
    for entry in &wal_entries {
        let s = String::from_utf8_lossy(&entry.payload);
        assert!(
            !s.contains(&v1_secret),
            "WAL replication page still served superseded v1 payload after DELETE USER + VACUUM"
        );
        assert!(
            !s.contains(&v2_text),
            "WAL replication page still served v2 payload after DELETE USER + VACUUM"
        );
        assert!(
            !s.contains(&tp_v1_secret),
            "WAL replication page still served superseded v1 payload after PURGE TRACE + VACUUM"
        );
        assert!(
            !s.contains(&tp_v2_text),
            "WAL replication page still served v2 payload after PURGE TRACE + VACUUM"
        );
        if s.contains(&bob_text) {
            saw_bob = true;
        }
    }
    assert!(saw_bob, "positive control: bob's live payload must still be present in WAL pull");

    // Verify physical absence of both superseded v1 chunks in chunks/, while bob's chunk survives.
    drop(db);
    let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
    assert!(
        merkle.read_blob(h_alice_v1).is_err(),
        "superseded v1 chunk for erased user must be physically removed from chunks/"
    );
    assert!(
        merkle.read_blob(h_tp_v1).is_err(),
        "superseded v1 chunk for purged trace must be physically removed from chunks/"
    );
    assert!(
        merkle.read_blob(h_bob).is_ok(),
        "positive control: bob's live chunk must remain readable in chunks/"
    );
    Ok(())
}

#[test]
fn gdpr_erasure_superseded_shared_input_redacts_wal_while_preserving_live_chunk() -> Result<()> {
    let f = Fixture::new("gdpr_superseded_shared_input");
    let db = TrajectDb::open(f.config())?;

    let shared_prompt = format!("shared-prompt-payload-{}", pseudo_payload(0xAAAA_1111, 24));
    let alice_v1_out = format!("alice-v1-unique-out-{}", pseudo_payload(0xBBBB_2222, 24));
    let alice_v2_out = format!("alice-v2-unique-out-{}", pseudo_payload(0xCCCC_3333, 24));
    let bob_out = format!("bob-live-unique-out-{}", pseudo_payload(0xDDDD_4444, 24));

    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let mut alice_v1 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        input_messages: vec![ChatMessage::new("user", shared_prompt.clone())],
        output_text: alice_v1_out.clone(),
        start_ns: 1_731_000_000_000_000_001,
        end_ns: 1_731_000_000_000_000_002,
        ..Span::default()
    };
    alice_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    db.ingest_spans_lww(vec![alice_v1])?;
    db.flush()?;

    let stored_v1 = db.get_trace_spans(&tid_alice)?[0].clone();
    let h_shared_input = stored_v1
        .context_dag_head
        .expect("alice v1 input must be offloaded to Merkle DAG");
    let h_alice_v1_out = stored_v1
        .output_blob_ref
        .expect("alice v1 output must be offloaded to Merkle chunk");

    let mut alice_v2 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        input_messages: vec![ChatMessage::new("user", shared_prompt.clone())],
        output_text: alice_v2_out.clone(),
        start_ns: 1_731_000_000_000_000_003,
        end_ns: 1_731_000_000_000_000_004,
        ..Span::default()
    };
    alice_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![alice_v2])?;
    db.flush()?;
    let h_alice_v2_out = db.get_trace_spans(&tid_alice)?[0]
        .output_blob_ref
        .expect("alice v2 output must be offloaded");

    let tid_bob = TraceId::new_random();
    let bob_span = Span {
        trace_id: tid_bob,
        span_id: SpanId::new_random(),
        user_id: "bob".into(),
        name: "chat".into(),
        input_messages: vec![ChatMessage::new("user", shared_prompt.clone())],
        output_text: bob_out.clone(),
        start_ns: 1_731_000_000_000_000_005,
        end_ns: 1_731_000_000_000_000_006,
        ..Span::default()
    };
    db.ingest_spans_lww(vec![bob_span])?;
    db.flush()?;
    let stored_bob = db.get_trace_spans(&tid_bob)?[0].clone();
    assert_eq!(
        stored_bob.context_dag_head,
        Some(h_shared_input),
        "bob must deduplicate onto the shared input DAG head"
    );
    let h_bob_out = stored_bob
        .output_blob_ref
        .expect("bob output must be offloaded");

    db.delete_user_data("alice")?;
    let vac = db.vacuum()?;
    assert_eq!(
        vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );

    // WAL entries for alice v1/v2 must be redacted while bob's live span stays intact.
    let wal_entries = db.wal_entries_since(0, 5000)?;
    let mut saw_bob = false;
    for entry in &wal_entries {
        let s = String::from_utf8_lossy(&entry.payload);
        assert!(
            !s.contains(&alice_v1_out),
            "WAL must redact alice superseded v1 output"
        );
        assert!(
            !s.contains(&alice_v2_out),
            "WAL must redact alice v2 output"
        );
        if s.contains(&bob_out) {
            saw_bob = true;
        }
    }
    assert!(saw_bob, "bob's live WAL entry must remain readable");

    // Bob's hydrated span must still read both bob_out and the shared input prompt.
    let bob_hydrated = db.get_trace_spans_hydrated(&tid_bob)?;
    assert_eq!(bob_hydrated.len(), 1);
    assert_eq!(bob_hydrated[0].output_text, bob_out);
    assert_eq!(bob_hydrated[0].input_messages[0].content, shared_prompt);

    drop(db);
    let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
    assert!(
        merkle.read_blob(h_alice_v1_out).is_err(),
        "alice superseded v1 unique output chunk must be physically deleted"
    );
    assert!(
        merkle.read_blob(h_alice_v2_out).is_err(),
        "alice v2 unique output chunk must be physically deleted"
    );
    assert!(
        merkle.reconstruct_messages(h_shared_input).is_ok(),
        "live shared input DAG head referenced by bob must survive erasure + vacuum"
    );
    assert!(
        merkle.read_blob(h_bob_out).is_ok(),
        "bob's live output chunk must survive"
    );
    Ok(())
}

#[test]
fn gdpr_erasure_reopen_after_vacuum_does_not_requeue_or_erase_later_shared_chunk() -> Result<()> {
    let f = Fixture::new("gdpr_reopen_no_requeue");
    let shared_bytes = format!("reused-later-payload-{}", pseudo_payload(0x1234_ABCD, 28));
    let alice_v2_text = format!("alice-v2-other-{}", pseudo_payload(0x5678_EF01, 28));

    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let h_shared = {
        let db = TrajectDb::open(f.config())?;
        let mut v1 = Span {
            trace_id: tid_alice,
            span_id: sid_alice,
            user_id: "alice".into(),
            name: "chat".into(),
            output_text: shared_bytes.clone(),
            start_ns: 1_732_000_000_000_000_001,
            end_ns: 1_732_000_000_000_000_002,
            ..Span::default()
        };
        v1.attributes.insert("_version".into(), JsonValue::Int(1));
        db.ingest_spans_lww(vec![v1])?;
        db.flush()?;
        let h = db.get_trace_spans(&tid_alice)?[0]
            .output_blob_ref
            .expect("v1 output must be offloaded");

        let mut v2 = Span {
            trace_id: tid_alice,
            span_id: sid_alice,
            user_id: "alice".into(),
            name: "chat".into(),
            output_text: alice_v2_text,
            start_ns: 1_732_000_000_000_000_003,
            end_ns: 1_732_000_000_000_000_004,
            ..Span::default()
        };
        v2.attributes.insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans_lww(vec![v2])?;
        db.flush()?;

        db.delete_user_data("alice")?;
        let vac = db.vacuum()?;
        assert_eq!(
            vac.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert!(
            !f.0.join("chunks").join("purge.pending").exists(),
            "purge.pending must be cleared after VACUUM"
        );
        h
    };

    // Reopen: historical WAL still holds DeleteUser("alice"), but restart MUST NOT re-queue
    // already-vacuumed hashes into chunks/purge.pending!
    let tid_bob = TraceId::new_random();
    {
        let db = TrajectDb::open(f.config())?;
        assert!(
            !f.0.join("chunks").join("purge.pending").exists(),
            "reopening after VACUUM must NOT re-create chunks/purge.pending"
        );

        // Later live user writes content with the exact same hash `h_shared`, flushes, and vacuums.
        let bob = Span {
            trace_id: tid_bob,
            span_id: SpanId::new_random(),
            user_id: "bob".into(),
            name: "chat".into(),
            output_text: shared_bytes.clone(),
            start_ns: 1_732_000_000_000_000_010,
            end_ns: 1_732_000_000_000_000_011,
            ..Span::default()
        };
        db.ingest_spans_lww(vec![bob])?;
        db.flush()?;
        assert_eq!(db.get_trace_spans(&tid_bob)?[0].output_blob_ref, Some(h_shared));
        let vac2 = db.vacuum()?;
        assert_eq!(
            vac2.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("not_needed")
        );
    }

    // Reopen again and verify bob's later live span with identical hash survives intact!
    let db = TrajectDb::open(f.config())?;
    assert!(!f.0.join("chunks").join("purge.pending").exists());
    let bob_live = db.get_trace_spans_hydrated(&tid_bob)?;
    assert_eq!(bob_live.len(), 1);
    assert_eq!(bob_live[0].output_text, shared_bytes);
    let report = db.verify_integrity()?;
    assert!(report.is_healthy(), "integrity check failed: {report:?}");
    Ok(())
}

#[test]
fn open_read_only_does_not_create_or_mutate_purge_pending_or_reclaim_owners() -> Result<()> {
    fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let to = dst.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                copy_tree(&entry.path(), &to)?;
            } else {
                fs::copy(entry.path(), &to)?;
            }
        }
        Ok(())
    }

    let f = Fixture::new("gdpr_read_only_no_mutate");
    let src_dir = f.0.join("src");
    let ro_copy = f.0.join("ro_copy");
    let mut cfg = DbConfig::new(&src_dir);
    cfg.auto_sketch_embeddings = false;

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_unflushed = TraceId::new_random();
    let sid_unflushed = SpanId::new_random();
    {
        let db = TrajectDb::open(cfg.clone())?;
        let mut v1 = make_lww_span(tid, sid, 1, 1, 20, 10);
        v1.user_id = "alice".into();
        let mut v2 = make_lww_span(tid, sid, 1, 2, 20, 10);
        v2.user_id = "alice".into();
        db.ingest_spans_lww(vec![v1])?;
        db.flush()?;
        db.ingest_spans_lww(vec![v2])?;
        db.flush()?;
        // Also leave an unflushed v1->v2 overwrite in the WAL tail so read-only replay exercises
        // the SpanPut LWW overwrite branch alongside DeleteUser.
        let mut u1 = make_lww_span(tid_unflushed, sid_unflushed, 2, 1, 20, 10);
        u1.user_id = "bob".into();
        let mut u2 = make_lww_span(tid_unflushed, sid_unflushed, 2, 2, 20, 10);
        u2.user_id = "bob".into();
        db.ingest_spans_lww(vec![u1])?;
        db.ingest_spans_lww(vec![u2])?;
        // Erase alice without flushing/vacuuming so WAL tail has DeleteUser("alice").
        db.delete_user_data("alice")?;
        drop(db);
    }

    // Clone directory, remove purge.pending, and append torn trailing bytes to lww_reclaim.owners
    // so read-only WAL replay encounters both unflushed LWW overwrites and DeleteUser without
    // truncating or modifying any file on disk.
    copy_tree(&src_dir, &ro_copy)?;
    let ro_pending = ro_copy.join("chunks").join("purge.pending");
    if ro_pending.exists() {
        fs::remove_file(&ro_pending)?;
    }
    let owners_path = ro_copy.join("lww_reclaim.owners");
    if owners_path.is_file() {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(&owners_path)?;
        f.write_all(&[0xDE, 0xAD, 0xBE])?;
    }
    let owners_before = fs::read(&owners_path).ok();

    let mut ro_cfg = DbConfig::new(&ro_copy).with_read_only(true);
    ro_cfg.auto_sketch_embeddings = false;
    let ro_db = TrajectDb::open(ro_cfg)?;
    assert!(ro_db.get_trace_spans(&tid)?.is_empty());
    drop(ro_db);

    assert!(
        !ro_pending.exists(),
        "open with read_only=true must NEVER create chunks/purge.pending during WAL replay"
    );
    let owners_after = fs::read(&owners_path).ok();
    assert_eq!(
        owners_before, owners_after,
        "open with read_only=true must NEVER mutate lww_reclaim.owners"
    );
    Ok(())
}

#[test]
fn gdpr_erasure_with_concurrent_ingest_has_no_wal_tear_error() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let f = Fixture::new("gdpr_concurrent_ingest_wal");
    let db = Arc::new(TrajectDb::open(f.config())?);
    let stop = Arc::new(AtomicBool::new(false));

    let mut handles = Vec::new();
    for worker in 0..2u64 {
        let db_ref = Arc::clone(&db);
        let stop_ref = Arc::clone(&stop);
        handles.push(std::thread::spawn(move || -> Result<usize> {
            let mut written = 0usize;
            for seq in 0..200u64 {
                if stop_ref.load(Ordering::Acquire) {
                    break;
                }
                let mut sp = make_lww_span(
                    TraceId::new_random(),
                    SpanId::new_random(),
                    (worker * 1000 + seq) as usize,
                    1,
                    12,
                    6,
                );
                sp.user_id = format!("writer_{worker}");
                db_ref.ingest_spans_lww(vec![sp])?;
                written += 1;
                if seq % 20 == 0 {
                    db_ref.flush()?;
                }
            }
            Ok(written)
        }));
    }

    let mut erased_v1_hashes = Vec::new();
    for round in 0..5u64 {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let uname = format!("erase_user_{round}");
        let mut v1 = make_lww_span(tid, sid, round as usize, 1, 20, 10);
        v1.user_id = uname.clone();
        db.ingest_spans_lww(vec![v1])?;
        db.flush()?;
        if let Some(h) = db.get_trace_spans(&tid)?[0].output_blob_ref {
            erased_v1_hashes.push(h);
        }
        let mut v2 = make_lww_span(tid, sid, round as usize, 2, 20, 10);
        v2.user_id = uname.clone();
        db.ingest_spans_lww(vec![v2])?;
        db.flush()?;

        if round % 2 == 0 {
            db.delete_user_data(&uname)?;
        } else {
            db.query(&format!("PURGE TRACE '{}'", tid.to_hex()))?;
        }
        let _ = db.vacuum()?;
    }

    stop.store(true, Ordering::Release);
    for h in handles {
        let n = h.join().expect("writer thread panicked")?;
        assert!(n > 0);
    }
    db.flush()?;
    let _ = db.vacuum()?;
    let report = db.verify_integrity()?;
    assert!(
        report.is_healthy(),
        "integrity check failed after concurrent ingest + erasure: {report:?}"
    );
    drop(db);

    let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
    for h in erased_v1_hashes {
        assert!(
            merkle.read_blob(h).is_err(),
            "erased superseded v1 chunk must be physically removed even under concurrent ingest"
        );
    }
    Ok(())
}

#[test]
fn gdpr_erasure_preserves_post_purge_writes_across_backup_and_restart() -> Result<()> {
    let f = Fixture::new("gdpr_post_purge_backup_safe");
    let data_dir = f.0.join("data");
    let mut cfg = DbConfig::new(&data_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.copy_allowed_dir = Some(f.0.clone());

    let tid_old = TraceId::new_random();
    let sid_old = SpanId::new_random();
    let tid_post = TraceId::new_random();
    let sid_post = SpanId::new_random();

    let post_output = format!("alice-post-purge-live-{}", pseudo_payload(0xFACE_B00C, 24));
    let post_prompt = format!("alice-post-purge-prompt-{}", pseudo_payload(0xCAFE_BABE, 16));

    let (h_old_v1, h_post_out) = {
        let db = TrajectDb::open(cfg.clone())?;
        let mut old_v1 = make_lww_span(tid_old, sid_old, 1, 1, 24, 12);
        old_v1.user_id = "alice".into();
        db.ingest_spans_lww(vec![old_v1])?;
        db.flush()?;
        let h_v1 = db.get_trace_spans(&tid_old)?[0]
            .output_blob_ref
            .expect("old v1 output must be offloaded");

        let mut old_v2 = make_lww_span(tid_old, sid_old, 1, 2, 24, 12);
        old_v2.user_id = "alice".into();
        db.ingest_spans_lww(vec![old_v2])?;
        db.flush()?;

        // Erase alice and vacuum away pre-purge v1/v2 payloads.
        db.delete_user_data("alice")?;
        let vac = db.vacuum()?;
        assert_eq!(
            vac.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );

        // Alice returns AFTER erasure and writes a fresh post-purge span.
        let post_span = Span {
            trace_id: tid_post,
            span_id: sid_post,
            user_id: "alice".into(),
            name: "post_purge_chat".into(),
            input_messages: vec![ChatMessage::new("user", post_prompt.clone())],
            output_text: post_output.clone(),
            start_ns: 1_733_000_000_000_000_001,
            end_ns: 1_733_000_000_000_000_002,
            ..Span::default()
        };
        db.ingest_spans_lww(vec![post_span])?;
        db.flush()?;
        let h_post = db.get_trace_spans(&tid_post)?[0]
            .output_blob_ref
            .expect("post-purge output must be offloaded");

        // Create a local backup under `data_dir/backups/snap1` containing the post-purge span.
        let backup_dir = data_dir.join("backups").join("snap1");
        fs::create_dir_all(backup_dir.parent().unwrap())?;
        db.backup_to(&backup_dir)?;

        // Also trigger an unrelated trace purge + vacuum to exercise maintenance paths.
        let tid_other = TraceId::new_random();
        let other = make_lww_span(tid_other, SpanId::new_random(), 99, 1, 16, 8);
        db.ingest_spans_lww(vec![other])?;
        db.flush()?;
        db.query(&format!("PURGE TRACE '{}'", tid_other.to_hex()))?;
        let _ = db.vacuum()?;
        drop(db);
        (h_v1, h_post)
    };

    // Restart and vacuum again: alice's post-purge span MUST remain intact & readable!
    let db = TrajectDb::open(cfg)?;
    let _ = db.vacuum()?;
    assert!(db.get_trace_spans(&tid_old)?.is_empty());
    let post_live = db.get_trace_spans_hydrated(&tid_post)?;
    assert_eq!(post_live.len(), 1);
    assert_eq!(post_live[0].output_text, post_output);
    assert_eq!(post_live[0].input_messages[0].content, post_prompt);
    let report = db.verify_integrity()?;
    assert!(report.is_healthy(), "integrity check failed: {report:?}");
    drop(db);

    let merkle = MerkleDagStore::open(data_dir.join("chunks"))?;
    assert!(
        merkle.read_blob(h_old_v1).is_err(),
        "pre-purge superseded v1 chunk must remain deleted"
    );
    assert!(
        merkle.read_blob(h_post_out).is_ok(),
        "post-purge chunk must NOT be erased by restart or backup scan"
    );
    Ok(())
}

#[test]
fn gdpr_erasure_reclaims_unflushed_wal_replayed_superseded_lww_span() -> Result<()> {
    let f = Fixture::new("gdpr_unflushed_wal_replay_lww");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let v1_secret = format!("unflushed-v1-secret-{}", pseudo_payload(0x1357_2468, 28));
    let v2_text = format!("unflushed-v2-latest-{}", pseudo_payload(0x2468_1357, 28));

    let h_v1 = {
        let db = TrajectDb::open(f.config())?;
        let mut v1 = Span {
            trace_id: tid,
            span_id: sid,
            user_id: "alice".into(),
            name: "chat".into(),
            output_text: v1_secret.clone(),
            start_ns: 1_734_000_000_000_000_001,
            end_ns: 1_734_000_000_000_000_002,
            ..Span::default()
        };
        v1.attributes.insert("_version".into(), JsonValue::Int(1));
        db.ingest_spans_lww(vec![v1])?;
        let h_v1 = db.get_trace_spans(&tid)?[0]
            .output_blob_ref
            .expect("unflushed v1 output must be offloaded to Merkle chunk");

        let mut v2 = Span {
            trace_id: tid,
            span_id: sid,
            user_id: "alice".into(),
            name: "chat".into(),
            output_text: v2_text.clone(),
            start_ns: 1_734_000_000_000_000_003,
            end_ns: 1_734_000_000_000_000_004,
            ..Span::default()
        };
        v2.attributes.insert("_version".into(), JsonValue::Int(2));
        // Overwrite in memtable WITHOUT calling flush().
        db.ingest_spans_lww(vec![v2])?;
        drop(db);
        // Simulate pre-flush crash / missing lww_reclaim.owners so open-time WAL replay must
        // repopulate owner-attributed superseded roots from the replayed WAL memtable overwrite!
        let owners_path = f.0.join("lww_reclaim.owners");
        if owners_path.exists() {
            fs::remove_file(&owners_path)?;
        }
        let pending_path = f.0.join("lww_reclaim.pending");
        if pending_path.exists() {
            fs::remove_file(&pending_path)?;
        }
        h_v1
    };

    // Reopen (WAL replay replays v1 then v2 into memtable), erase alice, and VACUUM.
    let db = TrajectDb::open(f.config())?;
    assert_eq!(db.get_trace_spans_hydrated(&tid)?[0].output_text, v2_text);
    db.delete_user_data("alice")?;
    let vac = db.vacuum()?;
    assert_eq!(
        vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    for entry in db.wal_entries_since(0, 5000)? {
        let s = String::from_utf8_lossy(&entry.payload);
        assert!(
            !s.contains(&v1_secret),
            "WAL must redact unflushed superseded v1 payload after pre-flush restart + DELETE USER + VACUUM"
        );
        assert!(
            !s.contains(&v2_text),
            "WAL must redact v2 payload after DELETE USER + VACUUM"
        );
    }
    drop(db);

    let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
    assert!(
        merkle.read_blob(h_v1).is_err(),
        "unflushed WAL-replayed superseded v1 chunk must be physically removed from chunks/"
    );
    Ok(())
}

#[test]
fn gdpr_erasure_shared_superseded_payload_preserves_other_user_wal_pull_until_both_erased()
-> Result<()> {
    let f = Fixture::new("gdpr_shared_superseded_two_users");
    let db = TrajectDb::open(f.config())?;

    let shared_v1_out = format!("shared-superseded-v1-{}", pseudo_payload(0xAAAA_5555, 28));
    let alice_v1_in = format!("alice-unique-v1-in-{}", pseudo_payload(0x1111_9999, 16));
    let alice_v2_out = format!("alice-v2-latest-{}", pseudo_payload(0x2222_8888, 20));
    let bob_v1_in = format!("bob-unique-v1-in-{}", pseudo_payload(0x3333_7777, 16));
    let bob_v2_out = format!("bob-v2-latest-{}", pseudo_payload(0x4444_6666, 20));

    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let tid_bob = TraceId::new_random();
    let sid_bob = SpanId::new_random();

    // Both Alice and Bob write v1 with the EXACT same output text (deduped to one Merkle chunk),
    // then both overwrite v1 with v2 so the shared chunk is NOT live in any active span.
    let mut alice_v1 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        input_messages: vec![ChatMessage::new("user", alice_v1_in.clone())],
        output_text: shared_v1_out.clone(),
        start_ns: 1_735_000_000_000_000_001,
        end_ns: 1_735_000_000_000_000_002,
        ..Span::default()
    };
    alice_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    db.ingest_spans_lww(vec![alice_v1])?;
    db.flush()?;
    let alice_stored_v1 = db.get_trace_spans(&tid_alice)?[0].clone();
    let h_shared_out = alice_stored_v1.output_blob_ref.expect("shared output ref");
    let h_alice_in = alice_stored_v1.context_dag_head.expect("alice input head");

    let mut alice_v2 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: alice_v2_out.clone(),
        start_ns: 1_735_000_000_000_000_003,
        end_ns: 1_735_000_000_000_000_004,
        ..Span::default()
    };
    alice_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![alice_v2])?;
    db.flush()?;

    let mut bob_v1 = Span {
        trace_id: tid_bob,
        span_id: sid_bob,
        user_id: "bob".into(),
        name: "chat".into(),
        input_messages: vec![ChatMessage::new("user", bob_v1_in.clone())],
        output_text: shared_v1_out.clone(),
        start_ns: 1_735_000_000_000_000_005,
        end_ns: 1_735_000_000_000_000_006,
        ..Span::default()
    };
    bob_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    db.ingest_spans_lww(vec![bob_v1])?;
    db.flush()?;
    let bob_stored_v1 = db.get_trace_spans(&tid_bob)?[0].clone();
    assert_eq!(
        bob_stored_v1.output_blob_ref,
        Some(h_shared_out),
        "bob v1 must share the exact same superseded output chunk as alice v1"
    );

    let mut bob_v2 = Span {
        trace_id: tid_bob,
        span_id: sid_bob,
        user_id: "bob".into(),
        name: "chat".into(),
        output_text: bob_v2_out.clone(),
        start_ns: 1_735_000_000_000_000_007,
        end_ns: 1_735_000_000_000_000_008,
        ..Span::default()
    };
    bob_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![bob_v2])?;
    db.flush()?;

    // 1. Erase ONLY Alice + VACUUM: WAL replication pull MUST succeed (no 500 on Bob's v1!),
    //    Bob's superseded v1 shared text MUST remain intact in WAL & chunks/, while Alice's
    //    unique superseded v1 input head IS physically deleted!
    db.delete_user_data("alice")?;
    let wal_after_alice = db
        .wal_entries_since(0, 5000)
        .expect("erasing alice must NOT break WAL replication pull for bob's shared superseded v1");
    assert!(
        wal_after_alice
            .iter()
            .any(|e| String::from_utf8_lossy(&e.payload).contains(&bob_v1_in)
                && String::from_utf8_lossy(&e.payload).contains(&shared_v1_out)),
        "bob's superseded v1 WAL record must remain readable with its shared payload"
    );
    let vac1 = db.vacuum()?;
    assert_eq!(
        vac1.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    // WAL pull STILL succeeds after VACUUM!
    let wal_after_vac1 = db
        .wal_entries_since(0, 5000)
        .expect("WAL replication pull must keep succeeding after VACUUM while bob retains shared v1");
    assert!(
        wal_after_vac1
            .iter()
            .any(|e| String::from_utf8_lossy(&e.payload).contains(&shared_v1_out))
    );
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(
            merkle.reconstruct_messages(h_alice_in).is_err(),
            "alice's unique superseded v1 input head must be physically deleted"
        );
        assert!(
            merkle.read_blob(h_shared_out).is_ok(),
            "shared superseded output chunk must survive while bob still owns it in retained history"
        );
    }

    // 2. Now erase Bob + VACUUM: no other owner remains, so the shared superseded chunk MUST now
    //    be promoted, redacted from WAL, and physically deleted from chunks/!
    db.delete_user_data("bob")?;
    let vac2 = db.vacuum()?;
    assert_eq!(
        vac2.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    for entry in db.wal_entries_since(0, 5000)? {
        let s = String::from_utf8_lossy(&entry.payload);
        assert!(
            !s.contains(&shared_v1_out),
            "shared superseded text must be redacted from WAL once BOTH owners are erased"
        );
        assert!(!s.contains(&bob_v1_in));
        assert!(!s.contains(&bob_v2_out));
    }
    drop(db);

    let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
    assert!(
        merkle.read_blob(h_shared_out).is_err(),
        "shared superseded chunk must be physically deleted once both alice and bob are erased"
    );
    Ok(())
}

#[test]
fn gdpr_erasure_shared_superseded_dag_prefix_protects_other_owner_until_both_erased() -> Result<()>
{
    let f = Fixture::new("merkle_lww_shared_superseded_dag_prefix");
    let db = TrajectDb::open(f.fast_config())?;

    let shared_sys_prompt = format!("shared-sys-prefix-{}", pseudo_payload(0x7777_1111, 24));
    let alice_v1_msg = format!("alice-unique-turn-{}", pseudo_payload(0x7777_2222, 16));
    let bob_v1_msg = format!("bob-unique-turn-{}", pseudo_payload(0x7777_3333, 16));
    let alice_v2_out = format!("alice-v2-latest-{}", pseudo_payload(0x7777_4444, 16));
    let bob_v2_out = format!("bob-v2-latest-{}", pseudo_payload(0x7777_5555, 16));

    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let tid_bob = TraceId::new_random();
    let sid_bob = SpanId::new_random();

    // Alice v1: [shared_sys_prompt, alice_v1_msg] -> H_alice -> H_sys (C_sys)
    let mut alice_v1 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        input_messages: vec![
            ChatMessage::new("system", shared_sys_prompt.clone()),
            ChatMessage::new("user", alice_v1_msg.clone()),
        ],
        start_ns: 1_736_000_000_000_000_001,
        end_ns: 1_736_000_000_000_000_002,
        ..Span::default()
    };
    alice_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    db.ingest_spans_lww(vec![alice_v1])?;
    db.flush()?;
    let h_alice = db.get_trace_spans(&tid_alice)?[0]
        .context_dag_head
        .expect("alice v1 context_dag_head");

    // Supersede Alice v1 -> v2 so H_alice is only in lww_reclaim.owners + retained WAL.
    let mut alice_v2 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: alice_v2_out.clone(),
        start_ns: 1_736_000_000_000_000_003,
        end_ns: 1_736_000_000_000_000_004,
        ..Span::default()
    };
    alice_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![alice_v2])?;
    db.flush()?;

    // Bob v1: [shared_sys_prompt, bob_v1_msg] -> H_bob -> H_sys (C_sys)
    let mut bob_v1 = Span {
        trace_id: tid_bob,
        span_id: sid_bob,
        user_id: "bob".into(),
        name: "chat".into(),
        input_messages: vec![
            ChatMessage::new("system", shared_sys_prompt.clone()),
            ChatMessage::new("user", bob_v1_msg.clone()),
        ],
        start_ns: 1_736_000_000_000_000_005,
        end_ns: 1_736_000_000_000_000_006,
        ..Span::default()
    };
    bob_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    db.ingest_spans_lww(vec![bob_v1])?;
    db.flush()?;
    let h_bob = db.get_trace_spans(&tid_bob)?[0]
        .context_dag_head
        .expect("bob v1 context_dag_head");
    assert_ne!(
        h_alice, h_bob,
        "alice and bob v1 must have distinct top-level heads sharing a parent DAG prefix"
    );

    // Inspect exact DAG structure before erasure: H_alice and H_bob share parent H_sys -> C_sys.
    let (h_sys, c_sys, c_alice, c_bob) = {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        let alice_node = merkle.get_dag_node(h_alice)?.expect("alice dag node");
        let bob_node = merkle.get_dag_node(h_bob)?.expect("bob dag node");
        assert_eq!(
            alice_node.parent_hash, bob_node.parent_hash,
            "alice and bob v1 must share the exact same parent system-prompt DAG node"
        );
        let h_sys = alice_node.parent_hash.expect("shared parent H_sys");
        let sys_node = merkle.get_dag_node(h_sys)?.expect("shared sys dag node");
        (h_sys, sys_node.chunk_hash, alice_node.chunk_hash, bob_node.chunk_hash)
    };

    // Supersede Bob v1 -> v2 so H_bob is also superseded (not live in any active span).
    let mut bob_v2 = Span {
        trace_id: tid_bob,
        span_id: sid_bob,
        user_id: "bob".into(),
        name: "chat".into(),
        output_text: bob_v2_out.clone(),
        start_ns: 1_736_000_000_000_000_007,
        end_ns: 1_736_000_000_000_000_008,
        ..Span::default()
    };
    bob_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![bob_v2])?;
    db.flush()?;

    // 1. Erase ONLY Alice + VACUUM:
    //    - Alice's unique suffix (H_alice, C_alice) MUST be redacted from WAL and physically deleted.
    //    - Shared parent prefix (H_sys, C_sys) and Bob's head (H_bob, C_bob) MUST survive so Bob's
    //      `wal_entries_since` succeeds without dangling DAG parents.
    db.delete_user_data("alice")?;
    let wal_after_alice = db
        .wal_entries_since(0, 5000)
        .expect("erasing alice must keep bob's shared-prefix superseded v1 WAL readable");
    assert!(
        wal_after_alice.iter().any(|e| {
            let s = String::from_utf8_lossy(&e.payload);
            s.contains(&shared_sys_prompt) && s.contains(&bob_v1_msg)
        }),
        "bob's superseded v1 WAL record must retain shared system prompt and bob message"
    );
    assert!(
        wal_after_alice
            .iter()
            .all(|e| !String::from_utf8_lossy(&e.payload).contains(&alice_v1_msg)),
        "alice's unique superseded message must be redacted from WAL immediately"
    );

    let vac1 = db.vacuum()?;
    assert_eq!(
        vac1.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let wal_after_vac1 = db
        .wal_entries_since(0, 5000)
        .expect("WAL replication pull must succeed after VACUUM while bob retains H_bob -> H_sys");
    assert!(
        wal_after_vac1.iter().any(|e| {
            let s = String::from_utf8_lossy(&e.payload);
            s.contains(&shared_sys_prompt) && s.contains(&bob_v1_msg)
        })
    );
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(
            merkle.get_dag_node(h_alice)?.is_none() && merkle.read_blob(c_alice).is_err(),
            "alice's unique superseded DAG node and chunk must be physically deleted"
        );
        assert!(
            merkle.get_dag_node(h_sys)?.is_some() && merkle.read_blob(c_sys).is_ok(),
            "shared parent H_sys and C_sys must survive VACUUM while bob still owns H_bob"
        );
        let bob_msgs = merkle.reconstruct_messages(h_bob)?;
        assert_eq!(bob_msgs.len(), 2);
        assert_eq!(bob_msgs[0].content, shared_sys_prompt);
        assert_eq!(bob_msgs[1].content, bob_v1_msg);
    }

    // 2. Now erase Bob + VACUUM: no other owner remains, so H_bob, C_bob, H_sys, and C_sys
    //    MUST all be redacted from WAL and physically deleted from chunks/!
    db.delete_user_data("bob")?;
    let vac2 = db.vacuum()?;
    assert_eq!(
        vac2.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    for entry in db.wal_entries_since(0, 5000)? {
        let s = String::from_utf8_lossy(&entry.payload);
        assert!(
            !s.contains(&shared_sys_prompt),
            "shared system prompt must be redacted from WAL once both owners are erased"
        );
        assert!(!s.contains(&bob_v1_msg));
        assert!(!s.contains(&alice_v1_msg));
    }
    drop(db);

    let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
    assert!(
        merkle.get_dag_node(h_bob)?.is_none() && merkle.read_blob(c_bob).is_err(),
        "bob's DAG node and chunk must be physically deleted"
    );
    assert!(
        merkle.get_dag_node(h_sys)?.is_none() && merkle.read_blob(c_sys).is_err(),
        "shared parent H_sys and C_sys must be physically deleted once both alice and bob are erased"
    );
    Ok(())
}


#[test]
fn gdpr_erasure_vacuum_retains_owner_while_live_elsewhere_until_retention_expires()
-> Result<()> {
    let f = Fixture::new("gdpr_p2_seq_a_live_vacuum");
    let db = TrajectDb::open(f.config())?;

    let shared_text = format!("Thinking... {}", pseudo_payload(0xA11C_B0B1, 24));
    let alice_v2_text = format!("alice-final-{}", pseudo_payload(0xA11C_0002, 24));
    let bob_v2_text = format!("bob-final-{}", pseudo_payload(0xB0B0_0002, 24));
    let charlie_dead_text = format!("charlie-dead-{}", pseudo_payload(0xC4A0_0001, 24));

    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let tid_bob = TraceId::new_random();
    let sid_bob = SpanId::new_random();
    let tid_charlie = TraceId::new_random();

    // 1. Alice and Bob both ingest v1 with identical "Thinking..." text.
    let mut alice_v1 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: shared_text.clone(),
        start_ns: 1_737_000_000_000_000_001,
        end_ns: 1_737_000_000_000_000_002,
        ..Span::default()
    };
    alice_v1.attributes.insert("_version".into(), JsonValue::Int(1));

    let mut bob_v1 = Span {
        trace_id: tid_bob,
        span_id: sid_bob,
        user_id: "bob".into(),
        name: "chat".into(),
        output_text: shared_text.clone(),
        start_ns: 1_737_000_000_000_000_003,
        end_ns: 1_737_000_000_000_000_004,
        ..Span::default()
    };
    bob_v1.attributes.insert("_version".into(), JsonValue::Int(1));

    let charlie_span = Span {
        trace_id: tid_charlie,
        span_id: SpanId::new_random(),
        user_id: "charlie".into(),
        name: "chat".into(),
        output_text: charlie_dead_text,
        start_ns: 1_737_000_000_000_000_005,
        end_ns: 1_737_000_000_000_000_006,
        ..Span::default()
    };
    db.ingest_spans_lww(vec![alice_v1, bob_v1, charlie_span])?;
    db.flush()?;

    let h_shared = db.get_trace_spans(&tid_alice)?[0]
        .output_blob_ref
        .expect("shared text must be offloaded");
    assert_eq!(
        db.get_trace_spans(&tid_bob)?[0].output_blob_ref,
        Some(h_shared)
    );

    // 2. Alice's "Thinking..." is replaced while Bob's row is still LIVE.
    let mut alice_v2 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: alice_v2_text,
        start_ns: 1_737_000_000_000_000_010,
        end_ns: 1_737_000_000_000_000_011,
        ..Span::default()
    };
    alice_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![alice_v2])?;
    db.flush()?;

    // 3. Trigger a real VACUUM repack+publish (via Charlie's erasure) while Bob's row is LIVE
    //    and Alice's v1 is still in the WAL. VACUUM MUST NOT drop Alice's owner entry!
    db.delete_user_data("charlie")?;
    let vac1 = db.vacuum()?;
    assert_eq!(
        vac1.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    assert!(
        f.0.join("lww_reclaim.owners").is_file(),
        "VACUUM must keep Alice's owner entry while WAL still holds Alice's replaced version even though Bob's copy is live"
    );

    // 4. Now Bob's "Thinking..." is replaced too, and Bob is erased (+ VACUUM).
    let mut bob_v2 = Span {
        trace_id: tid_bob,
        span_id: sid_bob,
        user_id: "bob".into(),
        name: "chat".into(),
        output_text: bob_v2_text,
        start_ns: 1_737_000_000_000_000_020,
        end_ns: 1_737_000_000_000_000_021,
        ..Span::default()
    };
    bob_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![bob_v2])?;
    db.flush()?;

    db.delete_user_data("bob")?;
    let wal_before_vac = db
        .wal_entries_since(0, 5000)
        .expect("erasing bob must keep alice's retained WAL record readable");
    assert!(
        wal_before_vac
            .iter()
            .any(|e| String::from_utf8_lossy(&e.payload).contains(&shared_text)),
        "alice's v1 WAL record must hydrate shared_text after bob is erased"
    );

    let vac2 = db.vacuum()?;
    assert_eq!(
        vac2.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let wal_after_vac = db
        .wal_entries_since(0, 5000)
        .expect("alice's retained WAL record must remain readable after bob's VACUUM");
    assert!(
        wal_after_vac
            .iter()
            .any(|e| String::from_utf8_lossy(&e.payload).contains(&shared_text)),
        "alice's v1 WAL record must still hydrate shared_text after bob's VACUUM"
    );
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(
            merkle.read_blob(h_shared).is_ok(),
            "shared chunk must survive bob's erasure + VACUUM while alice's WAL version retains it"
        );
    }

    // 5. Once Alice is also erased + VACUUM, h_shared is finally deleted.
    db.delete_user_data("alice")?;
    let vac3 = db.vacuum()?;
    assert_eq!(
        vac3.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    let wal_final = db.wal_entries_since(0, 5000)?;
    for e in &wal_final {
        assert!(
            !String::from_utf8_lossy(&e.payload).contains(&shared_text),
            "shared text must be redacted from WAL after both owners are erased"
        );
    }
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(
            merkle.read_blob(h_shared).is_err(),
            "shared chunk must be physically deleted once both alice and bob are erased"
        );
    }
    Ok(())
}

#[test]
fn gdpr_erasure_replacing_live_other_owner_removes_hash_from_erased_and_pending()
-> Result<()> {
    let f = Fixture::new("gdpr_p2_seq_b_erase_then_replace");
    let shared_text = format!("Thinking... {}", pseudo_payload(0xB2B2_A1A1, 24));
    let shared_sys = format!("System Prompt: {}", pseudo_payload(0x5151_5252, 24));
    let alice_unique = format!("alice-only-{}", pseudo_payload(0xA100_0001, 24));
    let bob_unique = format!("bob-only-{}", pseudo_payload(0xB200_0001, 24));
    let bob_v2_out = format!("bob-v2-out-{}", pseudo_payload(0xB200_0002, 24));

    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let tid_bob = TraceId::new_random();
    let sid_bob = SpanId::new_random();

    let (h_shared, h_alice_only, h_sys, c_sys, bob_v1_lsn) = {
        let db = TrajectDb::open(f.config())?;

        // Put Alice and Bob in SEPARATE flushed segments so DELETE USER 'alice' skips Bob's segment.
        let mut alice_v1 = Span {
            trace_id: tid_alice,
            span_id: sid_alice,
            user_id: "alice".into(),
            name: "chat".into(),
            input_messages: vec![
                ChatMessage::new("system", shared_sys.clone()),
                ChatMessage::new("user", alice_unique.clone()),
            ],
            output_text: shared_text.clone(),
            start_ns: 1_738_000_000_000_000_001,
            end_ns: 1_738_000_000_000_000_002,
            ..Span::default()
        };
        alice_v1.attributes.insert("_version".into(), JsonValue::Int(1));
        db.ingest_spans_lww(vec![alice_v1])?;
        db.flush()?;
        let alice_stored = db.get_trace_spans(&tid_alice)?[0].clone();
        let h_shared = alice_stored.output_blob_ref.expect("shared output ref");
        let h_alice_dag = alice_stored.context_dag_head.expect("alice dag head");

        let mut bob_v1 = Span {
            trace_id: tid_bob,
            span_id: sid_bob,
            user_id: "bob".into(),
            name: "chat".into(),
            input_messages: vec![
                ChatMessage::new("system", shared_sys.clone()),
                ChatMessage::new("user", bob_unique.clone()),
            ],
            output_text: shared_text.clone(),
            start_ns: 1_738_000_000_000_000_005,
            end_ns: 1_738_000_000_000_000_006,
            ..Span::default()
        };
        bob_v1.attributes.insert("_version".into(), JsonValue::Int(1));
        db.ingest_spans_lww(vec![bob_v1])?;
        db.flush()?;
        assert_eq!(
            db.get_trace_spans(&tid_bob)?[0].output_blob_ref,
            Some(h_shared)
        );
        let (h_sys, c_sys, h_alice_only) = {
            let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
            let anode = merkle.get_dag_node(h_alice_dag)?.expect("alice dag node");
            let h_sys = anode.parent_hash.expect("shared system parent");
            let snode = merkle.get_dag_node(h_sys)?.expect("sys dag node");
            (h_sys, snode.chunk_hash, anode.chunk_hash)
        };

        // 1. Erase Alice while Bob's row is LIVE (NO VACUUM yet!).
        //    Capture LSN right after Alice's erasure (while Bob's v1 is live, before Bob v2) for PITR.
        db.delete_user_data("alice")?;
        let bob_v1_lsn = db.wal_last_lsn();
        assert!(f.0.join("chunks").join("purge.pending").is_file());

        // 2. Replace Bob's live row BEFORE VACUUM runs!
        //    Bob's superseded output chunk (h_shared) and shared DAG prefix (h_sys, c_sys) MUST
        //    come off the erase list immediately, while Alice's unique chunk stays pending!
        let mut bob_v2 = Span {
            trace_id: tid_bob,
            span_id: sid_bob,
            user_id: "bob".into(),
            name: "chat".into(),
            output_text: bob_v2_out.clone(),
            start_ns: 1_738_000_000_000_000_010,
            end_ns: 1_738_000_000_000_000_011,
            ..Span::default()
        };
        bob_v2.attributes.insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans_lww(vec![bob_v2])?;
        db.flush()?;

        // 3. Replication (`wal_entries_since`) MUST succeed with ZERO 500 error and hydrate Bob's
        //    replaced v1 text + shared system prompt while redacting Alice's unique turn!
        let wal_entries = db
            .wal_entries_since(0, 5000)
            .expect("wal_entries_since must not 500 on bob's replaced v1 after alice erasure");
        let mut saw_bob_v1 = false;
        for e in &wal_entries {
            let s = String::from_utf8_lossy(&e.payload);
            assert!(
                !s.contains(&alice_unique),
                "alice's unique payload must remain redacted in WAL"
            );
            if s.contains(&bob_unique) && s.contains(&shared_text) && s.contains(&shared_sys) {
                saw_bob_v1 = true;
            }
        }
        assert!(saw_bob_v1, "bob's replaced v1 WAL entry must stay readable");

        (h_shared, h_alice_only, h_sys, c_sys, bob_v1_lsn)
    };

    // 4. Reopen before VACUUM: durability check + PITR restore to bob_v1_lsn + VACUUM!
    let db = TrajectDb::open(f.config())?;
    let wal_after_reopen = db
        .wal_entries_since(0, 5000)
        .expect("wal_entries_since must stay healthy across reopen before VACUUM");
    assert!(
        wal_after_reopen
            .iter()
            .any(|e| String::from_utf8_lossy(&e.payload).contains(&shared_text))
    );

    let vac = db.vacuum()?;
    assert_eq!(
        vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(
            merkle.read_blob(h_alice_only).is_err(),
            "alice's unique chunk must be deleted by VACUUM"
        );
        assert!(
            merkle.read_blob(h_shared).is_ok(),
            "bob's replaced shared output chunk must survive VACUUM"
        );
        assert!(
            merkle.get_dag_node(h_sys)?.is_some() && merkle.read_blob(c_sys).is_ok(),
            "bob's replaced shared DAG prefix must survive VACUUM"
        );
    }

    // Verify PITR restore to bob_v1_lsn restores Bob's replaced v1 cleanly!
    let pitr_target = Fixture::new("gdpr_p2_seq_b_pitr");
    TrajectDb::restore_pitr(&f.0, &pitr_target.0, bob_v1_lsn)?;
    {
        let restored = TrajectDb::open(pitr_target.config())?;
        let bob_pitr = restored.get_trace_spans_hydrated(&tid_bob)?;
        assert_eq!(bob_pitr.len(), 1);
        assert_eq!(bob_pitr[0].output_text, shared_text);
        assert_eq!(bob_pitr[0].input_messages[0].content, shared_sys);
    }

    // 5. Finally erase Bob + VACUUM: shared output & shared prefix are now physically deleted.
    db.delete_user_data("bob")?;
    let vac2 = db.vacuum()?;
    assert_eq!(
        vac2.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(merkle.read_blob(h_shared).is_err());
        assert!(merkle.get_dag_node(h_sys)?.is_none());
        assert!(merkle.read_blob(c_sys).is_err());
    }
    Ok(())
}

#[test]
fn gdpr_erasure_damaged_other_user_archive_does_not_halt_delete_user() -> Result<()> {
    let f = Fixture::new("gdpr_p3_damaged_other_user");
    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let tid_charlie = TraceId::new_random();
    let sid_charlie = SpanId::new_random();

    let alice_v1_secret = format!("alice-v1-secret-{}", pseudo_payload(0x3333_1111, 24));
    let alice_v2_out = format!("alice-v2-out-{}", pseudo_payload(0x3333_2222, 24));
    // Large attribute (> 4 KiB) to trigger FastCDC manifest creation for Charlie.
    let charlie_large_attr = format!("charlie-manifest-{}", pseudo_payload(0x4444_1111, 400));
    let charlie_v2_out = format!("charlie-v2-out-{}", pseudo_payload(0x4444_2222, 24));

    let (h_alice_v1, m_charlie_v1) = {
        let db = TrajectDb::open(f.config())?;

        // Ingest Charlie v1 with a FastCDC manifest attribute, then supersede to v2.
        let mut charlie_v1 = Span {
            trace_id: tid_charlie,
            span_id: sid_charlie,
            user_id: "charlie".into(),
            name: "chat".into(),
            output_text: format!("charlie-v1-out-{}", pseudo_payload(0x4444_0001, 24)),
            start_ns: 1_739_000_000_000_000_001,
            end_ns: 1_739_000_000_000_000_002,
            ..Span::default()
        };
        charlie_v1
            .attributes
            .insert("_version".into(), JsonValue::Int(1));
        charlie_v1
            .attributes
            .insert("large_doc".into(), JsonValue::String(charlie_large_attr));
        db.ingest_spans_lww(vec![charlie_v1])?;
        db.flush()?;
        let c_stored = db.get_trace_spans(&tid_charlie)?[0].clone();
        let m_charlie = c_stored
            .attributes
            .get("large_doc")
            .and_then(JsonValue::as_str)
            .and_then(|s| s.strip_prefix("__tdb_cdc__:").or_else(|| s.strip_prefix("__tdb_cdc_json__:")))
            .and_then(|hex| trajectdb::model::ids::Hash256::from_hex(hex).ok())
            .expect("charlie large attribute must offload to a FastCDC manifest");

        let mut charlie_v2 = Span {
            trace_id: tid_charlie,
            span_id: sid_charlie,
            user_id: "charlie".into(),
            name: "chat".into(),
            output_text: charlie_v2_out,
            start_ns: 1_739_000_000_000_000_003,
            end_ns: 1_739_000_000_000_000_004,
            ..Span::default()
        };
        charlie_v2
            .attributes
            .insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans_lww(vec![charlie_v2])?;
        db.flush()?;

        // Ingest Alice v1 -> v2 in the same DB.
        let mut alice_v1 = Span {
            trace_id: tid_alice,
            span_id: sid_alice,
            user_id: "alice".into(),
            name: "chat".into(),
            output_text: alice_v1_secret.clone(),
            start_ns: 1_739_000_000_000_000_005,
            end_ns: 1_739_000_000_000_000_006,
            ..Span::default()
        };
        alice_v1
            .attributes
            .insert("_version".into(), JsonValue::Int(1));
        db.ingest_spans_lww(vec![alice_v1])?;
        db.flush()?;
        let h_alice_v1 = db.get_trace_spans(&tid_alice)?[0]
            .output_blob_ref
            .expect("alice v1 output must offload");

        let mut alice_v2 = Span {
            trace_id: tid_alice,
            span_id: sid_alice,
            user_id: "alice".into(),
            name: "chat".into(),
            output_text: alice_v2_out,
            start_ns: 1_739_000_000_000_000_007,
            end_ns: 1_739_000_000_000_000_008,
            ..Span::default()
        };
        alice_v2
            .attributes
            .insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans_lww(vec![alice_v2])?;
        db.flush()?;

        (h_alice_v1, m_charlie)
    };

    // Corrupt Charlie's superseded manifest bytes directly inside its pack file so reading
    // `m_charlie_v1` returns a checksum/corruption error while Alice's payload stays healthy!
    let mut target_pack = None;
    for entry in fs::read_dir(f.0.join("chunks"))? {
        let entry = entry?;
        let p = entry.path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("pack_") && n.ends_with(".pak"))
        {
            let bytes = fs::read(&p)?;
            if bytes.windows(32).any(|w| w == m_charlie_v1.0) {
                target_pack = Some((p, bytes));
                break;
            }
        }
    }
    let (pack_path, mut pack_bytes) =
        target_pack.expect("charlie manifest hash must appear in a pack_*.pak file");
    let pos = pack_bytes
        .windows(32)
        .position(|w| w == m_charlie_v1.0)
        .expect("charlie manifest hash position");
    let flip_idx = (pos + 48).min(pack_bytes.len() - 1);
    pack_bytes[flip_idx] ^= 0xFF;
    fs::write(&pack_path, &pack_bytes)?;

    // Reopen and erase Alice: Charlie's damaged archive payload MUST NOT abort DELETE USER 'alice'!
    let db = TrajectDb::open(f.config())?;
    assert!(
        db.read_multimodal_blob(m_charlie_v1).is_err(),
        "test precondition: charlie's superseded manifest must be unreadable on disk"
    );
    assert!(
        db.read_multimodal_blob(h_alice_v1).is_ok(),
        "test precondition: alice's superseded payload must remain readable before erasure"
    );
    db.delete_user_data("alice")
        .expect("damaged old payload of another user must never abort DELETE USER");
    assert!(
        db.read_multimodal_blob(h_alice_v1).is_err(),
        "alice's superseded v1 payload must still be erased despite charlie's damaged archive"
    );
    Ok(())
}

#[test]
fn gdpr_erasure_legacy_pre_owner_upgrade_and_damaged_wal_archive_backfill() -> Result<()> {
    let f = Fixture::new("gdpr_legacy_upgrade_backfill");
    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let tid_bob = TraceId::new_random();
    let sid_bob = SpanId::new_random();

    let alice_unique_v1 = format!("legacy-alice-v1-{}", pseudo_payload(0x7001_0001, 24));
    let shared_v1 = format!("legacy-shared-v1-{}", pseudo_payload(0x7001_0002, 24));
    let alice_v2_out = format!("legacy-alice-v2-{}", pseudo_payload(0x7001_0003, 24));
    let bob_v2_out = format!("legacy-bob-v2-{}", pseudo_payload(0x7001_0004, 24));

    let (h_alice_unique, h_shared) = {
        let db = TrajectDb::open(f.config())?;

        let mut alice_v1 = Span {
            trace_id: tid_alice,
            span_id: sid_alice,
            user_id: "alice".into(),
            name: "chat".into(),
            input_messages: vec![ChatMessage::new("user", shared_v1.clone())],
            output_text: alice_unique_v1.clone(),
            start_ns: 1_740_000_000_000_000_001,
            end_ns: 1_740_000_000_000_000_002,
            ..Span::default()
        };
        alice_v1
            .attributes
            .insert("_version".into(), JsonValue::Int(1));

        let mut bob_v1 = Span {
            trace_id: tid_bob,
            span_id: sid_bob,
            user_id: "bob".into(),
            name: "chat".into(),
            input_messages: vec![ChatMessage::new("user", shared_v1.clone())],
            output_text: format!("legacy-bob-v1-{}", pseudo_payload(0x7001_0005, 24)),
            start_ns: 1_740_000_000_000_000_003,
            end_ns: 1_740_000_000_000_000_004,
            ..Span::default()
        };
        bob_v1
            .attributes
            .insert("_version".into(), JsonValue::Int(1));

        db.ingest_spans_lww(vec![alice_v1, bob_v1])?;
        db.flush()?;
        let a1 = db.get_trace_spans(&tid_alice)?[0].clone();
        let h_alice_unique = a1.output_blob_ref.expect("alice unique v1");
        let h_shared = a1.context_dag_head.expect("shared v1 dag head");

        // Supersede both and compact segments so v1 rows exist ONLY in WAL (not in .tseg!).
        let mut alice_v2 = Span {
            trace_id: tid_alice,
            span_id: sid_alice,
            user_id: "alice".into(),
            name: "chat".into(),
            output_text: alice_v2_out,
            start_ns: 1_740_000_000_000_000_010,
            end_ns: 1_740_000_000_000_000_011,
            ..Span::default()
        };
        alice_v2
            .attributes
            .insert("_version".into(), JsonValue::Int(2));
        let mut bob_v2 = Span {
            trace_id: tid_bob,
            span_id: sid_bob,
            user_id: "bob".into(),
            name: "chat".into(),
            output_text: bob_v2_out,
            start_ns: 1_740_000_000_000_000_012,
            end_ns: 1_740_000_000_000_000_013,
            ..Span::default()
        };
        bob_v2
            .attributes
            .insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans_lww(vec![alice_v2, bob_v2])?;
        db.flush()?;
        db.query("OPTIMIZE TABLE spans")?;

        (h_alice_unique, h_shared)
    };

    // Simulate an upgraded pre-owner-list (`v1.13.2`) store: remove `lww_reclaim.owners` and
    // `lww_reclaim.owners.migrated`, AND inject one corrupted archived WAL file to verify
    // damage-tolerant backfill never halts open or erasure.
    let _ = fs::remove_file(f.0.join("lww_reclaim.owners"));
    let _ = fs::remove_file(f.0.join("lww_reclaim.owners.migrated"));
    let wal_archive = f.0.join("wal_archive");
    fs::create_dir_all(&wal_archive)?;
    let damaged_archive = wal_archive.join("wal_000000.log");
    fs::write(&damaged_archive, b"TRJW\x01\x00\x00\x00corrupted-archive-frame-bytes-0123456789")?;

    // Open must succeed, and DELETE USER 'alice' must backfill owners from healthy WAL segments,
    // erase Alice's unique superseded payload, and keep Bob's shared superseded DAG head intact!
    let db = TrajectDb::open(f.config())?;
    db.delete_user_data("alice")
        .expect("erasure after pre-owner upgrade must succeed even with one damaged archived WAL");
    assert!(
        db.read_multimodal_blob(h_alice_unique).is_err(),
        "alice's legacy superseded v1 payload must be erased immediately"
    );
    assert!(
        db.reconstruct_messages(h_shared).is_ok(),
        "shared superseded payload owned by bob must stay readable after alice erasure"
    );

    // Remove the damaged archive file so VACUUM + WAL pull + final Bob erasure can complete cleanly.
    fs::remove_file(&damaged_archive)?;
    let vac1 = db.vacuum()?;
    assert_eq!(
        vac1.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(merkle.read_blob(h_alice_unique).is_err());
        assert!(merkle.reconstruct_messages(h_shared).is_ok());
    }
    let wal_after_alice = db.wal_entries_since(0, 5000)?;
    for e in &wal_after_alice {
        assert!(!String::from_utf8_lossy(&e.payload).contains(&alice_unique_v1));
    }
    assert!(
        wal_after_alice
            .iter()
            .any(|e| String::from_utf8_lossy(&e.payload).contains(&shared_v1)),
        "bob's shared v1 WAL record must remain readable"
    );

    // Erase Bob + VACUUM -> shared payload is now deleted too.
    db.delete_user_data("bob")?;
    let vac2 = db.vacuum()?;
    assert_eq!(
        vac2.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(merkle.reconstruct_messages(h_shared).is_err());
    }
    Ok(())
}

#[test]
fn gdpr_erasure_pre_user_superseded_span_and_pitr_restored_db_erases_cleanly() -> Result<()> {
    let f = Fixture::new("gdpr_pre_user_and_pitr");
    let db = TrajectDb::open(f.config())?;

    // Case 1: 1-step pre-user span: v1 (user_id="") -> v2 (user_id="alice")
    let tid1 = TraceId::new_random();
    let sid1 = SpanId::new_random();
    let secret1 = format!("pre-user-1step-secret-{}", pseudo_payload(0x8001_0001, 24));
    let mut s1_v1 = Span {
        trace_id: tid1,
        span_id: sid1,
        user_id: String::new(),
        name: "chat".into(),
        output_text: secret1.clone(),
        start_ns: 1_741_000_000_000_000_001,
        end_ns: 1_741_000_000_000_000_002,
        ..Span::default()
    };
    s1_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    db.ingest_spans_lww(vec![s1_v1])?;
    db.flush()?;
    let h_s1_v1 = db.get_trace_spans(&tid1)?[0]
        .output_blob_ref
        .expect("s1 v1 output");

    let mut s1_v2 = Span {
        trace_id: tid1,
        span_id: sid1,
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: format!("s1-v2-{}", pseudo_payload(0x8001_0002, 24)),
        start_ns: 1_741_000_000_000_000_003,
        end_ns: 1_741_000_000_000_000_004,
        ..Span::default()
    };
    s1_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![s1_v2])?;
    db.flush()?;

    // Case 2: 2-step pre-user span in exclusive trace: v1 ("") -> v2 ("") -> v3 ("alice")
    let tid2 = TraceId::new_random();
    let sid2 = SpanId::new_random();
    let secret2_v1 = format!("pre-user-2step-v1-{}", pseudo_payload(0x8002_0001, 24));
    let secret2_v2 = format!("pre-user-2step-v2-{}", pseudo_payload(0x8002_0002, 24));
    let mut s2_v1 = Span {
        trace_id: tid2,
        span_id: sid2,
        user_id: String::new(),
        name: "chat".into(),
        output_text: secret2_v1.clone(),
        start_ns: 1_741_000_000_000_000_005,
        end_ns: 1_741_000_000_000_000_006,
        ..Span::default()
    };
    s2_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    db.ingest_spans_lww(vec![s2_v1])?;
    db.flush()?;
    let h_s2_v1 = db.get_trace_spans(&tid2)?[0]
        .output_blob_ref
        .expect("s2 v1 output");

    let mut s2_v2 = Span {
        trace_id: tid2,
        span_id: sid2,
        user_id: String::new(),
        name: "chat".into(),
        output_text: secret2_v2.clone(),
        start_ns: 1_741_000_000_000_000_007,
        end_ns: 1_741_000_000_000_000_008,
        ..Span::default()
    };
    s2_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![s2_v2])?;
    db.flush()?;
    let h_s2_v2 = db.get_trace_spans(&tid2)?[0]
        .output_blob_ref
        .expect("s2 v2 output");

    let mut s2_v3 = Span {
        trace_id: tid2,
        span_id: sid2,
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: format!("s2-v3-{}", pseudo_payload(0x8002_0003, 24)),
        start_ns: 1_741_000_000_000_000_009,
        end_ns: 1_741_000_000_000_000_010,
        ..Span::default()
    };
    s2_v3.attributes.insert("_version".into(), JsonValue::Int(3));
    db.ingest_spans_lww(vec![s2_v3])?;
    db.flush()?;

    // Case 3 (negative control): multi-user trace shared with Bob -> ownerless superseded span in
    // that shared trace must NOT be erased when only Alice is erased!
    let tid_shared = TraceId::new_random();
    let sid_anon = SpanId::new_random();
    let shared_anon_v1 = format!("shared-trace-anon-v1-{}", pseudo_payload(0x8003_0001, 24));
    let mut anon_v1 = Span {
        trace_id: tid_shared,
        span_id: sid_anon,
        user_id: String::new(),
        name: "chat".into(),
        output_text: shared_anon_v1,
        start_ns: 1_741_000_000_000_000_011,
        end_ns: 1_741_000_000_000_000_012,
        ..Span::default()
    };
    anon_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    let bob_in_shared = Span {
        trace_id: tid_shared,
        span_id: SpanId::new_random(),
        user_id: "bob".into(),
        name: "chat".into(),
        output_text: format!("bob-shared-trace-{}", pseudo_payload(0x8003_0002, 24)),
        start_ns: 1_741_000_000_000_000_013,
        end_ns: 1_741_000_000_000_000_014,
        ..Span::default()
    };
    let alice_in_shared = Span {
        trace_id: tid_shared,
        span_id: SpanId::new_random(),
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: format!("alice-shared-trace-{}", pseudo_payload(0x8003_0003, 24)),
        start_ns: 1_741_000_000_000_000_015,
        end_ns: 1_741_000_000_000_000_016,
        ..Span::default()
    };
    db.ingest_spans_lww(vec![anon_v1, bob_in_shared, alice_in_shared])?;
    db.flush()?;
    let h_anon_v1 = db
        .get_trace_spans(&tid_shared)?
        .into_iter()
        .find(|s| s.span_id == sid_anon)
        .and_then(|s| s.output_blob_ref)
        .expect("anon v1 output");
    let mut anon_v2 = Span {
        trace_id: tid_shared,
        span_id: sid_anon,
        user_id: String::new(),
        name: "chat".into(),
        output_text: format!("shared-trace-anon-v2-{}", pseudo_payload(0x8003_0004, 24)),
        start_ns: 1_741_000_000_000_000_017,
        end_ns: 1_741_000_000_000_000_018,
        ..Span::default()
    };
    anon_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![anon_v2])?;
    db.flush()?;

    // Compact segments so pre-user v1/v2 rows live only in WAL/reclaim_owners, and snapshot LSN
    // for PITR restore test before deleting Alice.
    db.query("OPTIMIZE TABLE spans")?;
    let pitr_lsn = db.wal_last_lsn();
    let pitr_dir = Fixture::new("gdpr_pitr_restored_erasure");
    TrajectDb::restore_pitr(&f.0, &pitr_dir.0, pitr_lsn)?;

    // Erase Alice on primary + VACUUM: both 1-step and 2-step pre-user superseded payloads MUST
    // be erased, redacted from WAL replication without 500, and physically deleted, while the
    // ownerless span in Bob's shared trace stays intact!
    db.delete_user_data("alice")?;
    let wal_entries = db
        .wal_entries_since(0, 5000)
        .expect("wal_entries_since must cleanly redact pre-user erased spans without 500");
    for e in &wal_entries {
        let s = String::from_utf8_lossy(&e.payload);
        assert!(!s.contains(&secret1), "1-step pre-user v1 must be redacted in WAL");
        assert!(!s.contains(&secret2_v1), "2-step pre-user v1 must be redacted in WAL");
        assert!(!s.contains(&secret2_v2), "2-step pre-user v2 must be redacted in WAL");
    }
    let vac = db.vacuum()?;
    assert_eq!(
        vac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(merkle.read_blob(h_s1_v1).is_err(), "1-step pre-user v1 must be deleted");
        assert!(merkle.read_blob(h_s2_v1).is_err(), "2-step pre-user v1 must be deleted");
        assert!(merkle.read_blob(h_s2_v2).is_err(), "2-step pre-user v2 must be deleted");
        assert!(
            merkle.read_blob(h_anon_v1).is_ok(),
            "ownerless superseded payload in trace shared with bob must NOT be erased"
        );
    }

    // Verify PITR-restored database (which has no pre-copied lww_reclaim.owners.migrated) also
    // backfills owners and erases Alice's superseded pre-user payloads cleanly!
    let restored = TrajectDb::open(pitr_dir.config())?;
    restored.delete_user_data("alice")?;
    let rvac = restored.vacuum()?;
    assert_eq!(
        rvac.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    {
        let merkle = MerkleDagStore::open(pitr_dir.0.join("chunks"))?;
        assert!(merkle.read_blob(h_s1_v1).is_err());
        assert!(merkle.read_blob(h_s2_v1).is_err());
        assert!(merkle.read_blob(h_s2_v2).is_err());
        assert!(merkle.read_blob(h_anon_v1).is_ok());
    }
    Ok(())
}


#[test]
fn gdpr_erasure_local_backup_retains_owner_after_wal_rollover() -> Result<()> {
    let f = Fixture::new("gdpr_p2_seq_a_backup_retain");
    let db = TrajectDb::open(f.config())?;

    let shared_text = format!("Thinking-backup... {}", pseudo_payload(0xA11C_B0B2, 24));
    let tid_alice = TraceId::new_random();
    let sid_alice = SpanId::new_random();
    let tid_bob = TraceId::new_random();
    let sid_bob = SpanId::new_random();
    let tid_charlie = TraceId::new_random();

    // 1. Alice v1 and Bob v1 share `shared_text`; capture a local backup under `data_dir/backups/b1`
    //    holding Alice's v1 BEFORE Alice replaces it and BEFORE WAL rolls over.
    let mut alice_v1 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: shared_text.clone(),
        start_ns: 1_742_000_000_000_000_001,
        end_ns: 1_742_000_000_000_000_002,
        ..Span::default()
    };
    alice_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    let mut bob_v1 = Span {
        trace_id: tid_bob,
        span_id: sid_bob,
        user_id: "bob".into(),
        name: "chat".into(),
        output_text: shared_text.clone(),
        start_ns: 1_742_000_000_000_000_003,
        end_ns: 1_742_000_000_000_000_004,
        ..Span::default()
    };
    bob_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    let charlie = Span {
        trace_id: tid_charlie,
        span_id: SpanId::new_random(),
        user_id: "charlie".into(),
        name: "chat".into(),
        output_text: format!("charlie-trigger-{}", pseudo_payload(0xC4A0_2222, 24)),
        start_ns: 1_742_000_000_000_000_005,
        end_ns: 1_742_000_000_000_000_006,
        ..Span::default()
    };
    db.ingest_spans_lww(vec![alice_v1, bob_v1, charlie])?;
    db.flush()?;
    let h_shared = db.get_trace_spans(&tid_alice)?[0]
        .output_blob_ref
        .expect("shared output ref");

    let local_backup_dir = f.0.join("backups").join("b1");
    fs::create_dir_all(f.0.join("backups"))?;
    db.backup_to(&local_backup_dir)?;

    // 2. Replace Alice's v1 while Bob's row is still LIVE, then roll over older WAL archive files
    //    so ONLY `backups/b1` still holds Alice's v1!
    let mut alice_v2 = Span {
        trace_id: tid_alice,
        span_id: sid_alice,
        user_id: "alice".into(),
        name: "chat".into(),
        output_text: format!("alice-v2-{}", pseudo_payload(0xA11C_2222, 24)),
        start_ns: 1_742_000_000_000_000_010,
        end_ns: 1_742_000_000_000_000_011,
        ..Span::default()
    };
    alice_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![alice_v2])?;
    db.flush()?;
    roll_over_wal_archive(&f.0)?;

    // 3. VACUUM repacks via Charlie's erasure: Alice's owner entry MUST survive because `backups/b1`
    //    still holds Alice's v1 even though Bob's copy is live!
    db.delete_user_data("charlie")?;
    let vac1 = db.vacuum()?;
    assert_eq!(
        vac1.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    assert!(f.0.join("lww_reclaim.owners").is_file());

    // 4. Bob replaces his row and is erased + VACUUM: `h_shared` MUST survive for Alice's backup!
    let mut bob_v2 = Span {
        trace_id: tid_bob,
        span_id: sid_bob,
        user_id: "bob".into(),
        name: "chat".into(),
        output_text: format!("bob-v2-{}", pseudo_payload(0xB0B0_2222, 24)),
        start_ns: 1_742_000_000_000_000_020,
        end_ns: 1_742_000_000_000_000_021,
        ..Span::default()
    };
    bob_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![bob_v2])?;
    db.flush()?;
    db.delete_user_data("bob")?;
    let vac2 = db.vacuum()?;
    assert_eq!(
        vac2.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(
            merkle.read_blob(h_shared).is_ok(),
            "shared chunk retained by Alice's local backup must survive Bob's erasure + VACUUM"
        );
    }

    // 5. Once Alice's backup is removed and Alice is erased + VACUUM, `h_shared` is deleted.
    fs::remove_dir_all(&local_backup_dir)?;
    db.delete_user_data("alice")?;
    let vac3 = db.vacuum()?;
    assert_eq!(
        vac3.get("merkle_reclaim").and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    {
        let merkle = MerkleDagStore::open(f.0.join("chunks"))?;
        assert!(merkle.read_blob(h_shared).is_err());
    }
    Ok(())
}
