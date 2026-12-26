//! Track 0 v1.10.0 Storage Correctness & GDPR Security E2E tests:
//!
//! 1. **GDPR deferred purge before cold-storage mount**:
//!    - Durable, crash-safe deferred GDPR purge ledger (`deferred_gdpr_purges.ledger`),
//!      AEAD-encrypted under TDE `KeyRing` with zero plaintext `user_id` / `trace_id` on disk
//!      and strict downgrade protection.
//!    - Deferred `delete_user_data` and `purge_trace` purges execute strictly BEFORE any newly
//!      opened cold segment is mounted into `ColumnarStore::segments` — even when a subsequent
//!      cold segment fails with an I/O error during partial attach, or when a segment's own
//!      data read fails after footer open. Purged rows are NEVER readable, not even transiently.
//!    - Ledger persists across crashes/partial attaches until every pending cold segment is
//!      cleanly processed, then removes itself atomically.
//! 2. **Pending-only LWW delete**:
//!    - `ingest_spans_lww` delete tombstone for a key whose older live version (plain or
//!      versioned) lives ONLY in detached cold storage durably persists the compact tombstone
//!      to WAL + memtable, survives crash/WAL-replay, survives `compact()` / `vacuum()` /
//!      `compact_tenant_partitioned()` while cold segments remain detached, and permanently
//!      hides the deleted key after cold attach AND subsequent `OPTIMIZE TABLE spans FINAL`.
//! 3. **LWW dedup flag consistency**:
//!    - Direct plain `ingest_spans` onto a reconciled LWW store switches dedup on durably.
//!    - `restore_from_tape` of a plain segment onto a reconciled LWW store switches dedup on.
//!    - Failed cold rewrite during `ingest_spans_lww` switches dedup on before returning `Err`.
//!    - Dual-marker crash state (`lww_unreconciled` + stale `lww_reconciled`) converges cleanly.
//!    - Concurrent memtable/segment LWW interleaving never exposes duplicate or deleted rows.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{is_aead_envelope, KeyRing};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::columnar_seg::{ColumnarSegment, DEFERRED_GDPR_LEDGER_FILE};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::wal::{SyncMode, WalEntry, WalRecordType};
use trajectdb::{DbConfig, DbError, RetentionPolicy, TrajectDb};

const BASE_NS: u64 = 1_790_000_000_000_000_000;

fn make_temp_dir(tag: &str) -> PathBuf {
    let nonce = SpanId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("trajectdb_v110_track0_{tag}_{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    cfg.wal_sync_mode = SyncMode::Always;
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

fn cfg_with_cold(dir: &Path, store: &Arc<dyn ObjectStore>) -> DbConfig {
    let mut c = cfg(dir);
    c.cold_store = Some(store.clone());
    c
}

fn make_span(tid: TraceId, sid: SpanId, user_id: &str, name: &str, offset_ns: u64) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        user_id: user_id.into(),
        agent_name: "Track0Bot".into(),
        name: name.into(),
        kind: SpanKind::Llm,
        model: "gpt-5".into(),
        start_ns: BASE_NS + offset_ns,
        end_ns: BASE_NS + offset_ns + 1_000,
        status: SpanStatus::Ok,
        ..Span::default()
    }
}

fn lww_span(tid: TraceId, sid: SpanId, name: &str, ver: u64, deleted: bool) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("_version".to_string(), JsonValue::Int(ver as i64));
    if deleted {
        attrs.insert("is_deleted".to_string(), JsonValue::Bool(true));
    }
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.into(),
        kind: SpanKind::Llm,
        start_ns: BASE_NS + ver,
        end_ns: BASE_NS + ver + 1_000,
        status: SpanStatus::Ok,
        attributes: attrs,
        ..Span::default()
    }
}

fn plain_span(name: &str) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        kind: SpanKind::Llm,
        start_ns: BASE_NS + 10_000,
        end_ns: BASE_NS + 11_000,
        status: SpanStatus::Ok,
        ..Span::default()
    }
}

fn count_where(db: &TrajectDb, where_sql: &str) -> i64 {
    let sql = if where_sql.is_empty() {
        "SELECT COUNT(*) FROM spans".to_string()
    } else {
        format!("SELECT COUNT(*) FROM spans WHERE {where_sql}")
    };
    db.query(&sql).unwrap().rows[0][0].as_i64().unwrap()
}

fn names_for_trace(db: &TrajectDb, tid: TraceId) -> Vec<String> {
    let res = db
        .query(&format!(
            "SELECT name FROM spans WHERE trace_id = '{}'",
            tid.to_hex()
        ))
        .unwrap();
    let mut out: Vec<String> = res
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(str::to_string))
        .collect();
    out.sort();
    out
}

fn manifest_cold_keys(dir: &Path) -> Vec<String> {
    let manifest = fs::read_to_string(dir.join("segments").join("MANIFEST")).unwrap();
    manifest
        .lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("cold_seg=")?;
            let parts: Vec<&str> = rest.split('|').collect();
            (parts.len() == 3).then(|| parts[1].to_string())
        })
        .collect()
}

fn manifest_local_segments(dir: &Path) -> Vec<PathBuf> {
    let segs_dir = dir.join("segments");
    let manifest = fs::read_to_string(segs_dir.join("MANIFEST")).unwrap();
    manifest
        .lines()
        .filter_map(|l| l.trim().strip_prefix("seg="))
        .map(|f| segs_dir.join(f))
        .collect()
}

fn ledger_path(dir: &Path) -> PathBuf {
    dir.join("segments").join(DEFERRED_GDPR_LEDGER_FILE)
}

fn unreconciled_marker(dir: &Path) -> PathBuf {
    dir.join("lww_unreconciled")
}

fn reconciled_marker(dir: &Path) -> PathBuf {
    dir.join("lww_reconciled")
}

fn mark_reconciled(dir: &Path) {
    let _ = fs::remove_file(unreconciled_marker(dir));
    fs::write(reconciled_marker(dir), b"1").unwrap();
}

fn encode_gdpr_payload(ver: u64, id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + 8 + id.len());
    out.extend_from_slice(b"V2\0");
    out.extend_from_slice(&ver.to_le_bytes());
    out.extend_from_slice(id.as_bytes());
    out
}

fn bytes_contain_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// ObjectStore wrapper that fails all reads for a specific `fail_key`.
struct FailOneReadStore {
    inner: LocalFsObjectStore,
    fail_key: String,
    failed_reads: AtomicUsize,
}

impl FailOneReadStore {
    fn check(&self, key: &str) -> trajectdb::Result<()> {
        if key.trim_start_matches('/') == self.fail_key {
            self.failed_reads.fetch_add(1, Ordering::Relaxed);
            return Err(DbError::Storage(format!(
                "injected cold read error for '{key}'"
            )));
        }
        Ok(())
    }
}

impl ObjectStore for FailOneReadStore {
    fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        self.check(key)?;
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> trajectdb::Result<Vec<u8>> {
        self.check(key)?;
        self.inner.get_range(key, start, end_inclusive)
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

/// ObjectStore wrapper that serves the 3 metadata `get_range` reads performed by
/// `open_remote_with_keyring` (`tail`, `footer`, and coalesced `zonemap`+dir metadata) so
/// `open_remote` succeeds, then fails all subsequent data-block reads (`read_all_spans()`)
/// for `fail_key`, simulating a mid-attach data-block S3 error while deferred GDPR purges
/// are pending!
struct FailDataBlockReadStore {
    inner: LocalFsObjectStore,
    fail_key: String,
    allow_open_reads: usize,
    open_reads: AtomicUsize,
    failed_data_reads: AtomicUsize,
}

impl ObjectStore for FailDataBlockReadStore {
    fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        if key.trim_start_matches('/') == self.fail_key {
            self.failed_data_reads.fetch_add(1, Ordering::Relaxed);
            return Err(DbError::Storage(format!(
                "injected full-get failure for '{key}'"
            )));
        }
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> trajectdb::Result<Vec<u8>> {
        if key.trim_start_matches('/') == self.fail_key {
            let seen = self.open_reads.fetch_add(1, Ordering::Relaxed);
            if seen >= self.allow_open_reads {
                self.failed_data_reads.fetch_add(1, Ordering::Relaxed);
                return Err(DbError::Storage(format!(
                    "injected data-block range failure for '{key}' [{start}..={end_inclusive}] (read #{seen})"
                )));
            }
        }
        self.inner.get_range(key, start, end_inclusive)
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

/// ObjectStore wrapper that can toggle read-only / fail-on-read-after-open to simulate failed cold
/// rewrites during `ingest_spans_lww` or `delete_user_data`.
struct FaultyColdStore {
    inner: LocalFsObjectStore,
    fail_reads: AtomicBool,
    fail_writes: AtomicBool,
}

impl ObjectStore for FaultyColdStore {
    fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
        if self.fail_writes.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!("injected write failure on '{key}'")));
        }
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
        if self.fail_writes.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!("injected cas failure on '{key}'")));
        }
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!("injected get failure on '{key}'")));
        }
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> trajectdb::Result<Vec<u8>> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!("injected range failure on '{key}'")));
        }
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> trajectdb::Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> trajectdb::Result<()> {
        if self.fail_writes.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!("injected delete failure on '{key}'")));
        }
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> trajectdb::Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

fn legacy_integer_user(key: &str, id: i64) -> Span {
    let mut span = make_span(TraceId::new_random(), SpanId::new_random(), "", "legacy", 1);
    span.attributes.insert(key.into(), JsonValue::Int(id));
    span
}

#[test]
fn erase_legacy_integer_users_without_changing_column_equality() -> trajectdb::Result<()> {
    for flush in [false, true] {
        let dir = make_temp_dir("legacy_integer_user");
        let db = TrajectDb::open(cfg(&dir))?;
        let mut other = legacy_integer_user("user.id", 42);
        other.user_id = "other".into();
        db.ingest_spans(vec![
            legacy_integer_user("user.id", 42),
            legacy_integer_user("botx.operator_id", 42),
            legacy_integer_user("enduser.id", 420),
            other,
        ])?;
        if flush {
            db.flush()?;
        }
        db.query("DELETE FROM spans WHERE user_id = '42'")?;
        assert_eq!(count_where(&db, ""), 4);
        assert_eq!(db.query("DELETE USER '042'")?.rows[0][1], JsonValue::Int(0));
        assert_eq!(db.query("DELETE USER '42'")?.rows[0][1], JsonValue::Int(2));
        assert_eq!(count_where(&db, ""), 2);
        assert_eq!(count_where(&db, "user_id = 'other'"), 1);
        drop(db);
        let db = TrajectDb::open(cfg(&dir))?;
        assert_eq!(count_where(&db, ""), 2);
        assert_eq!(db.query("DELETE USER '420'")?.rows[0][1], JsonValue::Int(1));
        assert_eq!(count_where(&db, "user_id = 'other'"), 1);
        drop(db);
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

#[test]
fn erase_legacy_integer_users_on_cold_attach_and_live_purge() -> trajectdb::Result<()> {
    let base = make_temp_dir("legacy_integer_cold");
    let dir = base.join("data");
    let cold_dir = base.join("cold");
    tier_two_segments_cold(
        &dir,
        &cold_dir,
        None,
        vec![legacy_integer_user("fi.user.id", -42)],
        vec![legacy_integer_user("enduser.id", 7)],
    );
    let db = TrajectDb::open(cfg(&dir))?;
    db.apply_replicated_wal_entries(vec![WalEntry {
        lsn: 50,
        record_type: WalRecordType::GdprPurgeUser,
        payload: encode_gdpr_payload(BASE_NS + 10_000, "-42"),
    }])?;
    db.attach_cold_object_store(Arc::new(LocalFsObjectStore::new(&cold_dir)?))?;
    assert_eq!(count_where(&db, ""), 1);
    assert_eq!(db.query("DELETE USER '7'")?.rows[0][1], JsonValue::Int(1));
    assert_eq!(count_where(&db, ""), 0);
    drop(db);
    let _ = fs::remove_dir_all(base);
    Ok(())
}

#[test]
fn numeric_user_miss_skips_cold_data_even_when_attribute_indexes_overflow() -> trajectdb::Result<()> {
    let base = make_temp_dir("numeric_user_pruning");
    let dir = base.join("data");
    let cold_dir = base.join("cold");
    let mut users: Vec<_> = (12_000..13_026)
        .map(|id| {
            let mut span = plain_span("chat");
            span.user_id = id.to_string();
            span.attributes.insert("user.id".into(), JsonValue::String(span.user_id.clone()));
            span
        })
        .collect();
    users.push(plain_span("anonymous"));
    let mut overflow = plain_span("many unindexed keys");
    for i in 0..257 {
        overflow.attributes.insert(format!("array{i}"), JsonValue::Array(Vec::new()));
    }
    tier_two_segments_cold(&dir, &cold_dir, None, users, vec![overflow]);
    let mut maps = Vec::new();
    for key in manifest_cold_keys(&dir) {
        let seg = ColumnarSegment::open(cold_dir.join(key.trim_start_matches('/')))?;
        maps.push(seg.zonemap);
    }
    assert_eq!(maps.len(), 2);
    assert!(maps.iter().any(|zm| zm.unindexed_attr_val_keys.contains("user.id")));
    assert!(maps.iter().any(|zm| zm.attr_val_bloom.is_none()));
    // Avoid depending on the false-positive rate of the ordinary stored-user Bloom.
    let absent = (20_000..21_000)
        .map(|i| i.to_string())
        .find(|id| maps.iter().all(|zm| !zm.may_match_user(id)))
        .expect("a stored-user Bloom miss");
    let faulty = Arc::new(FaultyColdStore {
        inner: LocalFsObjectStore::new(&cold_dir)?,
        fail_reads: AtomicBool::new(false),
        fail_writes: AtomicBool::new(false),
    });
    let store: Arc<dyn ObjectStore> = faulty.clone();
    let db = TrajectDb::open(cfg_with_cold(&dir, &store))?;
    faulty.fail_reads.store(true, Ordering::Release);
    assert_eq!(db.query(&format!("DELETE USER '{absent}'"))?.rows[0][1], JsonValue::Int(0));
    db.apply_replicated_wal_entries(vec![WalEntry {
        lsn: 50_000,
        record_type: WalRecordType::GdprPurgeUser,
        payload: encode_gdpr_payload(BASE_NS + 10_000, &absent),
    }])?;
    faulty.fail_reads.store(false, Ordering::Release);
    assert_eq!(db.query("DELETE USER '12345'")?.rows[0][1], JsonValue::Int(1));
    drop(db);
    let _ = fs::remove_dir_all(base);
    Ok(())
}

/// Helper: tier two flushed segments to cold storage.
fn tier_two_segments_cold(
    dir: &Path,
    cold_dir: &Path,
    key_ring: Option<KeyRing>,
    s1_spans: Vec<Span>,
    s2_spans: Vec<Span>,
) {
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(cold_dir).unwrap());
    let mut c = cfg_with_cold(dir, &store);
    c.key_ring = key_ring;
    let db = TrajectDb::open(c).unwrap();
    db.ingest_spans(s1_spans).unwrap();
    db.flush().unwrap();
    db.ingest_spans(s2_spans).unwrap();
    db.flush().unwrap();
    db.set_retention_policy(RetentionPolicy {
        policy_id: "track0_cold_1h".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(3_600),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        rules: Vec::new(),
            created_ns: BASE_NS,
    })
    .unwrap();
    let ret = db
        .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
        .unwrap();
    assert_eq!(
        ret.get("moved_cold").and_then(|v| v.as_i64()),
        Some(2),
        "both segments must move to cold storage: {ret:?}"
    );
}

// =================================================================================================
// GDPR Deferred Purge Before Cold-Storage Mount (Plaintext + TDE + Fault Injection)
// =================================================================================================

#[test]
fn test_th13528_gdpr_user_and_trace_deferred_purge_before_partial_and_full_cold_attach() {
    let base = make_temp_dir("th13528_partial_attach");
    let dir = base.join("data");
    let cold_dir = base.join("cold_store");
    let victim_user = "gdpr_victim_user";
    let victim_trace = TraceId::new_random();
    let t_s1_user = TraceId::new_random();
    let t_s1_surv = TraceId::new_random();
    let t_s2_user = TraceId::new_random();
    let t_s2_surv = TraceId::new_random();

    // 1. Create two cold segments (S1 and S2), each containing rows for `victim_user`,
    //    `victim_trace`, and a distinct survivor.
    tier_two_segments_cold(
        &dir,
        &cold_dir,
        None,
        vec![
            make_span(t_s1_user, SpanId::new_random(), victim_user, "s1_victim_u", 1),
            make_span(victim_trace, SpanId::new_random(), "trace_owner", "s1_victim_t", 2),
            make_span(t_s1_surv, SpanId::new_random(), "survivor_1", "s1_survivor", 3),
        ],
        vec![
            make_span(t_s2_user, SpanId::new_random(), victim_user, "s2_victim_u", 4),
            make_span(victim_trace, SpanId::new_random(), "trace_owner", "s2_victim_t", 5),
            make_span(t_s2_surv, SpanId::new_random(), "survivor_2", "s2_survivor", 6),
        ],
    );

    let cold_keys = manifest_cold_keys(&dir);
    assert_eq!(cold_keys.len(), 2, "must have 2 cold segments: {cold_keys:?}");

    // 2. Simulate crash after WAL append during live `delete_user_data` and `purge_trace`:
    //    attach a store whose data reads fail after open so WAL durably records both
    //    `GdprPurgeUser` and `GdprPurgeTrace` while S1 & S2 remain UNPURGED in cold storage!
    {
        let faulty = Arc::new(FaultyColdStore {
            inner: LocalFsObjectStore::new(&cold_dir).unwrap(),
            fail_reads: AtomicBool::new(false),
            fail_writes: AtomicBool::new(false),
        });
        let faulty_dyn: Arc<dyn ObjectStore> = faulty.clone();
        let db = TrajectDb::open(cfg_with_cold(&dir, &faulty_dyn)).unwrap();
        // Also ingest a hot local segment with victim + survivor data.
        db.ingest_spans(vec![
            make_span(TraceId::new_random(), SpanId::new_random(), victim_user, "hot_victim_u", 10),
            make_span(victim_trace, SpanId::new_random(), "trace_owner", "hot_victim_t", 11),
            make_span(TraceId::new_random(), SpanId::new_random(), "survivor_hot", "hot_survivor", 12),
        ])
        .unwrap();
        db.flush().unwrap();

        // Inject cold read failures so `delete_user_data` and `purge_trace` append their WAL
        // records and purge hot segments, then fail before rewriting S1/S2 on S3!
        faulty.fail_reads.store(true, Ordering::Release);
        assert!(
            db.delete_user_data(victim_user).is_err(),
            "cold read fault must fail live delete_user_data after WAL append"
        );
        assert!(
            db.purge_trace(&victim_trace).is_err(),
            "cold read fault must fail live purge_trace after WAL append"
        );
    }

    // 3. Reopen WITHOUT cold_store (detached cold segments):
    //    - WAL replay must succeed (no deadlock!), purge hot segments, and durably write BOTH
    //      `victim_user` and `victim_trace` into `deferred_gdpr_purges.ledger` (NOT MANIFEST).
    //    - Live `delete_user_data` & `purge_trace` must still refuse while cold is detached.
    //    - Partial cold attach (S1 succeeds, S2 fails with I/O error) MUST purge S1 BEFORE
    //      mounting S1 so `victim_user` and `victim_trace` are NEVER readable on S1!
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(
            db.delete_user_data(victim_user).is_err(),
            "live delete_user_data must refuse while cold segments are detached"
        );
        assert!(
            db.purge_trace(&victim_trace).is_err(),
            "live purge_trace must refuse while cold segments are detached"
        );
        assert!(
            ledger_path(&dir).exists(),
            "deferred_gdpr_purges.ledger must be persisted on disk while cold segments are detached"
        );
        let manifest_text = fs::read_to_string(dir.join("segments").join("MANIFEST")).unwrap();
        assert!(
            !manifest_text.contains("deferred_purge_user=")
                && !manifest_text.contains("deferred_purge_trace="),
            "MANIFEST must never store legacy plaintext deferred_purge_* lines"
        );
        assert_eq!(count_where(&db, ""), 1, "only hot_survivor visible while cold is detached");

        let fail_s2 = Arc::new(FailOneReadStore {
            inner: LocalFsObjectStore::new(&cold_dir).unwrap(),
            fail_key: cold_keys[1].clone(),
            failed_reads: AtomicUsize::new(0),
        });
        let res = db.attach_cold_object_store(fail_s2.clone());
        assert!(res.is_err(), "partial attach failing S2 must return Err");
        assert!(
            fail_s2.failed_reads.load(Ordering::Relaxed) > 0,
            "attach must have attempted to read S2"
        );

        // CRITICAL ASSERTION: S1 is mounted & readable for its survivor, while ZERO
        // purged rows (`victim_user` or `victim_trace`) are readable on S1!
        assert_eq!(
            count_where(&db, &format!("user_id = '{victim_user}'")),
            0,
            "purged user rows in partially mounted S1 MUST NEVER be readable!"
        );
        assert_eq!(
            count_where(&db, &format!("trace_id = '{}'", victim_trace.to_hex())),
            0,
            "purged trace rows in partially mounted S1 MUST NEVER be readable!"
        );
        assert_eq!(
            count_where(&db, "user_id = 'survivor_1'"),
            1,
            "S1 survivor must be readable after partial attach"
        );
        assert_eq!(
            count_where(&db, "user_id = 'survivor_2'"),
            0,
            "S2 must still be detached/pending"
        );
        assert_eq!(count_where(&db, ""), 2, "only hot_survivor + s1_survivor visible");
        assert!(
            ledger_path(&dir).exists(),
            "deferred purge ledger MUST stay on disk while S2 is still pending!"
        );
    }

    // 4. Reopen (simulating crash after partial attach!) & complete full attach:
    //    S2 must now be purged BEFORE mount, both survivors + hot survivor remain readable,
    //    all purged rows remain permanently purged, and the ledger file is cleaned up!
    {
        let healthy: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(
            ledger_path(&dir).exists(),
            "ledger must survive reopen while S2 is still pending"
        );
        let mounted = db.attach_cold_object_store(healthy).unwrap();
        assert_eq!(mounted, 1, "remaining S2 segment must be purged and mounted");
        assert_eq!(
            count_where(&db, &format!("user_id = '{victim_user}'")),
            0,
            "purged user must have 0 rows after full attach"
        );
        assert_eq!(
            count_where(&db, &format!("trace_id = '{}'", victim_trace.to_hex())),
            0,
            "purged trace must have 0 rows after full attach"
        );
        assert_eq!(count_where(&db, "user_id = 'survivor_hot'"), 1);
        assert_eq!(count_where(&db, "user_id = 'survivor_1'"), 1);
        assert_eq!(count_where(&db, "user_id = 'survivor_2'"), 1);
        assert_eq!(count_where(&db, ""), 3);
        assert!(
            !ledger_path(&dir).exists(),
            "deferred purge ledger must be removed once zero pending cold segments remain"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_th13528_tde_encrypted_deferred_ledger_zero_plaintext_and_read_fault_blocks_mount() {
    let base = make_temp_dir("th13528_tde_ledger");
    let dir = base.join("data");
    let cold_dir = base.join("cold_store");
    let master_key = [0xA7u8; 32];
    let kr = KeyRing::new(1, master_key);

    let secret_user = "pii_alice_gdpr_secret_9942@example.com";
    let secret_trace = TraceId::new_random();
    let surv_t1 = TraceId::new_random();
    let surv_t2 = TraceId::new_random();

    // 1. Tier two TDE-encrypted cold segments S1 & S2.
    tier_two_segments_cold(
        &dir,
        &cold_dir,
        Some(kr.clone()),
        vec![
            make_span(TraceId::new_random(), SpanId::new_random(), secret_user, "s1_pii", 1),
            make_span(secret_trace, SpanId::new_random(), "owner_x", "s1_trace_pii", 2),
            make_span(surv_t1, SpanId::new_random(), "keep_1", "s1_keep", 3),
        ],
        vec![
            make_span(TraceId::new_random(), SpanId::new_random(), secret_user, "s2_pii", 4),
            make_span(secret_trace, SpanId::new_random(), "owner_x", "s2_trace_pii", 5),
            make_span(surv_t2, SpanId::new_random(), "keep_2", "s2_keep", 6),
        ],
    );
    let cold_keys = manifest_cold_keys(&dir);
    assert_eq!(cold_keys.len(), 2);

    // 2. Reopen detached (WITH KeyRing) and apply replicated GDPR purge WAL records for both
    //    `secret_user` and `secret_trace` while cold segments are detached!
    {
        let mut c = cfg(&dir);
        c.key_ring = Some(kr.clone());
        // Disable 256 KiB aligned block cache so `open_remote` footer reads stay at `start >= 64`
        // (proving `open_remote` succeeds) while post-open `read_all_spans()` hits the data-block
        // fault at `start < 64` inside the deferred GDPR purge loop!
        c.block_cache_bytes = 0;
        let db = TrajectDb::open(c).unwrap();
        let applied = db
            .apply_replicated_wal_entries(vec![
                WalEntry {
                    lsn: 100,
                    record_type: WalRecordType::GdprPurgeUser,
                    payload: encode_gdpr_payload(BASE_NS + 50_000, secret_user),
                },
                WalEntry {
                    lsn: 101,
                    record_type: WalRecordType::GdprPurgeTrace,
                    payload: encode_gdpr_payload(BASE_NS + 50_001, &secret_trace.to_hex()),
                },
            ])
            .unwrap();
        assert_eq!(applied, 2);

        // Verify TDE zero-plaintext on disk for BOTH `deferred_gdpr_purges.ledger` AND `MANIFEST`!
        let ledger_bytes = fs::read(ledger_path(&dir)).expect("encrypted ledger must exist");
        assert!(
            is_aead_envelope(&ledger_bytes),
            "deferred GDPR purge ledger MUST be AEAD-encrypted when TDE key_ring is active"
        );
        assert!(
            !bytes_contain_subslice(&ledger_bytes, secret_user.as_bytes()),
            "TDE ledger MUST NOT contain plaintext user_id!"
        );
        assert!(
            !bytes_contain_subslice(&ledger_bytes, secret_trace.to_hex().as_bytes())
                && !bytes_contain_subslice(&ledger_bytes, &secret_trace.0),
            "TDE ledger MUST NOT contain plaintext trace_id!"
        );
        let manifest_bytes = fs::read(dir.join("segments").join("MANIFEST")).unwrap();
        assert!(
            !bytes_contain_subslice(&manifest_bytes, secret_user.as_bytes())
                && !bytes_contain_subslice(&manifest_bytes, secret_trace.to_hex().as_bytes()),
            "MANIFEST MUST NOT leak user_id or trace_id in plaintext!"
        );

        // 3. Inject a data-block read fault on S1 (footer open succeeds, data read fails):
        //    S1 MUST NOT be mounted because deferred purge cannot verify/purge it!
        let fail_data_s1 = Arc::new(FailDataBlockReadStore {
            inner: LocalFsObjectStore::new(&cold_dir).unwrap(),
            fail_key: cold_keys[0].clone(),
            allow_open_reads: 3,
            open_reads: AtomicUsize::new(0),
            failed_data_reads: AtomicUsize::new(0),
        });
        let attach_data_err = db.attach_cold_object_store(fail_data_s1.clone());
        assert!(
            attach_data_err.is_err(),
            "attach must fail when S1 data read fails during deferred GDPR purge"
        );
        assert!(
            fail_data_s1.open_reads.load(Ordering::Relaxed) > 3,
            "S1 open_remote (3 metadata reads) must have succeeded before post-open data-block fault"
        );
        assert!(
            fail_data_s1.failed_data_reads.load(Ordering::Relaxed) > 0,
            "data-block read failure must have been triggered on S1"
        );
        // S2 was clean & mounted (purged!), while unverified S1 was NOT mounted (0 rows from S1!).
        assert_eq!(
            count_where(&db, &format!("user_id = '{secret_user}'")),
            0,
            "purged user MUST NEVER be visible on either S1 or S2"
        );
        assert_eq!(
            count_where(&db, &format!("trace_id = '{}'", secret_trace.to_hex())),
            0,
            "purged trace MUST NEVER be visible on either S1 or S2"
        );
        assert_eq!(
            count_where(&db, "user_id = 'keep_1'"),
            0,
            "unverified S1 whose data read failed MUST NOT be mounted!"
        );
        assert_eq!(
            count_where(&db, "user_id = 'keep_2'"),
            1,
            "S2 whose deferred purge succeeded IS cleanly mounted"
        );
        assert!(
            ledger_path(&dir).exists(),
            "ledger must remain on disk while S1 is still pending"
        );
    }

    // 4. Downgrade protection: opening WITHOUT key_ring MUST fail closed!
    assert!(
        TrajectDb::open(cfg(&dir)).is_err(),
        "opening TDE store with encrypted deferred GDPR ledger without key_ring MUST fail closed"
    );

    // 5. Reopen WITH `cfg.cold_store = Some(healthy)` AND `key_ring` (open-time cold attach!):
    //    S1 is now purged BEFORE mount during `TrajectDb::open`, both survivors are readable,
    //    secret user & trace are permanently 0 rows, and the ledger is cleanly removed!
    {
        let healthy: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
        let mut c = cfg_with_cold(&dir, &healthy);
        c.key_ring = Some(kr);
        let db = TrajectDb::open(c).unwrap();
        assert_eq!(count_where(&db, &format!("user_id = '{secret_user}'")), 0);
        assert_eq!(
            count_where(&db, &format!("trace_id = '{}'", secret_trace.to_hex())),
            0
        );
        assert_eq!(count_where(&db, "user_id = 'keep_1'"), 1);
        assert_eq!(count_where(&db, "user_id = 'keep_2'"), 1);
        assert_eq!(count_where(&db, ""), 2);
        assert!(
            !ledger_path(&dir).exists(),
            "encrypted ledger must be removed after open-time full cold attach completes"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_th13528_fully_purged_cold_segment_dropped_before_mount() {
    let base = make_temp_dir("th13528_full_drop");
    let dir = base.join("data");
    let cold_dir = base.join("cold_store");
    let victim = "entire_seg_victim";

    // S1 contains ONLY victim rows (100% purged); S2 contains survivor.
    tier_two_segments_cold(
        &dir,
        &cold_dir,
        None,
        vec![
            make_span(TraceId::new_random(), SpanId::new_random(), victim, "v1", 1),
            make_span(TraceId::new_random(), SpanId::new_random(), victim, "v2", 2),
        ],
        vec![make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "only_survivor",
            "s2_alive",
            3,
        )],
    );
    let cold_keys = manifest_cold_keys(&dir);
    assert_eq!(cold_keys.len(), 2);

    // Defer purge while detached, then run partial attach failing S2.
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        db.apply_replicated_wal_entries(vec![WalEntry {
            lsn: 50,
            record_type: WalRecordType::GdprPurgeUser,
            payload: encode_gdpr_payload(BASE_NS + 10_000, victim),
        }])
        .unwrap();

        let fail_s2 = Arc::new(FailOneReadStore {
            inner: LocalFsObjectStore::new(&cold_dir).unwrap(),
            fail_key: cold_keys[1].clone(),
            failed_reads: AtomicUsize::new(0),
        });
        assert!(db.attach_cold_object_store(fail_s2).is_err());
        assert_eq!(count_where(&db, ""), 0, "100%-purged S1 must be dropped, not mounted");
        assert!(
            !LocalFsObjectStore::new(&cold_dir)
                .unwrap()
                .exists(&cold_keys[0])
                .unwrap(),
            "old unpurged S1 object must be deleted from cold store after manifest commit"
        );
    }

    // Complete full attach on reopen.
    {
        let healthy: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
        let db = TrajectDb::open(cfg_with_cold(&dir, &healthy)).unwrap();
        assert_eq!(count_where(&db, &format!("user_id = '{victim}'")), 0);
        assert_eq!(count_where(&db, "user_id = 'only_survivor'"), 1);
        assert_eq!(count_where(&db, ""), 1);
        assert!(!ledger_path(&dir).exists());
    }

    let _ = fs::remove_dir_all(&base);
}

// =================================================================================================
// Pending-Only LWW Delete Never Resurrects Across Compaction, Cold Attach, & Reconcile
// =================================================================================================

#[test]
fn test_th13530_pending_only_lww_delete_survives_compaction_cold_attach_and_reconcile() {
    let base = make_temp_dir("th13530_pending_only_delete");
    let dir = base.join("data");
    let cold_dir = base.join("cold_store");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());

    // Two keys living ONLY in detached cold storage:
    // 1. K_plain: plain span (version 0, NO LWW attrs at all!)
    // 2. K_ver: versioned LWW span (_version = 1)
    let t_plain = TraceId::new_random();
    let s_plain = SpanId::new_random();
    let t_ver = TraceId::new_random();
    let s_ver = SpanId::new_random();
    let t_surv = TraceId::new_random();
    let s_surv = SpanId::new_random();

    {
        let db = TrajectDb::open(cfg_with_cold(&dir, &store)).unwrap();
        let mut k_plain = plain_span("k_plain_v0");
        k_plain.trace_id = t_plain;
        k_plain.span_id = s_plain;
        let mut surv = plain_span("cold_survivor");
        surv.trace_id = t_surv;
        surv.span_id = s_surv;
        db.ingest_spans(vec![k_plain, lww_span(t_ver, s_ver, "k_ver_v1", 1, false), surv])
            .unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "th13530_cold_1h".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(ret.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
    }

    mark_reconciled(&dir);

    // Reopen WITHOUT cold store: K_plain and K_ver exist ONLY in pending_cold!
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(
            reconciled_marker(&dir).exists() && !unreconciled_marker(&dir).exists(),
            "precondition: detached open keeps lww_reconciled"
        );

        // Delete BOTH pending-only keys via `ingest_spans_lww` (including a version-0 delete
        // against the version-0 plain cold row and a version-2 delete against v1!).
        let mut plain_del = plain_span("k_plain_deleted");
        plain_del.trace_id = t_plain;
        plain_del.span_id = s_plain;
        plain_del
            .attributes
            .insert("is_deleted".into(), JsonValue::Bool(true));

        let applied = db
            .ingest_spans_lww(vec![plain_del, lww_span(t_ver, s_ver, "k_ver_deleted", 2, true)])
            .unwrap();
        assert_eq!(applied, 2, "both pending-only LWW deletes must be applied");
        assert!(
            unreconciled_marker(&dir).exists() && !reconciled_marker(&dir).exists(),
            "pending-only LWW delete MUST durably turn read-time dedup ON!"
        );

        // Flush tombstones + ingest local filler segments, then run compact(),
        // compact_tenant_partitioned(), AND vacuum() while cold storage is STILL detached!
        db.flush().unwrap();
        db.ingest_spans(vec![plain_span("local_filler_1")]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![plain_span("local_filler_2")]).unwrap();
        db.flush().unwrap();

        // Standalone server (write_order = true) with dedup on and a detached cold segment
        // must not merge live local segments until the cold store is attached.
        let (sc1, _) = db.compact().unwrap();
        assert_eq!(sc1, 0, "standalone compaction must wait until cold store is attached");
        assert!(
            unreconciled_marker(&dir).exists(),
            "compaction while cold segment is pending MUST keep dedup ON"
        );
        let (tp_segs, _) = db.compact_tenant_partitioned(16_384).unwrap();
        assert_eq!(tp_segs, 0, "tenant compaction must wait until cold store is attached");
        assert!(unreconciled_marker(&dir).exists());
        let _ = db.vacuum().unwrap();
        assert!(unreconciled_marker(&dir).exists());

        // Verify the winning tombstones are STILL physically retained across the local segments!
        let local_segs = manifest_local_segments(&dir);
        assert_eq!(local_segs.len(), 3);
        let seg_spans: Vec<_> = local_segs
            .iter()
            .flat_map(|p| ColumnarSegment::open(p).unwrap().read_all_spans().unwrap())
            .collect();
        assert!(
            seg_spans
                .iter()
                .any(|s| s.trace_id == t_plain && s.span_id == s_plain && s.is_lww_deleted()),
            "tombstone for K_plain MUST be retained in compacted segment while cold is pending"
        );
        assert!(
            seg_spans
                .iter()
                .any(|s| s.trace_id == t_ver && s.span_id == s_ver && s.is_lww_deleted()),
            "tombstone for K_ver MUST be retained in compacted segment while cold is pending"
        );
    }

    // Reopen (testing restart durability!) and attach cold storage!
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        let mounted = db.attach_cold_object_store(store.clone()).unwrap();
        assert_eq!(mounted, 1, "cold segment must mount cleanly");
        assert!(
            unreconciled_marker(&dir).exists(),
            "dedup MUST stay ON after attaching cold segment"
        );
        assert!(
            names_for_trace(&db, t_plain).is_empty(),
            "deleted plain-cold key MUST NEVER resurrect after cold attach!"
        );
        assert!(
            names_for_trace(&db, t_ver).is_empty(),
            "deleted versioned-cold key MUST NEVER resurrect after cold attach!"
        );
        assert_eq!(names_for_trace(&db, t_surv), vec!["cold_survivor".to_string()]);
        assert_eq!(
            count_where(&db, ""),
            3,
            "only cold_survivor + local_filler_1 + local_filler_2 may be visible"
        );

        // Run subsequent `compact()` and `OPTIMIZE TABLE spans FINAL`: deleted keys MUST remain
        // permanently invisible!
        let _ = db.compact().unwrap();
        let _ = db.query("OPTIMIZE TABLE spans FINAL").unwrap();
        assert!(
            unreconciled_marker(&dir).exists(),
            "dedup must remain ON while cold remote segment is mounted"
        );
        assert!(names_for_trace(&db, t_plain).is_empty());
        assert!(names_for_trace(&db, t_ver).is_empty());
        assert_eq!(names_for_trace(&db, t_surv), vec!["cold_survivor".to_string()]);
        assert_eq!(count_where(&db, ""), 3);
    }

    // Final reopen with cold store at open: STILL invisible!
    {
        let db = TrajectDb::open(cfg_with_cold(&dir, &store)).unwrap();
        assert!(names_for_trace(&db, t_plain).is_empty());
        assert!(names_for_trace(&db, t_ver).is_empty());
        assert_eq!(names_for_trace(&db, t_surv), vec!["cold_survivor".to_string()]);
        assert_eq!(count_where(&db, ""), 3);
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_th13530_unflushed_pending_only_lww_delete_survives_crash_wal_replay() {
    let base = make_temp_dir("th13530_wal_replay");
    let dir = base.join("data");
    let cold_dir = base.join("cold_store");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    {
        let db = TrajectDb::open(cfg_with_cold(&dir, &store)).unwrap();
        let mut k_v0 = plain_span("cold_v0_plain");
        k_v0.trace_id = tid;
        k_v0.span_id = sid;
        db.ingest_spans(vec![k_v0, plain_span("cold_keep")])
            .unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "th13530_wal_cold".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(ret.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
    }

    mark_reconciled(&dir);

    // Delete K via `ingest_spans_lww` while detached and CRASH WITHOUT calling `flush()`!
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        let applied = db
            .ingest_spans_lww(vec![lww_span(tid, sid, "k_del_v2", 2, true)])
            .unwrap();
        assert_eq!(applied, 1);
        // Intentionally NO flush() before drop -> tombstone lives only in WAL!
    }

    // Reopen WITHOUT cold store: WAL replay MUST preserve the compact tombstone in memtable
    // (NOT drop it!), then flush + compact + attach cold store!
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(unreconciled_marker(&dir).exists());
        // Flush advances flushed_lsn past the WAL tombstone; if WAL replay had dropped the
        // tombstone from span_memtable, this flush + reopen would permanently resurrect K!
        db.ingest_spans(vec![plain_span("after_crash")]).unwrap();
        db.flush().unwrap();
    }

    // Reopen WITH cold store: K MUST NEVER resurrect!
    {
        let db = TrajectDb::open(cfg_with_cold(&dir, &store)).unwrap();
        assert!(
            names_for_trace(&db, tid).is_empty(),
            "crash-replayed pending-only LWW tombstone MUST hide cold K v0 after flush + restart!"
        );
        assert_eq!(count_where(&db, ""), 2, "cold_keep + after_crash only");
    }

    let _ = fs::remove_dir_all(&base);
}

// =================================================================================================
// LWW Dedup Flag Consistency Across All Write/Mount/Read Paths
// =================================================================================================

#[test]
fn test_th13529_31_40_plain_direct_ingest_and_tape_restore_onto_reconciled_lww_store() {
    let base = make_temp_dir("th13529_flag_consistency");
    let dir = base.join("data");
    let tape_path = base.join("archive.ttape");
    let tid_direct = TraceId::new_random();
    let sid_direct = SpanId::new_random();
    let tid_tape = TraceId::new_random();
    let sid_tape = SpanId::new_random();

    // Part A: Build a reconciled LWW store (`K_direct v2` reconciled via OPTIMIZE FINAL) and
    // verify that direct `ingest_spans` of a PLAIN (version 0, no LWW attrs) copy of `K_direct`
    // switches `lww_unreconciled` ON durably and hides the stale plain copy across restart!
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        db.ingest_spans(vec![lww_span(tid_direct, sid_direct, "k_v2", 2, false)])
            .unwrap();
        db.flush().unwrap();
        let _ = db.query("OPTIMIZE TABLE spans FINAL").unwrap();
        assert!(
            reconciled_marker(&dir).exists() && !unreconciled_marker(&dir).exists(),
            "precondition: OPTIMIZE FINAL must record lww_reconciled"
        );

        let mut stale_plain = plain_span("k_v0_stale_plain");
        stale_plain.trace_id = tid_direct;
        stale_plain.span_id = sid_direct;
        db.ingest_spans(vec![stale_plain]).unwrap();

        assert!(
            unreconciled_marker(&dir).exists() && !reconciled_marker(&dir).exists(),
            "direct plain ingest onto a reconciled LWW store MUST switch dedup ON durably"
        );
        assert_eq!(
            names_for_trace(&db, tid_direct),
            vec!["k_v2".to_string()],
            "stale plain v0 must stay hidden behind LWW v2"
        );
        db.flush().unwrap();
    }
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(unreconciled_marker(&dir).exists());
        assert_eq!(names_for_trace(&db, tid_direct), vec!["k_v2".to_string()]);
    }

    // Part B: Restore a PLAIN (no LWW attrs) tape segment containing `K_tape v0` into a
    // reconciled store holding `K_tape v3` (`_version=3`): restore_from_tape MUST switch dedup ON!
    {
        let dst_dir = base.join("tape_dst");
        let c = cfg(&dst_dir);
        let db = TrajectDb::open(c.clone()).unwrap();
        let mut tape_plain = plain_span("k_tape_v0_plain");
        tape_plain.trace_id = tid_tape;
        tape_plain.span_id = sid_tape;
        db.ingest_spans(vec![tape_plain]).unwrap();
        db.flush().unwrap();
        db.archive_to_tape(&tape_path, None, true).unwrap();
        assert!(tape_path.exists(), "tape archive must be created");

        // Now ingest K_tape v3 and reconcile into a single segment -> lww_reconciled!
        db.ingest_spans(vec![lww_span(tid_tape, sid_tape, "k_tape_v3", 3, false)])
            .unwrap();
        db.flush().unwrap();
        let _ = db.query("OPTIMIZE TABLE spans FINAL").unwrap();
        assert!(reconciled_marker(&dst_dir).exists() && !unreconciled_marker(&dst_dir).exists());

        db.restore_from_tape(&tape_path).unwrap();
        assert!(
            unreconciled_marker(&dst_dir).exists() && !reconciled_marker(&dst_dir).exists(),
            "restoring a plain tape segment into a reconciled LWW store MUST switch dedup ON!"
        );
        assert_eq!(
            names_for_trace(&db, tid_tape),
            vec!["k_tape_v3".to_string()],
            "restored plain v0 from tape must stay hidden behind local v3"
        );
        drop(db);

        // Dual-marker crash simulation: create stale `lww_reconciled` alongside `lww_unreconciled`
        // and verify open cleans up stale `lww_reconciled` and keeps dedup ON!
        fs::write(reconciled_marker(&dst_dir), b"1").unwrap();
        let db2 = TrajectDb::open(c).unwrap();
        assert!(
            unreconciled_marker(&dst_dir).exists() && !reconciled_marker(&dst_dir).exists(),
            "open must clean up stale lww_reconciled whenever lww_unreconciled is present"
        );
        assert_eq!(names_for_trace(&db2, tid_tape), vec!["k_tape_v3".to_string()]);
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_th13529_31_40_failed_cold_purge_in_ingest_spans_lww_switches_dedup_on_durably() {
    let base = make_temp_dir("th13529_failed_cold_lww");
    let dir = base.join("data");
    let cold_dir = base.join("cold_store");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    // Put plain K v0 in a mounted cold segment.
    {
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
        let db = TrajectDb::open(cfg_with_cold(&dir, &store)).unwrap();
        let mut k_v0 = plain_span("k_v0_cold");
        k_v0.trace_id = tid;
        k_v0.span_id = sid;
        db.ingest_spans(vec![k_v0, plain_span("cold_other")])
            .unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_1h".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(ret.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
    }

    mark_reconciled(&dir);

    // Open with FaultyColdStore: mount succeeds, then fail data reads right before Phase 5b
    // `purge_matching_pruned` runs on the cold segment during `ingest_spans_lww`!
    // Actually `ingest_spans_lww` reads the cold segment in Phase 3, so we test `ingest_spans_lww`
    // where Phase 5a succeeds and Phase 5b fails on cold delete — or simpler: fail cold read
    // via a custom ObjectStore that fails on the 2nd full read of the cold segment!
    struct FailPhase5bColdPurgeStore {
        inner: LocalFsObjectStore,
        after_open: AtomicBool,
        reads_during_lww: AtomicUsize,
        injected_errors: AtomicUsize,
    }
    impl ObjectStore for FailPhase5bColdPurgeStore {
        fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn get_range(
            &self,
            key: &str,
            start: u64,
            end_inclusive: u64,
        ) -> trajectdb::Result<Vec<u8>> {
            if self.after_open.load(Ordering::Acquire) {
                // Phase 3 reads projected trace_id (0), span_id (1), and matched row group (2);
                // Phase 5b `purge_matching_pruned` calls `read_all_spans()` starting at read #3!
                let n = self.reads_during_lww.fetch_add(1, Ordering::Relaxed);
                if n >= 3 {
                    self.injected_errors.fetch_add(1, Ordering::Relaxed);
                    return Err(DbError::Storage(
                        "injected Phase 5b cold rewrite read failure".into(),
                    ));
                }
            }
            self.inner.get_range(key, start, end_inclusive)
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

    {
        let failing = Arc::new(FailPhase5bColdPurgeStore {
            inner: LocalFsObjectStore::new(&cold_dir).unwrap(),
            after_open: AtomicBool::new(false),
            reads_during_lww: AtomicUsize::new(0),
            injected_errors: AtomicUsize::new(0),
        });
        let failing_dyn: Arc<dyn ObjectStore> = failing.clone();
        let mut c = cfg_with_cold(&dir, &failing_dyn);
        c.block_cache_bytes = 0;
        let db = TrajectDb::open(c).unwrap();
        assert!(
            reconciled_marker(&dir).exists() && !unreconciled_marker(&dir).exists(),
            "precondition: plain cold segment keeps lww_reconciled"
        );
        failing.after_open.store(true, Ordering::Release);
        let res = db.ingest_spans_lww(vec![lww_span(tid, sid, "k_v2_new", 2, false)]);
        assert!(
            res.is_err(),
            "Phase 5b injected cold purge failure must surface Err: {res:?}"
        );
        assert!(
            failing.injected_errors.load(Ordering::Relaxed) > 0,
            "Phase 5b fault must have fired"
        );
        assert!(
            unreconciled_marker(&dir).exists() && !reconciled_marker(&dir).exists(),
            "failed Phase 5b cold purge MUST switch lww_unreconciled ON durably before returning Err!"
        );
        drop(db);
    }

    // Reopen with healthy cold store: ONLY `k_v2_new` may be visible (NEVER both v0 and v2!).
    {
        let healthy: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
        let db = TrajectDb::open(cfg_with_cold(&dir, &healthy)).unwrap();
        assert_eq!(names_for_trace(&db, tid), vec!["k_v2_new".to_string()]);
        assert_eq!(count_where(&db, ""), 2, "k_v2_new + cold_other only");
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_th13529_31_40_concurrent_memtable_segment_interleaving_zero_duplicates() {
    let dir = make_temp_dir("th13529_concurrent_interleave");
    let db = Arc::new(TrajectDb::open(cfg(&dir)).unwrap());

    // Pre-seed 24 keys as PLAIN (non-LWW!) rows in a flushed segment so `segs_may_have_lww` is
    // FALSE — forcing the executor to rely strictly on atomic `snapshot_all_with_lww_flag` +
    // Acquire load of `lww_read_dedup_needed` when concurrent LWW writes land in `span_memtable`!
    let keys: Vec<(TraceId, SpanId)> = (0..24)
        .map(|_| (TraceId::new_random(), SpanId::new_random()))
        .collect();
    let baseline: Vec<Span> = keys
        .iter()
        .enumerate()
        .map(|(i, &(tid, sid))| {
            let mut sp = plain_span(&format!("base_{i}"));
            sp.trace_id = tid;
            sp.span_id = sid;
            sp
        })
        .collect();
    db.ingest_spans(baseline).unwrap();
    db.flush().unwrap();
    assert!(reconciled_marker(&dir).exists() && !unreconciled_marker(&dir).exists());

    let done = Arc::new(AtomicBool::new(false));
    let db_w = db.clone();
    let keys_w = keys.clone();
    let done_w = done.clone();
    let writer = std::thread::spawn(move || {
        // Interleave direct LWW updates, LWW deletes, and flushes across all 24 keys.
        for round in 1..=6u64 {
            let batch: Vec<Span> = keys_w
                .iter()
                .enumerate()
                .map(|(i, &(tid, sid))| {
                    let is_del = round == 6 && i % 2 == 0;
                    lww_span(tid, sid, &format!("v{round}_{i}"), round, is_del)
                })
                .collect();
            db_w.ingest_spans(batch).unwrap();
            if round % 2 == 0 {
                db_w.flush().unwrap();
            }
        }
        done_w.store(true, Ordering::Release);
    });

    // Concurrent readers query every key continuously: NEVER more than 1 row per key!
    let mut checks = 0usize;
    while !done.load(Ordering::Acquire) || checks < 20 {
        for &(tid, _) in &keys {
            let rows = names_for_trace(&db, tid);
            assert!(
                rows.len() <= 1,
                "concurrent LWW memtable/segment interleaving MUST NEVER expose >1 version for trace {}: {:?}",
                tid.to_hex(),
                rows
            );
        }
        checks += 1;
        if checks > 400 && done.load(Ordering::Acquire) {
            break;
        }
    }
    writer.join().unwrap();

    // Final steady-state check + restart check: 12 surviving odd keys, 12 deleted even keys.
    assert!(unreconciled_marker(&dir).exists() && !reconciled_marker(&dir).exists());
    for (i, &(tid, _)) in keys.iter().enumerate() {
        let rows = names_for_trace(&db, tid);
        if i % 2 == 0 {
            assert!(rows.is_empty(), "even key {i} must stay deleted: {rows:?}");
        } else {
            assert_eq!(rows, vec![format!("v6_{i}")]);
        }
    }
    assert_eq!(count_where(&db, ""), 12);
    drop(db);

    let db2 = TrajectDb::open(cfg(&dir)).unwrap();
    assert!(unreconciled_marker(&dir).exists());
    assert_eq!(count_where(&db2, ""), 12);
    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_th13528_legacy_manifest_deferred_purge_migrates_to_encrypted_ledger() {
    let base = make_temp_dir("th13528_legacy_migrate");
    let dir = base.join("data");
    let cold_dir = base.join("cold_store");
    let kr = KeyRing::new(1, [0x5Cu8; 32]);
    let victim_user = "legacy_pii_subject_42";
    let victim_trace = TraceId::new_random();

    tier_two_segments_cold(
        &dir,
        &cold_dir,
        Some(kr.clone()),
        vec![
            make_span(TraceId::new_random(), SpanId::new_random(), victim_user, "v_u", 1),
            make_span(TraceId::new_random(), SpanId::new_random(), "surv_1", "s1", 2),
        ],
        vec![
            make_span(victim_trace, SpanId::new_random(), "other", "v_t", 3),
            make_span(TraceId::new_random(), SpanId::new_random(), "surv_2", "s2", 4),
        ],
    );

    // Inject legacy plaintext `deferred_purge_*` lines into a genuine footerless pre-v1.10.0 MANIFEST.
    let manifest_p = dir.join("segments").join("MANIFEST");
    let mut m: String = fs::read_to_string(&manifest_p)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("checksum_blake3="))
        .map(|l| format!("{l}\n"))
        .collect();
    m.push_str(&format!(
        "deferred_purge_user={victim_user}\ndeferred_purge_trace={}\n",
        victim_trace.to_hex()
    ));
    fs::write(&manifest_p, m).unwrap();

    // Open detached with TDE KeyRing: must migrate into encrypted ledger & scrub MANIFEST!
    {
        let mut c = cfg(&dir);
        c.key_ring = Some(kr.clone());
        // Disable 256 KiB aligned block cache so `open_remote` footer reads stay at `start >= 64`
        // (proving `open_remote` succeeds) while post-open `read_all_spans()` hits the data-block
        // fault at `start < 64` inside the deferred GDPR purge loop!
        c.block_cache_bytes = 0;
        let db = TrajectDb::open(c).unwrap();
        let new_manifest = fs::read(&manifest_p).unwrap();
        assert!(
            !bytes_contain_subslice(&new_manifest, victim_user.as_bytes())
                && !bytes_contain_subslice(&new_manifest, victim_trace.to_hex().as_bytes()),
            "MANIFEST must be scrubbed of legacy plaintext deferred_purge_* lines on open"
        );
        let ledger_raw = fs::read(ledger_path(&dir)).unwrap();
        assert!(is_aead_envelope(&ledger_raw));
        assert!(
            !bytes_contain_subslice(&ledger_raw, victim_user.as_bytes())
                && !bytes_contain_subslice(&ledger_raw, victim_trace.to_hex().as_bytes())
                && !bytes_contain_subslice(&ledger_raw, &victim_trace.0),
            "migrated TDE ledger must contain zero plaintext user_id or trace_id"
        );
        let healthy: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
        db.attach_cold_object_store(healthy).unwrap();
        assert_eq!(count_where(&db, &format!("user_id = '{victim_user}'")), 0);
        assert_eq!(
            count_where(&db, &format!("trace_id = '{}'", victim_trace.to_hex())),
            0
        );
        assert_eq!(count_where(&db, ""), 2);
        assert!(!ledger_path(&dir).exists());
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_th13530_cow_branch_pinned_compaction_retains_tombstones_while_cold_pending() {
    let base = make_temp_dir("th13530_cow_pin_compact");
    let dir = base.join("data");
    let cold_dir = base.join("cold_store");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    {
        let db = TrajectDb::open(cfg_with_cold(&dir, &store)).unwrap();
        let mut k_v0 = plain_span("cold_only_k");
        k_v0.trace_id = tid;
        k_v0.span_id = sid;
        db.ingest_spans(vec![k_v0, plain_span("cold_surv")])
            .unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "cow_pin_cold".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(ret.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
    }

    // Reopen detached, pin a local segment via CoW branch so `compact()` and
    // `compact_tenant_partitioned()` execute the unpinned compactor paths in `compactor.rs`,
    // delete `cold_only_k`, compact, and attach cold storage!
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        let mut pinned_sp = plain_span("pinned_branch_span");
        pinned_sp
            .attributes
            .insert("project_id".into(), JsonValue::String("tenant_pin".into()));
        db.ingest_spans(vec![pinned_sp]).unwrap();
        db.flush().unwrap();
        db.create_branch("pin_b1", None, "tenant_pin", "pin local seg")
            .unwrap();

        // Pending-only LWW delete + two unpinned local segments to force unpinned compaction.
        db.ingest_spans_lww(vec![lww_span(tid, sid, "del_k", 2, true)])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![plain_span("unpinned_filler")]).unwrap();
        db.flush().unwrap();

        // Standalone server (write_order = true) with dedup on and a detached cold segment
        // must not merge live local segments until the cold store is attached.
        let (sc, _) = db.compact().unwrap();
        assert_eq!(sc, 0, "standalone compaction must wait until cold store is attached");
        let (tp, _) = db.compact_tenant_partitioned(16_384).unwrap();
        assert_eq!(tp, 0, "unpinned tenant compaction must wait until cold store is attached");
        assert!(unreconciled_marker(&dir).exists());

        db.attach_cold_object_store(store.clone()).unwrap();
        // Once the cold store is attached, unpinned compaction merges the unpinned local
        // segments while retaining tombstones so `cold_only_k` never resurrects.
        let (sc_after, _) = db.compact().unwrap();
        assert!(sc_after >= 2, "unpinned compaction after cold attach must merge unpinned segments");
        let _ = db.compact_tenant_partitioned(16_384).unwrap();
        assert!(unreconciled_marker(&dir).exists());
        assert!(
            names_for_trace(&db, tid).is_empty(),
            "unpinned compaction MUST retain tombstones so cold_only_k never resurrects!"
        );
        assert_eq!(count_where(&db, ""), 3, "cold_surv + pinned_branch_span + unpinned_filler");
    }

    let _ = fs::remove_dir_all(&base);
}
