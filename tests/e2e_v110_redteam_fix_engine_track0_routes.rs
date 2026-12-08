//! Comprehensive Adversarial Regression Test Suite for TrajectDB v1.10.0
//! Red-Team Fixer Swarm 4: Track 0 GDPR/LWW & Wave 2 Engine/SQL/HTTP Hardening.
//!
//! Proves all 11 verified red-team findings are permanently closed:
//!  1. `[T0-1]` Locked TDE `KeyRing` fails closed on `deferred_gdpr_purges.ledger` without writing
//!     plaintext PII; `ColumnarStore::set_key_ring` refuses master-key stripping/downgrade.
//!  2. `[T0-2]` Split `project_id`/`tenant_id`/`org_id` LWW tombstones + empty `project_id` in
//!     `Span::compact_tombstone_copy()` + off-lock background repacks never resurrect deleted rows.
//!  3. `[T0-3]` Transient Phase 5b error during `ingest_spans_lww` never poisons `db.lww_tombstones`
//!     so subsequent retries physically purge the remaining row.
//!  4. `[T0-4]` `attach_cold_store` purges detached cold segments while preserving post-GDPR
//!     re-ingested local hot segments (`min_lsn > purge_lsn`) via `TGDPL002` causal LSN tracking.
//!  5. `[RT1-P0-1]` Stripping `hybrid_pq_signature` + `signer_public_key_id` from `PROVE TRACE` or
//!     `PROVE ERASURE` fails `verify_proof_json` (both live and after restart).
//!  6. `[RT1-P0-2]` & `[RT5-#5]` Locked TDE `KeyRing` fails closed on `prove_trace`, `prove_erasure`,
//!     `verify_proof_json`, `attestation_verifying_key`, `sign_flight_trigger_policy_hybrid_pq`,
//!     `ingest_video_track`, `ingest_spatial_4d`, and `update_training_priorities` (even when keys
//!     are cached in RAM) with zero plaintext writes.
//!  7. `[RT1-P0-3]` & `[RT5-#7]` Flight-recorder OTA policy PQ verification fails closed even with
//!     `signer_key_id = null` / fake `signer_key_id`, enforces anti-downgrade ratchet, and parses +
//!     serializes `fleet_id`, `hybrid_pq_signature`, and `signer_key_id` cleanly over HTTP.
//!  8. `[RT1-P1-1]` `rotate_kms_key` & `rotate_encryption_key` atomically re-encrypt ALL 4 KMS
//!     metadata files (`named_keys.tae2`, `shredded_keys.tae2`, `attestation.tae2`,
//!     `attestation_pq.key`) under `self.storage_root` with the new KID.
//!  9. `[RT5-#1]` Flushed Tenant B RL signals, >1,024-span batches, colliding cross-tenant
//!     `trace_id`s, unattributed orphan RL signals, and HTTP `POST /api/v1/rl/signals` NEVER leak
//!     into `"default"` GRPO training batches (live or across restart).
//! 10. `[RT5-#6, #12, #14]` Video track/byte/slice caps, zero duplicate `clip_b64`, PER batch cap,
//!     GRPO cursor `epoch`/`seed` verification, spatial `limit=0` cap & persist-before-commit,
//!     deterministic `TVGT01` reload order, and orphan `.mcrg` pruning during TDE upgrade.
//! 11. `[T2I-4]` & `[RT5-#13]` AST-based query-cache exclusion for whitespace/newline `AS\nOF`
//!     time-travel AND plain/CTE/subquery external Iceberg `SELECT`s, plus `bump_data_generation()`
//!     on Iceberg REST catalog mutations.

#![cfg(feature = "full")]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use trajectdb::codec::base64::base64_decode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::video_gop::{escape_rbsp, VideoCodec};
use trajectdb::crypto::aead::{envelope_key_id, is_aead_envelope, KeyRing};
use trajectdb::edge_flight_recorder::{
    ThresholdOp, TriggerCondition, TriggerPolicy, TriggerRule,
};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::{LocalKmsProvider, RlsPolicy, RoleDef};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::columnar_seg::{ColumnarStore, DEFERRED_GDPR_LEDGER_FILE};
use trajectdb::storage::compactor::{
    build_tenant_repack_offlock, select_mixed_segments_for_cycle, AutoTenantCompactorConfig,
};
use trajectdb::storage::iceberg::{
    append_iceberg_v2_data_local, export_iceberg_v2_local,
    write_iceberg_v2_equality_deletes_local,
};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::spatial_4d::Spatial4DEntry;
use trajectdb::storage::wal::{SyncMode, WalEntry, WalRecordType};
use trajectdb::{DbConfig, DbError, RetentionPolicy, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
const BASE_NS: u64 = 1_795_000_000_000_000_000;

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v110_rt_fix4_{tag}_{}_{seq}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn base_cfg(dir: &Path) -> DbConfig {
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

fn make_tenant_span(
    tid: TraceId,
    sid: SpanId,
    tenant_id: &str,
    user_id: &str,
    name: &str,
    offset_ns: u64,
) -> Span {
    let mut attrs = BTreeMap::new();
    if !tenant_id.is_empty() {
        attrs.insert("tenant_id".into(), JsonValue::String(tenant_id.into()));
    }
    Span {
        trace_id: tid,
        span_id: sid,
        user_id: user_id.into(),
        agent_name: "RedTeamFix4".into(),
        name: name.into(),
        kind: SpanKind::Llm,
        model: "gpt-5".into(),
        start_ns: BASE_NS + offset_ns,
        end_ns: BASE_NS + offset_ns + 1_000,
        status: SpanStatus::Ok,
        attributes: attrs,
        ..Span::default()
    }
}

fn encode_gdpr_wal_payload(ver: u64, id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + 8 + id.len());
    out.extend_from_slice(b"V2\0");
    out.extend_from_slice(&ver.to_le_bytes());
    out.extend_from_slice(id.as_bytes());
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn http_json(
    addr: &str,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, JsonValue) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let payload = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !payload.is_empty() {
        stream.write_all(payload).unwrap();
    }
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP terminator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body_str = String::from_utf8_lossy(&raw[split + 4..]);
    let val = json::parse(body_str.trim()).unwrap_or(JsonValue::Null);
    (status, val)
}

struct FailPhase5bColdStore {
    inner: LocalFsObjectStore,
    fail_phase5b: AtomicBool,
    reads_during_lww: AtomicUsize,
    injected_errors: AtomicUsize,
}

impl ObjectStore for FailPhase5bColdStore {
    fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> trajectdb::Result<Vec<u8>> {
        if self.fail_phase5b.load(Ordering::Acquire) {
            // Phase 3 reads projected trace_id, span_id, and matched row group (reads 0..2);
            // Phase 5b `purge_matching_pruned` calls `read_all_spans()` starting at read #3!
            let n = self.reads_during_lww.fetch_add(1, Ordering::Relaxed);
            if n >= 3 {
                self.injected_errors.fetch_add(1, Ordering::Relaxed);
                return Err(DbError::Storage(format!(
                    "injected Phase 5b cold read error on '{key}'"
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

struct BitWriter {
    buf: Vec<u8>,
    cur: u8,
    bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            cur: 0,
            bits: 0,
        }
    }
    fn write_bit(&mut self, b: u8) {
        self.cur = (self.cur << 1) | (b & 1);
        self.bits += 1;
        if self.bits == 8 {
            self.buf.push(self.cur);
            self.cur = 0;
            self.bits = 0;
        }
    }
    fn write_bits(&mut self, val: u32, n: u8) {
        for shift in (0..n).rev() {
            self.write_bit(((val >> shift) & 1) as u8);
        }
    }
    fn write_ue(&mut self, val: u32) {
        let code_num = (val as u64) + 1;
        let width = 64 - code_num.leading_zeros();
        for _ in 0..(width - 1) {
            self.write_bit(0);
        }
        self.write_bits(code_num as u32, width as u8);
    }
    fn finish_rbsp(mut self) -> Vec<u8> {
        self.write_bit(1);
        while self.bits != 0 {
            self.write_bit(0);
        }
        self.buf
    }
}

fn build_h264_stream(width: u32, height: u32, gops: usize, frames_per_gop: usize, seed: u8) -> Vec<u8> {
    let coded_w = width.div_ceil(16) * 16;
    let coded_h = height.div_ceil(16) * 16;
    let crop_right = (coded_w - width) / 2;
    let crop_bottom = (coded_h - height) / 2;
    let has_crop = crop_right > 0 || crop_bottom > 0;
    let mut bw = BitWriter::new();
    bw.write_bits(66, 8);
    bw.write_bits(0x00, 8);
    bw.write_bits(40, 8);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(2);
    bw.write_bit(0);
    bw.write_ue(coded_w / 16 - 1);
    bw.write_ue(coded_h / 16 - 1);
    bw.write_bit(1);
    bw.write_bit(1);
    bw.write_bit(u8::from(has_crop));
    if has_crop {
        bw.write_ue(0);
        bw.write_ue(crop_right);
        bw.write_ue(0);
        bw.write_ue(crop_bottom);
    }
    let mut sps = vec![0x67];
    sps.extend_from_slice(&escape_rbsp(&bw.finish_rbsp()));
    let pps = vec![0x68, 0xEE, 0x3C, 0x80];
    let mut stream = Vec::new();
    for g in 0..gops {
        for f in 0..frames_per_gop {
            let idx = (g * frames_per_gop + f) as u32;
            if f == 0 {
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&sps);
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&pps);
                let mut rbsp = vec![0x88, seed];
                rbsp.extend_from_slice(&idx.to_be_bytes());
                rbsp.extend_from_slice(&[0xAA; 20]);
                stream.extend_from_slice(&[0, 0, 0, 1, 0x65]);
                stream.extend_from_slice(&escape_rbsp(&rbsp));
            } else {
                let mut rbsp = vec![0x9A, seed];
                rbsp.extend_from_slice(&idx.to_be_bytes());
                rbsp.extend_from_slice(&[0x55; 10]);
                stream.extend_from_slice(&[0, 0, 1, 0x41]);
                stream.extend_from_slice(&escape_rbsp(&rbsp));
            }
        }
    }
    stream
}

// =================================================================================================
// 1. [T0-1] Locked TDE KeyRing Plaintext Downgrade on `deferred_gdpr_purges.ledger`
// =================================================================================================

#[test]
fn test_01_t0_1_locked_keyring_fails_closed_no_plaintext_gdpr_ledger() {
    let dir = temp_dir("t0_1_locked_ledger");
    let cold_dir = temp_dir("t0_1_cold");
    let segs_dir = dir.join("segments");
    let master_key = [0x51u8; 32];
    let kr = KeyRing::new(1, master_key);
    let cold_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());

    // Create 1 encrypted segment and tier it to cold so `pending_cold` is non-empty on reopen.
    {
        let mut store = ColumnarStore::open_with_keyring(&segs_dir, Some(kr.clone())).unwrap();
        let sp = make_tenant_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "t1",
            "pii_victim_secret@example.com",
            "secret_span",
            1,
        );
        let seg = store.flush_spans(&[sp], 1, 1).unwrap();
        let seg_id = seg.zonemap.segment_id;
        let raw = fs::read(&seg.path).unwrap();
        let rkey = "cold/seg_1.tseg".to_string();
        cold_store.put(&rkey, &raw).unwrap();
        store
            .mark_segment_cold(seg_id, rkey, cold_store.clone())
            .unwrap();
    }

    // Reopen detached with active TDE KeyRing (`pending_cold` has 1 entry, `require_encryption = true`).
    let mut store = ColumnarStore::open_with_keyring(&segs_dir, Some(kr.clone())).unwrap();
    assert!(store.has_pending_cold());
    assert!(store.requires_encryption());

    // Lock the shared KeyRing -> `purge_user_during_replay_at_lsn` MUST fail closed with
    // PermissionDenied and MUST NOT write ANY plaintext `deferred_gdpr_purges.ledger`!
    kr.lock_and_zeroize().unwrap();
    let ledger_file = segs_dir.join(DEFERRED_GDPR_LEDGER_FILE);
    assert!(
        matches!(
            store.purge_user_during_replay_at_lsn("pii_victim_secret@example.com", 10),
            Err(DbError::PermissionDenied(_))
        ),
        "locked KeyRing MUST fail closed when persisting deferred_gdpr_purges.ledger"
    );
    assert!(
        !ledger_file.exists(),
        "locked KeyRing MUST NEVER write a plaintext deferred_gdpr_purges.ledger!"
    );
    assert!(
        !store.has_deferred_gdpr_purges(),
        "failed deferred GDPR ledger persist MUST roll back in-memory pending target"
    );

    // `set_key_ring` MUST refuse stripping or passing a locked KeyRing once TDE is required!
    assert!(matches!(
        store.set_key_ring(None),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        store.set_key_ring(Some(kr.clone())),
        Err(DbError::PermissionDenied(_))
    ));

    // Unlock KeyRing -> purge succeeds and writes AEAD-encrypted ledger with ZERO plaintext PII!
    kr.restore_master_key(1, master_key).unwrap();
    store
        .purge_user_during_replay_at_lsn("pii_victim_secret@example.com", 10)
        .unwrap();
    let raw_ledger = fs::read(&ledger_file).unwrap();
    assert!(is_aead_envelope(&raw_ledger), "ledger MUST be AEAD-encrypted");
    assert!(
        !contains_subslice(&raw_ledger, b"pii_victim_secret@example.com"),
        "AEAD ledger MUST NOT leak plaintext user_id"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&cold_dir);
}

// =================================================================================================
// 2. [T0-2] Split Tenant Scopes, Empty `project_id` in `compact_tombstone_copy` & Off-Lock Repack
// =================================================================================================

#[test]
fn test_02_t0_2_lww_split_tenant_scopes_empty_project_id_and_offlock_repack() {
    // Part A: `Span::compact_tombstone_copy()` MUST skip empty/whitespace `project_id` so
    // `tenant_id` is preserved and `tenant_scope()` stays invariant!
    let tid_a = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let mut tomb_empty_proj = make_tenant_span(tid_a, sid_a, "acme", "u1", "del_a", 20);
    tomb_empty_proj
        .attributes
        .insert("project_id".into(), JsonValue::String("   ".into()));
    tomb_empty_proj
        .attributes
        .insert("_version".into(), JsonValue::Int(2));
    tomb_empty_proj
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    assert_eq!(tomb_empty_proj.tenant_scope(), "acme");
    let compact = tomb_empty_proj.compact_tombstone_copy();
    assert_eq!(
        compact.tenant_scope(),
        "acme",
        "compact_tombstone_copy MUST skip empty/whitespace project_id and preserve tenant_id!"
    );
    assert_eq!(compact.lww_key(), tomb_empty_proj.lww_key());

    // Part B: Split tenant attributes (`project_id=" acme "` in seg1 vs `project_id=""` +
    // `tenant_id="acme"` in seg2; `project_id="beta"` in seg1 vs `org_id="beta"` in seg2)
    // MUST land in the SAME canonical compaction group in `compact_tenant_partitioned` so
    // tombstones NEVER split away from live rows and resurrect!
    let dir = temp_dir("t0_2_split_scope");
    let db = TrajectDb::open(base_cfg(&dir)).unwrap();

    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();

    let mut live_a = make_tenant_span(tid_a, sid_a, "", "u1", "live_a_v1", 10);
    live_a
        .attributes
        .insert("project_id".into(), JsonValue::String(" acme ".into()));
    live_a.attributes.insert("_version".into(), JsonValue::Int(1));

    let mut live_b = make_tenant_span(tid_b, sid_b, "", "u2", "live_b_v1", 11);
    live_b
        .attributes
        .insert("project_id".into(), JsonValue::String("beta".into()));
    live_b.attributes.insert("_version".into(), JsonValue::Int(1));

    // Direct ingest into segment 1
    db.ingest_spans(vec![live_a, live_b]).unwrap();
    db.flush().unwrap();

    // Direct ingest tombstones with alternate attribute keys (`tenant_id="acme"` with empty
    // `project_id`, and `org_id="beta"`) into segment 2
    let mut tomb_b = make_tenant_span(tid_b, sid_b, "", "u2", "del_b_v2", 21);
    tomb_b
        .attributes
        .insert("org_id".into(), JsonValue::String("beta".into()));
    tomb_b.attributes.insert("_version".into(), JsonValue::Int(2));
    tomb_b
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));

    db.ingest_spans(vec![tomb_empty_proj.clone(), tomb_b]).unwrap();
    db.flush().unwrap();

    // Run foreground tenant-partitioned compaction!
    let (compacted, _) = db.compact_tenant_partitioned(16_384).unwrap();
    assert!(compacted >= 2);
    let cnt = db
        .query("SELECT COUNT(*) FROM spans")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(
        cnt, 0,
        "tombstones with split project_id/tenant_id/org_id scopes MUST NOT allow v1 spans to resurrect!"
    );

    // Part C: Off-lock `build_tenant_repack_offlock` MUST ALWAYS retain winning tombstones
    // (`retain_tombstones == true`) even when `selected.len() == total_store_segments`!
    let seg_dir = temp_dir("t0_2_offlock_repack");
    let mut store = ColumnarStore::open(&seg_dir).unwrap();
    let t_off = TraceId::new_random();
    let s_off = SpanId::new_random();

    let mut live_off = make_tenant_span(t_off, s_off, "", "u1", "off_live_v1", 10);
    live_off
        .attributes
        .insert("project_id".into(), JsonValue::String("alpha".into()));
    live_off.attributes.insert("_version".into(), JsonValue::Int(1));
    let mut other1 = make_tenant_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "",
        "u2",
        "other1",
        11,
    );
    other1
        .attributes
        .insert("project_id".into(), JsonValue::String("gamma".into()));
    store.flush_spans(&[live_off, other1], 1, 2).unwrap();

    let mut tomb_off = make_tenant_span(t_off, s_off, "alpha", "u1", "off_del_v2", 20);
    tomb_off
        .attributes
        .insert("project_id".into(), JsonValue::String("".into()));
    tomb_off.attributes.insert("_version".into(), JsonValue::Int(2));
    tomb_off
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    let mut other2 = make_tenant_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "",
        "u2",
        "other2",
        21,
    );
    other2
        .attributes
        .insert("project_id".into(), JsonValue::String("gamma".into()));
    let mut other2_b = make_tenant_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "",
        "u3",
        "other2_b",
        22,
    );
    other2_b
        .attributes
        .insert("project_id".into(), JsonValue::String("delta".into()));
    store.flush_spans(&[tomb_off, other2, other2_b], 3, 5).unwrap();

    let rcfg = AutoTenantCompactorConfig::default()
        .with_min_mixed_segments(2)
        .with_tenant_split_threshold_rows(1);
    let snap = store.snapshot_segments();
    let selected = select_mixed_segments_for_cycle(&snap, &rcfg);
    assert_eq!(selected.len(), 2);
    let plan = build_tenant_repack_offlock(
        &selected,
        snap.len(), // Even when selected.len() == total_store_segments!
        &seg_dir,
        &rcfg,
        None,
        None,
        || Ok(store.reserve_offlock_flush_slot()),
    )
    .unwrap()
    .expect("expected off-lock repack plan");
    drop(selected);
    drop(snap);
    assert!(plan.commit_to_columnar_store(&mut store).unwrap());

    let mut saw_retained_tombstone = false;
    for seg in &store.segments {
        for sp in seg.read_all_spans().unwrap() {
            if sp.trace_id == t_off && sp.span_id == s_off {
                assert!(
                    sp.is_lww_deleted() && sp.lww_version() == 2 && sp.tenant_scope() == "alpha",
                    "off-lock repack MUST retain winning compact tombstone for t_off!"
                );
                saw_retained_tombstone = true;
            }
        }
    }
    assert!(
        saw_retained_tombstone,
        "build_tenant_repack_offlock MUST always keep retain_tombstones = true"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&seg_dir);
}

// =================================================================================================
// 3. [T0-3] Transient Phase 5b Error Must NEVER Poison `db.lww_tombstones`
// =================================================================================================

#[test]
fn test_03_t0_3_transient_phase5b_error_never_poisons_lww_tombstones() {
    let dir = temp_dir("t0_3_phase5b_poison");
    let cold_dir = temp_dir("t0_3_cold");
    let fault_store = Arc::new(FailPhase5bColdStore {
        inner: LocalFsObjectStore::new(&cold_dir).unwrap(),
        fail_phase5b: AtomicBool::new(false),
        reads_during_lww: AtomicUsize::new(0),
        injected_errors: AtomicUsize::new(0),
    });
    let cold_dyn: Arc<dyn ObjectStore> = fault_store.clone();

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    // Seed live v1 + neighbor span into a cold remote segment.
    {
        let mut c = base_cfg(&dir);
        c.cold_store = Some(cold_dyn.clone());
        c.block_cache_bytes = 0;
        let db = TrajectDb::open(c).unwrap();
        let mut live_v1 = make_tenant_span(tid, sid, "t1", "u1", "victim_v1", 10);
        live_v1.attributes.insert("_version".into(), JsonValue::Int(1));
        let keep_sp = make_tenant_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "t1",
            "u2",
            "keep_neighbor",
            11,
        );
        db.ingest_spans(vec![live_v1, keep_sp]).unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_now".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            ..RetentionPolicy::default()
        })
        .unwrap();
        db.apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
    }

    // Reopen with cold store attached; inject Phase 5b read fault during cold purge!
    let mut c = base_cfg(&dir);
    c.cold_store = Some(cold_dyn.clone());
    c.block_cache_bytes = 0;
    let db = TrajectDb::open(c).unwrap();

    let mut tomb_v2 = make_tenant_span(tid, sid, "t1", "u1", "victim_del_v2", 20);
    tomb_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    tomb_v2
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));

    fault_store.fail_phase5b.store(true, Ordering::Release);
    let first_attempt = db.ingest_spans_lww(vec![tomb_v2.clone()]);
    assert!(
        first_attempt.is_err(),
        "injected Phase 5b cold read failure MUST fail Phase 5b"
    );
    assert!(fault_store.injected_errors.load(Ordering::Relaxed) > 0);

    // Cold store recovers -> retry the EXACT SAME tombstone `(tid, sid, v2)`!
    // Before [T0-3], `db.lww_tombstones` was already poisoned on the first attempt so retry
    // silently skipped cleaning the cold segment!
    fault_store.fail_phase5b.store(false, Ordering::Release);
    let deleted_cnt = db
        .ingest_spans_lww(vec![tomb_v2])
        .expect("retry after transient cold outage MUST succeed");
    assert!(
        deleted_cnt >= 1,
        "retry MUST NOT be skipped by poisoned db.lww_tombstones!"
    );

    // Reopen clean and verify victim_v1 is permanently gone and neighbor remains!
    drop(db);
    let mut c2 = base_cfg(&dir);
    c2.cold_store = Some(cold_dyn);
    let db2 = TrajectDb::open(c2).unwrap();
    let victim_cnt = db2
        .query(&format!(
            "SELECT COUNT(*) FROM spans WHERE trace_id = '{}'",
            tid.to_hex()
        ))
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(victim_cnt, 0, "victim_v1 MUST be physically purged after retry");
    let total_cnt = db2
        .query("SELECT COUNT(*) FROM spans")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(total_cnt, 1, "neighbor span MUST survive");

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&cold_dir);
}

// =================================================================================================
// 4. [T0-4] `attach_cold_store` Preserves Post-GDPR Re-Ingested Local Hot Segments
// =================================================================================================

#[test]
fn test_04_t0_4_attach_cold_store_preserves_post_gdpr_reingested_hot_segment() {
    let dir = temp_dir("t0_4_post_gdpr_hot");
    let cold_dir = temp_dir("t0_4_cold");
    let cold_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());

    // 1. Ingest old `alice` + `bob`, flush, and tier S1 to cold storage.
    {
        let mut c = base_cfg(&dir);
        c.cold_store = Some(cold_store.clone());
        let db = TrajectDb::open(c).unwrap();
        let old_alice = make_tenant_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "t1",
            "alice",
            "alice_pre_gdpr_old",
            10,
        );
        let bob = make_tenant_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "t1",
            "bob",
            "bob_pre_gdpr",
            11,
        );
        db.ingest_spans(vec![old_alice, bob]).unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_now".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            ..RetentionPolicy::default()
        })
        .unwrap();
        db.apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
    }

    // 2. Append a `GdprPurgeUser("alice")` WAL entry directly (simulating crash/replay while
    //    cold storage is detached) and reopen detached so WAL replay records `("alice", purge_lsn)`.
    {
        let wal_dir = dir.join("wal");
        let (mut wal, _, _) =
            trajectdb::storage::wal::WriteAheadLog::open(&wal_dir, 64 * 1024 * 1024, SyncMode::Always)
                .unwrap();
        let payload = encode_gdpr_wal_payload(1, "alice");
        let _ = wal.append(WalRecordType::GdprPurgeUser, &payload).unwrap();
        let _ = WalEntry {
            lsn: 0,
            record_type: WalRecordType::GdprPurgeUser,
            payload,
        };
    }

    let db = TrajectDb::open(base_cfg(&dir)).unwrap();
    assert!(
        dir.join("segments").join(DEFERRED_GDPR_LEDGER_FILE).exists(),
        "deferred GDPR purge ledger MUST exist while cold segment is pending"
    );

    // 3. While cold storage is STILL detached, `alice` re-registers and ingests a brand-new span
    //    flushed to a new local hot segment (`min_lsn > purge_lsn`)!
    let new_alice = make_tenant_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "t1",
        "alice",
        "alice_post_gdpr_reingested",
        500,
    );
    db.ingest_spans(vec![new_alice]).unwrap();
    db.flush().unwrap();

    // 4. Now attach the cold object store!
    db.attach_cold_object_store(cold_store).unwrap();

    // 5. Verify: old pre-GDPR `alice` span in cold S1 is PURGED, new post-GDPR `alice` span in
    //    local hot S2 SURVIVES, and `bob` in cold S1 SURVIVES!
    let res = db
        .query("SELECT name FROM spans ORDER BY name ASC")
        .unwrap();
    let names: Vec<String> = res
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        names,
        vec![
            "alice_post_gdpr_reingested".to_string(),
            "bob_pre_gdpr".to_string()
        ],
        "attach_cold_store MUST purge pre-GDPR cold rows while preserving post-GDPR hot segments!"
    );
    assert!(
        !dir.join("segments").join(DEFERRED_GDPR_LEDGER_FILE).exists(),
        "deferred ledger must be removed after all pending cold segments are clean"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&cold_dir);
}

// =================================================================================================
// 5. [RT1-P0-1] Hybrid PQ Proof Stripping / Downgrade Bypass Rejected
// =================================================================================================

#[test]
fn test_05_rt1_p0_1_hybrid_pq_proof_stripping_rejected() {
    let dir = temp_dir("rt1_p0_1_pq_strip");
    let kr = KeyRing::new(1, [0x33u8; 32]);
    let mut cfg = base_cfg(&dir);
    cfg.key_ring = Some(kr.clone());
    let db = TrajectDb::open(cfg).unwrap();

    let tid = TraceId::new_random();
    db.ingest_spans(vec![make_tenant_span(
        tid,
        SpanId::new_random(),
        "tenant_pq",
        "u1",
        "pq_traced",
        10,
    )])
    .unwrap();

    let inc_proof = db.prove_trace(&tid.to_hex(), "tenant_pq").unwrap();
    assert!(inc_proof.hybrid_pq_signature.is_some());
    assert!(inc_proof.signer_public_key_id.is_some());
    let inc_json = inc_proof.to_json_value().to_canonical_string();
    let ok_inc = db.verify_proof_json(&inc_json).unwrap();
    assert_eq!(ok_inc.get("valid").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        ok_inc.get("pq_signature_valid").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Strip BOTH `hybrid_pq_signature` AND `signer_public_key_id` from TraceInclusionProof JSON!
    let mut stripped_inc_val = inc_proof.to_json_value();
    if let JsonValue::Object(ref mut m) = stripped_inc_val {
        m.remove("hybrid_pq_signature");
        m.remove("signer_public_key_id");
    }
    let stripped_inc_json = stripped_inc_val.to_canonical_string();
    let bad_inc = db.verify_proof_json(&stripped_inc_json).unwrap();
    assert_eq!(
        bad_inc.get("valid").and_then(|v| v.as_bool()),
        Some(false),
        "stripped TraceInclusionProof without PQ sig MUST fail verify_proof_json!"
    );
    assert_eq!(
        bad_inc.get("pq_signature_valid").and_then(|v| v.as_bool()),
        Some(false)
    );

    // Same attack on CryptoErasureProof!
    db.create_named_encryption_key("strip_target_k", [0x99u8; 32])
        .unwrap();
    assert!(db.shred_named_encryption_key("strip_target_k").unwrap());
    let er_proof = db.prove_erasure("strip_target_k").unwrap();
    let er_json = er_proof.to_json_value().to_canonical_string();
    assert_eq!(
        db.verify_proof_json(&er_json)
            .unwrap()
            .get("valid")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    let mut stripped_er_val = er_proof.to_json_value();
    if let JsonValue::Object(ref mut m) = stripped_er_val {
        m.remove("hybrid_pq_signature");
        m.remove("signer_public_key_id");
    }
    let stripped_er_json = stripped_er_val.to_canonical_string();
    let bad_er = db.verify_proof_json(&stripped_er_json).unwrap();
    assert_eq!(
        bad_er.get("valid").and_then(|v| v.as_bool()),
        Some(false),
        "stripped CryptoErasureProof without PQ sig MUST fail verify_proof_json!"
    );

    // Reopen from disk -> stripped proofs MUST STILL be rejected!
    drop(db);
    let mut cfg2 = base_cfg(&dir);
    cfg2.key_ring = Some(kr);
    let db2 = TrajectDb::open(cfg2).unwrap();
    assert_eq!(
        db2.verify_proof_json(&stripped_inc_json)
            .unwrap()
            .get("valid")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        db2.verify_proof_json(&stripped_er_json)
            .unwrap()
            .get("valid")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        db2.verify_proof_json(&inc_json)
            .unwrap()
            .get("valid")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 6. [RT1-P0-2] & [RT5-#5] Locked TDE KeyRing Fails Closed Without Plaintext Writes or RAM Bypass
// =================================================================================================

#[test]
fn test_06_rt1_p0_2_rt5_5_locked_keyring_fails_closed_no_plaintext_or_ram_bypass() {
    let dir = temp_dir("rt1_p0_2_locked_tde");
    let master_key = [0x77u8; 32];
    let kr = KeyRing::new(1, master_key);
    let mut cfg = base_cfg(&dir);
    cfg.key_ring = Some(kr.clone());
    let db = TrajectDb::open(cfg).unwrap();

    let tid = TraceId::new_random();
    db.ingest_spans(vec![make_tenant_span(
        tid,
        SpanId::new_random(),
        "tenant_lock",
        "u1",
        "locked_span",
        10,
    )])
    .unwrap();

    // Case A: Lock BEFORE any attestation keys or video/spatial/PER files exist on disk!
    kr.lock_and_zeroize().unwrap();

    assert!(matches!(
        db.prove_trace(&tid.to_hex(), "tenant_lock"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.attestation_verifying_key(),
        Err(DbError::PermissionDenied(_))
    ));
    let h264 = build_h264_stream(320, 240, 1, 4, 1);
    let ts = [BASE_NS, BASE_NS + 33_333_333, BASE_NS + 66_666_666, BASE_NS + 100_000_000];
    assert!(matches!(
        db.ingest_video_track("tenant_lock", "trk_locked", "cam0", None, VideoCodec::H264, &h264, &ts),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.ingest_spatial_4d(
            "tenant_lock",
            vec![
                Spatial4DEntry::geospatial(1, 37.77, -122.41, 10.0, BASE_NS as i64, None)
                    .unwrap()
            ]
        ),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.update_training_priorities("tenant_lock", &[("s1".into(), 1.5)]),
        Err(DbError::PermissionDenied(_))
    ));

    // ZERO plaintext files may have been written while locked!
    assert!(!dir.join("kms").join("attestation.key").exists());
    assert!(!dir.join("kms").join("attestation_pq.key").exists());
    assert!(!dir.join("video_gop").exists());
    assert!(!dir.join("spatial_4d").exists());
    assert!(!dir.join("training_per").exists());

    // Case B: Unlock -> generate & cache keys in RAM -> re-lock -> RAM-cached paths MUST STILL fail!
    kr.restore_master_key(1, master_key).unwrap();
    let proof = db.prove_trace(&tid.to_hex(), "tenant_lock").unwrap();
    let proof_json = proof.to_json_value().to_canonical_string();
    assert!(is_aead_envelope(
        &fs::read(dir.join("kms").join("attestation_pq.key")).unwrap()
    ));

    // Verify spatial RAM was NOT polluted by the failed locked-TDE ingest!
    let sp_q = db
        .query_spatial_4d_radius("tenant_lock", 37.77, -122.41, 1000.0, 0, u64::MAX / 2, 10)
        .unwrap();
    assert_eq!(sp_q.get("total_entries").and_then(|v| v.as_i64()), Some(0));

    kr.lock_and_zeroize().unwrap();
    assert!(matches!(
        db.prove_trace(&tid.to_hex(), "tenant_lock"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.verify_proof_json(&proof_json),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.attestation_verifying_key(),
        Err(DbError::PermissionDenied(_))
    ));
    let mut pol = TriggerPolicy::new(
        "ota_lock_test",
        1,
        vec![TriggerRule {
            rule_id: "r1".into(),
            condition: TriggerCondition::MetricThreshold {
                metric: "brake_g".into(),
                op: ThresholdOp::Ge,
                value: 0.7,
            },
            priority: 0,
            pre_trigger_ms: 1000,
            post_trigger_ms: 1000,
            cooldown_ms: 1000,
            max_clips_per_hour: 10,
        }],
    )
    .unwrap();
    assert!(matches!(
        db.sign_flight_trigger_policy_hybrid_pq(&mut pol),
        Err(DbError::PermissionDenied(_))
    ));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 7. [RT1-P0-3] & [RT5-#7] Flight-Recorder OTA PQ Bypass, Anti-Downgrade Ratchet & HTTP Routes
// =================================================================================================

#[test]
fn test_07_rt1_p0_3_rt5_7_flight_policy_pq_bypass_ratchet_and_http() {
    let dir = temp_dir("rt1_p0_3_flight_ota");
    let mut cfg = base_cfg(&dir);
    cfg.api_keys = vec!["super_secret_key".into()];
    let db = TrajectDb::open(cfg).unwrap();

    let mk_rule = || TriggerRule {
        rule_id: "r_brake".into(),
        condition: TriggerCondition::MetricThreshold {
            metric: "brake_g".into(),
            op: ThresholdOp::Ge,
            value: 0.85,
        },
        priority: 0,
        pre_trigger_ms: 2000,
        post_trigger_ms: 2000,
        cooldown_ms: 500,
        max_clips_per_hour: 50,
    };

    let mut valid_v1 = TriggerPolicy::new_for_fleet("ota_pq_fleet", "fleet-av-01", 1, vec![mk_rule()]).unwrap();
    db.sign_flight_trigger_policy_hybrid_pq(&mut valid_v1).unwrap();
    let expected_kid = valid_v1.signer_key_id.clone().unwrap();

    // Attack 1: Tamper PQ signature AND null out `signer_key_id` -> MUST fail closed!
    let mut tampered_null_kid = valid_v1.clone();
    tampered_null_kid.signer_key_id = None;
    tampered_null_kid
        .hybrid_pq_signature
        .as_mut()
        .unwrap()
        .ed25519_sig[0] ^= 0xFF;
    assert!(
        matches!(
            db.deploy_flight_trigger_policy(tampered_null_kid),
            Err(DbError::PermissionDenied(_))
        ),
        "tampered PQ policy with signer_key_id=None MUST be rejected!"
    );

    // Attack 2: Spoof foreign `signer_key_id` -> MUST fail closed!
    let mut fake_kid = valid_v1.clone();
    fake_kid.signer_key_id = Some("00".repeat(32));
    assert!(
        matches!(
            db.deploy_flight_trigger_policy(fake_kid),
            Err(DbError::PermissionDenied(_))
        ),
        "PQ policy with non-matching signer_key_id MUST be rejected!"
    );

    // Attack 3: Set `signer_key_id` with `hybrid_pq_signature = None` -> MUST fail closed!
    let mut missing_sig = valid_v1.clone();
    missing_sig.hybrid_pq_signature = None;
    assert!(
        matches!(
            db.deploy_flight_trigger_policy(missing_sig),
            Err(DbError::PermissionDenied(_))
        ),
        "policy with signer_key_id but missing hybrid_pq_signature MUST be rejected!"
    );

    // Deploy valid PQ-signed v1 over HTTP (verifies HTTP parses `fleet_id`, `hybrid_pq_signature`, `signer_key_id`!)
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let mut http_body_map = BTreeMap::new();
    http_body_map.insert("policy_id".into(), JsonValue::String("ota_pq_fleet".into()));
    http_body_map.insert("fleet_id".into(), JsonValue::String("fleet-av-01".into()));
    http_body_map.insert("version".into(), JsonValue::Int(1));
    http_body_map.insert(
        "signer_key_id".into(),
        JsonValue::String(expected_kid.clone()),
    );
    http_body_map.insert(
        "hybrid_pq_signature".into(),
        valid_v1.hybrid_pq_signature.as_ref().unwrap().to_json_value(),
    );
    http_body_map.insert(
        "rules".into(),
        json::parse(r#"[{"rule_id":"r_brake","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":2000,"cooldown_ms":500,"max_clips_per_hour":50,"condition":{"type":"metric_threshold","metric":"brake_g","op":">=","value":0.85}}]"#).unwrap(),
    );
    let body_v1 = JsonValue::Object(http_body_map).to_canonical_string();
    let (st_dep, dep_val) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        Some("super_secret_key"),
        Some(&body_v1),
    );
    assert_eq!(st_dep, 200, "valid HTTP PQ policy deploy failed: {dep_val:?}");
    assert_eq!(
        dep_val.get("pq_signature_verified").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Verify GET lists `fleet_id`, `pq_signature_present`, `signature_verified`, `signer_key_id`, `hybrid_pq_signature`!
    let (st_list, list_val) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/robotics/flight-recorder/policies",
        Some("super_secret_key"),
        None,
    );
    assert_eq!(st_list, 200);
    let listed = &list_val.get("policies").unwrap().as_array().unwrap()[0];
    assert_eq!(listed.get("fleet_id").and_then(|v| v.as_str()), Some("fleet-av-01"));
    assert_eq!(listed.get("pq_signature_present").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(listed.get("signature_verified").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        listed.get("signer_key_id").and_then(|v| v.as_str()),
        Some(expected_kid.as_str())
    );
    assert!(listed.get("hybrid_pq_signature").is_some());

    // Attack 4: Anti-downgrade ratchet — unsigned v2 replacing PQ-signed v1 MUST be rejected!
    let unsigned_v2 =
        TriggerPolicy::new_for_fleet("ota_pq_fleet", "fleet-av-01", 2, vec![mk_rule()]).unwrap();
    assert!(
        matches!(
            db.deploy_flight_trigger_policy(unsigned_v2.clone()),
            Err(DbError::PermissionDenied(_))
        ),
        "anti-downgrade ratchet MUST reject unsigned replacement of PQ-signed policy!"
    );

    // Signed v2 succeeds!
    let mut signed_v2 = unsigned_v2;
    db.sign_flight_trigger_policy_hybrid_pq(&mut signed_v2).unwrap();
    let dep2 = db.deploy_flight_trigger_policy(signed_v2).unwrap();
    assert_eq!(dep2.get("version").and_then(|v| v.as_i64()), Some(2));
    assert_eq!(
        dep2.get("pq_signature_verified").and_then(|v| v.as_bool()),
        Some(true)
    );

    drop(srv);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 8. [RT1-P1-1] Complete Atomic KMS Metadata Rotation (`rotate_kms_key` & `rotate_encryption_key`)
// =================================================================================================

#[test]
fn test_08_rt1_p1_1_complete_atomic_kms_metadata_rotation() {
    let dir = temp_dir("rt1_p1_1_kms_rot");
    let kms = Arc::new(LocalKmsProvider::from_secret("kms-master-secret-v110"));
    let mut cfg = base_cfg(&dir);
    cfg.kms_provider = Some(kms.clone());
    cfg.kms_key_id = Some("trajectdb-master".into());
    let db = TrajectDb::open(cfg).unwrap();

    // Create all 4 KMS metadata files: named_keys.tae2, shredded_keys.tae2, attestation.tae2, attestation_pq.key!
    let tid = TraceId::new_random();
    db.ingest_spans(vec![make_tenant_span(
        tid,
        SpanId::new_random(),
        "t_kms",
        "u1",
        "s1",
        10,
    )])
    .unwrap();
    db.create_named_encryption_key("active_col_k", [0x11u8; 32])
        .unwrap();
    db.create_named_encryption_key("shred_col_k", [0x22u8; 32])
        .unwrap();
    assert!(db.shred_named_encryption_key("shred_col_k").unwrap());
    let inc_proof = db.prove_trace(&tid.to_hex(), "t_kms").unwrap();
    let er_proof = db.prove_erasure("shred_col_k").unwrap();

    let kms_dir = dir.join("kms");
    for fname in [
        "named_keys.tae2",
        "shredded_keys.tae2",
        "attestation.tae2",
        "attestation_pq.key",
    ] {
        let bytes = fs::read(kms_dir.join(fname)).unwrap();
        assert_eq!(
            envelope_key_id(&bytes),
            Some(1),
            "{fname} should initially be wrapped under kid=1"
        );
    }

    // Rotate KMS key via `rotate_kms_key` (kid 1 -> kid 2): ALL 4 files MUST re-wrap under kid=2!
    let rep = db.rotate_kms_key("secadmin").unwrap();
    assert_eq!(rep.new_kid, 2);
    for fname in [
        "named_keys.tae2",
        "shredded_keys.tae2",
        "attestation.tae2",
        "attestation_pq.key",
    ] {
        let bytes = fs::read(kms_dir.join(fname)).unwrap();
        assert_eq!(
            envelope_key_id(&bytes),
            Some(2),
            "{fname} MUST be atomically re-encrypted under new kid=2 on rotate_kms_key!"
        );
    }

    // Reopen DB and verify ALL proofs & named keys survive cleanly!
    drop(db);
    let mut cfg2 = base_cfg(&dir);
    cfg2.kms_provider = Some(kms);
    cfg2.kms_key_id = Some("trajectdb-master".into());
    let db2 = TrajectDb::open(cfg2).unwrap();
    assert_eq!(
        db2.verify_proof_json(&inc_proof.to_json_value().to_canonical_string())
            .unwrap()
            .get("valid")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        db2.verify_proof_json(&er_proof.to_json_value().to_canonical_string())
            .unwrap()
            .get("valid")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 9. [RT5-#1] Cross-Tenant RL Signal & GRPO Training Data Leak Eliminated
// =================================================================================================

#[test]
fn test_09_rt5_1_cross_tenant_rl_signal_grpo_isolation() {
    let dir = temp_dir("rt5_1_rl_tenant_iso");
    let mut cfg = base_cfg(&dir);
    cfg.api_keys = vec!["super_key".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Register tenant-scoped writer role for Tenant D (HTTP test)
    db.create_role(RoleDef {
        role_name: "writer_d".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("key_tenant_d".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "rls_d".into(),
        role_name: "writer_d".into(),
        table_name: "*".into(),
        filter_column: "tenant_id".into(),
        filter_value: "tenant_d".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // Case A: Flushed Tenant B spans (memtable EMPTY!) + RL signals -> MUST NOT leak to "default"
    //         either live OR after restart!
    let mut tenant_b_tids = Vec::new();
    for c in 0..4u32 {
        let tid = TraceId::new_random();
        tenant_b_tids.push(tid);
        db.ingest_spans(vec![make_tenant_span(
            tid,
            SpanId::new_random(),
            "tenant_b",
            "ub",
            &format!("tb_rollout_{c}"),
            10 + c as u64,
        )])
        .unwrap();
    }
    db.flush().unwrap(); // Memtable is now EMPTY!
    for (c, &tid) in tenant_b_tids.iter().enumerate() {
        db.put_rl_signal(RlSignal {
            signal_id: format!("sig_tb_{c}"),
            trace_id: tid,
            rollout_group_id: "grp_tb".into(),
            policy_version: 2,
            outcome_reward: Some(if c % 2 == 0 { 1.0 } else { 0.0 }),
            token_ids: vec![10, 20, 30, 40],
            loss_mask: vec![1, 1, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
    }

    // Case B: Orphan unattributed RL signals (no span exists anywhere) -> NEVER leak to "default"!
    for c in 0..4u32 {
        db.put_rl_signal(RlSignal {
            signal_id: format!("sig_orphan_{c}"),
            trace_id: TraceId::new_random(),
            rollout_group_id: "grp_orphan".into(),
            policy_version: 2,
            outcome_reward: Some(if c % 2 == 0 { 1.0 } else { 0.0 }),
            token_ids: vec![50, 60, 70, 80],
            loss_mask: vec![1, 1, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
    }

    // Case C: Colliding `trace_id` owned by BOTH Tenant A and Tenant B -> contested (`None`),
    //         MUST NOT leak to "default", "tenant_a", OR "tenant_b"!
    let mut colliding_tids = Vec::new();
    for c in 0..4u32 {
        let shared_tid = TraceId::new_random();
        colliding_tids.push(shared_tid);
        db.ingest_spans(vec![
            make_tenant_span(shared_tid, SpanId::new_random(), "tenant_a", "ua", "a_col", 100 + c as u64),
            make_tenant_span(shared_tid, SpanId::new_random(), "tenant_b", "ub", "b_col", 200 + c as u64),
        ])
        .unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: format!("sig_collide_{c}"),
            trace_id: shared_tid,
            rollout_group_id: "grp_collide".into(),
            policy_version: 2,
            outcome_reward: Some(if c % 2 == 0 { 1.0 } else { 0.0 }),
            token_ids: vec![90, 91, 92, 93],
            loss_mask: vec![1, 1, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
    }

    // Case D: Batch of 1,300 distinct traces (> old 1,024 stop cap!) for Tenant C -> trace #1296..1299
    //         MUST still resolve to Tenant C and NEVER leak to "default"!
    let mut big_batch = Vec::with_capacity(1_300);
    let mut tail_c_tids = Vec::new();
    for i in 0..1_300usize {
        let tid = TraceId::new_random();
        if i >= 1_296 {
            tail_c_tids.push(tid);
        }
        big_batch.push(make_tenant_span(
            tid,
            SpanId::new_random(),
            "tenant_c",
            "uc",
            "tc_span",
            1_000 + i as u64,
        ));
    }
    db.ingest_spans(big_batch).unwrap();
    for (c, &tid) in tail_c_tids.iter().enumerate() {
        db.put_rl_signal(RlSignal {
            signal_id: format!("sig_tc_tail_{c}"),
            trace_id: tid,
            rollout_group_id: "grp_tc_tail".into(),
            policy_version: 2,
            outcome_reward: Some(if c % 2 == 0 { 1.0 } else { 0.0 }),
            token_ids: vec![11, 12, 13, 14],
            loss_mask: vec![1, 1, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
    }

    // Case E: HTTP `POST /api/v1/rl/signals` as Tenant D writer (using `put_rl_signal_for_tenant`)!
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    for c in 0..4u32 {
        let tid = TraceId::new_random();
        db.ingest_spans(vec![make_tenant_span(
            tid,
            SpanId::new_random(),
            "tenant_d",
            "ud",
            "td_span",
            5_000 + c as u64,
        )])
        .unwrap();
        let body = format!(
            r#"{{"signal_id":"sig_td_http_{c}","trace_id":"{}","rollout_group_id":"grp_td","policy_version":2,"outcome_reward":{},"token_ids":[1,2,3,4],"loss_mask":[1,1,1,1]}}"#,
            tid.to_hex(),
            if c % 2 == 0 { "1.0" } else { "0.0" }
        );
        let (st, resp) = http_json(
            &srv.addr,
            "POST",
            "/api/v1/rl/signals",
            Some("key_tenant_d"),
            Some(&body),
        );
        assert_eq!(st, 201, "HTTP put_rl_signal failed: {resp:?}");
    }
    drop(srv);

    // Case F: >65,536-trace FIFO eviction in `trace_tenant_cache`: ingest 4 Tenant E traces,
    //         then flood 66,000 filler traces so Tenant E's traces are evicted from RAM cache,
    //         flush to segments, then submit RL signals for Tenant E's evicted traces -> MUST
    //         resolve cleanly to Tenant E from storage and NEVER leak to `"default"`!
    let mut tenant_e_tids = Vec::new();
    for c in 0..4u32 {
        let tid = TraceId::new_random();
        tenant_e_tids.push(tid);
        db.ingest_spans(vec![make_tenant_span(
            tid,
            SpanId::new_random(),
            "tenant_e",
            "ue",
            &format!("te_evict_{c}"),
            6_000 + c as u64,
        )])
        .unwrap();
    }
    for chunk_idx in 0..11u64 {
        let mut flood = Vec::with_capacity(6_000);
        for j in 0..6_000u64 {
            flood.push(make_tenant_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "tenant_flood",
                "uf",
                "flood",
                10_000 + chunk_idx * 6_000 + j,
            ));
        }
        db.ingest_spans(flood).unwrap();
    }
    db.flush().unwrap();
    for (c, &tid) in tenant_e_tids.iter().enumerate() {
        db.put_rl_signal(RlSignal {
            signal_id: format!("sig_te_evicted_{c}"),
            trace_id: tid,
            rollout_group_id: "grp_te_evicted".into(),
            policy_version: 2,
            outcome_reward: Some(if c % 2 == 0 { 1.0 } else { 0.0 }),
            token_ids: vec![71, 72, 73, 74],
            loss_mask: vec![1, 1, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
    }

    let check_isolation = |inst: &TrajectDb, phase: &str| {
        let (def_batches, _) = inst
            .stream_grpo_batches("default", 0, 1, 4, 0, 7, 4, 2, true, None)
            .unwrap();
        assert!(
            def_batches.is_empty(),
            "[{phase}] 'default' tenant MUST receive ZERO leaked GRPO batches! got {}",
            def_batches.len()
        );
        let (ta_batches, _) = inst
            .stream_grpo_batches("tenant_a", 0, 1, 4, 0, 7, 4, 2, true, None)
            .unwrap();
        assert!(
            ta_batches.is_empty(),
            "[{phase}] 'tenant_a' MUST NOT receive contested colliding trace batches!"
        );
        let (tb_batches, _) = inst
            .stream_grpo_batches("tenant_b", 0, 1, 4, 0, 7, 4, 2, true, None)
            .unwrap();
        assert_eq!(
            tb_batches.len(),
            1,
            "[{phase}] 'tenant_b' MUST receive ONLY its own 1 unambiguous group (NOT colliding group)"
        );
        let (tc_batches, _) = inst
            .stream_grpo_batches("tenant_c", 0, 1, 4, 0, 7, 4, 2, true, None)
            .unwrap();
        assert_eq!(
            tc_batches.len(),
            1,
            "[{phase}] 'tenant_c' tail traces beyond 1,024 MUST resolve to tenant_c!"
        );
        let (td_batches, _) = inst
            .stream_grpo_batches("tenant_d", 0, 1, 4, 0, 7, 4, 2, true, None)
            .unwrap();
        assert_eq!(
            td_batches.len(),
            1,
            "[{phase}] 'tenant_d' HTTP RL signals MUST resolve to tenant_d!"
        );
        let (te_batches, _) = inst
            .stream_grpo_batches("tenant_e", 0, 1, 4, 0, 7, 4, 2, true, None)
            .unwrap();
        assert_eq!(
            te_batches.len(),
            1,
            "[{phase}] 'tenant_e' traces evicted beyond 65,536 cache entries MUST still resolve to tenant_e!"
        );
    };

    check_isolation(&db, "live");

    // Flush ALL spans so memtable is 100% empty on restart, then reopen and re-verify!
    db.flush().unwrap();
    drop(db);
    let db2 = TrajectDb::open(base_cfg(&dir)).unwrap();
    check_isolation(&db2, "after_restart");

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 10. [RT5-#6, #12, #14] Caps, No Duplicate `clip_b64`, Cursor `epoch`/`seed`, Orphan `.mcrg` TDE
// =================================================================================================

#[test]
fn test_10_rt5_6_12_14_caps_dedup_b64_cursor_epoch_seed_and_orphan_mcrg_tde() {
    let dir = temp_dir("rt5_6_12_14_caps");
    let db = TrajectDb::open(base_cfg(&dir)).unwrap();

    // 1. Video single_track has NO duplicate `clip_b64` in `clips[0]`, and SQL `SLICE VIDEO` has
    //    NO duplicate `clip_b64` in `extra_json`!
    let h264 = build_h264_stream(320, 240, 2, 4, 7);
    let ts: Vec<u64> = (0..8).map(|i| BASE_NS + i * 33_333_333).collect();
    db.ingest_video_track(
        "t_vid",
        "trk_solo",
        "cam_front",
        Some("rig_det"),
        VideoCodec::H264,
        &h264,
        &ts,
    )
    .unwrap();

    let sl = db
        .slice_video_track("t_vid", "trk_solo", ts[0], ts[7], "mp4")
        .unwrap();
    assert!(
        sl.get("clip_b64").and_then(|v| v.as_str()).is_some(),
        "single_track top-level clip_b64 must be present"
    );
    let clip0 = &sl.get("clips").unwrap().as_array().unwrap()[0];
    assert!(
        clip0.get("clip_b64").is_none(),
        "single_track clips[0] MUST NOT duplicate clip_b64!"
    );

    let sql_res = db
        .query(&format!(
            "SLICE VIDEO 'trk_solo' FROM {} TO {} FORMAT 'MP4' TENANT 't_vid'",
            ts[0], ts[7]
        ))
        .unwrap();
    assert_eq!(sql_res.rows.len(), 1);
    let b64_cell = sql_res.rows[0][11].as_str().unwrap();
    assert!(!base64_decode(b64_cell).unwrap().is_empty());
    let extra = sql_res.extra_json.as_ref().unwrap();
    assert!(
        extra.get("clip_b64").is_none(),
        "SQL SLICE VIDEO extra_json MUST NOT duplicate top-level clip_b64"
    );
    assert!(
        extra.get("clips").unwrap().as_array().unwrap()[0]
            .get("clip_b64")
            .is_none(),
        "SQL SLICE VIDEO extra_json clips[0] MUST NOT duplicate clip_b64"
    );

    // 2. Per-tenant video track cap (64 tracks/tenant): 65th track MUST fail with PayloadTooLarge!
    for i in 0..63usize {
        db.ingest_video_track(
            "t_vid",
            &format!("trk_cap_{i}"),
            "cam_cap",
            None,
            VideoCodec::H264,
            &h264,
            &ts,
        )
        .unwrap();
    }
    assert!(
        matches!(
            db.ingest_video_track("t_vid", "trk_cap_overflow", "cam_cap", None, VideoCodec::H264, &h264, &ts),
            Err(DbError::PayloadTooLarge(_))
        ),
        "65th video track for one tenant MUST fail with PayloadTooLarge"
    );

    // 3. `sample_per_batch` rejects `batch_size > 65_536`!
    db.update_training_priorities("t_per", &[("s1".into(), 2.0)])
        .unwrap();
    assert!(
        matches!(
            db.sample_per_batch("t_per", 65_537, 0.5, 42),
            Err(DbError::InvalidArgument(_))
        ),
        "sample_per_batch MUST reject batch_size > 65_536"
    );

    // 4. `stream_grpo_batches` cursor validates BOTH `epoch` AND `seed`!
    for g in 0..2u32 {
        for c in 0..4u32 {
            let tid = TraceId::new_random();
            db.ingest_spans(vec![make_tenant_span(
                tid,
                SpanId::new_random(),
                "t_cur",
                "u1",
                "cur_span",
                10 + (g * 4 + c) as u64,
            )])
            .unwrap();
            db.put_rl_signal(RlSignal {
                signal_id: format!("cur_g{g}_c{c}"),
                trace_id: tid,
                rollout_group_id: format!("cur_grp_{g}"),
                policy_version: 2,
                outcome_reward: Some(if c % 2 == 0 { 1.0 } else { 0.0 }),
                token_ids: vec![1, 2, 3, 4],
                loss_mask: vec![1, 1, 1, 1],
                ..RlSignal::default()
            })
            .unwrap();
        }
    }
    let (batches, _) = db
        .stream_grpo_batches("t_cur", 0, 1, 1, 3, 999, 4, 2, true, None)
        .unwrap();
    assert_eq!(batches.len(), 2);
    let tok = batches[0].cursor_token.clone();
    // Wrong epoch -> MUST fail!
    assert!(matches!(
        db.stream_grpo_batches("t_cur", 0, 1, 1, 4, 999, 4, 2, true, Some(&tok)),
        Err(DbError::InvalidArgument(_))
    ));
    // Wrong seed -> MUST fail!
    assert!(matches!(
        db.stream_grpo_batches("t_cur", 0, 1, 1, 3, 1000, 4, 2, true, Some(&tok)),
        Err(DbError::InvalidArgument(_))
    ));
    // Exact epoch & seed -> succeeds with remaining 1 batch!
    let (resumed, _) = db
        .stream_grpo_batches("t_cur", 0, 1, 1, 3, 999, 4, 2, true, Some(&tok))
        .unwrap();
    assert_eq!(resumed.len(), 1);

    // 4b. `query_spatial_4d_radius` / `query_spatial_4d_bbox` cap `limit == 0` -> `10_000`!
    let spatial_entries: Vec<Spatial4DEntry> = (0..10_005u64)
        .map(|i| {
            Spatial4DEntry::geospatial(
                i + 1,
                37.7749,
                -122.4194,
                10.0,
                (BASE_NS + i) as i64,
                None,
            )
            .unwrap()
        })
        .collect();
    assert_eq!(db.ingest_spatial_4d("t_sp_cap", spatial_entries).unwrap(), 10_005);
    let sp_rad = db
        .query_spatial_4d_radius("t_sp_cap", 37.7749, -122.4194, 500.0, BASE_NS, BASE_NS + 20_000, 0)
        .unwrap();
    assert_eq!(
        sp_rad.get("count").and_then(|v| v.as_i64()),
        Some(10_000),
        "query_spatial_4d_radius MUST cap limit == 0 to 10_000!"
    );
    let sp_bbox = db
        .query_spatial_4d_bbox(
            "t_sp_cap",
            [-123.0, 37.0, 0.0],
            [-122.0, 38.0, 100.0],
            BASE_NS,
            BASE_NS + 20_000,
            0,
        )
        .unwrap();
    assert_eq!(
        sp_bbox.get("count").and_then(|v| v.as_i64()),
        Some(10_000),
        "query_spatial_4d_bbox MUST cap limit == 0 to 10_000!"
    );

    // 5. Orphan plaintext `.mcrg` file MUST NOT brick TDE restart after plaintext -> TDE upgrade!
    let orphan_mcrg = dir.join("video_gop").join("rig_orphan_deadbeef.mcrg");
    fs::write(&orphan_mcrg, b"orphan_plaintext_rig_bytes").unwrap();
    let new_key = [0x66u8; 32];
    db.rotate_encryption_key(1, new_key).unwrap();
    assert!(
        !orphan_mcrg.exists(),
        "orphan .mcrg file MUST be pruned during TDE upgrade so restart never bricks!"
    );

    drop(db);
    let mut cfg2 = base_cfg(&dir);
    cfg2.key_ring = Some(KeyRing::new(1, new_key));
    let db2 = TrajectDb::open(cfg2).expect("reopen after TDE upgrade with prior orphan .mcrg MUST succeed");
    let sl2 = db2
        .slice_video_track("t_vid", "rig_det", ts[0], ts[7], "mp4")
        .unwrap();
    assert_eq!(sl2.get("camera_count").and_then(|v| v.as_i64()), Some(1));

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 11. [T2I-4] & [RT5-#13] AST Query-Cache Exclusion for `AS\nOF` and Plain External Iceberg Tables
// =================================================================================================

#[test]
fn test_11_t2i_4_rt5_13_ast_query_cache_exclusion_as_of_and_external_iceberg() {
    let dir = temp_dir("t2i_4_query_cache");
    let tbl_dir = dir.join("exports").join("iceberg_ext_tbl");
    fs::create_dir_all(&tbl_dir).unwrap();

    // Enable query cache explicitly!
    let mut cfg = base_cfg(&dir);
    cfg.enable_query_cache = true;
    cfg.api_keys = vec!["ice_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    let cols = vec!["id".to_string(), "val".to_string()];
    let snap1_rows = vec![
        vec![JsonValue::Int(1), JsonValue::String("one".into())],
        vec![JsonValue::Int(2), JsonValue::String("two".into())],
    ];
    let rep1 = export_iceberg_v2_local(&tbl_dir, "cache_tbl", &cols, &snap1_rows).unwrap();

    db.query(&format!(
        "CREATE EXTERNAL TABLE ext_cache_icb ENGINE = ICEBERG LOCATION '{}'",
        tbl_dir.display()
    ))
    .unwrap();

    // 1. Plain `SELECT id FROM ext_cache_icb` (NO `AS OF`) MUST NEVER hit or populate query cache!
    let r1 = db.query("SELECT id FROM ext_cache_icb ORDER BY id").unwrap();
    assert_eq!(r1.rows.len(), 2);
    let r1_again = db.query("SELECT id FROM ext_cache_icb ORDER BY id").unwrap();
    assert_eq!(r1_again.rows.len(), 2);
    assert_eq!(
        db.stats().unwrap().query_cache_hits,
        0,
        "external Iceberg SELECT MUST NOT be served from query_cache!"
    );

    // 2. Externally mutate Iceberg table (delete id=1 and append id=3) WITHOUT touching TrajectDB!
    let _rep2 = write_iceberg_v2_equality_deletes_local(
        &tbl_dir,
        &["id".to_string()],
        &[vec![JsonValue::Int(1)]],
    )
    .unwrap();
    let _rep3 = append_iceberg_v2_data_local(
        &tbl_dir,
        "cache_tbl",
        &cols,
        &[vec![JsonValue::Int(3), JsonValue::String("three".into())]],
    )
    .unwrap();

    // Identical SQL query MUST immediately see fresh `[2, 3]` (NEVER stale cached `[1, 2]`)!
    let r_fresh = db.query("SELECT id FROM ext_cache_icb ORDER BY id").unwrap();
    let fresh_ids: Vec<i64> = r_fresh
        .rows
        .iter()
        .map(|r| r[0].as_i64().unwrap())
        .collect();
    assert_eq!(
        fresh_ids,
        vec![2, 3],
        "plain SELECT on external Iceberg table MUST NOT serve stale cached rows after external mutation!"
    );

    // 3. Whitespace/newline `AS\nOF` bypass + CTE + Subquery MUST ALSO never hit query cache!
    let newline_as_of = format!(
        "SELECT id FROM ext_cache_icb\nAS\tOF SNAPSHOT {} ORDER BY id",
        rep1.snapshot_id
    );
    let r_asof1 = db.query(&newline_as_of).unwrap();
    let r_asof2 = db.query(&newline_as_of).unwrap();
    let asof_ids: Vec<i64> = r_asof2.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    assert_eq!(asof_ids, vec![1, 2]);
    assert_eq!(r_asof1.rows.len(), 2);

    let _cte_r1 = db
        .query("WITH c AS (SELECT id FROM ext_cache_icb) SELECT id FROM c ORDER BY id")
        .unwrap();
    let _cte_r2 = db
        .query("WITH c AS (SELECT id FROM ext_cache_icb) SELECT id FROM c ORDER BY id")
        .unwrap();
    let _sub_r1 = db
        .query("SELECT id FROM (SELECT id FROM ext_cache_icb) sub ORDER BY id")
        .unwrap();
    let _sub_r2 = db
        .query("SELECT id FROM (SELECT id FROM ext_cache_icb) sub ORDER BY id")
        .unwrap();
    assert_eq!(
        db.stats().unwrap().query_cache_hits,
        0,
        "AS\\nOF, CTE, and subquery external Iceberg reads MUST all bypass query_cache!"
    );

    // 4. Normal internal `spans` query STILL uses query cache cleanly!
    db.ingest_spans(vec![make_tenant_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "t1",
        "u1",
        "cached_internal",
        10,
    )])
    .unwrap();
    let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert!(
        db.stats().unwrap().query_cache_hits >= 1,
        "internal spans queries MUST still benefit from query_cache"
    );

    // 5. Iceberg REST HTTP mutations (`create_table`, `commit_table_snapshot`, `drop_table`)
    //    MUST bump `data_generation` (invalidating any cached queries)!
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let (st_ns, _) = http_json(
        &srv.addr,
        "POST",
        "/v1/namespaces",
        Some("ice_super"),
        Some(r#"{"namespace":["lake_cache"]}"#),
    );
    assert!(st_ns == 200 || st_ns == 409);

    let hits_before = db.stats().unwrap().query_cache_hits;
    let (st_ct, _) = http_json(
        &srv.addr,
        "POST",
        "/v1/namespaces/lake_cache/tables",
        Some("ice_super"),
        Some(r#"{"name":"t_gen","schema":{"fields":[{"id":1,"name":"id","type":"long","required":true}]}}"#),
    );
    assert_eq!(st_ct, 200);
    // Because `create_table` bumped `data_generation`, the previously cached `SELECT COUNT(*) FROM spans`
    // MUST miss cache on the next execution!
    let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        db.stats().unwrap().query_cache_hits,
        hits_before,
        "Iceberg REST create_table MUST bump data_generation and invalidate query cache"
    );

    // Re-warm cache, then `commit_table_snapshot` MUST bump `data_generation`!
    let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    let hits_before_commit = db.stats().unwrap().query_cache_hits;
    assert_eq!(hits_before_commit, hits_before + 1);
    let (st_cm, _) = http_json(
        &srv.addr,
        "POST",
        "/v1/namespaces/lake_cache/tables/t_gen",
        Some("ice_super"),
        Some(r#"{"updates":[{"action":"add-snapshot","snapshot":{"snapshot-id":501,"manifest-list":"metadata/s501.avro"}}]}"#),
    );
    assert_eq!(st_cm, 200);
    let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        db.stats().unwrap().query_cache_hits,
        hits_before_commit,
        "Iceberg REST commit_table_snapshot MUST bump data_generation and invalidate query cache"
    );

    // Re-warm cache, then `drop_table` MUST bump `data_generation`!
    let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    let hits_before_drop = db.stats().unwrap().query_cache_hits;
    assert_eq!(hits_before_drop, hits_before_commit + 1);
    let (st_dp, _) = http_json(
        &srv.addr,
        "DELETE",
        "/v1/namespaces/lake_cache/tables/t_gen",
        Some("ice_super"),
        None,
    );
    assert_eq!(st_dp, 204);
    let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        db.stats().unwrap().query_cache_hits,
        hits_before_drop,
        "Iceberg REST drop_table MUST bump data_generation and invalidate query cache"
    );

    drop(srv);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
