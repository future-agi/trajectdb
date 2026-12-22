//! TRA-78 standalone regression suite (public APIs that predate the fix):
//! Verifies that LWW-deleted spans (`_version: 2, is_deleted: 1`) AND LWW-superseded spans
//! (`_version: 2` replacing old embedding) NEVER come back in `.tivf` (`search_vector_ivf`)
//! after restart — tested across:
//!   - `async_secondary_indexing = false` AND `true`
//!   - Variant (a): flush, drop, reopen
//!   - Variant (b): drop, reopen WITHOUT flush
//!   - Plaintext AND KMS-encrypted `.tivf`
//!
//! Without calling `delete_user_data`, `delete_spans_where`, `purge`, `purge_trace`, or `vacuum`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{is_aead_envelope, KeyRing};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorIndex, IvfVectorItem};
use trajectdb::storage::object_store::LocalFsObjectStore;
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mk_lww_span(
    tid: TraceId,
    sid: SpanId,
    name: &str,
    version: i64,
    is_deleted: Option<i64>,
    start_ns: u64,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("_version".into(), JsonValue::Int(version));
    if let Some(d) = is_deleted {
        attrs.insert("is_deleted".into(), JsonValue::Int(d));
    }
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.to_string(),
        user_id: "u_lww".to_string(),
        start_ns,
        end_ns: start_ns + 1_000,
        attributes: attrs,
        ..Span::default()
    }
}

fn run_lww_ivf_restart_scenario(
    async_indexing: bool,
    flush_before_drop: bool,
    use_kms: bool,
) {
    let tmp = TempDirGuard::new(&format!(
        "tra78_a{}_f{}_k{}",
        async_indexing as u8, flush_before_drop as u8, use_kms as u8
    ));
    let dir = tmp.0.clone();

    let open_db = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.async_secondary_indexing = async_indexing;
        if use_kms {
            cfg.key_ring = Some(KeyRing::new(1, [0x5Au8; 32]));
        }
        TrajectDb::open(cfg).unwrap()
    };

    let x_tid = TraceId::new_random();
    let x_sid = SpanId::new_random();
    let y_tid = TraceId::new_random();
    let y_sid = SpanId::new_random();

    let x_vec = vec![1.0f32, 0.0, 0.0, 0.0];
    let y_old_vec = vec![0.0f32, 1.0, 0.0, 0.0];

    let mut filler_ids = Vec::new();
    {
        let db = open_db();
        let mut initial_spans = vec![
            mk_lww_span(x_tid, x_sid, "span_x_v1", 1, None, 1_000),
            mk_lww_span(y_tid, y_sid, "span_y_v1", 1, None, 2_000),
        ];
        let mut ivf_items: Vec<IvfVectorItem> = vec![
            IvfVectorItem {
                trace_id: x_tid,
                span_id: x_sid,
                vector: x_vec.clone(),
                tenant_id: String::new(),
            },
            IvfVectorItem {
                trace_id: y_tid,
                span_id: y_sid,
                vector: y_old_vec.clone(),
                tenant_id: String::new(),
            },
        ];
        for i in 0..16u64 {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            filler_ids.push((tid, sid));
            initial_spans.push(mk_lww_span(
                tid,
                sid,
                &format!("filler_{i}"),
                1,
                None,
                10_000 + i * 100,
            ));
            // Orthogonal filler vectors in dimensions 2 and 3
            let a = ((i + 1) as f32) * 0.05;
            ivf_items.push(IvfVectorItem {
                trace_id: tid,
                span_id: sid,
                vector: vec![0.0, 0.0, 1.0, a],
                tenant_id: String::new(),
            });
        }

        db.ingest_spans_lww(initial_spans).unwrap();
        db.flush().unwrap();

        let ivf_cfg = IvfBuildConfig {
            dim: 4,
            nlist: 4,
            ..IvfBuildConfig::default()
        };
        db.build_ivf_vector_index(&ivf_items, &ivf_cfg).unwrap();

        // Sanity: before LWW delete/update, X and Y are top-1 for their respective vectors
        let (hx0, _) = db.search_vector_ivf(&x_vec, 10, 4, None).unwrap();
        assert!(
            hx0.iter().any(|h| h.span_id == x_sid),
            "pre-delete control: X must be found"
        );
        let (hy0, _) = db.search_vector_ivf(&y_old_vec, 10, 4, None).unwrap();
        assert!(
            hy0.iter().any(|h| h.span_id == y_sid),
            "pre-update control: Y must be found"
        );

        // Step 1: Y-only LWW update batch FIRST (SEPARATE from X delete so search-side
        // `sync_secondary_indexes()` barrier is genuinely exercised when `async_indexing = true`
        // without the tombstone barrier masking it!).
        db.ingest_spans_lww(vec![mk_lww_span(
            y_tid,
            y_sid,
            "span_y_v2",
            2,
            None,
            4_000,
        )])
        .unwrap();

        let (hy_online_only, _) = db.search_vector_ivf(&y_old_vec, 10, 4, None).unwrap();
        assert!(
            !hy_online_only.iter().any(|h| h.span_id == y_sid),
            "online Y-only batch (async={async_indexing}): LWW-superseded Y leaked old vector in search_vector_ivf"
        );

        // Step 2: Separate LWW-delete X (_version=2, is_deleted=1).
        db.ingest_spans_lww(vec![mk_lww_span(
            x_tid,
            x_sid,
            "span_x_tomb",
            2,
            Some(1),
            3_000,
        )])
        .unwrap();

        // Online check before restart: neither X nor superseded Y may appear!
        let (hx_online, _) = db.search_vector_ivf(&x_vec, 10, 4, None).unwrap();
        assert!(
            !hx_online.iter().any(|h| h.span_id == x_sid),
            "online (async={async_indexing}): LWW-deleted X leaked in search_vector_ivf"
        );
        let (hy_online, _) = db.search_vector_ivf(&y_old_vec, 10, 4, None).unwrap();
        assert!(
            !hy_online.iter().any(|h| h.span_id == y_sid),
            "online (async={async_indexing}): LWW-superseded Y leaked old vector in search_vector_ivf"
        );

        // Under KMS TDE, `ivf_exclusions.bin` MUST be AEAD-encrypted with ZERO plaintext `TIVE01`
        // magic or raw X/Y trace/span IDs on disk!
        if use_kms {
            let jpath = dir.join("ivf_exclusions.bin");
            let jbytes = fs::read(&jpath).expect("ivf_exclusions.bin must exist under KMS");
            assert!(
                is_aead_envelope(&jbytes),
                "TRA-78: ivf_exclusions.bin is NOT AEAD-encrypted under active master KeyRing!"
            );
            assert!(
                !jbytes.windows(6).any(|w| w == b"TIVE01"),
                "TRA-78: plaintext TIVE01 magic leaked in KMS ivf_exclusions.bin!"
            );
            assert!(
                !jbytes.windows(16).any(|w| w == x_tid.0 || w == y_tid.0),
                "TRA-78: raw X/Y trace_id leaked in KMS ivf_exclusions.bin!"
            );
            assert!(
                !jbytes.windows(8).any(|w| w == x_sid.0 || w == y_sid.0),
                "TRA-78: raw X/Y span_id leaked in KMS ivf_exclusions.bin!"
            );
        }

        if flush_before_drop {
            db.flush().unwrap();
        }
        // Drop WITHOUT calling delete_user_data, delete_spans_where, purge, purge_trace, or vacuum!
    }

    // Reopen and verify NEITHER X NOR Y's superseded old embedding resurrected!
    let db2 = open_db();
    let (hx_after, _) = db2.search_vector_ivf(&x_vec, 10, 4, None).unwrap();
    assert!(
        !hx_after.iter().any(|h| h.span_id == x_sid),
        "reopen (async={async_indexing}, flush={flush_before_drop}, kms={use_kms}): LWW-deleted X resurrected in .tivf!"
    );
    let (hy_after, _) = db2.search_vector_ivf(&y_old_vec, 10, 4, None).unwrap();
    assert!(
        !hy_after.iter().any(|h| h.span_id == y_sid),
        "reopen (async={async_indexing}, flush={flush_before_drop}, kms={use_kms}): LWW-superseded Y resurrected with old vector in .tivf!"
    );
    // Surviving filler vectors must still be searchable, and compacted total_vectors == 16!
    let sum_after = db2
        .ivf_vector_summary()
        .unwrap()
        .expect("compacted .tivf must be attached after reopen");
    assert_eq!(
        sum_after.total_vectors, 16,
        "reopen (async={async_indexing}, flush={flush_before_drop}, kms={use_kms}): expected 16 surviving filler vectors (18 - X - Y), got {}",
        sum_after.total_vectors
    );
    let (hf_after, _) = db2
        .search_vector_ivf(&[0.0, 0.0, 1.0, 0.1], 10, 4, None)
        .unwrap();
    assert!(
        !hf_after.is_empty()
            && hf_after
                .iter()
                .all(|h| h.span_id != x_sid && h.span_id != y_sid),
        "surviving filler vectors must remain searchable after reopen"
    );
}

#[test]
fn tra78_attach_remote_ivf_applies_persisted_exclusion_journal() {
    let tmp = TempDirGuard::new("tra78_remote_attach");
    let data_dir = tmp.0.join("db");
    let obj_dir = tmp.0.join("obj");
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let kr = KeyRing::new(1, [0x7Bu8; 32]);

    let x_tid = TraceId::new_random();
    let x_sid = SpanId::new_random();
    let y_tid = TraceId::new_random();
    let y_sid = SpanId::new_random();
    let x_vec = vec![1.0f32, 0.0, 0.0, 0.0];
    let y_vec = vec![0.0f32, 1.0, 0.0, 0.0];

    let mut cfg = DbConfig::new(&data_dir);
    cfg.key_ring = Some(kr.clone());
    let db = TrajectDb::open(cfg).unwrap();

    let mut spans = vec![
        mk_lww_span(x_tid, x_sid, "rx_v1", 1, None, 1_000),
        mk_lww_span(y_tid, y_sid, "ry_v1", 1, None, 2_000),
    ];
    let mut items = vec![
        IvfVectorItem {
            trace_id: x_tid,
            span_id: x_sid,
            vector: x_vec.clone(),
            tenant_id: String::new(),
        },
        IvfVectorItem {
            trace_id: y_tid,
            span_id: y_sid,
            vector: y_vec.clone(),
            tenant_id: String::new(),
        },
    ];
    for i in 0..8u64 {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        spans.push(mk_lww_span(tid, sid, &format!("rf_{i}"), 1, None, 3_000 + i));
        items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            vector: vec![0.0, 0.0, 1.0, (i + 1) as f32 * 0.1],
            tenant_id: String::new(),
        });
    }
    db.ingest_spans_lww(spans).unwrap();
    db.flush().unwrap();

    let ivf_cfg = IvfBuildConfig {
        dim: 4,
        nlist: 2,
        key_ring: Some(kr.clone()),
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();
    // Publish the pre-delete `.tivf` to remote object store before LWW delete/update!
    let remote_bytes = IvfVectorIndex::publish_file_to_object_store(
        &data_dir.join("indexes").join("vectors.tivf"),
        store.as_ref(),
        "remote/vectors.tivf",
    )
    .unwrap();

    // LWW-delete X and LWW-supersede Y -> encrypted `ivf_exclusions.bin` written on disk.
    db.ingest_spans_lww(vec![
        mk_lww_span(x_tid, x_sid, "rx_tomb", 2, Some(1), 5_000),
        mk_lww_span(y_tid, y_sid, "ry_v2", 2, None, 6_000),
    ])
    .unwrap();

    // Re-attach the stale pre-delete remote `.tivf`: MUST apply `ivf_exclusions.bin` so X & Y
    // are masked out immediately!
    db.attach_remote_ivf_vector_index("remote/vectors.tivf", remote_bytes, store)
        .unwrap();
    let (hx, _) = db.search_vector_ivf(&x_vec, 10, 2, None).unwrap();
    assert!(
        !hx.iter().any(|h| h.span_id == x_sid),
        "TRA-78: attach_remote_ivf_vector_index leaked LWW-deleted X!"
    );
    let (hy, _) = db.search_vector_ivf(&y_vec, 10, 2, None).unwrap();
    assert!(
        !hy.iter().any(|h| h.span_id == y_sid),
        "TRA-78: attach_remote_ivf_vector_index leaked LWW-superseded Y!"
    );
}

#[test]
fn tra78_lww_deleted_and_superseded_vectors_survive_restart_sync_and_async() {
    for &async_idx in &[false, true] {
        for &flush_first in &[true, false] {
            run_lww_ivf_restart_scenario(async_idx, flush_first, false);
        }
    }
    // Also verify KMS-encrypted `.tivf` path (flush + no-flush)
    run_lww_ivf_restart_scenario(false, true, true);
    run_lww_ivf_restart_scenario(true, false, true);
}

#[test]
fn tra78_version_lsn_aware_remark_and_remote_only_journal() {
    // Part A: Y v1 flushed, Y v2 ingested with new vector, `.tivf` rebuilt WITH Y's new vector
    // (clearing journal), then reopen BEFORE flush -> Y's NEW v2 vector MUST NOT be compacted out!
    {
        let dir = TempDirGuard::new("rebuild_v2_keep");
        let y_tid = TraceId::new_random();
        let y_sid = SpanId::new_random();
        let old_vec = vec![0.0, 1.0, 0.0, 0.0];
        let new_vec = vec![0.0, 0.0, 0.0, 1.0];
        let other_tid = TraceId::new_random();
        let other_sid = SpanId::new_random();
        let other_vec = vec![1.0, 0.0, 0.0, 0.0];

        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
            db.ingest_spans_lww(vec![
                mk_lww_span(y_tid, y_sid, "y_v1", 1, None, 1_000),
                mk_lww_span(other_tid, other_sid, "other_v1", 1, None, 1_100),
            ])
            .unwrap();
            db.flush().unwrap();

            // Ingest Y v2 (stays in WAL/memtable, NOT flushed yet!)
            db.ingest_spans_lww(vec![mk_lww_span(y_tid, y_sid, "y_v2", 2, None, 2_000)])
                .unwrap();

            // Rebuild `.tivf` with Y's NEW v2 vector!
            let items = vec![
                IvfVectorItem {
                    trace_id: y_tid,
                    span_id: y_sid,
                    tenant_id: String::new(),
                    vector: new_vec.clone(),
                },
                IvfVectorItem {
                    trace_id: other_tid,
                    span_id: other_sid,
                    tenant_id: String::new(),
                    vector: other_vec.clone(),
                },
            ];
            let cfg = IvfBuildConfig {
                dim: 4,
                nlist: 2,
                ..IvfBuildConfig::default()
            };
            db.build_ivf_vector_index(&items, &cfg).unwrap();
            assert_eq!(db.ivf_vector_summary().unwrap().unwrap().total_vectors, 2);
            let _ = old_vec;
        }

        // Reopen without flush: Y's new v2 vector MUST survive!
        let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert_eq!(
            db2.ivf_vector_summary().unwrap().unwrap().total_vectors,
            2,
            "TRA-78 regression: rebuilding .tivf with Y v2 before flush dropped Y on reopen!"
        );
        let (hits, _) = db2.search_vector_ivf(&new_vec, 10, 2, None).unwrap();
        assert!(
            hits.iter().any(|h| h.span_id == y_sid && h.distance < 0.05),
            "Y v2 new vector missing after reopen: {hits:?}"
        );
    }

    // Part B: No-flush crash where `ivf_exclusions.bin` was NOT written (simulated by removing
    // `ivf_exclusions.bin` before reopen): version/LSN-aware re-mark STILL excludes Y's old v1!
    {
        let dir = TempDirGuard::new("no_journal_remark");
        let y_tid = TraceId::new_random();
        let y_sid = SpanId::new_random();
        let old_vec = vec![0.0, 1.0, 0.0, 0.0];
        let other_tid = TraceId::new_random();
        let other_sid = SpanId::new_random();
        let other_vec = vec![1.0, 0.0, 0.0, 0.0];

        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
            db.ingest_spans_lww(vec![
                mk_lww_span(y_tid, y_sid, "y_v1", 1, None, 1_000),
                mk_lww_span(other_tid, other_sid, "other_v1", 1, None, 1_100),
            ])
            .unwrap();
            db.flush().unwrap();

            let items = vec![
                IvfVectorItem {
                    trace_id: y_tid,
                    span_id: y_sid,
                    tenant_id: String::new(),
                    vector: old_vec.clone(),
                },
                IvfVectorItem {
                    trace_id: other_tid,
                    span_id: other_sid,
                    tenant_id: String::new(),
                    vector: other_vec.clone(),
                },
            ];
            let cfg = IvfBuildConfig {
                dim: 4,
                nlist: 2,
                ..IvfBuildConfig::default()
            };
            db.build_ivf_vector_index(&items, &cfg).unwrap();

            // LWW-update Y to v2 (stays in WAL/memtable), then simulate crash BEFORE journal write!
            db.ingest_spans_lww(vec![mk_lww_span(y_tid, y_sid, "y_v2", 2, None, 2_000)])
                .unwrap();
            let _ = std::fs::remove_file(dir.0.join("ivf_exclusions.bin"));
        }

        let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let (hits, _) = db2.search_vector_ivf(&old_vec, 10, 2, None).unwrap();
        assert!(
            !hits.iter().any(|h| h.span_id == y_sid),
            "TRA-78: Y's old v1 vector resurrected when ivf_exclusions.bin was absent on reopen!"
        );
    }

    // Part C: Remote-only `.tivf` (NO local `vectors.tivf` on disk): LWW delete still writes
    // `ivf_exclusions.bin` so re-attaching after restart keeps X masked!
    {
        let dir = TempDirGuard::new("remote_only_journal");
        let build_dir = dir.0.join("build_src");
        let data_dir = dir.0.join("remote_db");
        let obj_dir = dir.0.join("obj");
        std::fs::create_dir_all(&build_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let store = std::sync::Arc::new(
            trajectdb::storage::object_store::LocalFsObjectStore::new(&obj_dir).unwrap(),
        );

        let x_tid = TraceId::new_random();
        let x_sid = SpanId::new_random();
        let k_tid = TraceId::new_random();
        let k_sid = SpanId::new_random();
        let x_vec = vec![1.0, 0.0, 0.0, 0.0];
        let k_vec = vec![0.0, 1.0, 0.0, 0.0];

        // Build remote `.tivf` in a separate scratch DB so `data_dir` has NO local `vectors.tivf`!
        let remote_bytes = {
            let src = TrajectDb::open(DbConfig::new(&build_dir)).unwrap();
            let items = vec![
                IvfVectorItem {
                    trace_id: x_tid,
                    span_id: x_sid,
                    tenant_id: String::new(),
                    vector: x_vec.clone(),
                },
                IvfVectorItem {
                    trace_id: k_tid,
                    span_id: k_sid,
                    tenant_id: String::new(),
                    vector: k_vec.clone(),
                },
            ];
            let cfg = IvfBuildConfig {
                dim: 4,
                nlist: 2,
                ..IvfBuildConfig::default()
            };
            src.build_ivf_vector_index(&items, &cfg).unwrap();
            IvfVectorIndex::publish_file_to_object_store(
                &build_dir.join("indexes").join("vectors.tivf"),
                store.as_ref(),
                "remote/only.tivf",
            )
            .unwrap()
        };

        {
            let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
            assert!(!data_dir.join("indexes").join("vectors.tivf").exists());
            db.ingest_spans_lww(vec![
                mk_lww_span(x_tid, x_sid, "x_v1", 1, None, 1_000),
                mk_lww_span(k_tid, k_sid, "k_v1", 1, None, 1_100),
            ])
            .unwrap();
            db.flush().unwrap();
            db.attach_remote_ivf_vector_index("remote/only.tivf", remote_bytes, store.clone())
                .unwrap();
            db.ingest_spans_lww(vec![mk_lww_span(x_tid, x_sid, "x_tomb", 2, Some(1), 2_000)])
                .unwrap();
            assert!(
                data_dir.join("ivf_exclusions.bin").exists(),
                "remote-only .tivf must still persist ivf_exclusions.bin on LWW delete"
            );
        }

        let db2 = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        db2.attach_remote_ivf_vector_index("remote/only.tivf", remote_bytes, store)
            .unwrap();
        let (hx, _) = db2.search_vector_ivf(&x_vec, 10, 2, None).unwrap();
        assert!(
            !hx.iter().any(|h| h.span_id == x_sid),
            "remote-only .tivf leaked LWW-deleted X after restart + re-attach!"
        );
    }
}

/// Part B above removes the journal after the LWW `.tdv` prune, so the reopen re-mark matches
/// Y v1 only through its deleted row. A crash after Phase 5a commits Y v2 to the WAL, and
/// before the journal and `.tdv` writes, leaves Y v1 live in its segment with nothing journaled.
/// Append ingest of Y v2 leaves the same on-disk state (v2 in the WAL, v1 live in the segment,
/// no journal), so only the re-mark's live-older-version check can drop Y's old vector.
#[test]
fn tra78_reopen_remark_excludes_live_older_version_without_journal_or_tdv() {
    let dir = TempDirGuard::new("remark_live_older");
    let y_tid = TraceId::new_random();
    let y_sid = SpanId::new_random();
    let old_vec = vec![0.0, 1.0, 0.0, 0.0];
    let other_tid = TraceId::new_random();
    let other_sid = SpanId::new_random();
    let other_vec = vec![1.0, 0.0, 0.0, 0.0];

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.ingest_spans_lww(vec![
            mk_lww_span(y_tid, y_sid, "y_v1", 1, None, 1_000),
            mk_lww_span(other_tid, other_sid, "other_v1", 1, None, 1_100),
        ])
        .unwrap();
        db.flush().unwrap();

        let items = vec![
            IvfVectorItem {
                trace_id: y_tid,
                span_id: y_sid,
                tenant_id: String::new(),
                vector: old_vec.clone(),
            },
            IvfVectorItem {
                trace_id: other_tid,
                span_id: other_sid,
                tenant_id: String::new(),
                vector: other_vec.clone(),
            },
        ];
        let cfg = IvfBuildConfig {
            dim: 4,
            nlist: 2,
            ..IvfBuildConfig::default()
        };
        db.build_ivf_vector_index(&items, &cfg).unwrap();

        // Y v2 through the append path: no LWW reconcile, no `.tdv` prune of Y v1, no journal.
        db.ingest_spans(vec![mk_lww_span(y_tid, y_sid, "y_v2", 2, None, 2_000)])
            .unwrap();
        assert!(
            !dir.0.join("ivf_exclusions.bin").exists(),
            "append ingest must not journal Y; the reopen re-mark is the only path under test"
        );
        // Drop without a flush, so Y v2 is replayed from the WAL on reopen.
    }

    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (hits, _) = db2.search_vector_ivf(&old_vec, 10, 2, None).unwrap();
    assert!(
        !hits.iter().any(|h| h.span_id == y_sid),
        "TRA-78: Y v1 is live in its segment and Y v2 was replayed, but Y's old vector resurrected: {hits:?}"
    );
    assert_eq!(
        db2.ivf_vector_summary().unwrap().unwrap().total_vectors,
        1,
        "only Y's superseded vector may be compacted out of .tivf"
    );
    let (ho, _) = db2.search_vector_ivf(&other_vec, 10, 2, None).unwrap();
    assert!(
        ho.iter().any(|h| h.span_id == other_sid),
        "the untouched vector must stay searchable after reopen: {ho:?}"
    );
}

/// Updating an explicit vector whose dimension differs from the default HNSW dimension must still
/// enter the IVF delta. The delta keeps the current vector in memory; after reopen the updated
/// span is absent from `.tivf` results until the next build, as documented.
#[test]
fn lww_replacement_vector_is_searchable_across_dimension_mismatch() {
    let tmp = TempDirGuard::new("ivf_delta_dimension_mismatch");
    let dir = tmp.0.clone();
    let target_tid = TraceId::new_random();
    let target_sid = SpanId::new_random();
    let old_vec = vec![1.0f32, 0.0, 0.0, 0.0];
    let new_vec = vec![0.0f32, 1.0, 0.0, 0.0];
    let make_span = |tid, sid, name, version, vector| {
        let mut span = mk_lww_span(tid, sid, name, version, None, version as u64 * 1_000);
        span.embedding = Some(vector);
        span
    };

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let mut spans = vec![make_span(
            target_tid,
            target_sid,
            "target_v1",
            1,
            old_vec.clone(),
        )];
        let mut items = vec![IvfVectorItem {
            trace_id: target_tid,
            span_id: target_sid,
            tenant_id: String::new(),
            vector: old_vec.clone(),
        }];
        for _ in 0..31u8 {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            let vector = old_vec.clone();
            spans.push(make_span(tid, sid, "filler", 1, vector.clone()));
            items.push(IvfVectorItem {
                trace_id: tid,
                span_id: sid,
                tenant_id: String::new(),
                vector,
            });
        }
        db.ingest_spans_lww(spans).unwrap();
        db.flush().unwrap();
        db.build_ivf_vector_index(
            &items,
            &IvfBuildConfig {
                dim: 4,
                nlist: 4,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        let (old_hits, _) = db.search_vector_ivf(&old_vec, 32, 4, None).unwrap();
        assert!(old_hits.iter().any(|hit| hit.span_id == target_sid));

        db.ingest_spans_lww(vec![make_span(
            target_tid,
            target_sid,
            "target_v2",
            2,
            new_vec.clone(),
        )])
        .unwrap();
        let (new_hits, _) = db.search_vector_ivf(&new_vec, 1, 4, None).unwrap();
        assert_eq!(new_hits.first().map(|hit| hit.span_id), Some(target_sid));
        // Every filler holds the old vector, so ask for all of them. The target may still appear
        // through its new, orthogonal vector, but never at the old vector's distance.
        let (old_hits, _) = db.search_vector_ivf(&old_vec, 64, 4, None).unwrap();
        assert!(
            old_hits.len() >= 31,
            "the fillers must still be found: {old_hits:?}"
        );
        assert!(
            !old_hits
                .iter()
                .any(|hit| hit.span_id == target_sid && hit.distance < 0.5),
            "the replaced vector must stay masked in process: {old_hits:?}"
        );

        db.flush().unwrap();
        let (new_hits, _) = db.search_vector_ivf(&new_vec, 1, 4, None).unwrap();
        assert_eq!(new_hits.first().map(|hit| hit.span_id), Some(target_sid));
    }

    // After a reopen, live updated spans whose IDs were excluded from `.tivf` are restored into
    // the IVF delta from local storage, so the new vector stays searchable while the replaced old
    // vector stays masked.
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let (new_hits, _) = db.search_vector_ivf(&new_vec, 1, 4, None).unwrap();
    assert_eq!(
        new_hits.first().map(|hit| hit.span_id),
        Some(target_sid),
        "the replacement vector must remain top-1 after reopen: {new_hits:?}"
    );
    assert!(
        new_hits[0].distance < 1e-5,
        "expected exact match on replacement vector after reopen, got {:?}",
        new_hits[0]
    );
    let (old_hits, _) = db.search_vector_ivf(&old_vec, 64, 4, None).unwrap();
    assert!(
        old_hits.len() >= 31,
        "the fillers must still be found after reopen: {old_hits:?}"
    );
    assert!(
        !old_hits
            .iter()
            .any(|hit| hit.span_id == target_sid && hit.distance < 0.5),
        "the replaced old vector must stay masked after reopen: {old_hits:?}"
    );
}

/// A database opened with only a vault-only `KeyRing` (named column keys, no whole-DB master
/// key) has no plaintext fallback for spans. The database still opens, but the WAL refuses to
/// seal records without a master key, so span ingest fails closed with an error that names the
/// vault-only ring, and nothing is written in plaintext, the WAL and the IVF exclusion journal
/// included. The writer reports the refusal from the time it opens.
#[test]
fn tra78_vault_only_key_ring_span_ingest_fails_closed() {
    let tmp = TempDirGuard::new("tra78_vault_only");
    let dir = tmp.0.clone();
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(KeyRing::new_named_vault_only());
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(
        db.main_wal_writes_disabled_reason(),
        Some(trajectdb::storage::wal::VAULT_ONLY_WAL_REFUSAL),
        "the refusal must be reported when the database opens, before any write"
    );
    let wal_bytes = |dir: &std::path::Path| -> u64 {
        fs::read_dir(dir.join("wal"))
            .map(|entries| {
                entries
                    .flatten()
                    .filter_map(|e| e.metadata().ok())
                    .map(|m| m.len())
                    .sum()
            })
            .unwrap_or(0)
    };
    let wal_before = wal_bytes(&dir);

    let err = db
        .ingest_spans_lww(vec![mk_lww_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "vx_v1",
            1,
            None,
            1_000,
        )])
        .expect_err("span ingest under a vault-only database key ring must fail closed");
    assert!(
        matches!(err, trajectdb::DbError::PermissionDenied(_))
            && err.to_string().contains("vault-only")
            && err.to_string().contains("no master key"),
        "the refusal must name the vault-only key ring: {err}"
    );
    assert_eq!(wal_bytes(&dir), wal_before, "a refused ingest must not write the WAL");
    assert!(
        !dir.join("ivf_exclusions.bin").exists(),
        "no exclusion journal may be written when the ingest was refused"
    );

    // A plain append is refused the same way, with the named error and not a storage error
    // from the group commit.
    let err = db
        .ingest_spans(vec![mk_lww_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "vx_append",
            0,
            None,
            1_500,
        )])
        .expect_err("an append under a vault-only database key ring must fail closed");
    assert!(
        matches!(err, trajectdb::DbError::PermissionDenied(ref m)
            if m == trajectdb::storage::wal::VAULT_ONLY_WAL_REFUSAL),
        "an append must get the vault-only refusal: {err}"
    );
    assert_eq!(wal_bytes(&dir), wal_before, "a refused append must not write the WAL");
    // An empty batch writes nothing and is not refused.
    assert_eq!(db.ingest_spans(Vec::new()).unwrap().len(), 0);
}

/// The vault-only refusal is read from the ring at each write, not fixed when the database
/// opens: once a TDE upgrade restores a master key into the shared ring, span ingest works and
/// the refusal is no longer reported.
#[test]
fn vault_only_key_ring_accepts_span_ingest_after_tde_upgrade() {
    let tmp = TempDirGuard::new("vault_only_upgrade");
    let dir = tmp.0.clone();
    let vault = KeyRing::new_named_vault_only();
    vault
        .register_named_key("column_key", [0x31; 32])
        .expect("register a named key");
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(vault);
    let db = TrajectDb::open(cfg).unwrap();
    let span = || {
        mk_lww_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "vx_upgrade",
            1,
            None,
            1_000,
        )
    };
    assert!(db.ingest_spans_lww(vec![span()]).is_err());
    assert!(db.main_wal_writes_disabled_reason().is_some());

    db.rotate_encryption_key(1, [0x42; 32])
        .expect("upgrade the vault-only ring to whole-database TDE");
    assert_eq!(db.main_wal_writes_disabled_reason(), None);
    db.ingest_spans_lww(vec![span()])
        .expect("span ingest must work once the ring has a master key");
}

/// A locked master key ring is not vault-only: its writes still fail as before, and the
/// vault-only refusal is neither returned nor reported.
#[test]
fn locked_master_key_ring_is_not_reported_as_vault_only() {
    let tmp = TempDirGuard::new("locked_master_not_vault_only");
    let dir = tmp.0.clone();
    let ring = KeyRing::new(1, [0x53; 32]);
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(ring.clone());
    let db = TrajectDb::open(cfg).unwrap();
    ring.lock_and_zeroize().expect("lock the master key");
    assert_eq!(db.main_wal_writes_disabled_reason(), None);
    let err = db
        .ingest_spans_lww(vec![mk_lww_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "vx_locked",
            1,
            None,
            1_000,
        )])
        .expect_err("span ingest under a locked master key must fail closed");
    assert!(
        !err.to_string().contains("vault-only"),
        "a locked master key is not a vault-only ring: {err}"
    );
}

/// Attaching a remote `.tivf` persists a descriptor that keeps exclusion journaling on until the
/// index is attached again. LWW updates and deletes made after a restart, before the index is
/// attached again, are journaled and masked once it is. If the process stopped after such an
/// update reached the WAL but before its journal write, the reopen journals it from the WAL
/// replay. A local build that replaces the remote index removes the descriptor.
#[test]
fn remote_ivf_exclusions_are_journaled_until_it_is_attached_again() {
    let dir = TempDirGuard::new("remote_ivf_descriptor");
    let build_dir = dir.0.join("build_src");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&build_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let descriptor = data_dir.join("indexes").join("remote_tivf.json");
    let journal = data_dir.join("ivf_exclusions.bin");

    let (x_tid, x_sid) = (TraceId::new_random(), SpanId::new_random());
    let (y_tid, y_sid) = (TraceId::new_random(), SpanId::new_random());
    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    let x_vec = vec![1.0, 0.0, 0.0, 0.0];
    let y_vec = vec![0.0, 0.0, 1.0, 0.0];
    let k_vec = vec![0.0, 1.0, 0.0, 0.0];
    let items = vec![
        IvfVectorItem {
            trace_id: x_tid,
            span_id: x_sid,
            tenant_id: String::new(),
            vector: x_vec.clone(),
        },
        IvfVectorItem {
            trace_id: y_tid,
            span_id: y_sid,
            tenant_id: String::new(),
            vector: y_vec.clone(),
        },
        IvfVectorItem {
            trace_id: k_tid,
            span_id: k_sid,
            tenant_id: String::new(),
            vector: k_vec.clone(),
        },
    ];
    let cfg = IvfBuildConfig {
        dim: 4,
        nlist: 2,
        ..IvfBuildConfig::default()
    };
    // Build the remote `.tivf` in a separate database, so `data_dir` has no local file.
    let remote_bytes = {
        let src = TrajectDb::open(DbConfig::new(&build_dir)).unwrap();
        src.build_ivf_vector_index(&items, &cfg).unwrap();
        IvfVectorIndex::publish_file_to_object_store(
            &build_dir.join("indexes").join("vectors.tivf"),
            store.as_ref(),
            "remote/desc.tivf",
        )
        .unwrap()
    };

    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        db.ingest_spans_lww(vec![
            mk_lww_span(x_tid, x_sid, "x_v1", 1, None, 1_000),
            mk_lww_span(y_tid, y_sid, "y_v1", 1, None, 1_100),
            mk_lww_span(k_tid, k_sid, "k_v1", 1, None, 1_200),
        ])
        .unwrap();
        db.flush().unwrap();
        db.attach_remote_ivf_vector_index("remote/desc.tivf", remote_bytes, store.clone())
            .unwrap();
        assert!(descriptor.exists(), "attaching a remote .tivf must persist its descriptor");
        assert!(!data_dir.join("indexes").join("vectors.tivf").exists());
    }

    // Restart without attaching the index again: the delete and the update are still journaled.
    let journal_before_update = {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        db.ingest_spans_lww(vec![mk_lww_span(x_tid, x_sid, "x_tomb", 2, Some(1), 2_100)])
            .unwrap();
        let before_update = fs::read(&journal).unwrap_or_default();
        assert!(
            plaintext_journal_holds(&before_update, x_tid, x_sid),
            "an LWW delete made while the remote index is detached must be journaled"
        );
        db.ingest_spans_lww(vec![mk_lww_span(y_tid, y_sid, "y_v2", 2, None, 2_000)])
            .unwrap();
        assert!(
            plaintext_journal_holds(&fs::read(&journal).unwrap_or_default(), y_tid, y_sid),
            "an LWW update made while the remote index is detached must be journaled"
        );
        // Drop without a flush, so Y v2 is replayed from the WAL on the next open.
        before_update
    };

    // Simulate a stop after Y v2's WAL commit and before its journal write: put back the journal
    // as it was before the update. Only the journal is rolled back; Y v1's `.tdv` mask from the
    // completed update stays, so the reopen matches Y through its deleted row (a real stop would
    // leave Y v1 live and unmasked: the lower-version case, covered for a local `.tivf` by
    // `tra78_reopen_remark_excludes_live_older_version_without_journal_or_tdv`). X's delete wrote
    // no WAL record (X v1 is in a flushed segment and there is no span view, rollup or pending
    // cold segment to replay the tombstone for), and it journals before it masks the row, so no
    // stop leaves X's row masked without X journaled.
    assert!(
        !plaintext_journal_holds(&journal_before_update, y_tid, y_sid),
        "the journal put back must not hold Y's update yet"
    );
    fs::write(&journal, journal_before_update).unwrap();
    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        let reopened = fs::read(journal.as_path()).unwrap_or_default();
        assert!(
            plaintext_journal_holds(&reopened, y_tid, y_sid),
            "the reopen must journal the superseded vectors it replays from the WAL"
        );
        db.attach_remote_ivf_vector_index("remote/desc.tivf", remote_bytes, store.clone())
            .unwrap();
        let (hy, _) = db.search_vector_ivf(&y_vec, 10, 2, None).unwrap();
        assert!(
            !hy.iter().any(|h| h.span_id == y_sid),
            "Y's superseded vector must stay masked after the index is attached again: {hy:?}"
        );
        let (hx, _) = db.search_vector_ivf(&x_vec, 10, 2, None).unwrap();
        assert!(
            !hx.iter().any(|h| h.span_id == x_sid),
            "X's deleted vector must stay masked after the index is attached again: {hx:?}"
        );
        let (hk, _) = db.search_vector_ivf(&k_vec, 10, 2, None).unwrap();
        assert!(
            hk.iter().any(|h| h.span_id == k_sid),
            "an untouched vector must stay searchable: {hk:?}"
        );

        db.build_ivf_vector_index(&items, &cfg).unwrap();
        assert!(
            !descriptor.exists(),
            "a local build that replaces the remote index must remove its descriptor"
        );
    }
}

/// Whether a plaintext `ivf_exclusions.bin` (no key ring configured) lists `(tid, sid)`. Each id
/// is stored as the 16 trace id bytes followed by the 8 span id bytes.
fn plaintext_journal_holds(journal: &[u8], tid: TraceId, sid: SpanId) -> bool {
    let mut id = [0u8; 24];
    id[..16].copy_from_slice(&tid.0);
    id[16..].copy_from_slice(&sid.0);
    journal.windows(24).any(|w| w == id)
}

/// Build a plaintext 4-dimensional `.tivf` in its own database under `build_dir` and publish it
/// to `store` under `key`. Returns its size in bytes.
fn publish_plain_remote_tivf(
    build_dir: &std::path::Path,
    store: &LocalFsObjectStore,
    key: &str,
) -> u64 {
    let items: Vec<IvfVectorItem> = [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0]]
        .iter()
        .map(|v| IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: String::new(),
            vector: v.to_vec(),
        })
        .collect();
    let cfg = IvfBuildConfig {
        dim: 4,
        nlist: 2,
        ..IvfBuildConfig::default()
    };
    let src = TrajectDb::open(DbConfig::new(build_dir)).unwrap();
    src.build_ivf_vector_index(&items, &cfg).unwrap();
    IvfVectorIndex::publish_file_to_object_store(
        &build_dir.join("indexes").join("vectors.tivf"),
        store,
        key,
    )
    .unwrap()
}

/// While a configured master key is locked, attaching a remote `.tivf` refuses to write its
/// descriptor rather than writing it in plaintext, and the index is not attached.
#[test]
fn remote_ivf_descriptor_is_refused_while_the_master_key_is_locked() {
    let dir = TempDirGuard::new("remote_ivf_locked_master");
    let build_dir = dir.0.join("build_src");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&build_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let remote_bytes = publish_plain_remote_tivf(&build_dir, &store, "remote/locked.tivf");

    let ring = KeyRing::new(1, [0x61; 32]);
    let mut cfg = DbConfig::new(&data_dir);
    cfg.key_ring = Some(ring.clone());
    let db = TrajectDb::open(cfg).unwrap();
    ring.lock_and_zeroize().expect("lock the master key");
    let err = db
        .attach_remote_ivf_vector_index("remote/locked.tivf", remote_bytes, store.clone())
        .expect_err("attaching must fail while the master key is locked");
    assert!(
        matches!(err, trajectdb::DbError::PermissionDenied(_)),
        "a locked master key must refuse the descriptor write: {err}"
    );
    assert!(
        !data_dir.join("indexes").join("remote_tivf.json").exists(),
        "no descriptor may be written while the master key is locked"
    );
    assert!(
        db.ivf_vector_summary().unwrap().is_none(),
        "the remote index must not be attached when its descriptor was refused"
    );
}

/// Forgetting a remote `.tivf` detaches it and removes its descriptor and the exclusion journal,
/// so later updates no longer journal. Without a descriptor it changes nothing.
#[test]
fn forgetting_a_remote_ivf_stops_exclusion_journaling() {
    let dir = TempDirGuard::new("remote_ivf_forget");
    let build_dir = dir.0.join("build_src");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&build_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let remote_bytes = publish_plain_remote_tivf(&build_dir, &store, "remote/forget.tivf");
    let descriptor = data_dir.join("indexes").join("remote_tivf.json");
    let journal = data_dir.join("ivf_exclusions.bin");

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    assert!(
        !db.forget_remote_ivf_vector_index().unwrap(),
        "with no descriptor there is nothing to forget"
    );
    let (y_tid, y_sid) = (TraceId::new_random(), SpanId::new_random());
    db.ingest_spans_lww(vec![mk_lww_span(y_tid, y_sid, "y_v1", 1, None, 1_000)])
        .unwrap();
    db.attach_remote_ivf_vector_index("remote/forget.tivf", remote_bytes, store.clone())
        .unwrap();
    assert!(descriptor.exists());
    db.ingest_spans_lww(vec![mk_lww_span(y_tid, y_sid, "y_v2", 2, None, 2_000)])
        .unwrap();
    assert!(journal.exists(), "an update journals while the descriptor exists");
    db.attach_remote_ivf_vector_index("remote/forget.tivf", remote_bytes, store.clone())
        .unwrap();
    assert!(db.ivf_vector_summary().unwrap().is_some_and(|s| s.is_remote));

    assert!(db.forget_remote_ivf_vector_index().unwrap());
    assert!(!descriptor.exists(), "forgetting removes the descriptor");
    assert!(!journal.exists(), "forgetting removes the exclusion journal");
    assert!(
        db.ivf_vector_summary().unwrap().is_none(),
        "forgetting detaches the remote index"
    );
    db.ingest_spans_lww(vec![mk_lww_span(y_tid, y_sid, "y_v3", 3, None, 3_000)])
        .unwrap();
    assert!(!journal.exists(), "after forgetting, an update no longer journals");
    assert!(!db.forget_remote_ivf_vector_index().unwrap());
}
