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

/// A database opened with only a vault-only `KeyRing` (named column keys, no whole-DB master
/// key) has no plaintext fallback for spans. The WAL and `.tseg` writers seal under the
/// configured ring, so span ingest fails closed with "active KMS key missing or locked", and
/// nothing is written in plaintext, the IVF exclusion journal included. Whether a vault-only
/// database ring should store spans in plaintext instead is an open owner decision on TRA-78
/// (it must not fail open when a KMS rotation later gives the shared ring a master key), so
/// this test pins the fail-closed behaviour until then.
#[test]
fn tra78_vault_only_key_ring_span_ingest_fails_closed() {
    let tmp = TempDirGuard::new("tra78_vault_only");
    let dir = tmp.0.clone();
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(KeyRing::new_named_vault_only());
    let db = TrajectDb::open(cfg).unwrap();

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
        err.to_string().contains("active KMS key missing or locked"),
        "unexpected error under a vault-only key ring: {err}"
    );
    assert!(
        !dir.join("ivf_exclusions.bin").exists(),
        "no exclusion journal may be written when the ingest was refused"
    );
}
