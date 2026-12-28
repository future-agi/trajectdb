//! Standalone regression suite (public APIs that predate the fix):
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
        "tdb_a{}_f{}_k{}",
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
                "ivf_exclusions.bin is NOT AEAD-encrypted under active master KeyRing!"
            );
            assert!(
                !jbytes.windows(6).any(|w| w == b"TIVE01"),
                "plaintext TIVE01 magic leaked in KMS ivf_exclusions.bin!"
            );
            assert!(
                !jbytes.windows(16).any(|w| w == x_tid.0 || w == y_tid.0),
                "raw X/Y trace_id leaked in KMS ivf_exclusions.bin!"
            );
            assert!(
                !jbytes.windows(8).any(|w| w == x_sid.0 || w == y_sid.0),
                "raw X/Y span_id leaked in KMS ivf_exclusions.bin!"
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
fn attach_remote_ivf_applies_persisted_exclusion_journal() {
    let tmp = TempDirGuard::new("tdb_remote_attach");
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
        "attach_remote_ivf_vector_index leaked LWW-deleted X!"
    );
    let (hy, _) = db.search_vector_ivf(&y_vec, 10, 2, None).unwrap();
    assert!(
        !hy.iter().any(|h| h.span_id == y_sid),
        "attach_remote_ivf_vector_index leaked LWW-superseded Y!"
    );
}

#[test]
fn lww_deleted_and_superseded_vectors_survive_restart_sync_and_async() {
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
fn version_lsn_aware_remark_and_remote_only_journal() {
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
            "regression: rebuilding .tivf with Y v2 before flush dropped Y on reopen!"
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
            "Y's old v1 vector resurrected when ivf_exclusions.bin was absent on reopen!"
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
fn reopen_remark_excludes_live_older_version_without_journal_or_tdv() {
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
        "Y v1 is live in its segment and Y v2 was replayed, but Y's old vector resurrected: {hits:?}"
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
/// enter the IVF delta. The delta keeps the current vector in memory and persists it alongside
/// `.tivf`, so after reopen the updated span remains searchable by its replacement vector while
/// its superseded vector stays masked.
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

    // After a reopen, the persisted updated-span delta and per-dimension HNSW partition (and
    // local-storage delta restoration) keep the updated span searchable at its new vector while
    // the replaced old vector stays masked.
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
fn vault_only_key_ring_span_ingest_fails_closed() {
    let tmp = TempDirGuard::new("tdb_vault_only");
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
    // `reopen_remark_excludes_live_older_version_without_journal_or_tdv`). X's delete wrote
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

fn mk_plain_emb_span(tid: TraceId, sid: SpanId, name: &str, emb: Vec<f32>) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.to_string(),
        kind: trajectdb::model::span::SpanKind::Llm,
        embedding: Some(emb),
        start_ns: 1_000,
        end_ns: 2_000,
        ..Span::default()
    }
}

fn mk_lww_emb_span(
    tid: TraceId,
    sid: SpanId,
    name: &str,
    version: i64,
    emb: Option<Vec<f32>>,
    start_ns: u64,
) -> Span {
    let mut sp = mk_lww_span(tid, sid, name, version, None, start_ns);
    sp.embedding = emb;
    sp
}

#[test]
fn explicit_non_default_dim_hnsw_mixed_and_cross_width_updates() {
    let dir = TempDirGuard::new("explicit_dim_hnsw_partitions");
    let (t1, s1) = (TraceId::new_random(), SpanId::new_random());
    let (t2, s2) = (TraceId::new_random(), SpanId::new_random());
    let (t3, s3) = (TraceId::new_random(), SpanId::new_random());
    let (t128, s128) = (TraceId::new_random(), SpanId::new_random());
    let mut e128 = vec![0.0f32; 128];
    e128[0] = 1.0;

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.ingest_spans(vec![
            mk_plain_emb_span(t1, s1, "vector-3d-1", vec![1.0, 0.0, 0.0]),
            mk_plain_emb_span(t2, s2, "vector-3d-2", vec![0.0, 1.0, 0.0]),
            mk_plain_emb_span(t3, s3, "vector-3d-3", vec![0.0, 0.0, 1.0]),
            mk_plain_emb_span(t128, s128, "vector-128d", e128.clone()),
        ])
        .unwrap();

        // Both SQL and default HNSW vector search find exact 3D and 128D embeddings.
        let sql_res = db
            .query("SELECT span_id, COSINE_DISTANCE(embedding, [1,0,0]) AS d FROM spans WHERE name = 'vector-3d-1' ORDER BY d ASC LIMIT 1")
            .unwrap();
        assert_eq!(sql_res.rows.len(), 1);
        let outcome = db
            .search_vector_index(&[1.0, 0.0, 0.0], 3, 4, None, false)
            .unwrap()
            .expect("HNSW fallback answer");
        assert_eq!(outcome.index.as_str(), "hnsw");
        assert!(!outcome.hits.is_empty());
        assert_eq!(outcome.hits[0].span_id, s1);
        assert!(outcome.hits[0].distance.abs() < 1e-5);

        let out128 = db
            .search_vector_index(&e128, 3, 4, None, false)
            .unwrap()
            .expect("128D HNSW answer");
        assert_eq!(out128.hits[0].span_id, s128);
        assert!(out128.hits[0].distance.abs() < 1e-5);
        assert!(db.stats().unwrap().vector_nodes >= 4);

        // Same-identity cross-width update: 3D -> 4D -> flush -> verify 3D evicted, 4D searchable.
        db.ingest_spans_lww(vec![mk_lww_emb_span(
            t1,
            s1,
            "vector-4d-v2",
            2,
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            2_000,
        )])
        .unwrap();
        let h3 = db
            .search_vector_index(&[1.0, 0.0, 0.0], 3, 4, None, false)
            .unwrap()
            .unwrap();
        assert!(
            !h3.hits.iter().any(|h| h.span_id == s1),
            "old 3D entry must be evicted"
        );
        let h4 = db
            .search_vector_index(&[0.0, 1.0, 0.0, 0.0], 3, 4, None, false)
            .unwrap()
            .unwrap();
        assert_eq!(h4.hits[0].span_id, s1);
        assert!(h4.hits[0].distance.abs() < 1e-5);
        db.flush().unwrap();
    }

    // Reopen: 4D partition survived flush+reopen; update back 4D -> 3D, tombstone s2, flush+reopen.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let h4 = db
            .search_vector_index(&[0.0, 1.0, 0.0, 0.0], 3, 4, None, false)
            .unwrap()
            .unwrap();
        assert_eq!(h4.hits[0].span_id, s1);
        db.ingest_spans_lww(vec![
            mk_lww_emb_span(t1, s1, "vector-3d-v3", 3, Some(vec![1.0, 0.0, 0.0]), 3_000),
            mk_lww_span(t2, s2, "s2_tomb", 5, Some(1), 4_000),
        ])
        .unwrap();
        db.flush().unwrap();
    }

    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let h4 = db2
        .search_vector_index(&[0.0, 1.0, 0.0, 0.0], 3, 4, None, false)
        .unwrap()
        .unwrap();
    assert!(
        h4.hits.is_empty(),
        "4D partition should be empty after s1 moved back to 3D"
    );
    let h3 = db2
        .search_vector_index(&[1.0, 0.0, 0.0], 5, 4, None, false)
        .unwrap()
        .unwrap();
    assert_eq!(h3.hits[0].span_id, s1);
    assert!(
        !h3.hits.iter().any(|h| h.span_id == s2),
        "tombstoned span must not resurface after restart"
    );
    assert!(
        db2.search_vector_raw(&[1.0, 0.0, 0.0], 5)
            .unwrap()
            .iter()
            .all(|h| h.span_id != s2),
        "tombstoned span must stay absent from raw HNSW after restart"
    );
}

#[test]
fn replicated_wal_and_pitr_unified_vector_updates_same_and_cross_width() {
    let dir = TempDirGuard::new("replicated_unified_vectors");
    let leader_dir = dir.0.join("leader");
    let follower_dir = dir.0.join("follower");
    let pitr_dir = dir.0.join("pitr");
    fs::create_dir_all(&leader_dir).unwrap();
    fs::create_dir_all(&follower_dir).unwrap();

    let (t1, s1) = (TraceId::new_random(), SpanId::new_random());
    let (t2, s2) = (TraceId::new_random(), SpanId::new_random());
    let (t3, s3) = (TraceId::new_random(), SpanId::new_random());

    let leader = TrajectDb::open(DbConfig::new(&leader_dir)).unwrap();
    leader
        .ingest_spans_lww(vec![
            mk_lww_emb_span(t1, s1, "s1_v1", 1, Some(vec![1.0, 0.0, 0.0]), 1_000),
            mk_lww_emb_span(t2, s2, "s2_v1", 1, Some(vec![0.0, 1.0, 0.0]), 1_000),
            mk_lww_emb_span(t3, s3, "s3_v1", 1, Some(vec![0.0, 0.0, 1.0]), 1_000),
        ])
        .unwrap();
    // Same-width v1 -> v2 on s1, cross-width 3D -> 4D on s2, tombstone on s3.
    leader
        .ingest_spans_lww(vec![
            mk_lww_emb_span(t1, s1, "s1_v2", 2, Some(vec![0.0, 1.0, 0.0]), 2_000),
            mk_lww_emb_span(t2, s2, "s2_v2", 2, Some(vec![0.0, 0.0, 1.0, 0.0]), 2_000),
            mk_lww_span(t3, s3, "s3_tomb", 2, Some(1), 2_000),
        ])
        .unwrap();

    let wal = leader.wal_entries_since(0, 100_000).unwrap();
    let follower = TrajectDb::open(DbConfig::new(&follower_dir)).unwrap();
    follower.apply_replicated_wal_entries(wal).unwrap();

    // Follower reflects same-width v2, cross-width 4D, and tombstone.
    let f3_old = follower
        .search_vector_index(&[1.0, 0.0, 0.0], 5, 4, None, false)
        .unwrap()
        .unwrap();
    assert!(
        !f3_old.hits.iter().any(|h| h.span_id == s1 && h.distance < 0.1),
        "follower must evict stale same-width v1 embedding"
    );
    let f3_new = follower
        .search_vector_index(&[0.0, 1.0, 0.0], 5, 4, None, false)
        .unwrap()
        .unwrap();
    assert_eq!(f3_new.hits[0].span_id, s1);
    assert!(f3_new.hits[0].distance < 1e-5);
    assert!(!f3_new.hits.iter().any(|h| h.span_id == s2 || h.span_id == s3));
    assert!(
        follower
            .search_vector_raw(&[0.0, 1.0, 0.0], 5)
            .unwrap()
            .iter()
            .all(|h| h.span_id != s2 && h.span_id != s3)
    );
    let f4 = follower
        .search_vector_index(&[0.0, 0.0, 1.0, 0.0], 5, 4, None, false)
        .unwrap()
        .unwrap();
    assert_eq!(f4.hits[0].span_id, s2);
    assert!(f4.hits[0].distance < 1e-5);

    // PITR restore matches follower.
    let target_lsn = leader.stats().unwrap().last_lsn;
    leader.flush().unwrap();
    drop(leader);
    TrajectDb::restore_point_in_time_with_keyring(&leader_dir, &pitr_dir, target_lsn, None).unwrap();
    let restored = TrajectDb::open(DbConfig::new(&pitr_dir)).unwrap();
    let r3 = restored
        .search_vector_index(&[0.0, 1.0, 0.0], 5, 4, None, false)
        .unwrap()
        .unwrap();
    assert_eq!(r3.hits[0].span_id, s1);
    assert!(!r3.hits.iter().any(|h| h.span_id == s3));
    assert!(
        restored
            .search_vector_raw(&[0.0, 1.0, 0.0], 5)
            .unwrap()
            .iter()
            .all(|h| h.span_id != s3)
    );
    let r4 = restored
        .search_vector_index(&[0.0, 0.0, 1.0, 0.0], 5, 4, None, false)
        .unwrap()
        .unwrap();
    assert_eq!(r4.hits[0].span_id, s2);
}

#[test]
fn plain_cross_width_replacement_masks_attached_ivf_and_forgets_delta() {
    let dir = TempDirGuard::new("plain_cross_width_ivf");
    let (t1, s1) = (TraceId::new_random(), SpanId::new_random());
    let (t2, s2) = (TraceId::new_random(), SpanId::new_random());
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.ingest_spans(vec![
        mk_plain_emb_span(t1, s1, "v4_1", vec![1.0, 0.0, 0.0, 0.0]),
        mk_plain_emb_span(t2, s2, "v4_2", vec![0.0, 1.0, 0.0, 0.0]),
    ])
    .unwrap();

    db.build_ivf_vector_index(
        &[
            IvfVectorItem {
                trace_id: t1,
                span_id: s1,
                tenant_id: String::new(),
                vector: vec![1.0, 0.0, 0.0, 0.0],
            },
            IvfVectorItem {
                trace_id: t2,
                span_id: s2,
                tenant_id: String::new(),
                vector: vec![0.0, 1.0, 0.0, 0.0],
            },
        ],
        &IvfBuildConfig {
            dim: 4,
            nlist: 1,
            metric: trajectdb::storage::vector::DistanceMetric::Cosine,
            ..Default::default()
        },
    )
    .unwrap();

    // Plain (non-LWW) cross-width replacement of s1 from 4D to 8D.
    db.ingest_spans(vec![mk_plain_emb_span(
        t1,
        s1,
        "v8_1",
        vec![0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    )])
    .unwrap();

    let (hits4, _) = db.search_vector_ivf(&[1.0, 0.0, 0.0, 0.0], 5, 4, None).unwrap();
    assert!(
        !hits4.iter().any(|h| h.span_id == s1),
        "replaced 4D vector must be masked in IVF"
    );
    let out8 = db
        .search_vector_index(&[0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0], 5, 4, None, false)
        .unwrap()
        .unwrap();
    assert_eq!(out8.index.as_str(), "hnsw");
    assert_eq!(out8.hits[0].span_id, s1);

    // Unindexed mismatched dimension (5D) still rejects with InvalidArgument (HTTP 400).
    let err = db
        .search_vector_index(&[1.0, 0.0, 0.0, 0.0, 0.0], 5, 4, None, false)
        .expect_err("unindexed dim mismatch with IVF must return InvalidArgument");
    assert!(matches!(err, trajectdb::DbError::InvalidArgument(_)));
}

#[test]
fn ivf_delta_survives_restart_local_compaction_and_remote_reattach_with_trace_reuse() {
    let dir = TempDirGuard::new("ivf_delta_restart_remote_reattach");
    let build_dir = dir.0.join("build_src");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&build_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

    let (t_upd, s_upd) = (TraceId::new_random(), SpanId::new_random());
    let (t_del, s_del) = (TraceId::new_random(), SpanId::new_random());
    let (t_purge, s_old) = (TraceId::new_random(), SpanId::new_random());
    let s_reused = SpanId::new_random();

    // Build a remote 4D `.tivf` (mismatched with default 128D HNSW) containing all three traces.
    let remote_bytes = {
        let src = TrajectDb::open(DbConfig::new(&build_dir)).unwrap();
        src.build_ivf_vector_index(
            &[
                IvfVectorItem {
                    trace_id: t_upd,
                    span_id: s_upd,
                    tenant_id: String::new(),
                    vector: vec![1.0, 0.0, 0.0, 0.0],
                },
                IvfVectorItem {
                    trace_id: t_del,
                    span_id: s_del,
                    tenant_id: String::new(),
                    vector: vec![0.0, 1.0, 0.0, 0.0],
                },
                IvfVectorItem {
                    trace_id: t_purge,
                    span_id: s_old,
                    tenant_id: String::new(),
                    vector: vec![0.0, 0.0, 1.0, 0.0],
                },
            ],
            &IvfBuildConfig {
                dim: 4,
                nlist: 1,
                metric: trajectdb::storage::vector::DistanceMetric::Cosine,
                ..Default::default()
            },
        )
        .unwrap();
        IvfVectorIndex::publish_file_to_object_store(
            &build_dir.join("indexes").join("vectors.tivf"),
            store.as_ref(),
            "remote/reattach4d.tivf",
        )
        .unwrap()
    };

    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        db.ingest_spans_lww(vec![
            mk_lww_emb_span(t_upd, s_upd, "upd_v1", 1, Some(vec![1.0, 0.0, 0.0, 0.0]), 1_000),
            mk_lww_emb_span(t_del, s_del, "del_v1", 1, Some(vec![0.0, 1.0, 0.0, 0.0]), 1_000),
            mk_lww_emb_span(t_purge, s_old, "purge_old", 1, Some(vec![0.0, 0.0, 1.0, 0.0]), 1_000),
        ])
        .unwrap();
        db.attach_remote_ivf_vector_index("remote/reattach4d.tivf", remote_bytes, store.clone())
            .unwrap();

        // Update t_upd to a new 4D vector, erase t_del, purge t_purge, then reuse t_purge with s_reused!
        db.ingest_spans_lww(vec![
            mk_lww_emb_span(t_upd, s_upd, "upd_v2", 2, Some(vec![0.0, 0.0, 0.0, 1.0]), 2_000),
            mk_lww_span(t_del, s_del, "del_tomb", 2, Some(1), 2_000),
        ])
        .unwrap();
        db.purge_trace(&t_purge).unwrap();
        db.ingest_spans_lww(vec![mk_lww_emb_span(
            t_purge,
            s_reused,
            "purge_reused",
            3,
            Some(vec![0.0, 0.0, 1.0, 0.0]),
            3_000,
        )])
        .unwrap();
        db.flush().unwrap();
    }

    // Restart with no local vectors.tivf and reattach the remote index.
    let db2 = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    assert!(!data_dir.join("indexes").join("vectors.tivf").exists());
    db2.attach_remote_ivf_vector_index("remote/reattach4d.tivf", remote_bytes, store.clone())
        .unwrap();

    let (h_upd, _) = db2.search_vector_ivf(&[0.0, 0.0, 0.0, 1.0], 5, 4, None).unwrap();
    assert_eq!(
        h_upd.first().map(|h| h.span_id),
        Some(s_upd),
        "updated 4D vector must survive restart + remote reattach"
    );
    assert!(h_upd[0].distance < 1e-5);

    let (h_old_upd, _) = db2.search_vector_ivf(&[1.0, 0.0, 0.0, 0.0], 5, 4, None).unwrap();
    assert!(!h_old_upd.iter().any(|h| h.span_id == s_upd && h.distance < 0.1));

    let (h_del, _) = db2.search_vector_ivf(&[0.0, 1.0, 0.0, 0.0], 5, 4, None).unwrap();
    assert!(
        !h_del.iter().any(|h| h.span_id == s_del),
        "erased span must stay masked after remote reattach"
    );

    let (h_reuse, _) = db2.search_vector_ivf(&[0.0, 0.0, 1.0, 0.0], 5, 4, None).unwrap();
    assert_eq!(
        h_reuse.first().map(|h| h.span_id),
        Some(s_reused),
        "span reusing a purged trace must be searchable after remote reattach"
    );
    assert!(
        !h_reuse.iter().any(|h| h.span_id == s_old),
        "purged old span must never resurface"
    );
}

#[test]
fn local_ivf_delta_survives_compaction_and_restart_and_remote_journal_compacts() {
    let dir = TempDirGuard::new("local_ivf_compaction_restart");
    let (t1, s1) = (TraceId::new_random(), SpanId::new_random());
    let (t2, s2) = (TraceId::new_random(), SpanId::new_random());
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let mut sp1 = mk_lww_emb_span(t1, s1, "s1_v1", 1, Some(vec![1.0, 0.0, 0.0, 0.0]), 1_000);
        sp1.user_id = "keep_u".to_string();
        let mut sp2 = mk_lww_emb_span(t2, s2, "s2_v1", 1, Some(vec![0.0, 1.0, 0.0, 0.0]), 1_000);
        sp2.user_id = "drop_u".to_string();
        db.ingest_spans_lww(vec![sp1, sp2]).unwrap();
        db.build_ivf_vector_index(
            &[
                IvfVectorItem {
                    trace_id: t1,
                    span_id: s1,
                    tenant_id: String::new(),
                    vector: vec![1.0, 0.0, 0.0, 0.0],
                },
                IvfVectorItem {
                    trace_id: t2,
                    span_id: s2,
                    tenant_id: String::new(),
                    vector: vec![0.0, 1.0, 0.0, 0.0],
                },
            ],
            &IvfBuildConfig {
                dim: 4,
                nlist: 1,
                metric: trajectdb::storage::vector::DistanceMetric::Cosine,
                ..Default::default()
            },
        )
        .unwrap();
        // LWW update s1, then trigger local `.tivf` compaction via `delete_user_data("drop_u")`.
        let mut sp1_v2 =
            mk_lww_emb_span(t1, s1, "s1_v2", 2, Some(vec![0.0, 0.0, 1.0, 0.0]), 2_000);
        sp1_v2.user_id = "keep_u".to_string();
        db.ingest_spans_lww(vec![sp1_v2]).unwrap();
        db.delete_user_data("drop_u").unwrap();
        db.flush().unwrap();
    }

    // Reopen: compacted local `.tivf` has no deletion bit for s1, yet persisted ivf_delta keeps s1 v2 searchable!
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (hits, _) = db2.search_vector_ivf(&[0.0, 0.0, 1.0, 0.0], 5, 4, None).unwrap();
    assert_eq!(hits.first().map(|h| h.span_id), Some(s1));
    assert!(hits[0].distance < 1e-5);
    assert!(!hits.iter().any(|h| h.span_id == s2));
}

#[test]
fn rest_vectors_search_explicit_3d_sql_cosine_control_and_dim_cap_400() {
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;

    let dir = TempDirGuard::new("rest_vectors_3d_http_and_sql");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // 1. Ingest three 3D one-hot spans via POST /api/v1/spans/batch (no IVF attached).
    let batch_body = br#"{"spans":[
        {"trace_id":"00000000000000000000000000000001","span_id":"0000000000000001","embedding":[1,0,0],"name":"vector-3d-1","kind":"LLM","output_text":"vector-3d-1"},
        {"trace_id":"00000000000000000000000000000002","span_id":"0000000000000002","embedding":[0,1,0],"name":"vector-3d-2","kind":"LLM","output_text":"vector-3d-2"},
        {"trace_id":"00000000000000000000000000000003","span_id":"0000000000000003","embedding":[0,0,1],"name":"vector-3d-3","kind":"LLM","output_text":"vector-3d-3"}
    ]}"#;
    let ingest_resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/spans/batch".into(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: batch_body.to_vec(),
        },
    );
    assert!(
        ingest_resp.status == 200 || ingest_resp.status == 201,
        "ingest failed: {} {}",
        ingest_resp.status,
        String::from_utf8_lossy(&ingest_resp.body)
    );

    // SQL storage control: exact COSINE_DISTANCE == 0.0 and span_id match.
    let sql_res = db
        .query("SELECT span_id, COSINE_DISTANCE(embedding, [1, 0, 0]) AS d FROM spans ORDER BY d ASC LIMIT 1")
        .unwrap();
    assert_eq!(sql_res.rows.len(), 1);
    assert_eq!(sql_res.rows[0][0].as_str(), Some("0000000000000001"));
    assert!(
        sql_res.rows[0][1].as_f64().unwrap().abs() < 1e-6,
        "SQL COSINE_DISTANCE must be 0.0, got {:?}",
        sql_res.rows[0][1]
    );

    // Real REST POST /api/v1/vectors/search response check.
    let search_resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/vectors/search".into(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: br#"{"vector":[1,0,0],"k":3}"#.to_vec(),
        },
    );
    assert_eq!(
        search_resp.status,
        200,
        "REST search failed: {}",
        String::from_utf8_lossy(&search_resp.body)
    );
    let parsed = trajectdb::codec::json::parse(std::str::from_utf8(&search_resp.body).unwrap()).unwrap();
    assert_eq!(parsed.get("index").and_then(|v| v.as_str()), Some("hnsw"));
    assert_eq!(parsed.get("index_used").and_then(|v| v.as_str()), Some("hnsw"));
    assert_eq!(
        parsed.get("degraded_reason").and_then(|v| v.as_str()),
        Some("ivf_not_attached")
    );
    let hits = parsed.get("hits").and_then(|v| v.as_array()).unwrap();
    assert!(!hits.is_empty(), "3D REST search must return hits: {parsed:?}");
    assert_eq!(
        hits[0].get("span_id").and_then(|v| v.as_str()),
        Some("0000000000000001")
    );
    assert!(
        hits[0].get("distance").and_then(|v| v.as_f64()).unwrap().abs() < 1e-5,
        "top hit distance must be 0.0, got {:?}",
        hits[0]
    );

    // 2. Dimensions exceeding the 64-partition cap fail closed with HTTP 400 (never silent 200 empty).
    // Assign larger trace IDs to dims 5..=68 (64 dims) than 69..=70 so BOTH chronological live
    // ingest AND newest-first (reverse-trace-order) maintenance rebuild deterministically skip dim 70.
    for extra_dim in 5usize..=70 {
        let mut emb = vec![0.0f32; extra_dim];
        emb[0] = 1.0;
        let tid_num: u128 = if extra_dim <= 68 {
            0x2000 + extra_dim as u128
        } else {
            0x1000 + extra_dim as u128
        };
        let tid = TraceId::from_hex(&format!("{tid_num:032x}")).unwrap();
        let sid = SpanId::from_hex(&format!("{:016x}", extra_dim as u64)).unwrap();
        let sp = mk_plain_emb_span(tid, sid, "cap", emb);
        db.ingest_spans(vec![sp]).unwrap();
    }
    let skipped_vec = vec![1.0f32; 70];
    let skipped_body = format!(
        r#"{{"vector":{},"k":3}}"#,
        trajectdb::codec::json::JsonValue::Array(
            skipped_vec
                .iter()
                .map(|&v| trajectdb::codec::json::JsonValue::Float(v as f64))
                .collect()
        )
        .to_canonical_string()
    );
    let cap_resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/vectors/search".into(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: skipped_body.clone().into_bytes(),
        },
    );
    assert_eq!(
        cap_resp.status,
        400,
        "skipped partition dimension must return HTTP 400, got {}: {}",
        cap_resp.status,
        String::from_utf8_lossy(&cap_resp.body)
    );

    // 3. Linked multimodal vector (voice turn under a span ID) must NOT be evicted when a span
    //    without an explicit embedding is later re-ingested under that same `(trace_id, span_id)`.
    let (t_voice, s_voice) = (TraceId::new_random(), SpanId::new_random());
    let mut voice_emb = vec![0.0f32; 128];
    voice_emb[7] = 1.0;
    let vt = trajectdb::multimodal::voice::VoiceTurn {
        turn_id: "turn_linked_1".into(),
        session_id: "sess_1".into(),
        trace_id: t_voice,
        span_id: Some(s_voice),
        turn_index: 1,
        spoken_text: "hello linked voice".into(),
        generated_text: String::new(),
        embedding: Some(voice_emb.clone()),
        ..Default::default()
    };
    db.put_voice_turn(vt).unwrap();
    // Re-ingest a span with the same `(t_voice, s_voice)` and NO embedding.
    let mut plain_sp = mk_plain_emb_span(t_voice, s_voice, "span_without_emb", vec![]);
    plain_sp.embedding = None;
    db.ingest_spans(vec![plain_sp]).unwrap();
    let voice_out = db
        .search_vector_index(&voice_emb, 3, 4, None, false)
        .unwrap()
        .unwrap();
    assert!(
        voice_out.hits.iter().any(|h| h.span_id == s_voice && h.distance < 1e-4),
        "linked voice-turn vector must survive embedding-less span ingest: {:?}",
        voice_out.hits
    );

    // 4. HTTP 400 for skipped widths must survive flush, reopen, AND maintenance rebuild!
    db.flush().unwrap();
    drop(db);
    let db_reopen = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let cap_reopen = handle_request(
        &db_reopen,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/vectors/search".into(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: skipped_body.clone().into_bytes(),
        },
    );
    assert_eq!(
        cap_reopen.status,
        400,
        "skipped partition dimension must still return HTTP 400 after reopen, got {}: {}",
        cap_reopen.status,
        String::from_utf8_lossy(&cap_reopen.body)
    );
    db_reopen.rebuild_secondary_indexes().unwrap();
    // Maintenance rebuild visits newer timestamps (67..=5, 3) first and skips 68..=70 again,
    // persisting `skipped_explicit_dims.json` so dim 70 returns HTTP 400 both immediately after
    // rebuild and after a subsequent reopen!
    let cap_rebuilt = handle_request(
        &db_reopen,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/vectors/search".into(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: skipped_body.clone().into_bytes(),
        },
    );
    assert_eq!(
        cap_rebuilt.status,
        400,
        "skipped partition dimension must still return HTTP 400 after maintenance rebuild, got {}: {}",
        cap_rebuilt.status,
        String::from_utf8_lossy(&cap_rebuilt.body)
    );
    drop(db_reopen);
    let db_reopen2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let cap_reopen2 = handle_request(
        &db_reopen2,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/vectors/search".into(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: skipped_body.into_bytes(),
        },
    );
    assert_eq!(
        cap_reopen2.status,
        400,
        "rebuilt skipped_explicit_dims must persist across reopen, got {}: {}",
        cap_reopen2.status,
        String::from_utf8_lossy(&cap_reopen2.body)
    );
}

#[test]
fn ivf_delta_auto_flush_trace_reuse_crash_newest_first_and_exclusions_log_torn_tail() {
    let dir = TempDirGuard::new("ivf_delta_autoflush_torn_log");
    let build_dir = dir.0.join("build_src");
    let auto_dir = dir.0.join("db_auto");
    let purge_dir = dir.0.join("db_purge");
    let multi_dir = dir.0.join("db_multi");
    let torn_dir = dir.0.join("db_torn");
    let local_dir = dir.0.join("db_local");
    let obj_dir = dir.0.join("obj");
    for d in [&build_dir, &auto_dir, &purge_dir, &multi_dir, &torn_dir, &local_dir] {
        fs::create_dir_all(d).unwrap();
    }
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

    let (t_auto, s_auto) = (TraceId::new_random(), SpanId::new_random());
    let (t_purge, s_old) = (TraceId::new_random(), SpanId::new_random());
    let s_reused = SpanId::new_random();
    let (t_torn, s_torn) = (TraceId::new_random(), SpanId::new_random());
    let (t_multi, s_multi) = (TraceId::new_random(), SpanId::new_random());

    let remote_bytes = {
        let src = TrajectDb::open(DbConfig::new(&build_dir)).unwrap();
        src.build_ivf_vector_index(
            &[
                IvfVectorItem {
                    trace_id: t_auto,
                    span_id: s_auto,
                    tenant_id: String::new(),
                    vector: vec![1.0, 0.0, 0.0, 0.0],
                },
                IvfVectorItem {
                    trace_id: t_purge,
                    span_id: s_old,
                    tenant_id: String::new(),
                    vector: vec![0.0, 1.0, 0.0, 0.0],
                },
                IvfVectorItem {
                    trace_id: t_torn,
                    span_id: s_torn,
                    tenant_id: String::new(),
                    vector: vec![0.0, 0.0, 0.0, 1.0],
                },
            ],
            &IvfBuildConfig {
                dim: 4,
                nlist: 1,
                metric: trajectdb::storage::vector::DistanceMetric::Cosine,
                ..Default::default()
            },
        )
        .unwrap();
        IvfVectorIndex::publish_file_to_object_store(
            &build_dir.join("indexes").join("vectors.tivf"),
            store.as_ref(),
            "remote/autoflush4d.tivf",
        )
        .unwrap()
    };

    // 1. Auto-flush + crash with stale persisted `vectors_d4.thnsw` (NOT deleted, NO explicit flush
    //    after v2!): persisted `.thnsw` holds v1 ([1,0,0,0]) while auto-flushed segment holds v2
    //    ([0,0,1,0]). Open catch-up must replace v1 with v2 so delta scores v2, NOT v1!
    {
        let mut cfg = DbConfig::new(&auto_dir);
        cfg.span_memtable_flush_rows = 2;
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans_lww(vec![mk_lww_emb_span(
            t_auto,
            s_auto,
            "a_v1",
            1,
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            1_000,
        )])
        .unwrap();
        db.flush().unwrap(); // Persists `vectors_d4.thnsw` containing v1 ([1,0,0,0])!
        db.attach_remote_ivf_vector_index("remote/autoflush4d.tivf", remote_bytes, store.clone())
            .unwrap();
        // Update s_auto to v2 ([0,0,1,0]) + filler -> triggers size-based auto-flush ONLY
        // (saves `ivf_delta.bin` + segment, leaves `vectors_d4.thnsw` at v1). NO `db.flush()`!
        db.ingest_spans_lww(vec![
            mk_lww_emb_span(t_auto, s_auto, "a_v2", 2, Some(vec![0.0, 0.0, 1.0, 0.0]), 2_000),
            mk_lww_emb_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "filler",
                1,
                Some(vec![0.0, 1.0, 0.0, 0.0]),
                2_000,
            ),
        ])
        .unwrap();
        // Drop immediately (simulate crash right after auto-flush).
    }
    {
        let db = TrajectDb::open(DbConfig::new(&auto_dir)).unwrap();
        db.attach_remote_ivf_vector_index("remote/autoflush4d.tivf", remote_bytes, store.clone())
            .unwrap();
        let (h_v2, _) = db.search_vector_ivf(&[0.0, 0.0, 1.0, 0.0], 5, 4, None).unwrap();
        assert_eq!(
            h_v2.first().map(|h| h.span_id),
            Some(s_auto),
            "auto-flushed IVF delta update must be found at v2 vector after crash: {h_v2:?}"
        );
        assert!(
            h_v2[0].distance < 1e-4,
            "auto-flushed delta must score v2 ([0,0,1,0]), not stale v1: {:?}",
            h_v2[0]
        );
        let (h_v1, _) = db.search_vector_ivf(&[1.0, 0.0, 0.0, 0.0], 5, 4, None).unwrap();
        assert!(
            !h_v1.iter().any(|h| h.span_id == s_auto && h.distance < 0.5),
            "superseded v1 vector must not match at distance < 0.5: {h_v1:?}"
        );
    }

    // 2. Pre-watermark WAL purge replay: purge t_purge, reuse with s_reused, save delta via
    //    reattach WITHOUT flushing columnar past the purge, drop, reopen twice!
    {
        let db = TrajectDb::open(DbConfig::new(&purge_dir)).unwrap();
        db.ingest_spans_lww(vec![mk_lww_emb_span(
            t_purge,
            s_old,
            "p_old",
            1,
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            1_000,
        )])
        .unwrap();
        db.attach_remote_ivf_vector_index("remote/autoflush4d.tivf", remote_bytes, store.clone())
            .unwrap();
        db.purge_trace(&t_purge).unwrap();
        db.ingest_spans_lww(vec![mk_lww_emb_span(
            t_purge,
            s_reused,
            "p_reused",
            3,
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            3_000,
        )])
        .unwrap();
        // Reattach saves `ivf_delta.bin` at WAL head while `purge_trace` remains replayable in WAL!
        db.attach_remote_ivf_vector_index("remote/autoflush4d.tivf", remote_bytes, store.clone())
            .unwrap();
        // Drop WITHOUT `db.flush()`.
    }
    for round in 0..2 {
        let db = TrajectDb::open(DbConfig::new(&purge_dir)).unwrap();
        db.attach_remote_ivf_vector_index("remote/autoflush4d.tivf", remote_bytes, store.clone())
            .unwrap();
        let (h_reuse, _) = db.search_vector_ivf(&[0.0, 1.0, 0.0, 0.0], 5, 4, None).unwrap();
        assert_eq!(
            h_reuse.first().map(|h| h.span_id),
            Some(s_reused),
            "round {round}: purged-trace reuse must survive pre-watermark WAL purge replay: {h_reuse:?}"
        );
    }

    // 3. Newest-first 2-segment rebuild (NO WAL shortcut): BOTH old_ver and new_ver flushed to
    //    separate segments, `.thnsw` deleted so open rebuilds purely from segments!
    {
        let db = TrajectDb::open(DbConfig::new(&multi_dir)).unwrap();
        db.ingest_spans(vec![mk_plain_emb_span(
            t_multi,
            s_multi,
            "old_ver",
            vec![1.0, 0.0, 0.0],
        )])
        .unwrap();
        db.flush().unwrap(); // Segment 1: old_ver
        db.ingest_spans(vec![mk_plain_emb_span(
            t_multi,
            s_multi,
            "new_ver",
            vec![0.0, 0.0, 1.0],
        )])
        .unwrap();
        db.flush().unwrap(); // Segment 2: new_ver (WAL now empty!)
    }
    let _ = fs::remove_file(multi_dir.join("indexes").join("vectors_d3.thnsw"));
    let _ = fs::remove_file(multi_dir.join("indexes").join("vectors.thnsw"));
    {
        let db = TrajectDb::open(DbConfig::new(&multi_dir)).unwrap();
        let out3 = db
            .search_vector_index(&[0.0, 0.0, 1.0], 3, 4, None, false)
            .unwrap()
            .unwrap();
        assert_eq!(out3.hits.first().map(|h| h.span_id), Some(s_multi));
        assert!(
            out3.hits[0].distance < 1e-5,
            "newest-first 2-segment rebuild must keep segment-2 new_ver ([0,0,1]), got {:?}",
            out3.hits[0]
        );
    }

    // 4. Exclusion journal `.log` (>1 KiB), crash leaving a short torn trailing frame (len=16,
    //    5 bytes written -> smaller than the next 44-byte frame so without truncation a subsequent
    //    append WOULD corrupt the log!), open-time truncation, subsequent delete of `s_torn`, and
    //    verification that `s_torn` IS journaled & masked on reopen!
    {
        let db = TrajectDb::open(DbConfig::new(&torn_dir)).unwrap();
        db.attach_remote_ivf_vector_index("remote/autoflush4d.tivf", remote_bytes, store.clone())
            .unwrap();
        let mut batch = Vec::new();
        for i in 0..80u64 {
            let tid = TraceId::from_hex(&format!("{:032x}", 0xA000 + i)).unwrap();
            let sid = SpanId::from_hex(&format!("{:016x}", 0xB000 + i)).unwrap();
            batch.push(mk_lww_span(tid, sid, "ex", 2, Some(1), 10_000));
        }
        db.ingest_spans_lww(batch).unwrap();
        let extra_t = TraceId::from_hex("0000000000000000000000000000f001").unwrap();
        let extra_s = SpanId::from_hex("000000000000f001").unwrap();
        db.ingest_spans_lww(vec![mk_lww_span(extra_t, extra_s, "ex_log", 2, Some(1), 10_001)])
            .unwrap();
        assert!(
            torn_dir.join("ivf_exclusions.log").exists(),
            "ivf_exclusions.log must be created once base .bin exceeds 1 KiB"
        );
    }
    // Simulate crash mid-append: write a torn frame whose declared length (16) is shorter than
    // the next 44-byte frame so failing to truncate on open would cause a CRC/magic error!
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(torn_dir.join("ivf_exclusions.log"))
            .unwrap();
        f.write_all(b"TIVL").unwrap();
        f.write_all(&16u32.to_le_bytes()).unwrap();
        f.write_all(&[1, 2, 3, 4, 5]).unwrap();
        f.sync_data().unwrap();
    }
    {
        let db = TrajectDb::open(DbConfig::new(&torn_dir))
            .expect("open must truncate torn ivf_exclusions.log tail cleanly");
        db.attach_remote_ivf_vector_index("remote/autoflush4d.tivf", remote_bytes, store.clone())
            .unwrap();
        // Now delete `s_torn` (which exists in remote IVF at [0,0,0,1]) — appends after truncation.
        db.ingest_spans_lww(vec![mk_lww_span(t_torn, s_torn, "del_torn", 2, Some(1), 10_002)])
            .unwrap();
    }
    {
        let db = TrajectDb::open(DbConfig::new(&torn_dir))
            .expect("reopen after post-truncation append must succeed without Corruption");
        db.attach_remote_ivf_vector_index("remote/autoflush4d.tivf", remote_bytes, store)
            .unwrap();
        let (h_torn, _) = db.search_vector_ivf(&[0.0, 0.0, 0.0, 1.0], 5, 4, None).unwrap();
        assert!(
            !h_torn.iter().any(|h| h.span_id == s_torn),
            "s_torn appended after torn-tail recovery must be journaled and masked: {h_torn:?}"
        );
    }

    // 5. Local IVF ordinary post-build ingest must NOT enter `ivf_delta` or trip overflow,
    //    keeping `require_ivf = true` answering from IVF.
    {
        let db = TrajectDb::open(DbConfig::new(&local_dir)).unwrap();
        let (t0, s0) = (TraceId::new_random(), SpanId::new_random());
        db.build_ivf_vector_index(
            &[IvfVectorItem {
                trace_id: t0,
                span_id: s0,
                tenant_id: String::new(),
                vector: vec![1.0, 0.0, 0.0, 0.0],
            }],
            &IvfBuildConfig {
                dim: 4,
                nlist: 1,
                metric: trajectdb::storage::vector::DistanceMetric::Cosine,
                ..Default::default()
            },
        )
        .unwrap();
        let mut new_spans = Vec::new();
        for i in 0..32u64 {
            new_spans.push(mk_plain_emb_span(
                TraceId::new_random(),
                SpanId::new_random(),
                &format!("brand_new_{i}"),
                vec![0.0, 1.0, 0.0, 0.0],
            ));
        }
        db.ingest_spans(new_spans).unwrap();
        let out = db
            .search_vector_index(&[1.0, 0.0, 0.0, 0.0], 5, 4, None, true)
            .unwrap()
            .expect("require_ivf must stay served by local IVF after ordinary post-build inserts");
        assert_eq!(out.index.as_str(), "ivf");
        assert!(
            !local_dir.join("indexes").join("ivf_delta.bin").exists(),
            "ordinary post-build inserts on local IVF must not populate ivf_delta"
        );
    }
}

#[test]
fn upgraded_store_backfills_non_default_vector_partitions_and_preserves_linked_vectors_on_reopen() {
    let dir = TempDirGuard::new("upgrade_backfill_and_linked");
    let upg_dir = dir.0.join("upgrade");
    let linked_dir = dir.0.join("linked");
    fs::create_dir_all(&upg_dir).unwrap();
    fs::create_dir_all(&linked_dir).unwrap();

    // 1. Existing store upgrade without `indexes/vector_partitions.v1` or `vectors_d3.thnsw`:
    //    must automatically backfill per-dimension partitions on the first writable open!
    let t1 = TraceId::new_random();
    let s1 = SpanId::new_random();
    let t2 = TraceId::new_random();
    let s2 = SpanId::new_random();
    {
        let db = TrajectDb::open(DbConfig::new(&upg_dir)).unwrap();
        db.ingest_spans(vec![
            mk_plain_emb_span(t1, s1, "dim3_x", vec![1.0, 0.0, 0.0]),
            mk_plain_emb_span(t2, s2, "dim3_y", vec![0.0, 1.0, 0.0]),
        ])
        .unwrap();
        db.flush().unwrap();
    }
    // Simulate a pre-partition v1.12.0 data directory: keep segments, `vectors.thnsw`,
    // `fulltext.tidx`, and `watermark.lsn`, while removing partition files and the marker.
    let _ = fs::remove_file(upg_dir.join("indexes").join("vectors_d3.thnsw"));
    let _ = fs::remove_file(upg_dir.join("indexes").join("vector_partitions.v1"));
    {
        let db = TrajectDb::open(DbConfig::new(&upg_dir)).unwrap();
        let out = db
            .search_vector_index(&[1.0, 0.0, 0.0], 5, 4, None, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            out.hits.first().map(|h| h.span_id),
            Some(s1),
            "upgraded store must backfill 3D partition on open: {:?}",
            out.hits
        );
        assert!(out.hits[0].distance < 1e-5);
        assert!(
            upg_dir.join("indexes").join("vector_partitions.v1").exists(),
            "open-time partition backfill must persist vector_partitions.v1 marker"
        );
        assert!(
            upg_dir.join("indexes").join("vectors_d3.thnsw").exists(),
            "open-time partition backfill must persist vectors_d3.thnsw"
        );
    }

    // 2. Linked multimodal voice-turn vector survives an embedding-less span WAL replay on reopen.
    let tv = TraceId::new_random();
    let sv = SpanId::new_random();
    let mut voice_emb = vec![0.0f32; 128];
    voice_emb[7] = 1.0;
    {
        let db = TrajectDb::open(DbConfig::new(&linked_dir)).unwrap();
        let base_span = Span {
            trace_id: tv,
            span_id: sv,
            name: "voice_parent".into(),
            kind: trajectdb::SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_000,
            end_ns: 1_100,
            ..Default::default()
        };
        db.ingest_spans(vec![base_span]).unwrap();
        let turn = trajectdb::VoiceTurn {
            session_id: "sess-1".into(),
            trace_id: tv,
            span_id: Some(sv),
            speaker: trajectdb::multimodal::voice::VoiceSpeaker::User,
            spoken_text: "hello voice".into(),
            embedding: Some(voice_emb.clone()),
            ..Default::default()
        };
        db.put_voice_turn(turn).unwrap();
        db.flush().unwrap();

        // Re-ingest an embedding-less span under the same `(tv, sv)` WITHOUT flushing so it is
        // replayed from WAL on reopen; open-time replay must preserve the linked voice vector!
        let updated_span = Span {
            trace_id: tv,
            span_id: sv,
            name: "voice_parent_meta_only".into(),
            kind: trajectdb::SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 2_000,
            end_ns: 2_100,
            ..Default::default()
        };
        db.ingest_spans(vec![updated_span]).unwrap();
    }
    {
        let db = TrajectDb::open(DbConfig::new(&linked_dir)).unwrap();
        let (hits, _) = db.search_vector_ivf(&voice_emb, 5, 4, None).unwrap();
        assert_eq!(
            hits.first().map(|h| h.span_id),
            Some(sv),
            "linked voice-turn vector must not be evicted by embedding-less WAL replay: {hits:?}"
        );
        assert!(hits[0].distance < 1e-4, "expected exact linked voice hit: {:?}", hits[0]);
    }
}

#[test]
fn unflushed_lww_update_survives_open_time_local_ivf_compaction_and_detached_remote_new_inserts_do_not_pollute_delta() {
    let dir = TempDirGuard::new("unflushed_local_and_remote_new");
    let local_dir = dir.0.join("local");
    let remote_dir = dir.0.join("remote");
    let build_dir = dir.0.join("build");
    let obj_dir = dir.0.join("obj");
    for d in [&local_dir, &remote_dir, &build_dir, &obj_dir] {
        fs::create_dir_all(d).unwrap();
    }

    // 1. Unflushed LWW update + open-time local `.tivf` compaction:
    //    Build local `.tivf` with v1 ([1,0,0,0]), LWW-update to v2 ([0,1,0,0]) WITHOUT flushing,
    //    reopen (triggering open-time `reconcile_ivf_index_excluding` compaction), and verify
    //    `search_vector_ivf` finds v2!
    let t_loc = TraceId::new_random();
    let s_loc = SpanId::new_random();
    {
        let db = TrajectDb::open(DbConfig::new(&local_dir)).unwrap();
        db.ingest_spans_lww(vec![mk_lww_emb_span(
            t_loc,
            s_loc,
            "loc_v1",
            1,
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            1_000,
        )])
        .unwrap();
        db.flush().unwrap();
        db.build_ivf_vector_index(
            &[IvfVectorItem {
                trace_id: t_loc,
                span_id: s_loc,
                tenant_id: String::new(),
                vector: vec![1.0, 0.0, 0.0, 0.0],
            }],
            &IvfBuildConfig {
                dim: 4,
                nlist: 1,
                metric: trajectdb::storage::vector::DistanceMetric::Cosine,
                ..Default::default()
            },
        )
        .unwrap();
        // LWW-update WITHOUT calling `db.flush()`!
        db.ingest_spans_lww(vec![mk_lww_emb_span(
            t_loc,
            s_loc,
            "loc_v2",
            2,
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            2_000,
        )])
        .unwrap();
        // Drop immediately so open-time reconcile compacts v1 out of `vectors.tivf`!
    }
    {
        let db = TrajectDb::open(DbConfig::new(&local_dir)).unwrap();
        let (hits, _) = db.search_vector_ivf(&[0.0, 1.0, 0.0, 0.0], 5, 4, None).unwrap();
        assert_eq!(
            hits.first().map(|h| h.span_id),
            Some(s_loc),
            "unflushed LWW update must survive open-time local .tivf compaction: {hits:?}"
        );
        assert!(
            hits[0].distance < 1e-4,
            "unflushed LWW update must score v2 ([0,1,0,0]) after reopen: {:?}",
            hits[0]
        );
    }

    // 2. Remote descriptor persisted, no IVF attached (state after restart):
    //    Ordinary brand-new inserts of the remote width must NOT populate `ivf_delta` or trip
    //    overflow; reattaching the remote `.tivf` must keep `require_index="ivf"` serving IVF!
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let (t_rem, s_rem) = (TraceId::new_random(), SpanId::new_random());
    let remote_bytes = {
        let builder = TrajectDb::open(DbConfig::new(&build_dir)).unwrap();
        builder
            .build_ivf_vector_index(
                &[IvfVectorItem {
                    trace_id: t_rem,
                    span_id: s_rem,
                    tenant_id: String::new(),
                    vector: vec![1.0, 0.0, 0.0, 0.0],
                }],
                &IvfBuildConfig {
                    dim: 4,
                    nlist: 1,
                    metric: trajectdb::storage::vector::DistanceMetric::Cosine,
                    ..Default::default()
                },
            )
            .unwrap();
        IvfVectorIndex::publish_file_to_object_store(
            &build_dir.join("indexes").join("vectors.tivf"),
            store.as_ref(),
            "remote/detached_new.tivf",
        )
        .unwrap()
    };
    {
        let db = TrajectDb::open(DbConfig::new(&remote_dir)).unwrap();
        db.attach_remote_ivf_vector_index("remote/detached_new.tivf", remote_bytes, store.clone())
            .unwrap();
    }
    // Reopen (remote descriptor exists, no IVF attached), insert 32 ordinary brand-new spans
    // (both flushed and unflushed), then reopen and reattach remote `.tivf`.
    {
        let db = TrajectDb::open(DbConfig::new(&remote_dir)).unwrap();
        let mut spans = Vec::new();
        for i in 0..32u64 {
            spans.push(mk_plain_emb_span(
                TraceId::new_random(),
                SpanId::new_random(),
                &format!("remote_new_{i}"),
                vec![0.0, 1.0, 0.0, 0.0],
            ));
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![mk_plain_emb_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "remote_new_unflushed",
            vec![0.0, 0.0, 1.0, 0.0],
        )])
        .unwrap();
        assert!(
            !remote_dir.join("indexes").join("ivf_delta.bin").exists(),
            "ordinary brand-new inserts while remote IVF is detached must not populate ivf_delta.bin"
        );
    }
    {
        let db = TrajectDb::open(DbConfig::new(&remote_dir)).unwrap();
        db.attach_remote_ivf_vector_index("remote/detached_new.tivf", remote_bytes, store)
            .unwrap();
        let out = db
            .search_vector_index(&[1.0, 0.0, 0.0, 0.0], 5, 4, None, true)
            .unwrap()
            .expect("reattached remote IVF must serve require_ivf after ordinary detached inserts");
        assert_eq!(out.index.as_str(), "ivf");
        assert_eq!(out.hits.first().map(|h| h.span_id), Some(s_rem));
    }
}

#[test]
fn open_ivf_delta_fold_forgets_no_embedding_and_width_mismatch_lww_winners() {
    let dir = TempDirGuard::new("ivf_delta_forget_no_emb_winner");
    let t_noemb = TraceId::new_random();
    let s_noemb = SpanId::new_random();
    let t_rewidth = TraceId::new_random();
    let s_rewidth = SpanId::new_random();
    let t_keep = TraceId::new_random();
    let s_keep = SpanId::new_random();

    let mut v_orig = vec![0.0f32; 128];
    v_orig[0] = 1.0;
    let mut v_upd = vec![0.0f32; 128];
    v_upd[1] = 1.0;
    let mut v_keep = vec![0.0f32; 128];
    v_keep[2] = 1.0;

    let sketch_input_text = "unique_no_embedding_sketch_probe_token_alpha_9911";

    // 1. Ingest sketchable Llm spans with 128D explicit embeddings, flush, and build 128D local IVF.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let mk_llm = |tid, sid, name: &str, ver: i64, emb: Option<Vec<f32>>, ts: u64| {
            let mut sp = mk_lww_emb_span(tid, sid, name, ver, emb, ts);
            sp.kind = trajectdb::SpanKind::Llm;
            sp.model = "gpt-4o".into();
            sp.output_text = sketch_input_text.to_string();
            sp
        };
        db.ingest_spans_lww(vec![
            mk_llm(t_noemb, s_noemb, "noemb_v1", 1, Some(v_orig.clone()), 1_000),
            mk_llm(t_rewidth, s_rewidth, "rewidth_v1", 1, Some(v_orig.clone()), 1_000),
            mk_llm(t_keep, s_keep, "keep_v1", 1, Some(v_keep.clone()), 1_000),
        ])
        .unwrap();
        db.flush().unwrap();
        db.build_ivf_vector_index(
            &[
                IvfVectorItem {
                    trace_id: t_noemb,
                    span_id: s_noemb,
                    tenant_id: String::new(),
                    vector: v_orig.clone(),
                },
                IvfVectorItem {
                    trace_id: t_rewidth,
                    span_id: s_rewidth,
                    tenant_id: String::new(),
                    vector: v_orig.clone(),
                },
                IvfVectorItem {
                    trace_id: t_keep,
                    span_id: s_keep,
                    tenant_id: String::new(),
                    vector: v_keep.clone(),
                },
            ],
            &IvfBuildConfig {
                dim: 128,
                nlist: 1,
                metric: trajectdb::storage::vector::DistanceMetric::Cosine,
                ..Default::default()
            },
        )
        .unwrap();

        // 2. Explicit 128D LWW updates enter `ivf_delta` and are persisted to `ivf_delta.bin` on flush.
        db.ingest_spans_lww(vec![
            mk_llm(t_noemb, s_noemb, "noemb_v2", 2, Some(v_upd.clone()), 2_000),
            mk_llm(t_rewidth, s_rewidth, "rewidth_v2", 2, Some(v_upd.clone()), 2_000),
        ])
        .unwrap();
        db.flush().unwrap();
        assert!(
            dir.0.join("indexes").join("ivf_delta.bin").exists(),
            "explicit 128D LWW updates must persist ivf_delta.bin"
        );

        // 3. Subsequent LWW updates drop explicit embedding (`None`) or change dimension (`4D`)
        //    WITHOUT calling `flush()`, simulating a crash/restart before the next flush.
        db.ingest_spans_lww(vec![
            mk_llm(t_noemb, s_noemb, "noemb_v3", 3, None, 3_000),
            mk_llm(
                t_rewidth,
                s_rewidth,
                "rewidth_v3",
                3,
                Some(vec![1.0, 0.0, 0.0, 0.0]),
                3_000,
            ),
        ])
        .unwrap();
        // Verify runtime behavior matches: neither `s_noemb` nor `s_rewidth` is returned by 128D IVF.
        let (rt_hits, _) = db.search_vector_ivf(&v_upd, 10, 4, None).unwrap();
        assert!(
            !rt_hits.iter().any(|h| h.span_id == s_noemb || h.span_id == s_rewidth),
            "runtime IVF must not return spans updated to None or mismatched dim: {rt_hits:?}"
        );
    }

    // 4. Reopen (folds WAL winners into persisted `ivf_delta.bin` while auto-sketching `s_noemb`).
    //    Query with BOTH `v_upd` AND the exact auto-sketch vector for `s_noemb`: `search_vector_ivf`
    //    MUST NOT return `s_noemb` (scored on its auto-sketch) or `s_rewidth`!
    let sketch_query = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        // Find the auto-sketch vector that primary HNSW inserted for `s_noemb` via `search_vector_text`.
        let text_hits = db.search_vector_text(sketch_input_text, 5).unwrap();
        assert!(
            text_hits.iter().any(|h| h.span_id == s_noemb),
            "auto-sketch must exist in primary HNSW for s_noemb so this test is non-vacuous: {text_hits:?}"
        );
        // Probe with `v_upd`, `v_orig`, and `v_keep` plus a vector matching the text sketch.
        let sketch_vec = trajectdb::storage::vector::embed_text_sketch(sketch_input_text, 128);
        for probe in [&v_upd, &v_orig, &sketch_vec] {
            let (hits, _) = db.search_vector_ivf(probe, 10, 4, None).unwrap();
            assert!(
                !hits.iter().any(|h| h.span_id == s_noemb),
                "open-time IVF delta fold must forget no-embedding WAL winner instead of serving its auto-sketch: {hits:?}"
            );
            assert!(
                !hits.iter().any(|h| h.span_id == s_rewidth),
                "open-time IVF delta fold must forget width-mismatched WAL winner: {hits:?}"
            );
        }
        // Unrelated `s_keep` still resolves via IVF.
        let (keep_hits, _) = db.search_vector_ivf(&v_keep, 5, 4, None).unwrap();
        assert_eq!(keep_hits.first().map(|h| h.span_id), Some(s_keep));
        // Flush and reopen once more to prove `ivf_delta.bin` did not retain stale entries.
        db.flush().unwrap();
        sketch_vec
    };

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let (hits, _) = db.search_vector_ivf(&sketch_query, 10, 4, None).unwrap();
        assert!(
            !hits.iter().any(|h| h.span_id == s_noemb || h.span_id == s_rewidth),
            "second reopen after flush must remain free of forgotten delta entries: {hits:?}"
        );
    }
}

#[test]
fn corrupt_or_mismatched_ivf_delta_marks_stale_and_falls_back_cleanly_across_restart() {
    let dir = TempDirGuard::new("ivf_delta_corrupt_stale_fallback");
    let t1 = TraceId::new_random();
    let s1 = SpanId::new_random();
    let t_anchor = TraceId::new_random();
    let s_anchor = SpanId::new_random();
    let v1 = vec![1.0, 0.0, 0.0, 0.0];
    let v2 = vec![0.0, 1.0, 0.0, 0.0];
    let v_anchor = vec![0.0, 0.0, 1.0, 0.0];

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.ingest_spans_lww(vec![
            mk_lww_emb_span(t1, s1, "s1_v1", 1, Some(v1.clone()), 1_000),
            mk_lww_emb_span(
                t_anchor,
                s_anchor,
                "anchor_v1",
                1,
                Some(v_anchor.clone()),
                1_000,
            ),
        ])
        .unwrap();
        db.flush().unwrap();
        db.build_ivf_vector_index(
            &[
                IvfVectorItem {
                    trace_id: t1,
                    span_id: s1,
                    tenant_id: String::new(),
                    vector: v1.clone(),
                },
                IvfVectorItem {
                    trace_id: t_anchor,
                    span_id: s_anchor,
                    tenant_id: String::new(),
                    vector: v_anchor.clone(),
                },
            ],
            &IvfBuildConfig {
                dim: 4,
                nlist: 1,
                metric: trajectdb::storage::vector::DistanceMetric::Cosine,
                ..Default::default()
            },
        )
        .unwrap();
        db.ingest_spans_lww(vec![mk_lww_emb_span(t1, s1, "s1_v2", 2, Some(v2.clone()), 2_000)])
            .unwrap();
        db.flush().unwrap();
    }

    // Save a valid `ivf_delta.bin` bound to the original `.tivf` fingerprint before corrupting it.
    let delta_path = dir.0.join("indexes").join("ivf_delta.bin");
    assert!(delta_path.exists());
    let old_binding_delta_bytes = fs::read(&delta_path).unwrap();
    fs::write(&delta_path, b"CORRUPT_IVF_DELTA_BYTES").unwrap();

    // 1. Reopen must mark IVF delta stale/overflowed, reject `require_ivf=true`, fall back cleanly
    //    to HNSW with `ivf_needs_rebuild` and still return the updated `v2` vector, and persist
    //    the stale flag across another flush + reopen.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert!(
            db.search_vector_index(&v2, 5, 4, None, true)
                .unwrap()
                .is_none(),
            "corrupt ivf_delta.bin must mark IVF stale so require_ivf=true returns None"
        );
        let out = db
            .search_vector_index(&v2, 5, 4, None, false)
            .unwrap()
            .expect("fallback search must succeed");
        assert_eq!(out.index.as_str(), "hnsw");
        assert_eq!(out.degraded_reason, Some("ivf_needs_rebuild"));
        assert_eq!(out.hits.first().map(|h| h.span_id), Some(s1));
        assert!(out.hits[0].distance < 1e-4);
        // Public batch IVF search must also honor `ivf_delta_overflowed` and fall back cleanly
        // rather than merging IVF hits against an empty/capped delta.
        let batch_out = db
            .search_vector_ivf_batch_threads(&[(&v2, None), (&v_anchor, None)], 5, 4, 0, 2)
            .unwrap();
        assert_eq!(batch_out.len(), 2);
        assert_eq!(batch_out[0].0.first().map(|h| h.span_id), Some(s1));
        assert!(batch_out[0].0[0].distance < 1e-4);
        assert_eq!(batch_out[1].0.first().map(|h| h.span_id), Some(s_anchor));
        assert!(batch_out[1].0[0].distance < 1e-4);
        db.flush().unwrap();
    }

    // 2. Second reopen still stays stale until rebuilt, then rebuilding clears the stale latch.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert!(
            db.search_vector_index(&v2, 5, 4, None, true)
                .unwrap()
                .is_none(),
            "stale latch from corrupt ivf_delta.bin must persist across restart until rebuild"
        );
        db.build_ivf_vector_index(
            &[
                IvfVectorItem {
                    trace_id: t1,
                    span_id: s1,
                    tenant_id: String::new(),
                    vector: v2.clone(),
                },
                IvfVectorItem {
                    trace_id: t_anchor,
                    span_id: s_anchor,
                    tenant_id: String::new(),
                    vector: v_anchor.clone(),
                },
            ],
            &IvfBuildConfig {
                dim: 4,
                nlist: 1,
                metric: trajectdb::storage::vector::DistanceMetric::Cosine,
                ..Default::default()
            },
        )
        .unwrap();
        let rebuilt = db
            .search_vector_index(&v2, 5, 4, None, true)
            .unwrap()
            .expect("rebuilding IVF must clear the stale latch");
        assert_eq!(rebuilt.index.as_str(), "ivf");
        assert_eq!(rebuilt.hits.first().map(|h| h.span_id), Some(s1));
    }

    // 3. Replaying an `ivf_delta.bin` bound to a DIFFERENT `.tivf` fingerprint must also mark
    //    the IVF delta stale (`ivf_needs_rebuild`) rather than silently loading empty & non-stale.
    fs::write(&delta_path, &old_binding_delta_bytes).unwrap();
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert!(
            db.search_vector_index(&v2, 5, 4, None, true)
                .unwrap()
                .is_none(),
            "mismatched-binding ivf_delta.bin must mark IVF stale so require_ivf=true returns None"
        );
        let out = db
            .search_vector_index(&v2, 5, 4, None, false)
            .unwrap()
            .expect("fallback search must succeed on mismatched binding");
        assert_eq!(out.index.as_str(), "hnsw");
        assert_eq!(out.degraded_reason, Some("ivf_needs_rebuild"));
        assert_eq!(out.hits.first().map(|h| h.span_id), Some(s1));
        let batch_out = db
            .search_vector_ivf_batch_threads(&[(&v2, None), (&v_anchor, None)], 5, 4, 0, 2)
            .unwrap();
        assert_eq!(batch_out.len(), 2);
        assert_eq!(batch_out[0].0.first().map(|h| h.span_id), Some(s1));
        assert!(batch_out[0].0[0].distance < 1e-4);
        assert_eq!(batch_out[1].0.first().map(|h| h.span_id), Some(s_anchor));
    }
}

fn craft_oversized_thn3_65536(t0: TraceId, s0: SpanId) -> Vec<u8> {
    use trajectdb::codec::{lz4, varint};
    use trajectdb::crypto::crc32c::crc32c;

    let dim = 65_536usize;
    let n = 4_100usize;
    let mut raw = Vec::with_capacity(n * (dim + 36));
    varint::encode_u64(dim as u64, &mut raw);
    raw.push(0u8); // DistanceMetric::Cosine
    varint::encode_u64(0, &mut raw); // max_level = 0
    raw.push(1u8); // has_entry_point = true
    varint::encode_u64(0, &mut raw); // entry_point = 0
    varint::encode_u64(n as u64, &mut raw);

    let mut codes0 = vec![0u8; dim];
    codes0[..dim / 2].fill(255u8);
    let codes_other = vec![128u8; dim];

    for i in 0..n {
        if i == 0 {
            raw.extend_from_slice(&t0.0);
            raw.extend_from_slice(&s0.0);
            raw.extend_from_slice(&0.0f32.to_le_bytes());
            raw.extend_from_slice(&(1.0f32 / 255.0).to_le_bytes());
            raw.extend_from_slice(&codes0);
        } else {
            let mut tid = [0u8; 16];
            tid[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let mut sid = [0u8; 8];
            sid.copy_from_slice(&(i as u64).to_le_bytes());
            raw.extend_from_slice(&tid);
            raw.extend_from_slice(&sid);
            raw.extend_from_slice(&0.0f32.to_le_bytes());
            raw.extend_from_slice(&(1.0f32 / 255.0).to_le_bytes());
            raw.extend_from_slice(&codes_other);
        }
        varint::encode_u64(1, &mut raw); // 1 layer
        varint::encode_u64(0, &mut raw); // 0 neighbors
    }
    assert!(
        raw.len() > 256 * 1024 * 1024,
        "crafted THN3 graph must exceed 256 MiB, got {}",
        raw.len()
    );
    let comp = lz4::compress(&raw);
    let mut out = Vec::with_capacity(4 + 4 + comp.len() + 1 + 4);
    out.extend_from_slice(b"THN3");
    out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
    out.extend_from_slice(&comp);
    out.push(0u8); // no exact vectors trailer
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn mk_large_vec_test_span(tid: TraceId, sid: SpanId, name: &str, emb: Vec<f32>, ts: u64) -> Span {
    use trajectdb::model::span::{SpanKind, SpanStatus};

    Span {
        trace_id: tid,
        span_id: sid,
        name: name.into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: ts,
        end_ns: ts + 1_000_000,
        embedding: Some(emb),
        ..Span::default()
    }
}

fn assert_vector_hit_found(db: &TrajectDb, q: &[f32], tid: TraceId, sid: SpanId, label: &str) {
    let hits = db.search_vector_raw(q, 5).unwrap();
    assert!(
        hits.iter().any(|h| h.trace_id == tid && h.span_id == sid),
        "{label}: expected ({tid:?}, {sid:?}) in search hits, got {hits:?}"
    );
}

fn run_large_vector_partition_read_on_object_store_primary(case_label: &str, use_key: bool) {
    use std::path::Path;
    use trajectdb::crypto::aead::derive_key_from_secret;

    let dir = TempDirGuard::new(&format!("large_vec_part_{case_label}"));
    let t_d3 = TraceId::new_random();
    let s_d3 = SpanId::new_random();
    let emb_d3 = vec![0.8f32, 0.6f32, 0.0f32];
    let t_d3_extra = TraceId::new_random();
    let s_d3_extra = SpanId::new_random();
    let emb_d3_extra = vec![0.0f32, 0.6f32, 0.8f32];

    let t_big = TraceId::new_random();
    let s_big = SpanId::new_random();
    let oversized_thn3 = craft_oversized_thn3_65536(t_big, s_big);
    let mut q_big = vec![0.0f32; 65_536];
    q_big[..32_768].fill(1.0f32);

    let key = derive_key_from_secret("large-vector-partition-object-store-key");
    let kr = KeyRing::new(1, key);
    let sealed_oversized_thn3 = kr
        .encrypt(b"trajectdb:idx:hnsw", &oversized_thn3)
        .expect("seal oversized THN3");

    // object_store_primary=true: good `vectors_d3.thnsw` beside oversized
    // `vectors_d65536.thnsw` loads both widths immediately, survives clean flush and reopen,
    // and survives a dirty write + flush + reopen.
    {
        let case_root = dir.0.join(case_label);
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

        let open_primary = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = case_label.into();
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            if use_key {
                cfg.key_ring = Some(KeyRing::new(1, key));
            }
            TrajectDb::open(cfg).unwrap()
        };

        {
            let db = open_primary(&data_dir);
            db.ingest_span(mk_large_vec_test_span(
                t_d3,
                s_d3,
                "seed_d3",
                emb_d3.clone(),
                1_700_000_000_000_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }

        let d3_path = data_dir.join("indexes").join("vectors_d3.thnsw");
        let big_path = data_dir.join("indexes").join("vectors_d65536.thnsw");
        assert!(d3_path.exists(), "{case_label}: vectors_d3.thnsw must exist");
        if use_key {
            assert!(
                is_aead_envelope(&fs::read(&d3_path).unwrap()),
                "{case_label}: vectors_d3.thnsw must be encrypted"
            );
            fs::write(&big_path, &sealed_oversized_thn3).unwrap();
        } else {
            fs::write(&big_path, &oversized_thn3).unwrap();
        }

        // Open finds both widths at once; clean flush preserves both widths immediately and on reopen.
        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(&db, &emb_d3, t_d3, s_d3, &format!("{case_label}/open_d3"));
            assert_vector_hit_found(&db, &q_big, t_big, s_big, &format!("{case_label}/open_big"));
            db.flush().unwrap();
            assert!(d3_path.exists(), "{case_label}: vectors_d3.thnsw must survive flush");
            assert!(
                big_path.exists(),
                "{case_label}: vectors_d65536.thnsw must survive flush"
            );
            assert_vector_hit_found(
                &db,
                &emb_d3,
                t_d3,
                s_d3,
                &format!("{case_label}/after_clean_flush_d3"),
            );
            assert_vector_hit_found(
                &db,
                &q_big,
                t_big,
                s_big,
                &format!("{case_label}/after_clean_flush_big"),
            );
        }

        // Reopen after clean flush finds both widths again, then dirty-writes + flushes to exercise
        // re-saving both width partitions (including the >256 MiB file).
        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(
                &db,
                &emb_d3,
                t_d3,
                s_d3,
                &format!("{case_label}/reopen_after_clean_flush_d3"),
            );
            assert_vector_hit_found(
                &db,
                &q_big,
                t_big,
                s_big,
                &format!("{case_label}/reopen_after_clean_flush_big"),
            );
            db.ingest_span(mk_large_vec_test_span(
                t_d3_extra,
                s_d3_extra,
                "extra_d3",
                emb_d3_extra.clone(),
                1_700_000_000_005_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }

        // Reopen after flush finds all widths again and preserves encryption on disk.
        assert!(
            d3_path.exists(),
            "{case_label}: vectors_d3.thnsw must survive dirty flush"
        );
        assert!(
            big_path.exists(),
            "{case_label}: vectors_d65536.thnsw must survive dirty flush"
        );
        if use_key {
            assert!(
                is_aead_envelope(&fs::read(&big_path).unwrap()),
                "{case_label}: rewritten vectors_d65536.thnsw must stay encrypted"
            );
        }
        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(
                &db,
                &emb_d3,
                t_d3,
                s_d3,
                &format!("{case_label}/after_flush_d3"),
            );
            assert_vector_hit_found(
                &db,
                &emb_d3_extra,
                t_d3_extra,
                s_d3_extra,
                &format!("{case_label}/after_flush_d3_extra"),
            );
            assert_vector_hit_found(
                &db,
                &q_big,
                t_big,
                s_big,
                &format!("{case_label}/after_flush_big"),
            );
        }
    }
}

#[test]
fn large_vector_partition_read_on_object_store_primary_plain() {
    run_large_vector_partition_read_on_object_store_primary("osp_plain", false);
}

#[test]
fn large_vector_partition_read_on_object_store_primary_encrypted() {
    run_large_vector_partition_read_on_object_store_primary("osp_encrypted", true);
}

#[test]
fn large_vector_index_read_only_loads_and_ordinary_server_rebuilds() {
    use std::path::Path;
    use trajectdb::crypto::aead::derive_key_from_secret;

    let dir = TempDirGuard::new("large_vec_ro_ordinary");
    let t_d3 = TraceId::new_random();
    let s_d3 = SpanId::new_random();
    let emb_d3 = vec![0.8f32, 0.6f32, 0.0f32];

    let t_big = TraceId::new_random();
    let s_big = SpanId::new_random();
    let oversized_thn3 = craft_oversized_thn3_65536(t_big, s_big);
    let mut q_big = vec![0.0f32; 65_536];
    q_big[..32_768].fill(1.0f32);

    let key = derive_key_from_secret("large-vector-read-only-and-ordinary-key");
    let kr = KeyRing::new(1, key);
    let sealed_oversized_thn3 = kr
        .encrypt(b"trajectdb:idx:hnsw", &oversized_thn3)
        .expect("seal oversized THN3");

    // 1. Local read_only=true (without flush) loads both widths for plaintext and encrypted
    //    stores; ordinary writable servers (without key AND with key) must NOT use the large
    //    reader and must rebuild from segments instead.
    for (case_label, use_key) in [("local_plain", false), ("local_encrypted", true)] {
        let data_dir = dir.0.join(case_label);
        fs::create_dir_all(&data_dir).unwrap();

        let open_local = |d: &Path, read_only: bool| {
            let mut cfg = DbConfig::new(d);
            cfg.read_only = read_only;
            cfg.async_secondary_indexing = false;
            if use_key {
                cfg.key_ring = Some(KeyRing::new(1, key));
            }
            TrajectDb::open(cfg).unwrap()
        };

        {
            let db = open_local(&data_dir, false);
            db.ingest_span(mk_large_vec_test_span(
                t_d3,
                s_d3,
                "local_seed_d3",
                emb_d3.clone(),
                1_700_000_000_010_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }

        let big_path = data_dir.join("indexes").join("vectors_d65536.thnsw");
        if use_key {
            fs::write(&big_path, &sealed_oversized_thn3).unwrap();
        } else {
            fs::write(&big_path, &oversized_thn3).unwrap();
        }

        // Read-only local open (no flush) reads both widths via the large reader.
        {
            let db_ro = open_local(&data_dir, true);
            assert_vector_hit_found(
                &db_ro,
                &emb_d3,
                t_d3,
                s_d3,
                &format!("{case_label}/read_only_d3"),
            );
            assert_vector_hit_found(
                &db_ro,
                &q_big,
                t_big,
                s_big,
                &format!("{case_label}/read_only_big"),
            );
        }

        // Ordinary writable server does NOT use the large reader: it rejects the oversized
        // partition file and rebuilds secondary indexes from segments, so only the real
        // segment-backed dim-3 span is found and the crafted dim-65536 span is absent.
        {
            let db_rw = open_local(&data_dir, false);
            assert_vector_hit_found(
                &db_rw,
                &emb_d3,
                t_d3,
                s_d3,
                &format!("{case_label}/ordinary_rebuild_d3"),
            );
            let big_hits = db_rw.search_vector_raw(&q_big, 5).unwrap();
            assert!(
                !big_hits
                    .iter()
                    .any(|h| h.trace_id == t_big && h.span_id == s_big),
                "{case_label}: ordinary writable server must rebuild instead of loading oversized file, got {big_hits:?}"
            );
            db_rw.flush().unwrap();
        }
        assert!(
            !big_path.exists(),
            "{case_label}: ordinary writable flush after rebuild must prune stale oversized partition"
        );
        {
            let db_rw2 = open_local(&data_dir, false);
            assert_vector_hit_found(
                &db_rw2,
                &emb_d3,
                t_d3,
                s_d3,
                &format!("{case_label}/ordinary_after_flush_d3"),
            );
            assert!(
                db_rw2.search_vector_raw(&q_big, 5).unwrap().is_empty(),
                "{case_label}: oversized crafted span must stay absent after flush and reopen"
            );
        }
    }

    // 2. Oversized primary `vectors.thnsw` (vector_dim = 65_536) also loads cleanly on
    //    local read_only (plaintext) and object_store_primary (encrypted, across flush+reopen).
    {
        let case_root = dir.0.join("primary_65536");
        let obj_dir = case_root.join("obj_store");
        let data_dir_plain = case_root.join("data_plain");
        let data_dir_enc = case_root.join("data_enc");
        fs::create_dir_all(&data_dir_plain).unwrap();
        fs::create_dir_all(&data_dir_enc).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

        // Plaintext local read_only on oversized primary `vectors.thnsw`
        {
            let mut cfg = DbConfig::new(&data_dir_plain);
            cfg.vector_dim = 65_536;
            cfg.async_secondary_indexing = false;
            let db = TrajectDb::open(cfg).unwrap();
            db.ingest_span(mk_large_vec_test_span(
                t_d3,
                s_d3,
                "primary_plain_seed_d3",
                emb_d3.clone(),
                1_700_000_000_020_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }
        fs::write(
            data_dir_plain.join("indexes").join("vectors.thnsw"),
            &oversized_thn3,
        )
        .unwrap();
        {
            let mut cfg = DbConfig::new(&data_dir_plain);
            cfg.vector_dim = 65_536;
            cfg.read_only = true;
            cfg.async_secondary_indexing = false;
            let db_ro = TrajectDb::open(cfg).unwrap();
            assert_vector_hit_found(&db_ro, &emb_d3, t_d3, s_d3, "primary_plain/ro_d3");
            assert_vector_hit_found(&db_ro, &q_big, t_big, s_big, "primary_plain/ro_big");
        }

        // Encrypted object_store_primary on oversized primary `vectors.thnsw` across flush+reopen
        let open_osp_enc = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.vector_dim = 65_536;
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = "primary_enc".into();
            cfg.object_store_primary = true;
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };
        {
            let db = open_osp_enc(&data_dir_enc);
            db.ingest_span(mk_large_vec_test_span(
                t_d3,
                s_d3,
                "primary_enc_seed_d3",
                emb_d3.clone(),
                1_700_000_000_025_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }
        fs::write(
            data_dir_enc.join("indexes").join("vectors.thnsw"),
            &sealed_oversized_thn3,
        )
        .unwrap();
        {
            let db = open_osp_enc(&data_dir_enc);
            assert_vector_hit_found(&db, &emb_d3, t_d3, s_d3, "primary_enc/open_d3");
            assert_vector_hit_found(&db, &q_big, t_big, s_big, "primary_enc/open_big");
            db.flush().unwrap();
        }
        {
            let db = open_osp_enc(&data_dir_enc);
            assert_vector_hit_found(&db, &emb_d3, t_d3, s_d3, "primary_enc/reopen_d3");
            assert_vector_hit_found(&db, &q_big, t_big, s_big, "primary_enc/reopen_big");
        }
    }
}

#[test]
fn delete_user_saves_vector_partitions_on_stamp_mismatch_rebuild() {
    use std::path::Path;
    use trajectdb::model::span::{SpanKind, SpanStatus};

    let dir = TempDirGuard::new("del_user_vec_parts");
    let t_alice = TraceId::new_random();
    let s_alice = SpanId::new_random();
    let emb_alice = vec![0.8f32, 0.6f32, 0.0f32];
    let oversized_alice = craft_oversized_thn3_65536(t_alice, s_alice);
    let mut q_big = vec![0.0f32; 65_536];
    q_big[..32_768].fill(1.0f32);

    let mk_alice_span = |ts: u64| Span {
        trace_id: t_alice,
        span_id: s_alice,
        user_id: "alice".into(),
        name: "alice_vector_span".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: ts,
        end_ns: ts + 1_000_000,
        embedding: Some(emb_alice.clone()),
        ..Span::default()
    };

    // Case 1: Alice has a 3-wide vector on object_store_primary. After flush and close,
    // cut `vectors.thnsw` in half (width partitions still load on open and intact
    // `fulltext.tidx` still matches the stamp), open, `DELETE USER 'alice'`, flush, reopen ->
    // Alice not found.
    {
        let case_root = dir.0.join("cut_thnsw_d3");
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let open_primary = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = "del_user_d3".into();
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };

        {
            let db = open_primary(&data_dir);
            db.ingest_span(mk_alice_span(1_700_000_000_030_000_000))
                .unwrap();
            db.flush().unwrap();
        }

        let thnsw_path = data_dir.join("indexes").join("vectors.thnsw");
        let d3_path = data_dir.join("indexes").join("vectors_d3.thnsw");
        assert!(d3_path.exists(), "vectors_d3.thnsw must exist after flush");
        let raw_thnsw = fs::read(&thnsw_path).unwrap();
        assert!(raw_thnsw.len() >= 2);
        fs::write(&thnsw_path, &raw_thnsw[..raw_thnsw.len() / 2]).unwrap();

        {
            let db = open_primary(&data_dir);
            db.query("DELETE USER 'alice'").unwrap();
            db.flush().unwrap();
        }

        assert!(
            !d3_path.exists(),
            "DELETE USER direct path must prune stale vectors_d3.thnsw"
        );
        {
            let db = open_primary(&data_dir);
            let hits = db.search_vector_raw(&emb_alice, 5).unwrap();
            assert!(
                !hits
                    .iter()
                    .any(|h| h.trace_id == t_alice && h.span_id == s_alice),
                "erased user span must not reappear from vectors_d3.thnsw after reopen, got {hits:?}"
            );
        }
    }

    // Case 2: Same flow with an oversized width file (`vectors_d65536.thnsw`) loaded alongside
    // the truncated `vectors.thnsw`: after `DELETE USER 'alice'`, flush, and reopen, neither
    // width resurrects Alice's span even though the large reader is active.
    {
        let case_root = dir.0.join("cut_thnsw_oversized");
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let open_primary = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = "del_user_oversized".into();
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };

        {
            let db = open_primary(&data_dir);
            db.ingest_span(mk_alice_span(1_700_000_000_040_000_000))
                .unwrap();
            db.flush().unwrap();
        }

        let thnsw_path = data_dir.join("indexes").join("vectors.thnsw");
        let d3_path = data_dir.join("indexes").join("vectors_d3.thnsw");
        let big_path = data_dir.join("indexes").join("vectors_d65536.thnsw");
        fs::write(&big_path, &oversized_alice).unwrap();
        let raw_thnsw = fs::read(&thnsw_path).unwrap();
        assert!(raw_thnsw.len() >= 2);
        fs::write(&thnsw_path, &raw_thnsw[..raw_thnsw.len() / 2]).unwrap();

        {
            let db = open_primary(&data_dir);
            // `vectors.thnsw` still exists on disk, so open loads the valid width partitions
            // and intact `fulltext.tidx` matches the stamp; `DELETE USER 'alice'` removes
            // Alice's vectors from every loaded width partition while keeping other nodes in
            // `vectors_d65536.thnsw` intact.
            assert_vector_hit_found(&db, &q_big, t_alice, s_alice, "cut_thnsw_oversized/before_delete");
            db.query("DELETE USER 'alice'").unwrap();
            db.flush().unwrap();
        }

        assert!(
            !d3_path.exists(),
            "DELETE USER must prune now-empty vectors_d3.thnsw"
        );
        assert!(
            big_path.exists(),
            "DELETE USER targeted prune must keep vectors_d65536.thnsw for its remaining non-Alice nodes"
        );
        {
            let db = open_primary(&data_dir);
            let hits_d3 = db.search_vector_raw(&emb_alice, 5).unwrap();
            assert!(
                !hits_d3
                    .iter()
                    .any(|h| h.trace_id == t_alice && h.span_id == s_alice),
                "erased user span must not reappear in dim-3 search, got {hits_d3:?}"
            );
            let hits_big = db.search_vector_raw(&q_big, 5).unwrap();
            assert!(
                !hits_big
                    .iter()
                    .any(|h| h.trace_id == t_alice && h.span_id == s_alice),
                "erased user span must not reappear from oversized width file, got {hits_big:?}"
            );
        }
    }

    // Case 3: Missing `multimodal_synth_ids.version` stamp with intact `vectors.thnsw` and
    // oversized `vectors_d65536.thnsw` loaded at open: `DELETE USER 'alice'`, flush, reopen
    // must also keep Alice erased across both widths.
    {
        let case_root = dir.0.join("missing_stamp_oversized");
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let open_primary = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = "del_user_missing_stamp".into();
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };

        {
            let db = open_primary(&data_dir);
            db.ingest_span(mk_alice_span(1_700_000_000_050_000_000))
                .unwrap();
            db.flush().unwrap();
        }

        let big_path = data_dir.join("indexes").join("vectors_d65536.thnsw");
        fs::write(&big_path, &oversized_alice).unwrap();
        let _ = fs::remove_file(data_dir.join("indexes").join("multimodal_synth_ids.version"));

        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(&db, &q_big, t_alice, s_alice, "missing_stamp/before_delete");
            db.query("DELETE USER 'alice'").unwrap();
            db.flush().unwrap();
        }

        assert!(
            !big_path.exists(),
            "DELETE USER rebuild must prune oversized vectors_d65536.thnsw on missing stamp"
        );
        {
            let db = open_primary(&data_dir);
            assert!(db.search_vector_raw(&emb_alice, 5).unwrap().is_empty());
            assert!(db.search_vector_raw(&q_big, 5).unwrap().is_empty());
        }
    }

    // Case 4: Both `fulltext.tidx` missing AND `vectors.thnsw` cut in half (neither file loaded):
    // stamp must not match, so `DELETE USER 'nobody'` runs the fallback rebuild, which keeps the
    // bucket-backed vector; `DELETE USER 'alice'` then removes `vectors_d3.thnsw`.
    {
        let case_root = dir.0.join("neither_loaded_d3");
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let open_primary = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = "del_user_neither_loaded".into();
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };

        {
            let db = open_primary(&data_dir);
            db.ingest_span(mk_alice_span(1_700_000_000_060_000_000))
                .unwrap();
            db.flush().unwrap();
        }

        let idx_dir = data_dir.join("indexes");
        let thnsw_path = idx_dir.join("vectors.thnsw");
        let d3_path = idx_dir.join("vectors_d3.thnsw");
        fs::remove_file(idx_dir.join("fulltext.tidx")).unwrap();
        let raw_thnsw = fs::read(&thnsw_path).unwrap();
        assert!(raw_thnsw.len() >= 2);
        fs::write(&thnsw_path, &raw_thnsw[..raw_thnsw.len() / 2]).unwrap();

        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(&db, &emb_alice, t_alice, s_alice, "neither_loaded/before_delete");
            db.query("DELETE USER 'nobody'").unwrap();
            assert!(
                idx_dir.join("fulltext.tidx").exists(),
                "DELETE USER must run the fallback rebuild and save fulltext.tidx when neither index file loaded"
            );
            db.flush().unwrap();
            // The fallback rebuild runs and keeps vectors that are backed by bucket files (#462)
            // while repairing the multimodal stamp; deleting Alice removes `vectors_d3.thnsw`.
            assert_vector_hit_found(&db, &emb_alice, t_alice, s_alice, "neither_loaded/after_nobody");
            db.query("DELETE USER 'alice'").unwrap();
            db.flush().unwrap();
        }

        assert!(
            !d3_path.exists(),
            "when neither fulltext.tidx nor vectors.thnsw loaded, deleting Alice must remove vectors_d3.thnsw"
        );
    }
}

fn flip_middle_byte(path: &std::path::Path) {
    let mut bytes = fs::read(path).expect("read target index file");
    assert!(!bytes.is_empty(), "{} must be non-empty", path.display());
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(path, &bytes).expect("write damaged index file");
}

fn unit_vec_128(hot_idx: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; 128];
    v[hot_idx] = 1.0;
    v
}

#[test]
fn damaged_vector_partition_preserves_good_widths_on_object_store_primary_and_read_only() {
    use std::path::Path;
    use trajectdb::crypto::aead::derive_key_from_secret;

    let dir = TempDirGuard::new("damaged_part_keep_good");
    let emb_d3 = vec![0.8f32, 0.6f32, 0.0f32];
    let emb_d3_new = vec![0.0f32, 0.6f32, 0.8f32];
    let emb_d4 = vec![0.0f32, 0.8f32, 0.6f32, 0.0f32];
    let emb_d4_new = vec![0.6f32, 0.0f32, 0.0f32, 0.8f32];

    for (label, damaged_file, damaged_dim) in [
        ("damage_d3", "vectors_d3.thnsw", 3usize),
        ("damage_d4", "vectors_d4.thnsw", 4usize),
    ] {
        let case_root = dir.0.join(label);
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let open_primary = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = format!("step3_{label}");
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };

        let t_d3 = TraceId::new_random();
        let s_d3 = SpanId::new_random();
        let t_d4 = TraceId::new_random();
        let s_d4 = SpanId::new_random();
        let t_new = TraceId::new_random();
        let s_new = SpanId::new_random();

        {
            let db = open_primary(&data_dir);
            db.ingest_span(mk_large_vec_test_span(
                t_d3,
                s_d3,
                "seed_d3",
                emb_d3.clone(),
                1_700_000_000_100_000_000,
            ))
            .unwrap();
            db.ingest_span(mk_large_vec_test_span(
                t_d4,
                s_d4,
                "seed_d4",
                emb_d4.clone(),
                1_700_000_000_101_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }

        let idx_dir = data_dir.join("indexes");
        assert!(idx_dir.join("vectors_d3.thnsw").exists());
        assert!(idx_dir.join("vectors_d4.thnsw").exists());
        flip_middle_byte(&idx_dir.join(damaged_file));

        let (good_q, good_t, good_s, bad_old_q, new_emb) = if damaged_dim == 3 {
            (&emb_d4, t_d4, s_d4, &emb_d3, &emb_d3_new)
        } else {
            (&emb_d3, t_d3, s_d3, &emb_d4, &emb_d4_new)
        };

        // Read-only also skips the damaged partition and keeps the good sibling width.
        {
            let mut cfg = DbConfig::new(&data_dir);
            cfg.read_only = true;
            cfg.async_secondary_indexing = false;
            let db_ro = TrajectDb::open(cfg).unwrap();
            assert_vector_hit_found(&db_ro, good_q, good_t, good_s, &format!("{label}/ro_good"));
            assert!(
                db_ro.search_vector_raw(bad_old_q, 5).unwrap().is_empty(),
                "{label}: read_only damaged width must stay empty (not error)"
            );
        }

        // Open object_store_primary: good width found at once, clean flush + reopen preserves it.
        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(&db, good_q, good_t, good_s, &format!("{label}/open_good"));
            assert!(
                db.search_vector_raw(bad_old_q, 5).unwrap().is_empty(),
                "{label}: damaged width must return empty hits, not error"
            );
            db.flush().unwrap();
        }
        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(
                &db,
                good_q,
                good_t,
                good_s,
                &format!("{label}/after_clean_flush_good"),
            );
            db.ingest_span(mk_large_vec_test_span(
                t_new,
                s_new,
                "new_span_on_damaged_width",
                new_emb.clone(),
                1_700_000_000_105_000_000,
            ))
            .unwrap();
            assert_vector_hit_found(
                &db,
                good_q,
                good_t,
                good_s,
                &format!("{label}/after_write_good"),
            );
            assert_vector_hit_found(
                &db,
                new_emb,
                t_new,
                s_new,
                &format!("{label}/after_write_new_bad_width"),
            );
            db.flush().unwrap();
        }

        // Reopen after dirty flush: both the preserved good width and new span on the damaged width remain found.
        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(
                &db,
                good_q,
                good_t,
                good_s,
                &format!("{label}/reopen_good"),
            );
            assert_vector_hit_found(
                &db,
                new_emb,
                t_new,
                s_new,
                &format!("{label}/reopen_new_bad_width"),
            );
        }
    }

    // With a key and intact fulltext.tidx (need_full_rebuild == false), a damaged width file still
    // refuses startup on both object_store_primary and read_only and names the file.
    {
        let case_root = dir.0.join("keyed_refuses_when_fulltext_intact");
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let key = derive_key_from_secret("step3-keyed-refusal-key");

        {
            let mut cfg = DbConfig::new(&data_dir);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = "step3_keyed_refusal".into();
            cfg.object_store_primary = true;
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            let db = TrajectDb::open(cfg).unwrap();
            db.ingest_span(mk_large_vec_test_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "k_d3",
                emb_d3.clone(),
                1_700_000_000_110_000_000,
            ))
            .unwrap();
            db.ingest_span(mk_large_vec_test_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "k_d4",
                emb_d4.clone(),
                1_700_000_000_111_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }

        flip_middle_byte(&data_dir.join("indexes").join("vectors_d3.thnsw"));

        {
            let mut cfg = DbConfig::new(&data_dir);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = "step3_keyed_refusal".into();
            cfg.object_store_primary = true;
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            let err = TrajectDb::open(cfg)
                .err()
                .expect("keyed object_store_primary must refuse damaged partition when fulltext is intact");
            assert!(
                err.to_string().contains("vectors_d3.thnsw"),
                "expected error naming vectors_d3.thnsw, got: {err}"
            );
        }
        {
            let mut cfg = DbConfig::new(&data_dir);
            cfg.read_only = true;
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            let err = TrajectDb::open(cfg)
                .err()
                .expect("keyed read_only must refuse damaged partition when fulltext is intact");
            assert!(
                err.to_string().contains("vectors_d3.thnsw"),
                "expected error naming vectors_d3.thnsw, got: {err}"
            );
        }
    }
}

#[test]
fn damaged_primary_or_fulltext_preserves_vector_partitions_on_object_store_primary() {
    use std::path::Path;
    use trajectdb::crypto::aead::{derive_key_from_secret, is_aead_envelope};

    #[derive(Clone, Copy)]
    enum Fault {
        FlipVectorsThnsw,
        FlipFulltextTidx,
        DeleteFulltextTidx,
    }

    let dir = TempDirGuard::new("damaged_primary_ft_keep_parts");
    let key = derive_key_from_secret("step3-damaged-primary-ft-key");
    let emb_d3 = vec![0.8f32, 0.6f32, 0.0f32];
    let emb_d4 = vec![0.0f32, 0.8f32, 0.6f32, 0.0f32];
    let emb_128_seed = unit_vec_128(1);
    let emb_128_new = unit_vec_128(42);

    for (label, fault, use_key) in [
        ("flip_vectors_plain", Fault::FlipVectorsThnsw, false),
        ("flip_fulltext_plain", Fault::FlipFulltextTidx, false),
        ("delete_fulltext_plain", Fault::DeleteFulltextTidx, false),
        ("delete_fulltext_keyed", Fault::DeleteFulltextTidx, true),
    ] {
        let case_root = dir.0.join(label);
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let open_primary = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = format!("step3_{label}");
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            if use_key {
                cfg.key_ring = Some(KeyRing::new(1, key));
            }
            TrajectDb::open(cfg).unwrap()
        };

        let t_128_seed = TraceId::new_random();
        let s_128_seed = SpanId::new_random();
        let t_d3 = TraceId::new_random();
        let s_d3 = SpanId::new_random();
        let t_d4 = TraceId::new_random();
        let s_d4 = SpanId::new_random();
        let t_128_new = TraceId::new_random();
        let s_128_new = SpanId::new_random();

        {
            let db = open_primary(&data_dir);
            db.ingest_span(mk_large_vec_test_span(
                t_128_seed,
                s_128_seed,
                "seed_128",
                emb_128_seed.clone(),
                1_700_000_000_200_000_000,
            ))
            .unwrap();
            db.ingest_span(mk_large_vec_test_span(
                t_d3,
                s_d3,
                "seed_d3",
                emb_d3.clone(),
                1_700_000_000_201_000_000,
            ))
            .unwrap();
            db.ingest_span(mk_large_vec_test_span(
                t_d4,
                s_d4,
                "seed_d4",
                emb_d4.clone(),
                1_700_000_000_202_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }

        let idx_dir = data_dir.join("indexes");
        match fault {
            Fault::FlipVectorsThnsw => flip_middle_byte(&idx_dir.join("vectors.thnsw")),
            Fault::FlipFulltextTidx => flip_middle_byte(&idx_dir.join("fulltext.tidx")),
            Fault::DeleteFulltextTidx => fs::remove_file(idx_dir.join("fulltext.tidx")).unwrap(),
        }

        // Local read-only also loads widths 3 and 4 when vectors.thnsw still exists.
        {
            let mut cfg = DbConfig::new(&data_dir);
            cfg.read_only = true;
            cfg.async_secondary_indexing = false;
            if use_key {
                cfg.key_ring = Some(KeyRing::new(1, key));
            }
            let db_ro = TrajectDb::open(cfg).unwrap();
            assert_vector_hit_found(&db_ro, &emb_d3, t_d3, s_d3, &format!("{label}/ro_d3"));
            assert_vector_hit_found(&db_ro, &emb_d4, t_d4, s_d4, &format!("{label}/ro_d4"));
        }

        // Open object_store_primary: widths 3 and 4 found at once; new 128-wide span found at once and across flush+reopen.
        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(&db, &emb_d3, t_d3, s_d3, &format!("{label}/open_d3"));
            assert_vector_hit_found(&db, &emb_d4, t_d4, s_d4, &format!("{label}/open_d4"));
            db.ingest_span(mk_large_vec_test_span(
                t_128_new,
                s_128_new,
                "new_128",
                emb_128_new.clone(),
                1_700_000_000_210_000_000,
            ))
            .unwrap();
            assert_vector_hit_found(
                &db,
                &emb_128_new,
                t_128_new,
                s_128_new,
                &format!("{label}/open_new_128"),
            );
            db.flush().unwrap();
        }

        if use_key {
            for fname in ["vectors.thnsw", "vectors_d3.thnsw", "vectors_d4.thnsw"] {
                let p = idx_dir.join(fname);
                assert!(
                    is_aead_envelope(&fs::read(&p).unwrap()),
                    "{label}: {fname} must stay AEAD-encrypted after flush"
                );
            }
        }

        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(&db, &emb_d3, t_d3, s_d3, &format!("{label}/reopen_d3"));
            assert_vector_hit_found(&db, &emb_d4, t_d4, s_d4, &format!("{label}/reopen_d4"));
            assert_vector_hit_found(
                &db,
                &emb_128_new,
                t_128_new,
                s_128_new,
                &format!("{label}/reopen_new_128"),
            );
        }
    }
}

#[test]
fn keyed_missing_fulltext_damaged_partition_starts_missing_thnsw_skips_and_ordinary_rebuilds() {
    use std::path::Path;
    use trajectdb::crypto::aead::derive_key_from_secret;

    let dir = TempDirGuard::new("step3_keyed_missing_thnsw_ordinary");
    let key = derive_key_from_secret("step3-keyed-missing-fulltext-key");
    let kr = KeyRing::new(1, key);
    let emb_d3 = vec![0.8f32, 0.6f32, 0.0f32];
    let emb_d3_new = vec![0.0f32, 0.6f32, 0.8f32];
    let emb_d4 = vec![0.0f32, 0.8f32, 0.6f32, 0.0f32];
    let emb_128 = unit_vec_128(7);

    // 1. With a key, without `fulltext.tidx`, and with a damaged `vectors_d3.thnsw` (both an
    //    AEAD-corrupted file and an encrypted truncated graph payload): the server starts, keeps
    //    good sibling width 4, and stays healthy across flush + reopen.
    for damage_kind in ["flip_ciphertext", "encrypted_corrupt_payload"] {
        let case_root = dir.0.join(format!("keyed_no_ft_{damage_kind}"));
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let open_primary = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = format!("step3_no_ft_{damage_kind}");
            cfg.object_store_primary = true;
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };

        let t_d3 = TraceId::new_random();
        let s_d3 = SpanId::new_random();
        let t_d4 = TraceId::new_random();
        let s_d4 = SpanId::new_random();
        let t_d3_new = TraceId::new_random();
        let s_d3_new = SpanId::new_random();

        {
            let db = open_primary(&data_dir);
            db.ingest_span(mk_large_vec_test_span(
                t_d3,
                s_d3,
                "k_seed_d3",
                emb_d3.clone(),
                1_700_000_000_300_000_000,
            ))
            .unwrap();
            db.ingest_span(mk_large_vec_test_span(
                t_d4,
                s_d4,
                "k_seed_d4",
                emb_d4.clone(),
                1_700_000_000_301_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }

        let idx_dir = data_dir.join("indexes");
        fs::remove_file(idx_dir.join("fulltext.tidx")).unwrap();
        if damage_kind == "flip_ciphertext" {
            flip_middle_byte(&idx_dir.join("vectors_d3.thnsw"));
        } else {
            let sealed_bad = kr
                .encrypt(b"trajectdb:idx:hnsw", b"THN3bad")
                .expect("seal bad payload");
            fs::write(idx_dir.join("vectors_d3.thnsw"), &sealed_bad).unwrap();
        }

        // object_store_primary starts, finds width 4 at once, accepts a new width-3 span, and
        // survives flush + reopen cleanly (now with fulltext.tidx recreated).
        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(
                &db,
                &emb_d4,
                t_d4,
                s_d4,
                &format!("{damage_kind}/open_d4"),
            );
            assert!(db.search_vector_raw(&emb_d3, 5).unwrap().is_empty());
            db.ingest_span(mk_large_vec_test_span(
                t_d3_new,
                s_d3_new,
                "k_new_d3",
                emb_d3_new.clone(),
                1_700_000_000_305_000_000,
            ))
            .unwrap();
            assert_vector_hit_found(
                &db,
                &emb_d3_new,
                t_d3_new,
                s_d3_new,
                &format!("{damage_kind}/open_new_d3"),
            );
            db.flush().unwrap();
        }
        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(
                &db,
                &emb_d4,
                t_d4,
                s_d4,
                &format!("{damage_kind}/reopen_d4"),
            );
            assert_vector_hit_found(
                &db,
                &emb_d3_new,
                t_d3_new,
                s_d3_new,
                &format!("{damage_kind}/reopen_new_d3"),
            );
        }
    }

    // 1b. Pure local read_only=true (object_store_primary=false) with key, local segments,
    //     missing fulltext.tidx, and damaged vectors_d3.thnsw (both damage kinds) also starts and keeps width 4.
    for damage_kind in ["flip_ciphertext", "encrypted_corrupt_payload"] {
        let local_dir = dir.0.join(format!("local_ro_keyed_no_ft_{damage_kind}"));
        fs::create_dir_all(&local_dir).unwrap();
        let t_d3 = TraceId::new_random();
        let s_d3 = SpanId::new_random();
        let t_d4 = TraceId::new_random();
        let s_d4 = SpanId::new_random();
        {
            let mut cfg = DbConfig::new(&local_dir);
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            let db = TrajectDb::open(cfg).unwrap();
            db.ingest_span(mk_large_vec_test_span(
                t_d3,
                s_d3,
                "local_ro_d3",
                emb_d3.clone(),
                1_700_000_000_310_000_000,
            ))
            .unwrap();
            db.ingest_span(mk_large_vec_test_span(
                t_d4,
                s_d4,
                "local_ro_d4",
                emb_d4.clone(),
                1_700_000_000_311_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }
        let idx_dir = local_dir.join("indexes");
        fs::remove_file(idx_dir.join("fulltext.tidx")).unwrap();
        if damage_kind == "flip_ciphertext" {
            flip_middle_byte(&idx_dir.join("vectors_d3.thnsw"));
        } else {
            let sealed_bad = kr
                .encrypt(b"trajectdb:idx:hnsw", b"THN3bad")
                .expect("seal bad payload");
            fs::write(idx_dir.join("vectors_d3.thnsw"), &sealed_bad).unwrap();
        }
        {
            let mut cfg = DbConfig::new(&local_dir);
            cfg.read_only = true;
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            let db_ro = TrajectDb::open(cfg).unwrap();
            assert_vector_hit_found(
                &db_ro,
                &emb_d4,
                t_d4,
                s_d4,
                &format!("local_ro_keyed_no_ft_{damage_kind}/d4"),
            );
            assert!(db_ro.search_vector_raw(&emb_d3, 5).unwrap().is_empty());
        }
    }

    // 2. Without `vectors.thnsw`, NO width file is loaded on read_only or object_store_primary
    //    (with or without a key), even if valid `vectors_d*.thnsw` files remain on disk.
    for (label, use_key) in [("missing_thnsw_plain", false), ("missing_thnsw_keyed", true)] {
        let case_root = dir.0.join(label);
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let open_primary = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = format!("step3_{label}");
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            if use_key {
                cfg.key_ring = Some(KeyRing::new(1, key));
            }
            TrajectDb::open(cfg).unwrap()
        };

        {
            let db = open_primary(&data_dir);
            db.ingest_span(mk_large_vec_test_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "no_thnsw_d3",
                emb_d3.clone(),
                1_700_000_000_320_000_000,
            ))
            .unwrap();
            db.ingest_span(mk_large_vec_test_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "no_thnsw_d4",
                emb_d4.clone(),
                1_700_000_000_321_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }

        let idx_dir = data_dir.join("indexes");
        assert!(idx_dir.join("vectors_d3.thnsw").exists());
        assert!(idx_dir.join("vectors_d4.thnsw").exists());
        fs::remove_file(idx_dir.join("vectors.thnsw")).unwrap();

        {
            let mut cfg = DbConfig::new(&data_dir);
            cfg.read_only = true;
            cfg.async_secondary_indexing = false;
            if use_key {
                cfg.key_ring = Some(KeyRing::new(1, key));
            }
            let db_ro = TrajectDb::open(cfg).unwrap();
            assert!(
                db_ro.search_vector_raw(&emb_d3, 5).unwrap().is_empty(),
                "{label}/ro: width 3 must not load without vectors.thnsw"
            );
            assert!(
                db_ro.search_vector_raw(&emb_d4, 5).unwrap().is_empty(),
                "{label}/ro: width 4 must not load without vectors.thnsw"
            );
        }
        {
            let db = open_primary(&data_dir);
            assert!(
                db.search_vector_raw(&emb_d3, 5).unwrap().is_empty(),
                "{label}/osp: width 3 must not load without vectors.thnsw"
            );
            assert!(
                db.search_vector_raw(&emb_d4, 5).unwrap().is_empty(),
                "{label}/osp: width 4 must not load without vectors.thnsw"
            );
        }
    }

    // 2b. Even with zero flushed span segments, a leftover `vectors_d3.thnsw` without
    //     `vectors.thnsw` must not be loaded on read_only or object_store_primary.
    {
        let case_root = dir.0.join("missing_thnsw_empty_segments");
        let seed_dir = case_root.join("seed");
        let empty_dir = case_root.join("empty_store");
        let obj_dir = case_root.join("obj_store");
        fs::create_dir_all(&seed_dir).unwrap();
        fs::create_dir_all(&empty_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        {
            let mut cfg = DbConfig::new(&seed_dir);
            cfg.async_secondary_indexing = false;
            let db = TrajectDb::open(cfg).unwrap();
            db.ingest_span(mk_large_vec_test_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "seed_leftover_d3",
                emb_d3.clone(),
                1_700_000_000_330_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }
        let d3_bytes = fs::read(seed_dir.join("indexes").join("vectors_d3.thnsw")).unwrap();
        {
            let mut cfg = DbConfig::new(&empty_dir);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = "step3_empty_segs".into();
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            let _db = TrajectDb::open(cfg).unwrap();
        }
        let empty_idx = empty_dir.join("indexes");
        fs::create_dir_all(&empty_idx).unwrap();
        let _ = fs::remove_file(empty_idx.join("vectors.thnsw"));
        fs::write(empty_idx.join("vectors_d3.thnsw"), &d3_bytes).unwrap();
        {
            let mut cfg = DbConfig::new(&empty_dir);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = "step3_empty_segs".into();
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            let db = TrajectDb::open(cfg).unwrap();
            assert!(
                db.search_vector_raw(&emb_d3, 5).unwrap().is_empty(),
                "empty_segments/osp: leftover width 3 must not load without vectors.thnsw"
            );
        }
        {
            let mut cfg = DbConfig::new(&empty_dir);
            cfg.read_only = true;
            cfg.async_secondary_indexing = false;
            let db_ro = TrajectDb::open(cfg).unwrap();
            assert!(
                db_ro.search_vector_raw(&emb_d3, 5).unwrap().is_empty(),
                "empty_segments/ro: leftover width 3 must not load without vectors.thnsw"
            );
        }
    }

    // 3. An ordinary writable server without a key rebuilds from segments when a partition file is
    //    damaged (recovering the damaged width too) across open, flush, and reopen.
    {
        let data_dir = dir.0.join("ordinary_plain_rebuilds");
        fs::create_dir_all(&data_dir).unwrap();
        let open_local = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };

        let t_128 = TraceId::new_random();
        let s_128 = SpanId::new_random();
        let t_d3 = TraceId::new_random();
        let s_d3 = SpanId::new_random();
        let t_d4 = TraceId::new_random();
        let s_d4 = SpanId::new_random();

        {
            let db = open_local(&data_dir);
            db.ingest_span(mk_large_vec_test_span(
                t_128,
                s_128,
                "ord_128",
                emb_128.clone(),
                1_700_000_000_340_000_000,
            ))
            .unwrap();
            db.ingest_span(mk_large_vec_test_span(
                t_d3,
                s_d3,
                "ord_d3",
                emb_d3.clone(),
                1_700_000_000_341_000_000,
            ))
            .unwrap();
            db.ingest_span(mk_large_vec_test_span(
                t_d4,
                s_d4,
                "ord_d4",
                emb_d4.clone(),
                1_700_000_000_342_000_000,
            ))
            .unwrap();
            db.flush().unwrap();
        }

        flip_middle_byte(&data_dir.join("indexes").join("vectors_d3.thnsw"));

        {
            let db = open_local(&data_dir);
            assert_vector_hit_found(&db, &emb_128, t_128, s_128, "ordinary/open_128");
            assert_vector_hit_found(&db, &emb_d3, t_d3, s_d3, "ordinary/open_d3");
            assert_vector_hit_found(&db, &emb_d4, t_d4, s_d4, "ordinary/open_d4");
            db.flush().unwrap();
        }
        {
            let db = open_local(&data_dir);
            assert_vector_hit_found(&db, &emb_128, t_128, s_128, "ordinary/reopen_128");
            assert_vector_hit_found(&db, &emb_d3, t_d3, s_d3, "ordinary/reopen_d3");
            assert_vector_hit_found(&db, &emb_d4, t_d4, s_d4, "ordinary/reopen_d4");
        }
    }
}

fn run_delete_user_nobody_preserves_width_case(case_label: &str, cut_vectors_instead: bool) {
    use std::path::Path;
    use trajectdb::model::span::{SpanKind, SpanStatus};

    let dir = TempDirGuard::new(&format!("del_nobody_{case_label}"));
    let obj_dir = dir.0.join("obj_store");
    let data_dir = dir.0.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = format!("del_nobody_{case_label}");
    let open_primary = |d: &Path| {
        let mut cfg = DbConfig::new(d);
        cfg.cold_store = Some(store.clone());
        cfg.object_store_prefix = prefix.clone();
        cfg.object_store_primary = true;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let mk_user_span = |user_id: &str, tid: TraceId, sid: SpanId, name: &str, emb: Vec<f32>, ts: u64| Span {
        trace_id: tid,
        span_id: sid,
        user_id: user_id.into(),
        name: name.into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: ts,
        end_ns: ts + 1_000_000,
        embedding: Some(emb),
        ..Span::default()
    };

    let t_a = TraceId::new_random();
    let s_a = SpanId::new_random();
    let emb_a = vec![1.0f32, 0.0f32, 0.0f32];
    let t_b = TraceId::new_random();
    let s_b = SpanId::new_random();
    let emb_b = vec![0.0f32, 1.0f32, 0.0f32];
    let q_128 = vec![1.0f32; 128];

    {
        let db = open_primary(&data_dir);
        db.ingest_span(mk_user_span("alice", t_a, s_a, "alice_a", emb_a.clone(), 1_700_000_000_400_000_000))
            .unwrap();
        db.flush().unwrap();
        assert!(
            db.search_vector_raw(&q_128, 5).unwrap().is_empty(),
            "{case_label}: primary 128-wide index must stay empty"
        );
    }

    let idx_dir = data_dir.join("indexes");
    let d3_path = idx_dir.join("vectors_d3.thnsw");
    assert!(d3_path.exists(), "{case_label}: vectors_d3.thnsw must exist after first flush");

    if cut_vectors_instead {
        let thnsw_path = idx_dir.join("vectors.thnsw");
        let raw = fs::read(&thnsw_path).unwrap();
        assert!(raw.len() >= 2);
        fs::write(&thnsw_path, &raw[..raw.len() / 2]).unwrap();
    } else {
        fs::remove_file(idx_dir.join("fulltext.tidx")).unwrap();
    }

    {
        let db = open_primary(&data_dir);
        assert_vector_hit_found(&db, &emb_a, t_a, s_a, &format!("{case_label}/open_a"));

        db.ingest_span(mk_user_span("alice", t_b, s_b, "alice_b", emb_b.clone(), 1_700_000_000_401_000_000))
            .unwrap();
        db.flush().unwrap();

        db.query("DELETE USER 'nobody'").unwrap();
        db.flush().unwrap();

        assert!(
            d3_path.exists(),
            "{case_label}: vectors_d3.thnsw must survive DELETE USER 'nobody' and flush"
        );
        assert_vector_hit_found(&db, &emb_a, t_a, s_a, &format!("{case_label}/after_delete_a"));
        assert_vector_hit_found(&db, &emb_b, t_b, s_b, &format!("{case_label}/after_delete_b"));
    }

    {
        let db = open_primary(&data_dir);
        assert!(
            d3_path.exists(),
            "{case_label}: vectors_d3.thnsw must still exist on reopen"
        );
        assert_vector_hit_found(&db, &emb_a, t_a, s_a, &format!("{case_label}/reopen_a"));
        assert_vector_hit_found(&db, &emb_b, t_b, s_b, &format!("{case_label}/reopen_b"));

        // Re-running DELETE USER after reopen confirms the flushed stamp matches both files.
        db.query("DELETE USER 'nobody'").unwrap();
        db.flush().unwrap();
        assert!(d3_path.exists(), "{case_label}: vectors_d3.thnsw must survive second DELETE USER");
        assert_vector_hit_found(&db, &emb_a, t_a, s_a, &format!("{case_label}/reopen_after_delete_a"));
        assert_vector_hit_found(&db, &emb_b, t_b, s_b, &format!("{case_label}/reopen_after_delete_b"));
    }
}

#[test]
fn delete_user_nobody_preserves_width_after_missing_fulltext() {
    run_delete_user_nobody_preserves_width_case("missing_fulltext", false);
}

#[test]
fn delete_user_nobody_preserves_width_after_truncated_vectors() {
    run_delete_user_nobody_preserves_width_case("truncated_vectors", true);
}

#[test]
fn delete_user_bob_preserves_alice_after_partial_primary_index_failure() {
    use std::path::Path;
    use trajectdb::model::span::{SpanKind, SpanStatus};

    let dir = TempDirGuard::new("del_bob_keep_alice");
    let mk_user_span = |user_id: &str, tid: TraceId, sid: SpanId, name: &str, emb: Vec<f32>, ts: u64| Span {
        trace_id: tid,
        span_id: sid,
        user_id: user_id.into(),
        name: name.into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: ts,
        end_ns: ts + 1_000_000,
        embedding: Some(emb),
        ..Span::default()
    };

    for (case_label, cut_vectors_instead) in [
        ("missing_fulltext", false),
        ("truncated_vectors", true),
    ] {
        let case_root = dir.0.join(case_label);
        let obj_dir = case_root.join("obj_store");
        let data_dir = case_root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let prefix = format!("del_bob_{case_label}");
        let open_primary = |d: &Path| {
            let mut cfg = DbConfig::new(d);
            cfg.cold_store = Some(store.clone());
            cfg.object_store_prefix = prefix.clone();
            cfg.object_store_primary = true;
            cfg.async_secondary_indexing = false;
            TrajectDb::open(cfg).unwrap()
        };

        let t_a = TraceId::new_random();
        let s_a = SpanId::new_random();
        let emb_a = vec![1.0f32, 0.0f32, 0.0f32];
        let t_b = TraceId::new_random();
        let s_b = SpanId::new_random();
        let emb_b = vec![0.0f32, 1.0f32, 0.0f32];
        let t_bob = TraceId::new_random();
        let s_bob = SpanId::new_random();
        let emb_bob = vec![0.0f32, 0.0f32, 1.0f32];
        let q_128 = vec![1.0f32; 128];

        {
            let db = open_primary(&data_dir);
            db.ingest_span(mk_user_span("alice", t_a, s_a, "alice_a", emb_a.clone(), 1_700_000_000_410_000_000))
                .unwrap();
            db.flush().unwrap();
            db.ingest_span(mk_user_span("bob", t_bob, s_bob, "bob_span", emb_bob.clone(), 1_700_000_000_411_000_000))
                .unwrap();
            db.flush().unwrap();
            assert!(
                db.search_vector_raw(&q_128, 5).unwrap().is_empty(),
                "{case_label}: primary 128-wide index must stay empty"
            );
        }

        let idx_dir = data_dir.join("indexes");
        let d3_path = idx_dir.join("vectors_d3.thnsw");
        assert!(d3_path.exists());

        if cut_vectors_instead {
            let thnsw_path = idx_dir.join("vectors.thnsw");
            let raw = fs::read(&thnsw_path).unwrap();
            assert!(raw.len() >= 2);
            fs::write(&thnsw_path, &raw[..raw.len() / 2]).unwrap();
        } else {
            fs::remove_file(idx_dir.join("fulltext.tidx")).unwrap();
        }

        {
            let db = open_primary(&data_dir);
            assert_vector_hit_found(&db, &emb_a, t_a, s_a, &format!("{case_label}/open_alice_a"));
            assert_vector_hit_found(&db, &emb_bob, t_bob, s_bob, &format!("{case_label}/open_bob"));

            db.ingest_span(mk_user_span("alice", t_b, s_b, "alice_b", emb_b.clone(), 1_700_000_000_412_000_000))
                .unwrap();
            db.flush().unwrap();

            db.query("DELETE USER 'bob'").unwrap();
            db.flush().unwrap();

            assert!(d3_path.exists(), "{case_label}: vectors_d3.thnsw must survive DELETE USER 'bob'");
            let bob_hits = db.search_vector_raw(&emb_bob, 5).unwrap();
            assert!(
                !bob_hits.iter().any(|h| h.trace_id == t_bob && h.span_id == s_bob),
                "{case_label}: bob must not be found after DELETE USER 'bob', got {bob_hits:?}"
            );
            assert_vector_hit_found(&db, &emb_a, t_a, s_a, &format!("{case_label}/after_del_bob_alice_a"));
            assert_vector_hit_found(&db, &emb_b, t_b, s_b, &format!("{case_label}/after_del_bob_alice_b"));
        }

        {
            let db = open_primary(&data_dir);
            assert!(d3_path.exists(), "{case_label}: vectors_d3.thnsw must exist on reopen");
            let bob_hits = db.search_vector_raw(&emb_bob, 5).unwrap();
            assert!(
                !bob_hits.iter().any(|h| h.trace_id == t_bob && h.span_id == s_bob),
                "{case_label}: bob must stay absent after reopen, got {bob_hits:?}"
            );
            assert_vector_hit_found(&db, &emb_a, t_a, s_a, &format!("{case_label}/reopen_alice_a"));
            assert_vector_hit_found(&db, &emb_b, t_b, s_b, &format!("{case_label}/reopen_alice_b"));
        }
    }
}
