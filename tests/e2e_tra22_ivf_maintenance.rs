//! TRA-22 standalone regression suite (public API that predates the fix):
//! 1. Maintenance (`VACUUM`, `COMPACT`, `DELETE USER`, `PURGE TRACE`, SQL `DELETE`) preserves
//!    admin-built vectors and scales > 50k without deleting `.tivf`.
//! 2. Crash probe (Verdict Check #3): saving `vectors.tivf` before `delete_user_data("u2")`
//!    (both partial-segment and whole-segment) and before SQL `DELETE` + `VACUUM`, restoring the
//!    pre-delete `vectors.tivf` after drop, and reopening MUST compact out all `u2` IDs!
//! 3. `rabitq_bits` 2 & 4 + KMS master key + `n * dim > 500k` (`use_raw_tv01`) + reopen (Check #4).
//! 4. `object_store_primary = true` writer: build, `DELETE USER 'nobody'`, drop without flush,
//!    reopen -> `vectors.tivf` MUST survive and remain searchable (Check #5).
//! 5. `chmod 0500 indexes/` + `delete_user_data("u1")` -> MUST fail loudly (`Err`), install fresh
//!    BM25/HNSW, drop in-memory IVF so `search_vector_ivf` never returns `u1`, and recover full
//!    compacted index after `chmod 0700 indexes/` + reopen (Check #6).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfQuantBits, IvfVectorItem};
use trajectdb::storage::object_store::LocalFsObjectStore;
use trajectdb::storage::tiering::RetentionPolicy;
use trajectdb::storage::vector::DistanceMetric;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra22_{prefix}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        // Ensure read-only subdirs (e.g. chmod 0500 indexes/) are restored before cleanup
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let idx = self.0.join("indexes");
            if idx.exists() {
                let _ = fs::set_permissions(&idx, fs::Permissions::from_mode(0o700));
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unit_vec(dim: usize, hot_idx: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; dim];
    v[hot_idx % dim] = 1.0;
    v
}

fn make_span(tid: TraceId, sid: SpanId, user: &str, name: &str, vec: Vec<f32>, ts: u64) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.to_string(),
        kind: SpanKind::Llm,
        user_id: user.to_string(),
        output_text: format!("payload for {user} {name}"),
        embedding: Some(vec),
        status: SpanStatus::Ok,
        start_ns: 1_700_000_000_000_000_000 + ts,
        end_ns: 1_700_000_000_000_010_000 + ts,
        ..Span::default()
    }
}

fn ivf_cfg(dim: usize, bits: IvfQuantBits, kr: Option<KeyRing>) -> IvfBuildConfig {
    IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 4,
        kmeans_iters: 3,
        store_exact_f32: true,
        seed: 7,
        rabitq_bits: bits,
        rot_seed: 13,
        key_ring: kr,
    }
}

fn make_test_keyring() -> KeyRing {
    KeyRing::new(1, [0xA5u8; 32])
}

/// The build-before-install hook is process-global. Tests that install it hold this lock so
/// they cannot replace each other's hook when the suite runs them on parallel threads.
static IVF_BUILD_HOOK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Local-disk object store whose writes or reads can be switched to fail.
mod toggle_store {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    use trajectdb::error::{DbError, Result as DbResult};
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    pub struct ToggleColdStore {
        inner: LocalFsObjectStore,
        pub fail_put: AtomicBool,
        pub fail_get: AtomicBool,
    }

    impl ToggleColdStore {
        pub fn new(dir: &Path) -> Self {
            Self {
                inner: LocalFsObjectStore::new(dir).unwrap(),
                fail_put: AtomicBool::new(false),
                fail_get: AtomicBool::new(false),
            }
        }
    }

    impl ObjectStore for ToggleColdStore {
        fn put(&self, key: &str, data: &[u8]) -> DbResult<()> {
            if self.fail_put.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold PUT failure".into()));
            }
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> DbResult<bool> {
            if self.fail_put.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold PUT failure".into()));
            }
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> DbResult<Vec<u8>> {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold GET failure".into()));
            }
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> DbResult<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> DbResult<Vec<u8>> {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold GET range failure".into()));
            }
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> DbResult<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> DbResult<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> DbResult<Vec<String>> {
            self.inner.list(prefix)
        }
    }
}

#[test]
fn tra22_crash_probe_restored_tivf_after_gdpr_whole_segment_and_sql_delete_vacuum() {
    let dim = 16;
    let u1_vec = unit_vec(dim, 0);
    let u2_vec = unit_vec(dim, 1);
    let admin_vec = unit_vec(dim, 2);

    // Helper running all 3 crash-probe modes:
    //   "partial_gdpr": u1 & u2 share a segment; delete_user_data("u2")
    //   "whole_seg_gdpr": u2 owns its own flushed segment (unlinked completely); delete_user_data("u2")
    //   "sql_delete_vacuum": SQL `DELETE FROM spans WHERE user_id = 'u2'` + `VACUUM`
    for mode in ["partial_gdpr", "whole_seg_gdpr", "sql_delete_vacuum"] {
        let dir = TempDirGuard::new(mode);
        let bak_tivf = dir.0.join("vectors.tivf.bak");
        let u2_sids: HashSet<SpanId>;
        let admin_sid = SpanId::new_random();
        let u1_sid = SpanId::new_random();

        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
            let t_u1 = TraceId::new_random();
            let t_u2 = TraceId::new_random();
            let mut items = Vec::new();
            let mut u2_ids_local = HashSet::new();

            let sp_u1 = make_span(t_u1, u1_sid, "u1", "u1_keep", u1_vec.clone(), 1);
            items.push(IvfVectorItem {
                trace_id: t_u1,
                span_id: u1_sid,
                tenant_id: String::new(),
                vector: u1_vec.clone(),
            });
            db.ingest_span(sp_u1).unwrap();
            if mode == "whole_seg_gdpr" {
                db.flush().unwrap(); // u1 gets segment 1; u2 will own segment 2 completely!
            }

            let mut u2_spans = Vec::new();
            for i in 0..4u64 {
                let sid = SpanId::new_random();
                u2_ids_local.insert(sid);
                u2_spans.push(make_span(t_u2, sid, "u2", &format!("u2_{i}"), u2_vec.clone(), 10 + i));
                items.push(IvfVectorItem {
                    trace_id: t_u2,
                    span_id: sid,
                    tenant_id: String::new(),
                    vector: u2_vec.clone(),
                });
            }
            u2_sids = u2_ids_local;
            db.ingest_spans(u2_spans).unwrap();
            db.flush().unwrap();

            // Admin-only vector (no backing span in `spans`!)
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: admin_vec.clone(),
            });
            db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
                .unwrap();

            // Copy pre-delete `vectors.tivf` aside to simulate crash BEFORE `.tivf` rename!
            let tivf_path = dir.0.join("indexes").join("vectors.tivf");
            fs::copy(&tivf_path, &bak_tivf).unwrap();

            match mode {
                "partial_gdpr" | "whole_seg_gdpr" => {
                    db.delete_user_data("u2").unwrap();
                }
                "sql_delete_vacuum" => {
                    db.query("DELETE FROM spans WHERE user_id = 'u2'").unwrap();
                    db.query("VACUUM").unwrap();
                }
                _ => unreachable!(),
            }
            // Drop WITHOUT extra flush!
        }

        // Overwrite `vectors.tivf` with the saved pre-delete copy to simulate crash between
        // segment deletion and `.tivf` compaction!
        let tivf_path = dir.0.join("indexes").join("vectors.tivf");
        fs::copy(&bak_tivf, &tivf_path).unwrap();

        // Reopen: MUST detect stale `.tivf` via `ivf_exclusions.bin` and compact out ALL u2 IDs!
        let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let (hits_u2, _) = db2.search_vector_ivf(&u2_vec, 10, 0, None).unwrap();
        for h in &hits_u2 {
            assert!(
                !u2_sids.contains(&h.span_id),
                "TRA-22 crash probe ({mode}): deleted u2 span {:?} RESURRECTED from restored vectors.tivf!",
                h.span_id
            );
        }
        // Admin vector & u1 vector MUST still survive!
        let (hits_admin, _) = db2.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
        assert!(
            hits_admin.iter().any(|h| h.span_id == admin_sid),
            "TRA-22 crash probe ({mode}): admin vector lost after crash recovery!"
        );
        let (hits_u1, _) = db2.search_vector_ivf(&u1_vec, 10, 0, None).unwrap();
        assert!(
            hits_u1.iter().any(|h| h.span_id == u1_sid),
            "TRA-22 crash probe ({mode}): surviving u1 vector lost after crash recovery!"
        );
    }
}

#[test]
fn tra22_rabitq_bits2_bits4_kms_and_n_times_dim_over_500k_reopen() {
    // 1. TIV2 Bits2 + KMS master key and TIV2 Bits4 + KMS master key
    for (label, bits) in [("bits2_kms", IvfQuantBits::Bits2), ("bits4_kms", IvfQuantBits::Bits4)] {
        let dir = TempDirGuard::new(label);
        let dim = 32;
        let kr = make_test_keyring();
        let admin_sid = SpanId::new_random();
        let keep_sid = SpanId::new_random();
        let del_sid = SpanId::new_random();
        let q_admin = unit_vec(dim, 0);
        let q_keep = unit_vec(dim, 1);
        let q_del = unit_vec(dim, 2);

        {
            let mut cfg = DbConfig::new(&dir.0);
            cfg.key_ring = Some(kr.clone());
            let db = TrajectDb::open(cfg).unwrap();

            let t_keep = TraceId::new_random();
            let t_del = TraceId::new_random();
            db.ingest_spans(vec![
                make_span(t_keep, keep_sid, "keep_u", "keep", q_keep.clone(), 1),
                make_span(t_del, del_sid, "del_u", "del", q_del.clone(), 2),
            ])
            .unwrap();
            db.flush().unwrap();

            let mut items = Vec::new();
            items.push(IvfVectorItem {
                trace_id: t_keep,
                span_id: keep_sid,
                tenant_id: String::new(),
                vector: q_keep.clone(),
            });
            items.push(IvfVectorItem {
                trace_id: t_del,
                span_id: del_sid,
                tenant_id: String::new(),
                vector: q_del.clone(),
            });
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: q_admin.clone(),
            });
            for i in 0..40usize {
                items.push(IvfVectorItem {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    tenant_id: String::new(),
                    vector: unit_vec(dim, 3 + (i % (dim - 3))),
                });
            }
            let summary = db
                .build_ivf_vector_index(&items, &ivf_cfg(dim, bits, Some(kr.clone())))
                .unwrap();
            assert_eq!(summary.total_vectors, 43);

            db.delete_user_data("del_u").unwrap();
            let (h_del, _) = db.search_vector_ivf(&q_del, 10, 0, None).unwrap();
            assert!(!h_del.iter().any(|h| h.span_id == del_sid), "{label}: del_sid leaked live");
            let (h_adm, _) = db.search_vector_ivf(&q_admin, 5, 0, None).unwrap();
            assert!(h_adm.iter().any(|h| h.span_id == admin_sid), "{label}: admin lost live");
        }

        // Reopen with KMS KeyRing and verify!
        let mut cfg2 = DbConfig::new(&dir.0);
        cfg2.key_ring = Some(kr);
        let db2 = TrajectDb::open(cfg2).unwrap();
        let (h_del, _) = db2.search_vector_ivf(&q_del, 10, 0, None).unwrap();
        assert!(!h_del.iter().any(|h| h.span_id == del_sid), "{label}: del_sid resurrected");
        let (h_adm, _) = db2.search_vector_ivf(&q_admin, 5, 0, None).unwrap();
        assert!(h_adm.iter().any(|h| h.span_id == admin_sid), "{label}: admin lost on reopen");
        let (h_keep, _) = db2.search_vector_ivf(&q_keep, 5, 0, None).unwrap();
        assert!(h_keep.iter().any(|h| h.span_id == keep_sid), "{label}: keep_sid lost on reopen");
    }

    // 2. n * dim > 500,000 (8,000 vectors × 64 dims = 512,000 > 500,000 -> `use_raw_tv01` SQ8 path!)
    {
        let dir = TempDirGuard::new("over_500k_tv01");
        let dim = 64;
        let n_admin = 8_000usize;
        let admin_probe_sid = SpanId::new_random();
        let del_sid = SpanId::new_random();
        let q_admin = unit_vec(dim, 0);
        let q_del = unit_vec(dim, 1);
        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
            let t_del = TraceId::new_random();
            db.ingest_span(make_span(t_del, del_sid, "del_big", "del", q_del.clone(), 1))
                .unwrap();
            db.flush().unwrap();

            let mut items = Vec::with_capacity(n_admin + 2);
            items.push(IvfVectorItem {
                trace_id: t_del,
                span_id: del_sid,
                tenant_id: String::new(),
                vector: q_del.clone(),
            });
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_probe_sid,
                tenant_id: String::new(),
                vector: q_admin.clone(),
            });
            for i in 0..n_admin {
                items.push(IvfVectorItem {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    tenant_id: String::new(),
                    vector: unit_vec(dim, 2 + (i % (dim - 2))),
                });
            }
            let sum = db
                .build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
                .unwrap();
            assert_eq!(sum.total_vectors, (n_admin + 2) as u64);

            db.delete_user_data("del_big").unwrap();
            db.vacuum().unwrap();
        }
        let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let sum2 = db2
            .ivf_vector_summary()
            .unwrap()
            .expect("512k .tivf must survive reopen");
        assert_eq!(sum2.total_vectors, (n_admin + 1) as u64);
        let (h_del, _) = db2.search_vector_ivf(&q_del, 10, 0, None).unwrap();
        assert!(!h_del.iter().any(|h| h.span_id == del_sid));
        let (h_adm, _) = db2.search_vector_ivf(&q_admin, 5, 0, None).unwrap();
        assert!(h_adm.iter().any(|h| h.span_id == admin_probe_sid));
    }
}

#[test]
fn tra22_object_store_primary_writer_reopen_preserves_tivf() {
    let dir = TempDirGuard::new("obj_primary");
    let obj_dir = dir.0.join("obj_store");
    let data_dir = dir.0.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let dim = 16;
    let admin_sid = SpanId::new_random();
    let admin_vec = unit_vec(dim, 0);

    let open_primary = |d: &Path| {
        let mut cfg = DbConfig::new(d);
        cfg.cold_store = Some(store.clone());
        cfg.object_store_prefix = "tra22_primary".into();
        cfg.object_store_primary = true;
        TrajectDb::open(cfg).unwrap()
    };

    {
        let db = open_primary(&data_dir);
        let mut items = vec![IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: admin_sid,
            tenant_id: String::new(),
            vector: admin_vec.clone(),
        }];
        for i in 1..12usize {
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: String::new(),
                vector: unit_vec(dim, i),
            });
        }
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();
        // Run `DELETE USER 'nobody'` and drop WITHOUT flush (triggers `gdpr_replayed` on reopen!)
        db.query("DELETE USER 'nobody'").unwrap();
    }

    let db2 = open_primary(&data_dir);
    assert!(
        data_dir.join("indexes").join("vectors.tivf").exists(),
        "TRA-22: object_store_primary=true writer reopen silently deleted vectors.tivf!"
    );
    assert_eq!(
        db2.ivf_vector_summary()
            .unwrap()
            .expect("ivf attached")
            .total_vectors,
        12
    );
    let (hits, _) = db2.search_vector_ivf(&admin_vec, 5, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == admin_sid));
}

#[cfg(unix)]
#[test]
fn tra22_readonly_indexes_dir_fails_loudly_drops_ivf_and_recovers_on_chmod() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDirGuard::new("chmod_0500");
    let dim = 16;
    let u1_vec = unit_vec(dim, 0);
    let admin_vec = unit_vec(dim, 1);
    let u1_sid = SpanId::new_random();
    let admin_sid = SpanId::new_random();
    let idx_dir = dir.0.join("indexes");

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let t_u1 = TraceId::new_random();
        db.ingest_span(make_span(t_u1, u1_sid, "u1", "u1_secret", u1_vec.clone(), 1))
            .unwrap();
        db.flush().unwrap();

        let mut items = vec![
            IvfVectorItem {
                trace_id: t_u1,
                span_id: u1_sid,
                tenant_id: String::new(),
                vector: u1_vec.clone(),
            },
            IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: admin_vec.clone(),
            },
        ];
        for i in 2..10usize {
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: String::new(),
                vector: unit_vec(dim, i),
            });
        }
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();

        // Make `indexes/` read-only so `.tivf` compaction temp file creation fails!
        fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let err = db
            .delete_user_data("u1")
            .expect_err("delete_user_data MUST fail loudly when indexes/ is 0500");
        assert!(
            err.to_string().to_ascii_lowercase().contains("permission")
                || err.to_string().to_ascii_lowercase().contains("denied")
                || err.to_string().to_ascii_lowercase().contains("read-only"),
            "expected permission error, got: {err}"
        );

        // Even after compaction failure, masked in-memory IVF stays attached (no silent HNSW
        // fallback or summary=None), u1 NEVER leaks, and admin vectors remain searchable!
        assert!(
            db.ivf_vector_summary().unwrap().is_some(),
            "TRA-22: transient chmod 0500 error must keep masked IVF attached instead of setting summary=None"
        );
        let (hits_ivf, _) = db.search_vector_ivf(&u1_vec, 10, 0, None).unwrap();
        assert!(
            !hits_ivf.iter().any(|h| h.span_id == u1_sid),
            "TRA-22: stale in-memory IVF leaked deleted u1 span after compaction failure!"
        );
        let (hits_admin_live, _) = db.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
        assert!(
            hits_admin_live.iter().any(|h| h.span_id == admin_sid),
            "TRA-22: live admin vector must remain searchable on masked IVF after chmod 0500 error"
        );
        // Fresh BM25/HNSW MUST also have been installed (u1 absent from BM25!)
        let bm25 = db.search_fulltext("u1_secret", 10).unwrap();
        assert!(
            !bm25.iter().any(|h| h.doc_ref.span_id == u1_sid),
            "TRA-22: fresh BM25 was discarded on IVF compaction error!"
        );

        // Restoring permissions and reopening MUST preserve surviving vectors and exclude u1!
        fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (hits_u1, _) = db2.search_vector_ivf(&u1_vec, 10, 0, None).unwrap();
    assert!(!hits_u1.iter().any(|h| h.span_id == u1_sid), "u1 leaked after chmod 0700 reopen");
    let (hits_adm, _) = db2.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
    assert!(
        hits_adm.iter().any(|h| h.span_id == admin_sid),
        "admin vector must recover after chmod 0700 + reopen!"
    );
}


#[cfg(unix)]
#[test]
fn tra22_zero_survivors_readonly_indexes_fails_closed_keeps_journal_and_recovers() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDirGuard::new("zero_surv_0500");
    let dim = 16;
    let u1_vec = unit_vec(dim, 0);
    let u1_sid = SpanId::new_random();
    let idx_dir = dir.0.join("indexes");
    let journal_path = dir.0.join("ivf_exclusions.bin");

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let t_u1 = TraceId::new_random();
        db.ingest_span(make_span(t_u1, u1_sid, "u1", "u1_only", u1_vec.clone(), 1))
            .unwrap();
        db.flush().unwrap();

        // Build IVF containing ONLY u1's vector -> 0 vectors survive after deleting u1!
        let items = vec![IvfVectorItem {
            trace_id: t_u1,
            span_id: u1_sid,
            tenant_id: String::new(),
            vector: u1_vec.clone(),
        }];
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();

        fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let err = db
            .delete_user_data("u1")
            .expect_err("0-survivor unlink failure on chmod 0500 indexes/ MUST return Err");
        assert!(
            err.to_string().to_ascii_lowercase().contains("permission")
                || err.to_string().to_ascii_lowercase().contains("denied")
                || err.to_string().to_ascii_lowercase().contains("read-only"),
            "expected permission error on 0-survivor unlink, got: {err}"
        );
        assert!(
            journal_path.exists(),
            "ivf_exclusions.bin MUST NOT be cleared when 0-survivor .tivf unlink fails!"
        );

        let (hits_live, _) = db.search_vector_ivf(&u1_vec, 10, 0, None).unwrap();
        assert!(
            !hits_live.iter().any(|h| h.span_id == u1_sid),
            "deleted u1 vector leaked live after 0-survivor unlink error"
        );

        fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Reopen after restoring permissions: pending journal MUST remove/compact stale .tivf so u1
    // NEVER resurrects!
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (hits_reopen, _) = db2.search_vector_ivf(&u1_vec, 10, 0, None).unwrap();
    assert!(
        !hits_reopen.iter().any(|h| h.span_id == u1_sid),
        "TRA-22 GDPR hole: deleted u1 vector resurrected on reopen after 0-survivor unlink failure!"
    );
}

#[cfg(unix)]
#[test]
fn tra22_ivf_write_error_invalidates_query_cache_and_writes_gdpr_audit_log() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDirGuard::new("qcache_audit_0500");
    let dim = 16;
    let u1_vec = unit_vec(dim, 0);
    let admin_vec = unit_vec(dim, 1);
    let u1_sid = SpanId::new_random();
    let idx_dir = dir.0.join("indexes");

    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let t_u1 = TraceId::new_random();
    db.ingest_span(make_span(t_u1, u1_sid, "u1", "u1_cached", u1_vec.clone(), 1))
        .unwrap();
    db.flush().unwrap();

    let items = vec![
        IvfVectorItem {
            trace_id: t_u1,
            span_id: u1_sid,
            tenant_id: String::new(),
            vector: u1_vec.clone(),
        },
        IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: String::new(),
            vector: admin_vec,
        },
    ];
    db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();

    // Prime default query cache by running the exact SELECT twice!
    let sql = "SELECT count() FROM spans WHERE user_id = 'u1'";
    assert_eq!(db.query(sql).unwrap().rows, vec![vec![JsonValue::Int(1)]]);
    assert_eq!(db.query(sql).unwrap().rows, vec![vec![JsonValue::Int(1)]]);

    fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let del_res = db.query("DELETE USER 'u1'");
    assert!(
        del_res.is_err(),
        "DELETE USER 'u1' must surface IVF compaction I/O error on chmod 0500 indexes/"
    );

    // Query cache MUST have been invalidated BEFORE returning the IVF error!
    let after = db.query(sql).unwrap();
    assert_eq!(
        after.rows,
        vec![vec![JsonValue::Int(0)]],
        "TRA-22: erased user's rows served from stale query cache after IVF I/O error!"
    );

    // GDPR audit log MUST record the deletion even though IVF compaction returned Err!
    let logs = db
        .audit_logger()
        .query_logs(100, Some("gdpr.delete"))
        .unwrap();
    assert!(
        logs.iter().any(|e| e.tenant == "u1" && e.resource.contains("user_id=u1")),
        "TRA-22: gdpr.delete audit log entry missing for 'u1' after IVF I/O error: {logs:?}"
    );

    fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn tra22_cold_segment_general_delete_writes_journal_before_rewrite_and_recovers_crash() {
    let dir = TempDirGuard::new("cold_delete_crash");
    let obj_dir = dir.0.join("cold_obj");
    let data_dir = dir.0.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let cold_store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let dim = 16;
    let del_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let admin_vec = unit_vec(dim, 2);
    let del_sid = SpanId::new_random();
    let keep_sid = SpanId::new_random();
    let admin_sid = SpanId::new_random();
    let bak_tivf = dir.0.join("vectors.tivf.bak");

    let open_cold = |d: &Path| {
        let mut cfg = DbConfig::new(d);
        cfg.cold_store = Some(cold_store.clone());
        TrajectDb::open(cfg).unwrap()
    };

    {
        let db = open_cold(&data_dir);
        let t_del = TraceId::new_random();
        let t_keep = TraceId::new_random();
        db.ingest_spans(vec![
            make_span(t_del, del_sid, "u_cold", "cold_del_target", del_vec.clone(), 1),
            make_span(t_keep, keep_sid, "u_cold", "cold_keep_row", keep_vec.clone(), 2),
        ])
        .unwrap();
        db.flush().unwrap();

        let pol = RetentionPolicy {
            policy_id: "cold_test".into(),
            warm_after_secs: Some(1),
            cold_after_secs: Some(2),
            tape_after_secs: None,
            expire_after_secs: None,
            ..RetentionPolicy::default()
        };
        db.set_retention_policy(pol).unwrap();
        // Tier the flushed segment to the attached `cfg.cold_store` (cold_store=None uses attached!)
        let future_ns = 1_700_000_000_000_000_000u64 + 60 * 1_000_000_000;
        let ret = db
            .apply_retention(None, None, Some(future_ns))
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(1),
            "expected 1 segment tiered to cold remote store, got: {ret:?}"
        );
        // Positive control: cold-remote segment is live and queryable before DELETE.
        assert_eq!(
            db.query("SELECT count() FROM spans WHERE name = 'cold_del_target'")
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]]
        );

        let items = vec![
            IvfVectorItem {
                trace_id: t_del,
                span_id: del_sid,
                tenant_id: String::new(),
                vector: del_vec.clone(),
            },
            IvfVectorItem {
                trace_id: t_keep,
                span_id: keep_sid,
                tenant_id: String::new(),
                vector: keep_vec.clone(),
            },
            IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: admin_vec.clone(),
            },
        ];
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();

        let tivf_path = data_dir.join("indexes").join("vectors.tivf");
        fs::copy(&tivf_path, &bak_tivf).unwrap();

        db.query("DELETE FROM spans WHERE name = 'cold_del_target'")
            .unwrap();
    }

    fs::copy(&bak_tivf, data_dir.join("indexes").join("vectors.tivf")).unwrap();

    let db2 = open_cold(&data_dir);
    let (h_del, _) = db2.search_vector_ivf(&del_vec, 10, 0, None).unwrap();
    assert!(
        !h_del.iter().any(|h| h.span_id == del_sid),
        "TRA-22: cold-segment deleted span resurrected from restored .tivf!"
    );
    let (h_keep, _) = db2.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
    assert!(h_keep.iter().any(|h| h.span_id == keep_sid));
    let (h_adm, _) = db2.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
    assert!(h_adm.iter().any(|h| h.span_id == admin_sid));
}

#[test]
fn tra22_cold_put_fault_verifies_journal_order_and_rolls_back_on_zero_delete() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use trajectdb::error::{DbError, Result as DbResult};
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    struct FaultColdStore {
        inner: LocalFsObjectStore,
        journal_path: PathBuf,
        saw_journal_on_put: AtomicBool,
        fail_put: AtomicBool,
        fail_get: AtomicBool,
    }
    impl ObjectStore for FaultColdStore {
        fn put(&self, key: &str, data: &[u8]) -> DbResult<()> {
            if self.journal_path.exists() {
                self.saw_journal_on_put.store(true, Ordering::SeqCst);
            }
            if self.fail_put.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold PUT failure".into()));
            }
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> DbResult<bool> {
            if self.journal_path.exists() {
                self.saw_journal_on_put.store(true, Ordering::SeqCst);
            }
            if self.fail_put.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold PUT failure".into()));
            }
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> DbResult<Vec<u8>> {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold GET failure".into()));
            }
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> DbResult<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> DbResult<Vec<u8>> {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold GET range failure".into()));
            }
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> DbResult<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> DbResult<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> DbResult<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let dir = TempDirGuard::new("cold_fault_journal");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&data_dir).unwrap();
    let journal_path = data_dir.join("ivf_exclusions.bin");
    let store = Arc::new(FaultColdStore {
        inner: LocalFsObjectStore::new(&obj_dir).unwrap(),
        journal_path: journal_path.clone(),
        saw_journal_on_put: AtomicBool::new(false),
        fail_put: AtomicBool::new(false),
        fail_get: AtomicBool::new(false),
    });

    let dim = 16;
    let del_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let del_sid = SpanId::new_random();
    let keep_sid = SpanId::new_random();

    // Part A: object_store_primary mode — cold DELETE uploads replacement via `store.put()`.
    // Inject PUT failure -> journal MUST already exist when PUT is called, and because 0 rows
    // were deleted, journal MUST be rolled back so del_sid is NOT over-excluded!
    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(store.clone() as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "tra22_fault".into();
    let db = TrajectDb::open(cfg).unwrap();
    let t_del = TraceId::new_random();
    let t_keep = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(t_del, del_sid, "u1", "cold_victim", del_vec.clone(), 0),
        make_span(t_keep, keep_sid, "u2", "cold_survivor", keep_vec.clone(), 0),
    ])
    .unwrap();
    db.flush().unwrap();

    let items = vec![
        IvfVectorItem {
            trace_id: t_del,
            span_id: del_sid,
            tenant_id: String::new(),
            vector: del_vec.clone(),
        },
        IvfVectorItem {
            trace_id: t_keep,
            span_id: keep_sid,
            tenant_id: String::new(),
            vector: keep_vec.clone(),
        },
    ];
    db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();

    store.fail_put.store(true, Ordering::SeqCst);
    let err = db
        .query("DELETE FROM spans WHERE name = 'cold_victim'")
        .expect_err("injected cold PUT failure must abort DELETE");
    assert!(err.to_string().contains("injected cold PUT failure"), "{err}");
    assert!(
        store.saw_journal_on_put.load(Ordering::SeqCst),
        "ivf_exclusions.bin must be written strictly BEFORE cold PUT rewrite"
    );
    assert!(
        !journal_path.exists(),
        "failed DELETE that deleted 0 rows must roll back ivf_exclusions.bin so live vectors stay visible"
    );
    store.fail_put.store(false, Ordering::SeqCst);
    db.rebuild_secondary_indexes().unwrap();
    let (hits, _) = db.search_vector_ivf(&del_vec, 10, 0, None).unwrap();
    assert!(
        hits.iter().any(|h| h.span_id == del_sid),
        "live vector must NOT be over-excluded after failed cold DELETE"
    );
    drop(db);

    // Part B: attached cold tier — inject GET failure during retention expiry ->
    // retention MUST fail closed when cold segment IDs cannot be read and NOT expire segment!
    let data_dir_b = dir.0.join("data_ret_fault");
    let mut cfg_b = DbConfig::new(&data_dir_b);
    cfg_b.cold_store = Some(store.clone() as Arc<dyn ObjectStore>);
    let db_b = TrajectDb::open(cfg_b).unwrap();
    db_b.ingest_spans(vec![
        make_span(t_del, del_sid, "u1", "cold_victim", del_vec.clone(), 0),
        make_span(t_keep, keep_sid, "u2", "cold_survivor", keep_vec.clone(), 0),
    ])
    .unwrap();
    db_b.flush().unwrap();
    db_b.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();
    let pol = RetentionPolicy {
        policy_id: "to_cold".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(120),
        tape_after_secs: None,
        expire_after_secs: None,
        ..RetentionPolicy::default()
    };
    db_b.set_retention_policy(pol).unwrap();
    let now_ns = 1_700_000_000_000_000_000u64 + 600 * 1_000_000_000;
    db_b.apply_retention(None, None, Some(now_ns)).unwrap();
    // Reopen so the cold segment is mounted purely via remote ObjectStore (no in-RAM mmap).
    drop(db_b);
    let mut cfg_b2 = DbConfig::new(&data_dir_b);
    cfg_b2.cold_store = Some(store.clone() as Arc<dyn ObjectStore>);
    let db_b = TrajectDb::open(cfg_b2).unwrap();

    let exp_pol = RetentionPolicy {
        policy_id: "expire_cold".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(120),
        tape_after_secs: None,
        expire_after_secs: Some(500),
        ..RetentionPolicy::default()
    };
    db_b.set_retention_policy(exp_pol).unwrap();
    store.fail_get.store(true, Ordering::SeqCst);
    let ret_err = db_b
        .apply_retention(None, None, Some(now_ns + 1_000_000_000_000))
        .expect_err("retention expiry must fail closed when cold segment IDs cannot be read");
    assert!(ret_err.to_string().contains("injected cold GET"), "{ret_err}");
    store.fail_get.store(false, Ordering::SeqCst);
    let cnt = db_b.query("SELECT count() FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, 2, "failed retention must not have expired the segment");
}

#[test]
fn tra22_concurrent_build_vs_delete_and_journal_pruning() {
    let dir = TempDirGuard::new("race_and_prune");
    let dim = 16;
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
    let mut all_items = Vec::new();
    for u in 0..20usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let vec = unit_vec(dim, u % dim);
        db.ingest_span(make_span(tid, sid, &format!("user_{u}"), "s", vec.clone(), u as u64))
            .unwrap();
        all_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: String::new(),
            vector: vec,
        });
    }
    db.flush().unwrap();
    let cfg = ivf_cfg(dim, IvfQuantBits::Bits1, None);
    db.build_ivf_vector_index(&all_items, &cfg).unwrap();

    // Concurrent build vs delete must never return Corruption or unlink vectors.tivf!
    let db_b = Arc::clone(&db);
    let items_b = all_items.clone();
    let cfg_b = cfg.clone();
    let builder = std::thread::spawn(move || {
        for _ in 0..8 {
            db_b.build_ivf_vector_index(&items_b, &cfg_b).unwrap();
        }
    });
    for u in 0..5usize {
        db.delete_user_data(&format!("user_{u}")).unwrap();
    }
    builder.join().unwrap();
    assert!(dir.0.join("indexes").join("vectors.tivf").exists());

    // Journal pruning: deleting 5 more users sequentially keeps ivf_exclusions.bin bounded
    // to only the latest batch (not monotonically accumulating all prior applied IDs).
    db.build_ivf_vector_index(&all_items[5..], &cfg).unwrap();
    db.delete_user_data("user_5").unwrap();
    let sz1 = fs::metadata(dir.0.join("ivf_exclusions.bin")).unwrap().len();
    for u in 6..12usize {
        db.delete_user_data(&format!("user_{u}")).unwrap();
    }
    let sz_last = fs::metadata(dir.0.join("ivf_exclusions.bin")).unwrap().len();
    assert_eq!(
        sz_last, sz1,
        "ivf_exclusions.bin must prune previously applied entries instead of growing unboundedly (sz1={sz1}, sz_last={sz_last})"
    );
}

/// A GDPR delete lands after `build_ivf_vector_index` has read its items and built the temp
/// file outside the lock, but before the install takes the write lock. The install must not
/// bring the deleted vectors back, live or after a reopen, both when it replaces an existing
/// `.tivf` and when it is the first build (no `.tivf` or journal on disk yet).
#[test]
fn tra22_delete_between_unlocked_build_and_install_is_not_resurrected() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use trajectdb::engine::set_ivf_build_before_install_hook;

    struct HookGuard;
    impl Drop for HookGuard {
        fn drop(&mut self) {
            set_ivf_build_before_install_hook(None);
        }
    }
    let _hook_lock = IVF_BUILD_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let dim = 16;
    let victim_vec = unit_vec(dim, 0);
    let admin_vec = unit_vec(dim, 1);
    for prebuilt in [true, false] {
        let dir = TempDirGuard::new(if prebuilt { "race_hook_replace" } else { "race_hook_first" });
        let admin_sid = SpanId::new_random();
        let mut victim_sids = HashSet::new();
        {
            let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
            let t_victim = TraceId::new_random();
            let mut items = Vec::new();
            let mut spans = Vec::new();
            for i in 0..4u64 {
                let sid = SpanId::new_random();
                victim_sids.insert(sid);
                spans.push(make_span(t_victim, sid, "victim", &format!("v_{i}"), victim_vec.clone(), i));
                items.push(IvfVectorItem {
                    trace_id: t_victim,
                    span_id: sid,
                    tenant_id: String::new(),
                    vector: victim_vec.clone(),
                });
            }
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: admin_vec.clone(),
            });
            let cfg = ivf_cfg(dim, IvfQuantBits::Bits1, None);
            if prebuilt {
                db.build_ivf_vector_index(&items, &cfg).unwrap();
            }

            // Fire once, and only for this test's data dir (other tests in this binary build
            // indexes concurrently): erase the victim between the unlocked build and the install.
            let fired = Arc::new(AtomicBool::new(false));
            let hook_fired = Arc::clone(&fired);
            let hook_db = Arc::downgrade(&db);
            let hook_dir = dir.0.clone();
            let guard = HookGuard;
            set_ivf_build_before_install_hook(Some(Arc::new(move |data_dir: &Path| {
                if data_dir != hook_dir.as_path() || hook_fired.swap(true, Ordering::SeqCst) {
                    return;
                }
                if let Some(db) = hook_db.upgrade() {
                    db.delete_user_data("victim").unwrap();
                }
            })));
            db.build_ivf_vector_index(&items, &cfg).unwrap();
            drop(guard);
            assert!(
                fired.load(Ordering::SeqCst),
                "prebuilt={prebuilt}: the delete must run inside the build window"
            );

            assert!(
                db.ivf_vector_summary().unwrap().is_some(),
                "prebuilt={prebuilt}: the new index must stay attached"
            );
            let (hits, _) = db.search_vector_ivf(&victim_vec, 10, 0, None).unwrap();
            for h in &hits {
                assert!(
                    !victim_sids.contains(&h.span_id),
                    "TRA-22 (prebuilt={prebuilt}): span {:?} deleted during the build was installed back",
                    h.span_id
                );
            }
            let (hits, _) = db.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
            assert!(
                hits.iter().any(|h| h.span_id == admin_sid),
                "prebuilt={prebuilt}: admin vector lost by the raced install"
            );
            db.flush().unwrap();
        }

        // The raced exclusions must be durable: reopen compacts them out of the new file.
        let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let summary = db2
            .ivf_vector_summary()
            .unwrap()
            .expect("index must survive the reopen");
        assert_eq!(
            summary.total_vectors, 1,
            "prebuilt={prebuilt}: only the admin vector may remain after reopen"
        );
        let (hits, _) = db2.search_vector_ivf(&victim_vec, 10, 0, None).unwrap();
        for h in &hits {
            assert!(
                !victim_sids.contains(&h.span_id),
                "TRA-22 (prebuilt={prebuilt}): deleted span {:?} came back after reopen",
                h.span_id
            );
        }
        let (hits, _) = db2.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
        assert!(
            hits.iter().any(|h| h.span_id == admin_sid),
            "prebuilt={prebuilt}: admin vector lost after reopen"
        );
    }
}

/// A cold DELETE whose `ObjectStoreManifest` CAS already retired the purged row, but whose local
/// MANIFEST commit then fails, must keep the `.tivf` exclusion journal. Rolling it back would let
/// the next rebuild or reopen keep serving a vector whose row is gone from the active manifest.
#[test]
fn tra22_failed_delete_after_remote_manifest_cas_keeps_exclusion_journal() {
    use trajectdb::storage::object_store::ObjectStore;

    let dir = TempDirGuard::new("cas_then_local_fail");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&data_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(store);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "tra22_cas".into();
    let db = TrajectDb::open(cfg).unwrap();

    let dim = 16;
    let del_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let del_sid = SpanId::new_random();
    let keep_sid = SpanId::new_random();
    let t_del = TraceId::new_random();
    let t_keep = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(t_del, del_sid, "u1", "cold_victim", del_vec.clone(), 0),
        make_span(t_keep, keep_sid, "u2", "cold_survivor", keep_vec.clone(), 0),
    ])
    .unwrap();
    db.flush().unwrap();
    let items = vec![
        IvfVectorItem {
            trace_id: t_del,
            span_id: del_sid,
            tenant_id: String::new(),
            vector: del_vec,
        },
        IvfVectorItem {
            trace_id: t_keep,
            span_id: keep_sid,
            tenant_id: String::new(),
            vector: keep_vec,
        },
    ];
    db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();
    let journal_path = data_dir.join("ivf_exclusions.bin");
    assert!(!journal_path.exists(), "a fresh build leaves no exclusion journal");

    // The replacement upload and the manifest CAS succeed; only the local MANIFEST rewrite,
    // whose temp file name is fixed, is blocked.
    let blocker = data_dir.join("segments").join("MANIFEST.tmp");
    fs::create_dir_all(&blocker).unwrap();
    let res = db.query("DELETE FROM spans WHERE name = 'cold_victim'");
    fs::remove_dir_all(&blocker).unwrap();
    assert!(res.is_err(), "the blocked local MANIFEST commit must fail the DELETE");
    assert!(
        journal_path.exists(),
        "TRA-22: exclusion journal rolled back although the remote manifest CAS already removed the row"
    );
}

#[test]
fn tra22_retention_expiry_writes_ivf_journal_and_excludes_expired_spans() {
    let dir = TempDirGuard::new("retention_expire_ivf");
    let dim = 16;
    let exp_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let admin_vec = unit_vec(dim, 2);
    let exp_sid = SpanId::new_random();
    let keep_sid = SpanId::new_random();
    let admin_sid = SpanId::new_random();
    let bak_tivf = dir.0.join("vectors.tivf.bak");

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let t_exp = TraceId::new_random();
        let t_keep = TraceId::new_random();
        db.ingest_span(make_span(t_exp, exp_sid, "u1", "expired_span", exp_vec.clone(), 0))
            .unwrap();
        db.flush().unwrap();
        db.ingest_span(make_span(
            t_keep,
            keep_sid,
            "u1",
            "fresh_span",
            keep_vec.clone(),
            10_000 * 1_000_000_000,
        ))
        .unwrap();
        db.flush().unwrap();

        let items = vec![
            IvfVectorItem {
                trace_id: t_exp,
                span_id: exp_sid,
                tenant_id: String::new(),
                vector: exp_vec.clone(),
            },
            IvfVectorItem {
                trace_id: t_keep,
                span_id: keep_sid,
                tenant_id: String::new(),
                vector: keep_vec.clone(),
            },
            IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: admin_vec.clone(),
            },
        ];
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();
        fs::copy(dir.0.join("indexes").join("vectors.tivf"), &bak_tivf).unwrap();

        let pol = RetentionPolicy {
            policy_id: "expire_old".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(120),
            tape_after_secs: None,
            expire_after_secs: Some(5_000),
            ..RetentionPolicy::default()
        };
        db.set_retention_policy(pol).unwrap();
        let now_ns = 1_700_000_000_000_000_000u64 + 10_000 * 1_000_000_000 + 10;
        let rep = db.apply_retention(None, None, Some(now_ns)).unwrap();
        assert_eq!(rep.get("expired").and_then(|v| v.as_i64()), Some(1));

        let (h_exp, _) = db.search_vector_ivf(&exp_vec, 10, 0, None).unwrap();
        assert!(
            !h_exp.iter().any(|h| h.span_id == exp_sid),
            "expired span must be excluded from .tivf live"
        );
    }

    fs::copy(&bak_tivf, dir.0.join("indexes").join("vectors.tivf")).unwrap();
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (h_exp, _) = db2.search_vector_ivf(&exp_vec, 10, 0, None).unwrap();
    assert!(
        !h_exp.iter().any(|h| h.span_id == exp_sid),
        "TRA-22: retention-expired span resurrected from restored .tivf!"
    );
    let (h_keep, _) = db2.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
    assert!(h_keep.iter().any(|h| h.span_id == keep_sid));
    let (h_adm, _) = db2.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
    assert!(h_adm.iter().any(|h| h.span_id == admin_sid));
}

/// A SQL DELETE journals its exclusions, then fails on the cold PUT before it removes any row,
/// while `build_ivf_vector_index` is between its unlocked build and the install. The rollback
/// must cover the build capture as well as the journal file. Otherwise the install masks the
/// still-live vector and journals it as pending, and the next rebuild compacts it out.
#[test]
fn tra22_failed_delete_during_unlocked_build_keeps_live_vector() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use trajectdb::engine::set_ivf_build_before_install_hook;
    use trajectdb::storage::object_store::ObjectStore;

    struct HookGuard;
    impl Drop for HookGuard {
        fn drop(&mut self) {
            set_ivf_build_before_install_hook(None);
        }
    }
    let _hook_lock = IVF_BUILD_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let dim = 16;
    let victim_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    for prebuilt in [true, false] {
        let dir = TempDirGuard::new(if prebuilt {
            "failed_del_build_replace"
        } else {
            "failed_del_build_first"
        });
        let data_dir = dir.0.join("db");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(toggle_store::ToggleColdStore::new(&dir.0.join("obj")));
        let dyn_store: Arc<dyn ObjectStore> = store.clone();
        let mut cfg = DbConfig::new(&data_dir);
        cfg.cold_store = Some(dyn_store);
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "tra22_failed_del_build".into();
        let db = Arc::new(TrajectDb::open(cfg).unwrap());

        let victim_sid = SpanId::new_random();
        let keep_sid = SpanId::new_random();
        let t_victim = TraceId::new_random();
        let t_keep = TraceId::new_random();
        db.ingest_spans(vec![
            make_span(t_victim, victim_sid, "u1", "cold_victim", victim_vec.clone(), 0),
            make_span(t_keep, keep_sid, "u2", "cold_survivor", keep_vec.clone(), 0),
        ])
        .unwrap();
        db.flush().unwrap();
        let items = vec![
            IvfVectorItem {
                trace_id: t_victim,
                span_id: victim_sid,
                tenant_id: String::new(),
                vector: victim_vec.clone(),
            },
            IvfVectorItem {
                trace_id: t_keep,
                span_id: keep_sid,
                tenant_id: String::new(),
                vector: keep_vec.clone(),
            },
        ];
        let cfg_ivf = ivf_cfg(dim, IvfQuantBits::Bits1, None);
        if prebuilt {
            db.build_ivf_vector_index(&items, &cfg_ivf).unwrap();
        }

        // Fire once, and only for this data dir: run a DELETE whose cold PUT fails after its
        // exclusion was journaled, between the unlocked build and the install.
        let delete_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let hook_err = Arc::clone(&delete_err);
        let fired = Arc::new(AtomicBool::new(false));
        let hook_fired = Arc::clone(&fired);
        let hook_db = Arc::downgrade(&db);
        let hook_store = Arc::clone(&store);
        let hook_dir = data_dir.clone();
        let guard = HookGuard;
        set_ivf_build_before_install_hook(Some(Arc::new(move |d: &Path| {
            if d != hook_dir.as_path() || hook_fired.swap(true, Ordering::SeqCst) {
                return;
            }
            if let Some(db) = hook_db.upgrade() {
                hook_store.fail_put.store(true, Ordering::SeqCst);
                let res = db.query("DELETE FROM spans WHERE name = 'cold_victim'");
                hook_store.fail_put.store(false, Ordering::SeqCst);
                let msg = match res {
                    Ok(_) => "DELETE succeeded".to_string(),
                    Err(e) => e.to_string(),
                };
                *hook_err.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
            }
        })));
        db.build_ivf_vector_index(&items, &cfg_ivf).unwrap();
        drop(guard);
        assert!(
            fired.load(Ordering::SeqCst),
            "prebuilt={prebuilt}: the DELETE must run inside the build window"
        );
        let msg = delete_err
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .unwrap_or_default();
        assert!(
            msg.contains("injected cold PUT failure"),
            "prebuilt={prebuilt}: the DELETE must fail on the injected cold PUT, got: {msg}"
        );

        // The failed DELETE removed nothing, so nothing may be excluded.
        assert_eq!(
            db.query("SELECT count() FROM spans WHERE name = 'cold_victim'")
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]],
            "prebuilt={prebuilt}: the failed DELETE must not remove the row"
        );
        assert!(
            !data_dir.join("ivf_exclusions.bin").exists(),
            "TRA-22 (prebuilt={prebuilt}): the install journaled the live vector of a DELETE that removed nothing"
        );
        let check = |when: &str| {
            let summary = db
                .ivf_vector_summary()
                .unwrap()
                .unwrap_or_else(|| panic!("prebuilt={prebuilt} ({when}): index must stay attached"));
            assert_eq!(
                summary.total_vectors, 2,
                "prebuilt={prebuilt} ({when}): both live vectors must stay in the index"
            );
            let (hits, _) = db.search_vector_ivf(&victim_vec, 10, 0, None).unwrap();
            assert!(
                hits.iter().any(|h| h.span_id == victim_sid),
                "TRA-22 (prebuilt={prebuilt}, {when}): live vector of a failed DELETE was excluded"
            );
            let (hits, _) = db.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
            assert!(
                hits.iter().any(|h| h.span_id == keep_sid),
                "prebuilt={prebuilt} ({when}): surviving vector lost"
            );
        };
        check("after install");
        // A rebuild compacts every pending journal entry out of the `.tivf`.
        db.rebuild_secondary_indexes().unwrap();
        check("after rebuild");
    }
}

/// A follower applying a replicated `GdprPurgeUser` reads every segment the purge may touch
/// before it journals or deletes anything. When a segment cannot be read, the apply must fail,
/// purge no row and journal no exclusion. A retry after the fault clears completes the purge.
#[test]
fn tra22_follower_gdpr_purge_user_read_failure_purges_nothing_and_journals_nothing() {
    use std::sync::atomic::Ordering;
    use trajectdb::storage::object_store::ObjectStore;
    use trajectdb::storage::wal::{WalEntry, WalRecordType};

    let dir = TempDirGuard::new("follower_gdpr_read_fault");
    let data_dir = dir.0.join("db");
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(toggle_store::ToggleColdStore::new(&dir.0.join("obj")));
    let open = || {
        let dyn_store: Arc<dyn ObjectStore> = store.clone();
        let mut cfg = DbConfig::new(&data_dir);
        cfg.cold_store = Some(dyn_store);
        TrajectDb::open(cfg).unwrap()
    };
    let count = |db: &TrajectDb, user: &str| -> i64 {
        db.query(&format!("SELECT count() FROM spans WHERE user_id = '{user}'"))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap()
    };

    let dim = 16;
    let victim_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let admin_vec = unit_vec(dim, 2);
    let victim_sids: HashSet<SpanId> = (0..2).map(|_| SpanId::new_random()).collect();
    let keep_sid = SpanId::new_random();
    let admin_sid = SpanId::new_random();
    {
        let db = open();
        let t_victim = TraceId::new_random();
        let t_keep = TraceId::new_random();
        let mut spans = Vec::new();
        let mut items = Vec::new();
        for (i, sid) in victim_sids.iter().enumerate() {
            spans.push(make_span(
                t_victim,
                *sid,
                "u_victim",
                &format!("victim_{i}"),
                victim_vec.clone(),
                i as u64,
            ));
            items.push(IvfVectorItem {
                trace_id: t_victim,
                span_id: *sid,
                tenant_id: String::new(),
                vector: victim_vec.clone(),
            });
        }
        spans.push(make_span(t_keep, keep_sid, "u_keep", "keep", keep_vec.clone(), 5));
        items.push(IvfVectorItem {
            trace_id: t_keep,
            span_id: keep_sid,
            tenant_id: String::new(),
            vector: keep_vec.clone(),
        });
        items.push(IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: admin_sid,
            tenant_id: String::new(),
            vector: admin_vec.clone(),
        });
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "to_cold".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(120),
            tape_after_secs: None,
            expire_after_secs: None,
            ..RetentionPolicy::default()
        })
        .unwrap();
        let ret = db
            .apply_retention(
                None,
                None,
                Some(1_700_000_000_000_000_000u64 + 600 * 1_000_000_000),
            )
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(1),
            "the segment must be tiered to the cold store, got: {ret:?}"
        );
    }

    // Reopen so the cold segment is read only through the object store.
    let db = open();
    let journal_path = data_dir.join("ivf_exclusions.bin");
    assert!(!journal_path.exists(), "a fresh build leaves no exclusion journal");
    let purge_ver = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let mut payload = b"V2\0".to_vec();
    payload.extend_from_slice(&purge_ver.to_le_bytes());
    payload.extend_from_slice(b"u_victim");
    let purge = WalEntry {
        lsn: 50_000,
        record_type: WalRecordType::GdprPurgeUser,
        payload,
    };

    store.fail_get.store(true, Ordering::SeqCst);
    let res = db.apply_replicated_wal_entries(vec![purge.clone()]);
    store.fail_get.store(false, Ordering::SeqCst);
    let err = res.expect_err("an unreadable segment must fail the replicated GdprPurgeUser apply");
    assert!(err.to_string().contains("injected cold GET"), "{err}");
    assert!(
        !journal_path.exists(),
        "TRA-22: a failed apply journaled a partial exclusion set"
    );
    assert_eq!(count(&db, "u_victim"), 2, "a failed apply must purge no row");
    assert_eq!(count(&db, "u_keep"), 1);
    let (hits, _) = db.search_vector_ivf(&victim_vec, 10, 0, None).unwrap();
    assert!(
        hits.iter().any(|h| victim_sids.contains(&h.span_id)),
        "the rows are still live, so the failed apply must not exclude their vectors"
    );

    // Retry once the store reads again: the purge completes and excludes the vectors.
    db.apply_replicated_wal_entries(vec![purge]).unwrap();
    assert_eq!(count(&db, "u_victim"), 0, "the retried purge must remove the rows");
    assert_eq!(count(&db, "u_keep"), 1, "the purge must keep other users' rows");
    let (hits, _) = db.search_vector_ivf(&victim_vec, 10, 0, None).unwrap();
    assert!(
        hits.iter().all(|h| !victim_sids.contains(&h.span_id)),
        "TRA-22: purged span vectors still served after the retried apply"
    );
    let (hits, _) = db.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == keep_sid));
    let (hits, _) = db.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == admin_sid));
}
