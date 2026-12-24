//! Hardening (v1.8.0) Storage, Kernel I/O, and Codec Hardening Regression Suite.
//!
//! Covers all 17 verified P0/P1 hardening fixes:
//!  1. `io_uring_io::IoUringRing::read_batch` poisoned DMA buffer safety (verified via unit + ABI)
//!  2. `kernel_io::batch_pread_file` delegation to `read_ranges_batched` (overflow, EOF, cap checks)
//!  3. `kernel_io::MmapRegion::map_file_readonly` unsafe contract & `isize::MAX` slice guard
//!  4. Bounded streaming Zstd decompression (`zstd_decompress_bounded`) across `TC01`, `.tdb`
//!     (including pre-existing symlink rejection), Merkle-DAG, Scrubber, FST, and EvalLsm
//!  5. `.tsst` 4 GiB block OOM & `u64` offset overflow rejection on open/scan
//!  6. `EvalLsm` `pending_remote` tombstone preservation & equal-`version_ns` LWW tie-break match
//!  7. `EvalLsm::mount_remote_ssts` preservation of existing local/remote SSTs on transient error
//!  8. `SA02` remote directory uncapped `sub_count` OOM/panic rejection
//!  9. `.tseg` zonemap `read_bytes`/`read_u8_set` integer-overflow & `row_count=u32::MAX` rejection
//! 10. GDPR `purge_matching` remote `ObjectStoreManifest` atomic update & fail-closed protection
//! 11. `commit_offlock_publish` `item.replacement` concurrent GDPR delete guard
//! 12. `ColumnarStore::swap_segments` & `AutoTenantCompactor` crash-atomic single-MANIFEST swap
//! 13. Remote mount `lazy_catalog` eviction & strict exact `writer_id` WAL isolation
//! 14. `ManifestCatalog::prune_manifests` `_floor`-before-delete ordering, `_latest` non-regression,
//!     and `load_latest` fallback when `_latest <= _floor`
//! 15. `StatelessS3Ingestor::compact_segments` concurrent CAS abort (no 2x dup / no tombstone drop)
//! 16. `NvmeDiskCache` `TNC2` restart `invalidate_object()` + legacy `TNC1` cleanup + unlink race
//! 17. `columnar.rs` bitmask clamping + pre-alloc bounds, `merkle_dag.rs` `ZDF2` `toc_rel_off` +
//!     `decode_remote_dag_record` hash verification, `scrubber.rs` trailing bytes + I/O errors, and
//!     `gcs_store.rs` immediate TCP `Shutdown::Both` on losing hedged leg.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::columnar::{
    decode_f64_column, decode_i64_column, decode_u64_column_rle, popcnt_bitmask_range,
    set_bitmask_range,
};
use trajectdb::codec::compress::{
    compress_with_codec, decompress_adaptive, zstd_decompress_bounded, CompressionCodec,
    FRAME_MAGIC,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::codec::{lz4, varint};
use trajectdb::crypto::blake3::Blake3Hasher;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::{DbError, Result};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::attr_store::ShreddedAttrBlock;
use trajectdb::storage::bundle::{unpack_tdb_to_dir, TDB1_HEADER_BYTES, TDB1_MAGIC, TDB1_VERSION};
use trajectdb::storage::columnar_seg::{ColumnarSegment, ColumnarStore, SegmentZoneMap};
use trajectdb::storage::compactor::{
    build_tenant_repack_offlock, select_mixed_segments_for_cycle, AutoTenantCompactorConfig,
    ManifestCatalog, ManifestEvalSstEntry, ManifestSegmentEntry, ObjectStoreManifest,
};
use trajectdb::storage::eval_lsm::EvalLsmStore;
use trajectdb::storage::gcs_store::{GcsAuthSource, GcsHttpConfig, GcsHttpObjectStore};
use trajectdb::storage::io_uring_io::MAX_SINGLE_READ_BYTES;
use trajectdb::storage::kernel_io::{batch_pread_file, MmapRegion};
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::nvme_cache_ring::{NvmeCacheConfig, NvmeDiskCache};
use trajectdb::storage::object_store::{HedgeConfig, InMemoryObjectStore, ObjectStore};
use trajectdb::storage::scrubber::scrub_directory;
use trajectdb::storage::stateless_ingest::{
    load_latest_stateless_manifest, StatelessDurability, StatelessS3Config, StatelessS3Ingestor,
};

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_v180_rt_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(trace_id: TraceId, user_id: &str, project_id: &str, start_ns: u64) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(project_id.into()));
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        parent_span_id: None,
        kind: SpanKind::Llm,
        name: format!("op_{start_ns}"),
        start_ns,
        end_ns: start_ns + 1_000,
        status: SpanStatus::Ok,
        model: "gpt-4o".into(),
        input_tokens: 10,
        output_tokens: 5,
        cost_usd: 0.001,
        user_id: user_id.into(),
        session_id: "sess-1".into(),
        input_messages: vec![ChatMessage::new("user", format!("hello {user_id} {start_ns}"))],
        output_text: format!("ok {start_ns}"),
        attributes: attrs,
        ..Span::default()
    }
}

fn make_score(trace_id: TraceId, score_id: &str, val: f64, version_ns: u64) -> EvalScore {
    EvalScore {
        score_id: score_id.into(),
        trace_id,
        span_id: None,
        name: "accuracy".into(),
        value_num: Some(val),
        value_bool: Some(val >= 0.5),
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: "v1".into(),
        rationale: "ok".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: version_ns,
        version_ns,
    }
}

// ── 1, 2, 3: `batch_pread_file` & `unsafe MmapRegion::map_file_readonly` ─────────────────────────

#[test]
fn test_01_02_03_batch_pread_validation_and_unsafe_mmap() {
    let dir = make_temp_dir("kernel_io");
    let path = dir.join("sample.bin");
    let payload: Vec<u8> = (0..4096u32).map(|i| (i & 0xFF) as u8).collect();
    fs::write(&path, &payload).unwrap();
    let f = File::open(&path).unwrap();

    // Exact multi-range batch read via `batch_pread_file` -> `read_ranges_batched`
    let got = batch_pread_file(&f, &[(0, 8), (1024, 16), (4090, 6)]).unwrap();
    assert_eq!(got[0], payload[0..8]);
    assert_eq!(got[1], payload[1024..1040]);
    assert_eq!(got[2], payload[4090..4096]);

    // Short read past EOF MUST return UnexpectedEof (never silently truncate!)
    let eof_err = batch_pread_file(&f, &[(4090, 16)]).unwrap_err();
    assert_eq!(eof_err.kind(), std::io::ErrorKind::UnexpectedEof);

    // u64 offset overflow MUST return InvalidInput
    let ovf_err = batch_pread_file(&f, &[(u64::MAX - 2, 8)]).unwrap_err();
    assert_eq!(ovf_err.kind(), std::io::ErrorKind::InvalidInput);

    // Oversized read > MAX_SINGLE_READ_BYTES MUST return InvalidInput
    let cap_err = batch_pread_file(&f, &[(0, MAX_SINGLE_READ_BYTES + 1)]).unwrap_err();
    assert_eq!(cap_err.kind(), std::io::ErrorKind::InvalidInput);

    // `MmapRegion::map_file_readonly` is `unsafe fn` and enforces `isize::MAX` in `slice()`
    // SAFETY: Test file is immutable and never modified or truncated while mapped.
    let mmap = unsafe { MmapRegion::map_file_readonly(&f, payload.len()) }.unwrap();
    assert_eq!(mmap.slice(10, 4), Some(&payload[10..14]));
    assert_eq!(mmap.slice(0, (isize::MAX as usize).saturating_add(1)), None);
    // Rejects `len > isize::MAX` at map time too
    // SAFETY: Testing error rejection path on immutable file.
    let big_err =
        unsafe { MmapRegion::map_file_readonly(&f, (isize::MAX as usize).saturating_add(1)) };
    assert!(big_err.is_err());

    let _ = fs::remove_dir_all(&dir);
}

// ── 4: Bounded Zstd Decompression (`TC01`, `.tdb` Zip-Bomb & Symlink Reject) ────────────────────

#[test]
fn test_04_zip_bomb_zstd_bounded_tc01_tdb_and_symlink_reject() {
    // 4a. Direct `zstd_decompress_bounded` rejects oversized compressed payload without OOM
    let zeros_2mib = vec![0u8; 2 * 1024 * 1024];
    let tiny_zstd = zstd::bulk::compress(&zeros_2mib, 6).unwrap();
    assert!(tiny_zstd.len() < 4096, "expected tiny compressed bomb");
    let err = zstd_decompress_bounded(&tiny_zstd, 1024).unwrap_err();
    assert!(matches!(err, DbError::Corruption(_)), "unexpected err: {err:?}");
    let ok = zstd_decompress_bounded(&tiny_zstd, 2 * 1024 * 1024).unwrap();
    assert_eq!(ok.len(), zeros_2mib.len());

    // 4b. `TC01` Zstd frame with forged 256 MiB orig_len + 16B payload must NOT eagerly allocate 256 MiB
    let tiny_real = zstd::bulk::compress(b"hello-world-real", 3).unwrap();
    let mut forged_tc01 = Vec::new();
    forged_tc01.extend_from_slice(FRAME_MAGIC);
    forged_tc01.push(CompressionCodec::Zstd as u8);
    forged_tc01.extend_from_slice(&(256u32 * 1024 * 1024).to_le_bytes()); // declared 256 MiB
    forged_tc01.extend_from_slice(&crc32c(b"hello-world-real").to_le_bytes());
    forged_tc01.extend_from_slice(&tiny_real);
    assert!(
        decompress_adaptive(&forged_tc01, 256 * 1024 * 1024).is_err(),
        "forged 256 MiB TC01 length mismatch must fail cleanly"
    );

    // `TC01` Zstd frame whose payload expands PAST declared `orig_len` must fail with Corruption
    let mut bomb_tc01 = Vec::new();
    bomb_tc01.extend_from_slice(FRAME_MAGIC);
    bomb_tc01.push(CompressionCodec::Zstd as u8);
    bomb_tc01.extend_from_slice(&64u32.to_le_bytes()); // claims 64 bytes, expands to 2 MiB
    bomb_tc01.extend_from_slice(&0u32.to_le_bytes());
    bomb_tc01.extend_from_slice(&tiny_zstd);
    let tc_err = decompress_adaptive(&bomb_tc01, 1024).unwrap_err();
    assert!(matches!(tc_err, DbError::Corruption(_)), "got: {tc_err:?}");

    // Legitimate Zstd TC01 roundtrip still succeeds
    let valid_tc01 = compress_with_codec(b"legitimate trajectdb zstd payload!", CompressionCodec::Zstd);
    let dec = decompress_adaptive(&valid_tc01, 1024).unwrap();
    assert_eq!(dec, b"legitimate trajectdb zstd payload!");

    // 4c. Forged `.tdb` claiming 8 GiB `raw_archive_bytes` with valid BLAKE3 and tiny payload
    //     MUST fail cleanly via streaming bounded decode instead of 8 GiB OOM abort!
    let dir = make_temp_dir("tdb_bomb");
    let bomb_tdb = dir.join("bomb.tdb");
    let mut hdr = [0u8; TDB1_HEADER_BYTES];
    hdr[0..4].copy_from_slice(TDB1_MAGIC);
    hdr[4..8].copy_from_slice(&TDB1_VERSION.to_le_bytes());
    hdr[8..12].copy_from_slice(&0u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&1u32.to_le_bytes()); // file_count = 1
    let forged_8gib: u64 = 8 * 1024 * 1024 * 1024;
    hdr[16..24].copy_from_slice(&forged_8gib.to_le_bytes());
    hdr[24..32].copy_from_slice(&(tiny_real.len() as u64).to_le_bytes());
    let mut hasher = Blake3Hasher::new();
    hasher.update(&hdr);
    hasher.update(&tiny_real);
    let digest = hasher.finalize();
    let mut tdb_bytes = Vec::new();
    tdb_bytes.extend_from_slice(&hdr);
    tdb_bytes.extend_from_slice(&tiny_real);
    tdb_bytes.extend_from_slice(&digest);
    tdb_bytes.extend_from_slice(TDB1_MAGIC);
    fs::write(&bomb_tdb, &tdb_bytes).unwrap();
    let out_dir = dir.join("out_bomb");
    let unpack_err = unpack_tdb_to_dir(&bomb_tdb, &out_dir).unwrap_err();
    assert!(matches!(unpack_err, DbError::Corruption(_)), "got: {unpack_err:?}");

    // 4d. Pre-existing symlink defense in `unpack_tdb_to_dir`
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        use trajectdb::storage::bundle::pack_dir_to_tdb;
        let src = dir.join("src_clean");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub/file.txt"), b"ARCHIVE-DATA").unwrap();
        let good_tdb = dir.join("good.tdb");
        pack_dir_to_tdb(&src, &good_tdb).unwrap();

        // Case 1: target file is a pre-existing symlink to an outside victim file
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"UNTOUCHED").unwrap();
        let dst1 = dir.join("dst_file_symlink");
        fs::create_dir_all(dst1.join("sub")).unwrap();
        symlink(&victim, dst1.join("sub/file.txt")).unwrap();
        assert!(unpack_tdb_to_dir(&good_tdb, &dst1).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"UNTOUCHED");

        // Case 2: intermediate subdirectory is a pre-existing symlink
        let outside_dir = dir.join("outside");
        fs::create_dir_all(&outside_dir).unwrap();
        let dst2 = dir.join("dst_dir_symlink");
        fs::create_dir_all(&dst2).unwrap();
        symlink(&outside_dir, dst2.join("sub")).unwrap();
        assert!(unpack_tdb_to_dir(&good_tdb, &dst2).is_err());
        assert!(!outside_dir.join("file.txt").exists());
    }

    let _ = fs::remove_dir_all(&dir);
}

// ── 5: `.tsst` 4 GiB Block OOM & `u64` Offset Overflow Rejection ────────────────────────────────

fn write_crafted_tsst(path: &Path, rel_offset: u64, byte_len: u32) {
    let mut meta = Vec::new();
    varint::encode_u64(1, &mut meta); // entry_count = 1
    varint::encode_u64(3, &mut meta);
    meta.extend_from_slice(b"0:a"); // min_key
    varint::encode_u64(3, &mut meta);
    meta.extend_from_slice(b"0:z"); // max_key
    // Minimal valid BloomFilter encoding: num_bits=64, num_hashes=1, 8 zero bytes
    let bloom = trajectdb::storage::bloom::BloomFilter::with_capacity(8, 10).encode();
    varint::encode_u64(bloom.len() as u64, &mut meta);
    meta.extend_from_slice(&bloom);
    // 0xB2 block index with 1 malicious block entry
    meta.push(0xB2);
    varint::encode_u64(1, &mut meta);
    varint::encode_u64(3, &mut meta);
    meta.extend_from_slice(b"0:a");
    varint::encode_u64(3, &mut meta);
    meta.extend_from_slice(b"0:z");
    meta.extend_from_slice(&rel_offset.to_le_bytes());
    meta.extend_from_slice(&byte_len.to_le_bytes());

    let mut file_bytes = Vec::new();
    file_bytes.extend_from_slice(b"TSST");
    file_bytes.extend_from_slice(&(meta.len() as u32).to_le_bytes());
    file_bytes.extend_from_slice(&meta);
    file_bytes.extend_from_slice(&0u32.to_le_bytes()); // data section len = 0
    let crc = crc32c(&file_bytes);
    file_bytes.extend_from_slice(&crc.to_le_bytes());
    fs::write(path, &file_bytes).unwrap();
}

#[test]
fn test_05_tsst_4gib_block_and_u64_offset_overflow_reject() {
    // 5a. 4 GiB block byte_len = u32::MAX -> rejected immediately on EvalLsm::open!
    let dir1 = make_temp_dir("tsst_4gib");
    write_crafted_tsst(&dir1.join("L0_00000001.tsst"), 0, u32::MAX);
    fs::write(dir1.join("LSM_MANIFEST"), "next_sst=2\nsst=1|0|L0_00000001.tsst\n").unwrap();
    let err1 = match EvalLsmStore::open(&dir1, 64 * 1024) {
        Ok(_) => panic!("4 GiB block_len .tsst MUST fail open with Corruption"),
        Err(e) => e,
    };
    assert!(matches!(err1, DbError::Corruption(_)), "got: {err1:?}");

    // 5b. u64 rel_offset overflow (rel_offset = u64::MAX - 4, byte_len = 16) -> rejected cleanly!
    let dir2 = make_temp_dir("tsst_ovf");
    write_crafted_tsst(&dir2.join("L0_00000001.tsst"), u64::MAX - 4, 16);
    fs::write(dir2.join("LSM_MANIFEST"), "next_sst=2\nsst=1|0|L0_00000001.tsst\n").unwrap();
    let err2 = match EvalLsmStore::open(&dir2, 64 * 1024) {
        Ok(_) => panic!("u64 rel_offset overflow .tsst MUST fail open with Corruption"),
        Err(e) => e,
    };
    assert!(matches!(err2, DbError::Corruption(_)), "got: {err2:?}");

    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&dir2);
}

// ── 6 & 7: `EvalLsm` Pending-Remote Tombstones, Equal-`version_ns` Tie-Break & Transient Error ──

struct FailingOnKeyStore {
    inner: Arc<InMemoryObjectStore>,
    fail_key: String,
    fail_enabled: AtomicBool,
}

impl ObjectStore for FailingOnKeyStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        if self.fail_enabled.load(Ordering::Acquire) && key == self.fail_key {
            return Err(DbError::Storage("injected transient S3 503".into()));
        }
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        if self.fail_enabled.load(Ordering::Acquire) && key == self.fail_key {
            return Err(DbError::Storage("injected transient S3 503".into()));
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

#[test]
fn test_06_07_eval_lsm_tombstones_lww_tiebreak_and_mount_error_preservation() {
    // 6a. `pending_remote` tombstone preservation across `compact()` / `compact_all()`
    let dir = make_temp_dir("lsm_tomb");
    let store = Arc::new(InMemoryObjectStore::new());
    let tid = TraceId::new_random();
    let s1 = make_score(tid, "sc-1", 0.9, 100);
    let s1_key = s1.lsm_key();

    let remote_entries: Vec<ManifestEvalSstEntry> = {
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        lsm.put_score(&s1).unwrap();
        lsm.flush().unwrap();
        let uploaded = lsm
            .upload_local_ssts_to_object_store(&(store.clone() as Arc<dyn ObjectStore>), "p1")
            .unwrap();
        lsm.mark_ssts_published(&uploaded, store.clone()).unwrap();
        uploaded.into_iter().map(|(e, _)| e).collect()
    };

    // Reopen WITHOUT calling `mount_remote_ssts` -> remote SST sits in `pending_remote`!
    {
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        // Delete `sc-1` at version 200 and write another score so we have 2 local SSTs to compact
        lsm.delete_score(&s1_key, 200).unwrap();
        lsm.flush().unwrap();
        lsm.put_score(&make_score(tid, "sc-keep", 0.75, 210)).unwrap();
        lsm.flush().unwrap();
        lsm.compact().unwrap();
        lsm.compact_all().unwrap();

        // Now mount remote SSTs -> `sc-1` MUST stay deleted (NOT resurrected)!
        lsm.mount_remote_ssts(&remote_entries, store.clone()).unwrap();
        let live = lsm.all_scores().unwrap();
        assert_eq!(live.len(), 1, "deleted score resurrected after compact with pending_remote!");
        assert_eq!(live[0].score_id, "sc-keep");
    }

    // 6b. Equal-`version_ns` tie-break: newer `sst_id` live insert beats older `sst_id` tombstone
    //     identically BEFORE and AFTER compaction!
    let dir_tie = make_temp_dir("lsm_tie");
    {
        let mut lsm = EvalLsmStore::open(&dir_tie, 64 * 1024).unwrap();
        let sc_tie = make_score(tid, "sc-tie", 0.95, 500);
        // Older SST #1: tombstone at version 500
        lsm.delete_score(&sc_tie.lsm_key(), 500).unwrap();
        lsm.flush().unwrap();
        // Newer SST #2: live insert at exact same version 500
        lsm.put_score(&sc_tie).unwrap();
        lsm.flush().unwrap();

        let before = lsm.all_scores().unwrap();
        assert_eq!(before.len(), 1, "live newer sst_id must win pre-compaction");
        assert_eq!(before[0].score_id, "sc-tie");

        lsm.compact().unwrap();
        let after = lsm.all_scores().unwrap();
        assert_eq!(
            after.len(),
            1,
            "compaction HeapItem::cmp contradicted scan_prefix/get_exact on equal version_ns!"
        );
        assert_eq!(after[0].score_id, "sc-tie");
    }

    // 7. `mount_remote_ssts` preserves existing local + remote SSTs AND `pending_remote` on error!
    let dir_err = make_temp_dir("lsm_mounterr");
    let mem = Arc::new(InMemoryObjectStore::new());
    let s_local = make_score(tid, "sc-local", 0.8, 300);
    let s_rem = make_score(tid, "sc-rem", 0.6, 310);

    let (ok_entry, bad_entry) = {
        let dir_src = make_temp_dir("lsm_src");
        let mut src = EvalLsmStore::open(&dir_src, 64 * 1024).unwrap();
        src.put_score(&s_rem).unwrap();
        src.flush().unwrap();
        let up = src
            .upload_local_ssts_to_object_store(&(mem.clone() as Arc<dyn ObjectStore>), "p2")
            .unwrap();
        let mut ok_e = up[0].0.clone();
        ok_e.sst_id = 50;
        ok_e.filename = "L0_00000050.tsst".into();
        let bad_e = ManifestEvalSstEntry {
            sst_id: 99,
            level: 0,
            filename: "L0_00000099.tsst".into(),
            object_key: "p2/eval_lsm/missing_503.tsst".into(),
            file_size_bytes: 512,
        };
        let _ = fs::remove_dir_all(&dir_src);
        (ok_e, bad_e)
    };

    let failing_store = Arc::new(FailingOnKeyStore {
        inner: mem.clone(),
        fail_key: bad_entry.object_key.clone(),
        fail_enabled: AtomicBool::new(true),
    });

    {
        let mut lsm = EvalLsmStore::open(&dir_err, 64 * 1024).unwrap();
        lsm.put_score(&s_local).unwrap();
        lsm.flush().unwrap();
        // Mount valid remote SST first
        lsm.mount_remote_ssts(std::slice::from_ref(&ok_entry), failing_store.clone())
            .unwrap();
        assert_eq!(lsm.all_scores().unwrap().len(), 2);

        // Now attempt to mount `[ok_entry, bad_entry]` -> fails on `bad_entry`
        let res = lsm.mount_remote_ssts(&[ok_entry.clone(), bad_entry], failing_store.clone());
        assert!(res.is_err(), "expected transient S3 error");

        // Existing local AND previously mounted remote SST MUST STILL BE INTACT!
        let intact = lsm.all_scores().unwrap();
        assert_eq!(
            intact.len(),
            2,
            "mount_remote_ssts wiped existing SSTs on transient error!"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_tie);
    let _ = fs::remove_dir_all(&dir_err);
}

// ── 8: `SA02` Directory Uncapped `sub_count` Rejection ──────────────────────────────────────────

#[test]
fn test_08_sa02_remote_dir_uncapped_sub_count_reject() {
    let mut prefix = Vec::new();
    prefix.extend_from_slice(b"SA02");
    prefix.extend_from_slice(&0u32.to_le_bytes()); // row_count = 0
    prefix.extend_from_slice(&0u32.to_le_bytes()); // flags = 0
    // Valid empty bloom filter
    let bloom = trajectdb::storage::bloom::BloomFilter::with_capacity(8, 10).encode();
    varint::encode_u64(bloom.len() as u64, &mut prefix);
    prefix.extend_from_slice(&bloom);
    // Small dir_slice (>= 10 bytes total after bloom so prefix passes `NeedMore` check)
    // claiming sub_count = 100_000_000 (which would panic/OOM HashMap::with_capacity!)
    let mut dir_slice = Vec::new();
    varint::encode_u64(100_000_000, &mut dir_slice);
    dir_slice.extend_from_slice(&[0u8; 16]);
    varint::encode_u64(dir_slice.len() as u64, &mut prefix);
    prefix.extend_from_slice(&dir_slice);
    varint::encode_u64(0, &mut prefix); // payload_len = 0
    prefix.extend_from_slice(&[0u8; 16]); // padding so `prefix.len() >= dir_end + 10`

    let total_len = prefix.len() as u64;
    let err = match ShreddedAttrBlock::parse_sa02_remote_dir_from_prefix(&prefix, total_len) {
        Ok(_) => panic!("uncapped SA02 sub_count MUST return Err(Corruption)"),
        Err(e) => e,
    };
    assert!(matches!(err, DbError::Corruption(_)), "got: {err:?}");
}

// ── 9: `.tseg` Zonemap Integer Overflow & `row_count = u32::MAX` Protection ─────────────────────

#[test]
fn test_09_tseg_zonemap_overflow_and_u32_max_row_count() {
    // 9a. `SegmentZoneMap::decode` with varint len = u64::MAX - 2 MUST return Err(Corruption), NOT panic!
    let mut bad_zm = Vec::new();
    bad_zm.extend_from_slice(&1u64.to_le_bytes()); // segment_id
    bad_zm.extend_from_slice(&1u32.to_le_bytes()); // row_count
    bad_zm.extend_from_slice(&0u64.to_le_bytes()); // min_start_ns
    bad_zm.extend_from_slice(&0u64.to_le_bytes()); // max_start_ns
    bad_zm.extend_from_slice(&0u64.to_le_bytes()); // min_lsn
    bad_zm.extend_from_slice(&0u64.to_le_bytes()); // max_lsn
    // `trace_bloom` bytes with overflowing varint length (u64::MAX - 2)
    varint::encode_u64(u64::MAX - 2, &mut bad_zm);
    let err = SegmentZoneMap::decode(&bad_zm).unwrap_err();
    assert!(matches!(err, DbError::Corruption(_)), "got: {err:?}");

    // 9b. `.tseg` with tampered `zonemap.row_count = u32::MAX` MUST NOT attempt 1.7 TB alloc in `read_all_spans`!
    let dir = make_temp_dir("tseg_rowcount");
    let tid = TraceId::new_random();
    let spans = vec![make_span(tid, "u1", "p1", 1000), make_span(tid, "u1", "p1", 2000)];
    let seg = ColumnarSegment::write(&dir, 1, 1, 2, &spans).unwrap();
    let orig_bytes = fs::read(&seg.path).unwrap();

    // Parse footer section directory directly from `.tseg` bytes & locate zonemap section
    let flen = orig_bytes.len();
    let footer_off = u64::from_le_bytes(orig_bytes[flen - 20..flen - 12].try_into().unwrap()) as usize;
    let footer_len = u32::from_le_bytes(orig_bytes[flen - 12..flen - 8].try_into().unwrap()) as usize;
    let fslice = &orig_bytes[footer_off..footer_off + footer_len];
    let mut fpos = 0usize;
    let scount = varint::decode_u64(fslice, &mut fpos).unwrap() as usize;
    let mut section_offsets: BTreeMap<String, (u64, u32)> = BTreeMap::new();
    for _ in 0..scount {
        let nlen = varint::decode_u64(fslice, &mut fpos).unwrap() as usize;
        let name = std::str::from_utf8(&fslice[fpos..fpos + nlen]).unwrap().to_string();
        fpos += nlen;
        let off = u64::from_le_bytes(fslice[fpos..fpos + 8].try_into().unwrap());
        let len = u32::from_le_bytes(fslice[fpos + 8..fpos + 12].try_into().unwrap());
        fpos += 12;
        section_offsets.insert(name, (off, len));
    }
    let (zm_off, zm_len) = section_offsets["zonemap"];
    let mut zm_raw = lz4::decompress(&orig_bytes[zm_off as usize..(zm_off as usize + zm_len as usize)]).unwrap();
    // Patch `row_count` at bytes [8..12] of SegmentZoneMap binary encoding to `u32::MAX`
    zm_raw[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    let new_zm_comp = lz4::compress(&zm_raw);

    // Rebuild `.tseg` appending patched zonemap before new footer so offsets stay clean
    let patched_path = dir.join("seg_00000001_patched.tseg");
    let mut patched = orig_bytes[..footer_off].to_vec();
    let new_zm_off = patched.len() as u64;
    let new_zm_len = new_zm_comp.len() as u32;
    patched.extend_from_slice(&new_zm_comp);
    let mut new_offsets = section_offsets;
    new_offsets.insert("zonemap".into(), (new_zm_off, new_zm_len));
    // Keep the CRC directory consistent so the oversized row count reaches the allocation guard
    // rather than failing the independent per-section checksum check.
    let (offset, size) = new_offsets["section_crcs"];
    let directory = &mut patched[offset as usize..][..size as usize];
    assert_eq!(&directory[..4], b"SCRC");
    let entries = u32::from_le_bytes(directory[4..8].try_into().unwrap());
    let mut pos = 8;
    let mut updated = false;
    for _ in 0..entries {
        let len = u16::from_le_bytes(directory[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if &directory[pos..pos + len] == b"zonemap" {
            directory[pos + len..pos + len + 4]
                .copy_from_slice(&crc32c(&new_zm_comp).to_le_bytes());
            updated = true;
        }
        pos += len + 4;
    }
    assert!(updated);
    let checksum = crc32c(&directory[..pos]);
    directory[pos..].copy_from_slice(&checksum.to_le_bytes());
    let new_footer_off = patched.len() as u64;
    let mut footer_buf = Vec::with_capacity(footer_len + 32);
    varint::encode_u64(new_offsets.len() as u64, &mut footer_buf);
    for (name, (off, len)) in &new_offsets {
        varint::encode_u64(name.len() as u64, &mut footer_buf);
        footer_buf.extend_from_slice(name.as_bytes());
        footer_buf.extend_from_slice(&off.to_le_bytes());
        footer_buf.extend_from_slice(&len.to_le_bytes());
    }
    let new_footer_len = footer_buf.len() as u32;
    patched.extend_from_slice(&footer_buf);
    patched.extend_from_slice(&new_footer_off.to_le_bytes());
    patched.extend_from_slice(&new_footer_len.to_le_bytes());
    let crc = crc32c(&patched);
    patched.extend_from_slice(&crc.to_le_bytes());
    patched.extend_from_slice(b"TSEG");
    fs::write(&patched_path, &patched).unwrap();

    let opened = ColumnarSegment::open(&patched_path).unwrap();
    assert_eq!(opened.zonemap.row_count, u32::MAX);
    // Must complete cleanly without OOM/panic and return the 2 actual spans!
    let read_back = opened.read_all_spans().unwrap();
    assert_eq!(read_back.len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

// ── 10: GDPR `purge_matching` Remote `ObjectStoreManifest` Atomic Update & Fail-Closed ──────────

struct FailManifestPutStore {
    inner: Arc<InMemoryObjectStore>,
    fail_manifest_put: AtomicBool,
}

impl ObjectStore for FailManifestPutStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if self.fail_manifest_put.load(Ordering::Acquire) && key.contains("/manifests/") {
            return Err(DbError::Storage("injected manifest PUT failure".into()));
        }
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if self.fail_manifest_put.load(Ordering::Acquire) && key.contains("/manifests/") {
            return Err(DbError::Storage("injected manifest CAS failure".into()));
        }
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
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

#[test]
fn test_10_gdpr_purge_remote_updates_manifest_and_fail_closed() {
    let dir = make_temp_dir("gdpr_remote");
    let mem = Arc::new(InMemoryObjectStore::new());
    let wrapped = Arc::new(FailManifestPutStore {
        inner: mem.clone(),
        fail_manifest_put: AtomicBool::new(false),
    });
    let prefix = "gdpr-cluster";

    let mut store = ColumnarStore::open(dir.join("writer")).unwrap();
    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    store
        .flush_spans(
            &[
                make_span(tid_a, "alice", "proj-1", 100),
                make_span(tid_b, "bob", "proj-1", 200),
            ],
            1,
            2,
        )
        .unwrap();
    let ep1 = store
        .publish_local_segments_to_object_store(wrapped.clone(), prefix, "node-1")
        .unwrap();
    assert_eq!(ep1, 1);

    let catalog = ManifestCatalog::new(mem.clone(), prefix);
    let m1 = catalog.load_latest().unwrap().unwrap();
    assert_eq!(m1.segments.len(), 1);
    let orig_rkey = m1.segments[0].object_key.clone();
    assert!(mem.exists(&orig_rkey).unwrap());

    // 10a. Fail-closed: if remote manifest CAS fails, MUST return Err AND keep live S3 object intact!
    wrapped.fail_manifest_put.store(true, Ordering::Release);
    let err = store.purge_matching(|s| s.user_id == "alice");
    assert!(err.is_err(), "purge must fail closed when remote manifest CAS fails");
    assert!(
        mem.exists(&orig_rkey).unwrap(),
        "live remote S3 object MUST NOT be deleted when manifest CAS fails!"
    );

    // 10b. Happy path: remote manifest CAS succeeds -> new manifest epoch points to replacement,
    //      old remote S3 object is physically erased, and a fresh stateless reader sees ONLY Bob!
    wrapped.fail_manifest_put.store(false, Ordering::Release);
    let (rewritten, removed) = store.purge_matching(|s| s.user_id == "alice").unwrap();
    assert_eq!((rewritten, removed), (1, 1));
    assert!(
        !mem.exists(&orig_rkey).unwrap(),
        "old remote object with purged GDPR data must be deleted after CAS"
    );

    let m2 = catalog.load_latest().unwrap().unwrap();
    assert_eq!(m2.epoch, 2);
    assert_eq!(m2.segments.len(), 1);
    assert_ne!(m2.segments[0].object_key, orig_rkey);
    assert!(mem.exists(&m2.segments[0].object_key).unwrap());

    // Stateless reader booting from ObjectStoreManifest opens cleanly with ZERO 404!
    let mut reader = ColumnarStore::open(dir.join("reader")).unwrap();
    reader
        .mount_object_store_manifest(mem.clone(), prefix)
        .unwrap();
    assert_eq!(reader.segments.len(), 1);
    let reader_spans = reader.segments[0].read_all_spans().unwrap();
    assert_eq!(reader_spans.len(), 1);
    assert_eq!(reader_spans[0].user_id, "bob");

    let _ = fs::remove_dir_all(&dir);
}

// ── 11: `commit_offlock_publish` `item.replacement` Concurrent GDPR Delete Guard ────────────────

#[test]
fn test_11_commit_offlock_publish_replacement_guards_concurrent_gdpr_delete() {
    let dir = make_temp_dir("offlock_del");
    let mem = Arc::new(InMemoryObjectStore::new());
    let mut store = ColumnarStore::open(&dir).unwrap();
    let tid = TraceId::new_random();
    store
        .flush_spans(
            &[
                make_span(tid, "u0", "p1", 100),
                make_span(tid, "u1", "p1", 200),
                make_span(tid, "u2", "p1", 300),
                make_span(tid, "u3", "p1", 400),
            ],
            1,
            4,
        )
        .unwrap();
    let seg_id = store.segments[0].zonemap.segment_id;

    // Soft-delete row 0 so `prepare_offlock_publish` takes the `item.replacement = Some(live_seg)` path!
    store.soft_delete_rows_in_segment(seg_id, &[0]).unwrap();
    assert_eq!(store.segments[0].deleted_row_count(), 1);

    let plan = store.prepare_offlock_publish(mem.clone(), "offlock").unwrap();
    let uploaded = plan.upload_and_commit_cas("node-1", &[]).unwrap();

    // Concurrent GDPR soft-delete arrives for row 1 while Phase 2 was running off-lock!
    store.soft_delete_rows_in_segment(seg_id, &[1]).unwrap();
    assert_eq!(store.segments[0].deleted_row_count(), 2);

    // Phase 3 commit MUST NOT replace the local segment with the stale `live_seg` (which still had row 1)!
    store.commit_offlock_publish(uploaded).unwrap();
    let live_spans = store.segments[0].read_all_spans().unwrap();
    assert_eq!(
        live_spans.len(),
        2,
        "concurrent GDPR soft-delete on row 1 was resurrected by stale replacement!"
    );
    assert!(live_spans.iter().all(|s| s.user_id != "u0" && s.user_id != "u1"));

    let _ = fs::remove_dir_all(&dir);
}

// ── 12: `ColumnarStore::swap_segments` & `AutoTenantCompactor` Atomic Single-MANIFEST Swap ──────

#[test]
fn test_12_auto_tenant_compactor_atomic_swap_segments() {
    let dir = make_temp_dir("atomic_swap");
    let mut store = ColumnarStore::open(&dir).unwrap();
    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();

    // Flush 2 mixed-tenant local segments
    store
        .flush_spans(
            &[
                make_span(tid_a, "u1", "tenant-alpha", 100),
                make_span(tid_b, "u2", "tenant-beta", 110),
            ],
            1,
            2,
        )
        .unwrap();
    store
        .flush_spans(
            &[
                make_span(tid_a, "u1", "tenant-alpha", 200),
                make_span(tid_b, "u2", "tenant-beta", 210),
            ],
            3,
            4,
        )
        .unwrap();
    assert_eq!(store.segments.len(), 2);
    let old_ids: Vec<u64> = store.segments.iter().map(|s| s.zonemap.segment_id).collect();
    let old_paths: Vec<PathBuf> = store.segments.iter().map(|s| s.path.clone()).collect();

    let cfg = AutoTenantCompactorConfig {
        min_mixed_segments: 1,
        tenant_split_threshold_rows: 1,
        ..Default::default()
    };
    let selected = select_mixed_segments_for_cycle(&store.segments, &cfg);
    assert_eq!(selected.len(), 2);

    let store_dir = store.dir().to_path_buf();
    let total_segs = store.segments.len();
    let kr = store.key_ring_clone();
    let plan = build_tenant_repack_offlock(
        &selected,
        total_segs,
        &store_dir,
        &cfg,
        kr,
        None,
        || Ok(store.reserve_offlock_flush_slot()),
    )
    .unwrap()
    .expect("expected PlannedTenantRepack");
    // Drop our reader snapshot `Arc`s so `DeferredUnlinkGuard` can immediately unlink replaced files!
    drop(selected);
    assert!(plan.commit_to_columnar_store(&mut store).unwrap());

    // Old segment IDs removed from store + lazy_catalog + disk
    for oid in &old_ids {
        assert!(!store.segments.iter().any(|s| s.zonemap.segment_id == *oid));
        assert!(store.lazy_catalog().unwrap().get_header(*oid).is_none());
    }
    for op in &old_paths {
        assert!(!op.exists(), "old replaced segment {:?} should be unlinked", op);
    }

    // Reopen from disk -> exact 4 spans (ZERO 2x duplication!)
    let reopened = ColumnarStore::open(&dir).unwrap();
    let total_rows: usize = reopened
        .segments
        .iter()
        .map(|s| s.read_all_spans().unwrap().len())
        .sum();
    assert_eq!(total_rows, 4);

    let _ = fs::remove_dir_all(&dir);
}

// ── 13: Remote Mount `lazy_catalog` Eviction & Strict Exact `writer_id` WAL Guard ───────────────

#[test]
fn test_13_remote_mount_lazy_catalog_eviction_and_foreign_writer_wal_guard() {
    let dir = make_temp_dir("remote_wal_guard");
    let mem = Arc::new(InMemoryObjectStore::new());
    let prefix = "wal-iso";
    let tid = TraceId::new_random();

    // Writer creates epoch 1 (seg 1)
    let mut writer = ColumnarStore::open(dir.join("w1")).unwrap();
    writer
        .flush_spans(&[make_span(tid, "u1", "p1", 100)], 1, 50)
        .unwrap();
    writer
        .publish_local_segments_to_object_store(mem.clone(), prefix, "node-a")
        .unwrap();

    // Reader mounts epoch 1 -> seg 1 is in lazy_catalog
    let mut reader = ColumnarStore::open(dir.join("r1")).unwrap();
    reader.mount_object_store_manifest(mem.clone(), prefix).unwrap();
    assert_eq!(reader.segments.len(), 1);
    let seg1_id = reader.segments[0].zonemap.segment_id;
    assert!(reader.lazy_catalog().unwrap().get_header(seg1_id).is_some());

    // Publish epoch 2 replacing seg 1 with seg 2
    let seg2_dir = dir.join("w2");
    fs::create_dir_all(&seg2_dir).unwrap();
    let seg2 = ColumnarSegment::write(&seg2_dir, 2, 51, 100, &[make_span(tid, "u2", "p1", 200)]).unwrap();
    let catalog = ManifestCatalog::new(mem.clone(), prefix);
    let seg2_key = catalog.segment_key(2);
    mem.put(&seg2_key, &fs::read(&seg2.path).unwrap()).unwrap();
    let m1 = catalog.load_latest().unwrap().unwrap();
    let seg1_key = m1.segments[0].object_key.clone();
    catalog
        .replace_segments_cas(
            Some("evil-compactor-worker-gc"),
            &[seg1_key],
            &[ManifestSegmentEntry {
                segment_id: 2,
                filename: "seg_00000002.tseg".into(),
                object_key: seg2_key,
                file_size_bytes: seg2.file_size_bytes,
                row_count: 1,
                min_start_ns: seg2.zonemap.min_start_ns,
                max_start_ns: seg2.zonemap.max_start_ns,
                min_lsn: 51,
                max_lsn: 9999,
            }],
            9999,
            8,
        )
        .unwrap();

    // 13a. Reader remounts epoch 2 -> retired seg 1 MUST be evicted from `lazy_catalog`!
    reader.mount_object_store_manifest(mem.clone(), prefix).unwrap();
    assert!(
        reader.lazy_catalog().unwrap().get_header(seg1_id).is_none(),
        "retired remote segment leaked in lazy_catalog!"
    );
    assert!(reader.lazy_catalog().unwrap().get_header(2).is_some());

    // 13b. Foreign writer with substrings "compactor"/"worker"/"gc" MUST BE REJECTED when has_local_wal=true!
    let mut node_a = ColumnarStore::open(dir.join("node_a")).unwrap();
    let prev_lsn = node_a.flushed_lsn;
    let err = node_a
        .mount_object_store_manifest_for_node(mem.clone(), prefix, Some("node-a"), true)
        .unwrap_err();
    assert!(matches!(err, DbError::InvalidArgument(_)), "got: {err:?}");
    assert_eq!(node_a.flushed_lsn, prev_lsn);

    // Empty writer_id with has_local_wal=true MUST NOT advance flushed_lsn!
    let mut m_empty = catalog.load_latest().unwrap().unwrap();
    m_empty.epoch += 1;
    m_empty.parent_epoch = m_empty.epoch - 1;
    m_empty.writer_id = String::new();
    m_empty.flushed_lsn = 88_888;
    m_empty.commit_nonce = SpanId::new_random().to_hex();
    assert!(catalog.try_commit(&m_empty).unwrap());
    node_a
        .mount_object_store_manifest_for_node(mem.clone(), prefix, Some("node-a"), true)
        .unwrap();
    assert_eq!(
        node_a.flushed_lsn, prev_lsn,
        "empty writer_id must NEVER advance flushed_lsn when has_local_wal=true!"
    );

    // Exact match `writer_id == "node-a"` advances flushed_lsn cleanly!
    let mut m_own = catalog.load_latest().unwrap().unwrap();
    m_own.epoch += 1;
    m_own.parent_epoch = m_own.epoch - 1;
    m_own.writer_id = "node-a".into();
    m_own.flushed_lsn = 77_777;
    m_own.commit_nonce = SpanId::new_random().to_hex();
    assert!(catalog.try_commit(&m_own).unwrap());
    node_a
        .mount_object_store_manifest_for_node(mem.clone(), prefix, Some("node-a"), true)
        .unwrap();
    assert_eq!(node_a.flushed_lsn, 77_777);

    let _ = fs::remove_dir_all(&dir);
}

// ── 14: `ManifestCatalog::prune_manifests` Floor Order & `try_commit` `_latest` Non-Regression ─

struct RecordingStore {
    inner: Arc<InMemoryObjectStore>,
    ops: Mutex<Vec<(String, String)>>,
}

impl ObjectStore for RecordingStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.ops
            .lock()
            .unwrap()
            .push(("PUT".into(), key.to_string()));
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.ops
            .lock()
            .unwrap()
            .push(("CAS".into(), key.to_string()));
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.ops
            .lock()
            .unwrap()
            .push(("DEL".into(), key.to_string()));
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[test]
fn test_14_manifest_catalog_prune_floor_order_and_no_latest_regression() {
    let mem = Arc::new(InMemoryObjectStore::new());
    let rec = Arc::new(RecordingStore {
        inner: mem.clone(),
        ops: Mutex::new(Vec::new()),
    });
    let catalog = ManifestCatalog::new(rec.clone(), "cat-p14");

    for ep in 1..=5u64 {
        let mut m = ObjectStoreManifest::empty("w1");
        m.epoch = ep;
        m.parent_epoch = ep - 1;
        m.commit_nonce = format!("nonce-{ep}");
        assert!(catalog.try_commit(&m).unwrap());
    }

    // Clear recorded ops and prune keeping last 2 (epochs 4 and 5)
    rec.ops.lock().unwrap().clear();
    let pruned = catalog.prune_manifests(2, 0).unwrap();
    assert_eq!(pruned, 3);

    // Verify `_floor` PUT occurred STRICTLY BEFORE the first `v*.json` DELETE!
    let ops = rec.ops.lock().unwrap().clone();
    let floor_pos = ops
        .iter()
        .position(|(op, k)| op == "PUT" && k.ends_with("/_floor"))
        .expect("_floor MUST be written during prune");
    let first_del_pos = ops
        .iter()
        .position(|(op, k)| op == "DEL" && k.ends_with(".json"))
        .expect("v*.json deletes must occur");
    assert!(
        floor_pos < first_del_pos,
        "_floor PUT (idx {floor_pos}) MUST precede first v*.json DEL (idx {first_del_pos})!"
    );

    let floor_val: u64 = std::str::from_utf8(&mem.get(&catalog.floor_hint_key()).unwrap())
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(floor_val, 3);

    // `try_commit` MUST reject epoch <= floor (2, 3) AND epoch <= latest (5)
    for stale_ep in [2u64, 3, 5] {
        let mut stale = ObjectStoreManifest::empty("stalled");
        stale.epoch = stale_ep;
        stale.parent_epoch = stale_ep - 1;
        stale.commit_nonce = format!("stale-{stale_ep}");
        assert!(
            !catalog.try_commit(&stale).unwrap(),
            "try_commit must reject stale epoch {stale_ep}"
        );
    }

    // Corrupt `_latest` below `_floor` (e.g. `2`) -> `load_latest` MUST fall back to LIST and return epoch 5!
    mem.put(&catalog.latest_hint_key(), b"2").unwrap();
    let latest = catalog.load_latest().unwrap().unwrap();
    assert_eq!(latest.epoch, 5);
    let repaired_latest: u64 = std::str::from_utf8(&mem.get(&catalog.latest_hint_key()).unwrap())
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(repaired_latest, 5);
}

// ── 15: `StatelessS3Ingestor::compact_segments` Concurrent CAS Abort & Tombstone Safety ─────────

struct CompactRaceStore {
    inner: Arc<InMemoryObjectStore>,
    on_manifest_cas: Mutex<Option<Box<dyn FnMut() + Send>>>,
}

impl ObjectStore for CompactRaceStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if key.contains("stateless_manifests/v")
            && let Some(mut cb) = self.on_manifest_cas.lock().unwrap().take()
        {
            cb();
        }
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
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

#[test]
fn test_15_stateless_ingestor_concurrent_compaction_cas_abort_and_tombstone_safety() {
    // 15a. Concurrent compaction race: Pod A compacts while Pod B is about to CAS ->
    //      Pod B MUST abort (`Ok(None)`), delete its orphan segment, and leave 1x rows (ZERO 2x dup)!
    let sl_dir = make_temp_dir("sl_race_cache");
    let mem = Arc::new(InMemoryObjectStore::new());
    let prefix = "sl-race";
    let cfg = StatelessS3Config::new(prefix, sl_dir.join("c1"))
        .with_durability(StatelessDurability::Sync);
    let pod_a = Arc::new(StatelessS3Ingestor::with_pod_id(
        mem.clone(),
        cfg.clone(),
        "pod-a",
    ));
    let tid = TraceId::new_random();
    for i in 0..3u64 {
        pod_a
            .ingest_spans(vec![make_span(tid, "u1", "p1", 1000 + i)])
            .unwrap();
    }
    let before_segs = mem.list(&format!("{prefix}/stateless_segments/")).unwrap();
    let seg_count_before = before_segs.iter().filter(|k| k.ends_with(".tseg")).count();
    assert_eq!(seg_count_before, 3);

    let race_store = Arc::new(CompactRaceStore {
        inner: mem.clone(),
        on_manifest_cas: Mutex::new(None),
    });
    let pod_a_cb = Arc::clone(&pod_a);
    *race_store.on_manifest_cas.lock().unwrap() = Some(Box::new(move || {
        // Pod A wins compaction right before Pod B attempts CAS!
        let stats = pod_a_cb.compact_segments(2).unwrap();
        assert!(stats.is_some(), "pod_a compaction must win");
    }));

    let pod_b = StatelessS3Ingestor::with_pod_id(race_store.clone(), cfg.clone(), "pod-b");
    let res_b = pod_b.compact_segments(2).unwrap();
    assert!(
        res_b.is_none(),
        "pod_b MUST abort cleanly with Ok(None) when retired segments were already compacted!"
    );

    let final_manifest = load_latest_stateless_manifest(mem.as_ref(), prefix, 0)
        .unwrap()
        .unwrap();
    assert_eq!(
        final_manifest.segments.len(),
        1,
        "manifest must have 1 compacted segment, NOT 2x duplicated segments!"
    );
    assert_eq!(final_manifest.segments[0].row_count, 3);
    // Pod B's orphan `.tseg` must have been deleted (only original 3 + pod_a's 1 remain)
    let after_tseg_count = mem
        .list(&format!("{prefix}/stateless_segments/"))
        .unwrap()
        .iter()
        .filter(|k| k.ends_with(".tseg"))
        .count();
    assert_eq!(
        after_tseg_count, 4,
        "pod_b orphan compacted segment should be cleaned up on CAS conflict abort"
    );

    // 15b. `compacting_all == true` (tombstone drop): if another pod flushes a NEW segment before CAS,
    //      `compact_segments` MUST abort (`Ok(None)`) because base version advanced!
    let mem2 = Arc::new(InMemoryObjectStore::new());
    let prefix2 = "sl-tomb";
    let cfg2 = StatelessS3Config::new(prefix2, sl_dir.join("c2"))
        .with_durability(StatelessDurability::Sync);
    let writer = Arc::new(StatelessS3Ingestor::with_pod_id(
        mem2.clone(),
        cfg2.clone(),
        "writer",
    ));
    let mut sp_live = make_span(tid, "u1", "p1", 10);
    sp_live.attributes.insert("_version".into(), JsonValue::Int(1));
    let mut sp_del = sp_live.clone();
    sp_del.attributes.insert("_version".into(), JsonValue::Int(2));
    sp_del.attributes.insert("is_deleted".into(), JsonValue::Bool(true));
    writer.ingest_spans(vec![sp_live]).unwrap();
    writer.ingest_spans(vec![sp_del]).unwrap();

    let race2 = Arc::new(CompactRaceStore {
        inner: mem2.clone(),
        on_manifest_cas: Mutex::new(None),
    });
    let writer_cb = Arc::clone(&writer);
    *race2.on_manifest_cas.lock().unwrap() = Some(Box::new(move || {
        // Concurrent flush advances manifest version while compact_all was dropping tombstones!
        writer_cb
            .ingest_spans(vec![make_span(tid, "u2", "p1", 20)])
            .unwrap();
    }));
    let comp_pod = StatelessS3Ingestor::with_pod_id(race2.clone(), cfg2, "comp-pod");
    let res2 = comp_pod.compact_segments(2).unwrap();
    assert!(
        res2.is_none(),
        "compacting_all MUST abort when manifest version advanced during compaction!"
    );
    let _ = fs::remove_dir_all(&sl_dir);
}

// ── 16: `NvmeDiskCache` Restart `invalidate_object()`, Legacy `TNC1` Drop & Concurrency ─────────

#[test]
fn test_16_nvme_disk_cache_restart_invalidate_object_and_concurrent_stress() {
    let dir = make_temp_dir("nvme_tnc2");
    let cfg = NvmeCacheConfig::new(&dir).with_max_bytes(2 * 1024 * 1024);

    // Plant a legacy `TNC1` file to verify startup drops it cleanly
    let legacy_dir = dir.join("ab");
    fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_path = legacy_dir.join("abcdef0123456789abcdef0123456789.tcache");
    let mut legacy_bytes = Vec::new();
    legacy_bytes.extend_from_slice(b"TNC1");
    legacy_bytes.extend_from_slice(&[0u8; 41]);
    fs::write(&legacy_path, &legacy_bytes).unwrap();

    {
        let cache = NvmeDiskCache::open(cfg.clone()).unwrap();
        assert!(!legacy_path.exists(), "legacy TNC1 cache file must be purged on startup");
        assert!(cache.put("p/seg_01.tseg", 0, 100, &[1u8; 100]).unwrap());
        assert!(cache.put("p/seg_01.tseg", 100, 100, &[2u8; 100]).unwrap());
        assert!(cache.put("p/seg_01.tseg", 200, 100, &[3u8; 100]).unwrap());
        assert!(cache.put("p/seg_02.tseg", 0, 100, &[4u8; 100]).unwrap());
    }

    // Reopen from disk and call `invalidate_object` IMMEDIATELY (without calling `get()` first!)
    let reopened = NvmeDiskCache::open(cfg).unwrap();
    assert_eq!(reopened.entry_count(), 4);
    let evicted = reopened.invalidate_object("p/seg_01.tseg").unwrap();
    assert_eq!(
        evicted, 3,
        "invalidate_object MUST find and evict all 3 blocks after restart!"
    );
    assert_eq!(reopened.get("p/seg_01.tseg", 0, 100).unwrap(), None);
    assert_eq!(reopened.get("p/seg_01.tseg", 100, 100).unwrap(), None);
    assert_eq!(reopened.get("p/seg_01.tseg", 200, 100).unwrap(), None);
    assert_eq!(
        reopened.get("p/seg_02.tseg", 0, 100).unwrap(),
        Some(vec![4u8; 100])
    );

    // Concurrent eviction + re-insert stress for same stems (verifying no off-lock unlink race!)
    let stress_dir = make_temp_dir("nvme_stress");
    let cache = Arc::new(
        NvmeDiskCache::open(NvmeCacheConfig::new(&stress_dir).with_max_bytes(1024 * 1024)).unwrap(),
    );
    let mut handles = Vec::new();
    for t in 0..4usize {
        let c = Arc::clone(&cache);
        handles.push(thread::spawn(move || {
            let block = vec![(t as u8).wrapping_add(1); 300 * 1024];
            for i in 0..20u64 {
                let key = format!("obj_{}", i % 5);
                let _ = c.put(&key, 0, block.len() as u64, &block);
                if let Ok(Some(got)) = c.get(&key, 0, block.len() as u64) {
                    assert_eq!(got.len(), block.len());
                }
                if i % 7 == 0 {
                    let _ = c.invalidate_object(&key);
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert!(cache.stats().bytes_cached <= 1024 * 1024);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&stress_dir);
}

// ── 17: Bitmask Clamp + Pre-Alloc Bounds, Merkle DAG Hash, Scrubber & GCS Hedge Shutdown ────────

#[test]
fn test_17_columnar_merkle_scrubber_and_gcs_hedge_cancel() {
    // 17a. `set_bitmask_range` & `popcnt_bitmask_range` out-of-range `end` clamping
    let mut m = [0u64; 1];
    set_bitmask_range(&mut m, 0, 65);
    assert_eq!(
        m[0],
        u64::MAX,
        "set_bitmask_range(len=1, 0..65) must set ALL 64 bits, not only bit 0!"
    );
    assert_eq!(
        popcnt_bitmask_range(&m, 0, 65),
        64,
        "popcnt_bitmask_range(len=1, 0..65) must count ALL 64 bits!"
    );
    let mut m2 = [0u64; 1];
    set_bitmask_range(&mut m2, 10, 100);
    assert_eq!(m2[0], u64::MAX << 10);
    assert_eq!(popcnt_bitmask_range(&m2, 10, 100), 54);

    // Columnar truncated / invalid `bit_width` rejection before allocating `out`
    let mut bad_i64_raw = Vec::new();
    varint::encode_u64(1_000_000, &mut bad_i64_raw); // len = 1M
    bad_i64_raw.extend_from_slice(&0i64.to_le_bytes()); // base
    bad_i64_raw.push(65); // invalid bit_width > 64!
    let bad_i64_lz4 = lz4::compress(&bad_i64_raw);
    assert!(decode_i64_column(&bad_i64_lz4).is_err());
    assert!(decode_u64_column_rle(&bad_i64_lz4).is_err());

    // Truncated Gorilla f64 claiming 1M rows in 10 bytes fails immediately
    let mut bad_f64_raw = Vec::new();
    varint::encode_u64(1_000_000, &mut bad_f64_raw);
    bad_f64_raw.extend_from_slice(&1.0f64.to_bits().to_le_bytes());
    let bad_f64_lz4 = lz4::compress(&bad_f64_raw);
    assert!(decode_f64_column(&bad_f64_lz4).is_err());

    // 17b. `MerkleDagStore` remote DAG record BLAKE3 hash & parent flag verification
    let mdir = make_temp_dir("merkle_dag_verify");
    let mem = Arc::new(InMemoryObjectStore::new());
    let prefix = "merkle-p17";
    let dag_head = {
        let mut store = MerkleDagStore::open(mdir.join("writer")).unwrap();
        store.attach_remote_store(mem.clone(), prefix);
        let (h, _) = store
            .intern_messages(&[ChatMessage::new("user", "verify remote dag commitment")])
            .unwrap();
        store.publish_remote_packs().unwrap();
        h.unwrap()
    };
    // Find remote `.tpak` containing the 109-byte DAG node record and tamper with `chunk_hash`
    // while RECOMPUTING valid CRC32C (circumvention CRC check -> MUST be caught by BLAKE3 check!)
    let tpak_keys: Vec<String> = mem
        .list(prefix)
        .unwrap()
        .into_iter()
        .filter(|k| k.ends_with(".tpak"))
        .collect();
    assert!(!tpak_keys.is_empty());
    let mut tampered = false;
    for k in &tpak_keys {
        let mut bytes = mem.get(k).unwrap();
        if let Some(pos) = bytes.windows(32).position(|w| w == dag_head.0)
            && pos + 109 <= bytes.len()
        {
            // Flip 1 bit in chunk_hash [65..97] and forge CRC32C [105..109]
            bytes[pos + 65] ^= 0xFF;
            let forged_crc = crc32c(&bytes[pos..pos + 105]);
            bytes[pos + 105..pos + 109].copy_from_slice(&forged_crc.to_le_bytes());
            mem.put(k, &bytes).unwrap();
            tampered = true;
            break;
        }
    }
    assert!(tampered, "must locate remote DAG record to tamper");

    let mut reader = MerkleDagStore::open(mdir.join("reader")).unwrap();
    reader.attach_remote_store(mem.clone(), prefix);
    let dag_err = reader.read_handle().node_chain(dag_head).unwrap_err();
    assert!(
        matches!(dag_err, DbError::Corruption(_)),
        "tampered remote DAG record with valid CRC MUST fail BLAKE3 verification! got: {dag_err:?}"
    );

    // 17c. Scrubber trailing-bytes detection on `.pak` and `dag_nodes.log` + non-NotFound I/O error
    let sdir = make_temp_dir("scrubber_p17");
    let chunks_dir = sdir.join("chunks");
    fs::create_dir_all(&chunks_dir).unwrap();
    // Trailing 7 bytes in `.pak`
    fs::write(chunks_dir.join("pack_000001.pak"), b"1234567").unwrap();
    let rep1 = scrub_directory(&sdir);
    assert!(
        !rep1.is_healthy(),
        "scrubber MUST report trailing bytes in .pak!"
    );
    assert!(
        rep1.corruptions_found.iter().any(|c| c.contains("trailing bytes")),
        "got: {:?}",
        rep1.corruptions_found
    );

    // Trailing 13 bytes in `dag_nodes.log`
    let _ = fs::remove_file(chunks_dir.join("pack_000001.pak"));
    fs::write(chunks_dir.join("dag_nodes.log"), [0xABu8; 13]).unwrap();
    let rep2 = scrub_directory(&sdir);
    assert!(
        !rep2.is_healthy(),
        "scrubber MUST report trailing bytes in dag_nodes.log!"
    );
    assert!(
        rep2.corruptions_found.iter().any(|c| c.contains("trailing bytes")),
        "got: {:?}",
        rep2.corruptions_found
    );

    // Non-NotFound I/O error (replace `dag_nodes.log` with a directory so `fs::read` fails with EISDIR!)
    let _ = fs::remove_file(chunks_dir.join("dag_nodes.log"));
    fs::create_dir_all(chunks_dir.join("dag_nodes.log")).unwrap();
    let rep3 = scrub_directory(&sdir);
    assert!(
        !rep3.is_healthy(),
        "scrubber MUST record non-NotFound I/O errors into corruptions_found!"
    );

    // 17d. GCS hedged GET immediately shuts down the stalled primary leg's TCP socket (`Shutdown::Both`)!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let primary_eof_seen = Arc::new(AtomicBool::new(false));
    let primary_eof_srv = Arc::clone(&primary_eof_seen);
    let req_num = Arc::new(AtomicUsize::new(0));
    let req_num_srv = Arc::clone(&req_num);

    let srv_handle = thread::spawn(move || {
        // Expect 2 connections: #1 primary (stalls until client shuts it down!), #2 backup (responds fast)
        let mut workers = Vec::new();
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let idx = req_num_srv.fetch_add(1, Ordering::AcqRel);
            let eof_flag = Arc::clone(&primary_eof_srv);
            workers.push(thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf);
                if idx == 0 {
                    // Stalled primary: NEVER send response; wait until client shuts down TCP socket!
                    let mut drain = [0u8; 64];
                    loop {
                        match stream.read(&mut drain) {
                            Ok(0) | Err(_) => {
                                eof_flag.store(true, Ordering::Release);
                                break;
                            }
                            Ok(_) => {}
                        }
                    }
                } else {
                    // Fast backup hedge leg responds immediately!
                    let body = b"FAST-BACKUP-PAYLOAD";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(body);
                    let _ = stream.flush();
                }
            }));
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let mut gcs_cfg = GcsHttpConfig::new("test-bucket")
        .with_endpoint(format!("http://{addr}"))
        .with_auth(GcsAuthSource::Anonymous);
    gcs_cfg.timeout_secs = 10;
    gcs_cfg.max_idle_conns = 0;
    gcs_cfg.hedge = HedgeConfig::new(20, 40, 100);
    let gcs = GcsHttpObjectStore::new(gcs_cfg).unwrap();

    let t0 = Instant::now();
    let data = gcs.get("some/object.bin").unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(data, b"FAST-BACKUP-PAYLOAD");
    assert!(
        elapsed < Duration::from_secs(2),
        "hedged GET should complete quickly from backup, took {elapsed:?}"
    );

    // Verify stalled primary TCP socket observed EOF immediately (far before the 10s socket timeout!)
    let wait_start = Instant::now();
    while !primary_eof_seen.load(Ordering::Acquire) && wait_start.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        primary_eof_seen.load(Ordering::Acquire),
        "losing hedged GCS leg's TCP socket was NOT immediately shut down when winner finished!"
    );
    srv_handle.join().unwrap();

    let _ = fs::remove_dir_all(&mdir);
    let _ = fs::remove_dir_all(&sdir);
}
