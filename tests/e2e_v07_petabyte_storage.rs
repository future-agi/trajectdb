//! End-to-End Test Suite for v0.7 Petabyte Storage Engine Foundations:
//! - Gap #6a: Pure-Rust Roaring Bitmap (`RoaringBitmap32`) & Iceberg-v3 `.tdv` Deletion Vectors (`TDV1`)
//! - Gap #2: Disk-Backed 64-Partition Sorted Index (`DiskHashIndex`), Bounded-RAM `MerkleDagStore`
//!   Spill, and `LazySegmentCatalog` (48-byte hot headers + bounded LRU zonemap paging).

use std::collections::{BTreeSet, HashSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;

use trajectdb::crypto::blake3;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::bloom::BloomFilter;
use trajectdb::storage::columnar_seg::{ColumnarSegment, ColumnarStore, SegmentZoneMap};
use trajectdb::storage::deletion_vec::{
    tdv_path_for_segment, ContainerKind, DeletionVector, RoaringBitmap32, TDV_MAGIC, TDV_VERSION,
};
use trajectdb::storage::disk_index::{DiskHashIndex, LazySegmentCatalog, SegmentHotHeader};
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v07_{prefix}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(idx: u32, trace_id: TraceId) -> Span {
    let start_ns = 1_700_000_000_000_000_000u64 + (idx as u64) * 1_000_000;
    Span {
        trace_id,
        span_id: SpanId((idx as u64 + 1).to_le_bytes()),
        name: format!("span_{idx:05}"),
        kind: SpanKind::Llm,
        start_ns,
        end_ns: start_ns + 500_000,
        user_id: format!("user_{:03}", idx % 50),
        model: if idx.is_multiple_of(2) {
            "gpt-5".into()
        } else {
            "claude-4".into()
        },
        provider: "openai".into(),
        agent_name: "pb-agent".into(),
        status: SpanStatus::Ok,
        input_tokens: 100 + (idx as u64 % 50),
        output_tokens: 40,
        cost_usd: 0.0015,
        step_index: idx % 10,
        ..Span::default()
    }
}

fn make_synthetic_zonemap(seg_id: u64) -> (SegmentZoneMap, TraceId, String, String) {
    let mut tid_bytes = [0u8; 16];
    tid_bytes[0..8].copy_from_slice(&seg_id.to_le_bytes());
    tid_bytes[8..16].copy_from_slice(&(seg_id ^ 0xA5A5_5A5A_1234_5678).to_le_bytes());
    let trace_id = TraceId(tid_bytes);
    let user_id = format!("tenant_user_{seg_id:06}");
    let model = format!("model_tier_{}", seg_id % 17);

    let mut trace_bloom = BloomFilter::with_capacity(64, 10);
    trace_bloom.insert(&trace_id.0);
    let mut span_bloom = BloomFilter::with_capacity(64, 10);
    span_bloom.insert(&seg_id.to_le_bytes());
    let tool_bloom = BloomFilter::with_capacity(16, 10);
    let experiment_bloom = BloomFilter::with_capacity(16, 10);
    let mut user_bloom = BloomFilter::with_capacity(32, 10);
    user_bloom.insert(user_id.as_bytes());
    let conversation_bloom = BloomFilter::with_capacity(16, 10);

    let mut models = BTreeSet::new();
    models.insert(model.clone());
    let mut providers = BTreeSet::new();
    providers.insert("anthropic".to_string());
    let mut kinds = BTreeSet::new();
    kinds.insert(SpanKind::Llm as u8);
    let mut statuses = BTreeSet::new();
    statuses.insert(SpanStatus::Ok as u8);

    let base_ts = 1_700_000_000_000_000_000u64 + seg_id * 1_000_000_000;
    let zm = SegmentZoneMap {
        segment_id: seg_id,
        row_count: 10_000 + (seg_id % 500) as u32,
        min_lsn: seg_id * 1000,
        max_lsn: seg_id * 1000 + 999,
        min_start_ns: base_ts,
        max_start_ns: base_ts + 999_999_999,
        min_duration_ns: 100_000,
        max_duration_ns: 50_000_000,
        min_cost_usd: 0.001,
        max_cost_usd: 0.25,
        min_input_tokens: 10,
        max_input_tokens: 8_192,
        min_output_tokens: 5,
        max_output_tokens: 2_048,
        models,
        providers,
        agents: BTreeSet::new(),
        tools: BTreeSet::new(),
        experiments: BTreeSet::new(),
        kinds,
        statuses,
        trace_bloom,
        span_bloom,
        tool_bloom,
        experiment_bloom,
        user_bloom,
        conversation_bloom,
        project_bloom: None,
        exact_projects: None,
        trigram_bloom: None,
        attr_val_bloom: None,
        attr_trigram_bloom: None,
        unindexed_attr_val_keys: BTreeSet::new(),
        payload_trigram_bloom: None,
        unique_attr_keys: 0,
        shredded_attr_keys: 0,
        has_upper_case_expansion: false,
        unicode_folded_blooms: true,
        payload_bloom_effective_text: true,
        may_have_duplicate_span_ids: false,
        explicit_embedding_dim_counts: None,
    };
    (zm, trace_id, user_id, model)
}

/// Test 1 — Pure-Rust Roaring Bitmap Container Transitions (`Array -> Bitmap -> Run`),
/// Vectorized `mask_out_bitmask`, Atomic `TDV1` Persistence, CRC32C Tamper Rejection, & Zip-Bomb Guards.
#[test]
fn test_1_roaring_bitmap_containers_and_tdv1_corruption_persistence() {
    let dir = temp_dir("test1_roaring_tdv1");
    let tdv_path = dir.join("seg_00000042.tseg.tdv");

    // 1. Verify Array -> Bitmap -> Run automatic container transitions!
    let mut bm = RoaringBitmap32::new();
    assert!(bm.is_empty());
    assert_eq!(bm.cardinality(), 0);

    // 4,096 non-contiguous rows (even indices) -> stays ArrayContainer
    for i in 0..4_096u32 {
        assert!(bm.insert(i * 2));
    }
    assert_eq!(bm.cardinality(), 4_096);
    assert_eq!(bm.container_kind(0), Some(ContainerKind::Array));

    // 4,097th non-contiguous row -> auto-converts Array -> BitmapContainer!
    assert!(bm.insert(4_096 * 2));
    assert_eq!(bm.cardinality(), 4_097);
    assert_eq!(bm.container_kind(0), Some(ContainerKind::Bitmap));
    assert!(bm.contains(0));
    assert!(!bm.contains(1));
    assert!(bm.contains(8_192));

    // Fill the contiguous range 0..=20_000 -> auto-converts Bitmap -> RunContainer!
    bm.insert_range(0..=20_000);
    assert_eq!(bm.cardinality(), 20_001);
    assert_eq!(bm.container_kind(0), Some(ContainerKind::Run));

    // Add a second container (Bitmap: 4,500 strided entries) and a third container (Array: sparse)
    let mut other = RoaringBitmap32::new();
    for i in 0..4_500u32 {
        other.insert(65_536 + i * 3);
    }
    assert_eq!(other.container_kind(1), Some(ContainerKind::Bitmap));
    for &r in &[131_072 + 7, 131_072 + 63, 131_072 + 64, 131_072 + 511] {
        other.insert(r);
    }
    assert_eq!(other.container_kind(2), Some(ContainerKind::Array));

    // Verify union_with across all 3 container types!
    bm.union_with(&other);
    assert_eq!(bm.container_count(), 3);
    assert_eq!(bm.container_kind(0), Some(ContainerKind::Run));
    assert_eq!(bm.container_kind(1), Some(ContainerKind::Bitmap));
    assert_eq!(bm.container_kind(2), Some(ContainerKind::Array));
    assert_eq!(bm.cardinality(), 20_001 + 4_500 + 4);

    // 2. Exhaustively verify vectorized `mask_out_bitmask` across all 3 containers (aligned & unaligned)!
    for &(base, n) in &[
        (0u32, 20_100usize),
        (19_995, 200),
        (65_500, 14_000),
        (65_536, 13_600),
        (65_539, 512),
        (131_060, 600),
    ] {
        let mut live_mask = vec![!0u64; n.div_ceil(64)];
        bm.mask_out_bitmask(base, n, &mut live_mask);
        for i in 0..n {
            let row = base + i as u32;
            let is_live = (live_mask[i >> 6] & (1u64 << (i & 63))) != 0;
            assert_eq!(
                is_live,
                !bm.contains(row),
                "mask_out_bitmask mismatch at base={base}, i={i}, row={row}"
            );
        }
    }

    // 3. Atomic save_atomic + load round-trip + merge_and_persist!
    let dv = DeletionVector {
        seg_id: 42,
        revision: 1,
        bitmap: bm.clone(),
    };
    dv.save_atomic(&tdv_path).unwrap();
    let loaded = DeletionVector::load(&tdv_path).unwrap();
    assert_eq!(loaded, dv);
    assert_eq!(loaded.seg_id, 42);
    assert_eq!(loaded.revision, 1);

    // Merge additional rows atomically and verify revision bump + union persistence
    let merged = DeletionVector::merge_and_persist(&tdv_path, &[20_001, 20_002, 250_000]).unwrap();
    assert_eq!(merged.seg_id, 42);
    assert_eq!(merged.revision, 2);
    assert!(merged.contains(20_001));
    assert!(merged.contains(20_002));
    assert!(merged.contains(250_000));
    assert_eq!(merged.cardinality(), dv.cardinality() + 3);
    let reloaded = DeletionVector::load(&tdv_path).unwrap();
    assert_eq!(reloaded, merged);

    // 4. CRC32C tamper rejection (header flip, body flip, trailer CRC flip)
    let orig_bytes = fs::read(&tdv_path).unwrap();
    for flip_pos in [8usize, orig_bytes.len() / 2, orig_bytes.len() - 1] {
        let mut tampered = orig_bytes.clone();
        tampered[flip_pos] ^= 0x80;
        let err = DeletionVector::decode(&tampered).unwrap_err();
        assert!(
            err.to_string().contains("CRC32C"),
            "expected CRC32C error for tamper at {flip_pos}, got: {err}"
        );
    }

    // 5. Zip-bomb guards (valid CRC32C, malicious length/count fields -> rejected BEFORE huge alloc!)
    // 5a. container_count = u32::MAX
    let mut bomb1 = Vec::new();
    bomb1.extend_from_slice(TDV_MAGIC);
    bomb1.extend_from_slice(&TDV_VERSION.to_le_bytes());
    bomb1.extend_from_slice(&42u64.to_le_bytes());
    bomb1.extend_from_slice(&1u64.to_le_bytes());
    bomb1.extend_from_slice(&u32::MAX.to_le_bytes());
    let crc1 = crc32c(&bomb1);
    bomb1.extend_from_slice(&crc1.to_le_bytes());
    assert!(DeletionVector::decode(&bomb1).is_err());

    // 5b. ArrayContainer claiming 50,000 elements (> 4096) in truncated body
    let mut bomb2 = Vec::new();
    bomb2.extend_from_slice(TDV_MAGIC);
    bomb2.extend_from_slice(&TDV_VERSION.to_le_bytes());
    bomb2.extend_from_slice(&42u64.to_le_bytes());
    bomb2.extend_from_slice(&1u64.to_le_bytes());
    bomb2.extend_from_slice(&1u32.to_le_bytes()); // 1 container
    bomb2.extend_from_slice(&0u16.to_le_bytes()); // hi = 0
    bomb2.push(1); // KIND_ARRAY
    bomb2.extend_from_slice(&50_000u32.to_le_bytes()); // invalid > 4096
    let crc2 = crc32c(&bomb2);
    bomb2.extend_from_slice(&crc2.to_le_bytes());
    assert!(DeletionVector::decode(&bomb2).is_err());

    // 5c. RunContainer with start + len_minus_1 overflowing u16::MAX
    let mut bomb3 = Vec::new();
    bomb3.extend_from_slice(TDV_MAGIC);
    bomb3.extend_from_slice(&TDV_VERSION.to_le_bytes());
    bomb3.extend_from_slice(&42u64.to_le_bytes());
    bomb3.extend_from_slice(&1u64.to_le_bytes());
    bomb3.extend_from_slice(&1u32.to_le_bytes());
    bomb3.extend_from_slice(&0u16.to_le_bytes());
    bomb3.push(3); // KIND_RUN
    bomb3.extend_from_slice(&1u32.to_le_bytes());
    bomb3.extend_from_slice(&60_000u16.to_le_bytes());
    bomb3.extend_from_slice(&10_000u16.to_le_bytes()); // 60000 + 10000 > 65535
    let crc3 = crc32c(&bomb3);
    bomb3.extend_from_slice(&crc3.to_le_bytes());
    assert!(DeletionVector::decode(&bomb3).is_err());

    let _ = fs::remove_dir_all(&dir);
}

/// Test 2 — Local `.tdv` Soft-Delete Without Rewriting `.tseg`:
/// Writes a 10,000-span `.tseg`, records inode/mtime/exact bytes, marks 2,500 rows deleted via `.tdv`,
/// proves `.tseg` is 100% untouched byte-for-byte, proves `read_all_spans` / `read_span_at` /
/// `for_each_row_group` / `mask_live_rows` return exact 7,500 live spans, and verifies full reload!
#[test]
fn test_2_o1_tdv_soft_delete_without_rewriting_tseg() {
    let dir = temp_dir("test2_tdv_soft_delete");

    // Create 10,000 spans across 500 traces (20 spans per trace -> spans 3 row groups of 4096!)
    let mut input_spans = Vec::with_capacity(10_000);
    for i in 0..10_000u32 {
        let mut tb = [0u8; 16];
        tb[0..4].copy_from_slice(&(i / 20).to_le_bytes());
        input_spans.push(make_span(i, TraceId(tb)));
    }

    let mut seg = ColumnarSegment::write(&dir, 1, 1, 10_000, &input_spans).unwrap();
    assert_eq!(seg.zonemap.row_count, 10_000);
    assert_eq!(seg.deleted_row_count(), 0);
    assert_eq!(seg.live_row_count(), 10_000);

    // Record exact physical order of SpanIds BEFORE soft-deletion
    let all_before = seg.read_all_spans().unwrap();
    assert_eq!(all_before.len(), 10_000);

    // Snapshot `.tseg` metadata & full contents BEFORE soft-deleting!
    let tseg_bytes_before = fs::read(&seg.path).unwrap();
    let tseg_hash_before = blake3::hash(&tseg_bytes_before);
    let tseg_meta_before = fs::metadata(&seg.path).unwrap();
    let tseg_mtime_before = tseg_meta_before.modified().unwrap();
    #[cfg(unix)]
    let tseg_ino_before = tseg_meta_before.ino();

    // Mark exactly 2,500 rows deleted:
    // - 1,000 scattered rows (`i * 7` for i in 0..1000, skipping duplicates)
    // - Plus contiguous range to reach exactly 2,500 distinct deleted rows across all 3 row groups!
    let mut del_set: HashSet<u32> = HashSet::with_capacity(2_500);
    for i in 0..1_000u32 {
        del_set.insert((i * 7) % 10_000);
    }
    let mut cursor = 3_500u32;
    while del_set.len() < 2_500 {
        del_set.insert(cursor);
        cursor += 1;
    }
    let mut del_rows: Vec<u32> = del_set.iter().copied().collect();
    del_rows.sort_unstable();
    assert_eq!(del_rows.len(), 2_500);

    let newly_deleted = seg.mark_deleted_rows(&del_rows).unwrap();
    assert_eq!(newly_deleted, 2_500);
    assert_eq!(seg.deleted_row_count(), 2_500);
    assert_eq!(seg.live_row_count(), 7_500);

    // `.tdv` sidecar exists and is tiny compared to `.tseg`!
    let tdv_path = tdv_path_for_segment(&seg.path);
    assert!(tdv_path.exists());
    assert!(
        fs::metadata(&tdv_path).unwrap().len() < tseg_bytes_before.len() as u64,
        "expected compact .tdv sidecar smaller than .tseg"
    );

    // CRITICAL PROOF: `.tseg` is 100% untouched (identical bytes, BLAKE3, mtime, inode!)
    let tseg_bytes_after = fs::read(&seg.path).unwrap();
    let tseg_meta_after = fs::metadata(&seg.path).unwrap();
    assert_eq!(blake3::hash(&tseg_bytes_after), tseg_hash_before);
    assert_eq!(tseg_bytes_after, tseg_bytes_before);
    assert_eq!(tseg_meta_after.modified().unwrap(), tseg_mtime_before);
    #[cfg(unix)]
    assert_eq!(tseg_meta_after.ino(), tseg_ino_before);

    // Build expected live SpanIds set
    let expected_live_ids: HashSet<SpanId> = all_before
        .iter()
        .enumerate()
        .filter(|(idx, _)| !del_set.contains(&(*idx as u32)))
        .map(|(_, s)| s.span_id)
        .collect();
    let deleted_ids: HashSet<SpanId> = all_before
        .iter()
        .enumerate()
        .filter(|(idx, _)| del_set.contains(&(*idx as u32)))
        .map(|(_, s)| s.span_id)
        .collect();
    assert_eq!(expected_live_ids.len(), 7_500);
    assert_eq!(deleted_ids.len(), 2_500);

    // Verify `read_all_spans`, `for_each_row_group`, `read_span_at`, `read_trace_spans`, `mask_live_rows`
    let verify_seg = |s: &ColumnarSegment| {
        assert_eq!(s.deleted_row_count(), 2_500);
        assert_eq!(s.live_row_count(), 7_500);

        let live = s.read_all_spans().unwrap();
        assert_eq!(live.len(), 7_500);
        let got_ids: HashSet<SpanId> = live.iter().map(|sp| sp.span_id).collect();
        assert_eq!(got_ids, expected_live_ids);
        for sp in &live {
            assert!(!deleted_ids.contains(&sp.span_id));
        }

        // Verify streaming row-group scan matches exact 7,500 live spans
        let mut streamed_ids = HashSet::new();
        s.for_each_row_group(None, None, |batch| {
            for sp in batch {
                streamed_ids.insert(sp.span_id);
            }
            Ok(true)
        })
        .unwrap();
        assert_eq!(streamed_ids, expected_live_ids);

        // Verify point `read_span_at` skips deleted rows and returns live rows
        for &r in del_rows.iter().take(25) {
            assert!(s.is_row_deleted(r as usize));
            assert!(s.read_span_at(r as usize).unwrap().is_none());
        }
        let mut checked_live = 0usize;
        for (idx, expected_sp) in all_before.iter().enumerate() {
            if !del_set.contains(&(idx as u32)) {
                assert!(!s.is_row_deleted(idx));
                let sp = s.read_span_at(idx).unwrap().expect("live row must decode");
                assert_eq!(sp.span_id, expected_sp.span_id);
                checked_live += 1;
                if checked_live >= 25 {
                    break;
                }
            }
        }

        // Verify `mask_live_rows` vectorized bitmask matches exact 7,500 live rows!
        let n = s.zonemap.row_count as usize;
        let mut mask = vec![!0u64; n.div_ceil(64)];
        // Clear trailing unused bits in final word
        let rem = n & 63;
        if rem != 0 {
            *mask.last_mut().unwrap() = (1u64 << rem) - 1;
        }
        s.mask_live_rows(0, n, &mut mask);
        let live_bits: u64 = mask.iter().map(|w| w.count_ones() as u64).sum();
        assert_eq!(live_bits, 7_500);
        for idx in 0..n {
            let bit_live = (mask[idx >> 6] & (1u64 << (idx & 63))) != 0;
            assert_eq!(bit_live, !del_set.contains(&(idx as u32)));
        }

        // Verify `read_trace_spans` excludes deleted rows for a trace that had deletions
        let sample_deleted_trace = all_before[del_rows[0] as usize].trace_id;
        let trace_spans = s.read_trace_spans(&sample_deleted_trace).unwrap();
        for sp in &trace_spans {
            assert!(!deleted_ids.contains(&sp.span_id));
        }
    };

    verify_seg(&seg);

    // Full reload from disk via BOTH `ColumnarSegment::open` and `ColumnarSegment::open_footer_only`!
    let reopened_full = ColumnarSegment::open(&seg.path).unwrap();
    verify_seg(&reopened_full);
    let reopened_footer = ColumnarSegment::open_footer_only(&seg.path).unwrap();
    verify_seg(&reopened_footer);

    // Also verify `ColumnarStore::compact_all` physically reclaims `.tdv` soft-deleted rows!
    let store_dir = temp_dir("test2_tdv_compact");
    {
        let mut store = ColumnarStore::open(&store_dir).unwrap();
        store.flush_spans(&input_spans[0..200], 1, 200).unwrap();
        store.flush_spans(&input_spans[200..400], 201, 400).unwrap();
        let seg1_id = store.segments[0].zonemap.segment_id;
        let seg1_tdv = store.segments[0].tdv_path();
        assert_eq!(
            store
                .soft_delete_rows_in_segment(seg1_id, &(0..50u32).collect::<Vec<_>>())
                .unwrap(),
            50
        );
        assert!(seg1_tdv.exists());
        assert_eq!(store.total_rows(), 350);

        let compacted = store.compact_all().unwrap();
        assert_eq!(compacted, 2);
        assert_eq!(store.segments.len(), 1);
        assert_eq!(store.total_rows(), 350);
        assert_eq!(store.segments[0].read_all_spans().unwrap().len(), 350);
        // Old `.tdv` was cleaned up automatically when retired segment dropped!
        assert!(!seg1_tdv.exists());
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
}

/// Test 3 — Bounded-RAM `MerkleDagStore` Disk Index Spill (`max_ram_index_entries = 256`):
/// Ingests 5,000 unique chunks + multi-turn DAG chains with `max_ram_index_entries = 256`,
/// asserts `ram_index_entries <= 256` AND `disk_index_entries >= 4_500`, and proves 100%
/// bit-exact recovery of every chunk & DAG chain both live AND after full cold restart!
#[test]
fn test_3_bounded_ram_merkle_dag_disk_index_spill() {
    let dir = temp_dir("test3_merkle_disk_spill");
    let cap = 256usize;

    let mut chunk_records: Vec<(trajectdb::model::ids::Hash256, Vec<u8>)> =
        Vec::with_capacity(5_000);
    let mut dag_chains: Vec<(trajectdb::model::ids::Hash256, Vec<ChatMessage>)> = Vec::new();

    {
        let mut store = MerkleDagStore::open(&dir)
            .unwrap()
            .with_max_ram_index_entries(cap);

        // 1. Ingest 5,000 unique content-addressed payload chunks
        for i in 0..5_000u32 {
            let payload = format!(
                "petabyte-merkle-chunk-{i:05}-payload-{}",
                "abcdefgh01234567".repeat((i % 7 + 1) as usize)
            )
            .into_bytes();
            let h = store.intern_blob(&payload).unwrap();
            assert!(
                store.ram_index_entries() <= cap,
                "RAM index exceeded cap {cap} at chunk {i}: {}",
                store.ram_index_entries()
            );
            chunk_records.push((h, payload));
        }

        // 2. Also ingest 40 distinct multi-turn agent DAG chains (40 * 5 = 200 unique DAG nodes + messages)
        for conv in 0..40u32 {
            let mut history = Vec::new();
            for turn in 0..5u32 {
                history.push(ChatMessage::new(
                    if turn % 2 == 0 { "user" } else { "assistant" },
                    format!("conv={conv:03} turn={turn} message content unique payload"),
                ));
            }
            let (head, depth) = store.intern_messages(&history).unwrap();
            assert_eq!(depth, 5);
            assert!(
                store.ram_index_entries() <= cap,
                "RAM index exceeded cap {cap} during DAG intern: {}",
                store.ram_index_entries()
            );
            dag_chains.push((head.unwrap(), history));
        }

        store.sync().unwrap();

        // Assert strict bounded RAM and substantial disk spill!
        let ram_entries = store.ram_index_entries();
        let disk_entries = store.disk_index_entries();
        assert!(
            ram_entries <= cap,
            "expected ram_index_entries <= {cap}, got {ram_entries}"
        );
        assert!(
            disk_entries >= 4_500,
            "expected disk_index_entries >= 4500, got {disk_entries}"
        );
        assert_eq!(store.stats.ram_index_entries, ram_entries);
        assert_eq!(store.stats.disk_index_entries, disk_entries);
        assert!(dir.join("merkle_idx/chunks").exists());
        assert!(dir.join("merkle_idx/nodes").exists());

        // Verify deduplication works seamlessly for chunks already spilled to DiskHashIndex!
        let (dup_hash, was_dedup, phys_delta) =
            store.intern_blob_with_dedup(&chunk_records[0].1).unwrap();
        assert_eq!(dup_hash, chunk_records[0].0);
        assert!(was_dedup, "spilled chunk must still deduplicate on re-insert");
        assert_eq!(phys_delta, 0);

        // Verify 100% bit-exact live recovery of ALL 5,000 chunks AND all 40 DAG chains!
        for (i, (h, expected)) in chunk_records.iter().enumerate() {
            let got = store.read_blob(*h).unwrap();
            assert_eq!(&got, expected, "live chunk mismatch at index {i}");
        }
        for (i, (head, expected_msgs)) in dag_chains.iter().enumerate() {
            let got_msgs = store.reconstruct_messages(*head).unwrap();
            assert_eq!(got_msgs.len(), expected_msgs.len(), "live DAG len mismatch at {i}");
            for (m_got, m_exp) in got_msgs.iter().zip(expected_msgs.iter()) {
                assert_eq!(m_got.role, m_exp.role);
                assert_eq!(m_got.content, m_exp.content);
            }
        }
    }

    // 3. Full cold restart from disk with bounded RAM!
    {
        let reopened =
            MerkleDagStore::open_with_max_ram_index_entries(&dir, None, cap).unwrap();
        assert!(
            reopened.ram_index_entries() <= cap,
            "cold restart ram_index_entries {} > {cap}",
            reopened.ram_index_entries()
        );
        assert!(
            reopened.disk_index_entries() >= 4_500,
            "cold restart disk_index_entries {} < 4500",
            reopened.disk_index_entries()
        );

        // Verify 100% bit-exact recovery of ALL 5,000 chunks AND all 40 DAG chains after restart!
        for (i, (h, expected)) in chunk_records.iter().enumerate() {
            let got = reopened.read_blob(*h).unwrap();
            assert_eq!(&got, expected, "post-restart chunk mismatch at index {i}");
        }
        for (i, (head, expected_msgs)) in dag_chains.iter().enumerate() {
            let got_msgs = reopened.reconstruct_messages(*head).unwrap();
            assert_eq!(
                got_msgs.len(),
                expected_msgs.len(),
                "post-restart DAG len mismatch at {i}"
            );
            for (m_got, m_exp) in got_msgs.iter().zip(expected_msgs.iter()) {
                assert_eq!(m_got.role, m_exp.role);
                assert_eq!(m_got.content, m_exp.content);
            }
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Test 4 — `LazySegmentCatalog` Bounded-RAM Zonemap Paging:
/// Inserts 2,000 `SegmentZoneMap`s with `max_cached_zonemaps = 32`, proves RAM cache never exceeds
/// 32, verifies 48-byte hot headers & zero-I/O time pruning, and proves 100% accurate zonemap
/// retrieval across full cold restart + compaction!
#[test]
fn test_4_lazy_segment_catalog_bounded_ram_zonemap_paging() {
    let dir = temp_dir("test4_lazy_catalog");
    let max_cached = 32usize;
    let total_segs = 2_000u64;

    assert_eq!(std::mem::size_of::<SegmentHotHeader>(), 48);

    let mut expected_meta: Vec<(u64, TraceId, String, String, u64, u64, u32)> =
        Vec::with_capacity(total_segs as usize);

    {
        let catalog = LazySegmentCatalog::open(&dir, max_cached).unwrap();
        for seg_id in 1..=total_segs {
            let (zm, tid, user, model) = make_synthetic_zonemap(seg_id);
            expected_meta.push((
                seg_id,
                tid,
                user,
                model,
                zm.min_start_ns,
                zm.max_start_ns,
                zm.row_count,
            ));
            catalog.insert(&zm).unwrap();
            assert!(
                catalog.cached_zonemap_count() <= max_cached,
                "LRU cache exceeded {max_cached} at seg {seg_id}: {}",
                catalog.cached_zonemap_count()
            );
        }
        catalog.sync().unwrap();

        assert_eq!(catalog.segment_count(), total_segs as usize);
        assert_eq!(catalog.header_ram_bytes(), (total_segs as usize) * 48);
        assert!(catalog.cached_zonemap_count() <= max_cached);

        // Verify zero-I/O hot-header time-range pruning for segments [500..=509]
        let lo_ts = expected_meta[499].4;
        let hi_ts = expected_meta[508].5;
        let overlapping = catalog.segments_overlapping_time(Some(lo_ts), Some(hi_ts));
        assert_eq!(overlapping, (500u64..=509u64).collect::<Vec<_>>());

        // Spot-check paging across cold & hot segments while asserting strict LRU bound <= 32
        for &seg_id in &[1u64, 17, 250, 999, 1_500, 2_000, 1, 17] {
            let zm = catalog.get_zonemap(seg_id).unwrap().unwrap();
            let (_, tid, ref user, ref model, min_ts, max_ts, rc) =
                expected_meta[(seg_id - 1) as usize];
            assert_eq!(zm.segment_id, seg_id);
            assert_eq!(zm.min_start_ns, min_ts);
            assert_eq!(zm.max_start_ns, max_ts);
            assert_eq!(zm.row_count, rc);
            assert!(zm.may_match_trace(&tid));
            assert!(zm.may_match_user(user));
            assert!(zm.may_match_model(model));
            assert!(catalog.cached_zonemap_count() <= max_cached);
        }
    }

    // Full cold restart from disk!
    {
        let reopened = LazySegmentCatalog::open(&dir, max_cached).unwrap();
        assert_eq!(reopened.segment_count(), total_segs as usize);
        // Right after open, ZERO full zonemaps are loaded into RAM (only 48B headers!)
        assert_eq!(reopened.cached_zonemap_count(), 0);
        assert_eq!(reopened.header_ram_bytes(), (total_segs as usize) * 48);

        // Retrieve EVERY single one of the 2,000 zonemaps across restart, proving strict <= 32 cap!
        for &(seg_id, tid, ref user, ref model, min_ts, max_ts, rc) in &expected_meta {
            let hdr = reopened.get_header(seg_id).unwrap();
            assert_eq!(hdr.seg_id, seg_id);
            assert_eq!(hdr.min_ts, min_ts);
            assert_eq!(hdr.max_ts, max_ts);
            assert_eq!(hdr.row_count, rc);

            let zm = reopened.get_zonemap(seg_id).unwrap().unwrap();
            assert_eq!(zm.segment_id, seg_id);
            assert_eq!(zm.row_count, rc);
            assert!(zm.may_match_trace(&tid));
            assert!(zm.may_match_user(user));
            assert!(zm.may_match_model(model));
            assert!(
                reopened.cached_zonemap_count() <= max_cached,
                "post-restart LRU cache exceeded {max_cached}: {}",
                reopened.cached_zonemap_count()
            );
        }
        assert!(reopened.cache_misses() >= total_segs);

        // Verify remove + atomic compact + reload
        for rm_id in 1..=100u64 {
            assert!(reopened.remove(rm_id).unwrap());
        }
        reopened.compact().unwrap();
        assert_eq!(reopened.segment_count(), (total_segs - 100) as usize);
    }

    {
        let after_compact = LazySegmentCatalog::open(&dir, max_cached).unwrap();
        assert_eq!(after_compact.segment_count(), (total_segs - 100) as usize);
        assert!(after_compact.get_zonemap(50).unwrap().is_none());
        let zm_101 = after_compact.get_zonemap(101).unwrap().unwrap();
        assert_eq!(zm_101.segment_id, 101);
        assert!(zm_101.may_match_trace(&expected_meta[100].1));
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Test 5 ([P0] Regression) — `publish_local_segments_to_object_store` MUST reclaim
/// `.tdv` soft-deleted rows into a live-only `.tseg` BEFORE S3 upload and skip 0-live segments,
/// guaranteeing ZERO GDPR / soft-delete resurrection on remote stateless readers!
#[test]
fn test_5_s3_publish_reclaims_tdv_and_skips_fully_deleted_segments() {
    let dir = temp_dir("test5_s3_publish_tdv");
    let stateless_dir = temp_dir("test5_s3_stateless_reader");
    let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    let mut all_spans = Vec::with_capacity(450);
    for i in 0..450u32 {
        let mut tb = [0u8; 16];
        tb[0..4].copy_from_slice(&(i / 10).to_le_bytes());
        all_spans.push(make_span(i, TraceId(tb)));
    }

    let mut store = ColumnarStore::open(&dir).unwrap();
    store.flush_spans(&all_spans[0..200], 1, 200).unwrap();
    store.flush_spans(&all_spans[200..300], 201, 300).unwrap();
    store.flush_spans(&all_spans[300..450], 301, 450).unwrap();

    let seg1_id = store.segments[0].zonemap.segment_id;
    let seg2_id = store.segments[1].zonemap.segment_id;
    let seg1_path = store.segments[0].path.clone();
    let seg2_path = store.segments[1].path.clone();
    let seg1_tdv = store.segments[0].tdv_path();
    let seg2_tdv = store.segments[1].tdv_path();

    // Soft-delete 60 rows from seg1 (leaving 140 live) and ALL 100 rows from seg2 (0 live)!
    let seg1_phys = store.segments[0].read_all_spans().unwrap();
    let seg2_phys = store.segments[1].read_all_spans().unwrap();
    let seg3_phys = store.segments[2].read_all_spans().unwrap();

    let del_rows_seg1: Vec<u32> = (0..60u32).collect();
    let del_rows_seg2: Vec<u32> = (0..100u32).collect();
    assert_eq!(
        store
            .soft_delete_rows_in_segment(seg1_id, &del_rows_seg1)
            .unwrap(),
        60
    );
    assert_eq!(
        store
            .soft_delete_rows_in_segment(seg2_id, &del_rows_seg2)
            .unwrap(),
        100
    );
    assert!(seg1_tdv.exists());
    assert!(seg2_tdv.exists());

    let expected_live_ids: HashSet<SpanId> = seg1_phys[60..]
        .iter()
        .chain(seg3_phys.iter())
        .map(|s| s.span_id)
        .collect();
    let forbidden_deleted_ids: HashSet<SpanId> = seg1_phys[..60]
        .iter()
        .chain(seg2_phys.iter())
        .map(|s| s.span_id)
        .collect();
    assert_eq!(expected_live_ids.len(), 290);
    assert_eq!(forbidden_deleted_ids.len(), 160);

    // Publish local segments to ObjectStore!
    let epoch = store
        .publish_local_segments_to_object_store(obj_store.clone(), "pb-test", "writer-1")
        .unwrap();
    assert!(epoch >= 1);

    // Local hot `.tseg` and `.tdv` files must be cleaned up, and only 2 live remote segments remain!
    assert_eq!(store.segments.len(), 2);
    assert_eq!(store.total_rows(), 290);
    assert!(!seg1_path.exists());
    assert!(!seg2_path.exists());
    assert!(!seg1_tdv.exists());
    assert!(!seg2_tdv.exists());

    // Mount from ObjectStore on a brand-new stateless reader (ZERO local disk!)
    let mut stateless = ColumnarStore::open(&stateless_dir).unwrap();
    let mounted_epoch = stateless
        .mount_object_store_manifest(obj_store.clone(), "pb-test")
        .unwrap();
    assert_eq!(mounted_epoch, epoch);
    assert_eq!(
        stateless.segments.len(),
        2,
        "0-live segment must NOT be published to ObjectStore"
    );
    assert_eq!(stateless.total_rows(), 290);

    let mut remote_ids = HashSet::new();
    for seg in &stateless.segments {
        assert_eq!(seg.deleted_row_count(), 0);
        for sp in seg.read_all_spans().unwrap() {
            assert!(
                !forbidden_deleted_ids.contains(&sp.span_id),
                "GDPR/soft-deleted span {:?} resurrected on S3 publish!",
                sp.span_id
            );
            remote_ids.insert(sp.span_id);
        }
    }
    assert_eq!(remote_ids, expected_live_ids);

    // Edge case: publishing when ALL local segments are 100% soft-deleted skips S3 upload cleanly!
    let dir_all_del = temp_dir("test5_s3_all_deleted");
    {
        let mut s2 = ColumnarStore::open(&dir_all_del).unwrap();
        s2.flush_spans(&all_spans[0..25], 1, 25).unwrap();
        let sid = s2.segments[0].zonemap.segment_id;
        let spath = s2.segments[0].path.clone();
        let stdv = s2.segments[0].tdv_path();
        s2.soft_delete_rows_in_segment(sid, &(0..25u32).collect::<Vec<_>>())
            .unwrap();
        let ep = s2
            .publish_local_segments_to_object_store(obj_store.clone(), "pb-empty", "writer-2")
            .unwrap();
        assert_eq!(ep, 0);
        assert!(s2.segments.is_empty());
        assert!(!spath.exists());
        assert!(!stdv.exists());
        assert!(obj_store.list("pb-empty").unwrap().is_empty());
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&stateless_dir);
    let _ = fs::remove_dir_all(&dir_all_del);
}

/// Test 6 ([P1] Regression) — `DiskHashIndex::compact_partition` MUST abort and unlink
/// its `.tmp` file BEFORE `fs::rename` on any mid-compaction read/CRC error, so a superseding
/// `.didx` run is NEVER published and intact older runs survive crash recovery!
#[test]
fn test_6_disk_hash_index_compaction_aborts_before_rename_on_mid_merge_error() {
    let dir = temp_dir("test6_didx_compact_abort");

    // VSIZE = 20 -> ENTRY_SIZE = 52 -> 78 entries per 4 KiB block.
    // Put 120 keys into partition 0 (first byte 0x00 -> partition 0) per run so EVERY run has 2 blocks!
    let make_p0_key = |tag: u8, idx: u32| -> [u8; 32] {
        let mut k = blake3::hash(&[tag, (idx >> 8) as u8, (idx & 0xFF) as u8]);
        k[0] = 0x00; // pin to partition 0 (0x00 >> 2 == 0)
        k
    };

    let mut run1_entries = Vec::with_capacity(120);
    for i in 0..120u32 {
        let k = make_p0_key(1, i);
        let mut v = [0u8; 20];
        v[0..4].copy_from_slice(&i.to_le_bytes());
        v[4] = 1;
        run1_entries.push((k, v));
    }

    let mut run2_entries = Vec::with_capacity(120);
    for i in 0..120u32 {
        let k = make_p0_key(2, i);
        let mut v = [0u8; 20];
        v[0..4].copy_from_slice(&i.to_le_bytes());
        v[4] = 2;
        run2_entries.push((k, v));
    }

    let idx: DiskHashIndex<20> = DiskHashIndex::open(&dir, 0).unwrap();
    idx.insert_batch(&run1_entries).unwrap();
    idx.insert_batch(&run2_entries).unwrap();
    assert_eq!(idx.run_count(), 2);

    // Corrupt a byte inside BLOCK 1 (second 4 KiB block) of `part_00_00000001.didx` so initial
    // merge heap priming (block 0) succeeds and CRC32C failure occurs MID-COMPACTION!
    let run1_path = dir.join("part_00_00000001.didx");
    let run2_path = dir.join("part_00_00000002.didx");
    let superseding_path = dir.join("part_00_00000003.didx");
    assert!(run1_path.exists());
    assert!(run2_path.exists());

    let mut raw = fs::read(&run1_path).unwrap();
    // Header (8B) + Block 0 (78 * 52 + 4 = 4060B) + 10 bytes into Block 1
    let corrupt_off = 8 + (78 * 52 + 4) + 10;
    assert!(corrupt_off < raw.len());
    raw[corrupt_off] ^= 0xFF;
    fs::write(&run1_path, &raw).unwrap();

    // Compaction MUST return Err, MUST NOT create/rename `part_00_00000003.didx`, and MUST unlink `.tmp`!
    let res = idx.compact_partition(0);
    assert!(
        res.is_err(),
        "mid-compaction CRC32C error must abort compact_partition"
    );
    assert!(
        !superseding_path.exists(),
        "superseding run must NEVER be renamed into place on mid-merge error"
    );
    for entry in fs::read_dir(&dir).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        assert!(
            !name.contains(".tmp"),
            "orphaned tmp file leaked after failed compaction: {name}"
        );
    }
    assert!(run1_path.exists());
    assert!(run2_path.exists());
    drop(idx);

    // Cold restart MUST preserve intact Run 2 (all 120 keys 100% readable; zero silent superseding deletion!)
    let reopened: DiskHashIndex<20> = DiskHashIndex::open(&dir, 0).unwrap();
    assert_eq!(reopened.run_count(), 2);
    for &(k, v) in &run2_entries {
        assert_eq!(reopened.get(&k).unwrap(), Some(v));
    }

    let _ = fs::remove_dir_all(&dir);
}
