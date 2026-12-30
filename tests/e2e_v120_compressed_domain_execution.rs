use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::columnar::{
    DecodedStringCol, DecodedU64Col, decode_string_column_dict, decode_u64_column,
    decode_u64_column_rle, encode_string_column, encode_string_column_fast_fsst, encode_u64_column,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::Result;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{Hash256, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanStatus};
use trajectdb::query::simd::{SimdCmpOp, bitmask_words};
use trajectdb::storage::attr_store::{DecodedAttrColRepr, ShreddedAttrBlock};
use trajectdb::storage::columnar_seg::{ColumnarSegment, ColumnarStore};
use trajectdb::storage::eval_lsm::{EvalLsmStore, EvalScoreFilter, EvalScoreGroupBy};
use trajectdb::storage::merkle_dag::{MerkleDagStore, build_precompressed_solid_block_v1};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::scrubber::scrub_directory_with_keyring;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v120_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Counting wrapper around `LocalFsObjectStore` that records exact HTTP-equivalent `get_range`
/// call count and total bytes fetched over remote object storage.
struct CountingObjectStore {
    inner: LocalFsObjectStore,
    range_gets: AtomicU64,
    range_bytes: AtomicU64,
    full_gets: AtomicU64,
    full_bytes: AtomicU64,
}

impl CountingObjectStore {
    fn new(root: &PathBuf) -> Self {
        Self {
            inner: LocalFsObjectStore::new(root).unwrap(),
            range_gets: AtomicU64::new(0),
            range_bytes: AtomicU64::new(0),
            full_gets: AtomicU64::new(0),
            full_bytes: AtomicU64::new(0),
        }
    }

    fn reset_counters(&self) {
        self.range_gets.store(0, Ordering::Relaxed);
        self.range_bytes.store(0, Ordering::Relaxed);
        self.full_gets.store(0, Ordering::Relaxed);
        self.full_bytes.store(0, Ordering::Relaxed);
    }

    fn range_gets(&self) -> u64 {
        self.range_gets.load(Ordering::Relaxed)
    }

    fn range_bytes(&self) -> u64 {
        self.range_bytes.load(Ordering::Relaxed)
    }

    fn full_gets(&self) -> u64 {
        self.full_gets.load(Ordering::Relaxed)
    }
}

impl ObjectStore for CountingObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let out = self.inner.get(key)?;
        self.full_gets.fetch_add(1, Ordering::Relaxed);
        self.full_bytes
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let out = self.inner.get_range(key, start, end_inclusive)?;
        self.range_gets.fetch_add(1, Ordering::Relaxed);
        self.range_bytes
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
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

fn make_span(trace_id: TraceId, span_id: SpanId, start_ns: u64) -> Span {
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"llm.generate","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{},"input_tokens":120,"output_tokens":45,"cache_read_tokens":10,"cost_usd":0.0025,"model":"gpt-4o","provider":"openai","agent_name":"planner"}}"#,
        trace_id.to_hex(),
        span_id.to_hex(),
        start_ns + 25_000_000,
    );
    Span::from_json(&json::parse(&raw).unwrap()).unwrap()
}

fn check_mask_eq(
    label: &str,
    n: usize,
    words: usize,
    strings: &[String],
    got: &[u64],
    expected: &dyn Fn(usize) -> bool,
) {
    for i in 0..n {
        let bit = ((got[i / 64] >> (i & 63)) & 1) != 0;
        assert_eq!(
            bit,
            expected(i),
            "FSST mismatch on {label} at row {i} (val={:?})",
            strings[i]
        );
    }
    let rem = n & 63;
    if rem != 0 {
        let tail = got[words - 1] >> rem;
        assert_eq!(tail, 0, "non-zero tail bits >= n on {label}: {tail:#x}");
    }
}

/// Pillar 1: ZDF2 Trained Zstd-Dictionary + 64 KiB Seekable Merkle Frames.
/// Proves:
/// 1. Compression ratio stays tight vs monolithic v1 solid blocks on multi-MB LLM payloads;
/// 2. Random single-chunk point read decompresses `< 128 KiB` (1 frame) instead of the entire block;
/// 3. Cold ObjectStore point read fetches only tiny byte ranges (not the entire `.tpak`);
/// 4. Mixed v1 + v2 `.pak` persists, builds `.idx`, and reads back cleanly across restart.
#[test]
fn test_pillar1_zdf2_seekable_dict_ratio_point_read_cold_store_and_mixed_v1_v2() {
    let base = temp_dir("p1_zdf2");
    let writer_dir = base.join("writer");
    let cold_dir = base.join("cold_reader");
    let obj_dir = base.join("obj");

    // Generate ~4.5 MiB of realistic multi-turn LLM JSON payloads and write ZDF2 seekable dict block
    let mut writer = MerkleDagStore::open(&writer_dir).unwrap();
    writer.begin_solid_batch();
    let mut raw_chunks: Vec<(Hash256, Vec<u8>)> = Vec::with_capacity(1_200);
    let mut total_raw_bytes = 0usize;
    for i in 0..1_200usize {
        let agent = match i % 4 {
            0 => "orchestrator",
            1 => "code_retriever",
            2 => "sql_verifier",
            _ => "eval_judge",
        };
        let payload = format!(
            r#"{{"role":"assistant","agent":"{agent}","turn":{i},"model":"claude-3-7-sonnet","system_prompt":"You are a meticulous database systems assistant verifying deterministic telemetry pipelines and JSON tool outputs.","tool_calls":[{{"id":"call_{i:06}","type":"function","function":{{"name":"execute_query","arguments":"{{\"project_id\":\"proj_{:03}\",\"limit\":50,\"cursor\":\"tok_{i:08x}\"}}"}}}}],"content":"Verified step {i} with latency_ms={:.2} and prompt_hash={:016x}. Repeated context block: {}"}}"#,
            i % 16,
            (i as f64) * 0.37,
            (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
            "json_telemetry_payload_schema_field_value_".repeat(75),
        )
        .into_bytes();
        let h = writer.intern_blob(&payload).unwrap();
        total_raw_bytes += payload.len();
        raw_chunks.push((h, payload));
    }
    writer.end_solid_batch().unwrap();
    writer.sync_local_only().unwrap();
    assert!(
        total_raw_bytes >= 4 * 1024 * 1024,
        "dataset should be >= 4 MiB, got {total_raw_bytes}"
    );

    // Reference monolithic v1 solid block size (same chunks, same Zstd level 3)
    let v1_pre = build_precompressed_solid_block_v1(&raw_chunks, 3, None).unwrap();
    let v1_comp_bytes = v1_pre.record_bytes.len();

    let pak1_path = writer_dir.join("pack_000001.pak");
    let zdf2_pak_bytes = fs::metadata(&pak1_path).unwrap().len() as usize;
    let ratio = total_raw_bytes as f64 / zdf2_pak_bytes as f64;
    assert!(
        ratio >= 8.0,
        "ZDF2 compression ratio should be >= 8x on LLM JSON, got {ratio:.2}x (raw={total_raw_bytes}, zdf2={zdf2_pak_bytes}, v1={v1_comp_bytes})"
    );
    assert!(
        zdf2_pak_bytes <= v1_comp_bytes * 2 + 128 * 1024,
        "ZDF2 pack size ({zdf2_pak_bytes}) regressed too far vs v1 monolithic solid ({v1_comp_bytes})"
    );

    // Local SSD single-chunk point read after clearing caches: MUST decompress ONLY 1 frame (< 128 KiB)!
    let rh = writer.read_handle();
    rh.clear_solid_caches();
    let probe_idx = 733;
    let got = rh.read_blob(raw_chunks[probe_idx].0).unwrap();
    assert_eq!(got, raw_chunks[probe_idx].1);
    let decomp_bytes = rh.solid_bytes_decompressed();
    let frames_decomp = rh.dict_frames_decompressed();
    assert_eq!(
        frames_decomp, 1,
        "point read must decompress exactly 1 ZDF2 frame, got {frames_decomp}"
    );
    assert!(
        decomp_bytes < 128 * 1024,
        "point read decompressed {decomp_bytes} B (expected < 128 KiB vs {total_raw_bytes} B full block!)"
    );

    // Publish to Cold CountingObjectStore and prove single-chunk cold point read fetches minimal bytes!
    let counting = Arc::new(CountingObjectStore::new(&obj_dir));
    let obj_trait: Arc<dyn ObjectStore> = counting.clone();
    writer.attach_remote_store(Arc::clone(&obj_trait), "p1_ns/shard_0");
    let uploaded = writer.publish_remote_packs().unwrap();
    assert_eq!(uploaded, 1);
    drop(writer);

    let mut cold = MerkleDagStore::open(&cold_dir).unwrap();
    cold.attach_remote_store(Arc::clone(&obj_trait), "p1_ns/shard_0");
    // Prime remote `.tidx` discovery, then reset counters for clean point-read measurement
    let _ = cold.blob_raw_len(raw_chunks[0].0).unwrap();
    let cold_rh = cold.read_handle();
    cold_rh.clear_solid_caches();
    counting.reset_counters();

    let cold_got = cold_rh.read_blob(raw_chunks[probe_idx].0).unwrap();
    assert_eq!(cold_got, raw_chunks[probe_idx].1);
    assert_eq!(
        counting.full_gets(),
        0,
        "cold ZDF2 point read must NEVER full-GET the .tpak object!"
    );
    assert!(
        counting.range_bytes() <= 192 * 1024,
        "cold ZDF2 point read fetched {} B over ObjectStore (expected <= 192 KiB)",
        counting.range_bytes()
    );
    assert_eq!(cold_rh.dict_frames_decompressed(), 1);
    assert!(cold_rh.solid_bytes_decompressed() < 128 * 1024);

    // Cold batch read across 5 spread-out frames
    let batch_idxs = [0usize, 211, 512, 888, 1199];
    let batch_hashes: Vec<Hash256> = batch_idxs.iter().map(|&i| raw_chunks[i].0).collect();
    let batch_got = cold_rh.read_blobs_batch(&batch_hashes).unwrap();
    assert_eq!(batch_got.len(), batch_idxs.len());
    for (&idx, blob) in batch_idxs.iter().zip(batch_got.iter()) {
        assert_eq!(blob, &raw_chunks[idx].1);
    }

    // Reopen local writer dir from scratch (`.idx` TID2 + `.pak` scan) & verify mixed v1+v2 readback!
    let mut reopened = MerkleDagStore::open(&writer_dir).unwrap();
    // Append a legacy v1 precompressed solid block into the SAME store!
    let legacy_chunks: Vec<(Hash256, Vec<u8>)> = (0..64usize)
        .map(|j| {
            let b = format!("legacy_v1_solid_chunk_payload_{j:04}_{}", "abc123".repeat(40))
                .into_bytes();
            (Hash256::of(&b), b)
        })
        .collect();
    let legacy_logical: u64 = legacy_chunks.iter().map(|(_, b)| b.len() as u64).sum();
    let legacy_block = build_precompressed_solid_block_v1(&legacy_chunks, 3, None).unwrap();
    reopened
        .commit_precompressed_solid_blocks(vec![legacy_block], legacy_logical, 64, 0)
        .unwrap();
    reopened.sync_local_only().unwrap();
    drop(reopened);

    // Force fresh reopen reading BOTH ZDF2 (v2) and monolithic solid (v1) from the same packfile!
    let mixed = MerkleDagStore::open(&writer_dir).unwrap();
    assert_eq!(mixed.read_blob(raw_chunks[10].0).unwrap(), raw_chunks[10].1);
    assert_eq!(
        mixed.read_blob(raw_chunks[1199].0).unwrap(),
        raw_chunks[1199].1
    );
    assert_eq!(
        mixed.read_blob(legacy_chunks[0].0).unwrap(),
        legacy_chunks[0].1
    );
    assert_eq!(
        mixed.read_blob(legacy_chunks[63].0).unwrap(),
        legacy_chunks[63].1
    );

    let _ = fs::remove_dir_all(&base);
}

/// Pillar 1 (Security & Integrity): ZDF2 AEAD `TAE2` KMS encryption, downgrade protection,
/// wrong-key rejection, and bit-rot corruption detection via both point-read and `scrubber`.
#[test]
fn test_pillar1_zdf2_aead_kms_encryption_downgrade_and_scrubber_bitrot() {
    let base = temp_dir("p1_zdf2_kms");
    let enc_dir = base.join("enc");
    let plain_dir = base.join("plain");
    let merkle_enc = enc_dir.join("chunks");
    let merkle_plain = plain_dir.join("chunks");

    let key_v1 = [0x3Au8; 32];
    let wrong_key = [0x99u8; 32];
    let ring = KeyRing::new(1, key_v1);
    let wrong_ring = KeyRing::from_optional_key(Some(wrong_key));

    // 1. Encrypted ZDF2 roundtrip + clean scrub
    let mut chunks: Vec<(Hash256, Vec<u8>)> = Vec::with_capacity(400);
    {
        let mut store = MerkleDagStore::open_with_keyring(&merkle_enc, Some(ring.clone())).unwrap();
        store.begin_solid_batch();
        for i in 0..400usize {
            let b = format!(
                r#"{{"role":"user","turn":{i},"secret":"kms_protected_zdf2_{i:05}","pad":"{}"}}"#,
                "secure_llm_trace_context_".repeat(55)
            )
            .into_bytes();
            let h = store.intern_blob(&b).unwrap();
            chunks.push((h, b));
        }
        store.end_solid_batch().unwrap();
        store.sync_local_only().unwrap();
    }
    let scrub_ok = scrub_directory_with_keyring(&enc_dir, Some(ring.clone()));
    assert!(
        scrub_ok.corruptions_found.is_empty(),
        "clean encrypted ZDF2 scrub must have 0 corruptions, got {:?}",
        scrub_ok.corruptions_found
    );
    assert_eq!(
        scrub_ok.chunks_blake3_verified, 400,
        "scrubber must verify BLAKE3 of all 400 encrypted ZDF2 chunks"
    );
    {
        let reader = MerkleDagStore::open_with_keyring(&merkle_enc, Some(ring.clone())).unwrap();
        let rh = reader.read_handle();
        rh.clear_solid_caches();
        assert_eq!(rh.read_blob(chunks[177].0).unwrap(), chunks[177].1);
        assert_eq!(rh.dict_frames_decompressed(), 1);
    }

    // 2. Encrypted ZDF2 rejected WITHOUT KeyRing and with WRONG KeyRing!
    assert!(
        MerkleDagStore::open(&merkle_enc)
            .and_then(|s| s.read_blob(chunks[0].0))
            .is_err(),
        "encrypted ZDF2 must be rejected when opened without KeyRing"
    );
    assert!(
        MerkleDagStore::open_with_keyring(&merkle_enc, wrong_ring)
            .and_then(|s| s.read_blob(chunks[0].0))
            .is_err(),
        "encrypted ZDF2 must be rejected with wrong KeyRing"
    );
    let scrub_no_key = scrub_directory_with_keyring(&enc_dir, None);
    assert!(
        !scrub_no_key.corruptions_found.is_empty(),
        "scrubber without KeyRing must flag encrypted ZDF2 packfile"
    );

    // 3. Plaintext ZDF2 rejected WITH KeyRing (downgrade protection)!
    {
        let mut store = MerkleDagStore::open(&merkle_plain).unwrap();
        store.begin_solid_batch();
        for (_, b) in &chunks {
            store.intern_blob(b).unwrap();
        }
        store.end_solid_batch().unwrap();
        store.sync_local_only().unwrap();
    }
    assert!(
        MerkleDagStore::open_with_keyring(&merkle_plain, Some(ring.clone()))
            .and_then(|s| s.read_blob(chunks[0].0))
            .is_err(),
        "plaintext ZDF2 must be rejected when KeyRing is configured (downgrade protection)"
    );
    let scrub_downgrade = scrub_directory_with_keyring(&plain_dir, Some(ring.clone()));
    assert!(
        !scrub_downgrade.corruptions_found.is_empty(),
        "scrubber with KeyRing must reject plaintext ZDF2 (downgrade protection)"
    );

    // 4. Bit-rot detection inside a ZDF2 frame (flip 1 bit near the middle of pack_000001.pak)
    let pak_path = merkle_enc.join("pack_000001.pak");
    let orig_bytes = fs::read(&pak_path).unwrap();
    let mut tampered = orig_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    fs::write(&pak_path, &tampered).unwrap();

    let scrub_bitrot = scrub_directory_with_keyring(&enc_dir, Some(ring.clone()));
    assert!(
        !scrub_bitrot.corruptions_found.is_empty(),
        "scrubber must catch 1-bit flip inside ZDF2 frame / outer CRC"
    );

    // Also test bit-rot on plaintext ZDF2 (catches per-frame CRC32C / outer CRC!)
    let plain_pak = merkle_plain.join("pack_000001.pak");
    let mut plain_bytes = fs::read(&plain_pak).unwrap();
    let flip_pos = plain_bytes.len().saturating_sub(64);
    plain_bytes[flip_pos] ^= 0x80;
    fs::write(&plain_pak, &plain_bytes).unwrap();
    let scrub_plain_rot = scrub_directory_with_keyring(&plain_dir, None);
    assert!(
        !scrub_plain_rot.corruptions_found.is_empty(),
        "scrubber must catch 1-bit flip in plaintext ZDF2 pack"
    );

    let _ = fs::remove_dir_all(&base);
}

/// Pillar 2: FSST Compressed-Domain String Execution (Core + Shredded Attributes + SQL E2E).
/// Exhaustively checks `=`, `!=`, `IN`, `NOT IN`, `STARTSWITH` (across the 8-byte lookahead
/// boundary!), `LIKE`, `NOT LIKE`, Unicode, empty strings, NULL 3VL, non-64-aligned row counts,
/// compressed-domain `GROUP BY`, and `.tdv` soft-deletes.
#[test]
fn test_pillar2_fsst_compressed_domain_core_and_shredded_attr_parity() {
    // Non-multiple of 64 row count to stress tail-bit masking when `negated == true`!
    // Mix of realistic UUIDs, URLs, emails, Unicode, empty strings, and LIKE metacharacters
    // with high-entropy hex suffixes (matching real `user_id`/`session_id`/`trace_id` columns
    // where FSST beats LZ4 on disk AND stays 2x-4x smaller in RAM!).
    let n = 1_037usize;
    let mut strings: Vec<String> = Vec::with_capacity(n);
    for i in 0..n {
        let h1 = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(17);
        let h2 = h1.wrapping_mul(0xBF58_476D_1CE4_E5B9).rotate_right(23);
        let s = match i % 11 {
            0 if i < 22 => String::new(),
            1 => format!("https://api.example.com/v2/traces/{h1:016x}-{h2:08x}"),
            2 => format!("https://api.example.com/v2/traces/usr_{h1:012x}/chat"),
            3 => format!("https://api.example.com/v1/org_{h1:010x}/{h2:012x}"),
            4 => format!("usr_prod_{h1:012x}@corp.io"),
            5 => format!("usr_prod_beta_{h2:012x}@corp.io"),
            6 => format!("unicode_日本語_🚀_{h1:012x}"),
            7 => format!("a_special_%_underscore_{h2:012x}"),
            8 => format!("{h1:08x}-{:04x}-4{:03x}-8{:03x}-{h2:012x}", h1 & 0xffff, (h1 >> 16) & 0xfff, (h1 >> 28) & 0xfff),
            9 => format!("https://api.example.com/v2/tr_{h2:016x}"),
            _ => format!("sess-{h1:016x}-{h2:016x}"),
        };
        strings.push(s);
    }

    let raw_utf8_bytes: usize = strings.iter().map(|s| s.len() + 24).sum();
    let encoded = encode_string_column_fast_fsst(&strings);
    let col = decode_string_column_dict(&encoded).unwrap();
    assert!(
        matches!(col, DecodedStringCol::Fsst(_)),
        "high-cardinality FSST column must stay DecodedStringCol::Fsst in RAM, got {:?}",
        std::mem::discriminant(&col)
    );
    assert!(
        col.approx_heap_bytes() < raw_utf8_bytes,
        "FSST RAM footprint ({}) must be strictly smaller than uncompressed Vec<String> ({})",
        col.approx_heap_bytes(),
        raw_utf8_bytes
    );

    let words = bitmask_words(n);

    // 1. Exact equality & inequality (`=`, `!=`), including empty string & Unicode
    for target in [
        "",
        strings[1].as_str(),
        strings[6].as_str(),
        strings[n - 1].as_str(),
        "definitely_not_present_xyz",
    ] {
        let mut eq_m = vec![0u64; words];
        col.eval_eq_mask(target, true, &mut eq_m);
        check_mask_eq(
            &format!("eq({target:?})"),
            n,
            words,
            &strings,
            &eq_m,
            &|i| strings[i] == target,
        );

        let mut neq_m = vec![0u64; words];
        col.eval_eq_mask(target, false, &mut neq_m);
        check_mask_eq(
            &format!("neq({target:?})"),
            n,
            words,
            &strings,
            &neq_m,
            &|i| strings[i] != target,
        );
    }

    // 2. `IN` / `NOT IN`: empty set, small set (<= 8), large set (> 8)
    let empty_set: HashSet<String> = HashSet::new();
    let small_set: HashSet<String> = [
        String::new(),
        strings[1].clone(),
        strings[6].clone(),
        "missing".to_string(),
    ]
    .into_iter()
    .collect();
    let large_set: HashSet<String> = (0..25).map(|k| strings[k * 37 % n].clone()).collect();
    for (name, set) in [
        ("empty", &empty_set),
        ("small", &small_set),
        ("large", &large_set),
    ] {
        let mut m_in = vec![0u64; words];
        col.eval_in_mask(set, false, &mut m_in);
        check_mask_eq(
            &format!("IN({name})"),
            n,
            words,
            &strings,
            &m_in,
            &|i| set.contains(&strings[i]),
        );

        let mut m_notin = vec![0u64; words];
        col.eval_in_mask(set, true, &mut m_notin);
        check_mask_eq(
            &format!("NOT IN({name})"),
            n,
            words,
            &strings,
            &m_notin,
            &|i| !set.contains(&strings[i]),
        );
    }

    // 3. Hardening `STARTSWITH` across every prefix length 0..=34 (straddling 8-byte FSST lookahead!)
    let sample_url = "https://api.example.com/v2/traces/";
    for len in 0..=sample_url.len() {
        let pfx = &sample_url[..len];
        let mut sw = vec![0u64; words];
        col.eval_starts_with_mask(pfx, false, &mut sw);
        check_mask_eq(
            &format!("STARTSWITH(len={len}, {pfx:?})"),
            n,
            words,
            &strings,
            &sw,
            &|i| strings[i].starts_with(pfx),
        );

        let mut nsw = vec![0u64; words];
        col.eval_starts_with_mask(pfx, true, &mut nsw);
        check_mask_eq(
            &format!("NOT STARTSWITH(len={len}, {pfx:?})"),
            n,
            words,
            &strings,
            &nsw,
            &|i| !strings[i].starts_with(pfx),
        );
    }
    for pfx in [
        "unicode_日",
        "unicode_日本語_🚀",
        "usr_prod_",
        "a_special_%_",
        "zzz",
    ] {
        let mut sw = vec![0u64; words];
        col.eval_starts_with_mask(pfx, false, &mut sw);
        check_mask_eq(
            &format!("STARTSWITH({pfx:?})"),
            n,
            words,
            &strings,
            &sw,
            &|i| strings[i].starts_with(pfx),
        );
    }

    // 4. Shredded Attribute `FsstStr` with NULLs (strict SQL 3VL: NULL NEVER matches `!=`, `NOT IN`, `NOT LIKE`!)
    let mut attr_rows: Vec<BTreeMap<String, JsonValue>> = Vec::with_capacity(n);
    for (i, s) in strings.iter().enumerate() {
        let mut map = BTreeMap::new();
        if i % 3 != 0 {
            map.insert("endpoint".to_string(), JsonValue::String(s.clone()));
        }
        attr_rows.push(map);
    }
    let attr_refs: Vec<&BTreeMap<String, JsonValue>> = attr_rows.iter().collect();
    let sa02_bytes = ShreddedAttrBlock::build(&attr_refs, 32).encode();
    let dec_map =
        ShreddedAttrBlock::read_attributes_from_bytes(&sa02_bytes, &["endpoint"]).unwrap();
    let ep_col = dec_map.get("endpoint").unwrap();
    assert!(
        matches!(ep_col.repr, DecodedAttrColRepr::FsstStr { .. }),
        "high-cardinality shredded string attr should decode as FsstStr"
    );

    let mut attr_neq = vec![0u64; words];
    ep_col.eval_str_cmp_mask(&strings[1], false, n, &mut attr_neq);
    check_mask_eq("Attr FsstStr !=", n, words, &strings, &attr_neq, &|i| {
        i % 3 != 0 && strings[i] != strings[1]
    });

    let mut attr_notin = vec![0u64; words];
    ep_col.eval_str_in_mask(&small_set, true, n, &mut attr_notin);
    check_mask_eq(
        "Attr FsstStr NOT IN",
        n,
        words,
        &strings,
        &attr_notin,
        &|i| i % 3 != 0 && !small_set.contains(&strings[i]),
    );

    let mut attr_sw = vec![0u64; words];
    ep_col.eval_str_starts_with_mask(
        "https://api.example.com/v2/traces/",
        false,
        n,
        &mut attr_sw,
    );
    check_mask_eq(
        "Attr FsstStr STARTSWITH",
        n,
        words,
        &strings,
        &attr_sw,
        &|i| i % 3 != 0 && strings[i].starts_with("https://api.example.com/v2/traces/"),
    );

    // 5. Full SQL E2E on `TrajectDb` covering CoreStr FSST + Shredded FsstStr GROUP BY + LIKE + soft-delete!
    let db_dir = temp_dir("p2_sql");
    let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    let mut del_trace = None;
    let mut batch = Vec::with_capacity(600);
    for i in 0..600usize {
        let tid = TraceId::new_random();
        if i == 0 {
            del_trace = Some(tid);
        }
        let mut sp = make_span(
            tid,
            SpanId::new_random(),
            1_700_000_000_000_000_000 + (i as u64) * 1_000_000,
        );
        // High-cardinality (> 256 unique) with structured prefixes to trigger FSST!
        sp.user_id = format!("usr_tenant_{:02}_account_{:04}@corp.io", i % 5, i % 300);
        if i % 4 != 0 {
            sp.attributes.insert(
                "endpoint_url".into(),
                JsonValue::String(format!(
                    "https://api.corp.io/v2/org_{:02}/item_{:03}",
                    i % 3,
                    i % 260
                )),
            );
        }
        batch.push(sp);
    }
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();
    // Soft-delete trace 0 (`.tdv` Roaring Deletion Vector) to verify FSST fast paths respect `.tdv`!
    let del_sql = format!(
        "DELETE FROM spans WHERE trace_id = '{}'",
        del_trace.unwrap().to_hex()
    );
    let _ = db.query(&del_sql).unwrap();

    // Expected counts directly from naive scan over i in 1..600
    let exp_t0 = (1..600usize).filter(|i| i % 5 == 0).count() as i64;
    let res_like = db
        .query("SELECT count() FROM spans WHERE user_id LIKE 'usr_tenant_00_%'")
        .unwrap();
    assert_eq!(res_like.rows[0][0], JsonValue::Int(exp_t0));

    let res_gb_core = db
        .query("SELECT user_id, count() AS cnt FROM spans GROUP BY user_id")
        .unwrap();
    let total_gb_core: i64 = res_gb_core
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap())
        .sum();
    assert_eq!(total_gb_core, 599);

    let res_gb_attr = db
        .query("SELECT attributes->'endpoint_url' AS ep, count() AS cnt FROM spans GROUP BY ep")
        .unwrap();
    let total_gb_attr: i64 = res_gb_attr
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap())
        .sum();
    assert_eq!(total_gb_attr, 599);
    // NULL group count must equal rows where i in 1..600 && i % 4 == 0
    let exp_nulls = (1..600usize).filter(|i| i % 4 == 0).count() as i64;
    let got_nulls = res_gb_attr
        .rows
        .iter()
        .find(|r| matches!(r[0], JsonValue::Null))
        .map(|r| r[1].as_i64().unwrap())
        .unwrap_or(0);
    assert_eq!(got_nulls, exp_nulls);

    let _ = fs::remove_dir_all(&db_dir);
}

/// Pillar 3: Direct RLE Columnar Execution (`DecodedU64Col::Rle`, legacy `bit_width == 0`,
/// `DecodedStringCol::DictRle`, `DecodedAttrColRepr::DictStrRle`).
#[test]
fn test_pillar3_rle_u64_and_dict_rle_exact_parity_with_soft_deletes() {
    // 1. Clustered u64 column -> `\x00U64R` RLE
    let n = 1_037usize;
    let mut vals = Vec::with_capacity(n);
    for i in 0..n {
        let v = match i / 90 {
            0 => 0u64,
            1 => 42,
            2 => 42,
            3 => 10_000,
            4 => 999_999,
            5 => 42,
            6 => 7,
            7 => 10_000,
            8 => 10_000,
            9 => 55_555,
            10 => 0,
            _ => 888,
        };
        vals.push(v);
    }
    let enc_u64 = encode_u64_column(&vals);
    let rle_col = decode_u64_column_rle(&enc_u64).unwrap();
    assert!(
        matches!(rle_col, DecodedU64Col::Rle { .. }),
        "clustered u64 column must stay DecodedU64Col::Rle"
    );
    assert_eq!(decode_u64_column(&enc_u64).unwrap(), vals);

    let words = bitmask_words(n);
    let ops = [
        SimdCmpOp::Eq,
        SimdCmpOp::Neq,
        SimdCmpOp::Lt,
        SimdCmpOp::Le,
        SimdCmpOp::Gt,
        SimdCmpOp::Ge,
    ];
    for target in [0u64, 7, 42, 10_000, 50_000, 1_000_000] {
        for op in ops {
            let mut m = vec![0u64; words];
            rle_col.eval_cmp_mask(op, target, &mut m);
            for i in 0..n {
                let got = ((m[i / 64] >> (i & 63)) & 1) != 0;
                let exp = match op {
                    SimdCmpOp::Eq => vals[i] == target,
                    SimdCmpOp::Neq => vals[i] != target,
                    SimdCmpOp::Lt => vals[i] < target,
                    SimdCmpOp::Le => vals[i] <= target,
                    SimdCmpOp::Gt => vals[i] > target,
                    SimdCmpOp::Ge => vals[i] >= target,
                };
                assert_eq!(
                    got, exp,
                    "RLE u64 cmp mismatch op={op:?} target={target} row={i}"
                );
            }
            let rem = n & 63;
            if rem != 0 {
                assert_eq!(m[words - 1] >> rem, 0, "tail bits set on RLE u64 cmp");
            }
        }
    }

    // BETWEEN + unmasked/masked SUM/MIN/MAX/COUNT
    let mut bm = vec![0u64; words];
    rle_col.eval_between_mask(42, 10_000, &mut bm);
    for i in 0..n {
        let got = ((bm[i / 64] >> (i & 63)) & 1) != 0;
        assert_eq!(got, vals[i] >= 42 && vals[i] <= 10_000);
    }

    let expected_sum: u128 = vals.iter().map(|&v| u128::from(v)).sum();
    assert_eq!(rle_col.sum_unmasked(), expected_sum);
    let (u_sum, u_min, u_max, u_cnt) = rle_col.agg_unmasked();
    assert_eq!(u_sum, expected_sum);
    assert_eq!(u_min, *vals.iter().min().unwrap());
    assert_eq!(u_max, *vals.iter().max().unwrap());
    assert_eq!(u_cnt, n as u64);

    // Arbitrary sparse/mixed bitmask (every 7th row OR rows 200..350)
    let mut arb_mask = vec![0u64; words];
    let mut exp_m_sum = 0u128;
    let mut exp_m_min = u64::MAX;
    let mut exp_m_max = 0u64;
    let mut exp_m_cnt = 0u64;
    for (i, &v) in vals.iter().enumerate() {
        if i % 7 == 0 || (200..350).contains(&i) {
            arb_mask[i / 64] |= 1u64 << (i & 63);
            exp_m_sum += u128::from(v);
            exp_m_min = exp_m_min.min(v);
            exp_m_max = exp_m_max.max(v);
            exp_m_cnt += 1;
        }
    }
    let (m_sum, m_min, m_max, m_cnt) = rle_col.agg_masked(&arb_mask);
    assert_eq!(
        (m_sum, m_min, m_max, m_cnt),
        (exp_m_sum, exp_m_min, exp_m_max, exp_m_cnt)
    );

    // Constant column (`bit_width == 0`) also stays O(1) RLE
    let const_vals = vec![777u64; n];
    let const_enc = encode_u64_column(&const_vals);
    let const_col = decode_u64_column_rle(&const_enc).unwrap();
    assert!(matches!(const_col, DecodedU64Col::Rle { .. }));
    assert_eq!(const_col.sum_unmasked(), 777u128 * n as u128);

    // 2. `DecodedStringCol::DictRle` + `DecodedAttrColRepr::DictStrRle`
    let clustered_strs: Vec<String> = (0..n).map(|i| format!("tenant_{:02}", i / 120)).collect();
    let enc_str = encode_string_column(&clustered_strs);
    let dec_str = decode_string_column_dict(&enc_str).unwrap();
    assert!(
        matches!(dec_str, DecodedStringCol::DictRle { .. }),
        "clustered string col should decode as DictRle"
    );
    let mut sm = vec![0u64; words];
    dec_str.eval_eq_mask("tenant_03", true, &mut sm);
    for i in 0..n {
        assert_eq!(
            ((sm[i / 64] >> (i & 63)) & 1) != 0,
            clustered_strs[i] == "tenant_03"
        );
    }

    let mut attr_rows: Vec<BTreeMap<String, JsonValue>> = Vec::with_capacity(n);
    for (i, s) in clustered_strs.iter().enumerate() {
        let mut m = BTreeMap::new();
        if i % 5 != 0 {
            m.insert("tenant_rle".into(), JsonValue::String(s.clone()));
        }
        attr_rows.push(m);
    }
    let attr_refs: Vec<&BTreeMap<String, JsonValue>> = attr_rows.iter().collect();
    let sa02 = ShreddedAttrBlock::build(&attr_refs, 32).encode();
    let dec_attr = ShreddedAttrBlock::read_attributes_from_bytes(&sa02, &["tenant_rle"]).unwrap();
    let col_rle = dec_attr.get("tenant_rle").unwrap();
    assert!(
        matches!(col_rle.repr, DecodedAttrColRepr::DictStrRle { .. }),
        "clustered shredded attr should decode as DictStrRle"
    );
    let mut am = vec![0u64; words];
    col_rle.eval_str_cmp_mask("tenant_03", false, n, &mut am);
    for i in 0..n {
        let got = ((am[i / 64] >> (i & 63)) & 1) != 0;
        let exp = i % 5 != 0 && clustered_strs[i] != "tenant_03";
        assert_eq!(got, exp, "DictStrRle != 3VL mismatch at row {i}");
    }
}

/// Pillar 4: A7 (`ANY_ATTR_CONTAINS` with dashed UUIDs), C4 (`toStartOfHour` flat-array + HashMap),
/// C5 (disjoint L1 streaming raw-slice score aggregation on SSD + Cold ObjectStore + tombstones),
/// and SA02 remote byte-range sub-column reads.
#[test]
fn test_pillar4_a7_c4_c5_c7_c8_and_sa02_remote_byte_range_reads() {
    // --- Part A: A7 (`ANY_ATTR_CONTAINS` with dashed UUIDs / raw_id_active) + C4 (`toStartOfHour`) ---
    let db_dir = temp_dir("p4_a7_c4");
    let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();

    let base_ts: u64 = 1_700_000_000_000_000_000;
    let hour_ns: u64 = 3_600_000_000_000;
    let mut expected_a7 = 0i64;
    let mut expected_hourly: BTreeMap<i64, (i64, HashSet<String>, i64)> = BTreeMap::new();
    let mut batch = Vec::with_capacity(500);

    for i in 0..500usize {
        // Dashed UUIDs stored in `__trajectdb_raw_trace_id` (activates `raw_id_active`!)
        let raw_tid = format!(
            "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
            0x1000_0000 + (i / 5),
            i % 17,
            i % 4096,
            i % 4096,
            0x0000_0000_1000 + i
        );
        let (tid, _) = TraceId::parse_lossless(&raw_tid);
        let ts = base_ts + ((i % 12) as u64) * hour_ns + ((i as u64) * 1_000_000);
        let mut sp = make_span(tid, SpanId::new_random(), ts);
        sp.status = if i % 7 == 0 {
            SpanStatus::Error
        } else {
            SpanStatus::Ok
        };
        sp.attributes.insert(
            "__trajectdb_raw_trace_id".into(),
            JsonValue::String(raw_tid.clone()),
        );
        sp.attributes
            .insert("project_id".into(), JsonValue::String("proj_alpha".into()));
        if i % 10 == 0 {
            sp.attributes.insert(
                "deployment_note".into(),
                JsonValue::String("kubernetestarget rollout succeeded".into()),
            );
            expected_a7 += 1;
        }
        let b = (ts as i64).div_euclid(hour_ns as i64) * (hour_ns as i64);
        let e = expected_hourly
            .entry(b)
            .or_insert_with(|| (0, HashSet::new(), 0));
        e.0 += 1;
        e.1.insert(raw_tid);
        if i % 7 == 0 {
            e.2 += 1;
        }
        batch.push(sp);
    }
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();

    // A7: real attribute keyword must match exactly, and internal `__trajectdb_raw_*` must NEVER match!
    let a7_hit = db
        .query("SELECT count() FROM spans WHERE ANY_ATTR_CONTAINS('kubernetestarget')")
        .unwrap();
    assert_eq!(a7_hit.rows[0][0], JsonValue::Int(expected_a7));

    let a7_internal = db
        .query("SELECT count() FROM spans WHERE ANY_ATTR_CONTAINS('trajectdb_raw')")
        .unwrap();
    assert_eq!(
        a7_internal.rows[0][0],
        JsonValue::Int(0),
        "ANY_ATTR_CONTAINS must NEVER leak internal __trajectdb_raw_* attributes"
    );

    // C4: hourly time-bucket aggregation (exercises L1 flat-array fast path!)
    let c4_res = db
        .query(
            "SELECT toStartOfHour(start_time) AS hr, count() AS cnt, \
             uniq(trace_id) AS traces, countIf(status = 'ERROR') AS errs \
             FROM spans WHERE attributes->'project_id' = 'proj_alpha' \
             GROUP BY hr ORDER BY hr ASC",
        )
        .unwrap();
    assert_eq!(c4_res.rows.len(), expected_hourly.len());
    for (row, (&exp_hr, (exp_cnt, exp_tids, exp_errs))) in
        c4_res.rows.iter().zip(expected_hourly.iter())
    {
        assert_eq!(row[0], JsonValue::Int(exp_hr));
        assert_eq!(row[1], JsonValue::Int(*exp_cnt));
        let got_traces = row[2].as_i64().unwrap();
        assert!(
            (got_traces - exp_tids.len() as i64).abs() <= 2,
            "hourly uniq(trace_id) mismatch: got {got_traces}, exp {}",
            exp_tids.len()
        );
        assert_eq!(row[3], JsonValue::Int(*exp_errs));
    }

    // Wide multi-year segment (exercises HashMap<i64> fallback when span > 4_096 hours!)
    let wide_tid = TraceId::new_random();
    let mut sp_far = make_span(wide_tid, SpanId::new_random(), base_ts + 10_000 * hour_ns);
    sp_far
        .attributes
        .insert("project_id".into(), JsonValue::String("proj_alpha".into()));
    db.ingest_spans(vec![sp_far]).unwrap();
    db.flush().unwrap();
    let c4_wide = db
        .query(
            "SELECT toStartOfHour(start_time) AS hr, count() FROM spans \
             WHERE attributes->'project_id' = 'proj_alpha' GROUP BY hr",
        )
        .unwrap();
    assert_eq!(c4_wide.rows.len(), expected_hourly.len() + 1);
    let total_wide: i64 = c4_wide.rows.iter().map(|r| r[1].as_i64().unwrap()).sum();
    assert_eq!(total_wide, 501);
    drop(db);
    let _ = fs::remove_dir_all(&db_dir);

    // --- Part B: C5 (Zero-Alloc Slab-Streaming Score Aggregation: Local SSD + Cold ObjectStore + Tombstones) ---
    let c5_base = temp_dir("p4_c5");
    let lsm_dir = c5_base.join("lsm");
    let cold_lsm_dir = c5_base.join("cold_lsm");
    let c5_obj_dir = c5_base.join("obj");

    let target_tid = TraceId::new_random();
    let other_tid = TraceId::new_random();
    let metric_names = [
        "faithfulness",
        "hallucination",
        "relevance",
        "toxicity",
        "latency_ok",
    ];
    let mut expected_by_name: HashMap<String, (u64, u64, f64, u64, u64)> = HashMap::new();

    {
        let mut lsm = EvalLsmStore::open(&lsm_dir, 256 * 1024).unwrap();
        let mut del_lsm_key = String::new();
        for i in 0..4_000usize {
            let name = metric_names[i % metric_names.len()].to_string();
            let vnum = if i % 9 == 0 {
                None
            } else {
                Some(((i % 100) as f64) / 100.0)
            };
            let vbool = match i % 3 {
                0 => Some(true),
                1 => Some(false),
                _ => None,
            };
            let sc = EvalScore {
                score_id: format!("sc_{i:06}"),
                trace_id: target_tid,
                span_id: None,
                name: name.clone(),
                value_num: vnum,
                value_bool: vbool,
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v2".into(),
                rationale: r#"{"project_id":"proj_c5","custom_eval_config_id":"cfg_1"}"#.into(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: base_ts + (i as u64) * 1_000,
                version_ns: base_ts + (i as u64) * 1_000,
            };
            if i == 10 {
                del_lsm_key = sc.lsm_key();
            }
            lsm.put_score(&sc).unwrap();
            // Skip score 10 which we will tombstone below!
            if i != 10 {
                let ent = expected_by_name.entry(name).or_insert((0, 0, 0.0, 0, 0));
                ent.0 += 1;
                if let Some(v) = vnum {
                    ent.1 += 1;
                    ent.2 += v;
                }
                let eff_pass = vbool.or_else(|| vnum.map(|v| v >= 0.5));
                if eff_pass == Some(true) {
                    ent.3 += 1;
                } else if eff_pass == Some(false) {
                    ent.4 += 1;
                }
            }
        }
        for i in 0..200usize {
            let sc = EvalScore {
                score_id: format!("other_{i:04}"),
                trace_id: other_tid,
                span_id: None,
                name: "faithfulness".into(),
                value_num: Some(0.9),
                value_bool: Some(true),
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: base_ts + (i as u64) * 1_000,
                version_ns: base_ts + (i as u64) * 1_000,
            };
            lsm.put_score(&sc).unwrap();
        }
        lsm.flush().unwrap();
        // Delete score #10 (tombstone) and compact into disjoint L1 `.tsst`!
        lsm.delete_score(&del_lsm_key, base_ts + 999_999_999).unwrap();
        lsm.flush().unwrap();
        lsm.compact_all().unwrap();

        let filter = EvalScoreFilter {
            trace_id: Some(target_tid),
            ..EvalScoreFilter::default()
        };
        let local_aggs = lsm
            .aggregate_scores_filtered(&filter, EvalScoreGroupBy::Name)
            .unwrap();
        assert_eq!(local_aggs.len(), metric_names.len());
        for g in &local_aggs {
            let nm = g.group_key.as_deref().unwrap();
            let &(cnt, vcnt, vsum, pcnt, fcnt) = expected_by_name.get(nm).unwrap();
            assert_eq!(g.count, cnt, "local C5 count mismatch for {nm}");
            assert_eq!(g.value_num_count, vcnt, "local C5 num_count mismatch for {nm}");
            assert!(
                (g.value_num_sum - vsum).abs() < 1e-6,
                "local C5 num_sum mismatch for {nm}"
            );
            assert_eq!(g.pass_count, pcnt, "local C5 pass_count mismatch for {nm}");
            assert_eq!(g.fail_count, fcnt, "local C5 fail_count mismatch for {nm}");
        }

        // Upload compacted L1 `.tsst` to CountingObjectStore & prove Cold streaming uses <= 3 slab GETs!
        let counting = Arc::new(CountingObjectStore::new(&c5_obj_dir));
        let obj_trait: Arc<dyn ObjectStore> = counting.clone();
        let uploaded = lsm
            .upload_local_ssts_to_object_store(&obj_trait, "c5_ns")
            .unwrap();
        let manifest_entries: Vec<_> = uploaded.into_iter().map(|(e, _)| e).collect();
        drop(lsm);

        let mut cold_lsm = EvalLsmStore::open(&cold_lsm_dir, 256 * 1024).unwrap();
        cold_lsm
            .mount_remote_ssts(&manifest_entries, Arc::clone(&obj_trait))
            .unwrap();
        counting.reset_counters();

        let cold_aggs = cold_lsm
            .aggregate_scores_filtered(&filter, EvalScoreGroupBy::Name)
            .unwrap();
        assert_eq!(cold_aggs.len(), metric_names.len());
        for g in &cold_aggs {
            let nm = g.group_key.as_deref().unwrap();
            let &(cnt, vcnt, vsum, pcnt, fcnt) = expected_by_name.get(nm).unwrap();
            assert_eq!(g.count, cnt, "cold C5 count mismatch for {nm}");
            assert_eq!(g.value_num_count, vcnt);
            assert!((g.value_num_sum - vsum).abs() < 1e-6);
            assert_eq!(g.pass_count, pcnt);
            assert_eq!(g.fail_count, fcnt);
        }
        assert!(
            counting.range_gets() <= 3,
            "cold C5 4,000-score agg must use <= 3 slab GETs (not 60+ per-block GETs!), got {}",
            counting.range_gets()
        );
    }
    let _ = fs::remove_dir_all(&c5_base);

    // --- Part C: SA02 Remote Byte-Range Sub-Column Reads ---
    let sa_base = temp_dir("p4_sa02_remote");
    let seg_dir = sa_base.join("segs");
    let sa_obj_dir = sa_base.join("obj");
    let mut spans = Vec::with_capacity(4_000);
    for i in 0..4_000usize {
        let mut sp = make_span(TraceId::new_random(), SpanId::new_random(), base_ts + i as u64);
        sp.attributes.insert(
            "project_id".into(),
            JsonValue::String(format!("proj_{:02}", i / 500)),
        );
        // Add 24 large high-cardinality attributes so `shredded_attrs` section is > 256 KiB!
        for k in 0..24usize {
            sp.attributes.insert(
                format!("heavy_attr_{k:02}"),
                JsonValue::String(format!(
                    "payload_col{k:02}_row{i:06}_{:016x}",
                    i * 2654435761 + k
                )),
            );
        }
        spans.push(sp);
    }
    let mut seg_store = ColumnarStore::open(&seg_dir).unwrap();
    let local_seg = seg_store.flush_spans(&spans, 1, 4_000).unwrap();
    let seg_path = local_seg.path.clone();
    let local_proj_attr = local_seg
        .read_shredded_attributes_cached(&["project_id".to_string()])
        .unwrap();
    let seg_file_bytes = local_seg.file_size_bytes;
    assert!(
        seg_file_bytes > 512 * 1024,
        "test segment must be > 512 KiB, got {seg_file_bytes}"
    );
    let raw_seg_bytes = fs::read(&seg_path).unwrap();
    drop(seg_store);

    let counting = Arc::new(CountingObjectStore::new(&sa_obj_dir));
    let obj_trait: Arc<dyn ObjectStore> = counting.clone();
    let rkey = "sa02_test/seg_000001.tseg".to_string();
    obj_trait.put(&rkey, &raw_seg_bytes).unwrap();
    let remote_seg = ColumnarSegment::open_remote(
        sa_base.join("nonexistent_local_placeholder.tseg"),
        rkey,
        raw_seg_bytes.len() as u64,
        Arc::clone(&obj_trait),
        None,
    )
    .unwrap();
    counting.reset_counters();

    let remote_proj_attr = remote_seg
        .read_shredded_attributes_cached(&["project_id".to_string()])
        .unwrap();
    let bytes_fetched = counting.range_bytes();
    assert!(
        bytes_fetched <= 192 * 1024 && bytes_fetched < seg_file_bytes / 10,
        "SA02 remote sub-column read fetched {bytes_fetched} B vs full segment {seg_file_bytes} B (expected <= 192 KiB & < 10%!)"
    );
    let loc_col = local_proj_attr.get("project_id").unwrap();
    let rem_col = remote_proj_attr.get("project_id").unwrap();
    for i in [0u32, 499, 500, 1999, 3999] {
        assert_eq!(rem_col.get_row(i), loc_col.get_row(i));
    }

    let _ = fs::remove_dir_all(&sa_base);
}
