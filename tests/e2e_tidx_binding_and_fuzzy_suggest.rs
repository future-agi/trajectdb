//! Regression tests:
//! 1. Stateless S3 `open_remote_tidx` rejects a swapped or row-count-mismatched encrypted `.tidx`
//!    sidecar with `DbError::Corruption` before caching, on both `search_text_candidates` and SQL.
//! 2. `FullTextIndex::suggest_terms` fuzzy fallback covers the entire lexicon (tested at 25k and
//!    105k terms) instead of truncating at the first 20,000 lexicon entries.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::TrajectDb;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::storage::fulltext::FullTextIndex;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{
    ManifestFormat, StatelessDurability, StatelessManifestEntry, StatelessS3Config,
    stateless_manifest_key,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra167_{label}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u32, output: &str) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&0x7A16_7001u32.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A16_7002u32.to_le_bytes());
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: format!("s_{idx}"),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + (idx as u64) * 1_000,
        end_ns: 1_750_000_000_000_000_500 + (idx as u64) * 1_000,
        output_text: output.to_string(),
        ..Span::default()
    }
}

#[test]
fn test_stateless_swapped_tixe_tidx_rejected_as_corruption() {
    let tmp = TempDir::new("swapped_tidx");
    let bucket_dir = tmp.0.join("bucket");
    fs::create_dir_all(&bucket_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&bucket_dir).unwrap());
    let kr = Arc::new(KeyRing::new(1, [0x42u8; 32]));

    let writer_cfg = StatelessS3Config {
        prefix: "tra167-swap".into(),
        durability: StatelessDurability::Sync,
        local_cache_dir: tmp.0.join("writer_cache"),
        ..Default::default()
    };
    let writer =
        TrajectDb::open_stateless_s3(Arc::clone(&store), writer_cfg.clone(), Some(Arc::clone(&kr)))
            .unwrap();

    // Flush segment A ("alpha") and segment B ("bravo") as two separate micro-segments.
    writer.ingest_spans(vec![make_span(1, "alpha")]).unwrap();
    writer.ingest_spans(vec![make_span(2, "bravo")]).unwrap();

    let s3 = writer.stateless_s3().unwrap();
    let segs = s3.list_active_segments().unwrap();
    assert_eq!(segs.len(), 2, "expected 2 micro-segments");
    let key_a = segs[0].tidx_object_key.clone().expect("seg A tidx key");
    let key_b = segs[1].tidx_object_key.clone().expect("seg B tidx key");
    let bytes_a = store.get(&key_a).unwrap();
    // Overwrite B's valid encrypted `.tidx` with A's valid encrypted `.tidx` (same KeyRing!).
    store.put(&key_b, &bytes_a).unwrap();

    // Fresh reader (empty cache) must reject the swapped `.tidx` with Corruption!
    let reader_cfg = StatelessS3Config {
        prefix: "tra167-swap".into(),
        durability: StatelessDurability::Sync,
        local_cache_dir: tmp.0.join("reader_cache"),
        ..Default::default()
    };
    let reader =
        TrajectDb::open_stateless_s3(Arc::clone(&store), reader_cfg, Some(Arc::clone(&kr)))
            .unwrap();

    let cand_err = reader
        .stateless_s3()
        .unwrap()
        .search_text_candidates(&["bravo"])
        .expect_err("swapped .tidx must fail with Corruption in search_text_candidates");
    assert!(
        cand_err.to_string().to_ascii_lowercase().contains("mismatch")
            || cand_err.to_string().to_ascii_lowercase().contains("corrupt"),
        "expected Corruption/mismatch error, got: {cand_err}"
    );

    let sql_err = reader
        .query("SELECT count() FROM spans WHERE SEARCH_TEXT('bravo')")
        .expect_err("swapped .tidx must fail with Corruption in SQL SEARCH_TEXT");
    assert!(
        sql_err.to_string().to_ascii_lowercase().contains("mismatch")
            || sql_err.to_string().to_ascii_lowercase().contains("corrupt"),
        "expected Corruption/mismatch error in SQL, got: {sql_err}"
    );
}

#[test]
fn test_stateless_row_count_mismatch_tidx_rejected() {
    let tmp = TempDir::new("rows_tidx");
    let bucket_dir = tmp.0.join("bucket");
    fs::create_dir_all(&bucket_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&bucket_dir).unwrap());
    let kr = Arc::new(KeyRing::new(1, [0x42u8; 32]));

    let writer_cfg = StatelessS3Config {
        prefix: "tra167-rows".into(),
        durability: StatelessDurability::Sync,
        local_cache_dir: tmp.0.join("writer_cache"),
        ..Default::default()
    };
    let writer =
        TrajectDb::open_stateless_s3(Arc::clone(&store), writer_cfg.clone(), Some(Arc::clone(&kr)))
            .unwrap();

    writer.ingest_spans(vec![make_span(1, "alpha")]).unwrap();

    let s3 = writer.stateless_s3().unwrap();
    let seg = s3.list_active_segments().unwrap()[0].clone();
    assert!(seg.tidx_object_key.is_some(), "segment must have a .tidx sidecar");
    let v = s3.ingestor().current_manifest_version().unwrap();

    // Same seg_id, manifest row_count bumped by one: only the row_count check can fire.
    let manifest_key = stateless_manifest_key("tra167-rows", v);
    let mut entry =
        StatelessManifestEntry::from_json_bytes(&store.get(&manifest_key).unwrap()).unwrap();
    let segments = match &mut entry.format {
        ManifestFormat::Full { segments } => segments,
        ManifestFormat::Delta { added_segments, .. } => added_segments,
    };
    let target = segments
        .iter_mut()
        .find(|s| s.segment_id == seg.segment_id)
        .expect("manifest entry must list the ingested segment");
    target.row_count += 1;
    store.put(&manifest_key, &entry.to_json_bytes()).unwrap();

    // Fresh reader (empty cache) must reject the row_count mismatch.
    let reader_cfg = StatelessS3Config {
        prefix: "tra167-rows".into(),
        durability: StatelessDurability::Sync,
        local_cache_dir: tmp.0.join("reader_cache"),
        ..Default::default()
    };
    let reader =
        TrajectDb::open_stateless_s3(Arc::clone(&store), reader_cfg, Some(Arc::clone(&kr)))
            .unwrap();

    let err = reader
        .stateless_s3()
        .unwrap()
        .search_text_candidates(&["alpha"])
        .expect_err("row_count-mismatched .tidx must fail in search_text_candidates");
    let expected = format!(
        "header seg_id={sid} row_count=1 vs manifest seg_id={sid} row_count=2",
        sid = seg.segment_id
    );
    assert!(
        err.to_string().contains(&expected),
        "expected row_count-only mismatch ({expected}), got: {err}"
    );
}

#[test]
fn test_fuzzy_suggest_terms_covers_25k_and_105k_lexicons() {
    for n in [25_000usize, 105_000usize] {
        let mut idx = FullTextIndex::new();
        let tid = TraceId::new_random();
        let terms: Vec<String> = (0..n).map(|i| format!("a{i:06}")).collect();
        let refs: Vec<&str> = terms.iter().map(|s| s.as_str()).collect();
        idx.index_document(tid, SpanId::new_random(), &refs, &[]);
        idx.index_document(tid, SpanId::new_random(), &["timeout"], &[]);

        let hits = idx.suggest_terms("timeot", 10);
        assert!(
            hits.iter().any(|(t, _)| t == "timeout"),
            "suggest_terms('timeot', 10) missed 'timeout' in {n}-term lexicon: {hits:?}"
        );
    }
}
