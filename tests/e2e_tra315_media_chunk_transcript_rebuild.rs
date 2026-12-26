//! Regression tests for TRA-315:
//! Media-track chunk transcripts and explicit embeddings must survive VACUUM, unrelated
//! DELETE USER, unrelated PURGE TRACE, row-removing DELETE FROM spans, explicit
//! `rebuild_secondary_indexes()`, and reopens, while still being erased on matching
//! PURGE TRACE / DELETE USER.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::multimodal::MediaTrack;
use trajectdb::storage::fulltext::FullTextIndex;

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra315_{label}_{}",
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

fn setup_track_with_chunk(dir: &PathBuf) -> (TrajectDb, TraceId) {
    let db = TrajectDb::open(DbConfig::new(dir)).unwrap();
    let tid = TraceId::new_random();
    db.create_media_track(MediaTrack {
        track_id: "call-1".into(),
        trace_id: tid,
        session_id: "sess-1".into(),
        user_id: "u1".into(),
        track_name: "user_audio".into(),
        modality: "AUDIO".into(),
        codec: "pcm16".into(),
        sample_rate_hz: Some(16_000),
        channels: Some(1),
        width: None,
        height: None,
        fps: None,
        start_ns: 1_750_000_000_000_000_000,
        total_duration_ms: 0,
        raw_bytes_total: 0,
        stored_bytes_total: 0,
        dedup_chunks: 0,
        silence_chunks: 0,
        delta_chunks: 0,
        chunks: Vec::new(),
        last_keyframe_hash: None,
        last_keyframe_dhash: None,
        attributes: BTreeMap::new(),
    })
    .unwrap();
    db.append_media_chunk(
        "call-1",
        0,
        1000,
        &[0u8; 64],
        Some("I want to cancel my subscription"),
        None,
    )
    .unwrap();
    (db, tid)
}

#[test]
fn test_tra315_media_chunk_transcripts_and_embeddings_survive_rebuilds_and_reopen() {
    // 1-3 + 5-6: VACUUM, bm25_rank with unrelated span, explicit embedding, and reopen.
    {
        let tmp = TempDir::new("vacuum_and_emb");
        let (db, tid) = setup_track_with_chunk(&tmp.0);

        // Positive control
        let hits0 = db.search_hybrid("cancel subscription", 10).unwrap();
        assert!(
            hits0.iter().any(|h| h.trace_id == tid),
            "control: search_hybrid must find chunk before VACUUM"
        );

        // Add unrelated span + explicit-embedding second chunk
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "unrelated".into(),
            kind: SpanKind::Llm,
            start_ns: 1_750_000_000_000_000_100,
            end_ns: 1_750_000_000_000_000_200,
            output_text: "completely different telemetry text".into(),
            ..Span::default()
        };
        db.ingest_span(sp).unwrap();

        let dim = DbConfig::new(&tmp.0).vector_dim;
        let mut custom_emb = vec![0.0f32; dim];
        custom_emb[0] = 0.8;
        custom_emb[1] = 0.6;
        db.append_media_chunk("call-1", 1000, 2000, &[1u8; 64], None, Some(&custom_emb))
            .unwrap();

        db.query("VACUUM").unwrap();
        let hits_vac = db.search_hybrid("cancel subscription", 10).unwrap();
        let hit = hits_vac
            .iter()
            .find(|h| h.trace_id == tid)
            .expect("after VACUUM, chunk transcript must still be found");
        assert!(
            hit.bm25_rank.is_some(),
            "after VACUUM, chunk hit must have bm25_rank set"
        );
        let vec_vac = db.search_vector_raw(&custom_emb, 5).unwrap();
        assert_eq!(
            vec_vac.first().map(|h| h.trace_id),
            Some(tid),
            "after VACUUM, explicit chunk embedding must remain top vector hit"
        );
        drop(db);

        // Reopen and verify both BM25 + explicit embedding survive!
        let db2 = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let hits_re = db2.search_hybrid("cancel subscription", 10).unwrap();
        let hit_re = hits_re
            .iter()
            .find(|h| h.trace_id == tid)
            .expect("after reopen, chunk transcript must still be found");
        assert!(
            hit_re.bm25_rank.is_some(),
            "after reopen, chunk hit must have bm25_rank set"
        );
        let vec_re = db2.search_vector_raw(&custom_emb, 5).unwrap();
        assert_eq!(
            vec_re.first().map(|h| h.trace_id),
            Some(tid),
            "after reopen, explicit chunk embedding must remain top vector hit"
        );
    }

    // 4: Unrelated DELETE USER, unrelated PURGE TRACE, DELETE FROM spans, rebuild_secondary_indexes
    for op in ["delete_user", "purge_trace", "delete_spans", "rebuild"] {
        let tmp = TempDir::new(op);
        let (db, tid) = setup_track_with_chunk(&tmp.0);
        match op {
            "delete_user" => {
                db.query("DELETE USER 'u2'").unwrap();
            }
            "purge_trace" => {
                let other = TraceId::new_random().to_hex();
                db.query(&format!("PURGE TRACE '{other}'")).unwrap();
            }
            "delete_spans" => {
                let sid = SpanId::new_random();
                let sp = Span {
                    trace_id: TraceId::new_random(),
                    span_id: sid,
                    name: "ephemeral".into(),
                    kind: SpanKind::Llm,
                    start_ns: 1_750_000_000_000_000_100,
                    end_ns: 1_750_000_000_000_000_200,
                    output_text: "bye".into(),
                    ..Span::default()
                };
                db.ingest_span(sp).unwrap();
                let res = db
                    .query(&format!(
                        "DELETE FROM spans WHERE span_id = '{}'",
                        sid.to_hex()
                    ))
                    .unwrap();
                // The rebuild under test only runs when the DELETE removed a row.
                assert_eq!(
                    res.rows.first().and_then(|r| r.get(1)).and_then(|v| v.as_i64()),
                    Some(1),
                    "[delete_spans] DELETE FROM spans must remove exactly the one ingested span"
                );
            }
            "rebuild" => {
                db.rebuild_secondary_indexes().unwrap();
            }
            _ => unreachable!(),
        }
        let hits = db.search_hybrid("cancel subscription", 10).unwrap();
        assert!(
            hits.iter().any(|h| h.trace_id == tid),
            "[{op}] live search_hybrid lost chunk transcript"
        );
        db.flush().unwrap();
        drop(db);

        let db2 = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let hits2 = db2.search_hybrid("cancel subscription", 10).unwrap();
        assert!(
            hits2.iter().any(|h| h.trace_id == tid),
            "[{op}] reopened search_hybrid lost chunk transcript"
        );
    }

    // 8: Media-only data dir (no span segments) whose index files are missing on open.
    {
        let tmp = TempDir::new("missing_index_files");
        let (db, tid) = setup_track_with_chunk(&tmp.0);
        let dim = DbConfig::new(&tmp.0).vector_dim;
        let mut emb = vec![0.0f32; dim];
        emb[2] = 0.6;
        emb[3] = 0.8;
        db.append_media_chunk("call-1", 1000, 2000, &[2u8; 64], None, Some(&emb))
            .unwrap();
        // The full flush persists the Eval LSM and checkpoints the WAL, so on reopen the
        // chunks exist only in storage, not in WAL records that replay would re-index.
        db.flush().unwrap();
        drop(db);
        let idx_dir = tmp.0.join("indexes");
        for f in ["fulltext.tidx", "vectors.thnsw"] {
            let _ = fs::remove_file(idx_dir.join(f));
            assert!(!idx_dir.join(f).exists(), "{f} must be gone before reopen");
        }

        let db2 = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let hits = db2.search_hybrid("cancel subscription", 10).unwrap();
        assert!(
            hits.iter().any(|h| h.trace_id == tid),
            "[missing_index_files] chunk transcript must be re-indexed on open"
        );
        assert_eq!(
            db2.search_vector_raw(&emb, 5).unwrap().first().map(|h| h.trace_id),
            Some(tid),
            "[missing_index_files] explicit chunk embedding must be re-indexed on open"
        );
        // The rebuilt indexes must be saved, so a second reopen loads them from disk.
        db2.flush().unwrap();
        drop(db2);
        let db3 = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let hits3 = db3.search_hybrid("cancel subscription", 10).unwrap();
        assert!(
            hits3.iter().any(|h| h.trace_id == tid),
            "[missing_index_files] chunk transcript must survive a second reopen"
        );
        assert_eq!(
            db3.search_vector_raw(&emb, 5).unwrap().first().map(|h| h.trace_id),
            Some(tid),
            "[missing_index_files] explicit chunk embedding must survive a second reopen"
        );
    }

    // 7: Erasure controls (matching PURGE TRACE and DELETE USER must erase!)
    for op in ["purge_match", "delete_user_match"] {
        let tmp = TempDir::new(op);
        let (db, tid) = setup_track_with_chunk(&tmp.0);
        if op == "purge_match" {
            db.query(&format!("PURGE TRACE '{}'", tid.to_hex()))
                .unwrap();
        } else {
            db.query("DELETE USER 'u1'").unwrap();
        }
        let hits = db.search_hybrid("cancel subscription", 10).unwrap();
        assert!(
            !hits.iter().any(|h| h.trace_id == tid),
            "[{op}] erased track must not remain in live search_hybrid"
        );
        let q_sketch =
            trajectdb::storage::vector::embed_text_sketch("I want to cancel my subscription", 128);
        assert!(
            db.search_vector_raw(&q_sketch, 10)
                .unwrap()
                .iter()
                .all(|h| h.trace_id != tid),
            "[{op}] erased track must be removed from raw HNSW"
        );
        db.flush().unwrap();
        drop(db);

        let db2 = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let hits2 = db2.search_hybrid("cancel subscription", 10).unwrap();
        assert!(
            !hits2.iter().any(|h| h.trace_id == tid),
            "[{op}] erased track must not resurrect after reopen"
        );
        assert!(
            db2.search_vector_raw(&q_sketch, 10)
                .unwrap()
                .iter()
                .all(|h| h.trace_id != tid),
            "[{op}] erased track must remain absent from raw HNSW after reopen"
        );
    }
}

/// Document count and the chunk's BM25 score for `query` in the `fulltext.tidx` saved under
/// `idx_dir`. Reading the saved file avoids the engine's exact-scan fallback, which would hide a
/// doubled term frequency in the in-memory index.
fn saved_chunk_bm25(idx_dir: &Path, query: &str, tid: TraceId) -> (usize, f64) {
    let ft = FullTextIndex::load(idx_dir.join("fulltext.tidx")).unwrap();
    let score = ft
        .search(query, 10)
        .iter()
        .find(|h| h.doc_ref.trace_id == tid)
        .map(|h| h.score)
        .expect("saved fulltext.tidx must hold the chunk document");
    (ft.doc_count(), score)
}

/// Indexing a stored chunk is idempotent. When only `vectors.thnsw` is missing on a data dir with
/// no span segments, open loads `fulltext.tidx` (which already holds the chunk document) and then
/// re-indexes every stored chunk into it. Appending the transcript to the existing document again
/// would double its term frequencies and change its BM25 score in the re-saved file.
#[test]
fn test_tra315_reindexing_a_saved_chunk_on_open_does_not_double_count_it() {
    let tmp = TempDir::new("idempotent_reindex");
    let idx_dir = tmp.0.join("indexes");
    let (db, tid) = setup_track_with_chunk(&tmp.0);
    db.flush().unwrap();
    drop(db);
    let (docs_before, score_before) = saved_chunk_bm25(&idx_dir, "cancel subscription", tid);
    assert!(score_before > 0.0, "control: chunk must score above zero");

    fs::remove_file(idx_dir.join("vectors.thnsw")).unwrap();
    let db2 = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    assert!(
        db2.search_hybrid("cancel subscription", 10)
            .unwrap()
            .iter()
            .any(|h| h.trace_id == tid),
        "chunk transcript must stay searchable after the re-index"
    );
    db2.flush().unwrap();
    drop(db2);
    // Both index files are written together, so a re-created vector file shows that the
    // re-indexed fulltext.tidx was saved again.
    assert!(
        idx_dir.join("vectors.thnsw").exists(),
        "the open-time chunk re-index must save both index files"
    );

    let (docs_after, score_after) = saved_chunk_bm25(&idx_dir, "cancel subscription", tid);
    assert_eq!(docs_after, docs_before, "re-index must not add documents");
    assert!(
        (score_after - score_before).abs() < 1e-9,
        "re-indexing must not change the chunk's BM25 score: {score_before} -> {score_after}"
    );
}
