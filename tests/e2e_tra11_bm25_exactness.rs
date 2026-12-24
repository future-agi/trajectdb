//! TRA-11 Exact Full-Corpus BM25 & MATCHES Regression Suite (R3–R7 + Hydration Error Propagation).
//!
//! Uses only APIs that predate the fix so the exact same test file compiles
//! and FAILS on the pre-fix baseline (missing >2 KiB terms, 50k MATCHES cap, media/hydration gaps)
//! and PASSES cleanly after the TRA-11 fix.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{Hash256, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind};
use trajectdb::multimodal::{
    ComputerAction, ComputerActionType, MediaAsset, MediaModality, VoiceSpeaker, VoiceTurn,
};
use trajectdb::storage::fulltext::tokenize;
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "tdb_tra11_{tag}_{}_{}",
            std::process::id(),
            nanos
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

fn make_span(tid: TraceId, sid: SpanId, name: &str, start_ns: u64) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns,
        end_ns: start_ns + 100,
        ..Span::default()
    }
}

/// R3: Small single-span store with DEFAULT config (`async_secondary_indexing = true`!),
/// where `doc_count == corpus_rows == 1` so ONLY the `fulltext_complete` flag can route to exact
/// scanning! Tests >2 KiB `output_text`, >2 KiB `tool_result`, non-last `input_messages`,
/// `search_fulltext`, and `HYBRID SEARCH` both before/after flush and after reopen.
#[test]
fn test_tra11_r3_small_store_default_async_reopen_and_siblings() {
    let tmp = TempDir::new("r3_small");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;

    let z_tid = TraceId::new_random();
    let z_sid = SpanId::new_random();
    {
        // Strictly default DbConfig (async_secondary_indexing = true!).
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let mut sp = make_span(z_tid, z_sid, "zebra_small", base_ns);
        sp.output_text = format!("{}zebracorn", "lorem ".repeat(500));
        sp.tool_result = format!("{}tooltailzebra", "ipsum ".repeat(500));
        sp.input_messages = vec![
            ChatMessage::new("user", "earlier hiddenmsgzebra context"),
            ChatMessage::new("assistant", "final turn without keyword"),
        ];
        db.ingest_span(sp).unwrap();

        let check_all = |db: &TrajectDb, stage: &str| {
            // Positive control via LIKE oracle.
            let like_res = db
                .query("SELECT count() FROM spans WHERE output_text LIKE '%zebracorn%'")
                .unwrap();
            assert_eq!(
                like_res.rows,
                vec![vec![JsonValue::Int(1)]],
                "R3 {stage}: LIKE control failed"
            );

            for term in ["zebracorn", "tooltailzebra", "hiddenmsgzebra"] {
                let bm = db
                    .query(&format!(
                        "SELECT span_id, BM25_SCORE('{term}') AS s FROM spans ORDER BY s DESC LIMIT 10"
                    ))
                    .unwrap();
                assert_eq!(
                    bm.rows.len(),
                    1,
                    "R3 {stage}: BM25_SCORE('{term}') returned {} rows (expected 1)",
                    bm.rows.len()
                );
                assert_eq!(bm.rows[0][0].as_str(), Some(z_sid.to_hex().as_str()));
                assert!(bm.rows[0][1].as_f64().unwrap_or(0.0) > 0.0);

                let mt = db
                    .query(&format!(
                        "SELECT count() FROM spans WHERE MATCHES '{term}'"
                    ))
                    .unwrap();
                assert_eq!(
                    mt.rows,
                    vec![vec![JsonValue::Int(1)]],
                    "R3 {stage}: MATCHES '{term}' count mismatch"
                );

                // Sibling APIs: search_fulltext & HYBRID SEARCH
                let ft_hits = db.search_fulltext(term, 10).unwrap();
                assert_eq!(
                    ft_hits.len(),
                    1,
                    "R3 {stage}: search_fulltext('{term}') missed span"
                );
                assert_eq!(ft_hits[0].doc_ref.span_id, z_sid);

                let hyb = db
                    .query(&format!("HYBRID SEARCH '{term}' LIMIT 10"))
                    .unwrap();
                assert!(
                    hyb.rows
                        .iter()
                        .any(|r| r[1].as_str() == Some(z_sid.to_hex().as_str())),
                    "R3 {stage}: HYBRID SEARCH '{term}' missed span"
                );
            }
        };

        check_all(&db, "unflushed");
        db.flush().unwrap();
        check_all(&db, "flushed");
    }

    // Reopen and repeat!
    let db2 = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    for term in ["zebracorn", "tooltailzebra", "hiddenmsgzebra"] {
        let bm = db2
            .query(&format!(
                "SELECT span_id, BM25_SCORE('{term}') AS s FROM spans ORDER BY s DESC LIMIT 10"
            ))
            .unwrap();
        assert_eq!(
            bm.rows.len(),
            1,
            "R3 reopened: BM25_SCORE('{term}') returned {} rows",
            bm.rows.len()
        );
        assert_eq!(bm.rows[0][0].as_str(), Some(z_sid.to_hex().as_str()));

        let mt = db2
            .query(&format!(
                "SELECT count() FROM spans WHERE MATCHES '{term}'"
            ))
            .unwrap();
        assert_eq!(
            mt.rows,
            vec![vec![JsonValue::Int(1)]],
            "R3 reopened: MATCHES '{term}' mismatch"
        );
    }
}

/// R4 & R5:
/// - R4: Complete index (<250k single-message spans, all <2 KiB, default async indexing ON) with
///   60,000 hits for `"completehitword"`: `WHERE MATCHES` MUST return all 60,000 (not capped at 50k!).
/// - R5: On the exact same store, run filtered `WHERE start_ns < <median> ORDER BY BM25_SCORE(...)
///   DESC LIMIT 10` BEFORE adding any 3 KiB span (complete index) AND AFTER adding one 3 KiB span
///   (incomplete index fallback). Both runs MUST match whole-corpus brute-force Okapi BM25 (`N`,
///   `avgdl`, `df` from the whole corpus, NOT filtered subset stats)!
#[test]
fn test_tra11_r4_r5_complete_60k_matches_and_filtered_whole_corpus_bm25() {
    let tmp = TempDir::new("r4_r5");
    let mut cfg = DbConfig::new(tmp.0.join("db"));
    cfg.auto_sketch_embeddings = false;
    // Keep default `async_secondary_indexing = true`!
    let db = TrajectDb::open(cfg).unwrap();

    const N_BASE: usize = 60_020;
    const N_HITS: usize = 60_000;
    let base_ns = 1_700_000_000_000_000_000u64;
    let median_ns = base_ns + (N_BASE as u64) / 2;

    // Track exact doc lengths & term frequencies for `"r5focus"` and `"completehitword"`.
    let mut doc_meta: Vec<(TraceId, SpanId, String, u64, u32, u32)> =
        Vec::with_capacity(N_BASE + 1);
    let mut total_tokens: u64 = 0;

    let mut batch: Vec<Span> = Vec::with_capacity(5_000);
    for i in 0..N_BASE {
        let mut tb = [0u8; 16];
        tb[0..8].copy_from_slice(&((i / 4) as u64 + 1).to_be_bytes());
        tb[8..16].copy_from_slice(&0x1145_0001u64.to_be_bytes());
        let mut sb = [0u8; 8];
        sb.copy_from_slice(&((i as u64) + 1).to_be_bytes());
        let tid = TraceId(tb);
        let sid = SpanId(sb);
        let start_ns = base_ns + (i as u64);

        let mut sp = make_span(tid, sid, "s", start_ns);
        let mut parts: Vec<&str> = Vec::new();
        if i < N_HITS {
            parts.push("completehitword");
        }
        let mut r5_tf = 0u32;
        // Put r5focus across BOTH halves (below and above median_ns) with varied lengths & tfs
        // so filtered-subset N/avgdl/df differs sharply from whole-corpus N/avgdl/df!
        if i % 100 == 0 {
            let tf = ((i / 100) % 4) + 1;
            parts.extend(std::iter::repeat_n("r5focus", tf));
            r5_tf = tf as u32;
            // Extra filler tokens for varied doc length.
            parts.extend(std::iter::repeat_n("padtok", i % 7));
        } else if i >= N_BASE / 2 {
            // Make the upper half significantly longer so whole-corpus avgdl != lower-half avgdl!
            parts.extend(std::iter::repeat_n("upperhalfpad", 12));
        }
        sp.output_text = parts.join(" ");

        let dl = (tokenize(&sp.name).len() + tokenize(&sp.output_text).len()).max(1) as u32;
        total_tokens += dl as u64;
        doc_meta.push((tid, sid, sid.to_hex(), start_ns, dl, r5_tf));

        batch.push(sp);
        if batch.len() >= 5_000 {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
    }
    db.flush().unwrap();

    // R4: Complete index with 60,000 matches MUST NOT cap at 50,000!
    let like_cnt = db
        .query("SELECT count() FROM spans WHERE output_text LIKE '%completehitword%'")
        .unwrap();
    assert_eq!(like_cnt.rows, vec![vec![JsonValue::Int(N_HITS as i64)]]);
    let matches_cnt = db
        .query("SELECT count() FROM spans WHERE MATCHES 'completehitword'")
        .unwrap();
    assert_eq!(
        matches_cnt.rows,
        vec![vec![JsonValue::Int(N_HITS as i64)]],
        "R4: complete-index WHERE MATCHES must match LIKE count (60,000), not cap at 50,000"
    );

    let verify_r5 = |label: &str,
                     meta: &[(TraceId, SpanId, String, u64, u32, u32)],
                     tot_toks: u64| {
        let n_f = meta.len() as f64;
        let avgdl = (tot_toks as f64 / n_f).max(1.0);
        let df_all = meta.iter().filter(|m| m.5 > 0).count() as f64;
        let idf = (((n_f - df_all + 0.5) / (df_all + 0.5)) + 1.0)
            .max(1e-12)
            .ln()
            .max(0.0);
        let k1 = 1.2f64;
        let b = 0.75f64;

        let mut expected: Vec<(TraceId, SpanId, String, f64)> = meta
            .iter()
            .filter(|m| m.3 < median_ns && m.5 > 0)
            .map(|m| {
                let dl = m.4 as f64;
                let tf = m.5 as f64;
                let score = idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * dl / avgdl));
                (m.0, m.1, m.2.clone(), score)
            })
            .collect();
        expected.sort_by(|a, b| {
            b.3.total_cmp(&a.3)
                .then_with(|| a.0.0.cmp(&b.0.0))
                .then_with(|| a.1.0.cmp(&b.1.0))
        });

        let sql = format!(
            "SELECT span_id, BM25_SCORE('r5focus') AS s FROM spans \
             WHERE start_ns < {median_ns} ORDER BY s DESC LIMIT 10"
        );
        let res = db.query(&sql).unwrap();
        assert_eq!(res.rows.len(), 10, "R5 {label}: expected 10 rows");
        for (idx, (row, exp)) in res.rows.iter().zip(expected.iter().take(10)).enumerate() {
            let got_id = row[0].as_str().unwrap();
            let got_score = row[1].as_f64().unwrap();
            assert_eq!(
                got_id, exp.2,
                "R5 {label}: rank {idx} span_id mismatch (got {got_id}, exp {})",
                exp.2
            );
            assert!(
                (got_score - exp.3).abs() < 1e-9,
                "R5 {label}: rank {idx} score mismatch (got {got_score}, exp {} — whole-corpus N={n_f}, avgdl={avgdl}, df={df_all})",
                exp.3
            );
        }
    };

    // R5 Run 1: Complete index (before adding any >2 KiB span).
    verify_r5("before_3kib_complete_index", &doc_meta, total_tokens);

    // Add ONE 3 KiB span (forces `fulltext_complete = false`!) with start_ns >= median_ns.
    let big_tid = TraceId::new_random();
    let big_sid = SpanId::new_random();
    let mut big_sp = make_span(big_tid, big_sid, "bigspan", base_ns + (N_BASE as u64) + 10);
    big_sp.output_text = format!("{}r5focus", "lorem ".repeat(500));
    let big_dl = (tokenize(&big_sp.name).len() + tokenize(&big_sp.output_text).len()).max(1) as u32;
    total_tokens += big_dl as u64;
    doc_meta.push((
        big_tid,
        big_sid,
        big_sid.to_hex(),
        big_sp.start_ns,
        big_dl,
        1,
    ));
    db.ingest_span(big_sp).unwrap();
    db.flush().unwrap();

    // R5 Run 2: Incomplete index fallback MUST STILL match exact whole-corpus Okapi BM25!
    verify_r5("after_3kib_incomplete_fallback", &doc_meta, total_tokens);
}

/// R6 & R7:
/// - R6: `SELECT span_id, BM25_SCORE(output_text, 'timeout retry') AS s ... ORDER BY s DESC LIMIT 2`
///   MUST sort and display using the exact same score (`s[0] >= s[1]`).
/// - R7: Linked `MediaAsset` (`ocrzebra`), `ComputerAction` (`clickzebra`), and `VoiceTurn`
///   (`voicezebra`) linked to span X MUST be returned by `BM25_SCORE(...) LIMIT 10` when unflushed,
///   flushed (complete), flushed (incomplete fallback after 3 KiB span), and after reopen!
#[test]
fn test_tra11_r6_two_arg_bm25_sort_and_r7_linked_media_voice_actions() {
    let tmp = TempDir::new("r6_r7");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;

    // --- R6: 2-arg BM25_SCORE(output_text, 'commonword rarezebra') and CAST(output_text AS String) ---
    // Construct a corpus where Okapi BM25 and the heuristic scorer DISAGREE on rank order:
    // 20 background spans contain 'commonword' (making its Okapi IDF tiny), while 'rarezebra'
    // appears ONLY in sp_a (high Okapi IDF). sp_b repeats 'commonword' 5 times (so heuristic
    // without real IDF ranks sp_b > sp_a, whereas Okapi BM25 ranks sp_a > sp_b!).
    {
        let r6_dir = tmp.0.join("r6_db");
        let db = TrajectDb::open(DbConfig::new(&r6_dir)).unwrap();
        let tid = TraceId::new_random();
        let sid_a = SpanId::new_random();
        let sid_b = SpanId::new_random();
        let mut batch = Vec::with_capacity(22);
        let mut sp_a = make_span(tid, sid_a, "span_a", base_ns);
        sp_a.output_text = "rarezebra".to_string();
        batch.push(sp_a);
        let mut sp_b = make_span(tid, sid_b, "span_b", base_ns + 1);
        sp_b.output_text = "commonword commonword commonword commonword commonword".to_string();
        batch.push(sp_b);
        for i in 0..20u64 {
            let mut bg = make_span(tid, SpanId::new_random(), "bg", base_ns + 2 + i);
            bg.output_text = "commonword filler".to_string();
            batch.push(bg);
        }
        db.ingest_spans(batch).unwrap();

        let check_r6 = |stage: &str| {
            for expr in [
                "BM25_SCORE(output_text, 'commonword rarezebra')",
                "BM25_SCORE(CAST(output_text AS String), 'commonword rarezebra')",
            ] {
                let res = db
                    .query(&format!(
                        "SELECT span_id, {expr} AS s FROM spans ORDER BY s DESC LIMIT 2"
                    ))
                    .unwrap();
                assert_eq!(res.rows.len(), 2, "R6 {stage} ({expr}): expected 2 rows");
                let id0 = res.rows[0][0].as_str().unwrap();
                let s0 = res.rows[0][1].as_f64().unwrap();
                let s1 = res.rows[1][1].as_f64().unwrap();
                assert_eq!(
                    id0,
                    sid_a.to_hex(),
                    "R6 {stage} ({expr}): Okapi BM25 must rank rare-term span_a above repeated-common span_b (s0={s0}, s1={s1})"
                );
                assert!(
                    s0 > s1 && s1 > 0.0,
                    "R6 {stage} ({expr}): displayed scores must be strictly descending (s0={s0}, s1={s1})"
                );

                // Non-CBO path (no LIMIT, same full corpus) must return the exact same Okapi score for span_a!
                let non_cbo = db
                    .query(&format!("SELECT span_id, {expr} AS s FROM spans"))
                    .unwrap();
                let s_non_cbo = non_cbo
                    .rows
                    .iter()
                    .find(|r| r[0].as_str() == Some(sid_a.to_hex().as_str()))
                    .map(|r| r[1].as_f64().unwrap())
                    .expect("R6: span_a missing from non-CBO query");
                assert!(
                    (s_non_cbo - s0).abs() < 1e-9,
                    "R6 {stage} ({expr}): CBO score {s0} != non-CBO score {s_non_cbo}"
                );
            }
        };
        check_r6("unflushed");
        db.flush().unwrap();
        check_r6("flushed");
    }

    // --- R7: Linked MediaAsset / ComputerAction / VoiceTurn searchable text ---
    let x_tid = TraceId::new_random();
    let x_sid = SpanId::new_random();
    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let mut sp_x = make_span(x_tid, x_sid, "linked_host", base_ns);
        sp_x.output_text = "plain span body".to_string();
        db.ingest_span(sp_x).unwrap();

        db.put_media_blob(
            b"fake-png-bytes",
            MediaAsset {
                asset_id: "asset_r7".into(),
                trace_id: x_tid,
                span_id: Some(x_sid),
                user_id: "u1".into(),
                step_index: 1,
                timestamp_ns: base_ns + 10,
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(640),
                height: Some(480),
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "png".into(),
                transcript: "ocrzebra".into(),
                caption: "screenshot caption".into(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
                rls_stamp: None,
            },
        )
        .unwrap();

        db.put_computer_action(ComputerAction {
            action_id: "act_r7".into(),
            trace_id: x_tid,
            span_id: Some(x_sid),
            user_id: "u1".into(),
            step_index: 2,
            timestamp_ns: base_ns + 20,
            action_type: ComputerActionType::Click,
            x: Some(10),
            y: Some(20),
            end_x: None,
            end_y: None,
            button: "left".into(),
            text_input: "clickzebra".into(),
            key_combo: String::new(),
            scroll_dx: 0,
            scroll_dy: 0,
            target_selector: "#btn".into(),
            app_name: "Browser".into(),
            window_title: "Page".into(),
            url: "https://example.test".into(),
            viewport_w: Some(1280),
            viewport_h: Some(720),
            before_media_id: None,
            after_media_id: None,
            audio_media_id: None,
            latency_ms: 0.0,
            succeeded: true,
            attributes: BTreeMap::new(),
            rls_stamp: None,
        })
        .unwrap();

        db.put_voice_turn(VoiceTurn {
            turn_id: "vt_r7".into(),
            session_id: "sess_r7".into(),
            trace_id: x_tid,
            span_id: Some(x_sid),
            user_id: "u1".into(),
            turn_index: 1,
            speaker: VoiceSpeaker::User,
            speech_start_ns: base_ns + 30,
            speech_end_ns: base_ns + 40,
            spoken_text: "voicezebra".into(),
            ..VoiceTurn::default()
        })
        .unwrap();

        let check_r7 = |db: &TrajectDb, stage: &str| {
            for kw in ["ocrzebra", "clickzebra", "voicezebra"] {
                let res = db
                    .query(&format!(
                        "SELECT span_id, BM25_SCORE('{kw}') AS s FROM spans ORDER BY s DESC LIMIT 10"
                    ))
                    .unwrap();
                assert_eq!(
                    res.rows.len(),
                    1,
                    "R7 {stage}: BM25_SCORE('{kw}') returned {} rows (expected 1)",
                    res.rows.len()
                );
                assert_eq!(res.rows[0][0].as_str(), Some(x_sid.to_hex().as_str()));
                assert!(res.rows[0][1].as_f64().unwrap_or(0.0) > 0.0);

                let mt = db
                    .query(&format!("SELECT count() FROM spans WHERE MATCHES '{kw}'"))
                    .unwrap();
                assert_eq!(
                    mt.rows,
                    vec![vec![JsonValue::Int(1)]],
                    "R7 {stage}: MATCHES '{kw}' missed linked span"
                );
            }
        };

        // 1. Unflushed (mem_rows > 0 -> exact_bm25_full_corpus_topk!)
        check_r7(&db, "unflushed");
        // 2. Flushed (complete index)
        db.flush().unwrap();
        check_r7(&db, "flushed_complete");
        // 3. Flushed after adding a 3 KiB unrelated span (incomplete fallback!)
        let mut big = make_span(TraceId::new_random(), SpanId::new_random(), "big", base_ns + 50);
        big.output_text = "padding ".repeat(500);
        db.ingest_span(big).unwrap();
        db.flush().unwrap();
        check_r7(&db, "flushed_incomplete_fallback");
    }

    // 4. Reopened!
    let db2 = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    for kw in ["ocrzebra", "clickzebra", "voicezebra"] {
        let res = db2
            .query(&format!(
                "SELECT span_id, BM25_SCORE('{kw}') AS s FROM spans ORDER BY s DESC LIMIT 10"
            ))
            .unwrap();
        assert_eq!(
            res.rows.len(),
            1,
            "R7 reopened: BM25_SCORE('{kw}') returned {} rows",
            res.rows.len()
        );
        assert_eq!(res.rows[0][0].as_str(), Some(x_sid.to_hex().as_str()));
    }
}

/// New Problem 3: Hydration errors in exact BM25 / MATCHES scans MUST propagate as `Err`
/// instead of being silently discarded with `let _ = hydrate_span_with_handle(...)`!
#[test]
fn test_tra11_hydration_error_propagates_fail_closed() {
    let tmp = TempDir::new("hydr_err");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;

    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let mut sp = make_span(TraceId::new_random(), SpanId::new_random(), "blob_span", base_ns);
        // >4 KiB triggers external Merkle blob interning (`output_blob_ref`).
        sp.output_text = format!("{}hidetarget", "alpha ".repeat(1500));
        db.ingest_span(sp).unwrap();
        db.flush().unwrap();
    }

    // Corrupt/remove the Merkle chunk store files so hydration fails on reopen!
    let chunks_dir = db_dir.join("chunks");
    assert!(
        chunks_dir.exists(),
        "expected chunks dir at {}",
        chunks_dir.display()
    );
    let mut removed_any = false;
    for entry in fs::read_dir(&chunks_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            fs::remove_file(&p).unwrap();
            removed_any = true;
        }
    }
    assert!(removed_any, "expected at least one chunk file to remove");

    let db2 = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    let bm_err = db2
        .query("SELECT span_id, BM25_SCORE('hidetarget') AS s FROM spans ORDER BY s DESC LIMIT 5")
        .expect_err("BM25 exact fallback MUST propagate missing Merkle blob error");
    let bm_msg = bm_err.to_string().to_ascii_lowercase();
    assert!(
        bm_msg.contains("not found") || bm_msg.contains("merkle") || bm_msg.contains("blob") || bm_msg.contains("corrupt"),
        "unexpected BM25 hydration error message: {bm_err}"
    );

    let mt_err = db2
        .query("SELECT span_id FROM spans WHERE MATCHES 'hidetarget'")
        .expect_err("MATCHES exact fallback MUST propagate missing Merkle blob error");
    let mt_msg = mt_err.to_string().to_ascii_lowercase();
    assert!(
        mt_msg.contains("not found") || mt_msg.contains("merkle") || mt_msg.contains("blob") || mt_msg.contains("corrupt"),
        "unexpected MATCHES hydration error message: {mt_err}"
    );
}

/// P1: Media stored BEFORE the host span (or racing ahead of async indexing) MUST NOT
/// fool the completeness gate or drop the host span's body text.
/// P2: Span-less multimodal docs (media with `span_id: None`, track chunk transcripts) MUST
/// remain searchable in `search_fulltext`, `search_hybrid`, and SQL `HYBRID SEARCH` both when
/// the in-memory index is complete and when it falls back to exact evaluation.
/// P3: Internal `__trajectdb_rls_scope` attribute MUST NOT be tokenized or matched: a span that
/// carries it scores the same as an identical span without it, both with the complete index and
/// after a >2 KiB span forces the exact fallback path.
#[test]
fn test_tra11_media_before_span_orphan_docs_and_rls_scope_consistency() {
    let tmp = TempDir::new("tra11_p1_p2_p3");
    let base_ns = 1_700_000_000_000_000_000u64;

    // --- P1: put_media_blob(span S, 'mediaword') BEFORE ingest_span(S, 'hostbodyword') ---
    {
        let db = TrajectDb::open(DbConfig::new(tmp.0.join("p1"))).unwrap();
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        db.put_media_blob(
            b"png-bytes",
            MediaAsset {
                asset_id: "asset_p1".into(),
                trace_id: tid,
                span_id: Some(sid),
                user_id: "u1".into(),
                step_index: 1,
                timestamp_ns: base_ns,
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(100),
                height: Some(100),
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "png".into(),
                transcript: "mediaword".into(),
                caption: String::new(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
                rls_stamp: None,
            },
        )
        .unwrap();

        let mut sp = make_span(tid, sid, "host_p1", base_ns + 1);
        sp.output_text = "hostbodyword".to_string();
        db.ingest_span(sp).unwrap();
        db.flush().unwrap();

        for term in ["hostbodyword", "mediaword"] {
            let mt = db
                .query(&format!("SELECT count() FROM spans WHERE MATCHES '{term}'"))
                .unwrap();
            assert_eq!(
                mt.rows,
                vec![vec![JsonValue::Int(1)]],
                "P1: MATCHES '{term}' must return 1"
            );
            let bm = db
                .query(&format!(
                    "SELECT span_id, BM25_SCORE('{term}') AS s FROM spans ORDER BY s DESC LIMIT 10"
                ))
                .unwrap();
            assert_eq!(bm.rows.len(), 1, "P1: BM25_SCORE('{term}') must return 1");
            assert_eq!(bm.rows[0][0].as_str(), Some(sid.to_hex().as_str()));
            let ft = db.search_fulltext(term, 10).unwrap();
            assert_eq!(ft.len(), 1, "P1: search_fulltext('{term}') must return 1");
            assert_eq!(ft[0].doc_ref.span_id, sid);
        }
    }

    // --- P2: Span-less media (`span_id: None`) & track transcript in search_fulltext / search_hybrid / HYBRID SEARCH ---
    {
        let db = TrajectDb::open(DbConfig::new(tmp.0.join("p2"))).unwrap();
        let tid = TraceId::new_random();
        let mut sp = make_span(tid, SpanId::new_random(), "normal_span", base_ns);
        sp.output_text = "regularspanbody".to_string();
        db.ingest_span(sp).unwrap();

        db.put_media_blob(
            b"orphan-bytes",
            MediaAsset {
                asset_id: "asset_orphan".into(),
                trace_id: tid,
                span_id: None,
                user_id: "u1".into(),
                step_index: 1,
                timestamp_ns: base_ns + 5,
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(100),
                height: Some(100),
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "png".into(),
                transcript: "orphanzebra".into(),
                caption: String::new(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
                rls_stamp: None,
            },
        )
        .unwrap();

        let track = db
            .create_media_track(trajectdb::multimodal::MediaTrack {
                track_id: "trk_p2".into(),
                trace_id: tid,
                session_id: "sess_p2".into(),
                user_id: "u1".into(),
                track_name: "user_audio".into(),
                modality: "AUDIO".into(),
                codec: "pcm16".into(),
                sample_rate_hz: Some(16_000),
                channels: Some(1),
                width: None,
                height: None,
                fps: None,
                start_ns: base_ns + 6,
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
                rls_stamp: None,
            })
            .unwrap();
        db.append_media_chunk(
            &track.track_id,
            0,
            1000,
            &[1u8; 32],
            Some("trackzebra"),
            None,
        )
        .unwrap();
        db.flush().unwrap();

        let check_p2 = |stage: &str| {
            for kw in ["orphanzebra", "trackzebra"] {
                let ft = db.search_fulltext(kw, 10).unwrap();
                assert_eq!(
                    ft.len(),
                    1,
                    "P2 {stage}: search_fulltext('{kw}') must find span-less doc"
                );
                let hy = db.search_hybrid(kw, 10).unwrap();
                assert!(
                    !hy.is_empty(),
                    "P2 {stage}: search_hybrid('{kw}') must find span-less doc"
                );
                let sql_hy = db
                    .query(&format!("HYBRID SEARCH '{kw}' LIMIT 10"))
                    .unwrap();
                assert!(
                    !sql_hy.rows.is_empty(),
                    "P2 {stage}: SQL HYBRID SEARCH '{kw}' must find span-less doc"
                );
            }
        };
        check_p2("complete_index");

        // Force incomplete index with a >2 KiB span and verify span-less docs remain searchable!
        let mut big = make_span(tid, SpanId::new_random(), "big_p2", base_ns + 20);
        big.output_text = "padding ".repeat(500);
        db.ingest_span(big).unwrap();
        db.flush().unwrap();
        check_p2("incomplete_fallback");
    }

    // --- P3: __trajectdb_rls_scope must NOT affect BM25 scores between index and exact fallback ---
    {
        let db = TrajectDb::open(DbConfig::new(tmp.0.join("p3"))).unwrap();
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let mut sp = make_span(tid, sid, "rls_span", base_ns);
        sp.output_text = "scopechecktoken".to_string();
        sp.stamp_rls_tenant_scope("tenant_id=acme_corp_secret_scope_value");
        db.ingest_span(sp).unwrap();
        db.flush().unwrap();

        // Must NOT match the internal RLS scope value!
        let leak_mt = db
            .query("SELECT count() FROM spans WHERE MATCHES 'acme_corp_secret_scope_value'")
            .unwrap();
        assert_eq!(
            leak_mt.rows,
            vec![vec![JsonValue::Int(0)]],
            "P3: __trajectdb_rls_scope must not be tokenized in FullTextIndex"
        );

        let before = db
            .query("SELECT BM25_SCORE('scopechecktoken') AS s FROM spans ORDER BY s DESC LIMIT 1")
            .unwrap();
        let s_before = before.rows[0][0].as_f64().unwrap();

        // The second, scope-free twin span must score the same as the scoped span, first with the
        // complete index and then after a >2 KiB span forces exact fallback.
        let sid2 = SpanId::new_random();
        let mut sp2 = make_span(tid, sid2, "rls_span", base_ns + 1);
        sp2.output_text = "scopechecktoken".to_string();
        db.ingest_span(sp2).unwrap();
        db.flush().unwrap();

        let both_complete = db
            .query("SELECT span_id, BM25_SCORE('scopechecktoken') AS s FROM spans ORDER BY s DESC LIMIT 2")
            .unwrap();
        let sc0 = both_complete.rows[0][1].as_f64().unwrap();
        let sc1 = both_complete.rows[1][1].as_f64().unwrap();
        assert!(
            (sc0 - sc1).abs() < 1e-12 && s_before > 0.0,
            "P3: span with __trajectdb_rls_scope must have identical BM25 score to identical span without it ({sc0} vs {sc1})"
        );

        // Force exact fallback with a >2 KiB span. Scores are not compared across the two
        // states: the padding span changes N and avgdl.
        let mut big = make_span(tid, SpanId::new_random(), "big_p3", base_ns + 20);
        big.output_text = "padding ".repeat(500);
        db.ingest_span(big).unwrap();
        db.flush().unwrap();

        let leak_fb = db
            .query("SELECT count() FROM spans WHERE MATCHES 'acme_corp_secret_scope_value'")
            .unwrap();
        assert_eq!(
            leak_fb.rows,
            vec![vec![JsonValue::Int(0)]],
            "P3 exact fallback: __trajectdb_rls_scope must not be matched"
        );

        let both_fallback = db
            .query("SELECT span_id, BM25_SCORE('scopechecktoken') AS s FROM spans ORDER BY s DESC LIMIT 2")
            .unwrap();
        let fb0 = both_fallback.rows[0][1].as_f64().unwrap();
        let fb1 = both_fallback.rows[1][1].as_f64().unwrap();
        assert!(
            fb0 > 0.0 && fb1 > 0.0 && (fb0 - fb1).abs() < 1e-12,
            "P3 exact fallback: span with __trajectdb_rls_scope must have identical BM25 score to identical span without it ({fb0} vs {fb1})"
        );
    }
}

/// A voice turn and a media asset that name span IDs with no stored span are scored under those
/// span IDs by `search_fulltext` whether the in-memory index answers (complete index) or the
/// exact scan answers (after a reopen, the persisted `.tidx` sends every query to the scan).
/// Both paths see the same corpus, so they must return the same span IDs with the same BM25
/// scores, and `search_hybrid` must keep the dangling span ID in its BM25 leg.
#[test]
fn dangling_span_id_linked_text_same_on_index_and_exact_scan() {
    let tmp = TempDir::new("dangling_linked");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;
    let tid = TraceId::new_random();
    let host_sid = SpanId::new_random();
    let other_sid = SpanId::new_random();
    let missing_voice_sid = SpanId::new_random();
    let missing_media_sid = SpanId::new_random();
    let terms = ["danglingzebra", "sharedword", "linkedword"];

    let fulltext_hits = |db: &TrajectDb, term: &str| -> Vec<(SpanId, f64)> {
        let mut hits: Vec<(SpanId, f64)> = db
            .search_fulltext(term, 10)
            .unwrap()
            .into_iter()
            .map(|h| (h.doc_ref.span_id, h.score))
            .collect();
        hits.sort_by_key(|h| h.0.0);
        hits
    };

    let complete_hits: Vec<Vec<(SpanId, f64)>> = {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let mut host = make_span(tid, host_sid, "host_span", base_ns);
        host.output_text = "hostword sharedword".to_string();
        let mut other = make_span(tid, other_sid, "other_span", base_ns + 1);
        other.output_text = "sharedword plainbody".to_string();
        db.ingest_spans(vec![host, other]).unwrap();

        // Linked to a stored span: its text joins that span's document.
        db.put_voice_turn(VoiceTurn {
            turn_id: "vt_linked".into(),
            session_id: "sess_dangling".into(),
            trace_id: tid,
            span_id: Some(host_sid),
            user_id: "u1".into(),
            turn_index: 1,
            speaker: VoiceSpeaker::User,
            speech_start_ns: base_ns + 10,
            speech_end_ns: base_ns + 20,
            spoken_text: "linkedword".into(),
            ..VoiceTurn::default()
        })
        .unwrap();
        // Linked to span IDs that were never stored.
        db.put_voice_turn(VoiceTurn {
            turn_id: "vt_dangling".into(),
            session_id: "sess_dangling".into(),
            trace_id: tid,
            span_id: Some(missing_voice_sid),
            user_id: "u1".into(),
            turn_index: 2,
            speaker: VoiceSpeaker::User,
            speech_start_ns: base_ns + 30,
            speech_end_ns: base_ns + 40,
            spoken_text: "danglingzebra sharedword".into(),
            ..VoiceTurn::default()
        })
        .unwrap();
        db.put_media_blob(
            b"dangling-png-bytes",
            MediaAsset {
                asset_id: "asset_dangling".into(),
                trace_id: tid,
                span_id: Some(missing_media_sid),
                user_id: "u1".into(),
                step_index: 3,
                timestamp_ns: base_ns + 50,
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(10),
                height: Some(10),
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "png".into(),
                transcript: "danglingzebra".into(),
                caption: String::new(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
                rls_stamp: None,
            },
        )
        .unwrap();
        db.flush().unwrap();

        let dz = fulltext_hits(&db, "danglingzebra");
        let dz_ids: Vec<SpanId> = dz.iter().map(|h| h.0).collect();
        assert!(
            dz_ids.contains(&missing_voice_sid) && dz_ids.contains(&missing_media_sid),
            "complete index: dangling linked text must match under the named span IDs: {dz:?}"
        );
        terms.into_iter().map(|t| fulltext_hits(&db, t)).collect()
    };

    // Reopen: the persisted `.tidx` is not trusted as complete, so these queries scan.
    let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    for (term, expected) in terms.into_iter().zip(complete_hits.iter()) {
        let got = fulltext_hits(&db, term);
        let got_ids: Vec<SpanId> = got.iter().map(|h| h.0).collect();
        let exp_ids: Vec<SpanId> = expected.iter().map(|h| h.0).collect();
        assert_eq!(
            got_ids, exp_ids,
            "search_fulltext('{term}'): exact scan and complete index returned different span IDs"
        );
        for ((sid, got_score), (_, exp_score)) in got.iter().zip(expected.iter()) {
            assert!(
                (got_score - exp_score).abs() <= 1e-9 * exp_score.abs().max(1.0),
                "search_fulltext('{term}'): span {sid:?} scored {got_score} on the exact scan and {exp_score} on the complete index"
            );
        }
    }
    let hybrid = db.search_hybrid("danglingzebra", 10).unwrap();
    assert!(
        hybrid
            .iter()
            .any(|h| h.span_id == missing_voice_sid && h.bm25_rank.is_some()),
        "search_hybrid: the BM25 leg must keep the dangling span ID on the exact scan"
    );
}

/// `WHERE MATCHES` on `traces` matches a trace through voice-turn text that names a span ID
/// with no stored span, or no span ID at all, while the in-memory index covers every span. The
/// exact scan (after a span the index cuts, and after a reopen) must return the same rows, and
/// span rows never match through that text on either path.
#[test]
fn matches_on_traces_same_on_index_and_exact_scan_for_text_without_stored_span() {
    let tmp = TempDir::new("matches_unlinked");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;
    let tid = TraceId::new_random();
    let other_tid = TraceId::new_random();
    let long_tid = TraceId::new_random();
    let missing_sid = SpanId::new_random();
    let queries = [
        ("danglingzebra", "a span ID with no stored span"),
        ("orphanokapi", "no span ID"),
    ];
    let trace_rows = |db: &TrajectDb, term: &str| -> Vec<Vec<JsonValue>> {
        db.query(&format!("SELECT trace_id FROM traces WHERE MATCHES '{term}'"))
            .unwrap()
            .rows
    };
    let span_rows = |db: &TrajectDb, term: &str| -> usize {
        db.query(&format!("SELECT span_id FROM spans WHERE MATCHES '{term}'"))
            .unwrap()
            .rows
            .len()
    };
    let expected = vec![vec![JsonValue::String(tid.to_hex())]];
    let check = |db: &TrajectDb, stage: &str| {
        for (term, what) in queries {
            assert_eq!(
                trace_rows(db, term),
                expected,
                "{stage}: MATCHES '{term}' on traces must return the trace of the voice turn with {what}"
            );
            assert_eq!(
                span_rows(db, term),
                0,
                "{stage}: no span row may match '{term}' through text of another record"
            );
        }
    };

    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let mut host = make_span(tid, SpanId::new_random(), "host_span", base_ns);
        host.output_text = "hostword".to_string();
        let mut other = make_span(other_tid, SpanId::new_random(), "other_span", base_ns + 1);
        other.output_text = "otherword".to_string();
        db.ingest_spans(vec![host, other]).unwrap();
        for (turn_id, span_id, text, turn_index) in [
            ("vt_dangling", Some(missing_sid), "danglingzebra", 1),
            ("vt_orphan", None, "orphanokapi", 2),
        ] {
            db.put_voice_turn(VoiceTurn {
                turn_id: turn_id.into(),
                session_id: "sess_unlinked".into(),
                trace_id: tid,
                span_id,
                user_id: "u1".into(),
                turn_index,
                speaker: VoiceSpeaker::User,
                speech_start_ns: base_ns + 10 * turn_index as u64,
                speech_end_ns: base_ns + 10 * turn_index as u64 + 5,
                spoken_text: text.into(),
                ..VoiceTurn::default()
            })
            .unwrap();
        }
        db.flush().unwrap();
        check(&db, "complete index");

        // A text field over the in-memory limit makes the index incomplete: MATCHES scans.
        let mut long = make_span(long_tid, SpanId::new_random(), "long_span", base_ns + 2);
        long.output_text = "padding ".repeat(500);
        db.ingest_span(long).unwrap();
        db.flush().unwrap();
        check(&db, "exact scan");
    }

    let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    check(&db, "exact scan after reopen");
}
