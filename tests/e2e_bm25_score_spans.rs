//! Regression tests:
//! `BM25_SCORE` on `spans` must compute real Okapi BM25 (`N`, `df`, `avgdl`) over the
//! caller-visible corpus across plain projection, `ORDER BY ... LIMIT`, `GROUP BY`, and 2-arg
//! column calls, honour `k1`/`b` parameters, and match brute-force Okapi BM25 within `1e-9`.

use std::fs;
use std::path::PathBuf;

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra28_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(idx: u32, name: &str, output: &str) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&0x7A28_0001u32.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A28_0002u32.to_le_bytes());
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + (idx as u64) * 1_000,
        end_ns: 1_750_000_000_000_000_500 + (idx as u64) * 1_000,
        output_text: output.to_string(),
        ..Span::default()
    }
}

fn okapi_bm25_single_term(n: f64, df: f64, tf: f64, dl: f64, avgdl: f64, k1: f64, b: f64) -> f64 {
    let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0).ln();
    idf * ((tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avgdl))))
}

#[test]
fn test_spans_bm25_real_corpus_stats_k1_b_and_query_shape_consistency() {
    let dir = temp_dir("corpus");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let mut spans = Vec::with_capacity(100);
    for i in 0..99u32 {
        spans.push(make_span(i + 1, &format!("s{i:02}"), "aaaa filler"));
    }
    let target_span = make_span(100, "x", "aaaa zzqx alpha bravo charlie delta");
    let target_sid = target_span.span_id.to_hex();
    spans.push(target_span);
    db.ingest_spans(spans).unwrap();

    for phase in ["pre_flush", "post_flush"] {
        // 1. 2-arg projection: compare common term 'aaaa' (df=100) vs unique term 'zzqx' (df=1).
        let res1 = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'aaaa') AS a, \
                        BM25_SCORE(output_text, 'zzqx') AS z \
                 FROM spans",
            )
            .unwrap();
        let row_x = res1
            .rows
            .iter()
            .find(|r| r[0].as_str() == Some("x"))
            .expect("row x must exist");
        let a = row_x[1].as_f64().expect("float a");
        let z = row_x[2].as_f64().expect("float z");

        assert!(
            z > 50.0 * a,
            "[{phase}] expected z > 50*a on row x (real IDF), got a={a}, z={z}"
        );

        // Check (4): exact brute-force Okapi BM25 (k1=1.2, b=0.75) within 1e-9.
        let avgdl = (99.0 * 2.0 + 6.0) / 100.0; // 2.04
        let exp_a = okapi_bm25_single_term(100.0, 100.0, 1.0, 6.0, avgdl, 1.2, 0.75);
        let exp_z = okapi_bm25_single_term(100.0, 1.0, 1.0, 6.0, avgdl, 1.2, 0.75);
        assert!(
            (a - exp_a).abs() < 1e-9,
            "[{phase}] 2-arg BM25(output_text, 'aaaa') mismatch: got={a}, exp={exp_a}"
        );
        assert!(
            (z - exp_z).abs() < 1e-9,
            "[{phase}] 2-arg BM25(output_text, 'zzqx') mismatch: got={z}, exp={exp_z}"
        );

        // 2. Check (2): k1=2.0, b=0.0 must change score (and match exact Okapi formula).
        let res2 = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'zzqx') AS z, \
                        BM25_SCORE(output_text, 'zzqx', 2.0, 0.0) AS zk \
                 FROM spans",
            )
            .unwrap();
        let row_x2 = res2
            .rows
            .iter()
            .find(|r| r[0].as_str() == Some("x"))
            .expect("row x must exist");
        let z2 = row_x2[1].as_f64().expect("float z2");
        let zk = row_x2[2].as_f64().expect("float zk");
        let exp_zk = okapi_bm25_single_term(100.0, 1.0, 1.0, 6.0, avgdl, 2.0, 0.0);
        assert!(
            (zk - z2).abs() > 1e-6,
            "[{phase}] expected k1=2.0, b=0.0 to change score: z={z2}, zk={zk}"
        );
        assert!(
            (zk - exp_zk).abs() < 1e-9,
            "[{phase}] 4-arg BM25(output_text, 'zzqx', 2.0, 0.0) mismatch: got={zk}, exp={exp_zk}"
        );

        // 3. Check (3): 1-arg BM25_SCORE('zzqx') must match within 1e-9 across plain projection,
        //    ORDER BY s DESC LIMIT 1, and MAX(...) ... GROUP BY span_id!
        let plain = db
            .query("SELECT name, BM25_SCORE('zzqx') AS s FROM spans")
            .unwrap();
        let s_plain = plain
            .rows
            .iter()
            .find(|r| r[0].as_str() == Some("x"))
            .expect("row x in plain")
            [1]
            .as_f64()
            .expect("s_plain float");

        let topk = db
            .query("SELECT name, BM25_SCORE('zzqx') AS s FROM spans ORDER BY s DESC LIMIT 1")
            .unwrap();
        assert_eq!(topk.rows.len(), 1);
        assert_eq!(topk.rows[0][0].as_str(), Some("x"));
        let s_topk = topk.rows[0][1].as_f64().expect("s_topk float");

        let grouped = db
            .query("SELECT span_id, MAX(BM25_SCORE('zzqx')) AS s FROM spans GROUP BY span_id")
            .unwrap();
        let s_group = grouped
            .rows
            .iter()
            .find(|r| r[0].as_str() == Some(target_sid.as_str()))
            .expect("row x in GROUP BY")
            [1]
            .as_f64()
            .expect("s_group float");

        assert!(
            (s_plain - s_topk).abs() < 1e-9,
            "[{phase}] 1-arg BM25_SCORE('zzqx') plain ({s_plain}) != ORDER BY LIMIT 1 ({s_topk})"
        );
        assert!(
            (s_plain - s_group).abs() < 1e-9,
            "[{phase}] 1-arg BM25_SCORE('zzqx') plain ({s_plain}) != GROUP BY MAX ({s_group})"
        );

        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_custom_k1_b_where_corpus_and_coalesce_expr() {
    let dir = temp_dir("tra28_gaps");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut spans = Vec::new();
    for i in 0..10u32 {
        spans.push(make_span(i + 1, &format!("bg_{i}"), "alpha beta gamma delta"));
    }
    spans.push(make_span(100, "target", "zzrare zzrare"));
    db.ingest_spans(spans).unwrap();

    for phase in ["pre_flush", "post_flush"] {
        // 1. Custom (k1, b) in ORDER BY BM25_SCORE(..., k1, b) DESC LIMIT K must match plain Okapi!
        let plain_k1 = db
            .query("SELECT name, BM25_SCORE(output_text, 'zzrare', 2.0, 0.5) AS s FROM spans")
            .unwrap();
        let s_plain_k1 = plain_k1
            .rows
            .iter()
            .find(|r| r[0].as_str() == Some("target"))
            .unwrap()[1]
            .as_f64()
            .unwrap();
        let topk_k1 = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'zzrare', 2.0, 0.5) AS s \
                 FROM spans ORDER BY s DESC LIMIT 1",
            )
            .unwrap();
        let s_topk_k1 = topk_k1.rows[0][1].as_f64().unwrap();
        assert!(
            (s_plain_k1 - s_topk_k1).abs() < 1e-9 && s_topk_k1 > 2.0,
            "[{phase}] custom k1/b CBO ({s_topk_k1}) != plain ({s_plain_k1})"
        );

        // 2. WHERE BM25_SCORE(...) > 2.0 must use full-corpus IDF (not N=1, df=1 -> ~0.29)!
        let where_bm = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'zzrare') AS s \
                 FROM spans WHERE BM25_SCORE(output_text, 'zzrare') > 2.0",
            )
            .unwrap();
        assert_eq!(
            where_bm.rows.len(),
            1,
            "[{phase}] WHERE BM25_SCORE > 2.0 must match target with full-corpus IDF"
        );
        assert_eq!(where_bm.rows[0][0].as_str(), Some("target"));

        // Post-WHERE projection must ALSO use full caller-visible corpus N=11, not filtered N=1!
        let filtered_proj = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'zzrare') AS s \
                 FROM spans WHERE name = 'target'",
            )
            .unwrap();
        let s_filtered = filtered_proj.rows[0][1].as_f64().unwrap();
        let s_unfiltered = where_bm.rows[0][1].as_f64().unwrap();
        assert!(
            (s_filtered - s_unfiltered).abs() < 1e-9,
            "[{phase}] WHERE-filtered BM25 ({s_filtered}) != full-corpus BM25 ({s_unfiltered})"
        );

        // 3. Non-column 2-arg expression COALESCE(output_text, '') must compute full-corpus Okapi!
        let coal = db
            .query(
                "SELECT name, BM25_SCORE(COALESCE(output_text, ''), 'zzrare') AS s \
                 FROM spans ORDER BY s DESC LIMIT 1",
            )
            .unwrap();
        let s_coal = coal.rows[0][1].as_f64().unwrap();
        assert!(
            (s_coal - s_unfiltered).abs() < 1e-9,
            "[{phase}] COALESCE BM25 ({s_coal}) != column BM25 ({s_unfiltered})"
        );

        // 4. Two-call top-k: a second BM25_SCORE call in SELECT must ALSO use full-corpus IDF!
        let two_call = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'alpha') AS a, BM25_SCORE(output_text, 'zzrare') AS z \
                 FROM spans ORDER BY z DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(two_call.rows[0][0].as_str(), Some("target"));
        let z_two = two_call.rows[0][2].as_f64().unwrap();
        assert!(
            (z_two - s_unfiltered).abs() < 1e-9,
            "[{phase}] two-call top-k z ({z_two}) != unfiltered ({s_unfiltered})"
        );

        // 5. Operator syntax (`-term`) in scalar BM25_SCORE must exclude docs containing the negated term!
        let neg_op = db
            .query(
                "SELECT name, BM25_SCORE('-alpha zzrare') AS s FROM spans WHERE name = 'target'",
            )
            .unwrap();
        let s_neg_hit = neg_op.rows[0][1].as_f64().unwrap();
        assert!(
            s_neg_hit > 1.5,
            "[{phase}] expected positive score for '-alpha zzrare' on target without 'alpha', got {s_neg_hit}"
        );
        let neg_excl = db
            .query(
                "SELECT name, BM25_SCORE('-zzrare zzrare') AS s FROM spans WHERE name = 'target'",
            )
            .unwrap();
        assert_eq!(
            neg_excl.rows[0][1].as_f64(),
            Some(0.0),
            "[{phase}] negated term present in target must yield 0.0"
        );

        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }

    // 6. Multi-trace WHERE trace_id = <target_trace> must still use full-corpus N (not trace-only N=1)!
    let dir2 = temp_dir("multi_trace");
    let db2 = TrajectDb::open(DbConfig::new(&dir2)).unwrap();
    for i in 0..10u32 {
        let mut sp = make_span(i + 1, &format!("bg_{i}"), "alpha beta gamma delta");
        sp.trace_id = TraceId([(i + 1) as u8; 16]);
        db2.ingest_span(sp).unwrap();
    }
    let target_tid = TraceId([99u8; 16]);
    let mut target_sp = make_span(100, "target", "zzrare zzrare");
    target_sp.trace_id = target_tid;
    db2.ingest_span(target_sp).unwrap();
    db2.flush().unwrap();
    let tid_hex = target_tid.to_hex();
    let single_trace_bm = db2
        .query(&format!(
            "SELECT BM25_SCORE(output_text, 'zzrare') AS s FROM spans WHERE trace_id = '{tid_hex}'"
        ))
        .unwrap();
    let s_st = single_trace_bm.rows[0][0].as_f64().unwrap();
    assert!(
        s_st > 2.0,
        "WHERE trace_id = ... must keep full-corpus IDF (~2.35), got {s_st}"
    );
    let _ = fs::remove_dir_all(&dir2);

    let _ = fs::remove_dir_all(&dir);
}

/// Each span gets its own trace, so trace, time, name and text predicates can
/// all prune segments or rows on the scan paths.
fn traced_span(idx: u32, name: &str, output: &str, user: &str) -> Span {
    let mut sp = make_span(idx, name, output);
    sp.trace_id.0[4..8].copy_from_slice(&idx.to_le_bytes());
    sp.user_id = user.to_string();
    sp
}

fn ingest_where_corpus(db: &TrajectDb, other_tenant: bool) -> Span {
    let background: Vec<Span> = (0..10u32)
        .map(|i| traced_span(i + 1, &format!("bg_{i}"), "alpha beta gamma delta", "one"))
        .collect();
    db.ingest_spans(background).unwrap();
    db.flush().unwrap();
    if other_tenant {
        let foreign: Vec<Span> = (0..5u32)
            .map(|i| traced_span(i + 200, &format!("other_{i}"), "zzrare filler", "two"))
            .collect();
        db.ingest_spans(foreign).unwrap();
        db.flush().unwrap();
    }
    let target = traced_span(100, "target", "zzrare zzrare", "one");
    db.ingest_spans(vec![target.clone()]).unwrap();
    target
}

/// 2-arg `BM25_SCORE(output_text, 'zzrare')` for the target over the ten
/// background spans plus the target (N=11, df=1, tf=2, dl=2).
fn where_corpus_expected() -> f64 {
    okapi_bm25_single_term(11.0, 1.0, 2.0, 2.0, 42.0 / 11.0, 1.2, 0.75)
}

#[test]
fn test_where_pruning_never_shrinks_bm25_corpus() {
    let dir = temp_dir("where_pruning");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let target = ingest_where_corpus(&db, false);
    let expected = where_corpus_expected();
    let tid = target.trace_id.to_hex();
    let start = target.start_ns;

    for phase in ["pre_flush", "post_flush"] {
        for filter in [
            "name = 'target'".to_string(),
            format!("trace_id = '{tid}'"),
            format!("start_ns >= {start}"),
            "SEARCH_TEXT('zzrare')".to_string(),
        ] {
            for tail in ["", " ORDER BY s DESC LIMIT 1"] {
                let sql = format!(
                    "SELECT name, BM25_SCORE(output_text, 'zzrare') AS s FROM spans WHERE {filter}{tail}"
                );
                let res = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
                assert_eq!(res.rows.len(), 1, "[{phase}] {sql}: {:?}", res.rows);
                assert_eq!(res.rows[0][0].as_str(), Some("target"), "[{phase}] {sql}");
                let s = res.rows[0][1].as_f64().unwrap();
                assert!(
                    (s - expected).abs() < 1e-9,
                    "[{phase}] {sql}: got {s}, full-corpus Okapi {expected}"
                );
            }
        }
        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_topk_projects_every_bm25_call_with_corpus_stats() {
    let dir = temp_dir("topk_projection");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut spans = Vec::with_capacity(100);
    for i in 0..99u32 {
        spans.push(make_span(i + 1, &format!("s{i:02}"), "aaaa filler"));
    }
    spans.push(make_span(100, "x", "aaaa zzqx alpha bravo charlie delta"));
    db.ingest_spans(spans).unwrap();

    let avgdl = (99.0 * 2.0 + 6.0) / 100.0;
    let exp_a = okapi_bm25_single_term(100.0, 100.0, 1.0, 6.0, avgdl, 1.2, 0.75);
    let exp_z = okapi_bm25_single_term(100.0, 1.0, 1.0, 6.0, avgdl, 1.2, 0.75);
    let exp_zk = okapi_bm25_single_term(100.0, 1.0, 1.0, 6.0, avgdl, 2.0, 0.0);
    let close = |got: f64, want: f64, what: &str| {
        assert!((got - want).abs() < 1e-9, "{what}: got {got}, expected {want}");
    };

    for phase in ["pre_flush", "post_flush"] {
        // A second BM25 call beside the ranked one.
        let res = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'aaaa') AS a, \
                        BM25_SCORE(output_text, 'zzqx') AS z \
                 FROM spans ORDER BY z DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(res.rows[0][0].as_str(), Some("x"), "[{phase}]");
        close(res.rows[0][1].as_f64().unwrap(), exp_a, &format!("[{phase}] a beside ORDER BY z"));
        close(res.rows[0][2].as_f64().unwrap(), exp_z, &format!("[{phase}] ranked z"));

        // A tuned call in the projection.
        let res = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'zzqx', 2.0, 0.0) AS zk \
                 FROM spans ORDER BY BM25_SCORE(output_text, 'zzqx') DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(res.rows[0][0].as_str(), Some("x"), "[{phase}]");
        close(res.rows[0][1].as_f64().unwrap(), exp_zk, &format!("[{phase}] tuned zk"));

        // A tuned ranked call.
        let res = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'zzqx', 2.0, 0.0) AS zk \
                 FROM spans ORDER BY zk DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(res.rows[0][0].as_str(), Some("x"), "[{phase}]");
        close(res.rows[0][1].as_f64().unwrap(), exp_zk, &format!("[{phase}] ranked zk"));

        // BM25 inside WHERE of a top-k query.
        let res = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'zzqx') AS z FROM spans \
                 WHERE BM25_SCORE(output_text, 'zzqx') > 1.0 ORDER BY z DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(res.rows.len(), 1, "[{phase}] WHERE BM25 top-k: {:?}", res.rows);
        close(res.rows[0][1].as_f64().unwrap(), exp_z, &format!("[{phase}] WHERE BM25 top-k"));

        // 1-arg: the unranked call must equal its plain projection.
        let plain = db
            .query("SELECT name, BM25_SCORE('aaaa') AS a FROM spans")
            .unwrap();
        let plain_a = plain
            .rows
            .iter()
            .find(|r| r[0].as_str() == Some("x"))
            .expect("row x")[1]
            .as_f64()
            .unwrap();
        let res = db
            .query(
                "SELECT name, BM25_SCORE('aaaa') AS a FROM spans \
                 ORDER BY BM25_SCORE('zzqx') DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(res.rows[0][0].as_str(), Some("x"), "[{phase}]");
        close(res.rows[0][1].as_f64().unwrap(), plain_a, &format!("[{phase}] 1-arg a"));

        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_operator_queries_are_never_scored_as_plain_text() {
    let dir = temp_dir("operators");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut spans = Vec::with_capacity(100);
    for i in 0..99u32 {
        spans.push(make_span(i + 1, &format!("s{i:02}"), "aaaa filler"));
    }
    spans.push(make_span(100, "x", "aaaa zzqx alpha bravo charlie delta"));
    db.ingest_spans(spans).unwrap();

    for phase in ["pre_flush", "post_flush"] {
        // The top-k plan parses the operators like MATCHES.
        for sql in [
            "SELECT name FROM spans ORDER BY BM25_SCORE('zzqx -filler') DESC LIMIT 1",
            "SELECT name, BM25_SCORE('zzqx -filler') AS s FROM spans ORDER BY s DESC LIMIT 1",
        ] {
            let res = db.query(sql).unwrap_or_else(|e| panic!("[{phase}] {sql}: {e}"));
            assert_eq!(res.rows.len(), 1, "[{phase}] {sql}: {:?}", res.rows);
            assert_eq!(res.rows[0][0].as_str(), Some("x"), "[{phase}] {sql}");
        }
        // Every other shape applies them too while k1/b are the defaults. Each background row
        // contains the excluded 'filler', so plain-text scoring would give it a positive score.
        let res = db
            .query("SELECT name, BM25_SCORE('zzqx -filler') AS s FROM spans")
            .unwrap_or_else(|e| panic!("[{phase}] plain projection: {e}"));
        assert_eq!(res.rows.len(), 100, "[{phase}] plain projection");
        for row in &res.rows {
            let s = row[1].as_f64();
            if row[0].as_str() == Some("x") {
                assert!(s.is_some_and(|s| s > 0.0), "[{phase}] 'zzqx -filler' on x: {s:?}");
            } else {
                assert_eq!(s, Some(0.0), "[{phase}] 'zzqx -filler' on {:?}", row[0]);
            }
        }

        // A prefix ranks the row whose token starts with it; as plain text 'zzq' matches nothing.
        let res = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'zzq*') AS s FROM spans ORDER BY s DESC",
            )
            .unwrap_or_else(|e| panic!("[{phase}] prefix ORDER BY: {e}"));
        assert_eq!(res.rows.len(), 100, "[{phase}] prefix ORDER BY");
        assert_eq!(res.rows[0][0].as_str(), Some("x"), "[{phase}] prefix ORDER BY");
        assert!(
            res.rows[0][1].as_f64().is_some_and(|s| s > 0.0),
            "[{phase}] 'zzq*' on x: {:?}",
            res.rows[0][1]
        );
        assert!(
            res.rows[1..].iter().all(|r| r[1].as_f64() == Some(0.0)),
            "[{phase}] 'zzq*' must score 0 on rows without a 'zzq' token"
        );

        // In WHERE, the excluded term filters out every background row.
        let res = db
            .query("SELECT name FROM spans WHERE BM25_SCORE('zzqx -filler') > 0.0")
            .unwrap_or_else(|e| panic!("[{phase}] WHERE: {e}"));
        let names: Vec<Option<&str>> = res.rows.iter().map(|r| r[0].as_str()).collect();
        assert_eq!(names, vec![Some("x")], "[{phase}] WHERE BM25_SCORE('zzqx -filler') > 0");

        // Beside a different ranked call: x is ranked first and contains the excluded 'zzqx'.
        let res = db
            .query(
                "SELECT name, BM25_SCORE('aaaa -zzqx') AS a FROM spans \
                 ORDER BY BM25_SCORE('zzqx') DESC LIMIT 1",
            )
            .unwrap_or_else(|e| panic!("[{phase}] beside a ranked call: {e}"));
        assert_eq!(res.rows.len(), 1, "[{phase}] beside a ranked call: {:?}", res.rows);
        assert_eq!(res.rows[0][0].as_str(), Some("x"), "[{phase}] beside a ranked call");
        assert_eq!(
            res.rows[0][1].as_f64(),
            Some(0.0),
            "[{phase}] 'aaaa -zzqx' on x, which contains 'zzqx'"
        );

        // k1/b passed explicitly as the defaults score exactly like the 2-arg call.
        let res = db
            .query(
                "SELECT name, BM25_SCORE(output_text, 'zzqx -filler') AS d, \
                        BM25_SCORE(output_text, 'zzqx -filler', 1.2, 0.75) AS e \
                 FROM spans",
            )
            .unwrap_or_else(|e| panic!("[{phase}] explicit default k1/b: {e}"));
        assert_eq!(res.rows.len(), 100, "[{phase}] explicit default k1/b");
        for row in &res.rows {
            let d = row[1].as_f64();
            assert_eq!(row[2].as_f64(), d, "[{phase}] explicit default k1/b on {:?}", row[0]);
            if row[0].as_str() == Some("x") {
                assert!(d.is_some_and(|d| d > 0.0), "[{phase}] 2-arg on x: {d:?}");
            } else {
                assert_eq!(d, Some(0.0), "[{phase}] 2-arg on {:?}", row[0]);
            }
        }

        // Only non-default k1/b fall back to scoring the raw query tokens, so an operator
        // there is refused on every query shape.
        for sql in [
            "SELECT name, BM25_SCORE(output_text, 'zzqx -filler', 2.0, 0.0) AS s FROM spans",
            "SELECT name, BM25_SCORE('zzqx -filler', 2.0, 0.5) AS s FROM spans",
            "SELECT name, BM25_SCORE(output_text, 'zzqx -filler', 2.0, 0.0) AS s FROM spans \
             ORDER BY s DESC LIMIT 1",
        ] {
            let err = db
                .query(sql)
                .expect_err("operator syntax with non-default k1/b must be rejected");
            assert!(
                err.to_string().contains("BM25_SCORE query"),
                "[{phase}] {sql}: {err}"
            );
        }
        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_rls_topk_corpus_ignores_where() {
    use trajectdb::security::{RlsPolicy, RoleDef};
    let dir = temp_dir("rls_where");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    ingest_where_corpus(&db, true);
    db.create_role(RoleDef {
        role_name: "reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: std::collections::HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        role_name: "reader".into(),
        policy_name: "tenant_one".into(),
        table_name: "spans".into(),
        filter_column: "user_id".into(),
        filter_value: "one".into(),
        created_ns: 1,
    })
    .unwrap();
    // The other tenant's 'zzrare' rows must not count either.
    let expected = where_corpus_expected();

    for phase in ["pre_flush", "post_flush"] {
        for sql in [
            "SELECT name, BM25_SCORE(output_text, 'zzrare') AS s FROM spans \
             WHERE name = 'target' ORDER BY s DESC LIMIT 1",
            "SELECT name, BM25_SCORE(output_text, 'zzrare') AS s FROM spans \
             WHERE name = 'target'",
            "SELECT name, BM25_SCORE(output_text, 'zzrare') AS s FROM spans \
             ORDER BY s DESC LIMIT 1",
        ] {
            let res = db
                .query_as_role(sql, Some("reader"))
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert_eq!(res.rows.len(), 1, "[{phase}] {sql}: {:?}", res.rows);
            assert_eq!(res.rows[0][0].as_str(), Some("target"), "[{phase}] {sql}");
            let s = res.rows[0][1].as_f64().unwrap();
            assert!(
                (s - expected).abs() < 1e-9,
                "[{phase}] {sql}: got {s}, tenant-corpus Okapi {expected}"
            );
        }
        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_bm25_output_alias_matches_output_text() {
    let dir = temp_dir("alias");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let mut spans = Vec::with_capacity(100);
    for i in 0..99u32 {
        spans.push(make_span(i + 1, &format!("s{i:02}"), "aaaa filler"));
    }
    spans.push(make_span(100, "x", "aaaa zzqx alpha bravo charlie delta"));
    db.ingest_spans(spans).unwrap();

    let avgdl = (99.0 * 2.0 + 6.0) / 100.0;
    let exp_z = okapi_bm25_single_term(100.0, 1.0, 1.0, 6.0, avgdl, 1.2, 0.75);

    for phase in ["pre_flush", "post_flush"] {
        // `output` is the span alias for `output_text`; corpus stats must resolve it too.
        let res = db
            .query(
                "SELECT name, BM25_SCORE(output, 'zzqx') AS o, \
                        BM25_SCORE(output_text, 'zzqx') AS t \
                 FROM spans",
            )
            .unwrap();
        let row_x = res
            .rows
            .iter()
            .find(|r| r[0].as_str() == Some("x"))
            .expect("row x must exist");
        let o = row_x[1].as_f64().expect("float o");
        let t = row_x[2].as_f64().expect("float t");
        assert!(
            o > 0.0,
            "[{phase}] BM25_SCORE(output, 'zzqx') must be > 0, got {o}"
        );
        assert!(
            (o - t).abs() < 1e-9,
            "[{phase}] alias score {o} != output_text score {t}"
        );
        assert!(
            (t - exp_z).abs() < 1e-9,
            "[{phase}] BM25_SCORE(output_text, 'zzqx') mismatch: got={t}, exp={exp_z}"
        );

        let topk = db
            .query(
                "SELECT name, BM25_SCORE(output, 'zzqx') AS s \
                 FROM spans ORDER BY s DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(
            topk.rows.len(),
            1,
            "[{phase}] alias top-k must return one row"
        );
        assert_eq!(topk.rows[0][0].as_str(), Some("x"));
        let s = topk.rows[0][1].as_f64().expect("float s");
        assert!(
            (s - t).abs() < 1e-9,
            "[{phase}] alias top-k score {s} != output_text score {t}"
        );

        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Runs `sql`, which projects `name` and then a BM25 score, and checks that it returns only the
/// row named `target`, scored within 1e-9 of `expected`.
fn assert_only_target_scores(db: &TrajectDb, sql: &str, expected: f64, what: &str) {
    let res = db
        .query(sql)
        .unwrap_or_else(|e| panic!("[{what}] {sql}: {e}"));
    assert_eq!(res.rows.len(), 1, "[{what}] {sql}: {:?}", res.rows);
    assert_eq!(res.rows[0][0].as_str(), Some("target"), "[{what}] {sql}");
    let s = res.rows[0][1]
        .as_f64()
        .unwrap_or_else(|| panic!("[{what}] {sql}: score is not a float: {:?}", res.rows[0]));
    assert!(
        (s - expected).abs() < 1e-9,
        "[{what}] {sql}: got {s}, full-corpus Okapi {expected}"
    );
}

/// Read-time LWW is active (`_version` rows and a tombstone) and the rows sit in several
/// segments. A trace filter must not narrow the segment list the BM25 corpus is read from, and
/// the tombstoned row must count neither in `N` nor in `df`.
#[test]
fn test_lww_trace_filters_keep_full_bm25_corpus() {
    use trajectdb::codec::json::JsonValue;
    let versioned = |idx: u32, name: &str, output: &str, version: i64, deleted: bool| -> Span {
        let mut sp = traced_span(idx, name, output, "one");
        sp.attributes
            .insert("_version".to_string(), JsonValue::Int(version));
        if deleted {
            sp.attributes
                .insert("is_deleted".to_string(), JsonValue::Int(1));
        }
        sp
    };
    let dir = temp_dir("lww_segments");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Segment 1: the ten background rows only, so no trace filter below keeps it by accident.
    let background: Vec<Span> = (0..10u32)
        .map(|i| versioned(i + 1, &format!("bg_{i}"), "alpha beta gamma delta", 1, false))
        .collect();
    db.ingest_spans(background).unwrap();
    db.flush().unwrap();
    // Segment 2: a decoy row that also contains 'zzrare'.
    let decoy = versioned(300, "decoy", "zzrare filler", 1, false);
    let decoy_tid = decoy.trace_id.to_hex();
    db.ingest_spans(vec![decoy]).unwrap();
    db.flush().unwrap();
    // Segment 3: a newer tombstone for the decoy.
    db.ingest_spans(vec![versioned(300, "decoy", "zzrare filler", 2, true)])
        .unwrap();
    db.flush().unwrap();
    // The target sits in the memtable, then in a fourth segment of its own.
    let target = versioned(100, "target", "zzrare zzrare", 1, false);
    let tid = target.trace_id.to_hex();
    db.ingest_spans(vec![target]).unwrap();
    // The ten background rows plus the target: the tombstoned decoy is not in the corpus.
    let expected = where_corpus_expected();

    for phase in ["memtable", "flushed"] {
        // LWW dedup is on: the decoy is hidden, and every live row is scored.
        let all = db
            .query("SELECT name, BM25_SCORE(output_text, 'zzrare') AS s FROM spans")
            .unwrap_or_else(|e| panic!("[{phase}] unfiltered: {e}"));
        assert_eq!(all.rows.len(), 11, "[{phase}] live rows: {:?}", all.rows);
        assert!(
            all.rows.iter().all(|r| r[0].as_str() != Some("decoy")),
            "[{phase}] the tombstoned decoy must be hidden: {:?}",
            all.rows
        );
        let s_all = all
            .rows
            .iter()
            .find(|r| r[0].as_str() == Some("target"))
            .expect("target row")[1]
            .as_f64()
            .expect("target score");
        assert!(
            (s_all - expected).abs() < 1e-9,
            "[{phase}] unfiltered: got {s_all}, full-corpus Okapi {expected}"
        );

        for filter in [
            format!("trace_id = '{tid}'"),
            format!("trace_id IN ('{tid}', '{decoy_tid}')"),
            "name = 'target'".to_string(),
        ] {
            for tail in ["", " ORDER BY s DESC LIMIT 1"] {
                let sql = format!(
                    "SELECT name, BM25_SCORE(output_text, 'zzrare') AS s FROM spans WHERE {filter}{tail}"
                );
                assert_only_target_scores(&db, &sql, expected, phase);
            }
        }
        if phase == "memtable" {
            db.flush().unwrap();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

/// A fresh stateless S3 reader pod scores against the whole live corpus as well: trace, time and
/// text filters must not narrow it, on the plain and the `ORDER BY ... LIMIT` shapes.
#[test]
fn test_stateless_reader_bm25_uses_full_corpus() {
    use std::sync::Arc;
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};

    let dir = temp_dir("stateless");
    let bucket = dir.join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&bucket).unwrap());
    let writer_cfg = StatelessS3Config {
        prefix: "tra28-bm25".into(),
        durability: StatelessDurability::Sync,
        local_cache_dir: dir.join("writer_cache"),
        manifest_poll_ttl_ms: 0,
        ..Default::default()
    };
    let writer =
        TrajectDb::open_stateless_s3(Arc::clone(&store), writer_cfg.clone(), None).unwrap();
    // Two writes, so the background rows and the target land in different segments and traces.
    let background: Vec<Span> = (0..10u32)
        .map(|i| traced_span(i + 1, &format!("bg_{i}"), "alpha beta gamma delta", "one"))
        .collect();
    writer.ingest_spans(background).unwrap();
    let target = traced_span(100, "target", "zzrare zzrare", "one");
    let tid = target.trace_id.to_hex();
    let start = target.start_ns;
    writer.ingest_spans(vec![target]).unwrap();

    let mut reader_cfg = writer_cfg;
    reader_cfg.local_cache_dir = dir.join("reader_cache");
    let reader = TrajectDb::open_stateless_s3(Arc::clone(&store), reader_cfg, None).unwrap();
    let expected = where_corpus_expected();

    let all = reader
        .query("SELECT name, BM25_SCORE(output_text, 'zzrare') AS s FROM spans")
        .unwrap_or_else(|e| panic!("stateless unfiltered: {e}"));
    assert_eq!(all.rows.len(), 11, "stateless live rows: {:?}", all.rows);
    let s_all = all
        .rows
        .iter()
        .find(|r| r[0].as_str() == Some("target"))
        .expect("target row")[1]
        .as_f64()
        .expect("target score");
    assert!(
        (s_all - expected).abs() < 1e-9,
        "stateless unfiltered: got {s_all}, full-corpus Okapi {expected}"
    );

    for filter in [
        "name = 'target'".to_string(),
        format!("trace_id = '{tid}'"),
        format!("start_ns >= {start}"),
        "SEARCH_TEXT('zzrare')".to_string(),
    ] {
        for tail in ["", " ORDER BY s DESC LIMIT 1"] {
            let sql = format!(
                "SELECT name, BM25_SCORE(output_text, 'zzrare') AS s FROM spans WHERE {filter}{tail}"
            );
            assert_only_target_scores(&reader, &sql, expected, "stateless reader");
        }
    }
    drop(reader);
    drop(writer);
    let _ = fs::remove_dir_all(&dir);
}

/// A JOIN, the left-only `WHERE` prefilter that runs before a join, an ARRAY JOIN and SAMPLE all
/// change the rows the projection sees. `N`, `df` and `avgdl` must still cover every span the
/// caller can see, so row x scores as in the plain projection (about 2.346 for 'zzqx'), not over
/// the joined, expanded or sampled rows.
#[test]
fn test_join_array_join_and_sample_keep_the_span_corpus() {
    let dir = temp_dir("join_sample");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut spans = Vec::with_capacity(100);
    for i in 0..99u32 {
        spans.push(make_span(i + 1, &format!("s{i:02}"), "aaaa filler"));
    }
    spans.push(make_span(100, "x", "aaaa zzqx alpha bravo charlie delta"));
    db.ingest_spans(spans).unwrap();

    let avgdl = (99.0 * 2.0 + 6.0) / 100.0;
    let exp_z = okapi_bm25_single_term(100.0, 1.0, 1.0, 6.0, avgdl, 1.2, 0.75);
    let exp_a_x = okapi_bm25_single_term(100.0, 100.0, 1.0, 6.0, avgdl, 1.2, 0.75);
    let exp_a_bg = okapi_bm25_single_term(100.0, 100.0, 1.0, 2.0, avgdl, 1.2, 0.75);
    let close = |got: f64, want: f64, what: &str| {
        assert!((got - want).abs() < 1e-9, "{what}: got {got}, full-corpus Okapi {want}");
    };
    let query = |sql: &str, phase: &str| {
        db.query(sql)
            .unwrap_or_else(|e| panic!("[{phase}] {sql}: {e}"))
            .rows
    };
    let only_x = |sql: &str, phase: &str| -> f64 {
        let rows = query(sql, phase);
        assert_eq!(rows.len(), 1, "[{phase}] {sql}: {rows:?}");
        assert_eq!(rows[0][0].as_str(), Some("x"), "[{phase}] {sql}");
        rows[0][1]
            .as_f64()
            .unwrap_or_else(|| panic!("[{phase}] {sql}: score is not a float: {:?}", rows[0]))
    };
    // An inner join to a derived table that keeps only row x.
    let from_x = "FROM spans s INNER JOIN (SELECT span_id FROM spans WHERE name = 'x') k \
                  ON s.span_id = k.span_id";

    for phase in ["pre_flush", "post_flush"] {
        // The join, with the column qualified and unqualified, and a left-only WHERE, which is
        // applied to the FROM rows before a self-join.
        let qualified = format!("SELECT s.name, BM25_SCORE(s.output_text, 'zzqx') AS z {from_x}");
        let unqualified = format!("SELECT s.name, BM25_SCORE(output_text, 'zzqx') AS z {from_x}");
        let prefiltered = "SELECT s.name, BM25_SCORE(s.output_text, 'zzqx') AS z FROM spans s \
                           INNER JOIN spans k ON s.span_id = k.span_id WHERE s.name = 'x'";
        for sql in [qualified.as_str(), unqualified.as_str(), prefiltered] {
            close(only_x(sql, phase), exp_z, &format!("[{phase}] {sql}"));
        }

        // A light column (one token per name) under a self-join with a left-only WHERE: the
        // corpus is all 100 names (`df` 1, `dl` = `avgdl` = 1), not the one row the WHERE keeps
        // (which would give `ln(4/3)`, about 0.2877).
        let light = "SELECT s.name, BM25_SCORE(s.name, 'x') AS z FROM spans s \
                     INNER JOIN spans k ON s.span_id = k.span_id WHERE s.name = 'x'";
        let exp_light = okapi_bm25_single_term(100.0, 1.0, 1.0, 1.0, 1.0, 1.2, 0.75);
        close(only_x(light, phase), exp_light, &format!("[{phase}] {light}"));

        // The column-less form under the same join equals its plain projection.
        let plain_rows = query("SELECT name, BM25_SCORE('zzqx') AS s FROM spans", phase);
        let plain_x = plain_rows
            .iter()
            .find(|r| r[0].as_str() == Some("x"))
            .expect("row x in the plain projection")[1]
            .as_f64()
            .expect("plain 1-arg score");
        assert!(plain_x > 1.0, "[{phase}] plain 1-arg score on x: {plain_x}");
        let sql = format!("SELECT s.name, BM25_SCORE('zzqx') AS z {from_x}");
        close(only_x(&sql, phase), plain_x, &format!("[{phase}] {sql}"));

        // ARRAY JOIN doubles every row; the corpus still holds 100 documents.
        let sql = "SELECT name, BM25_SCORE(output_text, 'zzqx') AS z FROM spans \
                   ARRAY JOIN ['a', 'b'] AS dup";
        let rows = query(sql, phase);
        assert_eq!(rows.len(), 200, "[{phase}] {sql}");
        let x_scores: Vec<f64> = rows
            .iter()
            .filter(|r| r[0].as_str() == Some("x"))
            .map(|r| r[1].as_f64().expect("ARRAY JOIN score"))
            .collect();
        assert_eq!(x_scores.len(), 2, "[{phase}] {sql}: rows of x");
        for z in x_scores {
            close(z, exp_z, &format!("[{phase}] {sql}"));
        }

        // SAMPLE keeps half of the rows; each kept row scores as over the whole corpus.
        let sql = "SELECT name, BM25_SCORE(output_text, 'aaaa') AS a, \
                          BM25_SCORE(output_text, 'zzqx') AS z \
                   FROM spans SAMPLE 0.5";
        let rows = query(sql, phase);
        assert_eq!(rows.len(), 50, "[{phase}] {sql}");
        for row in &rows {
            let a = row[1].as_f64().expect("sampled a");
            let what = format!("[{phase}] {sql} on {:?}", row[0]);
            if row[0].as_str() == Some("x") {
                close(a, exp_a_x, &what);
                close(row[2].as_f64().expect("sampled z"), exp_z, &what);
            } else {
                close(a, exp_a_bg, &what);
                assert_eq!(row[2].as_f64(), Some(0.0), "{what}: 'zzqx' is not in this row");
            }
        }

        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

/// The top-k routes return the same operator-query score as the plain projection. Rows that an
/// operator excludes stay in `N` and `avgdl`; they only drop out of the result.
#[test]
fn test_operator_topk_scores_equal_projection() {
    let dir = temp_dir("operator_topk_values");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut spans = Vec::with_capacity(100);
    for i in 0..99u32 {
        spans.push(make_span(i + 1, &format!("s{i:02}"), "aaaa filler"));
    }
    spans.push(make_span(100, "x", "aaaa zzqx alpha bravo charlie delta"));
    db.ingest_spans(spans).unwrap();

    let avgdl = (99.0 * 2.0 + 6.0) / 100.0;
    let exp_z = okapi_bm25_single_term(100.0, 1.0, 1.0, 6.0, avgdl, 1.2, 0.75);
    let score_of_x = |sql: &str, phase: &str| -> f64 {
        let res = db
            .query(sql)
            .unwrap_or_else(|e| panic!("[{phase}] {sql}: {e}"));
        let row = res
            .rows
            .iter()
            .find(|r| r[0].as_str() == Some("x"))
            .unwrap_or_else(|| panic!("[{phase}] {sql}: no row x in {:?}", res.rows));
        row[1]
            .as_f64()
            .unwrap_or_else(|| panic!("[{phase}] {sql}: score is not a float: {row:?}"))
    };
    let topk_score_of_x = |sql: &str, phase: &str| -> f64 {
        let res = db
            .query(sql)
            .unwrap_or_else(|e| panic!("[{phase}] {sql}: {e}"));
        assert_eq!(res.rows.len(), 1, "[{phase}] {sql}: {:?}", res.rows);
        assert_eq!(res.rows[0][0].as_str(), Some("x"), "[{phase}] {sql}");
        res.rows[0][1]
            .as_f64()
            .unwrap_or_else(|| panic!("[{phase}] {sql}: score is not a float: {:?}", res.rows[0]))
    };
    let close = |got: f64, want: f64, what: String| {
        assert!((got - want).abs() < 1e-9, "{what}: got {got}, expected {want}");
    };

    for phase in ["pre_flush", "post_flush"] {
        // 1-arg: the top-k value equals the plain projection, and excluding 'filler' rows
        // leaves x's score as it is without the operator.
        let plain = score_of_x("SELECT name, BM25_SCORE('zzqx -filler') AS s FROM spans", phase);
        let plain_term = score_of_x("SELECT name, BM25_SCORE('zzqx') AS s FROM spans", phase);
        let topk = topk_score_of_x(
            "SELECT name, BM25_SCORE('zzqx -filler') AS s FROM spans ORDER BY s DESC LIMIT 1",
            phase,
        );
        assert!(plain > 0.0, "[{phase}] 'zzqx -filler' on x: {plain}");
        close(topk, plain, format!("[{phase}] 1-arg 'zzqx -filler' top-k vs projection"));
        close(plain, plain_term, format!("[{phase}] 1-arg 'zzqx -filler' vs 'zzqx'"));

        // 2-arg: negation and prefix, each against brute-force Okapi on both shapes.
        for q in ["zzqx -filler", "zzq*"] {
            let plain = score_of_x(
                &format!("SELECT name, BM25_SCORE(output_text, '{q}') AS s FROM spans"),
                phase,
            );
            let topk = topk_score_of_x(
                &format!(
                    "SELECT name, BM25_SCORE(output_text, '{q}') AS s FROM spans \
                     ORDER BY s DESC LIMIT 1"
                ),
                phase,
            );
            close(plain, exp_z, format!("[{phase}] 2-arg '{q}' projection"));
            close(topk, exp_z, format!("[{phase}] 2-arg '{q}' top-k"));
        }

        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}
