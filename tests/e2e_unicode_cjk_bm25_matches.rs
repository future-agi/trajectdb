//! Regression tests:
//! `MATCHES`, `ORDER BY BM25_SCORE(...) DESC LIMIT k`, and scalar `BM25_SCORE` must all use
//! full Unicode case folding, CJK/no-space bigram splitting, and never silently drop runs > 64B.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra367_{label}_{}",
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

fn make_span(idx: u32, name: &str, output: &str) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&0x7A36_7001u32.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A36_7002u32.to_le_bytes());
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

fn ids_of(rows: &[Vec<JsonValue>]) -> HashSet<String> {
    rows.iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn test_unicode_case_folding_cjk_bigrams_long_runs_and_bm25_parity() {
    let tmp = TempDir::new("unicode_cjk");
    let sp_a = make_span(1, "span_a", "连接超时，请重试");
    let sp_b = make_span(2, "span_b", "Ошибка подключения к базе данных");
    let sp_c = make_span(3, "span_c", "支払いサービスへの接続がタイムアウトしました");
    let sp_d = make_span(4, "span_d", "Échec de connexion");
    let sp_e = make_span(5, "span_e", "StripeCardError rate_limit_exceeded");

    let id_a = sp_a.span_id.to_hex();
    let id_b = sp_b.span_id.to_hex();
    let id_c = sp_c.span_id.to_hex();
    let id_d = sp_d.span_id.to_hex();
    let id_e = sp_e.span_id.to_hex();

    let run_checks = |db: &TrajectDb, stage: &str| {
        let eq_one = |q: &str, exp: &str| {
            let res = db
                .query(&format!("SELECT span_id FROM spans WHERE MATCHES '{q}' -- {stage}"))
                .unwrap();
            let got = ids_of(&res.rows);
            let want: HashSet<String> = [exp.to_string()].into_iter().collect();
            assert_eq!(got, want, "[{stage}] MATCHES '{q}' mismatch");
        };

        // 1. Unicode case folding (Cyrillic + accented Latin + prefix + negation)
        eq_one("ошибка", &id_b);
        eq_one("ОШИБКА", &id_b);
        eq_one("ошиб*", &id_b);
        eq_one("échec", &id_d);
        let neg = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE MATCHES 'подключения -ошибка' -- {stage}"
            ))
            .unwrap();
        assert!(
            neg.rows.is_empty(),
            "[{stage}] MATCHES 'подключения -ошибка' must return 0 rows"
        );

        // 2-3. Long >64B Japanese run + CJK substring words
        eq_one("支払いサービスへの接続がタイムアウトしました", &id_c);
        eq_one("超时", &id_a);
        eq_one("タイムアウト", &id_c);

        // 4. Scalar BM25_SCORE vs ORDER BY BM25_SCORE DESC LIMIT 10 parity (1-arg and 2-arg)
        for (q, exp) in [
            ("ошибка", &id_b),
            ("échec", &id_d),
            ("支払いサービスへの接続がタイムアウトしました", &id_c),
        ] {
            for call in [
                format!("BM25_SCORE('{q}')"),
                format!("BM25_SCORE(output_text, '{q}')"),
            ] {
                let plain = db
                    .query(&format!("SELECT span_id, {call} AS s FROM spans -- {stage}"))
                    .unwrap();
                let plain_pos: HashSet<String> = plain
                    .rows
                    .iter()
                    .filter(|r| r[1].as_f64().unwrap_or(0.0) > 0.0)
                    .map(|r| r[0].as_str().unwrap().to_string())
                    .collect();

                let topk = db
                    .query(&format!(
                        "SELECT span_id, {call} AS s FROM spans ORDER BY s DESC LIMIT 10 -- {stage}"
                    ))
                    .unwrap();
                let topk_ids = ids_of(&topk.rows);
                let want: HashSet<String> = [exp.to_string()].into_iter().collect();
                assert_eq!(
                    plain_pos, want,
                    "[{stage}] plain {call} positive set mismatch"
                );
                assert_eq!(
                    topk_ids, want,
                    "[{stage}] top-k {call} set mismatch"
                );
            }
        }

        // 5. Positive controls (ASCII identifier splitting unchanged)
        eq_one("Ошибка", &id_b);
        eq_one("connexion", &id_d);
        eq_one("Connexion", &id_d);
        eq_one("连接超时", &id_a);
        eq_one("card", &id_e);
        eq_one("stripecarderror", &id_e);
        eq_one("limit", &id_e);
        let d_bm = db
            .query(&format!(
                "SELECT span_id, BM25_SCORE('connexion') AS s FROM spans ORDER BY s DESC LIMIT 10 -- {stage}"
            ))
            .unwrap();
        assert_eq!(ids_of(&d_bm.rows), [id_d.clone()].into_iter().collect());
    };

    {
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.ingest_spans(vec![sp_a, sp_b, sp_c, sp_d, sp_e]).unwrap();
        run_checks(&db, "pre_flush");
        db.flush().unwrap();
        run_checks(&db, "post_flush");
    }

    let db2 = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    run_checks(&db2, "reopen");
}
