use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", SpanId::new_random().to_hex()));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u64, model: &str, team: &str, start_ns: u64) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("team".into(), JsonValue::String(team.into()));
    let mut tb = [0u8; 16];
    tb[0..8].copy_from_slice(&(idx + 1).to_be_bytes());
    let mut sb = [0u8; 8];
    sb.copy_from_slice(&(idx + 1).to_be_bytes());
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: "llm".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: model.into(),
        start_ns,
        end_ns: start_ns + 50_000_000,
        cost_usd: 1.0,
        attributes: attrs,
        ..Default::default()
    }
}

#[test]
fn tra276_rejects_unsupported_clauses_qualifiers_and_functions_at_create() {
    let dir = TempDirGuard::new("tdb_tra276");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query("CREATE TABLE model_owner (model String, team String, tier String) ENGINE = MergeTree ORDER BY model")
        .expect("create model_owner");
    db.query("INSERT INTO model_owner VALUES ('gpt-4o', 'search', 'paid')")
        .expect("insert model_owner");

    // 1. JOIN body (live and POPULATE) MUST error naming JOIN and not appear in SHOW VIEWS.
    let err_join = db
        .query(
            "CREATE MATERIALIZED VIEW mv_team TO mv_team_t \
             AS SELECT o.team AS team, countState() AS c \
             FROM spans AS s JOIN model_owner AS o ON s.model = o.model GROUP BY team",
        )
        .expect_err("JOIN in incremental MV must fail");
    assert!(
        err_join.to_string().to_ascii_uppercase().contains("JOIN"),
        "error should name JOIN, got: {err_join}"
    );
    let err_join_pop = db
        .query(
            "CREATE MATERIALIZED VIEW mv_team_p TO mv_team_pt POPULATE \
             AS SELECT o.team AS team, countState() AS c \
             FROM spans AS s JOIN model_owner AS o ON s.model = o.model GROUP BY team",
        )
        .expect_err("JOIN POPULATE in incremental MV must fail");
    assert!(err_join_pop.to_string().to_ascii_uppercase().contains("JOIN"));
    assert!(db.mv_catalog().get_mv("mv_team").unwrap().is_none());

    // 2. WHERE o.tier = 'paid' JOIN variant MUST error naming JOIN and create nothing.
    let err_paid = db
        .query(
            "CREATE MATERIALIZED VIEW mv_paid TO mv_paid_t \
             AS SELECT o.team AS team, countState() AS c \
             FROM spans AS s JOIN model_owner AS o ON s.model = o.model \
             WHERE o.tier = 'paid' GROUP BY team",
        )
        .expect_err("JOIN with WHERE on the joined table must fail");
    assert!(
        err_paid.to_string().to_ascii_uppercase().contains("JOIN"),
        "error should name JOIN, got: {err_paid}"
    );
    assert!(db.mv_catalog().get_mv("mv_paid").unwrap().is_none());
    assert!(db.mv_catalog().get_mv("mv_team_p").unwrap().is_none());

    // 3. HAVING, DISTINCT, ARRAY JOIN MUST error naming the clause.
    let err_having = db
        .query(
            "CREATE MATERIALIZED VIEW mv_hav TO mv_hav_t \
             AS SELECT model, countState() AS c FROM spans GROUP BY model HAVING count() > 5",
        )
        .expect_err("HAVING must fail");
    assert!(
        err_having.to_string().to_ascii_uppercase().contains("HAVING"),
        "got: {err_having}"
    );

    let err_distinct = db
        .query(
            "CREATE MATERIALIZED VIEW mv_dist TO mv_dist_t \
             AS SELECT DISTINCT model, countState() AS c FROM spans GROUP BY model",
        )
        .expect_err("DISTINCT must fail");
    assert!(
        err_distinct.to_string().to_ascii_uppercase().contains("DISTINCT"),
        "got: {err_distinct}"
    );

    let err_aj = db
        .query(
            "CREATE MATERIALIZED VIEW mv_aj TO mv_aj_t \
             AS SELECT model, countState() AS c FROM spans ARRAY JOIN tags AS t GROUP BY model",
        )
        .expect_err("ARRAY JOIN must fail");
    assert!(
        err_aj.to_string().to_ascii_uppercase().contains("ARRAY JOIN"),
        "got: {err_aj}"
    );

    // 4. Unsupported GROUP BY functions MUST error naming the function.
    for func in [
        "toStartOfFiveMinutes",
        "toDate",
        "toStartOfWeek",
        "toStartOfMonth",
    ] {
        let sql = format!(
            "CREATE MATERIALIZED VIEW mv_fn_{func} TO mv_fn_{func}_t \
             AS SELECT {func}(start_time) AS b, countState() AS c FROM spans GROUP BY b"
        );
        let err = db
            .query(&sql)
            .expect_err(&format!("unsupported function {func} must fail at CREATE"));
        assert!(
            err.to_string()
                .to_ascii_lowercase()
                .contains(&func.to_ascii_lowercase()),
            "error should name {func}, got: {err}"
        );
    }

    // 5. Foreign qualifier MUST be rejected.
    let err_qual = db
        .query(
            "CREATE MATERIALIZED VIEW mv_bad_q TO mv_bad_q_t \
             AS SELECT x.team AS team, countState() AS c FROM spans GROUP BY team",
        )
        .expect_err("foreign qualifier x.team must fail");
    let err_qual_s = err_qual.to_string();
    assert!(
        err_qual_s.contains("qualifier 'x'") && err_qual_s.contains("x.team"),
        "error should name qualifier 'x' and column x.team, got: {err_qual}"
    );
    assert!(db.mv_catalog().get_mv("mv_bad_q").unwrap().is_none());

    // 6. Positive controls:
    // 6a. Valid toStartOfHour + model MV matches base SELECT.
    db.query(
        "CREATE MATERIALIZED VIEW mv_ok TO mv_ok_t \
         AS SELECT toStartOfHour(start_time) AS h, model, countState() AS c \
         FROM spans GROUP BY h, model",
    )
    .expect("valid toStartOfHour MV must create");

    // 6b. Docs example shape (toStartOfInterval + coalesce + quantileTDigestState) still creates.
    db.query(
        "CREATE MATERIALIZED VIEW IF NOT EXISTS mv_hourly_spend TO mv_target_hourly \
         AS SELECT project_id, toStartOfInterval(start_ns, INTERVAL 1 HOUR) AS hr, model, \
         countState() AS cnt, sumState(coalesce(cost_usd, 0.0)) AS spend, \
         quantileTDigestState(0.95)(duration_ms) AS p95 \
         FROM spans GROUP BY project_id, hr, model",
    )
    .expect("docs example MV must create");

    // 6c. Bare span attribute name (`team`) still creates and groups by that attribute.
    db.query(
        "CREATE MATERIALIZED VIEW mv_attr_team TO mv_attr_team_t \
         AS SELECT team, countState() AS c FROM spans GROUP BY team",
    )
    .expect("bare attribute MV must create");

    let base_ns = 1_765_533_600_000_000_000u64; // 2025-12-12 10:00:00 UTC
    db.ingest_spans(vec![
        make_span(1, "gpt-4o", "search", base_ns + 60_000_000_000),
        make_span(2, "gpt-4o", "search", base_ns + 120_000_000_000),
        make_span(3, "claude", "infra", base_ns + 3_700_000_000_000),
    ])
    .expect("ingest spans");

    let mv_ok = db
        .query("SELECT h, model, countMerge(c) FROM mv_ok_t GROUP BY h, model ORDER BY h, model")
        .expect("query mv_ok_t");
    let base_ok = db
        .query(
            "SELECT toStartOfHour(start_time) AS h, model, count() \
             FROM spans GROUP BY h, model ORDER BY h, model",
        )
        .expect("query base spans");
    assert_eq!(mv_ok.rows.len(), base_ok.rows.len());
    assert_eq!(mv_ok.rows.len(), 2);
    // Hour buckets: spans 1-2 fall in the 10:00 hour, span 3 (10:00 + 3700 s) in the 11:00 hour.
    let expected_h = [base_ns as i64, (base_ns + 3_600_000_000_000) as i64];
    for ((mr, br), want_h) in mv_ok.rows.iter().zip(base_ok.rows.iter()).zip(expected_h) {
        assert_eq!(mr[0].as_i64(), Some(want_h), "MV hour bucket, got {:?}", mv_ok.rows);
        assert_eq!(br[0].as_i64(), Some(want_h), "base hour bucket, got {:?}", base_ok.rows);
        assert_eq!(mr[1], br[1]);
        assert_eq!(mr[2], br[2]);
    }

    let mv_team = db
        .query("SELECT team, countMerge(c) FROM mv_attr_team_t GROUP BY team ORDER BY team")
        .expect("query mv_attr_team_t");
    assert_eq!(mv_team.rows.len(), 2);
    assert_eq!(mv_team.rows[0][0], JsonValue::String("infra".into()));
    assert_eq!(mv_team.rows[0][1], JsonValue::Int(1));
    assert_eq!(mv_team.rows[1][0], JsonValue::String("search".into()));
    assert_eq!(mv_team.rows[1][1], JsonValue::Int(2));
}

/// Group keys and aggregate arguments that pass the function-name check but that the per-row
/// view evaluator cannot compute used to put every row into one NULL group. CREATE must now
/// refuse them and create nothing; computable keys must still match the base SELECT.
#[test]
fn tra276_rejects_group_keys_and_aggregate_args_the_view_cannot_compute() {
    let dir = TempDirGuard::new("tdb_tra276_eval");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    let rejected = [
        (
            "mv_isnull",
            "SELECT isNull(model) AS b, countState() AS c FROM spans GROUP BY b",
            "isnull",
        ),
        (
            "mv_cmp",
            "SELECT cost_usd > 1 AS b, countState() AS c FROM spans GROUP BY b",
            "cost_usd > 1",
        ),
        (
            "mv_cast",
            "SELECT CAST(status AS String) AS b, countState() AS c FROM spans GROUP BY b",
            "cast",
        ),
        (
            "mv_ornull",
            "SELECT toInt64OrNull(model) AS b, countState() AS c FROM spans GROUP BY b",
            "toint64ornull",
        ),
        (
            "mv_nested_attr",
            "SELECT coalesce(attributes['team'], 'none') AS b, countState() AS c FROM spans GROUP BY b",
            "attributes",
        ),
        (
            "mv_if_and",
            "SELECT if(cost_usd > 1 AND model = 'gpt-4o', 'a', 'b') AS b, countState() AS c \
             FROM spans GROUP BY b",
            " and ",
        ),
        (
            "mv_if_str_cmp",
            "SELECT if(model > 'm', 'a', 'b') AS b, countState() AS c FROM spans GROUP BY b",
            "numeric literal",
        ),
        (
            "mv_if_col_cmp",
            "SELECT if(input_tokens > output_tokens, 'a', 'b') AS b, countState() AS c \
             FROM spans GROUP BY b",
            "numeric literal",
        ),
        (
            "mv_gb_isnull",
            "SELECT countState() AS c FROM spans GROUP BY isNull(model)",
            "isnull",
        ),
        (
            "mv_agg_isnotnull",
            "SELECT model, sumState(isNotNull(model)) AS c FROM spans GROUP BY model",
            "isnotnull",
        ),
        (
            "mv_agg_mod",
            "SELECT model, sumState(cost_usd % 2) AS c FROM spans GROUP BY model",
            "%",
        ),
        (
            "mv_gb_foreign_q",
            "SELECT team, countState() AS c FROM spans GROUP BY x.team",
            "qualifier 'x'",
        ),
    ];
    for (name, body, needle) in rejected {
        let sql = format!("CREATE MATERIALIZED VIEW {name} TO {name}_t AS {body}");
        let err = db
            .query(&sql)
            .expect_err(&format!("{name}: CREATE must fail for: {body}"));
        assert!(
            err.to_string().to_ascii_lowercase().contains(needle),
            "{name}: error should name `{needle}`, got: {err}"
        );
        assert!(
            db.mv_catalog().get_mv(name).unwrap().is_none(),
            "{name}: a refused view must not be created"
        );
    }

    // Positive control: an `if` on one comparison and `+ - * /` arithmetic are computed per row.
    db.query(
        "CREATE MATERIALIZED VIEW mv_if TO mv_if_t \
         AS SELECT if(cost_usd > 1, 'big', 'small') AS b, countState() AS c, \
         sumState(cost_usd * 2) AS s FROM spans GROUP BY b",
    )
    .expect("computable if() key and arithmetic argument must create");
    // Positive control: a constant-array ARRAY JOIN counts every span once per array value.
    db.query(
        "CREATE MATERIALIZED VIEW mv_aj_const TO mv_aj_const_t \
         AS SELECT k, countState() AS c FROM spans ARRAY JOIN ['a', 'b'] AS k GROUP BY k",
    )
    .expect("constant ARRAY JOIN MV must create");

    let base_ns = 1_765_533_600_000_000_000u64; // 2025-12-12 10:00:00 UTC
    let mut spans = vec![
        make_span(11, "gpt-4o", "search", base_ns + 60_000_000_000),
        make_span(12, "gpt-4o", "search", base_ns + 120_000_000_000),
        make_span(13, "claude", "infra", base_ns + 180_000_000_000),
    ];
    for (span, cost) in spans.iter_mut().zip([2.5, 0.5, 3.0]) {
        span.cost_usd = cost;
    }
    db.ingest_spans(spans).expect("ingest spans");

    let mv_if = db
        .query("SELECT b, countMerge(c), sumMerge(s) FROM mv_if_t GROUP BY b ORDER BY b")
        .expect("query mv_if_t");
    let base_if = db
        .query(
            "SELECT if(cost_usd > 1, 'big', 'small') AS b, count(), sum(cost_usd * 2) \
             FROM spans GROUP BY b ORDER BY b",
        )
        .expect("query base if()");
    assert_eq!(mv_if.rows.len(), 2, "got {:?}", mv_if.rows);
    assert_eq!(mv_if.rows.len(), base_if.rows.len(), "base {:?}", base_if.rows);
    assert_eq!(mv_if.rows[0][0], JsonValue::String("big".into()));
    assert_eq!(mv_if.rows[0][1], JsonValue::Int(2));
    assert_eq!(mv_if.rows[1][0], JsonValue::String("small".into()));
    assert_eq!(mv_if.rows[1][1], JsonValue::Int(1));
    for (mr, br) in mv_if.rows.iter().zip(base_if.rows.iter()) {
        assert_eq!(mr[0], br[0]);
        assert_eq!(mr[1], br[1]);
        let (ms, bs) = (mr[2].as_f64().expect("MV sum"), br[2].as_f64().expect("base sum"));
        assert!((ms - bs).abs() < 1e-9, "sum mismatch: MV {ms} vs base {bs}");
    }
    assert!((mv_if.rows[0][2].as_f64().unwrap() - 11.0).abs() < 1e-9);
    assert!((mv_if.rows[1][2].as_f64().unwrap() - 1.0).abs() < 1e-9);

    let span_count = db
        .query("SELECT count() FROM spans")
        .expect("count spans")
        .rows[0][0]
        .as_i64();
    assert_eq!(span_count, Some(3));
    let mv_aj = db
        .query("SELECT k, countMerge(c) FROM mv_aj_const_t GROUP BY k ORDER BY k")
        .expect("query mv_aj_const_t");
    assert_eq!(
        mv_aj.rows,
        vec![
            vec![JsonValue::String("a".into()), JsonValue::Int(3)],
            vec![JsonValue::String("b".into()), JsonValue::Int(3)],
        ],
        "each span counts once per constant ARRAY JOIN value"
    );
    // The view must also match its own body run as a plain SELECT over the base table.
    let base_aj = db
        .query("SELECT k, count() FROM spans ARRAY JOIN ['a', 'b'] AS k GROUP BY k ORDER BY k")
        .expect("query base constant ARRAY JOIN");
    assert_eq!(
        mv_aj.rows, base_aj.rows,
        "constant ARRAY JOIN view must equal its base SELECT"
    );
}
