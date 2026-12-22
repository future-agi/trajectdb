use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;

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

// 2026-12-12 10:00:00 UTC in nanoseconds: 1797069600 * 1_000_000_000
const H10_NS: i64 = 1_797_069_600_000_000_000;
const H11_NS: i64 = 1_797_073_200_000_000_000;
const M1005_NS: i64 = 1_797_069_900_000_000_000;
const M1120_NS: i64 = 1_797_074_400_000_000_000;
const D12_NS: i64 = 1_797_033_600_000_000_000;
const I1115_NS: i64 = 1_797_074_100_000_000_000;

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
fn tra277_custom_table_mv_datetime_strings_bucket_correctly() {
    let dir = TempDirGuard::new("tdb_tra277");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query("CREATE TABLE events (ts DateTime, kind String) ENGINE=MergeTree ORDER BY ts")
        .expect("create events");
    db.query(
        "CREATE MATERIALIZED VIEW ev_hourly TO ev_hourly_t \
         AS SELECT toStartOfHour(ts) AS h, kind, countState() AS c FROM events GROUP BY h, kind",
    )
    .expect("create ev_hourly");
    db.query(
        "CREATE MATERIALIZED VIEW ev_min TO ev_min_t \
         AS SELECT toStartOfMinute(ts) AS m, kind, countState() AS c FROM events GROUP BY m, kind",
    )
    .expect("create ev_min");
    db.query(
        "CREATE MATERIALIZED VIEW ev_day TO ev_day_t \
         AS SELECT toStartOfDay(ts) AS d, kind, countState() AS c FROM events GROUP BY d, kind",
    )
    .expect("create ev_day");
    db.query(
        "CREATE MATERIALIZED VIEW ev_15m TO ev_15m_t \
         AS SELECT toStartOfInterval(ts, INTERVAL 15 MINUTE) AS b, kind, countState() AS c \
         FROM events GROUP BY b, kind",
    )
    .expect("create ev_15m");

    db.query(
        "INSERT INTO events VALUES ('2026-12-12 10:05:00','click'), ('2026-12-12 11:20:00','click')",
    )
    .expect("insert string datetimes");

    // 1. Repro step 4: exact two rows (10:00 -> 1, 11:00 -> 1) on both target and MV name.
    let qr_t = db
        .query("SELECT h, countMerge(c) FROM ev_hourly_t GROUP BY h ORDER BY h")
        .expect("query ev_hourly_t");
    assert_eq!(qr_t.rows.len(), 2, "expected 2 hour buckets, got: {:?}", qr_t.rows);
    assert_eq!(qr_t.rows[0][0], JsonValue::Int(H10_NS));
    assert_eq!(qr_t.rows[0][1], JsonValue::Int(1));
    assert_eq!(qr_t.rows[1][0], JsonValue::Int(H11_NS));
    assert_eq!(qr_t.rows[1][1], JsonValue::Int(1));

    let qr_mv = db
        .query("SELECT h, countMerge(c) FROM ev_hourly GROUP BY h ORDER BY h")
        .expect("query ev_hourly");
    assert_eq!(qr_mv.rows, qr_t.rows);

    // 3. POPULATE variant on already-stored string rows gives the exact same two rows.
    db.query(
        "CREATE MATERIALIZED VIEW ev_hourly_pop TO ev_hourly_pop_t POPULATE \
         AS SELECT toStartOfHour(ts) AS h, kind, countState() AS c FROM events GROUP BY h, kind",
    )
    .expect("create POPULATE mv");
    let qr_pop = db
        .query("SELECT h, countMerge(c) FROM ev_hourly_pop_t GROUP BY h ORDER BY h")
        .expect("query ev_hourly_pop_t");
    assert_eq!(qr_pop.rows, qr_t.rows);

    // 3b. Base-table control: the same bucket read straight from events matches the view.
    let qr_base = db
        .query("SELECT toStartOfHour(ts) AS h, count() FROM events GROUP BY h ORDER BY h")
        .expect("query base events");
    assert_eq!(qr_base.rows, qr_t.rows);

    // 4. Other granularities: minute, day, 15-minute interval.
    let qr_min = db
        .query("SELECT m, countMerge(c) FROM ev_min_t GROUP BY m ORDER BY m")
        .expect("query ev_min_t");
    assert_eq!(qr_min.rows.len(), 2);
    assert_eq!(qr_min.rows[0][0], JsonValue::Int(M1005_NS));
    assert_eq!(qr_min.rows[1][0], JsonValue::Int(M1120_NS));

    let qr_day = db
        .query("SELECT d, countMerge(c) FROM ev_day_t GROUP BY d ORDER BY d")
        .expect("query ev_day_t");
    assert_eq!(qr_day.rows.len(), 1);
    assert_eq!(qr_day.rows[0][0], JsonValue::Int(D12_NS));
    assert_eq!(qr_day.rows[0][1], JsonValue::Int(2));

    let qr_15m = db
        .query("SELECT b, countMerge(c) FROM ev_15m_t GROUP BY b ORDER BY b")
        .expect("query ev_15m_t");
    assert_eq!(qr_15m.rows.len(), 2);
    assert_eq!(qr_15m.rows[0][0], JsonValue::Int(H10_NS));
    assert_eq!(qr_15m.rows[1][0], JsonValue::Int(I1115_NS));

    // 4d. DateTime64(3) with fractional seconds lands in 10:00 hour.
    db.query("CREATE TABLE events64 (ts DateTime64(3), kind String) ENGINE=MergeTree ORDER BY ts")
        .expect("create events64");
    db.query(
        "CREATE MATERIALIZED VIEW ev64_hourly TO ev64_hourly_t \
         AS SELECT toStartOfHour(ts) AS h, countState() AS c FROM events64 GROUP BY h",
    )
    .expect("create ev64_hourly");
    db.query("INSERT INTO events64 VALUES ('2026-12-12 10:05:00.123','click')")
        .expect("insert dt64");
    let qr_64 = db
        .query("SELECT h, countMerge(c) FROM ev64_hourly_t GROUP BY h")
        .expect("query ev64_hourly_t");
    assert_eq!(qr_64.rows.len(), 1);
    assert_eq!(qr_64.rows[0][0], JsonValue::Int(H10_NS));
    assert_eq!(qr_64.rows[0][1], JsonValue::Int(1));

    // 5. Unparseable DateTime strings are rejected on strict insert, and when a legacy level-1
    //    row reaches MV bucketing it NEVER lands in 1970-01-01 (Int(0)); key is NULL.
    let mut bad_row = BTreeMap::new();
    bad_row.insert("ts".into(), JsonValue::String("not-a-timestamp".into()));
    bad_row.insert("kind".into(), JsonValue::String("bad".into()));
    assert!(
        db.insert_custom_rows("events", vec![bad_row.clone()]).is_err(),
        "strict DateTime insert must reject unparseable timestamp string"
    );
    {
        let _l1 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(1);
        db.insert_custom_rows("events", vec![bad_row])
            .expect("legacy level-1 insert bad row");
    }
    let qr_bad = db
        .query("SELECT h, countMerge(c) FROM ev_hourly_t WHERE kind = 'bad' GROUP BY h")
        .expect("query bad row");
    assert_eq!(qr_bad.rows.len(), 1);
    assert_eq!(
        qr_bad.rows[0][0],
        JsonValue::Null,
        "unparseable timestamp must bucket as NULL, never 1970-01-01 (0)"
    );

    // 6. Positive control: integer epoch seconds lands in 2026-12-12 10:00:00 bucket.
    db.query("INSERT INTO events VALUES (1797069900, 'epoch')")
        .expect("insert epoch seconds");
    let qr_epoch = db
        .query("SELECT h, countMerge(c) FROM ev_hourly_t WHERE kind = 'epoch' GROUP BY h")
        .expect("query epoch row");
    assert_eq!(qr_epoch.rows.len(), 1);
    assert_eq!(qr_epoch.rows[0][0], JsonValue::Int(H10_NS));
    assert_eq!(qr_epoch.rows[0][1], JsonValue::Int(1));

    // 7. Spans-source control: a view over spans buckets start_time by the real hour.
    db.query(
        "CREATE MATERIALIZED VIEW sp_hourly TO sp_hourly_t \
         AS SELECT toStartOfHour(start_time) AS h, countState() AS c FROM spans GROUP BY h",
    )
    .expect("create sp_hourly");
    db.ingest_spans(vec![
        make_span(1, "m", "t", M1005_NS as u64),
        make_span(2, "m", "t", M1120_NS as u64),
    ])
    .expect("ingest spans");
    let qr_sp = db
        .query("SELECT h, countMerge(c) FROM sp_hourly_t GROUP BY h ORDER BY h")
        .expect("query sp_hourly_t");
    assert_eq!(
        qr_sp.rows,
        vec![
            vec![JsonValue::Int(H10_NS), JsonValue::Int(1)],
            vec![JsonValue::Int(H11_NS), JsonValue::Int(1)],
        ]
    );
}

#[test]
fn tra277_clickhouse_http_jsoneachrow_buckets_by_real_hour() {
    let dir = TempDirGuard::new("tdb_tra277_http");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query("CREATE TABLE events (ts DateTime, kind String) ENGINE=MergeTree ORDER BY ts")
        .expect("create events");
    db.query(
        "CREATE MATERIALIZED VIEW ev_hourly TO ev_hourly_t \
         AS SELECT toStartOfHour(ts) AS h, kind, countState() AS c FROM events GROUP BY h, kind",
    )
    .expect("create ev_hourly");

    let resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/".into(),
            query: "query=INSERT%20INTO%20events%20FORMAT%20JSONEachRow".into(),
            headers: HashMap::new(),
            body: b"{\"ts\":\"2026-12-12 10:05:00\",\"kind\":\"click\"}\n{\"ts\":\"2026-12-12 11:20:00\",\"kind\":\"click\"}\n".to_vec(),
        },
    );
    assert_eq!(
        resp.status,
        200,
        "ClickHouse JSONEachRow INSERT failed: {}",
        String::from_utf8_lossy(&resp.body)
    );

    let qr = db
        .query("SELECT h, countMerge(c) FROM ev_hourly_t GROUP BY h ORDER BY h")
        .expect("query ev_hourly_t");
    assert_eq!(
        qr.rows,
        vec![
            vec![JsonValue::Int(H10_NS), JsonValue::Int(1)],
            vec![JsonValue::Int(H11_NS), JsonValue::Int(1)],
        ]
    );
}
