//! Regression tests for SQL planning and expression evaluation: values that two execution paths read
//! differently, statements that were accepted with another meaning, spill files that lost data
//! without an error, and analytics that reported a wrong frame, price or loop.
//!
//! A corrected result that can reach stored data is checked at apply levels 1, 2 and 3 too, where
//! a replicated log entry keeps the result of earlier builds.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::cluster::shuffle::{
    DistributedAggSpec, DistributedSpillAggregator, DistributedSpillAggregatorConfig,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::kv_telemetry::{AgentLoopConfig, AgentLoopKind, detect_agent_loops};
use trajectdb::query::scenario_mining::{
    EmbeddingConstraint, MetricOp, ScenarioEpisode, ScenarioFrame, ScenarioPredicate,
    ScenarioQuery, export_lerobot_v3_manifest, mine_scenarios,
};
use trajectdb::query::spill::{
    AggInput, AggKind, ExternalMergeSort, ExternalSpillGroupBy, SortSpec,
};
use trajectdb::server::http::{HttpRequest, HttpResponse};
use trajectdb::server::routes::handle_request;

const BASE_NS: u64 = 1_760_000_000_000_000_000;
const SEC: u64 = 1_000_000_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_sql_semantics_{tag}_{}_{}",
            std::process::id(),
            trajectdb::model::ids::now_unix_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(tag: &str) -> (TempDir, TrajectDb) {
    let dir = TempDir::new(tag);
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    (dir, db)
}

fn run(db: &TrajectDb, sql: &str) {
    if let Err(e) = db.query(sql) {
        panic!("{sql}: {e}");
    }
}

fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    match db.query(sql) {
        Ok(r) => r.rows,
        Err(e) => panic!("{sql}: {e}"),
    }
}

fn cell(db: &TrajectDb, sql: &str) -> JsonValue {
    rows(db, sql)[0][0].clone()
}

fn err(db: &TrajectDb, sql: &str) -> String {
    match db.query(sql) {
        Ok(r) => panic!("{sql}: expected an error, got {:?}", r.rows),
        Err(e) => e.to_string(),
    }
}

/// Run `check` as a replicated log entry of apply level 1, 2 and 3.
fn in_log_entries(mut check: impl FnMut(u32)) {
    for level in 1..=3 {
        let _entry = ApplyLevelScope::enter(level);
        check(level);
    }
}

fn text(s: &str) -> JsonValue {
    JsonValue::String(s.into())
}

fn int(i: i64) -> JsonValue {
    JsonValue::Int(i)
}

fn sorted(mut r: Vec<Vec<JsonValue>>) -> Vec<Vec<JsonValue>> {
    r.sort_by_key(|row| format!("{row:?}"));
    r
}

fn span(n: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        start_ns: BASE_NS + n,
        end_ns: BASE_NS + n + 1_000,
        ..Span::default()
    }
}

fn get(db: &TrajectDb, path: &str, query: &str) -> HttpResponse {
    handle_request(
        db,
        &HttpRequest {
            method: "GET".into(),
            path: path.into(),
            query: query.into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    )
}

fn frame(index: u32, at_sec: u64) -> ScenarioFrame {
    ScenarioFrame {
        frame_index: index,
        timestamp_ns: at_sec * SEC,
        ..Default::default()
    }
}

fn episode(frames: Vec<ScenarioFrame>) -> ScenarioEpisode {
    ScenarioEpisode {
        episode_id: "ep".into(),
        tenant_id: "t".into(),
        vehicle_or_robot_id: "r".into(),
        task_instruction: String::new(),
        start_time_ns: 0,
        end_time_ns: 60 * SEC,
        frames,
    }
}

#[test]
fn scenario_peak_is_the_frame_with_the_highest_own_score() {
    let embedding = |cosine: f32| Some(vec![cosine, (1.0 - cosine * cosine).sqrt()]);
    let constraint = |min: f64| {
        Some(EmbeddingConstraint {
            query_embedding: vec![1.0, 0.0],
            min_cosine_similarity: min,
        })
    };
    // Equal severity: the frame most like the query is the peak.
    let ep = episode(vec![
        ScenarioFrame { embedding: embedding(0.71), ..frame(0, 0) },
        ScenarioFrame { embedding: embedding(0.99), ..frame(1, 3) },
    ]);
    let query = ScenarioQuery { embedding: constraint(0.7), ..Default::default() };
    let report = mine_scenarios(&[ep], &query).unwrap();
    assert_eq!(report.clips.len(), 1);
    assert!((report.clips[0].similarity_score - 0.99).abs() < 1e-3);
    assert_eq!(report.clips[0].peak_trigger_ns, 3 * SEC);

    // Each frame competes with its own score, and the clip keeps the highest severity. The
    // severities here are far apart, so no similarity bonus of another frame can hide the last.
    let hit = |index: u32, at: u64, value: f64, cosine: f32| ScenarioFrame {
        embedding: embedding(cosine),
        custom_metrics: BTreeMap::from([("m".to_string(), value)]),
        ..frame(index, at)
    };
    let query = ScenarioQuery {
        predicates: vec![ScenarioPredicate::CustomMetricThreshold {
            metric: "m".into(),
            op: MetricOp::Gt,
            value: 1.0,
        }],
        embedding: constraint(-1.0),
        ..Default::default()
    };
    let alone = |f: ScenarioFrame| {
        let clip = mine_scenarios(&[episode(vec![f])], &query).unwrap().clips.remove(0);
        (clip.severity_score * (1.0 + 0.5 * clip.similarity_score.max(0.0)), clip.severity_score)
    };
    let frames = [hit(0, 1, 11.0, 0.1), hit(1, 2, 2.0, 0.9), hit(2, 3, 12.0, 0.0)];
    let own: Vec<(f64, f64)> = frames.iter().cloned().map(alone).collect();
    let best = (0..3).max_by(|&a, &b| own[a].0.total_cmp(&own[b].0)).unwrap();
    let top_severity = own.iter().map(|o| o.1).fold(f64::MIN, f64::max);
    let clip = mine_scenarios(&[episode(frames.to_vec())], &query).unwrap().clips.remove(0);
    assert_eq!(clip.trigger_count, 3);
    assert_eq!(clip.peak_trigger_ns, frames[best].timestamp_ns);
    assert_eq!(clip.severity_score, top_severity);
}

#[test]
fn unknown_table_engines_are_refused_and_shared_engines_keep_their_columns() {
    let (_dir, db) = open("engine_name");
    let create = |name: &str, engine: &str| {
        format!("CREATE TABLE {name} (id Int64, ver UInt64, v String) ENGINE = {engine} ORDER BY id")
    };
    for engine in [
        "ReplacingMergTree(ver)",
        "Distributed(main, default, events_local)",
        "CoalescingMergeTree",
    ] {
        let e = err(&db, &create("bad", engine));
        assert!(e.contains("unknown table ENGINE"), "{engine}: {e}");
        // A migration of a single server is not a log entry.
        assert!(db.query_as_role_replicated_apply(&create("bad", engine), None).is_err());
    }
    // `Shared` engines take a path and a replica name only when both are written.
    for (table, engine) in [
        ("s1", "SharedReplacingMergeTree(ver)"),
        ("s2", "SharedReplacingMergeTree('/tables/s2', '{replica}', ver)"),
        ("s3", "ReplicatedReplacingMergeTree('/tables/s3', '{replica}', ver)"),
        ("s4", "ReplacingMergeTree(ver)"),
    ] {
        run(&db, &create(table, engine));
        run(&db, &format!("INSERT INTO {table} VALUES (1, 9, 'new')"));
        run(&db, &format!("INSERT INTO {table} VALUES (1, 2, 'old')"));
        assert_eq!(cell(&db, &format!("SELECT v FROM {table} FINAL")), text("new"), "{engine}");
    }
    // A committed entry builds the table it always built.
    in_log_entries(|level| {
        run(&db, &create(&format!("e{level}"), "ReplacingMergTree(ver)"));
    });
}

#[test]
fn join_group_by_year_matches_the_projected_year() {
    let (_dir, db) = open("extract_year");
    let values = [
        "2024-05-06",
        "2024-05-06 07:08:09",
        "2024-05-06T07:08:09.123",
        "2024-01-01T00:30:00+05:00",
        "2023-12-31T23:30:00-05:00",
        "2024-13-45",
        "2024年01月01日 10:00:00",
        "1500-01-01",
        "2024",
        "soon",
    ];
    run(&db, "CREATE TABLE ev (id Int64, started String) ENGINE = MergeTree ORDER BY id");
    run(&db, "CREATE TABLE f (eid Int64, v Int64) ENGINE = MergeTree ORDER BY eid");
    for (i, v) in values.iter().enumerate() {
        run(&db, &format!("INSERT INTO ev VALUES ({i}, '{v}')"));
        run(&db, &format!("INSERT INTO f VALUES ({i}, {})", 1 << i));
    }
    run(&db, "FLUSH");
    let join = "SELECT EXTRACT(YEAR FROM e.started) AS y, SUM(f.v) AS s FROM f AS f JOIN ev AS e ON f.eid = e.id GROUP BY EXTRACT(YEAR FROM e.started)";

    // The join groups by the year that the plain projection shows.
    let mut want: BTreeMap<String, i64> = BTreeMap::new();
    let mut years = Vec::new();
    for (i, v) in values.iter().enumerate() {
        let year = cell(&db, &format!("SELECT EXTRACT(YEAR FROM started) FROM ev WHERE id = {i}"));
        *want.entry(format!("{year:?}")).or_default() += 1 << i;
        years.push((*v, year));
    }
    assert_eq!(years[3].1, int(2023), "an offset moves the instant into the year before");
    assert_eq!(years[4].1, int(2024));
    assert_eq!(years[5].1, JsonValue::Null);
    let got: BTreeMap<String, i64> = rows(&db, join)
        .into_iter()
        .map(|r| (format!("{:?}", r[0]), r[1].as_i64().unwrap()))
        .collect();
    assert_eq!(got, want, "{years:?}");

    // Earlier builds took the first four digits.
    in_log_entries(|level| {
        let got = rows(&db, join);
        let of_2024 = got.iter().find(|r| r[0] == int(2024)).and_then(|r| r[1].as_f64());
        assert_eq!(of_2024, Some(f64::from(0b01_0110_1111)), "level {level}: {got:?}");
    });
}

#[test]
fn reversed_character_range_is_an_error() {
    let (_dir, db) = open("regex_range");
    let sql = "SELECT match('hello', '^[a-Z]+$')";
    let refused = |db: &TrajectDb| match db.query(sql) {
        Err(DbError::InvalidArgument(m)) => assert!(m.contains("range"), "{m}"),
        other => panic!("expected an invalid range error, got {other:?}"),
    };
    refused(&db);
    assert_eq!(cell(&db, "SELECT match('hello', '^[a-z]+$')"), JsonValue::Bool(true));
    assert!(db.query_as_role_replicated_apply(sql, None).is_err(), "a single-server migration");

    run(&db, "CREATE TABLE w (id Int64, s String) ENGINE = MergeTree ORDER BY id");
    run(&db, "INSERT INTO w VALUES (1, 'a[b')");
    let replace = "SELECT regexp_replace(s, '[a-Z]', '-') FROM w";
    // What a log entry compiles is not handed to direct statements afterwards.
    in_log_entries(|level| {
        assert_eq!(cell(&db, sql), JsonValue::Bool(false), "level {level}");
        let _ = db.query(replace);
    });
    refused(&db);
    let after = db.query(replace).map(|r| r.rows);
    let (_dir2, fresh) = open("regex_range_fresh");
    run(&fresh, "CREATE TABLE w (id Int64, s String) ENGINE = MergeTree ORDER BY id");
    run(&fresh, "INSERT INTO w VALUES (1, 'a[b')");
    let never = fresh.query(&replace.replace("-Z]", "-Z]+")).map(|r| r.rows);
    assert_eq!(after.is_ok(), never.is_ok(), "{after:?} against {never:?}");
}

/// Mean payload of the frames in the spill files of `dir`.
fn mean_frame_bytes(dir: &Path, magic: &[u8]) -> usize {
    let (mut bytes, mut frames) = (0usize, 0usize);
    for entry in std::fs::read_dir(dir).unwrap() {
        let raw = std::fs::read(entry.unwrap().path()).unwrap();
        bytes += raw.len();
        frames += raw.windows(magic.len()).filter(|w| *w == magic).count();
    }
    assert!(frames > 0, "no spill file in {}", dir.display());
    bytes / frames
}

#[test]
fn spilled_distinct_set_is_split_into_small_entries() {
    const LIMIT: usize = 1024 * 1024;
    let dir = TempDir::new("distinct_spill");
    let mut gb = ExternalSpillGroupBy::new(&dir.0, LIMIT);
    let n = 600_000i64;
    for i in 0..n {
        gb.push(vec![int(1)], vec![AggInput::CountDistinct(int(i))]).unwrap();
    }
    assert!(gb.stats().spilled_runs >= 20);
    // A merge holds one frame of every run at a time, so the set of one run has to be spread over
    // frames that fit the budget together.
    let frame = mean_frame_bytes(gb.spill_dir_path(), b"TSGB01");
    assert!(frame <= 80 * 1024, "{frame} bytes per frame");
    let (groups, stats) = gb.finish().unwrap();
    assert_eq!(groups, vec![(vec![int(1)], vec![int(n)])]);
    assert!(stats.peak_ram_bytes >= LIMIT, "{}", stats.peak_ram_bytes);
    assert!(stats.peak_ram_bytes <= 6 * LIMIT, "{}", stats.peak_ram_bytes);

    // A key longer than the entry limit still shares its entries between many values.
    let dir = TempDir::new("distinct_spill_key");
    let mut gb = ExternalSpillGroupBy::new(&dir.0, 64 * 1024);
    let key = "k".repeat(20_000);
    for i in 0..6_000i64 {
        gb.push(vec![text(&key)], vec![AggInput::CountDistinct(int(i))]).unwrap();
    }
    let (groups, stats) = gb.finish().unwrap();
    assert_eq!(groups[0].1, vec![int(6_000)]);
    assert!(stats.spilled_bytes < 16 * 1024 * 1024, "{}", stats.spilled_bytes);
}

#[test]
fn lerobot_length_counts_frames_not_index_span() {
    let query = ScenarioQuery {
        predicates: vec![ScenarioPredicate::TtcBelow(1.5)],
        ..Default::default()
    };
    let risky = |index: u32, at: u64| ScenarioFrame { ttc_sec: Some(1.0), ..frame(index, at) };
    let sparse: Vec<_> = (0..3).map(|i| risky(i * 10, u64::from(i))).collect();
    let repeated: Vec<_> = (0..10).map(|i| risky(0, i)).collect();
    for (frames, want) in [(sparse, 3), (repeated, 10)] {
        let report = mine_scenarios(&[episode(frames)], &query).unwrap();
        let manifest = export_lerobot_v3_manifest(&report, "d", 10);
        assert_eq!(manifest.get("total_frames"), Some(&int(want)));
        let episodes = manifest.get("episodes").and_then(|v| v.as_array()).unwrap();
        assert_eq!(episodes[0].get("length"), Some(&int(want)));
    }
}

#[test]
fn escape_strings_decode_like_postgresql() {
    let (_dir, db) = open("escape_strings");
    let good = [
        (r"E'\x41'", "A"),
        (r"E'\x4'", "\u{4}"),
        (r"E'\x4g'", "\u{4}g"),
        (r"E'\xg'", "xg"),
        (r"E'caf\u00e9'", "café"),
        (r"E'caf\xc3\xa9'", "café"),
        (r"E'\U0001F600'", "😀"),
        (r"E'\uD83D\uDE00'", "😀"),
        (r"E'\101\60'", "A0"),
        (r"E'\a\e\q'", "aeq"),
        (r"E'a\bb\f\v'", "a\u{8}b\u{c}\u{b}"),
        (r"E'\n\t\r\\\'''\é'", "\n\t\r\\''é"),
    ];
    for (literal, want) in good {
        assert_eq!(cell(&db, &format!("SELECT {literal}")), text(want), "{literal}");
    }
    assert_eq!(cell(&db, r"SELECT length(E'a\bb')"), int(3));
    for literal in [
        r"E'\u12'",
        r"E'\U0011FFFF'",
        r"E'\uD83D'",
        r"E'\uD83Dx'",
        r"E'\uDE00'",
        r"E'\u0000'",
        r"E'\0'",
        r"E'\x00'",
        r"E'\xff'",
        r"E'open\",
    ] {
        err(&db, &format!("SELECT {literal}"));
    }
    // A migration of a single server reads text like a direct statement, a log entry as before.
    let migration = db.query_as_role_replicated_apply(r"SELECT E'\x41'", None).unwrap();
    assert_eq!(migration.rows[0][0], text("A"));
    in_log_entries(|level| {
        let got = rows(&db, r"SELECT E'\x41', E'caf\u00e9', E'\101', E'\n\\'");
        let want = vec![text("x41"), text("cafu00e9"), text("101"), text("\n\\")];
        assert_eq!(got, vec![want], "level {level}");
    });
}

#[test]
fn null_and_minimum_integer_form_separate_groups() {
    let (_dir, db) = open("null_and_min_group");
    run(&db, "CREATE TABLE dim (id Int64, bucket Nullable(Int64)) ENGINE = MergeTree ORDER BY id");
    run(&db, "CREATE TABLE f (did Int64, v Int64) ENGINE = MergeTree ORDER BY did");
    run(&db, "INSERT INTO dim VALUES (1, NULL), (2, -9223372036854775808), (3, 7), (4, NULL)");
    // Many facts per dimension row, so that the fact table is the one that is streamed.
    let facts: Vec<String> = (0..4_000)
        .map(|i| format!("({}, {})", i % 4 + 1, 10i64.pow(i % 4)))
        .collect();
    run(&db, &format!("INSERT INTO f VALUES {}", facts.join(", ")));
    run(&db, "FLUSH");
    let sql = "SELECT d.bucket, SUM(f.v) FROM f AS f JOIN dim AS d ON f.did = d.id GROUP BY d.bucket";
    let want = vec![
        vec![JsonValue::Null, int(1_001_000)],
        vec![int(i64::MIN), int(10_000)],
        vec![int(7), int(100_000)],
    ];
    assert_eq!(sorted(rows(&db, sql)), sorted(want));
    in_log_entries(|level| {
        let got = rows(&db, sql);
        assert_eq!(got.len(), 2, "level {level}: {got:?}");
        assert!(got.iter().any(|r| r[1].as_f64() == Some(1_011_000.0)), "level {level}: {got:?}");
    });
}

#[test]
fn context_growth_loops_are_found_beside_small_steps() {
    let trace = TraceId([0xCC; 16]);
    let step = |i: usize, kind: SpanKind, tokens: u64, status: SpanStatus| Span {
        trace_id: trace,
        kind,
        name: format!("step {i}"),
        input_tokens: tokens,
        status,
        step_index: i as u32,
        ..span(i as u64 * SEC)
    };
    let spirals = |spans: &[Span]| -> Vec<usize> {
        detect_agent_loops(spans, &AgentLoopConfig::default())
            .findings
            .iter()
            .filter(|f| f.loop_kind == AgentLoopKind::ContextBloatRetrySpiral)
            .map(|f| f.repeat_count)
            .collect()
    };
    let llm = |tokens: &[u64]| -> Vec<Span> {
        tokens
            .iter()
            .enumerate()
            .map(|(i, &t)| step(i, SpanKind::Llm, t, SpanStatus::Ok))
            .collect()
    };
    // One small step at either end does not hide the steep part.
    assert_eq!(spirals(&llm(&[1_000, 2_500, 6_000, 14_000, 14_050])), [4]);
    assert_eq!(spirals(&llm(&[1_000, 1_100, 3_000, 8_000, 20_000])), [4]);
    assert_eq!(spirals(&llm(&[1_000, 1_100, 1_200, 1_300])), [0usize; 0]);
    // Small steps count when a call failed in between.
    let mut retries = Vec::new();
    for (i, tokens) in [2_000u64, 2_400, 2_900, 3_400].into_iter().enumerate() {
        retries.push(step(2 * i, SpanKind::Llm, tokens, SpanStatus::Ok));
        let status = if i == 1 { SpanStatus::Error } else { SpanStatus::Ok };
        retries.push(step(2 * i + 1, SpanKind::Tool, 0, status));
    }
    assert_eq!(spirals(&retries), [4]);
}

#[test]
fn truncated_sort_run_is_reported_as_corruption() {
    let spilled = |tag: &str| {
        let dir = TempDir::new(tag);
        let mut sort = ExternalMergeSort::new(&dir.0, vec![SortSpec::asc(0)], 256 * 1024);
        while sort.stats().spilled_runs == 0 {
            let i = sort.stats().total_input_rows as i64;
            sort.push(vec![int(i), text(&"x".repeat(200))]).unwrap();
        }
        let run = std::fs::read_dir(sort.spill_dir_path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "tsms"))
            .unwrap();
        (dir, sort, run)
    };
    // Cut the run after its first frame, and to nothing.
    for frames_left in [1, 0] {
        let (_dir, sort, run) = spilled("cut_run");
        let raw = std::fs::read(&run).unwrap();
        let starts: Vec<usize> =
            (0..raw.len() - 6).filter(|&i| raw[i..].starts_with(b"TSMS01")).collect();
        assert!(starts.len() >= 2, "one frame only");
        std::fs::write(&run, &raw[..starts[frames_left]]).unwrap();
        let result = sort.finish();
        assert!(
            matches!(result, Err(DbError::Corruption(_))),
            "{frames_left} frames left: {:?}",
            result.map(|(rows, _)| rows.len())
        );
    }
    let (_dir, sort, _run) = spilled("whole_run");
    assert!(!sort.finish().unwrap().0.is_empty());
}

#[test]
fn spilled_sums_stay_exact_and_sort_by_value() {
    let dir = TempDir::new("spill_sums");
    let big = JsonValue::UInt(1 << 63);
    let group = |inputs: Vec<Vec<AggInput>>, limit: usize| {
        let mut gb = ExternalSpillGroupBy::new(&dir.0, limit);
        for row in inputs {
            gb.push(vec![int(1)], row).unwrap();
        }
        gb.finish().unwrap().0.remove(0).1
    };
    let row = group(
        vec![vec![
            AggInput::Count(big.clone()),
            AggInput::Sum(big.clone()),
            AggInput::Avg(big.clone()),
        ]],
        64 * 1024,
    );
    assert_eq!(row[0], int(1));
    assert_eq!(row[1], text("9223372036854775808"));
    assert_eq!(row[2], JsonValue::Float(9_223_372_036_854_775_808.0));

    // A partial sum of one shard arrives as text, also when the state goes through a file.
    let mut inputs = vec![
        vec![AggInput::Sum(int(5)), AggInput::Avg(text("2.5"))],
        vec![AggInput::Sum(text("9223372036854775813")), AggInput::Avg(JsonValue::Bool(true))],
        vec![AggInput::Sum(JsonValue::Null), AggInput::Avg(JsonValue::Null)],
    ];
    assert_eq!(
        group(inputs.clone(), 64 * 1024),
        [text("9223372036854775818"), JsonValue::Float(1.75)]
    );
    inputs.push(vec![AggInput::Sum(text(&u128::MAX.to_string())), AggInput::Avg(int(0))]);
    assert_eq!(group(inputs, 64 * 1024)[0], JsonValue::Float(u128::MAX as f64));

    // A value that is not a number is an error, not a smaller total.
    for bad in [text("five"), JsonValue::Array(vec![int(1)])] {
        let mut gb = ExternalSpillGroupBy::new(&dir.0, 64 * 1024);
        assert!(gb.push(vec![int(1)], vec![AggInput::Sum(bad.clone())]).is_err());
        assert!(gb.push(vec![int(1)], vec![AggInput::Avg(bad)]).is_err());
    }

    // Merging shard results: a sum of any form counts in the average, and sorts by its value.
    let config = |aggs, order_by| {
        let mut cfg = DistributedSpillAggregatorConfig::new(
            &dir.0,
            1024 * 1024,
            vec![0],
            vec!["g".to_string()],
            aggs,
        );
        cfg.order_by = order_by;
        cfg
    };
    let mut avg = DistributedSpillAggregator::new(config(
        vec![DistributedAggSpec::partial_avg("a", 1, 2)],
        Vec::new(),
    ));
    avg.ingest_shard_rows(vec![
        vec![int(1), big.clone(), int(2)],
        vec![int(1), text("9223372036854775808"), int(2)],
    ])
    .unwrap();
    assert_eq!(
        avg.finish().unwrap().1,
        [[int(1), JsonValue::Float(4_611_686_018_427_387_904.0)]]
    );
    for (desc, want) in [(false, [6, 4, 1, 5, 2, 3]), (true, [3, 2, 5, 1, 4, 6])] {
        let spec = if desc { SortSpec::desc(1) } else { SortSpec::asc(1) };
        let mut sums = DistributedSpillAggregator::new(config(
            vec![DistributedAggSpec::raw("s", AggKind::Sum, 1)],
            vec![spec],
        ));
        sums.ingest_shard_rows(vec![
            vec![int(1), int(7)],
            vec![int(2), text("9223372036854775809")],
            vec![int(3), text("10000000000000000000")],
            vec![int(4), JsonValue::Float(-1.5)],
            vec![int(5), text("9223372036854775808")],
            vec![int(6), text("-9223372036854775809")],
        ])
        .unwrap();
        let (_, out, _) = sums.finish().unwrap();
        assert!(out.iter().all(|r| r.len() == 2), "{out:?}");
        let order: Vec<i64> = out.iter().map(|r| r[0].as_i64().unwrap()).collect();
        assert_eq!(order, want, "{out:?}");
    }
}

#[test]
fn cache_savings_use_model_or_caller_prices() {
    let (_dir, db) = open("kv_prices");
    db.ingest_spans(vec![Span {
        kind: SpanKind::Llm,
        model: "gpt-4o-mini".into(),
        input_tokens: 1_000_000,
        ..span(0)
    }])
    .unwrap();
    let wasted = |query: &str| {
        let resp = get(&db, "/api/v1/analytics/kv-cache", query);
        let body = String::from_utf8_lossy(&resp.body).into_owned();
        assert_eq!(resp.status, 200, "{query}: {body}");
        let cost = json::parse(&body).unwrap().get("wasted_miss_cost_usd").cloned();
        cost.and_then(|v| v.as_f64()).unwrap()
    };
    // 0.15 and 0.075 USD per million tokens for this model.
    assert!((wasted("") - 0.075).abs() < 1e-9);
    assert!((wasted("input_price=10&cached_price=4") - 6.0).abs() < 1e-9);
    // Prices that happen to be the defaults are still the caller's prices.
    assert!((wasted("input_price=3.0&cached_price=0.30") - 2.7).abs() < 1e-9);
    // Without a cached price the default is above this input price.
    assert_eq!(get(&db, "/api/v1/analytics/kv-cache", "input_price=0.15").status, 400);
}

#[test]
fn nested_array_literals_parse_and_flatten() {
    let (_dir, db) = open("pg_arrays");
    let sql = r#"SELECT 'a' = ANY('{"a" ,"b"}'::text[]), 'a' = ANY('{{a,b},{c,d}}'::text[]), 'd' = ANY('{ {a,b} , {c, "d" } }'::text[]), 'e' = ANY('{{a,b},{c,d}}'::text[])"#;
    let (yes, no) = (JsonValue::Bool(true), JsonValue::Bool(false));
    assert_eq!(rows(&db, sql), vec![vec![yes.clone(), yes.clone(), yes, no.clone()]]);
    let shown = |literal: &str, ty: &str| cell(&db, &format!("SELECT '{literal}'::{ty}"));
    let arr = JsonValue::Array;
    assert_eq!(shown("{}", "text[]"), arr(vec![]));
    assert_eq!(shown(r#"{1,NULL,"x\"y","NULL"}"#, "text[]"), arr(vec![
        text("1"),
        JsonValue::Null,
        text("x\"y"),
        text("NULL"),
    ]));
    assert_eq!(shown("{{1,2},{3,4}}", "int[]"), arr(vec![int(1), int(2), int(3), int(4)]));
    assert_eq!(
        shown("{{1,2},{3,4}}", "Array(Array(Int64))"),
        arr(vec![arr(vec![int(1), int(2)]), arr(vec![int(3), int(4)])])
    );
    for bad in [r#"{"a"x}"#, "{{a,b}", "{a}b}", "{{{{{{{a}}}}}}}"] {
        let e = err(&db, &format!("SELECT '{bad}'::text[]"));
        assert!(e.contains("malformed array literal"), "{bad}: {e}");
    }
    // Nesting is limited by the parser, not by the stack.
    let deep = format!("{}{}", "{".repeat(200_000), "}".repeat(200_000));
    assert!(err(&db, &format!("SELECT '{deep}'::text[]")).contains("too many dimensions"));
    in_log_entries(|level| {
        // Level 1 does not know this form of type name.
        if level >= 2 {
            assert_eq!(rows(&db, sql)[0], vec![no.clone(); 4], "level {level}");
        }
    });
}

#[test]
fn trajectory_diff_previews_show_stored_text() {
    let (_dir, db) = open("diff_preview");
    let (a, b) = (TraceId::new_random(), TraceId::new_random());
    let (c, d) = (TraceId::new_random(), TraceId::new_random());
    let call = |trace_id: TraceId, i: u32, tool: &str, args: &str| Span {
        trace_id,
        kind: SpanKind::Tool,
        tool_name: tool.into(),
        tool_args: args.into(),
        step_index: i,
        ..span(u64::from(i) * SEC)
    };
    let long = |trace_id: TraceId, i: u32, name: &str, word: &str| {
        let mut s = Span { trace_id, name: name.into(), step_index: i, ..span(u64::from(i) * SEC) };
        s.attributes.insert("input".into(), text(&format!("{word} ").repeat(600)));
        s
    };
    db.ingest_spans(vec![
        call(a, 0, "search", "{}"),
        call(a, 1, "edit_file", r#"{"path":"/src"}"#),
        call(b, 0, "search", "{}"),
        call(b, 1, "delete_file", r#"{"path":"/etc"}"#),
        long(c, 0, "plan", "same"),
        long(c, 1, "left", "alpha"),
        long(d, 0, "plan", "same"),
        long(d, 1, "right", "omega"),
    ])
    .unwrap();
    let previews = |x: TraceId, y: TraceId| -> Vec<String> {
        let sql = format!("DIFF TRAJECTORY '{}' AND '{}'", x.to_hex(), y.to_hex());
        let r = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        ["branch_a_div_preview", "branch_b_div_preview"]
            .iter()
            .map(|name| {
                let i = r.columns.iter().position(|c| c == name).unwrap();
                r.rows[0][i].as_str().unwrap_or("NULL").to_string()
            })
            .collect()
    };
    for flushed in [false, true] {
        if flushed {
            run(&db, "FLUSH");
        }
        let tools = previews(a, b);
        assert!(tools[0].contains("/src") && tools[1].contains("/etc"), "{flushed}: {tools:?}");
        let inputs = previews(c, d);
        assert!(
            inputs[0].starts_with("alpha alpha") && inputs[1].starts_with("omega omega"),
            "{flushed}: {inputs:?}"
        );
    }
}

#[test]
fn self_join_groups_only_by_group_by_keys() {
    let (_dir, db) = open("self_join_group");
    let trace_id = TraceId::new_random();
    let parent = Span { trace_id, name: "root".into(), ..span(0) };
    let child = |i: u64, name: &str| Span {
        trace_id,
        name: name.into(),
        parent_span_id: Some(parent.span_id),
        ..span(i)
    };
    let spans = vec![parent.clone(), child(1, "left"), child(2, "right")];
    db.ingest_spans(spans).unwrap();
    run(&db, "FLUSH");
    let sql = |extra: &str| {
        format!(
            "SELECT p.kind, c.name, count(*){extra} FROM spans AS c JOIN spans AS p ON c.trace_id = p.trace_id AND c.parent_span_id = p.span_id GROUP BY p.kind"
        )
    };
    let got = rows(&db, &sql(""));
    assert_eq!(got.len(), 1, "one row per GROUP BY key: {got:?}");
    assert_eq!(got[0][2], int(2));
    in_log_entries(|level| {
        let got = rows(&db, &sql(""));
        assert_eq!(got.len(), 2, "level {level}: {got:?}");
    });
}

#[test]
fn order_by_count_keeps_its_table_qualifier() {
    let (_dir, db) = open("order_by_count");
    run(&db, "CREATE TABLE usr (id Int64, note String) ENGINE = MergeTree ORDER BY id");
    run(&db, "CREATE TABLE ord (user_id Int64, note Nullable(String)) ENGINE = MergeTree ORDER BY user_id");
    run(&db, "INSERT INTO usr VALUES (1, 'a'), (2, 'b')");
    run(&db, "INSERT INTO ord VALUES (1, NULL), (1, NULL), (1, NULL), (2, 'z')");
    run(&db, "FLUSH");
    let sql = |key: &str| {
        format!(
            "SELECT u.id, COUNT(o.note) FROM usr u LEFT JOIN ord o ON u.id = o.user_id GROUP BY u.id ORDER BY {key} DESC LIMIT 1"
        )
    };
    assert_eq!(rows(&db, &sql("COUNT(u.note)")), vec![vec![int(1), int(0)]]);
    assert_eq!(rows(&db, &sql("COUNT(o.note)")), vec![vec![int(2), int(1)]]);
    in_log_entries(|level| {
        let got = rows(&db, &sql("COUNT(u.note)"));
        assert_eq!(got, vec![vec![int(2), int(1)]], "level {level}");
    });
}

#[test]
fn conversations_keep_the_ingested_trace_id() {
    let (_dir, db) = open("conversation_ids");
    let dashed = "550e8400-e29b-41d4-a716-446655440000";
    let row = format!(
        r#"{{"trace_id":"{dashed}","span_id":"00000000000000a1","name":"s","start_ns":{BASE_NS},"end_ns":{}}}"#,
        BASE_NS + 1_000
    );
    db.ingest_spans(vec![Span::from_json(&json::parse(&row).unwrap()).unwrap()]).unwrap();
    for flushed in [false, true] {
        if flushed {
            run(&db, "FLUSH");
        }
        assert_eq!(cell(&db, "SELECT trace_id FROM traces"), text(dashed));
        assert_eq!(cell(&db, "SELECT conversation_id FROM conversations"), text(dashed), "{flushed}");
        let count = format!("SELECT count() FROM conversations WHERE conversation_id = '{dashed}'");
        assert_eq!(cell(&db, &count), int(1), "{flushed}");
        let all = format!("{:?}", rows(&db, "SELECT * FROM conversations"));
        assert!(!all.contains("__trajectdb_raw"), "internal attribute in {all}");
        in_log_entries(|level| {
            let id = cell(&db, "SELECT conversation_id FROM conversations");
            assert_eq!(id, text(&dashed.replace('-', "")), "level {level}, {flushed}");
        });
    }
}

#[test]
fn delete_mark_lookup_errors_reach_the_caller() {
    let (dir, db) = open("tombstone_lookup");
    let trace_id = TraceId([7; 16]);
    let version = |v: i64, deleted: bool| {
        let mut s = Span {
            trace_id,
            span_id: SpanId([1; 8]),
            name: "s".into(),
            start_ns: BASE_NS,
            end_ns: BASE_NS + 1_000,
            ..Span::default()
        };
        s.attributes.insert("project_id".into(), text("p"));
        s.attributes.insert("_version".into(), int(v));
        if deleted {
            s.attributes.insert("is_deleted".into(), JsonValue::Bool(true));
        }
        s
    };
    db.ingest_spans(vec![version(1, false)]).unwrap();
    let hex = trace_id.to_hex();
    run(&db, &format!(
        "INSERT INTO scores (score_id, trace_id, name, value_num) VALUES ('sc', '{hex}', 'q', 0.5)"
    ));
    run(&db, "FLUSH");
    run(&db, "CREATE ROLE owner_su SUPERUSER API_KEY 'k_owner'");
    let admin = |sql: &str| {
        db.query_as_role(sql, Some("owner_su")).unwrap_or_else(|e| panic!("{sql}: {e}"));
    };
    admin("CREATE ROLE reader API_KEY 'k_reader'");
    admin("GRANT SELECT ON * TO reader");
    admin("CREATE POLICY p_spans ON spans FOR reader USING (project_id = 'p')");
    db.ingest_spans_lww(vec![version(5, true)]).unwrap();
    db.ingest_spans(vec![version(1, false)]).unwrap();
    run(&db, "FLUSH");

    let scores = format!("SELECT * FROM scores WHERE trace_id = '{hex}'");
    let seen = db.query_as_role(&scores, Some("reader")).unwrap().rows;
    assert!(seen.is_empty(), "the span of the score is deleted: {seen:?}");
    let run_file = std::fs::read_dir(dir.0.join("lww_tombstones"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "rrun"))
        .expect("the delete mark is in a run file after FLUSH");
    std::fs::write(run_file, b"damaged").unwrap();
    // Without the delete marks nobody can tell whether the span is live.
    assert!(db.query_as_role("SELECT * FROM spans", Some("reader")).is_err());
    let after = db.query_as_role(&scores, Some("reader")).map(|r| r.rows);
    assert!(after.is_err(), "the lookup error must reach the caller: {after:?}");
}

#[test]
fn column_alias_lists_apply_in_every_join_path() {
    let (_dir, db) = open("column_aliases");
    run(&db, "CREATE TABLE t (id Int64, other Int64) ENGINE = MergeTree ORDER BY id");
    run(&db, "CREATE TABLE u (id Int64, w Int64) ENGINE = MergeTree ORDER BY id");
    run(&db, "INSERT INTO t VALUES (1, 100)");
    run(&db, "INSERT INTO u VALUES (1, 5)");
    run(&db, "FLUSH");
    // `t AS a(other, id)` names the physical column `other` `id`: 100 joins nothing.
    let count = "SELECT COUNT(DISTINCT a.id) FROM t AS a(other, id) JOIN u AS b ON a.id = b.id";
    assert_eq!(rows(&db, count), rows(&db, &format!("{count} ORDER BY 1")));
    assert_eq!(cell(&db, count), int(0));
    let joined = "SELECT COUNT(DISTINCT a.id) FROM u AS a JOIN t AS b(other, id) ON a.id = b.id";
    assert_eq!(cell(&db, joined), int(0));
    let three = "SELECT COUNT(*) FROM u AS a JOIN t AS b(other, id) ON a.id = b.other JOIN u AS c ON c.id = b.id";
    assert_eq!(cell(&db, three), int(0));
    let left = "SELECT a.id, b.id FROM u AS a LEFT JOIN t AS b(other, id) ON a.id = b.other";
    assert_eq!(rows(&db, left), vec![vec![int(1), int(100)]]);
    let filtered = "SELECT b.id FROM u AS a JOIN t AS b(other, id) ON a.id = b.other WHERE b.id > 50";
    assert_eq!(rows(&db, filtered), vec![vec![int(100)]]);
    let none = "SELECT b.id FROM u AS a JOIN t AS b(other, id) ON a.id = b.other WHERE b.id < 50";
    assert!(rows(&db, none).is_empty());
    let sum = "SELECT b.w, SUM(a.id) FROM t AS a(other, id) JOIN u AS b ON a.other = b.id GROUP BY b.w";
    assert_eq!(rows(&db, sum), vec![vec![int(5), int(100)]]);
    in_log_entries(|level| {
        assert_eq!(cell(&db, count), int(1), "level {level}");
        assert_eq!(cell(&db, joined), int(1), "level {level}");
    });
}

#[test]
fn type_name_of_clock_functions() {
    let (_dir, db) = open("clock_types");
    let sql = "SELECT toTypeName(today()), toTypeName(yesterday()), toTypeName(now())";
    let want = vec![text("Date"), text("Date"), text("Int64")];
    assert_eq!(rows(&db, sql), vec![want]);
    in_log_entries(|level| {
        assert_eq!(rows(&db, sql), vec![vec![text("UInt64"); 3]], "level {level}");
    });
}

#[test]
fn generated_uuids_are_version_4() {
    let (_dir, db) = open("uuid_v4");
    let check = |v: &JsonValue| {
        let id = v.as_str().unwrap_or_default().to_string();
        let b = id.as_bytes();
        assert_eq!(b.len(), 36, "{id}");
        assert_eq!(b[14], b'4', "version of {id}");
        assert!(matches!(b[19], b'8' | b'9' | b'a' | b'b'), "variant of {id}");
        id
    };
    let mut seen = std::collections::HashSet::new();
    for _ in 0..100 {
        assert!(seen.insert(check(&cell(&db, "SELECT generateUUIDv4()"))));
    }
    run(&db, "CREATE TABLE g (n Int64, id String DEFAULT generateUUIDv4()) ENGINE = MergeTree ORDER BY n");
    for n in 0..20 {
        run(&db, &format!("INSERT INTO g (n) VALUES ({n})"));
    }
    for r in rows(&db, "SELECT id FROM g") {
        assert!(seen.insert(check(&r[0])));
    }
}
