use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arrow_array::{Float64Array, RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::storage::external_lake::ExternalAccessPolicy;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::lexer::SqlDialect;
use trajectdb::query::parser::parse_query_with_dialect;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra215_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_evals_parquet(path: &Path, rows: &[(&str, f64)]) {
    let schema = Arc::new(Schema::new(vec![
        Field::new("trace_id", DataType::Utf8, false),
        Field::new("score", DataType::Float64, false),
    ]));
    let tids = StringArray::from_iter_values(rows.iter().map(|(t, _)| *t));
    let scores = Float64Array::from_iter_values(rows.iter().map(|(_, s)| *s));
    let batch = RecordBatch::try_new(schema.clone(), vec![Arc::new(tids), Arc::new(scores)])
        .expect("build batch");
    let file = std::fs::File::create(path).expect("create parquet");
    let mut writer = ArrowWriter::try_new(file, schema, None).expect("parquet writer");
    writer.write(&batch).expect("write batch");
    writer.close().expect("close writer");
}

fn extract_readme_parquet_join_sql() -> String {
    let readme = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md"))
        .expect("read README.md");
    let lines: Vec<&str> = readme.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.contains("FROM spans AS s"))
        .expect("README must contain `FROM spans AS s`")
        - 1;
    let mut sql_lines = Vec::new();
    for line in &lines[start..] {
        if line.trim().starts_with("```") {
            break;
        }
        sql_lines.push(*line);
        if line.trim_end().ends_with(';') {
            break;
        }
    }
    sql_lines.join("\n")
}

#[test]
fn test_readme_parquet_join_parse_and_execute() {
    let readme_sql = extract_readme_parquet_join_sql();
    assert!(
        readme_sql.contains("s.TRAJECTORY"),
        "expected README SQL to contain s.TRAJECTORY, got:\n{readme_sql}"
    );

    // 1. Parse README SQL under both Standard and ClickHouse dialects
    parse_query_with_dialect(&readme_sql, SqlDialect::Standard)
        .expect("README Parquet JOIN SQL must parse under Standard dialect");
    parse_query_with_dialect(&readme_sql, SqlDialect::ClickHouse)
        .expect("README Parquet JOIN SQL must parse under ClickHouse dialect");

    // 2. Execution test with real Parquet file
    let dir = TempDirGuard::new("exec");
    let lake_dir = dir.path().join("evals");
    std::fs::create_dir_all(&lake_dir).unwrap();

    let trace_a = TraceId::from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    let trace_b = TraceId::from_hex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let a_hex = trace_a.to_hex();
    let b_hex = trace_b.to_hex();

    write_evals_parquet(
        &lake_dir.join("evals.parquet"),
        &[(&a_hex, 0.9), (&b_hex, 0.9)],
    );

    let cfg = DbConfig::new(dir.path().join("db"))
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_dir));
    let db = TrajectDb::open(cfg).unwrap();
    let base_ns = 1_700_000_000_000_000_000u64;
    db.ingest_spans(vec![
        // Trace A: AGENT -> TOOL(ERROR) >> LLM
        Span {
            trace_id: trace_a,
            span_id: SpanId::from_hex("0000000000000001").unwrap(),
            name: "agent".into(),
            kind: SpanKind::Agent,
            status: SpanStatus::Ok,
            model: "gpt-4o".into(),
            start_ns: base_ns,
            end_ns: base_ns + 1_000,
            ..Span::default()
        },
        Span {
            trace_id: trace_a,
            span_id: SpanId::from_hex("0000000000000002").unwrap(),
            name: "tool".into(),
            kind: SpanKind::Tool,
            status: SpanStatus::Error,
            model: "gpt-4o".into(),
            start_ns: base_ns + 2_000,
            end_ns: base_ns + 3_000,
            ..Span::default()
        },
        Span {
            trace_id: trace_a,
            span_id: SpanId::from_hex("0000000000000003").unwrap(),
            name: "llm".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: "gpt-4o".into(),
            start_ns: base_ns + 4_000,
            end_ns: base_ns + 5_000,
            ..Span::default()
        },
        // Trace B: AGENT -> TOOL(OK) >> LLM (lacks ERROR)
        Span {
            trace_id: trace_b,
            span_id: SpanId::from_hex("0000000000000011").unwrap(),
            name: "agent".into(),
            kind: SpanKind::Agent,
            status: SpanStatus::Ok,
            model: "gpt-4o".into(),
            start_ns: base_ns,
            end_ns: base_ns + 1_000,
            ..Span::default()
        },
        Span {
            trace_id: trace_b,
            span_id: SpanId::from_hex("0000000000000012").unwrap(),
            name: "tool".into(),
            kind: SpanKind::Tool,
            status: SpanStatus::Ok,
            model: "gpt-4o".into(),
            start_ns: base_ns + 2_000,
            end_ns: base_ns + 3_000,
            ..Span::default()
        },
        Span {
            trace_id: trace_b,
            span_id: SpanId::from_hex("0000000000000013").unwrap(),
            name: "llm".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: "gpt-4o".into(),
            start_ns: base_ns + 4_000,
            end_ns: base_ns + 5_000,
            ..Span::default()
        },
    ])
    .unwrap();

    let live_sql = readme_sql.replace("/data/lake/evals/", &lake_dir.to_string_lossy());
    let res = db.query(&live_sql).expect("README Parquet JOIN must execute");
    assert!(
        !res.rows.is_empty(),
        "README Parquet JOIN must return matching rows for trace A"
    );
    for row in &res.rows {
        assert_eq!(
            row[0],
            JsonValue::String(a_hex.clone()),
            "only trace A matches AGENT -> TOOL(ERROR) >> LLM"
        );
        assert_eq!(row[2], JsonValue::Float(0.9));
    }

    // 3. Qualified vs unqualified TRAJECTORY parity on spans
    let q_res = db
        .query("SELECT DISTINCT s.trace_id FROM spans AS s WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'")
        .unwrap();
    let u_res = db
        .query("SELECT DISTINCT trace_id FROM spans WHERE TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'")
        .unwrap();
    assert_eq!(q_res.rows, u_res.rows);
    assert_eq!(q_res.rows, vec![vec![JsonValue::String(a_hex)]]);

    // Unknown alias returns a clear error
    let err = db
        .query("SELECT s.trace_id FROM spans AS s WHERE x.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'")
        .expect_err("unknown alias x.TRAJECTORY must fail");
    assert!(
        err.to_string().contains("unknown table alias 'x'"),
        "expected clear unknown alias error, got: {err}"
    );

    // 4. Positive control: real column named `trajectory` still compares normally
    db.query("CREATE TABLE t (id Int64, trajectory String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t VALUES (1, 'x'), (2, 'y')").unwrap();
    let col_res = db
        .query("SELECT id FROM t AS s WHERE s.trajectory = 'x'")
        .unwrap();
    assert_eq!(col_res.rows, vec![vec![JsonValue::Int(1)]]);
}
