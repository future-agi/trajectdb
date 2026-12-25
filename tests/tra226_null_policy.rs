//! TRA-226: an RLS policy value of NULL (any case) must never match a span
//! whose attribute is missing, JSON null, or literal `"null"`, on any read path
//! (fast path, vectorized aggregation, entity rollup, row path, or linked tables).
//! It also checks ordering for a restricted role: the RLS filter runs before the
//! user predicate, so a hidden row whose value cannot be compared never errors
//! (span scan, custom and user table DML, and a registered lake table).

use std::collections::BTreeMap;
use std::path::PathBuf;
use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::external_lake::{ExternalAccessPolicy, ExternalTableFormat};
use trajectdb::{DbConfig, EvalScore, ScoreSource, Span, SpanId, TraceId, TrajectDb};

struct Temp(PathBuf);
impl Temp {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "tra226-null-{tag}-{}",
            SpanId::new_random().to_hex()
        )))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn span(n: u8, project: Option<JsonValue>) -> Span {
    let start_ns = 1_700_000_000_000_000_000 + u64::from(n);
    let mut s = Span {
        trace_id: TraceId([n; 16]),
        span_id: SpanId([n; 8]),
        start_ns,
        end_ns: start_ns + 1,
        name: format!("span-{n}"),
        user_id: format!("user-{n}"),
        ..Default::default()
    };
    if let Some(v) = project {
        s.attributes.insert("project_id".into(), v);
    }
    s
}

fn score(n: u8) -> EvalScore {
    EvalScore {
        score_id: format!("score-{n}"),
        trace_id: TraceId([n; 16]),
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.5),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: String::new(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: u64::from(n),
        version_ns: u64::from(n),
    }
}

fn count(db: &TrajectDb, sql: &str, role: Option<&str>) -> JsonValue {
    db.query_as_role(sql, role).unwrap().rows[0][0].clone()
}

#[test]
fn null_policy_value_never_matches_missing_or_null_attributes() {
    for literal in ["NULL", "null", "Null"] {
        let dir = Temp::new(literal);
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query("CREATE ROLE nullrole").unwrap();
        db.query("GRANT SELECT ON spans TO nullrole").unwrap();
        db.query("GRANT SELECT ON scores TO nullrole").unwrap();
        db.query("GRANT SELECT ON users TO nullrole").unwrap();
        db.query(&format!(
            "CREATE POLICY null_pol ON spans FOR nullrole USING (project_id = '{literal}')"
        ))
        .unwrap();

        // Missing attribute, JSON null, literal "null" text, and a real value.
        db.ingest_spans(vec![
            span(1, None),
            span(2, Some(JsonValue::Null)),
            span(3, Some(JsonValue::String("null".into()))),
            span(4, Some(JsonValue::String("alpha".into()))),
        ])
        .unwrap();
        for n in 1..=4 {
            db.put_score(score(n)).unwrap();
        }

        let check = |db: &TrajectDb, stage: &str| {
            assert_eq!(
                count(db, "SELECT count() FROM spans", Some("nullrole")),
                JsonValue::Int(0),
                "{literal} {stage}: count() over spans"
            );
            assert!(
                db.query_as_role("SELECT * FROM spans", Some("nullrole"))
                    .unwrap()
                    .rows
                    .is_empty(),
                "{literal} {stage}: SELECT * over spans"
            );
            assert_eq!(
                count(db, "SELECT count() FROM users", Some("nullrole")),
                JsonValue::Int(0),
                "{literal} {stage}: vectorized users rollup"
            );
            assert_eq!(
                count(db, "SELECT count() FROM scores", Some("nullrole")),
                JsonValue::Int(0),
                "{literal} {stage}: linked scores"
            );
            // Positive control: unscoped reader sees all 4 spans.
            assert_eq!(count(db, "SELECT count() FROM spans", None), JsonValue::Int(4));
        };
        check(&db, "memtable");
        db.flush().unwrap();
        check(&db, "after flush");
    }
}

#[test]
fn hidden_non_numeric_value_does_not_error_for_restricted_role() {
    let dir = Temp::new("ordering");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE ROLE scoped").unwrap();
    db.query("GRANT SELECT ON spans TO scoped").unwrap();
    db.query("CREATE POLICY scoped_pol ON spans FOR scoped USING (project_id = 'alpha')")
        .unwrap();

    let mut a = span(1, Some(JsonValue::String("alpha".into())));
    a.model = "7".into();
    let mut b = span(2, Some(JsonValue::String("beta".into())));
    b.model = "gpt-4o".into();
    db.ingest_spans(vec![a, b]).unwrap();

    let check = |db: &TrajectDb, stage: &str| {
        assert_eq!(
            count(db, "SELECT count() FROM spans WHERE model > 5", Some("scoped")),
            JsonValue::Int(1),
            "{stage}: restricted count() must skip the hidden non-numeric row"
        );
        assert_eq!(
            db.query_as_role("SELECT name FROM spans WHERE model > 5", Some("scoped"))
                .unwrap()
                .rows
                .len(),
            1,
            "{stage}: restricted SELECT must skip the hidden non-numeric row"
        );
        // Control: the same predicate errors when the non-numeric row is visible.
        let err = db
            .query_as_role("SELECT count() FROM spans WHERE model > 5", None)
            .expect_err("visible non-numeric model compared to a number must error");
        assert!(
            err.to_string().contains("22P02"),
            "{stage}: expected 22P02, got {err}"
        );
    };
    check(&db, "memtable");
    db.flush().unwrap();
    check(&db, "after flush");
}

fn text(v: &str) -> JsonValue {
    JsonValue::String(v.into())
}

fn restricted_role(name: &str, can_write: bool, tables: &[&str]) -> RoleDef {
    RoleDef {
        role_name: name.into(),
        is_superuser: false,
        can_write,
        can_admin: false,
        allowed_tables: tables.iter().map(|t| (*t).to_string()).collect(),
        api_key: None,
        created_ns: now_unix_nanos(),
    }
}

fn first_column(db: &TrajectDb, sql: &str) -> Vec<JsonValue> {
    db.query(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .rows
        .into_iter()
        .map(|row| row[0].clone())
        .collect()
}

fn affected_as(db: &TrajectDb, sql: &str, role: &str) -> JsonValue {
    db.query_as_role(sql, Some(role))
        .unwrap_or_else(|e| panic!("{sql} as {role}: {e}"))
        .rows[0][1]
        .clone()
}

#[test]
fn hidden_non_numeric_value_does_not_error_for_restricted_custom_and_user_table_dml() {
    let dir = Temp::new("dml");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.create_role(restricted_role("dml_scoped", true, &["*"]))
        .unwrap();
    // UPDATE and DELETE on a custom table require the caller to own it.
    db.query_as_role(
        "CREATE TABLE custom_labels (id String, tenant String, label String, note String) \
         ENGINE = MergeTree ORDER BY id",
        Some("dml_scoped"),
    )
    .unwrap();
    db.query("CREATE TABLE user_labels (id TEXT, tenant TEXT, label TEXT, note TEXT)")
        .unwrap();

    for (table, deleted_above_two) in [("custom_labels", 1), ("user_labels", 2)] {
        db.query(&format!(
            "INSERT INTO {table} VALUES ('a1', 'acme', '7', 'n'), ('a2', 'acme', '3', 'n'), \
             ('b1', 'beta', 'abc', 'n')"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE POLICY {table}_pol ON {table} FOR dml_scoped USING (tenant = 'acme')"
        ))
        .unwrap();

        // b1 is hidden from the role and its label cannot be compared with a number.
        assert_eq!(
            affected_as(
                &db,
                &format!("UPDATE {table} SET note = 'hit' WHERE label > 5"),
                "dml_scoped"
            ),
            JsonValue::Int(1),
            "{table}: restricted UPDATE"
        );
        assert_eq!(
            first_column(&db, &format!("SELECT id FROM {table} WHERE note = 'hit'")),
            [text("a1")],
            "{table}"
        );
        if table == "custom_labels" {
            assert_eq!(
                affected_as(
                    &db,
                    &format!("ALTER TABLE {table} DELETE WHERE label > 5"),
                    "dml_scoped"
                ),
                JsonValue::Int(1),
                "{table}: restricted ALTER TABLE DELETE"
            );
            assert_eq!(
                first_column(&db, &format!("SELECT id FROM {table} ORDER BY id")),
                [text("a2"), text("b1")],
                "{table}"
            );
        }
        assert_eq!(
            affected_as(
                &db,
                &format!("DELETE FROM {table} WHERE label > 2"),
                "dml_scoped"
            ),
            JsonValue::Int(deleted_above_two),
            "{table}: restricted DELETE"
        );
        assert_eq!(
            first_column(&db, &format!("SELECT id FROM {table} ORDER BY id")),
            [text("b1")],
            "{table}: the hidden row must survive"
        );

        // Control: the same predicate errors when the non-numeric row is visible.
        let err = db
            .query(&format!("DELETE FROM {table} WHERE label > 5"))
            .expect_err("visible non-numeric label compared to a number must error");
        assert!(
            err.to_string().contains("22P02"),
            "{table}: expected 22P02, got {err}"
        );
    }
}

#[test]
fn hidden_non_numeric_lake_value_does_not_error_for_restricted_role() {
    let dir = Temp::new("lake");
    let lake_root = dir.0.join("lake");
    let db_dir = dir.0.join("db");
    std::fs::create_dir_all(&lake_root).unwrap();
    std::fs::create_dir_all(&db_dir).unwrap();
    let pq_path = lake_root.join("labels.parquet");
    write_zstd_parquet_file(
        &pq_path,
        &["tenant_id".to_string(), "label".to_string()],
        &[
            vec![text("acme"), text("7")],
            vec![text("beta"), text("abc")],
        ],
    )
    .unwrap();

    let cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    let db = TrajectDb::open(cfg).unwrap();
    db.register_external_lake_table(
        "acme",
        "lake_labels",
        ExternalTableFormat::Parquet,
        &format!("file://{}", pq_path.display()),
        false,
        BTreeMap::new(),
    )
    .unwrap();
    db.create_role(restricted_role("lake_scoped", false, &["lake_labels"]))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "lake_pol".into(),
        table_name: "lake_labels".into(),
        role_name: "lake_scoped".into(),
        filter_column: "tenant_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // The policy column is selected so the loaded rows carry it for the RLS filter.
    let sql = "SELECT tenant_id, label FROM lake_labels WHERE label > 5";
    let res = db
        .query_as_role(sql, Some("lake_scoped"))
        .unwrap_or_else(|e| panic!("restricted lake query must skip the hidden row: {e}"));
    assert_eq!(res.rows, vec![vec![text("acme"), text("7")]]);

    // Control: an unrestricted caller sees the non-numeric row, and the same predicate errors.
    let err = db
        .query(sql)
        .expect_err("visible non-numeric label compared to a number must error");
    assert!(
        err.to_string().contains("22P02"),
        "expected 22P02, got {err}"
    );
}

/// Write `rows` as a Parquet file with a `tenant_id` text column and an `amount`
/// `Decimal(10, 2)` column; each amount is given in hundredths (1000 is 10.00).
fn write_decimal_parquet(path: &std::path::Path, rows: &[(&str, i128)]) {
    use arrow_array::builder::Decimal128Builder;
    use arrow_array::{RecordBatch, StringArray};
    use arrow_schema::{DataType, Field, Schema};
    use std::sync::Arc;

    let schema = Arc::new(Schema::new(vec![
        Field::new("tenant_id", DataType::Utf8, false),
        Field::new("amount", DataType::Decimal128(10, 2), false),
    ]));
    let tenants = StringArray::from_iter_values(rows.iter().map(|(t, _)| *t));
    let mut amounts = Decimal128Builder::with_capacity(rows.len())
        .with_data_type(DataType::Decimal128(10, 2));
    for (_, hundredths) in rows {
        amounts.append_value(*hundredths);
    }
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(tenants), Arc::new(amounts.finish())],
    )
    .expect("build batch");
    let file = std::fs::File::create(path).expect("create parquet");
    let mut writer =
        parquet::arrow::ArrowWriter::try_new(file, schema, None).expect("parquet writer");
    writer.write(&batch).expect("write batch");
    writer.close().expect("close writer");
}

fn cell_text(v: &JsonValue) -> String {
    match v {
        JsonValue::String(s) => s.clone(),
        JsonValue::Int(i) => i.to_string(),
        other => panic!("unexpected cell {other:?}"),
    }
}

/// A restricted role compares a quoted bound with a lake `Decimal` column as a number, exactly as
/// an unrestricted caller does, not as text (as text, '10.00' >= '5' is false). An invalid bound
/// fails with 22P02 for every caller, also when the role can see no row of the table.
#[test]
fn restricted_lake_reader_compares_decimal_bounds_as_numbers() {
    let dir = Temp::new("lake-decimal");
    let lake_root = dir.0.join("lake");
    let db_dir = dir.0.join("db");
    std::fs::create_dir_all(&lake_root).unwrap();
    std::fs::create_dir_all(&db_dir).unwrap();
    let amounts_path = lake_root.join("amounts.parquet");
    write_decimal_parquet(
        &amounts_path,
        &[("acme", 1000), ("acme", 500), ("acme", 499), ("beta", 2000)],
    );
    // No row of this table is visible to the restricted role.
    let hidden_path = lake_root.join("hidden_amounts.parquet");
    write_decimal_parquet(&hidden_path, &[("beta", 2000), ("beta", 100)]);

    let cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    let db = TrajectDb::open(cfg).unwrap();
    let tables = [
        ("lake_amounts", &amounts_path),
        ("lake_hidden_amounts", &hidden_path),
    ];
    for (table, path) in tables {
        db.register_external_lake_table(
            "acme",
            table,
            ExternalTableFormat::Parquet,
            &format!("file://{}", path.display()),
            false,
            BTreeMap::new(),
        )
        .unwrap();
    }
    db.create_role(restricted_role(
        "amount_scoped",
        false,
        &["lake_amounts", "lake_hidden_amounts"],
    ))
    .unwrap();
    for (table, _) in tables {
        db.create_policy(RlsPolicy {
            policy_name: format!("{table}_pol"),
            table_name: table.into(),
            role_name: "amount_scoped".into(),
            filter_column: "tenant_id".into(),
            filter_value: "acme".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    let rows = |table: &str, bound: &str, role: Option<&str>| -> Vec<String> {
        let sql = format!("SELECT tenant_id, amount FROM {table} WHERE amount >= {bound}");
        let mut out: Vec<String> = db
            .query_as_role(&sql, role)
            .unwrap_or_else(|e| panic!("{sql} as {role:?}: {e}"))
            .rows
            .iter()
            .map(|row| format!("{}:{}", cell_text(&row[0]), cell_text(&row[1])))
            .collect();
        out.sort();
        out
    };
    for bound in ["'5'", "'5.00'", "'4.995'", "5"] {
        assert_eq!(
            rows("lake_amounts", bound, Some("amount_scoped")),
            ["acme:10.00", "acme:5.00"],
            "restricted role, amount >= {bound}"
        );
        assert_eq!(
            rows("lake_amounts", bound, None),
            ["acme:10.00", "acme:5.00", "beta:20.00"],
            "unrestricted caller, amount >= {bound}"
        );
        assert!(
            rows("lake_hidden_amounts", bound, Some("amount_scoped")).is_empty(),
            "no row of lake_hidden_amounts is visible to the role"
        );
    }

    for table in ["lake_amounts", "lake_hidden_amounts"] {
        let sql = format!("SELECT tenant_id, amount FROM {table} WHERE amount >= 'abc'");
        for role in [None, Some("amount_scoped")] {
            let err = db
                .query_as_role(&sql, role)
                .expect_err("an invalid bound for a Decimal column must fail");
            assert!(
                err.to_string().contains("22P02"),
                "{table} as {role:?}: expected 22P02, got {err}"
            );
        }
    }
}

/// Write `rows` of `(tenant_id, seq, amount in hundredths)` as a Parquet file with at most
/// `rows_per_group` rows in each row group, so row-group statistics can prune.
fn write_grouped_parquet(
    path: &std::path::Path,
    rows: &[(&str, i64, i128)],
    rows_per_group: usize,
) {
    use arrow_array::builder::Decimal128Builder;
    use arrow_array::{ArrayRef, Int64Array, RecordBatch, StringArray};
    use arrow_schema::{DataType, Field, Schema};
    use parquet::file::properties::WriterProperties;
    use std::sync::Arc;

    let schema = Arc::new(Schema::new(vec![
        Field::new("tenant_id", DataType::Utf8, false),
        Field::new("seq", DataType::Int64, false),
        Field::new("amount", DataType::Decimal128(10, 2), false),
    ]));
    let tenants = StringArray::from_iter_values(rows.iter().map(|(t, _, _)| *t));
    let seqs = Int64Array::from_iter_values(rows.iter().map(|(_, s, _)| *s));
    let mut amounts = Decimal128Builder::with_capacity(rows.len())
        .with_data_type(DataType::Decimal128(10, 2));
    for (_, _, hundredths) in rows {
        amounts.append_value(*hundredths);
    }
    let columns: Vec<ArrayRef> = vec![
        Arc::new(tenants),
        Arc::new(seqs),
        Arc::new(amounts.finish()),
    ];
    let batch = RecordBatch::try_new(schema.clone(), columns).expect("build batch");
    let props = WriterProperties::builder()
        .set_max_row_group_row_count(Some(rows_per_group))
        .build();
    let file = std::fs::File::create(path).expect("create parquet");
    let mut writer =
        parquet::arrow::ArrowWriter::try_new(file, schema, Some(props)).expect("parquet writer");
    writer.write(&batch).expect("write batch");
    writer.close().expect("close writer");
}

/// A scan with a row policy pushes the caller's predicate into the scan and prunes row groups
/// exactly as the same scan without a policy does. Row-group statistics prune the `Int64` bound.
/// They are not used for `Decimal` columns for any caller, so the quoted `Decimal` bound checks
/// only that both callers prune the same number of row groups and get exact results.
#[test]
fn restricted_lake_scan_prunes_row_groups_like_an_unrestricted_scan() {
    use trajectdb::storage::external_lake::ExternalPredicate;

    let dir = Temp::new("lake-pruning");
    let lake_root = dir.0.join("lake");
    let db_dir = dir.0.join("db");
    std::fs::create_dir_all(&lake_root).unwrap();
    std::fs::create_dir_all(&db_dir).unwrap();
    let path = lake_root.join("grouped_amounts.parquet");
    // Three row groups: seq 1-2, 3-4 and 5-6.
    write_grouped_parquet(
        &path,
        &[
            ("acme", 1, 100),
            ("beta", 2, 200),
            ("acme", 3, 500),
            ("acme", 4, 1000),
            ("beta", 5, 2000),
            ("acme", 6, 1500),
        ],
        2,
    );
    let cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    let db = TrajectDb::open(cfg).unwrap();
    db.register_external_lake_table(
        "acme",
        "lake_grouped",
        ExternalTableFormat::Parquet,
        &format!("file://{}", path.display()),
        false,
        BTreeMap::new(),
    )
    .unwrap();

    let policy = vec![("tenant_id".to_string(), "acme".to_string())];
    let scan = |pred: &ExternalPredicate, row_policy: &[(String, String)]| {
        let res = db
            .scan_registered_external_table_with_row_policy(
                "lake_grouped",
                "default",
                true,
                None,
                None,
                Some(pred),
                row_policy,
                None,
            )
            .unwrap_or_else(|e| panic!("{pred:?} with policy {row_policy:?}: {e}"));
        let mut rows: Vec<String> = res
            .rows
            .iter()
            .map(|row| format!("{}:{}", cell_text(&row[0]), cell_text(&row[2])))
            .collect();
        rows.sort();
        (rows, res.stats)
    };

    let by_seq = ExternalPredicate::ge("seq", JsonValue::Int(5));
    let (all_rows, all_stats) = scan(&by_seq, &[]);
    let (restricted_rows, restricted_stats) = scan(&by_seq, &policy);
    assert_eq!(all_rows, ["acme:15.00", "beta:20.00"]);
    assert_eq!(restricted_rows, ["acme:15.00"]);
    assert_eq!(all_stats.row_groups_total, 3);
    assert_eq!(all_stats.row_groups_pruned, 2, "{all_stats:?}");
    assert_eq!(restricted_stats.row_groups_total, all_stats.row_groups_total);
    assert_eq!(
        restricted_stats.row_groups_pruned, all_stats.row_groups_pruned,
        "a row policy must not stop row-group pruning: {restricted_stats:?}"
    );

    let by_amount = ExternalPredicate::ge("amount", JsonValue::String("15".into()));
    let (all_rows, all_stats) = scan(&by_amount, &[]);
    let (restricted_rows, restricted_stats) = scan(&by_amount, &policy);
    assert_eq!(all_rows, ["acme:15.00", "beta:20.00"]);
    assert_eq!(restricted_rows, ["acme:15.00"]);
    assert_eq!(restricted_stats.row_groups_total, all_stats.row_groups_total);
    assert_eq!(
        restricted_stats.row_groups_pruned, all_stats.row_groups_pruned,
        "{restricted_stats:?} vs {all_stats:?}"
    );
}

/// POST `body` to the ClickHouse HTTP endpoint at `target` with a bearer key. Returns the status
/// and the body.
fn http_post(addr: &str, target: &str, key: &str, body: &str) -> (u16, String) {
    use std::io::{Read, Write};

    let mut s = std::net::TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(std::time::Duration::from_secs(30))).unwrap();
    let req = format!(
        "POST {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer {key}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").expect("HTTP response head");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("HTTP status");
    (status, rest.to_string())
}

fn pg_write(s: &mut std::net::TcpStream, tag: u8, payload: &[u8]) {
    use std::io::Write;

    s.write_all(&[tag]).unwrap();
    s.write_all(&((payload.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(payload).unwrap();
}

fn pg_read(s: &mut std::net::TcpStream) -> (u8, Vec<u8>) {
    use std::io::Read;

    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("read PGwire message header");
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    s.read_exact(&mut body).expect("read PGwire message body");
    (hdr[0], body)
}

/// Open a PGwire session as `user`, answering a cleartext password request with `password`.
fn pg_login(addr: &str, user: &str, password: &str) -> std::net::TcpStream {
    use std::io::Write;

    let mut s = std::net::TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(std::time::Duration::from_secs(30))).unwrap();
    let mut startup = 196_608u32.to_be_bytes().to_vec();
    startup.extend_from_slice(format!("user\0{user}\0database\0trajectdb\0\0").as_bytes());
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(&startup).unwrap();
    loop {
        match pg_read(&mut s) {
            (b'R', body) if body.get(..4) == Some(&3u32.to_be_bytes()[..]) => {
                pg_write(&mut s, b'p', format!("{password}\0").as_bytes());
            }
            (b'E', body) => panic!("PGwire login failed: {}", String::from_utf8_lossy(&body)),
            (b'Z', _) => return s,
            _ => {}
        }
    }
}

/// Run `sql` with one text-format parameter of type `oid` through the extended query protocol.
/// Returns the rows, each as its text cells joined with `:` and sorted, or the error's SQLSTATE.
fn pg_query_with_param(
    s: &mut std::net::TcpStream,
    sql: &str,
    oid: u32,
    value: &str,
) -> Result<Vec<String>, String> {
    let mut parse = vec![0u8];
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&1u16.to_be_bytes());
    parse.extend_from_slice(&oid.to_be_bytes());
    pg_write(s, b'P', &parse);
    // Unnamed portal and statement, one text parameter, text results.
    let mut bind = vec![0u8, 0u8];
    bind.extend_from_slice(&1u16.to_be_bytes());
    bind.extend_from_slice(&0i16.to_be_bytes());
    bind.extend_from_slice(&1u16.to_be_bytes());
    bind.extend_from_slice(&(value.len() as i32).to_be_bytes());
    bind.extend_from_slice(value.as_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    pg_write(s, b'B', &bind);
    let mut execute = vec![0u8];
    execute.extend_from_slice(&0u32.to_be_bytes());
    pg_write(s, b'E', &execute);
    pg_write(s, b'S', &[]);

    let mut rows = Vec::new();
    let mut error = None;
    loop {
        let (tag, body) = pg_read(s);
        match tag {
            b'D' => {
                let n = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2;
                let mut cells = Vec::with_capacity(n);
                for _ in 0..n {
                    let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if len < 0 {
                        cells.push("NULL".to_string());
                    } else {
                        let end = pos + len as usize;
                        cells.push(String::from_utf8_lossy(&body[pos..end]).to_string());
                        pos = end;
                    }
                }
                rows.push(cells.join(":"));
            }
            b'E' => {
                error = Some(
                    body.split(|&b| b == 0)
                        .find_map(|field| field.strip_prefix(b"C"))
                        .map(|code| String::from_utf8_lossy(code).to_string())
                        .unwrap_or_default(),
                );
            }
            b'Z' => break,
            _ => {}
        }
    }
    match error {
        Some(code) => Err(code),
        None => {
            rows.sort();
            Ok(rows)
        }
    }
}

/// The parameter forms reach the lake scan the same way as a quoted bound in the SQL text: an
/// HTTP `%(min)s` parameter and PGwire parameters typed as numeric (OID 1700), text (25) or
/// unspecified (0) compare exactly with a `Decimal` column for a restricted role, and an invalid
/// bound fails with 22P02.
#[test]
fn restricted_lake_reader_decimal_bounds_from_http_and_pgwire_parameters() {
    use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
    use trajectdb::server::pgwire::{PgAuthMode, PgWireConfig, spawn_pgwire_server_with_config};

    let dir = Temp::new("lake-decimal-params");
    let lake_root = dir.0.join("lake");
    let db_dir = dir.0.join("db");
    std::fs::create_dir_all(&lake_root).unwrap();
    std::fs::create_dir_all(&db_dir).unwrap();
    let amounts_path = lake_root.join("amounts.parquet");
    write_decimal_parquet(
        &amounts_path,
        &[("acme", 1000), ("acme", 500), ("acme", 499), ("beta", 2000)],
    );

    let mut cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    const READER_KEY: &str = "lake-amount-reader-key";
    cfg.api_keys = vec!["lake-admin-key".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.register_external_lake_table(
        "acme",
        "lake_amounts",
        ExternalTableFormat::Parquet,
        &format!("file://{}", amounts_path.display()),
        false,
        BTreeMap::new(),
    )
    .unwrap();
    let mut role = restricted_role("amount_reader", false, &["lake_amounts"]);
    role.api_key = Some(READER_KEY.into());
    db.create_role(role).unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "lake_amounts_reader_pol".into(),
        table_name: "lake_amounts".into(),
        role_name: "amount_reader".into(),
        filter_column: "tenant_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let sql = "SELECT tenant_id, amount FROM lake_amounts WHERE amount >= %(min)s FORMAT TabSeparated";
    let (status, body) = http_post(&http.addr, "/?param_min=5", READER_KEY, sql);
    assert_eq!(status, 200, "{body}");
    let mut lines: Vec<String> = body
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.replace('\t', ":"))
        .collect();
    lines.sort();
    assert_eq!(lines, ["acme:10.00", "acme:5.00"], "HTTP %(min)s = '5'");
    let (status, body) = http_post(&http.addr, "/?param_min=abc", READER_KEY, sql);
    assert_ne!(status, 200, "{body}");
    assert!(body.contains("22P02"), "HTTP %(min)s = 'abc': {body}");
    http.stop();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    let mut session = pg_login(&pg.addr, "amount_reader", READER_KEY);
    let sql = "SELECT tenant_id, amount FROM lake_amounts WHERE amount >= $1";
    for oid in [1700, 25, 0] {
        assert_eq!(
            pg_query_with_param(&mut session, sql, oid, "5"),
            Ok(vec!["acme:10.00".to_string(), "acme:5.00".to_string()]),
            "PGwire parameter '5' as OID {oid}"
        );
        assert_eq!(
            pg_query_with_param(&mut session, sql, oid, "abc"),
            Err("22P02".to_string()),
            "PGwire parameter 'abc' as OID {oid}"
        );
    }
    drop(session);
    pg.stop();
}

/// A policy whose comparison is NULL for a row hides that row, as in PostgreSQL: an unquoted
/// `NULL` value hides every row, and a row without the policy column is never visible.
#[test]
fn policy_that_evaluates_to_null_hides_the_row() {
    let dir = Temp::new("null-expr");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE ROLE unquoted_null").unwrap();
    db.query("GRANT SELECT ON spans TO unquoted_null").unwrap();
    db.query("CREATE POLICY unquoted_null_pol ON spans FOR unquoted_null USING (project_id = NULL)")
        .unwrap();
    db.query("CREATE ROLE alpha_reader").unwrap();
    db.query("GRANT SELECT ON spans TO alpha_reader").unwrap();
    db.query("CREATE POLICY alpha_pol ON spans FOR alpha_reader USING (project_id = 'alpha')")
        .unwrap();

    db.ingest_spans(vec![
        span(1, Some(text("alpha"))),
        span(2, None),
        span(3, Some(JsonValue::Null)),
        span(4, Some(text("beta"))),
    ])
    .unwrap();

    let check = |db: &TrajectDb, stage: &str| {
        assert_eq!(
            count(db, "SELECT count() FROM spans", Some("unquoted_null")),
            JsonValue::Int(0),
            "{stage}: an unquoted NULL policy value hides every row"
        );
        assert!(
            db.query_as_role("SELECT name FROM spans", Some("unquoted_null"))
                .unwrap()
                .rows
                .is_empty(),
            "{stage}: SELECT under an unquoted NULL policy value"
        );
        assert_eq!(
            count(db, "SELECT count() FROM spans", Some("alpha_reader")),
            JsonValue::Int(1),
            "{stage}: rows without the policy column or with a NULL value stay hidden"
        );
        let names = db
            .query_as_role("SELECT name FROM spans", Some("alpha_reader"))
            .unwrap()
            .rows;
        assert_eq!(names, vec![vec![text("span-1")]], "{stage}");
        // Callers without a policy are unaffected.
        assert_eq!(count(db, "SELECT count() FROM spans", None), JsonValue::Int(4));
    };
    check(&db, "memtable");
    db.flush().unwrap();
    check(&db, "after flush");
}

#[test]
fn from_column_aliases_evaluate_row_policy_on_stored_columns() {
    use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
    use trajectdb::server::pgwire::{PgAuthMode, PgWireConfig, spawn_pgwire_server_with_config};

    let dir = Temp::new("from-col-alias-rls");
    let lake_root = dir.0.join("lake");
    let db_dir = dir.0.join("db");
    std::fs::create_dir_all(&lake_root).unwrap();
    std::fs::create_dir_all(&db_dir).unwrap();

    let pq_path = lake_root.join("src_lake.parquet");
    write_zstd_parquet_file(
        &pq_path,
        &["tenant".to_string(), "v".to_string()],
        &[
            vec![text("acme"), text("x")],
            vec![text("beta"), text("acme")],
        ],
    )
    .unwrap();

    let mut cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    cfg.enable_query_cache = false;
    cfg.api_keys = vec!["alias-admin-key".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // 1. MergeTree (default allow_extra_columns = 1)
    db.query("CREATE TABLE src_mt (tenant String, v String) ENGINE = MergeTree ORDER BY tenant")
        .unwrap();
    db.query("INSERT INTO src_mt VALUES ('acme', 'x'), ('beta', 'acme')")
        .unwrap();
    db.custom_tables().flush_table("src_mt").unwrap();

    // 2. MergeTree with allow_extra_columns = 0
    db.query(
        "CREATE TABLE src_mt_fixed (tenant String, v String) ENGINE = MergeTree ORDER BY tenant SETTINGS allow_extra_columns = 0",
    )
    .unwrap();
    db.query("INSERT INTO src_mt_fixed VALUES ('acme', 'x'), ('beta', 'acme')")
        .unwrap();
    db.custom_tables().flush_table("src_mt_fixed").unwrap();

    // 3. Relational table (no ENGINE)
    db.query("CREATE TABLE src_rel (tenant TEXT, v TEXT)").unwrap();
    db.query("INSERT INTO src_rel VALUES ('acme', 'x'), ('beta', 'acme')")
        .unwrap();

    // 4. External lake Parquet table
    db.register_external_lake_table(
        "acme",
        "src_lake",
        ExternalTableFormat::Parquet,
        &format!("file://{}", pq_path.display()),
        false,
        BTreeMap::new(),
    )
    .unwrap();

    // 5-7. Snapshot MV, live view, and incremental MV over a policy-free base table,
    // with row policies declared directly on each view.
    db.query("CREATE TABLE base_free (tenant String, v String) ENGINE = MergeTree ORDER BY tenant")
        .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW mv_inc ENGINE = AggregatingMergeTree() ORDER BY tenant AS SELECT tenant, v, countState() AS c FROM base_free GROUP BY tenant, v",
    )
    .unwrap();
    db.query("INSERT INTO base_free VALUES ('acme', 'x'), ('beta', 'acme')")
        .unwrap();
    db.query("CREATE MATERIALIZED VIEW mv_snap AS SELECT tenant, v FROM base_free")
        .unwrap();
    db.query("CREATE VIEW v_live AS SELECT tenant, v FROM base_free")
        .unwrap();

    let mut role = restricted_role(
        "alias_reader",
        false,
        &[
            "src_mt",
            "src_mt_fixed",
            "src_rel",
            "src_lake",
            "base_free",
            "mv_snap",
            "v_live",
            "mv_inc",
        ],
    );
    role.api_key = Some("alias-reader-key".into());
    db.create_role(role).unwrap();

    for tbl in [
        "src_mt",
        "src_mt_fixed",
        "src_rel",
        "src_lake",
        "mv_snap",
        "v_live",
        "mv_inc",
    ] {
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{tbl}"),
            table_name: tbl.into(),
            role_name: "alias_reader".into(),
            filter_column: "tenant".into(),
            filter_value: "acme".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    let expected_two = vec![vec![text("acme"), text("x")]];
    for tbl in ["src_mt", "src_mt_fixed", "src_rel", "src_lake", "mv_snap", "v_live"] {
        let res = db
            .query_as_role(
                &format!("SELECT * FROM {tbl} AS x(z, tenant)"),
                Some("alias_reader"),
            )
            .unwrap();
        assert_eq!(res.columns, vec!["z", "tenant"], "{tbl}: columns");
        assert_eq!(
            res.rows, expected_two,
            "{tbl}: row policy must evaluate stored `tenant` before FROM alias rename"
        );
    }

    let inc_res = db
        .query_as_role(
            "SELECT * FROM mv_inc AS x(z, tenant, c)",
            Some("alias_reader"),
        )
        .unwrap();
    assert_eq!(inc_res.columns, vec!["z", "tenant", "c"]);
    assert_eq!(
        inc_res.rows,
        vec![vec![text("acme"), text("x"), JsonValue::Int(1)]],
        "mv_inc: row policy must evaluate stored `tenant` before FROM alias rename"
    );

    // HTTP and PGwire checks on the same query.
    let http_srv =
        spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let (status, body) = http_post(
        &http_srv.addr,
        "/api/v1/query",
        "alias-reader-key",
        r#"{"query":"SELECT * FROM src_mt AS x(z, tenant)"}"#,
    );
    assert_eq!(status, 200, "HTTP query failed: {body}");
    let parsed = trajectdb::codec::json::parse(&body).unwrap();
    let mut expected_http_row = BTreeMap::new();
    expected_http_row.insert("z".into(), text("acme"));
    expected_http_row.insert("tenant".into(), text("x"));
    assert_eq!(
        parsed.get("rows").and_then(|v| v.as_array()).map(|s| s.to_vec()),
        Some(vec![JsonValue::Object(expected_http_row)]),
        "HTTP: row policy must evaluate stored `tenant` before FROM alias rename: {body}"
    );
    let (ch_status, ch_body) = http_post(
        &http_srv.addr,
        "/",
        "alias-reader-key",
        "SELECT * FROM src_mt AS x(z, tenant) FORMAT TabSeparated",
    );
    assert_eq!(ch_status, 200, "ClickHouse HTTP query failed: {ch_body}");
    assert_eq!(
        ch_body.trim(),
        "acme\tx",
        "ClickHouse HTTP: row policy must evaluate stored `tenant` before FROM alias rename"
    );
    http_srv.stop();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg_srv = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    let mut pg = pg_login(&pg_srv.addr, "alias_reader", "alias-reader-key");
    let pg_rows = pg_query_with_param(
        &mut pg,
        "SELECT * FROM src_mt AS x(z, tenant) WHERE z <> $1",
        25,
        "none",
    )
    .expect("PGwire query must succeed");
    assert_eq!(
        pg_rows,
        vec!["acme:x".to_string()],
        "PGwire: row policy must evaluate stored `tenant` before FROM alias rename"
    );
    drop(pg);
    pg_srv.stop();
}

#[test]
fn join_column_aliases_evaluate_row_policy_on_stored_columns() {
    let dir = Temp::new("join-col-alias-rls");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE one (k TEXT)").unwrap();
    db.query("INSERT INTO one VALUES ('acme'), ('x')").unwrap();
    db.query("CREATE TABLE src (tenant TEXT, v TEXT)").unwrap();
    db.query("INSERT INTO src VALUES ('acme', 'x'), ('beta', 'acme')")
        .unwrap();

    db.create_role(restricted_role("join_reader", false, &["one", "src"]))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_join_src".into(),
        table_name: "src".into(),
        role_name: "join_reader".into(),
        filter_column: "tenant".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let res = db
        .query_as_role(
            "SELECT x.z FROM one JOIN src AS x(z, tenant) ON one.k = x.tenant",
            Some("join_reader"),
        )
        .unwrap();
    assert_eq!(
        res.rows,
        vec![vec![text("acme")]],
        "JOIN side row policy must evaluate stored `tenant` before alias rename"
    );
}

#[test]
fn integer_table_from_column_aliases_evaluate_row_policy_on_stored_columns() {
    let dir = Temp::new("int-col-alias-rls");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE t_int_mt (org_id Int64, is_active Int64, amount Int64) ENGINE = MergeTree ORDER BY org_id",
    )
    .unwrap();
    db.query("INSERT INTO t_int_mt VALUES (1, 0, 10), (2, 1, 20)")
        .unwrap();
    db.custom_tables().flush_table("t_int_mt").unwrap();

    db.query("CREATE TABLE t_int_rel (org_id INT, is_active INT, amount INT)")
        .unwrap();
    db.query("INSERT INTO t_int_rel VALUES (1, 0, 10), (2, 1, 20)")
        .unwrap();

    db.create_role(restricted_role("int_reader", false, &["t_int_mt", "t_int_rel"]))
        .unwrap();
    for tbl in ["t_int_mt", "t_int_rel"] {
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{tbl}"),
            table_name: tbl.into(),
            role_name: "int_reader".into(),
            filter_column: "org_id".into(),
            filter_value: "1".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    let expected = vec![vec![
        JsonValue::Int(1),
        JsonValue::Int(0),
        JsonValue::Int(10),
    ]];
    for tbl in ["t_int_mt", "t_int_rel"] {
        let res = db
            .query_as_role(
                &format!("SELECT * FROM {tbl} AS x(real_org, org_id, amount)"),
                Some("int_reader"),
            )
            .unwrap();
        assert_eq!(
            res.rows, expected,
            "{tbl}: integer table row policy must evaluate stored `org_id` before alias rename"
        );
    }
}

#[test]
fn wildcard_policy_on_aliased_cte_and_views_preserves_own_rows() {
    let dir = Temp::new("wildcard-alias-guard");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE ledger (tenant String, v String) ENGINE = MergeTree ORDER BY tenant")
        .unwrap();
    db.query("INSERT INTO ledger VALUES ('acme', 'x'), ('beta', 'y')")
        .unwrap();
    db.query("CREATE VIEW v_live_star AS SELECT tenant AS t, v FROM ledger")
        .unwrap();
    db.query("CREATE MATERIALIZED VIEW mv_snap_star AS SELECT tenant AS t, v FROM ledger")
        .unwrap();

    db.create_role(restricted_role(
        "star_reader",
        false,
        &["ledger", "v_live_star", "mv_snap_star"],
    ))
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_star_tenant".into(),
        table_name: "*".into(),
        role_name: "star_reader".into(),
        filter_column: "tenant".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let expected = vec![vec![text("acme"), text("x")]];
    let cte = db
        .query_as_role(
            "WITH c AS (SELECT tenant AS t, v FROM ledger) SELECT * FROM c AS x(tenant, v)",
            Some("star_reader"),
        )
        .unwrap();
    assert_eq!(cte.rows, expected, "CTE aliased back to wildcard policy column must preserve own row");

    let live = db
        .query_as_role(
            "SELECT * FROM v_live_star AS x(tenant, v)",
            Some("star_reader"),
        )
        .unwrap();
    assert_eq!(live.rows, expected, "live view aliased back to wildcard policy column must preserve own row");

    let snap = db
        .query_as_role(
            "SELECT * FROM mv_snap_star AS x(tenant, v)",
            Some("star_reader"),
        )
        .unwrap();
    assert_eq!(snap.rows, expected, "snapshot view aliased back to wildcard policy column must preserve own row");
}
