//! Regression tests ensuring `WHERE TRAJECTORY` evaluates only over spans visible
//! under the caller's active RLS policies across both `spans` and `traces` queries,
//! in the memtable, after flush, and with mixed flushed/memtable storage.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;
use trajectdb::codec::json::JsonValue;
use trajectdb::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::pgwire::{PgAuthMode, PgWireConfig, spawn_pgwire_server_with_config};
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tdb_traj_rls_{tag}_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[allow(clippy::too_many_arguments)]
fn make_span(
    trace_id: TraceId,
    span_byte: u8,
    step_index: u32,
    start_ns: u64,
    kind: SpanKind,
    name: &str,
    tool_name: &str,
    status: SpanStatus,
    project_id: &str,
    tenant_id: &str,
) -> Span {
    let mut sp = Span {
        trace_id,
        span_id: SpanId([span_byte; 8]),
        step_index,
        start_ns,
        end_ns: start_ns + 1_000_000,
        kind,
        name: name.into(),
        tool_name: tool_name.into(),
        status,
        ..Default::default()
    };
    sp.attributes
        .insert("project_id".into(), JsonValue::String(project_id.into()));
    sp.attributes
        .insert("tenant_id".into(), JsonValue::String(tenant_id.into()));
    sp
}

fn row_count(db: &TrajectDb, sql: &str, role: Option<&str>) -> usize {
    db.query_as_role(sql, role)
        .unwrap_or_else(|e| panic!("query failed (role={role:?}): {sql}: {e}"))
        .rows
        .len()
}

fn assert_trajectory_rls_visibility(db: &TrajectDb, stage: &str) {
    for role in ["ta", "tt"] {
        assert_eq!(
            row_count(
                db,
                "SELECT span_id FROM spans WHERE TRAJECTORY 'TOOL(payroll)'",
                Some(role),
            ),
            0,
            "{stage} role={role}: spans TOOL(payroll) must not match hidden span"
        );
        assert_eq!(
            row_count(
                db,
                "SELECT trace_id FROM traces WHERE TRAJECTORY 'TOOL(payroll)'",
                Some(role),
            ),
            0,
            "{stage} role={role}: traces TOOL(payroll) must not match hidden span"
        );
        assert_eq!(
            row_count(
                db,
                "SELECT span_id FROM spans WHERE TRAJECTORY 'TOOL(ERROR)'",
                Some(role),
            ),
            0,
            "{stage} role={role}: spans TOOL(ERROR) must not match hidden span"
        );
        assert_eq!(
            row_count(
                db,
                "SELECT trace_id FROM traces WHERE TRAJECTORY 'TOOL(ERROR)'",
                Some(role),
            ),
            0,
            "{stage} role={role}: traces TOOL(ERROR) must not match hidden span"
        );
        assert_eq!(
            row_count(
                db,
                "SELECT span_id FROM spans WHERE TRAJECTORY 'LLM -> LLM'",
                Some(role),
            ),
            2,
            "{stage} role={role}: spans LLM -> LLM must match visible adjacent LLMs"
        );
        assert_eq!(
            row_count(
                db,
                "SELECT trace_id FROM traces WHERE TRAJECTORY 'LLM -> LLM'",
                Some(role),
            ),
            1,
            "{stage} role={role}: traces LLM -> LLM must match visible adjacent LLMs"
        );
        assert_eq!(
            row_count(
                db,
                "SELECT s.span_id FROM spans s WHERE s.TRAJECTORY 'TOOL(payroll)'",
                Some(role),
            ),
            0,
            "{stage} role={role}: aliased spans TOOL(payroll) must not match hidden span"
        );
        assert_eq!(
            row_count(
                db,
                "SELECT s.span_id FROM spans s WHERE s.TRAJECTORY 'LLM -> LLM'",
                Some(role),
            ),
            2,
            "{stage} role={role}: aliased spans LLM -> LLM must match visible adjacent LLMs"
        );
        assert_eq!(
            row_count(
                db,
                "SELECT span_id FROM spans WHERE NOT TRAJECTORY 'TOOL(payroll)'",
                Some(role),
            ),
            2,
            "{stage} role={role}: spans NOT TOOL(payroll) must return visible spans"
        );
        assert_eq!(
            row_count(
                db,
                "SELECT trace_id FROM traces WHERE NOT TRAJECTORY 'TOOL(payroll)'",
                Some(role),
            ),
            1,
            "{stage} role={role}: traces NOT TOOL(payroll) must return trace"
        );
    }

    // Admin sees all 3 spans in their true order: LLM -> TOOL(payroll-export, ERROR) -> LLM.
    assert_eq!(
        row_count(
            db,
            "SELECT span_id FROM spans WHERE TRAJECTORY 'TOOL(payroll)'",
            None,
        ),
        3,
        "{stage} admin: spans TOOL(payroll) must see all 3 spans"
    );
    assert_eq!(
        row_count(
            db,
            "SELECT trace_id FROM traces WHERE TRAJECTORY 'TOOL(payroll)'",
            None,
        ),
        1,
        "{stage} admin: traces TOOL(payroll) must match shared trace"
    );
    assert_eq!(
        row_count(
            db,
            "SELECT span_id FROM spans WHERE TRAJECTORY 'TOOL(ERROR)'",
            None,
        ),
        3,
        "{stage} admin: spans TOOL(ERROR) must see all 3 spans"
    );
    assert_eq!(
        row_count(
            db,
            "SELECT trace_id FROM traces WHERE TRAJECTORY 'TOOL(ERROR)'",
            None,
        ),
        1,
        "{stage} admin: traces TOOL(ERROR) must match shared trace"
    );
    assert_eq!(
        row_count(
            db,
            "SELECT span_id FROM spans WHERE TRAJECTORY 'LLM -> LLM'",
            None,
        ),
        0,
        "{stage} admin: spans LLM -> LLM must not match across visible TOOL span"
    );
    assert_eq!(
        row_count(
            db,
            "SELECT trace_id FROM traces WHERE TRAJECTORY 'LLM -> LLM'",
            None,
        ),
        0,
        "{stage} admin: traces LLM -> LLM must not match across visible TOOL span"
    );
}

fn setup_roles_and_policies(db: &TrajectDb) {
    db.query("CREATE ROLE ta").unwrap();
    db.query("CREATE ROLE tt").unwrap();
    for role in ["ta", "tt"] {
        db.query(&format!("GRANT SELECT ON spans TO {role}"))
            .unwrap();
        db.query(&format!("GRANT SELECT ON traces TO {role}"))
            .unwrap();
    }
    db.query("CREATE POLICY ta_p ON spans FOR ta USING (project_id = 'A')")
        .unwrap();
    db.query("CREATE POLICY tt_p ON spans FOR tt USING (tenant_id = 'A')")
        .unwrap();
}

#[test]
fn trajectory_predicate_respects_rls_in_memtable_and_after_flush() {
    let dir = TempDirGuard::new("mem_and_flush");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    setup_roles_and_policies(&db);

    let tid = TraceId([0x42; 16]);
    let base_ns = 1_700_000_000_000_000_000u64;
    db.ingest_spans(vec![
        make_span(
            tid,
            1,
            0,
            base_ns,
            SpanKind::Llm,
            "plan",
            "",
            SpanStatus::Ok,
            "A",
            "A",
        ),
        make_span(
            tid,
            2,
            1,
            base_ns + 10_000_000,
            SpanKind::Tool,
            "payroll-export",
            "payroll-export",
            SpanStatus::Error,
            "B",
            "B",
        ),
        make_span(
            tid,
            3,
            2,
            base_ns + 20_000_000,
            SpanKind::Llm,
            "summarize",
            "",
            SpanStatus::Ok,
            "A",
            "A",
        ),
    ])
    .unwrap();

    assert_trajectory_rls_visibility(&db, "memtable");

    db.flush().unwrap();
    assert_trajectory_rls_visibility(&db, "post_flush");
}

#[test]
fn trajectory_predicate_respects_rls_across_flushed_and_memtable_spans() {
    let dir = TempDirGuard::new("mixed_seg_mem");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    setup_roles_and_policies(&db);

    let tid = TraceId([0x77; 16]);
    let base_ns = 1_700_000_000_000_000_000u64;
    db.ingest_span(make_span(
        tid,
        2,
        1,
        base_ns + 10_000_000,
        SpanKind::Tool,
        "payroll-export",
        "payroll-export",
        SpanStatus::Error,
        "B",
        "B",
    ))
    .unwrap();
    db.flush().unwrap();

    db.ingest_spans(vec![
        make_span(
            tid,
            1,
            0,
            base_ns,
            SpanKind::Llm,
            "plan",
            "",
            SpanStatus::Ok,
            "A",
            "A",
        ),
        make_span(
            tid,
            3,
            2,
            base_ns + 20_000_000,
            SpanKind::Llm,
            "summarize",
            "",
            SpanStatus::Ok,
            "A",
            "A",
        ),
    ])
    .unwrap();

    assert_trajectory_rls_visibility(&db, "mixed_flushed_and_memtable");

    db.flush().unwrap();
    assert_trajectory_rls_visibility(&db, "two_flushed_segments");
}

fn with_model(mut sp: Span, model: &str) -> Span {
    sp.model = model.into();
    sp
}

fn assert_span_where_trajectory_parity(db: &TrajectDb, base_ns: u64, stage: &str) {
    let start_cutoff = base_ns + 15_000_000;
    let queries_expect_all_roles: [(&str, String, usize); 7] = [
        (
            "kind=LLM AND LLM->LLM on fully visible LLM->TOOL->LLM trace",
            "SELECT span_id FROM spans WHERE kind = 'LLM' AND TRAJECTORY 'LLM -> LLM'".into(),
            0,
        ),
        (
            "aliased kind=LLM AND LLM->LLM on fully visible trace",
            "SELECT s.span_id FROM spans s WHERE s.kind = 'LLM' AND s.TRAJECTORY 'LLM -> LLM'"
                .into(),
            0,
        ),
        (
            "kind=LLM AND TOOL(helper) on fully visible trace",
            "SELECT span_id FROM spans WHERE kind = 'LLM' AND TRAJECTORY 'TOOL(helper)'".into(),
            2,
        ),
        (
            "kind=LLM AND LLM->TOOL->LLM on fully visible trace",
            "SELECT span_id FROM spans WHERE kind = 'LLM' AND TRAJECTORY 'LLM -> TOOL -> LLM'"
                .into(),
            2,
        ),
        (
            "exact start_ns lower bound AND LLM->TOOL->LLM",
            format!(
                "SELECT span_id FROM spans WHERE start_ns >= {start_cutoff} AND TRAJECTORY 'LLM -> TOOL -> LLM'"
            ),
            1,
        ),
        (
            "model filter AND LLM->LLM across segments with empty-model TOOL span",
            "SELECT span_id FROM spans WHERE model = 'gpt-4' AND TRAJECTORY 'LLM -> LLM'".into(),
            0,
        ),
        (
            "SEARCH_TEXT filter AND LLM->TOOL->LLM",
            "SELECT span_id FROM spans WHERE SEARCH_TEXT('plan') AND TRAJECTORY 'LLM -> TOOL -> LLM'"
                .into(),
            1,
        ),
    ];

    for (label, sql, expected) in &queries_expect_all_roles {
        for role in [None, Some("ta"), Some("tt")] {
            assert_eq!(
                row_count(db, sql, role),
                *expected,
                "{stage} role={role:?}: {label} ({sql})"
            );
        }
    }
}

#[test]
fn trajectory_with_span_where_predicates_matches_admin_under_rls() {
    let base_ns = 1_700_000_000_000_000_000u64;

    // 1. Single-batch memtable + post-flush: all 3 spans visible to admin, ta, and tt.
    {
        let dir = TempDirGuard::new("span_where_mem_flush");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        setup_roles_and_policies(&db);

        let tid = TraceId([0x51; 16]);
        db.ingest_spans(vec![
            with_model(
                make_span(
                    tid,
                    1,
                    0,
                    base_ns,
                    SpanKind::Llm,
                    "plan",
                    "",
                    SpanStatus::Ok,
                    "A",
                    "A",
                ),
                "gpt-4",
            ),
            make_span(
                tid,
                2,
                1,
                base_ns + 10_000_000,
                SpanKind::Tool,
                "helper",
                "helper",
                SpanStatus::Ok,
                "A",
                "A",
            ),
            with_model(
                make_span(
                    tid,
                    3,
                    2,
                    base_ns + 20_000_000,
                    SpanKind::Llm,
                    "summarize",
                    "",
                    SpanStatus::Ok,
                    "A",
                    "A",
                ),
                "gpt-4",
            ),
        ])
        .unwrap();

        assert_span_where_trajectory_parity(&db, base_ns, "memtable");
        db.flush().unwrap();
        assert_span_where_trajectory_parity(&db, base_ns, "post_flush");
    }

    // 2. Multi-segment split: middle TOOL span (empty model, earlier timestamp, no 'plan' text)
    //    lives ALONE in segment 1, while both outer LLM spans live in memtable and then segment 2.
    {
        let dir = TempDirGuard::new("span_where_two_segs");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        setup_roles_and_policies(&db);

        let tid_vis = TraceId([0x61; 16]);
        db.ingest_span(make_span(
            tid_vis,
            2,
            1,
            base_ns + 10_000_000,
            SpanKind::Tool,
            "helper",
            "helper",
            SpanStatus::Ok,
            "A",
            "A",
        ))
        .unwrap();
        db.flush().unwrap();

        db.ingest_spans(vec![
            with_model(
                make_span(
                    tid_vis,
                    1,
                    0,
                    base_ns,
                    SpanKind::Llm,
                    "plan",
                    "",
                    SpanStatus::Ok,
                    "A",
                    "A",
                ),
                "gpt-4",
            ),
            with_model(
                make_span(
                    tid_vis,
                    3,
                    2,
                    base_ns + 20_000_000,
                    SpanKind::Llm,
                    "summarize",
                    "",
                    SpanStatus::Ok,
                    "A",
                    "A",
                ),
                "gpt-4",
            ),
        ])
        .unwrap();

        assert_span_where_trajectory_parity(&db, base_ns, "mixed_seg_mem");
        db.flush().unwrap();
        assert_span_where_trajectory_parity(&db, base_ns, "two_flushed_segs");

        // Add a second trace whose middle TOOL span is hidden from ta and tt:
        // span-level WHERE conjuncts must keep matching ONLY the trace with the hidden middle span.
        let tid_hidden = TraceId([0x62; 16]);
        db.ingest_spans(vec![
            with_model(
                make_span(
                    tid_hidden,
                    11,
                    0,
                    base_ns,
                    SpanKind::Llm,
                    "plan-hidden",
                    "",
                    SpanStatus::Ok,
                    "A",
                    "A",
                ),
                "gpt-4",
            ),
            make_span(
                tid_hidden,
                12,
                1,
                base_ns + 10_000_000,
                SpanKind::Tool,
                "payroll-export",
                "payroll-export",
                SpanStatus::Error,
                "B",
                "B",
            ),
            with_model(
                make_span(
                    tid_hidden,
                    13,
                    2,
                    base_ns + 20_000_000,
                    SpanKind::Llm,
                    "summarize-hidden",
                    "",
                    SpanStatus::Ok,
                    "A",
                    "A",
                ),
                "gpt-4",
            ),
        ])
        .unwrap();

        for stage in ["mixed_two_traces_mem", "mixed_two_traces_flushed"] {
            for role in ["ta", "tt"] {
                assert_eq!(
                    row_count(
                        &db,
                        "SELECT span_id FROM spans WHERE kind = 'LLM' AND TRAJECTORY 'LLM -> LLM'",
                        Some(role),
                    ),
                    2,
                    "{stage} role={role}: only the trace with a hidden TOOL span may match LLM -> LLM"
                );
                assert_eq!(
                    row_count(
                        &db,
                        "SELECT span_id FROM spans WHERE kind = 'LLM' AND TRAJECTORY 'TOOL(payroll)'",
                        Some(role),
                    ),
                    0,
                    "{stage} role={role}: hidden TOOL(payroll) must not match"
                );
                assert_eq!(
                    row_count(
                        &db,
                        "SELECT span_id FROM spans WHERE kind = 'LLM' AND TRAJECTORY 'TOOL(helper)'",
                        Some(role),
                    ),
                    2,
                    "{stage} role={role}: visible TOOL(helper) must match both LLM spans"
                );
            }
            assert_eq!(
                row_count(
                    &db,
                    "SELECT span_id FROM spans WHERE kind = 'LLM' AND TRAJECTORY 'LLM -> LLM'",
                    None,
                ),
                0,
                "{stage} admin: neither trace matches LLM -> LLM"
            );
            assert_eq!(
                row_count(
                    &db,
                    "SELECT span_id FROM spans WHERE kind = 'LLM' AND TRAJECTORY 'TOOL(payroll)'",
                    None,
                ),
                2,
                "{stage} admin: TOOL(payroll) trace has 2 LLM spans"
            );
            if stage == "mixed_two_traces_mem" {
                db.flush().unwrap();
            }
        }
    }
}

fn pg_read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).expect("read pg msg hdr");
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut payload = vec![0u8; len.saturating_sub(4)];
    if !payload.is_empty() {
        stream.read_exact(&mut payload).expect("read pg payload");
    }
    (tag, payload)
}

fn pg_connect_cleartext(addr: &str, user: &str, api_key: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).expect("connect pgwire");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes());
    body.extend_from_slice(format!("user\0{user}\0database\0default\0\0").as_bytes());
    let len = (body.len() + 4) as u32;
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    stream.flush().unwrap();

    let (tag, payload) = pg_read_msg(&mut stream);
    assert_eq!(tag, b'R', "expected AuthenticationCleartextPassword");
    assert_eq!(
        u32::from_be_bytes(payload[0..4].try_into().unwrap()),
        3,
        "expected cleartext auth code 3"
    );

    let mut pw = api_key.as_bytes().to_vec();
    pw.push(0);
    let plen = (pw.len() + 4) as u32;
    stream.write_all(b"p").unwrap();
    stream.write_all(&plen.to_be_bytes()).unwrap();
    stream.write_all(&pw).unwrap();
    stream.flush().unwrap();

    loop {
        let (t, p) = pg_read_msg(&mut stream);
        assert_ne!(
            t,
            b'E',
            "pgwire auth error for user={user}: {}",
            String::from_utf8_lossy(&p)
        );
        if t == b'Z' {
            break;
        }
    }
    stream
}

fn pg_query_row_count(stream: &mut TcpStream, sql: &str) -> usize {
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    let len = (payload.len() + 4) as u32;
    stream.write_all(b"Q").unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(&payload).unwrap();
    stream.flush().unwrap();

    let mut rows = 0usize;
    loop {
        let (tag, body) = pg_read_msg(stream);
        assert_ne!(
            tag,
            b'E',
            "pgwire query error for `{sql}`: {}",
            String::from_utf8_lossy(&body)
        );
        if tag == b'D' {
            rows += 1;
        }
        if tag == b'Z' {
            break;
        }
    }
    rows
}

fn ch_http_row_count(db: &TrajectDb, api_key: &str, sql: &str) -> usize {
    let resp = handle_request(
        db,
        &HttpRequest {
            method: "POST".into(),
            path: "/".into(),
            query: String::new(),
            headers: HashMap::from([("x-clickhouse-key".into(), api_key.into())]),
            body: format!("{sql} FORMAT JSON").into_bytes(),
        },
    );
    let body = String::from_utf8(resp.body).expect("utf8 ClickHouse HTTP response");
    assert_eq!(
        resp.status, 200,
        "ClickHouse HTTP query failed ({sql}): {body}"
    );
    let parsed = trajectdb::codec::json::parse(&body)
        .unwrap_or_else(|e| panic!("invalid ClickHouse HTTP JSON ({sql}): {e}: {body}"));
    parsed
        .get("data")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("missing data array in ClickHouse HTTP JSON ({sql}): {body}"))
        .len()
}

#[test]
fn trajectory_rls_parity_over_pgwire_and_clickhouse_protocols() {
    let dir = TempDirGuard::new("protocol_parity");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec!["admin_key".into()];
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE ROLE ta API_KEY 'ta_key'").unwrap();
    db.query("CREATE ROLE tt API_KEY 'tt_key'").unwrap();
    for role in ["ta", "tt"] {
        db.query(&format!("GRANT SELECT ON spans TO {role}"))
            .unwrap();
        db.query(&format!("GRANT SELECT ON traces TO {role}"))
            .unwrap();
    }
    db.query("CREATE POLICY ta_p ON spans FOR ta USING (project_id = 'A')")
        .unwrap();
    db.query("CREATE POLICY tt_p ON spans FOR tt USING (tenant_id = 'A')")
        .unwrap();

    let base_ns = 1_700_000_000_000_000_000u64;
    let tid_hidden = TraceId([0x81; 16]);
    let tid_visible = TraceId([0x82; 16]);
    db.ingest_spans(vec![
        // Trace 1: hidden middle TOOL(payroll) span under project_id/tenant_id = 'B'.
        make_span(
            tid_hidden,
            1,
            0,
            base_ns,
            SpanKind::Llm,
            "plan",
            "",
            SpanStatus::Ok,
            "A",
            "A",
        ),
        make_span(
            tid_hidden,
            2,
            1,
            base_ns + 10_000_000,
            SpanKind::Tool,
            "payroll-export",
            "payroll-export",
            SpanStatus::Error,
            "B",
            "B",
        ),
        make_span(
            tid_hidden,
            3,
            2,
            base_ns + 20_000_000,
            SpanKind::Llm,
            "summarize",
            "",
            SpanStatus::Ok,
            "A",
            "A",
        ),
        // Trace 2: all 3 spans visible to admin, ta, and tt.
        make_span(
            tid_visible,
            4,
            0,
            base_ns,
            SpanKind::Llm,
            "plan-vis",
            "",
            SpanStatus::Ok,
            "A",
            "A",
        ),
        make_span(
            tid_visible,
            5,
            1,
            base_ns + 10_000_000,
            SpanKind::Tool,
            "helper",
            "helper",
            SpanStatus::Ok,
            "A",
            "A",
        ),
        make_span(
            tid_visible,
            6,
            2,
            base_ns + 20_000_000,
            SpanKind::Llm,
            "summarize-vis",
            "",
            SpanStatus::Ok,
            "A",
            "A",
        ),
    ])
    .unwrap();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).expect("spawn pgwire");
    let ch_native = LocalDbClickHouseHandler::new(db.clone());

    let cases: [(&str, usize, usize); 6] = [
        (
            "SELECT span_id FROM spans WHERE TRAJECTORY 'TOOL(payroll)'",
            0,
            3,
        ),
        (
            "SELECT trace_id FROM traces WHERE TRAJECTORY 'TOOL(payroll)'",
            0,
            1,
        ),
        (
            "SELECT span_id FROM spans WHERE TRAJECTORY 'LLM -> LLM'",
            2,
            0,
        ),
        (
            "SELECT trace_id FROM traces WHERE TRAJECTORY 'LLM -> LLM'",
            1,
            0,
        ),
        (
            "SELECT span_id FROM spans WHERE kind = 'LLM' AND TRAJECTORY 'LLM -> LLM'",
            2,
            0,
        ),
        (
            "SELECT span_id FROM spans WHERE kind = 'LLM' AND TRAJECTORY 'TOOL(helper)'",
            2,
            2,
        ),
    ];

    for stage in ["memtable", "post_flush"] {
        for (user, key, is_admin) in [
            ("ta", "ta_key", false),
            ("tt", "tt_key", false),
            ("admin", "admin_key", true),
        ] {
            let mut pg_stream = pg_connect_cleartext(&pg.addr, user, key);
            let ch_principal = ch_native
                .authenticate(Some(key))
                .expect("authenticate ClickHouse native principal");
            for (sql, role_expected, admin_expected) in &cases {
                let expected = if is_admin {
                    *admin_expected
                } else {
                    *role_expected
                };
                assert_eq!(
                    pg_query_row_count(&mut pg_stream, sql),
                    expected,
                    "{stage} pgwire user={user}: {sql}"
                );
                assert_eq!(
                    ch_http_row_count(&db, key, sql),
                    expected,
                    "{stage} clickhouse-http user={user}: {sql}"
                );
                let native_rows = ch_native
                    .execute_query(sql, &ch_principal)
                    .unwrap_or_else(|e| panic!("{stage} clickhouse-native user={user}: {sql}: {e}"))
                    .rows
                    .len();
                assert_eq!(
                    native_rows, expected,
                    "{stage} clickhouse-native user={user}: {sql}"
                );
            }
            drop(pg_stream);
        }
        if stage == "memtable" {
            db.flush().unwrap();
        }
    }
    drop(pg);
}

fn with_session_and_env(mut sp: Span, session_id: &str, env: &str) -> Span {
    sp.session_id = session_id.into();
    sp.attributes
        .insert("environment".into(), JsonValue::String(env.into()));
    sp
}

/// Deferred RLS trajectory evaluation must apply the exact same whole-trace (`trace_id`-only)
/// prefilter as the columnar matcher so admin, promoted-column RLS roles, and deferred RLS roles
/// agree on fully visible spans and never flip answers across CDC-offload, LWW, or flush states.
#[test]
fn trajectory_deferred_and_columnar_prefilter_parity_across_roles_and_storage_states() {
    let dir = TempDirGuard::new("deferred_columnar_prefilter_parity");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    setup_roles_and_policies(&db);

    // Additional promoted-column RLS role (`environment` is promoted and CDC-offloadable).
    db.query("CREATE ROLE te").unwrap();
    db.query("GRANT SELECT ON spans TO te").unwrap();
    db.query("GRANT SELECT ON traces TO te").unwrap();
    db.query("CREATE POLICY te_p ON spans FOR te USING (environment = 'prod')")
        .unwrap();

    let base_ns = 1_700_000_000_000_000_000u64;
    let two_hours_ns = 2 * 3_600_000_000_000u64;

    // Trace 1: all spans visible to admin, `te`, and `tt` (tenant_id='A'), while middle TOOL has
    // project_id='B' (hidden only from `ta` whose RLS policy requires project_id='A').
    // Under whole-trace evaluation, `WHERE project_id = 'A' AND TRAJECTORY 'LLM -> LLM'` matches
    // ONLY `ta` (which cannot see TOOL(B)), while admin/`te`/`tt` see the full `LLM -> TOOL -> LLM`
    // trace consistently across columnar and deferred paths.
    let tid_proj = TraceId([0xa1; 16]);
    db.ingest_spans(vec![
        with_session_and_env(
            make_span(
                tid_proj,
                1,
                0,
                base_ns,
                SpanKind::Llm,
                "p-llm1",
                "",
                SpanStatus::Ok,
                "A",
                "A",
            ),
            "P1",
            "prod",
        ),
        with_session_and_env(
            make_span(
                tid_proj,
                2,
                1,
                base_ns + 10_000_000,
                SpanKind::Tool,
                "p-tool",
                "p-tool",
                SpanStatus::Ok,
                "B",
                "A",
            ),
            "P1",
            "prod",
        ),
        with_session_and_env(
            make_span(
                tid_proj,
                3,
                2,
                base_ns + 20_000_000,
                SpanKind::Llm,
                "p-llm2",
                "",
                SpanStatus::Ok,
                "A",
                "A",
            ),
            "P1",
            "prod",
        ),
    ])
    .unwrap();

    // Trace 2: all spans visible to admin, `ta` (project_id='A'), `te` (environment='prod'),
    // and `tt` (tenant_id='A'), but middle TOOL has session_id='S2' while outer LLMs have 'S1'.
    let tid_sess = TraceId([0xa2; 16]);
    db.ingest_spans(vec![
        with_session_and_env(
            make_span(
                tid_sess,
                11,
                0,
                base_ns,
                SpanKind::Llm,
                "s-llm1",
                "",
                SpanStatus::Ok,
                "A",
                "A",
            ),
            "S1",
            "prod",
        ),
        with_session_and_env(
            make_span(
                tid_sess,
                12,
                1,
                base_ns + 10_000_000,
                SpanKind::Tool,
                "s-tool",
                "s-tool",
                SpanStatus::Ok,
                "A",
                "A",
            ),
            "S2",
            "prod",
        ),
        with_session_and_env(
            make_span(
                tid_sess,
                13,
                2,
                base_ns + 20_000_000,
                SpanKind::Llm,
                "s-llm2",
                "",
                SpanStatus::Ok,
                "A",
                "A",
            ),
            "S1",
            "prod",
        ),
    ])
    .unwrap();

    // Trace 3: all spans visible to all roles, with LLM at `base_ns` and TOOL 2 hours later
    // under session_id='T1'. Under whole-trace evaluation, `start_ns <= base_ns + 10_000_000`
    // filters only the returned spans, NOT sibling spans during trajectory matching, so
    // `TRAJECTORY 'LLM -> TOOL'` matches the 2h trace and returns 1 span (the LLM) for all roles.
    let tid_time = TraceId([0xa3; 16]);
    db.ingest_spans(vec![
        with_session_and_env(
            make_span(
                tid_time,
                21,
                0,
                base_ns,
                SpanKind::Llm,
                "t-llm1",
                "",
                SpanStatus::Ok,
                "A",
                "A",
            ),
            "T1",
            "prod",
        ),
        with_session_and_env(
            make_span(
                tid_time,
                22,
                1,
                base_ns + two_hours_ns,
                SpanKind::Tool,
                "t-tool",
                "t-tool",
                SpanStatus::Ok,
                "A",
                "A",
            ),
            "T1",
            "prod",
        ),
    ])
    .unwrap();

    let proj_tid_hex = tid_proj.to_hex();
    let time_cutoff = base_ns + 10_000_000;
    let assert_all_parity = |stage: &str| {
        // Case A: WHERE project_id = 'A' AND TRAJECTORY on Trace 1.
        let sql_proj_adj = format!(
            "SELECT span_id FROM spans WHERE trace_id = '{proj_tid_hex}' AND project_id = 'A' AND TRAJECTORY 'LLM -> LLM'"
        );
        let sql_proj_full = format!(
            "SELECT span_id FROM spans WHERE trace_id = '{proj_tid_hex}' AND project_id = 'A' AND TRAJECTORY 'LLM -> TOOL -> LLM'"
        );
        // `ta` has RLS `project_id = 'A'`, so TOOL(B) is hidden and `ta` sees `LLM -> LLM`.
        assert_eq!(
            row_count(&db, &sql_proj_adj, Some("ta")),
            2,
            "{stage} role=ta: RLS hides TOOL(B), so LLM->LLM matches 2"
        );
        assert_eq!(
            row_count(&db, &sql_proj_full, Some("ta")),
            0,
            "{stage} role=ta: RLS hides TOOL(B), so LLM->TOOL->LLM matches 0"
        );
        // Admin, `te`, and `tt` can all see TOOL(B), so whole-trace evaluation sees `LLM -> TOOL -> LLM`.
        for role in [None, Some("te"), Some("tt")] {
            assert_eq!(
                row_count(&db, &sql_proj_adj, role),
                0,
                "{stage} role={role:?}: spans project_id='A' AND LLM->LLM must match identically"
            );
            assert_eq!(
                row_count(&db, &sql_proj_full, role),
                2,
                "{stage} role={role:?}: spans project_id='A' AND LLM->TOOL->LLM must match identically"
            );
        }

        // Case B: WHERE session_id = 'S1' AND TRAJECTORY on Trace 2 (all spans visible to all roles).
        let sql_sess_adj =
            "SELECT span_id FROM spans WHERE session_id = 'S1' AND TRAJECTORY 'LLM -> LLM'";
        let sql_sess_full_spans =
            "SELECT span_id FROM spans WHERE session_id = 'S1' AND TRAJECTORY 'LLM -> TOOL -> LLM'";
        let sql_sess_full_traces =
            "SELECT trace_id FROM traces WHERE session_id = 'S1' AND TRAJECTORY 'LLM -> TOOL -> LLM'";
        for role in [None, Some("ta"), Some("te"), Some("tt")] {
            assert_eq!(
                row_count(&db, sql_sess_adj, role),
                0,
                "{stage} role={role:?}: spans session_id='S1' AND LLM->LLM must match identically"
            );
            assert_eq!(
                row_count(&db, sql_sess_full_spans, role),
                2,
                "{stage} role={role:?}: spans session_id='S1' AND LLM->TOOL->LLM must match identically"
            );
            assert_eq!(
                row_count(&db, sql_sess_full_traces, role),
                1,
                "{stage} role={role:?}: traces session_id='S1' AND LLM->TOOL->LLM must match identically"
            );
        }

        // Case C: Long time-window (>1h) whole-trace parity on Trace 3.
        let sql_time_spans = format!(
            "SELECT span_id FROM spans WHERE session_id = 'T1' AND start_ns <= {time_cutoff} AND TRAJECTORY 'LLM -> TOOL'"
        );
        for role in [None, Some("ta"), Some("te"), Some("tt")] {
            assert_eq!(
                row_count(&db, &sql_time_spans, role),
                1,
                "{stage} role={role:?}: >1h time-window whole-trace parity must match identically"
            );
        }
    };

    // 1. Clean memtable (ta/te take columnar fast path; tt takes deferred path).
    assert_all_parity("clean_memtable");

    // 2. Unrelated CDC-offloaded `environment` attribute in memtable forces `te` onto the
    //    deferred path (`memtable_has_cdc_attr_key("environment")` / `deferred_policy_value`).
    let mut cdc_span = make_span(
        TraceId([0xa4; 16]),
        31,
        0,
        base_ns,
        SpanKind::Custom,
        "cdc-noise",
        "",
        SpanStatus::Ok,
        "OTHER",
        "OTHER",
    );
    cdc_span
        .attributes
        .insert("environment".into(), JsonValue::String("x".repeat(4096)));
    db.ingest_span(cdc_span).unwrap();
    assert_all_parity("cdc_memtable_deferred");

    // 3. Flush to columnar segments (including the CDC-offloaded attribute).
    db.flush().unwrap();
    assert_all_parity("post_flush");

    // 4. Unrelated LWW-versioned span forces ALL roles (including `ta` on `project_id = 'A'`)
    //    onto the deferred `evaluate_trajectory_patterns_over_spans` path (`lww_active = true`).
    let mut lww_span = make_span(
        TraceId([0xa5; 16]),
        41,
        0,
        base_ns,
        SpanKind::Custom,
        "lww-noise",
        "",
        SpanStatus::Ok,
        "OTHER",
        "OTHER",
    );
    lww_span
        .attributes
        .insert("_version".into(), JsonValue::Int(1));
    db.ingest_span(lww_span).unwrap();
    assert_all_parity("lww_forced_deferred_memtable");

    db.flush().unwrap();
    assert_all_parity("lww_forced_deferred_flushed");
}

/// A compacted segment with >1,024 distinct `project_id` values creates an ordinary bloom
/// exception on `project_id` (`unindexed_attr_val_keys`). The columnar trajectory matcher must
/// refuse to relax the trace-scoped `project_id` prefilter and fall back to exact deferred
/// evaluation so admin, `tt`, and `te` (both before and after flushing an unrelated 4 KiB
/// CDC-offloaded `environment` span into a pruned segment) return identical results.
#[test]
fn trajectory_bloom_exception_segment_keeps_exact_prefilter_parity_across_roles_and_flushes() {
    let dir = TempDirGuard::new("bloom_exc_prefilter_parity");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    setup_roles_and_policies(&db);

    db.query("CREATE ROLE te").unwrap();
    db.query("GRANT SELECT ON spans TO te").unwrap();
    db.query("GRANT SELECT ON traces TO te").unwrap();
    db.query("CREATE POLICY te_p ON spans FOR te USING (environment = 'prod')")
        .unwrap();

    let base_ns = 1_700_000_000_000_000_000u64;
    let tid_target = TraceId([0xb1; 16]);
    let mut batch: Vec<Span> = Vec::with_capacity(1103);

    // 1,100 distinct `project_id` values (>1,024 bloom-exception cap) in the same flushed segment.
    for i in 0..1100u32 {
        let mut tid_bytes = [0u8; 16];
        tid_bytes[0] = 0xb2;
        tid_bytes[12..16].copy_from_slice(&i.to_be_bytes());
        let mut sid_bytes = [0u8; 8];
        sid_bytes[4..8].copy_from_slice(&i.to_be_bytes());
        let mut sp = Span {
            trace_id: TraceId(tid_bytes),
            span_id: SpanId(sid_bytes),
            step_index: 0,
            start_ns: base_ns + u64::from(i) * 1_000,
            end_ns: base_ns + u64::from(i) * 1_000 + 500,
            kind: SpanKind::Custom,
            name: "filler".into(),
            status: SpanStatus::Ok,
            ..Default::default()
        };
        sp.attributes.insert(
            "project_id".into(),
            JsonValue::String(format!("proj_bloom_{i}")),
        );
        sp.attributes
            .insert("tenant_id".into(), JsonValue::String("OTHER".into()));
        sp.attributes
            .insert("environment".into(), JsonValue::String("staging".into()));
        batch.push(sp);
    }

    // Target trace in the exact same bloom-exception segment:
    // LLM(project_id='A') -> TOOL(project_id='B') -> LLM(project_id='A'), all tenant='A', env='prod'.
    batch.push(with_session_and_env(
        make_span(
            tid_target,
            1,
            0,
            base_ns,
            SpanKind::Llm,
            "b-llm1",
            "",
            SpanStatus::Ok,
            "A",
            "A",
        ),
        "BS1",
        "prod",
    ));
    batch.push(with_session_and_env(
        make_span(
            tid_target,
            2,
            1,
            base_ns + 10_000_000,
            SpanKind::Tool,
            "b-tool",
            "b-tool",
            SpanStatus::Ok,
            "B",
            "A",
        ),
        "BS1",
        "prod",
    ));
    batch.push(with_session_and_env(
        make_span(
            tid_target,
            3,
            2,
            base_ns + 20_000_000,
            SpanKind::Llm,
            "b-llm2",
            "",
            SpanStatus::Ok,
            "A",
            "A",
        ),
        "BS1",
        "prod",
    ));
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();

    let tid_hex = tid_target.to_hex();
    let sql_scoped_adj = format!(
        "SELECT span_id FROM spans WHERE trace_id = '{tid_hex}' AND project_id = 'A' AND TRAJECTORY 'LLM -> LLM'"
    );
    let sql_unscoped_adj =
        "SELECT span_id FROM spans WHERE project_id = 'A' AND TRAJECTORY 'LLM -> LLM'";
    let sql_scoped_full = format!(
        "SELECT span_id FROM spans WHERE trace_id = '{tid_hex}' AND project_id = 'A' AND TRAJECTORY 'LLM -> TOOL -> LLM'"
    );
    let sql_unscoped_full =
        "SELECT span_id FROM spans WHERE project_id = 'A' AND TRAJECTORY 'LLM -> TOOL -> LLM'";

    let assert_bloom_parity = |stage: &str| {
        // `ta` has RLS `project_id = 'A'` (bloom-exception attribute!), so TOOL(B) stays hidden
        // via deferred RLS fallback across all memtable/flush states.
        for sql in [sql_scoped_adj.as_str(), sql_unscoped_adj] {
            assert_eq!(
                row_count(&db, sql, Some("ta")),
                2,
                "{stage} role=ta: bloom-exception segment must preserve RLS hiding of TOOL(B) ({sql})"
            );
        }
        for sql in [sql_scoped_full.as_str(), sql_unscoped_full] {
            assert_eq!(
                row_count(&db, sql, Some("ta")),
                0,
                "{stage} role=ta: bloom-exception segment must preserve RLS hiding of TOOL(B) ({sql})"
            );
        }
        // Admin, `te`, and `tt` can all see TOOL(B), so whole-trace evaluation sees `LLM -> TOOL -> LLM`.
        for role in [None, Some("te"), Some("tt")] {
            for sql in [sql_scoped_adj.as_str(), sql_unscoped_adj] {
                assert_eq!(
                    row_count(&db, sql, role),
                    0,
                    "{stage} role={role:?}: bloom-exception segment must preserve whole-trace parity ({sql})"
                );
            }
            for sql in [sql_scoped_full.as_str(), sql_unscoped_full] {
                assert_eq!(
                    row_count(&db, sql, role),
                    2,
                    "{stage} role={role:?}: bloom-exception segment must preserve whole-trace parity ({sql})"
                );
            }
        }
    };

    // 1. Flushed bloom-exception segment, clean memtable: admin and `te` must agree with `tt` (all 2).
    assert_bloom_parity("bloom_exc_clean_memtable");

    // 2. Unrelated 4,096-byte `environment` span in memtable (CDC-offloaded): forces `te` to deferred path.
    let mut cdc_env_span = make_span(
        TraceId([0xb3; 16]),
        9,
        0,
        base_ns + 50_000_000,
        SpanKind::Custom,
        "cdc-env-noise",
        "",
        SpanStatus::Ok,
        "OTHER",
        "OTHER",
    );
    cdc_env_span
        .attributes
        .insert("environment".into(), JsonValue::String("e".repeat(4096)));
    db.ingest_span(cdc_env_span).unwrap();
    assert_bloom_parity("bloom_exc_cdc_memtable");

    // 3. Flush that unrelated CDC-offloaded span into its own pruned segment: `te` must NOT flip!
    db.flush().unwrap();
    assert_bloom_parity("bloom_exc_cdc_flushed_pruned_seg");
}
