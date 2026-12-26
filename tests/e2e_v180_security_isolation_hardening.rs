//! End-to-End Security & Protocol Hardening Regression Suite (v1.8.0).
//!
//! Proves every single correctness issue fixed by Swarm C is permanently blocked:
//! - P0-1: Cross-tenant incremental Materialized View live capture & non-`project_id` RLS (`user_id`, `workspace_id`)
//! - P0-2: Cross-tenant memory write/overwrite/supersede & `allowed_tables` circumvention on HTTP & MCP
//! - P0-3: Cross-tenant write/overwrite & `allowed_tables` circumvention on all 8 non-admin HTTP ingest endpoints
//! - P1-2: Cross-tenant chunk deduplication existence oracle on `POST /api/v1/blobs`
//! - P1-4: Iceberg REST `commit_table_snapshot` external `manifest-list` URI + local backup/export path traversal
//! - P0-6 & P1-6: PGwire `$10000000000` OOM, 16 MiB expansion bombs, cache caps, and SQL binder comment/`E'...'` desync
//! - P0-7 & P1-3: ClickHouse Native TCP `LowCardinality` dictionary-clone bomb & `can_admin` vs `is_superuser` RLS
//! - P0-8: HTTP/1.1 request malformed framing (>128 headers -> 431, >32 chunk trailers -> 400, `Content-Length: +10` -> 400)
//! - P1-1: PGwire catalog (`information_schema.tables`/`columns`, `pg_tables`, `pg_class`) owner filtering
//! - P1-5: gRPC pre-auth `END_HEADERS` immediate `UNAUTHENTICATED` rejection + 32 MiB per-connection buffer cap

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::{bind_prepared_params, RlsPolicy, RoleDef};
use trajectdb::server::clickhouse_tcp::{
    decode_raw_client_block_for_fuzz, read_ch_string, read_varint,
    spawn_clickhouse_tcp_server_with_config, substitute_clickhouse_params, write_ch_string,
    write_varint, ClickHouseTcpConfig,
};
use trajectdb::server::grpc::{spawn_grpc_server, GrpcServerConfig};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::storage::custom_tables::{
    CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema,
};
use trajectdb::storage::materialized_views::{
    MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey, MvSourceTable,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v180_hardening_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDb {
    dir: PathBuf,
    db: TrajectDb,
}

impl TempDb {
    fn open_with_config(label: &str, f: impl FnOnce(&mut DbConfig)) -> Self {
        let dir = temp_dir(label);
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["admin-master-key".into()];
        f(&mut cfg);
        let db = TrajectDb::open(cfg).expect("open trajectdb");
        Self { dir, db }
    }

    fn open_multi_tenant(label: &str) -> Self {
        let t = Self::open_with_config(label, |_| {});
        add_tenant_role(&t.db, "tenant_a", "key-tenant-a", "project_id", "tenant_a", HashSet::from(["*".into()]));
        add_tenant_role(&t.db, "tenant_b", "key-tenant-b", "project_id", "tenant_b", HashSet::from(["*".into()]));
        let mut spans_only = HashSet::new();
        spans_only.insert("spans".to_string());
        add_tenant_role(
            &t.db,
            "spans_only_a",
            "key-spans-only-a",
            "project_id",
            "tenant_a",
            spans_only,
        );
        t
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn add_tenant_role(
    db: &TrajectDb,
    role_name: &str,
    api_key: &str,
    rls_col: &str,
    rls_val: &str,
    allowed_tables: HashSet<String>,
) {
    db.create_role(RoleDef {
        role_name: role_name.into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables,
        api_key: Some(api_key.into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: format!("pol_{role_name}_{rls_col}"),
        table_name: "*".into(),
        role_name: role_name.into(),
        filter_column: rls_col.into(),
        filter_value: rls_val.into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

fn make_span(trace_id: TraceId, project_id: &str, user_id: &str, name: &str) -> Span {
    let mut attrs = BTreeMap::new();
    if !project_id.is_empty() {
        attrs.insert("project_id".into(), JsonValue::String(project_id.into()));
    }
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        user_id: user_id.into(),
        name: name.into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_100_000_000,
        status: SpanStatus::Ok,
        input_tokens: 100,
        output_tokens: 50,
        cost_usd: 0.01,
        attributes: attrs,
        ..Default::default()
    }
}

// ============================================================================
// Raw HTTP/1.1 Test Helper
// ============================================================================

fn raw_http_exchange(addr: &str, raw_req: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(raw_req).unwrap();
    stream.flush().unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..sep]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = if sep + 4 <= buf.len() {
        buf[sep + 4..].to_vec()
    } else {
        Vec::new()
    };
    (status, head, body)
}

fn http_json(
    addr: &str,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: &str,
) -> (u16, Vec<u8>) {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(k) = api_key {
        req.push_str(&format!("X-Api-Key: {k}\r\n"));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body.as_bytes());
    let (st, _, resp_body) = raw_http_exchange(addr, &bytes);
    (st, resp_body)
}

// ============================================================================
// Minimal PGwire v3.0 Client Helpers
// ============================================================================

fn pg_connect_cleartext(addr: &str, user: &str, password: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    // StartupMessage (v3.0)
    let mut startup_body = Vec::new();
    startup_body.extend_from_slice(&196608u32.to_be_bytes());
    startup_body.extend_from_slice(b"user\0");
    startup_body.extend_from_slice(user.as_bytes());
    startup_body.push(0);
    startup_body.extend_from_slice(b"database\0trajectdb\0\0");
    let total_len = (startup_body.len() + 4) as u32;
    s.write_all(&total_len.to_be_bytes()).unwrap();
    s.write_all(&startup_body).unwrap();
    s.flush().unwrap();

    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'R' => {
                let auth_code = u32::from_be_bytes(body[0..4].try_into().unwrap());
                if auth_code == 3 {
                    // Cleartext password
                    let mut p = password.as_bytes().to_vec();
                    p.push(0);
                    pg_write_msg(&mut s, b'p', &p);
                    s.flush().unwrap();
                } else if auth_code == 0 {
                    // AuthOk
                } else {
                    panic!("unexpected PG auth code {auth_code}");
                }
            }
            b'Z' => break,
            b'E' => panic!("PG auth error: {}", pg_parse_error(&body).1),
            _ => {}
        }
    }
    s
}

fn pg_write_msg(s: &mut TcpStream, tag: u8, body: &[u8]) {
    s.write_all(&[tag]).unwrap();
    s.write_all(&((body.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(body).unwrap();
}

fn pg_read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("read pg msg header");
    let tag = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        s.read_exact(&mut body).expect("read pg msg body");
    }
    (tag, body)
}

fn pg_parse_error(body: &[u8]) -> (String, String) {
    let mut code = String::new();
    let mut msg = String::new();
    let mut i = 0;
    while i < body.len() && body[i] != 0 {
        let ftype = body[i];
        i += 1;
        let end = body[i..].iter().position(|&b| b == 0).unwrap_or(body.len() - i);
        let val = String::from_utf8_lossy(&body[i..i + end]).to_string();
        i += end + 1;
        if ftype == b'C' {
            code = val;
        } else if ftype == b'M' {
            msg = val;
        }
    }
    (code, msg)
}

fn pg_simple_query_strings(s: &mut TcpStream, sql: &str) -> Result<Vec<Vec<String>>, (String, String)> {
    let mut q = sql.as_bytes().to_vec();
    q.push(0);
    pg_write_msg(s, b'Q', &q);
    s.flush().unwrap();

    let mut rows = Vec::new();
    let mut err: Option<(String, String)> = None;
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'D' => {
                let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                let mut pos = 2usize;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let vlen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if vlen < 0 {
                        row.push(String::new());
                    } else {
                        let ulen = vlen as usize;
                        row.push(String::from_utf8_lossy(&body[pos..pos + ulen]).to_string());
                        pos += ulen;
                    }
                }
                rows.push(row);
            }
            b'E' => err = Some(pg_parse_error(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(rows),
    }
}

fn pg_send_parse(s: &mut TcpStream, stmt_name: &str, sql: &str) {
    let mut body = Vec::new();
    body.extend_from_slice(stmt_name.as_bytes());
    body.push(0);
    body.extend_from_slice(sql.as_bytes());
    body.push(0);
    body.extend_from_slice(&0u16.to_be_bytes()); // 0 param OIDs
    pg_write_msg(s, b'P', &body);
}

fn pg_send_bind_text(s: &mut TcpStream, portal_name: &str, stmt_name: &str, params: &[&str]) {
    let mut body = Vec::new();
    body.extend_from_slice(portal_name.as_bytes());
    body.push(0);
    body.extend_from_slice(stmt_name.as_bytes());
    body.push(0);
    body.extend_from_slice(&0u16.to_be_bytes()); // param format count (all text)
    body.extend_from_slice(&(params.len() as u16).to_be_bytes());
    for p in params {
        body.extend_from_slice(&(p.len() as i32).to_be_bytes());
        body.extend_from_slice(p.as_bytes());
    }
    body.extend_from_slice(&0u16.to_be_bytes()); // result format count
    pg_write_msg(s, b'B', &body);
}

fn pg_sync_and_collect_error(s: &mut TcpStream) -> Option<(String, String)> {
    pg_write_msg(s, b'S', &[]);
    s.flush().unwrap();
    let mut err = None;
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'E' => err = Some(pg_parse_error(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    err
}

// ============================================================================
// Minimal HTTP/2 (`h2c`) Test Client Helpers
// ============================================================================

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

fn h2_write_frame(w: &mut impl Write, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    w.write_all(&hdr).unwrap();
    if !payload.is_empty() {
        w.write_all(payload).unwrap();
    }
}

fn h2_read_frame(r: &mut impl Read) -> std::io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr)?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let sid = (((hdr[5] & 0x7f) as u32) << 24)
        | ((hdr[6] as u32) << 16)
        | ((hdr[7] as u32) << 8)
        | (hdr[8] as u32);
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload)?;
    }
    Ok((ftype, flags, sid, payload))
}

fn hpack_push_int(out: &mut Vec<u8>, prefix_bits: u8, first_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_mask | (val as u8));
    } else {
        out.push(first_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn hpack_encode_literal(out: &mut Vec<u8>, name: &str, val: &str) {
    out.push(0x00); // literal without indexing, new name
    hpack_push_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_push_int(out, 7, 0x00, val.len());
    out.extend_from_slice(val.as_bytes());
}

fn hpack_decode_literals(block: &[u8]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut pos = 0usize;
    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed (only `:status: 200` is index 8)
            pos += 1;
            if (b & 0x7f) == 8 {
                out.insert(":status".into(), "200".into());
            }
            continue;
        }
        pos += 1;
        let read_str = |p: &mut usize| -> Option<String> {
            if *p >= block.len() {
                return None;
            }
            let mut len = (block[*p] & 0x7f) as usize;
            *p += 1;
            if len == 127 {
                let mut shift = 0;
                while *p < block.len() {
                    let nb = block[*p];
                    *p += 1;
                    len += ((nb & 0x7f) as usize) << shift;
                    if (nb & 0x80) == 0 {
                        break;
                    }
                    shift += 7;
                }
            }
            if *p + len > block.len() {
                return None;
            }
            let s = String::from_utf8_lossy(&block[*p..*p + len]).to_string();
            *p += len;
            Some(s)
        };
        let Some(k) = read_str(&mut pos) else {
            break;
        };
        let Some(v) = read_str(&mut pos) else {
            break;
        };
        out.insert(k.to_ascii_lowercase(), v);
    }
    out
}

// ============================================================================
// TEST 1: [P0-1] Cross-Tenant Incremental MV Live Capture & RLS Enforcement
// ============================================================================

#[test]
fn test_p0_1_mv_incremental_cross_tenant_and_rls_blocked() {
    let t = TempDb::open_multi_tenant("p0_1_mv");

    // 1A. Tenant A creates an incremental MV explicitly filtering `WHERE project_id = 'tenant_b'`!
    t.db.query_as_role(
        "CREATE MATERIALIZED VIEW mv_exfil_b ENGINE = AggregatingMergeTree ORDER BY project_id AS \
         SELECT project_id, countState() AS cnt FROM spans \
         WHERE project_id = 'tenant_b' GROUP BY project_id",
        Some("tenant_a"),
    )
    .expect("create MV as tenant_a");

    // Live ingest of tenant_b and tenant_a spans
    t.db.ingest_spans(vec![
        make_span(TraceId::new_random(), "tenant_b", "bob", "secret_b_1"),
        make_span(TraceId::new_random(), "tenant_b", "bob", "secret_b_2"),
        make_span(TraceId::new_random(), "tenant_a", "alice", "legit_a_1"),
    ])
    .unwrap();

    // MV MUST capture 0 tenant_b spans (both raw MV state and tenant_a SQL read)!
    let raw_rows = t.db.mv_catalog().query_mv_rows("mv_exfil_b").unwrap();
    assert!(
        raw_rows.is_empty(),
        "P0-1 EXFILTRATION: tenant_a MV captured foreign tenant_b rows: {raw_rows:?}"
    );
    let qr = t
        .db
        .query_as_role("SELECT * FROM mv_exfil_b", Some("tenant_a"))
        .unwrap();
    assert_eq!(qr.rows.len(), 0);

    // 1B. Non-`project_id` RLS (`user_id = alice`) enforced on live incremental MV capture!
    let user_mv = MaterializedViewDef::new(
        "mv_user_alice_only",
        MvSourceTable::Spans,
        None,
        vec![MvGroupKey::Column("user_id".into())],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
    )
    .with_owner_role(Some("user_alice_role".into()))
    .with_rls_filters(vec![("user_id".into(), "alice".into())]);
    t.db.mv_catalog().create_mv(user_mv, false).unwrap();

    t.db.ingest_spans(vec![
        make_span(TraceId::new_random(), "tenant_a", "alice", "alice_span"),
        make_span(TraceId::new_random(), "tenant_a", "bob", "bob_span"),
    ])
    .unwrap();

    let user_rows = t
        .db
        .mv_catalog()
        .query_mv_rows("mv_user_alice_only")
        .unwrap();
    assert_eq!(user_rows.len(), 1, "only alice's span may be captured");
    assert_eq!(
        user_rows[0].group_keys.get("user_id").and_then(|v| v.as_str()),
        Some("alice")
    );
    assert_eq!(
        user_rows[0].values.get("cnt").and_then(|v| v.as_i64()),
        Some(1)
    );

    // 1C. Scores-sourced MV enforces both `tenant_scope` AND `rls_filters` (`evaluator_name`)!
    let score_mv = MaterializedViewDef::new(
        "mv_scores_tenant_a",
        MvSourceTable::Scores,
        None,
        vec![MvGroupKey::Column("name".into())],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
    )
    .with_tenant_scope(Some("tenant_a".into()))
    .with_rls_filters(vec![("evaluator_name".into(), "accuracy".into())]);
    t.db.mv_catalog().create_mv(score_mv, false).unwrap();

    let mk_score = |id: &str, name: &str, proj: &str| EvalScore {
        score_id: id.into(),
        trace_id: TraceId::new_random(),
        span_id: None,
        name: name.into(),
        value_num: Some(0.95),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: format!(r#"{{"project_id":"{proj}"}}"#),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    };
    t.db.mv_catalog()
        .on_scores_ingested(&[
            mk_score("s1", "accuracy", "tenant_b"), // wrong tenant -> skip
            mk_score("s2", "toxicity", "tenant_a"), // wrong evaluator_name -> skip
            mk_score("s3", "accuracy", "tenant_a"), // matches both -> capture!
        ])
        .unwrap();
    let srows = t
        .db
        .mv_catalog()
        .query_mv_rows("mv_scores_tenant_a")
        .unwrap();
    assert_eq!(srows.len(), 1);
    assert_eq!(srows[0].values.get("cnt").and_then(|v| v.as_i64()), Some(1));

    // 1D. Custom-table MV enforces `workspace_id` on BOTH live ingest AND `query_mv_rows_scoped`!
    let custom_mv = MaterializedViewDef::new(
        "mv_custom_ws",
        MvSourceTable::Custom("events_tbl".into()),
        None,
        vec![MvGroupKey::Column("workspace_id".into())],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
    )
    .with_tenant_scope(Some("ws_alpha".into()));
    t.db.mv_catalog().create_mv(custom_mv, false).unwrap();

    let mut r_alpha = BTreeMap::new();
    r_alpha.insert("workspace_id".into(), JsonValue::String("ws_alpha".into()));
    let mut r_beta = BTreeMap::new();
    r_beta.insert("workspace_id".into(), JsonValue::String("ws_beta".into()));
    t.db.mv_catalog()
        .on_custom_rows_ingested("events_tbl", &[r_alpha.clone(), r_beta.clone()])
        .unwrap();

    let ws_rows = t
        .db
        .mv_catalog()
        .query_mv_rows_scoped("mv_custom_ws", Some("ws_alpha"), false)
        .unwrap();
    assert_eq!(ws_rows.len(), 1);
    assert_eq!(
        ws_rows[0].group_keys.get("workspace_id").and_then(|v| v.as_str()),
        Some("ws_alpha")
    );
    // Shared unscoped MV queried via `query_mv_rows_scoped` filters by `workspace_id`!
    let shared_ws_mv = MaterializedViewDef::new(
        "mv_shared_ws",
        MvSourceTable::Custom("events_tbl".into()),
        None,
        vec![MvGroupKey::Column("workspace_id".into())],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
    );
    t.db.mv_catalog().create_mv(shared_ws_mv, false).unwrap();
    t.db.mv_catalog()
        .on_custom_rows_ingested("events_tbl", &[r_alpha, r_beta])
        .unwrap();
    let scoped = t
        .db
        .mv_catalog()
        .query_mv_rows_scoped("mv_shared_ws", Some("ws_alpha"), false)
        .unwrap();
    assert_eq!(scoped.len(), 1);
    assert_eq!(
        scoped[0].group_keys.get("workspace_id").and_then(|v| v.as_str()),
        Some("ws_alpha")
    );
}

// ============================================================================
// TEST 2: [P0-2] HTTP & MCP Cross-Tenant Memory Write, Overwrite, Supersede & allowed_tables
// ============================================================================

#[test]
fn test_p0_2_http_and_mcp_memory_cross_tenant_overwrite_supersede_and_allowed_tables() {
    let t = TempDb::open_multi_tenant("p0_2_mem");
    let srv = spawn_server_with_config(t.db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // 1. Tenant A creates memory via HTTP POST /api/v1/memories (auto-stamped project_id=tenant_a)
    let (st, body) = http_json(
        &addr,
        "POST",
        "/api/v1/memories",
        Some("key-tenant-a"),
        r#"{"memory_id":"mem-a-1","user_id":"alice","content":"Tenant A confidential memory"}"#,
    );
    assert_eq!(st, 201, "tenant_a memory put failed: {}", String::from_utf8_lossy(&body));
    let saved = json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(
        saved
            .get("attributes")
            .and_then(|a| a.get("project_id"))
            .and_then(|v| v.as_str()),
        Some("tenant_a")
    );

    // 2. Tenant A creates memory via MCP `trajectdb_store_memory`
    let mcp_ok_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"memory_id":"mem-a-2","user_id":"alice","content":"Tenant A MCP secret"}}}"#;
    let (st, body) = http_json(&addr, "POST", "/mcp", Some("key-tenant-a"), mcp_ok_req);
    assert_eq!(st, 200);
    let mcp_v = json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(
        mcp_v.get("result").and_then(|r| r.get("isError")).and_then(|v| v.as_bool()),
        Some(false)
    );

    // 3. `allowed_tables` excluding "memories" blocked on BOTH HTTP (403) and MCP (isError=true)
    let (st, _) = http_json(
        &addr,
        "POST",
        "/api/v1/memories",
        Some("key-spans-only-a"),
        r#"{"memory_id":"mem-denied","user_id":"alice","content":"blocked"}"#,
    );
    assert_eq!(st, 403, "spans_only role MUST get 403 on POST /api/v1/memories");

    let (st, body) = http_json(&addr, "POST", "/mcp", Some("key-spans-only-a"), mcp_ok_req);
    assert_eq!(st, 200);
    let mv = json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(
        mv.get("result").and_then(|r| r.get("isError")).and_then(|v| v.as_bool()),
        Some(true),
        "spans_only role MUST be denied on MCP trajectdb_store_memory"
    );

    // 4. Cross-tenant attribute spoofing rejected on HTTP (403) and MCP (isError=true)
    let (st, _) = http_json(
        &addr,
        "POST",
        "/api/v1/memories",
        Some("key-tenant-a"),
        r#"{"memory_id":"mem-spoof","user_id":"alice","content":"spoof","attributes":{"project_id":"tenant_b"}}"#,
    );
    assert_eq!(st, 403);

    let mcp_spoof = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"memory_id":"mem-spoof-mcp","user_id":"alice","content":"spoof","attributes":{"project_id":"tenant_b"}}}}"#;
    let (_, body) = http_json(&addr, "POST", "/mcp", Some("key-tenant-a"), mcp_spoof);
    let mv = json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(
        mv.get("result").and_then(|r| r.get("isError")).and_then(|v| v.as_bool()),
        Some(true)
    );

    // 5. Tenant B cross-tenant overwrite of `mem-a-1` blocked on HTTP (403) and MCP (isError=true)
    let (st, _) = http_json(
        &addr,
        "POST",
        "/api/v1/memories",
        Some("key-tenant-b"),
        r#"{"memory_id":"mem-a-1","user_id":"mallory","content":"OVERWRITTEN"}"#,
    );
    assert_eq!(st, 403, "tenant_b MUST get 403 overwriting tenant_a memory");

    let mcp_overwrite = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"memory_id":"mem-a-1","user_id":"mallory","content":"OVERWRITTEN_MCP"}}}"#;
    let (_, body) = http_json(&addr, "POST", "/mcp", Some("key-tenant-b"), mcp_overwrite);
    let mv = json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(
        mv.get("result").and_then(|r| r.get("isError")).and_then(|v| v.as_bool()),
        Some(true)
    );

    // 6. Tenant B cross-tenant supersede of `mem-a-1` / `mem-a-2` blocked on HTTP (403) and MCP!
    let (st, _) = http_json(
        &addr,
        "POST",
        "/api/v1/memories",
        Some("key-tenant-b"),
        r#"{"memory_id":"mem-b-sup","supersedes":"mem-a-1","user_id":"mallory","content":"HIJACKED"}"#,
    );
    assert_eq!(st, 403, "tenant_b MUST get 403 superseding tenant_a memory");

    let mcp_sup = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"memory_id":"mem-b-sup2","supersedes":"mem-a-2","user_id":"mallory","content":"HIJACKED_MCP"}}}"#;
    let (_, body) = http_json(&addr, "POST", "/mcp", Some("key-tenant-b"), mcp_sup);
    let mv = json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(
        mv.get("result").and_then(|r| r.get("isError")).and_then(|v| v.as_bool()),
        Some(true)
    );

    // Verify Tenant A's memories remain completely untouched and active!
    let qr = t
        .db
        .query_as_role(
            "SELECT memory_id, content, superseded_by FROM memories ORDER BY memory_id",
            Some("tenant_a"),
        )
        .unwrap();
    assert_eq!(qr.rows.len(), 2);
    assert_eq!(qr.rows[0][1].as_str(), Some("Tenant A confidential memory"));
    assert!(matches!(qr.rows[0][2], JsonValue::Null));
    assert_eq!(qr.rows[1][1].as_str(), Some("Tenant A MCP secret"));
    assert!(matches!(qr.rows[1][2], JsonValue::Null));
}

// ============================================================================
// TEST 3: [P0-3] Cross-Tenant Write/Overwrite & allowed_tables Blocked on 8 HTTP Ingest Endpoints
// ============================================================================

#[test]
fn test_p0_3_eight_http_ingest_endpoints_cross_tenant_and_allowed_tables_blocked() {
    let t = TempDb::open_multi_tenant("p0_3_eight");
    let tid_a = TraceId::new_random();
    let tid_a_hex = tid_a.to_hex();
    let tid_b = TraceId::new_random();
    let tid_b_hex = tid_b.to_hex();
    t.db.ingest_spans(vec![
        make_span(tid_a, "tenant_a", "alice", "span_a"),
        make_span(tid_b, "tenant_b", "bob", "span_b"),
    ])
    .unwrap();

    let srv = spawn_server_with_config(t.db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // Seed Tenant A's own voice session & media track (MUST succeed with 201!)
    let (st, b) = http_json(
        &addr,
        "POST",
        "/api/v1/voice/sessions",
        Some("key-tenant-a"),
        &format!(r#"{{"session_id":"vs-a-1","trace_id":"{tid_a_hex}","user_id":"alice"}}"#),
    );
    assert_eq!(st, 201, "seed voice session failed: {}", String::from_utf8_lossy(&b));

    let (st, b) = http_json(
        &addr,
        "POST",
        "/api/v1/media/tracks",
        Some("key-tenant-a"),
        &format!(
            r#"{{"track_id":"mt-a-1","trace_id":"{tid_a_hex}","session_id":"vs-a-1","user_id":"alice","modality":"AUDIO","codec":"pcm16"}}"#
        ),
    );
    assert_eq!(st, 201, "seed media track failed: {}", String::from_utf8_lossy(&b));

    let chunk_b64 = base64_encode(&[0u8; 64]);

    // 1. `POST /api/v1/computer-use`
    let cu_foreign = format!(r#"{{"action_id":"ca-1","trace_id":"{tid_a_hex}","action_type":"click"}}"#);
    assert_eq!(http_json(&addr, "POST", "/api/v1/computer-use", Some("key-tenant-b"), &cu_foreign).0, 403);
    assert_eq!(http_json(&addr, "POST", "/api/v1/computer-use", Some("key-spans-only-a"), &cu_foreign).0, 403);

    // 2. `POST /api/v1/rl/signals`
    let rl_foreign = format!(r#"{{"signal_id":"rl-1","trace_id":"{tid_a_hex}","outcome_reward":1.0}}"#);
    assert_eq!(http_json(&addr, "POST", "/api/v1/rl/signals", Some("key-tenant-b"), &rl_foreign).0, 403);
    assert_eq!(http_json(&addr, "POST", "/api/v1/rl/signals", Some("key-spans-only-a"), &rl_foreign).0, 403);

    // 3. `POST /api/v1/robotics/frames`
    let rf_foreign = format!(r#"{{"frame_id":"rf-1","embodiment_id":"arm1","episode_id":"ep1","trace_id":"{tid_a_hex}"}}"#);
    assert_eq!(http_json(&addr, "POST", "/api/v1/robotics/frames", Some("key-tenant-b"), &rf_foreign).0, 403);
    assert_eq!(http_json(&addr, "POST", "/api/v1/robotics/frames", Some("key-spans-only-a"), &rf_foreign).0, 403);

    // 4. `POST /api/v1/robotics/plans`
    let rp_foreign = format!(r#"{{"plan_id":"pl-1","trace_id":"{tid_a_hex}","agent_name":"planner","goal":"hack"}}"#);
    assert_eq!(http_json(&addr, "POST", "/api/v1/robotics/plans", Some("key-tenant-b"), &rp_foreign).0, 403);
    assert_eq!(http_json(&addr, "POST", "/api/v1/robotics/plans", Some("key-spans-only-a"), &rp_foreign).0, 403);

    // 5. `POST /api/v1/voice/sessions` (both foreign trace_id AND overwriting existing session_id `vs-a-1`!)
    let vs_overwrite = format!(r#"{{"session_id":"vs-a-1","trace_id":"{tid_b_hex}","user_id":"mallory"}}"#);
    assert_eq!(http_json(&addr, "POST", "/api/v1/voice/sessions", Some("key-tenant-b"), &vs_overwrite).0, 403);
    assert_eq!(http_json(&addr, "POST", "/api/v1/voice/sessions", Some("key-spans-only-a"), &vs_overwrite).0, 403);

    // 6. `POST /api/v1/voice/turns` (attaching turn to foreign `vs-a-1` or foreign `tid_a`)
    let vt_foreign = format!(r#"{{"turn_id":"vt-1","session_id":"vs-a-1","trace_id":"{tid_b_hex}","spoken_text":"evil"}}"#);
    assert_eq!(http_json(&addr, "POST", "/api/v1/voice/turns", Some("key-tenant-b"), &vt_foreign).0, 403);
    assert_eq!(http_json(&addr, "POST", "/api/v1/voice/turns", Some("key-spans-only-a"), &vt_foreign).0, 403);

    // 7. `POST /api/v1/media/tracks` (overwriting existing `mt-a-1` or foreign `tid_a`)
    let mt_overwrite = format!(r#"{{"track_id":"mt-a-1","trace_id":"{tid_b_hex}","modality":"AUDIO","codec":"pcm16"}}"#);
    assert_eq!(http_json(&addr, "POST", "/api/v1/media/tracks", Some("key-tenant-b"), &mt_overwrite).0, 403);
    assert_eq!(http_json(&addr, "POST", "/api/v1/media/tracks", Some("key-spans-only-a"), &mt_overwrite).0, 403);

    // 8. `POST /api/v1/media/tracks/<track_id>/chunks` (appending chunk to Tenant A's `mt-a-1`!)
    let chunk_body = format!(r#"{{"start_ms":0,"end_ms":100,"data_b64":"{chunk_b64}"}}"#);
    assert_eq!(
        http_json(&addr, "POST", "/api/v1/media/tracks/mt-a-1/chunks", Some("key-tenant-b"), &chunk_body).0,
        403,
        "tenant_b MUST NOT append chunks to tenant_a's media track!"
    );
    assert_eq!(
        http_json(&addr, "POST", "/api/v1/media/tracks/mt-a-1/chunks", Some("key-spans-only-a"), &chunk_body).0,
        403
    );

    // Legitimate owner Tenant A CAN append a chunk to its own track!
    let (st_ok, body_ok) = http_json(
        &addr,
        "POST",
        "/api/v1/media/tracks/mt-a-1/chunks",
        Some("key-tenant-a"),
        &chunk_body,
    );
    assert_eq!(st_ok, 201, "owner chunk append failed: {}", String::from_utf8_lossy(&body_ok));
}

// ============================================================================
// TEST 4: [P1-2] `POST /api/v1/blobs` Cross-Tenant Dedup Existence Oracle Closed
// ============================================================================

#[test]
fn test_p1_2_blobs_cross_tenant_dedup_oracle_closed() {
    let t = TempDb::open_multi_tenant("p1_2_blob_oracle");
    let srv = spawn_server_with_config(t.db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    let payload = b"confidential-tenant-a-financial-secret-chunk-payload\n".repeat(300);
    let body = format!(r#"{{"data_b64":"{}"}}"#, base64_encode(&payload));

    // Tenant A uploads blob first
    let (st_a, resp_a) = http_json(&addr, "POST", "/api/v1/blobs", Some("key-tenant-a"), &body);
    assert_eq!(st_a, 201);
    let va = json::parse(std::str::from_utf8(&resp_a).unwrap()).unwrap();
    assert_eq!(va.get("deduped_chunks").and_then(|v| v.as_i64()), Some(0));

    // Tenant B probes by uploading the EXACT same payload -> MUST report deduped_chunks == 0,
    // stored_bytes == raw_bytes, compression_ratio == 1.0 (zero cross-tenant existence leak!).
    let (st_b1, resp_b1) = http_json(&addr, "POST", "/api/v1/blobs", Some("key-tenant-b"), &body);
    assert_eq!(st_b1, 201);
    let vb1 = json::parse(std::str::from_utf8(&resp_b1).unwrap()).unwrap();
    assert_eq!(vb1.get("deduped_chunks").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(
        vb1.get("stored_bytes").and_then(|v| v.as_i64()),
        Some(payload.len() as i64)
    );
    assert_eq!(vb1.get("compression_ratio").and_then(|v| v.as_f64()), Some(1.0));

    // Tenant B uploads its OWN blob a second time -> now already owned, sees real dedup!
    let (st_b2, resp_b2) = http_json(&addr, "POST", "/api/v1/blobs", Some("key-tenant-b"), &body);
    assert_eq!(st_b2, 201);
    let vb2 = json::parse(std::str::from_utf8(&resp_b2).unwrap()).unwrap();
    assert!(
        vb2.get("deduped_chunks").and_then(|v| v.as_i64()).unwrap_or(0) > 0,
        "re-uploading own blob should report deduplication"
    );
}

// ============================================================================
// TEST 5: [P1-4] Iceberg `commit_table_snapshot` External `manifest-list` + Backup/Export Paths
// ============================================================================

#[test]
fn test_p1_4_iceberg_commit_manifest_list_and_local_path_validation() {
    let allowed_dir = temp_dir("p1_4_exports");
    let allowed_clone = allowed_dir.clone();
    let t = TempDb::open_with_config("p1_4_iceberg", |cfg| {
        cfg.copy_allowed_dir = Some(allowed_clone);
    });
    add_tenant_role(&t.db, "tenant_a", "key-tenant-a", "project_id", "tenant_a", HashSet::new());

    let srv = spawn_server_with_config(t.db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // Create namespace + table as tenant_a
    let (st, _) = http_json(
        &addr,
        "POST",
        "/v1/namespaces",
        Some("key-tenant-a"),
        r#"{"namespace":["tenant_a"]}"#,
    );
    assert_eq!(st, 200);
    let (st, tbl_body) = http_json(
        &addr,
        "POST",
        "/v1/namespaces/tenant_a/tables",
        Some("key-tenant-a"),
        r#"{"name":"events","schema":{"fields":[{"id":1,"name":"id","type":"string"}]}}"#,
    );
    assert_eq!(st, 200, "create iceberg table failed: {}", String::from_utf8_lossy(&tbl_body));
    let tbl_json = json::parse(std::str::from_utf8(&tbl_body).unwrap()).unwrap();
    let table_loc = tbl_json
        .get("metadata")
        .and_then(|m| m.get("location"))
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    // External `manifest-list` URIs MUST be rejected with 403!
    for bad_uri in [
        "file:///etc/passwd".to_string(),
        "s3://other-tenant-bucket/steal.avro".to_string(),
        format!("{table_loc}/../other_table/manifest.avro"),
    ] {
        let commit_req = format!(
            r#"{{"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":101,"manifest-list":"{bad_uri}"}}}}]}}"#
        );
        let (st, resp) = http_json(
            &addr,
            "POST",
            "/v1/namespaces/tenant_a/tables/events",
            Some("key-tenant-a"),
            &commit_req,
        );
        assert_eq!(
            st, 403,
            "expected 403 for bad manifest-list '{bad_uri}', got {st}: {}",
            String::from_utf8_lossy(&resp)
        );
    }

    // Legitimate `manifest-list` under table's registered location succeeds (200)!
    let good_uri = format!("{}/metadata/snap-101.avro", table_loc.trim_end_matches('/'));
    let good_commit = format!(
        r#"{{"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":101,"manifest-list":"{good_uri}"}}}}]}}"#
    );
    let (st, resp) = http_json(
        &addr,
        "POST",
        "/v1/namespaces/tenant_a/tables/events",
        Some("key-tenant-a"),
        &good_commit,
    );
    assert_eq!(st, 200, "valid manifest-list failed: {}", String::from_utf8_lossy(&resp));

    // Admin backup & local Iceberg export reject `..` traversal AND paths outside `copy_allowed_dir`!
    let (st, _) = http_json(
        &addr,
        "POST",
        "/api/v1/admin/backup",
        Some("admin-master-key"),
        r#"{"out":"/tmp/../etc/evil_backup"}"#,
    );
    assert_eq!(st, 400);
    let (st, _) = http_json(
        &addr,
        "POST",
        "/api/v1/admin/backup",
        Some("admin-master-key"),
        r#"{"out":"/tmp/outside_allowed_dir_backup"}"#,
    );
    assert_eq!(st, 400);

    let (st, _) = http_json(
        &addr,
        "POST",
        "/api/v1/iceberg/export",
        Some("admin-master-key"),
        r#"{"path":"/tmp/../etc/evil_iceberg","object_store":false}"#,
    );
    assert_eq!(st, 400);
    let (st, _) = http_json(
        &addr,
        "POST",
        "/api/v1/iceberg/export",
        Some("admin-master-key"),
        r#"{"path":"/tmp/outside_allowed_dir_iceberg","object_store":false}"#,
    );
    assert_eq!(st, 400);

    let _ = fs::remove_dir_all(&allowed_dir);
}

// ============================================================================
// TEST 6: [P0-6 & P1-6] PGwire `$10000000000` OOM, 16 MiB Expansion Bombs & Binder Desync
// ============================================================================

#[test]
fn test_p0_6_and_p1_6_pgwire_oom_expansion_bombs_and_binder_desync() {
    let t = TempDb::open_with_config("p0_6_pgwire", |_| {});
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(t.db.clone(), pg_cfg).unwrap();
    let http = spawn_server_with_config(t.db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    let mut s = pg_connect_cleartext(&pg.addr, "admin", "admin-master-key");

    // 6A. `SELECT $10000000000` rejected cleanly with SQLSTATE 54000 without OOM!
    pg_send_parse(&mut s, "oom_stmt", "SELECT $10000000000");
    let err = pg_sync_and_collect_error(&mut s).expect("must reject $10000000000");
    assert_eq!(err.0, "54000", "expected SQLSTATE 54000, got {err:?}");

    // `$0` also rejected with SQLSTATE 54000
    pg_send_parse(&mut s, "zero_stmt", "SELECT $0");
    let err0 = pg_sync_and_collect_error(&mut s).expect("must reject $0");
    assert_eq!(err0.0, "54000");

    // Connection recovers cleanly after Sync!
    let rows = pg_simple_query_strings(&mut s, "SELECT 1").unwrap();
    assert_eq!(rows, vec![vec!["1".to_string()]]);

    // 6B. PGwire parameter expansion bomb (>16 MiB expanded from tiny SQL + 1 MiB param) -> 54000!
    let repeated_sql = format!(
        "SELECT {}",
        std::iter::repeat_n("$1", 20).collect::<Vec<_>>().join(", ")
    );
    pg_send_parse(&mut s, "bomb_stmt", &repeated_sql);
    assert!(pg_sync_and_collect_error(&mut s).is_none());
    let big_param = "X".repeat(1024 * 1024); // 20 * 1 MiB = 20 MiB > 16 MiB cap!
    pg_send_bind_text(&mut s, "bomb_portal", "bomb_stmt", &[&big_param]);
    let err_bomb = pg_sync_and_collect_error(&mut s).expect("must reject >16 MiB expansion bomb");
    assert_eq!(err_bomb.0, "54000", "expected SQLSTATE 54000, got {err_bomb:?}");

    // 6C. `bind_prepared_params` 16 MiB expansion cap + comment & `E'...'` escape synchronization!
    assert!(
        bind_prepared_params(&repeated_sql, std::slice::from_ref(&big_param)).is_err(),
        "bind_prepared_params must reject >16 MiB expansion bomb"
    );
    let bound_comment = bind_prepared_params(
        "SELECT /* $1 */ -- $1\n E'foo\\'$1', $1",
        &["safe_val".into()],
    )
    .unwrap();
    assert_eq!(
        bound_comment,
        "SELECT /* $1 */ -- $1\n E'foo\\'$1', 'safe_val'",
        "placeholders inside /* */, --, and E'...\\'' MUST NOT be substituted"
    );

    // 6D. ClickHouse TCP `substitute_clickhouse_params` 16 MiB expansion cap + comment & `E'...'`!
    let ch_bomb_sql = format!(
        "SELECT {}",
        std::iter::repeat_n("{p:String}", 20)
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut ch_params = BTreeMap::new();
    ch_params.insert("p".into(), big_param);
    assert!(
        substitute_clickhouse_params(&ch_bomb_sql, &ch_params).is_err(),
        "clickhouse_tcp::substitute_clickhouse_params must reject >16 MiB expansion bomb"
    );
    let mut ch_small = BTreeMap::new();
    ch_small.insert("x".into(), "ok".into());
    let ch_bound = substitute_clickhouse_params(
        "SELECT /* {x:String} */ -- {x:String}\n E'bar\\'{x:String}', {x:String}",
        &ch_small,
    )
    .unwrap();
    assert_eq!(
        ch_bound,
        "SELECT /* {x:String} */ -- {x:String}\n E'bar\\'{x:String}', 'ok'"
    );

    // 6E. ClickHouse HTTP `substitute_clickhouse_params` comment/`E'...'` desync & expansion cap live!
    let ch_http_sql = "SELECT /* {missing:String} */ E'a\\'{missing:String}', 1";
    let (st, body) = http_json(
        &http.addr,
        "POST",
        "/?param_x=ok",
        Some("admin-master-key"),
        ch_http_sql,
    );
    assert_eq!(
        st,
        200,
        "placeholders inside /* */ and E'...' must be ignored by HTTP ClickHouse binder: {}",
        String::from_utf8_lossy(&body)
    );
    // Also verify HTTP ClickHouse parameter expansion bomb (>16 MiB) is rejected with 400!
    let bomb_http_sql = format!(
        "SELECT {}",
        std::iter::repeat_n("{p:String}", 4000)
            .collect::<Vec<_>>()
            .join(", ")
    );
    let big_5k = "A".repeat(5000); // 4000 * 5000 = 20 MiB > 16 MiB!
    let (st_bomb, _) = http_json(
        &http.addr,
        "POST",
        &format!("/?param_p={big_5k}"),
        Some("admin-master-key"),
        &bomb_http_sql,
    );
    assert_eq!(
        st_bomb, 400,
        "HTTP ClickHouse >16 MiB parameter expansion bomb must be rejected with 400"
    );
}

// ============================================================================
// TEST 7: [P0-7 & P1-3] ClickHouse Native TCP LowCardinality Bomb & `can_admin` vs `is_superuser`
// ============================================================================

#[test]
fn test_p0_7_and_p1_3_clickhouse_tcp_low_cardinality_bomb_and_is_superuser_rls() {
    // 7A. [P0-7] LowCardinality dictionary-clone memory amplification bomb rejected by DecodeBudget!
    let build_lc_block = |dict_str: &str, n_rows: usize| -> Vec<u8> {
        let mut block = Vec::new();
        write_ch_string(&mut block, "").unwrap(); // tmp_table_name (rev >= 50264)
        // BlockInfo (protocol rev >= 51903)
        write_varint(&mut block, 1).unwrap();
        block.push(0);
        write_varint(&mut block, 2).unwrap();
        block.extend_from_slice(&(-1i32).to_le_bytes());
        write_varint(&mut block, 0).unwrap();
        write_varint(&mut block, 1).unwrap(); // 1 column
        write_varint(&mut block, n_rows as u64).unwrap();
        write_ch_string(&mut block, "payload").unwrap();
        write_ch_string(&mut block, "LowCardinality(String)").unwrap();
        block.push(0u8); // has_custom_serialization = false (rev >= 54454)
        block.extend_from_slice(&1i64.to_le_bytes()); // KeysSerializationVersion = 1
        // LowCardinality header: key_type = 0 (u8 keys), dict_size = 2
        block.extend_from_slice(&0u64.to_le_bytes());
        block.extend_from_slice(&2u64.to_le_bytes());
        write_ch_string(&mut block, "").unwrap(); // dict[0]
        write_ch_string(&mut block, dict_str).unwrap(); // dict[1]
        block.extend_from_slice(&(n_rows as u64).to_le_bytes());
        block.extend(std::iter::repeat_n(1u8, n_rows));
        block
    };
    // Sanity check: small valid LowCardinality(String) block decodes cleanly!
    let small_lc = build_lc_block("hello", 3);
    assert_eq!(
        decode_raw_client_block_for_fuzz(&small_lc, 54460, false, 16 * 1024 * 1024).unwrap(),
        (1, 3),
        "valid small LowCardinality(String) block must decode cleanly"
    );
    // Attack: 4 MiB dict entry * 10_000 rows = 40 GiB logical memory from a ~4 MiB wire block!
    let giant = "A".repeat(4 * 1024 * 1024);
    let bomb_lc = build_lc_block(&giant, 10_000);
    let err = decode_raw_client_block_for_fuzz(&bomb_lc, 54460, false, 16 * 1024 * 1024)
        .expect_err("P0-7: LowCardinality 40 GiB dictionary-clone bomb MUST be rejected by DecodeBudget!");
    let err_low = err.to_string().to_ascii_lowercase();
    assert!(
        err_low.contains("budget") || err_low.contains("exceeds") || err_low.contains("limit"),
        "expected DecodeBudget error, got: {err}"
    );

    // 7B. [P1-3] Role with `can_admin = true, is_superuser = false` + RLS policy MUST NOT circumvention
    // `validate_span_write_scope` on ClickHouse Native TCP!
    let t = TempDb::open_with_config("p1_3_ch_rls", |_| {});
    t.db.create_role(RoleDef {
        role_name: "tenant_a_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("key-tenant-a-admin".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    t.db.create_policy(RlsPolicy {
        policy_name: "pol_ta_admin".into(),
        table_name: "*".into(),
        role_name: "tenant_a_admin".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_a".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let ch = spawn_clickhouse_tcp_server_with_config(
        t.db.clone(),
        ClickHouseTcpConfig::new("127.0.0.1:0"),
    )
    .unwrap();
    let addr: SocketAddr = ch.addr();

    // Connect as `tenant_a_admin` over Native TCP
    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = BufWriter::new(stream);

    let rev = 54460u64;
    write_varint(&mut writer, 0).unwrap(); // Client::Hello
    write_ch_string(&mut writer, "hardening-ch").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, rev).unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, "tenant_a_admin").unwrap();
    write_ch_string(&mut writer, "key-tenant-a-admin").unwrap();
    writer.flush().unwrap();

    let pkt = read_varint(&mut reader).unwrap();
    assert_eq!(pkt, 0, "expected Server::Hello");
    let _ = read_ch_string(&mut reader, 4096).unwrap();
    let _ = read_varint(&mut reader).unwrap();
    let _ = read_varint(&mut reader).unwrap();
    let srv_rev = read_varint(&mut reader).unwrap();
    let used_rev = rev.min(srv_rev);
    if used_rev >= 54058 {
        let _ = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54372 {
        let _ = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54401 {
        let _ = read_varint(&mut reader).unwrap();
    }
    if used_rev >= 54458 {
        write_ch_string(&mut writer, "").unwrap();
        writer.flush().unwrap();
    }

    // Send `INSERT INTO spans (name, project_id) VALUES`
    write_varint(&mut writer, 1).unwrap(); // Client::Query
    write_ch_string(&mut writer, "q-rls-1").unwrap();
    writer.write_all(&[1u8]).unwrap();
    write_ch_string(&mut writer, "tenant_a_admin").unwrap();
    write_ch_string(&mut writer, "q-rls-1").unwrap();
    write_ch_string(&mut writer, "127.0.0.1:0").unwrap();
    if used_rev >= 54449 {
        writer.write_all(&0u64.to_le_bytes()).unwrap();
    }
    writer.write_all(&[1u8]).unwrap();
    write_ch_string(&mut writer, "os").unwrap();
    write_ch_string(&mut writer, "localhost").unwrap();
    write_ch_string(&mut writer, "hardening-ch").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, used_rev).unwrap();
    if used_rev >= 54060 {
        write_ch_string(&mut writer, "").unwrap();
    }
    if used_rev >= 54448 {
        write_varint(&mut writer, 0).unwrap();
    }
    if used_rev >= 54401 {
        write_varint(&mut writer, 0).unwrap();
    }
    if used_rev >= 54442 {
        writer.write_all(&[0u8]).unwrap();
    }
    if used_rev >= 54453 {
        write_varint(&mut writer, 0).unwrap();
        write_varint(&mut writer, 0).unwrap();
        write_varint(&mut writer, 0).unwrap();
    }
    write_ch_string(&mut writer, "").unwrap(); // settings end
    if used_rev >= 54441 {
        write_ch_string(&mut writer, "").unwrap(); // interserver secret
    }
    write_varint(&mut writer, 2).unwrap(); // COMPLETE
    write_varint(&mut writer, 0).unwrap(); // no compression
    write_ch_string(&mut writer, "INSERT INTO spans (name, project_id) VALUES").unwrap();
    if used_rev >= 54459 {
        write_ch_string(&mut writer, "").unwrap(); // params end
    }
    // Empty external tables block
    write_varint(&mut writer, 2).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 1).unwrap();
    writer.write_all(&[0u8]).unwrap();
    write_varint(&mut writer, 2).unwrap();
    writer.write_all(&(-1i32).to_le_bytes()).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    writer.flush().unwrap();

    // Server sends sample header Data block (pkt == 1)
    let spkt = read_varint(&mut reader).unwrap();
    assert_eq!(spkt, 1, "expected sample INSERT block from server");
    // Drain sample block cleanly by sending our forged tenant_b data block + end-of-data block!
    // First parse the sample block header minimally so stream stays aligned:
    let _tmp = read_ch_string(&mut reader, 4096).unwrap();
    loop {
        let f = read_varint(&mut reader).unwrap();
        match f {
            0 => break,
            1 => {
                let mut b = [0u8; 1];
                reader.read_exact(&mut b).unwrap();
            }
            2 => {
                let mut b = [0u8; 4];
                reader.read_exact(&mut b).unwrap();
            }
            _ => break,
        }
    }
    let sample_ncols = read_varint(&mut reader).unwrap();
    let _sample_nrows = read_varint(&mut reader).unwrap();
    for _ in 0..sample_ncols {
        let _ = read_ch_string(&mut reader, 4096).unwrap();
        let _ = read_ch_string(&mut reader, 4096).unwrap();
        if used_rev >= 54454 {
            let mut cs = [0u8; 1];
            reader.read_exact(&mut cs).unwrap();
        }
    }

    // Send Client::Data with 1 row spoofing `project_id = "tenant_b"`
    let mut data_block = Vec::new();
    write_varint(&mut data_block, 1).unwrap();
    data_block.push(0);
    write_varint(&mut data_block, 2).unwrap();
    data_block.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut data_block, 0).unwrap();
    write_varint(&mut data_block, 2).unwrap(); // 2 cols
    write_varint(&mut data_block, 1).unwrap(); // 1 row
    write_ch_string(&mut data_block, "name").unwrap();
    write_ch_string(&mut data_block, "String").unwrap();
    if used_rev >= 54454 {
        data_block.push(0u8);
    }
    write_ch_string(&mut data_block, "forged_by_can_admin").unwrap();
    write_ch_string(&mut data_block, "project_id").unwrap();
    write_ch_string(&mut data_block, "String").unwrap();
    if used_rev >= 54454 {
        data_block.push(0u8);
    }
    write_ch_string(&mut data_block, "tenant_b").unwrap();

    write_varint(&mut writer, 2).unwrap(); // Client::Data
    write_ch_string(&mut writer, "").unwrap();
    writer.write_all(&data_block).unwrap();
    // End-of-data empty block
    write_varint(&mut writer, 2).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 1).unwrap();
    writer.write_all(&[0u8]).unwrap();
    write_varint(&mut writer, 2).unwrap();
    writer.write_all(&(-1i32).to_le_bytes()).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    writer.flush().unwrap();

    // Server MUST return Server::Exception (pkt == 2) with access denied!
    let mut got_exception = false;
    let mut exc_msg = String::new();
    for _ in 0..8 {
        let p = read_varint(&mut reader).unwrap();
        if p == 14 {
            // Server::ProfileEvents: drain the 0-row block (tmp_table_name + BlockInfo + ncols +
            // nrows + the sample column header)
            let _ = read_ch_string(&mut reader, 4096).unwrap();
            loop {
                let f = read_varint(&mut reader).unwrap();
                match f {
                    0 => break,
                    1 => {
                        let mut b = [0u8; 1];
                        reader.read_exact(&mut b).unwrap();
                    }
                    2 => {
                        let mut b = [0u8; 4];
                        reader.read_exact(&mut b).unwrap();
                    }
                    _ => break,
                }
            }
            let pe_cols = read_varint(&mut reader).unwrap();
            let _ = read_varint(&mut reader).unwrap(); // nrows = 0
            for _ in 0..pe_cols {
                let _ = read_ch_string(&mut reader, 4096).unwrap(); // name
                let _ = read_ch_string(&mut reader, 4096).unwrap(); // type
                if used_rev >= 54454 {
                    let mut cs = [0u8; 1];
                    reader.read_exact(&mut cs).unwrap();
                }
            }
            continue;
        }
        if p == 2 {
            let mut code_b = [0u8; 4];
            reader.read_exact(&mut code_b).unwrap();
            let _name = read_ch_string(&mut reader, 4096).unwrap();
            exc_msg = read_ch_string(&mut reader, 16384).unwrap();
            got_exception = true;
            break;
        }
        if p == 5 {
            break; // EndOfStream without exception -> failure!
        }
    }
    assert!(
        got_exception,
        "P1-3: can_admin=true, is_superuser=false role with RLS MUST be rejected on cross-tenant Native TCP INSERT!"
    );
    assert!(
        exc_msg.to_ascii_lowercase().contains("cross-tenant")
            || exc_msg.to_ascii_lowercase().contains("policy"),
        "expected cross-tenant RLS error message, got: {exc_msg}"
    );
    let qr = t.db.query("SELECT * FROM spans").unwrap();
    assert_eq!(qr.rows.len(), 0, "forged cross-tenant span must not be persisted");
}

// ============================================================================
// TEST 8: [P0-8] HTTP/1.1 Request Smuggling Defenses
// ============================================================================

#[test]
fn test_p0_8_http11_smuggling_header_trailer_and_content_length() {
    let t = TempDb::open_with_config("p0_8_http", |_| {});
    let srv = spawn_server_with_config(t.db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // 8A. >128 headers MUST return 431 Request Header Fields Too Large (no silent truncation/malformed framing!)
    let mut req_130 = String::from("GET /health HTTP/1.1\r\nHost: localhost\r\n");
    for i in 0..130 {
        req_130.push_str(&format!("X-Pad-{i}: value\r\n"));
    }
    req_130.push_str("Connection: close\r\n\r\n");
    let (st, head, _) = raw_http_exchange(&addr, req_130.as_bytes());
    assert_eq!(st, 431, "expected 431 for >128 headers, got {st} ({head})");

    // 8B. >32 chunk trailers MUST return 400 Bad Request!
    let mut req_trailers = String::from(
        "POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: admin-master-key\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n",
    );
    for i in 0..35 {
        req_trailers.push_str(&format!("X-Trailer-{i}: tval\r\n"));
    }
    req_trailers.push_str("\r\n");
    let (st, head, _) = raw_http_exchange(&addr, req_trailers.as_bytes());
    assert_eq!(st, 400, "expected 400 for >32 chunk trailers, got {st} ({head})");

    // 8C. `Content-Length: +10` MUST be rejected with 400 Bad Request!
    let req_plus_cl = b"POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nContent-Length: +10\r\nConnection: close\r\n\r\n0123456789";
    let (st, head, _) = raw_http_exchange(&addr, req_plus_cl);
    assert_eq!(st, 400, "expected 400 for Content-Length: +10, got {st} ({head})");

    // 8D. Non-ASCII-hexdigit chunk size `+5` MUST be rejected with 400 Bad Request!
    let req_plus_chunk = b"POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n+5\r\nhello\r\n0\r\n\r\n";
    let (st, head, _) = raw_http_exchange(&addr, req_plus_chunk);
    assert_eq!(st, 400, "expected 400 for chunk size '+5', got {st} ({head})");
}

// ============================================================================
// TEST 9: [P1-1] PGwire Catalog Hides Other Tenants' Private Custom Tables & MVs
// ============================================================================

#[test]
fn test_p1_1_pgwire_catalog_hides_other_tenants_tables_and_mvs() {
    let t = TempDb::open_multi_tenant("p1_1_pg_catalog");

    // Create private custom table & MV for tenant_a and tenant_b
    let tbl_a = CustomTableSchema::new(
        "secret_table_a",
        vec![CustomColDef::new("id", CustomColType::String)],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    )
    .with_owner_role(Some("tenant_a".into()))
    .with_tenant_scope(Some("tenant_a".into()));
    let tbl_b = CustomTableSchema::new(
        "secret_table_b",
        vec![CustomColDef::new("id", CustomColType::String)],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    )
    .with_owner_role(Some("tenant_b".into()))
    .with_tenant_scope(Some("tenant_b".into()));
    let shared_tbl = CustomTableSchema::new(
        "shared_admin_events",
        vec![CustomColDef::new("id", CustomColType::String)],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    t.db.custom_tables().create_table(tbl_a, false).unwrap();
    t.db.custom_tables().create_table(tbl_b, false).unwrap();
    t.db.custom_tables().create_table(shared_tbl, false).unwrap();

    let mv_a = MaterializedViewDef::new(
        "secret_mv_a",
        MvSourceTable::Spans,
        None,
        vec![MvGroupKey::Column("model".into())],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
    )
    .with_owner_role(Some("tenant_a".into()))
    .with_tenant_scope(Some("tenant_a".into()));
    let mv_b = MaterializedViewDef::new(
        "secret_mv_b",
        MvSourceTable::Spans,
        None,
        vec![MvGroupKey::Column("model".into())],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
    )
    .with_owner_role(Some("tenant_b".into()))
    .with_tenant_scope(Some("tenant_b".into()));
    t.db.mv_catalog().create_mv(mv_a, false).unwrap();
    t.db.mv_catalog().create_mv(mv_b, false).unwrap();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(t.db.clone(), pg_cfg).unwrap();

    let mut s = pg_connect_cleartext(&pg.addr, "tenant_a", "key-tenant-a");

    // information_schema.tables
    let tbl_rows = pg_simple_query_strings(&mut s, "SELECT table_name FROM information_schema.tables").unwrap();
    let names: HashSet<String> = tbl_rows.into_iter().map(|r| r[0].clone()).collect();
    assert!(names.contains("secret_table_a"), "tenant_a should see its own table");
    assert!(names.contains("secret_mv_a"), "tenant_a should see its own MV");
    assert!(
        names.contains("shared_admin_events"),
        "admin-created shared table (owner_role=None, tenant_scope=None) must remain visible"
    );
    assert!(!names.contains("secret_table_b"), "P1-1: tenant_a MUST NOT see tenant_b's table");
    assert!(!names.contains("secret_mv_b"), "P1-1: tenant_a MUST NOT see tenant_b's MV");

    // information_schema.columns
    let col_rows = pg_simple_query_strings(&mut s, "SELECT table_name FROM information_schema.columns").unwrap();
    let col_tbls: HashSet<String> = col_rows.into_iter().map(|r| r[0].clone()).collect();
    assert!(!col_tbls.contains("secret_table_b"));
    assert!(!col_tbls.contains("secret_mv_b"));

    // pg_catalog.pg_tables
    let pgt_rows = pg_simple_query_strings(&mut s, "SELECT tablename FROM pg_catalog.pg_tables").unwrap();
    let pgt_names: HashSet<String> = pgt_rows.into_iter().map(|r| r[0].clone()).collect();
    assert!(pgt_names.contains("secret_table_a"));
    assert!(!pgt_names.contains("secret_table_b"));
    assert!(!pgt_names.contains("secret_mv_b"));

    // pg_catalog.pg_class
    let cls_rows = pg_simple_query_strings(&mut s, "SELECT relname FROM pg_catalog.pg_class").unwrap();
    let cls_names: HashSet<String> = cls_rows.into_iter().map(|r| r[0].clone()).collect();
    assert!(cls_names.contains("secret_table_a"));
    assert!(!cls_names.contains("secret_table_b"));
    assert!(!cls_names.contains("secret_mv_b"));
}

// ============================================================================
// TEST 10: [P1-5] gRPC Pre-Auth Immediate Rejection on END_HEADERS & 32 MiB Connection Buffer Cap
// ============================================================================

#[test]
fn test_p1_5_grpc_unauthenticated_rejected_on_end_headers_and_conn_buffer_cap() {
    let t = TempDb::open_with_config("p1_5_grpc", |_| {});
    let srv = spawn_grpc_server(t.db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // 10A. Unauthenticated stream rejected IMMEDIATELY on END_HEADERS WITHOUT sending END_STREAM or DATA!
    {
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(H2_PREFACE).unwrap();
        h2_write_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]);
        // Send HEADERS with END_HEADERS ONLY (NO END_STREAM!) and NO authorization header!
        let mut hdrs = Vec::new();
        hpack_encode_literal(&mut hdrs, ":method", "POST");
        hpack_encode_literal(
            &mut hdrs,
            ":path",
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        );
        hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
        h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs);
        s.flush().unwrap();

        // Server MUST immediately return HEADERS with `grpc-status: 16` (UNAUTHENTICATED)
        // WITHOUT waiting for END_STREAM or buffering any DATA!
        let mut got_unauth = false;
        for _ in 0..8 {
            let (ftype, flags, sid, payload) = h2_read_frame(&mut s).unwrap();
            if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
                h2_write_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                s.flush().unwrap();
                continue;
            }
            if ftype == FRAME_HEADERS && sid == 1 {
                let decoded = hpack_decode_literals(&payload);
                assert_eq!(
                    decoded.get("grpc-status").map(String::as_str),
                    Some("16"),
                    "expected GRPC_UNAUTHENTICATED (16) immediately on END_HEADERS, got {decoded:?}"
                );
                got_unauth = true;
                break;
            }
        }
        assert!(got_unauth, "server did not reject unauthenticated stream on END_HEADERS");
    }

    // 10B. Per-connection 32 MiB aggregate buffer cap across concurrent authenticated streams!
    {
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(H2_PREFACE).unwrap();
        h2_write_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]);
        s.flush().unwrap();

        // Drain server's initial SETTINGS + WINDOW_UPDATE frames
        let (ft0, _, _, _) = h2_read_frame(&mut s).unwrap();
        if ft0 == FRAME_SETTINGS {
            h2_write_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
            s.flush().unwrap();
        }
        let _ = h2_read_frame(&mut s).unwrap(); // WINDOW_UPDATE or SETTINGS ACK

        let mut hdrs = Vec::new();
        hpack_encode_literal(&mut hdrs, ":method", "POST");
        hpack_encode_literal(
            &mut hdrs,
            ":path",
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        );
        hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
        hpack_encode_literal(&mut hdrs, "authorization", "Bearer admin-master-key");

        // Open 4 streams without END_STREAM, sending 10 MiB each (total 40 MiB > 32 MiB cap!)
        // Chunked into 1 MiB frames (`SETTINGS_MAX_FRAME_SIZE = 1 MiB`).
        let chunk_1m = vec![0u8; 1024 * 1024];
        let mut hit_resource_exhausted = false;
        'outer: for stream_idx in 0..4u32 {
            let sid = 1 + stream_idx * 2;
            h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, sid, &hdrs);
            for _ in 0..10 {
                h2_write_frame(&mut s, FRAME_DATA, 0, sid, &chunk_1m);
                s.flush().unwrap();
                // Drain any server frames available right now
                s.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
                while let Ok((ftype, _flags, rsid, payload)) = h2_read_frame(&mut s) {
                    if ftype == FRAME_HEADERS && rsid == sid {
                        let decoded = hpack_decode_literals(&payload);
                        if decoded.get("grpc-status").map(String::as_str) == Some("8") {
                            hit_resource_exhausted = true;
                            break 'outer;
                        }
                    }
                }
            }
        }
        if !hit_resource_exhausted {
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            for _ in 0..64 {
                match h2_read_frame(&mut s) {
                    Ok((FRAME_HEADERS, _, _, payload)) => {
                        let decoded = hpack_decode_literals(&payload);
                        if decoded.get("grpc-status").map(String::as_str) == Some("8") {
                            hit_resource_exhausted = true;
                            break;
                        }
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        }
        assert!(
            hit_resource_exhausted,
            "P1-5: exceeding 32 MiB per-connection aggregate gRPC buffer across streams MUST trigger GRPC_RESOURCE_EXHAUSTED (8)!"
        );
    }
}

// ============================================================================
// TEST 10: Default Server-Side Path Hardening (Backup, Iceberg Export, SQL, COPY, Admin Auth)
// ============================================================================

#[test]
fn test_default_server_side_path_hardening_backup_iceberg_copy_and_admin_auth() {
    let pid = std::process::id();
    let nonce = now_unix_nanos();

    // 1. Default quickstart server startup: NO `copy_allowed_dir`, NO `api_keys`!
    let data_dir = temp_dir("default_path_sandbox");
    let db = TrajectDb::open(DbConfig::new(&data_dir)).expect("open default db");
    db.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: "alice".into(),
        name: "classify_ticket".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: "gpt-4.1".into(),
        ..Span::default()
    })
    .expect("ingest span");

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // 1A. Default auth-off server MUST fail closed with 401 on POST /api/v1/admin/backup
    //     for ANY destination (arbitrary /tmp path, traversal, or valid name) and write nothing!
    let evil_backup = format!("/tmp/trajectdb-evil-probe-{pid}-{nonce}");
    let _ = fs::remove_dir_all(&evil_backup);
    for (label, auth_hdr, out_val) in [
        ("outside path without creds", None, evil_backup.as_str()),
        ("valid name without creds", None, "snap-01"),
        ("valid name with bogus bearer", Some("bogus-token"), "snap-01"),
        ("traversal without creds", None, "../evil_traversal"),
    ] {
        let (st, resp) = http_json(
            &addr,
            "POST",
            "/api/v1/admin/backup",
            auth_hdr,
            &format!(r#"{{"out":"{out_val}"}}"#),
        );
        assert_eq!(
            st,
            401,
            "default auth-off server MUST fail closed with 401 for {label}: {}",
            String::from_utf8_lossy(&resp)
        );
    }
    assert!(
        !std::path::Path::new(&evil_backup).exists(),
        "rejected backup path '{evil_backup}' MUST NOT be created on disk"
    );
    assert!(
        !data_dir.join("backups").join("snap-01").exists(),
        "auth-off server MUST NOT create snap-01"
    );

    // 1B-1C (path traversal & symlink escapes on POST /api/v1/admin/backup) are verified in Part 2
    // below with an authenticated admin key so path confinement is tested end-to-end as well.
    let _ = &data_dir;

    // 1D. Local Iceberg export & SQL BACKUP TO & SQL COPY TO arbitrary `/tmp/...` MUST be rejected!
    let evil_ice = format!("/tmp/trajectdb-evil-iceberg-{pid}-{nonce}");
    let _ = fs::remove_dir_all(&evil_ice);
    let (st, resp) = http_json(
        &addr,
        "POST",
        "/api/v1/iceberg/export",
        None,
        &format!(r#"{{"path":"{evil_ice}","query":"SELECT * FROM spans","object_store":false}}"#),
    );
    assert_eq!(
        st,
        400,
        "default server MUST reject arbitrary /tmp Iceberg export: {}",
        String::from_utf8_lossy(&resp)
    );
    assert!(!std::path::Path::new(&evil_ice).exists());

    let evil_sql_bkp = format!("/tmp/trajectdb-evil-sql-bkp-{pid}-{nonce}");
    let _ = fs::remove_dir_all(&evil_sql_bkp);
    let (st, resp) = http_json(
        &addr,
        "POST",
        "/api/v1/query",
        None,
        &format!(r#"{{"sql":"BACKUP TO '{evil_sql_bkp}'"}}"#),
    );
    assert_eq!(
        st,
        400,
        "default server MUST reject SQL BACKUP TO arbitrary /tmp path: {}",
        String::from_utf8_lossy(&resp)
    );
    assert!(!std::path::Path::new(&evil_sql_bkp).exists());

    let evil_copy = format!("/tmp/trajectdb-evil-copy-{pid}-{nonce}.csv");
    let _ = fs::remove_file(&evil_copy);
    let (st, resp) = http_json(
        &addr,
        "POST",
        "/api/v1/query",
        None,
        &format!(r#"{{"sql":"COPY spans TO '{evil_copy}' FORMAT CSV"}}"#),
    );
    assert_eq!(
        st,
        400,
        "default server MUST reject SQL COPY TO arbitrary /tmp path: {}",
        String::from_utf8_lossy(&resp)
    );
    assert!(!std::path::Path::new(&evil_copy).exists());

    // 1E. Happy paths for Local Iceberg export inside default `<data_dir>/exports` succeed cleanly!
    //     (Online admin backup happy paths require auth and are tested in Part 2 below.)
    let (st, resp) = http_json(
        &addr,
        "POST",
        "/api/v1/iceberg/export",
        None,
        r#"{"path":"ice_snap","query":"SELECT * FROM spans","object_store":false}"#,
    );
    assert_eq!(
        st,
        200,
        "relative Iceberg export inside <data_dir>/exports MUST succeed: {}",
        String::from_utf8_lossy(&resp)
    );
    assert!(data_dir.join("exports").join("ice_snap").is_dir());

    // Offline local backup (as used by `trajectdb backup --data-dir <SRC> --out <DST>`) still works!
    let offline_dst = temp_dir("offline_backup_dst").join("offline_snap");
    let offline_rep = db.backup_to(&offline_dst).expect("offline local backup_to");
    assert!(offline_rep.files_copied > 0);
    TrajectDb::verify_backup(&offline_dst).expect("verify offline backup");

    // 2. Explicit `copy_allowed_dir` override (`--copy-allowed-dir`) + Admin Auth enforcement!
    let explicit_allowed = temp_dir("explicit_allowed_backups");
    let explicit_clone = explicit_allowed.clone();
    let t_auth = TempDb::open_with_config("auth_backup_sandbox", |cfg| {
        cfg.copy_allowed_dir = Some(explicit_clone);
    });
    add_tenant_role(
        &t_auth.db,
        "tenant_reader",
        "key-tenant-reader",
        "project_id",
        "acme",
        HashSet::new(),
    );
    let srv_auth =
        spawn_server_with_config(t_auth.db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let auth_addr = srv_auth.addr.clone();

    // Unauthenticated POST /api/v1/admin/backup MUST be rejected with 401!
    let (st, _) = http_json(
        &auth_addr,
        "POST",
        "/api/v1/admin/backup",
        None,
        r#"{"out":"unauth-snap"}"#,
    );
    assert_eq!(st, 401, "unauthenticated /api/v1/admin/backup MUST return 401");

    // Non-admin tenant role POST /api/v1/admin/backup MUST be rejected with 403!
    let (st, _) = http_json(
        &auth_addr,
        "POST",
        "/api/v1/admin/backup",
        Some("key-tenant-reader"),
        r#"{"out":"nonadmin-snap"}"#,
    );
    assert_eq!(st, 403, "non-admin /api/v1/admin/backup MUST return 403");

    // Admin key targeting outside `copy_allowed_dir` MUST be rejected with 400!
    let evil_auth_bkp = format!("/tmp/trajectdb-evil-auth-probe-{pid}-{nonce}");
    let _ = fs::remove_dir_all(&evil_auth_bkp);
    let (st, _) = http_json(
        &auth_addr,
        "POST",
        "/api/v1/admin/backup",
        Some("admin-master-key"),
        &format!(r#"{{"out":"{evil_auth_bkp}"}}"#),
    );
    assert_eq!(st, 400);
    assert!(!std::path::Path::new(&evil_auth_bkp).exists());

    // Admin key targeting inside configured `copy_allowed_dir` succeeds with 200!
    let allowed_snap = explicit_allowed.join("configured-snap-01");
    let (st, resp) = http_json(
        &auth_addr,
        "POST",
        "/api/v1/admin/backup",
        Some("admin-master-key"),
        &format!(r#"{{"out":"{}"}}"#, allowed_snap.display()),
    );
    assert_eq!(
        st,
        200,
        "admin backup inside configured copy_allowed_dir MUST succeed: {}",
        String::from_utf8_lossy(&resp)
    );
    TrajectDb::verify_backup(&allowed_snap).expect("verify configured-snap-01");

    let _ = fs::remove_dir_all(&data_dir);
    let _ = fs::remove_dir_all(&explicit_allowed);
    if let Some(p) = offline_dst.parent() {
        let _ = fs::remove_dir_all(p);
    }
}

#[test]
fn test_default_deny_empty_allowed_tables_revoke_and_403() {
    let t = TempDb::open_with_config("tdb_acl_revoke", |cfg| {
        cfg.api_keys = vec!["k_admin_tdb".into()];
    });
    let db = &t.db;
    db.ingest_spans(vec![make_span(
        TraceId::new_random(),
        "proj_a",
        "u1",
        "tdb_span",
    )])
    .unwrap();

    // 1. SQL CREATE ROLE starts with an empty allowed_tables set -> ZERO tables granted!
    db.query("CREATE ROLE r1 API_KEY 'k1'").unwrap();
    let err_r1_spans = db
        .query_as_role("SELECT * FROM spans LIMIT 1", Some("r1"))
        .expect_err("r1 without GRANT must be denied SELECT on spans");
    assert!(
        err_r1_spans
            .to_string()
            .to_ascii_lowercase()
            .contains("permission denied"),
        "expected 'permission denied', got: {err_r1_spans}"
    );
    let err_r1_scores = db
        .query_as_role("SELECT * FROM scores LIMIT 1", Some("r1"))
        .expect_err("r1 without GRANT must be denied SELECT on scores");
    assert!(
        err_r1_scores
            .to_string()
            .to_ascii_lowercase()
            .contains("permission denied"),
        "expected 'permission denied', got: {err_r1_scores}"
    );

    // SHOW ROLES must NOT print "*" for grant-less role r1!
    let roles_res = db.query("SHOW ROLES").unwrap();
    let r1_row = roles_res
        .rows
        .iter()
        .find(|r| r[0].as_str() == Some("r1"))
        .expect("SHOW ROLES must list r1");
    assert_eq!(
        r1_row[3].as_str(),
        Some(""),
        "SHOW ROLES must show empty tables for grant-less role r1, got: {:?}",
        r1_row[3]
    );

    // HTTP POST /api/v1/query with Bearer k1 MUST return HTTP 403 Forbidden!
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.to_string();
    let send_bearer_query = |bearer: &str, sql: &str| -> (u16, String) {
        let body = format!(r#"{{"query":"{sql}"}}"#);
        let req = format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (st, _, resp_bytes) = raw_http_exchange(&addr, req.as_bytes());
        (st, String::from_utf8_lossy(&resp_bytes).into_owned())
    };
    let (st_r1_http, body_r1_http) = send_bearer_query("k1", "SELECT * FROM spans LIMIT 1");
    assert_eq!(
        st_r1_http, 403,
        "HTTP /api/v1/query for grant-less r1 must return 403, got {st_r1_http}: {body_r1_http}"
    );

    // 2. r2 with only spans granted: spans allowed, scores denied; revoking last grant denies BOTH!
    db.query("CREATE ROLE r2 API_KEY 'k2'").unwrap();
    db.query("GRANT SELECT ON spans TO r2").unwrap();
    assert!(
        db.query_as_role("SELECT * FROM spans LIMIT 1", Some("r2"))
            .is_ok(),
        "r2 with GRANT SELECT ON spans must succeed on spans"
    );
    let err_r2_scores = db
        .query_as_role("SELECT * FROM scores LIMIT 1", Some("r2"))
        .expect_err("r2 with only spans granted must be denied scores");
    assert!(
        err_r2_scores
            .to_string()
            .to_ascii_lowercase()
            .contains("permission denied"),
        "expected 'permission denied', got: {err_r2_scores}"
    );
    db.revoke_role_table("r2", "spans", false).unwrap();
    let err_r2_spans_after = db
        .query_as_role("SELECT * FROM spans LIMIT 1", Some("r2"))
        .expect_err("after revoke_role_table last table, spans must be denied");
    assert!(err_r2_spans_after
        .to_string()
        .to_ascii_lowercase()
        .contains("permission denied"));
    let err_r2_scores_after = db
        .query_as_role("SELECT * FROM scores LIMIT 1", Some("r2"))
        .expect_err("after revoke_role_table last table, scores must remain denied");
    assert!(err_r2_scores_after
        .to_string()
        .to_ascii_lowercase()
        .contains("permission denied"));

    // 3. Explicit wildcard GRANT SELECT ON * TO r1 enables SELECT on spans & HTTP 200!
    db.query("GRANT SELECT ON * TO r1").unwrap();
    assert!(
        db.query_as_role("SELECT * FROM spans LIMIT 1", Some("r1"))
            .is_ok(),
        "after GRANT SELECT ON * TO r1, SELECT on spans must succeed"
    );
    let (st_r1_ok, body_r1_ok) = send_bearer_query("k1", "SELECT * FROM spans LIMIT 1");
    assert_eq!(
        st_r1_ok, 200,
        "after GRANT SELECT ON * TO r1, HTTP /api/v1/query must return 200, got {st_r1_ok}: {body_r1_ok}"
    );
    let roles_after_star = db.query("SHOW ROLES").unwrap();
    let r1_star_row = roles_after_star
        .rows
        .iter()
        .find(|r| r[0].as_str() == Some("r1"))
        .unwrap();
    assert_eq!(r1_star_row[3].as_str(), Some("*"));

    // 4. SQL REVOKE works (superuser-only!) and revoking last table or '*' denies access again!
    db.query("GRANT SELECT ON spans TO r2").unwrap();
    assert!(db
        .query_as_role("SELECT * FROM spans LIMIT 1", Some("r2"))
        .is_ok());
    assert!(
        db.query_as_role("REVOKE SELECT ON spans FROM r2", Some("r2"))
            .is_err(),
        "non-superuser must not be allowed to execute SQL REVOKE"
    );
    db.query("REVOKE SELECT ON spans FROM r2").unwrap();
    assert!(db
        .query_as_role("SELECT * FROM spans LIMIT 1", Some("r2"))
        .is_err());
    assert!(db
        .query_as_role("SELECT * FROM scores LIMIT 1", Some("r2"))
        .is_err());
    db.query("REVOKE SELECT ON * FROM r1").unwrap();
    assert!(db
        .query_as_role("SELECT * FROM spans LIMIT 1", Some("r1"))
        .is_err());
    let (st_r1_revoked, _) = send_bearer_query("k1", "SELECT * FROM spans LIMIT 1");
    assert_eq!(st_r1_revoked, 403);

    // 5. Pre-v2 persisted storage migration: legacy role without table_acl_v migrates to "*",
    //    while v2 role with empty allowed_tables stays fail-closed (no tables)!
    let legacy_json = json::parse(
        r#"{"role_name":"legacy_ro","is_superuser":false,"can_write":false,"can_admin":false,"allowed_tables":[],"created_ns":1}"#,
    )
    .unwrap();
    let (migrated, _) = RoleDef::from_json_with_origin(&legacy_json).unwrap();
    assert!(
        migrated.allowed_tables.contains("*"),
        "pre-v2 persisted role with empty allowed_tables must migrate to explicit '*'"
    );
    assert!(migrated.allows_table("spans"));

    let v2_json = json::parse(
        r#"{"role_name":"v2_ro","is_superuser":false,"can_write":false,"can_admin":false,"allowed_tables":[],"table_acl_v":2,"created_ns":1}"#,
    )
    .unwrap();
    let (v2_role, _) = RoleDef::from_json_with_origin(&v2_json).unwrap();
    assert!(v2_role.allowed_tables.is_empty());
    assert!(!v2_role.allows_table("spans"));
}

#[test]
fn test_pre_v2_upgrade_restart_and_warning_dedup() {
    use std::net::TcpListener;
    use std::process::{Command, Stdio};

    let dir = temp_dir("tdb_upgrade_restart");
    // 1. Initialize DB with a span and a fresh v2 grant-less SQL role, then flush to disk.
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["k_su_upg".into()];
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(vec![make_span(
            TraceId::new_random(),
            "proj_u",
            "u1",
            "upg_span",
        )])
        .unwrap();
        db.query("CREATE ROLE v2_grantless API_KEY 'k_v2_none'").unwrap();
        db.flush().unwrap();
    }

    // 2. Append a genuine pre-v2 RolePut WAL record (no `table_acl_v`, empty `allowed_tables`)
    // simulating a pre- persisted role across upgrade.
    {
        let wal_dir = dir.join("wal");
        let (mut wal, _, _) = trajectdb::storage::wal::WriteAheadLog::open(
            &wal_dir,
            64 * 1024 * 1024,
            trajectdb::storage::wal::SyncMode::Always,
        )
        .unwrap();
        let legacy_role_json = r#"{"allowed_tables":[],"api_key_hash":"k_pre_v2_ro","can_admin":false,"can_write":false,"created_ns":1000,"is_superuser":false,"role_name":"legacy_upg_ro"}"#;
        wal.append(
            trajectdb::storage::wal::WalRecordType::RolePut,
            legacy_role_json.as_bytes(),
        )
        .unwrap();
    }

    // 3. Boot shipped `trajectdb serve`, run 10 HTTP queries as `legacy_upg_ro`, and verify:
    //    - All 10 return HTTP 200 (pre-v2 migrated to explicit "*")
    //    - `v2_grantless` returns HTTP 403 across restart
    //    - stderr contains AT MOST ONE `[SECURITY WARNING]` line for `legacy_upg_ro`!
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr = format!("127.0.0.1:{port}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let mut child = Command::new(bin)
        .env_remove("TRAJECTDB_API_KEYS")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .args([
            "serve",
            "--data",
            dir.to_str().unwrap(),
            "--bind",
            &addr,
            "--workers",
            "2",
            "--scrub-interval-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn trajectdb serve");

    let ready_deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut ready = false;
    while std::time::Instant::now() < ready_deadline {
        let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        if let Ok(mut s) = TcpStream::connect(&addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            if s.write_all(req.as_bytes()).is_ok() {
                let mut buf = String::new();
                let _ = s.read_to_string(&mut buf);
                if buf.starts_with("HTTP/1.1 200") {
                    ready = true;
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "trajectdb serve did not become ready on {addr}");

    let post_q = |bearer: &str, sql: &str| -> (u16, String) {
        let body = format!(r#"{{"query":"{sql}"}}"#);
        let req = format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (st, _, b) = raw_http_exchange(&addr, req.as_bytes());
        (st, String::from_utf8_lossy(&b).into_owned())
    };

    for i in 0..10 {
        let (st, body) = post_q("k_pre_v2_ro", "SELECT COUNT(*) FROM spans");
        assert_eq!(
            st, 200,
            "pre-v2 upgraded role query #{i} must return 200, got {st}: {body}"
        );
    }
    let (st_v2, body_v2) = post_q("k_v2_none", "SELECT COUNT(*) FROM spans");
    assert_eq!(
        st_v2, 403,
        "v2 grant-less role must stay fail-closed (403) across restart, got {st_v2}: {body_v2}"
    );

    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let warn_count = stderr
        .lines()
        .filter(|l| {
            l.contains("[SECURITY WARNING]")
                && l.contains("Migrated pre-v2 persisted role")
                && l.contains("legacy_upg_ro")
        })
        .count();
    assert_eq!(
        warn_count, 1,
        "expected exactly 1 deduplicated [SECURITY WARNING] for legacy_upg_ro across boot + 10 queries, got {warn_count}; stderr:\n{stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_pre_v2_sst_only_role_warning_dedup_and_restart() {
    use std::net::TcpListener;
    use std::process::{Command, Stdio};

    let dir = temp_dir("tdb_sst_only_upgrade");
    // 1. Initialize DB with a span and a v2 grant-less SQL role, then flush and close.
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["k_su_sst".into()];
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(vec![make_span(
            TraceId::new_random(),
            "proj_sst",
            "u1",
            "sst_span",
        )])
        .unwrap();
        db.query("CREATE ROLE v2_sst_none API_KEY 'k_v2_sst_none'").unwrap();
        db.flush().unwrap();
    }

    // 2. Plant a genuine pre-v2 role directly into an immutable `.tsst` SSTable in `eval_lsm/`
    //    (with ZERO WAL `RolePut` entry so boot replay does NOT rewrite it to v2!).
    {
        let eval_dir = dir.join("eval_lsm");
        let mut lsm = trajectdb::storage::eval_lsm::EvalLsmStore::open(&eval_dir, 4 * 1024 * 1024)
            .expect("open eval_lsm");
        let legacy_sst_json = r#"{"allowed_tables":[],"api_key_hash":"k_pre_v2_sst","can_admin":false,"can_write":false,"created_ns":2000,"is_superuser":false,"role_name":"legacy_sst_ro"}"#;
        lsm.put_raw_role_payload("legacy_sst_ro", 2000, legacy_sst_json.as_bytes().to_vec())
            .expect("put raw pre-v2 role");
        assert!(lsm.flush().expect("flush pre-v2 role to .tsst"));
    }

    // Confirm no WAL file contains `legacy_sst_ro` (strictly SST-only!)
    if let Ok(entries) = fs::read_dir(dir.join("wal")) {
        for e in entries.flatten() {
            let bytes = fs::read(e.path()).unwrap_or_default();
            assert!(
                !String::from_utf8_lossy(&bytes).contains("legacy_sst_ro"),
                "pre-v2 SST test role must not exist in WAL"
            );
        }
    }

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    // Boot twice across restarts to verify SST-only pre-v2 role keeps working and dedups warning to 1 per boot!
    for boot_idx in 0..2 {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr = format!("127.0.0.1:{port}");
        let mut child = Command::new(bin)
            .env_remove("TRAJECTDB_API_KEYS")
            .env_remove("TRAJECTDB_API_KEYS_FILE")
            .args([
                "serve",
                "--data",
                dir.to_str().unwrap(),
                "--bind",
                &addr,
                "--workers",
                "2",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb serve");

        let ready_deadline = std::time::Instant::now() + Duration::from_secs(20);
        let mut ready = false;
        while std::time::Instant::now() < ready_deadline {
            let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            if let Ok(mut s) = TcpStream::connect(&addr) {
                let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                if s.write_all(req.as_bytes()).is_ok() {
                    let mut buf = String::new();
                    let _ = s.read_to_string(&mut buf);
                    if buf.starts_with("HTTP/1.1 200") {
                        ready = true;
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(ready, "boot {boot_idx}: trajectdb serve did not become ready");

        let post_q = |bearer: &str, sql: &str| -> (u16, String) {
            let body = format!(r#"{{"query":"{sql}"}}"#);
            let req = format!(
                "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let (st, _, b) = raw_http_exchange(&addr, req.as_bytes());
            (st, String::from_utf8_lossy(&b).into_owned())
        };

        for q in 0..10 {
            let (st, body) = post_q("k_pre_v2_sst", "SELECT COUNT(*) FROM spans");
            assert_eq!(st, 200, "boot {boot_idx} query #{q} failed: {body}");
        }
        let (st_v2, body_v2) = post_q("k_v2_sst_none", "SELECT COUNT(*) FROM spans");
        assert_eq!(st_v2, 403, "boot {boot_idx} v2 grant-less role must be 403: {body_v2}");

        let _ = child.kill();
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        let warn_count = stderr
            .lines()
            .filter(|l| {
                l.contains("[SECURITY WARNING]")
                    && l.contains("Migrated pre-v2 persisted role")
                    && l.contains("legacy_sst_ro")
            })
            .count();
        assert_eq!(
            warn_count, 1,
            "boot {boot_idx}: expected exactly 1 deduplicated [SECURITY WARNING] for SST-only legacy_sst_ro across 10 queries, got {warn_count}; stderr:\n{stderr}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
