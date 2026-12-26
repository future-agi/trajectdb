//! Integration Test: PostgreSQL Wire Protocol v3.0 (`pgwire`), ClickHouse HTTP SQL Interface,
//! RBAC + Row-Level Security (RLS), Real-Time CDC (`LISTEN`/`NOTIFY`/Triggers/SSE),
//! Live Primary->Follower Async WAL Shipping Replication, and Point-in-Time Recovery (PITR).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use trajectdb::codec::json;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::spawn_server;
use trajectdb::server::pgwire::spawn_pgwire_server;
use trajectdb::{DbConfig, TrajectDb};

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut hdrs = String::new();
    for (k, v) in extra_headers {
        hdrs.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        let mut out = Vec::new();
        let mut rest = &raw[split + 4..];
        while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            let sz_hex = std::str::from_utf8(&rest[..pos]).unwrap().trim();
            let sz = usize::from_str_radix(sz_hex, 16).unwrap();
            rest = &rest[pos + 2..];
            if sz == 0 {
                break;
            }
            out.extend_from_slice(&rest[..sz]);
            rest = &rest[sz + 2..];
        }
        out
    } else {
        raw[split + 4..].to_vec()
    };
    (status, String::from_utf8_lossy(&body_bytes).to_string())
}

/// Read one PostgreSQL v3.0 backend message `(tag, payload)`.
fn pg_read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).expect("read pg msg hdr");
    let tag = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        stream.read_exact(&mut body).expect("read pg msg body");
    }
    (tag, body)
}

#[test]
fn test_pgwire_clickhouse_http_rls_cdc_replication_and_pitr() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_ent_proto_{}",
        SpanId::new_random().to_hex()
    ));
    let leader_dir = base.join("leader");
    let follower_dir = base.join("follower");
    let pitr_dir = base.join("pitr_restored");
    let _ = fs::remove_dir_all(&base);

    let mut cfg = DbConfig::new(&leader_dir);
    cfg.api_keys = vec!["admin_root_key".into()];
    let db = TrajectDb::open(cfg).expect("open leader db");

    // 1. Create declarative CDC Trigger BEFORE ingesting spans!
    db.query("CREATE TRIGGER err_trigger ON spans WHEN status = 'ERROR' NOTIFY 'ops_alerts'")
        .unwrap();
    assert_eq!(db.query("SHOW TRIGGERS").unwrap().rows.len(), 1);

    // 2. Seed Batch 1 (Alice + Bob) and record LSN watermark for PITR test!
    let tid_alice = TraceId::new_random();
    let tid_bob = TraceId::new_random();
    db.ingest_spans(vec![
        Span {
            trace_id: tid_alice,
            span_id: SpanId::new_random(),
            user_id: "alice".into(),
            agent_name: "ProtoAgent".into(),
            name: "alice_ok".into(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".into(),
            start_ns: 1_736_100_000_000_000_000,
            end_ns: 1_736_100_000_200_000_000,
            status: SpanStatus::Ok,
            cost_usd: 0.02,
            ..Span::default()
        },
        Span {
            trace_id: tid_bob,
            span_id: SpanId::new_random(),
            user_id: "bob".into(),
            agent_name: "ProtoAgent".into(),
            name: "bob_err".into(),
            kind: SpanKind::Tool,
            model: "gpt-4o".into(),
            tool_name: "bash".into(),
            start_ns: 1_736_100_001_000_000_000,
            end_ns: 1_736_100_001_100_000_000,
            status: SpanStatus::Error,
            cost_usd: 0.01,
            ..Span::default()
        },
    ])
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sc_alice".into(),
        trace_id: tid_alice,
        span_id: None,
        name: "correctness".into(),
        value_num: Some(0.98),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "great".into(),
        experiment_id: "exp1".into(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    })
    .unwrap();

    // Capture exact LSN right after Batch 1 before ingesting Batch 2!
    let lsn_after_batch1 = db.stats().unwrap().last_lsn;

    // Verify Trigger automatically fired onto `ops_alerts` channel!
    let alerts = db.query("LISTEN 'ops_alerts'").unwrap();
    assert_eq!(alerts.rows.len(), 1);
    assert!(alerts.rows[0][3].as_str().unwrap().contains("err_trigger"));

    // Explicit NOTIFY
    db.query("NOTIFY 'manual_chan', 'deployment_complete'")
        .unwrap();
    assert_eq!(db.query("LISTEN 'manual_chan'").unwrap().rows.len(), 1);

    // 3. RBAC Roles + Row-Level Security (RLS) tenant isolation!
    db.query("CREATE ROLE role_alice API_KEY 'key_alice_secret'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO role_alice").unwrap();
    db.query("CREATE POLICY alice_rls ON spans FOR role_alice USING (user_id = 'alice')")
        .unwrap();
    assert_eq!(db.query("SHOW ROLES").unwrap().rows.len(), 1);
    assert_eq!(db.query("SHOW POLICIES").unwrap().rows.len(), 1);

    // Under role_alice, `SELECT * FROM spans` ONLY sees Alice's 1 span, never Bob's!
    db.query("SET ROLE 'role_alice'").unwrap();
    let alice_view = db.query("SELECT user_id, name FROM spans").unwrap();
    assert_eq!(alice_view.rows.len(), 1);
    assert_eq!(alice_view.rows[0][0].as_str(), Some("alice"));
    // Accessing ungranted table `traces` under role_alice is denied!
    assert!(db.query("SELECT * FROM traces").is_err());
    // Non-admin role MUST NOT escalate to superuser via RESET ROLE or CREATE ROLE SUPERUSER!
    assert!(db.query("RESET ROLE").is_err());
    assert!(db.query("CREATE ROLE evil SUPERUSER").is_err());
    // Host/admin resets role via embedded API
    db.set_role(None).unwrap();
    assert_eq!(db.query("SELECT * FROM spans").unwrap().rows.len(), 2);

    // 4. Spawn live PostgreSQL Wire Protocol v3.0 TCP server & speak authentic pgwire (with password auth)!
    let pg_srv = spawn_pgwire_server(db.clone(), "127.0.0.1:0").expect("spawn pgwire");
    {
        let mut pg = TcpStream::connect(&pg_srv.addr).expect("connect pgwire");
        pg.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        // Send SSLRequest (len=8, code=80877103) -> expect 'N'
        let mut ssl_req = Vec::new();
        ssl_req.extend_from_slice(&8u32.to_be_bytes());
        ssl_req.extend_from_slice(&80877103u32.to_be_bytes());
        pg.write_all(&ssl_req).unwrap();
        let mut ssl_reply = [0u8; 1];
        pg.read_exact(&mut ssl_reply).unwrap();
        assert_eq!(ssl_reply[0], b'N');

        // Send StartupMessage v3.0 (user=postgres, database=trajectdb)
        let mut startup_body = Vec::new();
        startup_body.extend_from_slice(&196608u32.to_be_bytes());
        startup_body.extend_from_slice(b"user\0postgres\0database\0trajectdb\0\0");
        let total_len = (startup_body.len() + 4) as u32;
        pg.write_all(&total_len.to_be_bytes()).unwrap();
        pg.write_all(&startup_body).unwrap();
        pg.flush().unwrap();

        // Expect AuthenticationSASL (type=10) with SCRAM-SHA-256 and complete full RFC 7677 handshake!
        let (auth_tag, auth_body) = pg_read_msg(&mut pg);
        assert_eq!(auth_tag, b'R');
        assert_eq!(&auth_body[0..4], &10u32.to_be_bytes());
        assert!(String::from_utf8_lossy(&auth_body[4..]).contains("SCRAM-SHA-256"));

        let cfirst_bare = "n=,r=testclientnonce99";
        let cfirst = format!("n,,{cfirst_bare}");
        let mut init = Vec::new();
        init.extend_from_slice(b"SCRAM-SHA-256\0");
        init.extend_from_slice(&(cfirst.len() as i32).to_be_bytes());
        init.extend_from_slice(cfirst.as_bytes());
        pg.write_all(b"p").unwrap();
        pg.write_all(&((init.len() + 4) as u32).to_be_bytes()).unwrap();
        pg.write_all(&init).unwrap();
        pg.flush().unwrap();

        let (cont_tag, cont_body) = pg_read_msg(&mut pg);
        assert_eq!(cont_tag, b'R');
        assert_eq!(&cont_body[0..4], &11u32.to_be_bytes());
        let sfirst = String::from_utf8_lossy(&cont_body[4..]).to_string();
        let mut r_comb = "";
        let mut s_b64 = "";
        let mut iters = 4096u32;
        for part in sfirst.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                r_comb = v;
            } else if let Some(v) = part.strip_prefix("s=") {
                s_b64 = v;
            } else if let Some(v) = part.strip_prefix("i=") {
                iters = v.parse().unwrap();
            }
        }
        let salt = trajectdb::codec::base64::base64_decode(s_b64).unwrap();
        let salted = trajectdb::security::pbkdf2_hmac_sha256(b"admin_root_key", &salt, iters);
        let client_key = trajectdb::crypto::blake3::hmac_sha256(&salted, b"Client Key");
        let stored_key = trajectdb::crypto::blake3::sha256(&client_key);
        let cfinal_wo_proof = format!("c=biws,r={r_comb}");
        let auth_msg = format!("{cfirst_bare},{sfirst},{cfinal_wo_proof}");
        let client_sig = trajectdb::crypto::blake3::hmac_sha256(&stored_key, auth_msg.as_bytes());
        let mut proof = [0u8; 32];
        for i in 0..32 {
            proof[i] = client_key[i] ^ client_sig[i];
        }
        let cfinal = format!(
            "{cfinal_wo_proof},p={}",
            trajectdb::codec::base64::base64_encode(&proof)
        );
        pg.write_all(b"p").unwrap();
        pg.write_all(&((cfinal.len() + 4) as u32).to_be_bytes()).unwrap();
        pg.write_all(cfinal.as_bytes()).unwrap();
        pg.flush().unwrap();

        // Expect AuthenticationSASLFinal (12) + AuthOk (0) + ParameterStatus + BackendKeyData + ReadyForQuery ('Z')
        let mut saw_sasl_final = false;
        let mut saw_auth_ok = false;
        loop {
            let (tag, body) = pg_read_msg(&mut pg);
            if tag == b'R' && body.len() >= 4 && body[0..4] == 12u32.to_be_bytes() {
                saw_sasl_final = true;
            }
            if tag == b'R' && body == 0u32.to_be_bytes() {
                saw_auth_ok = true;
            }
            if tag == b'Z' {
                break;
            }
        }
        assert!(saw_sasl_final, "must receive SCRAM SASLFinal server signature");
        assert!(saw_auth_ok, "must receive PostgreSQL AuthenticationOk");

        // Send SimpleQuery ('Q') -> verify RowDescription ('T') + 2 DataRows ('D') + CommandComplete ('C')
        let q = b"SELECT model, COUNT(*) AS cnt FROM spans GROUP BY model ORDER BY model ASC\0";
        pg.write_all(b"Q").unwrap();
        pg.write_all(&((q.len() + 4) as u32).to_be_bytes()).unwrap();
        pg.write_all(q).unwrap();
        pg.flush().unwrap();

        let mut saw_row_desc = false;
        let mut data_rows = 0usize;
        let mut saw_cmd_complete = false;
        loop {
            let (tag, _) = pg_read_msg(&mut pg);
            match tag {
                b'T' => saw_row_desc = true,
                b'D' => data_rows += 1,
                b'C' => saw_cmd_complete = true,
                b'Z' => break,
                b'E' => panic!("unexpected PostgreSQL ErrorResponse"),
                _ => {}
            }
        }
        assert!(saw_row_desc && saw_cmd_complete);
        assert_eq!(data_rows, 2, "expected 2 grouped model rows over pgwire");

        // Terminate ('X')
        pg.write_all(&[b'X', 0, 0, 0, 4]).unwrap();
    }
    pg_srv.stop();

    // 5. Spawn HTTP server -> test ClickHouse HTTP formats, API-key RLS, SSE CDC, & Live WAL Replication!
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let addr = http_srv.addr.clone();
    let admin_hdr = [("X-API-Key", "admin_root_key")];

    // ClickHouse `/ping` (health endpoint allowed unauthenticated)
    let (st, ping) = http_call(&addr, "GET", "/ping", &[], &[]);
    assert_eq!(st, 200);
    assert_eq!(ping, "Ok.\n");

    // Unauthenticated query MUST fail with 401!
    let (st_unauth, _) = http_call(
        &addr,
        "GET",
        "/?query=SELECT+COUNT(*)+FROM+spans&default_format=JSON",
        &[],
        &[],
    );
    assert_eq!(st_unauth, 401);

    // ClickHouse `GET /?query=...&default_format=JSON`
    let (st, ch_json) = http_call(
        &addr,
        "GET",
        "/?query=SELECT+model,COUNT(*)+AS+cnt+FROM+spans+GROUP+BY+model&default_format=JSON",
        &[],
        &admin_hdr,
    );
    assert_eq!(st, 200, "CH JSON failed: {ch_json}");
    let chv = json::parse(&ch_json).unwrap();
    assert_eq!(chv.get("rows").and_then(|v| v.as_i64()), Some(2));
    assert!(chv.get("meta").is_some() && chv.get("data").is_some());

    // ClickHouse `POST /` with `FORMAT JSONEachRow` & `FORMAT CSVWithNames` & `TabSeparated`
    let (st, ndjson) = http_call(
        &addr,
        "POST",
        "/",
        b"SELECT user_id, model FROM spans ORDER BY user_id ASC FORMAT JSONEachRow",
        &admin_hdr,
    );
    assert_eq!(st, 200);
    assert_eq!(ndjson.lines().count(), 2);

    let (st, csv) = http_call(
        &addr,
        "POST",
        "/",
        b"SELECT user_id, model FROM spans ORDER BY user_id ASC FORMAT CSVWithNames",
        &admin_hdr,
    );
    assert_eq!(st, 200);
    assert!(csv.starts_with("user_id,model\n"));

    let (st, tsv) = http_call(
        &addr,
        "POST",
        "/",
        b"SELECT user_id, model FROM spans ORDER BY user_id ASC",
        &admin_hdr,
    );
    assert_eq!(st, 200);
    assert!(tsv.contains("alice\tclaude-4-sonnet"));

    // HTTP API-key bound RBAC + RLS enforcement!
    let (st, rls_resp) = http_call(
        &addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT user_id FROM spans"}"#,
        &[("X-API-Key", "key_alice_secret")],
    );
    assert_eq!(st, 200);
    let rls_v = json::parse(&rls_resp).unwrap();
    assert_eq!(
        rls_v.get("row_count").and_then(|x| x.as_i64()),
        Some(1),
        "API key bound to role_alice must enforce RLS over HTTP"
    );
    // Restricted tenant role MUST be blocked from circumvention RLS via raw non-SQL endpoints!
    let (st_bypass, _) = http_call(
        &addr,
        "GET",
        "/api/v1/stats",
        &[],
        &[("X-API-Key", "key_alice_secret")],
    );
    assert_eq!(st_bypass, 403);

    // Live SSE CDC Stream (`GET /api/v1/stream?channel=ops_alerts`)
    let (st, sse) = http_call(
        &addr,
        "GET",
        "/api/v1/stream?channel=ops_alerts",
        &[],
        &admin_hdr,
    );
    assert_eq!(st, 200);
    assert!(sse.contains("event: ops_alerts") && sse.contains("data: "));

    // 6. Live Async Primary -> Follower WAL Shipping Replication!
    // Ingest Batch 2 (bad accidental batch for PITR test too) & flush leader (archives WAL!)
    db.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: "mallory_accidental".into(),
        agent_name: "ProtoAgent".into(),
        name: "accidental_batch2".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 1_736_100_005_000_000_000,
        end_ns: 1_736_100_005_100_000_000,
        status: SpanStatus::Ok,
        cost_usd: 0.99,
        ..Span::default()
    })
    .unwrap();
    db.flush().unwrap();

    let mut follower_cfg = DbConfig::new(&follower_dir);
    follower_cfg.api_keys = vec!["admin_root_key".into()];
    let follower = TrajectDb::open(follower_cfg).expect("open follower");
    let replicated = follower
        .replicate_from_leader(&format!("http://{addr}"))
        .expect("replicate WAL from leader");
    assert!(replicated >= 4, "expected spans + eval score replicated");
    assert_eq!(
        follower.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(3)
    );
    assert_eq!(
        follower.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
        Some(1)
    );
    // Re-running replication is idempotent (0 duplicate records applied!)
    assert_eq!(
        follower
            .replicate_from_leader(&format!("http://{addr}"))
            .unwrap(),
        0
    );

    http_srv.stop();
    drop(follower);
    drop(db);

    // 7. Point-in-Time Recovery (PITR) to `lsn_after_batch1` -> cleanly excludes `accidental_batch2`!
    let replayed = TrajectDb::restore_pitr(&leader_dir, &pitr_dir, lsn_after_batch1)
        .expect("PITR restore");
    assert!(replayed >= 3);
    let pitr_db = TrajectDb::open_path(&pitr_dir).expect("open pitr db");
    assert_eq!(
        pitr_db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(2),
        "PITR to lsn_after_batch1 must have ONLY the 2 spans from Batch 1, excluding Batch 2!"
    );
    assert_eq!(
        pitr_db
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'mallory_accidental'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0)
    );
    drop(pitr_db);

    let _ = fs::remove_dir_all(&base);
}
