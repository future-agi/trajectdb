//! Comprehensive v0.3 Frontier Holistic End-to-End Verification Suite:
//! 1. KeyRing envelope encryption + live key rotation across WAL, Merkle-DAG, `.tseg`, `.tsst` + scrub
//! 2. S3-primary stateless pod booting from empty disk hydrating Merkle-DAG + Eval LSM + Compactor Daemon + O(1) `_latest` manifest + pruning
//! 3. Row-group `.tseg` partial range-GET lookup + live query cancellation + memory-budget enforcement
//! 4. PGwire v3.0 Extended Query Protocol (`P/B/D/E/C/H/S`), `PortalSuspended`, error-state Sync recovery,
//!    RFC 7677 SCRAM-SHA-256, `CancelRequest (80877102)`, typed OIDs, DML command tags & `pg_catalog`
//! 5. HTTP/1.1 Keep-Alive reuse, chunked Arrow IPC/Parquet/NDJSON, `Expect: 100-continue`, request-smuggling
//!    rejection, `429 Too Many Requests` + `Retry-After`, `--health-bind` probe port & `begin_drain()` -> 503
//! 6. Cluster Coordinator routing `/api/v1/flight/query`, `/api/v1/flight/rl`, `/api/v1/export/parquet`,
//!    ClickHouse `/?query=`, Keep-Alive shard pooling, Top-K pushdown, dead-shard circuit breaker failover,
//!    parallel OTLP Voice/BotX/1000-attr enrichment, and `/api/v1/cluster/topology` auth
//! 7. Compiled CLI binary smoke tests (`--version`, unknown flag rejection, fail-closed non-loopback bind,
//!    `healthcheck`, `compactor --once`, `gc`)

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;

use trajectdb::cluster::coordinator::{
    spawn_coordinator_with_config, CoordinatorConfig,
};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::arrow_parquet::verify_with_apache_parquet_reader;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::multimodal::VoiceSession;
use trajectdb::security::{pbkdf2_hmac_sha256, RoleDef};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v3_{tag}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::create_dir_all(&p);
    p
}

fn make_span(tid: TraceId, i: usize, cost: f64, model: &str) -> Span {
    let base = 1_735_000_000_000_000_000u64 + (i as u64) * 1_000_000;
    Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        user_id: format!("user_{}", i % 5),
        conversation_id: format!("conv_{}", i % 10),
        agent_name: "FrontierV3Agent".into(),
        name: format!("step_{i}"),
        kind: SpanKind::Llm,
        model: model.into(),
        start_ns: base,
        end_ns: base + 25_000_000,
        status: SpanStatus::Ok,
        input_tokens: 400,
        output_tokens: 100,
        cost_usd: cost,
        step_index: i as u32,
        input_messages: vec![
            ChatMessage::new("system", "You are a frontier production agent."),
            ChatMessage::new("user", format!("Solve verification task #{i}")),
        ],
        output_text: format!("Completed task #{i} cleanly."),
        ..Span::default()
    }
}

fn make_score(tid: TraceId, name: &str, val: f64, source: ScoreSource) -> EvalScore {
    let now = now_unix_nanos();
    EvalScore {
        score_id: format!("sc_{}", SpanId::new_random().to_hex()),
        trace_id: tid,
        span_id: None,
        name: name.into(),
        value_num: Some(val),
        value_bool: None,
        value_cat: None,
        source,
        evaluator_version: "v3".into(),
        rationale: "verified".into(),
        experiment_id: "exp_v3".into(),
        dataset_item_id: "item_1".into(),
        created_ns: now,
        version_ns: now,
    }
}

/// Wrapper ObjectStore that counts full `get` vs partial `get_range` calls!
struct CountingObjectStore {
    inner: Arc<InMemoryObjectStore>,
    full_gets: AtomicUsize,
    range_gets: AtomicUsize,
}

impl CountingObjectStore {
    fn new() -> Self {
        Self {
            inner: Arc::new(InMemoryObjectStore::new()),
            full_gets: AtomicUsize::new(0),
            range_gets: AtomicUsize::new(0),
        }
    }
}

impl ObjectStore for CountingObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        self.full_gets.fetch_add(1, Ordering::Relaxed);
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> trajectdb::Result<Vec<u8>> {
        self.range_gets.fetch_add(1, Ordering::Relaxed);
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> trajectdb::Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> trajectdb::Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> trajectdb::Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let sz_hex = std::str::from_utf8(&rest[..pos]).unwrap_or("0").trim();
        let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
        rest = &rest[pos + 2..];
        if sz == 0 || sz > rest.len() {
            break;
        }
        out.extend_from_slice(&rest[..sz]);
        rest = if rest.len() >= sz + 2 {
            &rest[sz + 2..]
        } else {
            &[]
        };
    }
    out
}

fn raw_http_call(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    headers: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).expect("tcp connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut hdrs = String::new();
    for (k, v) in headers {
        hdrs.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        s.write_all(body).unwrap();
    }
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header split");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let b = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked_body(&raw[split + 4..])
    } else {
        raw[split + 4..].to_vec()
    };
    (status, head, b)
}

// ── 1. KeyRing Live Key Rotation Across WAL, Merkle-DAG, `.tseg`, `.tsst` + Scrub ────────────────

#[test]
fn test_v3_keyring_live_rotation_and_scrub() {
    let dir = temp_dir("keyring_rot");
    let kr = KeyRing::new(1, [0x11u8; 32]);
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(kr);

    let tid_old = TraceId::new_random();
    let tid_new = TraceId::new_random();
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(vec![make_span(tid_old, 1, 0.05, "claude-4-sonnet")])
            .unwrap();
        db.put_scores(vec![make_score(
            tid_old,
            "quality",
            0.91,
            ScoreSource::Human,
        )])
        .unwrap();
        db.flush().unwrap();

        // Live rotation to key kid=2 without restarting!
        db.rotate_encryption_key(2, [0x22u8; 32]).unwrap();
        db.ingest_spans(vec![make_span(tid_new, 2, 0.09, "gpt-5")])
            .unwrap();
        db.put_scores(vec![make_score(
            tid_new,
            "quality",
            0.98,
            ScoreSource::UnitTest,
        )])
        .unwrap();
        db.flush().unwrap();

        let scrub = db.verify_integrity().unwrap();
        assert!(
            scrub.is_healthy(),
            "rotated KeyRing scrub failed: {:?}",
            scrub.corruptions_found
        );
    }

    // Reopen from disk with both kid=1 + kid=2 in KeyRing (kid=2 active) -> MUST decrypt BOTH historical & new data!
    let kr_reopen = KeyRing::new(1, [0x11u8; 32]);
    kr_reopen.rotate(2, [0x22u8; 32]).unwrap();
    let mut cfg2 = DbConfig::new(&dir);
    cfg2.key_ring = Some(kr_reopen);
    let db2 = TrajectDb::open(cfg2).unwrap();

    let t1 = db2.get_trace_spans_hydrated(&tid_old).unwrap();
    let t2 = db2.get_trace_spans_hydrated(&tid_new).unwrap();
    assert_eq!(t1.len(), 1);
    assert_eq!(t2.len(), 1);
    assert!(t1[0].input_messages[1].content.contains("task #1"));
    assert!(t2[0].input_messages[1].content.contains("task #2"));
    let sc_cnt = db2.query("SELECT COUNT(*) FROM scores").unwrap();
    assert_eq!(sc_cnt.rows[0][0].as_i64(), Some(2));
    assert!(db2.verify_integrity().unwrap().is_healthy());
    let _ = fs::remove_dir_all(&dir);
}

// ── 2. Stateless S3-Primary Pod Hydrating Merkle-DAG + Eval LSM + Compactor Daemon + Pruning ─────

#[test]
fn test_v3_s3_primary_stateless_pod_merkle_eval_lsm_and_compactor_daemon() {
    let dir_a = temp_dir("s3_writer");
    let dir_b = temp_dir("s3_stateless_reader");
    let dir_comp = temp_dir("s3_compactor");
    let store = Arc::new(InMemoryObjectStore::new());
    let prefix = "prod-v3-test";

    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    let tid3 = TraceId::new_random();

    {
        let mut cfg_a = DbConfig::new(&dir_a);
        cfg_a.cold_store = Some(store.clone());
        cfg_a.object_store_primary = true;
        cfg_a.object_store_prefix = prefix.into();
        let db_a = TrajectDb::open(cfg_a).unwrap();

        for (idx, tid) in [(1, tid1), (2, tid2), (3, tid3)] {
            db_a.ingest_spans(vec![make_span(tid, idx, 0.02 * idx as f64, "claude-4-sonnet")])
                .unwrap();
            db_a.put_scores(vec![make_score(
                tid,
                "veracity",
                0.8 + 0.05 * idx as f64,
                ScoreSource::UnitTest,
            )])
            .unwrap();
            db_a.put_rl_signal(RlSignal {
                signal_id: format!("rl_{idx}"),
                trace_id: tid,
                span_id: None,
                generation_id: "gen_v3".into(),
                rollout_group_id: "grp_1".into(),
                policy_version: 1,
                step_index: idx as u32,
                prm_reward: Some(0.9),
                outcome_reward: Some(0.95),
                verifier_passed: Some(true),
                verifier: "unit_tests".into(),
                created_ns: now_unix_nanos(),
                ..RlSignal::default()
            })
            .unwrap();
            db_a.flush().unwrap();
        }
        db_a.put_voice_session(VoiceSession {
            session_id: "vs_s3_1".into(),
            trace_id: tid1,
            user_id: "caller_1".into(),
            ..VoiceSession::default()
        })
        .unwrap();
        db_a.flush().unwrap();
    }

    // Verify O(1) `_latest` manifest pointer exists on S3
    let catalog = ManifestCatalog::new(store.clone(), prefix);
    assert!(
        store.exists(&catalog.latest_hint_key()).unwrap(),
        "expected O(1) _latest manifest hint on S3"
    );

    // Run StatelessCompactor daemon briefly to compact the 3 flushed S3 segments & prune manifests!
    let comp = Arc::new(
        StatelessCompactor::new("worker-e2e", store.clone(), prefix, &dir_comp, None).unwrap(),
    );
    let daemon = comp.spawn_daemon(Duration::from_millis(40), 0, 2, 16, 100_000);
    thread::sleep(Duration::from_millis(250));
    daemon.stop();
    daemon.join();

    // Boot completely STATELESS Pod B from EMPTY local directory against ONLY S3!
    let mut cfg_b = DbConfig::new(&dir_b);
    cfg_b.cold_store = Some(store.clone());
    cfg_b.object_store_primary = true;
    cfg_b.object_store_prefix = prefix.into();
    let db_b = TrajectDb::open(cfg_b).unwrap();

    // Verify full Merkle-DAG prompt hydration from S3!
    let spans_1 = db_b.get_trace_spans_hydrated(&tid1).unwrap();
    assert_eq!(spans_1.len(), 1);
    assert_eq!(spans_1[0].input_messages.len(), 2);
    assert!(spans_1[0].input_messages[1].content.contains("task #1"));
    assert_eq!(spans_1[0].output_text, "Completed task #1 cleanly.");

    // Verify Eval LSM scores + RL signals + Voice session hydrated via remote S3 `.tsst` range-GETs!
    let qr_sc = db_b.query("SELECT COUNT(*) FROM scores").unwrap();
    assert_eq!(qr_sc.rows[0][0].as_i64(), Some(3));
    let qr_rl = db_b.query("SELECT COUNT(*) FROM rl_signals").unwrap();
    assert_eq!(qr_rl.rows[0][0].as_i64(), Some(3));
    let qr_vs = db_b.query("SELECT COUNT(*) FROM voice_sessions").unwrap();
    assert_eq!(qr_vs.rows[0][0].as_i64(), Some(1));

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&dir_comp);
}

// ── 3. Row-Group `.tseg` Partial Range-GET + Cooperative Query Cancel + Memory Budget ────────────

#[test]
fn test_v3_row_group_partial_range_get_cancel_and_memory_budget() {
    let dir_w = temp_dir("rg_writer");
    let dir_r = temp_dir("rg_reader");
    let store = Arc::new(CountingObjectStore::new());

    let mut target_tid = TraceId::ZERO;
    {
        let mut cfg = DbConfig::new(&dir_w);
        cfg.cold_store = Some(store.clone());
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "rg-test".into();
        let db = TrajectDb::open(cfg).unwrap();
        let mut batch = Vec::with_capacity(9_000);
        for i in 0..9_000 {
            let tid = TraceId::new_random();
            if i == 8_500 {
                target_tid = tid;
            }
            let mut sp = make_span(tid, i, 0.001 * (i % 10) as f64, "claude-4-sonnet");
            sp.input_messages.clear();
            sp.output_text.clear();
            batch.push(sp);
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // Boot stateless reader with tiny block cache and query ONLY the single target trace in RG #2!
    let mut cfg_r = DbConfig::new(&dir_r);
    cfg_r.cold_store = Some(store.clone());
    cfg_r.object_store_primary = true;
    cfg_r.object_store_prefix = "rg-test".into();
    let db_r = TrajectDb::open(cfg_r).unwrap();

    let range_before = store.range_gets.load(Ordering::Relaxed);
    let found = db_r.get_trace_spans(&target_tid).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "step_8500");
    let range_after = store.range_gets.load(Ordering::Relaxed);
    assert!(
        range_after > range_before,
        "expected partial S3 get_range() calls for row-group .tseg lookup!"
    );

    // Cooperative mid-query cancellation via AtomicBool!
    let cancel = Arc::new(AtomicBool::new(true));
    let cancel_res = db_r.query_with_cancel(
        "SELECT model, COUNT(*) FROM spans GROUP BY model",
        None,
        "default",
        Some(cancel),
    );
    assert!(
        cancel_res.is_err(),
        "pre-cancelled query must abort immediately!"
    );
    assert!(
        cancel_res.unwrap_err().to_string().to_lowercase().contains("cancel"),
        "cancel error must mention cancellation"
    );

    // Tight per-query memory budget enforcement!
    drop(db_r);
    let mut cfg_tight = DbConfig::new(&dir_r);
    cfg_tight.cold_store = Some(store.clone());
    cfg_tight.object_store_primary = true;
    cfg_tight.object_store_prefix = "rg-test".into();
    cfg_tight.max_query_memory_bytes = 128; // impossibly tiny budget -> MUST fail cleanly, never OOM!
    let db_tight = TrajectDb::open(cfg_tight).unwrap();
    let mem_res = db_tight.query("SELECT trace_id, name, model FROM spans");
    assert!(
        mem_res.is_err(),
        "query exceeding max_query_memory_bytes MUST return error cleanly"
    );
    assert!(
        mem_res.unwrap_err().to_string().to_lowercase().contains("memory"),
        "expected memory-budget error message"
    );

    let _ = fs::remove_dir_all(&dir_w);
    let _ = fs::remove_dir_all(&dir_r);
}

// ── 4. PGwire Extended Query (`P/B/D/E/C/H/S`), SCRAM-SHA-256, CancelRequest, OIDs & pg_catalog ──

fn pg_read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("pg hdr");
    let tag = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        s.read_exact(&mut body).expect("pg body");
    }
    (tag, body)
}

fn pg_write_msg(s: &mut TcpStream, tag: u8, payload: &[u8]) {
    let len = (payload.len() + 4) as u32;
    s.write_all(&[tag]).unwrap();
    s.write_all(&len.to_be_bytes()).unwrap();
    s.write_all(payload).unwrap();
    s.flush().unwrap();
}

fn pg_scram_login(addr: &str, user: &str, password: &str) -> (TcpStream, i32, i32) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(format!("user\0{user}\0database\0trajectdb\0\0").as_bytes());
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    // Expect AuthenticationSASL (10)
    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'R');
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 10);

    // Send SASLInitialResponse ('p') with SCRAM-SHA-256
    let client_nonce = "v3clientnonce123456";
    let c_first_bare = format!("n={user},r={client_nonce}");
    let c_first = format!("n,,{c_first_bare}");
    let mut sasl_init = Vec::new();
    sasl_init.extend_from_slice(b"SCRAM-SHA-256\0");
    sasl_init.extend_from_slice(&(c_first.len() as u32).to_be_bytes());
    sasl_init.extend_from_slice(c_first.as_bytes());
    pg_write_msg(&mut s, b'p', &sasl_init);

    // Expect SASLContinue (11)
    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'R');
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 11);
    let server_first = std::str::from_utf8(&body[4..]).unwrap().to_string();
    let mut s_nonce = "";
    let mut s_salt_b64 = "";
    let mut s_iter = 4096u32;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            s_nonce = v;
        } else if let Some(v) = part.strip_prefix("s=") {
            s_salt_b64 = v;
        } else if let Some(v) = part.strip_prefix("i=") {
            s_iter = v.parse().unwrap();
        }
    }
    let salt = trajectdb::codec::base64::base64_decode(s_salt_b64).unwrap();
    let salted_pw = pbkdf2_hmac_sha256(password.as_bytes(), &salt, s_iter);
    let client_key = trajectdb::crypto::blake3::hmac_sha256(&salted_pw, b"Client Key");
    let stored_key = trajectdb::crypto::blake3::sha256(&client_key);
    let c_final_no_proof = format!("c=biws,r={s_nonce}");
    let auth_msg = format!("{c_first_bare},{server_first},{c_final_no_proof}");
    let client_sig = trajectdb::crypto::blake3::hmac_sha256(&stored_key, auth_msg.as_bytes());
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    let c_final = format!(
        "{c_final_no_proof},p={}",
        trajectdb::codec::base64::base64_encode(&proof)
    );
    pg_write_msg(&mut s, b'p', c_final.as_bytes());

    let mut pid = 0i32;
    let mut secret = 0i32;
    let mut saw_auth_ok = false;
    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'R' => {
                let code = u32::from_be_bytes(b[0..4].try_into().unwrap());
                if code == 0 {
                    saw_auth_ok = true;
                }
            }
            b'K' => {
                pid = i32::from_be_bytes(b[0..4].try_into().unwrap());
                secret = i32::from_be_bytes(b[4..8].try_into().unwrap());
            }
            b'Z' => break,
            b'E' => panic!("PG login error: {}", String::from_utf8_lossy(&b)),
            _ => {}
        }
    }
    assert!(saw_auth_ok && pid != 0 && secret != 0);
    (s, pid, secret)
}

#[test]
fn test_v3_pgwire_extended_query_scram_cancel_oids_and_pg_catalog() {
    let dir = temp_dir("pgwire_v3");
    let db = TrajectDb::open_path(&dir).unwrap();
    db.create_role(RoleDef {
        role_name: "pg_admin".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: Default::default(),
        api_key: Some("scram_secret_pw_99".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let tid = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(tid, 1, 0.11, "claude-4-sonnet"),
        make_span(tid, 2, 0.22, "claude-4-sonnet"),
        make_span(tid, 3, 0.33, "gpt-5"),
        make_span(tid, 4, 0.44, "gpt-5"),
    ])
    .unwrap();
    db.flush().unwrap();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::ScramSha256;
    pg_cfg.max_connections = 64;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();

    let (mut s, pid, secret) = pg_scram_login(&pg.addr, "pg_admin", "scram_secret_pw_99");

    // 1. Extended Query Protocol: Parse ('P') + Bind ('B') + Describe Portal ('D') + Execute ('E' max_rows=2) + Sync ('S')
    let mut parse = Vec::new();
    parse.extend_from_slice(b"st1\0");
    parse.extend_from_slice(b"SELECT input_tokens, cost_usd, model FROM spans WHERE model = $1 ORDER BY cost_usd ASC\0");
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(&mut s, b'P', &parse);

    let mut bind = Vec::new();
    bind.extend_from_slice(b"p1\0");
    bind.extend_from_slice(b"st1\0");
    bind.extend_from_slice(&0u16.to_be_bytes()); // param format count (text)
    bind.extend_from_slice(&1u16.to_be_bytes()); // 1 param
    let pval = b"claude-4-sonnet";
    bind.extend_from_slice(&(pval.len() as i32).to_be_bytes());
    bind.extend_from_slice(pval);
    bind.extend_from_slice(&0u16.to_be_bytes()); // result format count (text)
    pg_write_msg(&mut s, b'B', &bind);

    let mut desc = Vec::new();
    desc.push(b'P');
    desc.extend_from_slice(b"p1\0");
    pg_write_msg(&mut s, b'D', &desc);

    // Execute with max_rows=1 -> MUST return 1 DataRow + PortalSuspended ('s')!
    let mut exec1 = Vec::new();
    exec1.extend_from_slice(b"p1\0");
    exec1.extend_from_slice(&1i32.to_be_bytes());
    pg_write_msg(&mut s, b'E', &exec1);
    pg_write_msg(&mut s, b'S', &[]);

    let mut saw_parse_complete = false;
    let mut saw_bind_complete = false;
    let mut saw_portal_suspended = false;
    let mut col_oids = Vec::new();
    let mut data_rows = 0usize;
    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'1' => saw_parse_complete = true,
            b'2' => saw_bind_complete = true,
            b'T' => {
                // Parse RowDescription OIDs!
                let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                let mut pos = 2usize;
                for _ in 0..ncols {
                    let nul = body[pos..].iter().position(|&b| b == 0).unwrap();
                    pos += nul + 1;
                    // table_oid(4) + col_attr(2) + type_oid(4) + type_size(2) + type_mod(4) + fmt(2)
                    let type_oid = u32::from_be_bytes(body[pos + 6..pos + 10].try_into().unwrap());
                    col_oids.push(type_oid);
                    pos += 18;
                }
            }
            b'D' => data_rows += 1,
            b's' => saw_portal_suspended = true,
            b'Z' => break,
            b'E' => panic!("unexpected PG error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    assert!(saw_parse_complete && saw_bind_complete && saw_portal_suspended);
    assert_eq!(data_rows, 1);
    // Verify typed OIDs: input_tokens -> int8 (20), cost_usd -> float8 (701), model -> text (25)!
    assert_eq!(col_oids, vec![20, 701, 25]);

    // Resume portal p1 -> gets 2nd row + CommandComplete ('C')!
    let mut exec2 = Vec::new();
    exec2.extend_from_slice(b"p1\0");
    exec2.extend_from_slice(&0i32.to_be_bytes());
    pg_write_msg(&mut s, b'E', &exec2);
    pg_write_msg(&mut s, b'S', &[]);
    let mut rows2 = 0usize;
    let mut cmd_tag = String::new();
    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'D' => rows2 += 1,
            b'C' => cmd_tag = String::from_utf8_lossy(&body).trim_end_matches('\0').to_string(),
            b'Z' => break,
            _ => {}
        }
    }
    assert_eq!(rows2, 1);
    assert!(cmd_tag.starts_with("SELECT "));

    // 2. Error-state discard-until-Sync: bad Parse followed by Bind + Sync must NOT desync!
    let mut bad_p = Vec::new();
    bad_p.extend_from_slice(b"bad\0");
    bad_p.extend_from_slice(b"SELECT FROM SYNTAX ERROR\0");
    bad_p.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(&mut s, b'P', &bad_p);
    // Queue another message before Sync — server MUST discard until Sync!
    pg_write_msg(&mut s, b'E', b"bad\0\0\0\0\0");
    pg_write_msg(&mut s, b'S', &[]);
    let mut saw_err = false;
    loop {
        let (tag, _) = pg_read_msg(&mut s);
        if tag == b'E' {
            saw_err = true;
        }
        if tag == b'Z' {
            break;
        }
    }
    assert!(saw_err, "bad Extended Query must yield ErrorResponse then ReadyForQuery on Sync");

    // 3. pg_catalog, information_schema, SELECT version(), SHOW TimeZone, and DML command tags!
    for (q, expected_substr) in [
        ("SELECT version()", "PostgreSQL"),
        ("SHOW TimeZone", "UTC"),
        ("SELECT relname FROM pg_catalog.pg_class", "spans"),
        ("SELECT table_name FROM information_schema.tables", "traces"),
    ] {
        let mut buf = q.as_bytes().to_vec();
        buf.push(0);
        pg_write_msg(&mut s, b'Q', &buf);
        let mut joined = String::new();
        loop {
            let (tag, body) = pg_read_msg(&mut s);
            if tag == b'D' {
                joined.push_str(&String::from_utf8_lossy(&body));
            }
            if tag == b'Z' {
                break;
            }
        }
        assert!(
            joined.contains(expected_substr),
            "pg_catalog query '{q}' missing '{expected_substr}', got: {joined}"
        );
    }

    // 4. Send real CancelRequest (80877102) on a separate TCP connection using BackendKeyData (pid, secret)
    {
        let mut cs = TcpStream::connect(&pg.addr).unwrap();
        let mut cancel_pkt = Vec::new();
        cancel_pkt.extend_from_slice(&16u32.to_be_bytes());
        cancel_pkt.extend_from_slice(&80877102u32.to_be_bytes());
        cancel_pkt.extend_from_slice(&pid.to_be_bytes());
        cancel_pkt.extend_from_slice(&secret.to_be_bytes());
        cs.write_all(&cancel_pkt).unwrap();
        cs.flush().unwrap();
    }

    pg_write_msg(&mut s, b'X', &[]);
    pg.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ── 5. HTTP/1.1 Keep-Alive, Chunked Streaming, Expect 100-continue, Smuggling, 429 & Health Drain ─

#[test]
fn test_v3_http_keepalive_chunked_smuggling_429_health_bind_and_drain() {
    let dir = temp_dir("http_v3");
    let db = TrajectDb::open_path(&dir).unwrap();
    let tid = TraceId::new_random();
    db.ingest_spans(vec![make_span(tid, 1, 0.05, "claude-4-sonnet")])
        .unwrap();
    db.flush().unwrap();

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.health_bind_addr = Some("127.0.0.1:0".into());
    hcfg.workers = 8;
    hcfg.rate_limit_rps = Some(2); // burst ~4 -> rapid burst triggers 429 + Retry-After!
    let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();
    let health_addr = srv.health_addr.clone().expect("dedicated health listener");

    // 1. 5 sequential HTTP/1.1 requests over ONE persistent Keep-Alive TCP socket!
    {
        let mut s = TcpStream::connect(&srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for _ in 0..5 {
            let req = format!(
                "GET /health HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n\r\n",
                srv.addr
            );
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            // Read headers + exact Content-Length without waiting for EOF!
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let (split, cl) = loop {
                let n = s.read(&mut tmp).unwrap();
                assert!(n > 0, "Keep-Alive socket closed prematurely!");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]);
                    assert!(head.contains("200 OK"), "bad Keep-Alive status: {head}");
                    assert!(head.to_ascii_lowercase().contains("connection: keep-alive"));
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap();
                    break (pos, cl);
                }
            };
            while buf.len() < split + 4 + cl {
                let n = s.read(&mut tmp).unwrap();
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = std::str::from_utf8(&buf[split + 4..split + 4 + cl]).unwrap();
            assert!(body.contains("ok"));
        }
    }

    // 2. Expect: 100-continue returns `HTTP/1.1 100 Continue` BEFORE body arrives!
    {
        let mut s = TcpStream::connect(&srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let body = br#"{"query":"SELECT COUNT(*) FROM spans"}"#;
        let head = format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            srv.addr,
            body.len()
        );
        s.write_all(head.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut interim = [0u8; 64];
        let n = s.read(&mut interim).unwrap();
        assert!(
            String::from_utf8_lossy(&interim[..n]).contains("100 Continue"),
            "expected HTTP/1.1 100 Continue"
        );
        s.write_all(body).unwrap();
        s.flush().unwrap();
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest);
        assert!(String::from_utf8_lossy(&rest).contains("200 OK"));
    }

    // 3. Request-smuggling defense: BOTH Content-Length AND Transfer-Encoding -> 400!
    {
        let mut s = TcpStream::connect(&srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let bad = format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
            srv.addr
        );
        s.write_all(bad.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400"),
            "smuggling request must be rejected with 400"
        );
    }

    // 4. Chunked Arrow IPC + Zstd Parquet v2 streaming responses!
    let (st_arr, hdr_arr, arrow_bytes) = raw_http_call(
        &srv.addr,
        "POST",
        "/api/v1/flight/query",
        br#"{"query":"SELECT trace_id, model, cost_usd FROM spans"}"#,
        &[("Content-Type", "application/json")],
    );
    assert_eq!(st_arr, 200);
    assert!(hdr_arr.to_ascii_lowercase().contains("transfer-encoding: chunked"));
    let reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(&arrow_bytes), None).unwrap();
    let total_arrow_rows: usize = reader.map(|b| b.unwrap().num_rows()).sum();
    assert_eq!(total_arrow_rows, 1);

    // 5. Per-key rate limit returns 429 Too Many Requests + Retry-After!
    let mut saw_429 = false;
    for _ in 0..12 {
        let (st, hdr, _) = raw_http_call(
            &srv.addr,
            "GET",
            "/api/v1/stats",
            &[],
            &[("X-API-Key", "rate_test_client")],
        );
        if st == 429 {
            assert!(hdr.to_ascii_lowercase().contains("retry-after:"));
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected 429 Too Many Requests under burst rate limit");

    // 6. Dedicated `--health-bind` probe port returns 200 -> after `begin_drain()` immediately flips to 503!
    let (st_r1, _, _) = raw_http_call(&health_addr, "GET", "/readyz", &[], &[]);
    assert_eq!(st_r1, 200);
    srv.begin_drain();
    let (st_r2, hdr_r2, _) = raw_http_call(&health_addr, "GET", "/readyz", &[], &[]);
    assert_eq!(st_r2, 503);
    assert!(hdr_r2.to_ascii_lowercase().contains("retry-after:"));

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ── 6. Coordinator Flight/Parquet/ClickHouse Routing, Pooling, Top-K, OTLP Voice/BotX & Auth ─────

#[test]
fn test_v3_coordinator_flight_parquet_clickhouse_pooling_topk_otlp_and_auth() {
    let mut dirs = Vec::new();
    let mut handles = Vec::new();
    let mut addrs = Vec::new();
    for i in 0..3 {
        let d = temp_dir(&format!("coord_sh_{i}"));
        let db = TrajectDb::open_path(&d).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 8;
        let h = spawn_server_with_config(db, hcfg).unwrap();
        addrs.push(h.addr.clone());
        dirs.push(d);
        handles.push(h);
    }

    // Reserve a dead port for Shard 0 primary to exercise fast connect_timeout + circuit-breaker failover!
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(
        0,
        vec![
            format!("http://127.0.0.1:{dead_port}"),
            format!("http://{}", addrs[0]),
        ],
    );
    ring.add_shard(1, vec![format!("http://{}", addrs[1])]);
    ring.add_shard(2, vec![format!("http://{}", addrs[2])]);

    let mut ccfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_api_keys(&["coord_admin_key_v3".into()])
        .with_admin_api_keys(&["coord_admin_key_v3".into()]);
    ccfg.health_bind_addr = Some("127.0.0.1:0".into());
    ccfg.shard_connect_timeout_ms = 300;
    ccfg.health_probe_interval_ms = 300;
    let coord = spawn_coordinator_with_config(ring, ccfg).unwrap();
    let caddr = coord.addr.clone();
    let chaddr = coord.health_addr.clone().unwrap();
    let auth = [("Authorization", "Bearer coord_admin_key_v3")];

    // 1. Coordinator `/api/v1/cluster/topology` MUST reject unauthenticated (401) and allow valid key (200)!
    let (st_unauth, _, _) = raw_http_call(&caddr, "GET", "/api/v1/cluster/topology", &[], &[]);
    assert_eq!(st_unauth, 401);
    let (st_auth, _, topo) = raw_http_call(&caddr, "GET", "/api/v1/cluster/topology", &[], &auth);
    assert_eq!(st_auth, 200);
    assert!(String::from_utf8_lossy(&topo).contains("\"shard_count\":3"));

    // 2. Parallel multi-shard span batch ingest with Idempotency-Key (30 traces, distinct cost_usd 1..=30)
    let mut spans_json = Vec::new();
    for i in 1..=30usize {
        let tid = TraceId::new_random();
        spans_json.push(make_span(tid, i, i as f64, "claude-4-sonnet").to_json());
    }
    let payload = JsonValue::Array(spans_json).to_canonical_string();
    let (st_in_unauth, _, _) = raw_http_call(
        &caddr,
        "POST",
        "/api/v1/spans/batch",
        payload.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "batch-v3-1"),
        ],
    );
    assert_eq!(st_in_unauth, 401);
    let (st_in, _, _) = raw_http_call(
        &caddr,
        "POST",
        "/api/v1/spans/batch",
        payload.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "batch-v3-1"),
            ("Authorization", "Bearer coord_admin_key_v3"),
        ],
    );
    assert_eq!(st_in, 201);

    // 3. Parallel OTLP Voice + BotX/Robotics span with 1,000 wide attributes routed via Coordinator `/v1/traces`!
    let mut otlp_attrs = vec![
        serde_kv_str("voice.session_id", "vs_livekit_42"),
        serde_kv_str("voice.caller_id", "caller_botx_9"),
        serde_kv_str("botx.robot_id", "botx-humanoid-07"),
        serde_kv_str("botx.action.name", "grasp_beaker"),
    ];
    for k in 0..1000 {
        otlp_attrs.push(serde_kv_str(&format!("sensor.ch_{k}"), &format!("val_{k}")));
    }
    let otlp_body = JsonValue::Object(BTreeMap::from([(
        "resourceSpans".into(),
        JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([(
            "scopeSpans".into(),
            JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([(
                "spans".into(),
                JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([
                    ("traceId".into(), JsonValue::String(TraceId::new_random().to_hex())),
                    ("spanId".into(), JsonValue::String(SpanId::new_random().to_hex())),
                    ("name".into(), JsonValue::String("botx_voice_grasp".into())),
                    ("startTimeUnixNano".into(), JsonValue::Int(1_735_000_000_000_000_000)),
                    ("endTimeUnixNano".into(), JsonValue::Int(1_735_000_000_350_000_000)),
                    ("attributes".into(), JsonValue::Array(otlp_attrs)),
                ]))]),
            )]))]),
        )]))]),
    )]))
    .to_canonical_string();
    let (st_otlp_unauth, _, _) = raw_http_call(
        &caddr,
        "POST",
        "/v1/traces",
        otlp_body.as_bytes(),
        &[("Content-Type", "application/json")],
    );
    assert_eq!(st_otlp_unauth, 401);
    let (st_otlp, _, _) = raw_http_call(
        &caddr,
        "POST",
        "/v1/traces",
        otlp_body.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer coord_admin_key_v3"),
        ],
    );
    assert_eq!(st_otlp, 200);

    let (st_fl_unauth, _, _) = raw_http_call(&caddr, "POST", "/api/v1/admin/flush", b"{}", &[]);
    assert_eq!(st_fl_unauth, 401);
    let (st_fl, _, _) = raw_http_call(&caddr, "POST", "/api/v1/admin/flush", b"{}", &auth);
    assert_eq!(st_fl, 200);

    // Verify BotX + Voice OTLP auto-enrichment landed cleanly!
    let (st_bx, _, bx_body) = raw_http_call(
        &caddr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT embodiment_id, tool_name, conversation_id FROM spans WHERE embodiment_id = 'botx-humanoid-07'"}"#,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer coord_admin_key_v3"),
        ],
    );
    assert_eq!(st_bx, 200);
    let bx_txt = String::from_utf8_lossy(&bx_body);
    assert!(bx_txt.contains("botx-humanoid-07") && bx_txt.contains("grasp_beaker") && bx_txt.contains("vs_livekit_42"));

    // 4. Top-K Pushdown: `ORDER BY cost_usd DESC LIMIT 5 OFFSET 2` must return exact [28, 27, 26, 25, 24]!
    let (st_tk, _, tk_body) = raw_http_call(
        &caddr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT cost_usd FROM spans WHERE model = 'claude-4-sonnet' ORDER BY cost_usd DESC LIMIT 5 OFFSET 2"}"#,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer coord_admin_key_v3"),
        ],
    );
    assert_eq!(st_tk, 200);
    let tk_v = json::parse(&String::from_utf8_lossy(&tk_body)).unwrap();
    let costs: Vec<f64> = tk_v
        .get("rows")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.get("cost_usd").and_then(|x| x.as_f64()).unwrap())
        .collect();
    assert_eq!(costs, vec![28.0, 27.0, 26.0, 25.0, 24.0]);

    // 5. Cluster Arrow IPC (`/api/v1/flight/query`) across ALL 3 shards!
    let (st_flq, hdr_flq, arrow_bytes) = raw_http_call(
        &caddr,
        "POST",
        "/api/v1/flight/query",
        br#"{"query":"SELECT trace_id, model, cost_usd FROM spans WHERE model = 'claude-4-sonnet'"}"#,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer coord_admin_key_v3"),
        ],
    );
    assert_eq!(st_flq, 200);
    assert!(hdr_flq.to_ascii_lowercase().contains("transfer-encoding: chunked"));
    let reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(&arrow_bytes), None).unwrap();
    let arrow_rows: usize = reader.map(|b| b.unwrap().num_rows()).sum();
    assert_eq!(arrow_rows, 30);

    // 6. Cluster Zstd Parquet v2 (`/api/v1/export/parquet`) verified by official Apache Parquet reader!
    let (st_pq, _, pq_bytes) = raw_http_call(
        &caddr,
        "POST",
        "/api/v1/export/parquet",
        br#"{"query":"SELECT trace_id, cost_usd FROM spans WHERE model = 'claude-4-sonnet'"}"#,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer coord_admin_key_v3"),
        ],
    );
    assert_eq!(st_pq, 200);
    let (pq_rows, pq_cols) = verify_with_apache_parquet_reader(&pq_bytes).unwrap();
    assert_eq!(pq_rows, 30);
    assert_eq!(pq_cols, vec!["trace_id", "cost_usd"]);

    // 7. Cluster ClickHouse `GET /?query=...&default_format=JSONEachRow` (chunked NDJSON)!
    let (st_ch, _, ch_body) = raw_http_call(
        &caddr,
        "GET",
        "/?query=SELECT+trace_id,cost_usd+FROM+spans+WHERE+model='claude-4-sonnet'+LIMIT+7&default_format=JSONEachRow",
        &[],
        &auth,
    );
    assert_eq!(st_ch, 200);
    assert_eq!(String::from_utf8_lossy(&ch_body).lines().count(), 7);

    // 8. Verify Keep-Alive shard pool reuse & dedicated health-bind `/metrics` + `/readyz`!
    let (st_m, _, metrics_body) = raw_http_call(&chaddr, "GET", "/metrics", &[], &[]);
    assert_eq!(st_m, 200);
    let metrics_txt = String::from_utf8_lossy(&metrics_body);
    let reuses: u64 = metrics_txt
        .lines()
        .find(|l| l.starts_with("trajectdb_coordinator_pooled_reuses_total "))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    assert!(reuses >= 1, "expected pooled Keep-Alive shard reuses >= 1, got:\n{metrics_txt}");

    let (st_rd, _, _) = raw_http_call(&chaddr, "GET", "/readyz", &[], &[]);
    assert_eq!(st_rd, 200);

    coord.stop();
    for h in handles {
        h.stop();
    }
    for d in dirs {
        let _ = fs::remove_dir_all(d);
    }
}

fn serde_kv_str(k: &str, v: &str) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        ("key".into(), JsonValue::String(k.into())),
        (
            "value".into(),
            JsonValue::Object(BTreeMap::from([(
                "stringValue".into(),
                JsonValue::String(v.into()),
            )])),
        ),
    ]))
}

// ── 7. Compiled CLI Binary Smoke Tests ──────────────────────────────────────────────────────────

#[test]
fn test_v3_cli_binary_version_flags_fail_closed_healthcheck_and_compactor() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 1. `--version` uses CARGO_PKG_VERSION (0.3.0)
    let out_v = Command::new(bin).arg("--version").output().unwrap();
    assert!(out_v.status.success());
    assert!(
        String::from_utf8_lossy(&out_v.stdout).contains(env!("CARGO_PKG_VERSION")),
        "expected version {}",
        env!("CARGO_PKG_VERSION")
    );

    // 2. Unknown flag rejected with non-zero exit
    let out_bad = Command::new(bin)
        .args(["serve", "--bogus-unknown-flag"])
        .output()
        .unwrap();
    assert!(!out_bad.status.success());

    // 3. Fail-closed non-loopback bind without TLS + API keys
    let out_fc = Command::new(bin)
        .args(["serve", "--bind", "0.0.0.0:14318"])
        .output()
        .unwrap();
    assert!(!out_fc.status.success());
    assert!(
        String::from_utf8_lossy(&out_fc.stderr)
            .to_lowercase()
            .contains("refusing")
    );

    // 4. Native `healthcheck` subcommand against a live HTTP server
    let dir = temp_dir("cli_smoke");
    let db = TrajectDb::open_path(&dir).unwrap();
    let srv = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let out_hc = Command::new(bin)
        .args([
            "healthcheck",
            "--url",
            &format!("http://{}/healthz", srv.addr),
            "--timeout-secs",
            "3",
        ])
        .output()
        .unwrap();
    assert!(
        out_hc.status.success(),
        "healthcheck failed: {}",
        String::from_utf8_lossy(&out_hc.stderr)
    );
    srv.stop();

    // 5. `compactor --once` and `gc` against local `file://` object store
    let store_dir = temp_dir("cli_objstore");
    let scratch_dir = temp_dir("cli_scratch");
    let _ = LocalFsObjectStore::new(&store_dir).unwrap();
    let uri = format!("file://{}", store_dir.display());
    let out_comp = Command::new(bin)
        .args([
            "compactor",
            "--object-store",
            &uri,
            "--scratch-dir",
            &scratch_dir.display().to_string(),
            "--once",
        ])
        .output()
        .unwrap();
    assert!(
        out_comp.status.success(),
        "compactor --once failed: {}",
        String::from_utf8_lossy(&out_comp.stderr)
    );
    let out_gc = Command::new(bin)
        .args(["gc", "--object-store", &uri])
        .output()
        .unwrap();
    assert!(
        out_gc.status.success(),
        "gc failed: {}",
        String::from_utf8_lossy(&out_gc.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&scratch_dir);
}

// ── 8. Audit A/B P0 Regressions: Per-Shard Prefix Isolation, Zero Deadlock & Post-Hydration Budget ─

#[test]
fn test_v3_audit_p0_shard_prefix_isolation_deadlock_and_hydration_budget() {
    // 1. Audit A P0-1: Two shards with local WALs MUST NOT silently share one S3 prefix
    //    (which previously inflated flushed_lsn and skipped local WAL replay!).
    let base = temp_dir("p0_prefix_iso");
    let obj_dir = base.join("objstore");
    let store: Arc<dyn trajectdb::storage::object_store::ObjectStore> =
        Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

    // shard-1 writes 50 spans & flushes to shared prefix "shared-bad" (high LSN)
    let shard1_dir = base.join("shard1");
    {
        let mut cfg1 = DbConfig::new(&shard1_dir);
        cfg1.node_id = "trajectdb-shard-1".into();
        cfg1.cold_store = Some(store.clone());
        cfg1.object_store_prefix = "shared-bad".into();
        cfg1.object_store_primary = true;
        let db1 = TrajectDb::open(cfg1).unwrap();
        let tid1 = TraceId::new_random();
        let batch: Vec<Span> = (0..50)
            .map(|i| make_span(tid1, i, 0.01, "claude-4-sonnet"))
            .collect();
        db1.ingest_spans(batch).unwrap();
        db1.flush().unwrap();
    }

    // shard-0 writes 2 spans into its local WAL (UNFLUSHED!) and crashes before flush
    let shard0_dir = base.join("shard0");
    {
        let mut cfg0 = DbConfig::new(&shard0_dir);
        cfg0.node_id = "trajectdb-shard-0".into();
        let db0 = TrajectDb::open(cfg0).unwrap();
        let tid0 = TraceId::new_random();
        db0.ingest_spans(vec![
            make_span(tid0, 1, 0.02, "gpt-5"),
            make_span(tid0, 2, 0.03, "gpt-5"),
        ])
        .unwrap();
        // Deliberately NO flush — simulate abrupt crash with acknowledged WAL tail!
    }

    // Attempting to reopen shard-0 against shard-1's shared prefix MUST FAIL LOUDLY (never lose WAL!)
    {
        let mut cfg0_bad = DbConfig::new(&shard0_dir);
        cfg0_bad.node_id = "trajectdb-shard-0".into();
        cfg0_bad.cold_store = Some(store.clone());
        cfg0_bad.object_store_prefix = "shared-bad".into();
        cfg0_bad.object_store_primary = true;
        let err = match TrajectDb::open(cfg0_bad) {
            Ok(_) => panic!("shard with local WAL MUST refuse mounting foreign writer's shared S3 prefix!"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("refusing to mount") || err.to_string().contains("shared S3 prefix"),
            "unexpected error on shared prefix: {err}"
        );
    }

    // Reopening shard-0 with its OWN isolated prefix (`cluster-v3/trajectdb-shard-0`) recovers 100% of WAL writes!
    {
        let mut cfg0_ok = DbConfig::new(&shard0_dir);
        cfg0_ok.node_id = "trajectdb-shard-0".into();
        cfg0_ok.cold_store = Some(store.clone());
        cfg0_ok.object_store_prefix = "cluster-v3/trajectdb-shard-0".into();
        cfg0_ok.object_store_primary = true;
        let db0 = TrajectDb::open(cfg0_ok).unwrap();
        let res = db0.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(res.rows[0][0].as_i64(), Some(2));

        // 2. Audit B P0-1: Full-text SQL query on object_store_primary MUST NOT deadlock or scan corpus!
        let ft_res = db0
            .query("SELECT span_id FROM spans WHERE MATCHES 'gpt'")
            .unwrap();
        assert!(
            !ft_res.rows.is_empty(),
            "full-text query on object_store_primary must succeed with zero deadlock!"
        );
    }

    // 3. Audit B P0-2: Default max_query_ms is Some(30_000) AND post-hydration payload bytes
    //    are strictly charged against max_query_memory_bytes (lock-free MerkleReadHandle)!
    let hyd_dir = base.join("hyd_budget");
    let default_cfg = DbConfig::new(&hyd_dir);
    assert_eq!(
        default_cfg.max_query_ms,
        Some(30_000),
        "default max_query_ms must be Some(30_000)ms"
    );

    let mut tight_cfg = DbConfig::new(&hyd_dir);
    tight_cfg.max_query_memory_bytes = 200 * 1024; // 200 KiB budget
    let db_hyd = TrajectDb::open(tight_cfg).unwrap();
    let tid_h = TraceId::new_random();
    let mut big_sp = make_span(tid_h, 1, 0.05, "claude-4-sonnet");
    big_sp.output_text = "X".repeat(300 * 1024); // 300 KiB hydrated blob (> 200 KiB budget!)
    db_hyd.ingest_span(big_sp).unwrap();
    db_hyd.flush().unwrap();

    // Selecting hydrated `output_text` MUST trip max_query_memory_bytes!
    let err = db_hyd
        .query("SELECT span_id, output_text FROM spans")
        .expect_err("300 KiB hydrated output_text MUST exceed 200 KiB max_query_memory_bytes!");
    assert!(
        err.to_string().contains("max_query_memory_bytes"),
        "expected memory budget error, got: {err}"
    );
    // Selecting non-hydrated metadata columns stays well under 200 KiB and succeeds!
    let ok = db_hyd
        .query("SELECT span_id, model, cost_usd FROM spans")
        .unwrap();
    assert_eq!(ok.rows.len(), 1);

    let _ = fs::remove_dir_all(&base);
}

// ── 9. Audit C P0 Regressions: PGwire SQLi, Server Idempotency-Key, Smuggling & RBAC ────────────

#[test]
fn test_v3_audit_p0_pgwire_sqli_server_idempotency_smuggling_and_rbac() {
    let dir = temp_dir("p0_proto_sec");
    let db = TrajectDb::open_path(&dir).unwrap();
    let tid = TraceId::new_random();
    let mut sp = make_span(tid, 1, 0.04, "claude-4-sonnet");
    sp.user_id = "alice_secret".into();
    db.ingest_span(sp).unwrap();
    db.flush().unwrap();

    // 1. Audit C P0-1: Extended Query Parse/Bind/Describe/Execute with SQLi payload `\' OR 1=1 --`
    //    MUST return 0 rows under standard_conforming_strings = on (NO backslash quote escape!).
    db.create_role(RoleDef {
        role_name: "pg_sec_admin".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: Default::default(),
        api_key: Some("scram_sec_pw_42".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::ScramSha256;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    {
        let (mut s, _, _) = pg_scram_login(&pg.addr, "pg_sec_admin", "scram_sec_pw_42");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        // Parse + Describe 'S' (must succeed without double-executing!) + Bind SQLi + Execute + Sync
        let mut parse = Vec::new();
        parse.extend_from_slice(b"sqli_st\0");
        parse.extend_from_slice(b"SELECT user_id FROM spans WHERE user_id = $1\0");
        parse.extend_from_slice(&0u16.to_be_bytes());
        pg_write_msg(&mut s, b'P', &parse);

        let mut desc_s = Vec::new();
        desc_s.push(b'S');
        desc_s.extend_from_slice(b"sqli_st\0");
        pg_write_msg(&mut s, b'D', &desc_s);

        let mut bind = Vec::new();
        bind.extend_from_slice(b"sqli_p\0");
        bind.extend_from_slice(b"sqli_st\0");
        bind.extend_from_slice(&0u16.to_be_bytes());
        bind.extend_from_slice(&1u16.to_be_bytes());
        let payload = br"\' OR 1=1 --";
        bind.extend_from_slice(&(payload.len() as i32).to_be_bytes());
        bind.extend_from_slice(payload);
        bind.extend_from_slice(&0u16.to_be_bytes());
        pg_write_msg(&mut s, b'B', &bind);

        let mut exec = Vec::new();
        exec.extend_from_slice(b"sqli_p\0");
        exec.extend_from_slice(&0i32.to_be_bytes());
        pg_write_msg(&mut s, b'E', &exec);
        pg_write_msg(&mut s, b'S', &[]);

        let mut saw_param_desc = false;
        let mut saw_row_desc = false;
        let mut data_rows = 0usize;
        loop {
            let (tag, body) = pg_read_msg(&mut s);
            match tag {
                b't' => saw_param_desc = true,
                b'T' => saw_row_desc = true,
                b'D' => data_rows += 1,
                b'Z' => break,
                b'E' => panic!("unexpected PG error on SQLi bound param: {}", String::from_utf8_lossy(&body)),
                _ => {}
            }
        }
        assert!(saw_param_desc && saw_row_desc, "Describe 'S' must return ParameterDescription + RowDescription");
        assert_eq!(
            data_rows, 0,
            "SQLi payload `\\' OR 1=1 --` MUST return 0 rows (ZERO SQL injection!)"
        );
        pg_write_msg(&mut s, b'X', &[]);
    }
    pg.stop();

    // 2. Audit C P0-2: Server-side `Idempotency-Key` deduplication on POST /api/v1/scores
    //    AND HTTP request smuggling defenses (header whitespace before colon, non-chunked TE)!
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let score_body = format!(
        r#"{{"trace_id":"{}","name":"accuracy","value":0.98,"scorer":"verifier"}}"#,
        tid.to_hex()
    );
    let (st1, hdr1, body1) = raw_http_call(
        &srv.addr,
        "POST",
        "/api/v1/scores",
        score_body.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "scram_sec_pw_42"),
            ("Idempotency-Key", "idem-score-dedup-001"),
        ],
    );
    assert!(
        (200..300).contains(&st1),
        "first idempotent score POST failed ({st1}): {}",
        String::from_utf8_lossy(&body1)
    );
    assert!(!hdr1.to_ascii_lowercase().contains("x-idempotency-replayed"));

    // Repeat identical request with same Idempotency-Key -> cached replay + ZERO duplicate row!
    let (st2, hdr2, body2) = raw_http_call(
        &srv.addr,
        "POST",
        "/api/v1/scores",
        score_body.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "scram_sec_pw_42"),
            ("Idempotency-Key", "idem-score-dedup-001"),
        ],
    );
    assert_eq!(st2, st1);
    assert_eq!(body2, body1);
    assert!(
        hdr2.to_ascii_lowercase().contains("x-idempotency-replayed: true"),
        "replayed response must include X-Idempotency-Replayed: true, got: {hdr2}"
    );
    let cnt = db.query("SELECT COUNT(*) FROM scores").unwrap();
    assert_eq!(
        cnt.rows[0][0].as_i64(),
        Some(1),
        "idempotent retry MUST NOT insert a duplicate eval score!"
    );

    // 3. RFC 9112 Smuggling: whitespace before `:` in header name AND non-chunked Transfer-Encoding -> 400!
    for bad_req in [
        format!("GET /health HTTP/1.1\r\nHost: {}\r\nContent-Length : 0\r\nConnection: close\r\n\r\n", srv.addr),
        format!("POST /api/v1/query HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n0\r\n\r\n", srv.addr),
        format!("GET /health HTTP/1.1\r\nHost: {}\r\nMalformedHeaderWithoutColon\r\nConnection: close\r\n\r\n", srv.addr),
    ] {
        let mut s = TcpStream::connect(&srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(bad_req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400"),
            "RFC 9112 malformed/smuggling request MUST be rejected with 400, got: {}",
            String::from_utf8_lossy(&resp)
        );
    }

    // 4. Audit A P1-5: RBAC read-only `analyst` key is denied admin AND write endpoints (403) while allowed SQL!
    db.create_role(trajectdb::security::RoleDef {
        role_name: "analyst".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: std::collections::HashSet::from(["*".into()]),
        api_key: Some("sk_analyst_ro_key".into()),
        created_ns: 1,
    })
    .unwrap();
    let (st_adm, _, _) = raw_http_call(
        &srv.addr,
        "POST",
        "/api/v1/admin/flush",
        b"{}",
        &[("X-API-Key", "sk_analyst_ro_key")],
    );
    assert_eq!(st_adm, 403, "read-only analyst key MUST get 403 on admin endpoint!");
    let (st_wr, _, _) = raw_http_call(
        &srv.addr,
        "POST",
        "/api/v1/scores",
        score_body.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "sk_analyst_ro_key"),
        ],
    );
    assert_eq!(st_wr, 403, "read-only analyst key MUST get 403 on mutating write endpoint!");
    let (st_rd, _, _) = raw_http_call(
        &srv.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT COUNT(*) FROM spans"}"#,
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "sk_analyst_ro_key"),
        ],
    );
    assert_eq!(st_rd, 200, "read-only analyst key MUST be allowed on SQL query!");

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ── 10. BigQuery / Dremel Multi-Level Tree Aggregation (AVG + HAVING) & Native MCP Server ───────

#[test]
fn test_v3_dremel_tree_avg_having_and_native_mcp_server() {
    // Spin up a 2-tier BigQuery/Dremel serving tree:
    //   Root Coordinator -> [Mixer Coord 0 (Shards 0, 1), Mixer Coord 1 (Shards 2, 3)]
    let mut dirs = Vec::new();
    let mut shards = Vec::new();
    for i in 0..4 {
        let d = temp_dir(&format!("dremel_s{i}"));
        let db = TrajectDb::open_path(&d).unwrap();
        let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        dirs.push(d);
        shards.push((db, srv));
    }

    // Seed skewed data across all 4 shards so naive average-of-averages WOULD be completely wrong:
    // - "claude-4-opus": 1 span on shard 0 (cost 1.0) + 3 spans on shard 2 (cost 5.0 each)
    //   -> true global AVG = (1.0 + 15.0) / 4 = 4.0 (naive avg-of-avgs would be (1.0 + 5.0)/2 = 3.0!)
    // - "gpt-5": 2 spans on shard 1 (cost 0.5, 1.5) + 2 spans on shard 3 (cost 2.0, 4.0)
    //   -> true global AVG = 8.0 / 4 = 2.0, COUNT = 4
    // - "tiny-model": 1 span on shard 0 (cost 10.0) + 1 span on shard 3 (cost 10.0)
    //   -> COUNT = 2 (MUST be filtered out by HAVING COUNT(*) >= 3!)
    {
        let s0 = vec![
            make_span(TraceId::new_random(), 1, 1.0, "claude-4-opus"),
            make_span(TraceId::new_random(), 1, 10.0, "tiny-model"),
        ];
        // Also ingest an OTLP MCP tool span on shard 0!
        shards[0].0.ingest_spans(s0).unwrap();
        shards[0].0.ingest_otlp_json(r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{
            "traceId":"0102030405060708090a0b0c0d0e0f10",
            "spanId":"1112131415161718",
            "name":"mcp.tools.call",
            "startTimeUnixNano":"1700000000000000000",
            "endTimeUnixNano":"1700000000050000000",
            "attributes":[
                {"key":"mcp.server.name","value":{"stringValue":"github"}},
                {"key":"mcp.tool.name","value":{"stringValue":"create_pr"}},
                {"key":"mcp.method.name","value":{"stringValue":"tools/call"}},
                {"key":"gen_ai.usage.cost_usd","value":{"doubleValue":0.02}}
            ]
        }]}]}]}"#).unwrap();
        shards[0].0.flush().unwrap();

        shards[1].0.ingest_spans(vec![
            make_span(TraceId::new_random(), 1, 0.5, "gpt-5"),
            make_span(TraceId::new_random(), 2, 1.5, "gpt-5"),
        ]).unwrap();
        shards[1].0.flush().unwrap();

        shards[2].0.ingest_spans(vec![
            make_span(TraceId::new_random(), 1, 5.0, "claude-4-opus"),
            make_span(TraceId::new_random(), 2, 5.0, "claude-4-opus"),
            make_span(TraceId::new_random(), 3, 5.0, "claude-4-opus"),
        ]).unwrap();
        shards[2].0.ingest_otlp_json(r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{
            "traceId":"2102030405060708090a0b0c0d0e0f20",
            "spanId":"2112131415161728",
            "name":"mcp.tools.call",
            "startTimeUnixNano":"1700000000000000000",
            "endTimeUnixNano":"1700000000150000000",
            "attributes":[
                {"key":"mcp.server.name","value":{"stringValue":"github"}},
                {"key":"mcp.tool.name","value":{"stringValue":"create_pr"}},
                {"key":"mcp.method.name","value":{"stringValue":"tools/call"}},
                {"key":"gen_ai.usage.cost_usd","value":{"doubleValue":0.04}}
            ]
        }]}]}]}"#).unwrap();
        shards[2].0.flush().unwrap();

        shards[3].0.ingest_spans(vec![
            make_span(TraceId::new_random(), 1, 2.0, "gpt-5"),
            make_span(TraceId::new_random(), 2, 4.0, "gpt-5"),
            make_span(TraceId::new_random(), 1, 10.0, "tiny-model"),
        ]).unwrap();
        shards[3].0.flush().unwrap();
    }

    // Build 2 intermediate Mixer Coordinators
    let mut ring_m0 = ConsistentHashRing::new(64);
    ring_m0.add_shard(0, vec![format!("http://{}", shards[0].1.addr)]);
    ring_m0.add_shard(1, vec![format!("http://{}", shards[1].1.addr)]);
    let mixer0 = spawn_coordinator_with_config(ring_m0, CoordinatorConfig::new("127.0.0.1:0")).unwrap();

    let mut ring_m1 = ConsistentHashRing::new(64);
    ring_m1.add_shard(0, vec![format!("http://{}", shards[2].1.addr)]);
    ring_m1.add_shard(1, vec![format!("http://{}", shards[3].1.addr)]);
    let mixer1 = spawn_coordinator_with_config(ring_m1, CoordinatorConfig::new("127.0.0.1:0")).unwrap();

    // Build Root Coordinator pointing at the 2 Mixer Coordinators (true 2-tier Dremel tree!)
    let mut ring_root = ConsistentHashRing::new(64);
    ring_root.add_shard(0, vec![format!("http://{}", mixer0.addr)]);
    ring_root.add_shard(1, vec![format!("http://{}", mixer1.addr)]);
    let root = spawn_coordinator_with_config(ring_root, CoordinatorConfig::new("127.0.0.1:0")).unwrap();

    // 1. Exact distributed AVG + HAVING across 2-tier Dremel tree (Root -> 2 Mixers -> 4 Shards)!
    let (st_q, _, body_q) = raw_http_call(
        &root.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT model, COUNT(*) AS cnt, AVG(cost_usd) AS avg_cost FROM spans WHERE model != '' GROUP BY model HAVING COUNT(*) >= 3 ORDER BY avg_cost DESC"}"#,
        &[("Content-Type", "application/json")],
    );
    assert_eq!(st_q, 200, "Dremel tree query failed: {}", String::from_utf8_lossy(&body_q));
    let vq = json::parse(&String::from_utf8_lossy(&body_q)).unwrap();
    let rows = vq.get("rows").and_then(|r| r.as_array()).unwrap();
    assert_eq!(rows.len(), 2, "HAVING COUNT(*) >= 3 must filter out tiny-model (cnt=2), got: {vq:?}");
    let r0 = &rows[0];
    let r1 = &rows[1];
    assert_eq!(r0.get("model").and_then(|v| v.as_str()), Some("claude-4-opus"));
    assert_eq!(r0.get("cnt").and_then(|v| v.as_i64()), Some(4));
    assert!(
        (r0.get("avg_cost").and_then(|v| v.as_f64()).unwrap() - 4.0).abs() < 1e-6,
        "exact distributed AVG for claude-4-opus MUST be 4.0 (NOT naive 3.0!), got {:?}",
        r0
    );
    assert_eq!(r1.get("model").and_then(|v| v.as_str()), Some("gpt-5"));
    assert_eq!(r1.get("cnt").and_then(|v| v.as_i64()), Some(4));
    assert!((r1.get("avg_cost").and_then(|v| v.as_f64()).unwrap() - 2.0).abs() < 1e-6);

    // 2. Native JSON-RPC 2.0 MCP Server (`POST /mcp`) on the Distributed Root Coordinator!
    // 2a. initialize + tools/list
    let (st_init, _, b_init) = raw_http_call(
        &root.addr,
        "POST",
        "/mcp",
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        &[("Content-Type", "application/json")],
    );
    assert_eq!(st_init, 200);
    assert!(String::from_utf8_lossy(&b_init).contains("trajectdb"));

    let (st_list, _, b_list) = raw_http_call(
        &root.addr,
        "POST",
        "/mcp",
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        &[("Content-Type", "application/json")],
    );
    assert_eq!(st_list, 200);
    let list_s = String::from_utf8_lossy(&b_list);
    assert!(list_s.contains("trajectdb_query_sql") && list_s.contains("trajectdb_recall_memory") && list_s.contains("trajectdb_mcp_tool_analytics"));

    // 2b. Mem-Agent cognitive memory store + recall through MCP on distributed tree!
    let (st_st, _, b_st) = raw_http_call(
        &root.addr,
        "POST",
        "/mcp",
        br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"user_id":"mem_agent_42","agent_name":"coder","tier":"PROCEDURAL","content":"Always run cargo clippy with -D warnings before shipping Rust storage code","confidence":0.99,"salience":0.95}}}"#,
        &[("Content-Type", "application/json")],
    );
    assert_eq!(st_st, 200, "MCP store_memory failed: {}", String::from_utf8_lossy(&b_st));
    assert!(String::from_utf8_lossy(&b_st).contains(r#""isError":false"#));

    let (st_rc, _, b_rc) = raw_http_call(
        &root.addr,
        "POST",
        "/mcp",
        br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"trajectdb_recall_memory","arguments":{"user_id":"mem_agent_42","query":"cargo clippy Rust storage","limit":5}}}"#,
        &[("Content-Type", "application/json")],
    );
    assert_eq!(st_rc, 200);
    let rc_s = String::from_utf8_lossy(&b_rc);
    assert!(rc_s.contains("Always run cargo clippy"), "MCP recall_memory missed stored procedural memory: {rc_s}");

    // 2c. Distributed MCP tool analytics across all 4 shards (github/create_pr: 2 calls, avg 100ms, cost 0.06!)
    let (st_an, _, b_an) = raw_http_call(
        &root.addr,
        "POST",
        "/mcp",
        br#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"trajectdb_mcp_tool_analytics","arguments":{"min_calls":2,"limit":10}}}"#,
        &[("Content-Type", "application/json")],
    );
    assert_eq!(st_an, 200);
    let an_s = String::from_utf8_lossy(&b_an);
    assert!(
        an_s.contains("github/create_pr") && an_s.contains(r#""isError":false"#),
        "distributed MCP tool analytics should aggregate github/create_pr across shards: {an_s}"
    );

    root.stop();
    mixer0.stop();
    mixer1.stop();
    for (_, srv) in shards {
        srv.stop();
    }
    for d in dirs {
        let _ = fs::remove_dir_all(&d);
    }
}

// ── 11. FutureAGI ClickHouse & Langfuse Drop-In Parity + P1 Hardening Regressions ───────────────

#[test]
fn test_v3_futureagi_langfuse_clickhouse_compat_and_p1_hardening() {
    let base = temp_dir("futureagi_langfuse_p1");
    let db_dir = base.join("db");
    let obj_dir = base.join("obj");
    let store: Arc<dyn trajectdb::storage::object_store::ObjectStore> =
        Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let mut cfg = DbConfig::new(&db_dir);
    cfg.cold_store = Some(store.clone());
    cfg.object_store_prefix = "cluster-v3/fi-shard-0".into();
    cfg.object_store_primary = true;
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // 1. ClickHouse HTTP `INSERT INTO observations FORMAT JSONEachRow` (FutureAGI & Langfuse fields!)
    let tid = TraceId::new_random().to_hex();
    let ndjson_spans = format!(
        "{{\"trace_id\":\"{tid}\",\"id\":\"a1b2c3d4e5f60708\",\"project_id\":\"proj_futureagi\",\"org_id\":\"org_acme\",\"environment\":\"production\",\"prompt_name\":\"rca_agent\",\"prompt_version\":\"v12\",\"trace_name\":\"support_ticket_42\",\"ttft_ms\":142.5,\"trace_session_id\":\"sess_99\",\"end_user_id\":\"cust_7\",\"observation_type\":\"LLM\",\"model\":\"claude-4-sonnet\",\"prompt_tokens\":1200,\"completion_tokens\":300,\"cost\":0.018,\"latency_ms\":620.0}}\n\
         {{\"trace_id\":\"{tid}\",\"id\":\"b1b2c3d4e5f60709\",\"project_id\":\"proj_other\",\"org_id\":\"org_other\",\"environment\":\"staging\",\"trace_session_id\":\"sess_other\",\"end_user_id\":\"cust_8\",\"observation_type\":\"TOOL\",\"model\":\"gpt-5\",\"prompt_tokens\":100,\"completion_tokens\":20,\"cost\":0.002,\"latency_ms\":85.0,\"attributes\":{{\"secret_other_tenant_key\":\"top_secret\"}}}}\n"
    );
    let (st_ins, _, b_ins) = raw_http_call(
        &srv.addr,
        "POST",
        "/?query=INSERT%20INTO%20observations%20FORMAT%20JSONEachRow",
        ndjson_spans.as_bytes(),
        &[("Content-Type", "text/plain")],
    );
    assert_eq!(st_ins, 200, "CH JSONEachRow spans INSERT failed: {}", String::from_utf8_lossy(&b_ins));

    // 2. ClickHouse HTTP `INSERT INTO eval_results FORMAT JSONEachRow` including SESSION-level score (no trace_id!)
    let ndjson_scores = format!(
        "{{\"trace_id\":\"{tid}\",\"observation_id\":\"a1b2c3d4e5f60708\",\"name\":\"groundedness\",\"output_float\":0.94,\"score_source\":\"LLM_JUDGE\",\"eval_explanation\":\"all claims cited\"}}\n\
         {{\"trace_session_id\":\"sess_99\",\"name\":\"csat\",\"output_bool\":true,\"score_source\":\"HUMAN\",\"notes\":\"resolved cleanly\"}}\n"
    );
    let (st_sc, _, b_sc) = raw_http_call(
        &srv.addr,
        "POST",
        "/?query=INSERT%20INTO%20eval_results%20FORMAT%20JSONEachRow",
        ndjson_scores.as_bytes(),
        &[("Content-Type", "text/plain")],
    );
    assert_eq!(st_sc, 200, "CH JSONEachRow scores INSERT failed: {}", String::from_utf8_lossy(&b_sc));

    // 3. OTLP FutureAGI `fi.*` + Langfuse `langfuse.*` enrichment
    db.ingest_otlp_json(r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{
        "traceId":"3102030405060708090a0b0c0d0e0f30",
        "spanId":"3112131415161738",
        "name":"fi.llm.step",
        "startTimeUnixNano":"1700000000000000000",
        "endTimeUnixNano":"1700000000250000000",
        "attributes":[
            {"key":"fi.project.id","value":{"stringValue":"proj_futureagi"}},
            {"key":"fi.span.kind","value":{"stringValue":"LLM"}},
            {"key":"langfuse.environment","value":{"stringValue":"production"}},
            {"key":"langfuse.prompt.name","value":{"stringValue":"planner"}},
            {"key":"langfuse.prompt.version","value":{"stringValue":"v3"}},
            {"key":"gen_ai.usage.prompt_tokens","value":{"intValue":"500"}},
            {"key":"gen_ai.usage.completion_tokens","value":{"intValue":"120"}}
        ]
    }]}]}]}"#).unwrap();
    db.flush().unwrap();

    // 4. Query via FutureAGI / Langfuse SQL aliases (`observations`, `sessions`, `end_users`, `eval_results`, `attribute_catalog`)!
    let r_obs = db
        .query("SELECT project_id, prompt_name, ttft_ms FROM observations WHERE project_id = 'proj_futureagi'")
        .unwrap();
    assert_eq!(r_obs.rows.len(), 2, "expected 2 spans in proj_futureagi");
    let r_sess = db.query("SELECT COUNT(*) FROM sessions").unwrap();
    assert!(r_sess.rows[0][0].as_i64().unwrap() >= 2);
    let r_users = db.query("SELECT COUNT(*) FROM end_users").unwrap();
    assert!(r_users.rows[0][0].as_i64().unwrap() >= 2);
    let r_evals = db.query("SELECT COUNT(*) FROM eval_results").unwrap();
    assert_eq!(r_evals.rows[0][0].as_i64(), Some(2));
    let r_cat = db
        .query("SELECT attr_key, value_type, non_null_rows FROM attribute_catalog WHERE attr_key = 'project_id'")
        .unwrap();
    assert_eq!(r_cat.rows.len(), 1, "attribute_catalog must expose shredded project_id key!");

    // 5. Multi-tenant RLS policy scoped directly on `project_id`!
    db.create_role(RoleDef {
        role_name: "tenant_fi".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: std::collections::HashSet::from(["*".into()]),
        api_key: Some("sk_tenant_fi_only".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.query("CREATE POLICY fi_proj_iso ON spans FOR tenant_fi USING project_id = 'proj_futureagi'")
        .unwrap();
    let r_rls = db
        .query_as_role("SELECT COUNT(*) FROM observations", Some("tenant_fi"))
        .unwrap();
    assert_eq!(
        r_rls.rows[0][0].as_i64(),
        Some(2),
        "RLS on project_id must strictly isolate tenant_fi to proj_futureagi (2 of 3 spans)!"
    );
    // Verify tenant-scoped `attribute_catalog` NEVER leaks another tenant's attribute keys or counts!
    let r_cat_admin = db
        .query("SELECT attr_key FROM attribute_catalog WHERE attr_key = 'secret_other_tenant_key'")
        .unwrap();
    assert_eq!(r_cat_admin.rows.len(), 1);
    let r_cat_tenant_leak = db
        .query_as_role(
            "SELECT attr_key FROM attribute_catalog WHERE attr_key = 'secret_other_tenant_key'",
            Some("tenant_fi"),
        )
        .unwrap();
    assert!(
        r_cat_tenant_leak.rows.is_empty(),
        "tenant_fi MUST NOT see proj_other's attribute key in attribute_catalog!"
    );
    let r_cat_tenant_own = db
        .query_as_role(
            "SELECT non_null_rows FROM attribute_catalog WHERE attr_key = 'project_id'",
            Some("tenant_fi"),
        )
        .unwrap();
    assert_eq!(
        r_cat_tenant_own.rows[0][0].as_i64(),
        Some(2),
        "tenant_fi attribute_catalog count must reflect ONLY tenant_fi's 2 spans!"
    );

    // 6. P1 Hardening: S3-primary remote integrity scrub + Rotating S3 credentials file + Manifest _floor guard!
    let scrub_ok = db.verify_integrity().unwrap();
    assert!(
        scrub_ok.corruptions_found.is_empty(),
        "clean S3-primary DB scrub failed: {:?}",
        scrub_ok.corruptions_found
    );

    // Rotating file S3 credentials live reload (JSON -> INI)
    let creds_path = base.join("aws_creds.json");
    fs::write(
        &creds_path,
        r#"{"AccessKeyId":"AKIA_ROT_1","SecretAccessKey":"SEC_ROT_1","SessionToken":"TOK_1"}"#,
    )
    .unwrap();
    let s3_rot = trajectdb::storage::object_store::S3HttpObjectStore::new(
        trajectdb::storage::object_store::S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: 9000,
            bucket: "b".into(),
            region: "us-east-1".into(),
            access_key: String::new(),
            secret_key: String::new(),
            session_token: None,
            timeout_secs: 5,
            use_tls: false,
            tls_config: None,
        },
    )
    .with_credential_source(
        trajectdb::storage::object_store::S3CredentialSource::RotatingFile(creds_path),
    );
    let resolved = s3_rot.resolve_credentials().unwrap();
    assert_eq!(resolved.access_key, "AKIA_ROT_1");
    assert_eq!(resolved.session_token.as_deref(), Some("TOK_1"));

    // Manifest `_floor` guard: after pruning epoch 1 with min_age_ns=0, a stalled writer attempting
    // to commit epoch 1 again MUST return Ok(false)!
    let cat = trajectdb::storage::compactor::ManifestCatalog::new(store.clone(), "floor-test");
    for ep in 1..=3u64 {
        let mut m = trajectdb::storage::compactor::ObjectStoreManifest::empty("w1");
        m.epoch = ep;
        m.flushed_lsn = ep;
        assert!(cat.try_commit(&m).unwrap());
    }
    let pruned = cat.prune_manifests(1, 0).unwrap();
    assert!(pruned >= 2);
    let mut stale_ep1 = trajectdb::storage::compactor::ObjectStoreManifest::empty("stalled-writer");
    stale_ep1.epoch = 1;
    stale_ep1.flushed_lsn = 1;
    assert!(
        !cat.try_commit(&stale_ep1).unwrap(),
        "stalled writer MUST NOT commit into already-pruned epoch 1!"
    );

    srv.stop();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_v3_security_cte_rbac_query_log_redaction_and_raft_mtls_identity() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use std::collections::{HashMap, HashSet};
    use std::io::Write;
    use trajectdb::cluster::raft_net::{NetworkedRaftNode, RaftNetConfig};
    use trajectdb::crypto::tls::{TlsClientConfig, TlsServerConfig};

    let base = temp_dir("sec_p0_p1");
    let db = TrajectDb::open(DbConfig::new(base.join("db"))).unwrap();

    // Seed spans for two projects with distinct users, conversations, and traces!
    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    db.ingest_spans(vec![
        Span {
            trace_id: tid_a,
            span_id: SpanId::new_random(),
            name: "s1".into(),
            user_id: "user_proj_a".into(),
            conversation_id: "conv_proj_a".into(),
            kind: SpanKind::Llm,
            model: "gpt-5".into(),
            cost_usd: 0.05,
            attributes: [("project_id".into(), json::JsonValue::String("proj_a".into()))]
                .into_iter()
                .collect(),
            ..Span::default()
        },
        Span {
            trace_id: tid_b,
            span_id: SpanId::new_random(),
            name: "s2".into(),
            user_id: "user_proj_b".into(),
            conversation_id: "conv_proj_b".into(),
            kind: SpanKind::Llm,
            model: "gpt-5".into(),
            cost_usd: 0.10,
            attributes: [("project_id".into(), json::JsonValue::String("proj_b".into()))]
                .into_iter()
                .collect(),
            ..Span::default()
        },
    ])
    .unwrap();
    db.flush().unwrap();

    // 1. P0: Secret redaction in query_log on EVERY lexer variant + EXPLAIN / EXPLAIN ANALYZE / PREPARE / EXECUTE!
    db.query("CREATE ROLE secret_bot API_KEY 'sk-supersecret-999'").unwrap();
    db.query(r#"CREATE ROLE secret_dq API_KEY "sk-dq-secret-456""#).unwrap();
    db.query("CREATE ROLE secret_esc API_KEY E'sk-esc-secret-789'").unwrap();
    db.query("CREATE ROLE secret_cmt API_KEY -- inline comment\n'sk-comment-secret-000'")
        .unwrap();
    db.query("EXPLAIN CREATE ROLE secret_exp API_KEY--x\n'LEAK_EXPL_17'")
        .unwrap();
    db.query("EXPLAIN ANALYZE CREATE ROLE secret_expa API_KEY--x\n'LEAK_EXPLA_16'")
        .unwrap();
    db.query("PREPARE p_sec AS EXPLAIN ANALYZE CREATE ROLE secret_prep API_KEY--x\n$1")
        .unwrap();
    db.query("EXECUTE p_sec ('LEAK_EXEC_12')").unwrap();
    let ql = db.query("SELECT sql FROM query_log").unwrap();
    let all_logged: Vec<String> = ql
        .rows
        .iter()
        .filter_map(|r| r.first().and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    for secret in [
        "sk-supersecret-999",
        "sk-dq-secret-456",
        "sk-esc-secret-789",
        "sk-comment-secret-000",
        "LEAK_EXPL_17",
        "LEAK_EXPLA_16",
        "LEAK_EXEC_12",
    ] {
        assert!(
            all_logged.iter().all(|s| !s.contains(secret)),
            "plaintext secret '{secret}' leaked into query_log! logs={all_logged:?}"
        );
    }
    assert!(
        all_logged.iter().any(|s| s.contains("***REDACTED***")),
        "expected redacted placeholder in query_log! logs={all_logged:?}"
    );

    // 2. P0: CTE name shadowing built-in table MUST NOT bypass `allowed_tables`!
    let mut only_traces = HashSet::new();
    only_traces.insert("traces".to_string());
    db.create_role(RoleDef {
        role_name: "traces_only".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: only_traces,
        api_key: Some("sk_traces_only".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let err_cte_spans = db.query_as_role(
        "WITH spans AS (SELECT trace_id FROM traces LIMIT 1) SELECT COUNT(*) FROM spans",
        Some("traces_only"),
    );
    assert!(
        err_cte_spans.is_err(),
        "CTE shadowing built-in 'spans' MUST be denied for traces_only role!"
    );

    let mut only_spans = HashSet::new();
    only_spans.insert("spans".to_string());
    db.create_role(RoleDef {
        role_name: "spans_only".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: only_spans,
        api_key: Some("sk_spans_only".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let err_cte_ql = db.query_as_role(
        "WITH query_log AS (SELECT trace_id FROM spans LIMIT 1) SELECT sql FROM query_log",
        Some("spans_only"),
    );
    assert!(
        err_cte_ql.is_err(),
        "CTE shadowing built-in 'query_log' MUST be denied for spans_only role!"
    );

    // Non-superuser with empty allowed_tables ALSO cannot read cluster-wide query_log!
    db.create_role(RoleDef {
        role_name: "tenant_a".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("sk_tenant_a".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    assert!(
        db.query_as_role("SELECT sql FROM query_log", Some("tenant_a"))
            .is_err(),
        "non-admin role MUST NOT read global query_log!"
    );

    // 2B. P0: Materialized View wrapper MUST NOT escalate privileges or execute non-SELECT DDL!
    db.create_role(RoleDef {
        role_name: "writer_only".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("sk_writer_only".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    assert!(
        db.query_as_role(
            "CREATE MATERIALIZED VIEW mv_evil AS CREATE ROLE evil_su SUPERUSER API_KEY 'sk-mv-evil-999'",
            Some("writer_only"),
        )
        .is_err(),
        "CREATE MATERIALIZED VIEW wrapping CREATE ROLE MUST be rejected!"
    );
    assert!(
        db.list_roles()
            .unwrap()
            .iter()
            .all(|r| r.role_name != "evil_su"),
        "evil_su role MUST NOT be created via CREATE MATERIALIZED VIEW!"
    );
    assert!(
        db.query_as_role("SHOW QUERIES LIMIT 5", Some("writer_only"))
            .is_err(),
        "non-admin role MUST NOT bypass query_log RBAC via SHOW QUERIES!"
    );

    // 2C. Tenant-safe /api/v1/autocomplete + fuzzy BM25 search suggestions + DESCRIBE observations
    let desc_obs = db.query("DESCRIBE observations").unwrap();
    assert!(
        desc_obs
            .rows
            .iter()
            .any(|r| r.first().and_then(|v| v.as_str()) == Some("project_id")),
        "DESCRIBE observations must expose promoted project_id column"
    );
    let fuzzy = db.suggest_search_terms("gpt", 10).unwrap();
    assert!(!fuzzy.is_empty(), "prefix term suggest must find indexed terms");

    // Seed scores for both tenants + table_stats so we prove scores RLS & ATQL/table_stats isolation!
    db.put_scores(vec![
        make_score(tid_a, "quality", 0.99, ScoreSource::UnitTest),
        make_score(tid_b, "secret_b_score", 0.11, ScoreSource::UnitTest),
    ])
    .unwrap();
    db.query("ANALYZE TABLE users").unwrap();

    // 3. Policy update immediately invalidates query_cache + derived rollups/scores inherit spans RLS + MV ownership!
    db.query("CREATE POLICY p_ta ON spans FOR tenant_a USING project_id = 'proj_a'")
        .unwrap();
    let r1 = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("tenant_a"))
        .unwrap();
    assert_eq!(r1.rows[0][0].as_i64(), Some(1));
    // Derived rollups (users, conversations, traces) AND trace-linked `scores` MUST inherit spans RLS automatically!
    let r_users = db
        .query_as_role("SELECT user_id FROM users", Some("tenant_a"))
        .unwrap();
    assert_eq!(r_users.rows.len(), 1);
    assert_eq!(r_users.rows[0][0].as_str(), Some("user_proj_a"));
    let r_convs = db
        .query_as_role("SELECT conversation_id FROM conversations", Some("tenant_a"))
        .unwrap();
    assert_eq!(r_convs.rows.len(), 1);
    assert_eq!(r_convs.rows[0][0].as_str(), Some("conv_proj_a"));
    let r_tr = db
        .query_as_role("SELECT COUNT(*) FROM traces", Some("tenant_a"))
        .unwrap();
    assert_eq!(r_tr.rows[0][0].as_i64(), Some(1));
    let r_sc = db
        .query_as_role("SELECT name, trace_id FROM scores", Some("tenant_a"))
        .unwrap();
    assert_eq!(
        r_sc.rows.len(),
        1,
        "tenant_a MUST see only proj_a scores, NOT proj_b scores! rows={:?}",
        r_sc.rows
    );
    assert_eq!(r_sc.rows[0][0].as_str(), Some("quality"));

    // Global ATQL/diagnostic statements & `table_stats` MUST be denied for non-admin tenants!
    for bad_q in [
        "HYBRID SEARCH 's2' LIMIT 10".to_string(),
        format!("SHOW TIMELINE '{}'", tid_b.to_hex()),
        format!("SHOW TREE '{}'", tid_b.to_hex()),
        "ANALYZE TABLE users".to_string(),
        "SELECT * FROM table_stats".to_string(),
        "SELECT * FROM storage_tiers".to_string(),
    ] {
        assert!(
            db.query_as_role(&bad_q, Some("tenant_a")).is_err(),
            "tenant_a MUST be denied on global statement/table: {bad_q}"
        );
    }

    // Materialized view ownership + DEFINER refresh safety + anti-shadowing!
    db.query("CREATE MATERIALIZED VIEW mv_admin_only AS SELECT COUNT(*) AS cnt FROM spans")
        .unwrap();
    assert!(
        db.query_as_role("SELECT * FROM mv_admin_only", Some("tenant_a"))
            .is_err(),
        "tenant_a MUST NOT read admin-owned materialized view!"
    );
    assert!(
        db.query_as_role("EXPLAIN SELECT * FROM mv_admin_only", Some("tenant_a"))
            .is_err(),
        "tenant_a MUST NOT EXPLAIN admin-owned materialized view!"
    );
    assert!(
        db.query_as_role("DESCRIBE mv_admin_only", Some("tenant_a"))
            .is_err(),
        "tenant_a MUST NOT DESCRIBE admin-owned materialized view!"
    );
    let sv_ta = db.query_as_role("SHOW VIEWS", Some("tenant_a")).unwrap();
    assert!(
        sv_ta.rows.is_empty(),
        "tenant_a SHOW VIEWS MUST NOT expose admin-owned view SQL!"
    );
    // Give tenant_a write access, verify it CANNOT shadow or index admin's MV, create its own view,
    // let admin refresh it -> MUST stay tenant-scoped (cnt=1)!
    db.grant_role_table("tenant_a", "*", true).unwrap();
    assert!(
        db.query_as_role("CREATE TABLE mv_admin_only (cnt INT)", Some("tenant_a"))
            .is_err(),
        "tenant_a MUST NOT shadow admin materialized view via CREATE TABLE!"
    );
    assert!(
        db.query_as_role(
            "CREATE INDEX idx_sneaky ON mv_admin_only (cnt)",
            Some("tenant_a"),
        )
        .is_err(),
        "tenant_a MUST NOT CREATE INDEX on admin materialized view!"
    );
    db.query_as_role(
        "CREATE MATERIALIZED VIEW mv_ta_own AS SELECT COUNT(*) AS cnt FROM spans",
        Some("tenant_a"),
    )
    .unwrap();
    db.query("REFRESH MATERIALIZED VIEW mv_ta_own").unwrap();
    let r_mv_ta = db
        .query_as_role("SELECT cnt FROM mv_ta_own", Some("tenant_a"))
        .unwrap();
    assert_eq!(
        r_mv_ta.rows[0][0].as_i64(),
        Some(1),
        "admin refreshing tenant_a's MV MUST execute with tenant_a's DEFINER RLS (cnt=1, NOT 2)!"
    );
    assert!(
        db.query_as_role("DROP MATERIALIZED VIEW mv_admin_only", Some("tenant_a"))
            .is_err(),
        "tenant_a MUST NOT drop admin-owned MV!"
    );

    // Invalid shard endpoint URL rejected at parse_shard_spec time!
    assert!(
        trajectdb::cluster::coordinator::parse_shard_spec("0=not-a-url").is_err(),
        "parse_shard_spec MUST reject malformed shard URLs!"
    );

    // Coordinator SQL write-gate on lost Raft quorum (polling mode): ALL SQL/ClickHouse/Parquet/MCP
    // mutations MUST fail closed with HTTP 503 when Raft endpoints are unreachable!
    {
        use trajectdb::cluster::coordinator::{
            parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
        };
        let dead_raft_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let shard_db = TrajectDb::open(DbConfig::new(base.join("quorum_shard"))).unwrap();
        let shard_srv =
            trajectdb::server::http::spawn_server(shard_db, "127.0.0.1:0", 4).unwrap();
        let ring = parse_shard_spec(&format!("0=http://{}", shard_srv.addr)).unwrap();
        let mut ccfg = CoordinatorConfig::new("127.0.0.1:0");
        ccfg.raft_http_endpoints = vec![format!("http://127.0.0.1:{dead_raft_port}")];
        ccfg.shard_connect_timeout_ms = 200;
        let coord = spawn_coordinator_with_config(ring, ccfg).unwrap();
        let caddr = coord.addr.to_string();
        let (st_ready, _, _) = raw_http_call(&caddr, "GET", "/readyz", &[], &[]);
        assert_eq!(st_ready, 503, "coordinator with unreachable Raft MUST return 503 on /readyz");
        let (st_q_write, _, _) = raw_http_call(
            &caddr,
            "POST",
            "/api/v1/query",
            br#"{"query":"CREATE TABLE illegal_q (id INT)"}"#,
            &[("Content-Type", "application/json")],
        );
        assert_eq!(st_q_write, 503, "POST /api/v1/query DDL MUST return 503 on lost quorum!");
        let (st_ch_post, _, _) = raw_http_call(
            &caddr,
            "POST",
            "/",
            b"CREATE TABLE illegal_ch (id INT)",
            &[],
        );
        assert_eq!(st_ch_post, 503, "POST / ClickHouse DDL MUST return 503 on lost quorum!");
        let (st_ch_get, _, _) = raw_http_call(
            &caddr,
            "GET",
            "/?query=CREATE%20TABLE%20illegal_get%20(id%20INT)",
            &[],
            &[],
        );
        assert_eq!(st_ch_get, 503, "GET /?query=... DDL MUST return 503 on lost quorum!");
        let (st_pq_write, _, _) = raw_http_call(
            &caddr,
            "POST",
            "/api/v1/export/parquet",
            br#"{"query":"CREATE TABLE illegal_pq (id INT)"}"#,
            &[("Content-Type", "application/json")],
        );
        assert_eq!(st_pq_write, 503, "POST /api/v1/export/parquet DDL MUST return 503 on lost quorum!");
        let (st_mcp_write, _, _) = raw_http_call(
            &caddr,
            "POST",
            "/mcp",
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"CREATE TABLE illegal_mcp (id INT)"}}}"#,
            &[("Content-Type", "application/json")],
        );
        assert_eq!(st_mcp_write, 503, "POST /mcp mutating SQL MUST return 503 on lost quorum!");
        // Read-only SELECT MUST still succeed (200) on degraded reads!
        let (st_read, _, _) = raw_http_call(
            &caddr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT COUNT(*) FROM spans"}"#,
            &[("Content-Type", "application/json")],
        );
        assert_eq!(st_read, 200, "read-only SELECT should remain available when quorum is lost");
        coord.stop();
        shard_srv.stop();
    }

    db.query("DROP POLICY p_ta").unwrap();
    let r2 = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("tenant_a"))
        .unwrap();
    assert_eq!(
        r2.rows[0][0].as_i64(),
        Some(2),
        "dropping RLS policy must invalidate cached role query result immediately!"
    );

    // 4. P1: Raft mTLS cryptographic peer certificate-to-NodeId SAN binding!
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "TrajectDB Raft Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let sign_leaf = |san: &str| -> (Vec<u8>, Vec<u8>) {
        let mut p = CertificateParams::new(vec![san.to_string(), "localhost".to_string()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, san);
        let k = KeyPair::generate().unwrap();
        let c = p.signed_by(&k, &ca_cert, &ca_key).unwrap();
        (c.pem().into_bytes(), k.serialize_pem().into_bytes())
    };
    let (n1_cert, n1_key) = sign_leaf("raft-node-1.local");
    let (n2_cert, n2_key) = sign_leaf("raft-node-2.local");
    let (attacker_cert, attacker_key) = sign_leaf("external-sdk-client.local");

    let n1_srv = TlsServerConfig::from_pem_bytes(&n1_cert, &n1_key, Some(&ca_pem)).unwrap();
    let n2_srv = TlsServerConfig::from_pem_bytes(&n2_cert, &n2_key, Some(&ca_pem)).unwrap();
    let n1_cli = TlsClientConfig::from_pem_bytes(&ca_pem, Some((&n1_cert, &n1_key))).unwrap();
    let n2_cli = TlsClientConfig::from_pem_bytes(&ca_pem, Some((&n2_cert, &n2_key))).unwrap();
    let attacker_cli =
        TlsClientConfig::from_pem_bytes(&ca_pem, Some((&attacker_cert, &attacker_key))).unwrap();

    let free_port = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let p1 = free_port();
    let p2 = free_port();
    // Use DNS hostname `localhost:<port>` to prove real DNS resolution in Raft dial_peer!
    let mut peers1 = HashMap::new();
    peers1.insert(2u64, format!("localhost:{p2}"));
    let mut peers2 = HashMap::new();
    peers2.insert(1u64, format!("localhost:{p1}"));
    let mut idents = HashMap::new();
    idents.insert(1u64, "raft-node-1.local".to_string());
    idents.insert(2u64, "raft-node-2.local".to_string());

    let mut cfg1 = RaftNetConfig::new(1, format!("127.0.0.1:{p1}"), peers1);
    cfg1.tls_server = Some(n1_srv);
    cfg1.tls_client = Some(n1_cli);
    cfg1.verify_peer_identity = true;
    cfg1.peer_cert_identities = idents.clone();

    let mut cfg2 = RaftNetConfig::new(2, format!("127.0.0.1:{p2}"), peers2);
    cfg2.tls_server = Some(n2_srv);
    cfg2.tls_client = Some(n2_cli);
    cfg2.verify_peer_identity = true;
    cfg2.peer_cert_identities = idents;

    let rnode1 = NetworkedRaftNode::spawn(cfg1).unwrap();
    let rnode2 = NetworkedRaftNode::spawn(cfg2).unwrap();

    // Wait for legitimate mTLS peers with matching SANs to elect a leader!
    let mut elected = false;
    for _ in 0..80 {
        if rnode1.status().unwrap().leader_id.is_some()
            && rnode2.status().unwrap().leader_id.is_some()
        {
            elected = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(elected, "genuine Raft peers with matching SANs must elect a leader!");
    let term_before = rnode1.status().unwrap().current_term;

    let build_trft_frame = |msg_type: u8, payload: &[u8]| -> Vec<u8> {
        let mut hb = Vec::with_capacity(5 + payload.len());
        hb.push(msg_type);
        hb.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        hb.extend_from_slice(payload);
        let crc = trajectdb::crypto::crc32c::crc32c(&hb);
        let mut out = Vec::with_capacity(4 + hb.len() + 4);
        out.extend_from_slice(b"TRFT");
        out.extend_from_slice(&hb);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    };

    // Now attacker holding a VALID CA-signed cert (`external-sdk-client.local`) tries to forge a
    // RequestVote RPC claiming candidate_id=2 with term=999999!
    let tcp = TcpStream::connect(format!("127.0.0.1:{p1}")).unwrap();
    let _ = tcp.set_read_timeout(Some(Duration::from_millis(500)));
    let mut tls_stream = attacker_cli.connect("localhost", tcp).unwrap();
    let mut rv_payload = Vec::with_capacity(32);
    rv_payload.extend_from_slice(&999_999u64.to_le_bytes());
    rv_payload.extend_from_slice(&2u64.to_le_bytes());
    rv_payload.extend_from_slice(&0u64.to_le_bytes());
    rv_payload.extend_from_slice(&0u64.to_le_bytes());
    let rv_frame = build_trft_frame(1, &rv_payload);
    let _ = tls_stream.write_all(&rv_frame);
    let _ = tls_stream.flush();
    let mut resp_buf = [0u8; 64];
    let nread = tls_stream.read(&mut resp_buf).unwrap_or(0);
    assert_eq!(
        nread, 0,
        "forged RequestVote from mismatched cert SAN MUST be dropped with zero response!"
    );
    let term_after = rnode1.status().unwrap().current_term;
    assert!(
        term_after < 999_999 && term_after <= term_before + 2,
        "forged RequestVote MUST NOT bump Raft node term! before={term_before} after={term_after}"
    );

    // Attacker ALSO tries forged MSG_CLIENT_PROPOSE_REQ (type=7) injecting a rogue plaintext shard
    // into the leader AND MSG_STATUS_REQ (type=9) — BOTH MUST be dropped!
    let leader_port = if rnode1.status().unwrap().leader_id == Some(1) {
        p1
    } else {
        p2
    };
    let evil_cmd = trajectdb::cluster::raft_net::ClusterCatalogCommand::RegisterShard {
        shard_id: 77,
        endpoints: vec!["http://attacker.example:80".into()],
    }
    .to_bytes();
    let tcp_p = TcpStream::connect(format!("127.0.0.1:{leader_port}")).unwrap();
    let _ = tcp_p.set_read_timeout(Some(Duration::from_millis(500)));
    let mut tls_p = attacker_cli.connect("localhost", tcp_p).unwrap();
    let pframe = build_trft_frame(7, &evil_cmd);
    let _ = tls_p.write_all(&pframe);
    let _ = tls_p.flush();
    let mut pbuf = [0u8; 64];
    assert_eq!(
        tls_p.read(&mut pbuf).unwrap_or(0),
        0,
        "forged CLIENT_PROPOSE from non-peer cert MUST be dropped!"
    );
    let tcp_s = TcpStream::connect(format!("127.0.0.1:{leader_port}")).unwrap();
    let _ = tcp_s.set_read_timeout(Some(Duration::from_millis(500)));
    let mut tls_s = attacker_cli.connect("localhost", tcp_s).unwrap();
    let sframe = build_trft_frame(9, &[]);
    let _ = tls_s.write_all(&sframe);
    let _ = tls_s.flush();
    assert_eq!(
        tls_s.read(&mut pbuf).unwrap_or(0),
        0,
        "forged STATUS_REQ from non-peer cert MUST be dropped!"
    );
    assert!(
        !rnode1.catalog().unwrap().shards.contains_key(&77)
            && !rnode2.catalog().unwrap().shards.contains_key(&77),
        "forged shard 77 MUST NOT be committed to Raft catalog!"
    );

    rnode1.stop();
    rnode2.stop();
    let _ = fs::remove_dir_all(&base);
}

// ── 2026-07-28 MCP Streamable HTTP header validation on coordinator `/mcp` ──────────────────

#[test]
fn test_v3_mcp_protocol_2026_07_28_coordinator_discover_and_headers() {
    let ring = ConsistentHashRing::new(64);
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.clone();

    // Legacy behavior stays intact: initialize answers 2024-11-05 without protocol headers.
    let (st_legacy, _, body_legacy) = raw_http_call(
        &addr,
        "POST",
        "/mcp",
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        &[("Content-Type", "application/json")],
    );
    assert_eq!(st_legacy, 200);
    let legacy = json::parse(&String::from_utf8_lossy(&body_legacy)).unwrap();
    let legacy_result = legacy.get("result").expect("legacy initialize result");
    assert_eq!(
        legacy_result.get("protocolVersion").and_then(|v| v.as_str()),
        Some("2024-11-05")
    );
    assert!(legacy_result.get("resultType").is_none());

    // Modern server/discover.
    let discover_body = r#"{"jsonrpc":"2.0","id":2,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let discover_headers = [
        ("Content-Type", "application/json"),
        ("MCP-Protocol-Version", "2026-07-28"),
        ("Mcp-Method", "server/discover"),
    ];
    let (st_disc, _, b_disc) = raw_http_call(
        &addr,
        "POST",
        "/mcp",
        discover_body.as_bytes(),
        &discover_headers,
    );
    assert_eq!(
        st_disc,
        200,
        "coordinator server/discover failed: {}",
        String::from_utf8_lossy(&b_disc)
    );
    let disc = json::parse(&String::from_utf8_lossy(&b_disc)).unwrap();
    let disc_result = disc.get("result").expect("discover result");
    assert_eq!(
        disc_result.get("resultType").and_then(|v| v.as_str()),
        Some("complete")
    );
    assert!(
        disc_result
            .get("supportedVersions")
            .and_then(|v| v.as_array())
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("2026-07-28"))),
        "supportedVersions must advertise 2026-07-28: {disc_result:?}"
    );
    let server_info = disc_result
        .get("_meta")
        .and_then(|m| m.get("io.modelcontextprotocol/serverInfo"))
        .expect("discover result _meta.serverInfo");
    assert_eq!(
        server_info.get("name").and_then(|v| v.as_str()),
        Some("trajectdb")
    );
    assert_eq!(
        disc_result.get("cacheScope").and_then(|v| v.as_str()),
        Some("public")
    );
    assert!(disc_result.get("ttlMs").and_then(|v| v.as_i64()).is_some());

    // Modern tools/list advertises cache hints and deterministic manifest order.
    let list_body = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let list_headers = [
        ("Content-Type", "application/json"),
        ("MCP-Protocol-Version", "2026-07-28"),
        ("Mcp-Method", "tools/list"),
    ];
    let (st_list, _, b_list) =
        raw_http_call(&addr, "POST", "/mcp", list_body.as_bytes(), &list_headers);
    assert_eq!(st_list, 200);
    let list = json::parse(&String::from_utf8_lossy(&b_list)).unwrap();
    let list_result = list.get("result").expect("tools/list result");
    assert_eq!(
        list_result.get("resultType").and_then(|v| v.as_str()),
        Some("complete")
    );
    assert_eq!(
        list_result.get("cacheScope").and_then(|v| v.as_str()),
        Some("public")
    );
    assert!(list_result.get("ttlMs").and_then(|v| v.as_i64()).is_some());
    let first_tool = list_result
        .get("tools")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|t| t.get("name"))
        .and_then(|n| n.as_str());
    assert_eq!(first_tool, Some("trajectdb_query_sql"));

    // Missing Mcp-Method header -> HTTP 400 HeaderMismatch (-32020).
    let (st_missing, _, b_missing) = raw_http_call(
        &addr,
        "POST",
        "/mcp",
        list_body.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "2026-07-28"),
        ],
    );
    assert_eq!(st_missing, 400);
    let missing = json::parse(&String::from_utf8_lossy(&b_missing)).unwrap();
    assert_eq!(
        missing
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32020),
        "{missing:?}"
    );

    // Mismatched Mcp-Method header vs body -> HTTP 400 HeaderMismatch (-32020).
    let (st_mismatch, _, b_mismatch) = raw_http_call(
        &addr,
        "POST",
        "/mcp",
        list_body.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
        ],
    );
    assert_eq!(st_mismatch, 400);
    let mismatch = json::parse(&String::from_utf8_lossy(&b_mismatch)).unwrap();
    assert_eq!(
        mismatch
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32020),
        "{mismatch:?}"
    );

    // Missing Mcp-Name on tools/call -> HTTP 400 HeaderMismatch (-32020).
    let call_unknown = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"no_such_tool","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let (st_no_name, _, b_no_name) = raw_http_call(
        &addr,
        "POST",
        "/mcp",
        call_unknown.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
        ],
    );
    assert_eq!(st_no_name, 400);
    let no_name = json::parse(&String::from_utf8_lossy(&b_no_name)).unwrap();
    assert_eq!(
        no_name
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32020),
        "{no_name:?}"
    );

    // Unknown tool with matching headers (including base64 sentinel Mcp-Name) -> 404 -32601.
    let encoded_name = format!(
        "=?base64?{}?=",
        trajectdb::codec::base64::base64_encode(b"no_such_tool")
    );
    let (st_unknown_tool, _, b_unknown_tool) = raw_http_call(
        &addr,
        "POST",
        "/mcp",
        call_unknown.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", &encoded_name),
        ],
    );
    assert_eq!(st_unknown_tool, 404);
    let unknown_tool = json::parse(&String::from_utf8_lossy(&b_unknown_tool)).unwrap();
    assert_eq!(
        unknown_tool
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32601),
        "{unknown_tool:?}"
    );

    // Unsupported protocol version -> HTTP 400 UnsupportedProtocolVersion (-32022).
    let bad_version_body = r#"{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let (st_bad_ver, _, b_bad_ver) = raw_http_call(
        &addr,
        "POST",
        "/mcp",
        bad_version_body.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "1900-01-01"),
            ("Mcp-Method", "tools/list"),
        ],
    );
    assert_eq!(st_bad_ver, 400);
    let bad_ver = json::parse(&String::from_utf8_lossy(&b_bad_ver)).unwrap();
    let err = bad_ver.get("error").expect("unsupported version error");
    assert_eq!(err.get("code").and_then(|c| c.as_i64()), Some(-32022));
    let data = err.get("data").expect("error.data");
    assert_eq!(
        data.get("requested").and_then(|v| v.as_str()),
        Some("1900-01-01")
    );
    assert!(
        data.get("supported")
            .and_then(|v| v.as_array())
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("2026-07-28")))
    );

    // Unknown modern method (including removed legacy handshake methods) -> HTTP 404 -32601.
    let ping_modern = r#"{"jsonrpc":"2.0","id":6,"method":"ping","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let (st_ping_modern, _, b_ping_modern) = raw_http_call(
        &addr,
        "POST",
        "/mcp",
        ping_modern.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "ping"),
        ],
    );
    assert_eq!(st_ping_modern, 404);
    let ping_modern_json = json::parse(&String::from_utf8_lossy(&b_ping_modern)).unwrap();
    assert_eq!(
        ping_modern_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32601),
        "{ping_modern_json:?}"
    );

    // Legacy ping/tools/list keep HTTP 200 and their old shapes.
    let (st_ping, _, b_ping) = raw_http_call(
        &addr,
        "POST",
        "/mcp",
        br#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{}}"#,
        &[("Content-Type", "application/json")],
    );
    assert_eq!(st_ping, 200);
    assert!(String::from_utf8_lossy(&b_ping).contains(r#""result":{}"#));

    coord.stop();
}
