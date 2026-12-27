//! Integration tests for geo-residency write enforcement across multimodal/memory/RL routes,
//! policy-drop lifecycle behavior, inbound WAN residency refusal with retry delivery after
//! policy widening, and active-active WAN LWW convergence under skewed versions and concurrent
//! live/tombstone writes.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::cluster::geo_replication::{
    encode_wan_frame, GeoResidencyRegistry, LwwStamp, RegionId, RegionVectorClock, WanAuthConfig,
    WanCompression, WanFrameMeta, WanFrameType, WanRecordOp, WanReplicationMesh, WanStreamConfig,
    WanWalRecord,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::OidcConfig;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDataDir(PathBuf);

impl TempDataDir {
    fn new(prefix: &str) -> Self {
        let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tdb_geo_wan_{prefix}_{}_{}_{}",
            std::process::id(),
            now_unix_nanos(),
            n
        ));
        std::fs::create_dir_all(&path).expect("create temp test directory");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDataDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn http_post(db: &TrajectDb, token: Option<&str>, path: &str, body: &str) -> (u16, String) {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    if let Some(tok) = token {
        headers.insert("authorization".into(), format!("Bearer {tok}"));
    }
    let resp = handle_request(
        db,
        &HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            headers,
            body: body.as_bytes().to_vec(),
        },
    );
    (resp.status, String::from_utf8_lossy(&resp.body).into_owned())
}

fn http_sql(db: &TrajectDb, token: Option<&str>, sql: &str) -> (u16, String) {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.into()));
    http_post(
        db,
        token,
        "/api/v1/query",
        &JsonValue::Object(m).to_canonical_string(),
    )
}

fn make_lww_span(
    tenant: &str,
    trace_id: TraceId,
    span_id: SpanId,
    name: &str,
    version: u64,
    is_deleted: bool,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(tenant.into()));
    attrs.insert(
        "_version".into(),
        JsonValue::Int(version.min(i64::MAX as u64) as i64),
    );
    if is_deleted {
        attrs.insert("is_deleted".into(), JsonValue::Bool(true));
    }
    let now = now_unix_nanos();
    Span {
        trace_id,
        span_id,
        name: name.into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: now,
        end_ns: now + 1_000,
        attributes: attrs,
        ..Span::default()
    }
}

fn span_names_by_key(db: &TrajectDb) -> BTreeMap<(String, String), String> {
    let qr = db
        .query("SELECT trace_id, span_id, name FROM spans")
        .expect("query spans");
    let mut out = BTreeMap::new();
    for row in qr.rows {
        let tid = row[0].as_str().unwrap_or_default().to_string();
        let sid = row[1].as_str().unwrap_or_default().to_string();
        let name = row[2].as_str().unwrap_or_default().to_string();
        out.insert((tid, sid), name);
    }
    out
}

fn hmac_auth(hmac_key: [u8; 32]) -> WanAuthConfig {
    let mut cfg = WanAuthConfig::default();
    cfg.hmac_secret = Some(hmac_key);
    cfg.require_hmac = true;
    cfg
}

fn start_attached_wan_node(
    dir: &std::path::Path,
    region_name: &str,
    hmac_key: [u8; 32],
) -> (Arc<TrajectDb>, Arc<WanReplicationMesh>) {
    let cfg = DbConfig::new(dir).with_region_id(region_name);
    let db = Arc::new(TrajectDb::open(cfg).expect("open regional db"));
    let region = RegionId::new(region_name).unwrap();
    let ckpt_path = dir.join("cluster").join("wan_checkpoint.twnc");
    let outbound_dir = dir.join("cluster").join("wan_outbound");
    let scfg = WanStreamConfig::new(region)
        .with_compression(WanCompression::Zstd)
        .with_checkpoint(ckpt_path, None)
        .with_outbound_log_dir(outbound_dir)
        .with_hmac_secret(hmac_key, true);
    let srv_auth = hmac_auth(hmac_key);
    let mesh = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db),
            Arc::new(GeoResidencyRegistry::new()),
            scfg,
            srv_auth,
        )
        .expect("start WAN mesh"),
    );
    db.attach_wan_mesh(Arc::clone(&mesh))
        .expect("attach WAN mesh");
    (db, mesh)
}

fn count_geo_write_deny_audits(db: &TrajectDb) -> usize {
    db.audit_logger()
        .query_logs(1_000, Some("geo.residency.write"))
        .unwrap_or_default()
        .into_iter()
        .filter(|ev| ev.outcome == "deny")
        .count()
}

fn table_row_count(db: &TrajectDb, table: &str) -> i64 {
    let qr = db
        .query(&format!("SELECT COUNT(*) FROM {table}"))
        .unwrap_or_else(|e| panic!("query count on {table} failed: {e}"));
    qr.rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_i64())
        .unwrap_or(-1)
}

// =================================================================================================
// 1. Geo-residency write enforcement across computer-use, voice, media tracks/chunks, memory, RL,
//    and robotics routes (both admin body tenant and RLS role-stamped project_id, + restart).
// =================================================================================================

#[test]
fn test_geo_residency_multimodal_memory_rl_and_robotics_write_routes() {
    let dir = TempDataDir::new("routes_gate");
    let admin_key = "geo_routes_admin_key_1";
    let eu_role_key = "geo_routes_eu_role_key_1";

    let open_db = || {
        let mut cfg = DbConfig::new(dir.path()).with_region_id("us-east-1");
        cfg.api_keys = vec![admin_key.into()];
        TrajectDb::open(cfg).expect("open regional db")
    };

    let db = open_db();
    let setup_stmts = [
        "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT",
        "SET GEO RESIDENCY POLICY 'us_co' REGION 'us-east-1' ALLOWED 'eu-west-1' MODE STRICT",
        &format!("CREATE ROLE eurole WRITE API_KEY '{eu_role_key}'"),
        "GRANT WRITE ON * TO eurole",
        "CREATE POLICY eu_spans ON spans FOR eurole USING (project_id = 'eu_bank')",
        "CREATE POLICY eu_computer_actions ON computer_actions FOR eurole USING (project_id = 'eu_bank')",
        "CREATE POLICY eu_voice_sessions ON voice_sessions FOR eurole USING (project_id = 'eu_bank')",
        "CREATE POLICY eu_voice_turns ON voice_turns FOR eurole USING (project_id = 'eu_bank')",
        "CREATE POLICY eu_media_tracks ON media_tracks FOR eurole USING (project_id = 'eu_bank')",
        "CREATE POLICY eu_memories ON memories FOR eurole USING (project_id = 'eu_bank')",
        "CREATE POLICY eu_rl_signals ON rl_signals FOR eurole USING (project_id = 'eu_bank')",
        "CREATE POLICY eu_sensor_frames ON sensor_frames FOR eurole USING (project_id = 'eu_bank')",
        "CREATE POLICY eu_plan_graphs ON plan_graphs FOR eurole USING (project_id = 'eu_bank')",
    ];
    for sql in setup_stmts {
        let (st, body) = http_sql(&db, Some(admin_key), sql);
        assert_eq!(st, 200, "setup SQL '{sql}' failed: {body}");
    }

    let eu_trace = TraceId::new_random().to_hex();
    let eu_span = SpanId::new_random().to_hex();
    let us_trace = TraceId::new_random().to_hex();
    let us_span = SpanId::new_random().to_hex();

    // Seed an authorized us_co span so trace-scoped routes can reference it cleanly.
    let (st, body) = http_post(
        &db,
        Some(admin_key),
        "/api/v1/spans/batch",
        &format!(
            r#"{{"spans":[{{"trace_id":"{us_trace}","span_id":"{us_span}","name":"us-seed","attributes":{{"tenant_id":"us_co"}}}}]}}"#
        ),
    );
    assert_eq!(st, 201, "us_co seed span must succeed: {body}");

    // Helper: assert 403 geo_residency_violation AND a new geo.residency.write deny audit entry.
    let assert_denied = |label: &str, token: &str, path: &str, payload: &str| {
        let before = count_geo_write_deny_audits(&db);
        let (status, resp) = http_post(&db, Some(token), path, payload);
        assert_eq!(
            status, 403,
            "{label} must be refused with 403 (got {status}: {resp})"
        );
        assert!(
            resp.contains("geo_residency_violation"),
            "{label} must report geo_residency_violation (got {resp})"
        );
        let after = count_geo_write_deny_audits(&db);
        assert!(
            after > before,
            "{label} must record a geo.residency.write deny audit entry (before={before}, after={after})"
        );
    };

    // 1. Admin writes carrying forbidden tenant `eu_bank` in body -> ALL refused with 403.
    assert_denied(
        "admin spans/batch eu_bank",
        admin_key,
        "/api/v1/spans/batch",
        &format!(
            r#"{{"spans":[{{"trace_id":"{eu_trace}","span_id":"{eu_span}","name":"x","attributes":{{"tenant_id":"eu_bank"}}}}]}}"#
        ),
    );
    assert_denied(
        "admin computer-use eu_bank",
        admin_key,
        "/api/v1/computer-use",
        &format!(
            r#"{{"trace_id":"{eu_trace}","action_type":"TYPE","text_input":"cua-eu","attributes":{{"tenant_id":"eu_bank"}}}}"#
        ),
    );
    assert_denied(
        "admin voice/sessions eu_bank",
        admin_key,
        "/api/v1/voice/sessions",
        &format!(
            r#"{{"trace_id":"{eu_trace}","session_id":"vs-eu","attributes":{{"tenant_id":"eu_bank"}}}}"#
        ),
    );
    assert_denied(
        "admin voice/turns single eu_bank",
        admin_key,
        "/api/v1/voice/turns",
        &format!(
            r#"{{"trace_id":"{eu_trace}","turn_id":"vt-eu","spoken_text":"hello","attributes":{{"tenant_id":"eu_bank"}}}}"#
        ),
    );
    assert_denied(
        "admin voice/turns mixed batch atomic",
        admin_key,
        "/api/v1/voice/turns",
        &format!(
            r#"[{{"trace_id":"{us_trace}","turn_id":"vt-mix-ok","spoken_text":"ok","attributes":{{"tenant_id":"us_co"}}}},{{"trace_id":"{eu_trace}","turn_id":"vt-mix-bad","spoken_text":"no","attributes":{{"tenant_id":"eu_bank"}}}}]"#
        ),
    );
    assert_eq!(
        table_row_count(&db, "voice_turns"),
        0,
        "mixed voice_turns batch must not partially persist us_co row when eu_bank is denied"
    );
    assert_denied(
        "admin media/tracks eu_bank",
        admin_key,
        "/api/v1/media/tracks",
        &format!(
            r#"{{"trace_id":"{eu_trace}","track_id":"mt-eu","modality":"AUDIO","attributes":{{"tenant_id":"eu_bank"}}}}"#
        ),
    );
    assert_denied(
        "admin memories eu_bank",
        admin_key,
        "/api/v1/memories",
        r#"{"content":"mem-eu","user_id":"u1","attributes":{"tenant_id":"eu_bank"}}"#,
    );
    assert_denied(
        "admin rl/signals eu_bank",
        admin_key,
        "/api/v1/rl/signals",
        &format!(
            r#"{{"trace_id":"{eu_trace}","tenant_id":"eu_bank","signal_id":"rl-eu-admin","outcome_reward":1.0}}"#
        ),
    );
    assert_denied(
        "admin robotics/frames eu_bank",
        admin_key,
        "/api/v1/robotics/frames",
        &format!(
            r#"{{"trace_id":"{eu_trace}","frame_id":"rf-eu","attributes":{{"tenant_id":"eu_bank"}}}}"#
        ),
    );

    // 2. Role-scoped `eurole` writes with NO tenant in body (RLS stamps project_id = 'eu_bank')
    //    -> ALL refused with 403.
    assert_denied(
        "eurole spans/batch",
        eu_role_key,
        "/api/v1/spans/batch",
        &format!(r#"{{"spans":[{{"trace_id":"{eu_trace}","span_id":"{eu_span}","name":"x"}}]}}"#),
    );
    assert_denied(
        "eurole computer-use",
        eu_role_key,
        "/api/v1/computer-use",
        &format!(r#"{{"trace_id":"{eu_trace}","action_type":"TYPE","text_input":"cua-role"}}"#),
    );
    assert_denied(
        "eurole voice/sessions",
        eu_role_key,
        "/api/v1/voice/sessions",
        &format!(r#"{{"trace_id":"{eu_trace}","session_id":"vs-role"}}"#),
    );
    assert_denied(
        "eurole voice/turns",
        eu_role_key,
        "/api/v1/voice/turns",
        &format!(r#"{{"trace_id":"{eu_trace}","turn_id":"vt-role","spoken_text":"hi"}}"#),
    );
    assert_denied(
        "eurole media/tracks",
        eu_role_key,
        "/api/v1/media/tracks",
        &format!(r#"{{"trace_id":"{eu_trace}","track_id":"mt-role","modality":"AUDIO"}}"#),
    );
    assert_denied(
        "eurole memories",
        eu_role_key,
        "/api/v1/memories",
        r#"{"content":"mem-role","user_id":"u1"}"#,
    );
    assert_denied(
        "eurole rl/signals",
        eu_role_key,
        "/api/v1/rl/signals",
        &format!(r#"{{"trace_id":"{eu_trace}","signal_id":"rl-eu-role","outcome_reward":1.0}}"#),
    );
    assert_denied(
        "eurole robotics/frames",
        eu_role_key,
        "/api/v1/robotics/frames",
        &format!(r#"{{"trace_id":"{eu_trace}","frame_id":"rf-role"}}"#),
    );
    assert_denied(
        "eurole robotics/plans",
        eu_role_key,
        "/api/v1/robotics/plans",
        &format!(r#"{{"trace_id":"{eu_trace}","plan_id":"pl-role","goal":"test"}}"#),
    );

    // 3. Chunk append on an existing track whose tenant policy is subsequently narrowed to
    //    exclude us-east-1 -> refused with 403 and deny audit record.
    let (st, body) = http_sql(
        &db,
        Some(admin_key),
        "SET GEO RESIDENCY POLICY 'narrow_co' REGION 'us-east-1' ALLOWED 'eu-west-1' MODE STRICT",
    );
    assert_eq!(st, 200, "create narrow_co policy: {body}");
    let (st, body) = http_post(
        &db,
        Some(admin_key),
        "/api/v1/media/tracks",
        &format!(
            r#"{{"trace_id":"{us_trace}","track_id":"mt-narrow","modality":"AUDIO","codec":"pcm16","attributes":{{"tenant_id":"narrow_co"}}}}"#
        ),
    );
    assert_eq!(st, 201, "create narrow_co track while allowed: {body}");
    let (st, body) = http_sql(
        &db,
        Some(admin_key),
        "SET GEO RESIDENCY POLICY 'narrow_co' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT",
    );
    assert_eq!(st, 200, "narrow narrow_co policy away from us-east-1: {body}");
    assert_denied(
        "admin media/tracks/mt-narrow/chunks after policy narrowed",
        admin_key,
        "/api/v1/media/tracks/mt-narrow/chunks",
        r#"{"start_ms":0,"end_ms":20,"data_b64":"AQIDBA=="}"#,
    );

    // 4. Authorized `us_co` writes on EVERY route still return 201.
    let us_routes = [
        (
            "/api/v1/computer-use",
            format!(
                r#"{{"trace_id":"{us_trace}","action_type":"TYPE","text_input":"cua-us","attributes":{{"tenant_id":"us_co"}}}}"#
            ),
        ),
        (
            "/api/v1/voice/sessions",
            format!(
                r#"{{"trace_id":"{us_trace}","session_id":"vs-us","attributes":{{"tenant_id":"us_co"}}}}"#
            ),
        ),
        (
            "/api/v1/voice/turns",
            format!(
                r#"{{"trace_id":"{us_trace}","turn_id":"vt-us","spoken_text":"ok-us","attributes":{{"tenant_id":"us_co"}}}}"#
            ),
        ),
        (
            "/api/v1/media/tracks",
            format!(
                r#"{{"trace_id":"{us_trace}","track_id":"mt-us","modality":"AUDIO","codec":"pcm16","attributes":{{"tenant_id":"us_co"}}}}"#
            ),
        ),
        (
            "/api/v1/media/tracks/mt-us/chunks",
            r#"{"start_ms":0,"end_ms":20,"data_b64":"AQIDBA=="}"#.to_string(),
        ),
        (
            "/api/v1/memories",
            r#"{"content":"mem-us","user_id":"u1","attributes":{"tenant_id":"us_co"}}"#.to_string(),
        ),
        (
            "/api/v1/rl/signals",
            format!(
                r#"{{"trace_id":"{us_trace}","tenant_id":"us_co","signal_id":"rl-us","outcome_reward":0.9}}"#
            ),
        ),
        (
            "/api/v1/robotics/frames",
            format!(
                r#"{{"trace_id":"{us_trace}","frame_id":"rf-us","attributes":{{"tenant_id":"us_co"}}}}"#
            ),
        ),
        (
            "/api/v1/robotics/plans",
            format!(
                r#"{{"trace_id":"{}","plan_id":"pl-uncached","goal":"navigate"}}"#,
                TraceId::new_random().to_hex()
            ),
        ),
    ];
    for (path, payload) in &us_routes {
        let (st, resp) = http_post(&db, Some(admin_key), path, payload);
        assert_eq!(st, 201, "us_co write to {path} must succeed: {resp}");
    }
    // Admin robotics plan carrying an explicit forbidden tenant must be refused with 403.
    assert_denied(
        "admin robotics/plans eu_bank",
        admin_key,
        "/api/v1/robotics/plans",
        &format!(
            r#"{{"trace_id":"{eu_trace}","tenant_id":"eu_bank","plan_id":"pl-eu","goal":"test"}}"#
        ),
    );

    // 5. Flush and restart -> zero eu_bank rows persisted anywhere; us_co rows survived;
    //    untagged valid robotics plans still succeed after restart when trace cache is empty.
    let (st, body) = http_post(&db, Some(admin_key), "/api/v1/admin/flush", "{}");
    assert_eq!(st, 200, "flush failed: {body}");
    drop(db);

    let db2 = open_db();
    let (st, resp) = http_post(
        &db2,
        Some(admin_key),
        "/api/v1/robotics/plans",
        &format!(
            r#"{{"trace_id":"{}","plan_id":"pl-post-restart","goal":"navigate"}}"#,
            TraceId::new_random().to_hex()
        ),
    );
    assert_eq!(
        st, 201,
        "valid robotics plan on cache miss after restart must succeed: {resp}"
    );
    assert_eq!(table_row_count(&db2, "computer_actions"), 1);
    assert_eq!(table_row_count(&db2, "voice_sessions"), 1);
    assert_eq!(table_row_count(&db2, "voice_turns"), 1);
    // mt-narrow (created while allowed) + mt-us = 2; zero mt-eu / mt-role.
    assert_eq!(table_row_count(&db2, "media_tracks"), 2);
    assert_eq!(table_row_count(&db2, "memories"), 1);
    assert_eq!(table_row_count(&db2, "rl_signals"), 1);
    assert_eq!(table_row_count(&db2, "sensor_frames"), 1);

    let mem_rows = db2.query("SELECT content FROM memories").unwrap();
    assert_eq!(mem_rows.rows.len(), 1);
    assert_eq!(mem_rows.rows[0][0].as_str(), Some("mem-us"));

    let cua_rows = db2
        .query("SELECT text_input FROM computer_actions")
        .unwrap();
    assert_eq!(cua_rows.rows.len(), 1);
    assert_eq!(cua_rows.rows[0][0].as_str(), Some("cua-us"));
}

// =================================================================================================
// 2. Dropping the last geo residency policy restores tenantless OTLP writes (before and after
//    restart) when default-deny for unregistered tenants is off, while keeping denial active when
//    any policy exists or when default-deny is enabled.
// =================================================================================================

#[test]
fn test_drop_last_geo_residency_policy_restores_tenantless_otlp_writes() {
    let dir1 = TempDataDir::new("drop_last_n1");
    let dir2 = TempDataDir::new("drop_last_n2");
    let admin_key = "geo_drop_admin_key";

    let open_n1 = || {
        let mut cfg = DbConfig::new(dir1.path()).with_region_id("us-east-1");
        cfg.api_keys = vec![admin_key.into()];
        TrajectDb::open(cfg).expect("open N1")
    };
    let open_n2 = || {
        let mut cfg = DbConfig::new(dir2.path()).with_region_id("us-east-1");
        cfg.api_keys = vec![admin_key.into()];
        TrajectDb::open(cfg).expect("open N2")
    };

    let send_tenantless_otlp = |db: &TrajectDb, span_hex: &str| {
        let body = format!(
            r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"checkout"}}}}]}},"scopeSpans":[{{"spans":[{{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"{span_hex}","name":"op","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}}]}}]}}]}}"#
        );
        http_post(db, Some(admin_key), "/v1/traces", &body)
    };

    let n1 = open_n1();
    let n2 = open_n2();

    // Control: both N1 (before any policy) and N2 (never had a policy) accept tenantless OTLP.
    let (st, body) = send_tenantless_otlp(&n2, "0000000000000001");
    assert_eq!(st, 200, "N2 without policy must accept OTLP: {body}");
    let (st, body) = send_tenantless_otlp(&n1, "0000000000000002");
    assert_eq!(st, 200, "N1 before any policy must accept OTLP: {body}");

    // Set a policy -> tenantless OTLP write must be refused with 403 empty tenant_id denied.
    let (st, body) = http_sql(
        &n1,
        Some(admin_key),
        "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT",
    );
    assert_eq!(st, 200, "SET policy failed: {body}");
    let (st, body) = send_tenantless_otlp(&n1, "0000000000000003");
    assert_eq!(st, 403, "N1 with active policy must deny tenantless OTLP: {body}");
    assert!(body.contains("empty tenant_id denied"), "unexpected body: {body}");

    // Drop the last policy -> SHOW returns empty and tenantless OTLP writes succeed again.
    let (st, body) = http_sql(
        &n1,
        Some(admin_key),
        "DROP GEO RESIDENCY POLICY IF EXISTS 'eu_bank'",
    );
    assert_eq!(st, 200, "DROP policy failed: {body}");
    assert!(n1.list_geo_residency_policies().unwrap().is_empty());
    let (st, body) = send_tenantless_otlp(&n1, "0000000000000004");
    assert_eq!(
        st, 200,
        "N1 after dropping last policy must accept tenantless OTLP: {body}"
    );

    // Restart N1 -> geo_residency.tgeo still exists on disk, yet tenantless OTLP still succeeds.
    drop(n1);
    assert!(
        dir1.path().join("cluster").join("geo_residency.tgeo").exists(),
        "catalog file remains on disk preserving violation audit history"
    );
    let n1_restarted = open_n1();
    assert!(n1_restarted.list_geo_residency_policies().unwrap().is_empty());
    let (st, body) = send_tenantless_otlp(&n1_restarted, "0000000000000005");
    assert_eq!(
        st, 200,
        "N1 after drop + restart must still accept tenantless OTLP: {body}"
    );

    // With default-deny for unregistered tenants enabled, tenantless writes remain refused even
    // with 0 policies, both before and after restart.
    n1_restarted
        .set_geo_default_deny_unregistered(true)
        .expect("enable default-deny");
    let (st, body) = send_tenantless_otlp(&n1_restarted, "0000000000000006");
    assert_eq!(
        st, 403,
        "default-deny enabled must deny tenantless OTLP with 0 policies: {body}"
    );
    drop(n1_restarted);

    let n1_restarted_dd = open_n1();
    let (st, body) = send_tenantless_otlp(&n1_restarted_dd, "0000000000000007");
    assert_eq!(
        st, 403,
        "persisted default-deny must still deny tenantless OTLP after restart: {body}"
    );
    drop(n1_restarted_dd);

    // Default-deny enabled BEFORE dropping the last policy (and via DbConfig flag) stays enforced.
    let dir3 = TempDataDir::new("drop_last_dd_before");
    {
        let mut cfg = DbConfig::new(dir3.path())
            .with_region_id("us-east-1")
            .with_geo_default_deny_unregistered(true);
        cfg.api_keys = vec![admin_key.into()];
        let n3 = TrajectDb::open(cfg).expect("open N3");
        assert_eq!(
            http_sql(
                &n3,
                Some(admin_key),
                "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT",
            )
            .0,
            200
        );
        assert_eq!(
            http_sql(
                &n3,
                Some(admin_key),
                "DROP GEO RESIDENCY POLICY IF EXISTS 'eu_bank'",
            )
            .0,
            200
        );
        let (st, body) = send_tenantless_otlp(&n3, "0000000000000008");
        assert_eq!(
            st, 403,
            "default-deny configured via DbConfig must deny tenantless OTLP after dropping last policy: {body}"
        );
    }
    {
        let mut cfg = DbConfig::new(dir3.path()).with_region_id("us-east-1");
        cfg.api_keys = vec![admin_key.into()];
        let n3_reopened = TrajectDb::open(cfg).expect("reopen N3");
        let (st, body) = send_tenantless_otlp(&n3_reopened, "0000000000000009");
        assert_eq!(
            st, 403,
            "persisted DbConfig default-deny must deny tenantless OTLP after restart: {body}"
        );
    }
}

// =================================================================================================
// 3. Receiver blocks unauthorized tenant records without stalling allowed tenants in mixed
//    batches, deduplicates retry violation/audit writes, and delivers all deferred spans once
//    the receiver's policy is widened.
// =================================================================================================

#[test]
fn test_wan_receiver_refuses_unauthorized_batch_and_delivers_after_widening() {
    let dir_ew = TempDataDir::new("widen_ew");
    let dir_us = TempDataDir::new("widen_us");
    let hmac_key = [0x67u8; 32];

    let (ew_db, ew_mesh) = start_attached_wan_node(dir_ew.path(), "eu-west-1", hmac_key);
    let (us_db, us_mesh) = start_attached_wan_node(dir_us.path(), "us-east-1", hmac_key);

    let ew = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();
    let cli_auth = hmac_auth(hmac_key);
    ew_mesh
        .add_peer(us.clone(), us_mesh.local_addr().unwrap().to_string(), cli_auth.clone())
        .unwrap();
    us_mesh
        .add_peer(ew.clone(), ew_mesh.local_addr().unwrap().to_string(), cli_auth)
        .unwrap();

    // Global tenant is already allowed on both regions; eu_bank initially excludes us-east-1.
    let global_policy =
        "SET GEO RESIDENCY POLICY 'global_saas' REGION 'eu-west-1' ALLOWED 'us-east-1' MODE ACTIVE_ACTIVE";
    let init_policy =
        "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE ACTIVE_ACTIVE";
    assert_eq!(http_sql(&ew_db, None, global_policy).0, 200);
    assert_eq!(http_sql(&us_db, None, global_policy).0, 200);
    assert_eq!(http_sql(&ew_db, None, init_policy).0, 200);
    assert_eq!(http_sql(&us_db, None, init_policy).0, 200);

    // Widen EW first (sender authorized to ship eu_bank to us-east-1; receiver still excludes it).
    let widened_policy =
        "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1,us-east-1' MODE ACTIVE_ACTIVE";
    assert_eq!(http_sql(&ew_db, None, widened_policy).0, 200);

    // Write a MIXED batch: 10 allowed `global_saas` spans + 20 `eu_bank` spans (Batch A) on EW.
    let mut mixed_batch = Vec::with_capacity(30);
    for i in 0..10 {
        mixed_batch.push(make_lww_span(
            "global_saas",
            TraceId::new_random(),
            SpanId::new_random(),
            &format!("global_a_{i}"),
            now_unix_nanos() + i as u64,
            false,
        ));
    }
    for i in 0..20 {
        mixed_batch.push(make_lww_span(
            "eu_bank",
            TraceId::new_random(),
            SpanId::new_random(),
            &format!("batch_a_{i}"),
            now_unix_nanos() + 100 + i as u64,
            false,
        ));
    }
    ew_db
        .ingest_spans_lww(mixed_batch)
        .expect("ingest mixed batch A on EW");

    // Sync while US still excludes eu_bank: global_saas delivers immediately, eu_bank is blocked
    // and deferred per-tenant on the sender!
    let rep1 = ew_mesh.sync_peer(&us).expect("mixed batch sync must succeed for allowed tenant");
    assert_eq!(rep1.records_applied_remote, 10);
    assert_eq!(rep1.violations_blocked_remote, 20);

    // Receiver stored 10 global_saas rows and 0 eu_bank rows, recorded violations in geo status,
    // and emitted a deny audit record for eu_bank.
    let us_names_1: Vec<String> = span_names_by_key(&us_db).into_values().collect();
    assert_eq!(
        us_names_1.iter().filter(|n| n.starts_with("global_")).count(),
        10
    );
    assert_eq!(
        us_names_1.iter().filter(|n| n.starts_with("batch_a_")).count(),
        0
    );
    let us_status = us_db.geo_replication_status().unwrap();
    let us_blocked = us_status
        .get("violations_blocked")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let us_audit_cnt = us_status
        .get("audit_events_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert_eq!(us_blocked, 20);
    assert_eq!(us_audit_cnt, 20);
    let rep_deny_count = us_db
        .audit_logger()
        .query_logs(1_000, Some("geo.residency.replicate"))
        .unwrap_or_default()
        .iter()
        .filter(|ev| ev.outcome == "deny" && ev.tenant == "eu_bank")
        .count();
    assert_eq!(rep_deny_count, 1);

    // Sender counted ONLY the 10 delivered global_saas records as shipped (NOT eu_bank) and
    // reports non-zero pending_batches, lag_bytes, and last_error.
    let ew_lag = ew_mesh.lag_report_for(&us).unwrap().unwrap();
    assert_eq!(ew_lag.records_shipped, 10);
    assert!(ew_lag.pending_batches >= 1);
    assert!(ew_lag.lag_bytes > 0);
    assert!(ew_lag.last_error.is_some());
    assert_eq!(ew_lag.state, "streaming");

    // Repeated retries + additional `global_saas` writes while eu_bank stays blocked:
    // (a) new global_saas spans keep delivering with zero head-of-line stall;
    // (b) receiver deduplicates retry violation/audit writes (counts stay 20 and 1!).
    let mut more_global = Vec::with_capacity(5);
    for i in 0..5 {
        more_global.push(make_lww_span(
            "global_saas",
            TraceId::new_random(),
            SpanId::new_random(),
            &format!("global_b_{i}"),
            now_unix_nanos() + 500 + i as u64,
            false,
        ));
    }
    ew_db.ingest_spans_lww(more_global).unwrap();
    for _ in 0..5 {
        let _ = ew_mesh.sync_peer(&us).unwrap();
    }
    let us_names_2: Vec<String> = span_names_by_key(&us_db).into_values().collect();
    assert_eq!(
        us_names_2.iter().filter(|n| n.starts_with("global_")).count(),
        15,
        "allowed tenant must keep streaming without stalling behind blocked tenant"
    );
    assert_eq!(
        us_db
            .geo_replication_status()
            .unwrap()
            .get("violations_blocked")
            .and_then(|v| v.as_u64()),
        Some(20),
        "retries of the same deferred range must not flood violation counters or rewrite TGEO01"
    );
    assert_eq!(
        us_db
            .audit_logger()
            .query_logs(1_000, Some("geo.residency.replicate"))
            .unwrap_or_default()
            .iter()
            .filter(|ev| ev.outcome == "deny" && ev.tenant == "eu_bank")
            .count(),
        1,
        "retries of the same deferred range must not flood the audit log"
    );

    // Now widen US to match EW, write Batch B (20 eu_bank spans) on EW, and sync.
    assert_eq!(http_sql(&us_db, None, widened_policy).0, 200);
    let mut batch_b = Vec::with_capacity(20);
    for i in 0..20 {
        batch_b.push(make_lww_span(
            "eu_bank",
            TraceId::new_random(),
            SpanId::new_random(),
            &format!("batch_b_{i}"),
            now_unix_nanos() + 10_000 + i as u64,
            false,
        ));
    }
    ew_db.ingest_spans_lww(batch_b).expect("ingest batch B on EW");

    let report = ew_mesh
        .sync_peer(&us)
        .expect("sync must deliver both retained Batch A and new Batch B after widening");
    assert_eq!(report.records_applied_remote, 40);

    let ew_lag_after = ew_mesh.lag_report_for(&us).unwrap().unwrap();
    assert_eq!(ew_lag_after.records_shipped, 55);
    assert_eq!(ew_lag_after.pending_batches, 0);
    assert_eq!(ew_lag_after.lag_bytes, 0);
    assert!(ew_lag_after.last_error.is_none());

    // Verify all 20 spans from Batch A, all 20 from Batch B, and all 15 global_saas exist on US.
    let us_names: Vec<String> = span_names_by_key(&us_db).into_values().collect();
    assert_eq!(
        us_names.iter().filter(|n| n.starts_with("batch_a_")).count(),
        20,
        "all 20 spans from Batch A must reach US"
    );
    assert_eq!(
        us_names.iter().filter(|n| n.starts_with("batch_b_")).count(),
        20,
        "all 20 spans from Batch B must reach US"
    );
    assert_eq!(
        us_names.iter().filter(|n| n.starts_with("global_")).count(),
        15
    );

    ew_mesh.shutdown();
    us_mesh.shutdown();
    let _ = ew_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
}

// =================================================================================================
// 4. Active-active WAN LWW convergence when an earlier concurrent write carries a higher client
//    `_version` (live vs live, tombstone vs live, live vs tombstone) + restart persistence.
// =================================================================================================

#[test]
fn test_active_active_wan_lww_convergence_skewed_versions_and_restart() {
    let dir_ew = TempDataDir::new("lww_skew_ew");
    let dir_ec = TempDataDir::new("lww_skew_ec");
    let hmac_key = [0x66u8; 32];

    let (ew_db, ew_mesh) = start_attached_wan_node(dir_ew.path(), "eu-west-1", hmac_key);
    let (ec_db, ec_mesh) = start_attached_wan_node(dir_ec.path(), "eu-central-1", hmac_key);

    let ew = RegionId::new("eu-west-1").unwrap();
    let ec = RegionId::new("eu-central-1").unwrap();
    let cli_auth = hmac_auth(hmac_key);
    ew_mesh
        .add_peer(ec.clone(), ec_mesh.local_addr().unwrap().to_string(), cli_auth.clone())
        .unwrap();
    ec_mesh
        .add_peer(ew.clone(), ew_mesh.local_addr().unwrap().to_string(), cli_auth)
        .unwrap();

    let policy =
        "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE ACTIVE_ACTIVE";
    assert_eq!(http_sql(&ew_db, None, policy).0, 200);
    assert_eq!(http_sql(&ec_db, None, policy).0, 200);

    // Seed 3 groups x 50 keys = 150 spans from EW -> EC.
    const GROUP_SIZE: usize = 50;
    let make_keys = || -> Vec<(TraceId, SpanId)> {
        (0..GROUP_SIZE)
            .map(|_| (TraceId::new_random(), SpanId::new_random()))
            .collect()
    };
    let g2_keys = make_keys(); // earlier skewed live on EW vs later live on EC
    let g4_keys = make_keys(); // earlier skewed tombstone on EW vs later live on EC
    let g4b_keys = make_keys(); // earlier skewed live on EW vs later tombstone on EC

    let seed_base = now_unix_nanos();
    let mut seed_spans = Vec::with_capacity(GROUP_SIZE * 3);
    for (idx, &(tid, sid)) in g2_keys
        .iter()
        .chain(g4_keys.iter())
        .chain(g4b_keys.iter())
        .enumerate()
    {
        seed_spans.push(make_lww_span(
            "eu_bank",
            tid,
            sid,
            "seed",
            seed_base + idx as u64,
            false,
        ));
    }
    ew_db.ingest_spans_lww(seed_spans).unwrap();
    ew_mesh.sync_peer(&ec).unwrap();
    assert_eq!(table_row_count(&ew_db, "spans"), (GROUP_SIZE * 3) as i64);
    assert_eq!(table_row_count(&ec_db, "spans"), (GROUP_SIZE * 3) as i64);

    // Earlier writes on EW with a large (+10 min) forward-skewed client `_version` so slow CI
    // ingest and sleep durations can never let wall-clock `t_ec` overtake `t_ew`.
    let skew_ns = 600_000_000_000u64;
    let t_ew = now_unix_nanos() + skew_ns;
    let mut ew_writes = Vec::with_capacity(GROUP_SIZE * 3);
    for (i, &(tid, sid)) in g2_keys.iter().enumerate() {
        ew_writes.push(make_lww_span("eu_bank", tid, sid, "w", t_ew + i as u64, false));
    }
    for (i, &(tid, sid)) in g4_keys.iter().enumerate() {
        ew_writes.push(make_lww_span("eu_bank", tid, sid, "w", t_ew + i as u64, true));
    }
    for (i, &(tid, sid)) in g4b_keys.iter().enumerate() {
        ew_writes.push(make_lww_span("eu_bank", tid, sid, "w", t_ew + i as u64, false));
    }
    ew_db.ingest_spans_lww(ew_writes).unwrap();

    // Ensure real wall clock advances strictly past EW's write HLC before issuing EC's concurrent
    // writes with unskewed true-clock `_version` (< EW's `_version`).
    let after_ew_ns = now_unix_nanos();
    thread::sleep(Duration::from_millis(50));
    while now_unix_nanos() <= after_ew_ns.saturating_add(10_000_000) {
        thread::sleep(Duration::from_millis(5));
    }
    let t_ec = now_unix_nanos();
    assert!(
        t_ew > t_ec.saturating_add(GROUP_SIZE as u64),
        "test setup requires EW client _version ({t_ew}) > EC client _version ({t_ec} + {GROUP_SIZE})"
    );
    let mut ec_writes = Vec::with_capacity(GROUP_SIZE * 3);
    for (i, &(tid, sid)) in g2_keys.iter().enumerate() {
        ec_writes.push(make_lww_span("eu_bank", tid, sid, "c", t_ec + i as u64, false));
    }
    for (i, &(tid, sid)) in g4_keys.iter().enumerate() {
        ec_writes.push(make_lww_span("eu_bank", tid, sid, "c", t_ec + i as u64, false));
    }
    for (i, &(tid, sid)) in g4b_keys.iter().enumerate() {
        ec_writes.push(make_lww_span("eu_bank", tid, sid, "c", t_ec + i as u64, true));
    }
    ec_db.ingest_spans_lww(ec_writes).unwrap();

    // Bi-directional sync until both peers quiesce.
    ew_mesh.sync_peer(&ec).unwrap();
    ec_mesh.sync_peer(&ew).unwrap();
    ew_mesh.sync_peer(&ec).unwrap();
    ec_mesh.sync_peer(&ew).unwrap();

    let ew_map = span_names_by_key(&ew_db);
    let ec_map = span_names_by_key(&ec_db);
    assert_eq!(
        ew_map, ec_map,
        "EW and EC must converge to identical rows across all skewed-version groups"
    );
    // Verify EC's later HLC writes won cleanly on both nodes for every group:
    // G2 -> "c", G4 -> "c" (resurrected over EW's earlier tombstone), G4b -> absent (deleted).
    for &(tid, sid) in &g2_keys {
        let k = (tid.to_hex(), sid.to_hex());
        assert_eq!(ew_map.get(&k).map(String::as_str), Some("c"));
        assert_eq!(ec_map.get(&k).map(String::as_str), Some("c"));
    }
    for &(tid, sid) in &g4_keys {
        let k = (tid.to_hex(), sid.to_hex());
        assert_eq!(ew_map.get(&k).map(String::as_str), Some("c"));
        assert_eq!(ec_map.get(&k).map(String::as_str), Some("c"));
    }
    for &(tid, sid) in &g4b_keys {
        let k = (tid.to_hex(), sid.to_hex());
        assert_eq!(ew_map.get(&k), None);
        assert_eq!(ec_map.get(&k), None);
    }

    // Restart both regions and verify convergence persists identically from disk/WAL.
    ew_mesh.shutdown();
    ec_mesh.shutdown();
    let _ = ew_db.detach_wan_mesh();
    let _ = ec_db.detach_wan_mesh();
    drop(ew_mesh);
    drop(ec_mesh);
    drop(ew_db);
    drop(ec_db);

    let ew_reopened = TrajectDb::open(DbConfig::new(dir_ew.path()).with_region_id("eu-west-1"))
        .expect("reopen EW");
    let ec_reopened = TrajectDb::open(DbConfig::new(dir_ec.path()).with_region_id("eu-central-1"))
        .expect("reopen EC");
    let ew_after = span_names_by_key(&ew_reopened);
    let ec_after = span_names_by_key(&ec_reopened);
    assert_eq!(
        ew_after, ew_map,
        "EW state after restart must match converged state"
    );
    assert_eq!(
        ec_after, ec_map,
        "EC state after restart must match converged state"
    );
}

// =================================================================================================
// 5. Concurrent live write in region A and tombstone in region B at the same moment (with active
//    background async WAN replication) must converge identically over 25 rounds.
// =================================================================================================

#[test]
fn test_active_active_wan_concurrent_live_and_tombstone_converges_25_rounds() {
    let dir_ew = TempDataDir::new("g3_ew");
    let dir_ec = TempDataDir::new("g3_ec");
    let hmac_key = [0x36u8; 32];

    let (ew_db, ew_mesh) = start_attached_wan_node(dir_ew.path(), "eu-west-1", hmac_key);
    let (ec_db, ec_mesh) = start_attached_wan_node(dir_ec.path(), "eu-central-1", hmac_key);

    let ew = RegionId::new("eu-west-1").unwrap();
    let ec = RegionId::new("eu-central-1").unwrap();
    let cli_auth = hmac_auth(hmac_key);
    ew_mesh
        .add_peer(ec.clone(), ec_mesh.local_addr().unwrap().to_string(), cli_auth.clone())
        .unwrap();
    ec_mesh
        .add_peer(ew.clone(), ew_mesh.local_addr().unwrap().to_string(), cli_auth)
        .unwrap();

    let policy =
        "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE ACTIVE_ACTIVE";
    assert_eq!(http_sql(&ew_db, None, policy).0, 200);
    assert_eq!(http_sql(&ec_db, None, policy).0, 200);

    let mut ew_repl = ew_mesh
        .spawn_background_replicator(Duration::from_millis(5))
        .unwrap();
    let mut ec_repl = ec_mesh
        .spawn_background_replicator(Duration::from_millis(5))
        .unwrap();

    let wait_quiescent = || {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let _ = ew_mesh.sync_peer(&ec);
            let _ = ec_mesh.sync_peer(&ew);
            let l1 = ew_mesh.lag_report_for(&ec).unwrap().unwrap();
            let l2 = ec_mesh.lag_report_for(&ew).unwrap().unwrap();
            if l1.lag_bytes == 0
                && l1.pending_batches == 0
                && l2.lag_bytes == 0
                && l2.pending_batches == 0
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "WAN replication failed to quiesce: ew={l1:?} ec={l2:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    };

    const ROUNDS: usize = 25;
    const KEYS_PER_ROUND: usize = 20;

    for round in 0..ROUNDS {
        let keys: Vec<(TraceId, SpanId)> = (0..KEYS_PER_ROUND)
            .map(|_| (TraceId::new_random(), SpanId::new_random()))
            .collect();
        let seed_ver = now_unix_nanos();
        let seed: Vec<Span> = keys
            .iter()
            .enumerate()
            .map(|(i, &(tid, sid))| {
                make_lww_span("eu_bank", tid, sid, "seed", seed_ver + i as u64, false)
            })
            .collect();
        ew_db.ingest_spans_lww(seed).unwrap();
        wait_quiescent();

        let barrier = Arc::new(Barrier::new(2));
        let ew_db_c = Arc::clone(&ew_db);
        let ec_db_c = Arc::clone(&ec_db);
        let keys_ew = keys.clone();
        let keys_ec = keys.clone();
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);

        let h1 = thread::spawn(move || {
            b1.wait();
            let ver = now_unix_nanos();
            let batch: Vec<Span> = keys_ew
                .iter()
                .enumerate()
                .map(|(i, &(tid, sid))| {
                    make_lww_span("eu_bank", tid, sid, "w", ver + i as u64, false)
                })
                .collect();
            ew_db_c.ingest_spans_lww(batch).unwrap();
        });
        let h2 = thread::spawn(move || {
            b2.wait();
            let ver = now_unix_nanos();
            let batch: Vec<Span> = keys_ec
                .iter()
                .enumerate()
                .map(|(i, &(tid, sid))| {
                    make_lww_span("eu_bank", tid, sid, "del", ver + i as u64, true)
                })
                .collect();
            ec_db_c.ingest_spans_lww(batch).unwrap();
        });
        h1.join().unwrap();
        h2.join().unwrap();

        wait_quiescent();

        let ew_map = span_names_by_key(&ew_db);
        let ec_map = span_names_by_key(&ec_db);
        for &(tid, sid) in &keys {
            let k = (tid.to_hex(), sid.to_hex());
            assert_eq!(
                ew_map.get(&k),
                ec_map.get(&k),
                "round {round} diverged for span {:?}: EW={:?} EC={:?}",
                k,
                ew_map.get(&k),
                ec_map.get(&k)
            );
        }
    }

    ew_repl.stop();
    ec_repl.stop();
    ew_mesh.shutdown();
    ec_mesh.shutdown();
    let _ = ew_db.detach_wan_mesh();
    let _ = ec_db.detach_wan_mesh();
}

fn encode_peer_batch_frame(
    source: &RegionId,
    target: &RegionId,
    batch_seq: u64,
    records: &[WanWalRecord],
    hmac_key: &[u8; 32],
) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert(
        "records".into(),
        JsonValue::Array(records.iter().map(|r| r.to_json()).collect()),
    );
    let payload = JsonValue::Object(root).to_canonical_string().into_bytes();
    let meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: source.clone(),
        target_region: target.clone(),
        batch_seq,
        min_lsn: records.first().map(|r| r.lsn).unwrap_or(0),
        max_lsn: records.last().map(|r| r.lsn).unwrap_or(0),
        timestamp_ns: now_unix_nanos(),
    };
    encode_wan_frame(&meta, &payload, WanCompression::None, Some(hmac_key))
        .expect("encode peer TWAN01 frame")
        .0
}

// =================================================================================================
// 6. Post-restart empty conflict table must not let a stale peer record overwrite a newer local
//    row or resurrect a locally deleted tombstone, while a genuinely newer peer stamp still wins.
// =================================================================================================

#[test]
fn test_wan_post_restart_stale_peer_preserves_newer_local_row_and_tombstone() {
    let dir_ew = TempDataDir::new("restart_stale_ew");
    let hmac_key = [0x51u8; 32];
    let ew = RegionId::new("eu-west-1").unwrap();
    let ec = RegionId::new("eu-central-1").unwrap();

    let live_tid = TraceId::new_random();
    let live_sid = SpanId::new_random();
    let del_tid = TraceId::new_random();
    let del_sid = SpanId::new_random();

    let t1 = now_unix_nanos();
    let t2 = t1 + 50_000_000; // +50 ms newer local write/tombstone

    // Phase 1: write newer local live span (t2) and local delete tombstone (t1 -> t2) without
    // any peer registered, so outbound log is empty on restart and conflict_table starts cold.
    {
        let (ew_db, ew_mesh) = start_attached_wan_node(dir_ew.path(), "eu-west-1", hmac_key);
        let policy =
            "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE ACTIVE_ACTIVE";
        assert_eq!(http_sql(&ew_db, None, policy).0, 200);

        ew_db
            .ingest_spans_lww(vec![
                make_lww_span("eu_bank", live_tid, live_sid, "v2_newer", t2, false),
                make_lww_span("eu_bank", del_tid, del_sid, "seed_to_delete", t1, false),
            ])
            .expect("ingest initial spans");
        ew_db
            .ingest_spans_lww(vec![make_lww_span(
                "eu_bank", del_tid, del_sid, "del", t2, true,
            )])
            .expect("ingest local tombstone");

        let before = span_names_by_key(&ew_db);
        assert_eq!(
            before.get(&(live_tid.to_hex(), live_sid.to_hex())).map(String::as_str),
            Some("v2_newer")
        );
        assert_eq!(before.get(&(del_tid.to_hex(), del_sid.to_hex())), None);

        ew_mesh.shutdown();
        let _ = ew_db.detach_wan_mesh();
    }

    // Phase 2: reopen node cleanly (cold conflict_table) and feed stale peer records (t1 < t2).
    {
        let (ew_db, ew_mesh) = start_attached_wan_node(dir_ew.path(), "eu-west-1", hmac_key);
        let stale_records = vec![
            WanWalRecord {
                lsn: 1,
                tenant_id: "eu_bank".into(),
                stamp: LwwStamp {
                    hlc_ts_ns: t1,
                    hlc_logical: 0,
                    region_id: ec.clone(),
                    lsn: 1,
                    is_deleted: false,
                },
                vector_clock: RegionVectorClock::new(),
                op: WanRecordOp::SpanUpsert {
                    span: Box::new(make_lww_span(
                        "eu_bank",
                        live_tid,
                        live_sid,
                        "v1_stale_peer",
                        t1,
                        false,
                    )),
                },
            },
            WanWalRecord {
                lsn: 2,
                tenant_id: "eu_bank".into(),
                stamp: LwwStamp {
                    hlc_ts_ns: t1,
                    hlc_logical: 1,
                    region_id: ec.clone(),
                    lsn: 2,
                    is_deleted: false,
                },
                vector_clock: RegionVectorClock::new(),
                op: WanRecordOp::SpanUpsert {
                    span: Box::new(make_lww_span(
                        "eu_bank",
                        del_tid,
                        del_sid,
                        "v1_resurrect_stale",
                        t1,
                        false,
                    )),
                },
            },
        ];
        let stale_frame = encode_peer_batch_frame(&ec, &ew, 1, &stale_records, &hmac_key);
        let ack = ew_mesh
            .stream()
            .apply_incoming_frame(&stale_frame, true)
            .expect("apply stale peer frame");
        assert!(ack.accepted);

        let after_stale = span_names_by_key(&ew_db);
        assert_eq!(
            after_stale
                .get(&(live_tid.to_hex(), live_sid.to_hex()))
                .map(String::as_str),
            Some("v2_newer"),
            "stale peer record must not overwrite newer local row after restart"
        );
        assert_eq!(
            after_stale.get(&(del_tid.to_hex(), del_sid.to_hex())),
            None,
            "stale peer record must not resurrect locally deleted tombstone after restart"
        );

        // Now send a genuinely newer peer record (t3 > t2) and verify it still applies cleanly.
        let t3 = t2 + 100_000_000;
        let newer_records = vec![WanWalRecord {
            lsn: 3,
            tenant_id: "eu_bank".into(),
            stamp: LwwStamp {
                hlc_ts_ns: t3,
                hlc_logical: 0,
                region_id: ec.clone(),
                lsn: 3,
                is_deleted: false,
            },
            vector_clock: RegionVectorClock::new(),
            op: WanRecordOp::SpanUpsert {
                span: Box::new(make_lww_span(
                    "eu_bank",
                    live_tid,
                    live_sid,
                    "v3_newer_peer",
                    t3,
                    false,
                )),
            },
        }];
        let newer_frame = encode_peer_batch_frame(&ec, &ew, 2, &newer_records, &hmac_key);
        let ack2 = ew_mesh
            .stream()
            .apply_incoming_frame(&newer_frame, true)
            .expect("apply newer peer frame");
        assert!(ack2.accepted);

        let after_newer = span_names_by_key(&ew_db);
        assert_eq!(
            after_newer
                .get(&(live_tid.to_hex(), live_sid.to_hex()))
                .map(String::as_str),
            Some("v3_newer_peer"),
            "genuinely newer peer record must still apply after restart"
        );

        ew_mesh.shutdown();
        let _ = ew_db.detach_wan_mesh();
    }
}

// =================================================================================================
// 7. A failing staged outbound drain must neither stall inbound peer replication nor requeue the
//    failed staged batch forever once the outbound log recovers.
// =================================================================================================

#[test]
fn test_wan_failed_staged_drain_does_not_stall_inbound_apply() {
    let dir_ew = TempDataDir::new("drain_fail_ew");
    let dir_ec = TempDataDir::new("drain_fail_ec");
    let hmac_key = [0x72u8; 32];

    let (ew_db, ew_mesh) = start_attached_wan_node(dir_ew.path(), "eu-west-1", hmac_key);
    let (ec_db, ec_mesh) = start_attached_wan_node(dir_ec.path(), "eu-central-1", hmac_key);

    let ew = RegionId::new("eu-west-1").unwrap();
    let ec = RegionId::new("eu-central-1").unwrap();
    let cli_auth = hmac_auth(hmac_key);
    ew_mesh
        .add_peer(ec.clone(), ec_mesh.local_addr().unwrap().to_string(), cli_auth.clone())
        .unwrap();
    ec_mesh
        .add_peer(ew.clone(), ew_mesh.local_addr().unwrap().to_string(), cli_auth)
        .unwrap();

    let policy =
        "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE ACTIVE_ACTIVE";
    assert_eq!(http_sql(&ew_db, None, policy).0, 200);
    assert_eq!(http_sql(&ec_db, None, policy).0, 200);

    // Replace the empty outbound log directory with a regular file so the next staged drain fails.
    let outbound_dir = dir_ew.path().join("cluster").join("wan_outbound");
    std::fs::remove_dir_all(&outbound_dir).expect("remove empty outbound dir");
    std::fs::write(&outbound_dir, b"block-dir").expect("place blocker file at outbound_dir");

    // Stage a local span whose outbound append will fail when drained.
    let poisoned_tid = TraceId::new_random();
    let poisoned_sid = SpanId::new_random();
    ew_mesh.stream().stage_local_spans(vec![make_lww_span(
        "eu_bank",
        poisoned_tid,
        poisoned_sid,
        "staged_fail",
        now_unix_nanos(),
        false,
    )]);

    // Inbound peer replication must still succeed even though draining the staged batch fails.
    let peer_tid = TraceId::new_random();
    let peer_sid = SpanId::new_random();
    let peer_t = now_unix_nanos() + 10_000;
    let peer_rec = WanWalRecord {
        lsn: 1,
        tenant_id: "eu_bank".into(),
        stamp: LwwStamp {
            hlc_ts_ns: peer_t,
            hlc_logical: 0,
            region_id: ec.clone(),
            lsn: 1,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(make_lww_span(
                "eu_bank",
                peer_tid,
                peer_sid,
                "inbound_ok",
                peer_t,
                false,
            )),
        },
    };
    let frame = encode_peer_batch_frame(&ec, &ew, 1, &[peer_rec], &hmac_key);
    let ack = ew_mesh
        .stream()
        .apply_incoming_frame(&frame, true)
        .expect("inbound peer apply must not stall when staged outbound drain fails");
    assert!(ack.accepted);
    assert_eq!(ack.applied_records, 1);
    assert_eq!(
        span_names_by_key(&ew_db)
            .get(&(peer_tid.to_hex(), peer_sid.to_hex()))
            .map(String::as_str),
        Some("inbound_ok")
    );

    // Restore the outbound directory and verify subsequent local writes flush & replicate cleanly
    // without re-tripping the previously failed staged batch.
    std::fs::remove_file(&outbound_dir).expect("remove blocker file");
    std::fs::create_dir_all(&outbound_dir).expect("restore outbound dir");

    let healthy_tid = TraceId::new_random();
    let healthy_sid = SpanId::new_random();
    ew_db
        .ingest_spans_lww(vec![make_lww_span(
            "eu_bank",
            healthy_tid,
            healthy_sid,
            "healthy_after_recovery",
            now_unix_nanos() + 20_000,
            false,
        )])
        .expect("ingest healthy span after recovery");
    let rep = ew_mesh
        .sync_peer(&ec)
        .expect("sync healthy span to peer after recovery");
    assert_eq!(rep.records_applied_remote, 1);
    assert_eq!(
        span_names_by_key(&ec_db)
            .get(&(healthy_tid.to_hex(), healthy_sid.to_hex()))
            .map(String::as_str),
        Some("healthy_after_recovery")
    );

    ew_mesh.shutdown();
    ec_mesh.shutdown();
    let _ = ew_db.detach_wan_mesh();
    let _ = ec_db.detach_wan_mesh();
}

// =================================================================================================
// 8. Multi-Raft apply-level gating: level 1 preserves prior route and disk-backed drop semantics;
//    level 2 activates structured-route geo-residency enforcement and policy-drop deactivation.
// =================================================================================================

#[test]
fn test_multi_raft_apply_level_gates_geo_residency_semantics() {
    let dir = TempDataDir::new("apply_level_geo");
    let admin_key = "adm_apply_level_geo_01";
    let mut cfg = DbConfig::new(dir.path()).with_region_id("us-east-1");
    cfg.api_keys = vec![admin_key.into()];
    let db = TrajectDb::open(cfg).expect("open db");

    // Set eu_bank residency policy (restricted to EU regions; local node is us-east-1).
    assert_eq!(
        http_sql(
            &db,
            Some(admin_key),
            "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT"
        )
        .0,
        200
    );

    let cu_body = r#"{"action_type":"click","x":1,"y":2,"attributes":{"project_id":"eu_bank"}}"#;
    let mem_body = r#"{"agent_id":"a1","namespace":"ns1","content":"hi","attributes":{"project_id":"eu_bank"}}"#;
    let rl_body = r#"{"trace_id":"000000000000000000000000000000b1","tenant_id":"eu_bank","signal_id":"rl-lvl-1","outcome_reward":1.0}"#;

    // Under apply level 1, prior route semantics remain unchanged during mixed-version rolling upgrades.
    {
        let _l1 = ApplyLevelScope::enter(1);
        let (st_cu, body_cu) = http_post(&db, Some(admin_key), "/api/v1/computer-use", cu_body);
        assert_eq!(st_cu, 201, "level 1 computer-use preserves prior behavior: {body_cu}");
        let (st_mem, body_mem) = http_post(&db, Some(admin_key), "/api/v1/memories", mem_body);
        assert_eq!(st_mem, 201, "level 1 memories preserves prior behavior: {body_mem}");
        let (st_rl, body_rl) = http_post(&db, Some(admin_key), "/api/v1/rl/signals", rl_body);
        assert_eq!(st_rl, 201, "level 1 rl/signals preserves prior behavior: {body_rl}");
    }

    // Under apply level 2, structured write routes enforce geo residency with 403.
    {
        let _l2 = ApplyLevelScope::enter(2);
        let (st_cu, body_cu) = http_post(&db, Some(admin_key), "/api/v1/computer-use", cu_body);
        assert_eq!(st_cu, 403, "level 2 computer-use enforces geo residency: {body_cu}");
        assert!(body_cu.contains("geo_residency_violation"));
        let (st_mem, body_mem) = http_post(&db, Some(admin_key), "/api/v1/memories", mem_body);
        assert_eq!(st_mem, 403, "level 2 memories enforces geo residency: {body_mem}");
        assert!(body_mem.contains("geo_residency_violation"));
        let (st_rl, body_rl) = http_post(&db, Some(admin_key), "/api/v1/rl/signals", rl_body);
        assert_eq!(st_rl, 403, "level 2 rl/signals enforces geo residency: {body_rl}");
        assert!(body_rl.contains("geo_residency_violation"));
    }

    // Drop the last policy (leaving geo_residency.tgeo on disk with 0 policies and default-deny off).
    assert_eq!(
        http_sql(
            &db,
            Some(admin_key),
            "DROP GEO RESIDENCY POLICY 'eu_bank'"
        )
        .0,
        200
    );

    let otlp_payload = |sid: &str| {
        format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"000000000000000000000000000000aa","spanId":"{sid}","name":"lvl_test","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}}]}}]}}]}}"#
        )
    };

    // Level 1 keeps prior disk-backed enforcement after policy drop; level 2 deactivates it.
    {
        let _l1 = ApplyLevelScope::enter(1);
        let (st1, body1) = http_post(&db, Some(admin_key), "/v1/traces", &otlp_payload("00000000000000a1"));
        assert_eq!(
            st1, 403,
            "level 1 preserves disk-backed geo enforcement after dropping last policy: {body1}"
        );
    }
    {
        let _l2 = ApplyLevelScope::enter(2);
        let (st2, body2) = http_post(&db, Some(admin_key), "/v1/traces", &otlp_payload("00000000000000a2"));
        assert_eq!(
            st2, 200,
            "level 2 deactivates geo enforcement after dropping last policy: {body2}"
        );
    }

    // Leader pre-proposal check on a level-1 shard with PII redaction enabled must run inside the
    // shard's apply-level scope so a leftover `.tgeo` with zero policies still refuses tenantless
    // span batches before appending them to the Raft log (matching level-1 apply).
    {
        let raft_dir = TempDataDir::new("level1_propose_geo");
        let node_dir = raft_dir.path().join("node_1");
        let db_dir = raft_dir.path().join("db_1");
        let mut db_cfg = DbConfig::new(&db_dir).with_region_id("us-east-1");
        db_cfg.api_keys = vec![admin_key.into()];
        db_cfg.enable_pii_redaction = true;
        let shard_db = Arc::new(TrajectDb::open(db_cfg).expect("open shard db"));
        assert_eq!(
            http_sql(
                &shard_db,
                Some(admin_key),
                "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT"
            )
            .0,
            200
        );
        assert_eq!(
            http_sql(
                &shard_db,
                Some(admin_key),
                "DROP GEO RESIDENCY POLICY 'eu_bank'"
            )
            .0,
            200
        );

        let mut ncfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 220;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn single-node cluster");
        let mut scfg = ShardRaftConfig::new(
            0,
            1,
            node.addr().to_string(),
            HashMap::new(),
            node_dir,
            Arc::clone(&shard_db),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 220;
        scfg.apply_level_max_override = Some(1);
        node.add_shard_with_config(scfg).expect("attach level-1 shard");

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(st) = node.shard_status(0)
                && st.role == RaftRole::Leader
            {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for level-1 shard leader");
            thread::sleep(Duration::from_millis(20));
        }

        let group = node.shard_group(0).expect("shard 0 group");
        let mut tenantless_span = Span::default();
        tenantless_span.trace_id = TraceId::new_random();
        tenantless_span.span_id = SpanId::new_random();
        tenantless_span.name = "tenantless_level1".into();
        tenantless_span.start_ns = now_unix_nanos();
        tenantless_span.end_ns = tenantless_span.start_ns + 1_000;

        let res = group.propose_cmd_local(MultiRaftCmd::from_spans(0, &[tenantless_span]), None);
        let err_msg = match res {
            Err(e) => e.to_string(),
            Ok(other) => panic!(
                "level-1 shard leader with PII redaction and leftover .tgeo must refuse tenantless batch before proposing, got Ok({other:?})"
            ),
        };
        assert!(
            err_msg.contains("geo_residency_violation")
                || err_msg.contains("residency")
                || err_msg.contains("PermissionDenied"),
            "expected geo residency refusal on level-1 propose, got: {err_msg}"
        );
        node.stop();
    }

    // Replicated apply at level 2 must NOT consult the node-local `trace_tenant_cache`, so an
    // untagged robotics plan on a trace cached for a disallowed tenant behaves identically on
    // warm and freshly restarted replicas.
    {
        let raft_dir = TempDataDir::new("level2_det_cache");
        let node_dir = raft_dir.path().join("node_1");
        let db_dir = raft_dir.path().join("db_1");
        let mut db_cfg = DbConfig::new(&db_dir).with_region_id("us-east-1");
        db_cfg.api_keys = vec![admin_key.into()];
        let shard_db = Arc::new(TrajectDb::open(db_cfg).expect("open level-2 shard db"));
        assert_eq!(
            http_sql(
                &shard_db,
                Some(admin_key),
                "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT"
            )
            .0,
            200
        );
        // Warm trace_tenant_cache for `cached_tid` with `eu_bank` by writing a span under
        // `us_co` first? No: `eu_bank` is disallowed in `us-east-1`, so temporarily allow
        // `us-east-1`, ingest a span to populate `trace_tenant_cache`, then restrict to EU only.
        assert_eq!(
            http_sql(
                &shard_db,
                Some(admin_key),
                "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1,us-east-1' MODE ACTIVE_ACTIVE"
            )
            .0,
            200
        );
        let cached_tid = TraceId::new_random();
        shard_db
            .ingest_spans_lww(vec![make_lww_span(
                "eu_bank",
                cached_tid,
                SpanId::new_random(),
                "warm_cache",
                now_unix_nanos(),
                false,
            )])
            .expect("ingest span to warm trace_tenant_cache");
        assert_eq!(
            http_sql(
                &shard_db,
                Some(admin_key),
                "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT"
            )
            .0,
            200
        );

        let mut ncfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 220;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn level-2 cluster");
        let mut scfg = ShardRaftConfig::new(
            0,
            1,
            node.addr().to_string(),
            HashMap::new(),
            node_dir,
            Arc::clone(&shard_db),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 220;
        node.add_shard_with_config(scfg).expect("attach level-2 shard");

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(st) = node.shard_status(0)
                && st.role == RaftRole::Leader
                && st.apply_level >= 2
            {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for level-2 shard leader");
            thread::sleep(Duration::from_millis(20));
        }

        let group = node.shard_group(0).expect("shard 0 group");
        let plan_json = format!(
            r#"{{"trace_id":"{}","plan_id":"plan-replicated-det","goal":"pick","steps":[]}}"#,
            cached_tid.to_hex()
        );
        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".into(), "application/json".into());
        let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/robotics/plans".into(),
            query: String::new(),
            body_b64: base64_encode(plan_json.as_bytes()),
            headers: hdrs,
            auth_token: Some(admin_key.into()),
            principal: None,
        };
        let (idx, term, n) = group
            .propose_cmd_local(cmd, None)
            .expect("propose level-2 plan write")
            .expect("leader present");
        let receipt = group
            .wait_for_commit(idx, term, n, Duration::from_secs(5))
            .expect("replicated untagged plan must commit cleanly");
        assert_eq!(
            receipt.http_status,
            Some(201),
            "level-2 replicated untagged plan must return 201 without consulting node-local trace_tenant_cache (receipt={receipt:?})"
        );
        assert_eq!(
            table_row_count(&shard_db, "plans"),
            1,
            "level-2 replicated untagged plan must be stored on disk"
        );
        node.stop();
    }
}

// =================================================================================================
// 9. Unsequenced deferred residency retries (`deferred_retry: true, batch_seq: 0`) never burn
//    `next_batch_seq` across transport send failures or sender restarts, so the receiver's
//    checkpoint advances contiguously with zero `seen_above_hwm` gaps once the peer recovers.
// =================================================================================================

#[test]
fn test_wan_deferred_retry_reuses_batch_seq_across_send_failures() {
    let dir_ew = TempDataDir::new("def_seq_ew");
    let dir_us = TempDataDir::new("def_seq_us");
    let hmac_key = [0x83u8; 32];

    let (ew_db, ew_mesh) = start_attached_wan_node(dir_ew.path(), "eu-west-1", hmac_key);
    let (us_db, us_mesh) = start_attached_wan_node(dir_us.path(), "us-east-1", hmac_key);

    let ew = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();
    let us_addr = us_mesh.local_addr().unwrap().to_string();
    let cli_auth = hmac_auth(hmac_key);
    ew_mesh
        .add_peer(us.clone(), us_addr.clone(), cli_auth.clone())
        .unwrap();
    us_mesh
        .add_peer(ew.clone(), ew_mesh.local_addr().unwrap().to_string(), cli_auth.clone())
        .unwrap();

    let global_policy =
        "SET GEO RESIDENCY POLICY 'global_saas' REGION 'eu-west-1' ALLOWED 'us-east-1' MODE ACTIVE_ACTIVE";
    let eu_only_policy =
        "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE ACTIVE_ACTIVE";
    let widened_policy =
        "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1,us-east-1' MODE ACTIVE_ACTIVE";
    assert_eq!(http_sql(&ew_db, None, global_policy).0, 200);
    assert_eq!(http_sql(&us_db, None, global_policy).0, 200);
    assert_eq!(http_sql(&ew_db, None, widened_policy).0, 200);
    assert_eq!(http_sql(&us_db, None, eu_only_policy).0, 200);

    // Batch 1: mixed global_saas (delivered at seq 1) + eu_bank (deferred on sender).
    ew_db
        .ingest_spans_lww(vec![
            make_lww_span(
                "global_saas",
                TraceId::new_random(),
                SpanId::new_random(),
                "g_init",
                now_unix_nanos(),
                false,
            ),
            make_lww_span(
                "eu_bank",
                TraceId::new_random(),
                SpanId::new_random(),
                "eu_deferred_1",
                now_unix_nanos() + 1,
                false,
            ),
            make_lww_span(
                "eu_bank",
                TraceId::new_random(),
                SpanId::new_random(),
                "eu_deferred_2",
                now_unix_nanos() + 2,
                false,
            ),
        ])
        .unwrap();
    let r1 = ew_mesh.sync_peer(&us).expect("initial mixed sync");
    assert_eq!(r1.records_applied_remote, 1);
    assert_eq!(r1.violations_blocked_remote, 2);
    let ckpt1 = us_mesh.stream().peer_checkpoint(&ew).unwrap().unwrap();
    assert_eq!(ckpt1.high_water_seq, 1);
    assert!(ckpt1.seen_above_hwm.is_empty());

    // Phase A: Bring US mesh down and attempt 10 sync retries while US is unreachable.
    us_mesh.shutdown();
    let _ = us_db.detach_wan_mesh();
    drop(us_mesh);

    for _ in 0..10 {
        let err = ew_mesh.sync_peer(&us);
        assert!(err.is_err(), "sync while peer listener is down must fail");
    }

    // Bring US mesh back up on the SAME address with the persisted checkpoint, widen US policy,
    // ingest another global_saas span on EW, and sync.
    assert_eq!(http_sql(&us_db, None, widened_policy).0, 200);
    let us_scfg = WanStreamConfig::new(us.clone())
        .with_compression(WanCompression::Zstd)
        .with_checkpoint(dir_us.path().join("cluster").join("wan_checkpoint.twnc"), None)
        .with_outbound_log_dir(dir_us.path().join("cluster").join("wan_outbound"))
        .with_hmac_secret(hmac_key, true);
    let us_mesh2 = Arc::new(
        WanReplicationMesh::start(
            &us_addr,
            Arc::clone(&us_db),
            Arc::new(GeoResidencyRegistry::new()),
            us_scfg,
            hmac_auth(hmac_key),
        )
        .expect("restart US WAN mesh on same address"),
    );
    us_db.attach_wan_mesh(Arc::clone(&us_mesh2)).unwrap();

    ew_db
        .ingest_spans_lww(vec![make_lww_span(
            "global_saas",
            TraceId::new_random(),
            SpanId::new_random(),
            "g_after_recovery",
            now_unix_nanos() + 100,
            false,
        )])
        .unwrap();

    let r2 = ew_mesh
        .sync_peer(&us)
        .expect("sync after peer recovery must succeed for both allowed and deferred tenants");
    assert_eq!(r2.records_applied_remote, 3);

    let ckpt2 = us_mesh2.stream().peer_checkpoint(&ew).unwrap().unwrap();
    assert!(
        ckpt2.seen_above_hwm.is_empty(),
        "unsequenced deferred retries must leave ZERO seen_above_hwm gap on receiver (got {:?}, hwm={})",
        ckpt2.seen_above_hwm,
        ckpt2.high_water_seq
    );
    assert_eq!(
        ckpt2.high_water_seq, 2,
        "checkpoint must advance contiguously from 1 -> 2 with zero seqs burned by deferred retries"
    );

    let us_names: Vec<String> = span_names_by_key(&us_db).into_values().collect();
    assert!(us_names.iter().any(|n| n == "g_init"));
    assert!(us_names.iter().any(|n| n == "g_after_recovery"));
    assert!(us_names.iter().any(|n| n == "eu_deferred_1"));
    assert!(us_names.iter().any(|n| n == "eu_deferred_2"));

    // Phase B: Sender restart while a deferred retry is in flight and peer is unreachable must
    // ALSO leave ZERO sequence gap on the receiver once both sides resume!
    assert_eq!(http_sql(&us_db, None, eu_only_policy).0, 200);
    ew_db
        .ingest_spans_lww(vec![make_lww_span(
            "eu_bank",
            TraceId::new_random(),
            SpanId::new_random(),
            "eu_deferred_before_sender_restart",
            now_unix_nanos() + 200,
            false,
        )])
        .unwrap();
    let r3 = ew_mesh.sync_peer(&us).expect("defer eu_bank before outage");
    assert_eq!(r3.violations_blocked_remote, 1);
    let ckpt3 = us_mesh2.stream().peer_checkpoint(&ew).unwrap().unwrap();
    assert_eq!(ckpt3.high_water_seq, 3);
    assert!(ckpt3.seen_above_hwm.is_empty());

    // Take US down, run failed deferred retries on EW, then RESTART EW!
    us_mesh2.shutdown();
    let _ = us_db.detach_wan_mesh();
    drop(us_mesh2);
    for _ in 0..5 {
        assert!(ew_mesh.sync_peer(&us).is_err());
    }
    ew_mesh.shutdown();
    let _ = ew_db.detach_wan_mesh();
    drop(ew_mesh);
    drop(ew_db);

    // Reopen EW from disk (persisted outbound cursor) and bring US back up on the same addr.
    let (ew_db2, ew_mesh2) = start_attached_wan_node(dir_ew.path(), "eu-west-1", hmac_key);
    ew_mesh2
        .add_peer(us.clone(), us_addr.clone(), cli_auth)
        .unwrap();
    let us_scfg3 = WanStreamConfig::new(us.clone())
        .with_compression(WanCompression::Zstd)
        .with_checkpoint(dir_us.path().join("cluster").join("wan_checkpoint.twnc"), None)
        .with_outbound_log_dir(dir_us.path().join("cluster").join("wan_outbound"))
        .with_hmac_secret(hmac_key, true);
    let us_mesh3 = Arc::new(
        WanReplicationMesh::start(
            &us_addr,
            Arc::clone(&us_db),
            Arc::new(GeoResidencyRegistry::new()),
            us_scfg3,
            hmac_auth(hmac_key),
        )
        .expect("restart US WAN mesh for Phase B"),
    );
    us_db.attach_wan_mesh(Arc::clone(&us_mesh3)).unwrap();

    ew_db2
        .ingest_spans_lww(vec![make_lww_span(
            "global_saas",
            TraceId::new_random(),
            SpanId::new_random(),
            "g_after_sender_restart",
            now_unix_nanos() + 300,
            false,
        )])
        .unwrap();
    let r4 = ew_mesh2
        .sync_peer(&us)
        .expect("sync after sender restart must succeed without checkpoint gap");
    assert_eq!(r4.records_applied_remote, 1);

    let ckpt4 = us_mesh3.stream().peer_checkpoint(&ew).unwrap().unwrap();
    assert!(
        ckpt4.seen_above_hwm.is_empty(),
        "sender restart during deferred retry outage must leave ZERO seen_above_hwm gap (got {:?}, hwm={})",
        ckpt4.seen_above_hwm,
        ckpt4.high_water_seq
    );
    assert_eq!(
        ckpt4.high_water_seq, 4,
        "checkpoint must advance contiguously from 3 -> 4 after sender restart"
    );
    assert!(
        span_names_by_key(&us_db)
            .into_values()
            .any(|n| n == "g_after_sender_restart")
    );

    // Phase C: Replay fence on `deferred_retry` frames (`deferred_high_water_seq`)!
    // (1) deferred_seq == 0 MUST be rejected as invalid.
    let encode_deferred_frame = |deferred_seq: u64, records: &[WanWalRecord]| -> Vec<u8> {
        let mut root = BTreeMap::new();
        root.insert(
            "records".into(),
            JsonValue::Array(records.iter().map(|r| r.to_json()).collect()),
        );
        root.insert("deferred_retry".into(), JsonValue::Bool(true));
        root.insert("deferred_seq".into(), JsonValue::Int(deferred_seq as i64));
        let payload = JsonValue::Object(root).to_canonical_string().into_bytes();
        let meta = WanFrameMeta {
            msg_type: WanFrameType::WalBatch,
            source_region: ew.clone(),
            target_region: us.clone(),
            batch_seq: 0,
            min_lsn: records.first().map(|r| r.lsn).unwrap_or(0),
            max_lsn: records.last().map(|r| r.lsn).unwrap_or(0),
            timestamp_ns: now_unix_nanos(),
        };
        encode_wan_frame(&meta, &payload, WanCompression::None, Some(&hmac_key))
            .expect("encode deferred_retry frame")
            .0
    };
    let rec_blocked = WanWalRecord {
        lsn: 901,
        tenant_id: "eu_bank".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_unix_nanos() + 1_000,
            hlc_logical: 0,
            region_id: ew.clone(),
            lsn: 901,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(make_lww_span(
                "eu_bank",
                TraceId::new_random(),
                SpanId::new_random(),
                "replay_blocked_span",
                now_unix_nanos() + 1_000,
                false,
            )),
        },
    };
    let bad_zero = encode_deferred_frame(0, std::slice::from_ref(&rec_blocked));
    assert!(
        us_mesh3
            .stream()
            .apply_incoming_frame(&bad_zero, true)
            .is_err(),
        "deferred_retry with deferred_seq == 0 must be rejected"
    );

    // (2) Capture a valid blocked deferred_retry frame, apply once, then replay exact bytes:
    //     second apply MUST be rejected as duplicate with 0 violations and 0 extra audit rows.
    let dseq_blocked = now_unix_nanos().max(ckpt4.deferred_high_water_seq + 10);
    let captured_blocked = encode_deferred_frame(dseq_blocked, std::slice::from_ref(&rec_blocked));
    let ack_b1 = us_mesh3
        .stream()
        .apply_incoming_frame(&captured_blocked, true)
        .expect("first blocked deferred frame");
    assert!(ack_b1.accepted && !ack_b1.duplicate);
    assert_eq!(ack_b1.violations_blocked, 1);
    let viol_after_first = us_db
        .geo_replication_status()
        .unwrap()
        .get("violations_blocked")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let audit_after_first = us_db
        .audit_logger()
        .query_logs(1_000, Some("geo.residency.replicate"))
        .unwrap_or_default()
        .len();

    let ack_b_replay = us_mesh3
        .stream()
        .apply_incoming_frame(&captured_blocked, true)
        .expect("replayed blocked deferred frame");
    assert!(
        ack_b_replay.accepted && ack_b_replay.duplicate,
        "captured blocked deferred_retry frame replay must be rejected as duplicate: {ack_b_replay:?}"
    );
    assert_eq!(ack_b_replay.violations_blocked, 0);
    assert_eq!(ack_b_replay.applied_records, 0);
    assert_eq!(
        us_db
            .geo_replication_status()
            .unwrap()
            .get("violations_blocked")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        viol_after_first,
        "replayed blocked deferred frame must not increment violation counter"
    );
    assert_eq!(
        us_db
            .audit_logger()
            .query_logs(1_000, Some("geo.residency.replicate"))
            .unwrap_or_default()
            .len(),
        audit_after_first,
        "replayed blocked deferred frame must not append audit log entries"
    );

    // (3) Capture a valid delivered deferred_retry frame, apply once, restart receiver, and
    //     replay exact bytes -> MUST STILL be rejected as duplicate from persisted TWNC01!
    let replay_ok_tid = TraceId::new_random();
    let replay_ok_sid = SpanId::new_random();
    let rec_ok = WanWalRecord {
        lsn: 902,
        tenant_id: "global_saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_unix_nanos() + 2_000,
            hlc_logical: 0,
            region_id: ew.clone(),
            lsn: 902,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(make_lww_span(
                "global_saas",
                replay_ok_tid,
                replay_ok_sid,
                "replay_delivered_once",
                now_unix_nanos() + 2_000,
                false,
            )),
        },
    };
    let dseq_ok = dseq_blocked + 100;
    let captured_ok = encode_deferred_frame(dseq_ok, std::slice::from_ref(&rec_ok));
    let ack_ok1 = us_mesh3
        .stream()
        .apply_incoming_frame(&captured_ok, true)
        .expect("first delivered deferred frame");
    assert!(ack_ok1.accepted && !ack_ok1.duplicate && ack_ok1.applied_records == 1);

    us_mesh3.shutdown();
    let _ = us_db.detach_wan_mesh();
    drop(us_mesh3);

    let us_scfg4 = WanStreamConfig::new(us.clone())
        .with_compression(WanCompression::Zstd)
        .with_checkpoint(dir_us.path().join("cluster").join("wan_checkpoint.twnc"), None)
        .with_outbound_log_dir(dir_us.path().join("cluster").join("wan_outbound"))
        .with_hmac_secret(hmac_key, true);
    let us_mesh4 = Arc::new(
        WanReplicationMesh::start(
            &us_addr,
            Arc::clone(&us_db),
            Arc::new(GeoResidencyRegistry::new()),
            us_scfg4,
            hmac_auth(hmac_key),
        )
        .expect("restart US WAN mesh for Phase C replay test"),
    );
    us_db.attach_wan_mesh(Arc::clone(&us_mesh4)).unwrap();

    let ack_ok_replay = us_mesh4
        .stream()
        .apply_incoming_frame(&captured_ok, true)
        .expect("replayed delivered deferred frame after receiver restart");
    assert!(
        ack_ok_replay.accepted && ack_ok_replay.duplicate && ack_ok_replay.applied_records == 0,
        "persisted deferred_high_water_seq must reject replayed deferred frame across receiver restart: {ack_ok_replay:?}"
    );
    let ckpt_final = us_mesh4.stream().peer_checkpoint(&ew).unwrap().unwrap();
    assert_eq!(ckpt_final.high_water_seq, 4);
    assert!(ckpt_final.seen_above_hwm.is_empty());
    assert!(ckpt_final.deferred_high_water_seq >= dseq_ok);

    ew_mesh2.shutdown();
    us_mesh4.shutdown();
    let _ = ew_db2.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
}

// =================================================================================================
// 10. Three-region restart with retained local outbound log entry L1 and newer peer winner P2
//     stored on disk must reject a delayed third-region peer record P1.5 (L1 < P1.5 < P2), AND
//     must track the `_geo_*` stamp of only the highest-version stored row (not superseded rows).
// =================================================================================================

#[test]
fn test_wan_3region_restart_preserves_newer_peer_winner_over_stale_third_peer() {
    let dir_ew = TempDataDir::new("three_reg_restart");
    let hmac_key = [0x94u8; 32];
    let ew = RegionId::new("eu-west-1").unwrap();
    let ec = RegionId::new("eu-central-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let k1_tid = TraceId::new_random();
    let k1_sid = SpanId::new_random();
    let k2_tid = TraceId::new_random();
    let k2_sid = SpanId::new_random();

    let (t1_5, t2);

    // Phase 1: Node A (eu-west-1) registers an un-synced peer (us-east-1) so local write L1
    // remains retained in its durable outbound log across restart; then peer winner P2 > L1
    // from eu-central-1 applies and wins. On key k2, older peer P1 is superseded by newer local
    // write L2 (no `_geo_*` stamp).
    {
        let (ew_db, ew_mesh) = start_attached_wan_node(dir_ew.path(), "eu-west-1", hmac_key);
        let policy = "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1,us-east-1' MODE ACTIVE_ACTIVE";
        assert_eq!(http_sql(&ew_db, None, policy).0, 200);
        // Register un-synced peer so local writes stay retained in the durable outbound log.
        ew_mesh
            .add_peer(us.clone(), "127.0.0.1:1", hmac_auth(hmac_key))
            .unwrap();

        let t1 = now_unix_nanos();
        // Key 1: local L1 retained in outbound log, then newer peer P2 applied.
        ew_db
            .ingest_spans_lww(vec![make_lww_span(
                "eu_bank", k1_tid, k1_sid, "local_l1", t1, false,
            )])
            .unwrap();
        let after_l1 = now_unix_nanos();
        t1_5 = after_l1 + 200_000_000;
        t2 = after_l1 + 400_000_000;
        let p2_rec = WanWalRecord {
            lsn: 1,
            tenant_id: "eu_bank".into(),
            stamp: LwwStamp {
                hlc_ts_ns: t2,
                hlc_logical: 0,
                region_id: ec.clone(),
                lsn: 1,
                is_deleted: false,
            },
            vector_clock: RegionVectorClock::new(),
            op: WanRecordOp::SpanUpsert {
                span: Box::new(make_lww_span(
                    "eu_bank",
                    k1_tid,
                    k1_sid,
                    "peer_p2_winner",
                    t2,
                    false,
                )),
            },
        };
        let p1_k2_rec = WanWalRecord {
            lsn: 2,
            tenant_id: "eu_bank".into(),
            stamp: LwwStamp {
                hlc_ts_ns: t1,
                hlc_logical: 0,
                region_id: ec.clone(),
                lsn: 2,
                is_deleted: false,
            },
            vector_clock: RegionVectorClock::new(),
            op: WanRecordOp::SpanUpsert {
                span: Box::new(make_lww_span(
                    "eu_bank",
                    k2_tid,
                    k2_sid,
                    "peer_p1_superseded",
                    t1,
                    false,
                )),
            },
        };
        let f1 = encode_peer_batch_frame(&ec, &ew, 1, &[p2_rec, p1_k2_rec], &hmac_key);
        assert!(ew_mesh.stream().apply_incoming_frame(&f1, true).unwrap().accepted);

        // Supersede k2's P1 with a newer local write L2 (version t2, no `_geo_*` stamp).
        ew_db
            .ingest_spans_lww(vec![make_lww_span(
                "eu_bank",
                k2_tid,
                k2_sid,
                "local_l2_newer",
                t2,
                false,
            )])
            .unwrap();

        let before = span_names_by_key(&ew_db);
        assert_eq!(
            before.get(&(k1_tid.to_hex(), k1_sid.to_hex())).map(String::as_str),
            Some("peer_p2_winner")
        );
        assert_eq!(
            before.get(&(k2_tid.to_hex(), k2_sid.to_hex())).map(String::as_str),
            Some("local_l2_newer")
        );

        ew_mesh.shutdown();
        let _ = ew_db.detach_wan_mesh();
    }

    // Phase 2: Restart Node A (durable outbound log still retains L1) and feed delayed P1.5
    // (t1 < t1_5 < t2) from third region us-east-1 for BOTH k1 and k2.
    {
        let (ew_db, ew_mesh) = start_attached_wan_node(dir_ew.path(), "eu-west-1", hmac_key);
        let delayed_recs = vec![
            WanWalRecord {
                lsn: 1,
                tenant_id: "eu_bank".into(),
                stamp: LwwStamp {
                    hlc_ts_ns: t1_5,
                    hlc_logical: 0,
                    region_id: us.clone(),
                    lsn: 1,
                    is_deleted: false,
                },
                vector_clock: RegionVectorClock::new(),
                op: WanRecordOp::SpanUpsert {
                    span: Box::new(make_lww_span(
                        "eu_bank",
                        k1_tid,
                        k1_sid,
                        "peer_p15_stale",
                        t1_5,
                        false,
                    )),
                },
            },
            WanWalRecord {
                lsn: 2,
                tenant_id: "eu_bank".into(),
                stamp: LwwStamp {
                    hlc_ts_ns: t1_5,
                    hlc_logical: 1,
                    region_id: us.clone(),
                    lsn: 2,
                    is_deleted: false,
                },
                vector_clock: RegionVectorClock::new(),
                op: WanRecordOp::SpanUpsert {
                    span: Box::new(make_lww_span(
                        "eu_bank",
                        k2_tid,
                        k2_sid,
                        "peer_p15_stale_k2",
                        t1_5,
                        false,
                    )),
                },
            },
        ];
        let f_delayed = encode_peer_batch_frame(&us, &ew, 1, &delayed_recs, &hmac_key);
        let ack = ew_mesh.stream().apply_incoming_frame(&f_delayed, true).unwrap();
        assert!(ack.accepted);

        let after = span_names_by_key(&ew_db);
        assert_eq!(
            after.get(&(k1_tid.to_hex(), k1_sid.to_hex())).map(String::as_str),
            Some("peer_p2_winner"),
            "delayed P1.5 (L1 < P1.5 < P2) must NOT overwrite newer stored peer winner P2 after restart"
        );
        assert_eq!(
            after.get(&(k2_tid.to_hex(), k2_sid.to_hex())).map(String::as_str),
            Some("local_l2_newer"),
            "delayed P1.5 must NOT overwrite newer local write L2 by reading superseded P1's stamp"
        );

        ew_mesh.shutdown();
        let _ = ew_db.detach_wan_mesh();
    }
}

// =================================================================================================
// 11. 3-node level-2 Multi-Raft shard: memory/structured-route geo-residency checks never consult
//     node-local `trace_tenant_cache`, deterministic 403 replies never halt followers, and a
//     subsequent allowed write commits and replicates cleanly to all 3 replicas.
// =================================================================================================

#[test]
fn test_multi_raft_3node_level2_geo_residency_cache_free_and_no_follower_halt() {
    let dir = TempDataDir::new("mr3_l2_geo_det");
    let admin_key = "adm_mr3_l2_geo_01";

    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::with_capacity(3);
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::with_capacity(3);
    let mut node_dirs: Vec<PathBuf> = Vec::with_capacity(3);
    for id in 1u64..=3 {
        let node_dir = dir.path().join(format!("node_{id}"));
        let db_dir = dir.path().join(format!("db_{id}"));
        let mut db_cfg = DbConfig::new(&db_dir).with_region_id("us-east-1");
        db_cfg.api_keys = vec![admin_key.into()];
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open replica db"));
        assert_eq!(
            http_sql(
                &db,
                Some(admin_key),
                "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT"
            )
            .0,
            200
        );
        assert_eq!(
            http_sql(
                &db,
                Some(admin_key),
                "SET GEO RESIDENCY POLICY 'us_co' REGION 'us-east-1' ALLOWED 'us-east-1' MODE STRICT"
            )
            .0,
            200
        );
        let mut ncfg = MultiRaftNodeConfig::new(id, "127.0.0.1:0", &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 240;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn replica node");
        nodes.push(node);
        dbs.push(db);
        node_dirs.push(node_dir);
    }
    let addrs: Vec<(u64, String)> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| ((i + 1) as u64, n.addr().to_string()))
        .collect();
    for (i, node) in nodes.iter().enumerate() {
        let id = (i + 1) as u64;
        let peers: HashMap<u64, String> = addrs
            .iter()
            .filter(|&&(pid, _)| pid != id)
            .map(|(pid, paddr)| (*pid, paddr.clone()))
            .collect();
        let mut scfg = ShardRaftConfig::new(
            0,
            id,
            node.addr().to_string(),
            peers,
            node_dirs[i].clone(),
            Arc::clone(&dbs[i]),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 240;
        node.add_shard_with_config(scfg).expect("attach shard 0");
    }

    // Wait for a leader and for all 3 replicas to adopt apply level 2.
    let deadline = Instant::now() + Duration::from_secs(10);
    let leader_idx = loop {
        let mut leader: Option<usize> = None;
        let mut all_l2 = true;
        for (i, n) in nodes.iter().enumerate() {
            if let Ok(st) = n.shard_status(0) {
                if st.role == RaftRole::Leader {
                    leader = Some(i);
                }
                if st.apply_level < 2 {
                    all_l2 = false;
                }
            } else {
                all_l2 = false;
            }
        }
        if let Some(li) = leader
            && all_l2
        {
            break li;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for 3-node level-2 shard leader"
        );
        thread::sleep(Duration::from_millis(25));
    };

    // Warm `trace_tenant_cache` for `cached_tid` -> `us_co` ONLY on node 0, then purge the span
    // from durable storage so `cached_tid` exists ONLY in node 0's uninvalidated in-memory
    // `trace_tenant_cache` (leaving nodes 1 and 2 cold and all replicas' durable storage empty).
    // Under level-2 replicated apply, leader stamping and `enforce_geo_residency_for_memory` must
    // NEVER consult `trace_tenant_cache`, so an untenanted memory referencing `cached_tid` must
    // return 403 regardless of which node is leader, with zero divergence and zero follower halts.
    let cached_tid = TraceId::new_random();
    dbs[0]
        .ingest_spans_lww(vec![make_lww_span(
            "us_co",
            cached_tid,
            SpanId::new_random(),
            "cache_only_node0",
            now_unix_nanos(),
            false,
        )])
        .expect("warm node 0 trace_tenant_cache");
    dbs[0].flush().expect("flush cache_only_node0");
    dbs[0]
        .purge_trace(&cached_tid)
        .expect("purge cache_only_node0 so trace stays cache-only");

    let leader_group = nodes[leader_idx].shard_group(0).expect("leader shard 0");
    let propose_http_raw = |path: &str, body: &str| {
        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".into(), "application/json".into());
        let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            body_b64: base64_encode(body.as_bytes()),
            headers: hdrs,
            auth_token: Some(admin_key.into()),
            principal: None,
        };
        leader_group.propose_cmd_local(cmd, None)
    };
    let propose_http = |path: &str, body: &str| {
        let (idx, term, n) = propose_http_raw(path, body)
            .expect("propose ApplyLocalHttpWrite")
            .expect("leader present");
        let receipt = leader_group
            .wait_for_commit(idx, term, n, Duration::from_secs(5))
            .expect("commit ApplyLocalHttpWrite");
        (idx, receipt)
    };

    let wait_all_applied_clean = |target_idx: u64, label: &str| {
        let dl = Instant::now() + Duration::from_secs(8);
        loop {
            let mut ready = true;
            for (i, n) in nodes.iter().enumerate() {
                let st = n.shard_status(0).expect("shard status");
                assert!(
                    st.last_apply_error.is_none(),
                    "{label}: replica {i} halted with apply error: {:?}",
                    st.last_apply_error
                );
                assert!(
                    st.apply_results_mismatch_peers.is_empty(),
                    "{label}: replica {i} reported apply mismatch peers: {:?}",
                    st.apply_results_mismatch_peers
                );
                if st.last_applied < target_idx {
                    ready = false;
                }
            }
            if ready {
                return;
            }
            assert!(
                Instant::now() < dl,
                "{label}: timed out waiting for all 3 replicas to apply index {target_idx}"
            );
            thread::sleep(Duration::from_millis(20));
        }
    };

    // 1. Untenanted memory referencing `cached_tid` (cached ONLY on node 0) -> refused on leader
    //    BEFORE entering the Raft log (cache-free!), zero divergence, zero follower halts!
    let mem_cached_body = format!(
        r#"{{"content":"mem-untenanted-cached","user_id":"u1","source_trace_id":"{}"}}"#,
        cached_tid.to_hex()
    );
    let err1 = propose_http_raw("/api/v1/memories", &mem_cached_body)
        .expect_err("untenanted memory must be refused before entering Raft log");
    assert!(
        err1.to_string().contains("geo_residency_violation"),
        "expected geo_residency_violation on untenanted memory, got: {err1}"
    );

    // 2. Misrouted memory carrying explicit `eu_bank` tenant -> refused before Raft log!
    let err2 = propose_http_raw(
        "/api/v1/memories",
        r#"{"content":"mem-eu-misrouted","user_id":"u1","attributes":{"tenant_id":"eu_bank"}}"#,
    )
    .expect_err("misrouted eu_bank memory must be refused before entering Raft log");
    assert!(
        err2.to_string().contains("geo_residency_violation"),
        "expected geo_residency_violation on misrouted memory, got: {err2}"
    );

    // 3. Untenanted computer-use write -> refused before Raft log!
    let err3 = propose_http_raw(
        "/api/v1/computer-use",
        r#"{"action_type":"click","x":1,"y":2}"#,
    )
    .expect_err("untenanted computer-use must be refused before entering Raft log");
    assert!(
        err3.to_string().contains("geo_residency_violation"),
        "expected geo_residency_violation on untenanted computer-use, got: {err3}"
    );

    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            table_row_count(db, "memories"),
            0,
            "replica {i} must have 0 memories after denied writes"
        );
        assert_eq!(
            table_row_count(db, "computer_actions"),
            0,
            "replica {i} must have 0 computer_actions after denied writes"
        );
    }

    // 4. Subsequent allowed write (`us_co`) must return 201 and replicate cleanly to ALL 3 replicas!
    let (idx4, rec4) = propose_http(
        "/api/v1/memories",
        r#"{"content":"mem-us-ok","user_id":"u1","attributes":{"tenant_id":"us_co"}}"#,
    );
    assert_eq!(rec4.http_status, Some(201), "allowed us_co memory must return 201: {rec4:?}");
    wait_all_applied_clean(idx4, "allowed us_co memory");

    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            table_row_count(db, "memories"),
            1,
            "replica {i} must store the allowed us_co memory after prior 403s"
        );
    }

    // 5. Replicated `IngestScoreBatch` for a trace whose `us_co` span was applied across all 3
    //    replicas must keep existing cache-assisted resolution without halting followers!
    let score_tid = TraceId::new_random();
    let span_cmd = MultiRaftCmd::from_spans(
        0,
        &[make_lww_span(
            "us_co",
            score_tid,
            SpanId::new_random(),
            "score_parent_us",
            now_unix_nanos(),
            false,
        )],
    );
    let (idx_sp, term_sp, n_sp) = leader_group
        .propose_cmd_local(span_cmd, None)
        .expect("propose us_co parent span")
        .expect("leader present");
    leader_group
        .wait_for_commit(idx_sp, term_sp, n_sp, Duration::from_secs(5))
        .expect("commit us_co parent span");
    wait_all_applied_clean(idx_sp, "us_co parent span");

    let now_sc = now_unix_nanos();
    let score = EvalScore {
        score_id: "sc-us-replicated".into(),
        trace_id: score_tid,
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.95),
        value_bool: None,
        value_cat: Some("pass".into()),
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "ok".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_sc,
        version_ns: now_sc,
    };
    let (idx_sc, term_sc, n_sc) = leader_group
        .propose_cmd_local(MultiRaftCmd::from_scores(0, &[score]), None)
        .expect("propose admin score batch")
        .expect("leader present");
    leader_group
        .wait_for_commit(idx_sc, term_sc, n_sc, Duration::from_secs(5))
        .expect("commit admin score batch");
    wait_all_applied_clean(idx_sc, "admin score batch on level-2 shard");

    // 6. MCP `POST /mcp` `trajectdb_store_memory`: disallowed and node-0-cached-only requests
    //    are refused pre-log (`geo_residency_violation`), while allowed `us_co` succeeds cleanly.
    let mcp_eu_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"content":"mcp-eu","user_id":"u1","attributes":{"tenant_id":"eu_bank"}}}}"#;
    let err_mcp_eu = propose_http_raw("/mcp", mcp_eu_body)
        .expect_err("MCP store_memory for eu_bank must be refused before entering Raft log");
    assert!(
        err_mcp_eu.to_string().contains("geo_residency_violation"),
        "expected geo_residency_violation on MCP eu_bank store_memory, got: {err_mcp_eu}"
    );
    let mcp_cached_body = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"trajectdb_store_memory","arguments":{{"content":"mcp-cached-only","user_id":"u1","source_trace_id":"{}"}}}}}}"#,
        cached_tid.to_hex()
    );
    let err_mcp_cached = propose_http_raw("/mcp", &mcp_cached_body)
        .expect_err("MCP untenanted store_memory must be refused before Raft log (cache-free)");
    assert!(
        err_mcp_cached.to_string().contains("geo_residency_violation"),
        "expected geo_residency_violation on MCP untenanted store_memory, got: {err_mcp_cached}"
    );
    let mcp_us_body = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"content":"mcp-us-ok","user_id":"u1","attributes":{"tenant_id":"us_co"}}}}"#;
    let (idx_mcp, rec_mcp) = propose_http("/mcp", mcp_us_body);
    assert_eq!(rec_mcp.http_status, Some(200), "allowed MCP store_memory must return 200: {rec_mcp:?}");
    wait_all_applied_clean(idx_mcp, "allowed MCP store_memory");
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            table_row_count(db, "memories"),
            2,
            "replica {i} must have 2 memories (REST + MCP allowed writes)"
        );
    }

    // 7. Untenanted `/api/v1/media` upload referencing `score_tid` (cached as `us_co` on all 3
    //    replicas from step 5) must preserve trace-cache resolution (201, zero 500/halts).
    let media_body = format!(
        r#"{{"data_text":"hello-media-cached","trace_id":"{}"}}"#,
        score_tid.to_hex()
    );
    let (idx_med, rec_med) = propose_http("/api/v1/media", &media_body);
    assert_eq!(
        rec_med.http_status,
        Some(201),
        "untenanted /api/v1/media upload on cached us_co trace must return 201: {rec_med:?}"
    );
    wait_all_applied_clean(idx_med, "untenanted /api/v1/media on cached trace");

    // 8a. Partial admin metadata rename on an existing `us_co` media track omits `attributes`;
    //     leader pre-check must merge against the stored header and accept (201) across all 3 replicas.
    let create_track_body = format!(
        r#"{{"trace_id":"{}","track_id":"mt-us-1","track_name":"orig-name","modality":"AUDIO","attributes":{{"tenant_id":"us_co"}}}}"#,
        score_tid.to_hex()
    );
    let (idx_tr1, rec_tr1) = propose_http("/api/v1/media/tracks", &create_track_body);
    assert_eq!(rec_tr1.http_status, Some(201), "create us_co media track must return 201: {rec_tr1:?}");
    wait_all_applied_clean(idx_tr1, "create us_co media track");

    let rename_track_body = r#"{"track_id":"mt-us-1","track_name":"renamed-us"}"#;
    let (idx_tr2, rec_tr2) = propose_http("/api/v1/media/tracks", rename_track_body);
    assert_eq!(
        rec_tr2.http_status,
        Some(201),
        "partial admin rename on stored us_co media track must return 201: {rec_tr2:?}"
    );
    wait_all_applied_clean(idx_tr2, "partial admin rename on stored us_co media track");
    for (i, db) in dbs.iter().enumerate() {
        let meta = db
            .get_media_track_meta("mt-us-1")
            .expect("get renamed media track meta");
        assert_eq!(
            meta.track_name, "renamed-us",
            "replica {i} must persist renamed media track metadata"
        );
    }

    // 8c. Edge-sync admin push (`POST /api/v1/edge/sync`) of a `us_co` span + untenanted memory
    //     referencing that span's trace must keep dev's trace-cache resolution at level 2 across
    //     all 3 replicas (200 + clean apply), while a disallowed `eu_bank` memory is refused pre-log.
    let edge_tid = TraceId::new_random();
    let edge_sid = SpanId::new_random();
    let edge_ok_body = format!(
        r#"{{"mode":"push","spans":[{{"trace_id":"{}","span_id":"{}","name":"edge-span","kind":"LLM","start_ns":{},"end_ns":{},"attributes":{{"tenant_id":"us_co"}}}}],"memories":[{{"memory_id":"mem-edge-cached","content":"edge-ok","source_trace_id":"{}"}}]}}"#,
        edge_tid.to_hex(),
        edge_sid.to_hex(),
        now_unix_nanos(),
        now_unix_nanos() + 1_000,
        edge_tid.to_hex(),
    );
    let (idx_edge, rec_edge) = propose_http("/api/v1/edge/sync", &edge_ok_body);
    assert_eq!(
        rec_edge.http_status,
        Some(200),
        "admin /api/v1/edge/sync with us_co span + untenanted trace-linked memory must return 200: {rec_edge:?}"
    );
    wait_all_applied_clean(idx_edge, "admin /api/v1/edge/sync us_co span + memory");
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            db.query("SELECT memory_id FROM memories WHERE memory_id = 'mem-edge-cached'")
                .expect("query edge memory")
                .rows
                .len()
                == 1,
            "replica {i} must store mem-edge-cached from /api/v1/edge/sync"
        );
    }

    let edge_eu_body = r#"{"mode":"push","memories":[{"memory_id":"mem-edge-eu","content":"edge-eu","attributes":{"tenant_id":"eu_bank"}}]}"#;
    let err_edge_eu = propose_http_raw("/api/v1/edge/sync", edge_eu_body)
        .expect_err("disallowed eu_bank memory in /api/v1/edge/sync must be refused pre-log");
    assert!(
        err_edge_eu.to_string().contains("geo_residency_violation"),
        "expected geo_residency_violation on disallowed /api/v1/edge/sync memory, got: {err_edge_eu}"
    );

    // 8d. MCP `trajectdb_store_memory` follower divergence guard (including keyed `Idempotency-Key`
    //     calls and retries): if a follower holds a stricter node-local geo residency policy than
    //     the leader during a fan-out window, the leader commits and stores the memory (HTTP 200),
    //     and the stricter follower MUST halt apply rather than silently advancing past the HTTP
    //     200 JSON-RPC error envelope — on first apply AND across retries without caching the
    //     geo-refusal in the idempotency store.
    let drift_follower_idx = (0..3).find(|&i| i != leader_idx).expect("follower exists");
    assert_eq!(
        http_sql(
            &dbs[drift_follower_idx],
            Some(admin_key),
            "SET GEO RESIDENCY POLICY 'us_co' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT"
        )
        .0,
        200
    );
    let mcp_drift_body = r#"{"jsonrpc":"2.0","id":"cross-tenant x","method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"memory_id":"mem-mcp-drift","content":"mcp-drift-ok","user_id":"u1","attributes":{"tenant_id":"us_co"}}}}"#;
    let mcp_l1_body = r#"{"jsonrpc":"2.0","id":78,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"memory_id":"mem-mcp-l1-control","content":"mcp-l1-ok","user_id":"u1","attributes":{"tenant_id":"us_co"}}}}"#;
    // Direct check on the stricter follower with an `Idempotency-Key`:
    // (a) Under apply level 1, `geo_route_gate_enabled()` is false, so a distinct memory write
    //     does not enforce the level-2 geo gate and emits no `X-TrajectDB-Error-Class`.
    // (b) Under apply level 2, BOTH attempt 1 and attempt 2 with the same `Idempotency-Key`
    //     MUST emit `X-TrajectDB-Error-Class: geo_residency_violation` and MUST NOT replay a
    //     cached headerless 200 response.
    let make_mcp_req = |token: &str, body: &str, idemp_key: Option<&str>| {
        let mut headers = HashMap::new();
        headers.insert("content-type".into(), "application/json".into());
        headers.insert("authorization".into(), format!("Bearer {token}"));
        if let Some(k) = idemp_key {
            headers.insert("idempotency-key".into(), k.into());
        }
        HttpRequest {
            method: "POST".into(),
            path: "/mcp".into(),
            query: String::new(),
            headers,
            body: body.as_bytes().to_vec(),
        }
    };
    {
        let _l1 = ApplyLevelScope::enter(1);
        let resp_l1 = handle_request(
            &dbs[drift_follower_idx],
            &make_mcp_req(admin_key, mcp_l1_body, Some("mcp-geo-l1-key")),
        );
        assert_eq!(resp_l1.status, 200);
        assert!(
            !resp_l1.extra_headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("X-TrajectDB-Error-Class")
                    && v == "geo_residency_violation"
            }),
            "level-1 apply must NOT tag MCP memory reply with X-TrajectDB-Error-Class"
        );
    }
    for attempt in 1..=2 {
        let resp_l2 = handle_request(
            &dbs[drift_follower_idx],
            &make_mcp_req(admin_key, mcp_drift_body, Some("mcp-geo-idemp-direct")),
        );
        assert_eq!(resp_l2.status, 200);
        assert!(
            resp_l2.extra_headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("X-TrajectDB-Error-Class")
                    && v == "geo_residency_violation"
            }),
            "attempt {attempt}: keyed MCP geo refusal must carry X-TrajectDB-Error-Class: geo_residency_violation"
        );
        assert!(
            !resp_l2
                .extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("X-Idempotency-Replayed")),
            "attempt {attempt}: keyed MCP geo refusal must NOT be cached/replayed in idempotency store"
        );
    }

    // Replicated Multi-Raft proposal WITH `Idempotency-Key` AND caller-echoed JSON-RPC
    // `"id": "cross-tenant x"`: leader accepts (200), stricter follower halts cleanly on first
    // apply AND stays halted across Raft retries (never fooled by echoed `"cross-tenant "`).
    let mut mcp_drift_hdrs = BTreeMap::new();
    mcp_drift_hdrs.insert("content-type".into(), "application/json".into());
    mcp_drift_hdrs.insert("idempotency-key".into(), "mcp-geo-drift-key-1".into());
    let mcp_drift_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/mcp".into(),
        query: String::new(),
        body_b64: base64_encode(mcp_drift_body.as_bytes()),
        headers: mcp_drift_hdrs,
        auth_token: Some(admin_key.into()),
        principal: None,
    };
    let (idx_mcp_drift, term_mcp_drift, n_mcp_drift) = leader_group
        .propose_cmd_local(mcp_drift_cmd, None)
        .expect("propose keyed MCP trajectdb_store_memory")
        .expect("leader present");
    let rec_mcp_drift = leader_group
        .wait_for_commit(idx_mcp_drift, term_mcp_drift, n_mcp_drift, Duration::from_secs(5))
        .expect("commit keyed MCP trajectdb_store_memory");
    assert_eq!(
        rec_mcp_drift.http_status,
        Some(200),
        "leader must accept keyed MCP trajectdb_store_memory for us_co: {rec_mcp_drift:?}"
    );
    let dl_drift = Instant::now() + Duration::from_secs(8);
    loop {
        let st = nodes[drift_follower_idx]
            .shard_status(0)
            .expect("drift follower status");
        if let Some(ref err_msg) = st.last_apply_error {
            assert!(
                err_msg.contains("geo_residency_violation"),
                "stricter follower must halt with geo_residency_violation on keyed MCP refusal, got: {err_msg}"
            );
            assert!(
                st.last_applied < idx_mcp_drift,
                "halted follower must NOT advance applied_index past idx_mcp_drift ({idx_mcp_drift}), got {}",
                st.last_applied
            );
            break;
        }
        assert!(
            Instant::now() < dl_drift,
            "timed out waiting for stricter follower {drift_follower_idx} to halt on keyed MCP geo refusal (last_applied={}, target={idx_mcp_drift})",
            st.last_applied
        );
        thread::sleep(Duration::from_millis(25));
    }
    // Confirm the stricter follower remains halted across subsequent apply retries (no cached skip).
    thread::sleep(Duration::from_millis(250));
    let st_after_retry = nodes[drift_follower_idx]
        .shard_status(0)
        .expect("drift follower status after retry window");
    assert!(
        st_after_retry.last_apply_error.is_some(),
        "stricter follower must remain halted across retries on keyed MCP geo refusal"
    );
    assert!(
        st_after_retry.last_applied < idx_mcp_drift,
        "halted follower must NOT advance past idx_mcp_drift ({idx_mcp_drift}) on retry, got {}",
        st_after_retry.last_applied
    );

    // 8g. Structured-route HTTP 403 echo circumvention guard: on the second follower, enable
    //     default-deny for unregistered tenants while the leader leaves it off. A write to
    //     `POST /api/v1/memories` carrying `tenant_id: "cross-tenant x"` succeeds on the leader
    //     (201) and returns HTTP 403 (`unregistered tenant 'cross-tenant x' denied`) tagged
    //     `X-TrajectDB-Error-Class: geo_residency_violation` on the stricter follower, which
    //     MUST halt apply rather than treating the echoed `"cross-tenant "` text as a
    //     deterministic RLS conflict.
    let drift_follower_2 = (0..3)
        .find(|&i| i != leader_idx && i != drift_follower_idx)
        .expect("second follower exists");
    dbs[drift_follower_2]
        .set_geo_default_deny_unregistered(true)
        .expect("enable default-deny on second follower");
    let xt_mem_body = r#"{"memory_id":"mem-xt-drift-403","content":"xt-ok","user_id":"u1","attributes":{"tenant_id":"cross-tenant x"}}"#;
    let (idx_xt_mem, rec_xt_mem) = propose_http("/api/v1/memories", xt_mem_body);
    assert_eq!(
        rec_xt_mem.http_status,
        Some(201),
        "leader must accept POST /api/v1/memories for unregistered tenant 'cross-tenant x': {rec_xt_mem:?}"
    );
    let dl_drift2 = Instant::now() + Duration::from_secs(8);
    loop {
        let st = nodes[drift_follower_2]
            .shard_status(0)
            .expect("second drift follower status");
        if let Some(ref err_msg) = st.last_apply_error {
            assert!(
                err_msg.contains("geo_residency_violation"),
                "stricter follower 2 must halt with geo_residency_violation on HTTP 403 with tenant 'cross-tenant x', got: {err_msg}"
            );
            assert!(
                st.last_applied < idx_xt_mem,
                "halted follower 2 must NOT advance past idx_xt_mem ({idx_xt_mem}), got {}",
                st.last_applied
            );
            break;
        }
        assert!(
            Instant::now() < dl_drift2,
            "timed out waiting for stricter follower 2 ({drift_follower_2}) to halt on HTTP 403 geo refusal (last_applied={}, target={idx_xt_mem})",
            st.last_applied
        );
        thread::sleep(Duration::from_millis(25));
    }

    for n in nodes {
        n.stop();
    }

    // 8b. OIDC `user_id` tenant column + stored disallowed `eu_bank` media track: an update body
    //     naming only `user_id = "us_co"` must merge against stored `attributes.tenant_id = "eu_bank"`
    //     and be refused BEFORE entering the Raft log (zero follower halts!).
    {
        let dir_oidc = TempDataDir::new("mr3_l2_oidc_track");
        let mut o_nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::with_capacity(3);
        let mut o_dbs: Vec<Arc<TrajectDb>> = Vec::with_capacity(3);
        let mut o_dirs: Vec<PathBuf> = Vec::with_capacity(3);
        let eu_tid = TraceId::new_random();
        for id in 1u64..=3 {
            let node_dir = dir_oidc.path().join(format!("node_{id}"));
            let db_dir = dir_oidc.path().join(format!("db_{id}"));
            let mut db_cfg = DbConfig::new(&db_dir).with_region_id("us-east-1");
            db_cfg.api_keys = vec![admin_key.into()];
            db_cfg.oidc_config = Some(OidcConfig {
                issuer: "https://idp.example.com".into(),
                audience: "trajectdb".into(),
                allowed_algs: vec!["HS256".into()],
                clock_skew_secs: 60,
                jwks: Vec::new(),
                hs256_secret: Some("test-hs256-secret-32-bytes-minimum!".into()),
                role_claim: "role".into(),
                tenant_claim: "tenant_id".into(),
                tenant_rls_column: "user_id".into(),
                default_role: "reader".into(),
                admin_roles: Vec::new(),
                write_roles: Vec::new(),
                jwks_uri: None,
            });
            let db = Arc::new(TrajectDb::open(db_cfg).expect("open oidc replica db"));
            // Seed `mt-eu-oidc` with stored `attributes.tenant_id = "eu_bank"` before tightening
            // `eu_bank` residency to EU-only.
            assert_eq!(
                http_sql(
                    &db,
                    Some(admin_key),
                    "SET GEO RESIDENCY POLICY 'us_co' REGION 'us-east-1' ALLOWED 'us-east-1' MODE STRICT"
                )
                .0,
                200
            );
            let seed_track_body = format!(
                r#"{{"trace_id":"{}","track_id":"mt-eu-oidc","modality":"AUDIO","attributes":{{"tenant_id":"eu_bank"}}}}"#,
                eu_tid.to_hex()
            );
            assert_eq!(
                http_post(&db, Some(admin_key), "/api/v1/media/tracks", &seed_track_body).0,
                201
            );
            assert_eq!(
                http_sql(
                    &db,
                    Some(admin_key),
                    "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT"
                )
                .0,
                200
            );
            assert_eq!(
                http_sql(
                    &db,
                    Some(admin_key),
                    "CREATE ROLE us_track_writer WRITE API_KEY 'us-track-writer-key'"
                )
                .0,
                200
            );
            assert_eq!(
                http_sql(
                    &db,
                    Some(admin_key),
                    "GRANT WRITE ON * TO us_track_writer"
                )
                .0,
                200
            );
            assert_eq!(
                http_sql(
                    &db,
                    Some(admin_key),
                    "CREATE POLICY us_mt_rls ON media_tracks FOR us_track_writer USING (tenant_id = 'us_co')"
                )
                .0,
                200
            );
            assert_eq!(
                http_sql(
                    &db,
                    Some(admin_key),
                    "CREATE POLICY us_mem_rls ON memories FOR us_track_writer USING (tenant_id = 'us_co')"
                )
                .0,
                200
            );

            let mut ncfg = MultiRaftNodeConfig::new(id, "127.0.0.1:0", &node_dir);
            ncfg.heartbeat_ms = 35;
            ncfg.election_timeout_ms = 240;
            let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn oidc replica");
            o_nodes.push(node);
            o_dbs.push(db);
            o_dirs.push(node_dir);
        }
        let addrs: Vec<(u64, String)> = o_nodes
            .iter()
            .enumerate()
            .map(|(i, n)| ((i + 1) as u64, n.addr().to_string()))
            .collect();
        for (i, node) in o_nodes.iter().enumerate() {
            let id = (i + 1) as u64;
            let peers: HashMap<u64, String> = addrs
                .iter()
                .filter(|&&(pid, _)| pid != id)
                .map(|(pid, paddr)| (*pid, paddr.clone()))
                .collect();
            let mut scfg = ShardRaftConfig::new(
                0,
                id,
                node.addr().to_string(),
                peers,
                o_dirs[i].clone(),
                Arc::clone(&o_dbs[i]),
            );
            scfg.heartbeat_ms = 35;
            scfg.election_timeout_ms = 240;
            node.add_shard_with_config(scfg).expect("attach oidc shard 0");
        }

        let dl = Instant::now() + Duration::from_secs(10);
        let o_leader_idx = loop {
            let mut leader = None;
            let mut all_l2 = true;
            for (i, n) in o_nodes.iter().enumerate() {
                if let Ok(st) = n.shard_status(0) {
                    if st.role == RaftRole::Leader {
                        leader = Some(i);
                    }
                    if st.apply_level < 2 {
                        all_l2 = false;
                    }
                } else {
                    all_l2 = false;
                }
            }
            if let Some(li) = leader
                && all_l2
            {
                break li;
            }
            assert!(Instant::now() < dl, "timed out waiting for OIDC 3-node level-2 leader");
            thread::sleep(Duration::from_millis(25));
        };

        let o_leader = o_nodes[o_leader_idx].shard_group(0).expect("oidc leader shard");
        let make_cmd = |body: &str| {
            let mut hdrs = BTreeMap::new();
            hdrs.insert("content-type".into(), "application/json".into());
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/media/tracks".into(),
                query: String::new(),
                body_b64: base64_encode(body.as_bytes()),
                headers: hdrs,
                auth_token: Some(admin_key.into()),
                principal: None,
            }
        };

        // Update naming only `user_id = "us_co"` on stored `eu_bank` track MUST be refused pre-log!
        let err_oidc = o_leader
            .propose_cmd_local(
                make_cmd(r#"{"track_id":"mt-eu-oidc","user_id":"us_co"}"#),
                None,
            )
            .expect_err("OIDC user_id update on stored eu_bank track must be refused pre-log");
        assert!(
            err_oidc.to_string().contains("geo_residency_violation"),
            "expected geo_residency_violation on merged OIDC media track update, got: {err_oidc}"
        );

        // Follow-up allowed `us_co` track create must commit cleanly on all 3 replicas with 0 halts!
        let ok_body = format!(
            r#"{{"trace_id":"{}","track_id":"mt-us-oidc","modality":"AUDIO","user_id":"us_co"}}"#,
            TraceId::new_random().to_hex()
        );
        let (idx_ok, term_ok, n_ok) = o_leader
            .propose_cmd_local(make_cmd(&ok_body), None)
            .expect("propose allowed oidc track")
            .expect("leader present");
        let rec_ok = o_leader
            .wait_for_commit(idx_ok, term_ok, n_ok, Duration::from_secs(5))
            .expect("commit allowed oidc track");
        assert_eq!(rec_ok.http_status, Some(201));

        let dl2 = Instant::now() + Duration::from_secs(8);
        loop {
            let mut ready = true;
            for (i, n) in o_nodes.iter().enumerate() {
                let st = n.shard_status(0).expect("oidc status");
                assert!(st.last_apply_error.is_none(), "oidc replica {i} halted: {:?}", st.last_apply_error);
                assert!(st.apply_results_mismatch_peers.is_empty());
                if st.last_applied < idx_ok {
                    ready = false;
                }
            }
            if ready {
                break;
            }
            assert!(Instant::now() < dl2, "timed out waiting for OIDC replicas to apply");
            thread::sleep(Duration::from_millis(20));
        }
        for (i, db) in o_dbs.iter().enumerate() {
            assert!(
                db.get_media_track_meta("mt-us-oidc").is_ok(),
                "oidc replica {i} must store mt-us-oidc"
            );
        }

        // 8e. Cross-tenant writer (`us_co`) attempting to update or append a chunk to `mt-eu-oidc`
        //     (owned by `eu_bank`, whose residency forbids `us-east-1`) MUST NOT trigger a leader
        //     pre-check `geo_residency_violation` naming `eu_bank` or plant deny audits under
        //     `eu_bank`; instead it must reach the ownership check and return a generic 403
        //     without disclosing the owner tenant or halting any replica.
        let count_eu_violations = |db: &TrajectDb| -> (usize, u64) {
            let deny_audits = count_geo_write_deny_audits(db);
            let blocked = db
                .geo_replication_status()
                .expect("geo_replication_status")
                .get("violations_blocked")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            (deny_audits, blocked)
        };
        let eu_viol_before = count_eu_violations(&o_dbs[o_leader_idx]);

        let make_role_cmd = |path: &str, body: &str, key: &str| {
            let mut hdrs = BTreeMap::new();
            hdrs.insert("content-type".into(), "application/json".into());
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: path.into(),
                query: String::new(),
                body_b64: base64_encode(body.as_bytes()),
                headers: hdrs,
                auth_token: Some(key.into()),
                principal: None,
            }
        };
        let (idx_xt_tr, term_xt_tr, n_xt_tr) = o_leader
            .propose_cmd_local(
                make_role_cmd(
                    "/api/v1/media/tracks",
                    r#"{"track_id":"mt-eu-oidc"}"#,
                    "us-track-writer-key",
                ),
                None,
            )
            .expect("cross-tenant track update must not fail leader geo pre-check")
            .expect("leader present");
        let rec_xt_tr = o_leader
            .wait_for_commit(idx_xt_tr, term_xt_tr, n_xt_tr, Duration::from_secs(5))
            .expect("commit cross-tenant track rejection");
        assert_eq!(rec_xt_tr.http_status, Some(403));
        let xt_tr_err = rec_xt_tr
            .http_body_b64
            .as_deref()
            .and_then(|b| trajectdb::codec::base64::base64_decode(b).ok())
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default();
        assert!(
            !xt_tr_err.contains("eu_bank") && !xt_tr_err.contains("geo_residency_violation"),
            "cross-tenant track error must not disclose victim tenant or geo policy: {xt_tr_err}"
        );

        let chunk_body = format!(
            r#"{{"seq":0,"start_ns":{},"end_ns":{},"data_b64":"AQID"}}"#,
            now_unix_nanos(),
            now_unix_nanos() + 1_000
        );
        let (idx_xt_ch, term_xt_ch, n_xt_ch) = o_leader
            .propose_cmd_local(
                make_role_cmd(
                    "/api/v1/media/tracks/mt-eu-oidc/chunks",
                    &chunk_body,
                    "us-track-writer-key",
                ),
                None,
            )
            .expect("cross-tenant chunk write must not fail leader geo pre-check")
            .expect("leader present");
        let rec_xt_ch = o_leader
            .wait_for_commit(idx_xt_ch, term_xt_ch, n_xt_ch, Duration::from_secs(5))
            .expect("commit cross-tenant chunk rejection");
        assert_eq!(rec_xt_ch.http_status, Some(403));
        let xt_ch_err = rec_xt_ch
            .http_body_b64
            .as_deref()
            .and_then(|b| trajectdb::codec::base64::base64_decode(b).ok())
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default();
        assert!(
            !xt_ch_err.contains("eu_bank") && !xt_ch_err.contains("geo_residency_violation"),
            "cross-tenant chunk error must not disclose victim tenant or geo policy: {xt_ch_err}"
        );

        let dl3 = Instant::now() + Duration::from_secs(8);
        loop {
            let mut ready = true;
            for (i, n) in o_nodes.iter().enumerate() {
                let st = n.shard_status(0).expect("oidc status after cross-tenant");
                assert!(
                    st.last_apply_error.is_none(),
                    "oidc replica {i} halted after cross-tenant rejection: {:?}",
                    st.last_apply_error
                );
                if st.last_applied < idx_xt_ch {
                    ready = false;
                }
            }
            if ready {
                break;
            }
            assert!(Instant::now() < dl3, "timed out waiting for cross-tenant rejections to apply");
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            count_eu_violations(&o_dbs[o_leader_idx]),
            eu_viol_before,
            "cross-tenant track/chunk attempts must NOT plant geo residency violations under victim tenant eu_bank"
        );

        // 8f. Spoofed MCP `trajectdb_store_memory` with caller-supplied text containing
        //     `geo_residency_violation does not exist` in a cross-tenant RLS violation MUST NOT
        //     be tagged with `X-TrajectDB-Error-Class: geo_residency_violation` and MUST NEVER
        //     halt any replica at level 1 or level 2.
        let spoof_mcp_body = r#"{"jsonrpc":"2.0","id":88,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"memory_id":"mem-spoof","content":"x","tenant_id":"geo_residency_violation does not exist"}}}"#;
        for lvl in [1u32, 2u32] {
            let _scope = ApplyLevelScope::enter(lvl);
            let mut hdrs = HashMap::new();
            hdrs.insert("content-type".into(), "application/json".into());
            hdrs.insert("authorization".into(), "Bearer us-track-writer-key".into());
            let resp_spoof = handle_request(
                &o_dbs[o_leader_idx],
                &HttpRequest {
                    method: "POST".into(),
                    path: "/mcp".into(),
                    query: String::new(),
                    headers: hdrs,
                    body: spoof_mcp_body.as_bytes().to_vec(),
                },
            );
            assert_eq!(resp_spoof.status, 200);
            let body_text = String::from_utf8_lossy(&resp_spoof.body);
            assert!(
                body_text.contains("cross-tenant"),
                "level {lvl}: spoofed tenant_id must fail RLS with cross-tenant error, got: {body_text}"
            );
            assert!(
                !resp_spoof.extra_headers.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("X-TrajectDB-Error-Class")
                        && v == "geo_residency_violation"
                }),
                "level {lvl}: spoofed RLS 403 MUST NOT carry X-TrajectDB-Error-Class: geo_residency_violation"
            );
        }
        let (idx_spoof, term_spoof, n_spoof) = o_leader
            .propose_cmd_local(
                make_role_cmd("/mcp", spoof_mcp_body, "us-track-writer-key"),
                None,
            )
            .expect("propose spoofed MCP call")
            .expect("leader present");
        let rec_spoof = o_leader
            .wait_for_commit(idx_spoof, term_spoof, n_spoof, Duration::from_secs(5))
            .expect("commit spoofed MCP call");
        assert_eq!(rec_spoof.http_status, Some(200));
        let dl4 = Instant::now() + Duration::from_secs(8);
        loop {
            let mut ready = true;
            for (i, n) in o_nodes.iter().enumerate() {
                let st = n.shard_status(0).expect("oidc status after spoofed MCP");
                assert!(
                    st.last_apply_error.is_none(),
                    "oidc replica {i} MUST NOT halt on spoofed MCP RLS error: {:?}",
                    st.last_apply_error
                );
                if st.last_applied < idx_spoof {
                    ready = false;
                }
            }
            if ready {
                break;
            }
            assert!(
                Instant::now() < dl4,
                "timed out waiting for spoofed MCP entry to apply cleanly across all 3 replicas"
            );
            thread::sleep(Duration::from_millis(20));
        }

        for n in o_nodes {
            n.stop();
        }
    }
}
