//! Comprehensive Live End-to-End Integration Suite for TrajectDB v1.11.0 Wave 2B:
//! HTTP REST API, 5 Built-In MCP Tools, CLI `verify-compliance` Subcommand,
//! Strict RBAC / Superuser / Cross-Tenant Isolation / Secret Redaction / Sandbox Guardrails,
//! and Live Zero-Dep Python 3 + TypeScript/Node.js SDK Verification.


use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::proofs::HybridPqVerifyingKey;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::security::compliance::{verify_compliance_bundle, ComplianceEvidenceBundle};
use trajectdb::security::tee_attestation::{TeeAttestationBundle, TeePlatform};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::external_lake::ExternalAccessPolicy;
use trajectdb::storage::iceberg::{
    append_iceberg_v2_data_local, export_iceberg_v2_local, write_iceberg_v2_position_deletes_local,
    IcebergPositionDelete,
};
use trajectdb::{DbConfig, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v111_http_{tag}_{}_{seq}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

// =================================================================================================
// Minimal HTTP/1.1 & MCP Client Helpers
// =================================================================================================

fn raw_http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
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
            let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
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
    (status, head, body_bytes)
}

fn http_json(
    addr: &str,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: Option<&str>,
) -> (u16, String, JsonValue) {
    let mut hdrs: Vec<(&str, &str)> = Vec::new();
    if body.is_some() {
        hdrs.push(("Content-Type", "application/json"));
    }
    let bearer;
    if let Some(k) = api_key {
        bearer = format!("Bearer {k}");
        hdrs.push(("Authorization", &bearer));
    }
    let bytes_body = body.map(|s| s.as_bytes()).unwrap_or(&[]);
    let (status, _head, resp_bytes) = raw_http_request(addr, method, path, &hdrs, bytes_body);
    let text = String::from_utf8_lossy(&resp_bytes).to_string();
    let parsed = json::parse(&text).unwrap_or_else(|e| {
        panic!("invalid JSON on {method} {path} (status {status}): {e}: {text}")
    });
    (status, text, parsed)
}

fn mcp_call(addr: &str, api_key: Option<&str>, method: &str, params: &str) -> (u16, JsonValue) {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let (st, _, parsed) = http_json(addr, "POST", "/mcp", api_key, Some(&body));
    (st, parsed)
}

fn mcp_tool_call(
    addr: &str,
    api_key: Option<&str>,
    tool: &str,
    arguments: &str,
) -> (u16, bool, String) {
    let params = format!(r#"{{"name":"{tool}","arguments":{arguments}}}"#);
    let (st, parsed) = mcp_call(addr, api_key, "tools/call", &params);
    let res = parsed
        .get("result")
        .unwrap_or_else(|| panic!("MCP missing result for tool {tool}: {parsed:?}"));
    let is_err = res.get("isError").and_then(|v| v.as_bool()).unwrap_or(false);
    let text = res
        .get("content")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    (st, is_err, text)
}

fn setup_rbac_roles(db: &TrajectDb) {
    // Non-superuser admin (`can_admin: true`, `is_superuser: false`)
    db.create_role(RoleDef {
        role_name: "ops_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("ops_admin", Some("key_ops_admin"))
        .unwrap();

    // Tenant A (`acme`) writer
    db.create_role(RoleDef {
        role_name: "acme_writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("acme_writer", Some("key_acme_writer"))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "rls_acme_writer".into(),
        table_name: "*".into(),
        role_name: "acme_writer".into(),
        filter_column: "tenant_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // Tenant A (`acme`) read-only
    db.create_role(RoleDef {
        role_name: "acme_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("acme_reader", Some("key_acme_reader"))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "rls_acme_reader".into(),
        table_name: "*".into(),
        role_name: "acme_reader".into(),
        filter_column: "tenant_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // Tenant B (`beta`) writer
    db.create_role(RoleDef {
        role_name: "beta_writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("beta_writer", Some("key_beta_writer"))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "rls_beta_writer".into(),
        table_name: "*".into(),
        role_name: "beta_writer".into(),
        filter_column: "tenant_id".into(),
        filter_value: "beta".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

struct SeededLakeFixtures {
    lake_root: PathBuf,
    users_pq: PathBuf,
    outside_pq: PathBuf,
    ice_dir: PathBuf,
    snap1_id: i64,
    snap2_id: i64,
}

fn seed_external_lake_fixtures(base_dir: &std::path::Path) -> SeededLakeFixtures {
    let lake_root = base_dir.join("lake");
    let outside_dir = base_dir.join("outside_secret");
    fs::create_dir_all(&lake_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let users_pq = lake_root.join("crm_users.parquet");
    let user_cols = vec!["user_id".to_string(), "tier".to_string(), "score".to_string()];
    let user_rows = vec![
        vec![
            JsonValue::String("u_alice".into()),
            JsonValue::String("enterprise".into()),
            JsonValue::Int(95),
        ],
        vec![
            JsonValue::String("u_bob".into()),
            JsonValue::String("starter".into()),
            JsonValue::Int(40),
        ],
        vec![
            JsonValue::String("u_carol".into()),
            JsonValue::String("enterprise".into()),
            JsonValue::Int(88),
        ],
    ];
    write_zstd_parquet_file(&users_pq, &user_cols, &user_rows).unwrap();

    let outside_pq = outside_dir.join("secret.parquet");
    write_zstd_parquet_file(&outside_pq, &user_cols, &user_rows).unwrap();

    let ice_dir = lake_root.join("iceberg_evals");
    let ice_cols = vec!["user_id".to_string(), "verdict".to_string(), "grade".to_string()];
    let snap1_rows = vec![
        vec![
            JsonValue::String("u_alice".into()),
            JsonValue::String("pass".into()),
            JsonValue::Int(100),
        ],
        vec![
            JsonValue::String("u_bob".into()),
            JsonValue::String("fail".into()),
            JsonValue::Int(30),
        ],
    ];
    let exp1 = export_iceberg_v2_local(&ice_dir, "iceberg_evals", &ice_cols, &snap1_rows).unwrap();
    let snap2_rows = vec![vec![
        JsonValue::String("u_carol".into()),
        JsonValue::String("pass".into()),
        JsonValue::Int(92),
    ]];
    let exp2 =
        append_iceberg_v2_data_local(&ice_dir, "iceberg_evals", &ice_cols, &snap2_rows).unwrap();
    let _exp3 = write_iceberg_v2_position_deletes_local(
        &ice_dir,
        &[IcebergPositionDelete {
            file_path: exp1.data_file_path.clone(),
            pos: 1,
        }],
    )
    .unwrap();

    SeededLakeFixtures {
        lake_root,
        users_pq,
        outside_pq,
        ice_dir,
        snap1_id: exp1.snapshot_id,
        snap2_id: exp2.snapshot_id,
    }
}

// =================================================================================================
// TEST 1: Compliance Report HTTP + Offline ML-DSA-65/Ed25519 Verify + RBAC + CLI `verify-compliance`
// =================================================================================================

#[test]
fn test_v111_http_01_compliance_report_offline_pq_rbac_and_cli() {
    let dir = temp_dir("compliance");
    let master_secret = [0x4Bu8; 32];
    let named_secret = [0x8Cu8; 32];
    let ring = KeyRing::new(1, master_secret);
    ring.register_named_key("eu_pii", named_secret).unwrap();

    let mut cfg = DbConfig::new(&dir)
        .with_region_id("us-east-1")
        .with_run_crypto_post_on_open(true);
    cfg.key_ring = Some(ring);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();
    setup_rbac_roles(&db);

    let vk = db.attestation_verifying_key().unwrap();
    db.set_tee_attestation_bundle(Some(TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        b"synthetic-tdx-quote-v111-http".to_vec(),
        vk.to_bytes(),
        b"v111-http-nonce".to_vec(),
    )));

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // 1. Fetch public verifying key from `/api/v1/security/attestation-key` (allowed for authenticated reader)
    let (st_ak, _, ak_json) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/security/attestation-key",
        Some("key_acme_reader"),
        None,
    );
    assert_eq!(st_ak, 200);
    let offline_vk = HybridPqVerifyingKey::from_json_value(&ak_json).unwrap();
    assert_eq!(offline_vk, vk);

    // 2. Superuser calls `GET /api/v1/security/compliance-report` -> full offline-verifiable PQ bundle!
    let (st_cr, raw_cr, cr_json) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/security/compliance-report",
        Some("key_super"),
        None,
    );
    assert_eq!(st_cr, 200, "compliance report failed: {raw_cr}");
    assert_eq!(cr_json.get("all_passed"), Some(&JsonValue::Bool(true)));
    assert_eq!(cr_json.get("primitives_tested"), Some(&JsonValue::Int(11)));
    assert_eq!(cr_json.get("passed_count"), Some(&JsonValue::Int(11)));
    assert_eq!(
        cr_json.get("signature_scheme").and_then(|v| v.as_str()),
        Some("ML-DSA-65+Ed25519")
    );
    assert_eq!(
        cr_json
            .get("report_digest")
            .and_then(|v| v.as_str())
            .map(|s| s.len()),
        Some(64)
    );

    let bundle_val = cr_json.get("bundle").expect("missing bundle field");
    let bundle = ComplianceEvidenceBundle::from_json_value(bundle_val).unwrap();
    assert!(bundle.crypto_self_test.all_passed);
    assert!(bundle.security_posture.tde_enabled);
    assert!(bundle.security_posture.rls_enabled);
    assert!(!bundle.security_posture.tee_attestation_verified);
    assert!(
        verify_compliance_bundle(&bundle, &offline_vk).unwrap(),
        "compliance report bundle MUST verify 100% offline with ML-DSA-65+Ed25519 key"
    );

    // Tamper 1 field -> offline verify MUST return false!
    let mut tampered = bundle.clone();
    tampered.security_posture.geo_residency_policies_count += 1;
    assert!(!verify_compliance_bundle(&tampered, &offline_vk).unwrap());

    // Zero-secret hygiene check on raw HTTP response!
    let master_hex = hex_encode(&master_secret);
    let named_hex = hex_encode(&named_secret);
    assert!(!raw_cr.contains(&master_hex), "master key leaked in HTTP!");
    assert!(!raw_cr.contains(&named_hex), "named KMS key leaked in HTTP!");
    assert!(!raw_cr.contains("secret_key"), "secret_key label leaked!");

    // 3. Strict RBAC: unauthenticated -> 401, non-superuser `ops_admin` -> 403, tenant -> 403!
    let (st_unauth, _, _) =
        http_json(&srv.addr, "GET", "/api/v1/security/compliance-report", None, None);
    assert_eq!(st_unauth, 401);
    let (st_ops, _, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/security/compliance-report",
        Some("key_ops_admin"),
        None,
    );
    assert_eq!(st_ops, 403);
    let (st_tenant, _, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/security/compliance-report",
        Some("key_acme_writer"),
        None,
    );
    assert_eq!(st_tenant, 403);

    // 4. Live CLI `trajectdb verify-compliance --url ... --api-key ...`
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let cli_ok = std::process::Command::new(bin)
        .args([
            "verify-compliance",
            "--url",
            &format!("http://{}", srv.addr),
            "--api-key",
            "key_super",
            "--json",
        ])
        .output()
        .expect("run trajectdb verify-compliance");
    assert!(
        cli_ok.status.success(),
        "CLI verify-compliance failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cli_ok.stdout),
        String::from_utf8_lossy(&cli_ok.stderr)
    );
    let cli_json = json::parse(String::from_utf8_lossy(&cli_ok.stdout).trim()).unwrap();
    assert_eq!(cli_json.get("all_passed"), Some(&JsonValue::Bool(true)));

    // Non-superuser key MUST fail with non-zero exit code!
    let cli_denied = std::process::Command::new(bin)
        .args([
            "verify-compliance",
            "--url",
            &format!("http://{}", srv.addr),
            "--api-key",
            "key_acme_writer",
        ])
        .output()
        .expect("run trajectdb verify-compliance denied");
    assert!(!cli_denied.status.success());

    // Human-readable output (without --json) also exits 0 and reports PASS!
    let cli_human = std::process::Command::new(bin)
        .args([
            "verify-compliance",
            "--url",
            &format!("http://{}", srv.addr),
            "--api-key",
            "key_super",
        ])
        .output()
        .expect("run trajectdb verify-compliance human");
    assert!(cli_human.status.success());
    let human_out = String::from_utf8_lossy(&cli_human.stdout);
    assert!(human_out.contains("PASS (all_passed=true)"), "{human_out}");
    assert!(human_out.contains("ML-DSA-65+Ed25519"), "{human_out}");

    // Verify new v1.11.0 CLI flags on `serve` & `coordinator` (`--region-id`, `--run-crypto-post`,
    // `--coordinator-memory-limit-mb`, `--broadcast-join-threshold-mb`)!
    let serve_help = std::process::Command::new(bin)
        .args(["serve", "--help"])
        .output()
        .expect("run trajectdb serve --help");
    assert!(serve_help.status.success());
    let serve_help_s = String::from_utf8_lossy(&serve_help.stdout);
    assert!(serve_help_s.contains("--region-id"), "{serve_help_s}");
    assert!(serve_help_s.contains("--run-crypto-post"), "{serve_help_s}");

    let bad_region = std::process::Command::new(bin)
        .args(["serve", "--region-id", "INVALID_REGION!!"])
        .output()
        .expect("run trajectdb serve invalid region");
    assert!(!bad_region.status.success());

    let coord_help = std::process::Command::new(bin)
        .args(["coordinator", "--help"])
        .output()
        .expect("run trajectdb coordinator --help");
    assert!(coord_help.status.success());
    let coord_help_s = String::from_utf8_lossy(&coord_help.stdout);
    assert!(
        coord_help_s.contains("--coordinator-memory-limit-mb"),
        "{coord_help_s}"
    );
    assert!(
        coord_help_s.contains("--broadcast-join-threshold-mb"),
        "{coord_help_s}"
    );

    let bad_coord_mem = std::process::Command::new(bin)
        .args([
            "coordinator",
            "--shards",
            "0=http://127.0.0.1:4318",
            "--coordinator-memory-limit-mb",
            "0",
        ])
        .output()
        .expect("run trajectdb coordinator bad mem limit");
    assert!(!bad_coord_mem.status.success());

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 2: Rollup MVs, Stream Sources, Outbound CDC Sinks (Redacted + destination-host validation), & Geo-Residency HTTP
// =================================================================================================

#[test]
fn test_v111_http_02_rollups_streaming_cdc_geo_residency_and_rbac() {
    let dir = temp_dir("rollups_stream_geo");
    let ring = KeyRing::new(1, [0x61u8; 32]);
    let mut cfg = DbConfig::new(&dir).with_region_id("us-east-1");
    cfg.key_ring = Some(ring);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();
    setup_rbac_roles(&db);

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // ── A. Incremental O(1) Rollup Materialized Views ──
    let create_rollup_body = r#"{
        "name": "acme_sla",
        "bucket_secs": 60,
        "group_by": ["model"],
        "metrics": [
            "COUNT",
            "SUM(cost_usd)",
            "MIN(duration_ms)",
            "MAX(duration_ms)",
            "AVG(duration_ms)",
            "DDSKETCH(duration_ms)",
            "HLL(trace_id)"
        ],
        "max_groups": 5000
    }"#;

    // Read-only tenant cannot create rollup -> 403!
    let (st_ro, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/streaming/rollups",
        Some("key_acme_reader"),
        Some(create_rollup_body),
    );
    assert_eq!(st_ro, 403);

    // Tenant A cannot spoof tenant_id="beta" -> 403!
    let (st_spoof, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/streaming/rollups",
        Some("key_acme_writer"),
        Some(r#"{"name":"spoof","bucket_secs":60,"group_by":["model"],"metrics":["COUNT"],"tenant_id":"beta"}"#),
    );
    assert_eq!(st_spoof, 403);

    // Tenant A creates `acme_sla` -> 201 (auto-bound to tenant_id="acme")!
    let (st_cr, raw_cr, cr_val) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/streaming/rollups",
        Some("key_acme_writer"),
        Some(create_rollup_body),
    );
    assert_eq!(st_cr, 201, "create rollup failed: {raw_cr}");
    assert_eq!(
        cr_val.get("tenant_id").and_then(|v| v.as_str()),
        Some("acme")
    );

    // Tenant A lists -> sees `acme_sla`; Tenant B lists -> sees 0!
    let (st_la, _, la_val) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/streaming/rollups",
        Some("key_acme_reader"),
        None,
    );
    assert_eq!(st_la, 200);
    assert_eq!(la_val.get("count"), Some(&JsonValue::Int(1)));

    let (st_lb, _, lb_val) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/streaming/rollups",
        Some("key_beta_writer"),
        None,
    );
    assert_eq!(st_lb, 200);
    assert_eq!(lb_val.get("count"), Some(&JsonValue::Int(0)));

    // Ingest 20 spans for `acme` via HTTP inside one 60s bucket!
    let bucket_base_ns: u64 = 1_760_000_040_000_000_000;
    let mut span_objs = Vec::new();
    for i in 0..20u64 {
        let model = if i % 2 == 0 { "gpt-5" } else { "claude-4" };
        let dur_ms = 20 + i * 5;
        let start_ns = bucket_base_ns + i * 1_000_000;
        let end_ns = start_ns + dur_ms * 1_000_000;
        let cost = if i % 2 == 0 { 0.10 } else { 0.05 };
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        span_objs.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm_step","kind":"LLM","model":"{model}","start_ns":{start_ns},"end_ns":{end_ns},"cost_usd":{cost},"attributes":{{"tenant_id":"acme"}}}}"#
        ));
    }
    let batch_body = format!("[{}]", span_objs.join(","));
    let (st_ing, raw_ing, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/spans/batch",
        Some("key_acme_writer"),
        Some(&batch_body),
    );
    assert_eq!(st_ing, 201, "ingest spans failed: {raw_ing}");

    // Query `GET /api/v1/streaming/rollups/acme_sla/query` as Tenant A reader -> exact O(1) parity!
    let q_path = format!(
        "/api/v1/streaming/rollups/acme_sla/query?start_ns={bucket_base_ns}&end_ns={}",
        bucket_base_ns + 60_000_000_000
    );
    let (st_qr, raw_qr, qr_val) = http_json(
        &srv.addr,
        "GET",
        &q_path,
        Some("key_acme_reader"),
        None,
    );
    assert_eq!(st_qr, 200, "query rollup failed: {raw_qr}");
    assert_eq!(qr_val.get("row_count"), Some(&JsonValue::Int(2)));
    let rows = qr_val.get("rows").and_then(|v| v.as_array()).unwrap();
    let gpt_row = rows
        .iter()
        .find(|r| r.get("model").and_then(|v| v.as_str()) == Some("gpt-5"))
        .expect("missing gpt-5 rollup row");
    assert_eq!(gpt_row.get("count"), Some(&JsonValue::Int(10)));
    let sum_cost = gpt_row.get("sum_cost_usd").and_then(|v| v.as_f64()).unwrap();
    assert!((sum_cost - 1.0).abs() < 1e-6, "got sum_cost={sum_cost}");
    assert!(gpt_row.get("quantiles_duration_ms_p95").and_then(|v| v.as_f64()).is_some());
    assert!(gpt_row.get("uniq_trace_id").and_then(|v| v.as_u64()).unwrap_or(0) >= 8);

    // Strict cross-tenant RBAC: Tenant B querying OR dropping Tenant A's rollup -> 403!
    let (st_cross_q, _, _) = http_json(
        &srv.addr,
        "GET",
        &q_path,
        Some("key_beta_writer"),
        None,
    );
    assert_eq!(st_cross_q, 403);
    let (st_cross_d, _, _) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/streaming/rollups/acme_sla",
        Some("key_beta_writer"),
        None,
    );
    assert_eq!(st_cross_d, 403);
    let (st_ro_d, _, _) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/streaming/rollups/acme_sla",
        Some("key_acme_reader"),
        None,
    );
    assert_eq!(st_ro_d, 403);

    // Tenant A drops its own rollup -> 200!
    let (st_del, _, del_val) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/streaming/rollups/acme_sla",
        Some("key_acme_writer"),
        None,
    );
    assert_eq!(st_del, 200);
    assert_eq!(del_val.get("dropped"), Some(&JsonValue::Bool(true)));

    // ── B. Stream Sources & Outbound CDC Sinks (Admin-Only + Secret Redaction + destination-host validation) ──
    let kafka_secret = "ultra-secret-kafka-pw-9988";
    let webhook_hmac = "ultra-secret-webhook-hmac-7766";
    let secret_hdr_val = "Bearer ultra-secret-hdr-5544";

    let src_body = format!(
        r#"{{
            "source_id": "kafka_http_1",
            "tenant_id": "acme",
            "payload_format": "otlp_json",
            "kind": {{
                "type": "kafka",
                "brokers": ["broker.example.com:9092"],
                "topic": "agent.spans.v1",
                "partitions": [0, 1],
                "consumer_group": "tdb-http-cg",
                "use_tls": true,
                "sasl_plain": {{"username": "tdb_user", "password": "{kafka_secret}"}}
            }}
        }}"#
    );
    let (st_s_deny, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/streaming/sources",
        Some("key_acme_writer"),
        Some(&src_body),
    );
    assert_eq!(st_s_deny, 403);

    let (st_s_ok, raw_s_ok, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/streaming/sources",
        Some("key_super"),
        Some(&src_body),
    );
    assert_eq!(st_s_ok, 201, "register source failed: {raw_s_ok}");
    assert!(!raw_s_ok.contains(kafka_secret), "Kafka secret leaked in POST response!");
    assert!(raw_s_ok.contains("[REDACTED]"));

    // destination-host validation rejection even if caller injects `allow_private_endpoints_for_test: true`!
    let (st_ssrf_src, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/streaming/sources",
        Some("key_super"),
        Some(r#"{"source_id":"evil_ssrf","kind":{"type":"kafka","brokers":["127.0.0.1:9092"],"topic":"t","allow_private_endpoints_for_test":true}}"#),
    );
    assert!(st_ssrf_src == 400 || st_ssrf_src == 403, "expected SSRF rejection, got {st_ssrf_src}");

    let (st_ls_ok, raw_ls_ok, ls_val) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/streaming/sources",
        Some("key_super"),
        None,
    );
    assert_eq!(st_ls_ok, 200);
    assert_eq!(ls_val.get("count"), Some(&JsonValue::Int(1)));
    assert!(!raw_ls_ok.contains(kafka_secret), "Kafka secret leaked in GET sources!");

    let sink_body = format!(
        r#"{{
            "sink_id": "webhook_http_1",
            "tenant_id": "acme",
            "batch_size": 50,
            "target": {{
                "type": "webhook",
                "url": "https://hooks.example.com/tdb/cdc",
                "hmac_secret": "{webhook_hmac}",
                "secret_headers": {{"Authorization": "{secret_hdr_val}"}}
            }}
        }}"#
    );
    let (st_cdc_deny, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/streaming/cdc-sinks",
        Some("key_acme_writer"),
        Some(&sink_body),
    );
    assert_eq!(st_cdc_deny, 403);
    let (st_cdc_list_deny, _, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/streaming/cdc-sinks",
        Some("key_acme_writer"),
        None,
    );
    assert_eq!(st_cdc_list_deny, 403);
    let (st_cdc_stats_deny, _, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/streaming/cdc-sinks/stats",
        Some("key_acme_writer"),
        None,
    );
    assert_eq!(st_cdc_stats_deny, 403);

    let (st_cdc_ok, raw_cdc_ok, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/streaming/cdc-sinks",
        Some("key_super"),
        Some(&sink_body),
    );
    assert_eq!(st_cdc_ok, 201, "register cdc sink failed: {raw_cdc_ok}");
    assert!(!raw_cdc_ok.contains(webhook_hmac), "Webhook HMAC leaked!");
    assert!(!raw_cdc_ok.contains(secret_hdr_val), "Secret header leaked!");
    assert!(raw_cdc_ok.contains("[REDACTED]"));

    // destination-host validation metadata endpoint rejection on webhook CDC sink!
    let (st_ssrf_cdc, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/streaming/cdc-sinks",
        Some("key_super"),
        Some(r#"{"sink_id":"evil_cdc","target":{"type":"webhook","url":"http://169.254.169.254/latest/meta-data/","allow_private_endpoints_for_test":true}}"#),
    );
    assert!(st_ssrf_cdc == 400 || st_ssrf_cdc == 403, "expected webhook SSRF rejection, got {st_ssrf_cdc}");

    let (st_stats_ok, raw_stats_ok, stats_val) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/streaming/cdc-sinks/stats",
        Some("key_super"),
        None,
    );
    assert_eq!(st_stats_ok, 200);
    assert_eq!(stats_val.get("sink_count"), Some(&JsonValue::Int(1)));
    assert!(!raw_stats_ok.contains(webhook_hmac));
    assert!(!raw_stats_ok.contains(secret_hdr_val));

    let (st_ds, _, ds_val) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/streaming/sources/kafka_http_1",
        Some("key_super"),
        None,
    );
    assert_eq!(st_ds, 200);
    assert_eq!(ds_val.get("dropped"), Some(&JsonValue::Bool(true)));
    let (st_dc, _, dc_val) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/streaming/cdc-sinks/webhook_http_1",
        Some("key_super"),
        None,
    );
    assert_eq!(st_dc, 200);
    assert_eq!(dc_val.get("dropped"), Some(&JsonValue::Bool(true)));

    // ── C. Cross-Region Geo-Residency Policy + Fail-Closed EU Ingest Rejection Over HTTP ──
    let eu_pol = r#"{"tenant_id":"eu-corp","home_region":"eu-west-1","mode":"strict_pinned","compliance_tags":["GDPR","EU-AI-ACT"],"require_tls":true}"#;
    let global_pol = r#"{"tenant_id":"global-corp","home_region":"eu-west-1","mode":"active_active","replica_regions":["us-east-1","ap-south-1"]}"#;

    // Non-superuser `ops_admin` and tenant writer CANNOT set geo policies -> 403!
    let (st_g_ops, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/cluster/geo/policies",
        Some("key_ops_admin"),
        Some(eu_pol),
    );
    assert_eq!(st_g_ops, 403);
    let (st_g_ten, _, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/cluster/geo/policies",
        Some("key_acme_writer"),
        None,
    );
    assert_eq!(st_g_ten, 403);
    let (st_gs_ten, _, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/cluster/geo/status",
        Some("key_acme_writer"),
        None,
    );
    assert_eq!(st_gs_ten, 403);

    // Superuser registers both policies -> 201!
    let (st_eu_set, raw_eu_set, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/cluster/geo/policies",
        Some("key_super"),
        Some(eu_pol),
    );
    assert_eq!(st_eu_set, 201, "set eu geo policy failed: {raw_eu_set}");
    let (st_gl_set, raw_gl_set, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/cluster/geo/policies",
        Some("key_super"),
        Some(global_pol),
    );
    assert_eq!(st_gl_set, 201, "set global geo policy failed: {raw_gl_set}");

    // Fail-closed EU ingest rejection on this `us-east-1` node over HTTP -> 403 `geo_residency_violation`!
    let eu_span = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"eu_forbidden","kind":"LLM","attributes":{{"org_id":"eu-corp"}}}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    let (st_eu_ing, raw_eu_ing, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/spans",
        Some("key_super"),
        Some(&eu_span),
    );
    assert_eq!(
        st_eu_ing, 403,
        "EU span on us-east-1 node MUST be rejected with 403, got {st_eu_ing}: {raw_eu_ing}"
    );
    assert!(
        raw_eu_ing.contains("geo_residency_violation"),
        "expected geo_residency_violation error message, got: {raw_eu_ing}"
    );

    // Authorized `global-corp` span succeeds on `us-east-1` -> 201!
    let global_span = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"global_ok","kind":"LLM","attributes":{{"org_id":"global-corp"}}}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    let (st_gl_ing, raw_gl_ing, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/spans",
        Some("key_super"),
        Some(&global_span),
    );
    assert_eq!(st_gl_ing, 201, "global-corp ingest failed: {raw_gl_ing}");

    // Geo status reflects live policy count, violation blocked count, and valid audit chain!
    // Non-superuser `ops_admin` MUST be denied cluster-wide geo status -> 403!
    let (st_geo_ops_deny, _, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/cluster/geo/status",
        Some("key_ops_admin"),
        None,
    );
    assert_eq!(st_geo_ops_deny, 403);
    let (st_geo_st, _, geo_st) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/cluster/geo/status",
        Some("key_super"),
        None,
    );
    assert_eq!(st_geo_st, 200);
    assert_eq!(
        geo_st.get("local_region").and_then(|v| v.as_str()),
        Some("us-east-1")
    );
    assert_eq!(geo_st.get("policies_count"), Some(&JsonValue::Int(2)));
    assert!(geo_st.get("violations_blocked").and_then(|v| v.as_u64()).unwrap_or(0) >= 1);
    assert_eq!(geo_st.get("audit_chain_valid"), Some(&JsonValue::Bool(true)));

    // Superuser deletes `eu-corp` policy -> 200!
    let (st_geo_del, _, geo_del) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/cluster/geo/policies/eu-corp",
        Some("key_super"),
        None,
    );
    assert_eq!(st_geo_del, 200);
    assert_eq!(geo_del.get("dropped"), Some(&JsonValue::Bool(true)));

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 3: Zero-ETL External Parquet & Iceberg v2 Lakehouse HTTP + Time-Travel + Sandbox + RBAC
// =================================================================================================

#[test]
fn test_v111_http_03_external_lakehouse_parquet_iceberg_sandbox_and_rbac() {
    let dir = temp_dir("external_lake_http");
    let db_dir = dir.join("db");
    fs::create_dir_all(&db_dir).unwrap();
    let fx = seed_external_lake_fixtures(&dir);

    let ring = KeyRing::new(1, [0x72u8; 32]);
    let mut cfg = DbConfig::new(&db_dir)
        .with_region_id("us-east-1")
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&fx.lake_root));
    cfg.key_ring = Some(ring);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();
    setup_rbac_roles(&db);

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // Non-admin CANNOT register external tables -> 403!
    let reg_pq_body = format!(
        r#"{{"name":"acme_crm","format":"PARQUET","location":"file://{}","tenant_id":"acme"}}"#,
        fx.users_pq.display()
    );
    let (st_reg_deny, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/external-tables",
        Some("key_acme_writer"),
        Some(&reg_pq_body),
    );
    assert_eq!(st_reg_deny, 403);

    // Superuser registers Parquet + Iceberg v2 tables for tenant `acme` -> 201!
    let (st_reg1, raw_reg1, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/external-tables",
        Some("key_super"),
        Some(&reg_pq_body),
    );
    assert_eq!(st_reg1, 201, "register parquet table failed: {raw_reg1}");

    let reg_ice_body = format!(
        r#"{{"name":"acme_evals","format":"ICEBERG","location":"file://{}","tenant_id":"acme"}}"#,
        fx.ice_dir.display()
    );
    let (st_reg2, raw_reg2, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/external-tables",
        Some("key_super"),
        Some(&reg_ice_body),
    );
    assert_eq!(st_reg2, 201, "register iceberg table failed: {raw_reg2}");

    // Tenant-scoped listing: `acme` sees 2 tables; `beta` sees 0 tables!
    let (st_la, _, la) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/lake/external-tables",
        Some("key_acme_reader"),
        None,
    );
    assert_eq!(st_la, 200);
    assert_eq!(la.get("count"), Some(&JsonValue::Int(2)));

    let (st_lb, _, lb) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/lake/external-tables",
        Some("key_beta_writer"),
        None,
    );
    assert_eq!(st_lb, 200);
    assert_eq!(lb.get("count"), Some(&JsonValue::Int(0)));

    // Registered Parquet query with projection + limit as tenant `acme` -> 200!
    let (st_pq, raw_pq, pq_val) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("key_acme_reader"),
        Some(r#"{"table_name":"acme_crm","projection":["user_id","tier"],"limit":2}"#),
    );
    assert_eq!(st_pq, 200, "registered parquet query failed: {raw_pq}");
    assert_eq!(pq_val.get("row_count"), Some(&JsonValue::Int(2)));
    assert_eq!(
        pq_val.get("columns").and_then(|v| v.as_array()).map(|a| a.len()),
        Some(2)
    );

    // Registered Iceberg v2 query: latest (position-deleted u_bob -> 2 rows) vs snap2 (3 rows) vs snap1 (2 rows)!
    let (st_i_lat, _, i_lat) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("key_acme_reader"),
        Some(r#"{"table_name":"acme_evals"}"#),
    );
    assert_eq!(st_i_lat, 200);
    assert_eq!(i_lat.get("row_count"), Some(&JsonValue::Int(2)));

    let (st_i_s2, _, i_s2) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("key_acme_reader"),
        Some(&format!(
            r#"{{"table_name":"acme_evals","time_travel":{{"snapshot_id":{}}}}}"#,
            fx.snap2_id
        )),
    );
    assert_eq!(st_i_s2, 200);
    assert_eq!(i_s2.get("row_count"), Some(&JsonValue::Int(3)));

    // Cross-tenant registered table query -> 403!
    let (st_cross, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("key_beta_writer"),
        Some(r#"{"table_name":"acme_crm"}"#),
    );
    assert_eq!(st_cross, 403);

    // Raw-URI query: non-admin MUST get 403! Superuser succeeds!
    let raw_pq_query = format!(
        r#"{{"format":"parquet","location":"file://{}"}}"#,
        fx.users_pq.display()
    );
    let (st_raw_deny, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("key_acme_writer"),
        Some(&raw_pq_query),
    );
    assert_eq!(st_raw_deny, 403);

    let (st_raw_ok, raw_raw_ok, raw_ok_val) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("key_super"),
        Some(&raw_pq_query),
    );
    assert_eq!(st_raw_ok, 200, "admin raw parquet query failed: {raw_raw_ok}");
    assert_eq!(raw_ok_val.get("row_count"), Some(&JsonValue::Int(3)));

    // Sandbox traversal & outside-root rejection!
    let (st_trav, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("key_super"),
        Some(r#"{"format":"parquet","location":"../../etc/passwd"}"#),
    );
    assert!(st_trav == 400 || st_trav == 403, "expected traversal rejection, got {st_trav}");

    let (st_outside, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("key_super"),
        Some(&format!(
            r#"{{"format":"parquet","location":"file://{}"}}"#,
            fx.outside_pq.display()
        )),
    );
    assert_eq!(st_outside, 403, "outside-root parquet must fail closed with 403");

    // Non-admin cannot drop external table -> 403; superuser drops cleanly -> 200!
    let (st_drop_deny, _, _) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/lake/external-tables/acme_crm?tenant_id=acme",
        Some("key_acme_writer"),
        None,
    );
    assert_eq!(st_drop_deny, 403);

    let (st_drop_ok, _, drop_val) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/lake/external-tables/acme_crm?tenant_id=acme",
        Some("key_super"),
        None,
    );
    assert_eq!(st_drop_ok, 200);
    assert_eq!(drop_val.get("dropped"), Some(&JsonValue::Bool(true)));
    assert!(fx.users_pq.exists(), "DROP EXTERNAL TABLE must never delete data files");

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 4: All 5 New MCP Tools via Real `POST /mcp` JSON-RPC (Superuser + Non-Admin RBAC Rejection)
// =================================================================================================

#[test]
fn test_v111_mcp_04_all_five_tools_and_rbac() {
    let dir = temp_dir("mcp_v111");
    let db_dir = dir.join("db");
    fs::create_dir_all(&db_dir).unwrap();
    let fx = seed_external_lake_fixtures(&dir);

    let ring = KeyRing::new(1, [0x83u8; 32]);
    let mut cfg = DbConfig::new(&db_dir)
        .with_region_id("us-east-1")
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&fx.lake_root));
    cfg.key_ring = Some(ring);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();
    setup_rbac_roles(&db);

    // Seed an external table for `acme` + a credentialed stream source & CDC sink for pipeline listing
    db.register_external_lake_table(
        "acme",
        "mcp_evals",
        trajectdb::storage::external_lake::ExternalTableFormat::Iceberg,
        &format!("file://{}", fx.ice_dir.display()),
        false,
        BTreeMap::new(),
    )
    .unwrap();
    let mcp_kafka_pw = "mcp-kafka-secret-111";
    let mcp_cdc_hmac = "mcp-cdc-hmac-secret-222";
    db.register_stream_source(trajectdb::streaming::kafka_nats::StreamSourceDef {
        source_id: "mcp_src_1".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: trajectdb::streaming::kafka_nats::PayloadFormat::OtlpJson,
        kind: trajectdb::streaming::kafka_nats::StreamSourceKind::Kafka {
            brokers: vec!["broker.example.com:9092".into()],
            topic: "mcp.spans".into(),
            partitions: vec![0],
            consumer_group: "mcp-cg".into(),
            sasl_plain: Some(trajectdb::streaming::kafka_nats::KafkaSaslPlain {
                username: "mcp_u".into(),
                password: trajectdb::streaming::SecretString::new(mcp_kafka_pw),
            }),
            use_tls: true,
            tls_server_name: None,
            timeout_ms: 5_000,
            allow_private_endpoints_for_test: false,
        },
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.register_cdc_sink(trajectdb::streaming::cdc_sink::CdcSinkDef {
        sink_id: "mcp_sink_1".into(),
        tenant_id: "acme".into(),
        target: trajectdb::streaming::cdc_sink::CdcSinkTarget::Webhook {
            url: "https://hooks.example.com/mcp".into(),
            hmac_secret: Some(trajectdb::streaming::SecretString::new(mcp_cdc_hmac)),
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            timeout_ms: 5_000,
            max_retries: 3,
            initial_backoff_ms: 50,
            allow_private_endpoints_for_test: false,
        },
        batch_size: 100,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // 1. `tools/list` contains all 5 new v1.11.0 tools!
    let (st_list, list_resp) = mcp_call(&srv.addr, Some("key_super"), "tools/list", "{}");
    assert_eq!(st_list, 200);
    let tools = list_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .unwrap();
    let tool_names: HashSet<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
        .collect();
    for expected in [
        "verify_compliance",
        "manage_rollup_view",
        "query_external_lake",
        "manage_geo_residency",
        "list_streaming_pipelines",
    ] {
        assert!(
            tool_names.contains(expected),
            "MCP tools/list missing '{expected}'"
        );
    }

    // 2. MCP `verify_compliance`: superuser OK, non-superuser `ops_admin` & tenant DENIED!
    let (_, is_err_c, txt_c) = mcp_tool_call(&srv.addr, Some("key_super"), "verify_compliance", "{}");
    assert!(!is_err_c, "MCP verify_compliance failed: {txt_c}");
    let c_val = json::parse(&txt_c).unwrap();
    assert_eq!(c_val.get("all_passed"), Some(&JsonValue::Bool(true)));

    let (_, is_err_c_ops, _) =
        mcp_tool_call(&srv.addr, Some("key_ops_admin"), "verify_compliance", "{}");
    assert!(is_err_c_ops, "non-superuser ops_admin must be denied MCP verify_compliance");
    let (_, is_err_c_ten, _) =
        mcp_tool_call(&srv.addr, Some("key_acme_writer"), "verify_compliance", "{}");
    assert!(is_err_c_ten, "tenant must be denied MCP verify_compliance");

    // 3. MCP `manage_rollup_view` (create -> list -> query -> cross-tenant deny -> drop)
    let (_, err_mc, txt_mc) = mcp_tool_call(
        &srv.addr,
        Some("key_acme_writer"),
        "manage_rollup_view",
        r#"{"action":"create","name":"mcp_mv","bucket_secs":60,"group_by":["model"],"metrics":["COUNT","SUM(cost_usd)"]}"#,
    );
    assert!(!err_mc, "MCP manage_rollup_view create failed: {txt_mc}");

    let (_, err_ml, txt_ml) = mcp_tool_call(
        &srv.addr,
        Some("key_acme_reader"),
        "manage_rollup_view",
        r#"{"action":"list"}"#,
    );
    assert!(!err_ml, "MCP manage_rollup_view list failed: {txt_ml}");
    assert_eq!(json::parse(&txt_ml).unwrap().get("count"), Some(&JsonValue::Int(1)));

    let (_, err_mq_cross, _) = mcp_tool_call(
        &srv.addr,
        Some("key_beta_writer"),
        "manage_rollup_view",
        r#"{"action":"query","name":"mcp_mv"}"#,
    );
    assert!(err_mq_cross, "cross-tenant MCP rollup query must fail closed");

    let (_, err_mq_ok, txt_mq_ok) = mcp_tool_call(
        &srv.addr,
        Some("key_acme_reader"),
        "manage_rollup_view",
        r#"{"action":"query","name":"mcp_mv"}"#,
    );
    assert!(!err_mq_ok, "MCP manage_rollup_view query failed: {txt_mq_ok}");

    let (_, err_md_ok, txt_md_ok) = mcp_tool_call(
        &srv.addr,
        Some("key_acme_writer"),
        "manage_rollup_view",
        r#"{"action":"drop","name":"mcp_mv"}"#,
    );
    assert!(!err_md_ok, "MCP manage_rollup_view drop failed: {txt_md_ok}");
    assert_eq!(
        json::parse(&txt_md_ok).unwrap().get("dropped"),
        Some(&JsonValue::Bool(true))
    );

    // 4. MCP `query_external_lake` (registered table tenant-isolated + raw URI admin-only)
    let (_, err_lq_ok, txt_lq_ok) = mcp_tool_call(
        &srv.addr,
        Some("key_acme_reader"),
        "query_external_lake",
        &format!(r#"{{"table_name":"mcp_evals","snapshot_id":{}}}"#, fx.snap1_id),
    );
    assert!(!err_lq_ok, "MCP query_external_lake registered table failed: {txt_lq_ok}");
    assert_eq!(
        json::parse(&txt_lq_ok).unwrap().get("row_count"),
        Some(&JsonValue::Int(2))
    );

    let (_, err_lq_cross, _) = mcp_tool_call(
        &srv.addr,
        Some("key_beta_writer"),
        "query_external_lake",
        r#"{"table_name":"mcp_evals"}"#,
    );
    assert!(err_lq_cross, "cross-tenant MCP query_external_lake must fail closed");

    let raw_uri_args = format!(
        r#"{{"format":"parquet","location":"file://{}"}}"#,
        fx.users_pq.display()
    );
    let (_, err_lq_raw_ten, _) = mcp_tool_call(
        &srv.addr,
        Some("key_acme_writer"),
        "query_external_lake",
        &raw_uri_args,
    );
    assert!(err_lq_raw_ten, "non-admin MCP raw-URI query_external_lake must fail closed");

    let (_, err_lq_raw_adm, txt_lq_raw_adm) = mcp_tool_call(
        &srv.addr,
        Some("key_super"),
        "query_external_lake",
        &raw_uri_args,
    );
    assert!(!err_lq_raw_adm, "superuser MCP raw-URI query_external_lake failed: {txt_lq_raw_adm}");
    assert_eq!(
        json::parse(&txt_lq_raw_adm).unwrap().get("row_count"),
        Some(&JsonValue::Int(3))
    );

    // 5. MCP `manage_geo_residency` (set/list/status/delete + RBAC)
    let (_, err_geo_ten, _) = mcp_tool_call(
        &srv.addr,
        Some("key_acme_writer"),
        "manage_geo_residency",
        r#"{"action":"list"}"#,
    );
    assert!(err_geo_ten, "non-admin must be denied manage_geo_residency");

    let (_, err_geo_ops_set, _) = mcp_tool_call(
        &srv.addr,
        Some("key_ops_admin"),
        "manage_geo_residency",
        r#"{"action":"set","tenant_id":"mcp-eu","home_region":"eu-west-1"}"#,
    );
    assert!(err_geo_ops_set, "non-superuser ops_admin must be denied manage_geo_residency(set)");

    let (_, err_geo_set, txt_geo_set) = mcp_tool_call(
        &srv.addr,
        Some("key_super"),
        "manage_geo_residency",
        r#"{"action":"set","tenant_id":"mcp-eu","home_region":"eu-west-1","mode":"strict_pinned"}"#,
    );
    assert!(!err_geo_set, "MCP manage_geo_residency set failed: {txt_geo_set}");

    let (_, err_geo_st_ops, _) = mcp_tool_call(
        &srv.addr,
        Some("key_ops_admin"),
        "manage_geo_residency",
        r#"{"action":"status"}"#,
    );
    assert!(
        err_geo_st_ops,
        "non-superuser ops_admin must be denied manage_geo_residency(status) "
    );

    let (_, err_geo_st, txt_geo_st) = mcp_tool_call(
        &srv.addr,
        Some("key_super"),
        "manage_geo_residency",
        r#"{"action":"status"}"#,
    );
    assert!(!err_geo_st, "MCP manage_geo_residency status failed: {txt_geo_st}");
    assert_eq!(
        json::parse(&txt_geo_st).unwrap().get("policies_count"),
        Some(&JsonValue::Int(1))
    );

    let (_, err_geo_del, _) = mcp_tool_call(
        &srv.addr,
        Some("key_super"),
        "manage_geo_residency",
        r#"{"action":"delete","tenant_id":"mcp-eu"}"#,
    );
    assert!(!err_geo_del);

    // 6. MCP `list_streaming_pipelines` (secret-redacted + admin-only)
    let (_, err_sp_ten, _) = mcp_tool_call(
        &srv.addr,
        Some("key_acme_writer"),
        "list_streaming_pipelines",
        "{}",
    );
    assert!(err_sp_ten, "non-admin must be denied MCP list_streaming_pipelines");

    let (_, err_sp_ok, txt_sp_ok) = mcp_tool_call(
        &srv.addr,
        Some("key_super"),
        "list_streaming_pipelines",
        "{}",
    );
    assert!(!err_sp_ok, "MCP list_streaming_pipelines failed: {txt_sp_ok}");
    assert!(!txt_sp_ok.contains(mcp_kafka_pw), "Kafka pw leaked via MCP!");
    assert!(!txt_sp_ok.contains(mcp_cdc_hmac), "CDC HMAC leaked via MCP!");
    let sp_val = json::parse(&txt_sp_ok).unwrap();
    assert_eq!(sp_val.get("sources_count"), Some(&JsonValue::Int(1)));
    assert_eq!(sp_val.get("cdc_sinks_count"), Some(&JsonValue::Int(1)));

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 5: Live Python 3 + Live TypeScript/Node.js SDK E2E Calling EVERY New v1.11.0 Method
// =================================================================================================

#[test]
fn test_v111_sdk_05_live_python_and_typescript_all_methods() {
    let dir = temp_dir("py_ts_v111");
    let db_dir = dir.join("db");
    fs::create_dir_all(&db_dir).unwrap();
    let fx = seed_external_lake_fixtures(&dir);

    let ring = KeyRing::new(1, [0x94u8; 32]);
    let mut cfg = DbConfig::new(&db_dir)
        .with_region_id("us-east-1")
        .with_run_crypto_post_on_open(true)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&fx.lake_root));
    cfg.key_ring = Some(ring);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let bucket_base_ns: u64 = 1_760_000_040_000_000_000;

    // ── A. Live Python 3 SDK (`sdk/python/trajectdb.py`) calling ALL 20 new v1.11.0 methods ──
    let py_script = format!(
        r#"
import json, sys
sys.path.insert(0, r"{py_dir}")
from trajectdb import TrajectClient

base_url = "http://{addr}"
pq_uri = "file://{pq_path}"
ice_uri = "file://{ice_path}"
snap2_id = {snap2_id}
base_ns = {bucket_base_ns}

with TrajectClient(base_url=base_url, api_key="key_super") as c:
    # 1. verify_compliance
    comp = c.verify_compliance()
    assert comp["all_passed"] is True and comp["primitives_tested"] == 11, comp
    assert comp["signature_scheme"] == "ML-DSA-65+Ed25519", comp
    assert comp["bundle"]["security_posture"]["tde_enabled"] is True

    # 2-5. Rollup MV CRUD + O(1) query
    rv = c.create_rollup_view(
        "py_sla",
        bucket_secs=60,
        group_by=["model"],
        metrics=["COUNT", "SUM(cost_usd)", "DDSKETCH(duration_ms)", "HLL(trace_id)"],
        max_groups=1000,
    )
    assert rv["status"] == "created", rv
    rl = c.list_rollup_views()
    assert rl["count"] >= 1 and any(v["name"] == "py_sla" for v in rl["views"]), rl

    c.ingest_spans([
        {{
            "trace_id": "a" * 32,
            "span_id": "1" * 16,
            "name": "py_step",
            "kind": "LLM",
            "model": "gpt-5",
            "start_ns": base_ns + 1_000_000,
            "end_ns": base_ns + 41_000_000,
            "cost_usd": 0.25,
        }},
        {{
            "trace_id": "b" * 32,
            "span_id": "2" * 16,
            "name": "py_step",
            "kind": "LLM",
            "model": "gpt-5",
            "start_ns": base_ns + 2_000_000,
            "end_ns": base_ns + 82_000_000,
            "cost_usd": 0.75,
        }},
    ])
    rq = c.query_rollup_view("py_sla", start_ns=base_ns, end_ns=base_ns + 60_000_000_000)
    assert rq["row_count"] == 1 and rq["rows"][0]["count"] == 2, rq
    assert abs(rq["rows"][0]["sum_cost_usd"] - 1.0) < 1e-6, rq
    rd = c.drop_rollup_view("py_sla")
    assert rd["dropped"] is True, rd

    # 6-8. Stream Sources CRUD + secret redaction
    py_k_pw = "py-kafka-secret-pw"
    ss_reg = c.register_stream_source(
        "py_kafka_1",
        {{
            "type": "kafka",
            "brokers": ["broker.example.com:9092"],
            "topic": "py.spans",
            "sasl_plain": {{"username": "u", "password": py_k_pw}},
        }},
        tenant_id="acme",
        payload_format="otlp_json",
    )
    assert py_k_pw not in json.dumps(ss_reg), ss_reg
    ss_list = c.list_stream_sources()
    assert ss_list["count"] == 1 and py_k_pw not in json.dumps(ss_list), ss_list
    ss_drop = c.drop_stream_source("py_kafka_1")
    assert ss_drop["dropped"] is True, ss_drop

    # 9-12. Outbound CDC Sinks CRUD + stats + secret redaction
    py_hmac = "py-webhook-hmac-secret"
    cdc_reg = c.register_cdc_sink(
        "py_cdc_1",
        {{
            "type": "webhook",
            "url": "https://hooks.example.com/py",
            "hmac_secret": py_hmac,
        }},
        tenant_id="acme",
        batch_size=50,
    )
    assert py_hmac not in json.dumps(cdc_reg), cdc_reg
    cdc_list = c.list_cdc_sinks()
    assert cdc_list["count"] == 1 and py_hmac not in json.dumps(cdc_list), cdc_list
    cdc_st = c.cdc_sink_stats()
    assert cdc_st["sink_count"] == 1 and py_hmac not in json.dumps(cdc_st), cdc_st
    cdc_drop = c.drop_cdc_sink("py_cdc_1")
    assert cdc_drop["dropped"] is True, cdc_drop

    # 13-16. Geo-Residency Policies + Status
    gp = c.set_geo_residency_policy(
        "py-eu",
        "eu-west-1",
        mode="strict_pinned",
        compliance_tags=["GDPR"],
        require_tls=True,
    )
    assert gp["policy"]["tenant_id"] == "py-eu", gp
    gpl = c.list_geo_residency_policies()
    assert gpl["count"] == 1, gpl
    gst = c.geo_replication_status()
    assert gst["local_region"] == "us-east-1" and gst["policies_count"] == 1, gst
    gdel = c.delete_geo_residency_policy("py-eu")
    assert gdel["dropped"] is True, gdel

    # 17-20. Zero-ETL External Lakehouse Federation
    et = c.create_external_table("py_evals", "ICEBERG", ice_uri, tenant_id="default")
    assert et["table"]["name"] == "py_evals", et
    etl = c.list_external_tables()
    assert any(t["name"] == "py_evals" for t in etl["tables"]), etl
    eq_reg = c.query_external_lake(table_name="py_evals", snapshot_id=snap2_id, limit=10)
    assert eq_reg["row_count"] == 3, eq_reg
    eq_raw = c.query_external_lake(format="parquet", location=pq_uri, projection=["user_id"], limit=2)
    assert eq_raw["row_count"] == 2 and eq_raw["columns"] == ["user_id"], eq_raw
    edrop = c.drop_external_table("py_evals")
    assert edrop["dropped"] is True, edrop

print("PY_V111_SDK_OK")
"#,
        py_dir = manifest_dir.join("sdk/python").display(),
        addr = srv.addr,
        pq_path = fx.users_pq.display(),
        ice_path = fx.ice_dir.display(),
        snap2_id = fx.snap2_id,
        bucket_base_ns = bucket_base_ns,
    );
    let py_out = std::process::Command::new("python3")
        .arg("-c")
        .arg(&py_script)
        .output()
        .expect("run python3");
    assert!(
        py_out.status.success(),
        "Python v1.11.0 SDK E2E failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&py_out.stdout),
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert!(String::from_utf8_lossy(&py_out.stdout).contains("PY_V111_SDK_OK"));

    // ── B. Live TypeScript SDK (`node --experimental-strip-types`) calling ALL 20 new methods ──
    let ts_path = manifest_dir.join("sdk/typescript/trajectdb.ts");
    let ts_script = format!(
        r#"
import {{ TrajectDB }} from "file://{ts_path}";
const c = new TrajectDB({{ baseUrl: "http://{addr}", apiKey: "key_super" }});
const pqUri = "file://{pq_path}";
const iceUri = "file://{ice_path}";
const snap1Id = "{snap1_id}";
const baseNs = "{bucket_base_ns}";
const endNs = "{bucket_end_ns}";

try {{
  // 1. verifyCompliance
  const comp = await c.verifyCompliance();
  const safeJson = (v) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() : x));
  if (comp.all_passed !== true || comp.primitives_tested !== 11) {{
    throw new Error("verifyCompliance: " + safeJson(comp));
  }}

  // 2-5. Rollup MVs
  const rv = await c.createRollupView("ts_sla", {{
    bucket_secs: 60,
    group_by: ["model"],
    metrics: ["COUNT", "SUM(cost_usd)", "DDSKETCH(duration_ms)"],
    max_groups: 500,
  }});
  if (rv.status !== "created") throw new Error("createRollupView");
  const rl = await c.listRollupViews();
  if (Number(rl.count) < 1) throw new Error("listRollupViews");
  const rq = await c.queryRollupView("ts_sla", {{ start_ns: baseNs, end_ns: endNs }});
  if (!Array.isArray(rq.columns)) throw new Error("queryRollupView");
  const rd = await c.dropRollupView("ts_sla");
  if (rd.dropped !== true) throw new Error("dropRollupView");

  // 6-8. Stream Sources
  const tsPw = "ts-kafka-secret-pw";
  const ssReg = await c.registerStreamSource("ts_kafka_1", {{
    type: "kafka",
    brokers: ["broker.example.com:9092"],
    topic: "ts.spans",
    sasl_plain: {{ username: "u", password: tsPw }},
  }}, {{ tenant_id: "acme", payload_format: "otlp_json" }});
  if (safeJson(ssReg).includes(tsPw)) throw new Error("stream source secret leaked");
  const ssList = await c.listStreamSources();
  if (Number(ssList.count) !== 1) throw new Error("listStreamSources");
  const ssDrop = await c.dropStreamSource("ts_kafka_1");
  if (ssDrop.dropped !== true) throw new Error("dropStreamSource");

  // 9-12. CDC Sinks
  const tsHmac = "ts-webhook-hmac-secret";
  const cdcReg = await c.registerCdcSink("ts_cdc_1", {{
    type: "webhook",
    url: "https://hooks.example.com/ts",
    hmac_secret: tsHmac,
  }}, {{ tenant_id: "acme", batch_size: 25 }});
  if (safeJson(cdcReg).includes(tsHmac)) throw new Error("cdc sink secret leaked");
  const cdcList = await c.listCdcSinks();
  if (Number(cdcList.count) !== 1) throw new Error("listCdcSinks");
  const cdcSt = await c.cdcSinkStats();
  if (Number(cdcSt.sink_count) !== 1) throw new Error("cdcSinkStats");
  const cdcDrop = await c.dropCdcSink("ts_cdc_1");
  if (cdcDrop.dropped !== true) throw new Error("dropCdcSink");

  // 13-16. Geo-Residency
  const gp = await c.setGeoResidencyPolicy("ts-eu", "eu-west-1", {{
    mode: "strict_pinned",
    compliance_tags: ["GDPR"],
  }});
  if (gp.policy.tenant_id !== "ts-eu") throw new Error("setGeoResidencyPolicy");
  const gpl = await c.listGeoResidencyPolicies();
  if (Number(gpl.count) !== 1) throw new Error("listGeoResidencyPolicies");
  const gst = await c.geoReplicationStatus();
  if (gst.local_region !== "us-east-1") throw new Error("geoReplicationStatus");
  const gdel = await c.deleteGeoResidencyPolicy("ts-eu");
  if (gdel.dropped !== true) throw new Error("deleteGeoResidencyPolicy");

  // 17-20. External Lakehouse Federation
  const et = await c.createExternalTable("ts_evals", "ICEBERG", iceUri);
  if (et.table.name !== "ts_evals") throw new Error("createExternalTable");
  const etl = await c.listExternalTables();
  if (Number(etl.count) < 1) throw new Error("listExternalTables");
  const eqReg = await c.queryExternalLake({{ table_name: "ts_evals", snapshot_id: snap1Id }});
  if (Number(eqReg.row_count) !== 2) throw new Error("queryExternalLake registered");
  const eqRaw = await c.queryExternalLake({{ format: "parquet", location: pqUri, projection: ["user_id"], limit: 2 }});
  if (Number(eqRaw.row_count) !== 2) throw new Error("queryExternalLake raw");
  const edrop = await c.dropExternalTable("ts_evals");
  if (edrop.dropped !== true) throw new Error("dropExternalTable");

  // Verify snake_case aliases exist
  for (const fnName of [
    "verify_compliance",
    "create_rollup_view", "list_rollup_views", "query_rollup_view", "drop_rollup_view",
    "list_stream_sources", "register_stream_source", "drop_stream_source",
    "list_cdc_sinks", "register_cdc_sink", "drop_cdc_sink", "cdc_sink_stats",
    "set_geo_residency_policy", "list_geo_residency_policies", "delete_geo_residency_policy", "geo_replication_status",
    "create_external_table", "list_external_tables", "query_external_lake", "drop_external_table"
  ]) {{
    if (typeof c[fnName] !== "function") throw new Error("missing alias: " + fnName);
  }}

  console.log("TS_V111_SDK_OK");
}} finally {{
  c.close();
}}
"#,
        ts_path = ts_path.display(),
        addr = srv.addr,
        pq_path = fx.users_pq.display(),
        ice_path = fx.ice_dir.display(),
        snap1_id = fx.snap1_id,
        bucket_base_ns = bucket_base_ns,
        bucket_end_ns = bucket_base_ns + 60_000_000_000,
    );
    if let Ok(ts_out) = std::process::Command::new("node")
        .arg("--experimental-strip-types")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&ts_script)
        .output()
    {
        if ts_out.status.success() {
            assert!(String::from_utf8_lossy(&ts_out.stdout).contains("TS_V111_SDK_OK"));
        } else {
            let stderr = String::from_utf8_lossy(&ts_out.stderr);
            assert!(
                stderr.contains("ERR_UNKNOWN_FILE_EXTENSION")
                    || stderr.contains("bad option: --experimental-strip-types"),
                "TypeScript v1.11.0 SDK E2E failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&ts_out.stdout),
                stderr
            );
        }
    }

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
