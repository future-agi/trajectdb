//! Red-Team Fixer Swarm 5 Adversarial Regression Suite (TrajectDB v1.11.0):
//! Track 7 Compliance POST, Wave 2 SQL/HTTP/MCP/CLI RBAC, Universal Geo-Residency,
//! Lossless KMS Re-Encryption, Stateless S3 LWW Rollups, Path Traversal & Python/TS SDK Hardening,
//! plus Coordinator CLI KMS Spill Encryption (`RT2-P0-2`).
//!
//! Proves permanent closure of ALL 12 findings:
//!  1. `[RT5-P0-1]` External lake register/drop/raw-URI & SQL direct `parquet()`/`iceberg()`
//!     (`SELECT` and `EXPLAIN`) strictly require `is_superuser`; `can_admin` roles stay confined.
//!  2. `[RT5-P0-2]` Stream sources, CDC sinks, CDC stats, MCP `list_streaming_pipelines`,
//!     HTTP/MCP/SQL geo residency policies/status, and `SHOW STREAM SOURCES`/`SHOW CDC SINKS`
//!     strictly require `is_superuser`; `drop_stream_source`/`drop_cdc_sink` with `tenant_id == ""`
//!     fail closed unless explicit `is_superuser == true`.
//!  3. `[RT5-P0-3]` External lake tenant scope fails closed (`PermissionDenied`, NEVER `.unwrap_or("default")`)
//!     for non-superusers lacking an authorized RLS scope; requires explicit `allowed_tables` grant
//!     (or `*`) in BOTH SQL and `exec_lake_query_json`; `list_external_tables_for_role(None, false)`
//!     never grants admin listing.
//!  4. `[RT5-P0-4]` Universal fail-closed geo-residency write enforcement across ALL write paths
//!     (spans, LWW spans, custom tables, user tables, scores, RL signals, memories, media blobs,
//!     MCAP, video tracks, 4D spatial), case-insensitive keys/values, `JsonValue::Int` tenant IDs,
//!     configured OIDC `tenant_rls_column`, AND `default_deny_unregistered` (including batch smuggling).
//!  5. `[RT5-P0-5]` `verify_compliance` fails closed on tampered SIEM audit chain, reports truthful
//!     `pq_tls_enabled` (default `false`, `true` when configured), and CLI `verify-compliance`
//!     cryptographically verifies `ML-DSA-65 + Ed25519` signatures & rejects forged `{"all_passed":true}`.
//!  6. `[RT5-P1-1]` `executed_at_ns` & `generated_at_ns` serialize via `u64_to_json` so Node.js
//!     `JSON.parse()` -> `JSON.stringify()` round-trips preserve offline PQ signatures losslessly.
//!  7. `[RT5-P1-2]` `reencrypt_v111_catalogs` preserves the full geo violation audit chain & counters
//!     AND every registered external lakehouse table without dropping entries or swallowing errors.
//!  8. `[RT5-P1-3]` Sensitive webhook headers (`Authorization`, `Proxy-Authorization`, `X-API-Key`,
//!     `Cookie`, `*token*`, `*secret*`, `*key*`) in plain `headers` are auto-promoted to `secret_headers`,
//!     redacted across all read/admin APIs, and fail closed without TDE.
//!  9. `[RT5-P1-4]` Federated JOIN predicate non-leakage: `WHERE s.model = 'gpt-4'` on a joined table
//!     is NOT stripped and pushed into left `FROM ext_events` / `parquet(...)` / `iceberg(...)`.
//! 10. `[RT5-P1-5]` Stateless S3 `ingest_spans_lww` feeds live spans into O(1) incremental rollup MVs.
//! 11. `[RT5-P1-6]` HTTP server rejects trailing `/.`, `/..`, and percent-encoded dot segments (`%2e`,
//!     `%2e%2e`); BOTH Python and TypeScript SDKs reject empty, `.`, `..`, and control chars before encoding.
//! 12. `[RT2-P0-2]` CLI `trajectdb coordinator` wires `--kms-key-file`, `--kms-key-env`,
//!     `TRAJECTDB_KMS_KEY_FILE`, and `TRAJECTDB_KMS_KEY_HEX` into `CoordinatorConfig::with_spill_key_ring`.

#![cfg(feature = "full")]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};
use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::video_gop::VideoCodec;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::proofs::HybridPqSigningKey;
use trajectdb::memory::{MemoryRecord, MemoryTier};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::multimodal::{MediaAsset, MediaModality};
use trajectdb::security::compliance::{
    verify_compliance_bundle_strict, ComplianceEvidenceBundle,
};
use trajectdb::security::{LocalKmsProvider, OidcConfig, RlsPolicy, RoleDef};
use trajectdb::server::http::{spawn_server, HttpRequest};
use trajectdb::server::routes::handle_request;
use trajectdb::storage::external_lake::{ExternalAccessPolicy, ExternalTableFormat};
use trajectdb::storage::iceberg::{
    append_iceberg_v2_data_local, export_iceberg_v2_local, write_iceberg_v2_position_deletes_local,
    IcebergPositionDelete,
};
use trajectdb::storage::object_store::LocalFsObjectStore;
use trajectdb::storage::spatial_4d::Spatial4DEntry;
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
use trajectdb::streaming::cdc_sink::{CdcSinkDef, CdcSinkTarget};
use trajectdb::streaming::kafka_nats::{
    KafkaSaslPlain, PayloadFormat, StreamSourceDef, StreamSourceKind,
};
use trajectdb::streaming::SecretString;
use trajectdb::{DbConfig, DbError, TrajectDb};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_rt5_fix5_{label}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_raw(
    addr: &str,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to test HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(k) = api_key {
        req.push_str(&format!("Authorization: Bearer {k}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn mcp_tool_call(
    addr: &str,
    api_key: Option<&str>,
    tool_name: &str,
    args_json: &str,
) -> (u16, bool, String) {
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool_name}","arguments":{args_json}}}}}"#
    );
    let (st, raw) = http_raw(addr, "POST", "/mcp", api_key, Some(&body));
    let val = json::parse(&raw).unwrap_or(JsonValue::Null);
    let is_err = val
        .get("result")
        .and_then(|r| r.get("isError"))
        .and_then(|b| b.as_bool())
        .unwrap_or_else(|| val.get("error").is_some());
    let text = val
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(|t| t.as_str())
        .unwrap_or(&raw)
        .to_string();
    (st, is_err, text)
}

fn create_role_with_tables(
    db: &TrajectDb,
    name: &str,
    api_key: &str,
    is_superuser: bool,
    can_admin: bool,
    can_write: bool,
    allowed_tables: HashSet<String>,
) {
    db.create_role(RoleDef {
        role_name: name.into(),
        is_superuser,
        can_write,
        can_admin,
        allowed_tables,
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key(name, Some(api_key)).unwrap();
}

fn add_rls(db: &TrajectDb, role: &str, table: &str, col: &str, val: &str) {
    db.create_policy(RlsPolicy {
        policy_name: format!("pol_{role}_{col}_{val}"),
        table_name: table.into(),
        role_name: role.into(),
        filter_column: col.into(),
        filter_value: val.into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

fn seed_parquet_and_iceberg(base_dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let lake_root = base_dir.join("lake");
    fs::create_dir_all(&lake_root).unwrap();
    let pq_path = lake_root.join("events.parquet");
    let cols = vec!["user_id".to_string(), "tier".to_string()];
    let rows = vec![
        vec![
            JsonValue::String("u_alice".into()),
            JsonValue::String("enterprise".into()),
        ],
        vec![
            JsonValue::String("u_bob".into()),
            JsonValue::String("starter".into()),
        ],
    ];
    write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();

    let ice_dir = lake_root.join("ice_events");
    let exp1 = export_iceberg_v2_local(&ice_dir, "ice_events", &cols, &rows).unwrap();
    let _exp2 = append_iceberg_v2_data_local(
        &ice_dir,
        "ice_events",
        &cols,
        &[vec![
            JsonValue::String("u_carol".into()),
            JsonValue::String("enterprise".into()),
        ]],
    )
    .unwrap();
    let _exp3 = write_iceberg_v2_position_deletes_local(
        &ice_dir,
        &[IcebergPositionDelete {
            file_path: exp1.data_file_path,
            pos: 1,
        }],
    )
    .unwrap();

    (lake_root, pq_path, ice_dir)
}

fn build_minimal_h264_idr_stream() -> Vec<u8> {
    // Annex-B SPS + PPS + IDR slice NAL units (accepted by VideoGopIndex::index_elementary_stream)
    let mut out = Vec::new();
    // SPS (NAL type 7)
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E, 0x8D, 0x68, 0x05, 0x00]);
    // PPS (NAL type 8)
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x38, 0x80]);
    // IDR (NAL type 5)
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0xA0, 0x00, 0x11, 0x22]);
    out
}

fn build_minimal_mcap_bytes() -> Vec<u8> {
    // Valid MCAP v0 magic + Header + Schema + Channel + Message + DataEnd + Footer + trailing magic
    let mut buf = Vec::new();
    let magic: [u8; 8] = [0x89, b'M', b'C', b'A', b'P', 0x30, b'\r', b'\n'];
    buf.extend_from_slice(&magic);

    let push_rec = |dst: &mut Vec<u8>, opcode: u8, payload: &[u8]| {
        dst.push(opcode);
        dst.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        dst.extend_from_slice(payload);
    };
    let push_str = |dst: &mut Vec<u8>, s: &str| {
        dst.extend_from_slice(&(s.len() as u32).to_le_bytes());
        dst.extend_from_slice(s.as_bytes());
    };

    // Header (opcode 0x01)
    let mut hdr = Vec::new();
    push_str(&mut hdr, "ros2");
    push_str(&mut hdr, "test");
    push_rec(&mut buf, 0x01, &hdr);

    // Channel (opcode 0x04): id=1, schema_id=0, topic="/cam", message_encoding="json", metadata=empty
    let mut ch = Vec::new();
    ch.extend_from_slice(&1u16.to_le_bytes());
    ch.extend_from_slice(&0u16.to_le_bytes());
    push_str(&mut ch, "/cam");
    push_str(&mut ch, "json");
    ch.extend_from_slice(&0u32.to_le_bytes());
    push_rec(&mut buf, 0x04, &ch);

    // Message (opcode 0x05): channel_id=1, seq=1, log_time=1000, publish_time=1000, data="{}"
    let mut msg = Vec::new();
    msg.extend_from_slice(&1u16.to_le_bytes());
    msg.extend_from_slice(&1u32.to_le_bytes());
    msg.extend_from_slice(&1_000u64.to_le_bytes());
    msg.extend_from_slice(&1_000u64.to_le_bytes());
    msg.extend_from_slice(b"{}");
    push_rec(&mut buf, 0x05, &msg);

    // DataEnd (opcode 0x0F): crc=0
    push_rec(&mut buf, 0x0F, &0u32.to_le_bytes());
    // Footer (opcode 0x02): summary_start=0, summary_offset_start=0, summary_crc=0
    let mut ftr = Vec::new();
    ftr.extend_from_slice(&0u64.to_le_bytes());
    ftr.extend_from_slice(&0u64.to_le_bytes());
    ftr.extend_from_slice(&0u32.to_le_bytes());
    push_rec(&mut buf, 0x02, &ftr);
    buf.extend_from_slice(&magic);
    buf
}

// =================================================================================================
// [RT5-P0-1] External Lake Register/Drop/Raw-URI & SQL Direct Scans Strictly Require `is_superuser`
// =================================================================================================

#[test]
fn test_rt5_p0_1_external_lake_superuser_only_and_can_admin_confinement() {
    let dir = temp_dir("p0_1_lake_super");
    let db_dir = dir.join("db");
    fs::create_dir_all(&db_dir).unwrap();
    let (lake_root, pq_path, ice_dir) = seed_parquet_and_iceberg(&dir);

    let mut cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    cfg.key_ring = Some(KeyRing::new(1, [0x11u8; 32]));
    cfg.api_keys = vec!["k_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Non-superuser `can_admin` role scoped to `tenant_a`
    create_role_with_tables(
        &db,
        "tenant_a_admin",
        "k_ta_admin",
        false,
        true,
        true,
        HashSet::from(["*".into()]),
    );
    add_rls(&db, "tenant_a_admin", "*", "tenant_id", "tenant_a");

    // Non-superuser `can_admin` role with NO RLS policy
    create_role_with_tables(
        &db,
        "ops_admin",
        "k_ops_admin",
        false,
        true,
        true,
        HashSet::from(["*".into()]),
    );

    let pq_uri = format!("file://{}", pq_path.display());
    let ice_uri = format!("file://{}", ice_dir.display());
    db.register_external_lake_table(
        "tenant_a",
        "tbl_a",
        ExternalTableFormat::Parquet,
        &pq_uri,
        false,
        BTreeMap::new(),
    )
    .unwrap();
    db.register_external_lake_table(
        "tenant_b",
        "tbl_b",
        ExternalTableFormat::Parquet,
        &pq_uri,
        false,
        BTreeMap::new(),
    )
    .unwrap();

    // 1. SQL: Direct `parquet(...)` and `iceberg(...)` (both SELECT and EXPLAIN) MUST fail closed
    //    with PermissionDenied for BOTH `tenant_a_admin` and `ops_admin`!
    for role in ["tenant_a_admin", "ops_admin"] {
        for sql in [
            format!("SELECT * FROM parquet('{pq_uri}')"),
            format!("EXPLAIN SELECT * FROM parquet('{pq_uri}')"),
            format!("SELECT * FROM iceberg('{ice_uri}')"),
            format!("EXPLAIN SELECT * FROM iceberg('{ice_uri}')"),
        ] {
            let err = db.query_as_role(&sql, Some(role)).unwrap_err();
            assert!(
                matches!(err, DbError::PermissionDenied(_)),
                "role={role} sql={sql} must be denied with PermissionDenied, got {err:?}"
            );
        }
        // Cross-tenant table `tbl_b` MUST be denied for both!
        let err_b = db
            .query_as_role("SELECT * FROM tbl_b", Some(role))
            .unwrap_err();
        assert!(
            matches!(err_b, DbError::PermissionDenied(_)),
            "role={role} reading tbl_b must fail closed, got {err_b:?}"
        );
    }
    // `tenant_a_admin` CAN read its own tenant's `tbl_a`!
    let ok_a = db
        .query_as_role("SELECT user_id FROM tbl_a", Some("tenant_a_admin"))
        .unwrap();
    assert_eq!(ok_a.rows.len(), 2);

    // 2. HTTP & MCP checks
    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    for key in ["k_ta_admin", "k_ops_admin"] {
        // Register external table -> 403
        let reg_body = format!(
            r#"{{"name":"evil_tbl","format":"parquet","location":"{pq_uri}","tenant_id":"tenant_a"}}"#
        );
        let (st_reg, _) = http_raw(
            &srv.addr,
            "POST",
            "/api/v1/lake/external-tables",
            Some(key),
            Some(&reg_body),
        );
        assert_eq!(st_reg, 403, "key={key} register external table must be 403");

        // Drop external table -> 403
        let (st_drop, _) = http_raw(
            &srv.addr,
            "DELETE",
            "/api/v1/lake/external-tables/tbl_a?tenant_id=tenant_a",
            Some(key),
            None,
        );
        assert_eq!(st_drop, 403, "key={key} drop external table must be 403");

        // Raw URI lake query -> 403
        let raw_body = format!(r#"{{"format":"parquet","location":"{pq_uri}"}}"#);
        let (st_raw, _) = http_raw(
            &srv.addr,
            "POST",
            "/api/v1/lake/query",
            Some(key),
            Some(&raw_body),
        );
        assert_eq!(st_raw, 403, "key={key} raw URI lake query must be 403");

        // Cross-tenant registered table query -> 403 (even if spoofing tenant_id!)
        let (st_cross1, _) = http_raw(
            &srv.addr,
            "POST",
            "/api/v1/lake/query",
            Some(key),
            Some(r#"{"table_name":"tbl_b"}"#),
        );
        assert_eq!(st_cross1, 403, "key={key} cross-tenant tbl_b must be 403");
        let (st_cross2, _) = http_raw(
            &srv.addr,
            "POST",
            "/api/v1/lake/query",
            Some(key),
            Some(r#"{"table_name":"tbl_b","tenant_id":"tenant_b"}"#),
        );
        assert_eq!(st_cross2, 403, "key={key} spoofed tenant_b must be 403");
    }

    // `tenant_a_admin` stays strictly confined to `tenant_a` and succeeds on `tbl_a`!
    let (st_own, body_own) = http_raw(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("k_ta_admin"),
        Some(r#"{"table_name":"tbl_a"}"#),
    );
    assert_eq!(st_own, 200, "tenant_a_admin own table failed: {body_own}");

    // Unscoped `ops_admin` CANNOT read `tbl_a` even with spoofed tenant_id!
    let (st_ops_a, _) = http_raw(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("k_ops_admin"),
        Some(r#"{"table_name":"tbl_a","tenant_id":"tenant_a"}"#),
    );
    assert_eq!(st_ops_a, 403);

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// [RT5-P0-2] Cluster-Wide Streaming/CDC/Geo Endpoints, MCP & SQL Strictly Require `is_superuser`
// =================================================================================================

#[test]
fn test_rt5_p0_2_streaming_cdc_geo_superuser_only_and_empty_tenant_drop_refusal() {
    let dir = temp_dir("p0_2_stream_geo_super");
    let mut cfg = DbConfig::new(&dir).with_region_id("us-east-1");
    cfg.key_ring = Some(KeyRing::new(1, [0x22u8; 32]));
    cfg.api_keys = vec!["k_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    create_role_with_tables(
        &db,
        "super_role",
        "k_super_role",
        true,
        true,
        true,
        HashSet::from(["*".into()]),
    );
    create_role_with_tables(
        &db,
        "ops_admin",
        "k_ops_admin",
        false,
        true,
        true,
        HashSet::from(["*".into()]),
    );
    create_role_with_tables(
        &db,
        "tenant_admin",
        "k_ten_admin",
        false,
        true,
        true,
        HashSet::from(["*".into()]),
    );
    add_rls(&db, "tenant_admin", "*", "tenant_id", "acme");

    db.register_stream_source(StreamSourceDef {
        source_id: "src_acme".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::OtlpJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec!["broker.example.com:9092".into()],
            topic: "spans".into(),
            partitions: vec![0],
            consumer_group: "cg".into(),
            sasl_plain: Some(KafkaSaslPlain {
                username: "u".into(),
                password: SecretString::new("secret-pw"),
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
    db.register_cdc_sink(CdcSinkDef {
        sink_id: "sink_acme".into(),
        tenant_id: "acme".into(),
        target: CdcSinkTarget::Webhook {
            url: "https://hooks.example.com/cdc".into(),
            hmac_secret: Some(SecretString::new("secret-hmac")),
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
    db.set_geo_residency_policy(
        GeoResidencyPolicy::strict_pinned(
            "eu-corp",
            RegionId::new("eu-west-1").unwrap(),
            vec![RegionId::new("eu-west-1").unwrap()],
        )
        .unwrap(),
    )
    .unwrap();

    // 1. Direct engine API: empty `tenant_id == ""` MUST NOT act as admin on drop!
    assert!(matches!(
        db.drop_stream_source("src_acme", ""),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.drop_cdc_sink("sink_acme", ""),
        Err(DbError::PermissionDenied(_))
    ));
    assert_eq!(db.list_stream_sources(None).unwrap().len(), 1);
    assert_eq!(db.list_cdc_sinks(None).unwrap().len(), 1);

    // 2. SQL: `SHOW STREAM SOURCES`, `SHOW CDC SINKS`, `SHOW GEO RESIDENCY POLICIES`,
    //    `SHOW REPLICATION STATUS` MUST require `is_superuser`!
    for role in ["ops_admin", "tenant_admin"] {
        for sql in [
            "SHOW STREAM SOURCES",
            "SHOW CDC SINKS",
            "SHOW GEO RESIDENCY POLICIES",
            "SHOW REPLICATION STATUS",
        ] {
            let err = db.query_as_role(sql, Some(role)).unwrap_err();
            assert!(
                matches!(err, DbError::PermissionDenied(_)),
                "role={role} sql='{sql}' must fail with PermissionDenied, got {err:?}"
            );
        }
    }
    // Superuser role succeeds on all 4 SQL statements!
    for sql in [
        "SHOW STREAM SOURCES",
        "SHOW CDC SINKS",
        "SHOW GEO RESIDENCY POLICIES",
        "SHOW REPLICATION STATUS",
    ] {
        db.query_as_role(sql, Some("super_role")).unwrap();
    }

    // 3. HTTP & MCP: ALL cluster-wide streaming/CDC/geo endpoints MUST return 403 / error for
    //    non-superuser `can_admin` roles (`ops_admin` and `tenant_admin`)!
    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
    for key in ["k_ops_admin", "k_ten_admin"] {
        for (method, path, body) in [
            ("GET", "/api/v1/streaming/sources", None),
            (
                "POST",
                "/api/v1/streaming/sources",
                Some(r#"{"source_id":"s2","kind":{"type":"kafka","brokers":["b.example.com:9092"],"topic":"t"}}"#),
            ),
            ("DELETE", "/api/v1/streaming/sources/src_acme", None),
            ("GET", "/api/v1/streaming/cdc-sinks", None),
            (
                "POST",
                "/api/v1/streaming/cdc-sinks",
                Some(r#"{"sink_id":"k2","target":{"type":"webhook","url":"https://hooks.example.com/x"}}"#),
            ),
            ("DELETE", "/api/v1/streaming/cdc-sinks/sink_acme", None),
            ("GET", "/api/v1/streaming/cdc-sinks/stats", None),
            ("GET", "/api/v1/cluster/geo/policies", None),
            ("GET", "/api/v1/cluster/geo/status", None),
        ] {
            let (st, resp) = http_raw(&srv.addr, method, path, Some(key), body);
            assert_eq!(
                st, 403,
                "key={key} {method} {path} must be 403, got {st}: {resp}"
            );
        }

        // MCP `list_streaming_pipelines` & `manage_geo_residency(list|status)` MUST fail!
        let (_, is_err_sp, _) = mcp_tool_call(&srv.addr, Some(key), "list_streaming_pipelines", "{}");
        assert!(is_err_sp, "key={key} MCP list_streaming_pipelines must fail");
        for action in [r#"{"action":"list"}"#, r#"{"action":"status"}"#] {
            let (_, is_err_geo, _) =
                mcp_tool_call(&srv.addr, Some(key), "manage_geo_residency", action);
            assert!(
                is_err_geo,
                "key={key} MCP manage_geo_residency({action}) must fail"
            );
        }
    }

    // Superuser succeeds on HTTP + MCP + superuser drop!
    let (st_ok, _) = http_raw(&srv.addr, "GET", "/api/v1/cluster/geo/status", Some("k_super"), None);
    assert_eq!(st_ok, 200);
    let (_, is_err_ok, _) = mcp_tool_call(&srv.addr, Some("k_super"), "list_streaming_pipelines", "{}");
    assert!(!is_err_ok);
    let (st_del_s, _) = http_raw(
        &srv.addr,
        "DELETE",
        "/api/v1/streaming/sources/src_acme",
        Some("k_super"),
        None,
    );
    assert_eq!(st_del_s, 200);
    let (st_del_c, _) = http_raw(
        &srv.addr,
        "DELETE",
        "/api/v1/streaming/cdc-sinks/sink_acme",
        Some("k_super"),
        None,
    );
    assert_eq!(st_del_c, 200);

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// [RT5-P0-3] External Lake Fail-Closed Scope, Explicit `allowed_tables`, & Safe Listing
// =================================================================================================

#[test]
fn test_rt5_p0_3_external_lake_fail_closed_scope_allowed_tables_and_listing() {
    let dir = temp_dir("p0_3_lake_scope");
    let db_dir = dir.join("db");
    fs::create_dir_all(&db_dir).unwrap();
    let (lake_root, pq_path, _) = seed_parquet_and_iceberg(&dir);

    let mut cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    cfg.key_ring = Some(KeyRing::new(1, [0x33u8; 32]));
    cfg.api_keys = vec!["k_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    let pq_uri = format!("file://{}", pq_path.display());
    db.register_external_lake_table(
        "default",
        "tbl_default",
        ExternalTableFormat::Parquet,
        &pq_uri,
        false,
        BTreeMap::new(),
    )
    .unwrap();
    db.register_external_lake_table(
        "ws_alpha",
        "tbl_ws_a",
        ExternalTableFormat::Parquet,
        &pq_uri,
        false,
        BTreeMap::new(),
    )
    .unwrap();
    db.register_external_lake_table(
        "ws_beta",
        "tbl_ws_b",
        ExternalTableFormat::Parquet,
        &pq_uri,
        false,
        BTreeMap::new(),
    )
    .unwrap();

    // Unscoped non-superuser reader (NO RLS policy!)
    create_role_with_tables(
        &db,
        "unscoped_reader",
        "k_unscoped",
        false,
        false,
        false,
        HashSet::from(["*".into()]),
    );
    // Scoped via `workspace_id = 'ws_alpha'`, ONLY granted `spans` (NOT `tbl_ws_a` or `*`)!
    create_role_with_tables(
        &db,
        "ws_no_grant",
        "k_ws_no_grant",
        false,
        false,
        false,
        HashSet::from(["spans".into()]),
    );
    add_rls(&db, "ws_no_grant", "spans", "workspace_id", "ws_alpha");

    // Scoped via `workspace_id = 'ws_alpha'`, EMPTY `allowed_tables`!
    create_role_with_tables(
        &db,
        "ws_empty_grant",
        "k_ws_empty",
        false,
        false,
        false,
        HashSet::new(),
    );
    add_rls(&db, "ws_empty_grant", "*", "workspace_id", "ws_alpha");

    // Scoped via `workspace_id = 'ws_alpha'`, EXPLICITLY granted ONLY `tbl_ws_a`!
    create_role_with_tables(
        &db,
        "ws_explicit",
        "k_ws_explicit",
        false,
        false,
        false,
        HashSet::from(["tbl_ws_a".into()]),
    );
    add_rls(&db, "ws_explicit", "*", "workspace_id", "ws_alpha");

    // 1. Direct engine API: `list_external_tables_for_role(None, false)` MUST fail closed!
    assert!(matches!(
        db.list_external_tables_for_role(None, false),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.list_external_tables_for_role(Some("  "), false),
        Err(DbError::PermissionDenied(_))
    ));

    // 2. Unscoped non-superuser MUST NOT fall back to `"default"` or list tables!
    assert!(matches!(
        db.query_as_role("SELECT * FROM tbl_default", Some("unscoped_reader")),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.query_as_role("SHOW EXTERNAL TABLES", Some("unscoped_reader")),
        Err(DbError::PermissionDenied(_))
    ));

    // 3. Roles lacking explicit `allowed_tables` grant (both `{"spans"}` and `{}`) MUST be denied
    //    on `tbl_ws_a` AND `tbl_default` in SQL!
    for role in ["ws_no_grant", "ws_empty_grant"] {
        assert!(
            db.query_as_role("SELECT * FROM tbl_ws_a", Some(role))
                .is_err(),
            "role={role} without explicit grant must be denied on tbl_ws_a"
        );
        assert!(
            db.query_as_role("SELECT * FROM tbl_default", Some(role))
                .is_err(),
            "role={role} must NEVER fall back to default tenant"
        );
        let listed = db
            .query_as_role("SHOW EXTERNAL TABLES", Some(role))
            .unwrap();
        assert_eq!(listed.rows.len(), 0);
    }

    // 4. `ws_explicit` (granted ONLY `tbl_ws_a`, scoped via `workspace_id`) reads `tbl_ws_a`,
    //    lists ONLY `tbl_ws_a`, and is denied on `tbl_ws_b` and `tbl_default`!
    let ok_sql = db
        .query_as_role("SELECT user_id FROM tbl_ws_a", Some("ws_explicit"))
        .unwrap();
    assert_eq!(ok_sql.rows.len(), 2);
    let show_exp = db
        .query_as_role("SHOW EXTERNAL TABLES", Some("ws_explicit"))
        .unwrap();
    assert_eq!(show_exp.rows.len(), 1);
    assert_eq!(show_exp.rows[0][0], JsonValue::String("tbl_ws_a".into()));
    assert!(db
        .query_as_role("SELECT * FROM tbl_ws_b", Some("ws_explicit"))
        .is_err());
    assert!(db
        .query_as_role("SELECT * FROM tbl_default", Some("ws_explicit"))
        .is_err());

    // 5. HTTP & MCP enforce the exact same fail-closed scope + `allowed_tables` rules!
    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
    let (st_u_list, _) = http_raw(
        &srv.addr,
        "GET",
        "/api/v1/lake/external-tables",
        Some("k_unscoped"),
        None,
    );
    assert_eq!(st_u_list, 403);
    let (st_u_q, _) = http_raw(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("k_unscoped"),
        Some(r#"{"table_name":"tbl_default"}"#),
    );
    assert_eq!(st_u_q, 403);

    for key in ["k_ws_no_grant", "k_ws_empty"] {
        let (st_q, _) = http_raw(
            &srv.addr,
            "POST",
            "/api/v1/lake/query",
            Some(key),
            Some(r#"{"table_name":"tbl_ws_a"}"#),
        );
        assert_eq!(st_q, 403, "key={key} without allowed_tables grant must get 403");
        let (_, is_err_mcp, _) = mcp_tool_call(
            &srv.addr,
            Some(key),
            "query_external_lake",
            r#"{"table_name":"tbl_ws_a"}"#,
        );
        assert!(is_err_mcp, "key={key} MCP query_external_lake must be denied");
    }

    let (st_exp_q, body_exp_q) = http_raw(
        &srv.addr,
        "POST",
        "/api/v1/lake/query",
        Some("k_ws_explicit"),
        Some(r#"{"table_name":"tbl_ws_a"}"#),
    );
    assert_eq!(st_exp_q, 200, "explicit grant query failed: {body_exp_q}");

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// [RT5-P0-4] Universal Geo-Residency Enforcement Across ALL Write Paths + Case/Int/OIDC/Default-Deny
// =================================================================================================

#[test]
fn test_rt5_p0_4_geo_residency_universal_write_paths_case_int_oidc_and_default_deny() {
    let dir = temp_dir("p0_4_geo_all_writes");
    let mut cfg = DbConfig::new(&dir).with_region_id("us-east-1");
    cfg.key_ring = Some(KeyRing::new(1, [0x44u8; 32]));
    cfg.oidc_config = Some(OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["HS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: Some("test-hs256-secret-32-bytes-minimum!".into()),
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: "customer_org".into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: None,
    });
    let db = TrajectDb::open(cfg).unwrap();

    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();
    for t in ["eu-corp", "4242", "eu_oidc_org"] {
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned(t, eu.clone(), vec![eu.clone()]).unwrap(),
        )
        .unwrap();
    }
    db.set_geo_residency_policy(
        GeoResidencyPolicy::strict_pinned("us-corp", us.clone(), vec![us.clone()]).unwrap(),
    )
    .unwrap();

    // 1. Span with mixed-case key AND mixed-case value (`ORG_ID = "EU-CORP"`) -> DENIED!
    let mut mixed_attrs = BTreeMap::new();
    mixed_attrs.insert("ORG_ID".into(), JsonValue::String("EU-CORP".into()));
    let err_mixed = db
        .ingest_spans(vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "mixed_case_evade".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000,
            attributes: mixed_attrs,
            ..Span::default()
        }])
        .unwrap_err();
    assert!(matches!(&err_mixed, DbError::PermissionDenied(m) if m.contains("geo_residency_violation")));

    // 2. Span with integer tenant ID (`tenant_id = 4242`) -> DENIED!
    let mut int_attrs = BTreeMap::new();
    int_attrs.insert("tenant_id".into(), JsonValue::Int(4242));
    let err_int = db
        .ingest_spans(vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "int_tenant_evade".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000,
            attributes: int_attrs,
            ..Span::default()
        }])
        .unwrap_err();
    assert!(matches!(&err_int, DbError::PermissionDenied(m) if m.contains("geo_residency_violation")));

    // 3. Span with configured OIDC `tenant_rls_column` (`customer_org = "EU_OIDC_ORG"`) -> DENIED!
    let mut oidc_attrs = BTreeMap::new();
    oidc_attrs.insert(
        "CUSTOMER_ORG".into(),
        JsonValue::String("EU_OIDC_ORG".into()),
    );
    let err_oidc = db
        .ingest_spans(vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "oidc_col_evade".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000,
            attributes: oidc_attrs,
            ..Span::default()
        }])
        .unwrap_err();
    assert!(matches!(&err_oidc, DbError::PermissionDenied(m) if m.contains("geo_residency_violation")));

    // 4. Custom ClickHouse table (`insert_custom_rows` & `insert_custom_rows_as_role`) -> DENIED!
    db.query("CREATE TABLE eu_events (org_id String, val Int64) ENGINE = MergeTree ORDER BY org_id")
        .unwrap();
    let mut bad_custom = BTreeMap::new();
    bad_custom.insert("org_id".into(), JsonValue::String("EU-Corp".into()));
    bad_custom.insert("val".into(), JsonValue::Int(1));
    assert!(matches!(
        db.insert_custom_rows("eu_events", vec![bad_custom.clone()]),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));
    assert!(matches!(
        db.insert_custom_rows_as_role("eu_events", vec![bad_custom], None),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));
    assert_eq!(
        db.custom_tables().scan_rows("eu_events", false).unwrap().len(),
        0
    );

    // 5. SQL user table (`insert_into_table_in`) -> DENIED!
    db.query("CREATE TABLE user_kv (tenant_id TEXT, msg TEXT)")
        .unwrap();
    let err_ut = db
        .query("INSERT INTO user_kv (tenant_id, msg) VALUES ('eu-corp', 'forbidden')")
        .unwrap_err();
    assert!(
        matches!(&err_ut, DbError::PermissionDenied(m) if m.contains("geo_residency_violation")),
        "expected geo_residency_violation on INSERT INTO user_kv, got {err_ut:?}"
    );
    let ut_cnt = db.query("SELECT COUNT(*) FROM user_kv").unwrap();
    assert_eq!(ut_cnt.rows[0][0], JsonValue::Int(0));

    // 6. Scores (`put_score`, `put_scores`, `put_scores_lww`) -> DENIED!
    let eu_score = EvalScore {
        score_id: "sc_eu_1".into(),
        trace_id: TraceId::new_random(),
        span_id: None,
        name: "accuracy".into(),
        value_num: Some(0.95),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::UnitTest,
        evaluator_version: "v1".into(),
        rationale: r#"{"ORG_ID":"EU-CORP"}"#.into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    };
    assert!(matches!(
        db.put_score(eu_score.clone()),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));
    assert!(matches!(
        db.put_scores(vec![eu_score.clone()]),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));
    assert!(matches!(
        db.put_scores_lww(vec![(eu_score, false)]),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));

    // 7. RL signals (`put_rl_signal_for_tenant`) -> DENIED!
    let rl_sig = RlSignal {
        signal_id: "rl_eu_1".into(),
        trace_id: TraceId::new_random(),
        span_id: None,
        rollout_group_id: "pg".into(),
        generation_id: "gen1".into(),
        policy_version: 1,
        step_index: 0,
        prm_reward: Some(1.0),
        outcome_reward: Some(1.0),
        verifier_passed: Some(true),
        logprob_sum: Some(-0.1),
        ref_logprob_sum: Some(-0.1),
        entropy: Some(0.0),
        verifier: "unit".into(),
        token_ids: Vec::new(),
        sampler_logprobs: Vec::new(),
        ref_logprobs: Vec::new(),
        loss_mask: Vec::new(),
        prm_token_scores: Vec::new(),
        created_ns: now_unix_nanos(),
    };
    assert!(matches!(
        db.put_rl_signal_for_tenant("eu-corp", rl_sig),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));

    // 8. Bi-temporal Memory (`put_memory`) -> DENIED!
    let mut mem_attrs = BTreeMap::new();
    mem_attrs.insert("tenant_id".into(), JsonValue::String("EU-CORP".into()));
    let eu_mem = MemoryRecord {
        memory_id: "mem_eu_1".into(),
        tier: MemoryTier::Episodic,
        agent_name: "agent".into(),
        user_id: "u1".into(),
        conversation_id: "c1".into(),
        content: "eu secret memory".into(),
        edges: Vec::new(),
        confidence: 1.0,
        salience: 1.0,
        valid_from_ns: now_unix_nanos(),
        valid_until_ns: None,
        recorded_ns: now_unix_nanos(),
        superseded_by: None,
        source_trace_id: None,
        source_span_id: None,
        tags: Vec::new(),
        attributes: mem_attrs,
    };
    assert!(matches!(
        db.put_memory(eu_mem),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));

    // 9. Multimodal Media (`put_media_blob`) -> DENIED!
    let mut media_attrs = BTreeMap::new();
    media_attrs.insert("workspace_id".into(), JsonValue::String("eu-corp".into()));
    let eu_asset = MediaAsset {
        asset_id: "asset_eu_1".into(),
        trace_id: TraceId::new_random(),
        span_id: None,
        user_id: "u1".into(),
        step_index: 0,
        timestamp_ns: now_unix_nanos(),
        modality: MediaModality::Screenshot,
        mime_type: "image/png".into(),
        blob_hash: Hash256::ZERO,
        byte_len: 0,
        width: None,
        height: None,
        duration_ms: None,
        sample_rate_hz: None,
        fps: None,
        codec: "png".into(),
        transcript: String::new(),
        caption: String::new(),
        storage_tier: "hot".into(),
        attributes: media_attrs,
    };
    assert!(matches!(
        db.put_media_blob(b"png-bytes", eu_asset),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));

    // 10. Robotics MCAP (`ingest_mcap_bytes`), Video GOP (`ingest_video_track`), 4D Spatial (`ingest_spatial_4d`) -> DENIED!
    let mcap = build_minimal_mcap_bytes();
    assert!(matches!(
        db.ingest_mcap_bytes(&mcap, "eu-corp", None, 50_000_000),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));
    let h264 = build_minimal_h264_idr_stream();
    assert!(matches!(
        db.ingest_video_track("eu-corp", "trk_eu", "cam0", None, VideoCodec::H264, &h264, &[1_000]),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));
    let s4d = vec![
        Spatial4DEntry::geospatial(1, 48.8566, 2.3522, 10.0, 1_700_000_000_000_000_000, None)
            .unwrap(),
    ];
    assert!(matches!(
        db.ingest_spatial_4d("eu-corp", s4d),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));

    // 11. `default_deny_unregistered`: enable fail-closed mode -> unregistered AND untagged writes fail closed!
    db.set_geo_default_deny_unregistered(true).unwrap();
    let mut unreg_attrs = BTreeMap::new();
    unreg_attrs.insert("org_id".into(), JsonValue::String("unreg-corp".into()));
    assert!(matches!(
        db.ingest_spans(vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "unreg_denied".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000,
            attributes: unreg_attrs,
            ..Span::default()
        }]),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));
    // Batch smuggling: authorized `us-corp` span + untagged span MUST fail closed!
    let mut us_attrs = BTreeMap::new();
    us_attrs.insert("org_id".into(), JsonValue::String("us-corp".into()));
    let us_span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "us_ok".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: now_unix_nanos(),
        end_ns: now_unix_nanos() + 1_000,
        attributes: us_attrs,
        ..Span::default()
    };
    let untagged_span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "smuggled_untagged".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: now_unix_nanos(),
        end_ns: now_unix_nanos() + 1_000,
        ..Span::default()
    };
    assert!(matches!(
        db.ingest_spans(vec![us_span.clone(), untagged_span]),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));
    // Authorized `us-corp` alone succeeds!
    db.ingest_spans(vec![us_span]).unwrap();

    drop(db);
    // Restart WITHOUT setting config flag explicitly -> persisted `default_deny_unregistered = true` STILL enforces!
    let mut cfg2 = DbConfig::new(&dir).with_region_id("us-east-1");
    cfg2.key_ring = Some(KeyRing::new(1, [0x44u8; 32]));
    let db2 = TrajectDb::open(cfg2).unwrap();
    let mut unreg_attrs2 = BTreeMap::new();
    unreg_attrs2.insert("org_id".into(), JsonValue::String("still-unreg".into()));
    assert!(matches!(
        db2.ingest_spans(vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "post_restart_unreg".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000,
            attributes: unreg_attrs2,
            ..Span::default()
        }]),
        Err(DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")
    ));

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// [RT5-P0-5] & [RT5-P1-1] Audit Tamper Refusal, Truthful `pq_tls_enabled`, Node.js Round-Trip, CLI
// =================================================================================================

#[test]
fn test_rt5_p0_5_and_p1_1_compliance_audit_tamper_pq_tls_node_json_and_cli_forged_rejection() {
    let dir_plain = temp_dir("p0_5_plain");
    let mut cfg_plain = DbConfig::new(&dir_plain);
    cfg_plain.key_ring = Some(KeyRing::new(1, [0x55u8; 32]));
    cfg_plain.api_keys = vec!["k_super".into()];
    let db_plain = TrajectDb::open(cfg_plain).unwrap();

    // 1. Truthful `pq_tls_enabled`: default is `false` (NOT hardcoded `true`)!
    let bundle_plain = db_plain.verify_compliance().unwrap();
    assert!(
        !bundle_plain.security_posture.pq_tls_enabled,
        "default DbConfig must report pq_tls_enabled=false"
    );

    // 2. [RT5-P1-1] Nanosecond timestamps > 2^53-1 serialize as JSON strings AND preserve
    //    ML-DSA-65 + Ed25519 signature across REAL Node.js `JSON.parse()` -> `JSON.stringify()`!
    let vk = db_plain.attestation_verifying_key().unwrap();
    let bval = bundle_plain.to_json_value();
    assert!(
        matches!(bval.get("generated_at_ns"), Some(JsonValue::String(_))),
        "generated_at_ns > 2^53-1 must serialize as string, got {:?}",
        bval.get("generated_at_ns")
    );
    assert!(
        matches!(
            bval.get("crypto_self_test")
                .and_then(|c| c.get("executed_at_ns")),
            Some(JsonValue::String(_))
        ),
        "executed_at_ns > 2^53-1 must serialize as string"
    );
    let bundle_json = bundle_plain.to_json();
    if let Ok(mut node_child) = Command::new("node")
        .args([
            "-e",
            "const fs=require('fs');const s=fs.readFileSync(0,'utf8');const o=JSON.parse(s);process.stdout.write(JSON.stringify(o));",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        node_child
            .stdin
            .take()
            .unwrap()
            .write_all(bundle_json.as_bytes())
            .unwrap();
        let node_out = node_child.wait_with_output().unwrap();
        assert!(
            node_out.status.success(),
            "node failed: {}",
            String::from_utf8_lossy(&node_out.stderr)
        );
        let rt_json = String::from_utf8(node_out.stdout).unwrap();
        let rt_bundle = ComplianceEvidenceBundle::from_json(&rt_json).unwrap();
        assert_eq!(rt_bundle.generated_at_ns, bundle_plain.generated_at_ns);
        assert_eq!(
            rt_bundle.crypto_self_test.executed_at_ns,
            bundle_plain.crypto_self_test.executed_at_ns
        );
        verify_compliance_bundle_strict(&rt_bundle, &vk).expect(
            "Node.js JSON.parse/JSON.stringify round-trip MUST preserve offline PQ signature",
        );
    }

    // 3. Truthful `pq_tls_enabled = true` when explicitly configured (as `serve --tls-cert/--tls-key` sets)!
    let dir_tls = temp_dir("p0_5_tls");
    let db_tls = TrajectDb::open(DbConfig::new(&dir_tls).with_pq_tls_enabled(true)).unwrap();
    let bundle_tls = db_tls.verify_compliance().unwrap();
    assert!(bundle_tls.security_posture.pq_tls_enabled);
    drop(db_tls);
    let _ = fs::remove_dir_all(&dir_tls);

    // 4. Live CLI `verify-compliance`: valid pinned `--public-key` PASSES, wrong key FAILS,
    //    forged unsigned `{"all_passed": true}` FAILS, tampered signed bundle FAILS!
    let srv = spawn_server(db_plain, "127.0.0.1:0", 4).unwrap();
    let pk_file = dir_plain.join("attestation_vk.json");
    fs::write(&pk_file, vk.to_json()).unwrap();
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let cli_pinned = Command::new(bin)
        .args([
            "verify-compliance",
            "--url",
            &format!("http://{}", srv.addr),
            "--api-key",
            "k_super",
            "--public-key",
            &pk_file.display().to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cli_pinned.status.success(),
        "CLI pinned verify-compliance failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cli_pinned.stdout),
        String::from_utf8_lossy(&cli_pinned.stderr)
    );

    // Wrong pinned public key -> MUST exit non-zero!
    let wrong_sk = HybridPqSigningKey::generate().unwrap();
    let wrong_vk = wrong_sk.verifying_key();
    let cli_wrong_key = Command::new(bin)
        .args([
            "verify-compliance",
            "--url",
            &format!("http://{}", srv.addr),
            "--api-key",
            "k_super",
            "--public-key",
            &wrong_vk.to_json(),
        ])
        .output()
        .unwrap();
    assert!(
        !cli_wrong_key.status.success(),
        "CLI verify-compliance MUST fail when signed by a different key"
    );
    srv.stop();

    // Rogue mock HTTP server returning unsigned forged `{"all_passed": true}` -> MUST exit non-zero!
    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_handle = thread::spawn(move || {
        if let Ok((mut s, _)) = mock_listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let forged = r#"{"all_passed":true,"primitives_tested":11,"passed_count":11}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                forged.len(),
                forged
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let cli_forged = Command::new(bin)
        .args([
            "verify-compliance",
            "--url",
            &format!("http://{mock_addr}"),
            "--public-key",
            &pk_file.display().to_string(),
        ])
        .output()
        .unwrap();
    let _ = mock_handle.join();
    assert!(
        !cli_forged.status.success(),
        "CLI verify-compliance MUST reject forged unsigned {{\"all_passed\":true}}"
    );

    // Rogue mock HTTP server returning a tampered bundle -> MUST exit non-zero!
    let mut tampered = bundle_plain.clone();
    tampered.security_posture.tde_enabled = !tampered.security_posture.tde_enabled;
    let tampered_envelope = format!(
        r#"{{"all_passed":true,"bundle":{}}}"#,
        tampered.to_json()
    );
    let mock_listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr2 = mock_listener2.local_addr().unwrap();
    let mock_handle2 = thread::spawn(move || {
        if let Ok((mut s, _)) = mock_listener2.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                tampered_envelope.len(),
                tampered_envelope
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let cli_tampered = Command::new(bin)
        .args([
            "verify-compliance",
            "--url",
            &format!("http://{mock_addr2}"),
            "--public-key",
            &pk_file.display().to_string(),
        ])
        .output()
        .unwrap();
    let _ = mock_handle2.join();
    assert!(
        !cli_tampered.status.success(),
        "CLI verify-compliance MUST reject tampered ComplianceEvidenceBundle"
    );

    // 5. Tampered SIEM audit chain -> `TrajectDb::verify_compliance` MUST fail closed with Corruption!
    let audit_path = dir_plain.join("audit").join("siem_audit.jsonl");
    let raw_audit = fs::read_to_string(&audit_path).unwrap();
    let tampered_audit = raw_audit.replacen("allow", "EVIL!", 1);
    assert_ne!(raw_audit, tampered_audit);
    fs::write(&audit_path, tampered_audit).unwrap();

    let mut cfg_re = DbConfig::new(&dir_plain);
    cfg_re.key_ring = Some(KeyRing::new(1, [0x55u8; 32]));
    let db_tampered = TrajectDb::open(cfg_re).unwrap();
    let err_audit = db_tampered.verify_compliance().unwrap_err();
    assert!(
        matches!(&err_audit, DbError::Corruption(m) if m.contains("SIEM audit chain verification failed")),
        "expected SIEM audit chain Corruption failure, got {err_audit:?}"
    );

    drop(db_tampered);
    let _ = fs::remove_dir_all(&dir_plain);
}

// =================================================================================================
// [RT5-P1-2] `reencrypt_v111_catalogs` Preserves Geo Audit Chain & External Tables Across TDE/Rotate
// =================================================================================================

#[test]
fn test_rt5_p1_2_reencrypt_v111_catalogs_preserves_geo_audit_chain_and_external_tables() {
    let dir = temp_dir("p1_2_reencrypt");
    let db_dir = dir.join("db");
    fs::create_dir_all(&db_dir).unwrap();
    let (lake_root, pq_path, _) = seed_parquet_and_iceberg(&dir);

    let cfg = DbConfig::new(&db_dir)
        .with_region_id("us-east-1")
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    let db = TrajectDb::open(cfg).unwrap();

    // Seed geo policy + trigger 2 violations to populate tamper-evident hash-chained violation log!
    let eu = RegionId::new("eu-west-1").unwrap();
    db.set_geo_residency_policy(
        GeoResidencyPolicy::strict_pinned("eu-corp", eu.clone(), vec![eu]).unwrap(),
    )
    .unwrap();
    for i in 0..2 {
        let mut attrs = BTreeMap::new();
        attrs.insert("org_id".into(), JsonValue::String("eu-corp".into()));
        assert!(db
            .ingest_spans(vec![Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("viol_{i}"),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: now_unix_nanos(),
                end_ns: now_unix_nanos() + 1_000,
                attributes: attrs,
                ..Span::default()
            }])
            .is_err());
    }
    let st_before = db.geo_replication_status().unwrap();
    assert_eq!(st_before.get("violations_blocked"), Some(&JsonValue::Int(2)));
    assert_eq!(st_before.get("audit_events_count"), Some(&JsonValue::Int(2)));
    assert_eq!(st_before.get("audit_chain_valid"), Some(&JsonValue::Bool(true)));

    // Register external lake table, then tighten access policy BEFORE enabling TDE!
    let pq_uri = format!("file://{}", pq_path.display());
    let reg_entry = db
        .register_external_lake_table(
            "acme",
            "ext_keep",
            ExternalTableFormat::Parquet,
            &pq_uri,
            false,
            BTreeMap::new(),
        )
        .unwrap();
    db.set_external_access_policy(ExternalAccessPolicy::fail_closed())
        .unwrap();

    // Enable TDE (triggers `reencrypt_v111_catalogs` plaintext -> encrypted)
    let kms = Arc::new(LocalKmsProvider::from_master_key([0x66u8; 32]));
    db.set_kms_provider(kms, "trajectdb-master").unwrap();
    db.rotate_encryption_key(1, [0x66u8; 32]).unwrap();

    // Verify geo audit chain, violation counter, and external table survived 100% intact!
    let st_after_tde = db.geo_replication_status().unwrap();
    assert_eq!(
        st_after_tde.get("violations_blocked"),
        Some(&JsonValue::Int(2)),
        "geo violations_blocked must NOT be wiped by reencrypt_v111_catalogs"
    );
    assert_eq!(
        st_after_tde.get("audit_events_count"),
        Some(&JsonValue::Int(2)),
        "geo audit chain must NOT be wiped by reencrypt_v111_catalogs"
    );
    assert_eq!(
        st_after_tde.get("audit_chain_valid"),
        Some(&JsonValue::Bool(true))
    );
    let tables_after_tde = db.list_external_tables(None).unwrap();
    assert_eq!(tables_after_tde.len(), 1, "external table must NOT be silently dropped");
    assert_eq!(
        tables_after_tde[0].get("name"),
        Some(&JsonValue::String("ext_keep".into()))
    );
    assert_eq!(
        tables_after_tde[0].get("created_at_ns"),
        Some(&JsonValue::Int(reg_entry.created_at_ns as i64))
    );

    // Verify BOTH files on disk are KMS-encrypted (`flags == 0x01`)!
    let tgeo_raw = fs::read(db_dir.join("cluster").join("geo_residency.tgeo")).unwrap();
    assert_eq!(&tgeo_raw[0..6], b"TGEO01");
    assert_eq!(tgeo_raw[6], 0x01);
    let text_raw = fs::read(db_dir.join("external_tables.text01")).unwrap();
    assert_eq!(&text_raw[0..6], b"TEXT01");
    assert_eq!(text_raw[6], 0x01);

    // Also test live KMS key rotation (kid 1 -> kid 2) preserves EVERYTHING!
    let rot = db.rotate_kms_key("super").unwrap();
    assert!(rot.new_kid > rot.old_kid);
    let st_after_rot = db.geo_replication_status().unwrap();
    assert_eq!(st_after_rot.get("violations_blocked"), Some(&JsonValue::Int(2)));
    assert_eq!(st_after_rot.get("audit_events_count"), Some(&JsonValue::Int(2)));
    assert_eq!(db.list_external_tables(None).unwrap().len(), 1);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// [RT5-P1-3] Sensitive Webhook Headers Auto-Promoted to `secret_headers`, Redacted & KMS-Protected
// =================================================================================================

#[test]
fn test_rt5_p1_3_cdc_sensitive_webhook_headers_auto_promoted_and_redacted() {
    let dir = temp_dir("p1_3_cdc_hdrs");
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(KeyRing::new(1, [0x77u8; 32]));
    cfg.api_keys = vec!["k_super".into()];
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    let secrets = [
        ("Authorization", "Bearer top-secret-bearer-111"),
        ("Proxy-Authorization", "Basic proxy-cred-222"),
        ("X-API-Key", "api-key-val-333"),
        ("Cookie", "sid=cookie-val-444"),
        ("X-Custom-Token", "tok-val-555"),
        ("X-Webhook-Secret", "sec-val-666"),
        ("X-Signing-Key", "sign-key-777"),
    ];
    let body = format!(
        r#"{{
            "sink_id": "wh_auto_promote",
            "tenant_id": "acme",
            "target": {{
                "type": "webhook",
                "url": "https://hooks.example.com/events",
                "headers": {{
                    "Authorization": "{}",
                    "Proxy-Authorization": "{}",
                    "X-API-Key": "{}",
                    "Cookie": "{}",
                    "X-Custom-Token": "{}",
                    "X-Webhook-Secret": "{}",
                    "X-Signing-Key": "{}",
                    "X-Env": "prod"
                }}
            }}
        }}"#,
        secrets[0].1, secrets[1].1, secrets[2].1, secrets[3].1, secrets[4].1, secrets[5].1, secrets[6].1
    );

    let (st_reg, raw_reg) = http_raw(
        &srv.addr,
        "POST",
        "/api/v1/streaming/cdc-sinks",
        Some("k_super"),
        Some(&body),
    );
    assert_eq!(st_reg, 201, "register sink failed: {raw_reg}");
    let (st_list, raw_list) = http_raw(
        &srv.addr,
        "GET",
        "/api/v1/streaming/cdc-sinks",
        Some("k_super"),
        None,
    );
    assert_eq!(st_list, 200);
    let (st_stats, raw_stats) = http_raw(
        &srv.addr,
        "GET",
        "/api/v1/streaming/cdc-sinks/stats",
        Some("k_super"),
        None,
    );
    assert_eq!(st_stats, 200);
    let (_, err_mcp, raw_mcp) =
        mcp_tool_call(&srv.addr, Some("k_super"), "list_streaming_pipelines", "{}");
    assert!(!err_mcp);

    for (label, payload) in [
        ("POST", &raw_reg),
        ("GET list", &raw_list),
        ("GET stats", &raw_stats),
        ("MCP", &raw_mcp),
    ] {
        for (hdr_name, secret_val) in &secrets {
            assert!(
                !payload.contains(secret_val),
                "{label} leaked sensitive header {hdr_name} value!"
            );
        }
        assert!(payload.contains("[REDACTED]"), "{label} missing [REDACTED]");
        assert!(payload.contains("prod"), "{label} dropped non-sensitive X-Env header");
    }

    // Verify all 7 headers are in `secret_headers` and ONLY `X-Env` remains in plain `headers`!
    let parsed_reg = json::parse(&raw_reg).unwrap();
    let target = parsed_reg
        .get("sink")
        .and_then(|s| s.get("target"))
        .unwrap();
    let plain_hdrs = target.get("headers").and_then(|h| h.as_object()).unwrap();
    assert_eq!(plain_hdrs.len(), 1);
    assert_eq!(
        plain_hdrs.get("X-Env"),
        Some(&JsonValue::String("prod".into()))
    );
    let sec_hdrs = target
        .get("secret_headers")
        .and_then(|h| h.as_object())
        .unwrap();
    assert_eq!(sec_hdrs.len(), 7);
    for (hdr_name, _) in &secrets {
        assert_eq!(
            sec_hdrs.get(*hdr_name),
            Some(&JsonValue::String("[REDACTED]".into())),
            "header {hdr_name} must be promoted into secret_headers"
        );
    }

    srv.stop();

    // Also prove fail-closed without TDE: passing `Authorization` in plain `headers` on a
    // non-TDE DB MUST be rejected because it was auto-promoted to a credential!
    let dir_no_tde = temp_dir("p1_3_no_tde");
    let mut cfg_no_tde = DbConfig::new(&dir_no_tde);
    cfg_no_tde.api_keys = vec!["k_super".into()];
    let db_no_tde = TrajectDb::open(cfg_no_tde).unwrap();
    let srv_no_tde = spawn_server(db_no_tde, "127.0.0.1:0", 4).unwrap();
    let (st_deny_plain, raw_deny_plain) = http_raw(
        &srv_no_tde.addr,
        "POST",
        "/api/v1/streaming/cdc-sinks",
        Some("k_super"),
        Some(r#"{"sink_id":"wh_no_tde","target":{"type":"webhook","url":"https://hooks.example.com/x","headers":{"Authorization":"Bearer leaked"}}}"#),
    );
    assert!(
        st_deny_plain == 400 || st_deny_plain == 403,
        "plaintext DB must refuse auto-promoted sensitive header, got {st_deny_plain}: {raw_deny_plain}"
    );
    srv_no_tde.stop();

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_no_tde);
}

// =================================================================================================
// [RT5-P1-4] Federated JOIN Predicate Non-Leakage (`WHERE s.model = 'gpt-4'` on Joined Table)
// =================================================================================================

#[test]
fn test_rt5_p1_4_federated_join_predicate_non_leakage() {
    let dir = temp_dir("p1_4_join_pred");
    let db_dir = dir.join("db");
    fs::create_dir_all(&db_dir).unwrap();
    let (lake_root, pq_path, ice_dir) = seed_parquet_and_iceberg(&dir);

    let mut cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    cfg.key_ring = Some(KeyRing::new(1, [0x88u8; 32]));
    let db = TrajectDb::open(cfg).unwrap();

    let pq_uri = format!("file://{}", pq_path.display());
    let ice_uri = format!("file://{}", ice_dir.display());
    db.register_external_lake_table(
        "default",
        "ext_events",
        ExternalTableFormat::Parquet,
        &pq_uri,
        false,
        BTreeMap::new(),
    )
    .unwrap();

    let now = now_unix_nanos();
    db.ingest_spans(vec![
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "s_alice".into(),
            user_id: "u_alice".into(),
            model: "gpt-4".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now,
            end_ns: now + 10_000,
            ..Span::default()
        },
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "s_bob".into(),
            user_id: "u_bob".into(),
            model: "claude-3".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now + 1_000,
            end_ns: now + 20_000,
            ..Span::default()
        },
    ])
    .unwrap();

    // 1. Registered external table on LEFT (`FROM ext_events`, NO alias!) joined with `spans s` + `WHERE s.model = 'gpt-4'`!
    let res1 = db
        .query(
            "SELECT ext_events.user_id, ext_events.tier, s.model \
             FROM ext_events INNER JOIN spans s ON ext_events.user_id = s.user_id \
             WHERE s.model = 'gpt-4'",
        )
        .unwrap();
    assert_eq!(res1.rows.len(), 1, "joined predicate s.model='gpt-4' must NOT leak into ext_events");
    assert_eq!(res1.rows[0][0], JsonValue::String("u_alice".into()));
    assert_eq!(res1.rows[0][2], JsonValue::String("gpt-4".into()));

    // 2. Inline `parquet(...)` on LEFT joined with `spans s` + `WHERE s.model = 'gpt-4'`!
    let res2 = db
        .query(&format!(
            "SELECT e.user_id, s.model \
             FROM parquet('{pq_uri}') e INNER JOIN spans s ON e.user_id = s.user_id \
             WHERE s.model = 'gpt-4'"
        ))
        .unwrap();
    assert_eq!(res2.rows.len(), 1);
    assert_eq!(res2.rows[0][0], JsonValue::String("u_alice".into()));

    // 3. Inline `iceberg(...)` on LEFT joined with `spans s` + `WHERE s.model = 'gpt-4'`!
    let res3 = db
        .query(&format!(
            "SELECT e.user_id, s.model \
             FROM iceberg('{ice_uri}') e INNER JOIN spans s ON e.user_id = s.user_id \
             WHERE s.model = 'gpt-4'"
        ))
        .unwrap();
    assert_eq!(res3.rows.len(), 1);
    assert_eq!(res3.rows[0][0], JsonValue::String("u_alice".into()));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// [RT5-P1-5] Stateless S3 `ingest_spans_lww` Feeds Live Spans Into O(1) Incremental Rollup MVs
// =================================================================================================

#[test]
fn test_rt5_p1_5_stateless_s3_lww_feeds_incremental_rollups() {
    let dir = temp_dir("p1_5_s3_lww_rollup");
    let s3_dir = dir.join("s3_bucket");
    let data_dir = dir.join("node_data");
    fs::create_dir_all(&s3_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    let store = Arc::new(LocalFsObjectStore::new(&s3_dir).unwrap());
    let s3_cfg = StatelessS3Config {
        prefix: "rt5-test".into(),
        durability: StatelessDurability::Sync,
        snapshot_every: 100,
        ..StatelessS3Config::default()
    };
    let cfg = DbConfig::new(&data_dir).with_stateless_s3(store, s3_cfg);
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE ROLLUP VIEW s3_lww_sla \
         BUCKET 60s \
         GROUP BY model \
         METRICS COUNT, SUM(cost_usd)",
    )
    .unwrap();

    let bucket_ns: u64 = 1_760_000_040_000_000_000;
    let tid1 = TraceId::new_random();
    let sid1 = SpanId::new_random();
    let tid2 = TraceId::new_random();
    let sid2 = SpanId::new_random();
    let tid_del = TraceId::new_random();
    let sid_del = SpanId::new_random();

    let mut del_attrs = BTreeMap::new();
    del_attrs.insert("is_deleted".into(), JsonValue::Bool(true));

    db.ingest_spans_lww(vec![
        Span {
            trace_id: tid1,
            span_id: sid1,
            name: "live_1".into(),
            model: "gpt-5".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: bucket_ns + 1_000,
            end_ns: bucket_ns + 50_000,
            cost_usd: 0.25,
            ..Span::default()
        },
        Span {
            trace_id: tid2,
            span_id: sid2,
            name: "live_2".into(),
            model: "gpt-5".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: bucket_ns + 2_000,
            end_ns: bucket_ns + 60_000,
            cost_usd: 0.75,
            ..Span::default()
        },
        Span {
            trace_id: tid_del,
            span_id: sid_del,
            name: "tombstone_ignored".into(),
            model: "gpt-5".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: bucket_ns + 3_000,
            end_ns: bucket_ns + 70_000,
            cost_usd: 999.0,
            attributes: del_attrs,
            ..Span::default()
        },
    ])
    .unwrap();

    let res = db
        .query("SELECT model, count, sum_cost_usd FROM rollup('s3_lww_sla')")
        .unwrap();
    assert_eq!(res.rows.len(), 1, "stateless_s3 ingest_spans_lww MUST feed incremental rollups");
    assert_eq!(res.rows[0][0], JsonValue::String("gpt-5".into()));
    assert_eq!(res.rows[0][1], JsonValue::Int(2));
    let sum_cost = res.rows[0][2].as_f64().unwrap();
    assert!((sum_cost - 1.0).abs() < 1e-6, "got sum_cost={sum_cost}");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// [RT5-P1-6] Path Traversal (`/.`, `/..`, `%2e`, `%2e%2e`) & Python/TS SDK Segment Validation
// =================================================================================================

#[test]
fn test_rt5_p1_6_path_traversal_and_python_ts_sdk_segment_validation() {
    let dir = temp_dir("p1_6_path_sdk");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["k_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Direct `handle_request`: trailing `/.`, `/..`, `%2e`, `%2e%2e`, control bytes -> 400!
    for bad_path in [
        "/api/v1/cluster/geo/policies/..",
        "/api/v1/cluster/geo/policies/.",
        "/api/v1/lake/external-tables/%2e%2e",
        "/api/v1/lake/external-tables/%2E",
        "/api/v1/streaming/sources/..",
        "/api/v1/streaming/rollups/./query",
        "/api/v1/stats/.",
        "/..",
        "/.",
        "/api/v1/cluster/geo/policies/foo%00bar",
    ] {
        let mut headers = HashMap::new();
        headers.insert("x-api-key".into(), "k_super".into());
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "DELETE".into(),
                path: bad_path.into(),
                query: String::new(),
                headers,
                body: Vec::new(),
            },
        );
        assert_eq!(
            resp.status, 400,
            "path '{bad_path}' MUST be rejected with 400, got {}",
            resp.status
        );
    }

    // 2. Python SDK segment validation (rejects "", ".", "..", control chars BEFORE HTTP I/O!)
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let py_sdk_dir = manifest_dir.join("sdk").join("python");
    let py_script = format!(
        r#"
import sys
sys.path.insert(0, r"{py_dir}")
from trajectdb import TrajectClient

c = TrajectClient("http://127.0.0.1:1", api_key="k_super")
bad_values = ["", ".", "..", "foo\nbar", "a\x00b", "x\x7fy"]
calls = [
    lambda v: c.delete_geo_residency_policy(v),
    lambda v: c.drop_external_table(v),
    lambda v: c.drop_stream_source(v),
    lambda v: c.drop_cdc_sink(v),
    lambda v: c.drop_rollup_view(v),
    lambda v: c.query_rollup_view(v),
    lambda v: c.trace_tree(v),
    lambda v: c.download_media(v),
    lambda v: c.iceberg_set_ref(v, "tbl", "b", 1),
    lambda v: c.iceberg_set_ref("ns", v, "b", 1),
]
for fn in calls:
    for bad in bad_values:
        try:
            fn(bad)
            raise AssertionError(f"expected ValueError for {{bad!r}}")
        except ValueError:
            pass
print("PY_PATH_SEG_VALIDATION_OK")
"#,
        py_dir = py_sdk_dir.display()
    );
    let py_out = Command::new("python3")
        .args(["-c", &py_script])
        .output()
        .expect("run python3 SDK path validation");
    assert!(
        py_out.status.success(),
        "Python SDK validation failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&py_out.stdout),
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert!(String::from_utf8_lossy(&py_out.stdout).contains("PY_PATH_SEG_VALIDATION_OK"));

    // 3. TypeScript SDK segment validation (rejects "", ".", "..", control chars BEFORE HTTP I/O!)
    let ts_sdk_path = manifest_dir
        .join("sdk")
        .join("typescript")
        .join("trajectdb.ts");
    let ts_script = format!(
        r#"
import {{ TrajectClient }} from "{ts_path}";
const c = new TrajectClient({{ baseUrl: "http://127.0.0.1:1", apiKey: "k_super" }});
const badValues = ["", ".", "..", "foo\r\nbar", "a\u0000b", "x\u007fy"];
const calls = [
  (v) => c.deleteGeoResidencyPolicy(v),
  (v) => c.dropExternalTable(v),
  (v) => c.dropStreamSource(v),
  (v) => c.dropCdcSink(v),
  (v) => c.dropRollupView(v),
  (v) => c.queryRollupView(v),
  (v) => c.icebergSetRef(v, "tbl", "b", 1),
  (v) => c.icebergSetRef("ns", v, "b", 1),
  (v) => c.icebergRemoveRef(v, "tbl", "b"),
];
try {{
  for (const fn of calls) {{
    for (const bad of badValues) {{
      let threw = false;
      try {{
        await fn(bad);
      }} catch (e) {{
        threw = String(e).includes("forbidden") || String(e).includes("non-empty");
      }}
      if (!threw) {{
        throw new Error("expected path segment validation error for " + JSON.stringify(bad));
      }}
    }}
  }}
  console.log("TS_PATH_SEG_VALIDATION_OK");
}} finally {{
  c.close();
}}
"#,
        ts_path = ts_sdk_path.display()
    );
    if let Ok(ts_out) = Command::new("node")
        .arg("--experimental-strip-types")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&ts_script)
        .output()
    {
        if ts_out.status.success() {
            assert!(String::from_utf8_lossy(&ts_out.stdout).contains("TS_PATH_SEG_VALIDATION_OK"));
        } else {
            let stderr = String::from_utf8_lossy(&ts_out.stderr);
            assert!(
                stderr.contains("ERR_UNKNOWN_FILE_EXTENSION")
                    || stderr.contains("bad option: --experimental-strip-types"),
                "TS SDK path segment validation failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&ts_out.stdout),
                stderr
            );
        }
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// [RT2-P0-2] Coordinator CLI `--kms-key-file` / `--kms-key-env` / `TRAJECTDB_KMS_KEY_HEX` Wiring
// =================================================================================================

#[test]
fn test_rt2_p0_2_coordinator_cli_kms_flags_and_spill_tde() {
    let dir = temp_dir("rt2_p0_2_coord_kms");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 1. Help documents `--kms-key-file` & `--kms-key-env`
    let help = Command::new(bin)
        .args(["coordinator", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(help_txt.contains("--kms-key-file"));
    assert!(help_txt.contains("--kms-key-env"));

    // 2. Unset `--kms-key-env` fails closed!
    let bad_env = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            "127.0.0.1:0",
            "--shards",
            "0=http://127.0.0.1:19999",
            "--kms-key-env",
            "TRAJECTDB_MISSING_KMS_TEST_VAR_8888",
        ])
        .output()
        .unwrap();
    assert!(!bad_env.status.success());

    // 3. Valid `--kms-key-file` boots coordinator with `spill_tde=true`!
    let key_hex = hex_encode(&[0xABu8; 32]);
    let key_file = dir.join("coord_kms.key");
    fs::write(&key_file, &key_hex).unwrap();
    let mut child1 = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            "127.0.0.1:0",
            "--shards",
            "0=http://127.0.0.1:19999",
            "--workers",
            "2",
            "--kms-key-file",
            &key_file.display().to_string(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn coordinator with --kms-key-file");
    let mut line1 = String::new();
    BufReader::new(child1.stdout.take().unwrap())
        .read_line(&mut line1)
        .unwrap();
    let _ = child1.kill();
    let _ = child1.wait();
    assert!(
        line1.contains("spill_tde=true"),
        "expected spill_tde=true with --kms-key-file, got: {line1}"
    );

    // 4. `TRAJECTDB_KMS_KEY_HEX` env var boots coordinator with `spill_tde=true`!
    let mut child2 = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            "127.0.0.1:0",
            "--shards",
            "0=http://127.0.0.1:19999",
            "--workers",
            "2",
        ])
        .env("TRAJECTDB_KMS_KEY_HEX", &key_hex)
        .env_remove("TRAJECTDB_KMS_KEY_FILE")
        .env_remove("TRAJECTDB_KMS_KEYS")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn coordinator with TRAJECTDB_KMS_KEY_HEX");
    let mut line2 = String::new();
    BufReader::new(child2.stdout.take().unwrap())
        .read_line(&mut line2)
        .unwrap();
    let _ = child2.kill();
    let _ = child2.wait();
    assert!(
        line2.contains("spill_tde=true"),
        "expected spill_tde=true with TRAJECTDB_KMS_KEY_HEX, got: {line2}"
    );

    let _ = fs::remove_dir_all(&dir);
}
