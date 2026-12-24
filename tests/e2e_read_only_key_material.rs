//! read-only requests never create attestation key material.
//!
//! `SHOW ATTESTATION PUBLIC KEY`, `PROVE TRACE`, `VERIFY COMPLIANCE` and
//! `GET /api/v1/security/attestation-key` are allowed for read-only requests
//! (`X-TrajectDB-Read-Only: 1`, e.g. Studio `--read-only`). On a node that has no attestation key
//! yet they must fail with 403 and leave `<data_dir>/kms/` untouched, instead of generating (and,
//! under TDE, persisting) a new key. Once a writable request has created the keys, the same
//! read-only requests succeed and only load them.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::{HttpRequest, HttpResponse};
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, TrajectDb};

const KEY_FILES: [&str; 3] = ["attestation.tae2", "attestation.key", "attestation_pq.key"];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tra74_keys_{tag}_{}_{}",
            std::process::id(),
            TraceId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn present_key_files(dir: &Path) -> Vec<&'static str> {
    let kms = dir.join("kms");
    KEY_FILES
        .iter()
        .copied()
        .filter(|name| kms.join(name).exists())
        .collect()
}

fn request(read_only: bool, method: &str, path: &str, body: &str) -> HttpRequest {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    if read_only {
        headers.insert("x-trajectdb-read-only".to_string(), "1".to_string());
    }
    HttpRequest {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers,
        body: body.as_bytes().to_vec(),
    }
}

fn ro_sql(db: &TrajectDb, sql: &str) -> HttpResponse {
    let body = format!(r#"{{"query":"{sql}"}}"#);
    handle_request(db, &request(true, "POST", "/api/v1/query", &body))
}

fn ro_attestation_key(db: &TrajectDb) -> HttpResponse {
    handle_request(
        db,
        &request(true, "GET", "/api/v1/security/attestation-key", ""),
    )
}

fn body_text(resp: &HttpResponse) -> String {
    String::from_utf8_lossy(&resp.body).into_owned()
}

fn tenant_span(trace_id: TraceId, step_index: u32, start_ns: u64) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("tenant_id".into(), JsonValue::String("tenant_alpha".into()));
    attrs.insert("project_id".into(), JsonValue::String("tenant_alpha".into()));
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: format!("step_{step_index}"),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        step_index,
        start_ns,
        end_ns: start_ns + 25_000_000,
        attributes: attrs,
        ..Span::default()
    }
}

#[test]
fn read_only_requests_never_create_attestation_keys_under_tde() {
    let dir = TempDir::new("tde");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.key_ring = Some(KeyRing::new(1, [0x74u8; 32]));
    let db = TrajectDb::open(cfg).unwrap();

    let tid = TraceId::new_random();
    let base_ns = now_unix_nanos();
    db.ingest_spans(vec![
        tenant_span(tid, 0, base_ns),
        tenant_span(tid, 1, base_ns + 50_000_000),
    ])
    .unwrap();
    let prove_sql = format!("PROVE TRACE '{}' TENANT 'tenant_alpha'", tid.to_hex());

    assert!(
        present_key_files(&dir.0).is_empty(),
        "a fresh TDE database must start without attestation key files"
    );

    // 1. Read-only requests on a node without attestation keys: 403, and no key file appears.
    for sql in [
        "SHOW ATTESTATION PUBLIC KEY",
        "VERIFY COMPLIANCE",
        prove_sql.as_str(),
    ] {
        let resp = ro_sql(&db, sql);
        assert_eq!(
            resp.status,
            403,
            "read-only `{sql}` must not create key material: {}",
            body_text(&resp)
        );
        assert!(
            present_key_files(&dir.0).is_empty(),
            "read-only `{sql}` wrote key files {:?}",
            present_key_files(&dir.0)
        );
    }
    let resp = ro_attestation_key(&db);
    assert_eq!(
        resp.status,
        403,
        "read-only GET attestation-key must not create key material: {}",
        body_text(&resp)
    );
    assert!(
        present_key_files(&dir.0).is_empty(),
        "read-only GET attestation-key wrote key files {:?}",
        present_key_files(&dir.0)
    );

    // 2. Positive control: a writable request creates and persists (sealed) both keys.
    let pk = db.query("SHOW ATTESTATION PUBLIC KEY").unwrap();
    let key_id = pk.rows[0][0].as_str().unwrap().to_string();
    db.query(&prove_sql).unwrap();
    let kms = dir.0.join("kms");
    assert!(kms.join("attestation_pq.key").exists());
    assert!(kms.join("attestation.tae2").exists());
    let pq_before = fs::read(kms.join("attestation_pq.key")).unwrap();
    let hmac_before = fs::read(kms.join("attestation.tae2")).unwrap();

    // 3. The same read-only requests now succeed by loading the existing keys only.
    for sql in ["SHOW ATTESTATION PUBLIC KEY", prove_sql.as_str()] {
        let resp = ro_sql(&db, sql);
        assert_eq!(
            resp.status,
            200,
            "read-only `{sql}` must work once keys exist: {}",
            body_text(&resp)
        );
    }
    let resp = ro_sql(&db, "SHOW ATTESTATION PUBLIC KEY");
    assert!(
        body_text(&resp).contains(&key_id),
        "read-only SHOW ATTESTATION PUBLIC KEY must return the existing key {key_id}"
    );
    let resp = ro_attestation_key(&db);
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    let parsed = json::parse(&body_text(&resp)).unwrap();
    assert_eq!(
        parsed.get("key_id").and_then(|v| v.as_str()),
        Some(key_id.as_str())
    );
    assert_eq!(fs::read(kms.join("attestation_pq.key")).unwrap(), pq_before);
    assert_eq!(fs::read(kms.join("attestation.tae2")).unwrap(), hmac_before);
}

#[test]
fn read_only_requests_never_generate_ephemeral_keys_without_tde() {
    let dir = TempDir::new("plain");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // Without a KeyRing keys are RAM-only, but a read-only request still must not create one.
    let resp = ro_sql(&db, "SHOW ATTESTATION PUBLIC KEY");
    assert_eq!(resp.status, 403, "{}", body_text(&resp));
    let resp = ro_attestation_key(&db);
    assert_eq!(resp.status, 403, "{}", body_text(&resp));

    // A writable request creates the in-memory key; read-only requests then reuse that key.
    let pk = db.query("SHOW ATTESTATION PUBLIC KEY").unwrap();
    let key_id = pk.rows[0][0].as_str().unwrap().to_string();
    let resp = ro_sql(&db, "SHOW ATTESTATION PUBLIC KEY");
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert!(body_text(&resp).contains(&key_id));
    assert!(
        present_key_files(&dir.0).is_empty(),
        "no plaintext attestation key may be written without a KeyRing"
    );
}
