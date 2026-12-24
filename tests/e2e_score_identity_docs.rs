use std::collections::HashMap;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::error::Result;
use trajectdb::model::ids::TraceId;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tra378_{tag}_{}",
            TraceId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn post_score(db: &TrajectDb, body: &str) {
    let resp = handle_request(
        db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/scores".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: body.as_bytes().to_vec(),
        },
    );
    assert_eq!(
        resp.status,
        201,
        "POST /api/v1/scores failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
}

#[test]
fn docs_specify_score_id_precedence_and_lww_update_delete_rules() {
    let rest_doc = std::fs::read_to_string("docs/interfaces/http-rest-api.md").unwrap();
    assert!(rest_doc.contains("score_id"));
    assert!(rest_doc.contains("idempotency_key"));
    assert!(rest_doc.contains("creates a new score"));
    assert!(rest_doc.contains("built-in-tables.md"));

    let tables_doc = std::fs::read_to_string("docs/reference/built-in-tables.md").unwrap();
    assert!(tables_doc.contains("Score Identity & LWW Upsert / Delete Rules"));
    assert!(tables_doc.contains("idempotency_key"));
    assert!(tables_doc.contains("ClickHouse HTTP"));
    assert!(tables_doc.contains("Native TCP"));
    assert!(tables_doc.contains("cluster"));

    let dml_doc = std::fs::read_to_string("docs/sql/statements-dml.md").unwrap();
    assert!(dml_doc.contains("score_id"));
    assert!(dml_doc.contains("idempotency_key"));
    assert!(dml_doc.contains("built-in-tables.md"));
}

#[test]
fn rest_update_and_delete_with_explicit_score_id_and_idempotency_key() -> Result<()> {
    let dir = TempDir::new("rest_controls");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;

    // Control 1: explicit score_id
    let t1 = "4bf92f3577b34da6a3ce929d0e0e4736";
    post_score(
        &db,
        &format!(r#"{{"trace_id":"{t1}","name":"correctness","value":0.2,"_version":1,"score_id":"sc_corr_1"}}"#),
    );
    post_score(
        &db,
        &format!(r#"{{"trace_id":"{t1}","name":"correctness","value":0.9,"_version":2,"score_id":"sc_corr_1"}}"#),
    );
    let r1 = db
        .query(&format!(
            "SELECT count(), avg(value_num) FROM scores WHERE trace_id = '{t1}' AND name = 'correctness'"
        ))?
        .rows;
    assert_eq!(r1[0][0], JsonValue::Int(1));
    assert!((r1[0][1].as_f64().unwrap() - 0.9).abs() < 1e-9);

    post_score(
        &db,
        &format!(r#"{{"trace_id":"{t1}","name":"correctness","_version":3,"is_deleted":1,"score_id":"sc_corr_1"}}"#),
    );
    let r1_del = db
        .query(&format!(
            "SELECT count() FROM scores WHERE trace_id = '{t1}' AND name = 'correctness'"
        ))?
        .rows;
    assert_eq!(r1_del[0][0], JsonValue::Int(0));

    // Control 2: shared idempotency_key
    let t2 = "5bf92f3577b34da6a3ce929d0e0e4737";
    post_score(
        &db,
        &format!(r#"{{"trace_id":"{t2}","name":"correctness","value":0.2,"_version":1,"idempotency_key":"idem_corr_1"}}"#),
    );
    post_score(
        &db,
        &format!(r#"{{"trace_id":"{t2}","name":"correctness","value":0.9,"_version":2,"idempotency_key":"idem_corr_1"}}"#),
    );
    let r2 = db
        .query(&format!(
            "SELECT count(), avg(value_num) FROM scores WHERE trace_id = '{t2}' AND name = 'correctness'"
        ))?
        .rows;
    assert_eq!(r2[0][0], JsonValue::Int(1));
    assert!((r2[0][1].as_f64().unwrap() - 0.9).abs() < 1e-9);

    post_score(
        &db,
        &format!(r#"{{"trace_id":"{t2}","name":"correctness","_version":3,"is_deleted":1,"idempotency_key":"idem_corr_1"}}"#),
    );
    let r2_del = db
        .query(&format!(
            "SELECT count() FROM scores WHERE trace_id = '{t2}' AND name = 'correctness'"
        ))?
        .rows;
    assert_eq!(r2_del[0][0], JsonValue::Int(0));
    Ok(())
}
