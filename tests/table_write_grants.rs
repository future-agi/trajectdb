//! Exercise the authenticated HTTP dispatcher and durable role state without a network listener.
use std::collections::HashMap;
use std::path::PathBuf;
use trajectdb::codec::json;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;

const SPAN: &str = r#"{"trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"1112131415161718","name":"seed","start_ns":1700000000000000000,"end_ns":1700000000001000000}"#;
const OTLP: &str = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"0202030405060708090a0b0c0d0e0f10","spanId":"2112131415161718","name":"otel","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}]}]}]}"#;
const SCORE: &str = r#"{"score_id":"sc1","trace_id":"0102030405060708090a0b0c0d0e0f10","name":"quality","value":0.75}"#;
const INSERT: &str = "INSERT INTO custom_evals VALUES ('e1','ok')";

struct DataDir(PathBuf);

impl DataDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "table_writes_{}_{}", std::process::id(), now_unix_nanos()
        ));
        std::fs::create_dir(&path).expect("fresh data directory");
        Self(path)
    }

    fn open(&self) -> TrajectDb {
        let mut cfg = DbConfig::new(&self.0);
        cfg.api_keys = vec!["admin_key".into()];
        TrajectDb::open(cfg).expect("open database")
    }
}

impl Drop for DataDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn post(db: &TrajectDb, key: &str, path: &str, body: &str, expected: u16) -> String {
    let response = handle_request(db, &HttpRequest {
        method: "POST".into(),
        path: path.into(),
        query: String::new(),
        headers: HashMap::from([
            ("authorization".into(), format!("Bearer {key}")),
            ("content-type".into(), "application/json".into()),
        ]),
        body: body.as_bytes().to_vec(),
    });
    let text = String::from_utf8(response.body).expect("JSON response");
    assert_eq!(response.status, expected, "POST {path}: {body}: {text}");
    text
}

fn sql(db: &TrajectDb, key: &str, query: &str, expected: u16) -> String {
    post(db, key, "/api/v1/query", &format!(r#"{{"query":"{query}"}}"#), expected)
}

fn count(db: &TrajectDb, key: &str, table: &str, expected: i64) {
    let text = sql(db, key, &format!("SELECT COUNT(*) AS n FROM {table}"), 200);
    let result = json::parse(&text).expect("count result");
    let n = result.get("rows").and_then(|r| r.as_array()).and_then(|r| r.first())
        .and_then(|row| row.get("n")).and_then(|v| v.as_i64());
    assert_eq!(n, Some(expected), "{table}: {text}");
}

fn check_mixed_grants(db: &TrajectDb) {
    count(db, "k_bi", "spans", 1);
    sql(db, "k_bi", INSERT, 200);
    sql(db, "k_bi", "DELETE FROM spans WHERE 1=1", 403);
    count(db, "admin_key", "spans", 1);
    post(db, "k_bi", "/api/v1/spans", &SPAN.replace("11121314", "31121314"), 403);
    post(db, "k_bi", "/v1/traces", OTLP, 403);
    count(db, "admin_key", "spans", 1);
    sql(db, "k_bi", "INSERT INTO other_t VALUES ('x')", 403);
    count(db, "admin_key", "other_t", 0);
    post(db, "k_bi", "/api/v1/scores", SCORE, 403);
    count(db, "admin_key", "scores", 0);
    sql(db, "k_bi", "CREATE DATABASE unrelated", 403);
    assert!(db.validate_span_write_scope(&mut [], Some("bi")).is_err());
    assert!(db.validate_score_write_scope(&mut [], Some("bi")).is_err());
    assert!(db.validate_custom_row_write_scope("other_t", &mut [], Some("bi")).is_err());
    db.validate_custom_row_write_scope("CUSTOM_EVALS", &mut [], Some("bi"))
        .expect("mixed-case target has explicit write");
}

fn setup(db: &TrajectDb) {
    for q in [
        "CREATE TABLE custom_evals (id String, note String) ENGINE = MergeTree ORDER BY id",
        "CREATE TABLE other_t (id String) ENGINE = MergeTree ORDER BY id",
        "CREATE ROLE bi API_KEY 'k_bi'",
        "GRANT SELECT ON spans TO bi",
        "GRANT SELECT ON other_t TO bi",
        "GRANT SELECT ON scores TO bi",
        "CREATE ROLE w2 API_KEY 'k_w2'",
        "GRANT WRITE ON spans TO w2",
    ] {
        sql(db, "admin_key", q, 200);
    }
}

// Keep the controls independent: they should also pass with the old grant model.
#[test]
fn explicitly_granted_writes_and_revoke() {
    let dir = DataDir::new();
    let db = dir.open();
    setup(&db);
    sql(&db, "admin_key", "GRANT WRITE ON custom_evals TO bi", 200);
    post(&db, "k_w2", "/api/v1/spans", SPAN, 201);
    count(&db, "k_bi", "spans", 1);
    sql(&db, "k_bi", INSERT, 200);
    count(&db, "admin_key", "custom_evals", 1);
    sql(&db, "k_w2", "DELETE FROM spans WHERE 1=1", 200);
    count(&db, "admin_key", "spans", 0);
    sql(&db, "admin_key", "REVOKE WRITE ON custom_evals FROM bi", 200);
    sql(&db, "k_bi", INSERT, 403);
    sql(&db, "admin_key", "GRANT WRITE ON custom_evals TO bi", 200);
    sql(&db, "k_bi", INSERT, 200);
}

#[test]
fn table_grants_survive_reopen_and_do_not_elevate_reads() {
    for privilege in ["WRITE", "INSERT", "ALL", "UPDATE", "DELETE"] {
        let dir = DataDir::new();
        {
            let db = dir.open();
            setup(&db);
            post(&db, "admin_key", "/api/v1/spans", SPAN, 201);
            sql(&db, "k_bi", "DELETE FROM spans WHERE 1=1", 403);
            sql(&db, "admin_key", &format!("GRANT {privilege} ON custom_evals TO bi"), 200);
            check_mixed_grants(&db);
            count(&db, "admin_key", "custom_evals", 1);
        }
        let db = dir.open();
        check_mixed_grants(&db);
        post(&db, "k_w2", "/api/v1/spans", &SPAN.replace("11121314", "41121314"), 201);
        post(&db, "k_w2", "/v1/traces", OTLP, 200);
        count(&db, "admin_key", "spans", 3);
        sql(&db, "k_w2", "DELETE FROM spans WHERE 1=1", 200);
        count(&db, "admin_key", "spans", 0);
        sql(&db, "admin_key", "GRANT WRITE ON scores TO bi", 200);
        sql(&db, "admin_key", "REVOKE WRITE ON custom_evals FROM bi", 200);
        sql(&db, "k_bi", INSERT, 403);
        sql(&db, "k_bi", "SELECT * FROM custom_evals", 200);
        post(&db, "k_bi", "/api/v1/scores", SCORE, 201);
        count(&db, "admin_key", "scores", 1);
    }
}

#[test]
fn clickhouse_http_and_native_inserts_require_the_target_grant() {
    use trajectdb::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
    let dir = DataDir::new();
    let db = dir.open();
    setup(&db);
    sql(&db, "admin_key", "GRANT WRITE ON custom_evals TO bi", 200);
    let native = LocalDbClickHouseHandler::new(db.clone());
    let mixed = native.authenticate(Some("k_bi")).expect("authenticate mixed writer");
    let writer = native.authenticate(Some("k_w2")).expect("authenticate span writer");
    let row = || vec![json::parse(SPAN).expect("span JSON")];
    let body = format!("INSERT INTO spans FORMAT JSONEachRow\n{}\n", SPAN.replace("11121314", "51121314"));
    post(&db, "k_bi", "/", &body, 403);
    assert!(matches!(native.describe_insert_target("spans", &[], &mixed),
        Err(trajectdb::DbError::PermissionDenied(_))));
    assert!(matches!(native.execute_insert_in_session("spans", row(), &mixed, "mixed_session"),
        Err(trajectdb::DbError::PermissionDenied(_))));
    count(&db, "admin_key", "spans", 0);
    native.describe_insert_target("spans", &[], &writer).expect("sample columns");
    assert_eq!(native.execute_insert("spans", row(), &writer).expect("insert"), 1);
    post(&db, "k_w2", "/", &body, 200);
    count(&db, "admin_key", "spans", 2);
}

#[test]
fn annotations_share_score_write_grants_and_exceptions() {
    let dir = DataDir::new();
    let db = dir.open();
    let admin = |query: &str| {
        sql(&db, "admin_key", query, 200);
    };
    let path = "/api/v1/annotations";
    let annotation = r#"{"trace_id":"0102030405060708090a0b0c0d0e0f10","label":"good"}"#;
    admin("CREATE ROLE scoped API_KEY 'scoped_key'");
    admin("CREATE ROLE broad WRITE API_KEY 'broad_key'");
    post(&db, "broad_key", path, annotation, 403);
    admin("GRANT SELECT ON * TO broad");

    for alias in ["annotations", "eval_results", "scores"] {
        admin(&format!("GRANT WRITE ON {alias} TO scoped"));
        post(&db, "scoped_key", path, annotation, 201);
        admin(&format!("REVOKE ALL ON {alias} FROM scoped"));

        admin(&format!("REVOKE WRITE ON {alias} FROM broad"));
        post(&db, "broad_key", path, annotation, 403);
        post(&db, "broad_key", "/api/v1/scores", SCORE, 403);
        admin(&format!("GRANT WRITE ON {alias} TO broad"));
        post(&db, "broad_key", path, annotation, 201);
    }
    count(&db, "admin_key", "scores", 6);

    admin("CREATE POLICY result_trace ON eval_results FOR broad USING (trace_id = '0102030405060708090a0b0c0d0e0f10')");
    post(&db, "broad_key", path, &annotation.replace("01020304", "11020304"), 403);
    post(&db, "broad_key", path, annotation, 201);
}

#[test]
fn uploads_keep_broad_access_and_respect_named_grants_and_revokes() {
    let dir = DataDir::new();
    let db = dir.open();
    for q in [
        "CREATE ROLE broad WRITE API_KEY 'broad_key'",
        "CREATE ROLE scoped API_KEY 'scoped_key'",
        "GRANT WRITE ON spans TO scoped",
    ] {
        sql(&db, "admin_key", q, 200);
    }
    let blob = r#"{"data_b64":"YWJj"}"#;
    let image = r#"{"width":1,"height":1,"pixel_format":"gray8","pixels_b64":"AQ=="}"#;
    let media = r#"{"data_text":"asset"}"#;
    let push = r#"{"mode":"push","chunks":[{"hash":"6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85","data_b64":"YWJj"}]}"#;
    for (path, payload, status) in [
        ("/api/v1/blobs", blob, 201),
        ("/api/v1/media/image", image, 201),
        ("/api/v1/media", media, 201),
        ("/api/v1/edge/sync", push, 200),
    ] {
        post(&db, "broad_key", path, payload, status);
        post(&db, "scoped_key", path, payload, 403);
    }
    sql(&db, "admin_key", "GRANT WRITE ON blobs TO scoped", 200);
    post(&db, "scoped_key", "/api/v1/blobs", blob, 201);
    post(&db, "scoped_key", "/api/v1/media", media, 403);
    sql(&db, "admin_key", "GRANT WRITE ON media_assets TO scoped", 200);
    post(&db, "scoped_key", "/api/v1/media", media, 201);
    sql(&db, "admin_key", "REVOKE WRITE ON blobs FROM broad", 200);
    post(&db, "broad_key", "/api/v1/edge/sync", push, 403);
}

#[test]
fn tenant_purge_checks_every_linked_table_before_deletion() {
    let dir = DataDir::new();
    let db = dir.open();
    for q in [
        "CREATE ROLE tenant API_KEY 'tenant_key'",
        "GRANT WRITE ON spans TO tenant",
        "CREATE POLICY tenant_filter ON spans FOR tenant USING (user_id = 'alice')",
    ] {
        sql(&db, "admin_key", q, 200);
    }
    post(&db, "tenant_key", "/api/v1/spans", SPAN, 201);
    let purge = || handle_request(&db, &HttpRequest {
        method: "DELETE".into(),
        path: "/api/v1/traces/0102030405060708090a0b0c0d0e0f10".into(),
        query: String::new(),
        headers: HashMap::from([("authorization".into(), "Bearer tenant_key".into())]),
        body: Vec::new(),
    }).status;
    assert_eq!(purge(), 403);
    count(&db, "admin_key", "spans", 1);
    for table in ["scores", "memories", "media_assets", "computer_actions",
                  "voice_sessions", "voice_turns", "media_tracks"] {
        sql(&db, "admin_key", &format!("GRANT WRITE ON {table} TO tenant"), 200);
    }
    assert_eq!(purge(), 200);
    count(&db, "admin_key", "spans", 0);
}

#[test]
fn ingest_checks_target_even_when_read_is_wildcard() {
    let dir = DataDir::new();
    let db = dir.open();
    for q in [
        "CREATE ROLE mixed API_KEY 'mixed_key'",
        "GRANT WRITE ON spans TO mixed",
        "GRANT SELECT ON * TO mixed",
    ] {
        sql(&db, "admin_key", q, 200);
    }
    let memory = r#"{"memory_id":"mem1","user_id":"u1","content":"example"}"#;
    post(&db, "mixed_key", "/api/v1/memories", memory, 403);
    post(&db, "mixed_key", "/api/v1/spans", SPAN, 201);
    sql(&db, "admin_key", "GRANT WRITE ON memories TO mixed", 200);
    post(&db, "mixed_key", "/api/v1/memories", memory, 201);
    sql(&db, "admin_key", "REVOKE WRITE ON memories FROM mixed", 200);
    post(&db, "mixed_key", "/api/v1/memories", memory, 403);
}

#[test]
fn cli_defaults_do_not_undo_scoped_grants_or_explicit_revocation() {
    let dir = DataDir::new();
    let keys = [
        (Some("writer".to_string()), "writer_key".to_string()),
        (Some("reader".to_string()), "reader_key".to_string()),
    ];
    {
        let db = dir.open();
        db.sync_cli_api_key_roles(&keys).expect("initial CLI reconcile");
        db.check_span_write_rbac(Some("writer"))
            .expect("CLI writer default on first creation");
        assert!(!db.is_write_authorized(Some("reader_key")));
        db.revoke_role_table("writer", "*", true)
            .expect("narrow writer");
        db.grant_role_table("writer", "scores", true)
            .expect("grant scores");
        db.grant_role_table("reader", "spans", true)
            .expect("explicit grant on reader");
        // Separately managed SQL roles must not be silently hijacked by CLI sync.
        sql(&db, "admin_key", "CREATE ROLE sql_only", 200);
        let conflict = [
            (Some("writer".to_string()), "writer_key".to_string()),
            (Some("sql_only".to_string()), "sql_only_key".to_string()),
        ];
        assert!(db.sync_cli_api_key_roles(&conflict).is_err());
    }
    let db = dir.open();
    db.sync_cli_api_key_roles(&keys).expect("reconcile again");
    db.query_as_role("SELECT COUNT(*) FROM spans", Some("writer"))
        .expect("kept read");
    assert!(db.check_span_write_rbac(Some("writer")).is_err());
    db.ingest_score_json_as_role(&[], Some("writer"))
        .expect("kept scoped write");
    // Explicit SQL grant on a read-only-named CLI role survives restart,
    // while unrelated tables remain denied.
    db.check_span_write_rbac(Some("reader"))
        .expect("kept explicit spans write on reader");
    assert!(db.ingest_score_json_as_role(&[], Some("reader")).is_err());
    db.revoke_role_table("reader", "spans", true)
        .expect("revoke spans write from reader");
    db.sync_cli_api_key_roles(&keys)
        .expect("reconcile after revoke");
    assert!(!db.is_write_authorized(Some("reader_key")));
    assert!(db.check_span_write_rbac(Some("reader")).is_err());
}

#[test]
fn malformed_role_acls_are_not_silently_filtered() {
    for field in ["allowed_tables", "write_tables", "write_exceptions"] {
        for value in [r#""scores""#, r#"["scores", false]"#] {
            let record = format!(
                r#"{{"role_name":"writer","table_acl_v":3,"can_write":true,"{field}":{value}}}"#
            );
            assert!(matches!(
                trajectdb::RoleDef::decode_bin(record.as_bytes()),
                Err(trajectdb::DbError::Codec(message)) if message == format!("invalid role ACL: {field}")
            ));
        }
    }
}

#[test]
fn older_writers_keep_their_scope_until_narrowed() {
    let dir = DataDir::new();
    let db = dir.open();
    let mut role = trajectdb::RoleDef::decode_bin(
        br#"{"role_name":"older","table_acl_v":2,"can_write":true,"allowed_tables":["spans","scores"],"created_ns":1}"#,
    ).expect("v2 writer");
    role.created_ns = now_unix_nanos();
    db.create_role(role).expect("install migrated role");
    drop(db);
    let db = dir.open();
    let has_warning = || db.list_roles().expect("roles").into_iter()
        .find(|r| r.role_name == "older").expect("older role").to_json()
        .get("legacy_broad_write").and_then(|v| v.as_bool()).unwrap_or(false);
    assert!(has_warning(), "retain the warning after WAL replay into v3");
    db.check_span_write_rbac(Some("older")).expect("old access");
    db.ingest_score_json_as_role(&[], Some("older")).expect("old scores access");
    assert!(db.validate_custom_row_write_scope("other_t", &mut [], Some("older")).is_err());
    sql(&db, "admin_key", "REVOKE WRITE ON * FROM older", 200);
    assert!(!has_warning(), "narrowed roles no longer need the warning");
    sql(&db, "admin_key", "GRANT WRITE ON scores TO older", 200);
    assert!(db.check_span_write_rbac(Some("older")).is_err());
    db.query_as_role("SELECT COUNT(*) FROM spans", Some("older"))
        .expect("narrowing write must not remove SELECT");
    db.ingest_score_json_as_role(&[], Some("older")).expect("explicit scores access");
}

#[test]
fn replicated_span_batches_enforce_forwarded_grants_and_preserve_direct_scope() {
    use std::sync::Arc;
    use std::time::Duration;
    use trajectdb::cluster::multi_raft::{
        MultiRaftCmd, ReplicatedPrincipal, ShardRaftConfig, ShardRaftGroup,
    };
    use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};
    use trajectdb::codec::base64::base64_encode;
    use trajectdb::server::routes::authenticate_http_request;

    let dir = DataDir::new();
    let db = Arc::new(dir.open());
    setup(&db);
    sql(&db, "admin_key", "GRANT WRITE ON custom_evals TO bi", 200);
    let cfg = ShardRaftConfig::new(
        7, 1, "127.0.0.1:0", HashMap::new(), dir.0.join("raft"), db.clone(),
    );
    let group = ShardRaftGroup::open(cfg).expect("open shard");
    assert!(group.trigger_election().expect("elect leader").is_none());
    let apply = |cmd| {
        let (idx, term, n) = group.propose_cmd_local(cmd, None)
            .expect("propose").expect("single-node leader");
        group.wait_for_commit(idx, term, n, Duration::from_secs(2)).expect("apply")
    };
    let span_post = |key: &str| MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/spans".into(),
        query: String::new(),
        body_b64: base64_encode(SPAN.as_bytes()),
        headers: Default::default(),
        auth_token: Some(key.into()),
        principal: None,
    };
    // The leader checks the spans grant before proposing, so a caller without it is refused
    // and nothing enters the log; a caller with the grant writes through the log.
    let log_len = group.status().expect("status").log_len;
    let err = group.propose_cmd_local(span_post("k_bi"), None)
        .expect_err("a caller without WRITE on spans is refused before propose");
    assert!(matches!(err, trajectdb::DbError::PermissionDenied(_)), "{err:?}");
    assert_eq!(group.status().expect("status").log_len, log_len);
    count(&db, "admin_key", "spans", 0);
    let receipt = apply(span_post("k_w2"));
    assert_eq!(receipt.http_status, Some(201));
    count(&db, "admin_key", "spans", 1);

    // Direct coordinator proposals carry a pre-authorized scope, not a shard-local role.
    let mut span = trajectdb::Span::from_json(&json::parse(SPAN).expect("span JSON"))
        .expect("parse span");
    span.trace_id = trajectdb::TraceId::new_random();
    let tid = span.trace_id;
    span.stamp_rls_tenant_scope("user_id=alice");
    let cmd = MultiRaftCmd::from_spans(0, &[span]);
    let fenced = cmd.clone().with_fencing_term(5);
    assert_eq!(fenced.fencing_term(), Some(5));
    assert!(fenced.to_json().get("caller_role").is_none());
    apply(cmd);

    // A separate follower with no SQL roles must store the exact same scope.
    let other = DataDir::new();
    let replica = Arc::new(other.open());
    let follower = ShardRaftGroup::open(ShardRaftConfig::new(
        7, 2, "127.0.0.1:0", HashMap::from([(1, "127.0.0.1:1".into())]),
        other.0.join("raft"), replica.clone(),
    )).expect("open follower");
    let response = follower.handle_append_entries(&AppendEntriesReq {
        term: 5,
        leader_id: 1,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: vec![RaftLogEntry { index: 1, term: 5, command: fenced.to_bytes() }],
        leader_commit: 1,
    }).expect("append direct batch");
    assert!(response.success);
    assert_eq!(follower.last_applied_index(), 1);
    for node in [&db, &replica] {
        let stored = node.get_trace_spans_hydrated(&tid).expect("applied span");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].rls_tenant_scope(), Some("user_id=alice"));
    }

    // Replicas still check the grant at apply. A leader of an earlier release proposed a
    // forwarded write without checking it first, so a committed entry from a caller without
    // WRITE on spans can reach a replica. A replica with the same roles refuses it there: it
    // stores no span and halts on the entry instead of advancing past it.
    let gated_dir = DataDir::new();
    let gated = Arc::new(gated_dir.open());
    setup(&gated);
    sql(&gated, "admin_key", "GRANT WRITE ON custom_evals TO bi", 200);
    let bi = authenticate_http_request(&db, &HttpRequest {
        method: "POST".into(),
        path: "/api/v1/spans".into(),
        query: String::new(),
        headers: HashMap::from([("authorization".to_string(), "Bearer k_bi".to_string())]),
        body: SPAN.as_bytes().to_vec(),
    }).unwrap_or_else(|_| panic!("k_bi authenticates"));
    assert!(bi.can_write, "bi writes custom_evals, so only its missing grant on spans refuses it");
    let unchecked = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 5,
        method: "POST".into(),
        path: "/api/v1/spans".into(),
        query: String::new(),
        body_b64: base64_encode(SPAN.as_bytes()),
        headers: Default::default(),
        auth_token: None,
        principal: Some(ReplicatedPrincipal::from_principal(&bi)),
    };
    let gated_follower = ShardRaftGroup::open(ShardRaftConfig::new(
        7, 2, "127.0.0.1:0", HashMap::from([(1, "127.0.0.1:1".into())]),
        gated_dir.0.join("raft"), gated.clone(),
    )).expect("open follower with the same roles");
    let response = gated_follower.handle_append_entries(&AppendEntriesReq {
        term: 5,
        leader_id: 1,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: vec![RaftLogEntry { index: 1, term: 5, command: unchecked.to_bytes() }],
        leader_commit: 1,
    }).expect("append the unchecked write");
    assert!(response.success);
    assert_eq!(gated_follower.last_applied_index(), 0, "the follower must not advance past it");
    assert!(gated.is_multi_raft_apply_halted());
    count(&gated, "admin_key", "spans", 0);
}

#[test]
fn revoke_write_preserves_reads_and_other_writes_under_broad_grants() {
    let dir = DataDir::new();
    {
        let db = dir.open();
        for q in [
            "CREATE ROLE broad WRITE API_KEY 'broad_key'",
            "GRANT SELECT ON * TO broad",
            "CREATE ROLE wild API_KEY 'wild_key'",
            "GRANT WRITE ON ALL TABLES TO wild",
            "REVOKE WRITE ON spans FROM broad",
            "REVOKE WRITE ON spans FROM wild",
        ] {
            sql(&db, "admin_key", q, 200);
        }
    }
    let db = dir.open();
    for role in ["broad", "wild"] {
        let key = format!("{role}_key");
        count(&db, &key, "spans", 0);
        post(&db, &key, "/api/v1/spans", SPAN, 403);
        post(&db, &key, "/api/v1/scores", SCORE, 201);
        sql(&db, "admin_key", &format!("GRANT WRITE ON spans TO {role}"), 200);
        sql(&db, &key, "DELETE FROM spans WHERE 1=1", 200);
        sql(&db, "admin_key", &format!("REVOKE WRITE ON * FROM {role}"), 200);
        post(&db, &key, "/api/v1/scores", SCORE, 403);
        count(&db, &key, "spans", 0);
    }
}

fn score_count_for_trace(db: &TrajectDb, trace_id: &str) -> i64 {
    let text = sql(
        db,
        "admin_key",
        &format!("SELECT COUNT(*) AS n FROM scores WHERE trace_id = '{trace_id}'"),
        200,
    );
    let result = json::parse(&text).expect("trace score count JSON");
    result
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|r| r.first())
        .and_then(|row| row.get("n"))
        .and_then(|v| v.as_i64())
        .unwrap_or_else(|| panic!("missing count for {trace_id}: {text}"))
}

fn assert_score_paths(
    db: &TrajectDb,
    key: &str,
    trace_id: &str,
    span_id: Option<&str>,
    expect_store: bool,
    tag: &str,
) {
    let before = score_count_for_trace(db, trace_id);
    let post_status = if expect_store { 201 } else { 403 };
    let sql_status = if expect_store { 200 } else { 403 };
    let (post_body, sql_stmt) = match span_id {
        Some(sid) => (
            format!(
                r#"{{"trace_id":"{trace_id}","span_id":"{sid}","name":"post_{tag}","value":0.9}}"#
            ),
            format!(
                "INSERT INTO scores (trace_id, span_id, name, value) VALUES ('{trace_id}', '{sid}', 'sql_{tag}', 0.8)"
            ),
        ),
        None => (
            format!(r#"{{"trace_id":"{trace_id}","name":"post_{tag}","value":0.9}}"#),
            format!(
                "INSERT INTO scores (trace_id, name, value) VALUES ('{trace_id}', 'sql_{tag}', 0.8)"
            ),
        ),
    };
    post(db, key, "/api/v1/scores", &post_body, post_status);
    sql(db, key, &sql_stmt, sql_status);
    let expected_after = if expect_store { before + 2 } else { before };
    assert_eq!(
        score_count_for_trace(db, trace_id),
        expected_after,
        "{tag}: unexpected score count for trace {trace_id} (span_id={span_id:?})"
    );
}

#[test]
fn score_write_scope_merges_two_part_spans_and_respects_tombstones_and_isolation() {
    let tid = |n: u32| format!("{n:032x}");
    let sid = |n: u32| format!("{n:016x}");

    for (mode_idx, (flush_between, flush_after)) in
        [(false, false), (true, false), (true, true)]
            .into_iter()
            .enumerate()
    {
        let dir = DataDir::new();
        let db = dir.open();
        for q in [
            "CREATE ROLE ann API_KEY 'k_ann'",
            "GRANT SELECT ON spans TO ann",
            "GRANT WRITE ON scores TO ann",
            "CREATE POLICY p ON spans FOR ann USING (user_id = 'alice')",
        ] {
            sql(&db, "admin_key", q, 200);
        }

        let send_parts = |parts: &[String]| {
            for (idx, body) in parts.iter().enumerate() {
                post(&db, "admin_key", "/api/v1/spans", body, 201);
                if flush_between && idx + 1 < parts.len() {
                    db.flush().expect("flush between span parts");
                }
            }
            if flush_after {
                db.flush().expect("flush after span parts");
            }
        };

        let check_all = |t: &str, s: &str, expect_store: bool, label: &str| {
            let tag = format!("m{mode_idx}_{label}");
            assert_score_paths(&db, "k_ann", t, Some(s), expect_store, &format!("{tag}_with_sid"));
            assert_score_paths(&db, "k_ann", t, None, expect_store, &format!("{tag}_no_sid"));
        };

        // Stored 1: alice then no user_id (and verify SELECT matches).
        let (t1, s1) = (tid(1), sid(1));
        send_parts(&[
            format!(r#"{{"trace_id":"{t1}","span_id":"{s1}","name":"call","user_id":"alice"}}"#),
            format!(r#"{{"trace_id":"{t1}","span_id":"{s1}","status":"OK"}}"#),
        ]);
        let sel = sql(
            &db,
            "k_ann",
            &format!("SELECT user_id, status FROM spans WHERE trace_id = '{t1}'"),
            200,
        );
        assert!(sel.contains("alice") && sel.contains("OK"), "unexpected SELECT: {sel}");
        check_all(&t1, &s1, true, "alice_then_none");

        // Stored 2: no user_id then alice.
        let (t2, s2) = (tid(2), sid(2));
        send_parts(&[
            format!(r#"{{"trace_id":"{t2}","span_id":"{s2}","status":"OK"}}"#),
            format!(r#"{{"trace_id":"{t2}","span_id":"{s2}","name":"call","user_id":"alice"}}"#),
        ]);
        check_all(&t2, &s2, true, "none_then_alice");

        // Stored 3: bob then alice.
        let (t3, s3) = (tid(3), sid(3));
        send_parts(&[
            format!(r#"{{"trace_id":"{t3}","span_id":"{s3}","name":"call","user_id":"bob"}}"#),
            format!(r#"{{"trace_id":"{t3}","span_id":"{s3}","user_id":"alice"}}"#),
        ]);
        check_all(&t3, &s3, true, "bob_then_alice");

        // Stored 4: trace with a live alice span and a deleted span.
        let (t4, s4_live, s4_del) = (tid(4), sid(40), sid(41));
        send_parts(&[
            format!(r#"{{"trace_id":"{t4}","span_id":"{s4_live}","name":"call","user_id":"alice"}}"#),
            format!(r#"{{"trace_id":"{t4}","span_id":"{s4_del}","name":"gone","user_id":"bob"}}"#),
            format!(r#"{{"trace_id":"{t4}","span_id":"{s4_del}","is_deleted":true}}"#),
        ]);
        check_all(&t4, &s4_live, true, "alice_plus_deleted");
        assert_score_paths(
            &db,
            "k_ann",
            &t4,
            Some(&s4_del),
            false,
            &format!("m{mode_idx}_deleted_sibling_span"),
        );

        // Refused 1: bob + no user_id (both orders).
        let (t5, s5) = (tid(5), sid(5));
        send_parts(&[
            format!(r#"{{"trace_id":"{t5}","span_id":"{s5}","name":"call","user_id":"bob"}}"#),
            format!(r#"{{"trace_id":"{t5}","span_id":"{s5}","status":"OK"}}"#),
        ]);
        check_all(&t5, &s5, false, "bob_then_none");

        let (t6, s6) = (tid(6), sid(6));
        send_parts(&[
            format!(r#"{{"trace_id":"{t6}","span_id":"{s6}","status":"OK"}}"#),
            format!(r#"{{"trace_id":"{t6}","span_id":"{s6}","name":"call","user_id":"bob"}}"#),
        ]);
        check_all(&t6, &s6, false, "none_then_bob");

        // Refused 2: alice then bob.
        let (t7, s7) = (tid(7), sid(7));
        send_parts(&[
            format!(r#"{{"trace_id":"{t7}","span_id":"{s7}","name":"call","user_id":"alice"}}"#),
            format!(r#"{{"trace_id":"{t7}","span_id":"{s7}","user_id":"bob"}}"#),
        ]);
        check_all(&t7, &s7, false, "alice_then_bob");

        // Refused 3: alice then explicit empty user_id.
        let (t8, s8) = (tid(8), sid(8));
        send_parts(&[
            format!(r#"{{"trace_id":"{t8}","span_id":"{s8}","name":"call","user_id":"alice"}}"#),
            format!(r#"{{"trace_id":"{t8}","span_id":"{s8}","user_id":""}}"#),
        ]);
        check_all(&t8, &s8, false, "alice_then_empty_user");

        // Refused 4: bob with _version 2 then alice with _version 1.
        let (t9, s9) = (tid(9), sid(9));
        send_parts(&[
            format!(r#"{{"trace_id":"{t9}","span_id":"{s9}","name":"call","user_id":"bob","_version":2}}"#),
            format!(r#"{{"trace_id":"{t9}","span_id":"{s9}","user_id":"alice","_version":1}}"#),
        ]);
        check_all(&t9, &s9, false, "bob_v2_then_alice_v1");

        // Refused 5: a deleted span (only span in trace).
        let (t10, s10) = (tid(10), sid(10));
        send_parts(&[
            format!(r#"{{"trace_id":"{t10}","span_id":"{s10}","name":"call","user_id":"alice"}}"#),
            format!(r#"{{"trace_id":"{t10}","span_id":"{s10}","is_deleted":true}}"#),
        ]);
        check_all(&t10, &s10, false, "deleted_only_span");

        // Refused 6: ann and a second role (own policy, both WRITE on spans) each wrote T and S.
        for q in [
            "GRANT WRITE ON spans TO ann",
            "CREATE ROLE ben API_KEY 'k_ben'",
            "GRANT SELECT ON spans TO ben",
            "GRANT WRITE ON spans TO ben",
            "CREATE POLICY p_ben ON spans FOR ben USING (user_id = 'bob')",
        ] {
            sql(&db, "admin_key", q, 200);
        }
        let (t11, s11) = (tid(11), sid(11));
        post(
            &db,
            "k_ben",
            "/api/v1/spans",
            &format!(r#"{{"trace_id":"{t11}","span_id":"{s11}","name":"b","user_id":"bob"}}"#),
            201,
        );
        if flush_between {
            db.flush().expect("flush between role writes");
        }
        post(
            &db,
            "k_ann",
            "/api/v1/spans",
            &format!(r#"{{"trace_id":"{t11}","span_id":"{s11}","name":"a","user_id":"alice"}}"#),
            201,
        );
        if flush_after {
            db.flush().expect("flush after role writes");
        }
        check_all(&t11, &s11, false, "two_roles_ben_then_ann");

        let (t12, s12) = (tid(12), sid(12));
        post(
            &db,
            "k_ann",
            "/api/v1/spans",
            &format!(r#"{{"trace_id":"{t12}","span_id":"{s12}","name":"a","user_id":"alice"}}"#),
            201,
        );
        if flush_between {
            db.flush().expect("flush between role writes reverse");
        }
        post(
            &db,
            "k_ben",
            "/api/v1/spans",
            &format!(r#"{{"trace_id":"{t12}","span_id":"{s12}","name":"b","user_id":"bob"}}"#),
            201,
        );
        if flush_after {
            db.flush().expect("flush after role writes reverse");
        }
        check_all(&t12, &s12, false, "two_roles_ann_then_ben");
    }
}
