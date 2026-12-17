//! TRA-379: a tenant-scoped writer cannot store span or score rows outside its scope through
//! SQL `INSERT INTO` a built-in table, or through ClickHouse HTTP
//! `INSERT ... FORMAT JSONEachRow`.
//!
//! - SQL `INSERT INTO` `spans`, `observations`, `tracer_observation_span[_v2]`, `scores`,
//!   `annotations` or `tracer_eval_logger` is refused for a scoped role. The SQL executor has
//!   no insert route into these built-in tables; if one is added, it must keep these checks.
//! - ClickHouse HTTP checks write scope on the parsed span, after `metadata`, `resource_attrs`
//!   and `attributes_extra` are merged, so a nested scope value cannot override the
//!   top-level column.
//! - A policy declared on `spans` or `scores` also applies to inserts through their aliases.
//! - A score cannot be attached to a trace that belongs to another tenant.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::{sign_jwt_hs256, OidcConfig};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;

const ADMIN_KEY: &str = "tra379_admin_key";
const SCOPED_KEY: &str = "tra379_scoped_key";
const ISSUER: &str = "https://idp.tra379.invalid";
const AUDIENCE: &str = "trajectdb-tra379";
const SECRET: &str = "tra379-hs256-fixture-secret-0123456789abcdef";
const TENANT_A: &str = "tenant_a";
const TENANT_B: &str = "tenant_b";
/// Trace owned by tenant B, seeded by the admin.
const B_TRACE: &str = "b3790000000000000000000000000001";
const NESTED_MAPS: [&str; 3] = ["metadata", "resource_attrs", "attributes_extra"];
const SPAN_ALIASES: [&str; 4] = [
    "spans",
    "observations",
    "tracer_observation_span",
    "tracer_observation_span_v2",
];
const SCORE_ALIASES: [&str; 3] = ["scores", "annotations", "tracer_eval_logger"];

struct DataDir(PathBuf);

impl DataDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tra379_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir(&path).expect("fresh data directory");
        Self(path)
    }

    /// Open with a static admin key and OIDC tenant tokens bound to `tenant_column`.
    fn open(&self, tenant_column: &str) -> TrajectDb {
        let mut oidc = OidcConfig::new(ISSUER, AUDIENCE);
        oidc.allowed_algs = vec!["HS256".into()];
        oidc.hs256_secret = Some(SECRET.into());
        oidc.tenant_rls_column = tenant_column.into();
        oidc.write_roles = vec!["writer".into()];
        let mut cfg = DbConfig::new(&self.0);
        cfg.api_keys = vec![ADMIN_KEY.into()];
        cfg.oidc_config = Some(oidc);
        TrajectDb::open(cfg).expect("open database")
    }
}

impl Drop for DataDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A verified OIDC writer token for `tenant`. Its first use provisions a role whose policy is
/// `<tenant_rls_column> = <tenant>` on every table.
fn tenant_token(tenant: &str) -> String {
    let claims = BTreeMap::from([
        ("iss".to_string(), JsonValue::String(ISSUER.into())),
        ("aud".to_string(), JsonValue::String(AUDIENCE.into())),
        ("exp".to_string(), JsonValue::Int(4_102_444_800)),
        ("sub".to_string(), JsonValue::String(format!("user-{tenant}"))),
        ("role".to_string(), JsonValue::String("writer".into())),
        ("tenant_id".to_string(), JsonValue::String(tenant.into())),
    ]);
    sign_jwt_hs256(None, &claims, SECRET.as_bytes())
}

fn post(db: &TrajectDb, token: &str, path: &str, body: &str) -> (u16, String) {
    let response = handle_request(
        db,
        &HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            headers: HashMap::from([
                ("authorization".into(), format!("Bearer {token}")),
                ("content-type".into(), "application/json".into()),
            ]),
            body: body.as_bytes().to_vec(),
        },
    );
    (
        response.status,
        String::from_utf8_lossy(&response.body).into_owned(),
    )
}

fn sql(db: &TrajectDb, token: &str, query: &str) -> (u16, String) {
    let body = JsonValue::Object(BTreeMap::from([(
        "query".to_string(),
        JsonValue::String(query.to_string()),
    )]));
    post(db, token, "/api/v1/query", &body.to_canonical_string())
}

fn ch_insert(db: &TrajectDb, token: &str, table: &str, row: &JsonValue) -> (u16, String) {
    let body = format!(
        "INSERT INTO {table} FORMAT JSONEachRow\n{}\n",
        row.to_canonical_string()
    );
    post(db, token, "/", &body)
}

fn count(db: &TrajectDb, table: &str) -> i64 {
    let (status, text) = sql(db, ADMIN_KEY, &format!("SELECT COUNT(*) AS n FROM {table}"));
    assert_eq!(status, 200, "count {table}: {text}");
    let result = json::parse(&text).expect("count result");
    result
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|r| r.first())
        .and_then(|row| row.get("n"))
        .and_then(|v| v.as_i64())
        .unwrap_or_else(|| panic!("count {table}: {text}"))
}

/// The SQL executor answers 400 for a built-in table it cannot write, or 403.
fn assert_sql_refused(db: &TrajectDb, token: &str, query: &str) {
    let (status, text) = sql(db, token, query);
    assert!(
        matches!(status, 400 | 403),
        "SQL write must be refused, got {status}: {query}: {text}"
    );
}

fn assert_ch_denied(db: &TrajectDb, token: &str, table: &str, row: &JsonValue) {
    let (status, text) = ch_insert(db, token, table, row);
    assert_eq!(
        status,
        403,
        "ClickHouse INSERT INTO {table} must be denied: {}: {text}",
        row.to_canonical_string()
    );
}

fn s(value: &str) -> JsonValue {
    JsonValue::String(value.to_string())
}

fn row(fields: &[(&str, JsonValue)]) -> JsonValue {
    JsonValue::Object(
        fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    )
}

fn trace_hex(n: u64) -> String {
    format!("a379{n:028x}")
}

fn span_hex(n: u64) -> String {
    format!("a379{n:012x}")
}

fn seed_tenant_b(db: &TrajectDb) {
    let seed = row(&[
        ("trace_id", s(B_TRACE)),
        ("span_id", s("b379000000000001")),
        ("name", s("tenant_b_seed")),
        ("tenant_id", s(TENANT_B)),
        ("project_id", s(TENANT_B)),
    ]);
    let (status, text) = post(db, ADMIN_KEY, "/api/v1/spans", &seed.to_canonical_string());
    assert_eq!(status, 201, "seed tenant B span: {text}");
}

/// OIDC tenant-A writer whose policy column is `column`.
fn oidc_writer_stays_in_its_tenant(column: &str) {
    let dir = DataDir::new();
    let db = dir.open(column);
    seed_tenant_b(&db);
    let token = tenant_token(TENANT_A);

    // Controls: the writer can store its own span and a score on its own trace.
    let own_trace = trace_hex(1);
    let own_span = row(&[
        ("trace_id", s(&own_trace)),
        ("span_id", s(&span_hex(1))),
        ("name", s("own")),
        (column, s(TENANT_A)),
    ]);
    let (status, text) = ch_insert(&db, &token, "spans", &own_span);
    assert_eq!(status, 200, "own-tenant span: {text}");
    let own_score = row(&[
        ("trace_id", s(&own_trace)),
        ("name", s("quality")),
        ("value", JsonValue::Int(1)),
        (column, s(TENANT_A)),
    ]);
    let (status, text) = ch_insert(&db, &token, "scores", &own_score);
    assert_eq!(status, 200, "own-tenant score: {text}");
    assert_eq!(count(&db, "spans"), 2);
    assert_eq!(count(&db, "scores"), 1);

    let mut n = 1;
    for table in SPAN_ALIASES {
        n += 1;
        let (trace, span) = (trace_hex(n), span_hex(n));
        assert_sql_refused(
            &db,
            &token,
            &format!(
                "INSERT INTO {table} (trace_id, span_id, name, {column}) \
                 VALUES ('{trace}', '{span}', 'x', '{TENANT_B}')"
            ),
        );
        assert_ch_denied(
            &db,
            &token,
            table,
            &row(&[
                ("trace_id", s(&trace)),
                ("span_id", s(&span)),
                ("name", s("x")),
                (column, s(TENANT_B)),
            ]),
        );

        // The top-level column names tenant A; a nested map names tenant B.
        for nested in NESTED_MAPS {
            n += 1;
            let (trace, span) = (trace_hex(n), span_hex(n));
            let inner = row(&[(column, s(TENANT_B))]);
            assert_sql_refused(
                &db,
                &token,
                &format!(
                    "INSERT INTO {table} (trace_id, span_id, name, {column}, {nested}) \
                     VALUES ('{trace}', '{span}', 'x', '{TENANT_A}', '{}')",
                    inner.to_canonical_string()
                ),
            );
            for nested_value in [s(&inner.to_canonical_string()), inner] {
                assert_ch_denied(
                    &db,
                    &token,
                    table,
                    &row(&[
                        ("trace_id", s(&trace)),
                        ("span_id", s(&span)),
                        ("name", s("x")),
                        (column, s(TENANT_A)),
                        (nested, nested_value),
                    ]),
                );
            }
        }
    }
    assert_eq!(count(&db, "spans"), 2, "a refused span was stored");

    // Scores on tenant B's trace, even when the row names tenant A.
    let b_score = row(&[
        ("trace_id", s(B_TRACE)),
        ("name", s("quality")),
        ("value", JsonValue::Int(0)),
        (column, s(TENANT_A)),
    ]);
    for table in SCORE_ALIASES {
        assert_sql_refused(
            &db,
            &token,
            &format!(
                "INSERT INTO {table} (trace_id, name, value, {column}) \
                 VALUES ('{B_TRACE}', 'quality', 0, '{TENANT_A}')"
            ),
        );
        assert_ch_denied(&db, &token, table, &b_score);
    }
    let (status, text) = post(&db, &token, "/api/v1/scores", &b_score.to_canonical_string());
    assert_eq!(status, 403, "REST score on tenant B's trace: {text}");
    assert_eq!(count(&db, "scores"), 1, "a refused score was stored");
}

#[test]
fn tra379_oidc_tenant_id_writer_cannot_write_into_another_tenant() {
    oidc_writer_stays_in_its_tenant("tenant_id");
}

#[test]
fn tra379_oidc_project_id_writer_cannot_write_into_another_tenant() {
    oidc_writer_stays_in_its_tenant("project_id");
}

#[test]
fn tra379_spans_and_scores_policies_cover_every_alias() {
    let dir = DataDir::new();
    let db = dir.open("tenant_id");
    for q in [
        "CREATE ROLE scoped WRITE API_KEY 'tra379_scoped_key'",
        "GRANT SELECT ON * TO scoped",
        "CREATE POLICY scoped_spans ON spans FOR scoped USING (tenant_id = 'tenant_a')",
        "CREATE POLICY scoped_scores ON scores FOR scoped USING (tenant_id = 'tenant_a')",
    ] {
        let (status, text) = sql(&db, ADMIN_KEY, q);
        assert_eq!(status, 200, "{q}: {text}");
    }
    seed_tenant_b(&db);

    // Controls: an alias insert inside the policy is accepted.
    let own_trace = trace_hex(1);
    let own_span = row(&[
        ("trace_id", s(&own_trace)),
        ("span_id", s(&span_hex(1))),
        ("name", s("own")),
        ("tenant_id", s(TENANT_A)),
    ]);
    let (status, text) = ch_insert(&db, SCOPED_KEY, "observations", &own_span);
    assert_eq!(status, 200, "own-tenant observation: {text}");
    let own_score = row(&[
        ("trace_id", s(&own_trace)),
        ("name", s("quality")),
        ("value", JsonValue::Int(1)),
        ("tenant_id", s(TENANT_A)),
    ]);
    let (status, text) = ch_insert(&db, SCOPED_KEY, "annotations", &own_score);
    assert_eq!(status, 200, "own-tenant annotation: {text}");
    assert_eq!(count(&db, "spans"), 2);
    assert_eq!(count(&db, "scores"), 1);

    // The `spans` policy applies to every span alias.
    for (i, table) in SPAN_ALIASES[1..].iter().enumerate() {
        let n = 2 + i as u64;
        let (trace, span) = (trace_hex(n), span_hex(n));
        assert_sql_refused(
            &db,
            SCOPED_KEY,
            &format!(
                "INSERT INTO {table} (trace_id, span_id, name, tenant_id) \
                 VALUES ('{trace}', '{span}', 'x', '{TENANT_B}')"
            ),
        );
        assert_ch_denied(
            &db,
            SCOPED_KEY,
            table,
            &row(&[
                ("trace_id", s(&trace)),
                ("span_id", s(&span)),
                ("name", s("x")),
                ("tenant_id", s(TENANT_B)),
            ]),
        );
    }
    assert_eq!(count(&db, "spans"), 2, "a refused span was stored");

    // The `scores` policy applies to every score alias.
    for table in &SCORE_ALIASES[1..] {
        let other_trace = trace_hex(100);
        assert_sql_refused(
            &db,
            SCOPED_KEY,
            &format!(
                "INSERT INTO {table} (trace_id, name, value, tenant_id) \
                 VALUES ('{other_trace}', 'quality', 0, '{TENANT_B}')"
            ),
        );
        assert_ch_denied(
            &db,
            SCOPED_KEY,
            table,
            &row(&[
                ("trace_id", s(&other_trace)),
                ("name", s("quality")),
                ("value", JsonValue::Int(0)),
                ("tenant_id", s(TENANT_B)),
            ]),
        );
        assert_ch_denied(
            &db,
            SCOPED_KEY,
            table,
            &row(&[
                ("trace_id", s(B_TRACE)),
                ("name", s("quality")),
                ("value", JsonValue::Int(0)),
                ("tenant_id", s(TENANT_A)),
            ]),
        );
    }
    assert_eq!(count(&db, "scores"), 1, "a refused score was stored");
}
