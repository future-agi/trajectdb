//! Regression tests for built-in SQL `INSERT INTO` span/score write-scope validation
//! (merged metadata/attribute precedence, table aliases, and trace ownership) and Web UI
//! strict Content-Security-Policy + delegated, bounded trace waterfall rendering.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::blake3::sha256;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::model::span::Span;
use trajectdb::security::{sign_jwt_hs256, OidcConfig};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;

const ADMIN_KEY: &str = "rls_ui_admin_key";
const ISSUER: &str = "https://idp.rls-ui.invalid";
const AUDIENCE: &str = "trajectdb-rls-ui";
const SECRET: &str = "rls-ui-hs256-fixture-secret-0123456789abcdef";
const TENANT_A: &str = "tenant_a";
const TENANT_B: &str = "tenant_b";
const B_TRACE: &str = "b4000000000000000000000000000001";

struct DataDir(PathBuf);

impl DataDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "sql_insert_rls_ui_{tag}_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir(&path).expect("fresh data directory");
        Self(path)
    }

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

#[test]
fn span_from_json_preserves_explicit_top_level_scope_over_nested_metadata() {
    for (col, nested_key) in [
        ("tenant_id", "metadata"),
        ("project_id", "resource_attrs"),
        ("org_id", "attributes_extra"),
        ("workspace_id", "metadata"),
        ("customer_id", "resource_attrs"),
    ] {
        let nested_str = row(&[(col, s("nested_val"))]).to_canonical_string();
        let payload = row(&[
            ("trace_id", s("a4000000000000000000000000000001")),
            ("span_id", s("a400000000000001")),
            ("name", s("top_wins")),
            (col, s("top_val")),
            (nested_key, s(&nested_str)),
        ]);
        let sp = Span::from_json(&payload).expect("parse span");
        assert_eq!(
            sp.attributes.get(col).and_then(|v| v.as_str()),
            Some("top_val"),
            "explicit top-level {col} must take precedence over {nested_key}"
        );
    }
}

#[test]
fn sql_insert_spans_rejects_conflicting_nested_and_top_level_scope_and_enforces_aliases() {
    let dir = DataDir::new("spans");
    let db = dir.open("tenant_id");
    let token_a = tenant_token(TENANT_A);

    // Seed tenant B span as admin.
    let (st, txt) = post(
        &db,
        ADMIN_KEY,
        "/api/v1/spans",
        &row(&[
            ("trace_id", s(B_TRACE)),
            ("span_id", s("b400000000000001")),
            ("name", s("b_seed")),
            ("tenant_id", s(TENANT_B)),
        ])
        .to_canonical_string(),
    );
    assert_eq!(st, 201, "seed tenant B: {txt}");

    // Own-tenant SQL INSERT works across all four span aliases.
    for (i, tbl) in [
        "spans",
        "observations",
        "tracer_observation_span",
        "tracer_observation_span_v2",
    ]
    .iter()
    .enumerate()
    {
        let n = i as u64 + 1;
        let (st, txt) = sql(
            &db,
            &token_a,
            &format!(
                "INSERT INTO {tbl} (trace_id, span_id, name, tenant_id) \
                 VALUES ('a401{n:028x}', 'a401{n:012x}', 'own_{tbl}', '{TENANT_A}')"
            ),
        );
        assert_eq!(st, 200, "own-tenant SQL INSERT INTO {tbl}: {txt}");
    }
    assert_eq!(count(&db, "spans"), 5);

    // Both conflict directions (top=A + nested=B AND top=B + nested=A) must be rejected on SQL,
    // REST, and ClickHouse HTTP across metadata, resource_attrs, and attributes_extra.
    let mut seq = 10u64;
    for nested in ["metadata", "resource_attrs", "attributes_extra"] {
        for (top_val, nested_val) in [(TENANT_A, TENANT_B), (TENANT_B, TENANT_A)] {
            seq += 1;
            let tid = format!("a402{seq:028x}");
            let sid = format!("a402{seq:012x}");
            let nested_json = format!(r#"{{"tenant_id":"{nested_val}"}}"#);

            let (st, txt) = sql(
                &db,
                &token_a,
                &format!(
                    "INSERT INTO spans (trace_id, span_id, name, tenant_id, {nested}) \
                     VALUES ('{tid}', '{sid}', 'conflict', '{top_val}', '{nested_json}')"
                ),
            );
            assert_eq!(
                st, 403,
                "SQL conflict ({nested}, top={top_val}, nested={nested_val}) must return 403: {txt}"
            );

            let body = row(&[
                ("trace_id", s(&tid)),
                ("span_id", s(&sid)),
                ("name", s("conflict")),
                ("tenant_id", s(top_val)),
                (nested, s(&nested_json)),
            ]);
            let (st, txt) = post(&db, &token_a, "/api/v1/spans", &body.to_canonical_string());
            assert_eq!(
                st, 403,
                "REST conflict ({nested}, top={top_val}, nested={nested_val}) must return 403: {txt}"
            );

            let (st, txt) = ch_insert(&db, &token_a, "spans", &body);
            assert_eq!(
                st, 403,
                "CH conflict ({nested}, top={top_val}, nested={nested_val}) must return 403: {txt}"
            );
        }
    }

    // Mixed-case SQL column names are normalized before write-scope validation.
    let (st, txt) = sql(
        &db,
        &token_a,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, Tenant_Id) \
             VALUES ('a4030000000000000000000000000001', 'a403000000000001', 'cased', '{TENANT_B}')"
        ),
    );
    assert_eq!(st, 403, "mixed-case Tenant_Id must be rejected: {txt}");

    // Policies declared on `tracer_observation_span_v2` (including a non-promoted custom column
    // `env`) must enforce across span aliases and reject mismatched values.
    for q in [
        "CREATE ROLE env_scoped WRITE API_KEY 'env_scoped_key'",
        "GRANT SELECT ON * TO env_scoped",
        "CREATE POLICY env_tenant ON tracer_observation_span_v2 FOR env_scoped USING (tenant_id = 'tenant_a')",
        "CREATE POLICY env_pol ON tracer_observation_span_v2 FOR env_scoped USING (env = 'prod')",
    ] {
        let (st, txt) = sql(&db, ADMIN_KEY, q);
        assert_eq!(st, 200, "{q}: {txt}");
    }
    let (st, txt) = sql(
        &db,
        "env_scoped_key",
        "INSERT INTO spans (trace_id, span_id, name, tenant_id, env) \
         VALUES ('a4040000000000000000000000000001', 'a404000000000001', 'wrong_env', 'tenant_a', 'staging')",
    );
    assert_eq!(
        st, 403,
        "mismatched non-promoted policy column must be rejected: {txt}"
    );
    let (st, txt) = sql(
        &db,
        "env_scoped_key",
        "INSERT INTO observations (trace_id, span_id, name, tenant_id, env) \
         VALUES ('a4040000000000000000000000000002', 'a404000000000002', 'ok_env', 'tenant_a', 'prod')",
    );
    assert_eq!(st, 200, "matching custom policy column on alias should succeed: {txt}");

    // Only the valid spans were persisted (1 seed + 4 own + 1 env_scoped = 6).
    assert_eq!(count(&db, "spans"), 6);
}

#[test]
fn sql_insert_scores_enforces_rls_aliases_metadata_and_trace_ownership() {
    let dir = DataDir::new("scores");
    let db = dir.open("tenant_id");
    let token_a = tenant_token(TENANT_A);

    // Seed tenant B trace and tenant A trace.
    let (st, txt) = post(
        &db,
        ADMIN_KEY,
        "/api/v1/spans",
        &row(&[
            ("trace_id", s(B_TRACE)),
            ("span_id", s("b405000000000001")),
            ("name", s("b_seed")),
            ("tenant_id", s(TENANT_B)),
        ])
        .to_canonical_string(),
    );
    assert_eq!(st, 201, "seed tenant B: {txt}");

    let own_trace = "a4050000000000000000000000000001";
    let (st, txt) = sql(
        &db,
        &token_a,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, tenant_id) \
             VALUES ('{own_trace}', 'a405000000000001', 'a_seed', '{TENANT_A}')"
        ),
    );
    assert_eq!(st, 200, "seed tenant A: {txt}");

    // Own-tenant SQL INSERT INTO scores / annotations / tracer_eval_logger succeeds.
    for (idx, tbl) in ["scores", "annotations", "tracer_eval_logger"]
        .iter()
        .enumerate()
    {
        let (st, txt) = sql(
            &db,
            &token_a,
            &format!(
                "INSERT INTO {tbl} (score_id, trace_id, name, value, tenant_id) \
                 VALUES ('sc_own_{idx}', '{own_trace}', 'quality', 0.9, '{TENANT_A}')"
            ),
        );
        assert_eq!(st, 200, "own-tenant SQL INSERT INTO {tbl}: {txt}");
    }
    assert_eq!(count(&db, "scores"), 3);

    // SQL INSERT INTO scores against tenant B's trace must be rejected 403 even with tenant_id='tenant_a'.
    for tbl in ["scores", "annotations", "tracer_eval_logger"] {
        let (st, txt) = sql(
            &db,
            &token_a,
            &format!(
                "INSERT INTO {tbl} (trace_id, name, value, tenant_id) \
                 VALUES ('{B_TRACE}', 'quality', 0, '{TENANT_A}')"
            ),
        );
        assert_eq!(
            st, 403,
            "SQL INSERT INTO {tbl} on foreign trace must return 403: {txt}"
        );
    }

    // Score with top-level tenant_a and nested metadata string tenant_b must be rejected 403.
    let (st, txt) = sql(
        &db,
        &token_a,
        &format!(
            "INSERT INTO scores (trace_id, name, value, tenant_id, metadata) \
             VALUES ('{own_trace}', 'quality', 0.5, '{TENANT_A}', '{{\"tenant_id\":\"{TENANT_B}\"}}')"
        ),
    );
    assert_eq!(
        st, 403,
        "SQL score insert with conflicting metadata tenant_id must return 403: {txt}"
    );

    // Policy declared on `scores` must apply to SQL INSERT INTO `annotations` and `tracer_eval_logger`.
    for q in [
        "CREATE ROLE score_scoped WRITE API_KEY 'score_scoped_key'",
        "GRANT SELECT ON * TO score_scoped",
        "CREATE POLICY sc_pol ON scores FOR score_scoped USING (tenant_id = 'tenant_a')",
    ] {
        let (st, txt) = sql(&db, ADMIN_KEY, q);
        assert_eq!(st, 200, "{q}: {txt}");
    }
    for tbl in ["annotations", "eval_results", "tracer_eval_logger"] {
        let (st, txt) = sql(
            &db,
            "score_scoped_key",
            &format!(
                "INSERT INTO {tbl} (trace_id, name, value, tenant_id) \
                 VALUES ('{own_trace}', 'quality', 0.1, '{TENANT_B}')"
            ),
        );
        assert_eq!(
            st, 403,
            "scores policy must apply to SQL INSERT INTO {tbl}: {txt}"
        );
    }

    assert_eq!(count(&db, "scores"), 3, "no rejected score may be persisted");
}

#[test]
fn web_ui_response_sets_strict_csp_and_waterfall_handles_special_ids_and_deep_trees() {
    let dir = DataDir::new("ui");
    let db = dir.open("tenant_id");

    for path in ["/", "/ui", "/index.html"] {
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "GET".into(),
                path: path.into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(resp.status, 200, "GET {path}");
        let html = String::from_utf8(resp.body).expect("UTF-8 HTML");

        let csp = resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-security-policy"))
            .map(|(_, v)| v.as_str())
            .expect("Web UI response must include Content-Security-Policy");
        let script_start = html.find("<script>").expect("script open") + "<script>".len();
        let script_end = html[script_start..]
            .find("</script>")
            .map(|off| script_start + off)
            .expect("script close");
        let script_body = &html[script_start..script_end];
        let expected_hash = format!("'sha256-{}'", base64_encode(&sha256(script_body.as_bytes())));
        assert!(
            csp.contains(&format!("script-src {expected_hash}")),
            "CSP script-src must pin exact SHA-256 of embedded script, got: {csp}"
        );
        assert!(
            !csp.contains("script-src 'unsafe-inline'")
                && !csp.contains("'unsafe-eval'"),
            "CSP must not allow unsafe script execution: {csp}"
        );
        assert!(csp.contains("object-src 'none'"), "CSP object-src: {csp}");
        assert!(csp.contains("frame-ancestors 'none'"), "CSP frame-ancestors: {csp}");
        assert!(csp.contains("connect-src 'self'"), "CSP connect-src: {csp}");

        assert!(
            resp.extra_headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-content-type-options") && v == "nosniff"),
            "Web UI must set X-Content-Type-Options: nosniff"
        );
        assert!(
            resp.extra_headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-frame-options") && v == "DENY"),
            "Web UI must set X-Frame-Options: DENY"
        );

        // Zero inline event handler attributes anywhere in the HTML.
        for (lineno, line) in html.lines().enumerate() {
            let mut rest = line;
            while let Some(pos) = rest.find(" on") {
                let after = &rest[pos + 3..];
                let name_len = after.bytes().take_while(|b| b.is_ascii_lowercase()).count();
                if name_len >= 4 && after[name_len..].starts_with("=\"") {
                    panic!(
                        "web_ui.html line {} contains inline event handler attribute: {}",
                        lineno + 1,
                        line.trim()
                    );
                }
                rest = after;
            }
        }
        assert!(html.contains("data-wf-select="));
        assert!(html.contains("data-wf-toggle="));
        assert!(html.contains("data-span-id="));
        assert!(!html.contains("Math.max(..."));
        assert!(!html.contains("Math.min(..."));

        if path == "/"
            && std::process::Command::new("node")
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        {
            // Exercise the real waterfall tree helpers under Node with:
            // 1. A span_id containing quotes, backslashes, and HTML metacharacters.
            // 2. A 50,000-deep chain to prove iterative flattening, O(N) visibility, and bounded text.
            let harness = format!(
                r#"
const vm = require('vm');
const scriptSrc = {src};
const stubEl = () => ({{
  value: '',
  textContent: '',
  innerHTML: '',
  classList: {{ add() {{}}, remove() {{}} }},
  addEventListener() {{}},
  appendChild() {{}},
}});
const elements = new Map();
const sandbox = {{
  document: {{
    getElementById(id) {{
      if (!elements.has(id)) elements.set(id, stubEl());
      return elements.get(id);
    }},
    querySelectorAll() {{ return []; }},
    querySelector() {{ return stubEl(); }},
    createElement() {{ return stubEl(); }},
  }},
  sessionStorage: {{ getItem() {{ return ''; }}, setItem() {{}}, removeItem() {{}} }},
  Headers: class {{ constructor() {{}} set() {{}} }},
  fetch() {{ return Promise.resolve({{ ok: false, status: 200, json: () => Promise.resolve({{}}) }}); }},
  encodeURIComponent,
  Number, String, Boolean, Array, Object, Map, Set, Math, JSON, Date, Infinity,
}};
vm.runInNewContext(scriptSrc, sandbox);

// 1. Special characters in span_id are preserved in data and fully escaped in HTML attributes.
const trickyId = "sp'quote\"dbl\\slash<tag>&amp;";
const esc = sandbox.escapeHtml(trickyId);
if (esc.includes("'") || esc.includes('"') || esc.includes('<') || esc.includes('>')) {{
  throw new Error('escapeHtml missed special character: ' + esc);
}}
const builtSmall = sandbox.flattenTraceTree([
  {{ span: {{ span_id: trickyId, name: 'root', start_ns: 100, end_ns: 200 }}, children: [
    {{ span: {{ span_id: 'child-1', name: 'child', start_ns: 110, end_ns: 150 }}, children: [] }}
  ] }}
]);
if (builtSmall.flat.length !== 2 || builtSmall.byId.get(trickyId)?.spanId !== trickyId) {{
  throw new Error('tricky span_id was not preserved in flattenTraceTree');
}}
const collapsed = new Set([trickyId]);
const visCollapsed = sandbox.visibleWaterfallNodes(builtSmall.flat, collapsed);
if (visCollapsed.length !== 1 || visCollapsed[0].nodeId !== trickyId) {{
  throw new Error('collapsing tricky span_id did not hide child');
}}

// 2. 50,000-deep chain must flatten, filter, and format text without RangeError.
let cur = {{ span: {{ span_id: 'leaf-49999', name: 's49999', start_ns: 50000, end_ns: 50001 }}, depth: 49999, children: [] }};
for (let i = 49998; i >= 0; i--) {{
  cur = {{ span: {{ span_id: 'n-' + i, name: 's' + i, start_ns: i + 1, end_ns: i + 2 }}, depth: i, children: [cur] }};
}}
const deepTree = {{ trace_id: 'deep-50k', max_depth: 50000, roots: [cur] }};
const builtDeep = sandbox.flattenTraceTree(deepTree.roots);
if (builtDeep.flat.length !== 50000) {{
  throw new Error('expected 50000 flattened nodes, got ' + builtDeep.flat.length);
}}
const visDeep = sandbox.visibleWaterfallNodes(builtDeep.flat, new Set());
if (visDeep.length !== 50000) {{
  throw new Error('expected 50000 visible nodes, got ' + visDeep.length);
}}
const visDeepCollapsed = sandbox.visibleWaterfallNodes(builtDeep.flat, new Set(['n-0']));
if (visDeepCollapsed.length !== 1) {{
  throw new Error('collapsing root of 50k chain must yield 1 visible node, got ' + visDeepCollapsed.length);
}}
const txt = sandbox.traceTreeText(deepTree);
if (!txt.includes('additional spans omitted')) {{
  throw new Error('expected bounded traceTreeText output for 50k trace');
}}
"#,
                src = JsonValue::String(script_body.to_string()).to_canonical_string()
            );
            let test_js = dir.0.join("waterfall_behavior_test.js");
            std::fs::write(&test_js, harness).expect("write node test harness");
            let out = std::process::Command::new("node")
                .arg(&test_js)
                .output()
                .expect("run node waterfall harness");
            assert!(
                out.status.success(),
                "node waterfall verification failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
