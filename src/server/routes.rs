//! HTTP REST & OTLP/HTTP Route Handlers for TrajectDB.

use std::collections::BTreeMap;

use crate::codec::base64;
use crate::codec::json::{self, JsonValue};
use crate::codec::media::PixelFormat;
use crate::engine::{
    redact_sql_for_audit, AuthenticatedPrincipal, CachedIdempResponse, HttpAuthFailure, IdempCheck,
    TrajectDb,
};
use crate::memory::MemoryRecord;
use crate::model::eval::{DatasetSnapshot, Experiment};
use crate::model::ids::{Hash256, SpanId, TraceId};
use crate::model::rl::{PolicyGeneration, RlSignal};
use crate::model::span::Span;
use crate::multimodal::{ComputerAction, MediaAsset, MediaTrack, VoiceSession, VoiceTurn};
use crate::robotics::{PlanGraph, SensorFrame};
use crate::security::OidcConfig;
use crate::server::http::{ChunkStream, HttpRequest, HttpResponse};
use crate::server::{
    global_query_governor, QueryLane, QueryPermit, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
};

struct PermitGuardedStream {
    inner: ChunkStream,
    _permit: QueryPermit<'static>,
}

impl Iterator for PermitGuardedStream {
    type Item = crate::error::Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }
}

fn query_governor_busy_json() -> HttpResponse {
    HttpResponse::error_json(
        503,
        "query concurrency limit reached; retry shortly",
    )
    .with_header("Retry-After", "1")
}

fn query_governor_busy_clickhouse(query_id: &str, format_name: &str) -> HttpResponse {
    clickhouse_http_error(
        503,
        crate::server::clickhouse_tcp::CH_ERR_TOO_MANY_SIMULTANEOUS_QUERIES,
        "Too many simultaneous queries; retry shortly",
        query_id,
        format_name,
    )
    .with_header("Retry-After", "1")
}

const WEB_UI_HTML: &str = include_str!("web_ui.html");

/// Returns `true` when the caller (e.g. TrajectDB Studio `--read-only`) requests server-side
/// read-only enforcement via `X-TrajectDB-Read-Only: 1|true|yes` (`TRA-74`).
fn request_is_read_only(req: &HttpRequest) -> bool {
    req.headers.get("x-trajectdb-read-only").is_some_and(|v| {
        let s = v.trim();
        s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    })
}

pub(crate) fn extract_supplied_api_key(
    req: &HttpRequest,
    is_clickhouse_sql: bool,
) -> Option<String> {
    if let Some(k) = req.headers.get("x-api-key").filter(|s| !s.is_empty()) {
        return Some(k.clone());
    }
    if let Some(k) = req.headers.get("x-clickhouse-key").filter(|s| !s.is_empty()) {
        return Some(k.clone());
    }
    if let Some(auth) = req.headers.get("authorization") {
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            return Some(tok.to_string());
        }
        if let Some(b64) = auth
            .strip_prefix("Basic ")
            .or_else(|| auth.strip_prefix("basic "))
            && let Ok(bytes) = base64::base64_decode(b64.trim())
            && let Ok(decoded) = String::from_utf8(bytes)
        {
            if let Some((user, pass)) = decoded.split_once(':') {
                if !pass.is_empty() {
                    return Some(pass.to_string());
                }
                if !user.is_empty() {
                    return Some(user.to_string());
                }
            } else if !decoded.is_empty() {
                return Some(decoded);
            }
        }
    }
    if let Some(u) = req.headers.get("x-clickhouse-user").filter(|s| !s.is_empty()) {
        return Some(u.clone());
    }
    // Standard ClickHouse HTTP query-string auth (`?user=...&password=...`) ONLY when no header
    // credential is present. Never log raw `password` in query logs or SIEM audit events.
    if is_clickhouse_sql {
        if let Some(pass) = parse_query_param(&req.query, "password")
            && !pass.is_empty()
        {
            return Some(pass);
        }
        if let Some(user) = parse_query_param(&req.query, "user")
            && !user.is_empty()
        {
            return Some(user);
        }
    }
    None
}

/// Authenticate an HTTP request and validate canonical path safety and cross-site policy.
/// Shared by external HTTP listeners (`handle_request` / `handle_request_with_policy`) and
/// Multi-Raft leader admission (`MultiRaftCmd::ApplyLocalHttpWrite`), so OIDC JWTs and API keys
/// are verified identically before proposing to Raft.
pub fn authenticate_http_request(
    db: &TrajectDb,
    req: &HttpRequest,
) -> std::result::Result<AuthenticatedPrincipal, HttpResponse> {
    authenticate_http_request_with_policy(
        db,
        req,
        &crate::server::http::HttpSecurityPolicy::default(),
    )
}

/// Classify the public routes that [`authenticate_http_request_with_policy`] serves as the
/// unprivileged anonymous principal: `(health_or_metrics_probe, static_ui)`. All of them are
/// `GET` routes whose handlers never read the request body.
pub(crate) fn public_probe_or_ui_route(req: &HttpRequest) -> (bool, bool) {
    let is_clickhouse_sql = req.path == "/"
        && (req.method == "POST"
            || (req.method == "GET" && parse_query_param(&req.query, "query").is_some()));
    let public_get = req.method == "GET" && !is_clickhouse_sql;
    (
        public_get
            && matches!(
                req.path.as_str(),
                "/health" | "/healthz" | "/readyz" | "/ping" | "/metrics"
            ),
        public_get
            && matches!(
                req.path.as_str(),
                "/" | "/ui" | "/index.html" | "/favicon.ico"
            ),
    )
}

/// `true` for a public probe or static UI route (see [`public_probe_or_ui_route`]).
pub(crate) fn is_public_probe_or_ui_request(req: &HttpRequest) -> bool {
    let (probe, ui) = public_probe_or_ui_route(req);
    probe || ui
}

pub(crate) fn authenticate_http_request_with_policy(
    db: &TrajectDb,
    req: &HttpRequest,
    policy: &crate::server::http::HttpSecurityPolicy,
) -> std::result::Result<AuthenticatedPrincipal, HttpResponse> {
    let is_clickhouse_sql = req.path == "/"
        && (req.method == "POST"
            || (req.method == "GET" && parse_query_param(&req.query, "query").is_some()));
    let supplied_key = extract_supplied_api_key(req, is_clickhouse_sql);
    // Reject non-canonical paths defensively even if `handle_request` is called directly in-process,
    // including trailing `/.`, `/..`, percent-encoded dot segments, or control bytes (`[RT5-P1-6]`).
    let has_forbidden_segment = req.path.split('/').any(|seg| {
        if seg == "." || seg == ".." {
            return true;
        }
        let decoded = url_decode_path_segment(seg);
        decoded == "."
            || decoded == ".."
            || decoded.bytes().any(|b| b < 0x20 || b == 0x7f)
    });
    if !req.path.starts_with('/')
        || req.path.contains("//")
        || has_forbidden_segment
        || req.path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(HttpResponse::error_json(
            400,
            "malformed or non-canonical request path",
        ));
    }
    // Route authentication: ONLY explicit Kubernetes health/metrics probes and static UI paths
    // bypass authentication. Whenever API keys or OIDC are configured (or CLI auth is latched),
    // EVERY other path (including all `/api/*`, `/v1/*`, `/mcp`, ClickHouse SQL, and unknown
    // routes) authenticates fail-closed. When no keys/OIDC are configured (default loopback
    // local-dev mode), `authenticate_http_bearer` permits an anonymous local superuser, while
    // `HttpOriginPolicy` + `check_cross_site_request_with_policy` (`src/server/http.rs`) block
    // cross-origin, Origin-less `Sec-Fetch-Site: cross-site|same-site` mutating/SQL, and DNS-rebinding
    // requests, and `GET /?query=` / `GET /api/v1/query` enforce read-only SQL (`TRA-52`).
    let (is_health_or_metrics_probe, is_public_ui) = public_probe_or_ui_route(req);
    let is_public_probe_or_ui = is_health_or_metrics_probe || is_public_ui;
    let is_protected = !is_public_probe_or_ui;

    // Cross-origin browser request protection (`Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`,
    // non-simple browser write proof, and loopback `Host` DNS-rebinding guard) BEFORE executing
    // any route or SQL query!
    if let Err(msg) = crate::server::http::check_cross_site_request_with_policy(
        req,
        db.requires_auth(),
        is_health_or_metrics_probe,
        is_public_ui,
        policy,
    ) {
        if is_clickhouse_sql {
            let qid = resolve_clickhouse_query_id(req);
            let fmt = resolve_clickhouse_default_format(req);
            return Err(clickhouse_http_error(
                403,
                crate::server::clickhouse_tcp::CH_ERR_ACCESS_DENIED,
                &msg,
                &qid,
                canonical_clickhouse_format_name(&fmt).unwrap_or("TabSeparated"),
            ));
        }
        return Err(HttpResponse::error_json(403, &msg));
    }

    if is_protected {
        match db.authenticate_http_bearer(supplied_key.as_deref()) {
            Ok(p) => {
                // Record API-key auth success in SIEM ledger (skip audit-read endpoints so `/audit/verify` stays read-only!)
                if p.auth_method == "api_key" && !req.path.starts_with("/api/v1/audit/") {
                    let _ = db.audit_logger().log_event(
                        &p.actor,
                        p.resolved_role.as_deref().unwrap_or("admin"),
                        p.tenant_label(),
                        "auth.success",
                        format!("{} {}", req.method, req.path),
                        "allow",
                    );
                }
                Ok(p)
            }
            Err(HttpAuthFailure::Unauthorized(msg)) => {
                if is_clickhouse_sql {
                    let qid = resolve_clickhouse_query_id(req);
                    let fmt = resolve_clickhouse_default_format(req);
                    return Err(clickhouse_http_error(
                        401,
                        crate::server::clickhouse_tcp::CH_ERR_AUTHENTICATION_FAILED,
                        &msg,
                        &qid,
                        canonical_clickhouse_format_name(&fmt).unwrap_or("TabSeparated"),
                    ));
                }
                Err(HttpResponse::error_json(401, &msg))
            }
            Err(HttpAuthFailure::Forbidden(msg)) => {
                if is_clickhouse_sql {
                    let qid = resolve_clickhouse_query_id(req);
                    let fmt = resolve_clickhouse_default_format(req);
                    return Err(clickhouse_http_error(
                        403,
                        crate::server::clickhouse_tcp::CH_ERR_ACCESS_DENIED,
                        &msg,
                        &qid,
                        canonical_clickhouse_format_name(&fmt).unwrap_or("TabSeparated"),
                    ));
                }
                Err(HttpResponse::error_json(403, &msg))
            }
            Err(HttpAuthFailure::Unavailable(msg)) => {
                let err_msg = format!("role store unavailable (fail-closed): {msg}");
                if is_clickhouse_sql {
                    let qid = resolve_clickhouse_query_id(req);
                    let fmt = resolve_clickhouse_default_format(req);
                    return Err(clickhouse_http_error(
                        503,
                        CH_HTTP_ERR_UNKNOWN_EXCEPTION,
                        &err_msg,
                        &qid,
                        canonical_clickhouse_format_name(&fmt).unwrap_or("TabSeparated"),
                    ));
                }
                Err(HttpResponse::error_json(503, &err_msg))
            }
        }
    } else {
        // Unprivileged principal for public health/UI probes — NEVER grant admin/write!
        Ok(AuthenticatedPrincipal {
            actor: "anonymous".into(),
            resolved_role: None,
            is_admin: false,
            is_superuser: false,
            can_write: false,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: false,
            auth_method: "anonymous",
            forwarding_credential: None,
        })
    }
}

/// Reject direct external writes arriving on a Multi-Raft shard replica's HTTP/OTLP listener
/// (`TRA-15`). Read-only queries, health/metrics probes, export reads, and local node maintenance
/// (`POST /api/v1/admin/flush`, `POST /api/v1/admin/compact`) remain permitted.
fn check_multi_raft_replica_http_write_guard(req: &HttpRequest) -> Option<HttpResponse> {
    const MSG: &str =
        "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader";
    let is_clickhouse_sql = req.path == "/"
        && (req.method == "POST"
            || (req.method == "GET" && parse_query_param(&req.query, "query").is_some()));
    if is_clickhouse_sql {
        let q_param = parse_query_param(&req.query, "query").unwrap_or_default();
        let is_mutating = if req.method == "POST"
            && parse_clickhouse_http_insert(&q_param, &req.body).is_some()
        {
            true
        } else {
            let mut sql_text = q_param;
            if !req.body.is_empty() {
                let body_s = String::from_utf8_lossy(&req.body);
                let trimmed = body_s.trim();
                if !trimmed.is_empty() {
                    if sql_text.is_empty() {
                        sql_text = trimmed.to_string();
                    } else {
                        sql_text.push(' ');
                        sql_text.push_str(trimmed);
                    }
                }
            }
            // Classify the text the handler runs: it strips a trailing `FORMAT <fmt>` /
            // `SETTINGS ...` first, which would otherwise make a write fail to parse here and
            // pass the first-word fallback (`TRA-15`). The unstripped text is checked too.
            let (handler_sql, _) = strip_trailing_clickhouse_format(&sql_text);
            !sql_text.trim().is_empty()
                && (!crate::query::executor::is_read_only_sql_allow_parse_err(&sql_text)
                    || !crate::query::executor::is_read_only_sql_allow_parse_err(&handler_sql))
        };
        if is_mutating {
            let qid = resolve_clickhouse_query_id(req);
            let fmt = resolve_clickhouse_default_format(req);
            return Some(clickhouse_http_error(
                503,
                CH_HTTP_ERR_UNKNOWN_EXCEPTION,
                MSG,
                &qid,
                canonical_clickhouse_format_name(&fmt).unwrap_or("TabSeparated"),
            ));
        }
        return None;
    }
    let p = req.path.trim_end_matches('/');
    if req.method == "POST" && matches!(p, "/api/v1/admin/flush" | "/api/v1/admin/compact") {
        return None;
    }
    if is_read_only_rejected_rest_route(req) {
        return Some(HttpResponse::error_json(503, MSG));
    }
    if p == "/api/v1/query" {
        let sql_text = if req.method == "POST" {
            std::str::from_utf8(&req.body)
                .ok()
                .map(|s| match json::parse(s) {
                    Ok(v) => v
                        .get("query")
                        .or_else(|| v.get("sql"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    Err(_) => s.trim().to_string(),
                })
                .unwrap_or_default()
        } else {
            parse_query_param(&req.query, "query")
                .or_else(|| parse_query_param(&req.query, "sql"))
                .unwrap_or_default()
        };
        if !sql_text.trim().is_empty()
            && !crate::query::executor::is_read_only_sql_allow_parse_err(&sql_text)
        {
            return Some(HttpResponse::error_json(503, MSG));
        }
    }
    if req.method == "POST"
        && p == "/mcp"
        && let Ok(s) = std::str::from_utf8(&req.body)
        && let Ok(v) = json::parse(s)
        && v.get("method").and_then(|m| m.as_str()) == Some("tools/call")
    {
        let params = v.get("params").cloned().unwrap_or(JsonValue::Null);
        let tool = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
        let args = params.get("arguments").cloned().unwrap_or(JsonValue::Null);
        if is_mcp_tool_call_mutating(tool, &args) {
            return Some(HttpResponse::error_json(503, MSG));
        }
    }
    None
}

pub fn handle_request(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    handle_request_with_policy(
        db,
        req,
        &crate::server::http::HttpSecurityPolicy::default(),
    )
}

pub(crate) fn handle_request_with_policy(
    db: &TrajectDb,
    req: &HttpRequest,
    policy: &crate::server::http::HttpSecurityPolicy,
) -> HttpResponse {
    let mut resp = handle_authenticated_request_with_policy(db, req, policy);
    resp.encode_otlp_error(req);
    resp
}

fn handle_authenticated_request_with_policy(
    db: &TrajectDb,
    req: &HttpRequest,
    policy: &crate::server::http::HttpSecurityPolicy,
) -> HttpResponse {
    let principal = match authenticate_http_request_with_policy(db, req, policy) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    handle_authenticated_request_with_replica_guard(db, req, principal)
}

pub(crate) fn handle_authenticated_request_with_replica_guard(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: AuthenticatedPrincipal,
) -> HttpResponse {
    if db.is_multi_raft_replica_guard()
        && let Some(resp) = check_multi_raft_replica_http_write_guard(req)
    {
        return resp;
    }
    handle_request_with_principal(db, req, principal)
}

/// Dispatch an HTTP request using an already-verified [`AuthenticatedPrincipal`].
/// Called both by [`handle_request`] (after external listener guards) and directly by
/// Multi-Raft deterministic state-machine apply (`MultiRaftCmd::ApplyLocalHttpWrite`, `TRA-15`).
pub fn handle_request_with_principal(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: AuthenticatedPrincipal,
) -> HttpResponse {
    let _audit_request = crate::engine::audit::AuditRequest::enter(&principal);
    let is_clickhouse_sql = req.path == "/"
        && (req.method == "POST"
            || (req.method == "GET" && parse_query_param(&req.query, "query").is_some()));

    // Security control-plane endpoints (`/api/v1/security/oidc`, `/api/v1/security/kms/*`,
    // `/api/v1/security/prove/erasure`, and any other privileged `/api/v1/security/*` route)
    // strictly require `is_superuser` so non-superuser `can_admin` roles cannot reconfigure OIDC,
    // rotate KMS keys, or forge cryptographic erasure proofs!
    // Read-only tenant-scoped proof generation/verification (`/api/v1/security/prove/trace`,
    // `/api/v1/security/verify-proof`) and public cluster attestation key discovery
    // (`GET /api/v1/security/attestation-key`) are permitted for authenticated read roles under strict RLS.
    let is_security_read_proof = (req.method == "GET"
        && req.path == "/api/v1/security/attestation-key")
        || (req.method == "POST"
            && matches!(
                req.path.as_str(),
                "/api/v1/security/prove/trace" | "/api/v1/security/verify-proof"
            ));
    if req.path.starts_with("/api/v1/security/") && !is_security_read_proof && !principal.is_superuser
    {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "auth.denied",
            format!("{} {}", req.method, req.path),
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }

    // Privileged admin, audit & raw WAL replication endpoints strictly require superuser/admin privilege!
    if (req.path.starts_with("/api/v1/admin/")
        || req.path == "/api/v1/replication/wal"
        || req.path.starts_with("/api/v1/audit/"))
        && !principal.is_admin
    {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "auth.denied",
            format!("{} {}", req.method, req.path),
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: admin/superuser privilege required");
    }
    let resolved_role = principal.resolved_role.clone();

    // A read-only request never creates attestation key material: for the rest of this request
    // the key helpers only load existing keys (GET /api/v1/security/attestation-key, read-only SQL
    // such as `SHOW ATTESTATION PUBLIC KEY` / `PROVE TRACE`) and otherwise return 403 (`TRA-74`).
    let _ro_key_scope =
        request_is_read_only(req).then(crate::engine::ReadOnlyKeyMaterialScope::enter);

    // Server-side `X-TrajectDB-Read-Only: 1` enforcement (`TRA-74`):
    // Block all non-read-only mutating HTTP routes (including POST /api/v1/branches, POST /api/v1/spans,
    // POST /mcp, DELETE/PUT/PATCH, etc.) with HTTP 403 while permitting GET/HEAD/OPTIONS and read-only
    // SQL/export endpoints (whose SQL handlers enforce `is_read_only_sql_stmt` on the AST).
    if request_is_read_only(req) {
        let is_safe_method = matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS");
        let is_ro_sql_or_export_post = req.method == "POST"
            && matches!(
                req.path.as_str(),
                "/" | "/api/v1/query"
                    | "/api/v1/export/parquet"
                    | "/api/v1/flight/query"
                    | "/api/v1/arrow/query"
                    | "/api/v1/internal/shuffle"
            );
        if !is_safe_method && !is_ro_sql_or_export_post {
            let _ = db.audit_logger().log_event(
                &principal.actor,
                resolved_role.as_deref().unwrap_or("admin"),
                principal.tenant_label(),
                "http.read_only_denied",
                format!("{} {}", req.method, req.path),
                "deny",
            );
            return HttpResponse::error_json(
                403,
                "read-only request: mutating HTTP endpoints are not permitted",
            );
        }
    }

    // Native Model Context Protocol (MCP) JSON-RPC 2.0 server (`POST /mcp`) — enforces per-tool RBAC, RLS & Idempotency-Key!
    if req.method == "POST" && req.path == "/mcp" {
        let mcp_idemp = req
            .headers
            .get("idempotency-key")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .map(|raw_key| {
                let role_tag = resolved_role.as_deref().unwrap_or("_");
                format!("{role_tag}|POST|/mcp|{raw_key}")
            });
        if let Some(ref ck) = mcp_idemp {
            match db.begin_idempotency(ck) {
                IdempCheck::Replay(cached) => {
                    return HttpResponse::bytes(cached.status, cached.content_type, cached.body)
                        .with_header("X-Idempotency-Replayed", "true");
                }
                IdempCheck::InFlight => {
                    return HttpResponse::error_json(
                        409,
                        "an MCP request with this Idempotency-Key is already in flight; retry shortly",
                    )
                    .with_header("Retry-After", "1");
                }
                IdempCheck::Proceed => {}
            }
        }
        let resp = handle_mcp_rpc(db, req, &principal);
        if let Some(ref ck) = mcp_idemp {
            if (200..300).contains(&resp.status) && resp.stream.is_none() {
                db.finish_idempotency(
                    ck,
                    Some(CachedIdempResponse {
                        status: resp.status,
                        content_type: resp.content_type,
                        body: resp.body.clone(),
                    }),
                );
            } else {
                db.finish_idempotency(ck, None);
            }
        }
        return resp;
    }

    // Enforce RBAC across ALL non-SQL REST endpoints!
    // Tenant-scoped non-admin roles MUST use RLS-enforced SQL (/api/v1/query, /api/v1/export/parquet, or /?query=...)
    // for reads, and require `can_write` for any mutating ingest route!
    if resolved_role.is_some() && !principal.is_admin {
        let is_sql_or_parquet = is_clickhouse_sql
            || req.path == "/api/v1/query"
            || req.path == "/api/v1/export/parquet"
            || req.path == "/api/v1/flight/query"
            || (req.method == "POST" && req.path == "/api/v1/rl/rollout-forest")
            || (req.method == "GET" && req.path == "/api/v1/analytics/kv-cache")
            || (req.method == "GET" && req.path == "/api/v1/analytics/agent-loops")
            || (req.method == "POST"
                && matches!(
                    req.path.as_str(),
                    "/api/v1/merkle/scan-pii"
                        | "/api/v1/merkle/scan-patterns"
                        | "/api/v1/merkle/bm25"
                        | "/api/v1/merkle/causal-forks"
                        | "/api/v1/merkle/simulate-kv"
                        | "/api/v1/analytics/cohort-retention"
                        | "/api/v1/analytics/drift"
                        | "/api/v1/analytics/changepoints"
                        | "/api/v1/analytics/correlation"
                        | "/api/v1/compaction/rehydrate"
                        | "/api/v1/compaction/analyze"
                        | "/api/v1/security/prove/trace"
                        | "/api/v1/security/verify-proof"
                        | "/api/v1/branches/diff"
                        | "/api/v1/robotics/scenarios/mine"
                        | "/api/v1/robotics/video/slice"
                        | "/api/v1/robotics/spatial/query"
                        | "/api/v1/training/per/sample"
                        | "/api/v1/training/grpo/stream"
                        | "/api/v1/lake/query"
                        | "/api/v1/vectors/search"
                ))
            || (req.method == "GET"
                && (matches!(
                    req.path.as_str(),
                    "/api/v1/branches"
                        | "/api/v1/alerts"
                        | "/api/v1/alerts/history"
                        | "/api/v1/alerts/stream"
                        | "/api/v1/security/attestation-key"
                        | "/api/v1/training/stream/stats"
                        | "/api/v1/training/grpo/stream"
                        | "/api/v1/streaming/rollups"
                        | "/api/v1/lake/external-tables"
                ) || (req.path.starts_with("/api/v1/streaming/rollups/")
                    && req.path.ends_with("/query"))
                  || (req.path.starts_with("/api/v1/branches/")
                    && (req.path.ends_with("/spans") || req.path.contains("/traces/")))))
            || req.path == "/v1/config"
            || req.path == "/v1/namespaces"
            || req.path.starts_with("/v1/namespaces/")
            || (req.method == "POST" && req.path == "/api/v1/internal/shuffle")
            || req.path == "/api/v1/autocomplete"
            || req.path == "/api/v1/attributes/values"
            || req.path == "/api/v1/cluster"
            || req.path == "/api/v1/failures/cluster"
            || (req.method == "GET" && req.path == "/api/v1/annotations")
            || (req.method == "GET"
                && (req.path.starts_with("/api/v1/blobs/")
                    || req.path.starts_with("/api/v1/media/image/")
                    || (req.path.starts_with("/api/v1/media/")
                        && !req.path.starts_with("/api/v1/media/tracks"))));
        let is_ingest_write = (req.method == "POST"
            && (req.path == "/v1/traces"
                || req.path == "/api/v1/spans"
                || req.path == "/api/v1/spans/batch"
                || req.path == "/api/v1/scores"
                || req.path == "/api/v1/annotations"
                || req.path == "/api/v1/memories"
                || req.path == "/api/v1/blobs"
                || req.path == "/api/v1/media"
                || req.path == "/api/v1/media/image"
                || req.path == "/api/v1/computer-use"
                || req.path == "/api/v1/voice/sessions"
                || req.path == "/api/v1/voice/turns"
                || req.path.starts_with("/api/v1/media/tracks")
                || {
                    let np = req.path.trim_end_matches('/');
                    np.starts_with("/api/v1/dictionaries/") && np.ends_with("/rows")
                }
                || req.path == "/api/v1/robotics/frames"
                || req.path == "/api/v1/robotics/plans"
                || req.path == "/api/v1/robotics/mcap"
                || req.path == "/api/v1/robotics/video/ingest"
                || req.path == "/api/v1/robotics/spatial/ingest"
                || req.path == "/api/v1/training/per/priorities"
                || req.path == "/api/v1/rl/signals"
                || req.path == "/api/v1/edge/sync"
                || req.path == "/api/v1/compaction/record"
                || req.path == "/api/v1/branches"
                || req.path == "/api/v1/branches/merge"
                || (req.path.starts_with("/api/v1/branches/") && req.path.ends_with("/spans"))
                || req.path == "/api/v1/streaming/rollups"
                || req.path.starts_with("/api/v1/iceberg/v1/namespaces/")))
            || (req.method == "DELETE"
                && (req.path.starts_with("/api/v1/traces/")
                    || req.path.starts_with("/api/v1/iceberg/v1/namespaces/")
                    || (req.path.starts_with("/api/v1/streaming/rollups/")
                        && !req.path.ends_with("/query"))));
        if is_ingest_write {
            if !principal.can_write {
                if req.method == "DELETE"
                    && let Some(id) = req
                        .path
                        .strip_prefix("/api/v1/traces/")
                        .map(|s| s.trim_end_matches('/'))
                    && !id.is_empty()
                    && !id.contains('/')
                {
                    crate::engine::audit::AuditLabels::current(None, None).record(
                        db,
                        "trace.purge",
                        id,
                        "deny",
                        false,
                    );
                }
                return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
            }
        } else if !is_sql_or_parquet
            && (req.path.starts_with("/api/") || req.path.starts_with("/v1/"))
        {
            return HttpResponse::error_json(
                403,
                "forbidden: tenant-scoped roles must query via RLS-enforced SQL/Parquet endpoints",
            );
        }
    }

    // ClickHouse-compatible HTTP SQL interface: `GET /?query=...` or `POST /` with SQL/JSONEachRow body!
    if is_clickhouse_sql {
        return handle_clickhouse_http(db, req, &principal);
    }

    // Read-only stateless replicas fail closed with HTTP 403 on all mutating REST/OTLP routes!
    if db.is_read_only() && is_read_only_rejected_rest_route(req) {
        return HttpResponse::error_json(403, "read-only replica: writes are not permitted");
    }

    // Supported ingest POSTs share a bounded in-memory receipt cache with
    // SQL writes and MCP. Receipts are neither replicated nor persisted.
    let is_mutating_post = req.method == "POST"
        && (matches!(
            req.path.as_str(),
            "/v1/traces"
                | "/api/v1/spans"
                | "/api/v1/spans/batch"
                | "/api/v1/scores"
                | "/api/v1/annotations"
                | "/api/v1/memories"
                | "/api/v1/blobs"
                | "/api/v1/media"
                | "/api/v1/media/image"
                | "/api/v1/computer-use"
                | "/api/v1/voice/sessions"
                | "/api/v1/voice/turns"
                | "/api/v1/robotics/frames"
                | "/api/v1/robotics/plans"
                | "/api/v1/robotics/mcap"
                | "/api/v1/robotics/video/ingest"
                | "/api/v1/robotics/spatial/ingest"
                | "/api/v1/training/per/priorities"
                | "/api/v1/rl/signals"
                | "/api/v1/edge/sync"
                | "/api/v1/compaction/record"
                | "/api/v1/branches"
                | "/api/v1/branches/merge"
                | "/api/v1/iceberg/schedules"
                | "/api/v1/admin/retention/policy"
                | "/api/v1/alerts"
                | "/api/v1/streaming/rollups"
                | "/api/v1/streaming/sources"
                | "/api/v1/streaming/cdc-sinks"
                | "/api/v1/cluster/geo/policies"
                | "/api/v1/lake/external-tables"
        ) || req.path.starts_with("/api/v1/media/tracks")
            || {
                let np = req.path.trim_end_matches('/');
                np.starts_with("/api/v1/dictionaries/") && np.ends_with("/rows")
            }
            || (req.path.starts_with("/api/v1/branches/") && req.path.ends_with("/spans"))
            || (req.path.starts_with("/api/v1/iceberg/v1/namespaces/")
                && req.path.ends_with("/refs")));
    let idemp_composite = if is_mutating_post
        && let Some(raw_key) = req
            .headers
            .get("idempotency-key")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && s.len() <= 256)
    {
        let role_tag = resolved_role.as_deref().unwrap_or("_");
        let ck = format!("{role_tag}|{}|{}|{raw_key}", req.method, req.path);
        match db.begin_idempotency(&ck) {
            IdempCheck::Replay(cached) => {
                // Reusing an OTLP receipt across encodings must neither ingest again
                // nor send JSON to a protobuf exporter (or vice versa).
                let resp = if req.is_otlp_protobuf() {
                    HttpResponse::otlp_protobuf_success(0, "")
                } else if req.path == "/v1/traces" && cached.content_type == "application/x-protobuf" {
                    HttpResponse::json(200, r#"{"partialSuccess":{}}"#.into())
                } else {
                    HttpResponse::bytes(cached.status, cached.content_type, cached.body)
                };
                return resp.with_header("X-Idempotency-Replayed", "true");
            }
            IdempCheck::InFlight => {
                return HttpResponse::error_json(
                    409,
                    "a write with this Idempotency-Key is already in flight; retry shortly",
                )
                .with_header("Retry-After", "1");
            }
            IdempCheck::Proceed => Some(ck),
        }
    } else {
        None
    };

    let resp = dispatch_http_route(db, req, &principal);
    if let Some(ref ck) = idemp_composite {
        if (200..300).contains(&resp.status) && resp.stream.is_none() {
            db.finish_idempotency(
                ck,
                Some(CachedIdempResponse {
                    status: resp.status,
                    content_type: resp.content_type,
                    body: resp.body.clone(),
                }),
            );
        } else {
            db.finish_idempotency(ck, None);
        }
    }
    resp
}

fn is_read_only_rejected_rest_route(req: &HttpRequest) -> bool {
    if matches!(req.method.as_str(), "DELETE" | "PUT" | "PATCH") {
        return true;
    }
    if req.method != "POST" {
        return false;
    }
    let p = req.path.trim_end_matches('/');
    matches!(
        p,
        "/v1/traces"
            | "/api/v1/spans"
            | "/api/v1/spans/batch"
            | "/api/v1/scores"
            | "/api/v1/annotations"
            | "/api/v1/memories"
            | "/api/v1/blobs"
            | "/api/v1/media"
            | "/api/v1/media/image"
            | "/api/v1/computer-use"
            | "/api/v1/voice/sessions"
            | "/api/v1/voice/turns"
            | "/api/v1/robotics/frames"
            | "/api/v1/robotics/plans"
            | "/api/v1/robotics/mcap"
            | "/api/v1/robotics/video/ingest"
            | "/api/v1/robotics/spatial/ingest"
            | "/api/v1/robotics/flight-recorder/policy"
            | "/api/v1/training/per/priorities"
            | "/api/v1/training/dlpack/export"
            | "/api/v1/rl/generations"
            | "/api/v1/rl/signals"
            | "/api/v1/datasets"
            | "/api/v1/datasets/promote"
            | "/api/v1/experiments"
            | "/api/v1/edge/sync"
            | "/api/v1/compaction/record"
            | "/api/v1/branches"
            | "/api/v1/branches/merge"
            | "/api/v1/branches/drop"
            | "/api/v1/iceberg/schedules"
            | "/api/v1/admin/retention/policy"
            | "/api/v1/alerts"
            | "/api/v1/alerts/drop"
            | "/api/v1/streaming/rollups"
            | "/api/v1/streaming/sources"
            | "/api/v1/streaming/cdc-sinks"
            | "/api/v1/cluster/geo/policies"
            | "/api/v1/lake/external-tables"
            | "/api/v1/iceberg/export"
            | "/api/v1/internal/shard/import"
            | "/api/v1/internal/shard/prune_traces"
            | "/api/v1/admin/flush"
            | "/api/v1/admin/compact"
            | "/api/v1/admin/retention"
            | "/api/v1/admin/vacuum"
            | "/api/v1/admin/migrations/record"
            | "/api/v1/admin/migrations/rollback"
            | "/api/v1/admin/backup"
            | "/api/v1/vectors/build"
            | "/api/v1/security/oidc"
            | "/api/v1/security/kms/rotate"
            | "/v1/namespaces"
    ) || p.starts_with("/api/v1/media/tracks")
        || (p.starts_with("/api/v1/dictionaries/") && p.ends_with("/rows"))
        || (p.starts_with("/api/v1/branches/") && p.ends_with("/spans"))
        || p.starts_with("/v1/namespaces/")
        || p.starts_with("/api/v1/iceberg/v1/namespaces/")
}

fn dispatch_http_route(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let resolved_role = principal.resolved_role.as_deref();
    let is_admin = principal.is_admin;
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/ui") | ("GET", "/index.html") => HttpResponse::html(WEB_UI_HTML),
        ("GET", "/api/v1/autocomplete") => {
            let prefix = parse_query_param(&req.query, "prefix").unwrap_or_default();
            let table = parse_query_param(&req.query, "table");
            let column = parse_query_param(&req.query, "column");
            let mode = parse_query_param(&req.query, "mode").unwrap_or_default();
            let limit = parse_query_param(&req.query, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(20)
                .clamp(1, 100);
            // Autocomplete runs a sequence of fast metadata reads.
            let Some(_permit) = global_query_governor().acquire_timeout(DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
            else {
                return query_governor_busy_json();
            };
            let exclude_migrated = req
                .headers
                .get("x-trajectdb-exclude-migrated-to")
                .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v))
                .map(std::sync::Arc::new);
            match build_autocomplete_json(
                db,
                &prefix,
                table.as_deref(),
                column.as_deref(),
                &mode,
                limit,
                resolved_role,
                is_admin,
                exclude_migrated.as_ref(),
            ) {
                Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
                Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
            }
        }
        ("GET", "/ping") => {
            HttpResponse::bytes(200, "text/plain; charset=utf-8", b"Ok.\n".to_vec())
        }
        ("GET", "/health") | ("GET", "/healthz") => {
            HttpResponse::json(200, r#"{"status":"ok","engine":"trajectdb"}"#.into())
                .with_header("X-TrajectDB-Read-Only-Support", "1")
        }
        ("GET", "/readyz") => {
            if db.is_multi_raft_apply_halted() {
                HttpResponse::error_json(503, "not ready: Multi-Raft state-machine apply halted")
            } else if let Some(problem) = db.audit_logger().checkpoint_problem() {
                HttpResponse::error_json(503, &format!("not ready: audit ledger degraded: {problem}"))
            } else {
                HttpResponse::json(200, r#"{"status":"ready","engine":"trajectdb"}"#.into())
            }
        }
        ("GET", "/metrics") => match db.prometheus_metrics() {
            Ok(mut body) => {
                body.push_str(&global_query_governor().prometheus_metrics());
                HttpResponse::bytes(200, "text/plain; version=0.0.4", body.into_bytes())
            }
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        ("GET", "/api/v1/stats") => {
            let exclude_migrated = req
                .headers
                .get("x-trajectdb-exclude-migrated-to")
                .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v));
            match db.stats_with_rebalance_filter(exclude_migrated.as_ref()) {
                Ok(s) => HttpResponse::json(200, s.to_json().to_canonical_string()),
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
            }
        }
        ("GET", "/api/v1/system/capabilities") => {
            if !is_admin {
                return HttpResponse::error_json(403, "forbidden: admin role required");
            }
            let kcaps = crate::storage::kernel_io::KernelIoCapabilities::detect();
            let (gc_batches, gc_writers) = db.group_commit_stats();
            let mut m = BTreeMap::new();
            m.insert("version".into(), JsonValue::String(env!("CARGO_PKG_VERSION").into()));
            m.insert("hw_crc32c".into(), JsonValue::Bool(kcaps.hw_crc32c));
            m.insert("simd_isa".into(), JsonValue::String(kcaps.simd_isa.into()));
            m.insert("mmap_zero_copy".into(), JsonValue::Bool(kcaps.mmap_zero_copy));
            m.insert("mmap_active_segments".into(), JsonValue::Int(kcaps.mmap_active_segments as i64));
            m.insert("mmap_read_hits".into(), JsonValue::Int(kcaps.mmap_read_hits as i64));
            m.insert("io_uring_available".into(), JsonValue::Bool(kcaps.io_uring_available));
            m.insert("direct_io_supported".into(), JsonValue::Bool(kcaps.direct_io_supported));
            m.insert("so_reuseport".into(), JsonValue::Bool(kcaps.so_reuseport));
            m.insert("tcp_quickack".into(), JsonValue::Bool(kcaps.tcp_quickack));
            m.insert("group_commit_batches".into(), JsonValue::Int(gc_batches as i64));
            m.insert("group_commit_writers_coalesced".into(), JsonValue::Int(gc_writers as i64));
            m.insert("grpc_otlp_flight".into(), JsonValue::Bool(true));
            m.insert("iceberg_v2_export".into(), JsonValue::Bool(true));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        ("GET", "/api/v1/iceberg/schedules") => handle_list_iceberg_schedules(db, principal),
        ("POST", "/api/v1/iceberg/schedules") => handle_upsert_iceberg_schedule(db, req, principal),
        ("POST", "/api/v1/iceberg/export") => {
            if !is_admin {
                return HttpResponse::error_json(403, "forbidden: admin role required for Iceberg export");
            }
            let Ok(s) = std::str::from_utf8(&req.body) else {
                return HttpResponse::error_json(400, "invalid utf8");
            };
            let val = match json::parse(s) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(400, &e.to_string()),
            };
            let sql = val
                .get("query")
                .or_else(|| val.get("sql"))
                .and_then(|v| v.as_str())
                .unwrap_or("SELECT * FROM spans");
            let table_name = val
                .get("table_name")
                .and_then(|v| v.as_str())
                .unwrap_or("spans");
            let use_s3 = val
                .get("object_store")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let target = val
                .get("path")
                .or_else(|| val.get("prefix"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if target.trim().is_empty() {
                return HttpResponse::error_json(400, "missing 'path' or 'prefix' for Iceberg v2 export");
            }
            let validated_target = if use_s3 {
                if target.contains('\0')
                    || target.contains("..")
                    || target.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return HttpResponse::error_json(
                        400,
                        "invalid Iceberg export prefix: '..' traversal and control characters are forbidden",
                    );
                }
                target.to_string()
            } else {
                match validate_local_export_path(db, target, "exports") {
                    Ok(p) => p,
                    Err(msg) => return HttpResponse::error_json(400, &msg),
                }
            };
            match db.export_iceberg_v2(&validated_target, table_name, sql, use_s3, resolved_role) {
                Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
                Err(crate::error::DbError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    HttpResponse::error_json(409, &e.to_string())
                }
                Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
            }
        }
        // Admin-only internal shard rebalance endpoints (live online shard splitting & migration!)
        ("GET", "/api/v1/internal/shard/export") => {
            if !is_admin {
                return HttpResponse::error_json(403, "forbidden: admin role required");
            }
            let offset = parse_query_param(&req.query, "offset")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let limit = parse_query_param(&req.query, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(500)
                .clamp(1, 2_000);
            let export_id = parse_query_param(&req.query, "export_id");
            let spans_res = if let Some(ref eid) = export_id
                && !eid.trim().is_empty()
            {
                db.export_hydrated_spans_page_for_key(eid, offset, limit)
            } else {
                db.export_hydrated_spans_page(offset, limit)
            };
            match spans_res {
                Ok(spans) => {
                    let arr: Vec<JsonValue> = spans.iter().map(|s| s.to_internal_json()).collect();
                    let mut out = BTreeMap::new();
                    out.insert("count".into(), JsonValue::Int(arr.len() as i64));
                    out.insert("spans".into(), JsonValue::Array(arr));
                    HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
                }
                Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
            }
        }
        ("POST", "/api/v1/internal/shard/prune_traces") => {
            if !is_admin {
                return HttpResponse::error_json(403, "forbidden: admin role required");
            }
            let Ok(s) = std::str::from_utf8(&req.body) else {
                return HttpResponse::error_json(400, "invalid utf8");
            };
            let Ok(val) = json::parse(s) else {
                return HttpResponse::error_json(400, "invalid JSON");
            };
            let Some(arr) = val.get("trace_ids").and_then(|v| v.as_array()) else {
                return HttpResponse::error_json(400, "missing 'trace_ids' array");
            };
            let mut parsed_tids = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(tid_s) = item.as_str() else {
                    return HttpResponse::error_json(400, "all 'trace_ids' entries must be strings");
                };
                match TraceId::parse_flexible(tid_s) {
                    Ok(tid) => parsed_tids.push(tid),
                    Err(e) => {
                        return HttpResponse::error_json(
                            400,
                            &format!("invalid trace_id '{tid_s}': {e}"),
                        );
                    }
                }
            }
            if let Err(e) = db.purge_trace_spans_batch(&parsed_tids) {
                return HttpResponse::error_json(
                    e.http_status(),
                    &format!("failed batch pruning {} traces: {e}", parsed_tids.len()),
                );
            }
            let prune_scores = val
                .get("prune_scores")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let prune_aux = val
                .get("prune_aux")
                .and_then(|v| v.as_bool())
                .unwrap_or(prune_scores);
            let ring_filter = val
                .get("target_ring_filter")
                .and_then(|v| v.as_str())
                .and_then(crate::query::executor::RebalanceExcludeFilter::parse_header);
            let mut eval_tids = parsed_tids.clone();
            if let Some(ref rf) = ring_filter {
                match db.collect_excluded_eval_trace_ids(rf) {
                    Ok(extra) => eval_tids.extend(extra),
                    Err(e) => {
                        return HttpResponse::error_json(
                            500,
                            &format!("failed scanning excluded eval records for prune: {e}"),
                        );
                    }
                }
            }
            let mut pruned_scores = 0usize;
            if prune_scores {
                match db.purge_trace_scores_batch(&eval_tids) {
                    Ok(n) => pruned_scores = n,
                    Err(e) => {
                        return HttpResponse::error_json(
                            e.http_status(),
                            &format!(
                                "failed batch pruning scores for {} traces: {e}",
                                eval_tids.len()
                            ),
                        );
                    }
                }
            }
            let mut pruned_aux = 0usize;
            if prune_aux {
                match db.purge_trace_aux_batch(&eval_tids) {
                    Ok(n) => pruned_aux = n,
                    Err(e) => {
                        return HttpResponse::error_json(
                            500,
                            &format!(
                                "failed batch pruning auxiliary records for {} traces: {e}",
                                eval_tids.len()
                            ),
                        );
                    }
                }
            }
            let pruned = parsed_tids.len();
            let mut out = BTreeMap::new();
            out.insert("pruned_traces".into(), JsonValue::Int(pruned as i64));
            out.insert("pruned_scores".into(), JsonValue::Int(pruned_scores as i64));
            out.insert("pruned_aux".into(), JsonValue::Int(pruned_aux as i64));
            HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
        }
        ("POST", "/api/v1/internal/shard/import") => {
            if !is_admin {
                return HttpResponse::error_json(403, "forbidden: admin role required");
            }
            handle_ingest_spans_impl(db, req, principal, true, true, None)
        }
        // Internal Distributed Arrow IPC Shuffle Streaming endpoint (`table_scan`, `entity_accumulators`, `trace_entity_lookup`)
        ("POST", "/api/v1/internal/shuffle") => {
            handle_internal_shuffle(db, req, resolved_role)
        }
        // Multimodal Media, FastCDC Lossless Blobs, Lossless Raw Images & Computer-Use Telemetry
        ("POST", "/api/v1/blobs" | "/api/v1/media/image")
            if !principal_can_upload(db, principal, "blobs") =>
        {
            HttpResponse::error_json(403, "forbidden: role lacks write access to blobs")
        }
        ("POST", "/api/v1/media") if !principal_can_upload(db, principal, "media_assets") => {
            HttpResponse::error_json(403, "forbidden: role lacks write access to media_assets")
        }
        ("POST", "/api/v1/blobs") => handle_put_blob_fastcdc(db, req, principal),
        ("POST", "/api/v1/media") => handle_put_media(db, req, principal),
        ("POST", "/api/v1/media/image") => handle_put_raw_image_lossless(db, req, principal),
        ("POST", "/api/v1/computer-use") => handle_put_computer_action(db, req, principal),
        // Enterprise SIEM Audit Log, OIDC SSO & KMS Key Rotation Superuser/Admin Routes
        ("GET", "/api/v1/audit/logs") => handle_audit_logs(db, req),
        ("GET", "/api/v1/audit/verify") => handle_audit_verify(db),
        ("POST", "/api/v1/security/oidc") => handle_configure_oidc(db, req, principal),
        ("GET", "/api/v1/security/oidc") => handle_get_oidc_config(db, principal),
        ("POST", "/api/v1/security/kms/rotate") => handle_kms_rotate(db, principal),
        // Post-Quantum & Verifiable Cryptographic Proofs (v1.9.0 / v1.10.0 / v1.11.0)
        ("GET", "/api/v1/security/attestation-key") => handle_security_attestation_key(db),
        ("GET", "/api/v1/security/compliance-report") => {
            handle_security_compliance_report(db, principal)
        }
        ("POST", "/api/v1/security/prove/trace") => {
            handle_security_prove_trace(db, req, principal)
        }
        ("POST", "/api/v1/security/prove/erasure") => {
            handle_security_prove_erasure(db, req, principal)
        }
        ("POST", "/api/v1/security/verify-proof") => {
            handle_security_verify_proof(db, req, principal)
        }
        // Incremental O(1) Rollup MVs, Stream Sources & Outbound CDC Sinks (v1.11.0)
        ("GET", "/api/v1/streaming/rollups") => handle_list_rollup_views(db, req, principal),
        ("POST", "/api/v1/streaming/rollups") => handle_create_rollup_view(db, req, principal),
        ("GET", "/api/v1/streaming/sources") => handle_list_stream_sources(db, req, principal),
        ("POST", "/api/v1/streaming/sources") => handle_register_stream_source(db, req, principal),
        ("GET", "/api/v1/streaming/cdc-sinks") => handle_list_cdc_sinks(db, req, principal),
        ("POST", "/api/v1/streaming/cdc-sinks") => handle_register_cdc_sink(db, req, principal),
        ("GET", "/api/v1/streaming/cdc-sinks/stats") => handle_cdc_sink_stats(db, principal),
        // Cross-Region Geo-Residency Policies & WAN Replication Status (v1.11.0)
        ("GET", "/api/v1/cluster/geo/policies") => handle_list_geo_policies(db, principal),
        ("POST", "/api/v1/cluster/geo/policies") => handle_set_geo_policy(db, req, principal),
        ("GET", "/api/v1/cluster/geo/status") => handle_geo_status(db, principal),
        // Zero-ETL External Parquet & Iceberg v2 Lakehouse Federation (v1.11.0)
        ("GET", "/api/v1/lake/external-tables") => {
            handle_list_lake_external_tables(db, req, principal)
        }
        ("POST", "/api/v1/lake/external-tables") => {
            handle_register_lake_external_table(db, req, principal)
        }
        ("POST", "/api/v1/lake/query") => handle_lake_query(db, req, principal),
        // Native AI Context-Compaction DAG, Rehydration & Forensics (v1.9.0)
        ("POST", "/api/v1/compaction/record") => handle_compaction_record(db, req, principal),
        ("POST", "/api/v1/compaction/rehydrate") => {
            handle_compaction_rehydrate(db, req, principal)
        }
        ("POST", "/api/v1/compaction/analyze") => handle_compaction_analyze(db, req, principal),
        // Zero-Copy CoW Data Branching (v1.9.0)
        ("POST", "/api/v1/branches") => handle_create_branch(db, req, principal),
        ("GET", "/api/v1/branches") => handle_list_branches(db, req, principal),
        ("POST", "/api/v1/branches/diff") => handle_diff_branches(db, req, principal),
        ("POST", "/api/v1/branches/merge") => handle_merge_branch(db, req, principal),
        ("POST", "/api/v1/branches/drop") => handle_drop_branch_post(db, req, principal),
        // Sub-Millisecond Streaming Continuous Alerts & SSE Stream (v1.9.0)
        ("POST", "/api/v1/alerts") => handle_create_continuous_alert(db, req, principal),
        ("GET", "/api/v1/alerts") => handle_list_continuous_alerts(db, req, principal),
        ("POST", "/api/v1/alerts/drop") => handle_drop_continuous_alert_post(db, req, principal),
        ("GET", "/api/v1/alerts/history") => handle_alert_history(db, req, principal),
        ("GET", "/api/v1/alerts/stream") => handle_alert_sse_stream(db, req, principal),
        // Robotics MCAP Ingest, Multi-Cam Video GOP, 4D Spatial Index, Hard-Scenario Mining & Fleet Flight-Recorder Policies (v1.9.0 / v1.10.0)
        ("POST", "/api/v1/robotics/mcap") => handle_robotics_ingest_mcap(db, req, principal),
        ("POST", "/api/v1/robotics/video/ingest") => {
            handle_robotics_video_ingest(db, req, principal)
        }
        ("POST", "/api/v1/robotics/video/slice") => handle_robotics_video_slice(db, req, principal),
        ("POST", "/api/v1/robotics/spatial/ingest") => {
            handle_robotics_spatial_ingest(db, req, principal)
        }
        ("POST", "/api/v1/robotics/spatial/query") => {
            handle_robotics_spatial_query(db, req, principal)
        }
        ("POST", "/api/v1/robotics/scenarios/mine") => {
            handle_robotics_mine_scenarios(db, req, principal)
        }
        ("POST", "/api/v1/robotics/flight-recorder/policy") => {
            handle_robotics_deploy_flight_policy(db, req, principal)
        }
        ("GET", "/api/v1/robotics/flight-recorder/policies") => {
            handle_robotics_list_flight_policies(db, principal)
        }
        // Zero-Copy DLPack v1.0 RLVR Shared-Memory Export, Live PER SumTree & Distributed GRPO Streaming (v1.9.0 / v1.10.0)
        ("POST", "/api/v1/training/dlpack/export") => {
            handle_training_dlpack_export(db, req, principal)
        }
        ("POST", "/api/v1/training/per/priorities") => {
            handle_training_per_priorities(db, req, principal)
        }
        ("POST", "/api/v1/training/per/sample") => handle_training_per_sample(db, req, principal),
        ("POST", "/api/v1/training/grpo/stream") => {
            handle_training_grpo_stream_post(db, req, principal)
        }
        ("GET", "/api/v1/training/grpo/stream") => {
            handle_training_grpo_stream_get(db, req, principal)
        }
        ("GET", "/api/v1/training/stream/stats") => {
            handle_training_stream_stats(db, req, principal)
        }
        // Cold/Tape Tiering, Backup, Vacuum & Query Audit
        ("GET", "/api/v1/admin/tiers") => match db.tier_records() {
            Ok(recs) => HttpResponse::json(
                200,
                JsonValue::Array(recs.iter().map(|r| r.to_json()).collect()).to_canonical_string(),
            ),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        ("GET", "/api/v1/admin/retention/policy") => handle_get_retention_policy(db, principal),
        ("POST", "/api/v1/admin/retention/policy") => handle_set_retention_policy(db, req, principal),
        ("POST", "/api/v1/admin/retention") => match db.apply_retention(None, None, None) {
            Ok(res) => HttpResponse::json(200, res.to_canonical_string()),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        ("POST", "/api/v1/admin/vacuum") => match db.vacuum() {
            Ok(res) => HttpResponse::json(200, res.to_canonical_string()),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        ("GET", "/api/v1/admin/queries") => match db.recent_queries(50) {
            Ok(logs) => HttpResponse::json(
                200,
                JsonValue::Array(logs.iter().map(|q| q.to_json()).collect()).to_canonical_string(),
            ),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },

        // Live Real-Time CDC / SSE Stream (`GET /api/v1/stream?channel=...&since_seq=0`)
        ("GET", "/api/v1/stream") => handle_cdc_stream(db, req),
        // Live Primary -> Follower Async WAL Shipping (`GET /api/v1/replication/wal?from_lsn=0`)
        ("GET", "/api/v1/replication/wal") => handle_wal_replication(db, req),

        // OpenTelemetry OTLP/HTTP endpoint (supports BOTH JSON and binary Protobuf!)
        ("POST", "/v1/traces") => handle_otlp_traces(db, req, principal),

        // Native Spans Ingest (single or batch)
        ("POST", "/api/v1/spans") | ("POST", "/api/v1/spans/batch") => {
            handle_ingest_spans(db, req, principal)
        }

        // Mutable Eval Scores Overlay
        ("POST", "/api/v1/scores") => handle_put_scores(db, req, principal),

        // SQL + ATQL Query Endpoint (RBAC/RLS role-aware — supports both POST JSON and GET ?query=...)
        ("POST", "/api/v1/query") => handle_query(db, req, principal),
        ("GET", "/api/v1/query") => handle_query_get(db, req, principal),

        // Datasets
        ("POST", "/api/v1/datasets") => handle_put_dataset(db, req),
        ("POST", "/api/v1/datasets/promote") => handle_promote_dataset(db, req),

        // Experiments & Statistical Diffing
        ("POST", "/api/v1/experiments") => handle_put_experiment(db, req),
        ("POST", "/api/v1/experiments/diff") => handle_diff_experiments(db, req),
        ("GET", "/api/v1/experiments/pareto") => handle_pareto(db, req),

        // RL / Recursive Self-Improvement
        ("POST", "/api/v1/rl/generations") => handle_put_generation(db, req),
        ("POST", "/api/v1/rl/signals") => handle_put_rl_signal(db, req, principal),
        ("GET", "/api/v1/rl/lineage") => match db.generation_lineage() {
            Ok(p) => HttpResponse::json(
                200,
                JsonValue::Array(p.iter().map(|g| g.to_json()).collect()).to_canonical_string(),
            ),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        ("POST", "/api/v1/rl/mine/dpo") => handle_mine_dpo(db, req),
        ("POST", "/api/v1/rl/mine/grpo") => handle_mine_grpo(db, req),
        ("POST", "/api/v1/rl/rollout-forest") => handle_rl_rollout_forest(db, req, principal),

        // Real-Time LLM KV-Cache Cliff & Agent Loop Telemetry
        ("GET", "/api/v1/analytics/kv-cache") => handle_analytics_kv_cache(db, req, principal),
        ("GET", "/api/v1/analytics/agent-loops") => handle_analytics_agent_loops(db, req, principal),

        // Factorized Homomorphic Merkle-DAG Query Algebra (v1.8.0 first-class HTTP REST)
        ("POST", "/api/v1/merkle/scan-pii") => handle_merkle_scan_pii(db, req, principal),
        ("POST", "/api/v1/merkle/scan-patterns") => handle_merkle_scan_patterns(db, req, principal),
        ("POST", "/api/v1/merkle/bm25") => handle_merkle_bm25(db, req, principal),
        ("POST", "/api/v1/merkle/causal-forks") => handle_merkle_causal_forks(db, req, principal),
        ("POST", "/api/v1/merkle/simulate-kv") => handle_merkle_simulate_kv(db, req, principal),

        // Vectorized Columnar & Time-Series Analytics Engine (v1.8.0 first-class HTTP REST)
        ("POST", "/api/v1/analytics/cohort-retention") => {
            handle_analytics_cohort_retention(db, req, principal)
        }
        ("POST", "/api/v1/analytics/drift") => handle_analytics_drift(db, req, principal),
        ("POST", "/api/v1/analytics/changepoints") => {
            handle_analytics_changepoints(db, req, principal)
        }
        ("POST", "/api/v1/analytics/correlation") => {
            handle_analytics_correlation(db, req, principal)
        }

        // Live Bidirectional Apache Iceberg v2 REST Catalog
        ("GET", "/v1/config") => {
            let (status, val) = db.iceberg_catalog().get_config();
            HttpResponse::json(status, val.to_canonical_string())
        }
        ("GET", "/v1/namespaces") => {
            let allowed = if principal.is_admin {
                None
            } else {
                Some(principal.tenant_scopes.as_slice())
            };
            let (status, val) = db.iceberg_catalog().list_namespaces(allowed);
            HttpResponse::json(status, val.to_canonical_string())
        }
        ("POST", "/v1/namespaces") => handle_iceberg_create_namespace(db, req, principal),

        // Bi-Temporal Cognitive Agent Memory
        ("POST", "/api/v1/memories") => handle_put_memory(db, req, principal),
        ("POST", "/api/v1/memories/recall") => handle_recall_memory(db, req),

        // Bidirectional Edge <-> Cloud BLAKE3 Merkle-Hash Delta Sync
        ("POST", "/api/v1/edge/sync") => handle_edge_sync(db, req, principal),

        // Robotics Kinematics / Sensor Frames & Plans
        ("POST", "/api/v1/robotics/frames") => handle_put_sensor_frame(db, req, principal),
        ("POST", "/api/v1/robotics/plans") => handle_put_plan(db, req, principal),

        // Real-Time Voice Telemetry & Chunked Multimodal Media Streams
        ("POST", "/api/v1/voice/sessions") => handle_put_voice_session(db, req, principal),
        ("POST", "/api/v1/export/parquet") => handle_export_parquet(db, req, resolved_role),
        ("POST", "/api/v1/flight/query") | ("POST", "/api/v1/arrow/query") => {
            handle_flight_query(db, req, resolved_role, principal)
        }
        ("POST", "/api/v1/flight/rl") | ("POST", "/api/v1/arrow/rl") => handle_flight_rl(db, req),
        ("POST", "/api/v1/contamination/check") => handle_check_contamination(db, req),
        ("GET", "/api/v1/voice/sessions") => match db.list_voice_sessions() {
            Ok(sessions) => HttpResponse::json(
                200,
                JsonValue::Array(sessions.iter().map(|s| s.to_json()).collect())
                    .to_canonical_string(),
            ),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        ("POST", "/api/v1/voice/turns") => handle_put_voice_turn(db, req, principal),
        ("GET", "/api/v1/voice/turns") => {
            let filter = parse_query_param(&req.query, "trace_id")
                .or_else(|| parse_query_param(&req.query, "session_id"));
            match db.list_voice_turns(filter.as_deref()) {
                Ok(turns) => HttpResponse::json(
                    200,
                    JsonValue::Array(turns.iter().map(|t| t.to_json()).collect())
                        .to_canonical_string(),
                ),
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
            }
        }
        ("POST", "/api/v1/media/tracks") => handle_create_media_track(db, req, principal),
        ("GET", "/api/v1/media/tracks") => match db.list_media_tracks() {
            Ok(tracks) => HttpResponse::json(
                200,
                JsonValue::Array(tracks.iter().map(|t| t.to_json()).collect())
                    .to_canonical_string(),
            ),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },

        // Hybrid BM25 + HNSW Search, Disk/S3-Paged IVF-RaBitQ Vector API (RLS-enforced),
        // General Clustering (RLS-safe), Attribute Values & Annotations
        ("POST", "/api/v1/search/hybrid") => handle_hybrid_search(db, req),
        ("POST", "/api/v1/vectors/build") => handle_vectors_build(db, req, is_admin),
        ("POST", "/api/v1/vectors/search") => handle_vectors_search(db, req, principal),
        ("GET", "/api/v1/vectors/summary") => handle_vectors_summary(db, req),
        ("POST", "/api/v1/failures/cluster") => handle_cluster_failures(db, req, resolved_role),
        ("POST", "/api/v1/cluster") => handle_cluster_entities(db, req, resolved_role),
        ("GET", "/api/v1/attributes/values") => handle_attribute_values(db, req, resolved_role),
        ("POST", "/api/v1/annotations") => handle_post_annotation(db, req, resolved_role),
        ("GET", "/api/v1/annotations") => handle_get_annotations(db, req, resolved_role),

        // Admin Flush / Compact / Deep Bit-Rot Scrub / Migrations / Doctor / Backup
        ("POST", "/api/v1/admin/flush") => match db.flush() {
            Ok(()) => HttpResponse::json(200, r#"{"status":"flushed"}"#.into()),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        ("POST", "/api/v1/admin/compact") => handle_admin_compact(db, req),
        ("POST", "/api/v1/admin/scrub") | ("GET", "/api/v1/admin/scrub") => {
            match db.verify_integrity() {
                Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
            }
        }
        ("GET", "/api/v1/admin/migrations") => handle_admin_get_migrations(db),
        ("POST", "/api/v1/admin/migrations/record") => {
            handle_admin_record_migration(db, req, resolved_role)
        }
        ("POST", "/api/v1/admin/migrations/rollback") => {
            handle_admin_rollback_migration(db, req, resolved_role)
        }
        ("GET", "/api/v1/admin/doctor") => {
            let report = db.doctor_report();
            HttpResponse::json(200, report.to_canonical_string())
        }
        ("POST", "/api/v1/admin/backup") => handle_admin_backup(db, req),

        // Parameterized routes
        _ => handle_dynamic_routes(db, req, principal),
    }
}

fn handle_dynamic_routes(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let trimmed = req
        .path
        .strip_prefix('/')
        .unwrap_or(req.path.as_str())
        .trim_end_matches('/');
    let segs: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    // POST /api/v1/branches/{id}/spans
    if req.method == "POST" && segs.len() == 5 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "branches" && segs[4] == "spans" {
        let name = url_decode_path_segment(segs[3]);
        return handle_ingest_spans_to_branch(db, req, principal, &name);
    }
    // GET /api/v1/branches/{id}/spans
    if req.method == "GET" && segs.len() == 5 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "branches" && segs[4] == "spans" {
        let name = url_decode_path_segment(segs[3]);
        return handle_list_branch_spans(db, req, &name, None, principal);
    }
    // GET /api/v1/branches/{id}/traces/{id}
    if req.method == "GET" && segs.len() == 6 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "branches" && segs[4] == "traces" {
        let name = url_decode_path_segment(segs[3]);
        let trace_id = url_decode_path_segment(segs[5]);
        return handle_list_branch_spans(db, req, &name, Some(&trace_id), principal);
    }
    // DELETE /api/v1/iceberg/schedules/{id}
    if req.method == "DELETE" && segs.len() == 5 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "iceberg" && segs[3] == "schedules" {
        let id = url_decode_path_segment(segs[4]);
        return handle_delete_iceberg_schedule(db, &id, principal);
    }

    // DELETE /api/v1/branches/<name> (supports slash branch names like `exp/grpo-v4` and percent-encoded names)
    if req.method == "DELETE" && req.path.starts_with("/api/v1/branches/") {
        let raw_name = req.path["/api/v1/branches/".len()..].trim_end_matches('/');
        let name = url_decode_path_segment(raw_name);
        return handle_drop_branch_by_name(db, req, &name, principal);
    }

    // DELETE /api/v1/alerts/<name>
    if req.method == "DELETE" && req.path.starts_with("/api/v1/alerts/") {
        let raw_name = req.path["/api/v1/alerts/".len()..].trim_end_matches('/');
        let name = url_decode_path_segment(raw_name);
        return handle_drop_continuous_alert_by_name(db, req, &name, principal);
    }

    // v1.11.0 Streaming Rollup MVs, Sources, CDC Sinks, Geo-Residency & External Lakehouse dynamic routes
    //   GET    /api/v1/streaming/rollups/{name}/query
    //   DELETE /api/v1/streaming/rollups/{name}
    if segs.len() == 6
        && req.method == "GET"
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "streaming"
        && segs[3] == "rollups"
        && segs[5] == "query"
    {
        let name = url_decode_path_segment(segs[4]);
        return handle_query_rollup_view(db, req, &name, principal);
    }
    if segs.len() == 5
        && req.method == "DELETE"
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "streaming"
        && segs[3] == "rollups"
    {
        let name = url_decode_path_segment(segs[4]);
        return handle_drop_rollup_view(db, req, &name, principal);
    }
    //   DELETE /api/v1/streaming/sources/{id}
    if segs.len() == 5
        && req.method == "DELETE"
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "streaming"
        && segs[3] == "sources"
    {
        let id = url_decode_path_segment(segs[4]);
        return handle_drop_stream_source(db, req, &id, principal);
    }
    //   DELETE /api/v1/streaming/cdc-sinks/{id}
    if segs.len() == 5
        && req.method == "DELETE"
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "streaming"
        && segs[3] == "cdc-sinks"
    {
        let id = url_decode_path_segment(segs[4]);
        return handle_drop_cdc_sink(db, req, &id, principal);
    }
    //   DELETE /api/v1/cluster/geo/policies/{tenant}
    if segs.len() == 6
        && req.method == "DELETE"
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "cluster"
        && segs[3] == "geo"
        && segs[4] == "policies"
    {
        let tenant = url_decode_path_segment(segs[5]);
        return handle_delete_geo_policy(db, req, &tenant, principal);
    }
    //   DELETE /api/v1/lake/external-tables/{name}
    if segs.len() == 5
        && req.method == "DELETE"
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "lake"
        && segs[3] == "external-tables"
    {
        let name = url_decode_path_segment(segs[4]);
        return handle_drop_lake_external_table(db, req, &name, principal);
    }

    // Live Apache Iceberg v2 REST Catalog dynamic routes:
    //   GET/DELETE /v1/namespaces/{ns}
    //   GET/POST   /v1/namespaces/{ns}/tables
    //   GET/POST/DELETE /v1/namespaces/{ns}/tables/{table}
    if segs.len() >= 3 && segs[0] == "v1" && segs[1] == "namespaces" {
        return handle_iceberg_rest_dynamic(db, req, &segs, principal);
    }

    // Apache Iceberg v2 Snapshot Refs REST routes (v1.10.0):
    //   POST   /api/v1/iceberg/v1/namespaces/{ns}/tables/{tbl}/refs
    //   DELETE /api/v1/iceberg/v1/namespaces/{ns}/tables/{tbl}/refs[/{ref...}]
    if segs.len() >= 9
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "iceberg"
        && segs[3] == "v1"
        && segs[4] == "namespaces"
        && segs[6] == "tables"
        && segs[8] == "refs"
    {
        return handle_iceberg_v2_refs_route(db, req, &segs, principal);
    }

    // POST /api/v1/dictionaries/<name>/rows (RBAC `can_write` enforced; accepts JSON array, {"rows":[...]}, single object, or NDJSON)
    if req.method == "POST"
        && segs.len() == 5
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "dictionaries"
        && segs[4] == "rows"
    {
        if !principal.can_write {
            return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
        }
        let dict_name = url_decode_path_segment(segs[3]);
        return handle_upsert_dictionary_rows(db, &dict_name, req, principal);
    }

    // DELETE /api/v1/traces/<id> — purge a trace (spans, scores & linked records) with write RBAC + RLS ownership!
    if req.method == "DELETE"
        && segs.len() == 4
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "traces"
    {
        let refuse = |status, message: &str| {
            crate::engine::audit::AuditLabels::current(None, None).record(
                db,
                "trace.purge",
                segs[3],
                if status == 403 { "deny" } else { "error" },
                false,
            );
            HttpResponse::error_json(status, message)
        };
        // A trace purge also deletes linked records; authorize the entire operation.
        let affected = [
            "spans", "scores", "memories", "media_assets", "computer_actions",
            "voice_sessions", "voice_turns", "media_tracks",
        ];
        if !principal.can_write || !db.role_can_write(principal.resolved_role.as_deref(), &affected) {
            return refuse(403, "forbidden: role lacks trace purge privileges");
        }
        let raw_id = url_decode_path_segment(segs[3]);
        let (tid, _) = TraceId::parse_lossless(&raw_id);
        if tid.is_zero() {
            return refuse(400, "invalid trace_id");
        }
        if !principal.is_admin {
            let preds = match resolve_ingest_rls_predicates(db, principal, "spans") {
                Ok(p) => p,
                Err((st, msg)) => return refuse(st, &msg),
            };
            if preds.is_empty() {
                return refuse(
                    403,
                    "forbidden: DELETE /api/v1/traces requires admin role or tenant-scoped RLS ownership",
                );
            }
            if let Err((st, msg)) = validate_trace_write_ownership(db, tid, &preds, "spans") {
                return refuse(st, &msg);
            }
        }
        return match db.purge_trace(&tid) {
            Ok(res) => HttpResponse::json(200, res.to_canonical_string()),
            Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
        };
    }

    // GET /api/v1/traces/<id> — lossless dashed UUID & arbitrary trace IDs + stateless S3 support!
    if req.method == "GET" && segs.len() == 4 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "traces" {
        let raw_id = url_decode_path_segment(segs[3]);
        let (tid, _) = TraceId::parse_lossless(&raw_id);
        if tid.is_zero() {
            return HttpResponse::error_json(400, "invalid trace_id");
        }
        let branch_opt = resolve_request_branch_opt(req, None);
        let spans_res = if let Some(ref br) = branch_opt
            && br != crate::storage::branching::MAIN_BRANCH
        {
            let req_tenant = parse_query_param(&req.query, "tenant")
                .or_else(|| parse_query_param(&req.query, "tenant_id"));
            let (role_opt, extra_rls) = principal_read_rls_args(principal);
            match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
                Ok(t) => db.get_trace_spans_hydrated_on_branch_for_role(
                    &tid, br, &t, role_opt, &extra_rls,
                ),
                Err(e) => Err(e),
            }
        } else {
            let (role_opt, extra_rls) = principal_read_rls_args(principal);
            if role_opt.is_some() || !extra_rls.is_empty() {
                db.get_trace_spans_hydrated_on_branch_for_role(
                    &tid,
                    crate::storage::branching::MAIN_BRANCH,
                    crate::storage::branching::DEFAULT_TENANT_ID,
                    role_opt,
                    &extra_rls,
                )
            } else {
                db.get_trace_spans_hydrated(&tid)
            }
        };
        return match spans_res {
            Ok(spans) if spans.is_empty() => {
                HttpResponse::error_json(404, &format!("trace '{}' not found", raw_id))
            }
            Ok(spans) => {
                let display_tid = spans
                    .first()
                    .map(|s| s.display_trace_id().into_owned())
                    .unwrap_or_else(|| raw_id.clone());
                let mut m = BTreeMap::new();
                m.insert("trace_id".into(), JsonValue::String(display_tid));
                m.insert("span_count".into(), JsonValue::Int(spans.len() as i64));
                m.insert(
                    "spans".into(),
                    JsonValue::Array(spans.iter().map(|s| s.to_json()).collect()),
                );
                HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
            }
            Err(e) => db_err_json_resp(&e),
        };
    }

    // GET /api/v1/traces/<id>/tree | /cache | /spans | /timeline
    if req.method == "GET" && segs.len() == 5 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "traces" {
        let raw_id = url_decode_path_segment(segs[3]);
        let (tid, _) = TraceId::parse_lossless(&raw_id);
        if tid.is_zero() {
            return HttpResponse::error_json(400, "invalid trace_id");
        }
        let branch_opt = resolve_request_branch_opt(req, None);
        let non_main_branch = branch_opt
            .as_deref()
            .filter(|&b| b != crate::storage::branching::MAIN_BRANCH);
        let branch_tenant = if non_main_branch.is_some() {
            let req_tenant = parse_query_param(&req.query, "tenant")
                .or_else(|| parse_query_param(&req.query, "tenant_id"));
            match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
                Ok(t) => Some(t),
                Err(e) => return db_err_to_http_resp(e),
            }
        } else {
            None
        };
        let (role_opt, extra_rls) = principal_read_rls_args(principal);
        return match segs[4] {
            "tree" => {
                let tree_res = match (non_main_branch, branch_tenant.as_deref()) {
                    (Some(br), Some(t)) => db.get_trace_tree_on_branch_for_role(
                        &tid, br, t, role_opt, &extra_rls,
                    ),
                    _ if role_opt.is_some() || !extra_rls.is_empty() => {
                        db.get_trace_tree_on_branch_for_role(
                            &tid,
                            crate::storage::branching::MAIN_BRANCH,
                            crate::storage::branching::DEFAULT_TENANT_ID,
                            role_opt,
                            &extra_rls,
                        )
                    }
                    _ => db.get_trace_tree(&tid),
                };
                match tree_res {
                    Ok(t) => {
                        // TRA-384: written without a nested `JsonValue`, whose serializer and drop
                        // recurse per level and would overflow this worker's stack on a deep chain.
                        let display_tid = t.roots.first().map(|root| root.span.display_trace_id());
                        HttpResponse::json(200, t.to_canonical_json(display_tid.as_deref()))
                    }
                    Err(e) => db_err_json_resp(&e),
                }
            }
            "spans" => match match (non_main_branch, branch_tenant.as_deref()) {
                (Some(br), Some(t)) => db.get_trace_spans_hydrated_on_branch_for_role(
                    &tid, br, t, role_opt, &extra_rls,
                ),
                _ if role_opt.is_some() || !extra_rls.is_empty() => {
                    db.get_trace_spans_hydrated_on_branch_for_role(
                        &tid,
                        crate::storage::branching::MAIN_BRANCH,
                        crate::storage::branching::DEFAULT_TENANT_ID,
                        role_opt,
                        &extra_rls,
                    )
                }
                _ => db.get_trace_spans_hydrated(&tid),
            } {
                Ok(spans) if spans.is_empty() => {
                    HttpResponse::error_json(404, &format!("trace '{}' not found", raw_id))
                }
                Ok(spans) => {
                    let arr = JsonValue::Array(spans.iter().map(|s| s.to_json()).collect());
                    HttpResponse::json(200, arr.to_canonical_string())
                }
                Err(e) => db_err_json_resp(&e),
            },
            // An unknown trace (no spans) is 404, as on `/traces/<id>`, `/spans` and `/tree`.
            // A trace with spans but no prompts is 200 with zero turns.
            "cache" => match db.analyze_prompt_cache_with_span_count(&tid) {
                Ok((_, 0)) => HttpResponse::error_json(404, &format!("trace '{}' not found", raw_id)),
                Ok((rep, _)) => {
                    let mut m = BTreeMap::new();
                    m.insert("turns_analyzed".into(), JsonValue::Int(rep.turns_analyzed as i64));
                    m.insert("total_prompt_tokens".into(), JsonValue::Int(rep.total_prompt_tokens as i64));
                    m.insert(
                        "reusable_prefix_tokens".into(),
                        JsonValue::Int(rep.total_reusable_prefix_tokens as i64),
                    );
                    m.insert(
                        "overall_prefix_reuse_rate".into(),
                        JsonValue::Float(rep.overall_prefix_reuse_rate),
                    );
                    m.insert("cache_bust_count".into(), JsonValue::Int(rep.cache_bust_count as i64));
                    m.insert(
                        "steps".into(),
                        JsonValue::Array(
                            rep.steps
                                .iter()
                                .map(|st| {
                                    let mut sm = BTreeMap::new();
                                    sm.insert("span_id".into(), JsonValue::String(st.span_id.to_hex()));
                                    sm.insert("step_index".into(), JsonValue::Int(st.step_index as i64));
                                    sm.insert("total_messages".into(), JsonValue::Int(st.total_messages as i64));
                                    sm.insert(
                                        "shared_prefix_messages".into(),
                                        JsonValue::Int(st.shared_prefix_messages as i64),
                                    );
                                    sm.insert("cache_hit_rate".into(), JsonValue::Float(st.cache_hit_rate));
                                    sm.insert("cache_busted".into(), JsonValue::Bool(st.cache_busted));
                                    if let Some(r) = &st.bust_reason {
                                        sm.insert("bust_reason".into(), JsonValue::String(r.clone()));
                                    }
                                    JsonValue::Object(sm)
                                })
                                .collect(),
                        ),
                    );
                    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
                }
                Err(e) => db_err_json_resp(&e),
            },
            // Media, actions or voice turns recorded before any span still make a non-empty
            // timeline; only a trace with no events at all is 404.
            "timeline" => match db.get_multimodal_timeline(&tid) {
                Ok(evts) if evts.is_empty() => {
                    HttpResponse::error_json(404, &format!("trace '{}' not found", raw_id))
                }
                Ok(evts) => HttpResponse::json(
                    200,
                    JsonValue::Array(evts.iter().map(|e| e.to_json()).collect())
                        .to_canonical_string(),
                ),
                Err(e) => db_err_json_resp(&e),
            },
            _ => HttpResponse::error_json(404, "unknown trace endpoint"),
        };
    }

    // POST /api/v1/media/tracks/<track_id>/chunks
    if req.method == "POST"
        && segs.len() == 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "media"
        && segs[3] == "tracks"
        && segs[5] == "chunks"
    {
        return handle_append_media_chunk(db, &path_segment_decode(segs[4]), req, principal);
    }

    // GET /api/v1/media/tracks/<track_id>/slice?start_ms=0&end_ms=5000&format=wav|json
    if req.method == "GET"
        && segs.len() == 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "media"
        && segs[3] == "tracks"
        && segs[5] == "slice"
    {
        return handle_slice_media_track(db, &path_segment_decode(segs[4]), req);
    }

    // GET /api/v1/voice/analyze/<session_or_trace_id>
    if req.method == "GET"
        && segs.len() == 5
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "voice"
        && segs[3] == "analyze"
    {
        return match db.analyze_voice(&path_segment_decode(segs[4])) {
            Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
            Err(e) => HttpResponse::error_json(404, &e.to_string()),
        };
    }

    // GET /api/v1/multimodal/sync/<trace_id>?start_ms=...&end_ms=...
    if req.method == "GET"
        && segs.len() == 5
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "multimodal"
        && segs[3] == "sync"
    {
        let Ok(tid) = TraceId::parse_flexible(segs[4]) else {
            return HttpResponse::error_json(400, "invalid trace_id");
        };
        let start_ms = parse_query_param(&req.query, "start_ms").and_then(|s| s.parse::<u64>().ok());
        let end_ms = parse_query_param(&req.query, "end_ms").and_then(|s| s.parse::<u64>().ok());
        return match db.sync_multimodal_window(&tid, start_ms, end_ms) {
            Ok(v) => HttpResponse::json(200, v.to_canonical_string()),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        };
    }

    // GET /api/v1/blobs/<blake3_hex>[?raw=1] -> retrieve FastCDC multimodal blob (tenant ACL enforced!)
    if req.method == "GET" && segs.len() == 4 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "blobs" {
        return handle_get_blob_fastcdc(db, segs[3], req, principal);
    }

    // GET /api/v1/media/image/<blake3_hex> -> retrieve bit-exact lossless raw image (tenant ACL enforced!)
    if req.method == "GET"
        && segs.len() == 5
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "media"
        && segs[3] == "image"
    {
        return handle_get_raw_image_lossless(db, segs[4], principal);
    }

    // GET /api/v1/media/<blake3_hex> -> stream raw content-addressed binary media blob (tenant ACL enforced!)
    if req.method == "GET" && segs.len() == 4 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "media" {
        let Ok(h) = Hash256::from_hex(segs[3]) else {
            return HttpResponse::error_json(400, "invalid blake3 hex hash");
        };
        let hash_hex = h.to_hex();
        if !db.can_read_media_for_principal(&hash_hex, principal) {
            let _ = db.audit_logger().log_event(
                &principal.actor,
                principal.resolved_role.as_deref().unwrap_or("none"),
                principal.tenant_label(),
                "media.denied",
                &hash_hex,
                "deny",
            );
            return HttpResponse::error_json(
                403,
                "forbidden: caller tenant is not authorized to read this media asset",
            );
        }
        return match db.get_media_blob_capped(h, MAX_HTTP_BLOB_READ_BYTES) {
            Ok(bytes) => {
                let _ = db.audit_logger().log_event(
                    &principal.actor,
                    principal.resolved_role.as_deref().unwrap_or("admin"),
                    principal.tenant_label(),
                    "media.get",
                    &hash_hex,
                    "allow",
                );
                HttpResponse::bytes(200, "application/octet-stream", bytes)
            }
            Err(crate::error::DbError::PayloadTooLarge(msg)) => HttpResponse::error_json(413, &msg),
            Err(e) => HttpResponse::error_json(404, &e.to_string()),
        };
    }

    // POST /api/v1/replay/<trace_id>/<step>
    if req.method == "POST" && segs.len() == 5 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "replay" {
        let raw_id = url_decode_path_segment(segs[3]);
        let Ok(tid) = TraceId::parse_flexible(&raw_id) else {
            return HttpResponse::error_json(400, "invalid trace_id");
        };
        let Ok(step) = segs[4].parse::<u32>() else {
            return HttpResponse::error_json(400, "invalid step");
        };
        let branch_opt = resolve_request_branch_opt(req, None);
        if let Some(ref br) = branch_opt
            && br != crate::storage::branching::MAIN_BRANCH
        {
            let req_tenant = parse_query_param(&req.query, "tenant")
                .or_else(|| parse_query_param(&req.query, "tenant_id"));
            let eff_tenant = match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
                Ok(t) => t,
                Err(e) => return db_err_to_http_resp(e),
            };
            let (role_opt, extra_rls) = principal_read_rls_args(principal);
            return match db.create_replay_plan_on_branch_for_role(
                &tid,
                step,
                br,
                &eff_tenant,
                role_opt,
                &extra_rls,
            ) {
                Ok(plan) => {
                    let mut jv = plan.to_json();
                    if let JsonValue::Object(ref mut m) = jv {
                        m.insert("branch".into(), JsonValue::String(br.clone()));
                        if let Ok(meta) = db.branches.get_branch(br, &eff_tenant) {
                            let bid = meta
                                .to_json()
                                .get("branch_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            if !bid.is_empty() {
                                m.insert("branch_id".into(), JsonValue::String(bid));
                            }
                        }
                    }
                    HttpResponse::json(200, jv.to_canonical_string())
                }
                Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
            };
        }
        return match db.create_replay_plan(&tid, step) {
            Ok(plan) => HttpResponse::json(200, plan.to_json().to_canonical_string()),
            Err(e) => HttpResponse::error_json(404, &e.to_string()),
        };
    }

    // GET /api/v1/datasets/<name>
    if req.method == "GET" && segs.len() == 4 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "datasets" {
        let ver = parse_query_param(&req.query, "version").and_then(|v| v.parse::<u32>().ok());
        return match db.get_dataset(&url_decode_path_segment(segs[3]), ver) {
            Ok(Some(ds)) => HttpResponse::json(200, ds.to_json().to_canonical_string()),
            Ok(None) => HttpResponse::error_json(404, "dataset not found"),
            Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
        };
    }

    // GET /api/v1/robotics/episodes/<episode_id>/lerobot
    if req.method == "GET"
        && segs.len() == 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "robotics"
        && segs[3] == "episodes"
        && segs[5] == "lerobot"
    {
        return match db.export_lerobot_episode(&path_segment_decode(segs[4])) {
            Ok(bundle) => HttpResponse::json(200, bundle.to_canonical_string()),
            Err(e) => HttpResponse::error_json(404, &e.to_string()),
        };
    }

    HttpResponse::error_json(404, &format!("route not found: {} {}", req.method, req.path))
}

const MAX_HTTP_BLOB_DECODED_BYTES: usize = 32 * 1024 * 1024;
const MAX_HTTP_BLOB_B64_CHARS: usize = 45 * 1024 * 1024;
const MAX_HTTP_BLOB_READ_BYTES: usize = 64 * 1024 * 1024;
const MAX_HTTP_IMAGE_PIXELS: usize = 16 * 1024 * 1024;

fn parse_pixel_format_str(s: &str) -> Option<PixelFormat> {
    match s.trim().to_ascii_lowercase().as_str() {
        "gray8" => Some(PixelFormat::Gray8),
        "gray16" => Some(PixelFormat::Gray16),
        "rgb8" => Some(PixelFormat::Rgb8),
        "rgba8" => Some(PixelFormat::Rgba8),
        _ => None,
    }
}

fn pixel_format_to_str(fmt: PixelFormat) -> &'static str {
    match fmt {
        PixelFormat::Gray8 => "gray8",
        PixelFormat::Gray16 => "gray16",
        PixelFormat::Rgb8 => "rgb8",
        PixelFormat::Rgba8 => "rgba8",
    }
}

fn handle_put_blob_fastcdc(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let Some(b64) = val.get("data_b64").and_then(|v| v.as_str()) else {
        return HttpResponse::error_json(400, "missing 'data_b64' string");
    };
    if b64.len() > MAX_HTTP_BLOB_B64_CHARS {
        return HttpResponse::error_json(413, "blob exceeds 32 MiB decoded upload cap");
    }
    let raw_bytes = match base64::base64_decode(b64) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid base64: {e}")),
    };
    if raw_bytes.len() > MAX_HTTP_BLOB_DECODED_BYTES {
        return HttpResponse::error_json(413, "blob exceeds 32 MiB decoded upload cap");
    }
    match db.put_blob_fastcdc(&raw_bytes) {
        Ok(info) => {
            let hash_hex = info.blob_hash.to_hex();
            // Check prior ownership BEFORE recording caller ACL to close cross-tenant dedup oracle (P1-2).
            let already_owned =
                principal.is_admin || db.can_read_media_for_principal(&hash_hex, principal);
            if let Err(e) = db.record_media_owner_for_principal(&hash_hex, principal) {
                return HttpResponse::error_json(500, &format!("failed persisting blob ACL: {e}"));
            }
            let _ = db.audit_logger().log_event(
                &principal.actor,
                principal.resolved_role.as_deref().unwrap_or("admin"),
                principal.tenant_label(),
                "blob.put",
                &hash_hex,
                "allow",
            );
            let (reported_stored_bytes, reported_deduped_chunks, compression_ratio) =
                if already_owned {
                    let ratio = if info.stored_bytes > 0 {
                        (info.raw_bytes as f64) / (info.stored_bytes as f64)
                    } else if info.raw_bytes == 0 {
                        1.0
                    } else {
                        info.raw_bytes as f64
                    };
                    (info.stored_bytes as i64, info.deduped_chunks as i64, ratio)
                } else {
                    (raw_bytes.len() as i64, 0i64, 1.0)
                };
            let mut m = BTreeMap::new();
            m.insert("blob_hash".into(), JsonValue::String(hash_hex));
            m.insert("raw_bytes".into(), JsonValue::Int(info.raw_bytes as i64));
            m.insert("stored_bytes".into(), JsonValue::Int(reported_stored_bytes));
            m.insert("chunk_count".into(), JsonValue::Int(info.chunk_count as i64));
            m.insert("deduped_chunks".into(), JsonValue::Int(reported_deduped_chunks));
            m.insert("media_format".into(), JsonValue::String(info.media_format.into()));
            m.insert("compression_ratio".into(), JsonValue::Float(compression_ratio));
            HttpResponse::json(201, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_get_blob_fastcdc(
    db: &TrajectDb,
    hash_hex: &str,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(hash) = Hash256::from_hex(hash_hex) else {
        return HttpResponse::error_json(400, "invalid 64-hex blob hash");
    };
    let canonical_hex = hash.to_hex();
    if !db.can_read_media_for_principal(&canonical_hex, principal) {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "blob.denied",
            &canonical_hex,
            "deny",
        );
        return HttpResponse::error_json(
            403,
            "forbidden: caller tenant is not authorized to read this blob",
        );
    }
    match db.get_blob_fastcdc(&hash, MAX_HTTP_BLOB_READ_BYTES) {
        Ok(None) => HttpResponse::error_json(404, "blob not found"),
        Ok(Some(bytes)) => {
            let _ = db.audit_logger().log_event(
                &principal.actor,
                principal.resolved_role.as_deref().unwrap_or("admin"),
                principal.tenant_label(),
                "blob.get",
                &canonical_hex,
                "allow",
            );
            let raw_mode = matches!(
                parse_query_param(&req.query, "raw").as_deref(),
                Some("1") | Some("true")
            );
            if raw_mode {
                HttpResponse::bytes(200, "application/octet-stream", bytes)
            } else {
                let mut m = BTreeMap::new();
                m.insert("blob_hash".into(), JsonValue::String(canonical_hex));
                m.insert("raw_bytes".into(), JsonValue::Int(bytes.len() as i64));
                m.insert("data_b64".into(), JsonValue::String(base64::base64_encode(&bytes)));
                HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
            }
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_put_raw_image_lossless(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let Some(width_i) = val.get("width").and_then(|v| v.as_i64()) else {
        return HttpResponse::error_json(400, "missing integer 'width'");
    };
    let Some(height_i) = val.get("height").and_then(|v| v.as_i64()) else {
        return HttpResponse::error_json(400, "missing integer 'height'");
    };
    let Ok(width) = u32::try_from(width_i) else {
        return HttpResponse::error_json(400, "invalid 'width'");
    };
    let Ok(height) = u32::try_from(height_i) else {
        return HttpResponse::error_json(400, "invalid 'height'");
    };
    let Some(fmt_s) = val.get("pixel_format").and_then(|v| v.as_str()) else {
        return HttpResponse::error_json(400, "missing 'pixel_format'");
    };
    let Some(fmt) = parse_pixel_format_str(fmt_s) else {
        return HttpResponse::error_json(
            400,
            "invalid 'pixel_format' (expected gray8, gray16, rgb8, or rgba8)",
        );
    };
    let Some(num_pixels) = (width as usize).checked_mul(height as usize) else {
        return HttpResponse::error_json(400, "image dimensions overflow");
    };
    if num_pixels > MAX_HTTP_IMAGE_PIXELS {
        return HttpResponse::error_json(413, "image pixel count exceeds 16MP HTTP upload cap");
    }
    let Some(expected_bytes) = num_pixels.checked_mul(fmt.bytes_per_pixel()) else {
        return HttpResponse::error_json(400, "image byte length overflow");
    };
    if expected_bytes > MAX_HTTP_BLOB_DECODED_BYTES {
        return HttpResponse::error_json(413, "image raw bytes exceed 32 MiB HTTP upload cap");
    }
    let Some(b64) = val.get("pixels_b64").and_then(|v| v.as_str()) else {
        return HttpResponse::error_json(400, "missing 'pixels_b64' string");
    };
    if b64.len() > MAX_HTTP_BLOB_B64_CHARS {
        return HttpResponse::error_json(413, "pixels_b64 exceeds 32 MiB decoded upload cap");
    }
    let pixels = match base64::base64_decode(b64) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid base64: {e}")),
    };
    if pixels.len() > MAX_HTTP_BLOB_DECODED_BYTES {
        return HttpResponse::error_json(413, "decoded pixels exceed 32 MiB HTTP upload cap");
    }
    if pixels.len() != expected_bytes {
        return HttpResponse::error_json(
            400,
            &format!(
                "pixels length {} != expected {expected_bytes} ({width}x{height}x{})",
                pixels.len(),
                fmt.bytes_per_pixel()
            ),
        );
    }
    let prev_frame_hash = match val.get("prev_frame_hash") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if s.trim().is_empty() => None,
        Some(JsonValue::String(s)) => match Hash256::from_hex(s.trim()) {
            Ok(h) => Some(h),
            Err(_) => return HttpResponse::error_json(400, "invalid 'prev_frame_hash' hex"),
        },
        _ => return HttpResponse::error_json(400, "'prev_frame_hash' must be a 64-hex string"),
    };
    // Prevent cross-tenant delta-frame referencing (another tenant's frame hash cannot be used as delta base!)
    if let Some(ref prev) = prev_frame_hash {
        let prev_hex = prev.to_hex();
        if !db.can_read_media_for_principal(&prev_hex, principal) {
            let _ = db.audit_logger().log_event(
                &principal.actor,
                principal.resolved_role.as_deref().unwrap_or("none"),
                principal.tenant_label(),
                "media.denied",
                format!("prev_frame:{prev_hex}"),
                "deny",
            );
            return HttpResponse::error_json(
                403,
                "forbidden: caller tenant does not own referenced prev_frame_hash",
            );
        }
    }

    match db.put_raw_image_lossless(width, height, fmt, &pixels, prev_frame_hash.as_ref()) {
        Ok(info) => {
            let hash_hex = info.media_hash.to_hex();
            if let Err(e) = db.record_media_owner_for_principal(&hash_hex, principal) {
                return HttpResponse::error_json(500, &format!("failed persisting image ACL: {e}"));
            }
            let _ = db.audit_logger().log_event(
                &principal.actor,
                principal.resolved_role.as_deref().unwrap_or("admin"),
                principal.tenant_label(),
                "media.put",
                &hash_hex,
                "allow",
            );
            let compression_ratio = if info.stored_bytes > 0 {
                (info.raw_bytes as f64) / (info.stored_bytes as f64)
            } else {
                1.0
            };
            let mut m = BTreeMap::new();
            m.insert("media_hash".into(), JsonValue::String(hash_hex));
            m.insert("raw_bytes".into(), JsonValue::Int(info.raw_bytes as i64));
            m.insert("stored_bytes".into(), JsonValue::Int(info.stored_bytes as i64));
            m.insert("codec".into(), JsonValue::String(info.codec.into()));
            m.insert("is_delta".into(), JsonValue::Bool(info.is_delta));
            m.insert("compression_ratio".into(), JsonValue::Float(compression_ratio));
            HttpResponse::json(201, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_get_raw_image_lossless(
    db: &TrajectDb,
    hash_hex: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(hash) = Hash256::from_hex(hash_hex) else {
        return HttpResponse::error_json(400, "invalid 64-hex media hash");
    };
    let canonical_hex = hash.to_hex();
    if !db.can_read_media_for_principal(&canonical_hex, principal) {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "media.denied",
            &canonical_hex,
            "deny",
        );
        return HttpResponse::error_json(
            403,
            "forbidden: caller tenant is not authorized to read this media image",
        );
    }
    match db.get_raw_image_lossless(&hash, MAX_HTTP_IMAGE_PIXELS) {
        Ok(None) => HttpResponse::error_json(404, "image not found"),
        Ok(Some(img)) => {
            let _ = db.audit_logger().log_event(
                &principal.actor,
                principal.resolved_role.as_deref().unwrap_or("admin"),
                principal.tenant_label(),
                "media.get",
                &canonical_hex,
                "allow",
            );
            let mut m = BTreeMap::new();
            m.insert("media_hash".into(), JsonValue::String(canonical_hex));
            m.insert("width".into(), JsonValue::Int(img.width as i64));
            m.insert("height".into(), JsonValue::Int(img.height as i64));
            m.insert(
                "pixel_format".into(),
                JsonValue::String(pixel_format_to_str(img.format).into()),
            );
            m.insert("raw_bytes".into(), JsonValue::Int(img.pixels.len() as i64));
            m.insert(
                "pixels_b64".into(),
                JsonValue::String(base64::base64_encode(&img.pixels)),
            );
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_put_media(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let raw_bytes = if let Some(b64) = val.get("data_base64").and_then(|v| v.as_str()) {
        if b64.len() > MAX_HTTP_BLOB_B64_CHARS {
            return HttpResponse::error_json(413, "media payload exceeds 32 MiB decoded upload cap");
        }
        let decoded = match base64::base64_decode(b64) {
            Ok(b) => b,
            Err(e) => return HttpResponse::error_json(400, &format!("invalid base64: {e}")),
        };
        if decoded.len() > MAX_HTTP_BLOB_DECODED_BYTES {
            return HttpResponse::error_json(413, "media payload exceeds 32 MiB decoded upload cap");
        }
        decoded
    } else if let Some(txt) = val.get("data_text").and_then(|v| v.as_str()) {
        if txt.len() > MAX_HTTP_BLOB_DECODED_BYTES {
            return HttpResponse::error_json(413, "media payload exceeds 32 MiB decoded upload cap");
        }
        txt.as_bytes().to_vec()
    } else {
        return HttpResponse::error_json(400, "missing data_base64 or data_text");
    };
    let asset = match MediaAsset::from_json(&val) {
        Ok(a) => a,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    match db.put_media_blob_scoped(&raw_bytes, asset, &principal.tenant_scopes) {
        Ok(saved) => {
            let hash_hex = saved.blob_hash.to_hex();
            let _ = db.audit_logger().log_event(
                &principal.actor,
                principal.resolved_role.as_deref().unwrap_or("admin"),
                principal.tenant_label(),
                "media.put",
                &hash_hex,
                "allow",
            );
            HttpResponse::json(201, saved.to_json().to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn principal_can_access_table(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    table_name: &str,
) -> std::result::Result<bool, (u16, String)> {
    if principal.is_superuser {
        return Ok(true);
    }
    let Some(role_name) = principal.resolved_role.as_deref() else {
        return Ok(principal.is_admin || principal.unscoped_single_tenant);
    };
    match db.role_table_scope(role_name) {
        Ok(Some((_, allowed_tables))) => Ok(allowed_tables
            .iter()
            .any(|t| t == "*" || t.eq_ignore_ascii_case(table_name))),
        Ok(None) => Ok(false),
        Err(e) => Err((
            503,
            format!("service unavailable: RBAC metadata lookup failed: {e}"),
        )),
    }
}

fn principal_can_write_table(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    table: &str,
) -> bool {
    principal.can_write && db.role_can_write(principal.resolved_role.as_deref(), &[table])
}

fn principal_can_upload(db: &TrajectDb, principal: &AuthenticatedPrincipal, target: &str) -> bool {
    principal.can_write && db.role_can_upload(principal.resolved_role.as_deref(), target)
}

fn principal_can_write_globally(db: &TrajectDb, principal: &AuthenticatedPrincipal) -> bool {
    principal.can_write && db.role_can_write(principal.resolved_role.as_deref(), &[])
}

fn resolve_ingest_rls_predicates(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    table_name: &str,
) -> std::result::Result<Vec<(String, String)>, (u16, String)> {
    if principal.is_superuser {
        return Ok(Vec::new());
    }
    if !principal.can_write {
        return Err((403, "forbidden: role lacks write privileges".into()));
    }
    if !principal_can_access_table(db, principal, table_name)?
        || !principal_can_write_table(db, principal, table_name)
    {
        let role_label = principal
            .resolved_role
            .as_deref()
            .unwrap_or(&principal.actor);
        return Err((
            403,
            format!("forbidden: role '{role_label}' is not granted write access to table '{table_name}'"),
        ));
    }
    let Some(role_name) = principal.resolved_role.as_deref() else {
        if principal.is_admin || principal.unscoped_single_tenant {
            return Ok(Vec::new());
        }
        return Err((
            403,
            format!("cross-tenant write to '{table_name}' rejected: unscoped caller"),
        ));
    };
    let mut preds: Vec<(String, String)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let all_policies_empty = {
        let Ok(guard) = db.inner.read() else {
            return Err((500, "database lock poisoned".into()));
        };
        let all_pols = guard
            .eval_lsm
            .all_policies()
            .map_err(|e| (e.http_status(), e.to_string()))?;
        for p in &all_pols {
            if p.role_name.eq_ignore_ascii_case(role_name)
                && (p.table_name == "*"
                    || p.table_name.eq_ignore_ascii_case(table_name)
                    || matches!(p.table_name.as_str(), "spans" | "observations" | "traces"))
            {
                let col = p.filter_column.trim().to_ascii_lowercase();
                let val = p.filter_value.trim().to_string();
                if !col.is_empty() && !val.is_empty() && seen.insert((col.clone(), val.clone())) {
                    preds.push((col, val));
                }
            }
        }
        all_pols.is_empty()
    };
    if preds.is_empty() {
        for (col, val) in extract_principal_rls_predicates(principal) {
            if seen.insert((col.clone(), val.clone())) {
                preds.push((col, val));
            }
        }
    }
    if preds.is_empty() {
        if principal.is_admin || principal.unscoped_single_tenant || all_policies_empty {
            return Ok(Vec::new());
        }
        return Err((
            403,
            format!(
                "cross-tenant write to '{table_name}' rejected: caller has no RLS scope in multi-tenant mode"
            ),
        ));
    }
    Ok(preds)
}

fn attr_ci_eq(attrs: &BTreeMap<String, JsonValue>, key: &str, expected: &str) -> bool {
    attrs.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case(key)
            && match v {
                JsonValue::String(s) => s.trim() == expected,
                JsonValue::Int(i) => i.to_string() == expected,
                _ => false,
            }
    })
}

fn span_matches_rls_preds(sp: &Span, preds: &[(String, String)]) -> bool {
    preds.iter().all(|(col, expected)| match col.as_str() {
        "project_id" => {
            attr_ci_eq(&sp.attributes, "project_id", expected)
                || attr_ci_eq(&sp.attributes, "project.id", expected)
                || attr_ci_eq(&sp.attributes, "fi.project_id", expected)
        }
        "user_id" => sp.user_id == *expected || attr_ci_eq(&sp.attributes, "user_id", expected),
        "agent_name" => {
            sp.agent_name == *expected || attr_ci_eq(&sp.attributes, "agent_name", expected)
        }
        "session_id" | "trace_session_id" => {
            sp.session_id == *expected
                || attr_ci_eq(&sp.attributes, "session_id", expected)
                || attr_ci_eq(&sp.attributes, "trace_session_id", expected)
        }
        "conversation_id" => {
            sp.conversation_id == *expected
                || attr_ci_eq(&sp.attributes, "conversation_id", expected)
        }
        "experiment_id" => {
            sp.experiment_id == *expected || attr_ci_eq(&sp.attributes, "experiment_id", expected)
        }
        "dataset_item_id" => {
            sp.dataset_item_id == *expected
                || attr_ci_eq(&sp.attributes, "dataset_item_id", expected)
        }
        "generation_id" => {
            sp.generation_id == *expected || attr_ci_eq(&sp.attributes, "generation_id", expected)
        }
        "rollout_group_id" => {
            sp.rollout_group_id == *expected
                || attr_ci_eq(&sp.attributes, "rollout_group_id", expected)
        }
        "embodiment_id" => {
            sp.embodiment_id == *expected || attr_ci_eq(&sp.attributes, "embodiment_id", expected)
        }
        "model" => sp.model == *expected || attr_ci_eq(&sp.attributes, "model", expected),
        "provider" => sp.provider == *expected || attr_ci_eq(&sp.attributes, "provider", expected),
        "name" => sp.name == *expected || attr_ci_eq(&sp.attributes, "name", expected),
        "trace_id" => {
            sp.trace_id.to_hex().eq_ignore_ascii_case(expected)
                || sp.display_trace_id().eq_ignore_ascii_case(expected)
        }
        other => attr_ci_eq(&sp.attributes, other, expected),
    })
}

fn validate_trace_write_ownership(
    db: &TrajectDb,
    trace_id: TraceId,
    preds: &[(String, String)],
    table_name: &str,
) -> std::result::Result<(), (u16, String)> {
    if preds.is_empty() || trace_id.is_zero() {
        return Ok(());
    }
    let tid_hex = trace_id.to_hex();
    for (col, expected) in preds {
        if col == "trace_id" && !tid_hex.eq_ignore_ascii_case(expected) {
            return Err((
                403,
                format!(
                    "cross-tenant write to '{table_name}' rejected: trace_id '{tid_hex}' violates policy 'trace_id={expected}'"
                ),
            ));
        }
    }
    let spans = db
        .get_trace_spans(&trace_id)
        .map_err(|e| (e.http_status(), e.to_string()))?;
    if !spans.is_empty() && !spans.iter().all(|sp| span_matches_rls_preds(sp, preds)) {
        return Err((
            403,
            format!(
                "cross-tenant write to '{table_name}' rejected: trace '{tid_hex}' belongs to another tenant"
            ),
        ));
    }
    Ok(())
}

fn key_matches_rls_col(key: &str, col: &str) -> bool {
    if key.eq_ignore_ascii_case(col) {
        return true;
    }
    if col == "project_id" {
        return key.eq_ignore_ascii_case("project.id")
            || key.eq_ignore_ascii_case("fi.project_id")
            || key.eq_ignore_ascii_case("tracer_project_id");
    }
    false
}

fn validate_json_map_against_rls(
    map: &BTreeMap<String, JsonValue>,
    preds: &[(String, String)],
    table_name: &str,
) -> std::result::Result<(), (u16, String)> {
    for (col, expected) in preds {
        for (k, v) in map {
            if !key_matches_rls_col(k, col) || matches!(v, JsonValue::Null) {
                continue;
            }
            match v.as_str() {
                Some(actual) => {
                    if !actual.is_empty() && actual != expected {
                        return Err((
                            403,
                            format!(
                                "cross-tenant write to '{table_name}' rejected: {k}='{actual}' violates policy '{col}={expected}'"
                            ),
                        ));
                    }
                }
                None => {
                    return Err((
                        403,
                        format!(
                            "cross-tenant write to '{table_name}' rejected: field '{k}' must be a string matching policy '{col}={expected}'"
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_raw_json_rls_fields(
    val: &JsonValue,
    preds: &[(String, String)],
    table_name: &str,
) -> std::result::Result<(), (u16, String)> {
    if preds.is_empty() {
        return Ok(());
    }
    if let JsonValue::Object(map) = val {
        validate_json_map_against_rls(map, preds, table_name)?;
        if let Some(JsonValue::Object(attrs)) = map.get("attributes") {
            validate_json_map_against_rls(attrs, preds, table_name)?;
        }
    }
    Ok(())
}

fn validate_and_stamp_attrs_rls(
    attrs: &mut BTreeMap<String, JsonValue>,
    user_id: Option<&mut String>,
    agent_name: Option<&mut String>,
    preds: &[(String, String)],
    table_name: &str,
) -> std::result::Result<(), (u16, String)> {
    if preds.is_empty() {
        return Ok(());
    }
    validate_json_map_against_rls(attrs, preds, table_name)?;
    for (col, expected) in preds {
        if col == "user_id"
            && let Some(ref uid) = user_id
            && !uid.is_empty()
            && **uid != *expected
        {
            return Err((
                403,
                format!(
                    "cross-tenant write to '{table_name}' rejected: user_id='{}' violates policy 'user_id={expected}'",
                    uid
                ),
            ));
        }
        if col == "agent_name"
            && let Some(ref ag) = agent_name
            && !ag.is_empty()
            && **ag != *expected
        {
            return Err((
                403,
                format!(
                    "cross-tenant write to '{table_name}' rejected: agent_name='{}' violates policy 'agent_name={expected}'",
                    ag
                ),
            ));
        }
    }
    let mut uid_opt = user_id;
    let mut ag_opt = agent_name;
    for (col, expected) in preds {
        if col == "user_id"
            && let Some(uid) = uid_opt.as_deref_mut()
            && uid.is_empty()
        {
            *uid = expected.clone();
        }
        if col == "agent_name"
            && let Some(ag) = ag_opt.as_deref_mut()
            && ag.is_empty()
        {
            *ag = expected.clone();
        }
        attrs.retain(|k, _| !k.eq_ignore_ascii_case(col) || k == col);
        attrs.insert(col.clone(), JsonValue::String(expected.clone()));
    }
    Ok(())
}

fn attrs_match_rls(
    attrs: &BTreeMap<String, JsonValue>,
    user_id: &str,
    preds: &[(String, String)],
) -> bool {
    if preds.is_empty() {
        return true;
    }
    preds.iter().all(|(col, expected)| {
        let mut attr_matched = false;
        for (k, v) in attrs {
            if key_matches_rls_col(k, col) {
                if v.as_str() == Some(expected.as_str()) {
                    attr_matched = true;
                } else {
                    return false;
                }
            }
        }
        if col == "user_id" && user_id == *expected {
            return true;
        }
        attr_matched
    })
}

fn check_acl_owner_for_overwrite(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    acl_key: &str,
    resource_label: &str,
) -> std::result::Result<(), (u16, String)> {
    if principal.is_superuser {
        return Ok(());
    }
    if db.media_acl().has_entry(acl_key) && !db.can_read_media_for_principal(acl_key, principal) {
        return Err((
            403,
            format!("cross-tenant overwrite rejected: {resource_label} belongs to another tenant"),
        ));
    }
    Ok(())
}

fn authorize_existing_voice_session(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    preds: &[(String, String)],
    session_id: &str,
    table_name: &str,
) -> std::result::Result<(), (u16, String)> {
    if principal.is_superuser || session_id.is_empty() {
        return Ok(());
    }
    let acl_key = format!("voice_session:{session_id}");
    check_acl_owner_for_overwrite(db, principal, &acl_key, &format!("voice session '{session_id}'"))?;
    let existing = db
        .list_voice_sessions()
        .map_err(|e| (e.http_status(), e.to_string()))?
        .into_iter()
        .find(|s| s.session_id == session_id);
    if let Some(ex) = existing {
        if !preds.is_empty() && !attrs_match_rls(&ex.attributes, &ex.user_id, preds) {
            return Err((
                403,
                format!(
                    "cross-tenant write to '{table_name}' rejected: voice session '{session_id}' belongs to another tenant"
                ),
            ));
        }
        validate_trace_write_ownership(db, ex.trace_id, preds, table_name)?;
    }
    Ok(())
}

fn authorize_existing_media_track(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    preds: &[(String, String)],
    track_id: &str,
    table_name: &str,
    require_exists: bool,
) -> std::result::Result<Option<MediaTrack>, (u16, String)> {
    let acl_key = format!("media_track:{track_id}");
    if !principal.is_superuser {
        check_acl_owner_for_overwrite(db, principal, &acl_key, &format!("media track '{track_id}'"))?;
    }
    match db.get_media_track_meta(track_id) {
        Ok(ex) => {
            if !principal.is_superuser {
                if !preds.is_empty() && !attrs_match_rls(&ex.attributes, &ex.user_id, preds) {
                    return Err((
                        403,
                        format!(
                            "cross-tenant write to '{table_name}' rejected: media track '{track_id}' belongs to another tenant"
                        ),
                    ));
                }
                validate_trace_write_ownership(db, ex.trace_id, preds, table_name)?;
                if !ex.session_id.is_empty() {
                    authorize_existing_voice_session(db, principal, preds, &ex.session_id, table_name)?;
                }
            }
            Ok(Some(ex))
        }
        Err(crate::error::DbError::NotFound(msg)) => {
            if require_exists {
                Err((404, msg))
            } else {
                Ok(None)
            }
        }
        Err(e) => Err((e.http_status(), e.to_string())),
    }
}

fn store_memory_authorized(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    raw_json: &JsonValue,
    mut mem: MemoryRecord,
    supersedes: Option<&str>,
) -> std::result::Result<MemoryRecord, (u16, String)> {
    if !principal.can_write {
        return Err((403, "forbidden: role lacks write privileges".into()));
    }
    let preds = resolve_ingest_rls_predicates(db, principal, "memories")?;
    validate_raw_json_rls_fields(raw_json, &preds, "memories")?;
    if let Some(tid) = mem.source_trace_id {
        validate_trace_write_ownership(db, tid, &preds, "memories")?;
    }
    if !principal.is_superuser {
        if let Err(msg) = validate_and_stamp_memory_rls(principal, std::slice::from_mut(&mut mem)) {
            return Err((403, msg));
        }
        validate_and_stamp_attrs_rls(
            &mut mem.attributes,
            Some(&mut mem.user_id),
            Some(&mut mem.agent_name),
            &preds,
            "memories",
        )?;
    }

    let mut guard = db
        .inner
        .write()
        .map_err(|_| (500, "database lock poisoned".to_string()))?;
    if !principal.is_superuser && !preds.is_empty() {
        if let Some(existing) = guard
            .eval_lsm
            .get_memory(&mem.memory_id)
            .map_err(|e| (e.http_status(), e.to_string()))?
            && !memory_matches_principal_rls(&existing, principal, &preds)
        {
            return Err((
                403,
                format!(
                    "cross-tenant memory overwrite rejected: memory_id '{}' belongs to another tenant",
                    mem.memory_id
                ),
            ));
        }
        if let Some(old_id) = supersedes
            && let Some(old) = guard
                .eval_lsm
                .get_memory(old_id)
                .map_err(|e| (e.http_status(), e.to_string()))?
            && !memory_matches_principal_rls(&old, principal, &preds)
        {
            return Err((
                403,
                format!(
                    "cross-tenant memory supersede rejected: memory_id '{old_id}' belongs to another tenant"
                ),
            ));
        }
    }
    guard.data_generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Some(old_id) = supersedes
        && let Some(mut old) = guard
            .eval_lsm
            .get_memory(old_id)
            .map_err(|e| (e.http_status(), e.to_string()))?
    {
        old.valid_until_ns = Some(mem.valid_from_ns);
        old.superseded_by = Some(mem.memory_id.clone());
        old.recorded_ns = crate::model::ids::now_unix_nanos().max(old.recorded_ns + 1);
        guard
            .wal
            .append(crate::storage::wal::WalRecordType::Memory, &old.encode_bin())
            .map_err(|e| (e.http_status(), e.to_string()))?;
        guard
            .eval_lsm
            .put_memory(&old)
            .map_err(|e| (e.http_status(), e.to_string()))?;
    }
    guard
        .wal
        .append(crate::storage::wal::WalRecordType::Memory, &mem.encode_bin())
        .map_err(|e| (e.http_status(), e.to_string()))?;
    guard
        .eval_lsm
        .put_memory(&mem)
        .map_err(|e| (e.http_status(), e.to_string()))?;
    Ok(mem)
}

fn handle_put_computer_action(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let preds = match resolve_ingest_rls_predicates(db, principal, "computer_actions") {
        Ok(p) => p,
        Err((st, msg)) => return HttpResponse::error_json(st, &msg),
    };
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    if let Err((st, msg)) = validate_raw_json_rls_fields(&val, &preds, "computer_actions") {
        return HttpResponse::error_json(st, &msg);
    }
    let mut action = match ComputerAction::from_json(&val) {
        Ok(a) => a,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    if let Err((st, msg)) =
        validate_trace_write_ownership(db, action.trace_id, &preds, "computer_actions")
    {
        return HttpResponse::error_json(st, &msg);
    }
    if let Err((st, msg)) = validate_and_stamp_attrs_rls(
        &mut action.attributes,
        Some(&mut action.user_id),
        None,
        &preds,
        "computer_actions",
    ) {
        return HttpResponse::error_json(st, &msg);
    }
    let acl_key = format!("computer_action:{}", action.lsm_key());
    if let Err((st, msg)) =
        check_acl_owner_for_overwrite(db, principal, &acl_key, "computer action")
    {
        return HttpResponse::error_json(st, &msg);
    }
    let body = action.to_json().to_canonical_string();
    match db.put_computer_action(action) {
        Ok(()) => {
            let _ = db.record_media_owner_for_principal(&acl_key, principal);
            HttpResponse::json(201, body)
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_put_generation(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let generation = match PolicyGeneration::from_json(&val) {
        Ok(g) => g,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let body = generation.to_json().to_canonical_string();
    match db.put_generation(generation) {
        Ok(()) => HttpResponse::json(201, body),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_put_rl_signal(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let preds = match resolve_ingest_rls_predicates(db, principal, "rl_signals") {
        Ok(p) => p,
        Err((st, msg)) => return HttpResponse::error_json(st, &msg),
    };
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    if let Err((st, msg)) = validate_raw_json_rls_fields(&val, &preds, "rl_signals") {
        return HttpResponse::error_json(st, &msg);
    }
    let mut sig = match RlSignal::from_json(&val) {
        Ok(sg) => sg,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    if let Err((st, msg)) = validate_trace_write_ownership(db, sig.trace_id, &preds, "rl_signals") {
        return HttpResponse::error_json(st, &msg);
    }
    for (col, expected) in &preds {
        if col == "rollout_group_id" {
            if !sig.rollout_group_id.is_empty() && sig.rollout_group_id != *expected {
                return HttpResponse::error_json(
                    403,
                    &format!(
                        "cross-tenant write to 'rl_signals' rejected: rollout_group_id='{}' violates policy 'rollout_group_id={expected}'",
                        sig.rollout_group_id
                    ),
                );
            }
            if sig.rollout_group_id.is_empty() {
                sig.rollout_group_id = expected.clone();
            }
        } else if col == "generation_id" {
            if !sig.generation_id.is_empty() && sig.generation_id != *expected {
                return HttpResponse::error_json(
                    403,
                    &format!(
                        "cross-tenant write to 'rl_signals' rejected: generation_id='{}' violates policy 'generation_id={expected}'",
                        sig.generation_id
                    ),
                );
            }
            if sig.generation_id.is_empty() {
                sig.generation_id = expected.clone();
            }
        }
    }
    let acl_key = format!("rl_signal:{}", sig.signal_id);
    if let Err((st, msg)) = check_acl_owner_for_overwrite(db, principal, &acl_key, "RL signal") {
        return HttpResponse::error_json(st, &msg);
    }
    let explicit_tenant = ["tenant_id", "project_id", "org_id", "workspace_id"]
        .iter()
        .find_map(|k| {
            preds
                .iter()
                .find(|(col, _)| col == k)
                .map(|(_, v)| v.clone())
        })
        .or_else(|| {
            if principal.tenant_scopes.len() == 1 {
                principal.tenant_scopes.first().cloned()
            } else {
                None
            }
        })
        .or_else(|| {
            if principal.is_superuser {
                json_opt_tenant(&val).ok().flatten()
            } else {
                None
            }
        });
    let body = sig.to_json().to_canonical_string();
    let put_res = if let Some(ref tenant) = explicit_tenant {
        db.put_rl_signal_for_tenant(tenant, sig)
    } else {
        db.put_rl_signal(sig)
    };
    match put_res {
        Ok(()) => {
            let _ = db.record_media_owner_for_principal(&acl_key, principal);
            HttpResponse::json(201, body)
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_mine_dpo(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let val = std::str::from_utf8(&req.body)
        .ok()
        .and_then(|s| json::parse(s).ok())
        .unwrap_or(JsonValue::Null);
    let min_margin = val.get("min_margin").and_then(|v| v.as_f64()).unwrap_or(0.2);
    let exclude = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v));
    match db.mine_dpo_pairs_with_filter(min_margin, exclude.as_ref()) {
        Ok(pairs) => HttpResponse::json(
            200,
            JsonValue::Array(pairs.iter().map(|p| p.to_json()).collect()).to_canonical_string(),
        ),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_mine_grpo(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let val = std::str::from_utf8(&req.body)
        .ok()
        .and_then(|s| json::parse(s).ok())
        .unwrap_or(JsonValue::Null);
    let min_std = val.get("min_std").and_then(|v| v.as_f64()).unwrap_or(0.01);
    let exclude = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v));
    match db.mine_grpo_groups_with_filter(min_std, exclude.as_ref()) {
        Ok(groups) => HttpResponse::json(
            200,
            JsonValue::Array(groups.iter().map(|g| g.to_json()).collect()).to_canonical_string(),
        ),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_put_memory(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let mem = match MemoryRecord::from_json(&val) {
        Ok(m) => m,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let supersedes = val.get("supersedes").and_then(|x| x.as_str());
    match store_memory_authorized(db, principal, &val, mem, supersedes) {
        Ok(saved) => HttpResponse::json(201, saved.to_json().to_canonical_string()),
        Err((st, msg)) => HttpResponse::error_json(st, &msg),
    }
}

fn handle_recall_memory(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let query = val.get("query").and_then(|v| v.as_str()).unwrap_or("");
    let user_id = val.get("user_id").and_then(|v| v.as_str());
    let as_of_ns = val.get("as_of_ns").and_then(|v| v.as_u64());
    let limit = val.get("limit").and_then(|v| v.as_u64()).unwrap_or(10) as usize;
    match db.recall_memories(query, user_id, as_of_ns, limit) {
        Ok(hits) => {
            let arr = JsonValue::Array(
                hits.into_iter()
                    .map(|(rel, m)| {
                        let mut om = BTreeMap::new();
                        om.insert("relevance".into(), JsonValue::Float(rel));
                        om.insert("memory".into(), m.to_json());
                        JsonValue::Object(om)
                    })
                    .collect(),
            );
            HttpResponse::json(200, arr.to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_put_sensor_frame(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let preds = match resolve_ingest_rls_predicates(db, principal, "sensor_frames") {
        Ok(p) => p,
        Err((st, msg)) => return HttpResponse::error_json(st, &msg),
    };
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    if let Err((st, msg)) = validate_raw_json_rls_fields(&val, &preds, "sensor_frames") {
        return HttpResponse::error_json(st, &msg);
    }
    let mut frame = match SensorFrame::from_json(&val) {
        Ok(f) => f,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    if let Err((st, msg)) =
        validate_trace_write_ownership(db, frame.trace_id, &preds, "sensor_frames")
    {
        return HttpResponse::error_json(st, &msg);
    }
    for (col, expected) in &preds {
        if col == "embodiment_id" {
            if !frame.embodiment_id.is_empty() && frame.embodiment_id != *expected {
                return HttpResponse::error_json(
                    403,
                    &format!(
                        "cross-tenant write to 'sensor_frames' rejected: embodiment_id='{}' violates policy 'embodiment_id={expected}'",
                        frame.embodiment_id
                    ),
                );
            }
            if frame.embodiment_id.is_empty() {
                frame.embodiment_id = expected.clone();
            }
        }
    }
    if let Err((st, msg)) =
        validate_and_stamp_attrs_rls(&mut frame.attributes, None, None, &preds, "sensor_frames")
    {
        return HttpResponse::error_json(st, &msg);
    }
    let acl_key = format!("sensor_frame:{}", frame.lsm_key());
    if let Err((st, msg)) = check_acl_owner_for_overwrite(db, principal, &acl_key, "sensor frame") {
        return HttpResponse::error_json(st, &msg);
    }
    let body = frame.to_json().to_canonical_string();
    match db.put_sensor_frame(frame) {
        Ok(()) => {
            let _ = db.record_media_owner_for_principal(&acl_key, principal);
            HttpResponse::json(201, body)
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_put_plan(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let preds = match resolve_ingest_rls_predicates(db, principal, "plan_graphs") {
        Ok(p) => p,
        Err((st, msg)) => return HttpResponse::error_json(st, &msg),
    };
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    if let Err((st, msg)) = validate_raw_json_rls_fields(&val, &preds, "plan_graphs") {
        return HttpResponse::error_json(st, &msg);
    }
    let mut plan = match PlanGraph::from_json(&val) {
        Ok(p) => p,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    if let Err((st, msg)) = validate_trace_write_ownership(db, plan.trace_id, &preds, "plan_graphs")
    {
        return HttpResponse::error_json(st, &msg);
    }
    for (col, expected) in &preds {
        if col == "agent_name" {
            if !plan.agent_name.is_empty() && plan.agent_name != *expected {
                return HttpResponse::error_json(
                    403,
                    &format!(
                        "cross-tenant write to 'plan_graphs' rejected: agent_name='{}' violates policy 'agent_name={expected}'",
                        plan.agent_name
                    ),
                );
            }
            if plan.agent_name.is_empty() {
                plan.agent_name = expected.clone();
            }
        }
    }
    let acl_key = format!("plan_graph:{}", plan.lsm_key());
    let plan_id_acl_key = format!("plan_graph_id:{}", plan.plan_id);
    if let Err((st, msg)) = check_acl_owner_for_overwrite(db, principal, &acl_key, "plan graph") {
        return HttpResponse::error_json(st, &msg);
    }
    if let Err((st, msg)) =
        check_acl_owner_for_overwrite(db, principal, &plan_id_acl_key, "plan graph")
    {
        return HttpResponse::error_json(st, &msg);
    }
    let body = plan.to_json().to_canonical_string();
    match db.put_plan(plan) {
        Ok(()) => {
            let _ = db.record_media_owner_for_principal(&acl_key, principal);
            let _ = db.record_media_owner_for_principal(&plan_id_acl_key, principal);
            HttpResponse::json(201, body)
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn check_span_write_rls_scope(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    spans: &mut [Span],
) -> std::result::Result<(), String> {
    if principal.is_superuser {
        return Ok(());
    }
    db.validate_span_write_scope(spans, principal.resolved_role.as_deref())
        .map_err(|e| e.to_string())
}

fn strip_spoofed_internal_raw_id_attrs(v: &mut JsonValue) {
    if let JsonValue::Object(map) = v {
        map.retain(|k, _| !crate::model::ids::is_internal_raw_id_attr(k));
        for nested_key in [
            "attributes",
            "attrs_string",
            "attrs_number",
            "attrs_bool",
            "attributes_extra",
            "resource_attrs",
            "metadata",
        ] {
            if let Some(JsonValue::Object(inner)) = map.get_mut(nested_key) {
                inner.retain(|k, _| !crate::model::ids::is_internal_raw_id_attr(k));
            }
        }
    }
}

fn strip_spoofed_otlp_json_value(v: &mut JsonValue) {
    match v {
        JsonValue::Object(map) => {
            map.retain(|k, _| !crate::model::ids::is_internal_raw_id_attr(k));
            for val in map.values_mut() {
                strip_spoofed_otlp_json_value(val);
            }
        }
        JsonValue::Array(arr) => {
            arr.retain(|item| {
                if let JsonValue::Object(obj) = item
                    && let Some(k) = obj.get("key").and_then(|x| x.as_str())
                    && crate::model::ids::is_internal_raw_id_attr(k)
                {
                    return false;
                }
                true
            });
            for item in arr.iter_mut() {
                strip_spoofed_otlp_json_value(item);
            }
        }
        _ => {}
    }
}

fn handle_otlp_traces(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    // Enforce the replica guard and WRITE on spans before
    // decompressing or parsing OTLP/HTTP payloads!
    if let Err(e) = db.check_span_write_rbac(principal.resolved_role.as_deref()) {
        return otlp_ingest_err_to_http_resp(e);
    }
    // Live `HttpServer` transparently decompresses `Content-Encoding: gzip|deflate|zstd` and
    // strips the header before dispatch; also support direct in-process `handle_request` calls
    // with compressed OTLP/HTTP bodies under the exact same 64 MiB streaming zip-bomb cap.
    let body_cow: std::borrow::Cow<'_, [u8]> = if let Some(ce) = req.headers.get("content-encoding")
    {
        match crate::server::http::decompress_http_request_body(
            &req.body,
            ce,
            crate::server::http::MAX_DECOMPRESSED_HTTP_BODY_BYTES,
        ) {
            Ok(decompressed) => std::borrow::Cow::Owned(decompressed),
            Err((status, msg)) => return HttpResponse::error_json(status, &msg),
        }
    } else {
        std::borrow::Cow::Borrowed(&req.body)
    };
    let body_bytes: &[u8] = body_cow.as_ref();
    let is_protobuf = req.is_otlp_protobuf();
    let parsed_spans = if is_protobuf {
        crate::ingest::otlp::parse_otlp_protobuf(body_bytes)
    } else {
        match std::str::from_utf8(body_bytes) {
            Ok(s) => {
                if s.contains("__trajectdb_raw_") {
                    match json::parse(s) {
                        Ok(mut parsed) => {
                            strip_spoofed_otlp_json_value(&mut parsed);
                            crate::ingest::otlp::parse_otlp_json(&parsed.to_canonical_string())
                        }
                        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
                    }
                } else {
                    crate::ingest::otlp::parse_otlp_json(s)
                }
            }
            Err(e) => return HttpResponse::error_json(400, &format!("invalid utf8: {e}")),
        }
    };
    let mut spans = match parsed_spans {
        Ok(s) => s,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    // Keep decoder-generated raw IDs. The decoder already ignores client markers.
    if let Err(msg) = check_span_write_rls_scope(db, principal, &mut spans) {
        return HttpResponse::error_json(403, &msg);
    }
    let count = spans.len();
    let branch_opt = resolve_request_branch_opt(req, None);
    let write_res = if let Some(ref br) = branch_opt
        && br != crate::storage::branching::MAIN_BRANCH
    {
        if !principal.can_write {
            return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
        }
        let req_tenant = parse_query_param(&req.query, "tenant")
            .or_else(|| parse_query_param(&req.query, "tenant_id"));
        match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
            Ok(eff_tenant) => {
                let role_opt = if principal.is_superuser {
                    None
                } else {
                    principal.resolved_role.as_deref()
                };
                db.write_spans_to_branch_as_role(br, &eff_tenant, spans, role_opt)
            }
            Err(e) => Err(e),
        }
    } else {
        db.ingest_spans(spans)
    };
    match write_res {
        Ok(_) if is_protobuf => HttpResponse::otlp_protobuf_success(0, ""),
        Ok(_) => HttpResponse::json(
            200,
            format!(r#"{{"partialSuccess":{{}},"acceptedSpans":{count}}}"#),
        ),
        Err(e) => otlp_ingest_err_to_http_resp(e),
    }
}

/// Map `db.ingest_spans` errors to OTLP/HTTP-compliant status codes (`TRA-55`).
///
/// Per the OTLP/HTTP specification, exporters retry ONLY `429`, `502`, `503`, and `504` (treating
/// `400` and `500` as permanent drops). Client payload/argument errors stay `400`, authz errors
/// stay `403`, payload-size errors stay `413`, and transient server/storage/upstream failures map
/// to retryable status codes with `Retry-After` so OTLP exporters retry instead of dropping batches.
pub fn otlp_ingest_err_to_http_resp(e: crate::error::DbError) -> HttpResponse {
    use crate::error::DbError;
    match &e {
        DbError::InvalidArgument(msg)
            if msg.to_ascii_lowercase().contains("permission denied") =>
        {
            HttpResponse::error_json(403, &e.to_string())
        }
        DbError::InvalidArgument(_)
        | DbError::Json(_)
        | DbError::Protobuf(_)
        | DbError::QueryParse(_) => HttpResponse::error_json(400, &e.to_string()),
        DbError::PermissionDenied(_) => HttpResponse::error_json(403, &e.to_string()),
        DbError::PayloadTooLarge(_) => HttpResponse::error_json(413, &e.to_string()),
        DbError::ResourceExhausted(_) => {
            HttpResponse::error_json(429, &e.to_string()).with_header("Retry-After", "1")
        }
        DbError::Http(_) => {
            HttpResponse::error_json(502, &e.to_string()).with_header("Retry-After", "1")
        }
        DbError::Timeout(_) => {
            HttpResponse::error_json(504, &e.to_string()).with_header("Retry-After", "1")
        }
        DbError::Storage(_) | DbError::Io(_) | DbError::LockPoisoned(_) => {
            HttpResponse::error_json(503, &e.to_string()).with_header("Retry-After", "1")
        }
        other => HttpResponse::error_json(other.http_status(), &e.to_string()),
    }
}

fn handle_ingest_spans(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let dedup = parse_query_param(&req.query, "dedup_span_id")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    handle_ingest_spans_impl(db, req, principal, dedup, false, None)
}

fn handle_ingest_spans_to_branch(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
    branch_name: &str,
) -> HttpResponse {
    handle_ingest_spans_impl(db, req, principal, true, false, Some(branch_name))
}

fn is_native_span_field_or_alias(name_low: &str) -> bool {
    matches!(
        name_low,
        "trace_id"
            | "span_id"
            | "id"
            | "parent_span_id"
            | "parent_id"
            | "session_id"
            | "trace_session_id"
            | "conversation_id"
            | "user_id"
            | "end_user_id"
            | "agent_name"
            | "agent_version"
            | "generation_id"
            | "rollout_group_id"
            | "embodiment_id"
            | "name"
            | "operation_name"
            | "kind"
            | "observation_type"
            | "provider"
            | "model"
            | "start_ns"
            | "end_ns"
            | "start_time"
            | "end_time"
            | "duration_ns"
            | "duration_ms"
            | "latency_ms"
            | "status"
            | "status_message"
            | "finish_reason"
            | "input_tokens"
            | "prompt_tokens"
            | "output_tokens"
            | "completion_tokens"
            | "cache_read_tokens"
            | "cache_write_tokens"
            | "reasoning_tokens"
            | "total_tokens"
            | "cost_usd"
            | "cost"
            | "step_index"
            | "tool_name"
            | "mcp_method"
            | "mcp_resource_uri"
            | "input"
            | "input_text"
            | "output"
            | "output_text"
            | "tool_args"
            | "tool_result"
            | "experiment_id"
            | "dataset_item_id"
            | "_version"
            | "is_deleted"
    )
}

/// Native-named extension columns whose core `Span` field cannot hand the raw value back on read:
/// `observation_type` / `kind` collapse into `SpanKind` (upper-cased, unknown values -> `CUSTOM`),
/// `status` collapses into `SpanStatus` (unknown values -> `UNSET`), and `total_tokens` is never
/// parsed (the core value is recomputed as `input_tokens + output_tokens`). For these the raw
/// coerced value is always stored as an attribute so `apply_span_extensions` returns it on read,
/// matching ClickHouse Native TCP ingest (which stores every extension value raw).
/// (`kind`, `status` and `total_tokens` are core built-in column names, so `ALTER TABLE spans
/// ADD COLUMN` refuses or skips them; they are listed so an extension persisted under those
/// names by any other route is handled the same way. `observation_type` is the one that a plain
/// `ADD COLUMN` creates today.)
///
/// Deliberately NOT listed (they keep the skip-to-avoid-duplication rule): timestamps and
/// durations (`start_time`, `end_time`, `latency_ms`, ...) whose read value is the core
/// nanosecond / millisecond representation, IDs (which carry their own lossless raw-ID
/// attributes), payload columns (`input`, `output`, `tool_args`, `tool_result`) and plain
/// string / numeric fields whose core value equals the sent value for well-formed input.
fn is_lossy_native_span_field(name_low: &str) -> bool {
    matches!(name_low, "observation_type" | "kind" | "status" | "total_tokens")
}

/// `true` when a native-named extension column may be skipped on ingest because the core `Span`
/// field already round-trips its value (no rename, no clear, not a lossy core mapping).
fn skip_native_span_extension(
    ext: &crate::engine::BuiltinColumnExtension,
    name_low: &str,
) -> bool {
    ext.cleared_before_ns.is_none()
        && ext.attr_key.eq_ignore_ascii_case(&ext.name)
        && is_native_span_field_or_alias(name_low)
        && !is_lossy_native_span_field(name_low)
}

fn apply_span_builtin_extensions(db: &TrajectDb, raw_json: &JsonValue, sp: &mut Span) {
    let exts = db.builtin_table_extensions("spans");
    if exts.is_empty() {
        return;
    }
    apply_span_builtin_extensions_with_exts(&exts, raw_json, sp);
}

fn apply_span_builtin_extensions_with_exts(
    exts: &[crate::engine::BuiltinColumnExtension],
    raw_json: &JsonValue,
    sp: &mut Span,
) {
    if exts.is_empty() {
        return;
    }
    let obj = raw_json.as_object();
    for ext in exts {
        let name_low = ext.name.to_ascii_lowercase();
        if skip_native_span_extension(ext, &name_low) {
            continue;
        }
        let raw_val = obj
            .and_then(|m| {
                m.get(&ext.name).or_else(|| {
                    m.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&ext.name))
                        .map(|(_, val)| val)
                })
            })
            .or_else(|| {
                sp.attributes.get(&ext.name).or_else(|| {
                    sp.attributes
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&ext.name))
                        .map(|(_, val)| val)
                })
            })
            .cloned();
        if let Some(val) = raw_val
            && !matches!(val, JsonValue::Null)
        {
            finish_apply_span_extension(exts, ext, &name_low, val, sp, false);
        }
    }
}

fn apply_span_builtin_extensions_with_exts_mut(
    exts: &[crate::engine::BuiltinColumnExtension],
    raw_json: &mut JsonValue,
    sp: &mut Span,
    attrs_extra_large_skipped: bool,
) {
    if exts.is_empty() {
        return;
    }
    let mut obj = match raw_json {
        JsonValue::Object(m) => Some(m),
        _ => None,
    };
    for ext in exts {
        let name_low = ext.name.to_ascii_lowercase();
        // Same rule as `apply_span_builtin_extensions_with_exts`. The lossy keys
        // (`observation_type`, `kind`, `status`, `total_tokens`) are never moved out of the row by
        // `Span::from_json_owned_fast`, so their raw value is still in `raw_json` here.
        if skip_native_span_extension(ext, &name_low) {
            continue;
        }
        let raw_val = obj
            .as_mut()
            .and_then(|m| {
                if let Some(v) = m.remove(&ext.name) {
                    Some(v)
                } else {
                    let found_k = m
                        .keys()
                        .find(|k| k.eq_ignore_ascii_case(&ext.name))
                        .cloned();
                    found_k.and_then(|k| m.remove(&k))
                }
            })
            .or_else(|| {
                sp.attributes
                    .get(&ext.name)
                    .or_else(|| {
                        sp.attributes
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(&ext.name))
                            .map(|(_, val)| val)
                    })
                    .cloned()
            });
        if let Some(val) = raw_val
            && !matches!(val, JsonValue::Null)
        {
            let skip_reparse = attrs_extra_large_skipped && name_low == "attributes_extra";
            finish_apply_span_extension(exts, ext, &name_low, val, sp, skip_reparse);
        }
    }
}

fn finish_apply_span_extension(
    exts: &[crate::engine::BuiltinColumnExtension],
    ext: &crate::engine::BuiltinColumnExtension,
    name_low: &str,
    val: JsonValue,
    sp: &mut Span,
    skip_json_str_prune: bool,
) {
    if !skip_json_str_prune
        && matches!(
            name_low,
            "attrs_string" | "attributes_extra" | "metadata" | "resource_attrs"
        )
    {
        let mut container_keys: Vec<String> = Vec::new();
        match &val {
            JsonValue::Object(m) => {
                for (k, v) in m {
                    let big = match v {
                        JsonValue::String(s) => s.len() >= 2048,
                        JsonValue::Object(_) | JsonValue::Array(_) => true,
                        _ => false,
                    };
                    if big {
                        container_keys.push(k.clone());
                    }
                }
            }
            JsonValue::String(s) if s.len() >= 2048 && s.trim_start().starts_with('{') => {
                let has_big_sibling = sp.attributes.iter().any(|(k, v)| {
                    !k.eq_ignore_ascii_case(&ext.attr_key)
                        && !k.eq_ignore_ascii_case(&ext.name)
                        && !matches!(
                            k.as_str(),
                            "project_id"
                                | "tenant_id"
                                | "org_id"
                                | "workspace_id"
                                | "environment"
                                | "service_name"
                                | "prompt_name"
                                | "prompt_version"
                                | "trace_name"
                        )
                        && match v {
                            JsonValue::String(sv) => sv.len() >= 2048,
                            JsonValue::Object(_) | JsonValue::Array(_) => true,
                            _ => false,
                        }
                });
                if has_big_sibling
                    && let Ok(JsonValue::Object(m)) = crate::codec::json::parse(s.trim())
                {
                    for (k, v) in m {
                        let big = match v {
                            JsonValue::String(sv) => sv.len() >= 2048,
                            JsonValue::Object(_) | JsonValue::Array(_) => true,
                            _ => false,
                        };
                        if big {
                            container_keys.push(k);
                        }
                    }
                }
            }
            _ => {}
        }
        for ck in container_keys {
            if !ck.eq_ignore_ascii_case(&ext.attr_key)
                && !matches!(
                    ck.as_str(),
                    "project_id"
                        | "tenant_id"
                        | "org_id"
                        | "workspace_id"
                        | "environment"
                        | "service_name"
                        | "prompt_name"
                        | "prompt_version"
                        | "trace_name"
                )
            {
                sp.attributes.remove(&ck);
            }
        }
    }
    let coerced = match (&ext.col_type, val) {
        (crate::storage::custom_tables::CustomColType::String, JsonValue::String(s)) => {
            JsonValue::String(s)
        }
        (
            crate::storage::custom_tables::CustomColType::Nullable(inner)
            | crate::storage::custom_tables::CustomColType::LowCardinality(inner),
            JsonValue::String(s),
        ) if matches!(
            inner.as_ref(),
            crate::storage::custom_tables::CustomColType::String
        ) =>
        {
            JsonValue::String(s)
        }
        (_, other) => ext.col_type.coerce_value(&other),
    };
    if !ext.name.eq_ignore_ascii_case(&ext.attr_key)
        && !exts.iter().any(|o| o.attr_key.eq_ignore_ascii_case(&ext.name))
    {
        let alias_keys: Vec<String> = sp
            .attributes
            .keys()
            .filter(|k| k.eq_ignore_ascii_case(&ext.name))
            .cloned()
            .collect();
        for ak in alias_keys {
            sp.attributes.remove(&ak);
        }
    }
    sp.attributes.insert(ext.attr_key.clone(), coerced);
}

fn apply_score_builtin_extensions(db: &TrajectDb, rows: &mut [JsonValue]) {
    let exts = db.builtin_table_extensions("scores");
    if exts.is_empty() {
        return;
    }
    for row in rows {
        let JsonValue::Object(obj) = row else {
            continue;
        };
        let mut extra = BTreeMap::new();
        for ext in &exts {
            let found_key = obj
                .keys()
                .find(|k| k.eq_ignore_ascii_case(&ext.name))
                .cloned();
            if let Some(k) = found_key
                && let Some(val) = obj.get(&k)
                && !matches!(val, JsonValue::Null)
            {
                extra.insert(ext.attr_key.clone(), ext.col_type.coerce_value(val));
            }
        }
        if extra.is_empty() {
            continue;
        }
        let existing = obj
            .get("rationale")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let trimmed = existing.trim();
        let updated = if trimmed.is_empty() {
            JsonValue::Object(extra).to_canonical_string()
        } else if trimmed.starts_with('{')
            && trimmed.ends_with('}')
            && let Ok(JsonValue::Object(mut parsed)) = json::parse(trimmed)
        {
            for (k, v) in extra {
                parsed.insert(k, v);
            }
            JsonValue::Object(parsed).to_canonical_string()
        } else if let Some((head, tail)) = existing.rsplit_once("\n__meta__:") {
            let t = tail.trim();
            if t.starts_with('{')
                && t.ends_with('}')
                && let Ok(JsonValue::Object(mut parsed)) = json::parse(t)
            {
                for (k, v) in extra {
                    parsed.insert(k, v);
                }
                format!(
                    "{head}\n__meta__:{}",
                    JsonValue::Object(parsed).to_canonical_string()
                )
            } else {
                format!(
                    "{existing}\n__meta__:{}",
                    JsonValue::Object(extra).to_canonical_string()
                )
            }
        } else {
            format!(
                "{existing}\n__meta__:{}",
                JsonValue::Object(extra).to_canonical_string()
            )
        };
        obj.insert("rationale".into(), JsonValue::String(updated));
    }
}

fn handle_ingest_spans_impl(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
    dedup_span_id: bool,
    preserve_internal_rls_scope: bool,
    branch_override: Option<&str>,
) -> HttpResponse {
    if let Err(e) = db.check_span_write_rbac(principal.resolved_role.as_deref()) {
        return match e {
            crate::error::DbError::PermissionDenied(msg) => HttpResponse::error_json(403, &msg),
            other => HttpResponse::error_json(other.http_status(), &other.to_string()),
        };
    }
    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8 body");
    };
    let mut val = match json::parse(body_str) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    const MAX_INGEST_BATCH_SPANS: usize = 10_000;
    // Look the span extensions up once per request rather than once per span.
    let span_exts = db.builtin_table_extensions("spans");
    let mut spans = Vec::new();
    if let JsonValue::Array(ref mut arr) = val {
        if arr.len() > MAX_INGEST_BATCH_SPANS {
            return HttpResponse::error_json(
                413,
                &format!("batch exceeds maximum {MAX_INGEST_BATCH_SPANS} spans per request"),
            );
        }
        spans.reserve(arr.len());
        for item in arr.iter_mut() {
            let parsed = if preserve_internal_rls_scope {
                Span::from_internal_json(item)
            } else {
                strip_spoofed_internal_raw_id_attrs(item);
                Span::from_json(item)
            };
            match parsed {
                Ok(mut s) => {
                    apply_span_builtin_extensions_with_exts(&span_exts, item, &mut s);
                    spans.push(s);
                }
                Err(e) => return HttpResponse::error_json(400, &e.to_string()),
            }
        }
    } else if let JsonValue::Object(ref mut obj) = val
        && let Some(JsonValue::Array(arr)) = obj.get_mut("spans")
    {
        if arr.len() > MAX_INGEST_BATCH_SPANS {
            return HttpResponse::error_json(
                413,
                &format!("batch exceeds maximum {MAX_INGEST_BATCH_SPANS} spans per request"),
            );
        }
        spans.reserve(arr.len());
        for item in arr.iter_mut() {
            let parsed = if preserve_internal_rls_scope {
                Span::from_internal_json(item)
            } else {
                strip_spoofed_internal_raw_id_attrs(item);
                Span::from_json(item)
            };
            match parsed {
                Ok(mut s) => {
                    apply_span_builtin_extensions_with_exts(&span_exts, item, &mut s);
                    spans.push(s);
                }
                Err(e) => return HttpResponse::error_json(400, &e.to_string()),
            }
        }
    } else {
        let parsed = if preserve_internal_rls_scope {
            Span::from_internal_json(&val)
        } else {
            strip_spoofed_internal_raw_id_attrs(&mut val);
            Span::from_json(&val)
        };
        match parsed {
            Ok(mut s) => {
                apply_span_builtin_extensions_with_exts(&span_exts, &val, &mut s);
                spans.push(s);
            }
            Err(e) => return HttpResponse::error_json(400, &e.to_string()),
        }
    }

    if !preserve_internal_rls_scope
        && let Err(msg) = check_span_write_rls_scope(db, principal, &mut spans)
    {
        return HttpResponse::error_json(403, &msg);
    }

    let mut display_id_map: std::collections::HashMap<(TraceId, SpanId), (String, String)> =
        std::collections::HashMap::with_capacity(spans.len());
    for sp in &spans {
        display_id_map
            .entry((sp.trace_id, sp.span_id))
            .or_insert_with(|| {
                (
                    sp.display_trace_id().into_owned(),
                    sp.display_span_id().into_owned(),
                )
            });
    }

    let effective_role = if principal.is_superuser {
        None
    } else {
        principal.resolved_role.as_deref()
    };
    let resolved_branch = if preserve_internal_rls_scope {
        None
    } else {
        branch_override
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| resolve_request_branch_opt(req, Some(&val)))
            .filter(|b| b != crate::storage::branching::MAIN_BRANCH)
    };
    let mut branch_tenant_out: Option<String> = None;
    let ingest_res = if let Some(ref br) = resolved_branch {
        let body_tenant = json_opt_tenant(&val).ok().flatten();
        let q_tenant = parse_query_param(&req.query, "tenant")
            .or_else(|| parse_query_param(&req.query, "tenant_id"));
        match resolve_v190_tenant_required(db, principal, body_tenant.as_deref().or(q_tenant.as_deref())) {
            Ok(t) => {
                branch_tenant_out = Some(t.clone());
                db.write_spans_to_branch_as_role(br, &t, spans, effective_role)
            }
            Err(e) => Err(e),
        }
    } else if dedup_span_id {
        if preserve_internal_rls_scope {
            // Authenticated admin `/api/v1/internal/shard/import` carries server-stamped
            // `__trajectdb_rls_scope` from the source shard (`TRA-13`); preserve it intact!
            if parse_query_param(&req.query, "new_span_batch").as_deref() == Some("1") {
                db.ingest_spans_dedup(spans)
            } else {
                db.import_stored_spans(spans)
            }
        } else {
            db.ingest_spans_dedup_as_role(spans, effective_role)
        }
    } else {
        db.ingest_spans(spans)
    };
    match ingest_res {
        Ok(ids) => {
            let mut m = BTreeMap::new();
            m.insert("ingested".into(), JsonValue::Int(ids.len() as i64));
            if let Some(ref br) = resolved_branch {
                m.insert("branch".into(), JsonValue::String(br.clone()));
            }
            if let Some(ref t) = branch_tenant_out {
                m.insert("tenant_id".into(), JsonValue::String(t.clone()));
            }
            m.insert(
                "ids".into(),
                JsonValue::Array(
                    ids.into_iter()
                        .map(|(t, s)| {
                            let (disp_t, disp_s) = display_id_map
                                .get(&(t, s))
                                .cloned()
                                .unwrap_or_else(|| (t.to_hex(), s.to_hex()));
                            let mut im = BTreeMap::new();
                            im.insert("trace_id".into(), JsonValue::String(disp_t));
                            im.insert("span_id".into(), JsonValue::String(disp_s));
                            JsonValue::Object(im)
                        })
                        .collect(),
                ),
            );
            HttpResponse::json(201, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_put_voice_session(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let preds = match resolve_ingest_rls_predicates(db, principal, "voice_sessions") {
        Ok(p) => p,
        Err((st, msg)) => return HttpResponse::error_json(st, &msg),
    };
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    if let Err((st, msg)) = validate_raw_json_rls_fields(&val, &preds, "voice_sessions") {
        return HttpResponse::error_json(st, &msg);
    }
    let mut sess = match VoiceSession::from_json(&val) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    if let Err((st, msg)) =
        validate_trace_write_ownership(db, sess.trace_id, &preds, "voice_sessions")
    {
        return HttpResponse::error_json(st, &msg);
    }
    if let Err((st, msg)) = validate_and_stamp_attrs_rls(
        &mut sess.attributes,
        Some(&mut sess.user_id),
        None,
        &preds,
        "voice_sessions",
    ) {
        return HttpResponse::error_json(st, &msg);
    }
    if let Err((st, msg)) =
        authorize_existing_voice_session(db, principal, &preds, &sess.session_id, "voice_sessions")
    {
        return HttpResponse::error_json(st, &msg);
    }
    match db.put_voice_session(sess) {
        Ok(saved) => {
            let acl_key = format!("voice_session:{}", saved.session_id);
            let _ = db.record_media_owner_for_principal(&acl_key, principal);
            HttpResponse::json(201, saved.to_json().to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_put_voice_turn(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let preds = match resolve_ingest_rls_predicates(db, principal, "voice_turns") {
        Ok(p) => p,
        Err((st, msg)) => return HttpResponse::error_json(st, &msg),
    };
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let validate_turn = |item: &JsonValue| -> std::result::Result<VoiceTurn, (u16, String)> {
        validate_raw_json_rls_fields(item, &preds, "voice_turns")?;
        let mut turn = VoiceTurn::from_json(item).map_err(|e| (400, e.to_string()))?;
        validate_trace_write_ownership(db, turn.trace_id, &preds, "voice_turns")?;
        validate_and_stamp_attrs_rls(
            &mut turn.attributes,
            Some(&mut turn.user_id),
            None,
            &preds,
            "voice_turns",
        )?;
        if !turn.session_id.is_empty() {
            authorize_existing_voice_session(db, principal, &preds, &turn.session_id, "voice_turns")?;
        }
        if let Some(ref audio_tid) = turn.audio_track_id {
            authorize_existing_media_track(
                db,
                principal,
                &preds,
                audio_tid,
                "voice_turns",
                false,
            )?;
        }
        let turn_acl_key = format!("voice_turn:{}", turn.turn_id);
        check_acl_owner_for_overwrite(db, principal, &turn_acl_key, "voice turn")?;
        Ok(turn)
    };
    if let Some(arr) = val.as_array() {
        // Atomic validation across all turns before persisting any turn!
        let mut validated = Vec::with_capacity(arr.len());
        for item in arr {
            match validate_turn(item) {
                Ok(t) => validated.push(t),
                Err((st, msg)) => return HttpResponse::error_json(st, &msg),
            }
        }
        let mut saved = Vec::with_capacity(validated.len());
        for turn in validated {
            match db.put_voice_turn(turn) {
                Ok(t) => {
                    let turn_acl_key = format!("voice_turn:{}", t.turn_id);
                    let _ = db.record_media_owner_for_principal(&turn_acl_key, principal);
                    saved.push(t.to_json());
                }
                Err(e) => return HttpResponse::error_json(500, &e.to_string()),
            }
        }
        return HttpResponse::json(201, JsonValue::Array(saved).to_canonical_string());
    }
    let turn = match validate_turn(&val) {
        Ok(t) => t,
        Err((st, msg)) => return HttpResponse::error_json(st, &msg),
    };
    match db.put_voice_turn(turn) {
        Ok(saved) => {
            let turn_acl_key = format!("voice_turn:{}", saved.turn_id);
            let _ = db.record_media_owner_for_principal(&turn_acl_key, principal);
            HttpResponse::json(201, saved.to_json().to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_create_media_track(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let preds = match resolve_ingest_rls_predicates(db, principal, "media_tracks") {
        Ok(p) => p,
        Err((st, msg)) => return HttpResponse::error_json(st, &msg),
    };
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    if let Err((st, msg)) = validate_raw_json_rls_fields(&val, &preds, "media_tracks") {
        return HttpResponse::error_json(st, &msg);
    }
    let has_forged_keyframe = val
        .get("last_keyframe_hash")
        .is_some_and(|v| !matches!(v, JsonValue::Null) && v.as_str() != Some(""))
        || val
            .get("last_keyframe_dhash")
            .is_some_and(|v| !matches!(v, JsonValue::Null) && v.as_str() != Some(""));
    let has_client_chunks = val
        .get("chunks")
        .is_some_and(|v| matches!(v, JsonValue::Array(a) if !a.is_empty()));
    if has_forged_keyframe || has_client_chunks {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("admin"),
            principal.tenant_label(),
            "media_track.create",
            val.get("track_id").and_then(|v| v.as_str()).unwrap_or(""),
            "deny",
        );
        return HttpResponse::error_json(
            403,
            "client-supplied chunks, last_keyframe_hash, and last_keyframe_dhash are forbidden on media track create",
        );
    }
    let mut track = match MediaTrack::from_json(&val) {
        Ok(t) => t,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    track.chunks.clear();
    track.last_keyframe_hash = None;
    track.last_keyframe_dhash = None;
    track.total_duration_ms = 0;
    track.raw_bytes_total = 0;
    track.stored_bytes_total = 0;
    track.dedup_chunks = 0;
    track.silence_chunks = 0;
    track.delta_chunks = 0;
    if let Err((st, msg)) =
        validate_trace_write_ownership(db, track.trace_id, &preds, "media_tracks")
    {
        return HttpResponse::error_json(st, &msg);
    }
    if let Err((st, msg)) = validate_and_stamp_attrs_rls(
        &mut track.attributes,
        Some(&mut track.user_id),
        None,
        &preds,
        "media_tracks",
    ) {
        return HttpResponse::error_json(st, &msg);
    }
    if !track.session_id.is_empty()
        && let Err((st, msg)) = authorize_existing_voice_session(
            db,
            principal,
            &preds,
            &track.session_id,
            "media_tracks",
        )
    {
        return HttpResponse::error_json(st, &msg);
    }
    let expected = match authorize_existing_media_track(
        db,
        principal,
        &preds,
        &track.track_id,
        "media_tracks",
        false,
    ) {
        Ok(previous) => previous,
        Err((st, msg)) => return HttpResponse::error_json(st, &msg),
    };
    // An update merges the supplied metadata into the stored header and keeps the
    // chunk list, keyframe state and counters that appends maintain.
    match db.save_media_track(track, Some((&val, expected.as_ref()))) {
        Ok(mut saved) => {
            let acl_key = format!("media_track:{}", saved.track_id);
            let _ = db.record_media_owner_for_principal(&acl_key, principal);
            // TRA-120: the stored counters include chunks that deduplicated against blobs of
            // other tracks or tenants. Like append replies, non-admin replies only report
            // metadata. Stored state is unchanged.
            if !principal.is_admin {
                saved.last_keyframe_hash = None;
                saved.last_keyframe_dhash = None;
                saved.total_duration_ms = 0;
                saved.raw_bytes_total = 0;
                saved.stored_bytes_total = 0;
                saved.dedup_chunks = 0;
                saved.silence_chunks = 0;
                saved.delta_chunks = 0;
            }
            HttpResponse::json(201, saved.to_json().to_canonical_string())
        }
        Err(e @ crate::error::DbError::Conflict(_)) => {
            HttpResponse::error_json(409, &e.to_string())
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_append_media_chunk(
    db: &TrajectDb,
    track_id: &str,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let preds = match resolve_ingest_rls_predicates(db, principal, "media_tracks") {
        Ok(p) => p,
        Err((st, msg)) => return HttpResponse::error_json(st, &msg),
    };
    if let Err((st, msg)) =
        authorize_existing_media_track(db, principal, &preds, track_id, "media_tracks", true)
    {
        return HttpResponse::error_json(st, &msg);
    }
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let start_ms = val.get("start_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    let end_ms = val.get("end_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    let transcript = val.get("transcript").and_then(|v| v.as_str());
    let data_b64 = val
        .get("data_b64")
        .or_else(|| val.get("bytes_b64"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if data_b64.len() > MAX_HTTP_BLOB_B64_CHARS {
        return HttpResponse::error_json(413, "media chunk exceeds 32 MiB decoded upload cap");
    }
    let raw_bytes = match base64::base64_decode(data_b64) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid data_b64: {e}")),
    };
    if raw_bytes.len() > MAX_HTTP_BLOB_DECODED_BYTES {
        return HttpResponse::error_json(413, "media chunk exceeds 32 MiB decoded upload cap");
    }
    let embedding = match crate::model::span::parse_optional_embedding(&val) {
        Ok(embedding) => embedding,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };

    match db.append_media_chunk_scoped(
        track_id,
        start_ms,
        end_ms,
        &raw_bytes,
        transcript,
        embedding.as_deref(),
    ) {
        Ok((mut chunk, scope)) => {
            // TRA-120: `deduplicated` / `stored_bytes` come from the global content-addressed
            // store, so a tenant appending a guessed frame to a clean track would learn whether
            // any other tenant already stored it. Non-admin replies report only facts derived
            // from this request and this track's own earlier appends (same rule as the
            // non-owner branch of `POST /api/v1/blobs`). Stored state is unchanged.
            if !principal.is_admin {
                chunk.deduplicated = scope.track_local_dedup;
                chunk.stored_bytes = scope.encoded_bytes;
            }
            HttpResponse::json(201, chunk.to_json().to_canonical_string())
        }
        Err(e) => db_err_json_resp(&e),
    }
}

fn handle_slice_media_track(db: &TrajectDb, track_id: &str, req: &HttpRequest) -> HttpResponse {
    let start_ms = parse_query_param(&req.query, "start_ms")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let end_ms = parse_query_param(&req.query, "end_ms")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(u64::MAX);
    let format = parse_query_param(&req.query, "format").unwrap_or_else(|| "json".into());

    if format.eq_ignore_ascii_case("wav") {
        return match db.slice_media_track_wav_capped(
            track_id,
            start_ms,
            end_ms,
            MAX_HTTP_BLOB_READ_BYTES,
        ) {
            Ok(wav_bytes) => HttpResponse::bytes(200, "audio/wav", wav_bytes),
            Err(e) => db_err_json_resp(&e),
        };
    }

    // Account for base64 4/3 expansion so the JSON payload stays within the 64 MiB read cap.
    let max_json_raw_bytes = (MAX_HTTP_BLOB_READ_BYTES / 4) * 3;
    match db.slice_media_track_raw_capped(track_id, start_ms, end_ms, max_json_raw_bytes) {
        Ok((track, chunks)) => {
            let mut m = BTreeMap::new();
            m.insert("track_id".into(), JsonValue::String(track.track_id));
            m.insert("modality".into(), JsonValue::String(track.modality));
            m.insert("codec".into(), JsonValue::String(track.codec));
            m.insert("start_ms".into(), JsonValue::Int(start_ms as i64));
            m.insert(
                "end_ms".into(),
                JsonValue::Int(end_ms.min(track.total_duration_ms) as i64),
            );
            m.insert(
                "chunks".into(),
                JsonValue::Array(
                    chunks
                        .into_iter()
                        .map(|(meta, bytes)| {
                            let mut cm = BTreeMap::new();
                            cm.insert("meta".into(), meta.to_json());
                            cm.insert("byte_len".into(), JsonValue::Int(bytes.len() as i64));
                            cm.insert(
                                "data_b64".into(),
                                JsonValue::String(base64::base64_encode(&bytes)),
                            );
                            JsonValue::Object(cm)
                        })
                        .collect(),
                ),
            );
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_json_resp(&e),
    }
}

fn handle_export_parquet(db: &TrajectDb, req: &HttpRequest, role: Option<&str>) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let sql = val
        .get("query")
        .or_else(|| val.get("sql"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if sql.is_empty() {
        return HttpResponse::error_json(400, "missing 'query' SQL field");
    }
    match crate::query::parser::parse_query(sql) {
        Ok(ref stmt) if crate::query::executor::is_read_only_sql_stmt(stmt) => {}
        Ok(_) => {
            let status = if request_is_read_only(req) { 403 } else { 400 };
            return HttpResponse::error_json(
                status,
                "read-only request: Parquet export strictly allows read-only SELECT statements",
            );
        }
        Err(e) => {
            let status = if request_is_read_only(req) { 403 } else { 400 };
            return HttpResponse::error_json(status, &format!("invalid Parquet export SQL: {e}"));
        }
    }
    let Some(permit) =
        global_query_governor().acquire_for_sql_timeout(sql, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let use_v1 = parse_query_param(&req.query, "format")
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("v1"));
    if use_v1 {
        let _permit = permit;
        return match db.export_query_to_parquet_bytes_as_role(sql, role) {
            Ok(bytes) => HttpResponse::bytes(200, "application/vnd.apache.parquet", bytes),
            Err(e) => {
                let msg = e.to_string();
                let status = if msg.contains("413") { 413 } else { 400 };
                HttpResponse::error_json(status, &msg)
            }
        };
    }
    match db.stream_query_to_parquet_zstd_as_role(sql, role) {
        Ok(stream) => HttpResponse::chunked(
            200,
            "application/vnd.apache.parquet",
            Box::new(PermitGuardedStream {
                inner: stream,
                _permit: permit,
            }),
        ),
        Err(e) => {
            let msg = e.to_string();
            let status = if msg.contains("413") { 413 } else { 400 };
            HttpResponse::error_json(status, &msg)
        }
    }
}

fn handle_flight_query(
    db: &TrajectDb,
    req: &HttpRequest,
    role: Option<&str>,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let sql = val
        .get("query")
        .or_else(|| val.get("sql"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if sql.is_empty() {
        return HttpResponse::error_json(400, "missing 'query' SQL field");
    }
    match crate::query::parser::parse_query(sql) {
        Ok(ref stmt) if crate::query::executor::is_read_only_sql_stmt(stmt) => {}
        Ok(_) => {
            let status = if request_is_read_only(req) { 403 } else { 400 };
            return HttpResponse::error_json(
                status,
                "read-only request: Arrow Flight query endpoint strictly allows read-only SELECT statements",
            );
        }
        Err(e) => {
            let status = if request_is_read_only(req) { 403 } else { 400 };
            return HttpResponse::error_json(status, &e.to_string());
        }
    }
    let Some(permit) =
        global_query_governor().acquire_for_sql_timeout(sql, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let exclude_migrated = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v))
        .map(std::sync::Arc::new);
    let stream_res = if exclude_migrated.is_some() {
        db.execute_sql_with_database_role_and_rebalance_filter(sql, None, principal, exclude_migrated)
            .and_then(|res| {
                crate::codec::arrow_parquet::stream_arrow_ipc_chunks(res.columns, res.rows, 4096)
            })
    } else {
        db.stream_query_to_arrow_ipc_as_role(sql, role)
    };
    match stream_res {
        Ok(stream) => HttpResponse::chunked(
            200,
            "application/vnd.apache.arrow.stream",
            Box::new(PermitGuardedStream {
                inner: stream,
                _permit: permit,
            }),
        ),
        Err(e) => {
            let msg = e.to_string();
            let status = if msg.contains("413") { 413 } else { 400 };
            HttpResponse::error_json(status, &msg)
        }
    }
}

fn handle_flight_rl(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let mode = val.get("mode").and_then(|v| v.as_str()).unwrap_or("GRPO");
    let min_policy_version = val.get("min_policy_version").and_then(|v| v.as_u64());
    let exclude_eval_dataset = val.get("exclude_eval_dataset").and_then(|v| v.as_str());
    let threshold = val
        .get("contamination_threshold")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.35);
    let canaries: Vec<String> = val
        .get("canaries")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|st| st.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let exclude = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v));
    match db.stream_rl_to_arrow_ipc_with_filter(
        mode,
        min_policy_version,
        exclude_eval_dataset,
        threshold,
        &canaries,
        exclude.as_ref(),
    ) {
        Ok(stream) => HttpResponse::chunked(200, "application/vnd.apache.arrow.stream", stream),
        Err(e) => {
            let msg = e.to_string();
            let status = if msg.contains("413") { 413 } else { 400 };
            HttpResponse::error_json(status, &msg)
        }
    }
}

fn handle_check_contamination(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let ds = val
        .get("dataset")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if ds.is_empty() {
        return HttpResponse::error_json(400, "missing 'dataset' name");
    }
    let threshold = val.get("threshold").and_then(|v| v.as_f64()).unwrap_or(0.4);
    let canaries: Vec<String> = val
        .get("canaries")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|st| st.to_string()))
                .collect()
        })
        .unwrap_or_default();
    match db.check_dataset_contamination(ds, threshold, &canaries) {
        Ok(matches) => {
            let mut out = BTreeMap::new();
            out.insert("dataset".into(), JsonValue::String(ds.into()));
            out.insert("threshold".into(), JsonValue::Float(threshold));
            out.insert(
                "contaminated_count".into(),
                JsonValue::Int(matches.len() as i64),
            );
            out.insert(
                "matches".into(),
                JsonValue::Array(matches.iter().map(|m| m.to_json()).collect()),
            );
            HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(404, &e.to_string()),
    }
}

fn handle_put_scores(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let rows: Vec<JsonValue> = if let Some(arr) = val.as_array() {
        arr.to_vec()
    } else if let Some(arr) = val.get("scores").and_then(|v| v.as_array()) {
        arr.to_vec()
    } else {
        vec![val]
    };
    match db.ingest_score_json_as_role(&rows, principal.resolved_role.as_deref()) {
        Ok(cnt) => HttpResponse::json(201, format!(r#"{{"upserted":{cnt}}}"#)),
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

/// Reserve only mutating SQL. Receipts are local to this process and must
/// never be used as the state machine for a replicated command.
struct SqlWriteReceipt<'a> {
    db: &'a TrajectDb,
    key: Option<String>,
}

impl<'a> SqlWriteReceipt<'a> {
    fn begin(
        db: &'a TrajectDb,
        req: &HttpRequest,
        principal: &AuthenticatedPrincipal,
        database: &str,
        sql: &str,
        dialect: crate::query::lexer::SqlDialect,
    ) -> std::result::Result<Self, HttpResponse> {
        let mut receipt = Self { db, key: None };
        let Some(key) = req
            .headers
            .get("idempotency-key")
            .map(|s| s.trim())
            .filter(|key| !key.is_empty() && key.len() <= 256)
        else {
            return Ok(receipt);
        };
        if req.method != "POST" || db.is_multi_raft_replica_guard() || request_is_read_only(req) {
            return Ok(receipt);
        }
        let stmt = crate::query::parser::parse_query_with_dialect(sql, dialect);
        if stmt
            .as_ref()
            .is_ok_and(crate::query::executor::is_read_only_sql_stmt)
        {
            return Ok(receipt);
        }
        let role = principal.resolved_role.as_deref().unwrap_or("_");
        let composite = format!("{role}|POST|{}|{database}|{key}", req.path);
        match db.begin_idempotency(&composite) {
            IdempCheck::Proceed => {
                receipt.key = Some(composite);
                Ok(receipt)
            }
            IdempCheck::InFlight => Err(HttpResponse::error_json(
                409,
                "a SQL write with this Idempotency-Key is in progress",
            )
            .with_header("Retry-After", "1")),
            IdempCheck::Replay(cached) => Err(HttpResponse::bytes(
                cached.status,
                cached.content_type,
                cached.body,
            )
            .with_header("X-Idempotency-Replayed", "true")),
        }
    }

    fn finish(mut self, mut response: HttpResponse) -> HttpResponse {
        if !(200..300).contains(&response.status) {
            return response;
        }
        // A replicated apply keeps its streamed reply and caches nothing, as before:
        // what a committed log entry returns must not depend on this binary version.
        if response.stream.is_some()
            && (crate::engine::in_replicated_apply()
                || crate::cluster::multi_raft::current_raft_apply_entry().is_some())
        {
            return response;
        }
        let Some(key) = self.key.take() else {
            return response;
        };
        // A keyed write must be replayable, so buffer a streamed reply (ClickHouse
        // `JSONEachRow` / `JSONStringsEachRow` output) before caching it. Requests
        // without a reservation (no key, read-only SQL) keep streaming.
        if let Some(stream) = response.stream.take() {
            let mut body = Vec::new();
            for chunk in stream {
                match chunk {
                    Ok(bytes) => body.extend_from_slice(&bytes),
                    Err(e) => {
                        self.db.finish_idempotency(&key, None);
                        return query_error_response(&e);
                    }
                }
            }
            response.body = body;
        }
        self.db.finish_idempotency(
            &key,
            Some(CachedIdempResponse {
                status: response.status,
                content_type: response.content_type,
                body: response.body.clone(),
            }),
        );
        response
    }
}

impl Drop for SqlWriteReceipt<'_> {
    fn drop(&mut self) {
        // Also release the reservation on early error returns.
        if let Some(key) = self.key.take() {
            self.db.finish_idempotency(&key, None);
        }
    }
}

fn handle_query(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let parsed_json_opt = json::parse(s).ok();
    let mut sql = match parsed_json_opt {
        Some(ref v) => v
            .get("query")
            .or_else(|| v.get("sql"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        None => s.trim().to_string(),
    };
    let branch_opt = resolve_request_branch_opt(req, parsed_json_opt.as_ref());
    if sql.is_empty() {
        return HttpResponse::error_json(400, "missing 'query' field");
    }
    let (active_db, has_explicit_db) = match resolve_clickhouse_http_database(req) {
        Ok(v) => v,
        Err(msg) => return HttpResponse::error_json(400, &msg),
    };
    let clickhouse_dialect = req
        .headers
        .get("x-trajectdb-sql-dialect")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("clickhouse"));
    let scoped_db = if has_explicit_db && !active_db.eq_ignore_ascii_case("default") {
        if !active_db.eq_ignore_ascii_case("system")
            && !is_database_ddl_statement(&sql)
            && !db
                .list_databases()
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&active_db))
        {
            return HttpResponse::error_json(
                404,
                &format!("Database '{active_db}' does not exist"),
            );
        }
        let qualified = qualify_create_table_with_database(&sql, &active_db);
        sql = replace_current_database_calls(&qualified, &active_db, clickhouse_dialect);
        Some(active_db.as_str())
    } else {
        None
    };
    let want_tdbr = crate::cluster::coordinator::accepts_tdbr(&req.headers);
    let exclude_migrated = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v))
        .map(std::sync::Arc::new);
    let read_only = request_is_read_only(req);
    let dialect = if clickhouse_dialect {
        crate::query::lexer::SqlDialect::ClickHouse
    } else {
        crate::query::lexer::SqlDialect::Standard
    };
    let receipt = match SqlWriteReceipt::begin(db, req, principal, &active_db, &sql, dialect) {
        Ok(receipt) => receipt,
        Err(response) => return response,
    };
    receipt.finish(execute_audited_http_query_with_filter(
        db,
        &sql,
        scoped_db,
        principal,
        want_tdbr,
        exclude_migrated,
        clickhouse_dialect,
        read_only,
        branch_opt.as_deref(),
    ))
}

fn handle_query_get(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let raw_sql = parse_query_param(&req.query, "query")
        .or_else(|| parse_query_param(&req.query, "sql"))
        .unwrap_or_default();
    let mut sql = raw_sql.trim().to_string();
    if sql.is_empty() {
        return HttpResponse::error_json(400, "missing 'query' query parameter");
    }
    if !request_is_read_only(req) && !is_clickhouse_get_readonly_sql(&sql) {
        return HttpResponse::error_json(
            405,
            "HTTP GET queries are read-only; use HTTP POST for state-changing SQL statements",
        );
    }
    let (active_db, has_explicit_db) = match resolve_clickhouse_http_database(req) {
        Ok(v) => v,
        Err(msg) => return HttpResponse::error_json(400, &msg),
    };
    let clickhouse_dialect = req
        .headers
        .get("x-trajectdb-sql-dialect")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("clickhouse"));
    let scoped_db = if has_explicit_db && !active_db.eq_ignore_ascii_case("default") {
        if !active_db.eq_ignore_ascii_case("system")
            && !is_database_ddl_statement(&sql)
            && !db
                .list_databases()
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&active_db))
        {
            return HttpResponse::error_json(
                404,
                &format!("Database '{active_db}' does not exist"),
            );
        }
        let qualified = qualify_create_table_with_database(&sql, &active_db);
        sql = replace_current_database_calls(&qualified, &active_db, clickhouse_dialect);
        Some(active_db.as_str())
    } else {
        None
    };
    let want_tdbr = crate::cluster::coordinator::accepts_tdbr(&req.headers);
    let exclude_migrated = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v))
        .map(std::sync::Arc::new);
    // HTTP `GET /api/v1/query` is always strictly read-only (`TRA-52`): browsers omit `Origin`
    // on no-cors GETs, so mutating SQL must use `POST`.
    let read_only = true;
    let branch_opt = resolve_request_branch_opt(req, None);
    execute_audited_http_query_with_filter(
        db,
        &sql,
        scoped_db,
        principal,
        want_tdbr,
        exclude_migrated,
        clickhouse_dialect,
        read_only,
        branch_opt.as_deref(),
    )
}

/// Reconstruct a credential-safe SQL string for SIEM HTTP audit logs from the parsed AST
/// (unwrapping `EXPLAIN` / `EXPLAIN ANALYZE` recursively and scrubbing `CREATE ROLE`,
/// `CREATE/ROTATE ENCRYPTION KEY`, `PREPARE`, and `EXECUTE` parameters), with a hardened
/// lexical redactor fallback for other or unparseable SQL (including `$tag$...$tag$` dollar-quotes).
pub(crate) fn format_safe_stmt_for_audit(
    stmt: &crate::query::ast::Statement,
    raw_sql: &str,
) -> String {
    match stmt {
        crate::query::ast::Statement::Explain(inner) => {
            format!("EXPLAIN {}", format_safe_stmt_for_audit(inner, raw_sql))
        }
        crate::query::ast::Statement::ExplainAnalyze(inner) => {
            format!(
                "EXPLAIN ANALYZE {}",
                format_safe_stmt_for_audit(inner, raw_sql)
            )
        }
        crate::query::ast::Statement::ExplainEstimate(inner) => {
            format!(
                "EXPLAIN ESTIMATE {}",
                format_safe_stmt_for_audit(inner, raw_sql)
            )
        }
        crate::query::ast::Statement::CreateContinuousAlert {
            name,
            metric,
            condition_type,
            threshold,
            severity,
            cooldown_ms,
            webhook_url,
            tenant,
            if_not_exists,
        } => {
            let mut out = format!(
                "CREATE CONTINUOUS ALERT {}{name} ON '{metric}' CONDITION '{condition_type}' THRESHOLD {threshold}",
                if *if_not_exists { "IF NOT EXISTS " } else { "" }
            );
            if let Some(s) = severity {
                out.push_str(&format!(" SEVERITY '{s}'"));
            }
            if let Some(cd) = cooldown_ms {
                out.push_str(&format!(" COOLDOWN_MS {cd}"));
            }
            if webhook_url.is_some() {
                out.push_str(" WEBHOOK '***REDACTED***'");
            }
            if let Some(t) = tenant {
                out.push_str(&format!(" TENANT '{t}'"));
            }
            out
        }
        crate::query::ast::Statement::CreateRole {
            role_name,
            is_superuser,
            can_write,
            api_key,
        } => format!(
            "CREATE ROLE {role_name}{}{}{}",
            if *is_superuser { " SUPERUSER" } else { "" },
            if *can_write { " WRITE" } else { "" },
            if api_key.is_some() {
                " API_KEY '***REDACTED***'"
            } else {
                ""
            }
        ),
        crate::query::ast::Statement::CreateEncryptionKey {
            name,
            cipher,
            secret,
        } => {
            let mut out = format!("CREATE ENCRYPTION KEY '{name}'");
            if let Some(c) = cipher {
                out.push_str(&format!(" USING CIPHER '{c}'"));
            }
            if secret.is_some() {
                out.push_str(" FROM SECRET '***REDACTED***'");
            }
            out
        }
        crate::query::ast::Statement::RotateEncryptionKey { name, secret } => {
            if secret.is_some() {
                format!("ROTATE ENCRYPTION KEY '{name}' FROM SECRET '***REDACTED***'")
            } else {
                format!("ROTATE ENCRYPTION KEY '{name}'")
            }
        }
        crate::query::ast::Statement::PrepareStmt { name, .. } => {
            format!("PREPARE {name} AS [REDACTED]")
        }
        crate::query::ast::Statement::ExecutePrepared { name, .. } => {
            format!("EXECUTE {name} ([PARAMS REDACTED])")
        }
        _ => harden_redact_sql_for_audit(raw_sql),
    }
}

/// Hardened lexical SQL redactor complementing [`redact_sql_for_audit`]:
/// also handles tagged dollar-quoted literals (`$tag$...$tag$`), additional secret keywords
/// (`PASSPHRASE`, `PRIVATE_KEY`, `CREDENTIAL`, `BEARER`), and unparseable `EXECUTE ... (...)`
/// parameter lists so credentials NEVER leak into `siem_audit.jsonl`.
fn harden_redact_sql_for_audit(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0usize;
    let mut redact_next = false;
    let mut in_execute_params = false;

    while i < bytes.len() {
        let b = bytes[i];
        // Skip SQL line comments `-- ...\n` without disarming `redact_next`.
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Skip SQL block comments `/* ... */` without disarming `redact_next`.
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&sql[start..i]);
            continue;
        }
        // Handle PostgreSQL tagged or untagged dollar-quoted strings `$$...$$` / `$tag$...$tag$`.
        if b == b'$' {
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'$' {
                let tag = &bytes[i..=j];
                let start = i;
                let mut pos = j + 1;
                while pos + tag.len() <= bytes.len() && &bytes[pos..pos + tag.len()] != tag {
                    pos += 1;
                }
                i = if pos + tag.len() <= bytes.len() {
                    pos + tag.len()
                } else {
                    bytes.len()
                };
                if redact_next {
                    out.push_str("'***REDACTED***'");
                    redact_next = false;
                } else {
                    out.push_str(&sql[start..i]);
                }
                continue;
            }
        }
        // Handle PostgreSQL escape strings `E'...'` / `e'...'`.
        if (b == b'E' || b == b'e') && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            let start = i;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if redact_next {
                out.push_str("'***REDACTED***'");
                redact_next = false;
            } else {
                out.push_str(&sql[start..i]);
            }
            continue;
        }
        // Handle single-quoted `'...'` or double-quoted `"..."` literals.
        if b == b'\'' || b == b'"' {
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == quote {
                    if i + 1 < bytes.len() && bytes[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if redact_next {
                out.push_str("'***REDACTED***'");
                redact_next = false;
            } else {
                out.push_str(&sql[start..i]);
            }
            continue;
        }
        // If we saw `EXECUTE <name>` and encounter `(`, redact the entire parameter tuple.
        if in_execute_params && b == b'(' {
            let mut depth = 1usize;
            i += 1;
            while i < bytes.len() && depth > 0 {
                match bytes[i] {
                    b'\'' | b'"' => {
                        let q = bytes[i];
                        i += 1;
                        while i < bytes.len() {
                            if bytes[i] == q {
                                i += 1;
                                if i < bytes.len() && bytes[i] == q {
                                    i += 1;
                                    continue;
                                }
                                break;
                            }
                            i += 1;
                        }
                    }
                    b'(' => {
                        depth += 1;
                        i += 1;
                    }
                    b')' => {
                        depth -= 1;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            out.push_str("([PARAMS REDACTED])");
            in_execute_params = false;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &sql[start..i];
            if redact_next {
                out.push_str("***REDACTED***");
                redact_next = false;
            } else {
                out.push_str(tok);
                if tok.eq_ignore_ascii_case("api_key")
                    || tok.eq_ignore_ascii_case("password")
                    || tok.eq_ignore_ascii_case("secret")
                    || tok.eq_ignore_ascii_case("token")
                    || tok.eq_ignore_ascii_case("passphrase")
                    || tok.eq_ignore_ascii_case("private_key")
                    || tok.eq_ignore_ascii_case("credential")
                    || tok.eq_ignore_ascii_case("webhook")
                {
                    redact_next = true;
                } else if tok.eq_ignore_ascii_case("execute") {
                    in_execute_params = true;
                } else if tok.eq_ignore_ascii_case("prepare") {
                    // Unparseable PREPARE: redact everything after `AS`
                    out.push_str(" [REDACTED]");
                    break;
                }
            }
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        if !ch.is_ascii_whitespace() && ch != '=' {
            redact_next = false;
        }
        i += ch.len_utf8();
    }
    redact_sql_for_audit(&out)
}

#[allow(clippy::too_many_arguments)]
fn execute_audited_http_query_with_filter(
    db: &TrajectDb,
    sql: &str,
    active_db: Option<&str>,
    principal: &AuthenticatedPrincipal,
    want_tdbr: bool,
    exclude_migrated: Option<std::sync::Arc<crate::query::executor::RebalanceExcludeFilter>>,
    clickhouse_dialect: bool,
    read_only_request: bool,
    branch: Option<&str>,
) -> HttpResponse {
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout(sql, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let dialect = if clickhouse_dialect {
        crate::query::lexer::SqlDialect::ClickHouse
    } else {
        crate::query::lexer::SqlDialect::Standard
    };
    let eff_branch = branch
        .map(str::trim)
        .filter(|b| !b.is_empty() && *b != crate::storage::branching::MAIN_BRANCH);
    let query_res = if read_only_request || eff_branch.is_some() {
        db.execute_sql_with_database_role_dialect_filter_ro_and_branch(
            sql,
            active_db,
            principal,
            dialect,
            exclude_migrated,
            read_only_request,
            eff_branch,
        )
    } else if clickhouse_dialect {
        db.execute_sql_with_database_role_clickhouse_and_rebalance_filter(
            sql,
            active_db,
            principal,
            exclude_migrated,
        )
    } else if exclude_migrated.is_some() {
        db.execute_sql_with_database_role_and_rebalance_filter(
            sql,
            active_db,
            principal,
            exclude_migrated,
        )
    } else if let Some(db_name) = active_db {
        db.execute_sql_with_database_and_role(sql, Some(db_name), principal)
    } else {
        db.query_stateless_as_role_with_cache(sql, principal.resolved_role.as_deref(), !want_tdbr)
    };
    match query_res {
        Ok(res) => {
            if want_tdbr
                && res.text_output.is_none()
                && let Ok(frame) = crate::cluster::coordinator::encode_tdbr(
                    &res.columns,
                    &res.rows,
                    res.elapsed_ms,
                    res.segments_scanned as u64,
                    res.segments_pruned as u64,
                )
            {
                return HttpResponse::bytes(
                    200,
                    crate::cluster::coordinator::TDBR_MEDIA_TYPE,
                    frame,
                );
            }
            HttpResponse::json(200, res.to_json().to_canonical_string())
        }
        Err(e) => query_error_response(&e),
    }
}

/// Map SQL execution errors to accurate HTTP status codes AND attach a machine-readable
/// `X-TrajectDB-Error-Class` header so callers and Multi-Raft `ApplyLocalHttpWrite` can
/// distinguish node-local I/O/storage/resource failures (`5xx`/`429`) and missing-object
/// divergence (`not_found`) from deterministic client SQL/schema errors (`400`).
pub(crate) fn query_error_response(e: &crate::error::DbError) -> HttpResponse {
    let (status, err_class) = db_error_http_class(e);
    HttpResponse::error_json(status, &e.to_string())
        .with_header("X-TrajectDB-Error-Class", err_class)
}

/// HTTP status and `X-TrajectDB-Error-Class` value for a `DbError`, decided by the error
/// variant (shared by the SQL route and the ClickHouse HTTP write legs, `TRA-62`/`TRA-63`).
pub(crate) fn db_error_http_class(e: &crate::error::DbError) -> (u16, &'static str) {
    use crate::error::DbError;
    match e {
        DbError::Io(_) => (500, "io"),
        DbError::Storage(_) => (500, "storage"),
        DbError::Corruption(_) => (500, "corruption"),
        DbError::LockPoisoned(_) => (500, "lock_poisoned"),
        DbError::Http(_) => (502, "upstream_http"),
        DbError::Timeout(_) => (504, "timeout"),
        DbError::PayloadTooLarge(_) => (413, "payload_too_large"),
        DbError::ResourceExhausted(_) => (429, "resource_exhausted"),
        DbError::PermissionDenied(_) => (403, "permission_denied"),
        DbError::InvalidArgument(msg) | DbError::QueryExec(msg)
            if msg.to_ascii_lowercase().contains("permission denied") =>
        {
            (403, "permission_denied")
        }
        DbError::NotFound(_) => (400, "not_found"),
        DbError::Conflict(_) => (409, "conflict"),
        DbError::QueryParse(_)
        | DbError::InvalidArgument(_)
        | DbError::QueryExec(_)
        | DbError::Json(_)
        | DbError::Protobuf(_)
        | DbError::Codec(_) => (400, "deterministic_client"),
    }
}

fn handle_audit_logs(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 10_000);
    let action = parse_query_param(&req.query, "action");
    let format = parse_query_param(&req.query, "format").unwrap_or_else(|| "json".into());
    match db.audit_logger().query_logs(limit, action.as_deref()) {
        Ok(entries) => {
            if format.eq_ignore_ascii_case("cef") {
                let mut body = String::new();
                for ev in &entries {
                    body.push_str(&ev.to_cef());
                    body.push('\n');
                }
                HttpResponse::bytes(200, "text/plain; charset=utf-8", body.into_bytes())
            } else {
                let mut m = BTreeMap::new();
                m.insert("count".into(), JsonValue::Int(entries.len() as i64));
                m.insert(
                    "entries".into(),
                    JsonValue::Array(entries.iter().map(|e| e.to_json()).collect()),
                );
                HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
            }
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_audit_verify(db: &TrajectDb) -> HttpResponse {
    match db.audit_logger().verify_chain() {
        Ok(rep) => {
            let mut body = rep.to_json();
            if let JsonValue::Object(ref mut values) = body {
                if let Some(message) = db.audit_logger().checkpoint_problem() {
                    values.insert("checkpoint_problem".into(), JsonValue::String(message));
                }
                values.insert(
                    "append_failures_total".into(),
                    JsonValue::Int(
                        db.audit_logger().append_failures().min(i64::MAX as u64) as i64
                    ),
                );
            }
            HttpResponse::json(200, body.to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_configure_oidc(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid OIDC settings JSON");
    };
    let reset = val.get("reset_to_startup").is_some();
    let cfg = if reset {
        if !val.as_object().is_some_and(|fields| fields.len() == 1)
            || val.get("reset_to_startup").and_then(JsonValue::as_bool) != Some(true)
        {
            return HttpResponse::error_json(
                400,
                "reset_to_startup must be true and supplied alone",
            );
        }
        None
    } else {
        match OidcConfig::from_json(&val) {
            Ok(cfg) => Some(cfg),
            Err(_) => return HttpResponse::error_json(400, "invalid OIDC settings"),
        }
    };
    if let Err(e) = db.update_oidc_settings(cfg, &principal.actor) {
        return HttpResponse::error_json(e.http_status(), &e.to_string());
    }
    oidc_summary(db, Some(if reset { "reset" } else { "configured" }))
}

fn handle_get_oidc_config(db: &TrajectDb, principal: &AuthenticatedPrincipal) -> HttpResponse {
    if !principal.is_superuser {
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    oidc_summary(db, None)
}

fn oidc_summary(db: &TrajectDb, status: Option<&str>) -> HttpResponse {
    let mut summary = match db.oidc_settings_summary() {
        Ok(summary) => summary,
        Err(e) => return HttpResponse::error_json(e.http_status(), "OIDC settings unavailable"),
    };
    if let Some(status) = status {
        summary.insert("status".into(), JsonValue::String(status.into()));
    }
    HttpResponse::json(200, JsonValue::Object(summary).to_canonical_string())
}

fn handle_kms_rotate(db: &TrajectDb, principal: &AuthenticatedPrincipal) -> HttpResponse {
    if !principal.is_superuser {
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    match db.rotate_kms_key(&principal.actor) {
        Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn infer_clickhouse_col_type(rows: &[Vec<JsonValue>], col_idx: usize) -> &'static str {
    for r in rows {
        if let Some(v) = r.get(col_idx) {
            match v {
                JsonValue::Null => continue,
                JsonValue::Int(_) => return "Int64",
                JsonValue::Float(_) => return "Float64",
                JsonValue::Bool(_) => return "Bool",
                JsonValue::Array(_) => return "Array(String)",
                JsonValue::Object(_) => return "String",
                JsonValue::String(_) => return "String",
            }
        }
    }
    "String"
}

fn detect_builtin_table_from_sql_hint(sql_hint: Option<&str>) -> Option<&'static str> {
    let sql = sql_hint?;
    let tokens: Vec<String> = sql
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    for pair in tokens.windows(2) {
        if pair[0] == "from" {
            let tbl = pair[1].rsplit('.').next().unwrap_or(&pair[1]);
            match tbl {
                "spans"
                | "observations"
                | "tracer_observation_span"
                | "tracer_observation_span_v2" => return Some("spans"),
                "scores"
                | "annotations"
                | "eval_results"
                | "tracer_eval_logger"
                | "tracer_eval_logger_v2"
                | "model_hub_score" => return Some("scores"),
                _ => {}
            }
        }
    }
    None
}

fn resolve_clickhouse_col_types(
    db: &TrajectDb,
    res: &crate::query::executor::QueryResult,
    sql_hint: Option<&str>,
) -> Vec<String> {
    let mut ch_types = res.clickhouse_column_types_with_db(db, sql_hint);
    if let Some(builtin_tbl) = detect_builtin_table_from_sql_hint(sql_hint) {
        let exts = db.builtin_table_extensions(builtin_tbl);
        if !exts.is_empty() {
            for (idx, col_name) in res.columns.iter().enumerate() {
                let bare = col_name.rsplit('.').next().unwrap_or(col_name);
                if let Some(ext) = exts.iter().find(|e| e.name.eq_ignore_ascii_case(bare))
                    && let Some(slot) = ch_types.get_mut(idx)
                {
                    *slot = ext.col_type.to_ch_type_str();
                }
            }
        }
    }
    res.columns
        .iter()
        .enumerate()
        .map(|(idx, _)| {
            ch_types
                .get(idx)
                .cloned()
                .unwrap_or_else(|| infer_clickhouse_col_type(&res.rows, idx).to_string())
        })
        .collect()
}

fn build_clickhouse_meta(
    db: &TrajectDb,
    res: &crate::query::executor::QueryResult,
    sql_hint: Option<&str>,
) -> JsonValue {
    let ch_types = resolve_clickhouse_col_types(db, res, sql_hint);
    JsonValue::Array(
        res.columns
            .iter()
            .zip(ch_types)
            .map(|(c, ty)| {
                let mut cm = BTreeMap::new();
                cm.insert("name".into(), JsonValue::String(c.clone()));
                cm.insert("type".into(), JsonValue::String(ty));
                JsonValue::Object(cm)
            })
            .collect(),
    )
}

fn escape_clickhouse_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out
}

fn sql_quote_string_literal(s: &str) -> String {
    // Escape backslashes FIRST so substituted ClickHouse HTTP parameters are 100% SQL-injection-proof
    // under `SqlDialect::ClickHouse` (where `\'`, `\\`, `\0` are decoded), while keeping `''` for
    // single quotes (`TRA-21`).
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("''"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

fn is_valid_ch_decimal_literal(s: &str) -> bool {
    let s = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    if s.is_empty() {
        return false;
    }
    let mut dots = 0usize;
    let mut digits = 0usize;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            digits += 1;
        } else if b == b'.' {
            dots += 1;
            if dots > 1 {
                return false;
            }
        } else {
            return false;
        }
    }
    digits > 0
}

/// Parse elements inside a ClickHouse array literal (`'a, b', 'it\'s', 'c''d'`, nested `[...]`,
/// or bare numeric/string tokens), preserving escaped quotes and commas inside elements.
/// Returns `Vec<(value, already_unquoted)>`.
fn split_ch_http_array_elements(inner: &str) -> std::result::Result<Vec<(String, bool)>, String> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut i = 0usize;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i];
            i += 1;
            let mut val = String::new();
            let mut closed = false;
            while i < len {
                let b = bytes[i];
                if b == b'\\' {
                    i += 1;
                    if i < len {
                        let ch = trimmed[i..].chars().next().unwrap();
                        match ch {
                            '\'' => val.push('\''),
                            '"' => val.push('"'),
                            '\\' => val.push('\\'),
                            'n' => val.push('\n'),
                            'r' => val.push('\r'),
                            't' => val.push('\t'),
                            other => {
                                val.push('\\');
                                val.push(other);
                            }
                        }
                        i += ch.len_utf8();
                    } else {
                        return Err(
                            "unterminated escape sequence in ClickHouse array parameter".into(),
                        );
                    }
                } else if b == q {
                    if bytes.get(i + 1) == Some(&q) {
                        val.push(q as char);
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let ch = trimmed[i..].chars().next().unwrap();
                    val.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err("unterminated quoted element in ClickHouse array parameter".into());
            }
            out.push((val, true));
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len {
                if bytes[i] == b',' {
                    i += 1;
                } else {
                    return Err(
                        "expected ',' between elements in ClickHouse array parameter".into(),
                    );
                }
            }
        } else {
            let start = i;
            let mut bracket_depth = 0usize;
            let mut paren_depth = 0usize;
            let mut in_sq = false;
            let mut in_dq = false;
            while i < len {
                let b = bytes[i];
                if in_sq {
                    if b == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if b == b'\'' {
                        if bytes.get(i + 1) == Some(&b'\'') {
                            i += 2;
                            continue;
                        }
                        in_sq = false;
                    }
                    i += 1;
                } else if in_dq {
                    if b == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if b == b'"' {
                        in_dq = false;
                    }
                    i += 1;
                } else {
                    match b {
                        b'\'' => {
                            in_sq = true;
                            i += 1;
                        }
                        b'"' => {
                            in_dq = true;
                            i += 1;
                        }
                        b'[' => {
                            bracket_depth += 1;
                            i += 1;
                        }
                        b']' => {
                            bracket_depth = bracket_depth.saturating_sub(1);
                            i += 1;
                        }
                        b'(' => {
                            paren_depth += 1;
                            i += 1;
                        }
                        b')' => {
                            paren_depth = paren_depth.saturating_sub(1);
                            i += 1;
                        }
                        b',' if bracket_depth == 0 && paren_depth == 0 => break,
                        _ => {
                            let ch = trimmed[i..].chars().next().unwrap();
                            i += ch.len_utf8();
                        }
                    }
                }
            }
            let part = trimmed[start..i].trim();
            if !part.is_empty() {
                out.push((part.to_string(), false));
            }
            if i < len && bytes[i] == b',' {
                i += 1;
            }
        }
    }
    Ok(out)
}

fn format_clickhouse_param_value(
    raw: &str,
    ch_type: &str,
    inside_parens: bool,
) -> std::result::Result<String, String> {
    format_clickhouse_param_value_depth(raw, ch_type, inside_parens, false, 0)
}

fn format_clickhouse_param_value_depth(
    raw: &str,
    ch_type: &str,
    inside_parens: bool,
    already_unquoted: bool,
    depth: usize,
) -> std::result::Result<String, String> {
    if depth >= crate::server::clickhouse_tcp::MAX_TYPE_NESTING_DEPTH {
        return Err(format!(
            "ClickHouse parameter type nesting exceeds limit {}",
            crate::server::clickhouse_tcp::MAX_TYPE_NESTING_DEPTH
        ));
    }
    let t = ch_type.trim();
    let t_low = t.to_ascii_lowercase();
    if let Some(inner) = t
        .strip_prefix("Nullable(")
        .or_else(|| t.strip_prefix("nullable("))
        .and_then(|s| s.strip_suffix(')'))
    {
        if !already_unquoted && (raw == "\\N" || raw.eq_ignore_ascii_case("null")) {
            return Ok("NULL".into());
        }
        return format_clickhouse_param_value_depth(
            raw,
            inner,
            inside_parens,
            already_unquoted,
            depth + 1,
        );
    }
    if let Some(inner) = t
        .strip_prefix("LowCardinality(")
        .or_else(|| t.strip_prefix("lowcardinality("))
        .and_then(|s| s.strip_suffix(')'))
    {
        return format_clickhouse_param_value_depth(
            raw,
            inner,
            inside_parens,
            already_unquoted,
            depth + 1,
        );
    }
    if let Some(inner) = t
        .strip_prefix("Array(")
        .or_else(|| t.strip_prefix("array("))
        .and_then(|s| s.strip_suffix(')'))
    {
        let trimmed = raw.trim();
        let elems: Vec<String> = if trimmed.starts_with('[') {
            if !trimmed.ends_with(']') {
                return Err(format!("malformed Array parameter '{raw}' for {ch_type}"));
            }
            if let Ok(parsed) = json::parse(trimmed)
                && let Some(arr) = parsed.as_array()
            {
                let mut out = Vec::with_capacity(arr.len());
                for it in arr {
                    let (s, unq) = match it {
                        JsonValue::String(s) => (s.clone(), true),
                        JsonValue::Int(i) => (i.to_string(), false),
                        JsonValue::Float(f) => (format!("{f}"), false),
                        JsonValue::Bool(b) => (b.to_string(), false),
                        JsonValue::Null => ("\\N".into(), false),
                        o => (o.to_canonical_string(), false),
                    };
                    out.push(format_clickhouse_param_value_depth(
                        &s,
                        inner,
                        false,
                        unq,
                        depth + 1,
                    )?);
                }
                out
            } else {
                let inner_slice = &trimmed[1..trimmed.len() - 1];
                let parsed_elems = split_ch_http_array_elements(inner_slice)?;
                let mut out = Vec::with_capacity(parsed_elems.len());
                for (elem, was_quoted) in parsed_elems {
                    out.push(format_clickhouse_param_value_depth(
                        &elem,
                        inner,
                        false,
                        was_quoted,
                        depth + 1,
                    )?);
                }
                out
            }
        } else if trimmed.is_empty() {
            Vec::new()
        } else {
            let parsed_elems = split_ch_http_array_elements(trimmed)?;
            let mut out = Vec::with_capacity(parsed_elems.len());
            for (elem, was_quoted) in parsed_elems {
                out.push(format_clickhouse_param_value_depth(
                    &elem,
                    inner,
                    false,
                    was_quoted,
                    depth + 1,
                )?);
            }
            out
        };
        let body = elems.join(", ");
        return Ok(if inside_parens {
            body
        } else {
            format!("({body})")
        });
    }
    if t_low == "decimal"
        || t_low.starts_with("decimal(")
        || t_low.starts_with("decimal32(")
        || t_low.starts_with("decimal64(")
        || t_low.starts_with("decimal128(")
        || t_low.starts_with("decimal256(")
    {
        let num = raw.trim();
        if !is_valid_ch_decimal_literal(num) {
            return Err(format!("invalid decimal parameter value '{raw}' for {ch_type}"));
        }
        return Ok(num.to_string());
    }
    match t_low.as_str() {
        "int8" | "int16" | "int32" | "int64" | "int128" | "int256" | "int" | "integer"
        | "bigint" => {
            let v = raw
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid integer parameter value '{raw}' for type {ch_type}"))?;
            Ok(v.to_string())
        }
        "uint8" | "uint16" | "uint32" | "uint64" | "uint128" | "uint256" => {
            let v = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid unsigned integer value '{raw}' for type {ch_type}"))?;
            Ok(v.to_string())
        }
        "float32" | "float64" | "float" | "double" => {
            let v = raw
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .ok_or_else(|| format!("invalid float parameter value '{raw}' for type {ch_type}"))?;
            Ok(format!("{v}"))
        }
        "bool" | "boolean" => {
            let low = raw.trim().to_ascii_lowercase();
            match low.as_str() {
                "true" | "1" => Ok("TRUE".into()),
                "false" | "0" => Ok("FALSE".into()),
                _ => Err(format!("invalid boolean parameter value '{raw}'")),
            }
        }
        "identifier" => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            {
                return Err(format!("invalid Identifier parameter value '{raw}'"));
            }
            Ok(trimmed.to_string())
        }
        _ => Ok(sql_quote_string_literal(raw)),
    }
}

fn extract_clickhouse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let kd = url_decode(k);
            if let Some(name) = kd.strip_prefix("param_")
                && !name.is_empty()
            {
                params.insert(name.to_string(), url_decode(v));
            }
        }
    }
    params
}

const MAX_EXPANDED_SQL_BYTES: usize = 16 * 1024 * 1024;

fn push_ch_http_sql_bounded(out: &mut String, piece: &str) -> std::result::Result<(), String> {
    if out
        .len()
        .checked_add(piece.len())
        .is_none_or(|n| n > MAX_EXPANDED_SQL_BYTES)
    {
        return Err(format!(
            "expanded SQL query exceeds {MAX_EXPANDED_SQL_BYTES} byte limit"
        ));
    }
    out.push_str(piece);
    Ok(())
}

/// Safely substitute ClickHouse HTTP `{param:Type}` (including `{ name : Type }`) and `%(param)s`
/// placeholders from `?param_*` query params ONLY outside SQL string literals & comments, using
/// the exact same ClickHouse literal scanner (`lexer::scan_clickhouse_quoted_literal`) shared with
/// Native TCP (`:9000`) and `SqlDialect::ClickHouse` (`TRA-21`).
fn substitute_clickhouse_params(
    sql: &str,
    params: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    if sql.len() > MAX_EXPANDED_SQL_BYTES {
        return Err(format!(
            "SQL query exceeds {MAX_EXPANDED_SQL_BYTES} byte limit"
        ));
    }
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len.saturating_add(64).min(MAX_EXPANDED_SQL_BYTES));
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        // Line comment `-- ... \n`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            push_ch_http_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            push_ch_http_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // PostgreSQL explicit escape string `E'...'` / `e'...'` (backslash escapes inside)
        if matches!(b, b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i;
            let (next_i, _) = crate::query::lexer::scan_clickhouse_quoted_literal(sql, i + 1, b'\'');
            i = next_i;
            push_ch_http_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // ClickHouse single/double-quoted literals & backtick identifiers — exact shared scanner!
        if matches!(b, b'\'' | b'"' | b'`') {
            let start = i;
            let (next_i, _) = crate::query::lexer::scan_clickhouse_quoted_literal(sql, start, b);
            i = next_i;
            push_ch_http_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // ClickHouse `{name:Type}` placeholder (also allows whitespace: `{ name : Type }`)
        if b == b'{' {
            let mut name_start = i + 1;
            while name_start < len && bytes[name_start].is_ascii_whitespace() {
                name_start += 1;
            }
            let mut name_end = name_start;
            while name_end < len
                && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'_')
            {
                name_end += 1;
            }
            let mut colon = name_end;
            while colon < len && bytes[colon].is_ascii_whitespace() {
                colon += 1;
            }
            if name_end > name_start && colon < len && bytes[colon] == b':' {
                let pname = &sql[name_start..name_end];
                let type_start = colon + 1;
                let mut k = type_start;
                let mut paren_depth = 0usize;
                while k < len {
                    match bytes[k] {
                        b'(' => paren_depth += 1,
                        b')' => paren_depth = paren_depth.saturating_sub(1),
                        b'}' if paren_depth == 0 => break,
                        _ => {}
                    }
                    k += 1;
                }
                if k < len && bytes[k] == b'}' {
                    let ch_type = sql[type_start..k].trim();
                    if !ch_type.is_empty() {
                        let raw = params
                            .get(pname)
                            .ok_or_else(|| format!("Query parameter '{pname}' was not set"))?;
                        let prev_is_lparen = out.trim_end().ends_with('(');
                        let formatted =
                            format_clickhouse_param_value(raw, ch_type, prev_is_lparen)?;
                        push_ch_http_sql_bounded(&mut out, &formatted)?;
                        i = k + 1;
                        continue;
                    }
                }
            }
        }
        // Python/ClickHouse `%(name)s` placeholder
        if b == b'%' && i + 2 < len && bytes[i + 1] == b'(' {
            let mut j = i + 2;
            while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j > i + 2
                && j + 1 < len
                && bytes[j] == b')'
                && bytes[j + 1] == b's'
                && (j + 2 == len
                    || !(bytes[j + 2].is_ascii_alphanumeric() || bytes[j + 2] == b'_'))
            {
                let pname = &sql[i + 2..j];
                let raw = params
                    .get(pname)
                    .ok_or_else(|| format!("Query parameter '{pname}' was not set"))?;
                let quoted = sql_quote_string_literal(raw);
                push_ch_http_sql_bounded(&mut out, &quoted)?;
                i = j + 2;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        push_ch_http_sql_bounded(&mut out, &sql[i..i + ch_len])?;
        i += ch_len;
    }
    Ok(out)
}

#[derive(Clone, Copy)]
struct ChHttpTopLevelTok<'a> {
    end: usize,
    text: &'a str,
    is_quoted: bool,
}

fn scan_ch_http_top_level_sql_tokens(sql: &str) -> Vec<ChHttpTopLevelTok<'_>> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if b == b'\'' {
            let start = i;
            let (end, _) = crate::query::lexer::scan_clickhouse_quoted_literal(sql, start, b'\'');
            i = end;
            if depth == 0 {
                out.push(ChHttpTopLevelTok {
                    end: i,
                    text: &sql[start..i],
                    is_quoted: true,
                });
            }
            continue;
        }
        if matches!(b, b'"' | b'`') {
            let q = b;
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            if depth == 0 {
                out.push(ChHttpTopLevelTok {
                    end: i,
                    text: &sql[start..i],
                    is_quoted: true,
                });
            }
            continue;
        }
        if b == b'(' || b == b'[' || b == b'{' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' || b == b']' || b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                out.push(ChHttpTopLevelTok {
                    end: i + 1,
                    text: &sql[i..i + 1],
                    is_quoted: false,
                });
            }
            i += 1;
            continue;
        }
        if matches!(b, b',' | b'=' | b';') {
            if depth == 0 {
                out.push(ChHttpTopLevelTok {
                    end: i + 1,
                    text: &sql[i..i + 1],
                    is_quoted: false,
                });
            }
            i += 1;
            continue;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'+') {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.'))
            {
                i += 1;
            }
            if depth == 0 {
                out.push(ChHttpTopLevelTok {
                    end: i,
                    text: &sql[start..i],
                    is_quoted: false,
                });
            }
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    out
}

fn is_valid_ch_http_settings_tail(toks: &[ChHttpTopLevelTok<'_>]) -> bool {
    if toks.is_empty() {
        return false;
    }
    let mut idx = 0usize;
    while idx < toks.len() {
        let key = toks[idx];
        if key.is_quoted
            || key.text.is_empty()
            || !key
                .text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return false;
        }
        if idx + 2 >= toks.len() || toks[idx + 1].is_quoted || toks[idx + 1].text != "=" {
            return false;
        }
        let val = toks[idx + 2];
        if !val.is_quoted && matches!(val.text, "," | "=" | ";" | ")" | "]" | "}") {
            return false;
        }
        idx += 3;
        if idx == toks.len() {
            return true;
        }
        if toks[idx].is_quoted || toks[idx].text != "," {
            return false;
        }
        idx += 1;
        if idx == toks.len() {
            return false;
        }
    }
    true
}

/// Strip optional trailing ClickHouse `FORMAT <fmt>`, `SETTINGS k=v, ...`, and trailing
/// `/* comments */` / `-- comments` / `;` cleanly (in either `FORMAT ... SETTINGS ...` or
/// `SETTINGS ... FORMAT ...` order) without disturbing DDL `CREATE/ALTER TABLE ... SETTINGS ...`.
fn strip_trailing_clickhouse_format(sql: &str) -> (String, Option<String>) {
    let mut toks = scan_ch_http_top_level_sql_tokens(sql);
    while toks.last().is_some_and(|t| !t.is_quoted && t.text == ";") {
        toks.pop();
    }
    if toks.is_empty() {
        return (sql.to_string(), None);
    }
    let is_ddl = !toks[0].is_quoted
        && matches!(
            toks[0].text.to_ascii_uppercase().as_str(),
            "CREATE" | "ALTER" | "ATTACH" | "OPTIMIZE" | "SYSTEM" | "MODIFY"
        );

    let orig_len = toks.len();
    let mut detected_format: Option<String> = None;

    for _ in 0..2 {
        // 1. Strip trailing `FORMAT <fmt>`
        if detected_format.is_none() && toks.len() >= 3 {
            let fmt_tok = toks[toks.len() - 1];
            let kw_tok = toks[toks.len() - 2];
            if !kw_tok.is_quoted
                && kw_tok.text.eq_ignore_ascii_case("FORMAT")
                && !fmt_tok.is_quoted
                && !fmt_tok.text.is_empty()
                && fmt_tok
                    .text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                detected_format = Some(fmt_tok.text.to_string());
                toks.truncate(toks.len() - 2);
                continue;
            }
        }
        // 2. Strip trailing `SETTINGS k=v, ...` on non-DDL queries (never disturb DDL table SETTINGS)
        if !is_ddl
            && let Some(s_idx) = toks
                .iter()
                .rposition(|t| !t.is_quoted && t.text.eq_ignore_ascii_case("SETTINGS"))
            && s_idx > 0
            && is_valid_ch_http_settings_tail(&toks[s_idx + 1..])
        {
            toks.truncate(s_idx);
            continue;
        }
        break;
    }

    if toks.len() == orig_len {
        return (sql.to_string(), None);
    }
    if let Some(last) = toks.last() {
        (sql[..last.end].trim_end().to_string(), detected_format)
    } else {
        (sql.to_string(), detected_format)
    }
}

const CH_HTTP_ERR_CANNOT_PARSE: i32 = 27;
const CH_HTTP_ERR_INTERNAL_PANIC: i32 = 49;
const CH_HTTP_ERR_UNKNOWN_DATABASE: i32 = 81;
const CH_HTTP_ERR_UNKNOWN_EXCEPTION: i32 = 1002;

static CH_HTTP_QUERY_ID_SEQ: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

fn resolve_clickhouse_query_id(req: &HttpRequest) -> String {
    let raw = parse_query_param(&req.query, "query_id")
        .or_else(|| req.headers.get("x-clickhouse-query-id").cloned());
    if let Some(s) = raw {
        let sanitized: String = s
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
            .take(128)
            .collect();
        if !sanitized.is_empty() {
            return sanitized;
        }
    }
    let seq = CH_HTTP_QUERY_ID_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("tdb-{}-{seq:08x}", SpanId::new_random().to_hex())
}

fn resolve_clickhouse_default_format(req: &HttpRequest) -> String {
    parse_query_param(&req.query, "default_format")
        .or_else(|| req.headers.get("x-clickhouse-format").cloned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "TabSeparated".into())
}

fn canonical_clickhouse_format_name(fmt: &str) -> Option<&'static str> {
    crate::server::ch_http_format::canonical_clickhouse_format_name(fmt)
}

#[derive(Debug, Clone, Copy, Default)]
struct ClickHouseHttpSummary {
    read_rows: usize,
    read_bytes: usize,
    written_rows: usize,
    written_bytes: usize,
    total_rows_to_read: usize,
    result_rows: usize,
    result_bytes: usize,
}

impl ClickHouseHttpSummary {
    fn to_header_value(self) -> String {
        format!(
            r#"{{"read_rows":"{}","read_bytes":"{}","written_rows":"{}","written_bytes":"{}","total_rows_to_read":"{}","result_rows":"{}","result_bytes":"{}"}}"#,
            self.read_rows,
            self.read_bytes,
            self.written_rows,
            self.written_bytes,
            self.total_rows_to_read,
            self.result_rows,
            self.result_bytes,
        )
    }
}

fn with_clickhouse_http_headers(
    mut resp: HttpResponse,
    query_id: &str,
    format_name: &str,
    summary: ClickHouseHttpSummary,
    exception_code: Option<i32>,
) -> HttpResponse {
    resp = resp
        .with_header("X-ClickHouse-Query-Id", query_id)
        .with_header("X-ClickHouse-Summary", summary.to_header_value())
        .with_header("X-ClickHouse-Timezone", "UTC")
        .with_header("X-ClickHouse-Format", format_name)
        .with_header("X-ClickHouse-Server-Display-Name", "trajectdb");
    if let Some(code) = exception_code {
        resp = resp.with_header("X-ClickHouse-Exception-Code", code.to_string());
    }
    resp
}

fn clickhouse_http_error(
    status: u16,
    exception_code: i32,
    msg: &str,
    query_id: &str,
    format_name: &str,
) -> HttpResponse {
    let body = if msg.starts_with("Code: ") {
        if msg.ends_with('\n') {
            msg.to_string()
        } else {
            format!("{msg}\n")
        }
    } else {
        format!("Code: {exception_code}. DB::Exception: {msg}\n")
    };
    with_clickhouse_http_headers(
        HttpResponse::bytes(status, "text/plain; charset=utf-8", body.into_bytes()),
        query_id,
        format_name,
        ClickHouseHttpSummary::default(),
        Some(exception_code),
    )
}

/// ClickHouse HTTP error for a failed write leg, tagged with `X-TrajectDB-Error-Class` from the
/// error variant (`TRA-62`, `TRA-63`). Multi-Raft `ApplyLocalHttpWrite` apply halts on a
/// node-local class instead of recording the error and skipping the committed entry, so an error
/// raised after the rows became durable (MV feed, stateless sync) is retried on that replica,
/// where the Raft step cursors skip the durable insert and feed each MV exactly once.
/// - Node-local failures (I/O, storage, corruption, poisoned lock, upstream, timeout, resource
///   exhaustion) use the ClickHouse 5xx mapping.
/// - Permission failures keep the leg's unclassed legacy response, so the apply-time handling of
///   locked-KeyRing and read-only replica denials is unchanged.
/// - Client errors keep the leg's `client_status` and `client_code`.
fn clickhouse_write_db_error(
    e: &crate::error::DbError,
    client_status: u16,
    client_code: i32,
    query_id: &str,
    format_name: &str,
) -> HttpResponse {
    let msg = e.to_string();
    let cls = db_error_http_class(e).1;
    if cls == "permission_denied" {
        return clickhouse_http_error(client_status, client_code, &msg, query_id, format_name);
    }
    if is_node_local_error_class(cls) {
        let (status, code) = map_db_error_to_clickhouse_http(e);
        return clickhouse_http_error(status, code, &msg, query_id, format_name)
            .with_header("X-TrajectDB-Error-Class", cls);
    }
    clickhouse_http_error(client_status, client_code, &msg, query_id, format_name)
        .with_header("X-TrajectDB-Error-Class", cls)
}

/// `map_db_error_to_clickhouse_http` response for a failed write leg (`TRA-62`).
/// - A 400 carries the variant's `X-TrajectDB-Error-Class`, so Multi-Raft apply never scans a
///   client error body that echoes caller text.
/// - A 5xx carries a class only for node-local variants. A 5xx for any other variant (for
///   example a `Json` error) stays unclassed, so apply still halts on it.
/// - Permission failures and other statuses keep their unclassed legacy shape.
fn clickhouse_mapped_db_error(
    e: &crate::error::DbError,
    query_id: &str,
    format_name: &str,
) -> HttpResponse {
    let (status, code) = map_db_error_to_clickhouse_http(e);
    let resp = clickhouse_http_error(status, code, &e.to_string(), query_id, format_name);
    let cls = db_error_http_class(e).1;
    let classed = if status >= 500 {
        is_node_local_error_class(cls)
    } else {
        status == 400 && cls != "permission_denied"
    };
    if classed {
        resp.with_header("X-TrajectDB-Error-Class", cls)
    } else {
        resp
    }
}

/// `X-TrajectDB-Error-Class` values that report a failure of this replica rather than of the
/// request. Multi-Raft `ApplyLocalHttpWrite` apply halts on these on every replica.
fn is_node_local_error_class(cls: &str) -> bool {
    matches!(
        cls,
        "io" | "storage"
            | "corruption"
            | "lock_poisoned"
            | "upstream_http"
            | "timeout"
            | "resource_exhausted"
    )
}

fn map_db_error_to_clickhouse_http(err: &crate::error::DbError) -> (u16, i32) {
    use crate::error::DbError;
    use crate::server::clickhouse_tcp::{
        CH_ERR_ACCESS_DENIED, CH_ERR_BAD_ARGUMENTS, CH_ERR_CORRUPTED_DATA,
        CH_ERR_MEMORY_LIMIT_EXCEEDED, CH_ERR_SYNTAX_ERROR, CH_ERR_TIMEOUT_EXCEEDED,
        CH_ERR_TOO_MANY_SIMULTANEOUS_QUERIES, CH_ERR_UNKNOWN_TABLE,
    };

    match err {
        DbError::PermissionDenied(_) => (403, CH_ERR_ACCESS_DENIED),
        DbError::NotFound(msg) => {
            let low = msg.to_ascii_lowercase();
            if low.contains("database") {
                (404, CH_HTTP_ERR_UNKNOWN_DATABASE)
            } else {
                (404, CH_ERR_UNKNOWN_TABLE)
            }
        }
        DbError::QueryParse(_) => (400, CH_ERR_SYNTAX_ERROR),
        DbError::InvalidArgument(msg) | DbError::QueryExec(msg) => {
            let low = msg.to_ascii_lowercase();
            if low.contains("unknown database")
                || (low.contains("database") && low.contains("not found"))
            {
                (404, CH_HTTP_ERR_UNKNOWN_DATABASE)
            } else if low.contains("unknown table")
                || low.contains("does not exist")
                || (low.contains("table") && low.contains("not found"))
            {
                (404, CH_ERR_UNKNOWN_TABLE)
            } else if low.contains("syntax") || low.contains("unexpected token") {
                (400, CH_ERR_SYNTAX_ERROR)
            } else if low.contains("denied")
                || low.contains("forbidden")
                || low.contains("permission")
            {
                (403, CH_ERR_ACCESS_DENIED)
            } else {
                (400, CH_ERR_BAD_ARGUMENTS)
            }
        }
        DbError::Timeout(_) => (504, CH_ERR_TIMEOUT_EXCEEDED),
        DbError::ResourceExhausted(msg) => {
            let low = msg.to_ascii_lowercase();
            if low.contains("simultaneous") || low.contains("concurren") {
                (503, CH_ERR_TOO_MANY_SIMULTANEOUS_QUERIES)
            } else {
                (500, CH_ERR_MEMORY_LIMIT_EXCEEDED)
            }
        }
        DbError::PayloadTooLarge(_) => (413, CH_ERR_MEMORY_LIMIT_EXCEEDED),
        DbError::Codec(_) => (400, CH_ERR_CORRUPTED_DATA),
        DbError::Corruption(_) => (500, CH_ERR_CORRUPTED_DATA),
        _ => (500, CH_HTTP_ERR_UNKNOWN_EXCEPTION),
    }
}

pub(crate) fn resolve_clickhouse_http_database(req: &HttpRequest) -> std::result::Result<(String, bool), String> {
    let raw = parse_query_param(&req.query, "database")
        .or_else(|| req.headers.get("x-clickhouse-database").cloned());
    let Some(db_raw) = raw else {
        return Ok(("default".into(), false));
    };
    let trimmed = db_raw.trim();
    if trimmed.is_empty() {
        return Ok(("default".into(), false));
    }
    if trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "Invalid database name '{trimmed}' (allowed: ASCII alphanumeric, '_', '-', max 128 chars)"
        ));
    }
    Ok((trimmed.to_string(), true))
}

fn strip_leading_sql_comments_str(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("/*") {
            match rest.find("*/") {
                Some(idx) => s = &rest[idx + 2..],
                None => return "",
            }
        } else if let Some(rest) = s.strip_prefix("--") {
            match rest.find('\n') {
                Some(idx) => s = &rest[idx + 1..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}

/// Returns `true` ONLY when `sql` is a single read-only SQL query allowed over HTTP `GET /?query=...`.
/// Rejects DDL/DML (`DROP`, `INSERT`, `CREATE`, `ALTER`, `DELETE`, `UPDATE`, `TRUNCATE`, `BACKUP`,
/// `RESTORE`, `OPTIMIZE`, `GRANT`, `REVOKE`, `SYSTEM`, `COPY`, `FLUSH`, `COMPACT`, `SHRED`, etc.)
/// as well as multi-statement batches (`SELECT 1; DROP TABLE ...`) so simple cross-origin GET
/// navigations/subresources can never mutate database state.
fn is_clickhouse_get_readonly_sql(sql: &str) -> bool {
    // Reject multi-statement SQL separated by an unquoted semicolon followed by non-comment tokens.
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b';' => {
                let tail = strip_leading_sql_comments_str(&sql[i + 1..]).trim();
                if !tail.is_empty() {
                    return false;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let s = strip_leading_sql_comments_str(sql);
    let first_end = s
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(s.len());
    let first = &s[..first_end];
    if first.is_empty() {
        return false;
    }
    let upper = first.to_ascii_uppercase();
    match upper.as_str() {
        "SELECT" | "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN" | "EXISTS" | "CHECK" | "VERIFY"
        | "PROVE" | "VALUES" => true,
        "WITH" => {
            // Allow read-only CTEs (`WITH ... SELECT ...`), rejecting writable CTEs.
            let upper_all = s.to_ascii_uppercase();
            !upper_all.contains(" INSERT ")
                && !upper_all.contains(" DELETE ")
                && !upper_all.contains(" UPDATE ")
                && !upper_all.contains(" DROP ")
                && !upper_all.contains(" CREATE ")
                && !upper_all.contains(" ALTER ")
                && !upper_all.contains(" TRUNCATE ")
        }
        _ => false,
    }
}

fn is_database_ddl_statement(sql: &str) -> bool {
    let s = strip_leading_sql_comments_str(sql);
    let mut parts = s.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    if first.eq_ignore_ascii_case("USE") {
        return true;
    }
    if matches!(
        first.to_ascii_uppercase().as_str(),
        "CREATE" | "DROP" | "SHOW"
    ) && let Some(second) = parts.next()
    {
        return second.eq_ignore_ascii_case("DATABASE")
            || second.eq_ignore_ascii_case("DATABASES");
    }
    false
}

fn is_bare_show_tables(sql: &str) -> bool {
    let s = strip_leading_sql_comments_str(sql)
        .trim_end()
        .trim_end_matches(';')
        .trim();
    let parts: Vec<&str> = s.split_whitespace().collect();
    parts.len() == 2
        && parts[0].eq_ignore_ascii_case("SHOW")
        && parts[1].eq_ignore_ascii_case("TABLES")
}

fn try_clickhouse_http_compat_query(
    sql: &str,
    active_db: &str,
) -> Option<crate::query::executor::QueryResult> {
    let norm = strip_leading_sql_comments_str(sql)
        .trim_end()
        .trim_end_matches(';')
        .trim()
        .to_ascii_lowercase();
    let compact: String = norm.split_whitespace().collect::<Vec<_>>().join(" ");
    match compact.as_str() {
        "select database()" => Some(crate::query::executor::QueryResult {
            columns: vec!["database()".into()],
            rows: vec![vec![JsonValue::String(active_db.to_string())]],
            elapsed_ms: 0.0,
            segments_scanned: 0,
            segments_pruned: 0,
            text_output: None,
            extra_json: None,
        }),
        "select timezone()" => Some(crate::query::executor::QueryResult {
            columns: vec!["timezone()".into()],
            rows: vec![vec![JsonValue::String("UTC".into())]],
            elapsed_ms: 0.0,
            segments_scanned: 0,
            segments_pruned: 0,
            text_output: None,
            extra_json: None,
        }),
        "select version()" => Some(crate::query::executor::QueryResult {
            columns: vec!["version()".into()],
            rows: vec![vec![JsonValue::String("24.8.1.1".into())]],
            elapsed_ms: 0.0,
            segments_scanned: 0,
            segments_pruned: 0,
            text_output: None,
            extra_json: None,
        }),
        _ => None,
    }
}

fn skip_ws_and_sql_comments_bytes(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    while i < len {
        if b[i].is_ascii_whitespace() {
            i += 1;
        } else if i + 1 < len && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if b[i] == b'*' && b[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return len;
            }
        } else if i + 1 < len && b[i] == b'-' && b[i + 1] == b'-' {
            i += 2;
            while i < len && b[i] != b'\n' {
                i += 1;
            }
            if i < len {
                i += 1;
            }
        } else {
            break;
        }
    }
    i
}

fn match_ascii_kw_ci(b: &[u8], i: usize, kw: &[u8]) -> Option<usize> {
    let end = i.checked_add(kw.len())?;
    let slice = b.get(i..end)?;
    if !slice.eq_ignore_ascii_case(kw) {
        return None;
    }
    if let Some(&next) = b.get(end)
        && (next.is_ascii_alphanumeric() || next == b'_')
    {
        return None;
    }
    Some(end)
}

fn parse_ident_or_quoted_bytes(b: &[u8], i: usize) -> Option<(String, usize)> {
    let first = *b.get(i)?;
    if first == b'`' || first == b'"' {
        let mut j = i + 1;
        while j < b.len() && b[j] != first {
            if b[j] < 0x20 {
                return None;
            }
            j += 1;
        }
        if j >= b.len() || j == i + 1 {
            return None;
        }
        let s = std::str::from_utf8(&b[i + 1..j]).ok()?;
        Some((s.to_string(), j + 1))
    } else if first.is_ascii_alphanumeric() || first == b'_' {
        let mut j = i + 1;
        while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'-') {
            j += 1;
        }
        let s = std::str::from_utf8(&b[i..j]).ok()?;
        Some((s.to_string(), j))
    } else {
        None
    }
}

/// Qualify an unqualified `CREATE [OR REPLACE] TABLE [IF NOT EXISTS] <tbl>` with `active_db`
/// so custom tables created under `?database=<db>` / `X-ClickHouse-Database: <db>` are registered
/// in `system.tables` under that database!
fn qualify_create_table_with_database(sql: &str, active_db: &str) -> String {
    if active_db.is_empty() || active_db.eq_ignore_ascii_case("default") {
        return sql.to_string();
    }
    let b = sql.as_bytes();
    let mut i = skip_ws_and_sql_comments_bytes(b, 0);
    let Some(after_create) = match_ascii_kw_ci(b, i, b"CREATE") else {
        return sql.to_string();
    };
    i = skip_ws_and_sql_comments_bytes(b, after_create);
    if let Some(after_or) = match_ascii_kw_ci(b, i, b"OR") {
        let j = skip_ws_and_sql_comments_bytes(b, after_or);
        if let Some(after_replace) = match_ascii_kw_ci(b, j, b"REPLACE") {
            i = skip_ws_and_sql_comments_bytes(b, after_replace);
        }
    }
    let Some(after_table) = match_ascii_kw_ci(b, i, b"TABLE") else {
        return sql.to_string();
    };
    i = skip_ws_and_sql_comments_bytes(b, after_table);
    if let Some(after_if) = match_ascii_kw_ci(b, i, b"IF") {
        let j = skip_ws_and_sql_comments_bytes(b, after_if);
        if let Some(after_not) = match_ascii_kw_ci(b, j, b"NOT") {
            let k = skip_ws_and_sql_comments_bytes(b, after_not);
            if let Some(after_exists) = match_ascii_kw_ci(b, k, b"EXISTS") {
                i = skip_ws_and_sql_comments_bytes(b, after_exists);
            }
        }
    }
    let tbl_start = i;
    let Some((_, tbl_end)) = parse_ident_or_quoted_bytes(b, tbl_start) else {
        return sql.to_string();
    };
    if b.get(tbl_end) == Some(&b'.') {
        // Already qualified with an explicit database prefix.
        return sql.to_string();
    }
    let db_prefix = if active_db.contains('-') {
        format!("`{active_db}`.")
    } else {
        format!("{active_db}.")
    };
    let mut out = String::with_capacity(sql.len() + db_prefix.len());
    out.push_str(&sql[..tbl_start]);
    out.push_str(&db_prefix);
    out.push_str(&sql[tbl_start..]);
    out
}

/// Replace unquoted `currentDatabase()` / `database()` function calls outside SQL strings and
/// comments with the active HTTP database literal when `active_db != "default"`.
fn replace_current_database_calls(sql: &str, active_db: &str, clickhouse_dialect: bool) -> String {
    if active_db.is_empty() || active_db.eq_ignore_ascii_case("default") {
        return sql.to_string();
    }
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let replacement = sql_quote_string_literal(active_db);
    let mut out = String::with_capacity(len + 16);
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            out.push_str(&sql[start..i]);
            continue;
        }
        // PostgreSQL explicit escape string `E'...'` / `e'...'` (ONLY these interpret `\` escapes,
        // matching `src/query/lexer.rs` `standard_conforming_strings = on`!)
        if matches!(b, b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i;
            i += 2;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < len {
                        i += sql[i..].chars().next().unwrap().len_utf8();
                    }
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Single-quoted strings: honor ClickHouse backslash escaping on ClickHouse endpoints (`TRA-21`),
        // and standard-conforming strings (`\` literal) on Standard SQL endpoints!
        if b == b'\'' {
            let start = i;
            if clickhouse_dialect {
                let (next_i, _) =
                    crate::query::lexer::scan_clickhouse_quoted_literal(sql, i, b'\'');
                i = next_i;
            } else {
                i += 1;
                while i < len {
                    if bytes[i] == b'\'' {
                        if bytes.get(i + 1) == Some(&b'\'') {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += sql[i..].chars().next().unwrap().len_utf8();
                    }
                }
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        if matches!(b, b'"' | b'`') {
            let q = b;
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        let prev_is_ident_or_dot = i > 0
            && (bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'.');
        if !prev_is_ident_or_dot
            && let Some(after_fn) = match_ascii_kw_ci(bytes, i, b"database")
        {
            let mut j = after_fn;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) == Some(&b'(') {
                let mut k = j + 1;
                while k < len && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if bytes.get(k) == Some(&b')') {
                    out.push_str(&replacement);
                    i = k + 1;
                    continue;
                }
            }
        }
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClickHouseHttpInsertFormat {
    JsonEachRow,
    Native,
}

struct ParsedClickHouseHttpInsert<'a> {
    raw_target: String,
    /// Case-preserved bare table name (without database qualifier).
    table_name: String,
    /// Lowercased bare table name for built-in table matching (`spans`, `scores`, etc.).
    target: String,
    explicit_cols: Vec<String>,
    format: ClickHouseHttpInsertFormat,
    inline_ndjson: Option<String>,
    payload_bytes: &'a [u8],
}

fn skip_ch_http_settings_clause_bytes(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        i = skip_ws_and_sql_comments_bytes(b, i);
        let (_, after_key) = parse_ident_or_quoted_bytes(b, i)?;
        let eq_pos = skip_ws_and_sql_comments_bytes(b, after_key);
        if b.get(eq_pos) != Some(&b'=') {
            return None;
        }
        let val_pos = skip_ws_and_sql_comments_bytes(b, eq_pos + 1);
        let after_val = if matches!(b.get(val_pos), Some(b'\'') | Some(b'"')) {
            let q = b[val_pos];
            let mut j = val_pos + 1;
            let mut closed = false;
            while j < b.len() {
                if q == b'\'' && b[j] == b'\\' && j + 1 < b.len() {
                    j += 2;
                    continue;
                }
                if b[j] == q {
                    if b.get(j + 1) == Some(&q) {
                        j += 2;
                        continue;
                    }
                    j += 1;
                    closed = true;
                    break;
                }
                j += 1;
            }
            if !closed {
                return None;
            }
            j
        } else {
            let mut j = val_pos;
            while j < b.len()
                && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'_' | b'.' | b'-' | b'+'))
            {
                j += 1;
            }
            if j == val_pos {
                return None;
            }
            j
        };
        i = after_val;
        let next = skip_ws_and_sql_comments_bytes(b, i);
        if b.get(next) == Some(&b',') {
            i = next + 1;
            continue;
        }
        break;
    }
    Some(i)
}

fn parse_ch_http_insert_header_bytes<'a>(
    header_bytes: &'a [u8],
    body_bytes: &'a [u8],
    from_query_param: bool,
) -> Option<ParsedClickHouseHttpInsert<'a>> {
    let mut i = skip_ws_and_sql_comments_bytes(header_bytes, 0);
    i = match_ascii_kw_ci(header_bytes, i, b"INSERT")?;
    i = skip_ws_and_sql_comments_bytes(header_bytes, i);
    i = match_ascii_kw_ci(header_bytes, i, b"INTO")?;
    i = skip_ws_and_sql_comments_bytes(header_bytes, i);

    let (first_ident, mut pos) = parse_ident_or_quoted_bytes(header_bytes, i)?;
    let (raw_target, table_name, target) = if header_bytes.get(pos) == Some(&b'.') {
        let (second_ident, after_second) = parse_ident_or_quoted_bytes(header_bytes, pos + 1)?;
        pos = after_second;
        (
            format!("{first_ident}.{second_ident}"),
            second_ident.clone(),
            second_ident.to_ascii_lowercase(),
        )
    } else {
        (
            first_ident.clone(),
            first_ident.clone(),
            first_ident.to_ascii_lowercase(),
        )
    };
    if target.is_empty() {
        return None;
    }
    i = skip_ws_and_sql_comments_bytes(header_bytes, pos);

    // Optional explicit column list `(col1, col2, ...)`
    let mut explicit_cols = Vec::new();
    if header_bytes.get(i) == Some(&b'(') {
        i += 1;
        loop {
            i = skip_ws_and_sql_comments_bytes(header_bytes, i);
            if header_bytes.get(i) == Some(&b')') {
                i += 1;
                break;
            }
            let (col, next) = parse_ident_or_quoted_bytes(header_bytes, i)?;
            explicit_cols.push(col);
            i = skip_ws_and_sql_comments_bytes(header_bytes, next);
            if header_bytes.get(i) == Some(&b',') {
                i += 1;
                continue;
            }
            if header_bytes.get(i) == Some(&b')') {
                i += 1;
                break;
            }
            return None;
        }
        i = skip_ws_and_sql_comments_bytes(header_bytes, i);
    }

    // Optional `SETTINGS ...` before `FORMAT`
    if let Some(after_settings) = match_ascii_kw_ci(header_bytes, i, b"SETTINGS") {
        i = skip_ch_http_settings_clause_bytes(header_bytes, after_settings)?;
        i = skip_ws_and_sql_comments_bytes(header_bytes, i);
    }

    // Must match `FORMAT Native` or `FORMAT JSONEachRow`
    let after_format = match_ascii_kw_ci(header_bytes, i, b"FORMAT")?;
    let fmt_pos = skip_ws_and_sql_comments_bytes(header_bytes, after_format);
    let (fmt_tok, mut after_fmt) = parse_ident_or_quoted_bytes(header_bytes, fmt_pos)?;
    let fmt = match fmt_tok.to_ascii_uppercase().as_str() {
        "NATIVE" => ClickHouseHttpInsertFormat::Native,
        "JSONEACHROW" => ClickHouseHttpInsertFormat::JsonEachRow,
        _ => return None,
    };

    // Optional trailing `SETTINGS ...` right after `FORMAT <fmt>` (only if horizontal ws before SETTINGS)
    let mut probe = after_fmt;
    while probe < header_bytes.len() && matches!(header_bytes[probe], b' ' | b'\t') {
        probe += 1;
    }
    if let Some(after_settings) = match_ascii_kw_ci(header_bytes, probe, b"SETTINGS")
        && let Some(end_settings) = skip_ch_http_settings_clause_bytes(header_bytes, after_settings)
    {
        after_fmt = end_settings;
    }

    match fmt {
        ClickHouseHttpInsertFormat::Native => {
            if from_query_param {
                let tail = skip_ws_and_sql_comments_bytes(header_bytes, after_fmt);
                let tail = if header_bytes.get(tail) == Some(&b';') {
                    skip_ws_and_sql_comments_bytes(header_bytes, tail + 1)
                } else {
                    tail
                };
                if tail != header_bytes.len() {
                    return None;
                }
                Some(ParsedClickHouseHttpInsert {
                    raw_target,
                    table_name,
                    target,
                    explicit_cols,
                    format: fmt,
                    inline_ndjson: None,
                    payload_bytes: body_bytes,
                })
            } else {
                // Combined POST body: consume horizontal spaces/tabs, optional `;`, optional
                // inline `/* ... */` comment, and AT MOST ONE `\r\n` or `\n` separator so
                // binary Native block bytes (which may start with 0x09/0x0a/0x20!) are never trimmed!
                let mut p = after_fmt;
                loop {
                    while p < header_bytes.len() && matches!(header_bytes[p], b' ' | b'\t') {
                        p += 1;
                    }
                    if p + 1 < header_bytes.len()
                        && header_bytes[p] == b'/'
                        && header_bytes[p + 1] == b'*'
                    {
                        p += 2;
                        let mut closed = false;
                        while p + 1 < header_bytes.len() {
                            if header_bytes[p] == b'*' && header_bytes[p + 1] == b'/' {
                                p += 2;
                                closed = true;
                                break;
                            }
                            p += 1;
                        }
                        if !closed {
                            return None;
                        }
                        continue;
                    }
                    if header_bytes.get(p) == Some(&b';') {
                        p += 1;
                        continue;
                    }
                    break;
                }
                if header_bytes.get(p) == Some(&b'\r') && header_bytes.get(p + 1) == Some(&b'\n') {
                    p += 2;
                } else if header_bytes.get(p) == Some(&b'\n') {
                    p += 1;
                }
                Some(ParsedClickHouseHttpInsert {
                    raw_target,
                    table_name,
                    target,
                    explicit_cols,
                    format: fmt,
                    inline_ndjson: None,
                    payload_bytes: &header_bytes[p..],
                })
            }
        }
        ClickHouseHttpInsertFormat::JsonEachRow => {
            let mut p = after_fmt;
            while p < header_bytes.len()
                && (header_bytes[p].is_ascii_whitespace() || header_bytes[p] == b';')
            {
                p += 1;
            }
            if from_query_param {
                let trailing_str = std::str::from_utf8(&header_bytes[p..]).ok()?.trim();
                let inline_ndjson = if trailing_str.is_empty() {
                    None
                } else {
                    Some(trailing_str.to_string())
                };
                Some(ParsedClickHouseHttpInsert {
                    raw_target,
                    table_name,
                    target,
                    explicit_cols,
                    format: fmt,
                    inline_ndjson,
                    payload_bytes: body_bytes,
                })
            } else {
                Some(ParsedClickHouseHttpInsert {
                    raw_target,
                    table_name,
                    target,
                    explicit_cols,
                    format: fmt,
                    inline_ndjson: None,
                    payload_bytes: &header_bytes[p..],
                })
            }
        }
    }
}

fn parse_clickhouse_http_insert<'a>(
    q_param: &'a str,
    body_bytes: &'a [u8],
) -> Option<ParsedClickHouseHttpInsert<'a>> {
    if !q_param.trim().is_empty() {
        parse_ch_http_insert_header_bytes(q_param.as_bytes(), body_bytes, true)
    } else if !body_bytes.is_empty() {
        parse_ch_http_insert_header_bytes(body_bytes, body_bytes, false)
    } else {
        None
    }
}

fn strip_spoofed_internal_raw_id_attrs_map(map: &mut BTreeMap<String, JsonValue>) {
    map.retain(|k, _| !crate::model::ids::is_internal_raw_id_attr(k));
    for val in map.values_mut() {
        strip_spoofed_internal_raw_id_attrs(val);
    }
}

fn remap_native_rows_to_explicit_cols(
    decoded_cols: &[String],
    explicit_cols: &[String],
    rows: &mut [BTreeMap<String, JsonValue>],
) {
    if explicit_cols.is_empty() || decoded_cols.is_empty() {
        return;
    }
    if decoded_cols == explicit_cols {
        return;
    }
    // If every decoded column name matches an explicit column (case-insensitively),
    // normalize key casing to the explicit column names.
    let mut name_map: Vec<(String, String)> = Vec::new();
    let all_match_by_name = decoded_cols.iter().all(|dc| {
        if let Some(ec) = explicit_cols.iter().find(|ec| ec.eq_ignore_ascii_case(dc)) {
            if dc != ec {
                name_map.push((dc.clone(), ec.clone()));
            }
            true
        } else {
            false
        }
    });
    let mapping: Vec<(String, String)> = if all_match_by_name {
        name_map
    } else if decoded_cols.len() == explicit_cols.len() {
        decoded_cols
            .iter()
            .zip(explicit_cols.iter())
            .filter(|(dc, ec)| dc != ec)
            .map(|(dc, ec)| (dc.clone(), ec.clone()))
            .collect()
    } else {
        return;
    };
    if mapping.is_empty() {
        return;
    }
    for rm in rows.iter_mut() {
        let mut updated = BTreeMap::new();
        for (k, v) in std::mem::take(rm) {
            if let Some((_, dst)) = mapping.iter().find(|(src, _)| src == &k) {
                updated.insert(dst.clone(), v);
            } else {
                updated.insert(k, v);
            }
        }
        *rm = updated;
    }
}

/// ClickHouse-compatible HTTP SQL Interface (`POST /` or `GET /?query=...&default_format=...`).
/// Supports `Native`, `JSON`, `JSONCompact`, `JSONEachRow`, `JSONEachRowWithNamesAndTypes`,
/// `JSONCompactEachRow`, `JSONCompactEachRowWithNames`, `JSONCompactEachRowWithNamesAndTypes`,
/// `CSV`, `CSVWithNames`, `TabSeparated`, `TabSeparatedWithNames`, `TabSeparatedWithNamesAndTypes`,
/// `Pretty`, `?param_<name>=<val>` (`{param:Type}` & `%(param)s`), `?user=&password=`,
/// `?database=`/`X-ClickHouse-Database`, AND streaming `INSERT INTO <table> FORMAT Native|JSONEachRow`!
fn sanitize_public_json(v: &JsonValue) -> std::borrow::Cow<'_, JsonValue> {
    if let JsonValue::Object(map) = v
        && map
            .keys()
            .any(|k| crate::model::ids::is_internal_raw_id_attr(k))
    {
        let cleaned: BTreeMap<String, JsonValue> = map
            .iter()
            .filter(|(k, _)| !crate::model::ids::is_internal_raw_id_attr(k))
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect();
        return std::borrow::Cow::Owned(JsonValue::Object(cleaned));
    }
    std::borrow::Cow::Borrowed(v)
}

fn resolve_principal_tenant_for_owner_check<'a>(
    principal: &'a AuthenticatedPrincipal,
    owner_tenant: Option<&str>,
) -> Option<&'a str> {
    let mut first_candidate: Option<&'a str> = None;
    for raw in &principal.tenant_scopes {
        if let Some(rls_body) = raw.strip_prefix("rls:") {
            for pred in rls_body.split('&') {
                if let Some((col, val)) = pred.split_once('=') {
                    let v = val.trim();
                    if v.is_empty() {
                        continue;
                    }
                    let is_tenant_col = matches!(
                        col.trim(),
                        "project_id" | "tenant_id" | "org_id" | "workspace_id"
                    );
                    if let Some(ot) = owner_tenant
                        && v.eq_ignore_ascii_case(ot)
                    {
                        return Some(v);
                    }
                    if is_tenant_col && first_candidate.is_none() {
                        first_candidate = Some(v);
                    }
                }
            }
        } else if !raw.is_empty()
            && raw != "*"
            && !raw.starts_with("scope:")
            && !raw.starts_with("role:")
        {
            if let Some(ot) = owner_tenant
                && raw.eq_ignore_ascii_case(ot)
            {
                return Some(raw.as_str());
            }
            if first_candidate.is_none() {
                first_candidate = Some(raw.as_str());
            }
        }
    }
    first_candidate
}

fn validate_custom_row_write_scope(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    table_name: &str,
    rows: &mut [BTreeMap<String, JsonValue>],
) -> std::result::Result<(), String> {
    if principal.is_superuser {
        return Ok(());
    }
    let Some(role_name) = principal.resolved_role.as_deref() else {
        return Ok(());
    };
    let schema = db
        .custom_tables()
        .describe_table(table_name)
        .map_err(|e| e.to_string())?;
    // Enforce table ownership / tenancy when the table is owned by a specific role or tenant.
    if schema.owner_role.is_some() || schema.tenant_scope.is_some() {
        let caller_tenant =
            resolve_principal_tenant_for_owner_check(principal, schema.tenant_scope.as_deref());
        schema
            .check_owner_access(Some(role_name), principal.is_admin, caller_tenant)
            .map_err(|e| e.to_string())?;
    }
    db.validate_custom_row_write_scope(table_name, rows, Some(role_name))
        .map_err(|e| e.to_string())
}

fn validate_dictionary_write_scope(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    dict_name: &str,
    rows: &mut [BTreeMap<String, JsonValue>],
) -> std::result::Result<(), String> {
    if principal.is_superuser {
        return Ok(());
    }
    let Some(role_name) = principal.resolved_role.as_deref() else {
        return Ok(());
    };
    let Some(dict_def) = db
        .dictionaries()
        .get_dictionary(dict_name)
        .map_err(|e| e.to_string())?
    else {
        // Let downstream upsert return 404 NotFound
        return Ok(());
    };
    // Enforce dictionary ownership / tenancy when owned by a specific role or tenant.
    if dict_def.owner_role.is_some() || dict_def.tenant_scope.is_some() {
        let caller_tenant =
            resolve_principal_tenant_for_owner_check(principal, dict_def.tenant_scope.as_deref());
        dict_def
            .check_owner_access(Some(role_name), principal.is_admin, caller_tenant)
            .map_err(|e| e.to_string())?;
    } else if !principal.unscoped_single_tenant {
        // Shared/unowned admin dictionary: a tenant-scoped non-admin role may only write if the
        // dictionary schema explicitly carries a tenant-scoping column so RLS can isolate rows.
        let has_tenant_col = dict_def
            .primary_keys
            .iter()
            .map(String::as_str)
            .chain(dict_def.attributes.iter().map(|a| a.name.as_str()))
            .any(|c| {
                matches!(
                    c.to_ascii_lowercase().as_str(),
                    "project_id" | "tenant_id" | "org_id" | "workspace_id"
                )
            });
        if !has_tenant_col {
            return Err(format!(
                "cross-tenant dictionary write rejected: tenant-scoped role '{role_name}' cannot mutate shared global dictionary '{dict_name}'"
            ));
        }
    }
    db.validate_row_write_scope(dict_name, rows, Some(role_name), Some(&dict_def))
        .map_err(|e| e.to_string())
}

fn handle_upsert_dictionary_rows(
    db: &TrajectDb,
    dict_name: &str,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    use crate::storage::dictionaries::DictValue;

    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8 body");
    };
    let trimmed = body_str.trim();
    if trimmed.is_empty() {
        return HttpResponse::error_json(400, "empty dictionary rows body");
    }

    let mut raw_objects: Vec<BTreeMap<String, JsonValue>> = Vec::new();
    match json::parse(trimmed) {
        Ok(JsonValue::Array(arr)) => {
            for (idx, mut item) in arr.into_iter().enumerate() {
                strip_spoofed_internal_raw_id_attrs(&mut item);
                match item {
                    JsonValue::Object(map) => raw_objects.push(map),
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            &format!("dictionary row at index {idx} must be a JSON object"),
                        );
                    }
                }
            }
        }
        Ok(JsonValue::Object(mut obj)) => {
            if let Some(JsonValue::Array(arr)) = obj.remove("rows") {
                for (idx, mut item) in arr.into_iter().enumerate() {
                    strip_spoofed_internal_raw_id_attrs(&mut item);
                    match item {
                        JsonValue::Object(map) => raw_objects.push(map),
                        _ => {
                            return HttpResponse::error_json(
                                400,
                                &format!("dictionary row at index {idx} must be a JSON object"),
                            );
                        }
                    }
                }
            } else {
                let mut wrapped = JsonValue::Object(obj);
                strip_spoofed_internal_raw_id_attrs(&mut wrapped);
                if let JsonValue::Object(cleaned) = wrapped {
                    raw_objects.push(cleaned);
                }
            }
        }
        Ok(_) => {
            return HttpResponse::error_json(
                400,
                "dictionary rows payload must be a JSON object, JSON array, or NDJSON",
            );
        }
        Err(_) => {
            // Fall back to NDJSON (one JSON object per non-empty line)
            for (lineno, line) in trimmed.lines().enumerate() {
                let l = line.trim();
                if l.is_empty() {
                    continue;
                }
                match json::parse(l) {
                    Ok(mut v) => {
                        strip_spoofed_internal_raw_id_attrs(&mut v);
                        match v {
                            JsonValue::Object(map) => raw_objects.push(map),
                            _ => {
                                return HttpResponse::error_json(
                                    400,
                                    &format!("NDJSON line {} must be a JSON object", lineno + 1),
                                );
                            }
                        }
                    }
                    Err(e) => {
                        return HttpResponse::error_json(
                            400,
                            &format!("NDJSON line {}: {e}", lineno + 1),
                        );
                    }
                }
            }
        }
    }

    if let Err(msg) = validate_dictionary_write_scope(db, principal, dict_name, &mut raw_objects) {
        return HttpResponse::error_json(403, &msg);
    }

    let dict_rows: Vec<BTreeMap<String, DictValue>> = raw_objects
        .into_iter()
        .map(|map| {
            map.into_iter()
                .map(|(k, v)| (k, DictValue::from_json(&v)))
                .collect()
        })
        .collect();

    match db.dictionaries().upsert_rows(dict_name, dict_rows) {
        Ok(upserted) => {
            let mut resp = BTreeMap::new();
            resp.insert("dictionary".into(), JsonValue::String(dict_name.to_string()));
            resp.insert("upserted".into(), JsonValue::Int(upserted as i64));
            HttpResponse::json(200, JsonValue::Object(resp).to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClickHouseHttpInsertTarget {
    Spans,
    Scores,
    CustomTable,
    Dictionary,
}

/// Resolve the target of a ClickHouse HTTP `INSERT ... FORMAT` to its insert kind and stored
/// name, exactly as `handle_clickhouse_http` writes it. `target_low` is the lowercased bare name
/// and `table_name` the case-preserved bare name. Shared with the Multi-Raft leader pre-check so
/// both agree on what exists (`TRA-62`).
fn resolve_clickhouse_http_insert_target(
    db: &TrajectDb,
    target_low: &str,
    table_name: &str,
) -> (Option<ClickHouseHttpInsertTarget>, String) {
    let is_core_span = matches!(
        target_low,
        "spans" | "observations" | "tracer_observation_span" | "tracer_observation_span_v2"
    );
    let is_core_score = matches!(target_low, "scores" | "annotations");
    let is_legacy_score_alias = matches!(
        target_low,
        "eval_results" | "tracer_eval_logger" | "tracer_eval_logger_v2" | "model_hub_score"
    );
    if is_core_span {
        return (Some(ClickHouseHttpInsertTarget::Spans), target_low.to_string());
    }
    if is_core_score {
        return (Some(ClickHouseHttpInsertTarget::Scores), target_low.to_string());
    }
    if let Some(actual_ct) = db.custom_tables().resolve_table_name(table_name) {
        return (Some(ClickHouseHttpInsertTarget::CustomTable), actual_ct);
    }
    if is_legacy_score_alias {
        return (Some(ClickHouseHttpInsertTarget::Scores), target_low.to_string());
    }
    if db.dictionaries().get_dictionary(table_name).ok().flatten().is_some() {
        return (Some(ClickHouseHttpInsertTarget::Dictionary), table_name.to_string());
    }
    if db.dictionaries().get_dictionary(target_low).ok().flatten().is_some() {
        return (Some(ClickHouseHttpInsertTarget::Dictionary), target_low.to_string());
    }
    (None, target_low.to_string())
}

/// Leader-side existence check for a ClickHouse HTTP `INSERT ... FORMAT` that is about to be
/// proposed to Multi-Raft as `ApplyLocalHttpWrite` (`TRA-62`). It resolves the table exactly as
/// `handle_clickhouse_http` does at apply time and returns `InvalidArgument` when it is missing on
/// the leader, so the write never enters the Raft log:
/// - a typo or a table missing on every replica never makes every follower halt;
/// - a leader that lacks a table its followers have never commits rows the client was told failed.
///
/// The rejection is `InvalidArgument`, never `NotFound`: the propose RPC carries `NotFound` as
/// HTTP 404, which `ShardLeaderRouter` treats as "shard not hosted on this replica" and retries on
/// every replica until the proposal deadline, so the client would wait out the whole timeout and
/// then get a retryable 503 instead of this deterministic client error (HTTP 400).
///
/// A request it cannot recognise as such an insert (other SQL, a compressed body, an invalid
/// database name) returns `Ok(())`, and the apply-time handler stays authoritative.
pub(crate) fn precheck_clickhouse_http_insert_target(
    db: &TrajectDb,
    req: &HttpRequest,
) -> crate::error::Result<()> {
    use crate::error::DbError;
    if req.method != "POST" || req.headers.contains_key("content-encoding") {
        return Ok(());
    }
    let Ok((active_db, _)) = resolve_clickhouse_http_database(req) else {
        return Ok(());
    };
    let q_param = parse_query_param(&req.query, "query").unwrap_or_default();
    let Some(parsed) = parse_clickhouse_http_insert(&q_param, &req.body) else {
        return Ok(());
    };
    let (resolved, target) =
        resolve_clickhouse_http_insert_target(db, &parsed.target, &parsed.table_name);
    let (database, _) = crate::query::namespace::split_name(&parsed.raw_target, &active_db);
    if resolved.is_none() || db.custom_tables().check_table_database(&target, database).is_err() {
        return Err(DbError::InvalidArgument(format!(
            "Code: {}. DB::Exception: Table {} does not exist in database {database}",
            crate::server::clickhouse_tcp::CH_ERR_UNKNOWN_TABLE,
            parsed.raw_target
        )));
    }
    Ok(())
}

fn format_ch_http_json_cell(v: &JsonValue, col_type: Option<&str>) -> JsonValue {
    if let JsonValue::Bool(b) = v
        && col_type.is_some_and(|t| t.eq_ignore_ascii_case("UInt8"))
    {
        return JsonValue::Int(i64::from(*b));
    }
    sanitize_public_json(v).into_owned()
}

fn format_clickhouse_tsv_rows(rows: &[Vec<JsonValue>], col_types: &[String], out: &mut String) {
    for r in rows {
        let line: Vec<String> = r
            .iter()
            .enumerate()
            .map(|(idx, v)| match v {
                JsonValue::Null => "\\N".into(),
                JsonValue::String(s) => escape_clickhouse_tsv(s),
                JsonValue::Int(i) => i.to_string(),
                JsonValue::Float(f) => format!("{f}"),
                JsonValue::Bool(b) => {
                    if col_types
                        .get(idx)
                        .is_some_and(|t| t.eq_ignore_ascii_case("UInt8"))
                    {
                        if *b { "1".into() } else { "0".into() }
                    } else {
                        b.to_string()
                    }
                }
                other => {
                    escape_clickhouse_tsv(&sanitize_public_json(other).to_canonical_string())
                }
            })
            .collect();
        out.push_str(&line.join("\t"));
        out.push('\n');
    }
}

fn handle_clickhouse_http(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    use crate::server::clickhouse_tcp::{
        CH_ERR_ACCESS_DENIED, CH_ERR_BAD_ARGUMENTS, CH_ERR_CORRUPTED_DATA,
        CH_ERR_MEMORY_LIMIT_EXCEEDED, CH_ERR_QUERY_PARAMETER_MISSING, CH_ERR_SYNTAX_ERROR,
        CH_ERR_TOO_MANY_SIMULTANEOUS_QUERIES, CH_ERR_UNKNOWN_TABLE,
    };

    let role = principal.resolved_role.as_deref();
    let can_write = principal.can_write;
    let query_id = resolve_clickhouse_query_id(req);
    let default_format = resolve_clickhouse_default_format(req);
    let default_fmt_canon = canonical_clickhouse_format_name(&default_format).unwrap_or("TabSeparated");

    let (active_db, has_explicit_db) = match resolve_clickhouse_http_database(req) {
        Ok(v) => v,
        Err(msg) => {
            return clickhouse_http_error(
                400,
                CH_HTTP_ERR_UNKNOWN_DATABASE,
                &msg,
                &query_id,
                default_fmt_canon,
            );
        }
    };

    // Live `HttpServer` transparently decompresses `Content-Encoding: gzip|deflate|zstd` and
    // strips the header before dispatch; also support direct in-process `handle_request` calls.
    let body_cow: std::borrow::Cow<'_, [u8]> = if let Some(ce) = req.headers.get("content-encoding")
    {
        match crate::server::http::decompress_http_request_body(
            &req.body,
            ce,
            crate::server::http::MAX_DECOMPRESSED_HTTP_BODY_BYTES,
        ) {
            Ok(decompressed) => std::borrow::Cow::Owned(decompressed),
            Err((status, msg)) => {
                let code = match status {
                    413 => CH_ERR_MEMORY_LIMIT_EXCEEDED,
                    415 => CH_ERR_BAD_ARGUMENTS,
                    _ => CH_ERR_CORRUPTED_DATA,
                };
                return clickhouse_http_error(status, code, &msg, &query_id, default_fmt_canon);
            }
        }
    } else {
        std::borrow::Cow::Borrowed(&req.body)
    };
    let body_bytes: &[u8] = body_cow.as_ref();

    let q_param = parse_query_param(&req.query, "query").unwrap_or_default();

    // Fast-path: ClickHouse `INSERT INTO <table> [(cols...)] FORMAT Native | JSONEachRow`
    // Parsed on raw bytes (stripping leading `/* ... */` and `-- ...` SQL comments) BEFORE
    // UTF-8 string conversion so binary `FORMAT Native` framing is preserved for the Native
    // column decoder (which rejects non-UTF-8 `String` / `FixedString` values fail-closed).
    if req.method == "POST"
        && let Some(parsed_insert) = parse_clickhouse_http_insert(&q_param, body_bytes)
    {
        let ins_fmt_name = match parsed_insert.format {
            ClickHouseHttpInsertFormat::Native => "Native",
            ClickHouseHttpInsertFormat::JsonEachRow => "JSONEachRow",
        };
        let resource = format!(
            "INSERT INTO {} FORMAT {ins_fmt_name}",
            parsed_insert.table_name
        );
        let record_insert_outcome = |status: u16| {
            let outcome = match status {
                200..=299 => "allow",
                403 => "deny",
                _ => "error",
            };
            crate::engine::audit::AuditLabels::current(None, None).record(
                db,
                "sql.query",
                &resource,
                outcome,
                false,
            );
        };
        if db.is_read_only() || request_is_read_only(req) {
            let msg = if request_is_read_only(req) && !db.is_read_only() {
                "read-only request: write and DDL statements are not permitted"
            } else {
                "read-only replica: writes are not permitted"
            };
            record_insert_outcome(403);
            return clickhouse_http_error(
                403,
                CH_ERR_ACCESS_DENIED,
                msg,
                &query_id,
                ins_fmt_name,
            );
        }
        if !can_write {
            record_insert_outcome(403);
            return clickhouse_http_error(
                403,
                CH_ERR_ACCESS_DENIED,
                "forbidden: role lacks write privileges",
                &query_id,
                ins_fmt_name,
            );
        }
        if has_explicit_db
            && !active_db.eq_ignore_ascii_case("default")
            && !active_db.eq_ignore_ascii_case("system")
            && !db
                .list_databases()
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&active_db))
        {
            return clickhouse_http_error(
                404,
                CH_HTTP_ERR_UNKNOWN_DATABASE,
                &format!("Database '{active_db}' does not exist"),
                &query_id,
                ins_fmt_name,
            );
        }

        let target_low = parsed_insert.target;
        let table_name = parsed_insert.table_name;
        let raw_target = parsed_insert.raw_target;
        let (resolved_target, target) =
            resolve_clickhouse_http_insert_target(db, &target_low, &table_name);

        let (database, _) = crate::query::namespace::split_name(&raw_target, &active_db);
        let Some(insert_target) = resolved_target.filter(|_| {
            db.custom_tables().check_table_database(&target, database).is_ok()
        }) else {
            return clickhouse_http_error(
                400,
                CH_ERR_UNKNOWN_TABLE,
                &format!("Table {raw_target} does not exist in database {database} for {ins_fmt_name} insert"),
                &query_id,
                ins_fmt_name,
            );
        };

        // Enforce WRITE on spans and the replica guard before decoding
        // ClickHouse Native binary blocks or parsing JSONEachRow payloads!
        if matches!(insert_target, ClickHouseHttpInsertTarget::Spans)
            && let Err(e) = db.check_span_write_rbac(role)
        {
            let (status, code) = map_db_error_to_clickhouse_http(&e);
            record_insert_outcome(status);
            return clickhouse_http_error(
                status,
                code,
                &e.to_string(),
                &query_id,
                ins_fmt_name,
            );
        }

        let table_gen = db.table_idempotency_generation(&target);
        let idemp_ck = req
            .headers
            .get("idempotency-key")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .map(|k| {
                format!(
                    "{}|POST|/ch-insert/{target}|g{table_gen}|{k}",
                    role.unwrap_or("_")
                )
            });
        if let Some(ref ck) = idemp_ck {
            match db.begin_idempotency(ck) {
                IdempCheck::Replay(cached) => {
                    return with_clickhouse_http_headers(
                        HttpResponse::bytes(cached.status, cached.content_type, cached.body),
                        &query_id,
                        ins_fmt_name,
                        ClickHouseHttpSummary::default(),
                        None,
                    )
                    .with_header("X-Idempotency-Replayed", "true");
                }
                IdempCheck::InFlight => {
                    return clickhouse_http_error(
                        409,
                        CH_ERR_TOO_MANY_SIMULTANEOUS_QUERIES,
                        "ClickHouse INSERT already in flight",
                        &query_id,
                        ins_fmt_name,
                    )
                    .with_header("Retry-After", "1");
                }
                IdempCheck::Proceed => {}
            }
        }

        if let Err(e) = db.require_audit_intent(Some(&principal.actor), &resource) {
            if let Some(ref ck) = idemp_ck {
                db.finish_idempotency(ck, None);
            }
            return clickhouse_http_error(
                500,
                CH_ERR_BAD_ARGUMENTS,
                &e.to_string(),
                &query_id,
                ins_fmt_name,
            );
        }

        let finish_ok_insert = |written_rows: usize, written_bytes: usize| {
            let resp = with_clickhouse_http_headers(
                HttpResponse::bytes(
                    200,
                    "text/plain; charset=utf-8",
                    format!("OK {written_rows}\n").into_bytes(),
                ),
                &query_id,
                ins_fmt_name,
                ClickHouseHttpSummary {
                    read_rows: written_rows,
                    read_bytes: written_bytes,
                    written_rows,
                    written_bytes,
                    total_rows_to_read: 0,
                    result_rows: 0,
                    result_bytes: 0,
                },
                None,
            );
            if let Some(ref ck) = idemp_ck {
                db.finish_idempotency(
                    ck,
                    Some(CachedIdempResponse {
                        status: resp.status,
                        content_type: resp.content_type,
                        body: resp.body.clone(),
                    }),
                );
            }
            resp
        };

        let insert = || match parsed_insert.format {
            ClickHouseHttpInsertFormat::Native => {
                let payload_len = parsed_insert.payload_bytes.len();
                let (decoded_cols, mut decoded_rows) = match crate::server::clickhouse_tcp::decode_http_native_blocks(
                    parsed_insert.payload_bytes,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(ref ck) = idemp_ck {
                            db.finish_idempotency(ck, None);
                        }
                        return clickhouse_mapped_db_error(&e, &query_id, ins_fmt_name);
                    }
                };
                remap_native_rows_to_explicit_cols(
                    &decoded_cols,
                    &parsed_insert.explicit_cols,
                    &mut decoded_rows,
                );
                for row_map in &mut decoded_rows {
                    strip_spoofed_internal_raw_id_attrs_map(row_map);
                }
                let count = decoded_rows.len();

                match insert_target {
                    ClickHouseHttpInsertTarget::Spans => {
                        let span_exts = db.builtin_table_extensions("spans");
                        let can_move_native = span_exts.iter().all(|e| {
                            e.cleared_before_ns.is_none()
                                && e.attr_key.eq_ignore_ascii_case(&e.name)
                        });
                        let has_attrs_extra_ext = span_exts
                            .iter()
                            .any(|e| e.name.eq_ignore_ascii_case("attributes_extra"));
                        let mut spans = Vec::with_capacity(count);
                        for row_map in decoded_rows {
                            let mut v = JsonValue::Object(row_map);
                            let mut sp = match if can_move_native {
                                Span::from_json_owned_fast(&mut v, has_attrs_extra_ext)
                            } else {
                                Span::from_json(&v)
                            } {
                                Ok(s) => s,
                                Err(e) => {
                                    if let Some(ref ck) = idemp_ck {
                                        db.finish_idempotency(ck, None);
                                    }
                                    return clickhouse_write_db_error(
                                        &e,
                                        400,
                                        CH_ERR_SYNTAX_ERROR,
                                        &query_id,
                                        ins_fmt_name,
                                    );
                                }
                            };
                            if can_move_native {
                                apply_span_builtin_extensions_with_exts_mut(
                                    &span_exts,
                                    &mut v,
                                    &mut sp,
                                    has_attrs_extra_ext,
                                );
                            } else {
                                apply_span_builtin_extensions_with_exts(&span_exts, &v, &mut sp);
                            }
                            spans.push(sp);
                        }
                        if let Err(msg) = check_span_write_rls_scope(db, principal, &mut spans) {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            return clickhouse_http_error(
                                403,
                                CH_ERR_ACCESS_DENIED,
                                &msg,
                                &query_id,
                                ins_fmt_name,
                            );
                        }
                        let has_lww = spans.iter().any(|sp| {
                            sp.attributes.contains_key("_version")
                                || sp.attributes.contains_key("_peerdb_version")
                                || sp.attributes.contains_key("is_deleted")
                                || sp.attributes.contains_key("_peerdb_is_deleted")
                        });
                        let ch_lww_role = if principal.is_superuser {
                            None
                        } else {
                            principal.resolved_role.as_deref()
                        };
                        let ingest_res = if has_lww {
                            db.ingest_spans_lww_as_role(spans, ch_lww_role).map(|_| ())
                        } else {
                            db.ingest_spans(spans).map(|_| ())
                        };
                        match ingest_res {
                            Ok(()) => finish_ok_insert(count, payload_len),
                            Err(e) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_mapped_db_error(&e, &query_id, ins_fmt_name)
                            }
                        }
                    }
                    ClickHouseHttpInsertTarget::CustomTable => {
                        if let Err(msg) = validate_custom_row_write_scope(
                            db,
                            principal,
                            &target,
                            &mut decoded_rows,
                        ) {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            return clickhouse_http_error(
                                403,
                                CH_ERR_ACCESS_DENIED,
                                &msg,
                                &query_id,
                                ins_fmt_name,
                            );
                        }
                        match db.insert_custom_rows_as_role_in(
                            &target, Some(database), decoded_rows, role,
                        ) {
                            Ok(_) => finish_ok_insert(count, payload_len),
                            Err(crate::error::DbError::PermissionDenied(msg)) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_http_error(
                                    403,
                                    CH_ERR_ACCESS_DENIED,
                                    &msg,
                                    &query_id,
                                    ins_fmt_name,
                                )
                            }
                            Err(e) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_write_db_error(
                                    &e,
                                    400,
                                    CH_ERR_SYNTAX_ERROR,
                                    &query_id,
                                    ins_fmt_name,
                                )
                            }
                        }
                    }
                    ClickHouseHttpInsertTarget::Dictionary => {
                        use crate::storage::dictionaries::DictValue;
                        if let Err(msg) = validate_dictionary_write_scope(
                            db,
                            principal,
                            &target,
                            &mut decoded_rows,
                        ) {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            return clickhouse_http_error(
                                403,
                                CH_ERR_ACCESS_DENIED,
                                &msg,
                                &query_id,
                                ins_fmt_name,
                            );
                        }
                        let dict_rows: Vec<BTreeMap<String, DictValue>> = decoded_rows
                            .into_iter()
                            .map(|map| {
                                map.into_iter()
                                    .map(|(k, val)| (k, DictValue::from_json(&val)))
                                    .collect()
                            })
                            .collect();
                        match db.dictionaries().upsert_rows(&target, dict_rows) {
                            Ok(_) => finish_ok_insert(count, payload_len),
                            Err(e) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_write_db_error(
                                    &e,
                                    400,
                                    CH_ERR_SYNTAX_ERROR,
                                    &query_id,
                                    ins_fmt_name,
                                )
                            }
                        }
                    }
                    ClickHouseHttpInsertTarget::Scores => {
                        let mut rows_json: Vec<JsonValue> = decoded_rows
                            .into_iter()
                            .map(JsonValue::Object)
                            .collect();
                        apply_score_builtin_extensions(db, &mut rows_json);
                        match db.ingest_score_json_as_role(&rows_json, role) {
                            Ok(_) => finish_ok_insert(count, payload_len),
                            Err(crate::error::DbError::PermissionDenied(msg)) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_http_error(
                                    403,
                                    CH_ERR_ACCESS_DENIED,
                                    &msg,
                                    &query_id,
                                    ins_fmt_name,
                                )
                            }
                            Err(e) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_write_db_error(
                                    &e,
                                    400,
                                    CH_ERR_SYNTAX_ERROR,
                                    &query_id,
                                    ins_fmt_name,
                                )
                            }
                        }
                    }
                }
            }
            ClickHouseHttpInsertFormat::JsonEachRow => {
                let body_ndjson = match std::str::from_utf8(parsed_insert.payload_bytes) {
                    Ok(s) => s.trim(),
                    Err(e) => {
                        if let Some(ref ck) = idemp_ck {
                            db.finish_idempotency(ck, None);
                        }
                        return clickhouse_http_error(
                            400,
                            CH_HTTP_ERR_CANNOT_PARSE,
                            &format!("JSONEachRow body is not valid UTF-8: {e}"),
                            &query_id,
                            ins_fmt_name,
                        );
                    }
                };
                let combined_ndjson: std::borrow::Cow<'_, str> =
                    match parsed_insert.inline_ndjson.as_deref() {
                        None => std::borrow::Cow::Borrowed(body_ndjson),
                        Some(trailing) if body_ndjson.is_empty() => {
                            std::borrow::Cow::Owned(trailing.to_string())
                        }
                        Some(trailing) => {
                            std::borrow::Cow::Owned(format!("{trailing}\n{body_ndjson}"))
                        }
                    };
                let ndjson_part = combined_ndjson.as_ref();
                let written_bytes = ndjson_part.len();
                let non_empty_lines: Vec<(usize, &str)> = ndjson_part
                    .lines()
                    .enumerate()
                    .filter_map(|(lineno, line)| {
                        let l = line.trim();
                        if l.is_empty() {
                            None
                        } else {
                            Some((lineno, l))
                        }
                    })
                    .collect();
                let count = non_empty_lines.len();
                let use_parallel_ndjson = count >= 2 && ndjson_part.len() >= 128 * 1024;
                match insert_target {
                    ClickHouseHttpInsertTarget::Spans => {
                        let span_exts = db.builtin_table_extensions("spans");
                        let can_move_native = span_exts.iter().all(|e| {
                            e.cleared_before_ns.is_none()
                                && e.attr_key.eq_ignore_ascii_case(&e.name)
                        });
                        let has_attrs_extra_ext = span_exts
                            .iter()
                            .any(|e| e.name.eq_ignore_ascii_case("attributes_extra"));
                        let parse_one =
                            |lineno: usize, l: &str| -> std::result::Result<Span, (u16, i32, String)> {
                                let mut v = json::parse(l).map_err(|e| {
                                    (
                                        400u16,
                                        CH_HTTP_ERR_CANNOT_PARSE,
                                        format!("JSONEachRow line {}: {e}", lineno + 1),
                                    )
                                })?;
                                strip_spoofed_internal_raw_id_attrs(&mut v);
                                let mut sp = if can_move_native {
                                    Span::from_json_owned_fast(&mut v, has_attrs_extra_ext)
                                } else {
                                    Span::from_json(&v)
                                }
                                .map_err(|e| (400u16, CH_ERR_SYNTAX_ERROR, e.to_string()))?;
                                if can_move_native {
                                    apply_span_builtin_extensions_with_exts_mut(
                                        &span_exts,
                                        &mut v,
                                        &mut sp,
                                        has_attrs_extra_ext,
                                    );
                                } else {
                                    apply_span_builtin_extensions_with_exts(
                                        &span_exts,
                                        &v,
                                        &mut sp,
                                    );
                                }
                                Ok(sp)
                            };
                        let parsed_res: std::result::Result<Vec<Span>, (u16, i32, String)> =
                            if use_parallel_ndjson {
                                let workers = std::thread::available_parallelism()
                                    .map(|n| n.get())
                                    .unwrap_or(4)
                                    .clamp(2, 16)
                                    .min(count / 2);
                                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                                let failed = std::sync::atomic::AtomicBool::new(false);
                                let lines_ref = &non_empty_lines;
                                let next_ref = &next_idx;
                                let failed_ref = &failed;
                                let parse_ref = &parse_one;
                                std::thread::scope(|scope| {
                                    let mut handles = Vec::with_capacity(workers);
                                    for _ in 0..workers {
                                        handles.push(scope.spawn(
                                            move || -> std::result::Result<
                                                Vec<(usize, Span)>,
                                                (u16, i32, String),
                                            > {
                                                let mut local = Vec::new();
                                                while !failed_ref
                                                    .load(std::sync::atomic::Ordering::Relaxed)
                                                {
                                                    let idx = next_ref.fetch_add(
                                                        1,
                                                        std::sync::atomic::Ordering::Relaxed,
                                                    );
                                                    if idx >= lines_ref.len() {
                                                        break;
                                                    }
                                                    let (lineno, l) = lines_ref[idx];
                                                    match parse_ref(lineno, l) {
                                                        Ok(sp) => local.push((idx, sp)),
                                                        Err(e) => {
                                                            failed_ref.store(
                                                                true,
                                                                std::sync::atomic::Ordering::Relaxed,
                                                            );
                                                            return Err(e);
                                                        }
                                                    }
                                                }
                                                Ok(local)
                                            },
                                        ));
                                    }
                                    let mut ordered: Vec<Option<Span>> =
                                        (0..count).map(|_| None).collect();
                                    for h in handles {
                                        let part = h.join().map_err(|_| {
                                            (
                                                500u16,
                                                CH_HTTP_ERR_INTERNAL_PANIC,
                                                "parallel JSONEachRow parser panicked".to_string(),
                                            )
                                        })??;
                                        for (idx, sp) in part {
                                            ordered[idx] = Some(sp);
                                        }
                                    }
                                    Ok(ordered.into_iter().flatten().collect())
                                })
                            } else {
                                (|| {
                                    let mut out = Vec::with_capacity(count);
                                    for &(lineno, l) in &non_empty_lines {
                                        out.push(parse_one(lineno, l)?);
                                    }
                                    Ok(out)
                                })()
                            };
                        let mut spans = match parsed_res {
                            Ok(s) => s,
                            Err((status, code, msg)) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                return clickhouse_http_error(
                                    status,
                                    code,
                                    &msg,
                                    &query_id,
                                    ins_fmt_name,
                                );
                            }
                        };
                        if let Err(msg) = check_span_write_rls_scope(db, principal, &mut spans) {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            return clickhouse_http_error(
                                403,
                                CH_ERR_ACCESS_DENIED,
                                &msg,
                                &query_id,
                                ins_fmt_name,
                            );
                        }
                        let has_lww = spans.iter().any(|sp| {
                            sp.attributes.contains_key("_version")
                                || sp.attributes.contains_key("_peerdb_version")
                                || sp.attributes.contains_key("is_deleted")
                                || sp.attributes.contains_key("_peerdb_is_deleted")
                        });
                        let ch_lww_role = if principal.is_superuser {
                            None
                        } else {
                            principal.resolved_role.as_deref()
                        };
                        let ingest_res = if has_lww {
                            db.ingest_spans_lww_as_role(spans, ch_lww_role).map(|_| ())
                        } else {
                            db.ingest_spans(spans).map(|_| ())
                        };
                        match ingest_res {
                            Ok(()) => finish_ok_insert(count, written_bytes),
                            Err(e) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_mapped_db_error(&e, &query_id, ins_fmt_name)
                            }
                        }
                    }
                    ClickHouseHttpInsertTarget::CustomTable => {
                        let cut = db.mv_catalog().source_write(
                            &crate::storage::materialized_views::MvSourceTable::Custom(target.clone()),
                        );
                        let can_use_columnar_fast = cut.is_ok()
                            && count > 0
                            && (role.is_none() || principal.is_superuser)
                            && !db.is_stateless_s3()
                            && !db.mv_catalog().has_custom_mvs(&target);
                        if can_use_columnar_fast {
                            match db
                                .custom_tables()
                                .insert_json_each_row_columnar(&target, ndjson_part.as_bytes())
                            {
                                Ok(Some(inserted)) => {
                                    if let Ok(inner) = db.inner.read() {
                                        inner
                                            .data_generation
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    }
                                    return finish_ok_insert(inserted, written_bytes);
                                }
                                Ok(None) => {}
                                Err(crate::error::DbError::InvalidArgument(msg)) => {
                                    if let Some(ref ck) = idemp_ck {
                                        db.finish_idempotency(ck, None);
                                    }
                                    return clickhouse_http_error(
                                        400,
                                        CH_HTTP_ERR_CANNOT_PARSE,
                                        &msg,
                                        &query_id,
                                        ins_fmt_name,
                                    )
                                    .with_header("X-TrajectDB-Error-Class", "deterministic_client");
                                }
                                Err(e) => {
                                    if let Some(ref ck) = idemp_ck {
                                        db.finish_idempotency(ck, None);
                                    }
                                    return clickhouse_write_db_error(
                                        &e,
                                        400,
                                        CH_ERR_SYNTAX_ERROR,
                                        &query_id,
                                        ins_fmt_name,
                                    );
                                }
                            }
                        }

                        drop(cut);
                        let parse_custom_slice = |slice: &[(usize, &str)]| -> std::result::Result<
                            Vec<BTreeMap<String, JsonValue>>,
                            (u16, i32, String),
                        > {
                            let mut out = Vec::with_capacity(slice.len());
                            for &(lineno, l) in slice {
                                let mut v = json::parse(l).map_err(|e| {
                                    (
                                        400u16,
                                        CH_HTTP_ERR_CANNOT_PARSE,
                                        format!("JSONEachRow line {}: {e}", lineno + 1),
                                    )
                                })?;
                                strip_spoofed_internal_raw_id_attrs(&mut v);
                                match v {
                                    JsonValue::Object(map) => out.push(map),
                                    _ => {
                                        return Err((
                                            400u16,
                                            CH_HTTP_ERR_CANNOT_PARSE,
                                            format!(
                                                "JSONEachRow line {} must be a JSON object",
                                                lineno + 1
                                            ),
                                        ));
                                    }
                                }
                            }
                            Ok(out)
                        };
                        let parsed_res = if use_parallel_ndjson {
                            let workers = std::thread::available_parallelism()
                                .map(|n| n.get())
                                .unwrap_or(4)
                                .clamp(2, 8)
                                .min(count / 2);
                            let chunk_sz = count.div_ceil(workers);
                            std::thread::scope(|scope| {
                                let mut handles = Vec::with_capacity(workers);
                                for ch in non_empty_lines.chunks(chunk_sz) {
                                    handles.push(scope.spawn(|| parse_custom_slice(ch)));
                                }
                                let mut all = Vec::with_capacity(count);
                                for h in handles {
                                    let part = h.join().map_err(|_| {
                                        (
                                            500u16,
                                            CH_HTTP_ERR_INTERNAL_PANIC,
                                            "parallel JSONEachRow parser panicked".to_string(),
                                        )
                                    })??;
                                    all.extend(part);
                                }
                                Ok(all)
                            })
                        } else {
                            parse_custom_slice(&non_empty_lines)
                        };
                        let mut custom_rows = match parsed_res {
                            Ok(rows) => rows,
                            Err((status, code, msg)) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                return clickhouse_http_error(
                                    status,
                                    code,
                                    &msg,
                                    &query_id,
                                    ins_fmt_name,
                                );
                            }
                        };
                        if let Err(msg) = validate_custom_row_write_scope(
                            db,
                            principal,
                            &target,
                            &mut custom_rows,
                        ) {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            return clickhouse_http_error(
                                403,
                                CH_ERR_ACCESS_DENIED,
                                &msg,
                                &query_id,
                                ins_fmt_name,
                            );
                        }
                        match db.insert_custom_rows_as_role_in(
                            &target, Some(database), custom_rows, role,
                        ) {
                            Ok(_) => finish_ok_insert(count, written_bytes),
                            Err(crate::error::DbError::PermissionDenied(msg)) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_http_error(
                                    403,
                                    CH_ERR_ACCESS_DENIED,
                                    &msg,
                                    &query_id,
                                    ins_fmt_name,
                                )
                            }
                            Err(e) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_write_db_error(
                                    &e,
                                    400,
                                    CH_ERR_SYNTAX_ERROR,
                                    &query_id,
                                    ins_fmt_name,
                                )
                            }
                        }
                    }
                    ClickHouseHttpInsertTarget::Dictionary => {
                        use crate::storage::dictionaries::DictValue;
                        let mut raw_objs = Vec::with_capacity(count);
                        for &(lineno, l) in &non_empty_lines {
                            let mut v = match json::parse(l) {
                                Ok(v) => v,
                                Err(e) => {
                                    if let Some(ref ck) = idemp_ck {
                                        db.finish_idempotency(ck, None);
                                    }
                                    return clickhouse_http_error(
                                        400,
                                        CH_HTTP_ERR_CANNOT_PARSE,
                                        &format!("JSONEachRow line {}: {e}", lineno + 1),
                                        &query_id,
                                        ins_fmt_name,
                                    );
                                }
                            };
                            strip_spoofed_internal_raw_id_attrs(&mut v);
                            match v {
                                JsonValue::Object(map) => raw_objs.push(map),
                                _ => {
                                    if let Some(ref ck) = idemp_ck {
                                        db.finish_idempotency(ck, None);
                                    }
                                    return clickhouse_http_error(
                                        400,
                                        CH_HTTP_ERR_CANNOT_PARSE,
                                        &format!(
                                            "JSONEachRow line {} must be a JSON object",
                                            lineno + 1
                                        ),
                                        &query_id,
                                        ins_fmt_name,
                                    );
                                }
                            }
                        }
                        if let Err(msg) = validate_dictionary_write_scope(
                            db,
                            principal,
                            &target,
                            &mut raw_objs,
                        ) {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            return clickhouse_http_error(
                                403,
                                CH_ERR_ACCESS_DENIED,
                                &msg,
                                &query_id,
                                ins_fmt_name,
                            );
                        }
                        let dict_rows: Vec<BTreeMap<String, DictValue>> = raw_objs
                            .into_iter()
                            .map(|map| {
                                map.into_iter()
                                    .map(|(k, val)| (k, DictValue::from_json(&val)))
                                    .collect()
                            })
                            .collect();
                        match db.dictionaries().upsert_rows(&target, dict_rows) {
                            Ok(_) => finish_ok_insert(count, written_bytes),
                            Err(e) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_write_db_error(
                                    &e,
                                    400,
                                    CH_ERR_SYNTAX_ERROR,
                                    &query_id,
                                    ins_fmt_name,
                                )
                            }
                        }
                    }
                    ClickHouseHttpInsertTarget::Scores => {
                        let mut rows_json = Vec::with_capacity(count);
                        for &(lineno, l) in &non_empty_lines {
                            match json::parse(l) {
                                Ok(mut v) => {
                                    strip_spoofed_internal_raw_id_attrs(&mut v);
                                    rows_json.push(v);
                                }
                                Err(e) => {
                                    if let Some(ref ck) = idemp_ck {
                                        db.finish_idempotency(ck, None);
                                    }
                                    return clickhouse_http_error(
                                        400,
                                        CH_HTTP_ERR_CANNOT_PARSE,
                                        &format!("JSONEachRow line {}: {e}", lineno + 1),
                                        &query_id,
                                        ins_fmt_name,
                                    );
                                }
                            }
                        }
                        apply_score_builtin_extensions(db, &mut rows_json);
                        match db.ingest_score_json_as_role(&rows_json, role) {
                            Ok(_) => finish_ok_insert(count, written_bytes),
                            Err(crate::error::DbError::PermissionDenied(msg)) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_http_error(
                                    403,
                                    CH_ERR_ACCESS_DENIED,
                                    &msg,
                                    &query_id,
                                    ins_fmt_name,
                                )
                            }
                            Err(e) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                clickhouse_write_db_error(
                                    &e,
                                    400,
                                    CH_ERR_SYNTAX_ERROR,
                                    &query_id,
                                    ins_fmt_name,
                                )
                            }
                        }
                    }
                }
            }
        };
        let response = insert();
        record_insert_outcome(response.status);
        return response;
    }

    let body_str = match std::str::from_utf8(body_bytes) {
        Ok(s) => s,
        Err(e) => {
            return clickhouse_http_error(
                400,
                CH_ERR_SYNTAX_ERROR,
                &format!("SQL body is not valid UTF-8: {e}"),
                &query_id,
                default_fmt_canon,
            );
        }
    };

    let mut sql = q_param;
    if !body_bytes.is_empty() {
        let trimmed = body_str.trim();
        if !trimmed.is_empty() {
            if sql.is_empty() {
                sql = trimmed.to_string();
            } else {
                sql.push(' ');
                sql.push_str(trimmed);
            }
        }
    }
    let mut format = default_format;

    // Strip optional trailing `FORMAT <fmt>` / `SETTINGS ...` / comments BEFORE substituting params!
    let (stripped_sql, trailing_fmt) = strip_trailing_clickhouse_format(&sql);
    sql = stripped_sql;
    if let Some(tf) = trailing_fmt {
        format = tf;
    }
    let Some(canon_fmt) = canonical_clickhouse_format_name(&format) else {
        return clickhouse_http_error(
            400,
            crate::server::ch_http_format::CH_ERR_UNKNOWN_FORMAT,
            &crate::server::ch_http_format::unknown_format_message(&format),
            &query_id,
            "TabSeparated",
        );
    };

    if strip_leading_sql_comments_str(&sql).trim().is_empty() {
        return clickhouse_http_error(
            400,
            CH_ERR_SYNTAX_ERROR,
            "empty ClickHouse HTTP query",
            &query_id,
            canon_fmt,
        );
    }

    // Per ClickHouse HTTP protocol security: HTTP GET MUST ONLY run read-only queries so simple
    // cross-origin navigations/loads cannot execute DROP/INSERT/CREATE/ALTER/DELETE/BACKUP!
    if req.method == "GET" && !request_is_read_only(req) && !is_clickhouse_get_readonly_sql(&sql) {
        return clickhouse_http_error(
            405,
            CH_ERR_ACCESS_DENIED,
            "HTTP GET queries are read-only; use HTTP POST for state-changing SQL statements",
            &query_id,
            canon_fmt,
        );
    }

    if has_explicit_db
        && !active_db.eq_ignore_ascii_case("default")
        && !active_db.eq_ignore_ascii_case("system")
        && !is_database_ddl_statement(&sql)
        && !db
            .list_databases()
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&active_db))
    {
        return clickhouse_http_error(
            404,
            CH_HTTP_ERR_UNKNOWN_DATABASE,
            &format!("Database '{active_db}' does not exist"),
            &query_id,
            canon_fmt,
        );
    }

    // Rewrite database-scoped SQL template (`qualify_create_table_with_database` &
    // `replace_current_database_calls`) BEFORE substituting user `?param_*` values so user
    // parameter strings (such as `param_a=\` + `param_b=a'database()`) can NEVER be re-scanned
    // or cause quote breakout!
    let ch_params = extract_clickhouse_query_params(&req.query);
    let is_compat_hit = ch_params.is_empty() && try_clickhouse_http_compat_query(&sql, &active_db).is_some();
    let is_bare_show_non_default =
        !active_db.eq_ignore_ascii_case("default") && is_bare_show_tables(&sql);

    if !is_compat_hit && !is_bare_show_non_default {
        if !active_db.eq_ignore_ascii_case("default") {
            let qualified = qualify_create_table_with_database(&sql, &active_db);
            sql = replace_current_database_calls(&qualified, &active_db, true);
        }
        sql = match substitute_clickhouse_params(&sql, &ch_params) {
            Ok(s) => s,
            Err(msg) => {
                return clickhouse_http_error(
                    400,
                    CH_ERR_QUERY_PARAMETER_MISSING,
                    &msg,
                    &query_id,
                    canon_fmt,
                );
            }
        };
    }

    let receipt = match SqlWriteReceipt::begin(
        db,
        req,
        principal,
        &active_db,
        &sql,
        crate::query::lexer::SqlDialect::ClickHouse,
    ) {
        Ok(receipt) => receipt,
        Err(response) => return response,
    };
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout(&sql, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_clickhouse(&query_id, canon_fmt);
    };

    let res = if is_compat_hit
        && let Some(compat_res) = try_clickhouse_http_compat_query(&sql, &active_db)
    {
        compat_res
    } else {
        let exec_sql = if is_bare_show_non_default {
            format!(
                "SELECT name FROM system.tables WHERE database = {}",
                sql_quote_string_literal(&active_db)
            )
        } else {
            sql.clone()
        };
        let exclude_migrated = req
            .headers
            .get("x-trajectdb-exclude-migrated-to")
            .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v))
            .map(std::sync::Arc::new);
        // HTTP `GET /?query=` is strictly read-only (`TRA-52`, matching ClickHouse HTTP semantics):
        // browsers omit `Origin` on no-cors GETs (`<img src=".../?query=...">`), so reject any
        // non-read-only SQL statement on HTTP GET with HTTP 405 Method Not Allowed.
        if req.method == "GET"
            && !request_is_read_only(req)
            && let Ok(stmt) = crate::query::parser::parse_query_with_dialect(
                &exec_sql,
                crate::query::lexer::SqlDialect::ClickHouse,
            )
            && !crate::query::executor::is_read_only_sql_stmt(&stmt)
        {
            return clickhouse_http_error(
                405,
                CH_ERR_ACCESS_DENIED,
                "HTTP GET /?query= is read-only; use POST for mutating SQL statements",
                &query_id,
                canon_fmt,
            );
        }
        let read_only = request_is_read_only(req) || req.method == "GET";
        match db.execute_sql_with_database_role_dialect_filter_and_read_only(
            &exec_sql,
            Some(&active_db),
            principal,
            crate::query::lexer::SqlDialect::ClickHouse,
            exclude_migrated,
            read_only,
        ) {
            Ok(r) => r,
            Err(e) => {
                return clickhouse_mapped_db_error(&e, &query_id, canon_fmt);
            }
        }
    };

    let row_count = res.rows.len();
    let ch_col_types = resolve_clickhouse_col_types(db, &res, Some(&sql));
    let resp = match canon_fmt {
        "Native" => {
            let (cols, row_maps): (Vec<String>, Vec<crate::server::clickhouse_tcp::RowMap>) =
                if res.columns.is_empty() && res.text_output.is_some() {
                    let lines = res
                        .text_output
                        .as_deref()
                        .unwrap_or("")
                        .lines()
                        .map(|l| {
                            let mut rm = crate::server::clickhouse_tcp::RowMap::new();
                            rm.insert("explain".into(), JsonValue::String(l.to_string()));
                            rm
                        })
                        .collect();
                    (vec!["explain".into()], lines)
                } else {
                    let maps = res
                        .rows
                        .iter()
                        .map(|r| {
                            let mut rm = crate::server::clickhouse_tcp::RowMap::new();
                            for (c, v) in res.columns.iter().zip(r.iter()) {
                                rm.insert(c.clone(), sanitize_public_json(v).into_owned());
                            }
                            rm
                        })
                        .collect();
                    (res.columns.clone(), maps)
                };
            let native_bytes =
                crate::server::clickhouse_tcp::encode_http_native_block_with_hints(
                    &cols,
                    &row_maps,
                    &ch_col_types,
                );
            HttpResponse::bytes(200, "application/octet-stream", native_bytes)
        }
        "JSON" => {
            let mut m = BTreeMap::new();
            m.insert("meta".into(), build_clickhouse_meta(db, &res, Some(&sql)));
            m.insert(
                "data".into(),
                JsonValue::Array(
                    res.rows
                        .iter()
                        .map(|r| {
                            let mut rm = BTreeMap::new();
                            for (idx, (c, v)) in res.columns.iter().zip(r.iter()).enumerate() {
                                rm.insert(
                                    c.clone(),
                                    format_ch_http_json_cell(v, ch_col_types.get(idx).map(String::as_str)),
                                );
                            }
                            JsonValue::Object(rm)
                        })
                        .collect(),
                ),
            );
            m.insert("rows".into(), JsonValue::Int(row_count as i64));
            let mut stats = BTreeMap::new();
            stats.insert("elapsed".into(), JsonValue::Float(res.elapsed_ms / 1000.0));
            stats.insert("rows_read".into(), JsonValue::Int(row_count as i64));
            stats.insert("bytes_read".into(), JsonValue::Int(0));
            m.insert("statistics".into(), JsonValue::Object(stats));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        "JSONCompact" => {
            let mut m = BTreeMap::new();
            m.insert("meta".into(), build_clickhouse_meta(db, &res, Some(&sql)));
            m.insert(
                "data".into(),
                JsonValue::Array(
                    res.rows
                        .iter()
                        .map(|r| {
                            JsonValue::Array(
                                r.iter()
                                    .enumerate()
                                    .map(|(idx, v)| {
                                        format_ch_http_json_cell(
                                            v,
                                            ch_col_types.get(idx).map(String::as_str),
                                        )
                                    })
                                    .collect(),
                            )
                        })
                        .collect(),
                ),
            );
            m.insert("rows".into(), JsonValue::Int(row_count as i64));
            let mut stats = BTreeMap::new();
            stats.insert("elapsed".into(), JsonValue::Float(res.elapsed_ms / 1000.0));
            stats.insert("rows_read".into(), JsonValue::Int(row_count as i64));
            stats.insert("bytes_read".into(), JsonValue::Int(0));
            m.insert("statistics".into(), JsonValue::Object(stats));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        "JSONEachRow" => {
            // Stream NDJSON in 256-row HTTP chunks (zero monolithic response buffer!)
            let cols = res.columns;
            let types_owned = ch_col_types.clone();
            let mut rows_iter = res.rows.into_iter();
            let stream = std::iter::from_fn(move || {
                let mut buf = String::new();
                let mut n = 0usize;
                for r in rows_iter.by_ref() {
                    let mut rm = BTreeMap::new();
                    for (idx, (c, v)) in cols.iter().zip(r).enumerate() {
                        rm.insert(
                            c.clone(),
                            format_ch_http_json_cell(&v, types_owned.get(idx).map(String::as_str)),
                        );
                    }
                    buf.push_str(&JsonValue::Object(rm).to_canonical_string());
                    buf.push('\n');
                    n += 1;
                    if n >= 256 {
                        break;
                    }
                }
                if buf.is_empty() {
                    None
                } else {
                    Some(Ok(buf.into_bytes()))
                }
            });
            HttpResponse::chunked(200, "application/x-ndjson; charset=utf-8", Box::new(stream))
        }
        "JSONStringsEachRow" => {
            let cols = res.columns;
            let types_owned = ch_col_types.clone();
            let mut rows_iter = res.rows.into_iter();
            let stream = std::iter::from_fn(move || {
                let mut buf = String::new();
                let mut n = 0usize;
                for r in rows_iter.by_ref() {
                    let sanitized: Vec<JsonValue> = r
                        .iter()
                        .map(|v| sanitize_public_json(v).into_owned())
                        .collect();
                    buf.push_str(&crate::server::ch_http_format::json_strings_row_line(
                        &cols,
                        &sanitized,
                        &types_owned,
                    ));
                    n += 1;
                    if n >= 256 {
                        break;
                    }
                }
                if buf.is_empty() {
                    None
                } else {
                    Some(Ok(buf.into_bytes()))
                }
            });
            HttpResponse::chunked(200, "application/x-ndjson; charset=utf-8", Box::new(stream))
        }
        "JSONEachRowWithNamesAndTypes" => {
            let mut out = String::new();
            if !res.columns.is_empty() {
                let names_arr = JsonValue::Array(
                    res.columns
                        .iter()
                        .map(|c| JsonValue::String(c.clone()))
                        .collect(),
                );
                let types_arr = JsonValue::Array(
                    ch_col_types
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                );
                out.push_str(&names_arr.to_canonical_string());
                out.push('\n');
                out.push_str(&types_arr.to_canonical_string());
                out.push('\n');
            }
            for r in &res.rows {
                let mut rm = BTreeMap::new();
                for (idx, (c, v)) in res.columns.iter().zip(r.iter()).enumerate() {
                    rm.insert(
                        c.clone(),
                        format_ch_http_json_cell(v, ch_col_types.get(idx).map(String::as_str)),
                    );
                }
                out.push_str(&JsonValue::Object(rm).to_canonical_string());
                out.push('\n');
            }
            HttpResponse::bytes(200, "application/x-ndjson; charset=utf-8", out.into_bytes())
        }
        "JSONCompactEachRow" => {
            let mut out = String::new();
            for r in &res.rows {
                let arr = JsonValue::Array(
                    r.iter()
                        .enumerate()
                        .map(|(idx, v)| {
                            format_ch_http_json_cell(v, ch_col_types.get(idx).map(String::as_str))
                        })
                        .collect(),
                );
                out.push_str(&arr.to_canonical_string());
                out.push('\n');
            }
            HttpResponse::bytes(200, "application/x-ndjson; charset=utf-8", out.into_bytes())
        }
        "JSONCompactEachRowWithNames" => {
            let mut out = String::new();
            if !res.columns.is_empty() {
                let names_arr = JsonValue::Array(
                    res.columns
                        .iter()
                        .map(|c| JsonValue::String(c.clone()))
                        .collect(),
                );
                out.push_str(&names_arr.to_canonical_string());
                out.push('\n');
            }
            for r in &res.rows {
                let arr = JsonValue::Array(
                    r.iter()
                        .enumerate()
                        .map(|(idx, v)| {
                            format_ch_http_json_cell(v, ch_col_types.get(idx).map(String::as_str))
                        })
                        .collect(),
                );
                out.push_str(&arr.to_canonical_string());
                out.push('\n');
            }
            HttpResponse::bytes(200, "application/x-ndjson; charset=utf-8", out.into_bytes())
        }
        "JSONCompactEachRowWithNamesAndTypes" => {
            let mut out = String::new();
            if !res.columns.is_empty() {
                let names_arr = JsonValue::Array(
                    res.columns
                        .iter()
                        .map(|c| JsonValue::String(c.clone()))
                        .collect(),
                );
                let types_arr = JsonValue::Array(
                    ch_col_types
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                );
                out.push_str(&names_arr.to_canonical_string());
                out.push('\n');
                out.push_str(&types_arr.to_canonical_string());
                out.push('\n');
            }
            for r in &res.rows {
                let arr = JsonValue::Array(
                    r.iter()
                        .enumerate()
                        .map(|(idx, v)| {
                            format_ch_http_json_cell(v, ch_col_types.get(idx).map(String::as_str))
                        })
                        .collect(),
                );
                out.push_str(&arr.to_canonical_string());
                out.push('\n');
            }
            HttpResponse::bytes(200, "application/x-ndjson; charset=utf-8", out.into_bytes())
        }
        "CSV" | "CSVWithNames" => {
            let mut out = String::new();
            if canon_fmt == "CSVWithNames" {
                out.push_str(
                    &res.columns
                        .iter()
                        .map(|c| crate::security::escape_csv_cell(&JsonValue::String(c.clone())))
                        .collect::<Vec<_>>()
                        .join(","),
                );
                out.push('\n');
            }
            for r in &res.rows {
                out.push_str(
                    &r.iter()
                        .enumerate()
                        .map(|(idx, v)| {
                            let cell = format_ch_http_json_cell(
                                v,
                                ch_col_types.get(idx).map(String::as_str),
                            );
                            crate::security::escape_csv_cell(&cell)
                        })
                        .collect::<Vec<_>>()
                        .join(","),
                );
                out.push('\n');
            }
            HttpResponse::bytes(200, "text/csv; charset=utf-8", out.into_bytes())
        }
        "Pretty" => HttpResponse::bytes(
            200,
            "text/plain; charset=utf-8",
            res.render_ascii().into_bytes(),
        ),
        "TabSeparatedWithNames" => {
            let mut out = String::new();
            if !res.columns.is_empty() {
                out.push_str(
                    &res.columns
                        .iter()
                        .map(|c| escape_clickhouse_tsv(c))
                        .collect::<Vec<_>>()
                        .join("\t"),
                );
                out.push('\n');
            }
            format_clickhouse_tsv_rows(&res.rows, &ch_col_types, &mut out);
            HttpResponse::bytes(
                200,
                "text/tab-separated-values; charset=utf-8",
                out.into_bytes(),
            )
        }
        "TabSeparatedWithNamesAndTypes" => {
            let mut out = String::new();
            if !res.columns.is_empty() {
                out.push_str(
                    &res.columns
                        .iter()
                        .map(|c| escape_clickhouse_tsv(c))
                        .collect::<Vec<_>>()
                        .join("\t"),
                );
                out.push('\n');
                out.push_str(
                    &ch_col_types
                        .iter()
                        .map(|t| escape_clickhouse_tsv(t))
                        .collect::<Vec<_>>()
                        .join("\t"),
                );
                out.push('\n');
            }
            format_clickhouse_tsv_rows(&res.rows, &ch_col_types, &mut out);
            HttpResponse::bytes(
                200,
                "text/tab-separated-values; charset=utf-8",
                out.into_bytes(),
            )
        }
        _ => {
            // TabSeparated (ClickHouse HTTP default!) with proper ClickHouse TSV escaping
            let mut out = String::new();
            format_clickhouse_tsv_rows(&res.rows, &ch_col_types, &mut out);
            HttpResponse::bytes(
                200,
                "text/tab-separated-values; charset=utf-8",
                out.into_bytes(),
            )
        }
    };

    let result_bytes = resp.body.len();
    receipt.finish(with_clickhouse_http_headers(
        resp,
        &query_id,
        canon_fmt,
        ClickHouseHttpSummary {
            read_rows: row_count,
            read_bytes: result_bytes,
            written_rows: 0,
            written_bytes: 0,
            total_rows_to_read: row_count,
            result_rows: row_count,
            result_bytes,
        },
        None,
    ))
}

fn handle_cdc_stream(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let channel = parse_query_param(&req.query, "channel");
    let since_seq = parse_query_param(&req.query, "since_seq")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100);
    let fmt = parse_query_param(&req.query, "format").unwrap_or_else(|| "sse".into());
    // TRA-365: the head header is read under the same bus lock as the page. A second read
    // after the poll could include an event published in between that is not in the page.
    let polled = db.poll_events_checked_with_head(channel.as_deref(), since_seq, limit);
    let (events, page_head_seq) = match polled {
        Ok(Ok(page)) => page,
        Ok(Err(cursor_err)) => {
            use crate::streaming::StreamCursorError;
            let (code_str, gap_hdr, oldest_hdr, head_hdr, dropped_val) = match &cursor_err {
                StreamCursorError::Gap {
                    oldest_seq,
                    head_seq,
                    dropped_count,
                    ..
                } => (
                    "ERR_STREAM_CURSOR_GAP",
                    ("X-TrajectDB-Stream-Gap", "true"),
                    Some(*oldest_seq),
                    *head_seq,
                    Some(*dropped_count),
                ),
                StreamCursorError::StaleReset {
                    head_seq,
                    oldest_seq,
                    ..
                } => (
                    "ERR_STREAM_CURSOR_RESET",
                    ("X-TrajectDB-Stream-Reset", "true"),
                    *oldest_seq,
                    *head_seq,
                    None,
                ),
            };
            let mut m = BTreeMap::new();
            m.insert("error".into(), JsonValue::String(cursor_err.to_string()));
            m.insert("code".into(), JsonValue::String(code_str.into()));
            m.insert("since_seq".into(), JsonValue::Int(since_seq as i64));
            m.insert("head_seq".into(), JsonValue::Int(head_hdr as i64));
            if let Some(o) = oldest_hdr {
                m.insert("oldest_seq".into(), JsonValue::Int(o as i64));
            }
            if let Some(d) = dropped_val {
                m.insert("dropped_count".into(), JsonValue::Int(d as i64));
            }
            let payload_json = JsonValue::Object(m).to_canonical_string();
            let mut resp = if fmt.eq_ignore_ascii_case("json") {
                HttpResponse::json(410, payload_json)
            } else {
                let sse_err = format!("event: error\ndata: {payload_json}\n\n");
                HttpResponse::bytes(410, "text/event-stream; charset=utf-8", sse_err.into_bytes())
            };
            resp = resp
                .with_header(gap_hdr.0, gap_hdr.1)
                .with_header("X-TrajectDB-Stream-Head-Seq", head_hdr.to_string());
            if let Some(o) = oldest_hdr {
                resp = resp.with_header("X-TrajectDB-Stream-Oldest-Seq", o.to_string());
            }
            return resp;
        }
        Err(e) => return HttpResponse::error_json(500, &e.to_string()),
    };
    let head_seq_hdr = page_head_seq.to_string();
    if fmt.eq_ignore_ascii_case("json") {
        let arr = JsonValue::Array(events.iter().map(|e| e.to_json()).collect());
        return HttpResponse::json(200, arr.to_canonical_string())
            .with_header("X-TrajectDB-Stream-Head-Seq", head_seq_hdr);
    }
    let mut sse = String::new();
    for e in events {
        // Sanitize SSE event name against CR/LF event injection!
        let safe_ch: String = e
            .channel
            .chars()
            .filter(|c| *c != '\r' && *c != '\n')
            .collect();
        sse.push_str(&format!(
            "id: {}\nevent: {}\ndata: {}\n\n",
            e.seq_id,
            safe_ch,
            e.to_json().to_canonical_string()
        ));
    }
    HttpResponse::bytes(200, "text/event-stream; charset=utf-8", sse.into_bytes())
        .with_header("X-TrajectDB-Stream-Head-Seq", head_seq_hdr)
}

fn handle_wal_replication(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let from_lsn = parse_query_param(&req.query, "from_lsn")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1000);
    let entries = match db.wal_entries_since(from_lsn, limit) {
        Ok(e) => e,
        Err(e) => return HttpResponse::error_json(500, &e.to_string()),
    };
    let mut out = BTreeMap::new();
    out.insert("from_lsn".into(), JsonValue::Int(from_lsn as i64));
    out.insert("count".into(), JsonValue::Int(entries.len() as i64));
    out.insert(
        "entries".into(),
        JsonValue::Array(
            entries
                .into_iter()
                .map(|e| {
                    let mut m = BTreeMap::new();
                    m.insert("lsn".into(), JsonValue::Int(e.lsn as i64));
                    m.insert("type".into(), JsonValue::Int(e.record_type as u8 as i64));
                    m.insert(
                        "payload_b64".into(),
                        JsonValue::String(base64::base64_encode(&e.payload)),
                    );
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );
    HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
}

/// Percent-decode a single URL path segment without mapping `+` to space.
fn path_segment_decode(s: &str) -> String {
    percent_decode_bytes(s, false)
}

fn percent_decode_bytes(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(b) = u8::from_str_radix(hex, 16)
                {
                    out.push(b);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn url_decode(s: &str) -> String {
    percent_decode_bytes(s, true)
}

/// Percent-decode an RFC 3986 path segment without mapping `+` to space.
pub(crate) fn url_decode_path_segment(s: &str) -> String {
    percent_decode_bytes(s, false)
}

fn handle_put_dataset(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let ds = match DatasetSnapshot::from_json(&val) {
        Ok(d) => d,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    match db.put_dataset(ds) {
        Ok(saved) => HttpResponse::json(201, saved.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_promote_dataset(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let name = val.get("name").and_then(|v| v.as_str()).unwrap_or("golden");
    let desc = val.get("description").and_then(|v| v.as_str()).unwrap_or("");
    let tids = val.get("trace_ids")
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
        .filter_map(JsonValue::as_str)
        .map(TraceId::parse_lossless);
    match db.promote_dataset_with_ids(name, tids, desc) {
        Ok(snap) => HttpResponse::json(201, snap.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_put_experiment(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let exp = match Experiment::from_json(&val) {
        Ok(e) => e,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let j = exp.to_json().to_canonical_string();
    match db.put_experiment(exp) {
        Ok(()) => HttpResponse::json(201, j),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_diff_experiments(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let exp_a = val.get("exp_a").and_then(|v| v.as_str()).unwrap_or("");
    let exp_b = val.get("exp_b").and_then(|v| v.as_str()).unwrap_or("");
    let metric = val.get("metric").and_then(|v| v.as_str()).unwrap_or("correctness");
    if exp_a.is_empty() || exp_b.is_empty() {
        return HttpResponse::error_json(400, "exp_a and exp_b required");
    }
    match db.diff_experiments(exp_a, exp_b, metric) {
        Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_pareto(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let metric = parse_query_param(&req.query, "metric").unwrap_or_else(|| "correctness".into());
    match db.pareto_experiments(&metric) {
        Ok((summaries, frontier)) => {
            let mut m = BTreeMap::new();
            m.insert("metric".into(), JsonValue::String(metric));
            m.insert(
                "pareto_frontier".into(),
                JsonValue::Array(frontier.into_iter().map(JsonValue::String).collect()),
            );
            m.insert(
                "experiments".into(),
                JsonValue::Array(
                    summaries
                        .into_iter()
                        .map(|s| {
                            let mut sm = BTreeMap::new();
                            sm.insert("experiment_id".into(), JsonValue::String(s.experiment_id));
                            sm.insert("mean_score".into(), JsonValue::Float(s.mean_score));
                            sm.insert("mean_cost_usd".into(), JsonValue::Float(s.mean_cost_usd));
                            sm.insert("p95_latency_ms".into(), JsonValue::Float(s.p95_latency_ms));
                            JsonValue::Object(sm)
                        })
                        .collect(),
                ),
            );
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_hybrid_search(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let q = val.get("query").and_then(|v| v.as_str()).unwrap_or("");
    let limit = val.get("limit").and_then(|v| v.as_u64()).unwrap_or(10) as usize;
    let Some(_permit) = global_query_governor()
        .acquire_lane_timeout(QueryLane::Heavy, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let exclude = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v));
    match db.search_hybrid_with_filter(q, limit, exclude.as_ref()) {
        Ok(hits) => {
            let arr = JsonValue::Array(
                hits.into_iter()
                    .map(|h| {
                        let mut m = BTreeMap::new();
                        m.insert("trace_id".into(), JsonValue::String(h.trace_id.to_hex()));
                        m.insert("span_id".into(), JsonValue::String(h.span_id.to_hex()));
                        m.insert("rrf_score".into(), JsonValue::Float(h.rrf_score));
                        if let Some(r) = h.bm25_rank {
                            m.insert("bm25_rank".into(), JsonValue::Int(r as i64));
                        }
                        if let Some(r) = h.vector_rank {
                            m.insert("vector_rank".into(), JsonValue::Int(r as i64));
                        }
                        m.insert("preview".into(), JsonValue::String(h.span_preview));
                        JsonValue::Object(m)
                    })
                    .collect(),
            );
            HttpResponse::json(200, arr.to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_vectors_build(db: &TrajectDb, req: &HttpRequest, is_admin: bool) -> HttpResponse {
    if !is_admin {
        return HttpResponse::error_json(403, "forbidden: admin role required to build .tivf index");
    }
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let Some(items_arr) = val.get("items").and_then(|v| v.as_array()) else {
        return HttpResponse::error_json(400, "expected JSON 'items' array");
    };
    let mut items = Vec::with_capacity(items_arr.len());
    let mut inferred_dim = 0usize;
    for (idx, it) in items_arr.iter().enumerate() {
        let tid = it
            .get("trace_id")
            .and_then(|v| v.as_str())
            .and_then(|s| TraceId::parse_flexible(s).ok())
            .unwrap_or_else(TraceId::new_random);
        let sid = it
            .get("span_id")
            .and_then(|v| v.as_str())
            .and_then(|s| SpanId::parse_flexible(s).ok())
            .unwrap_or_else(SpanId::new_random);
        let tenant_id = it
            .get("tenant_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let Some(vec_arr) = it.get("vector").and_then(|v| v.as_array()) else {
            return HttpResponse::error_json(400, &format!("item {idx} missing 'vector' array"));
        };
        let mut vector = Vec::with_capacity(vec_arr.len());
        for f in vec_arr {
            let Some(x) = f.as_f64() else {
                return HttpResponse::error_json(400, &format!("item {idx} non-numeric vector element"));
            };
            vector.push(x as f32);
        }
        if inferred_dim == 0 {
            inferred_dim = vector.len();
        }
        items.push(crate::storage::ivf_vector::IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id,
            vector,
        });
    }
    let dim = val
        .get("dim")
        .and_then(|v| v.as_u64())
        .map(|d| d as usize)
        .unwrap_or(inferred_dim);
    let metric = match val
        .get("metric")
        .and_then(|v| v.as_str())
        .unwrap_or("cosine")
        .to_ascii_lowercase()
        .as_str()
    {
        "l2" | "euclidean" => crate::storage::vector::DistanceMetric::L2,
        "dot" | "ip" => crate::storage::vector::DistanceMetric::Dot,
        _ => crate::storage::vector::DistanceMetric::Cosine,
    };
    let nlist = val.get("nlist").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let store_exact_f32 = val
        .get("store_exact_f32")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let cfg = crate::storage::ivf_vector::IvfBuildConfig {
        dim,
        metric,
        nlist,
        store_exact_f32,
        ..crate::storage::ivf_vector::IvfBuildConfig::default()
    };
    match db.build_ivf_vector_index(&items, &cfg) {
        Ok(sum) => {
            let mut m = BTreeMap::new();
            m.insert("dim".into(), JsonValue::Int(sum.dim as i64));
            m.insert("total_vectors".into(), JsonValue::Int(sum.total_vectors as i64));
            m.insert("nlist".into(), JsonValue::Int(sum.nlist as i64));
            m.insert("ram_bytes".into(), JsonValue::Int(sum.ram_bytes as i64));
            m.insert("raw_f32_bytes".into(), JsonValue::Int(sum.raw_f32_bytes as i64));
            m.insert(
                "rabitq_bytes".into(),
                JsonValue::Int(sum.rabitq_bytes_on_disk as i64),
            );
            m.insert("file_bytes".into(), JsonValue::Int(sum.file_bytes as i64));
            m.insert("has_exact_tv01".into(), JsonValue::Bool(sum.has_exact_tv01));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(crate::DbError::InvalidArgument(msg)) => HttpResponse::error_json(400, &msg),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_vectors_search(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let Some(vec_arr) = val.get("vector").and_then(|v| v.as_array()) else {
        return HttpResponse::error_json(400, "expected JSON 'vector' array");
    };
    let mut query_vec = Vec::with_capacity(vec_arr.len());
    for f in vec_arr {
        let Some(x) = f.as_f64() else {
            return HttpResponse::error_json(400, "non-numeric query vector element");
        };
        query_vec.push(x as f32);
    }
    let k = val.get("k").and_then(|v| v.as_u64()).unwrap_or(10).clamp(1, 10_000) as usize;
    let nprobe = val.get("nprobe").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let req_tenant: Option<&str> = match val.get("tenant_id") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => Some(s.as_str()),
        Some(_) => return HttpResponse::error_json(400, "tenant_id must be a string"),
    };

    // Fail-closed RBAC + RLS tenant enforcement (`TRA-149` / `TRA-46`).
    // Only superuser (including open-mode anonymous and static/OIDC admin) bypasses table ACL & RLS.
    let eff_tenant: Option<String> = if principal.is_superuser {
        req_tenant.map(str::to_string)
    } else {
        if req_tenant.map(str::trim)
            == Some(crate::query::streaming_alerts::GLOBAL_TENANT_SCOPE)
        {
            return HttpResponse::error_json(
                403,
                "forbidden: wildcard tenant '*' requires SUPERUSER privileges",
            );
        }
        let oidc_col = db
            .oidc_verifier()
            .config_snapshot()
            .map(|c| c.tenant_rls_column.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        // Always run table ACL (`role.allows_table("spans")`) and role RLS policy resolution first.
        let role_candidates = match crate::query::executor::resolve_merkle_tenant_scope_candidates(
            db,
            None,
            principal.resolved_role.as_deref(),
        ) {
            Ok(cands) => cands,
            Err(crate::error::DbError::PermissionDenied(msg)) => {
                return HttpResponse::error_json(403, &msg);
            }
            Err(e) => return HttpResponse::error_json(400, &e.to_string()),
        };
        let p_tenants = if principal.tenant_scopes.iter().any(|t| t == "*") {
            Vec::new()
        } else {
            extract_principal_tenant_scopes(principal, oidc_col.as_deref())
        };
        let allowed_tenants: Vec<String> = match &role_candidates {
            Some(rc) if !p_tenants.is_empty() => rc
                .iter()
                .filter(|t| p_tenants.iter().any(|pt| pt == *t))
                .cloned()
                .collect(),
            Some(rc) => rc.clone(),
            None => p_tenants,
        };
        if allowed_tenants.is_empty() {
            if role_candidates.is_none()
                && (principal.unscoped_single_tenant || principal.is_admin)
            {
                req_tenant.map(str::to_string)
            } else {
                return HttpResponse::error_json(
                    403,
                    "forbidden: caller lacks an authorized tenant RLS scope for vector search",
                );
            }
        } else if let Some(rt) = req_tenant {
            let rt_trim = rt.trim();
            if !rt_trim.is_empty() && allowed_tenants.iter().any(|t| t == rt_trim) {
                Some(rt_trim.to_string())
            } else {
                return HttpResponse::error_json(
                    403,
                    "forbidden: requested tenant_id is outside caller RLS scope",
                );
            }
        } else if allowed_tenants.len() == 1 {
            Some(allowed_tenants[0].clone())
        } else {
            return HttpResponse::error_json(
                403,
                "forbidden: tenant_id required for multi-scope non-admin vector search",
            );
        }
    };

    let Some(_permit) = global_query_governor()
        .acquire_lane_timeout(QueryLane::Fast, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let exclude_migrated = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v));
    let fetch_k = if exclude_migrated.is_some() {
        k.saturating_mul(4).clamp(k, 10_000)
    } else {
        k
    };
    match db.search_vector_ivf(&query_vec, fetch_k, nprobe, eff_tenant.as_deref()) {
        Ok((mut hits, stats)) => {
            if let Some(ref ex) = exclude_migrated {
                hits.retain(|h| !ex.should_exclude_trace_key(&h.trace_id.to_hex()));
                hits.truncate(k);
            }
            let hits_arr = JsonValue::Array(
                hits.into_iter()
                    .map(|h| {
                        let mut hm = BTreeMap::new();
                        hm.insert("trace_id".into(), JsonValue::String(h.trace_id.to_hex()));
                        hm.insert("span_id".into(), JsonValue::String(h.span_id.to_hex()));
                        hm.insert("distance".into(), JsonValue::Float(h.distance as f64));
                        hm.insert("similarity".into(), JsonValue::Float(h.similarity as f64));
                        JsonValue::Object(hm)
                    })
                    .collect(),
            );
            let mut sm = BTreeMap::new();
            sm.insert("clusters_probed".into(), JsonValue::Int(stats.clusters_probed as i64));
            sm.insert("candidates_scanned".into(), JsonValue::Int(stats.candidates_scanned as i64));
            sm.insert("tenant_filtered_out".into(), JsonValue::Int(stats.tenant_filtered_out as i64));
            sm.insert("rerank_candidates".into(), JsonValue::Int(stats.rerank_candidates as i64));
            sm.insert("used_exact_rerank".into(), JsonValue::Bool(stats.used_exact_rerank));
            sm.insert("cache_hits".into(), JsonValue::Int(stats.cache_hits as i64));
            sm.insert("coalesced_range_gets".into(), JsonValue::Int(stats.coalesced_range_gets as i64));
            sm.insert("bytes_fetched".into(), JsonValue::Int(stats.bytes_fetched as i64));
            let mut out = BTreeMap::new();
            out.insert("hits".into(), hits_arr);
            out.insert("stats".into(), JsonValue::Object(sm));
            HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
        }
        Err(crate::DbError::InvalidArgument(msg)) => HttpResponse::error_json(400, &msg),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_vectors_summary(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let exclude = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v));
    match db.ivf_vector_summary_with_filter(exclude.as_ref()) {
        Ok(Some(sum)) => {
            let mut m = BTreeMap::new();
            m.insert("dim".into(), JsonValue::Int(sum.dim as i64));
            m.insert("total_vectors".into(), JsonValue::Int(sum.total_vectors as i64));
            m.insert("nlist".into(), JsonValue::Int(sum.nlist as i64));
            m.insert("ram_bytes".into(), JsonValue::Int(sum.ram_bytes as i64));
            m.insert("raw_f32_bytes".into(), JsonValue::Int(sum.raw_f32_bytes as i64));
            m.insert(
                "rabitq_bytes".into(),
                JsonValue::Int(sum.rabitq_bytes_on_disk as i64),
            );
            m.insert("file_bytes".into(), JsonValue::Int(sum.file_bytes as i64));
            m.insert("has_exact_tv01".into(), JsonValue::Bool(sum.has_exact_tv01));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Ok(None) => HttpResponse::json(200, "null".into()),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_cluster_failures(
    db: &TrajectDb,
    req: &HttpRequest,
    resolved_role: Option<&str>,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = json::parse(s).unwrap_or(JsonValue::Null);
    let k = val.get("k").and_then(|v| v.as_u64()).unwrap_or(4) as usize;
    let exp = val.get("experiment_id").and_then(|v| v.as_str());
    let exclude = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v));
    match db.cluster_entities_with_filter("failures", k, exp, None, resolved_role, exclude.as_ref())
    {
        Ok(clusters) => {
            let arr = JsonValue::Array(clusters.iter().map(|c| c.to_json()).collect());
            HttpResponse::json(200, arr.to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_cluster_entities(
    db: &TrajectDb,
    req: &HttpRequest,
    resolved_role: Option<&str>,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = json::parse(s).unwrap_or(JsonValue::Null);
    let entity = val
        .get("entity")
        .and_then(|v| v.as_str())
        .unwrap_or("spans");
    let k = val.get("k").and_then(|v| v.as_u64()).unwrap_or(6) as usize;
    let exp = val.get("experiment_id").and_then(|v| v.as_str());
    let where_expr = match val
        .get("where_sql")
        .or_else(|| val.get("where"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|w| !w.is_empty())
    {
        Some(wsql) => {
            let probe = format!("SELECT span_id FROM spans WHERE {wsql}");
            match crate::query::parser::parse_query(&probe) {
                Ok(crate::query::ast::Statement::Select(sel)) => sel.where_clause,
                Ok(_) => {
                    return HttpResponse::error_json(400, "where_sql must be a valid WHERE predicate");
                }
                Err(e) => return HttpResponse::error_json(400, &format!("invalid where_sql: {e}")),
            }
        }
        None => None,
    };
    let exclude = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v));
    match db.cluster_entities_with_filter(
        entity,
        k,
        exp,
        where_expr.as_ref(),
        resolved_role,
        exclude.as_ref(),
    ) {
        Ok(clusters) => {
            let mut m = BTreeMap::new();
            m.insert("entity".into(), JsonValue::String(entity.to_string()));
            m.insert(
                "clusters".into(),
                JsonValue::Array(clusters.iter().map(|c| c.to_json()).collect()),
            );
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_attribute_values(
    db: &TrajectDb,
    req: &HttpRequest,
    resolved_role: Option<&str>,
) -> HttpResponse {
    let key = parse_query_param(&req.query, "key")
        .or_else(|| parse_query_param(&req.query, "column"))
        .unwrap_or_default();
    let prefix = parse_query_param(&req.query, "prefix").unwrap_or_default();
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    if key.trim().is_empty() {
        return HttpResponse::error_json(400, "missing 'key' query parameter");
    }
    let exclude = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v));
    match db.autocomplete_attribute_values_with_filter(
        &key,
        &prefix,
        limit,
        resolved_role,
        exclude.as_ref(),
    ) {
        Ok(vals) => {
            let mut m = BTreeMap::new();
            m.insert("key".into(), JsonValue::String(key));
            m.insert("prefix".into(), JsonValue::String(prefix));
            m.insert(
                "values".into(),
                JsonValue::Array(vals.into_iter().map(JsonValue::String).collect()),
            );
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_post_annotation(
    db: &TrajectDb,
    req: &HttpRequest,
    resolved_role: Option<&str>,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let Some(tid_s) = val.get("trace_id").and_then(|v| v.as_str()) else {
        return HttpResponse::error_json(400, "missing trace_id");
    };
    let Ok(tid) = TraceId::parse_flexible(tid_s) else {
        return HttpResponse::error_json(400, "invalid trace_id");
    };
    let span_id = match val.get("span_id") {
        None | Some(JsonValue::Null) => None,
        Some(v) => match v.as_str().map(str::trim) {
            Some("") => None,
            Some(sid_s) => match SpanId::parse_flexible(sid_s) {
                Ok(sid) => Some(sid),
                Err(_) => return HttpResponse::error_json(400, "invalid span_id"),
            },
            None => return HttpResponse::error_json(400, "invalid span_id"),
        },
    };
    if let Err(e) = db.authorize_annotation_write(tid, span_id, resolved_role) {
        return HttpResponse::error_json(e.http_status(), &e.to_string());
    }
    let name = val
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("annotation");
    let label = val
        .get("label")
        .or_else(|| val.get("value_cat"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let score = val
        .get("score")
        .or_else(|| val.get("value_num"))
        .and_then(|v| v.as_f64());
    let comment = val
        .get("comment")
        .or_else(|| val.get("rationale"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let annotator = val
        .get("annotator")
        .and_then(|v| v.as_str())
        .unwrap_or("human");
    let explicit_id = val
        .get("annotation_id")
        .or_else(|| val.get("score_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let explicit_ts = val
        .get("timestamp_ns")
        .or_else(|| val.get("created_ns"))
        .and_then(|v| v.as_u64());
    match db.add_annotation_with_id(
        tid,
        span_id,
        name,
        label,
        score,
        comment,
        annotator,
        explicit_id,
        explicit_ts,
    ) {
        Ok(ev) => {
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("ok".into()));
            m.insert("annotation_id".into(), JsonValue::String(ev.score_id));
            m.insert("trace_id".into(), JsonValue::String(ev.trace_id.to_hex()));
            m.insert("name".into(), JsonValue::String(ev.name));
            if let Some(l) = ev.value_cat {
                m.insert("label".into(), JsonValue::String(l));
            }
            if let Some(sc) = ev.value_num {
                m.insert("score".into(), JsonValue::Float(sc));
            }
            m.insert("annotator".into(), JsonValue::String(ev.evaluator_version));
            m.insert("comment".into(), JsonValue::String(ev.rationale));
            HttpResponse::json(201, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_get_annotations(
    db: &TrajectDb,
    req: &HttpRequest,
    resolved_role: Option<&str>,
) -> HttpResponse {
    let tid = parse_query_param(&req.query, "trace_id")
        .and_then(|s| TraceId::parse_flexible(&s).ok());
    let annotator = parse_query_param(&req.query, "annotator");
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 2000);
    let exclude = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v))
        .map(std::sync::Arc::new);
    match db.list_annotations_with_filter(tid, annotator.as_deref(), limit, resolved_role, exclude) {
        Ok(list) => {
            let arr = JsonValue::Array(
                list.into_iter()
                    .map(|ev| {
                        let display_comment = ev.display_rationale();
                        let mut m = BTreeMap::new();
                        m.insert("annotation_id".into(), JsonValue::String(ev.score_id));
                        m.insert("trace_id".into(), JsonValue::String(ev.trace_id.to_hex()));
                        if let Some(sid) = ev.span_id {
                            m.insert("span_id".into(), JsonValue::String(sid.to_hex()));
                        }
                        m.insert("name".into(), JsonValue::String(ev.name));
                        m.insert(
                            "label".into(),
                            ev.value_cat.map(JsonValue::String).unwrap_or(JsonValue::Null),
                        );
                        m.insert(
                            "score".into(),
                            ev.value_num.map(JsonValue::Float).unwrap_or(JsonValue::Null),
                        );
                        m.insert("annotator".into(), JsonValue::String(ev.evaluator_version));
                        m.insert("comment".into(), JsonValue::String(display_comment));
                        m.insert("created_ns".into(), JsonValue::Int(ev.created_ns as i64));
                        JsonValue::Object(m)
                    })
                    .collect(),
            );
            HttpResponse::json(200, arr.to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

/// Value of the first `key` parameter in a raw query string. The name and the value are each
/// percent-decoded once (`+` is a space) before the name is compared, case-sensitively. Every
/// leader-side check of a request must find parameters this way, as the handler does (`TRA-364`).
pub(crate) fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && url_decode(k) == key
        {
            return Some(url_decode(v));
        }
    }
    None
}

// ── Native Model Context Protocol (MCP) JSON-RPC 2.0 Server (`POST /mcp`) ───────────────────────
//
// `/mcp` is dual-era. A request without modern protocol markers keeps the legacy `2024-11-05`
// handshake behavior (including HTTP 200 JSON-RPC error envelopes). A request that declares the
// modern per-request-metadata protocol (`MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` headers
// or `io.modelcontextprotocol/*` `_meta` keys) is validated and served under revision `2026-07-28`
// (SEP-2575, SEP-2243, SEP-2322, SEP-2549).

const MCP_LEGACY_PROTOCOL_VERSION: &str = "2024-11-05";
const MCP_MODERN_PROTOCOL_VERSION: &str = "2026-07-28";
const MCP_MODERN_SUPPORTED_VERSIONS: &[&str] = &[MCP_MODERN_PROTOCOL_VERSION];
const MCP_HEADER_PROTOCOL_VERSION: &str = "mcp-protocol-version";
const MCP_HEADER_METHOD: &str = "mcp-method";
const MCP_HEADER_NAME: &str = "mcp-name";
const MCP_META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const MCP_META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
const MCP_META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const MCP_META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
const MCP_RESULT_TYPE_COMPLETE: &str = "complete";
/// Freshness hint for the static `tools/list` manifest and `server/discover` document.
const MCP_CACHE_TTL_MS: i64 = 3_600_000;

pub(crate) fn mcp_jsonrpc_error_response(
    status: u16,
    id: JsonValue,
    code: i64,
    message: &str,
    data: Option<JsonValue>,
) -> HttpResponse {
    let mut err = BTreeMap::new();
    err.insert("code".into(), JsonValue::Int(code));
    err.insert("message".into(), JsonValue::String(message.into()));
    if let Some(data) = data {
        err.insert("data".into(), data);
    }
    let mut m = BTreeMap::new();
    m.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    m.insert("id".into(), id);
    m.insert("error".into(), JsonValue::Object(err));
    HttpResponse::json(status, JsonValue::Object(m).to_canonical_string())
}

fn mcp_jsonrpc_ok(id: JsonValue, result: JsonValue) -> HttpResponse {
    let mut m = BTreeMap::new();
    m.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    m.insert("id".into(), id);
    m.insert("result".into(), result);
    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
}

fn mcp_jsonrpc_err(id: JsonValue, code: i64, message: &str) -> HttpResponse {
    mcp_jsonrpc_error_response(200, id, code, message, None)
}

fn mcp_header_mismatch(id: JsonValue, message: &str) -> HttpResponse {
    mcp_jsonrpc_error_response(400, id, -32020, message, None)
}

fn mcp_invalid_params(id: JsonValue, message: &str) -> HttpResponse {
    mcp_jsonrpc_error_response(400, id, -32602, message, None)
}

fn mcp_unsupported_version(id: JsonValue, requested: &str) -> HttpResponse {
    let mut data = BTreeMap::new();
    data.insert(
        "supported".into(),
        JsonValue::Array(
            MCP_MODERN_SUPPORTED_VERSIONS
                .iter()
                .map(|v| JsonValue::String((*v).into()))
                .collect(),
        ),
    );
    data.insert("requested".into(), JsonValue::String(requested.into()));
    mcp_jsonrpc_error_response(
        400,
        id,
        -32022,
        "Unsupported protocol version",
        Some(JsonValue::Object(data)),
    )
}

const MCP_LEGACY_PROTOCOL_VERSIONS: &[&str] =
    &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

/// True when the request carries a Streamable HTTP 2026-07-28 header marker: `Mcp-Method` /
/// `Mcp-Name`, or an `MCP-Protocol-Version` that is not a known legacy revision. Legacy clients
/// (2025-06-18+) may send `MCP-Protocol-Version: 2025-11-25` and must keep working.
fn mcp_modern_header_marker_present(req: &HttpRequest) -> bool {
    if req.headers.contains_key(MCP_HEADER_METHOD) || req.headers.contains_key(MCP_HEADER_NAME) {
        return true;
    }
    req.headers
        .get(MCP_HEADER_PROTOCOL_VERSION)
        .is_some_and(|v| !MCP_LEGACY_PROTOCOL_VERSIONS.contains(&v.as_str()))
}

fn mcp_valid_header_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b == b' ' || b == b'\t' || (0x21..=0x7e).contains(&b))
}

/// Decode the Streamable HTTP Base64 sentinel (`=?base64?{Base64}?=`) for header values that
/// cannot be represented as plain ASCII. Plain values pass through unchanged; malformed
/// sentinels return `None` so the caller rejects them as a `HeaderMismatch`.
fn mcp_decode_header_value(value: &str) -> Option<String> {
    let Some(inner) = value
        .strip_prefix("=?base64?")
        .and_then(|rest| rest.strip_suffix("?="))
    else {
        return Some(value.to_string());
    };
    let bytes = base64::base64_decode(inner).ok()?;
    String::from_utf8(bytes).ok()
}

/// Classify a parsed `/mcp` request as modern (2026-07-28 per-request metadata) or legacy.
pub(crate) fn mcp_request_uses_modern_protocol(req: &HttpRequest, val: &JsonValue) -> bool {
    if mcp_modern_header_marker_present(req) {
        return true;
    }
    val.get("params")
        .and_then(|params| params.get("_meta"))
        .is_some_and(|meta| {
            meta.get(MCP_META_PROTOCOL_VERSION).is_some()
                || meta.get(MCP_META_CLIENT_CAPABILITIES).is_some()
                || meta.get(MCP_META_CLIENT_INFO).is_some()
        })
}

/// UTF-8/JSON parse failures keep HTTP 200 on the legacy path and are HTTP 400 once modern
/// protocol headers identify the connection as speaking the 2026-07-28 transport rules.
pub(crate) fn mcp_parse_failure_response(req: &HttpRequest, message: &str) -> HttpResponse {
    let status = if mcp_modern_header_marker_present(req) {
        400
    } else {
        200
    };
    mcp_jsonrpc_error_response(status, JsonValue::Null, -32700, message, None)
}

/// Validate the 2026-07-28 request metadata and mirrored Streamable HTTP headers. Returns an
/// HTTP 400 JSON-RPC error response (`HeaderMismatch`, `UnsupportedProtocolVersion`, or
/// `Invalid params`) when the request must be rejected before dispatch.
pub(crate) fn mcp_validate_modern_request(
    req: &HttpRequest,
    val: &JsonValue,
) -> Result<(), HttpResponse> {
    let id = val.get("id").cloned().unwrap_or(JsonValue::Null);
    let body_method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");

    let header_version = req
        .headers
        .get(MCP_HEADER_PROTOCOL_VERSION)
        .map(String::as_str)
        .filter(|v| mcp_valid_header_value(v))
        .ok_or_else(|| {
            mcp_header_mismatch(
                id.clone(),
                "Header mismatch: missing or malformed MCP-Protocol-Version header",
            )
        })?;
    let header_method = req
        .headers
        .get(MCP_HEADER_METHOD)
        .map(String::as_str)
        .filter(|v| mcp_valid_header_value(v))
        .ok_or_else(|| {
            mcp_header_mismatch(
                id.clone(),
                "Header mismatch: missing or malformed Mcp-Method header",
            )
        })?;
    if body_method.is_empty() || header_method != body_method {
        return Err(mcp_header_mismatch(
            id,
            &format!(
                "Header mismatch: Mcp-Method header value '{header_method}' does not match body value '{body_method}'"
            ),
        ));
    }
    if body_method == "tools/call" {
        let header_name = req
            .headers
            .get(MCP_HEADER_NAME)
            .map(String::as_str)
            .filter(|v| mcp_valid_header_value(v))
            .ok_or_else(|| {
                mcp_header_mismatch(
                    id.clone(),
                    "Header mismatch: missing or malformed Mcp-Name header",
                )
            })?;
        let body_name = val
            .get("params")
            .and_then(|params| params.get("name"))
            .and_then(|name| name.as_str())
            .unwrap_or("");
        let header_name_decoded = mcp_decode_header_value(header_name).unwrap_or_default();
        if body_name.is_empty() || header_name_decoded != body_name {
            return Err(mcp_header_mismatch(
                id,
                &format!(
                    "Header mismatch: Mcp-Name header value '{header_name}' does not match body value '{body_name}'"
                ),
            ));
        }
    }

    let Some(meta) = val
        .get("params")
        .and_then(|params| params.get("_meta"))
        .and_then(|meta| meta.as_object())
    else {
        // A header-only unsupported version still fails closed with `UnsupportedProtocolVersion`
        // rather than being served under a different revision or masked by missing `_meta`.
        if !MCP_MODERN_SUPPORTED_VERSIONS.contains(&header_version) {
            return Err(mcp_unsupported_version(id, header_version));
        }
        return Err(mcp_invalid_params(
            id,
            "Invalid params: missing required params._meta for the 2026-07-28 protocol",
        ));
    };
    let Some(meta_version) = meta
        .get(MCP_META_PROTOCOL_VERSION)
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
    else {
        // A header-only unsupported version still fails closed with `UnsupportedProtocolVersion`
        // rather than being served under a different revision.
        if !MCP_MODERN_SUPPORTED_VERSIONS.contains(&header_version) {
            return Err(mcp_unsupported_version(id, header_version));
        }
        return Err(mcp_invalid_params(
            id,
            "Invalid params: missing required io.modelcontextprotocol/protocolVersion in params._meta",
        ));
    };
    if header_version != meta_version {
        return Err(mcp_header_mismatch(
            id,
            &format!(
                "Header mismatch: MCP-Protocol-Version header value '{header_version}' does not match body value '{meta_version}'"
            ),
        ));
    }
    if !MCP_MODERN_SUPPORTED_VERSIONS.contains(&meta_version) {
        return Err(mcp_unsupported_version(id, meta_version));
    }
    if meta
        .get(MCP_META_CLIENT_CAPABILITIES)
        .and_then(|v| v.as_object())
        .is_none()
    {
        return Err(mcp_invalid_params(
            id,
            "Invalid params: params._meta must contain io.modelcontextprotocol/clientCapabilities as an object",
        ));
    }
    Ok(())
}

fn mcp_server_info_json() -> JsonValue {
    let mut info = BTreeMap::new();
    info.insert("name".into(), JsonValue::String("trajectdb".into()));
    info.insert("version".into(), JsonValue::String(env!("CARGO_PKG_VERSION").into()));
    JsonValue::Object(info)
}

fn mcp_capabilities_json() -> JsonValue {
    let mut caps = BTreeMap::new();
    caps.insert("tools".into(), JsonValue::Object(BTreeMap::new()));
    JsonValue::Object(caps)
}

pub(crate) fn mcp_discover_result_json() -> JsonValue {
    let mut meta = BTreeMap::new();
    meta.insert(MCP_META_SERVER_INFO.into(), mcp_server_info_json());
    let mut res = BTreeMap::new();
    res.insert("resultType".into(), JsonValue::String(MCP_RESULT_TYPE_COMPLETE.into()));
    res.insert(
        "supportedVersions".into(),
        JsonValue::Array(
            MCP_MODERN_SUPPORTED_VERSIONS
                .iter()
                .map(|v| JsonValue::String((*v).into()))
                .collect(),
        ),
    );
    res.insert("capabilities".into(), mcp_capabilities_json());
    res.insert("_meta".into(), JsonValue::Object(meta));
    res.insert("ttlMs".into(), JsonValue::Int(MCP_CACHE_TTL_MS));
    res.insert("cacheScope".into(), JsonValue::String("public".into()));
    JsonValue::Object(res)
}

/// Apply the 2026-07-28 result envelope to a dispatched response: `resultType: "complete"` and
/// `_meta['io.modelcontextprotocol/serverInfo']` on every result, cache hints on `tools/list` and
/// `server/discover`, and HTTP 404 for `-32601` method/tool not found. Legacy responses are
/// returned untouched.
pub(crate) fn mcp_finalize_response(
    mut resp: HttpResponse,
    modern: bool,
    method: &str,
) -> HttpResponse {
    if !modern {
        return resp;
    }
    let Ok(text) = std::str::from_utf8(&resp.body) else {
        return resp;
    };
    let Ok(mut val) = json::parse(text) else {
        return resp;
    };
    let JsonValue::Object(root) = &mut val else {
        return resp;
    };
    if let Some(code) = root
        .get("error")
        .and_then(|err| err.get("code"))
        .and_then(|code| code.as_i64())
    {
        if code == -32601 {
            resp.status = 404;
            resp.status_text = crate::server::http::reason_phrase(404);
        }
        return resp;
    }
    let Some(JsonValue::Object(result)) = root.get_mut("result") else {
        return resp;
    };
    result
        .entry("resultType".into())
        .or_insert(JsonValue::String(MCP_RESULT_TYPE_COMPLETE.into()));
    if !matches!(result.get("_meta"), Some(JsonValue::Object(_))) {
        result.insert("_meta".into(), JsonValue::Object(BTreeMap::new()));
    }
    if let Some(JsonValue::Object(meta)) = result.get_mut("_meta") {
        meta.entry(MCP_META_SERVER_INFO.into())
            .or_insert_with(mcp_server_info_json);
    }
    if matches!(method, "tools/list" | "server/discover") {
        result
            .entry("ttlMs".into())
            .or_insert(JsonValue::Int(MCP_CACHE_TTL_MS));
        result
            .entry("cacheScope".into())
            .or_insert(JsonValue::String("public".into()));
    }
    resp.body = JsonValue::Object(std::mem::take(root))
        .to_canonical_string()
        .into_bytes();
    resp
}

fn mcp_tool_result(id: JsonValue, text: String, is_error: bool) -> HttpResponse {
    let mut item = BTreeMap::new();
    item.insert("type".into(), JsonValue::String("text".into()));
    item.insert("text".into(), JsonValue::String(text));
    let mut res = BTreeMap::new();
    res.insert("content".into(), JsonValue::Array(vec![JsonValue::Object(item)]));
    res.insert("isError".into(), JsonValue::Bool(is_error));
    mcp_jsonrpc_ok(id, JsonValue::Object(res))
}

pub(crate) fn mcp_tools_manifest_json() -> JsonValue {
    let make_tool = |name: &str, desc: &str, props: &[(&str, &str, &str)], req: &[&str]| {
        let mut prop_map = BTreeMap::new();
        for (pk, pt, pd) in props {
            let mut pm = BTreeMap::new();
            pm.insert("type".into(), JsonValue::String((*pt).into()));
            pm.insert("description".into(), JsonValue::String((*pd).into()));
            prop_map.insert((*pk).into(), JsonValue::Object(pm));
        }
        let mut schema = BTreeMap::new();
        schema.insert("type".into(), JsonValue::String("object".into()));
        schema.insert("properties".into(), JsonValue::Object(prop_map));
        schema.insert(
            "required".into(),
            JsonValue::Array(req.iter().map(|r| JsonValue::String((*r).into())).collect()),
        );
        let mut t = BTreeMap::new();
        t.insert("name".into(), JsonValue::String(name.into()));
        t.insert("description".into(), JsonValue::String(desc.into()));
        t.insert("inputSchema".into(), JsonValue::Object(schema));
        JsonValue::Object(t)
    };
    let tools = vec![
        make_tool(
            "trajectdb_query_sql",
            "Run SQL/ATQL analytics over spans, traces, conversations, users, voice turns, robotics frames, MCP calls, or custom tables (RLS-enforced).",
            &[("query", "string", "SQL or ATQL SELECT query")],
            &["query"],
        ),
        make_tool(
            "trajectdb_recall_memory",
            "Recall bi-temporal cognitive agent memories (Working/Episodic/Semantic/Procedural/WorldModel/Skill) with semantic + graph relevance ranking.",
            &[
                ("query", "string", "Natural language memory query"),
                ("user_id", "string", "Optional user/tenant ID filter"),
                ("as_of_ns", "integer", "Optional bi-temporal valid-time timestamp in unix ns"),
                ("limit", "integer", "Max memories to return (default 10)"),
            ],
            &["query"],
        ),
        make_tool(
            "trajectdb_store_memory",
            "Store a bi-temporal cognitive agent memory with optional knowledge-graph edges and trace provenance.",
            &[
                ("content", "string", "Memory content or learned skill"),
                ("tier", "string", "WORKING | EPISODIC | SEMANTIC | PROCEDURAL | WORLD_MODEL | SKILL"),
                ("user_id", "string", "User or tenant ID"),
                ("agent_name", "string", "Agent name"),
                ("confidence", "number", "Confidence score 0.0..1.0"),
                ("salience", "number", "Salience/importance weight 0.0..1.0"),
                ("supersedes", "string", "Optional prior memory_id superseded by this record"),
            ],
            &["content"],
        ),
        make_tool(
            "trajectdb_mcp_tool_analytics",
            "Analyze MCP server/tool call volume, error count, mean duration, and cost across agent trajectories.",
            &[
                ("min_calls", "integer", "Minimum calls per tool (default 1)"),
                ("limit", "integer", "Maximum tools to return (default 25)"),
            ],
            &[],
        ),
        make_tool(
            "trajectdb_mine_rl",
            "Mine verifiable DPO preference pairs or GRPO rollout groups from agent trajectories for self-improvement.",
            &[
                ("mode", "string", "dpo | grpo"),
                ("min_margin", "number", "Min reward margin for DPO (default 0.2)"),
                ("min_std", "number", "Min reward std for GRPO (default 0.01)"),
            ],
            &[],
        ),
        make_tool(
            "trajectdb_autocomplete",
            "Discover live tables, columns, tenant-scoped shredded attribute_catalog keys, distinct filter values, and prefix/fuzzy search terms before writing SQL.",
            &[
                ("prefix", "string", "Optional case-insensitive prefix or fuzzy query"),
                ("table", "string", "Optional table name (e.g. spans, observations, traces, voice_turns)"),
                ("column", "string", "Optional column name or attributes.<key> to complete distinct observed values"),
                ("mode", "string", "Optional 'all' | 'terms'"),
                ("limit", "integer", "Max completions per section (default 20, max 100)"),
            ],
            &[],
        ),
        make_tool(
            "discover_causal_forks",
            "Discover statistically significant root-cause failure forks in the Factorized Merkle-DAG (exact O(|V|) lift, relative risk, Pearson chi2, mutual information in bits, and wasted USD; RBAC & RLS enforced).",
            &[
                ("min_support", "integer", "Minimum trajectories per child branch (default 5)"),
                ("min_failure_lift", "number", "Minimum failure-rate lift over parent (default 0.0)"),
                ("min_chi2", "number", "Minimum 1-df Pearson chi-squared statistic (default 0.0)"),
                ("top_k", "integer", "Maximum ranked failure forks to return (1..=10000, default 20)"),
                ("tenant", "string", "Optional tenant scope filter (enforced fail-closed against caller RLS)"),
            ],
            &[],
        ),
        make_tool(
            "scan_merkle_pii",
            "Run O(|V|) homomorphic Boolean-semiring PII & secret detection (API keys, emails, SSNs, Luhn credit cards, JWTs, PEM private keys) across shared Merkle-DAG prefixes (RBAC & RLS enforced).",
            &[
                ("tenant", "string", "Optional tenant scope filter (enforced fail-closed against caller RLS)"),
                ("limit", "integer", "Maximum matched trajectories to return (1..=10000, default 100)"),
            ],
            &[],
        ),
        make_tool(
            "search_merkle_bm25",
            "Run bit-exact O(|V|) factorized full-history BM25 search across multi-turn agent trajectories in the Merkle-DAG (RBAC & RLS enforced).",
            &[
                ("query", "string", "Full-history BM25 search query string"),
                ("top_k", "integer", "Maximum ranked hits to return (1..=10000, default 20)"),
                ("tenant", "string", "Optional tenant scope filter (enforced fail-closed against caller RLS)"),
            ],
            &["query"],
        ),
        make_tool(
            "simulate_kv_routing",
            "Simulate counterfactual KV-cache prefix refactoring (stripping dynamic root tokens) and optimal R-replica GPU prefix-affinity routing savings (RBAC & RLS enforced).",
            &[
                ("replicas", "integer", "Number of GPU inference replicas R (1..=1024, default 8)"),
                ("input_usd_per_1m", "number", "USD per 1M uncached input tokens (default 3.0)"),
                ("cached_input_usd_per_1m", "number", "USD per 1M KV-cached input tokens (default 0.30)"),
                ("strip_dynamic_root_prefix", "boolean", "Normalize dynamic timestamps/UUIDs in root prompts (default true)"),
                ("max_context_turns", "integer", "Optional hard turn-depth truncation cap"),
                ("tenant", "string", "Optional tenant scope filter (enforced fail-closed against caller RLS)"),
            ],
            &[],
        ),
        make_tool(
            "analyze_drift",
            "Compute exact distribution drift (PSI, JSD in bits, symmetric KL divergence, and two-sample KS statistic) between baseline and current cohorts on spans or any custom table (RBAC & RLS enforced).",
            &[
                ("table", "string", "Target table name (e.g. spans or custom table)"),
                ("value_col", "string", "Numeric column to evaluate distribution drift on"),
                ("split_col", "string", "Column distinguishing baseline vs current cohorts"),
                ("baseline", "string", "Baseline cohort value in split_col"),
                ("current", "string", "Current cohort value in split_col"),
                ("bins", "integer", "Histogram bin count (1..=4096, default 20)"),
                ("where", "string", "Optional SQL WHERE filter expression"),
            ],
            &["table", "value_col", "split_col", "baseline", "current"],
        ),
        make_tool(
            "detect_changepoints",
            "Detect regime shifts using two-sided Page-Hinkley/CUSUM and optional exact O(log W) rolling MAD anomaly detection over spans or any custom table (RBAC & RLS enforced).",
            &[
                ("table", "string", "Target table name (e.g. spans or custom table)"),
                ("value_col", "string", "Numeric column to monitor for changepoints"),
                ("order_by", "string", "Optional timestamp or sequence column for ordering"),
                ("drift_k", "number", "CUSUM allowable drift slack >= 0 (default 0.5)"),
                ("threshold_h", "number", "CUSUM alarm threshold > 0 (default 5.0)"),
                ("mad_window", "integer", "Optional rolling MAD window size (1..=100000)"),
                ("mad_z", "number", "Optional rolling MAD robust z-score threshold > 0 (default 3.5)"),
                ("where", "string", "Optional SQL WHERE filter expression"),
                ("limit", "integer", "Optional maximum events to return (1..=10000)"),
            ],
            &["table", "value_col"],
        ),
        make_tool(
            "rehydrate_trajectory",
            "Iteratively rehydrate a compacted or uncompacted multi-turn agent trajectory in exact_llm, full_lossless, or at_turn mode with strict fail-closed tenant isolation.",
            &[
                ("trace_id", "string", "Trace ID to rehydrate"),
                ("mode", "string", "Rehydration mode: exact_llm | full_lossless | at_turn (default exact_llm)"),
                ("turn", "integer", "0-based turn index when mode is 'at_turn'"),
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &["trace_id"],
        ),
        make_tool(
            "analyze_compaction",
            "Analyze context-compaction compression ratios, cumulative tokens saved, dropped-entity recall, and KV-cache cliff attribution for a trace (RBAC & RLS enforced).",
            &[
                ("trace_id", "string", "Trace ID to analyze"),
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &["trace_id"],
        ),
        make_tool(
            "mine_scenarios",
            "Run parallel hard-scenario mining over robotics, autonomous driving, and voice telemetry (TTC, human disengagement, hard braking, steering torque spikes, voice barge-in; RBAC & RLS enforced).",
            &[
                ("ttc_below", "number", "Optional Time-To-Collision threshold in seconds"),
                ("disengagement", "boolean", "Optional flag to match human disengagement / takeover frames"),
                ("hard_brake_g", "number", "Optional braking deceleration threshold in G"),
                ("steering_torque_spike", "number", "Optional |steering_torque_nm| spike threshold"),
                ("voice_barge_in_latency_above_ms", "number", "Optional voice barge-in latency threshold in ms"),
                ("match_mode", "string", "Predicate combination mode: any | all (default any)"),
                ("pre_window_ms", "integer", "Pre-trigger clip window in ms (default 5000)"),
                ("post_window_ms", "integer", "Post-trigger clip window in ms (default 5000)"),
                ("limit", "integer", "Optional maximum ranked clips to return (1..=10000)"),
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &[],
        ),
        make_tool(
            "prove_trace",
            "Generate a signed binary BLAKE3 Merkle inclusion proof over a tenant's sealed traces with strict tenant isolation.",
            &[
                ("trace_id", "string", "Trace ID to prove inclusion for"),
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &["trace_id"],
        ),
        make_tool(
            "prove_erasure",
            "Issue a cryptographically signed GDPR/HIPAA destruction receipt bound to the live SIEM audit chain tip for a shredded encryption key (SUPERUSER ONLY).",
            &[
                ("key_name", "string", "Shredded KMS encryption key name"),
            ],
            &["key_name"],
        ),
        make_tool(
            "manage_branch",
            "Manage zero-copy copy-on-write data branches (action: create | list | diff | merge | drop | write_spans | spans) with strict RBAC and tenant isolation.",
            &[
                ("action", "string", "Action to execute: create | list | diff | merge | drop | write_spans | spans"),
                ("name", "string", "Branch name (required for create/drop/write_spans/spans)"),
                ("parent", "string", "Optional parent branch name for create"),
                ("description", "string", "Optional description for create"),
                ("base", "string", "Base branch name for diff"),
                ("target", "string", "Target branch name for diff/merge"),
                ("source", "string", "Source branch name for merge"),
                ("policy", "string", "Conflict policy for merge: fail | source_wins | target_wins"),
                ("spans", "array", "Array of span objects for action='write_spans'"),
                ("trace_id", "string", "Optional trace_id filter for action='spans'"),
                ("if_exists", "boolean", "Optional ignore-missing flag for drop"),
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &["action"],
        ),
        make_tool(
            "manage_continuous_alert",
            "Manage sub-millisecond streaming continuous alert rules and fired alert history (action: create | list | drop | history) with strict RBAC, tenant scoping, and SSRF protection.",
            &[
                ("action", "string", "Action to execute: create | list | drop | history"),
                ("name", "string", "Alert rule name (required for create/drop)"),
                ("metric", "string", "Metric name for create (e.g. latency_ms, text)"),
                ("condition", "string", "Condition kind for create (e.g. GT, GE, LT, LE, CUSUM_DRIFT, ROLLING_MAD_OUTLIER, PII_SECRET_LEAK, KV_CACHE_CLIFF, TIME_TO_COLLISION, HUMAN_DISENGAGEMENT)"),
                ("threshold", "number", "Numeric threshold for create"),
                ("severity", "string", "Severity level: INFO | WARNING | CRITICAL"),
                ("cooldown_ms", "integer", "Cooldown milliseconds between firings (default 0)"),
                ("webhook_url", "string", "Optional SSRF-validated webhook URL"),
                ("limit", "integer", "Max history events for action='history' (1..=10000, default 100)"),
                ("since_seq", "integer", "Optional minimum seq_id cursor for action='history'"),
                ("if_not_exists", "boolean", "Optional idempotent flag for create"),
                ("if_exists", "boolean", "Optional ignore-missing flag for drop"),
                ("tenant_id", "string", "Optional tenant scope (wildcard '*' requires SUPERUSER)"),
            ],
            &["action"],
        ),
        make_tool(
            "get_attestation_public_key",
            "Fetch the cluster's Hybrid Post-Quantum (ML-DSA-65 + Ed25519) public attestation verifying key and optional hardware TEE attestation quote bundle for 100% offline proof verification.",
            &[],
            &[],
        ),
        make_tool(
            "slice_video",
            "Extract a zero-transcode keyframe-aligned GOP video clip (fMP4 or Annex-B) for a single camera track_id or synchronized multi-camera rig_id (RBAC & tenant-isolated).",
            &[
                ("track_or_rig", "string", "Video track_id or multi-camera rig_id"),
                ("start_ns", "integer", "Slice window start timestamp in unix nanoseconds"),
                ("end_ns", "integer", "Slice window end timestamp in unix nanoseconds"),
                ("format", "string", "Output container format: mp4 | annexb (default mp4)"),
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &["track_or_rig", "start_ns", "end_ns"],
        ),
        make_tool(
            "query_spatial_4d",
            "Query the persistent 4D Morton Z-order spatio-temporal index using BIGMIN pruning in WGS-84 radius mode (lat, lon, radius_m) or 3D Cartesian bounding-box mode (min_xyz, max_xyz) (RBAC & tenant-isolated).",
            &[
                ("lat", "number", "WGS-84 center latitude in degrees (radius mode)"),
                ("lon", "number", "WGS-84 center longitude in degrees (radius mode)"),
                ("radius_m", "number", "Search radius in meters >= 0 (radius mode)"),
                ("min_xyz", "array", "3-element [x, y, z] lower corner (bbox mode)"),
                ("max_xyz", "array", "3-element [x, y, z] upper corner (bbox mode)"),
                ("t_start_ns", "integer", "Optional time window start in nanoseconds (default 0)"),
                ("t_end_ns", "integer", "Optional time window end in nanoseconds (default max)"),
                ("limit", "integer", "Optional maximum hits to return (1..=100000, default 100)"),
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &[],
        ),
        make_tool(
            "training_stream_stats",
            "Inspect live PER SumTree and distributed GRPO rollout stream sampler telemetry for the caller's tenant scope (RBAC & tenant-isolated).",
            &[
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &[],
        ),
        make_tool(
            "update_training_priorities",
            "Atomically update sample priorities in the tenant's live O(log N) PER SumTree (WRITE-GATED, RBAC & tenant-isolated).",
            &[
                ("updates", "array", "Array of {sample_id, priority} objects"),
                ("sample_ids", "array", "Alternative parallel array of sample IDs (paired with priorities)"),
                ("priorities", "array", "Alternative parallel array of non-negative finite priorities"),
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &[],
        ),
        make_tool(
            "verify_compliance",
            "Execute FIPS 140-3 style Power-On Cryptographic Self-Tests (POST) across all 11 pure-Rust crypto engines and return a Hybrid PQ (ML-DSA-65 + Ed25519) signed ComplianceEvidenceBundle verifiable 100% offline (SUPERUSER ONLY; zero secrets exposed).",
            &[],
            &[],
        ),
        make_tool(
            "manage_rollup_view",
            "Manage true O(1) incremental rollup materialized views (action: list | create | query | drop) maintaining COUNT, SUM, MIN, MAX, AVG, DDSketch quantiles, and HLL distinct counts with strict RBAC and tenant isolation.",
            &[
                ("action", "string", "Action to execute: list | create | query | drop"),
                ("name", "string", "Rollup view name (required for create, query, drop)"),
                ("bucket_secs", "integer", "Fixed tumbling time-bucket width in seconds (for create)"),
                ("time_bucket_ns", "integer", "Alternative tumbling time-bucket width in nanoseconds (for create)"),
                ("group_by", "array", "Dimension field names to group by (e.g. ['model', 'status'])"),
                ("metrics", "array", "Aggregate metrics (objects like {kind:'sum',field:'cost_usd'} or shorthand strings like 'COUNT', 'SUM(cost_usd)', 'DDSKETCH(duration_ms)', 'HLL(trace_id)')"),
                ("where_filters", "array", "Optional predicate filter objects {op, field, value/values}"),
                ("max_groups", "integer", "Optional cardinality cap per view (default 100000)"),
                ("start_ns", "integer", "Optional inclusive range start in unix nanoseconds (for query)"),
                ("end_ns", "integer", "Optional inclusive range end in unix nanoseconds (for query)"),
                ("if_not_exists", "boolean", "Optional idempotent flag for create"),
                ("if_exists", "boolean", "Optional ignore-missing flag for drop"),
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &["action"],
        ),
        make_tool(
            "query_external_lake",
            "Run Zero-ETL federated scans over a registered external Parquet/Iceberg v2 table (tenant-isolated via table_name) or a raw sandboxed URI (format + location, ADMIN ONLY) with optional projection, row limit, and Apache Iceberg v2 time-travel.",
            &[
                ("table_name", "string", "Registered external table name (tenant-isolated)"),
                ("format", "string", "Raw external format: parquet | iceberg (ADMIN ONLY, paired with location)"),
                ("location", "string", "Raw sandboxed URI e.g. file://..., s3://..., gs://... (ADMIN ONLY)"),
                ("projection", "array", "Optional list of column names to project"),
                ("limit", "integer", "Optional maximum rows to return (1..=1000000)"),
                ("time_travel", "object", "Optional Iceberg v2 time-travel selector {snapshot_id | ref_name | as_of_timestamp_ms}"),
                ("snapshot_id", "integer", "Optional Iceberg v2 snapshot ID shorthand"),
                ("ref_name", "string", "Optional Iceberg v2 branch or tag ref name shorthand"),
                ("as_of_timestamp_ms", "integer", "Optional Iceberg v2 epoch milliseconds shorthand"),
                ("tenant_id", "string", "Optional tenant scope (enforced fail-closed against caller RLS)"),
            ],
            &[],
        ),
        make_tool(
            "manage_geo_residency",
            "Manage cross-region tenant geo-residency policies and inspect WAN replication status (action: list | set | delete | status; list/status require ADMIN, set/delete require SUPERUSER).",
            &[
                ("action", "string", "Action to execute: list | set | delete | status"),
                ("tenant_id", "string", "Tenant identifier (required for set and delete)"),
                ("home_region", "string", "Validated primary region ID e.g. 'eu-west-1' (required for set)"),
                ("mode", "string", "Residency mode for set: strict_pinned | active_active"),
                ("allowed_regions", "array", "Allowed region IDs for strict_pinned mode"),
                ("replica_regions", "array", "Replica region IDs for active_active mode"),
                ("compliance_tags", "array", "Optional compliance tags e.g. ['GDPR', 'EU-AI-ACT']"),
                ("require_tls", "boolean", "Require TLS 1.3 / mTLS on cross-region replication hops"),
                ("if_exists", "boolean", "Optional ignore-missing flag for delete"),
            ],
            &["action"],
        ),
        make_tool(
            "list_streaming_pipelines",
            "List registered Kafka/NATS JetStream ingestion sources, outbound CDC sinks, and aggregate CDC delivery/DLQ stats with all credentials strictly redacted (ADMIN ONLY).",
            &[
                ("tenant_id", "string", "Optional tenant filter"),
            ],
            &[],
        ),
    ];
    let mut m = BTreeMap::new();
    m.insert("tools".into(), JsonValue::Array(tools));
    JsonValue::Object(m)
}

pub(crate) fn mcp_initialize_result_json() -> JsonValue {
    let mut res = BTreeMap::new();
    res.insert(
        "protocolVersion".into(),
        JsonValue::String(MCP_LEGACY_PROTOCOL_VERSION.into()),
    );
    res.insert("serverInfo".into(), mcp_server_info_json());
    res.insert("capabilities".into(), mcp_capabilities_json());
    JsonValue::Object(res)
}

fn is_mcp_tool_call_mutating(tool: &str, args: &JsonValue) -> bool {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
    match tool {
        "trajectdb_store_memory" | "update_training_priorities" => true,
        "trajectdb_query_sql" => {
            let sql = args
                .get("query")
                .or_else(|| args.get("sql"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            !sql.trim().is_empty()
                && !crate::query::executor::is_read_only_sql_allow_parse_err(sql)
        }
        "manage_geo_residency" => matches!(action.as_deref(), Some("set" | "delete" | "drop")),
        "manage_branch" => {
            matches!(
                action.as_deref(),
                Some("create" | "merge" | "drop" | "delete" | "write_spans")
            )
        }
        "manage_continuous_alert" => matches!(action.as_deref(), Some("create" | "drop" | "delete")),
        "manage_rollup_view" => matches!(action.as_deref(), Some("create" | "drop" | "delete")),
        _ => false,
    }
}

fn handle_mcp_rpc(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return mcp_parse_failure_response(req, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return mcp_parse_failure_response(req, "parse error: invalid JSON");
    };
    let modern = mcp_request_uses_modern_protocol(req, &val);
    if modern
        && let Err(resp) = mcp_validate_modern_request(req, &val)
    {
        return resp;
    }
    let method = val
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let resp = handle_mcp_rpc_dispatch(db, &val, principal, modern);
    mcp_finalize_response(resp, modern, &method)
}

fn handle_mcp_rpc_dispatch(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
    modern: bool,
) -> HttpResponse {
    let resolved_role = principal.resolved_role.as_deref();
    let is_admin = principal.is_admin;
    let can_write = principal.can_write;
    let id = val.get("id").cloned().unwrap_or(JsonValue::Null);
    let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
    match method {
        // 2026-07-28 replaces the `initialize` handshake with per-request metadata and
        // `server/discover`; the legacy handshake methods are not part of that revision.
        "server/discover" if modern => mcp_jsonrpc_ok(id, mcp_discover_result_json()),
        "initialize" | "notifications/initialized" | "ping" if modern => {
            mcp_jsonrpc_err(id, -32601, &format!("method not found: '{method}'"))
        }
        "initialize" => mcp_jsonrpc_ok(id, mcp_initialize_result_json()),
        "notifications/initialized" => HttpResponse::json(202, r#"{"ok":true}"#.into()),
        "ping" => mcp_jsonrpc_ok(id, JsonValue::Object(BTreeMap::new())),
        "tools/list" => mcp_jsonrpc_ok(id, mcp_tools_manifest_json()),
        "tools/call" => {
            let params = val.get("params").cloned().unwrap_or(JsonValue::Null);
            let tool = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(JsonValue::Null);
            // Enforce read-only / Multi-Raft replica write gate BEFORE invoking any mutating MCP tool!
            if (db.is_read_only() || db.is_multi_raft_replica_guard())
                && is_mcp_tool_call_mutating(tool, &args)
            {
                let msg = if db.is_multi_raft_replica_guard() {
                    "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader"
                } else {
                    "read-only replica: mutating MCP tool calls are not permitted"
                };
                return mcp_jsonrpc_err(id, -32003, msg);
            }
            match tool {
                "trajectdb_query_sql" => {
                    let sql = args
                        .get("query")
                        .or_else(|| args.get("sql"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if sql.trim().is_empty() {
                        return mcp_tool_result(id, "missing required 'query' argument".into(), true);
                    }
                    match super::with_query_permit(sql, || db.query_stateless_as_role(sql, resolved_role)) {
                        Ok(qr) => mcp_tool_result(id, qr.to_json().to_canonical_string(), false),
                        Err(e) => {
                            let msg = e.to_string();
                            if db.is_read_only()
                                && msg.to_ascii_lowercase().contains("read-only replica")
                            {
                                mcp_jsonrpc_err(id, -32003, &msg)
                            } else {
                                mcp_tool_result(id, msg, true)
                            }
                        }
                    }
                }
                "trajectdb_recall_memory" => {
                    if resolved_role.is_some() && !is_admin {
                        return mcp_tool_result(
                            id,
                            "forbidden: tenant-scoped roles must query memories via RLS-enforced trajectdb_query_sql".into(),
                            true,
                        );
                    }
                    let q = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
                    let uid = args.get("user_id").and_then(|v| v.as_str());
                    let as_of = args.get("as_of_ns").and_then(|v| v.as_u64());
                    let lim = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(10).min(200) as usize;
                    match db.recall_memories(q, uid, as_of, lim) {
                        Ok(hits) => {
                            let arr = JsonValue::Array(
                                hits.into_iter()
                                    .map(|(rel, m)| {
                                        let mut om = BTreeMap::new();
                                        om.insert("relevance".into(), JsonValue::Float(rel));
                                        om.insert("memory".into(), m.to_json());
                                        JsonValue::Object(om)
                                    })
                                    .collect(),
                            );
                            mcp_tool_result(id, arr.to_canonical_string(), false)
                        }
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "trajectdb_store_memory" => {
                    if !can_write {
                        return mcp_tool_result(id, "forbidden: role lacks write privileges".into(), true);
                    }
                    let mem = match MemoryRecord::from_json(&args) {
                        Ok(m) => m,
                        Err(e) => return mcp_tool_result(id, e.to_string(), true),
                    };
                    let supersedes = args.get("supersedes").and_then(|x| x.as_str());
                    match store_memory_authorized(db, principal, &args, mem, supersedes) {
                        Ok(saved) => mcp_tool_result(id, saved.to_json().to_canonical_string(), false),
                        Err((_, msg)) => mcp_tool_result(id, msg, true),
                    }
                }
                "trajectdb_mcp_tool_analytics" => {
                    let min_calls = args.get("min_calls").and_then(|v| v.as_u64()).unwrap_or(1).max(1);
                    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(25).clamp(1, 500);
                    let sql = format!(
                        "SELECT tool_name, COUNT(*) AS calls, AVG(duration_ms) AS avg_duration_ms, SUM(cost_usd) AS total_cost_usd \
                         FROM spans WHERE kind = 'MCP' OR kind = 'TOOL' GROUP BY tool_name HAVING COUNT(*) >= {min_calls} \
                         ORDER BY calls DESC LIMIT {limit}"
                    );
                    match super::with_query_permit(&sql, || db.query_as_role(&sql, resolved_role)) {
                        Ok(qr) => mcp_tool_result(id, qr.to_json().to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "trajectdb_mine_rl" => {
                    if resolved_role.is_some() && !is_admin {
                        return mcp_tool_result(
                            id,
                            "forbidden: cross-tenant RL mining requires admin/superuser role".into(),
                            true,
                        );
                    }
                    let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("dpo");
                    if mode.eq_ignore_ascii_case("grpo") {
                        let min_std = args.get("min_std").and_then(|v| v.as_f64()).unwrap_or(0.01);
                        match db.mine_grpo_groups(min_std) {
                            Ok(g) => mcp_tool_result(
                                id,
                                JsonValue::Array(g.iter().map(|x| x.to_json()).collect())
                                    .to_canonical_string(),
                                false,
                            ),
                            Err(e) => mcp_tool_result(id, e.to_string(), true),
                        }
                    } else {
                        let min_margin = args.get("min_margin").and_then(|v| v.as_f64()).unwrap_or(0.2);
                        match db.mine_dpo_pairs(min_margin) {
                            Ok(p) => mcp_tool_result(
                                id,
                                JsonValue::Array(p.iter().map(|x| x.to_json()).collect())
                                    .to_canonical_string(),
                                false,
                            ),
                            Err(e) => mcp_tool_result(id, e.to_string(), true),
                        }
                    }
                }
                "trajectdb_autocomplete" => {
                    let prefix = args.get("prefix").and_then(|v| v.as_str()).unwrap_or("");
                    let table = args.get("table").and_then(|v| v.as_str());
                    let column = args.get("column").and_then(|v| v.as_str());
                    let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("");
                    let limit = args
                        .get("limit")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(20)
                        .clamp(1, 100) as usize;
                    let Some(_permit) = global_query_governor().acquire_timeout(DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
                    else {
                        return mcp_tool_result(id, "query concurrency limit reached; retry shortly".into(), true);
                    };
                    match build_autocomplete_json(
                        db,
                        prefix,
                        table,
                        column,
                        mode,
                        limit,
                        resolved_role,
                        is_admin,
                        None,
                    ) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "discover_causal_forks" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_merkle_causal_forks_json(db, &args, resolved_role) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "scan_merkle_pii" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_merkle_scan_pii_json(db, &args, resolved_role) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "search_merkle_bm25" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_merkle_bm25_json(db, &args, resolved_role) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "simulate_kv_routing" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_merkle_simulate_kv_json(db, &args, resolved_role) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "analyze_drift" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_analytics_drift_json(db, &args, resolved_role) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "detect_changepoints" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_analytics_changepoints_json(db, &args, resolved_role) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "rehydrate_trajectory" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_compaction_rehydrate_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "analyze_compaction" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_compaction_analyze_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "mine_scenarios" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_mine_scenarios_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "prove_trace" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_prove_trace_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "prove_erasure" => {
                    if !principal.is_superuser {
                        let _ = db.audit_logger().log_event(
                            &principal.actor,
                            principal.resolved_role.as_deref().unwrap_or("none"),
                            principal.tenant_label(),
                            "mcp.prove_erasure.denied",
                            "prove_erasure",
                            "deny",
                        );
                        return mcp_tool_result(
                            id,
                            "forbidden: superuser privilege required for prove_erasure".into(),
                            true,
                        );
                    }
                    match exec_prove_erasure_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "manage_branch" => match exec_manage_branch_json(db, &args, principal) {
                    Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                    Err(e) => mcp_tool_result(id, e.to_string(), true),
                },
                "manage_continuous_alert" => {
                    match exec_manage_continuous_alert_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "get_attestation_public_key" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match db.attestation_public_key_json() {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "slice_video" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_slice_video_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "query_spatial_4d" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_spatial_4d_query_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "training_stream_stats" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_training_stream_stats_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "update_training_priorities" => {
                    if !principal.can_write {
                        let _ = db.audit_logger().log_event(
                            &principal.actor,
                            principal.resolved_role.as_deref().unwrap_or("none"),
                            principal.tenant_label(),
                            "mcp.update_training_priorities.denied",
                            "update_training_priorities",
                            "deny",
                        );
                        return mcp_tool_result(
                            id,
                            "forbidden: role lacks write privileges for update_training_priorities"
                                .into(),
                            true,
                        );
                    }
                    match exec_update_training_priorities_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "verify_compliance" => {
                    if !principal.is_superuser {
                        let _ = db.audit_logger().log_event(
                            &principal.actor,
                            principal.resolved_role.as_deref().unwrap_or("none"),
                            principal.tenant_label(),
                            "mcp.verify_compliance.denied",
                            "verify_compliance",
                            "deny",
                        );
                        return mcp_tool_result(
                            id,
                            "forbidden: superuser privilege required for verify_compliance".into(),
                            true,
                        );
                    }
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_verify_compliance_json(db) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "manage_rollup_view" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_manage_rollup_view_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "query_external_lake" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_lake_query_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "manage_geo_residency" => {
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_manage_geo_residency_json(db, &args, principal) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                "list_streaming_pipelines" => {
                    if !principal.is_superuser {
                        let _ = db.audit_logger().log_event(
                            &principal.actor,
                            principal.resolved_role.as_deref().unwrap_or("none"),
                            principal.tenant_label(),
                            "mcp.list_streaming_pipelines.denied",
                            "list_streaming_pipelines",
                            "deny",
                        );
                        return mcp_tool_result(
                            id,
                            "forbidden: superuser privilege required for list_streaming_pipelines"
                                .into(),
                            true,
                        );
                    }
                    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
                        "",
                        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
                    ) else {
                        return mcp_tool_result(
                            id,
                            "query concurrency limit reached; retry shortly".into(),
                            true,
                        );
                    };
                    match exec_list_streaming_pipelines_json(db, &args) {
                        Ok(out) => mcp_tool_result(id, out.to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
                    }
                }
                other => mcp_jsonrpc_err(id, -32601, &format!("unknown MCP tool '{other}'")),
            }
        }
        other => mcp_jsonrpc_err(id, -32601, &format!("method not found: '{other}'")),
    }
}

/// Strictly RBAC & RLS-isolated autocomplete engine powering `GET /api/v1/autocomplete`, the
/// embedded Web Console, and the `trajectdb_autocomplete` MCP tool.
#[allow(clippy::too_many_arguments)]
fn build_autocomplete_json(
    db: &TrajectDb,
    prefix: &str,
    table_opt: Option<&str>,
    column_opt: Option<&str>,
    mode: &str,
    limit: usize,
    resolved_role: Option<&str>,
    is_admin: bool,
    exclude_migrated: Option<&std::sync::Arc<crate::query::executor::RebalanceExcludeFilter>>,
) -> crate::error::Result<JsonValue> {
    let pref_low = prefix.trim().to_ascii_lowercase();
    let role_scope = resolved_role.map(|r| db.role_table_scope(r)).transpose()?.flatten();
    let can_access_table = |tbl: &str| -> bool {
        let low = tbl.to_ascii_lowercase();
        let canonical = match low.as_str() {
            "observations" | "tracer_observation_span" | "tracer_observation_span_v2" => "spans",
            "tracer_trace" => "traces",
            "sessions" | "trace_sessions" => "conversations",
            "end_users" => "users",
            "eval_results"
            | "annotations"
            | "tracer_eval_logger"
            | "tracer_eval_logger_v2"
            | "model_hub_score" => "scores",
            "dataset_runs" => "experiments",
            "observed_attribute_keys" | "property_definition_catalog" => "attribute_catalog",
            other => other,
        };
        if let Some((role_admin, ref allowed)) = role_scope {
            if role_admin || is_admin {
                return true;
            }
            if canonical == "query_log" {
                return allowed.contains("query_log");
            }
            allowed.contains("*") || allowed.contains(canonical) || allowed.contains(&low)
        } else if resolved_role.is_some() {
            is_admin
        } else {
            true
        }
    };

    const BUILTIN_TABLES: &[&str] = &[
        "spans",
        "observations",
        "traces",
        "conversations",
        "sessions",
        "users",
        "end_users",
        "scores",
        "eval_results",
        "attribute_catalog",
        "datasets",
        "experiments",
        "memories",
        "voice_sessions",
        "voice_turns",
        "media_assets",
        "media_tracks",
        "computer_actions",
        "sensor_frames",
        "plans",
        "rl_signals",
        "generations",
        "prompt_cache_stats",
        "checkpoints",
        "table_stats",
    ];

    let mut tables_out = Vec::new();
    for &t in BUILTIN_TABLES {
        if can_access_table(t) && (pref_low.is_empty() || t.contains(&pref_low)) {
            tables_out.push(JsonValue::String(t.to_string()));
            if tables_out.len() >= limit {
                break;
            }
        }
    }

    let target_table = table_opt
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .unwrap_or("spans");
    let mut columns_out = Vec::new();
    if can_access_table(target_table)
        && let Ok(desc) = db.query_as_role(&format!("DESCRIBE {target_table}"), resolved_role)
    {
        for row in desc.rows {
            if let Some(cname) = row.first().and_then(|v| v.as_str()) {
                let ctype = row.get(1).and_then(|v| v.as_str()).unwrap_or("STRING");
                if pref_low.is_empty() || cname.to_ascii_lowercase().contains(&pref_low) {
                    let mut cm = BTreeMap::new();
                    cm.insert("name".into(), JsonValue::String(cname.to_string()));
                    cm.insert("type".into(), JsonValue::String(ctype.to_string()));
                    cm.insert("table".into(), JsonValue::String(target_table.to_string()));
                    columns_out.push(JsonValue::Object(cm));
                    if columns_out.len() >= limit {
                        break;
                    }
                }
            }
        }
    }

    let mut attrs_out = Vec::new();
    if can_access_table("attribute_catalog") {
        let cat = db.query_as_role(
            "SELECT attr_key, value_type, non_null_rows FROM attribute_catalog",
            resolved_role,
        )?;
        for row in cat.rows {
            if let Some(k) = row.first().and_then(|v| v.as_str())
                && (pref_low.is_empty() || k.to_ascii_lowercase().contains(&pref_low))
            {
                let mut am = BTreeMap::new();
                am.insert("key".into(), JsonValue::String(k.to_string()));
                am.insert(
                    "type".into(),
                    JsonValue::String(
                        row.get(1)
                            .and_then(|v| v.as_str())
                            .unwrap_or("STRING")
                            .to_string(),
                    ),
                );
                am.insert(
                    "non_null_rows".into(),
                    JsonValue::Int(row.get(2).and_then(|v| v.as_i64()).unwrap_or(0)),
                );
                attrs_out.push(JsonValue::Object(am));
                if attrs_out.len() >= limit {
                    break;
                }
            }
        }
    }

    let mut values_out = Vec::new();
    if let Some(raw_col) = column_opt.map(|s| s.trim()).filter(|s| !s.is_empty())
        && can_access_table(target_table)
    {
        if target_table == "spans"
            && let Ok(fast_vals) = db.autocomplete_attribute_values_with_filter(
                raw_col,
                prefix,
                limit,
                resolved_role,
                exclude_migrated.map(|a| a.as_ref()),
            )
        {
            for s in fast_vals {
                values_out.push(JsonValue::String(s));
            }
        } else {
            let expr_opt = if let Some(attr_key) = raw_col.strip_prefix("attributes.") {
                if !attr_key.is_empty()
                    && attr_key.len() <= 128
                    && attr_key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                {
                    Some(format!("attributes->'{attr_key}'"))
                } else {
                    None
                }
            } else if raw_col.len() <= 64
                && raw_col
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                Some(raw_col.to_string())
            } else {
                None
            };
            if let Some(col_expr) = expr_opt {
                let sql = format!("SELECT DISTINCT {col_expr} AS v FROM {target_table} LIMIT 250");
                if let Ok(qr) = db.query_as_role_with_rebalance_filter(
                    &sql,
                    resolved_role,
                    exclude_migrated.cloned(),
                ) {
                    for row in qr.rows {
                        if let Some(val) = row.first()
                            && !matches!(val, JsonValue::Null)
                        {
                            let s = match val {
                                JsonValue::String(st) => st.clone(),
                                other => other.to_canonical_string(),
                            };
                            if !s.is_empty()
                                && (pref_low.is_empty() || s.to_ascii_lowercase().contains(&pref_low))
                            {
                                values_out.push(JsonValue::String(s));
                                if values_out.len() >= limit {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut terms_out = Vec::new();
    if (resolved_role.is_none() || is_admin)
        && (mode.eq_ignore_ascii_case("terms") || column_opt.is_none())
        && let Ok(hits) = db.suggest_search_terms(prefix, limit)
    {
        for (term, df) in hits {
            let mut tm = BTreeMap::new();
            tm.insert("term".into(), JsonValue::String(term));
            tm.insert("doc_freq".into(), JsonValue::Int(df as i64));
            terms_out.push(JsonValue::Object(tm));
        }
    }

    let mut root = BTreeMap::new();
    root.insert("prefix".into(), JsonValue::String(prefix.to_string()));
    root.insert("table".into(), JsonValue::String(target_table.to_string()));
    root.insert("tables".into(), JsonValue::Array(tables_out));
    root.insert("columns".into(), JsonValue::Array(columns_out));
    root.insert("attributes".into(), JsonValue::Array(attrs_out));
    root.insert("values".into(), JsonValue::Array(values_out));
    root.insert("terms".into(), JsonValue::Array(terms_out));
    Ok(JsonValue::Object(root))
}

/// Internal Distributed Arrow IPC Shuffle Streaming endpoint (`POST /api/v1/internal/shuffle`).
/// Streams Arrow IPC batches for cross-shard JOINs (`table_scan`), cross-shard `users` /
/// `conversations` entity rollups (`entity_accumulators`), and orphan-score trace lookups
/// (`trace_entity_lookup`), strictly enforcing RBAC, tenant RLS, and `.tdv` live-row masking!
fn handle_internal_shuffle(
    db: &TrajectDb,
    req: &HttpRequest,
    active_role: Option<&str>,
) -> HttpResponse {
    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8 in shuffle request");
    };
    let Ok(val) = json::parse(body_str) else {
        return HttpResponse::error_json(400, "invalid JSON in shuffle request");
    };
    let mode = val
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("table_scan");
    let Some(_permit) =
        global_query_governor().acquire_timeout(DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };

    let exclude_migrated = req
        .headers
        .get("x-trajectdb-exclude-migrated-to")
        .and_then(|v| crate::query::executor::RebalanceExcludeFilter::parse_header(v))
        .map(std::sync::Arc::new);
    let extracted = match mode {
        "table_scan" => {
            let Some(table) = val.get("table").and_then(|v| v.as_str()) else {
                return HttpResponse::error_json(400, "missing 'table' field in shuffle request");
            };
            let cols: Option<Vec<String>> = val.get("columns").and_then(|v| v.as_array()).map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            });
            crate::query::executor::extract_shuffle_table_rows_with_exclude(
                db,
                table,
                cols.as_deref(),
                active_role,
                exclude_migrated,
            )
        }
        "entity_accumulators" => {
            let entity = val
                .get("entity")
                .and_then(|v| v.as_str())
                .unwrap_or("users");
            let needed_attrs: Vec<String> = val
                .get("needed_attrs")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            crate::query::executor::extract_entity_shuffle_accumulators_with_exclude(
                db,
                entity,
                &needed_attrs,
                active_role,
                exclude_migrated,
            )
        }
        "trace_entity_lookup" => {
            let tids: Vec<String> = val
                .get("trace_ids")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            crate::query::executor::extract_trace_entity_lookup(db, &tids, active_role)
        }
        other => {
            return HttpResponse::error_json(400, &format!("unsupported shuffle mode '{other}'"));
        }
    };

    let (cols, rows) = match extracted {
        Ok(pair) => pair,
        Err(e) => return query_error_response(&e),
    };
    match crate::cluster::shuffle::encode_rows_to_arrow_ipc(&cols, &rows) {
        Ok(bytes) => HttpResponse::bytes(200, "application/vnd.apache.arrow.stream", bytes),
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("413") {
                413
            } else {
                e.http_status()
            };
            HttpResponse::error_json(code, &msg)
        }
    }
}

fn handle_admin_compact(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let table_opt = if !req.body.is_empty()
        && let Ok(s) = std::str::from_utf8(&req.body)
        && let Ok(v) = json::parse(s)
    {
        v.get("table")
            .and_then(|x| x.as_str())
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
    } else {
        None
    };

    if let Some(table) = table_opt
        && !table.eq_ignore_ascii_case("spans")
    {
        return match db.custom_tables().compact_table(&table) {
            Ok(report) => {
                let mut m = BTreeMap::new();
                m.insert("status".into(), JsonValue::String("compacted".into()));
                m.insert("table".into(), JsonValue::String(table));
                m.insert("details".into(), JsonValue::String(format!("{report:?}")));
                HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
            }
            Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
        };
    }

    match db.compact() {
        Ok((segs, ssts)) => HttpResponse::json(
            200,
            format!(
                r#"{{"status":"compacted","segments_compacted":{segs},"eval_ssts_compacted":{ssts}}}"#
            ),
        ),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_admin_get_migrations(db: &TrajectDb) -> HttpResponse {
    match db.migrations().list_applied() {
        Ok(list) => {
            let mut m = BTreeMap::new();
            m.insert("count".into(), JsonValue::Int(list.len() as i64));
            m.insert(
                "migrations".into(),
                JsonValue::Array(list.into_iter().map(|r| r.to_json()).collect()),
            );
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_admin_record_migration(
    db: &TrajectDb,
    req: &HttpRequest,
    role: Option<&str>,
) -> HttpResponse {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => return HttpResponse::error_json(400, "invalid UTF-8 JSON body"),
    };
    let parsed = match json::parse(body_str) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid JSON: {e}")),
    };
    let Some(version) = parsed
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return HttpResponse::error_json(400, "missing required field 'version'");
    };
    let name = parsed
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(version)
        .to_string();

    // Optional executable statements batch (`statements: [...]` or `sql: "..."`)
    let exec_stmts: Option<Vec<String>> =
        if let Some(arr) = parsed.get("statements").and_then(|v| v.as_array()) {
            let mut stmts = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(s) = item.as_str() {
                    let t = s.trim();
                    if !t.is_empty() {
                        stmts.push(t.to_string());
                    }
                }
            }
            Some(stmts)
        } else {
            parsed
                .get("sql")
                .and_then(|v| v.as_str())
                .map(crate::storage::migrations::split_sql_statements)
        };

    let checksum = match parsed
        .get("checksum")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(c) => {
            if c.len() > 128 || !c.bytes().all(|b| b.is_ascii_hexdigit()) {
                return HttpResponse::error_json(
                    400,
                    "invalid 'checksum': must be 1..=128 ASCII hexadecimal characters",
                );
            }
            c.to_ascii_lowercase()
        }
        None => {
            if let Some(sql_raw) = parsed.get("sql").and_then(|v| v.as_str()) {
                crate::storage::migrations::blake3_hex(sql_raw.as_bytes())
            } else if let Some(ref stmts) = exec_stmts {
                crate::storage::migrations::blake3_hex(stmts.join(";\n").as_bytes())
            } else {
                return HttpResponse::error_json(400, "missing required field 'checksum'");
            }
        }
    };

    // Serialize migration execution & recording across concurrent HTTP/CLI callers!
    let Ok(_mig_lock) = db.migration_exec_lock().lock() else {
        return HttpResponse::error_json(500, "migration execution lock poisoned");
    };

    // Idempotency & drift guard against existing migration history
    if let Ok(Some(existing)) = db.migrations().get_applied(version) {
        if existing.checksum != checksum {
            let exp_short: String = existing.checksum.chars().take(16).collect();
            let got_short: String = checksum.chars().take(16).collect();
            return HttpResponse::error_json(
                409,
                &format!(
                    "migration '{version}' checksum drift: expected {exp_short}, got {got_short}"
                ),
            );
        }
        let mut resp = BTreeMap::new();
        resp.insert("status".into(), JsonValue::String("already_applied".into()));
        resp.insert("record".into(), existing.to_json());
        return HttpResponse::json(200, JsonValue::Object(resp).to_canonical_string());
    }

    // The statements below run as replicated apply, which skips the per-statement intent, so the
    // whole migration takes one intent before anything runs (`TRA-88`). Applying a replicated
    // copy of this request skips it, as any replicated apply does.
    if let Err(e) = db.require_audit_intent(role, &format!("migration.record:{version}")) {
        return HttpResponse::error_json(e.http_status(), &e.to_string());
    }

    let started = std::time::Instant::now();
    let mut created_inverses: Vec<String> = Vec::new();
    let mut has_irreversible = false;
    let statements_count = if let Some(stmts) = exec_stmts {
        let mut parsed_stmts = Vec::with_capacity(stmts.len());
        for (idx, stmt) in stmts.iter().enumerate() {
            match crate::query::parser::parse_query(stmt) {
                Ok(p) => parsed_stmts.push(p),
                Err(e) => {
                    return HttpResponse::error_json(
                        400,
                        &format!(
                            "migration '{version}' statement {}/{} parse failed: {e}",
                            idx + 1,
                            stmts.len()
                        ),
                    );
                }
            }
        }
        let mig_session = format!(
            "__admin_mig_{}_{}__",
            version,
            crate::engine::next_stateless_tx_session_id("mig")
                .trim_start_matches(crate::engine::STATELESS_TX_SESSION_PREFIX)
        );
        for (idx, (stmt, parsed_stmt)) in stmts.iter().zip(parsed_stmts.iter()).enumerate() {
            let (inverse_if_created, stmt_irreversible) =
                classify_migration_stmt_before_exec(db, parsed_stmt);
            // Migration statements are applied on every node in an isolated session (never sharing
            // `__default__`). They run in autocommit: on error only an open explicit transaction is
            // rolled back, and statements that completed before the failing one STAY applied. On
            // failure this node drops the objects it newly created and the reply reports them
            // (`created_inverses`, `rolled_back_inverses`, `TRA-418`), so the coordinator can also
            // compensate this shard through `/api/v1/admin/migrations/rollback` instead of leaving
            // unrecorded objects behind.
            if let Err(e) = db.query_in_session_replicated_apply(stmt, role, &mig_session) {
                let _ = db.rollback_tx_in(&mig_session);
                let mut inverses_rev = created_inverses;
                inverses_rev.reverse();
                let mut rolled_back_inverses = Vec::new();
                for inv in &inverses_rev {
                    if db
                        .query_in_session_replicated_apply(inv, role, &mig_session)
                        .is_ok()
                    {
                        rolled_back_inverses.push(inv.clone());
                    }
                }
                let err_msg = format!(
                    "migration '{version}' statement {}/{} failed: {e}",
                    idx + 1,
                    stmts.len()
                );
                let _ = db.audit_logger().log_event(
                    role.unwrap_or("admin"),
                    role.unwrap_or("admin"),
                    "*",
                    "migration.failed",
                    err_msg.clone(),
                    "error",
                );
                let mut resp = BTreeMap::new();
                resp.insert("error".into(), JsonValue::String(err_msg));
                resp.insert(
                    "created_inverses".into(),
                    JsonValue::Array(inverses_rev.into_iter().map(JsonValue::String).collect()),
                );
                resp.insert(
                    "rolled_back_inverses".into(),
                    JsonValue::Array(
                        rolled_back_inverses
                            .into_iter()
                            .map(JsonValue::String)
                            .collect(),
                    ),
                );
                return HttpResponse::json(
                    e.http_status(),
                    JsonValue::Object(resp).to_canonical_string(),
                )
                .with_header("X-TrajectDB-Error-Class", migration_error_class(&e));
            }
            if stmt_irreversible {
                has_irreversible = true;
            }
            if let Some(inv) = inverse_if_created {
                created_inverses.push(inv);
            }
        }
        if db.in_transaction_in(&mig_session) {
            let _ = db.rollback_tx_in(&mig_session);
            let mut inverses_rev = created_inverses;
            inverses_rev.reverse();
            let mut rolled_back_inverses = Vec::new();
            for inv in &inverses_rev {
                if db
                    .query_in_session_replicated_apply(inv, role, &mig_session)
                    .is_ok()
                {
                    rolled_back_inverses.push(inv.clone());
                }
            }
            let err_msg = format!(
                "migration '{version}' left an uncommitted transaction open; rolled back"
            );
            let _ = db.audit_logger().log_event(
                role.unwrap_or("admin"),
                role.unwrap_or("admin"),
                "*",
                "migration.failed",
                err_msg.clone(),
                "error",
            );
            let mut resp = BTreeMap::new();
            resp.insert("error".into(), JsonValue::String(err_msg));
            resp.insert(
                "created_inverses".into(),
                JsonValue::Array(inverses_rev.into_iter().map(JsonValue::String).collect()),
            );
            resp.insert(
                "rolled_back_inverses".into(),
                JsonValue::Array(
                    rolled_back_inverses
                        .into_iter()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            return HttpResponse::json(400, JsonValue::Object(resp).to_canonical_string())
                .with_header("X-TrajectDB-Error-Class", "deterministic_client");
        }
        stmts.len()
    } else {
        parsed
            .get("statements_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize
    };
    created_inverses.reverse();

    let execution_ms = parsed
        .get("execution_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| started.elapsed().as_millis() as u64);
    let applied_at_ns = parsed
        .get("applied_at_ns")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(crate::model::ids::now_unix_nanos);
    let status = parsed
        .get("status")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("applied")
        .to_string();

    let rec = crate::storage::migrations::MigrationRecord {
        version: version.to_string(),
        name,
        checksum,
        applied_at_ns,
        execution_ms,
        statements_count,
        status,
    };
    if let Err(e) = db.migrations().record_applied(rec.clone()) {
        return HttpResponse::error_json(e.http_status(), &e.to_string());
    }
    let _ = db.sync_catalog_to_stateless_s3();
    let mut resp = BTreeMap::new();
    resp.insert("status".into(), JsonValue::String("applied".into()));
    resp.insert("record".into(), rec.to_json());
    resp.insert(
        "created_inverses".into(),
        JsonValue::Array(created_inverses.into_iter().map(JsonValue::String).collect()),
    );
    resp.insert("has_irreversible".into(), JsonValue::Bool(has_irreversible));
    HttpResponse::json(200, JsonValue::Object(resp).to_canonical_string())
}

fn quote_migration_ident(ident: &str) -> String {
    format!("`{}`", ident.replace('`', "``"))
}

/// Split a view, materialized view or dictionary name into its optional database and its object
/// name. The parser keeps a qualified name as one joined `db.name` string. Binding splits it at the
/// first dot and keeps only the object name in the catalog (`query::namespace::split_name`).
///
/// Inside Raft apply (`ApplyLocalHttpWrite`) the name stays whole, so a committed log entry
/// classifies, quotes and rolls back exactly as binaries before this split did.
fn split_migration_object_name(name: &str) -> (Option<&str>, &str) {
    if crate::engine::in_replicated_apply() {
        return (None, name);
    }
    match name.split_once('.') {
        Some((database, object)) => (Some(database), object),
        None => (None, name),
    }
}

/// Quote a view, materialized view or dictionary name for a migration inverse `DROP`. `DROP`
/// rejects a quoted identifier that contains a dot, so a qualified name quotes each part on its
/// own, as the custom-table inverse does.
fn quote_migration_object_name(name: &str) -> String {
    match split_migration_object_name(name) {
        (Some(database), object) => format!(
            "{}.{}",
            quote_migration_ident(database),
            quote_migration_ident(object)
        ),
        (None, object) => quote_migration_ident(object),
    }
}

fn migration_error_class(e: &crate::error::DbError) -> &'static str {
    use crate::error::DbError;
    match e {
        DbError::QueryExec(_)
        | DbError::QueryParse(_)
        | DbError::InvalidArgument(_)
        | DbError::NotFound(_)
        | DbError::Json(_)
        | DbError::Protobuf(_)
        | DbError::Codec(_) => "deterministic_client",
        DbError::Storage(_) | DbError::Io(_) => "storage_io",
        DbError::Corruption(_) => "corruption",
        DbError::LockPoisoned(_) => "lock_poisoned",
        DbError::Http(_) => "upstream_http",
        DbError::Timeout(_) => "timeout",
        DbError::PayloadTooLarge(_) => "payload_too_large",
        DbError::ResourceExhausted(_) => "resource_exhausted",
        DbError::PermissionDenied(_) => "permission_denied",
        DbError::Conflict(_) => "conflict",
    }
}

/// Inspect a parsed migration statement against live catalog state BEFORE execution to determine:
/// 1. The safe inverse `DROP ... IF EXISTS` SQL if (and ONLY if) this statement creates a brand-new
///    object that did NOT pre-exist on this shard (so `CREATE ... IF NOT EXISTS` over an existing
///    object is NEVER dropped on rollback!).
/// 2. Whether the statement performs an irreversible mutation (`ALTER`, `INSERT`, `UPDATE`,
///    `DELETE`, `DROP`, `TRUNCATE`, `RENAME`, `CREATE OR REPLACE` over an existing object, etc.)
///    for which removing the applied migration record would be unsafe.
fn classify_migration_stmt_before_exec(
    db: &TrajectDb,
    stmt: &crate::query::ast::Statement,
) -> (Option<String>, bool) {
    use crate::query::ast::Statement;
    match stmt {
        Statement::CreateTable { name, .. } => {
            let preexisted = db
                .list_user_table_schemas()
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(name))
                || db.custom_tables().resolve_table_name(name).is_some();
            if preexisted {
                // Legacy CREATE TABLE replaces an existing table, so the applied record must be kept.
                (None, true)
            } else {
                (
                    Some(format!("DROP TABLE IF EXISTS {}", quote_migration_ident(name))),
                    false,
                )
            }
        }
        Statement::CreateCustomTable { database, name, .. } => {
            let is_reserved_non_traces =
                crate::storage::custom_tables::is_reserved_table_name(name)
                    && !name.eq_ignore_ascii_case("traces");
            let preexisted = is_reserved_non_traces
                || db.custom_tables().resolve_table_name(name).is_some()
                || db
                    .list_user_table_schemas()
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case(name));
            if preexisted {
                (None, false)
            } else {
                let qn = match database {
                    Some(db_name) if !db_name.is_empty() => format!(
                        "{}.{}",
                        quote_migration_ident(db_name),
                        quote_migration_ident(name)
                    ),
                    _ => quote_migration_ident(name),
                };
                (Some(format!("DROP TABLE IF EXISTS {qn}")), false)
            }
        }
        // Views, materialized views and dictionaries are looked up by the object name that binding
        // stores (`default.v` is stored as `v`), so a qualified CREATE over an existing object is
        // never treated as new and dropped on rollback.
        Statement::CreateView {
            name, or_replace, ..
        } => {
            let (_, object) = split_migration_object_name(name);
            let preexisted = db
                .list_materialized_views()
                .ok()
                .is_some_and(|vs| vs.iter().any(|mv| mv.name.eq_ignore_ascii_case(object)));
            if preexisted {
                (None, *or_replace)
            } else {
                (
                    Some(format!(
                        "DROP VIEW IF EXISTS {}",
                        quote_migration_object_name(name)
                    )),
                    false,
                )
            }
        }
        Statement::CreateMaterializedView { name, .. } => {
            let (_, object) = split_migration_object_name(name);
            let preexisted = db
                .list_materialized_views()
                .ok()
                .is_some_and(|vs| vs.iter().any(|mv| mv.name.eq_ignore_ascii_case(object)));
            if preexisted {
                // Legacy CREATE MATERIALIZED VIEW replaces an existing view, so the applied record
                // must be kept.
                (None, true)
            } else {
                (
                    Some(format!(
                        "DROP MATERIALIZED VIEW IF EXISTS {}",
                        quote_migration_object_name(name)
                    )),
                    false,
                )
            }
        }
        Statement::CreateClickHouseMv {
            name, or_replace, ..
        } => {
            let (_, object) = split_migration_object_name(name);
            let preexisted = db.mv_catalog().get_mv(object).ok().flatten().is_some();
            if preexisted {
                (None, *or_replace)
            } else {
                (
                    Some(format!(
                        "DROP MATERIALIZED VIEW IF EXISTS {}",
                        quote_migration_object_name(name)
                    )),
                    false,
                )
            }
        }
        Statement::CreateDictionary {
            name, or_replace, ..
        } => {
            let (_, object) = split_migration_object_name(name);
            let preexisted = db
                .dictionaries()
                .get_dictionary(object)
                .ok()
                .flatten()
                .is_some();
            if preexisted {
                (None, *or_replace)
            } else {
                (
                    Some(format!(
                        "DROP DICTIONARY IF EXISTS {}",
                        quote_migration_object_name(name)
                    )),
                    false,
                )
            }
        }
        Statement::BeginTx { .. }
        | Statement::CommitTx { .. }
        | Statement::RollbackTx { .. }
        | Statement::Savepoint { .. }
        | Statement::ReleaseSavepoint { .. }
        | Statement::RollbackToSavepoint { .. } => (None, false),
        other if crate::query::executor::is_read_only_sql_stmt(other) => (None, false),
        _ => (None, true),
    }
}

fn handle_admin_rollback_migration(
    db: &TrajectDb,
    req: &HttpRequest,
    role: Option<&str>,
) -> HttpResponse {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => return HttpResponse::error_json(400, "invalid UTF-8 JSON body"),
    };
    let parsed = match json::parse(body_str) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid JSON: {e}")),
    };
    let Some(version) = parsed
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return HttpResponse::error_json(400, "missing required field 'version'");
    };
    let inverse_sqls: Vec<String> = parsed
        .get("inverse_sqls")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    // Pre-parse every inverse statement before mutating state so malformed rollback payloads fail
    // fast without partial execution or deleting the applied migration record.
    for (idx, sql) in inverse_sqls.iter().enumerate() {
        if let Err(e) = crate::query::parser::parse_query(sql) {
            let mut resp = BTreeMap::new();
            resp.insert("version".into(), JsonValue::String(version.to_string()));
            resp.insert("removed".into(), JsonValue::Bool(false));
            resp.insert("inverse_executed".into(), JsonValue::Int(0));
            resp.insert(
                "error".into(),
                JsonValue::String(format!(
                    "migration '{version}' inverse statement {}/{} parse failed: {e}",
                    idx + 1,
                    inverse_sqls.len()
                )),
            );
            return HttpResponse::json(400, JsonValue::Object(resp).to_canonical_string());
        }
    }
    let Ok(_mig_lock) = db.migration_exec_lock().lock() else {
        return HttpResponse::error_json(500, "migration execution lock poisoned");
    };
    // One intent before any inverse statement runs or the record is removed (`TRA-88`).
    if let Err(e) = db.require_audit_intent(role, &format!("migration.rollback:{version}")) {
        return HttpResponse::error_json(e.http_status(), &e.to_string());
    }
    let mut rolled_back_stmts = 0usize;
    let rb_session = format!(
        "__admin_mig_rb_{}_{}__",
        version,
        crate::engine::next_stateless_tx_session_id("migrb")
            .trim_start_matches(crate::engine::STATELESS_TX_SESSION_PREFIX)
    );
    for (idx, sql) in inverse_sqls.iter().enumerate() {
        match db.query_in_session_replicated_apply(sql, role, &rb_session) {
            Ok(_) => rolled_back_stmts += 1,
            Err(e) => {
                let _ = db.rollback_tx_in(&rb_session);
                let err_msg = format!(
                    "migration '{version}' inverse statement {}/{} ({sql}) failed: {e}",
                    idx + 1,
                    inverse_sqls.len()
                );
                let _ = db.audit_logger().log_event(
                    role.unwrap_or("admin"),
                    role.unwrap_or("admin"),
                    "*",
                    "migration.rollback_failed",
                    err_msg.clone(),
                    "error",
                );
                let mut resp = BTreeMap::new();
                resp.insert("version".into(), JsonValue::String(version.to_string()));
                resp.insert("removed".into(), JsonValue::Bool(false));
                resp.insert(
                    "inverse_executed".into(),
                    JsonValue::Int(rolled_back_stmts as i64),
                );
                resp.insert("error".into(), JsonValue::String(err_msg));
                return HttpResponse::json(500, JsonValue::Object(resp).to_canonical_string())
                    .with_header("X-TrajectDB-Error-Class", migration_error_class(&e));
            }
        }
    }
    if db.in_transaction_in(&rb_session) {
        let _ = db.rollback_tx_in(&rb_session);
        let err_msg = format!(
            "migration '{version}' rollback left an uncommitted transaction open; rolled back"
        );
        let _ = db.audit_logger().log_event(
            role.unwrap_or("admin"),
            role.unwrap_or("admin"),
            "*",
            "migration.rollback_failed",
            err_msg.clone(),
            "error",
        );
        let mut resp = BTreeMap::new();
        resp.insert("version".into(), JsonValue::String(version.to_string()));
        resp.insert("removed".into(), JsonValue::Bool(false));
        resp.insert(
            "inverse_executed".into(),
            JsonValue::Int(rolled_back_stmts as i64),
        );
        resp.insert("error".into(), JsonValue::String(err_msg));
        return HttpResponse::json(500, JsonValue::Object(resp).to_canonical_string())
            .with_header("X-TrajectDB-Error-Class", "deterministic_client");
    }
    let removed = match db.migrations().remove_applied(version) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error_json(500, &format!("rollback record remove failed: {e}")),
    };
    let _ = db.sync_catalog_to_stateless_s3();
    let mut resp = BTreeMap::new();
    resp.insert("version".into(), JsonValue::String(version.to_string()));
    resp.insert("removed".into(), JsonValue::Bool(removed));
    resp.insert(
        "inverse_executed".into(),
        JsonValue::Int(rolled_back_stmts as i64),
    );
    HttpResponse::json(200, JsonValue::Object(resp).to_canonical_string())
}

fn validate_local_export_path(
    db: &TrajectDb,
    raw_path: &str,
    default_subdir: &str,
) -> std::result::Result<String, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("path cannot be empty".into());
    }
    if trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("path cannot contain NUL, backslashes, or control characters".into());
    }
    if trimmed.contains("..") {
        return Err("path cannot contain '..' traversal".into());
    }
    let path = std::path::Path::new(trimmed);
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err("path cannot contain '..' traversal".into());
        }
    }
    let allowed_dir = {
        let guard = db
            .inner
            .read()
            .map_err(|e| format!("engine lock poisoned: {e}"))?;
        guard
            .config
            .copy_allowed_dir
            .clone()
            .unwrap_or_else(|| guard.config.data_dir.join(default_subdir))
    };
    let canonical = crate::security::validate_copy_path(path, &allowed_dir)
        .map_err(|e| e.to_string())?;
    Ok(canonical.to_string_lossy().into_owned())
}

fn handle_admin_backup(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    // Fail closed when authentication is disabled (`trajectdb serve` without
    // `--api-keys-file` / `TRAJECTDB_API_KEYS_FILE` or OIDC). Online admin backups
    // mutate disk under `<data_dir>/backups` and must never run unauthenticated.
    if !db.requires_auth() {
        return HttpResponse::error_json(
            401,
            "admin backup endpoint requires authentication: start the server with --api-keys-file / TRAJECTDB_API_KEYS_FILE (or OIDC) and pass an admin key, or run offline 'trajectdb backup --data-dir <SRC> --out <DST>'",
        );
    }
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => return HttpResponse::error_json(400, "invalid UTF-8 JSON body"),
    };
    let parsed = match json::parse(body_str) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid JSON: {e}")),
    };
    let Some(out_dir) = parsed
        .get("out")
        .or_else(|| parsed.get("backup_dir"))
        .or_else(|| parsed.get("path"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return HttpResponse::error_json(400, "missing required field 'out' (backup destination directory)");
    };
    if out_dir == "." || out_dir.starts_with("./") || out_dir.starts_with(".\\") {
        return HttpResponse::error_json(
            400,
            &format!(
                "relative path '{out_dir}' is not allowed on POST /api/v1/admin/backup (online backups write on the server under <data_dir>/backups/<name>, not the client's current working directory); pass a plain backup name such as 'snap-01' or an absolute path inside --copy-allowed-dir"
            ),
        );
    }
    let validated_out = match validate_local_export_path(db, out_dir, "backups") {
        Ok(p) => p,
        Err(msg) => return HttpResponse::error_json(400, &msg),
    };
    match db.backup_to(&validated_out) {
        Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_rl_rollout_forest(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
        "",
        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
    ) else {
        return query_governor_busy_json();
    };
    let parsed = if req.body.is_empty() {
        JsonValue::Object(BTreeMap::new())
    } else {
        let Ok(s) = std::str::from_utf8(&req.body) else {
            return HttpResponse::error_json(400, "invalid UTF-8 JSON body");
        };
        match json::parse(s) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error_json(400, &format!("invalid JSON: {e}")),
        }
    };
    let method = match parsed.get("method").and_then(|v| v.as_str()) {
        Some(m) => match crate::rl::forest_io::RolloutForestMethod::from_str_opt(m) {
            Some(parsed_m) => parsed_m,
            None => {
                return HttpResponse::error_json(
                    400,
                    &format!("invalid method '{m}' (expected grpo, bellman, gae, or rloo)"),
                );
            }
        },
        None => crate::rl::forest_io::RolloutForestMethod::Grpo,
    };
    let query = crate::rl::forest_io::RolloutForestQuery {
        prompt_group: parsed
            .get("prompt_group")
            .or_else(|| parsed.get("group_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        project_id: parsed
            .get("project_id")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        gamma: parsed
            .get("gamma")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.99),
        gae_lambda: parsed
            .get("gae_lambda")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.95),
        method,
        limit: parsed
            .get("limit")
            .and_then(|v| v.as_i64())
            .filter(|&i| i >= 0)
            .map(|i| (i as usize).min(500_000)),
        hydrate_top_k: parsed
            .get("hydrate_top_k")
            .and_then(|v| v.as_i64())
            .filter(|&i| i >= 0)
            .map(|i| (i as usize).min(256))
            .unwrap_or(0),
        input_price_per_1m: parsed
            .get("input_price_per_1m")
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(3.0),
        cached_price_per_1m: parsed
            .get("cached_price_per_1m")
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(0.30),
    };
    let wants_arrow = req
        .headers
        .get("accept")
        .is_some_and(|a| a.contains("application/vnd.apache.arrow.stream"))
        || parse_query_param(&req.query, "format")
            .is_some_and(|f| f.eq_ignore_ascii_case("arrow"));

    match db.query_rollout_forest_with_role(&query, principal.resolved_role.as_deref()) {
        Ok((forest, rows)) => {
            if wants_arrow {
                match crate::rl::forest_io::encode_rollout_forest_arrow_ipc(&rows) {
                    Ok(bytes) => {
                        HttpResponse::bytes(200, "application/vnd.apache.arrow.stream", bytes)
                    }
                    Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
                }
            } else {
                let body =
                    crate::rl::forest_io::rollout_forest_to_json(&forest, &rows).to_canonical_string();
                HttpResponse::json(200, body)
            }
        }
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_analytics_kv_cache(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
        "",
        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
    ) else {
        return query_governor_busy_json();
    };
    let project_id = parse_query_param(&req.query, "project_id");
    let mut cfg = crate::query::kv_telemetry::KvCacheAnalysisConfig::default();
    if let Some(ip) = parse_query_param(&req.query, "input_price").and_then(|s| s.parse::<f64>().ok())
        && ip.is_finite()
        && ip >= 0.0
    {
        cfg.input_price_per_1m = ip;
    }
    if let Some(cp) = parse_query_param(&req.query, "cached_price").and_then(|s| s.parse::<f64>().ok())
        && cp.is_finite()
        && cp >= 0.0
    {
        cfg.cached_price_per_1m = cp;
    }
    if let Some(mc) = parse_query_param(&req.query, "limit").and_then(|s| s.parse::<usize>().ok()) {
        cfg.max_cliffs = mc.clamp(1, 500);
    }
    if let Some(h) = parse_query_param(&req.query, "hydrate") {
        cfg.hydrate_cliff_samples = matches!(h.as_str(), "1" | "true" | "TRUE" | "yes");
    }
    match db.analyze_kv_cache_with_role(
        project_id.as_deref(),
        &cfg,
        principal.resolved_role.as_deref(),
    ) {
        Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

fn handle_analytics_agent_loops(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Some(_permit) = global_query_governor().acquire_for_sql_timeout(
        "",
        DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT,
    ) else {
        return query_governor_busy_json();
    };
    let project_id = parse_query_param(&req.query, "project_id");
    let mut cfg = crate::query::kv_telemetry::AgentLoopConfig::default();
    if let Some(mr) =
        parse_query_param(&req.query, "min_repeats").and_then(|s| s.parse::<usize>().ok())
    {
        cfg.min_consecutive_repeats = mr.clamp(2, 100);
    }
    if let Some(lim) = parse_query_param(&req.query, "limit").and_then(|s| s.parse::<usize>().ok()) {
        cfg.limit = lim.clamp(1, 10_000);
    }
    match db.detect_agent_loops_with_role(
        project_id.as_deref(),
        &cfg,
        principal.resolved_role.as_deref(),
    ) {
        Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}

// ── v1.8.0 Factorized Merkle-DAG Algebra & Vectorized Analytics REST / MCP Core ──────────────────

fn parse_http_json_object_or_empty(req: &HttpRequest) -> std::result::Result<JsonValue, HttpResponse> {
    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return Err(HttpResponse::error_json(400, "invalid UTF-8 JSON body"));
    };
    let trimmed = body_str.trim();
    if trimmed.is_empty() {
        return Ok(JsonValue::Object(BTreeMap::new()));
    }
    let val = match json::parse(trimmed) {
        Ok(v) => v,
        Err(e) => return Err(HttpResponse::error_json(400, &format!("invalid JSON: {e}"))),
    };
    if !matches!(val, JsonValue::Object(_)) {
        return Err(HttpResponse::error_json(
            400,
            "expected JSON object request body",
        ));
    }
    Ok(val)
}

fn db_err_json_resp(e: &crate::error::DbError) -> HttpResponse {
    HttpResponse::json(e.http_status(), e.to_json().to_canonical_string())
}

fn db_err_to_http_resp(e: crate::error::DbError) -> HttpResponse {
    let status = match &e {
        crate::error::DbError::InvalidArgument(msg)
            if msg.to_ascii_lowercase().contains("permission denied") =>
        {
            403
        }
        other => other.http_status(),
    };
    HttpResponse::error_json(status, &e.to_string())
}

fn json_opt_tenant(val: &JsonValue) -> crate::error::Result<Option<String>> {
    let raw = val.get("tenant").or_else(|| val.get("tenant_id"));
    match raw {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.len() > 256 {
                return Err(crate::error::DbError::InvalidArgument(
                    "tenant must be a non-empty string <= 256 bytes".into(),
                ));
            }
            Ok(Some(trimmed.to_string()))
        }
        Some(_) => Err(crate::error::DbError::InvalidArgument(
            "tenant must be a string".into(),
        )),
    }
}

fn json_opt_bounded_usize(
    val: &JsonValue,
    keys: &[&str],
    default: usize,
    min: usize,
    max: usize,
) -> crate::error::Result<usize> {
    for &k in keys {
        if let Some(v) = val.get(k) {
            if matches!(v, JsonValue::Null) {
                continue;
            }
            return match v {
                JsonValue::Int(i) if *i >= (min as i64) && *i <= (max as i64) => Ok(*i as usize),
                _ => Err(crate::error::DbError::InvalidArgument(format!(
                    "'{k}' must be an integer in {min}..={max}"
                ))),
            };
        }
    }
    Ok(default)
}

fn json_opt_bounded_usize_opt(
    val: &JsonValue,
    keys: &[&str],
    min: usize,
    max: usize,
) -> crate::error::Result<Option<usize>> {
    for &k in keys {
        if let Some(v) = val.get(k) {
            if matches!(v, JsonValue::Null) {
                return Ok(None);
            }
            return match v {
                JsonValue::Int(i) if *i >= (min as i64) && *i <= (max as i64) => {
                    Ok(Some(*i as usize))
                }
                _ => Err(crate::error::DbError::InvalidArgument(format!(
                    "'{k}' must be an integer in {min}..={max}"
                ))),
            };
        }
    }
    Ok(None)
}

fn json_opt_finite_f64(
    val: &JsonValue,
    keys: &[&str],
    default: f64,
    allow_negative: bool,
    strictly_positive: bool,
) -> crate::error::Result<f64> {
    for &k in keys {
        if let Some(v) = val.get(k) {
            if matches!(v, JsonValue::Null) {
                continue;
            }
            let Some(f) = v.as_f64() else {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "'{k}' must be a finite number"
                )));
            };
            if !f.is_finite() {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "'{k}' must be finite"
                )));
            }
            if strictly_positive && f <= 0.0 {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "'{k}' must be > 0.0"
                )));
            }
            if !allow_negative && f < 0.0 {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "'{k}' must be >= 0.0"
                )));
            }
            return Ok(f);
        }
    }
    Ok(default)
}

fn json_opt_bool(val: &JsonValue, key: &str, default: bool) -> crate::error::Result<bool> {
    match val.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(JsonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(crate::error::DbError::InvalidArgument(format!(
            "'{key}' must be a boolean"
        ))),
    }
}

fn json_req_str<'a>(val: &'a JsonValue, keys: &[&str], label: &str) -> crate::error::Result<&'a str> {
    for &k in keys {
        if let Some(v) = val.get(k) {
            return match v {
                JsonValue::String(s) if !s.trim().is_empty() => Ok(s.as_str()),
                _ => Err(crate::error::DbError::InvalidArgument(format!(
                    "'{label}' must be a non-empty string"
                ))),
            };
        }
    }
    Err(crate::error::DbError::InvalidArgument(format!(
        "missing required field '{label}'"
    )))
}

fn json_req_scalar_string(val: &JsonValue, key: &str) -> crate::error::Result<String> {
    match val.get(key) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        Some(JsonValue::Int(i)) => Ok(i.to_string()),
        Some(JsonValue::Float(f)) if f.is_finite() => Ok(f.to_string()),
        Some(JsonValue::Bool(b)) => Ok(if *b { "true".into() } else { "false".into() }),
        None | Some(JsonValue::Null) => Err(crate::error::DbError::InvalidArgument(format!(
            "missing required field '{key}'"
        ))),
        _ => Err(crate::error::DbError::InvalidArgument(format!(
            "'{key}' must be a scalar value"
        ))),
    }
}

fn exec_merkle_scan_pii_json(
    db: &TrajectDb,
    val: &JsonValue,
    active_role: Option<&str>,
) -> crate::error::Result<JsonValue> {
    let req_tenant = json_opt_tenant(val)?;
    let limit = json_opt_bounded_usize(val, &["limit"], 10_000, 1, 10_000)?;
    let eff_tenant =
        crate::query::executor::resolve_merkle_tenant_scope(db, req_tenant.as_deref(), active_role)?;
    let dag = crate::query::dag_algebra::FactorizedMerkleDag::from_db_with_role(
        db,
        eff_tenant.as_deref(),
        active_role,
    )?;
    let mut res = dag.scan_pii_secrets_semiring()?;
    if res.matched_trajectories.len() > limit {
        res.matched_trajectories.truncate(limit);
    }
    Ok(res.to_json())
}

fn exec_merkle_scan_patterns_json(
    db: &TrajectDb,
    val: &JsonValue,
    active_role: Option<&str>,
) -> crate::error::Result<JsonValue> {
    let Some(arr) = val.get("patterns").and_then(|v| v.as_array()) else {
        return Err(crate::error::DbError::InvalidArgument(
            "missing required 'patterns' array".into(),
        ));
    };
    if arr.is_empty() || arr.len() > crate::query::dag_algebra::MAX_PATTERN_SLOTS {
        return Err(crate::error::DbError::InvalidArgument(format!(
            "'patterns' must contain between 1 and {} strings",
            crate::query::dag_algebra::MAX_PATTERN_SLOTS
        )));
    }
    let mut patterns: Vec<String> = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(crate::error::DbError::InvalidArgument(
                "every entry in 'patterns' must be a string".into(),
            ));
        };
        if s.is_empty() || s.len() > 4096 {
            return Err(crate::error::DbError::InvalidArgument(
                "each pattern must be 1..=4096 bytes".into(),
            ));
        }
        patterns.push(s.to_string());
    }
    let case_insensitive = json_opt_bool(val, "case_insensitive", false)?;
    let req_tenant = json_opt_tenant(val)?;
    let limit = json_opt_bounded_usize(val, &["limit"], 10_000, 1, 10_000)?;
    let eff_tenant =
        crate::query::executor::resolve_merkle_tenant_scope(db, req_tenant.as_deref(), active_role)?;
    let dag = crate::query::dag_algebra::FactorizedMerkleDag::from_db_with_role(
        db,
        eff_tenant.as_deref(),
        active_role,
    )?;
    let pat_refs: Vec<&str> = patterns.iter().map(String::as_str).collect();
    let mut res = dag.scan_patterns_semiring(&pat_refs, case_insensitive)?;
    if res.matched_trajectories.len() > limit {
        res.matched_trajectories.truncate(limit);
    }
    Ok(res.to_json())
}

fn exec_merkle_bm25_json(
    db: &TrajectDb,
    val: &JsonValue,
    active_role: Option<&str>,
) -> crate::error::Result<JsonValue> {
    let query = json_req_str(val, &["query"], "query")?;
    if query.len() > 65_536 {
        return Err(crate::error::DbError::InvalidArgument(
            "'query' must be <= 65536 bytes".into(),
        ));
    }
    let top_k = json_opt_bounded_usize(val, &["top_k", "limit"], 20, 1, 10_000)?;
    let k1 = json_opt_finite_f64(val, &["k1"], 1.2, false, false)?;
    let b = json_opt_finite_f64(val, &["b"], 0.75, false, false)?;
    if b > 1.0 {
        return Err(crate::error::DbError::InvalidArgument(
            "'b' must be in 0.0..=1.0".into(),
        ));
    }
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant =
        crate::query::executor::resolve_merkle_tenant_scope(db, req_tenant.as_deref(), active_role)?;
    let dag = crate::query::dag_algebra::FactorizedMerkleDag::from_db_with_role(
        db,
        eff_tenant.as_deref(),
        active_role,
    )?;
    let cfg = crate::query::dag_algebra::Bm25Config { k1, b, top_k };
    let max_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8);
    let res = dag.search_bm25_factorized_with_config(query, &cfg, max_threads)?;
    Ok(res.to_json())
}

fn exec_merkle_causal_forks_json(
    db: &TrajectDb,
    val: &JsonValue,
    active_role: Option<&str>,
) -> crate::error::Result<JsonValue> {
    let min_support =
        json_opt_bounded_usize(val, &["min_support"], 5, 1, 10_000_000)? as u64;
    let min_failure_lift =
        json_opt_finite_f64(val, &["min_failure_lift", "min_lift"], 0.0, true, false)?;
    let min_chi2 = json_opt_finite_f64(val, &["min_chi2"], 0.0, false, false)?;
    let top_k = json_opt_bounded_usize(val, &["top_k", "limit"], 20, 1, 10_000)?;
    let preview_max_bytes =
        json_opt_bounded_usize(val, &["preview_max_bytes"], 256, 0, 4096)?;
    let only_positive_lift = json_opt_bool(val, "only_positive_lift", true)?;
    let require_multi_child_fork = json_opt_bool(val, "require_multi_child_fork", true)?;
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant =
        crate::query::executor::resolve_merkle_tenant_scope(db, req_tenant.as_deref(), active_role)?;
    let dag = crate::query::dag_algebra::FactorizedMerkleDag::from_db_with_role(
        db,
        eff_tenant.as_deref(),
        active_role,
    )?;
    let cfg = crate::query::dag_algebra::CausalForkConfig {
        min_support,
        min_failure_lift,
        min_chi2,
        top_k,
        preview_max_bytes,
        only_positive_lift,
        require_multi_child_fork,
    };
    let res = dag.discover_causal_failure_forks(&cfg)?;
    Ok(res.to_json())
}

fn exec_merkle_simulate_kv_json(
    db: &TrajectDb,
    val: &JsonValue,
    active_role: Option<&str>,
) -> crate::error::Result<JsonValue> {
    let replicas = json_opt_bounded_usize(
        val,
        &["replicas", "num_gpu_replicas"],
        8,
        1,
        crate::query::dag_algebra::MAX_GPU_REPLICAS,
    )?;
    let input_usd_per_1m =
        json_opt_finite_f64(val, &["input_usd_per_1m", "input_usd"], 3.0, false, false)?;
    let cached_input_usd_per_1m = json_opt_finite_f64(
        val,
        &["cached_input_usd_per_1m", "cached_usd"],
        0.30,
        false,
        false,
    )?;
    let strip_dynamic_root_prefix = json_opt_bool(val, "strip_dynamic_root_prefix", true)?;
    let max_context_turns =
        json_opt_bounded_usize_opt(val, &["max_context_turns", "max_turns"], 1, 250_000)?
            .map(|v| v as u32);
    let max_load_imbalance =
        json_opt_finite_f64(val, &["max_load_imbalance"], 0.15, false, false)?;
    let monthly_scale_factor =
        json_opt_finite_f64(val, &["monthly_scale_factor"], 30.0, false, false)?;
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant =
        crate::query::executor::resolve_merkle_tenant_scope(db, req_tenant.as_deref(), active_role)?;
    let dag = crate::query::dag_algebra::FactorizedMerkleDag::from_db_with_role(
        db,
        eff_tenant.as_deref(),
        active_role,
    )?;
    let cfg = crate::query::dag_algebra::KvCounterfactualConfig {
        input_usd_per_1m,
        cached_input_usd_per_1m,
        strip_dynamic_root_prefix,
        max_context_turns,
        num_gpu_replicas: replicas,
        max_load_imbalance,
        monthly_scale_factor,
    };
    let res = dag.simulate_kv_counterfactual_and_routing(&cfg)?;
    Ok(res.to_json())
}

fn parse_opt_where_expr(val: &JsonValue) -> crate::error::Result<Option<crate::query::ast::Expr>> {
    match val.get("where") {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) if s.trim().is_empty() => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(crate::query::parser::parse_expr_str(s)?)),
        Some(_) => Err(crate::error::DbError::InvalidArgument(
            "'where' must be a SQL expression string".into(),
        )),
    }
}

fn exec_analytics_cohort_retention_json(
    db: &TrajectDb,
    val: &JsonValue,
    active_role: Option<&str>,
) -> crate::error::Result<JsonValue> {
    let table_str = json_req_str(val, &["table"], "table")?;
    let entity_str = json_req_str(val, &["entity_col"], "entity_col")?;
    let bucket_str = json_req_str(val, &["bucket_col"], "bucket_col")?;
    let (table, table_raw_name) = crate::query::parser::parse_table_ref_str(table_str)?;
    let entity_expr = crate::query::parser::parse_expr_str(entity_str)?;
    let bucket_expr = crate::query::parser::parse_expr_str(bucket_str)?;
    let where_clause = parse_opt_where_expr(val)?;
    let stmt = crate::query::ast::Statement::AnalyzeCohortRetention {
        table,
        table_raw_name,
        entity_expr,
        bucket_expr,
        where_clause,
    };
    let qr = crate::query::executor::execute_statement(db, stmt, active_role)?;
    let mut out = match qr.extra_json {
        Some(JsonValue::Object(m)) => m,
        _ => BTreeMap::new(),
    };
    let row_objs: Vec<JsonValue> = qr
        .rows
        .iter()
        .map(|r| {
            let mut rm = BTreeMap::new();
            for (c, v) in qr.columns.iter().zip(r.iter()) {
                rm.insert(c.clone(), v.clone());
            }
            JsonValue::Object(rm)
        })
        .collect();
    out.insert("rows".into(), JsonValue::Array(row_objs));
    Ok(JsonValue::Object(out))
}

fn exec_analytics_drift_json(
    db: &TrajectDb,
    val: &JsonValue,
    active_role: Option<&str>,
) -> crate::error::Result<JsonValue> {
    let table_str = json_req_str(val, &["table"], "table")?;
    let val_str = json_req_str(val, &["value_col", "val_col"], "value_col")?;
    let split_str = json_req_str(val, &["split_col"], "split_col")?;
    let baseline_value = json_req_scalar_string(val, "baseline")?;
    let current_value = json_req_scalar_string(val, "current")?;
    let bins = json_opt_bounded_usize(val, &["bins"], 20, 1, 4096)?;
    let (table, table_raw_name) = crate::query::parser::parse_table_ref_str(table_str)?;
    let val_expr = crate::query::parser::parse_expr_str(val_str)?;
    let split_expr = crate::query::parser::parse_expr_str(split_str)?;
    let where_clause = parse_opt_where_expr(val)?;
    let stmt = crate::query::ast::Statement::AnalyzeDrift {
        table,
        table_raw_name,
        val_expr,
        split_expr,
        baseline_value,
        current_value,
        bins,
        where_clause,
    };
    let qr = crate::query::executor::execute_statement(db, stmt, active_role)?;
    Ok(match qr.extra_json {
        Some(extra) => extra,
        None => qr.to_json(),
    })
}

fn exec_analytics_changepoints_json(
    db: &TrajectDb,
    val: &JsonValue,
    active_role: Option<&str>,
) -> crate::error::Result<JsonValue> {
    let table_str = json_req_str(val, &["table"], "table")?;
    let val_str = json_req_str(val, &["value_col", "val_col"], "value_col")?;
    let (table, table_raw_name) = crate::query::parser::parse_table_ref_str(table_str)?;
    let val_expr = crate::query::parser::parse_expr_str(val_str)?;
    let order_by = match val.get("order_by") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if s.trim().is_empty() => None,
        Some(JsonValue::String(s)) => Some(crate::query::parser::parse_order_by_item_str(s)?),
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'order_by' must be a column or expression string".into(),
            ));
        }
    };
    let drift_k = json_opt_finite_f64(val, &["drift_k", "drift"], 0.5, false, false)?;
    let threshold_h = json_opt_finite_f64(val, &["threshold_h", "threshold"], 5.0, false, true)?;
    let mad_window = json_opt_bounded_usize_opt(val, &["mad_window"], 1, 100_000)?;
    let mad_z = if val.get("mad_z").is_some() && !matches!(val.get("mad_z"), Some(JsonValue::Null)) {
        Some(json_opt_finite_f64(val, &["mad_z"], 3.5, false, true)?)
    } else {
        None
    };
    let limit = json_opt_bounded_usize_opt(val, &["limit"], 1, 10_000)?;
    let where_clause = parse_opt_where_expr(val)?;
    let stmt = crate::query::ast::Statement::DetectChangepoints {
        table,
        table_raw_name,
        val_expr,
        order_by,
        drift_k,
        threshold_h,
        mad_window,
        mad_z,
        where_clause,
        limit,
    };
    let qr = crate::query::executor::execute_statement(db, stmt, active_role)?;
    Ok(match qr.extra_json {
        Some(extra) => extra,
        None => qr.to_json(),
    })
}

fn exec_analytics_correlation_json(
    db: &TrajectDb,
    val: &JsonValue,
    active_role: Option<&str>,
) -> crate::error::Result<JsonValue> {
    let table_str = json_req_str(val, &["table"], "table")?;
    let Some(cols_arr) = val.get("columns").and_then(|v| v.as_array()) else {
        return Err(crate::error::DbError::InvalidArgument(
            "missing required 'columns' array".into(),
        ));
    };
    if !(2..=32).contains(&cols_arr.len()) {
        return Err(crate::error::DbError::InvalidArgument(
            "'columns' must contain between 2 and 32 column expressions".into(),
        ));
    }
    let (table, table_raw_name) = crate::query::parser::parse_table_ref_str(table_str)?;
    let mut columns = Vec::with_capacity(cols_arr.len());
    for item in cols_arr {
        let Some(s) = item.as_str() else {
            return Err(crate::error::DbError::InvalidArgument(
                "each entry in 'columns' must be a string".into(),
            ));
        };
        let expr = crate::query::parser::parse_expr_str(s)?;
        let name = crate::query::parser::expr_display_name(&expr);
        columns.push((name, expr));
    }
    let where_clause = parse_opt_where_expr(val)?;
    let stmt = crate::query::ast::Statement::AnalyzeCorrelation {
        table,
        table_raw_name,
        columns,
        where_clause,
    };
    let qr = crate::query::executor::execute_statement(db, stmt, active_role)?;
    Ok(match qr.extra_json {
        Some(extra) => extra,
        None => qr.to_json(),
    })
}

fn handle_merkle_scan_pii(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_merkle_scan_pii_json(db, &val, principal.resolved_role.as_deref()) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_merkle_scan_patterns(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_merkle_scan_patterns_json(db, &val, principal.resolved_role.as_deref()) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_merkle_bm25(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_merkle_bm25_json(db, &val, principal.resolved_role.as_deref()) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_merkle_causal_forks(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_merkle_causal_forks_json(db, &val, principal.resolved_role.as_deref()) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_merkle_simulate_kv(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_merkle_simulate_kv_json(db, &val, principal.resolved_role.as_deref()) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_analytics_cohort_retention(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_analytics_cohort_retention_json(db, &val, principal.resolved_role.as_deref()) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_analytics_drift(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_analytics_drift_json(db, &val, principal.resolved_role.as_deref()) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_analytics_changepoints(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_analytics_changepoints_json(db, &val, principal.resolved_role.as_deref()) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_analytics_correlation(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_analytics_correlation_json(db, &val, principal.resolved_role.as_deref()) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_iceberg_create_namespace(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal_can_write_globally(db, principal) {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid UTF-8 JSON body");
    };
    let parsed = match json::parse(body_str) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid JSON: {e}")),
    };
    let ns_name = parsed
        .get("namespace")
        .and_then(|v| match v {
            JsonValue::Array(arr) => arr.first().and_then(|x| x.as_str()).map(str::to_string),
            JsonValue::String(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();
    if ns_name.is_empty() {
        return HttpResponse::error_json(400, "missing required field 'namespace'");
    }
    if !crate::storage::iceberg_catalog::IcebergRestCatalog::namespace_allowed(
        &ns_name,
        principal.is_admin,
        &principal.tenant_scopes,
    ) {
        return HttpResponse::error_json(
            403,
            &format!("forbidden: namespace '{ns_name}' outside tenant scope"),
        );
    }
    let mut props = BTreeMap::new();
    if let Some(JsonValue::Object(map)) = parsed.get("properties") {
        for (k, v) in map {
            if let Some(sv) = v.as_str() {
                props.insert(k.clone(), sv.to_string());
            }
        }
    }
    let (status, val) = db.iceberg_catalog().create_namespace(&ns_name, props);
    HttpResponse::json(status, val.to_canonical_string())
}

fn handle_iceberg_rest_dynamic(
    db: &TrajectDb,
    req: &HttpRequest,
    segs: &[&str],
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let ns = url_decode_path_segment(segs[2]);
    if !crate::storage::iceberg_catalog::IcebergRestCatalog::namespace_allowed(
        &ns,
        principal.is_admin,
        &principal.tenant_scopes,
    ) {
        return HttpResponse::error_json(
            403,
            &format!("forbidden: namespace '{ns}' outside tenant scope"),
        );
    }
    let cat = db.iceberg_catalog();
    match (req.method.as_str(), segs.len()) {
        ("GET", 3) => {
            let (status, val) = cat.get_namespace(&ns);
            HttpResponse::json(status, val.to_canonical_string())
        }
        ("DELETE", 3) => {
            if !principal_can_write_globally(db, principal) {
                return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
            }
            let (status, val) = cat.drop_namespace(&ns);
            if status == 204 {
                HttpResponse::bytes(204, "application/json", Vec::new())
            } else {
                HttpResponse::json(status, val.to_canonical_string())
            }
        }
        ("GET", 4) if segs[3] == "tables" => {
            let (status, val) = cat.list_tables(&ns);
            HttpResponse::json(status, val.to_canonical_string())
        }
        ("POST", 4) if segs[3] == "tables" => {
            if !principal_can_write_globally(db, principal) {
                return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
            }
            let Ok(body_str) = std::str::from_utf8(&req.body) else {
                return HttpResponse::error_json(400, "invalid UTF-8 JSON body");
            };
            let parsed = match json::parse(body_str) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(400, &format!("invalid JSON: {e}")),
            };
            let Some(tname) = parsed.get("name").and_then(|v| v.as_str()) else {
                return HttpResponse::error_json(400, "missing required field 'name'");
            };
            let mut fields = Vec::new();
            if let Some(JsonValue::Array(farr)) =
                parsed.get("schema").and_then(|s| s.get("fields"))
            {
                for (idx, f) in farr.iter().enumerate() {
                    let id = f
                        .get("id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or((idx + 1) as i64) as i32;
                    let fname = f
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("col")
                        .to_string();
                    let ftype = f
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("string")
                        .to_string();
                    let required = f
                        .get("required")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    fields.push(crate::storage::iceberg_catalog::IcebergFieldDef::new(
                        id, fname, ftype, required,
                    ));
                }
            }
            if fields.is_empty() {
                fields.push(crate::storage::iceberg_catalog::IcebergFieldDef::new(
                    1,
                    "id",
                    "string",
                    false,
                ));
            }
            let mut props = BTreeMap::new();
            if let Some(JsonValue::Object(map)) = parsed.get("properties") {
                for (k, v) in map {
                    if let Some(sv) = v.as_str() {
                        props.insert(k.clone(), sv.to_string());
                    }
                }
            }
            // Confine table location to server-managed warehouse root for non-admin callers
            // so a tenant can NEVER register an arbitrary `file:///etc/...` or cross-tenant URI!
            let location = if principal.is_admin {
                parsed
                    .get("location")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            } else {
                None
            };
            let (status, val) = cat.create_table(&ns, tname, fields, props, location);
            if (200..300).contains(&status) {
                db.bump_data_generation();
            }
            HttpResponse::json(status, val.to_canonical_string())
        }
        ("GET", 5) if segs[3] == "tables" => {
            let table = url_decode_path_segment(segs[4]);
            let (status, val) = cat.load_table(&ns, &table);
            HttpResponse::json(status, val.to_canonical_string())
        }
        ("POST", 5) if segs[3] == "tables" => {
            if !principal_can_write_globally(db, principal) {
                return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
            }
            let table = url_decode_path_segment(segs[4]);
            let Ok(body_str) = std::str::from_utf8(&req.body) else {
                return HttpResponse::error_json(400, "invalid UTF-8 JSON body");
            };
            let parsed = match json::parse(body_str) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(400, &format!("invalid JSON: {e}")),
            };
            // Parse Iceberg REST CommitTableRequest (`requirements` assert-ref-snapshot-id + `updates` add-snapshot)
            let mut expected_snap: Option<i64> = None;
            if let Some(JsonValue::Array(reqs)) = parsed.get("requirements") {
                for r in reqs {
                    if r.get("type").and_then(|v| v.as_str()) == Some("assert-ref-snapshot-id") {
                        expected_snap = r.get("snapshot-id").and_then(|v| v.as_i64());
                    }
                }
            } else if let Some(exp) = parsed.get("expected_snapshot_id").and_then(|v| v.as_i64()) {
                expected_snap = Some(exp);
            }
            // For non-admin callers, look up the table's registered canonical location prefix
            // so `manifest-list` URIs can NEVER point outside the table's own warehouse path (P1-4).
            let required_location_prefix: Option<String> = if !principal.is_admin {
                let (load_status, load_val) = cat.load_table(&ns, &table);
                if load_status != 200 {
                    return HttpResponse::json(load_status, load_val.to_canonical_string());
                }
                let Some(loc) = load_val
                    .get("metadata")
                    .and_then(|m| m.get("location"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return HttpResponse::error_json(
                        403,
                        "forbidden: Iceberg table lacks a registered canonical location",
                    );
                };
                Some(format!("{}/", loc.trim_end_matches('/')))
            } else {
                None
            };
            let mut commit_opt: Option<crate::storage::iceberg_catalog::IcebergSnapshotCommit> =
                None;
            if let Some(JsonValue::Array(updates)) = parsed.get("updates") {
                for u in updates {
                    if u.get("action").and_then(|v| v.as_str()) == Some("add-snapshot")
                        && let Some(snap) = u.get("snapshot")
                    {
                        let sid = snap
                            .get("snapshot-id")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(1);
                        let mlist = snap
                            .get("manifest-list")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if mlist.contains('\0')
                            || mlist.bytes().any(|b| b < 0x20 || b == 0x7f)
                        {
                            return HttpResponse::error_json(
                                400,
                                "invalid manifest-list URI: NUL and control characters are forbidden",
                            );
                        }
                        if let Some(ref prefix) = required_location_prefix {
                            let low = mlist.to_ascii_lowercase();
                            if mlist.is_empty()
                                || mlist.contains("..")
                                || mlist.contains('\\')
                                || low.contains("%2e%2e")
                                || !mlist.starts_with(prefix.as_str())
                            {
                                return HttpResponse::error_json(
                                    403,
                                    "forbidden: manifest-list URI must reside within the table's registered location without '..' traversal",
                                );
                            }
                        }
                        let added_records = snap
                            .get("summary")
                            .and_then(|s| s.get("added-records"))
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                        let added_files = snap
                            .get("summary")
                            .and_then(|s| s.get("added-data-files"))
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(1);
                        let mut c = crate::storage::iceberg_catalog::IcebergSnapshotCommit::append(
                            sid, mlist,
                        );
                        c.summary
                            .insert("added-records".into(), added_records.to_string());
                        c.summary
                            .insert("added-data-files".into(), added_files.to_string());
                        commit_opt = Some(c);
                    }
                }
            }
            let Some(commit) = commit_opt else {
                return HttpResponse::error_json(
                    400,
                    "missing 'add-snapshot' action in CommitTableRequest updates",
                );
            };
            let (status, val) = cat.commit_table_snapshot(&ns, &table, expected_snap, commit);
            if (200..300).contains(&status) {
                db.bump_data_generation();
            }
            HttpResponse::json(status, val.to_canonical_string())
        }
        ("DELETE", 5) if segs[3] == "tables" => {
            if !principal_can_write_globally(db, principal) {
                return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
            }
            let table = url_decode_path_segment(segs[4]);
            let (status, val) = cat.drop_table(&ns, &table);
            if (200..300).contains(&status) {
                db.bump_data_generation();
            }
            if status == 204 {
                HttpResponse::bytes(204, "application/json", Vec::new())
            } else {
                HttpResponse::json(status, val.to_canonical_string())
            }
        }
        _ => HttpResponse::error_json(404, "not found"),
    }
}

// ── Bidirectional Edge <-> Cloud Merkle-Hash Delta Sync (`POST /api/v1/edge/sync`) ───────────────

const MAX_EDGE_SYNC_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_EDGE_SYNC_MANIFEST_HASHES: usize = 50_000;
const MAX_EDGE_SYNC_CHUNKS: usize = 4_096;
const MAX_EDGE_SYNC_SINGLE_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const MAX_EDGE_SYNC_TOTAL_CHUNK_BYTES: usize = 32 * 1024 * 1024;
const MAX_EDGE_SYNC_SPANS: usize = 10_000;
const MAX_EDGE_SYNC_MEMORIES: usize = 4_096;

fn principal_read_rls_args(
    principal: &AuthenticatedPrincipal,
) -> (Option<&str>, Vec<crate::RlsPolicy>) {
    if principal.is_superuser {
        return (None, Vec::new());
    }
    let role_name = principal.resolved_role.as_deref();
    let role_label = role_name.unwrap_or(principal.actor.as_str()).to_string();
    let extra = extract_principal_rls_predicates(principal)
        .into_iter()
        .enumerate()
        .map(|(i, (col, val))| crate::RlsPolicy {
            policy_name: format!("__principal_rls_{i}"),
            table_name: "spans".to_string(),
            role_name: role_label.clone(),
            filter_column: col,
            filter_value: val,
            created_ns: 0,
        })
        .collect();
    (role_name, extra)
}

fn extract_principal_rls_predicates(principal: &AuthenticatedPrincipal) -> Vec<(String, String)> {
    let mut preds = Vec::new();
    for raw in &principal.tenant_scopes {
        if let Some(body) = raw.strip_prefix("rls:") {
            for pred in body.split('&') {
                if let Some((col, val)) = pred.split_once('=') {
                    let c = col.trim().to_ascii_lowercase();
                    let v = val.trim().to_string();
                    if !c.is_empty() && !v.is_empty() {
                        preds.push((c, v));
                    }
                }
            }
        }
    }
    preds
}

fn normalize_edge_sync_span_json(raw: &JsonValue) -> JsonValue {
    let mut normalized = raw.clone();
    if let JsonValue::Object(ref mut map) = normalized {
        // Map EdgeSpan `timestamp_ms` -> cloud `start_ns` when `start_ns` is not provided
        if !map.contains_key("start_ns")
            && !map.contains_key("start_time")
            && let Some(ts_ms) = map.get("timestamp_ms").and_then(|v| v.as_u64())
        {
            map.insert(
                "start_ns".into(),
                JsonValue::Int(ts_ms.saturating_mul(1_000_000) as i64),
            );
        }
        // Map EdgeSpan `messages` -> cloud `input_messages`
        if !map.contains_key("input_messages")
            && let Some(msgs) = map.get("messages").cloned()
        {
            map.insert("input_messages".into(), msgs);
        }
        // Map EdgeSpan `error_message` -> cloud `status_message`
        if !map.contains_key("status_message")
            && let Some(err) = map.get("error_message").cloned()
        {
            map.insert("status_message".into(), err);
        }
        // Merge EdgeSpan `attrs` into `attributes` so tenant RLS checks see all attributes
        if let Some(JsonValue::Object(edge_attrs)) = map.get("attrs").cloned() {
            let entry = map
                .entry("attributes".into())
                .or_insert_with(|| JsonValue::Object(BTreeMap::new()));
            if let JsonValue::Object(attrs_obj) = entry {
                for (k, v) in edge_attrs {
                    attrs_obj.entry(k).or_insert(v);
                }
            }
        }
    }
    strip_spoofed_internal_raw_id_attrs(&mut normalized);
    normalized
}

fn normalize_edge_sync_memory_json(raw: &JsonValue) -> JsonValue {
    let mut normalized = raw.clone();
    if let JsonValue::Object(ref mut map) = normalized {
        if !map.contains_key("memory_id")
            && let Some(id) = map.get("id").cloned()
        {
            map.insert("memory_id".into(), id);
        }
        if !map.contains_key("valid_from_ns")
            && let Some(ms) = map.get("valid_from_ms").and_then(|v| v.as_u64())
        {
            map.insert(
                "valid_from_ns".into(),
                JsonValue::Int(ms.saturating_mul(1_000_000) as i64),
            );
        }
        if !map.contains_key("valid_until_ns")
            && let Some(ms) = map.get("valid_until_ms").and_then(|v| v.as_u64())
        {
            map.insert(
                "valid_until_ns".into(),
                JsonValue::Int(ms.saturating_mul(1_000_000) as i64),
            );
        }
        if !map.contains_key("recorded_ns")
            && let Some(ms) = map.get("ingested_at_ms").and_then(|v| v.as_u64())
        {
            map.insert(
                "recorded_ns".into(),
                JsonValue::Int(ms.saturating_mul(1_000_000) as i64),
            );
        }
        if !map.contains_key("salience")
            && let Some(imp) = map.get("importance").cloned()
        {
            map.insert("salience".into(), imp);
        }
    }
    normalized
}

fn principal_can_access_memories_table(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
) -> std::result::Result<bool, (u16, String)> {
    principal_can_access_table(db, principal, "memories")
}

fn validate_and_stamp_memory_rls(
    principal: &AuthenticatedPrincipal,
    memories: &mut [MemoryRecord],
) -> std::result::Result<(), String> {
    if principal.is_superuser {
        return Ok(());
    }
    let preds = extract_principal_rls_predicates(principal);
    if preds.is_empty() {
        if principal.is_admin || principal.unscoped_single_tenant {
            return Ok(());
        }
        return Err(
            "cross-tenant memory write rejected: caller has no RLS scope in multi-tenant mode"
                .into(),
        );
    }
    // Pass 1: atomic cross-tenant rejection BEFORE mutating any memory
    for mem in memories.iter() {
        for (col, expected) in &preds {
            if col == "user_id" && !mem.user_id.is_empty() && mem.user_id != *expected {
                return Err(format!(
                    "cross-tenant memory write rejected: user_id='{}' violates policy 'user_id={}'",
                    mem.user_id, expected
                ));
            }
            if col == "agent_name" && !mem.agent_name.is_empty() && mem.agent_name != *expected {
                return Err(format!(
                    "cross-tenant memory write rejected: agent_name='{}' violates policy 'agent_name={}'",
                    mem.agent_name, expected
                ));
            }
            for (k, v) in &mem.attributes {
                if k.eq_ignore_ascii_case(col) {
                    match v.as_str() {
                        Some(actual) => {
                            if !actual.is_empty() && actual != expected {
                                return Err(format!(
                                    "cross-tenant memory write rejected: {}='{}' violates policy '{}={}'",
                                    k, actual, col, expected
                                ));
                            }
                        }
                        None => {
                            return Err(format!(
                                "cross-tenant memory write rejected: attribute '{}' must be a string matching policy '{}={}'",
                                k, col, expected
                            ));
                        }
                    }
                }
            }
        }
    }
    // Pass 2: auto-stamp authenticated caller tenant scope onto every memory
    for mem in memories.iter_mut() {
        for (col, expected) in &preds {
            if col == "user_id" && mem.user_id.is_empty() {
                mem.user_id = expected.clone();
            }
            if col == "agent_name" && mem.agent_name.is_empty() {
                mem.agent_name = expected.clone();
            }
            mem.attributes
                .retain(|k, _| !k.eq_ignore_ascii_case(col) || k == col);
            mem.attributes
                .insert(col.clone(), JsonValue::String(expected.clone()));
        }
    }
    Ok(())
}

fn memory_matches_principal_rls(
    mem: &MemoryRecord,
    principal: &AuthenticatedPrincipal,
    preds: &[(String, String)],
) -> bool {
    if principal.is_superuser {
        return true;
    }
    if preds.is_empty() {
        return principal.is_admin || principal.unscoped_single_tenant;
    }
    preds.iter().all(|(col, expected)| {
        let mut attr_matched = false;
        for (k, v) in &mem.attributes {
            if k.eq_ignore_ascii_case(col) {
                if v.as_str() == Some(expected.as_str()) {
                    attr_matched = true;
                } else {
                    return false;
                }
            }
        }
        if col == "user_id" && mem.user_id == *expected {
            return true;
        }
        if col == "agent_name" && mem.agent_name == *expected {
            return true;
        }
        attr_matched
    })
}

fn handle_edge_sync(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    // Each non-empty push component is authorized separately before committing any of it.
    if !principal.can_write {
        return HttpResponse::error_json(403, "forbidden: role lacks edge sync privileges");
    }
    if req.body.len() > MAX_EDGE_SYNC_BODY_BYTES {
        return HttpResponse::error_json(
            413,
            "edge sync request body exceeds 32 MiB safety cap",
        );
    }
    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8 body");
    };
    let val = match json::parse(body_str) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid JSON: {e}")),
    };
    let Some(mode) = val.get("mode").and_then(|v| v.as_str()) else {
        return HttpResponse::error_json(400, "missing required string field 'mode' ('manifest' or 'push')");
    };

    match mode {
        "manifest" => handle_edge_sync_manifest(db, &val, principal),
        "push" => handle_edge_sync_push(db, &val, principal),
        other => HttpResponse::error_json(
            400,
            &format!("unsupported edge sync mode '{other}' (expected 'manifest' or 'push')"),
        ),
    }
}

fn handle_edge_sync_manifest(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let mut parsed_hashes: Vec<(Hash256, String)> = Vec::new();
    if let Some(arr) = val.get("chunk_hashes").and_then(|v| v.as_array()) {
        if arr.len() > MAX_EDGE_SYNC_MANIFEST_HASHES {
            return HttpResponse::error_json(
                413,
                &format!("manifest exceeds maximum {MAX_EDGE_SYNC_MANIFEST_HASHES} chunk_hashes"),
            );
        }
        parsed_hashes.reserve(arr.len());
        for item in arr {
            let Some(hex_str) = item.as_str() else {
                return HttpResponse::error_json(400, "all 'chunk_hashes' entries must be hex strings");
            };
            let Ok(h) = Hash256::from_hex(hex_str) else {
                return HttpResponse::error_json(
                    400,
                    &format!("invalid 64-hex BLAKE3 chunk hash '{hex_str}'"),
                );
            };
            parsed_hashes.push((h, h.to_hex()));
        }
    }

    let merkle_handle = {
        let Ok(guard) = db.inner.read() else {
            return HttpResponse::error_json(500, "database lock poisoned");
        };
        guard.merkle.read_handle()
    };

    let mut present_hashes = Vec::new();
    let mut missing_hashes = Vec::new();
    for (h, canonical_hex) in parsed_hashes {
        let on_disk = match merkle_handle.contains_chunk_fast(&h) {
            Ok(b) => b,
            Err(e) => return HttpResponse::error_json(500, &e.to_string()),
        };
        // Enforce tenant isolation: non-admin callers only observe chunks owned by their scope
        let visible = on_disk
            && (principal.is_admin || db.can_read_media_for_principal(&canonical_hex, principal));
        if visible {
            present_hashes.push(JsonValue::String(canonical_hex));
        } else {
            missing_hashes.push(JsonValue::String(canonical_hex));
        }
    }

    let mut out = BTreeMap::new();
    out.insert("ok".into(), JsonValue::Bool(true));
    out.insert("mode".into(), JsonValue::String("manifest".into()));
    out.insert("present_chunk_hashes".into(), JsonValue::Array(present_hashes));
    out.insert("missing_chunk_hashes".into(), JsonValue::Array(missing_hashes));

    if let Some(since_ms) = val.get("since_ms").and_then(|v| v.as_u64()) {
        let since_ns = since_ms.saturating_mul(1_000_000);
        let sql = format!(
            "SELECT span_id, trace_id, name, kind, model, status, start_ns, end_ns, \
             input_tokens, output_tokens, cost_usd, output_text \
             FROM spans WHERE start_ns > {since_ns} LIMIT 500"
        );
        let Some(permit) = global_query_governor().acquire_for_sql_timeout(&sql, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
        else {
            return query_governor_busy_json();
        };
        let cloud_spans = match db.query_as_role(&sql, principal.resolved_role.as_deref()) {
            Ok(qr) => qr
                .rows
                .into_iter()
                .map(|row| {
                    let mut m = BTreeMap::new();
                    for (col, cell) in qr.columns.iter().zip(row) {
                        m.insert(col.clone(), cell);
                    }
                    JsonValue::Object(m)
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        drop(permit);
        out.insert("cloud_spans".into(), JsonValue::Array(cloud_spans));

        match principal_can_access_memories_table(db, principal) {
            Ok(true) => {
                let preds = extract_principal_rls_predicates(principal);
                let cloud_memories = {
                    let Ok(guard) = db.inner.read() else {
                        return HttpResponse::error_json(500, "database lock poisoned");
                    };
                    guard
                        .eval_lsm
                        .all_memories()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|m| {
                            m.recorded_ns > since_ns
                                && memory_matches_principal_rls(m, principal, &preds)
                        })
                        .take(500)
                        .map(|m| m.to_json())
                        .collect()
                };
                out.insert("cloud_memories".into(), JsonValue::Array(cloud_memories));
            }
            Ok(false) => {}
            Err((code, msg)) => return HttpResponse::error_json(code, &msg),
        }
    }

    HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
}

fn handle_edge_sync_push(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    // Phase 1: Validate & cryptographically verify ALL uploaded chunks BEFORE any mutation!
    let mut verified_chunks: Vec<(Hash256, Vec<u8>)> = Vec::new();
    let mut total_decoded_bytes: usize = 0;

    if let Some(arr) = val.get("chunks").and_then(|v| v.as_array()) {
        if arr.len() > MAX_EDGE_SYNC_CHUNKS {
            return HttpResponse::error_json(
                413,
                &format!("push exceeds maximum {MAX_EDGE_SYNC_CHUNKS} chunks per request"),
            );
        }
        if !arr.is_empty() && !principal_can_upload(db, principal, "blobs") {
            return HttpResponse::error_json(403, "forbidden: role lacks write access to blobs");
        }
        verified_chunks.reserve(arr.len());
        for item in arr {
            let Some(hash_str) = item.get("hash").and_then(|v| v.as_str()) else {
                return HttpResponse::error_json(400, "chunk entry missing required 'hash' string");
            };
            let Ok(expected_hash) = Hash256::from_hex(hash_str) else {
                return HttpResponse::error_json(
                    400,
                    &format!("invalid 64-hex BLAKE3 chunk hash '{hash_str}'"),
                );
            };
            let is_lz4 = item.get("lz4_b64").is_some()
                || item
                    .get("encoding")
                    .and_then(|v| v.as_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("lz4"));

            let raw = if is_lz4 {
                let Some(b64) = item
                    .get("lz4_b64")
                    .or_else(|| item.get("data_b64"))
                    .and_then(|v| v.as_str())
                else {
                    return HttpResponse::error_json(400, "lz4 chunk missing 'lz4_b64' or 'data_b64'");
                };
                let Some(raw_len) = item.get("raw_len").and_then(|v| v.as_u64()) else {
                    return HttpResponse::error_json(400, "lz4 chunk missing 'raw_len'");
                };
                if raw_len > MAX_EDGE_SYNC_SINGLE_CHUNK_BYTES as u64 {
                    return HttpResponse::error_json(413, "chunk raw_len exceeds 4 MiB safety cap");
                }
                let comp = match base64::base64_decode(b64) {
                    Ok(b) => b,
                    Err(e) => return HttpResponse::error_json(400, &format!("invalid chunk base64: {e}")),
                };
                match crate::codec::lz4::decompress_bounded(&comp, raw_len as usize) {
                    Ok(dec) if dec.len() == raw_len as usize => dec,
                    Ok(_) => return HttpResponse::error_json(400, "lz4 chunk decompressed length mismatch"),
                    Err(e) => return HttpResponse::error_json(400, &format!("invalid lz4 chunk: {e}")),
                }
            } else {
                let Some(b64) = item.get("data_b64").and_then(|v| v.as_str()) else {
                    return HttpResponse::error_json(400, "chunk entry missing 'data_b64'");
                };
                if b64.len() > (MAX_EDGE_SYNC_SINGLE_CHUNK_BYTES * 4) / 3 + 16 {
                    return HttpResponse::error_json(413, "chunk exceeds 4 MiB safety cap");
                }
                let dec = match base64::base64_decode(b64) {
                    Ok(b) => b,
                    Err(e) => return HttpResponse::error_json(400, &format!("invalid chunk base64: {e}")),
                };
                if dec.len() > MAX_EDGE_SYNC_SINGLE_CHUNK_BYTES {
                    return HttpResponse::error_json(413, "chunk exceeds 4 MiB safety cap");
                }
                dec
            };

            let Some(next_total) = total_decoded_bytes.checked_add(raw.len()) else {
                return HttpResponse::error_json(413, "chunk batch byte total overflow");
            };
            if next_total > MAX_EDGE_SYNC_TOTAL_CHUNK_BYTES {
                return HttpResponse::error_json(413, "chunk batch exceeds 32 MiB safety cap");
            }
            total_decoded_bytes = next_total;

            let actual = crate::crypto::blake3::hash(&raw);
            if actual != expected_hash.0 {
                return HttpResponse::error_json(
                    400,
                    &format!("BLAKE3 hash mismatch for chunk '{hash_str}'"),
                );
            }
            verified_chunks.push((expected_hash, raw));
        }
    }

    // Phase 2: Parse & strictly enforce RBAC + tenant RLS scope on ALL spans BEFORE committing!
    let mut spans: Vec<Span> = Vec::new();
    if let Some(arr) = val.get("spans").and_then(|v| v.as_array()) {
        if arr.len() > MAX_EDGE_SYNC_SPANS {
            return HttpResponse::error_json(
                413,
                &format!("push exceeds maximum {MAX_EDGE_SYNC_SPANS} spans per request"),
            );
        }
        if !arr.is_empty()
            && let Err(e) = db.check_span_write_rbac(principal.resolved_role.as_deref())
        {
            return HttpResponse::error_json(e.http_status(), &e.to_string());
        }
        spans.reserve(arr.len());
        for item in arr {
            let norm = normalize_edge_sync_span_json(item);
            match Span::from_json(&norm) {
                Ok(mut sp) => {
                    apply_span_builtin_extensions(db, &norm, &mut sp);
                    spans.push(sp);
                }
                Err(e) => return HttpResponse::error_json(400, &format!("invalid span: {e}")),
            }
        }
        if let Err(msg) = check_span_write_rls_scope(db, principal, &mut spans) {
            return HttpResponse::error_json(403, &msg);
        }
    }

    // Phase 3: Parse & strictly enforce RBAC + tenant RLS scope on ALL memories BEFORE committing!
    let mut memories: Vec<MemoryRecord> = Vec::new();
    if let Some(arr) = val.get("memories").and_then(|v| v.as_array()) {
        if arr.len() > MAX_EDGE_SYNC_MEMORIES {
            return HttpResponse::error_json(
                413,
                &format!("push exceeds maximum {MAX_EDGE_SYNC_MEMORIES} memories per request"),
            );
        }
        if !arr.is_empty() {
            match principal_can_access_memories_table(db, principal) {
                Ok(true) if principal_can_write_table(db, principal, "memories") => {}
                Ok(_) => {
                    let role_label = principal.resolved_role.as_deref().unwrap_or("unknown");
                    return HttpResponse::error_json(
                        403,
                        &format!(
                            "forbidden: role '{role_label}' is not granted write access to table 'memories'"
                        ),
                    );
                }
                Err((code, msg)) => return HttpResponse::error_json(code, &msg),
            }
        }
        memories.reserve(arr.len());
        for item in arr {
            let norm = normalize_edge_sync_memory_json(item);
            match MemoryRecord::from_json(&norm) {
                Ok(mem) => memories.push(mem),
                Err(e) => return HttpResponse::error_json(400, &format!("invalid memory: {e}")),
            }
        }
        if let Err(msg) = validate_and_stamp_memory_rls(principal, &mut memories) {
            return HttpResponse::error_json(403, &msg);
        }
        if !memories.is_empty() && !principal.is_admin {
            let preds = extract_principal_rls_predicates(principal);
            let Ok(guard) = db.inner.read() else {
                return HttpResponse::error_json(500, "database lock poisoned");
            };
            for mem in &memories {
                match guard.eval_lsm.get_memory(&mem.memory_id) {
                    Ok(Some(existing)) => {
                        if !memory_matches_principal_rls(&existing, principal, &preds) {
                            return HttpResponse::error_json(
                                403,
                                &format!(
                                    "cross-tenant memory overwrite rejected: memory_id '{}' belongs to another tenant",
                                    mem.memory_id
                                ),
                            );
                        }
                    }
                    Ok(None) => {}
                    Err(e) => return HttpResponse::error_json(e.http_status(), &e.to_string()),
                }
            }
        }
    }

    // Phase 4: Commit verified chunks (deduped against MerkleDagStore), spans, and memories!
    let mut deduped_chunks: usize = 0;
    let mut ingested_chunks: usize = 0;
    if !verified_chunks.is_empty() {
        let mut to_commit = Vec::new();
        let mut acl_hashes = Vec::with_capacity(verified_chunks.len());
        let merkle_handle = {
            let Ok(guard) = db.inner.read() else {
                return HttpResponse::error_json(500, "database lock poisoned");
            };
            guard.merkle.read_handle()
        };
        let mut seen_in_batch = std::collections::HashSet::with_capacity(verified_chunks.len());
        for (h, raw) in verified_chunks {
            let hex = h.to_hex();
            let on_disk = match merkle_handle.contains_chunk_fast(&h) {
                Ok(b) => b,
                Err(e) => return HttpResponse::error_json(500, &e.to_string()),
            };
            let first_in_batch = seen_in_batch.insert(h);
            // Close cross-tenant chunk existence oracle: only count as deduped if caller already
            // owns/can read the chunk (or duplicated within this same request), while still
            // deduplicating physical storage internally and granting caller ACL ownership.
            let already_owned = (on_disk
                && (principal.is_admin || db.can_read_media_for_principal(&hex, principal)))
                || !first_in_batch;
            if already_owned {
                deduped_chunks += 1;
            } else {
                ingested_chunks += 1;
            }
            if !on_disk && first_in_batch {
                to_commit.push((h, raw));
            }
            if first_in_batch {
                acl_hashes.push(hex);
            }
        }
        {
            // TRA-19: take the Merkle write lock through the engine helper so the read-only
            // latches (including `forced_read_only` after a failed tape restore) are checked
            // while the lock is held, never through a stale pack descriptor.
            let mut guard = match db.merkle_write_lock() {
                Ok(guard) => guard,
                Err(e) => return HttpResponse::error_json(e.http_status(), &e.to_string()),
            };
            if let Err(e) = guard.merkle.commit_passthrough_chunks(to_commit) {
                return HttpResponse::error_json(500, &e.to_string());
            }
            for hash in seen_in_batch {
                if let Err(e) = guard.merkle.pin_standalone(hash) {
                    return HttpResponse::error_json(500, &e.to_string());
                }
            }
            if guard.config.wal_sync_mode == crate::storage::wal::SyncMode::Always
                && let Err(e) = guard.merkle.sync()
            {
                return HttpResponse::error_json(500, &e.to_string());
            }
        }
        for hex in acl_hashes {
            if let Err(e) = db.record_media_owner_for_principal(&hex, principal) {
                return HttpResponse::error_json(500, &format!("failed persisting chunk ACL: {e}"));
            }
        }
    }

    let edge_role = if principal.is_superuser {
        None
    } else {
        principal.resolved_role.as_deref()
    };
    let ingested_spans = if spans.is_empty() {
        0
    } else {
        match db.ingest_spans_dedup_as_role(spans, edge_role) {
            Ok(ids) => ids.len(),
            Err(e) => return HttpResponse::error_json(e.http_status(), &e.to_string()),
        }
    };

    let mut ingested_memories: usize = 0;
    if !memories.is_empty() {
        if principal.is_admin {
            for mem in memories {
                if let Err(e) = db.put_memory(mem) {
                    return HttpResponse::error_json(e.http_status(), &e.to_string());
                }
                ingested_memories += 1;
            }
        } else {
            let preds = extract_principal_rls_predicates(principal);
            let Ok(mut guard) = db.inner.write() else {
                return HttpResponse::error_json(500, "database lock poisoned");
            };
            for mem in &memories {
                match guard.eval_lsm.get_memory(&mem.memory_id) {
                    Ok(Some(existing)) => {
                        if !memory_matches_principal_rls(&existing, principal, &preds) {
                            return HttpResponse::error_json(
                                403,
                                &format!(
                                    "cross-tenant memory overwrite rejected: memory_id '{}' belongs to another tenant",
                                    mem.memory_id
                                ),
                            );
                        }
                    }
                    Ok(None) => {}
                    Err(e) => return HttpResponse::error_json(e.http_status(), &e.to_string()),
                }
            }
            guard.data_generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            for mem in memories {
                if let Err(e) = guard
                    .wal
                    .append(crate::storage::wal::WalRecordType::Memory, &mem.encode_bin())
                {
                    return HttpResponse::error_json(e.http_status(), &e.to_string());
                }
                if let Err(e) = guard.eval_lsm.put_memory(&mem) {
                    return HttpResponse::error_json(e.http_status(), &e.to_string());
                }
                ingested_memories += 1;
            }
        }
    }

    let _ = db.audit_logger().log_event(
        &principal.actor,
        principal.resolved_role.as_deref().unwrap_or("admin"),
        principal.tenant_label(),
        "edge.sync.push",
        format!(
            "spans={ingested_spans} memories={ingested_memories} chunks={ingested_chunks} deduped={deduped_chunks}"
        ),
        "allow",
    );

    let mut out = BTreeMap::new();
    out.insert("ok".into(), JsonValue::Bool(true));
    out.insert("ingested_spans".into(), JsonValue::Int(ingested_spans as i64));
    out.insert("ingested_memories".into(), JsonValue::Int(ingested_memories as i64));
    out.insert("ingested_chunks".into(), JsonValue::Int(ingested_chunks as i64));
    out.insert("deduped_chunks".into(), JsonValue::Int(deduped_chunks as i64));
    HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
}

// ── v1.9.0 Frontier HTTP REST, Live SSE Alerts & MCP Tools ───────────────────────────────────────

const MAX_HTTP_MCAP_BYTES: usize = 64 * 1024 * 1024;
const MAX_HTTP_MCAP_B64_CHARS: usize = 88 * 1024 * 1024;
const MAX_HTTP_PROOF_JSON_BYTES: usize = 256 * 1024;

fn extract_principal_tenant_scopes(
    principal: &AuthenticatedPrincipal,
    oidc_col: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut other_col_preds: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for raw in &principal.tenant_scopes {
        if raw == "*" || raw.starts_with("scope:") || raw.starts_with("role:") {
            continue;
        }
        if let Some(body) = raw.strip_prefix("rls:") {
            for pred in body.split('&') {
                if let Some((col, val)) = pred.split_once('=') {
                    let c = col.trim().to_ascii_lowercase();
                    let v = val.trim();
                    if v.is_empty() {
                        continue;
                    }
                    if matches!(
                        c.as_str(),
                        "tenant_id"
                            | "project_id"
                            | "org_id"
                            | "workspace_id"
                            | "customer_id"
                            | "user_id"
                    ) || oidc_col.is_some_and(|oc| oc == c.as_str())
                    {
                        if !out.iter().any(|e| e == v) {
                            out.push(v.to_string());
                        }
                    } else {
                        let entry = other_col_preds.entry(c).or_default();
                        if !entry.iter().any(|e| e == v) {
                            entry.push(v.to_string());
                        }
                    }
                }
            }
        } else if !raw.contains(':') {
            let v = raw.trim();
            if !v.is_empty() && !out.iter().any(|e| e == v) {
                out.push(v.to_string());
            }
        }
    }
    if out.is_empty()
        && other_col_preds.len() == 1
        && let Some((_, vals)) = other_col_preds.into_iter().next()
    {
        out.extend(vals);
    }
    out
}


/// Fail-closed tenant resolution for v1.9.0 HTTP & MCP endpoints.
/// Never trusts a body/query `tenant_id` over an authenticated non-superuser's scoped tenant,
/// recognizes default OIDC `user_id` / `customer_id` / configured `tenant_rls_column`, and
/// fails closed whenever a non-admin role lacks a tenant scope in a multi-tenant deployment!
fn resolve_v190_tenant_filter(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    requested_tenant: Option<&str>,
) -> crate::error::Result<Option<String>> {
    let req_clean: Option<String> = match requested_tenant {
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty() || t.len() > 256 {
                return Err(crate::error::DbError::InvalidArgument(
                    "tenant_id must be a non-empty string <= 256 bytes".into(),
                ));
            }
            Some(t.to_string())
        }
        None => None,
    };

    if principal.is_superuser {
        return Ok(req_clean);
    }

    if req_clean.as_deref() == Some(crate::query::streaming_alerts::GLOBAL_TENANT_SCOPE) {
        return Err(crate::error::DbError::PermissionDenied(
            "wildcard tenant '*' requires SUPERUSER privileges".into(),
        ));
    }

    let resolved = crate::query::executor::resolve_merkle_tenant_scope(
        db,
        req_clean.as_deref(),
        principal.resolved_role.as_deref(),
    )?;

    let oidc_col = db
        .oidc_verifier()
        .config_snapshot()
        .map(|c| c.tenant_rls_column.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if !principal.tenant_scopes.iter().any(|s| s == "*") {
        let p_tenants = extract_principal_tenant_scopes(principal, oidc_col.as_deref());
        if !p_tenants.is_empty() {
            if let Some(ref rt) = resolved {
                if !p_tenants.iter().any(|allowed| allowed == rt) {
                    return Err(crate::error::DbError::PermissionDenied(format!(
                        "forbidden: tenant '{rt}' is outside caller RLS scope"
                    )));
                }
                return Ok(Some(rt.clone()));
            }
            return Ok(Some(p_tenants[0].clone()));
        }
        // RT2-06 / RT4-P0-3: Fail closed whenever a non-superuser/non-admin caller has no
        // resolved tenant scope in a multi-tenant deployment (`!principal.unscoped_single_tenant`)!
        if !principal.is_admin && !principal.unscoped_single_tenant {
            return Err(crate::error::DbError::PermissionDenied(
                "forbidden: caller lacks an authorized tenant RLS scope in a multi-tenant deployment"
                    .into(),
            ));
        }
    }

    Ok(resolved)
}

fn resolve_v190_tenant_required(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    requested_tenant: Option<&str>,
) -> crate::error::Result<String> {
    Ok(
        resolve_v190_tenant_filter(db, principal, requested_tenant)?
            .unwrap_or_else(|| crate::storage::branching::DEFAULT_TENANT_ID.to_string()),
    )
}

fn parse_hex_32_v190(hex: &str, field: &str) -> crate::error::Result<[u8; 32]> {
    let trimmed = hex.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 64 {
        return Err(crate::error::DbError::InvalidArgument(format!(
            "'{field}' must be a 64-character hex string"
        )));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| crate::error::DbError::InvalidArgument(format!("invalid hex in '{field}'")))?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| crate::error::DbError::InvalidArgument(format!("invalid hex in '{field}'")))?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn parse_rehydrate_mode_json(val: &JsonValue) -> crate::error::Result<crate::query::compaction::RehydrateMode> {
    use crate::query::compaction::RehydrateMode;
    let raw = val
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("exact_llm")
        .trim()
        .to_ascii_lowercase();
    if let Some(rest) = raw.strip_prefix("at_turn:") {
        let turn = rest.trim().parse::<usize>().map_err(|_| {
            crate::error::DbError::InvalidArgument(format!("invalid at_turn index '{rest}'"))
        })?;
        if turn > 1_000_000 {
            return Err(crate::error::DbError::InvalidArgument(
                "at_turn index must be <= 1000000".into(),
            ));
        }
        return Ok(RehydrateMode::AtTurn(turn));
    }
    match raw.as_str() {
        "exact_llm" | "exact_llm_view" | "exact" => Ok(RehydrateMode::ExactLlmView),
        "full_lossless" | "full" | "lossless" => Ok(RehydrateMode::FullLossless),
        "at_turn" => {
            let turn = json_opt_bounded_usize_opt(val, &["turn", "at_turn", "turn_index"], 0, 1_000_000)?
                .ok_or_else(|| {
                    crate::error::DbError::InvalidArgument(
                        "mode 'at_turn' requires integer 'turn' (0..=1000000)".into(),
                    )
                })?;
            Ok(RehydrateMode::AtTurn(turn))
        }
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported rehydrate mode '{other}' (expected exact_llm, full_lossless, or at_turn)"
        ))),
    }
}

fn parse_merge_policy_json(val: &JsonValue) -> crate::error::Result<crate::storage::branching::MergeConflictPolicy> {
    use crate::storage::branching::MergeConflictPolicy;
    let raw = val
        .get("policy")
        .or_else(|| val.get("conflict_policy"))
        .and_then(|v| v.as_str())
        .unwrap_or("fail")
        .trim()
        .to_ascii_lowercase();
    match raw.as_str() {
        "fail" | "fail_on_conflict" | "abort" => Ok(MergeConflictPolicy::FailOnConflict),
        "source" | "source_wins" => Ok(MergeConflictPolicy::SourceWins),
        "target" | "target_wins" => Ok(MergeConflictPolicy::TargetWins),
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported merge conflict policy '{other}' (expected fail, source_wins, or target_wins)"
        ))),
    }
}

// ── 1. Context Compaction REST + MCP Core ────────────────────────────────────────────────────────

fn handle_compaction_record(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal_can_write_globally(db, principal) {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let edge_src = match val.get("edge") {
        Some(ev) if matches!(ev, JsonValue::Object(_)) => ev,
        Some(_) => return HttpResponse::error_json(400, "'edge' must be a JSON object"),
        None => &val,
    };
    let req_tenant = match json_opt_tenant(edge_src)
        .and_then(|t| if t.is_some() { Ok(t) } else { json_opt_tenant(&val) })
    {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let eff_tenant = match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };

    if let Some(arr) = edge_src
        .get("compacted_turn_hashes")
        .and_then(|v| v.as_array())
        && arr.len() > 100_000
    {
        return HttpResponse::error_json(400, "compacted_turn_hashes exceeds 100000 limit");
    }

    let mut edge_obj = match edge_src.as_object() {
        Some(o) => o.clone(),
        None => return HttpResponse::error_json(400, "expected compaction edge JSON object"),
    };
    // Always stamp authenticated/verified tenant_id (never trust unverified body tenant!)
    edge_obj.insert("tenant_id".into(), JsonValue::String(eff_tenant.clone()));
    if edge_obj
        .get("timestamp_ns")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        <= 0
    {
        edge_obj.insert(
            "timestamp_ns".into(),
            JsonValue::Int(crate::model::ids::now_unix_nanos() as i64),
        );
    }

    let edge = match crate::storage::merkle_dag::CompactionEdge::from_json(&JsonValue::Object(
        edge_obj,
    )) {
        Ok(e) => e,
        Err(e) => return db_err_to_http_resp(e),
    };

    let trace_head_opt: Option<[u8; 32]> = match val.get("trace_head") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if s.trim().is_empty() => None,
        Some(JsonValue::String(s)) => match parse_hex_32_v190(s, "trace_head") {
            Ok(h) => Some(h),
            Err(e) => return db_err_to_http_resp(e),
        },
        Some(_) => {
            return HttpResponse::error_json(400, "'trace_head' must be a 64-character hex string")
        }
    };

    let edge_id = match db.record_compaction_edge(edge.clone()) {
        Ok(id) => id,
        Err(e) => return db_err_to_http_resp(e),
    };
    let mut trace_head_recorded = false;
    if let Some(head) = trace_head_opt {
        if let Err(e) = db.record_compaction_trace_head(&edge.trace_id, &eff_tenant, head) {
            return db_err_to_http_resp(e);
        }
        trace_head_recorded = true;
    }

    let mut out = BTreeMap::new();
    out.insert(
        "edge_id".into(),
        JsonValue::String(base64::hex_encode(&edge_id)),
    );
    out.insert("trace_id".into(), JsonValue::String(edge.trace_id.clone()));
    out.insert("tenant_id".into(), JsonValue::String(eff_tenant));
    out.insert(
        "compaction_seq".into(),
        JsonValue::Int(edge.compaction_seq as i64),
    );
    out.insert(
        "trace_head_recorded".into(),
        JsonValue::Bool(trace_head_recorded),
    );
    out.insert("edge".into(), edge.to_json());
    HttpResponse::json(201, JsonValue::Object(out).to_canonical_string())
}

fn exec_compaction_rehydrate_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let trace_id = json_req_str(val, &["trace_id"], "trace_id")?;
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
    let mode = parse_rehydrate_mode_json(val)?;
    let branch = val
        .get("branch")
        .or_else(|| val.get("branch_name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rep = match branch {
        Some(br) if br != crate::storage::branching::MAIN_BRANCH => {
            {
            let (role_opt, extra_rls) = principal_read_rls_args(principal);
            db.rehydrate_trajectory_on_branch_for_role(
                trace_id, br, &eff_tenant, mode, role_opt, &extra_rls,
            )?
        }
        }
        _ => db.rehydrate_trajectory(trace_id, &eff_tenant, mode)?,
    };
    Ok(rep.to_json())
}

fn handle_compaction_rehydrate(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_compaction_rehydrate_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn exec_compaction_analyze_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let trace_id = json_req_str(val, &["trace_id"], "trace_id")?;
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
    let analysis = db.analyze_compaction(trace_id, &eff_tenant)?;
    Ok(analysis.to_json())
}

fn handle_compaction_analyze(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_compaction_analyze_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

// ── 2. Post-Quantum & Verifiable Cryptographic Proofs REST + MCP Core ────────────────────────────

fn resolve_v190_prove_trace_tenant(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    requested_tenant: Option<&str>,
    trace_id: &str,
) -> crate::error::Result<String> {
    let req_clean: Option<String> = match requested_tenant {
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty() || t.len() > 256 {
                return Err(crate::error::DbError::InvalidArgument(
                    "tenant_id must be a non-empty string <= 256 bytes".into(),
                ));
            }
            Some(t.to_string())
        }
        None => None,
    };

    if principal.is_superuser {
        return match req_clean {
            Some(t) => Ok(t),
            None => db.resolve_trace_tenant_for_proof(trace_id, None),
        };
    }

    if req_clean.as_deref() == Some(crate::query::streaming_alerts::GLOBAL_TENANT_SCOPE) {
        return Err(crate::error::DbError::PermissionDenied(
            "wildcard tenant '*' requires SUPERUSER privileges".into(),
        ));
    }

    let role_candidates = crate::query::executor::resolve_merkle_tenant_scope_candidates(
        db,
        req_clean.as_deref(),
        principal.resolved_role.as_deref(),
    )?;

    let oidc_col = db
        .oidc_verifier()
        .config_snapshot()
        .map(|c| c.tenant_rls_column.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let effective_candidates: Option<Vec<String>> = if !principal.tenant_scopes.iter().any(|s| s == "*")
    {
        let p_tenants = extract_principal_tenant_scopes(principal, oidc_col.as_deref());
        if !p_tenants.is_empty() {
            match role_candidates {
                Some(rc) => {
                    let filtered: Vec<String> = rc
                        .into_iter()
                        .filter(|t| p_tenants.iter().any(|allowed| allowed == t))
                        .collect();
                    if filtered.is_empty() {
                        let bad = req_clean.as_deref().unwrap_or("<scope>");
                        return Err(crate::error::DbError::PermissionDenied(format!(
                            "forbidden: tenant '{bad}' is outside caller RLS scope"
                        )));
                    }
                    Some(filtered)
                }
                None => Some(p_tenants),
            }
        } else if !principal.is_admin && !principal.unscoped_single_tenant {
            return Err(crate::error::DbError::PermissionDenied(
                "forbidden: caller lacks an authorized tenant RLS scope in a multi-tenant deployment"
                    .into(),
            ));
        } else {
            role_candidates
        }
    } else {
        role_candidates
    };

    db.resolve_trace_tenant_for_proof(trace_id, effective_candidates.as_deref())
}

fn exec_prove_trace_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    exec_prove_trace_json_with_header_tenant(db, val, principal, None)
}

fn exec_prove_trace_json_with_header_tenant(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
    header_tenant: Option<&str>,
) -> crate::error::Result<JsonValue> {
    let trace_id = json_req_str(val, &["trace_id"], "trace_id")?;
    let body_tenant = match json_opt_tenant(val)? {
        Some(t) => Some(t),
        None => match val.get("project_id") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() || trimmed.len() > 256 {
                    return Err(crate::error::DbError::InvalidArgument(
                        "project_id must be a non-empty string <= 256 bytes".into(),
                    ));
                }
                Some(trimmed.to_string())
            }
            Some(_) => {
                return Err(crate::error::DbError::InvalidArgument(
                    "project_id must be a string".into(),
                ));
            }
        },
    };
    let req_tenant = body_tenant.or_else(|| {
        header_tenant
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    });
    let eff_tenant = resolve_v190_prove_trace_tenant(db, principal, req_tenant.as_deref(), trace_id)?;
    let proof = db.prove_trace(trace_id, &eff_tenant)?;
    Ok(proof.to_json_value())
}

fn handle_security_prove_trace(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let hdr_tenant = req.headers.get("x-trajectdb-tenant").map(String::as_str);
    match exec_prove_trace_json_with_header_tenant(db, &val, principal, hdr_tenant) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn exec_prove_erasure_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    if !principal.is_superuser {
        return Err(crate::error::DbError::PermissionDenied(
            "forbidden: superuser privilege required for PROVE ERASURE".into(),
        ));
    }
    let key_name = json_req_str(val, &["key_name", "key"], "key_name")?;
    let proof = db.prove_erasure(key_name)?;
    let _ = db.audit_logger().log_event(
        &principal.actor,
        principal.resolved_role.as_deref().unwrap_or("superuser"),
        "*",
        "security.prove_erasure",
        format!("key_name={key_name}"),
        "allow",
    );
    Ok(proof.to_json_value())
}

fn handle_security_prove_erasure(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match exec_prove_erasure_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_security_verify_proof(
    db: &TrajectDb,
    req: &HttpRequest,
    _principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if req.body.len() > MAX_HTTP_PROOF_JSON_BYTES {
        return HttpResponse::error_json(413, "proof payload exceeds 256 KiB safety limit");
    }
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let proof_json = if let Some(s) = val.get("proof_json").and_then(|v| v.as_str()) {
        s.to_string()
    } else if let Some(p) = val.get("proof") {
        match p {
            JsonValue::String(s) => s.clone(),
            JsonValue::Object(_) => p.to_canonical_string(),
            _ => {
                return HttpResponse::error_json(
                    400,
                    "'proof' must be a proof JSON object or JSON string",
                );
            }
        }
    } else if val.get("proof_type").is_some() {
        val.to_canonical_string()
    } else {
        return HttpResponse::error_json(
            400,
            "missing required 'proof' or 'proof_json' field",
        );
    };
    if proof_json.len() > MAX_HTTP_PROOF_JSON_BYTES {
        return HttpResponse::error_json(413, "proof payload exceeds 256 KiB safety limit");
    }
    match db.verify_proof_json(&proof_json) {
        Ok(rep) => HttpResponse::json(200, rep.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

// ── 3. Zero-Copy CoW Data Branching REST + MCP Core ──────────────────────────────────────────────

fn exec_create_branch_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    if !principal_can_write_globally(db, principal) {
        return Err(crate::error::DbError::PermissionDenied(
            "forbidden: role lacks write privileges to create branch".into(),
        ));
    }
    let name = json_req_str(val, &["name", "branch", "branch_name"], "name")?;
    let parent = val
        .get("parent")
        .or_else(|| val.get("parent_branch"))
        .or_else(|| val.get("from"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let description = val
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if description.len() > 4096 {
        return Err(crate::error::DbError::InvalidArgument(
            "branch description exceeds 4096 bytes".into(),
        ));
    }
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
    let meta = db.create_branch(name, parent, &eff_tenant, description)?;
    Ok(meta.to_json())
}

fn exec_list_branches_json(
    db: &TrajectDb,
    req_tenant: Option<&str>,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let eff_tenant = resolve_v190_tenant_filter(db, principal, req_tenant)?;
    let branches = db.list_branches(eff_tenant.as_deref());
    let mut out = BTreeMap::new();
    out.insert("count".into(), JsonValue::Int(branches.len() as i64));
    out.insert(
        "branches".into(),
        JsonValue::Array(
            branches
                .iter()
                .map(crate::storage::branching::BranchSummary::to_json)
                .collect(),
        ),
    );
    Ok(JsonValue::Object(out))
}

fn exec_diff_branches_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let base = json_req_str(val, &["base", "base_branch"], "base")?;
    let target = json_req_str(val, &["target", "target_branch"], "target")?;
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
    let diff = db.diff_branches(base, target, &eff_tenant)?;
    Ok(diff.to_json())
}

fn exec_merge_branch_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    if !principal_can_write_globally(db, principal) {
        return Err(crate::error::DbError::PermissionDenied(
            "forbidden: role lacks write privileges to merge branch".into(),
        ));
    }
    let source = json_req_str(val, &["source", "source_branch"], "source")?;
    let target = json_req_str(val, &["target", "target_branch"], "target")?;
    let policy = parse_merge_policy_json(val)?;
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
    let rep = db.merge_branch(source, target, &eff_tenant, policy)?;
    Ok(rep.to_json())
}

fn exec_drop_branch_json(
    db: &TrajectDb,
    name: &str,
    req_tenant: Option<&str>,
    if_exists: bool,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    if !principal.is_admin {
        return Err(crate::error::DbError::PermissionDenied(
            "forbidden: admin/superuser privilege required to drop branch".into(),
        ));
    }
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(crate::error::DbError::InvalidArgument(
            "missing required branch 'name'".into(),
        ));
    }
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant)?;
    match db.drop_branch(clean_name, &eff_tenant) {
        Ok(rep) => {
            let mut jv = rep.to_json();
            if let JsonValue::Object(ref mut m) = jv {
                m.insert("status".into(), JsonValue::String("DROPPED".into()));
            }
            Ok(jv)
        }
        Err(crate::error::DbError::NotFound(_)) if if_exists => {
            let mut m = BTreeMap::new();
            m.insert("dropped_branch".into(), JsonValue::String(clean_name.into()));
            m.insert("tenant_id".into(), JsonValue::String(eff_tenant));
            m.insert("status".into(), JsonValue::String("NOT_FOUND".into()));
            Ok(JsonValue::Object(m))
        }
        Err(e) => Err(e),
    }
}

fn handle_create_branch(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal_can_write_globally(db, principal) {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match exec_create_branch_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(201, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_list_branches(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let req_tenant = parse_query_param(&req.query, "tenant")
        .or_else(|| parse_query_param(&req.query, "tenant_id"));
    match exec_list_branches_json(db, req_tenant.as_deref(), principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_diff_branches(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match exec_diff_branches_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_merge_branch(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal_can_write_globally(db, principal) {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match exec_merge_branch_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_drop_branch_by_name(
    db: &TrajectDb,
    req: &HttpRequest,
    name: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(403, "forbidden: admin/superuser privilege required");
    }
    let req_tenant = parse_query_param(&req.query, "tenant")
        .or_else(|| parse_query_param(&req.query, "tenant_id"));
    let if_exists = matches!(
        parse_query_param(&req.query, "if_exists").as_deref(),
        Some("1") | Some("true") | Some("TRUE")
    );
    match exec_drop_branch_json(db, name, req_tenant.as_deref(), if_exists, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_drop_branch_post(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(403, "forbidden: admin/superuser privilege required");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = match json_req_str(&val, &["name", "branch", "branch_name"], "name") {
        Ok(n) => n,
        Err(e) => return db_err_to_http_resp(e),
    };
    let req_tenant = match json_opt_tenant(&val) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let if_exists = match json_opt_bool(&val, "if_exists", false) {
        Ok(b) => b,
        Err(e) => return db_err_to_http_resp(e),
    };
    match exec_drop_branch_json(db, name, req_tenant.as_deref(), if_exists, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn exec_manage_branch_json(
    db: &TrajectDb,
    args: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let action = json_req_str(args, &["action"], "action")?
        .trim()
        .to_ascii_lowercase();
    match action.as_str() {
        "create" => exec_create_branch_json(db, args, principal),
        "list" | "show" => {
            let req_tenant = json_opt_tenant(args)?;
            exec_list_branches_json(db, req_tenant.as_deref(), principal)
        }
        "diff" => exec_diff_branches_json(db, args, principal),
        "merge" => exec_merge_branch_json(db, args, principal),
        "write_spans" => {
            if !principal_can_write_globally(db, principal) {
                return Err(crate::error::DbError::PermissionDenied(
                    "forbidden: role lacks write privileges to write branch spans".into(),
                ));
            }
            let branch = json_req_str(args, &["branch", "name", "branch_name"], "branch")?;
            let req_tenant = json_opt_tenant(args)?;
            let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
            let mut spans = Vec::new();
            if let Some(arr) = args.get("spans").and_then(|v| v.as_array()) {
                for item in arr {
                    let mut item_clean = item.clone();
                    strip_spoofed_internal_raw_id_attrs(&mut item_clean);
                    let mut s = Span::from_json(&item_clean)?;
                    apply_span_builtin_extensions(db, &item_clean, &mut s);
                    spans.push(s);
                }
            } else if let Some(single) = args.get("span") {
                let mut item_clean = single.clone();
                strip_spoofed_internal_raw_id_attrs(&mut item_clean);
                let mut s = Span::from_json(&item_clean)?;
                apply_span_builtin_extensions(db, &item_clean, &mut s);
                spans.push(s);
            } else {
                return Err(crate::error::DbError::InvalidArgument(
                    "write_spans requires 'spans' array or 'span' object".into(),
                ));
            }
            check_span_write_rls_scope(db, principal, &mut spans)
                .map_err(crate::error::DbError::PermissionDenied)?;
            let role_opt = if principal.is_superuser {
                None
            } else {
                principal.resolved_role.as_deref()
            };
            let ids = db.write_spans_to_branch_as_role(branch, &eff_tenant, spans, role_opt)?;
            let mut m = BTreeMap::new();
            m.insert("ingested".into(), JsonValue::Int(ids.len() as i64));
            m.insert("branch".into(), JsonValue::String(branch.to_string()));
            m.insert("tenant_id".into(), JsonValue::String(eff_tenant));
            Ok(JsonValue::Object(m))
        }
        "spans" => {
            let branch = json_req_str(args, &["branch", "name", "branch_name"], "branch")?;
            let req_tenant = json_opt_tenant(args)?;
            let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
            let trace_opt = match args.get("trace_id").and_then(|v| v.as_str()) {
                Some(raw) if !raw.trim().is_empty() => Some(TraceId::parse_flexible(raw)?),
                _ => None,
            };
            let (role_opt, extra_rls) = principal_read_rls_args(principal);
            let spans = db.list_branch_spans_for_role(
                branch,
                &eff_tenant,
                trace_opt.as_ref(),
                role_opt,
                &extra_rls,
            )?;
            let mut m = BTreeMap::new();
            m.insert("branch".into(), JsonValue::String(branch.to_string()));
            m.insert("tenant_id".into(), JsonValue::String(eff_tenant));
            m.insert("count".into(), JsonValue::Int(spans.len() as i64));
            m.insert(
                "spans".into(),
                JsonValue::Array(spans.iter().map(|s| s.to_json()).collect()),
            );
            Ok(JsonValue::Object(m))
        }
        "drop" | "delete" => {
            let name = json_req_str(args, &["name", "branch", "branch_name"], "name")?;
            let req_tenant = json_opt_tenant(args)?;
            let if_exists = json_opt_bool(args, "if_exists", false)?;
            exec_drop_branch_json(db, name, req_tenant.as_deref(), if_exists, principal)
        }
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported manage_branch action '{other}' (expected create, list, diff, merge, write_spans, spans, or drop)"
        ))),
    }
}

fn resolve_request_branch_opt(req: &HttpRequest, body_val: Option<&JsonValue>) -> Option<String> {
    parse_query_param(&req.query, "branch")
        .or_else(|| req.headers.get("x-trajectdb-branch").cloned())
        .or_else(|| {
            body_val
                .and_then(|v| v.get("branch").or_else(|| v.get("branch_name")))
                .and_then(|b| b.as_str())
                .map(ToString::to_string)
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn handle_list_branch_spans(
    db: &TrajectDb,
    req: &HttpRequest,
    branch: &str,
    trace_param: Option<&str>,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let req_tenant = parse_query_param(&req.query, "tenant")
        .or_else(|| parse_query_param(&req.query, "tenant_id"));
    let eff_tenant = match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let trace_raw = trace_param
        .map(ToString::to_string)
        .or_else(|| parse_query_param(&req.query, "trace_id"));
    let trace_id = match trace_raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let (tid, _) = TraceId::parse_lossless(raw);
            if tid.is_zero() {
                return HttpResponse::error_json(400, "invalid trace_id");
            }
            Some(tid)
        }
        None => None,
    };
    let (role_opt, extra_rls) = principal_read_rls_args(principal);
    match db.list_branch_spans_for_role(branch, &eff_tenant, trace_id.as_ref(), role_opt, &extra_rls) {
        Ok(spans) => {
            let mut m = BTreeMap::new();
            m.insert("branch".into(), JsonValue::String(branch.to_string()));
            m.insert("tenant_id".into(), JsonValue::String(eff_tenant));
            if let Some(tid) = trace_id {
                m.insert("trace_id".into(), JsonValue::String(tid.to_hex()));
            }
            m.insert("span_count".into(), JsonValue::Int(spans.len() as i64));
            m.insert(
                "spans".into(),
                JsonValue::Array(spans.iter().map(|s| s.to_json()).collect()),
            );
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_list_iceberg_schedules(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(403, "forbidden: admin role required for Iceberg schedules");
    }
    let list = db.list_iceberg_refresh_schedules();
    let mut m = BTreeMap::new();
    m.insert("count".into(), JsonValue::Int(list.len() as i64));
    m.insert(
        "schedules".into(),
        JsonValue::Array(list.iter().map(|s| s.to_json()).collect()),
    );
    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
}

fn handle_upsert_iceberg_schedule(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(403, "forbidden: admin role required for Iceberg schedules");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let schedule_id = val
        .get("schedule_id")
        .or_else(|| val.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();
    let action = val
        .get("action")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
    let has_target = val
        .get("target")
        .or_else(|| val.get("path"))
        .or_else(|| val.get("prefix"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    if matches!(action.as_deref(), Some("run" | "trigger"))
        || (!has_target && val.get("run_now").and_then(|v| v.as_bool()) == Some(true))
    {
        return match db.run_iceberg_refresh_schedule_now(&schedule_id) {
            Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
            Err(e) => db_err_to_http_resp(e),
        };
    }

    let table_name = val
        .get("table_name")
        .and_then(|v| v.as_str())
        .unwrap_or("spans");
    let use_s3 = val
        .get("use_object_store")
        .or_else(|| val.get("object_store"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let raw_target = val
        .get("target")
        .or_else(|| val.get("path"))
        .or_else(|| val.get("prefix"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if raw_target.trim().is_empty() {
        return HttpResponse::error_json(400, "missing 'target' or 'path' for Iceberg schedule");
    }
    let validated_target = if use_s3 {
        if raw_target.contains('\0')
            || raw_target.contains("..")
            || raw_target.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return HttpResponse::error_json(
                400,
                "invalid Iceberg export prefix: '..' traversal and control characters are forbidden",
            );
        }
        raw_target.trim().to_string()
    } else {
        match validate_local_export_path(db, raw_target, "exports") {
            Ok(p) => p,
            Err(msg) => return HttpResponse::error_json(400, &msg),
        }
    };
    let sql = val
        .get("query")
        .or_else(|| val.get("sql"))
        .and_then(|v| v.as_str())
        .unwrap_or("SELECT * FROM spans");
    let interval_secs = val
        .get("interval_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(3600);
    let mut sched = match crate::storage::iceberg::IcebergRefreshSchedule::new(
        &schedule_id,
        table_name,
        validated_target,
        use_s3,
        sql,
        interval_secs,
    ) {
        Ok(s) => s,
        Err(e) => return db_err_to_http_resp(e),
    };
    if let Some(inc) = val.get("incremental").and_then(|v| v.as_bool()) {
        sched.incremental = inc;
    }
    if let Some(en) = val.get("enabled").and_then(|v| v.as_bool()) {
        sched.enabled = en;
    }
    if let Some(ref role) = principal.resolved_role
        && !principal.is_superuser
    {
        sched.role = Some(role.clone());
    }
    let saved = match db.add_iceberg_refresh_schedule(sched) {
        Ok(s) => s,
        Err(e) => return db_err_to_http_resp(e),
    };
    if val.get("run_now").and_then(|v| v.as_bool()) == Some(true) {
        return match db.run_iceberg_refresh_schedule_now(&saved.schedule_id) {
            Ok(ran) => HttpResponse::json(201, ran.to_json().to_canonical_string()),
            Err(e) => db_err_to_http_resp(e),
        };
    }
    HttpResponse::json(201, saved.to_json().to_canonical_string())
}

fn handle_delete_iceberg_schedule(
    db: &TrajectDb,
    schedule_id: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(403, "forbidden: admin role required for Iceberg schedules");
    }
    match db.remove_iceberg_refresh_schedule(schedule_id) {
        Ok(true) => {
            let mut m = BTreeMap::new();
            m.insert("schedule_id".into(), JsonValue::String(schedule_id.to_string()));
            m.insert("deleted".into(), JsonValue::Bool(true));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Ok(false) => HttpResponse::error_json(404, &format!("schedule '{schedule_id}' not found")),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_get_retention_policy(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(403, "forbidden: admin role required for retention policy");
    }
    match db.get_retention_policy() {
        Ok(pol) => HttpResponse::json(200, pol.to_json().to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_set_retention_policy(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(403, "forbidden: admin role required for retention policy");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let policy = match crate::storage::tiering::RetentionPolicy::from_json(&val) {
        Ok(pol) => pol,
        Err(e) => return db_err_to_http_resp(e),
    };
    if let Err(e) = db.set_retention_policy(policy.clone()) {
        return db_err_to_http_resp(e);
    }
    HttpResponse::json(200, policy.to_json().to_canonical_string())
}

// ── 4. Streaming Continuous Alerts & SSE Stream REST + MCP Core ──────────────────────────────────

fn parse_alert_condition_from_v190_json(
    val: &JsonValue,
) -> crate::error::Result<crate::query::streaming_alerts::AlertCondition> {
    use crate::query::streaming_alerts::{
        AlertCondition, ComparisonOp, PiiClass, SafetyTriggerKind,
    };
    let cond_field = val
        .get("condition")
        .or_else(|| val.get("condition_type"))
        .ok_or_else(|| {
            crate::error::DbError::InvalidArgument("missing required 'condition' field".into())
        })?;
    if matches!(cond_field, JsonValue::Object(_)) {
        return AlertCondition::from_json(cond_field);
    }
    let Some(cond_str) = cond_field.as_str() else {
        return Err(crate::error::DbError::InvalidArgument(
            "'condition' must be a condition object or condition name string".into(),
        ));
    };
    let threshold = json_opt_finite_f64(val, &["threshold", "value"], 0.0, true, false)?;
    let cond = match cond_str.trim().to_ascii_uppercase().as_str() {
        "METRIC_THRESHOLD" | "THRESHOLD" | "GT" | ">" => AlertCondition::MetricThreshold {
            op: ComparisonOp::Gt,
            threshold,
            consecutive_breaches: json_opt_bounded_usize(
                val,
                &["consecutive_breaches"],
                1,
                1,
                10_000,
            )? as u32,
        },
        "GE" | "GTE" | ">=" => AlertCondition::MetricThreshold {
            op: ComparisonOp::Ge,
            threshold,
            consecutive_breaches: json_opt_bounded_usize(
                val,
                &["consecutive_breaches"],
                1,
                1,
                10_000,
            )? as u32,
        },
        "LT" | "<" => AlertCondition::MetricThreshold {
            op: ComparisonOp::Lt,
            threshold,
            consecutive_breaches: json_opt_bounded_usize(
                val,
                &["consecutive_breaches"],
                1,
                1,
                10_000,
            )? as u32,
        },
        "LE" | "LTE" | "<=" => AlertCondition::MetricThreshold {
            op: ComparisonOp::Le,
            threshold,
            consecutive_breaches: json_opt_bounded_usize(
                val,
                &["consecutive_breaches"],
                1,
                1,
                10_000,
            )? as u32,
        },
        "CUSUM" | "CUSUM_DRIFT" => AlertCondition::CusumDrift {
            target_mean: json_opt_finite_f64(val, &["target_mean"], 0.0, true, false)?,
            slack_k: json_opt_finite_f64(val, &["slack_k"], 0.5, false, false)?,
            threshold_h: threshold.max(1e-6),
            reset_on_fire: json_opt_bool(val, "reset_on_fire", true)?,
        },
        "MAD" | "ROLLING_MAD" | "ROLLING_MAD_OUTLIER" => AlertCondition::RollingMadOutlier {
            window_size: json_opt_bounded_usize(val, &["window_size"], 32, 3, 100_000)?,
            z_sigma: threshold.max(0.1),
            min_samples: json_opt_bounded_usize(val, &["min_samples"], 5, 3, 100_000)?,
            min_mad: json_opt_finite_f64(val, &["min_mad"], 1e-6, false, false)?,
        },
        "PII" | "PII_LEAK" | "PII_SECRET_LEAK" => AlertCondition::PiiSecretLeak {
            classes: PiiClass::ALL.to_vec(),
        },
        "KV_CACHE_CLIFF" | "KV_CLIFF" => AlertCondition::KvCacheCliff {
            min_hit_ratio: threshold,
            min_consecutive: json_opt_bounded_usize(val, &["min_consecutive"], 1, 1, 10_000)? as u32,
            min_prompt_tokens: val
                .get("min_prompt_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        },
        "TTC" | "TIME_TO_COLLISION" | "SAFETY_TTC" => {
            AlertCondition::SafetyTrigger(SafetyTriggerKind::TimeToCollision {
                min_ttc_s: threshold,
            })
        }
        "DISENGAGEMENT" | "HUMAN_DISENGAGEMENT" => {
            AlertCondition::SafetyTrigger(SafetyTriggerKind::HumanDisengagement)
        }
        "BARGE_IN" | "BARGE_IN_LATENCY" => {
            AlertCondition::SafetyTrigger(SafetyTriggerKind::BargeInLatency { max_ms: threshold })
        }
        "ERROR_RATE" | "ROLLING_ERROR_RATE" => {
            AlertCondition::SafetyTrigger(SafetyTriggerKind::RollingErrorRate {
                max_error_rate: threshold,
                window_size: json_opt_bounded_usize(val, &["window_size"], 20, 1, 100_000)?,
                min_samples: json_opt_bounded_usize(val, &["min_samples"], 1, 1, 100_000)?,
            })
        }
        "PSI" | "STREAMING_PSI" => AlertCondition::streaming_psi_from_baseline(
            &[0.0, 1.0, 2.0, 3.0, 4.0],
            5,
            64,
            threshold.max(0.01),
        )?,
        other => {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "unsupported continuous alert condition '{other}'"
            )));
        }
    };
    cond.validate()?;
    Ok(cond)
}

fn exec_create_continuous_alert_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<(bool, JsonValue)> {
    use crate::query::streaming_alerts::{
        validate_webhook_url, AlertRule, AlertSeverity, AlertSinkConfig, WebhookSecurityPolicy,
        GLOBAL_TENANT_SCOPE,
    };
    if !principal.is_admin {
        return Err(crate::error::DbError::PermissionDenied(
            "forbidden: admin/superuser privilege required to create continuous alert".into(),
        ));
    }
    let name = json_req_str(val, &["name", "alert_name"], "name")?;
    let req_tenant = json_opt_tenant(val)?;
    let is_global_req = req_tenant.as_deref() == Some(GLOBAL_TENANT_SCOPE)
        || json_opt_bool(val, "is_global_superuser", false)?;
    let eff_tenant = if is_global_req {
        if !principal.is_superuser {
            return Err(crate::error::DbError::PermissionDenied(
                "wildcard tenant '*' continuous alert requires SUPERUSER privileges".into(),
            ));
        }
        GLOBAL_TENANT_SCOPE.to_string()
    } else {
        resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?
    };

    let metric = val
        .get("metric")
        .or_else(|| val.get("metric_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("latency_ms")
        .trim()
        .to_string();
    let condition = parse_alert_condition_from_v190_json(val)?;
    let severity = match val.get("severity").and_then(|v| v.as_str()) {
        Some(s) => AlertSeverity::parse(s)?,
        None => AlertSeverity::Warning,
    };
    let cooldown_ms = match val.get("cooldown_ms") {
        None | Some(JsonValue::Null) => 0u64,
        Some(JsonValue::Int(i)) if *i >= 0 => *i as u64,
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'cooldown_ms' must be a non-negative integer".into(),
            ));
        }
    };
    let sink = if let Some(url) = val
        .get("webhook_url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        AlertSinkConfig::Webhook {
            url: url.to_string(),
        }
    } else if let Some(sink_val) = val.get("sink") {
        AlertSinkConfig::from_json(sink_val)?
    } else {
        AlertSinkConfig::SseBroadcast
    };

    // Strict SSRF validation before registration — map SSRF/scheme/host errors to 400 Bad Request!
    if let AlertSinkConfig::Webhook { ref url } = sink
        && let Err(e) = validate_webhook_url(url, &WebhookSecurityPolicy::default())
    {
        let reason = match e {
            crate::error::DbError::PermissionDenied(msg)
            | crate::error::DbError::InvalidArgument(msg) => msg,
            other => other.to_string(),
        };
        return Err(crate::error::DbError::InvalidArgument(format!(
            "invalid webhook_url: {reason}"
        )));
    }

    let enabled = json_opt_bool(val, "enabled", true)?;
    let if_not_exists = json_opt_bool(val, "if_not_exists", false)?;

    let mut rule = AlertRule::new(
        name.to_string(),
        eff_tenant.clone(),
        metric,
        condition,
        severity,
        cooldown_ms,
        sink,
    );
    rule.enabled = enabled;
    if rule.tenant_id == GLOBAL_TENANT_SCOPE {
        rule.is_global_superuser = true;
    }

    let rule_json = rule.to_json();
    let inserted = if if_not_exists {
        db.streaming_alerts.create_rule(rule.clone(), true)?
    } else {
        db.create_continuous_alert(rule.clone(), principal.is_superuser)?;
        true
    };

    let mut out = BTreeMap::new();
    out.insert("alert_name".into(), JsonValue::String(rule.name));
    out.insert("tenant_id".into(), JsonValue::String(eff_tenant));
    out.insert(
        "status".into(),
        JsonValue::String(if inserted { "CREATED" } else { "EXISTS" }.into()),
    );
    out.insert("rule".into(), rule_json);
    Ok((inserted, JsonValue::Object(out)))
}

fn exec_list_continuous_alerts_json(
    db: &TrajectDb,
    req_tenant: Option<&str>,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let eff_tenant = resolve_v190_tenant_filter(db, principal, req_tenant)?;
    let rules = db.list_continuous_alerts(eff_tenant.as_deref());
    let redact_webhooks = !principal.is_admin;
    let mut out = BTreeMap::new();
    out.insert("count".into(), JsonValue::Int(rules.len() as i64));
    out.insert(
        "alerts".into(),
        JsonValue::Array(
            rules
                .iter()
                .map(|r| {
                    if redact_webhooks {
                        r.to_json_redacted()
                    } else {
                        r.to_json()
                    }
                })
                .collect(),
        ),
    );
    Ok(JsonValue::Object(out))
}

fn exec_drop_continuous_alert_json(
    db: &TrajectDb,
    name: &str,
    req_tenant: Option<&str>,
    if_exists: bool,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    use crate::query::streaming_alerts::GLOBAL_TENANT_SCOPE;
    if !principal.is_admin {
        return Err(crate::error::DbError::PermissionDenied(
            "forbidden: admin/superuser privilege required to drop continuous alert".into(),
        ));
    }
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(crate::error::DbError::InvalidArgument(
            "missing required alert 'name'".into(),
        ));
    }
    let eff_tenant = if req_tenant.map(str::trim) == Some(GLOBAL_TENANT_SCOPE) {
        if !principal.is_superuser {
            return Err(crate::error::DbError::PermissionDenied(
                "dropping wildcard tenant '*' continuous alert requires SUPERUSER privileges"
                    .into(),
            ));
        }
        GLOBAL_TENANT_SCOPE.to_string()
    } else {
        resolve_v190_tenant_required(db, principal, req_tenant)?
    };
    let removed = db.drop_continuous_alert(clean_name, &eff_tenant, principal.is_superuser)?;
    if !removed && !if_exists {
        return Err(crate::error::DbError::NotFound(format!(
            "continuous alert '{clean_name}' not found for tenant '{eff_tenant}'"
        )));
    }
    let mut out = BTreeMap::new();
    out.insert("alert_name".into(), JsonValue::String(clean_name.into()));
    out.insert("tenant_id".into(), JsonValue::String(eff_tenant));
    out.insert("dropped".into(), JsonValue::Bool(removed));
    out.insert(
        "status".into(),
        JsonValue::String(if removed { "DROPPED" } else { "NOT_FOUND" }.into()),
    );
    Ok(JsonValue::Object(out))
}

fn exec_alert_history_json(
    db: &TrajectDb,
    req_tenant: Option<&str>,
    since_seq: u64,
    limit: usize,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let eff_tenant = resolve_v190_tenant_filter(db, principal, req_tenant)?;
    let events = if since_seq > 0 {
        db.streaming_alerts
            .alert_history(eff_tenant.as_deref(), since_seq, limit)
    } else {
        db.alert_history(eff_tenant.as_deref(), limit)
    };
    let mut out = BTreeMap::new();
    out.insert("count".into(), JsonValue::Int(events.len() as i64));
    out.insert(
        "events".into(),
        JsonValue::Array(
            events
                .iter()
                .map(crate::query::streaming_alerts::AlertEvent::to_json)
                .collect(),
        ),
    );
    Ok(JsonValue::Object(out))
}

fn handle_create_continuous_alert(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(403, "forbidden: admin/superuser privilege required");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match exec_create_continuous_alert_json(db, &val, principal) {
        Ok((created, out)) => {
            HttpResponse::json(if created { 201 } else { 200 }, out.to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_list_continuous_alerts(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let req_tenant = parse_query_param(&req.query, "tenant")
        .or_else(|| parse_query_param(&req.query, "tenant_id"));
    match exec_list_continuous_alerts_json(db, req_tenant.as_deref(), principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_drop_continuous_alert_by_name(
    db: &TrajectDb,
    req: &HttpRequest,
    name: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(403, "forbidden: admin/superuser privilege required");
    }
    let req_tenant = parse_query_param(&req.query, "tenant")
        .or_else(|| parse_query_param(&req.query, "tenant_id"));
    let if_exists = matches!(
        parse_query_param(&req.query, "if_exists").as_deref(),
        Some("1") | Some("true") | Some("TRUE")
    );
    match exec_drop_continuous_alert_json(db, name, req_tenant.as_deref(), if_exists, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_drop_continuous_alert_post(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(403, "forbidden: admin/superuser privilege required");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = match json_req_str(&val, &["name", "alert_name"], "name") {
        Ok(n) => n,
        Err(e) => return db_err_to_http_resp(e),
    };
    let req_tenant = match json_opt_tenant(&val) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let if_exists = match json_opt_bool(&val, "if_exists", false) {
        Ok(b) => b,
        Err(e) => return db_err_to_http_resp(e),
    };
    match exec_drop_continuous_alert_json(db, name, req_tenant.as_deref(), if_exists, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_alert_history(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let req_tenant = parse_query_param(&req.query, "tenant")
        .or_else(|| parse_query_param(&req.query, "tenant_id"));
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 10_000);
    let since_seq = parse_query_param(&req.query, "since_seq")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    match exec_alert_history_json(db, req_tenant.as_deref(), since_seq, limit, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_alert_sse_stream(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let req_tenant = parse_query_param(&req.query, "tenant")
        .or_else(|| parse_query_param(&req.query, "tenant_id"));
    let eff_tenant = match resolve_v190_tenant_filter(db, principal, req_tenant.as_deref()) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 2_000);
    let since_seq = parse_query_param(&req.query, "since_seq")
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| {
            req.headers
                .get("last-event-id")
                .and_then(|s| s.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);

    let events = if since_seq > 0 {
        db.streaming_alerts
            .alert_history(eff_tenant.as_deref(), since_seq, limit)
    } else {
        db.alert_history(eff_tenant.as_deref(), limit)
    };

    let mut sse = String::new();
    if events.is_empty() {
        sse.push_str(": ok\n\n");
    } else {
        for ev in &events {
            sse.push_str(&ev.to_sse_frame());
        }
    }
    HttpResponse::bytes(200, "text/event-stream; charset=utf-8", sse.into_bytes())
        .with_header("Cache-Control", "no-cache")
        .with_header("X-Accel-Buffering", "no")
}

fn exec_manage_continuous_alert_json(
    db: &TrajectDb,
    args: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let action = json_req_str(args, &["action"], "action")?
        .trim()
        .to_ascii_lowercase();
    match action.as_str() {
        "create" => exec_create_continuous_alert_json(db, args, principal).map(|(_, v)| v),
        "list" | "show" => {
            let req_tenant = json_opt_tenant(args)?;
            exec_list_continuous_alerts_json(db, req_tenant.as_deref(), principal)
        }
        "drop" | "delete" => {
            let name = json_req_str(args, &["name", "alert_name"], "name")?;
            let req_tenant = json_opt_tenant(args)?;
            let if_exists = json_opt_bool(args, "if_exists", false)?;
            exec_drop_continuous_alert_json(db, name, req_tenant.as_deref(), if_exists, principal)
        }
        "history" => {
            let req_tenant = json_opt_tenant(args)?;
            let limit = json_opt_bounded_usize(args, &["limit"], 100, 1, 10_000)?;
            let since_seq = args
                .get("since_seq")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            exec_alert_history_json(db, req_tenant.as_deref(), since_seq, limit, principal)
        }
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported manage_continuous_alert action '{other}' (expected create, list, drop, or history)"
        ))),
    }
}

// ── 5. Robotics MCAP Ingest, Hard-Scenario Mining & Fleet Flight-Recorder Policies ───────────────

fn handle_robotics_ingest_mcap(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.can_write
        || !db.role_can_write(principal.resolved_role.as_deref(), &["sensor_frames", "spans"])
    {
        return HttpResponse::error_json(403, "forbidden: MCAP requires sensor_frames and spans WRITE");
    }
    if req.body.len() > MAX_HTTP_MCAP_B64_CHARS {
        return HttpResponse::error_json(413, "MCAP upload exceeds 64 MiB decoded safety limit");
    }
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let content_type = req
        .headers
        .get("content-type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_raw_mcap = req.body.starts_with(b"\x89MCAP0\r\n")
        || content_type.starts_with("application/octet-stream")
        || content_type.starts_with("application/x-mcap")
        || content_type.starts_with("application/mcap");

    let (mcap_bytes, req_tenant, master_channel, max_skew_ns) = if is_raw_mcap {
        if req.body.len() > MAX_HTTP_MCAP_BYTES {
            return HttpResponse::error_json(413, "raw MCAP upload exceeds 64 MiB safety limit");
        }
        let tenant = parse_query_param(&req.query, "tenant")
            .or_else(|| parse_query_param(&req.query, "tenant_id"));
        let master = parse_query_param(&req.query, "master_channel");
        let skew = parse_query_param(&req.query, "max_skew_ns")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(50_000_000);
        (req.body.clone(), tenant, master, skew)
    } else {
        let val = match parse_http_json_object_or_empty(req) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let b64 = match json_req_str(
            &val,
            &["mcap_base64", "mcap_b64", "data_b64"],
            "mcap_base64",
        ) {
            Ok(s) => s,
            Err(e) => return db_err_to_http_resp(e),
        };
        if b64.len() > MAX_HTTP_MCAP_B64_CHARS {
            return HttpResponse::error_json(413, "MCAP base64 payload exceeds safety limit");
        }
        let decoded = match base64::base64_decode(b64.trim()) {
            Ok(b) => b,
            Err(e) => return HttpResponse::error_json(400, &format!("invalid mcap_base64: {e}")),
        };
        if decoded.len() > MAX_HTTP_MCAP_BYTES {
            return HttpResponse::error_json(413, "decoded MCAP payload exceeds 64 MiB limit");
        }
        let tenant = match json_opt_tenant(&val) {
            Ok(t) => t,
            Err(e) => return db_err_to_http_resp(e),
        };
        let master = val
            .get("master_channel")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let skew = val
            .get("max_skew_ns")
            .and_then(|v| v.as_u64())
            .unwrap_or(50_000_000);
        (decoded, tenant, master, skew)
    };

    let eff_tenant = match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };

    match db.ingest_mcap_bytes(&mcap_bytes, &eff_tenant, master_channel.as_deref(), max_skew_ns) {
        Ok(rep) => HttpResponse::json(201, rep.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn parse_metric_op_str(s: &str) -> crate::error::Result<crate::query::scenario_mining::MetricOp> {
    use crate::query::scenario_mining::MetricOp;
    match s.trim().to_ascii_lowercase().as_str() {
        "<" | "lt" => Ok(MetricOp::Lt),
        "<=" | "le" | "lte" => Ok(MetricOp::Le),
        ">" | "gt" => Ok(MetricOp::Gt),
        ">=" | "ge" | "gte" => Ok(MetricOp::Ge),
        "=" | "==" | "eq" => Ok(MetricOp::Eq),
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported metric operator '{other}'"
        ))),
    }
}

fn strict_json_finite_f64(v: &JsonValue, field: &str) -> crate::error::Result<f64> {
    let f = match v {
        JsonValue::Float(f) => *f,
        JsonValue::Int(i) => *i as f64,
        _ => {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "'{field}' must be a finite JSON number (strings/NaN/inf rejected)"
            )));
        }
    };
    if !f.is_finite() {
        return Err(crate::error::DbError::InvalidArgument(format!(
            "'{field}' must be finite"
        )));
    }
    Ok(f)
}

fn json_opt_strict_finite_f64(
    val: &JsonValue,
    keys: &[&str],
    default: f64,
    allow_negative: bool,
    strictly_positive: bool,
) -> crate::error::Result<f64> {
    for &k in keys {
        if let Some(v) = val.get(k) {
            if matches!(v, JsonValue::Null) {
                continue;
            }
            let f = strict_json_finite_f64(v, k)?;
            if strictly_positive && f <= 0.0 {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "'{k}' must be > 0.0"
                )));
            }
            if !allow_negative && f < 0.0 {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "'{k}' must be >= 0.0"
                )));
            }
            return Ok(f);
        }
    }
    Ok(default)
}

fn parse_xyz_f32(val: &JsonValue, field: &str) -> crate::error::Result<[f32; 3]> {
    let arr = val.as_array().ok_or_else(|| {
        crate::error::DbError::InvalidArgument(format!("'{field}' must be a 3-element numeric array"))
    })?;
    if arr.len() != 3 {
        return Err(crate::error::DbError::InvalidArgument(format!(
            "'{field}' must have exactly 3 numeric coordinates"
        )));
    }
    let mut out = [0.0f32; 3];
    for (i, item) in arr.iter().enumerate() {
        let f = strict_json_finite_f64(item, &format!("{field}[{i}]"))?;
        let f32_v = f as f32;
        if !f32_v.is_finite() {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "'{field}[{i}]' overflows finite f32 range"
            )));
        }
        out[i] = f32_v;
    }
    Ok(out)
}

fn exec_mine_scenarios_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    use crate::query::scenario_mining::{
        EmbeddingConstraint, PredicateMatchMode, ScenarioPredicate, ScenarioQuery,
        SpatialConstraint,
    };
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_filter(db, principal, req_tenant.as_deref())?;

    let mut predicates = Vec::new();
    if let Some(v) = val.get("ttc_below")
        && !matches!(v, JsonValue::Null)
    {
        let f = strict_json_finite_f64(v, "ttc_below")?;
        predicates.push(ScenarioPredicate::TtcBelow(f));
    }
    if json_opt_bool(val, "disengagement", false)?
        || json_opt_bool(val, "human_disengagement", false)?
    {
        predicates.push(ScenarioPredicate::HumanDisengagement);
    }
    if let Some(v) = val.get("hard_brake_g")
        && !matches!(v, JsonValue::Null)
    {
        let f = strict_json_finite_f64(v, "hard_brake_g")?;
        predicates.push(ScenarioPredicate::HardBrakeG(f));
    }
    if let Some(v) = val.get("steering_torque_spike")
        && !matches!(v, JsonValue::Null)
    {
        let f = strict_json_finite_f64(v, "steering_torque_spike")?;
        predicates.push(ScenarioPredicate::SteeringTorqueSpike(f));
    }
    if let Some(v) = val
        .get("voice_barge_in_latency_above_ms")
        .or_else(|| val.get("barge_in_ms"))
        && !matches!(v, JsonValue::Null)
    {
        let f = strict_json_finite_f64(v, "voice_barge_in_latency_above_ms")?;
        predicates.push(ScenarioPredicate::VoiceBargeInLatencyAboveMs(f));
    }
    if let Some(arr) = val.get("predicates").and_then(|v| v.as_array()) {
        if arr.len() > 64 {
            return Err(crate::error::DbError::InvalidArgument(
                "'predicates' exceeds maximum of 64 entries".into(),
            ));
        }
        for item in arr {
            let ptype = json_req_str(item, &["type", "kind"], "predicates[].type")?
                .trim()
                .to_ascii_lowercase();
            match ptype.as_str() {
                "ttc_below" | "ttc" => {
                    let f = json_opt_strict_finite_f64(item, &["value", "threshold", "ttc_sec"], 1.5, false, false)?;
                    predicates.push(ScenarioPredicate::TtcBelow(f));
                }
                "human_disengagement" | "disengagement" => {
                    predicates.push(ScenarioPredicate::HumanDisengagement);
                }
                "hard_brake_g" | "hard_brake" => {
                    let f = json_opt_strict_finite_f64(item, &["value", "threshold", "brake_g"], 0.7, false, false)?;
                    predicates.push(ScenarioPredicate::HardBrakeG(f));
                }
                "steering_torque_spike" | "steering_torque" => {
                    let f = json_opt_strict_finite_f64(item, &["value", "threshold", "torque_nm"], 5.0, false, false)?;
                    predicates.push(ScenarioPredicate::SteeringTorqueSpike(f));
                }
                "voice_barge_in_latency" | "voice_barge_in_latency_above_ms" | "barge_in" => {
                    let f = json_opt_strict_finite_f64(item, &["value", "threshold", "ms"], 300.0, false, false)?;
                    predicates.push(ScenarioPredicate::VoiceBargeInLatencyAboveMs(f));
                }
                "custom" | "custom_metric" | "custom_metric_threshold" => {
                    let metric = json_req_str(item, &["metric"], "predicates[].metric")?.to_string();
                    let op_s = json_req_str(item, &["op"], "predicates[].op")?;
                    let op = parse_metric_op_str(op_s)?;
                    let v_raw = item.get("value").ok_or_else(|| {
                        crate::error::DbError::InvalidArgument(
                            "custom scenario predicate requires numeric 'value'".into(),
                        )
                    })?;
                    let v = strict_json_finite_f64(v_raw, "predicates[].value")?;
                    predicates.push(ScenarioPredicate::CustomMetricThreshold {
                        metric,
                        op,
                        value: v,
                    });
                }
                other => {
                    return Err(crate::error::DbError::InvalidArgument(format!(
                        "unsupported scenario predicate type '{other}'"
                    )));
                }
            }
        }
    }

    let match_mode = match val
        .get("match_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("any")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "any" | "or" => PredicateMatchMode::Any,
        "all" | "and" => PredicateMatchMode::All,
        other => {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "invalid match_mode '{other}' (expected 'any' or 'all')"
            )));
        }
    };

    let spatial = if let Some(sp) = val.get("spatial")
        && !matches!(sp, JsonValue::Null)
    {
        let stype = json_req_str(sp, &["type", "kind"], "spatial.type")?
            .trim()
            .to_ascii_lowercase();
        match stype.as_str() {
            "bbox" | "within_bbox" => {
                let min_v = sp.get("min_xyz").ok_or_else(|| {
                    crate::error::DbError::InvalidArgument("spatial bbox missing 'min_xyz'".into())
                })?;
                let max_v = sp.get("max_xyz").ok_or_else(|| {
                    crate::error::DbError::InvalidArgument("spatial bbox missing 'max_xyz'".into())
                })?;
                Some(SpatialConstraint::WithinBbox {
                    min_xyz: parse_xyz_f32(min_v, "min_xyz")?,
                    max_xyz: parse_xyz_f32(max_v, "max_xyz")?,
                })
            }
            "radius" | "within_radius" => {
                let center_v = sp.get("center_xyz").ok_or_else(|| {
                    crate::error::DbError::InvalidArgument("spatial radius missing 'center_xyz'".into())
                })?;
                let radius_m = json_opt_strict_finite_f64(sp, &["radius_m", "radius"], 10.0, false, false)?;
                Some(SpatialConstraint::WithinRadius {
                    center_xyz: parse_xyz_f32(center_v, "center_xyz")?,
                    radius_m,
                })
            }
            other => {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "unsupported spatial constraint type '{other}' (expected bbox or radius)"
                )));
            }
        }
    } else {
        None
    };

    let embedding = if let Some(emb) = val.get("embedding")
        && !matches!(emb, JsonValue::Null)
    {
        let arr = emb
            .get("query_embedding")
            .or_else(|| emb.get("vector"))
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                crate::error::DbError::InvalidArgument(
                    "embedding constraint missing 'query_embedding' array".into(),
                )
            })?;
        if arr.is_empty() || arr.len() > 8192 {
            return Err(crate::error::DbError::InvalidArgument(
                "query_embedding length must be 1..=8192".into(),
            ));
        }
        let mut qv = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let f = strict_json_finite_f64(item, &format!("query_embedding[{i}]"))?;
            let f32_v = f as f32;
            if !f32_v.is_finite() {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "query_embedding[{i}] overflows finite f32 range"
                )));
            }
            qv.push(f32_v);
        }
        let min_cos = json_opt_strict_finite_f64(emb, &["min_cosine_similarity"], 0.7, true, false)?;
        Some(EmbeddingConstraint {
            query_embedding: qv,
            min_cosine_similarity: min_cos,
        })
    } else {
        None
    };

    let pre_window_ms = json_opt_bounded_usize(val, &["pre_window_ms", "pre_ms"], 5_000, 0, 600_000)? as u64;
    let post_window_ms = json_opt_bounded_usize(val, &["post_window_ms", "post_ms"], 5_000, 0, 600_000)? as u64;
    let max_clips = Some(json_opt_bounded_usize(
        val,
        &["max_clips", "limit"],
        1_000,
        1,
        10_000,
    )?);

    let query = ScenarioQuery {
        predicates,
        match_mode,
        spatial,
        embedding,
        pre_window_ms,
        post_window_ms,
        tenant_id: eff_tenant,
        max_clips,
        num_threads: None,
    };

    let report = db.mine_scenarios(&query)?;
    let mut trigger_counts = BTreeMap::new();
    for (k, v) in &report.stats.trigger_counts_by_type {
        trigger_counts.insert(k.clone(), JsonValue::Int(*v as i64));
    }
    let mut stats = BTreeMap::new();
    stats.insert(
        "episodes_scanned".into(),
        JsonValue::Int(report.stats.episodes_scanned as i64),
    );
    if principal.is_superuser {
        stats.insert(
            "episodes_skipped_tenant".into(),
            JsonValue::Int(report.stats.episodes_skipped_tenant as i64),
        );
    }
    stats.insert(
        "episodes_matched".into(),
        JsonValue::Int(report.stats.episodes_matched as i64),
    );
    stats.insert(
        "frames_scanned".into(),
        JsonValue::Int(report.stats.frames_scanned as i64),
    );
    stats.insert(
        "frames_spatial_pruned".into(),
        JsonValue::Int(report.stats.frames_spatial_pruned as i64),
    );
    stats.insert(
        "frames_embedding_pruned".into(),
        JsonValue::Int(report.stats.frames_embedding_pruned as i64),
    );
    stats.insert(
        "raw_triggers_total".into(),
        JsonValue::Int(report.stats.raw_triggers_total as i64),
    );
    stats.insert(
        "merged_clips_total".into(),
        JsonValue::Int(report.stats.merged_clips_total as i64),
    );
    stats.insert(
        "trigger_counts_by_type".into(),
        JsonValue::Object(trigger_counts),
    );
    stats.insert(
        "disengagement_rate_per_episode".into(),
        JsonValue::Float(report.stats.disengagement_rate_per_episode),
    );
    stats.insert(
        "mean_composite_score".into(),
        JsonValue::Float(report.stats.mean_composite_score),
    );
    stats.insert(
        "elapsed_us".into(),
        JsonValue::Int(report.stats.elapsed_us as i64),
    );

    let mut out = BTreeMap::new();
    out.insert("count".into(), JsonValue::Int(report.clips.len() as i64));
    out.insert(
        "clips".into(),
        JsonValue::Array(report.clips.iter().map(|c| c.to_json()).collect()),
    );
    out.insert("stats".into(), JsonValue::Object(stats));
    Ok(JsonValue::Object(out))
}

fn handle_robotics_mine_scenarios(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_mine_scenarios_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn parse_threshold_op_str(s: &str) -> crate::error::Result<crate::edge_flight_recorder::ThresholdOp> {
    use crate::edge_flight_recorder::ThresholdOp;
    match s.trim().to_ascii_lowercase().as_str() {
        ">" | "gt" => Ok(ThresholdOp::Gt),
        ">=" | "ge" | "gte" => Ok(ThresholdOp::Ge),
        "<" | "lt" => Ok(ThresholdOp::Lt),
        "<=" | "le" | "lte" => Ok(ThresholdOp::Le),
        "=" | "==" | "eq" => Ok(ThresholdOp::Eq),
        "!=" | "<>" | "ne" | "neq" => Ok(ThresholdOp::Ne),
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported trigger threshold operator '{other}'"
        ))),
    }
}

fn threshold_op_to_str(op: crate::edge_flight_recorder::ThresholdOp) -> &'static str {
    use crate::edge_flight_recorder::ThresholdOp;
    match op {
        ThresholdOp::Gt => "gt",
        ThresholdOp::Ge => "ge",
        ThresholdOp::Lt => "lt",
        ThresholdOp::Le => "le",
        ThresholdOp::Eq => "eq",
        ThresholdOp::Ne => "ne",
    }
}

fn parse_trigger_condition_json(
    val: &JsonValue,
    depth: usize,
) -> crate::error::Result<crate::edge_flight_recorder::TriggerCondition> {
    use crate::edge_flight_recorder::{TriggerCondition, MAX_TRIGGER_CONDITION_DEPTH};
    if depth > MAX_TRIGGER_CONDITION_DEPTH {
        return Err(crate::error::DbError::InvalidArgument(format!(
            "trigger condition depth exceeds maximum of {MAX_TRIGGER_CONDITION_DEPTH}"
        )));
    }
    let kind = json_req_str(val, &["type", "kind"], "condition.type")?
        .trim()
        .to_ascii_lowercase();
    match kind.as_str() {
        "human_steering_override" | "steering_override" => {
            let min_torque_nm =
                json_opt_strict_finite_f64(val, &["min_torque_nm"], 5.0, false, false)?;
            Ok(TriggerCondition::HumanSteeringOverride { min_torque_nm })
        }
        "human_brake_override" | "brake_override" => {
            let min_decel_mps2 =
                json_opt_strict_finite_f64(val, &["min_decel_mps2"], 4.0, false, false)?;
            Ok(TriggerCondition::HumanBrakeOverride { min_decel_mps2 })
        }
        "shadow_policy_divergence" | "shadow_divergence" => {
            let min_l2 = json_opt_strict_finite_f64(val, &["min_l2"], 0.5, false, false)?;
            let consecutive_frames =
                json_opt_bounded_usize(val, &["consecutive_frames"], 1, 1, 10_000)? as u32;
            Ok(TriggerCondition::ShadowPolicyDivergence {
                min_l2,
                consecutive_frames,
            })
        }
        "time_to_collision_below" | "ttc_below" | "ttc" => {
            let max_ttc_s = json_opt_strict_finite_f64(val, &["max_ttc_s", "max_ttc_sec"], 1.5, false, false)?;
            let min_ego_speed_mps =
                json_opt_strict_finite_f64(val, &["min_ego_speed_mps"], 0.0, false, false)?;
            Ok(TriggerCondition::TimeToCollisionBelow {
                max_ttc_s,
                min_ego_speed_mps,
            })
        }
        "voice_barge_in_burst" | "barge_in_burst" => {
            let count_in_window =
                json_opt_bounded_usize(val, &["count_in_window"], 2, 1, 10_000)? as u32;
            let window_ms =
                json_opt_bounded_usize(val, &["window_ms"], 5_000, 1, 3_600_000)? as i64;
            Ok(TriggerCondition::VoiceBargeInBurst {
                count_in_window,
                window_ms,
            })
        }
        "metric_threshold" | "metric" => {
            let metric = json_req_str(val, &["metric"], "condition.metric")?.to_string();
            let op_s = json_req_str(val, &["op"], "condition.op")?;
            let op = parse_threshold_op_str(op_s)?;
            let raw_v = val.get("value").ok_or_else(|| {
                crate::error::DbError::InvalidArgument(
                    "metric_threshold condition requires numeric 'value'".into(),
                )
            })?;
            let value = strict_json_finite_f64(raw_v, "condition.value")?;
            Ok(TriggerCondition::MetricThreshold { metric, op, value })
        }
        "compound_and" | "and" => {
            let arr = val
                .get("children")
                .or_else(|| val.get("conditions"))
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    crate::error::DbError::InvalidArgument(
                        "compound_and requires 'children' array".into(),
                    )
                })?;
            let mut children = Vec::with_capacity(arr.len());
            for child in arr {
                children.push(parse_trigger_condition_json(child, depth + 1)?);
            }
            Ok(TriggerCondition::CompoundAnd(children))
        }
        "compound_or" | "or" => {
            let arr = val
                .get("children")
                .or_else(|| val.get("conditions"))
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    crate::error::DbError::InvalidArgument(
                        "compound_or requires 'children' array".into(),
                    )
                })?;
            let mut children = Vec::with_capacity(arr.len());
            for child in arr {
                children.push(parse_trigger_condition_json(child, depth + 1)?);
            }
            Ok(TriggerCondition::CompoundOr(children))
        }
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported trigger condition type '{other}'"
        ))),
    }
}

fn trigger_condition_to_json(c: &crate::edge_flight_recorder::TriggerCondition) -> JsonValue {
    use crate::edge_flight_recorder::TriggerCondition;
    let mut m = BTreeMap::new();
    match c {
        TriggerCondition::HumanSteeringOverride { min_torque_nm } => {
            m.insert("type".into(), JsonValue::String("human_steering_override".into()));
            m.insert("min_torque_nm".into(), JsonValue::Float(*min_torque_nm));
        }
        TriggerCondition::HumanBrakeOverride { min_decel_mps2 } => {
            m.insert("type".into(), JsonValue::String("human_brake_override".into()));
            m.insert("min_decel_mps2".into(), JsonValue::Float(*min_decel_mps2));
        }
        TriggerCondition::ShadowPolicyDivergence {
            min_l2,
            consecutive_frames,
        } => {
            m.insert(
                "type".into(),
                JsonValue::String("shadow_policy_divergence".into()),
            );
            m.insert("min_l2".into(), JsonValue::Float(*min_l2));
            m.insert(
                "consecutive_frames".into(),
                JsonValue::Int(*consecutive_frames as i64),
            );
        }
        TriggerCondition::TimeToCollisionBelow {
            max_ttc_s,
            min_ego_speed_mps,
        } => {
            m.insert(
                "type".into(),
                JsonValue::String("time_to_collision_below".into()),
            );
            m.insert("max_ttc_s".into(), JsonValue::Float(*max_ttc_s));
            m.insert(
                "min_ego_speed_mps".into(),
                JsonValue::Float(*min_ego_speed_mps),
            );
        }
        TriggerCondition::VoiceBargeInBurst {
            count_in_window,
            window_ms,
        } => {
            m.insert(
                "type".into(),
                JsonValue::String("voice_barge_in_burst".into()),
            );
            m.insert(
                "count_in_window".into(),
                JsonValue::Int(*count_in_window as i64),
            );
            m.insert("window_ms".into(), JsonValue::Int(*window_ms));
        }
        TriggerCondition::MetricThreshold { metric, op, value } => {
            m.insert("type".into(), JsonValue::String("metric_threshold".into()));
            m.insert("metric".into(), JsonValue::String(metric.clone()));
            m.insert("op".into(), JsonValue::String(threshold_op_to_str(*op).into()));
            m.insert("value".into(), JsonValue::Float(*value));
        }
        TriggerCondition::CompoundAnd(children) => {
            m.insert("type".into(), JsonValue::String("compound_and".into()));
            m.insert(
                "children".into(),
                JsonValue::Array(children.iter().map(trigger_condition_to_json).collect()),
            );
        }
        TriggerCondition::CompoundOr(children) => {
            m.insert("type".into(), JsonValue::String("compound_or".into()));
            m.insert(
                "children".into(),
                JsonValue::Array(children.iter().map(trigger_condition_to_json).collect()),
            );
        }
    }
    JsonValue::Object(m)
}

fn trigger_policy_to_json(p: &crate::edge_flight_recorder::TriggerPolicy) -> JsonValue {
    let pq_present = p.hybrid_pq_signature.is_some();
    let mut m = BTreeMap::new();
    m.insert("policy_id".into(), JsonValue::String(p.policy_id.clone()));
    m.insert("fleet_id".into(), JsonValue::String(p.fleet_id.clone()));
    m.insert("version".into(), JsonValue::Int(p.version as i64));
    m.insert(
        "policy_hash".into(),
        JsonValue::String(base64::hex_encode(&p.policy_hash)),
    );
    m.insert(
        "signature_present".into(),
        JsonValue::Bool(p.fleet_signature.is_some() || pq_present),
    );
    m.insert("pq_signature_present".into(), JsonValue::Bool(pq_present));
    m.insert("signature_verified".into(), JsonValue::Bool(pq_present));
    m.insert(
        "signer_key_id".into(),
        p.signer_key_id
            .clone()
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    if let Some(ref pq_sig) = p.hybrid_pq_signature {
        m.insert("hybrid_pq_signature".into(), pq_sig.to_json_value());
    }
    m.insert(
        "rules".into(),
        JsonValue::Array(
            p.rules
                .iter()
                .map(|r| {
                    let mut rm = BTreeMap::new();
                    rm.insert("rule_id".into(), JsonValue::String(r.rule_id.clone()));
                    rm.insert("condition".into(), trigger_condition_to_json(&r.condition));
                    rm.insert("priority".into(), JsonValue::Int(r.priority as i64));
                    rm.insert("pre_trigger_ms".into(), JsonValue::Int(r.pre_trigger_ms));
                    rm.insert("post_trigger_ms".into(), JsonValue::Int(r.post_trigger_ms));
                    rm.insert("cooldown_ms".into(), JsonValue::Int(r.cooldown_ms));
                    rm.insert(
                        "max_clips_per_hour".into(),
                        JsonValue::Int(r.max_clips_per_hour as i64),
                    );
                    JsonValue::Object(rm)
                })
                .collect(),
        ),
    );
    JsonValue::Object(m)
}

fn handle_robotics_deploy_flight_policy(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    use crate::edge_flight_recorder::{TriggerPolicy, TriggerRule, MAX_POLICY_RULES};
    if !principal.is_superuser {
        return HttpResponse::error_json(
            403,
            "forbidden: superuser privilege required to deploy fleet flight-recorder policy",
        );
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let policy_id = match json_req_str(&val, &["policy_id", "id"], "policy_id") {
        Ok(s) => s.to_string(),
        Err(e) => return db_err_to_http_resp(e),
    };
    let version = match val.get("version") {
        None | Some(JsonValue::Null) => 1u64,
        Some(JsonValue::Int(i)) if *i >= 1 => *i as u64,
        Some(_) => return HttpResponse::error_json(400, "'version' must be an integer >= 1"),
    };
    let Some(rules_arr) = val.get("rules").and_then(|v| v.as_array()) else {
        return HttpResponse::error_json(400, "missing required 'rules' array");
    };
    if rules_arr.len() > MAX_POLICY_RULES {
        return HttpResponse::error_json(
            400,
            &format!("'rules' exceeds maximum of {MAX_POLICY_RULES} entries"),
        );
    }
    let mut rules = Vec::with_capacity(rules_arr.len());
    for rval in rules_arr {
        let rule_id = match json_req_str(rval, &["rule_id", "id"], "rules[].rule_id") {
            Ok(s) => s.to_string(),
            Err(e) => return db_err_to_http_resp(e),
        };
        let Some(cond_val) = rval.get("condition") else {
            return HttpResponse::error_json(400, "each rule requires a 'condition' object");
        };
        let condition = match parse_trigger_condition_json(cond_val, 1) {
            Ok(c) => c,
            Err(e) => return db_err_to_http_resp(e),
        };
        let priority = match json_opt_bounded_usize(rval, &["priority"], 1, 0, 255) {
            Ok(p) => p as u8,
            Err(e) => return db_err_to_http_resp(e),
        };
        let pre_trigger_ms = match json_opt_bounded_usize(rval, &["pre_trigger_ms"], 5_000, 0, 600_000) {
            Ok(v) => v as i64,
            Err(e) => return db_err_to_http_resp(e),
        };
        let post_trigger_ms = match json_opt_bounded_usize(rval, &["post_trigger_ms"], 5_000, 0, 600_000) {
            Ok(v) => v as i64,
            Err(e) => return db_err_to_http_resp(e),
        };
        let cooldown_ms = match json_opt_bounded_usize(rval, &["cooldown_ms"], 1_000, 0, 86_400_000) {
            Ok(v) => v as i64,
            Err(e) => return db_err_to_http_resp(e),
        };
        let max_clips_per_hour =
            match json_opt_bounded_usize(rval, &["max_clips_per_hour"], 100, 0, 100_000) {
                Ok(v) => v as u32,
                Err(e) => return db_err_to_http_resp(e),
            };
        rules.push(TriggerRule {
            rule_id,
            condition,
            priority,
            pre_trigger_ms,
            post_trigger_ms,
            cooldown_ms,
            max_clips_per_hour,
        });
    }

    let fleet_id = match val.get("fleet_id") {
        None | Some(JsonValue::Null) => String::new(),
        Some(JsonValue::String(s)) => s.clone(),
        Some(_) => return HttpResponse::error_json(400, "'fleet_id' must be a string"),
    };
    let mut policy = match TriggerPolicy::new_for_fleet(policy_id, fleet_id, version, rules) {
        Ok(p) => p,
        Err(e) => return db_err_to_http_resp(e),
    };
    if let Some(hash_s) = val.get("policy_hash").and_then(|v| v.as_str()) {
        match parse_hex_32_v190(hash_s, "policy_hash") {
            Ok(h) => policy.policy_hash = h,
            Err(e) => return db_err_to_http_resp(e),
        }
    }
    if let Some(sig_s) = val.get("fleet_signature").and_then(|v| v.as_str()) {
        match parse_hex_32_v190(sig_s, "fleet_signature") {
            Ok(sig) => policy.fleet_signature = Some(sig),
            Err(e) => return db_err_to_http_resp(e),
        }
    }
    if let Some(pq_sig_val) = val
        .get("hybrid_pq_signature")
        .filter(|v| !matches!(v, JsonValue::Null))
    {
        match crate::crypto::proofs::HybridPqSignature::from_json_value(pq_sig_val) {
            Ok(sig) => policy.hybrid_pq_signature = Some(sig),
            Err(e) => return db_err_to_http_resp(e),
        }
    }
    match val.get("signer_key_id") {
        None | Some(JsonValue::Null) => {}
        Some(JsonValue::String(s)) => policy.signer_key_id = Some(s.clone()),
        Some(_) => return HttpResponse::error_json(400, "'signer_key_id' must be a string"),
    }

    match db.deploy_flight_trigger_policy(policy) {
        Ok(rep) => HttpResponse::json(200, rep.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_robotics_list_flight_policies(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(
            403,
            "forbidden: admin/superuser privilege required to list flight-recorder policies",
        );
    }
    let policies = db.list_flight_trigger_policies();
    let mut out = BTreeMap::new();
    out.insert("count".into(), JsonValue::Int(policies.len() as i64));
    out.insert(
        "policies".into(),
        JsonValue::Array(policies.iter().map(trigger_policy_to_json).collect()),
    );
    HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
}

// ── 6. Zero-Copy DLPack v1.0 Shared-Memory Export (`POST /api/v1/training/dlpack/export`) ────────

fn sanitize_tenant_dir_component(tenant: &str) -> String {
    let clean: String = tenant
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    let trimmed = clean.trim_matches(|c| c == '.' || c == '-' || c == '_');
    if trimmed.is_empty() {
        let h = crate::crypto::blake3::hash(tenant.as_bytes());
        format!("t_{}", &base64::hex_encode(&h)[..16])
    } else {
        clean
    }
}

/// Form check for a DLPack `ring_path` on Windows, where backslashes are path separators.
///
/// Accepted: a relative path, or an absolute drive path such as `C:\rings\ring.shm` or
/// `C:/rings/ring.shm`. Rejected: UNC shares (`\\server\share\...`), `\\?\` and `\\.\` paths,
/// a drive without a root (`C:ring.shm`, relative to that drive's current directory), a root
/// without a drive (`\rings\ring.shm`), a `:` after the drive (an NTFS alternate data stream),
/// a component that ends in `.` or a space (Windows drops those, so two spellings would name
/// one file), and reserved device names such as `NUL` or `COM1`. `..` is rejected before this
/// check, and `validate_copy_path` still confines the canonical path to the allowed directory.
#[cfg(windows)]
fn check_windows_ring_path_form(raw: &str) -> std::result::Result<(), String> {
    use std::path::{Component, Path, Prefix};
    let comps: Vec<Component<'_>> = Path::new(raw).components().collect();
    let (rest_start, names) = match comps.first() {
        Some(Component::Prefix(prefix)) => {
            if !matches!(prefix.kind(), Prefix::Disk(_)) {
                return Err("ring_path cannot be a UNC share or a device path".into());
            }
            if !matches!(comps.get(1), Some(Component::RootDir)) {
                return Err(
                    "ring_path with a drive letter must be absolute, e.g. C:\\rings\\ring.shm".into(),
                );
            }
            (prefix.as_os_str().len(), &comps[2..])
        }
        Some(Component::RootDir) => {
            return Err("ring_path must be relative or start with a drive letter".into());
        }
        _ => (0, &comps[..]),
    };
    if raw[rest_start..].contains(':') {
        return Err("ring_path cannot contain ':' after the drive letter".into());
    }
    for comp in names {
        let Component::Normal(name) = comp else {
            continue;
        };
        let name = name.to_string_lossy();
        if name.ends_with('.') || name.ends_with(' ') {
            return Err("ring_path components cannot end in '.' or a space".into());
        }
        let stem = name.split('.').next().unwrap_or_default().trim_end();
        let upper = stem.to_ascii_uppercase();
        let numbered = (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.len() == 4
            && upper.as_bytes()[3].is_ascii_digit();
        if numbered || matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
            return Err(format!("ring_path cannot use the reserved device name '{stem}'"));
        }
    }
    Ok(())
}

fn validate_dlpack_ring_path(
    db: &TrajectDb,
    raw_path: &str,
    principal: &AuthenticatedPrincipal,
    eff_tenant: &str,
) -> std::result::Result<std::path::PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err("ring_path must be 1..=1024 bytes".into());
    }
    // A backslash is a path separator on Windows only; there the form of the path is checked
    // below instead.
    if trimmed.contains('\0')
        || (cfg!(not(windows)) && trimmed.contains('\\'))
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("ring_path contains forbidden control characters, NUL, or backslashes".into());
    }
    if trimmed.contains("..") {
        return Err("ring_path cannot contain '..' path traversal".into());
    }
    #[cfg(windows)]
    check_windows_ring_path_form(trimmed)?;
    let path = std::path::Path::new(trimmed);
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err("ring_path cannot contain '..' path traversal".into());
        }
    }
    if let Some(fname) = path.file_name().and_then(|n| n.to_str())
        && fname.starts_with('.')
    {
        return Err("ring_path cannot target hidden dotfiles".into());
    }

    let base_allowed_dir = {
        let guard = db
            .inner
            .read()
            .map_err(|e| format!("engine lock poisoned: {e}"))?;
        guard
            .config
            .copy_allowed_dir
            .clone()
            .unwrap_or_else(|| guard.config.data_dir.join("dlpack"))
    };

    // RT2-13: Confine non-superuser `can_admin` DLPack exports strictly inside a sanitized
    // per-tenant subdirectory (`allowed_dir/<tenant>`) so tenant admins cannot clobber each other!
    let allowed_dir = if principal.is_superuser {
        base_allowed_dir
    } else {
        let tenant_sub = sanitize_tenant_dir_component(eff_tenant);
        let dir = base_allowed_dir.join(tenant_sub);
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to prepare tenant dlpack directory: {e}"))?;
        dir
    };

    // Enforce strict confinement inside `allowed_dir` (rejects `/etc/...`, arbitrary absolute
    // paths outside allowed_dir, `..` traversal, and existing or dangling symlinks!).
    // A rejected path names the two ways to get a usable ring location.
    let canonical = crate::security::validate_copy_path(path, &allowed_dir).map_err(|e| {
        format!(
            "{e} (pass a relative ring_path to place the ring under the server's DLPack directory, \
             or start trajectdb serve with --copy-allowed-dir <dir>, e.g. --copy-allowed-dir /dev/shm \
             for shared-memory rings)"
        )
    })?;
    crate::storage::dlpack_feeder::validate_ring_path(&canonical).map_err(|e| e.to_string())?;
    Ok(canonical)
}

fn handle_training_dlpack_export(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_admin {
        return HttpResponse::error_json(
            403,
            "forbidden: admin/superuser privilege required for DLPack shared-memory export",
        );
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let req_tenant = match json_opt_tenant(&val) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let eff_tenant = match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let raw_ring_path = match json_req_str(&val, &["ring_path", "path"], "ring_path") {
        Ok(p) => p,
        Err(e) => return db_err_to_http_resp(e),
    };
    let validated_path = match validate_dlpack_ring_path(db, raw_ring_path, principal, &eff_tenant) {
        Ok(p) => p,
        Err(msg) => return HttpResponse::error_json(400, &msg),
    };
    let rank = match json_opt_bounded_usize(&val, &["rank"], 0, 0, 65_535) {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let world_size = match json_opt_bounded_usize(&val, &["world_size"], 1, 1, 65_536) {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let batch_size = match json_opt_bounded_usize(&val, &["batch_size"], 32, 1, 65_536) {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let seed = val.get("seed").and_then(|v| v.as_u64()).unwrap_or(42);

    let Some(_permit) = global_query_governor()
        .acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };

    match db.export_rlvr_dlpack_shm(
        &validated_path,
        &eff_tenant,
        rank,
        world_size,
        batch_size,
        seed,
    ) {
        Ok(rep) => {
            let _ = db.audit_logger().log_event(
                &principal.actor,
                principal.resolved_role.as_deref().unwrap_or("admin"),
                &eff_tenant,
                "training.dlpack_export",
                format!(
                    "ring_path={},rank={rank}/{world_size},batch_size={batch_size}",
                    validated_path.display()
                ),
                "allow",
            );
            HttpResponse::json(200, rep.to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

// ── v1.10.0 HTTP REST & MCP Handlers (PQ Attestation Key, Multi-Cam Video GOP, 4D Spatial, Live PER/GRPO, Iceberg v2 Refs) ──

const MAX_HTTP_VIDEO_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_HTTP_VIDEO_TIMESTAMPS: usize = 1_000_000;
const MAX_HTTP_SPATIAL_INGEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_SPATIAL_ENTRIES: usize = 100_000;
const MAX_HTTP_PER_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_HTTP_PER_UPDATES: usize = 100_000;
const MAX_HTTP_GRPO_STREAM_BYTES: usize = 64 * 1024 * 1024;
const MAX_HTTP_V110_CONTROL_BODY_BYTES: usize = 1024 * 1024;

fn json_parse_u64_strict(v: &JsonValue, field: &str) -> crate::error::Result<u64> {
    match v {
        JsonValue::Int(i) if *i >= 0 => Ok(*i as u64),
        JsonValue::String(s) => s.trim().parse::<u64>().map_err(|_| {
            crate::error::DbError::InvalidArgument(format!(
                "'{field}' must be a non-negative 64-bit integer"
            ))
        }),
        _ => Err(crate::error::DbError::InvalidArgument(format!(
            "'{field}' must be a non-negative 64-bit integer"
        ))),
    }
}

fn json_parse_i64_strict(v: &JsonValue, field: &str) -> crate::error::Result<i64> {
    match v {
        JsonValue::Int(i) => Ok(*i),
        JsonValue::String(s) => s.trim().parse::<i64>().map_err(|_| {
            crate::error::DbError::InvalidArgument(format!("'{field}' must be a 64-bit integer"))
        }),
        _ => Err(crate::error::DbError::InvalidArgument(format!(
            "'{field}' must be a 64-bit integer"
        ))),
    }
}

fn json_req_u64(val: &JsonValue, keys: &[&str], label: &str) -> crate::error::Result<u64> {
    for &k in keys {
        if let Some(v) = val.get(k)
            && !matches!(v, JsonValue::Null)
        {
            return json_parse_u64_strict(v, label);
        }
    }
    Err(crate::error::DbError::InvalidArgument(format!(
        "missing required integer field '{label}'"
    )))
}

fn json_opt_u64(
    val: &JsonValue,
    keys: &[&str],
    default: u64,
    label: &str,
) -> crate::error::Result<u64> {
    for &k in keys {
        if let Some(v) = val.get(k)
            && !matches!(v, JsonValue::Null)
        {
            return json_parse_u64_strict(v, label);
        }
    }
    Ok(default)
}

fn json_parse_xyz_array(v: &JsonValue, field: &str) -> crate::error::Result<[f64; 3]> {
    let Some(arr) = v.as_array() else {
        return Err(crate::error::DbError::InvalidArgument(format!(
            "'{field}' must be a 3-element numeric array [x, y, z]"
        )));
    };
    if arr.len() != 3 {
        return Err(crate::error::DbError::InvalidArgument(format!(
            "'{field}' must have exactly 3 elements [x, y, z], got {}",
            arr.len()
        )));
    }
    let x = strict_json_finite_f64(&arr[0], field)?;
    let y = strict_json_finite_f64(&arr[1], field)?;
    let z = strict_json_finite_f64(&arr[2], field)?;
    Ok([x, y, z])
}

fn handle_security_attestation_key(db: &TrajectDb) -> HttpResponse {
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.attestation_public_key_json() {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_robotics_video_ingest(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal_can_write_globally(db, principal) {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    if req.body.len() > MAX_HTTP_VIDEO_BODY_BYTES {
        return HttpResponse::error_json(
            413,
            "video ingest request body exceeds 32 MiB safety limit",
        );
    }
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let req_tenant = match json_opt_tenant(&val) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let eff_tenant = match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let track_id = match json_req_str(&val, &["track_id"], "track_id") {
        Ok(s) => s,
        Err(e) => return db_err_to_http_resp(e),
    };
    let camera_name = match json_req_str(&val, &["camera_name"], "camera_name") {
        Ok(s) => s,
        Err(e) => return db_err_to_http_resp(e),
    };
    let rig_id = match val.get("rig_id") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(JsonValue::String(_)) => None,
        Some(_) => return HttpResponse::error_json(400, "'rig_id' must be a string"),
    };
    let codec_str = match val.get("codec") {
        None | Some(JsonValue::Null) => "h264",
        Some(JsonValue::String(s)) if !s.trim().is_empty() => s.trim(),
        Some(_) => {
            return HttpResponse::error_json(400, "'codec' must be one of 'h264', 'h265', or 'av1'");
        }
    };
    let codec = match crate::codec::video_gop::VideoCodec::from_str_name(codec_str) {
        Ok(c) => c,
        Err(e) => return db_err_to_http_resp(e),
    };
    let raw_b64 = match json_req_str(&val, &["raw_b64", "video_b64", "data_b64"], "raw_b64") {
        Ok(s) => s,
        Err(e) => return db_err_to_http_resp(e),
    };
    let raw_bytes = match base64::base64_decode(raw_b64.trim()) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid raw_b64: {e}")),
    };
    if raw_bytes.is_empty() {
        return HttpResponse::error_json(400, "decoded video stream must not be empty");
    }
    if raw_bytes.len() > MAX_HTTP_VIDEO_BODY_BYTES {
        return HttpResponse::error_json(413, "decoded video stream exceeds 32 MiB safety limit");
    }
    let mut frame_timestamps_ns = Vec::new();
    if let Some(ts_val) = val.get("frame_timestamps_ns")
        && !matches!(ts_val, JsonValue::Null)
    {
        let Some(arr) = ts_val.as_array() else {
            return HttpResponse::error_json(
                400,
                "'frame_timestamps_ns' must be an array of non-negative integers",
            );
        };
        if arr.len() > MAX_HTTP_VIDEO_TIMESTAMPS {
            return HttpResponse::error_json(
                413,
                "'frame_timestamps_ns' exceeds 1000000 element safety limit",
            );
        }
        frame_timestamps_ns.reserve(arr.len());
        for item in arr {
            match json_parse_u64_strict(item, "frame_timestamps_ns") {
                Ok(ts) => frame_timestamps_ns.push(ts),
                Err(e) => return db_err_to_http_resp(e),
            }
        }
    }

    match db.ingest_video_track(
        &eff_tenant,
        track_id,
        camera_name,
        rig_id.as_deref(),
        codec,
        &raw_bytes,
        &frame_timestamps_ns,
    ) {
        Ok(out) => HttpResponse::json(201, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn exec_slice_video_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
    let track_or_rig = json_req_str(
        val,
        &["track_or_rig", "track_id", "rig_id", "target"],
        "track_or_rig",
    )?;
    let start_ns = json_req_u64(val, &["start_ns"], "start_ns")?;
    let end_ns = json_req_u64(val, &["end_ns"], "end_ns")?;
    let format = match val.get("format") {
        None | Some(JsonValue::Null) => "mp4",
        Some(JsonValue::String(s)) => s.as_str(),
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'format' must be 'mp4' or 'annexb'".into(),
            ));
        }
    };
    db.slice_video_track(&eff_tenant, track_or_rig, start_ns, end_ns, format)
}

fn handle_robotics_video_slice(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
        return HttpResponse::error_json(413, "video slice request body exceeds 1 MiB safety limit");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_slice_video_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn parse_spatial_4d_entry_json(
    item: &JsonValue,
) -> crate::error::Result<crate::storage::spatial_4d::Spatial4DEntry> {
    use crate::storage::spatial_4d::{BBox3D, Spatial4DEntry};
    if !matches!(item, JsonValue::Object(_)) {
        return Err(crate::error::DbError::InvalidArgument(
            "each entry in 'entries' must be a JSON object".into(),
        ));
    }
    let record_id = json_req_u64(item, &["record_id", "id"], "record_id")?;
    let timestamp_ns = match item
        .get("timestamp_ns")
        .or_else(|| item.get("t_ns"))
        .filter(|v| !matches!(v, JsonValue::Null))
    {
        Some(v) => json_parse_i64_strict(v, "timestamp_ns")?,
        None => {
            return Err(crate::error::DbError::InvalidArgument(
                "missing required field 'timestamp_ns' in spatial entry".into(),
            ));
        }
    };
    let class_id = match item.get("class_id") {
        None | Some(JsonValue::Null) => 0u16,
        Some(JsonValue::Int(i)) if *i >= 0 && *i <= u16::MAX as i64 => *i as u16,
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'class_id' must be an integer in 0..=65535".into(),
            ));
        }
    };
    let bbox = match item.get("bbox") {
        None | Some(JsonValue::Null) => None,
        Some(bv @ JsonValue::Object(_)) => {
            let min_v = bv.get("min").or_else(|| bv.get("min_xyz")).ok_or_else(|| {
                crate::error::DbError::InvalidArgument(
                    "spatial entry 'bbox' requires 'min' or 'min_xyz'".into(),
                )
            })?;
            let max_v = bv.get("max").or_else(|| bv.get("max_xyz")).ok_or_else(|| {
                crate::error::DbError::InvalidArgument(
                    "spatial entry 'bbox' requires 'max' or 'max_xyz'".into(),
                )
            })?;
            let min_xyz = json_parse_xyz_array(min_v, "bbox.min")?;
            let max_xyz = json_parse_xyz_array(max_v, "bbox.max")?;
            Some(BBox3D::new(min_xyz, max_xyz)?)
        }
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "spatial entry 'bbox' must be a JSON object {min, max}".into(),
            ));
        }
    };

    let has_lat_lon = item.get("lat").is_some_and(|v| !matches!(v, JsonValue::Null))
        || item.get("lon").is_some_and(|v| !matches!(v, JsonValue::Null));
    let mut entry = if has_lat_lon {
        let lat = strict_json_finite_f64(
            item.get("lat").ok_or_else(|| {
                crate::error::DbError::InvalidArgument(
                    "geospatial entry requires both 'lat' and 'lon'".into(),
                )
            })?,
            "lat",
        )?;
        let lon = strict_json_finite_f64(
            item.get("lon").ok_or_else(|| {
                crate::error::DbError::InvalidArgument(
                    "geospatial entry requires both 'lat' and 'lon'".into(),
                )
            })?,
            "lon",
        )?;
        let alt_m = match item
            .get("alt_m")
            .or_else(|| item.get("alt"))
            .or_else(|| item.get("z"))
            .filter(|v| !matches!(v, JsonValue::Null))
        {
            Some(v) => strict_json_finite_f64(v, "alt_m")?,
            None => 0.0,
        };
        Spatial4DEntry::geospatial(record_id, lat, lon, alt_m, timestamp_ns, bbox)?
    } else if item.get("x").is_some_and(|v| !matches!(v, JsonValue::Null))
        && item.get("y").is_some_and(|v| !matches!(v, JsonValue::Null))
    {
        let x = strict_json_finite_f64(item.get("x").unwrap(), "x")?;
        let y = strict_json_finite_f64(item.get("y").unwrap(), "y")?;
        let z = match item.get("z").filter(|v| !matches!(v, JsonValue::Null)) {
            Some(v) => strict_json_finite_f64(v, "z")?,
            None => 0.0,
        };
        Spatial4DEntry::cartesian(record_id, x, y, z, timestamp_ns, bbox)?
    } else {
        return Err(crate::error::DbError::InvalidArgument(
            "spatial entry must specify either ('lat', 'lon') or ('x', 'y') coordinates".into(),
        ));
    };
    entry.class_id = class_id;
    Ok(entry)
}

fn handle_robotics_spatial_ingest(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal_can_write_globally(db, principal) {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    if req.body.len() > MAX_HTTP_SPATIAL_INGEST_BYTES {
        return HttpResponse::error_json(
            413,
            "spatial 4D ingest payload exceeds 16 MiB safety limit",
        );
    }
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let req_tenant = match json_opt_tenant(&val) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let eff_tenant = match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let Some(arr) = val.get("entries").and_then(|v| v.as_array()) else {
        return HttpResponse::error_json(400, "missing required 'entries' array");
    };
    if arr.len() > MAX_HTTP_SPATIAL_ENTRIES {
        return HttpResponse::error_json(
            413,
            "spatial 4D ingest exceeds 100000 entry safety limit",
        );
    }
    let mut entries = Vec::with_capacity(arr.len());
    for item in arr {
        match parse_spatial_4d_entry_json(item) {
            Ok(e) => entries.push(e),
            Err(e) => return db_err_to_http_resp(e),
        }
    }
    match db.ingest_spatial_4d(&eff_tenant, entries) {
        Ok(ingested) => {
            let mut out = BTreeMap::new();
            out.insert("tenant_id".into(), JsonValue::String(eff_tenant));
            out.insert("ingested".into(), JsonValue::Int(ingested as i64));
            HttpResponse::json(201, JsonValue::Object(out).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn exec_spatial_4d_query_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
    let t_start_ns = json_opt_u64(val, &["t_start_ns", "start_ns"], 0, "t_start_ns")?;
    let t_end_ns = json_opt_u64(
        val,
        &["t_end_ns", "end_ns"],
        i64::MAX as u64,
        "t_end_ns",
    )?;
    let limit = json_opt_bounded_usize(val, &["limit"], 100, 1, 100_000)?;

    let has_radius = val.get("lat").is_some_and(|v| !matches!(v, JsonValue::Null))
        || val.get("lon").is_some_and(|v| !matches!(v, JsonValue::Null))
        || val
            .get("radius_m")
            .is_some_and(|v| !matches!(v, JsonValue::Null));
    let has_bbox = val
        .get("min_xyz")
        .is_some_and(|v| !matches!(v, JsonValue::Null))
        || val
            .get("max_xyz")
            .is_some_and(|v| !matches!(v, JsonValue::Null));

    if has_radius && has_bbox {
        return Err(crate::error::DbError::InvalidArgument(
            "ambiguous spatial query: specify either radius ('lat', 'lon', 'radius_m') OR bbox ('min_xyz', 'max_xyz'), not both".into(),
        ));
    }
    if has_radius {
        let lat = strict_json_finite_f64(
            val.get("lat").ok_or_else(|| {
                crate::error::DbError::InvalidArgument("radius query requires 'lat'".into())
            })?,
            "lat",
        )?;
        let lon = strict_json_finite_f64(
            val.get("lon").ok_or_else(|| {
                crate::error::DbError::InvalidArgument("radius query requires 'lon'".into())
            })?,
            "lon",
        )?;
        let radius_m = strict_json_finite_f64(
            val.get("radius_m").ok_or_else(|| {
                crate::error::DbError::InvalidArgument("radius query requires 'radius_m'".into())
            })?,
            "radius_m",
        )?;
        db.query_spatial_4d_radius(
            &eff_tenant,
            lat,
            lon,
            radius_m,
            t_start_ns,
            t_end_ns,
            limit,
        )
    } else if has_bbox {
        let min_xyz = json_parse_xyz_array(
            val.get("min_xyz").ok_or_else(|| {
                crate::error::DbError::InvalidArgument("bbox query requires 'min_xyz'".into())
            })?,
            "min_xyz",
        )?;
        let max_xyz = json_parse_xyz_array(
            val.get("max_xyz").ok_or_else(|| {
                crate::error::DbError::InvalidArgument("bbox query requires 'max_xyz'".into())
            })?,
            "max_xyz",
        )?;
        db.query_spatial_4d_bbox(&eff_tenant, min_xyz, max_xyz, t_start_ns, t_end_ns, limit)
    } else {
        Err(crate::error::DbError::InvalidArgument(
            "spatial query requires either radius ('lat', 'lon', 'radius_m') or bbox ('min_xyz', 'max_xyz')".into(),
        ))
    }
}

fn handle_robotics_spatial_query(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
        return HttpResponse::error_json(
            413,
            "spatial 4D query request body exceeds 1 MiB safety limit",
        );
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_spatial_4d_query_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn parse_sample_id_value(v: &JsonValue) -> crate::error::Result<String> {
    match v {
        JsonValue::String(s) if !s.trim().is_empty() => Ok(s.trim().to_string()),
        JsonValue::Int(i) if *i >= 0 => Ok(i.to_string()),
        _ => Err(crate::error::DbError::InvalidArgument(
            "'sample_id' must be a non-empty string or non-negative integer".into(),
        )),
    }
}

fn exec_update_training_priorities_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    if !principal_can_write_globally(db, principal) {
        return Err(crate::error::DbError::PermissionDenied(
            "forbidden: role lacks write privileges".into(),
        ));
    }
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;

    let mut updates: Vec<(String, f64)> = Vec::new();
    if let Some(upd_val) = val.get("updates")
        && !matches!(upd_val, JsonValue::Null)
    {
        let Some(arr) = upd_val.as_array() else {
            return Err(crate::error::DbError::InvalidArgument(
                "'updates' must be an array of {sample_id, priority} objects".into(),
            ));
        };
        if arr.len() > MAX_HTTP_PER_UPDATES {
            return Err(crate::error::DbError::PayloadTooLarge(format!(
                "PER priority update count {} exceeds {} limit",
                arr.len(),
                MAX_HTTP_PER_UPDATES
            )));
        }
        updates.reserve(arr.len());
        for item in arr {
            let sid_v = item.get("sample_id").ok_or_else(|| {
                crate::error::DbError::InvalidArgument(
                    "each update item requires 'sample_id'".into(),
                )
            })?;
            let prio_v = item.get("priority").ok_or_else(|| {
                crate::error::DbError::InvalidArgument("each update item requires 'priority'".into())
            })?;
            let sid = parse_sample_id_value(sid_v)?;
            let prio = strict_json_finite_f64(prio_v, "priority")?;
            if prio < 0.0 {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "'priority' must be >= 0.0, got {prio}"
                )));
            }
            updates.push((sid, prio));
        }
    } else if val
        .get("sample_ids")
        .is_some_and(|v| !matches!(v, JsonValue::Null))
        || val
            .get("priorities")
            .is_some_and(|v| !matches!(v, JsonValue::Null))
    {
        let sids = val
            .get("sample_ids")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                crate::error::DbError::InvalidArgument("'sample_ids' must be a JSON array".into())
            })?;
        let prios = val
            .get("priorities")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                crate::error::DbError::InvalidArgument("'priorities' must be a JSON array".into())
            })?;
        if sids.len() != prios.len() {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "'sample_ids' length ({}) does not match 'priorities' length ({})",
                sids.len(),
                prios.len()
            )));
        }
        if sids.len() > MAX_HTTP_PER_UPDATES {
            return Err(crate::error::DbError::PayloadTooLarge(format!(
                "PER priority update count {} exceeds {} limit",
                sids.len(),
                MAX_HTTP_PER_UPDATES
            )));
        }
        updates.reserve(sids.len());
        for (sv, pv) in sids.iter().zip(prios.iter()) {
            let sid = parse_sample_id_value(sv)?;
            let prio = strict_json_finite_f64(pv, "priority")?;
            if prio < 0.0 {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "'priority' must be >= 0.0, got {prio}"
                )));
            }
            updates.push((sid, prio));
        }
    } else {
        return Err(crate::error::DbError::InvalidArgument(
            "missing required 'updates' array or parallel ('sample_ids', 'priorities') arrays"
                .into(),
        ));
    }

    if updates.is_empty() {
        return Err(crate::error::DbError::InvalidArgument(
            "at least one PER priority update is required".into(),
        ));
    }
    db.update_training_priorities(&eff_tenant, &updates)
}

fn handle_training_per_priorities(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal_can_write_globally(db, principal) {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    if req.body.len() > MAX_HTTP_PER_BODY_BYTES {
        return HttpResponse::error_json(
            413,
            "PER priority update payload exceeds 8 MiB safety limit",
        );
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_update_training_priorities_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_training_per_sample(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
        return HttpResponse::error_json(413, "PER sample request body exceeds 1 MiB safety limit");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let req_tenant = match json_opt_tenant(&val) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let eff_tenant = match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let batch_size = match json_opt_bounded_usize(&val, &["batch_size"], 32, 1, 65_536) {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let beta = match json_opt_finite_f64(&val, &["beta"], 0.4, false, false) {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let seed = match json_opt_u64(&val, &["seed"], 42, "seed") {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.sample_per_batch(&eff_tenant, batch_size, beta, seed) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn grpo_micro_batch_to_json(batch: &crate::storage::dlpack_feeder::GrpoMicroBatch) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("batch_seq".into(), JsonValue::Int(batch.batch_seq as i64));
    m.insert("epoch".into(), JsonValue::Int(batch.epoch as i64));
    m.insert("rank".into(), JsonValue::Int(batch.rank as i64));
    m.insert("world_size".into(), JsonValue::Int(batch.world_size as i64));
    m.insert("tenant_id".into(), JsonValue::String(batch.tenant_id.clone()));
    m.insert("group_count".into(), JsonValue::Int(batch.group_count as i64));
    m.insert(
        "batch_size".into(),
        JsonValue::Int(batch.packed.batch_size as i64),
    );
    m.insert("seq_len".into(), JsonValue::Int(batch.packed.seq_len as i64));
    m.insert(
        "cursor_token".into(),
        JsonValue::String(batch.cursor_token.clone()),
    );
    m.insert(
        "rollout_ids".into(),
        JsonValue::Array(
            batch
                .rollout_ids
                .iter()
                .map(|id| JsonValue::String(id.to_string()))
                .collect(),
        ),
    );
    m.insert(
        "policy_versions".into(),
        JsonValue::Array(
            batch
                .policy_versions
                .iter()
                .map(|&pv| JsonValue::Int(pv as i64))
                .collect(),
        ),
    );
    let group_ids = batch
        .packed
        .prompt_group_ids
        .as_u64_slice()
        .map(|s| {
            s.iter()
                .map(|id| JsonValue::String(id.to_string()))
                .collect()
        })
        .unwrap_or_default();
    m.insert("prompt_group_ids".into(), JsonValue::Array(group_ids));
    let rewards = batch
        .packed
        .rewards
        .as_f32_slice()
        .map(|s| s.iter().map(|&r| JsonValue::Float(r as f64)).collect())
        .unwrap_or_default();
    m.insert("rewards".into(), JsonValue::Array(rewards));
    let advantages = batch
        .packed
        .advantages
        .as_f32_slice()
        .map(|s| s.iter().map(|&a| JsonValue::Float(a as f64)).collect())
        .unwrap_or_default();
    m.insert("advantages".into(), JsonValue::Array(advantages));
    JsonValue::Object(m)
}

#[allow(clippy::too_many_arguments)]
fn exec_training_grpo_stream_response(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    req_tenant: Option<&str>,
    rank: usize,
    world_size: usize,
    batch_size: usize,
    epoch: u64,
    seed: u64,
    min_group_size: usize,
    min_policy_version: u64,
    skip_zero_variance: bool,
    cursor_token: Option<&str>,
    format: &str,
) -> HttpResponse {
    if world_size == 0 || rank >= world_size {
        return HttpResponse::error_json(
            400,
            &format!("invalid GRPO rank {rank} for world_size {world_size}"),
        );
    }
    let eff_tenant = match resolve_v190_tenant_required(db, principal, req_tenant) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let fmt_norm = format.trim().to_ascii_lowercase();
    let is_tdbdl1 = match fmt_norm.as_str() {
        "" | "json" => false,
        "tdbdl1" | "binary" | "dlpack" => true,
        other => {
            return HttpResponse::error_json(
                400,
                &format!("unsupported GRPO stream format '{other}' (expected 'json' or 'tdbdl1')"),
            );
        }
    };

    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };

    let (batches, next_cursor) = match db.stream_grpo_batches(
        &eff_tenant,
        rank,
        world_size,
        batch_size,
        epoch,
        seed,
        min_group_size,
        min_policy_version,
        skip_zero_variance,
        cursor_token,
    ) {
        Ok(res) => res,
        Err(e) => return db_err_to_http_resp(e),
    };

    let mut wire_bytes = Vec::new();
    for (idx, batch) in batches.iter().enumerate() {
        let is_final = idx + 1 == batches.len();
        let frame = match batch.to_dlpack_stream_frame(is_final) {
            Ok(f) => f,
            Err(e) => return db_err_to_http_resp(e),
        };
        if wire_bytes.len().saturating_add(frame.len()) > MAX_HTTP_GRPO_STREAM_BYTES {
            return HttpResponse::error_json(
                413,
                "GRPO TDBDL1 binary stream exceeds 64 MiB safety limit",
            );
        }
        wire_bytes.extend_from_slice(&frame);
    }

    if is_tdbdl1 {
        let mut resp = HttpResponse::bytes(200, "application/octet-stream", wire_bytes)
            .with_header("X-TrajectDB-Batch-Count", batches.len().to_string());
        if let Some(cur) = next_cursor {
            resp = resp.with_header("X-TrajectDB-Cursor", cur);
        }
        return resp;
    }

    let mut out = BTreeMap::new();
    out.insert("tenant_id".into(), JsonValue::String(eff_tenant));
    out.insert("rank".into(), JsonValue::Int(rank as i64));
    out.insert("world_size".into(), JsonValue::Int(world_size as i64));
    out.insert("epoch".into(), JsonValue::Int(epoch as i64));
    out.insert("batch_count".into(), JsonValue::Int(batches.len() as i64));
    out.insert(
        "cursor_token".into(),
        next_cursor
            .as_ref()
            .map(|c| JsonValue::String(c.clone()))
            .unwrap_or(JsonValue::Null),
    );
    out.insert(
        "batches".into(),
        JsonValue::Array(batches.iter().map(grpo_micro_batch_to_json).collect()),
    );
    out.insert(
        "tdbdl1_b64".into(),
        JsonValue::String(base64::base64_encode(&wire_bytes)),
    );
    let mut resp = HttpResponse::json(200, JsonValue::Object(out).to_canonical_string());
    if let Some(cur) = next_cursor {
        resp = resp.with_header("X-TrajectDB-Cursor", cur);
    }
    resp
}

fn handle_training_grpo_stream_post(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
        return HttpResponse::error_json(413, "GRPO stream request body exceeds 1 MiB safety limit");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let req_tenant = match json_opt_tenant(&val) {
        Ok(t) => t.or_else(|| {
            req.headers
                .get("x-trajectdb-tenant")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        }),
        Err(e) => return db_err_to_http_resp(e),
    };
    let rank = match json_opt_bounded_usize(&val, &["rank"], 0, 0, 65_535) {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let world_size = match json_opt_bounded_usize(&val, &["world_size"], 1, 1, 65_536) {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let batch_size = match json_opt_bounded_usize(&val, &["batch_size"], 4, 1, 65_536) {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let epoch = match json_opt_u64(&val, &["epoch"], 0, "epoch") {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let seed = match json_opt_u64(&val, &["seed"], 42, "seed") {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let min_group_size = match json_opt_bounded_usize(&val, &["min_group_size"], 2, 1, 10_000) {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let min_policy_version =
        match json_opt_u64(&val, &["min_policy_version"], 0, "min_policy_version") {
            Ok(v) => v,
            Err(e) => return db_err_to_http_resp(e),
        };
    let skip_zero_variance = match json_opt_bool(&val, "skip_zero_variance", true) {
        Ok(v) => v,
        Err(e) => return db_err_to_http_resp(e),
    };
    let cursor_token = match val.get("cursor_token").or_else(|| val.get("cursor")) {
        None | Some(JsonValue::Null) => req
            .headers
            .get("x-trajectdb-cursor")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(JsonValue::String(_)) => None,
        Some(_) => return HttpResponse::error_json(400, "'cursor_token' must be a string"),
    };
    let format = match val.get("format") {
        None | Some(JsonValue::Null) => parse_query_param(&req.query, "format")
            .unwrap_or_else(|| "json".to_string()),
        Some(JsonValue::String(s)) => s.clone(),
        Some(_) => return HttpResponse::error_json(400, "'format' must be 'json' or 'tdbdl1'"),
    };
    exec_training_grpo_stream_response(
        db,
        principal,
        req_tenant.as_deref(),
        rank,
        world_size,
        batch_size,
        epoch,
        seed,
        min_group_size,
        min_policy_version,
        skip_zero_variance,
        cursor_token.as_deref(),
        &format,
    )
}

fn handle_training_grpo_stream_get(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let req_tenant = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"))
        .or_else(|| {
            req.headers
                .get("x-trajectdb-tenant")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let parse_q_usize = |key: &str, default: usize, min: usize, max: usize| -> std::result::Result<usize, HttpResponse> {
        match parse_query_param(&req.query, key) {
            None => Ok(default),
            Some(s) => match s.parse::<usize>() {
                Ok(v) if v >= min && v <= max => Ok(v),
                _ => Err(HttpResponse::error_json(
                    400,
                    &format!("query parameter '{key}' must be an integer in {min}..={max}"),
                )),
            },
        }
    };
    let parse_q_u64 = |key: &str, default: u64| -> std::result::Result<u64, HttpResponse> {
        match parse_query_param(&req.query, key) {
            None => Ok(default),
            Some(s) => s.parse::<u64>().map_err(|_| {
                HttpResponse::error_json(
                    400,
                    &format!("query parameter '{key}' must be a non-negative integer"),
                )
            }),
        }
    };
    let rank = match parse_q_usize("rank", 0, 0, 65_535) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let world_size = match parse_q_usize("world_size", 1, 1, 65_536) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let batch_size = match parse_q_usize("batch_size", 4, 1, 65_536) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let epoch = match parse_q_u64("epoch", 0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let seed = match parse_q_u64("seed", 42) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let min_group_size = match parse_q_usize("min_group_size", 2, 1, 10_000) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let min_policy_version = match parse_q_u64("min_policy_version", 0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let skip_zero_variance = match parse_query_param(&req.query, "skip_zero_variance") {
        None => true,
        Some(s) => match s.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => true,
            "0" | "false" | "no" => false,
            _ => {
                return HttpResponse::error_json(
                    400,
                    "query parameter 'skip_zero_variance' must be boolean",
                );
            }
        },
    };
    let cursor_token = parse_query_param(&req.query, "cursor_token")
        .or_else(|| parse_query_param(&req.query, "cursor"))
        .or_else(|| {
            req.headers
                .get("x-trajectdb-cursor")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let format = parse_query_param(&req.query, "format").unwrap_or_else(|| {
        let accept = req
            .headers
            .get("accept")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if accept.contains("application/octet-stream") {
            "tdbdl1".to_string()
        } else {
            "json".to_string()
        }
    });
    exec_training_grpo_stream_response(
        db,
        principal,
        req_tenant.as_deref(),
        rank,
        world_size,
        batch_size,
        epoch,
        seed,
        min_group_size,
        min_policy_version,
        skip_zero_variance,
        cursor_token.as_deref(),
        &format,
    )
}

fn exec_training_stream_stats_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
    db.training_stream_stats(&eff_tenant)
}

fn handle_training_stream_stats(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let req_tenant = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"));
    let eff_tenant = match resolve_v190_tenant_required(db, principal, req_tenant.as_deref()) {
        Ok(t) => t,
        Err(e) => return db_err_to_http_resp(e),
    };
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.training_stream_stats(&eff_tenant) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_iceberg_v2_refs_route(
    db: &TrajectDb,
    req: &HttpRequest,
    segs: &[&str],
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal_can_write_globally(db, principal) {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    let ns = url_decode_path_segment(segs[5]);
    let tbl = url_decode_path_segment(segs[7]);
    if !crate::storage::iceberg_catalog::IcebergRestCatalog::namespace_allowed(
        &ns,
        principal.is_admin,
        &principal.tenant_scopes,
    ) {
        return HttpResponse::error_json(
            403,
            &format!("forbidden: namespace '{ns}' outside tenant scope"),
        );
    }

    match req.method.as_str() {
        "POST" if segs.len() == 9 => {
            if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
                return HttpResponse::error_json(
                    413,
                    "Iceberg ref request body exceeds 1 MiB safety limit",
                );
            }
            let val = match parse_http_json_object_or_empty(req) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let ref_name = match json_req_str(&val, &["ref_name", "name", "ref"], "ref_name") {
                Ok(s) => s,
                Err(e) => return db_err_to_http_resp(e),
            };
            let ref_type = match val.get("ref_type").or_else(|| val.get("type")) {
                None | Some(JsonValue::Null) => "branch",
                Some(JsonValue::String(s)) if !s.trim().is_empty() => s.trim(),
                Some(_) => {
                    return HttpResponse::error_json(
                        400,
                        "'ref_type' must be 'branch' or 'tag'",
                    );
                }
            };
            let snapshot_id = match val
                .get("snapshot_id")
                .or_else(|| val.get("snapshot-id"))
                .filter(|v| !matches!(v, JsonValue::Null))
            {
                Some(v) => match json_parse_i64_strict(v, "snapshot_id") {
                    Ok(id) => id,
                    Err(e) => return db_err_to_http_resp(e),
                },
                None => {
                    return HttpResponse::error_json(
                        400,
                        "missing required integer field 'snapshot_id'",
                    );
                }
            };
            let min_snapshots_to_keep = match val
                .get("min_snapshots_to_keep")
                .or_else(|| val.get("min-snapshots-to-keep"))
            {
                None | Some(JsonValue::Null) => None,
                Some(v) => match json_parse_i64_strict(v, "min_snapshots_to_keep") {
                    Ok(n) if n >= i32::MIN as i64 && n <= i32::MAX as i64 => Some(n as i32),
                    Ok(_) => {
                        return HttpResponse::error_json(
                            400,
                            "'min_snapshots_to_keep' out of 32-bit integer range",
                        );
                    }
                    Err(e) => return db_err_to_http_resp(e),
                },
            };
            let max_ref_age_ms = match val
                .get("max_ref_age_ms")
                .or_else(|| val.get("max-ref-age-ms"))
            {
                None | Some(JsonValue::Null) => None,
                Some(v) => match json_parse_i64_strict(v, "max_ref_age_ms") {
                    Ok(n) => Some(n),
                    Err(e) => return db_err_to_http_resp(e),
                },
            };
            match db.iceberg_set_snapshot_ref(
                &ns,
                &tbl,
                ref_name,
                ref_type,
                snapshot_id,
                min_snapshots_to_keep,
                max_ref_age_ms,
            ) {
                Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
                Err(e) => db_err_to_http_resp(e),
            }
        }
        "DELETE" => {
            let ref_from_path = if segs.len() >= 10 {
                let raw_tail = segs[9..].join("/");
                let decoded = url_decode_path_segment(&raw_tail);
                if decoded.trim().is_empty() {
                    None
                } else {
                    Some(decoded)
                }
            } else {
                None
            };
            let ref_from_query = parse_query_param(&req.query, "ref")
                .or_else(|| parse_query_param(&req.query, "ref_name"))
                .filter(|s| !s.trim().is_empty());
            let ref_from_body = if ref_from_path.is_none()
                && ref_from_query.is_none()
                && !req.body.is_empty()
            {
                if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
                    return HttpResponse::error_json(
                        413,
                        "Iceberg ref delete request body exceeds 1 MiB safety limit",
                    );
                }
                let val = match parse_http_json_object_or_empty(req) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                match json_req_str(&val, &["ref_name", "ref", "name"], "ref_name") {
                    Ok(s) => Some(s.to_string()),
                    Err(e) => return db_err_to_http_resp(e),
                }
            } else {
                None
            };
            let Some(ref_name) = ref_from_path.or(ref_from_query).or(ref_from_body) else {
                return HttpResponse::error_json(
                    400,
                    "missing required Iceberg ref name (provide in path /refs/{ref}, query ?ref=..., or JSON body 'ref_name')",
                );
            };
            match db.iceberg_remove_snapshot_ref(&ns, &tbl, &ref_name) {
                Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
                Err(e) => db_err_to_http_resp(e),
            }
        }
        _ => HttpResponse::error_json(405, "method not allowed for Iceberg snapshot refs endpoint"),
    }
}

// ── v1.11.0 HTTP REST & MCP Handlers (Compliance POST, O(1) Rollup MVs, Streaming Sources & CDC Sinks, Geo-Residency, External Lakehouse) ──

fn parse_query_bool_flag(query: &str, key: &str, default: bool) -> bool {
    match parse_query_param(query, key) {
        None => default,
        Some(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
    }
}

fn parse_string_array_opt(
    val: &JsonValue,
    keys: &[&str],
    max_len: usize,
    label: &str,
) -> crate::error::Result<Option<Vec<String>>> {
    for &k in keys {
        if let Some(v) = val.get(k) {
            if matches!(v, JsonValue::Null) {
                return Ok(None);
            }
            let Some(arr) = v.as_array() else {
                return Err(crate::error::DbError::InvalidArgument(format!(
                    "'{label}' must be an array of strings"
                )));
            };
            if arr.len() > max_len {
                return Err(crate::error::DbError::PayloadTooLarge(format!(
                    "'{label}' array length {} exceeds limit {max_len}",
                    arr.len()
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(crate::error::DbError::InvalidArgument(format!(
                        "all elements of '{label}' must be strings"
                    )));
                };
                let trimmed = s.trim();
                if trimmed.is_empty() || trimmed.len() > 256 {
                    return Err(crate::error::DbError::InvalidArgument(format!(
                        "each element of '{label}' must be 1..=256 characters"
                    )));
                }
                out.push(trimmed.to_string());
            }
            return Ok(Some(out));
        }
    }
    Ok(None)
}

// ── 1. Compliance & Crypto POST ──────────────────────────────────────────────────────────────────

fn exec_verify_compliance_json(db: &TrajectDb) -> crate::error::Result<JsonValue> {
    let bundle = db.verify_compliance()?;
    let mut m = BTreeMap::new();
    m.insert(
        "all_passed".into(),
        JsonValue::Bool(bundle.crypto_self_test.all_passed),
    );
    m.insert(
        "primitives_tested".into(),
        JsonValue::Int(bundle.crypto_self_test.total_count as i64),
    );
    m.insert(
        "passed_count".into(),
        JsonValue::Int(bundle.crypto_self_test.passed_count as i64),
    );
    m.insert(
        "elapsed_us".into(),
        JsonValue::Int(bundle.crypto_self_test.total_elapsed_us as i64),
    );
    m.insert(
        "report_digest".into(),
        JsonValue::String(bundle.crypto_self_test.report_digest.clone()),
    );
    m.insert("bundle_id".into(), JsonValue::String(bundle.bundle_id.clone()));
    m.insert(
        "bundle_digest".into(),
        JsonValue::String(bundle.bundle_digest.clone()),
    );
    m.insert(
        "signer_key_id".into(),
        JsonValue::String(bundle.signer_key_id.clone()),
    );
    m.insert(
        "signature_scheme".into(),
        JsonValue::String("ML-DSA-65+Ed25519".into()),
    );
    m.insert(
        "controls_count".into(),
        JsonValue::Int(bundle.controls.len() as i64),
    );
    m.insert("bundle".into(), bundle.to_json_value());
    Ok(JsonValue::Object(m))
}

fn handle_security_compliance_report(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "security.compliance_report.denied",
            "GET /api/v1/security/compliance-report",
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_verify_compliance_json(db) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

// ── 2. Incremental O(1) Rollup Materialized Views ────────────────────────────────────────────────

fn parse_rollup_metric_json(
    v: &JsonValue,
) -> crate::error::Result<crate::streaming::incremental_mv::RollupMetricSpec> {
    use crate::streaming::incremental_mv::RollupMetricSpec;
    if let Some(raw_s) = v.as_str() {
        let trimmed = raw_s.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper == "COUNT" || upper == "COUNT(*)" {
            return Ok(RollupMetricSpec::count());
        }
        let Some((func_raw, rest)) = trimmed.split_once('(') else {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "invalid rollup metric expression '{trimmed}' (expected COUNT, SUM(field), MIN(field), MAX(field), AVG(field), DDSKETCH(field), or HLL(field))"
            )));
        };
        let Some(inner) = rest.strip_suffix(')') else {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "unterminated rollup metric expression '{trimmed}'"
            )));
        };
        let func = func_raw.trim().to_ascii_uppercase();
        let field = inner.trim();
        if func == "COUNT" && (field.is_empty() || field == "*") {
            return Ok(RollupMetricSpec::count());
        }
        if field.is_empty() || field.len() > 128 {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "rollup metric '{func}' requires a valid field name"
            )));
        }
        return match func.as_str() {
            "SUM" => Ok(RollupMetricSpec::sum(field)),
            "MIN" => Ok(RollupMetricSpec::min(field)),
            "MAX" => Ok(RollupMetricSpec::max(field)),
            "AVG" => Ok(RollupMetricSpec::avg(field)),
            "DDSKETCH" | "QUANTILE" | "QUANTILES" | "QUANTILE_DDSKETCH" => {
                Ok(RollupMetricSpec::quantile_ddsketch(field))
            }
            "HLL" | "UNIQ" | "UNIQ_HLL" | "COUNT_DISTINCT" => Ok(RollupMetricSpec::uniq_hll(field)),
            other => Err(crate::error::DbError::InvalidArgument(format!(
                "unsupported rollup metric function '{other}'"
            ))),
        };
    }
    let Some(obj) = v.as_object() else {
        return Err(crate::error::DbError::InvalidArgument(
            "each rollup metric must be a JSON object or metric string (e.g. 'COUNT', 'SUM(cost_usd)')".into(),
        ));
    };
    let kind_raw = obj
        .get("kind")
        .or_else(|| obj.get("type"))
        .or_else(|| obj.get("op"))
        .and_then(|x| x.as_str())
        .ok_or_else(|| {
            crate::error::DbError::InvalidArgument("rollup metric object missing 'kind'".into())
        })?;
    let kind = kind_raw.trim().to_ascii_lowercase();
    let opt_alias = obj
        .get("alias")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let req_field = || -> crate::error::Result<String> {
        let f = obj
            .get("field")
            .or_else(|| obj.get("column"))
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .ok_or_else(|| {
                crate::error::DbError::InvalidArgument(format!(
                    "rollup metric '{kind}' requires non-empty string 'field'"
                ))
            })?;
        Ok(f.to_string())
    };
    match kind.as_str() {
        "count" => Ok(RollupMetricSpec::Count {
            alias: opt_alias.unwrap_or_else(|| "count".into()),
        }),
        "sum" => {
            let field = req_field()?;
            let alias = opt_alias.unwrap_or_else(|| format!("sum_{field}"));
            Ok(RollupMetricSpec::Sum { field, alias })
        }
        "min" => {
            let field = req_field()?;
            let alias = opt_alias.unwrap_or_else(|| format!("min_{field}"));
            Ok(RollupMetricSpec::Min { field, alias })
        }
        "max" => {
            let field = req_field()?;
            let alias = opt_alias.unwrap_or_else(|| format!("max_{field}"));
            Ok(RollupMetricSpec::Max { field, alias })
        }
        "avg" => {
            let field = req_field()?;
            let alias = opt_alias.unwrap_or_else(|| format!("avg_{field}"));
            Ok(RollupMetricSpec::Avg { field, alias })
        }
        "ddsketch" | "quantile" | "quantiles" | "quantile_ddsketch" => {
            let field = req_field()?;
            let alias = opt_alias.unwrap_or_else(|| format!("quantiles_{field}"));
            let alpha = match obj.get("alpha").filter(|x| !matches!(x, JsonValue::Null)) {
                Some(av) => {
                    let a = strict_json_finite_f64(av, "alpha")?;
                    if !(0.0001..=0.5).contains(&a) {
                        return Err(crate::error::DbError::InvalidArgument(
                            "DDSketch 'alpha' must be in 0.0001..=0.5".into(),
                        ));
                    }
                    a
                }
                None => 0.005,
            };
            Ok(RollupMetricSpec::QuantileDDSketch {
                field,
                alias,
                alpha,
            })
        }
        "hll" | "uniq" | "uniq_hll" | "count_distinct" => {
            let field = req_field()?;
            let alias = opt_alias.unwrap_or_else(|| format!("uniq_{field}"));
            Ok(RollupMetricSpec::UniqHll { field, alias })
        }
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported rollup metric kind '{other}'"
        ))),
    }
}

fn exec_list_rollup_views_json(
    db: &TrajectDb,
    req_tenant: Option<&str>,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let eff_tenant = resolve_v190_tenant_filter(db, principal, req_tenant)?;
    let views = db.list_rollup_views(eff_tenant.as_deref())?;
    let mut m = BTreeMap::new();
    m.insert("count".into(), JsonValue::Int(views.len() as i64));
    m.insert("views".into(), JsonValue::Array(views));
    Ok(JsonValue::Object(m))
}

fn exec_create_rollup_view_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    use crate::streaming::incremental_mv::{
        RollupFilter, RollupViewDef, DEFAULT_MAX_GROUPS_PER_VIEW,
    };
    if !principal_can_write_globally(db, principal) {
        return Err(crate::error::DbError::PermissionDenied(
            "forbidden: role lacks write privileges to create rollup views".into(),
        ));
    }
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_filter(db, principal, req_tenant.as_deref())?
        .unwrap_or_default();
    let name = json_req_str(val, &["name", "view_name"], "name")?.trim().to_string();
    let if_not_exists = json_opt_bool(val, "if_not_exists", false)?;

    let time_bucket_ns = if let Some(v) = val
        .get("time_bucket_ns")
        .filter(|x| !matches!(x, JsonValue::Null))
    {
        json_parse_u64_strict(v, "time_bucket_ns")?
    } else if let Some(v) = val
        .get("bucket_secs")
        .filter(|x| !matches!(x, JsonValue::Null))
    {
        let secs = json_parse_u64_strict(v, "bucket_secs")?;
        secs.checked_mul(1_000_000_000).ok_or_else(|| {
            crate::error::DbError::InvalidArgument("bucket_secs overflows u64 nanoseconds".into())
        })?
    } else {
        return Err(crate::error::DbError::InvalidArgument(
            "missing required 'bucket_secs' or 'time_bucket_ns' field".into(),
        ));
    };
    if time_bucket_ns == 0 {
        return Err(crate::error::DbError::InvalidArgument(
            "rollup bucket width must be > 0".into(),
        ));
    }

    let group_by_fields =
        parse_string_array_opt(val, &["group_by", "group_by_fields"], 64, "group_by")?
            .unwrap_or_default();

    let metrics_arr = val
        .get("metrics")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            crate::error::DbError::InvalidArgument(
                "missing required non-empty 'metrics' array".into(),
            )
        })?;
    if metrics_arr.is_empty() || metrics_arr.len() > 128 {
        return Err(crate::error::DbError::InvalidArgument(
            "rollup view 'metrics' must contain 1..=128 entries".into(),
        ));
    }
    let mut metrics = Vec::with_capacity(metrics_arr.len());
    for mv in metrics_arr {
        metrics.push(parse_rollup_metric_json(mv)?);
    }

    let mut where_filters = Vec::new();
    if let Some(wf) = val
        .get("where_filters")
        .or_else(|| val.get("filters"))
        .filter(|v| !matches!(v, JsonValue::Null))
    {
        let Some(arr) = wf.as_array() else {
            return Err(crate::error::DbError::InvalidArgument(
                "'where_filters' must be a JSON array".into(),
            ));
        };
        if arr.len() > 128 {
            return Err(crate::error::DbError::PayloadTooLarge(
                "'where_filters' exceeds 128 filter safety limit".into(),
            ));
        }
        for fv in arr {
            where_filters.push(RollupFilter::from_json(fv).map_err(|e| {
                crate::error::DbError::InvalidArgument(format!("invalid where_filters entry: {e}"))
            })?);
        }
    }

    let max_groups_per_view = json_opt_bounded_usize(
        val,
        &["max_groups", "max_groups_per_view"],
        DEFAULT_MAX_GROUPS_PER_VIEW,
        1,
        1_000_000,
    )?;

    if if_not_exists {
        let existing = db.list_rollup_views(Some(&eff_tenant))?;
        if let Some(found) = existing
            .into_iter()
            .find(|v| v.get("name").and_then(|n| n.as_str()) == Some(name.as_str()))
        {
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("exists".into()));
            m.insert("name".into(), JsonValue::String(name));
            m.insert("tenant_id".into(), JsonValue::String(eff_tenant));
            m.insert("view".into(), found);
            return Ok(JsonValue::Object(m));
        }
    }

    let def = RollupViewDef {
        name: name.clone(),
        tenant_id: eff_tenant.clone(),
        time_bucket_ns,
        group_by_fields,
        where_filters,
        metrics,
        max_groups_per_view,
        created_ns: crate::model::ids::now_unix_nanos(),
    };
    let view_json = def.to_json();
    let metrics_count = def.metrics.len();
    db.create_rollup_view(def)?;

    let mut m = BTreeMap::new();
    m.insert("status".into(), JsonValue::String("created".into()));
    m.insert("name".into(), JsonValue::String(name));
    m.insert("tenant_id".into(), JsonValue::String(eff_tenant));
    m.insert(
        "time_bucket_ns".into(),
        JsonValue::Int(time_bucket_ns as i64),
    );
    m.insert("metrics_count".into(), JsonValue::Int(metrics_count as i64));
    m.insert("view".into(), view_json);
    Ok(JsonValue::Object(m))
}

fn exec_query_rollup_view_json(
    db: &TrajectDb,
    name: &str,
    req_tenant: Option<&str>,
    start_ns: Option<u64>,
    end_ns: Option<u64>,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(crate::error::DbError::InvalidArgument(
            "rollup view name cannot be empty".into(),
        ));
    }
    let tenant_scope = resolve_v190_tenant_filter(db, principal, req_tenant)?;
    let eff_tenant = match tenant_scope {
        Some(tid) => tid,
        None => db.resolve_rollup_tenant_for_admin(clean_name)?,
    };
    let qr = db.query_rollup_view(clean_name, &eff_tenant, start_ns, end_ns)?;
    Ok(qr.to_json())
}

fn exec_drop_rollup_view_json(
    db: &TrajectDb,
    name: &str,
    req_tenant: Option<&str>,
    if_exists: bool,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    if !principal_can_write_globally(db, principal) {
        return Err(crate::error::DbError::PermissionDenied(
            "forbidden: role lacks write privileges to drop rollup views".into(),
        ));
    }
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(crate::error::DbError::InvalidArgument(
            "rollup view name cannot be empty".into(),
        ));
    }
    let tenant_scope = resolve_v190_tenant_filter(db, principal, req_tenant)?;
    let dropped = if let Some(tid) = tenant_scope {
        let removed = db.drop_rollup_view(clean_name, &tid)?;
        if !removed && !principal.is_admin {
            // Fail closed with 403 if a non-admin tries to drop a rollup view owned by another tenant!
            match db.resolve_rollup_tenant_for_admin(clean_name) {
                Ok(owner) if owner != tid => {
                    return Err(crate::error::DbError::PermissionDenied(format!(
                        "cross-tenant access denied: cannot drop rollup view '{clean_name}'"
                    )));
                }
                Err(crate::error::DbError::InvalidArgument(_)) => {
                    return Err(crate::error::DbError::PermissionDenied(format!(
                        "cross-tenant access denied: cannot drop rollup view '{clean_name}'"
                    )));
                }
                _ => {}
            }
        }
        removed
    } else if db.drop_rollup_view(clean_name, "")? {
        true
    } else {
        match db.resolve_rollup_tenant_for_admin(clean_name) {
            Ok(owner_tid) => db.drop_rollup_view(clean_name, &owner_tid)?,
            Err(crate::error::DbError::NotFound(_)) => false,
            Err(e) => return Err(e),
        }
    };
    if !dropped && !if_exists {
        return Err(crate::error::DbError::NotFound(format!(
            "rollup view '{clean_name}' not found"
        )));
    }
    let mut m = BTreeMap::new();
    m.insert("status".into(), JsonValue::String("ok".into()));
    m.insert("name".into(), JsonValue::String(clean_name.to_string()));
    m.insert("dropped".into(), JsonValue::Bool(dropped));
    Ok(JsonValue::Object(m))
}

fn handle_list_rollup_views(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let req_tenant = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"));
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_list_rollup_views_json(db, req_tenant.as_deref(), principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_create_rollup_view(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal_can_write_globally(db, principal) {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
        return HttpResponse::error_json(413, "rollup view request body exceeds 1 MiB safety limit");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_create_rollup_view_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(201, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_query_rollup_view(
    db: &TrajectDb,
    req: &HttpRequest,
    name: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let req_tenant = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"));
    let start_ns = match parse_query_param(&req.query, "start_ns") {
        None => None,
        Some(s) => match s.trim().parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                return HttpResponse::error_json(
                    400,
                    "query parameter 'start_ns' must be a non-negative integer",
                );
            }
        },
    };
    let end_ns = match parse_query_param(&req.query, "end_ns") {
        None => None,
        Some(s) => match s.trim().parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                return HttpResponse::error_json(
                    400,
                    "query parameter 'end_ns' must be a non-negative integer",
                );
            }
        },
    };
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_query_rollup_view_json(db, name, req_tenant.as_deref(), start_ns, end_ns, principal)
    {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_drop_rollup_view(
    db: &TrajectDb,
    req: &HttpRequest,
    name: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal_can_write_globally(db, principal) {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    let req_tenant = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"));
    let if_exists = parse_query_bool_flag(&req.query, "if_exists", false);
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_drop_rollup_view_json(db, name, req_tenant.as_deref(), if_exists, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn exec_manage_rollup_view_json(
    db: &TrajectDb,
    args: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let action = json_req_str(args, &["action"], "action")?
        .trim()
        .to_ascii_lowercase();
    let req_tenant = json_opt_tenant(args)?;
    match action.as_str() {
        "list" => exec_list_rollup_views_json(db, req_tenant.as_deref(), principal),
        "create" => exec_create_rollup_view_json(db, args, principal),
        "query" => {
            let name = json_req_str(args, &["name", "view_name"], "name")?;
            let start_ns = match args.get("start_ns").filter(|v| !matches!(v, JsonValue::Null)) {
                Some(v) => Some(json_parse_u64_strict(v, "start_ns")?),
                None => None,
            };
            let end_ns = match args.get("end_ns").filter(|v| !matches!(v, JsonValue::Null)) {
                Some(v) => Some(json_parse_u64_strict(v, "end_ns")?),
                None => None,
            };
            exec_query_rollup_view_json(
                db,
                name,
                req_tenant.as_deref(),
                start_ns,
                end_ns,
                principal,
            )
        }
        "drop" | "delete" => {
            let name = json_req_str(args, &["name", "view_name"], "name")?;
            let if_exists = json_opt_bool(args, "if_exists", false)?;
            exec_drop_rollup_view_json(db, name, req_tenant.as_deref(), if_exists, principal)
        }
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported manage_rollup_view action '{other}' (expected list, create, query, or drop)"
        ))),
    }
}

// ── 3. Stream Sources & Outbound CDC Sinks (Admin-Only, Strictly Secret-Redacted) ────────────────

fn parse_stream_source_def_json(
    val: &JsonValue,
) -> crate::error::Result<crate::streaming::kafka_nats::StreamSourceDef> {
    use crate::streaming::kafka_nats::{
        KafkaSaslPlain, PayloadFormat, StreamSourceDef, StreamSourceKind,
    };
    use crate::streaming::SecretString;

    let source_id = json_req_str(val, &["source_id", "id"], "source_id")?
        .trim()
        .to_string();
    let tenant_id = json_opt_tenant(val)?.unwrap_or_default();
    let org_id = match val.get("org_id") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(JsonValue::String(_)) => None,
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'org_id' must be a string".into(),
            ));
        }
    };
    let payload_format_str = match val.get("payload_format") {
        None | Some(JsonValue::Null) => "auto",
        Some(JsonValue::String(s)) => s.as_str(),
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'payload_format' must be a string".into(),
            ));
        }
    };
    let payload_format = PayloadFormat::parse(payload_format_str)?;
    let enabled = json_opt_bool(val, "enabled", true)?;

    let kind_obj = match val.get("kind") {
        Some(k @ JsonValue::Object(_)) => k,
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'kind' must be a JSON object".into(),
            ));
        }
        None => val,
    };
    let kind_type = json_req_str(kind_obj, &["type", "kind"], "kind.type")?
        .trim()
        .to_ascii_lowercase();
    let use_tls = json_opt_bool(kind_obj, "use_tls", false)?;
    let tls_server_name = match kind_obj.get("tls_server_name") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(JsonValue::String(_)) => None,
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'tls_server_name' must be a string".into(),
            ));
        }
    };
    let timeout_ms = json_opt_u64(kind_obj, &["timeout_ms"], 10_000, "timeout_ms")?.clamp(100, 300_000);

    let kind = match kind_type.as_str() {
        "kafka" | "redpanda" => {
            let brokers = parse_string_array_opt(kind_obj, &["brokers"], 64, "brokers")?
                .ok_or_else(|| {
                    crate::error::DbError::InvalidArgument(
                        "Kafka stream source requires non-empty 'brokers' array".into(),
                    )
                })?;
            let topic = json_req_str(kind_obj, &["topic"], "topic")?.trim().to_string();
            let partitions = match kind_obj.get("partitions") {
                None | Some(JsonValue::Null) => vec![0i32],
                Some(JsonValue::Array(arr)) => {
                    if arr.len() > 1024 {
                        return Err(crate::error::DbError::PayloadTooLarge(
                            "Kafka 'partitions' exceeds 1024 element limit".into(),
                        ));
                    }
                    let mut ps = Vec::with_capacity(arr.len());
                    for item in arr {
                        let p = json_parse_i64_strict(item, "partitions")?;
                        let pi = i32::try_from(p).map_err(|_| {
                            crate::error::DbError::InvalidArgument(
                                "Kafka partition out of i32 range".into(),
                            )
                        })?;
                        if pi < 0 {
                            return Err(crate::error::DbError::InvalidArgument(
                                "Kafka partition must be >= 0".into(),
                            ));
                        }
                        ps.push(pi);
                    }
                    ps
                }
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'partitions' must be an array of non-negative integers".into(),
                    ));
                }
            };
            let consumer_group = match kind_obj.get("consumer_group") {
                None | Some(JsonValue::Null) => "trajectdb-consumer".to_string(),
                Some(JsonValue::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'consumer_group' must be a non-empty string".into(),
                    ));
                }
            };
            let sasl_plain = match kind_obj.get("sasl_plain") {
                None | Some(JsonValue::Null) => None,
                Some(so @ JsonValue::Object(_)) => {
                    let username = json_req_str(so, &["username"], "sasl_plain.username")?.to_string();
                    let password = json_req_str(so, &["password"], "sasl_plain.password")?;
                    Some(KafkaSaslPlain {
                        username,
                        password: SecretString::new(password),
                    })
                }
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'sasl_plain' must be a JSON object {username, password}".into(),
                    ));
                }
            };
            StreamSourceKind::Kafka {
                brokers,
                topic,
                partitions,
                consumer_group,
                sasl_plain,
                use_tls,
                tls_server_name,
                timeout_ms,
                // Always enforce SSRF protection on network-facing APIs!
                allow_private_endpoints_for_test: false,
            }
        }
        "nats_jetstream" | "nats" => {
            let addr = json_req_str(kind_obj, &["addr", "url"], "addr")?.trim().to_string();
            let stream = json_req_str(kind_obj, &["stream"], "stream")?.trim().to_string();
            let consumer = json_req_str(kind_obj, &["consumer"], "consumer")?.trim().to_string();
            let subject_filter = match kind_obj.get("subject_filter") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Some(JsonValue::String(_)) => None,
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'subject_filter' must be a string".into(),
                    ));
                }
            };
            let auth_token = match kind_obj.get("auth_token") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.is_empty() => Some(SecretString::new(s)),
                Some(JsonValue::String(_)) => None,
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'auth_token' must be a string".into(),
                    ));
                }
            };
            let username = match kind_obj.get("username") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Some(JsonValue::String(_)) => None,
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'username' must be a string".into(),
                    ));
                }
            };
            let password = match kind_obj.get("password") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.is_empty() => Some(SecretString::new(s)),
                Some(JsonValue::String(_)) => None,
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'password' must be a string".into(),
                    ));
                }
            };
            StreamSourceKind::NatsJetStream {
                addr,
                stream,
                consumer,
                subject_filter,
                auth_token,
                username,
                password,
                use_tls,
                tls_server_name,
                timeout_ms,
                // Always enforce SSRF protection on network-facing APIs!
                allow_private_endpoints_for_test: false,
            }
        }
        other => {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "unsupported stream source type '{other}' (expected 'kafka' or 'nats_jetstream')"
            )));
        }
    };

    Ok(StreamSourceDef {
        source_id,
        tenant_id,
        org_id,
        payload_format,
        kind,
        enabled,
        created_ns: crate::model::ids::now_unix_nanos(),
    })
}

fn parse_cdc_sink_def_json(
    val: &JsonValue,
) -> crate::error::Result<crate::streaming::cdc_sink::CdcSinkDef> {
    use crate::streaming::cdc_sink::{CdcSinkDef, CdcSinkTarget};
    use crate::streaming::kafka_nats::KafkaSaslPlain;
    use crate::streaming::SecretString;

    let sink_id = json_req_str(val, &["sink_id", "id"], "sink_id")?
        .trim()
        .to_string();
    let tenant_id = json_opt_tenant(val)?.unwrap_or_default();
    let batch_size = json_opt_bounded_usize(val, &["batch_size"], 100, 1, 10_000)?;
    let enabled = json_opt_bool(val, "enabled", true)?;

    let target_obj = match val.get("target") {
        Some(t @ JsonValue::Object(_)) => t,
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'target' must be a JSON object".into(),
            ));
        }
        None => val,
    };
    let target_type = json_req_str(target_obj, &["type", "target_type"], "target.type")?
        .trim()
        .to_ascii_lowercase();
    let timeout_ms = json_opt_u64(target_obj, &["timeout_ms"], 5_000, "timeout_ms")?.clamp(100, 300_000);
    let max_retries = json_opt_u64(target_obj, &["max_retries"], 3, "max_retries")?.min(20) as u32;
    let initial_backoff_ms =
        json_opt_u64(target_obj, &["initial_backoff_ms"], 50, "initial_backoff_ms")?.clamp(1, 5_000);

    let target = match target_type.as_str() {
        "webhook" | "http" | "https" => {
            let url = json_req_str(target_obj, &["url"], "url")?.trim().to_string();
            let hmac_secret = match target_obj.get("hmac_secret") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.is_empty() => Some(SecretString::new(s)),
                Some(JsonValue::String(_)) => None,
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'hmac_secret' must be a string".into(),
                    ));
                }
            };
            let mut headers = BTreeMap::new();
            let mut secret_headers = BTreeMap::new();
            if let Some(hv) = target_obj
                .get("headers")
                .filter(|v| !matches!(v, JsonValue::Null))
            {
                let Some(obj) = hv.as_object() else {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'headers' must be a JSON object of string values".into(),
                    ));
                };
                if obj.len() > 64 {
                    return Err(crate::error::DbError::PayloadTooLarge(
                        "'headers' exceeds 64 entries limit".into(),
                    ));
                }
                for (k, v) in obj {
                    let Some(s) = v.as_str() else {
                        return Err(crate::error::DbError::InvalidArgument(
                            "all 'headers' values must be strings".into(),
                        ));
                    };
                    // Auto-promote sensitive headers to `secret_headers` so credentials passed via
                    // `headers` are ALWAYS redacted and KMS-protected (`[RT5-P1-3]`).
                    if is_sensitive_webhook_header_name(k) {
                        secret_headers.insert(k.clone(), SecretString::new(s));
                    } else {
                        headers.insert(k.clone(), s.to_string());
                    }
                }
            }
            if let Some(shv) = target_obj
                .get("secret_headers")
                .filter(|v| !matches!(v, JsonValue::Null))
            {
                let Some(obj) = shv.as_object() else {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'secret_headers' must be a JSON object of string values".into(),
                    ));
                };
                if obj.len() > 64 {
                    return Err(crate::error::DbError::PayloadTooLarge(
                        "'secret_headers' exceeds 64 entries limit".into(),
                    ));
                }
                for (k, v) in obj {
                    let Some(s) = v.as_str() else {
                        return Err(crate::error::DbError::InvalidArgument(
                            "all 'secret_headers' values must be strings".into(),
                        ));
                    };
                    secret_headers.insert(k.clone(), SecretString::new(s));
                }
                if secret_headers.len() > 64 {
                    return Err(crate::error::DbError::PayloadTooLarge(
                        "'secret_headers' exceeds 64 entries limit".into(),
                    ));
                }
            }
            CdcSinkTarget::Webhook {
                url,
                hmac_secret,
                headers,
                secret_headers,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                // Always enforce SSRF protection on network-facing APIs!
                allow_private_endpoints_for_test: false,
            }
        }
        "kafka_produce" | "kafka" => {
            let broker = json_req_str(target_obj, &["broker"], "broker")?.trim().to_string();
            let topic = json_req_str(target_obj, &["topic"], "topic")?.trim().to_string();
            let partition = match target_obj
                .get("partition")
                .filter(|v| !matches!(v, JsonValue::Null))
            {
                Some(v) => i32::try_from(json_parse_i64_strict(v, "partition")?).map_err(|_| {
                    crate::error::DbError::InvalidArgument("partition out of i32 range".into())
                })?,
                None => 0,
            };
            let acks = match target_obj
                .get("acks")
                .filter(|v| !matches!(v, JsonValue::Null))
            {
                Some(v) => i16::try_from(json_parse_i64_strict(v, "acks")?).map_err(|_| {
                    crate::error::DbError::InvalidArgument("acks out of i16 range".into())
                })?,
                None => 1,
            };
            let sasl_plain = match target_obj.get("sasl_plain") {
                None | Some(JsonValue::Null) => None,
                Some(so @ JsonValue::Object(_)) => {
                    let username =
                        json_req_str(so, &["username"], "sasl_plain.username")?.to_string();
                    let password = json_req_str(so, &["password"], "sasl_plain.password")?;
                    Some(KafkaSaslPlain {
                        username,
                        password: SecretString::new(password),
                    })
                }
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'sasl_plain' must be a JSON object {username, password}".into(),
                    ));
                }
            };
            let use_tls = json_opt_bool(target_obj, "use_tls", false)?;
            let tls_server_name = match target_obj.get("tls_server_name") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Some(JsonValue::String(_)) => None,
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'tls_server_name' must be a string".into(),
                    ));
                }
            };
            CdcSinkTarget::KafkaProduce {
                broker,
                topic,
                partition,
                acks,
                sasl_plain,
                use_tls,
                tls_server_name,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test: false,
            }
        }
        "nats_publish" | "nats" => {
            let addr = json_req_str(target_obj, &["addr"], "addr")?.trim().to_string();
            let subject = json_req_str(target_obj, &["subject"], "subject")?.trim().to_string();
            let jetstream_ack = json_opt_bool(target_obj, "jetstream_ack", true)?;
            let auth_token = match target_obj.get("auth_token") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.is_empty() => Some(SecretString::new(s)),
                Some(JsonValue::String(_)) => None,
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'auth_token' must be a string".into(),
                    ));
                }
            };
            let username = match target_obj.get("username") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Some(JsonValue::String(_)) => None,
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'username' must be a string".into(),
                    ));
                }
            };
            let password = match target_obj.get("password") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.is_empty() => Some(SecretString::new(s)),
                Some(JsonValue::String(_)) => None,
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'password' must be a string".into(),
                    ));
                }
            };
            let use_tls = json_opt_bool(target_obj, "use_tls", false)?;
            let tls_server_name = match target_obj.get("tls_server_name") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Some(JsonValue::String(_)) => None,
                Some(_) => {
                    return Err(crate::error::DbError::InvalidArgument(
                        "'tls_server_name' must be a string".into(),
                    ));
                }
            };
            CdcSinkTarget::NatsPublish {
                addr,
                subject,
                jetstream_ack,
                auth_token,
                username,
                password,
                use_tls,
                tls_server_name,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test: false,
            }
        }
        other => {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "unsupported CDC sink target type '{other}' (expected 'webhook', 'kafka_produce', or 'nats_publish')"
            )));
        }
    };

    Ok(CdcSinkDef {
        sink_id,
        tenant_id,
        target,
        batch_size,
        enabled,
        created_ns: crate::model::ids::now_unix_nanos(),
    })
}

fn is_sensitive_webhook_header_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "authorization" | "proxy-authorization" | "x-api-key" | "cookie" | "set-cookie"
    ) || low.contains("token")
        || low.contains("secret")
        || low.contains("key")
}

fn handle_list_stream_sources(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "streaming.sources.list.denied",
            "GET /api/v1/streaming/sources",
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let tenant_opt = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"))
        .filter(|s| !s.trim().is_empty());
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.list_stream_sources(tenant_opt.as_deref()) {
        Ok(sources) => {
            let mut m = BTreeMap::new();
            m.insert("count".into(), JsonValue::Int(sources.len() as i64));
            m.insert("sources".into(), JsonValue::Array(sources));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_register_stream_source(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "streaming.sources.register.denied",
            "POST /api/v1/streaming/sources",
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
        return HttpResponse::error_json(413, "stream source request body exceeds 1 MiB safety limit");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let def = match parse_stream_source_def_json(&val) {
        Ok(d) => d,
        Err(e) => return db_err_to_http_resp(e),
    };
    // Fail closed at registration time if broker endpoints violate SSRF policy.
    // Note: do NOT persist `allow_private_endpoints_for_test = true` onto the stored source
    // definition; the runtime `--allow-private-stream-brokers` flag is checked dynamically at
    // registration and connect time while link-local/cloud-metadata IPs remain permanently blocked (`TRA-4`).
    let allow_private = db.allow_private_stream_brokers();
    if let Err(e) = validate_stream_source_ssrf_for_http(&def, allow_private) {
        return db_err_to_http_resp(e);
    }
    let redacted_json = def.to_json();
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.register_stream_source(def) {
        Ok(()) => {
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("registered".into()));
            m.insert("source".into(), redacted_json);
            HttpResponse::json(201, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn validate_stream_source_ssrf_for_http(
    def: &crate::streaming::kafka_nats::StreamSourceDef,
    allow_private: bool,
) -> crate::error::Result<()> {
    use crate::streaming::kafka_nats::StreamSourceKind;
    use crate::streaming::{
        parse_host_port, validate_endpoint_host_syntax_and_policy, NetworkEndpointPolicy,
    };

    let check_ep = |raw: &str, default_port: u16| -> crate::error::Result<()> {
        let (host, port) = parse_host_port(raw, Some(default_port))?;
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "metadata.google.internal"
                | "metadata.goog"
                | "instance-data"
                | "instance-data.ec2.internal"
                | "169.254.169.254"
        ) || lower.starts_with("fe80:")
            || lower.starts_with("fd00:ec2::")
        {
            return Err(crate::error::DbError::PermissionDenied(format!(
                "SSRF protection permanently blocks cloud metadata endpoint '{raw}'"
            )));
        }
        if !allow_private {
            let policy = NetworkEndpointPolicy::default();
            validate_endpoint_host_syntax_and_policy(&host, port, &policy).map_err(|e| {
                crate::error::DbError::PermissionDenied(format!(
                    "{e} (start `trajectdb serve` with --allow-private-stream-brokers or TRAJECTDB_ALLOW_PRIVATE_STREAM_BROKERS=1 for local/VPC brokers)"
                ))
            })?;
        }
        Ok(())
    };

    match &def.kind {
        StreamSourceKind::Kafka { brokers, .. } => {
            for b in brokers {
                check_ep(b, 9092)?;
            }
        }
        StreamSourceKind::NatsJetStream { addr, .. } => {
            check_ep(addr, 4222)?;
        }
    }
    Ok(())
}

fn handle_drop_stream_source(
    db: &TrajectDb,
    req: &HttpRequest,
    id: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "streaming.sources.drop.denied",
            format!("DELETE /api/v1/streaming/sources/{id}"),
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let tenant_id = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"))
        .unwrap_or_default();
    let if_exists = parse_query_bool_flag(&req.query, "if_exists", false);
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.drop_stream_source_with_role(id, &tenant_id, principal.is_superuser) {
        Ok(dropped) => {
            if !dropped && !if_exists {
                return HttpResponse::error_json(404, &format!("stream source '{id}' not found"));
            }
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("ok".into()));
            m.insert("source_id".into(), JsonValue::String(id.to_string()));
            m.insert("dropped".into(), JsonValue::Bool(dropped));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_list_cdc_sinks(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "streaming.cdc_sinks.list.denied",
            "GET /api/v1/streaming/cdc-sinks",
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let tenant_opt = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"))
        .filter(|s| !s.trim().is_empty());
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.list_cdc_sinks(tenant_opt.as_deref()) {
        Ok(sinks) => {
            let mut m = BTreeMap::new();
            m.insert("count".into(), JsonValue::Int(sinks.len() as i64));
            m.insert("sinks".into(), JsonValue::Array(sinks));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_register_cdc_sink(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "streaming.cdc_sinks.register.denied",
            "POST /api/v1/streaming/cdc-sinks",
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
        return HttpResponse::error_json(413, "CDC sink request body exceeds 1 MiB safety limit");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let def = match parse_cdc_sink_def_json(&val) {
        Ok(d) => d,
        Err(e) => return db_err_to_http_resp(e),
    };
    let redacted_json = def.to_json();
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.register_cdc_sink(def) {
        Ok(()) => {
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("registered".into()));
            m.insert("sink".into(), redacted_json);
            HttpResponse::json(201, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_drop_cdc_sink(
    db: &TrajectDb,
    req: &HttpRequest,
    id: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "streaming.cdc_sinks.drop.denied",
            format!("DELETE /api/v1/streaming/cdc-sinks/{id}"),
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let tenant_id = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"))
        .unwrap_or_default();
    let if_exists = parse_query_bool_flag(&req.query, "if_exists", false);
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.drop_cdc_sink_with_role(id, &tenant_id, principal.is_superuser) {
        Ok(dropped) => {
            if !dropped && !if_exists {
                return HttpResponse::error_json(404, &format!("CDC sink '{id}' not found"));
            }
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("ok".into()));
            m.insert("sink_id".into(), JsonValue::String(id.to_string()));
            m.insert("dropped".into(), JsonValue::Bool(dropped));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_cdc_sink_stats(db: &TrajectDb, principal: &AuthenticatedPrincipal) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "streaming.cdc_sinks.stats.denied",
            "GET /api/v1/streaming/cdc-sinks/stats",
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.cdc_sink_stats() {
        Ok(stats) => HttpResponse::json(200, stats.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn exec_list_streaming_pipelines_json(
    db: &TrajectDb,
    args: &JsonValue,
) -> crate::error::Result<JsonValue> {
    let tenant_opt = json_opt_tenant(args)?;
    let sources = db.list_stream_sources(tenant_opt.as_deref())?;
    let cdc_sinks = db.list_cdc_sinks(tenant_opt.as_deref())?;
    let cdc_stats = db.cdc_sink_stats()?;
    let mut m = BTreeMap::new();
    m.insert("sources_count".into(), JsonValue::Int(sources.len() as i64));
    m.insert("sources".into(), JsonValue::Array(sources));
    m.insert(
        "cdc_sinks_count".into(),
        JsonValue::Int(cdc_sinks.len() as i64),
    );
    m.insert("cdc_sinks".into(), JsonValue::Array(cdc_sinks));
    m.insert("cdc_stats".into(), cdc_stats);
    Ok(JsonValue::Object(m))
}

// ── 4. Cross-Region Geo-Residency & WAN Replication ──────────────────────────────────────────────

fn parse_geo_residency_policy_json(
    val: &JsonValue,
) -> crate::error::Result<crate::cluster::geo_replication::GeoResidencyPolicy> {
    use crate::cluster::geo_replication::{GeoResidencyPolicy, RegionId};

    let tenant_id = json_req_str(val, &["tenant_id", "tenant"], "tenant_id")?.trim();
    let home_raw = json_req_str(val, &["home_region", "region"], "home_region")?;
    let home_region = RegionId::new(home_raw)?;

    let allowed_raw =
        parse_string_array_opt(val, &["allowed_regions"], 64, "allowed_regions")?;
    let replicas_raw = parse_string_array_opt(
        val,
        &["replica_regions", "replicas"],
        64,
        "replica_regions",
    )?;
    let mode_str = match val.get("mode") {
        None | Some(JsonValue::Null) => {
            if replicas_raw.as_ref().is_some_and(|v| !v.is_empty()) {
                "active_active"
            } else {
                "strict_pinned"
            }
        }
        Some(JsonValue::String(s)) => s.trim(),
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'mode' must be 'strict_pinned' or 'active_active'".into(),
            ));
        }
    };

    let mut policy = match mode_str.to_ascii_lowercase().as_str() {
        "strict_pinned" | "strict" | "pinned" => {
            let mut allowed = vec![home_region.clone()];
            if let Some(list) = allowed_raw {
                for r in list {
                    allowed.push(RegionId::new(&r)?);
                }
            }
            GeoResidencyPolicy::strict_pinned(tenant_id, home_region, allowed)?
        }
        "active_active" | "active_active_replicated" | "replicated" => {
            let mut replicas = Vec::new();
            if let Some(list) = replicas_raw.or(allowed_raw) {
                for r in list {
                    replicas.push(RegionId::new(&r)?);
                }
            }
            GeoResidencyPolicy::active_active(tenant_id, home_region, replicas)?
        }
        other => {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "unsupported geo residency mode '{other}' (expected 'strict_pinned' or 'active_active')"
            )));
        }
    };
    if let Some(tags) = parse_string_array_opt(val, &["compliance_tags"], 32, "compliance_tags")? {
        policy = policy.with_compliance_tags(tags);
    }
    let require_tls = json_opt_bool(val, "require_tls", false)?;
    policy = policy.with_require_tls(require_tls);
    Ok(policy)
}

fn handle_list_geo_policies(db: &TrajectDb, principal: &AuthenticatedPrincipal) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "geo.policy.list.denied",
            "GET /api/v1/cluster/geo/policies",
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.list_geo_residency_policies() {
        Ok(policies) => {
            let mut m = BTreeMap::new();
            m.insert("count".into(), JsonValue::Int(policies.len() as i64));
            m.insert("policies".into(), JsonValue::Array(policies));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_set_geo_policy(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "geo.policy.set.denied",
            "POST /api/v1/cluster/geo/policies",
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
        return HttpResponse::error_json(413, "geo residency request body exceeds 1 MiB safety limit");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let policy = match parse_geo_residency_policy_json(&val) {
        Ok(p) => p,
        Err(e) => return db_err_to_http_resp(e),
    };
    let pol_json = policy.to_json();
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.set_geo_residency_policy(policy) {
        Ok(()) => {
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("ok".into()));
            m.insert("policy".into(), pol_json);
            HttpResponse::json(201, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_delete_geo_policy(
    db: &TrajectDb,
    req: &HttpRequest,
    tenant: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "geo.policy.delete.denied",
            format!("DELETE /api/v1/cluster/geo/policies/{tenant}"),
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let if_exists = parse_query_bool_flag(&req.query, "if_exists", false);
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.delete_geo_residency_policy(tenant) {
        Ok(dropped) => {
            if !dropped && !if_exists {
                return HttpResponse::error_json(
                    404,
                    &format!("geo residency policy for tenant '{tenant}' not found"),
                );
            }
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("ok".into()));
            m.insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
            m.insert("dropped".into(), JsonValue::Bool(dropped));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_geo_status(db: &TrajectDb, principal: &AuthenticatedPrincipal) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "geo.status.denied",
            "GET /api/v1/cluster/geo/status",
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.geo_replication_status() {
        Ok(st) => HttpResponse::json(200, st.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

fn exec_manage_geo_residency_json(
    db: &TrajectDb,
    args: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let action = json_req_str(args, &["action"], "action")?
        .trim()
        .to_ascii_lowercase();
    match action.as_str() {
        "list" => {
            if !principal.is_superuser {
                let _ = db.audit_logger().log_event(
                    &principal.actor,
                    principal.resolved_role.as_deref().unwrap_or("none"),
                    principal.tenant_label(),
                    "mcp.manage_geo_residency.denied",
                    "list",
                    "deny",
                );
                return Err(crate::error::DbError::PermissionDenied(
                    "forbidden: superuser privilege required for manage_geo_residency(list)".into(),
                ));
            }
            let policies = db.list_geo_residency_policies()?;
            let mut m = BTreeMap::new();
            m.insert("count".into(), JsonValue::Int(policies.len() as i64));
            m.insert("policies".into(), JsonValue::Array(policies));
            Ok(JsonValue::Object(m))
        }
        "status" => {
            if !principal.is_superuser {
                let _ = db.audit_logger().log_event(
                    &principal.actor,
                    principal.resolved_role.as_deref().unwrap_or("none"),
                    principal.tenant_label(),
                    "mcp.manage_geo_residency.denied",
                    "status",
                    "deny",
                );
                return Err(crate::error::DbError::PermissionDenied(
                    "forbidden: superuser privilege required for manage_geo_residency(status)"
                        .into(),
                ));
            }
            db.geo_replication_status()
        }
        "set" => {
            if !principal.is_superuser {
                let _ = db.audit_logger().log_event(
                    &principal.actor,
                    principal.resolved_role.as_deref().unwrap_or("none"),
                    principal.tenant_label(),
                    "mcp.manage_geo_residency.denied",
                    "set",
                    "deny",
                );
                return Err(crate::error::DbError::PermissionDenied(
                    "forbidden: superuser privilege required for manage_geo_residency(set)".into(),
                ));
            }
            let policy = parse_geo_residency_policy_json(args)?;
            let pol_json = policy.to_json();
            db.set_geo_residency_policy(policy)?;
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("ok".into()));
            m.insert("policy".into(), pol_json);
            Ok(JsonValue::Object(m))
        }
        "delete" | "drop" => {
            if !principal.is_superuser {
                let _ = db.audit_logger().log_event(
                    &principal.actor,
                    principal.resolved_role.as_deref().unwrap_or("none"),
                    principal.tenant_label(),
                    "mcp.manage_geo_residency.denied",
                    "delete",
                    "deny",
                );
                return Err(crate::error::DbError::PermissionDenied(
                    "forbidden: superuser privilege required for manage_geo_residency(delete)"
                        .into(),
                ));
            }
            let tenant = json_req_str(args, &["tenant_id", "tenant"], "tenant_id")?.trim();
            let if_exists = json_opt_bool(args, "if_exists", false)?;
            let dropped = db.delete_geo_residency_policy(tenant)?;
            if !dropped && !if_exists {
                return Err(crate::error::DbError::NotFound(format!(
                    "geo residency policy for tenant '{tenant}' not found"
                )));
            }
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("ok".into()));
            m.insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
            m.insert("dropped".into(), JsonValue::Bool(dropped));
            Ok(JsonValue::Object(m))
        }
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported manage_geo_residency action '{other}' (expected list, set, delete, or status)"
        ))),
    }
}

// ── 5. Zero-ETL External Lakehouse Federation ────────────────────────────────────────────────────

fn external_table_entry_json(entry: &crate::storage::external_lake::ExternalTableEntry) -> JsonValue {
    let mut props = BTreeMap::new();
    for (k, v) in &entry.properties {
        props.insert(k.clone(), JsonValue::String(v.clone()));
    }
    let mut m = BTreeMap::new();
    m.insert("name".into(), JsonValue::String(entry.name.clone()));
    m.insert("tenant_id".into(), JsonValue::String(entry.tenant_id.clone()));
    m.insert(
        "format".into(),
        JsonValue::String(entry.format.as_str().into()),
    );
    m.insert("location".into(), JsonValue::String(entry.location.clone()));
    m.insert("properties".into(), JsonValue::Object(props));
    m.insert(
        "created_at_ns".into(),
        JsonValue::Int(entry.created_at_ns as i64),
    );
    JsonValue::Object(m)
}

fn external_table_result_json(res: &crate::storage::external_lake::ExternalTableResult) -> JsonValue {
    let mut stats = BTreeMap::new();
    stats.insert(
        "files_discovered".into(),
        JsonValue::Int(res.stats.files_discovered as i64),
    );
    stats.insert(
        "files_scanned".into(),
        JsonValue::Int(res.stats.files_scanned as i64),
    );
    stats.insert(
        "files_pruned_by_partition".into(),
        JsonValue::Int(res.stats.files_pruned_by_partition as i64),
    );
    stats.insert(
        "files_pruned_by_stats".into(),
        JsonValue::Int(res.stats.files_pruned_by_stats as i64),
    );
    stats.insert(
        "row_groups_total".into(),
        JsonValue::Int(res.stats.row_groups_total as i64),
    );
    stats.insert(
        "row_groups_pruned".into(),
        JsonValue::Int(res.stats.row_groups_pruned as i64),
    );
    stats.insert(
        "rows_scanned".into(),
        JsonValue::Int(res.stats.rows_scanned as i64),
    );
    stats.insert(
        "rows_emitted".into(),
        JsonValue::Int(res.stats.rows_emitted as i64),
    );
    stats.insert(
        "bytes_read".into(),
        JsonValue::Int(res.stats.bytes_read as i64),
    );
    stats.insert(
        "delete_files_applied".into(),
        JsonValue::Int(res.stats.delete_files_applied as i64),
    );
    stats.insert(
        "rows_deleted".into(),
        JsonValue::Int(res.stats.rows_deleted as i64),
    );

    let mut m = BTreeMap::new();
    m.insert(
        "columns".into(),
        JsonValue::Array(
            res.columns
                .iter()
                .map(|c| JsonValue::String(c.clone()))
                .collect(),
        ),
    );
    m.insert(
        "rows".into(),
        JsonValue::Array(res.rows.iter().map(|r| JsonValue::Array(r.clone())).collect()),
    );
    m.insert("row_count".into(), JsonValue::Int(res.rows.len() as i64));
    m.insert("stats".into(), JsonValue::Object(stats));
    JsonValue::Object(m)
}

fn parse_external_time_travel_json(
    val: &JsonValue,
) -> crate::error::Result<crate::storage::external_lake::ExternalTimeTravel> {
    use crate::storage::external_lake::ExternalTimeTravel;
    let src = match val.get("time_travel") {
        Some(tt @ JsonValue::Object(_)) => tt,
        None | Some(JsonValue::Null) => val,
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'time_travel' must be a JSON object {snapshot_id | ref_name | as_of_timestamp_ms}"
                    .into(),
            ));
        }
    };
    let snap_opt = src
        .get("snapshot_id")
        .or_else(|| src.get("snapshot"))
        .filter(|v| !matches!(v, JsonValue::Null));
    let ref_opt = src
        .get("ref_name")
        .or_else(|| src.get("ref"))
        .or_else(|| src.get("version"))
        .filter(|v| !matches!(v, JsonValue::Null));
    let ts_opt = src
        .get("as_of_timestamp_ms")
        .or_else(|| src.get("timestamp_ms"))
        .filter(|v| !matches!(v, JsonValue::Null));

    let count = usize::from(snap_opt.is_some())
        + usize::from(ref_opt.is_some())
        + usize::from(ts_opt.is_some());
    if count > 1 {
        return Err(crate::error::DbError::InvalidArgument(
            "ambiguous time_travel: specify at most one of 'snapshot_id', 'ref_name', or 'as_of_timestamp_ms'".into(),
        ));
    }
    if let Some(sv) = snap_opt {
        return Ok(ExternalTimeTravel::SnapshotId(json_parse_i64_strict(
            sv,
            "snapshot_id",
        )?));
    }
    if let Some(rv) = ref_opt {
        let Some(r) = rv.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(crate::error::DbError::InvalidArgument(
                "'ref_name' must be a non-empty string".into(),
            ));
        };
        return Ok(ExternalTimeTravel::RefName(r.to_string()));
    }
    if let Some(tv) = ts_opt {
        return Ok(ExternalTimeTravel::AsOfTimestampMs(json_parse_i64_strict(
            tv,
            "as_of_timestamp_ms",
        )?));
    }
    Ok(ExternalTimeTravel::Latest)
}

/// Fail-closed HTTP/MCP tenant + explicit `allowed_tables` resolver for external lakehouse
/// listing and querying (`[RT5-P0-1]` & `[RT5-P0-3]`).
fn resolve_lake_tenant_scope_http(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    requested_tenant: Option<&str>,
    target_table: Option<&str>,
) -> crate::error::Result<(Option<String>, bool, Option<std::collections::HashSet<String>>)> {
    let req_clean: Option<String> = match requested_tenant {
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty() || t.len() > 256 {
                return Err(crate::error::DbError::InvalidArgument(
                    "tenant_id must be a non-empty string <= 256 bytes".into(),
                ));
            }
            Some(t.to_string())
        }
        None => None,
    };
    if principal.is_superuser {
        return Ok((req_clean, true, None));
    }
    if req_clean.as_deref() == Some(crate::query::streaming_alerts::GLOBAL_TENANT_SCOPE) {
        return Err(crate::error::DbError::PermissionDenied(
            "wildcard tenant '*' requires SUPERUSER privileges".into(),
        ));
    }
    let Some(role_name) = principal.resolved_role.as_deref() else {
        return Err(crate::error::DbError::PermissionDenied(
            "forbidden: caller lacks an authorized role for external lakehouse access".into(),
        ));
    };
    let (resolved, is_super, allowed_tables) = crate::query::executor::resolve_lake_tenant_scope(
        db,
        req_clean.as_deref(),
        Some(role_name),
        target_table,
    )?;
    if is_super {
        return Ok((resolved, true, None));
    }
    let oidc_col = db
        .oidc_verifier()
        .config_snapshot()
        .map(|c| c.tenant_rls_column.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let tid = resolved.ok_or_else(|| {
        crate::error::DbError::PermissionDenied(
            "forbidden: caller lacks an authorized tenant scope for external lakehouse access"
                .into(),
        )
    })?;
    if !principal.tenant_scopes.iter().any(|s| s == "*") {
        let p_tenants = extract_principal_tenant_scopes(principal, oidc_col.as_deref());
        if !p_tenants.is_empty() && !p_tenants.iter().any(|allowed| allowed == &tid) {
            return Err(crate::error::DbError::PermissionDenied(format!(
                "forbidden: tenant '{tid}' is outside caller RLS scope"
            )));
        }
    }
    Ok((Some(tid), false, allowed_tables))
}

fn handle_list_lake_external_tables(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let req_tenant = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"));
    let (eff_tenant, is_super, allowed_tables_opt) =
        match resolve_lake_tenant_scope_http(db, principal, req_tenant.as_deref(), None) {
            Ok(v) => v,
            Err(e) => return db_err_to_http_resp(e),
        };
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.list_external_tables_for_role(eff_tenant.as_deref(), is_super) {
        Ok(mut tables) => {
            if !is_super
                && let Some(ref allowed) = allowed_tables_opt
                && !allowed.contains("*")
            {
                tables.retain(|t| {
                    t.get("name")
                        .and_then(|v| v.as_str())
                        .is_some_and(|n| allowed.iter().any(|a| a.eq_ignore_ascii_case(n)))
                });
            }
            let mut m = BTreeMap::new();
            m.insert("count".into(), JsonValue::Int(tables.len() as i64));
            m.insert("tables".into(), JsonValue::Array(tables));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_register_lake_external_table(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "lake.external_table.register.denied",
            "POST /api/v1/lake/external-tables",
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
        return HttpResponse::error_json(
            413,
            "external table request body exceeds 1 MiB safety limit",
        );
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = match json_req_str(&val, &["name", "table_name"], "name") {
        Ok(s) => s.trim(),
        Err(e) => return db_err_to_http_resp(e),
    };
    let fmt_raw = match json_req_str(&val, &["format"], "format") {
        Ok(s) => s,
        Err(e) => return db_err_to_http_resp(e),
    };
    let format = match crate::storage::external_lake::ExternalTableFormat::parse(fmt_raw) {
        Ok(f) => f,
        Err(e) => return db_err_to_http_resp(e),
    };
    let location = match json_req_str(&val, &["location", "uri"], "location") {
        Ok(s) => s.trim(),
        Err(e) => return db_err_to_http_resp(e),
    };
    let owner_tenant = match json_opt_tenant(&val) {
        Ok(Some(t)) => t,
        Ok(None) => "default".to_string(),
        Err(e) => return db_err_to_http_resp(e),
    };
    let if_not_exists = match json_opt_bool(&val, "if_not_exists", false) {
        Ok(b) => b,
        Err(e) => return db_err_to_http_resp(e),
    };
    let mut properties = BTreeMap::new();
    if let Some(pv) = val
        .get("properties")
        .filter(|v| !matches!(v, JsonValue::Null))
    {
        let Some(obj) = pv.as_object() else {
            return HttpResponse::error_json(400, "'properties' must be a JSON object of strings");
        };
        if obj.len() > 64 {
            return HttpResponse::error_json(413, "'properties' exceeds 64 entry safety limit");
        }
        for (k, v) in obj {
            let Some(s) = v.as_str() else {
                return HttpResponse::error_json(400, "all 'properties' values must be strings");
            };
            properties.insert(k.clone(), s.to_string());
        }
    }
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.register_external_lake_table(
        &owner_tenant,
        name,
        format,
        location,
        if_not_exists,
        properties,
    ) {
        Ok(entry) => {
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("registered".into()));
            m.insert("table".into(), external_table_entry_json(&entry));
            HttpResponse::json(201, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn handle_drop_lake_external_table(
    db: &TrajectDb,
    req: &HttpRequest,
    name: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if !principal.is_superuser {
        let _ = db.audit_logger().log_event(
            &principal.actor,
            principal.resolved_role.as_deref().unwrap_or("none"),
            principal.tenant_label(),
            "lake.external_table.drop.denied",
            format!("DELETE /api/v1/lake/external-tables/{name}"),
            "deny",
        );
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let tenant_id = parse_query_param(&req.query, "tenant_id")
        .or_else(|| parse_query_param(&req.query, "tenant"))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "default".to_string());
    let if_exists = parse_query_bool_flag(&req.query, "if_exists", false);
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.drop_external_lake_table(name, &tenant_id, principal.is_superuser, if_exists) {
        Ok(dropped) => {
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("ok".into()));
            m.insert("name".into(), JsonValue::String(name.to_string()));
            m.insert("dropped".into(), JsonValue::Bool(dropped));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        Err(e) => db_err_to_http_resp(e),
    }
}

fn exec_lake_query_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    use crate::storage::external_lake::ExternalTableFormat;

    let table_name = match val.get("table_name").or_else(|| val.get("table")) {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(JsonValue::String(_)) => None,
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'table_name' must be a non-empty string".into(),
            ));
        }
    };
    let raw_location = match val.get("location").or_else(|| val.get("uri")) {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(JsonValue::String(_)) => None,
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'location' must be a non-empty string".into(),
            ));
        }
    };
    let raw_format = match val.get("format") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(JsonValue::String(_)) => None,
        Some(_) => {
            return Err(crate::error::DbError::InvalidArgument(
                "'format' must be 'parquet' or 'iceberg'".into(),
            ));
        }
    };

    let has_table = table_name.is_some();
    let has_raw = raw_location.is_some() || raw_format.is_some();
    if has_table && has_raw {
        return Err(crate::error::DbError::InvalidArgument(
            "ambiguous lake query: specify either registered 'table_name' OR raw ('format' + 'location'), not both".into(),
        ));
    }
    if !has_table && !has_raw {
        return Err(crate::error::DbError::InvalidArgument(
            "lake query requires either 'table_name' or ('format' + 'location')".into(),
        ));
    }

    let projection = parse_string_array_opt(val, &["projection", "columns"], 512, "projection")?;
    let limit = json_opt_bounded_usize_opt(val, &["limit"], 1, 1_000_000)?;
    let time_travel = parse_external_time_travel_json(val)?;

    let res = if let Some(tname) = table_name {
        let req_tenant = json_opt_tenant(val)?;
        let (tenant_scope, is_super, _) =
            resolve_lake_tenant_scope_http(db, principal, req_tenant.as_deref(), Some(&tname))?;
        let (caller_tenant, is_admin) = if is_super {
            (tenant_scope.unwrap_or_else(|| "default".to_string()), true)
        } else {
            let tid = tenant_scope.ok_or_else(|| {
                crate::error::DbError::PermissionDenied(
                    "forbidden: caller lacks an authorized tenant scope for external table query"
                        .into(),
                )
            })?;
            (tid, false)
        };
        db.scan_registered_external_table_with_role(
            &tname,
            &caller_tenant,
            is_admin,
            Some(time_travel),
            projection.as_deref(),
            None,
            limit,
        )?
    } else {
        if !principal.is_superuser {
            let _ = db.audit_logger().log_event(
                &principal.actor,
                principal.resolved_role.as_deref().unwrap_or("none"),
                principal.tenant_label(),
                "lake.raw_uri.denied",
                "POST /api/v1/lake/query",
                "deny",
            );
            return Err(crate::error::DbError::PermissionDenied(
                "forbidden: superuser privilege required for raw external URI lake queries".into(),
            ));
        }
        let fmt_str = raw_format.ok_or_else(|| {
            crate::error::DbError::InvalidArgument(
                "raw lake query requires 'format' ('parquet' or 'iceberg')".into(),
            )
        })?;
        let loc = raw_location.ok_or_else(|| {
            crate::error::DbError::InvalidArgument(
                "raw lake query requires 'location' URI".into(),
            )
        })?;
        match ExternalTableFormat::parse(&fmt_str)? {
            ExternalTableFormat::Parquet => {
                db.scan_external_parquet(&loc, projection.as_deref(), None, limit)?
            }
            ExternalTableFormat::Iceberg => {
                db.scan_external_iceberg(&loc, time_travel, projection.as_deref(), None, limit)?
            }
        }
    };

    Ok(external_table_result_json(&res))
}

fn handle_lake_query(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    if req.body.len() > MAX_HTTP_V110_CONTROL_BODY_BYTES {
        return HttpResponse::error_json(413, "lake query request body exceeds 1 MiB safety limit");
    }
    let val = match parse_http_json_object_or_empty(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout("", DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match exec_lake_query_json(db, &val, principal) {
        Ok(out) => HttpResponse::json(200, out.to_canonical_string()),
        Err(e) => db_err_to_http_resp(e),
    }
}

#[cfg(test)]
mod edge_sync_tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use crate::engine::DbConfig;
    use crate::security::{RlsPolicy, RoleDef};

    fn make_req(path: &str, api_key: Option<&str>, body: &str) -> HttpRequest {
        let mut headers = HashMap::new();
        headers.insert("content-type".into(), "application/json".into());
        if let Some(k) = api_key {
            headers.insert("x-api-key".into(), k.into());
        }
        HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            headers,
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn test_edge_sync_manifest_verified_push_tamper_rbac_and_rls() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_edge_sync_http_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["admin-secret-key".into()];
        let db = TrajectDb::open(cfg).unwrap();

        // Create tenant-A writer role with RLS `project_id = proj-alpha`, plus a read-only role
        db.create_role(RoleDef {
            role_name: "writer_alpha".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: 1,
        })
        .unwrap();
        db.set_role_api_key("writer_alpha", Some("alpha-write-key")).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_alpha".into(),
            table_name: "*".into(),
            role_name: "writer_alpha".into(),
            filter_column: "project_id".into(),
            filter_value: "proj-alpha".into(),
            created_ns: 1,
        })
        .unwrap();

        db.create_role(RoleDef {
            role_name: "reader_alpha".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: 1,
        })
        .unwrap();
        db.set_role_api_key("reader_alpha", Some("alpha-read-key")).unwrap();

        let chunk1_raw = b"shared edge system prompt chunk alpha";
        let chunk1_hash = crate::codec::base64::hex_encode(&crate::crypto::blake3::hash(chunk1_raw));
        let chunk1_b64 = base64::base64_encode(chunk1_raw);

        let chunk2_raw = b"second delta chunk for incremental sync";
        let chunk2_hash = crate::codec::base64::hex_encode(&crate::crypto::blake3::hash(chunk2_raw));
        let chunk2_b64 = base64::base64_encode(chunk2_raw);

        // 1. Read-only role MUST be rejected with HTTP 403!
        let ro_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("alpha-read-key"),
                &format!(r#"{{"mode":"manifest","chunk_hashes":["{chunk1_hash}"]}}"#),
            ),
        );
        assert_eq!(ro_resp.status, 403);

        // 2. Initial manifest check -> both chunks missing
        let m1_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("alpha-write-key"),
                &format!(r#"{{"mode":"manifest","chunk_hashes":["{chunk1_hash}","{chunk2_hash}"]}}"#),
            ),
        );
        assert_eq!(m1_resp.status, 200);
        let m1_json = json::parse(std::str::from_utf8(&m1_resp.body).unwrap()).unwrap();
        assert_eq!(m1_json.get("missing_chunk_hashes").unwrap().as_array().unwrap().len(), 2);
        assert_eq!(m1_json.get("present_chunk_hashes").unwrap().as_array().unwrap().len(), 0);

        // 3. BLAKE3 tamper detection -> MUST reject with HTTP 400 and write NOTHING!
        let bad_b64 = base64::base64_encode(b"TAMPERED BYTES DO NOT MATCH HASH");
        let tamper_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("alpha-write-key"),
                &format!(
                    r#"{{"mode":"push","chunks":[{{"hash":"{chunk1_hash}","data_b64":"{bad_b64}"}}],"spans":[{{"span_id":"sp-bad","trace_id":"tr-1","name":"bad"}}]}}"#
                ),
            ),
        );
        assert_eq!(tamper_resp.status, 400);

        // 4. Cross-tenant span spoofing (`project_id = proj-beta`) -> MUST reject with HTTP 403!
        let spoof_span_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("alpha-write-key"),
                &format!(
                    r#"{{"mode":"push","chunks":[{{"hash":"{chunk1_hash}","data_b64":"{chunk1_b64}"}}],"spans":[{{"span_id":"sp-spoof","trace_id":"tr-spoof","name":"spoof","attrs":{{"project_id":"proj-beta"}}}}]}}"#
                ),
            ),
        );
        assert_eq!(spoof_span_resp.status, 403);

        // 5. Cross-tenant memory spoofing (`project_id = proj-beta`) -> MUST reject with HTTP 403!
        let spoof_mem_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("alpha-write-key"),
                r#"{"mode":"push","memories":[{"id":"m-spoof","user_id":"u1","content":"spoofed","attributes":{"project_id":"proj-beta"}}]}"#,
            ),
        );
        assert_eq!(spoof_mem_resp.status, 403);

        // 6. Verified push (omits project_id -> auto-stamped to `proj-alpha` by tenant RLS!)
        let push_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("alpha-write-key"),
                &format!(
                    r#"{{"mode":"push","chunks":[{{"hash":"{chunk1_hash}","data_b64":"{chunk1_b64}"}}],"spans":[{{"span_id":"sp-ok-1","trace_id":"tr-edge-1","name":"edge.turn","kind":"llm","model":"phi-4-mini","timestamp_ms":1700000000000,"output_text":"synced ok"}}],"memories":[{{"id":"m-ok-1","user_id":"alice","content":"Alice uses offline edge sync","valid_from_ms":1700000000000,"importance":0.9}}]}}"#
                ),
            ),
        );
        assert_eq!(
            push_resp.status,
            200,
            "unexpected push error: {}",
            String::from_utf8_lossy(&push_resp.body)
        );
        let push_json = json::parse(std::str::from_utf8(&push_resp.body).unwrap()).unwrap();
        assert_eq!(push_json.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(push_json.get("ingested_spans").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(push_json.get("ingested_memories").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(push_json.get("ingested_chunks").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(push_json.get("deduped_chunks").and_then(|v| v.as_i64()), Some(0));

        // 7. Second manifest check -> chunk1 is now PRESENT, ONLY chunk2 is missing, AND since_ms returns cloud updates!
        let m2_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("alpha-write-key"),
                &format!(
                    r#"{{"mode":"manifest","chunk_hashes":["{chunk1_hash}","{chunk2_hash}"],"since_ms":1000}}"#
                ),
            ),
        );
        assert_eq!(m2_resp.status, 200);
        let m2_json = json::parse(std::str::from_utf8(&m2_resp.body).unwrap()).unwrap();
        assert_eq!(
            m2_json.get("present_chunk_hashes").unwrap().as_array().unwrap(),
            &vec![JsonValue::String(chunk1_hash.clone())]
        );
        assert_eq!(
            m2_json.get("missing_chunk_hashes").unwrap().as_array().unwrap(),
            &vec![JsonValue::String(chunk2_hash.clone())]
        );
        assert_eq!(m2_json.get("cloud_spans").unwrap().as_array().unwrap().len(), 1);
        assert_eq!(m2_json.get("cloud_memories").unwrap().as_array().unwrap().len(), 1);

        // 8. Re-pushing chunk1 + chunk2 deduplicates chunk1 cleanly (`deduped_chunks == 1`)!
        let push2_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("alpha-write-key"),
                &format!(
                    r#"{{"mode":"push","chunks":[{{"hash":"{chunk1_hash}","data_b64":"{chunk1_b64}"}},{{"hash":"{chunk2_hash}","data_b64":"{chunk2_b64}"}}]}}"#
                ),
            ),
        );
        assert_eq!(push2_resp.status, 200);
        let push2_json = json::parse(std::str::from_utf8(&push2_resp.body).unwrap()).unwrap();
        assert_eq!(push2_json.get("deduped_chunks").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(push2_json.get("ingested_chunks").and_then(|v| v.as_i64()), Some(1));

        // 9. Verify auto-stamped tenant scope on ingested span via SQL
        let qr = db
            .query_as_role(
                "SELECT span_id, attributes['project_id'] FROM spans",
                Some("writer_alpha"),
            )
            .unwrap();
        assert_eq!(qr.rows.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_edge_sync_security_invariants_memories_rbac_rls_overwrite_and_chunk_oracle() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_edge_sync_sec_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["admin-secret-key".into()];
        let db = TrajectDb::open(cfg).unwrap();

        // Tenant A: full tables, RLS project_id = proj-alpha
        db.create_role(RoleDef {
            role_name: "tenant_a".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: 1,
        })
        .unwrap();
        db.set_role_api_key("tenant_a", Some("key-tenant-a")).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_a".into(),
            table_name: "*".into(),
            role_name: "tenant_a".into(),
            filter_column: "project_id".into(),
            filter_value: "proj-alpha".into(),
            created_ns: 1,
        })
        .unwrap();

        // Tenant B: full tables, RLS project_id = proj-beta
        db.create_role(RoleDef {
            role_name: "tenant_b".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: 1,
        })
        .unwrap();
        db.set_role_api_key("tenant_b", Some("key-tenant-b")).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_b".into(),
            table_name: "*".into(),
            role_name: "tenant_b".into(),
            filter_column: "project_id".into(),
            filter_value: "proj-beta".into(),
            created_ns: 1,
        })
        .unwrap();

        // Spans-only role (allowed_tables excludes "memories")
        let mut spans_only = HashSet::new();
        spans_only.insert("spans".to_string());
        db.create_role(RoleDef {
            role_name: "spans_only_a".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: spans_only,
            api_key: None,
            created_ns: 1,
        })
        .unwrap();
        db.set_role_api_key("spans_only_a", Some("key-spans-only")).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_spans_only_a".into(),
            table_name: "*".into(),
            role_name: "spans_only_a".into(),
            filter_column: "project_id".into(),
            filter_value: "proj-alpha".into(),
            created_ns: 1,
        })
        .unwrap();

        // Unscoped non-admin role in multi-tenant DB (explicitly granted `memories` so it reaches
        // and exercises the fail-closed RLS scope check rather than the table-ACL check!)
        db.create_role(RoleDef {
            role_name: "unscoped_writer".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["memories".into()]),
            api_key: None,
            created_ns: 1,
        })
        .unwrap();
        db.set_role_api_key("unscoped_writer", Some("key-unscoped")).unwrap();

        let secret_chunk = b"tenant-a-confidential-prompt-chunk-bytes";
        let secret_hash =
            crate::codec::base64::hex_encode(&crate::crypto::blake3::hash(secret_chunk));
        let secret_b64 = base64::base64_encode(secret_chunk);

        // Tenant A seeds a chunk and a memory with known id "mem-shared-id"
        let seed_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("key-tenant-a"),
                &format!(
                    r#"{{"mode":"push","chunks":[{{"hash":"{secret_hash}","data_b64":"{secret_b64}"}}],"memories":[{{"id":"mem-shared-id","user_id":"alice","content":"Tenant A secret memory","valid_from_ms":1700000000000,"ingested_at_ms":1700000000000,"importance":0.9}}]}}"#
                ),
            ),
        );
        assert_eq!(seed_resp.status, 200);

        // Invariant 1a: `allowed_tables` excluding "memories" blocks pushing memories -> HTTP 403
        let blocked_push = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("key-spans-only"),
                r#"{"mode":"push","memories":[{"id":"mem-blocked","user_id":"alice","content":"should fail","valid_from_ms":1700000000000}]}"#,
            ),
        );
        assert_eq!(blocked_push.status, 403);

        // Invariant 1b: `allowed_tables` excluding "memories" omits `cloud_memories` in manifest
        let blocked_manifest = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("key-spans-only"),
                r#"{"mode":"manifest","since_ms":1000}"#,
            ),
        );
        assert_eq!(blocked_manifest.status, 200);
        let bm_json = json::parse(std::str::from_utf8(&blocked_manifest.body).unwrap()).unwrap();
        assert!(
            bm_json.get("cloud_memories").is_none(),
            "manifest must omit cloud_memories when role's allowed_tables excludes 'memories'"
        );

        // Invariant 2: Cross-tenant overwrite by `memory_id` -> HTTP 403 & Tenant A memory intact!
        let overwrite_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("key-tenant-b"),
                r#"{"mode":"push","spans":[{"span_id":"sp-b-atomic","trace_id":"tr-b","name":"should-not-commit"}],"memories":[{"id":"mem-shared-id","user_id":"mallory","content":"OVERWRITTEN BY TENANT B","valid_from_ms":1700000001000}]}"#,
            ),
        );
        assert_eq!(overwrite_resp.status, 403);
        {
            let guard = db.inner.read().unwrap();
            let orig = guard.eval_lsm.get_memory("mem-shared-id").unwrap().unwrap();
            assert_eq!(orig.content, "Tenant A secret memory");
            assert_eq!(
                orig.attributes.get("project_id").and_then(|v| v.as_str()),
                Some("proj-alpha")
            );
        }
        // Verify atomic rejection: span in the same failed request was NOT committed!
        let qr_b = db
            .query_as_role("SELECT span_id FROM spans", Some("tenant_b"))
            .unwrap();
        assert_eq!(qr_b.rows.len(), 0);

        // Invariant 3a: Case-insensitive `Project_ID` spoof -> HTTP 403!
        let case_spoof = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("key-tenant-a"),
                r#"{"mode":"push","memories":[{"id":"mem-case-spoof","user_id":"alice","content":"spoofed","attributes":{"Project_ID":"proj-beta"}}]}"#,
            ),
        );
        assert_eq!(case_spoof.status, 403);

        // Invariant 3b: Non-string `project_id` / `Project_ID` attribute -> HTTP 403!
        let non_str_spoof = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("key-tenant-a"),
                r#"{"mode":"push","memories":[{"id":"mem-nonstr","user_id":"alice","content":"spoofed","attributes":{"Project_ID":42}}]}"#,
            ),
        );
        assert_eq!(non_str_spoof.status, 403);

        // Invariant 3c: Unscoped non-admin in multi-tenant DB fails closed on memory push -> HTTP 403!
        let unscoped_resp = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("key-unscoped"),
                r#"{"mode":"push","memories":[{"id":"mem-unscoped","user_id":"u","content":"fail closed"}]}"#,
            ),
        );
        assert_eq!(unscoped_resp.status, 403);
        let unscoped_body = String::from_utf8_lossy(&unscoped_resp.body);
        assert!(
            unscoped_body.contains("no RLS scope"),
            "expected RLS fail-closed error (not table ACL), got: {unscoped_body}"
        );

        // Invariant 4: Cross-tenant chunk existence oracle closed on `mode: "push"` (`deduped_chunks == 0`)!
        // Tenant B pushes exact same chunk bytes Tenant A already pushed:
        let oracle_push = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("key-tenant-b"),
                &format!(
                    r#"{{"mode":"push","chunks":[{{"hash":"{secret_hash}","data_b64":"{secret_b64}"}}]}}"#
                ),
            ),
        );
        assert_eq!(oracle_push.status, 200);
        let op_json = json::parse(std::str::from_utf8(&oracle_push.body).unwrap()).unwrap();
        assert_eq!(op_json.get("deduped_chunks").and_then(|v| v.as_i64()), Some(0));
        assert_eq!(op_json.get("ingested_chunks").and_then(|v| v.as_i64()), Some(1));

        // Now Tenant B IS authorized on the chunk -> manifest reports present & re-push reports deduped_chunks == 1!
        let m_b = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("key-tenant-b"),
                &format!(r#"{{"mode":"manifest","chunk_hashes":["{secret_hash}"]}}"#),
            ),
        );
        assert_eq!(m_b.status, 200);
        let mb_json = json::parse(std::str::from_utf8(&m_b.body).unwrap()).unwrap();
        assert_eq!(
            mb_json.get("present_chunk_hashes").unwrap().as_array().unwrap(),
            &vec![JsonValue::String(secret_hash.clone())]
        );

        let repush_b = handle_request(
            &db,
            &make_req(
                "/api/v1/edge/sync",
                Some("key-tenant-b"),
                &format!(
                    r#"{{"mode":"push","chunks":[{{"hash":"{secret_hash}","data_b64":"{secret_b64}"}}]}}"#
                ),
            ),
        );
        assert_eq!(repush_b.status, 200);
        let rb_json = json::parse(std::str::from_utf8(&repush_b.body).unwrap()).unwrap();
        assert_eq!(rb_json.get("deduped_chunks").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(rb_json.get("ingested_chunks").and_then(|v| v.as_i64()), Some(0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn web_ui_uses_delegated_data_attributes_without_inline_interpolated_onclick() {
        // Guard against DOM-based XSS: never interpolate dynamic values into inline onclick="..."
        // attributes (HTML entities decode before JS parses the handler).
        assert!(
            !WEB_UI_HTML.contains("onclick=\"jumpTrace('${"),
            "trace_id cell must use data-trace-id + delegated listener"
        );
        assert!(
            !WEB_UI_HTML.contains("onclick=\"insertToken("),
            "autocomplete pills must use data-ac-token + delegated listener"
        );
        assert!(
            !WEB_UI_HTML.contains("onclick=\"setQ(&quot;SELECT trace_id, name, model FROM spans WHERE TEXT_SEARCH("),
            "autocomplete term pills must use data-ac-query + delegated listener"
        );
        assert!(WEB_UI_HTML.contains("data-trace-id="));
        assert!(WEB_UI_HTML.contains("data-ac-token="));
        assert!(WEB_UI_HTML.contains("data-ac-query="));
        assert!(WEB_UI_HTML.contains("&#39;"));
    }

    #[test]
    fn test_readyz_returns_503_when_audit_degraded_and_recovers_after_transient_io() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_readyz_audit_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let get_readyz = || {
            handle_request(
                &db,
                &HttpRequest {
                    method: "GET".into(),
                    path: "/readyz".into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: Vec::new(),
                },
            )
        };
        let post_sql = |sql: &str| {
            handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: format!(r#"{{"query":"{sql}"}}"#).into_bytes(),
                },
            )
        };

        assert_eq!(get_readyz().status, 200);
        assert_eq!(
            post_sql("CREATE TABLE audit_ready_1 (k Int64) ENGINE=MergeTree ORDER BY k").status,
            200
        );

        // Trigger a transient I/O failure on the audit checkpoint temp file.
        let anchor_tmp = dir.join(".siem_audit_anchor.json.tmp");
        std::fs::create_dir_all(&anchor_tmp).unwrap();
        let failed = post_sql("CREATE TABLE audit_ready_2 (k Int64) ENGINE=MergeTree ORDER BY k");
        assert_eq!(
            failed.status, 500,
            "mutation with unavailable audit intent must return 500"
        );
        let r_degraded = get_readyz();
        assert_eq!(
            r_degraded.status, 503,
            "/readyz must return 503 Not Ready whenever audit checkpoint_problem is set"
        );
        assert!(
            String::from_utf8_lossy(&r_degraded.body).contains("audit ledger degraded"),
            "unexpected /readyz body: {}",
            String::from_utf8_lossy(&r_degraded.body)
        );

        // Clear transient I/O condition -> next mutation succeeds and /readyz flips back to 200!
        std::fs::remove_dir(&anchor_tmp).unwrap();
        let recovered = post_sql("CREATE TABLE audit_ready_2 (k Int64) ENGINE=MergeTree ORDER BY k");
        assert_eq!(
            recovered.status, 200,
            "mutation must recover after transient audit I/O clears: {}",
            String::from_utf8_lossy(&recovered.body)
        );
        assert_eq!(get_readyz().status, 200);
        let verify_resp = handle_request(
            &db,
            &HttpRequest {
                method: "GET".into(),
                path: "/api/v1/audit/verify".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(verify_resp.status, 200);
        let verify_json = json::parse(std::str::from_utf8(&verify_resp.body).unwrap()).unwrap();
        assert_eq!(verify_json.get("valid").and_then(|v| v.as_bool()), Some(true));

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_migration_rollback_preserves_applied_record_on_inverse_failure() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mig_rb_guard_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let post_json = |path: &str, body: &str| {
            handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: path.into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: body.as_bytes().to_vec(),
                },
            )
        };

        // Pre-create `events` with a row so we can verify `CREATE TABLE IF NOT EXISTS events` is not inverted.
        db.query("CREATE TABLE events (id Int64) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO events VALUES (42)").unwrap();

        let rec_resp = post_json(
            "/api/v1/admin/migrations/record",
            r#"{"version":"20261214_v1","name":"create_tables","statements":["CREATE TABLE IF NOT EXISTS events (id Int64) ENGINE=MergeTree ORDER BY id","CREATE TABLE IF NOT EXISTS rb_created (id Int64) ENGINE=MergeTree ORDER BY id"]}"#,
        );
        assert_eq!(rec_resp.status, 200);
        let rec_json = json::parse(std::str::from_utf8(&rec_resp.body).unwrap()).unwrap();
        assert_eq!(
            rec_json.get("has_irreversible").and_then(|v| v.as_bool()),
            Some(false)
        );
        let inverses = rec_json
            .get("created_inverses")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(
            inverses,
            &vec![JsonValue::String("DROP TABLE IF EXISTS `rb_created`".into())],
            "pre-existing IF NOT EXISTS table must never appear in created_inverses"
        );

        // 1. Unparseable inverse SQL -> 400, removed=false, zero statements executed, record kept!
        let bad_parse = post_json(
            "/api/v1/admin/migrations/rollback",
            r#"{"version":"20261214_v1","inverse_sqls":["DROP TABLE IF EXISTS rb_created","THIS IS NOT SQL !!!"]}"#,
        );
        assert_eq!(bad_parse.status, 400);
        let bp_json = json::parse(std::str::from_utf8(&bad_parse.body).unwrap()).unwrap();
        assert_eq!(bp_json.get("removed").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(bp_json.get("inverse_executed").and_then(|v| v.as_i64()), Some(0));
        assert!(db.migrations().get_applied("20261214_v1").unwrap().is_some());
        assert!(db.query("SELECT count() FROM rb_created").is_ok());

        // 2. Failing inverse SQL -> stops on first error, 500, removed=false, record preserved!
        let fail_exec = post_json(
            "/api/v1/admin/migrations/rollback",
            r#"{"version":"20261214_v1","inverse_sqls":["ALTER TABLE missing_must_error ADD COLUMN x Int64","DROP TABLE IF EXISTS rb_created"]}"#,
        );
        assert_eq!(fail_exec.status, 500);
        let fe_json = json::parse(std::str::from_utf8(&fail_exec.body).unwrap()).unwrap();
        assert_eq!(fe_json.get("removed").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(fe_json.get("inverse_executed").and_then(|v| v.as_i64()), Some(0));
        assert!(db.migrations().get_applied("20261214_v1").unwrap().is_some());
        assert!(db.query("SELECT count() FROM rb_created").is_ok());

        // 3. Open transaction left by inverse SQL -> 500, removed=false, record preserved!
        let open_tx = post_json(
            "/api/v1/admin/migrations/rollback",
            r#"{"version":"20261214_v1","inverse_sqls":["BEGIN"]}"#,
        );
        assert_eq!(open_tx.status, 500);
        let ot_json = json::parse(std::str::from_utf8(&open_tx.body).unwrap()).unwrap();
        assert_eq!(ot_json.get("removed").and_then(|v| v.as_bool()), Some(false));
        assert!(db.migrations().get_applied("20261214_v1").unwrap().is_some());

        // 4. Valid inverse SQL -> 200, removed=true, rb_created dropped, events intact!
        let ok_rb = post_json(
            "/api/v1/admin/migrations/rollback",
            r#"{"version":"20261214_v1","inverse_sqls":["DROP TABLE IF EXISTS rb_created"]}"#,
        );
        assert_eq!(ok_rb.status, 200);
        let ok_json = json::parse(std::str::from_utf8(&ok_rb.body).unwrap()).unwrap();
        assert_eq!(ok_json.get("removed").and_then(|v| v.as_bool()), Some(true));
        assert!(db.migrations().get_applied("20261214_v1").unwrap().is_none());
        assert!(db.query("SELECT count() FROM rb_created").is_err());
        let ev_cnt = db.query("SELECT count() FROM events").unwrap();
        assert_eq!(ev_cnt.rows[0][0].as_i64(), Some(1));

        // 5. Irreversible migration (ALTER/INSERT) reports has_irreversible=true!
        let irrev_resp = post_json(
            "/api/v1/admin/migrations/record",
            r#"{"version":"20261214_v2","name":"backfill","statements":["INSERT INTO events VALUES (99)"]}"#,
        );
        assert_eq!(irrev_resp.status, 200);
        let irrev_json = json::parse(std::str::from_utf8(&irrev_resp.body).unwrap()).unwrap();
        assert_eq!(
            irrev_json.get("has_irreversible").and_then(|v| v.as_bool()),
            Some(true)
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_migration_inverse_quotes_hyphen_and_comment_table_names() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mig_quote_inv_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let post_json = |path: &str, body: &str| {
            handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: path.into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: body.as_bytes().to_vec(),
                },
            )
        };

        db.query("CREATE TABLE orders (id Int64) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO orders VALUES (7)").unwrap();

        let rec_resp = post_json(
            "/api/v1/admin/migrations/record",
            r#"{"version":"20261214_q1","name":"quoted_names","statements":["CREATE TABLE `orders--archive` (id Int64) ENGINE=MergeTree ORDER BY id","CREATE TABLE `events-2024` (id Int64) ENGINE=MergeTree ORDER BY id"]}"#,
        );
        assert_eq!(rec_resp.status, 200);
        let rec_json = json::parse(std::str::from_utf8(&rec_resp.body).unwrap()).unwrap();
        let inverses = rec_json
            .get("created_inverses")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(
            inverses,
            &vec![
                JsonValue::String("DROP TABLE IF EXISTS `events-2024`".into()),
                JsonValue::String("DROP TABLE IF EXISTS `orders--archive`".into()),
            ]
        );

        let rb_body = format!(
            r#"{{"version":"20261214_q1","inverse_sqls":{}}}"#,
            JsonValue::Array(inverses.to_vec()).to_canonical_string()
        );
        let rb_resp = post_json("/api/v1/admin/migrations/rollback", &rb_body);
        assert_eq!(rb_resp.status, 200);
        assert!(db.query("SELECT count() FROM `orders--archive`").is_err());
        assert!(db.query("SELECT count() FROM `events-2024`").is_err());
        let orders_cnt = db.query("SELECT count() FROM orders").unwrap();
        assert_eq!(orders_cnt.rows[0][0].as_i64(), Some(1));

        // Mid-batch failure automatically rolls back autocommit DDL created earlier in the same batch.
        let fail_resp = post_json(
            "/api/v1/admin/migrations/record",
            r#"{"version":"20261214_q2","name":"partial_fail","statements":["CREATE TABLE `orders--staging` (id Int64) ENGINE=MergeTree ORDER BY id","INSERT INTO nonexistent_tbl VALUES (1)"]}"#,
        );
        assert_ne!(fail_resp.status, 200);
        assert!(db.query("SELECT count() FROM `orders--staging`").is_err());
        let orders_cnt2 = db.query("SELECT count() FROM orders").unwrap();
        assert_eq!(orders_cnt2.rows[0][0].as_i64(), Some(1));

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_migration_inverse_quotes_each_part_of_db_qualified_view_mv_and_dictionary_names() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mig_qual_inv_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let post_json = |path: &str, body: &str| {
            handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: path.into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: body.as_bytes().to_vec(),
                },
            )
        };
        let view_exists = |name: &str| {
            db.list_materialized_views()
                .unwrap()
                .iter()
                .any(|mv| mv.name == name)
        };

        // 1. A qualified name is kept as one joined `db.name` string. The inverse quotes each part
        //    on its own and parses back to that joined name; a single quoted `db.name` does not
        //    parse as DROP at all.
        for (sql, expected, joined) in [
            (
                "CREATE VIEW default.v_cls AS SELECT count() AS n FROM spans",
                "DROP VIEW IF EXISTS `default`.`v_cls`",
                "default.v_cls",
            ),
            (
                "CREATE MATERIALIZED VIEW default.mv_cls AS SELECT count(*) AS n FROM spans",
                "DROP MATERIALIZED VIEW IF EXISTS `default`.`mv_cls`",
                "default.mv_cls",
            ),
            (
                "CREATE MATERIALIZED VIEW default.chmv_cls ENGINE = AggregatingMergeTree() ORDER BY model AS SELECT model, countState() AS c FROM spans GROUP BY model",
                "DROP MATERIALIZED VIEW IF EXISTS `default`.`chmv_cls`",
                "default.chmv_cls",
            ),
            (
                "CREATE DICTIONARY default.d_cls (id String, label String DEFAULT '') PRIMARY KEY id LAYOUT(HASHED())",
                "DROP DICTIONARY IF EXISTS `default`.`d_cls`",
                "default.d_cls",
            ),
        ] {
            let stmt = crate::query::parser::parse_query(sql).unwrap();
            let (inverse, irreversible) = classify_migration_stmt_before_exec(&db, &stmt);
            assert!(!irreversible, "{sql}");
            assert_eq!(inverse.as_deref(), Some(expected), "{sql}");
            match crate::query::parser::parse_query(expected) {
                Ok(crate::query::ast::Statement::DropMaterializedView { name, if_exists })
                | Ok(crate::query::ast::Statement::DropDictionary { name, if_exists }) => {
                    assert!(if_exists, "{expected}");
                    assert_eq!(name, joined, "{expected}");
                }
                other => panic!("inverse must parse as a DROP: {expected}: {other:?}"),
            }
        }
        assert!(crate::query::parser::parse_query("DROP VIEW IF EXISTS `default.v_cls`").is_err());

        // 2. Record, then roll back through the endpoint: the qualified view and the legacy
        //    materialized view are dropped and the record is removed.
        let rec_resp = post_json(
            "/api/v1/admin/migrations/record",
            r#"{"version":"20261214_q3","name":"qualified_views","statements":["CREATE VIEW default.v_mig AS SELECT count() AS n FROM spans","CREATE MATERIALIZED VIEW default.mv_mig AS SELECT count(*) AS n FROM spans"]}"#,
        );
        assert_eq!(
            rec_resp.status,
            200,
            "{}",
            String::from_utf8_lossy(&rec_resp.body)
        );
        let rec_json = json::parse(std::str::from_utf8(&rec_resp.body).unwrap()).unwrap();
        assert_eq!(
            rec_json.get("has_irreversible").and_then(|v| v.as_bool()),
            Some(false)
        );
        let inverses = rec_json
            .get("created_inverses")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(
            inverses,
            &vec![
                JsonValue::String("DROP MATERIALIZED VIEW IF EXISTS `default`.`mv_mig`".into()),
                JsonValue::String("DROP VIEW IF EXISTS `default`.`v_mig`".into()),
            ]
        );
        assert!(view_exists("v_mig"), "binding stores the view as v_mig");
        assert!(view_exists("mv_mig"), "binding stores the view as mv_mig");

        let rb_body = format!(
            r#"{{"version":"20261214_q3","inverse_sqls":{}}}"#,
            JsonValue::Array(inverses.to_vec()).to_canonical_string()
        );
        let rb_resp = post_json("/api/v1/admin/migrations/rollback", &rb_body);
        assert_eq!(
            rb_resp.status,
            200,
            "{}",
            String::from_utf8_lossy(&rb_resp.body)
        );
        let rb_json = json::parse(std::str::from_utf8(&rb_resp.body).unwrap()).unwrap();
        assert_eq!(rb_json.get("removed").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(rb_json.get("inverse_executed").and_then(|v| v.as_i64()), Some(2));
        assert!(db.migrations().get_applied("20261214_q3").unwrap().is_none());
        assert!(!view_exists("v_mig"));
        assert!(!view_exists("mv_mig"));

        // 3. A qualified CREATE over an existing view is not new: no inverse may drop it, and
        //    OR REPLACE keeps the applied record.
        db.query("CREATE VIEW keep_v AS SELECT count() AS n FROM spans")
            .unwrap();
        let ine_resp = post_json(
            "/api/v1/admin/migrations/record",
            r#"{"version":"20261214_q4","name":"qualified_ine","statements":["CREATE VIEW IF NOT EXISTS default.keep_v AS SELECT count() AS n FROM spans"]}"#,
        );
        assert_eq!(
            ine_resp.status,
            200,
            "{}",
            String::from_utf8_lossy(&ine_resp.body)
        );
        let ine_json = json::parse(std::str::from_utf8(&ine_resp.body).unwrap()).unwrap();
        assert_eq!(
            ine_json.get("has_irreversible").and_then(|v| v.as_bool()),
            Some(false)
        );
        let ine_inverses = ine_json
            .get("created_inverses")
            .and_then(|v| v.as_array())
            .unwrap();
        assert!(
            ine_inverses.is_empty(),
            "pre-existing view must never appear in created_inverses: {ine_inverses:?}"
        );
        let repl_resp = post_json(
            "/api/v1/admin/migrations/record",
            r#"{"version":"20261214_q5","name":"qualified_replace","statements":["CREATE OR REPLACE VIEW default.keep_v AS SELECT count() AS m FROM spans"]}"#,
        );
        assert_eq!(
            repl_resp.status,
            200,
            "{}",
            String::from_utf8_lossy(&repl_resp.body)
        );
        let repl_json = json::parse(std::str::from_utf8(&repl_resp.body).unwrap()).unwrap();
        assert_eq!(
            repl_json.get("has_irreversible").and_then(|v| v.as_bool()),
            Some(true)
        );
        let repl_inverses = repl_json
            .get("created_inverses")
            .and_then(|v| v.as_array())
            .unwrap();
        assert!(
            repl_inverses.is_empty(),
            "replaced view must never appear in created_inverses: {repl_inverses:?}"
        );
        assert!(view_exists("keep_v"));

        // 4. A mid-batch failure drops the qualified view created earlier in the same batch.
        let fail_resp = post_json(
            "/api/v1/admin/migrations/record",
            r#"{"version":"20261214_q6","name":"qualified_partial_fail","statements":["CREATE VIEW default.v_mid AS SELECT count() AS n FROM spans","INSERT INTO nonexistent_tbl VALUES (1)"]}"#,
        );
        assert_ne!(fail_resp.status, 200);
        let fail_json = json::parse(std::str::from_utf8(&fail_resp.body).unwrap()).unwrap();
        let mid_created = fail_json
            .get("created_inverses")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(
            mid_created,
            &vec![JsonValue::String("DROP VIEW IF EXISTS `default`.`v_mid`".into())]
        );
        let mid_rolled_back = fail_json
            .get("rolled_back_inverses")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(
            mid_rolled_back,
            &vec![JsonValue::String("DROP VIEW IF EXISTS `default`.`v_mid`".into())],
            "the qualified view's inverse must run in the automatic mid-batch rollback"
        );
        assert!(!view_exists("v_mid"));
        assert!(view_exists("keep_v"));

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_migration_record_marks_legacy_mv_replacement_irreversible() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mig_mv_replace_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE MATERIALIZED VIEW mv_replace AS SELECT count(*) AS n FROM spans")
            .unwrap();

        let rec_resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/admin/migrations/record".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: br#"{"version":"20261214_mv","name":"mv","statements":["CREATE MATERIALIZED VIEW mv_replace AS SELECT count(*) AS m FROM spans"]}"#.to_vec(),
            },
        );
        assert_eq!(
            rec_resp.status,
            200,
            "{}",
            String::from_utf8_lossy(&rec_resp.body)
        );
        let rec_json = json::parse(std::str::from_utf8(&rec_resp.body).unwrap()).unwrap();
        assert_eq!(
            rec_json.get("has_irreversible").and_then(|v| v.as_bool()),
            Some(true)
        );
        let inverses = rec_json
            .get("created_inverses")
            .and_then(|v| v.as_array())
            .unwrap();
        assert!(inverses.is_empty(), "unexpected inverses: {inverses:?}");

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_migration_record_marks_legacy_create_table_over_existing_irreversible() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mig_legacy_tbl_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let post_record = |body: &str| {
            let resp = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/admin/migrations/record".into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: body.as_bytes().to_vec(),
                },
            );
            assert_eq!(
                resp.status,
                200,
                "{}",
                String::from_utf8_lossy(&resp.body)
            );
            json::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap()
        };

        // Control: a legacy CREATE TABLE (no ENGINE) of a brand-new table is reversible and
        // reports its DROP inverse.
        let new_json = post_record(
            r#"{"version":"20261214_lt1","name":"legacy_new","statements":["CREATE TABLE legacy_new (id INT)"]}"#,
        );
        assert_eq!(
            new_json.get("has_irreversible").and_then(|v| v.as_bool()),
            Some(false)
        );
        let new_inverses = new_json
            .get("created_inverses")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(
            new_inverses,
            &vec![JsonValue::String("DROP TABLE IF EXISTS `legacy_new`".into())]
        );

        // A legacy CREATE TABLE over an existing table replaces it, so it has no inverse and the
        // migration is irreversible: the coordinator must keep its applied record.
        db.query("CREATE TABLE legacy_keep (id INT, val INT)")
            .unwrap();
        db.query("INSERT INTO legacy_keep VALUES (1, 10)").unwrap();
        let rec_json = post_record(
            r#"{"version":"20261214_lt2","name":"legacy_replace","statements":["CREATE TABLE legacy_keep (id INT)"]}"#,
        );
        assert_eq!(
            rec_json.get("has_irreversible").and_then(|v| v.as_bool()),
            Some(true),
            "legacy CREATE TABLE over an existing table must be irreversible: {}",
            rec_json.to_canonical_string()
        );
        let inverses = rec_json
            .get("created_inverses")
            .and_then(|v| v.as_array())
            .unwrap();
        assert!(inverses.is_empty(), "unexpected inverses: {inverses:?}");
        assert!(db.migrations().get_applied("20261214_lt2").unwrap().is_some());

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_query_error_response_maps_node_local_errors_to_500_and_sets_error_class() {
        use crate::error::DbError;
        let header_val = |resp: &HttpResponse, key: &str| -> Option<String> {
            resp.extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v.clone())
        };

        let cases: [(DbError, u16, &str); 11] = [
            (DbError::Io(std::io::Error::other("ENOSPC")), 500, "io"),
            (DbError::Storage("disk write failed".into()), 500, "storage"),
            (DbError::Corruption("crc mismatch".into()), 500, "corruption"),
            (DbError::LockPoisoned("poison".into()), 500, "lock_poisoned"),
            (DbError::Http("upstream failed".into()), 502, "upstream_http"),
            (DbError::Timeout("deadline exceeded".into()), 504, "timeout"),
            (DbError::ResourceExhausted("memory".into()), 429, "resource_exhausted"),
            (DbError::PermissionDenied("denied".into()), 403, "permission_denied"),
            (DbError::NotFound("table missing".into()), 400, "not_found"),
            (DbError::QueryParse("syntax error".into()), 400, "deterministic_client"),
            (DbError::InvalidArgument("bad arg".into()), 400, "deterministic_client"),
        ];
        for (err, expected_status, expected_class) in cases {
            let resp = query_error_response(&err);
            assert_eq!(
                resp.status, expected_status,
                "wrong HTTP status for {err:?}"
            );
            assert_eq!(
                header_val(&resp, "X-TrajectDB-Error-Class").as_deref(),
                Some(expected_class),
                "wrong X-TrajectDB-Error-Class for {err:?}"
            );
        }

        // End-to-end check on POST /api/v1/query for syntax error, missing table, and storage failure.
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_query_err_class_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let post_sql = |sql: &str| {
            handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: format!(r#"{{"query":"{sql}"}}"#).into_bytes(),
                },
            )
        };
        let r_syn = post_sql("SELEC 1");
        assert_eq!(r_syn.status, 400);
        assert_eq!(
            header_val(&r_syn, "X-TrajectDB-Error-Class").as_deref(),
            Some("deterministic_client")
        );
        let r_nf = post_sql("DELETE FROM missing_table_xyz WHERE id = 1");
        assert_eq!(r_nf.status, 400);
        assert_eq!(
            header_val(&r_nf, "X-TrajectDB-Error-Class").as_deref(),
            Some("not_found")
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A DLPack ring path outside the allowed directory is still rejected, and the 400 message
    /// now names both ways to get a usable location instead of only the confinement failure.
    #[test]
    fn dlpack_ring_path_rejection_names_relative_path_and_copy_allowed_dir() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_dlpack_hint_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let principal = AuthenticatedPrincipal {
            actor: "admin".into(),
            resolved_role: None,
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: false,
            auth_method: "test",
            forwarding_credential: None,
        };
        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let outside = elsewhere.join("ring.shm");
        let err = validate_dlpack_ring_path(&db, outside.to_str().unwrap(), &principal, "default")
            .expect_err("a ring path outside the DLPack directory must be rejected");
        assert!(err.contains("outside allowed"), "{err}");
        assert!(err.contains("relative ring_path"), "{err}");
        assert!(err.contains("--copy-allowed-dir"), "{err}");
        assert!(!outside.exists(), "a rejected ring path must not be created");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Windows accepts a backslash ring path only as a relative path or an absolute drive path.
    #[cfg(windows)]
    #[test]
    fn windows_ring_path_form_rejects_shares_devices_and_streams() {
        for ok in ["ring.shm", r"rings\ring.shm", r"C:\rings\ring.shm", "C:/rings/ring.shm"] {
            assert!(check_windows_ring_path_form(ok).is_ok(), "{ok}");
        }
        for bad in [
            r"\\server\share\ring.shm",
            "//server/share/ring.shm",
            r"\\?\C:\rings\ring.shm",
            r"\\.\pipe\ring",
            "C:ring.shm",
            r"\rings\ring.shm",
            r"C:\rings\ring.shm:stream",
            "ring.shm:stream",
            r"rings\ring.shm.",
            r"rings \ring.shm",
            r"rings\NUL",
            r"rings\com1.shm",
        ] {
            assert!(check_windows_ring_path_form(bad).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod web_ui_tests {
    use super::WEB_UI_HTML;

    /// Values interpolated into inline event handlers (trace ids, attribute keys, search
    /// terms) come from stored data. The browser decodes HTML entities before compiling the
    /// handler, so each one must go through `jsArg` (JSON string literal, then HTML-escaped).
    #[test]
    fn inline_handlers_encode_interpolated_values_with_js_arg() {
        let mut handlers_with_values = 0;
        for (lineno, line) in WEB_UI_HTML.lines().enumerate() {
            let mut rest = line;
            while let Some(pos) = rest.find(" on") {
                let after = &rest[pos + 3..];
                let name_len = after.bytes().take_while(|b| b.is_ascii_lowercase()).count();
                let Some(value_start) = after[name_len..].strip_prefix("=\"") else {
                    rest = after;
                    continue;
                };
                let end = value_start.find('"').unwrap_or(value_start.len());
                let value = &value_start[..end];
                let mut tail = value;
                while let Some(p) = tail.find("${") {
                    assert!(
                        tail[p..].starts_with("${jsArg("),
                        "web_ui.html line {}: inline handler interpolates a value without jsArg: {value}",
                        lineno + 1
                    );
                    handlers_with_values += 1;
                    tail = &tail[p + 2..];
                }
                rest = &value_start[end..];
            }
        }
        if handlers_with_values == 0 {
            assert!(
                WEB_UI_HTML.contains("addEventListener('click'"),
                "expected CSP-safe delegated click listeners when inline handlers are absent"
            );
        } else {
            assert!(
                handlers_with_values >= 5,
                "expected the data-driven inline handlers to be checked"
            );
            assert!(WEB_UI_HTML.contains("function jsArg(s)"));
        }
    }
}
