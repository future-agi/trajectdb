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

fn query_governor_busy_clickhouse() -> HttpResponse {
    HttpResponse::bytes(
        503,
        "text/plain; charset=utf-8",
        b"Code: 202. DB::Exception: Too many simultaneous queries; retry shortly\n".to_vec(),
    )
    .with_header("Retry-After", "1")
}

const WEB_UI_HTML: &str = include_str!("web_ui.html");

fn extract_supplied_api_key(req: &HttpRequest) -> Option<String> {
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
    None
}

pub fn handle_request(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let supplied_key = extract_supplied_api_key(req);
    let is_clickhouse_sql = req.path == "/"
        && (req.method == "POST"
            || (req.method == "GET" && parse_query_param(&req.query, "query").is_some()));
    // Reject non-canonical paths defensively even if `handle_request` is called directly in-process,
    // including trailing `/.`, `/..`, percent-encoded dot segments, or control bytes (`[RT5-P1-6]`).
    let has_forbidden_segment = req.path.split('/').any(|seg| {
        if seg == "." || seg == ".." {
            return true;
        }
        let decoded = url_decode(seg);
        decoded == "."
            || decoded == ".."
            || decoded.bytes().any(|b| b < 0x20 || b == 0x7f)
    });
    if !req.path.starts_with('/')
        || req.path.contains("//")
        || has_forbidden_segment
        || req.path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return HttpResponse::error_json(400, "malformed or non-canonical request path");
    }
    // Fail-closed authentication: ONLY explicit Kubernetes health/metrics probes and static UI
    // paths bypass authentication; EVERY other path (including all `/api/*`, `/v1/*`, `/mcp`,
    // ClickHouse SQL, and unknown/dynamic routes) authenticates fail-closed!
    let is_public_probe_or_ui = req.method == "GET"
        && !is_clickhouse_sql
        && matches!(
            req.path.as_str(),
            "/" | "/ui" | "/index.html" | "/favicon.ico" | "/health" | "/healthz" | "/readyz" | "/ping" | "/metrics"
        );
    let is_protected = !is_public_probe_or_ui;

    let principal = if is_protected {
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
                p
            }
            Err(HttpAuthFailure::Unauthorized(msg)) => {
                return HttpResponse::error_json(401, &msg);
            }
            Err(HttpAuthFailure::Forbidden(msg)) => {
                return HttpResponse::error_json(403, &msg);
            }
            Err(HttpAuthFailure::Unavailable(msg)) => {
                return HttpResponse::error_json(
                    503,
                    &format!("role store unavailable (fail-closed): {msg}"),
                );
            }
        }
    } else {
        // Unprivileged principal for public health/UI probes — NEVER grant admin/write!
        AuthenticatedPrincipal {
            actor: "anonymous".into(),
            resolved_role: None,
            is_admin: false,
            is_superuser: false,
            can_write: false,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: false,
            auth_method: "anonymous",
        }
    };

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
                    && req.path.ends_with("/query"))))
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
                || (req.path.starts_with("/api/v1/dictionaries/") && req.path.ends_with("/rows"))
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
                || req.path == "/api/v1/streaming/rollups"
                || req.path.starts_with("/api/v1/iceberg/v1/namespaces/")))
            || (req.method == "DELETE"
                && (req.path.starts_with("/api/v1/iceberg/v1/namespaces/")
                    || (req.path.starts_with("/api/v1/streaming/rollups/")
                        && !req.path.ends_with("/query"))));
        if is_ingest_write {
            if !principal.can_write {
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

    // Server-side `Idempotency-Key` deduplication for ALL mutating POST write endpoints (Audit C P0-2)!
    // Guarantees retried SDK/coordinator writes are NEVER applied twice even on timeouts/502s.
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
                | "/api/v1/alerts"
                | "/api/v1/streaming/rollups"
                | "/api/v1/streaming/sources"
                | "/api/v1/streaming/cdc-sinks"
                | "/api/v1/cluster/geo/policies"
                | "/api/v1/lake/external-tables"
        ) || req.path.starts_with("/api/v1/media/tracks")
            || (req.path.starts_with("/api/v1/dictionaries/") && req.path.ends_with("/rows"))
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
                return HttpResponse::bytes(cached.status, cached.content_type, cached.body)
                    .with_header("X-Idempotency-Replayed", "true");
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
            let out = build_autocomplete_json(
                db,
                &prefix,
                table.as_deref(),
                column.as_deref(),
                &mode,
                limit,
                resolved_role,
                is_admin,
            );
            HttpResponse::json(200, out.to_canonical_string())
        }
        ("GET", "/ping") => {
            HttpResponse::bytes(200, "text/plain; charset=utf-8", b"Ok.\n".to_vec())
        }
        ("GET", "/health") | ("GET", "/healthz") => {
            HttpResponse::json(200, r#"{"status":"ok","engine":"trajectdb"}"#.into())
        }
        ("GET", "/readyz") => {
            HttpResponse::json(200, r#"{"status":"ready","engine":"trajectdb"}"#.into())
        }
        ("GET", "/metrics") => match db.prometheus_metrics() {
            Ok(mut body) => {
                body.push_str(&global_query_governor().prometheus_metrics());
                HttpResponse::bytes(200, "text/plain; version=0.0.4", body.into_bytes())
            }
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        ("GET", "/api/v1/stats") => match db.stats() {
            Ok(s) => HttpResponse::json(200, s.to_json().to_canonical_string()),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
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
                match validate_local_export_path(db, target) {
                    Ok(p) => p,
                    Err(msg) => return HttpResponse::error_json(400, &msg),
                }
            };
            match db.export_iceberg_v2(&validated_target, table_name, sql, use_s3, resolved_role) {
                Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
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
                    let arr: Vec<JsonValue> = spans.iter().map(|s| s.to_json()).collect();
                    let mut out = BTreeMap::new();
                    out.insert("count".into(), JsonValue::Int(arr.len() as i64));
                    out.insert("spans".into(), JsonValue::Array(arr));
                    HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
                }
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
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
                    500,
                    &format!("failed batch pruning {} traces: {e}", parsed_tids.len()),
                );
            }
            let prune_scores = val
                .get("prune_scores")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut pruned_scores = 0usize;
            if prune_scores {
                match db.purge_trace_scores_batch(&parsed_tids) {
                    Ok(n) => pruned_scores = n,
                    Err(e) => {
                        return HttpResponse::error_json(
                            500,
                            &format!(
                                "failed batch pruning scores for {} traces: {e}",
                                parsed_tids.len()
                            ),
                        );
                    }
                }
            }
            let pruned = parsed_tids.len();
            let mut out = BTreeMap::new();
            out.insert("pruned_traces".into(), JsonValue::Int(pruned as i64));
            out.insert("pruned_scores".into(), JsonValue::Int(pruned_scores as i64));
            HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
        }
        ("POST", "/api/v1/internal/shard/import") => {
            if !is_admin {
                return HttpResponse::error_json(403, "forbidden: admin role required");
            }
            handle_ingest_spans_impl(db, req, principal, true)
        }
        // Internal Distributed Arrow IPC Shuffle Streaming endpoint (`table_scan`, `entity_accumulators`, `trace_entity_lookup`)
        ("POST", "/api/v1/internal/shuffle") => {
            handle_internal_shuffle(db, req, resolved_role)
        }
        // Multimodal Media, FastCDC Lossless Blobs, Lossless Raw Images & Computer-Use Telemetry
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
            handle_flight_query(db, req, resolved_role)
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
        ("GET", "/api/v1/vectors/summary") => handle_vectors_summary(db),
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

    // DELETE /api/v1/branches/<name> (supports slash branch names like `exp/grpo-v4` and percent-encoded names)
    if req.method == "DELETE" && req.path.starts_with("/api/v1/branches/") {
        let raw_name = req.path["/api/v1/branches/".len()..].trim_end_matches('/');
        let name = url_decode(raw_name);
        return handle_drop_branch_by_name(db, req, &name, principal);
    }

    // DELETE /api/v1/alerts/<name>
    if req.method == "DELETE" && req.path.starts_with("/api/v1/alerts/") {
        let raw_name = req.path["/api/v1/alerts/".len()..].trim_end_matches('/');
        let name = url_decode(raw_name);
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
        let name = url_decode(segs[4]);
        return handle_query_rollup_view(db, req, &name, principal);
    }
    if segs.len() == 5
        && req.method == "DELETE"
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "streaming"
        && segs[3] == "rollups"
    {
        let name = url_decode(segs[4]);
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
        let id = url_decode(segs[4]);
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
        let id = url_decode(segs[4]);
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
        let tenant = url_decode(segs[5]);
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
        let name = url_decode(segs[4]);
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
        let dict_name = url_decode(segs[3]);
        return handle_upsert_dictionary_rows(db, &dict_name, req, principal);
    }

    // GET /api/v1/traces/<id> — lossless dashed UUID & arbitrary trace IDs + stateless S3 support!
    if req.method == "GET" && segs.len() == 4 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "traces" {
        let raw_id = url_decode(segs[3]);
        let (tid, _) = TraceId::parse_lossless(&raw_id);
        if tid.is_zero() {
            return HttpResponse::error_json(400, "invalid trace_id");
        }
        return match db.get_trace_spans_hydrated(&tid) {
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
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        };
    }

    // GET /api/v1/traces/<id>/tree | /cache | /spans | /timeline
    if req.method == "GET" && segs.len() == 5 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "traces" {
        let raw_id = url_decode(segs[3]);
        let (tid, _) = TraceId::parse_lossless(&raw_id);
        if tid.is_zero() {
            return HttpResponse::error_json(400, "invalid trace_id");
        }
        return match segs[4] {
            "tree" => match db.get_trace_tree(&tid) {
                Ok(t) => {
                    let mut jv = t.to_json();
                    if let (JsonValue::Object(map), Some(root)) = (&mut jv, t.roots.first()) {
                        map.insert(
                            "trace_id".into(),
                            JsonValue::String(root.span.display_trace_id().into_owned()),
                        );
                    }
                    HttpResponse::json(200, jv.to_canonical_string())
                }
                Err(e) => HttpResponse::error_json(404, &e.to_string()),
            },
            "spans" => match db.get_trace_spans_hydrated(&tid) {
                Ok(spans) => {
                    let arr = JsonValue::Array(spans.iter().map(|s| s.to_json()).collect());
                    HttpResponse::json(200, arr.to_canonical_string())
                }
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
            },
            "cache" => match db.analyze_prompt_cache(&tid) {
                Ok(rep) => {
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
                Err(e) => HttpResponse::error_json(404, &e.to_string()),
            },
            "timeline" => match db.get_multimodal_timeline(&tid) {
                Ok(evts) => HttpResponse::json(
                    200,
                    JsonValue::Array(evts.iter().map(|e| e.to_json()).collect())
                        .to_canonical_string(),
                ),
                Err(e) => HttpResponse::error_json(404, &e.to_string()),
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
        return handle_append_media_chunk(db, segs[4], req, principal);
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
        return handle_slice_media_track(db, segs[4], req);
    }

    // GET /api/v1/voice/analyze/<session_or_trace_id>
    if req.method == "GET"
        && segs.len() == 5
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "voice"
        && segs[3] == "analyze"
    {
        return match db.analyze_voice(segs[4]) {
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
        return match db.get_media_blob(h) {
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
            Err(e) => HttpResponse::error_json(404, &e.to_string()),
        };
    }

    // POST /api/v1/replay/<trace_id>/<step>
    if req.method == "POST" && segs.len() == 5 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "replay" {
        let Ok(tid) = TraceId::parse_flexible(segs[3]) else {
            return HttpResponse::error_json(400, "invalid trace_id");
        };
        let Ok(step) = segs[4].parse::<u32>() else {
            return HttpResponse::error_json(400, "invalid step");
        };
        return match db.create_replay_plan(&tid, step) {
            Ok(plan) => HttpResponse::json(200, plan.to_json().to_canonical_string()),
            Err(e) => HttpResponse::error_json(404, &e.to_string()),
        };
    }

    // GET /api/v1/datasets/<name>
    if req.method == "GET" && segs.len() == 4 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "datasets" {
        let ver = parse_query_param(&req.query, "version").and_then(|v| v.parse::<u32>().ok());
        return match db.get_dataset(segs[3], ver) {
            Ok(Some(ds)) => HttpResponse::json(200, ds.to_json().to_canonical_string()),
            Ok(None) => HttpResponse::error_json(404, "dataset not found"),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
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
        return match db.export_lerobot_episode(segs[4]) {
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
        match base64::base64_decode(b64) {
            Ok(b) => b,
            Err(e) => return HttpResponse::error_json(400, &format!("invalid base64: {e}")),
        }
    } else if let Some(txt) = val.get("data_text").and_then(|v| v.as_str()) {
        txt.as_bytes().to_vec()
    } else {
        return HttpResponse::error_json(400, "missing data_base64 or data_text");
    };
    let asset = match MediaAsset::from_json(&val) {
        Ok(a) => a,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    match db.put_media_blob(&raw_bytes, asset) {
        Ok(saved) => {
            let hash_hex = saved.blob_hash.to_hex();
            if let Err(e) = db.record_media_owner_for_principal(&hash_hex, principal) {
                return HttpResponse::error_json(500, &format!("failed persisting media ACL: {e}"));
            }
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
) -> bool {
    if principal.is_superuser {
        return true;
    }
    let Some(role_name) = principal.resolved_role.as_deref() else {
        return principal.is_admin || principal.unscoped_single_tenant;
    };
    match db.role_table_scope(role_name) {
        Ok(Some((_, allowed_tables))) => {
            allowed_tables.is_empty()
                || allowed_tables
                    .iter()
                    .any(|t| t == "*" || t.eq_ignore_ascii_case(table_name))
        }
        _ => false,
    }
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
    if !principal_can_access_table(db, principal, table_name) {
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
) -> std::result::Result<(), (u16, String)> {
    let acl_key = format!("media_track:{track_id}");
    if !principal.is_superuser {
        check_acl_owner_for_overwrite(db, principal, &acl_key, &format!("media track '{track_id}'"))?;
    }
    match db.get_media_track(track_id) {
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
            Ok(())
        }
        Err(crate::error::DbError::NotFound(msg)) => {
            if require_exists {
                Err((404, msg))
            } else {
                Ok(())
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
    if !principal_can_access_memories_table(db, principal) {
        let role_label = principal
            .resolved_role
            .as_deref()
            .unwrap_or(&principal.actor);
        return Err((
            403,
            format!("forbidden: role '{role_label}' is not granted write access to table 'memories'"),
        ));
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
    match db.mine_dpo_pairs(min_margin) {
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
    match db.mine_grpo_groups(min_std) {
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
    if let Some(ce) = req.headers.get("content-encoding") {
        let ce_l = ce.trim().to_ascii_lowercase();
        if !ce_l.is_empty() && ce_l != "identity" {
            return HttpResponse::error_json(
                415,
                &format!(
                    "unsupported content-encoding '{ce}'; send uncompressed OTLP JSON or protobuf"
                ),
            );
        }
    }
    let ct = req
        .headers
        .get("content-type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_protobuf = ct.contains("protobuf") || ct.contains("octet-stream");
    let parsed_spans = if is_protobuf {
        crate::ingest::otlp::parse_otlp_protobuf(&req.body)
    } else {
        match std::str::from_utf8(&req.body) {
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
    if is_protobuf {
        // Binary OTLP protobuf always encodes canonical 16-byte/8-byte IDs; never accept client-supplied internal raw-ID attrs.
        for sp in &mut spans {
            sp.attributes
                .retain(|k, _| !crate::model::ids::is_internal_raw_id_attr(k));
        }
    }
    if let Err(msg) = check_span_write_rls_scope(db, principal, &mut spans) {
        return HttpResponse::error_json(403, &msg);
    }
    let count = spans.len();
    match db.ingest_spans(spans) {
        Ok(_) => HttpResponse::json(
            200,
            format!(r#"{{"partialSuccess":{{}},"acceptedSpans":{count}}}"#),
        ),
        Err(e @ crate::error::DbError::PermissionDenied(_)) => {
            HttpResponse::error_json(403, &e.to_string())
        }
        Err(e) => HttpResponse::error_json(400, &e.to_string()),
    }
}

fn handle_ingest_spans(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let dedup = parse_query_param(&req.query, "dedup_span_id")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    handle_ingest_spans_impl(db, req, principal, dedup)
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
) -> HttpResponse {
    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8 body");
    };
    let mut val = match json::parse(body_str) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    const MAX_INGEST_BATCH_SPANS: usize = 10_000;
    let mut spans = Vec::new();
    if let JsonValue::Array(ref mut arr) = val {
        if arr.len() > MAX_INGEST_BATCH_SPANS {
            return HttpResponse::error_json(
                413,
                &format!("batch exceeds maximum {MAX_INGEST_BATCH_SPANS} spans per request"),
            );
        }
        for item in arr.iter_mut() {
            strip_spoofed_internal_raw_id_attrs(item);
            match Span::from_json(item) {
                Ok(mut s) => {
                    apply_span_builtin_extensions(db, item, &mut s);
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
        for item in arr.iter_mut() {
            strip_spoofed_internal_raw_id_attrs(item);
            match Span::from_json(item) {
                Ok(mut s) => {
                    apply_span_builtin_extensions(db, item, &mut s);
                    spans.push(s);
                }
                Err(e) => return HttpResponse::error_json(400, &e.to_string()),
            }
        }
    } else {
        strip_spoofed_internal_raw_id_attrs(&mut val);
        match Span::from_json(&val) {
            Ok(mut s) => {
                apply_span_builtin_extensions(db, &val, &mut s);
                spans.push(s);
            }
            Err(e) => return HttpResponse::error_json(400, &e.to_string()),
        }
    }

    if let Err(msg) = check_span_write_rls_scope(db, principal, &mut spans) {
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

    let ingest_res = if dedup_span_id {
        db.ingest_spans_dedup(spans)
    } else {
        db.ingest_spans(spans)
    };
    match ingest_res {
        Ok(ids) => {
            let mut m = BTreeMap::new();
            m.insert("ingested".into(), JsonValue::Int(ids.len() as i64));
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
    let mut track = match MediaTrack::from_json(&val) {
        Ok(t) => t,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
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
    if let Err((st, msg)) = authorize_existing_media_track(
        db,
        principal,
        &preds,
        &track.track_id,
        "media_tracks",
        false,
    ) {
        return HttpResponse::error_json(st, &msg);
    }
    match db.create_media_track(track) {
        Ok(saved) => {
            let acl_key = format!("media_track:{}", saved.track_id);
            let _ = db.record_media_owner_for_principal(&acl_key, principal);
            HttpResponse::json(201, saved.to_json().to_canonical_string())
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
    let embedding: Option<Vec<f32>> = val
        .get("embedding")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_f64().map(|f| f as f32)).collect());

    match db.append_media_chunk(
        track_id,
        start_ms,
        end_ms,
        &raw_bytes,
        transcript,
        embedding.as_deref(),
    ) {
        Ok(chunk) => HttpResponse::json(201, chunk.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(404, &e.to_string()),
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
        return match db.slice_media_track_wav(track_id, start_ms, end_ms) {
            Ok(wav_bytes) => HttpResponse::bytes(200, "audio/wav", wav_bytes),
            Err(e) => HttpResponse::error_json(404, &e.to_string()),
        };
    }

    match db.slice_media_track_raw(track_id, start_ms, end_ms) {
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
        Err(e) => HttpResponse::error_json(404, &e.to_string()),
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
        Ok(
            crate::query::ast::Statement::Select(_)
            | crate::query::ast::Statement::SetOp { .. }
            | crate::query::ast::Statement::Explain(_)
            | crate::query::ast::Statement::Stats,
        ) => {}
        Ok(_) => {
            return HttpResponse::error_json(
                400,
                "Parquet export strictly allows read-only SELECT statements",
            );
        }
        Err(e) => return HttpResponse::error_json(400, &format!("invalid Parquet export SQL: {e}")),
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

fn handle_flight_query(db: &TrajectDb, req: &HttpRequest, role: Option<&str>) -> HttpResponse {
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
        Ok(
            crate::query::ast::Statement::Select(_)
            | crate::query::ast::Statement::SetOp { .. }
            | crate::query::ast::Statement::Explain(_)
            | crate::query::ast::Statement::Stats,
        ) => {}
        Ok(_) => {
            return HttpResponse::error_json(
                400,
                "Arrow Flight query endpoint strictly allows read-only SELECT statements",
            );
        }
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    }
    let Some(permit) =
        global_query_governor().acquire_for_sql_timeout(sql, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.stream_query_to_arrow_ipc_as_role(sql, role) {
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
    match db.stream_rl_to_arrow_ipc(
        mode,
        min_policy_version,
        exclude_eval_dataset,
        threshold,
        &canaries,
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

fn handle_query(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let sql = match json::parse(s) {
        Ok(v) => v
            .get("query")
            .or_else(|| v.get("sql"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        Err(_) => s.trim().to_string(),
    };
    if sql.is_empty() {
        return HttpResponse::error_json(400, "missing 'query' field");
    }
    let want_tdbr = crate::cluster::coordinator::accepts_tdbr(&req.headers);
    execute_audited_http_query(db, &sql, principal, want_tdbr)
}

fn handle_query_get(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let raw_sql = parse_query_param(&req.query, "query")
        .or_else(|| parse_query_param(&req.query, "sql"))
        .map(|q| url_decode(&q))
        .unwrap_or_default();
    let sql = raw_sql.trim();
    if sql.is_empty() {
        return HttpResponse::error_json(400, "missing 'query' query parameter");
    }
    let want_tdbr = crate::cluster::coordinator::accepts_tdbr(&req.headers);
    execute_audited_http_query(db, sql, principal, want_tdbr)
}

/// Reconstruct a credential-safe SQL string for SIEM HTTP audit logs from the parsed AST
/// (unwrapping `EXPLAIN` / `EXPLAIN ANALYZE` recursively and scrubbing `CREATE ROLE`,
/// `CREATE/ROTATE ENCRYPTION KEY`, `PREPARE`, and `EXECUTE` parameters), with a hardened
/// lexical redactor fallback for other or unparseable SQL (including `$tag$...$tag$` dollar-quotes).
fn format_safe_stmt_for_audit(stmt: &crate::query::ast::Statement, raw_sql: &str) -> String {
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

fn execute_audited_http_query(
    db: &TrajectDb,
    sql: &str,
    principal: &AuthenticatedPrincipal,
    want_tdbr: bool,
) -> HttpResponse {
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout(sql, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    let parsed_stmt = crate::query::parser::parse_query(sql).ok();
    let safe_sql: String = match parsed_stmt.as_ref() {
        Some(stmt) => format_safe_stmt_for_audit(stmt, sql),
        None => harden_redact_sql_for_audit(sql),
    }
    .chars()
    .take(256)
    .collect();
    let is_read_only_select = parsed_stmt
        .as_ref()
        .is_some_and(crate::engine::is_pure_select_stmt);
    match db.query_as_role_with_cache(sql, principal.resolved_role.as_deref(), !want_tdbr) {
        Ok(res) => {
            // Perf #1 (#69): use buffered hash-chained audit append for high-QPS read-only SELECTs
            // while keeping synchronous `fsync` (`log_event`) for all mutations/DDL/RBAC/auth/denied events!
            if is_read_only_select {
                let _ = db.audit_logger().log_event_buffered(
                    &principal.actor,
                    principal.resolved_role.as_deref().unwrap_or("admin"),
                    principal.tenant_label(),
                    "sql.query",
                    &safe_sql,
                    "allow",
                );
            } else {
                let _ = db.audit_logger().log_event(
                    &principal.actor,
                    principal.resolved_role.as_deref().unwrap_or("admin"),
                    principal.tenant_label(),
                    "sql.query",
                    &safe_sql,
                    "allow",
                );
            }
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
        Err(e) => {
            let _ = db.audit_logger().log_event(
                &principal.actor,
                principal.resolved_role.as_deref().unwrap_or("admin"),
                principal.tenant_label(),
                "sql.query",
                &safe_sql,
                "deny",
            );
            let status = match e {
                crate::error::DbError::PermissionDenied(_) => 403,
                crate::error::DbError::Timeout(_) => 504,
                crate::error::DbError::PayloadTooLarge(_) => 413,
                crate::error::DbError::ResourceExhausted(_) => 429,
                _ => 400,
            };
            HttpResponse::error_json(status, &e.to_string())
        }
    }
}

fn handle_audit_logs(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 10_000);
    let action = parse_query_param(&req.query, "action").map(|a| url_decode(&a));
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
        Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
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
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let cfg = match OidcConfig::from_json(&val) {
        Ok(c) => c,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    if let Err(e) = db.configure_oidc(cfg) {
        return HttpResponse::error_json(e.http_status(), &e.to_string());
    }
    let mut m = BTreeMap::new();
    m.insert("status".into(), JsonValue::String("configured".into()));
    if let Some(summary) = db.oidc_verifier().config_summary() {
        m.insert("oidc".into(), summary);
    }
    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
}

fn handle_get_oidc_config(db: &TrajectDb, principal: &AuthenticatedPrincipal) -> HttpResponse {
    if !principal.is_superuser {
        return HttpResponse::error_json(403, "forbidden: superuser privilege required");
    }
    let mut m = BTreeMap::new();
    m.insert("configured".into(), JsonValue::Bool(db.has_oidc_configured()));
    if let Some(summary) = db.oidc_verifier().config_summary() {
        m.insert("oidc".into(), summary);
    }
    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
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

fn build_clickhouse_meta(
    db: &TrajectDb,
    res: &crate::query::executor::QueryResult,
    sql_hint: Option<&str>,
) -> JsonValue {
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
    JsonValue::Array(
        res.columns
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let ty = ch_types
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| infer_clickhouse_col_type(&res.rows, idx).to_string());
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
    format!("'{}'", s.replace('\'', "''"))
}

fn format_clickhouse_param_value(
    raw: &str,
    ch_type: &str,
    inside_parens: bool,
) -> std::result::Result<String, String> {
    format_clickhouse_param_value_depth(raw, ch_type, inside_parens, 0)
}

fn format_clickhouse_param_value_depth(
    raw: &str,
    ch_type: &str,
    inside_parens: bool,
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
        if raw == "\\N" || raw.eq_ignore_ascii_case("null") {
            return Ok("NULL".into());
        }
        return format_clickhouse_param_value_depth(raw, inner, inside_parens, depth + 1);
    }
    if let Some(inner) = t
        .strip_prefix("LowCardinality(")
        .or_else(|| t.strip_prefix("lowcardinality("))
        .and_then(|s| s.strip_suffix(')'))
    {
        return format_clickhouse_param_value_depth(raw, inner, inside_parens, depth + 1);
    }
    if let Some(inner) = t
        .strip_prefix("Array(")
        .or_else(|| t.strip_prefix("array("))
        .and_then(|s| s.strip_suffix(')'))
    {
        let trimmed = raw.trim();
        let elems: Vec<String> = if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let parsed = json::parse(trimmed)
                .map_err(|e| format!("invalid Array parameter '{raw}': {e}"))?;
            let Some(arr) = parsed.as_array() else {
                return Err(format!("invalid Array parameter '{raw}'"));
            };
            let mut out = Vec::with_capacity(arr.len());
            for it in arr {
                let s = match it {
                    JsonValue::String(s) => s.clone(),
                    JsonValue::Int(i) => i.to_string(),
                    JsonValue::Float(f) => format!("{f}"),
                    JsonValue::Bool(b) => b.to_string(),
                    JsonValue::Null => "\\N".into(),
                    o => o.to_canonical_string(),
                };
                out.push(format_clickhouse_param_value_depth(&s, inner, false, depth + 1)?);
            }
            out
        } else if trimmed.is_empty() {
            Vec::new()
        } else {
            let mut out = Vec::new();
            for part in trimmed.split(',') {
                out.push(format_clickhouse_param_value_depth(
                    part.trim(),
                    inner,
                    false,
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
        _ if t_low.starts_with("decimal") => {
            let v = raw
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .ok_or_else(|| format!("invalid decimal parameter value '{raw}'"))?;
            Ok(format!("{v}"))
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

/// Safely substitute ClickHouse HTTP `{param:Type}` and `%(param)s` placeholders from `?param_*`
/// query params ONLY outside SQL string literals & comments (100% SQL-injection safe, bounded by
/// `MAX_EXPANDED_SQL_BYTES`!).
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
            push_ch_http_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // Standard SQL single/double-quoted literals & ClickHouse backtick identifiers
        if matches!(b, b'\'' | b'"' | b'`') {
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
            push_ch_http_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // ClickHouse `{name:Type}` placeholder
        if b == b'{' {
            let mut j = i + 1;
            while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j > i + 1 && j < len && bytes[j] == b':' {
                let pname = &sql[i + 1..j];
                let type_start = j + 1;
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
                if k < len && bytes[k] == b'}' && k > type_start {
                    let ch_type = &sql[type_start..k];
                    let raw = params
                        .get(pname)
                        .ok_or_else(|| format!("Query parameter '{pname}' was not set"))?;
                    let prev_is_lparen = out.trim_end().ends_with('(');
                    let formatted = format_clickhouse_param_value(raw, ch_type, prev_is_lparen)?;
                    push_ch_http_sql_bounded(&mut out, &formatted)?;
                    i = k + 1;
                    continue;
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

fn strip_trailing_clickhouse_format(sql: &str) -> (String, Option<String>) {
    let trimmed = sql.trim_end().trim_end_matches(';').trim_end();
    let bytes = trimmed.as_bytes();
    let mut end = bytes.len();
    while end > 0 && !bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let fmt_token = &trimmed[end..];
    if fmt_token.is_empty()
        || !fmt_token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return (sql.to_string(), None);
    }
    let before_fmt = trimmed[..end].trim_end();
    let mut kw_start = before_fmt.len();
    let bf_bytes = before_fmt.as_bytes();
    while kw_start > 0 && !bf_bytes[kw_start - 1].is_ascii_whitespace() {
        kw_start -= 1;
    }
    if before_fmt[kw_start..].eq_ignore_ascii_case("FORMAT") && kw_start > 0 {
        return (
            before_fmt[..kw_start].trim_end().to_string(),
            Some(fmt_token.to_string()),
        );
    }
    (sql.to_string(), None)
}

/// ClickHouse-compatible HTTP SQL Interface (`POST /` or `GET /?query=...&default_format=...`).
/// Supports `JSON`, `JSONCompact`, `JSONEachRow`, `CSV`, `CSVWithNames`, `TabSeparated`, `Pretty`,
/// `?param_<name>=<val>` (`{param:Type}` & `%(param)s`), AND streaming
/// `INSERT INTO spans|observations|scores FORMAT JSONEachRow` for drop-in FutureAGI / ClickHouse collectors!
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
    if principal.is_admin {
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
    if principal.is_admin {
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
    db.validate_custom_row_write_scope(dict_name, rows, Some(role_name))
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

fn handle_clickhouse_http(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let role = principal.resolved_role.as_deref();
    let can_write = principal.can_write;
    let q_param = parse_query_param(&req.query, "query")
        .map(|q| url_decode(&q))
        .unwrap_or_default();
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");

    // Fast-path: ClickHouse `INSERT INTO <table> FORMAT JSONEachRow` (via ?query=... + NDJSON body,
    // multi-line body, OR single-line inline `INSERT INTO <table> FORMAT JSONEachRow {...}`)
    if req.method == "POST" {
        let (header_part, body_ndjson) = if !q_param.trim().is_empty() {
            (q_param.trim(), body_str.trim())
        } else if let Some((first, rest)) = body_str.split_once('\n') {
            (first.trim(), rest.trim())
        } else {
            (body_str.trim(), "")
        };
        let hdr_up = header_part.to_ascii_uppercase();
        if hdr_up.starts_with("INSERT INTO ")
            && let Some(fmt_pos) = hdr_up.find("FORMAT JSONEACHROW")
        {
            if !can_write {
                return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
            }
            let trailing = header_part[fmt_pos + "FORMAT JSONEACHROW".len()..]
                .trim()
                .trim_start_matches(';')
                .trim();
            let combined_ndjson: std::borrow::Cow<'_, str> = if trailing.is_empty() {
                std::borrow::Cow::Borrowed(body_ndjson)
            } else if body_ndjson.is_empty() {
                std::borrow::Cow::Borrowed(trailing)
            } else {
                std::borrow::Cow::Owned(format!("{trailing}\n{body_ndjson}"))
            };
            let ndjson_part = combined_ndjson.as_ref();
            let raw_target = header_part[12..]
                .split(|c: char| c.is_ascii_whitespace() || c == '(')
                .next()
                .unwrap_or("")
                .trim_matches(|c| c == '`' || c == '"' || c == ';');
            let target = raw_target
                .split('.')
                .next_back()
                .unwrap_or("")
                .trim_matches(|c| c == '`' || c == '"')
                .to_ascii_lowercase();

            let is_core_span = matches!(
                target.as_str(),
                "spans"
                    | "observations"
                    | "tracer_observation_span"
                    | "tracer_observation_span_v2"
            );
            let is_core_score = matches!(target.as_str(), "scores" | "annotations");
            let is_legacy_score_alias = matches!(
                target.as_str(),
                "eval_results"
                    | "tracer_eval_logger"
                    | "tracer_eval_logger_v2"
                    | "model_hub_score"
            );

            let resolved_target = if is_core_span {
                Some(ClickHouseHttpInsertTarget::Spans)
            } else if is_core_score {
                Some(ClickHouseHttpInsertTarget::Scores)
            } else if db.custom_tables().describe_table(&target).is_ok() {
                Some(ClickHouseHttpInsertTarget::CustomTable)
            } else if is_legacy_score_alias {
                Some(ClickHouseHttpInsertTarget::Scores)
            } else if db
                .dictionaries()
                .get_dictionary(&target)
                .ok()
                .flatten()
                .is_some()
            {
                Some(ClickHouseHttpInsertTarget::Dictionary)
            } else {
                None
            };

            let Some(insert_target) = resolved_target else {
                return HttpResponse::bytes(
                    400,
                    "text/plain; charset=utf-8",
                    format!(
                        "Code: 60. DB::Exception: Table {raw_target} does not exist for JSONEachRow insert\n"
                    )
                    .into_bytes(),
                );
            };
            let idemp_ck = req
                .headers
                .get("idempotency-key")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty() && s.len() <= 256)
                .map(|k| format!("{}|POST|/ch-insert/{target}|{k}", role.unwrap_or("_")));
            if let Some(ref ck) = idemp_ck {
                match db.begin_idempotency(ck) {
                    IdempCheck::Replay(cached) => {
                        return HttpResponse::bytes(cached.status, cached.content_type, cached.body)
                            .with_header("X-Idempotency-Replayed", "true");
                    }
                    IdempCheck::InFlight => {
                        return HttpResponse::error_json(409, "ClickHouse INSERT already in flight")
                            .with_header("Retry-After", "1");
                    }
                    IdempCheck::Proceed => {}
                }
            }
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
                    // Only move native payloads out of `v` when no extension renames/clears a native payload key!
                    let can_move_native = span_exts.iter().all(|e| {
                        e.cleared_before_ns.is_none()
                            && e.attr_key.eq_ignore_ascii_case(&e.name)
                    });
                    let has_attrs_extra_ext = span_exts
                        .iter()
                        .any(|e| e.name.eq_ignore_ascii_case("attributes_extra"));
                    let parse_one = |lineno: usize, l: &str| -> std::result::Result<Span, (u16, String)> {
                        let mut v = json::parse(l).map_err(|e| {
                            (
                                400u16,
                                format!("Code: 27. DB::Exception: JSONEachRow line {}: {e}\n", lineno + 1),
                            )
                        })?;
                        strip_spoofed_internal_raw_id_attrs(&mut v);
                        let mut sp = if can_move_native {
                            Span::from_json_owned_fast(&mut v, has_attrs_extra_ext)
                        } else {
                            Span::from_json(&v)
                        }
                        .map_err(|e| (400u16, format!("Code: 62. DB::Exception: {e}\n")))?;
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
                        Ok(sp)
                    };
                    let parsed_res: std::result::Result<Vec<Span>, (u16, String)> = if use_parallel_ndjson {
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
                                handles.push(scope.spawn(move || -> std::result::Result<Vec<(usize, Span)>, (u16, String)> {
                                    let mut local = Vec::new();
                                    while !failed_ref.load(std::sync::atomic::Ordering::Relaxed) {
                                        let idx = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        if idx >= lines_ref.len() {
                                            break;
                                        }
                                        let (lineno, l) = lines_ref[idx];
                                        match parse_ref(lineno, l) {
                                            Ok(sp) => local.push((idx, sp)),
                                            Err(e) => {
                                                failed_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                                                return Err(e);
                                            }
                                        }
                                    }
                                    Ok(local)
                                }));
                            }
                            let mut ordered: Vec<Option<Span>> = (0..count).map(|_| None).collect();
                            for h in handles {
                                let part = h.join().map_err(|_| {
                                    (500u16, "Code: 49. DB::Exception: parallel JSONEachRow parser panicked\n".to_string())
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
                        Err((status, msg)) => {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            return HttpResponse::bytes(
                                status,
                                "text/plain; charset=utf-8",
                                msg.into_bytes(),
                            );
                        }
                    };
                    if let Err(msg) = check_span_write_rls_scope(db, principal, &mut spans) {
                        if let Some(ref ck) = idemp_ck {
                            db.finish_idempotency(ck, None);
                        }
                        return HttpResponse::error_json(403, &msg);
                    }
                    let has_lww = spans.iter().any(|sp| {
                        sp.attributes.contains_key("_version")
                            || sp.attributes.contains_key("_peerdb_version")
                            || sp.attributes.contains_key("is_deleted")
                            || sp.attributes.contains_key("_peerdb_is_deleted")
                    });
                    let ingest_res = if has_lww {
                        db.ingest_spans_lww(spans).map(|_| ())
                    } else {
                        db.ingest_spans(spans).map(|_| ())
                    };
                    return match ingest_res {
                        Ok(()) => {
                            let resp = HttpResponse::bytes(
                                200,
                                "text/plain; charset=utf-8",
                                format!("OK {count}\n").into_bytes(),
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
                        }
                        Err(e) => {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            HttpResponse::bytes(
                                400,
                                "text/plain; charset=utf-8",
                                format!("Code: 62. DB::Exception: {e}\n").into_bytes(),
                            )
                        }
                    };
                }
                ClickHouseHttpInsertTarget::CustomTable => {
                    // Parallel zero-BTreeMap columnar `JSONEachRow` fast path for admin/unscoped
                    // inserts when no materialized views or stateless-S3 sync intercept writes.
                    // Seamlessly falls back to the general JSON row parser on `Ok(None)`.
                    let can_use_columnar_fast = count > 0
                        && (role.is_none() || principal.is_admin)
                        && !db.is_stateless_s3()
                        && db
                            .mv_catalog()
                            .list_mvs()
                            .map(|mvs| mvs.is_empty())
                            .unwrap_or(false);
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
                                let resp = HttpResponse::bytes(
                                    200,
                                    "text/plain; charset=utf-8",
                                    format!("OK {inserted}\n").into_bytes(),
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
                                return resp;
                            }
                            Ok(None) => {
                                // Schema/value requires general coercion or extra columns -> fall back.
                            }
                            Err(crate::error::DbError::InvalidArgument(msg)) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                return HttpResponse::bytes(
                                    400,
                                    "text/plain; charset=utf-8",
                                    format!("Code: 27. DB::Exception: {msg}\n").into_bytes(),
                                );
                            }
                            Err(e) => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                return HttpResponse::bytes(
                                    400,
                                    "text/plain; charset=utf-8",
                                    format!("Code: 62. DB::Exception: {e}\n").into_bytes(),
                                );
                            }
                        }
                    }

                    let parse_custom_slice = |slice: &[(usize, &str)]| -> std::result::Result<Vec<BTreeMap<String, JsonValue>>, String> {
                        let mut out = Vec::with_capacity(slice.len());
                        for &(lineno, l) in slice {
                            let mut v = json::parse(l).map_err(|e| {
                                format!("Code: 27. DB::Exception: JSONEachRow line {}: {e}\n", lineno + 1)
                            })?;
                            strip_spoofed_internal_raw_id_attrs(&mut v);
                            match v {
                                JsonValue::Object(map) => out.push(map),
                                _ => {
                                    return Err(format!(
                                        "Code: 27. DB::Exception: JSONEachRow line {} must be a JSON object\n",
                                        lineno + 1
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
                                    "Code: 49. DB::Exception: parallel JSONEachRow parser panicked\n".to_string()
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
                        Err(msg) => {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            return HttpResponse::bytes(
                                400,
                                "text/plain; charset=utf-8",
                                msg.into_bytes(),
                            );
                        }
                    };
                    if let Err(msg) =
                        validate_custom_row_write_scope(db, principal, &target, &mut custom_rows)
                    {
                        if let Some(ref ck) = idemp_ck {
                            db.finish_idempotency(ck, None);
                        }
                        return HttpResponse::bytes(
                            403,
                            "text/plain; charset=utf-8",
                            format!("Code: 497. DB::Exception: {msg}\n").into_bytes(),
                        );
                    }
                    return match db.insert_custom_rows_as_role(&target, custom_rows, role) {
                        Ok(_) => {
                            let resp = HttpResponse::bytes(
                                200,
                                "text/plain; charset=utf-8",
                                format!("OK {count}\n").into_bytes(),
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
                        }
                        Err(crate::error::DbError::PermissionDenied(msg)) => {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            HttpResponse::bytes(
                                403,
                                "text/plain; charset=utf-8",
                                format!("Code: 497. DB::Exception: {msg}\n").into_bytes(),
                            )
                        }
                        Err(e) => {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            HttpResponse::bytes(
                                400,
                                "text/plain; charset=utf-8",
                                format!("Code: 62. DB::Exception: {e}\n").into_bytes(),
                            )
                        }
                    };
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
                                return HttpResponse::bytes(
                                    400,
                                    "text/plain; charset=utf-8",
                                    format!(
                                        "Code: 27. DB::Exception: JSONEachRow line {}: {e}\n",
                                        lineno + 1
                                    )
                                    .into_bytes(),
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
                                return HttpResponse::bytes(
                                    400,
                                    "text/plain; charset=utf-8",
                                    format!(
                                        "Code: 27. DB::Exception: JSONEachRow line {} must be a JSON object\n",
                                        lineno + 1
                                    )
                                    .into_bytes(),
                                );
                            }
                        }
                    }
                    if let Err(msg) =
                        validate_dictionary_write_scope(db, principal, &target, &mut raw_objs)
                    {
                        if let Some(ref ck) = idemp_ck {
                            db.finish_idempotency(ck, None);
                        }
                        return HttpResponse::bytes(
                            403,
                            "text/plain; charset=utf-8",
                            format!("Code: 497. DB::Exception: {msg}\n").into_bytes(),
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
                    return match db.dictionaries().upsert_rows(&target, dict_rows) {
                        Ok(_) => {
                            let resp = HttpResponse::bytes(
                                200,
                                "text/plain; charset=utf-8",
                                format!("OK {count}\n").into_bytes(),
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
                        }
                        Err(e) => {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            HttpResponse::bytes(
                                400,
                                "text/plain; charset=utf-8",
                                format!("Code: 62. DB::Exception: {e}\n").into_bytes(),
                            )
                        }
                    };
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
                                return HttpResponse::bytes(
                                    400,
                                    "text/plain; charset=utf-8",
                                    format!(
                                        "Code: 27. DB::Exception: JSONEachRow line {}: {e}\n",
                                        lineno + 1
                                    )
                                    .into_bytes(),
                                );
                            }
                        }
                    }
                    apply_score_builtin_extensions(db, &mut rows_json);
                    return match db.ingest_score_json_as_role(&rows_json, role) {
                        Ok(_) => {
                            let resp = HttpResponse::bytes(
                                200,
                                "text/plain; charset=utf-8",
                                format!("OK {count}\n").into_bytes(),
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
                        }
                        Err(crate::error::DbError::PermissionDenied(msg)) => {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            HttpResponse::bytes(
                                403,
                                "text/plain; charset=utf-8",
                                format!("Code: 497. DB::Exception: {msg}\n").into_bytes(),
                            )
                        }
                        Err(e) => {
                            if let Some(ref ck) = idemp_ck {
                                db.finish_idempotency(ck, None);
                            }
                            HttpResponse::bytes(
                                400,
                                "text/plain; charset=utf-8",
                                format!("Code: 62. DB::Exception: {e}\n").into_bytes(),
                            )
                        }
                    };
                }
            }
        }
    }

    let mut sql = q_param;
    if !req.body.is_empty() {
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
    let mut format = parse_query_param(&req.query, "default_format")
        .map(|f| url_decode(&f))
        .or_else(|| req.headers.get("x-clickhouse-format").cloned())
        .unwrap_or_else(|| "TabSeparated".into());

    // Strip optional trailing `FORMAT <fmt>` ClickHouse clause BEFORE substituting parameter values!
    let (stripped_sql, trailing_fmt) = strip_trailing_clickhouse_format(&sql);
    sql = stripped_sql;
    if let Some(tf) = trailing_fmt {
        format = tf;
    }

    // Substitute ClickHouse HTTP `?param_<name>=<val>` into `{name:Type}` and `%(name)s` safely!
    let ch_params = extract_clickhouse_query_params(&req.query);
    sql = match substitute_clickhouse_params(&sql, &ch_params) {
        Ok(s) => s,
        Err(msg) => {
            return HttpResponse::bytes(
                400,
                "text/plain; charset=utf-8",
                format!("Code: 456. DB::Exception: {msg}\n").into_bytes(),
            );
        }
    };

    if sql.trim().is_empty() {
        return HttpResponse::error_json(400, "empty ClickHouse HTTP query");
    }
    let Some(_permit) =
        global_query_governor().acquire_for_sql_timeout(&sql, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_clickhouse();
    };
    let res = match db.query_as_role(&sql, role) {
        Ok(r) => r,
        Err(e) => {
            return HttpResponse::bytes(
                400,
                "text/plain; charset=utf-8",
                format!("Code: 62. DB::Exception: {e}\n").into_bytes(),
            )
        }
    };

    match format.to_ascii_uppercase().as_str() {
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
                            for (c, v) in res.columns.iter().zip(r.iter()) {
                                rm.insert(c.clone(), sanitize_public_json(v).into_owned());
                            }
                            JsonValue::Object(rm)
                        })
                        .collect(),
                ),
            );
            m.insert("rows".into(), JsonValue::Int(res.rows.len() as i64));
            let mut stats = BTreeMap::new();
            stats.insert("elapsed".into(), JsonValue::Float(res.elapsed_ms / 1000.0));
            stats.insert("rows_read".into(), JsonValue::Int(res.rows.len() as i64));
            stats.insert("bytes_read".into(), JsonValue::Int(0));
            m.insert("statistics".into(), JsonValue::Object(stats));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        "JSONCOMPACT" => {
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
                                    .map(|v| sanitize_public_json(v).into_owned())
                                    .collect(),
                            )
                        })
                        .collect(),
                ),
            );
            m.insert("rows".into(), JsonValue::Int(res.rows.len() as i64));
            let mut stats = BTreeMap::new();
            stats.insert("elapsed".into(), JsonValue::Float(res.elapsed_ms / 1000.0));
            stats.insert("rows_read".into(), JsonValue::Int(res.rows.len() as i64));
            stats.insert("bytes_read".into(), JsonValue::Int(0));
            m.insert("statistics".into(), JsonValue::Object(stats));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        "JSONEACHROW" | "NDJSON" => {
            // Stream NDJSON in 256-row HTTP chunks (zero monolithic response buffer!)
            let cols = res.columns;
            let mut rows_iter = res.rows.into_iter();
            let stream = std::iter::from_fn(move || {
                let mut buf = String::new();
                let mut n = 0usize;
                for r in rows_iter.by_ref() {
                    let mut rm = BTreeMap::new();
                    for (c, v) in cols.iter().zip(r) {
                        rm.insert(c.clone(), sanitize_public_json(&v).into_owned());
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
        "CSV" | "CSVWITHNAMES" => {
            let mut out = String::new();
            if format.eq_ignore_ascii_case("CSVWithNames") {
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
                        .map(|v| crate::security::escape_csv_cell(&sanitize_public_json(v)))
                        .collect::<Vec<_>>()
                        .join(","),
                );
                out.push('\n');
            }
            HttpResponse::bytes(200, "text/csv; charset=utf-8", out.into_bytes())
        }
        "PRETTY" => HttpResponse::bytes(
            200,
            "text/plain; charset=utf-8",
            res.render_ascii().into_bytes(),
        ),
        _ => {
            // TabSeparated (ClickHouse HTTP default!) with proper ClickHouse TSV escaping
            let mut out = String::new();
            for r in &res.rows {
                let line: Vec<String> = r
                    .iter()
                    .map(|v| match v {
                        JsonValue::Null => "\\N".into(),
                        JsonValue::String(s) => escape_clickhouse_tsv(s),
                        JsonValue::Int(i) => i.to_string(),
                        JsonValue::Float(f) => format!("{f}"),
                        JsonValue::Bool(b) => b.to_string(),
                        other => escape_clickhouse_tsv(
                            &sanitize_public_json(other).to_canonical_string(),
                        ),
                    })
                    .collect();
                out.push_str(&line.join("\t"));
                out.push('\n');
            }
            HttpResponse::bytes(
                200,
                "text/tab-separated-values; charset=utf-8",
                out.into_bytes(),
            )
        }
    }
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
    let events = match db.poll_events(channel.as_deref(), since_seq, limit) {
        Ok(e) => e,
        Err(e) => return HttpResponse::error_json(500, &e.to_string()),
    };
    if fmt.eq_ignore_ascii_case("json") {
        let arr = JsonValue::Array(events.iter().map(|e| e.to_json()).collect());
        return HttpResponse::json(200, arr.to_canonical_string());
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

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(b) = u8::from_str_radix(hex, 16) {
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
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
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
    let tids: Vec<TraceId> = val
        .get("trace_ids")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().and_then(|st| TraceId::parse_flexible(st).ok()))
                .collect()
        })
        .unwrap_or_default();
    match db.promote_traces_to_dataset(name, &tids, desc) {
        Ok(snap) => HttpResponse::json(201, snap.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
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
    match db.search_hybrid(q, limit) {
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
    let req_tenant = val.get("tenant_id").and_then(|v| v.as_str());

    // Fail-closed RLS tenant enforcement for non-admin principals!
    let eff_tenant: Option<&str> = if principal.is_admin
        || principal.tenant_scopes.iter().any(|t| t == "*")
    {
        req_tenant
    } else if let Some(rt) = req_tenant {
        if principal.tenant_scopes.iter().any(|t| t == rt) {
            Some(rt)
        } else {
            return HttpResponse::error_json(
                403,
                "forbidden: requested tenant_id is outside caller RLS scope",
            );
        }
    } else if principal.tenant_scopes.len() == 1 {
        Some(principal.tenant_scopes[0].as_str())
    } else {
        return HttpResponse::error_json(
            403,
            "forbidden: tenant_id required for multi-scope non-admin vector search",
        );
    };

    let Some(_permit) = global_query_governor()
        .acquire_lane_timeout(QueryLane::Fast, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
    else {
        return query_governor_busy_json();
    };
    match db.search_vector_ivf(&query_vec, k, nprobe, eff_tenant) {
        Ok((hits, stats)) => {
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

fn handle_vectors_summary(db: &TrajectDb) -> HttpResponse {
    match db.ivf_vector_summary() {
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
    match db.cluster_entities("failures", k, exp, None, resolved_role) {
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
    match db.cluster_entities(entity, k, exp, where_expr.as_ref(), resolved_role) {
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
    match db.autocomplete_attribute_values(&key, &prefix, limit, resolved_role) {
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
    match db.add_annotation(tid, span_id, name, label, score, comment, annotator) {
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
    match db.list_annotations(tid, annotator.as_deref(), limit, resolved_role) {
        Ok(list) => {
            let arr = JsonValue::Array(
                list.into_iter()
                    .map(|ev| {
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
                        m.insert("comment".into(), JsonValue::String(ev.rationale));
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

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key {
                return Some(v.to_string());
            }
    }
    None
}

// ── Native Model Context Protocol (MCP) JSON-RPC 2.0 Server (`POST /mcp`) ───────────────────────

fn mcp_jsonrpc_ok(id: JsonValue, result: JsonValue) -> HttpResponse {
    let mut m = BTreeMap::new();
    m.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    m.insert("id".into(), id);
    m.insert("result".into(), result);
    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
}

fn mcp_jsonrpc_err(id: JsonValue, code: i64, message: &str) -> HttpResponse {
    let mut err = BTreeMap::new();
    err.insert("code".into(), JsonValue::Int(code));
    err.insert("message".into(), JsonValue::String(message.into()));
    let mut m = BTreeMap::new();
    m.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    m.insert("id".into(), id);
    m.insert("error".into(), JsonValue::Object(err));
    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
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
            "Manage zero-copy copy-on-write data branches (action: create | list | diff | merge | drop) with strict RBAC and tenant isolation.",
            &[
                ("action", "string", "Action to execute: create | list | diff | merge | drop"),
                ("name", "string", "Branch name (required for create/drop)"),
                ("parent", "string", "Optional parent branch name for create"),
                ("description", "string", "Optional description for create"),
                ("base", "string", "Base branch name for diff"),
                ("target", "string", "Target branch name for diff/merge"),
                ("source", "string", "Source branch name for merge"),
                ("policy", "string", "Conflict policy for merge: fail | source_wins | target_wins"),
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
    let mut info = BTreeMap::new();
    info.insert("name".into(), JsonValue::String("trajectdb".into()));
    info.insert("version".into(), JsonValue::String(env!("CARGO_PKG_VERSION").into()));
    let mut caps = BTreeMap::new();
    caps.insert("tools".into(), JsonValue::Object(BTreeMap::new()));
    let mut res = BTreeMap::new();
    res.insert("protocolVersion".into(), JsonValue::String("2024-11-05".into()));
    res.insert("serverInfo".into(), JsonValue::Object(info));
    res.insert("capabilities".into(), JsonValue::Object(caps));
    JsonValue::Object(res)
}

fn handle_mcp_rpc(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let resolved_role = principal.resolved_role.as_deref();
    let is_admin = principal.is_admin;
    let can_write = principal.can_write;
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return mcp_jsonrpc_err(JsonValue::Null, -32700, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return mcp_jsonrpc_err(JsonValue::Null, -32700, "parse error: invalid JSON");
    };
    let id = val.get("id").cloned().unwrap_or(JsonValue::Null);
    let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
    match method {
        "initialize" => mcp_jsonrpc_ok(id, mcp_initialize_result_json()),
        "notifications/initialized" => HttpResponse::json(202, r#"{"ok":true}"#.into()),
        "ping" => mcp_jsonrpc_ok(id, JsonValue::Object(BTreeMap::new())),
        "tools/list" => mcp_jsonrpc_ok(id, mcp_tools_manifest_json()),
        "tools/call" => {
            let params = val.get("params").cloned().unwrap_or(JsonValue::Null);
            let tool = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(JsonValue::Null);
            match tool {
                "trajectdb_query_sql" => {
                    let sql = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
                    if sql.trim().is_empty() {
                        return mcp_tool_result(id, "missing required 'query' argument".into(), true);
                    }
                    match db.query_as_role(sql, resolved_role) {
                        Ok(qr) => mcp_tool_result(id, qr.to_json().to_canonical_string(), false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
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
                    match db.query_as_role(&sql, resolved_role) {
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
                    let out = build_autocomplete_json(
                        db,
                        prefix,
                        table,
                        column,
                        mode,
                        limit,
                        resolved_role,
                        is_admin,
                    );
                    mcp_tool_result(id, out.to_canonical_string(), false)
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
) -> JsonValue {
    let pref_low = prefix.trim().to_ascii_lowercase();
    let role_scope = resolved_role.and_then(|r| db.role_table_scope(r).ok().flatten());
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
            allowed.is_empty() || allowed.contains(canonical) || allowed.contains(&low)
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
    if can_access_table("attribute_catalog")
        && let Ok(cat) = db.query_as_role(
            "SELECT attr_key, value_type, non_null_rows FROM attribute_catalog",
            resolved_role,
        )
    {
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
            && let Ok(fast_vals) =
                db.autocomplete_attribute_values(raw_col, prefix, limit, resolved_role)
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
                if let Ok(qr) = db.query_as_role(&sql, resolved_role) {
                    for row in qr.rows {
                        if let Some(val) = row.first()
                            && !matches!(val, JsonValue::Null)
                        {
                            let s = match val {
                                JsonValue::String(st) => st.clone(),
                                other => other.to_canonical_string(),
                            };
                            if !s.is_empty()
                                && (pref_low.is_empty()
                                    || s.to_ascii_lowercase().contains(&pref_low))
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
    JsonValue::Object(root)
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
            crate::query::executor::extract_shuffle_table_rows(
                db,
                table,
                cols.as_deref(),
                active_role,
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
            crate::query::executor::extract_entity_shuffle_accumulators(
                db,
                entity,
                &needed_attrs,
                active_role,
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
        Err(e) => {
            let status = match e {
                crate::error::DbError::PermissionDenied(_) => 403,
                crate::error::DbError::Timeout(_) => 504,
                crate::error::DbError::PayloadTooLarge(_) => 413,
                crate::error::DbError::ResourceExhausted(_) => 429,
                _ => 400,
            };
            return HttpResponse::error_json(status, &e.to_string());
        }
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

    let started = std::time::Instant::now();
    let statements_count = if let Some(stmts) = exec_stmts {
        for (idx, stmt) in stmts.iter().enumerate() {
            // Migration statements are applied on every node (the Coordinator sends this body to
            // every replica at once), so they run like replicated-log apply: `OPTIMIZE TABLE
            // <span table> FINAL`, in any form or wrapper (EXPLAIN ANALYZE, EXECUTE of a prepared
            // template), runs the ordinary compaction, never the full LWW reconcile.
            if let Err(e) = db.query_as_role_replicated_apply(stmt, role) {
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
                return HttpResponse::error_json(e.http_status(), &err_msg);
            }
        }
        stmts.len()
    } else {
        parsed
            .get("statements_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize
    };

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
    HttpResponse::json(200, JsonValue::Object(resp).to_canonical_string())
}

fn validate_local_export_path(
    db: &TrajectDb,
    raw_path: &str,
) -> std::result::Result<String, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("path cannot be empty".into());
    }
    if trimmed.contains('\0') || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("path cannot contain NUL or control characters".into());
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
    let configured_allowed = db
        .inner
        .read()
        .ok()
        .and_then(|g| g.config.copy_allowed_dir.clone());
    if let Some(allowed_dir) = configured_allowed {
        let canonical = crate::security::validate_copy_path(path, &allowed_dir)
            .map_err(|e| e.to_string())?;
        return Ok(canonical.to_string_lossy().into_owned());
    }
    Ok(trimmed.to_string())
}

fn handle_admin_backup(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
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
    let validated_out = match validate_local_export_path(db, out_dir) {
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
    if !principal.can_write {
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
    let ns = url_decode(segs[2]);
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
            if !principal.can_write {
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
            if !principal.can_write {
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
            let table = url_decode(segs[4]);
            let (status, val) = cat.load_table(&ns, &table);
            HttpResponse::json(status, val.to_canonical_string())
        }
        ("POST", 5) if segs[3] == "tables" => {
            if !principal.can_write {
                return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
            }
            let table = url_decode(segs[4]);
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
            if !principal.can_write {
                return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
            }
            let table = url_decode(segs[4]);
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
) -> bool {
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
    if !principal.can_write {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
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
        out.insert("cloud_spans".into(), JsonValue::Array(cloud_spans));

        if principal_can_access_memories_table(db, principal) {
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
            && !principal.is_admin
            && let Some(role_name) = principal.resolved_role.as_deref()
            && let Ok(Some((is_adm, allowed_tables))) = db.role_table_scope(role_name)
            && !is_adm
            && !allowed_tables.is_empty()
            && !allowed_tables.contains("*")
            && !allowed_tables.contains("spans")
            && !allowed_tables.contains("observations")
        {
            return HttpResponse::error_json(
                403,
                &format!("forbidden: role '{role_name}' is not granted write access to table 'spans'"),
            );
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
        if !arr.is_empty() && !principal_can_access_memories_table(db, principal) {
            let role_label = principal.resolved_role.as_deref().unwrap_or("unknown");
            return HttpResponse::error_json(
                403,
                &format!(
                    "forbidden: role '{role_label}' is not granted write access to table 'memories'"
                ),
            );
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
        if !to_commit.is_empty() {
            let Ok(mut guard) = db.inner.write() else {
                return HttpResponse::error_json(500, "database lock poisoned");
            };
            if let Err(e) = guard.merkle.commit_passthrough_chunks(to_commit) {
                return HttpResponse::error_json(500, &e.to_string());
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

    let ingested_spans = if spans.is_empty() {
        0
    } else {
        match db.ingest_spans_dedup(spans) {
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

fn parse_query_param_decoded(query: &str, key: &str) -> Option<String> {
    parse_query_param(query, key).map(|v| url_decode(&v))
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
    if !principal.can_write {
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
    let rep = db.rehydrate_trajectory(trace_id, &eff_tenant, mode)?;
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

fn exec_prove_trace_json(
    db: &TrajectDb,
    val: &JsonValue,
    principal: &AuthenticatedPrincipal,
) -> crate::error::Result<JsonValue> {
    let trace_id = json_req_str(val, &["trace_id"], "trace_id")?;
    let req_tenant = json_opt_tenant(val)?;
    let eff_tenant = resolve_v190_tenant_required(db, principal, req_tenant.as_deref())?;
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
    match exec_prove_trace_json(db, &val, principal) {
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
    if !principal.can_write {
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
    if !principal.can_write {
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
    if !principal.can_write {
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant_id"));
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
    if !principal.can_write {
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant_id"));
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
        "drop" | "delete" => {
            let name = json_req_str(args, &["name", "branch", "branch_name"], "name")?;
            let req_tenant = json_opt_tenant(args)?;
            let if_exists = json_opt_bool(args, "if_exists", false)?;
            exec_drop_branch_json(db, name, req_tenant.as_deref(), if_exists, principal)
        }
        other => Err(crate::error::DbError::InvalidArgument(format!(
            "unsupported manage_branch action '{other}' (expected create, list, diff, merge, or drop)"
        ))),
    }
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant_id"));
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant_id"));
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant_id"));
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant_id"));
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
    if !principal.can_write {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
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
        let tenant = parse_query_param_decoded(&req.query, "tenant")
            .or_else(|| parse_query_param_decoded(&req.query, "tenant_id"));
        let master = parse_query_param_decoded(&req.query, "master_channel");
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
    if trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("ring_path contains forbidden control characters, NUL, or backslashes".into());
    }
    if trimmed.contains("..") {
        return Err("ring_path cannot contain '..' path traversal".into());
    }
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
    let canonical =
        crate::security::validate_copy_path(path, &allowed_dir).map_err(|e| e.to_string())?;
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
    if !principal.can_write {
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
    if !principal.can_write {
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
    if !principal.can_write {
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
    if !principal.can_write {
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
        None | Some(JsonValue::Null) => parse_query_param_decoded(&req.query, "format")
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"))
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
    let cursor_token = parse_query_param_decoded(&req.query, "cursor_token")
        .or_else(|| parse_query_param_decoded(&req.query, "cursor"))
        .or_else(|| {
            req.headers
                .get("x-trajectdb-cursor")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let format = parse_query_param_decoded(&req.query, "format").unwrap_or_else(|| {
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"));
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
    if !principal.can_write {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    let ns = url_decode(segs[5]);
    let tbl = url_decode(segs[7]);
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
                let decoded = url_decode(&raw_tail);
                if decoded.trim().is_empty() {
                    None
                } else {
                    Some(decoded)
                }
            } else {
                None
            };
            let ref_from_query = parse_query_param_decoded(&req.query, "ref")
                .or_else(|| parse_query_param_decoded(&req.query, "ref_name"))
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
    if !principal.can_write {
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
    if !principal.can_write {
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"));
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
    if !principal.can_write {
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"));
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
    if !principal.can_write {
        return HttpResponse::error_json(403, "forbidden: role lacks write privileges");
    }
    let req_tenant = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"));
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
    let tenant_opt = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"))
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
    let tenant_id = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"))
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
    let tenant_opt = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"))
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
    let tenant_id = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"))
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
    let req_tenant = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"));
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
    let tenant_id = parse_query_param_decoded(&req.query, "tenant_id")
        .or_else(|| parse_query_param_decoded(&req.query, "tenant"))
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
            allowed_tables: HashSet::new(),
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
            allowed_tables: HashSet::new(),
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
            allowed_tables: HashSet::new(),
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
            allowed_tables: HashSet::new(),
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

        // Unscoped non-admin role in multi-tenant DB (no RLS policies bound -> fail-closed!)
        db.create_role(RoleDef {
            role_name: "unscoped_writer".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::new(),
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
}
