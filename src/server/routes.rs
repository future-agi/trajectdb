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
use crate::server::http::{HttpRequest, HttpResponse};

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
    let is_protected = req.path.starts_with("/api/")
        || req.path.starts_with("/v1/")
        || req.path == "/mcp"
        || is_clickhouse_sql;

    // Keep health & readiness probes open for Kubernetes; guard API/OTLP/MCP/ClickHouse SQL routes
    // with fail-closed API-key + Basic Auth + X-ClickHouse-Key + OIDC Bearer JWT verification!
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
        AuthenticatedPrincipal {
            actor: "anonymous".into(),
            resolved_role: None,
            is_admin: true,
            can_write: true,
            tenant_scopes: vec!["*".into()],
            unscoped_single_tenant: true,
            auth_method: "anonymous",
        }
    };

    // Privileged admin, audit, security & raw WAL replication endpoints strictly require superuser/admin privilege!
    if (req.path.starts_with("/api/v1/admin/")
        || req.path == "/api/v1/replication/wal"
        || req.path.starts_with("/api/v1/audit/")
        || req.path.starts_with("/api/v1/security/"))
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
        let resp = handle_mcp_rpc(
            db,
            req,
            resolved_role.as_deref(),
            principal.is_admin,
            principal.can_write,
        );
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
        let is_ingest_write = req.method == "POST"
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
                || req.path == "/api/v1/rl/signals");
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
                | "/api/v1/rl/signals"
        ) || req.path.starts_with("/api/v1/media/tracks")
            || (req.path.starts_with("/api/v1/dictionaries/") && req.path.ends_with("/rows")));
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
            Ok(body) => HttpResponse::bytes(200, "text/plain; version=0.0.4", body.into_bytes()),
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
            match db.export_iceberg_v2(target, table_name, sql, use_s3, resolved_role) {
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
            match db.export_hydrated_spans_page(offset, limit) {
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
            let pruned = parsed_tids.len();
            let mut out = BTreeMap::new();
            out.insert("pruned_traces".into(), JsonValue::Int(pruned as i64));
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
        ("POST", "/api/v1/computer-use") => handle_put_computer_action(db, req),
        // Enterprise SIEM Audit Log, OIDC SSO & KMS Key Rotation Admin Routes
        ("GET", "/api/v1/audit/logs") => handle_audit_logs(db, req),
        ("GET", "/api/v1/audit/verify") => handle_audit_verify(db),
        ("POST", "/api/v1/security/oidc") => handle_configure_oidc(db, req),
        ("GET", "/api/v1/security/oidc") => handle_get_oidc_config(db),
        ("POST", "/api/v1/security/kms/rotate") => handle_kms_rotate(db, principal),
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
        ("POST", "/api/v1/rl/signals") => handle_put_rl_signal(db, req),
        ("GET", "/api/v1/rl/lineage") => match db.generation_lineage() {
            Ok(p) => HttpResponse::json(
                200,
                JsonValue::Array(p.iter().map(|g| g.to_json()).collect()).to_canonical_string(),
            ),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        ("POST", "/api/v1/rl/mine/dpo") => handle_mine_dpo(db, req),
        ("POST", "/api/v1/rl/mine/grpo") => handle_mine_grpo(db, req),

        // Bi-Temporal Cognitive Agent Memory
        ("POST", "/api/v1/memories") => handle_put_memory(db, req),
        ("POST", "/api/v1/memories/recall") => handle_recall_memory(db, req),

        // Robotics Kinematics / Sensor Frames & Plans
        ("POST", "/api/v1/robotics/frames") => handle_put_sensor_frame(db, req),
        ("POST", "/api/v1/robotics/plans") => handle_put_plan(db, req),

        // Real-Time Voice Telemetry & Chunked Multimodal Media Streams
        ("POST", "/api/v1/voice/sessions") => handle_put_voice_session(db, req),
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
        ("POST", "/api/v1/voice/turns") => handle_put_voice_turn(db, req),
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
        ("POST", "/api/v1/media/tracks") => handle_create_media_track(db, req),
        ("GET", "/api/v1/media/tracks") => match db.list_media_tracks() {
            Ok(tracks) => HttpResponse::json(
                200,
                JsonValue::Array(tracks.iter().map(|t| t.to_json()).collect())
                    .to_canonical_string(),
            ),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },

        // Hybrid BM25 + HNSW Search, General Clustering (RLS-safe), Attribute Values & Annotations
        ("POST", "/api/v1/search/hybrid") => handle_hybrid_search(db, req),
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
    let segs: Vec<&str> = req.path.trim_matches('/').split('/').collect();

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
        return handle_append_media_chunk(db, segs[4], req);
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
            let compression_ratio = if info.stored_bytes > 0 {
                (info.raw_bytes as f64) / (info.stored_bytes as f64)
            } else if info.raw_bytes == 0 {
                1.0
            } else {
                info.raw_bytes as f64
            };
            let mut m = BTreeMap::new();
            m.insert("blob_hash".into(), JsonValue::String(hash_hex));
            m.insert("raw_bytes".into(), JsonValue::Int(info.raw_bytes as i64));
            m.insert("stored_bytes".into(), JsonValue::Int(info.stored_bytes as i64));
            m.insert("chunk_count".into(), JsonValue::Int(info.chunk_count as i64));
            m.insert("deduped_chunks".into(), JsonValue::Int(info.deduped_chunks as i64));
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

fn handle_put_computer_action(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let action = match ComputerAction::from_json(&val) {
        Ok(a) => a,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let body = action.to_json().to_canonical_string();
    match db.put_computer_action(action) {
        Ok(()) => HttpResponse::json(201, body),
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

fn handle_put_rl_signal(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let sig = match RlSignal::from_json(&val) {
        Ok(sg) => sg,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let body = sig.to_json().to_canonical_string();
    match db.put_rl_signal(sig) {
        Ok(()) => HttpResponse::json(201, body),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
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

fn handle_put_memory(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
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
    let body = mem.to_json().to_canonical_string();
    let res = if let Some(old_id) = val.get("supersedes").and_then(|x| x.as_str()) {
        db.supersede_memory(old_id, mem)
    } else {
        db.put_memory(mem)
    };
    match res {
        Ok(()) => HttpResponse::json(201, body),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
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

fn handle_put_sensor_frame(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let frame = match SensorFrame::from_json(&val) {
        Ok(f) => f,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let body = frame.to_json().to_canonical_string();
    match db.put_sensor_frame(frame) {
        Ok(()) => HttpResponse::json(201, body),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_put_plan(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid json");
    };
    let plan = match PlanGraph::from_json(&val) {
        Ok(p) => p,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let body = plan.to_json().to_canonical_string();
    match db.put_plan(plan) {
        Ok(()) => HttpResponse::json(201, body),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn check_span_write_rls_scope(
    db: &TrajectDb,
    principal: &AuthenticatedPrincipal,
    spans: &mut [Span],
) -> std::result::Result<(), String> {
    if principal.is_admin {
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

fn apply_span_builtin_extensions(db: &TrajectDb, raw_json: &JsonValue, sp: &mut Span) {
    let exts = db.builtin_table_extensions("spans");
    if exts.is_empty() {
        return;
    }
    let obj = raw_json.as_object();
    for ext in &exts {
        let raw_val = obj
            .and_then(|m| {
                m.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(&ext.name))
                    .map(|(_, val)| val)
            })
            .or_else(|| {
                sp.attributes
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(&ext.name))
                    .map(|(_, val)| val)
            })
            .cloned();
        if let Some(val) = raw_val
            && !matches!(val, JsonValue::Null)
        {
            let coerced = ext.col_type.coerce_value(&val);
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
    }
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
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_put_voice_session(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let sess = match VoiceSession::from_json(&val) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    match db.put_voice_session(sess) {
        Ok(saved) => HttpResponse::json(201, saved.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_put_voice_turn(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    if let Some(arr) = val.as_array() {
        let mut saved = Vec::with_capacity(arr.len());
        for item in arr {
            let turn = match VoiceTurn::from_json(item) {
                Ok(t) => t,
                Err(e) => return HttpResponse::error_json(400, &e.to_string()),
            };
            match db.put_voice_turn(turn) {
                Ok(t) => saved.push(t.to_json()),
                Err(e) => return HttpResponse::error_json(500, &e.to_string()),
            }
        }
        return HttpResponse::json(201, JsonValue::Array(saved).to_canonical_string());
    }
    let turn = match VoiceTurn::from_json(&val) {
        Ok(t) => t,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    match db.put_voice_turn(turn) {
        Ok(saved) => HttpResponse::json(201, saved.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_create_media_track(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let val = match json::parse(s) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    let track = match MediaTrack::from_json(&val) {
        Ok(t) => t,
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };
    match db.create_media_track(track) {
        Ok(saved) => HttpResponse::json(201, saved.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

fn handle_append_media_chunk(db: &TrajectDb, track_id: &str, req: &HttpRequest) -> HttpResponse {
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
    let raw_bytes = match base64::base64_decode(data_b64) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid data_b64: {e}")),
    };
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
    let use_v1 = parse_query_param(&req.query, "format")
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("v1"));
    if use_v1 {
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
        Ok(stream) => HttpResponse::chunked(200, "application/vnd.apache.parquet", stream),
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
    match db.stream_query_to_arrow_ipc_as_role(sql, role) {
        Ok(stream) => HttpResponse::chunked(200, "application/vnd.apache.arrow.stream", stream),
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
    execute_audited_http_query(db, &sql, principal)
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
    execute_audited_http_query(db, sql, principal)
}

fn execute_audited_http_query(
    db: &TrajectDb,
    sql: &str,
    principal: &AuthenticatedPrincipal,
) -> HttpResponse {
    let safe_sql: String = redact_sql_for_audit(sql).chars().take(256).collect();
    let is_read_only_select = crate::query::parser::parse_query(sql)
        .map(|stmt| crate::engine::is_pure_select_stmt(&stmt))
        .unwrap_or(false);
    match db.query_as_role(sql, principal.resolved_role.as_deref()) {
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

fn handle_configure_oidc(db: &TrajectDb, req: &HttpRequest) -> HttpResponse {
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

fn handle_get_oidc_config(db: &TrajectDb) -> HttpResponse {
    let mut m = BTreeMap::new();
    m.insert("configured".into(), JsonValue::Bool(db.has_oidc_configured()));
    if let Some(summary) = db.oidc_verifier().config_summary() {
        m.insert("oidc".into(), summary);
    }
    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
}

fn handle_kms_rotate(db: &TrajectDb, principal: &AuthenticatedPrincipal) -> HttpResponse {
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

/// Safely substitute ClickHouse HTTP `{param:Type}` and `%(param)s` placeholders from `?param_*`
/// query params ONLY outside SQL string literals & line comments (100% SQL-injection safe!).
fn substitute_clickhouse_params(
    sql: &str,
    params: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 64);
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < len {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                out.push('\'');
                if i + 1 < len && bytes[i + 1] == b'\'' {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
                i += 1;
                continue;
            }
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_double {
            if b == b'"' {
                out.push('"');
                if i + 1 < len && bytes[i + 1] == b'"' {
                    out.push('"');
                    i += 2;
                    continue;
                }
                in_double = false;
                i += 1;
                continue;
            }
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            while i < len && bytes[i] != b'\n' {
                let ch = sql[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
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
                    out.push_str(&formatted);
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
                out.push_str(&sql_quote_string_literal(raw));
                i = j + 2;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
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
            let mut rows_json = Vec::new();
            for (lineno, line) in ndjson_part.lines().enumerate() {
                let l = line.trim();
                if l.is_empty() {
                    continue;
                }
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
            let count = rows_json.len();
            match insert_target {
                ClickHouseHttpInsertTarget::Spans => {
                    let mut spans = Vec::with_capacity(count);
                    for v in &rows_json {
                        match Span::from_json(v) {
                            Ok(mut sp) => {
                                apply_span_builtin_extensions(db, v, &mut sp);
                                spans.push(sp);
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
                    let mut custom_rows = Vec::with_capacity(count);
                    for (idx, v) in rows_json.into_iter().enumerate() {
                        match v {
                            JsonValue::Object(map) => custom_rows.push(map),
                            _ => {
                                if let Some(ref ck) = idemp_ck {
                                    db.finish_idempotency(ck, None);
                                }
                                return HttpResponse::bytes(
                                    400,
                                    "text/plain; charset=utf-8",
                                    format!(
                                        "Code: 27. DB::Exception: JSONEachRow line {} must be a JSON object\n",
                                        idx + 1
                                    )
                                    .into_bytes(),
                                );
                            }
                        }
                    }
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
                    for (idx, v) in rows_json.into_iter().enumerate() {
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
                                        idx + 1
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
    resolved_role: Option<&str>,
    is_admin: bool,
    can_write: bool,
) -> HttpResponse {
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
                    let body = mem.to_json().to_canonical_string();
                    let res = if let Some(old_id) = args.get("supersedes").and_then(|x| x.as_str()) {
                        db.supersede_memory(old_id, mem)
                    } else {
                        db.put_memory(mem)
                    };
                    match res {
                        Ok(()) => mcp_tool_result(id, body, false),
                        Err(e) => mcp_tool_result(id, e.to_string(), true),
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
            if let Err(e) = db.query_as_role(stmt, role) {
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
    match db.backup_to(out_dir) {
        Ok(rep) => HttpResponse::json(200, rep.to_json().to_canonical_string()),
        Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
    }
}
