//! Native OpenTelemetry OTLP/HTTP Ingestion for BOTH `application/json` and `application/x-protobuf`!
//! Automatically maps:
//! - OpenTelemetry GenAI Semantic Conventions (`gen_ai.*`)
//! - Traceloop / OpenLLMetry (`traceloop.*`, `gen_ai.prompt.*`, `gen_ai.completion.*`)
//! - Model Context Protocol Semantic Conventions (`mcp.*`)
//! - OpenInference Semantic Conventions (`openinference.span.kind`, `llm.*`, `input.value`, `output.value`)

use std::collections::BTreeMap;
use std::ops::Bound::{Included, Unbounded};

use crate::codec::json::{self, JsonValue};
use crate::codec::protobuf::{ProtoReader, WireType};
use crate::error::{DbError, Result};
use crate::model::ids::{
    is_internal_raw_id_attr, SpanId, TraceId, ATTR_RAW_PARENT_SPAN_ID, ATTR_RAW_SPAN_ID,
    ATTR_RAW_TRACE_ID,
};
use crate::model::span::{
    is_nil_uuid_or_zero_hex, ChatMessage, Span, SpanEvent, SpanIdentity, SpanKind, SpanStatus,
    OTLP_USER_ID_KEYS,
};

/// Strict recursion bound for nested OTLP `AnyValue` (`ArrayValue` and `KeyValueList`).
const MAX_OTLP_NESTING_DEPTH: usize = 32;
/// Hard cumulative decoded memory budget across all spans, attributes (including cloned resource
/// and scope attributes per span), events, and links in a single OTLP request.
/// Prevents quadratic OOM amplification (e.g., 1 MiB resource attributes × 100,000 tiny spans).
pub const MAX_OTLP_DECODED_BYTES: usize = 64 * 1024 * 1024;
/// Minimum per-span base struct overhead accounted against `MAX_OTLP_DECODED_BYTES`.
const OTLP_SPAN_BASE_BYTES: usize = 256;
/// Minimum per-entry map/key overhead accounted for each decoded attribute entry.
const OTLP_ATTR_ENTRY_OVERHEAD: usize = 48;
/// Hard ceiling on spans decoded from a single OTLP request (guards against degenerate zip-bombs).
const MAX_OTLP_SPANS_PER_REQUEST: usize = 1_000_000;
/// Hard ceiling on attributes per resource, span, event, or `KeyValueList`.
const MAX_OTLP_ATTRS_PER_ENTITY: usize = 4_096;
/// Hard ceiling on events per span.
const MAX_OTLP_EVENTS_PER_SPAN: usize = 4_096;
/// Hard ceiling on links per span.
const MAX_OTLP_LINKS_PER_SPAN: usize = 4_096;
/// Hard ceiling on elements in a single `ArrayValue`.
const MAX_OTLP_ARRAY_ELEMENTS: usize = 65_536;
/// Hard ceiling on indexed OpenInference and OpenLLMetry messages.
const MAX_INDEXED_MESSAGES: usize = 4_096;

#[derive(Debug, Default)]
struct OtlpDecodeBudget {
    used: usize,
}

impl OtlpDecodeBudget {
    #[inline]
    fn charge(&mut self, bytes: usize) -> Result<()> {
        let next = self.used.saturating_add(bytes);
        if next > MAX_OTLP_DECODED_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "OTLP decoded payload exceeds maximum budget of {MAX_OTLP_DECODED_BYTES} bytes"
            )));
        }
        self.used = next;
        Ok(())
    }
}

fn json_value_decoded_bytes(v: &JsonValue) -> usize {
    match v {
        JsonValue::Null | JsonValue::Bool(_) => 8,
        JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Float(_) => 16,
        JsonValue::String(s) => 24usize.saturating_add(s.len()),
        JsonValue::Array(arr) => arr.iter().fold(24usize, |acc, item| {
            acc.saturating_add(json_value_decoded_bytes(item))
        }),
        JsonValue::Object(map) => map.iter().fold(24usize, |acc, (k, val)| {
            acc.saturating_add(OTLP_ATTR_ENTRY_OVERHEAD)
                .saturating_add(k.len())
                .saturating_add(json_value_decoded_bytes(val))
        }),
    }
}

fn attr_map_decoded_bytes(attrs: &BTreeMap<String, JsonValue>) -> usize {
    attrs.iter().fold(0usize, |acc, (k, v)| {
        acc.saturating_add(OTLP_ATTR_ENTRY_OVERHEAD)
            .saturating_add(k.len())
            .saturating_add(json_value_decoded_bytes(v))
    })
}

/// Keys carrying tenant-isolation or resource-level identity that `ScopeSpans.scope.attributes`
/// MUST NEVER overwrite or inject directly (namespaced under `otel.scope.attr.<key>` instead).
fn is_scope_protected_key(key: &str) -> bool {
    if is_internal_raw_id_attr(key) {
        return true;
    }
    matches!(
        key.to_ascii_lowercase().as_str(),
        "project_id"
            | "org_id"
            | "workspace_id"
            | "customer_id"
            | "tenant_id"
            | "project"
            | "org"
            | "workspace"
            | "customer"
            | "tenant"
            | "project.id"
            | "fi.project.id"
            | "langfuse.project.id"
            | "org.id"
            | "organization.id"
            | "fi.org.id"
            | "workspace.id"
            | "fi.workspace.id"
            | "customer.id"
            | "tenant.id"
            | "otel.resource.schema_url"
            | "service.name"
            | "service.version"
            | "service.namespace"
            | "service.instance.id"
            | "deployment.environment"
    )
}

fn insert_scope_attr(
    out: &mut BTreeMap<String, JsonValue>,
    key: String,
    val: JsonValue,
    budget: &mut OtlpDecodeBudget,
) -> Result<()> {
    if is_internal_raw_id_attr(&key) {
        return Ok(());
    }
    if is_scope_protected_key(&key) {
        let ns_key = format!("otel.scope.attr.{key}");
        if out.len() >= MAX_OTLP_ATTRS_PER_ENTITY && !out.contains_key(&ns_key) {
            return Err(DbError::PayloadTooLarge(format!(
                "OTLP scope attributes exceed limit {MAX_OTLP_ATTRS_PER_ENTITY}"
            )));
        }
        budget.charge("otel.scope.attr.".len())?;
        out.entry(ns_key).or_insert(val);
        return Ok(());
    }
    if out.len() >= MAX_OTLP_ATTRS_PER_ENTITY && !out.contains_key(&key) {
        return Err(DbError::PayloadTooLarge(format!(
            "OTLP scope attributes exceed limit {MAX_OTLP_ATTRS_PER_ENTITY}"
        )));
    }
    out.insert(key, val);
    Ok(())
}

#[inline]
fn decode_lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Zero-allocation stack parser for canonical 32-lowercase-hex OTel `TraceId`s,
/// falling back to `TraceId::parse_lossless` for non-canonical formats (UUID, base64, uppercase, arbitrary).
#[inline]
fn parse_trace_id_lossless_fast(raw: &str) -> (TraceId, Option<String>) {
    let bytes = raw.as_bytes();
    if bytes.len() == 32 {
        let mut out = [0u8; 16];
        let mut ok = true;
        let mut i = 0;
        while i < 16 {
            if let (Some(hi), Some(lo)) = (
                decode_lower_hex_nibble(bytes[i * 2]),
                decode_lower_hex_nibble(bytes[i * 2 + 1]),
            ) {
                out[i] = (hi << 4) | lo;
            } else {
                ok = false;
                break;
            }
            i += 1;
        }
        if ok {
            return (TraceId(out), None);
        }
    }
    TraceId::parse_lossless(raw)
}

/// Zero-allocation stack parser for canonical 16-lowercase-hex OTel `SpanId`s,
/// falling back to `SpanId::parse_lossless` for non-canonical formats (UUID, base64, uppercase, arbitrary).
#[inline]
fn parse_span_id_lossless_fast(raw: &str) -> (SpanId, Option<String>) {
    let bytes = raw.as_bytes();
    if bytes.len() == 16 {
        let mut out = [0u8; 8];
        let mut ok = true;
        let mut i = 0;
        while i < 8 {
            if let (Some(hi), Some(lo)) = (
                decode_lower_hex_nibble(bytes[i * 2]),
                decode_lower_hex_nibble(bytes[i * 2 + 1]),
            ) {
                out[i] = (hi << 4) | lo;
            } else {
                ok = false;
                break;
            }
            i += 1;
        }
        if ok {
            return (SpanId(out), None);
        }
    }
    SpanId::parse_lossless(raw)
}

#[inline]
fn read_proto_str<'a>(r: &mut ProtoReader<'a>) -> Result<&'a str> {
    let b = r.read_bytes()?;
    std::str::from_utf8(b).map_err(|e| DbError::Protobuf(format!("invalid utf8 string: {e}")))
}

#[inline]
fn take_json_field(
    obj: &mut BTreeMap<String, JsonValue>,
    camel: &str,
    snake: &str,
) -> Option<JsonValue> {
    obj.remove(camel).or_else(|| obj.remove(snake))
}

#[inline]
fn otlp_span_kind_from_code(code: u64) -> Option<&'static str> {
    match code {
        1 => Some("INTERNAL"),
        2 => Some("SERVER"),
        3 => Some("CLIENT"),
        4 => Some("PRODUCER"),
        5 => Some("CONSUMER"),
        _ => None,
    }
}

fn otlp_span_kind_from_json(v: &JsonValue) -> Option<&'static str> {
    match v {
        JsonValue::Int(i) if *i >= 0 => otlp_span_kind_from_code(*i as u64),
        JsonValue::String(s) => match s.trim().to_ascii_uppercase().as_str() {
            "1" | "INTERNAL" | "SPAN_KIND_INTERNAL" => Some("INTERNAL"),
            "2" | "SERVER" | "SPAN_KIND_SERVER" => Some("SERVER"),
            "3" | "CLIENT" | "SPAN_KIND_CLIENT" => Some("CLIENT"),
            "4" | "PRODUCER" | "SPAN_KIND_PRODUCER" => Some("PRODUCER"),
            "5" | "CONSUMER" | "SPAN_KIND_CONSUMER" => Some("CONSUMER"),
            _ => None,
        },
        _ => None,
    }
}

fn decode_otlp_json_link(
    link: JsonValue,
    budget: &mut OtlpDecodeBudget,
) -> Result<Option<JsonValue>> {
    let JsonValue::Object(mut lmap) = link else {
        return Ok(None);
    };
    budget.charge(64)?;
    let mut obj = BTreeMap::new();
    if let Some(JsonValue::String(tid)) = take_json_field(&mut lmap, "traceId", "trace_id")
        && !tid.trim().is_empty()
    {
        let trimmed = tid.trim().to_owned();
        budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 8 + trimmed.len())?;
        obj.insert("trace_id".into(), JsonValue::String(trimmed));
    }
    if let Some(JsonValue::String(sid)) = take_json_field(&mut lmap, "spanId", "span_id")
        && !sid.trim().is_empty()
    {
        let trimmed = sid.trim().to_owned();
        budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 7 + trimmed.len())?;
        obj.insert("span_id".into(), JsonValue::String(trimmed));
    }
    if let Some(JsonValue::String(ts)) = take_json_field(&mut lmap, "traceState", "trace_state")
        && !ts.is_empty()
    {
        budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 11 + ts.len())?;
        obj.insert("trace_state".into(), JsonValue::String(ts));
    }
    if let Some(JsonValue::Array(lattrs)) = lmap.remove("attributes") {
        let mut decoded = BTreeMap::new();
        extract_otlp_json_attrs_owned(lattrs, &mut decoded, false, false, budget)?;
        if !decoded.is_empty() {
            obj.insert("attributes".into(), JsonValue::Object(decoded));
        }
    }
    Ok(Some(JsonValue::Object(obj)))
}

#[inline]
fn take_json_string(obj: &mut BTreeMap<String, JsonValue>, key: &str) -> String {
    match obj.remove(key) {
        Some(JsonValue::String(s)) => s,
        _ => String::new(),
    }
}

/// Parse an OTLP/HTTP JSON `ExportTraceServiceRequest` into native TrajectDB spans.
pub fn parse_otlp_json(body: &str) -> Result<Vec<Span>> {
    Ok(parse_otlp_json_with_id_flags(body)?
        .into_iter()
        .map(|(sp, _, _)| sp)
        .collect())
}

/// Parse an OTLP/HTTP JSON `ExportTraceServiceRequest`, returning `(span, had_explicit_trace_id,
/// had_explicit_span_id)` per span so stream consumers derive deterministic IDs ONLY where the
/// wire payload omitted them.
pub fn parse_otlp_json_with_id_flags(body: &str) -> Result<Vec<(Span, bool, bool)>> {
    parse_otlp_json_value_with_id_flags(json::parse(body)?)
}

pub(crate) fn parse_otlp_json_value_with_id_flags(root: JsonValue) -> Result<Vec<(Span, bool, bool)>> {
    let JsonValue::Object(mut root_map) = root else {
        return Err(DbError::InvalidArgument(
            "OTLP JSON root must be an object".into(),
        ));
    };

    let Some(JsonValue::Array(resource_spans)) =
        take_json_field(&mut root_map, "resourceSpans", "resource_spans")
    else {
        return Err(DbError::InvalidArgument(
            "OTLP JSON missing resourceSpans array".into(),
        ));
    };

    // Pre-compute total span count across resourceSpans -> scopeSpans -> spans so `out` allocates once.
    let mut est_spans = 0usize;
    for rs in &resource_spans {
        if let Some(ss_arr) = rs
            .get("scopeSpans")
            .or_else(|| rs.get("scope_spans"))
            .and_then(|v| v.as_array())
        {
            for ss in ss_arr {
                if let Some(sp_arr) = ss.get("spans").and_then(|v| v.as_array()) {
                    est_spans = est_spans.saturating_add(sp_arr.len());
                }
            }
        }
    }
    if est_spans > MAX_OTLP_SPANS_PER_REQUEST {
        return Err(DbError::PayloadTooLarge(format!(
            "OTLP JSON span count {est_spans} exceeds limit {MAX_OTLP_SPANS_PER_REQUEST}"
        )));
    }
    if est_spans.saturating_mul(OTLP_SPAN_BASE_BYTES) > MAX_OTLP_DECODED_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "OTLP JSON decoded payload for {est_spans} spans exceeds maximum budget of {MAX_OTLP_DECODED_BYTES} bytes"
        )));
    }

    let mut budget = OtlpDecodeBudget::default();
    let mut out = Vec::with_capacity(est_spans.min(4096));

    for rs in resource_spans {
        let JsonValue::Object(mut rs_map) = rs else {
            continue;
        };

        let mut res_attrs = BTreeMap::new();
        if let Some(JsonValue::Object(mut res_obj)) = rs_map.remove("resource")
            && let Some(JsonValue::Array(attrs_arr)) = res_obj.remove("attributes")
        {
            extract_otlp_json_attrs_owned(attrs_arr, &mut res_attrs, true, false, &mut budget)?;
        }
        if let Some(JsonValue::String(res_schema_url)) =
            take_json_field(&mut rs_map, "schemaUrl", "schema_url")
            && !res_schema_url.is_empty()
        {
            budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 24 + res_schema_url.len())?;
            res_attrs
                .entry("otel.resource.schema_url".into())
                .or_insert(JsonValue::String(res_schema_url));
        }
        let res_attrs_bytes = attr_map_decoded_bytes(&res_attrs);

        let Some(JsonValue::Array(scope_spans)) =
            take_json_field(&mut rs_map, "scopeSpans", "scope_spans")
        else {
            continue;
        };

        for ss in scope_spans {
            let JsonValue::Object(mut ss_map) = ss else {
                continue;
            };
            let mut scope_base_attrs = if res_attrs.is_empty() {
                BTreeMap::new()
            } else {
                budget.charge(res_attrs_bytes)?;
                res_attrs.clone()
            };
            let scope_opt = ss_map.remove("scope").or_else(|| {
                take_json_field(&mut ss_map, "instrumentationLibrary", "instrumentation_library")
            });
            if let Some(JsonValue::Object(mut scope_obj)) = scope_opt {
                if let Some(JsonValue::Array(sa)) = scope_obj.remove("attributes") {
                    extract_otlp_json_attrs_owned(
                        sa,
                        &mut scope_base_attrs,
                        true,
                        true,
                        &mut budget,
                    )?;
                }
                let sname = take_json_string(&mut scope_obj, "name");
                if !sname.is_empty() {
                    budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 15 + sname.len())?;
                    scope_base_attrs.insert("otel.scope.name".into(), JsonValue::String(sname));
                }
                let sver = take_json_string(&mut scope_obj, "version");
                if !sver.is_empty() {
                    budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 18 + sver.len())?;
                    scope_base_attrs.insert("otel.scope.version".into(), JsonValue::String(sver));
                }
            }
            if let Some(JsonValue::String(scope_schema_url)) =
                take_json_field(&mut ss_map, "schemaUrl", "schema_url")
                && !scope_schema_url.is_empty()
            {
                budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 21 + scope_schema_url.len())?;
                scope_base_attrs.insert(
                    "otel.scope.schema_url".into(),
                    JsonValue::String(scope_schema_url),
                );
            }
            let scope_base_bytes = attr_map_decoded_bytes(&scope_base_attrs);
            let Some(JsonValue::Array(spans)) = ss_map.remove("spans") else {
                continue;
            };

            for sp in spans {
                let JsonValue::Object(mut sp_map) = sp else {
                    continue;
                };
                if out.len() >= MAX_OTLP_SPANS_PER_REQUEST {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP JSON span count exceeds limit {MAX_OTLP_SPANS_PER_REQUEST}"
                    )));
                }
                budget.charge(OTLP_SPAN_BASE_BYTES.saturating_add(scope_base_bytes))?;

                let (trace_id, raw_trace_opt, had_explicit_trace_id) =
                    match take_json_field(&mut sp_map, "traceId", "trace_id").and_then(|v| match v {
                        JsonValue::String(s) => Some(s),
                        _ => None,
                    }) {
                        Some(s) => {
                            let trimmed = s.trim();
                            if trimmed.is_empty() {
                                (TraceId::new_random(), None, false)
                            } else {
                                let (tid, raw) = parse_trace_id_lossless_fast(trimmed);
                                (tid, raw, !tid.is_zero())
                            }
                        }
                        None => (TraceId::new_random(), None, false),
                    };

                let (span_id, raw_span_opt, had_explicit_span_id) =
                    match take_json_field(&mut sp_map, "spanId", "span_id").and_then(|v| match v {
                        JsonValue::String(s) => Some(s),
                        _ => None,
                    }) {
                        Some(s) => {
                            let trimmed = s.trim();
                            if trimmed.is_empty() {
                                (SpanId::new_random(), None, false)
                            } else {
                                let (sid, raw) = parse_span_id_lossless_fast(trimmed);
                                (sid, raw, !sid.is_zero())
                            }
                        }
                        None => (SpanId::new_random(), None, false),
                    };

                let (parent_span_id, raw_parent_opt) =
                    match take_json_field(&mut sp_map, "parentSpanId", "parent_span_id").and_then(
                        |v| match v {
                            JsonValue::String(s) => Some(s),
                            _ => None,
                        },
                    ) {
                        Some(s) => {
                            let trimmed = s.trim();
                            if trimmed.is_empty() || is_nil_uuid_or_zero_hex(trimmed) {
                                (None, None)
                            } else {
                                let (pid, raw_opt) = parse_span_id_lossless_fast(trimmed);
                                if pid.is_zero() {
                                    (None, None)
                                } else {
                                    (Some(pid), raw_opt)
                                }
                            }
                        }
                        None => (None, None),
                    };

                let name = take_json_string(&mut sp_map, "name");
                budget.charge(name.len())?;
                let otel_span_kind = sp_map
                    .remove("kind")
                    .as_ref()
                    .and_then(otlp_span_kind_from_json);
                let trace_state = match take_json_field(&mut sp_map, "traceState", "trace_state") {
                    Some(JsonValue::String(s)) => s,
                    _ => String::new(),
                };
                budget.charge(trace_state.len())?;

                let enforce_ts_bound = !crate::cluster::apply_level::replicated_apply_below(
                    crate::cluster::apply_level::LEVEL_STRICT_SPAN_UINT64_TIMESTAMP,
                );
                let parse_otlp_ts = |map: &mut BTreeMap<String, JsonValue>,
                                     camel: &str,
                                     snake: &str|
                 -> Result<Option<u64>> {
                    if !enforce_ts_bound {
                        // Level-1 replicated apply preserves exact legacy camelCase-first
                        // `take_json_field` semantics without upper-bound rejection.
                        return Ok(take_json_field(map, camel, snake).and_then(|v| v.as_u64()));
                    }
                    let v1 = map.remove(camel);
                    let v2 = map.remove(snake);
                    for (fname, opt_v) in [(camel, &v1), (snake, &v2)] {
                        let Some(val) = opt_v else { continue };
                        if matches!(val, JsonValue::Null) {
                            continue;
                        }
                        let exceeds = match val {
                            JsonValue::Float(f) => {
                                !f.is_finite() || *f < 0.0 || *f >= 9223372036854775808.0
                            }
                            JsonValue::String(s) => {
                                let t = s.trim();
                                if t.bytes().all(|b| b.is_ascii_digit()) && !t.is_empty() {
                                    t.parse::<u64>().map_or(true, |u| u > i64::MAX as u64)
                                } else {
                                    false
                                }
                            }
                            _ => false,
                        };
                        if exceeds {
                            return Err(DbError::InvalidArgument(format!(
                                "invalid {fname}: OTLP timestamp exceeds maximum supported signed 64-bit nanosecond range (i64::MAX)"
                            )));
                        }
                        if let Some(u) = val.as_u64()
                            && u > i64::MAX as u64
                        {
                            return Err(DbError::InvalidArgument(format!(
                                "invalid {fname}: OTLP timestamp {u} exceeds maximum supported signed 64-bit nanosecond range (i64::MAX)"
                            )));
                        }
                    }
                    Ok(v1.or(v2).and_then(|v| v.as_u64()))
                };

                let start_ns =
                    parse_otlp_ts(&mut sp_map, "startTimeUnixNano", "start_time_unix_nano")?
                        .unwrap_or(0);
                let end_ns =
                    parse_otlp_ts(&mut sp_map, "endTimeUnixNano", "end_time_unix_nano")?
                        .unwrap_or(start_ns);

                let mut attrs = if scope_base_attrs.is_empty() {
                    BTreeMap::new()
                } else {
                    scope_base_attrs.clone()
                };
                if let Some(JsonValue::Array(a)) = sp_map.remove("attributes") {
                    extract_otlp_json_attrs_owned(a, &mut attrs, true, false, &mut budget)?;
                }
                if let Some(sk) = otel_span_kind {
                    attrs
                        .entry("otel.span.kind".into())
                        .or_insert_with(|| JsonValue::String(sk.to_owned()));
                }
                if !trace_state.is_empty() {
                    attrs
                        .entry("otel.trace_state".into())
                        .or_insert(JsonValue::String(trace_state));
                }
                if let Some(JsonValue::Array(link_arr)) = sp_map.remove("links") {
                    if link_arr.len() > MAX_OTLP_LINKS_PER_SPAN {
                        return Err(DbError::PayloadTooLarge(format!(
                            "OTLP span link count {} exceeds limit {MAX_OTLP_LINKS_PER_SPAN}",
                            link_arr.len()
                        )));
                    }
                    let mut links = Vec::with_capacity(link_arr.len().min(64));
                    for lk in link_arr {
                        if let Some(decoded) = decode_otlp_json_link(lk, &mut budget)? {
                            links.push(decoded);
                        }
                    }
                    if !links.is_empty() {
                        let lc = links.len() as i64;
                        attrs
                            .entry("otel.links_count".into())
                            .or_insert(JsonValue::Int(lc));
                        attrs
                            .entry("otel.links".into())
                            .or_insert(JsonValue::Array(links));
                    }
                }

                let mut events = Vec::new();
                if let Some(JsonValue::Array(ev_arr)) = sp_map.remove("events") {
                    if ev_arr.len() > MAX_OTLP_EVENTS_PER_SPAN {
                        return Err(DbError::PayloadTooLarge(format!(
                            "OTLP span event count {} exceeds limit {MAX_OTLP_EVENTS_PER_SPAN}",
                            ev_arr.len()
                        )));
                    }
                    events.reserve(ev_arr.len().min(64));
                    for ev in ev_arr {
                        let JsonValue::Object(mut ev_map) = ev else {
                            continue;
                        };
                        let ev_name = take_json_string(&mut ev_map, "name");
                        budget.charge(64usize.saturating_add(ev_name.len()))?;
                        let ts =
                            parse_otlp_ts(&mut ev_map, "timeUnixNano", "time_unix_nano")?
                                .unwrap_or(start_ns);
                        let mut ev_attrs = BTreeMap::new();
                        if let Some(JsonValue::Array(ea)) = ev_map.remove("attributes") {
                            extract_otlp_json_attrs_owned(
                                ea,
                                &mut ev_attrs,
                                false,
                                false,
                                &mut budget,
                            )?;
                        }
                        events.push(SpanEvent {
                            name: ev_name,
                            timestamp_ns: ts,
                            attributes: ev_attrs,
                        });
                    }
                }

                let (status, status_message) =
                    if let Some(JsonValue::Object(mut st_map)) = sp_map.remove("status") {
                        let code = match st_map.get("code") {
                            Some(JsonValue::Int(2)) => SpanStatus::Error,
                            Some(JsonValue::Int(1)) => SpanStatus::Ok,
                            Some(JsonValue::Int(0)) => SpanStatus::Unset,
                            Some(JsonValue::String(s)) => SpanStatus::from_str_loose(s),
                            _ => SpanStatus::Unset,
                        };
                        let msg = take_json_string(&mut st_map, "message");
                        budget.charge(msg.len())?;
                        (code, msg)
                    } else {
                        (SpanStatus::Unset, String::new())
                    };

                // Attach non-canonical lossless raw IDs directly (spoofed keys were already filtered).
                if let Some(raw) = raw_trace_opt {
                    attrs.insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(raw));
                }
                if let Some(raw) = raw_span_opt {
                    attrs.insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String(raw));
                }
                if let Some(raw) = raw_parent_opt {
                    attrs.insert(ATTR_RAW_PARENT_SPAN_ID.into(), JsonValue::String(raw));
                }

                out.push((
                    map_otlp_to_agent_span(
                        trace_id,
                        span_id,
                        parent_span_id,
                        name,
                        start_ns,
                        end_ns,
                        status,
                        status_message,
                        attrs,
                        events,
                    ),
                    had_explicit_trace_id,
                    had_explicit_span_id,
                ));
            }
        }
    }
    Ok(out)
}

/// Parse binary Protobuf OTLP `ExportTraceServiceRequest` (`application/x-protobuf`).
pub fn parse_otlp_protobuf(data: &[u8]) -> Result<Vec<Span>> {
    Ok(parse_otlp_protobuf_with_id_flags(data)?
        .into_iter()
        .map(|(sp, _, _)| sp)
        .collect())
}

/// Parse binary Protobuf OTLP `ExportTraceServiceRequest`, returning `(span, had_explicit_trace_id,
/// had_explicit_span_id)` per span so stream consumers never overwrite wire protobuf IDs.
pub fn parse_otlp_protobuf_with_id_flags(data: &[u8]) -> Result<Vec<(Span, bool, bool)>> {
    let mut r = ProtoReader::new(data);
    let mut out = Vec::new();
    let mut budget = OtlpDecodeBudget::default();
    while let Some((field, wire)) = r.read_tag()? {
        if field == 1 && wire == WireType::LengthDelimited {
            let rs_bytes = r.read_bytes()?;
            decode_resource_spans(rs_bytes, &mut out, &mut budget)?;
        } else {
            r.skip(wire)?;
        }
    }
    Ok(out)
}

fn decode_proto_instrumentation_scope(
    data: &[u8],
    out: &mut BTreeMap<String, JsonValue>,
    budget: &mut OtlpDecodeBudget,
) -> Result<()> {
    let mut r = ProtoReader::new(data);
    let mut name: &str = "";
    let mut version: &str = "";
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (1, WireType::LengthDelimited) => name = read_proto_str(&mut r)?,
            (2, WireType::LengthDelimited) => version = read_proto_str(&mut r)?,
            (3, WireType::LengthDelimited) => {
                if out.len() >= MAX_OTLP_ATTRS_PER_ENTITY {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP scope attributes exceed limit {MAX_OTLP_ATTRS_PER_ENTITY}"
                    )));
                }
                if let Some((k, v)) = decode_kv_depth(r.read_bytes()?, 0, true, budget)? {
                    insert_scope_attr(out, k, v, budget)?;
                }
            }
            _ => r.skip(w)?,
        }
    }
    if !name.is_empty() {
        budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 15 + name.len())?;
        out.insert("otel.scope.name".into(), JsonValue::String(name.to_owned()));
    }
    if !version.is_empty() {
        budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 18 + version.len())?;
        out.insert(
            "otel.scope.version".into(),
            JsonValue::String(version.to_owned()),
        );
    }
    Ok(())
}

fn decode_proto_link(data: &[u8], budget: &mut OtlpDecodeBudget) -> Result<JsonValue> {
    budget.charge(64)?;
    let mut r = ProtoReader::new(data);
    let mut obj = BTreeMap::new();
    let mut link_attrs = BTreeMap::new();
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (1, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if b.len() == 16 {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(b);
                    budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 8 + 32)?;
                    obj.insert("trace_id".into(), JsonValue::String(TraceId(arr).to_hex()));
                } else if !b.is_empty()
                    && let Ok(s) = std::str::from_utf8(b)
                    && !s.trim().is_empty()
                {
                    let trimmed = s.trim();
                    budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 8 + trimmed.len())?;
                    obj.insert("trace_id".into(), JsonValue::String(trimmed.to_owned()));
                }
            }
            (2, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if b.len() == 8 {
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(b);
                    budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 7 + 16)?;
                    obj.insert("span_id".into(), JsonValue::String(SpanId(arr).to_hex()));
                } else if !b.is_empty()
                    && let Ok(s) = std::str::from_utf8(b)
                    && !s.trim().is_empty()
                {
                    let trimmed = s.trim();
                    budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 7 + trimmed.len())?;
                    obj.insert("span_id".into(), JsonValue::String(trimmed.to_owned()));
                }
            }
            (3, WireType::LengthDelimited) => {
                let ts = read_proto_str(&mut r)?;
                if !ts.is_empty() {
                    budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 11 + ts.len())?;
                    obj.insert("trace_state".into(), JsonValue::String(ts.to_owned()));
                }
            }
            (4, WireType::LengthDelimited) => {
                if link_attrs.len() >= MAX_OTLP_ATTRS_PER_ENTITY {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP link attributes exceed limit {MAX_OTLP_ATTRS_PER_ENTITY}"
                    )));
                }
                if let Some((k, v)) = decode_kv_depth(r.read_bytes()?, 0, false, budget)? {
                    link_attrs.insert(k, v);
                }
            }
            _ => r.skip(w)?,
        }
    }
    if !link_attrs.is_empty() {
        obj.insert("attributes".into(), JsonValue::Object(link_attrs));
    }
    Ok(JsonValue::Object(obj))
}

fn decode_resource_spans(
    data: &[u8],
    out: &mut Vec<(Span, bool, bool)>,
    budget: &mut OtlpDecodeBudget,
) -> Result<()> {
    let mut r = ProtoReader::new(data);
    let mut res_attrs = BTreeMap::new();
    let mut res_schema_url: &str = "";
    let mut scope_chunks: Vec<&[u8]> = Vec::with_capacity(4);

    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                // Resource { repeated KeyValue attributes = 1; }
                let rb = r.read_bytes()?;
                let mut rr = ProtoReader::new(rb);
                while let Some((rf, rw)) = rr.read_tag()? {
                    if rf == 1 && rw == WireType::LengthDelimited {
                        if res_attrs.len() >= MAX_OTLP_ATTRS_PER_ENTITY {
                            return Err(DbError::PayloadTooLarge(format!(
                                "OTLP resource attributes exceed limit {MAX_OTLP_ATTRS_PER_ENTITY}"
                            )));
                        }
                        if let Some((k, v)) = decode_kv_depth(rr.read_bytes()?, 0, true, budget)? {
                            res_attrs.insert(k, v);
                        }
                    } else {
                        rr.skip(rw)?;
                    }
                }
            }
            (2, WireType::LengthDelimited) => scope_chunks.push(r.read_bytes()?),
            (3, WireType::LengthDelimited) => res_schema_url = read_proto_str(&mut r)?,
            _ => r.skip(wire)?,
        }
    }
    if !res_schema_url.is_empty() {
        budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 24 + res_schema_url.len())?;
        res_attrs
            .entry("otel.resource.schema_url".into())
            .or_insert_with(|| JsonValue::String(res_schema_url.to_owned()));
    }
    let res_attrs_bytes = attr_map_decoded_bytes(&res_attrs);

    for sc in scope_chunks {
        let mut sr = ProtoReader::new(sc);
        let mut scope_bytes: Option<&[u8]> = None;
        let mut scope_schema_url: &str = "";
        let mut span_chunks: Vec<&[u8]> = Vec::with_capacity(8);
        while let Some((sf, sw)) = sr.read_tag()? {
            match (sf, sw) {
                (1, WireType::LengthDelimited) => scope_bytes = Some(sr.read_bytes()?),
                (2, WireType::LengthDelimited) => span_chunks.push(sr.read_bytes()?),
                (3, WireType::LengthDelimited) => scope_schema_url = read_proto_str(&mut sr)?,
                _ => sr.skip(sw)?,
            }
        }
        let scope_merged: Option<(BTreeMap<String, JsonValue>, usize)> =
            if scope_bytes.is_some() || !scope_schema_url.is_empty() {
                let mut merged = if res_attrs.is_empty() {
                    BTreeMap::new()
                } else {
                    budget.charge(res_attrs_bytes)?;
                    res_attrs.clone()
                };
                if let Some(sb) = scope_bytes {
                    decode_proto_instrumentation_scope(sb, &mut merged, budget)?;
                }
                if !scope_schema_url.is_empty() {
                    budget.charge(OTLP_ATTR_ENTRY_OVERHEAD + 21 + scope_schema_url.len())?;
                    merged.insert(
                        "otel.scope.schema_url".into(),
                        JsonValue::String(scope_schema_url.to_owned()),
                    );
                }
                let merged_bytes = attr_map_decoded_bytes(&merged);
                Some((merged, merged_bytes))
            } else {
                None
            };
        let (base_attrs, base_attrs_bytes) = match scope_merged.as_ref() {
            Some((m, b)) => (m, *b),
            None => (&res_attrs, res_attrs_bytes),
        };
        for sp_bytes in span_chunks {
            if out.len() >= MAX_OTLP_SPANS_PER_REQUEST {
                return Err(DbError::PayloadTooLarge(format!(
                    "OTLP protobuf span count exceeds limit {MAX_OTLP_SPANS_PER_REQUEST}"
                )));
            }
            let sp = decode_proto_span(sp_bytes, base_attrs, base_attrs_bytes, budget)?;
            out.push(sp);
        }
    }
    Ok(())
}

fn decode_proto_span(
    data: &[u8],
    res_attrs: &BTreeMap<String, JsonValue>,
    res_attrs_bytes: usize,
    budget: &mut OtlpDecodeBudget,
) -> Result<(Span, bool, bool)> {
    budget.charge(OTLP_SPAN_BASE_BYTES.saturating_add(res_attrs_bytes))?;
    let mut r = ProtoReader::new(data);
    let mut trace_id: Option<TraceId> = None;
    let mut span_id: Option<SpanId> = None;
    let mut parent_span_id: Option<SpanId> = None;
    let mut trace_state_slice: &str = "";
    let mut name_slice: &str = "";
    let mut otel_span_kind: Option<&'static str> = None;
    let mut start_ns = 0u64;
    let mut end_ns = 0u64;
    let mut attrs = if res_attrs.is_empty() {
        BTreeMap::new()
    } else {
        res_attrs.clone()
    };
    let mut events = Vec::new();
    let mut links = Vec::new();
    let mut status = SpanStatus::Unset;
    let mut status_msg_slice: &str = "";

    let mut raw_trace_opt: Option<String> = None;
    let mut raw_span_opt: Option<String> = None;
    let mut raw_parent_opt: Option<String> = None;

    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if b.len() == 16 {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(b);
                    trace_id = Some(TraceId(arr));
                    raw_trace_opt = None;
                } else if !b.is_empty()
                    && let Ok(s) = std::str::from_utf8(b)
                {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        let (tid, raw) = parse_trace_id_lossless_fast(trimmed);
                        trace_id = Some(tid);
                        raw_trace_opt = raw;
                    }
                }
            }
            (2, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if b.len() == 8 {
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(b);
                    span_id = Some(SpanId(arr));
                    raw_span_opt = None;
                } else if !b.is_empty()
                    && let Ok(s) = std::str::from_utf8(b)
                {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        let (sid, raw) = parse_span_id_lossless_fast(trimmed);
                        span_id = Some(sid);
                        raw_span_opt = raw;
                    }
                }
            }
            (3, WireType::LengthDelimited) => trace_state_slice = read_proto_str(&mut r)?,
            (4, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if b.len() == 8 {
                    if b != [0u8; 8] {
                        let mut arr = [0u8; 8];
                        arr.copy_from_slice(b);
                        parent_span_id = Some(SpanId(arr));
                    } else {
                        parent_span_id = None;
                    }
                    raw_parent_opt = None;
                } else if !b.is_empty()
                    && let Ok(s) = std::str::from_utf8(b)
                {
                    let trimmed = s.trim();
                    if !is_nil_uuid_or_zero_hex(trimmed) {
                        let (pid, raw) = parse_span_id_lossless_fast(trimmed);
                        if !pid.is_zero() {
                            parent_span_id = Some(pid);
                            raw_parent_opt = raw;
                        }
                    }
                }
            }
            (5, WireType::LengthDelimited) => name_slice = read_proto_str(&mut r)?,
            (6, WireType::Varint) => otel_span_kind = otlp_span_kind_from_code(r.read_varint()?),
            (7, WireType::Fixed64) => {
                start_ns = r.read_fixed64()?;
                if !crate::cluster::apply_level::replicated_apply_below(
                    crate::cluster::apply_level::LEVEL_STRICT_SPAN_UINT64_TIMESTAMP,
                ) && start_ns > i64::MAX as u64
                {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid start_time_unix_nano: OTLP timestamp {start_ns} exceeds maximum supported signed 64-bit nanosecond range (i64::MAX)"
                    )));
                }
            }
            (8, WireType::Fixed64) => {
                end_ns = r.read_fixed64()?;
                if !crate::cluster::apply_level::replicated_apply_below(
                    crate::cluster::apply_level::LEVEL_STRICT_SPAN_UINT64_TIMESTAMP,
                ) && end_ns > i64::MAX as u64
                {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid end_time_unix_nano: OTLP timestamp {end_ns} exceeds maximum supported signed 64-bit nanosecond range (i64::MAX)"
                    )));
                }
            }
            (9, WireType::LengthDelimited) => {
                if attrs.len() >= MAX_OTLP_ATTRS_PER_ENTITY {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP span attributes exceed limit {MAX_OTLP_ATTRS_PER_ENTITY}"
                    )));
                }
                if let Some((k, v)) = decode_kv_depth(r.read_bytes()?, 0, true, budget)? {
                    attrs.insert(k, v);
                }
            }
            (11, WireType::LengthDelimited) => {
                if events.len() >= MAX_OTLP_EVENTS_PER_SPAN {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP span events exceed limit {MAX_OTLP_EVENTS_PER_SPAN}"
                    )));
                }
                events.push(decode_proto_event(r.read_bytes()?, budget)?);
            }
            (13, WireType::LengthDelimited) => {
                if links.len() >= MAX_OTLP_LINKS_PER_SPAN {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP span links exceed limit {MAX_OTLP_LINKS_PER_SPAN}"
                    )));
                }
                links.push(decode_proto_link(r.read_bytes()?, budget)?);
            }
            (15, WireType::LengthDelimited) => {
                let (st, msg) = decode_proto_status(r.read_bytes()?)?;
                status = st;
                status_msg_slice = msg;
            }
            _ => r.skip(wire)?,
        }
    }

    budget.charge(
        name_slice
            .len()
            .saturating_add(trace_state_slice.len())
            .saturating_add(status_msg_slice.len()),
    )?;

    if let Some(sk) = otel_span_kind {
        attrs
            .entry("otel.span.kind".into())
            .or_insert_with(|| JsonValue::String(sk.to_owned()));
    }
    if !trace_state_slice.is_empty() {
        attrs
            .entry("otel.trace_state".into())
            .or_insert_with(|| JsonValue::String(trace_state_slice.to_owned()));
    }
    if !links.is_empty() {
        let lc = links.len() as i64;
        attrs
            .entry("otel.links_count".into())
            .or_insert(JsonValue::Int(lc));
        attrs
            .entry("otel.links".into())
            .or_insert(JsonValue::Array(links));
    }

    if let Some(raw) = raw_trace_opt {
        attrs.insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(raw));
    }
    if let Some(raw) = raw_span_opt {
        attrs.insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String(raw));
    }
    if let Some(raw) = raw_parent_opt {
        attrs.insert(ATTR_RAW_PARENT_SPAN_ID.into(), JsonValue::String(raw));
    }

    let had_explicit_trace_id = trace_id.is_some_and(|t| !t.is_zero());
    let had_explicit_span_id = span_id.is_some_and(|s| !s.is_zero());
    Ok((
        map_otlp_to_agent_span(
            trace_id.unwrap_or_else(TraceId::new_random),
            span_id.unwrap_or_else(SpanId::new_random),
            parent_span_id,
            name_slice.to_owned(),
            start_ns,
            end_ns,
            status,
            status_msg_slice.to_owned(),
            attrs,
            events,
        ),
        had_explicit_trace_id,
        had_explicit_span_id,
    ))
}

fn decode_proto_event(data: &[u8], budget: &mut OtlpDecodeBudget) -> Result<SpanEvent> {
    budget.charge(64)?;
    let mut r = ProtoReader::new(data);
    let mut timestamp_ns = 0u64;
    let mut name_slice: &str = "";
    let mut attributes = BTreeMap::new();
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (1, WireType::Fixed64) => {
                timestamp_ns = r.read_fixed64()?;
                if !crate::cluster::apply_level::replicated_apply_below(
                    crate::cluster::apply_level::LEVEL_STRICT_SPAN_UINT64_TIMESTAMP,
                ) && timestamp_ns > i64::MAX as u64
                {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid event time_unix_nano: OTLP timestamp {timestamp_ns} exceeds maximum supported signed 64-bit nanosecond range (i64::MAX)"
                    )));
                }
            }
            (2, WireType::LengthDelimited) => name_slice = read_proto_str(&mut r)?,
            (3, WireType::LengthDelimited) => {
                if attributes.len() >= MAX_OTLP_ATTRS_PER_ENTITY {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP event attributes exceed limit {MAX_OTLP_ATTRS_PER_ENTITY}"
                    )));
                }
                if let Some((k, v)) = decode_kv_depth(r.read_bytes()?, 0, false, budget)? {
                    attributes.insert(k, v);
                }
            }
            _ => r.skip(w)?,
        }
    }
    budget.charge(name_slice.len())?;
    Ok(SpanEvent {
        name: name_slice.to_owned(),
        timestamp_ns,
        attributes,
    })
}

fn decode_proto_status<'a>(data: &'a [u8]) -> Result<(SpanStatus, &'a str)> {
    let mut r = ProtoReader::new(data);
    let mut msg: &'a str = "";
    let mut status = SpanStatus::Unset;
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (2, WireType::LengthDelimited) => msg = read_proto_str(&mut r)?,
            (3, WireType::Varint) => {
                status = match r.read_varint()? {
                    1 => SpanStatus::Ok,
                    2 => SpanStatus::Error,
                    _ => SpanStatus::Unset,
                };
            }
            _ => r.skip(w)?,
        }
    }
    Ok((status, msg))
}

fn decode_kv_depth(
    data: &[u8],
    depth: usize,
    strip_internal_raw_ids: bool,
    budget: &mut OtlpDecodeBudget,
) -> Result<Option<(String, JsonValue)>> {
    if depth > MAX_OTLP_NESTING_DEPTH {
        return Err(DbError::Protobuf("AnyValue nesting depth exceeded".into()));
    }
    let mut r = ProtoReader::new(data);
    let mut key_slice: &str = "";
    let mut val_bytes: Option<&[u8]> = None;
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (1, WireType::LengthDelimited) => key_slice = read_proto_str(&mut r)?,
            (2, WireType::LengthDelimited) => val_bytes = Some(r.read_bytes()?),
            _ => r.skip(w)?,
        }
    }
    if key_slice.is_empty() || (strip_internal_raw_ids && is_internal_raw_id_attr(key_slice)) {
        // Still validate the nested AnyValue wire structure if present so malformed payloads fail closed.
        if let Some(vb) = val_bytes {
            let _ = decode_any_value_depth(vb, depth, budget)?;
        }
        return Ok(None);
    }
    budget.charge(OTLP_ATTR_ENTRY_OVERHEAD.saturating_add(key_slice.len()))?;
    let val = match val_bytes {
        Some(vb) => decode_any_value_depth(vb, depth, budget)?,
        None => {
            budget.charge(8)?;
            JsonValue::Null
        }
    };
    Ok(Some((key_slice.to_owned(), val)))
}

fn decode_any_value_depth(
    data: &[u8],
    depth: usize,
    budget: &mut OtlpDecodeBudget,
) -> Result<JsonValue> {
    if depth > MAX_OTLP_NESTING_DEPTH {
        return Err(DbError::Protobuf("AnyValue nesting depth exceeded".into()));
    }
    let mut r = ProtoReader::new(data);
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (1, WireType::LengthDelimited) => {
                let s = read_proto_str(&mut r)?;
                budget.charge(24usize.saturating_add(s.len()))?;
                return Ok(JsonValue::String(s.to_owned()));
            }
            (2, WireType::Varint) => {
                budget.charge(8)?;
                return Ok(JsonValue::Bool(r.read_varint()? != 0));
            }
            (3, WireType::Varint) => {
                budget.charge(16)?;
                return Ok(JsonValue::Int(r.read_varint()? as i64));
            }
            (4, WireType::Fixed64) => {
                budget.charge(16)?;
                return Ok(JsonValue::Float(f64::from_bits(r.read_fixed64()?)));
            }
            (5, WireType::LengthDelimited) => {
                // ArrayValue { repeated AnyValue values = 1; }
                budget.charge(24)?;
                let ab = r.read_bytes()?;
                let mut ar = ProtoReader::new(ab);
                let mut arr = Vec::new();
                while let Some((af, aw)) = ar.read_tag()? {
                    if af == 1 && aw == WireType::LengthDelimited {
                        if arr.len() >= MAX_OTLP_ARRAY_ELEMENTS {
                            return Err(DbError::PayloadTooLarge(format!(
                                "OTLP ArrayValue length exceeds limit {MAX_OTLP_ARRAY_ELEMENTS}"
                            )));
                        }
                        arr.push(decode_any_value_depth(ar.read_bytes()?, depth + 1, budget)?);
                    } else {
                        ar.skip(aw)?;
                    }
                }
                return Ok(JsonValue::Array(arr));
            }
            (6, WireType::LengthDelimited) => {
                // KeyValueList { repeated KeyValue values = 1; }
                budget.charge(24)?;
                let kb = r.read_bytes()?;
                let mut kr = ProtoReader::new(kb);
                let mut map = BTreeMap::new();
                while let Some((kf, kw)) = kr.read_tag()? {
                    if kf == 1 && kw == WireType::LengthDelimited {
                        if map.len() >= MAX_OTLP_ATTRS_PER_ENTITY {
                            return Err(DbError::PayloadTooLarge(format!(
                                "OTLP KeyValueList length exceeds limit {MAX_OTLP_ATTRS_PER_ENTITY}"
                            )));
                        }
                        if let Some((k, v)) =
                            decode_kv_depth(kr.read_bytes()?, depth + 1, false, budget)?
                        {
                            map.insert(k, v);
                        }
                    } else {
                        kr.skip(kw)?;
                    }
                }
                return Ok(JsonValue::Object(map));
            }
            (7, WireType::LengthDelimited) => {
                let raw = r.read_bytes()?;
                let enc_len = raw.len().div_ceil(3).saturating_mul(4);
                budget.charge(24usize.saturating_add(enc_len))?;
                return Ok(JsonValue::String(crate::codec::base64::base64_encode(raw)));
            }
            _ => r.skip(w)?,
        }
    }
    budget.charge(8)?;
    Ok(JsonValue::Null)
}

fn extract_otlp_json_attrs_owned(
    arr: Vec<JsonValue>,
    out: &mut BTreeMap<String, JsonValue>,
    strip_internal_raw_ids: bool,
    is_scope: bool,
    budget: &mut OtlpDecodeBudget,
) -> Result<()> {
    if out.len().saturating_add(arr.len()) > MAX_OTLP_ATTRS_PER_ENTITY {
        return Err(DbError::PayloadTooLarge(format!(
            "OTLP JSON attribute count exceeds limit {MAX_OTLP_ATTRS_PER_ENTITY}"
        )));
    }
    for kv in arr {
        let JsonValue::Object(mut kv_map) = kv else {
            continue;
        };
        let Some(JsonValue::String(k)) = kv_map.remove("key") else {
            continue;
        };
        if strip_internal_raw_ids && is_internal_raw_id_attr(&k) {
            continue;
        }
        let Some(val_obj) = kv_map.remove("value") else {
            continue;
        };
        budget.charge(OTLP_ATTR_ENTRY_OVERHEAD.saturating_add(k.len()))?;
        let v = decode_otlp_json_anyvalue_owned(val_obj, 0, budget)?;
        if is_scope {
            insert_scope_attr(out, k, v, budget)?;
        } else {
            out.insert(k, v);
        }
    }
    Ok(())
}

fn decode_otlp_json_anyvalue_owned(
    v: JsonValue,
    depth: usize,
    budget: &mut OtlpDecodeBudget,
) -> Result<JsonValue> {
    if depth > MAX_OTLP_NESTING_DEPTH {
        return Err(DbError::InvalidArgument(
            "OTLP JSON AnyValue nesting depth exceeded".into(),
        ));
    }
    let JsonValue::Object(mut obj) = v else {
        budget.charge(json_value_decoded_bytes(&v))?;
        return Ok(v);
    };
    if let Some(JsonValue::String(s)) = take_json_field(&mut obj, "stringValue", "string_value") {
        budget.charge(24usize.saturating_add(s.len()))?;
        return Ok(JsonValue::String(s));
    }
    if let Some(val) = take_json_field(&mut obj, "intValue", "int_value")
        && let Some(i) = val.as_i64()
    {
        budget.charge(16)?;
        return Ok(JsonValue::Int(i));
    }
    if let Some(val) = take_json_field(&mut obj, "doubleValue", "double_value")
        && let Some(f) = val.as_f64()
    {
        budget.charge(16)?;
        return Ok(JsonValue::Float(f));
    }
    if let Some(val) = take_json_field(&mut obj, "boolValue", "bool_value")
        && let Some(b) = val.as_bool()
    {
        budget.charge(8)?;
        return Ok(JsonValue::Bool(b));
    }
    if let Some(JsonValue::Object(mut arr_obj)) =
        take_json_field(&mut obj, "arrayValue", "array_value")
        && let Some(JsonValue::Array(vals)) = arr_obj.remove("values")
    {
        if vals.len() > MAX_OTLP_ARRAY_ELEMENTS {
            return Err(DbError::PayloadTooLarge(format!(
                "OTLP JSON arrayValue length {} exceeds limit {MAX_OTLP_ARRAY_ELEMENTS}",
                vals.len()
            )));
        }
        budget.charge(24)?;
        let mut out = Vec::with_capacity(vals.len().min(64));
        for item in vals {
            out.push(decode_otlp_json_anyvalue_owned(item, depth + 1, budget)?);
        }
        return Ok(JsonValue::Array(out));
    }
    if let Some(JsonValue::Object(mut kv_obj)) =
        take_json_field(&mut obj, "kvlistValue", "kvlist_value")
        && let Some(JsonValue::Array(vals)) = kv_obj.remove("values")
    {
        if vals.len() > MAX_OTLP_ATTRS_PER_ENTITY {
            return Err(DbError::PayloadTooLarge(format!(
                "OTLP JSON kvlistValue length {} exceeds limit {MAX_OTLP_ATTRS_PER_ENTITY}",
                vals.len()
            )));
        }
        budget.charge(24)?;
        let mut out = BTreeMap::new();
        for kv in vals {
            if let JsonValue::Object(mut entry) = kv
                && let Some(JsonValue::String(k)) = entry.remove("key")
                && let Some(val) = entry.remove("value")
            {
                budget.charge(OTLP_ATTR_ENTRY_OVERHEAD.saturating_add(k.len()))?;
                out.insert(
                    k,
                    decode_otlp_json_anyvalue_owned(val, depth + 1, budget)?,
                );
            }
        }
        return Ok(JsonValue::Object(out));
    }
    if let Some(JsonValue::String(b)) = take_json_field(&mut obj, "bytesValue", "bytes_value") {
        budget.charge(24usize.saturating_add(b.len()))?;
        return Ok(JsonValue::String(b));
    }
    let fallback = JsonValue::Object(obj);
    budget.charge(json_value_decoded_bytes(&fallback))?;
    Ok(fallback)
}

#[inline]
fn get_attr_str<'a>(attrs: &'a BTreeMap<String, JsonValue>, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(v) = attrs.get(k)
            && let Some(s) = v.as_str()
        {
            return Some(s);
        }
    }
    None
}

#[inline]
fn get_attr_string(attrs: &BTreeMap<String, JsonValue>, keys: &[&str]) -> String {
    get_attr_str(attrs, keys).map(str::to_owned).unwrap_or_default()
}

#[inline]
fn get_attr_u64(attrs: &BTreeMap<String, JsonValue>, keys: &[&str]) -> u64 {
    for &k in keys {
        if let Some(v) = attrs.get(k)
            && let Some(u) = v.as_u64()
        {
            return u;
        }
    }
    0
}

/// OpenInference sends flattened keys, sometimes with only tool calls or
/// multipart fields at an index. Collect present indices in numeric order
/// without allocating messages for holes or looking up synthesized keys.
fn indexed_messages<'a>(
    attrs: &'a BTreeMap<String, JsonValue>,
    prefix: &str,
    separator: &str,
) -> BTreeMap<usize, (&'a str, &'a str)> {
    let mut messages = BTreeMap::new();
    for (key, value) in attrs.range::<str, _>((Included(prefix), Unbounded)) {
        let Some(rest) = key.strip_prefix(prefix) else { break };
        let Some((index, field)) = rest.split_once(separator) else { continue };
        let Ok(i) = index.parse::<usize>() else { continue };
        if i >= MAX_INDEXED_MESSAGES || index.starts_with('+') || field.is_empty() {
            continue;
        }
        let message = messages.entry(i).or_insert(("user", ""));
        match (field, value.as_str()) {
            ("role", Some(role)) => message.0 = role,
            ("content", Some(content)) => message.1 = content,
            _ => {}
        }
    }
    messages
}

fn traceloop_kind(value: &str) -> Option<SpanKind> {
    match value.trim().to_ascii_lowercase().as_str() {
        "workflow" | "task" => Some(SpanKind::Chain),
        "agent" => Some(SpanKind::Agent),
        "tool" => Some(SpanKind::Tool),
        _ => None,
    }
}

fn request_kind(value: &str) -> Option<SpanKind> {
    match value.trim().to_ascii_lowercase().as_str() {
        "chat" | "completion" => Some(SpanKind::Llm),
        "embedding" | "embeddings" => Some(SpanKind::Embedding),
        "rerank" => Some(SpanKind::Retriever),
        _ => None,
    }
}

/// Map OTel GenAI (`gen_ai.*`), MCP (`mcp.*`), and OpenInference (`openinference.*`, `llm.*`)
/// attributes into TrajectDB's first-class `Span` columns & structured messages.
#[allow(clippy::too_many_arguments)]
fn map_otlp_to_agent_span(
    trace_id: TraceId,
    span_id: SpanId,
    parent_span_id: Option<SpanId>,
    name: String,
    start_ns: u64,
    end_ns: u64,
    mut status: SpanStatus,
    mut status_message: String,
    mut attrs: BTreeMap<String, JsonValue>,
    events: Vec<SpanEvent>,
) -> Span {
    let operation_name = get_attr_string(
        &attrs,
        &[
            "gen_ai.operation.name",
            "mcp.method.name",
            "voice.operation",
            "botx.operation",
            "robot.operation",
            "computer_use.operation",
        ],
    );
    let explicit_kind = get_attr_str(
        &attrs,
        &[
            "openinference.span.kind",
            "fi.span.kind",
            "langfuse.observation.type",
        ],
    )
    .unwrap_or("");
    let mcp_method = get_attr_string(&attrs, &["mcp.method.name", "mcp.method"]);
    let mcp_server = get_attr_str(&attrs, &["mcp.server.name", "mcp.server"]).unwrap_or("");
    let mcp_resource_uri = get_attr_string(&attrs, &["mcp.resource.uri", "mcp.resource_uri"]);
    let raw_tool_name = get_attr_str(
        &attrs,
        &[
            "gen_ai.tool.name",
            "tool.name",
            "mcp.tool.name",
            "mcp.tool",
            "botx.action.name",
            "robot.action.name",
            "computer_use.action",
            "voice.tool.name",
        ],
    )
    .unwrap_or("");
    let tool_name = if !mcp_server.is_empty()
        && !raw_tool_name.is_empty()
        && !raw_tool_name.contains('/')
    {
        let mut s = String::with_capacity(mcp_server.len() + 1 + raw_tool_name.len());
        s.push_str(mcp_server);
        s.push('/');
        s.push_str(raw_tool_name);
        s
    } else if raw_tool_name.is_empty() {
        String::new()
    } else {
        raw_tool_name.to_owned()
    };

    if let Some(mcp_err_code) =
        get_attr_str(&attrs, &["mcp.error.code", "mcp.error_code"]).filter(|s| !s.is_empty())
        && status != SpanStatus::Error
    {
        status = SpanStatus::Error;
        if status_message.is_empty() {
            let emsg = get_attr_str(&attrs, &["mcp.error.message", "mcp.error_message"])
                .unwrap_or("");
            status_message = if emsg.is_empty() {
                format!("mcp_error:{mcp_err_code}")
            } else {
                format!("{mcp_err_code}: {emsg}")
            };
        }
    }

    let model = get_attr_string(
        &attrs,
        &[
            "gen_ai.request.model",
            "gen_ai.response.model",
            "llm.model_name",
            "voice.model",
            "voice.asr.model",
            "voice.tts.model",
            "botx.policy.model",
            "robot.policy.model",
        ],
    );
    let provider = get_attr_string(
        &attrs,
        &[
            "gen_ai.provider.name",
            "gen_ai.system",
            "llm.provider",
            "voice.provider",
            "voice.asr.provider",
            "voice.tts.provider",
            "botx.vendor",
        ],
    );
    let agent_name = get_attr_string(
        &attrs,
        &[
            "gen_ai.agent.name",
            "agent.name",
            "voice.agent.name",
            "botx.agent_name",
            "robot.agent_name",
            "service.name",
        ],
    );
    let agent_version = get_attr_string(
        &attrs,
        &[
            "gen_ai.agent.version",
            "voice.agent.version",
            "botx.firmware.version",
            "service.version",
        ],
    );
    // Resolve established aliases first, including integer IDs used by
    // legacy erasure. An association must not change that user's identity.
    let identity = |keys: &[&str], fallback: &[&str]| {
        SpanIdentity::from_attrs(&attrs, keys)
            .or_else(|| SpanIdentity::from_attrs(&attrs, fallback))
            .map(SpanIdentity::into_string)
            .unwrap_or_default()
    };
    let session_id = identity(&[
        "session.id",
        "fi.session.id",
        "langfuse.session.id",
        "mcp.session.id",
        "mcp.session_id",
        "gen_ai.conversation.id",
        "voice.session_id",
        "livekit.room.sid",
        "rtc.room_id",
        "call.id",
        "botx.session_id",
    ], &["traceloop.association.properties.session_id"]);
    let conversation_id = identity(&[
        "gen_ai.conversation.id",
        "fi.session.id",
        "langfuse.session.id",
        "voice.conversation_id",
        "voice.session_id",
        "call.id",
        "livekit.room.name",
        "session.id",
    ], &[]);
    let user_id = identity(OTLP_USER_ID_KEYS, &["traceloop.association.properties.user_id"]);
    let generation_id = get_attr_string(
        &attrs,
        &[
            "trajectdb.generation_id",
            "rl.generation_id",
            "botx.policy.version",
            "robot.policy.version",
            "policy.generation_id",
        ],
    );
    let rollout_group_id = get_attr_string(
        &attrs,
        &[
            "trajectdb.rollout_group_id",
            "rl.group_id",
            "botx.episode_id",
            "lerobot.episode_id",
            "robot.episode_id",
            "eval.task_id",
        ],
    );
    let embodiment_id = get_attr_string(
        &attrs,
        &[
            "trajectdb.embodiment_id",
            "botx.embodiment_id",
            "botx.robot_id",
            "robot.embodiment_id",
            "robot.id",
            "robot.serial",
            "lerobot.robot_type",
            "device.id",
            "device.serial",
        ],
    );
    let finish_reason = attrs
        .get("gen_ai.response.finish_reasons")
        .and_then(|v| {
            v.as_str().map(str::to_owned).or_else(|| {
                v.as_array()
                    .and_then(|a| a.first())
                    .and_then(|x| x.as_str())
                    .map(str::to_owned)
            })
        })
        .unwrap_or_else(|| get_attr_string(&attrs, &["llm.finish_reason"]));
    let experiment_id = get_attr_string(&attrs, &["trajectdb.experiment_id", "eval.experiment_id"]);
    let dataset_item_id =
        get_attr_string(&attrs, &["trajectdb.dataset_item_id", "eval.dataset_item_id"]);

    let kind = if !explicit_kind.is_empty() {
        SpanKind::from_str_loose(explicit_kind)
    } else if let Some(kind) = get_attr_str(&attrs, &["traceloop.span.kind"]).and_then(traceloop_kind) {
        kind
    } else if !mcp_method.is_empty() || !mcp_server.is_empty() || !mcp_resource_uri.is_empty() {
        SpanKind::Mcp
    } else if operation_name == "execute_tool" || !tool_name.is_empty() {
        SpanKind::Tool
    } else if operation_name == "invoke_agent" || name.starts_with("invoke_agent") {
        SpanKind::Agent
    } else if operation_name == "embeddings" {
        SpanKind::Embedding
    } else if operation_name == "chat" {
        SpanKind::Llm
    } else if let Some(kind) = get_attr_str(&attrs, &["llm.request.type"]).and_then(request_kind) {
        kind
    } else if !model.is_empty() {
        SpanKind::Llm
    } else {
        SpanKind::Custom
    };
    // Traceloop names every kind of entity, so this key cannot imply Tool.
    let tool_name = if kind == SpanKind::Tool && tool_name.is_empty() {
        get_attr_string(&attrs, &["traceloop.entity.name"])
    } else {
        tool_name
    };

    let input_tokens = get_attr_u64(
        &attrs,
        &[
            "gen_ai.usage.input_tokens",
            "gen_ai.usage.prompt_tokens",
            "llm.token_count.prompt",
        ],
    );
    let output_tokens = get_attr_u64(
        &attrs,
        &[
            "gen_ai.usage.output_tokens",
            "gen_ai.usage.completion_tokens",
            "llm.token_count.completion",
        ],
    );
    let openllmetry_cache_aliases =
        !crate::cluster::apply_level::legacy_otlp_openllmetry_cache_aliases_active();
    let cache_read_tokens = if openllmetry_cache_aliases {
        get_attr_u64(
            &attrs,
            &[
                "gen_ai.usage.cache_read.input_tokens",
                "llm.token_count.prompt_details.cache_read",
                "gen_ai.usage.cache_read_input_tokens",
            ],
        )
    } else {
        get_attr_u64(
            &attrs,
            &[
                "gen_ai.usage.cache_read.input_tokens",
                "llm.token_count.prompt_details.cache_read",
            ],
        )
    };
    let cache_write_tokens = if openllmetry_cache_aliases {
        get_attr_u64(
            &attrs,
            &[
                "gen_ai.usage.cache_creation.input_tokens",
                "llm.token_count.prompt_details.cache_write",
                "gen_ai.usage.cache_creation_input_tokens",
            ],
        )
    } else {
        get_attr_u64(
            &attrs,
            &[
                "gen_ai.usage.cache_creation.input_tokens",
                "llm.token_count.prompt_details.cache_write",
            ],
        )
    };
    let reasoning_tokens = get_attr_u64(
        &attrs,
        &[
            "gen_ai.usage.reasoning.output_tokens",
            "llm.token_count.completion_details.reasoning",
        ],
    );
    let cost_usd = attrs
        .get("gen_ai.usage.cost_usd")
        .or_else(|| attrs.get("llm.cost.total"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);

    let (input_messages, chat_input_level_sensitive) =
        crate::model::span::track_chat_input_level_sensitivity(|| {
            if let Some(raw_msgs) = attrs.get("gen_ai.input.messages") {
                if let Some(arr) = raw_msgs.as_array() {
                    arr.iter().filter_map(ChatMessage::from_json).collect()
                } else if let Some(s) = raw_msgs.as_str()
                    && let Ok(JsonValue::Array(arr)) = json::parse(s)
                {
                    arr.into_iter()
                        .filter_map(ChatMessage::from_json_owned)
                        .collect()
                } else {
                    Vec::new()
                }
            } else {
                let mut indexed = indexed_messages(&attrs, "llm.input_messages.", ".message.");
                if indexed.is_empty() {
                    indexed = indexed_messages(&attrs, "gen_ai.prompt.", ".");
                }
                indexed
                    .into_values()
                    .map(|(r, c)| ChatMessage::new(r, c))
                    .collect()
            }
        });

    let legacy_otlp_output_projection = {
        #[cfg(feature = "full")]
        {
            crate::cluster::apply_level::replicated_apply_below(
                crate::cluster::apply_level::LEVEL_OTLP_OUTPUT_TEXT_PROJECTION,
            )
        }
        #[cfg(not(feature = "full"))]
        {
            false
        }
    };
    let output_text = if legacy_otlp_output_projection {
        get_attr_str(
            &attrs,
            &[
                "gen_ai.output.messages",
                "langfuse.observation.output",
                "output.value",
                "llm.output_messages.0.message.content",
                "voice.transcript.agent",
                "voice.transcript",
                "asr.transcript",
            ],
        )
        .map(str::to_owned)
        .unwrap_or_else(|| {
            indexed_messages(&attrs, "gen_ai.completion.", ".")
                .into_values()
                .filter_map(|(_, content)| (!content.is_empty()).then_some(content))
                .collect::<Vec<_>>()
                .join("\n")
        })
    } else {
        attrs
            .get("gen_ai.output.messages")
            .and_then(extract_output_messages_text)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                get_attr_str(
                    &attrs,
                    &[
                        "langfuse.observation.output",
                        "output.value",
                        "llm.output_messages.0.message.content",
                        "voice.transcript.agent",
                        "voice.transcript",
                        "asr.transcript",
                    ],
                )
                .map(str::to_owned)
            })
            .unwrap_or_else(|| {
                indexed_messages(&attrs, "gen_ai.completion.", ".")
                    .into_values()
                    .filter_map(|(_, content)| (!content.is_empty()).then_some(content))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
    };
    // Avoid cloning potentially multi-KB `input.value`/`output.value` for non-tool/non-MCP spans!
    let (tool_args, tool_result) = if matches!(kind, SpanKind::Tool | SpanKind::Mcp) {
        (
            get_attr_string(
                &attrs,
                &[
                    "gen_ai.tool.call.arguments",
                    "mcp.tool.arguments",
                    "mcp.tool.args",
                    "botx.action.params",
                    "robot.action.target",
                    "computer_use.action.args",
                    "input.value",
                    "traceloop.entity.input",
                ],
            ),
            get_attr_string(
                &attrs,
                &[
                    "gen_ai.tool.call.result",
                    "mcp.tool.result",
                    "tool.result",
                    "botx.action.result",
                    "robot.action.outcome",
                    "output.value",
                    "traceloop.entity.output",
                ],
            ),
        )
    } else {
        (String::new(), String::new())
    };
    let step_index = get_attr_u64(&attrs, &["gen_ai.agent.step_index", "trajectdb.step_index"]) as u32;

    // Promote FutureAGI (`fi.*`), Langfuse (`langfuse.*`), and OTel multi-tenant/prompt/gateway
    // fields into canonical shredded attribute keys so SQL `WHERE project_id = '...'` & RLS work natively!
    for (dst, srcs) in [
        ("project_id", &["project.id", "fi.project.id", "langfuse.project.id"][..]),
        ("org_id", &["org.id", "organization.id", "fi.org.id"][..]),
        ("workspace_id", &["workspace.id", "fi.workspace.id"][..]),
    ] {
        if !attrs.contains_key(dst)
            && let Some(id) = SpanIdentity::first(
                srcs.iter().filter_map(|&key| attrs.get(key)),
                |s| (!s.is_empty()).then_some(s),
            )
        {
            let value = id.into_string();
            attrs.insert(dst.into(), JsonValue::String(value));
        }
    }
    for (dst, srcs) in [
        ("environment", &["deployment.environment", "langfuse.environment", "fi.environment"][..]),
        ("prompt_name", &["langfuse.prompt.name", "gen_ai.prompt.name", "fi.prompt.name"][..]),
        ("prompt_version", &["langfuse.prompt.version", "fi.prompt.version_id", "gen_ai.prompt.version"][..]),
        ("trace_name", &["fi.trace.name", "langfuse.trace.name"][..]),
        ("guardrail_policy", &["guardrail.policy", "fi.guardrail.policy"][..]),
    ] {
        if !attrs.contains_key(dst) {
            let promoted = srcs
                .iter()
                .find_map(|&k| {
                    attrs
                        .get(k)
                        .and_then(|val| val.as_str())
                        .filter(|s| !s.is_empty())
                })
                .map(str::to_owned);
            if let Some(val) = promoted {
                attrs.insert(dst.into(), JsonValue::String(val));
            }
        }
    }
    if !attrs.contains_key("ttft_ms")
        && let Some(ttft) = attrs
            .get("gen_ai.latency.ttft_ms")
            .or_else(|| attrs.get("llm.ttft_ms"))
            .and_then(|v| v.as_f64())
    {
        attrs.insert("ttft_ms".into(), JsonValue::Float(ttft));
    }

    Span {
        trace_id,
        span_id,
        parent_span_id,
        session_id,
        conversation_id,
        user_id,
        agent_name,
        agent_version,
        generation_id,
        rollout_group_id,
        embodiment_id,
        name,
        operation_name,
        kind,
        provider,
        model,
        start_ns,
        end_ns,
        status,
        status_message,
        finish_reason,
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_write_tokens,
        reasoning_tokens,
        cost_usd,
        step_index,
        tool_name,
        mcp_method,
        mcp_resource_uri,
        chat_input_level_sensitive,
        input_messages,
        output_text,
        tool_args,
        tool_result,
        experiment_id,
        dataset_item_id,
        attributes: attrs,
        events,
        ..Span::default()
    }
}

/// Extract text parts from a message's `parts` or `content` array.
fn extract_message_parts_text(parts: &[JsonValue]) -> String {
    let mut text = String::new();
    for part in parts {
        match part {
            JsonValue::String(s) => text.push_str(s),
            JsonValue::Object(map) => {
                let kind = map.get("type").and_then(JsonValue::as_str);
                if matches!(kind, None | Some("text") | Some("output_text"))
                    && let Some(s) = map
                        .get("content")
                        .or_else(|| map.get("text"))
                        .and_then(JsonValue::as_str)
                {
                    text.push_str(s);
                }
            }
            _ => {}
        }
    }
    text
}

/// Extract `(role, text)` from a single GenAI output message object or string.
fn extract_single_output_message_text(msg: &JsonValue) -> Option<(Option<&str>, String)> {
    match msg {
        JsonValue::String(s) => Some((None, s.clone())),
        JsonValue::Object(map) => {
            let role = map.get("role").and_then(JsonValue::as_str);
            let text = match map.get("content") {
                Some(JsonValue::String(s)) => s.clone(),
                Some(JsonValue::Array(parts)) => extract_message_parts_text(parts),
                Some(JsonValue::Null) | None => map
                    .get("parts")
                    .and_then(JsonValue::as_array)
                    .map(extract_message_parts_text)
                    .or_else(|| {
                        map.get("message")
                            .and_then(extract_single_output_message_text)
                            .map(|(_, t)| t)
                    })
                    .unwrap_or_default(),
                Some(other) => other.to_canonical_string(),
            };
            Some((role, text))
        }
        _ => None,
    }
}

/// Convert a Python-repr single-quoted message envelope (e.g. `[{'role': 'assistant', ...}]`)
/// into valid JSON when strict `json::parse` fails.
fn parse_py_envelope_fallback(s: &str) -> Option<JsonValue> {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + 16);
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let ch = s[i..].chars().next()?;
        let clen = ch.len_utf8();
        if in_single {
            if ch == '\\' && i + 1 < bytes.len() {
                let next = s[i + 1..].chars().next()?;
                match next {
                    '\'' => out.push('\''),
                    '"' => out.push_str("\\\""),
                    _ => {
                        out.push('\\');
                        out.push(next);
                    }
                }
                i += 1 + next.len_utf8();
                continue;
            } else if ch == '\'' {
                in_single = false;
                out.push('"');
            } else if ch == '"' {
                out.push_str("\\\"");
            } else {
                out.push(ch);
            }
            i += clen;
        } else if in_double {
            if ch == '\\' && i + 1 < bytes.len() {
                let next = s[i + 1..].chars().next()?;
                out.push('\\');
                out.push(next);
                i += 1 + next.len_utf8();
                continue;
            } else if ch == '"' {
                in_double = false;
            }
            out.push(ch);
            i += clen;
        } else if ch == '\'' {
            in_single = true;
            out.push('"');
            i += clen;
        } else if ch == '"' {
            in_double = true;
            out.push('"');
            i += clen;
        } else if s[i..].starts_with("None")
            && !s[i + 4..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        {
            out.push_str("null");
            i += 4;
        } else if s[i..].starts_with("True")
            && !s[i + 4..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        {
            out.push_str("true");
            i += 4;
        } else if s[i..].starts_with("False")
            && !s[i + 5..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        {
            out.push_str("false");
            i += 5;
        } else {
            out.push(ch);
            i += clen;
        }
    }
    if in_single || in_double {
        return None;
    }
    json::parse(&out).ok()
}

/// Project `gen_ai.output.messages` (OTLP `arrayValue` of `kvlistValue`, serialized JSON array/object
/// envelope, or plain completion string) into plain completion text for `spans.output_text`.
fn extract_output_messages_text(raw: &JsonValue) -> Option<String> {
    match raw {
        JsonValue::Array(arr) => {
            let mut assistant_texts = Vec::new();
            let mut all_texts = Vec::new();
            for item in arr {
                if let Some((role, text)) = extract_single_output_message_text(item)
                    && !text.is_empty()
                {
                    if role.is_some_and(|r| r.eq_ignore_ascii_case("assistant")) {
                        assistant_texts.push(text.clone());
                    }
                    all_texts.push(text);
                }
            }
            let chosen = if !assistant_texts.is_empty() {
                assistant_texts
            } else {
                all_texts
            };
            if chosen.is_empty() {
                None
            } else {
                Some(chosen.join("\n"))
            }
        }
        JsonValue::Object(_) => extract_single_output_message_text(raw)
            .map(|(_, text)| text)
            .filter(|t| !t.is_empty()),
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.starts_with('[') || trimmed.starts_with('{') {
                let parsed = json::parse(trimmed)
                    .ok()
                    .or_else(|| parse_py_envelope_fallback(trimmed));
                if let Some(val @ (JsonValue::Array(_) | JsonValue::Object(_))) = parsed {
                    // Only treat parsed JSON/Python containers as GenAI message envelopes when
                    // they contain message objects with extractable text; preserve plain JSON-mode
                    // completions (`{"answer":42}`, `[1,2,3]`, `["a","b"]`) verbatim.
                    let has_msg_object = match &val {
                        JsonValue::Object(_) => true,
                        JsonValue::Array(items) => {
                            items.iter().any(|item| matches!(item, JsonValue::Object(_)))
                        }
                        _ => false,
                    };
                    if has_msg_object
                        && let Some(extracted) = extract_output_messages_text(&val)
                    {
                        return Some(extracted);
                    }
                }
            }
            Some(s.clone())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::protobuf::ProtoWriter;

    fn kv_str(key: &str, val: &str) -> Vec<u8> {
        let mut av = ProtoWriter::new();
        av.write_string(1, val);
        let mut kv = ProtoWriter::new();
        kv.write_string(1, key);
        kv.write_message(2, &av.buf);
        kv.buf
    }

    fn kv_int(key: &str, val: u64) -> Vec<u8> {
        let mut av = ProtoWriter::new();
        av.write_varint(3, val);
        let mut kv = ProtoWriter::new();
        kv.write_string(1, key);
        kv.write_message(2, &av.buf);
        kv.buf
    }

    fn kv_double(key: &str, val: f64) -> Vec<u8> {
        let mut av = ProtoWriter::new();
        av.write_double(4, val);
        let mut kv = ProtoWriter::new();
        kv.write_string(1, key);
        kv.write_message(2, &av.buf);
        kv.buf
    }

    fn wrap_single_span_req(res_kvs: &[Vec<u8>], span_bytes: &[u8], resource_after: bool) -> Vec<u8> {
        let mut res = ProtoWriter::new();
        for kv in res_kvs {
            res.write_message(1, kv);
        }
        let mut ss = ProtoWriter::new();
        ss.write_message(2, span_bytes);
        let mut rs = ProtoWriter::new();
        if resource_after {
            rs.write_message(2, &ss.buf);
            if !res_kvs.is_empty() {
                rs.write_message(1, &res.buf);
            }
        } else {
            if !res_kvs.is_empty() {
                rs.write_message(1, &res.buf);
            }
            rs.write_message(2, &ss.buf);
        }
        let mut req = ProtoWriter::new();
        req.write_message(1, &rs.buf);
        req.buf
    }

    #[test]
    fn embeddings_json_and_protobuf() {
        let json = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{
            "traceId":"0123456789abcdeffedcba9876543210","spanId":"1122334455667788",
            "name":"embed","attributes":[
                {"key":"gen_ai.operation.name","value":{"stringValue":"embeddings"}},
                {"key":"gen_ai.request.model","value":{"stringValue":"text-embedding-3-small"}}
            ]
        }]}]}]}"#;
        let mut span = ProtoWriter::new();
        span.write_bytes(1, &TraceId::from_hex("0123456789abcdeffedcba9876543210").unwrap().0);
        span.write_bytes(2, &SpanId::from_hex("1122334455667788").unwrap().0);
        span.write_string(5, "embed");
        span.write_message(9, &kv_str("gen_ai.operation.name", "embeddings"));
        span.write_message(9, &kv_str("gen_ai.request.model", "text-embedding-3-small"));
        let proto = wrap_single_span_req(&[], &span.buf, false);
        let json_spans = parse_otlp_json(json).unwrap();
        let proto_spans = parse_otlp_protobuf(&proto).unwrap();
        for spans in [&json_spans, &proto_spans] {
            assert_eq!(spans.len(), 1);
            assert_eq!(spans[0].operation_name, "embeddings");
            assert_eq!(spans[0].model, "text-embedding-3-small");
        }
        assert_eq!(
            (json_spans[0].kind, proto_spans[0].kind),
            (SpanKind::Embedding, SpanKind::Embedding),
        );
    }

    fn gen_ai_json(tid: TraceId, sid: SpanId, pid: SpanId, usage: &str) -> String {
        format!(
            r#"{{
              "resourceSpans": [{{
                "resource": {{
                  "attributes": [
                    {{"key": "service.name", "value": {{"stringValue": "coding-agent"}}}},
                    {{"key": "fi.project.id", "value": {{"stringValue": "proj-alpha"}}}},
                    {{"key": "__trajectdb_raw_span_id", "value": {{"stringValue": "spoofed-res"}}}}
                  ]
                }},
                "scopeSpans": [{{
                  "spans": [{{
                    "traceId": "{}",
                    "spanId": "{}",
                    "parentSpanId": "{}",
                    "name": "chat claude-sonnet-4",
                    "startTimeUnixNano": "1700000000000000000",
                    "endTimeUnixNano": "1700000000450000000",
                    "status": {{"code": 1, "message": "ok"}},
                    "attributes": [
                      {{"key": "gen_ai.operation.name", "value": {{"stringValue": "chat"}}}},
                      {{"key": "gen_ai.provider.name", "value": {{"stringValue": "anthropic"}}}},
                      {{"key": "gen_ai.request.model", "value": {{"stringValue": "claude-sonnet-4"}}}},
                      {usage},
                      {{"key": "gen_ai.latency.ttft_ms", "value": {{"doubleValue": 42.5}}}},
                      {{"key": "llm.input_messages.0.message.role", "value": {{"stringValue": "system"}}}},
                      {{"key": "llm.input_messages.0.message.content", "value": {{"stringValue": "Be helpful"}}}},
                      {{"key": "llm.input_messages.1.message.role", "value": {{"stringValue": "user"}}}},
                      {{"key": "llm.input_messages.1.message.content", "value": {{"stringValue": "Solve x+1=2"}}}},
                      {{"key": "output.value", "value": {{"stringValue": "x = 1"}}}},
                      {{"key": "__trajectdb_raw_span_id", "value": {{"stringValue": "spoofed-span"}}}}
                    ],
                    "events": [{{
                      "name": "token.first",
                      "timeUnixNano": "1700000000042500000",
                      "attributes": [{{"key": "chunk", "value": {{"intValue": 1}}}}]
                    }}]
                  }}]
                }}]
              }}]
            }}"#,
            tid.to_hex(),
            sid.to_hex(),
            pid.to_hex(),
        )
    }

    #[test]
    fn test_otlp_json_and_protobuf_full_parity() {
        let tid = TraceId([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        let sid = SpanId([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        let pid = SpanId([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01]);
        let json_payload = gen_ai_json(
            tid,
            sid,
            pid,
            r#"{"key": "gen_ai.usage.input_tokens", "value": {"intValue": "1200"}},
               {"key": "gen_ai.usage.output_tokens", "value": {"intValue": 300}}"#,
        );

        let mut ev = ProtoWriter::new();
        ev.write_fixed64(1, 1_700_000_000_042_500_000);
        ev.write_string(2, "token.first");
        ev.write_message(3, &kv_int("chunk", 1));

        let mut st = ProtoWriter::new();
        st.write_string(2, "ok");
        st.write_varint(3, 1);

        let mut sp = ProtoWriter::new();
        sp.write_bytes(1, &tid.0);
        sp.write_bytes(2, &sid.0);
        sp.write_bytes(4, &pid.0);
        sp.write_string(5, "chat claude-sonnet-4");
        sp.write_fixed64(7, 1_700_000_000_000_000_000);
        sp.write_fixed64(8, 1_700_000_000_450_000_000);
        sp.write_message(9, &kv_str("gen_ai.operation.name", "chat"));
        sp.write_message(9, &kv_str("gen_ai.provider.name", "anthropic"));
        sp.write_message(9, &kv_str("gen_ai.request.model", "claude-sonnet-4"));
        sp.write_message(9, &kv_int("gen_ai.usage.input_tokens", 1200));
        sp.write_message(9, &kv_int("gen_ai.usage.output_tokens", 300));
        sp.write_message(9, &kv_double("gen_ai.latency.ttft_ms", 42.5));
        sp.write_message(9, &kv_str("llm.input_messages.0.message.role", "system"));
        sp.write_message(9, &kv_str("llm.input_messages.0.message.content", "Be helpful"));
        sp.write_message(9, &kv_str("llm.input_messages.1.message.role", "user"));
        sp.write_message(9, &kv_str("llm.input_messages.1.message.content", "Solve x+1=2"));
        sp.write_message(9, &kv_str("output.value", "x = 1"));
        sp.write_message(9, &kv_str("__trajectdb_raw_span_id", "spoofed-span"));
        sp.write_message(11, &ev.buf);
        sp.write_message(15, &st.buf);

        let res_kvs = vec![
            kv_str("service.name", "coding-agent"),
            kv_str("fi.project.id", "proj-alpha"),
            kv_str("__trajectdb_raw_span_id", "spoofed-res"),
        ];
        // Also test out-of-order protobuf fields (scopeSpans before resource)!
        let proto_bytes = wrap_single_span_req(&res_kvs, &sp.buf, true);

        let j_spans = parse_otlp_json(&json_payload).unwrap();
        let p_spans = parse_otlp_protobuf(&proto_bytes).unwrap();
        assert_eq!(j_spans.len(), 1);
        assert_eq!(p_spans.len(), 1);

        let a = &j_spans[0];
        let b = &p_spans[0];
        assert_eq!(a.trace_id, b.trace_id);
        assert_eq!(a.span_id, b.span_id);
        assert_eq!(a.parent_span_id, b.parent_span_id);
        assert_eq!(a.name, b.name);
        assert_eq!(a.kind, SpanKind::Llm);
        assert_eq!(a.kind, b.kind);
        assert_eq!(a.provider, "anthropic");
        assert_eq!(a.provider, b.provider);
        assert_eq!(a.model, "claude-sonnet-4");
        assert_eq!(a.model, b.model);
        assert_eq!(a.agent_name, "coding-agent");
        assert_eq!(a.agent_name, b.agent_name);
        assert_eq!(a.input_tokens, 1200);
        assert_eq!(a.input_tokens, b.input_tokens);
        assert_eq!(a.output_tokens, 300);
        assert_eq!(a.output_tokens, b.output_tokens);
        assert_eq!(a.output_text, "x = 1");
        assert_eq!(a.output_text, b.output_text);
        assert!(a.tool_args.is_empty() && b.tool_args.is_empty());
        assert!(a.tool_result.is_empty() && b.tool_result.is_empty());
        assert_eq!(a.input_messages.len(), 2);
        assert_eq!(a.input_messages.len(), b.input_messages.len());
        assert_eq!(a.input_messages[0].content, "Be helpful");
        assert_eq!(a.input_messages[1].content, b.input_messages[1].content);
        assert_eq!(a.events.len(), 1);
        assert_eq!(a.events[0].name, b.events[0].name);
        assert_eq!(a.events[0].timestamp_ns, b.events[0].timestamp_ns);
        assert_eq!(
            a.attributes.get("project_id").and_then(|v| v.as_str()),
            Some("proj-alpha")
        );
        assert_eq!(a.attributes.get("project_id"), b.attributes.get("project_id"));
        assert_eq!(
            a.attributes.get("ttft_ms").and_then(|v| v.as_f64()),
            Some(42.5)
        );
        assert_eq!(a.attributes.get("ttft_ms"), b.attributes.get("ttft_ms"));
        // Anti-spoofing: canonical IDs + spoofed `__trajectdb_raw_span_id` must be stripped!
        assert!(!a.attributes.contains_key(ATTR_RAW_SPAN_ID));
        assert!(!b.attributes.contains_key(ATTR_RAW_SPAN_ID));
    }

    fn usage_json(id: u8, details: &[&str]) -> String {
        let mut usage = String::from(
            r#"{"key":"gen_ai.usage.input_tokens","value":{"intValue":10000}},
               {"key":"gen_ai.usage.output_tokens","value":{"intValue":1000}}"#,
        );
        for detail in details {
            usage.push(',');
            usage.push_str(detail);
        }
        gen_ai_json(TraceId([1; 16]), SpanId([id; 8]), SpanId([9; 8]), &usage)
    }

    #[test]
    fn test_gen_ai_cache_cost_estimates() {
        use crate::model::pricing::estimate_cost_usd;

        let spans = parse_otlp_json(&usage_json(1, &[])).expect("token usage");
        let span = &spans[0];
        for (reads, writes, expected) in [
            (0, 0, 0.045),
            (8_000, 0, 0.0234),
            (0, 8_000, 0.051),
            (3_000, 5_000, 0.04065),
            (0, 10_000, 0.0525),
            // Cache counts exceed the reported input: treat it as uncached.
            (7_000, 5_000, 0.06585),
            (12_000, 0, 0.0486),
        ] {
            let cost = estimate_cost_usd(
                &span.model,
                span.input_tokens,
                span.output_tokens,
                reads,
                writes,
                0,
            );
            assert!(
                (cost - expected).abs() < 1e-9,
                "reads={reads} writes={writes}: {cost}"
            );
        }

        // Overflow of the cache sum also implies separately reported input.
        let max = u64::MAX;
        let cost = estimate_cost_usd(&span.model, max, 0, max, max, 0);
        let expected = max as f64 * (3.0 + 0.30 + 3.75) / 1_000_000.0;
        assert!((cost / expected - 1.0).abs() < 1e-12, "got {cost}");
    }

    #[test]
    fn test_cache_write_cost_after_otlp_and_native_http_ingest() {
        use crate::server::http::HttpRequest;
        use crate::server::routes::handle_request;

        let dir = std::env::temp_dir().join(format!("cache_cost_{}", SpanId::new_random().to_hex()));
        let db = crate::TrajectDb::open_path(&dir).expect("open database");
        let write = r#"{"key":"gen_ai.usage.cache_creation.input_tokens","value":{"intValue":8000}}"#;
        let read = r#"{"key":"gen_ai.usage.cache_read.input_tokens","value":{"intValue":8000}}"#;
        let supplied = r#"{"key":"gen_ai.usage.cost_usd","value":{"doubleValue":0.5}}"#;
        let otlp = usage_json(1, &[write]);
        let spans = parse_otlp_json(&otlp).expect("cache fill");
        assert_eq!(spans[0].cache_write_tokens, 8_000);
        let native = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"native","kind":"LLM","model":"{}",
                "input_tokens":10000,"output_tokens":1000,"cache_write_tokens":8000}}"#,
            spans[0].trace_id.to_hex(),
            SpanId([2; 8]).to_hex(),
            spans[0].model,
        );
        for (path, body, status) in [
            ("/v1/traces", otlp, 200),
            ("/api/v1/spans", native, 201),
            ("/v1/traces", usage_json(3, &[write, supplied]), 200),
            ("/v1/traces", usage_json(4, &[read]), 200),
            ("/v1/traces", usage_json(5, &[]), 200),
        ] {
            let response = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: path.into(),
                    query: String::new(),
                    headers: [("content-type".into(), "application/json".into())].into(),
                    body: body.into_bytes(),
                },
            );
            assert_eq!(response.status, status, "{path}: {response:?}");
        }
        db.flush().expect("flush spans");
        let result = db
            .query("SELECT span_id, input_tokens, output_tokens, cost_usd FROM spans ORDER BY span_id")
            .expect("read stored costs");
        let expected_costs = [0.051, 0.051, 0.5, 0.0234, 0.045];
        assert_eq!(result.rows.len(), expected_costs.len());
        for (row, expected) in result.rows.iter().zip(expected_costs) {
            assert_eq!(row[1].as_u64(), Some(10_000));
            assert_eq!(row[2].as_u64(), Some(1_000));
            let cost = row[3].as_f64().expect("numeric cost");
            assert!((cost - expected).abs() < 1e-9, "{row:?}: expected {expected}");
        }
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_otlp_lossless_non_canonical_ids_and_mcp_error_mapping() {
        let dashed_uuid = "550e8400-e29b-41d4-a716-446655440000";
        let upper_span = "ABCDEF0123456789";
        let json_payload = format!(
            r#"{{
              "resourceSpans": [{{
                "scopeSpans": [{{
                  "spans": [{{
                    "traceId": "{dashed_uuid}",
                    "spanId": "{upper_span}",
                    "parentSpanId": "0000000000000000",
                    "name": "mcp.call",
                    "attributes": [
                      {{"key": "mcp.server.name", "value": {{"stringValue": "fs-srv"}}}},
                      {{"key": "mcp.tool.name", "value": {{"stringValue": "read"}}}},
                      {{"key": "mcp.tool.args", "value": {{"stringValue": "{{\"p\":\"a\"}}"}}}},
                      {{"key": "mcp.error.code", "value": {{"stringValue": "EACCES"}}}},
                      {{"key": "mcp.error.message", "value": {{"stringValue": "denied"}}}}
                    ]
                  }}]
                }}]
              }}]
            }}"#
        );
        let spans = parse_otlp_json(&json_payload).unwrap();
        assert_eq!(spans.len(), 1);
        let s = &spans[0];
        assert_eq!(s.parent_span_id, None);
        assert_eq!(s.raw_trace_id(), Some(dashed_uuid));
        assert_eq!(s.raw_span_id(), Some(upper_span));
        assert_eq!(s.kind, SpanKind::Mcp);
        assert_eq!(s.tool_name, "fs-srv/read");
        assert_eq!(s.tool_args, r#"{"p":"a"}"#);
        assert_eq!(s.status, SpanStatus::Error);
        assert_eq!(s.status_message, "EACCES: denied");
    }

    #[test]
    fn test_malformed_protobuf_rejection_and_depth_guards() {
        // 1. Truncated varint
        assert!(parse_otlp_protobuf(&[0x0A, 0x80]).is_err());
        // 2. Truncated length-delimited payload (claims 100 bytes, only 2 present)
        assert!(parse_otlp_protobuf(&[0x0A, 100, 0x01, 0x02]).is_err());
        // 3. Invalid field number 0
        assert!(parse_otlp_protobuf(&[0x00, 0x01]).is_err());
        // 4. Unsupported wire types (3, 4, 6, 7)
        for wire in [3u8, 4, 6, 7] {
            let tag = (1u8 << 3) | wire;
            assert!(
                parse_otlp_protobuf(&[tag, 0x00]).is_err(),
                "wire type {wire} must be rejected"
            );
        }
        // 5. Truncated fixed64 in Span.start_time_unix_nano (field 7, wire 1)
        let mut bad_span = ProtoWriter::new();
        bad_span.buf.push((7u8 << 3) | 1);
        bad_span.buf.extend_from_slice(&[1, 2, 3]); // only 3 of 8 bytes!
        let bad_req = wrap_single_span_req(&[], &bad_span.buf, false);
        assert!(parse_otlp_protobuf(&bad_req).is_err());

        // 6. Invalid UTF-8 in Span.name (field 5)
        let mut bad_utf8_span = ProtoWriter::new();
        bad_utf8_span.write_bytes(5, &[0xFF, 0xFE, 0xFD]);
        let bad_utf8_req = wrap_single_span_req(&[], &bad_utf8_span.buf, false);
        assert!(parse_otlp_protobuf(&bad_utf8_req).is_err());

        // 7. Invalid UTF-8 in KeyValue key (field 9 -> field 1)
        let mut bad_kv = ProtoWriter::new();
        bad_kv.write_bytes(1, &[0xC3, 0x28]);
        let mut bad_kv_span = ProtoWriter::new();
        bad_kv_span.write_message(9, &bad_kv.buf);
        let bad_kv_req = wrap_single_span_req(&[], &bad_kv_span.buf, false);
        assert!(parse_otlp_protobuf(&bad_kv_req).is_err());

        // 8. ArrayValue nesting depth bomb (> MAX_OTLP_NESTING_DEPTH)
        let mut nested_arr = ProtoWriter::new();
        nested_arr.write_string(1, "leaf");
        for _ in 0..=MAX_OTLP_NESTING_DEPTH + 1 {
            let mut arr_val = ProtoWriter::new();
            arr_val.write_message(1, &nested_arr.buf);
            let mut outer_any = ProtoWriter::new();
            outer_any.write_message(5, &arr_val.buf);
            nested_arr = outer_any;
        }
        let mut bomb_kv = ProtoWriter::new();
        bomb_kv.write_string(1, "bomb");
        bomb_kv.write_message(2, &nested_arr.buf);
        let mut bomb_span = ProtoWriter::new();
        bomb_span.write_message(9, &bomb_kv.buf);
        let bomb_req = wrap_single_span_req(&[], &bomb_span.buf, false);
        assert!(
            parse_otlp_protobuf(&bomb_req).is_err(),
            "ArrayValue nesting depth > 32 must be rejected"
        );

        // 9. KeyValueList nesting depth bomb (> MAX_OTLP_NESTING_DEPTH — guards against stack overflow!)
        let mut nested_kvl = ProtoWriter::new();
        nested_kvl.write_string(1, "leaf");
        for _ in 0..=MAX_OTLP_NESTING_DEPTH + 1 {
            let mut inner_kv = ProtoWriter::new();
            inner_kv.write_string(1, "k");
            inner_kv.write_message(2, &nested_kvl.buf);
            let mut kvl = ProtoWriter::new();
            kvl.write_message(1, &inner_kv.buf);
            let mut outer_any = ProtoWriter::new();
            outer_any.write_message(6, &kvl.buf);
            nested_kvl = outer_any;
        }
        let mut kvl_bomb_kv = ProtoWriter::new();
        kvl_bomb_kv.write_string(1, "kvl_bomb");
        kvl_bomb_kv.write_message(2, &nested_kvl.buf);
        let mut kvl_bomb_span = ProtoWriter::new();
        kvl_bomb_span.write_message(9, &kvl_bomb_kv.buf);
        let kvl_bomb_req = wrap_single_span_req(&[], &kvl_bomb_span.buf, false);
        assert!(
            parse_otlp_protobuf(&kvl_bomb_req).is_err(),
            "KeyValueList nesting depth > 32 must be rejected"
        );

        // 10. OTLP JSON missing resourceSpans & deep arrayValue bomb
        assert!(parse_otlp_json("{}").is_err());
        assert!(parse_otlp_json("[]").is_err());
        let mut deep_json_val = String::from(r#"{"stringValue":"leaf"}"#);
        for _ in 0..=MAX_OTLP_NESTING_DEPTH + 1 {
            deep_json_val = format!(r#"{{"arrayValue":{{"values":[{deep_json_val}]}}}}"#);
        }
        let deep_json = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"name":"x","attributes":[{{"key":"a","value":{deep_json_val}}}]}}]}}]}}]}}"#
        );
        assert!(
            parse_otlp_json(&deep_json).is_err(),
            "OTLP JSON AnyValue nesting > 32 must be rejected"
        );
    }

    #[test]
    fn test_otlp_attribute_and_event_limits_enforced() {
        // Exceed MAX_OTLP_ATTRS_PER_ENTITY on a single protobuf span -> rejected!
        let mut sp = ProtoWriter::new();
        sp.write_string(5, "attr-flood");
        for i in 0..=MAX_OTLP_ATTRS_PER_ENTITY {
            sp.write_message(9, &kv_int(&format!("k{i}"), i as u64));
        }
        let req = wrap_single_span_req(&[], &sp.buf, false);
        assert!(parse_otlp_protobuf(&req).is_err());

        // Exceed MAX_OTLP_EVENTS_PER_SPAN on a single protobuf span -> rejected!
        let mut ev = ProtoWriter::new();
        ev.write_string(2, "e");
        let mut sp_ev = ProtoWriter::new();
        sp_ev.write_string(5, "event-flood");
        for _ in 0..=MAX_OTLP_EVENTS_PER_SPAN {
            sp_ev.write_message(11, &ev.buf);
        }
        let req_ev = wrap_single_span_req(&[], &sp_ev.buf, false);
        assert!(parse_otlp_protobuf(&req_ev).is_err());
    }

    #[test]
    fn test_otlp_protobuf_zero_parent_span_id_is_none_without_raw_attr() {
        let trace_bytes: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let span_bytes: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        // Case 1: Explicit 8-byte all-zero parent_span_id (root span) must decode as None with no ATTR_RAW_PARENT_SPAN_ID!
        let mut sp = ProtoWriter::new();
        sp.write_bytes(1, &trace_bytes);
        sp.write_bytes(2, &span_bytes);
        sp.write_bytes(4, &[0u8; 8]);
        sp.write_string(5, "root-span");
        let req = wrap_single_span_req(&[], &sp.buf, false);
        let spans = parse_otlp_protobuf(&req).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].parent_span_id, None);
        assert!(
            !spans[0].attributes.contains_key(ATTR_RAW_PARENT_SPAN_ID),
            "8-byte zero parent_span_id must NOT fall through into UTF-8 lossless parsing"
        );

        // Case 2: Repeated field 4 where a prior value is cleared by [0u8; 8] resets both parent_span_id and raw attr.
        let mut sp_reset = ProtoWriter::new();
        sp_reset.write_bytes(1, &trace_bytes);
        sp_reset.write_bytes(2, &span_bytes);
        sp_reset.write_bytes(4, b"non-canonical-parent");
        sp_reset.write_bytes(4, &[0u8; 8]);
        sp_reset.write_string(5, "root-span-reset");
        let req_reset = wrap_single_span_req(&[], &sp_reset.buf, false);
        let spans_reset = parse_otlp_protobuf(&req_reset).unwrap();
        assert_eq!(spans_reset.len(), 1);
        assert_eq!(spans_reset[0].parent_span_id, None);
        assert!(!spans_reset[0].attributes.contains_key(ATTR_RAW_PARENT_SPAN_ID));
    }
}
