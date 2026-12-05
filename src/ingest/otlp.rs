//! Native OpenTelemetry OTLP/HTTP Ingestion for BOTH `application/json` and `application/x-protobuf`!
//! Automatically maps:
//! - OpenTelemetry GenAI Semantic Conventions (`gen_ai.*`)
//! - Model Context Protocol Semantic Conventions (`mcp.*`)
//! - OpenInference Semantic Conventions (`openinference.span.kind`, `llm.*`, `input.value`, `output.value`)

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::codec::json::{self, JsonValue};
use crate::codec::protobuf::{ProtoReader, WireType};
use crate::error::{DbError, Result};
use crate::model::ids::{
    is_internal_raw_id_attr, SpanId, TraceId, ATTR_RAW_PARENT_SPAN_ID, ATTR_RAW_SPAN_ID,
    ATTR_RAW_TRACE_ID,
};
use crate::model::span::{
    is_nil_uuid_or_zero_hex, ChatMessage, Span, SpanEvent, SpanKind, SpanStatus,
};

/// Strict recursion bound for nested OTLP `AnyValue` (`ArrayValue` and `KeyValueList`).
const MAX_OTLP_NESTING_DEPTH: usize = 32;
/// Hard ceiling on spans decoded from a single OTLP request (guards against degenerate zip-bombs).
const MAX_OTLP_SPANS_PER_REQUEST: usize = 1_000_000;
/// Hard ceiling on attributes per resource, span, event, or `KeyValueList`.
const MAX_OTLP_ATTRS_PER_ENTITY: usize = 4_096;
/// Hard ceiling on events per span.
const MAX_OTLP_EVENTS_PER_SPAN: usize = 4_096;
/// Hard ceiling on elements in a single `ArrayValue`.
const MAX_OTLP_ARRAY_ELEMENTS: usize = 65_536;
/// Hard ceiling on OpenInference indexed `llm.input_messages.{i}` entries.
const MAX_OPENINFERENCE_MESSAGES: usize = 4_096;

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
fn take_json_string(obj: &mut BTreeMap<String, JsonValue>, key: &str) -> String {
    match obj.remove(key) {
        Some(JsonValue::String(s)) => s,
        _ => String::new(),
    }
}

/// Parse an OTLP/HTTP JSON `ExportTraceServiceRequest` into native TrajectDB spans.
pub fn parse_otlp_json(body: &str) -> Result<Vec<Span>> {
    let root = json::parse(body)?;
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

    let mut out = Vec::with_capacity(est_spans);

    for rs in resource_spans {
        let JsonValue::Object(mut rs_map) = rs else {
            continue;
        };

        let mut res_attrs = BTreeMap::new();
        if let Some(JsonValue::Object(mut res_obj)) = rs_map.remove("resource")
            && let Some(JsonValue::Array(attrs_arr)) = res_obj.remove("attributes")
        {
            extract_otlp_json_attrs_owned(attrs_arr, &mut res_attrs, true)?;
        }

        let Some(JsonValue::Array(scope_spans)) =
            take_json_field(&mut rs_map, "scopeSpans", "scope_spans")
        else {
            continue;
        };

        for ss in scope_spans {
            let JsonValue::Object(mut ss_map) = ss else {
                continue;
            };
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

                let (trace_id, raw_trace_opt) = match take_json_field(&mut sp_map, "traceId", "trace_id")
                    .and_then(|v| match v {
                        JsonValue::String(s) => Some(s),
                        _ => None,
                    }) {
                    Some(s) => {
                        let trimmed = s.trim();
                        if trimmed.is_empty() {
                            (TraceId::new_random(), None)
                        } else {
                            parse_trace_id_lossless_fast(trimmed)
                        }
                    }
                    None => (TraceId::new_random(), None),
                };

                let (span_id, raw_span_opt) = match take_json_field(&mut sp_map, "spanId", "span_id")
                    .and_then(|v| match v {
                        JsonValue::String(s) => Some(s),
                        _ => None,
                    }) {
                    Some(s) => {
                        let trimmed = s.trim();
                        if trimmed.is_empty() {
                            (SpanId::new_random(), None)
                        } else {
                            parse_span_id_lossless_fast(trimmed)
                        }
                    }
                    None => (SpanId::new_random(), None),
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

                let start_ns = take_json_field(&mut sp_map, "startTimeUnixNano", "start_time_unix_nano")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let end_ns = take_json_field(&mut sp_map, "endTimeUnixNano", "end_time_unix_nano")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(start_ns);

                let mut attrs = if res_attrs.is_empty() {
                    BTreeMap::new()
                } else {
                    res_attrs.clone()
                };
                if let Some(JsonValue::Array(a)) = sp_map.remove("attributes") {
                    extract_otlp_json_attrs_owned(a, &mut attrs, true)?;
                }

                let mut events = Vec::new();
                if let Some(JsonValue::Array(ev_arr)) = sp_map.remove("events") {
                    if ev_arr.len() > MAX_OTLP_EVENTS_PER_SPAN {
                        return Err(DbError::PayloadTooLarge(format!(
                            "OTLP span event count {} exceeds limit {MAX_OTLP_EVENTS_PER_SPAN}",
                            ev_arr.len()
                        )));
                    }
                    events.reserve(ev_arr.len());
                    for ev in ev_arr {
                        let JsonValue::Object(mut ev_map) = ev else {
                            continue;
                        };
                        let ev_name = take_json_string(&mut ev_map, "name");
                        let ts = take_json_field(&mut ev_map, "timeUnixNano", "time_unix_nano")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(start_ns);
                        let mut ev_attrs = BTreeMap::new();
                        if let Some(JsonValue::Array(ea)) = ev_map.remove("attributes") {
                            extract_otlp_json_attrs_owned(ea, &mut ev_attrs, false)?;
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
                            Some(JsonValue::String(s)) => SpanStatus::from_str_loose(s),
                            _ => SpanStatus::Ok,
                        };
                        let msg = take_json_string(&mut st_map, "message");
                        (code, msg)
                    } else {
                        (SpanStatus::Ok, String::new())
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

                out.push(map_otlp_to_agent_span(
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
                ));
            }
        }
    }
    Ok(out)
}

/// Parse binary Protobuf OTLP `ExportTraceServiceRequest` (`application/x-protobuf`).
pub fn parse_otlp_protobuf(data: &[u8]) -> Result<Vec<Span>> {
    let mut r = ProtoReader::new(data);
    let mut out = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        if field == 1 && wire == WireType::LengthDelimited {
            let rs_bytes = r.read_bytes()?;
            decode_resource_spans(rs_bytes, &mut out)?;
        } else {
            r.skip(wire)?;
        }
    }
    Ok(out)
}

fn decode_resource_spans(data: &[u8], out: &mut Vec<Span>) -> Result<()> {
    let mut r = ProtoReader::new(data);
    let mut res_attrs = BTreeMap::new();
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
                        if let Some((k, v)) = decode_kv_depth(rr.read_bytes()?, 0, true)? {
                            res_attrs.insert(k, v);
                        }
                    } else {
                        rr.skip(rw)?;
                    }
                }
            }
            (2, WireType::LengthDelimited) => scope_chunks.push(r.read_bytes()?),
            _ => r.skip(wire)?,
        }
    }

    for sc in scope_chunks {
        let mut sr = ProtoReader::new(sc);
        while let Some((sf, sw)) = sr.read_tag()? {
            if sf == 2 && sw == WireType::LengthDelimited {
                if out.len() >= MAX_OTLP_SPANS_PER_REQUEST {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP protobuf span count exceeds limit {MAX_OTLP_SPANS_PER_REQUEST}"
                    )));
                }
                let sp = decode_proto_span(sr.read_bytes()?, &res_attrs)?;
                out.push(sp);
            } else {
                sr.skip(sw)?;
            }
        }
    }
    Ok(())
}

fn decode_proto_span(data: &[u8], res_attrs: &BTreeMap<String, JsonValue>) -> Result<Span> {
    let mut r = ProtoReader::new(data);
    let mut trace_id: Option<TraceId> = None;
    let mut span_id: Option<SpanId> = None;
    let mut parent_span_id: Option<SpanId> = None;
    let mut name_slice: &str = "";
    let mut start_ns = 0u64;
    let mut end_ns = 0u64;
    let mut attrs = if res_attrs.is_empty() {
        BTreeMap::new()
    } else {
        res_attrs.clone()
    };
    let mut events = Vec::new();
    let mut status = SpanStatus::Ok;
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
            (7, WireType::Fixed64) => start_ns = r.read_fixed64()?,
            (8, WireType::Fixed64) => end_ns = r.read_fixed64()?,
            (9, WireType::LengthDelimited) => {
                if attrs.len() >= MAX_OTLP_ATTRS_PER_ENTITY {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP span attributes exceed limit {MAX_OTLP_ATTRS_PER_ENTITY}"
                    )));
                }
                if let Some((k, v)) = decode_kv_depth(r.read_bytes()?, 0, true)? {
                    attrs.insert(k, v);
                }
            }
            (11, WireType::LengthDelimited) => {
                if events.len() >= MAX_OTLP_EVENTS_PER_SPAN {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP span events exceed limit {MAX_OTLP_EVENTS_PER_SPAN}"
                    )));
                }
                events.push(decode_proto_event(r.read_bytes()?)?);
            }
            (15, WireType::LengthDelimited) => {
                let (st, msg) = decode_proto_status(r.read_bytes()?)?;
                status = st;
                status_msg_slice = msg;
            }
            _ => r.skip(wire)?,
        }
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

    Ok(map_otlp_to_agent_span(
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
    ))
}

fn decode_proto_event(data: &[u8]) -> Result<SpanEvent> {
    let mut r = ProtoReader::new(data);
    let mut timestamp_ns = 0u64;
    let mut name_slice: &str = "";
    let mut attributes = BTreeMap::new();
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (1, WireType::Fixed64) => timestamp_ns = r.read_fixed64()?,
            (2, WireType::LengthDelimited) => name_slice = read_proto_str(&mut r)?,
            (3, WireType::LengthDelimited) => {
                if attributes.len() >= MAX_OTLP_ATTRS_PER_ENTITY {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OTLP event attributes exceed limit {MAX_OTLP_ATTRS_PER_ENTITY}"
                    )));
                }
                if let Some((k, v)) = decode_kv_depth(r.read_bytes()?, 0, false)? {
                    attributes.insert(k, v);
                }
            }
            _ => r.skip(w)?,
        }
    }
    Ok(SpanEvent {
        name: name_slice.to_owned(),
        timestamp_ns,
        attributes,
    })
}

fn decode_proto_status<'a>(data: &'a [u8]) -> Result<(SpanStatus, &'a str)> {
    let mut r = ProtoReader::new(data);
    let mut msg: &'a str = "";
    let mut status = SpanStatus::Ok;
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
            let _ = decode_any_value_depth(vb, depth)?;
        }
        return Ok(None);
    }
    let val = match val_bytes {
        Some(vb) => decode_any_value_depth(vb, depth)?,
        None => JsonValue::Null,
    };
    Ok(Some((key_slice.to_owned(), val)))
}

fn decode_any_value_depth(data: &[u8], depth: usize) -> Result<JsonValue> {
    if depth > MAX_OTLP_NESTING_DEPTH {
        return Err(DbError::Protobuf("AnyValue nesting depth exceeded".into()));
    }
    let mut r = ProtoReader::new(data);
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (1, WireType::LengthDelimited) => {
                return Ok(JsonValue::String(read_proto_str(&mut r)?.to_owned()));
            }
            (2, WireType::Varint) => return Ok(JsonValue::Bool(r.read_varint()? != 0)),
            (3, WireType::Varint) => return Ok(JsonValue::Int(r.read_varint()? as i64)),
            (4, WireType::Fixed64) => {
                return Ok(JsonValue::Float(f64::from_bits(r.read_fixed64()?)));
            }
            (5, WireType::LengthDelimited) => {
                // ArrayValue { repeated AnyValue values = 1; }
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
                        arr.push(decode_any_value_depth(ar.read_bytes()?, depth + 1)?);
                    } else {
                        ar.skip(aw)?;
                    }
                }
                return Ok(JsonValue::Array(arr));
            }
            (6, WireType::LengthDelimited) => {
                // KeyValueList { repeated KeyValue values = 1; }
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
                        if let Some((k, v)) = decode_kv_depth(kr.read_bytes()?, depth + 1, false)? {
                            map.insert(k, v);
                        }
                    } else {
                        kr.skip(kw)?;
                    }
                }
                return Ok(JsonValue::Object(map));
            }
            (7, WireType::LengthDelimited) => {
                return Ok(JsonValue::String(crate::codec::base64::base64_encode(
                    r.read_bytes()?,
                )));
            }
            _ => r.skip(w)?,
        }
    }
    Ok(JsonValue::Null)
}

fn extract_otlp_json_attrs_owned(
    arr: Vec<JsonValue>,
    out: &mut BTreeMap<String, JsonValue>,
    strip_internal_raw_ids: bool,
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
        let v = decode_otlp_json_anyvalue_owned(val_obj, 0)?;
        out.insert(k, v);
    }
    Ok(())
}

fn decode_otlp_json_anyvalue_owned(v: JsonValue, depth: usize) -> Result<JsonValue> {
    if depth > MAX_OTLP_NESTING_DEPTH {
        return Err(DbError::InvalidArgument(
            "OTLP JSON AnyValue nesting depth exceeded".into(),
        ));
    }
    let JsonValue::Object(mut obj) = v else {
        return Ok(v);
    };
    if let Some(JsonValue::String(s)) = take_json_field(&mut obj, "stringValue", "string_value") {
        return Ok(JsonValue::String(s));
    }
    if let Some(val) = take_json_field(&mut obj, "intValue", "int_value")
        && let Some(i) = val.as_i64()
    {
        return Ok(JsonValue::Int(i));
    }
    if let Some(val) = take_json_field(&mut obj, "doubleValue", "double_value")
        && let Some(f) = val.as_f64()
    {
        return Ok(JsonValue::Float(f));
    }
    if let Some(val) = take_json_field(&mut obj, "boolValue", "bool_value")
        && let Some(b) = val.as_bool()
    {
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
        let mut out = Vec::with_capacity(vals.len());
        for item in vals {
            out.push(decode_otlp_json_anyvalue_owned(item, depth + 1)?);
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
        let mut out = BTreeMap::new();
        for kv in vals {
            if let JsonValue::Object(mut entry) = kv
                && let Some(JsonValue::String(k)) = entry.remove("key")
                && let Some(val) = entry.remove("value")
            {
                out.insert(k, decode_otlp_json_anyvalue_owned(val, depth + 1)?);
            }
        }
        return Ok(JsonValue::Object(out));
    }
    if let Some(JsonValue::String(b)) = take_json_field(&mut obj, "bytesValue", "bytes_value") {
        return Ok(JsonValue::String(b));
    }
    Ok(JsonValue::Object(obj))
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
    let oi_kind = get_attr_str(
        &attrs,
        &[
            "openinference.span.kind",
            "fi.span.kind",
            "langfuse.observation.type",
            "llm.request.type",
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
    let session_id = get_attr_string(
        &attrs,
        &[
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
        ],
    );
    let conversation_id = get_attr_string(
        &attrs,
        &[
            "gen_ai.conversation.id",
            "fi.session.id",
            "langfuse.session.id",
            "voice.conversation_id",
            "voice.session_id",
            "call.id",
            "livekit.room.name",
            "session.id",
        ],
    );
    let user_id = get_attr_string(
        &attrs,
        &[
            "enduser.id",
            "user.id",
            "fi.user.id",
            "langfuse.user.id",
            "trajectdb.user_id",
            "voice.caller_id",
            "livekit.participant.identity",
            "rtc.participant_id",
            "botx.operator_id",
        ],
    );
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

    let kind = if !oi_kind.is_empty() {
        SpanKind::from_str_loose(oi_kind)
    } else if !mcp_method.is_empty() || !mcp_server.is_empty() || !mcp_resource_uri.is_empty() {
        SpanKind::Mcp
    } else if operation_name == "execute_tool" || !tool_name.is_empty() {
        SpanKind::Tool
    } else if operation_name == "invoke_agent" || name.starts_with("invoke_agent") {
        SpanKind::Agent
    } else if operation_name == "chat" || !model.is_empty() {
        SpanKind::Llm
    } else {
        SpanKind::Custom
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
    let cache_read_tokens = get_attr_u64(
        &attrs,
        &[
            "gen_ai.usage.cache_read.input_tokens",
            "llm.token_count.prompt_details.cache_read",
        ],
    );
    let cache_write_tokens = get_attr_u64(
        &attrs,
        &[
            "gen_ai.usage.cache_creation.input_tokens",
            "llm.token_count.prompt_details.cache_write",
        ],
    );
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

    // Extract structured messages from either `gen_ai.input.messages` JSON OR OpenInference indexed keys.
    // Fast-path: check static key `"llm.input_messages.0.message.role"` before allocating format buffers!
    let mut input_messages = Vec::new();
    if let Some(raw_msgs) = attrs.get("gen_ai.input.messages") {
        if let Some(arr) = raw_msgs.as_array() {
            input_messages = arr.iter().filter_map(ChatMessage::from_json).collect();
        } else if let Some(s) = raw_msgs.as_str()
            && let Ok(JsonValue::Array(arr)) = json::parse(s)
        {
            input_messages = arr.iter().filter_map(ChatMessage::from_json).collect();
        }
    } else if attrs.contains_key("llm.input_messages.0.message.role") {
        let mut role_k = String::with_capacity(48);
        let mut content_k = String::with_capacity(48);
        for idx in 0..MAX_OPENINFERENCE_MESSAGES {
            role_k.clear();
            content_k.clear();
            let _ = write!(role_k, "llm.input_messages.{idx}.message.role");
            let _ = write!(content_k, "llm.input_messages.{idx}.message.content");
            match (attrs.get(&role_k), attrs.get(&content_k)) {
                (Some(r), Some(c)) => {
                    input_messages.push(ChatMessage::new(
                        r.as_str().unwrap_or("user"),
                        c.as_str().unwrap_or(""),
                    ));
                }
                _ => break,
            }
        }
    }

    let output_text = get_attr_string(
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
    );
    // Avoid cloning potentially multi-KB `input.value`/`output.value` for non-tool/non-MCP spans!
    let (tool_args, tool_result) = if matches!(kind, SpanKind::Tool | SpanKind::Mcp) {
        (
            get_attr_string(
                &attrs,
                &[
                    "gen_ai.tool.call.arguments",
                    "mcp.tool.arguments",
                    "mcp.tool.args",
                    "tool.parameters",
                    "botx.action.params",
                    "robot.action.target",
                    "computer_use.action.args",
                    "input.value",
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
    fn test_otlp_json_and_protobuf_full_parity() {
        let tid = TraceId([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        let sid = SpanId([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        let pid = SpanId([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01]);

        let json_payload = format!(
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
                      {{"key": "gen_ai.usage.input_tokens", "value": {{"intValue": "1200"}}}},
                      {{"key": "gen_ai.usage.output_tokens", "value": {{"intValue": 300}}}},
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
