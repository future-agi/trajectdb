//! Native OpenTelemetry OTLP/HTTP Ingestion for BOTH `application/json` and `application/x-protobuf`!
//! Automatically maps:
//! - OpenTelemetry GenAI Semantic Conventions (`gen_ai.*`)
//! - Model Context Protocol Semantic Conventions (`mcp.*`)
//! - OpenInference Semantic Conventions (`openinference.span.kind`, `llm.*`, `input.value`, `output.value`)

use std::collections::BTreeMap;

use crate::codec::json::{self, JsonValue};
use crate::codec::protobuf::{ProtoReader, WireType};
use crate::error::{DbError, Result};
use crate::model::ids::{is_internal_raw_id_attr, SpanId, TraceId};
use crate::model::span::{
    is_nil_uuid_or_zero_hex, ChatMessage, Span, SpanEvent, SpanKind, SpanStatus,
};

/// Parse an OTLP/HTTP JSON `ExportTraceServiceRequest` into native TrajectDB spans.
pub fn parse_otlp_json(body: &str) -> Result<Vec<Span>> {
    let root = json::parse(body)?;
    let mut out = Vec::new();

    let resource_spans = root
        .get("resourceSpans")
        .or_else(|| root.get("resource_spans"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| DbError::InvalidArgument("OTLP JSON missing resourceSpans array".into()))?;

    for rs in resource_spans {
        let mut res_attrs = BTreeMap::new();
        if let Some(attrs) = rs
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .and_then(|a| a.as_array())
        {
            extract_otlp_json_attrs(attrs, &mut res_attrs);
        }

        let scope_spans = rs
            .get("scopeSpans")
            .or_else(|| rs.get("scope_spans"))
            .and_then(|v| v.as_array())
            .map(|a| a.to_vec())
            .unwrap_or_default();

        for ss in scope_spans {
            let spans = ss
                .get("spans")
                .and_then(|v| v.as_array())
                .map(|a| a.to_vec())
                .unwrap_or_default();

            for sp in spans {
                let raw_trace_str = sp
                    .get("traceId")
                    .or_else(|| sp.get("trace_id"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                let raw_span_str = sp
                    .get("spanId")
                    .or_else(|| sp.get("span_id"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                let raw_parent_str = sp
                    .get("parentSpanId")
                    .or_else(|| sp.get("parent_span_id"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !is_nil_uuid_or_zero_hex(s));

                let trace_id = raw_trace_str
                    .map(|s| TraceId::parse_lossless(s).0)
                    .unwrap_or_else(TraceId::new_random);

                let span_id = raw_span_str
                    .map(|s| SpanId::parse_lossless(s).0)
                    .unwrap_or_else(SpanId::new_random);

                let parent_span_id = raw_parent_str
                    .map(|s| SpanId::parse_lossless(s).0)
                    .filter(|p| !p.is_zero());

                let name = sp
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();

                let start_ns = sp
                    .get("startTimeUnixNano")
                    .or_else(|| sp.get("start_time_unix_nano"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let end_ns = sp
                    .get("endTimeUnixNano")
                    .or_else(|| sp.get("end_time_unix_nano"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(start_ns);

                let mut attrs = res_attrs.clone();
                if let Some(a) = sp.get("attributes").and_then(|v| v.as_array()) {
                    extract_otlp_json_attrs(a, &mut attrs);
                }
                // Strip any client-spoofed internal `__trajectdb_raw_*` keys before lossless ID binding.
                attrs.retain(|k, _| !is_internal_raw_id_attr(k));

                let mut events = Vec::new();
                if let Some(ev_arr) = sp.get("events").and_then(|v| v.as_array()) {
                    for ev in ev_arr {
                        let ev_name = ev
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let ts = ev
                            .get("timeUnixNano")
                            .or_else(|| ev.get("time_unix_nano"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(start_ns);
                        let mut ev_attrs = BTreeMap::new();
                        if let Some(ea) = ev.get("attributes").and_then(|v| v.as_array()) {
                            extract_otlp_json_attrs(ea, &mut ev_attrs);
                        }
                        events.push(SpanEvent {
                            name: ev_name,
                            timestamp_ns: ts,
                            attributes: ev_attrs,
                        });
                    }
                }

                let (status, status_message) = if let Some(st) = sp.get("status") {
                    let code = match st.get("code") {
                        Some(JsonValue::Int(2)) => SpanStatus::Error,
                        Some(JsonValue::Int(1)) => SpanStatus::Ok,
                        Some(JsonValue::String(s)) => SpanStatus::from_str_loose(s),
                        _ => SpanStatus::Ok,
                    };
                    let msg = st
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    (code, msg)
                } else {
                    (SpanStatus::Ok, String::new())
                };

                let mut mapped = map_otlp_to_agent_span(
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
                );
                // Preserve non-canonical raw `trace_id`/`span_id`/`parent_span_id` losslessly
                // (dashed UUIDs, ULIDs, uppercase hex, arbitrary strings; zero overhead for OTel hex!).
                mapped.set_raw_ids(raw_trace_str, raw_span_str, raw_parent_str);
                out.push(mapped);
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
    let mut scope_chunks: Vec<&[u8]> = Vec::new();

    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                // Resource { repeated KeyValue attributes = 1; }
                let rb = r.read_bytes()?;
                let mut rr = ProtoReader::new(rb);
                while let Some((rf, rw)) = rr.read_tag()? {
                    if rf == 1 && rw == WireType::LengthDelimited {
                        if let Some((k, v)) = decode_kv(rr.read_bytes()?)? {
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
    let mut trace_id = TraceId::new_random();
    let mut span_id = SpanId::new_random();
    let mut parent_span_id = None;
    let mut name = String::new();
    let mut start_ns = 0u64;
    let mut end_ns = 0u64;
    let mut attrs = res_attrs.clone();
    let mut events = Vec::new();
    let mut status = SpanStatus::Ok;
    let mut status_message = String::new();

    let mut raw_trace_str: Option<String> = None;
    let mut raw_span_str: Option<String> = None;
    let mut raw_parent_str: Option<String> = None;

    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if b.len() == 16 {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(b);
                    trace_id = TraceId(arr);
                } else if !b.is_empty()
                    && let Ok(s) = std::str::from_utf8(b)
                    && !s.trim().is_empty()
                {
                    let trimmed = s.trim();
                    trace_id = TraceId::parse_lossless(trimmed).0;
                    raw_trace_str = Some(trimmed.to_string());
                }
            }
            (2, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if b.len() == 8 {
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(b);
                    span_id = SpanId(arr);
                } else if !b.is_empty()
                    && let Ok(s) = std::str::from_utf8(b)
                    && !s.trim().is_empty()
                {
                    let trimmed = s.trim();
                    span_id = SpanId::parse_lossless(trimmed).0;
                    raw_span_str = Some(trimmed.to_string());
                }
            }
            (4, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if b.len() == 8 && b != [0u8; 8] {
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(b);
                    parent_span_id = Some(SpanId(arr));
                } else if !b.is_empty()
                    && let Ok(s) = std::str::from_utf8(b)
                    && !is_nil_uuid_or_zero_hex(s.trim())
                {
                    let trimmed = s.trim();
                    let pid = SpanId::parse_lossless(trimmed).0;
                    if !pid.is_zero() {
                        parent_span_id = Some(pid);
                        raw_parent_str = Some(trimmed.to_string());
                    }
                }
            }
            (5, WireType::LengthDelimited) => name = r.read_string()?,
            (7, WireType::Fixed64) => start_ns = r.read_fixed64()?,
            (8, WireType::Fixed64) => end_ns = r.read_fixed64()?,
            (9, WireType::LengthDelimited) => {
                if let Some((k, v)) = decode_kv(r.read_bytes()?)? {
                    attrs.insert(k, v);
                }
            }
            (11, WireType::LengthDelimited) => {
                events.push(decode_proto_event(r.read_bytes()?)?);
            }
            (15, WireType::LengthDelimited) => {
                let (st, msg) = decode_proto_status(r.read_bytes()?)?;
                status = st;
                status_message = msg;
            }
            _ => r.skip(wire)?,
        }
    }

    attrs.retain(|k, _| !is_internal_raw_id_attr(k));
    let mut mapped = map_otlp_to_agent_span(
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
    );
    mapped.set_raw_ids(
        raw_trace_str.as_deref(),
        raw_span_str.as_deref(),
        raw_parent_str.as_deref(),
    );
    Ok(mapped)
}

fn decode_proto_event(data: &[u8]) -> Result<SpanEvent> {
    let mut r = ProtoReader::new(data);
    let mut timestamp_ns = 0u64;
    let mut name = String::new();
    let mut attributes = BTreeMap::new();
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (1, WireType::Fixed64) => timestamp_ns = r.read_fixed64()?,
            (2, WireType::LengthDelimited) => name = r.read_string()?,
            (3, WireType::LengthDelimited) => {
                if let Some((k, v)) = decode_kv(r.read_bytes()?)? {
                    attributes.insert(k, v);
                }
            }
            _ => r.skip(w)?,
        }
    }
    Ok(SpanEvent {
        name,
        timestamp_ns,
        attributes,
    })
}

fn decode_proto_status(data: &[u8]) -> Result<(SpanStatus, String)> {
    let mut r = ProtoReader::new(data);
    let mut msg = String::new();
    let mut status = SpanStatus::Ok;
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (2, WireType::LengthDelimited) => msg = r.read_string()?,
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

fn decode_kv(data: &[u8]) -> Result<Option<(String, JsonValue)>> {
    let mut r = ProtoReader::new(data);
    let mut key = String::new();
    let mut val = JsonValue::Null;
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (1, WireType::LengthDelimited) => key = r.read_string()?,
            (2, WireType::LengthDelimited) => val = decode_any_value(r.read_bytes()?)?,
            _ => r.skip(w)?,
        }
    }
    if key.is_empty() {
        Ok(None)
    } else {
        Ok(Some((key, val)))
    }
}

fn decode_any_value(data: &[u8]) -> Result<JsonValue> {
    decode_any_value_depth(data, 0)
}

fn decode_any_value_depth(data: &[u8], depth: usize) -> Result<JsonValue> {
    if depth > 32 {
        return Err(DbError::Protobuf("AnyValue nesting depth exceeded".into()));
    }
    let mut r = ProtoReader::new(data);
    while let Some((f, w)) = r.read_tag()? {
        match (f, w) {
            (1, WireType::LengthDelimited) => return Ok(JsonValue::String(r.read_string()?)),
            (2, WireType::Varint) => return Ok(JsonValue::Bool(r.read_varint()? != 0)),
            (3, WireType::Varint) => return Ok(JsonValue::Int(r.read_varint()? as i64)),
            (4, WireType::Fixed64) => return Ok(JsonValue::Float(f64::from_bits(r.read_fixed64()?))),
            (5, WireType::LengthDelimited) => {
                // ArrayValue { repeated AnyValue values = 1; }
                let ab = r.read_bytes()?;
                let mut ar = ProtoReader::new(ab);
                let mut arr = Vec::new();
                while let Some((af, aw)) = ar.read_tag()? {
                    if af == 1 && aw == WireType::LengthDelimited {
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
                        if let Some((k, v)) = decode_kv(kr.read_bytes()?)? {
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

fn extract_otlp_json_attrs(arr: &[JsonValue], out: &mut BTreeMap<String, JsonValue>) {
    for kv in arr {
        let Some(k) = kv.get("key").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(val_obj) = kv.get("value") else {
            continue;
        };
        let v = decode_otlp_json_anyvalue(val_obj);
        out.insert(k.to_string(), v);
    }
}

fn decode_otlp_json_anyvalue(v: &JsonValue) -> JsonValue {
    if let Some(s) = v.get("stringValue").or_else(|| v.get("string_value")).and_then(|x| x.as_str()) {
        return JsonValue::String(s.to_string());
    }
    if let Some(i) = v.get("intValue").or_else(|| v.get("int_value")).and_then(|x| x.as_i64()) {
        return JsonValue::Int(i);
    }
    if let Some(f) = v.get("doubleValue").or_else(|| v.get("double_value")).and_then(|x| x.as_f64()) {
        return JsonValue::Float(f);
    }
    if let Some(b) = v.get("boolValue").or_else(|| v.get("bool_value")).and_then(|x| x.as_bool()) {
        return JsonValue::Bool(b);
    }
    if let Some(arr) = v
        .get("arrayValue")
        .or_else(|| v.get("array_value"))
        .and_then(|a| a.get("values"))
        .and_then(|a| a.as_array())
    {
        return JsonValue::Array(arr.iter().map(decode_otlp_json_anyvalue).collect());
    }
    v.clone()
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
    status: SpanStatus,
    status_message: String,
    attrs: BTreeMap<String, JsonValue>,
    events: Vec<SpanEvent>,
) -> Span {
    let get_str = |keys: &[&str]| -> String {
        for k in keys {
            if let Some(v) = attrs.get(*k)
                && let Some(s) = v.as_str() {
                    return s.to_string();
                }
        }
        String::new()
    };
    let get_u64 = |keys: &[&str]| -> u64 {
        for k in keys {
            if let Some(v) = attrs.get(*k)
                && let Some(u) = v.as_u64() {
                    return u;
                }
        }
        0
    };

    let operation_name = get_str(&[
        "gen_ai.operation.name",
        "mcp.method.name",
        "voice.operation",
        "botx.operation",
        "robot.operation",
        "computer_use.operation",
    ]);
    let oi_kind = get_str(&[
        "openinference.span.kind",
        "fi.span.kind",
        "langfuse.observation.type",
        "llm.request.type",
    ]);
    let mcp_method = get_str(&["mcp.method.name", "mcp.method"]);
    let mcp_server = get_str(&["mcp.server.name", "mcp.server"]);
    let mcp_resource_uri = get_str(&["mcp.resource.uri", "mcp.resource_uri"]);
    let raw_tool_name = get_str(&[
        "gen_ai.tool.name",
        "tool.name",
        "mcp.tool.name",
        "mcp.tool",
        "botx.action.name",
        "robot.action.name",
        "computer_use.action",
        "voice.tool.name",
    ]);
    let tool_name = if !mcp_server.is_empty() && !raw_tool_name.is_empty() && !raw_tool_name.contains('/') {
        format!("{mcp_server}/{raw_tool_name}")
    } else {
        raw_tool_name
    };
    let mut status = status;
    let mut status_message = status_message;
    let mcp_err_code = get_str(&["mcp.error.code", "mcp.error_code"]);
    if !mcp_err_code.is_empty() && status != SpanStatus::Error {
        status = SpanStatus::Error;
        if status_message.is_empty() {
            let emsg = get_str(&["mcp.error.message", "mcp.error_message"]);
            status_message = if emsg.is_empty() {
                format!("mcp_error:{mcp_err_code}")
            } else {
                format!("{mcp_err_code}: {emsg}")
            };
        }
    }
    let model = get_str(&[
        "gen_ai.request.model",
        "gen_ai.response.model",
        "llm.model_name",
        "voice.model",
        "voice.asr.model",
        "voice.tts.model",
        "botx.policy.model",
        "robot.policy.model",
    ]);
    let provider = get_str(&[
        "gen_ai.provider.name",
        "gen_ai.system",
        "llm.provider",
        "voice.provider",
        "voice.asr.provider",
        "voice.tts.provider",
        "botx.vendor",
    ]);
    let agent_name = get_str(&[
        "gen_ai.agent.name",
        "agent.name",
        "voice.agent.name",
        "botx.agent_name",
        "robot.agent_name",
        "service.name",
    ]);
    let agent_version = get_str(&[
        "gen_ai.agent.version",
        "voice.agent.version",
        "botx.firmware.version",
        "service.version",
    ]);
    let session_id = get_str(&[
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
    ]);
    let conversation_id = get_str(&[
        "gen_ai.conversation.id",
        "fi.session.id",
        "langfuse.session.id",
        "voice.conversation_id",
        "voice.session_id",
        "call.id",
        "livekit.room.name",
        "session.id",
    ]);
    let user_id = get_str(&[
        "enduser.id",
        "user.id",
        "fi.user.id",
        "langfuse.user.id",
        "trajectdb.user_id",
        "voice.caller_id",
        "livekit.participant.identity",
        "rtc.participant_id",
        "botx.operator_id",
    ]);
    let generation_id = get_str(&[
        "trajectdb.generation_id",
        "rl.generation_id",
        "botx.policy.version",
        "robot.policy.version",
        "policy.generation_id",
    ]);
    let rollout_group_id = get_str(&[
        "trajectdb.rollout_group_id",
        "rl.group_id",
        "botx.episode_id",
        "lerobot.episode_id",
        "robot.episode_id",
        "eval.task_id",
    ]);
    let embodiment_id = get_str(&[
        "trajectdb.embodiment_id",
        "botx.embodiment_id",
        "botx.robot_id",
        "robot.embodiment_id",
        "robot.id",
        "robot.serial",
        "lerobot.robot_type",
        "device.id",
        "device.serial",
    ]);
    let finish_reason = attrs
        .get("gen_ai.response.finish_reasons")
        .and_then(|v| {
            v.as_str()
                .map(|s| s.to_string())
                .or_else(|| {
                    v.as_array()
                        .and_then(|a| a.first())
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string())
                })
        })
        .unwrap_or_else(|| get_str(&["llm.finish_reason"]));
    let experiment_id = get_str(&["trajectdb.experiment_id", "eval.experiment_id"]);
    let dataset_item_id = get_str(&["trajectdb.dataset_item_id", "eval.dataset_item_id"]);

    let kind = if !oi_kind.is_empty() {
        SpanKind::from_str_loose(&oi_kind)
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

    let input_tokens = get_u64(&[
        "gen_ai.usage.input_tokens",
        "gen_ai.usage.prompt_tokens",
        "llm.token_count.prompt",
    ]);
    let output_tokens = get_u64(&[
        "gen_ai.usage.output_tokens",
        "gen_ai.usage.completion_tokens",
        "llm.token_count.completion",
    ]);
    let cache_read_tokens = get_u64(&[
        "gen_ai.usage.cache_read.input_tokens",
        "llm.token_count.prompt_details.cache_read",
    ]);
    let cache_write_tokens = get_u64(&[
        "gen_ai.usage.cache_creation.input_tokens",
        "llm.token_count.prompt_details.cache_write",
    ]);
    let reasoning_tokens = get_u64(&[
        "gen_ai.usage.reasoning.output_tokens",
        "llm.token_count.completion_details.reasoning",
    ]);
    let cost_usd = attrs
        .get("gen_ai.usage.cost_usd")
        .or_else(|| attrs.get("llm.cost.total"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);

    // Extract structured messages from either `gen_ai.input.messages` JSON OR OpenInference indexed keys
    let mut input_messages = Vec::new();
    if let Some(raw_msgs) = attrs.get("gen_ai.input.messages") {
        if let Some(arr) = raw_msgs.as_array() {
            input_messages = arr.iter().filter_map(ChatMessage::from_json).collect();
        } else if let Some(s) = raw_msgs.as_str()
            && let Ok(JsonValue::Array(arr)) = json::parse(s) {
                input_messages = arr.iter().filter_map(ChatMessage::from_json).collect();
            }
    } else {
        // OpenInference: llm.input_messages.{i}.message.role / content
        let mut idx = 0usize;
        loop {
            let role_k = format!("llm.input_messages.{idx}.message.role");
            let content_k = format!("llm.input_messages.{idx}.message.content");
            match (attrs.get(&role_k), attrs.get(&content_k)) {
                (Some(r), Some(c)) => {
                    input_messages.push(ChatMessage::new(
                        r.as_str().unwrap_or("user"),
                        c.as_str().unwrap_or(""),
                    ));
                    idx += 1;
                }
                _ => break,
            }
        }
    }

    let output_text = get_str(&[
        "gen_ai.output.messages",
        "langfuse.observation.output",
        "output.value",
        "llm.output_messages.0.message.content",
        "voice.transcript.agent",
        "voice.transcript",
        "asr.transcript",
    ]);
    let tool_args = get_str(&[
        "gen_ai.tool.call.arguments",
        "mcp.tool.arguments",
        "mcp.tool.args",
        "tool.parameters",
        "botx.action.params",
        "robot.action.target",
        "computer_use.action.args",
        "input.value",
    ]);
    let tool_result = get_str(&[
        "gen_ai.tool.call.result",
        "mcp.tool.result",
        "tool.result",
        "botx.action.result",
        "robot.action.outcome",
        "output.value",
    ]);
    let step_index = get_u64(&["gen_ai.agent.step_index", "trajectdb.step_index"]) as u32;

    // Promote FutureAGI (`fi.*`), Langfuse (`langfuse.*`), and OTel multi-tenant/prompt/gateway
    // fields into canonical shredded attribute keys so SQL `WHERE project_id = '...'` & RLS work natively!
    let mut attrs = attrs;
    for (dst, srcs) in [
        ("project_id", &["project_id", "project.id", "fi.project.id", "langfuse.project.id"][..]),
        ("org_id", &["org_id", "org.id", "organization.id", "fi.org.id"][..]),
        ("workspace_id", &["workspace_id", "workspace.id", "fi.workspace.id"][..]),
        ("environment", &["environment", "deployment.environment", "langfuse.environment", "fi.environment"][..]),
        ("prompt_name", &["prompt_name", "langfuse.prompt.name", "gen_ai.prompt.name", "fi.prompt.name"][..]),
        ("prompt_version", &["prompt_version", "langfuse.prompt.version", "fi.prompt.version_id", "gen_ai.prompt.version"][..]),
        ("trace_name", &["trace_name", "fi.trace.name", "langfuse.trace.name"][..]),
        ("guardrail_policy", &["guardrail_policy", "guardrail.policy", "fi.guardrail.policy"][..]),
    ] {
        if !attrs.contains_key(dst) {
            let v = srcs
                .iter()
                .find_map(|k| attrs.get(*k).and_then(|val| val.as_str()).filter(|s| !s.is_empty()))
                .map(|s| s.to_string());
            if let Some(val) = v {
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
        tool_args: if matches!(kind, SpanKind::Tool | SpanKind::Mcp) {
            tool_args
        } else {
            String::new()
        },
        tool_result: if matches!(kind, SpanKind::Tool | SpanKind::Mcp) {
            tool_result
        } else {
            String::new()
        },
        experiment_id,
        dataset_item_id,
        attributes: attrs,
        events,
        ..Span::default()
    }
}
