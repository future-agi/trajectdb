//! Tests for OTLP/HTTP JSON + Binary Protobuf ingestion (OTel GenAI, MCP, OpenInference)
//! and live HTTP server round-trip.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter};
use trajectdb::server::http::spawn_server;
use trajectdb::{Span, SpanId, SpanKind, TraceId, TrajectDb};

fn encode_kv_str(key: &str, val: &str) -> Vec<u8> {
    let mut av = ProtoWriter::new();
    av.write_string(1, val);
    let mut kv = ProtoWriter::new();
    kv.write_string(1, key);
    kv.write_message(2, &av.buf);
    kv.buf
}

fn encode_kv_int(key: &str, val: u64) -> Vec<u8> {
    let mut av = ProtoWriter::new();
    av.write_varint(3, val);
    let mut kv = ProtoWriter::new();
    kv.write_string(1, key);
    kv.write_message(2, &av.buf);
    kv.buf
}

#[test]
fn otlp_identity_rollups_and_erasure() -> trajectdb::Result<()> {
    let dir = std::env::temp_dir().join(format!("otlp_ids_{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open_path(&dir)?;
    for flush in [false, true] {
        for (key, wire) in [
            ("user.id", "stringValue"),
            ("user.id", "intValue"),
            ("enduser.id", "intValue"),
            ("user.id", "protobuf"),
            ("enduser.id", "protobuf"),
        ] {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            if wire == "protobuf" {
                let mut sp = ProtoWriter::new();
                sp.write_bytes(1, &tid.0);
                sp.write_bytes(2, &sid.0);
                sp.write_string(5, "chat");
                sp.write_fixed64(7, 1_760_000_000_000_000_000);
                sp.write_fixed64(8, 1_760_000_000_001_000_000);
                sp.write_message(9, &encode_kv_int(key, 12345));
                sp.write_message(9, &encode_kv_int("session.id", 777));
                sp.write_message(9, &encode_kv_str("llm.input_messages.0.message.role", "user"));
                sp.write_message(9, &encode_kv_str("llm.input_messages.0.message.content", "prompt"));
                let mut scope = ProtoWriter::new();
                scope.write_message(2, &sp.buf);
                let mut resource = ProtoWriter::new();
                resource.write_message(2, &scope.buf);
                let mut request = ProtoWriter::new();
                request.write_message(1, &resource.buf);
                assert_eq!(db.ingest_otlp_protobuf(&request.buf)?, 1);
            } else {
                let body = format!(
                    r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
                        "traceId":"{}","spanId":"{}","name":"chat",
                        "startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000",
                        "attributes":[
                            {{"key":"{key}","value":{{"{wire}":"12345"}}}},
                            {{"key":"session.id","value":{{"{wire}":"777"}}}},
                            {{"key":"llm.input_messages.0.message.role","value":{{"stringValue":"user"}}}},
                            {{"key":"llm.input_messages.0.message.content","value":{{"stringValue":"prompt"}}}}
                        ]
                    }}]}}]}}]}}"#,
                    tid.to_hex(), sid.to_hex()
                );
                assert_eq!(db.ingest_otlp_json(&body)?, 1);
            }
            if flush {
                db.flush()?;
            }
            assert_eq!(db.query("DELETE USER '1234'")?.rows[0][1], JsonValue::Int(0));
            let spans = db.get_trace_spans(&tid)?;
            assert_eq!(spans.len(), 1);
            let span = &spans[0];
            assert_eq!(span.user_id, "12345", "{key} {wire} flush={flush}");
            assert_eq!(span.session_id, "777");
            assert_eq!(span.conversation_id, "777");
            if wire != "stringValue" {
                assert_eq!(span.attributes[key], JsonValue::Int(12345));
            }
            assert_eq!(db.query("SELECT user_id FROM users")?.rows[0][0].as_str(), Some("12345"));
            let conversations = db.query("SELECT conversation_id FROM conversations")?;
            assert_eq!(conversations.rows[0][0].as_str(), Some("777"));
            let sql = format!("SELECT input_text, attributes->'{key}' FROM spans");
            let before = db.query(&sql)?;
            assert_eq!(before.rows[0][0].as_str(), Some("prompt"));
            assert_eq!(before.rows[0][1].as_i64(), Some(12345));
            assert_eq!(db.query("DELETE USER '12345'")?.rows[0][1], JsonValue::Int(1));
            assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0], JsonValue::Int(0));
            assert!(db.query(&sql)?.rows.is_empty());
        }
    }
    drop(db);
    let _ = fs::remove_dir_all(dir);
    Ok(())
}

/// Ingest one OTLP span that carries `id` under each alias key, encoded as `wire`, and in a
/// free-text `note` attribute, where card redaction still applies.
fn ingest_numeric_id(
    db: &TrajectDb,
    wire: &str,
    id: &str,
    aliases: &[&str],
) -> trajectdb::Result<TraceId> {
    let tid = TraceId::new_random();
    let mut attributes: Vec<String> = aliases
        .iter()
        .map(|key| format!(r#"{{"key":"{key}","value":{{"{wire}":"{id}"}}}}"#))
        .collect();
    attributes.push(format!(r#"{{"key":"note","value":{{"stringValue":"card {id}"}}}}"#));
    let body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
            "traceId":"{}","spanId":"{}","name":"chat",
            "startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000",
            "attributes":[{}]
        }}]}}]}}]}}"#,
        tid.to_hex(),
        SpanId::new_random().to_hex(),
        attributes.join(",")
    );
    assert_eq!(db.ingest_otlp_json(&body)?, 1);
    Ok(tid)
}

/// with span PII redaction on, card detection must not collapse a Luhn-valid numeric
/// user ID in `user_id` or in the OTLP alias attributes, so `DELETE USER` still finds that user
/// and only that user.
#[test]
fn pii_redaction_keeps_luhn_valid_numeric_user_ids_erasable() -> trajectdb::Result<()> {
    use trajectdb::engine::DbConfig;

    // Both IDs pass the Luhn check, so card redaction rewrites them in free text.
    const USER_A: &str = "1765555200000000002";
    const USER_B: &str = "4111111111111111";
    const A_ALIASES: &[&str] = &["user.id", "fi.session.id", "call.id"];
    const B_ALIASES: &[&str] = &["enduser.id"];
    for flush in [false, true] {
        for wire in ["stringValue", "intValue"] {
            let ctx = format!("{wire} flush={flush}");
            let dir = std::env::temp_dir()
                .join(format!("otlp_luhn_ids_{}", SpanId::new_random().to_hex()));
            let mut cfg = DbConfig::new(&dir);
            cfg.enable_pii_redaction = true;
            let db = TrajectDb::open(cfg)?;
            let trace_a = ingest_numeric_id(&db, wire, USER_A, A_ALIASES)?;
            let trace_b = ingest_numeric_id(&db, wire, USER_B, B_ALIASES)?;
            if flush {
                db.flush()?;
            }
            for (tid, id, aliases) in [(trace_a, USER_A, A_ALIASES), (trace_b, USER_B, B_ALIASES)] {
                let spans = db.get_trace_spans(&tid)?;
                assert_eq!(spans.len(), 1, "{ctx}");
                let span = &spans[0];
                // Positive control: redaction is on and these digits are card-shaped.
                assert_eq!(
                    span.attributes.get("note").and_then(JsonValue::as_str),
                    Some("card [REDACTED_CARD]"),
                    "{ctx}"
                );
                assert_eq!(span.user_id, id, "{ctx}");
                let expected = if wire == "intValue" {
                    JsonValue::Int(id.parse().expect("numeric ID"))
                } else {
                    JsonValue::String(id.to_string())
                };
                for &alias in aliases {
                    assert_eq!(span.attributes.get(alias), Some(&expected), "{alias} {ctx}");
                }
            }
            let spans_a = db.get_trace_spans(&trace_a)?;
            assert_eq!(spans_a[0].session_id, USER_A, "{ctx}");
            assert_eq!(spans_a[0].conversation_id, USER_A, "{ctx}");

            // A collapsed ID would make this one erasure match every such user.
            let collapsed = db.query("DELETE USER '[REDACTED_CARD]'")?;
            assert_eq!(collapsed.rows[0][1], JsonValue::Int(0), "{ctx}");
            let erased = db.query(&format!("DELETE USER '{USER_A}'"))?;
            assert_eq!(erased.rows[0][1], JsonValue::Int(1), "{ctx}");
            let left = db.query("SELECT user_id FROM spans")?;
            assert_eq!(left.rows.len(), 1, "{ctx}");
            assert_eq!(left.rows[0][0].as_str(), Some(USER_B), "{ctx}");
            let erased = db.query(&format!("DELETE USER '{USER_B}'"))?;
            assert_eq!(erased.rows[0][1], JsonValue::Int(1), "{ctx}");
            let count = db.query("SELECT count(*) FROM spans")?;
            assert_eq!(count.rows[0][0], JsonValue::Int(0), "{ctx}");
            drop(db);
            let _ = fs::remove_dir_all(dir);
        }
    }
    Ok(())
}

/// with span PII redaction on, an identifier value that contains whitespace is free
/// text and gets card detection, in the attribute and in every column filled from it, while a
/// single-token numeric ID stays as received.
#[test]
fn pii_redaction_card_redacts_free_text_identifier_values() -> trajectdb::Result<()> {
    use trajectdb::engine::DbConfig;

    const ROOM: &str = "dispute 4111 1111 1111 1111";
    const GROUPED_SPACE: &str = "4111 1111 1111 1111";
    const GROUPED_DASH: &str = "4111-1111-1111-1111";
    const GROUPED_AMEX: &str = "3782-822463-10005";
    // Luhn-valid single token and date-prefixed ID, both preserved in identifier fields.
    const NUMERIC_SESSION: &str = "1765555200000000002";
    const DATE_PREFIXED_ROOM: &str = "2026-12-22-1234568";
    for flush in [false, true] {
        let ctx = format!("flush={flush}");
        let dir = std::env::temp_dir()
            .join(format!("otlp_free_text_ids_{}", SpanId::new_random().to_hex()));
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_pii_redaction = true;
        let db = TrajectDb::open(cfg)?;
        let trace_room = TraceId::new_random();
        let body = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
                "traceId":"{}","spanId":"{}","name":"chat",
                "startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000",
                "attributes":[
                    {{"key":"livekit.room.name","value":{{"stringValue":"{ROOM}"}}}},
                    {{"key":"session.id","value":{{"stringValue":"{GROUPED_SPACE}"}}}},
                    {{"key":"service.name","value":{{"stringValue":"{GROUPED_DASH}"}}}},
                    {{"key":"device.serial","value":{{"stringValue":"{GROUPED_AMEX}"}}}}
                ]
            }}]}}]}}]}}"#,
            trace_room.to_hex(),
            SpanId::new_random().to_hex()
        );
        assert_eq!(db.ingest_otlp_json(&body)?, 1);
        let trace_dash = TraceId::new_random();
        let body_dash = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
                "traceId":"{}","spanId":"{}","name":"chat",
                "startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000",
                "attributes":[
                    {{"key":"session.id","value":{{"stringValue":"{GROUPED_DASH}"}}}},
                    {{"key":"livekit.room.name","value":{{"stringValue":"{DATE_PREFIXED_ROOM}"}}}}
                ]
            }}]}}]}}]}}"#,
            trace_dash.to_hex(),
            SpanId::new_random().to_hex()
        );
        assert_eq!(db.ingest_otlp_json(&body_dash)?, 1);
        let trace_numeric =
            ingest_numeric_id(&db, "stringValue", NUMERIC_SESSION, &["session.id"])?;
        if flush {
            db.flush()?;
        }

        let spans = db.get_trace_spans(&trace_room)?;
        assert_eq!(spans.len(), 1, "{ctx}");
        let span = &spans[0];
        // conversation_id is promoted from livekit.room.name ahead of session.id.
        assert_eq!(span.conversation_id, "dispute [REDACTED_CARD]", "{ctx}");
        assert_eq!(span.session_id, "[REDACTED_CARD]", "{ctx}");
        assert_eq!(span.agent_name, "[REDACTED_CARD]", "{ctx}");
        assert_eq!(span.embodiment_id, "[REDACTED_CARD]", "{ctx}");
        assert_eq!(
            span.attributes.get("livekit.room.name").and_then(JsonValue::as_str),
            Some("dispute [REDACTED_CARD]"),
            "{ctx}"
        );
        assert_eq!(
            span.attributes.get("session.id").and_then(JsonValue::as_str),
            Some("[REDACTED_CARD]"),
            "{ctx}"
        );
        assert_eq!(
            span.attributes.get("service.name").and_then(JsonValue::as_str),
            Some("[REDACTED_CARD]"),
            "{ctx}"
        );
        assert_eq!(
            span.attributes.get("device.serial").and_then(JsonValue::as_str),
            Some("[REDACTED_CARD]"),
            "{ctx}"
        );

        let spans_dash = db.get_trace_spans(&trace_dash)?;
        assert_eq!(spans_dash.len(), 1, "{ctx}");
        let span_dash = &spans_dash[0];
        assert_eq!(span_dash.session_id, "[REDACTED_CARD]", "{ctx}");
        assert_eq!(
            span_dash.attributes.get("session.id").and_then(JsonValue::as_str),
            Some("[REDACTED_CARD]"),
            "{ctx}"
        );
        assert_eq!(span_dash.conversation_id, DATE_PREFIXED_ROOM, "{ctx}");
        assert_eq!(
            span_dash
                .attributes
                .get("livekit.room.name")
                .and_then(JsonValue::as_str),
            Some(DATE_PREFIXED_ROOM),
            "{ctx}"
        );

        let spans = db.get_trace_spans(&trace_numeric)?;
        assert_eq!(spans.len(), 1, "{ctx}");
        let span = &spans[0];
        // Positive control: redaction is on and these digits are card-shaped.
        assert_eq!(
            span.attributes.get("note").and_then(JsonValue::as_str),
            Some("card [REDACTED_CARD]"),
            "{ctx}"
        );
        assert_eq!(span.session_id, NUMERIC_SESSION, "{ctx}");
        assert_eq!(span.conversation_id, NUMERIC_SESSION, "{ctx}");
        assert_eq!(
            span.attributes.get("session.id").and_then(JsonValue::as_str),
            Some(NUMERIC_SESSION),
            "{ctx}"
        );
        drop(db);
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

#[test]
fn stateless_span_ingest_erases_integer_ids_and_local_memory() -> trajectdb::Result<()> {
    use std::sync::Arc;
    use trajectdb::storage::object_store::InMemoryObjectStore;
    use trajectdb::storage::stateless_ingest::StatelessS3Config;

    let dir = std::env::temp_dir().join(format!("stateless_ids_{}", SpanId::new_random().to_hex()));
    let cfg = StatelessS3Config::new("ids", &dir).with_manifest_poll_ttl_ms(0);
    let db = TrajectDb::open_stateless_s3(Arc::new(InMemoryObjectStore::new()), cfg, None)?;
    let span = Span::from_json(&json::parse(r#"{"name":"chat","user_id":42}"#)?)?;
    let (tid, _) = db.ingest_span(span)?;
    db.flush()?;
    assert_eq!(db.get_trace_spans(&tid)?[0].user_id, "42");
    db.put_memory(trajectdb::MemoryRecord::from_json(&json::parse(
        r#"{"user_id":"42","content":"saved note"}"#,
    )?)?)?;
    assert_eq!(db.recall_memories("note", Some("42"), None, 1)?.len(), 1);
    let result = db.query("DELETE USER '42'")?;
    assert_eq!(result.rows[0][1], JsonValue::Int(1));
    assert_eq!(result.rows[0][3], JsonValue::Int(1));
    assert!(db.recall_memories("note", Some("42"), None, 1)?.is_empty());
    assert!(db.get_trace_spans(&tid)?.is_empty());
    drop(db);
    let _ = fs::remove_dir_all(dir);
    Ok(())
}

#[test]
fn empty_identity_strings_keep_their_existing_precedence() -> trajectdb::Result<()> {
    let spans = trajectdb::ingest::otlp::parse_otlp_json(
        r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{
            "traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174","name":"chat",
            "attributes":[
                {"key":"enduser.id","value":{"stringValue":""}},
                {"key":"user.id","value":{"stringValue":"bob"}},
                {"key":"session.id","value":{"stringValue":""}},
                {"key":"fi.session.id","value":{"stringValue":"other"}},
                {"key":"gen_ai.conversation.id","value":{"stringValue":""}},
                {"key":"project.id","value":{"stringValue":""}},
                {"key":"fi.project.id","value":{"stringValue":"project"}}
            ]
        }]}]}]}"#,
    )?;
    let span = &spans[0];
    assert!(span.user_id.is_empty());
    assert!(span.session_id.is_empty());
    assert!(span.conversation_id.is_empty());
    assert_eq!(span.tenant_scope(), "project");
    let native = Span::from_json(&json::parse(
        r#"{"user_id":" ","end_user_id":" bob ","session_id":"s","conversation_id":""}"#,
    )?)?;
    assert_eq!(native.user_id, "bob");
    assert_eq!(native.session_id, "s");
    assert!(native.conversation_id.is_empty());
    Ok(())
}

#[test]
fn native_and_otlp_identity_types_and_precedence() -> trajectdb::Result<()> {
    let native = Span::from_json(&json::parse(
        r#"{"end_user_id":-12,"trace_session_id":0,"conversation_id":9007199254740993}"#,
    )?)?;
    assert_eq!(native.user_id, "-12");
    assert_eq!(native.session_id, "0");
    assert_eq!(native.conversation_id, "9007199254740993");
    let native = Span::from_json(&json::parse(
        r#"{"user_id":42,"session_id":7,"conversation_id":2.0}"#,
    )?)?;
    assert_eq!(native.user_id, "42");
    assert_eq!(native.conversation_id, "7");
    let spans = trajectdb::ingest::otlp::parse_otlp_json(
        r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{
            "traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174","name":"chat",
            "attributes":[
                {"key":"enduser.id","value":{"intValue":9}},
                {"key":"user.id","value":{"stringValue":"009"}},
                {"key":"session.id","value":{"boolValue":true}},
                {"key":"gen_ai.conversation.id","value":{"doubleValue":7.0}},
                {"key":"fi.project.id","value":{"int_value":"-19"}},
                {"key":"org.id","value":{"intValue":0}},
                {"key":"workspace_id","value":{"stringValue":"preferred"}},
                {"key":"workspace.id","value":{"intValue":8}},
                {"key":"gen_ai.prompt.name","value":{"intValue":9}}
            ]
        }]}]}]}"#,
    )?;
    let span = &spans[0];
    assert_eq!(span.user_id, "009");
    assert!(span.session_id.is_empty() && span.conversation_id.is_empty());
    assert_eq!(span.tenant_scope(), "-19");
    assert_eq!(span.attributes["fi.project.id"], JsonValue::Int(-19));
    assert_eq!(span.attributes["org_id"].as_str(), Some("0"));
    assert_eq!(span.attributes["workspace_id"].as_str(), Some("preferred"));
    assert!(!span.attributes.contains_key("prompt_name"));
    Ok(())
}

#[test]
fn test_otlp_json_and_binary_protobuf_over_http() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_otlp_test_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();
    let handle = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();

    // 1. OTLP JSON with Base64 trace/span IDs + OpenInference + MCP attributes
    let tid1 = TraceId::new_random();
    let sid1 = SpanId::new_random();
    let otlp_json = format!(
        r#"{{
          "resourceSpans": [{{
            "resource": {{"attributes": [{{"key":"service.name","value":{{"stringValue":"McpAgent"}}}}]}},
            "scopeSpans": [{{
              "spans": [{{
                "traceId": "{}",
                "spanId": "{}",
                "name": "mcp.call_tool",
                "startTimeUnixNano": "1700000001000000000",
                "endTimeUnixNano": "1700000001250000000",
                "attributes": [
                  {{"key":"mcp.method.name","value":{{"stringValue":"tools/call"}}}},
                  {{"key":"mcp.resource.uri","value":{{"stringValue":"file:///repo/main.rs"}}}},
                  {{"key":"gen_ai.tool.name","value":{{"stringValue":"read_file"}}}},
                  {{"key":"gen_ai.tool.call.arguments","value":{{"stringValue":"{{\"path\":\"main.rs\"}}"}}}}
                ]
              }}]
            }}]
          }}]
        }}"#,
        base64_encode(&tid1.0),
        base64_encode(&sid1.0)
    );
    let resp1 = http_post(&handle.addr, "/v1/traces", "application/json", otlp_json.as_bytes());
    assert!(resp1.contains("200 OK") && resp1.contains("\"acceptedSpans\":1"), "got: {resp1}");

    // 2. Binary Protobuf OTLP ExportTraceServiceRequest (field numbers per opentelemetry-proto spec)
    let tid2 = TraceId::new_random();
    let sid2 = SpanId::new_random();
    let mut sp = ProtoWriter::new();
    sp.write_bytes(1, &tid2.0);
    sp.write_bytes(2, &sid2.0);
    sp.write_string(5, "chat claude-4-sonnet");
    sp.write_fixed64(7, 1_700_000_002_000_000_000);
    sp.write_fixed64(8, 1_700_000_002_600_000_000);
    sp.write_message(9, &encode_kv_str("gen_ai.operation.name", "chat"));
    sp.write_message(9, &encode_kv_str("gen_ai.provider.name", "anthropic"));
    sp.write_message(9, &encode_kv_str("gen_ai.request.model", "claude-4-sonnet"));
    sp.write_message(9, &encode_kv_int("gen_ai.usage.input_tokens", 2000));
    sp.write_message(9, &encode_kv_int("gen_ai.usage.output_tokens", 400));
    sp.write_message(9, &encode_kv_int("gen_ai.usage.cache_read.input_tokens", 1500));

    let mut ss = ProtoWriter::new();
    ss.write_message(2, &sp.buf);
    let mut rs = ProtoWriter::new();
    rs.write_message(2, &ss.buf);
    let mut req_proto = ProtoWriter::new();
    req_proto.write_message(1, &rs.buf);

    let resp2 = http_post(
        &handle.addr,
        "/v1/traces",
        "application/x-protobuf",
        &req_proto.buf,
    );
    assert_otlp_protobuf_success(&resp2);

    // Verify both ingested spans in DB
    let s1 = db.get_trace_spans(&tid1).unwrap();
    assert_eq!(s1.len(), 1);
    assert_eq!(s1[0].kind, SpanKind::Mcp);
    assert_eq!(s1[0].mcp_method, "tools/call");

    let s2 = db.get_trace_spans(&tid2).unwrap();
    assert_eq!(s2.len(), 1);
    assert_eq!(s2[0].kind, SpanKind::Llm);
    assert_eq!(s2[0].model, "claude-4-sonnet");
    assert_eq!(s2[0].input_tokens, 2000);
    assert_eq!(s2[0].cache_read_tokens, 1500);
    assert!(s2[0].cost_usd > 0.0);

    handle.stop();
    let _ = fs::remove_dir_all(&dir);
}

/// Span times are unsigned Unix nanoseconds, like OTLP `start_time_unix_nano` (`fixed64`), so a
/// span cannot start before 1970. Native span ingest rejects a negative or pre-1970 time with
/// 400 and stores no span from that request, even when other spans in the batch are valid. A
/// start of 1 ns is kept as 1. An OTLP span whose start time is 0 is treated as unset and gets
/// the ingest time.
#[test]
fn native_span_times_before_1970_are_rejected_and_otlp_zero_start_means_unset() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_span_epoch_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();
    let handle = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let span_count = || -> i64 {
        db.query("SELECT count(*) FROM spans")
            .unwrap()
            .rows
            .first()
            .and_then(|row| row[0].as_i64())
            .unwrap_or(0)
    };
    let status_line = |resp: &str| resp.lines().next().unwrap_or("").to_string();
    let native = |name: &str, times: &str| {
        format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"{name}",{times}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex()
        )
    };

    let valid = native(
        "valid",
        r#""start_ns":1700000000000000000,"end_ns":1700000000001000000"#,
    );
    let rejected = [
        native("neg_start", r#""start_ns":-1,"end_ns":1700000000001000000"#),
        native("neg_start_5e15", r#""start_ns":-5000000000000000,"end_ns":1"#),
        native("neg_end", r#""start_ns":1700000000000000000,"end_ns":-1"#),
        native("iso_1969", r#""start_time":"1969-12-31T23:59:59Z""#),
        native("neg_otlp_name", r#""start_time_unix_nano":-1"#),
    ];
    for bad in &rejected {
        for body in [bad.clone(), format!("[{valid},{bad}]")] {
            let resp = http_post(&handle.addr, "/api/v1/spans", "application/json", body.as_bytes());
            assert!(status_line(&resp).contains(" 400 "), "{body}: {resp}");
            assert_eq!(span_count(), 0, "{body}: a rejected request must store nothing");
        }
    }

    let near_epoch = native("near_epoch", r#""start_ns":1,"end_ns":2"#);
    let resp = http_post(
        &handle.addr,
        "/api/v1/spans",
        "application/json",
        near_epoch.as_bytes(),
    );
    assert!(status_line(&resp).contains(" 201 "), "{resp}");
    let r = db
        .query("SELECT start_ns, end_ns FROM spans WHERE name = 'near_epoch'")
        .unwrap();
    assert_eq!(r.rows.len(), 1);
    assert_eq!(r.rows[0][0].as_i64(), Some(1));
    assert_eq!(r.rows[0][1].as_i64(), Some(2));

    let now_ns = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i64
    };
    let before = now_ns();
    let otlp_zero = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
            "traceId":"{}","spanId":"{}","name":"otlp_zero_start",
            "startTimeUnixNano":"0","endTimeUnixNano":"0"
        }}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    let resp = http_post(&handle.addr, "/v1/traces", "application/json", otlp_zero.as_bytes());
    assert!(resp.contains("200 OK"), "{resp}");
    let after = now_ns();
    let r = db
        .query("SELECT start_ns, end_ns FROM spans WHERE name = 'otlp_zero_start'")
        .unwrap();
    assert_eq!(r.rows.len(), 1, "{:?}", r.rows);
    let start = r.rows[0][0].as_i64().unwrap();
    assert!(
        (before..=after).contains(&start),
        "a zero OTLP start must become the ingest time: {start} not in {before}..={after}"
    );
    assert_eq!(r.rows[0][1].as_i64(), Some(start), "end_ns is clamped to start_ns");

    handle.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn otlp_string_ids_survive_http_protobuf_and_grpc() {
    use trajectdb::server::grpc::{spawn_grpc_server, GrpcServerConfig};

    for transport in ["http", "grpc"] {
        let dir = std::env::temp_dir().join(format!(
            "otlp_str_ids_{transport}_{}",
            SpanId::new_random().to_hex()
        ));
        let db = TrajectDb::open_path(&dir).unwrap();
        let handle = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let grpc = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

        // Non-hex string ids, plus attributes that try to spoof the decoder's raw-id keys.
        let spoof_kvs = |w: &mut ProtoWriter, field: u32| {
            for key in ["trace_id", "span_id", "parent_span_id"] {
                w.write_message(field, &encode_kv_str(&format!("__trajectdb_raw_{key}"), "spoof"));
            }
        };
        let mut span = ProtoWriter::new();
        span.write_bytes(1, b"550e8400-e29b-41d4-a716-446655440000");
        span.write_bytes(2, b"01J9Z4K8M2P5Q7R9S1T3V5W7X9");
        span.write_bytes(4, b"parent-observation-id");
        span.write_string(5, "chat");
        span.write_fixed64(7, 1_700_000_000_000_000_000);
        span.write_fixed64(8, 1_700_000_000_001_000_000);
        spoof_kvs(&mut span, 9);
        let mut scope = ProtoWriter::new();
        spoof_kvs(&mut scope, 3);
        let mut scope_spans = ProtoWriter::new();
        scope_spans.write_message(1, &scope.buf);
        scope_spans.write_message(2, &span.buf);
        let mut resource = ProtoWriter::new();
        spoof_kvs(&mut resource, 1);
        let mut resource_spans = ProtoWriter::new();
        resource_spans.write_message(1, &resource.buf);
        resource_spans.write_message(2, &scope_spans.buf);
        let mut req = ProtoWriter::new();
        req.write_message(1, &resource_spans.buf);

        if transport == "http" {
            assert_otlp_protobuf_success(&http_post(
                &handle.addr,
                "/v1/traces",
                "application/x-protobuf",
                &req.buf,
            ));
        } else {
            send_otlp_grpc_export(&grpc.addr, &req.buf);
        }

        let r = db
            .query("SELECT trace_id, span_id, parent_span_id FROM spans")
            .unwrap();
        assert_eq!(
            r.rows,
            vec![vec![
                JsonValue::String("550e8400-e29b-41d4-a716-446655440000".into()),
                JsonValue::String("01J9Z4K8M2P5Q7R9S1T3V5W7X9".into()),
                JsonValue::String("parent-observation-id".into()),
            ]],
            "{transport}"
        );
        assert!(
            !format!("{:?}", r.rows).contains("spoof"),
            "{transport}: spoofed raw-id attributes leaked: {:?}",
            r.rows
        );

        grpc.stop();
        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn genai_parts_survive_http_ingest_dag_hydration_and_sql() {
    use trajectdb::codec::json::{self, JsonValue};
    use trajectdb::crypto::blake3::Blake3Hasher;
    use trajectdb::Hash256;

    let dir = std::env::temp_dir().join(format!("otlp_parts_{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open_path(&dir).expect("open database");
    let handle = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("start HTTP server");
    let send = |transport: &str, name: &str, messages: &str| {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let response = match transport {
            "native" => {
                let body = format!(
                    r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","input_messages":{messages}}}"#,
                    tid.to_hex(), sid.to_hex()
                );
                http_post(&handle.addr, "/api/v1/spans", "application/json", body.as_bytes())
            }
            "json" => {
                let encoded = JsonValue::String(messages.into()).to_canonical_string();
                let body = format!(
                    r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
                        "traceId":"{}","spanId":"{}","name":"{name}",
                        "startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000100000000",
                        "attributes":[{{"key":"gen_ai.input.messages","value":{{"stringValue":{encoded}}}}}]
                    }}]}}]}}]}}"#,
                    tid.to_hex(), sid.to_hex()
                );
                http_post(&handle.addr, "/v1/traces", "application/json", body.as_bytes())
            }
            "protobuf" => {
                let mut span = ProtoWriter::new();
                span.write_bytes(1, &tid.0);
                span.write_bytes(2, &sid.0);
                span.write_string(5, name);
                span.write_fixed64(7, 1_700_000_000_000_000_000);
                span.write_fixed64(8, 1_700_000_000_100_000_000);
                span.write_message(9, &encode_kv_str("gen_ai.input.messages", messages));
                let mut scope = ProtoWriter::new();
                scope.write_message(2, &span.buf);
                let mut resource = ProtoWriter::new();
                resource.write_message(2, &scope.buf);
                let mut request = ProtoWriter::new();
                request.write_message(1, &resource.buf);
                http_post(&handle.addr, "/v1/traces", "application/x-protobuf", &request.buf)
            }
            _ => unreachable!(),
        };
        assert!(response.contains("200 ") || response.contains("201 "), "{response}");
        let mut spans = db.get_trace_spans_hydrated(&tid).expect("hydrate trace");
        assert_eq!(spans.len(), 1);
        let span = spans.remove(0);
        assert!(span.context_dag_head.is_some());
        let source = json::parse(messages).expect("message array");
        let originals = source.as_array().expect("array");
        assert_eq!(span.input_messages.len(), originals.len());
        for (msg, original) in span.input_messages.iter().zip(originals) {
            assert_eq!(msg.to_json().get("parts"), original.get("parts"));
        }
        span
    };
    let assert_sql = |name: &str, expected: &str| {
        let result = db.query(&format!("SELECT input_text FROM spans WHERE name = '{name}'"))
            .expect("select input text");
        assert_eq!(result.rows, vec![vec![JsonValue::String(expected.into())]]);
    };

    // Pin the pre-parts flat canonical bytes and the resulting single-node head.
    let flat = send("native", "flat", r#"[{"role":"user","content":"Explain photosynthesis"}]"#);
    let mut chunk = Blake3Hasher::new();
    chunk.update(&[0]);
    chunk.update(br#"{"content":"Explain photosynthesis","role":"user"}"#);
    let mut node = Blake3Hasher::new();
    node.update(&[1]);
    node.update(&Hash256::ZERO.0);
    node.update(&chunk.finalize());
    assert_eq!(flat.context_dag_head, Some(Hash256(node.finalize())));
    assert_sql("flat", "Explain photosynthesis");

    let mut expected_heads = None;
    for transport in ["json", "protobuf", "native"] {
        let mut heads = Vec::new();
        for (i, prompt) in ["Explain photosynthesis", "Explain gravity"].into_iter().enumerate() {
            let name = format!("{transport}_{i}");
            let messages = format!(r#"[{{"role":"user","parts":[{{"type":"text","content":"{prompt}"}}]}}]"#);
            let span = send(transport, &name, &messages);
            assert_eq!(span.input_messages[0].content, prompt);
            assert_sql(&name, prompt);
            heads.push(span.context_dag_head);
        }
        assert_ne!(heads[0], heads[1]);
        if let Some(expected) = &expected_heads {
            assert_eq!(&heads, expected);
        } else {
            expected_heads = Some(heads);
        }
    }

    let tools = send("json", "tools", r#"[
        {"role":"assistant","content":null,"parts":[{"type":"tool_call","id":"c1","name":"get_weather","arguments":{"city":"Paris"}}]},
        {"role":"tool","parts":[{"type":"tool_call_response","id":"c1","response":{"temp":22}}]},
        {"role":"tool","parts":[{"type":"tool_call_response","id":"c2","response":null}]}
    ]"#);
    let calls = &tools.input_messages[0].tool_calls;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].id, "c1");
    assert_eq!(calls[0].name, "get_weather");
    assert_eq!(calls[0].arguments, r#"{"city":"Paris"}"#);
    assert_eq!(tools.input_messages[1].tool_call_id.as_deref(), Some("c1"));
    assert_eq!(tools.input_messages[1].content, r#"{"temp":22}"#);
    assert_eq!(tools.input_messages[2].tool_call_id.as_deref(), Some("c2"));
    assert!(tools.input_messages[2].content.is_empty());
    let a = send("json", "uri_a", r#"[{"role":"user","parts":[{"type":"uri","uri":"file:///a"}]}]"#);
    let b = send("json", "uri_b", r#"[{"role":"user","parts":[{"type":"uri","uri":"file:///b"}]}]"#);
    assert_ne!(a.context_dag_head, b.context_dag_head);
    db.flush().expect("flush messages");
    assert_sql("tools", r#"{"temp":22}"#);
    handle.stop();
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn effective_text_reads_parts_only_when_content_is_explicitly_empty() {
    use trajectdb::ChatMessage;

    let read = |raw: &str| {
        let msg = ChatMessage::from_json(&json::parse(raw).expect("message")).expect("project message");
        (msg.content.clone(), msg.effective_text().into_owned())
    };
    // Explicit non-empty content wins over parts, as at ingest.
    assert_eq!(
        read(r#"{"role":"user","content":"explicit","parts":[{"type":"text","content":"ignored"}]}"#),
        ("explicit".to_string(), "explicit".to_string())
    );
    // Absent content was projected at ingest; reads return the same text.
    assert_eq!(
        read(r#"{"role":"user","parts":[{"type":"text","content":"a"},{"type":"text","content":"b"}]}"#),
        ("ab".to_string(), "ab".to_string())
    );
    // Explicit empty content is stored as sent and read as the parts' text.
    assert_eq!(
        read(r#"{"role":"user","content":"","parts":[{"type":"text","content":"a"},{"type":"uri","uri":"x"},{"type":"text","content":"b"}]}"#),
        (String::new(), "ab".to_string())
    );
    assert_eq!(
        read(r#"{"role":"tool","content":"","parts":[{"type":"tool_call_response","id":"c1","response":{"temp":22}}]}"#),
        (String::new(), r#"{"temp":22}"#.to_string())
    );
    // Parts without text, and messages without parts, stay empty.
    assert_eq!(
        read(r#"{"role":"user","content":"","parts":[{"type":"uri","uri":"file:///a"}]}"#),
        (String::new(), String::new())
    );
    assert_eq!(read(r#"{"role":"user","content":""}"#), (String::new(), String::new()));

    let span = Span::from_json(
        &json::parse(
            r#"{"name":"hybrid","input_messages":[
                {"role":"system","content":"sys"},
                {"role":"user","content":"","parts":[{"type":"text","content":"hidden"}]},
                {"role":"user","content":"","parts":[{"type":"uri","uri":"file:///a"}]}
            ]}"#,
        )
        .expect("span"),
    )
    .expect("parse span");
    assert_eq!(span.input_text(), "sys\nhidden");
    let out = span.to_read_json();
    let messages = out.get("input_messages").and_then(JsonValue::as_array).expect("messages");
    let contents: Vec<_> = messages.iter().map(|m| m.get("content").and_then(JsonValue::as_str)).collect();
    assert_eq!(contents, vec![Some("sys"), Some("hidden"), Some("")]);
    // The replicated and hashed serialization keeps the stored empty content.
    let stored = span.to_json();
    let stored = stored.get("input_messages").and_then(JsonValue::as_array).expect("messages");
    assert_eq!(stored[1].get("content").and_then(JsonValue::as_str), Some(""));
    assert_eq!(stored[1].get("parts"), messages[1].get("parts"));
}

#[test]
fn legacy_message_encoding_drops_only_parts() {
    use trajectdb::ChatMessage;

    // A message without parts encodes exactly as before.
    let flat = ChatMessage::new("user", "Explain photosynthesis");
    assert_eq!(flat.to_legacy_json(), flat.to_json());
    assert_eq!(
        flat.to_legacy_json().to_canonical_string(),
        r#"{"content":"Explain photosynthesis","role":"user"}"#
    );
    // A multipart message keeps the flat fields that ingest projected from its parts.
    let source = json::parse(
        r#"{"role":"assistant","parts":[{"type":"text","content":"Checking. "},{"type":"tool_call","id":"c1","name":"get_weather","arguments":{"city":"Paris"}}]}"#,
    )
    .expect("message");
    let msg = ChatMessage::from_json(&source).expect("project message");
    let legacy = msg.to_legacy_json();
    assert_eq!(legacy.get("parts"), None);
    assert_eq!(
        legacy.to_canonical_string(),
        r#"{"content":"Checking. ","role":"assistant","tool_calls":[{"arguments":"{\"city\":\"Paris\"}","id":"c1","name":"get_weather"}]}"#
    );
    let reread = ChatMessage::from_json(&legacy).expect("legacy message");
    assert_eq!(reread.parts, None);
    assert_eq!(reread.content, msg.content);
    assert_eq!(reread.tool_calls, msg.tool_calls);
    assert_eq!(reread.canonical_bytes(), legacy.to_canonical_string().into_bytes());
}

#[test]
fn explicit_empty_content_with_parts_keeps_its_head_and_reads_part_text_over_http() {
    use trajectdb::crypto::blake3::Blake3Hasher;
    use trajectdb::Hash256;

    let dir = std::env::temp_dir().join(format!("otlp_empty_content_{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open_path(&dir).expect("open database");
    let handle = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("start HTTP server");
    let send = |name: &str, prompt: &str| {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let body = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","input_messages":[{{"role":"user","content":"","parts":[{{"type":"text","content":"{prompt}"}}]}}]}}"#,
            tid.to_hex(),
            sid.to_hex()
        );
        let response = http_post(&handle.addr, "/api/v1/spans", "application/json", body.as_bytes());
        assert!(response.contains("200 ") || response.contains("201 "), "{response}");
        (tid, sid)
    };
    let (tid_a, sid_a) = send("hybrid_a", "Explain photosynthesis");
    let (tid_b, _) = send("hybrid_b", "Explain gravity");
    let canonical: &[u8] =
        br#"{"content":"","parts":[{"content":"Explain photosynthesis","type":"text"}],"role":"user"}"#;
    let mut chunk = Blake3Hasher::new();
    chunk.update(&[0]);
    chunk.update(canonical);
    let mut node = Blake3Hasher::new();
    node.update(&[1]);
    node.update(&Hash256::ZERO.0);
    node.update(&chunk.finalize());
    let pinned_head = Some(Hash256(node.finalize()));
    for flushed in [false, true] {
        if flushed {
            db.flush().expect("flush messages");
        }
        // Stored and hashed bytes keep the empty content, so the head is unchanged.
        let span = db.get_trace_spans_hydrated(&tid_a).expect("hydrate trace").remove(0);
        let msg = &span.input_messages[0];
        assert_eq!(msg.content, "", "flushed={flushed}");
        assert_eq!(msg.canonical_bytes(), canonical.to_vec(), "flushed={flushed}");
        assert_eq!(span.context_dag_head, pinned_head, "flushed={flushed}");
        let other = db.get_trace_spans_hydrated(&tid_b).expect("hydrate trace").remove(0);
        assert!(other.context_dag_head.is_some());
        assert_ne!(span.context_dag_head, other.context_dag_head, "flushed={flushed}");
        // Reads show the part text.
        let result = db
            .query("SELECT input_text FROM spans WHERE name = 'hybrid_a'")
            .expect("select input text");
        assert_eq!(
            result.rows,
            vec![vec![JsonValue::String("Explain photosynthesis".into())]],
            "flushed={flushed}"
        );
        // Filters on input_text agree with the projection.
        for filter in [
            "input_text LIKE '%photosynthesis%'",
            "positionCaseInsensitive(input_text, 'PHOTOSYNTHESIS') > 0",
        ] {
            let filtered = db
                .query(&format!("SELECT name FROM spans WHERE {filter}"))
                .expect("filter input text");
            assert_eq!(
                filtered.rows,
                vec![vec![JsonValue::String("hybrid_a".into())]],
                "flushed={flushed} filter={filter}"
            );
        }
        let trace = get_trace_json(&handle.addr, &tid_a.to_hex());
        let out = trace
            .get("spans")
            .and_then(JsonValue::as_array)
            .expect("spans")
            .iter()
            .find(|s| s.get("span_id").and_then(JsonValue::as_str) == Some(sid_a.to_hex().as_str()))
            .expect("requested span");
        let messages = out.get("input_messages").and_then(JsonValue::as_array).expect("messages");
        assert_eq!(
            messages[0].get("content").and_then(JsonValue::as_str),
            Some("Explain photosynthesis"),
            "flushed={flushed}"
        );
        let parts = json::parse(r#"[{"type":"text","content":"Explain photosynthesis"}]"#).expect("parts");
        assert_eq!(messages[0].get("parts"), Some(&parts), "flushed={flushed}");
    }
    handle.stop();
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn hydration_charges_non_text_message_parts_to_the_query_budget() {
    use trajectdb::codec::json;
    use trajectdb::{ChatMessage, DbConfig, Span};

    let dir = std::env::temp_dir().join(format!("parts_budget_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.max_query_memory_bytes = 200 * 1024;
    let db = TrajectDb::open(cfg).expect("open database");
    let span = |message| Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "chat".into(),
        input_messages: vec![message],
        ..Span::default()
    };
    let sql = "SELECT span_id, input_text FROM spans";
    db.ingest_span(span(ChatMessage::new("user", "short"))).expect("flat span");
    db.flush().expect("flush flat span");
    assert_eq!(db.query(sql).expect("flat prompt fits").rows.len(), 1);

    // No OTLP attribute copy: the large value is only in the DAG, not in input_text.
    let source = json::parse(&format!(
        r#"{{"role":"user","parts":[{{"type":"text","content":"short"}},{{"type":"blob","content":"{}"}}]}}"#,
        "x".repeat(300 * 1024)
    ))
    .expect("multipart message");
    db.ingest_span(span(ChatMessage::from_json(&source).expect("project message")))
        .expect("multipart span");
    db.flush().expect("flush multipart span");
    assert_eq!(db.query("SELECT span_id FROM spans").expect("metadata fits").rows.len(), 2);
    for query in [sql, "SELECT input_text FROM spans LIMIT 2"] {
        let err = db.query(query).expect_err("hydrated parts exceed the query budget");
        assert!(err.to_string().contains("max_query_memory_bytes"), "{err}");
    }
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn structured_otlp_array_projects_parts_and_keeps_source_attribute() {
    let body = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{
        "traceId":"0af7651916cd43dd8448eb211c80319a","spanId":"b7ad6b7169203331",
        "name":"structured","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000100000000",
        "attributes":[{"key":"gen_ai.input.messages","value":{"arrayValue":{"values":[
            {"kvlistValue":{"values":[
                {"key":"role","value":{"stringValue":"user"}},
                {"key":"parts","value":{"arrayValue":{"values":[
                    {"kvlistValue":{"values":[
                        {"key":"type","value":{"stringValue":"text"}},
                        {"key":"content","value":{"stringValue":"structured prompt"}}
                    ]}}
                ]}}}
            ]}}
        ]}}}]
    }]}]}]}"#;
    let spans = trajectdb::ingest::otlp::parse_otlp_json(body).expect("decode structured OTLP");
    let span = &spans[0];
    assert_eq!(span.input_text(), "structured prompt");
    let original = span.attributes["gen_ai.input.messages"].get_index(0).expect("message");
    assert_eq!(span.input_messages[0].to_json().get("parts"), original.get("parts"));
}

#[test]
fn multipart_projection_keeps_boundaries_and_round_trips_without_reprojecting() {
    use trajectdb::codec::json::{self, JsonValue};
    use trajectdb::{ChatMessage, Span};

    let raw = r#"[{"parts":[{"type":"text","content":"left "},{"type":"text","content":"right"}]}]"#;
    let array = json::parse(raw).expect("messages");
    for input in [array, JsonValue::String(raw.into())] {
        let mut row = JsonValue::Object([("input".into(), input)].into());
        let regular = Span::from_json(&row).expect("native input");
        let fast = Span::from_json_owned_fast(&mut row, false).expect("owned input");
        assert_eq!(regular.input_messages, fast.input_messages);
        let split = &regular.input_messages[0];
        assert_eq!(split.content, "left right");
        let joined = json::parse(r#"{"parts":[{"type":"text","content":"left right"}]}"#)
            .expect("one part");
        let joined = ChatMessage::from_json(&joined).expect("message");
        assert_eq!(split.content, joined.content);
        assert_ne!(split.canonical_bytes(), joined.canonical_bytes());
    }
    for raw in [
        r#"{"role":"user","content":"explicit","parts":[{"type":"text","content":"ignored"}]}"#,
        r#"{"role":"tool","name":"a\"b","parts":[{"type":"tool_call_response","id":"c1","response":"ok"},{"type":"tool_call","id":"c2","name":"next","arguments":{"x":"y"}},{"type":"reasoning","content":"note"}]}"#,
        r#"{"parts":[{"type":"blob","content":"abc"},{"type":"file","file_id":"f1"},{"type":"extension","data":[1,true]},null]}"#,
    ] {
        let source = json::parse(raw).expect("source message");
        let msg = ChatMessage::from_json(&source).expect("project message");
        if source.get("content").is_some() {
            assert_eq!(msg.content, "explicit");
        }
        let output = msg.to_json();
        assert_eq!(output.get("parts"), source.get("parts"));
        assert_eq!(msg.canonical_bytes(), output.to_canonical_string().into_bytes());
        assert_eq!(ChatMessage::from_json(&output), Some(msg));
    }
}

#[test]
fn redaction_covers_projected_fields_and_retained_parts() {
    use trajectdb::codec::json;
    use trajectdb::model::pii::redact_span_pii;
    use trajectdb::Span;

    let source = json::parse(r#"{"input_messages":[{"parts":[
        {"type":"text","content":"user@example.com"},
        {"type":"tool_call","name":"lookup","id":"user@example.com","arguments":{"q":"user@example.com"}},
        {"type":"tool_call_response","id":"user@example.com","response":"user@example.com"},
        {"type":"extension","data":{"value":"user@example.com"}}
    ]}]}"#).expect("multipart input");
    let mut span = Span::from_json(&source).expect("parse span");
    assert!(redact_span_pii(&mut span) > 0);
    let bytes = span.input_messages[0].canonical_bytes();
    assert!(!contains_subslice(&bytes, b"@example.com"));
    assert_eq!(span.input_messages[0].content, "[REDACTED_EMAIL][REDACTED_EMAIL]");
    assert!(contains_subslice(&bytes, b"[REDACTED_EMAIL]"));
    assert_eq!(redact_span_pii(&mut span), 0);
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn dir_contains_subslice(root: &std::path::Path, needle: &[u8]) -> (usize, bool) {
    let mut stack = vec![root.to_path_buf()];
    let mut files_checked = 0usize;
    let mut found = false;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                let bytes = fs::read(&p).unwrap_or_default();
                files_checked += 1;
                if contains_subslice(&bytes, needle) {
                    found = true;
                }
            }
        }
    }
    (files_checked, found)
}

fn assert_dir_has_no_raw_pii(root: &std::path::Path, mode: &str, require_files: bool) {
    let (files_checked, has_email) = dir_contains_subslice(root, b"alice.smith@example.com");
    let (_, has_ssn) = dir_contains_subslice(root, b"123-45-6789");
    assert!(
        !has_email,
        "{mode}: raw PII email leaked on disk under {}",
        root.display()
    );
    assert!(
        !has_ssn,
        "{mode}: raw PII SSN leaked on disk under {}",
        root.display()
    );
    if require_files {
        assert!(
            files_checked > 0,
            "{mode}: expected persisted files to grep in {}",
            root.display()
        );
    }
}

fn send_otlp_grpc_export(addr: &str, proto_body: &[u8]) {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    fn write_frame(s: &mut TcpStream, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
        let len = payload.len();
        let hdr = [
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            ftype,
            flags,
            ((sid >> 24) & 0x7f) as u8,
            ((sid >> 16) & 0xff) as u8,
            ((sid >> 8) & 0xff) as u8,
            (sid & 0xff) as u8,
        ];
        s.write_all(&hdr).unwrap();
        if !payload.is_empty() {
            s.write_all(payload).unwrap();
        }
    }
    fn hpack_lit(out: &mut Vec<u8>, name: &str, val: &str) {
        fn enc_int(out: &mut Vec<u8>, mut v: usize) {
            if v < 127 {
                out.push(v as u8);
            } else {
                out.push(127);
                v -= 127;
                while v >= 128 {
                    out.push(((v & 0x7f) as u8) | 0x80);
                    v >>= 7;
                }
                out.push(v as u8);
            }
        }
        out.push(0x00);
        enc_int(out, name.len());
        out.extend_from_slice(name.as_bytes());
        enc_int(out, val.len());
        out.extend_from_slice(val.as_bytes());
    }
    let mut s = TcpStream::connect(addr).expect("connect grpc");
    s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    write_frame(&mut s, 0x4, 0x0, 0, &[]); // client SETTINGS
    let mut hdrs = Vec::new();
    hpack_lit(&mut hdrs, ":method", "POST");
    hpack_lit(&mut hdrs, ":scheme", "http");
    hpack_lit(
        &mut hdrs,
        ":path",
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
    );
    hpack_lit(&mut hdrs, ":authority", "127.0.0.1");
    hpack_lit(&mut hdrs, "content-type", "application/grpc");
    hpack_lit(&mut hdrs, "te", "trailers");
    write_frame(&mut s, 0x1, 0x4, 1, &hdrs); // HEADERS | END_HEADERS
    let mut grpc_msg = Vec::with_capacity(5 + proto_body.len());
    grpc_msg.push(0u8);
    grpc_msg.extend_from_slice(&(proto_body.len() as u32).to_be_bytes());
    grpc_msg.extend_from_slice(proto_body);
    write_frame(&mut s, 0x0, 0x1, 1, &grpc_msg); // DATA | END_STREAM
    s.flush().unwrap();
    let mut hdr = [0u8; 9];
    loop {
        s.read_exact(&mut hdr).expect("read grpc response frame");
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let ftype = hdr[3];
        let flags = hdr[4];
        let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
        let mut payload = vec![0u8; len];
        if len > 0 {
            s.read_exact(&mut payload).unwrap();
        }
        if ftype == 0x4 && (flags & 0x1) == 0 {
            write_frame(&mut s, 0x4, 0x1, 0, &[]); // SETTINGS ACK
            s.flush().unwrap();
        }
        if sid == 1 && ftype == 0x1 && (flags & 0x1) != 0 {
            // Trailers received (END_STREAM)
            break;
        }
    }
}

fn run_tdb_pii_redaction_suite(stateless_s3: bool, enable_pii_redaction: bool) {
    use std::sync::Arc;
    use trajectdb::engine::{AuthenticatedPrincipal, DbConfig};
    use trajectdb::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
    use trajectdb::server::grpc::{spawn_grpc_server, GrpcServerConfig};
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::StatelessS3Config;

    let mode = format!(
        "{}_{}",
        if stateless_s3 { "stateless_s3" } else { "local" },
        if enable_pii_redaction { "redact" } else { "control" }
    );
    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_pii_{mode}_{}",
        SpanId::new_random().to_hex()
    ));
    let data_dir = base_dir.join("data");
    let bucket_dir = base_dir.join("s3_bucket");
    let scratch_dir = base_dir.join("s3_scratch");
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&data_dir).unwrap();

    let mut cfg = DbConfig::new(&data_dir);
    cfg.enable_pii_redaction = enable_pii_redaction;
    if stateless_s3 {
        fs::create_dir_all(&bucket_dir).unwrap();
        fs::create_dir_all(&scratch_dir).unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&bucket_dir).unwrap());
        let s3_cfg = StatelessS3Config::new("tdb/pii", &scratch_dir).with_manifest_poll_ttl_ms(0);
        cfg = cfg.with_stateless_s3(store, s3_cfg);
    }

    let db = TrajectDb::open(cfg).unwrap();
    let handle = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let grpc = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    let pii = "alice.smith@example.com SSN 123-45-6789";

    // 1. Native JSON: input < 2 KiB + output + status_message + nested attributes + events
    let r1 = http_post(
        &handle.addr,
        "/api/v1/spans",
        "application/json",
        format!(
            r#"{{
              "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
              "span_id": "00f067aa0ba902b1",
              "kind": "LLM",
              "input": "short mail {pii}",
              "output": "short out {pii}",
              "status_message": "status err {pii}",
              "attributes": {{"nested": {{"contact": "attr {pii}"}}, "list": ["arr {pii}"]}},
              "events": [{{"name": "ev {pii}", "timestamp_ns": 1700000001000000000, "attributes": {{"detail": "ev_attr {pii}"}}}}]
            }}"#
        )
        .as_bytes(),
    );
    assert!(r1.contains("201 ") || r1.contains("200 "), "{mode} r1: {r1}");

    // 2. Native JSON: input > 2 KiB + output
    let long_pad = "x".repeat(2600);
    let r2 = http_post(
        &handle.addr,
        "/api/v1/spans",
        "application/json",
        format!(
            r#"{{
              "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
              "span_id": "00f067aa0ba902b2",
              "kind": "LLM",
              "input": "{long_pad} long mail {pii}",
              "output": "long out {pii}"
            }}"#
        )
        .as_bytes(),
    );
    assert!(r2.contains("201 ") || r2.contains("200 "), "{mode} r2: {r2}");

    // 3. ClickHouse INSERT INTO spans FORMAT JSONEachRow (without _version)
    let r3 = http_post(
        &handle.addr,
        "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
        "application/x-ndjson",
        format!(
            r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b3","kind":"LLM","input":"ch plain {pii}","output":"ch out {pii}","status_message":"ch status {pii}"}}"#
        )
        .as_bytes(),
    );
    assert!(r3.contains("200 OK"), "{mode} r3: {r3}");

    // 4. ClickHouse INSERT INTO spans FORMAT JSONEachRow WITH _version (non-zero span_id -> LWW path)
    let r4 = http_post(
        &handle.addr,
        "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
        "application/x-ndjson",
        format!(
            r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b4","kind":"LLM","_version":2,"input":"ch lww {pii}","output":"ch lww out {pii}","status_message":"ch lww status {pii}","attributes":{{"custom_lww":"lww attr {pii}"}}}}"#
        )
        .as_bytes(),
    );
    assert!(r4.contains("200 OK"), "{mode} r4: {r4}");

    // 5. OTLP JSON: input.value, output.value, gen_ai.input.messages, llm.input_messages.0.message.content,
    //    event attribute, status.message
    let tid_oj = TraceId::new_random();
    let sid_oj = SpanId::new_random();
    let gen_ai_msgs = format!(r#"[{{\"role\":\"user\",\"content\":\"genai {pii}\"}}]"#);
    let otlp_json = format!(
        r#"{{
          "resourceSpans": [{{
            "scopeSpans": [{{
              "spans": [{{
                "traceId": "{}",
                "spanId": "{}",
                "name": "otlp_json_pii",
                "startTimeUnixNano": "1700000005000000000",
                "endTimeUnixNano": "1700000005100000000",
                "status": {{"code": 2, "message": "otlp json status {pii}"}},
                "attributes": [
                  {{"key":"input.value","value":{{"stringValue":"oj input {pii}"}}}},
                  {{"key":"output.value","value":{{"stringValue":"oj output {pii}"}}}},
                  {{"key":"gen_ai.input.messages","value":{{"stringValue":"{gen_ai_msgs}"}}}},
                  {{"key":"llm.input_messages.0.message.content","value":{{"stringValue":"oj llm msg {pii}"}}}}
                ],
                "events": [{{
                  "timeUnixNano": "1700000005050000000",
                  "name": "oj event {pii}",
                  "attributes": [{{"key":"ev.key","value":{{"stringValue":"oj ev attr {pii}"}}}}]
                }}]
              }}]
            }}]
          }}]
        }}"#,
        base64_encode(&tid_oj.0),
        base64_encode(&sid_oj.0)
    );
    let r5 = http_post(&handle.addr, "/v1/traces", "application/json", otlp_json.as_bytes());
    assert!(r5.contains("200 OK") && r5.contains("\"acceptedSpans\":1"), "{mode} r5: {r5}");

    // 6. OTLP Protobuf over HTTP
    let tid_op = TraceId::new_random();
    let sid_op = SpanId::new_random();
    let mut sp = ProtoWriter::new();
    sp.write_bytes(1, &tid_op.0);
    sp.write_bytes(2, &sid_op.0);
    sp.write_string(5, "otlp_proto_pii");
    sp.write_fixed64(7, 1_700_000_006_000_000_000);
    sp.write_fixed64(8, 1_700_000_006_100_000_000);
    sp.write_message(9, &encode_kv_str("input.value", &format!("op input {pii}")));
    sp.write_message(9, &encode_kv_str("output.value", &format!("op output {pii}")));
    sp.write_message(
        9,
        &encode_kv_str(
            "gen_ai.input.messages",
            &format!(r#"[{{"role":"user","content":"op genai {pii}"}}]"#),
        ),
    );
    sp.write_message(
        9,
        &encode_kv_str("llm.input_messages.0.message.content", &format!("op llm msg {pii}")),
    );
    let mut ev = ProtoWriter::new();
    ev.write_fixed64(1, 1_700_000_006_050_000_000);
    ev.write_string(2, &format!("op event {pii}"));
    ev.write_message(3, &encode_kv_str("ev.proto", &format!("op ev attr {pii}")));
    sp.write_message(11, &ev.buf);
    let mut st = ProtoWriter::new();
    st.write_string(2, &format!("op status {pii}"));
    st.write_varint(3, 2);
    sp.write_message(15, &st.buf);

    let mut ss = ProtoWriter::new();
    ss.write_message(2, &sp.buf);
    let mut rs = ProtoWriter::new();
    rs.write_message(2, &ss.buf);
    let mut req_proto = ProtoWriter::new();
    req_proto.write_message(1, &rs.buf);
    let r6 = http_post(&handle.addr, "/v1/traces", "application/x-protobuf", &req_proto.buf);
    assert_otlp_protobuf_success(&r6);

    // 7. Native JSON ?dedup_span_id=1 with non-zero span_id
    let r7 = http_post(
        &handle.addr,
        "/api/v1/spans?dedup_span_id=1",
        "application/json",
        format!(
            r#"{{
              "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
              "span_id": "00f067aa0ba902b7",
              "kind": "LLM",
              "input": "dedup in {pii}",
              "output": "dedup out {pii}",
              "status_message": "dedup status {pii}",
              "attributes": {{"dedup_k": "dedup attr {pii}"}},
              "events": [{{"name": "dedup ev {pii}", "timestamp_ns": 1700000007000000000, "attributes": {{"dk": "dedup ev attr {pii}"}}}}]
            }}"#
        )
        .as_bytes(),
    );
    assert!(r7.contains("201 ") || r7.contains("200 "), "{mode} r7: {r7}");

    // 8. OTLP/gRPC TraceService/Export over HTTP/2
    let tid_grpc = TraceId::new_random();
    let sid_grpc = SpanId::new_random();
    let mut gsp = ProtoWriter::new();
    gsp.write_bytes(1, &tid_grpc.0);
    gsp.write_bytes(2, &sid_grpc.0);
    gsp.write_string(5, &format!("grpc span {pii}"));
    gsp.write_fixed64(7, 1_700_000_008_000_000_000);
    gsp.write_fixed64(8, 1_700_000_008_100_000_000);
    gsp.write_message(9, &encode_kv_str("input.value", &format!("grpc in {pii}")));
    gsp.write_message(9, &encode_kv_str("output.value", &format!("grpc out {pii}")));
    gsp.write_message(9, &encode_kv_str("session.id", &format!("grpc_sess_{pii}")));
    let mut gss = ProtoWriter::new();
    gss.write_message(2, &gsp.buf);
    let mut grs = ProtoWriter::new();
    grs.write_message(2, &gss.buf);
    let mut greq = ProtoWriter::new();
    greq.write_message(1, &grs.buf);
    send_otlp_grpc_export(&grpc.addr, &greq.buf);

    // 9. ClickHouse Native TCP streaming INSERT INTO spans handler
    let ch_handler = LocalDbClickHouseHandler::new(db.clone());
    let admin_principal = AuthenticatedPrincipal {
        actor: "admin".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: Vec::new(),
        unscoped_single_tenant: true,
        auth_method: "test",
        forwarding_credential: None,
    };
    let ch_row = json::parse(&format!(
        r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b9","agent_name":"tcp_agent {pii}","name":"tcp_span {pii}","output_text":"tcp out {pii}","status_message":"tcp status {pii}"}}"#
    ))
    .unwrap();
    assert_eq!(
        ch_handler.execute_insert("spans", vec![ch_row], &admin_principal).unwrap(),
        1
    );

    // 10. Kafka/NATS stream consumer decode + LWW ingest path
    let stream_spans = trajectdb::streaming::kafka_nats::decode_stream_payload_to_spans(
        format!(
            r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902ba","kind":"LLM","name":"stream_span {pii}","input":"stream in {pii}","output":"stream out {pii}"}}"#
        )
        .as_bytes(),
        trajectdb::streaming::kafka_nats::PayloadFormat::TrajectJson,
        "acme",
        None,
    )
    .unwrap();
    db.ingest_spans_lww(stream_spans).unwrap();

    // 11. `is_deleted` tombstone carrying PII (must NEVER leak into WAL, segments, or S3)
    let r_tomb = http_post(
        &handle.addr,
        "/api/v1/spans?dedup_span_id=1",
        "application/json",
        format!(
            r#"{{
              "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
              "span_id": "00f067aa0ba902bb",
              "kind": "LLM",
              "_version": 9,
              "is_deleted": true,
              "input": "tombstone in {pii}",
              "output": "tombstone out {pii}",
              "status_message": "tombstone status {pii}",
              "attributes": {{"tomb_attr": "tomb {pii}"}}
            }}"#
        )
        .as_bytes(),
    );
    assert!(r_tomb.contains("201 ") || r_tomb.contains("200 "), "{mode} r_tomb: {r_tomb}");

    // Flush to disk / S3 so `.tseg`, `.tidx`, `.wal`, `.tpak`, and S3 objects are all materialized!
    db.flush().unwrap();

    let sel = db
        .query("SELECT input_text, output_text, attributes, events, status_message, session_id, agent_name, name FROM spans")
        .unwrap();
    assert_eq!(sel.rows.len(), 10, "{mode}: expected 10 live spans (11th is is_deleted tombstone)");
    let sel_json = sel.to_json().to_canonical_string();

    let like_preds = [
        "output_text LIKE '%alice.smith%'",
        "output_text LIKE '%123-45-6789%'",
        "input_text LIKE '%alice.smith%'",
        "input_text LIKE '%alice.smith@example.com%'",
        "input_text ILIKE '%alice.smith@example.com%'",
        "attributes.input LIKE '%alice.smith@example.com%'",
        "input_text LIKE '%123-45-6789%'",
        "status_message LIKE '%alice.smith%'",
        "status_message LIKE '%123-45-6789%'",
        "attributes.input LIKE '%alice.smith%'",
        "attributes.input LIKE '%123-45-6789%'",
        "attributes.\"output.value\" LIKE '%alice.smith%'",
        "attributes.\"input.value\" LIKE '%123-45-6789%'",
        "attributes.\"gen_ai.input.messages\" LIKE '%alice.smith%'",
        "attributes.\"llm.input_messages.0.message.content\" LIKE '%alice.smith%'",
    ];

    if enable_pii_redaction {
        // Check hydrated message payloads on OTLP JSON, OTLP Protobuf, gRPC, and dedup paths.
        for tid in [tid_oj, tid_op, tid_grpc] {
            let trace = get_trace_json(&handle.addr, &tid.to_hex());
            assert!(
                !trace.to_canonical_string().contains("alice.smith@example.com"),
                "{mode}: trace leaked email: {trace}"
            );
            assert!(
                !trace.to_canonical_string().contains("123-45-6789"),
                "{mode}: trace leaked SSN: {trace}"
            );
        }
        let native = get_trace_json(&handle.addr, "4bf92f3577b34da6a3ce929d0e0e4736");
        let dedup = native
            .get("spans")
            .and_then(JsonValue::as_array)
            .expect("native spans")
            .iter()
            .find(|s| s.get("span_id").and_then(JsonValue::as_str) == Some("00f067aa0ba902b7"))
            .expect("deduplicated span");
        let prompt = dedup
            .get("input_messages")
            .expect("deduplicated prompt")
            .to_canonical_string();
        assert!(prompt.contains("[REDACTED_EMAIL]"));
        assert!(!prompt.contains("alice.smith@example.com"));
        // OTLP JSON and protobuf plant `gen_ai.input.messages`; the decoded prompt must carry
        // the markers, not only lack the raw values (gRPC plants no messages).
        for (path, tid) in [("otlp_json", tid_oj), ("otlp_proto", tid_op)] {
            let trace = get_trace_json(&handle.addr, &tid.to_hex());
            let span = trace
                .get("spans")
                .and_then(JsonValue::as_array)
                .and_then(|spans| spans.first())
                .unwrap_or_else(|| panic!("{mode}: {path} trace has no span: {trace}"));
            let prompt = span
                .get("input_messages")
                .unwrap_or_else(|| panic!("{mode}: {path} span has no prompt: {span}"))
                .to_canonical_string();
            assert!(
                prompt.contains("[REDACTED_EMAIL]") && prompt.contains("[REDACTED_SSN]"),
                "{mode}: {path} prompt lacks redaction markers: {prompt}"
            );
        }

        // (a) SELECT returns NEITHER planted string
        assert!(!sel_json.contains("alice.smith@example.com"), "{mode}: SELECT leaked email: {sel_json}");
        assert!(!sel_json.contains("123-45-6789"), "{mode}: SELECT leaked SSN: {sel_json}");
        assert!(
            sel_json.contains("[REDACTED_EMAIL]") && sel_json.contains("[REDACTED_SSN]"),
            "{mode}: expected redacted markers in SELECT output: {sel_json}"
        );

        // (b) LIKE and fulltext searches return 0 hits
        for pred in like_preds {
            let q = db.query(&format!("SELECT count() FROM spans WHERE {pred}")).unwrap();
            assert_eq!(
                q.rows,
                vec![vec![JsonValue::Int(0)]],
                "{mode}: search '{pred}' must return 0 hits"
            );
        }
        if !stateless_s3 {
            // Stateless mode builds no local index and `search_fulltext` reads only local
            // segments and memtables there, so these searches would be empty in that mode
            // whatever was stored. Only the local mode checks them.
            assert!(db.search_fulltext("alice.smith", 50).unwrap().is_empty());
            assert!(db.search_fulltext("123-45-6789", 50).unwrap().is_empty());
            // In-run control: the local index holds the redacted text, so the empty PII
            // searches above are not vacuous.
            assert!(
                !db.search_fulltext("REDACTED_EMAIL", 50).unwrap().is_empty(),
                "{mode}: fulltext search must find the redaction marker"
            );
        }

        // (c) Byte grep of local data dir and S3 prefix finds NEITHER planted string
        if stateless_s3 {
            assert_dir_has_no_raw_pii(&bucket_dir, &mode, true);
            assert_dir_has_no_raw_pii(&scratch_dir, &mode, false);
            assert_dir_has_no_raw_pii(&data_dir, &mode, false);
        } else {
            assert_dir_has_no_raw_pii(&data_dir, &mode, true);
        }
    } else {
        // Positive control: with redaction disabled, SELECT, every LIKE predicate,
        // local fulltext search, and disk/S3 byte grep MUST find the planted markers.
        assert!(sel_json.contains("alice.smith@example.com"), "{mode}: control SELECT missed email");
        assert!(sel_json.contains("123-45-6789"), "{mode}: control SELECT missed SSN");
        for pred in like_preds {
            let q = db.query(&format!("SELECT count() FROM spans WHERE {pred}")).unwrap();
            let count = q.rows[0][0].as_i64().unwrap_or(0);
            assert!(count > 0, "{mode}: control LIKE '{pred}' expected >0 hits, got {count}");
        }
        if !stateless_s3 {
            assert!(
                !db.search_fulltext("alice.smith", 50).unwrap().is_empty(),
                "{mode}: control fulltext search must find email"
            );
            assert!(
                !db.search_fulltext("123-45-6789", 50).unwrap().is_empty(),
                "{mode}: control fulltext search must find SSN"
            );
        }
        let scan_root = if stateless_s3 { &bucket_dir } else { &data_dir };
        let (n_files, found_email) = dir_contains_subslice(scan_root, b"alice.smith@example.com");
        let (_, found_ssn) = dir_contains_subslice(scan_root, b"123-45-6789");
        assert!(n_files > 0 && found_email && found_ssn, "{mode}: control byte grep failed");
    }

    grpc.stop();
    handle.stop();
    drop(db);
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn test_pii_redaction_local() {
    run_tdb_pii_redaction_suite(false, true);
}

#[test]
fn test_pii_redaction_stateless_s3() {
    run_tdb_pii_redaction_suite(true, true);
}

#[test]
fn test_pii_redaction_disabled_positive_control_local() {
    run_tdb_pii_redaction_suite(false, false);
}

#[test]
fn test_pii_redaction_disabled_positive_control_stateless_s3() {
    run_tdb_pii_redaction_suite(true, false);
}

/// One ingest path for the per-path tests below.
#[derive(Clone, Copy, Debug)]
enum RedactionPath {
    NativeJson,
    ClickHouseJsonEachRow,
    ClickHouseJsonEachRowVersioned,
    OtlpJson,
    OtlpProtobuf,
    Dedup,
    Grpc,
    KafkaNats,
}

/// per ingest path: plant the email and the SSN through `path` alone with redaction on,
/// flush, then check that SELECT returns the one span with only the redaction markers, that the
/// LIKE searches find nothing, and that a byte grep of the data dir (and of the bucket in
/// stateless S3 mode) finds no raw value. A path that skips redaction fails its own test.
fn run_tdb_single_path(path: RedactionPath, stateless_s3: bool) {
    use std::sync::Arc;
    use trajectdb::engine::DbConfig;
    use trajectdb::server::grpc::{spawn_grpc_server, GrpcServerConfig};
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::StatelessS3Config;

    let mode = format!("{path:?}_{}", if stateless_s3 { "stateless_s3" } else { "local" });
    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_path_{mode}_{}",
        SpanId::new_random().to_hex()
    ));
    let data_dir = base_dir.join("data");
    let bucket_dir = base_dir.join("s3_bucket");
    let scratch_dir = base_dir.join("s3_scratch");
    fs::create_dir_all(&data_dir).unwrap();
    let mut cfg = DbConfig::new(&data_dir);
    cfg.enable_pii_redaction = true;
    if stateless_s3 {
        fs::create_dir_all(&bucket_dir).unwrap();
        fs::create_dir_all(&scratch_dir).unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&bucket_dir).unwrap());
        let s3_cfg = StatelessS3Config::new("tdb/pii", &scratch_dir).with_manifest_poll_ttl_ms(0);
        cfg = cfg.with_stateless_s3(store, s3_cfg);
    }
    let db = TrajectDb::open(cfg).unwrap();
    let handle = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let grpc = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    let pii = "alice.smith@example.com SSN 123-45-6789";
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    // A native, ClickHouse or Kafka/NATS JSON row; `extra` adds fields after `status_message`.
    let json_row = |extra: &str| {
        format!(
            r#"{{"trace_id":"{}","span_id":"{}","kind":"LLM","input":"in {pii}","output":"out {pii}","status_message":"status {pii}"{extra}}}"#,
            tid.to_hex(),
            sid.to_hex()
        )
    };

    match path {
        RedactionPath::NativeJson | RedactionPath::Dedup => {
            let url = if matches!(path, RedactionPath::Dedup) {
                "/api/v1/spans?dedup_span_id=1"
            } else {
                "/api/v1/spans"
            };
            let body = json_row(&format!(
                r#","attributes":{{"nested":{{"contact":"attr {pii}"}}}},"events":[{{"name":"ev {pii}","timestamp_ns":1700000001000000000,"attributes":{{"detail":"ev attr {pii}"}}}}]"#
            ));
            let r = http_post(&handle.addr, url, "application/json", body.as_bytes());
            assert!(r.contains("201 ") || r.contains("200 "), "{mode}: {r}");
        }
        RedactionPath::ClickHouseJsonEachRow | RedactionPath::ClickHouseJsonEachRowVersioned => {
            let extra = if matches!(path, RedactionPath::ClickHouseJsonEachRowVersioned) {
                format!(r#","_version":2,"attributes":{{"custom_lww":"lww attr {pii}"}}"#)
            } else {
                String::new()
            };
            let r = http_post(
                &handle.addr,
                "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
                "application/x-ndjson",
                json_row(&extra).as_bytes(),
            );
            assert!(r.contains("200 OK"), "{mode}: {r}");
        }
        RedactionPath::OtlpJson => {
            let body = format!(
                r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
                  "traceId":"{}","spanId":"{}","name":"otlp_json_pii",
                  "startTimeUnixNano":"1700000005000000000","endTimeUnixNano":"1700000005100000000",
                  "status":{{"code":2,"message":"otlp status {pii}"}},
                  "attributes":[
                    {{"key":"input.value","value":{{"stringValue":"oj input {pii}"}}}},
                    {{"key":"output.value","value":{{"stringValue":"oj output {pii}"}}}}
                  ],
                  "events":[{{"timeUnixNano":"1700000005050000000","name":"oj event {pii}",
                    "attributes":[{{"key":"ev.key","value":{{"stringValue":"oj ev attr {pii}"}}}}]}}]
                }}]}}]}}]}}"#,
                base64_encode(&tid.0),
                base64_encode(&sid.0)
            );
            let r = http_post(&handle.addr, "/v1/traces", "application/json", body.as_bytes());
            assert!(r.contains("200 OK") && r.contains("\"acceptedSpans\":1"), "{mode}: {r}");
        }
        RedactionPath::OtlpProtobuf | RedactionPath::Grpc => {
            let mut sp = ProtoWriter::new();
            sp.write_bytes(1, &tid.0);
            sp.write_bytes(2, &sid.0);
            sp.write_string(5, "proto_pii");
            sp.write_fixed64(7, 1_700_000_006_000_000_000);
            sp.write_fixed64(8, 1_700_000_006_100_000_000);
            sp.write_message(9, &encode_kv_str("input.value", &format!("proto input {pii}")));
            sp.write_message(9, &encode_kv_str("output.value", &format!("proto output {pii}")));
            let mut st = ProtoWriter::new();
            st.write_string(2, &format!("proto status {pii}"));
            st.write_varint(3, 2);
            sp.write_message(15, &st.buf);
            let mut ss = ProtoWriter::new();
            ss.write_message(2, &sp.buf);
            let mut rs = ProtoWriter::new();
            rs.write_message(2, &ss.buf);
            let mut req = ProtoWriter::new();
            req.write_message(1, &rs.buf);
            if matches!(path, RedactionPath::Grpc) {
                send_otlp_grpc_export(&grpc.addr, &req.buf);
            } else {
                let r = http_post(&handle.addr, "/v1/traces", "application/x-protobuf", &req.buf);
                assert_otlp_protobuf_success(&r);
            }
        }
        RedactionPath::KafkaNats => {
            let spans = trajectdb::streaming::kafka_nats::decode_stream_payload_to_spans(
                json_row("").as_bytes(),
                trajectdb::streaming::kafka_nats::PayloadFormat::TrajectJson,
                "acme",
                None,
            )
            .unwrap();
            db.ingest_spans_lww(spans).unwrap();
        }
    }
    db.flush().unwrap();

    let sel = db
        .query("SELECT input_text, output_text, attributes, events, status_message, name FROM spans")
        .unwrap();
    assert_eq!(sel.rows.len(), 1, "{mode}: expected the one planted span");
    let sel_json = sel.to_json().to_canonical_string();
    assert!(!sel_json.contains("alice.smith@example.com"), "{mode}: SELECT leaked email: {sel_json}");
    assert!(!sel_json.contains("123-45-6789"), "{mode}: SELECT leaked SSN: {sel_json}");
    assert!(
        sel_json.contains("[REDACTED_EMAIL]") && sel_json.contains("[REDACTED_SSN]"),
        "{mode}: expected redaction markers in SELECT output: {sel_json}"
    );
    for pred in [
        "input_text LIKE '%alice.smith%'",
        "input_text LIKE '%123-45-6789%'",
        "output_text LIKE '%alice.smith%'",
        "output_text LIKE '%123-45-6789%'",
        "status_message LIKE '%alice.smith%'",
        "status_message LIKE '%123-45-6789%'",
    ] {
        let q = db.query(&format!("SELECT count() FROM spans WHERE {pred}")).unwrap();
        assert_eq!(
            q.rows,
            vec![vec![JsonValue::Int(0)]],
            "{mode}: search '{pred}' must return 0 hits"
        );
    }
    if stateless_s3 {
        assert_dir_has_no_raw_pii(&bucket_dir, &mode, true);
        assert_dir_has_no_raw_pii(&scratch_dir, &mode, false);
        assert_dir_has_no_raw_pii(&data_dir, &mode, false);
    } else {
        assert_dir_has_no_raw_pii(&data_dir, &mode, true);
    }

    grpc.stop();
    handle.stop();
    drop(db);
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn test_pii_redaction_path_native_json() {
    for stateless_s3 in [false, true] {
        run_tdb_single_path(RedactionPath::NativeJson, stateless_s3);
    }
}

#[test]
fn test_pii_redaction_path_clickhouse_json_each_row() {
    for stateless_s3 in [false, true] {
        run_tdb_single_path(RedactionPath::ClickHouseJsonEachRow, stateless_s3);
    }
}

#[test]
fn test_pii_redaction_path_clickhouse_json_each_row_with_version() {
    for stateless_s3 in [false, true] {
        run_tdb_single_path(RedactionPath::ClickHouseJsonEachRowVersioned, stateless_s3);
    }
}

#[test]
fn test_pii_redaction_path_otlp_json() {
    for stateless_s3 in [false, true] {
        run_tdb_single_path(RedactionPath::OtlpJson, stateless_s3);
    }
}

#[test]
fn test_pii_redaction_path_otlp_protobuf() {
    for stateless_s3 in [false, true] {
        run_tdb_single_path(RedactionPath::OtlpProtobuf, stateless_s3);
    }
}

#[test]
fn test_pii_redaction_path_dedup() {
    for stateless_s3 in [false, true] {
        run_tdb_single_path(RedactionPath::Dedup, stateless_s3);
    }
}

#[test]
fn test_pii_redaction_path_grpc() {
    for stateless_s3 in [false, true] {
        run_tdb_single_path(RedactionPath::Grpc, stateless_s3);
    }
}

#[test]
fn test_pii_redaction_path_kafka_nats() {
    for stateless_s3 in [false, true] {
        run_tdb_single_path(RedactionPath::KafkaNats, stateless_s3);
    }
}

#[test]
fn test_promoted_fields_version_geo_raft_follower_and_sql_audit() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;
    use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};
    use trajectdb::cluster::multi_raft::{
        normalize_spans_for_replication, MultiRaftCmd, ShardRaftConfig, ShardRaftGroup,
    };
    use trajectdb::engine::DbConfig;

    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_deep_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);

    // 1. All promoted fields + Luhn-valid numeric `_version` preservation + Geo-residency on LWW + SQL audit
    let db_dir = base_dir.join("main_db");
    let mut cfg = DbConfig::new(&db_dir).with_region_id("eu-west-1");
    cfg.enable_pii_redaction = true;
    let db = TrajectDb::open(cfg).unwrap();
    db.set_geo_default_deny_unregistered(true).unwrap();
    // Use an SSN-shaped tenant ID allowed in eu-west-1 so geo-residency MUST evaluate BEFORE
    // redaction (otherwise it would see "[REDACTED_SSN]" and deny!). It differs from the SSN
    // planted in a payload below, so the planted SSN can be grepped across the whole data dir
    // while the admin policy records this tenant ID in `cluster/geo_residency.tgeo` and the
    // audit log.
    let geo_tenant = "234-56-7890";
    db.set_geo_residency_policy(
        GeoResidencyPolicy::strict_pinned(
            geo_tenant,
            RegionId::new("eu-west-1").unwrap(),
            vec![RegionId::new("eu-west-1").unwrap()],
        )
        .unwrap(),
    )
    .unwrap();
    db.set_geo_residency_policy(
        GeoResidencyPolicy::strict_pinned(
            "987-65-4321",
            RegionId::new("us-east-1").unwrap(),
            vec![RegionId::new("us-east-1").unwrap()],
        )
        .unwrap(),
    )
    .unwrap();

    let server = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let email = "alice.smith@example.com";

    // Disallowed tenant on LWW path must still be rejected
    let denied = http_post(
        &server.addr,
        "/api/v1/spans?dedup_span_id=1",
        "application/json",
        r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902c0","attributes":{"tenant_id":"987-65-4321"}}"#.as_bytes(),
    );
    assert!(denied.contains("403 "), "disallowed geo tenant must be 403, got: {denied}");

    // Allowed SSN-shaped tenant on LWW path with ALL promoted fields + Luhn-valid string _version
    // Lower version "1765555200000000001" followed by higher Luhn-valid "1765555200000000002":
    // if _version were redacted to "[REDACTED_CARD]" (version 0), v2 would lose to v1!
    let v1 = http_post(
        &server.addr,
        "/api/v1/spans?dedup_span_id=1",
        "application/json",
        format!(r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902c1","_version":"1765555200000000001","output":"old_v1","attributes":{{"tenant_id":"{geo_tenant}"}}}}"#).as_bytes(),
    );
    assert!(v1.contains("201 ") || v1.contains("200 "), "v1: {v1}");

    let v2 = http_post(
        &server.addr,
        "/api/v1/spans?dedup_span_id=1",
        "application/json",
        format!(
            r#"{{
              "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
              "span_id": "00f067aa0ba902c1",
              "_version": "1765555200000000002",
              "session_id": "sess {email}",
              "conversation_id": "conv {email}",
              "user_id": "usr {email}",
              "agent_name": "ag {email}",
              "agent_version": "ver {email}",
              "generation_id": "gen {email}",
              "rollout_group_id": "rg {email}",
              "embodiment_id": "emb {email}",
              "name": "nm {email}",
              "operation_name": "op {email}",
              "model": "mdl {email}",
              "provider": "prv {email}",
              "status_message": "st {email}",
              "finish_reason": "fin {email}",
              "tool_name": "tn {email}",
              "mcp_method": "mm {email}",
              "mcp_resource_uri": "uri {email}",
              "output_text": "winner_v2 {email}",
              "tool_args": "ta {email}",
              "tool_result": "tr {email} 123-45-6789",
              "experiment_id": "exp {email}",
              "dataset_item_id": "ds {email}",
              "tags": ["tag {email}"],
              "attributes": {{"tenant_id": "{geo_tenant}"}}
            }}"#
        )
        .as_bytes(),
    );
    assert!(v2.contains("201 ") || v2.contains("200 "), "v2: {v2}");

    let winners = db
        .get_trace_spans_hydrated(&TraceId::parse_flexible("4bf92f3577b34da6a3ce929d0e0e4736").unwrap())
        .unwrap();
    assert_eq!(winners.len(), 1);
    assert!(winners[0].output_text.starts_with("winner_v2 "), "v2 must beat v1: {}", winners[0].output_text);
    assert_eq!(winners[0].lww_version(), 1_765_555_200_000_000_002);
    let win_json = winners[0].to_json().to_canonical_string();
    assert!(!win_json.contains(email), "promoted field leaked email: {win_json}");
    assert!(!win_json.contains("123-45-6789"), "tool_result leaked SSN: {win_json}");
    assert!(!win_json.contains(geo_tenant), "tenant_id attr leaked SSN-shaped tenant: {win_json}");

    // SQL preview PII filtering: run SELECT with email in literal & LIKE wildcard (twice for cache hit)
    let q_body = format!(r#"{{"sql":"SELECT '{email}' AS echoed FROM spans WHERE output_text LIKE '%{email}%' OR output_text LIKE 'winner_v2%'"}}"#);
    let qr1 = http_post(&server.addr, "/api/v1/query", "application/json", q_body.as_bytes());
    let qr2 = http_post(&server.addr, "/api/v1/query", "application/json", q_body.as_bytes());
    assert!(qr1.contains("200 OK") && qr1.contains(email), "SQL execution must keep original literal: {qr1}");
    assert!(qr2.contains("200 OK") && qr2.contains(email), "cached SQL execution must keep original literal: {qr2}");
    // Also trigger a denied/invalid SQL query containing PII
    let _ = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        format!(r#"{{"sql":"SELECT * FROM nonexistent_table WHERE note LIKE '%{email}%'"}}"#).as_bytes(),
    );
    let audit_entries = db.audit_logger().query_logs(32, Some("sql.query")).unwrap();
    assert!(!audit_entries.is_empty(), "expected sql.query audit entries");
    for entry in &audit_entries {
        assert!(
            !entry.resource.contains(email),
            "SIEM audit entry leaked email: {}",
            entry.resource
        );
    }
    assert!(
        audit_entries
            .iter()
            .any(|e| e.resource.contains("[REDACTED_EMAIL]")),
        "expected [REDACTED_EMAIL] in SIEM audit entries"
    );
    let recent = db.recent_queries(16).unwrap();
    assert!(!recent.is_empty());
    for entry in &recent {
        assert!(!entry.sql.contains(email), "query_log leaked email: {}", entry.sql);
    }
    assert!(recent.iter().any(|e| e.sql.contains("[REDACTED_EMAIL]")));
    db.flush().unwrap();
    // Entire `db_dir` (including `audit/siem_audit.jsonl`, `wal/`, `segments/`, `chunks/`) must
    // contain zero raw email and zero raw SSN planted in `tool_result`. `wal/`, `segments/`, and
    // `chunks/` must also contain zero raw SSN-shaped tenant ID (`cluster/geo_residency.tgeo`
    // and `audit/siem_audit.jsonl` record the configured admin geo-residency policy tenant ID
    // from `set_geo_residency_policy`).
    let (all_files, any_email) = dir_contains_subslice(&db_dir, email.as_bytes());
    assert!(all_files > 0 && !any_email, "main_db_with_audit leaked raw email");
    assert_dir_has_no_raw_pii(&db_dir, "main_db", true);
    for sub in ["wal", "segments", "chunks"] {
        let p = db_dir.join(sub);
        if p.exists() {
            assert_dir_has_no_raw_pii(&p, &format!("main_db/{sub}"), false);
            let (_, has_tenant) = dir_contains_subslice(&p, geo_tenant.as_bytes());
            assert!(!has_tenant, "main_db/{sub} leaked the SSN-shaped tenant ID");
        }
    }
    server.stop();
    drop(db);

    // 2. Multi-Raft pre-append redaction: raw PII must NEVER enter the Raft log on disk
    for redact in [true, false] {
        let rdir = base_dir.join(if redact { "raft_redact" } else { "raft_control" });
        let mut rcfg = DbConfig::new(rdir.join("db"));
        rcfg.enable_pii_redaction = redact;
        let rdb = Arc::new(TrajectDb::open(rcfg).unwrap());
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("raft_step {email}"),
            kind: SpanKind::Llm,
            output_text: format!("raft output {email} 123-45-6789"),
            ..Span::default()
        };
        let cmd = MultiRaftCmd::from_spans(1, &normalize_spans_for_replication(vec![sp]));
        let group = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::new(),
            rdir.clone(),
            rdb.clone(),
        ))
        .unwrap();
        assert!(group.trigger_election().unwrap().is_none());
        let (idx, term, count) = group.propose_cmd_local(cmd, None).unwrap().unwrap();
        group
            .wait_for_commit(idx, term, count, Duration::from_secs(2))
            .unwrap();
        drop(group);
        let raft_log_dir = rdir.join("multi_raft");
        let (n_files, has_email) = dir_contains_subslice(&raft_log_dir, email.as_bytes());
        let (_, has_ssn) = dir_contains_subslice(&raft_log_dir, b"123-45-6789");
        assert!(n_files > 0, "expected Raft log files in {}", raft_log_dir.display());
        if redact {
            assert!(!has_email && !has_ssn, "Multi-Raft log leaked raw PII");
        } else {
            assert!(has_email && has_ssn, "Multi-Raft positive control missed raw PII in log");
        }
    }

    // 3. Follower WAL apply redaction: unredacted leader -> redacted follower
    let leader_dir = base_dir.join("wal_leader");
    let follower_dir = base_dir.join("wal_follower");
    let leader = TrajectDb::open(DbConfig::new(&leader_dir)).unwrap();
    let mut fcfg = DbConfig::new(&follower_dir);
    fcfg.enable_pii_redaction = true;
    let follower = TrajectDb::open(fcfg).unwrap();
    let lsp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "leader_step".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        output_text: format!("replicated {email} 123-45-6789"),
        ..Span::default()
    };
    leader.ingest_span(lsp).unwrap();
    let entries = leader.wal_entries_since(0, 64).unwrap();
    assert!(!entries.is_empty());
    follower.apply_replicated_wal_entries(entries).unwrap();
    follower.flush().unwrap();
    let fq = follower.query("SELECT output_text FROM spans").unwrap();
    let fq_str = fq.to_json().to_canonical_string();
    assert!(!fq_str.contains(email) && !fq_str.contains("123-45-6789"));
    assert!(fq_str.contains("[REDACTED_EMAIL]") && fq_str.contains("[REDACTED_SSN]"));
    assert_dir_has_no_raw_pii(&follower_dir, "wal_follower", true);

    drop(leader);
    drop(follower);
    let _ = fs::remove_dir_all(&base_dir);
}

const ORDER_TRACE: &str = "33333333333333333333333333333333";
const TICKET_TRACE: &str = "aabbccddeeff00112233445566778899";
const ORDER: &str = r#"[{"role":"user","content":"Where is my order?"}]"#;
const TICKET: &str = r#"[{"role":"system","content":"You are a precise enterprise support triage agent."},{"role":"user","content":"Why was invoice #4821 charged twice?"}]"#;

fn get_trace_json(addr: &str, tid: &str) -> JsonValue {
    let mut stream = TcpStream::connect(addr).expect("connect to trace server");
    write!(stream, "GET /api/v1/traces/{tid} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
        .expect("send GET");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read GET");
    let (headers, body) = response.split_once("\r\n\r\n").expect("HTTP response");
    assert!(headers.contains("200 OK"), "{response}");
    json::parse(body).expect("trace JSON")
}

fn check_prompt(db: &TrajectDb, addr: &str, tid: &str, sid: &str, messages: &str, output: &str) {
    let trace = get_trace_json(addr, tid);
    let span = trace.get("spans").and_then(JsonValue::as_array).expect("spans")
        .iter().find(|s| s.get("span_id").and_then(JsonValue::as_str) == Some(sid))
        .expect("requested span");
    assert_eq!(span.get("output_text").and_then(JsonValue::as_str), Some(output));
    let expected = json::parse(messages).expect("expected prompt");
    assert_eq!(span.get("input_messages"), Some(&expected));
    let text = expected.as_array().expect("message array").iter()
        .filter_map(|m| m.get("content").and_then(JsonValue::as_str))
        .collect::<Vec<_>>().join("\n");
    let result = db.query(&format!(
        "SELECT input_text, output_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
    )).expect("prompt projection");
    assert_eq!(result.rows, vec![vec![JsonValue::String(text), JsonValue::String(output.into())]]);
    let trace_id = TraceId::parse_flexible(tid).expect("trace id");
    let replay = db.create_replay_plan(&trace_id, 1).expect("replay");
    assert_eq!(replay.to_json().get("reconstructed_messages"), Some(&expected));
    if db.is_stateless_s3() {
        assert!(replay.checkpoint.context_dag_head.is_none());
    }
    let cache = db.analyze_prompt_cache(&trace_id).expect("prefix analysis");
    assert_eq!(cache.turns_analyzed, 1);
    assert_eq!(cache.steps[0].total_messages as usize, expected.as_array().expect("messages").len());
}

fn check_order_and_ticket(db: &TrajectDb, addr: &str) {
    check_prompt(db, addr, ORDER_TRACE, "3333333333333333", ORDER, "In transit");
    check_prompt(db, addr, TICKET_TRACE, "1122334455667788", TICKET, "Billing");
    let rows = db.query("SELECT input_text, attributes FROM spans WHERE input_text LIKE '%invoice #4821%'")
        .expect("search after segment rewrite").rows;
    assert_eq!(rows.len(), 1);
    assert!(!rows[0][1].to_canonical_string().contains("invoice #4821"));
    let trajectory = db.rehydrate_trajectory(
        TICKET_TRACE,
        "default",
        trajectdb::query::compaction::RehydrateMode::ExactLlmView,
    ).expect("rehydrate both turns");
    assert_eq!(trajectory.turns.len(), 2);
    assert_eq!(trajectory.turns[1].content, "Why was invoice #4821 charged twice?");
}

fn round_trip_prompts(stateless: bool) {
    use std::sync::Arc;
    use trajectdb::storage::object_store::InMemoryObjectStore;
    use trajectdb::storage::stateless_ingest::StatelessS3Config;
    use trajectdb::DbConfig;

    let dir = std::env::temp_dir().join(format!("prompt_round_trip_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(dir.join("data"));
    if stateless {
        let s3 = StatelessS3Config::new("prompts", dir.join("scratch")).with_manifest_poll_ttl_ms(0);
        cfg = cfg.with_stateless_s3(Arc::new(InMemoryObjectStore::new()), s3);
    }
    let db = TrajectDb::open(cfg.clone()).expect("open");
    let server = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("server");
    let addr = &server.addr;
    let post = |path: &str, body: &str| {
        let response = http_post(addr, path, "application/json", body.as_bytes());
        assert!(response.contains("200 OK") || response.contains("201 "), "{response}");
    };
    let otlp = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{
        "traceId":"33333333333333333333333333333333","spanId":"3333333333333333","name":"chat",
        "startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000",
        "attributes":[{"key":"llm.input_messages.0.message.role","value":{"stringValue":"user"}},
        {"key":"llm.input_messages.0.message.content","value":{"stringValue":"Where is my order?"}},
        {"key":"output.value","value":{"stringValue":"In transit"}}]}]}]}]}"#;
    post("/v1/traces", otlp);
    let result = db.query("SELECT input_text, output_text FROM spans").expect("all rows");
    assert_eq!(result.rows.len(), 1);
    assert_eq!(result.rows[0][1].as_str(), Some("In transit"));
    assert_eq!(result.rows[0][0].as_str(), Some("Where is my order?"));

    let gen_ai = r#"[{"role":"system","content":"Be brief"},{"role":"user","content":"Where is my order?"}]"#;
    let gen_body = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{
        "traceId":"44444444444444444444444444444444","spanId":"4444444444444444","name":"chat",
        "startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000",
        "attributes":[{"key":"gen_ai.input.messages","value":{"stringValue":MESSAGES}},
        {"key":"output.value","value":{"stringValue":"In transit"}}]}]}]}]}"#
        .replace("MESSAGES", &JsonValue::String(gen_ai.into()).to_canonical_string());
    post("/v1/traces", &gen_body);
    let check_gen_ai = |db: &TrajectDb, addr: &str| {
        check_prompt(db, addr, "44444444444444444444444444444444", "4444444444444444", gen_ai, "In transit");
    };
    check_gen_ai(&db, addr);

    let batch = format!(r#"{{"spans":[
        {{"trace_id":"{TICKET_TRACE}","span_id":"1122334455667788","name":"classify_ticket",
          "kind":"LLM","input_messages":{TICKET},"output_text":"Billing"}},
        {{"trace_id":"{TICKET_TRACE}","span_id":"1122334455667789","parent_span_id":"1122334455667788",
          "name":"lookup_invoice","kind":"TOOL","tool_name":"lookup","step_index":1}}
    ]}}"#);
    post("/api/v1/spans/batch", &batch);
    let large = format!(r#"[{{"role":"user","content":"{}"}}]"#, "x".repeat(3072));
    post("/api/v1/spans", &format!(r#"{{"trace_id":"55555555555555555555555555555555",
        "span_id":"5555555555555555","input":{large},"output_text":"Long"}}"#));
    let check_large = |db: &TrajectDb, addr: &str| {
        check_prompt(db, addr, "55555555555555555555555555555555", "5555555555555555", &large, "Long");
    };
    check_large(&db, addr);
    check_order_and_ticket(&db, addr);

    if stateless {
        // Send the decoded OTLP span and the native batch through the LWW endpoint.
        let mut order = trajectdb::ingest::otlp::parse_otlp_json(otlp).expect("decode").remove(0);
        order.attributes.insert("_version".into(), JsonValue::Int(2));
        let path = "/api/v1/spans?dedup_span_id=1";
        post(path, &order.to_json().to_canonical_string());
        post(path, &batch.replace("\"kind\":", "\"_version\":2,\"kind\":"));
        check_order_and_ticket(&db, addr);
        for tid in [ORDER_TRACE, TICKET_TRACE] {
            let winners = db.get_trace_spans_by_str(tid).expect("LWW winners");
            assert!(winners.iter().all(|sp| sp.lww_version() == 2));
        }
    }
    server.stop();
    drop(db);
    if let Some((_, s3)) = &mut cfg.stateless_s3 {
        s3.local_cache_dir = dir.join("cold-reader");
        let db = TrajectDb::open(cfg).expect("reopen on the same store");
        let server = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("restart");
        let check_reopened = || {
            check_order_and_ticket(&db, &server.addr);
            check_gen_ai(&db, &server.addr);
            check_large(&db, &server.addr);
        };
        check_reopened();
        db.stateless_s3().expect("stateless").compact_segments(2)
            .expect("compaction").expect("merged segments");
        check_reopened();
        let tid = TraceId::parse_flexible(TICKET_TRACE).expect("ticket trace");
        let dataset = db.promote_traces_to_dataset("support", &[tid], "").expect("promote");
        let prompt = db.resolve_dataset_item_messages(&dataset.items[0]).expect("dataset prompt");
        assert_eq!(prompt.len(), 2);
        assert_eq!(prompt[1].content, "Why was invoice #4821 charged twice?");
        server.stop();
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn inline_message_row_round_trip_preserves_tool_metadata() {
    use trajectdb::{ChatMessage, Span, ToolCall};

    let mut span = Span {
        embedding: Some(vec![1.0, 0.5]),
        ..Span::default()
    };
    let old_row = span.encode_bin();
    let decoded = Span::decode_bin(&old_row).expect("row without messages");
    assert_eq!(decoded.embedding, span.embedding);
    assert!(decoded.input_messages.is_empty());
    let mut message = ChatMessage::new("tool", "lookup result");
    message.name = Some(String::new());
    message.tool_call_id = Some("call-1".into());
    message.tool_calls.push(ToolCall {
        id: "call-1".into(),
        name: "lookup".into(),
        arguments: r#"{"id":42}"#.into(),
    });
    span.input_messages.push(message);
    let row = span.encode_bin();
    assert!(row.starts_with(&old_row));
    let decoded = Span::decode_bin(&row).expect("inline messages");
    assert_eq!(decoded.input_messages, span.input_messages);
    assert!(decoded.attributes.is_empty());
    assert!(Span::decode_bin(&row[..row.len() - 1]).is_err());

    // A recognized suffix with an overflowing role length is a codec error, not an empty prompt.
    let mut invalid = old_row;
    invalid.extend_from_slice(b"MSG1\x01");
    trajectdb::codec::varint::encode_u64(u64::MAX, &mut invalid);
    assert!(matches!(Span::decode_bin(&invalid), Err(trajectdb::DbError::Codec(_))));
}

#[test]
fn inline_parts_round_trip_with_a_flat_ancestor() {
    use trajectdb::{ChatMessage, Span};
    use trajectdb::codec::json;
    let source = json::parse(r#"{"role":"user","parts":[{"type":"text","content":"look"},{"type":"uri","uri":"example:a"}]}"#).unwrap();
    let span = Span {
        input_messages: vec![ChatMessage::new("system", "hello"), ChatMessage::from_json(&source).unwrap()],
        ..Span::default()
    };
    let row = span.encode_bin();
    let decoded = Span::decode_bin(&row).unwrap();
    assert_eq!(span.input_messages, decoded.input_messages);
    assert_eq!(decoded.input_text(), "hello\nlook");
    assert!(Span::decode_bin(&row[..row.len()-1]).is_err());
}

#[test]
fn stateless_prompt_round_trip() {
    round_trip_prompts(true);
}

#[test]
fn buffered_stateless_prompts_feed_proofs_and_branch_analysis() {
    use std::sync::Arc;
    use trajectdb::query::kv_telemetry::KvCacheAnalysisConfig;
    use trajectdb::rl::forest_io::RolloutForestQuery;
    use trajectdb::storage::object_store::InMemoryObjectStore;
    use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
    use trajectdb::{ChatMessage, DbConfig, RlSignal, SpanStatus};

    let dir = std::env::temp_dir().join(format!("buffered_prompts_{}", SpanId::new_random().to_hex()));
    let s3 = StatelessS3Config {
        durability: StatelessDurability::Async,
        flush_interval_ms: 60_000,
        manifest_poll_ttl_ms: 0,
        ..StatelessS3Config::new("prompts", dir.join("scratch"))
    };
    let cfg = DbConfig::new(dir.join("data")).with_stateless_s3(Arc::new(InMemoryObjectStore::new()), s3);
    let db = TrajectDb::open(cfg).expect("open buffered writer");
    let engine = db.stateless_s3().expect("stateless");
    let pass = TraceId::new_random();
    let fail = TraceId::new_random();
    let branch = |trace_id, status, text: &str| Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: "chat".into(),
        kind: SpanKind::Llm,
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_001_000_000,
        status,
        input_messages: vec![ChatMessage::new("system", "shared"), ChatMessage::new("user", text)],
        ..Span::default()
    };
    db.ingest_spans(vec![branch(pass, SpanStatus::Ok, "old"), branch(fail, SpanStatus::Error, "fail")])
        .expect("buffer branches");
    assert_eq!(engine.ingestor().stats().spans_buffered, 2);
    db.flush().expect("publish branches");

    // Change only the prompt and LWW version. The proof, timeline and analyses must see the winner.
    let mut winner = db.get_trace_spans(&pass).expect("read original").remove(0);
    assert_eq!(winner.input_messages[1].content, "old");
    assert!(winner.context_dag_head.is_none());
    let before = db.prove_trace(&pass.to_hex(), "default").expect("original proof");
    winner.input_messages[1].content = "pass".into();
    winner.attributes.insert("_version".into(), JsonValue::Int(2));
    let expected = winner.to_json();
    db.ingest_spans_dedup(vec![winner]).expect("buffer replacement");
    assert_eq!(engine.ingestor().stats().spans_buffered, 1);
    db.flush().expect("publish replacement");
    let after = db.prove_trace(&pass.to_hex(), "default").expect("updated proof");
    assert_ne!(before.content_hash, after.content_hash);
    let timeline = db.get_multimodal_timeline(&pass).expect("timeline");
    assert_eq!(timeline.len(), 1);
    assert_eq!(timeline[0].detail.get("input_messages"), expected.get("input_messages"));
    let window = db.sync_multimodal_window(&pass, None, None).expect("sync window");
    assert_eq!(window.get("event_count"), Some(&JsonValue::Int(1)));

    // Metadata-only prefix analysis still sees both prompts without retained payloads.
    let stats = db.query("SELECT turns FROM prompt_cache_stats").expect("cache stats");
    assert_eq!(stats.rows, vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(1)]]);
    let unhydrated = db.diff_trajectories_merkle_with_role(&pass.to_hex(), &fail.to_hex(), false, None)
        .expect("metadata branch diff");
    assert_eq!(unhydrated.common_prefix_depth, 1);
    assert!(unhydrated.branch_a_div_preview.is_none());
    let diff = db.diff_trajectories_merkle_with_role(&pass.to_hex(), &fail.to_hex(), true, None)
        .expect("branch diff");
    assert_eq!(diff.common_prefix_depth, 1);
    assert_eq!(diff.shared_prefix_tokens, unhydrated.shared_prefix_tokens);
    assert_eq!(diff.branch_a_div_preview.as_deref(), Some("[user] pass"));
    assert_eq!(diff.branch_b_div_preview.as_deref(), Some("[user] fail"));
    let metadata = db.diff_trajectories_merkle_with_role(&pass.to_hex(), &fail.to_hex(), false, None)
        .expect("metadata-only diff");
    assert_eq!(metadata.lca_hash, diff.lca_hash);
    assert_eq!(metadata.common_prefix_depth, diff.common_prefix_depth);
    assert_eq!(metadata.shared_prefix_tokens, diff.shared_prefix_tokens);
    assert!(metadata.branch_a_div_preview.is_none());
    assert!(metadata.branch_b_div_preview.is_none());
    // Inline chunk hits do not increment the store-read counter. Check the
    // previews separately and compare every other serialized diff field.
    assert_eq!(metadata.chunk_reads_used, 0);
    let mut expected_diff = diff.clone();
    expected_diff.branch_a_div_preview = None;
    expected_diff.branch_b_div_preview = None;
    expected_diff.chunk_reads_used = 0;
    assert_eq!(metadata.to_json(), expected_diff.to_json());

    let prefix = diff.lca_hash.expect("shared system message").to_hex();
    let clusters = db.diff_failure_clusters_merkle_with_role(None, 1, 1, None).expect("failure diff");
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].lca_hash, prefix);
    assert_eq!(clusters[0].failing_branch_preview, diff.branch_b_div_preview);
    let metadata = db.diff_failure_clusters_merkle_with_role(None, 0, 1, None)
        .expect("metadata-only failure diff");
    assert_eq!(metadata.len(), 1);
    assert!(metadata[0].failing_branch_preview.is_none());
    assert!(metadata[0].passing_branch_preview.is_none());
    let mut expected_cluster = clusters[0].clone();
    expected_cluster.failing_branch_preview = None;
    expected_cluster.passing_branch_preview = None;
    assert_eq!(metadata[0].to_json(), expected_cluster.to_json());

    let kv = KvCacheAnalysisConfig { hydrate_cliff_samples: true, ..Default::default() };
    let report = db.analyze_kv_cache_with_role(None, &kv, None).expect("prefix reuse");
    assert!(report.cached_prefix_tokens > 0);
    assert_eq!(report.cached_prefix_tokens, diff.shared_prefix_tokens);
    assert_eq!(report.cliffs.len(), 1);
    assert_eq!(report.cliffs[0].parent_prefix_hash, prefix);
    assert!(report.cliffs[0].sample_mutated_preview.is_some());
    let metadata_cfg = KvCacheAnalysisConfig { hydrate_cliff_samples: false, ..kv };
    let metadata = db.analyze_kv_cache_with_role(None, &metadata_cfg, None)
        .expect("metadata-only prefix reuse");
    assert_eq!(metadata.cliffs.len(), 1);
    assert!(metadata.cliffs[0].sample_mutated_preview.is_none());
    let mut expected_report = report.clone();
    expected_report.cliffs[0].sample_mutated_preview = None;
    assert_eq!(metadata.to_json(), expected_report.to_json());

    for (trace_id, reward) in [(pass, 1.0), (fail, 0.0)] {
        db.put_rl_signal(RlSignal { trace_id, outcome_reward: Some(reward), ..Default::default() })
            .expect("record reward");
    }
    let mut metadata_rows = Vec::new();
    for hydrate_top_k in [0, 3] {
        let query = RolloutForestQuery { hydrate_top_k, ..Default::default() };
        let (forest, rows) = db.query_rollout_forest_with_role(&query, None).expect("rollout forest");
        assert_eq!(forest.rollout_count, 2);
        let fork = rows.iter().find(|row| row.is_fork_point).expect("shared fork");
        assert_eq!(fork.node_hash, prefix);
        assert_eq!(fork.hydrated_step.is_some(), hydrate_top_k > 0);
        if hydrate_top_k == 0 {
            assert!(rows.iter().all(|row| row.hydrated_step.is_none()));
            metadata_rows = rows;
        } else {
            let mut normalized = rows;
            for row in &mut normalized {
                row.hydrated_step = None;
            }
            assert_eq!(metadata_rows, normalized);
        }
    }
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn local_prompt_round_trip_control() {
    round_trip_prompts(false);
}

fn assert_otlp_protobuf_success(response: &str) {
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(headers.contains("200 OK"), "{response}");
    assert!(
        headers.lines().any(|h| h.eq_ignore_ascii_case("Content-Type: application/x-protobuf")),
        "{response}"
    );
    // Full success is an empty ExportTraceServiceResponse, without field 1 (partial_success).
    assert_eq!(ProtoReader::new(body.as_bytes()).read_tag().unwrap(), None);
}

fn http_post(addr: &str, path: &str, content_type: &str, body: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn stateless_multipart_redaction_survives_replay_lww_and_compaction() {
    use std::sync::Arc;
    use trajectdb::query::compaction::RehydrateMode;
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::StatelessS3Config;
    use trajectdb::DbConfig;

    let dir = std::env::temp_dir().join(format!("inline_pii_{}", SpanId::new_random().to_hex()));
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let open = |name: &str| {
        let remote = StatelessS3Config::new("private", dir.join(format!("cache-{name}")))
            .with_manifest_poll_ttl_ms(0);
        let mut cfg = DbConfig::new(dir.join(name)).with_stateless_s3(store.clone(), remote);
        cfg.enable_pii_redaction = true;
        TrajectDb::open(cfg).unwrap()
    };
    let db = open("writer");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let sample = |ver: i64| {
        let input = json::parse(r#"{"input_messages":[
            {"role":"system","content":"summary"},
            {"role":"user","parts":[
                {"type":"text","content":"user@example.com"},
                {"type":"tool_call_response","id":"user@example.com","response":"user@example.com"},
                {"type":"uri","uri":"file:///support"},
                {"type":"tool_call","id":"user@example.com","name":"lookup","arguments":{"city":"Paris"}}
            ]}
        ]}"#).unwrap();
        let mut span = Span::from_json(&input).unwrap();
        span.span_id = sid;
        span.trace_id = tid;
        span.attributes.insert("_version".into(), JsonValue::Int(ver));
        span
    };
    let check = |db: &TrajectDb, version: u64| {
        let spans = db.get_trace_spans_hydrated(&tid).unwrap();
        assert_eq!(spans.len(), 1);
        let span = &spans[0];
        assert_eq!(span.lww_version(), version);
        let message = &span.input_messages[1];
        assert_eq!(message.content, "[REDACTED_EMAIL][REDACTED_EMAIL]");
        let json = message.to_json().to_canonical_string();
        assert!(!json.contains("@example.com"));
        assert!(json.contains("file:///support"));
        assert_eq!(message.tool_calls[0].arguments, r#"{"city":"Paris"}"#);
        let replay = db.create_replay_plan(&tid, 1).unwrap();
        assert_eq!(replay.to_json().get("reconstructed_messages"), span.to_json().get("input_messages"));
        let history = db.rehydrate_trajectory(&tid.to_hex(), "default", RehydrateMode::ExactLlmView).unwrap();
        assert_eq!(history.turns[1].to_chat_message(), *message);
        let rows = db.query("SELECT input_text FROM spans").unwrap().rows;
        assert_eq!(rows, vec![vec![JsonValue::String(span.input_text())]]);
    };
    db.ingest_spans(vec![sample(1)]).unwrap();
    check(&db, 1);
    db.ingest_spans_dedup(vec![sample(2)]).unwrap();
    check(&db, 2);
    drop(db);
    let reader = open("reader");
    check(&reader, 2);
    reader.stateless_s3().unwrap().compact_segments(2).unwrap().expect("merge");
    check(&reader, 2);
    drop(reader);
    let fresh = open("fresh");
    check(&fresh, 2);
    drop(fresh);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stateless_proof_binds_inline_prompt_with_identical_versions_and_span_ids() {
    use std::sync::Arc;
    use trajectdb::storage::object_store::InMemoryObjectStore;
    use trajectdb::storage::stateless_ingest::StatelessS3Config;
    use trajectdb::{ChatMessage, DbConfig};

    let dir = std::env::temp_dir().join(format!("proof_prompt_{}", SpanId::new_random().to_hex()));
    let remote = StatelessS3Config::new("proofs", dir.join("cache")).with_manifest_poll_ttl_ms(0);
    let cfg = DbConfig::new(dir.join("data")).with_stateless_s3(Arc::new(InMemoryObjectStore::new()), remote);
    let db = TrajectDb::open(cfg).unwrap();
    let sid = SpanId::new_random();
    let span = |text: &str| Span {
        trace_id: TraceId::new_random(),
        span_id: sid,
        name: "chat".into(),
        kind: SpanKind::Llm,
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_001_000_000,
        attributes: [("_version".into(), JsonValue::Int(2))].into(),
        input_messages: vec![ChatMessage::new("user", text)],
        ..Span::default()
    };
    // The trace ID distinguishes LWW keys but is outside the trace content digest.
    let traces = [span("left"), span("right"), span("left")];
    assert_ne!(traces[0].lww_key(), traces[1].lww_key());
    let ids = traces.each_ref().map(|s| s.trace_id);
    db.ingest_spans_dedup(traces.into()).unwrap();
    db.flush().unwrap();
    let mut stored = ids.map(|tid| {
        let mut rows = db.get_trace_spans(&tid).unwrap();
        assert_eq!(rows.len(), 1);
        rows.pop().unwrap()
    });
    for s in &mut stored {
        assert_eq!(s.span_id, sid);
        assert_eq!(s.lww_version(), 2);
        assert!(s.context_dag_head.is_none());
        s.trace_id = ids[0];
    }
    assert_ne!(stored[0].input_messages, stored[1].input_messages);
    stored[1].input_messages = stored[0].input_messages.clone();
    assert_eq!(stored[0].to_json(), stored[1].to_json());
    assert_eq!(stored[0].to_json(), stored[2].to_json());
    let hashes = ids.map(|tid| db.prove_trace(&tid.to_hex(), "default").unwrap().content_hash);
    assert_eq!(hashes[0], hashes[2]);
    assert_ne!(hashes[0], hashes[1]);
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn otlp_openllmetry_underscore_cache_tokens_and_auto_cost() {
    use std::collections::HashMap;
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;

    let dir = std::env::temp_dir().join(format!(
        "tdb_otlp_openllmetry_cache_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(trajectdb::DbConfig::new(&dir)).unwrap();

    // Span 1: OpenLLMetry underscore cache_read_input_tokens (claude-sonnet-4-5:
    // 10k uncached @ $3/M = $0.030, 90k cache_read @ $0.30/M = $0.027 -> $0.057).
    // Span 2: Positive control using dotted OTel GenAI gen_ai.usage.cache_read.input_tokens.
    // Span 3: OpenLLMetry underscore cache_creation_input_tokens (20k uncached @ $3/M = $0.060,
    // 80k cache_write @ $3.75/M = $0.300 -> $0.360).
    let payload = r#"{
      "resourceSpans": [{
        "scopeSpans": [{
          "spans": [
            {
              "traceId": "11111111111111111111111111111111",
              "spanId": "1111111111111111",
              "name": "ol_cache_read",
              "startTimeUnixNano": "1760000000000000000",
              "endTimeUnixNano": "1760000001000000000",
              "attributes": [
                {"key": "gen_ai.request.model", "value": {"stringValue": "claude-sonnet-4-5"}},
                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "100000"}},
                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "0"}},
                {"key": "gen_ai.usage.cache_read_input_tokens", "value": {"intValue": "90000"}}
              ]
            },
            {
              "traceId": "22222222222222222222222222222222",
              "spanId": "2222222222222222",
              "name": "otel_cache_read",
              "startTimeUnixNano": "1760000000000000000",
              "endTimeUnixNano": "1760000001000000000",
              "attributes": [
                {"key": "gen_ai.request.model", "value": {"stringValue": "claude-sonnet-4-5"}},
                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "100000"}},
                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "0"}},
                {"key": "gen_ai.usage.cache_read.input_tokens", "value": {"intValue": "90000"}}
              ]
            },
            {
              "traceId": "33333333333333333333333333333333",
              "spanId": "3333333333333333",
              "name": "ol_cache_write",
              "startTimeUnixNano": "1760000000000000000",
              "endTimeUnixNano": "1760000001000000000",
              "attributes": [
                {"key": "gen_ai.request.model", "value": {"stringValue": "claude-sonnet-4-5"}},
                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "100000"}},
                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "0"}},
                {"key": "gen_ai.usage.cache_creation_input_tokens", "value": {"intValue": "80000"}}
              ]
            }
          ]
        }]
      }]
    }"#;

    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/v1/traces".into(),
            query: String::new(),
            headers: headers.clone(),
            body: payload.as_bytes().to_vec(),
        },
    );
    assert_eq!(resp.status, 200, "OTLP ingest failed: {}", String::from_utf8_lossy(&resp.body));

    let res = db
        .query("SELECT name, cache_read_tokens, cache_write_tokens, cost_usd FROM spans ORDER BY name")
        .unwrap();
    assert_eq!(res.rows.len(), 3);

    // Positive control: otel_cache_read (row 2)
    assert_eq!(res.rows[2][0].as_str(), Some("otel_cache_read"));
    assert_eq!(res.rows[2][1].as_i64(), Some(90_000));
    let otel_cost = res.rows[2][3].as_f64().unwrap();
    assert!((otel_cost - 0.057).abs() < 1e-6, "otel control cost={otel_cost}");

    // OpenLLMetry underscore cache_read_input_tokens (row 0)
    assert_eq!(res.rows[0][0].as_str(), Some("ol_cache_read"));
    assert_eq!(
        res.rows[0][1].as_i64(),
        Some(90_000),
        "gen_ai.usage.cache_read_input_tokens must map to cache_read_tokens"
    );
    let ol_read_cost = res.rows[0][3].as_f64().unwrap();
    assert!(
        (ol_read_cost - 0.057).abs() < 1e-6,
        "ol_cache_read cost must be $0.057, got {ol_read_cost}"
    );

    // OpenLLMetry underscore cache_creation_input_tokens (row 1)
    assert_eq!(res.rows[1][0].as_str(), Some("ol_cache_write"));
    assert_eq!(
        res.rows[1][2].as_i64(),
        Some(80_000),
        "gen_ai.usage.cache_creation_input_tokens must map to cache_write_tokens"
    );
    let ol_write_cost = res.rows[1][3].as_f64().unwrap();
    assert!(
        (ol_write_cost - 0.360).abs() < 1e-6,
        "ol_cache_write cost must be $0.360, got {ol_write_cost}"
    );

    // Rolling-upgrade parity: under apply level 2, underscore aliases stay ignored (0 tokens, $0.30);
    // under apply level 3, they map to cache_read_tokens = 90_000 and $0.057.
    let l2_payload = r#"{
      "resourceSpans": [{
        "scopeSpans": [{
          "spans": [
            {
              "traceId": "44444444444444444444444444444444",
              "spanId": "4444444444444444",
              "name": "ol_l2_compat",
              "startTimeUnixNano": "1760000000000000000",
              "endTimeUnixNano": "1760000001000000000",
              "attributes": [
                {"key": "gen_ai.request.model", "value": {"stringValue": "claude-sonnet-4-5"}},
                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "100000"}},
                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "0"}},
                {"key": "gen_ai.usage.cache_read_input_tokens", "value": {"intValue": "90000"}}
              ]
            }
          ]
        }]
      }]
    }"#;
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let r2 = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/v1/traces".into(),
                query: String::new(),
                headers: headers.clone(),
                body: l2_payload.as_bytes().to_vec(),
            },
        );
        assert_eq!(r2.status, 200);
    }
    let l3_payload = l2_payload
        .replace("44444444444444444444444444444444", "55555555555555555555555555555555")
        .replace("4444444444444444", "5555555555555555")
        .replace("ol_l2_compat", "ol_l3_active");
    {
        let _lvl3 = ApplyLevelScope::enter(3);
        let r3 = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/v1/traces".into(),
                query: String::new(),
                headers,
                body: l3_payload.as_bytes().to_vec(),
            },
        );
        assert_eq!(r3.status, 200);
    }
    let qr_l2 = db
        .query("SELECT cache_read_tokens, cost_usd FROM spans WHERE name = 'ol_l2_compat'")
        .unwrap();
    assert_eq!(qr_l2.rows[0][0].as_i64(), Some(0));
    assert!((qr_l2.rows[0][1].as_f64().unwrap() - 0.30).abs() < 1e-6);
    let qr_l3 = db
        .query("SELECT cache_read_tokens, cost_usd FROM spans WHERE name = 'ol_l3_active'")
        .unwrap();
    assert_eq!(qr_l3.rows[0][0].as_i64(), Some(90_000));
    assert!((qr_l3.rows[0][1].as_f64().unwrap() - 0.057).abs() < 1e-6);

    // Synthetic OpenLLMetry-shaped Anthropic fixture (matching opentelemetry-instrumentation-anthropic 0.64.2
    // __init__.py lines 229-237 & 296-309 where gen_ai.usage.input_tokens = uncached + cache_read + cache_write):
    // 10k uncached @ $3/M ($0.030) + 80k cache_read @ $0.30/M ($0.024) + 10k cache_write @ $3.75/M ($0.0375) = $0.0915.
    // Also verify dotted OTel GenAI takes precedence over underscore alias when both are present.
    let anthropic_and_precedence = r#"{
      "resourceSpans": [{
        "scopeSpans": [{
          "spans": [
            {
              "traceId": "66666666666666666666666666666666",
              "spanId": "6666666666666666",
              "name": "ol_anthropic_combined",
              "startTimeUnixNano": "1760000000000000000",
              "endTimeUnixNano": "1760000001000000000",
              "attributes": [
                {"key": "gen_ai.system", "value": {"stringValue": "Anthropic"}},
                {"key": "gen_ai.request.model", "value": {"stringValue": "claude-sonnet-4-5"}},
                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "100000"}},
                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "0"}},
                {"key": "gen_ai.usage.cache_read_input_tokens", "value": {"intValue": "80000"}},
                {"key": "gen_ai.usage.cache_creation_input_tokens", "value": {"intValue": "10000"}}
              ]
            },
            {
              "traceId": "77777777777777777777777777777777",
              "spanId": "7777777777777777",
              "name": "ol_dotted_precedence",
              "startTimeUnixNano": "1760000000000000000",
              "endTimeUnixNano": "1760000001000000000",
              "attributes": [
                {"key": "gen_ai.request.model", "value": {"stringValue": "claude-sonnet-4-5"}},
                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "100000"}},
                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "0"}},
                {"key": "gen_ai.usage.cache_read.input_tokens", "value": {"intValue": "60000"}},
                {"key": "gen_ai.usage.cache_read_input_tokens", "value": {"intValue": "90000"}}
              ]
            }
          ]
        }]
      }]
    }"#;
    let mut h2 = HashMap::new();
    h2.insert("content-type".into(), "application/json".into());
    let r_comb = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/v1/traces".into(),
            query: String::new(),
            headers: h2,
            body: anthropic_and_precedence.as_bytes().to_vec(),
        },
    );
    assert_eq!(r_comb.status, 200);
    let qr_comb = db
        .query("SELECT cache_read_tokens, cache_write_tokens, cost_usd FROM spans WHERE name = 'ol_anthropic_combined'")
        .unwrap();
    assert_eq!(qr_comb.rows[0][0].as_i64(), Some(80_000));
    assert_eq!(qr_comb.rows[0][1].as_i64(), Some(10_000));
    assert!((qr_comb.rows[0][2].as_f64().unwrap() - 0.0915).abs() < 1e-6);

    let qr_prec = db
        .query("SELECT cache_read_tokens FROM spans WHERE name = 'ol_dotted_precedence'")
        .unwrap();
    assert_eq!(
        qr_prec.rows[0][0].as_i64(),
        Some(60_000),
        "dotted OTel GenAI cache attribute must take precedence over underscore alias"
    );

    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn openai_tool_calls_survive_ingest() {
    let dir = std::env::temp_dir().join(format!(
        "openai_tool_calls_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open_path(&dir).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn server");

    let build_assistant_msg = |city: &str| {
        format!(
            r#"[{{"role":"assistant","content":null,"tool_calls":[{{"id":"call_1","type":"function","function":{{"name":"get_weather","arguments":"{{\"city\":\"{city}\"}}"}}}}]}}]"#
        )
    };
    let check_trace = |tid_hex: &str, city: &str, label: &str| -> String {
        let trace = get_trace_json(&srv.addr, tid_hex);
        let spans = trace
            .get("spans")
            .and_then(JsonValue::as_array)
            .unwrap_or_else(|| panic!("{label}: missing spans in {trace:?}"));
        assert_eq!(spans.len(), 1, "{label}: expected 1 span");
        let sp = &spans[0];
        let msgs = sp
            .get("input_messages")
            .and_then(JsonValue::as_array)
            .unwrap_or_else(|| panic!("{label}: missing input_messages in {sp:?}"));
        assert_eq!(msgs.len(), 1, "{label}: expected 1 input_message");
        let tcs = msgs[0]
            .get("tool_calls")
            .and_then(JsonValue::as_array)
            .unwrap_or_else(|| panic!("{label}: missing tool_calls in {:?}", msgs[0]));
        assert_eq!(tcs.len(), 1, "{label}: expected 1 tool call");
        assert_eq!(tcs[0].get("id").and_then(JsonValue::as_str), Some("call_1"), "{label}");
        assert_eq!(
            tcs[0].get("name").and_then(JsonValue::as_str),
            Some("get_weather"),
            "{label}"
        );
        assert_eq!(
            tcs[0].get("arguments").and_then(JsonValue::as_str),
            Some(format!(r#"{{"city":"{city}"}}"#).as_str()),
            "{label}"
        );
        sp.get("context_dag_head")
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("{label}: missing context_dag_head in {sp:?}"))
            .to_string()
    };

    // 1. REST POST /api/v1/spans with input_messages (Paris vs Rome)
    let mut rest_heads = Vec::new();
    for city in ["Paris", "Rome"] {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let body = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","kind":"LLM","input_messages":{}}}"#,
            build_assistant_msg(city)
        );
        let resp = http_post(&srv.addr, "/api/v1/spans", "application/json", body.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 200 ") || resp.starts_with("HTTP/1.1 201 "),
            "REST ingest failed: {resp}"
        );
        rest_heads.push(check_trace(&tid, city, &format!("REST-{city}")));
    }
    assert_ne!(
        rest_heads[0], rest_heads[1],
        "REST prompts differing only in nested tool_calls arguments must get distinct context_dag_head"
    );

    // 2. REST POST /api/v1/spans with >= 2 KiB `input` array carrying nested OpenAI tool_calls
    let large_pad = "p".repeat(2100);
    let large_tid = TraceId::new_random().to_hex();
    let large_sid = SpanId::new_random().to_hex();
    let large_body = format!(
        r#"{{"trace_id":"{large_tid}","span_id":"{large_sid}","name":"chat_large","kind":"LLM","input":[{{"role":"user","content":"{large_pad}"}},{{"role":"assistant","content":null,"tool_calls":[{{"id":"call_1","type":"function","function":{{"name":"get_weather","arguments":"{{\"city\":\"Paris\"}}"}}}}]}}]}}"#
    );
    let resp = http_post(
        &srv.addr,
        "/api/v1/spans",
        "application/json",
        large_body.as_bytes(),
    );
    assert!(
        resp.starts_with("HTTP/1.1 200 ") || resp.starts_with("HTTP/1.1 201 "),
        "REST large input failed: {resp}"
    );
    let large_trace = get_trace_json(&srv.addr, &large_tid);
    let large_sp = &large_trace.get("spans").unwrap().as_array().unwrap()[0];
    let large_msgs = large_sp.get("input_messages").unwrap().as_array().unwrap();
    assert_eq!(large_msgs.len(), 2);
    let large_tcs = large_msgs[1]
        .get("tool_calls")
        .and_then(JsonValue::as_array)
        .expect("large input must preserve nested OpenAI tool_calls");
    assert_eq!(large_tcs[0].get("name").and_then(JsonValue::as_str), Some("get_weather"));
    assert!(
        large_sp
            .get("attributes")
            .and_then(|a| a.get("input"))
            .is_none(),
        "complete >= 2 KiB OpenAI function tool_calls array should not duplicate attributes.input"
    );

    // 3. REST POST /api/v1/spans with nested `custom` tool call shape
    let custom_tid = TraceId::new_random().to_hex();
    let custom_sid = SpanId::new_random().to_hex();
    let custom_body = format!(
        r#"{{"trace_id":"{custom_tid}","span_id":"{custom_sid}","name":"chat_custom","kind":"LLM","input_messages":[{{"role":"assistant","content":null,"tool_calls":[{{"id":"call_c1","type":"custom","custom":{{"name":"sql_exec","input":"SELECT 1"}}}}]}}]}}"#
    );
    let resp = http_post(
        &srv.addr,
        "/api/v1/spans",
        "application/json",
        custom_body.as_bytes(),
    );
    assert!(
        resp.starts_with("HTTP/1.1 200 ") || resp.starts_with("HTTP/1.1 201 "),
        "REST custom call failed: {resp}"
    );
    let custom_trace = get_trace_json(&srv.addr, &custom_tid);
    let custom_tcs = custom_trace
        .get("spans")
        .and_then(JsonValue::as_array)
        .unwrap()[0]
        .get("input_messages")
        .and_then(JsonValue::as_array)
        .unwrap()[0]
        .get("tool_calls")
        .and_then(JsonValue::as_array)
        .expect("custom tool_calls");
    assert_eq!(custom_tcs[0].get("id").and_then(JsonValue::as_str), Some("call_c1"));
    assert_eq!(custom_tcs[0].get("name").and_then(JsonValue::as_str), Some("sql_exec"));
    assert_eq!(custom_tcs[0].get("arguments").and_then(JsonValue::as_str), Some("SELECT 1"));

    // 4. OTLP JSON POST /v1/traces (Paris vs Rome)
    let mut otlp_json_heads = Vec::new();
    for city in ["Paris", "Rome"] {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let msgs_lit = JsonValue::String(build_assistant_msg(city)).to_canonical_string();
        let body = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{tid}","spanId":"{sid}","name":"otlp_chat","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{{"key":"gen_ai.input.messages","value":{{"stringValue":{msgs_lit}}}}}]}}]}}]}}]}}"#
        );
        let resp = http_post(&srv.addr, "/v1/traces", "application/json", body.as_bytes());
        assert!(resp.starts_with("HTTP/1.1 200 "), "OTLP JSON ingest failed: {resp}");
        otlp_json_heads.push(check_trace(&tid, city, &format!("OTLP-JSON-{city}")));
    }
    assert_ne!(
        otlp_json_heads[0], otlp_json_heads[1],
        "OTLP JSON prompts differing only in nested tool_calls must get distinct context_dag_head"
    );

    // 5. OTLP Protobuf POST /v1/traces (Paris vs Rome)
    let mut otlp_pb_heads = Vec::new();
    for city in ["Paris", "Rome"] {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let mut sp_w = ProtoWriter::new();
        sp_w.write_bytes(1, &tid.0);
        sp_w.write_bytes(2, &sid.0);
        sp_w.write_string(5, "otlp_pb_chat");
        sp_w.write_fixed64(7, 1_760_000_000_000_000_000);
        sp_w.write_fixed64(8, 1_760_000_000_001_000_000);
        sp_w.write_message(9, &encode_kv_str("gen_ai.input.messages", &build_assistant_msg(city)));
        let mut ss_w = ProtoWriter::new();
        ss_w.write_message(2, &sp_w.buf);
        let mut rs_w = ProtoWriter::new();
        rs_w.write_message(2, &ss_w.buf);
        let mut req_w = ProtoWriter::new();
        req_w.write_message(1, &rs_w.buf);

        let resp = http_post(
            &srv.addr,
            "/v1/traces",
            "application/x-protobuf",
            &req_w.buf,
        );
        assert_otlp_protobuf_success(&resp);
        otlp_pb_heads.push(check_trace(&tid.to_hex(), city, &format!("OTLP-PB-{city}")));
    }
    assert_ne!(
        otlp_pb_heads[0], otlp_pb_heads[1],
        "OTLP protobuf prompts differing only in nested tool_calls must get distinct context_dag_head"
    );

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn large_mixed_input_keeps_raw_text() {
    let dir = std::env::temp_dir().join(format!(
        "large_mixed_input_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open_path(&dir).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn server");

    let pad_2100 = "a".repeat(2100);
    let mixed_arr = format!(
        r#"[{{"role":"user","content":"{pad_2100}"}},{{"type":"function_call","call_id":"c1","name":"get_weather","arguments":"{{\"city\":\"Paris\"}}"}},{{"type":"function_call_output","call_id":"c1","output":"18C"}}]"#
    );
    assert!(mixed_arr.len() >= 2048);

    let post_span = |body: &str, label: &str| {
        let resp = http_post(&srv.addr, "/api/v1/spans", "application/json", body.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 200 ") || resp.starts_with("HTTP/1.1 201 "),
            "{label}: {resp}"
        );
    };
    let fetch_span = |tid: &str| -> JsonValue {
        let trace = get_trace_json(&srv.addr, tid);
        trace.get("spans").and_then(JsonValue::as_array).unwrap()[0].clone()
    };

    // 1. Large mixed array sent as native JSON array
    let tid_arr = TraceId::new_random().to_hex();
    let sid_arr = SpanId::new_random().to_hex();
    post_span(
        &format!(r#"{{"trace_id":"{tid_arr}","span_id":"{sid_arr}","name":"mixed_arr","input":{mixed_arr}}}"#),
        "mixed_arr",
    );
    let sp_arr = fetch_span(&tid_arr);
    let raw_arr = sp_arr
        .get("attributes")
        .and_then(|a| a.get("input"))
        .and_then(JsonValue::as_str)
        .expect("mixed >= 2 KiB array must retain attributes.input");
    assert!(raw_arr.contains("get_weather") && raw_arr.contains("18C"), "{raw_arr}");
    let qr_arr = db
        .query(&format!("SELECT input_text FROM spans WHERE trace_id = '{tid_arr}'"))
        .expect("query input_text");
    let sql_arr = qr_arr.rows[0][0].as_str().unwrap();
    assert!(sql_arr.contains("get_weather") && sql_arr.contains("18C"));

    // 2. Same large mixed array sent as a JSON string
    let tid_str = TraceId::new_random().to_hex();
    let sid_str = SpanId::new_random().to_hex();
    let mixed_str_lit = JsonValue::String(mixed_arr.clone()).to_canonical_string();
    post_span(
        &format!(r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"mixed_str","input":{mixed_str_lit}}}"#),
        "mixed_str",
    );
    let sp_str = fetch_span(&tid_str);
    let raw_str = sp_str
        .get("attributes")
        .and_then(|a| a.get("input"))
        .and_then(JsonValue::as_str)
        .expect("mixed >= 2 KiB JSON string must retain attributes.input");
    assert!(raw_str.contains("get_weather") && raw_str.contains("18C"), "{raw_str}");

    // 3. Large array with a plain-string item
    let tid_plain = TraceId::new_random().to_hex();
    let sid_plain = SpanId::new_random().to_hex();
    let plain_arr = format!(r#"[{{"role":"user","content":"{pad_2100}"}},"extra_plain_note_99"]"#);
    post_span(
        &format!(r#"{{"trace_id":"{tid_plain}","span_id":"{sid_plain}","name":"plain_item","input":{plain_arr}}}"#),
        "plain_item",
    );
    let sp_plain = fetch_span(&tid_plain);
    let raw_plain = sp_plain
        .get("attributes")
        .and_then(|a| a.get("input"))
        .and_then(JsonValue::as_str)
        .expect("large array with plain-string item must retain attributes.input");
    assert!(raw_plain.contains("extra_plain_note_99"), "{raw_plain}");

    // 4. Complete `input_messages` sent beside large incomplete `input` array
    let tid_beside = TraceId::new_random().to_hex();
    let sid_beside = SpanId::new_random().to_hex();
    post_span(
        &format!(
            r#"{{"trace_id":"{tid_beside}","span_id":"{sid_beside}","name":"beside_msgs","input_messages":[{{"role":"user","content":"{pad_2100}"}}],"input":{mixed_arr}}}"#
        ),
        "beside_msgs",
    );
    let sp_beside = fetch_span(&tid_beside);
    let raw_beside = sp_beside
        .get("attributes")
        .and_then(|a| a.get("input"))
        .and_then(JsonValue::as_str)
        .expect("complete input_messages beside incomplete large input must retain attributes.input");
    assert!(raw_beside.contains("get_weather") && raw_beside.contains("18C"), "{raw_beside}");

    // 5. Large message with extra non-empty key (`cache_control`) keeps raw text
    let tid_extra = TraceId::new_random().to_hex();
    let sid_extra = SpanId::new_random().to_hex();
    let extra_arr = format!(
        r#"[{{"role":"user","content":"{pad_2100}","cache_control":{{"type":"ephemeral"}}}}]"#
    );
    post_span(
        &format!(r#"{{"trace_id":"{tid_extra}","span_id":"{sid_extra}","name":"extra_key","input":{extra_arr}}}"#),
        "extra_key",
    );
    let sp_extra = fetch_span(&tid_extra);
    let raw_extra = sp_extra
        .get("attributes")
        .and_then(|a| a.get("input"))
        .and_then(JsonValue::as_str)
        .expect("large message with extra non-empty key must retain attributes.input");
    assert!(raw_extra.contains("cache_control"), "{raw_extra}");

    // 6. Control A: 100-character mixed array keeps raw text
    let tid_small = TraceId::new_random().to_hex();
    let sid_small = SpanId::new_random().to_hex();
    let pad_100 = "b".repeat(100);
    let small_arr = format!(
        r#"[{{"role":"user","content":"{pad_100}"}},{{"type":"function_call","call_id":"c1","name":"get_weather","arguments":"{{}}"}}]"#
    );
    assert!(small_arr.len() < 2048);
    post_span(
        &format!(r#"{{"trace_id":"{tid_small}","span_id":"{sid_small}","name":"small_ctrl","input":{small_arr}}}"#),
        "small_ctrl",
    );
    let sp_small = fetch_span(&tid_small);
    let raw_small = sp_small
        .get("attributes")
        .and_then(|a| a.get("input"))
        .and_then(JsonValue::as_str)
        .expect("small < 2 KiB mixed array must retain attributes.input");
    assert!(raw_small.contains("get_weather"), "{raw_small}");

    // 7. Control B: complete 3,072-character array (including `type:"message"` & null/empty keys)
    //    does NOT duplicate attributes.input
    let tid_complete = TraceId::new_random().to_hex();
    let sid_complete = SpanId::new_random().to_hex();
    let pad_3072 = "x".repeat(3072);
    let complete_arr = format!(
        r#"[{{"type":"message","role":"user","content":"{pad_3072}","extra_null":null,"extra_empty":""}}]"#
    );
    post_span(
        &format!(r#"{{"trace_id":"{tid_complete}","span_id":"{sid_complete}","name":"complete_ctrl","input":{complete_arr}}}"#),
        "complete_ctrl",
    );
    let sp_complete = fetch_span(&tid_complete);
    assert!(
        sp_complete
            .get("attributes")
            .and_then(|a| a.get("input"))
            .is_none(),
        "complete 3072-char message array must NOT duplicate attributes.input"
    );

    // 8. Control C: raw text already sent as the only message's `content` is NOT copied
    let tid_dup = TraceId::new_random().to_hex();
    let sid_dup = SpanId::new_random().to_hex();
    post_span(
        &format!(
            r#"{{"trace_id":"{tid_dup}","span_id":"{sid_dup}","name":"dup_ctrl","input_messages":[{{"role":"user","content":{mixed_str_lit}}}],"input_text":{mixed_str_lit}}}"#
        ),
        "dup_ctrl",
    );
    let sp_dup = fetch_span(&tid_dup);
    assert!(
        sp_dup
            .get("attributes")
            .and_then(|a| a.get("input"))
            .is_none(),
        "raw text already stored verbatim as a sent message content must NOT duplicate attributes.input"
    );

    // 9. Only `function_call_output` items (>= 2 KiB) sent beside `input_messages` retains raw `input`
    let tid_fco_only = TraceId::new_random().to_hex();
    let sid_fco_only = SpanId::new_random().to_hex();
    let fco_only_arr = format!(
        r#"[{{"type":"function_call_output","call_id":"c1","output":"fco_only_{pad_2100}"}}]"#
    );
    assert!(fco_only_arr.len() >= 2048);
    post_span(
        &format!(
            r#"{{"trace_id":"{tid_fco_only}","span_id":"{sid_fco_only}","name":"fco_only_beside","input_messages":[{{"role":"user","content":"summary only"}}],"input":{fco_only_arr}}}"#
        ),
        "fco_only_beside",
    );
    let sp_fco_only = fetch_span(&tid_fco_only);
    let raw_fco_only = sp_fco_only
        .get("attributes")
        .and_then(|a| a.get("input"))
        .and_then(JsonValue::as_str)
        .expect("only function_call_output items beside input_messages must retain attributes.input");
    assert!(raw_fco_only.contains("function_call_output") && raw_fco_only.contains("fco_only_"));

    // 10. A different complete `input` (>= 2 KiB) sent beside `input_messages` retains raw `input`
    let tid_diff_complete = TraceId::new_random().to_hex();
    let sid_diff_complete = SpanId::new_random().to_hex();
    let diff_complete_arr = format!(
        r#"[{{"role":"user","content":"different_payload_{pad_2100}"}}]"#
    );
    assert!(diff_complete_arr.len() >= 2048);
    post_span(
        &format!(
            r#"{{"trace_id":"{tid_diff_complete}","span_id":"{sid_diff_complete}","name":"diff_complete","input_messages":[{{"role":"user","content":"original_message"}}],"input":{diff_complete_arr}}}"#
        ),
        "diff_complete",
    );
    let sp_diff_complete = fetch_span(&tid_diff_complete);
    let raw_diff_complete = sp_diff_complete
        .get("attributes")
        .and_then(|a| a.get("input"))
        .and_then(JsonValue::as_str)
        .expect("different complete input beside input_messages must retain attributes.input");
    assert!(raw_diff_complete.contains("different_payload_"));

    // 11. Control D: an equal complete `input` (>= 2 KiB) beside matching `input_messages` omits raw `input`
    let tid_eq_complete = TraceId::new_random().to_hex();
    let sid_eq_complete = SpanId::new_random().to_hex();
    post_span(
        &format!(
            r#"{{"trace_id":"{tid_eq_complete}","span_id":"{sid_eq_complete}","name":"eq_complete","input_messages":{diff_complete_arr},"input":{diff_complete_arr}}}"#
        ),
        "eq_complete",
    );
    let sp_eq_complete = fetch_span(&tid_eq_complete);
    assert!(
        sp_eq_complete
            .get("attributes")
            .and_then(|a| a.get("input"))
            .is_none(),
        "equal complete input beside identical input_messages must NOT duplicate attributes.input"
    );

    // 12. Duplicate `(id, name)` in `tool_calls` and `parts` stores once; distinct part calls still append
    let tid_parts_dedup = TraceId::new_random().to_hex();
    let sid_parts_dedup = SpanId::new_random().to_hex();
    let parts_dedup_body = format!(
        r#"{{"trace_id":"{tid_parts_dedup}","span_id":"{sid_parts_dedup}","name":"parts_dedup","input_messages":[{{"role":"assistant","content":null,"tool_calls":[{{"id":"call_1","type":"function","function":{{"name":"get_weather","arguments":"{{\"city\":\"Paris\"}}"}}}}],"parts":[{{"type":"tool_call","id":"call_1","name":"get_weather","arguments":{{"city":"Paris"}}}},{{"type":"tool_call","id":"call_2","name":"get_time","arguments":{{"tz":"UTC"}}}}]}}]}}"#
    );
    post_span(&parts_dedup_body, "parts_dedup");
    let sp_parts_dedup = fetch_span(&tid_parts_dedup);
    let dedup_tcs = sp_parts_dedup
        .get("input_messages")
        .and_then(JsonValue::as_array)
        .unwrap()[0]
        .get("tool_calls")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(
        dedup_tcs.len(),
        2,
        "duplicate (call_1, get_weather) in parts must be skipped while distinct call_2 is kept: {dedup_tcs:?}"
    );
    assert_eq!(dedup_tcs[0].get("id").and_then(JsonValue::as_str), Some("call_1"));
    assert_eq!(dedup_tcs[0].get("name").and_then(JsonValue::as_str), Some("get_weather"));
    assert_eq!(dedup_tcs[1].get("id").and_then(JsonValue::as_str), Some("call_2"));
    assert_eq!(dedup_tcs[1].get("name").and_then(JsonValue::as_str), Some("get_time"));

    // 13. `"attributes": {"input": null}` is treated like missing (does not suppress raw `input` copy)
    let tid_null_attr = TraceId::new_random().to_hex();
    let sid_null_attr = SpanId::new_random().to_hex();
    post_span(
        &format!(
            r#"{{"trace_id":"{tid_null_attr}","span_id":"{sid_null_attr}","name":"null_input_attr","attributes":{{"input":null,"keep":"yes"}},"input":{mixed_arr}}}"#
        ),
        "null_input_attr",
    );
    let sp_null_attr = fetch_span(&tid_null_attr);
    let raw_null_attr = sp_null_attr
        .get("attributes")
        .and_then(|a| a.get("input"))
        .and_then(JsonValue::as_str)
        .expect("attributes.input: null must not switch off storing raw input");
    assert!(raw_null_attr.contains("get_weather") && raw_null_attr.contains("18C"));
    assert_eq!(
        sp_null_attr
            .get("attributes")
            .and_then(|a| a.get("keep"))
            .and_then(JsonValue::as_str),
        Some("yes")
    );

    // Explicit non-null `attributes.input` is still preserved.
    let tid_explicit_attr = TraceId::new_random().to_hex();
    let sid_explicit_attr = SpanId::new_random().to_hex();
    post_span(
        &format!(
            r#"{{"trace_id":"{tid_explicit_attr}","span_id":"{sid_explicit_attr}","name":"explicit_input_attr","attributes":{{"input":"explicit_override"}},"input":{mixed_arr}}}"#
        ),
        "explicit_input_attr",
    );
    let sp_explicit_attr = fetch_span(&tid_explicit_attr);
    assert_eq!(
        sp_explicit_attr
            .get("attributes")
            .and_then(|a| a.get("input"))
            .and_then(JsonValue::as_str),
        Some("explicit_override")
    );

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pii_redact_json_escaped_secrets_in_large_and_small_mixed_inputs() {
    let dir = std::env::temp_dir().join(format!(
        "pii_json_escaped_mixed_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = trajectdb::DbConfig::new(&dir);
    cfg.enable_pii_redaction = true;
    let db = TrajectDb::open(cfg).expect("open db with pii redaction");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn server");

    let api_key_nl = "sk-proj-11112222333344445555666677";
    let api_key_tab = "sk-ant-aaaabbbbccccddddeeeeffffgg";
    let card_nl = "4111-1111-1111-1111";
    let card_tab = "5500-0000-0000-0004";
    let ssn_nl = "123-45-6789";
    let ssn_tab = "987-65-4321";
    let email_nl = "alice.nl@example.com";
    let email_tab = "bob.tab@example.com";
    let nested_key = "sk-proj-99998888777766665555444433";
    let nested_email = "nested.arg@example.com";

    let all_secrets = [
        api_key_nl,
        api_key_tab,
        card_nl,
        card_tab,
        ssn_nl,
        ssn_tab,
        email_nl,
        email_tab,
        nested_key,
        nested_email,
    ];

    let build_mixed_array = |pad: &str| -> String {
        let user_content = JsonValue::String(format!(
            "hdr\n{api_key_nl}\t{api_key_tab}\n{card_nl}\t{card_tab}\n{ssn_nl}\t{ssn_tab}\n{email_nl}\t{email_tab} {pad}"
        ))
        .to_canonical_string();
        let nested_args = format!(r#"{{"note":"x\n{nested_key}\t{nested_email}"}}"#);
        let nested_args_lit = JsonValue::String(nested_args).to_canonical_string();
        format!(
            r#"[{{"role":"user","content":{user_content}}},{{"role":"assistant","content":null,"tool_calls":[{{"id":"call_1","type":"function","function":{{"name":"run_tool","arguments":{nested_args_lit}}}}}]}},{{"type":"function_call_output","call_id":"call_1","output":"ok"}}]"#
        )
    };

    let large_arr = build_mixed_array(&"p".repeat(2100));
    assert!(large_arr.len() >= 2048);
    let small_arr = build_mixed_array("small");
    assert!(small_arr.len() < 2048);

    let cases = [
        ("large_array", large_arr.clone(), false),
        ("large_string", large_arr.clone(), true),
        ("small_array", small_arr.clone(), false),
        ("small_string", small_arr.clone(), true),
    ];

    for (label, raw_arr, as_string) in cases {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let input_field = if as_string {
            JsonValue::String(raw_arr).to_canonical_string()
        } else {
            raw_arr
        };
        let body = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"pii_{label}","kind":"LLM","input":{input_field}}}"#
        );
        let resp = http_post(&srv.addr, "/api/v1/spans", "application/json", body.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 200 ") || resp.starts_with("HTTP/1.1 201 "),
            "{label}: ingest failed: {resp}"
        );

        let trace = get_trace_json(&srv.addr, &tid);
        let sp = &trace.get("spans").unwrap().as_array().unwrap()[0];
        let attr_input = sp
            .get("attributes")
            .and_then(|a| a.get("input"))
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("{label}: expected attributes.input in {sp:?}"));

        let sql_res = db
            .query(&format!(
                "SELECT input_text, attributes->'input' FROM spans WHERE trace_id = '{tid}'"
            ))
            .expect("query span input_text");
        assert_eq!(sql_res.rows.len(), 1, "{label}");
        let input_text = sql_res.rows[0][0]
            .as_str()
            .unwrap_or_else(|| panic!("{label}: expected string input_text"));
        let sql_attr_input = sql_res.rows[0][1]
            .as_str()
            .unwrap_or_else(|| panic!("{label}: expected string attributes->input"));
        assert_eq!(sql_attr_input, attr_input, "{label}");
        assert_eq!(input_text, attr_input, "{label}: input_text must match attributes.input");

        for (field_name, value) in [("attributes.input", attr_input), ("input_text", input_text)] {
            for secret in all_secrets {
                assert!(
                    !value.contains(secret),
                    "{label} {field_name} still contained {secret}: {value}"
                );
            }
            for marker in [
                "[REDACTED_API_KEY]",
                "[REDACTED_CARD]",
                "[REDACTED_SSN]",
                "[REDACTED_EMAIL]",
            ] {
                assert!(
                    value.contains(marker),
                    "{label} {field_name} missing {marker}: {value}"
                );
            }
            let parsed = json::parse(value).unwrap_or_else(|e| {
                panic!("{label} {field_name} is no longer valid JSON ({e}): {value}")
            });
            let arr = parsed.as_array().expect("parsed JSON array");
            let content = arr[0]
                .get("content")
                .and_then(JsonValue::as_str)
                .expect("message content");
            assert!(
                content.contains("\n[REDACTED_API_KEY]\t[REDACTED_API_KEY]\n[REDACTED_CARD]\t[REDACTED_CARD]\n[REDACTED_SSN]\t[REDACTED_SSN]\n[REDACTED_EMAIL]\t[REDACTED_EMAIL]"),
                "{label} {field_name} unescaped content mismatch: {content:?}"
            );
            let args_str = arr[1]
                .get("tool_calls")
                .and_then(JsonValue::as_array)
                .unwrap()[0]
                .get("function")
                .and_then(|f| f.get("arguments"))
                .and_then(JsonValue::as_str)
                .expect("nested tool arguments");
            let parsed_args = json::parse(args_str).unwrap_or_else(|e| {
                panic!("{label} {field_name} nested arguments invalid JSON ({e}): {args_str}")
            });
            assert_eq!(
                parsed_args.get("note").and_then(JsonValue::as_str),
                Some("x\n[REDACTED_API_KEY]\t[REDACTED_EMAIL]"),
                "{label} {field_name}"
            );
        }

        // Also check hydrated input_messages contain zero cleartext secrets.
        let hydrated_json = sp.to_canonical_string();
        for secret in all_secrets {
            assert!(
                !hydrated_json.contains(secret),
                "{label}: hydrated span still contained {secret}"
            );
        }
    }

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pii_redact_unicode_escapes_in_large_mixed_input() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_pii_unicode_esc_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = trajectdb::DbConfig::new(&dir);
    cfg.enable_pii_redaction = true;
    let db = TrajectDb::open(cfg).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn server");

    let api_key = "sk-proj-9876543210abcdefghijklmnop";
    let card = "4111-1111-1111-1111";
    let ssn = "123-45-6789";
    let email = "carol.davis@example.com";
    let padding = "m".repeat(2300);

    let tid = "44444444444444444444444444444444";
    let sid = "4444444444444444";
    // Mixed array > 2 KiB where secrets sit directly behind `\u201c` (curly quote), `\uff1a`
    // (full-width colon), and `\u001b` (ESC), plus `\uXXXX@example.com` non-emails.
    let raw_input_str = format!(
        r#"[{{"role":"user","content":"{padding} \u201c{api_key} \u201c{card} \u201c{ssn} \u201c{email} \uff1a{api_key} \uff1a{card} \uff1a{ssn} \uff1a{email} \u001b{api_key} \u001b{card} \u001b{ssn} \u001b{email} \u201c@example.com \uff1a@example.com \u001b@example.com"}},{{"type":"function_call_output","call_id":"call_u","output":"done"}}]"#
    );
    assert!(raw_input_str.len() > 2048);

    let mut span_obj = std::collections::BTreeMap::new();
    span_obj.insert("trace_id".into(), JsonValue::String(tid.into()));
    span_obj.insert("span_id".into(), JsonValue::String(sid.into()));
    span_obj.insert("name".into(), JsonValue::String("pii-unicode-esc".into()));
    span_obj.insert("input".into(), JsonValue::String(raw_input_str));
    let req_body = JsonValue::Object(span_obj).to_canonical_string();

    let resp = http_post(&srv.addr, "/api/v1/spans", "application/json", req_body.as_bytes());
    assert!(
        resp.starts_with("HTTP/1.1 200 ") || resp.starts_with("HTTP/1.1 201 "),
        "POST failed: {resp}"
    );

    let trace_json = get_trace_json(&srv.addr, tid);
    let sp = &trace_json
        .get("spans")
        .and_then(JsonValue::as_array)
        .expect("spans array")[0];

    let stored_attr_input = sp
        .get("attributes")
        .and_then(|a| a.get("input"))
        .and_then(JsonValue::as_str)
        .expect("raw attributes.input must be retained for large mixed array");

    for secret in [api_key, card, ssn, email] {
        assert!(
            !stored_attr_input.contains(secret),
            "attributes.input still contained {secret}: {stored_attr_input}"
        );
    }
    assert_eq!(
        stored_attr_input.matches("[REDACTED_API_KEY]").count(),
        3,
        "all 3 unicode-escape-preceded API keys must be masked: {stored_attr_input}"
    );
    assert_eq!(
        stored_attr_input.matches("[REDACTED_CARD]").count(),
        3,
        "all 3 unicode-escape-preceded cards must be masked: {stored_attr_input}"
    );
    assert_eq!(
        stored_attr_input.matches("[REDACTED_SSN]").count(),
        3,
        "all 3 unicode-escape-preceded SSNs must be masked: {stored_attr_input}"
    );
    assert_eq!(
        stored_attr_input.matches("[REDACTED_EMAIL]").count(),
        3,
        "all 3 unicode-escape-preceded emails must be masked: {stored_attr_input}"
    );
    let parsed_raw = json::parse(stored_attr_input)
        .unwrap_or_else(|e| panic!("attributes.input must remain valid JSON ({e}): {stored_attr_input}"));
    let arr = parsed_raw.as_array().expect("parsed array");
    let content = arr[0]
        .get("content")
        .and_then(JsonValue::as_str)
        .expect("message content");
    assert!(
        content.contains("\u{201c}[REDACTED_API_KEY] \u{201c}[REDACTED_CARD] \u{201c}[REDACTED_SSN] \u{201c}[REDACTED_EMAIL]"),
        "curly-quote escapes corrupted: {content:?}"
    );
    assert!(
        content.contains("\u{ff1a}[REDACTED_API_KEY] \u{ff1a}[REDACTED_CARD] \u{ff1a}[REDACTED_SSN] \u{ff1a}[REDACTED_EMAIL]"),
        "full-width-colon escapes corrupted: {content:?}"
    );
    assert!(
        content.contains("\u{001b}[REDACTED_API_KEY] \u{001b}[REDACTED_CARD] \u{001b}[REDACTED_SSN] \u{001b}[REDACTED_EMAIL]"),
        "ESC escapes corrupted: {content:?}"
    );
    assert!(
        content.contains("\u{201c}@example.com \u{ff1a}@example.com \u{001b}@example.com"),
        "non-email @ after unicode escapes must stay intact: {content:?}"
    );

    let full_span = sp.to_canonical_string();
    for secret in [api_key, card, ssn, email] {
        assert!(
            !full_span.contains(secret),
            "hydrated span still contained {secret}"
        );
    }

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
