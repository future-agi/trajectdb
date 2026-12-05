//! Tests for OTLP/HTTP JSON + Binary Protobuf ingestion (OTel GenAI, MCP, OpenInference)
//! and live HTTP server round-trip.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::protobuf::ProtoWriter;
use trajectdb::server::http::spawn_server;
use trajectdb::{SpanId, SpanKind, TraceId, TrajectDb};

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
    assert!(resp2.contains("200 OK") && resp2.contains("\"acceptedSpans\":1"), "got: {resp2}");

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
