//! OTLP mapping through the shipped server and curl. Uses only public APIs
//! available on the pre-fix revision so the same tests can run against it.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::ProtoWriter;
use trajectdb::{SpanId, TraceId};

type Attributes<'a> = Vec<(&'a str, &'a str)>;

fn quoted(value: &str) -> String {
    JsonValue::String(value.to_owned()).to_canonical_string()
}

/// Encode both transports from the same attributes. All span IDs in a batch
/// are unique and timestamps strictly increase in input order.
fn request(trace: TraceId, spans: &[Attributes<'_>]) -> (String, Vec<u8>) {
    let mut json_spans = Vec::new();
    let mut scope = ProtoWriter::new();
    for (i, attrs) in spans.iter().enumerate() {
        let id = SpanId((0xeee19b7ec3c1b174 + i as u64).to_be_bytes());
        let start = 1_760_000_000_000_000_000 + i as u64 * 100;
        let mut span = ProtoWriter::new();
        span.write_bytes(1, &trace.0);
        span.write_bytes(2, &id.0);
        span.write_string(5, "test");
        span.write_fixed64(7, start);
        span.write_fixed64(8, start + 1);
        let mut attributes = Vec::new();
        for &(key, value) in attrs {
            let mut any = ProtoWriter::new();
            let field = if key.starts_with("gen_ai.usage.") {
                any.write_varint(3, value.parse().unwrap());
                "intValue"
            } else {
                any.write_string(1, value);
                "stringValue"
            };
            let mut kv = ProtoWriter::new();
            kv.write_string(1, key);
            kv.write_message(2, &any.buf);
            span.write_message(9, &kv.buf);
            attributes.push(format!(
                r#"{{"key":{},"value":{{"{field}":{}}}}}"#,
                quoted(key),
                quoted(value)
            ));
        }
        scope.write_message(2, &span.buf);
        json_spans.push(format!(
            r#"{{"traceId":"{}","spanId":"{}","name":"test","startTimeUnixNano":"{start}","endTimeUnixNano":"{}","attributes":[{}]}}"#,
            trace.to_hex(), id.to_hex(), start + 1, attributes.join(",")
        ));
    }
    let mut resource = ProtoWriter::new();
    resource.write_message(2, &scope.buf);
    let mut export = ProtoWriter::new();
    export.write_message(1, &resource.buf);
    let json = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{}]}}]}}]}}"#,
        json_spans.join(",")
    );
    (json, export.buf)
}

struct Server {
    child: Child,
    addr: String,
    dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

static START_LOCK: Mutex<()> = Mutex::new(());

fn http_ready(addr: &str) -> bool {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return false;
    };
    // Reject Linux ephemeral-port TCP simultaneous self-connect (local == peer).
    if stream.local_addr().ok() == stream.peer_addr().ok() {
        return false;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    if stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 32];
    matches!(stream.read(&mut buf), Ok(n) if buf[..n].starts_with(b"HTTP/1.1 200"))
}

impl Server {
    fn start() -> Self {
        let _guard = START_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for attempt in 0..5 {
            let addr = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .to_string();
            let dir = std::env::temp_dir().join(format!("otlp-{}", SpanId::new_random().to_hex()));
            let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
                .env_clear()
                .args(["serve", "--bind", &addr, "--workers", "2", "--data"])
                .arg(&dir)
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let mut server = Self { child, addr, dir };
            // Loading the debug binary can be slow on a busy build host.
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                if server.child.try_wait().unwrap().is_some() {
                    break;
                }
                if http_ready(&server.addr) {
                    if server.child.try_wait().unwrap().is_none() {
                        return server;
                    }
                    break;
                }
                assert!(Instant::now() < deadline, "serve startup timed out");
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(attempt < 4, "serve exited during startup");
        }
        unreachable!()
    }

    fn curl(&self, path: &str, post: Option<(&str, &[u8])>) -> JsonValue {
        let bytes = self.curl_bytes(path, post);
        json::parse(std::str::from_utf8(&bytes).unwrap()).unwrap()
    }

    fn curl_bytes(&self, path: &str, post: Option<(&str, &[u8])>) -> Vec<u8> {
        let mut cmd = Command::new("curl");
        cmd.args(["-q", "--noproxy", "*", "-fsS", "--max-time", "10"])
            .arg(format!("http://{}{path}", self.addr))
            .stdout(Stdio::piped());
        if let Some((mime, _)) = post {
            cmd.arg("-H")
                .arg(format!("Content-Type: {mime}"))
                .args(["--data-binary", "@-"])
                .stdin(Stdio::piped());
        }
        let mut child = cmd.spawn().expect("curl is required for OTLP HTTP tests");
        if let Some((_, body)) = post {
            child.stdin.take().unwrap().write_all(body).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{path}: {}", output.status);
        output.stdout
    }

    fn ingest(&self, spans: &[Attributes<'_>], protobuf: bool) -> String {
        let trace = TraceId::new_random();
        let (json, bytes) = request(trace, spans);
        let post = if protobuf {
            ("application/x-protobuf", bytes.as_slice())
        } else {
            ("application/json", json.as_bytes())
        };
        let result = self.curl_bytes("/v1/traces", Some(post));
        if protobuf {
            // OTLP encodes full success as an empty ExportTraceServiceResponse.
            assert!(result.is_empty(), "unexpected protobuf response: {result:?}");
            let sql = format!("SELECT COUNT(*) AS n FROM spans WHERE trace_id = '{}'", trace.to_hex());
            assert_eq!(self.rows(&sql)[0].get("n").unwrap().as_u64(), Some(spans.len() as u64));
        } else {
            let response = json::parse(std::str::from_utf8(&result).unwrap()).unwrap();
            assert_eq!(response.get("acceptedSpans").unwrap().as_u64(), Some(spans.len() as u64));
        }
        trace.to_hex()
    }

    fn rows(&self, sql: &str) -> Vec<JsonValue> {
        let body = format!(r#"{{"query":{}}}"#, quoted(sql));
        let result = self.curl("/api/v1/query", Some(("application/json", body.as_bytes())));
        result.get("rows").unwrap().as_array().unwrap().to_vec()
    }
}

fn check_turns(extra: Attributes<'_>, trailing: bool, protobuf: bool) {
    let server = Server::start();
    let first = vec![
        ("openinference.span.kind", "LLM"),
        ("llm.model_name", "gpt-4o"),
        ("llm.input_messages.0.message.role", "system"),
        (
            "llm.input_messages.0.message.content",
            "You are a support agent",
        ),
        ("llm.input_messages.1.message.role", "user"),
        (
            "llm.input_messages.1.message.content",
            "Where is order 123?",
        ),
    ];
    let mut second = first.clone();
    second.push(("llm.input_messages.2.message.role", "assistant"));
    second.extend(extra);
    let mut expected = vec![
        ("system", "You are a support agent"),
        ("user", "Where is order 123?"),
        ("assistant", ""),
    ];
    let prompt = "You are a support agent\nWhere is order 123?";
    let mut final_prompt = prompt.to_owned();
    if !trailing {
        second.extend([
            ("llm.input_messages.3.message.role", "tool"),
            ("llm.input_messages.3.message.content", "status: shipped"),
            ("output.value", "Your order shipped"),
        ]);
        expected.push(("tool", "status: shipped"));
        final_prompt.push_str("\nstatus: shipped");
    }
    let trace = server.ingest(&[first, second], protobuf);
    let result = server.curl(&format!("/api/v1/traces/{trace}"), None);
    let turns = result.get("spans").unwrap().as_array().unwrap();
    let rows = server.rows(&format!(
        "SELECT input_text FROM spans WHERE trace_id = '{trace}' ORDER BY start_ns"
    ));
    let cache = server.curl(&format!("/api/v1/traces/{trace}/cache"), None);
    let step = &cache.get("steps").unwrap().as_array().unwrap()[1];
    let depth = expected.len() as u64;
    let messages: Vec<_> = turns[1]
        .get("input_messages")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|msg| {
            (
                msg.get("role").unwrap().as_str().unwrap(),
                msg.get("content").unwrap().as_str().unwrap(),
            )
        })
        .collect();
    eprintln!("protobuf={protobuf} messages={messages:?} SQL={rows:?} cache={step}");
    assert_eq!(turns.len(), 2);
    assert_eq!(turns[0].get("context_depth").unwrap().as_u64(), Some(2));
    assert_eq!(turns[1].get("context_depth").unwrap().as_u64(), Some(depth));
    assert_ne!(
        turns[0].get("context_dag_head").unwrap(),
        turns[1].get("context_dag_head").unwrap()
    );
    assert_eq!(messages, expected);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get("input_text").unwrap().as_str(), Some(prompt));
    assert_eq!(
        rows[1].get("input_text").unwrap().as_str(),
        Some(final_prompt.as_str())
    );
    assert_eq!(step.get("total_messages").unwrap().as_u64(), Some(depth));
    assert_eq!(
        step.get("shared_prefix_messages").unwrap().as_u64(),
        Some(2)
    );
    assert!(step.get("cache_hit_rate").unwrap().as_f64().unwrap() < 1.0);
    assert_eq!(step.get("cache_busted").unwrap().as_bool(), Some(false));
}

fn tool_call() -> Attributes<'static> {
    vec![
        (
            "llm.input_messages.2.message.tool_calls.0.tool_call.function.name",
            "lookup_order",
        ),
        (
            "llm.input_messages.2.message.tool_calls.0.tool_call.function.arguments",
            r#"{"id":123}"#,
        ),
    ]
}

#[test]
fn tool_call_json() {
    check_turns(tool_call(), false, false);
}

#[test]
fn tool_call_protobuf() {
    check_turns(tool_call(), false, true);
}

#[test]
fn multipart() {
    check_turns(
        vec![
            (
                "llm.input_messages.2.message.contents.0.message_content.type",
                "text",
            ),
            (
                "llm.input_messages.2.message.contents.0.message_content.text",
                "Looking it up",
            ),
        ],
        false,
        false,
    );
}

#[test]
fn trailing_assistant() {
    check_turns(vec![], true, false);
}

#[test]
fn explicit_empty_control() {
    check_turns(
        vec![("llm.input_messages.2.message.content", "")],
        false,
        false,
    );
}

#[test]
fn sparse_numeric_indices_and_missing_role() {
    let (json, _) = request(
        TraceId::new_random(),
        &[vec![
            ("llm.input_messages.10.message.content", "ten"),
            (
                "llm.input_messages.2.message.contents.0.message_content.type",
                "text",
            ),
            ("llm.input_messages.4095.message.content", "last"),
            ("llm.input_messages.4096.message.content", "over limit"),
            ("llm.input_messages.x.message.content", "invalid"),
            (
                "llm.input_messages.18446744073709551616.message.role",
                "invalid",
            ),
        ]],
    );
    let spans = trajectdb::ingest::otlp::parse_otlp_json(&json).unwrap();
    let messages: Vec<_> = spans[0]
        .input_messages
        .iter()
        .map(|msg| (msg.role.as_str(), msg.content.as_str()))
        .collect();
    assert_eq!(messages, [("user", ""), ("user", "ten"), ("user", "last")]);
}

#[test]
fn gen_ai_precedence_control() {
    let (json, _) = request(
        TraceId::new_random(),
        &[vec![
            (
                "gen_ai.input.messages",
                r#"[{"role":"system","content":"first"}]"#,
            ),
            ("llm.input_messages.0.message.role", "user"),
            ("llm.input_messages.0.message.content", "second"),
        ]],
    );
    let spans = trajectdb::ingest::otlp::parse_otlp_json(&json).unwrap();
    assert_eq!(spans[0].input_messages.len(), 1);
    assert_eq!(spans[0].input_messages[0].content, "first");
}

fn anomalies(server: &Server, trace: &str) -> String {
    let rows = server.rows(&format!(
        "SELECT anomalies FROM traces WHERE trace_id = '{trace}'"
    ));
    assert_eq!(rows.len(), 1);
    rows[0]
        .get("anomalies")
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

fn chat_turns(server: &Server, embeddings: bool, runaway: bool) -> String {
    let tokens: Vec<_> = (0..if runaway { 11 } else { 10 })
        .map(|i| if runaway { 1000 + 2500 * i } else { 5000 }.to_string())
        .collect();
    let mut spans = Vec::new();
    for value in &tokens {
        if embeddings {
            spans.push(vec![
                ("gen_ai.operation.name", "embeddings"),
                ("gen_ai.request.model", "text-embedding-3-small"),
                ("gen_ai.usage.input_tokens", "20"),
            ]);
        }
        spans.push(vec![
            ("gen_ai.operation.name", "chat"),
            ("gen_ai.request.model", "gpt-4o"),
            ("gen_ai.usage.input_tokens", value.as_str()),
        ]);
    }
    server.ingest(&spans, false)
}

#[test]
fn chat_and_embeddings() {
    let server = Server::start();
    let trace = chat_turns(&server, true, false);
    let counts = server.rows("SELECT kind, count(*) AS n FROM spans GROUP BY kind ORDER BY kind");
    let got = anomalies(&server, &trace);
    eprintln!("kinds={counts:?} anomalies={got:?}");
    let kinds: Vec<_> = counts
        .iter()
        .map(|r| {
            (
                r.get("kind").unwrap().as_str().unwrap(),
                r.get("n").unwrap().as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(kinds, [("EMBEDDING", 10), ("LLM", 10)]);
    assert_eq!(got, "");
}

#[test]
fn chat_and_real_runaway_controls() {
    let server = Server::start();
    let trace = chat_turns(&server, false, false);
    let counts = server.rows("SELECT kind, count(*) AS n FROM spans GROUP BY kind ORDER BY kind");
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0].get("kind").unwrap().as_str(), Some("LLM"));
    assert_eq!(counts[0].get("n").unwrap().as_u64(), Some(10));
    assert_eq!(anomalies(&server, &trace), "");
    for embeddings in [false, true] {
        let trace = chat_turns(&server, embeddings, true);
        assert_eq!(anomalies(&server, &trace), "CONTEXT_WINDOW_RUNAWAY");
    }
    let trace = server.ingest(
        &[vec![
            ("openinference.span.kind", "EMBEDDING"),
            ("gen_ai.request.model", "text-embedding-3-small"),
        ]],
        true,
    );
    let rows = server.rows(&format!(
        "SELECT kind FROM spans WHERE trace_id = '{trace}'"
    ));
    assert_eq!(rows[0].get("kind").unwrap().as_str(), Some("EMBEDDING"));
}

const SCHEMA: &str = r#"{"type":"object","properties":{"city":{"type":"string"}}}"#;
const CITIES: [&str; 3] = [
    r#"{"city":"Paris"}"#,
    r#"{"city":"Rome"}"#,
    r#"{"city":"Oslo"}"#,
];

fn check_weather_calls(
    calls: [Attributes<'_>; 3],
    expected: Option<[&str; 3]>,
    anomaly: &str,
    protobuf: bool,
) {
    let server = Server::start();
    let spans = calls.map(|call| {
        let mut attrs = vec![
            ("openinference.span.kind", "TOOL"),
            ("tool.name", "get_weather"),
            ("tool.parameters", SCHEMA),
        ];
        attrs.extend(call);
        attrs
    });
    let trace = server.ingest(&spans, protobuf);
    let rows = server.rows(&format!(
        "SELECT tool_name, tool_args, attributes FROM spans WHERE trace_id = '{trace}' ORDER BY start_ns",
    ));
    let got = anomalies(&server, &trace);
    let args: Vec<_> = rows
        .iter()
        .map(|r| r.get("tool_args").unwrap().as_str().unwrap())
        .collect();
    eprintln!("protobuf={protobuf} tool_args={args:?} anomalies={got:?}");
    assert_eq!(args.len(), 3);
    if let Some(expected) = expected {
        assert_eq!(args, expected);
    }
    assert_eq!(got, anomaly);
    for row in &rows {
        assert_eq!(row.get("tool_name").unwrap().as_str(), Some("get_weather"));
        assert_eq!(
            row.get("attributes")
                .unwrap()
                .get("tool.parameters")
                .unwrap()
                .as_str(),
            Some(SCHEMA)
        );
    }
}

#[test]
fn distinct_calls_json() {
    check_weather_calls(
        CITIES.map(|c| vec![("input.value", c)]),
        Some(CITIES),
        "",
        false,
    );
}

#[test]
fn distinct_calls_protobuf() {
    check_weather_calls(
        CITIES.map(|c| vec![("input.value", c)]),
        Some(CITIES),
        "",
        true,
    );
}

#[test]
fn schema_only() {
    check_weather_calls([vec![], vec![], vec![]], Some([""; 3]), "", false);
}

#[test]
fn identical_calls_control() {
    // Identical calls must still trigger thrashing, regardless of schema.
    check_weather_calls(
        [CITIES[0]; 3].map(|c| vec![("input.value", c)]),
        None,
        "IDENTICAL_CALL_THRASHING",
        false,
    );
}

#[test]
fn explicit_arguments_control() {
    check_weather_calls(
        CITIES.map(|c| {
            vec![
                ("gen_ai.tool.call.arguments", c),
                ("input.value", "fallback"),
            ]
        }),
        Some(CITIES),
        "",
        true,
    );
}

const TL_USER: &str = "traceloop.association.properties.user_id";
const TL_SESSION: &str = "traceloop.association.properties.session_id";

fn traceloop_spans() -> [Attributes<'static>; 3] {
    [
        vec![
            ("traceloop.span.kind", "workflow"),
            ("traceloop.entity.name", "support_flow"),
        ],
        vec![
            ("traceloop.span.kind", "tool"),
            ("traceloop.entity.name", "get_weather"),
            ("traceloop.entity.input", r#"{"args":["Paris"]}"#),
            ("traceloop.entity.output", "sunny"),
        ],
        vec![
            ("gen_ai.system", "Anthropic"),
            ("gen_ai.request.model", "claude-3-5-sonnet-20241022"),
            ("llm.request.type", "completion"),
            ("gen_ai.prompt.0.role", "user"),
            ("gen_ai.prompt.0.content", "Weather in Paris?"),
            ("gen_ai.completion.0.content", "Sunny"),
            ("gen_ai.usage.prompt_tokens", "12"),
            ("gen_ai.usage.completion_tokens", "3"),
        ],
    ]
    .map(|mut attrs| {
        attrs.extend([(TL_USER, "u-42"), (TL_SESSION, "s-9")]);
        attrs
    })
}

fn check_traceloop(spans: &[trajectdb::Span]) {
    use trajectdb::SpanKind;
    assert_eq!(spans.len(), 3);
    let kinds: Vec<_> = spans.iter().map(|s| s.kind).collect();
    eprintln!(
        "kinds={kinds:?} user={} session={} tool={} args={} result={} prompt={} output={}",
        spans[0].user_id,
        spans[0].session_id,
        spans[1].tool_name,
        spans[1].tool_args,
        spans[1].tool_result,
        spans[2].input_text(),
        spans[2].output_text
    );
    assert_eq!(kinds, [SpanKind::Chain, SpanKind::Tool, SpanKind::Llm]);
    assert!(spans[0].tool_name.is_empty());
    assert_eq!(spans[1].tool_name, "get_weather");
    assert_eq!(spans[1].tool_args, r#"{"args":["Paris"]}"#);
    assert_eq!(spans[1].tool_result, "sunny");
    assert_eq!(spans[2].input_text(), "Weather in Paris?");
    assert_eq!(spans[2].input_messages[0].role, "user");
    assert_eq!(spans[2].output_text, "Sunny");
    assert_eq!((spans[2].input_tokens, spans[2].output_tokens), (12, 3));
    for s in spans {
        assert_eq!(s.user_id, "u-42");
        assert_eq!(s.session_id, "s-9");
        assert_eq!(s.attributes[TL_USER].as_str(), Some("u-42"));
    }
}

#[test]
fn json_decoder() {
    let (json, _) = request(TraceId::new_random(), &traceloop_spans());
    check_traceloop(&trajectdb::ingest::otlp::parse_otlp_json(&json).unwrap());
}

#[test]
fn protobuf_decoder() {
    let (_, proto) = request(TraceId::new_random(), &traceloop_spans());
    check_traceloop(&trajectdb::ingest::otlp::parse_otlp_protobuf(&proto).unwrap());
}

#[test]
fn request_type_and_kind_precedence() {
    let mut attrs: Vec<_> = ["completion", "chat", "embedding", "rerank", "other"]
        .map(|request| {
            vec![
                ("gen_ai.request.model", "model"),
                ("llm.request.type", request),
            ]
        })
        .into_iter()
        .collect();
    attrs.extend([
        vec![
            ("traceloop.span.kind", "task"),
            ("llm.request.type", "chat"),
        ],
        vec![("traceloop.span.kind", "agent")],
        vec![
            ("llm.request.type", "other"),
            ("gen_ai.operation.name", "execute_tool"),
        ],
        vec![
            ("llm.request.type", "chat"),
            ("gen_ai.operation.name", "embeddings"),
        ],
        vec![("llm.request.type", "completion")],
    ]);
    let (json, _) = request(TraceId::new_random(), &attrs);
    let spans = trajectdb::ingest::otlp::parse_otlp_json(&json).unwrap();
    let kinds: Vec<_> = spans.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "LLM",
            "LLM",
            "EMBEDDING",
            "RETRIEVER",
            "LLM",
            "CHAIN",
            "AGENT",
            "TOOL",
            "EMBEDDING",
            "LLM"
        ]
    );
}

#[test]
fn sparse_prompts_and_completions() {
    let (json, _) = request(
        TraceId::new_random(),
        &[vec![
            ("gen_ai.prompt.name", "template"),
            ("gen_ai.prompt.version", "1"),
            ("gen_ai.prompt.10.content", "later"),
            ("gen_ai.prompt.2.role", "system"),
            ("gen_ai.prompt.2.content", "first"),
            ("gen_ai.prompt.4096.content", "past limit"),
            ("gen_ai.completion.11.content", "b"),
            ("gen_ai.completion.3.content", "a"),
            ("gen_ai.completion.4096.content", "past limit"),
        ]],
    );
    let spans = trajectdb::ingest::otlp::parse_otlp_json(&json).unwrap();
    assert_eq!(spans[0].input_messages.len(), 2);
    assert_eq!(spans[0].input_messages[0].role, "system");
    assert_eq!(spans[0].input_text(), "first\nlater");
    assert_eq!(spans[0].output_text, "a\nb");
}

#[test]
fn mixed_instrumentation_controls() {
    let (json, _) = request(
        TraceId::new_random(),
        &[vec![
            ("user.id", "u-43"),
            ("session.id", "s-10"),
            (TL_USER, "u-42"),
            (TL_SESSION, "s-9"),
            ("openinference.span.kind", "TOOL"),
            ("tool.name", "real_tool"),
            ("traceloop.span.kind", "agent"),
            ("traceloop.entity.name", "entity"),
            ("llm.request.type", "completion"),
            ("gen_ai.input.messages", r#"[{"content":"native"}]"#),
            ("gen_ai.prompt.0.content", "legacy"),
            ("gen_ai.completion.0.content", "legacy"),
            ("output.value", "native output"),
        ]],
    );
    let spans = trajectdb::ingest::otlp::parse_otlp_json(&json).unwrap();
    let s = &spans[0];
    assert_eq!(s.user_id, "u-43");
    assert_eq!(s.session_id, "s-10");
    assert_eq!(s.kind, trajectdb::SpanKind::Tool);
    assert_eq!(s.tool_name, "real_tool");
    assert_eq!(s.input_text(), "native");
    assert_eq!(s.output_text, "native output");
}

#[test]
fn integer_identity_fallback() {
    let spans = trajectdb::ingest::otlp::parse_otlp_json(
        r#"{"resourceSpans":[{"scopeSpans":[{"spans":[
        {"name":"standard","attributes":[
            {"key":"user.id","value":{"intValue":"13"}},
            {"key":"session.id","value":{"intValue":"14"}},
            {"key":"traceloop.association.properties.user_id","value":{"stringValue":"other"}},
            {"key":"traceloop.association.properties.session_id","value":{"stringValue":"other"}}
        ]},
        {"name":"traceloop","attributes":[
            {"key":"traceloop.association.properties.user_id","value":{"intValue":"-7"}},
            {"key":"traceloop.association.properties.session_id","value":{"intValue":"8"}}
        ]}
    ]}]}]}"#,
    )
    .unwrap();
    let ids: Vec<_> = spans
        .iter()
        .map(|s| (s.user_id.as_str(), s.session_id.as_str()))
        .collect();
    assert_eq!(ids, [("13", "14"), ("-7", "8")]);
}

fn check_purge(flush: bool, include_traceloop: bool) {
    let dir = std::env::temp_dir().join(format!("otlp-purge-{}", SpanId::new_random().to_hex()));
    let db = trajectdb::TrajectDb::open_path(&dir).unwrap();
    let mut spans = if include_traceloop {
        traceloop_spans().to_vec()
    } else {
        vec![]
    };
    spans.push(vec![
        ("user.id", "u-43"),
        ("session.id", "s-10"),
        ("gen_ai.request.model", "gpt-4o"),
    ]);
    let trace = TraceId::new_random();
    let (json, _) = request(trace, &spans);
    assert_eq!(db.ingest_otlp_json(&json).unwrap(), spans.len());
    if flush {
        db.flush().unwrap();
    }
    let purge = |user: &str| {
        let result = db.query(&format!("DELETE USER '{user}'")).unwrap();
        eprintln!("flush={flush} user={user} result={:?}", result.rows);
        let col = result
            .columns
            .iter()
            .position(|c| c == "spans_purged")
            .unwrap();
        result.rows[0][col].as_u64().unwrap()
    };
    assert_eq!(purge("u-42"), if include_traceloop { 3 } else { 0 });
    let remaining = db.get_trace_spans(&trace).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].kind, trajectdb::SpanKind::Llm);
    assert_eq!(remaining[0].user_id, "u-43");
    assert_eq!(remaining[0].session_id, "s-10");
    assert_eq!(purge("u-43"), 1);
    assert_eq!(
        db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_u64(),
        Some(0)
    );
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn delete_user_memtable() {
    check_purge(false, true);
}

#[test]
fn delete_user_segments() {
    check_purge(true, true);
}

#[test]
fn delete_user_control() {
    check_purge(false, false);
    check_purge(true, false);
}
