# OpenTelemetry (OTLP), GenAI, MCP & OpenInference Compatibility

TrajectDB natively exposes an **OpenTelemetry OTLP/HTTP** ingestion endpoint at:

```text
POST /v1/traces
```

It accepts **both**:
1. `Content-Type: application/json` (`ExportTraceServiceRequest`, supporting both Base64 and Hex `traceId`/`spanId`/`parentSpanId`, and string or integer nanosecond timestamps).
2. `Content-Type: application/x-protobuf` (wire-decoded directly via TrajectDB's pure-Rust Protobuf decoder with zero external dependencies).

---

## Attribute Mapping Table

| Standard | Incoming Attribute | TrajectDB Native Field |
| :--- | :--- | :--- |
| **OTel GenAI** | `gen_ai.operation.name` | `operation_name` & inferred `kind` (`invoke_agent`, `chat`, `execute_tool`) |
| **OTel GenAI** | `gen_ai.provider.name`, `gen_ai.system` | `provider` |
| **OTel GenAI** | `gen_ai.request.model`, `gen_ai.response.model` | `model` |
| **OTel GenAI** | `gen_ai.agent.name`, `gen_ai.agent.version` | `agent_name`, `agent_version` |
| **OTel GenAI** | `gen_ai.conversation.id` | `conversation_id`, `session_id` |
| **OTel GenAI** | `gen_ai.usage.input_tokens` | `input_tokens` |
| **OTel GenAI** | `gen_ai.usage.output_tokens` | `output_tokens` |
| **OTel GenAI** | `gen_ai.usage.cache_read.input_tokens` | `cache_read_tokens` *(subset of `input_tokens`; never double-counted in cost calculation)* |
| **OTel GenAI** | `gen_ai.usage.cache_creation.input_tokens` | `cache_write_tokens` |
| **OTel GenAI** | `gen_ai.usage.reasoning.output_tokens` | `reasoning_tokens` |
| **OTel GenAI** | `gen_ai.input.messages` | Interned directly into **Merkle-DAG** (`context_dag_head`) |
| **OTel GenAI** | `gen_ai.tool.name`, `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result` | `tool_name`, content-addressed `tool_args_ref`, `tool_result_ref` |
| **MCP** | `mcp.method.name`, `mcp.resource.uri`, `mcp.session.id` | `kind = MCP`, `mcp_method`, `mcp_resource_uri`, `session_id` |
| **OpenInference** | `openinference.span.kind` | `kind` (`LLM`, `AGENT`, `TOOL`, `RETRIEVER`, `GUARDRAIL`, `EVALUATOR`, `CHAIN`) |
| **OpenInference** | `llm.model_name`, `llm.token_count.prompt`, `llm.token_count.completion` | `model`, `input_tokens`, `output_tokens` |
| **OpenInference** | `llm.input_messages.{i}.message.role`, `llm.input_messages.{i}.message.content` | Reconstructed & interned into **Merkle-DAG** |
| **OpenInference** | `input.value`, `output.value` | Content-addressed payload blobs & BM25/HNSW indexed |
| **TrajectDB Eval** | `trajectdb.experiment_id`, `trajectdb.dataset_item_id` | `experiment_id`, `dataset_item_id` |

All unmapped attributes are preserved intact in `span.attributes`, flattened into the inverted JSON-path index, and queryable via `attributes->'nested.key'`.

---

## Lossless Arbitrary-String `trace_id` / `span_id` Preservation

TrajectDB preserves non-canonical IDs — including **dashed UUIDs**, **ULIDs**, **FutureAGI `ObservationSpan.id`**, and **arbitrary OTLP string IDs** — losslessly across OTLP/HTTP, OTLP/gRPC, ClickHouse Native TCP, ClickHouse HTTP, and native JSON ingestion:

- **Zero Overhead for Canonical OTel Hex:** Canonical 16/32-character lowercase hex IDs incur **0 extra bytes** (no auxiliary raw-ID attribute is written).
- **Deterministic Indexing + Lossless Round-Trip:** Non-canonical IDs map deterministically to internal 128-bit `TraceId` / 64-bit `SpanId` values for Bloom/tree/shard indexing while preserving exact original string values via internal `__trajectdb_raw_trace_id`, `__trajectdb_raw_span_id`, and `__trajectdb_raw_parent_span_id` markers.
- **Anti-Spoof Stripping:** Client-supplied internal `__trajectdb_raw_*` attributes are automatically stripped during OTLP and JSON ingestion (and rejected up front on ClickHouse Native TCP `INSERT`) so callers can never spoof span/trace identity.
