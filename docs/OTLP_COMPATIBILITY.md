# OpenTelemetry (OTLP), GenAI, MCP & OpenInference Compatibility

TrajectDB natively exposes an **OpenTelemetry OTLP/HTTP** ingestion endpoint at:

<!-- illustrative -->
```text
POST /v1/traces
```

It accepts **both**:

1. `Content-Type: application/json` (`ExportTraceServiceRequest`, supporting both Base64 and Hex `traceId`/`spanId`/`parentSpanId`, and string or integer nanosecond timestamps).
2. `Content-Type: application/x-protobuf` (wire-decoded directly via TrajectDB's pure-Rust Protobuf decoder with zero external dependencies).

An optional OTLP/gRPC listener accepts the same `ExportTraceServiceRequest`. The [transport table](#transport) lists both listeners and their limits.

---

## Transport

TrajectDB accepts **traces only**. It does not implement OTLP logs or metrics, including `/v1/logs` and `/v1/metrics`. Prometheus `GET /metrics` is a separate monitoring endpoint.

| Transport | Destination | Format and limits |
| --- | --- | --- |
| [HTTP](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) | `POST /v1/traces` on the main listener, normally `127.0.0.1:4318` | `application/json` or `application/x-protobuf`. The server also accepts `application/octet-stream` as Protobuf. Up to 96 MiB on the wire and 64 MiB cumulative decompression with gzip, deflate or zstd. |
| [gRPC](https://github.com/future-agi/trajectdb/blob/main/src/server/grpc.rs) | Enable `--grpc-bind 127.0.0.1:4317`. Call `/opentelemetry.proto.collector.trace.v1.TraceService/Export`. | Protobuf only, identity or gzip, 32 MiB of buffered request DATA including framing and 64 MiB after gzip decoding. |

Send `Authorization: Bearer <key>` or `X-API-Key: <key>` as an HTTP header or lowercase gRPC metadata. Use a role with write access to `spans` and the correct tenant scope. Enable TLS for remote endpoints.

Both transports receive an `ExportTraceServiceRequest`. The [decoder](https://github.com/future-agi/trajectdb/blob/main/src/ingest/otlp.rs) limits a request to 1,000,000 spans and a span to 4,096 events and 4,096 links. Body limits may apply first. JSON supports hex or Base64 IDs and string or integer nanosecond timestamps. Binary Protobuf reads a 16-byte trace or 8-byte span field as a canonical ID and other UTF-8 values as text IDs (see [Not supported](#not-supported)).

### Acknowledgements and retries {#acknowledgements-and-retries}

- [HTTP](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) replies in the request's encoding. A JSON request gets JSON: on success a standalone server returns `{"partialSuccess":{},"acceptedSpans":N}`, and a [coordinator](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs) returns `{"accepted_spans":N,"partialSuccess":{}}`, or `{"partialSuccess":{}}` for a batch with no spans. An `application/x-protobuf` or `application/octet-stream` request gets an `application/x-protobuf` `ExportTraceServiceResponse` with no accepted count, empty on full success. Its error responses carry a protobuf `google.rpc.Status` instead of JSON.
- A standalone server reports no partial success over HTTP. It rejects the whole batch with 403 on a tenant write-policy violation. A coordinator splits a batch across shards. When some shards accept their spans and others fail, it returns 200 with the rejected count and an error message: `partialSuccess.rejectedSpans` and `partialSuccess.errorMessage` next to `accepted_spans` for JSON, or `partial_success.rejected_spans` and `partial_success.error_message` for Protobuf. When no shard accepts its spans, it returns an error status instead.
- [gRPC](https://github.com/future-agi/trajectdb/blob/main/src/server/grpc.rs) can accept valid spans from a mixed batch. Inspect `partial_success.rejected_spans` and `error_message` even on OK. If every span fails the per-span checks, the server returns an error status. Missing write privileges can reject the RPC before decoding.
- Avoid resending accepted spans after partial success. Correct rejected records. Back off on transient HTTP 429/503 or gRPC UNAVAILABLE and DEADLINE_EXCEEDED. A timed-out export can still have committed, so reconcile writes when delivery is uncertain. See the [gRPC status table](interfaces/pgwire-and-flight-sql.md#grpc-status-code-reference).

See [Collector recipes](guides/otel-recipes.md) to configure a local traces pipeline.

## Attribute Mapping Table

| Standard | Incoming Attribute | TrajectDB Native Field |
| :--- | :--- | :--- |
| **OTel GenAI** | `gen_ai.operation.name` | `operation_name` & inferred `kind` (`invoke_agent`, `chat`, `execute_tool`, `embeddings` → `EMBEDDING`) |
| **OTel GenAI** | `gen_ai.provider.name`, `gen_ai.system` | `provider` |
| **OTel GenAI** | `gen_ai.request.model`, `gen_ai.response.model` | `model` |
| **OTel GenAI** | `gen_ai.agent.name`, `gen_ai.agent.version` | `agent_name`, `agent_version` |
| **OTel** | `enduser.id`, `user.id` | `user_id` |
| **OTel** | `session.id` | `session_id`, `conversation_id` |
| **OTel resource** | `service.name` | Fallback for `agent_name` |
| **OTel resource** | `service.version` | Fallback for `agent_version` |
| **OTel GenAI** | `gen_ai.conversation.id` | `conversation_id`, `session_id` |
| **OTel GenAI** | `gen_ai.usage.input_tokens` | `input_tokens` *(total input, including cache reads and writes)* |
| **OTel GenAI** | `gen_ai.usage.output_tokens` | `output_tokens` |
| **OTel GenAI** | `gen_ai.usage.cache_read.input_tokens` | `cache_read_tokens` *(subset of `input_tokens` priced at the cache-read rate; never double-counted in cost calculation)* |
| **OTel GenAI** | `gen_ai.usage.cache_creation.input_tokens` | `cache_write_tokens` *(subset of `input_tokens` priced at the cache-write rate)* |
| **OTel GenAI** | `gen_ai.usage.reasoning.output_tokens` | `reasoning_tokens` |
| **OTel GenAI** | `gen_ai.input.messages` | Ordered `input_messages`, interned directly into **Merkle-DAG** (`context_dag_head`) locally; stored inline in `--stateless-s3`. Each message keeps its `parts` array; see [GenAI message parts](#genai-message-parts). |
| **OTel GenAI** | `gen_ai.tool.name`, `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result` | `tool_name`, content-addressed `tool_args_ref`, `tool_result_ref` |
| **MCP** | `mcp.method.name`, `mcp.resource.uri`, `mcp.session.id` | `kind = MCP`, `mcp_method`, `mcp_resource_uri`, `session_id` |
| **OpenInference** | `openinference.span.kind` | `kind` (`LLM`, `AGENT`, `TOOL`, `RETRIEVER`, `GUARDRAIL`, `EVALUATOR`, `CHAIN`) |
| **OpenInference** | `llm.model_name`, `llm.token_count.prompt`, `llm.token_count.completion` | `model`, `input_tokens`, `output_tokens` |
| **OpenInference** | `llm.input_messages.{i}.message.role`, `llm.input_messages.{i}.message.content` | Reconstructed `input_messages`, interned into **Merkle-DAG** locally; stored inline in `--stateless-s3` |
| **OpenInference** | `input.value`, `output.value` | For tools, fallback call arguments and result. `output.value` also supplies `output_text` |
| **OpenInference** | `tool.parameters` | Tool definition retained in `attributes`. Without call arguments, `tool_args` stays empty. |
| **Traceloop** | `traceloop.span.kind` | `workflow` and `task` → `CHAIN`, `agent` → `AGENT`, `tool` → `TOOL` |
| **Traceloop** | `traceloop.entity.name`, `traceloop.entity.input`, `traceloop.entity.output` | Fallback `tool_name`, `tool_args`, `tool_result` on tool spans |
| **Traceloop** | `traceloop.association.properties.user_id`, `traceloop.association.properties.session_id` | Fallback `user_id` and `session_id` after standard aliases, including integer aliases |
| **OpenLLMetry** | `llm.request.type` | `chat` and `completion` → `LLM`, `embedding` and `embeddings` → `EMBEDDING`, `rerank` → `RETRIEVER` |
| **OpenLLMetry** | `gen_ai.usage.cache_read_input_tokens`, `gen_ai.usage.cache_creation_input_tokens` | Fallback `cache_read_tokens` and `cache_write_tokens` after dotted OTel GenAI / OpenInference aliases (active on direct writes and Multi-Raft apply level 3; fed into automatic cost estimation) |
| **OpenLLMetry** | `gen_ai.prompt.{i}.role`, `gen_ai.prompt.{i}.content`, `gen_ai.completion.{i}.content` | Fallback `input_messages` and `output_text` |
| **TrajectDB Eval** | `trajectdb.experiment_id`, `trajectdb.dataset_item_id` | `experiment_id`, `dataset_item_id` |

When present, `gen_ai.input.messages` takes priority over indexed OpenInference messages. TrajectDB reads the available `llm.input_messages.{i}.message.*` indices from 0 through 4095 in numeric order. It skips gaps and defaults missing roles to `user` and missing content to an empty string. A tool-call-only or multipart message keeps its position. The nested fields stay in `attributes`.

OpenLLMetry indexed prompts and completions use the same index range and numeric ordering. Prompts are used when neither `gen_ai.input.messages` nor indexed OpenInference messages are present. Completions supply newline-separated nonempty content when no existing output string is available.

An explicit OpenInference, Future AGI or Langfuse kind takes precedence over Traceloop. TrajectDB checks `llm.request.type` after explicit kinds, MCP, tool, agent and recognized GenAI operations. Unrecognized request types fall through to model-based inference.

**Upgrade note:** `tool.parameters` no longer supplies `tool_args`. Tool spans stored before this change keep the tool definition in `tool_args` and `tool_args_ref`; existing rows are not rewritten.

**Upgrade note:** `gen_ai.operation.name` set to `embeddings` now infers kind `EMBEDDING`. Spans stored before this change keep the kind they were stored with, usually `LLM`; existing rows are not rewritten.

User, session and conversation IDs accept strings and signed 64-bit integers on both OTLP transports. For example, `user.id` with `{"intValue":"12345"}` sets `user_id` to the string `'12345'` and keeps the integer in `attributes`. Among standard aliases, the first string in priority order wins, even if empty. If there is no string, the first integer alias supplies its decimal spelling. Booleans and doubles (even `7.0`) are ignored as IDs. Traceloop associations supply IDs only when all standard aliases for that field are missing or unsupported. Other association keys such as `chat_id` remain in `attributes`.

**Upgrade note.** Existing spans retain their stored columns. `DELETE USER` did not reach historical spans identified solely by a Traceloop association. Review retained `attributes` for those IDs and purge the affected rows separately. Repeating the command alone will still miss those rows.

Project, organization and workspace aliases such as `fi.project.id` are promoted only when the canonical key (for example, `project_id`) is absent. Promotion prefers the first **nonempty** string, then the first integer.

Native span JSON accepts integers in `user_id` / `end_user_id`, `session_id` / `trace_session_id` and `conversation_id`. Native user and session aliases prefer nonempty trimmed strings. A missing or unsupported `conversation_id` falls back to the session ID; an explicit empty string stays empty. See the [upgrade notes on erasure and tenant scope](sql/statements-dml.md#engine-specific-delete-semantics).

All unmapped attributes are preserved intact in `span.attributes` and queryable via `attributes->'nested.key'`. At ingest the inverted JSON-path index holds at most 32 attribute keys per span: a serially prepared batch adds at most 16,384 paths in total, a batch of 128 or more spans prepared in parallel gets 8 to 32 keys per span, leaf values are cut to 256 bytes, indexing of a span stops after 4 KiB of path text, and stateless S3 mode adds no JSON-path entries at ingest. Rebuilding the index at open, WAL replay and replica apply index up to 64 keys per span.

### GenAI message parts {#genai-message-parts}

OTLP `gen_ai.input.messages`, sent as an array or a JSON string, and native span JSON `input_messages` accept the OTel GenAI `parts` array. When a message has no `content`, or `content` is `null`, TrajectDB projects its parts into the flat message fields:

- `text` parts: their `content` strings are concatenated, with no separator, into `content`.
- `tool_call` parts that have a `name`: added to `tool_calls` with `id`, `name` and `arguments`. Non-string arguments are stored as canonical JSON text.
- `tool_call_response` parts: the part `id` becomes `tool_call_id` unless the message already has one, and the part's `response` (or its `content` when it has no `response` key) is appended to `content`. Non-string values are written as compact JSON, and a `null` value adds no text.

Each entry in a message's `tool_calls` array accepts the flat `{id, name, arguments}` form as well as OpenAI's nested `function: {name, arguments}` and `custom: {name, input}` shapes (with top-level `id`), storing normalized `{id, name, arguments}` calls in `input_messages` (and skipping a `parts` `tool_call` whose `(id, name)` is already present in `tool_calls`). When native span JSON supplies an `input` or `input_text` value of 2,048 bytes or more, TrajectDB omits the duplicate `attributes["input"]` copy only when the parsed message array is complete and equals the stored `input_messages` or a stored message already holds that exact raw text as its `content`; mixed arrays (such as OpenAI Responses `function_call` / `function_call_output` items or plain strings), non-matching inputs, and messages carrying extra non-empty keys keep their raw text in `attributes["input"]` (treating `"attributes": {"input": null}` like missing). Because retaining raw `attributes["input"]` alongside parsed `input_messages` can make batches with large mixed inputs up to twice as large, such batches may hit request body size limits (HTTP 413) on a cluster. For rows sent directly to a server, ClickHouse HTTP `JSONEachRow` and `Native` bulk paths continue to keep `attributes["input"]`, except when an extension column of `spans` was renamed or cleared (through a coordinator, `JSONEachRow` uses the same span-JSON parsing rules and `expected_chat_input_level` negotiation).

**Upgrade note (nested tool calls and large mixed inputs):** Earlier releases ignored nested `function`/`custom` tool calls and omitted `attributes["input"]` for `input` arrays of 2,048 bytes or more once any message parsed. Stored rows are not rewritten. New messages with nested tool calls compute a new `context_dag_head` and do not share a Merkle prefix with older copies; an OTLP retry of such a span written before the upgrade is appended again. In Multi-Raft clusters, shard leaders activate this parsing and JSON-escape PII boundary matching at apply level 3 (`LEVEL_OPENAI_CHAT_INPUT`, keeping `v1.13.2` semantics at levels 1 and 2 during rolling upgrades). Coordinators cache each Multi-Raft shard's chat-input apply level (defaulting to legacy level-2 rules until a level-3 leader answers with its active level) and tag flagged batches with `expected_chat_input_level`; when a leader's active level crosses the level-3 boundary, it refuses the batch before appending to the log and the coordinator updates its cached level, reparses that shard's batch, and retries within the request deadline. On shards without Multi-Raft and with `--pii-redact`, upgrade shards before coordinators (see [upgrades](operations/upgrades.md#order)). Large incomplete inputs now retain raw JSON in `attributes["input"]`, which takes precedence in SQL `input_text` (matching small inputs).

Any string `content`, including `""`, is used as is, and the parts are not projected. Any other non-null `content`, such as an array or object, is stored as canonical JSON text, also without projecting the parts. Other part types, such as `uri`, `blob` or `reasoning`, are not projected. Every message keeps its full `parts` array, in the local Merkle DAG or inline in `--stateless-s3` mode, and hydrated `input_messages` return it. Projected text within one message has no separator. SQL `input_text` joins the non-empty read text of the messages with newlines, unless a string `input` attribute takes precedence. A message's read text is its `content`, projected or not, or, for an explicit empty `content` next to `parts`, the text of its parts as described below. The full `parts` array, including part types that are not projected, is included in the message's hashed bytes, so messages that differ only in a part get different `context_dag_head` values. A message without `parts` keeps the same bytes and head as before.

A message that sends `""` as `content` next to `parts` is outside the OTel GenAI message schema, which has no `content` field. TrajectDB stores and hashes it as sent, with the empty `content`, and computes its `context_dag_head` from those bytes. Reads use the text of its parts instead: SQL `input_text`, and the `content` of each `input_messages` entry returned by `GET /api/v1/traces/<id>`, hold the text that the projection rules above give for those parts. `GET /api/v1/traces/<id>/spans` returns the messages as stored, because shard rebalancing copies spans through it. SQL evaluated while a Multi-Raft replica applies a log entry reads `input_text` from the stored empty `content`, so every replica computes the same result whatever its build.

SQL `input_text` joins each message's nonempty read text with newlines, unless the span has a string `attributes.input`, which takes precedence. The read text is the message's `content`, or, for an explicit empty `content` next to `parts`, the text of its parts as described above. Media and reasoning parts add no text, so two messages with the same visible text can still have different heads. Do not rely on a derived text column to show the full source message. With `--pii-redact`, [redaction](operations/production-deployment.md#span-redaction) also covers every part. When a message's `content` was projected from its parts, the content is rebuilt from the redacted parts. See the [projection and redaction tests](https://github.com/future-agi/trajectdb/blob/main/tests/otlp_ingest.rs).

**Upgrade note:** Earlier releases dropped `parts`, so parts-only messages were stored with empty text and shared one head per role sequence. Messages stored before the upgrade are not rewritten, and TrajectDB does not re-parse the `gen_ai.input.messages` attribute it retained for those spans, so their text and `context_dag_head` do not change. Only spans ingested after the upgrade get parts-aware messages and heads. To derive parts-aware heads for older spans, re-ingest the retained source messages after checking your [duplicate policy](getting-started/concepts.md#duplicates-and-retries). A message with `parts` no longer shares a prefix with the same message stored before the upgrade. In a cluster, upgrade every shard replica, coordinator, reader and compactor before clients send `parts` or a rebalance moves them; see the [compatibility matrix](operations/production-deployment.md#compatibility-matrix). A Multi-Raft shard stores span batches without `parts`, with the projected text, until its group activates [`span_parts_v1`](operations/upgrades.md#replicated-entry-features). That happens at the first span batch with `parts` after every replica of the shard runs this release, unless `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE` is set. Spans stored before activation keep their flat messages and heads. With `--stateless-s3`, the parts travel inline with each span. An older reader ignores them and an older compactor can drop them, so upgrade readers and compactors before writers; see the [write path](architecture/engine-internals.md#write-path). Rust code that builds a `ChatMessage` or `RehydratedTurn` with a struct literal must now set `parts: None` for a message without parts. `ChatMessage::new` still creates a message without parts.

### Span cost estimation

For OTLP and native JSON spans, automatic cost estimation preserves a nonzero `cost_usd`. When estimating a missing or zero cost, it charges the regular input rate on `input_tokens - cache_read_tokens - cache_write_tokens` and bills reads and writes separately at their respective rates. This matches OpenTelemetry GenAI and OpenLLMetry prompt-caching conventions (checked against `traceloop/openllmetry` commit `9d60de0901b8`: `opentelemetry-semantic-conventions-ai` `0.5.2` `opentelemetry/semconv_ai/__init__.py` lines 213-214 and `MIGRATION.md` lines 104-105; `opentelemetry-instrumentation-anthropic` `0.64.2` `opentelemetry/instrumentation/anthropic/__init__.py` lines 229-237, 296-309, and 345-353, which set `gen_ai.usage.input_tokens = prompt_tokens + cache_read_tokens + cache_creation_tokens`; and OpenAI-compatible instrumentations such as `opentelemetry-instrumentation-groq` `span_utils.py` lines 192-203 and 226-239, whose `prompt_tokens` include `cached_tokens`).

If the two cache counts together exceed `input_tokens`, the estimator treats `input_tokens` as uncached input and charges for both cache counts in addition. If a custom exporter reports uncached input separately without adding cached tokens into `gen_ai.usage.input_tokens`, add both cache counts to `input_tokens` before sending: the estimator cannot detect that convention when the cache counts fit within the reported input.

**Upgrade note:** The corrected calculation applies only to new estimates. Previously stored `cost_usd` values are not recalculated, so historical totals can still include the extra regular input charge for cache writes.

**Built-in per-model list rates (USD per 1M tokens, input / cached input / output):**

For Anthropic Claude, OpenAI GPT/o-series, and Google Gemini models, common router and cloud prefixes (`openai/`, `anthropic/`, `google/`, `us.anthropic.`, `eu.anthropic.`, `apac.anthropic.`, `us-gov.anthropic.`, `jp.anthropic.`, `au.anthropic.`, `global.anthropic.`, etc.) and snapshot/revision suffixes (`-2025-04-14`, `-20250514`, `-001`, `-v1:0`, `-preview...`, `-latest`, `@...`, `:0`) are normalized before exact model matching; unrecognized versions or tiers in those families are left unestimated (`0.0`) rather than falling back to an older family rate. Open-weight families (`deepseek-r1`, `deepseek`, `llama`, `qwen`, `mistral`) continue to use substring family rates. Rates follow published vendor standard text pricing:

| Model / family | Matching | Input | Cached input | Output |
| :--- | :--- | ---: | ---: | ---: |
| `claude-opus-4-5`, `claude-opus-4-6` | Exact / snapshot | $5.00 | $0.50 | $25.00 |
| `claude-opus-4`, `claude-opus-4-1` | Exact / snapshot | $15.00 | $1.50 | $75.00 |
| `claude-sonnet-4` / `4-5` / `4-6` / `3-7` / `3-5` | Exact / snapshot | $3.00 | $0.30 | $15.00 |
| `claude-haiku-5-5` | Exact / snapshot | $0.10 | $0.01 | $0.50 |
| `claude-haiku-4-5` | Exact / snapshot | $1.00 | $0.10 | $5.00 |
| `claude-3-5-haiku` | Exact / snapshot | $0.80 | $0.08 | $4.00 |
| `claude-3-haiku` | Exact / snapshot | $0.25 | $0.025 | $1.25 |
| `gpt-5`, `gpt-5.1` | Exact / snapshot | $1.25 | $0.125 | $10.00 |
| `gpt-5-mini` | Exact / snapshot | $0.25 | $0.025 | $2.00 |
| `gpt-5-nano` | Exact / snapshot | $0.05 | $0.005 | $0.40 |
| `gpt-4.1` | Exact / snapshot | $2.00 | $0.50 | $8.00 |
| `gpt-4.1-mini` | Exact / snapshot | $0.40 | $0.10 | $1.60 |
| `gpt-4.1-nano` | Exact / snapshot | $0.10 | $0.025 | $0.40 |
| `gpt-4o` | Exact / snapshot | $2.50 | $1.25 | $10.00 |
| `gpt-4o-mini` | Exact / snapshot | $0.15 | $0.075 | $0.60 |
| `o3` | Exact / snapshot | $2.00 | $0.50 | $8.00 |
| `o1` | Exact / snapshot | $15.00 | $7.50 | $60.00 |
| `o3-mini`, `o4-mini`, `o1-mini` | Exact / snapshot | $1.10 | $0.55 | $4.40 |
| `gemini-2.5-flash` | Exact / snapshot | $0.30 | $0.03 | $2.50 |
| `gemini-2.5-flash-lite` | Exact / snapshot | $0.10 | $0.01 | $0.40 |
| `gemini-2.0-flash` | Exact / snapshot | $0.10 | $0.025 | $0.40 |
| `gemini-2.0-flash-lite`, `gemini-1.5-flash` | Exact / snapshot | $0.075 | $0.01875 | $0.30 |
| `gemini-2.5-pro`, `gemini-1.5-pro` | Exact / snapshot | $1.25 | $0.3125 | $10.00 |
| `deepseek-r1` | Substring family | $0.55 | $0.14 | $2.19 |
| `deepseek` (other) | Substring family | $0.27 | $0.07 | $1.10 |
| `llama`, `qwen`, `mistral` | Substring family | $0.20 | $0.10 | $0.60 |

**Upgrade note:** `gpt-4.1`, `gpt-4.1-mini`, `gpt-4.1-nano`, `gpt-5`, `gpt-5-mini`, `gpt-5-nano`, `o3`, `o1`, `claude-opus-4-5`, `claude-opus-4-6`, `claude-haiku-4-5`, `claude-haiku-5-5`, `claude-3-haiku`, `gemini-2.5-flash`, `gemini-2.5-flash-lite`, `gemini-2.0-flash`, `gemini-2.0-flash-lite`, and `gemini-1.5-flash` (including dated/revision and provider-prefixed names) are now estimated at their individual list rates, and unlisted Claude/GPT/o-series/Gemini versions, variants, or tiers (such as `claude-opus-4-7`, `gpt-5.9`, `o3-pro`, `gemini-3-flash`, `gpt-4o-search-preview`, `gpt-4o-audio-preview`, `chatgpt-4o-latest`, and `gemini-2.5-pro-exp-*`) are left unestimated (`0.0`). Previously stored `cost_usd` values are not recalculated. In Multi-Raft shards, the updated per-model pricing table activates at apply level 2 (`LEVEL_PER_MODEL_PRICING`); entries stamped at apply level 1 continue using the previous level-1 pricing table (`estimate_cost_usd_v1`).

In Multi-Raft, each replica calculates `cost_usd` itself when it applies a typed span batch or replays a replicated HTTP write with automatic estimation enabled and no nonzero cost supplied. A release that changes the pricing rules, such as the two changes above, changes only these automatic estimates. An explicit nonzero cost is preserved. The upgrade does not recalculate estimates a replica has already applied. During a rolling upgrade, replicas with different pricing rules can therefore store different values for the same span.

Pause writes that rely on automatic estimates. Before upgrading the first replica, check `GET /raft/status` on every voting replica of each group and wait for each `last_applied` to reach the leader's `commit_index` with `apply_error_count` 0. Resume those writes after all replicas use the same pricing rules. See [rolling upgrades and rollback](operations/production-deployment.md#rolling-upgrades-and-rollback).

`PROVE TRACE` commits each span's stored cost to the trace's leaf hash. A difference in one span changes the tenant's root and can affect proofs for other traces in that tenant. Shard digests compared during a rebalance also include `cost_usd`. If versions overlapped, reconcile stored costs before comparing proofs or rebalancing shards.

---

## Lossless Arbitrary-String `trace_id` / `span_id` Preservation

TrajectDB preserves non-canonical IDs — including **dashed UUIDs**, **ULIDs**, **FutureAGI `ObservationSpan.id`**, and **arbitrary OTLP string IDs** — losslessly across OTLP/HTTP, OTLP/gRPC, ClickHouse Native TCP, ClickHouse HTTP, and native JSON ingestion (see the Protobuf ID length rule under [Not supported](#not-supported)):

- **Zero Overhead for Canonical OTel Hex:** Canonical 16/32-character lowercase hex IDs incur **0 extra bytes** (no auxiliary raw-ID attribute is written).
- **Deterministic Indexing + Lossless Round-Trip:** Non-canonical IDs map deterministically to internal 128-bit `TraceId` / 64-bit `SpanId` values for Bloom/tree/shard indexing while preserving exact original string values via internal `__trajectdb_raw_trace_id`, `__trajectdb_raw_span_id`, and `__trajectdb_raw_parent_span_id` markers.
- **Anti-Spoof Stripping:** Client-supplied internal `__trajectdb_raw_*` attributes are automatically stripped during OTLP and JSON ingestion (and rejected up front on ClickHouse Native TCP `INSERT`) so callers can never spoof span/trace identity.

## Limits

The [transport caps](#transport) and decoder limits apply together. Size batches using compressed and decoded sizes.

Span start and end times are unsigned 64-bit Unix nanoseconds. OTLP defines `start_time_unix_nano` and `end_time_unix_nano` as `fixed64` in the trace proto, so a span cannot start before 1970-01-01 UTC. An OTLP start time of 0 is treated as unset and replaced by the ingest time. Native span ingest (`POST /api/v1/spans`) rejects a negative or pre-1970 start or end time with HTTP 400 and stores no span from that request; there, only `start_ns` of 0 means unset. See [time ranges](reference/limits.md#time-ranges).

## Not supported

There is no OTLP log or metric export service. Protobuf trace and span IDs use byte fields: the [decoder](https://github.com/future-agi/trajectdb/blob/main/src/ingest/otlp.rs) reads a field of exactly 16 bytes (trace) or 8 bytes (span) as a canonical binary ID and treats any other UTF-8 value as a text ID. It strips surrounding whitespace from a text ID before preserving it, and it ignores a value of another length that is not valid UTF-8. Send a text ID of exactly that length through a string-capable input such as JSON.
