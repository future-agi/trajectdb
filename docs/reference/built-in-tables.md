# Built-In Tables Reference

TrajectDB ships with purpose-built, deeply indexed built-in tables for LLM/AI agent observability, evaluations, cognitive memory, voice AI, robotics, and schema discovery — **all** freely joinable with any user-defined custom table (`CREATE TABLE ...`) and **extensible online** via `ALTER TABLE spans|scores ADD/RENAME/MODIFY/CLEAR/DROP COLUMN`.

---

## Built-In Table Catalog & ClickHouse Drop-In Aliases

| Canonical Table | Storage Engine | Built-In Drop-In Aliases | Primary Purpose |
| :--- | :--- | :--- | :--- |
| **`spans`** | `NATIVE_COLUMNAR` (`.tseg` + `SA02` + `TIX2` FST + `.tdv`) | `observations`, `tracer_observation_span`, `tracer_observation_span_v2` | Individual LLM, Tool, MCP, Agent, Retriever, Guardrail & Robotics spans |
| **`traces`** | `NATIVE_ROLLUP` | `tracer_trace` | Trace trees with critical path, depth, anomaly detection & joined eval scores |
| **`scores`** | `NATIVE_LSM` (`.tsst`) | `eval_results`, `tracer_eval_logger`, `tracer_eval_logger_v2`, `model_hub_score` | Mutable late-arriving evaluation scores & automated grades (LWW) |
| **`annotations`** | `NATIVE_LSM` (`.tsst`) | Shares LSM overlay with `scores` | Human & automated annotations linked to traces/spans |
| **`conversations`** | `NATIVE_ROLLUP` | `sessions`, `trace_sessions` | Multi-turn conversation/session cost, token, latency & quality rollups |
| **`users`** | `NATIVE_ROLLUP` | `end_users` | Per-user spend, conversation count, trace count, pass rate & avg score |
| **`experiments`** | `NATIVE_LSM` | `dataset_runs` | Registered evaluation experiments, dataset versions & model baselines |
| **`attribute_catalog`** | `NATIVE_SHREDDED` | `observed_attribute_keys`, `property_definition_catalog` | Live catalog of all shredded `SA02` span attribute keys & min/max stats |
| **`trajectories`** | `NATIVE_TRAJECTORY` (`DIFF TRAJECTORY`, Merkle DAG) | Queried via `traces`/`spans` + ATQL trajectory operators | Multi-step prefix-deduplicated agent trajectories & RLVR/DPO rollouts |
| **`memories`** | `NATIVE_MEMORY` | — | Cognitive agent memory tiers (working, episodic, semantic, procedural) |
| **`voice_sessions`** / **`voice_turns`** | `NATIVE_VOICE` | — | LiveKit & WebRTC voice latency waterfalls (`VAD→STT→LLM→TTS→V2V`) & barge-in |
| **`sensor_frames`** | `NATIVE_ROBOTICS` | — | LeRobot v3 / DROID multi-DoF joint kinematics, VLA latency & reward streams |

!!! note "Built-In `CREATE TABLE IF NOT EXISTS` Migration Compatibility"
    Running an existing ClickHouse migration containing `CREATE TABLE IF NOT EXISTS spans (...)` or `CREATE TABLE IF NOT EXISTS scores (...)` succeeds idempotently and automatically registers any non-core extra columns as persisted `BuiltinColumnExtension`s. Running `CREATE TABLE spans (...)` *without* `IF NOT EXISTS` is rejected to protect the built-in table.

---

## 1. `spans`

The primary columnar telemetry table. Backed by immutable `.tseg` segments, `SA02` typed attribute shredding (supporting 2,000+ distinct attribute keys per tenant with min/max zone maps), `TIX2` Unicode case-folded FST full-text index (`SEARCH_TEXT`), `.tdv` Roaring deletion vectors, and tenant-isolated `SpanLwwKey` LWW deduplication.

### Core Columns (`DESCRIBE spans`)

| Column | Type | Description |
| :--- | :--- | :--- |
| `trace_id` | `String` | Trace identifier (canonical 32-char OTel hex OR lossless arbitrary string/UUID/ULID) |
| `span_id` | `String` | Span identifier (canonical 16-char OTel hex OR lossless arbitrary string/UUID/ULID) |
| `parent_span_id` | `Nullable(String)` | Parent span ID (`NULL` for root spans) |
| `user_id` | `String` | End-user identifier |
| `session_id` | `String` | Session identifier |
| `conversation_id` | `String` | Multi-turn conversation identifier |
| `project_id` | `String` | Multi-tenant project / primary tenant isolation scope |
| `org_id` | `String` | Organization identifier |
| `workspace_id` | `String` | Workspace identifier |
| `environment` | `String` | Deployment environment (e.g. `prod`, `staging`, `eval`) |
| `prompt_name` | `String` | Prompt template name |
| `prompt_version` | `String` | Prompt template version |
| `trace_name` | `String` | Root trace display name |
| `agent_name` | `String` | Agent identifier (e.g. `coding-agent`, `support-router`) |
| `name` | `String` | Span operation display name (e.g. `classify_ticket`, `run_pytest`) |
| `kind` | `LowCardinality(String)` | `AGENT`, `LLM`, `TOOL`, `MCP`, `RETRIEVER`, `EMBEDDING`, `GUARDRAIL`, `EVALUATOR`, `CHAIN`, `HANDOFF`, `CHECKPOINT`, `CUSTOM` |
| `provider` | `LowCardinality(String)` | Model provider (`anthropic`, `openai`, `google`, `bedrock`, `vllm`, ...) |
| `model` | `LowCardinality(String)` | Model identifier (`claude-sonnet-4`, `gpt-4.1`, `gemini-2.5-pro`, ...) |
| `tool_name` | `String` | Invoked tool name (`bash`, `sql_query`, `stripe_invoices`, ...) |
| `status` | `LowCardinality(String)` | `UNSET`, `OK`, or `ERROR` |
| `start_time` | `DateTime64(9)` | Span start timestamp (nanosecond precision) |
| `end_time` | `DateTime64(9)` | Span end timestamp (nanosecond precision) |
| `start_ns` | `Int64` | Unix epoch start timestamp in nanoseconds |
| `end_ns` | `Int64` | Unix epoch end timestamp in nanoseconds |
| `duration_ns` | `UInt64` | Computed span duration (`end_ns - start_ns`) |
| `duration_ms` | `Float64` | Computed span duration in milliseconds |
| `ttft_ms` | `Float64` | Time-to-first-token latency in milliseconds |
| `input_tokens` | `UInt64` | Input/prompt token count |
| `output_tokens` | `UInt64` | Output/completion token count |
| `total_tokens` | `UInt64` | Total tokens (`input_tokens + output_tokens`) |
| `cost_usd` | `Float64` | Computed span cost in USD |
| `attributes` | `Map(String, String)` | Arbitrary key-value attributes (shredded into `SA02`; query via `attributes->'key'`) |

### Additional Queryable Telemetry Columns on `spans`

These first-class span fields are also directly selectable in SQL queries:

| Column | Type | Description |
| :--- | :--- | :--- |
| `agent_version` | `String` | Version/git SHA of the agent binary or graph |
| `generation_id` | `String` | Generation/candidate identifier for multi-sample rollouts |
| `rollout_group_id` | `String` | RLVR / GRPO rollout group identifier |
| `embodiment_id` | `String` | Physical robot / simulator embodiment identifier |
| `operation_name` | `String` | OpenTelemetry `gen_ai.operation.name` (`chat`, `execute_tool`, ...) |
| `status_message` | `String` | Error or status detail message |
| `finish_reason` | `String` | Model stop reason (`stop`, `tool_calls`, `length`, `content_filter`) |
| `cache_read_tokens` | `UInt64` | Prompt-cache hit tokens |
| `reasoning_tokens` | `UInt64` | Chain-of-thought / reasoning tokens |
| `step_index` | `UInt32` | Zero-based step ordinal within the agent trajectory |
| `mcp_method` | `String` | Model Context Protocol RPC method (`tools/call`, `resources/read`, ...) |
| `output_text` | `String` | Full model completion text (indexed by `TIX2` FST for `SEARCH_TEXT`) |
| `tool_args` | `String` | Serialized tool invocation arguments (indexed by `TIX2` FST) |
| `tool_result` | `String` | Serialized tool output payload (indexed by `TIX2` FST) |
| `experiment_id` | `String` | Linked evaluation experiment ID |
| `dataset_item_id` | `String` | Linked benchmark/dataset item ID |
| `guardrail_triggered` | `Nullable(Bool)` | Promoted guardrail trigger flag (if set in `attributes`) |
| `guardrail_policy` | `Nullable(String)` | Triggered guardrail policy name |
| `cache_hit` | `Nullable(Bool)` | Semantic or prompt cache hit indicator |
| `fallback_used` | `Nullable(Bool)` | Model fallback routing indicator |

---

## 2. `traces`

Virtual trace-level rollup reconstructed from `spans` + `scores` with automatic DAG tree construction, critical-path calculation, and anomaly detection.

| Column | Type | Description |
| :--- | :--- | :--- |
| `trace_id` | `String` | Lossless trace identifier |
| `name` | `String` | Root span name |
| `user_id` | `String` | End-user identifier |
| `conversation_id` | `String` | Conversation identifier (falls back to `session_id`) |
| `session_id` | `String` | Session alias for `conversation_id` |
| `agent_name` | `String` | Primary agent name |
| `model` | `String` | Primary LLM model |
| `experiment_id` | `String` | Linked experiment identifier |
| `generation_id` | `String` | Linked generation identifier |
| `dataset_item_id` | `String` | Linked dataset item identifier |
| `start_ns` | `Int64` | Earliest `start_ns` across spans in the trace |
| `end_ns` | `Int64` | Latest `end_ns` across spans in the trace |
| `span_count` | `UInt64` | Total spans in the trace tree |
| `max_depth` | `UInt64` | Maximum parent-child nesting depth |
| `duration_ms` | `Float64` | End-to-end wall-clock duration in milliseconds |
| `critical_path_ms` | `Float64` | Longest serial dependency path through the span DAG |
| `input_tokens` | `UInt64` | Sum of `input_tokens` across trace spans |
| `output_tokens` | `UInt64` | Sum of `output_tokens` across trace spans |
| `cache_read_tokens` | `UInt64` | Sum of `cache_read_tokens` across trace spans |
| `total_tokens` | `UInt64` | `input_tokens + output_tokens` |
| `cost_usd` | `Float64` | Total USD cost across all spans in the trace |
| `error_count` | `UInt64` | Count of spans with `status = 'ERROR'` |
| `status` | `LowCardinality(String)` | `'ERROR'` if `error_count > 0`, otherwise `'OK'` |
| `anomalies` | `String` | Comma-separated detected trace anomalies (e.g. tool loops, orphaned spans, latency spikes) |
| `attributes` | `Map(String, String)` | Merged public attributes across trace spans |
| `scores.<name>` | `Float64` | Dynamically projected numeric score columns from Eval LSM |
| `scores.<name>_pass` | `Bool` | Dynamically projected pass/fail flags from Eval LSM |

---

## 3. `scores` & `annotations`

Backed by the mutable **Eval LSM (`.tsst`)** so late-arriving LLM-as-a-judge grades, RLVR verifiers, and human annotations can be appended or updated hours or days after a trace finishes without rewriting immutable `.tseg` span segments. Tenant-isolated via `EvalScoreLwwKey(tenant_scope, trace_id, span_id, raw_span_id, name, score_id)`.

| Column | Type | Description |
| :--- | :--- | :--- |
| `score_id` | `String` | Unique score/annotation identifier |
| `trace_id` | `String` | Target trace ID |
| `span_id` | `Nullable(String)` | Target span ID (`NULL` for trace-level scores) |
| `name` | `String` | Metric/rubric name (e.g. `faithfulness`, `correctness`, `hallucination`, `human_review`) |
| `value_num` | `Float64` | Numeric score value (e.g. `0.0..=1.0` or `1..=5`) |
| `value_bool` | `Bool` | Boolean pass/fail grade |
| `value_cat` | `String` | Categorical label (e.g. `'good'`, `'unsafe'`, `'hallucinated'`) |
| `pass` | `Bool` | Effective boolean pass verdict |
| `source` | `LowCardinality(String)` | `HUMAN`, `LLM_JUDGE`, `PROGRAMMATIC`, `RLVR`, `GUARDRAIL`, `API` |
| `experiment_id` | `String` | Linked evaluation experiment ID |
| `dataset_item_id` | `String` | Linked dataset item ID |
| `rationale` | `String` | Judge explanation, reviewer comment, or structured justification |
| `created_ns` | `Int64` | Creation timestamp in Unix nanoseconds |

---

## 4. `conversations` (Alias: `sessions`, `trace_sessions`)

Multi-turn session-level rollup automatically grouping traces by `conversation_id` / `session_id`:

| Column | Type | Description |
| :--- | :--- | :--- |
| `conversation_id` | `String` | Unique conversation identifier |
| `session_id` | `String` | Alias for `conversation_id` |
| `user_id` | `String` | Associated end-user ID |
| `start_ns` | `Int64` | Earliest span timestamp in the conversation |
| `end_ns` | `Int64` | Latest span timestamp in the conversation |
| `trace_count` | `UInt64` | Number of turns/traces in the conversation |
| `span_count` | `UInt64` | Total spans across all turns |
| `duration_ms` | `Float64` | Total wall-clock span of the conversation (`(end_ns - start_ns) / 1e6`) |
| `total_tokens` | `UInt64` | Sum of input + output tokens across all turns |
| `cost_usd` | `Float64` | Total USD cost across all turns |
| `avg_score` | `Nullable(Float64)` | Mean numeric evaluation score across traces in the conversation |

---

## 5. `users` (Alias: `end_users`)

Per-user rollup for unit-economics, abuse detection, and customer-facing analytics:

| Column | Type | Description |
| :--- | :--- | :--- |
| `user_id` | `String` | End-user identifier |
| `conversation_count` | `UInt64` | Distinct conversations for this user |
| `trace_count` | `UInt64` | Distinct traces for this user |
| `span_count` | `UInt64` | Total spans executed for this user |
| `total_cost_usd` | `Float64` | Cumulative USD spend for this user |
| `pass_rate` | `Float64` | Fraction (`0.0..=1.0`) of evaluated traces that passed |
| `avg_score` | `Float64` | Mean numeric evaluation score for this user |

---

## 6. `experiments` (Alias: `dataset_runs`)

Tracks offline and online evaluation runs comparing prompts, models, and agent versions:

| Column | Type | Description |
| :--- | :--- | :--- |
| `experiment_id` | `String` | Unique experiment identifier |
| `name` | `String` | Human-readable experiment name |
| `dataset_name` | `String` | Evaluation dataset name |
| `dataset_version` | `UInt64` | Immutable dataset version ordinal |
| `agent_name` | `String` | Evaluated agent name |
| `agent_version` | `String` | Evaluated agent/commit version |
| `model` | `LowCardinality(String)` | Model under evaluation |

---

## 7. `attribute_catalog`

Live metadata catalog of every shredded attribute key observed across `.tseg` `SA02` subcolumns — ideal for powering filter builders and UI autocomplete:

| Column | Type | Description |
| :--- | :--- | :--- |
| `attr_key` | `String` | Flattened attribute key (e.g. `customer.tier`, `gen_ai.system`, `routing.confidence`) |
| `value_type` | `LowCardinality(String)` | Observed shredded type (`STRING`, `FLOAT64`, `INT64`, `BOOL`) |
| `segment_count` | `UInt64` | Number of `.tseg` segments containing this attribute |
| `non_null_rows` | `UInt64` | Total spans carrying a non-null value for this key |
| `min_num` | `Float64` | Global minimum numeric value (for numeric attributes) |
| `max_num` | `Float64` | Global maximum numeric value (for numeric attributes) |

---

## 8. `trajectories` & `memories`

### `trajectories` (Multi-Step Agent Rollouts)

TrajectDB models agent trajectories as ordered trace trees linked to content-addressed Merkle-DAG message prefixes (`context_dag_head`, `context_depth`), evaluation outcomes (`scores`), and RLVR reward signals (`rl_signals`). Query trajectories via `spans`/`traces`, compare runs with ATQL `DIFF TRAJECTORY '<trace_a>' '<trace_b>'`, or export DPO/GRPO datasets. See [ATQL & AI Trajectory Queries](../sql/atql-and-ai-queries.md).

### `memories` (Cognitive Agent Memory)

| Column | Type | Description |
| :--- | :--- | :--- |
| `memory_id` | `String` | Unique memory record ID |
| `tier` | `LowCardinality(String)` | `WORKING`, `EPISODIC`, `SEMANTIC`, or `PROCEDURAL` |
| `user_id` | `String` | Owner user ID |
| `agent_name` | `String` | Owning agent name |
| `conversation_id` | `String` | Originating conversation ID |
| `confidence` | `Float64` | Confidence weight (`0.0..=1.0`) |
| `salience` | `Float64` | Retrieval salience score (`0.0..=1.0`) |
| `valid_from_ns` | `Int64` | Bi-temporal validity start timestamp (ns) |
| `active` | `Bool` | Whether the memory is currently active (not superseded/decayed) |
| `content` | `String` | Memory text content |

---

## 9. Online Schema Extensions on `spans` & `scores` (`ALTER TABLE`)

Unlike rigid observability stores where adding a custom first-class column requires re-indexing or migrating to a separate table, TrajectDB supports **zero-rewrite online `ALTER TABLE`** directly on `spans` and `scores` (persisted atomically in `builtin_schema_extensions.json`, replicated via Multi-Raft `ExecuteDdl`, and synced to Stateless S3):

```sql
-- 1. Add strongly-typed first-class columns to built-in spans and scores
ALTER TABLE spans
    ADD COLUMN IF NOT EXISTS customer_region LowCardinality(String) DEFAULT 'us-east-1',
    ADD COLUMN IF NOT EXISTS billing_cost_cents Int64 DEFAULT 0,
    ADD COLUMN IF NOT EXISTS metadata_json JSON;

ALTER TABLE scores
    ADD COLUMN IF NOT EXISTS reviewer_team LowCardinality(String) DEFAULT 'qa-core';

-- 2. Rename a column in O(1) — preserves stable attr_key so historical spans stay readable!
ALTER TABLE spans RENAME COLUMN customer_region TO region;

-- 3. Widen/change column type or default (lazy coercion on read)
ALTER TABLE spans MODIFY COLUMN billing_cost_cents Float64 DEFAULT 0.0;

-- 4. Clear historical values prior to now() (records cleared_before_ns watermark)
ALTER TABLE spans CLEAR COLUMN metadata_json;

-- 5. Remove an extension column (core built-in columns are protected from DROP/RENAME)
ALTER TABLE spans DROP COLUMN IF EXISTS metadata_json;

-- 6. Verify live schema (also dynamically reflected over ClickHouse Native TCP :9000 INSERT!)
DESCRIBE spans;
```

!!! info "Core Column Protection"
    Core built-in columns (`trace_id`, `span_id`, `start_ns`, `cost_usd`, etc.) cannot be dropped or renamed, guaranteeing SDK, OTLP, and rollup compatibility. Extension columns enforce full RBAC (`can_write` / admin + table grants) and are automatically captured in atomic BLAKE3 `BACKUP`/`RESTORE`.

---

## Related Documentation

- [Data Types Reference](data-types.md) — All 28+ SQL & ClickHouse types
- [Table Engines & Storage](table-engines.md) — Custom `.ctseg` tables, MergeTree engines & LWW semantics
- [System Tables Reference](system-tables.md) — Introspect all built-in and custom tables via `system.*`
- [OTLP & OpenInference Compatibility](../OTLP_COMPATIBILITY.md) — Automatic `gen_ai.*`, `mcp.*`, and `fi.*` attribute promotion
