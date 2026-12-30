# ATQL & AI Trajectory Queries

Beyond ANSI PostgreSQL and ClickHouse SQL, TrajectDB natively embeds **Agent Trajectory Query Language (ATQL)** — first-class SQL predicates, rollups, and diagnostic statements engineered for multi-step LLM/AI agents, prompt-cache debugging, full-text + vector retrieval, evaluation & RLVR mining, bi-temporal cognitive memory, voice agents, and embodied robotics.

Run these examples in order against a disposable loopback server. The shell blocks use `TDB_URL` when set.

### Sample traces

Load two synthetic traces so the comparison and replay have data. Each request below uses a local unauthenticated server only.

<!-- test -->
```bash
url="${TDB_URL:-http://127.0.0.1:4318}"
curl -fsS "$url/api/v1/spans/batch" -H 'Content-Type: application/json' -d '{
  "spans": [
    {"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"1111111111111111","project_id":"acme_prod","name":"answer","model":"sample","kind":"LLM","status":"OK","step_index":1,"output_text":"done"},
    {"trace_id":"9c11aa22bb33cc44dd55ee66ff778899","span_id":"2222222222222222","project_id":"acme_prod","name":"answer","model":"sample","kind":"LLM","status":"ERROR","step_index":1,"output_text":"timeout"}
  ]
}'
```

---

## 1. Trace Trees, Parent-Child Spans & Execution Forensics

Every agent execution is recorded as a hierarchy of spans linked by `trace_id`, `span_id`, `parent_span_id`, and `step_index`.

### Inspecting a Single Trace (`SHOW TREE`, `SHOW TIMELINE`, `SYNC MULTIMODAL`)

| Statement | Return Columns / Output | Purpose |
| :--- | :--- | :--- |
| **`SHOW TREE '<trace_id>';`** | Rendered call-tree hierarchy | Prints parent-child LLM, tool, MCP, retriever, and guardrail spans with durations, tokens, and status. |
| **`SHOW TIMELINE '<trace_id>';`** | Unified chronological timeline | Interleaves spans with computer-use GUI clicks, screenshots, audio turns, and robotics frames. |
| **`SYNC MULTIMODAL '<trace_id>' [FROM <start_ms>] [TO <end_ms>];`** | `offset_ms`, `end_offset_ms`, `modality`, `entity_id`, `summary` | Aligns all modalities within a millisecond window relative to trace start. |
| **`DIFF TRAJECTORIES '<trace_a>' VS '<trace_b>';`** | `op`, `step_a`, `step_b`, `label_a`, `label_b`, `detail` | Computes Longest Common Subsequence (LCS) step-by-step divergence between two agent runs (e.g., passing vs. failing trajectory). |
| **`REPLAY '<trace_id>' FROM STEP <n>;`** | `checkpoint_id`, `step`, `reconstructed_msgs`, `remaining_cassettes`, `fork_trace_id` | Reconstructs exact message history from the Merkle-DAG up to step `n` and captures tool playback cassettes for deterministic forked replay. |

<!-- test -->
```sql
-- Inspect full parent-child span tree and unified multimodal timeline
SHOW TREE '4bf92f3577b34da6a3ce929d0e0e4736';
SHOW TIMELINE '4bf92f3577b34da6a3ce929d0e0e4736';
SYNC MULTIMODAL '4bf92f3577b34da6a3ce929d0e0e4736' FROM 0 TO 15000;

-- Compare a passing trajectory against a failing regression
DIFF TRAJECTORIES '4bf92f3577b34da6a3ce929d0e0e4736' VS '9c11aa22bb33cc44dd55ee66ff778899';

-- Fork deterministic tool-cassette replay from step 1
REPLAY '4bf92f3577b34da6a3ce929d0e0e4736' FROM STEP 1;
```

### SQL Parent-Child Span Analysis

Combine self-joins and window functions over `spans` to isolate slow tool calls, deep agent loops, or parent-child latency amplification:

<!-- test -->
```sql
-- Find child tool spans that account for >50% of their parent LLM/AGENT span latency
SELECT
    p.trace_id,
    p.span_id AS parent_span_id,
    p.name AS parent_name,
    c.span_id AS child_span_id,
    c.tool_name,
    c.duration_ms AS child_ms,
    p.duration_ms AS parent_ms,
    ROUND(100.0 * c.duration_ms / GREATEST(p.duration_ms, 1.0), 1) AS pct_of_parent
FROM spans c
INNER JOIN spans p ON c.trace_id = p.trace_id AND c.parent_span_id = p.span_id
WHERE c.project_id = 'acme_prod'
  AND c.kind = 'TOOL'
  AND c.duration_ms > p.duration_ms * 0.5
ORDER BY c.duration_ms DESC
LIMIT 25;
```

---

## 2. Multi-Turn Prompt Prefix Deduplication & Cache Diagnostics

Multi-turn agents resend growing conversation prefixes on every LLM turn ($O(N^2)$ raw token volume). TrajectDB stores conversation messages in a **BLAKE3 content-addressed Merkle-DAG**, deduplicating shared prefixes automatically and exposing exact prefix-cache diagnostics via `ANALYZE CACHE` and `prompt_cache_stats`.

### `ANALYZE CACHE '<trace_id>'`

Returns step-by-step prefix reuse and pinpoints the exact turn where a dynamic system prompt, shuffled tool list, or injected timestamp busted the LLM provider's prompt cache:

| Column | Type | Description |
| :--- | :--- | :--- |
| `step` | `Int64` | Turn/step index within the trace. |
| `msgs` | `Int64` | Total messages sent in this turn's prompt. |
| `shared_msgs` | `Int64` | Prefix messages matching the previous turn's Merkle-DAG hash. |
| `tokens` | `Int64` | Total prompt tokens. |
| `cached_tokens` | `Int64` | Reusable prefix tokens eligible for KV-cache hit. |
| `hit_pct` | `Float64` | Prefix cache hit percentage (`0..100`). |
| `busted` | `Bool` | `true` if a prefix mutation broke cache continuity on this turn. |
| `diagnosis` | `String` | Root-cause explanation when `busted = true`. |

<!-- test -->
```sql
-- Diagnose exact cache-busting turns in a high-cost trace
ANALYZE CACHE '4bf92f3577b34da6a3ce929d0e0e4736';

-- Fleet-wide prompt cache efficiency by model & agent
SELECT
    agent_name,
    model,
    COUNT(*) AS llm_turns,
    SUM(input_tokens) AS total_input_tokens,
    SUM(cache_read_tokens) AS total_cached_tokens,
    ROUND(100.0 * SUM(cache_read_tokens) / GREATEST(SUM(input_tokens), 1), 2) AS cache_hit_pct,
    ROUND(SUM(cost_usd), 4) AS total_cost_usd
FROM spans
WHERE kind = 'LLM'
  AND project_id = 'acme_prod'
GROUP BY agent_name, model
ORDER BY total_cost_usd DESC;

-- Query live Merkle-DAG prompt_cache_stats view directly
SELECT * FROM prompt_cache_stats ORDER BY cache_bust_count DESC LIMIT 20;
```

---

## 3. Full-Text Search, Vector Search & Structural Trajectory Matching

TrajectDB integrates **`.tidx` Unicode FST full-text search**, **BM25 inverted indexing**, **SQ8 + 1-bit RaBitQ HNSW vector search**, **Reciprocal Rank Fusion (RRF)**, and a **structural trajectory pattern matcher** directly inside SQL.

### Search Predicates & Commands Summary

| Construct | Syntax | Underlying Index | Use Case |
| :--- | :--- | :--- | :--- |
| **`SEARCH_TEXT`** (`TEXT_SEARCH`) | `WHERE SEARCH_TEXT('needle')` | `.tidx` Unicode case-folded FST | Fast exact/substring search across prompts, completions, tool args/results, errors, and attributes (skips zero-hit segments with zero `.tseg`/Merkle reads). |
| **`ANY_ATTR_CONTAINS`** (`SEARCH_ALL_ATTRS`) | `WHERE ANY_ATTR_CONTAINS('needle')` | `attr_trigram_bloom` + `.tidx` FST | Cross-attribute search across all keys and values inside `attributes`. |
| **`MATCHES`** | `WHERE MATCHES '429 rate limit -cached error.code=429'` | Okapi BM25 inverted index | Full-text query supporting boolean negation (`-term`) and JSON path filters (`key=val`). In `WHERE` it is a token-membership filter; rank matches with `ORDER BY BM25_SCORE('...')`. Stateless readers evaluate the live, deduplicated spans from the manifest. Refused with HTTP 400 in multi-shard coordinator shuffle `JOIN` and `users`/`conversations` queries. |
| **`SIMILAR_TO`** | `WHERE SIMILAR_TO 'postgres auth timeout' TOP 20` | Exact cosine distance over explicit span embeddings or on-demand text sketches | Selects the nearest eligible spans or traces after row policies and independent `AND` filters (`TOP k` defaults to `20`, max `10000`); see [candidate selection](#similar-to). Stateless readers compute cosine similarity on the live remote rows and keep the top k candidates. Refused with HTTP 400 in multi-shard coordinator shuffle `JOIN` and `users`/`conversations` queries. |
| **`cosineDistance`** | `ORDER BY cosineDistance(embedding, [0.1, ...])` | Vectorized dot-product | Exact cosine distance ($1 - \cos\theta$) over custom `Vector(N)` / `Array(Float64)` columns. |
| **`HYBRID SEARCH`** | `HYBRID SEARCH '<query>' [LIMIT N];` | BM25 + HNSW RRF (`k=60`) | Admin only. Lexical BM25 combined with a hash-sketch vector of the query text (no language model) returning `(trace_id, span_id, rrf_score, bm25_rank, vec_rank, preview)`. See the [search limits](../guides/vector-and-hybrid-search.md#limits). |
| **`TRAJECTORY`** | `WHERE TRAJECTORY 'TOOL(bash, ERROR) >> TOOL(bash){>=3}'` | Structural sequence matcher | Matches multi-step agent execution patterns: `->` (immediate next step), `>>` (eventual follower), `{>=k}` / `{==k}` (repeat counts). Refused with HTTP 400 in multi-shard coordinator shuffle `JOIN` and `users`/`conversations` queries. |

> **SELECT-only predicates.** `MATCHES`, `SIMILAR_TO`, and `TRAJECTORY` are supported in `SELECT` queries only. Using them directly in `DELETE`, `UPDATE`, `ALTER TABLE ... DELETE WHERE / UPDATE`, or `CLUSTER ... WHERE` returns `InvalidArgument`. In DML, wrap `MATCHES` or `TRAJECTORY` in a subquery such as `WHERE (trace_id, span_id) IN (SELECT trace_id, span_id FROM spans WHERE MATCHES '...')` (or pre-fetch literal IDs across multiple shards).

### `MATCHES` and BM25 query operands

`WHERE MATCHES`, `ORDER BY BM25_SCORE('...')` and `search_fulltext` / `HYBRID SEARCH` split every operand with the same tokenizer that builds the index (letters, digits and `_` form words; snake_case and camelCase identifiers are also indexed as their parts):

- `word` matches spans containing any of the operand's tokens.
- `key=val` matches spans whose attribute `key` equals `val`; `-key=val` excludes them.
- `-word` excludes spans containing all of the operand's tokens, so `-gpt-4o` excludes spans with both `gpt` and `4o`.
- `word*` is a prefix: every word before the last must be present exactly and the last is prefix-matched against whole identifiers, so `gpt-4*` matches `gpt-4o`, `rate_lim*` matches `rate_limit` and `StripeCard*` matches `StripeCardError`.
- `-word*` excludes spans that hold the exact words before the last and a word starting with the last, so `-time*` also excludes `timeout`.
- An operand with nothing to match (a bare `-`, `*` or `-*`, or one made only of punctuation such as `!!!` or `-!!`) is rejected with an `Invalid argument` error instead of being ignored.

### `SIMILAR_TO` candidate selection and sketches {#similar-to}

`SIMILAR_TO` on spans, traces and named experiment tables ranks the rows that pass row policies and independent `AND` filters. Other sources, including conversations, users and custom tables, still take the in-memory vector index's top `k` hits before applying filters and row policies.

On spans, traces and named experiment tables, each `SIMILAR_TO` ranks separately. An `AND` condition narrows its candidates if that condition can be evaluated without another `SIMILAR_TO`. For example, in `SIMILAR_TO 'a' TOP 5 AND (project_id = 'p' OR SIMILAR_TO 'b' TOP 2)`, the project test does not restrict the first ranking. Ranking runs after joins and `SAMPLE` have selected their input rows. The full `WHERE` expression is applied to the resulting memberships before `ORDER BY` and `LIMIT`.

On spans, `TOP` counts distinct `(trace_id, span_id)` keys. Duplicate rows for a selected key can still appear in the result. On traces, each trace counts once, using its closest visible span. Ranked trace rows expose referenced promoted attributes such as `project_id` from the merged span attributes. In a scatter query each shard selects its own `TOP` set, so the combined result can contain more than `k` keys. Ranking identifies a span by its trace and span IDs, so spans in different projects that share both IDs count as one key. Projects sharing the same pair should assign distinct IDs.

A span with an explicit embedding is ranked by that embedding. An embedding whose length differs from the index dimension is not ranked and is not replaced by a sketch. When [`auto_sketch_embeddings`](../reference/configuration.md) is on (the default), a span with no explicit embedding is ranked by a sketch of its text if it is an LLM, tool, agent or guardrail span or has error status, and it also has a status message, prompt, output, tool arguments or tool result.

Sketches use at most 2 KiB per field and 4 KiB of field data per span. The name, tool name, model, agent, user and status message are truncated to 2 KiB each. An output, tool arguments, tool result or final prompt message longer than 2 KiB (for the prompt message, its stored JSON form) is left out of the sketch, whether it is stored inline or offloaded, and an offloaded one is not read. A span whose final prompt message is stored inline uses that message when the store holds no prompt head for it. Ingest, index rebuilds and on-demand query sketches all apply this rule, so a span gets the same vector from each. The persisted vector index records the version of this rule in `indexes/sketch_input.version`. A writable open rebuilds an index written under another version or by an earlier release, once, from the stored spans and media records; the first open after an upgrade therefore takes longer. A read-only or object-store-primary open keeps such an index as stored, and its sketches can differ from on-demand sketches for spans with fields longer than 2 KiB until a writable open rebuilds it. A span with no remaining text has no sketch. Each offloaded field the sketch does read is charged to the query memory budget before the read. A sketch input that a purge erased, and that the purge journal still lists, leaves the candidate without a sketch and is not an error. Any other unreadable sketch input increments `trajectdb_sketch_input_errors_total` and fails the query, so a result never silently holds fewer matches than `TOP` asks for. A payload that is not found fails it at once with `ERR_NOT_FOUND`, naming the payload, because a purge removes the rows of the spans it erases, so a live span with a missing payload has lost it; this covers a reference with no stored payload and an object store `404`. A corrupt payload or a payload that does not decode fails it at once with HTTP `500` (`ERR_CORRUPTION`), and a locked key ring fails it at once with its own error. A failed payload read returns a retryable error (HTTP `503` with `Retry-After`, error code `ERR_UNAVAILABLE`): at once when the object store keeps answering with a server error through the store's own retries, and after two more reads for an I/O error, which includes a network error that persists through the object store's own attempts, or a malformed object store response. Partial results are opt-in: on `/api/v1/query` (`GET` or `POST`), the URL setting `similar_to_allow_partial=1` skips the candidates whose payload is not found, whose read fails or whose stored data cannot be decoded instead (a locked key ring still fails the query), increments the same counter, and reports the number skipped in the response header `X-TrajectDB-Partial-Result: skipped=<n>`. A query with this setting does not use the query cache. Only a node's own `/api/v1/query` endpoint reads the setting; the PostgreSQL wire, ClickHouse HTTP and native TCP, and Flight SQL interfaces always use the default. While a replicated write is applied, a payload that is not found skips the candidate and increments the counter as in earlier releases, the setting is ignored and nothing is read again, and any other unreadable sketch input fails the write on that replica, which stops applying the shard's log at that entry instead of storing a result that differs from the other replicas (see [failure and recovery](../architecture/failure-model.md#recovery)). An index rebuild that cannot read a span's sketch input leaves that span without a sketch in the index. A query memory limit, deadline or cancellation still stops the query. Payloads required by a filter or projection follow normal read-error handling.

On a plain span scan with a required `SIMILAR_TO` condition and metadata-only filters, the executor fetches output payloads only for the selected keys, also under read-time last-write-wins. Queries with payload filters, `BM25_SCORE` calls, joins, `ARRAY JOIN`, sampling, correlated subqueries, column renaming, row policies that only the row path can evaluate, or rankings only under `OR` or `NOT` can still fetch and charge payloads for every candidate before ranking.

The columnar span path keeps the vectors it reads or sketches for eligible segment and memtable rows in a separate 64 MiB process-wide cache (up to 1,024 dimensions) and reuses them across filters and query texts. It does not cache membership or bypass row policies. Because ranking can read payloads, the SQL query governor assigns `SIMILAR_TO` to its heavy lane.

### Examples

<!-- test -->
```sql
-- 1. FST-accelerated full-text search over prompts, completions, and tool outputs
SELECT trace_id, span_id, agent_name, tool_name, duration_ms
FROM spans
WHERE project_id = 'acme_prod'
  AND SEARCH_TEXT('StripeCardError')
ORDER BY start_ns DESC
LIMIT 25;

-- 2. Hybrid lexical BM25 + hash-sketch vector search (Reciprocal Rank Fusion)
HYBRID SEARCH 'rate limit retry storm on checkout webhook' LIMIT 10;

-- 3. Find similar traces within a project and a structural retry pattern
SELECT trace_id, agent_name, span_count, cost_usd, error_count
FROM traces
WHERE project_id = 'acme_prod'
  AND SIMILAR_TO 'database connection pool exhausted' TOP 50
  AND TRAJECTORY 'TOOL(sql_query, ERROR) >> TOOL(sql_query){>=3}'
ORDER BY cost_usd DESC
LIMIT 15;

-- 4. Cosine distance over a custom table with stored embedding vectors
CREATE TABLE rag_chunks (chunk_id Int64, doc_title String, embedding Vector(4))
ENGINE = MergeTree() ORDER BY chunk_id;
INSERT INTO rag_chunks VALUES (1, 'Guide', [0.12, -0.44, 0.89, 0.03]);
SELECT
    chunk_id,
    doc_title,
    ROUND(cosineDistance(embedding, [0.12, -0.44, 0.89, 0.03]), 4) AS dist
FROM rag_chunks
ORDER BY dist ASC
LIMIT 10;
```

---

## 4. 4-Level Entity Rollups, Evals & Failure Clustering

TrajectDB maintains four native analytical granularities — **`spans`**, **`traces`**, **`conversations`** (`sessions`), and **`users`** — joined seamlessly with the mutable LWW **`scores`** (`annotations` / `eval_results`) overlay.

### Session, User & Experiment Rollups

<!-- test -->
```sql
-- Join traces with human/LLM-judge scores to find high-cost failing conversations
SELECT
    c.conversation_id,
    c.user_id,
    c.trace_count,
    c.span_count,
    ROUND(c.cost_usd, 4) AS session_cost_usd,
    ROUND(AVG(sc.value_num), 3) AS avg_faithfulness,
    countIf(sc.pass = false) AS failed_evals
FROM conversations c
INNER JOIN traces t ON c.conversation_id = t.conversation_id
INNER JOIN scores sc ON t.trace_id = sc.trace_id
WHERE sc.name = 'faithfulness'
GROUP BY c.conversation_id, c.user_id, c.trace_count, c.span_count, c.cost_usd
HAVING failed_evals > 0
ORDER BY session_cost_usd DESC
LIMIT 25;

-- Per-user engagement, spend, and quality overview
SELECT
    user_id,
    conversation_count,
    trace_count,
    ROUND(total_cost_usd, 4) AS spend_usd,
    ROUND(pass_rate * 100.0, 1) AS pass_pct,
    ROUND(avg_score, 3) AS avg_score
FROM users
ORDER BY spend_usd DESC
LIMIT 20;
```

### Experiment Comparison & Dataset Promotion

| Statement | Purpose |
| :--- | :--- |
| **`DIFF EXPERIMENTS '<exp_a>' VS '<exp_b>' [METRIC '<m>'];`** | Statistical comparison (Welch's t-test, McNemar test, 2,000-iteration bootstrap CI, `pass_rate`, `pass_pow_3`, mean cost, P95 latency). Default metric: `'correctness'`. |
| **`PROMOTE TO DATASET '<name>' FROM TRACES [WHERE <pred>];`** | Zero-copy snapshot of matching traces into a versioned evaluation dataset (queryable via `SELECT * FROM dataset('<name>' [, version])`). On direct server requests, roles with `spans` row policies may append only to new/empty datasets or datasets whose items match their `spans` row policies (datasets containing items without a source trace or whose source spans are all gone due to retention or erasure are also refused) unless granted explicit `GRANT WRITE ON datasets` — which opens **all** datasets on the server, and their names, for that role. Direct single-server replies include only fully visible items in `detail.items`; replicated Multi-Raft promotes by a policy-bound role return metadata (`name`, `version`, `item_count`) and no `items` at apply level 3+, while below apply level 3 the reply of a new promote is not trimmed yet. |
| **`SELECT * FROM experiment('<exp_id>');`** | Scoped trace view for a registered experiment. |

<!-- test -->
```sql
-- Statistical A/B comparison of two prompt/model experiments
DIFF EXPERIMENTS 'prompt_v1' VS 'prompt_v2' METRIC 'correctness';

-- Promote production regressions into a versioned golden eval dataset
PROMOTE TO DATASET 'regression_golden'
FROM TRACES
WHERE project_id = 'acme_prod' AND error_count > 0 AND cost_usd > 0.10;

-- Inspect promoted dataset version 1
SELECT item_id, source_trace_id, input, expected, tags
FROM dataset('regression_golden', 1)
LIMIT 20;
```

### Entity & Failure Clustering (`CLUSTER`)

Runs pure-Rust Mini-Batch Spherical K-Means (`k` clamped `1..=100`, default `4`) with strict RBAC/RLS enforcement to discover recurring root causes, error modes, or user cohorts:

<!-- test -->
```sql
CLUSTER FAILURES K = 6;
CLUSTER FAILURES K = 5 EXPERIMENT = 'prompt_v2' WHERE project_id = 'acme_prod';
CLUSTER SPANS    K = 8 WHERE status = 'ERROR' AND model = 'claude-sonnet-4';
CLUSTER TRACES   K = 5 WHERE attributes->'resolved' = false;
CLUSTER USERS    K = 4 WHERE project_id = 'acme_prod';
CLUSTER SESSIONS K = 5;
```

Returns: `cluster_id`, `count`, `cohesion`, `root_cause_label`, `top_tools`, `distinct_users`, `distinct_traces`, `avg_latency_ms`, `total_cost_usd`, `error_rate`, `sample_error`.

---

## 5. RLVR, Policy Lineage & DPO / GRPO / SFT Dataset Export

TrajectDB stores rollout groups (`rollout_group_id`), step/outcome rewards (`rl_signals`), and policy lineage (`generations`) so post-training pipelines can mine preference pairs and advantage groups directly from production trajectories.

### Built-In RL Mining Commands

| Statement | Return Columns | Description |
| :--- | :--- | :--- |
| **`MINE DPO PAIRS [MIN_MARGIN <f>];`** | `group_id`, `chosen_trace_id`, `rejected_trace_id`, `chosen_reward`, `rejected_reward`, `margin` | Extracts chosen/rejected preference pairs within each rollout group whose reward delta $\ge$ `min_margin` (default `0.2`). |
| **`MINE GRPO GROUPS [MIN_STD <f>];`** | `group_id`, `group_size`, `mean_reward`, `std_reward` | Extracts rollout groups with non-degenerate reward variance ($\sigma \ge$ `min_std`, default `0.01`) for Group Relative Policy Optimization. |
| **`SHOW LINEAGE;`** | Generation lineage graph | Displays recursive self-improvement policy generations (`gen_0 -> gen_N`), training methods, and dataset references. |

<!-- test -->
```sql
SHOW LINEAGE;
MINE DPO PAIRS MIN_MARGIN 0.30;
MINE GRPO GROUPS MIN_STD 0.15;
```

### Live GRPO Stream Rollout Assembly

`GET` and `POST /api/v1/training/grpo/stream`, and the Arrow Flight training stream with `mode = "grpo"`, return one rollout per trace. The server builds it from all stored RL signals of the trace when a trainer asks for a batch, so the order in which steps and rewards arrive does not matter. Two rewarded sibling spans without signals stay two rollouts.

* A run is left out as a whole when it has no reward, when its steps name different policies, or when one step does not clearly belong to the tenant. `SHOW TRAINING STREAM STATS` and the stream statistics count the last case as `incomplete`.
* `DELETE USER`, `PURGE TRACE`, `DELETE FROM spans` and retention take the affected runs out of the stream at once. `DELETE FROM spans` and retention keep the stored signals, so after a restart a run can come back from its signals alone. Use `PURGE TRACE` or `DELETE USER` to remove them too.
* A resume cursor covers the tokens and rewards of the runs it has passed. When these change, or after an upgrade from 1.14.3 or earlier, the request with the old cursor fails. Start again without `cursor_token`.
* The number of runs and signal keys per tenant is [limited](../reference/limits.md).

### Exporting Clean SFT / DPO / GRPO Training Datasets

Use SQL joins with `FORMAT JSONEachRow` (over ClickHouse HTTP `POST /`) or `POST /api/v1/export/parquet` to stream training-ready JSONL/Parquet directly to your training cluster. Check the joined rows before export. Append the `FORMAT JSONEachRow` suffix only on ClickHouse HTTP; omit it on the JSON API, as in the example below.

<!-- test -->
```sql
-- Export high-confidence passing single-turn/multi-turn SFT examples
SELECT
    s.trace_id,
    s.span_id,
    s.model,
    s.step_index,
    s.output_text AS assistant_completion,
    s.tool_name,
    s.tool_args,
    sc.value_num AS verifier_reward
FROM spans s
INNER JOIN scores sc ON s.trace_id = sc.trace_id
WHERE s.project_id = 'acme_prod'
  AND s.kind = 'LLM'
  AND s.status = 'OK'
  AND sc.source IN ('RLVR', 'UNIT_TEST', 'HUMAN')
  AND sc.pass = true
  AND sc.value_num >= 0.90
ORDER BY s.start_ns DESC
LIMIT 10000;
```

---

## 6. Bi-Temporal Cognitive Memory, Voice & Embodied Robotics

### Bi-Temporal Memory Recall (`RECALL MEMORY`)

Query agent memories across tiers (`WORKING`, `EPISODIC`, `SEMANTIC`, `PROCEDURAL`, `WORLD_MODEL`, `SKILL`) with optional user scoping and exact valid-time time-travel (`AS OF <unix_ns>`):

<!-- test -->
```sql
RECALL MEMORY 'customer refund preference'
USER 'user_42'
AS OF 1740000000000000000
LIMIT 5;

-- SQL inspection of active high-salience memories
SELECT memory_id, tier, confidence, salience, content
FROM memories
WHERE user_id = 'user_42' AND active = true
ORDER BY salience DESC
LIMIT 20;
```

### Voice Agent Diagnostics (`ANALYZE VOICE`)

Analyzes turn-by-turn voice-to-voice latency waterfall (`VAD/EOU -> STT -> LLM TTFT -> TTS TTFB`), barge-in rate, dead air, MOS score, and audio anomalies. The session owns `pipeline_arch`. Join it to `voice_turns` by `session_id` to group turn latency and interruptions by pipeline.

<!-- test -->
```bash
url="${TDB_URL:-http://127.0.0.1:4318}"
curl -fsS "$url/api/v1/voice/sessions" -H 'Content-Type: application/json' -d '{
  "session_id":"lk_room_9941","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","pipeline_arch":"CASCADED"
}'
curl -fsS "$url/api/v1/voice/turns" -H 'Content-Type: application/json' -d '{
  "session_id":"lk_room_9941","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736",
  "turn_id":"sample-turn","v2v_latency_ms":125,"interrupted":true,"spoken_text":"Hello"
}'
```

<!-- test -->
```sql
ANALYZE VOICE 'lk_room_9941';

-- expect [{"session_id":"lk_room_9941","pipeline_arch":"CASCADED","p95_v2v_ms":125,"barge_ins":1,"wasted_tts_chars":0}]
SELECT
    t.session_id,
    s.pipeline_arch,
    ROUND(P95(t.v2v_latency_ms), 1) AS p95_v2v_ms,
    countIf(t.interrupted = true) AS barge_ins,
    SUM(t.unspoken_tail_chars) AS wasted_tts_chars
FROM voice_turns t
INNER JOIN voice_sessions s ON t.session_id = s.session_id
GROUP BY t.session_id, s.pipeline_arch
ORDER BY p95_v2v_ms DESC
LIMIT 20;
```

### Embodied Robotics Telemetry & LeRobot Export (`EXPORT LEROBOT`)

Query high-frequency kinematics (`sensor_frames`) and export episodes directly to LeRobot / RLDS v3 format. The HTTP frame field below maps to the SQL boolean `sensor_frames.safety_interlock`. The sample contains one synthetic stop, so the query should report one.

<!-- test -->
```bash
curl -fsS "${TDB_URL:-http://127.0.0.1:4318}/api/v1/robotics/frames" -H 'Content-Type: application/json' -d '{
  "frame_id":"sample-frame","embodiment_id":"simulator","episode_id":"droid_ep_42",
  "trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","safety_interlock_triggered":true,
  "vla_latency_ms":8,"reward":1.0
}'
```

<!-- test -->
```sql
-- expect [{"episode_id":"droid_ep_42","embodiment_id":"simulator","frames":1,"p95_vla_ms":8,"safety_stops":1,"episode_return":1}]
SELECT
    episode_id,
    embodiment_id,
    COUNT(*) AS frames,
    ROUND(P95(vla_latency_ms), 2) AS p95_vla_ms,
    countIf(safety_interlock = true) AS safety_stops,
    SUM(reward) AS episode_return
FROM sensor_frames
GROUP BY episode_id, embodiment_id
ORDER BY safety_stops DESC, p95_vla_ms DESC
LIMIT 20;

EXPORT LEROBOT 'droid_ep_42';
```

### Replaying a Checkpoint onto a CoW Data Branch (`BRANCH`)

`REPLAY` returns both `checkpoint.trace_id` (the source trace ID) and `suggested_fork_trace_id` (a fresh trace ID for creating a separate trace on `main`). When you instead create a Copy-on-Write branch (`POST /api/v1/branches`, returning `branch_id` and `name`), you can write an alternate turn directly onto that branch while keeping the original `trace_id` intact—`main` stays untouched until merge:

- **HTTP branch ingest:** `POST /api/v1/branches/<branch>/spans` (or `?branch=<branch>`, `X-TrajectDB-Branch: <branch>`, or `"branch": "<branch>"` in `/api/v1/spans` / `/api/v1/spans/batch` / `/v1/traces`).
- **SQL branch write/read:** `INSERT INTO spans BRANCH '<branch>' (...) VALUES (...)` and `SELECT ... FROM spans BRANCH '<branch>'`.
- **MCP:** `manage_branch` actions `write_spans` and `spans`.

<!-- test -->
```bash
url="${TDB_URL:-http://127.0.0.1:4318}"
curl -fsS "$url/api/v1/spans/batch" -H "Content-Type: application/json" -d '{
  "spans": [
    {"trace_id":"5a00112233445566778899aabbccddee","span_id":"0000000000000001","project_id":"acme_prod","name":"step_1","kind":"LLM","step_index":1,"start_ns":1700100001000,"end_ns":1700100002000,"status":"OK","output_text":"step 1"},
    {"trace_id":"5a00112233445566778899aabbccddee","span_id":"0000000000000002","project_id":"acme_prod","name":"step_2","kind":"TOOL","tool_name":"lookup","step_index":2,"start_ns":1700100003000,"end_ns":1700100004000,"status":"OK"},
    {"trace_id":"5a00112233445566778899aabbccddee","span_id":"0000000000000003","project_id":"acme_prod","name":"step_3","kind":"LLM","step_index":3,"start_ns":1700100005000,"end_ns":1700100006000,"status":"OK","output_text":"checkpoint 3"},
    {"trace_id":"5a00112233445566778899aabbccddee","span_id":"0000000000000004","project_id":"acme_prod","name":"step_4","kind":"LLM","step_index":4,"start_ns":1700100007000,"end_ns":1700100008000,"status":"OK","output_text":"original step 4"},
    {"trace_id":"5a00112233445566778899aabbccddee","span_id":"0000000000000005","project_id":"acme_prod","name":"step_5","kind":"LLM","step_index":5,"start_ns":1700100009000,"end_ns":1700100010000,"status":"OK","output_text":"original step 5"}
  ]
}'
curl -fsS -X POST "$url/api/v1/replay/5a00112233445566778899aabbccddee/3" >/dev/null
curl -fsS "$url/api/v1/branches" -H "Content-Type: application/json" -d '{"name":"alt","parent":"main"}' >/dev/null
curl -fsS "$url/api/v1/branches/alt/spans" -H "Content-Type: application/json" -d '{
  "spans":[{"trace_id":"5a00112233445566778899aabbccddee","span_id":"0000000000000004","project_id":"acme_prod","name":"step_4","kind":"LLM","step_index":4,"start_ns":1700100007000,"end_ns":1700100008000,"status":"OK","output_text":"alternate step 4 on alt","forked_from_trace":"5a00112233445566778899aabbccddee","forked_from_step":3}]
}' >/dev/null
curl -fsS "$url/api/v1/branches/diff" -H "Content-Type: application/json" -d '{"base":"main","target":"alt"}' | grep -q '"modified_spans":1'
```

<!-- test -->
```sql
-- Main stays unchanged before merge; branch alt sees alternate step 4
-- expect [{"output_text":"original step 4"}]
SELECT output_text FROM spans WHERE trace_id = '5a00112233445566778899aabbccddee' AND step_index = 4;

-- expect [{"output_text":"alternate step 4 on alt"}]
SELECT output_text FROM spans BRANCH 'alt' WHERE trace_id = '5a00112233445566778899aabbccddee' AND step_index = 4;

-- Write directly via SQL onto branch alt
INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, kind, model, output_text, step_index, status)
VALUES ('5a00112233445566778899aabbccddee', '000000000000004b', 'step_4b', 'LLM', 'sample', 'alt branch follow-up', 4, 'OK');
```

<!-- test -->
```bash
url="${TDB_URL:-http://127.0.0.1:4318}"
curl -fsS "$url/api/v1/branches/merge" -H "Content-Type: application/json" \
  -d '{"source":"alt","target":"main","policy":"source_wins"}' | grep -q '"spans_merged":2'
curl -fsS "$url/api/v1/traces/5a00112233445566778899aabbccddee/spans" | grep -q "alternate step 4 on alt"
```

---

## Limits

Trace comparisons require two accessible traces. Voice and robotics diagnostics require separately ingested sessions, turns and frames.

## Not supported

The voice-turn relation does not expose a pipeline architecture. Join to `voice_sessions` to recover that field.

## See Also

- [SELECT Queries & Clauses](statements-select.md)
- [Scalar Functions Reference](functions-scalar.md)
- [Aggregate & Window Functions Reference](functions-aggregate.md)
- [Built-in Tables Reference](../reference/built-in-tables.md)
- [Search & Indexing Architecture](../SEARCH_AND_INDEXING.md)
- [ATQL Quick Overview](../ATQL_REFERENCE.md)
