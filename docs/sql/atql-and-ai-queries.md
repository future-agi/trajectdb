# ATQL & AI Trajectory Queries

Beyond ANSI PostgreSQL and ClickHouse SQL, TrajectDB natively embeds **Agent Trajectory Query Language (ATQL)** — first-class SQL predicates, rollups, and diagnostic statements engineered for multi-step LLM/AI agents, prompt-cache debugging, full-text + vector retrieval, evaluation & RLVR mining, bi-temporal cognitive memory, voice agents, and embodied robotics.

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

```sql
-- Inspect full parent-child span tree and unified multimodal timeline
SHOW TREE '4bf92f3577b34da6a3ce929d0e0e4736';
SHOW TIMELINE '4bf92f3577b34da6a3ce929d0e0e4736';
SYNC MULTIMODAL '4bf92f3577b34da6a3ce929d0e0e4736' FROM 0 TO 15000;

-- Compare a passing trajectory against a failing regression
DIFF TRAJECTORIES '4bf92f3577b34da6a3ce929d0e0e4736' VS '9c11aa22bb33cc44dd55ee66ff778899';

-- Fork deterministic tool-cassette replay from step 4
REPLAY '4bf92f3577b34da6a3ce929d0e0e4736' FROM STEP 4;
```

### SQL Parent-Child Span Analysis

Combine self-joins and window functions over `spans` to isolate slow tool calls, deep agent loops, or parent-child latency amplification:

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

## 3. Full-Text Search, Semantic Vector Search & Structural Trajectory Matching

TrajectDB integrates **`.tidx` Unicode FST full-text search**, **BM25 inverted indexing**, **SQ8 + 1-bit RaBitQ HNSW vector search**, **Reciprocal Rank Fusion (RRF)**, and a **structural trajectory pattern matcher** directly inside SQL.

### Search Predicates & Commands Summary

| Construct | Syntax | Underlying Index | Use Case |
| :--- | :--- | :--- | :--- |
| **`SEARCH_TEXT`** (`TEXT_SEARCH`) | `WHERE SEARCH_TEXT('needle')` | `.tidx` Unicode case-folded FST | Fast exact/substring search across prompts, completions, tool args/results, errors, and attributes (skips zero-hit segments with zero `.tseg`/Merkle reads). |
| **`ANY_ATTR_CONTAINS`** (`SEARCH_ALL_ATTRS`) | `WHERE ANY_ATTR_CONTAINS('needle')` | `attr_trigram_bloom` + `.tidx` FST | Cross-attribute search across all keys and values inside `attributes`. |
| **`MATCHES`** | `WHERE MATCHES '429 rate limit -cached error.code=429'` | Okapi BM25 inverted index | Ranked full-text query supporting boolean negation (`-term`) and JSON path filters (`key=val`). |
| **`SIMILAR_TO`** | `WHERE SIMILAR_TO 'postgres auth timeout' TOP 20` | HNSW vector index (SQ8 + RaBitQ) | Semantic nearest-neighbor span/trace retrieval (`TOP k` defaults to `20`, max `10000`). |
| **`cosineDistance`** | `ORDER BY cosineDistance(embedding, [0.1, ...])` | Vectorized dot-product | Exact cosine distance ($1 - \cos\theta$) over custom `Vector(N)` / `Array(Float64)` columns. |
| **`HYBRID SEARCH`** | `HYBRID SEARCH '<query>' [LIMIT N];` | BM25 + HNSW RRF (`k=60`) | Combined lexical + semantic search returning `(trace_id, span_id, rrf_score, bm25_rank, vec_rank, preview)`. |
| **`TRAJECTORY`** | `WHERE TRAJECTORY 'TOOL(bash, ERROR) >> TOOL(bash){>=3}'` | Structural sequence matcher | Matches multi-step agent execution patterns: `->` (immediate next step), `>>` (eventual follower), `{>=k}` / `{==k}` (repeat counts). |

### Examples

```sql
-- 1. FST-accelerated full-text search over prompts, completions, and tool outputs
SELECT trace_id, span_id, agent_name, tool_name, duration_ms
FROM spans
WHERE project_id = 'acme_prod'
  AND SEARCH_TEXT('StripeCardError')
ORDER BY start_ns DESC
LIMIT 25;

-- 2. Hybrid BM25 + HNSW semantic search (Reciprocal Rank Fusion)
HYBRID SEARCH 'rate limit retry storm on checkout webhook' LIMIT 10;

-- 3. Combine BM25, HNSW semantic similarity, and structural retry-loop detection in SQL
SELECT trace_id, agent_name, span_count, cost_usd, error_count
FROM traces
WHERE project_id = 'acme_prod'
  AND SIMILAR_TO 'database connection pool exhausted' TOP 50
  AND TRAJECTORY 'TOOL(sql_query, ERROR) >> TOOL(sql_query){>=3}'
ORDER BY cost_usd DESC
LIMIT 15;

-- 4. Exact cosine distance over a custom table with stored embedding vectors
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
| **`PROMOTE TO DATASET '<name>' FROM TRACES [WHERE <pred>];`** | Zero-copy snapshot of matching traces into a versioned evaluation dataset (queryable via `SELECT * FROM dataset('<name>' [, version])`). |
| **`SELECT * FROM experiment('<exp_id>');`** | Scoped trace view for a registered experiment. |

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

```sql
SHOW LINEAGE;
MINE DPO PAIRS MIN_MARGIN 0.30;
MINE GRPO GROUPS MIN_STD 0.15;
```

### Exporting Clean SFT / DPO / GRPO Training Datasets

Use SQL joins with `FORMAT JSONEachRow` (over HTTP) or `POST /api/v1/export/parquet` to stream training-ready JSONL/Parquet directly to your training cluster:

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
LIMIT 10000
FORMAT JSONEachRow;
```

---

## 6. Bi-Temporal Cognitive Memory, Voice & Embodied Robotics

### Bi-Temporal Memory Recall (`RECALL MEMORY`)

Query agent memories across tiers (`WORKING`, `EPISODIC`, `SEMANTIC`, `PROCEDURAL`, `WORLD_MODEL`, `SKILL`) with optional user scoping and exact valid-time time-travel (`AS OF <unix_ns>`):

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

Analyzes turn-by-turn voice-to-voice latency waterfall (`VAD/EOU -> STT -> LLM TTFT -> TTS TTFB`), barge-in rate, dead air, MOS score, and audio anomalies:

```sql
ANALYZE VOICE 'lk_room_9941';

SELECT
    session_id,
    pipeline_arch,
    ROUND(P95(v2v_latency_ms), 1) AS p95_v2v_ms,
    countIf(interrupted = true) AS barge_ins,
    SUM(unspoken_tail_chars) AS wasted_tts_chars
FROM voice_turns
GROUP BY session_id, pipeline_arch
ORDER BY p95_v2v_ms DESC
LIMIT 20;
```

### Embodied Robotics Telemetry & LeRobot Export (`EXPORT LEROBOT`)

Query high-frequency kinematics (`sensor_frames`) and export episodes directly to LeRobot / RLDS v3 format:

```sql
SELECT
    episode_id,
    embodiment_id,
    COUNT(*) AS frames,
    ROUND(P95(vla_latency_ms), 2) AS p95_vla_ms,
    countIf(safety_interlock_triggered = true) AS safety_stops,
    SUM(reward) AS episode_return
FROM sensor_frames
GROUP BY episode_id, embodiment_id
ORDER BY safety_stops DESC, p95_vla_ms DESC
LIMIT 20;

EXPORT LEROBOT 'droid_ep_42';
```

---

## See Also

- [SELECT Queries & Clauses](statements-select.md)
- [Scalar Functions Reference](functions-scalar.md)
- [Aggregate & Window Functions Reference](functions-aggregate.md)
- [Built-in Tables Reference](../reference/built-in-tables.md)
- [Search & Indexing Architecture](../SEARCH_AND_INDEXING.md)
- [ATQL Quick Overview](../ATQL_REFERENCE.md)
