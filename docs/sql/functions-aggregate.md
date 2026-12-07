# Aggregate, Combinator & Window Functions Reference

TrajectDB executes aggregations on a lock-free vectorized SIMD fast path locally and merges partial sketches (`HllSketch` + `DdSketch`) across distributed shards via Dremel V2 streaming aggregation. Every aggregate function, ClickHouse `*State` / `*Merge` combinator, and SQL window function is validated strictly prior to execution.

---

## Core Aggregate Functions

| Function | Aliases / Forms | Return Type | Engine Behavior |
| :--- | :--- | :--- | :--- |
| **`count(*)`** | `count()` | `Int64` | Exact row count in group (including rows with `NULL`s). |
| **`count(expr)`** | — | `Int64` | Exact count of rows where `expr` is not `NULL`. |
| **`count(DISTINCT expr)`** | `uniq(expr)` | `Int64` | Hybrid Exact-Sparse + Dense **HyperLogLog++** (`HllSketch`) with canonical `-0.0 -> 0.0` float hashing; distributed mergeable across shards. |
| **`uniqExact(expr)`** | `uniq_exact(expr)` | `Int64` | Exact `HashSet` distinct count across both single-node and distributed multi-shard clusters (up to 500k distinct keys/group before HLL fallback), zero approximation drift; memory-guarded via `QueryExecutionContext::reserve_memory`. |
| **`sum(expr)`** | `sumOrNull(expr)` | `Nullable(Float64)` | Exact associative sum over non-`NULL` numeric values (`NULL` if no non-`NULL` values). |
| **`sumKahan(expr)`** | `sumKahanIf(expr, cond)` | `Float64` | Neumaier/Kahan compensated floating-point sum minimizing rounding error over millions of tiny costs/scores; distributed mergeable. |
| **`avg(expr)`** | `avgOrNull(expr)` | `Nullable(Float64)` | Arithmetic mean over non-`NULL` numeric values (`NULL` on empty group). |
| **`min(expr)`** | `minOrNull(expr)` | Same as input | Minimum non-`NULL` value (supports numeric, timestamp, boolean, string, and lexicographical `tuple(...)` columns; `NULL` on empty group). |
| **`max(expr)`** | `maxOrNull(expr)` | Same as input | Maximum non-`NULL` value (supports numeric, timestamp, boolean, string, and lexicographical `tuple(...)` columns; `NULL` on empty group). |
| **`any(expr)`** | — | Same as input | Returns the first non-`NULL` value encountered in the group (or `NULL` if none). |
| **`anyLast(expr)`** | — | Same as input | Returns the last non-`NULL` value encountered in the group (or `NULL` if none). |
| **`stddev(expr)`** | `stddevPop(expr)` | `Nullable(Float64)` | Population standard deviation computed with numerically stable **Welford / Chan** parallel algorithm. |
| **`stddevSamp(expr)`** | — | `Nullable(Float64)` | Sample standard deviation (Bessel-corrected $N - 1$ denominator; `NULL` if $N < 2$). |
| **`var(expr)`** | `varPop(expr)` | `Nullable(Float64)` | Population variance computed with **Welford / Chan** algorithm. |
| **`varSamp(expr)`** | — | `Nullable(Float64)` | Sample variance (Bessel-corrected $N - 1$ denominator; `NULL` if $N < 2$). |
| **`corr(x, y)`** / **`covarPop(x, y)`** / **`covarSamp(x, y)`** | — | `Nullable(Float64)` | Bivariate Pearson correlation and population/sample covariance computed via Pébay's parallel mergeable covariance accumulator across shards. |
| **`hll_sketch(expr)`** | — | `String` | Returns Base64-encoded wire `HllSketch` for external or cross-tier merging. |
| **`ddsketch(expr)`** | — | `String` | Returns Base64-encoded wire `DdSketch` (1% relative accuracy) for mergeable quantiles. |

---

## Quantile & Percentile Functions

TrajectDB supports ClickHouse parametric syntax (`quantile(0.95)(duration_ms)`), two-argument syntax (`quantile(0.95, duration_ms)`), shorthand percentile functions (`P50`, `P95`, `P99`), and PostgreSQL ordered-set syntax (`PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY duration_ms)`).

| Function | Syntax Forms | Return Type | Notes |
| :--- | :--- | :--- | :--- |
| **`p25`**, **`p50`**, **`p75`**, **`p90`**, **`p95`**, **`p99`** | `p95(expr)` | `Nullable(Float64)` | Direct percentile shorthands (exact locally, mergeable DDSketch across distributed shards). |
| **`median`** | `median(expr)` | `Nullable(Float64)` | Equivalent to `p50(expr)`. |
| **`quantile`** | `quantile(p)(expr)` or `quantile(p, expr)` | `Nullable(Float64)` | Accepts fraction `0.0..=1.0` (e.g., `0.95`) or percentage `0..=100` (e.g., `95`). |
| **`quantileExact`** / **`quantileTDigest`** | `quantileTDigest(p)(expr)` | `Nullable(Float64)` | ClickHouse parametric quantile aliases. |
| **`quantiles`** / **`quantilesExact`** / **`quantilesTDigest`** | `quantilesTDigest(0.5, 0.95, 0.99)(expr)` | `Array(Float64)` | Computes multiple quantiles in a single pass. |
| **`quantileIf`** / **`quantileExactIf`** / **`quantileTDigestIf`** | `quantileIf(p)(expr, cond)` | `Nullable(Float64)` | Conditional single quantile over rows where `cond` is truthy. |
| **`quantilesIf`** / **`quantilesExactIf`** / **`quantilesTDigestIf`** | `quantilesTDigestIf(0.5, 0.95)(expr, cond)` | `Array(Float64)` | Conditional multi-quantile vector over rows where `cond` is truthy. |
| **`quantileExactWeighted`** / **`quantileExactWeightedIf`** | `quantileExactWeighted(p)(val, weight)` / `quantilesExactWeighted(p1, ...)(val, weight)` | `Nullable(Float64)` / `Array(Float64)` | Exact integer/float-weighted quantile (distributed mergeable across shards via exact weighted-pair accumulators, and supported in `OVER (PARTITION BY ...)` windows). |
| **`PERCENTILE_CONT`** / **`PERCENTILE_DISC`** | `PERCENTILE_CONT(p) WITHIN GROUP (ORDER BY expr [ASC\|DESC])` | `Nullable(Float64)` | PostgreSQL ordered-set aggregate; automatically inverts `p -> 1 - p` when `DESC` is specified. |

```sql
SELECT
    model,
    COUNT(*) AS calls,
    ROUND(P50(duration_ms), 1) AS p50_ms,
    ROUND(quantile(0.95)(duration_ms), 1) AS p95_ms,
    ROUND(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY duration_ms), 1) AS p99_ms
FROM spans
WHERE kind = 'LLM'
GROUP BY model
ORDER BY calls DESC;
```

---

## Extremum, Collection, Top-K & AI Evaluation Aggregates

| Function | Aliases | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| **`argMin`** | `arg_min` | `argMin(val, ord)` | Same as `val` | Returns `val` from the row with the minimum non-`NULL` `ord` (deterministic tie-breaking). |
| **`argMax`** | `arg_max` | `argMax(val, ord)` | Same as `val` | Returns `val` from the row with the maximum non-`NULL` `ord`. |
| **`groupArray`** | `group_array`, `array_agg` | `groupArray([N])(expr)` | `Array` | Collects all non-`NULL` values in the group into an array (optional parametric cap `N`). |
| **`groupArraySorted`** | `groupArraySortedIf` | `groupArraySorted(N)(expr)` | `Array` | Collects the smallest `N` non-`NULL` values sorted ascending (supports tuples, numbers, strings; distributed mergeable). |
| **`groupUniqArray`** | `group_uniq_array` | `groupUniqArray([N])(expr)` | `Array` | Collects unique non-`NULL` values in the group into a deduplicated array (memory-guarded). |
| **`string_agg`** | — | `string_agg(expr [, sep])` | `String` | Concatenates non-`NULL` values separated by `sep` (default `','`). |
| **`topK`** | `top_k`, `topKIf` | `topK(k)(expr)` or `topK(expr, k)` | `Array(String)` | Returns the `k` most frequent non-`NULL` values in descending frequency order (default `k = 5`; distributed mergeable). |
| **`pass_at_k`** | — | `pass_at_k(pass_expr, k)` | `Float64` | Unbiased Chen et al. $\text{pass}@k = 1 - \frac{\binom{n-c}{k}}{\binom{n}{k}}$ estimator for agent/coding eval benchmarks (`k` clamped `1..=1000`). Accepts `Bool`, `Float >= 0.5`, or `Int > 0`. |
| **`pass_pow_k`** | — | `pass_pow_k(pass_expr, k)` | `Float64` | Tau-bench consistency metric $\text{pass}^k = (c/n)^k$ measuring reliable repeated execution across $k$ trials. |

```sql
-- Experiment leaderboard with unbiased pass@k, pass^k, top tools & latest model
SELECT
    experiment_id,
    COUNT(*) AS eval_runs,
    ROUND(pass_at_k(pass, 1), 3) AS pass_at_1,
    ROUND(pass_at_k(pass, 5), 3) AS pass_at_5,
    ROUND(pass_pow_k(pass, 3), 3) AS pass_pow_3,
    argMax(evaluator_version, created_ns) AS latest_eval_ver
FROM scores
WHERE name = 'correctness'
GROUP BY experiment_id
ORDER BY pass_at_1 DESC;
```

---

## Conditional Aggregates (`*If` & ANSI `FILTER (WHERE ...)`)

Filter rows inside individual aggregate expressions without splitting into multiple queries or subqueries. Both ClickHouse `*If` functions and ANSI/PostgreSQL `FILTER (WHERE ...)` clauses are supported with strict SQL `NULL` semantics on zero-row matches.

| ClickHouse `*If` Function | Alias | ANSI `FILTER` Equivalent | Return on 0 Matches |
| :--- | :--- | :--- | :--- |
| `countIf(cond)` | `count_if(cond)` | `COUNT(*) FILTER (WHERE cond)` | `0` |
| `sumIf(expr, cond)` / `sumOrNullIf` | `sum_if`, `sumIfOrNull` | `SUM(expr) FILTER (WHERE cond)` | `0` / `NULL` (`*OrNull`) |
| `sumKahanIf(expr, cond)` | — | `SUMKAHAN(expr) FILTER (WHERE cond)` | `0.0` |
| `avgIf(expr, cond)` / `avgOrNullIf` | `avg_if`, `avgIfOrNull` | `AVG(expr) FILTER (WHERE cond)` | `NULL` |
| `minIf(expr, cond)` / `maxIf(expr, cond)` | `minOrNullIf`, `maxOrNullIf` | `MIN(expr) FILTER (WHERE cond)` / `MAX(...)` | `NULL` |
| `anyIf(expr, cond)` / `anyLastIf(expr, cond)` | — | `ANY(expr) FILTER (WHERE cond)` | `NULL` |
| `uniqIf(expr, cond)` / `uniqCombinedIf` | `uniqCombined64If`, `uniqHLL12If` | `UNIQ(expr) FILTER (WHERE cond)` | `0` |
| `uniqExactIf(expr, cond)` | `uniq_exact_if(expr, cond)` | `COUNT(DISTINCT expr) FILTER (WHERE cond)` / `UNIQEXACT(expr) FILTER (WHERE cond)` | `0` |
| `argMinIf(val, ord, cond)` | `arg_min_if(val, ord, cond)` | `ARGMIN(val, ord) FILTER (WHERE cond)` | `NULL` |
| `argMaxIf(val, ord, cond)` | `arg_max_if(val, ord, cond)` | `ARGMAX(val, ord) FILTER (WHERE cond)` | `NULL` |
| `quantileIf(p)(expr, cond)` / `quantileExactIf` / `quantileTDigestIf` | `quantileExactWeightedIf(p)(x, w, cond)` | `QUANTILE(p)(expr) FILTER (WHERE cond)` | `NULL` |
| `quantilesIf(p1, ...)(expr, cond)` / `quantilesExactIf` / `quantilesTDigestIf` | `quantilesExactWeightedIf` | `QUANTILES(p1, ...)(expr) FILTER (WHERE cond)` | `[]` / `NULL` |
| `groupArrayIf(expr, cond)` / `groupArraySortedIf(N)(expr, cond)` | — | `GROUPARRAY(expr) FILTER (WHERE cond)` | `[]` |
| `groupUniqArrayIf(expr, cond)` | — | `GROUPUNIQARRAY(expr) FILTER (WHERE cond)` | `[]` |
| `topKIf(k)(expr, cond)` | — | `TOPK(k)(expr) FILTER (WHERE cond)` | `[]` |

### Array-Unnesting (`*Array`) & Positional (`*ForEach`) Combinators

TrajectDB natively supports ClickHouse `-Array` (unnest array-valued inputs before aggregating) and `-ForEach` (aggregate element-by-element at each array index `0..N`) combinators across both single-node and distributed multi-shard queries:

| Combinator Family | Functions | Semantics |
| :--- | :--- | :--- |
| **`*Array`** | `groupUniqArrayArray`, `groupUniqArrayArrayIf`, `groupArrayArray`, `groupArrayArrayIf`, `sumArray`, `countArray`, `minArray`, `maxArray`, `avgArray`, `uniqArray` | Flattens array column values across all rows in the group before applying the aggregate. |
| **`*ForEach`** | `minForEach`, `maxForEach`, `sumForEach`, `avgForEach`, `countForEach`, `groupArraySortedForEach(N)` | Computes the aggregate independently at each array index position across rows, returning an `Array` of per-position results. |

### Distributed Set Operations & Global `LIMIT N BY`

Across multi-shard Coordinator clusters, TrajectDB natively executes top-level `UNION`, `UNION ALL`, `INTERSECT`, and `EXCEPT` by running each branch through full distributed scatter-gather and merging globally, as well as global `LIMIT N [OFFSET M] BY col1, ...` per-group top-N capping across all shards.

!!! note "`COUNT(col) FILTER (WHERE cond)` Semantics"
    When a column expression is passed to `COUNT(col) FILTER (WHERE cond)`, TrajectDB lowers it to `COUNT_IF(cond AND col IS NOT NULL)`, matching PostgreSQL and ANSI SQL exactly.

```sql
SELECT
    model,
    COUNT(*) AS total_calls,
    countIf(status = 'ERROR') AS error_calls,
    ROUND(100.0 * countIf(status = 'ERROR') / COUNT(*), 2) AS error_rate_pct,
    SUM(cost_usd) FILTER (WHERE status = 'ERROR') AS wasted_error_usd,
    AVG(duration_ms) FILTER (WHERE cache_read_tokens > 0) AS cached_avg_ms,
    uniqExactIf(user_id, status = 'ERROR') AS impacted_users
FROM spans
WHERE project_id = 'acme_prod'
GROUP BY model
ORDER BY error_calls DESC;
```

---

## Incremental Materialized View Combinators (`*State`, `*IfState`, `*Merge`)

TrajectDB implements ClickHouse's two-phase aggregate state architecture for incremental `AggregatingMergeTree` Materialized Views:

1. **Ingest Phase (`*State` / `*IfState`)**: Inside `CREATE MATERIALIZED VIEW ... AS SELECT ...`, `*State` combinators serialize compact, associative partial states (`AggregateState`) into the target table and delta `.wal`.
2. **Query Phase (`*Merge`)**: Queries against the MV target table call `*Merge` combinators to merge partial states across time buckets, shards, or dimensions into exact final values.

### Complete `*State` / `*Merge` / `*IfMerge` / `*MergeIf` Matrix

| Family | `*State` Combinator(s) | `*IfState` Combinator(s) | `*Merge` / `*IfMerge` / `*MergeIf` Combinator(s) |
| :--- | :--- | :--- | :--- |
| **Count** | `countState()` | `countIfState(cond)` | `countMerge(col)`, `countIfMerge(col)`, `countMergeIf(col, cond)` |
| **Sum** | `sumState(x)` | `sumIfState(x, cond)` | `sumMerge(col)`, `sumIfMerge(col)`, `sumMergeIf(col, cond)` |
| **Average** | `avgState(x)` | `avgIfState(x, cond)` | `avgMerge(col)`, `avgIfMerge(col)` |
| **Min / Max** | `minState(x)`, `maxState(x)` | `minIfState(x, cond)`, `maxIfState(x, cond)` | `minMerge(col)`, `maxMerge(col)`, `minIfMerge(col)`, `maxIfMerge(col)` |
| **Cardinality** | `uniqState(x)`, `uniqExactState(x)` | `uniqIfState(x, cond)`, `uniqExactIfState(x, cond)` | `uniqMerge(col)`, `uniqExactMerge(col)`, `uniqIfMerge(col)`, `uniqExactIfMerge(col)` |
| **Quantiles** | `quantileState(p)(x)`, `quantilesState(p1, ...)(x)`, `quantileExactState(p)(x)`, `quantileTDigestState(p)(x)`, `quantilesTDigestState(p1, ...)(x)` | `quantileIfState(p)(x, cond)`, `quantilesTDigestIfState(p1, ...)(x, cond)` | `quantileMerge(p)(col)`, `quantilesMerge(p1, ...)(col)`, `quantileExactMerge(p)(col)`, `quantilesExactMerge(p1, ...)(col)`, `quantileTDigestMerge(p)(col)`, `quantilesTDigestMerge(p1, ...)(col)`, `quantileIfMerge(p)(col)`, `quantileExactIfMerge(p)(col)` |
| **ArgMin / ArgMax** | `argMinState(v, o)`, `argMaxState(v, o)` | `argMinIfState(v, o, cond)`, `argMaxIfState(v, o, cond)` | `argMinMerge(col)` (`arg_min_merge`), `argMaxMerge(col)` (`arg_max_merge`), `argMinIfMerge(col)`, `argMaxIfMerge(col)` |

!!! note "Where `*State` Combinators Are Allowed"
    `*State` and `*IfState` combinators are supported inside `CREATE MATERIALIZED VIEW ... AS SELECT ...` definitions **and** inside derived subqueries/CTEs whose state columns are immediately merged by an outer `*Merge` / `*IfMerge` / `*MergeIf` query (e.g., `SELECT argMaxIfMerge(st) FROM (SELECT argMaxIfState(v, o, c) AS st FROM t GROUP BY k)`). Returning raw unmerged `*State` columns from a standalone top-level `SELECT` raises a validation error. `*Merge` combinators work in any `SELECT` over MV target tables, subqueries, or CTEs.

### End-to-End Example

```sql
CREATE TABLE IF NOT EXISTS mv_model_metrics (
    project_id LowCardinality(String),
    bucket DateTime64(9),
    model LowCardinality(String),
    calls AggregateFunction(count),
    errors AggregateFunction(countIf),
    spend AggregateFunction(sum, Float64),
    users AggregateFunction(uniq, String),
    lat_q AggregateFunction(quantilesTDigest(0.5, 0.95, 0.99), Float64)
) ENGINE = AggregatingMergeTree()
ORDER BY (project_id, bucket, model);

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_model_metrics_hourly
TO mv_model_metrics
POPULATE AS
SELECT
    project_id,
    toStartOfInterval(start_ns, INTERVAL 1 HOUR) AS bucket,
    model,
    countState() AS calls,
    countIfState(status = 'ERROR') AS errors,
    sumState(coalesce(cost_usd, 0.0)) AS spend,
    uniqState(user_id) AS users,
    quantilesTDigestState(0.5, 0.95, 0.99)(duration_ms) AS lat_q
FROM spans
GROUP BY project_id, bucket, model;

-- Roll up hourly states into daily totals using *Merge
SELECT
    toStartOfDay(bucket) AS day,
    model,
    countMerge(calls) AS total_calls,
    countMerge(errors) AS total_errors,
    ROUND(sumMerge(spend), 4) AS total_usd,
    uniqMerge(users) AS approx_unique_users,
    quantilesTDigestMerge(0.5, 0.95, 0.99)(lat_q) AS latency_p50_p95_p99
FROM mv_model_metrics
WHERE project_id = 'acme_prod'
GROUP BY day, model
ORDER BY day DESC, total_usd DESC;
```

---

## Window Functions

Window functions evaluate across partitions of rows defined by `OVER ([PARTITION BY ...] [ORDER BY ...])` without collapsing individual rows.

### Syntax

```sql
<window_function>( [args...] ) OVER (
    [ PARTITION BY col1 [, col2 ...] ]
    [ ORDER BY col1 [ ASC | DESC ] [, ...] ]
)
```

### Supported Window Functions

| Category | Function | Signature | Behavior |
| :--- | :--- | :--- | :--- |
| **Ranking** | **`ROW_NUMBER`** | `ROW_NUMBER() OVER (...)` | Sequential 1-based row number within each partition (`1, 2, 3, ...`). |
| **Ranking** | **`RANK`** | `RANK() OVER (...)` | Rank with gaps on ties (`1, 1, 3, ...`) determined by `ORDER BY` keys. |
| **Ranking** | **`DENSE_RANK`** | `DENSE_RANK() OVER (...)` | Rank without gaps on ties (`1, 1, 2, ...`). |
| **Offset** | **`LAG`** | `LAG(expr [, offset [, default]]) OVER (...)` | Value of `expr` from `offset` rows earlier in the partition (default `offset = 1`, `default = NULL`). |
| **Offset** | **`LEAD`** | `LEAD(expr [, offset [, default]]) OVER (...)` | Value of `expr` from `offset` rows later in the partition (default `offset = 1`, `default = NULL`). |
| **Value** | **`FIRST_VALUE`** | `FIRST_VALUE(expr) OVER (...)` | Value of `expr` in the first row of the partition. |
| **Value** | **`LAST_VALUE`** | `LAST_VALUE(expr) OVER (...)` | Value of `expr` in the last row of the partition. |
| **Extremum** | **`argMin`** / **`argMax`** | `argMin(val, ord) OVER (PARTITION BY ...)`, `argMax(val, ord) OVER (PARTITION BY ...)` | Value of `val` from the row in the partition with the minimum/maximum non-`NULL` `ord`. |
| **Weighted Quantile** | **`quantileExactWeighted`** | `quantileExactWeighted(p)(val, weight) OVER (PARTITION BY ...)` | Exact weighted quantile over the partition (`p` in `0.0..=1.0`). |
| **Aggregate** | **`COUNT`**, **`SUM`**, **`AVG`**, **`MIN`**, **`MAX`** | `SUM(expr) OVER (...)` | When `ORDER BY` is **omitted**, computes over the **entire partition**. When `ORDER BY` is **present**, computes a **running cumulative** value from the start of the partition through the current row (`UNBOUNDED PRECEDING TO CURRENT ROW`). |

### Example: Per-Trace Step Progression & Cost Share

```sql
SELECT
    trace_id,
    span_id,
    tool_name,
    duration_ms,
    cost_usd,
    ROW_NUMBER() OVER (PARTITION BY trace_id ORDER BY start_ns ASC) AS step_no,
    LAG(duration_ms, 1, 0.0) OVER (PARTITION BY trace_id ORDER BY start_ns ASC) AS prev_step_ms,
    LEAD(tool_name, 1, 'END') OVER (PARTITION BY trace_id ORDER BY start_ns ASC) AS next_tool,
    ROUND(SUM(cost_usd) OVER (PARTITION BY trace_id ORDER BY start_ns ASC), 5) AS running_cost_usd,
    ROUND(SUM(cost_usd) OVER (PARTITION BY trace_id), 5) AS trace_total_cost_usd,
    FIRST_VALUE(model) OVER (PARTITION BY trace_id ORDER BY start_ns ASC) AS entry_model
FROM spans
WHERE project_id = 'acme_prod'
ORDER BY trace_id, step_no
LIMIT 100;
```

---

## Post-Aggregate Expressions & `arrayJoin` Expansion

Scalar functions, postfix tuple/array indexing (e.g., `argMax(tuple(model, cost_usd), start_ns).1`), and arithmetic expressions can wrap aggregate functions directly inside `SELECT` and `HAVING` — e.g., `ROUND(100.0 * countIf(status = 'ERROR') / GREATEST(COUNT(*), 1), 2)` or `COALESCE(SUM(cost_usd), 0.0)`.

TrajectDB also supports **post-aggregate `arrayJoin(...)` expansion** (e.g., `SELECT trace_id, arrayJoin(groupArray(span_id)) AS sid FROM spans GROUP BY trace_id`), unnesting aggregated arrays into one output row per element after `GROUP BY` completes.

---

## See Also

- [Scalar Functions Reference](functions-scalar.md)
- [SELECT Queries & Clauses](statements-select.md)
- [DDL Statements — Materialized Views](statements-ddl.md#materialized-views-create-refresh-drop)
- [ATQL & AI Trajectory Queries](atql-and-ai-queries.md)
