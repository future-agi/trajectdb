# Aggregate, Combinator & Window Functions Reference

TrajectDB executes aggregations on a lock-free vectorized SIMD fast path locally and merges partial sketches (`HllSketch` + `DdSketch`) across distributed shards via Dremel V2 streaming aggregation. Every aggregate function, ClickHouse `*State` / `*Merge` combinator, and SQL window function is validated strictly prior to execution.

Ordinary queries, persisted materialized views and streaming rollups can use different representations for the same metric. Check the [generated function index](function-index.md) for accepted spellings and aliases.

---

## Core Aggregate Functions

| Function | Aliases / Forms | Return Type | Engine Behavior |
| :--- | :--- | :--- | :--- |
| **`count(*)`** | `count()` | `Int64` | Exact row count in group (including rows with `NULL`s). |
| **`count(expr)`** | — | `Int64` | Exact count of rows where `expr` is not `NULL`. |
| **`count(DISTINCT expr)`** | `uniqExact(expr)`, `uniq_exact(expr)` | `Int64` | Exact count of unique non-null values. In distributed queries, shards send their exact distinct keys and the coordinator takes their exact union. Memory grows with cardinality and queries can exceed the configured memory budget. |
| **`uniq(expr)`** | `uniqCombined(expr)`, `uniqHLL12(expr)` | `Int64` | Approximate count using sparse and dense HyperLogLog++ sketches, mergeable across shards. |
| **`sum(expr)`** | `sumOrNull(expr)` | `Int64` or `Float64` (nullable) | Numeric sum over non-`NULL` values (`NULL` if none). On the row executor and window-function paths, integer input is summed in `i128` and returned as `Int64` when the total fits in `Int64`, or `Float64` outside that range (ClickHouse wraps it). On the vectorized `spans` aggregate path, the general external-hash spill path, and the vectorized join path over custom tables, `sum` accumulates in `Float64` and returns `Float64`, rounding integer sums beyond 2^53; see [casts and arithmetic](../POSTGRES_CLICKHOUSE_PARITY.md). **PGwire upgrade note:** Result OIDs come from AST expression typing whenever a single `SELECT` statement (not a set operation such as `UNION`/`INTERSECT`/`EXCEPT`) parses directly or with every `$n` placeholder replaced by `NULL`; for set operations or when a `$n` placeholder sits in a literal-only position (such as `LIMIT`, `OFFSET`, `SAMPLE`, or `AS OF SNAPSHOT`/`TIMESTAMP`), `Describe('S')` (and `Execute` reusing those described types) falls back to the earlier text heuristic. Over PGwire (for select items that do not end in a top-level `::<type>` cast), `sum()` and window `SUM()` previously announced `FLOAT8` (OID 701) for all inputs, while `sumIf`/`sumOrNull` variants previously announced `TEXT` (OID 25). Under AST expression typing, all of them now announce input-dependent PostgreSQL OIDs: columns mapped to PostgreSQL `bigint` (`Int64`, `UInt32`, `UInt64`, `Int128`, `UInt128`, or integer literals) now announce `NUMERIC` (OID 1700), matching PostgreSQL's `sum(bigint) -> numeric` (overflowed totals are still sent as their `Float64` approximation under the `NUMERIC` OID); narrower integer and boolean columns (`Int8`, `Int16`, `Int32`, `UInt8`, `UInt16`, `Bool`, mapped to `INT2`/`INT4`/`BOOL`) now announce `INT8` (OID 20) instead of `FLOAT8` (or `TEXT` for `sumIf`/`sumOrNull`), matching PostgreSQL's `sum(smallint/integer) -> bigint`; float (`Float32`, `Float64`) and `Decimal`/`NUMERIC` inputs announce `FLOAT8` (OID 701). Under AST expression typing (without a trailing top-level `::<type>` cast), PGwire `if`, `CASE`, `multiIf`, and `+`/`-`/`*`/`%` expressions combining any `NUMERIC` operand (`Decimal`/`NUMERIC` columns, `NUMERIC` casts, or `sum()` over `bigint`-mapped columns) with integer operands announce `NUMERIC` (OID 1700, unspecified scale), while mixing `NUMERIC` or integer operands with a `Float32`/`Float64` operand or branch announces `FLOAT8` (OID 701). **Trailing `::<type>` cast precedence:** a select item ending in a top-level `::<type>` cast (before any alias) resolves to `<type>` before expression typing: `Describe('S')` announces `<type>`, and the simple protocol announces `<type>` unless the result values are incompatible with `<type>` (checked against all non-`NULL` values for `INT8` and the first non-`NULL` value for other OIDs), in which case it falls back to the value-inferred OID (for `::INT8`/`::BIGINT`, non-`NULL` float values that are all integral and within `Int64` range announce `INT8`, otherwise falling back to `FLOAT8`). |
| **`sumKahan(expr)`** | `sumKahanIf(expr, cond)` | `Float64` | Neumaier/Kahan compensated floating-point sum minimizing rounding error over millions of tiny costs/scores; distributed mergeable. |
| **`avg(expr)`** | `avgOrNull(expr)` | `Nullable(Float64)` | Arithmetic mean over non-`NULL` numeric values (`NULL` on empty group). |
| **`min(expr)`** | `minOrNull(expr)` | Same as input | Minimum non-`NULL` value (supports numeric, timestamp, boolean, string, and lexicographical `tuple(...)` columns; `NULL` on empty group). |
| **`max(expr)`** | `maxOrNull(expr)` | Same as input | Maximum non-`NULL` value (supports numeric, timestamp, boolean, string, and lexicographical `tuple(...)` columns; `NULL` on empty group). |
| **`any(expr)`** | — | Same as input | Returns the first non-`NULL` value encountered in the group (or `NULL` if none). |
| **`anyLast(expr)`** | — | Same as input | Returns the last non-`NULL` value encountered in the group (or `NULL` if none). |
| **`stddev(expr)`** | `stddevPop(expr)` | `Nullable(Float64)` | Population standard deviation computed with numerically stable **Welford / Chan** parallel algorithm. |
| **`stddevSamp(expr)`** | — | `Nullable(Float64)` | Sample standard deviation (Bessel-corrected $N - 1$ denominator; `NULL` if $N < 2$). |
| **`var(expr)`** | `varPop(expr)`, `variance(expr)` | `Nullable(Float64)` | Population variance computed with **Welford / Chan** algorithm. |
| **`varSamp(expr)`** | — | `Nullable(Float64)` | Sample variance (Bessel-corrected $N - 1$ denominator; `NULL` if $N < 2$). |
| **`corr(x, y)`** / **`covarPop(x, y)`** / **`covarSamp(x, y)`** | — | `Nullable(Float64)` | Bivariate Pearson correlation and population/sample covariance computed via Pébay's parallel mergeable covariance accumulator across shards. |
| **`hll_sketch(expr)`** | — | `String` | Returns Base64-encoded wire `HllSketch` for external or cross-tier merging. |
| **`ddsketch(expr)`** | — | `String` | Returns Base64-encoded wire `DdSketch` (1% relative accuracy) for mergeable quantiles. |

---

### Precision by execution path

| Path | Distinct count and percentile behavior |
| --- | --- |
| Row and custom-table queries | `COUNT(DISTINCT x)` and `uniqExact(x)` keep exact keys. `uniq` is an approximate function even if a particular plan computes the exact result. |
| Vectorized span queries | Exact distinct counts keep keys, without a threshold for switching to a sketch. For approximate results choose `uniq`. |
| Distributed queries | Shards send exact distinct keys, with memory and network use proportional to the data. The coordinator keeps the union of those keys exact, without a threshold for switching to a sketch. A memory limit can stop a query. |
| Incremental materialized views | `uniqExactState` shares the bounded `uniqState` implementation. Above [4,096 distinct keys per group](https://github.com/future-agi/trajectdb/blob/main/src/storage/materialized_views.rs) it converts to HyperLogLog. Incremental views reject `quantileExactState`, `quantilesExactState` and plain `quantileExact`/`quantilesExact` with an error, because their stored quantile state is approximate. Use `quantileState` or `quantileTDigestState`, a snapshot materialized view, or query raw observations when exact ranks are required. |
| Streaming rollup views | `COUNT(DISTINCT field)` is a HyperLogLog metric. |

The ordinary distinct-count paths are implemented in [`src/query/executor.rs`](https://github.com/future-agi/trajectdb/blob/main/src/query/executor.rs). The distributed exact-key merge is in [`src/cluster/coordinator.rs`](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs). For persisted views see `MvAggregateFunc`, `UNIQ_EXACT_CAP` and `QuantileState` in `src/storage/materialized_views.rs`. A derived subquery that immediately merges raw exact quantile samples uses a separate path.

`STDDEV`, `VAR` and `VARIANCE` use the population denominator here. PostgreSQL's `STDDEV` and `VARIANCE` use the sample denominator. Pick `stddevSamp` and `varSamp` for the sample versions.

<!-- test -->
```sql
-- expect [{"sd":1,"population":1,"sample":2}]
SELECT stddev(n) AS sd, variance(n) AS population, varSamp(n) AS sample
FROM (SELECT 1 AS n UNION ALL SELECT 3 AS n) t;
```

## Quantile & Percentile Functions

See the [execution paths and sketch thresholds](https://github.com/future-agi/trajectdb/blob/main/src/query/executor.rs) for query-time behavior. Persisted view states have separate limits.

TrajectDB supports ClickHouse parametric syntax (`quantile(0.95)(duration_ms)`), two-argument syntax (`quantile(0.95, duration_ms)`), shorthand percentile functions (`P50`, `P95`, `P99`), and PostgreSQL ordered-set syntax (`PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY duration_ms)`).

| Function | Syntax Forms | Return Type | Notes |
| :--- | :--- | :--- | :--- |
| **`p25`**, **`p50`**, **`p75`**, **`p90`**, **`p95`**, **`p99`** | `p95(expr)` | `Nullable(Float64)` | Direct percentile shorthands (exact locally, mergeable DDSketch across distributed shards). Exact evaluation keeps every finite value of the group in memory, charged to the `--max-query-memory-mb` budget, so a very large group can fail with a memory error instead of returning an estimate. See [Limits](#limits). |
| **`median`** | `median(expr)` | `Nullable(Float64)` | Equivalent to `p50(expr)`. |
| **`quantile`** / **`quantileTDigest`** | `quantile(p)(expr)` or `quantile(p, expr)` | `Nullable(Float64)` | Accepts fraction `0.0..=1.0` (e.g., `0.95`) or percentage `0..=100` (e.g., `95`). On the vectorized `spans` fast path, exact up to 2,048 values per group and switches to `DdSketch(0.01)` (~1% relative error) above 2,048 values. |
| **`quantileExact`** | `quantileExact(p)(expr)` or `quantileExact(p, expr)` | `Nullable(Float64)` | Selects the value at zero-based rank `min(floor(p * n), n - 1)` among sorted non-null samples. For `1, 2, 3, 4`, the median rank returns `3`. Distributed queries merge raw samples, so memory and network usage grow with the group size. |
| **`quantiles`** / **`quantilesTDigest`** | `quantilesTDigest(0.5, 0.95, 0.99)(expr)` | `Array(Float64)` | Computes multiple quantiles in a single pass (exact up to 2,048 values per group, `DdSketch(0.01)` ~1% relative error above 2,048 on vectorized `spans`). |
| **`quantilesExact`** | `quantilesExact(0.5, 0.95, 0.99)(expr)` | `Array(Float64)` | Returns one observed value per level, using the same rank rule as `quantileExact`. The `If` variants apply the condition before choosing ranks. |
| **`quantileIf`** / **`quantileExactIf`** / **`quantileTDigestIf`** | `quantileIf(p)(expr, cond)` | `Nullable(Float64)` | Conditional single quantile over rows where `cond` is truthy. |
| **`quantilesIf`** / **`quantilesExactIf`** / **`quantilesTDigestIf`** | `quantilesTDigestIf(0.5, 0.95)(expr, cond)` | `Array(Float64)` | Conditional multi-quantile vector over rows where `cond` is truthy. |
| **`quantileExactWeighted`** / **`quantileExactWeightedIf`** | `quantileExactWeighted(p)(val, weight)` / `quantilesExactWeighted(p1, ...)(val, weight)` | `Nullable(Float64)` / `Array(Float64)` | Exact integer/float-weighted quantile (distributed mergeable across shards via exact weighted-pair accumulators, and supported in `OVER (PARTITION BY ...)` windows). |
| **`PERCENTILE_CONT`** | `PERCENTILE_CONT(p) WITHIN GROUP (ORDER BY expr [ASC\|DESC])` | `Nullable(Float64)` | PostgreSQL continuous ordered-set aggregate (linear interpolation; automatically inverts `p -> 1 - p` when `DESC` is specified). |
| **`PERCENTILE_DISC`** | `PERCENTILE_DISC(p) WITHIN GROUP (ORDER BY expr [ASC\|DESC]) [FILTER (WHERE cond)]` | Same as `expr` | PostgreSQL discrete ordered-set aggregate: sorts non-`NULL`, finite inputs in the requested `ASC`/`DESC` direction (without `1 - p` inversion) and returns the exact input element at index `max(ceil(p * n) - 1, 0)` with no linear interpolation or DDSketch approximation across single-node (preserving exact `Int64` precision on integer columns and integer attributes; vectorized sample growth is charged to the query memory budget), disk spill, and distributed shards (the coordinator merges every shard's raw values, so its memory and network use grow with the group size). Rejected in ClickHouse-form incremental materialized views (for example `ENGINE = AggregatingMergeTree`, `TO`, `ORDER BY`, `POPULATE`, or a `*State` body); a plain `CREATE MATERIALIZED VIEW name AS SELECT ...` snapshot view accepts it, including `UNION ALL` bodies. |

<!-- test -->
```sql
-- expect [{"observed":2,"interpolated":2.5}]
SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY n) AS observed,
       PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY n) AS interpolated
FROM (SELECT 1 AS n UNION ALL SELECT 2 AS n UNION ALL SELECT 3 AS n UNION ALL SELECT 4 AS n) t;
```

This produces `2` and `2.5` respectively. See [the percentile tests](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_tra57_percentile_disc.rs) for ordering, type and spill cases.

<!-- test -->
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
| **`pass_at_k`** | — | `pass_at_k(pass_expr, k)` | `Float64` | Unbiased Chen et al. $\text{pass}@k = 1 - \frac{\binom{n-c}{k}}{\binom{n}{k}}$ estimator for agent/coding eval benchmarks (`k` clamped `1..=1000`). Accepts `Bool`, `Float >= 0.5`, or `Int > 0`. Treats all rows in the group as trials of a single task; for multi-item leaderboards, aggregate per `(experiment_id, dataset_item_id)` first and average per experiment. |
| **`pass_pow_k`** | — | `pass_pow_k(pass_expr, k)` | `Float64` | Unbiased Tau-bench consistency metric $\text{pass}^k = \frac{\binom{c}{k}}{\binom{n}{k}}$ (falling back to $(c/n)^k$ when $n < k$) measuring reliable repeated execution across $k$ trials. Treats all rows in the group as trials of a single task; for multi-item leaderboards, aggregate per `(experiment_id, dataset_item_id)` first and average per experiment. |

<!-- test -->
```sql
-- Experiment leaderboard with per-item unbiased pass@k and pass^k (matching DIFF EXPERIMENTS)
SELECT
    experiment_id,
    SUM(item_runs) AS eval_runs,
    ROUND(AVG(item_pass_at_1), 3) AS pass_at_1,
    ROUND(AVG(item_pass_at_5), 3) AS pass_at_5,
    ROUND(AVG(item_pass_pow_3), 3) AS pass_pow_3,
    argMax(latest_eval_ver, latest_ts) AS latest_eval_ver
FROM (
    SELECT
        experiment_id,
        dataset_item_id,
        COUNT(*) AS item_runs,
        pass_at_k(pass, 1) AS item_pass_at_1,
        pass_at_k(pass, 5) AS item_pass_at_5,
        pass_pow_k(pass, 3) AS item_pass_pow_3,
        argMax(evaluator_version, created_ns) AS latest_eval_ver,
        MAX(created_ns) AS latest_ts
    FROM scores
    WHERE name = 'correctness'
    GROUP BY experiment_id, dataset_item_id
) AS per_item
GROUP BY experiment_id
ORDER BY pass_at_1 DESC;
```

---

## Conditional Aggregates (`*If` & ANSI `FILTER (WHERE ...)`)

Filter rows inside individual aggregate expressions without splitting into multiple queries or subqueries. Both ClickHouse `*If` functions and ANSI/PostgreSQL `FILTER (WHERE ...)` clauses are supported. The table below shows the empty result for each function. `SUM(x) FILTER (WHERE c)` follows `sumIf` and returns zero. Use `sumOrNull(x) FILTER (WHERE c)` for a null result.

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

<!-- test -->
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
2. **Query Phase (`*Merge`)**: Queries against the MV target table call `*Merge` combinators to merge partial states across time buckets, shards, or dimensions into final values. Cardinality and quantile states can be approximate, including the `Exact` spellings above.

### Selected `*State` / `*Merge` / `*IfMerge` / `*MergeIf` Matrix

| Family | `*State` Combinator(s) | `*IfState` Combinator(s) | `*Merge` / `*IfMerge` / `*MergeIf` Combinator(s) |
| :--- | :--- | :--- | :--- |
| **Count** | `countState()` | `countIfState(cond)` | `countMerge(col)`, `countIfMerge(col)`, `countMergeIf(col, cond)` |
| **Sum** | `sumState(x)` | `sumIfState(x, cond)` | `sumMerge(col)`, `sumIfMerge(col)`, `sumMergeIf(col, cond)` |
| **Average** | `avgState(x)` | `avgIfState(x, cond)` | `avgMerge(col)`, `avgIfMerge(col)` |
| **Min / Max** | `minState(x)`, `maxState(x)` | `minIfState(x, cond)`, `maxIfState(x, cond)` | `minMerge(col)`, `maxMerge(col)`, `minIfMerge(col)`, `maxIfMerge(col)` |
| **Cardinality** | `uniqState(x)`, `uniqExactState(x)` | `uniqIfState(x, cond)`, `uniqExactIfState(x, cond)` | `uniqMerge(col)`, `uniqExactMerge(col)`, `uniqIfMerge(col)`, `uniqExactIfMerge(col)` |
| **Quantiles** | `quantileState(p)(x)`, `quantilesState(p1, ...)(x)`, `quantileTDigestState(p)(x)`, `quantilesTDigestState(p1, ...)(x)` | `quantileIfState(p)(x, cond)`, `quantilesTDigestIfState(p1, ...)(x, cond)` | `quantileMerge(p)(col)`, `quantilesMerge(p1, ...)(col)`, `quantileExactMerge(p)(col)`, `quantilesExactMerge(p1, ...)(col)`, `quantileTDigestMerge(p)(col)`, `quantilesTDigestMerge(p1, ...)(col)`, `quantileIfMerge(p)(col)`, `quantileExactIfMerge(p)(col)` |
| **ArgMin / ArgMax** | `argMinState(v, o)`, `argMaxState(v, o)` | `argMinIfState(v, o, cond)`, `argMaxIfState(v, o, cond)` | `argMinMerge(col)` (`arg_min_merge`), `argMaxMerge(col)` (`arg_max_merge`), `argMinIfMerge(col)`, `argMaxIfMerge(col)` |

!!! note "Where `*State` Combinators Are Allowed"
    `*State` and `*IfState` combinators are supported inside `CREATE MATERIALIZED VIEW ... AS SELECT ...` definitions **and** inside derived subqueries/CTEs whose state columns are immediately merged by an outer `*Merge` / `*IfMerge` / `*MergeIf` query (e.g., `SELECT argMaxIfMerge(st) FROM (SELECT argMaxIfState(v, o, c) AS st FROM t GROUP BY k)`). Returning raw unmerged `*State` columns from a standalone top-level `SELECT` raises a validation error. `*Merge` combinators work in any `SELECT` over MV target tables, subqueries, or CTEs.

### End-to-End Example

<!-- test -->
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

<!-- illustrative -->
```text
<window_function>( [args...] ) OVER (
    [ PARTITION BY col1 [, col2 ...] ]
    [ ORDER BY col1 [ ASC | DESC ] [, ...] ]
)
```

### Frames and ties

Without `ORDER BY` the default frame covers the entire partition. With `ORDER BY` it is `RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW`. Rows with equal ordering keys are peers. A running sum includes every peer at that key, and `LAST_VALUE` returns the last peer's value. Add a unique ordering key if order among ties matters.

Use `ROWS` for physical offsets, or `RANGE` for peers and numeric order-key offsets. Specify `BETWEEN start AND end` with `CURRENT ROW`, a nonnegative integer `PRECEDING` or `FOLLOWING`, or unbounded outer endpoints. A single preceding bound ends at the current row. For the last value across the entire ordered partition, include `UNBOUNDED FOLLOWING`.

<!-- test -->
```sql
-- expect [{"n":1,"bucket":1,"current_peer":1,"last_in_group":3},{"n":2,"bucket":1,"current_peer":2,"last_in_group":3},{"n":3,"bucket":2,"current_peer":3,"last_in_group":3}]
SELECT n, NTILE(2) OVER (ORDER BY n) AS bucket,
       LAST_VALUE(n) OVER (ORDER BY n) AS current_peer,
       LAST_VALUE(n) OVER (
           ORDER BY n ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
       ) AS last_in_group
FROM (SELECT 1 AS n UNION ALL SELECT 2 AS n UNION ALL SELECT 3 AS n) t
ORDER BY n;
```

Check the difference on a pair of tied keys. The `RANGE` sum includes both peers, while the `ROWS` sum uses the explicit tie breaker.

<!-- test -->
```sql
-- expect [{"id":1,"by_key":3,"by_row":1},{"id":2,"by_key":3,"by_row":3}]
SELECT id,
       sum(id) OVER (ORDER BY k RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS by_key,
       sum(id) OVER (ORDER BY k, id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS by_row
FROM (SELECT 1 AS id, 0 AS k UNION ALL SELECT 2 AS id, 0 AS k) t
ORDER BY id;
```

### Supported Window Functions

| Category | Function | Signature | Behavior |
| :--- | :--- | :--- | :--- |
| **Ranking** | **`ROW_NUMBER`** | `ROW_NUMBER() OVER (...)` | Sequential 1-based row number within each partition (`1, 2, 3, ...`). |
| **Ranking** | **`NTILE`** | `NTILE(n) OVER (ORDER BY key)` | Divides ordered rows into numbered buckets. Tied rows can fall into separate buckets. |
| **Ranking** | **`RANK`** | `RANK() OVER (...)` | Rank with gaps on ties (`1, 1, 3, ...`) determined by `ORDER BY` keys. |
| **Ranking** | **`DENSE_RANK`** | `DENSE_RANK() OVER (...)` | Rank without gaps on ties (`1, 1, 2, ...`). |
| **Offset** | **`LAG`** | `LAG(expr [, offset [, default]]) OVER (...)` | Value of `expr` from `offset` rows earlier in the partition (default `offset = 1`, `default = NULL`). |
| **Offset** | **`LEAD`** | `LEAD(expr [, offset [, default]]) OVER (...)` | Value of `expr` from `offset` rows later in the partition (default `offset = 1`, `default = NULL`). |
| **Value** | **`FIRST_VALUE`** | `FIRST_VALUE(expr) OVER (...)` | Value of `expr` in the first row of the frame. |
| **Value** | **`LAST_VALUE`** | `LAST_VALUE(expr) OVER (...)` | Value of `expr` at the end of the frame, the last peer by default with ordering. |
| **Extremum** | **`argMin`** / **`argMax`** | `argMin(val, ord) OVER (PARTITION BY ...)`, `argMax(val, ord) OVER (PARTITION BY ...)` | Value of `val` from the row in the partition with the minimum/maximum non-`NULL` `ord`. |
| **Weighted Quantile** | **`quantileExactWeighted`** | `quantileExactWeighted(p)(val, weight) OVER (PARTITION BY ...)` | Exact weighted quantile over the partition (`p` in `0.0..=1.0`). |
| **Aggregate** | **`COUNT`**, **`SUM`**, **`AVG`**, **`MIN`**, **`MAX`** | `SUM(expr) OVER (...)` | When `ORDER BY` is **omitted**, computes over the **entire partition**. When `ORDER BY` is **present**, computes a **running cumulative** value from the start of the partition through the current peer group by default. |

### Example: Per-Trace Step Progression & Cost Share

<!-- test -->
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

A multi-shard coordinator applies the ClickHouse calendar and type functions `toYear`, `toMonth`, `toDayOfMonth`, `toDayOfWeek`, `toStartOfYear`, `toStartOfQuarter`, `dateAdd`/`date_add` and `toTypeName` to the aggregates it merges from the shards, as in `toYear(min(start_ns))` or `dateAdd(day, 1, max(start_ns))`. There, `dateAdd` needs a constant unit that the function accepts. The coordinator does not read column types, so `toTypeName` reports the result type of an aggregate whose type does not depend on its argument (`count()` is `UInt64`). For `min`, `max`, `sum` or `any` of a column it can report a type that differs from a single node.

TrajectDB also supports **post-aggregate `arrayJoin(...)` expansion** (e.g., `SELECT trace_id, arrayJoin(groupArray(span_id)) AS sid FROM spans GROUP BY trace_id`), unnesting aggregated arrays into one output row per element after `GROUP BY` completes.

---

## Limits

Exact distinct and quantile queries can exhaust their memory budget. Review [precision by execution path](#precision-by-execution-path) before persisting results.

`groupArray`, `groupArray(N)`, `groupUniqArray`, `groupArraySorted` and `string_agg` return every non-null element, or up to any explicit `N`, on both single nodes and multi-shard coordinators. On a single node they charge working memory against `--max-query-memory-mb` (`TRAJECTDB_MAX_QUERY_MEMORY_MB`, default 256 MiB); on a multi-shard coordinator the merge step charges working memory against `--coordinator-memory-limit-mb` (`TRAJECTDB_COORDINATOR_MEMORY_LIMIT_MB`, default 256 MiB) in addition to `--max-fanin-mb`. When an input exceeds the budget, the query fails with HTTP `429` rather than returning a silently truncated array or string. See [limits](../reference/limits.md).

On vectorized `spans` queries, `quantileExact`, `quantilesExact`, `p25` to `p99`, `median` and `PERCENTILE_DISC` keep every sample of a group and charge the budget as that group's sample buffer grows, with no fixed per-group sketch allowance. Exact functions over the same column share one buffer per group. `PERCENTILE_DISC` on an integer column keeps a separate `Int64` buffer. Ranks are selected in that buffer without copying it.

Memory for an exact quantile grows with the number of values, as in ClickHouse `quantileExact`. Each kept value is 8 bytes (`Float64` or `Int64`), and the budget is charged for the buffer's capacity. An unfiltered integer column is appended at its exact size. Other inputs grow the buffer by doubling, so the charged capacity can reach twice the number of values. With the default 256 MiB query budget, one ungrouped exact quantile therefore holds at most 33,554,432 values, and only when nothing else in the query has reserved memory. Where the buffer grows by doubling, the step after 16,777,216 values needs the whole budget, so the practical limit there is 16,777,216 values. Past that point the query fails with a resource-exhausted error instead of returning an estimate. Raise `--max-query-memory-mb` or use `quantile` for an estimate over larger inputs.

`quantileExact` and `quantilesExact` use the level as written: the rank is ClickHouse's `(size_t)(level * n)`, computed in binary floating point, or `n - 1` for a level of at least 1. A level above 1 is read as a percentage and divided by 100. Over no values `quantileExact` returns `NULL` and `quantilesExact` returns an array of `NULL` values; ClickHouse returns `nan` and zeros. Both return `Float64` for integer input; ClickHouse returns the input type.

## Not supported

Raw state values are unavailable as standalone top-level projections. Compressed quantile states cannot produce exact observations.

## See Also

- [Scalar Functions Reference](functions-scalar.md)
- [SELECT Queries & Clauses](statements-select.md)
- [DDL Statements — Materialized Views](statements-ddl.md#materialized-views-create-refresh-drop)
- [ATQL & AI Trajectory Queries](atql-and-ai-queries.md)
