# SELECT Queries & Clauses

`SELECT` retrieves, filters, joins, expands, aggregates, windows, sorts, and formats rows from built-in AI telemetry tables (`spans`, `traces`, `conversations`, `users`, `scores`, `memories`, `sensor_frames`, and more), user-defined `.ctseg` custom tables, incremental Materialized Views, and `system.*` introspection views.

Every query is validated before execution: calling an unrecognized SQL function fails fast with an explicit error (`unknown SQL function <name>`) rather than silently evaluating to `NULL`. When executed over the ClickHouse HTTP or Native TCP interfaces, `FORMAT JSON` and `FORMAT JSONCompact` infer accurate ClickHouse column types in `meta` — including online extension columns and `JSON`/`Dynamic` columns — even when a query returns zero rows.

An unknown column, however, can evaluate to `NULL` without an error. In a `WHERE` comparison this can remove all rows. Check the names in `DESCRIBE` or [system.columns](../reference/system-tables.md) when a query unexpectedly returns nothing.

---

## Syntax Grammar

<!-- illustrative -->
```text
[ EXPLAIN [ ANALYZE | ESTIMATE ] ]
[ WITH cte_name AS ( <select_stmt> ) [, ...] ]
SELECT [ DISTINCT ]
    * [ EXCEPT ( col1 [, ...] ) ]
  | alias.* [ EXCEPT ( col1 [, ...] ) ]
  | <expr> [ [ AS ] alias ] [, ...]
[ FROM <table_ref> [ FINAL ] [ [ AS ] table_alias ] ]
[ SAMPLE <factor> ]
[ [ LEFT | INNER ] ARRAY JOIN <expr> [ [ AS ] alias ] [, ...] ]
[ [ GLOBAL ] [ ANY | ALL | SEMI | ANTI | ASOF ]
  [ INNER | LEFT [ OUTER ] | RIGHT [ OUTER ] | FULL [ OUTER ] | CROSS ]
  JOIN <table_ref> [ FINAL ] [ [ AS ] join_alias ] [ ON <join_condition> | USING ( col [, ...] ) ] ] ...
[ PREWHERE <bool_expr> ]
[ WHERE <bool_expr> ]
[ GROUP BY <expr> [, ...] [ WITH ROLLUP ] ]
[ HAVING <bool_expr> ]
[ ORDER BY <expr> [ ASC | DESC ] [ NULLS FIRST | NULLS LAST ] [, ...] ]
[ LIMIT <n> BY <expr> [, ...] ]
[ LIMIT <count> | LIMIT <offset>, <count> ]
[ OFFSET <offset> ]
[ UNION [ ALL | DISTINCT ] | INTERSECT | EXCEPT <select_stmt> ] ...
[ SETTINGS key = value [, ...] ]
[ FORMAT <format_name> ]
```

A trailing output `FORMAT` applies over ClickHouse HTTP. Trailing `SETTINGS` are parsed and ignored (see [`SETTINGS`](#settings)).

!!! note "Parser & Complexity Guards"
    The SQL parser enforces strict safety limits to protect shared clusters from pathological queries: maximum nesting depth of **64**, maximum expression AST node count of **2,048**, and maximum chained set operations (`UNION`/`INTERSECT`/`EXCEPT`) of **32**.

---

## Lexical Rules: Identifiers, Strings & Comments

| Construct | Syntax | Behavior |
| :--- | :--- | :--- |
| **Line comment** | `-- comment` | Ignored to end of line. |
| **Block comment** | `/* comment */` | Terminated by `*/`; unterminated block comments raise a parse error. |
| **Standard SQL string** | `'hello''world'` | On Standard SQL endpoints (`POST`/`GET /api/v1/query`, PGwire `:5432`, Arrow Flight SQL `:4317`), `standard_conforming_strings = on` by default: backslashes (`\`) are literal characters and `''` escapes a single quote. Clients may opt into ClickHouse dialect on `/api/v1/query` by sending the header `X-TrajectDB-Sql-Dialect: clickhouse` (also forwarded internally by the Coordinator for ClickHouse queries). On ClickHouse HTTP (`POST /`) and ClickHouse Native TCP (`:9000`), single-quoted strings decode ClickHouse backslash escapes (`\'`, `\"`, `\\`, `\n`, `\r`, `\t`, `\0`, `\b`, `\f`, `\a`, `\v`, `\e`, `\xHH`, plus `''`; a backslash before `/`, `=`, a backtick or an ASCII control character is dropped, `\N` is an empty string, any other `\c` keeps its backslash, and a `\x` without two hex digits is a syntax error; note `\x80`–`\xFF` decodes as Unicode scalar `U+0080`..`U+00FF` in UTF-8 strings rather than raw invalid-UTF-8 bytes) and `LIKE`/`ILIKE` honor `\` escaping. |
| **PostgreSQL escape string** | `E'line1\nline2\t\\'` | Decodes `\b`, `\f`, `\n`, `\r`, `\t`, `\v`, one to three octal digits (`\101`), `\x` with one or two hex digits, `\uXXXX` and `\UXXXXXXXX` (UTF-16 pairs are joined); any other character after a backslash stands for itself (`e'...'` also accepted). Octal and hex escapes give bytes, which must form valid UTF-8 (`E'\xc3\xa9'` is `é`); a zero byte, a malformed `\u` or `\U` and an unpaired surrogate are errors. On a Multi-Raft shard, a write is refused when its `E'...'` strings use an escape other than `\n`, `\t`, `\r`, `\\` and `\'`, because replicas would store it differently: write the character itself. |
| **Double-quoted expression** | `"user_id"` | String literal. `SELECT "user_id"` returns text and `WHERE "status" = 'ERROR'` compares two constant strings. Check PGwire and BI-generated SQL. Only backticks quote identifiers. |
| **Backtick identifier** | `` `my-col` `` | ClickHouse-style identifier quoting; double backticks (```` `` ````) escape a literal backtick. |
| **Array literal** | `['a', 'b', 'c']` | Constructs a typed JSON array value; equivalent to `array('a', 'b', 'c')`. |
| **Tuple literal** | `('prod', 42)` | Constructs a tuple value for composite dictionary keys, keyset comparisons, or `tuple(...)` expressions. |
| **Type cast (`::` & `CAST`)** | `expr::Type`, `CAST(expr, 'Type')`, `CAST(expr AS Type)` | Supports PostgreSQL/ClickHouse `::` casts (e.g., `['...']::Array(UUID)`) and 2-argument ClickHouse `CAST(NULL, 'Nullable(Float64)')`, unwrapping `Nullable(...)`, `LowCardinality(...)`, `Array(...)`, `Decimal*`, `DateTime*`, `Int*`, and `UInt*`. Type names use the same aliases as table definitions, including `INT2`, `INT4`, `FLOAT4`, `FLOAT8`, `TINYINT`, `SMALLINT` and `NUMERIC(p,s)`. Unknown targets raise a query error. |
| **Typed JSON dot-path** | `col.path.sub.:Type` | ClickHouse 25.x typed JSON path extraction (e.g., `attributes_extra.gen_ai.request.model.:String`, `resource_attrs.service.name.:String`). |
| **Postfix tuple access** | `expr.1`, `expr.2` | **1-based** tuple element extraction on any expression (e.g., `argMax(tuple(x, y), _version).1`, `usage_metrics.2`, `tupleElement(e, 10).1`), while preserving **0-based** JSON dot-path array traversal (`payload.items.0.name`). |
| **Postfix subscripting** | `expr[index_expr]` | Arbitrary expression indexing on arrays and maps (e.g., `arrayMap(x -> x * 2, arr)[1]`, `arr[tupleElement(g, 2)]`). |
| **Numeric literals** | `42`, `3.14`, `1e-5`, `2.5E+3` | Signed 64-bit integers and 64-bit IEEE-754 floats (including scientific notation). |

---

## Clause Reference

### `WITH` (Common Table Expressions)

Define one or more named non-recursive Common Table Expressions (CTEs) scoped to the outer `SELECT`. CTEs can reference earlier CTEs, participate in `JOIN`s, and be reused across `UNION`/`INTERSECT`/`EXCEPT` queries.

<!-- test -->
```sql
WITH
    error_traces AS (
        SELECT trace_id, COUNT(*) AS err_spans
        FROM spans
        WHERE status = 'ERROR'
        GROUP BY trace_id
    ),
    scored_traces AS (
        SELECT trace_id, AVG(value_num) AS avg_score
        FROM scores
        WHERE name = 'correctness'
        GROUP BY trace_id
    )
SELECT
    e.trace_id,
    e.err_spans,
    COALESCE(s.avg_score, 0.0) AS correctness
FROM error_traces e
LEFT JOIN scored_traces s ON e.trace_id = s.trace_id
ORDER BY e.err_spans DESC
LIMIT 20;
```

!!! note "Scope Boundary"
    Non-recursive CTEs and both uncorrelated and correlated `IN` / `NOT IN` / `EXISTS` / scalar subqueries are supported in `SELECT`. Recursive CTEs (`WITH RECURSIVE`) are not supported; for parent-child trace trees, use [`SHOW TREE` or self-joins on `parent_span_id`](atql-and-ai-queries.md).

### Correlated subqueries

Use an outer alias in the predicate of a scalar subquery, `[NOT] EXISTS` or `[NOT] IN`. For example, the inner comparison below references `a.n`.

<!-- test -->
```sql
-- expect [{"n":1}]
SELECT n FROM (SELECT 1 AS n) a
WHERE EXISTS (SELECT 1 FROM (SELECT 1 AS k) b WHERE b.k = a.n);
```

A correlated mutation can fail with `correlated subqueries are not supported in DELETE/UPDATE/ALTER TABLE DML predicates or assignments`. Precompute keys or use an uncorrelated subquery.

---

### `SELECT`, `* EXCEPT (...)`, Alias Reuse & `DISTINCT`

- `SELECT *` projects all columns of the source table (including dynamically added online extension columns on `spans`/`scores` and declared columns on custom tables).
- **`SELECT * EXCEPT (col1, col2)`**, **`SELECT alias.*`**, and **`SELECT alias.* EXCEPT (col1, ...)`** exclude specified columns cleanly from wildcard projections.
- Omitting the `FROM` clause evaluates scalar expressions against an implicit single-row dual table (`__dual__`), e.g. `SELECT 1 + 1 AS two, now64(3), version();`.
- `SELECT DISTINCT` deduplicates output rows using exact typed equality across all projected columns.
- Column aliases may be declared with `AS alias` or bare `alias` (whenever `alias` is not a reserved clause keyword). ClickHouse-style **SELECT-list alias reuse** is supported in subsequent projections and in `WHERE`, and qualified column references emit bare output column names (`SELECT eu.end_user_id` -> `end_user_id`).
- **Post-aggregate `arrayJoin(...)`**: `SELECT trace_id, arrayJoin(groupArray(span_id)) AS sid FROM spans GROUP BY trace_id` expands aggregated arrays into one output row per element after `GROUP BY`.

<!-- test -->
```sql
-- Wildcard exclusion, typed JSON path, postfix tuple access & cast syntax
SELECT
    * EXCEPT (input_messages, output_text),
    attributes_extra.gen_ai.request.model.:String AS gen_ai_model,
    CAST(cost_usd, 'Nullable(Float64)') AS cost_num,
    ['claude-sonnet-4', 'gpt-4o']::Array(String) AS target_models
FROM spans
WHERE project_id = 'acme_prod'
LIMIT 20;
```

---

### `FROM` & `FINAL`

`FROM` accepts any of the following table references:

| Table Reference Form | Examples | Notes |
| :--- | :--- | :--- |
| **Built-in tables & aliases** | `spans`, `observations`, `traces`, `users`, `conversations`, `sessions`, `scores`, `annotations`, `memories`, `sensor_frames`, `attribute_catalog` | See [Built-in Tables](../reference/built-in-tables.md) for full schemas. |
| **Database-qualified tables** | `default.spans`, `analytics.eval_runs` | The qualifier must match the table's database. Unqualified names use the session or request database, otherwise `default`. `system.*` is always available. |
| **System virtual tables** | `system.tables`, `system.columns`, `system.parts`, `system.query_log`, `system.processes`, `system.migrations` | See [System Tables](../reference/system-tables.md). |
| **User-defined custom tables** | `customer_eval_runs`, `billing_ledger` | Disk-paged `.ctseg` tables created via `CREATE TABLE`. |
| **Materialized Views** | `mv_hourly_spend`, `mv_target_hourly` | Query incrementally maintained MV state with `*Merge` functions. |
| **Parameterized built-in views** | `dataset('golden_v1')`, `dataset('golden_v1', 2)`, `experiment('exp_prompt_v2')` | Versioned dataset snapshots and experiment-scoped trace views. |
| **Derived table (subquery)** | `FROM (SELECT ... FROM spans) sub` | Arbitrary nested `SELECT` subquery with optional alias. |

#### `FINAL` Modifier

Place `FINAL` after the table name (before or after its alias) on `ReplacingMergeTree`, `SummingMergeTree`, `CollapsingMergeTree`, or `VersionedCollapsingMergeTree` tables to force on-read deduplication, LWW version resolution, and tombstone filtering (`is_deleted = 1` / `_peerdb_is_deleted = 1`) across all uncompacted memtable rows and `.ctseg` segments:

<!-- test -->
```sql
CREATE TABLE select_runs (run_id String, trace_id String, status String, project_id String, score Float64)
ENGINE = ReplacingMergeTree() ORDER BY run_id;
-- Both placements are accepted
SELECT run_id, status, score
FROM select_runs FINAL AS r
WHERE r.project_id = 'acme_prod';

SELECT r.run_id, s.model, s.cost_usd
FROM select_runs r FINAL
JOIN spans s ON r.trace_id = s.trace_id;
```

#### Read-time last-write-wins on `spans`

When spans carry `_version`, `_peerdb_version`, `is_deleted` or `_peerdb_is_deleted` attributes, a `spans` query that reads whole spans (for example with a window function, or under a row policy) keeps only the winning version of each span key (the highest version; a tombstone removes the key). Without joins or `ARRAY JOIN`, the top-level `AND` conditions of its `WHERE` on core span columns and `spans` extension columns are evaluated on every version before the version is charged to `max_query_memory_bytes` as a whole span (512 bytes plus its output text). Every version still competes for its key, so a higher version that fails the conditions hides a lower one that passes, as if the query deduplicated first and filtered after. A key whose winning version fails the conditions, or is a tombstone, costs one key entry of about 200 bytes plus its tenant scope and raw span ID instead of a whole span. The key entries still grow with the number of distinct span keys read, so under the default 256 MiB budget such a query can read about one million distinct span keys from the segments and memtable it scans, fewer when many versions pass the conditions; narrow the time range or the trace IDs for larger scans. A query run during replicated apply does not filter before deduplication and charges every version as a whole span, so its memory use is the same on every replica. `trace_id = ...` and `trace_id IN (...)` conditions skip whole segments under read-time last-write-wins, since every version of a key has the same trace ID. They are the only conditions that do: other conditions, including time ranges and `span_id` conditions, do not skip segments or row groups under read-time last-write-wins, so every key in the scanned segments costs at least a key entry. A narrower time range lowers the number of versions charged as whole spans, not the number of key entries. Queries that call `BM25_SCORE` still charge every version as a whole span before `WHERE`, and read every segment even with `trace_id` conditions.

---

### `SAMPLE`

`SAMPLE <factor>` applies deterministic fractional sampling (e.g., `SAMPLE 0.1` for 10% of rows) before aggregation or projection, ideal for exploratory latency and cost dashboards over very large span windows. It takes a numeric fraction only, not a target row count or a ratio expression. The table declaration `SAMPLE BY` is discarded.

<!-- test -->
```sql
SELECT
    model,
    COUNT(*) * 10 AS estimated_calls,
    AVG(duration_ms) AS avg_latency_ms
FROM spans
SAMPLE 0.1
WHERE project_id = 'acme_prod'
GROUP BY model;
```

---

### `[LEFT | INNER] ARRAY JOIN`

ClickHouse-style `ARRAY JOIN` unnests an array-valued expression into one output row per array element while duplicating all other columns of the source row.

| Variant | Empty / `NULL` Array Behavior |
| :--- | :--- |
| `ARRAY JOIN` / `INNER ARRAY JOIN` | Rows whose array expression is empty (`[]`) or `NULL` are **dropped**. |
| `LEFT ARRAY JOIN` | Rows whose array expression is empty (`[]`) or `NULL` are **preserved** with `NULL` for the joined element alias. |

Multiple expressions may be unnested in a single clause separated by commas.

<!-- test -->
```sql
-- Unnest comma-separated tags from a shredded attribute, filtering empty entries
SELECT
    tag,
    COUNT(*) AS span_count,
    SUM(cost_usd) AS total_cost_usd
FROM spans
LEFT ARRAY JOIN arrayFilter(t -> notEmpty(t), splitByChar(',', attributes->'tags_csv')) AS tag
WHERE project_id = 'acme_prod'
GROUP BY tag
ORDER BY span_count DESC
LIMIT 25;
```

---

### `JOIN`

TrajectDB executes `JOIN`s using an $O(N + M)$ hash join on equality predicates (and nested-loop fallback for non-equi predicates). In multi-shard clusters, cross-shard `JOIN`s execute via the Coordinator's Arrow IPC Shuffle Exchange while strictly enforcing RBAC, Row-Level Security (RLS), and `.tdv` live-row masks. Cross-shard shuffle `JOIN` and `users`/`conversations` queries refuse dictionary lookup functions (`dictGet*`, `dictHas`) and secondary-index predicates (`MATCHES`, `SIMILAR_TO`, `TRAJECTORY`) with HTTP 400. Likewise, outer queries over derived tables (`SELECT ... FROM (subquery)`) on a multi-shard coordinator refuse scalar functions, regex operators, or expressions outside the coordinator post-merge scalar subset with HTTP 400—compute them inside the subquery instead.

| Join Type | Syntax | Unmatched Left Rows | Unmatched Right Rows |
| :--- | :--- | :--- | :--- |
| **Inner Join** | `[INNER] JOIN t ON cond` | Dropped | Dropped |
| **Left Outer Join** | `LEFT [OUTER] JOIN t ON cond` | Preserved (`NULL` right cols) | Dropped |
| **Right Outer Join** | `RIGHT [OUTER] JOIN t ON cond` | Dropped | Preserved (`NULL` left cols) |
| **Full Outer Join** | `FULL [OUTER] JOIN t ON cond` | Preserved (`NULL` right cols) | Preserved (`NULL` left cols) |
| **Cross Join** | `CROSS JOIN t` | Cartesian product | Cartesian product |
| **ClickHouse Join Modifiers** | `[GLOBAL] [ANY \| ALL \| SEMI \| ANTI \| ASOF] [LEFT \| INNER \| ...] JOIN t ON cond` | `SEMI` keeps matched left rows; `ANTI` keeps unmatched left rows; `ANY` matches at most one right row per left row; `ASOF` matches nearest inequality key; `GLOBAL` / `ALL` accepted for ClickHouse dialect parity. | — |

For equal column names use `JOIN ... USING (name)`. Use `NULLS FIRST` or `NULLS LAST` after an ordering term to place missing values explicitly.

<!-- test -->
```sql
-- expect [{"dummy":0}]
SELECT a.dummy FROM system.one a JOIN system.one b USING (dummy)
ORDER BY a.dummy NULLS LAST;
CREATE TABLE customer_registry (user_id String, tier String)
ENGINE = ReplacingMergeTree() ORDER BY user_id;
-- Join built-in spans with mutable Eval LSM scores and a custom ReplacingMergeTree table
SELECT
    s.trace_id,
    s.model,
    s.duration_ms,
    sc.value_num AS correctness,
    r.tier AS customer_tier
FROM spans s
LEFT JOIN scores sc ON s.trace_id = sc.trace_id AND sc.name = 'correctness'
INNER JOIN customer_registry FINAL r ON s.user_id = r.user_id
WHERE s.project_id = 'acme_prod'
  AND s.kind = 'LLM'
ORDER BY s.start_ns DESC
LIMIT 50;
```

---

### `PREWHERE` & `WHERE`

A flat series of `AND` or `OR` conditions accepts up to 128 operands per operator. `AND` binds more tightly than `OR`. The parser preserves operand order and groups adjacent terms into a balanced tree, so 128 comparisons add seven logical levels. The query-wide expression budget and nesting limits still apply to the conditions themselves.

Both `PREWHERE` and `WHERE` filter rows prior to grouping and projection. When both clauses are present, TrajectDB conjoins them (`PREWHERE AND WHERE`) and pushes selective predicates down to `.tseg`/`.ctseg` min/max zone maps, Split-Block Bloom filters, trigram Blooms, and the `.tidx` Unicode FST inverted index.

#### Supported Filter Operators

| Category | Operators | Index Pushdown |
| :--- | :--- | :--- |
| **Comparison** | `=`, `!=`, `<>`, `<`, `<=`, `>`, `>=` | Min/max zone maps on timestamps, latency, cost, tokens, numeric shredded attrs, and `.ctseg` columns; Bloom filters on `trace_id`, `user_id`, `conversation_id`, `project_id`, `model`, `tool_name`, `experiment_id`, and `attributes->'key'`. Supports exact typed **lexicographical tuple keyset comparisons** such as `(start_ns, span_id) < (1735689600000000000, 'span_99')` and `tuple(a, b) > tuple(c, d)`. A number compared with a quoted string, an HTTP `%(name)s` value, or a PostgreSQL wire parameter sent as `NUMERIC`, text or untyped compares as a number: `input_tokens >= '500'` keeps 1200 and drops 60. A string that is not a number, compared with a numeric column or value, fails with SQLSTATE `22P02`, in `SELECT`, `UPDATE` and `DELETE` alike; it never falls back to a text comparison. A span attribute or JSON value that holds a non-numeric label does not match a number bound such as `5` and raises no error. Timestamp columns compare with date-time strings as timestamps. |
| **Range** | `BETWEEN a AND b`, `NOT BETWEEN a AND b` | Inclusive bounds; zone-map pushdown on un-negated `BETWEEN`. |
| **Wildcard pattern** | `LIKE`, `NOT LIKE`, `ILIKE`, `NOT ILIKE` | `%` (any sequence) and `_` (single char). Literal runs $\ge 3$ bytes push down into trigram Blooms and `.tidx` FST. |
| **Linear-time Regex** | `~` (CS), `~*` (CI), `!~`, `!~*`, `[NOT] REGEXP`, `[NOT] RLIKE`, `REGEXP_LIKE(s, pat [, 'i'])`, `match(s, pat)` | Pure-Rust Thompson NFA ($O(N \cdot M)$, immune to ReDoS). Literal substrings extracted from the regex AST push down into trigram Blooms. |
| **Membership** | `[GLOBAL] [NOT] IN (v1, v2, ...)`, `[GLOBAL] [NOT] IN (SELECT ...)`, `(a, b) [GLOBAL] [NOT] IN ((v1, v2), ...)` / `(SELECT ...)` | Supports single-column and multi-column tuple membership lists/subqueries and ClickHouse `GLOBAL [NOT] IN`; strict SQL 3-valued logic for `NULL`s. |
| **Existence** | `EXISTS (SELECT ...)` | Evaluates subquery once and short-circuits on non-empty result. |
| **Nullability** | `IS NULL`, `IS NOT NULL`, `isNull(x)`, `isNotNull(x)` | Exact null checks across core columns and sparse shredded attributes. |
| **Boolean Algebra** | `AND`, `OR`, `NOT` | Strict SQL 3-valued logic (see below). |
| **AI-Native Predicates** | `MATCHES '...'`, `SIMILAR_TO '...' [TOP k]`, `TRAJECTORY '...'`, `SEARCH_TEXT('...')`, `ANY_ATTR_CONTAINS('...')` | BM25 FST, filtered similarity search, and structural trajectory matcher. See [ATQL & AI Queries](atql-and-ai-queries.md). |

When one operand is a number and the other is a string, SQL comparisons parse the string as a number. For example, `input_tokens >= '500'` and `input_tokens >= 500` use the same threshold, including when the string comes from a `%(min)s` parameter. This also applies to `BETWEEN` bounds and `IN` lists. Invalid numeric bounds raise an error on numeric columns. A JSON attribute can hold both numbers and labels. Numeric literal bounds on a dynamic attribute select numbers and numeric strings. A stored nonnumeric label has no numeric range and does not match a number in equality or membership tests. For example, `attributes->'code' IN ('alice', '012')` matches the number `12` and the strings `alice` and `012`, but not the string `12`. Two strings still compare as text, and timestamp comparisons still accept date-time strings.

#### Strict SQL 3-Valued Logic (3VL) for `NULL`

TrajectDB implements ANSI SQL 3-valued logic (`TRUE`, `FALSE`, `UNKNOWN`/`NULL`) consistently in `WHERE`, `HAVING`, `CASE`, and `FILTER`:

| Expression | Result | Behavior in `WHERE` / `HAVING` |
| :--- | :--- | :--- |
| `NULL = NULL` | `NULL` (`UNKNOWN`) | Filtered out (use `IS NULL`) |
| `NULL != 'a'` | `NULL` (`UNKNOWN`) | Filtered out (use `IS NOT NULL`) |
| `TRUE AND NULL` | `NULL` (`UNKNOWN`) | Filtered out |
| `FALSE AND NULL` | `FALSE` | Filtered out |
| `TRUE OR NULL` | `TRUE` | Row kept |
| `FALSE OR NULL` | `NULL` (`UNKNOWN`) | Filtered out |
| `NOT NULL` | `NULL` (`UNKNOWN`) | Filtered out |
| `'x' NOT IN ('a', NULL)` | `NULL` (`UNKNOWN`) | Filtered out (never falsely `TRUE`) |
| `'a' NOT IN ('a', NULL)` | `FALSE` | Filtered out |

!!! warning "Watch Out for `NOT IN` with `NULL`"
    Because TrajectDB enforces strict 3VL, `WHERE model NOT IN ('gpt-4o', NULL)` evaluates to `UNKNOWN` for every row and returns zero rows — matching PostgreSQL and ANSI SQL. Filter out `NULL`s in subqueries (`WHERE x NOT IN (SELECT y FROM t WHERE y IS NOT NULL)`) or use `IS NOT NULL` guards.

---

### `GROUP BY`, `WITH ROLLUP` & `HAVING`

- `GROUP BY` accepts column names, projected aliases, **1-based projection ordinals** (`GROUP BY 1, 2`), shredded attributes (`GROUP BY attributes->'region'`), time-bucketing expressions (`DATE_TRUNC`, `toStartOfHour`, `toStartOfInterval`, `TIME_BUCKET`), and histogram expressions (`WIDTH_BUCKET`).
- **`WITH ROLLUP`** appends hierarchical subtotal rows and a grand-total row with `NULL` in rolled-up grouping columns.
- **`HAVING`** filters post-aggregation groups using strict 3VL, supporting aggregate expressions (`HAVING COUNT(*) >= 100 AND P95(duration_ms) > 2000`) and aliases.

<!-- test -->
```sql
SELECT
    provider,
    model,
    COUNT(*) AS calls,
    ROUND(SUM(cost_usd), 4) AS spend_usd,
    ROUND(P95(duration_ms), 1) AS p95_ms
FROM spans
WHERE project_id = 'acme_prod'
GROUP BY provider, model WITH ROLLUP
HAVING COUNT(*) >= 10
ORDER BY spend_usd DESC;
```

---

### Window Functions (`OVER (...)`)

Window functions compute ranking, lag/lead offsets, and partition-wide or cumulative running aggregates without collapsing rows.

<!-- illustrative -->
```text
<window_func>( [args...] ) OVER (
    [ PARTITION BY col1 [, col2 ...] ]
    [ ORDER BY col1 [ ASC | DESC ] [, ...] ]
    [ ROWS BETWEEN <start> AND <end> ]
)
```

The default ordered frame ends at the last tied row. Specify `ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING` for a full ordered partition.

Supported window functions: `ROW_NUMBER`, `RANK`, `DENSE_RANK`, `NTILE`, `LAG`, `LEAD`, `FIRST_VALUE`, `LAST_VALUE`, `argMin`, `argMax`, `COUNT`, `SUM`, `AVG`, `MIN`, `MAX`. See [Aggregate & Window Functions](functions-aggregate.md#window-functions) for complete semantics and examples.

<!-- test -->
```sql
SELECT
    trace_id,
    step_index,
    tool_name,
    duration_ms,
    ROW_NUMBER() OVER (PARTITION BY trace_id ORDER BY start_ns ASC) AS seq,
    LAG(tool_name, 1, 'START') OVER (PARTITION BY trace_id ORDER BY start_ns ASC) AS prev_tool,
    SUM(cost_usd) OVER (PARTITION BY trace_id ORDER BY start_ns ASC) AS cumulative_cost
FROM spans
WHERE project_id = 'acme_prod'
ORDER BY trace_id, seq
LIMIT 100;
```

---

### `ORDER BY`, `LIMIT`, `OFFSET` & `LIMIT n BY`

- **`ORDER BY`** sorts by column name, projected alias, 1-based ordinal (`ORDER BY 2 DESC`), unprojected column, or arbitrary expression (`ORDER BY DATE_TRUNC('hour', start_ns) DESC`). Total ordering places `NULL` values deterministically.
- **`LIMIT <count>`** and **`OFFSET <offset>`** paginate result sets. ClickHouse comma syntax **`LIMIT <offset>, <count>`** is also supported (e.g., `LIMIT 20, 10` skips 20 rows and returns 10).
- **`LIMIT <n> BY <expr> [, ...]`** keeps at most `<n>` rows per distinct value of `<expr>` (after `ORDER BY`), and may be combined with a trailing global `LIMIT`/`OFFSET`:

<!-- test -->
```sql
-- Top 3 slowest spans per model, capped at 30 rows overall
SELECT
    model,
    trace_id,
    span_id,
    duration_ms,
    cost_usd
FROM spans
WHERE project_id = 'acme_prod'
ORDER BY duration_ms DESC
LIMIT 3 BY model
LIMIT 30;
```

---

### Set Operations (`UNION`, `UNION DISTINCT`, `UNION ALL`, `INTERSECT`, `EXCEPT`)

Combine two or more `SELECT` queries with matching column counts (up to 32 chained operations). Set operations and nested `WITH` CTEs are supported both at the top level and inside derived `FROM (...)` subqueries, CTE bodies, `IN (...)`, and `EXISTS (...)` subqueries:

| Operator | Semantics |
| :--- | :--- |
| `UNION` / `UNION DISTINCT` | Distinct rows appearing in either left or right query. |
| `UNION ALL` | All rows from left followed by all rows from right (preserves duplicates). |
| `INTERSECT` | Distinct rows appearing in **both** left and right queries. |
| `EXCEPT` | Distinct rows appearing in left that do **not** appear in right. |

<!-- test -->
```sql
-- Traces that had an ERROR span EXCEPT those later marked as passing by a human evaluator
SELECT DISTINCT trace_id FROM spans WHERE status = 'ERROR'
EXCEPT
SELECT DISTINCT trace_id FROM scores WHERE source = 'HUMAN' AND pass = true;
```

---

### `EXPLAIN ESTIMATE`

ClickHouse-compatible `EXPLAIN ESTIMATE SELECT ...` inspects table/segment metadata without scanning rows and returns `(database, table, parts, rows, marks)` — useful for query-builder cost estimation and row-count gating:

<!-- test -->
```sql
EXPLAIN ESTIMATE
SELECT trace_id, model, cost_usd
FROM spans
WHERE project_id = 'acme_prod';
```

---

### `SETTINGS`

ClickHouse-compatible trailing `SETTINGS key = value [, ...]` clauses are accepted on `SELECT` and set-operation queries so ClickHouse drivers, migration scripts, and BI tools execute without syntax errors. They are **parsed and ignored**: neither timeout nor parallelism changes in the example below. Configure actual server limits such as `--max-query-ms` at startup.

<!-- test -->
```sql
SELECT model, COUNT(*) AS calls
FROM spans
GROUP BY model
SETTINGS max_execution_time = 30, max_threads = 8;
```

---

## Output Formats (`FORMAT`)

Over the ClickHouse HTTP interface (`GET /?query=...` or `POST /`), specify the output format via a trailing `FORMAT <name>` clause, the `?default_format=<name>` query parameter, or the `X-ClickHouse-Format` request header. A trailing `FORMAT` clause takes highest precedence. The [HTTP format registry](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) defines the aliases and error response. Unknown output formats return HTTP 400 and ClickHouse error 73 (`UNKNOWN_FORMAT`) on both coordinators and single nodes.

| Format | Alias | Content-Type | Description |
| :--- | :--- | :--- | :--- |
| **`TabSeparated`** *(default)* | `TSV` | `text/tab-separated-values; charset=utf-8` | Tab-delimited rows with ClickHouse TSV escaping and `\N` for `NULL`. |
| **`TabSeparatedWithNames`** | `TSVWithNames` | `text/tab-separated-values` | TSV with column names. |
| **`TabSeparatedWithNamesAndTypes`** | `TSVWithNamesAndTypes` | `text/tab-separated-values` | TSV with names and column types. |
| **`Native`** | — | `application/octet-stream` | Binary ClickHouse Native block. |
| **`JSONStringsEachRow`** | — | `application/x-ndjson` | Streaming JSON objects with all values encoded as strings. |
| **`JSONEachRowWithNamesAndTypes`** | — | `application/x-ndjson` | Name and type arrays followed by JSON objects. |
| **`JSONCompactEachRow`**, **`JSONCompactEachRowWithNames`**, **`JSONCompactEachRowWithNamesAndTypes`** | — | `application/x-ndjson` | Positional arrays with optional name and type headers. |
| **`JSON`** | — | `application/json` | ClickHouse object with typed `meta`, array-of-objects `data`, `rows`, and `statistics` (`elapsed`, `rows_read`, `bytes_read`). |
| **`JSONCompact`** | — | `application/json` | ClickHouse object with typed `meta`, array-of-arrays `data`, `rows`, and `statistics`. Compact wire footprint. |
| **`JSONEachRow`** | `NDJSON` | `application/x-ndjson; charset=utf-8` | Streaming newline-delimited JSON objects flushed in 256-row HTTP chunks. The result set is materialized in memory before formatting the HTTP response; see [HTTP REST API limits](../interfaces/http-rest-api.md#limits). |
| **`CSV`** | — | `text/csv; charset=utf-8` | RFC 4180 CSV without header row. |
| **`CSVWithNames`** | — | `text/csv; charset=utf-8` | RFC 4180 CSV with column-name header row. |
| **`Pretty`** | — | `text/plain; charset=utf-8` | Human-readable ASCII box table for terminal inspection. |

<!-- test -->
```bash
# Typed JSON output (includes accurate `meta` types even for 0-row results)
curl -fsSG "${TDB_URL:-http://127.0.0.1:4318}/" \
  --data-urlencode "query=SELECT model, COUNT(*) AS n, AVG(duration_ms) AS avg_ms FROM spans GROUP BY model FORMAT JSON"

# Streaming NDJSON export
curl -fsSG "${TDB_URL:-http://127.0.0.1:4318}/" \
  --data-urlencode "default_format=JSONEachRow" \
  --data-urlencode "query=SELECT trace_id, model, cost_usd FROM spans LIMIT 1000"
```

---

## Parameterized Queries & Prepared Statements

### ClickHouse HTTP Parameters (`?param_<name>=<val>`)

TrajectDB supports ClickHouse-compatible safe parameter binding over HTTP using `{name:Type}` and Python-style `%(name)s` placeholders. Substitution runs via a lexical state machine that **only replaces placeholders outside string literals and comments**, validating numeric/UUID/array types and escaping strings to prevent SQL injection.

| Placeholder Syntax | URL Query Param | Supported Types |
| :--- | :--- | :--- |
| `{project:String}` | `param_project=acme_prod` | Escaped SQL string literal |
| `{min_cost:Float64}` | `param_min_cost=0.05` | `Float32`, `Float64`, `Decimal(...)` (finite check) |
| `{limit_n:UInt64}` | `param_limit_n=50` | `Int8..128`, `UInt8..128` |
| `{models:Array(String)}` | `param_models=['gpt-4o','claude-sonnet-4']` | `Array(T)`, `Nullable(T)`, `LowCardinality(T)` |
| `%(user)s` | `param_user=user_42` | Escaped SQL string literal |

<!-- test -->
```bash
curl -fsSG "${TDB_URL:-http://127.0.0.1:4318}/" \
  --data-urlencode "param_project=acme_prod" \
  --data-urlencode "param_min_ms=500" \
  --data-urlencode "param_models=['claude-sonnet-4','gpt-4o']" \
  --data-urlencode "query=SELECT trace_id, model, duration_ms FROM spans WHERE project_id = {project:String} AND duration_ms >= {min_ms:Float64} AND model IN ({models:Array(String)}) ORDER BY duration_ms DESC LIMIT 20 FORMAT JSONCompact"
```

!!! tip "Missing Parameters Fail Fast"
    If a query references `{foo:String}` without providing `?param_foo=...`, TrajectDB returns HTTP `400` with ClickHouse error `Code: 456. DB::Exception: Query parameter 'foo' was not set`.

### PostgreSQL-Style Prepared Statements (`PREPARE` / `EXECUTE` / `DEALLOCATE`)

For repeated analytical queries over SQL sessions or PGwire (`:5432`), use `PREPARE` with positional `$1`, `$2`, ... placeholders. Keep a literal space on each side of `AS` when declaring the template.

<!-- test -->
```sql
PREPARE slow_spans_by_model AS SELECT trace_id, duration_ms, cost_usd
FROM spans
WHERE model = $1 AND duration_ms >= $2
ORDER BY duration_ms DESC
LIMIT 20;

EXECUTE slow_spans_by_model('claude-sonnet-4', 1500);

DEALLOCATE slow_spans_by_model;
```

---

## Limits

Missing fields can yield `NULL` and `SETTINGS` cannot enforce server limits. Verify the output columns using known sample rows.

## Not supported

See [unsupported SQL](../reference/unsupported-sql.md) for alternatives to recursive CTEs, arbitrary grouping sets and unsupported table functions.

## See Also

- [Scalar Functions Reference](functions-scalar.md)
- [Aggregate & Window Functions Reference](functions-aggregate.md)
- [ATQL & AI Trajectory Queries](atql-and-ai-queries.md)
- [Built-in Tables Reference](../reference/built-in-tables.md)
- [ClickHouse Native TCP (:9000)](../interfaces/clickhouse-native-tcp.md) & [HTTP REST API](../interfaces/http-rest-api.md)
