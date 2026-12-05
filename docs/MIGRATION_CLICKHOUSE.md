# Replacing ClickHouse, PeerDB CDC & Vector DBs with TrajectDB

TrajectDB is **purpose-built and deeply optimized for LLM/AI agent trajectories, conversations, evaluations, embeddings, multimodal/voice telemetry, and robotics** — AND gives you **full ClickHouse-style table creation, disk-paged `.ctseg` custom tables (zero RAM ceiling), zero-rewrite online `ALTER TABLE` schema evolution (across both custom tables and built-in `spans`/`scores`), and semi-structured `JSON`/`Dynamic` flexibility**. You never have to choose between an AI-native trajectory engine and general-purpose ClickHouse agility: replace ClickHouse + PeerDB CDC + Vector DB + Search Cluster + `trajectory_items` + media blob workers with a **single static pure-Rust binary** (`0` CVEs) featuring **fuzz-hardened Native ClickHouse TCP (`:9000`) & HTTP (`:4318`) protocol parity**, **Incremental `AggregatingMergeTree` MVs**, **ClickHouse Dictionaries**, **Lossless Arbitrary-String IDs**, and a **resumable SQLite-checkpointed migrator & `--shadow-diff` parity engine**.

---

## 1. Architectural Boundary: What TrajectDB Replaces vs. What Stays in Postgres

| Layer | Replace with TrajectDB? | Why |
| :--- | :--- | :--- |
| **ClickHouse Observability & Custom Analytics Cluster** (`spans`, `observations`, `tracer_observation_span_v2`, `traces`, `trace_sessions`, `end_users`, Rollup MVs, Dictionaries, arbitrary logging/dataset/metadata/companion `MergeTree` & `ReplacingMergeTree` tables) | **YES — 100%** | Replaced by `.tseg` columnar segments (16 bit-exact lossless codecs, 11 Split-Block Bloom/trigram skip indexes, `.tidx` `TIX2` Unicode FST inverted index, O(1) `.tdv` Roaring Deletion Vectors), `SA02`/`TB64` shredded attributes, **disk-paged `.ctseg` custom tables** (LZ4 + CRC32C + min/max zone maps, zero RAM ceiling), **zero-rewrite online `ALTER TABLE` schema evolution** on both custom tables and built-in `spans`/`scores`, **semi-structured `JSON`/`Dynamic` + extra-column promotion**, **Native ClickHouse TCP (`:9000`) + HTTP (`:4318`)**, **Incremental `AggregatingMergeTree` MVs**, and **ClickHouse Dictionaries**. |
| **Trajectory / Multi-Turn Prompt Dedup** (`028_trajectory_items.sql` + `input_item_hashes`) | **YES — Superior** | Native BLAKE3 **Merkle-DAG** deduplicates multi-turn conversation prefixes (`12.41×–25×` savings) backed by 64-partition `DiskHashIndex` + 64 MiB `.tpak` S3 packfiles AND provides automated `ANALYZE CACHE` prompt-cache-bust diagnostics. |
| **PeerDB / Debezium CDC Pipeline** (`ReplacingMergeTree FINAL`, `_version`, `is_deleted`) | **YES — Eliminated** | Mutable eval scores, human annotations, RL signals, datasets, and experiments live directly in TrajectDB's **LWW `EvalLsmStore`**, companion CDC tables live in **disk-paged `.ctseg` `ReplacingMergeTree` / `ReplicatedReplacingMergeTree`** tables with type-coerced LWW `FINAL` + zero-rewrite `ALTER TABLE` + crash-safe `flushed_through_seq` WAL dedup, and TrajectDB's **version-aware LWW K-way compactor** reconciles `_version` and drops winning `is_deleted` rows across tenants via `SpanLwwKey`. |
| **Observed Attribute Catalog** (CH catalog tables for UI filter pickers) | **YES — Zero Extra Tables** | `SELECT * FROM attribute_catalog` (aliases: `observed_attribute_keys`, `property_definition_catalog`) and `GET /api/v1/autocomplete` read `SA02` zonemaps directly with strict RBAC/RLS isolation. |
| **Vector DB & Full-Text Search** (`cluster_centroids`, `error_embeddings`, Tantivy/Elasticsearch) | **YES — 100%** | Native **`.tidx` (`TIX2`) Unicode Case-Folded Row-ID-aligned FST inverted index** + **RaBitQ 1-bit + SQ8 HNSW (`.thnsw` v3)** + `HYBRID SEARCH` + `CLUSTER FAILURES/SPANS/TRACES/USERS/SESSIONS`. |
| **Voice / Multimodal / Robotics / RL Storage** | **YES — Superior** | First-class `voice_sessions`, `voice_turns`, `media_tracks`, `POST /api/v1/blobs` (`FM01` FastCDC), `POST /api/v1/media/image` (`TI01`/`FD01`), `sensor_frames`, `MINE DPO`/`GRPO`, `EXPORT LEROBOT`, Arrow Flight SQL & Apache Iceberg v2. |
| **SaaS Auth, Billing & UI Chrome** (Users, Orgs, SAML2, Marketplace Billing, Saved Dashboards) | **NO — Keep in Postgres** | Keep transactional OLTP SaaS auth/billing metadata in your existing relational Postgres DB — while storing any analytical logs, billing rollups, eval datasets, RAG metadata, or AI trajectories freely in TrajectDB! |

---

## 2. Native ClickHouse TCP Protocol (`:9000`)

TrajectDB ships a **zero-dependency, pure-Rust ClickHouse Native TCP protocol server** (`src/server/clickhouse_tcp.rs`) enabled via **`--clickhouse-tcp-port 9000`** (`TRAJECTDB_CLICKHOUSE_TCP_PORT=9000`) on both **standalone `trajectdb serve` nodes** and **Distributed `trajectdb coordinator` nodes**:

- **Drop-In Driver & CLI Compatibility:** Negotiates ClickHouse wire protocol revisions **`54405..=54460`** (`min(client_rev, 54460)`), supporting Python **`clickhouse_driver`** (`Client(host=..., port=9000)`), **`clickhouse-client`**, and native binary Go/C++/Rust ClickHouse clients for both `SELECT` and binary block `INSERT INTO ... VALUES`!
- **Pure-Rust CityHash128 + LZ4 Compressed Framing:** Implements ClickHouse's native compressed block frame `[16B CityHash128][1B method=0x82][4B compressed_size][4B uncompressed_size][LZ4 block]` directly in pure Rust (`0` C/C++ FFI, `0` external runtime dependencies).
- **Dynamic Schema Evolution & Full 28+ Type Wire Round-Trips:** Reflects online `ALTER TABLE` changes immediately across custom tables and built-in `spans`/`scores` extension columns (`INSERT INTO spans (trace_id, span_id, name, my_added_col) VALUES ...` routes transparently to `ext.attr_key` with type coercion!), supports all 28+ `CustomColType` variants (`Vector(N)` as `Array(Float32)`, `SimpleAggregateFunction`, `JSON`/`Dynamic`/`Variant`/`Object`, `Tuple(...)`, `Array(...)`, `Map(...)`, pre-1970 `Date32`, `Decimal` non-finite clamping), and preserves complex wire types cleanly on non-empty TCP `SELECT`s.
- **Native TLS 1.3 (`:9440` / `:9000`):** When `--tls-cert` and `--tls-key` are configured on `trajectdb serve` or `trajectdb coordinator`, every accepted ClickHouse Native TCP connection is wrapped in `rustls` TLS 1.3 with bounded handshake deadlines (compatible with `clickhouse_driver` `secure=True` and `clickhouse-client --secure`).
- **Distributed Coordinator TCP Mode:** Running `trajectdb coordinator --clickhouse-tcp-port 9000` routes ClickHouse Native TCP queries, `INSERT`s, and schema-evolution DDL broadcasts seamlessly across the shard ring / Multi-Raft quorum (hardened with **Raft §9.6 Pre-Vote** and **§4.2.3 Leader Lease**) via `ClickHouseTcpHandler`.
- **Live Per-Query Re-Authorization, Identifier Validation & Anti-Spoof Guard:** Re-verifies caller credentials and RBAC/RLS permissions on **every query** (so revoked API keys, dropped roles, and policy updates take effect immediately on long-lived TCP connections — returning ClickHouse exception `Code: 497` on denial and rejecting `Client::Data` blocks before draining if the caller lacks `can_write`). Strictly validates target table & column identifiers (`is_valid_sql_ident`) before `DESCRIBE`/`INSERT`, enforces up-front RBAC write/table/owner checks & dictionary row tenant RLS, and closes both top-level and JSON-stringified (`metadata`/`resource_attrs`/`attributes_extra`) `__trajectdb_raw_*` smuggling. API keys are never leaked to audit logs.
- **Fuzz-Hardened Wire Decoders & DoS Caps (5,500+ Adversarial Frames Verified):**
  - Verified against a **5,500+ frame deterministic adversarial binary fuzzing suite** (truncated frames, overflowing varints, deep nested types, corrupted LZ4/CityHash128 headers, huge Array/Map offsets, random packet types, and connect/reset storms) with **0 panics, 0 OOMs, 0 hangs, and 0 leaked connection slots**.
  - Enforces **incremental bounded reads** (`read_exact_incremental` — zero upfront multi-MB heap allocations on truncated packets), `MAX_TYPE_NESTING_DEPTH = 16`, `MAX_ELEMENTS_PER_BLOCK = 1_000_000`, `DEFAULT_MAX_BLOCK_ROWS = 1_000_000`, `DEFAULT_MAX_BLOCK_COLUMNS = 4096`, `MAX_COLUMN_NAME_BYTES = 256`, `MAX_COLUMN_TYPE_BYTES = 4096`, `MAX_FIXED_STRING_BYTES = 65_536`, `MAX_QUERY_DECODED_BYTES = 64 MiB`, `DEFAULT_MAX_PACKET_BYTES = 64 MiB`, RAII connection-slot guard (`DEFAULT_MAX_CONNECTIONS = 256`), and up-front rejection of client-supplied `__trajectdb_raw_*` columns.

### Connecting with Python `clickhouse_driver` & `clickhouse-client`

```bash
# Start TrajectDB with Native ClickHouse TCP on :9000 (add --tls-cert/--tls-key for TLS 1.3)
trajectdb serve \
  --data ./data \
  --bind 127.0.0.1:4318 \
  --clickhouse-tcp-port 9000 \
  --api-keys-file ./api-keys
```

```python
from clickhouse_driver import Client

client = Client(
    host="127.0.0.1",
    port=9000,
    user="acme_writer",
    password="tdb_acme_rw_secret",
    compression="lz4",      # Pure-Rust CityHash128 + LZ4 (0x82)!
    # secure=True,          # Enable when server runs with --tls-cert/--tls-key
)

# Binary block INSERT into spans / observations or user-defined custom tables
client.execute(
    "INSERT INTO observations (trace_id, span_id, name, model, duration_ms, cost_usd) VALUES",
    [("550e8400-e29b-41d4-a716-446655440000", "01J9Z4K8M2P5Q7R9S1T3V5W7X9", "chat", "gpt-4.1", 312.5, 0.0042)],
)

# Native TCP analytical query
rows = client.execute(
    "SELECT model, COUNT(*), uniqExact(trace_id), SUM(cost_usd) "
    "FROM observations WHERE model = %(m)s GROUP BY model",
    {"m": "gpt-4.1"},
)
print(rows)
```

```bash
# Interactive or batch query via official clickhouse-client
clickhouse-client --host 127.0.0.1 --port 9000 \
  --user acme_reader --password "$TRAJECTDB_API_KEY" \
  --query "SELECT toStartOfInterval(start_ns, INTERVAL 5 MINUTE) AS bucket, COUNT(*) FROM spans GROUP BY bucket ORDER BY bucket DESC LIMIT 10"
```

---

## 3. First-Class ClickHouse SQL Dialect Compatibility

Existing ClickHouse queries run verbatim against TrajectDB over Native TCP (`:9000`) or HTTP (`:4318`) without rewriting SQL syntax (`src/query/parser.rs`, `src/query/executor.rs`):

| ClickHouse Feature | TrajectDB Implementation |
| :--- | :--- |
| **Table Aliases** | `spans` (`observations`, `tracer_observation_span`, `tracer_observation_span_v2`), `traces` (`tracer_trace`), `conversations` (`sessions`, `trace_sessions`), `users` (`end_users`), `scores` (`eval_results`, `annotations`, `tracer_eval_logger`, `tracer_eval_logger_v2`, `model_hub_score`), `experiments` (`dataset_runs`), `attribute_catalog` (`observed_attribute_keys`, `property_definition_catalog`) |
| **Clauses & Syntax** | `FINAL` (before/after table alias on `FROM` & `JOIN`), `PREWHERE <expr>`, `[LEFT] ARRAY JOIN <expr> [AS <alias>]`, post-aggregate `arrayJoin(groupArray(...))`, `SELECT * EXCEPT (...)` / `alias.* EXCEPT (...)`, `GLOBAL`/`ANY`/`ALL`/`SEMI`/`ANTI`/`ASOF` JOIN modifiers, `GLOBAL [NOT] IN` (incl. multi-column tuple `IN`), lexicographical tuple keyset comparisons `(a, b) < (c, d)`, `expr::Type` & 2-arg `CAST(expr, 'Type')`, typed JSON paths (`col.path.sub.:Type`), postfix `.1`/`.2` tuple access & `[expr]` indexing, `EXPLAIN ESTIMATE`, `UNION DISTINCT`, nested CTEs/set ops in derived subqueries, `LIMIT <n> BY <exprs>`, `LIMIT <offset>, <count>`, trailing `SETTINGS k = v`, `SELECT <expr>` without `FROM` (`__dual__`), backtick identifiers, `[...]` array literals, single & multi-parameter lambdas (`x -> ...`, `(x, y) -> ...`) |
| **Map, Array, Tuple & Lambda Functions** | `attrs_string['k']`, `attrs_number['k']`, `attrs_bool['k']`, `attributes['k']`, `map`, `mapContains`, `mapKeys`, `mapValues`, `mapFilter`, `indexHint`, `arrayJoin`, `arrayMap`, `arrayFilter`, `arrayExists`, `arrayAll`, `arrayFirst`, `arrayFirstIndex`, `arrayLast`, `arrayLastIndex`, `arrayCount`, `arrayElement`, `arrayConcat`, `arrayDistinct`, `arrayCompact`, `arrayFlatten`, `arraySlice`, `arrayPushBack`, `arrayPushFront`, `arrayZip`, `arrayEnumerate`, `range`, `indexOf`/`indexOfAssumeSorted`, `countEqual`, `arrayStringConcat`, `arraySum`/`Min`/`Max`/`Avg`, `arraySort`/`arrayReverseSort`, `arraySplit`, `arrayFold`, `tuple`, `tupleElement`, `tupleConcat`, `length`/`lengthUTF8` on strings/arrays/maps, `splitByChar`, `splitByString`, `empty`/`isEmpty`, `notEmpty`/`isNotEmpty` |
| **Strings, Regex, Conditionals, Safe Casts, Math & Hashing** | `if`, `multiIf`, `ifNull`, `isNull`, `isNotNull`, `toNullable`, `assumeNotNull`, `identity`, `toUUID`/`OrNull`/`OrZero`, `toString`, `toInt64`/`32`/`16`/`8`, `toUInt64`/`32`/`16`/`8`, `toFloat64`/`32`, `toDecimal32`/`64`/`128`, **`toInt32OrZero`**, **`toInt32OrNull`**, **`toInt64OrZero`**, **`toInt64OrNull`**, **`toUInt32OrZero`**, **`toUInt64OrZero`**, **`toFloat64OrZero`**, **`toFloat64OrNull`**, **`cityHash64`**, **`sipHash64`** (pure-Rust SipHash-2-4), **`generateUUIDv4`**, `intDiv`/`intDivOrZero`, `isNaN`/`isFinite`/`isInfinite`/`ifNotFinite`, `lowerUTF8`, `upperUTF8`, `substringUTF8`, `positionCaseInsensitiveUTF8`, `multiSearchAny*`, `replaceOne`/`replaceAll`, `extract`/`extractAll`/`countMatches`, `countSubstrings*`, `notLike`/`notILike`, `trimBoth`/`Left`/`Right`, `startsWith`, `endsWith`, `currentDatabase`, `hostName` |
| **Aggregates, `*State`/`*Merge`, Combinators & Windows** | `any`, `anyLast`, `anyIf`, `anyLastIf`, `minIf`/`maxIf`/`minOrNull`/`maxOrNull`, `uniqExact`/`uniqExactIf`, `uniq`/`uniqIf`, **`groupArray`/`groupArrayIf`**, **`groupUniqArray`/`groupUniqArrayIf`**, `argMax`/`argMin`/`argMaxIf`/`argMinIf` (and `argMin`/`argMax OVER (PARTITION BY ...)`), `countIf`, `sumIf`, `avgIf`, `stddevPop`/`stddevSamp`/`varPop`/`varSamp`, `quantile[s][Exact\|TDigest][If]`, **`*Merge`**, **`*IfMerge`**, **`*MergeIf`** (`countIfMerge`, `countMergeIf`, `sumIfMerge`, `sumMergeIf`, `avgIfMerge`, `minIfMerge`, `maxIfMerge`, `uniqIfMerge`, `uniqExactIfMerge`, `argMinIfMerge`, `argMaxIfMerge`, `quantile[s]*Merge`), plus **inline subquery `*State` -> outer `*Merge`** |
| **Dates, Intervals, JSON & Vectors** | **`toStartOfInterval(ts, INTERVAL N UNIT)`**, **`formatDateTime`**, **`parseDateTimeBestEffort[OrNull]`**, **`parseDateTime64BestEffort[OrNull]`**, **`fromUnixTimestamp`**, **`fromUnixTimestamp64Nano`/`Micro`/`Milli`**, **`now64`**, **`toDateTime64`**, **`toDateTime`**, `dateDiff`, `toUnixTimestamp64Micro`/`Milli`/`Nano`, `toUnixTimestamp`, `toStartOfSecond/Minute/FiveMinutes/TenMinutes/FifteenMinutes/Hour/Day/Week/Month`, `toMonday`, `toRelativeDayNum`, `toYYYYMM`, `toYYYYMMDD`, `today`, `yesterday`, `addDays`/`subtractDays` (`Weeks`/`Hours`/`Minutes`/`Seconds`/`Milliseconds`/`Microseconds`), `JSONHas`, `JSONLength`, `JSONType`, `JSONExtract*`, **`simpleJSONExtractString`/`Raw`/`Int`/`Float`/`Bool`**, **`simpleJSONHas`**, **`toJSONString`**, `cosineDistance` |
| **Dictionaries** | `dictHas`, `dictGet`, **`dictGetOrNull`**, `dictGetOrDefault`, `dictGetString`/`OrDefault`, `dictGetInt64`/`OrDefault`, `dictGetInt32`, `dictGetUInt64`/`OrDefault`, `dictGetUInt32`/`8`, `dictGetFloat64`/`OrDefault`, `dictGetFloat32`, `dictGetUUID`, `dictGetDateTime` |
| **Online Schema Evolution, Mutations & Semi-Structured Types** | Multi-action `ALTER TABLE <t> ADD/DROP/MODIFY/RENAME/CLEAR COLUMN` (on BOTH custom tables AND built-in `spans`/`scores`), `ALTER TABLE <t> UPDATE ... WHERE`, `ALTER TABLE <t> DELETE WHERE`, Postgres `UPDATE <t> SET ... WHERE`, `RENAME TABLE`, `TRUNCATE TABLE`, `JSON`/`Object('json')`/`Dynamic`/`Variant(...)`, `SETTINGS allow_extra_columns = 1`, dot-path nested JSON (`payload.items.0.name`), and automatic promotion of extra columns via `ALTER TABLE ADD COLUMN` |
| **Strict Unknown-Function Guard, Parser Caps & Live Gate G Parity** | Any unrecognized SQL function fails fast with a hard error (`unknown SQL function '...'`) rather than silently evaluating to `NULL`. `ALTER TABLE` parsing enforces strict depth/action caps (`MAX_ALTER_ACTIONS = 256`, `MAX_COL_MODIFIERS = 32`, `MAX_TYPE_DEPTH = 32`, `MAX_PAREN_DEPTH = 64`). `FORMAT JSON` and `FORMAT JSONCompact` infer true ClickHouse column types in `meta` — including `spans`/`scores` extension columns and `JSON`/`Dynamic` custom columns — **even on 0-row results**. Verified live across all 10 production query-builder domains (spans, traces, sessions, users, dashboards, evals, voice calls, agent graphs, property catalog, trajectory hydration) over Native TCP `:9000` (uncompressed & LZ4) in **Gate G**! |

---

## 4. Incremental `AggregatingMergeTree` MVs, Dictionaries & Generic `ReplacingMergeTree` Tables

### A. Incremental `AggregatingMergeTree` Materialized Views (`src/storage/materialized_views.rs`)

Build real-time ClickHouse rollup pipelines without full-table refreshes:

- **`O(batch)` Incremental `.wal` Persistence:** Appends CRC32C-verified delta frames (`TMVW`) to `<data_dir>/mv_states/<mv_name>.wal` touching **only groups modified by the current batch**, checkpointing atomic `.bin` (`TMVS`) snapshots every `64` batches (or on `FLUSH`).
- **`POPULATE`, Nested Expressions & `*Merge` Combinators:** Supports `CREATE MATERIALIZED VIEW ... TO <target> [POPULATE] AS SELECT ...` with nested ClickHouse expressions (`toInt64`, `toFloat64`, `toUInt64`, `toString`, `coalesce`, `ifNull`, `if`, `toStartOfMinute`/`Hour`/`Day`, `toStartOfInterval`, arithmetic) and queries via `countMerge`, `sumMerge`, `avgMerge`, `minMerge`, `maxMerge`, `uniqMerge`, `uniqExactMerge`, `quantile*Merge`, `argMaxMerge`, and `argMinMerge`.
- **Idempotent LWW Retraction & Multi-Tenant Isolation:** Tracks ingested spans by `SpanLwwKey` + `lww_version` so retries never double-count and higher-version LWW updates or tombstones retract prior reversible contributions. Enforces `owner_role` / `tenant_scope` ownership and blocks shadowing reserved built-in table names.

```sql
CREATE TABLE hourly_model_rollups (
    project_id String,
    hour DateTime64(9),
    model LowCardinality(String),
    span_cnt AggregateFunction(count),
    cost_sum AggregateFunction(sum, Float64),
    p95_ms AggregateFunction(quantileTDigest(0.95), Float64),
    uniq_traces AggregateFunction(uniq, String)
) ENGINE = AggregatingMergeTree()
ORDER BY (project_id, hour, model);

CREATE MATERIALIZED VIEW mv_hourly_model_rollups TO hourly_model_rollups POPULATE AS
SELECT
    project_id,
    toStartOfHour(start_ns) AS hour,
    model,
    countState() AS span_cnt,
    sumState(coalesce(cost_usd, 0.0)) AS cost_sum,
    quantileTDigestState(0.95)(duration_ms) AS p95_ms,
    uniqState(trace_id) AS uniq_traces
FROM spans
GROUP BY project_id, hour, model;

-- Query merged rollups at sub-millisecond speed
SELECT
    hour,
    model,
    countMerge(span_cnt) AS spans,
    sumMerge(cost_sum) AS total_cost,
    quantileTDigestMerge(0.95)(p95_ms) AS p95_latency_ms,
    uniqMerge(uniq_traces) AS distinct_traces
FROM hourly_model_rollups
GROUP BY hour, model
ORDER BY hour DESC;
```

### B. ClickHouse In-Memory Dictionaries (`src/storage/dictionaries.rs`)

Enrich telemetry queries in `O(1)` RAM with `CREATE DICTIONARY`, `dictGet*`, `dictGetOrDefault`, `dictHas`, `RELOAD DICTIONARY`, and `DROP DICTIONARY`:

- **Layouts & Sources:** `FLAT`, `HASHED`, and `COMPLEX_KEY_HASHED` backed by ClickHouse/TrajectDB tables or admin-approved `FILE` (`JsonFile`) sources.
- **Security & Multi-Tenancy:**
  - Enforces per-dictionary ownership (`owner_role` / `tenant_scope`) and **per-row tenant RLS filtering** on `dictGet*` / `dictHas` / table reloads.
  - **`FILE` Sources Strictly Admin-Only & Allowlisted:** Non-admin callers are denied (`PermissionDenied`); paths are canonicalized against configured `allowed_file_dirs`, non-regular files (devices/FIFOs) are rejected, and file reads are bounded to **`MAX_DICT_FILE_BYTES = 32 MiB`** via `Read::take(limit + 1)` **outside** the store write lock!
- **`LIFETIME` Auto-Refresh:** Tracks `last_loaded_epoch_secs` and automatically reloads expired dictionaries on lookup.

```sql
CREATE DICTIONARY model_pricing_dict (
    model String,
    tier String DEFAULT 'standard',
    input_cpm Float64 DEFAULT 0.0
)
PRIMARY KEY model
SOURCE(CLICKHOUSE(TABLE 'model_pricing_table'))
LIFETIME(MIN 60 MAX 300)
LAYOUT(HASHED());

SELECT
    model,
    dictGetStringOrDefault('model_pricing_dict', 'tier', model, 'unknown') AS tier,
    COUNT(*) AS calls
FROM spans
WHERE dictHas('model_pricing_dict', model) = 1
GROUP BY model, tier;
```

### C. Disk-Paged `.ctseg` Custom Tables, Zero-Rewrite Schema Evolution & Semi-Structured `JSON`/`Dynamic` (`src/storage/custom_tables.rs`, `src/engine.rs`)

Migrate ClickHouse companion tables, PeerDB CDC targets, application logs, RAG chunk catalogs, and arbitrary analytics tables directly into TrajectDB — with **zero RAM ceiling** and **zero-rewrite online schema evolution**:

- **Disk-Paged Columnar `.ctseg` Storage (Zero RAM Ceiling):** Bounded memtable (`65,536` rows default) flushes atomically to immutable LZ4-compressed `.ctseg` segments (`CTSG` v1 + CRC32C) with a stable `col_id` directory, per-column min/max zone-map pruning (`scan_rows_filtered`), and crash-safe WAL reset (`flushed_through_seq`), plus transparent backward migration for legacy `.snap` + `.wal` files.
- **Engines & Types:** `MergeTree`, `ReplacingMergeTree(version, is_deleted)`, `ReplicatedReplacingMergeTree(...)`, and `AggregatingMergeTree` with `AggregateFunction(...)` / `SimpleAggregateFunction(...)`, semi-structured `JSON` / `Object('json')` / `Dynamic` / `Variant(...)`, `SETTINGS allow_extra_columns = 1`, dot-path nested JSON queries (`payload.items.0.name`), and type-coerced LWW `FINAL` deduplication.
- **Zero-Rewrite Online Schema Evolution & Mutations (Custom + Built-In `spans`/`scores`):** Multi-action `ALTER TABLE <t> ADD/DROP/MODIFY/RENAME/CLEAR COLUMN`, `ALTER TABLE <t> UPDATE ... WHERE`, `ALTER TABLE <t> DELETE WHERE`, Postgres `UPDATE <t> SET ... WHERE`, `RENAME TABLE`, and `TRUNCATE TABLE` work seamlessly across custom tables — and `ALTER TABLE spans|scores ADD/DROP/MODIFY/RENAME/CLEAR COLUMN` extends built-in telemetry tables with first-class typed columns (`BuiltinColumnExtension`) across SQL, REST, ClickHouse HTTP, and Native TCP `:9000`!
- **Cluster DDL Broadcast, Multi-Raft & Stateless S3 Sync:** Distributed Coordinator broadcasts all schema-evolution and table-mutation statements across shards (`MultiRaftCmd::ExecuteDdl`), and Stateless S3 syncs `builtin_schema_extensions.json` + recursive `catalog_bundle.json` automatically. Enforces `owner_role`/`tenant_scope` RBAC and protects reserved built-in table names.

```sql
-- Create a disk-backed ReplacingMergeTree companion table with JSON + extra columns
CREATE TABLE billing_events (
    event_id String,
    trace_id String,
    payload JSON,
    _version UInt64 DEFAULT 1
) ENGINE = ReplacingMergeTree(_version)
ORDER BY (trace_id, event_id)
SETTINGS allow_extra_columns = 1;

-- Evolve schemas online with zero historical .ctseg rewrites (and promote preserved extra fields)
ALTER TABLE billing_events
    ADD COLUMN IF NOT EXISTS region String DEFAULT 'us-east' AFTER trace_id,
    RENAME COLUMN region TO aws_region;

ALTER TABLE billing_events UPDATE aws_region = 'eu-west' WHERE event_id = 'ev_1';
ALTER TABLE spans ADD COLUMN IF NOT EXISTS prompt_version String DEFAULT 'v1';

-- Query nested JSON dot-paths & join custom tables freely with spans/traces/scores
SELECT s.trace_id, s.prompt_version, b.aws_region, b.payload.items.0.name AS item_name
FROM spans s
JOIN billing_events FINAL b ON s.trace_id = b.trace_id;
```

---

## 5. Lossless Arbitrary-String `span_id` & `trace_id` Preservation

Many ClickHouse and FutureAGI pipelines store **dashed UUIDs** (`550e8400-e29b-41d4-a716-446655440000`), **ULIDs** (`01J9Z4K8M2P5Q7R9S1T3V5W7X9`), or arbitrary string **`ObservationSpan.id`** values rather than 16/32-char lowercase hex OTel IDs:

- **100% Lossless Round-Trips Across All Ingest & Query Paths:** TrajectDB preserves arbitrary-string `trace_id`, `span_id`, and `parent_span_id` losslessly across ClickHouse Native TCP, ClickHouse HTTP, native JSON, and OTLP ingestion (`TraceId::parse_lossless` / `SpanId::parse_lossless`) while still indexing compact 128-bit/64-bit hashes for `O(1)` Bloom & tree lookups.
- **Zero Overhead for Canonical OTel Hex:** Internal `__trajectdb_raw_trace_id`, `__trajectdb_raw_span_id`, and `__trajectdb_raw_parent_span_id` markers are attached **only** when the incoming ID string is non-canonical — canonical lowercase hex OTel IDs incur **0 extra bytes**.
- **Anti-Spoof Protection & Cross-Tenant `SpanLwwKey`:** Any client-supplied internal `__trajectdb_raw_*` attributes or ClickHouse TCP columns are stripped/rejected up front, and LWW deduplication/tombstones are keyed by `SpanLwwKey(tenant_scope, trace_id, span_id, raw_span_id)` so two tenants using the same span ID can never overwrite or delete each other's rows.

---

## 6. ClickHouse HTTP Protocol & `fi-collector` Parity

TrajectDB's ClickHouse HTTP interface (`GET /` and `POST /` on `:4318` — supported on both **single nodes** AND the **Distributed Coordinator**!) provides drop-in driver compatibility (`clickhouse-connect`, `clickhouse-client`, Go/JS/Python ClickHouse HTTP clients, and FutureAGI `fi-collector`):

- **Safe Parameterized Queries (`?param_<name>=<val>`):** Supports ClickHouse `{name:Type}` and Python `%(name)s` placeholders with typed validation and SQL-injection-safe escaping outside string literals.
- **Output Formats & True Typed JSON `meta` (Even on 0 Rows):** `FORMAT JSON` and `FORMAT JSONCompact` emit real ClickHouse `meta` column types (`Int64`, `UInt64`, `Float64`, `Bool`, `DateTime64(9)`, `LowCardinality(String)`, `String`, `Array(Float64)`, etc.) **even when a query returns 0 rows**; `FORMAT TabSeparated` (`TSV`) applies proper ClickHouse escaping (`\\`, `\t`, `\n`, `\r`, `\0`); also supports `JSONEachRow`, `CSV`, `CSVWithNames`, and `Pretty`.
- **ClickHouse Authentication Headers:** Supports **HTTP Basic Auth** (`Authorization: Basic <base64(user:key)>` or `key:`), **`X-ClickHouse-User` / `X-ClickHouse-Key`**, and standard `Authorization: Bearer <key>`, enforcing tenant write-scope RLS (`validate_span_write_scope`) on `INSERT`!
- **Coordinator `POST /` `INSERT` Routing:** `POST /?query=INSERT INTO <table> FORMAT JSONEachRow` sent to the Distributed Coordinator routes automatically across shards (supporting built-in tables AND user-defined custom tables, via Multi-Raft quorum when attached, or `/api/v1/spans/batch` & `/api/v1/scores` with forwarded auth headers and rebalance dual-write support; returns HTTP `400 Code: 60` on unknown tables).
- **Faithful `fi-collector` Schema Mapping (`src/model/span.rs`, `src/model/eval.rs`):**
  - Pure-Rust timestamp parser (`ISO-8601`, ClickHouse `DateTime64`, epoch `s`/`ms`/`us`/`ns`) so `start_time`/`end_time` never fall back to `now()`.
  - Maps `id`, `parent_id`, `end_user_id`, `trace_session_id`, `input` (-> `input_messages` + `attributes["input"]`), `output`, `prompt_tokens`, `completion_tokens`, `cost`, `observation_type`, `latency_ms`, merges `attrs_string`/`attrs_number`/`attrs_bool`/`attributes_extra`/`resource_attrs`/`metadata`, and preserves `_version`, `is_deleted`, and lossless raw `id`/`trace_id`/`parent_id`.
  - Maps `tracer_eval_logger_v2` / `model_hub_score` (`custom_eval_config_id`, `output_float`, `output_bool`, `output_str`, `reason`/`notes`, `annotator_id`, and nil-UUID session-level evals -> deterministic `TraceId(BLAKE3("session:" || session_id)[..16])`).

```bash
# Parameterized ClickHouse HTTP query with JSONCompact & X-ClickHouse-Key auth
curl -s -G "http://127.0.0.1:4318/" \
  -H "X-ClickHouse-User: acme_reader" \
  -H "X-ClickHouse-Key: $TRAJECTDB_API_KEY" \
  --data-urlencode "query=SELECT model, COUNT(*) AS n, SUM(cost_usd) AS spend FROM observations WHERE project_id = {proj:String} GROUP BY model FORMAT JSONCompact" \
  --data-urlencode "param_proj=acme_prod"

# Stream JSONEachRow directly into spans / observations / scores / custom tables
curl -s -X POST "http://127.0.0.1:4318/?query=INSERT%20INTO%20observations%20FORMAT%20JSONEachRow" \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  --data-binary @spans.ndjson
```

---

## 7. Resumable Checkpointed ClickHouse → TrajectDB Migrator & `--shadow-diff`

TrajectDB ships a **zero-dependency Python 3 stdlib migration and parity verification engine** at `deploy/migration/clickhouse_to_trajectdb.py`:

- **Durable SQLite WAL Checkpoint Journal (`--checkpoint-db`):** Uses **`FINAL`**, **keyset pagination**, and **exact-nanosecond timestamps** to track partition and batch progress locally so interrupted migrations resume cleanly (`--resume`) without re-fetching completed partitions or duplicating spans (ingests via `/api/v1/spans/batch?dedup_span_id=1`, `/api/v1/scores`, `/api/v1/annotations` with deterministic `Idempotency-Key`s, LWW `_version`/`_peerdb_version`, and `is_deleted`/`_peerdb_is_deleted` tombstones).
- **Production ClickHouse Safety Guardrails:** Enforces `readonly=1` plus `SETTINGS max_execution_time=<N>, max_bytes_to_read=<B>` on every ClickHouse query so live production clusters are never impacted.
- **Paired `--shadow-diff` Parity Verification:** Compares ClickHouse vs. TrajectDB on total row counts, error counts, distinct traces, per-model counts/cost/tokens (within `--float-tolerance`), sample span point lookups (`--sample-size`), and scores counts — exiting **`0` on full parity** and **`2` on drift** (with optional `--output-json` report).

```bash
# 1. Backfill historical spans & scores safely from ClickHouse (4 parallel partition workers)
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://clickhouse.internal:8123 \
  --ch-database default \
  --ch-user readonly_migrator \
  --ch-password "$CLICKHOUSE_PASSWORD" \
  --tdb-url https://trajectdb.internal:4318 \
  --tdb-api-key "$TRAJECTDB_API_KEY" \
  --tables spans,scores \
  --batch-size 2000 \
  --workers 4 \
  --max-bytes-per-query 50000000 \
  --max-execution-time 10 \
  --checkpoint-db ./migration_checkpoint.sqlite

# 2. Resume after any interruption (skips completed partitions, zero duplicates)
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://clickhouse.internal:8123 \
  --tdb-url https://trajectdb.internal:4318 \
  --tdb-api-key "$TRAJECTDB_API_KEY" \
  --checkpoint-db ./migration_checkpoint.sqlite \
  --resume

# 3. Verify 100% SQL parity before production cutover (exit 0 = parity, exit 2 = drift)
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://clickhouse.internal:8123 \
  --tdb-url https://trajectdb.internal:4318 \
  --tdb-api-key "$TRAJECTDB_API_KEY" \
  --tables spans,scores \
  --shadow-diff \
  --sample-size 25 \
  --output-json ./shadow_diff_report.json
```

---

## 8. Safe Local `1× → 10× → 100×` Dry-Run Replay

Before migrating a full cluster, export a hard-capped read-only sample (max 3s wall time, max 50 MB read) and replay locally up to **5,000,000 spans**:

```bash
clickhouse-client --query="SELECT * FROM spans LIMIT 1000 FORMAT JSONEachRow \
  SETTINGS max_execution_time=3, max_bytes_to_read=50000000" > prod_sample.jsonl

python3 deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py \
  --prod-sample-jsonl prod_sample.jsonl --scales 1x,10x,100x
```

---

## 9. Related Guides & Production Playbooks

- [Schema Migrations Playbook](operations/schema-migrations.md) — Run existing ClickHouse `.sql` migration directories directly with `trajectdb migrate` and `system.migrations`
- [Sandbox & Shadow Validation](operations/sandbox-and-shadow-validation.md) — Automated **7-gate** local sandbox (`deploy/sandbox/run_full_sandbox_validation.py`, Gates A–G including live Gate G production query-builder parity over Native TCP `:9000`) and isolated Kubernetes staging (`deploy/k8s-sandbox/`)
- [ClickHouse Native TCP Guide](interfaces/clickhouse-native-tcp.md) — Wire protocol details, TLS 1.3, LZ4+CityHash128, and `CH_ERR_*` codes
- [Data Types Reference](reference/data-types.md) & [Table Engines & Storage](reference/table-engines.md) — All 28+ SQL types and MergeTree engines
