# Data Types Reference

TrajectDB supports the ClickHouse and ANSI SQL types below across user-defined custom tables (`.ctseg`), built-in `spans`/`scores` schema extensions (`ALTER TABLE ... ADD COLUMN`), Materialized View targets, Dictionaries, HTTP JSON/JSONCompact metadata, PGwire (`:5432`), Arrow Flight SQL (`:4317`), and ClickHouse Native TCP (`:9000`).

A declared type, the custom-table value and its ClickHouse Native wire encoding can differ. The size and range tables describe nominal types and wire widths. For insert behavior, see the coercion notes below and [`CustomColType::coerce_value`](https://github.com/future-agi/trajectdb/blob/main/src/storage/custom_tables.rs).

---

## Quick Type Matrix

| Category | SQL / ClickHouse Types | Native representation (`:9000`) | Zone-Map Pruning |
| :--- | :--- | :--- | :--- |
| **Signed Integers** | `Int8`, `Int16`, `Int32`, `Int64`, `Int128` | Exact little-endian fixed-width binary | Yes (`Int`) |
| **Unsigned Integers** | `UInt8`, `UInt16`, `UInt32`, `UInt64`, `UInt128` | Exact little-endian fixed-width binary | Yes (`UInt`) |
| **Floating Point** | `Float32`, `Float64` | IEEE-754 32-bit / 64-bit little-endian | Yes (`Float`) |
| **Fixed-Point Decimal** | `Decimal(P, S)`, `Decimal32(S)`, `Decimal64(S)`, `Decimal128(S)` | Scaled signed integer (`Int32`/`Int64`/`Int128`) | Yes (`Float`/`Int`) |
| **Boolean** | `Bool` (`Boolean`) | `UInt8` (`0` / `1`) | — |
| **Strings** | `String`, `FixedString(N)` | Varint length-prefixed UTF-8 / fixed `N`-byte UTF-8 | Yes (`Str`) |
| **Identifiers & Network** | `UUID`, `IPv4`, `IPv6` | 16B ClickHouse UUID / 4B IPv4 / 16B IPv6 | Yes (`Str`) |
| **Temporal** | `Date`, `Date32`, `DateTime([tz])`, `DateTime64(p[, tz])` | `UInt16` / `Int32` / `UInt32` / `Int64` | Yes (`Int`) |
| **Enumerations** | `Enum8(...)`, `Enum16(...)` | `Int8` / `Int16` with dictionary mapping | Yes (`Str`) |
| **Wrappers** | `Nullable(T)`, `LowCardinality(T)` | Null-byte bitmap / Dictionary-encoded block | Delegates to `T` |
| **Composite** | `Array(T)`, `Map(K, V)`, `Tuple(T1, T2, ...)` | Offsets + child column(s) | — |
| **Semi-Structured** | `JSON`, `Object('json')`, `Dynamic`, `Variant(T1, ...)` | Serialized as `String` on ClickHouse Native TCP | — |
| **Analytics & AI** | `AggregateFunction(...)`, `SimpleAggregateFunction(f, T)`, `Vector(dim)` | `String` holding the stored state / the value type `T` / `Array(Float32)` | HNSW / TV01 for `Vector` |

---

## 1. Signed & Unsigned Integers

| Type | SQL Aliases | Size (Bytes) | Minimum Value | Maximum Value | ClickHouse TCP Wire |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **`Int8`** | `TINYINT`, `INT1` | 1 | `-128` | `127` | `Int8` (1B LE) |
| **`Int16`** | `SMALLINT`, `INT2` | 2 | `-32,768` | `32,767` | `Int16` (2B LE) |
| **`Int32`** | `INT4` | 4 | `-2,147,483,648` | `2,147,483,647` | `Int32` (4B LE) |
| **`Int64`** | `INT`, `INTEGER`, `BIGINT` | 8 | `-9,223,372,036,854,775,808` | `9,223,372,036,854,775,807` | `Int64` (8B LE) |
| **`Int128`** | — | 16 | `-2^127` | `2^127 - 1` | `Int128` (16B LE) |
| **`UInt8`** | — | 1 | `0` | `255` | `UInt8` (1B) |
| **`UInt16`** | — | 2 | `0` | `65,535` | `UInt16` (2B LE) |
| **`UInt32`** | — | 4 | `0` | `4,294,967,295` | `UInt32` (4B LE) |
| **`UInt64`** | — | 8 | `0` | `18,446,744,073,709,551,615` | `UInt64` (8B LE) |
| **`UInt128`** | — | 16 | `0` | `2^128 - 1` | `UInt128` (16B LE) |

### Coercion & Overflow Rules (custom-table writes)

- String literals containing decimal integers (e.g. `"42"`) are automatically parsed when inserted into integer columns.
- Booleans coerce to `1` (`true`) and `0` (`false`).
- Finite floats truncate toward zero when coerced to integers. Narrow integer types clamp numeric inputs to the destination range. Invalid integer strings can survive unchanged.
- Numeric negatives become zero in `UInt64`. A decimal string above `i64::MAX` that fits `UInt64` stays a string. A nonnumeric string or negative string can also pass through as text. Do not rely on the column type alone for validation.
- IP columns normalize parsed addresses. An invalid IP can survive as trimmed text.

<!-- test -->
```sql
CREATE TABLE token_counters (
    org_id UInt32,
    shard_id UInt8,
    delta_tokens Int32,
    total_tokens UInt64,
    sequence_128 UInt128
) ENGINE = MergeTree()
ORDER BY (org_id, shard_id);
```

---

## 2. Floating-Point & Fixed-Point Decimals

| Type | SQL Aliases | Size (Bytes) | Precision / Range | ClickHouse TCP Wire |
| :--- | :--- | :---: | :--- | :--- |
| **`Float32`** | `FLOAT4`, `REAL` | 4 | IEEE-754 single (~7 decimal digits, `±3.4e38`) | `Float32` (4B LE) |
| **`Float64`** | `FLOAT8`, `FLOAT`, `DOUBLE`, `DOUBLE PRECISION`, bare `NUMERIC` and `DECIMAL` | 8 | IEEE-754 double (~15–17 decimal digits, `±1.8e308`) | `Float64` (8B LE) |
| **`Decimal(P, S)`** | `NUMERIC(P, S)` | 4 / 8 / 16 | `P` total digits (`1..=38`), `S` fractional digits (`0..=P`) | `Decimal(P, S)` |
| **`Decimal32(S)`** | `Decimal(9, S)` | 4 | Up to 9 digits (`-999,999,999`..`999,999,999` × `10^-S`) | `Decimal(9, S)` |
| **`Decimal64(S)`** | `Decimal(18, S)` | 8 | Up to 18 digits (`±9.99e17` × `10^-S`) | `Decimal(18, S)` |
| **`Decimal128(S)`** | `Decimal(38, S)` | 16 | Up to 38 digits (`±9.99e37` × `10^-S`) | `Decimal(38, S)` |

!!! warning "Use integer units for exact amounts"
    Custom-table Decimal values use binary `Float64`. The write path rounds finite values to the declared scale through scale 12. At higher scales it keeps the float. Expect loss of precision beyond roughly 15 significant decimal digits, and binary rounding even for smaller values. Use `Int64` micro-units for billing and check for overflow.

!!! note "Decimal casts"
    `CAST(1.239 AS NUMERIC(10,2))` and `1.239::Decimal(10,2)` both return the number `1.24`. The SQL evaluator rounds to the specified scale and represents results as binary floating-point numbers. Use integer minor units when exact accounting is required.

<!-- test -->
```sql
CREATE TABLE billing_events (
    invoice_id UUID,
    unit_price_microusd Int64,
    tax_rate Decimal32(4),
    latency_ms Float32
) ENGINE = MergeTree()
ORDER BY invoice_id;
```

---

## 3. Boolean & Strings

| Type | SQL Aliases | Size | Behavior & Encoding | ClickHouse TCP Wire |
| :--- | :--- | :--- | :--- | :--- |
| **`Bool`** | `BOOLEAN` | 1 byte | `true`/`false` (`1`/`0`). Nonzero finite numbers are true. Only trimmed `'1'` or case-insensitive `'true'` are true strings. `'yes'` is false. | `Bool` (1B `0`/`1`) |
| **`String`** | `TEXT`, `VARCHAR`, `CHAR(N)` | Variable | Arbitrary-length UTF-8 string only (non-UTF-8 bytes are rejected fail-closed on Native TCP and HTTP `FORMAT Native`); dictionary/FSST/LZ4 compressed on disk. | `String` (LEB128 len + UTF-8 bytes) |
| **`FixedString(N)`** | — | `N` bytes | Fixed `N`-byte UTF-8 string only (non-UTF-8 bytes are rejected fail-closed on Native TCP and HTTP `FORMAT Native`); trailing `\0` padding bytes are stripped on decode, shorter UTF-8 inputs are zero-padded (`\0`) on wire, and longer UTF-8 inputs are truncated at a UTF-8 char boundary to `<= N` bytes. | `FixedString(N)` |

For custom tables the SQL parser also accepts `BLOB`, `BINARY(N)` and `VARBINARY(N)` as compatibility spellings for variable-length UTF-8 `String`. The length in `BINARY(N)` and `CHAR(N)` does not set the wire width. Use `FixedString(N)` for fixed-width UTF-8 values.

---

## 4. Identifiers & Network Types

| Type | Size (Bytes) | Format & Validation | ClickHouse TCP Wire |
| :--- | :---: | :--- | :--- |
| **`UUID`** | 16 | RFC 4122 canonical 36-char hyphenated string (`550e8400-e29b-41d4-a716-446655440000`) or 32-char hex. Use `generateUUIDv4()` as `DEFAULT`. | `UUID` (two LE `u64` words per ClickHouse spec) |
| **`IPv4`** | 4 | Dotted-quad IPv4 (`192.0.2.44`). | `IPv4` (4B LE `u32`) |
| **`IPv6`** | 16 | Canonical IPv6 (`2001:db8::1`) or IPv4-mapped IPv6 (`::ffff:192.0.2.44`). | `IPv6` (16B big-endian) |

<!-- test -->
```sql
CREATE TABLE access_logs (
    request_id UUID DEFAULT generateUUIDv4(),
    client_ip IPv4,
    edge_ipv6 IPv6,
    region FixedString(2)
) ENGINE = MergeTree()
ORDER BY request_id;
```

---

## 5. Date & Time Types

| Type | Size (Bytes) | Range & Resolution | ClickHouse TCP Wire |
| :--- | :---: | :--- | :--- |
| **`Date`** | 2 | `1970-01-01` to `2149-06-06` (days since Unix epoch) | `Date` (`UInt16`) |
| **`Date32`** | 4 | `1900-01-01` to `2299-12-31` (signed days since Unix epoch) | `Date32` (`Int32`) |
| **`DateTime`** / **`DateTime('tz')`** | 4 | `1970-01-01 00:00:00` to `2106-02-07 06:28:15` (1-second precision, optional IANA timezone e.g. `'UTC'`) | `DateTime` (`UInt32`) |
| **`DateTime64(P)`** / **`DateTime64(P, 'tz')`** | 8 | Sub-second precision `P ∈ 0..=9` (`3` = ms, `6` = µs, `9` = ns; default `9`), optional timezone `'UTC'` | `DateTime64(P)` (`Int64` ticks of `10^-P` s) |

**Input Formats Accepted:**

- ISO-8601 / RFC 3339 strings: `'2026-06-01T14:30:00.123456Z'`, `'2026-06-01 14:30:00.123456'`. A custom table stores them as text, and temporal filters, zone maps and TTL rules parse them when reading.
- Unix integer timestamps, stored as supplied without rescaling (see below).

A custom `Date` or `Date32` stores the supplied integer without automatic rescaling. Use epoch days for compatibility with the Native wire type. `toDate(ts)` returns UTC midnight in **epoch nanoseconds**. Storing that result directly in `Date` keeps the nanoseconds. Use `toRelativeDayNum` for epoch days or store midnight in `DateTime64(9)`.

A zone name in a type declaration is metadata. Calendar operations use UTC. Some functions ignore an extra zone argument and the week functions reject it. `toStartOfWeek` starts on Sunday by default, with mode `1` for Monday. `date_trunc('week', ts)` uses Monday.

<!-- test -->
```sql
CREATE TABLE audit_events (
    event_date Date,
    created_at DateTime64(9, 'UTC')
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(created_at)
ORDER BY (event_date, created_at);
INSERT INTO audit_events VALUES (toRelativeDayNum(now()), now());
SELECT event_date, created_at FROM audit_events;
```

---

## 6. Enumerations (`Enum8`, `Enum16`)

| Type | Size (Bytes) | Max Members | Value Range |
| :--- | :---: | :---: | :--- |
| **`Enum8('a' = 1, 'b' = 2, ...)`** | 1 | 256 | `-128` to `127` |
| **`Enum16('a' = 1, 'b' = 2, ...)`** | 2 | 65,536 | `-32,768` to `32,767` |

- Accepts either the string label (`'PENDING'`) or the numeric value (`1`) on insert.
- Declared labels serialize as compact 1-byte (`Int8`) or 2-byte (`Int16`) integers over ClickHouse Native TCP `:9000`.

Custom tables translate recognized numeric codes to labels. Enum membership is **not validated**. An undeclared label survives as text, as does an unrecognized numeric code converted to a string. Check labels before insertion, especially if exporting through a numeric enum wire type.

<!-- test -->
```sql
CREATE TABLE eval_jobs (
    job_id UUID,
    state Enum8('queued' = 1, 'running' = 2, 'completed' = 3, 'failed' = 4) DEFAULT 'queued',
    priority Enum16('low' = 10, 'normal' = 50, 'urgent' = 100) DEFAULT 'normal'
) ENGINE = ReplacingMergeTree()
ORDER BY job_id;
```

---

## 7. Wrapper & Composite Types

### `Nullable(T)`

Allows a column of base type `T` to store SQL `NULL` (3-valued logic). On ClickHouse Native TCP, `Nullable(T)` is preceded by a 1-byte-per-row null-indicator mask (`1` = `NULL`, `0` = non-null).

- Cannot be directly wrapped inside another `Nullable(...)`.
- `Dynamic` is implicitly nullable.

### `LowCardinality(T)`

Dictionary-encodes low-cardinality columns (`String`, `FixedString(N)`, `Nullable(String)`, `Date`, etc.) in memory, on disk, and over ClickHouse Native TCP (`LowCardinality` dictionary block). Ideal for `model`, `provider`, `kind`, `status`, `environment`, and `region`.

### `Array(T)`

Ordered homogeneous list of elements of type `T` (including nested `Array(Array(T))`, `Array(Tuple(...))`, `Array(Nullable(String))`). Supports `ARRAY JOIN`, `LEFT ARRAY JOIN`, `has()`, `arrayMap()`, `arrayFilter()`, `arrayExists()`, `arrayAll()`, `arrayCount()`, `arrayFirst()`, and 1-based ClickHouse indexing (`arr[1]`). Zero and out-of-range positions return the element type’s default. A negative index counts from the end.

### `Map(K, V)`

Key-value associative map (typically `Map(String, String)`, `Map(String, Float64)`, or `Map(String, Int64)`). Supports `map['key']`, `mapKeys(m)`, `mapValues(m)`, and `mapContains(m, k)`. A missing key returns the declared value type’s default. String values default to the empty string, numbers to zero, booleans to false, nested maps and arrays to empty collections, and nullable values to `NULL`.

The span attribute names are an exception. A subscript with a string literal key on a column named `attributes`, `attributes_extra`, `attrs_string`, `attrs_number` or `attrs_bool` is always parsed as a span-attribute lookup on the `attributes` column, whatever the table. On a custom table it returns `NULL` for a missing key whatever the declared value type, and on a column with one of the other four names it reads the table’s `attributes` column instead. Give custom `Map` columns other names.

### `Tuple(T1, T2, ...)`

Fixed-arity positional (or named) heterogeneous record, e.g. `Tuple(String, Float64)` or `Tuple(name String, score Float64)`. Access elements via 1-based dot notation (`t.1`, `t.2`) or named field access.

#### String values for `Array`, `Tuple` and `Map` columns

A quoted string written to an `Array` or `Tuple` column must be JSON array text (`'[1,2]'`), and one written to a `Map` column must be JSON object text (`'{"a":1}'`). Such text is decoded and stored as the array or map. Any other string, such as `'abc'`, `'[1,2'` or `'[''a'',''b'']'`, is rejected with a type error instead of being stored as text; a SQL `INSERT ... VALUES` or `UPDATE` statement that hits it writes no rows. Nested and `Nullable(...)` containers follow the same rule. An `UPDATE` checks only the values it assigns, so rows stored by earlier versions can still be updated in their other columns. On a single node, and on a cluster without Multi-Raft, statements run as schema migrations (`trajectdb migrate`, `TrajectDb::apply_migrations_dir` and `POST /api/v1/admin/migrations/record`) follow the same rule for both `INSERT` and `UPDATE`, so the migration fails at that statement. On a Multi-Raft cluster the coordinator replicates `POST /api/v1/admin/migrations/record` through each shard's Raft log. The leader checks the migration's statements before it proposes the entry, up to the first statement other than `INSERT`, `UPDATE` or `ALTER TABLE ... UPDATE`; statements after that one are applied with the earlier coercion described below.

On a Multi-Raft shard the leader runs the check before it proposes an entry, for direct row inserts (`InsertCustomRows`), ClickHouse `FORMAT JSONEachRow` inserts, and string literals in replicated `INSERT ... VALUES`, `UPDATE ... SET` and `ALTER TABLE ... UPDATE` statements, including those in migrations recorded through the coordinator (up to the first schema-changing statement). A committed entry is applied with the earlier coercion on every replica, so all replicas and versions apply it the same way. A string produced by an expression other than a literal (for example `concat(...)`) is therefore not checked on a Multi-Raft shard; use SQL array and `map(...)` literals there.

<!-- test -->
```sql
CREATE TABLE agent_runs (
    run_id UUID,
    model LowCardinality(String),
    tags Array(LowCardinality(String)),
    metrics Map(String, Float64),
    top_tool Nullable(Tuple(String, UInt32))
) ENGINE = MergeTree()
ORDER BY run_id;
```

---

## 8. Semi-Structured Types (`JSON`, `Dynamic`, `Variant`)

TrajectDB provides first-class semi-structured storage in `.ctseg` custom tables so you never have to drop arbitrary customer payloads:

| Type | Aliases | Behavior | ClickHouse TCP Wire |
| :--- | :--- | :--- | :--- |
| **`JSON`** | `Object('json')`, `JSONB` | Stores arbitrary nested JSON objects/arrays. Supports dot-path navigation (`payload.items.0.name`), `JSONExtract*`, and `JSONHas`. | Serialized cleanly as `String` (never mis-inferred as `Map`) |
| **`Dynamic`** | — | Holds any scalar, array, object, or `NULL` per row without failing coercion. Implicitly nullable. | Serialized as `String` |
| **`Variant(T1, T2, ...)`** | — | Tagged union accepting any of the listed member types (`T1`, `T2`, ...). | Serialized as `String` |

!!! tip "Zero-Drop Extra Column Preservation (`SETTINGS allow_extra_columns = 1`)"
    By default, custom tables enable `SETTINGS allow_extra_columns = 1`. Any undeclared top-level keys sent in `INSERT ... FORMAT JSONEachRow` are preserved inside `.ctseg`'s reserved `EXTRA_COL_ID` column and can be **promoted online** into typed first-class columns later via `ALTER TABLE <t> ADD COLUMN ...` with zero historical data rewrite.

---

## 9. Analytics & AI Types (`AggregateFunction`, `SimpleAggregateFunction`, `Vector`)

### `AggregateFunction(func, T...)` & `SimpleAggregateFunction(func, T)`

Used in `AggregatingMergeTree` and `SummingMergeTree` Materialized View target tables to store mergeable partial aggregate states:

- Supported state functions: `count`, `countIf`, `sum`, `sumIf`, `avg`, `min`, `max`, `uniq`, `uniqExact`, `argMin`, `argMax`, `quantilesTDigest(...)`.
- Find the [generated list of materialized view states](../sql/function-index.md#materialized-view-states) under `is_mv_state_function`. The validator does not provide `uniqCombinedState`, `groupArrayState` or `groupUniqArrayState`.
- Review [state precision](../sql/functions-aggregate.md) before using persisted cardinality or quantile states for reconciliation.
- Combine states at query time with the corresponding `*Merge` combinator (e.g. `sumMerge(total_cost_state)`, `quantilesTDigestMerge(0.5, 0.95, 0.99)(latency_state)`).

### `Vector(dim)`

Fixed-dimension dense IEEE-754 `f32` embedding vector (e.g. `Vector(384)`, `Vector(768)`, `Vector(1536)`, `Vector(3072)`):

- Stored bit-exact using TrajectDB's lossless **`TV01`** tensor codec (`Shuffle + Delta/XOR + Bitpack/LZ4`) and indexed with **HNSW + SQ8 / 1-bit RaBitQ** (`.thnsw` v3).
- A supplied non-null value must contain exactly `dim` finite numeric elements. A failed validation rejects the whole insert batch. On a single node, an `UPDATE` or `ALTER TABLE ... UPDATE` that assigns such a value fails and changes no rows. On a Multi-Raft shard the leader refuses such an update before logging it when the assigned value is a literal or an `[...]` array of literals, whether or not any row matches. The check is skipped while a replicated entry is applied, so every replica applies a logged entry the same way, and a value that a Multi-Raft update computes from any other expression, such as a column or a function call, is stored without it.
- In ascending distance queries (`ORDER BY dist ASC` with no `NULLS` clause), undefined distances rank after every defined distance, with or without `LIMIT`. With `LIMIT`, span nearest-neighbor queries omit undefined distances instead. A zero vector has no cosine distance, but its L2 distance is defined.
- For a four-element vector use `COSINE_DISTANCE(v, [0.12, -0.44, 0.89, 0.03])`, `L2_DISTANCE(v, [0.12, -0.44, 0.89, 0.03])`, and `INNER_PRODUCT(v, [0.12, -0.44, 0.89, 0.03])`.

---

## 10. Column Compression Codecs (`CODEC(...)`)

TrajectDB parses and stores ClickHouse `CODEC(...)` column metadata in `CREATE TABLE` and `ALTER TABLE ... MODIFY COLUMN`, and exposes it in `SHOW CREATE TABLE` and `system.columns`. Custom tables keep `CODEC(...)` as schema metadata only. The storage engine selects the actual encoding. For example, `CODEC(ZSTD(3))` does not select a compression profile and `CODEC(NONE)` cannot disable compression. See [table engines](table-engines.md) for the difference between stored and applied clauses.

| Codec Expression | Best For (ClickHouse intent) | TrajectDB Behavior |
| :--- | :--- | :--- |
| `CODEC(LZ4)` | General-purpose strings, JSON, low-CPU scans | Stored as column metadata |
| `CODEC(ZSTD(1..=22))` | High-ratio prompts, transcripts, cold archival | Stored as column metadata |
| `CODEC(Delta, LZ4)` / `CODEC(DoubleDelta, ZSTD)` | Monotonic timestamps (`DateTime64`, `start_ns`) | Stored as column metadata |
| `CODEC(Gorilla, LZ4)` / `CODEC(FPC)` | IEEE-754 `Float32`/`Float64` metrics & telemetry | Stored as column metadata |
| `CODEC(T64, ZSTD)` | Bounded-range integers (`input_tokens`, `step_index`) | Stored as column metadata |
| `CODEC(NONE)` | Pre-compressed binary blobs | Stored as column metadata; does not disable compression |

<!-- test -->
```sql
CREATE TABLE telemetry_metrics (
    ts DateTime64(6, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    model LowCardinality(String) CODEC(LZ4),
    latency_ms Float64 CODEC(Gorilla, LZ4),
    tokens UInt32 CODEC(T64, ZSTD(1)),
    raw_payload String CODEC(ZSTD(3)) COMMENT 'Full model output'
) ENGINE = MergeTree()
ORDER BY (model, ts);
```

---

## Check conversions on a small batch

The following example demonstrates custom-table coercion, including an undeclared enum value, a large unsigned number, an invalid IP and UTC midnight in nanoseconds. In a production pipeline, validate before loading.

<!-- test -->
```sql
CREATE TABLE conversion_sample (
    id Int64, state Enum8('ok'=1), amount Decimal(18,2), flag Bool,
    val UInt64, address IPv4, raw_midnight Date
) ENGINE = MergeTree() ORDER BY id;
INSERT INTO conversion_sample VALUES
    (1, 'unlisted', 1.239, 'yes', -1, 'invalid', toDate('2024-01-01T12:00:00Z')),
    (2, 'ok', 1.5, 'true', '18446744073709551615', '127.0.0.1', 19723);
-- expect [{"state":"unlisted","amount":1.24,"flag":false,"val":0,"address":"invalid","raw_midnight":1704067200000000000}]
SELECT state, amount, flag, val, address, raw_midnight FROM conversion_sample WHERE id = 1;
-- expect [{"val":"18446744073709551615","flag":true}]
SELECT val, flag FROM conversion_sample WHERE id = 2;
```

---

## 11. Type Nesting Limits & Safety

To defend against adversarial wire payloads, recursive wrapper types (`Nullable`, `LowCardinality`, `Array`, `Map`, `Tuple`) enforce a hard maximum nesting depth (`MAX_TYPE_NESTING_DEPTH`) and reject malformed specs with ClickHouse exception code `36` (`BAD_ARGUMENTS`).

---

## Not supported

A `Decimal` declaration does not provide exact accounting. `Enum` and IP types cannot replace input validation.

## Related Documentation

- [Built-In Tables Reference](built-in-tables.md) — Common columns and protected extension names
- [Table Engines & Storage](table-engines.md) — `.ctseg` disk-paged layout, zone maps, and MergeTree engines
- [DDL Statements](../sql/statements-ddl.md) — `CREATE TABLE`, `ALTER TABLE MODIFY COLUMN`, and `CODEC(...)`
- [Scalar Functions](../sql/functions-scalar.md) — Explicit `toInt64`, `toFloat64`, `toDateTime64`, `CAST`, and `to*OrZero` conversions
