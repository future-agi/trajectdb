# Data Types Reference

TrajectDB supports the complete ClickHouse and ANSI SQL type system across user-defined custom tables (`.ctseg`), built-in `spans`/`scores` schema extensions (`ALTER TABLE ... ADD COLUMN`), Materialized View targets, Dictionaries, HTTP JSON/JSONCompact metadata, PGwire (`:5432`), Arrow Flight SQL (`:4317`), and ClickHouse Native TCP (`:9000`).

---

## Quick Type Matrix

| Category | SQL / ClickHouse Types | Exact Wire Support (`:9000`) | Zone-Map Pruning |
| :--- | :--- | :--- | :--- |
| **Signed Integers** | `Int8`, `Int16`, `Int32`, `Int64`, `Int128` | Exact little-endian fixed-width binary | Yes (`Int`) |
| **Unsigned Integers** | `UInt8`, `UInt16`, `UInt32`, `UInt64`, `UInt128` | Exact little-endian fixed-width binary | Yes (`UInt`) |
| **Floating Point** | `Float32`, `Float64` | IEEE-754 32-bit / 64-bit little-endian | Yes (`Float`) |
| **Fixed-Point Decimal** | `Decimal(P, S)`, `Decimal32(S)`, `Decimal64(S)`, `Decimal128(S)` | Scaled signed integer (`Int32`/`Int64`/`Int128`) | Yes (`Float`/`Int`) |
| **Boolean** | `Bool` (`Boolean`) | `UInt8` (`0` / `1`) | — |
| **Strings & Binary** | `String`, `FixedString(N)` | Varint length-prefixed / fixed `N` bytes | Yes (`Str`) |
| **Identifiers & Network** | `UUID`, `IPv4`, `IPv6` | 16B ClickHouse UUID / 4B IPv4 / 16B IPv6 | Yes (`Str`) |
| **Temporal** | `Date`, `Date32`, `DateTime([tz])`, `DateTime64(p[, tz])` | `UInt16` / `Int32` / `UInt32` / `Int64` | Yes (`Int`) |
| **Enumerations** | `Enum8(...)`, `Enum16(...)` | `Int8` / `Int16` with dictionary mapping | Yes (`Str`) |
| **Wrappers** | `Nullable(T)`, `LowCardinality(T)` | Null-byte bitmap / Dictionary-encoded block | Delegates to `T` |
| **Composite** | `Array(T)`, `Map(K, V)`, `Tuple(T1, T2, ...)` | Offsets + child column(s) | — |
| **Semi-Structured** | `JSON`, `Object('json')`, `Dynamic`, `Variant(T1, ...)` | Serialized as `String` on ClickHouse Native TCP | — |
| **Analytics & AI** | `AggregateFunction(...)`, `SimpleAggregateFunction(...)`, `Vector(dim)` | Binary/String state / `Array(Float32)` | HNSW / TV01 for `Vector` |

---

## 1. Signed & Unsigned Integers

| Type | SQL Aliases | Size (Bytes) | Minimum Value | Maximum Value | ClickHouse TCP Wire |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **`Int8`** | `TINYINT` | 1 | `-128` | `127` | `Int8` (1B LE) |
| **`Int16`** | `SMALLINT` | 2 | `-32,768` | `32,767` | `Int16` (2B LE) |
| **`Int32`** | `INT`, `INTEGER` | 4 | `-2,147,483,648` | `2,147,483,647` | `Int32` (4B LE) |
| **`Int64`** | `BIGINT` | 8 | `-9,223,372,036,854,775,808` | `9,223,372,036,854,775,807` | `Int64` (8B LE) |
| **`Int128`** | — | 16 | `-2^127` | `2^127 - 1` | `Int128` (16B LE) |
| **`UInt8`** | — | 1 | `0` | `255` | `UInt8` (1B) |
| **`UInt16`** | — | 2 | `0` | `65,535` | `UInt16` (2B LE) |
| **`UInt32`** | — | 4 | `0` | `4,294,967,295` | `UInt32` (4B LE) |
| **`UInt64`** | — | 8 | `0` | `18,446,744,073,709,551,615` | `UInt64` (8B LE) |
| **`UInt128`** | — | 16 | `0` | `2^128 - 1` | `UInt128` (16B LE) |

**Coercion & Overflow Rules:**

- String literals containing decimal integers (e.g. `"42"`) are automatically parsed when inserted into integer columns.
- Booleans coerce to `1` (`true`) and `0` (`false`).
- Finite floats truncate toward zero when coerced to integers; non-finite floats (`NaN`, `Infinity`) coerce to `0` (or `NULL` if `Nullable`).
- Lossless `UInt64` values exceeding `i64::MAX` (`9,223,372,036,854,775,807`) round-trip losslessly over ClickHouse Native TCP `:9000` and `.ctseg` storage.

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
| **`Float32`** | `FLOAT`, `REAL` | 4 | IEEE-754 single (~7 decimal digits, `±3.4e38`) | `Float32` (4B LE) |
| **`Float64`** | `DOUBLE`, `DOUBLE PRECISION` | 8 | IEEE-754 double (~15–17 decimal digits, `±1.8e308`) | `Float64` (8B LE) |
| **`Decimal(P, S)`** | `NUMERIC(P, S)` | 4 / 8 / 16 | `P` total digits (`1..=38`), `S` fractional digits (`0..=P`) | `Decimal(P, S)` |
| **`Decimal32(S)`** | `Decimal(9, S)` | 4 | Up to 9 digits (`-999,999,999`..`999,999,999` × `10^-S`) | `Decimal(9, S)` |
| **`Decimal64(S)`** | `Decimal(18, S)` | 8 | Up to 18 digits (`±9.99e17` × `10^-S`) | `Decimal(18, S)` |
| **`Decimal128(S)`** | `Decimal(38, S)` | 16 | Up to 38 digits (`±9.99e37` × `10^-S`) | `Decimal(38, S)` |

!!! tip "Financial & LLM Cost Precision"
    Use `Decimal(18, 6)` or `Decimal64(6)` for exact USD micro-cent billing ledgers and invoice tables; use `Float64` for latency, evaluation scores, and streaming telemetry.

```sql
CREATE TABLE billing_events (
    invoice_id UUID,
    unit_price_usd Decimal(18, 6),
    tax_rate Decimal32(4),
    latency_ms Float32
) ENGINE = MergeTree()
ORDER BY invoice_id;
```

---

## 3. Boolean, Strings & Fixed-Length Binary

| Type | SQL Aliases | Size | Behavior & Encoding | ClickHouse TCP Wire |
| :--- | :--- | :--- | :--- | :--- |
| **`Bool`** | `BOOLEAN` | 1 byte | `true`/`false` (`1`/`0`). Coerces `"true"`/`"1"`/`"yes"` → `true`, `"false"`/`"0"`/`"no"` → `false`. | `Bool` (1B `0`/`1`) |
| **`String`** | `TEXT`, `VARCHAR`, `BLOB` | Variable | Arbitrary-length UTF-8 or raw byte string; dictionary/FSST/LZ4 compressed on disk. | `String` (LEB128 len + bytes) |
| **`FixedString(N)`** | `CHAR(N)`, `BINARY(N)` | `N` bytes | Fixed `N`-byte buffer; shorter inputs are zero-padded (`\0`), longer inputs truncated to `N` bytes. | `FixedString(N)` |

---

## 4. Identifiers & Network Types

| Type | Size (Bytes) | Format & Validation | ClickHouse TCP Wire |
| :--- | :---: | :--- | :--- |
| **`UUID`** | 16 | RFC 4122 canonical 36-char hyphenated string (`550e8400-e29b-41d4-a716-446655440000`) or 32-char hex. Use `generateUUIDv4()` as `DEFAULT`. | `UUID` (two LE `u64` words per ClickHouse spec) |
| **`IPv4`** | 4 | Dotted-quad IPv4 (`192.0.2.44`). | `IPv4` (4B LE `u32`) |
| **`IPv6`** | 16 | Canonical IPv6 (`2001:db8::1`) or IPv4-mapped IPv6 (`::ffff:192.0.2.44`). | `IPv6` (16B big-endian) |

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

- ISO-8601 / RFC 3339 strings: `'2026-06-01T14:30:00.123456Z'`, `'2026-06-01 14:30:00.123456'`
- Unix integer timestamps (automatically scaled to the declared precision)
- Dynamic defaults: `DEFAULT now()`, `DEFAULT now64(6, 'UTC')`, `DEFAULT toUnixTimestamp64Nano(now64(9, 'UTC'))`

```sql
CREATE TABLE audit_events (
    event_date Date DEFAULT toDate(now()),
    created_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'),
    expires_at DateTime('UTC')
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(event_date)
ORDER BY (event_date, created_at);
```

---

## 6. Enumerations (`Enum8`, `Enum16`)

| Type | Size (Bytes) | Max Members | Value Range |
| :--- | :---: | :---: | :--- |
| **`Enum8('a' = 1, 'b' = 2, ...)`** | 1 | 256 | `-128` to `127` |
| **`Enum16('a' = 1, 'b' = 2, ...)`** | 2 | 65,536 | `-32,768` to `32,767` |

- Accepts either the string label (`'PENDING'`) or the numeric value (`1`) on insert.
- Validates values against the declared enum map and serializes as compact 1-byte (`Int8`) or 2-byte (`Int16`) integers over ClickHouse Native TCP `:9000`.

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

Ordered homogeneous list of elements of type `T` (including nested `Array(Array(T))`, `Array(Tuple(...))`, `Array(Nullable(String))`). Supports `ARRAY JOIN`, `LEFT ARRAY JOIN`, `has()`, `arrayMap()`, `arrayFilter()`, `arrayExists()`, `arrayAll()`, `arrayCount()`, `arrayFirst()`, and 1-based ClickHouse indexing (`arr[1]`).

### `Map(K, V)`

Key-value associative map (typically `Map(String, String)`, `Map(String, Float64)`, or `Map(String, Int64)`). Supports `map['key']`, `mapKeys(m)`, `mapValues(m)`, and `mapContains(m, k)`.

### `Tuple(T1, T2, ...)`

Fixed-arity positional (or named) heterogeneous record, e.g. `Tuple(String, Float64)` or `Tuple(name String, score Float64)`. Access elements via 1-based dot notation (`t.1`, `t.2`) or named field access.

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

- Supported state functions: `count`, `countIf`, `sum`, `sumIf`, `avg`, `min`, `max`, `uniq`, `uniqExact`, `uniqCombined`, `argMin`, `argMax`, `quantilesTDigest(...)`, `groupArray`, `groupUniqArray`.
- Combine states at query time with the corresponding `*Merge` combinator (e.g. `sumMerge(total_cost_state)`, `quantilesTDigestMerge(0.5, 0.95, 0.99)(latency_state)`).

### `Vector(dim)`

Fixed-dimension dense IEEE-754 `f32` embedding vector (e.g. `Vector(384)`, `Vector(768)`, `Vector(1536)`, `Vector(3072)`):

- Stored bit-exact using TrajectDB's lossless **`TV01`** tensor codec (`Shuffle + Delta/XOR + Bitpack/LZ4`) and indexed with **HNSW + SQ8 / 1-bit RaBitQ** (`.thnsw` v3).
- Queried with `COSINE_DISTANCE(v, [...])`, `L2_DISTANCE(v, [...])`, and `INNER_PRODUCT(v, [...])`.

---

## 10. Column Compression Codecs (`CODEC(...)`)

TrajectDB parses and stores ClickHouse `CODEC(...)` column metadata in `CREATE TABLE` and `ALTER TABLE ... MODIFY COLUMN`, and exposes it in `SHOW CREATE TABLE` and `system.columns`:

| Codec Expression | Best For | Engine Storage Mapping |
| :--- | :--- | :--- |
| `CODEC(LZ4)` | General-purpose strings, JSON, low-CPU scans | Pure-Rust LZ4 block compression |
| `CODEC(ZSTD(1..=22))` | High-ratio prompts, transcripts, cold archival | Balanced / MaxRatio lossless profile (`LzRans` / Zstd) |
| `CODEC(Delta, LZ4)` / `CODEC(DoubleDelta, ZSTD)` | Monotonic timestamps (`DateTime64`, `start_ns`) | Delta + ZigZag + Bitpack/LZ4 |
| `CODEC(Gorilla, LZ4)` / `CODEC(FPC)` | IEEE-754 `Float32`/`Float64` metrics & telemetry | XOR/Chimp/TV01 lossless floating-point codec |
| `CODEC(T64, ZSTD)` | Bounded-range integers (`input_tokens`, `step_index`) | Bit-packed integer codec |
| `CODEC(NONE)` | Pre-compressed binary blobs | Passthrough (zero double compression) |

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

## 11. Type Nesting Limits & Safety

To defend against adversarial wire payloads (verified against TrajectDB's 5,500+ frame ClickHouse Native TCP fuzz suite), recursive wrapper types (`Nullable`, `LowCardinality`, `Array`, `Map`, `Tuple`) enforce a hard maximum nesting depth (`MAX_TYPE_NESTING_DEPTH`) and reject malformed specs with ClickHouse exception code `36` (`BAD_ARGUMENTS`).

---

## Related Documentation

- [Built-In Tables Reference](built-in-tables.md) — Exact column types for `spans`, `traces`, `scores`, and system tables
- [Table Engines & Storage](table-engines.md) — `.ctseg` disk-paged layout, zone maps, and MergeTree engines
- [DDL Statements](../sql/statements-ddl.md) — `CREATE TABLE`, `ALTER TABLE MODIFY COLUMN`, and `CODEC(...)`
- [Scalar Functions](../sql/functions-scalar.md) — Explicit `toInt64`, `toFloat64`, `toDateTime64`, `CAST`, and `to*OrZero` conversions
