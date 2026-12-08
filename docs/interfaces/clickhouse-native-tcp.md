# ClickHouse Native TCP Protocol (`:9000` / `:9440`)

TrajectDB implements a pure-Rust **ClickHouse Native Binary TCP** wire protocol server on `--clickhouse-tcp-port` (conventionally `9000` plaintext or `9440` with TLS 1.3). Native ClickHouse drivers — including Python `clickhouse-driver`, `clickhouse-client`, Go `clickhouse-go`, and Java/Rust TCP clients — connect directly to either a standalone `trajectdb serve` node or a distributed `trajectdb coordinator` without code changes.

---

## Protocol Overview & Handshake

| Parameter | Value / Default |
| :--- | :--- |
| **Enable Flag / Env Var** | `--clickhouse-tcp-port <PORT>` / `TRAJECTDB_CLICKHOUSE_TCP_PORT` (`0` = disabled) |
| **Advertised Server Identity** | `TrajectDB` (`24.8.0`), display name `TrajectDB`, timezone `UTC` |
| **Protocol Revisions** | `54405..=54460` — negotiated cleanly via `min(client_revision, 54460)` |
| **Wire Framing** | `LEB128` unsigned varints, length-prefixed UTF-8 strings, native little-endian columnar blocks |
| **Compression** | Uncompressed (`compression = 0`), `NONE` (`0x02`), and ClickHouse `LZ4` (`0x82`) verified with CityHash128 (v1.0.2) |
| **Transport Security** | Optional native TLS 1.3 / mTLS (`rustls`) automatically enabled whenever `--tls-cert` + `--tls-key` are configured |
| **Authentication** | RBAC API-key verification on login **and** re-validated on every `Client::Query` (revoked keys take effect immediately) |

### Packet Exchange Sequence

```mermaid
sequenceDiagram
    participant C as Native TCP Client<br/>(clickhouse-driver / clickhouse-client)
    participant S as TrajectDB Native TCP<br/>(:9000 or TLS :9440)

    opt TLS 1.3 / mTLS enabled
        C->>S: TLS 1.3 Handshake (10s pre-login deadline)
    end
    C->>S: Client::Hello (0) [name, version, client_rev, db, user, password]
    S->>S: Authenticate password (fallback: user) against RBAC store
    alt Invalid Credentials
        S-->>C: Server::Exception (2) [Code: 516 AUTHENTICATION_FAILED]
    else Authenticated
        S-->>C: Server::Hello (0) [TrajectDB, 24.8.0, rev=min(client,54460), tz=UTC]
        opt negotiated_rev >= 54458
            C->>S: Client::Addendum (6) [quota_key]
        end
    end

    rect rgb(235, 245, 255)
        Note over C,S: SELECT / SHOW / DESCRIBE / EXPLAIN / DDL
        C->>S: Client::Query (1) [query_id, client_info, settings, compression, sql, params]
        C->>S: Client::Data (2) [empty external-tables block]
        S-->>C: Server::Data (1) [columnar blocks, 65,536 rows/chunk, or 0-row typed header]
        S-->>C: Server::Progress (3) [rows, bytes, total_rows]
        S-->>C: Server::ProfileInfo (6) [rows, blocks, bytes]
        S-->>C: Server::EndOfStream (5)
    end

    rect rgb(240, 255, 240)
        Note over C,S: Streaming Binary INSERT INTO table [(cols)] VALUES
        C->>S: Client::Query (1) [INSERT INTO spans (...) VALUES]
        S-->>C: Server::Data (1) [sample header block with column names & ChTypes]
        loop 1..N data blocks
            C->>S: Client::Data (2) [native binary columns, optional LZ4+CityHash128]
        end
        C->>S: Client::Data (2) [empty 0-row terminator block]
        S->>S: Enforce can_write + Tenant RLS + Commit WAL/Segments
        S-->>C: Server::EndOfStream (5)
    end
```

### Wire Packet Types

| Direction | Packet ID | Name | Behavior in TrajectDB |
| :--- | :---: | :--- | :--- |
| Client -> Server | `0` | `Client::Hello` | Protocol revision negotiation, database selection, and RBAC authentication. |
| Client -> Server | `1` | `Client::Query` | Executes `SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`, DDL, inline DML, `USE`, `OPTIMIZE`, `CHECK TABLE`, `SYSTEM`, or starts streaming `INSERT`. Supports query settings and `{name:Type}` wire parameters (`rev >= 54459`). |
| Client -> Server | `2` | `Client::Data` | Streams binary columnar `INSERT` blocks (terminated by an empty 0-row block) or empty external-tables marker. |
| Client -> Server | `3` | `Client::Cancel` | Cooperatively cancels the active query and returns `CH_ERR_QUERY_WAS_CANCELLED` (`394`). |
| Client -> Server | `4` | `Client::Ping` | Keep-alive health check; answered immediately with `Server::Pong` (`4`). |
| Client -> Server | `5` | `Client::TablesStatusRequest` | Queries table replication/metadata status (capped at `1,024` tables per request). |
| Client -> Server | `6` | `Client::Addendum` | Post-hello quota key frame (`negotiated_rev >= 54458`). |
| Server -> Client | `0` | `Server::Hello` | Server identity, version (`24.8.0`), negotiated revision, timezone, display name, and patch level. |
| Server -> Client | `1` | `Server::Data` | Native binary columnar block (65,536-row chunks for `SELECT`; 0-row typed schema header for empty results and `INSERT` handshake). |
| Server -> Client | `2` | `Server::Exception` | Structured ClickHouse exception with numeric `CH_ERR_*` code, exception name, message, and stack placeholder. |
| Server -> Client | `3` | `Server::Progress` | Rows read, bytes read, total rows to read, and server query elapsed time (`rev >= 54460`). |
| Server -> Client | `4` | `Server::Pong` | Response to `Client::Ping`. |
| Server -> Client | `5` | `Server::EndOfStream` | Cleanly terminates the current query or streaming `INSERT`. |
| Server -> Client | `6` | `Server::ProfileInfo` | Block/row/byte summary emitted prior to `EndOfStream`. |
| Server -> Client | `9` | `Server::TablesStatusResponse` | Response to `Client::TablesStatusRequest`. |
| Server -> Client | `14` | `Server::ProfileEvents` | Optional profile event counter block (`rev >= 54456`). |

---

## Compression (CityHash128 + LZ4) & DoS Hardening

### Compressed Block Wire Layout

When the client requests `compression = 1` in `Client::Query`, every `Data` block payload (both client-to-server `INSERT` and server-to-client `SELECT`) is wrapped in standard ClickHouse compressed block frames:

```text
+--------------------+-----------+---------------------+---------------------+-----------------------+
| CityHash128 (16 B) | Method 1B | CompressedSize (4B) | UncompressedSize 4B | Payload Bytes         |
| (over bytes 16..N) | 0x82=LZ4  | (includes 9B header) | (little-endian u32) | (raw LZ4 or literal)  |
|                    | 0x02=NONE | (little-endian u32) |                     |                       |
+--------------------+-----------+---------------------+---------------------+-----------------------+
```

- **Checksum verification:** TrajectDB computes a bit-exact pure-Rust ClickHouse **CityHash128 (v1.0.2)** over `[Method .. End]`. Any single-bit corruption fails immediately with `CH_ERR_CORRUPTED_DATA` (`271`).
- **Codec support:** Supports both `COMPRESSION_METHOD_LZ4` (`0x82`) and `COMPRESSION_METHOD_NONE` (`0x02`), with bounded decompression protecting against zip-bomb / malformed length headers.

### Built-In Connection & Parsing Guardrails

| Limit Constant | Default Value | Purpose |
| :--- | :--- | :--- |
| `max_connections` | `256` | Bounded concurrent TCP sessions. |
| `handshake_timeout` | `10s` | Strict pre-login deadline covering TLS + `Client::Hello` + initial `Addendum`. |
| `read_timeout` / `write_timeout` | `300s` / `60s` | Per-socket I/O deadlines. |
| `idle_timeout` | `600s` | Closes idle keep-alive sockets after 10 minutes. |
| `max_packet_bytes` | `64 MiB` | Maximum single wire packet / compressed block size. |
| `max_query_decoded_bytes` | `64 MiB` | Total decoded bytes cap across all blocks in a single query. |
| `max_block_rows` / `max_block_columns` | `1,000,000` / `4,096` | Per-block row and column caps. |
| `MAX_TYPE_NESTING_DEPTH` | `16` | Prevents recursive `Array(Map(Nullable(...)))` stack exhaustion. |
| `MAX_ELEMENTS_PER_BLOCK` | `1,000,000` | Caps total decoded elements in `Array`/`Map`/`LowCardinality` columns. |
| `MAX_STRING_BYTES` / `MAX_FIXED_STRING_BYTES` | `16 MiB` / `64 KiB` | Bounds per-cell string allocations. |
| `SELECT_BLOCK_CHUNK_ROWS` | `65,536` | Streams large result sets in bounded columnar chunks. |

---

## TLS 1.3 & Authentication Setup

Enabling `--tls-cert` and `--tls-key` on `trajectdb serve` or `trajectdb coordinator` automatically wraps the ClickHouse Native TCP listener in **TLS 1.3** (`rustls`), with optional client certificate verification when `--tls-client-ca` is also provided.

```bash
# Start TrajectDB with TLS 1.3 on ClickHouse Native TCP port 9440
trajectdb serve \
  --data /var/lib/trajectdb \
  --bind 0.0.0.0:4318 \
  --clickhouse-tcp-port 9440 \
  --tls-cert /etc/trajectdb/tls/server.crt \
  --tls-key /etc/trajectdb/tls/server.key \
  --api-keys-file /etc/trajectdb/secrets/api_keys.txt
```

**Credential Mapping:**
- `password` (if non-empty) is checked first as the TrajectDB API key; otherwise `user` is checked.
- Passing `user="admin", password="<your-admin-key>"` (or `user="analyst", password="<your-ro-key>"`) binds the session to that role's RBAC & Row-Level Security scopes.
- Because authentication is re-checked on every `Client::Query`, revoking a key immediately terminates subsequent queries on long-lived pooled connections.

---

## Python `clickhouse-driver` Examples

Install the standard ClickHouse native Python driver:

```bash
pip install clickhouse-driver lz4
```

### 1. Connect (Plaintext Local or Production TLS 1.3 + LZ4 Compression)

```python
from clickhouse_driver import Client

# Local development (plaintext :9000)
client = Client(
    host="127.0.0.1",
    port=9000,
    database="default",
    user="admin",
    password="dev-admin-key",
    compression="lz4",
)

# Production TLS 1.3 (:9440) with CA verification
secure_client = Client(
    host="db.internal.example.com",
    port=9440,
    database="default",
    user="admin",
    password="prod-admin-key",
    secure=True,
    verify=True,
    ca_certs="/etc/trajectdb/tls/ca.crt",
    compression="lz4",
)
```

### 2. Analytical `SELECT` & Parameterized Queries

```python
# Aggregated LLM latency & cost report
rows = client.execute(
    """
    SELECT
        model,
        count() AS calls,
        sum(cost_usd) AS total_cost,
        quantile(0.95)(duration_ms) AS p95_ms
    FROM spans
    WHERE kind = %(kind)s
      AND input_tokens >= %(min_tokens)s
    GROUP BY model
    ORDER BY total_cost DESC
    """,
    {"kind": "LLM", "min_tokens": 500},
)
for model, calls, total_cost, p95_ms in rows:
    print(f"{model:20s} calls={calls:6d} cost=${total_cost:.4f} p95={p95_ms:.1f}ms")
```

### 3. Streaming Bulk `INSERT` into `spans` and Custom Tables

```python
from datetime import datetime, timezone

# Bulk binary INSERT into built-in spans table
client.execute(
    """
    INSERT INTO spans (
        trace_id, span_id, name, kind, model,
        input_tokens, output_tokens, cost_usd, attributes
    ) VALUES
    """,
    [
        (
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "00f067aa0ba902b7",
            "chat.completion",
            "LLM",
            "claude-4-sonnet",
            1240,
            310,
            0.0084,
            {"project_id": "proj_alpha", "environment": "production"},
        ),
        (
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "11a178bb1cb013c8",
            "execute_tool.sql",
            "TOOL",
            "",
            0,
            0,
            0.0,
            {"project_id": "proj_alpha", "tool_status": "ok"},
        ),
    ],
)

# Create a custom disk-paged MergeTree table and bulk-insert native types
client.execute(
    """
    CREATE TABLE IF NOT EXISTS billing_events (
        event_id UUID,
        tenant_id LowCardinality(String),
        ts DateTime64(6, 'UTC'),
        tokens UInt64,
        amount Decimal(12, 4),
        tags Array(String),
        meta Map(String, String),
        payload JSON
    ) ENGINE = MergeTree
    ORDER BY (tenant_id, ts)
    """
)

client.execute(
    "INSERT INTO billing_events (event_id, tenant_id, ts, tokens, amount, tags, meta, payload) VALUES",
    [
        (
            "550e8400-e29b-41d4-a716-446655440000",
            "acme_corp",
            datetime.now(timezone.utc),
            4096,
            1.2500,
            ["prod", "us-east"],
            {"tier": "enterprise"},
            '{"source":"api-gw","retries":0}',
        )
    ],
)
```

### 4. Online Schema Evolution (`ALTER TABLE`), `SHOW CREATE TABLE` & `system.*` Introspection

```python
# Zero-rewrite online schema evolution on custom tables and built-in spans
client.execute(
    """
    ALTER TABLE billing_events
        ADD COLUMN IF NOT EXISTS region LowCardinality(String) DEFAULT 'us-east',
        ADD COLUMN IF NOT EXISTS cached Bool DEFAULT false
    """
)

# Extend built-in spans with a first-class column
client.execute(
    "ALTER TABLE spans ADD COLUMN IF NOT EXISTS customer_tier LowCardinality(String) DEFAULT 'standard'"
)

# Inspect canonical DDL and live system catalogs
print(client.execute("SHOW CREATE TABLE billing_events")[0][0])
print(client.execute("SELECT table, count() AS parts, sum(rows) AS rows FROM system.parts GROUP BY table"))
print(client.execute("SELECT name, engine FROM system.tables WHERE database = 'default'"))
print(client.execute("SELECT version, checksum, applied_at FROM system.migrations"))
```

---

## `clickhouse-client` CLI Examples

Standard ClickHouse CLI binaries connect directly without flags beyond host, port, and credentials:

```bash
# Interactive session (plaintext local)
clickhouse-client --host 127.0.0.1 --port 9000 --user admin --password "$TRAJECTDB_API_KEY"

# Interactive session over TLS 1.3 (:9440)
clickhouse-client --host db.internal.example.com --port 9440 --secure \
  --user admin --password "$TRAJECTDB_API_KEY"

# Non-interactive query with TabSeparated or JSON output
clickhouse-client --host 127.0.0.1 --port 9000 --user admin --password "$TRAJECTDB_API_KEY" \
  --query "SELECT agent_name, count() AS spans, sum(cost_usd) AS cost FROM spans GROUP BY agent_name FORMAT PrettyCompact"

# Stream a local JSONEachRow file over native TCP
clickhouse-client --host 127.0.0.1 --port 9000 --user admin --password "$TRAJECTDB_API_KEY" \
  --query "INSERT INTO billing_events FORMAT JSONEachRow" < billing_events.ndjson

# Run maintenance & integrity verification over native TCP
clickhouse-client --host 127.0.0.1 --port 9000 --user admin --password "$TRAJECTDB_API_KEY" \
  --query "CHECK TABLE spans"
```

---

## Distributed Coordinator Native TCP (`trajectdb coordinator --clickhouse-tcp-port`)

Passing `--clickhouse-tcp-port 9000` (or `9440` with TLS) to `trajectdb coordinator` attaches a distributed `CoordinatorClickHouseHandler` directly to the Native TCP listener:

- **Distributed `SELECT`:** Translates incoming Native TCP queries into coordinator scatter-gather + Arrow IPC shuffle plans across all shards (or Multi-Raft shard leaders), merges partial aggregates, and streams native ClickHouse columnar blocks back to the client.
- **Cluster-wide DDL & Maintenance Broadcast:** `CREATE/ALTER/DROP TABLE`, `CREATE/DROP DATABASE`, `CREATE/DROP MATERIALIZED VIEW`, `CREATE/DROP DICTIONARY`, `OPTIMIZE TABLE`, `VACUUM`, and `SYSTEM` commands are automatically broadcast across every shard in the cluster and return `OK (<applied>/<total> shards)`. Exception: `OPTIMIZE TABLE <span table> FINAL` (the operator full LWW reconcile) is refused; issue it directly on each node, one node at a time (see [Maintenance & Compaction](../operations/maintenance-and-compaction.md#read-time-lww-dedup-and-the-full-reconcile-v181)).
- **Consistent-Hash Write Routing:** Streaming binary `INSERT` batches are routed by `trace_id` (or consistent shard key) to the owning shard leaders while preserving RBAC and tenant RLS scopes.
- **Credential Forwarding:** API keys validated at the Coordinator are hashed/cached per session and forwarded cleanly over the mTLS shard mesh so every shard enforces identical RBAC and RLS policies.

---

## Native Wire Type Mapping Table

TrajectDB supports full native binary column encoding/decoding across primitive, temporal, semi-structured, and arbitrarily nested composite types (up to nesting depth `16`). See [Data Types](../reference/data-types.md) for SQL-level semantics.

| SQL / Custom Table Type | Native Wire Type (`ChType`) | Wire Encoding |
| :--- | :--- | :--- |
| `UInt8`, `UInt16`, `UInt32`, `UInt64`, `UInt128` | `UInt8` .. `UInt128` | Packed little-endian unsigned integers (1 / 2 / 4 / 8 / 16 B/row) |
| `Int8`, `Int16`, `Int32`, `Int64`, `Int128` | `Int8` .. `Int128` | Packed little-endian two's-complement integers (1 / 2 / 4 / 8 / 16 B/row) |
| `Float32`, `Float64` | `Float32`, `Float64` | IEEE-754 little-endian binary32 / binary64 |
| `Bool` | `Bool` | Packed 1 byte/row (`0` = false, `1` = true) |
| `Decimal(P, S)` (`Decimal32/64/128`) | `Decimal(P, S)` | Scaled little-endian integer (`i32` / `i64` / `i128` based on precision `P`) |
| `String` | `String` | Sequence of `LEB128` byte-length + UTF-8/raw bytes |
| `FixedString(N)` | `FixedString(N)` | Fixed `N` bytes/row zero-padded (`N <= 65,536`) |
| `UUID` | `UUID` | 16-byte ClickHouse UUID wire layout (two little-endian `u64` halves) |
| `Date`, `Date32` | `Date`, `Date32` | `u16` days since `1970-01-01` / `i32` days since `1970-01-01` |
| `DateTime`, `DateTime64(scale[, tz])` | `DateTime`, `DateTime64(scale)` | `u32` unix seconds / `i64` ticks at `10^-scale` seconds |
| `IPv4`, `IPv6` | `IPv4`, `IPv6` | `u32` little-endian IPv4 / 16-byte big-endian IPv6 |
| `Enum8(...)`, `Enum16(...)` | `Enum8(...)`, `Enum16(...)` | Packed `i8` / `i16` enum tag codes mapped to declared labels |
| `JSON`, `Object('json')`, `Dynamic`, `Variant(...)` | `String` (canonical JSON) | Serialized as canonical UTF-8 JSON strings on the wire for universal driver compatibility |
| `Nullable(T)` | `Nullable(T)` | 1-byte null bitmap (`1` = NULL) followed by inner column `T` |
| `LowCardinality(T)` | `LowCardinality(T)` | ClickHouse v1 dictionary-encoded index stream + key table |
| `Array(T)` | `Array(T)` | `u64` cumulative offsets array followed by flattened element column `T` |
| `Map(K, V)` | `Map(K, V)` | `u64` cumulative offsets array followed by flattened `K` and `V` columns |
| `Tuple(T1, T2, ...)` | `Tuple(T1, T2, ...)` | Sequential child columns `T1`, `T2`, ... (up to 64 fields) |
| `AggregateFunction(...)` / `SimpleAggregateFunction(...)` | `String` / inner type | Serialized aggregate state or unwrapped inner wire type |

---

## ClickHouse Exception Codes (`CH_ERR_*`)

When an error occurs, TrajectDB emits a standard `Server::Exception` (`packet_id = 2`) carrying the exact ClickHouse numeric error code so client drivers raise typed exceptions (`clickhouse_driver.errors.ServerException`).

| Constant | Code | Meaning | Typical Cause & Remediation |
| :--- | :---: | :--- | :--- |
| `CH_ERR_BAD_ARGUMENTS` | `36` | Bad Arguments | Invalid type specification, bad function argument, or invalid column mapping during `INSERT`. |
| `CH_ERR_UNKNOWN_TABLE` | `60` | Unknown Table | Referenced table does not exist or is hidden by caller's RBAC table allowlist. Run `SHOW TABLES` or check `CREATE TABLE`. |
| `CH_ERR_SYNTAX_ERROR` | `62` | Syntax Error | Malformed SQL statement or unsupported clause. Check [SQL Statements](../sql/statements-select.md) and [DDL Reference](../sql/statements-ddl.md). |
| `CH_ERR_UNEXPECTED_PACKET` | `102` | Unexpected Packet | Out-of-order wire packet (e.g., `Client::Data` sent before `Client::Query`, or malformed framing). |
| `CH_ERR_TIMEOUT_EXCEEDED` | `159` | Timeout Exceeded | Query exceeded `--max-query-ms` execution budget. Narrow time/partition filters or increase `--max-query-ms`. |
| `CH_ERR_MEMORY_LIMIT_EXCEEDED` | `241` | Memory Limit Exceeded | Query exceeded `--max-query-memory-mb` or decoded block cap (`64 MiB`). Reduce batch size or add `LIMIT`/filters. |
| `CH_ERR_CORRUPTED_DATA` | `271` | Corrupted Data | CityHash128 checksum mismatch on compressed block, invalid LZ4 payload, or corrupted wire frame. Check network/driver compression version. |
| `CH_ERR_QUERY_WAS_CANCELLED` | `394` | Query Cancelled | Client sent `Client::Cancel` or an operator executed `KILL QUERY WHERE query_id = '...'`. |
| `CH_ERR_QUERY_PARAMETER_MISSING` | `456` | Query Parameter Missing | `{name:Type}` placeholder in SQL had no matching parameter in `Client::Query`. Supply all bound parameters. |
| `CH_ERR_ACCESS_DENIED` | `497` | Access Denied | Authenticated role lacks `can_write`, admin privilege for DDL/system commands, table access, or violated tenant RLS scope. |
| `CH_ERR_AUTHENTICATION_FAILED` | `516` | Authentication Failed | Missing, invalid, or revoked API key supplied in `password`/`user` during `Client::Hello` or on re-validation. |

---

## See Also

- [TrajectDB CLI Reference](cli-reference.md)
- [HTTP, REST, ClickHouse HTTP & MCP API Reference](http-rest-api.md)
- [PostgreSQL Wire Protocol, Arrow Flight SQL & OTLP gRPC](pgwire-and-flight-sql.md)
- [Data Types Reference](../reference/data-types.md)
- [System Tables Reference](../reference/system-tables.md)
- [PostgreSQL & ClickHouse Parity](../POSTGRES_CLICKHOUSE_PARITY.md)
- [Troubleshooting](../operations/troubleshooting.md)
