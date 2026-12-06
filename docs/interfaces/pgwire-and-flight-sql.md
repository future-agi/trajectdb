# PostgreSQL Wire Protocol, Arrow Flight SQL & OTLP gRPC

Beyond HTTP/REST and ClickHouse Native TCP, TrajectDB natively speaks two additional zero-dependency binary wire protocols:

1. **PostgreSQL Wire Protocol v3.0 (`--pg-bind`, default port `5432`)** — instant compatibility with `psql`, `psycopg`, `asyncpg`, `pgx`, JDBC (DBeaver/DataGrip), Grafana, Apache Superset, SQLAlchemy, and DuckDB `postgres_scanner`.
2. **Native HTTP/2 gRPC (`--grpc-bind`, default port `4317`)** — multiplexing **OTLP/gRPC trace ingestion** (`/opentelemetry.proto.collector.trace.v1.TraceService/Export`), **Apache Arrow Flight & Flight SQL** (`/arrow.flight.protocol.FlightService/*`), and **Kubernetes gRPC Health Checking** (`/grpc.health.v1.Health/Check`) on a single port.

---

## Protocol Architecture Overview

```mermaid
flowchart TB
    subgraph PG["PostgreSQL Ecosystem (:5432)"]
        PSQL["psql / psycopg / asyncpg"]
        BI["Grafana / Superset / DBeaver"]
    end
    subgraph GRPC["HTTP/2 gRPC Ecosystem (:4317)"]
        OTEL["OpenTelemetry Collector / SDKs<br/>(OTLP/gRPC Protobuf)"]
        FLIGHT["PyArrow Flight / ADBC / DuckDB / Spark<br/>(Arrow Flight SQL)"]
        K8S["Kubernetes gRPC Health Probe"]
    end

    PSQL & BI -- "PGwire v3.0<br/>SSLRequest + SCRAM-SHA-256" --> PGSRV["trajectdb serve --pg-bind :5432"]
    OTEL & FLIGHT & K8S -- "HTTP/2 (h2c / TLS ALPN h2)<br/>Bearer / X-API-Key" --> GRPCSRV["trajectdb serve --grpc-bind :4317"]

    PGSRV --> ENG["TrajectDB Core Engine<br/>(RBAC + Tenant RLS + Group Commit WAL + Columnar Segments)"]
    GRPCSRV --> ENG
```

---

## Part 1: PostgreSQL Wire Protocol v3.0 (`--pg-bind :5432`)

Enable the PostgreSQL wire listener on any storage node via `--pg-bind 0.0.0.0:5432` (or `TRAJECTDB_PG_BIND`) and tune concurrency with `--pg-max-conns` (default `256`).

### Wire Capabilities & Security

| Capability | Implementation Details |
| :--- | :--- |
| **Protocol Version** | PostgreSQL Wire Protocol v3.0 (`196608`). |
| **Authentication** | **RFC 5802 / RFC 7677 SASL `SCRAM-SHA-256`** by default — passwords/API keys are never transmitted in cleartext on the wire. Optional `Cleartext` mode exists for legacy embedded callers over TLS. |
| **TLS 1.3 / mTLS** | Standard PostgreSQL `SSLRequest` (`80877103`) -> `'S'` upgrade to TLS 1.3 (`rustls`). Whenever `--tls-cert` + `--tls-key` are configured, `require_tls` is automatically enforced to prevent downgrade attacks. |
| **Query Protocols** | Both **Simple Query** (`'Q'`) and full **Extended Query Protocol** (`Parse`, `Bind`, `Describe`, `Execute`, `Close`, `Flush`, `Sync`), including cursor pagination (`PortalSuspended` `'s'`) and proper error-state message discarding until `Sync` (`'S'`). |
| **Cooperative Cancellation** | Live `CancelRequest` (`80877102`) backed by per-session random `(backend_pid, secret_key)` wired directly into TrajectDB's query cancellation flag. |
| **Typed PostgreSQL OIDs** | Emits native PostgreSQL type OIDs in both text and binary wire formats: `BOOL` (`16`), `INT8` (`20`), `INT2` (`21`), `INT4` (`23`), `TEXT` (`25`), `FLOAT4` (`700`), `FLOAT8` (`701`), `JSONB` (`3802`). |
| **Command Tags & Streaming** | Accurate tags (`SELECT n`, `INSERT 0 n`, `UPDATE n`, `DELETE n`, `BEGIN`, `COMMIT`, `ROLLBACK`, `SET`) with streaming row flushes every `256` rows. |
| **Connection Pooling** | Pool-friendly defaults (`max_connections = 256`, `idle_timeout = 3600s`, no forced session kill) with clean `57P01` shutdown notices. |

### `pg_catalog` & `information_schema` Compatibility

BI tools and drivers introspect database metadata on connect. TrajectDB answers standard PostgreSQL catalog queries dynamically — filtered strictly by the authenticated role's RBAC table permissions — without hijacking user queries that mention catalog names inside string literals:

| Introspection Target | Supported Queries / Behavior |
| :--- | :--- |
| **Scalar Probes** | `SELECT version()` (returns `PostgreSQL 15.0 (TrajectDB ...)`), `SELECT current_database()`, `SELECT current_schema()`, `SELECT current_schemas(bool)`, `SELECT current_user`, `SELECT current_setting(...)`, `SELECT pg_backend_pid()`, `SELECT 1`. |
| **`information_schema`** | `information_schema.tables`, `information_schema.columns`, `information_schema.schemata` (dynamically includes all built-in tables, custom `.ctseg` tables, and their columns/types). |
| **`pg_catalog`** | `pg_catalog.pg_tables`, `pg_catalog.pg_class` (supports `JOIN pg_namespace`), `pg_catalog.pg_attribute`, `pg_catalog.pg_namespace`, `pg_catalog.pg_type`, `pg_catalog.pg_database`, `pg_catalog.pg_settings`. |
| **Session Commands** | `SHOW ...` and generic driver `SET ...` statements (such as `SET extra_float_digits`, `SET application_name`, `SET TimeZone`) succeed seamlessly while never bypassing `SET ROLE` / `RESET ROLE` security checks. |

### Connecting with `psql`

```bash
# Local development (plaintext loopback)
psql "host=127.0.0.1 port=5432 dbname=trajectdb user=admin sslmode=disable"

# Production with TLS 1.3 + SCRAM-SHA-256 (password = your RBAC API key)
PGPASSWORD="$TRAJECTDB_API_KEY" psql \
  "host=db.internal.example.com port=5432 dbname=trajectdb user=admin sslmode=verify-full sslrootcert=/etc/trajectdb/tls/ca.crt" \
  -c "SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS cost FROM spans GROUP BY model ORDER BY cost DESC;"
```

### Connecting with Python (`psycopg` v3 and `asyncpg`)

```python
# psycopg (v3) — Extended Query Protocol with typed parameters
import psycopg

with psycopg.connect(
    "host=127.0.0.1 port=5432 dbname=trajectdb user=admin password=my-api-key sslmode=prefer"
) as conn:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS total_cost
            FROM spans
            WHERE kind = %s AND input_tokens >= %s
            GROUP BY model
            ORDER BY total_cost DESC
            """,
            ("LLM", 500),
        )
        for row in cur.fetchall():
            print(row)
```

```python
# asyncpg — high-concurrency async PostgreSQL driver
import asyncio
import asyncpg

async def main():
    conn = await asyncpg.connect(
        host="127.0.0.1",
        port=5432,
        database="trajectdb",
        user="analyst",
        password="my-readonly-key",
    )
    rows = await conn.fetch(
        "SELECT agent_name, COUNT(*) AS spans, AVG(duration_ms) AS avg_ms FROM spans GROUP BY agent_name"
    )
    for r in rows:
        print(dict(r))
    await conn.close()

asyncio.run(main())
```

### Connecting BI & SQL Tools (Grafana, Apache Superset, DBeaver)

#### Grafana PostgreSQL Datasource

Configure a built-in **PostgreSQL** datasource in Grafana (`Connections -> Data sources -> Add data source -> PostgreSQL`) or provision via YAML:

```yaml
apiVersion: 1
datasources:
  - name: TrajectDB-PG
    type: postgres
    url: trajectdb-prod.internal:5432
    user: analyst
    secureJsonData:
      password: ${TRAJECTDB_ANALYST_API_KEY}
    jsonData:
      database: trajectdb
      sslmode: verify-full
      postgresVersion: 1500
      timescaledb: false
      maxOpenConns: 16
      maxIdleConns: 8
```

#### Apache Superset

Add a **PostgreSQL** database connection using the standard SQLAlchemy URI:

```text
postgresql+psycopg2://analyst:<TRAJECTDB_ANALYST_API_KEY>@trajectdb-prod.internal:5432/trajectdb?sslmode=require
```

#### DBeaver / JetBrains DataGrip

1. Select driver **PostgreSQL** (`pgjdbc`).
2. Set **Host** to your TrajectDB hostname, **Port** `5432`, **Database** `trajectdb`.
3. Set **Username** to your RBAC role name (e.g., `admin` or `analyst`) and **Password** to the matching API key.
4. On the **SSL** tab, enable SSL (`verify-full` with your CA certificate for production TLS deployments).
5. Expand `trajectdb -> Schemas -> public -> Tables` to browse `spans`, `traces`, `scores`, `conversations`, `users`, and all custom `.ctseg` tables directly via `pg_catalog` introspection.

---

## Part 2: Apache Arrow Flight SQL (`--grpc-bind :4317`)

TrajectDB's native HTTP/2 gRPC server (`--grpc-bind 0.0.0.0:4317`) implements **Apache Arrow Flight & Arrow Flight SQL** for zero-copy, columnar RecordBatch streaming directly into Python PyArrow, ADBC, DuckDB, Apache Spark, Ray, and BI tools — eliminating JSON serialization overhead.

### Supported gRPC Methods & Flight SQL Commands

| gRPC Path | Protocol Role | Details |
| :--- | :--- | :--- |
| `/arrow.flight.protocol.FlightService/Handshake` | Authentication handshake | Validates `authorization: Bearer <key>` or `x-api-key` metadata header. |
| `/arrow.flight.protocol.FlightService/GetFlightInfo` | Plan & ticket generation | Accepts `google.protobuf.Any`-wrapped Flight SQL commands (`CommandStatementQuery`, `CommandGetCatalogs`, `CommandGetDbSchemas`, `CommandGetTables`, `CommandGetTableTypes`, `CommandGetSqlInfo`), `PATH` descriptors, and raw SQL bytes. Returns Arrow IPC schema + HMAC-SHA256-signed role-bound ticket (`TFS1`). |
| `/arrow.flight.protocol.FlightService/GetSchema` | Schema discovery | Returns Arrow IPC `SchemaResult` for any Flight SQL command or table descriptor without transferring rows. |
| `/arrow.flight.protocol.FlightService/ListFlights` | Catalog enumeration | Streams `FlightInfo` entries for all tables visible to the caller's RBAC role (supports optional substring filter in `Criteria`). |
| `/arrow.flight.protocol.FlightService/DoGet` | Zero-copy data stream | Verifies the HMAC-SHA256 ticket signature and caller role binding, then streams `4,096`-row Arrow IPC `FlightData` RecordBatches (`data_header` + `data_body`, chunked into `<= 256 KiB` HTTP/2 `DATA` frames). Strictly read-only (rejects mutating SQL). |
| `/grpc.health.v1.Health/Check` | Kubernetes gRPC probe | Unauthenticated standard health probe returning `SERVING` (`1`) or `NOT_SERVING` (`2`) during graceful drain. |

> **Ticket Security:** Every Flight ticket issued by `GetFlightInfo` is envelope-signed with a per-server 256-bit HMAC-SHA256 secret and cryptographically bound to the caller's RBAC role. Presenting a tampered ticket or replaying a ticket under a different role fails with `PERMISSION_DENIED` (`7`).

### Python `pyarrow.flight` Example (Zero-Copy Arrow Table / Pandas / Polars)

```bash
pip install pyarrow pandas
```

```python
import pyarrow.flight as flight

# Use "grpc+tls://..." in production with tls_root_certs=open("ca.crt", "rb").read()
client = flight.FlightClient("grpc://127.0.0.1:4317")
options = flight.FlightCallOptions(
    headers=[(b"authorization", b"Bearer my-api-key")]
)

# 1. Discover available tables via ListFlights
for info in client.list_flights(options=options):
    print("Table:", info.descriptor.path)

# 2. Plan & stream a SQL query as zero-copy Arrow RecordBatches
sql = b"SELECT trace_id, model, input_tokens, output_tokens, cost_usd FROM spans WHERE kind = 'LLM'"
descriptor = flight.FlightDescriptor.for_command(sql)
info = client.get_flight_info(descriptor, options=options)

reader = client.do_get(info.endpoints[0].ticket, options=options)
arrow_table = reader.read_all()

print(f"Streamed {arrow_table.num_rows} rows across {arrow_table.num_columns} columns")
print(arrow_table.to_pandas().head())
```

### ADBC (Arrow Database Connectivity) & DuckDB Integration

Standard **ADBC Flight SQL** drivers (`adbc-driver-flightsql`) connect directly to TrajectDB's Flight SQL endpoints (`CommandStatementQuery`, `CommandGetCatalogs`, `CommandGetDbSchemas`, `CommandGetTables`, `CommandGetSqlInfo`):

```python
import adbc_driver_flightsql.dbapi as flight_sql
import duckdb

with flight_sql.connect(
    "grpc://127.0.0.1:4317",
    db_kwargs={"adbc.flight.sql.rpc.call_header.authorization": "Bearer my-api-key"},
) as conn:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS cost FROM spans GROUP BY model"
        )
        arrow_tbl = cur.fetch_arrow_table()

# Query the zero-copy Arrow table directly inside DuckDB (zero serialization!)
print(duckdb.sql("SELECT model, calls, round(cost, 4) AS cost FROM arrow_tbl ORDER BY cost DESC"))
```

Alternatively, DuckDB can attach directly to TrajectDB's PostgreSQL wire endpoint (`:5432`) via `postgres_scanner`:

```sql
INSTALL postgres;
LOAD postgres;
ATTACH 'host=127.0.0.1 port=5432 dbname=trajectdb user=analyst password=my-readonly-key'
  AS tdb (TYPE POSTGRES, READ_ONLY);

SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS cost
FROM tdb.public.spans
GROUP BY model
ORDER BY cost DESC;
```

---

## Part 3: OTLP/gRPC (`:4317`) & OTLP/HTTP (`/v1/traces`)

TrajectDB acts as a native OpenTelemetry trace backend over **both** gRPC (`:4317`) and HTTP (`:4318`), writing directly into TrajectDB's Group Commit WAL and Merkle-DAG payload deduplicator with zero intermediate proxy required. See [OTLP Compatibility Guide](../OTLP_COMPATIBILITY.md) and [SDKs & Ingestion](../getting-started/sdks-and-ingestion.md) for attribute conventions.

| Transport | Endpoint | Wire Encoding | Auth Metadata / Header |
| :--- | :--- | :--- | :--- |
| **OTLP/gRPC** | `grpc://host:4317` (`/opentelemetry.proto.collector.trace.v1.TraceService/Export`) | Binary Protobuf `ExportTraceServiceRequest` (`<= 32 MiB`) | `authorization: Bearer <key>` or `x-api-key: <key>` |
| **OTLP/HTTP** | `POST http://host:4318/v1/traces` | `application/x-protobuf` (`application/octet-stream`) or `application/json` (uncompressed) | `Authorization: Bearer <key>` or `X-API-Key: <key>` |

### OpenTelemetry Collector Configuration (`otel-collector-config.yaml`)

#### Option A: High-Throughput OTLP/gRPC Exporter (`:4317`)

```yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
      http:
        endpoint: 0.0.0.0:4318

processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 1024
  batch:
    send_batch_size: 2048
    timeout: 500ms

exporters:
  otlp/trajectdb:
    endpoint: trajectdb-prod.internal:4317
    compression: none
    headers:
      authorization: "Bearer ${env:TRAJECTDB_INGEST_API_KEY}"
    tls:
      insecure: false
      ca_file: /etc/otel/certs/ca.crt
    retry_on_failure:
      enabled: true
      initial_interval: 1s
      max_interval: 30s

service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlp/trajectdb]
```

#### Option B: OTLP/HTTP Exporter (`:4318/v1/traces`)

```yaml
exporters:
  otlphttp/trajectdb:
    endpoint: https://trajectdb-prod.internal:4318
    encoding: proto   # or json
    compression: none # TrajectDB expects uncompressed OTLP HTTP bodies
    headers:
      X-API-Key: "${env:TRAJECTDB_INGEST_API_KEY}"
    tls:
      ca_file: /etc/otel/certs/ca.crt
```

### gRPC Status Code Reference

| gRPC Code | Name | Cause in TrajectDB |
| :---: | :--- | :--- |
| `0` | `OK` | RPC completed cleanly (empty `ExportTraceServiceResponse` = 0 rejected spans). |
| `3` | `INVALID_ARGUMENT` | Malformed Protobuf, invalid OTLP payload, invalid Flight descriptor, or mutating SQL submitted to `DoGet`. |
| `7` | `PERMISSION_DENIED` | Valid API key, but role lacks write privilege for OTLP export, lacks table permission, or Flight ticket signature/role mismatch. |
| `12` | `UNIMPLEMENTED` | Unknown gRPC service or method path. |
| `13` | `INTERNAL` | Storage, Arrow IPC encoding, or internal execution failure. |
| `14` | `UNAVAILABLE` | Node is draining for graceful shutdown or fail-closed RBAC role store is unavailable. Retry with backoff. |
| `16` | `UNAUTHENTICATED` | Missing or invalid `authorization` / `x-api-key` gRPC metadata header. |

---

## See Also

- [TrajectDB CLI Reference](cli-reference.md)
- [HTTP, REST, ClickHouse HTTP & MCP API Reference](http-rest-api.md)
- [ClickHouse Native TCP Protocol (`:9000`)](clickhouse-native-tcp.md)
- [OTLP Compatibility Guide](../OTLP_COMPATIBILITY.md)
- [SDKs & Ingestion](../getting-started/sdks-and-ingestion.md)
- [Enterprise Security & RBAC](../operations/enterprise-security.md)
- [Troubleshooting](../operations/troubleshooting.md)
