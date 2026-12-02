# DML Statements & Ingestion (INSERT, UPDATE, DELETE)

TrajectDB supports SQL `INSERT`, `UPDATE`, and `DELETE` across custom `.ctseg` tables, built-in AI telemetry tables (`spans`, `scores`), and dictionaries, alongside high-throughput ClickHouse `FORMAT JSONEachRow`, ClickHouse Native TCP binary `INSERT`, HTTP batch ingest, and OpenTelemetry OTLP ingestion. Every write path enforces RBAC `can_write` privileges, tenant Row-Level Security (RLS) policies, CRC32C WAL durability, and automatic incremental Materialized View updates.

---

## `INSERT INTO ... VALUES`

Insert one or more rows into user-defined `.ctseg` custom tables, inline dictionaries, or relational tables using standard SQL syntax.

### Syntax

```sql
INSERT INTO [ <db>. ]<table_name> [ ( col1, col2, ... ) ]
VALUES
    ( expr1, expr2, ... ),
    ( expr1, expr2, ... );
```

- When the column list is omitted, values map positionally to the table's declared columns (or primary keys followed by attributes for dictionaries).
- Omitted columns receive their declared `DEFAULT` literal or dynamic expression (`now64(6)`, `generateUUIDv4()`).
- Values are automatically coerced to the target column's ClickHouse type (`Int8..128`, `UInt8..128`, `Float32/64`, `Decimal`, `Bool`, `DateTime64`, `UUID`, `JSON`, `Dynamic`, `Array`, `Map`, etc.).
- Every inserted row is validated against active tenant RLS policies before being persisted; cross-tenant writes are rejected with `403 PermissionDenied`.

### Examples

```sql
-- Insert rows into a custom ReplacingMergeTree table
INSERT INTO customer_eval_runs (run_id, project_id, trace_id, status, score, payload, _version, is_deleted)
VALUES
    (generateUUIDv4(), 'acme_prod', '4bf92f3577b34da6a3ce929d0e0e4736', 'passed', 0.96, '{"tier":"enterprise"}', 1, 0),
    (generateUUIDv4(), 'acme_prod', '8a12cc9011ab4ef09c21000011223344', 'failed', 0.22, '{"tier":"starter"}', 1, 0);

-- Upsert entries into an inline ClickHouse dictionary
INSERT INTO model_pricing (model, tier, input_per_1m, output_per_1m)
VALUES
    ('claude-sonnet-4', 'flagship', 3.0, 15.0),
    ('gpt-4o-mini', 'fast', 0.15, 0.60);
```

---

## `INSERT INTO ... FORMAT JSONEachRow` (ClickHouse HTTP Streaming)

For high-throughput ingestion from ClickHouse clients, log shippers, and collector pipelines, `POST /` accepts ClickHouse's streaming `INSERT INTO <table> FORMAT JSONEachRow` protocol in three equivalent layouts:

1. `?query=INSERT+INTO+<table>+FORMAT+JSONEachRow` with newline-delimited JSON (NDJSON) in the HTTP body.
2. Multi-line HTTP body where line 1 is `INSERT INTO <table> FORMAT JSONEachRow` and subsequent lines are JSON objects.
3. Single-line inline body: `INSERT INTO <table> FORMAT JSONEachRow {"col": "val"}`.

### Supported Targets

| Target Table / Aliases | Backing Store | Special Behaviors |
| :--- | :--- | :--- |
| `spans`, `observations`, `tracer_observation_span`, `tracer_observation_span_v2` | `.tseg` columnar + `.tidx` FST + Merkle-DAG | Applies online `BuiltinColumnExtension`s, enforces tenant RLS, detects LWW metadata (`_version`, `_peerdb_version`, `is_deleted`, `_peerdb_is_deleted`), and triggers incremental MVs. |
| `scores`, `annotations`, `eval_results`, `tracer_eval_logger`, `tracer_eval_logger_v2`, `model_hub_score` | Mutable LWW `EvalLsmStore` (`.tsst`) | Applies online `BuiltinColumnExtension`s and updates score MVs. |
| Any user-defined custom table | `.ctseg` disk-paged columnar store | Preserves undeclared JSON keys in `__extra` when `SETTINGS allow_extra_columns = 1`; triggers custom-table MVs. |
| Any user-defined dictionary | In-memory dictionary store | Upserts dictionary rows atomically with tenant isolation checks. |

### Example

```bash
curl -X POST "http://127.0.0.1:4318/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow" \
  -H "Authorization: Bearer tdb_acme_rw_secret" \
  -H "Idempotency-Key: batch-2026-01-15-0001" \
  --data-binary $'{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","project_id":"acme_prod","kind":"LLM","model":"claude-sonnet-4","input_tokens":840,"output_tokens":210,"cost_usd":0.00567,"duration_ms":1120.5,"status":"OK"}\n{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"11a067aa0ba902c8","parent_span_id":"00f067aa0ba902b7","project_id":"acme_prod","kind":"TOOL","tool_name":"sql_query","duration_ms":42.1,"status":"OK"}'
```

Response: `200 OK` with body `OK 2`. Malformed JSON lines return HTTP `400` with ClickHouse error `Code: 27. DB::Exception: JSONEachRow line N: ...`; unknown tables return `Code: 60`.

---

## ClickHouse Native TCP Binary `INSERT` (`:9000`)

When `--clickhouse-tcp-port 9000` is enabled, standard ClickHouse drivers (`clickhouse-driver` for Python, `clickhouse-go`, `clickhouse-client`) stream columnar binary `Data` blocks with LZ4 (`0x82`) compression and CityHash128 checksums directly over TCP:

```python
from clickhouse_driver import Client

client = Client(host="127.0.0.1", port=9000, user="acme_writer", password="tdb_acme_rw_secret")

# Binary columnar INSERT into built-in `spans` (including online extension columns!)
client.execute(
    "INSERT INTO spans (trace_id, span_id, project_id, model, duration_ms, cost_usd, prompt_version) VALUES",
    [
        ("4bf92f3577b34da6a3ce929d0e0e4736", "aa11bb22cc33dd44", "acme_prod", "claude-sonnet-4", 890.0, 0.0042, "v3"),
    ],
)

# Binary columnar INSERT into a custom `.ctseg` table with JSON/Dynamic columns
client.execute(
    "INSERT INTO customer_eval_runs (run_id, project_id, trace_id, status, score, payload) VALUES",
    [
        ("550e8400-e29b-41d4-a716-446655440000", "acme_prod", "4bf92f3577b34da6a3ce929d0e0e4736", "passed", 0.98, '{"judge":"llm-v2"}'),
    ],
)
```

See [ClickHouse Native TCP (:9000)](../interfaces/clickhouse-native-tcp.md) for TLS 1.3, authentication, and wire-type mapping details.

---

## HTTP Batch & OpenTelemetry OTLP Ingestion

For native REST collectors and OpenTelemetry SDKs (Python, TypeScript, Go, Java, Rust), TrajectDB exposes zero-overhead JSON and OTLP ingest endpoints on port `:4318` (and gRPC OTLP on `:4317`):

| Endpoint | Method | Payload | Notes |
| :--- | :--- | :--- | :--- |
| **`/api/v1/spans/batch`** | `POST` | JSON array of spans or `{"spans": [...]}` | High-throughput batch span ingestion with Merkle-DAG prompt deduplication and MV fan-out. |
| **`/api/v1/spans`** | `POST` | Single span JSON object | Low-latency single-span write. |
| **`/v1/traces`** | `POST` | Standard OpenTelemetry OTLP/HTTP JSON or Protobuf (`ExportTraceServiceRequest`) | Maps `gen_ai.*`, `openinference.*`, `traceloop.*`, and custom span attributes automatically into core columns + `SA02` shredded subcolumns. |
| **`/api/v1/scores`** / **`/api/v1/annotations`** | `POST` | Score/annotation JSON object or batch | Writes to mutable LWW `EvalLsmStore` Overlay. |
| **`/api/v1/dictionaries/<name>/rows`** | `POST` | JSON array, `{"rows": [...]}`, single object, or NDJSON | Direct HTTP upsert into an in-memory dictionary. |

```bash
# HTTP batch span ingest with Idempotency-Key
curl -X POST "http://127.0.0.1:4318/api/v1/spans/batch" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: span-batch-98765" \
  -d '{
    "spans": [
      {
        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        "span_id": "00f067aa0ba902b7",
        "project_id": "acme_prod",
        "kind": "LLM",
        "model": "claude-sonnet-4",
        "input_tokens": 1200,
        "output_tokens": 350,
        "cost_usd": 0.00885,
        "duration_ms": 1450.0,
        "status": "OK",
        "attributes": {"tenant.region": "us-west", "prompt.name": "support_triage"}
      }
    ]
  }'
```

See [HTTP REST API](../interfaces/http-rest-api.md) for complete payload schemas and response codes.

---

## `UPDATE` & `ALTER TABLE ... UPDATE`

Modify existing rows in custom `.ctseg` tables (or relational tables) using either PostgreSQL `UPDATE ... SET` syntax or ClickHouse `ALTER TABLE ... UPDATE` mutation syntax. Both paths execute atomically with CRC32C WAL durability, enforce `owner_role` / `tenant_scope` ownership, and verify that updated rows continue to satisfy all active tenant RLS policies.

### Syntax

```sql
-- PostgreSQL syntax
UPDATE [ <db>. ]<table_name>
SET col1 = expr1 [, col2 = expr2 ...]
[ WHERE <bool_expr> ];

-- ClickHouse mutation syntax (may be chained with other ALTER TABLE actions)
ALTER TABLE [ <db>. ]<table_name> [ ON CLUSTER <cluster> ]
UPDATE col1 = expr1 [, col2 = expr2 ...]
WHERE <bool_expr>;
```

### Examples

```sql
-- ClickHouse-style conditional mutation
ALTER TABLE customer_eval_runs
UPDATE status = 'verified', score = LEAST(score + 0.05, 1.0)
WHERE project_id = 'acme_prod' AND score >= 0.90;

-- PostgreSQL-style UPDATE
UPDATE customer_eval_runs
SET reviewer = 'human_qa', status = 'approved'
WHERE run_id = '550e8400-e29b-41d4-a716-446655440000';
```

!!! warning "RLS Write Protection"
    If an `UPDATE` modifies a tenant-scoped column (e.g., `project_id`) to a value outside the caller's Row-Level Security policy, the entire statement is rejected with `PermissionDenied` before any rows are mutated.

---

## `DELETE FROM` & `ALTER TABLE ... DELETE WHERE`

Delete rows conditionally from built-in `spans`, custom `.ctseg` tables, or relational tables.

### Syntax

```sql
-- SQL DELETE (supports spans, custom tables, and relational tables)
DELETE FROM <table_name> [ WHERE <bool_expr> ];

-- ClickHouse mutation syntax (supports custom tables and spans)
ALTER TABLE [ <db>. ]<table_name> [ ON CLUSTER <cluster> ]
DELETE WHERE <bool_expr>;
```

### Engine-Specific Delete Semantics

| Target | Storage Mechanism | Physical Reclamation |
| :--- | :--- | :--- |
| **`spans`** | Writes compact Roaring+Run `.tdv` deletion vector sidecars in $O(1)$ without rewriting `.tseg` files (100%-deleted segments are dropped immediately). | Reclaimed permanently on `COMPACT`, `OPTIMIZE TABLE spans`, `VACUUM`, S3 publish, or cold tiering. |
| **Custom `.ctseg` tables** | Crash-safe WAL-durable mutation across memtable and `.ctseg` segments. | Physical bytes reclaimed on `OPTIMIZE TABLE <table> [FINAL]`. |
| **GDPR / Compliance helpers** | `DELETE USER '<user_id>';` and `PURGE TRACE '<trace_id>';` | Marks spans via `.tdv` and purges linked Eval LSM records. |

### Examples

```sql
-- O(1) Roaring .tdv delete on spans
DELETE FROM spans
WHERE project_id = 'legacy_sandbox'
  AND start_ns < 1740000000000000000;

-- ClickHouse mutation delete on spans or custom tables
ALTER TABLE customer_eval_runs
DELETE WHERE status = 'obsolete' AND score < 0.1;

-- GDPR user erasure and trace purge
DELETE USER 'user_gdpr_request_99';
PURGE TRACE '4bf92f3577b34da6a3ce929d0e0e4736';
```

---

## Last-Writer-Wins (LWW) Upserts & Tombstones

TrajectDB natively implements ClickHouse `ReplacingMergeTree` and CDC (PeerDB / Debezium) Last-Writer-Wins upsert and soft-delete semantics on both **`spans`** and **`ReplacingMergeTree` custom tables**.

### Reserved LWW Columns / Attributes

| Column / Attribute | Type | Meaning |
| :--- | :--- | :--- |
| `_version` / `_peerdb_version` | `UInt64` / `Int64` | Monotonic version stamp. When two rows share the same key (`(trace_id, span_id)` on `spans`, or `ORDER BY` key on custom tables), the higher version wins; ties break deterministically by write sequence (`write_seq`). |
| `is_deleted` / `_peerdb_is_deleted` | `UInt8` / `Bool` | Tombstone flag (`1` / `true` hides the row on read and retracts its contribution from incremental Materialized Views). |

```sql
-- Upsert a newer version of an evaluation run (replaces _version = 1 on FINAL)
INSERT INTO customer_eval_runs (run_id, project_id, trace_id, status, score, _version, is_deleted)
VALUES ('550e8400-e29b-41d4-a716-446655440000', 'acme_prod', '4bf92f3577b34da6a3ce929d0e0e4736', 'passed', 0.99, 2, 0);

-- Soft-delete the same row with a higher-version tombstone
INSERT INTO customer_eval_runs (run_id, project_id, trace_id, status, score, _version, is_deleted)
VALUES ('550e8400-e29b-41d4-a716-446655440000', 'acme_prod', '4bf92f3577b34da6a3ce929d0e0e4736', 'deleted', 0.0, 3, 1);

-- Read deduplicated live rows (tombstoned rows are excluded automatically)
SELECT run_id, status, score FROM customer_eval_runs FINAL WHERE project_id = 'acme_prod';
```

!!! note "Automatic LWW Detection on `spans`"
    When rows inserted via `INSERT INTO spans FORMAT JSONEachRow` carry `_version`, `_peerdb_version`, `is_deleted`, or `_peerdb_is_deleted`, TrajectDB automatically routes them through `ingest_spans_lww`, ensuring duplicate retries never double-count and tombstones cleanly retract incremental Materialized View aggregates.

---

## `Idempotency-Key` Deduplication

All mutating HTTP write endpoints — including `POST /` (`INSERT ... FORMAT JSONEachRow`), `POST /v1/traces`, `POST /api/v1/spans`, `POST /api/v1/spans/batch`, `POST /api/v1/scores`, `POST /api/v1/annotations`, `POST /api/v1/memories`, `POST /api/v1/blobs`, `POST /api/v1/media*`, `POST /api/v1/dictionaries/<name>/rows`, and `POST /mcp` — support server-side **`Idempotency-Key`** deduplication (up to 256 bytes, scoped per `(role, endpoint, key)`):

- **First request**: Executes the write, caches the HTTP response, and returns `200 OK`.
- **Concurrent duplicate in flight**: Returns `409 Conflict` with `Retry-After: 1`.
- **Completed retry**: Replays the exact cached status and body without re-inserting data, adding response header `X-Idempotency-Replayed: true`.

---

## Bulk `COPY TO` / `COPY FROM`

Export or import relational/custom table files in `CSV`, `JSONL`, or `TSV` format (admin-gated):

```sql
COPY customer_eval_runs TO '/mnt/exports/eval_runs.csv' (FORMAT CSV);
COPY customer_eval_runs FROM '/mnt/imports/eval_runs.jsonl' FORMAT JSONL;
```

---

## Transactions & Materialized View Auto-Triggering

### Explicit Session Transactions (Relational Tables)

TrajectDB supports copy-on-write snapshot transactions with savepoints and atomic WAL commit for session relational tables:

```sql
BEGIN TRANSACTION;
INSERT INTO eval_rubrics (rubric_id, name, weight) VALUES ('r1', 'faithfulness', 0.5);
SAVEPOINT sp1;
UPDATE eval_rubrics SET weight = 0.9 WHERE rubric_id = 'r1';
ROLLBACK TO SAVEPOINT sp1;
COMMIT;
```

### Automatic Incremental Materialized View Fan-Out

Whenever rows are committed to `spans`, `scores`, or a custom `.ctseg` table (via SQL `INSERT`, HTTP `FORMAT JSONEachRow`, Native TCP `:9000`, `/api/v1/spans/batch`, or OTLP `/v1/traces`), every attached incremental `AggregatingMergeTree` Materialized View is updated synchronously inside the ingest pipeline:

- Only groups touched by the incoming batch are written to `<data_dir>/mv_states/<mv_name>.wal` ($O(\text{batch})$ I/O, never rewriting unaffected historical groups).
- Duplicate span retries are suppressed via per-MV LWW key/version tracking; higher-version updates and tombstones retract previous reversible contributions (`count`, `sum`, `avg`).

---

## See Also

- [DDL Statements (CREATE/ALTER/DROP)](statements-ddl.md)
- [Maintenance & Administration Statements](statements-maintenance.md)
- [HTTP REST API Reference](../interfaces/http-rest-api.md)
- [ClickHouse Native TCP (:9000)](../interfaces/clickhouse-native-tcp.md)
- [Table Engines Reference](../reference/table-engines.md)
