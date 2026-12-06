# 5-Minute Quickstart

**Purpose-built for LLM/AI agent trajectories, conversations, evals, embeddings, and robotics — with full ClickHouse-style custom tables, SQL schema migrations, and zero-rewrite online schema evolution.**

This end-to-end walkthrough takes you from zero to a running TrajectDB node with:

1. LLM trajectory ingestion (OTLP, Native JSON, ClickHouse HTTP, and ClickHouse Native TCP `:9000`)
2. Custom disk-backed `.ctseg` tables + semi-structured `JSON` + zero-rewrite `ALTER TABLE` schema evolution
3. Versioned, BLAKE3-verified SQL migrations via `trajectdb migrate`
4. System introspection (`system.tables`, `system.columns`, `system.parts`, `system.migrations`)
5. Unified atomic BLAKE3 `BACKUP`, `verify-backup`, and `RESTORE`

---

## 1. Launch TrajectDB

Build from source (requires Rust `1.88+`, zero external runtimes) or see [Installation & System Tuning](installation.md) for prebuilt binaries, Docker, and Kubernetes Helm charts.

```bash
cargo build --locked --release --bin trajectdb

./target/release/trajectdb serve \
  --data ./trajectdb_data \
  --bind 127.0.0.1:4318 \
  --grpc-bind 127.0.0.1:4317 \
  --pg-bind 127.0.0.1:5432 \
  --clickhouse-tcp-port 9000 \
  --workers 16
```

!!! note "Interactive Demo Mode"
    Want pre-seeded sample trajectories and the Web Observatory UI immediately? Run `./target/release/trajectdb quickstart` and open `http://127.0.0.1:4318/ui`.

!!! warning "Non-Loopback Security Default"
    Binding to `0.0.0.0` refuses to start unless **both** TLS (`--tls-cert` + `--tls-key`) and API keys (`--api-keys-file` or `TRAJECTDB_API_KEYS`) are configured. Pass `--allow-insecure-bind` only in isolated local containers.

Verify the node is live:

```bash
curl -fsS http://127.0.0.1:4318/healthz
# {"status":"ok"}
```

---

## 2. Ingest LLM Trajectories (Any Protocol)

### A. Native JSON Batch API (`/api/v1/spans/batch`)

Ingest up to **10,000 spans/request** with `Idempotency-Key` deduplication and automatic Merkle-DAG prefix deduplication across `input_messages`:

```bash
curl -fsS -X POST http://127.0.0.1:4318/api/v1/spans/batch \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: quickstart-batch-001' \
  -d '{
    "spans": [
      {
        "trace_id": "aabbccddeeff00112233445566778899",
        "span_id": "1122334455667788",
        "project_id": "acme_prod",
        "user_id": "alice@acme.io",
        "conversation_id": "conv_901",
        "agent_name": "support-router",
        "name": "classify_ticket",
        "kind": "LLM",
        "provider": "openai",
        "model": "gpt-4.1",
        "status": "OK",
        "input_tokens": 940,
        "output_tokens": 120,
        "cost_usd": 0.0042,
        "output_text": "Routed ticket to billing queue with high confidence.",
        "input_messages": [
          {"role": "system", "content": "You are a precise enterprise support triage agent."},
          {"role": "user", "content": "Why was invoice #4821 charged twice?"}
        ],
        "attributes": {
          "customer.tier": "enterprise_vip",
          "customer.region": "us-east-1",
          "routing.confidence": 0.96
        }
      },
      {
        "trace_id": "aabbccddeeff00112233445566778899",
        "span_id": "1122334455667789",
        "parent_span_id": "1122334455667788",
        "project_id": "acme_prod",
        "user_id": "alice@acme.io",
        "conversation_id": "conv_901",
        "agent_name": "support-router",
        "name": "lookup_invoice",
        "kind": "TOOL",
        "tool_name": "stripe_invoices",
        "status": "OK",
        "duration_ms": 84.5,
        "tool_args": "{\"invoice_id\":\"4821\"}",
        "tool_result": "{\"duplicate_charge\":true,\"amount_usd\":49.00}"
      }
    ]
  }'
```

### B. OpenTelemetry (OTLP/gRPC `:4317` & OTLP/HTTP `:4318/v1/traces`)

Point any OpenTelemetry or OpenInference SDK directly at TrajectDB — `gen_ai.*`, `mcp.*`, `fi.*`, and custom attributes are automatically promoted:

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:4317"
export OTEL_EXPORTER_OTLP_PROTOCOL="grpc"
# Or OTLP/HTTP: http://127.0.0.1:4318/v1/traces
```

### C. ClickHouse HTTP Drop-In (`POST /?query=...`)

```bash
curl -fsS "http://127.0.0.1:4318/?query=INSERT%20INTO%20observations%20FORMAT%20JSONEachRow" \
  --data-binary $'{"trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"0102030405060708","project_id":"acme_prod","user_id":"user_42","model":"claude-sonnet-4","name":"generate_sql","kind":"LLM","status":"OK","input_tokens":1200,"output_tokens":280,"cost_usd":0.0114,"duration_ms":385.0}\n{"trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"0102030405060709","parent_span_id":"0102030405060708","project_id":"acme_prod","user_id":"user_42","name":"run_pytest","kind":"TOOL","tool_name":"bash","status":"OK","duration_ms":142.5}'

curl -fsS "http://127.0.0.1:4318/?query=SELECT%20model,%20COUNT(*)%20AS%20spans,%20SUM(cost_usd)%20AS%20spend%20FROM%20spans%20GROUP%20BY%20model&default_format=Pretty"
```

### D. ClickHouse Native TCP (`:9000` with Python `clickhouse-driver` + LZ4)

```python
from clickhouse_driver import Client

ch = Client(host="127.0.0.1", port=9000, compression="lz4")

# Arbitrary string IDs (UUIDs, ULIDs) are preserved losslessly!
ch.execute(
    "INSERT INTO spans (trace_id, span_id, project_id, model, kind, status, cost_usd, duration_ms) VALUES",
    [
        ("550e8400-e29b-41d4-a716-446655440000", "01J9Z4K8M2P5Q7R9S1T3V5W7X9",
         "acme_prod", "claude-sonnet-4", "LLM", "OK", 0.0081, 214.2),
    ],
)

rows = ch.execute(
    "SELECT trace_id, model, cost_usd FROM spans WHERE model = %(m)s",
    {"m": "claude-sonnet-4"},
)
print(rows)
```

---

## 3. Create Custom Disk-Backed Tables & Evolve Schemas Online

Create arbitrary `MergeTree`, `ReplacingMergeTree`, `AggregatingMergeTree`, `SummingMergeTree`, or `CollapsingMergeTree` tables backed by disk-paged LZ4-compressed `.ctseg` segments (zero RAM ceiling), evolve both custom tables and built-in `spans`/`scores` online with zero historical rewrites, and join freely:

```bash
./target/release/trajectdb query --url http://127.0.0.1:4318 "
CREATE TABLE IF NOT EXISTS app_events (
    event_id String,
    trace_id String,
    payload JSON,
    amount Decimal(12, 4) DEFAULT 0,
    _version UInt64 DEFAULT 1
) ENGINE = ReplacingMergeTree(_version)
ORDER BY (trace_id, event_id)
SETTINGS allow_extra_columns = 1"

# Insert nested JSON + an undeclared extra field ('region') — preserved automatically!
curl -fsS "http://127.0.0.1:4318/?query=INSERT%20INTO%20app_events%20FORMAT%20JSONEachRow" \
  --data-binary '{"event_id":"ev_1","trace_id":"aabbccddeeff00112233445566778899","payload":{"items":[{"name":"invoice_check"}]},"amount":"49.0000","region":"us-east-1"}'

# Query nested JSON via dot-path
./target/release/trajectdb query --url http://127.0.0.1:4318 \
  "SELECT event_id, payload.items.0.name AS first_item, amount FROM app_events"

# Promote preserved 'region' field into a typed column + add 'reviewed' (zero historical rewrite!)
./target/release/trajectdb query --url http://127.0.0.1:4318 "
ALTER TABLE app_events
    ADD COLUMN IF NOT EXISTS region LowCardinality(String) DEFAULT 'unknown' AFTER trace_id,
    ADD COLUMN IF NOT EXISTS reviewed Bool DEFAULT false"

# Update rows & extend built-in 'spans' with a typed custom column
./target/release/trajectdb query --url http://127.0.0.1:4318 \
  "UPDATE app_events SET reviewed = true WHERE event_id = 'ev_1'"

./target/release/trajectdb query --url http://127.0.0.1:4318 \
  "ALTER TABLE spans ADD COLUMN IF NOT EXISTS release_sha String DEFAULT 'main'"

# Join custom tables freely with built-in LLM trajectory tables
./target/release/trajectdb query --url http://127.0.0.1:4318 "
SELECT s.model, s.release_sha, e.region, e.reviewed, e.amount
FROM spans s
JOIN app_events FINAL e ON s.trace_id = e.trace_id"
```

---

## 4. Run Versioned Schema Migrations (`trajectdb migrate`)

Manage ClickHouse-compatible `.sql` migrations with BLAKE3 checksum tracking and drift detection:

```bash
mkdir -p ./migrations

cat <<'EOF' > ./migrations/001_billing_ledger.sql
CREATE TABLE IF NOT EXISTS billing_ledger (
    org_id LowCardinality(String),
    billing_date Date,
    model LowCardinality(String),
    total_tokens UInt64,
    spend_usd Float64
) ENGINE = SummingMergeTree((total_tokens, spend_usd))
ORDER BY (org_id, billing_date, model);
EOF

# Preview pending migrations
./target/release/trajectdb migrate plan --dir ./migrations --url http://127.0.0.1:4318

# Apply migrations (idempotent & recorded in system.migrations)
./target/release/trajectdb migrate up --dir ./migrations --url http://127.0.0.1:4318

# Verify applied status & detect any tampered/drifted SQL files
./target/release/trajectdb migrate status --dir ./migrations --url http://127.0.0.1:4318
./target/release/trajectdb migrate validate --dir ./migrations --url http://127.0.0.1:4318
```

---

## 5. Inspect `system.*` Virtual Tables, `CHECK TABLE` & `OPTIMIZE TABLE`

```bash
# List all tables, engines, and applied migrations
./target/release/trajectdb query --url http://127.0.0.1:4318 \
  "SELECT database, name, engine FROM system.tables ORDER BY name"

./target/release/trajectdb query --url http://127.0.0.1:4318 \
  "SELECT version, name, status, statements_count FROM system.migrations ORDER BY version"

# Compact segments and verify every CRC32C checksum on disk
./target/release/trajectdb compact --url http://127.0.0.1:4318 --table app_events
./target/release/trajectdb check-table --url http://127.0.0.1:4318 --table app_events

# Full health diagnostic report
./target/release/trajectdb doctor --url http://127.0.0.1:4318
```

---

## 6. Atomic BLAKE3 Backup, Verify & Restore

Snapshot everything atomically — `spans`, `scores`, disk-backed `.ctseg` custom tables, materialized views, dictionaries, `spans` extensions, and `schema_migrations.json`:

```bash
# Create a pre-flushed atomic BLAKE3 snapshot
./target/release/trajectdb backup --url http://127.0.0.1:4318 --out ./trajectdb_backup

# Independently verify every file's BLAKE3 digest & manifest count
./target/release/trajectdb verify-backup --backup ./trajectdb_backup

# Restore cleanly into a fresh data directory
./target/release/trajectdb restore --backup ./trajectdb_backup --data-dir ./trajectdb_restored
```

---

## 7. Connect `psql`, Interactive Shell, Web UI & MCP

- **PostgreSQL Wire (`:5432`):**
  ```bash
  psql "host=127.0.0.1 port=5432 dbname=trajectdb" \
    -c "SELECT trace_id, span_count, cost_usd, error_count FROM traces ORDER BY cost_usd DESC LIMIT 10;"
  ```
- **Interactive SQL Shell:**
  ```bash
  ./target/release/trajectdb shell --url http://127.0.0.1:4318
  ```
- **Web Observatory UI:** Open `http://127.0.0.1:4318/ui` in your browser.
- **Native MCP Server (`POST /mcp`):**
  ```bash
  curl -fsS -X POST http://127.0.0.1:4318/mcp \
    -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
  ```

---

## Next Steps

- Connect your apps with zero-dependency [SDKs & Ingestion Pipelines](sdks-and-ingestion.md)
- Read the complete [Data Types Reference](../reference/data-types.md) and [Built-In Tables Reference](../reference/built-in-tables.md)
- Explore the 7-chapter [SQL & ATQL Reference Manual](../guides/sql-reference.md)
- Run the automated 7-gate [Sandbox & Shadow Validation Suite](../operations/sandbox-and-shadow-validation.md)
