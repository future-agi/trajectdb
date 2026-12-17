# 5-Minute Quickstart

**Purpose-built for LLM/AI agent trajectories, conversations, evals, embeddings, and robotics — with full ClickHouse-style custom tables, SQL schema migrations, and zero-rewrite online schema evolution.**

This end-to-end walkthrough takes you from zero to a running TrajectDB node with:

1. LLM trajectory ingestion (OTLP, Native JSON, ClickHouse HTTP, and ClickHouse Native TCP `:9000`)
2. Custom disk-backed `.ctseg` tables + semi-structured `JSON` + zero-rewrite `ALTER TABLE` schema evolution
3. Versioned, BLAKE3-verified SQL migrations via `trajectdb migrate`
4. System introspection (`system.tables`, `system.columns`, `system.parts`, `system.migrations`)
5. Unified atomic BLAKE3 `BACKUP`, `verify-backup`, and `RESTORE`

The scripted steps (start a scratch node, send two spans, query them, stop the node, verify an offline backup, and test authentication) run in order in one shell with `curl` and `openssl` installed and share `$work`, `$url` and `$pid`. They expect `trajectdb` on your `PATH` ([install the binary](installation.md) first), free ports and a fresh data directory. The other examples talk to the same loopback node while it is running.

---

## 1. Launch TrajectDB

Build from source (requires Rust `1.88+`, zero external runtimes) or see [Installation & System Tuning](installation.md) for prebuilt binaries, Docker, and Kubernetes Helm charts.

<!-- illustrative -->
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

**Only do this on an isolated development machine.** On a fresh database with no authentication configured, callers have administrator access. Keep every listener on loopback (`127.0.0.1`). For any network deployment, configure TLS and authentication first.

With `trajectdb` on your `PATH`, the scripted walkthrough starts the same listeners against a scratch data directory instead and waits until the node is ready:

<!-- test -->
```bash
work="$(mktemp -d)"
url=http://127.0.0.1:4318
trajectdb serve --data "$work/data" --bind 127.0.0.1:4318 \
  --grpc-bind 127.0.0.1:4317 --pg-bind 127.0.0.1:5432 \
  --clickhouse-tcp-port 9000 --wal-fsync-every 1 >"$work/server.log" 2>&1 &
pid=$!
curl --retry 20 --retry-connrefused --retry-delay 1 -fsS "$url/readyz"
kill -0 "$pid"
# {"status":"ready","engine":"trajectdb"}
curl -fsS "$url/healthz"
# {"status":"ok","engine":"trajectdb"}
```

If startup fails, inspect `$work/server.log` before continuing.

!!! tip "Open TrajectDB Studio (pgAdmin-Style Browser IDE)"
    Install the standalone browser explorer in one command (`./studio/install.sh`) and launch `"$HOME/.local/bin/trajectdb-studio" --target http://127.0.0.1:4318 --open` to visually browse tables/columns/parts, run multi-tab SQL with autocomplete, import CSV/NDJSON, export Parquet, and test hybrid BM25 + Vector search. See the [TrajectDB Studio Guide](../guides/trajectdb-studio.md).

!!! note "Interactive Demo Mode"
    Want pre-seeded sample trajectories and the embedded Observatory UI immediately? Stop the walkthrough node first (or choose unused `--bind` and `--pg-bind` ports), run `./target/release/trajectdb quickstart` and open `http://127.0.0.1:4318/ui`.

!!! warning "Non-Loopback Security Default"
    Binding to `0.0.0.0` refuses to start unless **both** TLS (`--tls-cert` + `--tls-key`) and authentication (API keys via `--api-keys-file` or `TRAJECTDB_API_KEYS`, or OIDC via `TRAJECTDB_OIDC_*`) are configured. Pass `--allow-insecure-bind` only in isolated local containers.

Verify the node is live:

<!-- illustrative -->
```bash
curl -fsS http://127.0.0.1:4318/healthz
# {"status":"ok","engine":"trajectdb"}
```

---

## 2. Ingest LLM Trajectories (Any Protocol)

### A. Native JSON Batch API (`/api/v1/spans/batch`)

Ingest up to **10,000 spans/request** with `Idempotency-Key` deduplication and automatic Merkle-DAG prefix deduplication across `input_messages`. Retrying the same request with the same `Idempotency-Key` is deduplicated in a bounded, process-local in-memory cache (`16,384` entries, `10 min` TTL), so use stable span IDs as well.

The scripted walkthrough sends two spans that share a `trace_id`. The second names the first as its parent:

<!-- test -->
```bash
curl -fsS "$url/api/v1/spans/batch" \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: quickstart-batch-001' \
  -d '{
    "spans": [
      {
        "trace_id": "00000000000000000000000000000101",
        "span_id": "0000000000000101",
        "name": "agent_turn",
        "kind": "AGENT",
        "model": "example-model",
        "start_ns": 1700000000000000000,
        "end_ns": 1700000000250000000,
        "status": "OK",
        "input_tokens": 120,
        "output_tokens": 45,
        "cost_usd": 0.0021
      },
      {
        "trace_id": "00000000000000000000000000000101",
        "span_id": "0000000000000102",
        "parent_span_id": "0000000000000101",
        "name": "tool_lookup",
        "kind": "TOOL",
        "start_ns": 1700000000050000000,
        "end_ns": 1700000000120000000,
        "status": "OK"
      }
    ]
  }'
```

A richer batch carries the conversation, agent, provider, prompt messages, tool calls, and custom attributes:

<!-- illustrative -->
```bash
curl -fsS -X POST http://127.0.0.1:4318/api/v1/spans/batch \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: quickstart-batch-002' \
  -d '{
    "spans": [
      {
        "trace_id": "aabbccddeeff00112233445566778899",
        "span_id": "1122334455667788",
        "project_id": "acme_prod",
        "user_id": "user_alice",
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
        "user_id": "user_alice",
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

<!-- illustrative -->
```bash
export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:4317"
export OTEL_EXPORTER_OTLP_PROTOCOL="grpc"
# Or OTLP/HTTP: http://127.0.0.1:4318/v1/traces
```

### C. ClickHouse HTTP Drop-In (`POST /?query=...`)

<!-- illustrative -->
```bash
curl -fsS "http://127.0.0.1:4318/?query=INSERT%20INTO%20observations%20FORMAT%20JSONEachRow" \
  --data-binary $'{"trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"0102030405060708","project_id":"acme_prod","user_id":"user_42","model":"claude-sonnet-4","name":"generate_sql","kind":"LLM","status":"OK","input_tokens":1200,"output_tokens":280,"cost_usd":0.0114,"duration_ms":385.0}\n{"trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"0102030405060709","parent_span_id":"0102030405060708","project_id":"acme_prod","user_id":"user_42","name":"run_pytest","kind":"TOOL","tool_name":"bash","status":"OK","duration_ms":142.5}'

curl -fsS "http://127.0.0.1:4318/?query=SELECT%20model,%20COUNT(*)%20AS%20spans,%20SUM(cost_usd)%20AS%20spend%20FROM%20spans%20GROUP%20BY%20model&default_format=Pretty"
```

### D. ClickHouse Native TCP (`:9000` with Python `clickhouse-driver` + LZ4)

For Python ClickHouse Native TCP clients using `compression="lz4"`, install `python3 -m pip install 'clickhouse-driver[lz4]' clickhouse-cityhash`.

<!-- illustrative -->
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

### E. Query via CLI, HTTP, and interactive shell

Query via the `trajectdb query` CLI, `POST /api/v1/query`, or the interactive `trajectdb shell`. Note that `trajectdb shell` does not print a prompt until the first statement line is entered; terminate each statement with `;`.

<!-- test -->
```bash
trajectdb query --url "$url" \
  "SELECT name, kind, status, cost_usd FROM spans ORDER BY start_ns"
printf "SELECT count(*) AS total_spans FROM spans;\n" | trajectdb shell --url "$url"
```

---

## 3. Create Custom Disk-Backed Tables & Evolve Schemas Online

Create arbitrary `MergeTree`, `ReplacingMergeTree`, `AggregatingMergeTree`, `SummingMergeTree`, or `CollapsingMergeTree` tables backed by disk-paged LZ4-compressed `.ctseg` segments (zero RAM ceiling), evolve both custom tables and built-in `spans`/`scores` online with zero historical rewrites, and join freely:

<!-- illustrative -->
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

<!-- illustrative -->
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

<!-- illustrative -->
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

## 6. Connect `psql`, Interactive Shell, Web UI & MCP

- **PostgreSQL Wire (`:5432`):**
  <!-- illustrative -->
  ```bash
  psql "host=127.0.0.1 port=5432 dbname=trajectdb" \
    -c "SELECT trace_id, span_count, cost_usd, error_count FROM traces ORDER BY cost_usd DESC LIMIT 10;"
  ```
- **Interactive SQL Shell:**
  <!-- illustrative -->
  ```bash
  ./target/release/trajectdb shell --url http://127.0.0.1:4318
  ```
- **Web Observatory UI:** Open `http://127.0.0.1:4318/ui` in your browser.
- **Native MCP Server (`POST /mcp`):**
  <!-- illustrative -->
  ```bash
  curl -fsS -X POST http://127.0.0.1:4318/mcp \
    -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
  ```

---

## 7. Atomic BLAKE3 Backup, Verify & Restore

Snapshot everything atomically — `spans`, `scores`, disk-backed `.ctseg` custom tables, materialized views, dictionaries, `spans` extensions, and `schema_migrations.json`.

Online `trajectdb backup --url ... --out snap-01` requires admin authentication (`--api-keys-file` or `TRAJECTDB_API_KEYS`) and writes on the **server** under `<data_dir>/backups/<name>` (unless `--copy-allowed-dir` overrides it). The walkthrough node has no keys, so stop it and take an offline backup of its data directory instead:

<!-- test -->
```bash
kill "$pid"
wait "$pid" || true
unset pid
```

<!-- test -->
```bash
# Create an atomic BLAKE3 snapshot of the stopped data directory
trajectdb backup --data-dir "$work/data" --out "$work/quickstart-snap"
# Independently verify every file's BLAKE3 digest & manifest count
trajectdb verify-backup --backup "$work/quickstart-snap"
```

Restore cleanly into a fresh data directory:

<!-- illustrative -->
```bash
trajectdb restore --backup "$work/quickstart-snap" --data-dir "$work/trajectdb_restored"
```

---

## Enable authentication {#enable-authentication}

Configure keys before exposing TrajectDB beyond loopback or trusting local browser traffic:

* Server keys use `TRAJECTDB_API_KEYS` (comma-separated) or `--api-keys-file PATH` (`TRAJECTDB_API_KEYS_FILE`) with one `role:key` entry per line.
* Client requests set `TRAJECTDB_API_KEY` to a single raw key (without the `role:` prefix) and send `Authorization: Bearer $TRAJECTDB_API_KEY` or `X-API-Key: $TRAJECTDB_API_KEY`.
* **Role rules:** The first bare (unnamed) key becomes `admin`; later bare keys get write access. Explicit `admin`, `superuser`, and `root` names are privileged. Read-only access applies to `analyst`, `reader`, `readonly`, `viewer`, `auditor`, `ro_*`, `read_*`, and `*_readonly`. Any other role name gets write access.

<!-- test -->
```bash
export TRAJECTDB_API_KEY="$(openssl rand -hex 32)"
TRAJECTDB_API_KEYS="reader:$TRAJECTDB_API_KEY" \
  trajectdb serve --data "$work/keyed" --bind 127.0.0.1:4318 >"$work/keyed.log" 2>&1 &
pid=$!
curl --retry 20 --retry-connrefused --retry-delay 1 -fsS "$url/readyz"
kill -0 "$pid"
query_status() {
  curl -sS -o /dev/null -w '%{http_code}' "$url/api/v1/query" \
    -H 'Content-Type: application/json' -d '{"sql":"SELECT 1"}' "$@"
}
without_key="$(query_status)"
with_key="$(query_status -H "Authorization: Bearer $TRAJECTDB_API_KEY")"
printf 'Anonymous %s, authenticated %s\n' "$without_key" "$with_key"
test "$without_key" = 401
test "$with_key" = 200
kill "$pid"
wait "$pid" || true
unset pid TRAJECTDB_API_KEY
printf 'Demo data and logs remain in %s\n' "$work"
```

---

## Next Steps

- Connect your apps with zero-dependency [SDKs & Ingestion Pipelines](sdks-and-ingestion.md)
- Learn the data model in [Core Concepts](concepts.md)
- Read the complete [Data Types Reference](../reference/data-types.md) and [Built-In Tables Reference](../reference/built-in-tables.md)
- Explore the 7-chapter [SQL & ATQL Reference Manual](../guides/sql-reference.md)
- Run the automated 7-gate Sandbox & Shadow Validation Suite ([`deploy/sandbox/run_full_sandbox_validation.py`](https://github.com/future-agi/trajectdb/blob/main/deploy/sandbox/run_full_sandbox_validation.py), Gates A–G)
