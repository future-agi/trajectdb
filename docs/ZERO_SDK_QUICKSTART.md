# Protocols Without an SDK (and Thin Multi-Language SDKs)

Start with the [quickstart](getting-started/quickstart.md). This page lists the wire protocols you can use after it.

You do **not** need to install any TrajectDB SDK to ingest, query, visualize, or train RL models on TrajectDB. Every capability is exposed over standard, open wire protocols—and thin, zero-dependency SDKs are provided for Python, TypeScript, and Go when you want typed ergonomics.

---

## 1. Zero-SDK Adoption (Nothing to Install!)

### A. OpenTelemetry (OTLP/HTTP JSON or Protobuf)
Point ANY existing OTel-instrumented service, LiveKit/Pipecat voice agent, LangGraph/CrewAI/OpenAI Agents SDK, or OTel Collector directly at TrajectDB:

<!-- illustrative -->
```bash
export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT="https://trajectdb.internal:4318/v1/traces"
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer $TRAJECTDB_API_KEY"
```

Or test immediately with `curl`:

<!-- illustrative -->
```bash
curl -X POST http://127.0.0.1:4318/v1/traces \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -d '{
    "resourceSpans": [{
      "resource": {"attributes": [{"key":"service.name","value":{"stringValue":"botx-voice-agent"}}]},
      "scopeSpans": [{"spans": [{
        "traceId": "0102030405060708090a0b0c0d0e0f10",
        "spanId": "0102030405060708",
        "name": "voice_turn_1",
        "startTimeUnixNano": "1735000000000000000",
        "endTimeUnixNano": "1735000000420000000",
        "attributes": [
          {"key":"voice.session_id","value":{"stringValue":"vs_99"}},
          {"key":"botx.robot_id","value":{"stringValue":"botx-humanoid-04"}},
          {"key":"voice.barge_in","value":{"boolValue":true}}
        ]
      }]}]
    }]
  }'
```

### B. Plain HTTP / ClickHouse SQL (`curl`)
Query directly with `JSON`, streaming `JSONEachRow` (NDJSON), `CSVWithNames`, `TabSeparated`, or `Pretty`:

<!-- illustrative -->
```bash
# Streaming NDJSON (chunked transfer encoding in 256-row chunks; the server materializes the query result first)
curl -sS -X POST http://127.0.0.1:4318/ \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  --data "SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS spend FROM spans GROUP BY model FORMAT JSONEachRow"

# Zstd-compressed Apache Parquet v2 directly to disk for DuckDB / Spark / PyTorch!
curl -sS -X POST http://127.0.0.1:4318/api/v1/export/parquet \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"sql":"SELECT trace_id, model, duration_ms, cost_usd FROM spans"}' \
  -o training_batch.parquet
```

### C. PostgreSQL Wire v3.0 (`psql`, Grafana, JDBC, `psycopg3`, `pgx`, DBeaver)
The PostgreSQL listener is off by default on `trajectdb serve`. Start the server with `--pg-bind 127.0.0.1:5432` (`trajectdb quickstart` enables it on that address). With `sslmode=verify-full`, use a hostname that matches the server's TLS certificate. See [credentials by subcommand](interfaces/pgwire-and-flight-sql.md#credentials-by-subcommand) for the username and password rules.

Connect using standard Postgres tooling over TLS 1.3 + `SCRAM-SHA-256`:

<!-- illustrative -->
```bash
PGPASSWORD="$TRAJECTDB_API_KEY" psql \
  "host=127.0.0.1 port=5432 user=admin dbname=trajectdb sslmode=verify-full sslrootcert=ca.pem" \
  -c "SELECT agent_name, COUNT(*) AS spans, SUM(cost_usd) AS total_cost FROM spans GROUP BY agent_name;"
```

### D. Streaming Apache Arrow IPC (PyArrow / DuckDB / Polars — No TrajectDB SDK Needed!)
<!-- illustrative -->
```python
import urllib.request, json, pyarrow.ipc as ipc

req = urllib.request.Request(
    "http://127.0.0.1:4318/api/v1/flight/query",
    data=json.dumps({"query": "SELECT trace_id, model, cost_usd FROM spans"}).encode(),
    headers={"Content-Type": "application/json", "Authorization": "Bearer ..."},
)
with urllib.request.urlopen(req) as resp:
    table = ipc.open_stream(resp).read_all()
```

### E. Native MCP (Model Context Protocol) JSON-RPC 2.0 Server (Zero-SDK Agent Self-Improvement!)
Connect Claude, GPT, Gemini, or any custom Mem-Agent directly to `POST /mcp` with your API key:

<!-- illustrative -->
```bash
curl -s http://127.0.0.1:4318/mcp \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer YOUR_API_KEY' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_mcp_tool_analytics","arguments":{"min_calls":1,"limit":10}}}'
```
Available MCP tools include `trajectdb_query_sql`, `trajectdb_recall_memory`, `trajectdb_store_memory`, `trajectdb_mcp_tool_analytics`, and `trajectdb_mine_rl` (all RBAC & RLS enforced). See the [MCP tool catalogue](reference/mcp.md#tool-catalogue) for the full generated list.

---

## 2. Thin Zero-Dependency SDKs

When you want persistent Keep-Alive pooling, automatic exponential backoff + jitter on `429`/`503`, `Idempotency-Key` protection, mTLS config, decorators, and deterministic PyTorch keyset iterators with **zero third-party dependencies**:

- **Python:** [`sdk/python/trajectdb.py`](https://github.com/future-agi/trajectdb/blob/main/sdk/python/trajectdb.py)
  <!-- illustrative -->
  ```python
  import os
  from sdk.python.trajectdb import TrajectClient, TorchTrajectoryDataset

  with TrajectClient(
      "https://trajectdb.internal:4318",
      api_key=os.environ["TRAJECTDB_API_KEY"],
      ca_cert="/etc/trajectdb/tls/ca.crt",
      batch_export=True,
  ) as client:
      with client.span("plan_step", kind="AGENT", agent_name="BotX") as sp:
          sp["attributes"] = {"botx.arm_temp_c": 41.2, "voice.barge_in": False}
      client.export_parquet("SELECT * FROM spans", out_path="rollouts.parquet")
      # Select every keyset column: start_ns, span_id and trace_id by default
      ds = TorchTrajectoryDataset(client, "SELECT start_ns, span_id, trace_id, model FROM spans")
  ```
- **TypeScript / Node 20+:** [`sdk/typescript/trajectdb.ts`](https://github.com/future-agi/trajectdb/blob/main/sdk/typescript/trajectdb.ts)
- **Go:** [`sdk/go/trajectdb.go`](https://github.com/future-agi/trajectdb/blob/main/sdk/go/trajectdb.go)

---

## See Also

- [Connect a client](getting-started/connect.md) covers HTTP, OTLP, PostgreSQL, Arrow, ClickHouse and MCP with CI-tested examples.
- [SDKs and ingestion](getting-started/sdks-and-ingestion.md) covers Python, TypeScript and Go setup.
- [Enable authentication](getting-started/quickstart.md#enable-authentication) before running the examples.
