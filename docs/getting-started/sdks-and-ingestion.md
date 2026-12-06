# SDKs & Ingestion Pipelines

TrajectDB ships **zero-dependency** SDKs for **Python**, **TypeScript/Node.js**, and **Go** — plus native wire compatibility for **OpenTelemetry (OTLP)**, **OpenInference**, **ClickHouse HTTP**, **LiveKit voice agents**, **LeRobot v3 robotics**, and **Multimodal Blobs**.

Every SDK automatically provides:

- Persistent HTTP/1.1 Keep-Alive connection pooling
- TLS 1.3 custom CA & mTLS client-certificate support
- `Authorization: Bearer <api_key>` authentication
- Automatic exponential backoff + jitter retries honoring `Retry-After` on `429`/`502`/`503`/`504`
- Per-request `Idempotency-Key` headers on mutating `POST` writes (preventing duplicate spans, scores, or annotations on retries)

---

## 1. Python SDK (Python 3.9+, Zero Dependencies)

Source: `sdk/python/trajectdb.py` (installable from `sdk/python/` via `pip install -e sdk/python`).

```python
import time
from trajectdb import TrajectClient, new_trace_id, new_span_id

with TrajectClient(
    base_url="http://127.0.0.1:4318",
    api_key=None,          # Set in production: "tdb_live_..."
    batch_export=True,     # Async BatchSpanProcessor background exporter
    batch_size=256,
    batch_flush_secs=2.0,
) as client:
    # 1. Context-managed tracing (propagates trace_id / parent_span_id / step via contextvars)
    with client.span(
        "resolve_customer_issue",
        agent_name="billing-agent",
        kind="AGENT",
        user_id="user_8821",
        conversation_id="conv_501",
    ) as root:
        with client.span(
            "llm_reasoning",
            kind="LLM",
            model="claude-sonnet-4",
            attributes={"project_id": "acme_prod", "customer.tier": "enterprise_vip"},
        ):
            pass

    # 2. High-throughput batch ingestion (up to 10,000 spans / HTTP request)
    tid = new_trace_id()
    now = time.time_ns()
    client.ingest_spans([
        {
            "trace_id": tid,
            "span_id": new_span_id(),
            "project_id": "acme_prod",
            "user_id": "user_8821",
            "name": "tool_sql_lookup",
            "kind": "TOOL",
            "tool_name": "postgres_query",
            "start_ns": now,
            "end_ns": now + 45_000_000,
            "status": "OK",
            "attributes": {"rows_returned": 18, "cache_hit": True},
        }
    ])

    # 3. Flush background exporter & query via SQL, Arrow IPC, or Zstd Parquet v2
    if client.batch_processor:
        client.batch_processor.flush()
    client.flush()

    res = client.query(
        "SELECT kind, COUNT(*) AS n, P95(duration_ms) AS p95_ms "
        "FROM spans GROUP BY kind ORDER BY n DESC"
    )
    print(res["rows"])

    # Zero-copy PyArrow Table (requires optional `pyarrow`)
    # table = client.query_arrow("SELECT trace_id, model, cost_usd FROM spans LIMIT 1000")

    # Direct Zstd Parquet v2 export to disk
    client.export_parquet(
        "SELECT trace_id, name, duration_ms, cost_usd FROM spans",
        out_path="/tmp/trajectdb_export.parquet",
    )
```

---

## 2. TypeScript / Node.js 18+ SDK (Zero Dependencies)

Source: `sdk/typescript/trajectdb.ts`.

```typescript
import { TrajectClient, newTraceId, newSpanId } from "./sdk/typescript/trajectdb.ts";

const client = new TrajectClient({
  baseUrl: "http://127.0.0.1:4318",
  apiKey: process.env.TRAJECTDB_API_KEY,
  timeoutMs: 30_000,
  maxRetries: 3,
});

const traceId = newTraceId();

// Batch ingest spans with arbitrary nested customer attributes
await client.ingestSpans([
  {
    trace_id: traceId,
    span_id: newSpanId(),
    user_id: "user_ts_101",
    session_id: "sess_900",
    agent_name: "code-reviewer",
    name: "review_pr_diff",
    kind: "LLM",
    model: "gpt-4.1",
    status: "OK",
    input_tokens: 4200,
    output_tokens: 610,
    cost_usd: 0.0185,
    attributes: {
      project_id: "eng_platform",
      "repo.name": "trajectdb",
      "pr.files_changed": 12,
    },
  },
]);

await client.flush();

// Run analytical SQL
const result = await client.query(
  "SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS spend FROM spans GROUP BY model"
);
console.log(result.rows);

// Stream Arrow IPC bytes or write Zstd Parquet v2 directly
const arrowBuf = await client.queryArrowIpc("SELECT trace_id, model, cost_usd FROM spans");
await client.exportParquet("SELECT trace_id, model, cost_usd FROM spans", "/tmp/spans.parquet");

// Invoke built-in MCP tools directly
const mcpStats = await client.mcpCall("trajectdb_mcp_tool_analytics", { min_calls: 1, limit: 10 });
console.log(mcpStats);

client.close();
```

---

## 3. Go 1.22+ SDK (Zero Dependencies)

Source: `sdk/go/trajectdb.go`.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	tdb "github.com/future-agi/trajectdb/sdk/go"
)

func main() {
	client, err := tdb.NewClient(tdb.ClientConfig{
		BaseURL:    "http://127.0.0.1:4318",
		APIKey:     "", // Set Bearer token in production
		Timeout:    30 * time.Second,
		MaxRetries: 3,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	ctx := context.Background()
	now := time.Now().UnixNano()
	traceID := tdb.NewTraceID()

	_, err = client.IngestSpans(ctx, []map[string]any{
		{
			"trace_id":      traceID,
			"span_id":       tdb.NewSpanID(),
			"agent_name":    "go-orchestrator",
			"name":          "call_search_tool",
			"kind":          "TOOL",
			"tool_name":     "vector_lookup",
			"start_ns":      now,
			"end_ns":        now + int64(24*time.Millisecond),
			"status":        "OK",
			"input_tokens":  350,
			"output_tokens": 90,
			"attributes": map[string]any{
				"project_id": "search_prod",
				"region":     "us-west-2",
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	_ = client.Flush(ctx)

	qr, err := client.Query(ctx, "SELECT agent_name, COUNT(*) AS n, P95(duration_ms) AS p95 FROM spans GROUP BY agent_name")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("rows=%d elapsed=%.2fms data=%v\n", qr.RowCount, qr.Elapsed, qr.Rows)
}
```

---

## 4. OpenTelemetry & OpenInference (`gen_ai.*`, `mcp.*`, `fi.*`)

TrajectDB implements native **OTLP/gRPC** (`:4317`, zero-dependency HTTP/2 + HPACK + Protobuf) and **OTLP/HTTP** (`:4318/v1/traces`, JSON and Protobuf) with automatic semantic promotion:

```python
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

provider = TracerProvider(resource=Resource.create({
    "service.name": "research-agent",
    "project_id": "frontier_lab",
}))
provider.add_span_processor(
    BatchSpanProcessor(OTLPSpanExporter(endpoint="http://127.0.0.1:4317", insecure=True))
)
trace.set_tracer_provider(provider)
tracer = trace.get_tracer("research-agent")

with tracer.start_as_current_span("synthesize_answer") as span:
    span.set_attribute("gen_ai.operation.name", "chat")
    span.set_attribute("gen_ai.provider.name", "anthropic")
    span.set_attribute("gen_ai.request.model", "claude-sonnet-4")
    span.set_attribute("gen_ai.usage.input_tokens", 2400)
    span.set_attribute("gen_ai.usage.cache_read.input_tokens", 1900)
    span.set_attribute("gen_ai.usage.output_tokens", 510)
    span.set_attribute("fi.span.kind", "LLM")
    span.set_attribute("user.id", "researcher_07")
```

All `gen_ai.*`, `mcp.*`, `fi.*`, `llm.*`, `tool.*`, `lerobot.*`, and custom customer attributes are automatically promoted or shredded into typed `SA02` subcolumns. See [OTLP Compatibility](../OTLP_COMPATIBILITY.md) for the complete mapping table.

---

## 5. ClickHouse Native TCP (`:9000`), `clickhouse-client` & HTTP (`:4318`) Drop-In Migration

Existing pipelines using **`clickhouse_driver`** (Native TCP `:9000` with LZ4+CityHash128 & TLS 1.3), **`clickhouse-client`**, **`clickhouse-connect`**, Vector, FluentBit, or custom HTTP writers can point directly at TrajectDB:

```python
from clickhouse_driver import Client

# Native ClickHouse TCP (:9000, start server with --clickhouse-tcp-port 9000)
client = Client(host="127.0.0.1", port=9000, user="acme_writer", password="<api-key>", compression="lz4")
client.execute(
    "INSERT INTO observations (trace_id, span_id, name, model, duration_ms, cost_usd) VALUES",
    [("550e8400-e29b-41d4-a716-446655440000", "01J9Z4K8M2P5Q7R9S1T3V5W7X9", "chat", "gpt-4.1", 210.4, 0.003)],
)
print(client.execute("SELECT model, COUNT(*), SUM(cost_usd) FROM observations GROUP BY model"))
```

```bash
# Official ClickHouse CLI against TrajectDB Native TCP (:9000)
clickhouse-client --host 127.0.0.1 --port 9000 \
  --query "SELECT database, name, engine FROM system.tables ORDER BY name"

# Stream JSONEachRow over ClickHouse HTTP (:4318) into spans / observations / scores / custom tables
cat spans_export.ndjson | curl -s \
  -H 'Authorization: Bearer <api-key>' \
  "http://127.0.0.1:4318/?query=INSERT%20INTO%20observations%20FORMAT%20JSONEachRow" \
  --data-binary @-

# Execute ClickHouse-style analytics with JSON / JSONCompact (true typed 0-row meta) / JSONEachRow / CSV / TSV
curl -s -X POST "http://127.0.0.1:4318/?default_format=JSONEachRow" \
  --data-binary "SELECT toStartOfInterval(start_ns, INTERVAL 1 HOUR) AS hr, model, uniq(user_id) AS dau, countIf(status = 'ERROR') AS errs FROM observations GROUP BY hr, model ORDER BY hr DESC LIMIT 20"
```

See the [ClickHouse Native TCP Guide](../interfaces/clickhouse-native-tcp.md), [HTTP & REST API Reference](../interfaces/http-rest-api.md), and [ClickHouse Migration Guide](../MIGRATION_CLICKHOUSE.md) for TLS 1.3, incremental MVs, dictionaries, `ReplacingMergeTree` custom tables, and dual-write cutover steps.

---

## 5b. Zero-Server Embedded Mode ("SQLite / DuckDB for AI Agents" — `.tdb` & `:memory:`)

Run TrajectDB directly inside your Python, Node/TypeScript, or C/C++ process with **zero server daemon** using portable BLAKE3-verified Zstd-LDM `.tdb` single files or `:memory:` ephemeral databases:

```python
import trajectdb

# Single portable .tdb file (or ":memory:" for ephemeral local agent runs)
with trajectdb.open("./agent_runs.tdb") as db:
    db.ingest_spans([
        {"trace_id": "0" * 31 + "1", "name": "plan_step", "kind": "LLM",
         "model": "claude-opus-4", "cost_usd": 0.012, "output_text": "fetchUserProfile HTTP 429"}
    ])
    rows = db.query(
        "SELECT model, COUNT(*) AS n, SUMKAHAN(cost_usd) AS cost "
        "FROM spans WHERE PHRASE_SEARCH(output_text, 'fetchUserProfile') GROUP BY model"
    )
    # Optional embedded .tivf RaBitQ vector index with zero-leak ACORN tenant isolation
    db.build_ivf_index([
        {"trace_id": "0" * 31 + "1", "span_id": "0" * 15 + "1", "tenant_id": "acme", "vector": [0.9, 0.1, 0.0, 0.0]}
    ], dim=4)
    hits = db.vector_search([1.0, 0.0, 0.0, 0.0], k=5, tenant_id="acme")
    db.save()  # Atomic BLAKE3-verified Zstd-LDM .tdb bundle write
```

```typescript
import { openEmbedded } from "@future-agi/trajectdb";

const db = openEmbedded("./agent_runs.tdb"); // or ":memory:"
db.ingestSpans([
  { trace_id: "000000000000000000000000000000a1", name: "tool_step", kind: "TOOL", model: "gpt-4o", cost_usd: 0.004 }
]);
const res = db.query("SELECT model, COUNT(*) AS n FROM spans GROUP BY model");
db.close(); // Packs .tdb atomically
```

For C, C++, Go (cgo), or Rust FFI embedding, link against `libtrajectdb.{so,dylib,dll}` with [`include/trajectdb.h`](https://github.com/future-agi/trajectdb/blob/main/include/trajectdb.h) (`trajectdb_open`, `trajectdb_ingest_spans_json`, `trajectdb_query_json`, `trajectdb_build_ivf_json`, `trajectdb_vector_search_json`, `trajectdb_save`, `trajectdb_close`).

---

## 6. LiveKit Voice Agents (`voice_sessions` & `voice_turns`)

Capture full real-time conversational voice waterfalls (`VAD/EOU → STT → LLM TTFT → TTS TTFB → Voice-to-Voice`), barge-in events, unspoken-tail truncation, word timestamps, and WebRTC QoS:

```bash
# 1. Register the LiveKit room / voice session
curl -s -X POST http://127.0.0.1:4318/api/v1/voice/sessions \
  -H 'Content-Type: application/json' \
  -d '{
    "session_id": "lk_room_9941",
    "trace_id": "11112222333344445555666677778888",
    "user_id": "caller_319",
    "transport": "livekit",
    "direction": "interactive",
    "pipeline_arch": "CASCADED",
    "codec": "opus",
    "sample_rate_hz": 16000,
    "stt_provider": "deepgram-nova-3",
    "llm_model": "gpt-4.1-mini",
    "tts_provider": "cartesia-sonic",
    "packet_loss_pct": 0.4,
    "jitter_ms": 11.2,
    "rtt_ms": 48.0,
    "mos_score": 4.35
  }'

# 2. Log each conversational turn with latency waterfall & barge-in metrics
curl -s -X POST http://127.0.0.1:4318/api/v1/voice/turns \
  -H 'Content-Type: application/json' \
  -d '{
    "turn_id": "turn_001",
    "session_id": "lk_room_9941",
    "trace_id": "11112222333344445555666677778888",
    "user_id": "caller_319",
    "turn_index": 1,
    "speaker": "AGENT",
    "vad_eou_ms": 185.0,
    "stt_latency_ms": 112.0,
    "llm_ttft_ms": 210.0,
    "tts_ttfb_ms": 94.0,
    "v2v_latency_ms": 601.0,
    "interrupted": true,
    "false_interruption": false,
    "overlap_ms": 140,
    "unspoken_tail_chars": 88,
    "spoken_text": "Sure, I can cancel that order right away—",
    "generated_text": "Sure, I can cancel that order right away—would you like a refund to your original card?",
    "words": [
      {"word": "Sure,", "start_ms": 0, "end_ms": 240, "confidence": 0.99},
      {"word": "cancel", "start_ms": 420, "end_ms": 710, "confidence": 0.98}
    ]
  }'
```

---

## 7. LeRobot v3 Robotics Frames (`sensor_frames` + Columnar `spans`)

Ingest structured 7-DoF kinematics and VLA action chunks into the native `sensor_frames` table (for `EXPORT LEROBOT`) and/or batch-ingest high-frequency telemetry into columnar `spans`:

```bash
curl -s -X POST http://127.0.0.1:4318/api/v1/robotics/frames \
  -H 'Content-Type: application/json' \
  -d '{
    "frame_id": "droid_ep42_0001",
    "embodiment_id": "franka_panda_droid",
    "episode_id": "droid_ep_42",
    "trace_id": "99887766554433221100ffeeddccbbaa",
    "step_index": 1,
    "control_hz": 15.0,
    "joint_positions": [0.12, -0.45, 0.03, -2.11, 0.08, 1.67, 0.78],
    "joint_velocities": [0.01, -0.02, 0.0, 0.04, 0.0, -0.01, 0.0],
    "ee_pose": [0.42, -0.11, 0.31, 0.0, 1.0, 0.0, 0.0],
    "action_chunk": [0.43, -0.10, 0.30, 0.0, 1.0, 0.0, 0.0, 0.0],
    "task_instruction": "Place the red mug on the windowsill",
    "vla_latency_ms": 28.4,
    "safety_interlock_triggered": false,
    "battery_pct": 94.5,
    "thermal_c": 39.2,
    "reward": 0.0,
    "is_terminal": false,
    "attributes": {"building": "PennPAL lab", "gripper_pos": 0.02}
  }'
```

Export the complete episode in LeRobot v3 / RLDS JSON bundle format:

```bash
curl -s http://127.0.0.1:4318/api/v1/robotics/episodes/droid_ep_42/lerobot
```

See [Robotics, Voice & Multimodal Agents](../guides/robotics-and-multimodal.md) for full LeRobot v3 + DROID patterns.

---

## 8. Multimodal Blobs, Lossless Raw Images & Computer-Use Actions

TrajectDB provides **three complementary multimodal APIs** — all RBAC-enforced, `Idempotency-Key`-deduped, and backed by the BLAKE3 Merkle-DAG + pure-Rust lossless compression engine (`TRAJECTDB_COMPRESSION_PROFILE=fast|balanced|max_ratio`):

### A. FastCDC Deduplicated Blobs (`POST /api/v1/blobs` & `GET /api/v1/blobs/{hash}[?raw=1]`)

Store arbitrary binary files (PDFs, PNG/JPEG images, audio clips, LiDAR point clouds, checkpoints up to **32 MiB** decoded upload / **64 MiB** read cap). TrajectDB splits files into shift-invariant **`FM01` FastCDC chunks** (`4 KiB`–`64 KiB`), skips pointless re-compression on already-compressed media via magic-byte passthrough, and deduplicates shared chunks across trajectories:

```bash
BLOB_B64=$(base64 < document.pdf | tr -d '\n')
curl -s -X POST http://127.0.0.1:4318/api/v1/blobs \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: blob-upload-001' \
  -d "{\"data_b64\": \"${BLOB_B64}\"}"
# -> {"blob_hash":"...","chunk_count":8,"compression_ratio":1.0,"deduped_chunks":0,"media_format":"pdf","raw_bytes":131072,"stored_bytes":131072}

# Download JSON (default) or raw binary bytes (?raw=1)
curl -s "http://127.0.0.1:4318/api/v1/blobs/<blob_hash>?raw=1" -o restored.pdf
```

### B. Bit-Exact Lossless Raw Images & Temporal Frame Deltas (`POST /api/v1/media/image`)

Store raw camera frames, `gray16` depth maps, or browser screenshots (`gray8` | `gray16` | `rgb8` | `rgba8`, up to `16 MP` / `32 MiB`) using **`TI01` (`YCoCg-R` + per-row PNG predictors + `LzRans`)** and optional **`FD01`/`TD01` temporal deltas** (passing `prev_frame_hash`, max chain depth `32`):

```bash
PIXELS_B64=$(base64 < frame_256x256.rgba | tr -d '\n')
curl -s -X POST http://127.0.0.1:4318/api/v1/media/image \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: img-frame-001' \
  -d "{
    \"width\": 256,
    \"height\": 256,
    \"pixel_format\": \"rgba8\",
    \"pixels_b64\": \"${PIXELS_B64}\"
  }"
# -> {"codec":"ti01_lz_rans","compression_ratio":455.11,"is_delta":false,"media_hash":"...","raw_bytes":262144,"stored_bytes":576}

# Retrieve bit-exact reconstructed pixels (resolves FD01 delta chains automatically)
curl -s "http://127.0.0.1:4318/api/v1/media/image/<media_hash>"
```

### C. Trace-Linked Media Assets (`POST /api/v1/media`) & Computer-Use Actions

Link screenshots or audio clips directly to a `trace_id` with full-text/HNSW searchable `transcript` metadata, and log GUI actions:

```bash
B64=$(base64 < screenshot.png | tr -d '\n')
curl -s -X POST http://127.0.0.1:4318/api/v1/media \
  -H 'Content-Type: application/json' \
  -d "{
    \"trace_id\": \"aabbccddeeff00112233445566778899\",
    \"modality\": \"SCREENSHOT\",
    \"mime_type\": \"image/png\",
    \"transcript\": \"Checkout button disabled due to expired coupon\",
    \"data_base64\": \"${B64}\"
  }"

# Log a computer-use UI action linked to the trace
curl -s -X POST http://127.0.0.1:4318/api/v1/computer-use \
  -H 'Content-Type: application/json' \
  -d '{
    "trace_id": "aabbccddeeff00112233445566778899",
    "step_index": 4,
    "action_type": "click",
    "x": 640,
    "y": 412,
    "target_element": "button#submit-order"
  }'

# Inspect live compression profile, supported codecs, Merkle dedup & lossless vector telemetry
curl -s http://127.0.0.1:4318/api/v1/stats
```

In Python, `client.upload_media(...)` and `client.download_media(blob_hash)` handle Base64 encoding and binary retrieval automatically. All `/api/v1/blobs`, `/api/v1/media/image`, and `/api/v1/media` endpoints enforce **tenant-scoped ACLs (`media_acl.json`)** — preserving global FastCDC deduplication while blocking cross-tenant reads or delta chains with HTTP `403`. See [Universal Lossless Compression](../architecture/lossless-compression.md) and [Enterprise Security & Cryptography](../operations/enterprise-security.md).

---

## 9. Apache Arrow Flight SQL (`:4317` gRPC)

TrajectDB's native zero-dependency HTTP/2 gRPC listener (`--grpc-bind :4317`, `src/server/grpc.rs`) implements the standard **Apache Arrow Flight SQL** protocol alongside OTLP/gRPC and `grpc.health.v1.Health/Check`:

- **Standard `google.protobuf.Any`-Wrapped Flight SQL Commands:**
  - `CommandStatementQuery` (SQL execution returning HMAC-SHA256 role-bound `TFS1` opaque tickets)
  - `CommandGetCatalogs`, `CommandGetDbSchemas`, `CommandGetTables` (with `LIKE` filtering + optional IPC `table_schema`, fail-closed RBAC table scoping), `CommandGetTableTypes`, and `CommandGetSqlInfo` (spec-compliant `DenseUnion`)
- **Zero-Copy Arrow IPC Streaming:** `DoGet` streams native `FlightData` (`data_header` + `data_body`) RecordBatches readable directly by **PyArrow (`pyarrow.flight`)**, **ADBC Flight SQL drivers**, **DuckDB**, **Polars**, **Spark**, and **JDBC/BI tools**.

```python
# Query TrajectDB over HTTP Arrow IPC (/api/v1/flight/query) with PyArrow
import io, pyarrow.ipc as pa_ipc
from trajectdb import TrajectClient

with TrajectClient("http://127.0.0.1:4318") as client:
    table = client.query_arrow(
        "SELECT model, COUNT(*) AS spans, P95(duration_ms) AS p95_ms "
        "FROM spans GROUP BY model ORDER BY spans DESC"
    )
    print(table.to_pandas())
```

---

## 10. BI Tools, PGwire Catalogs & Grafana Provisioning (`deploy/grafana/`)

Connect **Grafana**, **Apache Superset**, **JetBrains DataGrip**, **DBeaver**, or **Tableau** directly to TrajectDB's **PostgreSQL Wire v3.0** endpoint (`--pg-bind :5432`) with TLS 1.3 + RFC 7677 `SCRAM-SHA-256` authentication and RBAC-filtered `pg_catalog` / `information_schema` table discovery.

Drop TrajectDB's ready-to-use Grafana provisioning files straight into `/etc/grafana/provisioning/`:

- **Datasource Provisioning:** `deploy/grafana/provisioning/datasources/trajectdb-pgwire.yaml` (auto-configures both `TrajectDB PGwire` on `:5432` and `TrajectDB Prometheus` on `:9090`)
- **Dashboard Provisioning:** `deploy/grafana/provisioning/dashboards/trajectdb.yaml`
- **20-Panel Production Dashboard:** `deploy/grafana/trajectdb-overview-dashboard.json` (live SQL panels over `spans`, `traces`, `users`, and `scores` + Prometheus `/metrics` storage, cache, WAL, and bit-rot scrub panels)

```bash
# Quick test with psql verifying BI catalog discovery
psql "host=127.0.0.1 port=5432 dbname=trajectdb" \
  -c "SELECT table_schema, table_name FROM information_schema.tables ORDER BY table_name;"
```
