# Developer Cookbook & Quick-Reference Cheat Sheet

Everything a developer needs on one page — copy-paste ready for **TrajectDB CLI**, **TrajectDB Studio**, **HTTP SQL**, **`psql` (PGwire)**, **`clickhouse-client` (:9000)**, **PostgreSQL CDC**, **JSON Shredding**, and **Hybrid Vector + BM25 Search**.

> **Disposable local example only.** With no API keys configured, callers have administrator privileges. Keep the listeners on loopback and use synthetic data. Use authenticated connections for a shared instance.

---

## 1. Start TrajectDB + Browser Studio in 30 Seconds

Run the [server](../interfaces/cli-reference.md) in one terminal and, from the repository root, install and open [Studio](trajectdb-studio.md) in another.

<!-- illustrative -->
```bash
# Terminal 1: Start TrajectDB (HTTP :4318, ClickHouse TCP :9000, PGwire :5432)
trajectdb serve --data ./tdb_data --bind 127.0.0.1:4318 --pg-bind 127.0.0.1:5432 --clickhouse-tcp-port 9000

# Terminal 2: Install & open standalone pgAdmin-style TrajectDB Studio in browser
./studio/install.sh
trajectdb-studio --target http://127.0.0.1:4318 --open
```

The installer puts `trajectdb-studio` in `~/.local/bin`. Add that directory to your `PATH` if the shell cannot find it.

---

## 2. Connect From Any Tool You Already Use

=== "TrajectDB Studio (Browser)"

    <!-- illustrative -->
    ```bash
    trajectdb-studio --target http://127.0.0.1:4318 --open
    # Multi-tab SQL IDE, Object Explorer, Charts, CSV/NDJSON Importer, Parquet Export
    ```

=== "curl (HTTP JSON SQL)"

    <!-- illustrative -->
    ```bash
    curl -s http://127.0.0.1:4318/api/v1/query \
      -H 'Content-Type: application/json' \
      -d '{"sql": "SELECT name, engine, total_rows FROM system.tables ORDER BY name"}'
    ```

=== "psql (PostgreSQL Wire v3)"

    <!-- illustrative -->
    ```bash
    psql "postgres://default@127.0.0.1:5432/default" -c "SELECT * FROM system.tables;"
    ```

=== "clickhouse-client (Native TCP :9000)"

    <!-- illustrative -->
    ```bash
    clickhouse-client --host 127.0.0.1 --port 9000 -q "SHOW TABLES"
    ```

=== "Python"

    <!-- illustrative -->
    ```python
    import requests
    r = requests.post(
        "http://127.0.0.1:4318/api/v1/query",
        json={"sql": "SELECT COUNT(*) AS n FROM spans"},
    ).json()
    print(r["rows"])
    ```

---

## 3. Core Patterns Every Power User Uses

### Create High-Speed Columnar Tables

<!-- illustrative -->
```sql
-- Standard OLAP MergeTree sorted by (tenant, ts) for instant zone-map & PGM pruning:
CREATE TABLE events (
  tenant String,
  ts DateTime,
  user_id Int64,
  latency_ms Float64,
  payload JSON
) ENGINE = MergeTree
ORDER BY (tenant, ts);

-- Upsert / CDC Mirror table (Last-Write-Wins deduplication):
CREATE TABLE users_mirror (
  id Int64,
  email String,
  plan String,
  updated_at DateTime
) ENGINE = ReplacingMergeTree(updated_at)
ORDER BY id;
```

### Online Zero-Rewrite Schema Evolution

<!-- illustrative -->
```sql
ALTER TABLE events ADD COLUMN region String DEFAULT 'us-east';
ALTER TABLE events DROP COLUMN IF EXISTS legacy_flag;
```

### Query Shredded `JSON` Columns Without Parsing Overhead

<!-- illustrative -->
```sql
SELECT
  JSONExtractString(payload, 'model') AS model,
  COUNT(*) AS calls,
  AVG(latency_ms) AS avg_ms
FROM events
WHERE JSONExtractString(payload, 'status') = 'ok'
GROUP BY model
ORDER BY calls DESC;
```

### Hybrid Vector + BM25 Full-Text Search (`RRF`)

This [hybrid search](vector-and-hybrid-search.md) uses a three-dimensional vector. Match the stored embedding dimension when replacing it with your own query vector.

<!-- illustrative -->
```sql
SELECT
  span_id,
  name,
  RRF(BM25_SCORE('timeout deadlock'), COSINE_DISTANCE(embedding, [0.1, -0.2, 0.3])) AS score
FROM spans
ORDER BY score DESC
LIMIT 15;
```

### Inspect Storage Parts, Compression & Engine Health

Span parts are admin-only. Other roles see accessible custom tables. An empty result can also mean the data has yet to flush. See [system tables](../reference/system-tables.md).

<!-- illustrative -->
```sql
-- Segment parts & on-disk compressed sizes:
SELECT table, name, rows, bytes_on_disk FROM system.parts ORDER BY bytes_on_disk DESC LIMIT 20;

-- Engine metrics & active settings:
SELECT * FROM system.metrics ORDER BY metric;
SELECT * FROM system.settings ORDER BY name;

-- Trigger manual compaction:
OPTIMIZE TABLE events FINAL;
```

### Export Any Query Directly to Apache Parquet

<!-- illustrative -->
```bash
curl -s -X POST http://127.0.0.1:4318/api/v1/export/parquet \
  -H 'Content-Type: application/json' \
  -d '{"sql": "SELECT * FROM events WHERE ts >= '\''2026-12-01'\''"}' \
  -o events_export.parquet
```

---

## 4. Choosing the Right Guide Next

- **Want a visual pgAdmin-style UI?** -> [TrajectDB Studio Guide](trajectdb-studio.md)
- **Mirroring live PostgreSQL tables without PeerDB?** -> [Native PostgreSQL CDC Guide](postgresql-cdc.md)
- **Building RAG, log search, or JSON analytics?** -> [Vector, BM25, JSON & Hybrid Search](vector-and-hybrid-search.md)
- **Inspecting 16-vCPU ARM64 benchmarks?** -> [5-Benchmark Scorecards](../benchmarks/grand-slam-scorecards.md)
- **Migrating from ClickHouse?** -> [ClickHouse Migration Guide](../MIGRATION_CLICKHOUSE.md)
- **Deploying multi-node Raft + S3 in production?** -> [Production Deployment](../operations/production-deployment.md)

The demo starts empty. Counts and result sets reflect only the records you insert. This setup does not enable TLS or access controls. Do not expose these listeners to other hosts.
