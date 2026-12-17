# Vector Search, Full-Text BM25, JSON & Hybrid SQL

TrajectDB unifies **columnar OLAP SQL**, **high-throughput Vector ANN**, **inverted-index Full-Text BM25**, and **schema-less JSON shredding** inside a single storage engine — so you never have to glue together ClickHouse + Pinecone + Elasticsearch + Postgres.

Use `SEARCH_TEXT` to find spans containing text. Use `COSINE_DISTANCE` when you have a query vector from the same embedding model as the stored vectors. The SQL command `HYBRID SEARCH` accepts text and uses a lexical hash sketch. It does not call a language model.

---

## Try text and vector queries {#examples}

Use an empty, disposable database. Run the shell example on the same host as the server, then run the SQL statements in order. The example vector is synthetic.

!!! danger "Local demonstration only"
    The example assumes an isolated, unauthenticated loopback server. Unauthenticated callers have administrator access. Keep it off shared networks and configure credentials and TLS for deployment.

<!-- test -->
```bash
curl -q -fsS "http://127.0.0.1:${TRAJECTDB_PORT:-4318}/api/v1/spans" \
  -H 'Content-Type: application/json' \
  -d '{"trace_id":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","span_id":"1122334455667788","name":"retry","status":"ERROR","output_text":"timeout retry","embedding":[1,0,0]}'
```

The first query filters text. The second ranks by distance, with closer vectors first. The last uses reciprocal rank fusion (`RRF`) to combine a lexical score and the caller's vector ranking. The [example test](https://github.com/future-agi/trajectdb/blob/main/scripts/test_architecture_docs.py) checks the returned span ID for each query.

<!-- test -->
```sql
SELECT span_id, name FROM spans
WHERE SEARCH_TEXT('timeout') AND status = 'ERROR' LIMIT 10;

SELECT span_id FROM spans WHERE status = 'ERROR'
ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) ASC LIMIT 10;

SELECT span_id FROM spans WHERE status = 'ERROR'
ORDER BY RRF(BM25_SCORE('retry'), COSINE_DISTANCE(embedding, [1,0,0])) DESC
LIMIT 10;
```

---

## 1. High-Throughput Vector Search (`.tivf` + Block-256 FWHT)

TrajectDB's native `.tivf` vector engine delivers **9,738 QPS @ 0.958 Recall@10** on Cohere 1M (768-d) on 16 ARM64 vCPUs (embedded in-process; see the [VectorDBBench results](../benchmarks/ann.md)) via:

- **Block-256 Fast Walsh-Hadamard Transform (FWHT)** orthonormal rotation + **4-bit RaBitQ / SQ4 quantization** (zero floating-point distance math during coarse candidate scan).
- **Hardware-accelerated `vdotq_s32` / AVX2** inner-product kernels via the universal portable vector HAL (`src/codec/simd_hal.rs`).
- **ACORN-style dense pre-filtered bitmaps** (`IdPrefilter::DenseBitmap`) for selective metadata-filtered ANN, such as restricting candidates to one tenant and category. Only direct Rust callers of `IvfVectorIndex` pass the bitmap.

### Vector search endpoint {#vector-http}

For an application with a separate [IVF vector index](https://github.com/future-agi/trajectdb/blob/main/src/storage/ivf_vector.rs), callers with read access, subject to table and tenant permissions, can supply a numeric `vector` to `POST /api/v1/vectors/search` and tune `k` and `nprobe`. A caller limited to RLS tenant scopes can search only those tenants; see the [REST reference](../interfaces/http-rest-api.md). SQL filters use the permitted rows. Only direct Rust callers can pass `IdPrefilter::DenseBitmap` to `IvfVectorIndex`.

### Pure Vector ANN Query

SQL `COSINE_DISTANCE` over `spans` uses the span vector index or a scan of the filtered rows (see [Limits](#limits)). The `.tivf` engine above is reached through the vector search endpoint.

<!-- illustrative -->
```sql
SELECT
  span_id,
  name,
  output_text,
  COSINE_DISTANCE(embedding, [1, 0, 0]) AS dist
FROM spans
WHERE project_id = 'prod-assistant'
ORDER BY dist ASC
LIMIT 10;
```

---

## 2. Full-Text Search & Log Search

TrajectDB accelerates text predicates (`LIKE '%needle%'`, `ILIKE`, `POSITION`, `BM25_SCORE(...)`) using:

- **`.ctidx` Compressed Token Inverted Index** for custom tables: per-segment token postings in 128-document BP128 blocks with Block-Max WAND skip tables for exact top-K scoring ([`ct_text_index.rs`](https://github.com/future-agi/trajectdb/blob/main/src/storage/ct_text_index.rs)). It is built for `String` columns declared with a `text` or `inverted` index. Span queries such as the `BM25_SCORE` example below use the span text indexes instead (see [Index files](#files) and [Limits](#limits)).
- **SIMD Byte-Search & FST Prefilters** for substring and case-insensitive search — achieving **57 / 57 wins vs Datadog BYOC** on the SearchBench 1B shared subset (cold times exclude the per-query metadata mount; see [SearchBench](../benchmarks/searchbench.md)).

### Ranked Full-Text Search (BM25)

<!-- illustrative -->
```sql
SELECT
  span_id,
  name,
  output_text,
  BM25_SCORE('connection reset timeout upstream') AS relevance
FROM spans
ORDER BY relevance DESC
LIMIT 20;
```

### Log / Substring Analytics

<!-- illustrative -->
```sql
SELECT
  service,
  COUNT(*) AS error_hits
FROM logs
WHERE message ILIKE '%deadlock detected%'
  AND ts >= '2026-12-01 00:00:00'
GROUP BY service
ORDER BY error_hits DESC
LIMIT 20;
```

### Search a custom table {#logs}

This example requires table creation and write privileges. It uses a substring predicate on the message column.

<!-- test -->
```sql
CREATE TABLE logs (service String, message String) ENGINE = MergeTree;
INSERT INTO logs (service, message) VALUES ('worker', 'deadlock detected');
SELECT service, COUNT(*) AS error_hits FROM logs
WHERE message ILIKE '%deadlock detected%' GROUP BY service;
```

---

## 3. Hybrid Search with Reciprocal Rank Fusion (`RRF`)

Combine semantic vector recall with exact lexical BM25 precision in a single SQL query:

<!-- illustrative -->
```sql
SELECT
  span_id,
  name,
  output_text,
  RRF(
    BM25_SCORE('rate limit exceeded 429 retry'),
    COSINE_DISTANCE(embedding, [1, 0, 0])
  ) AS hybrid_score
FROM spans
WHERE status = 'ERROR'
ORDER BY hybrid_score DESC
LIMIT 15;
```

SQL vector and hybrid queries such as this one honor **Row-Level Security (RLS)**, **LWW deduplication**, **GDPR tombstones** and **unflushed memtable freshness**, so deleted or unauthorized rows are not returned. The embedded `.tivf` throughput in section 1 calls the index directly and does not exercise these checks.

---

## 4. Schema-Less JSON Shredding (100M+ Documents)

Columns declared with type `JSON` are **automatically recursively shredded** into native typed `.ctseg` subcolumns at ingest time (ints, floats, dictionary-coded strings, sparse presence bitmaps, and Bloom filters) — delivering **0.716 s Hot / 5.25 s Cold (5/5 wins)** on the official 100M Bluesky JSONBench (sum of Q1–Q5 against same-VM DuckDB 2.0.1; see [JSONBench](../benchmarks/jsonbench.md))!

<!-- illustrative -->
```sql
CREATE TABLE events_json (
  data JSON
) ENGINE = MergeTree;

-- Zero-schema NDJSON ingestion via HTTP or Rust SDK, then instant typed columnar SQL:
SELECT
  JSONExtractString(data, 'commit.collection') AS collection,
  COUNT(*) AS events,
  COUNT(DISTINCT JSONExtractString(data, 'did')) AS unique_users
FROM events_json
WHERE JSONExtractString(data, 'kind') = 'commit'
GROUP BY collection
ORDER BY events DESC
LIMIT 10;
```

### Why Shredded `.ctseg` JSON Beats Raw JSON Parsing
1. **Zero JSON parsing at query time:** Queries touching `data.commit.collection` read only that single dictionary-encoded subcolumn — skipping the rest of the document bytes.
2. **Polymorphic type safety:** Keys that change type across rows (e.g., string in one event, integer in another) are preserved losslessly without dropping rows or crashing ingest.
3. **Sparse-key Bloom filters:** Rare nested fields incur near-zero storage overhead and skip entire segments via zone maps & Bloom filters.

---

## Privileges and discovery {#discovery}

**Admin only.** The [SQL authorization check](https://github.com/future-agi/trajectdb/blob/main/src/query/executor.rs) restricts `ANALYZE TABLE`, `HYBRID SEARCH`, `RECALL MEMORY` and `ANALYZE CACHE`. The corresponding [REST routes](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs), including `POST /api/v1/search/hybrid`, `POST /api/v1/memories/recall` and the trace cache endpoint, are also restricted.

For row-level security (RLS), run a regular `SELECT` through `/api/v1/query` with the tenant's role. Use the span filters above, inspect permitted keys in `attribute_catalog` or aggregate visible rows instead of requesting global diagnostics. Confirm table access and policies on each queried table.

`GET /api/v1/autocomplete` and the [MCP](../reference/mcp.md) tool **`trajectdb_autocomplete`** accept these optional arguments. MCP clients send them under `params.arguments` in a `tools/call` request.

| Argument | Meaning |
| --- | --- |
| `prefix` | Text to match against names or terms. |
| `table` | Table to inspect, such as `spans`. |
| `column` | Column or `attributes.` followed by a key for observed values. |
| `mode` | `all` for general completion, `terms` for search terms. |
| `limit` | Integer per section. [Default 20, clamped to 1–100](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs). |

The [attribute catalog](../reference/built-in-tables.md#7-attribute_catalog) is built before `prefix` or `limit` is applied, so neither reduces the memory the catalog needs. Role-scope and catalog errors propagate to the caller. The [HTTP error mapping](https://github.com/future-agi/trajectdb/blob/main/src/error.rs) returns 429 for an exceeded memory budget and 504 for a query timeout. The MCP tool reports `result.isError` with the reason in `result.content[0].text`. Optional column descriptions and distinct-value suggestions are best effort: a failed distinct-value lookup leaves `values` empty.

## Index files and SQL definitions {#files}

| File | Format | Purpose |
| --- | --- | --- |
| `indexes/fulltext.tidx` | [`TIDX`, `TIZ2` or `TIZ3`](https://github.com/future-agi/trajectdb/blob/main/src/storage/fulltext.rs) | Persisted lexical BM25 postings. |
| `.tidx` beside a span segment | [`TIX2` or encrypted `TIXE`](https://github.com/future-agi/trajectdb/blob/main/src/storage/fst_index.rs) | Term and trigram postings associated with physical rows in that segment. |
| `.thnsw` | [HNSW graph](https://github.com/future-agi/trajectdb/blob/main/src/storage/vector.rs) | Approximate neighbor search over indexed vectors. |
| `.tivf` | [Inverted file index](https://github.com/future-agi/trajectdb/blob/main/src/storage/ivf_vector.rs) | Searches selected partitions of a prepared vector dataset. |
| `.ctidx` beside a custom-table `.ctseg` segment | [`CTIX1` or encrypted `CTIE`](https://github.com/future-agi/trajectdb/blob/main/src/storage/ct_text_index.rs) | Token postings for a custom-table `String` column declared with a `text` or `inverted` index. |

Standalone `CREATE INDEX` with methods such as `HASH` or `BTREE` records [catalog metadata](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) for `SHOW INDEXES` and `DROP INDEX`. It does **not** build a physical index or change the query plan. [Segment skip indexes](../architecture/engine-internals.md#skip-indexes) are built separately.

## Limits {#limits}

The [in-memory span indexes](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) cap BM25 at 250,000 documents and automatic HNSW sketches at 25,000 nodes. Explicit vectors bypass the sketch cap. In-memory extraction limits text to [2 KiB per field and 4 KiB per span](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs).

`WHERE MATCHES`, top-k `ORDER BY BM25_SCORE(...) ... LIMIT k` queries, the BM25 leg of `HYBRID SEARCH` (also `POST /api/v1/search/hybrid`) and the Rust `search_fulltext` call use the in-memory BM25 index only while it covers every live span in full. Otherwise they read the stored spans and evaluate the query against their untruncated text, and each query costs a full scan. The index stops covering every span when any of these happens, and stays that way until it is rebuilt:

- A span arrives after the index holds 250,000 documents.
- A span has text the index cuts, such as a text field over 2 KiB, more than one input message, or attributes beyond the per-span index limits.
- The store reopens with a non-empty persisted `indexes/fulltext.tidx`. That file does not record whether its spans were indexed in full.

Rebuilds happen, for example, on SQL `VACUUM` (unless writes keep arriving while it rebuilds) and when deleting spans, purging a trace or deleting a user's data removes rows. The rebuilt index covers every span again only if every live span fits these limits and no span segment has moved to cold object storage. A query also scans while last-write-wins read deduplication is active, or while the number of span documents in the index differs from the number of stored span rows. Top-k `ORDER BY BM25_SCORE(...) ... LIMIT k` queries scan as well while the index holds any document without an indexed span body. Such a document holds text from a media track chunk, or from a media asset, computer action or voice turn that names no span or names a span the index does not hold. The scan behind `HYBRID SEARCH` and `search_fulltext` fails with an error when it passes the store's query deadline (`max_query_ms`, `--max-query-ms`, 30,000 ms by default in both the CLI and `DbConfig::new`; no deadline when `max_query_ms` is set to `None`) or its query memory budget (`max_query_memory_bytes`, `--max-query-memory-mb`, default 256 MiB).

A media asset, computer action or voice turn can name a span ID that has no stored span. The BM25 leg of `HYBRID SEARCH` and `search_fulltext` match its text under that span ID while the index covers every span. A scan does not, because it adds only records that name no span.

[Text-only hybrid search](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) combines BM25 and HNSW ranks. Incomplete lexical coverage can trigger a full BM25 scan. The sketch leg still searches the resident graph. SQL vector ranking can scan live rows when filtering or index coverage prevents an index-only plan. [SQL fusion](https://github.com/future-agi/trajectdb/blob/main/src/storage/vector.rs) ranks every row that passes `WHERE` and row-level security, so `RRF(...)` returns the same rows and values whatever the query shape. Hybrid fusion ranks every filtered row within the query memory budget (`max_query_memory_bytes`) and fails with a budget error rather than return approximate scores.

## Not supported

A lexical sketch cannot substitute for the query embedding from a learned model. Approximate vector search cannot guarantee every nearest neighbor. Autocomplete suggestions do not establish that a query will return matching rows.
