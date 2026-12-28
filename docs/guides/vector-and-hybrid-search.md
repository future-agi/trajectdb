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

Each response names the index that answered, in `index` and in `index_used`: `ivf` when the IVF index answered, and `hnsw` when no IVF index is attached and the in-memory HNSW span index answered instead. `degraded_reason` is `rows_unreadable` when one or more candidate rows or multimodal records could not be read, cold/remote storage is not attached, or the check ran out of time; replacements can then be missing, and hits can be shown whose row no longer exists (replacing any other reason); otherwise it explains an HNSW answer (`ivf_not_attached`, `ivf_remote_detached_after_exclusions` or `ivf_dropped_after_corruption`) or a local IVF index whose masked vectors exceed 20% of it (`ivf_needs_rebuild`), and is `null` otherwise. Deletes, purges, retention expiry and `VACUUM` check the masks of a local index against its file and unmask the ids it does not hold, so ids that were never in the index stop counting at the next check. A remote index never reports `ivf_needs_rebuild`, because its masks are not checked against the file. Send `"require_index": "ivf"` to receive HTTP 503 instead of an HNSW answer. In `--stateless-s3` mode with no IVF index attached, `POST /api/v1/vectors/search` always returns HTTP 503 (`ivf_not_attached`) even without `require_index`, after RBAC, RLS and tenant checks (which still return HTTP 403 first), rather than falling back to an empty in-memory HNSW index or scanning the object store; SQL `COSINE_DISTANCE` remains available for exact scans. To serve vector search on a stateless node, attach an IVF index with `POST /api/v1/vectors/build` (or `TrajectDb::build_ivf_vector_index` / attaching a `.tivf` object). Because stateless mode uses a fresh scratch directory per process and `/api/v1/vectors/build` builds from caller-supplied items, the index must be rebuilt or re-attached after a restart. In a cluster, upgrade the coordinators before clients send `require_index`: an older coordinator forwards the field to the shards, and treats a shard's 503 as a draining replica. A coordinator reports `index_used` as `mixed` when its shards named different indexes, and otherwise as `unknown` when a shard named none: a shard on an earlier release does not report the field and may have answered from either index. Each HNSW answer is counted in the `trajectdb_vector_index_fallback_total` metric. The detach and corruption reasons are kept in memory, so after a restart a node without an attached IVF index reports `ivf_not_attached`. The Rust call `TrajectDb::search_vector_index` returns the same information, and `TrajectDb::search_vector_ivf_reporting_index` returns the index name. The C call `trajectdb_vector_search_json` returns the same fields, and with `require_index` it returns an error instead of an HNSW answer.

A remote `.tivf` attached from object storage cannot be compacted locally. When a delete, purge, retention expiry, or (when all span segment files are local) `VACUUM` must exclude vectors from it, the node detaches it and logs a warning, `trajectdb_ivf_index_attached` drops to `0`, and searches answer from HNSW with `ivf_remote_detached_after_exclusions`. When span segments lie in an object-store bucket (mounted cold-remote or detached pending cold segments), `VACUUM` leaves a remote `.tivf` attached and masked. To restore IVF answers, build a new index with `TrajectDb::build_ivf_vector_index` or `POST /api/v1/vectors/build`, or attach an object built after the deletes. The detached object still holds the deleted vectors. Attaching it again is safe only when every delete since it was built was made on this release while the descriptor described below or `ivf_exclusions_remote.bin` existed: the node journals those deletes and masks them when the object is attached again. Deletes made while an earlier release ran are not journaled, so after them build a new index instead, or search can return the deleted vectors. A local `.tivf` is compacted instead. Search skips deleted and replaced vectors and widens its probes until it finds `k` live vectors or has probed every partition.

A span that was deleted and then sent again stays in vector search also when its file lies only in the bucket. For IVF this holds for indexes built on this release; for an older index, run `VACUUM` once. Vectors that no `FLUSH` has saved yet can be missing after a crash on a server that keeps its files only in the bucket; `FLUSH` saves the index. The same crash can bring back the old vector of a span that was updated after the last `FLUSH`: a search with that vector then finds the living span until the span is sent again with a vector.

On a writable store, the attach and every later delete, purge and last-write-wins update record the excluded IDs in `ivf_exclusions_remote.bin`. Once the base `.bin` exceeds 1 KiB, new exclusions append incremental CRC32C-checked delta frames to `ivf_exclusions_remote.log` in O(batch) I/O and compact back into a deduplicated `ivf_exclusions_remote.bin` snapshot once the `.log` reaches `max(64 KiB, bin_bytes)` (giving O(1) amortized write cost per exclusion, though entries in `ivf_exclusions_remote.bin` are never pruned without a local `.tivf` and stay proportional to unique excluded IDs). Attaching a remote `.tivf` masks every ID listed there, also after a restart and when a local `vectors.tivf` was built, compacted or removed meanwhile.

Attaching a remote `.tivf` with `TrajectDb::attach_remote_ivf_vector_index` on a writer first saves a descriptor of it in `indexes/remote_tivf.json` (object key, size and dimension). While the descriptor exists without a local `.tivf`, the node appends incremental exclusions to `ivf_exclusions.log` (compacting into `ivf_exclusions.bin` at `max(64 KiB, bin_bytes)`), also after a restart and before the index is attached again, and attaching the index again masks those vectors. When the node opens, it also journals the deletes and superseding updates it replays from the write-ahead log, in case it stopped between a write and its journal entry. The node does not attach the index again by itself when it opens: attach it again with its object store. Building a local `.tivf` removes the descriptor. Earlier releases ignore the descriptor.

A node that will not attach a remote index again can call `TrajectDb::forget_remote_ivf_vector_index`: it detaches the remote index and removes `ivf_exclusions.bin`/`.log`, `indexes/ivf_delta.bin`, and then the descriptor, after which writes stop journaling in `ivf_exclusions.bin`. It keeps `ivf_exclusions_remote.bin`, and writes keep appending to that file while it exists. While a local `.tivf` exists, the call removes only the descriptor and keeps the journal the local file needs.

Explicit span embeddings up to `65,536` dimensions across up to `64` distinct non-default explicit dimensions per store are indexed via a single unified path (covering local ingest, replicated WAL apply, PITR, and reopen) into the primary HNSW graph (when matching `vector_dim`, default 128) or into persisted per-dimension HNSW partitions (`indexes/vectors_d{dim}.thnsw`, automatically backfilled on the first writable open of a pre-partition store); REST vector searches for dimensions exceeding those limits return HTTP 400 rather than empty HTTP 200 results, including across restarts and maintenance rebuilds (see [Limits](../reference/limits.md)). A `.tivf` index holds the vectors it was built from; ordinary brand-new spans written after a local or detached remote `.tivf` build are kept out of `ivf_delta` when live-segment probing confirms the span ID is absent (for local segments and verified remote segments), whereas cold remote segments with Bloom hits or pending legacy CRC verification conservatively treat probed IDs as potentially live so no LWW update is missed (bounded by the 50,000-entry cap with automatic HNSW fallback). When a local or remote `.tivf` index is active (or while a remote descriptor is persisted), updates, replacements, and post-purge trace-reuse spans carrying explicit embeddings of the `.tivf` width are tracked in `ivf_delta` (up to 50,000 live spans) and persisted in `indexes/ivf_delta.bin` on explicit, auto, and background flushes (and folded from WAL on open, including unflushed updates across open-time local `.tivf` compaction) bound to the local `.tivf` fingerprint or remote descriptor, while exact vectors come directly from `vectors.thnsw` or `vectors_d{dim}.thnsw` (surviving restarts, local `.tivf` compaction, and remote detach/reattach without scanning historical segments on open, and restoring excluded live spans from local storage when needed). With a `tenant_id`, delta entries are pre-filtered via fixed-size 64-bit `tenant_hash_u64` hashes (at most 5 hashes / 48 bytes inline per entry, ~2.4 MiB max at the 50,000-entry cap) before ranking and cutting top-`k`. If live delta updates exceed 50,000, the index is marked stale (`ivf_needs_rebuild`), a warning is logged (both at runtime and on open), and searches fall back to HNSW (RaBitQ shortlist with exact rerank for cosine width `>= 32`, exact scan up to 32,768 nodes for width `< 32`, and approximate HNSW above 32,768 nodes) instead of silently dropping updates. Erased spans and purged traces are removed from HNSW partitions and `ivf_delta` so erased vectors never resurface, while new spans reusing a purged trace remain searchable. SQL vector queries score spans outside `.tivf` coverage directly.

### Pure Vector ANN Query

SQL `COSINE_DISTANCE` over `spans` uses the span vector index or a scan of the filtered rows (see [Limits](#limits)). Across a multi-shard cluster, a SQL vector search succeeds when at least one shard has embeddings matching the query width, though `EXPLAIN ANALYZE` of a `UNION` whose branches query different vector widths still returns HTTP 400 when each shard lacks one of those widths. The `.tivf` engine above is reached through the vector search endpoint.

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
- **SIMD Byte-Search & FST Prefilters** for substring and case-insensitive search — achieving **57 / 57 wins vs Datadog BYOC** on the SearchBench 1B shared subset (historical run from an unrecorded earlier commit, not re-measured; cold times exclude the per-query metadata mount; see [SearchBench](../benchmarks/searchbench.md)).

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

### Search a custom table {#logs}

This example requires table creation and write privileges. It uses a substring predicate on the message column.

<!-- test -->
```sql
CREATE TABLE logs (ts DateTime, service String, message String) ENGINE = MergeTree;
INSERT INTO logs (ts, service, message) VALUES ('2026-12-02 00:00:00', 'worker', 'deadlock detected');
SELECT service, COUNT(*) AS error_hits FROM logs
WHERE message ILIKE '%deadlock detected%' GROUP BY service;
```

### Log / Substring Analytics

Uses the `logs` table created in [Search a custom table](#logs).

<!-- test -->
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

Columns declared with type `JSON` are **automatically recursively shredded** into native typed `.ctseg` subcolumns at ingest time (ints, floats, dictionary-coded strings, sparse presence bitmaps, and Bloom filters) — delivering **0.716 s Hot / 5.25 s Cold (5/5 wins)** on the official 100M Bluesky JSONBench (sum of Q1–Q5 against same-VM DuckDB 2.0.1; see [JSONBench](../benchmarks/jsonbench.md)).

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

A media asset, computer action or voice turn can name a span ID that has no stored span. The BM25 leg of `HYBRID SEARCH` and `search_fulltext` match its text under that span ID, both while the index covers every span and when they scan. SQL `WHERE MATCHES` also matches that text, and the text of media assets, computer actions and voice turns that name no span ID and of media track chunk transcripts, both while the index covers every span and when it scans. No stored span has those IDs, so a `spans` row never matches through that text, but a row without a `span_id`, such as a `traces` row, matches when its trace holds matching text. `ORDER BY BM25_SCORE(...)` returns span rows only, so that text never produces a row there, and its scan leaves the text out of the corpus statistics.

[Text-only hybrid search](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) combines BM25 and HNSW ranks. Incomplete lexical coverage can trigger a full BM25 scan. The sketch leg still searches the resident graph. SQL vector ranking can scan live rows when filtering or index coverage prevents an index-only plan. [SQL fusion](https://github.com/future-agi/trajectdb/blob/main/src/storage/vector.rs) ranks every row that passes `WHERE` and row-level security, so `RRF(...)` returns the same rows and values whatever the query shape. Hybrid fusion ranks every filtered row within the query memory budget (`max_query_memory_bytes`) and fails with a budget error rather than return approximate scores.

[SQL `RRF(...)` top-k](https://github.com/future-agi/trajectdb/blob/main/src/query/executor/vector_topk.rs) does not hold every filtered row of both legs. Each leg keeps a window of its best `W` distinct spans, with `W = ceil((wb + wv) / max(wb, wv) × (c + n)) − c + 1` and at least `n + 1`, where `c` is the RRF constant (60 by default), `wb` and `wv` are the leg weights and `n` is `OFFSET + LIMIT`. That is 81 spans per leg for the defaults and `LIMIT 10`. A span outside both windows scores below the `n`-th best window span, so it cannot be returned. When a window span is outside the other leg's window and that leg has more spans than its window, a second read of the same rows counts the distinct spans ranked ahead of it in that leg. A span stored in more than one row counts once, as in full fusion. The returned rows, scores and `BM25_SCORE` values are the same as fusing every filtered row. Memory is the two windows plus one entry for each distinct span ranked between a window's last span and the lowest-ranked window span that needs a count. That entry count grows with the number of spans: when the two legs rank spans in unrelated orders, a window span usually ranks near the end of the other leg, so the entries cover most of that leg: most of the embedded spans for the vector leg, or most of the spans that match the BM25 query for the BM25 leg. Each entry is charged 96 bytes, about a fifth of the charge for one leg's hit when every filtered row is fused. Under last-write-wins read deduplication, the per-key winner map still grows with the number of keys. The second read scans the rows again, so such a query reads its spans one more time.

The query fuses every filtered row instead, as described above, when:

- that fits easily in the query memory budget: the stored rows (every segment row and memtable span, before `WHERE`) times about 0.9 KiB is at most half of the budget the query has left, or the query has no memory budget. One read of the full legs then costs less than the second read the windows can need;
- both weights are 0, or the window would exceed 65,536 spans;
- `WHERE` calls a volatile function such as `rand()`, which could pass different rows on the second read;
- it runs while a replicated log entry is applied;
- the windows cannot prove the top `n`. For example, with one weight 0 and fewer than `n` spans in the other leg, spans with score 0 fill the remaining rows in span ID order. The same happens when a span has several stored rows and the second read finds a value in a leg that the first read did not record for that span.

In-memory vector and hybrid search verify that each returned hit still has a live span row or multimodal record, with these known limits:

- Text-only hybrid search (`HYBRID SEARCH` / `POST /api/v1/search/hybrid`) examines only the `3 × limit` nearest vectors (at least 20) from the in-memory graph before checking live rows.
- Without `tenant_id`, a span whose row no longer exists is still shown if its `span_id` is also the `span_id` of a living multimodal record in the same trace. With `tenant_id`, a record that names a span is found only through that span's row; a voice turn or chunk that names no span is found by its own tags.
- A media track that was removed and created again under the same `track_id` can still show hits for earlier chunks with the same chunk numbers.
- Media chunks inserted through the Rust API with gaps in their chunk numbers can be hidden because chunk liveness checks advance sequentially in steps of 1,000 and stop at the first missing boundary.
- After a start, after a media track was deleted, and on a read-only replica after new files arrived, the first searches build an index of all media tracks. With many uploaded record files or very many tracks this can take longer than the limit (`min(5 s, max_query_ms)`). Until it is built, a search can take that long and can show hits whose row no longer exists; it reports `rows_unreadable`.
- Hybrid search has no such field. It leaves out a voice turn, media asset, action or chunk whose record file cannot be read, and does not say so. If a span file among the first `limit` entries cannot be read, the request fails.

## Not supported

A lexical sketch cannot substitute for the query embedding from a learned model. Approximate vector search cannot guarantee every nearest neighbor. Autocomplete suggestions do not establish that a query will return matching rows.
