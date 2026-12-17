# Search Algorithms, Indexing, Column Introspection & Autocomplete

TrajectDB maintains **6 built-in indexing and search engines plus catalog-only user-defined index definitions** natively inside the single Rust binary so analytical filters, exact trace lookups, full-text tool logs, vector recall, and UI autocomplete all run at millisecond speed without external Elasticsearch, Qdrant, or ClickHouse clusters.

---

## 1. Supported Index Types & Search Algorithms

| Index / Algorithm | Engine Implementation | Workload Accelerated | SQL / API Usage |
| :--- | :--- | :--- | :--- |
| **Okapi BM25 Inverted Index** | `src/storage/fulltext.rs` (`.tidx`, delta-varint postings, code/identifier-aware tokenizer, `BTreeMap` lexicon) | Full-text search across prompts, outputs, tool errors, flattened JSON paths (`path=val`), prefix & Levenshtein fuzzy search | `TEXT_SEARCH('timeout retry')`, `POST /api/v1/search/hybrid`, `GET /api/v1/autocomplete` |
| **HNSW Vector Index + 1-Bit RaBitQ + SQ8** | `src/storage/vector.rs` (`.thnsw`, multi-layer navigable small-world graph, Walsh-Hadamard 1-bit RaBitQ + SQ8 SIMD rerank) | Similarity search over user-supplied embeddings of trajectories, tool outputs, screenshots/transcripts, and cognitive memories; automatic span vectors are lexical hash sketches (capped at 25,000 in-memory nodes) | `HYBRID SEARCH '...'`, `RECALL MEMORY ...` |
| **Hybrid BM25 + HNSW (Reciprocal Rank Fusion)** | `src/engine.rs` (`k=60` RRF merge) | Best-of-both-worlds retrieval combining exact error codes/IDs with vector similarity (text-only `HYBRID SEARCH` embeds the query with a lexical hash sketch, not a learned model) | `HYBRID SEARCH 'cuda OOM tensor mismatch' LIMIT 10` |
| **Up to 2,048 Dedicated Typed Shredded Subcolumns + `TB64` Overflow** | `src/storage/attr_store.rs` (`SA02` direct-seek `ShreddedAttrBlock`, per-key Int64/Float64/Bool/Dict-String columns + `TB64` 64-way overflow tail) | Subcolumn predicate pushdown on arbitrary wide agent/BotX/FutureAGI attributes (`attributes->'key'`); a key in a `TB64` bucket also decodes its bucket-mates, and queries fall back to row decode when a segment's attribute index is incomplete, e.g. a span over 4,096 leaves (see [attribute index coverage](guides/best-practices.md#attribute-index-coverage)) | `SELECT ... FROM spans WHERE attributes->'tenant.region' = 'us-west'` |
| **Per-Segment, 8,192-Row `GranuleMark` & Row-Group Zonemaps** | `src/storage/columnar_seg.rs` (`.tseg` `GranuleMark` sparse primary-key index + coalesced `zonemap + sa02_dir + granule_marks` + disjunctive `OR`-branch pruning) | Skips 95%+ of cold segments/granules on `project_id`, `trace_id`, time range, cost, token count, and numeric shredded attributes, plus zero-I/O `project_id` tautology elimination on tenant-pure segments | Automatic on every `WHERE` predicate (`EXPLAIN` shows `segments_pruned`) |
| **2-Stage Rare-Trigram FST & Split-Block Bloom Skip Indexes** | `src/storage/{fst_index,bloom}.rs` (`TIX2`/`TIXE` FST with rare-trigram-first 2-stage probing & online dense-trigram eviction + `SBB1` 256-bit Blooms: `trace_bloom`, `user_bloom`, `project_bloom`, `trigram_bloom`, `attr_val_bloom`, `attr_trigram_bloom` up to 196k trigrams, `payload_trigram_bloom`) | `O(1)` segment skipping and sub-100 ms fleet-wide `SEARCH_TEXT`, `ANY_ATTR_CONTAINS`, `ILIKE`, and `CONTAINS` lookups across 10M+ spans | Automatic on `SEARCH_TEXT`, `ANY_ATTR_CONTAINS`, `WHERE trace_id = '...'`, `ILIKE`, and `GET /api/v1/traces/<id>/tree` |
| **User-Defined SQL Secondary Indexes** | `src/storage/relations.rs` & `src/engine.rs` (`BTREE`, `HASH`, `BLOOM`, `FULLTEXT`, `VECTOR`, `INVERTED`) | Index definitions recorded as catalog metadata on user-created SQL tables and telemetry columns; no physical index is built and query plans are unchanged | `CREATE INDEX idx_env ON spans (environment) USING HASH; SHOW INDEXES; DROP INDEX idx_env;` |

**Admin only.** `HYBRID SEARCH`, `RECALL MEMORY`, `ANALYZE TABLE` and `ANALYZE CACHE`, and the REST routes `POST /api/v1/search/hybrid` and `POST /api/v1/memories/recall`, require administrator access. Tenants under row-level security use `SELECT` through `/api/v1/query` instead. See [privileges and discovery](guides/vector-and-hybrid-search.md#discovery).

---

## 2. Understanding Columns & Live Schema Discovery

AI agent telemetry is inherently semi-structured (thousands of evolving attributes across models, MCP tools, voice pipelines, and robotics sensors). TrajectDB makes every column and dynamic attribute self-describing:

<!-- illustrative -->
```sql
-- 1. List all built-in + user-created tables and materialized views
SHOW TABLES;

-- 2. Inspect exact columns, SQL types & indexing metadata of any table
DESCRIBE spans;
DESCRIBE observations;
DESCRIBE voice_turns;

-- 3. Live schema-less attribute discovery (replaces 8 ClickHouse catalog tables!)
--    Automatically tenant-isolated under Row-Level Security (RLS) policies!
SELECT attr_key, value_type, non_null_rows, min_num, max_num
FROM attribute_catalog
ORDER BY non_null_rows DESC;

-- 4. Column cardinality, null counts & min/max profiling (ANALYZE TABLE requires an administrator)
ANALYZE TABLE spans;
SELECT table_name, column_name, row_count, null_count, distinct_count, min_val, max_val
FROM table_stats;

-- 5. Inspect query execution plan (columnar fast-path, shredded subcolumns, Bloom/zonemap pruning)
EXPLAIN SELECT attributes->'tenant.region', COUNT(*), P95(duration_ms)
FROM spans WHERE attributes->'flag.canary' = true
GROUP BY attributes->'tenant.region';
```

---

## 3. Live Autocomplete & Data Completion API

Power IDE-grade SQL editors, multi-tenant observability filter pickers, and agent search bars directly from TrajectDB — **strictly respecting RBAC `allowed_tables` and tenant RLS policies**:

### HTTP Endpoint (`GET /api/v1/autocomplete`)
<!-- illustrative -->
```bash
# 1. Suggest matching tables, columns & shredded attribute keys as the user types
curl "http://127.0.0.1:4318/api/v1/autocomplete?prefix=pro&limit=10"

# 2. Suggest distinct observed values for a column (e.g. model, tool_name, user_id, project_id)
curl "http://127.0.0.1:4318/api/v1/autocomplete?table=spans&column=model&prefix=cla&limit=10"

# 3. Suggest distinct observed values for ANY dynamic shredded attribute key
curl "http://127.0.0.1:4318/api/v1/autocomplete?table=spans&column=attributes.tenant.region&prefix=us&limit=10"

# 4. Prefix + Levenshtein fuzzy search-term completions from the BM25 lexicon
curl "http://127.0.0.1:4318/api/v1/autocomplete?mode=terms&prefix=timeot&limit=10"
```

### Native MCP Tool (`trajectdb_autocomplete`)
AI coding agents connected over `POST /mcp` can call the built-in `trajectdb_autocomplete` tool to discover live table names, attribute keys, and valid filter values before composing analytical SQL queries — eliminating hallucinated column names!
