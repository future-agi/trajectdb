# Production Best Practices

Actionable engineering guidance for **frontier AI labs** and **multi-tenant SaaS platforms** running `100,000+` customer agents on TrajectDB.

---

## 1. Designing Attributes for 100k+ Dynamic Customer Schemas

TrajectDB promotes up to **`2,048` hot scalar attribute paths per `.tseg` segment** into strongly-typed `SA02` subcolumns (`Int64`, `ALP/Chimp128 Float64`, `Bool`, `RLE Dict / FSST String`) and stripes overflow paths into **`64` BLAKE3-hashed `TB64` micro-buckets**.

### Do

- **Use canonical tenant keys at the top level:** Populate `project_id`, `org_id`, `workspace_id`, and `environment` consistently so multi-tenant flush partitioning (`blake3(project_id) % P`) co-locates each customer's spans inside dense `.tseg` segments and populates `project_bloom` and `attr_val_bloom` (`99%+` segment pruning!).
- **Keep keys semantic and dot-namespaced:** Prefer flat, stable paths such as `customer.tier`, `llm.temperature`, `billing.plan`, `repo.name`, `robot.gripper_pos`. Consistent scalar types per key unlock ALP/Chimp128 float compression and typed SIMD range predicates.
- **Keep payload blobs out of `attributes`:** Put large conversation histories in `input_messages` (interned automatically by the BLAKE3 Merkle-DAG!), raw model text in `output_text`, and images/audio in `POST /api/v1/media` (referenced by `blob_hash`).

### Avoid

- **Do not embed UUIDs or timestamps inside attribute *key names*** (e.g., `attributes["req_" + uuid] = "ok"`). Dynamic keys exhaust the 2,048 hot `SA02` slots and push real keys into the `TB64` tail. Store variable IDs as **values** (`attributes["request.id"] = uuid`).
- **Stay well below hard DoS guardrails:** TrajectDB enforces `MAX_ATTR_NESTING_DEPTH = 16` and `MAX_ATTR_KEYS_PER_SPAN = 4096` per span to protect clusters from hostile customer payloads.
- **Avoid mixed scalar + nested object values under the exact same key:** Non-empty nested JSON objects mark their parent prefix in `unindexed_attr_val_keys` to preserve Bloom soundness (disabling `attr_val_bloom` pruning for that specific parent key while leaving scalar sibling keys fast).

---

## 2. Multi-Tenant Security: RBAC, RLS & Write Idempotency

### Least-Privilege Tenant Isolation Checklist

1. **Always bind explicit `allowed_tables` per role:** Non-superuser roles without explicit `GRANT SELECT ON <table>` receive HTTP `403 Forbidden` across `/api/v1/query`, `/api/v1/cluster`, `/api/v1/failures/cluster`, `/api/v1/autocomplete`, `/api/v1/attributes/values`, and `/api/v1/annotations`.
2. **Attach RLS policies on tenant keys (`project_id`, `org_id`, `workspace_id`, `environment`):**
   - `project_id` / `org_id` / `workspace_id` RLS predicates prune segments in `O(1)` via `project_bloom`.
   - `environment` RLS predicates prune via `attr_val_bloom` (`may_match_attr_value`).
   - RLS predicates are enforced uniformly on SQL queries, columnar `traces`/`users`/`conversations` rollups, entity clustering (`CLUSTER ...`), `/api/v1/autocomplete`, and `GET /api/v1/annotations` (with anti-starvation pushdown verified up to 50,050+ spans!).
3. **Zero Cross-Tenant Score & Annotation Leakage:**
   - `POST /api/v1/annotations` enforces `authorize_annotation_write`: non-admin roles receive HTTP `403` if the target `trace_id` belongs to another tenant, spans mixed tenants, or does not exist in the caller's RLS scope.
   - Eval scores in mixed-tenant segments are strictly filtered against tenant-authorized traces.
4. **Always send `Idempotency-Key` on mutating `POST` requests:**
   - TrajectDB deduplicates retries across `/v1/traces`, `/api/v1/spans`, `/api/v1/spans/batch`, `/api/v1/scores`, `/api/v1/annotations`, `/api/v1/memories`, `/api/v1/media`, `/api/v1/computer-use`, `/api/v1/voice/*`, `/api/v1/robotics/*`, and `/api/v1/rl/signals`.
   - The Python, TypeScript, and Go SDKs generate deterministic per-operation `Idempotency-Key` headers automatically on every retry.
5. **Isolate TLS Certificate Authorities in Production:** Keep separate CAs/secrets for Public Coordinator Ingress (`tls.existingSecret`), Internal Shard Mesh (`meshTls.existingSecret`), and the 3-Node Raft Control Plane (`raft.tls.existingSecret` + `raft.tls.clientSecret`) so a compromised coordinator cannot forge Raft peer votes.

---

## 3. Query Performance Patterns

### Maximizing 95%–99.7% Skip-Index Pruning

| Query Pattern | Fast Path & Skip Index | Real 5M-Span / Real-World P50 |
| :--- | :--- | :--- |
| `ORDER BY start_ns DESC LIMIT 50` | Segment-Order Top-K + ZoneMap early stop (`99.7%` pruned) | **`0.67 ms`** |
| `WHERE attributes->'k' = 'v'` | `attr_val_bloom` + direct-seek `SA02` (`99.7%` pruned) | **`0.62 ms`** |
| `WHERE attributes->'k' ILIKE '%needle%'` | `attr_trigram_bloom` (`99.7%` pruned) | **`0.77 ms`** |
| `WHERE user_id = '...'` / `name ILIKE '%...'` | `user_bloom` (`95.5%`) / `trigram_bloom` (`99.7%`) | **`0.58–0.77 ms`** |
| `WHERE CONTAINS(output_text, 'needle')` | `.tidx` FST + `payload_trigram_bloom` (`83.3%–94.4%` pruned on DROID) | **`2.28–2.81 ms`** |
| `WHERE name ~* '^prefix_literal'` | Thompson NFA + AST literal trigram pushdown (`99.7%` pruned) | **`0.24–7.38 ms`** |

### `CONTAINS(output_text, ...)` vs. `SEARCH_TEXT(...)`

- **Prefer `CONTAINS(output_text, 'needle')`** (or `ILIKE` on a specific column) whenever you know which text field holds the needle: it prunes segments in `O(1)` using `.tidx` FST + `payload_trigram_bloom` (verified `94.4%` pruning on 321K DROID frames!).
- **Use `SEARCH_TEXT('needle')`** when you genuinely need an unparsed full-row search across all text fields, tool args/results, and Merkle-hydrated `input_messages`. `SEARCH_TEXT` pushes down into the `.tidx` (`TIX2`) FST inverted index, evaluates cheap non-payload `AND` predicates **before** Merkle hydration, and immediately releases memory (`qctx.release_memory`) for dropped/non-matching spans so even unfiltered full-corpus `SEARCH_TEXT` stays cleanly within `max_query_memory_bytes` — though adding a tenant, time window, `trace_id`, or `LIMIT` still minimizes total scan latency!

### Columnar Rollups (`traces`, `users`, `conversations`)

- Querying `traces`, `users`, or `conversations` (`sessions`) executes a lock-free columnar entity rollup directly over projected `.tseg` columns — **completely skipping `EvalLsmStore` when your query does not reference `avg_score`, `pass_rate`, or `scores.<name>`**!
- Only project `scores.<name>` / `avg_score` when needed for eval dashboards.

### `WIDTH_BUCKET` Acceleration & Pagination

- **Both core columns (`duration_ms`, `cost_usd`, `input_tokens`, `step_index`) AND shredded numeric attributes (`WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 20)`)** hit the vectorized L1 flat-array fast path (`VecGroupKeySpec::WidthBucket` / `WidthBucketAttr`), including negative constant bounds!
- **Prefer keyset pagination** (`WHERE start_ns < <last_start_ns> ORDER BY start_ns DESC LIMIT 50`) over deep `OFFSET 10000` for UI infinite scroll and bulk exports (`O(1)` segment skip vs `O(offset + limit)` Top-K heap).
- Always inspect slow queries with `EXPLAIN ANALYZE <SQL>` to verify `segments_pruned`, `fast_path`, and memory usage.

---

## 4. Evaluations, Human Annotations & Clustering Workflows

1. **Log Automated Evals via `POST /api/v1/scores`:** Late-arriving LLM-as-a-Judge, rule, unit-test, and RLVR scores write directly into TrajectDB's mutable LWW `EvalLsmStore` (`.tsst`) — **zero ClickHouse `ReplacingMergeTree FINAL` stalls** and zero immutable `.tseg` rewrites!
2. **Collect Human Labels via `POST /api/v1/annotations` & `GET /api/v1/annotations`:**
   ```bash
   curl -s -X POST http://127.0.0.1:4318/api/v1/annotations \
     -H 'Authorization: Bearer <tenant-write-key>' \
     -H 'Idempotency-Key: ann-001' \
     -H 'Content-Type: application/json' \
     -d '{
       "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
       "name": "human_correctness",
       "value_num": 1.0,
       "pass": true,
       "annotator": "qa_reviewer_12",
       "rationale": "Accurate SQL generation and clean tool error recovery."
     }'
   ```
3. **Discover Systemic Failure Modes with `CLUSTER`:** Run `CLUSTER FAILURES K = 6 WHERE project_id = 'acme_prod'` (or `POST /api/v1/cluster` on `spans`/`traces`/`users`/`sessions`) nightly to surface top regression clusters, then feed low-scoring vs. high-scoring trajectories straight into `MINE DPO PAIRS` or `MINE GRPO GROUPS` and export to Arrow Flight / Parquet / Iceberg v2.

---

## 5. Memory, Disk, Compaction & S3 Cost Optimization (`TB → PB → ZB`)

| Layer | Production Knob | Best Practice |
| :--- | :--- | :--- |
| **Ingest Batching** | `POST /api/v1/spans/batch` | Batch **500–5,000 spans per HTTP request** (up to `10,000` max) using persistent HTTP/1.1 Keep-Alive pools to maximize Leader-Follower WAL Group Commit coalescing (`60k–100k spans/s`). |
| **WAL & PITR Retention** | `data_dir/wal_archive/` | Monitor `wal_archive/` size alongside `.tseg` segments; archive/backup snapshots regularly and configure retention policies (`POST /api/v1/admin/retention`) so archived WALs do not grow unbounded on local NVMe. |
| **Per-Query Memory Guard** | `--max-query-memory-mb` / `--max-query-ms` | Set explicit ceilings (`1024 MiB`, `30000 ms` in Helm `values.yaml`) so a single hostile ad-hoc regex or unbounded scan returns a clean error instead of OOM-killing a shared shard. |
| **Block Cache vs. RAM** | `--block-cache-mb` | Size `LruBlockCache` to `25%–40%` of container memory (e.g., `4096 MiB` on a `16 GiB` shard pod), leaving headroom for the 256 MiB CLOCK-LRU column pool, OS page cache, and active query workspaces. |
| **Stateless S3 Compaction** | `trajectdb compactor` + `trajectdb gc` | Run dedicated stateless compactor replicas (`--interval-secs 30`) with `--gc-grace-secs 3600 --keep-manifests 32` so shards never stall ingest on compaction while S3 manifests stay compact and reader-safe. |
| **Cold Archival Tiering** | `MaxRatio` profile + `ARCHIVE TO TAPE` | Use `Balanced` for hot/warm `.tseg` segments, `MaxRatio` (`LzRans` + `BwtMtfRleRans` + `DeltaRans`) for cold compaction, and `.ttape` WORM archival on S3 Glacier Deep Archive for multi-year compliance logs. |
