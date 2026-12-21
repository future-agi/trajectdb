# Usage guidelines

Actionable engineering guidance for **frontier AI labs** and **multi-tenant SaaS platforms** running `100,000+` customer agents on TrajectDB.

---

## 1. Designing Attributes for 100k+ Dynamic Customer Schemas

TrajectDB promotes up to **`2,048` hot scalar attribute paths per `.tseg` segment** into strongly-typed `SA02` subcolumns (`Int64`, `ALP/Chimp128 Float64`, `Bool`, `RLE Dict / FSST String`) and stripes overflow paths into **`64` BLAKE3-hashed `TB64` micro-buckets**. Queries on an overflow path can decode other keys in the same bucket.

### Do

- **Use canonical tenant keys at the top level:** Populate `project_id`, `org_id`, `workspace_id`, and `environment` consistently so tenant-partitioned compaction co-locates each customer's spans inside dense `.tseg` segments and populates `project_bloom` and `attr_val_bloom` for segment pruning. Include the tenant scope when comparing records.
- **Keep keys semantic and dot-namespaced:** Prefer flat, stable paths such as `customer.tier`, `llm.temperature`, `billing.plan`, `repo.name`, `robot.gripper_pos`. Consistent scalar types per key unlock ALP/Chimp128 float compression and typed SIMD range predicates. Document units.
- **Keep payload blobs out of `attributes`:** Put large conversation histories in `input_messages` (interned automatically by the BLAKE3 Merkle-DAG), raw model text in `output_text`, and images/audio in `POST /api/v1/media` (referenced by `blob_hash`).

### Avoid

- **Do not embed UUIDs or timestamps inside attribute *key names*** (e.g., `attributes["req_" + uuid] = "ok"`). Dynamic keys exhaust the 2,048 hot `SA02` slots and push real keys into the `TB64` tail. Store variable IDs as **values** (`attributes["request.id"] = uuid`).
- **Stay well below hard DoS guardrails:** To protect clusters from hostile customer payloads, the attribute index covers at most `MAX_ATTR_KEYS_PER_SPAN = 4096` leaves per span and `MAX_ATTR_NESTING_DEPTH = 16` nesting levels. These limits do not reject the span: keys past the leaf budget are stored but not indexed, and an object nested deeper than 16 levels is indexed as one canonical JSON string. See [what happens past the leaf budget](#attribute-index-coverage) below.
- **Avoid mixed scalar + nested object values under the exact same key:** Non-empty nested JSON objects mark their parent prefix in `unindexed_attr_val_keys` to preserve Bloom soundness (disabling `attr_val_bloom` pruning for that specific parent key while leaving scalar sibling keys fast). Choose one representation per path. A literal `http.method` takes precedence over the `method` field inside a nested `http` object. Mixed scalar types at one path can go into the JSON overflow data. Older segments can require reading original values until compaction.

A boolean literal matches native booleans or ASCII case-insensitive boolean text. The `!=` operator matches other present values. Neither test selects missing or null attributes.

### Attribute Index Coverage {#attribute-index-coverage}

The [attribute index](https://github.com/future-agi/trajectdb/blob/main/src/storage/attr_store.rs) indexes up to 4,096 leaves per span and traverses up to 16 levels. A segment has an incomplete attribute index when it holds a span over the leaf budget, or when it is an older segment written with neither a value Bloom filter nor coverage information. On an incomplete segment, each attribute read decodes all of that segment's original span rows. Other segments are read as they would be without the incomplete one, so one wide span does not by itself take span queries off the columnar fast path. Some accelerated joins on `spans` that filter on or return attributes still use their general path for the whole query when any segment they scan is incomplete. When compaction rewrites an older segment, the new segment records coverage and is complete again unless one of its spans exceeds the leaf budget. A span over the budget keeps its segment incomplete, including after compaction, so keep spans under 4,096 attribute leaves.

---

## 2. Multi-Tenant Security: RBAC, RLS & Write Idempotency

### Least-Privilege Tenant Isolation Checklist

1. **Always bind explicit `allowed_tables` per role:** A non-superuser role reads only the tables granted to it with `GRANT SELECT ON <table>`. Without the grant, each endpoint answers as follows:
   - `/api/v1/query` returns HTTP `403 Forbidden`.
   - `/api/v1/cluster`, `/api/v1/failures/cluster` and `/api/v1/attributes/values` return `403` without a grant on `spans`. `/api/v1/cluster` with a `traces`, `users` or `conversations` entity also needs a grant on that table.
   - `/api/v1/autocomplete` returns `200` and leaves out the tables and columns the role cannot read.
   - `GET /api/v1/annotations` returns `400` with a `permission denied for role '<role>'` error.
2. **Attach RLS policies on tenant keys (`project_id`, `org_id`, `workspace_id`, `environment`):**
   - `project_id` / `org_id` / `workspace_id` RLS predicates prune segments in `O(1)` via `project_bloom`.
   - `environment` RLS predicates prune via `attr_val_bloom` (`may_match_attr_value`).
   - RLS predicates are enforced uniformly on SQL queries, columnar `traces`/`users`/`conversations` rollups, entity clustering (`CLUSTER ...`), `/api/v1/autocomplete`, and `GET /api/v1/annotations` (with anti-starvation pushdown verified up to 50,050+ spans).
3. **Zero Cross-Tenant Score & Annotation Leakage:**
   - `POST /api/v1/annotations` enforces `authorize_annotation_write`: non-admin roles receive HTTP `403` if the target `trace_id` belongs to another tenant, spans mixed tenants, or does not exist in the caller's RLS scope.
   - Eval scores in mixed-tenant segments are strictly filtered against tenant-authorized traces.
4. **Always send `Idempotency-Key` on mutating `POST` requests:**
   - TrajectDB deduplicates retries across `/v1/traces`, `/api/v1/spans`, `/api/v1/spans/batch`, `/api/v1/scores`, `/api/v1/annotations`, `/api/v1/memories`, `/api/v1/media`, `/api/v1/computer-use`, `/api/v1/voice/*`, `/api/v1/robotics/*`, and `/api/v1/rl/signals`.
   - The Python, TypeScript, and Go SDKs generate deterministic per-operation `Idempotency-Key` headers automatically on every retry.
   - Reuse a key only for retries of the same operation. The receipt cache is process-local and bounded. Restarts, expiry, replica changes and eviction can cause a write to repeat. Use stable record IDs and reconcile ambiguous responses.
5. **Isolate TLS Certificate Authorities in Production:** Keep separate CAs/secrets for Public Coordinator Ingress (`tls.existingSecret`), Internal Shard Mesh (`meshTls.existingSecret`), and the 3-Node Raft Control Plane (`raft.tls.existingSecret` + `raft.tls.clientSecret`) so a compromised coordinator cannot forge Raft peer votes.

Test read, write, annotation and aggregate behavior with separate synthetic tenants. In particular, check who can attach an annotation to a trace and which traces and scores appear in rollups. Check result isolation again after schema changes.

### Stable Identifiers

Use a consistent `project_id`, `org_id` and `workspace_id` across writers. Preserve raw trace and span IDs across retries. For custom tables, use a stable `ORDER BY` key. On a `ReplacingMergeTree` table, changing that key changes the row identity. Use an explicit increasing version and query the live view with `FINAL`. Decide how late events and duplicate IDs should resolve before enabling dual-write.

---

## 3. Query Performance Patterns

### Maximizing Skip-Index Pruning

| Query Pattern | Fast Path & Skip Index |
| :--- | :--- |
| `ORDER BY start_ns DESC LIMIT 50` | Segment-Order Top-K + ZoneMap early stop |
| `WHERE attributes->'k' = 'v'` | `attr_val_bloom` + direct-seek `SA02` |
| `WHERE attributes->'k' ILIKE '%needle%'` | `attr_trigram_bloom` |
| `WHERE user_id = '...'` / `name ILIKE '%...'` | `user_bloom` / `trigram_bloom` |
| `WHERE CONTAINS(output_text, 'needle')` | `.tidx` FST + `payload_trigram_bloom` |
| `WHERE name ~* '^prefix_literal'` | Thompson NFA + AST literal trigram pushdown |

Keep highly selective predicates on explicit columns. Measure pruning and latency on your own data: see [search](vector-and-hybrid-search.md) and [tuning after migration](../operations/clickhouse-tuning.md).

### `CONTAINS(output_text, ...)` vs. `SEARCH_TEXT(...)`

- **Prefer `CONTAINS(output_text, 'needle')`** (or `ILIKE` on a specific column) whenever you know which text field holds the needle: it prunes segments in `O(1)` using `.tidx` FST + `payload_trigram_bloom`.
- **Use `SEARCH_TEXT('needle')`** when you genuinely need an unparsed full-row search across all text fields, tool args/results, and Merkle-hydrated `input_messages`. `SEARCH_TEXT` pushes down into the `.tidx` (`TIX2`) FST inverted index, evaluates cheap non-payload `AND` predicates **before** Merkle hydration, and immediately releases memory (`qctx.release_memory`) for dropped/non-matching spans so even unfiltered full-corpus `SEARCH_TEXT` stays cleanly within `max_query_memory_bytes` — though adding a tenant, time window, `trace_id`, or `LIMIT` still minimizes total scan latency.

### Columnar Rollups (`traces`, `users`, `conversations`)

- Querying `traces`, `users`, or `conversations` (`sessions`) executes a lock-free columnar entity rollup directly over projected `.tseg` columns — **completely skipping `EvalLsmStore` when your query does not reference `avg_score`, `pass_rate`, or `scores.<name>`**.
- Only project `scores.<name>` / `avg_score` when needed for eval dashboards.

### `WIDTH_BUCKET` Acceleration & Pagination

- **Both core columns (`duration_ms`, `cost_usd`, `input_tokens`, `step_index`) AND shredded numeric attributes (`WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 20)`)** hit the vectorized L1 flat-array fast path (`VecGroupKeySpec::WidthBucket` / `WidthBucketAttr`), including negative constant bounds.
- **Prefer keyset pagination** (`WHERE start_ns < <last_start_ns> ORDER BY start_ns DESC LIMIT 50`) over deep `OFFSET 10000` for UI infinite scroll and bulk exports (`O(1)` segment skip vs `O(offset + limit)` Top-K heap). Add a deterministic tie-breaker such as `span_id` and `trace_id`: a timestamp alone can skip rows sharing the last timestamp of a page.
- Always inspect slow queries with `EXPLAIN ANALYZE <SQL>` to verify `segments_pruned`, `fast_path`, and memory usage. Compare cached and uncached latency, rows read, memory use and segments pruned on staging with representative values.

---

## 4. Evaluations, Human Annotations & Clustering Workflows

1. **Log Automated Evals via `POST /api/v1/scores`:** Late-arriving LLM-as-a-Judge, rule, unit-test, and RLVR scores write directly into TrajectDB's mutable LWW `EvalLsmStore` (`.tsst`) — **zero ClickHouse `ReplacingMergeTree FINAL` stalls** and zero immutable `.tseg` rewrites.
2. **Collect Human Labels via `POST /api/v1/annotations` & `GET /api/v1/annotations`:**
   <!-- illustrative -->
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

## 5. Memory, Disk, Compaction & S3 Cost Optimization

| Layer | Production Knob | Best Practice |
| :--- | :--- | :--- |
| **Ingest Batching** | `POST /api/v1/spans/batch` | Batch **500–5,000 spans per HTTP request** (up to `10,000` max) using persistent HTTP/1.1 Keep-Alive pools to maximize Leader-Follower WAL Group Commit coalescing. |
| **WAL & PITR Retention** | `data_dir/wal_archive/` | Monitor `wal_archive/` size alongside `.tseg` segments and archive/backup snapshots regularly. Archived WAL pruning is set by `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` and `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS` (default 512 MiB or 4,096 segments), not by segment retention policies. Measure retained backup and WAL bytes separately from active data. After the archive first prunes, `RESTORE PITR` without `BASE` reaches back only to the most recent flush that could prune it. For older targets, keep `BACKUP TO` copies and ship `wal_archive/` segments off the machine ([PITR from a retained backup](../operations/backup-restore-pitr.md#pitr-from-a-retained-backup)). PITR does not replay changes to custom MergeTree tables. |
| **Per-Query Memory Guard** | `--max-query-memory-mb` / `--max-query-ms` | Set explicit ceilings (`1024 MiB`, `30000 ms` in Helm `values.yaml`) so a single hostile ad-hoc regex or unbounded scan returns a clean error instead of OOM-killing a shared shard. Size them against observed concurrency and query sizes. |
| **Block Cache vs. RAM** | `--block-cache-mb` | Size `LruBlockCache` to `25%–40%` of container memory (e.g., `4096 MiB` on a `16 GiB` shard pod), leaving headroom for the 256 MiB CLOCK-LRU column pool, OS page cache, ingestion, compaction and active query workspaces. |
| **Stateless S3 Compaction** | `trajectdb compactor` + `trajectdb gc` | Run dedicated stateless compactor replicas (`--interval-secs 30`) with `--gc-grace-secs 3600 --keep-manifests 32` so shards never stall ingest on compaction while S3 manifests stay compact and reader-safe. Check disk space during replacement compaction. |
| **Cold Archival Tiering** | `MaxRatio` profile + `ARCHIVE TO TAPE` | Use `Balanced` for hot/warm `.tseg` segments, `MaxRatio` (`LzRans` + `BwtMtfRleRans` + `DeltaRans`) for cold compaction, and `.ttape` WORM archival on S3 Glacier Deep Archive for multi-year compliance logs. |

### Retention Policies & Restore Testing

For segment lifecycle rules, configure a [`RetentionPolicy`](https://github.com/future-agi/trajectdb/blob/main/src/storage/tiering.rs) either via [`POST /api/v1/admin/retention/policy`](../interfaces/http-rest-api.md) (`GET /api/v1/admin/retention/policy` to inspect) or the Rust method [`TrajectDb::set_retention_policy`](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs). Add selector-based `rules` (for example matching `"match_field": "flagged", "match_value": "true"`, or matching a span tag via `"match_field": "tag"`) to grant matching traces longer retention (`expire_after_secs` or `never_expire: true`): during `POST /api/v1/admin/retention`, TrajectDB evaluates mixed segments row by row, expires unprotected spans, and rewrites protected spans cleanly into surviving segments. Inspect tier placement with `GET /api/v1/admin/tiers`, and test restoration before triggering a retention pass.

<!-- illustrative -->
```json
{
  "policy_id": "prod_flagged_1yr",
  "warm_after_secs": 604800,
  "expire_after_secs": 2592000,
  "keep_eval_scores_forever": true,
  "rules": [
    {
      "rule_id": "keep-flagged-1yr",
      "match_field": "flagged",
      "match_value": "true",
      "warm_after_secs": 604800,
      "expire_after_secs": 31536000
    }
  ]
}
```

### Scheduled Iceberg v2 lakehouse refresh

To continuously sync incremental snapshots to Apache Iceberg v2 (rather than one-shot `/api/v1/iceberg/export`), start `trajectdb serve` with `--iceberg-refresh-interval-secs` and `--iceberg-refresh-target` (plus optional `--iceberg-refresh-table`, `--iceberg-refresh-query`, `--iceberg-refresh-object-store`) or manage schedules over HTTP with `GET /api/v1/iceberg/schedules`, `POST /api/v1/iceberg/schedules`, and `DELETE /api/v1/iceberg/schedules/{id}`. Each scheduled tick filters out already-exported rows using persisted watermarks so only newly arrived spans append a new Iceberg v2 manifest and snapshot.

Custom-table TTL has a separate lifecycle. [Explicit compaction](../reference/table-engines.md) can delete matching rows. Test matching and nonmatching rows on both sides of the expiry boundary.

Keep backups outside the database's failure domain. A finite write-ahead log archive cannot provide an unlimited restore window. Confirm which records your recovery method includes and rehearse restores using a new data directory.

---

## Not supported

Attribute indexes do not replace tenant authorization. An acknowledgement cache does not provide durable exactly-once delivery. A retention pass does not configure custom-table TTL.
