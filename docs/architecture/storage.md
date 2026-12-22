# Memory and storage

Size the process for active writes, caches, concurrent queries and result buffers. A cache limit applies to one component. It cannot cap resident process memory. [Stateless writers](deployment-modes.md#publication) also use disk space, and their local records are temporary.

## Read a segment {#layout}

A flush seals sorted span rows into immutable `.tseg` files. The [row-group writer](https://github.com/future-agi/trajectdb/blob/main/src/storage/columnar_seg.rs) targets [512 rows or 1 MiB of raw data](https://github.com/future-agi/trajectdb/blob/main/src/storage/columnar_seg.rs), whichever comes first. An oversized row can occupy a group by itself. Separate sparse marks summarize [8,192-row granules](https://github.com/future-agi/trajectdb/blob/main/src/storage/columnar_seg.rs).

A reader checks segment metadata, then skips irrelevant groups and requests selected byte ranges. A model filter uses an exact set of names. Trace and user filters can consult Bloom filters. See the [skip-index table](engine-internals.md#skip-indexes).

[Dynamic attributes](https://github.com/future-agi/trajectdb/blob/main/src/storage/attr_store.rs) use dedicated typed subcolumns for up to [2,048 paths per segment](https://github.com/future-agi/trajectdb/blob/main/src/storage/attr_store.rs). Further paths share [64 hashed overflow buckets](https://github.com/future-agi/trajectdb/blob/main/src/storage/attr_store.rs) (`TB64`). Queries on one of those paths can decode other keys in the same bucket.

## Budget for concurrent work {#budget}

These are server defaults for a direct launch. [Helm values](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/values.yaml) override several settings. A flush trigger can be exceeded while batches are being processed.

| Layer | Default or trigger | Control |
| --- | --- | --- |
| Span memtable | [32,768 rows or 128 MiB](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) | `DbConfig::span_memtable_flush_rows` and `span_memtable_flush_bytes`. Allow room for a concurrent flush. |
| Evaluation memtable | [512 KiB](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) | `DbConfig::eval_lsm_flush_bytes` |
| Custom tables | [65,536 rows](https://github.com/future-agi/trajectdb/blob/main/src/storage/custom_tables.rs) per memtable and a [128 MiB](https://github.com/future-agi/trajectdb/blob/main/src/storage/custom_tables.rs) compressed column cache | Internal settings. Remote cache disablement also affects the custom-table cache. |
| Decoded column pool | [256 MiB](https://github.com/future-agi/trajectdb/blob/main/src/storage/columnar_seg.rs), split into shards | Built-in CLOCK eviction. No server flag. |
| BM25 and HNSW | [Document and automatic vector caps](../guides/vector-and-hybrid-search.md#limits) | Built-in counts. Explicit embeddings can increase memory further. |
| Merkle metadata and payloads | [262,144](https://github.com/future-agi/trajectdb/blob/main/src/storage/merkle_dag.rs) in-memory index entries before spill. [512 MiB](https://github.com/future-agi/trajectdb/blob/main/src/storage/merkle_dag.rs) solid-block cache budget. | `DbConfig::max_ram_index_entries` and `solid_block_cache_bytes` |
| Remote block cache | [64 MiB](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) | `--block-cache-mb` or `TRAJECTDB_BLOCK_CACHE_MB`. Set [zero](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) to disable. |
| Local NVMe cache | Off unless a directory is set. [4,096 MiB](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) disk budget when enabled. | `--nvme-cache-dir` and `--nvme-cache-mb` |
| Stateless read caches | [256 MiB](https://github.com/future-agi/trajectdb/blob/main/src/storage/stateless_ingest.rs) applied [separately to RAM and disk](https://github.com/future-agi/trajectdb/blob/main/src/storage/stateless_ingest.rs) | `TRAJECTDB_STATELESS_MAX_CACHE_BYTES` and `TRAJECTDB_STATELESS_CACHE_DIR` |
| Stateless ingest | [Batch and retry buffers](durability.md#stateless) | `TRAJECTDB_STATELESS_MAX_BATCH_BYTES`, `TRAJECTDB_STATELESS_MAX_BATCH_SPANS` and `TRAJECTDB_STATELESS_MAX_RETRY_BYTES` |
| Query work | [256 MiB and 30,000 ms](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) per query with cooperative checks. Local scans commonly use up to [eight workers](https://github.com/future-agi/trajectdb/blob/main/src/query/executor.rs). | `--max-query-memory-mb` and `--max-query-ms`. Worker counts depend on the scan path. |
| Result and export buffers | [Full result rows](../ARCHITECTURE.md#exports) can be live during encoding. | Use keyset paging and select fewer columns. |
| Coordinator fan-in | [64 MiB](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs) on bounded paths | `--max-fanin-mb` |
| HTTP workers | [16 for serve](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) and [32 for coordinator](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) | `--workers`. [Server rate limiting](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) is off unless `--rate-limit-rps` is positive. |
| HTTP admission on serve and reader | [Ready-request queue](https://github.com/future-agi/trajectdb/blob/main/src/server/http.rs) of RAM / 128 KiB (4,096–32,768), at most 3/4 of the open-file limit, the serving share of the connection descriptor budget and RAM / 16 KiB. Open connections RAM / 64 KiB (64–65,536), at most 3/4 of the open-file limit. The `serve`, `reader`, `coordinator` and `quickstart` commands first raise the soft open-file limit to 65,536 or the hard limit. The library only reads the limit: a program that starts these listeners through the library keeps its own limit and can raise it with `trajectdb::server::http::raise_open_file_limit` before it starts them. RAM is the host memory, or a quarter of the cgroup memory limit when that is lower. | `--http-max-queue` and `--http-max-connections`. On Unix, a socket that has not sent request bytes and an idle keep-alive socket wait in a readiness reactor and take no worker or queue slot. A new connection over either limit gets `503` and `Retry-After: 1`. |

### Stateless prompts and memory

A stateless span stores its full ordered message history in its segment row. Shared prefixes can therefore take space on every turn. OTLP attributes and short native `input` strings may also retain a copy. The ingest and retry buffer estimates include message strings, nested parts and tool metadata.

Queries can decode inline messages even when they return only aggregate values. The span loaders account for retained message bytes after decoding, so the query budget does not bound every temporary allocation. A query that analyzes prefixes also serializes and hashes each message. Metadata-only analysis keeps the prefix nodes and releases those serialized copies.

In [stateless mode](deployment-modes.md#publication), prefix analyses such as branch and failure-cluster diffs, KV cache analysis, rollout forests, prompt cache statistics and trajectory rehydration build a temporary [prefix index](https://github.com/future-agi/trajectdb/blob/main/src/storage/merkle_dag.rs) from the inline messages of the spans they index. When an analysis requests previews or reconstructed turns, the index keeps canonical bytes for each distinct message in the **indexed** spans for the duration of the query. A small preview limit reduces the number of chunks read for display but does not reduce that retained set. The index itself sits outside the query memory budget.

| [Analysis](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) | Spans passed to `index_inline_prompts` |
| --- | --- |
| Rollout forest, including [gRPC](https://github.com/future-agi/trajectdb/blob/main/src/server/grpc.rs) | All spans visible to the caller, before the project or prompt-group filter. |
| Failure clusters and KV cache | Visible spans remaining after the optional project filter. |
| Pairwise branch diff | Only the two selected traces, even when the scan reads other visible spans. |
| Trajectory rehydration | The selected trace. |

## Mounting object storage {#mount}

The object-store-primary catalog uses a `_latest` hint and names manifests with [16-digit epochs](https://github.com/future-agi/trajectdb/blob/main/src/storage/compactor.rs), such as `manifests/v0000000000000001.json`. Resolving [partition references](https://github.com/future-agi/trajectdb/blob/main/src/storage/compactor.rs) takes one GET per referenced partition. Opening uncached segment metadata and index ranges adds further requests. Allow startup time for a cold cache. Check `/readyz` before sending traffic.

## Rotate a local server key ring {#rotation}

Use this procedure for an existing encrypted deployment with a local key ring. [`--kms-key-file`](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) reads a file. `--kms-key-env` takes the **name of an environment variable** containing the key specification. A configured file takes precedence. `rotate_encryption_key` is a Rust API.

1. Add a fresh key ID to the [key ring](https://github.com/future-agi/trajectdb/blob/main/src/crypto/aead.rs) under `keys`. Keep the existing `active_kid` and all previous key IDs. Distribute the expanded ring to readers, writers, maintenance and recovery processes.
2. Restart processes in stages. Verify readiness and read old encrypted data from each role before activating the new ID.
3. Set `active_kid` to the new ID and roll the processes again. Keep quorum available and avoid overlapping writers for a stateless prefix. A single writer may need a maintenance window.
4. Write a sample, flush it and verify both old and new records on a reader and after a restore. On failure, pause writes and restore the previous active ID while retaining both keys.

## Limits {#limits}

Keep old keys as long as a WAL file, segment, pack, snapshot or retained backup can reference them. Verify historical recovery before retiring any key. [Failure and recovery](failure-model.md) covers unavailable keys and damaged logs.

## Not supported

Changing the active key does not re-encrypt historical data. An individual memory limit does not bound aggregate memory across queries or nodes.
