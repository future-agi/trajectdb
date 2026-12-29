# Capacity planning

## Bytes per span and disk growth {#disk}

Load representative spans into a fresh test database. Measure separate distributions for small events, long prompts, wide attributes and vectors. Record local volume bytes and remote object bytes before ingest, after flush and after compaction. Divide each delta by the accepted span count. Include indexes, custom tables and blobs explicitly.

Multiply observed bytes per span by the retained population and local replica count. Add WAL and [archive retention](../reference/limits.md), [audit growth](logging.md), temporary spill, staging for restore, peak compaction overlap and a free-space reserve. Size each persistent volume claim for the busiest shard and verify both free bytes and inodes.

## Memory budget {#memory}

| Component | Budgeting method |
| --- | --- |
| Block cache and column buffers | Use the [configuration](../reference/configuration.md#embedded) and measure peak decoded columns and temporary allocations separately. |
| Memtables and WAL | Include unflushed spans, score buffers, per-table write buffers and serialization overhead. |
| BM25, HNSW and Merkle index | Record resident growth with text length, vector count and unique chunks. Review [index thresholds](../reference/limits.md). |
| NVMe cache | Budget disk capacity separately from resident metadata and operating-system page cache. Give the cache a directory on its own volume, outside the data directory, because an online backup copies every file in the data directory. In the Helm chart, `shards.nvmeCache.enabled=true` adds such a volume to each shard. It is off by default. |
| Asynchronous work | Include ingest queues, background indexing, replication, compaction and object-store transfers. |
| Queries | Multiply measured memory per concurrent query by active concurrency. A query budget does not cover every allocation in the process. |

## Worked pod example {#example}

For an illustrative 16 GiB pod, reserve 4 GiB for system overhead, charged cache and unexpected peaks. A 12 GiB process target could allow 3 GiB for indexes and metadata, 2 GiB for cache and column buffers, 2 GiB for writes and asynchronous work, 2 GiB for compaction and 3 GiB for queries. At 256 MiB of accounted memory per query that last allocation would fit 12 queries on paper. Start lower and measure peak RSS and cgroup memory under combined load. These figures are hypothetical allocations, not benchmark results.

## Object-store requests and egress {#remote}

Measure GET, range GET, list, PUT and retry counts separately during startup, ordinary queries, compaction and recovery. Multiply observed operations and transferred bytes by workload frequency and the provider’s region-specific prices. Include cross-zone and cross-region replication or recovery traffic. Re-evaluate when changing cache size or the number of readers.
