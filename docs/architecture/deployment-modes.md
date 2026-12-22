# Deployment modes

Choose the write path before sizing replicas. Sharding distributes data. Replication protects copies within a shard. Placing files in an object store delegates their redundancy to the storage provider.

## Replication modes {#replication-modes}

| Mode | When the caller gets success | Copies and failure domain | Use when |
| --- | --- | --- | --- |
| Single node, default `serve` | Local write completes under the [configured sync policy](durability.md). | One local copy. Losing the volume requires a restore. | The application can tolerate the recovery time. |
| `--object-store-primary` | Local WAL policy applies to ingest. A subsequent flush publishes sealed data and a manifest. | Local writer plus the last published state in object storage. Unpublished writes depend on local disk. | A durable local writer serves readers that can lag. |
| `--stateless-s3` | Sync spans wait for object upload and manifest commit. Async spans can return from RAM. Other record types follow [separate rules](durability.md#records). | Provider-managed redundancy for published objects. Process-local records have no surviving copy. | The primary workload is batched span ingestion. |
| Read-only `reader` | No client write path. | Mounts published data and polls for changes. More readers do not increase the replication factor. | Independent read capacity is useful. |
| Multi-Raft | A routed proposal waits for majority commit and successful [leader apply](https://github.com/future-agi/trajectdb/blob/main/src/cluster/multi_raft.rs). | Replicas per shard are configurable. A [three-replica example](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/values.yaml) needs two voters available. | Writes must survive a replica failure. Place voters in independent failure domains. |

[Multi-Raft](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) is opt-in. Neither [chart defaults](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/values.yaml) nor the [Kubernetes example](https://github.com/future-agi/trajectdb/blob/main/deploy/kubernetes/shards-statefulset.yaml) enable it. Configure the shard peers and the coordinator's Multi-Raft routing together. Verify that the intended operation runs through that route before depending on quorum durability. A standalone catalog Raft group does not replicate application rows.

## Object-store publication {#publication}

In object-store-primary mode, the writer [publishes](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) message packs, evaluation files and columnar data on flush. It commits a manifest so readers can find the new files. A quiet writer may not reach the size-triggered flush threshold for a long time. By default, `serve` sets `--object-store-publish-interval-ms` to `1000` ms (`0` disables) so pending spans, scores, custom-table changes and unpublished Multi-Raft applied checkpoints (for example after a leader election commits a term no-op on an idle shard, or on open when the applied index is ahead of what has been published) flush on that interval for readers without a manual flush. An interval with none of these pending and no failed flush to retry does no I/O. A writer that opens with any local custom table publishes once on its first interval, because tables and segments written before a restart may not have been published. Each publishing flush writes a smaller segment and rotates a WAL segment into `wal_archive`, so a short interval under steady writes shortens the retained WAL history. Protect the writer's data directory and preserve its identity when replacing it. Check [reader visibility](consistency.md) before redirecting traffic.

A stateless writer uses a [fresh scratch directory](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) per process for local files, including the WAL and evaluation store. **Memories, sensor frames, plans and voice turns are lost on restart.** Mounting a persistent volume at `--data` does not make the next process reopen this scratch directory. Budget scratch space even for remote span storage.

## Limits {#limits}

**Run one writer pod per stateless prefix.** Span manifests use conditional creation. [Named state objects](https://github.com/future-agi/trajectdb/blob/main/src/storage/stateless_ingest.rs) under `stateless_state/` use ordinary PUTs without compare-and-swap (CAS). The last write wins.

[Catalog synchronization](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) can read and re-upload every file under `custom_tables/` for an insert. [Score synchronization](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) serializes all scores. Time, memory and bytes transferred grow with the stored state.

In `--stateless-s3` mode, `POST /api/v1/vectors/search` does not scan the object store or fall back to an empty in-memory HNSW index when no IVF index is attached: it returns HTTP 503 (`ivf_not_attached`) after RBAC, RLS and tenant checks (which still return HTTP 403 first), even without `require_index`. Use SQL `COSINE_DISTANCE` for exact scans, or attach an IVF index with `POST /api/v1/vectors/build` (built from caller-supplied items; must be rebuilt or re-attached after a restart because each process starts with a fresh scratch directory).

## Not supported

Async acknowledgement does not guarantee survival of a crash. Additional readers cannot recover unpublished writes or turn scratch files into a backup. Test each record type after a restart using the [failure model](failure-model.md).
