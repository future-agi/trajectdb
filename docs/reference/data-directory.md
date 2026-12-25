# Data directory layout

`serve --data-dir` selects the local root. Storage mode determines what is local, remote or temporary. Before replacing a directory, record its node identity, remote prefix and keys. See [durability](../architecture/durability.md).

## Files and ownership {#files}

These identifiers describe the logical payload. Encryption or a container format can wrap that payload. The linked modules define the current layouts. Do not edit a live directory.

| File or object | Identifier | Owner and purpose | Manual deletion |
| --- | --- | --- | --- |
| `.wal` in the span WAL and WAL archive | TWAL | [WAL](https://github.com/future-agi/trajectdb/blob/main/src/storage/wal.rs), replay history | No |
| `.tseg` | TSEG | [Columnar storage](https://github.com/future-agi/trajectdb/blob/main/src/storage/columnar_seg.rs), flushed spans | No |
| `.tdv` | TDV1 | [Deletion vector](https://github.com/future-agi/trajectdb/blob/main/src/storage/deletion_vec.rs), hidden rows | No |
| `.ctseg`, custom snapshot and WAL | CTSG, CTSN, CTWL | [Custom tables](https://github.com/future-agi/trajectdb/blob/main/src/storage/custom_tables.rs) | No |
| `.pgm` | CTPG | [Custom sorted-key index](https://github.com/future-agi/trajectdb/blob/main/src/storage/custom_tables.rs) | Use maintenance tools |
| `.tsst` | TSST | [Evaluation store](https://github.com/future-agi/trajectdb/blob/main/src/storage/eval_lsm.rs), sorted score data | No |
| `.tidx` | TIX1, TIX2, TIXE | [Full-text indexes](https://github.com/future-agi/trajectdb/blob/main/src/storage/fst_index.rs) | Use `rebuild-fst` for supported indexes |
| `.ctidx` | CTIX, CTIE | [Custom text index](https://github.com/future-agi/trajectdb/blob/main/src/storage/ct_text_index.rs) | Use maintenance tools |
| `.thnsw` | THNS, THN3, THN4 | [Vector graph](https://github.com/future-agi/trajectdb/blob/main/src/storage/vector.rs) | No |
| `.tivf` | TIV1, TIV2 | [Vector partitions](https://github.com/future-agi/trajectdb/blob/main/src/storage/ivf_vector.rs) | No |
| Remote `.tpak` and companion index | TPAK, MTIX | [Content-addressed chunks](https://github.com/future-agi/trajectdb/blob/main/src/storage/merkle_dag.rs) | No |
| `.ttape` | TTAP | [Cold archive](https://github.com/future-agi/trajectdb/blob/main/src/storage/tiering.rs) | Preserve the tape and erasure ledger |
| `.pgcd` | PGCD01 | [PostgreSQL checkpoint](https://github.com/future-agi/trajectdb/blob/main/src/streaming/pg_cdc.rs) | No |
| `.tdb` | TDB1 | [Embedded archive](https://github.com/future-agi/trajectdb/blob/main/src/storage/bundle.rs) | No |
| `.trbl` | TRBL01 | Journal format of `ShardSplitController` in the [rebalancer module](https://github.com/future-agi/trajectdb/blob/main/src/cluster/rebalancer.rs). The coordinator writes it only in opt-in [automatic span split](../operations/maintenance-and-compaction.md#redistribute-spans-onto-an-empty-spare) mode, as `shard-split.trbl` in its `--state-dir`. Manual rebalance state stays in `active_migration.json` (see [scale-out](../operations/scale-out.md#rebalance)) | No |
| NVMe cache | TNC2 | [Local object cache](https://github.com/future-agi/trajectdb/blob/main/src/storage/nvme_cache_ring.rs) | Only discard a dedicated cache after shutdown and remote verification |

## Markers {#markers}

Leave `.trajectdb.lock` and bundle lock sidecars in place. File presence alone does not establish ownership. Preserve `indexes/watermark.lsn`, `mv_watermark.lsn`, `span_views.lsn` and `span_views.pending` with their associated state. Preserve `cli_auth_latched`, role data, key envelopes, audit checkpoints and the erasure ledger. With `--object-store-primary` and no `--node-id` or `TRAJECTDB_NODE_ID`, the first start writes the derived node ID (`POD_NAME`, `HOSTNAME`, then `node-0`) to `object_store_node_id`, and later starts reuse it. That ID is the shard's storage identity on its object-store prefix, so preserve the file with the directory. An explicit `--node-id` is used as given and must stay the same across restarts.

The [upgrade procedure](../operations/upgrades.md#rollback) explains the special case for `lww_reconciled` and `lww_unreconciled`. Removing a marker to make startup proceed can change visible data or access control.

## Uninstall {#uninstall}

Stop clients and writers, wait for shutdown and disable restart policies. Inventory all data volumes, service files, checkpoints, credentials, object prefixes and backup locations. Verify that a second system can restore required data before retiring the service. Remove application binaries separately from stored data. Apply retention and erasure policy to each copy, including remote versions, before releasing keys or volumes.
