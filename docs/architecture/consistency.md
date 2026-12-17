# Consistency and isolation

Read from the writer when an application must see a just-acknowledged local span. For a report that combines shards or replicas, decide how much lag is acceptable and record a cutoff before starting the query.

## When data becomes visible {#visibility}

| Reader | What the reader can see | How to verify freshness |
| --- | --- | --- |
| Local writer | [Span scans](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) include pending memtable rows and sealed segments. Secondary indexing is asynchronous by default. | Look up a known trace on the writer. A search result can lag an ingest. |
| Object-store reader | Published manifests. [`--manifest-poll-ms`](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) defaults to [500 ms](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs). | Compare a known published trace on both nodes. Publication and fetch time add to the poll interval. |
| Stateless writer or reader | Committed span manifests, with a [250 ms](https://github.com/future-agi/trajectdb/blob/main/src/storage/stateless_ingest.rs) default manifest poll cache (`TRAJECTDB_STATELESS_MANIFEST_POLL_TTL_MS`). | Confirm remote publication. An async acknowledgement can precede publication. |
| Multi-Raft | Success for a routed proposal follows [majority commit and leader apply](https://github.com/future-agi/trajectdb/blob/main/src/cluster/multi_raft.rs). Followers can still be applying entries. | Read from the leader or wait for the follower to catch up. |
| Coordinator | Each shard answers at its own point in time. | For reproducible results, read an immutable dataset or quiesce writers and confirm propagation. |

## Which version wins {#identity}

For versioned spans, [`SpanLwwKey`](https://github.com/future-agi/trajectdb/blob/main/src/model/span.rs) combines a tenant scope, trace ID, span ID and any stored noncanonical span identifier. Keep identifiers and scope stable on retry. Do not rely on a client-supplied attribute as authorization. The tenant scope comes from one of two places:

- **Stamped rows.** When the writer's role has row-level security (RLS) policies on spans, the [server](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) stamps the policy columns and values into the reserved `__trajectdb_rls_scope` attribute, sorted by column, for example `user_id=A`. The key uses that stamp alone. Within one stamp, `project_id` is not part of the key, so the same trace and span IDs sent with different `project_id` values share one key.
- **Unstamped rows.** Writes by a superuser or by a role without span policies are not stamped, and rows stored before the stamp existed have none. Their scope is the first non-empty `project_id`, `tenant_id`, `org_id` or `workspace_id` attribute, or empty if there is none. An integer value uses its decimal spelling, so `42` and `"42"` are the same scope. See [normalized tenant metadata](../getting-started/concepts.md#span-identity).

These rules have the following effects:

- On the last-write-wins ingest paths, a policy-scoped writer can replace or delete its own unstamped rows. When a stored row without a stamp satisfies the writer's policies, the server matches it under the writer's stamp.
- Two unstamped rows with the same trace and span IDs and the same attribute scope share one key, even when different RLS tenants wrote them. Last-write-wins resolution can then keep only one of them, for example during `OPTIMIZE TABLE spans FINAL`. Stored rows are not backfilled with a stamp.

**Reserve `_version`, `_peerdb_version`, `is_deleted` and `_peerdb_is_deleted` for change capture.** Higher versions win. At equal version, a deletion wins over a live row, then the [write rank](https://github.com/future-agi/trajectdb/blob/main/src/model/span.rs) breaks ties. An application attribute `is_deleted=true` can hide the span. Use a separate domain-specific name for business state and review the [reserved names](../getting-started/concepts.md#reserved-names).

## Retry scope {#retries}

On [participating HTTP POST routes](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs), `Idempotency-Key` reserves a request under the resolved role, method, path and key. The generic cache does not compare request bodies. Reuse a key only to retry the same logical operation. SQL and MCP have separate routing checks.

The [local response cache](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) targets 16,384 entries and a 600-second lifetime for completed responses. A [pending request](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) can block a duplicate for 60 seconds. Eviction, process restart or switching nodes can permit another execution. After an ambiguous timeout, check the stored identity before retrying.

## Limits {#limits}

[Explicit transactions](https://github.com/future-agi/trajectdb/blob/main/src/query/executor.rs) require a stateful session such as PGwire or Flight SQL with a transaction. Supported relational operations stage their changes until commit. PGwire reports read committed. Do not infer repeatable reads or serializable execution from that setting.

## Not supported

Stateless HTTP requests cannot carry a transaction across calls. Writes to spans, custom columnar tables and dictionaries are outside the staged relational transaction model. The idempotency cache cannot provide cluster-wide exactly-once delivery.
