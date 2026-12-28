# Native PostgreSQL CDC (Zero-PeerDB Logical Replication)

TrajectDB ships a **built-in, enterprise-hardened PostgreSQL CDC engine (`src/streaming/pg_cdc.rs`)** that speaks the native PostgreSQL Wire v3 streaming replication protocol and `pgoutput` v1–v4 binary codec directly — eliminating external bridges like PeerDB, Debezium, or Kafka Connect. Use `trajectdb pg-mirror --help` to check the installed binary.

Keep **PostgreSQL as your transactional OLTP source of truth** (joins, foreign keys, ACID transactions) while TrajectDB maintains a **queryable columnar OLAP mirror** (`ReplacingMergeTree` with LWW deduplication) with cryptographic drift verification. The mirror copies a PostgreSQL snapshot, follows the write-ahead log (WAL) with `pgoutput`, and writes versioned rows to TrajectDB. Query the destination with `FINAL` to resolve updates and deletes.

`pg-mirror` is part of the 1.12.0 release ([changelog](../releases/index.md)). A package built before the mirror was added can report the same version, so check the CLI help on the binary you deploy. The Helm chart disables the mirror by default. Before setting `pgMirror.enabled=true`, confirm that the image selected with `image.tag` or `image.digest` includes the mirror and supply `pgMirror.credentialsSecret`. The chart's default image tag is v1.12.0, and the image settings apply to every workload in the chart.

<!-- illustrative -->
```mermaid
flowchart LR
  PG["PostgreSQL 15–17 (wal_level=logical)"] -->|"EXPORT_SNAPSHOT Parallel CTID Workers"| Init["Consistent Initial Copy"]
  PG -->|"pgoutput WAL stream (2PC requires PostgreSQL 15+)"| Dec["In-Process CDC Engine"]
  Dec -->|"Spill-to-Disk + KMS-AEAD Buffer"| Sink["TrajectDB ReplacingMergeTree Mirror"]
  Init --> Sink
  Dec -->|"Idle Keepalive Slot Advance (default) + Optional Heartbeat & Lag Breaker"| Ops["DLQ & Slot Protection"]
  PG <-->|"verify_parity_deep (256-bit Digest)"| Heal["Surgical heal_table_drift"]
  Sink <--> Heal
```

---

## 1. PostgreSQL Prerequisites

Enable logical replication in `postgresql.conf` (restart PostgreSQL once if changing `wal_level`):

<!-- illustrative -->
```ini
wal_level = logical
max_replication_slots = 10
max_wal_senders = 10
```

Create a dedicated replication user and publication:

<!-- illustrative -->
```sql
-- Run in psql: \password prompts for the secret, keeping it out of scripts and shell history.
CREATE ROLE trajectdb_cdc WITH LOGIN REPLICATION;
\password trajectdb_cdc
GRANT USAGE ON SCHEMA public TO trajectdb_cdc;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO trajectdb_cdc;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO trajectdb_cdc;

-- Publish specific tables (or FOR ALL TABLES).
-- Add WITH (publish_via_partition_root = true) if replicating partitioned tables.
CREATE PUBLICATION trajectdb_pub FOR TABLE public.orders, public.customers
  WITH (publish_via_partition_root = true);

-- Optional on a keyed table (full old-row images on DELETE/UPDATE); never a substitute for a key:
ALTER TABLE public.orders REPLICA IDENTITY FULL;
```

PostgreSQL 15–17 is the targeted source range. The mirror refuses to start on an earlier version, because PostgreSQL 14 can stop sending the changes of an attached partition without an error. The mirror needs a login with replication, schema usage and table read privileges, a free replication slot and a free WAL sender. Row-level security policies must not apply to that login. Each published table needs a primary key or a unique `REPLICA IDENTITY USING INDEX`. An explicit replica identity index determines the mirror key when both exist. `REPLICA IDENTITY FULL` is optional on a keyed table and insufficient on its own. Pre-create a partitioned publication with `publish_via_partition_root = true`.

By default, the mirror adds three metadata columns in the selected compatibility mode for LWW versioning, soft deletes, and snapshot/CDC timestamps:

| `--compat-columns` mode | Default metadata column names |
| --- | --- |
| `native` | `_version`, `is_deleted`, `_synced_at` |
| `peerdb` (the default) | `_peerdb_version`, `_peerdb_is_deleted`, `_peerdb_synced_at` |

If a mirrored source table already defines a column whose exact name matches any of those metadata columns, `pg-mirror` keeps the source column intact with its original type and values and automatically selects non-colliding internal metadata column names (`__trajectdb_cdc_version`, `__trajectdb_cdc_is_deleted`, `__trajectdb_cdc_synced_at`, adding a numeric suffix `_1`, `_2`, ... if those names are also present in the source table). The destination `ReplacingMergeTree` engine is configured with those per-table internal columns, and the mapping is persisted in the `PGCD01` checkpoint so restarts, `--verify-parity`, `--verify-parity-deep`, and `--heal-drift` all use the same columns automatically. Other tables in the same mirror without collisions continue using the mode's default metadata column names. If a colliding source column is added or renamed onto an already-mirrored table mid-stream, `pg-mirror` renames that destination table's metadata columns to non-colliding internal names in place before applying the source DDL. Note that `--compat-columns` itself is not stored in the checkpoint, so do not switch compatibility modes after tables have already been copied. If an unreconciled covered relation layout ever stops replication with a metadata collision error, rename the source column and restart, exclude the table with `--tables`, or rebuild into a clean destination as in [Drop or replace a retired slot](#rebuild-with-a-replacement-slot).

---

## 2. Architecture & Enterprise V2 Guarantees

| Capability | How TrajectDB CDC Handles It |
|---|---|
| **`pgoutput` v1 / v2 / v3 / v4** | Full binary decoder for PG 15–17 including **streaming large transactions** (`S`/`E`/`c`/`A`, PG16+ extended `StreamAbort`, in-stream `subxid` prefixing & savepoint rollback) and **Two-Phase Commit (2PC)** (`b`/`P`/`K`/`r`/`p`). Streaming needs protocol v2 or later and 2PC needs v3 or later (PostgreSQL 15+); both are off by default ([CLI vs Rust API](#cli-vs-rust-api)). |
| **Large TX Spill to Disk** | Transactions exceeding `tx_spill_threshold_bytes` spill to CRC32C-verified (and optionally KMS-AEAD-encrypted) RAII temp files up to `max_tx_spill_bytes`, which bounds each transaction's buffered rows on disk instead of in memory. Spill does not cap total memory: concurrent transactions, large rows and the keys tracked for a spilled transaction's deletes still use memory. The CLI spills above 32 MiB by default; the Rust API leaves spill off, and without spill the buffer limits stop the transaction ([Large transactions](#large-transactions)). |
| **Parallel `CTID` Snapshots** | Opens one `EXPORT_SNAPSHOT` MVCC transaction and partitions initial table copies across `snapshot_parallelism` workers (default `1`) by PostgreSQL physical page (`ctid`) ranges with zero gap or overlap before seamlessly switching to WAL streaming at the exact snapshot LSN. |
| **O(1) Unchanged-TOAST Cache** | Bounded `ToastRowCache` resolves `'u'` unchanged-TOAST markers in memory (invalidated on `DELETE`/`TRUNCATE`), eliminating N+1 sink queries during wide-JSON/text update storms. |
| **Online Schema Evolution** | Automatically tracks `ADD COLUMN`, `DROP COLUMN`, non-key `RENAME COLUMN`, safe numeric widening (`int4 -> int8`, `float4 -> float8`, checked against a fresh snapshot), partitioned-root routing (`publish_via_partition_root`), and custom `table_route_overrides`. Fail-closed rejection on destructive incompatible retypes ([Limits](#limits)). |
| **WAL Slot Safety & DLQ** | Optional periodic `pg_logical_emit_message` heartbeats advance `confirmed_flush_lsn` even on idle databases; an optional hard slot-lag circuit breaker (`max_slot_lag_hard_abort_bytes`) stops the consumer when slot lag passes the threshold (it does not free retained WAL, so [watch slot lag](#check-slot-lag)); `PgCdcErrorPolicy::DeadLetter` isolates poison-pill rows without halting replication. |
| **256-Bit Deep Parity & Operator-Run Repair** | `verify_parity_deep` computes an order-independent 256-bit cryptographic row-set digest (`PgRowSetDigest`) across PostgreSQL and TrajectDB — catching even a 1-bit silent value divergence when `COUNT(*)` matches. Repair runs only when an operator asks for it: `--verify-parity-deep --heal-drift` (`heal_table_drift`) repairs only drifted tables ([Stop, verify and resume](#stop-verify-and-resume)). |

---

## 3. Running the Mirror from the CLI

### Prepare a local test database

Use a disposable PostgreSQL database with logical replication enabled (`wal_level = logical`), a free replication slot and a free WAL sender. Restart PostgreSQL if you changed these settings. Use a database administrator for setup.

In Bash, use an empty working directory and set `PGHOST`, `PGPORT`, `PGDATABASE` and `PGUSER` for a local test cluster. Use your normal local `psql` authentication. The generated password is for this disposable role only. Retain it securely if you plan to resume in a different shell.

<!-- illustrative -->
```bash
umask 077
export TRAJECTDB_PG_PASSWORD="$(openssl rand -hex 32)"
psql -X -v ON_ERROR_STOP=1 <<'SQL'
\getenv mirror_password TRAJECTDB_PG_PASSWORD
CREATE ROLE demo_cdc WITH LOGIN REPLICATION PASSWORD :'mirror_password';
CREATE TABLE public.orders (
  id bigint PRIMARY KEY, status text NOT NULL,
  total_cents numeric(12,0) NOT NULL, created_at date NOT NULL
);
INSERT INTO public.orders VALUES (1, 'paid', 1250, '2026-01-02');
GRANT USAGE ON SCHEMA public TO demo_cdc;
GRANT SELECT ON public.orders TO demo_cdc;
CREATE PUBLICATION demo_pub FOR TABLE public.orders;
SQL
```

### Start the CLI

This example uses a local embedded destination. Close any other process using that directory. Use the same Bash session for the remaining commands. The first start creates the slot. Wait for the snapshot to finish before checking results.

<!-- illustrative -->
```bash
mirror=(trajectdb pg-mirror --pg-host 127.0.0.1 --pg-port "${PGPORT:-5432}"
        --pg-db "${PGDATABASE:?set PGDATABASE}" --pg-user demo_cdc
        --pg-tls-mode disable --allow-private-endpoints
        --slot demo_slot --publication demo_pub --tables public.orders
        --data ./mirror-data --checkpoint ./demo.pgcd)
"${mirror[@]}"
```

### Password and TLS

`--pg-host` reads the password from `TRAJECTDB_PG_PASSWORD`. Alternatively set `TRAJECTDB_PG_DSN` with a percent-encoded password and omit the individual connection flags. Keep secrets out of command arguments. There is no `--pg-password` flag.

Use `--pg-tls-mode verify-full` outside this loopback example. The default `prefer` can fall back to plaintext. The modes `require`, `verify-ca` and `verify-full` verify both CA and hostname. Use `--pg-ca-cert` for a private CA. Private endpoints require `--allow-private-endpoints`.

For a running destination, replace `--data` with `--target-url` pointing to its HTTPS endpoint. Use `--target-ca-cert` if necessary and `--api-key-file` containing a single raw Bearer key or set `TRAJECTDB_API_KEY`. The destination role needs permission to create, write and read the mirror tables. Prefix conflicting destination names with `--target-prefix`.

### Check slot lag {#check-slot-lag}

In another terminal, use the same PostgreSQL administrator connection. Compare retained bytes with available disk. A stopped or lagging consumer can retain WAL until the slot advances, is invalidated or is dropped.

<!-- illustrative -->
```bash
psql -X -v ON_ERROR_STOP=1 -c "
  SELECT slot_name, active, confirmed_flush_lsn,
         pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn) AS retained_bytes
  FROM pg_replication_slots WHERE slot_name = 'demo_slot'"
```

Logical heartbeats write `pg_logical_emit_message` records to PostgreSQL and are off by default. In Helm, set the two controls below to non-negative whole numbers. The chart passes them to the CLI in decimal form, including large numbers read from a values file, and fails the render for a negative, fractional or non-numeric value. Leave a control unset (`null`, the chart default), or set it to an empty string or `false`, to omit the CLI argument. An explicit zero passes the argument, disables the feature and overrides the environment variable.

| CLI | Environment | Helm | Positive value |
| --- | --- | --- | --- |
| `--heartbeat-interval-secs` | `TRAJECTDB_PG_HEARTBEAT_INTERVAL_SECS` | `pgMirror.heartbeatIntervalSecs` | Seconds between logical messages while the stream is idle |
| `--max-slot-lag-hard-abort-mb` | `TRAJECTDB_PG_MAX_SLOT_LAG_HARD_ABORT_MB` | `pgMirror.maxSlotLagHardAbortMb` | Observed WAL lag in MiB above which the mirror stops |

### Stop, verify and resume

Quiesce writes and wait for the mirror to catch up. Press Ctrl+C in the mirror terminal and wait for it to exit. Preserve the checkpoint, destination, publication and slot together. Use a separate checkpoint path for each slot.

The mirror acknowledges a position to PostgreSQL only after the sink accepts the rows and the local checkpoint is synced. Checkpoints and spill files are encrypted only when a key ring is configured with `--kms-key-file` or `--kms-key-env`. With `--object-store`, periodic checkpoint uploads are throttled and best-effort, so the remote copy can lag the acknowledged position. A forced upload, such as the one at snapshot completion, returns its error to the runner. A failed upload during a graceful shutdown is only recorded as the last error. If the local checkpoint is lost and `--object-store` is set, the mirror restores the remote copy.

Every start compares the checkpoint with the slot and with the server's timeline, and stops when the changes after the checkpoint cannot be complete: the slot was recreated or advanced past the checkpoint, or the mirror already applied changes that a promoted standby does not have. [Rebuild the mirror](#rebuild-with-a-replacement-slot) in that case. A remote copy that lags behind the slot is the exception. The mirror acknowledges a position only after its rows are stored, so it continues at the slot's position, logs both and counts it in `trajectdb_pg_mirror_slot_position_adoptions_total` and the status field `slot_position_adoptions_total`. Run `--verify-parity-deep` afterwards if the slot may have been recreated.

A start waits, and tries again, in two cases that end by themselves: another mirror still streams from the slot, or the server is a standby that has not yet received the changes the mirror already applied.

In Helm, set `objectStore.uri` in production. The chart keeps the local checkpoint on an `emptyDir` volume, so a replacement Pod starts without it. If the slot exists and no checkpoint copy is available, the mirror stops by default while the slot continues to retain WAL. [Rebuild with a replacement slot](#rebuild-with-a-replacement-slot) if you cannot recover the checkpoint.

<!-- illustrative -->
```bash
"${mirror[@]}" --verify-parity
"${mirror[@]}" --verify-parity-deep
```

`--verify-parity` compares live row counts against destination `FINAL` counts. Equal counts miss changed values and swapped keys. Neither check is atomic across databases. Deep parity briefly waits for the source snapshot position and then compares digests and keys. It holds source rows for the selected tables and destination rows for the table under comparison in memory. For large tables, begin with count parity, then compare SQL checksums over bounded key ranges using identical projections, null conventions and ordering.

`--heal-drift` with `--verify-parity-deep` writes repairs and rechecks the results. Inspect reports and back up the destination first. A stale report requires another verification.

Repairs stamp rows with versions just above the checkpoint position and below every later change from PostgreSQL. While the checkpoint stays at one position, each repair of a destination table uses a higher version than the one before, so a later repair of a row wins over an earlier repair, including an earlier delete. Each destination table has its own 16 versions, so one run can repair any number of tables. The mirror records the versions it used, per destination table, in a `.heal` file beside the checkpoint. With `--object-store` it also keeps a copy beside the checkpoint object and reads both, so repairs from different hosts or Pods share one record. That copy is written before any repaired row, and a failed write refuses the repair. With `--data` the mirror also reads the versions stored in the destination. With `--target-url` the mirror cannot read stored deletes, so without `--object-store` run repairs for one destination from one checkpoint path. Repairs that one process runs for one slot run one at a time. After 16 repairs of one destination table at one position, `--heal-drift` refuses that table until the mirror resumes and the checkpoint advances. If a `.heal` record cannot be read, for example after the key ring changed, repairs are refused. A mirror using that checkpoint path deletes such a record when its checkpoint advances. Delete an unreadable copy in the object store yourself, once the checkpoint has advanced past the last repair.

While the embedded mirror is stopped, read the example order. The cast assumes whole cents within the integer range (see the [type map](#type-map)). Preserve decimal text for higher precision.

<!-- illustrative -->
```bash
trajectdb query --data ./mirror-data "SELECT status,
  COUNT(*) AS orders, SUM(toInt64(total_cents)) AS cents
  FROM orders FINAL
  WHERE toDateTime(created_at) >= toDateTime('2026-01-01')
  GROUP BY status"
```

Restart with the identical command. Test an update on PostgreSQL and verify it after catch-up. A restart can repeat writes, so read live rows with `FINAL`.

<!-- illustrative -->
```bash
"${mirror[@]}"
```

---

## 4. Configuring CDC and the Rust API

### CLI vs Rust API {#cli-vs-rust-api}

These are the [CLI defaults](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) and [library defaults](https://github.com/future-agi/trajectdb/blob/main/src/streaming/pg_cdc.rs). Check local help before relying on a flag.

| Feature | CLI | Rust `PgMirrorConfig` |
| --- | --- | --- |
| Protocol | `--pgoutput-proto-version 1`, supported values 1–4 | `pgoutput_proto_version = 1` |
| Streaming, two-phase commit | Off. `--pgoutput-streaming` raises the protocol to at least v2 and `--pgoutput-two-phase` to at least v3 | `pgoutput_streaming` and `pgoutput_two_phase` default to false |
| Snapshot workers | `--snapshot-parallelism 1` | `snapshot_parallelism = 1` |
| Spill per transaction | `--tx-spill-threshold-mb 32` MiB, 0 disables spill | `tx_spill_threshold_bytes = None` |
| Spill ceiling | `--max-tx-spill-mb 4096` MiB | `max_tx_spill_bytes` defaults to 4 GiB |
| Buffer without spill | `--max-tx-buffer-ops 250000`, `--max-tx-buffer-mb 64` MiB | `max_tx_buffer_ops`, `max_tx_buffer_bytes` use the same limits |
| Logical heartbeat | `--heartbeat-interval-secs` off | `heartbeat_interval = None` |
| Lag warning and hard abort | `--max-slot-lag-mb 4096` MiB, `--max-slot-lag-hard-abort-mb` off | `max_slot_lag_bytes` defaults to 4 GiB, `max_slot_lag_hard_abort_bytes = None` |
| Row errors | `--error-policy fail-closed`, opt in to `dead-letter` | `PgCdcErrorPolicy::FailClosed` |

Protocol version 4 requires PostgreSQL 16 or later. With streaming enabled the client requests `streaming 'on'`, not parallel apply. Snapshot parallelism is independent of the protocol version. With `--snapshot-parallelism` above 1, an initial copy of a plain table is split into `ctid` page ranges, while small tables, partitioned roots and late-table copies are still copied serially. Two-phase decoding needs a slot with two-phase support, and the mirror creates its slot that way only when `--pgoutput-two-phase` is set at creation. PostgreSQL must also allow prepared transactions (`max_prepared_transactions` above zero).

Each `--table-route-override` entry, such as `public.orders=order_copy`, sends one source table to the named destination. Separate several entries with commas. Two sources that map to the same destination fail with a name collision unless both have an override. Overridden sources can share a destination only when their key columns, column names and mapped types match, under the conditions in [Limits](#limits). To combine the partitions of one table, publish via the partition root instead.

With `--error-policy dead-letter`, an eligible row error writes a diagnostic record to `_trajectdb_cdc_dlq`, or to the table named by `--dlq-table`. The Helm chart passes `pg_cdc_dlq` unless you change `pgMirror.dlqTable`. The record holds the slot, LSN, transaction ID, source table, operation and error message, not the row itself. The failed change is not applied. Investigate and reconcile it before relying on parity.

Size limits count as row errors too: a row the destination refuses because it is too large, and a change whose new row does not fit into one replication message of 64 MiB. Over HTTP a row can have 64 MiB of JSON, with `--data` 128 MiB, and a cluster can have a lower limit. When the destination refuses a batch, the mirror sends its rows in smaller batches first, so only a row that is too large on its own is recorded. With the default policy the mirror stops with an error that names the table, the row and the position. With `dead-letter` it records the row and removes its outdated version from the destination, because later updates of other columns would otherwise keep the old value. The row is back with the next change that fits and has all its values. An update that keeps another large (TOAST) value cannot restore the row and is recorded too; repair it with `--verify-parity-deep --heal-drift`. For a row the destination refused, the recorded transaction ID is 0 when the transaction was held in memory.

### Large transactions {#large-transactions}

The CLI and Helm chart start spilling a transaction to disk once its estimated buffered size would pass 32 MiB or once it already holds 250,000 operations. A key-changing update counts as two operations: a delete of the old key and an upsert of the new one. Set `--tx-spill-threshold-mb 0` to disable spill. Without spill, exceeding 250,000 operations or roughly 64 MiB stops the transaction.

Spill files live beside the checkpoint. The per-transaction disk ceiling includes frame headers as well as row data. When the mirror starts, it removes spill files that earlier processes left for the same checkpoint. Spill limits do not cap total memory. Concurrent transactions, large individual rows and the keys tracked while a spilled transaction with deletes is applied all need additional memory. With `--data` the destination is an embedded engine inside the mirror process, and every applied batch is written into it, so the mirror's memory also includes that engine's memory, which the spill limits do not bound. Set the memory limit of a `--data` mirror to cover that engine as well. The Helm chart runs the mirror with `--target-url`, so the engine's memory belongs to the separate server. With either sink, no memory limit is guaranteed for a single source transaction of millions of rows, especially one with many deletes; test such transactions at their real size before relying on a limit. With `--target-url` the destination runs as a separate server and the mirror sends it rows over HTTP. Reserve disk space for concurrent transactions and monitor WAL lag. Readers can see part of one source commit while it is being applied.

Exceeding the buffer limits with spill disabled, or the disk ceiling with spill enabled, stops the mirror with a nonzero exit status. The runner does not reconnect after that error, and a supervisor that restarts the mirror replays the same failing transaction. Inspect the transaction, provide disk space or raise the relevant limit, and resume from the preserved checkpoint.

A full volume or an exhausted disk quota (`ENOSPC`, `EDQUOT`) while writing a spill file or the checkpoint also stops the mirror with a nonzero exit status instead of reconnecting, because the same write would fail again. The error names the file, the bytes already written and the remedies: free space on that volume, raise `--tx-spill-threshold-mb` to keep more of each transaction in memory (spilling starts later, at the cost of memory), lower `--max-tx-spill-mb` so the per-transaction ceiling stops a transaction before the volume fills, or move `--checkpoint` to a larger volume. Under Kubernetes the restart backoff of the Pod is the retry, and it shows in the Pod status. This is stricter than PostgreSQL logical replication, whose subscriptions retry forever by default (`disable_on_error = false`).

While the mirror is stopped, the replication slot keeps WAL on the source. Set `max_slot_wal_keep_size` on PostgreSQL, alert on the slot's retained WAL (see [Check slot lag](#check-slot-lag)), and use `--max-slot-lag-hard-abort-mb` as described below. The Helm chart puts the checkpoint and spill files on an `emptyDir` limited by `pgMirror.spill.sizeLimitMb` (8192 MiB by default), so the kubelet evicts the Pod with a stated reason before the volume fills. The render fails when `pgMirror.maxTxSpillMb` is not smaller than that limit. Set `pgMirror.spill.persistence.enabled` to use a PersistentVolumeClaim instead; the checkpoint then also survives a Pod replacement.

Set `--max-slot-lag-hard-abort-mb` or Helm `pgMirror.maxSlotLagHardAbortMb` to stop the consumer when observed WAL lag passes a threshold. A hard abort does not free retained WAL. Monitor disk space on PostgreSQL and plan recovery before setting a limit.

### Late tables and interrupted copies {#late-tables}

A table enters the selection when the mirror restarts, when a Relation message for it arrives while streaming, or when the periodic publication check of an idle mirror finds it. Adding a table to a publication produces no Relation message on its own. Restart the mirror if a quiet table is not copied. Each copy runs in its own repeatable-read snapshot. The mirror records the incomplete copy in the checkpoint first and later skips WAL changes already visible in that snapshot.

PostgreSQL does not publish what a transaction wrote to a table before `ALTER PUBLICATION ... ADD TABLE`. The copy of an added table therefore starts when the transactions that were writing to it at that moment have ended. The log names them, and the other tables keep streaming meanwhile. On PostgreSQL versions before 15.13, 16.9 and 17.5 the mirror also reconnects once before such a copy.

Each copy starts by truncating its destination, unless it shares that destination with another `--table-route-override` source. Use an unused destination for each new table. If the copy is interrupted, the next attempt **truncates that incomplete destination** and starts a new snapshot. A row too large to copy stops the mirror instead of being retried ([Rows the mirror cannot copy](#copy-halt)). For a shared destination, the next attempt stops the mirror with an error naming the table instead ([Limits](#limits)). Keep readers away during recovery. Wait for catch-up and verify parity before serving the table. While a table that already had rows is copied again, `trajectdb_pg_mirror_ready` is 0, and `trajectdb_pg_mirror_tables_recopying` and the status field `recopying_tables` show it. Preserve checkpoint entries, including those for removed tables.

### Partitioned tables {#partitioned-tables}

With `publish_via_partition_root` a partitioned table is mirrored into one destination. PostgreSQL publishes changes of its partitions from the moment they are attached, but not the rows an attached partition already has. The mirror compares the partitions with the PostgreSQL catalog when it starts and at every status interval, copies the rows of a newly attached partition, and logs their number. The changes of all tables wait until that copy ends. It reads the partition alone if its role has `SELECT` on the partition and `USAGE` on its schema. Otherwise it reads through the partitioned table, and for a HASH or DEFAULT partition PostgreSQL then scans the whole table. When a partition was detached and attached again, the mirror copies the whole table again, because PostgreSQL does not send what changed in between. On a destination shared through `--table-route-override` it logs a warning instead; compare the table with `--verify-parity-deep`.

PostgreSQL also publishes nothing when a partition is detached or dropped. Its rows stay in the destination, and the log names the partition.

An earlier version did not record partitions. The first start after an upgrade records them and logs a warning for each partitioned table: rows of partitions that were attached while the earlier version ran may be missing. Check with `--verify-parity-deep`, and repair with `--heal-drift`.

### Rows the mirror cannot copy {#copy-halt}

A row larger than the COPY row limit (`--max-copy-row-mb`, 64 MiB of COPY text by default) is not retried, because every retry would fail on the same row. This applies to the initial copy, to late-table copies and to the rows of an attached partition. Hex-encoded `bytea` counts about twice its size against the limit; see the [limits reference](../reference/limits.md). The mirror stops with a nonzero exit status and an error naming the table. Before it exits, it writes a halt marker next to the checkpoint (`<checkpoint>.halt`) and, with `--object-store`, a copy beside the remote checkpoint. Every later start, such as a supervisor restart, refuses with an error naming the table before it connects to PostgreSQL, so it neither truncates nor copies any table again. With `--object-store`, a replacement pod with an empty disk refuses too. This follows PostgreSQL's `disable_on_error` subscription option (PostgreSQL 15 and later), which leaves a subscription disabled after a table synchronization error until it is enabled again. Configuration, permission and connection errors write no marker.

If the stop happened during the initial copy, no change has been streamed yet, so the mirror drops its replication slot to keep it from retaining WAL on the primary. With `--object-store` it drops the slot only after the marker and the checkpoint are stored there. Without one it first truncates the destinations it had started copying, so a lost marker and checkpoint lead to a clean copy, not duplicate rows. If either step fails, the slot is kept and the log says so; drop it in PostgreSQL if the mirror stays stopped. A stop after streaming has started keeps the slot, which retains WAL until the mirror resumes, so [watch slot lag](#check-slot-lag).

To resume, fix or delete the row, leave the table out of `--tables`, or raise `--max-copy-row-mb`, then start once with `--clear-halt`, which deletes both copies of the marker. A raised limit alone does not clear the marker. `--clear-halt` has no environment variable, so a supervisor's persistent settings cannot clear a new marker on every restart.

### Rust example

The example builds a runner for an application that supplies a DSN and a destination sink, spilling huge transactions to disk above 32 MiB, stopping at a 4 GiB hard slot-lag threshold and isolating bad rows in a dead-letter table. Call `run_until_shutdown` for replication. The separate check uses a previously initialized destination and leaves repairs disabled unless the caller opts in.

<!-- test -->
```rust
use std::sync::Arc;
use trajectdb::streaming::pg_cdc::{
    PgCdcErrorPolicy, PgCdcSink, PgMirrorConfig, PgMirrorRunner,
    DEFAULT_PG_CDC_DLQ_TABLE,
};

fn runner(dsn: &str, sink: Arc<dyn PgCdcSink>) -> trajectdb::Result<PgMirrorRunner> {
    let mut cfg = PgMirrorConfig::from_dsn(
        dsn, "demo_slot", "demo_pub", "./demo.pgcd"
    )?;
    cfg.tables = vec!["public.orders".into()];
    cfg.tx_spill_threshold_bytes = Some(32 * 1024 * 1024);
    cfg.max_slot_lag_hard_abort_bytes = Some(4 * 1024 * 1024 * 1024);
    cfg.error_policy = PgCdcErrorPolicy::DeadLetter {
        table_name: DEFAULT_PG_CDC_DLQ_TABLE.into(),
    };
    PgMirrorRunner::new(cfg, sink)
}

fn verify(runner: &PgMirrorRunner, repair: bool) -> trajectdb::Result<()> {
    for report in runner.verify_parity_deep()? {
        if !report.matched {
            eprintln!("Drift on {}.{}", report.schema, report.pg_table);
            if repair {
                runner.heal_table_drift(&report)?;
            }
        }
    }
    Ok(())
}
```

### Verifying Deep Parity & Healing Drift

`verify` above checks every mirrored table: `verify_parity_deep` combines a row count with the 256-bit cryptographic row-set digest across every mirrored column, and `heal_table_drift` repairs only a table whose report does not match. Inspect the reports and back up the destination before you pass `repair = true`.

---

## 5. Querying Mirrored Tables in TrajectDB

Mirrored tables use `ReplacingMergeTree` keyed by the PostgreSQL primary key and versioned by LSN, so analytics queries with `FINAL` see deduplicated live state. PostgreSQL `numeric` and `date` columns arrive as `String` (see the [type map](#type-map)), so cast them before arithmetic or date comparison. An embedded mirror started with `--data` holds `./mirror-data` while it runs, so `trajectdb query --data` cannot open the directory at the same time. Stop the mirror with Ctrl+C first, as for the example order above. To query while the mirror runs, mirror into a running server with `--target-url` and query that server instead. OLAP aggregation over the mirrored orders, with FINAL dedup:

<!-- illustrative -->
```bash
trajectdb query --data ./mirror-data "SELECT status,
  COUNT(*) AS order_count, SUM(toInt64(total_cents)) AS gross_revenue_cents
  FROM orders FINAL
  WHERE toDateTime(created_at) >= toDateTime('2026-01-01')
  GROUP BY status"
```

### Type map {#type-map}

[PostgreSQL type conversion](https://github.com/future-agi/trajectdb/blob/main/src/streaming/pg_cdc.rs) wraps nullable columns in `Nullable`.

| PostgreSQL | TrajectDB |
| --- | --- |
| Boolean | `Bool` |
| Smallint, integer, bigint, OID | `Int64` |
| Real, double precision | `Float64` |
| Numeric, UUID, date, timestamp, timestamptz | `String` |
| JSON, JSONB, bytea, text, enums and other types | `String` |
| Arrays | `String` in PostgreSQL array syntax |

!!! note "Zero-Drift Guarantees & Honest Caveats"
    - Always ensure replicated tables have a **PRIMARY KEY** (or a unique `REPLICA IDENTITY USING INDEX`) so `UPDATE` and `DELETE` events map deterministically to TrajectDB rows. `REPLICA IDENTITY FULL` alone is not enough.
    - Incompatible column retypes (e.g., `TEXT -> INT8`) are intentionally **fail-closed** so corrupt data is never silently coerced; after an incompatible migration, [rebuild the mirror](#rebuild-with-a-replacement-slot) with a replacement slot and a clean destination.
    - Most cases in `tests/e2e_v120_pg_cdc_wire_hardening.rs` replay scripted protocol traffic from a mock PostgreSQL server; a few start a local PostgreSQL. Live-server tests are in `tests/e2e_live_pg_v2_suite.rs`, which runs the V2 options against a real server, and in the `tests/e2e_cdc_live_*.rs` files.

---

## Drop or replace a retired slot {#rebuild-with-a-replacement-slot}

To rebuild while preserving the existing slot and its pinned WAL position as a fallback, stop the previous consumer and start `pg-mirror` against a clean destination (a new `--data` directory, or a new `--target-prefix` / `--target-database` on a remote server) with an unused `--slot NEW_SLOT` and a fresh `--checkpoint` path. Verify the initial snapshot, live WAL changes, and parity before switching readers. Only retire the old slot when you no longer need to resume it — dropping the slot releases its WAL retention and invalidates the old checkpoint for resumption:

<!-- illustrative -->
```bash
psql -X -v ON_ERROR_STOP=1 -c "
  SELECT pg_drop_replication_slot(slot_name)
  FROM pg_replication_slots WHERE slot_name = 'demo_slot' AND NOT active"
```

If `--slot` already exists in PostgreSQL and no PGCD01 checkpoint exists at `--checkpoint`, `pg-mirror` fails closed by default. To rebuild **in place** under that condition, pass `--allow-rebootstrap-on-missing-checkpoint` (or set `TRAJECTDB_PG_ALLOW_REBOOTSTRAP_ON_MISSING_CHECKPOINT=1`). **Warning:** this flag truncates the resolved mirrored destination tables, drops the existing PostgreSQL replication slot (releasing its retained WAL position), recreates the slot, and runs a fresh snapshot — do not use it if you need to keep the original slot intact. It does the same when the slot is gone together with the checkpoint, so remove it from a permanent configuration. Without the flag, a first start into destinations that already hold rows keeps those rows and logs a warning.

To rebuild into the **same** destination while leaving the original slot in place, stop the previous consumer, keep `--slot` and add `--rebootstrap NEW_SLOT` with a fresh `--checkpoint` path. `NEW_SLOT` must be unused. `pg-mirror` creates it first, then truncates the resolved mirrored destination tables and runs a fresh snapshot. If `NEW_SLOT` already exists without a checkpoint, `pg-mirror` fails closed without touching any table. The original slot is not dropped, so it keeps retaining WAL until you drop it as shown above. `--rebootstrap` cannot be combined with `--allow-rebootstrap-on-missing-checkpoint` and has no environment variable.

<!-- illustrative -->
```bash
trajectdb pg-mirror --pg-host 127.0.0.1 --pg-port "${PGPORT:-5432}" \
  --pg-db "${PGDATABASE:?set PGDATABASE}" --pg-user demo_cdc \
  --pg-tls-mode disable --allow-private-endpoints \
  --slot demo_slot --rebootstrap demo_slot_new --publication demo_pub \
  --tables public.orders --data ./mirror-data --checkpoint ./demo_new.pgcd
```

Restart later with `--slot demo_slot_new --checkpoint ./demo_new.pgcd`. Readers see truncated tables until the new snapshot completes.

## Limits {#limits}

- **Tested sustained apply rate:** On a 32-vCPU Linux host mirroring PostgreSQL 17 (`peerdb` compatibility columns, 3 mirrored tables, ~270k rows in the primary churn table) with a 60 s `pgbench` burst of ~3.1k tx/s (~187k–191k tx, both with and without concurrent `ADD`/`RENAME COLUMN` DDL cycles), `pg-mirror` caught up in **14–17 s** after the burst ended with matching row counts, sums, and checksums across all three tables. This is a single tested workload on shared hardware (load average ~6–12), not a universal throughput guarantee; measure against your own schema, row size, network latency, and storage.
- **Upgrading mirrors with publication row filters or column lists:** A mirror bootstrapped on a build prior to publication filter and column-list discovery (such as v1.12.0 and earlier builds without this discovery) against a publication with a `WHERE` row filter or column list may already hold excluded rows or columns in its destination table and checkpoint. After upgrading, [rebuild the mirror](#rebuild-with-a-replacement-slot) into a clean destination (new `--data` directory or `--target-prefix` / `--target-database`) with an unused `--slot` and fresh `--checkpoint`, verify parity, and then drop the retired slot and old destination to purge any previously copied excluded data.
- Online `ADD COLUMN` does not backfill historical defaults. `DROP COLUMN` drops the column from the destination and records the name as retired in the checkpoint. Adding a retired name back drops the destination column and adds it again empty, so existing rows read `NULL` as they do in PostgreSQL. Committed changes are written before the drop, and the column's value is removed from rows that open transactions buffered before it for that source table (on a destination shared through `--table-route-override`, rows buffered for the other source tables keep their values). Replication stops with an explicit error naming the table and column, and that destination column is left as it was, when an open transaction has already spilled rows for that table to disk. When the recorded attnum of a missing column is still live in PostgreSQL, the mirror copies the table again, as for a back-to-back `DROP` and `ADD` below. A changed key or a change to a different destination type also stops replication when the relevant relation message arrives.
- Unpublished generated columns (`pg_attribute.attgenerated <> ''` on PostgreSQL 17 and earlier, PostgreSQL 18+ publications with `publish_generated_columns = none`, or virtual generated columns) are rejected at bootstrap with an explicit error naming the table and columns rather than being silently mirrored as `NULL` or skipped. To mirror a table that has generated columns, either exclude them with a PostgreSQL 15+ publication column list (for example, `FOR TABLE public.t (id, a)`), enable `publish_generated_columns = stored` on PostgreSQL 18+ to mirror stored generated columns (in both the initial snapshot and WAL updates), or materialize them as regular columns. Published generated columns are also checked against the reserved mirror metadata column names.
- A back-to-back `DROP` and `ADD` of the same name is detected because the column's `pg_attribute.attnum` in the live PostgreSQL catalog differs from the attnum the checkpoint recorded. The live catalog can be ahead of the decoded changes (after a restart or reconnect), and PostgreSQL can send a relation message before any change of the transaction that drops and re-adds the column, so the stream alone cannot place the drop among the changes around it. The mirror therefore truncates that destination table and copies it again from a consistent PostgreSQL snapshot, as for a column type change: the copy holds the final state of every transaction its snapshot sees, so changes those transactions made before or after the drop are not applied on top of it, and their later relation messages do not change the destination schema. If the re-added column has a different destination type (for example `text` dropped and re-added as `int`), the destination column is dropped and re-added with the new type before the copy. The copy is proportional to table size. On a destination shared by several sources through `--table-route-override`, replication stops with an error naming the table and column instead, as for a type change that needs a re-snapshot. Inside the locked copy snapshot, the destination's columns are made to match the live catalog the copy reads, so a column that PostgreSQL added or dropped after the drop and re-add, which the copy already reflects, is also added or dropped on the destination (a dropped one is recorded as retired). With `--pgoutput-streaming` and `--pgoutput-two-phase`, schema changes from an in-progress streamed or prepared transaction are deferred until `StreamCommit` or `CommitPrepared`, and touched tables are checked against the live catalog before buffered changes are applied: a committed `DROP` + `ADD` or non-coercible retype triggers the consistent re-copy (discarding buffered pre-DDL changes for that table), a committed incompatible retype or shared-destination re-copy stops replication before applying the transaction, and an aborted or rolled-back transaction leaves the destination unchanged.
- `RENAME COLUMN` on a non-key column is applied to the destination in place. A relation message that lacks a tracked column name and carries a new one is treated as a possible rename and checked against the live `pg_attribute`. It is applied as a rename when the checkpoint's recorded attnum for the old name matches the live attnum of the new name. For a chain of renames that PostgreSQL has already moved past, it is also applied when exactly one name is missing and one is new, the old attnum is still live under another name, the new name is not live, and both columns map to the same destination type. Committed changes are written before the rename, and rows buffered in memory by open transactions are rewritten to the new name. When the checkpoint has no recorded attnum for a missing non-key column paired with a new column (for example, `ADD COLUMN` followed by `RENAME COLUMN` while the mirror is behind or stopped), or the old attnum is still live but no new name matches it, `pg-mirror` does not guess a rename: on a non-shared destination it reconciles the table with the live catalog via `TRUNCATE` and a consistent re-copy (as for a back-to-back `DROP` and re-`ADD`), and on a shared destination (`--table-route-override`) replication stops with an error pointing to [rebuild the mirror](#rebuild-with-a-replacement-slot). Replication also stops with an explicit error pointing to [rebuild the mirror](#rebuild-with-a-replacement-slot), before any destination column of that table is renamed or dropped, when the rename targets a key column, when the `pg_attribute` lookup fails or returns no columns, or when an open transaction has already spilled rows for that table to disk, or has spilled so many rows that the mirror can no longer tell which tables they belong to.
- `varchar` to `text`, and `varchar(n)` to an unbounded or longer `varchar`, are recorded without touching the destination. Existing values are kept, so a `USING` expression that changes values during such a retype is not reflected. Any other type or type-modifier change that keeps the destination type, such as `int4` to `int8`, a `numeric` precision or scale change or `timestamp` to `timestamptz`, truncates that destination table and copies it again from a consistent PostgreSQL snapshot, because PostgreSQL may have rewritten every row (`ALTER COLUMN ... TYPE ... USING`). The copy is proportional to table size. If it fails, replication stops with an error naming the table and column, and a new bootstrap is required. A change to a different destination type, such as `text` to `integer`, stops replication.
- A first start stops with an error, before it creates a slot or truncates anything, when a table in `--tables` is not published, when row-level security policies apply to the mirror's role (a copy would miss the rows they hide), or when an existing destination table is sorted by columns outside the mirror key. `INCLUDE` columns of an index are not part of the key. The same checks apply before a table is copied later.
- New published tables can be backfilled. Reintroducing tables removed from the publication or `--tables`, or changing publication mappings, can stop replication. Historical checkpoints cannot prove the absence of past gaps or column reuse. Verify those migrations separately.
- A destination shared by several sources through `--table-route-override` is never truncated by a late-table backfill. Restarting an interrupted backfill of one of those sources, copying it again after it left and rejoined the publication (while the mirror runs or across a restart) or `--tables`, or copying it again after a column type change that needs a re-snapshot, stops the mirror with an error naming the table; [rebuild the mirror](#rebuild-with-a-replacement-slot) with a replacement slot and a clean destination. The destination has no per-source column, so the sources' key values must never overlap, for example leaf partitions of one partitioned table whose primary key includes the partition key. Rows with the same key from different sources overwrite or delete each other, and the mirror does not detect this.
- A PostgreSQL `TRUNCATE` of one source of a shared destination does not truncate the destination. The mirror deletes the destination keys that no sibling source currently holds in PostgreSQL, at a version just below the truncating transaction's own changes, so rows that transaction inserts after the `TRUNCATE` stay live. Changes the same transaction made to the truncated source before the `TRUNCATE` are superseded by it, as in PostgreSQL: rows it inserted or updated before the `TRUNCATE` are not written, and rows from earlier transactions are deleted. Changes to sibling sources in that transaction are kept. This holds for transactions buffered in memory, spilled to disk and streamed in progress, and for every relation a `TRUNCATE a, b` or `TRUNCATE ... CASCADE` lists. A `TRUNCATE` rolled back to a savepoint supersedes nothing.
- Pending prepared transactions hold `confirmed_flush_lsn` and standby acknowledgements at or below the oldest pending `prepare_lsn`. Check `pg_prepared_xacts` for unresolved transactions. Sustained lag can reach the configured hard abort threshold. A restart replays from that position and skips commits that were already applied.
- PostgreSQL does not send a large (TOAST) value again when an update keeps it, so the mirror takes it from the destination row. When an interrupted mirror gets an update again after a later change has deleted or moved that row, it waits for the later change before it saves its position. An update whose row is missing for any other reason is a row error.

## Not supported

A keyless table, a TOASTed primary key, an unpublished generated column (including virtual generated columns, generated columns on PostgreSQL 17 and earlier, or stored generated columns when `publish_generated_columns = none` unless excluded by a PostgreSQL 15+ publication column list) or a PostgreSQL client certificate cannot be used here. A missing prepared or streamed transaction buffer stops replication. Parity repair cannot reconstruct that state.

After a rejected schema change or missing transaction, keep the old destination and checkpoint. Resolve pending transactions with the PostgreSQL owner. Start a clean destination with a fresh slot, checkpoint and verified publication selection. Verify both the snapshot and subsequent WAL changes before switching readers. Monitor retained WAL and retire the old slot only after verification.
