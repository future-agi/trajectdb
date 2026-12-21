//! Native Pure-Rust Zero-Crate PostgreSQL Logical Replication (`pgoutput`) CDC Mirror.
//!
//! Mirrors PostgreSQL OLTP tables into TrajectDB `ReplacingMergeTree` `.ctseg` tables (either
//! directly into an embedded [`TrajectDb`] or over gzip-compressed ClickHouse HTTP to a TrajectDB
//! Coordinator) with zero external containers (no PeerDB, no Debezium, no Temporal, no Kafka
//! Connect) and zero new external Rust crates.
//!
//! ## Stability & Durability Invariants
//! 1. **Zero-Gap Transactional Snapshot + WAL Handoff:** Fresh bootstraps create the logical
//!    replication slot with `EXPORT_SNAPSHOT`, open a `REPEATABLE READ READ ONLY` snapshot
//!    transaction pinned with `SET TRANSACTION SNAPSHOT`, stream every table via bounded
//!    `COPY ... TO STDOUT`, and resume `START_REPLICATION` from the exact `consistent_point_lsn`.
//! 2. **Two-Phase Flush-Before-ACK & 2PC (`pgoutput_two_phase`) Limits:**
//!    `StandbyStatusUpdate(flush_lsn)` is **never** sent to PostgreSQL until (a) all rows in the
//!    committed transaction batch are durably acknowledged by TrajectDB AND (b) the local atomic
//!    `0600` checkpoint (`PGCD01`, optionally KMS-encrypted at rest when a `KeyRing` is configured)
//!    has fsynced `confirmed_flush_lsn`. Optional S3/GCS remote checkpoint mirroring is throttled
//!    (>= 2s) and best-effort after local fsync. Crash/SIGKILL replay is idempotent across
//!    ordinary `Commit`, `StreamCommit`, and `CommitPrepared` transactions (intra-TX duplicate PK
//!    ops are coalesced per segment, rows carry unshifted monotonic `commit_end_lsn` valid up to
//!    8.0 Exabytes of WAL, and `applied_end_lsn` consistently skips already-applied commits of
//!    every commit type during 2PC replay windows; note that replaying a `pgoutput_streaming=true`
//!    commit containing an unchanged-TOAST `UPDATE` after a subsequent already-applied `TRUNCATE`
//!    can still fail closed on TOAST hydration).
//!    - **2PC Scope (`pgoutput_two_phase`):** 2PC decoding requires PostgreSQL 15+ (`pgoutput`
//!      v3+) and is configurable via [`PgMirrorConfig::pgoutput_two_phase`] and
//!      `trajectdb pg-mirror --pgoutput-two-phase`. While any prepared transaction is pending,
//!      `confirmed_flush_lsn` and `StandbyStatusUpdate` are pinned at or below the oldest pending
//!      `prepare_lsn` (monotonically, never regressing below an already-acknowledged LSN, and
//!      retaining the earliest hold across overlapping prepared transactions until the group
//!      resolves) so restart replays `PREPARE` before `COMMIT PREPARED`. Long-pending prepared
//!      transactions combined with ongoing WAL traffic increase slot lag and will trip
//!      `max_slot_lag_hard_abort_bytes` if configured.
//!    - **Fail-Closed Unknown-GID / Missing-Stream Recovery:** If `COMMIT PREPARED` arrives for an
//!      unknown `gid` (e.g. a slot upgraded from an older build that acked past `PREPARE`), or
//!      `STREAM PREPARE`/`STREAM COMMIT` arrives without a matching `STREAM START`, the runner
//!      halts permanently with `DbError::Corruption` rather than silently committing 0 rows. To
//!      unblock: inspect `pg_prepared_xacts`, remove the stale `PGCD01` checkpoint file (local and
//!      remote if configured), and restart with `--allow-rebootstrap-on-missing-checkpoint` (which
//!      drops the stale slot, truncates targets, and re-snapshots cleanly under one `EXPORT_SNAPSHOT`).
//! 3. **Transaction Atomicity & Bounded Memory:** Operations between `Begin ('B')` and `Commit ('C')`
//!    are buffered under hard `max_tx_buffer_bytes` / `max_tx_buffer_ops` caps and applied only on
//!    commit — rolled-back PostgreSQL transactions never leak into TrajectDB.
//! 4. **PK-Change Tombstones & Unchanged TOAST Preservation:** Updates that change primary-key
//!    columns emit a deterministic tombstone for the old PK plus an upsert for the new PK; `'u'`
//!    unchanged TOAST columns are hydrated from the existing TrajectDB row by PK and fail closed
//!    if the prior value is missing or `NULL` so large TOAST blobs are never overwritten with `NULL`.
//! 5. **Live Schema Evolution & Auto-Reconnect:** `Relation ('R')` messages track `pg_attribute`
//!    `attnum` and `atttypmod` to apply `ADD COLUMN`, `DROP COLUMN`, and non-PK `RENAME COLUMN`
//!    in place (failing closed if a rename cannot be verified or targets a PK column), re-snapshot
//!    on non-binary-coercible retypes, and reconnect on transient socket drops from `confirmed_flush_lsn`.
//!    Committed-but-unflushed batches are written to the sink before any schema change is applied,
//!    and in-RAM rows buffered by in-flight transactions are rewritten to the renamed column (a
//!    rename while an in-flight transaction has spilled rows for that table fails closed).
//! 6. **Security:** Pure-Rust `SCRAM-SHA-256` (RFC 5802 with server-signature verification), `MD5`,
//!    and `STARTTLS` (`SSLRequest`), SSRF validation via [`connect_validated_stream`], strict
//!    SQL-identifier validation, `MAX_PG_WIRE_FRAME_BYTES` pre-allocation bounds, and `SecretString`
//!    credential zeroization.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::write::GzEncoder;
use flate2::Compression;

use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{zeroize_bytes, KeyRing};
use crate::crypto::blake3::{hmac_sha256, sha256, Blake3Hasher};
use crate::crypto::crc32c::crc32c;
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig};
use crate::engine::TrajectDb;
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::storage::custom_tables::{CtColPred, CustomColType, CustomRow};
use crate::storage::object_store::ObjectStore;
use crate::streaming::{
    connect_validated_stream, load_sealed_envelope, parse_host_port, save_sealed_envelope,
    NetworkEndpointPolicy, SecretString, MAX_STREAMING_STATE_FILE_BYTES,
};

/// Hard cap on any single PostgreSQL wire message body (64 MiB) enforced before allocation.
pub const MAX_PG_WIRE_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// Hard cap on a single PostgreSQL `COPY ... TO STDOUT` row line (64 MiB).
pub const MAX_PG_COPY_LINE_BYTES: usize = 64 * 1024 * 1024;
/// Hard cap on columns per relation to prevent pathological wire payloads.
pub const MAX_PG_RELATION_COLUMNS: usize = 4096;
/// Hard cap on HTTP sink response body bytes (64 MiB, aligned with `MAX_PG_WIRE_FRAME_BYTES`
/// so unchanged-TOAST hydration queries can return large TOAST blobs cleanly).
pub const MAX_SINK_HTTP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Largest accepted `max_copy_row_bytes` (128 MiB of COPY wire text). A copied row is held in
/// memory several times while it is decoded and inserted, and the local sink's custom-table WAL
/// frame holds at most 128 MiB, so larger rows could not be stored even if they were read.
pub const MAX_PG_COPY_ROW_LIMIT_BYTES: usize = 128 * 1024 * 1024;
/// Durable checkpoint file magic header (`PGCD01`).
pub const PG_CDC_CHECKPOINT_MAGIC: &[u8; 6] = b"PGCD01";
const PG_CDC_CHECKPOINT_AAD: &[u8] = b"trajectdb.streaming.pg_cdc.v1";
/// Sealed halt marker magic (`PGHL01`), stored next to the checkpoint as `<checkpoint>.halt`.
pub const PG_CDC_HALT_MAGIC: &[u8; 6] = b"PGHL01";
const PG_CDC_HALT_AAD: &[u8] = b"trajectdb.streaming.pg_cdc.halt.v1";
/// Spill-to-disk transaction frame magic (`PGSP`).
const PG_CDC_SPILL_MAGIC: &[u8; 4] = b"PGSP";
const PG_CDC_SPILL_AAD: &[u8] = b"trajectdb.streaming.pg_cdc.spill.v1";
/// Default prefix for PostgreSQL `pg_logical_emit_message` safe idle-slot heartbeats.
pub const PG_CDC_HEARTBEAT_PREFIX: &str = "trajectdb_hb";
/// Default Dead-Letter Queue table name when `PgCdcErrorPolicy::DeadLetter` is enabled.
pub const DEFAULT_PG_CDC_DLQ_TABLE: &str = "_trajectdb_cdc_dlq";

/// Row-level error handling policy for [`PgMirrorRunner`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PgCdcErrorPolicy {
    /// Fail closed on any row decode / PK / TOAST hydration error (default — zero silent loss).
    #[default]
    FailClosed,
    /// Route poison-pill row errors into a queryable TrajectDB Dead-Letter Queue table instead
    /// of stalling healthy tables.
    DeadLetter { table_name: String },
}

/// PostgreSQL epoch (`2000-01-01T00:00:00Z`) minus Unix epoch (`1970-01-01T00:00:00Z`) in micros.
const PG_EPOCH_UNIX_MICROS: i64 = 946_684_800_000_000;

/// SSLRequest wire magic (`80877103` = `1234 << 16 | 5679`).
const PG_SSL_REQUEST_CODE: u32 = 80_877_103;
/// Protocol v3.0 startup version (`3 << 16`).
const PG_PROTOCOL_V3: u32 = 196_608;
/// Maximum concurrent connections served by the lightweight `/metrics` & `/readyz` HTTP listener.
const MAX_METRICS_CONNS: usize = 16;

// ============================================================================
// Configuration, Compatibility Columns & Telemetry
// ============================================================================

/// TLS negotiation mode for outbound PostgreSQL connections.
///
/// Note: Whenever TLS is negotiated (`Prefer` when PostgreSQL replies `'S'`, `Require`,
/// `VerifyCa`, or `VerifyFull`), TrajectDB enforces strict WebPKI CA + hostname verification
/// (`verify-full`, TLS 1.2 + TLS 1.3) via `rustls` against `--pg-ca-cert` (or host root CAs).
/// `Require`, `VerifyCa`, and `VerifyFull` all enforce identical `verify-full` verification.
/// Use `pg_tls_server_name` when connecting via IP or tunnel whose certificate SAN differs from
/// `pg_host`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PgTlsMode {
    /// Plaintext TCP (no `SSLRequest`).
    Disable,
    /// Send `SSLRequest`; if server replies `'S'`, upgrade to TLS with full WebPKI CA + hostname
    /// verification (`verify-full`) via `rustls`; fall back to plaintext on `'N'` (still refuses
    /// cleartext password authentication).
    #[default]
    Prefer,
    /// Send `SSLRequest`; fail closed unless server upgrades to TLS. Enforces full WebPKI CA +
    /// hostname verification (`verify-full`) via `rustls`.
    Require,
    /// Send `SSLRequest`; fail closed unless server upgrades to TLS. Enforces full WebPKI CA +
    /// hostname verification (`verify-full`) via `rustls` (stricter than libpq's CA-only mode).
    VerifyCa,
    /// Send `SSLRequest`; fail closed unless server upgrades to TLS. Enforces full WebPKI CA +
    /// hostname verification (`verify-full`) via `rustls`.
    VerifyFull,
}

impl PgTlsMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disable" | "off" | "none" => Ok(Self::Disable),
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "verify-ca" | "verify_ca" => Ok(Self::VerifyCa),
            "verify-full" | "verify_full" => Ok(Self::VerifyFull),
            other => Err(DbError::InvalidArgument(format!(
                "invalid pg tls mode '{other}' (expected disable|prefer|require|verify-ca|verify-full)"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::VerifyCa => "verify-ca",
            Self::VerifyFull => "verify-full",
        }
    }
}

/// Naming convention for CDC version/tombstone metadata columns on mirrored TrajectDB tables.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PgCdcCompatColumns {
    /// Drop-in PeerDB column names (`_peerdb_version`, `_peerdb_is_deleted`, `_peerdb_synced_at`).
    #[default]
    PeerDb,
    /// TrajectDB / ClickHouse native names (`_version`, `is_deleted`, `_synced_at`).
    Native,
}

impl PgCdcCompatColumns {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "peerdb" | "peer_db" => Ok(Self::PeerDb),
            "native" | "trajectdb" | "clickhouse" => Ok(Self::Native),
            other => Err(DbError::InvalidArgument(format!(
                "invalid compat columns mode '{other}' (expected peerdb|native)"
            ))),
        }
    }

    pub fn version_col(&self) -> &'static str {
        match self {
            Self::PeerDb => "_peerdb_version",
            Self::Native => "_version",
        }
    }

    pub fn is_deleted_col(&self) -> &'static str {
        match self {
            Self::PeerDb => "_peerdb_is_deleted",
            Self::Native => "is_deleted",
        }
    }

    pub fn synced_at_col(&self) -> &'static str {
        match self {
            Self::PeerDb => "_peerdb_synced_at",
            Self::Native => "_synced_at",
        }
    }
}

fn validate_pg_cdc_metadata_names<'a>(
    schema: &str,
    pg_table: &str,
    columns: impl IntoIterator<Item = &'a str>,
    compat: PgCdcCompatColumns,
) -> Result<()> {
    let reserved = [compat.version_col(), compat.is_deleted_col(), compat.synced_at_col()];
    if let Some(name) = columns.into_iter().find(|name| reserved.contains(name)) {
        let mode = match compat {
            PgCdcCompatColumns::PeerDb => "PeerDB",
            PgCdcCompatColumns::Native => "native",
        };
        return Err(DbError::InvalidArgument(format!(
            "PostgreSQL table '{schema}.{pg_table}' has source column '{name}', which is reserved for {mode} pg-mirror metadata; rename the source column and restart; if it was added after the table was copied, also leave the table out with --tables or rebuild the mirror into a clean destination (see the PostgreSQL CDC guide)"
        )));
    }
    Ok(())
}

/// Restrict catalog queries to real, non-dropped attributes without excluding generated columns.
/// Generated source columns must be checked against the CDC metadata names and evaluated against
/// publication support before any writes begin.
fn pg_cdc_attribute_predicate(schema: &str, pg_table: &str) -> String {
    format!(
        "n.nspname = '{schema}' AND c.relname = '{pg_table}' AND a.attnum > 0 AND NOT a.attisdropped",
        schema = schema,
        pg_table = pg_table
    )
}

fn pg_cdc_attribute_query(schema: &str, pg_table: &str, projection: &str) -> String {
    format!(
        "SELECT {projection} FROM pg_attribute a JOIN pg_class c ON a.attrelid = c.oid JOIN pg_namespace n ON c.relnamespace = n.oid WHERE {predicate} ORDER BY a.attnum",
        projection = projection,
        predicate = pg_cdc_attribute_predicate(schema, pg_table),
    )
}

fn pg_cdc_live_attnums_query(
    schema: &str,
    pg_table: &str,
    include_stored_generated: bool,
) -> String {
    let generated_filter = if include_stored_generated {
        "a.attgenerated IN ('', 's')"
    } else {
        "a.attgenerated = ''"
    };
    format!(
        concat!(
            "SELECT a.attname, a.attnum::bigint ",
            "FROM pg_attribute a ",
            "JOIN pg_class c ON a.attrelid = c.oid ",
            "JOIN pg_namespace n ON c.relnamespace = n.oid ",
            "WHERE n.nspname = '{schema}' AND c.relname = '{pg_table}' ",
            "  AND a.attnum > 0 AND NOT a.attisdropped AND {generated_filter} ",
            "ORDER BY a.attnum"
        ),
        schema = schema,
        pg_table = pg_table,
        generated_filter = generated_filter,
    )
}

/// Configuration for [`PgMirrorRunner`].
#[derive(Clone)]
pub struct PgMirrorConfig {
    pub pg_host: String,
    pub pg_port: u16,
    pub pg_database: String,
    pub pg_user: String,
    pub pg_password: SecretString,
    pub pg_tls_mode: PgTlsMode,
    pub pg_tls_config: Option<TlsClientConfig>,
    /// Optional TLS SNI hostname override (useful when connecting via IP / Cloud SQL / SSH tunnel).
    pub pg_tls_server_name: Option<String>,
    pub network_policy: NetworkEndpointPolicy,
    /// PostgreSQL logical replication slot name (`^[a-z0-9_]{1,63}$`).
    pub slot_name: String,
    /// PostgreSQL publication name (`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`).
    pub publication_name: String,
    /// Explicit list of tables to mirror (`"public.orders"` or `"orders"`). When empty, all
    /// tables belonging to `publication_name` are mirrored.
    pub tables: Vec<String>,
    /// Optional prefix prepended to destination table names in TrajectDB.
    pub target_table_prefix: Option<String>,
    /// Metadata column convention (`PeerDb` or `Native`).
    pub compat_columns: PgCdcCompatColumns,
    /// Automatically create `publication_name` for `tables` if it does not yet exist.
    pub auto_create_publication: bool,
    /// Apply PostgreSQL `TRUNCATE` events to mirrored TrajectDB tables (default `true`).
    pub apply_truncate: bool,
    /// Maximum rows per initial snapshot batch.
    pub snapshot_batch_rows: usize,
    /// Maximum encoded JSON bytes per initial snapshot batch.
    pub snapshot_batch_bytes: usize,
    /// Maximum rows buffered per WAL flush batch across complete transactions.
    pub flush_max_rows: usize,
    /// Maximum elapsed time before flushing buffered complete transactions.
    pub flush_interval: Duration,
    /// Hard upper bound on buffered bytes for a single uncommitted transaction (64 MiB default).
    pub max_tx_buffer_bytes: usize,
    /// Hard upper bound on buffered operations for a single uncommitted transaction.
    pub max_tx_buffer_ops: usize,
    /// Interval between periodic `StandbyStatusUpdate` heartbeats to PostgreSQL.
    pub status_interval: Duration,
    /// Socket connect / read / write timeout.
    pub socket_timeout: Duration,
    /// Initial backoff delay after a transient replication drop.
    pub reconnect_base_delay: Duration,
    /// Maximum backoff delay after repeated transient drops.
    pub reconnect_max_delay: Duration,
    /// Optional WAL lag byte threshold; exceeding it sets `lag_alert_active` metric.
    pub max_slot_lag_bytes: Option<u64>,
    /// Optional emergency WAL lag ceiling: exceeding it trips the circuit breaker with a fatal
    /// error that stops the mirror. The slot still retains `pg_wal` afterwards.
    pub max_slot_lag_hard_abort_bytes: Option<u64>,
    /// `pgoutput` logical replication protocol version (`1..=4`; default `1`).
    /// Setting `2` enables PG 14+ streaming (`'S'/'E'/'c'/'A'`), `3` adds PG 15+ two-phase commit
    /// (`'b'/'P'/'K'/'r'/'p'`), `4` enables PG 16+ extended `StreamAbort` (streaming uses `streaming 'on'`).
    pub pgoutput_proto_version: u8,
    /// Enable `pgoutput` v2+ streaming of large in-progress transactions (`streaming 'on'`).
    pub pgoutput_streaming: bool,
    /// Enable `pgoutput` v3+ two-phase commit decoding (`two_phase 'true'`).
    pub pgoutput_two_phase: bool,
    /// Request PostgreSQL `pg_logical_emit_message` frames (`messages 'true'`) for safe idle heartbeats.
    pub pgoutput_messages: bool,
    /// Create publications with `WITH (publish_via_partition_root = true)` when auto-creating.
    pub publish_via_partition_root: bool,
    /// Optional `"schema.table" -> "target_table"` routing overrides (e.g. routing child partitions
    /// `public.events_2026_01` into unified TrajectDB table `events`). Several overridden sources
    /// may share one destination only with identical columns and keys, and their key values must
    /// never overlap (the destination has no per-source column). A `TRUNCATE` of one source of a
    /// shared destination tombstones only rows absent from every sibling source, and supersedes
    /// the changes the same transaction made to that source before it, and any re-copy
    /// of a source that already wrote to a shared destination fails closed (`TRA-6`/`TRA-154`).
    pub table_route_overrides: BTreeMap<String, String>,
    /// Number of concurrent `EXPORT_SNAPSHOT` `CTID`-range `COPY` workers (default `1`).
    pub snapshot_parallelism: usize,
    /// Optional RAM spill threshold per in-flight transaction. When `Some(bytes)`, transactions
    /// exceeding `bytes` transparently spill CRC32C-verified (and KMS-AEAD-encrypted when `key_ring`
    /// is configured) frames to a `0600` temp file up to `max_tx_spill_bytes` and stream commits in
    /// bounded chunks. Note: spilled transactions containing `DELETE` ops still track active deleted
    /// PKs in memory during Pass 1 to preserve last-op-wins semantics across chunk boundaries.
    pub tx_spill_threshold_bytes: Option<usize>,
    /// Hard disk cap per spilled transaction (default `4 GiB`).
    pub max_tx_spill_bytes: u64,
    /// Optional periodic idle-slot `pg_logical_emit_message` heartbeat interval to safely advance
    /// `confirmed_flush_lsn` and reclaim `pg_wal` on low-traffic publications.
    pub heartbeat_interval: Option<Duration>,
    /// Maximum cached rows in the in-memory bounded TOAST hydration cache (default `65536`).
    pub toast_cache_max_entries: usize,
    /// Maximum cached bytes in the in-memory bounded TOAST hydration cache (default `64 MiB`).
    pub toast_cache_max_bytes: usize,
    /// Row-level poison-pill error policy (`FailClosed` default or `DeadLetter`).
    pub error_policy: PgCdcErrorPolicy,
    /// Path to durable KMS-encrypted checkpoint file (`PGCD01`).
    pub checkpoint_path: PathBuf,
    /// Allow dropping an existing PostgreSQL replication slot and truncating/re-bootstrapping all
    /// mirrored target tables when no durable `PGCD01` checkpoint file is found (default: `false`,
    /// fail-closed so a missing checkpoint never drops a live or externally created slot).
    pub allow_rebootstrap_on_missing_checkpoint: bool,
    /// `slot_name` is an unused replacement slot (`pg-mirror --rebootstrap NEW_SLOT`): when no
    /// `PGCD01` checkpoint exists, create the slot first, then truncate every resolved destination
    /// and re-snapshot. A slot that already exists without a checkpoint still fails closed, and
    /// the previous slot is never touched (default: `false`).
    pub rebootstrap: bool,
    /// Optional KMS KeyRing used to encrypt `checkpoint_path` at rest.
    pub key_ring: Option<Arc<KeyRing>>,
    /// Optional Object Store mirror of the checkpoint, as `(store, object key)`. The runner's
    /// checkpoint saves write the local file first and then PUT it here (non-forced saves at most
    /// once every 2 s). [`PgMirrorRunner::new`] reads it only when the local file is missing, and
    /// then writes it to `checkpoint_path`. [`PgMirrorRunner::verify_parity_deep`] and
    /// [`PgMirrorRunner::heal_table_drift`] also read it when they reload the checkpoint (the
    /// catch-up wait in `verify_parity_deep` at most every 250 ms) and never write the local file
    /// from it. A GET error other than not-found, or an object that fails size, integrity or
    /// decryption checks, makes them return that error.
    pub checkpoint_object_store: Option<(Arc<dyn ObjectStore>, String)>,
    /// Largest `COPY ... TO STDOUT` row, in wire bytes, that the initial copy and late-table
    /// backfills accept (default 64 MiB, at most 128 MiB). Hex-encoded `bytea` takes about two
    /// wire bytes per stored byte. Streamed WAL changes keep the fixed 64 MiB message limit, and
    /// the HTTP sink keeps its own 64 MiB request limit.
    pub max_copy_row_bytes: usize,
    /// Delete the halt marker (`<checkpoint>.halt` and its Object Store copy) before the first
    /// session, so a mirror stopped by a row it could not copy starts again (default `false`).
    pub clear_halt: bool,
}

impl std::fmt::Debug for PgMirrorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgMirrorConfig")
            .field("pg_host", &self.pg_host)
            .field("pg_port", &self.pg_port)
            .field("pg_database", &self.pg_database)
            .field("pg_user", &self.pg_user)
            .field("pg_password", &self.pg_password)
            .field("pg_tls_mode", &self.pg_tls_mode)
            .field("slot_name", &self.slot_name)
            .field("publication_name", &self.publication_name)
            .field("tables", &self.tables)
            .field("compat_columns", &self.compat_columns)
            .field("checkpoint_path", &self.checkpoint_path)
            .finish()
    }
}

impl PgMirrorConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pg_host: impl Into<String>,
        pg_port: u16,
        pg_database: impl Into<String>,
        pg_user: impl Into<String>,
        pg_password: impl Into<String>,
        slot_name: impl Into<String>,
        publication_name: impl Into<String>,
        checkpoint_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            pg_host: pg_host.into(),
            pg_port,
            pg_database: pg_database.into(),
            pg_user: pg_user.into(),
            pg_password: SecretString::new(pg_password),
            pg_tls_mode: PgTlsMode::Prefer,
            pg_tls_config: None,
            pg_tls_server_name: None,
            network_policy: NetworkEndpointPolicy::default(),
            slot_name: slot_name.into(),
            publication_name: publication_name.into(),
            tables: Vec::new(),
            target_table_prefix: None,
            compat_columns: PgCdcCompatColumns::PeerDb,
            auto_create_publication: false,
            apply_truncate: true,
            snapshot_batch_rows: 4096,
            snapshot_batch_bytes: 8 * 1024 * 1024,
            flush_max_rows: 4096,
            flush_interval: Duration::from_millis(250),
            max_tx_buffer_bytes: 64 * 1024 * 1024,
            max_tx_buffer_ops: 250_000,
            status_interval: Duration::from_secs(10),
            socket_timeout: Duration::from_secs(30),
            reconnect_base_delay: Duration::from_millis(250),
            reconnect_max_delay: Duration::from_secs(30),
            max_slot_lag_bytes: Some(4 * 1024 * 1024 * 1024), // 4 GiB default alert threshold
            max_slot_lag_hard_abort_bytes: None,
            pgoutput_proto_version: 1,
            pgoutput_streaming: false,
            pgoutput_two_phase: false,
            pgoutput_messages: false,
            publish_via_partition_root: false,
            table_route_overrides: BTreeMap::new(),
            snapshot_parallelism: 1,
            tx_spill_threshold_bytes: None,
            max_tx_spill_bytes: 4 * 1024 * 1024 * 1024, // 4 GiB spill ceiling
            heartbeat_interval: None,
            toast_cache_max_entries: 65_536,
            toast_cache_max_bytes: 64 * 1024 * 1024,
            error_policy: PgCdcErrorPolicy::FailClosed,
            checkpoint_path: checkpoint_path.into(),
            allow_rebootstrap_on_missing_checkpoint: false,
            rebootstrap: false,
            key_ring: None,
            checkpoint_object_store: None,
            max_copy_row_bytes: MAX_PG_COPY_LINE_BYTES,
            clear_halt: false,
        }
    }

    /// Parse a PostgreSQL DSN (`postgres://user:pass@host:port/db?sslmode=require`) into a config.
    pub fn from_dsn(
        dsn: &str,
        slot_name: impl Into<String>,
        publication_name: impl Into<String>,
        checkpoint_path: impl Into<PathBuf>,
    ) -> Result<Self> {
        let rest = dsn
            .strip_prefix("postgresql://")
            .or_else(|| dsn.strip_prefix("postgres://"))
            .ok_or_else(|| {
                DbError::InvalidArgument(
                    "PostgreSQL DSN must start with postgres:// or postgresql://".into(),
                )
            })?;
        let (authority_and_path, query) = match rest.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (rest, None),
        };
        let (authority, db_part) = match authority_and_path.split_once('/') {
            Some((a, d)) => (a, d),
            None => (authority_and_path, "postgres"),
        };
        let database = percent_decode(db_part.trim_matches('/'))?;
        let database = if database.is_empty() {
            "postgres".to_string()
        } else {
            database
        };
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        let (user, password) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((usr, pwd)) => (percent_decode(usr)?, percent_decode(pwd)?),
                None => (percent_decode(u)?, String::new()),
            },
            None => ("postgres".to_string(), String::new()),
        };
        let (host, port) = parse_host_port(hostport, Some(5432))?;
        let mut cfg = Self::new(
            host,
            port,
            database,
            user,
            password,
            slot_name,
            publication_name,
            checkpoint_path,
        );
        if let Some(q) = query {
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                if k.eq_ignore_ascii_case("sslmode") {
                    cfg.pg_tls_mode = PgTlsMode::parse(&percent_decode(v)?)?;
                }
            }
        }
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        validate_pg_slot_name(&self.slot_name)?;
        validate_pg_ident(&self.publication_name, "publication_name")?;
        if self.pg_host.trim().is_empty() {
            return Err(DbError::InvalidArgument("pg_host must not be empty".into()));
        }
        if self.pg_port == 0 {
            return Err(DbError::InvalidArgument("pg_port must be non-zero".into()));
        }
        if self.pg_database.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "pg_database must not be empty".into(),
            ));
        }
        if self.pg_user.trim().is_empty() {
            return Err(DbError::InvalidArgument("pg_user must not be empty".into()));
        }
        if let Some(ref pfx) = self.target_table_prefix {
            validate_pg_ident(pfx, "target_table_prefix")?;
        }
        for tbl in &self.tables {
            let _ = parse_schema_table(tbl)?;
        }
        if !(1..=4).contains(&self.pgoutput_proto_version) {
            return Err(DbError::InvalidArgument(format!(
                "pgoutput_proto_version must be 1..=4, got {}",
                self.pgoutput_proto_version
            )));
        }
        if self.snapshot_parallelism == 0 || self.snapshot_parallelism > 64 {
            return Err(DbError::InvalidArgument(format!(
                "snapshot_parallelism must be 1..=64, got {}",
                self.snapshot_parallelism
            )));
        }
        for (src, dst) in &self.table_route_overrides {
            let _ = parse_schema_table(src)?;
            validate_pg_ident(dst, "table_route_override")?;
        }
        if let PgCdcErrorPolicy::DeadLetter { ref table_name } = self.error_policy {
            validate_pg_ident(table_name, "dlq_table")?;
        }
        if self.rebootstrap && self.allow_rebootstrap_on_missing_checkpoint {
            return Err(DbError::InvalidArgument(
                "--rebootstrap (unused replacement slot) and --allow-rebootstrap-on-missing-checkpoint (drop the existing slot) are conflicting rebootstrap modes; pass only one".into(),
            ));
        }
        if self.max_copy_row_bytes < 1024 * 1024
            || self.max_copy_row_bytes > MAX_PG_COPY_ROW_LIMIT_BYTES
        {
            return Err(DbError::InvalidArgument(format!(
                "max_copy_row_bytes must be 1 MiB..=128 MiB, got {} bytes",
                self.max_copy_row_bytes
            )));
        }
        // Each parallel snapshot worker holds its current row several times (wire frame, line
        // buffer, parsed fields, JSON value, encoded WAL batch), so a raised row limit times the
        // worker count could exceed the process memory limit. Above the default limit, copy with
        // one worker.
        if self.snapshot_parallelism > 1 && self.max_copy_row_bytes > MAX_PG_COPY_LINE_BYTES {
            return Err(DbError::InvalidArgument(format!(
                "max_copy_row_bytes above {} needs snapshot_parallelism 1, got {} bytes with snapshot_parallelism {}",
                format_copy_row_limit(MAX_PG_COPY_LINE_BYTES),
                self.max_copy_row_bytes,
                self.snapshot_parallelism
            )));
        }
        Ok(())
    }

    /// Compute the effective `pgoutput` protocol version implied by config flags.
    pub fn effective_proto_version(&self) -> u8 {
        let mut v = self.pgoutput_proto_version.clamp(1, 4);
        if self.pgoutput_streaming && v < 2 {
            v = 2;
        }
        if self.pgoutput_two_phase && v < 3 {
            v = 3;
        }
        v
    }

    pub fn destination_table_name(&self, schema: &str, table: &str) -> String {
        let full_key = format!("{schema}.{table}");
        if let Some(overridden) = self.table_route_overrides.get(&full_key) {
            return overridden.clone();
        }
        match &self.target_table_prefix {
            Some(pfx) if !pfx.is_empty() => format!("{pfx}{table}"),
            _ => table.to_string(),
        }
    }
}

/// Live atomic metrics for a running PostgreSQL CDC mirror (exposed via Prometheus & JSON status).
#[derive(Debug, Default)]
pub struct PgMirrorMetrics {
    pub ready: AtomicBool,
    pub snapshot_complete: AtomicBool,
    pub lag_alert_active: AtomicBool,
    pub confirmed_flush_lsn: AtomicU64,
    pub server_wal_end_lsn: AtomicU64,
    pub wal_lag_bytes: AtomicU64,
    pub replication_lag_ms: AtomicI64,
    pub snapshot_rows_total: AtomicU64,
    pub tx_committed_total: AtomicU64,
    pub rows_inserted_total: AtomicU64,
    pub rows_updated_total: AtomicU64,
    pub rows_deleted_total: AtomicU64,
    pub truncates_total: AtomicU64,
    pub schema_evolutions_total: AtomicU64,
    pub toast_hydrations_total: AtomicU64,
    pub pk_changes_total: AtomicU64,
    pub keepalives_sent_total: AtomicU64,
    pub reconnects_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub streamed_tx_committed_total: AtomicU64,
    pub streamed_tx_aborted_total: AtomicU64,
    pub two_phase_prepared_total: AtomicU64,
    /// Subset of `two_phase_prepared_total` received as pgoutput `StreamPrepare` messages.
    pub stream_prepared_total: AtomicU64,
    pub two_phase_committed_total: AtomicU64,
    pub two_phase_rolled_back_total: AtomicU64,
    pub tx_spills_total: AtomicU64,
    pub tx_spill_bytes_total: AtomicU64,
    pub toast_cache_hits_total: AtomicU64,
    pub heartbeats_received_total: AtomicU64,
    pub dlq_rows_total: AtomicU64,
    pub snapshot_parallel_chunks_total: AtomicU64,
    pub last_error: Mutex<Option<String>>,
    last_error_logged: Mutex<Option<(String, Instant)>>,
}

fn redact_error_secrets(msg: &str) -> String {
    let mut out = msg.to_string();
    // Redact `postgres://user:pass@` or `postgresql://user:pass@` style credentials.
    for scheme in ["postgres://", "postgresql://", "http://", "https://"] {
        let mut search_from = 0;
        while let Some(rel_idx) = out[search_from..].find(scheme) {
            let start = search_from + rel_idx + scheme.len();
            let rest = &out[start..];
            let end_authority = rest
                .find(['/', '?', '#', ' ', '\n', '\r', '"', '\''])
                .unwrap_or(rest.len());
            let authority = &rest[..end_authority];
            if let Some(at_pos) = authority.rfind('@')
                && let Some(colon_pos) = authority[..at_pos].find(':')
            {
                let pw_start = start + colon_pos + 1;
                let pw_end = start + at_pos;
                out.replace_range(pw_start..pw_end, "***");
                search_from = pw_start + 3;
                continue;
            }
            search_from = start + end_authority;
        }
    }
    // Redact `password=...` tokens.
    let lower = out.to_ascii_lowercase();
    if let Some(idx) = lower.find("password=") {
        let val_start = idx + "password=".len();
        let val_end = out[val_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '&' | ';' | '\'' | '"' | ')'))
            .map(|rel| val_start + rel)
            .unwrap_or(out.len());
        out.replace_range(val_start..val_end, "***");
    }
    out
}

impl PgMirrorMetrics {
    pub fn record_error(&self, msg: impl Into<String>) {
        self.errors_total.fetch_add(1, Ordering::Relaxed);
        let redacted = redact_error_secrets(&msg.into());
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(redacted.clone());
        }
        let should_log = if let Ok(mut lg) = self.last_error_logged.lock() {
            let emit = match lg.as_ref() {
                None => true,
                Some((prev, ts)) => prev != &redacted || ts.elapsed() >= Duration::from_secs(10),
            };
            if emit {
                *lg = Some((redacted.clone(), Instant::now()));
            }
            emit
        } else {
            false
        };
        if should_log {
            eprintln!("[ERROR] pg-mirror: {redacted}");
        }
    }

    pub fn update_lag(&self, server_wal_end: u64, confirmed_flush: u64, max_lag_alert: Option<u64>) {
        self.confirmed_flush_lsn
            .store(confirmed_flush, Ordering::Release);
        if server_wal_end > 0 {
            self.server_wal_end_lsn
                .store(server_wal_end, Ordering::Release);
            let lag = server_wal_end.saturating_sub(confirmed_flush);
            self.wal_lag_bytes.store(lag, Ordering::Release);
            if let Some(cap) = max_lag_alert {
                self.lag_alert_active.store(lag > cap, Ordering::Release);
            }
        }
    }

    /// Refresh lag when no fresh `pg_current_wal_lsn()` reading is available (`TRA-373`). The WAL
    /// end used is the highest one already known: the last recorded `server_wal_end_lsn` (for
    /// example the COPY-phase sampler's last reading), `floor_wal_end` (a server position read
    /// earlier in this session, such as `IDENTIFY_SYSTEM`'s `xlogpos`) or `confirmed_flush`. The
    /// server's WAL end only grows, so the result is a lower bound of the real backlog and never
    /// overwrites a measured backlog with a smaller one.
    fn update_lag_from_best_known(
        &self,
        floor_wal_end: u64,
        confirmed_flush: u64,
        max_lag_alert: Option<u64>,
    ) {
        let last_known = self.server_wal_end_lsn.load(Ordering::Acquire);
        self.update_lag(
            last_known.max(floor_wal_end).max(confirmed_flush),
            confirmed_flush,
            max_lag_alert,
        );
    }

    pub fn render_prometheus(&self, slot: &str) -> String {
        let ready = if self.ready.load(Ordering::Acquire) { 1 } else { 0 };
        let snap = if self.snapshot_complete.load(Ordering::Acquire) { 1 } else { 0 };
        let lag_alert = if self.lag_alert_active.load(Ordering::Acquire) { 1 } else { 0 };
        let flush_lsn = self.confirmed_flush_lsn.load(Ordering::Acquire);
        let wal_end = self.server_wal_end_lsn.load(Ordering::Acquire);
        let wal_lag = self.wal_lag_bytes.load(Ordering::Acquire);
        let repl_lag_ms = self.replication_lag_ms.load(Ordering::Acquire);
        let snap_rows = self.snapshot_rows_total.load(Ordering::Relaxed);
        let tx = self.tx_committed_total.load(Ordering::Relaxed);
        let ins = self.rows_inserted_total.load(Ordering::Relaxed);
        let upd = self.rows_updated_total.load(Ordering::Relaxed);
        let del = self.rows_deleted_total.load(Ordering::Relaxed);
        let trunc = self.truncates_total.load(Ordering::Relaxed);
        let schema_ev = self.schema_evolutions_total.load(Ordering::Relaxed);
        let toast = self.toast_hydrations_total.load(Ordering::Relaxed);
        let pk_ch = self.pk_changes_total.load(Ordering::Relaxed);
        let ka = self.keepalives_sent_total.load(Ordering::Relaxed);
        let reconn = self.reconnects_total.load(Ordering::Relaxed);
        let errs = self.errors_total.load(Ordering::Relaxed);
        let stx_c = self.streamed_tx_committed_total.load(Ordering::Relaxed);
        let stx_a = self.streamed_tx_aborted_total.load(Ordering::Relaxed);
        let tp_p = self.two_phase_prepared_total.load(Ordering::Relaxed);
        let stream_prepared = self.stream_prepared_total.load(Ordering::Relaxed);
        let tp_c = self.two_phase_committed_total.load(Ordering::Relaxed);
        let tp_r = self.two_phase_rolled_back_total.load(Ordering::Relaxed);
        let spills = self.tx_spills_total.load(Ordering::Relaxed);
        let spill_b = self.tx_spill_bytes_total.load(Ordering::Relaxed);
        let toast_hits = self.toast_cache_hits_total.load(Ordering::Relaxed);
        let hbs = self.heartbeats_received_total.load(Ordering::Relaxed);
        let dlq = self.dlq_rows_total.load(Ordering::Relaxed);
        let snap_chunks = self.snapshot_parallel_chunks_total.load(Ordering::Relaxed);
        format!(
            concat!(
                "# HELP trajectdb_component_ready Component readiness (1=ready, 0=not ready)\n",
                "# TYPE trajectdb_component_ready gauge\n",
                "trajectdb_component_ready{{role=\"pg_mirror\",slot=\"{slot}\"}} {ready}\n",
                "# HELP trajectdb_pg_mirror_ready Whether the PostgreSQL CDC mirror is actively streaming\n",
                "# TYPE trajectdb_pg_mirror_ready gauge\n",
                "trajectdb_pg_mirror_ready{{slot=\"{slot}\"}} {ready}\n",
                "# HELP trajectdb_pg_mirror_snapshot_complete Initial transactional snapshot completed (1=yes)\n",
                "# TYPE trajectdb_pg_mirror_snapshot_complete gauge\n",
                "trajectdb_pg_mirror_snapshot_complete{{slot=\"{slot}\"}} {snap}\n",
                "# HELP trajectdb_pg_mirror_lag_alert_active Slot WAL lag exceeds max_slot_lag_bytes threshold\n",
                "# TYPE trajectdb_pg_mirror_lag_alert_active gauge\n",
                "trajectdb_pg_mirror_lag_alert_active{{slot=\"{slot}\"}} {lag_alert}\n",
                "# HELP trajectdb_pg_mirror_confirmed_flush_lsn Durable confirmed PostgreSQL flush LSN\n",
                "# TYPE trajectdb_pg_mirror_confirmed_flush_lsn gauge\n",
                "trajectdb_pg_mirror_confirmed_flush_lsn{{slot=\"{slot}\"}} {flush_lsn}\n",
                "# HELP trajectdb_pg_mirror_server_wal_end_lsn Latest observed PostgreSQL server WAL end LSN\n",
                "# TYPE trajectdb_pg_mirror_server_wal_end_lsn gauge\n",
                "trajectdb_pg_mirror_server_wal_end_lsn{{slot=\"{slot}\"}} {wal_end}\n",
                "# HELP trajectdb_pg_mirror_wal_lag_bytes Bytes between PG WAL end and durable confirmed flush LSN\n",
                "# TYPE trajectdb_pg_mirror_wal_lag_bytes gauge\n",
                "trajectdb_pg_mirror_wal_lag_bytes{{slot=\"{slot}\"}} {wal_lag}\n",
                "# HELP trajectdb_pg_mirror_replication_lag_ms Milliseconds behind last PG transaction commit timestamp\n",
                "# TYPE trajectdb_pg_mirror_replication_lag_ms gauge\n",
                "trajectdb_pg_mirror_replication_lag_ms{{slot=\"{slot}\"}} {repl_lag_ms}\n",
                "# HELP trajectdb_pg_mirror_snapshot_rows_total Rows copied during initial transactional snapshot\n",
                "# TYPE trajectdb_pg_mirror_snapshot_rows_total counter\n",
                "trajectdb_pg_mirror_snapshot_rows_total{{slot=\"{slot}\"}} {snap_rows}\n",
                "# HELP trajectdb_pg_mirror_tx_committed_total Committed PG transactions durably applied\n",
                "# TYPE trajectdb_pg_mirror_tx_committed_total counter\n",
                "trajectdb_pg_mirror_tx_committed_total{{slot=\"{slot}\"}} {tx}\n",
                "# HELP trajectdb_pg_mirror_rows_inserted_total WAL INSERT rows applied\n",
                "# TYPE trajectdb_pg_mirror_rows_inserted_total counter\n",
                "trajectdb_pg_mirror_rows_inserted_total{{slot=\"{slot}\"}} {ins}\n",
                "# HELP trajectdb_pg_mirror_rows_updated_total WAL UPDATE rows applied\n",
                "# TYPE trajectdb_pg_mirror_rows_updated_total counter\n",
                "trajectdb_pg_mirror_rows_updated_total{{slot=\"{slot}\"}} {upd}\n",
                "# HELP trajectdb_pg_mirror_rows_deleted_total WAL DELETE tombstones applied\n",
                "# TYPE trajectdb_pg_mirror_rows_deleted_total counter\n",
                "trajectdb_pg_mirror_rows_deleted_total{{slot=\"{slot}\"}} {del}\n",
                "# HELP trajectdb_pg_mirror_truncates_total WAL TRUNCATE events applied\n",
                "# TYPE trajectdb_pg_mirror_truncates_total counter\n",
                "trajectdb_pg_mirror_truncates_total{{slot=\"{slot}\"}} {trunc}\n",
                "# HELP trajectdb_pg_mirror_schema_evolutions_total Online schema evolution operations applied\n",
                "# TYPE trajectdb_pg_mirror_schema_evolutions_total counter\n",
                "trajectdb_pg_mirror_schema_evolutions_total{{slot=\"{slot}\"}} {schema_ev}\n",
                "# HELP trajectdb_pg_mirror_toast_hydrations_total Unchanged TOAST column hydrations performed\n",
                "# TYPE trajectdb_pg_mirror_toast_hydrations_total counter\n",
                "trajectdb_pg_mirror_toast_hydrations_total{{slot=\"{slot}\"}} {toast}\n",
                "# HELP trajectdb_pg_mirror_toast_cache_hits_total Unchanged TOAST hydrations served from bounded RAM cache\n",
                "# TYPE trajectdb_pg_mirror_toast_cache_hits_total counter\n",
                "trajectdb_pg_mirror_toast_cache_hits_total{{slot=\"{slot}\"}} {toast_hits}\n",
                "# HELP trajectdb_pg_mirror_pk_changes_total Primary-key-changing UPDATEs split into tombstone+upsert\n",
                "# TYPE trajectdb_pg_mirror_pk_changes_total counter\n",
                "trajectdb_pg_mirror_pk_changes_total{{slot=\"{slot}\"}} {pk_ch}\n",
                "# HELP trajectdb_pg_mirror_keepalives_sent_total StandbyStatusUpdate messages sent to PostgreSQL\n",
                "# TYPE trajectdb_pg_mirror_keepalives_sent_total counter\n",
                "trajectdb_pg_mirror_keepalives_sent_total{{slot=\"{slot}\"}} {ka}\n",
                "# HELP trajectdb_pg_mirror_heartbeats_received_total Transactional pg_logical_emit_message heartbeats received\n",
                "# TYPE trajectdb_pg_mirror_heartbeats_received_total counter\n",
                "trajectdb_pg_mirror_heartbeats_received_total{{slot=\"{slot}\"}} {hbs}\n",
                "# HELP trajectdb_pg_mirror_streamed_tx_committed_total pgoutput v2+ streaming transactions committed\n",
                "# TYPE trajectdb_pg_mirror_streamed_tx_committed_total counter\n",
                "trajectdb_pg_mirror_streamed_tx_committed_total{{slot=\"{slot}\"}} {stx_c}\n",
                "# HELP trajectdb_pg_mirror_streamed_tx_aborted_total pgoutput v2+ streaming transactions/subtxs aborted\n",
                "# TYPE trajectdb_pg_mirror_streamed_tx_aborted_total counter\n",
                "trajectdb_pg_mirror_streamed_tx_aborted_total{{slot=\"{slot}\"}} {stx_a}\n",
                "# HELP trajectdb_pg_mirror_two_phase_prepared_total pgoutput v3+ 2PC transactions prepared\n",
                "# TYPE trajectdb_pg_mirror_two_phase_prepared_total counter\n",
                "trajectdb_pg_mirror_two_phase_prepared_total{{slot=\"{slot}\"}} {tp_p}\n",
                "# HELP trajectdb_pg_mirror_stream_prepared_total Prepared transactions received via pgoutput StreamPrepare\n",
                "# TYPE trajectdb_pg_mirror_stream_prepared_total counter\n",
                "trajectdb_pg_mirror_stream_prepared_total{{slot=\"{slot}\"}} {stream_prepared}\n",
                "# HELP trajectdb_pg_mirror_two_phase_committed_total pgoutput v3+ 2PC transactions committed\n",
                "# TYPE trajectdb_pg_mirror_two_phase_committed_total counter\n",
                "trajectdb_pg_mirror_two_phase_committed_total{{slot=\"{slot}\"}} {tp_c}\n",
                "# HELP trajectdb_pg_mirror_two_phase_rolled_back_total pgoutput v3+ 2PC transactions rolled back\n",
                "# TYPE trajectdb_pg_mirror_two_phase_rolled_back_total counter\n",
                "trajectdb_pg_mirror_two_phase_rolled_back_total{{slot=\"{slot}\"}} {tp_r}\n",
                "# HELP trajectdb_pg_mirror_tx_spills_total Oversized transactions spilled safely to CRC32C disk buffer\n",
                "# TYPE trajectdb_pg_mirror_tx_spills_total counter\n",
                "trajectdb_pg_mirror_tx_spills_total{{slot=\"{slot}\"}} {spills}\n",
                "# HELP trajectdb_pg_mirror_tx_spill_bytes_total Total bytes spilled to CRC32C transaction disk buffers\n",
                "# TYPE trajectdb_pg_mirror_tx_spill_bytes_total counter\n",
                "trajectdb_pg_mirror_tx_spill_bytes_total{{slot=\"{slot}\"}} {spill_b}\n",
                "# HELP trajectdb_pg_mirror_dlq_rows_total Poison-pill rows routed to Dead-Letter Queue\n",
                "# TYPE trajectdb_pg_mirror_dlq_rows_total counter\n",
                "trajectdb_pg_mirror_dlq_rows_total{{slot=\"{slot}\"}} {dlq}\n",
                "# HELP trajectdb_pg_mirror_snapshot_parallel_chunks_total Parallel CTID snapshot chunks completed\n",
                "# TYPE trajectdb_pg_mirror_snapshot_parallel_chunks_total counter\n",
                "trajectdb_pg_mirror_snapshot_parallel_chunks_total{{slot=\"{slot}\"}} {snap_chunks}\n",
                "# HELP trajectdb_pg_mirror_reconnects_total Replication reconnect attempts after transient drops\n",
                "# TYPE trajectdb_pg_mirror_reconnects_total counter\n",
                "trajectdb_pg_mirror_reconnects_total{{slot=\"{slot}\"}} {reconn}\n",
                "# HELP trajectdb_pg_mirror_errors_total Total errors encountered by PG CDC mirror\n",
                "# TYPE trajectdb_pg_mirror_errors_total counter\n",
                "trajectdb_pg_mirror_errors_total{{slot=\"{slot}\"}} {errs}\n"
            ),
            slot = slot,
            ready = ready,
            snap = snap,
            lag_alert = lag_alert,
            flush_lsn = flush_lsn,
            wal_end = wal_end,
            wal_lag = wal_lag,
            repl_lag_ms = repl_lag_ms,
            snap_rows = snap_rows,
            tx = tx,
            ins = ins,
            upd = upd,
            del = del,
            trunc = trunc,
            schema_ev = schema_ev,
            toast = toast,
            toast_hits = toast_hits,
            pk_ch = pk_ch,
            ka = ka,
            hbs = hbs,
            stx_c = stx_c,
            stx_a = stx_a,
            tp_p = tp_p,
            stream_prepared = stream_prepared,
            tp_c = tp_c,
            tp_r = tp_r,
            spills = spills,
            spill_b = spill_b,
            dlq = dlq,
            snap_chunks = snap_chunks,
            reconn = reconn,
            errs = errs,
        )
    }

    pub fn to_status_json(&self, slot: &str, pub_name: &str) -> String {
        let mut m = BTreeMap::new();
        m.insert("slot".into(), JsonValue::String(slot.into()));
        m.insert("publication".into(), JsonValue::String(pub_name.into()));
        m.insert("ready".into(), JsonValue::Bool(self.ready.load(Ordering::Acquire)));
        m.insert(
            "snapshot_complete".into(),
            JsonValue::Bool(self.snapshot_complete.load(Ordering::Acquire)),
        );
        m.insert(
            "lag_alert_active".into(),
            JsonValue::Bool(self.lag_alert_active.load(Ordering::Acquire)),
        );
        m.insert(
            "confirmed_flush_lsn".into(),
            JsonValue::String(format_pg_lsn(self.confirmed_flush_lsn.load(Ordering::Acquire))),
        );
        m.insert(
            "server_wal_end_lsn".into(),
            JsonValue::String(format_pg_lsn(self.server_wal_end_lsn.load(Ordering::Acquire))),
        );
        m.insert(
            "wal_lag_bytes".into(),
            JsonValue::Int(self.wal_lag_bytes.load(Ordering::Acquire) as i64),
        );
        m.insert(
            "replication_lag_ms".into(),
            JsonValue::Int(self.replication_lag_ms.load(Ordering::Acquire)),
        );
        m.insert(
            "snapshot_rows_total".into(),
            JsonValue::Int(self.snapshot_rows_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "tx_committed_total".into(),
            JsonValue::Int(self.tx_committed_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "rows_inserted_total".into(),
            JsonValue::Int(self.rows_inserted_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "rows_updated_total".into(),
            JsonValue::Int(self.rows_updated_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "rows_deleted_total".into(),
            JsonValue::Int(self.rows_deleted_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "truncates_total".into(),
            JsonValue::Int(self.truncates_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "schema_evolutions_total".into(),
            JsonValue::Int(self.schema_evolutions_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "toast_hydrations_total".into(),
            JsonValue::Int(self.toast_hydrations_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "pk_changes_total".into(),
            JsonValue::Int(self.pk_changes_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "keepalives_sent_total".into(),
            JsonValue::Int(self.keepalives_sent_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "reconnects_total".into(),
            JsonValue::Int(self.reconnects_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "errors_total".into(),
            JsonValue::Int(self.errors_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "streamed_tx_committed_total".into(),
            JsonValue::Int(self.streamed_tx_committed_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "streamed_tx_aborted_total".into(),
            JsonValue::Int(self.streamed_tx_aborted_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "two_phase_prepared_total".into(),
            JsonValue::Int(self.two_phase_prepared_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "stream_prepared_total".into(),
            JsonValue::Int(self.stream_prepared_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "two_phase_committed_total".into(),
            JsonValue::Int(self.two_phase_committed_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "two_phase_rolled_back_total".into(),
            JsonValue::Int(self.two_phase_rolled_back_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "tx_spills_total".into(),
            JsonValue::Int(self.tx_spills_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "tx_spill_bytes_total".into(),
            JsonValue::Int(self.tx_spill_bytes_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "toast_cache_hits_total".into(),
            JsonValue::Int(self.toast_cache_hits_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "heartbeats_received_total".into(),
            JsonValue::Int(self.heartbeats_received_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "dlq_rows_total".into(),
            JsonValue::Int(self.dlq_rows_total.load(Ordering::Relaxed) as i64),
        );
        m.insert(
            "snapshot_parallel_chunks_total".into(),
            JsonValue::Int(self.snapshot_parallel_chunks_total.load(Ordering::Relaxed) as i64),
        );
        let last_err = self.last_error.lock().ok().and_then(|g| g.clone());
        m.insert("has_error".into(), JsonValue::Bool(last_err.is_some()));
        if let Some(err) = last_err {
            m.insert("last_error".into(), JsonValue::String(err));
        }
        JsonValue::Object(m).to_canonical_string()
    }
}

// ============================================================================
// Validation, LSN Formatting & Pure-Rust Auth Primitives (MD5 + SCRAM-SHA-256)
// ============================================================================

/// Validate PostgreSQL replication slot identifier (`^[a-z0-9_]{1,63}$`).
pub fn validate_pg_slot_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 63 {
        return Err(DbError::InvalidArgument(format!(
            "invalid PostgreSQL replication slot name '{name}': length must be 1..=63"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid PostgreSQL replication slot name '{name}': only [a-z0-9_] allowed"
        )));
    }
    Ok(())
}

/// Validate a PostgreSQL / TrajectDB SQL identifier (`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`).
pub fn validate_pg_ident(name: &str, label: &str) -> Result<()> {
    if name.is_empty() || name.len() > 63 {
        return Err(DbError::InvalidArgument(format!(
            "invalid {label} '{name}': length must be 1..=63"
        )));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid {label} '{name}': only [a-zA-Z0-9_] allowed"
        )));
    }
    Ok(())
}

/// Parse `"schema.table"` or `"table"` (defaulting schema to `"public"`) with strict validation.
pub fn parse_schema_table(spec: &str) -> Result<(String, String)> {
    let trimmed = spec.trim();
    let (schema, table) = match trimmed.split_once('.') {
        Some((s, t)) => (s.trim(), t.trim()),
        None => ("public", trimmed),
    };
    validate_pg_ident(schema, "schema")?;
    validate_pg_ident(table, "table")?;
    Ok((schema.to_string(), table.to_string()))
}

/// Parse a PostgreSQL LSN string (`"0/16B3748"`) into a `u64`.
pub fn parse_pg_lsn(s: &str) -> Result<u64> {
    let (hi_s, lo_s) = s
        .trim()
        .split_once('/')
        .ok_or_else(|| DbError::InvalidArgument(format!("invalid PostgreSQL LSN '{s}'")))?;
    let hi = u32::from_str_radix(hi_s, 16)
        .map_err(|_| DbError::InvalidArgument(format!("invalid LSN high part in '{s}'")))?;
    let lo = u32::from_str_radix(lo_s, 16)
        .map_err(|_| DbError::InvalidArgument(format!("invalid LSN low part in '{s}'")))?;
    Ok(((hi as u64) << 32) | (lo as u64))
}

/// Format a `u64` LSN as PostgreSQL `"X/Y"` uppercase hex.
pub fn format_pg_lsn(lsn: u64) -> String {
    format!("{:X}/{:X}", (lsn >> 32) as u32, (lsn & 0xffff_ffff) as u32)
}

/// Deterministic strictly monotonic LWW version stamped onto every replicated WAL row.
///
/// Uses the **unshifted** PostgreSQL `commit_end_lsn` clamped to `i64::MAX` (supporting up to
/// **8.0 Exabytes** of WAL without saturation!). Duplicate operations on the same `(table, PK)`
/// within a single PostgreSQL transaction are coalesced per non-truncate segment before stamping,
/// guaranteeing strictly unique versions per PK across every transaction.
#[inline]
pub fn deterministic_cdc_version(commit_end_lsn: u64) -> i64 {
    commit_end_lsn.min(i64::MAX as u64) as i64
}

/// Deterministic version stamped onto initial transactional snapshot rows at `consistent_lsn`.
///
/// Strictly less than every post-snapshot commit (`end_lsn >= consistent_lsn > consistent_lsn - 1`)
/// so WAL updates always supersede snapshot rows cleanly in `ReplacingMergeTree`.
#[inline]
pub fn snapshot_cdc_version(consistent_lsn: u64) -> i64 {
    consistent_lsn
        .saturating_sub(1)
        .min(i64::MAX as u64) as i64
}

/// Number of versions above a checkpoint position that drift repairs of one destination table
/// may use while the checkpoint stays at that position:
/// `confirmed_flush_lsn + 1 ..= confirmed_flush_lsn + 16`. Each destination table has its own
/// window, because versions are only compared between rows of the same table.
///
/// Every PostgreSQL WAL record starts with a 24-byte header (`SizeOfXLogRecord`).
/// `confirmed_flush_lsn` is set to a record boundary (a commit, abort or prepare end, the
/// walsender position sent in a keepalive, or the slot's consistent point), or to one byte before
/// the start of a held `PREPARE` record. A commit that is not yet applied therefore ends at least
/// 24 bytes after it, so its version, and its `TRUNCATE` tombstones one below that version, stay
/// above every repair version.
pub const PG_CDC_HEAL_VERSION_WINDOW: i64 = 16;

/// Size of the PostgreSQL WAL record header (`SizeOfXLogRecord`): no WAL record is smaller.
const PG_WAL_RECORD_HEADER_BYTES: i64 = 24;

// A `TRUNCATE` tombstone of the next commit (its end LSN minus one) must stay above the window.
const _: () = assert!(PG_CDC_HEAL_VERSION_WINDOW < PG_WAL_RECORD_HEADER_BYTES - 1);

/// Version for the next drift repair of one destination table at checkpoint position
/// `confirmed_flush_lsn`: one above `prior`, the highest version an earlier repair of that table
/// at this position used, and at least `confirmed_flush_lsn + 1`. Refuses once the table's repair
/// window above the position is used up.
fn next_heal_repair_version(confirmed_flush_lsn: u64, prior: Option<i64>) -> Result<i64> {
    let base = deterministic_cdc_version(confirmed_flush_lsn);
    let ceiling = base.saturating_add(PG_CDC_HEAL_VERSION_WINDOW);
    let next = match prior {
        Some(v) if v > base => v.saturating_add(1),
        _ => base.saturating_add(1),
    };
    if next > ceiling {
        return Err(DbError::InvalidArgument(format!(
            "drift repair refused: the {PG_CDC_HEAL_VERSION_WINDOW} repair versions above checkpoint position {} are used up for this destination table; resume the mirror so the checkpoint advances, then verify and repair again",
            format_pg_lsn(confirmed_flush_lsn)
        )));
    }
    Ok(next)
}

/// Magic of the drift-repair record (`PGHR01`), kept beside the checkpoint file and, when an
/// object store is configured, beside the checkpoint object.
const PG_CDC_HEAL_RECORD_MAGIC: &[u8; 6] = b"PGHR01";
const PG_CDC_HEAL_RECORD_AAD: &[u8] = b"trajectdb.streaming.pg_cdc.heal.v1";
/// Upper bound on the size of a drift-repair record. A record holds one entry per destination
/// table repaired at the current checkpoint position.
const MAX_PG_CDC_HEAL_RECORD_BYTES: usize = 16 * 1024 * 1024;
/// Minimum gap between two writes of the drift-repair record object by one process, so a repair
/// of many tables stays within per-object write limits (GCS allows about one write per second
/// to one object).
const HEAL_RECORD_REMOTE_PUT_INTERVAL: Duration = Duration::from_secs(1);

/// Highest repair version used for each destination table at one checkpoint position.
type HealVersions = BTreeMap<String, i64>;

/// Path of the drift-repair record for the checkpoint at `checkpoint_path`: the checkpoint file
/// name with `.heal` appended, in the same directory.
fn heal_record_path(checkpoint_path: &Path) -> PathBuf {
    let mut name = checkpoint_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("pg_cdc"));
    name.push(".heal");
    checkpoint_path.with_file_name(name)
}

/// Object key of the drift-repair record for the checkpoint object `checkpoint_key`: the key
/// with `.heal` appended.
fn heal_record_object_key(checkpoint_key: &str) -> String {
    format!("{checkpoint_key}.heal")
}

/// Repair versions in a decoded record payload for `slot` at checkpoint position
/// `confirmed_flush_lsn`. A record for another slot or another position gives an empty map.
/// A malformed payload is an error.
fn parse_heal_record_payload(
    payload: &[u8],
    slot: &str,
    confirmed_flush_lsn: u64,
) -> std::result::Result<HealVersions, String> {
    let text = std::str::from_utf8(payload).map_err(|e| e.to_string())?;
    let v = json::parse(text).map_err(|e| e.to_string())?;
    let stored_slot = v.get("slot").and_then(|x| x.as_str());
    let stored_lsn = v.get("confirmed_flush_lsn").and_then(|x| x.as_i64());
    let tables = v.get("tables").and_then(|x| x.as_object());
    let (Some(stored_slot), Some(stored_lsn), Some(tables)) = (stored_slot, stored_lsn, tables)
    else {
        return Err("missing field".to_string());
    };
    let mut versions = HealVersions::new();
    for (table, version) in tables {
        let Some(version) = version.as_i64() else {
            return Err(format!("the version recorded for '{table}' is not an integer"));
        };
        versions.insert(table.clone(), version);
    }
    if stored_slot != slot || stored_lsn != deterministic_cdc_version(confirmed_flush_lsn) {
        return Ok(HealVersions::new());
    }
    Ok(versions)
}

/// Repair versions recorded at `record_path` for `slot` at checkpoint position
/// `confirmed_flush_lsn`, by destination table. A missing file, or a record for another slot or
/// another position, gives an empty map. An unreadable record is an error, so a repair never
/// reuses a version.
fn load_heal_record(
    record_path: &Path,
    slot: &str,
    key_ring: Option<&KeyRing>,
    confirmed_flush_lsn: u64,
) -> Result<HealVersions> {
    if !record_path.try_exists()? {
        return Ok(HealVersions::new());
    }
    let unreadable = |detail: String| {
        DbError::Corruption(format!(
            "drift repair record '{}' is unreadable ({detail}); a mirror using this checkpoint path deletes an unreadable record when its checkpoint advances, so resume the mirror until the checkpoint advances (or delete the file yourself once the checkpoint has advanced past the last repair), then verify and repair again",
            record_path.display()
        ))
    };
    let payload = load_sealed_envelope(
        record_path,
        PG_CDC_HEAL_RECORD_MAGIC,
        PG_CDC_HEAL_RECORD_AAD,
        key_ring,
        MAX_PG_CDC_HEAL_RECORD_BYTES,
    )
    .map_err(|e| unreadable(e.to_string()))?;
    parse_heal_record_payload(&payload, slot, confirmed_flush_lsn).map_err(unreadable)
}

/// Repair versions in the record object `key` of `store` for `slot` at checkpoint position
/// `confirmed_flush_lsn`, by destination table. A missing object gives an empty map. Any other
/// read error, and an unreadable record, is an error, so a repair never reuses a version.
fn load_remote_heal_record(
    store: &dyn ObjectStore,
    key: &str,
    slot: &str,
    key_ring: Option<&KeyRing>,
    confirmed_flush_lsn: u64,
) -> Result<HealVersions> {
    let raw = match store.get(key) {
        Ok(raw) => raw,
        Err(DbError::NotFound(_)) => return Ok(HealVersions::new()),
        Err(e) => return Err(e),
    };
    let unreadable = |detail: String| {
        DbError::Corruption(format!(
            "drift repair record object '{key}' is unreadable ({detail}); once the checkpoint has advanced past the last repair, delete the object, then verify and repair again"
        ))
    };
    if raw.len() > MAX_PG_CDC_HEAL_RECORD_BYTES {
        return Err(unreadable(format!(
            "{} bytes, above the {MAX_PG_CDC_HEAL_RECORD_BYTES}-byte limit",
            raw.len()
        )));
    }
    let payload = crate::streaming::decode_sealed_envelope(
        &raw,
        PG_CDC_HEAL_RECORD_MAGIC,
        PG_CDC_HEAL_RECORD_AAD,
        key_ring,
    )
    .map_err(|e| unreadable(e.to_string()))?;
    parse_heal_record_payload(&payload, slot, confirmed_flush_lsn).map_err(unreadable)
}

/// Payload of a drift-repair record holding `versions` for `slot` at checkpoint position
/// `confirmed_flush_lsn`.
fn heal_record_payload(slot: &str, confirmed_flush_lsn: u64, versions: &HealVersions) -> String {
    let tables: BTreeMap<String, JsonValue> = versions
        .iter()
        .map(|(table, version)| (table.clone(), JsonValue::Int(*version)))
        .collect();
    let mut obj: BTreeMap<String, JsonValue> = BTreeMap::new();
    obj.insert("slot".to_string(), JsonValue::String(slot.to_string()));
    obj.insert(
        "confirmed_flush_lsn".to_string(),
        JsonValue::Int(deterministic_cdc_version(confirmed_flush_lsn)),
    );
    obj.insert("tables".to_string(), JsonValue::Object(tables));
    JsonValue::Object(obj).to_canonical_string()
}

/// Durably record `versions` as the highest repair versions used, by destination table, for
/// `slot` at checkpoint position `confirmed_flush_lsn` (sealed with `key_ring` when one is
/// configured).
fn save_heal_record(
    record_path: &Path,
    slot: &str,
    key_ring: Option<&KeyRing>,
    confirmed_flush_lsn: u64,
    versions: &HealVersions,
) -> Result<()> {
    let payload = heal_record_payload(slot, confirmed_flush_lsn, versions);
    save_sealed_envelope(
        record_path,
        PG_CDC_HEAL_RECORD_MAGIC,
        PG_CDC_HEAL_RECORD_AAD,
        payload.as_bytes(),
        key_ring,
        false,
    )
}

/// Write the drift-repair record object `key` of `store`, with the same content and sealing as
/// [`save_heal_record`].
fn save_remote_heal_record(
    store: &dyn ObjectStore,
    key: &str,
    slot: &str,
    key_ring: Option<&KeyRing>,
    confirmed_flush_lsn: u64,
    versions: &HealVersions,
) -> Result<()> {
    let payload = heal_record_payload(slot, confirmed_flush_lsn, versions);
    let sealed = crate::streaming::encode_sealed_envelope(
        PG_CDC_HEAL_RECORD_MAGIC,
        PG_CDC_HEAL_RECORD_AAD,
        payload.as_bytes(),
        key_ring,
        false,
    )?;
    store.put(key, &sealed)
}

/// Delete the drift-repair record at `record_path` when `key_ring` cannot read it. The mirror
/// calls this when its checkpoint advances: a record is only used at the checkpoint position it
/// names, and an unreadable one would otherwise block every later repair. A readable record is
/// kept; repairs at a new position ignore it. Returns `true` when a record was deleted.
fn remove_unreadable_heal_record(record_path: &Path, key_ring: Option<&KeyRing>) -> Result<bool> {
    if !record_path.try_exists()? {
        return Ok(false);
    }
    let readable = load_sealed_envelope(
        record_path,
        PG_CDC_HEAL_RECORD_MAGIC,
        PG_CDC_HEAL_RECORD_AAD,
        key_ring,
        MAX_PG_CDC_HEAL_RECORD_BYTES,
    )
    .ok()
    .is_some_and(|payload| parse_heal_record_payload(&payload, "", 0).is_ok());
    if readable {
        return Ok(false);
    }
    match std::fs::remove_file(record_path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(DbError::Io(e)),
    }
}

/// Drift-repair state of one replication slot, shared by the repairs that run in this process.
/// A repair holds its lock from before it reloads the checkpoint until its rows are written, so
/// repairs of one slot run one at a time and claim versions in the order they read PostgreSQL.
#[derive(Default)]
struct HealSlotState {
    /// When this process last wrote the slot's drift-repair record object.
    last_remote_record_put: Option<Instant>,
}

/// Drift-repair state by replication slot name.
type HealSlotStates = HashMap<String, Arc<Mutex<HealSlotState>>>;

static HEAL_SLOT_STATES: LazyLock<Mutex<HealSlotStates>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The drift-repair state of `slot` in this process.
fn heal_slot_state(slot: &str) -> Arc<Mutex<HealSlotState>> {
    let mut states = HEAL_SLOT_STATES.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(states.entry(slot.to_string()).or_default())
}

/// Parse a stored version cell: an integer, or an integer in a numeric string. Anything else is
/// an error, so a repair never silently starts at the bottom of its version window.
fn stored_version_cell(
    target_table: &str,
    version_col: &str,
    cell: Option<&JsonValue>,
) -> Result<i64> {
    let parsed = match cell {
        Some(JsonValue::Int(i)) => Some(*i),
        Some(JsonValue::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    };
    parsed.ok_or_else(|| {
        DbError::Storage(format!(
            "stored `{version_col}` value in '{target_table}' is not an integer: {cell:?}"
        ))
    })
}

fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn percent_decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                // Never include raw DSN/password substrings in error messages!
                return Err(DbError::InvalidArgument(
                    "truncated percent-escape in PostgreSQL DSN".into(),
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| DbError::InvalidArgument("invalid UTF-8 escape in PostgreSQL DSN".into()))?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| DbError::InvalidArgument("invalid hex percent-escape in PostgreSQL DSN".into()))?;
            out.push(val);
            i += 3;
        } else {
            // Per RFC 3986 URI syntax (and libpq), '+' is a literal character, NOT a space.
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| DbError::InvalidArgument("non-UTF-8 percent-decoded string in PostgreSQL DSN".into()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Pure-Rust RFC 1321 MD5 implementation (strictly for legacy PostgreSQL `AuthenticationMD5Password`
/// wire compatibility; never used for cryptographic integrity).
fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x6745_2301u32, 0xefcd_ab89u32, 0x98ba_dcfeu32, 0x1032_5476u32);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn pg_md5_password_response(user: &str, password: &str, salt: &[u8; 4]) -> String {
    let mut inner = Vec::with_capacity(password.len() + user.len());
    inner.extend_from_slice(password.as_bytes());
    inner.extend_from_slice(user.as_bytes());
    let inner_hex = hex_lower(&md5_digest(&inner));
    let mut outer = Vec::with_capacity(inner_hex.len() + 4);
    outer.extend_from_slice(inner_hex.as_bytes());
    outer.extend_from_slice(salt);
    format!("md5{}", hex_lower(&md5_digest(&outer)))
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_decode(s: &str) -> Result<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(DbError::InvalidArgument("invalid base64 length".into()));
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let v0 = val(chunk[0]).ok_or_else(|| DbError::InvalidArgument("invalid base64".into()))?;
        let v1 = val(chunk[1]).ok_or_else(|| DbError::InvalidArgument("invalid base64".into()))?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let v2 = if pad2 {
            0
        } else {
            val(chunk[2]).ok_or_else(|| DbError::InvalidArgument("invalid base64".into()))?
        };
        let v3 = if pad3 {
            0
        } else {
            val(chunk[3]).ok_or_else(|| DbError::InvalidArgument("invalid base64".into()))?
        };
        out.push((v0 << 2) | (v1 >> 4));
        if !pad2 {
            out.push((v1 << 4) | (v2 >> 2));
        }
        if !pad3 {
            out.push((v2 << 6) | v3);
        }
    }
    Ok(out)
}

/// PBKDF2-HMAC-SHA256 (RFC 2898) producing a 32-byte key for `SCRAM-SHA-256`. The server's
/// iteration count is bounded before any work, then the key is derived with the crate-wide
/// [`crate::crypto::blake3::pbkdf2_hmac_sha256`] (`ring::pbkdf2` in full builds).
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> Result<[u8; 32]> {
    if iterations == 0 || iterations > 1_000_000 {
        return Err(DbError::InvalidArgument(format!(
            "SCRAM-SHA-256 iteration count {iterations} out of bounds (1..=1000000)"
        )));
    }
    Ok(crate::crypto::blake3::pbkdf2_hmac_sha256(password, salt, iterations))
}

fn generate_scram_nonce() -> Result<String> {
    let mut raw = [0u8; 18];
    // The OS CSPRNG through `getrandom`, as the rest of the crate uses (`/dev/urandom` does not
    // exist on Windows).
    getrandom::getrandom(&mut raw).map_err(|e| {
        DbError::PermissionDenied(format!(
            "OS CSPRNG (getrandom) failed for SCRAM-SHA-256 nonce generation: {e}"
        ))
    })?;
    Ok(b64_encode(&raw))
}

struct ScramClientState {
    client_nonce: String,
    client_first_bare: String,
    expected_server_sig: Option<[u8; 32]>,
}

impl ScramClientState {
    fn start() -> Result<(Self, String)> {
        let client_nonce = generate_scram_nonce()?;
        let client_first_bare = format!("n=,r={client_nonce}");
        let client_first_msg = format!("n,,{client_first_bare}");
        Ok((
            Self {
                client_nonce,
                client_first_bare,
                expected_server_sig: None,
            },
            client_first_msg,
        ))
    }

    fn process_server_first(&mut self, server_first: &str, password: &str) -> Result<String> {
        let mut r_val = None;
        let mut s_val = None;
        let mut i_val = None;
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                r_val = Some(v);
            } else if let Some(v) = part.strip_prefix("s=") {
                s_val = Some(v);
            } else if let Some(v) = part.strip_prefix("i=") {
                i_val = Some(v);
            }
        }
        let combined_nonce = r_val
            .ok_or_else(|| DbError::PermissionDenied("SCRAM server-first missing r= nonce".into()))?;
        if !combined_nonce.starts_with(&self.client_nonce)
            || combined_nonce.len() <= self.client_nonce.len()
        {
            return Err(DbError::PermissionDenied(
                "SCRAM server-first nonce does not extend client nonce".into(),
            ));
        }
        let salt = b64_decode(
            s_val.ok_or_else(|| DbError::PermissionDenied("SCRAM server-first missing s= salt".into()))?,
        )?;
        let iterations: u32 = i_val
            .ok_or_else(|| DbError::PermissionDenied("SCRAM server-first missing i= iterations".into()))?
            .parse()
            .map_err(|_| DbError::PermissionDenied("invalid SCRAM iteration count".into()))?;

        let mut salted_pw = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations)?;
        let client_key = hmac_sha256(&salted_pw, b"Client Key");
        let stored_key = sha256(&client_key);
        let server_key = hmac_sha256(&salted_pw, b"Server Key");
        zeroize_bytes(&mut salted_pw);

        let client_final_without_proof = format!("c=biws,r={combined_nonce}");
        let auth_message = format!(
            "{},{server_first},{client_final_without_proof}",
            self.client_first_bare
        );
        let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
        let mut client_proof = [0u8; 32];
        for idx in 0..32 {
            client_proof[idx] = client_key[idx] ^ client_sig[idx];
        }
        let expected_server_sig = hmac_sha256(&server_key, auth_message.as_bytes());
        self.expected_server_sig = Some(expected_server_sig);
        Ok(format!(
            "{client_final_without_proof},p={}",
            b64_encode(&client_proof)
        ))
    }

    fn verify_server_final(&self, server_final: &str) -> Result<()> {
        let expected = self.expected_server_sig.ok_or_else(|| {
            DbError::PermissionDenied("SCRAM server-final received out of order".into())
        })?;
        for part in server_final.split(',') {
            if let Some(err) = part.strip_prefix("e=") {
                return Err(DbError::PermissionDenied(format!(
                    "SCRAM-SHA-256 server error: {err}"
                )));
            }
            if let Some(v) = part.strip_prefix("v=") {
                let got = b64_decode(v)?;
                if got.len() == 32 && ct_eq_slice(&got, &expected) {
                    return Ok(());
                }
                return Err(DbError::PermissionDenied(
                    "SCRAM-SHA-256 server signature verification failed".into(),
                ));
            }
        }
        Err(DbError::PermissionDenied(
            "SCRAM-SHA-256 server-final missing v= signature".into(),
        ))
    }
}

// ============================================================================
// Pure-Rust PostgreSQL Wire Protocol v3.0 Client (SQL + Logical Replication)
// ============================================================================

/// Result of a single SQL statement executed over `PgWireClient::simple_query`.
#[derive(Debug, Default, Clone)]
pub struct PgQueryResult {
    pub columns: Vec<String>,
    pub column_oids: Vec<u32>,
    pub rows: Vec<Vec<Option<String>>>,
    pub command_tag: String,
}

/// Incoming replication frame from `START_REPLICATION ... LOGICAL`.
#[derive(Debug, Clone)]
pub enum PgReplFrame {
    /// `'w'` XLogData: WAL data payload starting at `wal_start`.
    XLogData {
        wal_start: u64,
        wal_end: u64,
        server_time_pg_us: i64,
        payload: Vec<u8>,
    },
    /// `'k'` PrimaryKeepaliveMessage: server heartbeat + optional immediate reply request.
    Keepalive {
        wal_end: u64,
        server_time_pg_us: i64,
        reply_requested: bool,
    },
    /// Stream cleanly ended (`CopyDone` / `CommandComplete`).
    Done,
}

/// Pure-Rust PostgreSQL v3.0 wire client supporting both SQL queries and `replication=database`.
pub struct PgWireClient {
    stream: Option<MaybeTlsStream>,
    timeout: Duration,
    cur_read_timeout: Option<Duration>,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_end: usize,
    backend_key: Option<(i32, i32)>,
    server_version_num: u32,
    copy_out_aborted: bool,
    /// Largest backend message body accepted on this connection.
    max_message_bytes: usize,
    /// Largest `COPY ... TO STDOUT` row accepted on this connection.
    max_copy_row_bytes: usize,
}

impl PgWireClient {
    /// Open a PostgreSQL v3.0 connection (either regular SQL or logical replication mode).
    pub fn connect(cfg: &PgMirrorConfig, replication: bool) -> Result<Self> {
        let mut stream = connect_validated_stream(
            &cfg.pg_host,
            cfg.pg_port,
            false,
            None,
            None,
            cfg.socket_timeout,
            &cfg.network_policy,
        )?;
        let mut tls_active = false;
        if cfg.pg_tls_mode != PgTlsMode::Disable {
            let mut ssl_req = [0u8; 8];
            ssl_req[0..4].copy_from_slice(&8u32.to_be_bytes());
            ssl_req[4..8].copy_from_slice(&PG_SSL_REQUEST_CODE.to_be_bytes());
            stream.write_all(&ssl_req)?;
            stream.flush()?;
            let mut resp = [0u8; 1];
            stream.read_exact(&mut resp)?;
            match resp[0] {
                b'S' => {
                    let tcp = stream.take_plain().ok_or_else(|| {
                        DbError::Http("expected plain TCP stream before PG STARTTLS".into())
                    })?;
                    let tls_cfg = match cfg.pg_tls_config {
                        Some(ref c) => c.clone(),
                        None => TlsClientConfig::from_pem_files_tls12_plus(None)?,
                    };
                    let sni = cfg
                        .pg_tls_server_name
                        .as_deref()
                        .unwrap_or(&cfg.pg_host);
                    let deadline = Instant::now() + cfg.socket_timeout;
                    stream = tls_cfg.connect_with_deadline(sni, tcp, deadline)?;
                    tls_active = true;
                }
                b'N' => {
                    if cfg.pg_tls_mode != PgTlsMode::Prefer {
                        return Err(DbError::PermissionDenied(format!(
                            "PostgreSQL server rejected TLS (sslmode={})",
                            cfg.pg_tls_mode.as_str()
                        )));
                    }
                }
                other => {
                    return Err(DbError::Http(format!(
                        "unexpected PostgreSQL SSLRequest response byte 0x{other:02x}"
                    )));
                }
            }
        }

        // A raised COPY row limit applies to SQL connections, which run the copies. Replication
        // connections keep the fixed message limit.
        let max_copy_row_bytes = if replication {
            MAX_PG_COPY_LINE_BYTES
        } else {
            cfg.max_copy_row_bytes.clamp(1024 * 1024, MAX_PG_COPY_ROW_LIMIT_BYTES)
        };
        let mut client = Self {
            stream: Some(stream),
            timeout: cfg.socket_timeout,
            cur_read_timeout: Some(cfg.socket_timeout),
            read_buf: vec![0u8; 64 * 1024],
            read_pos: 0,
            read_end: 0,
            backend_key: None,
            server_version_num: 0,
            copy_out_aborted: false,
            max_message_bytes: max_copy_row_bytes.max(MAX_PG_WIRE_FRAME_BYTES),
            max_copy_row_bytes,
        };
        client.startup_and_auth(cfg, replication, tls_active)?;
        Ok(client)
    }

    pub fn server_version_num(&self) -> u32 {
        self.server_version_num
    }

    fn stream_mut(&mut self) -> Result<&mut MaybeTlsStream> {
        self.stream.as_mut().ok_or_else(|| {
            DbError::Http("PostgreSQL connection is closed/aborted".into())
        })
    }

    pub fn is_copy_out_aborted(&self) -> bool {
        self.copy_out_aborted
    }

    /// Immediately close the socket and send a best-effort PostgreSQL `CancelRequest` using
    /// `BackendKeyData` so the backend aborts any in-progress `COPY OUT` without draining.
    pub fn cancel_and_abort(&mut self, cfg: &PgMirrorConfig) {
        self.copy_out_aborted = true;
        self.read_pos = 0;
        self.read_end = 0;
        let _ = self.stream.take();
        if let Some((pid, secret)) = self.backend_key.take() {
            let cancel_timeout = cfg.socket_timeout.min(Duration::from_secs(2));
            if let Ok(mut cancel_stream) = connect_validated_stream(
                &cfg.pg_host,
                cfg.pg_port,
                false,
                None,
                None,
                cancel_timeout,
                &cfg.network_policy,
            ) {
                let mut req = [0u8; 16];
                req[0..4].copy_from_slice(&16u32.to_be_bytes());
                req[4..8].copy_from_slice(&80877102u32.to_be_bytes());
                req[8..12].copy_from_slice(&pid.to_be_bytes());
                req[12..16].copy_from_slice(&secret.to_be_bytes());
                let _ = cancel_stream.write_all(&req);
                let _ = cancel_stream.flush();
            }
        }
    }

    /// Finish a transaction after `copy_out_stream`: if the COPY aborted early, cancel & close
    /// immediately rather than sending `COMMIT`/`ROLLBACK` and draining the rest of the table.
    pub fn finish_copy_tx(&mut self, cfg: &PgMirrorConfig, end_sql: &str) {
        if self.copy_out_aborted {
            self.cancel_and_abort(cfg);
        } else {
            let _ = self.simple_query(end_sql);
        }
    }

    fn startup_and_auth(
        &mut self,
        cfg: &PgMirrorConfig,
        replication: bool,
        tls_active: bool,
    ) -> Result<()> {
        let mut body = Vec::with_capacity(128);
        body.extend_from_slice(&PG_PROTOCOL_V3.to_be_bytes());
        let mut push_kv = |k: &str, v: &str| {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        };
        push_kv("user", &cfg.pg_user);
        push_kv("database", &cfg.pg_database);
        push_kv("application_name", "trajectdb-pg-mirror");
        push_kv("client_encoding", "UTF8");
        // Pin deterministic formatting GUCs on EVERY PostgreSQL connection (replication,
        // serial/parallel snapshot workers, deep parity, and drift heal) so date/timestamp/bytea
        // text representations are always UTC / ISO,MDY / hex regardless of DB/role defaults.
        push_kv(
            "options",
            "-c TimeZone=UTC -c DateStyle=ISO,MDY -c bytea_output=hex",
        );
        if replication {
            push_kv("replication", "database");
        }
        body.push(0);

        let total_len = (body.len() + 4) as u32;
        let mut frame = Vec::with_capacity(body.len() + 4);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&body);
        let s = self.stream_mut()?;
        s.write_all(&frame)?;
        s.flush()?;

        let mut scram: Option<ScramClientState> = None;
        let mut scram_verified = false;
        loop {
            let (tag, payload) = self.read_backend_msg()?;
            match tag {
                b'R' => {
                    if payload.len() < 4 {
                        return Err(DbError::Http("truncated PG Authentication message".into()));
                    }
                    let auth_code =
                        i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    match auth_code {
                        0 => {
                            // AuthenticationOk: if SCRAM started, server MUST have sent & verified SASLFinal!
                            if scram.is_some() && !scram_verified {
                                return Err(DbError::PermissionDenied(
                                    "PostgreSQL server sent AuthenticationOk without SCRAM-SHA-256 SASLFinal verification".into(),
                                ));
                            }
                        }
                        3 => {
                            // AuthenticationCleartextPassword: refuse on plaintext unless explicitly disabled.
                            if !tls_active && cfg.pg_tls_mode != PgTlsMode::Disable {
                                return Err(DbError::PermissionDenied(
                                    "refusing PostgreSQL cleartext password authentication over plaintext TCP (enable TLS or explicitly set pg_tls_mode=disable)".into(),
                                ));
                            }
                            let mut p = cfg.pg_password.expose().as_bytes().to_vec();
                            p.push(0);
                            self.write_frontend_msg(b'p', &p)?;
                            zeroize_bytes(&mut p);
                        }
                        5 => {
                            // AuthenticationMD5Password
                            if payload.len() < 8 {
                                return Err(DbError::Http(
                                    "truncated PG MD5 auth salt".into(),
                                ));
                            }
                            let salt = [payload[4], payload[5], payload[6], payload[7]];
                            let resp =
                                pg_md5_password_response(&cfg.pg_user, cfg.pg_password.expose(), &salt);
                            let mut p = resp.into_bytes();
                            p.push(0);
                            self.write_frontend_msg(b'p', &p)?;
                            zeroize_bytes(&mut p);
                        }
                        10 => {
                            // AuthenticationSASL
                            if scram.is_some() {
                                return Err(DbError::PermissionDenied(
                                    "unexpected duplicate PostgreSQL AuthenticationSASL message".into(),
                                ));
                            }
                            let mechs = parse_cstr_list(&payload[4..]);
                            if !mechs.iter().any(|m| m == "SCRAM-SHA-256") {
                                return Err(DbError::PermissionDenied(format!(
                                    "PostgreSQL server offered unsupported SASL mechanisms: {mechs:?}"
                                )));
                            }
                            let (state, client_first) = ScramClientState::start()?;
                            scram = Some(state);
                            let mut p = Vec::with_capacity(32 + client_first.len());
                            p.extend_from_slice(b"SCRAM-SHA-256\0");
                            p.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
                            p.extend_from_slice(client_first.as_bytes());
                            self.write_frontend_msg(b'p', &p)?;
                        }
                        11 => {
                            // AuthenticationSASLContinue
                            let server_first = std::str::from_utf8(&payload[4..]).map_err(|_| {
                                DbError::PermissionDenied("invalid UTF-8 in SCRAM server-first".into())
                            })?;
                            let st = scram.as_mut().ok_or_else(|| {
                                DbError::PermissionDenied("unexpected SASLContinue".into())
                            })?;
                            let mut client_final =
                                st.process_server_first(server_first, cfg.pg_password.expose())?;
                            self.write_frontend_msg(b'p', client_final.as_bytes())?;
                            // SAFETY: zeroize ASCII proof string before drop
                            unsafe {
                                zeroize_bytes(client_final.as_bytes_mut());
                            }
                        }
                        12 => {
                            // AuthenticationSASLFinal
                            let server_final = std::str::from_utf8(&payload[4..]).map_err(|_| {
                                DbError::PermissionDenied("invalid UTF-8 in SCRAM server-final".into())
                            })?;
                            let st = scram.as_ref().ok_or_else(|| {
                                DbError::PermissionDenied("unexpected SASLFinal".into())
                            })?;
                            st.verify_server_final(server_final)?;
                            scram_verified = true;
                        }
                        other => {
                            return Err(DbError::PermissionDenied(format!(
                                "unsupported PostgreSQL authentication method code {other}"
                            )));
                        }
                    }
                }
                b'K' => {
                    // BackendKeyData (pid, secret_key) used for out-of-band CancelRequest.
                    if payload.len() >= 8 {
                        let pid = i32::from_be_bytes([
                            payload[0], payload[1], payload[2], payload[3],
                        ]);
                        let secret = i32::from_be_bytes([
                            payload[4], payload[5], payload[6], payload[7],
                        ]);
                        self.backend_key = Some((pid, secret));
                    }
                }
                b'S' => {
                    // ParameterStatus: capture `server_version` / `server_version_num` (sent by PG
                    // on startup) so callers know server capabilities without an extra SQL round-trip.
                    if let Ok((k, next)) = read_cstr(&payload, 0)
                        && let Ok((v, _)) = read_cstr(&payload, next)
                    {
                        if k == "server_version_num"
                            && let Ok(num) = v.parse::<u32>()
                        {
                            self.server_version_num = num;
                        } else if k == "server_version" && self.server_version_num == 0 {
                            let major_str = v.split(['.', ' ']).next().unwrap_or("");
                            if let Ok(major) = major_str.parse::<u32>() {
                                self.server_version_num = major.saturating_mul(10_000);
                            }
                        }
                    }
                }
                b'N' => {} // NoticeResponse
                b'Z' => {
                    // ReadyForQuery: enforce completed SCRAM server verification!
                    if scram.is_some() && !scram_verified {
                        return Err(DbError::PermissionDenied(
                            "PostgreSQL server sent ReadyForQuery without completing SCRAM-SHA-256 SASLFinal verification".into(),
                        ));
                    }
                    return Ok(());
                }
                b'E' => return Err(parse_pg_error_response(&payload)),
                other => {
                    return Err(DbError::Http(format!(
                        "unexpected PG backend message '{}' (0x{other:02x}) during startup",
                        other as char
                    )));
                }
            }
        }
    }

    fn write_frontend_msg(&mut self, tag: u8, payload: &[u8]) -> Result<()> {
        let len = (payload.len() + 4) as u32;
        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.push(tag);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        let s = self.stream_mut()?;
        s.write_all(&frame)?;
        s.flush()?;
        Ok(())
    }

    fn set_operation_timeout(&mut self, dur: Duration) {
        self.timeout = dur;
        if let Some(s) = self.stream.as_mut() {
            let _ = s.set_read_timeout(Some(dur));
            let _ = s.set_write_timeout(Some(dur));
            self.cur_read_timeout = Some(dur);
        }
    }

    fn set_read_timeout_if_needed(&mut self, dur: Duration) -> Result<()> {
        if self.cur_read_timeout != Some(dur) {
            let _ = self.stream_mut()?.set_read_timeout(Some(dur));
            self.cur_read_timeout = Some(dur);
        }
        Ok(())
    }

    fn read_exact_buffered(&mut self, mut dst: &mut [u8]) -> Result<()> {
        let avail = self.read_end.saturating_sub(self.read_pos);
        if avail > 0 {
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
            self.read_pos += take;
            dst = &mut dst[take..];
            if self.read_pos == self.read_end {
                self.read_pos = 0;
                self.read_end = 0;
            }
            if dst.is_empty() {
                return Ok(());
            }
        }
        self.set_read_timeout_if_needed(self.timeout)?;
        if dst.len() >= self.read_buf.len() {
            self.stream_mut()?.read_exact(dst)?;
            return Ok(());
        }
        while !dst.is_empty() {
            let stream = self.stream.as_mut().ok_or_else(|| {
                DbError::Http("PostgreSQL connection is closed/aborted".into())
            })?;
            match stream.read(&mut self.read_buf) {
                Ok(0) => {
                    return Err(DbError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "PostgreSQL connection closed (EOF)",
                    )));
                }
                Ok(n) => {
                    let take = n.min(dst.len());
                    dst[..take].copy_from_slice(&self.read_buf[..take]);
                    dst = &mut dst[take..];
                    if take < n {
                        self.read_pos = take;
                        self.read_end = n;
                    } else {
                        self.read_pos = 0;
                        self.read_end = 0;
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(DbError::Io(e)),
            }
        }
        Ok(())
    }

    fn read_backend_msg(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 5];
        self.read_exact_buffered(&mut hdr)?;
        let tag = hdr[0];
        let total_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if total_len < 4 {
            return Err(DbError::Http(format!(
                "invalid PG wire frame length {total_len} (< 4)"
            )));
        }
        let body_len = total_len - 4;
        if body_len > self.max_message_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "PostgreSQL wire frame body {body_len} bytes exceeds max {}",
                self.max_message_bytes
            )));
        }
        let mut body = vec![0u8; body_len];
        if body_len > 0 {
            self.read_exact_buffered(&mut body)?;
        }
        Ok((tag, body))
    }

    fn read_backend_msg_poll(&mut self, poll_timeout: Duration) -> Result<Option<(u8, Vec<u8>)>> {
        if self.read_pos == self.read_end {
            self.read_pos = 0;
            self.read_end = 0;
            self.set_read_timeout_if_needed(poll_timeout)?;
            loop {
                let stream = self.stream.as_mut().ok_or_else(|| {
                    DbError::Http("PostgreSQL connection is closed/aborted".into())
                })?;
                match stream.read(&mut self.read_buf) {
                    Ok(0) => {
                        let _ = self.set_read_timeout_if_needed(self.timeout);
                        return Err(DbError::Http(
                            "PostgreSQL replication connection closed (EOF)".into(),
                        ));
                    }
                    Ok(n) => {
                        self.read_pos = 0;
                        self.read_end = n;
                        break;
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Ok(None);
                    }
                    Err(e) => {
                        let _ = self.set_read_timeout_if_needed(self.timeout);
                        return Err(DbError::Io(e));
                    }
                }
            }
        }
        let mut hdr = [0u8; 5];
        self.read_exact_buffered(&mut hdr)?;
        let tag = hdr[0];
        let total_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if total_len < 4 {
            return Err(DbError::Http(format!(
                "invalid PG wire frame length {total_len}"
            )));
        }
        let body_len = total_len - 4;
        if body_len > self.max_message_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "PostgreSQL wire frame body {body_len} bytes exceeds max {}",
                self.max_message_bytes
            )));
        }
        let mut body = vec![0u8; body_len];
        if body_len > 0 {
            self.read_exact_buffered(&mut body)?;
        }
        Ok(Some((tag, body)))
    }

    /// Execute a simple SQL query (or replication command like `IDENTIFY_SYSTEM` /
    /// `CREATE_REPLICATION_SLOT`) and collect all result sets until `ReadyForQuery`.
    pub fn simple_query(&mut self, sql: &str) -> Result<Vec<PgQueryResult>> {
        if self.copy_out_aborted {
            return Err(DbError::Http(
                "PostgreSQL connection was aborted mid-COPY OUT and cannot accept further queries"
                    .into(),
            ));
        }
        let mut q = Vec::with_capacity(sql.len() + 1);
        q.extend_from_slice(sql.as_bytes());
        q.push(0);
        self.write_frontend_msg(b'Q', &q)?;

        let mut results = Vec::new();
        let mut cur = PgQueryResult::default();
        let mut first_err: Option<DbError> = None;

        loop {
            let (tag, payload) = self.read_backend_msg()?;
            match tag {
                b'T' => {
                    // RowDescription
                    let (cols, oids) = parse_row_description(&payload)?;
                    cur.columns = cols;
                    cur.column_oids = oids;
                }
                b'D' => {
                    // DataRow
                    cur.rows.push(parse_data_row(&payload)?);
                }
                b'C' => {
                    // CommandComplete
                    cur.command_tag = read_cstr(&payload, 0).unwrap_or_default().0;
                    results.push(std::mem::take(&mut cur));
                }
                b'I' => {
                    // EmptyQueryResponse
                    results.push(std::mem::take(&mut cur));
                }
                b'E' => {
                    if first_err.is_none() {
                        first_err = Some(parse_pg_error_response(&payload));
                    }
                }
                b'H' | b'd' | b'c' => {
                    self.copy_out_aborted = true;
                    return Err(DbError::Http(format!(
                        "unexpected PG COPY frame '{}' (0x{tag:02x}) during simple_query; refusing to drain COPY OUT",
                        tag as char
                    )));
                }
                b'N' | b'S' | b'A' => {} // Notice, ParameterStatus, Notification
                b'Z' => {
                    if let Some(e) = first_err {
                        return Err(e);
                    }
                    return Ok(results);
                }
                _ => {}
            }
        }
    }

    /// Stream rows from `COPY (...) TO STDOUT (FORMAT text)` invoking `on_line` per complete row.
    pub fn copy_out_stream<F>(&mut self, sql: &str, mut on_line: F) -> Result<u64>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        if self.copy_out_aborted {
            return Err(DbError::Http(
                "PostgreSQL connection was aborted mid-COPY OUT and cannot accept further queries"
                    .into(),
            ));
        }
        let mut q = Vec::with_capacity(sql.len() + 1);
        q.extend_from_slice(sql.as_bytes());
        q.push(0);
        self.write_frontend_msg(b'Q', &q)?;
        // Mark aborted until ReadyForQuery ('Z') arrives cleanly so any early return (callback
        // error, 64 MiB cap overflow, or I/O error) prevents follow-up queries from draining COPY.
        self.copy_out_aborted = true;

        let mut count = 0u64;
        let mut line_buf: Vec<u8> = Vec::new();
        let mut pg_err: Option<DbError> = None;

        loop {
            let (tag, payload) = self.read_backend_msg()?;
            match tag {
                b'H' => {} // CopyOutResponse
                b'd' => {
                    // CopyData (PostgreSQL normally sends one row per CopyData ending in `\n`,
                    // but we accumulate safely across chunk boundaries).
                    // Abort IMMEDIATELY on cap overflow or callback error instead of draining GBs!
                    if line_buf.len().saturating_add(payload.len()) > self.max_copy_row_bytes {
                        return Err(DbError::PayloadTooLarge(format!(
                            "PostgreSQL COPY row exceeded {} safety cap",
                            format_copy_row_limit(self.max_copy_row_bytes)
                        )));
                    }
                    line_buf.extend_from_slice(&payload);
                    while let Some(nl) = line_buf.iter().position(|&b| b == b'\n') {
                        let line = &line_buf[..nl];
                        let line = line.strip_suffix(b"\r").unwrap_or(line);
                        on_line(line)?;
                        count += 1;
                        line_buf.drain(..=nl);
                    }
                }
                b'c' => {
                    // CopyDone: flush any trailing row without trailing newline
                    if !line_buf.is_empty() {
                        let line = line_buf.strip_suffix(b"\r").unwrap_or(&line_buf);
                        on_line(line)?;
                        count += 1;
                        line_buf.clear();
                    }
                }
                b'C' | b'N' | b'S' => {}
                b'E' => {
                    if pg_err.is_none() {
                        pg_err = Some(parse_pg_error_response(&payload));
                    }
                }
                b'Z' => {
                    self.copy_out_aborted = false;
                    if let Some(e) = pg_err {
                        return Err(e);
                    }
                    return Ok(count);
                }
                _ => {}
            }
        }
    }

    /// Issue `START_REPLICATION SLOT "<slot>" LOGICAL <start_lsn> (proto_version '1', publication_names '"<pub>"')`.
    pub fn start_replication(&mut self, slot: &str, start_lsn: u64, publication: &str) -> Result<()> {
        self.start_replication_with_options(slot, start_lsn, publication, 1, false, false, false)
    }

    /// Issue `START_REPLICATION SLOT "<slot>" LOGICAL <start_lsn>` with full `pgoutput` v1–v4
    /// protocol negotiation (`proto_version`, `streaming`, `two_phase`, `messages`).
    #[allow(clippy::too_many_arguments)]
    pub fn start_replication_with_options(
        &mut self,
        slot: &str,
        start_lsn: u64,
        publication: &str,
        proto_version: u8,
        streaming: bool,
        two_phase: bool,
        messages: bool,
    ) -> Result<()> {
        validate_pg_slot_name(slot)?;
        validate_pg_ident(publication, "publication")?;
        let pv = proto_version.clamp(1, 4);
        let lsn_str = format_pg_lsn(start_lsn);
        let mut opts = vec![
            format!("proto_version '{pv}'"),
            format!("publication_names '\"{publication}\"'"),
        ];
        if streaming && pv >= 2 {
            opts.push("streaming 'on'".to_string());
        }
        if two_phase && pv >= 3 {
            opts.push("two_phase 'true'".to_string());
        }
        if messages {
            opts.push("messages 'true'".to_string());
        }
        let cmd = format!(
            "START_REPLICATION SLOT \"{slot}\" LOGICAL {lsn_str} ({})",
            opts.join(", ")
        );
        let mut q = Vec::with_capacity(cmd.len() + 1);
        q.extend_from_slice(cmd.as_bytes());
        q.push(0);
        self.write_frontend_msg(b'Q', &q)?;

        loop {
            let (tag, payload) = self.read_backend_msg()?;
            match tag {
                b'W' => return Ok(()), // CopyBothResponse -> streaming active!
                b'E' => return Err(parse_pg_error_response(&payload)),
                b'N' | b'S' => {}
                other => {
                    return Err(DbError::Http(format!(
                        "expected CopyBothResponse ('W') on START_REPLICATION, got 0x{other:02x}"
                    )));
                }
            }
        }
    }

    /// Poll for the next logical replication frame (`XLogData`, `Keepalive`, or `Done`).
    pub fn read_replication_msg(&mut self, poll_timeout: Duration) -> Result<Option<PgReplFrame>> {
        let Some((tag, payload)) = self.read_backend_msg_poll(poll_timeout)? else {
            return Ok(None);
        };
        match tag {
            b'd' => {
                if payload.is_empty() {
                    return Err(DbError::Http("empty PG replication CopyData frame".into()));
                }
                match payload[0] {
                    b'w' => {
                        if payload.len() < 25 {
                            return Err(DbError::Http(
                                "truncated PG XLogData header (< 25 bytes)".into(),
                            ));
                        }
                        let wal_start = u64::from_be_bytes(payload[1..9].try_into().unwrap());
                        let wal_end = u64::from_be_bytes(payload[9..17].try_into().unwrap());
                        let server_time_pg_us =
                            i64::from_be_bytes(payload[17..25].try_into().unwrap());
                        Ok(Some(PgReplFrame::XLogData {
                            wal_start,
                            wal_end,
                            server_time_pg_us,
                            payload: payload[25..].to_vec(),
                        }))
                    }
                    b'k' => {
                        if payload.len() < 18 {
                            return Err(DbError::Http(
                                "truncated PG PrimaryKeepaliveMessage (< 18 bytes)".into(),
                            ));
                        }
                        let wal_end = u64::from_be_bytes(payload[1..9].try_into().unwrap());
                        let server_time_pg_us =
                            i64::from_be_bytes(payload[9..17].try_into().unwrap());
                        let reply_requested = payload[17] != 0;
                        Ok(Some(PgReplFrame::Keepalive {
                            wal_end,
                            server_time_pg_us,
                            reply_requested,
                        }))
                    }
                    other => Err(DbError::Http(format!(
                        "unknown PG replication CopyData subtype 0x{other:02x}"
                    ))),
                }
            }
            b'c' | b'C' | b'Z' => Ok(Some(PgReplFrame::Done)),
            b'E' => Err(parse_pg_error_response(&payload)),
            b'N' | b'S' => Ok(None),
            other => Err(DbError::Http(format!(
                "unexpected PG backend message 0x{other:02x} during replication"
            ))),
        }
    }

    /// Send a 34-byte `StandbyStatusUpdate` (`'r'`) acknowledging durably flushed LSNs.
    pub fn send_standby_status_update(
        &mut self,
        write_lsn: u64,
        flush_lsn: u64,
        apply_lsn: u64,
        reply_requested: bool,
    ) -> Result<()> {
        let now_unix_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as i64)
            .unwrap_or(0);
        let pg_ts = now_unix_us.saturating_sub(PG_EPOCH_UNIX_MICROS);
        let mut body = [0u8; 34];
        body[0] = b'r';
        body[1..9].copy_from_slice(&write_lsn.to_be_bytes());
        body[9..17].copy_from_slice(&flush_lsn.to_be_bytes());
        body[17..25].copy_from_slice(&apply_lsn.to_be_bytes());
        body[25..33].copy_from_slice(&pg_ts.to_be_bytes());
        body[33] = u8::from(reply_requested);
        self.write_frontend_msg(b'd', &body)
    }

    /// Politely terminate the PostgreSQL connection.
    pub fn terminate(mut self) {
        if !self.copy_out_aborted && self.stream.is_some() {
            let _ = self.write_frontend_msg(b'X', &[]);
        }
    }
}

fn read_cstr(buf: &[u8], start: usize) -> Result<(String, usize)> {
    let rel = buf
        .get(start..)
        .ok_or_else(|| DbError::Http("out-of-bounds cstring read in PG wire".into()))?;
    let nul = rel
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| DbError::Http("unterminated cstring in PG wire".into()))?;
    let s = String::from_utf8_lossy(&rel[..nul]).into_owned();
    Ok((s, start + nul + 1))
}

fn parse_cstr_list(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < buf.len() && buf[pos] != 0 {
        if let Ok((s, next)) = read_cstr(buf, pos) {
            out.push(s);
            pos = next;
        } else {
            break;
        }
    }
    out
}

fn parse_pg_error_response(payload: &[u8]) -> DbError {
    let mut severity = String::new();
    let mut code = String::new();
    let mut message = String::new();
    let mut detail = String::new();
    let mut pos = 0;
    while pos < payload.len() && payload[pos] != 0 {
        let field_type = payload[pos];
        pos += 1;
        let Ok((val, next)) = read_cstr(payload, pos) else {
            break;
        };
        pos = next;
        match field_type {
            b'S' | b'V' => severity = val,
            b'C' => code = val,
            b'M' => message = val,
            b'D' => detail = val,
            _ => {}
        }
    }
    let formatted = if detail.is_empty() {
        format!("PostgreSQL {severity} [{code}]: {message}")
    } else {
        format!("PostgreSQL {severity} [{code}]: {message} ({detail})")
    };
    if code.starts_with("28") || code == "42501" {
        DbError::PermissionDenied(formatted)
    } else if code == "55000" || code == "42704" {
        // 55000 (object_not_in_prerequisite_state, e.g. invalidated/lost replication slot) and
        // 42704 (undefined_object, e.g. slot dropped concurrently) are permanent until operator
        // intervention / re-bootstrap; map to fatal Corruption rather than retrying forever.
        DbError::Corruption(formatted)
    } else {
        DbError::Storage(formatted)
    }
}

fn parse_row_description(payload: &[u8]) -> Result<(Vec<String>, Vec<u32>)> {
    if payload.len() < 2 {
        return Err(DbError::Http("truncated PG RowDescription".into()));
    }
    let n_fields = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if n_fields > MAX_PG_RELATION_COLUMNS {
        return Err(DbError::PayloadTooLarge(format!(
            "PG RowDescription column count {n_fields} exceeds max {MAX_PG_RELATION_COLUMNS}"
        )));
    }
    let mut cols = Vec::with_capacity(n_fields);
    let mut oids = Vec::with_capacity(n_fields);
    let mut pos = 2;
    for _ in 0..n_fields {
        let (name, next) = read_cstr(payload, pos)?;
        if next + 18 > payload.len() {
            return Err(DbError::Http("truncated PG RowDescription field metadata".into()));
        }
        let type_oid = u32::from_be_bytes(payload[next + 6..next + 10].try_into().unwrap());
        cols.push(name);
        oids.push(type_oid);
        pos = next + 18;
    }
    Ok((cols, oids))
}

fn parse_data_row(payload: &[u8]) -> Result<Vec<Option<String>>> {
    if payload.len() < 2 {
        return Err(DbError::Http("truncated PG DataRow".into()));
    }
    let n_cols = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if n_cols > MAX_PG_RELATION_COLUMNS {
        return Err(DbError::PayloadTooLarge(format!(
            "PG DataRow column count {n_cols} exceeds max {MAX_PG_RELATION_COLUMNS}"
        )));
    }
    let mut row = Vec::with_capacity(n_cols);
    let mut pos = 2;
    for _ in 0..n_cols {
        if pos + 4 > payload.len() {
            return Err(DbError::Http("truncated PG DataRow column length".into()));
        }
        let len = i32::from_be_bytes(payload[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            row.push(None);
        } else {
            let ulen = len as usize;
            if pos + ulen > payload.len() {
                return Err(DbError::Http("truncated PG DataRow column payload".into()));
            }
            row.push(Some(
                String::from_utf8_lossy(&payload[pos..pos + ulen]).into_owned(),
            ));
            pos += ulen;
        }
    }
    Ok(row)
}

// ============================================================================
// Spec-Complete `pgoutput` v1 Binary Decoder & PostgreSQL Type/COPY Codecs
// ============================================================================

/// Column definition inside a `pgoutput` `'R'` (`Relation`) message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgRelationColumn {
    pub is_key: bool,
    pub name: String,
    pub type_oid: u32,
    pub type_mod: i32,
}

/// Relation schema advertised by PostgreSQL in a `pgoutput` `'R'` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgRelation {
    pub rel_id: u32,
    pub namespace: String,
    pub name: String,
    pub replica_identity: u8,
    pub columns: Vec<PgRelationColumn>,
}

/// Single column value inside a `pgoutput` tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgTupleCol {
    /// `'n'` SQL `NULL`.
    Null,
    /// `'u'` Unchanged TOAST value (not transmitted on wire; must preserve existing value!).
    UnchangedToast,
    /// `'t'` Text-formatted PostgreSQL value.
    Text(String),
}

/// Decoded `pgoutput` v1–v4 logical replication message (PostgreSQL 15–17 spec).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgOutputMessage {
    Begin {
        final_lsn: u64,
        commit_ts_pg_us: i64,
        xid: u32,
    },
    Commit {
        flags: u8,
        commit_lsn: u64,
        end_lsn: u64,
        commit_ts_pg_us: i64,
    },
    Relation(PgRelation),
    Insert {
        rel_id: u32,
        tuple: Vec<PgTupleCol>,
    },
    Update {
        rel_id: u32,
        /// `Some((is_full_old_tuple, cols))` when `'K'` (key-only) or `'O'` (full old tuple) precedes `'N'`.
        old_tuple: Option<(bool, Vec<PgTupleCol>)>,
        new_tuple: Vec<PgTupleCol>,
    },
    Delete {
        rel_id: u32,
        is_full_old_tuple: bool,
        old_tuple: Vec<PgTupleCol>,
    },
    Truncate {
        options: u8,
        rel_ids: Vec<u32>,
    },
    Origin {
        lsn: u64,
        name: String,
    },
    Type {
        type_oid: u32,
        namespace: String,
        name: String,
    },
    Message {
        flags: u8,
        lsn: u64,
        prefix: String,
        content: Vec<u8>,
    },
    /// `pgoutput` v2+ (`'S'`): Start streaming a chunk of an in-progress large transaction.
    StreamStart {
        xid: u32,
        first_segment: bool,
    },
    /// `pgoutput` v2+ (`'E'`): End the current streaming chunk.
    StreamStop,
    /// `pgoutput` v2+ (`'c'`): Commit a previously streamed transaction.
    StreamCommit {
        xid: u32,
        flags: u8,
        commit_lsn: u64,
        end_lsn: u64,
        commit_ts_pg_us: i64,
    },
    /// `pgoutput` v2+ (`'A'`): Abort a streamed transaction (`subxid == xid`) or subtransaction (`subxid != xid`).
    /// PG 16+ (`proto_version >= 4`) appends `abort_lsn` and `abort_ts_pg_us`.
    StreamAbort {
        xid: u32,
        subxid: u32,
        abort_lsn: Option<u64>,
        abort_ts_pg_us: Option<i64>,
    },
    /// `pgoutput` v3+ (`'b'`): Begin a two-phase commit prepared transaction.
    BeginPrepare {
        prepare_lsn: u64,
        end_lsn: u64,
        prepare_ts_pg_us: i64,
        xid: u32,
        gid: String,
    },
    /// `pgoutput` v3+ (`'P'`): Finish preparing a two-phase transaction (durable only upon `'K'`).
    Prepare {
        flags: u8,
        prepare_lsn: u64,
        end_lsn: u64,
        prepare_ts_pg_us: i64,
        xid: u32,
        gid: String,
    },
    /// `pgoutput` v3+ (`'K'`): Commit a previously prepared two-phase transaction.
    CommitPrepared {
        flags: u8,
        commit_lsn: u64,
        end_lsn: u64,
        commit_ts_pg_us: i64,
        xid: u32,
        gid: String,
    },
    /// `pgoutput` v3+ (`'r'`): Roll back a previously prepared two-phase transaction.
    RollbackPrepared {
        flags: u8,
        prepare_end_lsn: u64,
        rollback_end_lsn: u64,
        prepare_ts_pg_us: i64,
        rollback_ts_pg_us: i64,
        xid: u32,
        gid: String,
    },
    /// `pgoutput` v3+ (`'p'`): Prepare a previously streamed transaction (2PC + streaming).
    StreamPrepare {
        flags: u8,
        prepare_lsn: u64,
        end_lsn: u64,
        prepare_ts_pg_us: i64,
        xid: u32,
        gid: String,
    },
}

struct PgBinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PgBinReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| DbError::Http("truncated pgoutput u8".into()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16(&mut self) -> Result<u16> {
        let s = self
            .buf
            .get(self.pos..self.pos + 2)
            .ok_or_else(|| DbError::Http("truncated pgoutput u16".into()))?;
        self.pos += 2;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let s = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| DbError::Http("truncated pgoutput u32".into()))?;
        self.pos += 4;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i32(&mut self) -> Result<i32> {
        Ok(self.read_u32()? as i32)
    }

    fn read_u64(&mut self) -> Result<u64> {
        let s = self
            .buf
            .get(self.pos..self.pos + 8)
            .ok_or_else(|| DbError::Http("truncated pgoutput u64".into()))?;
        self.pos += 8;
        Ok(u64::from_be_bytes(s.try_into().unwrap()))
    }

    fn read_i64(&mut self) -> Result<i64> {
        Ok(self.read_u64()? as i64)
    }

    fn read_cstr(&mut self) -> Result<String> {
        let (s, next) = read_cstr(self.buf, self.pos)?;
        self.pos = next;
        Ok(s)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let s = self
            .buf
            .get(self.pos..self.pos + len)
            .ok_or_else(|| DbError::Http("truncated pgoutput byte slice".into()))?;
        self.pos += len;
        Ok(s)
    }

    fn read_tuple_data(&mut self) -> Result<Vec<PgTupleCol>> {
        let ncols = self.read_u16()? as usize;
        if ncols > MAX_PG_RELATION_COLUMNS {
            return Err(DbError::PayloadTooLarge(format!(
                "pgoutput tuple column count {ncols} exceeds max {MAX_PG_RELATION_COLUMNS}"
            )));
        }
        let mut cols = Vec::with_capacity(ncols);
        for _ in 0..ncols {
            match self.read_u8()? {
                b'n' => cols.push(PgTupleCol::Null),
                b'u' => cols.push(PgTupleCol::UnchangedToast),
                b't' => {
                    let len = self.read_i32()?;
                    if len < 0 || (len as usize) > MAX_PG_WIRE_FRAME_BYTES {
                        return Err(DbError::PayloadTooLarge(format!(
                            "invalid pgoutput tuple column length {len}"
                        )));
                    }
                    let raw = self.read_bytes(len as usize)?;
                    cols.push(PgTupleCol::Text(
                        String::from_utf8_lossy(raw).into_owned(),
                    ));
                }
                b'b' => {
                    // Binary value (pgoutput v1 only sends text unless binary=true; decode safely as hex)
                    let len = self.read_i32()?;
                    if len < 0 || (len as usize) > MAX_PG_WIRE_FRAME_BYTES {
                        return Err(DbError::PayloadTooLarge(format!(
                            "invalid pgoutput binary column length {len}"
                        )));
                    }
                    let raw = self.read_bytes(len as usize)?;
                    cols.push(PgTupleCol::Text(format!("\\x{}", hex_lower(raw))));
                }
                other => {
                    return Err(DbError::Http(format!(
                        "unknown pgoutput tuple column kind 0x{other:02x}"
                    )));
                }
            }
        }
        Ok(cols)
    }
}

/// Decode a single `pgoutput` v1–v4 binary message payload outside a streaming block.
pub fn decode_pgoutput(payload: &[u8]) -> Result<PgOutputMessage> {
    decode_pgoutput_in_stream(payload, false).map(|(_, msg)| msg)
}

/// Decode a single `pgoutput` v1–v4 binary message payload, honoring PostgreSQL's `in_stream`
/// 4-byte `subxid` prefix inside `'S'` (`StreamStart`) .. `'E'` (`StreamStop`) blocks.
///
/// Returns `(stream_subxid, message)`.
pub fn decode_pgoutput_in_stream(
    payload: &[u8],
    in_stream: bool,
) -> Result<(Option<u32>, PgOutputMessage)> {
    let mut r = PgBinReader::new(payload);
    let tag = r.read_u8()?;
    match tag {
        b'B' => Ok((
            None,
            PgOutputMessage::Begin {
                final_lsn: r.read_u64()?,
                commit_ts_pg_us: r.read_i64()?,
                xid: r.read_u32()?,
            },
        )),
        b'C' => Ok((
            None,
            PgOutputMessage::Commit {
                flags: r.read_u8()?,
                commit_lsn: r.read_u64()?,
                end_lsn: r.read_u64()?,
                commit_ts_pg_us: r.read_i64()?,
            },
        )),
        b'S' => {
            let xid = r.read_u32()?;
            let first_segment = r.read_u8()? != 0;
            Ok((
                Some(xid),
                PgOutputMessage::StreamStart { xid, first_segment },
            ))
        }
        b'E' => Ok((None, PgOutputMessage::StreamStop)),
        b'c' => {
            let xid = r.read_u32()?;
            let flags = r.read_u8()?;
            let commit_lsn = r.read_u64()?;
            let end_lsn = r.read_u64()?;
            let commit_ts_pg_us = r.read_i64()?;
            Ok((
                Some(xid),
                PgOutputMessage::StreamCommit {
                    xid,
                    flags,
                    commit_lsn,
                    end_lsn,
                    commit_ts_pg_us,
                },
            ))
        }
        b'A' => {
            let xid = r.read_u32()?;
            let subxid = r.read_u32()?;
            let (abort_lsn, abort_ts_pg_us) = if r.buf.len().saturating_sub(r.pos) >= 16 {
                (Some(r.read_u64()?), Some(r.read_i64()?))
            } else {
                (None, None)
            };
            Ok((
                Some(subxid),
                PgOutputMessage::StreamAbort {
                    xid,
                    subxid,
                    abort_lsn,
                    abort_ts_pg_us,
                },
            ))
        }
        b'b' => {
            let prepare_lsn = r.read_u64()?;
            let end_lsn = r.read_u64()?;
            let prepare_ts_pg_us = r.read_i64()?;
            let xid = r.read_u32()?;
            let gid = r.read_cstr()?;
            Ok((
                Some(xid),
                PgOutputMessage::BeginPrepare {
                    prepare_lsn,
                    end_lsn,
                    prepare_ts_pg_us,
                    xid,
                    gid,
                },
            ))
        }
        b'P' => {
            let flags = r.read_u8()?;
            let prepare_lsn = r.read_u64()?;
            let end_lsn = r.read_u64()?;
            let prepare_ts_pg_us = r.read_i64()?;
            let xid = r.read_u32()?;
            let gid = r.read_cstr()?;
            Ok((
                Some(xid),
                PgOutputMessage::Prepare {
                    flags,
                    prepare_lsn,
                    end_lsn,
                    prepare_ts_pg_us,
                    xid,
                    gid,
                },
            ))
        }
        b'K' => {
            let flags = r.read_u8()?;
            let commit_lsn = r.read_u64()?;
            let end_lsn = r.read_u64()?;
            let commit_ts_pg_us = r.read_i64()?;
            let xid = r.read_u32()?;
            let gid = r.read_cstr()?;
            Ok((
                Some(xid),
                PgOutputMessage::CommitPrepared {
                    flags,
                    commit_lsn,
                    end_lsn,
                    commit_ts_pg_us,
                    xid,
                    gid,
                },
            ))
        }
        b'r' => {
            let flags = r.read_u8()?;
            let prepare_end_lsn = r.read_u64()?;
            let rollback_end_lsn = r.read_u64()?;
            let prepare_ts_pg_us = r.read_i64()?;
            let rollback_ts_pg_us = r.read_i64()?;
            let xid = r.read_u32()?;
            let gid = r.read_cstr()?;
            Ok((
                Some(xid),
                PgOutputMessage::RollbackPrepared {
                    flags,
                    prepare_end_lsn,
                    rollback_end_lsn,
                    prepare_ts_pg_us,
                    rollback_ts_pg_us,
                    xid,
                    gid,
                },
            ))
        }
        b'p' => {
            let flags = r.read_u8()?;
            let prepare_lsn = r.read_u64()?;
            let end_lsn = r.read_u64()?;
            let prepare_ts_pg_us = r.read_i64()?;
            let xid = r.read_u32()?;
            let gid = r.read_cstr()?;
            Ok((
                Some(xid),
                PgOutputMessage::StreamPrepare {
                    flags,
                    prepare_lsn,
                    end_lsn,
                    prepare_ts_pg_us,
                    xid,
                    gid,
                },
            ))
        }
        b'R' => {
            let subxid = if in_stream { Some(r.read_u32()?) } else { None };
            let rel_id = r.read_u32()?;
            let namespace = r.read_cstr()?;
            let name = r.read_cstr()?;
            let replica_identity = r.read_u8()?;
            let ncols = r.read_u16()? as usize;
            if ncols > MAX_PG_RELATION_COLUMNS {
                return Err(DbError::PayloadTooLarge(format!(
                    "pgoutput relation '{namespace}.{name}' column count {ncols} exceeds max"
                )));
            }
            let mut columns = Vec::with_capacity(ncols);
            for _ in 0..ncols {
                let flags = r.read_u8()?;
                let col_name = r.read_cstr()?;
                let type_oid = r.read_u32()?;
                let type_mod = r.read_i32()?;
                columns.push(PgRelationColumn {
                    is_key: (flags & 1) != 0,
                    name: col_name,
                    type_oid,
                    type_mod,
                });
            }
            Ok((
                subxid,
                PgOutputMessage::Relation(PgRelation {
                    rel_id,
                    namespace,
                    name,
                    replica_identity,
                    columns,
                }),
            ))
        }
        b'I' => {
            let subxid = if in_stream { Some(r.read_u32()?) } else { None };
            let rel_id = r.read_u32()?;
            let sub = r.read_u8()?;
            if sub != b'N' {
                return Err(DbError::Http(format!(
                    "expected 'N' tuple marker in pgoutput Insert, got 0x{sub:02x}"
                )));
            }
            let tuple = r.read_tuple_data()?;
            Ok((subxid, PgOutputMessage::Insert { rel_id, tuple }))
        }
        b'U' => {
            let subxid = if in_stream { Some(r.read_u32()?) } else { None };
            let rel_id = r.read_u32()?;
            let mut sub = r.read_u8()?;
            let old_tuple = if sub == b'K' || sub == b'O' {
                let is_full = sub == b'O';
                let old = r.read_tuple_data()?;
                sub = r.read_u8()?;
                Some((is_full, old))
            } else {
                None
            };
            if sub != b'N' {
                return Err(DbError::Http(format!(
                    "expected 'N' tuple marker in pgoutput Update, got 0x{sub:02x}"
                )));
            }
            let new_tuple = r.read_tuple_data()?;
            Ok((
                subxid,
                PgOutputMessage::Update {
                    rel_id,
                    old_tuple,
                    new_tuple,
                },
            ))
        }
        b'D' => {
            let subxid = if in_stream { Some(r.read_u32()?) } else { None };
            let rel_id = r.read_u32()?;
            let sub = r.read_u8()?;
            if sub != b'K' && sub != b'O' {
                return Err(DbError::Http(format!(
                    "expected 'K' or 'O' tuple marker in pgoutput Delete, got 0x{sub:02x}"
                )));
            }
            let old_tuple = r.read_tuple_data()?;
            Ok((
                subxid,
                PgOutputMessage::Delete {
                    rel_id,
                    is_full_old_tuple: sub == b'O',
                    old_tuple,
                },
            ))
        }
        b'T' => {
            let subxid = if in_stream { Some(r.read_u32()?) } else { None };
            let num_rels = r.read_u32()? as usize;
            if num_rels > 4096 {
                return Err(DbError::PayloadTooLarge(format!(
                    "pgoutput Truncate relation count {num_rels} exceeds cap"
                )));
            }
            let options = r.read_u8()?;
            let mut rel_ids = Vec::with_capacity(num_rels);
            for _ in 0..num_rels {
                rel_ids.push(r.read_u32()?);
            }
            Ok((subxid, PgOutputMessage::Truncate { options, rel_ids }))
        }
        b'O' => Ok((
            None,
            PgOutputMessage::Origin {
                lsn: r.read_u64()?,
                name: r.read_cstr()?,
            },
        )),
        b'Y' => {
            let subxid = if in_stream { Some(r.read_u32()?) } else { None };
            Ok((
                subxid,
                PgOutputMessage::Type {
                    type_oid: r.read_u32()?,
                    namespace: r.read_cstr()?,
                    name: r.read_cstr()?,
                },
            ))
        }
        b'M' => {
            let subxid = if in_stream { Some(r.read_u32()?) } else { None };
            let flags = r.read_u8()?;
            let lsn = r.read_u64()?;
            let prefix = r.read_cstr()?;
            let len = r.read_u32()? as usize;
            if len > MAX_PG_WIRE_FRAME_BYTES {
                return Err(DbError::PayloadTooLarge("pgoutput Message too large".into()));
            }
            let content = r.read_bytes(len)?.to_vec();
            Ok((
                subxid,
                PgOutputMessage::Message {
                    flags,
                    lsn,
                    prefix,
                    content,
                },
            ))
        }
        other => Err(DbError::Http(format!(
            "unsupported pgoutput message tag '{}' (0x{other:02x})",
            other as char
        ))),
    }
}

/// Map a PostgreSQL `pg_type.oid` to a TrajectDB / ClickHouse custom-table column type.
pub fn pg_oid_to_trajectdb_type(oid: u32, nullable: bool) -> String {
    let base = match oid {
        16 => "Bool",                      // bool
        21 | 23 | 20 | 26 => "Int64",      // int2, int4, int8, oid
        700 | 701 => "Float64",            // float4, float8
        1700 => "String",                  // numeric (lossless exact arbitrary-precision decimal string)
        2950 => "String",                  // uuid (stored losslessly as canonical UUID string)
        1082 | 1114 | 1184 => "String",    // date, timestamp, timestamptz (ISO-8601 UTC text)
        114 | 3802 => "String",            // json, jsonb
        1000 | 1005 | 1007 | 1016 | 1009 | 1015 | 1021 | 1022 | 2951 => "String", // PG arrays stored verbatim as PostgreSQL array literal strings (e.g. `{1,2,3}`), NOT JSON strings
        _ => "String",                     // text, varchar, bpchar, bytea, enum, custom domain
    };
    if nullable {
        format!("Nullable({base})")
    } else {
        base.to_string()
    }
}

/// Convert a PostgreSQL text-format column value into a typed TrajectDB [`JsonValue`].
pub fn pg_text_value_to_json(oid: u32, text: &str) -> JsonValue {
    match oid {
        16 => match text {
            "t" | "true" | "TRUE" | "1" | "y" | "yes" => JsonValue::Bool(true),
            "f" | "false" | "FALSE" | "0" | "n" | "no" => JsonValue::Bool(false),
            _ => JsonValue::String(text.to_string()),
        },
        21 | 23 | 20 | 26 => match text.parse::<i64>() {
            Ok(v) => JsonValue::Int(v),
            Err(_) => JsonValue::String(text.to_string()),
        },
        700 | 701 => match text.parse::<f64>() {
            Ok(v) if v.is_finite() => JsonValue::Float(v),
            _ => JsonValue::String(text.to_string()),
        },
        _ => JsonValue::String(text.to_string()),
    }
}

/// Decode one PostgreSQL `COPY ... TO STDOUT (FORMAT text)` tab-delimited row.
///
/// Handles `\N` -> `None`, `\b`, `\f`, `\n`, `\r`, `\t`, `\v`, `\\`, `\ooo` octal, and `\xhh` hex.
pub fn parse_pg_copy_text_row(line: &[u8]) -> Result<Vec<Option<String>>> {
    let mut fields = Vec::new();
    for raw_field in line.split(|&b| b == b'\t') {
        if raw_field == b"\\N" {
            fields.push(None);
            continue;
        }
        let mut out = Vec::with_capacity(raw_field.len());
        let mut i = 0;
        while i < raw_field.len() {
            if raw_field[i] == b'\\' && i + 1 < raw_field.len() {
                i += 1;
                match raw_field[i] {
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'v' => out.push(0x0b),
                    b'\\' => out.push(b'\\'),
                    b'x' => {
                        let mut val = 0u8;
                        let mut digits = 0;
                        while digits < 2 && i + 1 < raw_field.len() {
                            if let Some(d) = (raw_field[i + 1] as char).to_digit(16) {
                                val = (val << 4) | (d as u8);
                                i += 1;
                                digits += 1;
                            } else {
                                break;
                            }
                        }
                        if digits > 0 {
                            out.push(val);
                        } else {
                            out.push(b'x');
                        }
                    }
                    c if (b'0'..=b'7').contains(&c) => {
                        let mut val = (c - b'0') as u16;
                        let mut digits = 1;
                        while digits < 3 && i + 1 < raw_field.len() {
                            let next = raw_field[i + 1];
                            if (b'0'..=b'7').contains(&next) {
                                val = (val << 3) | ((next - b'0') as u16);
                                i += 1;
                                digits += 1;
                            } else {
                                break;
                            }
                        }
                        out.push((val & 0xff) as u8);
                    }
                    other => out.push(other),
                }
                i += 1;
            } else {
                out.push(raw_field[i]);
                i += 1;
            }
        }
        fields.push(Some(String::from_utf8_lossy(&out).into_owned()));
    }
    Ok(fields)
}

/// Convert PostgreSQL microseconds-since-2000 timestamp into Unix milliseconds.
pub fn pg_ts_us_to_unix_ms(pg_ts_us: i64) -> i64 {
    pg_ts_us.saturating_add(PG_EPOCH_UNIX_MICROS) / 1000
}

fn format_unix_ms_iso(ms: i64) -> String {
    // Simple lossless RFC3339-like or integer ms representation; using integer seconds + millis UTC
    let secs = ms.div_euclid(1000);
    let rem_ms = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let h = sec_of_day / 3600;
    let m = (sec_of_day % 3600) / 60;
    let s = sec_of_day % 60;
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02}.{rem_ms:03}")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil-from-days algorithm (exact proleptic Gregorian)
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

// ============================================================================
// Durable KMS-Encrypted Checkpoint Store (`PGCD01`)
// ============================================================================

/// Persisted schema metadata for one mirrored PostgreSQL table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgMirroredTableMeta {
    pub schema: String,
    pub pg_table: String,
    pub target_table: String,
    pub pk_columns: Vec<String>,
    /// Ordered `(col_name, type_oid, nullable)` list currently created on TrajectDB.
    pub columns: Vec<(String, u32, bool)>,
    pub snapshot_completed: bool,
    pub snapshot_rows: u64,
}

impl PgMirroredTableMeta {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".into(), JsonValue::String(self.schema.clone()));
        m.insert("pg_table".into(), JsonValue::String(self.pg_table.clone()));
        m.insert(
            "target_table".into(),
            JsonValue::String(self.target_table.clone()),
        );
        m.insert(
            "pk_columns".into(),
            JsonValue::Array(
                self.pk_columns
                    .iter()
                    .map(|c| JsonValue::String(c.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "columns".into(),
            JsonValue::Array(
                self.columns
                    .iter()
                    .map(|(name, oid, nullable)| {
                        let mut cm = BTreeMap::new();
                        cm.insert("name".into(), JsonValue::String(name.clone()));
                        cm.insert("oid".into(), JsonValue::Int(*oid as i64));
                        cm.insert("nullable".into(), JsonValue::Bool(*nullable));
                        JsonValue::Object(cm)
                    })
                    .collect(),
            ),
        );
        m.insert(
            "snapshot_completed".into(),
            JsonValue::Bool(self.snapshot_completed),
        );
        m.insert(
            "snapshot_rows".into(),
            JsonValue::Int(self.snapshot_rows as i64),
        );
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let schema = v
            .get("schema")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("checkpoint table meta missing schema".into()))?
            .to_string();
        let pg_table = v
            .get("pg_table")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("checkpoint table meta missing pg_table".into()))?
            .to_string();
        let target_table = v
            .get("target_table")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                DbError::Corruption("checkpoint table meta missing target_table".into())
            })?
            .to_string();
        let pk_columns = v
            .get("pk_columns")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let columns = v
            .get("columns")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| {
                        let name = c.get("name")?.as_str()?.to_string();
                        let oid = c.get("oid")?.as_i64()? as u32;
                        let nullable = c.get("nullable").and_then(|b| b.as_bool()).unwrap_or(true);
                        Some((name, oid, nullable))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let snapshot_completed = v
            .get("snapshot_completed")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let snapshot_rows = v
            .get("snapshot_rows")
            .and_then(|x| x.as_i64())
            .unwrap_or(0)
            .max(0) as u64;
        Ok(Self {
            schema,
            pg_table,
            target_table,
            pk_columns,
            columns,
            snapshot_completed,
            snapshot_rows,
        })
    }
}

/// MVCC transaction visibility snapshot captured inside a late-table `REPEATABLE READ` backfill
/// (`txid_current_snapshot()` + current WAL LSN) so WAL replay skips pre-snapshot operations on
/// that table that are already reflected in the COPY snapshot (`TRA-6`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgBackfillSnapshot {
    pub xmin: u32,
    pub xmax: u32,
    pub xip: Vec<u32>,
    pub wal_lsn: u64,
}

impl PgBackfillSnapshot {
    /// Parse PostgreSQL `txid_current_snapshot()` text `"xmin:xmax:xip_list"`.
    pub fn parse(snapshot_text: &str, wal_lsn: u64) -> Option<Self> {
        let mut parts = snapshot_text.trim().split(':');
        let xmin = parts.next()?.parse::<u64>().ok()? as u32;
        let xmax = parts.next()?.parse::<u64>().ok()? as u32;
        let xip_str = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let mut xip = Vec::new();
        if !xip_str.is_empty() {
            for tok in xip_str.split(',') {
                let id = tok.trim().parse::<u64>().ok()? as u32;
                xip.push(id);
            }
        }
        Some(Self {
            xmin,
            xmax,
            xip,
            wal_lsn,
        })
    }

    /// Returns `true` iff top-level transaction `xid` was already committed and visible in this
    /// MVCC snapshot (PostgreSQL modular 32-bit `TransactionIdPrecedes` semantics).
    pub fn sees_xid(&self, xid: u32) -> bool {
        if xid < 3 {
            return false;
        }
        let precedes = |a: u32, b: u32| -> bool { (a.wrapping_sub(b) as i32) < 0 };
        if !precedes(xid, self.xmax) {
            return false;
        }
        if precedes(xid, self.xmin) {
            return true;
        }
        !self.xip.contains(&xid)
    }

    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("xmin".into(), JsonValue::Int(self.xmin as i64));
        m.insert("xmax".into(), JsonValue::Int(self.xmax as i64));
        m.insert(
            "xip".into(),
            JsonValue::Array(self.xip.iter().map(|&x| JsonValue::Int(x as i64)).collect()),
        );
        m.insert(
            "wal_lsn".into(),
            JsonValue::String(format_pg_lsn(self.wal_lsn)),
        );
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let xmin = v
            .get("xmin")
            .and_then(|x| x.as_i64())
            .ok_or_else(|| DbError::Corruption("checkpoint backfill_snapshot missing xmin".into()))?
            as u32;
        let xmax = v
            .get("xmax")
            .and_then(|x| x.as_i64())
            .ok_or_else(|| DbError::Corruption("checkpoint backfill_snapshot missing xmax".into()))?
            as u32;
        let xip = v
            .get("xip")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_i64().map(|n| n as u32))
                    .collect()
            })
            .unwrap_or_default();
        let wal_lsn = v
            .get("wal_lsn")
            .and_then(|x| x.as_str())
            .map(parse_pg_lsn)
            .transpose()?
            .unwrap_or(0);
        Ok(Self {
            xmin,
            xmax,
            xip,
            wal_lsn,
        })
    }
}

/// Crash-safe durable checkpoint persisted atomically BEFORE advancing PostgreSQL `flush_lsn`.
/// Per-table column DDL identity metadata persisted in `PGCD01` checkpoints so type-modifier
/// changes, dropped/retired columns, and column identity (`attnum`) survive restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgTableColumnDdlState {
    /// Column name -> PostgreSQL `atttypmod` at last known schema.
    pub type_mods: BTreeMap<String, i32>,
    /// Column name -> PostgreSQL `attnum` from `pg_attribute` at last known schema.
    pub attnums: BTreeMap<String, i16>,
    /// Persisted dropped/retired column names -> previous PostgreSQL type OID.
    pub retired_columns: BTreeMap<String, u32>,
    /// Historical pre-rename column name -> current target column name so crash/replay of a
    /// pre-rename `Relation` message translates tuples instead of dropping the renamed column.
    pub rename_aliases: BTreeMap<String, String>,
}

impl PgTableColumnDdlState {
    fn is_empty(&self) -> bool {
        self.type_mods.is_empty()
            && self.attnums.is_empty()
            && self.retired_columns.is_empty()
            && self.rename_aliases.is_empty()
    }

    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        if !self.type_mods.is_empty() {
            let mut tm = BTreeMap::new();
            for (k, v) in &self.type_mods {
                tm.insert(k.clone(), JsonValue::Int(*v as i64));
            }
            m.insert("type_mods".into(), JsonValue::Object(tm));
        }
        if !self.attnums.is_empty() {
            let mut an = BTreeMap::new();
            for (k, v) in &self.attnums {
                an.insert(k.clone(), JsonValue::Int(*v as i64));
            }
            m.insert("attnums".into(), JsonValue::Object(an));
        }
        if !self.retired_columns.is_empty() {
            let mut rc = BTreeMap::new();
            for (k, v) in &self.retired_columns {
                rc.insert(k.clone(), JsonValue::Int(*v as i64));
            }
            m.insert("retired_columns".into(), JsonValue::Object(rc));
        }
        if !self.rename_aliases.is_empty() {
            let mut ra = BTreeMap::new();
            for (k, v) in &self.rename_aliases {
                ra.insert(k.clone(), JsonValue::String(v.clone()));
            }
            m.insert("rename_aliases".into(), JsonValue::Object(ra));
        }
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Self {
        let mut out = Self::default();
        if let Some(obj) = v.get("type_mods").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(i) = val.as_i64() {
                    out.type_mods.insert(k.clone(), i as i32);
                }
            }
        }
        if let Some(obj) = v.get("attnums").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(i) = val.as_i64() {
                    out.attnums.insert(k.clone(), i as i16);
                }
            }
        }
        if let Some(obj) = v.get("retired_columns").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(i) = val.as_i64() {
                    out.retired_columns.insert(k.clone(), i.max(0) as u32);
                }
            }
        }
        if let Some(obj) = v.get("rename_aliases").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(s) = val.as_str() {
                    out.rename_aliases.insert(k.clone(), s.to_string());
                }
            }
        }
        out
    }
}

/// Binary-coercible PostgreSQL column type changes that PostgreSQL applies in-place without
/// rewriting table rows (safe to track without a re-snapshot).
fn is_binary_coercible_pg_type_change(
    prev_oid: u32,
    prev_type_mod: Option<i32>,
    new_oid: u32,
    new_type_mod: i32,
) -> bool {
    // varchar(N) -> text (unconstrained)
    if prev_oid == 1043 && new_oid == 25 && new_type_mod == -1 {
        return true;
    }
    // varchar(N) -> varchar(M) where M is unconstrained (-1) or M >= N
    if prev_oid == 1043 && new_oid == 1043 {
        if new_type_mod == -1 {
            return true;
        }
        if let Some(prev_tm) = prev_type_mod
            && prev_tm > 0
            && new_type_mod >= prev_tm
        {
            return true;
        }
    }
    false
}

/// Prefix of the `PgMirrorCheckpoint::pub_membership_ids` token kept for a source pruned on a
/// warm restart while another tracked source shared its destination; the rest of the token is
/// that destination table (`TRA-6`).
const PG_PRUNED_SHARED_TARGET_PREFIX: &str = "__pruned_shared__:";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgMirrorCheckpoint {
    pub slot_name: String,
    pub publication_name: String,
    pub system_id: String,
    pub timeline_id: u32,
    pub snapshot_complete: bool,
    pub snapshot_consistent_lsn: u64,
    pub confirmed_flush_lsn: u64,
    /// Highest `end_lsn` of ordinary commits durably applied to the sink (may exceed
    /// `confirmed_flush_lsn` while a 2PC `PREPARE` pins `confirmed_flush_lsn`), used on restart
    /// to skip already-applied non-streamed commits during 2PC replay (`TRA-5`).
    pub applied_end_lsn: u64,
    pub last_commit_ts_ms: i64,
    pub tx_committed_total: u64,
    pub rows_applied_total: u64,
    /// Keyed by `"schema.table"`.
    pub tables: BTreeMap<String, PgMirroredTableMeta>,
    /// Per-table MVCC visibility snapshots for late-added tables backfilled after initial bootstrap.
    pub backfill_snapshots: BTreeMap<String, PgBackfillSnapshot>,
    /// Per-table PostgreSQL publication membership tokens (`pub_oid:rel_oid:entry_oid`) keyed by
    /// `"schema.table"`, used to detect table removal + re-addition (`TRA-248`). A source pruned
    /// from `tables` on a warm restart while it shared its destination with another tracked source
    /// keeps a `__pruned_shared__:<target_table>` token here instead, so a later re-copy into that
    /// destination fails closed (`TRA-6`).
    pub pub_membership_ids: BTreeMap<String, String>,
    /// Per-table column DDL identity state (`type_mods`, `attnums`, `retired_columns`).
    pub table_column_ddl: BTreeMap<String, PgTableColumnDdlState>,
    /// Pre-reset column lists keyed by `"schema.table"` for non-shared destinations whose
    /// mid-snapshot crash reset cleared `tables` before dropped-column reconciliation finished in
    /// `run_initial_snapshot`. Persisted across crashes and retries until every table's
    /// `DROP COLUMN IF EXISTS` cleanup succeeds.
    pub pending_drop_reconcile: BTreeMap<String, Vec<String>>,
}

impl PgMirrorCheckpoint {
    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert("slot_name".into(), JsonValue::String(self.slot_name.clone()));
        m.insert(
            "publication_name".into(),
            JsonValue::String(self.publication_name.clone()),
        );
        m.insert("system_id".into(), JsonValue::String(self.system_id.clone()));
        m.insert(
            "timeline_id".into(),
            JsonValue::Int(self.timeline_id as i64),
        );
        m.insert(
            "snapshot_complete".into(),
            JsonValue::Bool(self.snapshot_complete),
        );
        m.insert(
            "snapshot_consistent_lsn".into(),
            JsonValue::String(format_pg_lsn(self.snapshot_consistent_lsn)),
        );
        m.insert(
            "confirmed_flush_lsn".into(),
            JsonValue::String(format_pg_lsn(self.confirmed_flush_lsn)),
        );
        if self.applied_end_lsn > 0 {
            m.insert(
                "applied_end_lsn".into(),
                JsonValue::String(format_pg_lsn(self.applied_end_lsn)),
            );
        }
        m.insert(
            "last_commit_ts_ms".into(),
            JsonValue::Int(self.last_commit_ts_ms),
        );
        m.insert(
            "tx_committed_total".into(),
            JsonValue::Int(self.tx_committed_total as i64),
        );
        m.insert(
            "rows_applied_total".into(),
            JsonValue::Int(self.rows_applied_total as i64),
        );
        let mut tbls = BTreeMap::new();
        for (k, v) in &self.tables {
            tbls.insert(k.clone(), v.to_json());
        }
        m.insert("tables".into(), JsonValue::Object(tbls));
        if !self.backfill_snapshots.is_empty() {
            let mut snaps = BTreeMap::new();
            for (k, v) in &self.backfill_snapshots {
                snaps.insert(k.clone(), v.to_json());
            }
            m.insert("backfill_snapshots".into(), JsonValue::Object(snaps));
        }
        if !self.pub_membership_ids.is_empty() {
            let mut mids = BTreeMap::new();
            for (k, v) in &self.pub_membership_ids {
                mids.insert(k.clone(), JsonValue::String(v.clone()));
            }
            m.insert("pub_membership_ids".into(), JsonValue::Object(mids));
        }
        if !self.table_column_ddl.is_empty() {
            let mut ddl_map = BTreeMap::new();
            for (k, v) in &self.table_column_ddl {
                if !v.is_empty() {
                    ddl_map.insert(k.clone(), v.to_json());
                }
            }
            if !ddl_map.is_empty() {
                m.insert("table_column_ddl".into(), JsonValue::Object(ddl_map));
            }
        }
        if !self.pending_drop_reconcile.is_empty() {
            let mut pending = BTreeMap::new();
            for (k, cols) in &self.pending_drop_reconcile {
                if !cols.is_empty() {
                    pending.insert(
                        k.clone(),
                        JsonValue::Array(cols.iter().cloned().map(JsonValue::String).collect()),
                    );
                }
            }
            if !pending.is_empty() {
                m.insert("pending_drop_reconcile".into(), JsonValue::Object(pending));
            }
        }
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| DbError::Corruption("non-UTF-8 PG CDC checkpoint JSON".into()))?;
        let v = json::parse(text)?;
        let slot_name = v
            .get("slot_name")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string();
        let publication_name = v
            .get("publication_name")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string();
        let system_id = v
            .get("system_id")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string();
        let timeline_id = v
            .get("timeline_id")
            .and_then(|x| x.as_i64())
            .unwrap_or(0)
            .max(0) as u32;
        let snapshot_complete = v
            .get("snapshot_complete")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let snapshot_consistent_lsn = v
            .get("snapshot_consistent_lsn")
            .and_then(|x| x.as_str())
            .map(parse_pg_lsn)
            .transpose()?
            .unwrap_or(0);
        let confirmed_flush_lsn = v
            .get("confirmed_flush_lsn")
            .and_then(|x| x.as_str())
            .map(parse_pg_lsn)
            .transpose()?
            .unwrap_or(0);
        let applied_end_lsn = v
            .get("applied_end_lsn")
            .and_then(|x| x.as_str())
            .map(parse_pg_lsn)
            .transpose()?
            .unwrap_or(0);
        let last_commit_ts_ms = v
            .get("last_commit_ts_ms")
            .and_then(|x| x.as_i64())
            .unwrap_or(0);
        let tx_committed_total = v
            .get("tx_committed_total")
            .and_then(|x| x.as_i64())
            .unwrap_or(0)
            .max(0) as u64;
        let rows_applied_total = v
            .get("rows_applied_total")
            .and_then(|x| x.as_i64())
            .unwrap_or(0)
            .max(0) as u64;
        let mut tables = BTreeMap::new();
        if let Some(obj) = v.get("tables").and_then(|x| x.as_object()) {
            for (k, tv) in obj {
                tables.insert(k.clone(), PgMirroredTableMeta::from_json(tv)?);
            }
        }
        let mut backfill_snapshots = BTreeMap::new();
        if let Some(obj) = v.get("backfill_snapshots").and_then(|x| x.as_object()) {
            for (k, sv) in obj {
                backfill_snapshots.insert(k.clone(), PgBackfillSnapshot::from_json(sv)?);
            }
        }
        let mut pub_membership_ids = BTreeMap::new();
        if let Some(obj) = v.get("pub_membership_ids").and_then(|x| x.as_object()) {
            for (k, mv) in obj {
                if let Some(s) = mv.as_str() {
                    pub_membership_ids.insert(k.clone(), s.to_string());
                }
            }
        }
        let mut table_column_ddl = BTreeMap::new();
        if let Some(obj) = v.get("table_column_ddl").and_then(|x| x.as_object()) {
            for (k, dv) in obj {
                table_column_ddl.insert(k.clone(), PgTableColumnDdlState::from_json(dv));
            }
        }
        let mut pending_drop_reconcile = BTreeMap::new();
        if let Some(obj) = v.get("pending_drop_reconcile").and_then(|x| x.as_object()) {
            for (k, arr) in obj {
                if let Some(items) = arr.as_array() {
                    let cols: Vec<String> = items
                        .iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect();
                    if !cols.is_empty() {
                        pending_drop_reconcile.insert(k.clone(), cols);
                    }
                }
            }
        }
        Ok(Self {
            slot_name,
            publication_name,
            system_id,
            timeline_id,
            snapshot_complete,
            snapshot_consistent_lsn,
            confirmed_flush_lsn,
            applied_end_lsn,
            last_commit_ts_ms,
            tx_committed_total,
            rows_applied_total,
            tables,
            backfill_snapshots,
            pub_membership_ids,
            table_column_ddl,
            pending_drop_reconcile,
        })
    }

    /// Persist atomically with `0600` + fsync + optional KMS encryption (and optional GCS/S3 mirror).
    pub fn save(
        &self,
        path: &Path,
        key_ring: Option<&KeyRing>,
        remote: Option<&(Arc<dyn ObjectStore>, String)>,
    ) -> Result<()> {
        let payload = self.to_json_bytes();
        save_sealed_envelope(
            path,
            PG_CDC_CHECKPOINT_MAGIC,
            PG_CDC_CHECKPOINT_AAD,
            &payload,
            key_ring,
            false,
        )?;
        if let Some((store, key)) = remote {
            let sealed = std::fs::read(path)?;
            store.put(key, &sealed)?;
        }
        Ok(())
    }

    /// Load durable checkpoint from local disk (falling back to Object Store if local is absent).
    pub fn load(
        path: &Path,
        key_ring: Option<&KeyRing>,
        remote: Option<&(Arc<dyn ObjectStore>, String)>,
    ) -> Result<Option<Self>> {
        if path.try_exists()? {
            let payload = load_sealed_envelope(
                path,
                PG_CDC_CHECKPOINT_MAGIC,
                PG_CDC_CHECKPOINT_AAD,
                key_ring,
                MAX_STREAMING_STATE_FILE_BYTES,
            )?;
            return Ok(Some(Self::from_json_bytes(&payload)?));
        }
        if let Some((store, key)) = remote {
            match store.get(key) {
                Ok(raw) => {
                    // Hydrate local file atomically, then verify & decrypt via standard sealed envelope loader.
                    crate::streaming::write_atomic_0600(path, &raw)?;
                    let payload = load_sealed_envelope(
                        path,
                        PG_CDC_CHECKPOINT_MAGIC,
                        PG_CDC_CHECKPOINT_AAD,
                        key_ring,
                        MAX_STREAMING_STATE_FILE_BYTES,
                    )?;
                    return Ok(Some(Self::from_json_bytes(&payload)?));
                }
                Err(DbError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    /// Fetch and verify only the Object Store copy of the checkpoint. Never reads or writes the
    /// local file. Returns `Ok(None)` when the object does not exist; any other GET, size,
    /// integrity, or decryption error is returned to the caller.
    fn load_remote_only(
        key_ring: Option<&KeyRing>,
        remote: &(Arc<dyn ObjectStore>, String),
    ) -> Result<Option<Self>> {
        let (store, key) = remote;
        let raw = match store.get(key) {
            Ok(raw) => raw,
            Err(DbError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if raw.len() > MAX_STREAMING_STATE_FILE_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "remote checkpoint object '{key}' ({} bytes) exceeds max allowed {} bytes",
                raw.len(),
                MAX_STREAMING_STATE_FILE_BYTES
            )));
        }
        let payload = crate::streaming::decode_sealed_envelope(
            &raw,
            PG_CDC_CHECKPOINT_MAGIC,
            PG_CDC_CHECKPOINT_AAD,
            key_ring,
        )?;
        Ok(Some(Self::from_json_bytes(&payload)?))
    }
}

// ============================================================================
// Pluggable TrajectDB Sinks (`LocalTrajectDbSink` + `RemoteHttpTrajectDbSink`)
// ============================================================================

/// Destination sink interface for writing mirrored PostgreSQL tables into TrajectDB.
pub trait PgCdcSink: Send + Sync {
    /// Execute a DDL statement (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ADD COLUMN`, `TRUNCATE`).
    fn execute_ddl(&self, sql: &str) -> Result<()>;

    /// Insert a batch of typed rows into `target_table` (must be durably accepted before returning `Ok`).
    fn insert_rows(&self, target_table: &str, rows: Vec<CustomRow>, idempotency_key: &str)
        -> Result<usize>;

    /// Fetch the latest existing row matching `pk_filters` (used strictly to hydrate `'u'`
    /// unchanged TOAST columns on `UPDATE` so large TOAST values are never overwritten with NULL).
    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> Result<Option<CustomRow>>;

    /// Query live non-deleted row count for reconciliation (`SELECT COUNT(*) ... FINAL`).
    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> Result<u64>;

    /// Query all live non-deleted rows (selected columns) for cryptographic deep parity verification
    /// & Merkle drift bisection (`SELECT col1, col2, ... FROM target_table FINAL WHERE del = 0`).
    fn fetch_live_rows_for_parity(
        &self,
        target_table: &str,
        columns: &[String],
        is_deleted_col: &str,
    ) -> Result<Vec<CustomRow>> {
        let _ = (target_table, columns, is_deleted_col);
        Err(DbError::InvalidArgument(
            "this PgCdcSink implementation does not support deep row-level parity scans".into(),
        ))
    }

    /// Highest `version_col` value among the rows stored in `target_table` with a version in
    /// `(above, at_most]`, counting tombstones and superseded rows, which `FINAL` reads do not
    /// show. `Ok(None)` means no stored row is in that range, or this sink cannot read stored rows
    /// that way; drift repair then relies on its local repair record alone.
    fn max_stored_version_in_range(
        &self,
        target_table: &str,
        version_col: &str,
        above: i64,
        at_most: i64,
    ) -> Result<Option<i64>> {
        let _ = (target_table, version_col, above, at_most);
        Ok(None)
    }
}

/// Parse the `COUNT(*)` cell of a local [`LocalTrajectDbSink`] `count_live_rows` query
/// (`TRA-154`): a missing, non-integer or negative cell is an error, never a silent `0`.
fn local_live_row_count_from_cell(target_table: &str, cell: Option<&JsonValue>) -> Result<u64> {
    let cell = cell.ok_or_else(|| {
        DbError::Storage(format!(
            "local count_live_rows for '{target_table}' returned no count cell"
        ))
    })?;
    let cnt_i64 = cell.as_i64().ok_or_else(|| {
        DbError::Storage(format!(
            "local count_live_rows for '{target_table}' returned non-integer cell: {cell:?}"
        ))
    })?;
    if cnt_i64 < 0 {
        return Err(DbError::Storage(format!(
            "local count_live_rows for '{target_table}' returned negative count: {cnt_i64}"
        )));
    }
    Ok(cnt_i64 as u64)
}

/// Parse the PostgreSQL `COUNT(*)` text cell read by [`PgMirrorRunner::verify_parity`]
/// (`TRA-154`): a missing or unparseable count is an error, never a silent `0`.
fn parse_pg_count_cell(schema: &str, pg_table: &str, raw: Option<&str>) -> Result<u64> {
    let raw_cnt = raw.ok_or_else(|| {
        DbError::Storage(format!(
            "PostgreSQL COUNT(*) for '{schema}.{pg_table}' returned no value"
        ))
    })?;
    raw_cnt.trim().parse::<u64>().map_err(|e| {
        DbError::Storage(format!(
            "PostgreSQL COUNT(*) for '{schema}.{pg_table}' returned unparseable count '{raw_cnt}': {e}"
        ))
    })
}

/// Direct zero-hop sink writing into a local/embedded [`TrajectDb`] instance.
pub struct LocalTrajectDbSink {
    pub db: Arc<TrajectDb>,
}

impl LocalTrajectDbSink {
    #[allow(clippy::too_many_arguments)]
    pub fn new(db: Arc<TrajectDb>) -> Self {
        Self { db }
    }
}

impl PgCdcSink for LocalTrajectDbSink {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        let _ = self.db.query(sql)?;
        Ok(())
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
        // In stateless S3 mode an insert can fail after its rows are written on this node, so
        // the batch key names the write and a replay of the same batch stores it once. The key
        // is scoped by the table and its idempotency generation, which TRUNCATE, DROP and
        // RENAME advance, as the HTTP route scopes its `Idempotency-Key`.
        let scoped = format!(
            "cdc|{target_table}|g{}|{idempotency_key}",
            self.db.table_idempotency_generation(target_table)
        );
        let op_id = self
            .db
            .stateless_custom_insert_op_id(Some(scoped.as_str()), &rows);
        self.db
            .insert_custom_rows_idempotent(target_table, rows, op_id.as_deref())
            .map(|(n, _)| n)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> Result<Option<CustomRow>> {
        if pk_filters.is_empty() {
            return Ok(None);
        }
        validate_pg_ident(target_table, "target_table")?;
        // Fast path: query CustomTableStore directly with pushed-down order_by predicates,
        // avoiding SQL formatting + parser + planner overhead on every TOAST hydration miss.
        let store = self.db.custom_tables();
        if let Some(resolved) = store.resolve_table_name(target_table)
            && let Ok(schema) = store.describe_table(&resolved)
            && let Some(preds) = build_direct_pk_preds(&schema, pk_filters)
        {
            let rows = store.read_rows_filtered_with_final(
                &resolved,
                true,
                &preds,
                None,
                Some(1),
            )?;
            let Some(map) = rows.into_iter().next() else {
                return Ok(None);
            };
            verify_fetched_row_pk(target_table, pk_filters, &map)?;
            return Ok(Some(map));
        }
        let where_clause = build_pk_where_clause(pk_filters, false)?;
        let sql = format!("SELECT * FROM `{target_table}` FINAL WHERE {where_clause} LIMIT 1");
        let res = self.db.query(&sql)?;
        let Some(row_vals) = res.rows.into_iter().next() else {
            return Ok(None);
        };
        let map: CustomRow = res.columns.into_iter().zip(row_vals).collect();
        verify_fetched_row_pk(target_table, pk_filters, &map)?;
        Ok(Some(map))
    }

    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> Result<u64> {
        validate_pg_ident(target_table, "target_table")?;
        validate_pg_ident(is_deleted_col, "is_deleted_col")?;
        let sql = format!(
            "SELECT COUNT(*) AS cnt FROM `{target_table}` FINAL WHERE `{is_deleted_col}` = 0"
        );
        let res = self.db.query(&sql)?;
        local_live_row_count_from_cell(target_table, res.rows.first().and_then(|r| r.first()))
    }

    fn fetch_live_rows_for_parity(
        &self,
        target_table: &str,
        columns: &[String],
        is_deleted_col: &str,
    ) -> Result<Vec<CustomRow>> {
        validate_pg_ident(target_table, "target_table")?;
        validate_pg_ident(is_deleted_col, "is_deleted_col")?;
        if columns.is_empty() {
            return Ok(Vec::new());
        }
        let mut proj = Vec::with_capacity(columns.len());
        for c in columns {
            validate_pg_ident(c, "column")?;
            proj.push(format!("`{c}`"));
        }
        let sql = format!(
            "SELECT {} FROM `{target_table}` FINAL WHERE `{is_deleted_col}` = 0",
            proj.join(", ")
        );
        let res = self.db.query(&sql)?;
        let mut out = Vec::with_capacity(res.rows.len());
        for vals in res.rows {
            let row: CustomRow = res.columns.iter().cloned().zip(vals).collect();
            out.push(row);
        }
        Ok(out)
    }

    fn max_stored_version_in_range(
        &self,
        target_table: &str,
        version_col: &str,
        above: i64,
        at_most: i64,
    ) -> Result<Option<i64>> {
        validate_pg_ident(target_table, "target_table")?;
        validate_pg_ident(version_col, "version_col")?;
        if at_most <= above {
            return Ok(None);
        }
        let store = self.db.custom_tables();
        let table = store
            .resolve_table_name(target_table)
            .unwrap_or_else(|| target_table.to_string());
        let pred = crate::storage::custom_tables::CustomScanPredicate::range(
            version_col,
            Some(JsonValue::Int(above.saturating_add(1))),
            Some(JsonValue::Int(at_most)),
        );
        let cols = [version_col.to_string()];
        // SQL applies `FINAL` to every `ReplacingMergeTree` read and drops tombstoned winners, so
        // read the stored row versions directly (`apply_final = false`), tombstones included.
        let rows = store.scan_rows_filtered(&table, false, &[pred], Some(cols.as_slice()))?;
        let mut max: Option<i64> = None;
        for row in &rows {
            let v = stored_version_cell(target_table, version_col, row.get(version_col))?;
            if v > above && v <= at_most {
                max = Some(max.map_or(v, |m| m.max(v)));
            }
        }
        Ok(max)
    }
}

/// Remote HTTP/HTTPS sink posting DDL + gzip-compressed `FORMAT JSONEachRow` batches directly to
/// a TrajectDB Coordinator (`:4318`) with persistent HTTP/1.1 keep-alive connection reuse and
/// automatic retries on transient 502/503/504 responses.
#[derive(Clone)]
pub struct RemoteHttpTrajectDbSink {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub api_key: Option<SecretString>,
    pub database: Option<String>,
    pub tls_config: Option<TlsClientConfig>,
    pub network_policy: NetworkEndpointPolicy,
    pub timeout: Duration,
    pub max_retries: usize,
    keepalive_conn: Arc<Mutex<Option<MaybeTlsStream>>>,
}

impl RemoteHttpTrajectDbSink {
    pub fn from_url(
        url: &str,
        api_key: Option<String>,
        database: Option<String>,
        tls_config: Option<TlsClientConfig>,
        network_policy: NetworkEndpointPolicy,
    ) -> Result<Self> {
        let (use_tls, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
            (true, r, 443u16)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r, 4318u16)
        } else {
            return Err(DbError::InvalidArgument(format!(
                "TrajectDB sink URL must start with http:// or https://, got '{url}'"
            )));
        };
        let authority = rest.split('/').next().unwrap_or(rest);
        let (host, port) = parse_host_port(authority, Some(default_port))?;
        validate_http_header_value(&host, "target host")?;
        if let Some(ref k) = api_key {
            validate_http_header_value(k, "api_key")?;
        }
        if let Some(ref db) = database {
            validate_http_header_value(db, "target database")?;
        }
        Ok(Self {
            host,
            port,
            use_tls,
            api_key: api_key.map(SecretString::new),
            database,
            tls_config,
            network_policy,
            timeout: Duration::from_secs(30),
            max_retries: 4,
            keepalive_conn: Arc::new(Mutex::new(None)),
        })
    }

    fn http_post(
        &self,
        path_and_query: &str,
        body: &[u8],
        gzip_body: bool,
        idempotency_key: Option<&str>,
        force_writer_read: bool,
    ) -> Result<(u16, String)> {
        let mut payload = body.to_vec();
        if gzip_body && body.len() >= 256 {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(body)?;
            payload = enc.finish()?;
        }
        let use_gzip = gzip_body && body.len() >= 256;

        let mut last_err: Option<DbError> = None;
        for attempt in 0..=self.max_retries {
            if attempt > 0 {
                let backoff = Duration::from_millis(100u64.saturating_mul(1u64 << attempt.min(5)));
                std::thread::sleep(backoff);
            }
            match self.http_post_once(
                path_and_query,
                &payload,
                use_gzip,
                idempotency_key,
                force_writer_read,
            ) {
                Ok((status, resp_body)) => {
                    if (200..300).contains(&status) {
                        return Ok((status, resp_body));
                    }
                    if matches!(status, 409 | 429 | 502 | 503 | 504) && attempt < self.max_retries {
                        last_err = Some(DbError::Http(format!(
                            "TrajectDB HTTP sink transient {status}: {resp_body}"
                        )));
                        continue;
                    }
                    if status == 413 {
                        return Err(DbError::PayloadTooLarge(format!(
                            "TrajectDB HTTP sink rejected payload (HTTP 413): {resp_body}"
                        )));
                    }
                    return Err(DbError::Http(format!(
                        "TrajectDB HTTP sink error {status}: {resp_body}"
                    )));
                }
                Err(e @ DbError::PayloadTooLarge(_)) => return Err(e),
                Err(e) => {
                    last_err = Some(e);
                    if attempt == self.max_retries {
                        break;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| DbError::Http("TrajectDB HTTP sink failed".into())))
    }

    fn http_post_once(
        &self,
        path_and_query: &str,
        body: &[u8],
        gzip_encoded: bool,
        idempotency_key: Option<&str>,
        force_writer_read: bool,
    ) -> Result<(u16, String)> {
        let mut req = format!(
            "POST {path_and_query} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
            self.host,
            self.port,
            body.len()
        );
        if gzip_encoded {
            req.push_str("Content-Encoding: gzip\r\n");
        }
        if let Some(ref key) = self.api_key {
            req.push_str(&format!("Authorization: Bearer {}\r\n", key.expose()));
        }
        if let Some(ref db) = self.database {
            req.push_str(&format!("X-ClickHouse-Database: {db}\r\n"));
        }
        if let Some(ik) = idempotency_key {
            validate_http_header_value(ik, "idempotency_key")?;
            req.push_str(&format!("Idempotency-Key: {ik}\r\n"));
        }
        if force_writer_read {
            req.push_str("X-TrajectDB-Read-Preference: writer\r\n");
        }
        req.push_str("\r\n");
        let mut wire = req.into_bytes();
        wire.extend_from_slice(body);

        let mut pooled = self
            .keepalive_conn
            .lock()
            .ok()
            .and_then(|mut g| g.take());

        for reused in [true, false] {
            let mut stream = if reused {
                let Some(s) = pooled.take() else {
                    continue;
                };
                s
            } else {
                connect_validated_stream(
                    &self.host,
                    self.port,
                    self.use_tls,
                    Some(&self.host),
                    self.tls_config.as_ref(),
                    self.timeout,
                    &self.network_policy,
                )?
            };

            if let Err(e) = stream.write_all(&wire).and_then(|()| stream.flush()) {
                if reused {
                    continue;
                }
                return Err(DbError::Io(e));
            }
            match read_http_response_from_stream(&mut stream) {
                Ok((status, resp_body, can_keepalive)) => {
                    if can_keepalive && let Ok(mut g) = self.keepalive_conn.lock() {
                        *g = Some(stream);
                    }
                    return Ok((status, resp_body));
                }
                Err(HttpStreamReadError::ClosedBeforeResponse) if reused => {
                    // Server closed the idle keep-alive socket before reading our request; dial fresh.
                    continue;
                }
                Err(HttpStreamReadError::Other(e)) => return Err(e),
                Err(HttpStreamReadError::ClosedBeforeResponse) => {
                    return Err(DbError::Http(
                        "truncated HTTP response from TrajectDB sink".into(),
                    ));
                }
            }
        }
        Err(DbError::Http("TrajectDB HTTP sink failed".into()))
    }
}

fn build_direct_pk_preds(
    schema: &crate::storage::custom_tables::CustomTableSchema,
    pk_filters: &[(String, JsonValue)],
) -> Option<Vec<CtColPred>> {
    let mut preds = Vec::with_capacity(pk_filters.len());
    for (col_name, val) in pk_filters {
        let col = schema
            .columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(col_name))?;
        let mut inner = &col.col_type;
        while let CustomColType::Nullable(b) | CustomColType::LowCardinality(b) = inner {
            inner = b;
        }
        match (inner, val) {
            (
                CustomColType::String | CustomColType::FixedString(_) | CustomColType::Uuid,
                JsonValue::String(s),
            ) => {
                preds.push(CtColPred::EqStr(col.name.clone(), s.clone()));
            }
            (
                CustomColType::Int8
                | CustomColType::Int16
                | CustomColType::Int32
                | CustomColType::Int64
                | CustomColType::UInt8
                | CustomColType::UInt16
                | CustomColType::UInt32
                | CustomColType::UInt64,
                JsonValue::Int(n),
            ) if n.unsigned_abs() <= (1u64 << 53) => {
                preds.push(CtColPred::EqNum(col.name.clone(), *n as f64));
            }
            (CustomColType::Float32 | CustomColType::Float64, JsonValue::Float(f))
                if f.is_finite() =>
            {
                preds.push(CtColPred::EqNum(col.name.clone(), *f));
            }
            (CustomColType::Float32 | CustomColType::Float64, JsonValue::Int(n))
                if n.unsigned_abs() <= (1u64 << 53) =>
            {
                preds.push(CtColPred::EqNum(col.name.clone(), *n as f64));
            }
            _ => return None,
        }
    }
    Some(preds)
}

enum HttpStreamReadError {
    ClosedBeforeResponse,
    Other(DbError),
}

fn read_http_response_from_stream(
    stream: &mut MaybeTlsStream,
) -> std::result::Result<(u16, String, bool), HttpStreamReadError> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];

    let read_more =
        |stream: &mut MaybeTlsStream, raw: &mut Vec<u8>, buf: &mut [u8; 8192]| -> std::result::Result<usize, HttpStreamReadError> {
            loop {
                match stream.read(buf) {
                    Ok(0) => return Ok(0),
                    Ok(n) => {
                        if raw.len().saturating_add(n) > MAX_SINK_HTTP_RESPONSE_BYTES {
                            return Err(HttpStreamReadError::Other(DbError::PayloadTooLarge(
                                format!(
                                    "TrajectDB HTTP sink response exceeded {} bytes",
                                    MAX_SINK_HTTP_RESPONSE_BYTES
                                ),
                            )));
                        }
                        raw.extend_from_slice(&buf[..n]);
                        return Ok(n);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        if raw.is_empty()
                            && matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::BrokenPipe
                                    | io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::UnexpectedEof
                            )
                        {
                            return Err(HttpStreamReadError::ClosedBeforeResponse);
                        }
                        return Err(HttpStreamReadError::Other(DbError::Io(e)));
                    }
                }
            }
        };

    // 1. Parse HTTP status & headers, skipping any 1xx interim blocks (e.g. `100 Continue`).
    let mut offset = 0usize;
    let (status, is_chunked, content_length, explicit_keepalive, body_start) = loop {
        let rel_split = loop {
            if let Some(rem) = raw.get(offset..)
                && let Some(pos) = rem.windows(4).position(|w| w == b"\r\n\r\n")
            {
                break pos;
            }
            let n = read_more(stream, &mut raw, &mut buf)?;
            if n == 0 {
                if raw.is_empty() {
                    return Err(HttpStreamReadError::ClosedBeforeResponse);
                }
                return Err(HttpStreamReadError::Other(DbError::Http(
                    "malformed HTTP response from TrajectDB sink".into(),
                )));
            }
        };
        let head = std::str::from_utf8(&raw[offset..offset + rel_split]).map_err(|_| {
            HttpStreamReadError::Other(DbError::Http("non-UTF-8 HTTP response headers".into()))
        })?;
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| {
                HttpStreamReadError::Other(DbError::Http(format!(
                    "missing HTTP status line: {head}"
                )))
            })?;
        let next_off = offset + rel_split + 4;
        if (100..200).contains(&status) {
            offset = next_off;
            continue;
        }
        let mut is_chunked = false;
        let mut content_length: Option<usize> = None;
        let mut saw_keepalive = false;
        let mut saw_close = false;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                if key.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase()
                        .split(',')
                        .any(|tok| tok.trim() == "chunked")
                {
                    is_chunked = true;
                } else if key.eq_ignore_ascii_case("content-length")
                    && let Ok(len) = v.trim().parse::<usize>()
                {
                    content_length = Some(len);
                } else if key.eq_ignore_ascii_case("connection") {
                    for tok in v.split(',') {
                        let t = tok.trim();
                        if t.eq_ignore_ascii_case("keep-alive") {
                            saw_keepalive = true;
                        } else if t.eq_ignore_ascii_case("close") {
                            saw_close = true;
                        }
                    }
                }
            }
        }
        break (
            status,
            is_chunked,
            content_length,
            saw_keepalive && !saw_close,
            next_off,
        );
    };

    if is_chunked {
        let mut out = Vec::new();
        let mut pos = body_start;
        loop {
            // Read until CRLF terminating the chunk-size line.
            let crlf = loop {
                if let Some(p) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
                    break p;
                }
                let n = read_more(stream, &mut raw, &mut buf)?;
                if n == 0 {
                    return Err(HttpStreamReadError::Other(DbError::Http(
                        "malformed chunked HTTP response: missing chunk size CRLF".into(),
                    )));
                }
            };
            let size_line = std::str::from_utf8(&raw[pos..pos + crlf]).map_err(|_| {
                HttpStreamReadError::Other(DbError::Http(
                    "non-UTF-8 HTTP chunk size line".into(),
                ))
            })?;
            let hex_size = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex_size, 16).map_err(|_| {
                HttpStreamReadError::Other(DbError::Http(format!(
                    "invalid HTTP chunk size '{hex_size}'"
                )))
            })?;
            pos += crlf + 2;
            if chunk_len == 0 {
                // Consume optional trailer headers and final CRLF.
                loop {
                    while raw.len().saturating_sub(pos) < 2 {
                        let n = read_more(stream, &mut raw, &mut buf)?;
                        if n == 0 {
                            return Err(HttpStreamReadError::Other(DbError::Http(
                                "truncated chunked HTTP response trailer".into(),
                            )));
                        }
                    }
                    if &raw[pos..pos + 2] == b"\r\n" {
                        pos += 2;
                        break;
                    }
                    let trailer_crlf = loop {
                        if let Some(p) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
                            break p;
                        }
                        let n = read_more(stream, &mut raw, &mut buf)?;
                        if n == 0 {
                            return Err(HttpStreamReadError::Other(DbError::Http(
                                "truncated chunked HTTP response trailer".into(),
                            )));
                        }
                    };
                    pos += trailer_crlf + 2;
                }
                let can_keepalive = explicit_keepalive && pos == raw.len();
                return Ok((
                    status,
                    String::from_utf8_lossy(&out).into_owned(),
                    can_keepalive,
                ));
            }
            if out.len().saturating_add(chunk_len) > MAX_SINK_HTTP_RESPONSE_BYTES {
                return Err(HttpStreamReadError::Other(DbError::PayloadTooLarge(
                    "decoded chunked HTTP response exceeded max response cap".into(),
                )));
            }
            let needed = pos.saturating_add(chunk_len).saturating_add(2);
            while raw.len() < needed {
                let n = read_more(stream, &mut raw, &mut buf)?;
                if n == 0 {
                    return Err(HttpStreamReadError::Other(DbError::Http(
                        "truncated chunked HTTP response body".into(),
                    )));
                }
            }
            out.extend_from_slice(&raw[pos..pos + chunk_len]);
            pos += chunk_len;
            if &raw[pos..pos + 2] != b"\r\n" {
                return Err(HttpStreamReadError::Other(DbError::Http(
                    "missing CRLF after HTTP chunk payload".into(),
                )));
            }
            pos += 2;
        }
    }

    if let Some(cl) = content_length {
        if cl > MAX_SINK_HTTP_RESPONSE_BYTES {
            return Err(HttpStreamReadError::Other(DbError::PayloadTooLarge(
                format!(
                    "TrajectDB HTTP sink response exceeded {} bytes",
                    MAX_SINK_HTTP_RESPONSE_BYTES
                ),
            )));
        }
        let target_len = body_start.saturating_add(cl);
        while raw.len() < target_len {
            let n = read_more(stream, &mut raw, &mut buf)?;
            if n == 0 {
                return Err(HttpStreamReadError::Other(DbError::Http(
                    "truncated HTTP response body from TrajectDB sink".into(),
                )));
            }
        }
        let can_keepalive = explicit_keepalive && raw.len() == target_len;
        let body = String::from_utf8_lossy(&raw[body_start..target_len]).into_owned();
        return Ok((status, body, can_keepalive));
    }

    // No Content-Length and not chunked: read until EOF; connection cannot be reused.
    while read_more(stream, &mut raw, &mut buf)? > 0 {}
    let body = String::from_utf8_lossy(&raw[body_start..]).into_owned();
    Ok((status, body, false))
}

fn validate_http_header_value(val: &str, label: &str) -> Result<()> {
    if val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(DbError::InvalidArgument(format!(
            "invalid {label}: control characters (CR/LF/NUL) are forbidden in HTTP headers"
        )));
    }
    Ok(())
}

/// Parse an HTTP/1.1 response supporting `1xx` interim status blocks (e.g., `100 Continue`)
/// and RFC 9112 `Transfer-Encoding: chunked` decoding (used by TrajectDB streaming `JSONEachRow`).
pub fn decode_http_response(raw: &[u8]) -> Result<(u16, String)> {
    let mut offset = 0usize;
    let (status, is_chunked, body_start) = loop {
        let rem = raw
            .get(offset..)
            .ok_or_else(|| DbError::Http("truncated HTTP response from TrajectDB sink".into()))?;
        let rel_split = rem
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| DbError::Http("malformed HTTP response from TrajectDB sink".into()))?;
        let head = std::str::from_utf8(&rem[..rel_split])
            .map_err(|_| DbError::Http("non-UTF-8 HTTP response headers".into()))?;
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| DbError::Http(format!("missing HTTP status line: {head}")))?;
        let next_off = offset + rel_split + 4;
        if (100..200).contains(&status) {
            offset = next_off;
            continue;
        }
        let is_chunked = head.lines().skip(1).any(|line| {
            if let Some((k, v)) = line.split_once(':') {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase()
                        .split(',')
                        .any(|tok| tok.trim() == "chunked")
            } else {
                false
            }
        });
        break (status, is_chunked, next_off);
    };

    let body_raw = &raw[body_start..];
    if !is_chunked {
        return Ok((status, String::from_utf8_lossy(body_raw).into_owned()));
    }

    // RFC 9112 Section 7.1 chunked transfer coding decoder.
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut saw_terminator = false;
    while pos < body_raw.len() {
        let rem = &body_raw[pos..];
        let crlf = rem
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| DbError::Http("malformed chunked HTTP response: missing chunk size CRLF".into()))?;
        let size_line = std::str::from_utf8(&rem[..crlf])
            .map_err(|_| DbError::Http("non-UTF-8 HTTP chunk size line".into()))?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16).map_err(|_| {
            DbError::Http(format!("invalid HTTP chunk size '{hex_size}'"))
        })?;
        pos += crlf + 2;
        if chunk_len == 0 {
            saw_terminator = true;
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_SINK_HTTP_RESPONSE_BYTES {
            return Err(DbError::PayloadTooLarge(
                "decoded chunked HTTP response exceeded max response cap".into(),
            ));
        }
        if pos.saturating_add(chunk_len).saturating_add(2) > body_raw.len() {
            return Err(DbError::Http("truncated chunked HTTP response body".into()));
        }
        out.extend_from_slice(&body_raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if &body_raw[pos..pos + 2] != b"\r\n" {
            return Err(DbError::Http("missing CRLF after HTTP chunk payload".into()));
        }
        pos += 2;
    }
    if !saw_terminator {
        return Err(DbError::Http("chunked HTTP response missing 0-length terminator chunk".into()));
    }
    Ok((status, String::from_utf8_lossy(&out).into_owned()))
}

fn url_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl PgCdcSink for RemoteHttpTrajectDbSink {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        let _ = self.http_post("/", sql.as_bytes(), false, None, false)?;
        Ok(())
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        validate_pg_ident(target_table, "target_table")?;
        // Keep every decompressed NDJSON body well below the server's 64 MiB
        // `MAX_DECOMPRESSED_HTTP_BODY_BYTES` ceiling so large batches never hit HTTP 413.
        const MAX_REMOTE_INSERT_CHUNK_BYTES: usize = 16 * 1024 * 1024;
        let q = format!("INSERT INTO `{target_table}` FORMAT JSONEachRow");
        let path = format!("/?query={}", url_encode_query(&q));
        let count = rows.len();
        let mut ndjson = String::with_capacity((count.min(4096)) * 128);
        let mut chunk_idx = 0usize;
        for row in rows {
            let line = JsonValue::Object(row).to_canonical_string();
            let line_bytes = line.len().saturating_add(1);
            if line_bytes > crate::server::http::MAX_DECOMPRESSED_HTTP_BODY_BYTES {
                return Err(DbError::PayloadTooLarge(format!(
                    "single PostgreSQL CDC NDJSON row for table '{target_table}' ({line_bytes} bytes) exceeds TrajectDB 64 MiB HTTP body cap ({} bytes)",
                    crate::server::http::MAX_DECOMPRESSED_HTTP_BODY_BYTES
                )));
            }
            if !ndjson.is_empty()
                && ndjson.len().saturating_add(line_bytes) > MAX_REMOTE_INSERT_CHUNK_BYTES
            {
                let ik = if chunk_idx == 0 {
                    idempotency_key.to_string()
                } else {
                    format!("{idempotency_key}-c{chunk_idx}")
                };
                let _ = self.http_post(&path, ndjson.as_bytes(), true, Some(&ik), false)?;
                ndjson.clear();
                chunk_idx += 1;
            }
            ndjson.push_str(&line);
            ndjson.push('\n');
        }
        if !ndjson.is_empty() {
            let ik = if chunk_idx == 0 {
                idempotency_key.to_string()
            } else {
                format!("{idempotency_key}-c{chunk_idx}")
            };
            let _ = self.http_post(&path, ndjson.as_bytes(), true, Some(&ik), false)?;
        }
        Ok(count)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> Result<Option<CustomRow>> {
        if pk_filters.is_empty() {
            return Ok(None);
        }
        validate_pg_ident(target_table, "target_table")?;
        let where_clause = build_pk_where_clause(pk_filters, true)?;
        let sql = format!(
            "SELECT * FROM `{target_table}` FINAL WHERE {where_clause} LIMIT 1 FORMAT JSONEachRow"
        );
        let (_, body) = self.http_post("/", sql.as_bytes(), false, None, true)?;
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(JsonValue::Object(map)) = json::parse(trimmed) {
                verify_fetched_row_pk(target_table, pk_filters, &map)?;
                return Ok(Some(map));
            }
        }
        Ok(None)
    }

    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> Result<u64> {
        validate_pg_ident(target_table, "target_table")?;
        validate_pg_ident(is_deleted_col, "is_deleted_col")?;
        let sql = format!(
            "SELECT COUNT(*) AS cnt FROM `{target_table}` FINAL WHERE `{is_deleted_col}` = 0 FORMAT JSONEachRow"
        );
        let (_, body) = self.http_post("/", sql.as_bytes(), false, None, true)?;
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(v) = json::parse(trimmed)
                && let Some(cnt) = v.get("cnt").and_then(|x| {
                    x.as_i64()
                        .or_else(|| x.as_str().and_then(|s| s.parse::<i64>().ok()))
                })
            {
                return Ok(cnt.max(0) as u64);
            }
        }
        Err(DbError::Http(format!(
            "TrajectDB HTTP sink count_live_rows('{target_table}') returned response without parseable 'cnt' integer: {body}"
        )))
    }

    fn fetch_live_rows_for_parity(
        &self,
        target_table: &str,
        columns: &[String],
        is_deleted_col: &str,
    ) -> Result<Vec<CustomRow>> {
        validate_pg_ident(target_table, "target_table")?;
        validate_pg_ident(is_deleted_col, "is_deleted_col")?;
        let cols_sql: Vec<String> = columns
            .iter()
            .map(|c| {
                validate_pg_ident(c, "column")?;
                Ok(format!("`{c}`"))
            })
            .collect::<Result<Vec<_>>>()?;
        let col_list = cols_sql.join(", ");
        let order_clause = if cols_sql.is_empty() {
            String::new()
        } else {
            format!(" ORDER BY {col_list}")
        };
        let mut page_size: usize = 2000;
        let mut offset: usize = 0;
        let mut out = Vec::new();
        loop {
            let sql = format!(
                "SELECT {col_list} FROM `{target_table}` FINAL WHERE `{is_deleted_col}` = 0{order_clause} LIMIT {page_size} OFFSET {offset} FORMAT JSONEachRow"
            );
            let body = match self.http_post("/", sql.as_bytes(), false, None, true) {
                Ok((_, b)) => b,
                Err(DbError::PayloadTooLarge(_)) if page_size > 1 => {
                    page_size = (page_size / 2).max(1);
                    continue;
                }
                Err(e) => return Err(e),
            };
            let mut page_rows = 0usize;
            for line in body.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let JsonValue::Object(obj) = json::parse(trimmed)? {
                    out.push(obj);
                    page_rows += 1;
                }
            }
            if page_rows < page_size {
                break;
            }
            offset = offset.saturating_add(page_rows);
        }
        Ok(out)
    }
}

fn quote_clickhouse_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("''"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

fn build_pk_where_clause(
    pk_filters: &[(String, JsonValue)],
    clickhouse_escapes: bool,
) -> Result<String> {
    let mut parts = Vec::with_capacity(pk_filters.len());
    for (col, val) in pk_filters {
        validate_pg_ident(col, "pk_column")?;
        let lit = match val {
            JsonValue::Null => {
                parts.push(format!("`{col}` IS NULL"));
                continue;
            }
            JsonValue::Bool(b) => {
                if *b {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            JsonValue::Int(i) => i.to_string(),
            JsonValue::Float(f) => format!("{f}"),
            JsonValue::String(s) => {
                if clickhouse_escapes {
                    quote_clickhouse_string_literal(s)
                } else {
                    format!("'{}'", s.replace('\'', "''"))
                }
            }
            other => {
                let raw = other.to_canonical_string();
                if clickhouse_escapes {
                    quote_clickhouse_string_literal(&raw)
                } else {
                    format!("'{}'", raw.replace('\'', "''"))
                }
            }
        };
        parts.push(format!("`{col}` = {lit}"));
    }
    Ok(parts.join(" AND "))
}

fn pk_value_matches(expected: &JsonValue, actual: &JsonValue) -> bool {
    if expected == actual {
        return true;
    }
    match (expected, actual) {
        (JsonValue::Int(e), JsonValue::String(s)) => s.parse::<i64>().ok() == Some(*e),
        (JsonValue::String(s), JsonValue::Int(a)) => s.parse::<i64>().ok() == Some(*a),
        (JsonValue::Bool(e), JsonValue::Int(a)) => (*e && *a == 1) || (!*e && *a == 0),
        (JsonValue::Int(e), JsonValue::Bool(a)) => (*a && *e == 1) || (!*a && *e == 0),
        (JsonValue::Float(e), JsonValue::Float(a)) => {
            (e - a).abs() == 0.0 || (e.is_nan() && a.is_nan())
        }
        (JsonValue::Float(e), JsonValue::Int(a)) => (*a as f64) == *e,
        (JsonValue::Int(e), JsonValue::Float(a)) => (*e as f64) == *a,
        _ => false,
    }
}

fn verify_fetched_row_pk(
    target_table: &str,
    pk_filters: &[(String, JsonValue)],
    row: &CustomRow,
) -> Result<()> {
    for (col, expected) in pk_filters {
        match row.get(col) {
            Some(actual) if pk_value_matches(expected, actual) => {}
            Some(actual) => {
                return Err(DbError::Corruption(format!(
                    "fetch_latest_row_by_pk('{target_table}') returned row with mismatched PK column '{col}': expected {}, got {}",
                    expected.to_canonical_string(),
                    actual.to_canonical_string(),
                )));
            }
            None => {
                return Err(DbError::Corruption(format!(
                    "fetch_latest_row_by_pk('{target_table}') returned row missing requested PK column '{col}'"
                )));
            }
        }
    }
    Ok(())
}

// ============================================================================
// Core Mirror Engine (`PgMirrorRunner`): Transactional Snapshot + Streaming WAL
// ============================================================================

#[derive(Debug, Clone)]
enum BufferedTxOp {
    Upsert {
        target_table: String,
        pk_values: Vec<(String, JsonValue)>,
        row: CustomRow,
        is_insert: bool,
        /// `schema.table` of the PostgreSQL relation the change was decoded from, so a later
        /// `TRUNCATE` of that relation in the same transaction supersedes exactly its changes
        /// (several sources may share one destination).
        source_key: Option<String>,
    },
    Delete {
        target_table: String,
        pk_values: Vec<(String, JsonValue)>,
        row: CustomRow,
        /// Source relation, as on `Upsert`.
        source_key: Option<String>,
    },
    Truncate {
        target_table: String,
        source_key: Option<String>,
    },
}

impl BufferedTxOp {
    fn approx_bytes(&self) -> usize {
        match self {
            BufferedTxOp::Upsert { row, .. } | BufferedTxOp::Delete { row, .. } => row
                .iter()
                .fold(32usize, |acc, (k, v)| {
                    acc.saturating_add(k.len())
                        .saturating_add(estimate_json_value_bytes(v))
                        .saturating_add(16)
                }),
            BufferedTxOp::Truncate {
                target_table,
                source_key,
            } => target_table.len() + source_key.as_ref().map_or(0, String::len) + 32,
        }
    }

    fn to_json_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        match self {
            BufferedTxOp::Upsert {
                target_table,
                pk_values,
                row,
                is_insert,
                source_key,
            } => {
                m.insert("k".into(), JsonValue::String("U".into()));
                m.insert("t".into(), JsonValue::String(target_table.clone()));
                m.insert("i".into(), JsonValue::Bool(*is_insert));
                let pks: Vec<JsonValue> = pk_values
                    .iter()
                    .map(|(c, v)| JsonValue::Array(vec![JsonValue::String(c.clone()), v.clone()]))
                    .collect();
                m.insert("p".into(), JsonValue::Array(pks));
                m.insert("r".into(), JsonValue::Object(row.clone()));
                if let Some(sk) = source_key {
                    m.insert("s".into(), JsonValue::String(sk.clone()));
                }
            }
            BufferedTxOp::Delete {
                target_table,
                pk_values,
                row,
                source_key,
            } => {
                m.insert("k".into(), JsonValue::String("D".into()));
                m.insert("t".into(), JsonValue::String(target_table.clone()));
                let pks: Vec<JsonValue> = pk_values
                    .iter()
                    .map(|(c, v)| JsonValue::Array(vec![JsonValue::String(c.clone()), v.clone()]))
                    .collect();
                m.insert("p".into(), JsonValue::Array(pks));
                m.insert("r".into(), JsonValue::Object(row.clone()));
                if let Some(sk) = source_key {
                    m.insert("s".into(), JsonValue::String(sk.clone()));
                }
            }
            BufferedTxOp::Truncate {
                target_table,
                source_key,
            } => {
                m.insert("k".into(), JsonValue::String("T".into()));
                m.insert("t".into(), JsonValue::String(target_table.clone()));
                if let Some(sk) = source_key {
                    m.insert("s".into(), JsonValue::String(sk.clone()));
                }
            }
        }
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::Corruption("non-UTF-8 PG CDC spill op payload".into()))?;
        let v = json::parse(s)?;
        let kind = v
            .get("k")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("PG CDC spill op missing kind".into()))?;
        let target_table = v
            .get("t")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("PG CDC spill op missing target_table".into()))?
            .to_string();
        let source_key = v
            .get("s")
            .and_then(|x| x.as_str())
            .map(std::string::ToString::to_string);
        if kind == "T" {
            return Ok(BufferedTxOp::Truncate {
                target_table,
                source_key,
            });
        }
        let mut pk_values = Vec::new();
        if let Some(arr) = v.get("p").and_then(|x| x.as_array()) {
            for item in arr {
                if let Some(pair) = item.as_array()
                    && pair.len() == 2
                    && let Some(c) = pair[0].as_str()
                {
                    pk_values.push((c.to_string(), pair[1].clone()));
                }
            }
        }
        let row = v
            .get("r")
            .and_then(|x| x.as_object())
            .cloned()
            .ok_or_else(|| DbError::Corruption("PG CDC spill op missing row object".into()))?;
        match kind {
            "U" => Ok(BufferedTxOp::Upsert {
                target_table,
                pk_values,
                row,
                is_insert: v.get("i").and_then(|x| x.as_bool()).unwrap_or(false),
                source_key,
            }),
            "D" => Ok(BufferedTxOp::Delete {
                target_table,
                pk_values,
                row,
                source_key,
            }),
            other => Err(DbError::Corruption(format!(
                "unknown PG CDC spill op kind '{other}'"
            ))),
        }
    }
}

/// pgoutput delivers a transaction's changes in order, so a `TRUNCATE` of a source relation
/// supersedes every change the same transaction made to that relation before it. Removes those
/// earlier `Upsert`/`Delete` ops. Matching is by source relation, not destination, so other
/// sources routed to the same destination keep their changes, and every relation listed in one
/// `TRUNCATE` message (its own op each) sets its own barrier. Ops of aborted subtransactions must
/// already be removed: a rolled-back `TRUNCATE` supersedes nothing.
fn drop_ops_superseded_by_truncate(ops: Vec<BufferedTxOp>) -> Vec<BufferedTxOp> {
    if !ops.iter().any(|op| {
        matches!(
            op,
            BufferedTxOp::Truncate {
                source_key: Some(_),
                ..
            }
        )
    }) {
        return ops;
    }
    let mut truncated_later: HashSet<String> = HashSet::new();
    let mut kept: Vec<BufferedTxOp> = Vec::with_capacity(ops.len());
    for op in ops.into_iter().rev() {
        match &op {
            BufferedTxOp::Truncate {
                source_key: Some(sk),
                ..
            } => {
                truncated_later.insert(sk.clone());
            }
            BufferedTxOp::Upsert {
                source_key: Some(sk),
                ..
            }
            | BufferedTxOp::Delete {
                source_key: Some(sk),
                ..
            } if truncated_later.contains(sk) => continue,
            _ => {}
        }
        kept.push(op);
    }
    kept.reverse();
    kept
}

/// `true` when a spilled `Upsert`/`Delete` at `frame_idx` precedes a later `TRUNCATE` of its
/// source relation (`barriers` from [`InFlightTx::spill_truncate_barriers`]).
fn spilled_op_superseded_by_truncate(
    op: &BufferedTxOp,
    frame_idx: u64,
    barriers: &HashMap<String, u64>,
) -> bool {
    match op {
        BufferedTxOp::Upsert {
            source_key: Some(sk),
            ..
        }
        | BufferedTxOp::Delete {
            source_key: Some(sk),
            ..
        } => barriers.get(sk).is_some_and(|&barrier| frame_idx < barrier),
        _ => false,
    }
}

static PG_SPILL_SEQ: AtomicU64 = AtomicU64::new(1);
static PG_CDC_TRUNCATE_EPOCH: AtomicU64 = AtomicU64::new(0);
/// Active spill file paths (data + disk index) owned by live `InFlightTx` instances in this
/// process. Allows startup orphan sweeping to remove stale same-PID files left after container
/// PID-1 crashes while never deleting spill files owned by concurrent in-process runners.
static ACTIVE_SPILL_FILES: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

fn register_active_spill_file(path: &Path) {
    if let Ok(mut guard) = ACTIVE_SPILL_FILES.lock() {
        guard.insert(path.to_path_buf());
    }
}

fn unregister_active_spill_file(path: &Path) {
    if let Ok(mut guard) = ACTIVE_SPILL_FILES.lock() {
        guard.remove(path);
    }
}

fn is_active_spill_file(path: &Path) -> bool {
    ACTIVE_SPILL_FILES
        .lock()
        .is_ok_and(|guard| guard.contains(path))
}

/// Generate a fresh, non-zero truncate epoch backed by OS CSPRNG entropy so a post-`TRUNCATE`
/// replay after an OS process crash/restart within the HTTP idempotency TTL (600s) can never
/// collide with a cached 2xx response from the prior process.
fn next_truncate_epoch(prev: u64) -> u64 {
    let seq = PG_CDC_TRUNCATE_EPOCH
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    let mut rnd = [0u8; 8];
    let entropy = if getrandom::getrandom(&mut rnd).is_ok() {
        u64::from_be_bytes(rnd)
    } else {
        now_unix_nanos()
            ^ ((std::process::id() as u64).rotate_left(32))
            ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    };
    let mut epoch = entropy ^ seq;
    if epoch == 0 || epoch == prev {
        epoch = epoch.wrapping_add(1);
        if epoch == 0 || epoch == prev {
            epoch = epoch.wrapping_add(1);
        }
    }
    epoch
}

/// Maximum distinct `(target_table, pk)` entries kept in the in-RAM TOAST lookup offset index
/// before transparently spilling the index to a fixed-RAM (4 MiB bucket table) on-disk hash-chain
/// index so bulk UPDATEs of arbitrary size stay O(1) per lookup without O(N^2) scans.
const MAX_SPILL_PK_INDEX_ENTRIES: usize = 262_144;
/// Maximum prior subxid versions retained per `(target_table, pk)` in the in-RAM offset index.
const MAX_SPILL_PK_PREV_DEPTH: usize = 16;
/// Fixed on-disk hash-chain index node size in bytes.
const SPILL_DISK_INDEX_NODE_BYTES: usize = 48;
/// Default bucket count for disk-backed spill PK index (1 << 20 = 1,048,576 buckets = 4 MiB RAM).
const SPILL_DISK_INDEX_BUCKETS: usize = 1 << 20;

#[derive(Debug, Clone, Copy)]
struct SpillIndexEntry {
    offset: u64,
    frame_idx: u64,
    subxid: u32,
    is_delete: bool,
}

/// Fixed-RAM on-disk hash-chain index for spilled transactions that exceed
/// `MAX_SPILL_PK_INDEX_ENTRIES` distinct keys. Keeps a fixed bucket head table (`Vec<u32>`,
/// 4 MiB at default `1 << 20` buckets) in RAM and appends CRC32C-verified 48-byte nodes to a
/// `0o600` sidecar `.idx.tmp` file so TOAST hydration stays O(1) even at millions of keys.
struct SpillDiskIndex {
    path: PathBuf,
    writer: BufWriter<File>,
    reader: File,
    writer_dirty: bool,
    buckets: Vec<u32>,
    node_count: u32,
    file_id: u64,
    salt: [u8; 16],
}

impl Drop for SpillDiskIndex {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        unregister_active_spill_file(&self.path);
    }
}

impl SpillDiskIndex {
    fn create(spill_path: &Path, file_id: u64, bucket_count: usize) -> Result<Self> {
        let idx_path = {
            let s = spill_path.to_string_lossy();
            if let Some(stem) = s.strip_suffix(".tmp") {
                PathBuf::from(format!("{stem}.idx.tmp"))
            } else {
                PathBuf::from(format!("{s}.idx.tmp"))
            }
        };
        register_active_spill_file(&idx_path);
        let mut opts = OpenOptions::new();
        opts.create_new(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = match opts.open(&idx_path) {
            Ok(f) => f,
            Err(e) => {
                unregister_active_spill_file(&idx_path);
                return Err(e.into());
            }
        };
        let reader = match File::open(&idx_path) {
            Ok(f) => f,
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&idx_path);
                unregister_active_spill_file(&idx_path);
                return Err(e.into());
            }
        };
        let mut salt = [0u8; 16];
        if getrandom::getrandom(&mut salt).is_err() {
            salt[0..8].copy_from_slice(&file_id.to_be_bytes());
            salt[8..16].copy_from_slice(&now_unix_nanos().to_be_bytes());
        }
        let cap = bucket_count.next_power_of_two().max(64);
        Ok(Self {
            path: idx_path,
            writer: BufWriter::with_capacity(64 * 1024, file),
            reader,
            writer_dirty: false,
            buckets: vec![0u32; cap],
            node_count: 0,
            file_id,
            salt,
        })
    }

    fn key_hash(&self, target_table: &str, pk_canonical: &str) -> [u8; 16] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb-pgcdc-spill-idx-v1\0");
        h.update(&self.salt);
        h.update(&(target_table.len() as u64).to_be_bytes());
        h.update(target_table.as_bytes());
        h.update(&(pk_canonical.len() as u64).to_be_bytes());
        h.update(pk_canonical.as_bytes());
        let full = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[0..16]);
        out
    }

    #[inline]
    fn bucket_for(&self, key_hash: &[u8; 16]) -> usize {
        let low = u64::from_le_bytes([
            key_hash[0],
            key_hash[1],
            key_hash[2],
            key_hash[3],
            key_hash[4],
            key_hash[5],
            key_hash[6],
            key_hash[7],
        ]);
        (low as usize) & (self.buckets.len() - 1)
    }

    #[inline]
    fn node_crc(file_id: u64, node_id: u32, body: &[u8; 44]) -> u32 {
        let mut buf = [0u8; 56];
        buf[0..8].copy_from_slice(&file_id.to_be_bytes());
        buf[8..12].copy_from_slice(&node_id.to_be_bytes());
        buf[12..56].copy_from_slice(body);
        crc32c(&buf)
    }

    fn insert(
        &mut self,
        target_table: &str,
        pk_canonical: &str,
        entry: SpillIndexEntry,
    ) -> Result<bool> {
        if self.node_count == u32::MAX {
            return Ok(false);
        }
        let kh = self.key_hash(target_table, pk_canonical);
        let bucket = self.bucket_for(&kh);
        let prev_node = self.buckets[bucket];
        let node_id = self.node_count + 1;
        let mut buf = [0u8; SPILL_DISK_INDEX_NODE_BYTES];
        buf[0..16].copy_from_slice(&kh);
        buf[16..24].copy_from_slice(&entry.offset.to_be_bytes());
        buf[24..32].copy_from_slice(&entry.frame_idx.to_be_bytes());
        buf[32..36].copy_from_slice(&entry.subxid.to_be_bytes());
        buf[36..40].copy_from_slice(&prev_node.to_be_bytes());
        buf[40] = u8::from(entry.is_delete);
        let body: [u8; 44] = buf[0..44].try_into().unwrap();
        let crc = Self::node_crc(self.file_id, node_id, &body);
        buf[44..48].copy_from_slice(&crc.to_be_bytes());
        self.writer.write_all(&buf)?;
        self.writer_dirty = true;
        self.node_count = node_id;
        self.buckets[bucket] = node_id;
        Ok(true)
    }

    fn read_node(&mut self, node_id: u32) -> Result<([u8; 16], SpillIndexEntry, u32)> {
        if node_id == 0 || node_id > self.node_count {
            return Err(DbError::Corruption(format!(
                "PG CDC spill index node {node_id} out of range (count={})",
                self.node_count
            )));
        }
        if self.writer_dirty {
            self.writer.flush()?;
            self.writer_dirty = false;
        }
        let byte_off = u64::from(node_id - 1) * (SPILL_DISK_INDEX_NODE_BYTES as u64);
        self.reader.seek(SeekFrom::Start(byte_off))?;
        let mut buf = [0u8; SPILL_DISK_INDEX_NODE_BYTES];
        self.reader.read_exact(&mut buf).map_err(|e| {
            DbError::Corruption(format!(
                "truncated PG CDC spill index node {node_id}: {e}"
            ))
        })?;
        let body: [u8; 44] = buf[0..44].try_into().unwrap();
        let expected_crc = u32::from_be_bytes([buf[44], buf[45], buf[46], buf[47]]);
        let actual_crc = Self::node_crc(self.file_id, node_id, &body);
        if actual_crc != expected_crc {
            return Err(DbError::Corruption(format!(
                "CRC32C mismatch on PG CDC spill index node {node_id}: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
            )));
        }
        let mut kh = [0u8; 16];
        kh.copy_from_slice(&buf[0..16]);
        let offset = u64::from_be_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);
        let frame_idx = u64::from_be_bytes([
            buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
        ]);
        let subxid = u32::from_be_bytes([buf[32], buf[33], buf[34], buf[35]]);
        let prev_node = u32::from_be_bytes([buf[36], buf[37], buf[38], buf[39]]);
        let is_delete = buf[40] != 0;
        Ok((
            kh,
            SpillIndexEntry {
                offset,
                frame_idx,
                subxid,
                is_delete,
            },
            prev_node,
        ))
    }
}

/// Distinguishes per-row decoding/hydration errors (eligible for `DeadLetter` routing) from
/// spill-file / replication-transport errors (which must always fail closed and abort the session).
enum UpdateError {
    Row(DbError),
    Spill(DbError),
}

/// In-flight transaction buffer supporting:
/// - Zero-overhead RAM storage for normal transactions,
/// - Transparent CRC32C-verified (and optional KMS-AEAD-encrypted) `0600` spill-to-disk when
///   `tx_spill_threshold_bytes` is configured, streaming commits in bounded chunks up to
///   `max_tx_spill_bytes` (with Pass-1 in-memory deleted-PK tracking only when a spilled TX has DELETEs),
/// - Bounded O(1) per-(table, pk) spill byte-offset index with single-frame verified reads for
///   `'u'` unchanged-TOAST hydration (falling back to streaming scan with standby keepalive on overflow),
/// - Exact PostgreSQL subtransaction (`subxid`) savepoint rollback (`StreamAbort`),
/// - RAII spill-file cleanup on abort, error, or drop.
struct InFlightTx {
    active: bool,
    xid: u32,
    final_lsn: u64,
    /// Earliest WAL/prepare LSN for a prepared (2PC) transaction; `confirmed_flush_lsn` and all
    /// `StandbyStatusUpdate` acks stay at or below `prepare_hold_lsn` (monotonically, respecting
    /// `last_acked_lsn`) while pending so crash/reconnect replay re-decodes `PREPARE` before
    /// `COMMIT PREPARED` (`TRA-5`).
    prepare_hold_lsn: u64,
    /// True when a non-streamed ordinary `Begin` transaction has `final_lsn < ck.applied_end_lsn`
    /// and was already durably applied to the sink before a 2PC replay restart.
    already_applied: bool,
    commit_ts_pg_us: i64,
    gid: Option<String>,
    /// In-RAM ops `(subxid, op)` when not spilled.
    ops: Vec<(u32, BufferedTxOp)>,
    approx_bytes: usize,
    total_ops: usize,
    /// Aborted subtransaction IDs (`StreamAbort { xid, subxid }` where `subxid != xid`).
    aborted_subxids: HashSet<u32>,
    /// Spill file handle & path when transaction exceeded `tx_spill_threshold_bytes`.
    spill_path: Option<PathBuf>,
    spill_writer: Option<BufWriter<File>>,
    spill_reader: Option<File>,
    spill_writer_dirty: bool,
    spill_bytes: u64,
    spill_frames: u64,
    /// Per-file unique identifier bound into every frame's CRC32C and AEAD AAD (`TRA-154`).
    spill_file_id: u64,
    /// True if any `BufferedTxOp::Delete` has been written to the spill file (enables
    /// in-memory deleted-PK tracking during Pass-1 streaming commit flush).
    has_delete_in_spill: bool,
    /// Bounded O(1) latest-frame byte-offset index for `(target_table, canonical_pk)`.
    spill_pk_index: HashMap<(String, String), SpillIndexEntry>,
    /// Prior distinct-subxid entries per `(target_table, canonical_pk)` for savepoint rollback.
    spill_pk_prev: HashMap<(String, String), Vec<SpillIndexEntry>>,
    /// Per-table `(byte_offset, subxid)` barriers for `TRUNCATE` ops written to the spill file.
    spill_table_last_truncate_offset: HashMap<String, Vec<(u64, u32)>>,
    /// `(frame_idx, subxid)` of every `TRUNCATE` written to the spill file, by source relation.
    /// Unlike the spill index it is never cleared on overflow, because the commit flush relies on
    /// it to skip the changes a later `TRUNCATE` of the same source supersedes.
    spill_truncate_frames_by_source: HashMap<String, Vec<(u64, u32)>>,
    /// Keys whose `spill_pk_prev` history exceeded `MAX_SPILL_PK_PREV_DEPTH` before disk spill.
    spill_dirty_keys: HashSet<(String, String)>,
    /// Fixed-RAM on-disk hash-chain index promoted automatically once `spill_pk_index` exceeds
    /// `spill_pk_index_limit`, keeping lookups O(1) at arbitrary transaction sizes.
    spill_disk_index: Option<SpillDiskIndex>,
    /// True only if the disk index itself hit its 4.29B node ceiling.
    spill_index_overflowed: bool,
    /// Entry cap for `spill_pk_index` (defaults to `MAX_SPILL_PK_INDEX_ENTRIES`).
    spill_pk_index_limit: usize,
    /// Diagnostic counters for O(1) indexed reads vs full streaming scans.
    spill_offset_reads: u64,
    spill_full_scans: u64,
}

impl Default for InFlightTx {
    fn default() -> Self {
        Self {
            active: false,
            xid: 0,
            final_lsn: 0,
            prepare_hold_lsn: 0,
            already_applied: false,
            commit_ts_pg_us: 0,
            gid: None,
            ops: Vec::new(),
            approx_bytes: 0,
            total_ops: 0,
            aborted_subxids: HashSet::new(),
            spill_path: None,
            spill_writer: None,
            spill_reader: None,
            spill_writer_dirty: false,
            spill_bytes: 0,
            spill_frames: 0,
            spill_file_id: 0,
            has_delete_in_spill: false,
            spill_pk_index: HashMap::new(),
            spill_pk_prev: HashMap::new(),
            spill_table_last_truncate_offset: HashMap::new(),
            spill_truncate_frames_by_source: HashMap::new(),
            spill_dirty_keys: HashSet::new(),
            spill_disk_index: None,
            spill_index_overflowed: false,
            spill_pk_index_limit: MAX_SPILL_PK_INDEX_ENTRIES,
            spill_offset_reads: 0,
            spill_full_scans: 0,
        }
    }
}

impl Drop for InFlightTx {
    fn drop(&mut self) {
        self.cleanup_spill_file();
    }
}

impl InFlightTx {
    fn new_active(xid: u32) -> Self {
        let mut tx = Self::default();
        tx.active = true;
        tx.xid = xid;
        tx
    }

    fn clear_spill_index(&mut self) {
        self.spill_pk_index.clear();
        self.spill_pk_prev.clear();
        self.spill_table_last_truncate_offset.clear();
        self.spill_dirty_keys.clear();
        self.spill_disk_index = None;
    }

    fn mark_spill_index_overflowed(&mut self) {
        self.spill_index_overflowed = true;
        self.clear_spill_index();
    }

    fn promote_spill_index_to_disk(&mut self) -> Result<()> {
        if self.spill_disk_index.is_some() {
            return Ok(());
        }
        let Some(ref spill_path) = self.spill_path else {
            self.mark_spill_index_overflowed();
            return Ok(());
        };
        let bucket_count = if self.spill_pk_index_limit <= 1024 {
            1024
        } else {
            SPILL_DISK_INDEX_BUCKETS
        };
        let mut disk_idx = SpillDiskIndex::create(spill_path, self.spill_file_id, bucket_count)?;
        // Collect all tracked entries in ascending frame order so bucket chains stay newest-first.
        let mut all_entries: Vec<((String, String), SpillIndexEntry)> =
            Vec::with_capacity(self.spill_pk_index.len() + self.spill_pk_prev.len());
        for (k, v) in self.spill_pk_index.drain() {
            all_entries.push((k, v));
        }
        for (k, stack) in self.spill_pk_prev.drain() {
            for e in stack {
                all_entries.push((k.clone(), e));
            }
        }
        all_entries.sort_by_key(|(_, e)| e.frame_idx);
        for (key, entry) in all_entries {
            // A dirty key lost the versions between its RAM stack and its top, so its aborted
            // entries are kept: the disk walk must see that it skipped an aborted (newer) version
            // and fall back to the exact full scan instead of returning an older one (`TRA-34`).
            if self.aborted_subxids.contains(&entry.subxid)
                && !self.spill_dirty_keys.contains(&key)
            {
                continue;
            }
            if !disk_idx.insert(&key.0, &key.1, entry)? {
                self.mark_spill_index_overflowed();
                return Ok(());
            }
        }
        self.spill_disk_index = Some(disk_idx);
        Ok(())
    }

    fn record_spill_index_op(
        &mut self,
        subxid: u32,
        offset: u64,
        frame_idx: u64,
        op: &BufferedTxOp,
    ) -> Result<()> {
        if self.spill_index_overflowed {
            return Ok(());
        }
        match op {
            BufferedTxOp::Truncate { target_table, .. } => {
                let entries = self
                    .spill_table_last_truncate_offset
                    .entry(target_table.clone())
                    .or_default();
                while entries
                    .last()
                    .is_some_and(|(_, sx)| self.aborted_subxids.contains(sx))
                {
                    entries.pop();
                }
                if let Some((last_off, last_sx)) = entries.last_mut()
                    && *last_sx == subxid
                {
                    *last_off = offset;
                } else {
                    entries.push((offset, subxid));
                }
                Ok(())
            }
            BufferedTxOp::Upsert {
                target_table,
                pk_values,
                ..
            }
            | BufferedTxOp::Delete {
                target_table,
                pk_values,
                ..
            } => {
                let is_delete = matches!(op, BufferedTxOp::Delete { .. });
                let pk_canon = pk_canonical_key(pk_values);
                let new_entry = SpillIndexEntry {
                    offset,
                    frame_idx,
                    subxid,
                    is_delete,
                };
                if let Some(ref mut disk_idx) = self.spill_disk_index {
                    if !disk_idx.insert(target_table, &pk_canon, new_entry)? {
                        self.mark_spill_index_overflowed();
                    }
                    return Ok(());
                }
                let key = (target_table.clone(), pk_canon);
                if !self.spill_pk_index.contains_key(&key) {
                    if self.spill_pk_index.len() >= self.spill_pk_index_limit {
                        self.promote_spill_index_to_disk()?;
                        if let Some(ref mut disk_idx) = self.spill_disk_index
                            && !disk_idx.insert(&key.0, &key.1, new_entry)?
                        {
                            self.mark_spill_index_overflowed();
                        }
                        return Ok(());
                    }
                    self.spill_pk_index.insert(key, new_entry);
                    return Ok(());
                }
                let mut prev = self.spill_pk_index.get(&key).copied();
                while let Some(p) = prev
                    && self.aborted_subxids.contains(&p.subxid)
                {
                    if self.spill_dirty_keys.contains(&key) {
                        prev = None;
                        break;
                    }
                    prev = self.spill_pk_prev.get_mut(&key).and_then(Vec::pop);
                }
                if let Some(p) = prev
                    && p.subxid != subxid
                {
                    let stack = self.spill_pk_prev.entry(key.clone()).or_default();
                    if stack.len() >= MAX_SPILL_PK_PREV_DEPTH {
                        self.spill_dirty_keys.insert(key.clone());
                    } else {
                        stack.push(p);
                    }
                }
                self.spill_pk_index.insert(key, new_entry);
                Ok(())
            }
        }
    }

    fn cleanup_spill_file(&mut self) {
        self.spill_writer = None;
        self.spill_reader = None;
        self.spill_writer_dirty = false;
        self.clear_spill_index();
        if let Some(p) = self.spill_path.take() {
            let _ = std::fs::remove_file(&p);
            unregister_active_spill_file(&p);
        }
        self.has_delete_in_spill = false;
        self.spill_truncate_frames_by_source.clear();
        self.spill_bytes = 0;
        self.spill_frames = 0;
        self.spill_index_overflowed = false;
        self.spill_offset_reads = 0;
        self.spill_full_scans = 0;
    }

    /// Record a spilled `TRUNCATE` frame for [`Self::spill_truncate_barriers`].
    fn note_spilled_truncate(&mut self, frame_idx: u64, subxid: u32, op: &BufferedTxOp) {
        if let BufferedTxOp::Truncate {
            source_key: Some(sk),
            ..
        } = op
        {
            self.spill_truncate_frames_by_source
                .entry(sk.clone())
                .or_default()
                .push((frame_idx, subxid));
        }
    }

    /// Frame index of the last `TRUNCATE` per source relation in the spill file, ignoring
    /// `TRUNCATE`s of aborted subtransactions (a rolled-back `TRUNCATE` supersedes nothing).
    fn spill_truncate_barriers(&self) -> HashMap<String, u64> {
        self.spill_truncate_frames_by_source
            .iter()
            .filter_map(|(sk, frames)| {
                frames
                    .iter()
                    .filter(|(_, sx)| !self.aborted_subxids.contains(sx))
                    .map(|(frame_idx, _)| *frame_idx)
                    .max()
                    .map(|frame_idx| (sk.clone(), frame_idx))
            })
            .collect()
    }

    fn reset(&mut self) {
        self.cleanup_spill_file();
        self.active = false;
        self.xid = 0;
        self.final_lsn = 0;
        self.prepare_hold_lsn = 0;
        self.already_applied = false;
        self.commit_ts_pg_us = 0;
        self.gid = None;
        self.ops.clear();
        self.approx_bytes = 0;
        self.total_ops = 0;
        self.aborted_subxids.clear();
    }

    fn is_spilled(&self) -> bool {
        self.spill_path.is_some()
    }

    /// Conservative check: `true` when this transaction's spill file may hold ops for
    /// `target_table` (the spill index is only ever cleared wholesale, and an overflowed or
    /// disk-promoted index answers `true` because its keys are no longer enumerable in RAM).
    /// Used to fail closed on an in-place `RENAME COLUMN` (`TRA-94`).
    fn spill_may_hold_target(&self, target_table: &str) -> bool {
        self.is_spilled()
            && (self.spill_index_overflowed
                || self.spill_disk_index.is_some()
                || self.spill_table_last_truncate_offset.contains_key(target_table)
                || self.spill_pk_index.keys().any(|(t, _)| t == target_table))
    }

    fn spill_frame_aad(
        file_id: u64,
        frame_idx: u64,
        subxid: u32,
        len_u32: u32,
        flags: u8,
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(PG_CDC_SPILL_AAD.len() + 25);
        aad.extend_from_slice(PG_CDC_SPILL_AAD);
        aad.extend_from_slice(&file_id.to_be_bytes());
        aad.extend_from_slice(&frame_idx.to_be_bytes());
        aad.extend_from_slice(&subxid.to_be_bytes());
        aad.extend_from_slice(&len_u32.to_be_bytes());
        aad.push(flags);
        aad
    }

    fn spill_frame_crc(
        file_id: u64,
        frame_idx: u64,
        subxid: u32,
        len_u32: u32,
        plain_len_u32: u32,
        flags: u8,
        payload: &[u8],
    ) -> u32 {
        let mut buf = Vec::with_capacity(33 + payload.len());
        buf.extend_from_slice(PG_CDC_SPILL_MAGIC);
        buf.extend_from_slice(&file_id.to_be_bytes());
        buf.extend_from_slice(&frame_idx.to_be_bytes());
        buf.extend_from_slice(&subxid.to_be_bytes());
        buf.extend_from_slice(&len_u32.to_be_bytes());
        buf.extend_from_slice(&plain_len_u32.to_be_bytes());
        buf.push(flags);
        buf.extend_from_slice(payload);
        crc32c(&buf)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_spill_frame(
        writer: &mut BufWriter<File>,
        file_id: u64,
        frame_idx: u64,
        max_remaining_bytes: u64,
        xid: u32,
        max_tx_spill_bytes: u64,
        subxid: u32,
        op: &BufferedTxOp,
        key_ring: Option<&KeyRing>,
    ) -> Result<u64> {
        let plain = op.to_json_bytes();
        let plain_len_u32 = u32::try_from(plain.len())
            .map_err(|_| DbError::PayloadTooLarge("PG CDC spill op exceeds 4 GiB".into()))?;
        let (flags, payload): (u8, Vec<u8>) = if let Some(kr) = key_ring
            && kr.has_master_key()
        {
            let aad = Self::spill_frame_aad(file_id, frame_idx, subxid, plain_len_u32, 1u8);
            (1u8, kr.encrypt(&aad, &plain)?)
        } else {
            (0u8, plain)
        };
        let frame_bytes = 21u64.saturating_add(payload.len() as u64);
        if frame_bytes > max_remaining_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "spilled PostgreSQL transaction xid={xid} exceeded max_tx_spill_bytes ({max_tx_spill_bytes} bytes)"
            )));
        }
        let len_u32 = u32::try_from(payload.len())
            .map_err(|_| DbError::PayloadTooLarge("PG CDC spill op exceeds 4 GiB".into()))?;
        let crc = Self::spill_frame_crc(
            file_id,
            frame_idx,
            subxid,
            len_u32,
            plain_len_u32,
            flags,
            &payload,
        );
        let mut hdr = [0u8; 21];
        hdr[0..4].copy_from_slice(PG_CDC_SPILL_MAGIC);
        hdr[4..8].copy_from_slice(&subxid.to_be_bytes());
        hdr[8..12].copy_from_slice(&len_u32.to_be_bytes());
        hdr[12..16].copy_from_slice(&plain_len_u32.to_be_bytes());
        hdr[16..20].copy_from_slice(&crc.to_be_bytes());
        hdr[20] = flags;
        writer.write_all(&hdr)?;
        writer.write_all(&payload)?;
        Ok(frame_bytes)
    }

    fn ensure_spill_file(
        &mut self,
        cfg: &PgMirrorConfig,
        metrics: &PgMirrorMetrics,
    ) -> Result<()> {
        if self.spill_writer.is_some() {
            return Ok(());
        }
        let checkpoint_path = &cfg.checkpoint_path;
        let key_ring = cfg.key_ring.as_deref();
        if let Some(parent) = checkpoint_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let seq = PG_SPILL_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_id = now_unix_nanos() ^ seq.rotate_left(32) ^ ((self.xid as u64) << 16);
        let base_name = checkpoint_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("pg_cdc");
        let spill_path = checkpoint_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!(
                ".{base_name}.spill.{}_{}_{}.tmp",
                std::process::id(),
                self.xid,
                seq
            ));
        register_active_spill_file(&spill_path);
        let mut opts = OpenOptions::new();
        opts.create_new(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = match opts.open(&spill_path) {
            Ok(f) => f,
            Err(e) => {
                unregister_active_spill_file(&spill_path);
                return Err(pg_cdc_storage_full_error(
                    "spill",
                    &spill_path,
                    None,
                    e.into(),
                ));
            }
        };
        // Open an independent file description for indexed O(1) reads so seeking `spill_reader`
        // never moves `spill_writer`'s append position (unlike `File::try_clone()` / `dup()`).
        let read_file = match File::open(&spill_path) {
            Ok(f) => f,
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&spill_path);
                unregister_active_spill_file(&spill_path);
                return Err(e.into());
            }
        };
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        self.spill_path = Some(spill_path.clone());
        self.spill_file_id = file_id;
        let mut written_bytes = 0u64;
        let mut frames = 0u64;
        let drained: Vec<(u32, BufferedTxOp)> = std::mem::take(&mut self.ops);
        for (subxid, op) in drained {
            if self.aborted_subxids.contains(&subxid) {
                continue;
            }
            if matches!(op, BufferedTxOp::Delete { .. }) {
                self.has_delete_in_spill = true;
            }
            let frame_offset = written_bytes;
            let frame_idx = frames;
            let write_and_index = Self::write_spill_frame(
                &mut writer,
                file_id,
                frame_idx,
                cfg.max_tx_spill_bytes.saturating_sub(written_bytes),
                self.xid,
                cfg.max_tx_spill_bytes,
                subxid,
                &op,
                key_ring,
            )
            .and_then(|n| {
                self.record_spill_index_op(subxid, frame_offset, frame_idx, &op)?;
                Ok(n)
            });
            match write_and_index {
                Ok(n) => {
                    self.note_spilled_truncate(frame_idx, subxid, &op);
                    written_bytes = written_bytes.saturating_add(n);
                    frames += 1;
                }
                Err(e) => {
                    drop(writer);
                    drop(read_file);
                    self.clear_spill_index();
                    self.spill_path = None;
                    let _ = std::fs::remove_file(&spill_path);
                    unregister_active_spill_file(&spill_path);
                    self.has_delete_in_spill = false;
                    self.spill_truncate_frames_by_source.clear();
                    self.spill_index_overflowed = false;
                    return Err(pg_cdc_storage_full_error(
                        "spill",
                        &spill_path,
                        Some(written_bytes),
                        e,
                    ));
                }
            }
        }
        self.approx_bytes = 0;
        self.spill_writer = Some(writer);
        self.spill_reader = Some(read_file);
        self.spill_writer_dirty = written_bytes > 0;
        self.spill_bytes = written_bytes;
        self.spill_frames = frames;
        metrics.tx_spills_total.fetch_add(1, Ordering::Relaxed);
        metrics
            .tx_spill_bytes_total
            .fetch_add(written_bytes, Ordering::Relaxed);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn push_op(
        &mut self,
        subxid: u32,
        op: BufferedTxOp,
        cfg: &PgMirrorConfig,
        metrics: &PgMirrorMetrics,
    ) -> Result<()> {
        let est = op.approx_bytes();
        if let Some(spill_thresh) = cfg.tx_spill_threshold_bytes {
            if self.is_spilled()
                || self.approx_bytes.saturating_add(est) > spill_thresh
                || self.total_ops >= cfg.max_tx_buffer_ops
            {
                self.ensure_spill_file(cfg, metrics)?;
                if matches!(op, BufferedTxOp::Delete { .. }) {
                    self.has_delete_in_spill = true;
                }
                let file_id = self.spill_file_id;
                let frame_offset = self.spill_bytes;
                let frame_idx = self.spill_frames;
                let remaining = cfg.max_tx_spill_bytes.saturating_sub(self.spill_bytes);
                let xid = self.xid;
                let writer = self.spill_writer.as_mut().ok_or_else(|| {
                    DbError::Storage("PG CDC spill writer unexpectedly absent".into())
                })?;
                let frame_bytes = match Self::write_spill_frame(
                    writer,
                    file_id,
                    frame_idx,
                    remaining,
                    xid,
                    cfg.max_tx_spill_bytes,
                    subxid,
                    &op,
                    cfg.key_ring.as_deref(),
                ) {
                    Ok(n) => n,
                    Err(e) => {
                        let e = match self.spill_path.clone() {
                            Some(p) => {
                                pg_cdc_storage_full_error("spill", &p, Some(self.spill_bytes), e)
                            }
                            None => e,
                        };
                        self.cleanup_spill_file();
                        return Err(e);
                    }
                };
                self.spill_bytes += frame_bytes;
                self.spill_frames += 1;
                self.total_ops += 1;
                self.spill_writer_dirty = true;
                self.note_spilled_truncate(frame_idx, subxid, &op);
                if let Err(e) = self.record_spill_index_op(subxid, frame_offset, frame_idx, &op) {
                    self.cleanup_spill_file();
                    return Err(e);
                }
                metrics
                    .tx_spill_bytes_total
                    .fetch_add(frame_bytes, Ordering::Relaxed);
                return Ok(());
            }
        } else {
            if self.total_ops >= cfg.max_tx_buffer_ops {
                return Err(DbError::PayloadTooLarge(format!(
                    "single PostgreSQL transaction xid={} exceeded max_tx_buffer_ops ({})",
                    self.xid, cfg.max_tx_buffer_ops
                )));
            }
            if self.approx_bytes.saturating_add(est) > cfg.max_tx_buffer_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "single PostgreSQL transaction xid={} exceeded max_tx_buffer_bytes ({} bytes)",
                    self.xid, cfg.max_tx_buffer_bytes
                )));
            }
        }
        self.approx_bytes += est;
        self.total_ops += 1;
        self.ops.push((subxid, op));
        Ok(())
    }

    fn abort_subxid(&mut self, subxid: u32) {
        self.aborted_subxids.insert(subxid);
        if !self.is_spilled() {
            let mut new_bytes = 0usize;
            self.ops.retain(|(sx, op)| {
                if *sx == subxid {
                    false
                } else {
                    new_bytes = new_bytes.saturating_add(op.approx_bytes());
                    true
                }
            });
            self.approx_bytes = new_bytes;
            self.total_ops = self.ops.len();
        }
    }

    /// `TRA-248`/`TRA-252`: after a truncate-and-recopy of `target_table` whose MVCC snapshot
    /// already reflects this transaction, drop the ops it buffered for that table before the
    /// re-copy so they cannot overwrite the copied rows at a higher commit version.
    ///
    /// Returns `false` (nothing removed; the caller must not apply this transaction as buffered)
    /// when it has spilled to disk and its spill file may hold ops for `target_table`, which
    /// cannot be removed in place.
    fn drop_ops_for_target(&mut self, target_table: &str) -> bool {
        if self.spill_may_hold_target(target_table) {
            return false;
        }
        let mut new_bytes = 0usize;
        self.ops.retain(|(_, op)| {
            let op_target = match op {
                BufferedTxOp::Upsert {
                    target_table: t, ..
                }
                | BufferedTxOp::Delete {
                    target_table: t, ..
                }
                | BufferedTxOp::Truncate { target_table: t, .. } => t.as_str(),
            };
            if op_target == target_table {
                false
            } else {
                new_bytes = new_bytes.saturating_add(op.approx_bytes());
                true
            }
        });
        if !self.is_spilled() {
            self.approx_bytes = new_bytes;
            self.total_ops = self.ops.len();
        }
        true
    }

    fn read_verified_spill_frame<R: Read>(
        reader: &mut R,
        file_id: u64,
        frame_idx: u64,
        expected_frames: u64,
        aborted_subxids: &HashSet<u32>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Option<(u32, BufferedTxOp)>> {
        let require_encrypted = key_ring.is_some_and(|kr| kr.has_master_key());
        let mut hdr = [0u8; 21];
        reader.read_exact(&mut hdr).map_err(|e| {
            DbError::Corruption(format!(
                "truncated PG CDC spill header at frame {frame_idx}/{expected_frames}: {e}"
            ))
        })?;
        if &hdr[0..4] != PG_CDC_SPILL_MAGIC {
            return Err(DbError::Corruption(format!(
                "invalid PG CDC spill magic at frame {frame_idx}"
            )));
        }
        let subxid = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let len_u32 = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        let plain_len_u32 = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
        let expected_crc = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
        let flags = hdr[20];
        let len = len_u32 as usize;
        if flags > 1 {
            return Err(DbError::Corruption(format!(
                "invalid PG CDC spill flags {flags} at frame {frame_idx}"
            )));
        }
        if require_encrypted && flags == 0 {
            return Err(DbError::Corruption(format!(
                "unencrypted PG CDC spill frame {frame_idx} (flags=0) rejected under active KMS KeyRing"
            )));
        }
        if len > MAX_PG_WIRE_FRAME_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "PG CDC spill frame {frame_idx} length {len} exceeds wire frame cap"
            )));
        }
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).map_err(|e| {
            DbError::Corruption(format!(
                "truncated PG CDC spill body at frame {frame_idx}: {e}"
            ))
        })?;
        let actual_crc = Self::spill_frame_crc(
            file_id,
            frame_idx,
            subxid,
            len_u32,
            plain_len_u32,
            flags,
            &payload,
        );
        if actual_crc != expected_crc {
            return Err(DbError::Corruption(format!(
                "CRC32C mismatch on PG CDC spill frame {frame_idx}: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
            )));
        }
        if aborted_subxids.contains(&subxid) {
            return Ok(None);
        }
        let plain = if (flags & 1) != 0 {
            let kr = key_ring.ok_or_else(|| {
                DbError::InvalidArgument(
                    "encrypted PG CDC spill frame requires active KMS KeyRing".into(),
                )
            })?;
            let aad = Self::spill_frame_aad(file_id, frame_idx, subxid, plain_len_u32, flags);
            let decrypted = kr.decrypt(&aad, &payload)?;
            if decrypted.len() != plain_len_u32 as usize {
                return Err(DbError::Corruption(format!(
                    "PG CDC spill frame {frame_idx} plaintext length mismatch: expected {plain_len_u32}, got {}",
                    decrypted.len()
                )));
            }
            decrypted
        } else {
            if payload.len() != plain_len_u32 as usize {
                return Err(DbError::Corruption(format!(
                    "PG CDC spill frame {frame_idx} plaintext length mismatch: expected {plain_len_u32}, got {}",
                    payload.len()
                )));
            }
            payload
        };
        let op = BufferedTxOp::from_json_bytes(&plain)?;
        Ok(Some((subxid, op)))
    }

    /// Read and cryptographically verify (length + CRC32C + optional XChaCha20-Poly1305 AEAD +
    /// aborted-subxid skip) a single spilled frame at `offset` in O(1) without scanning the file.
    fn read_spilled_op_at_offset(
        &mut self,
        offset: u64,
        frame_idx: u64,
        key_ring: Option<&KeyRing>,
    ) -> Result<Option<(u32, BufferedTxOp)>> {
        if frame_idx >= self.spill_frames || offset >= self.spill_bytes {
            return Err(DbError::Corruption(format!(
                "PG CDC spill offset {offset} (frame {frame_idx}) out of bounds (bytes={}, frames={})",
                self.spill_bytes, self.spill_frames
            )));
        }
        if self.spill_writer_dirty
            && let Some(ref mut w) = self.spill_writer
        {
            if let Err(e) = w.flush() {
                let spill_path = self.spill_path.clone().unwrap_or_default();
                return Err(pg_cdc_storage_full_error(
                    "spill",
                    &spill_path,
                    Some(self.spill_bytes),
                    e.into(),
                ));
            }
            self.spill_writer_dirty = false;
        }
        if self.spill_reader.is_none() {
            let Some(ref path) = self.spill_path else {
                return Err(DbError::Corruption(
                    "PG CDC spill file missing during indexed TOAST lookup".into(),
                ));
            };
            self.spill_reader = Some(File::open(path)?);
        }
        let file_id = self.spill_file_id;
        let expected_frames = self.spill_frames;
        let reader = self.spill_reader.as_mut().ok_or_else(|| {
            DbError::Storage("PG CDC spill reader unexpectedly absent".into())
        })?;
        reader.seek(SeekFrom::Start(offset))?;
        self.spill_offset_reads = self.spill_offset_reads.saturating_add(1);
        Self::read_verified_spill_frame(
            reader,
            file_id,
            frame_idx,
            expected_frames,
            &self.aborted_subxids,
            key_ring,
        )
    }

    /// Stream all surviving (non-aborted-subxid) ops from the verified spill file one frame at a
    /// time using a fixed 64 KiB `BufReader` — NEVER loading the whole transaction into RAM!
    fn for_each_spilled_op(
        &mut self,
        key_ring: Option<&KeyRing>,
        mut f: impl FnMut(u64, u32, BufferedTxOp) -> Result<()>,
    ) -> Result<()> {
        if let Some(ref mut w) = self.spill_writer {
            if let Err(e) = w.flush() {
                let spill_path = self.spill_path.clone().unwrap_or_default();
                return Err(pg_cdc_storage_full_error(
                    "spill",
                    &spill_path,
                    Some(self.spill_bytes),
                    e.into(),
                ));
            }
            self.spill_writer_dirty = false;
        }
        let Some(ref path) = self.spill_path else {
            return Ok(());
        };
        let file = File::open(path)?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let expected_frames = self.spill_frames;
        let file_id = self.spill_file_id;
        self.spill_full_scans = self.spill_full_scans.saturating_add(1);
        for frame_idx in 0..expected_frames {
            if let Some((subxid, op)) = Self::read_verified_spill_frame(
                &mut reader,
                file_id,
                frame_idx,
                expected_frames,
                &self.aborted_subxids,
                key_ring,
            )? {
                f(frame_idx, subxid, op)?;
            }
        }
        Ok(())
    }

    /// Look up the latest non-aborted op for `(target_table, pk_filters)` in this in-flight
    /// transaction, whether buffered in RAM or spilled to disk (`TRA-34`).
    /// - `Ok(Some(Some(row)))`: latest op in this TX is an `Upsert` with `row`.
    /// - `Ok(Some(None))`: latest op in this TX is a `Delete` or `Truncate` (row absent in TX).
    /// - `Ok(None)`: no non-aborted op in this TX touches `(target_table, pk_filters)`.
    fn find_latest_op_for_toast(
        &mut self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
        key_ring: Option<&KeyRing>,
        mut on_scan_frame: impl FnMut(u64) -> Result<()>,
    ) -> Result<Option<Option<CustomRow>>> {
        if !self.is_spilled() {
            for (sx, op) in self.ops.iter().rev() {
                if self.aborted_subxids.contains(sx) {
                    continue;
                }
                match op {
                    BufferedTxOp::Truncate { target_table: t, .. } if t == target_table => {
                        return Ok(Some(None));
                    }
                    BufferedTxOp::Delete {
                        target_table: t,
                        pk_values,
                        ..
                    } if t == target_table && *pk_values == pk_filters => {
                        return Ok(Some(None));
                    }
                    BufferedTxOp::Upsert {
                        target_table: t,
                        pk_values,
                        row,
                        ..
                    } if t == target_table && *pk_values == pk_filters => {
                        return Ok(Some(Some(row.clone())));
                    }
                    _ => {}
                }
            }
            return Ok(None);
        }

        if !self.spill_index_overflowed {
            let last_trunc_off = self
                .spill_table_last_truncate_offset
                .get(target_table)
                .and_then(|entries| {
                    entries
                        .iter()
                        .rev()
                        .find(|(_, sx)| !self.aborted_subxids.contains(sx))
                        .map(|(off, _)| *off)
                });
            let pk_canon = pk_canonical_key(pk_filters);
            let key = (target_table.to_string(), pk_canon.clone());
            if self.spill_disk_index.is_some() {
                let (key_hash, mut cur_node) = {
                    let idx = self.spill_disk_index.as_ref().unwrap();
                    let kh = idx.key_hash(target_table, &pk_canon);
                    let b = idx.bucket_for(&kh);
                    (kh, idx.buckets[b])
                };
                let is_dirty_key = self.spill_dirty_keys.contains(&key);
                let mut saw_aborted = false;
                while cur_node != 0 {
                    let (node_hash, entry, prev_node) = self
                        .spill_disk_index
                        .as_mut()
                        .unwrap()
                        .read_node(cur_node)?;
                    cur_node = prev_node;
                    if node_hash != key_hash {
                        continue;
                    }
                    if self.aborted_subxids.contains(&entry.subxid) {
                        saw_aborted = true;
                        continue;
                    }
                    if is_dirty_key && saw_aborted {
                        // A dirty key's chain lacks the versions dropped from its full RAM stack,
                        // so after skipping an aborted (newer) version this surviving node may be
                        // older than a dropped one: only the full scan below is exact (`TRA-34`).
                        break;
                    }
                    if last_trunc_off.is_some_and(|t_off| t_off > entry.offset)
                        || entry.is_delete
                    {
                        return Ok(Some(None));
                    }
                    if let Some((_subxid, op)) = self.read_spilled_op_at_offset(
                        entry.offset,
                        entry.frame_idx,
                        key_ring,
                    )? {
                        match op {
                            BufferedTxOp::Upsert {
                                target_table: t,
                                pk_values,
                                row,
                                ..
                            } if t == target_table && pk_values == pk_filters => {
                                return Ok(Some(Some(row)));
                            }
                            BufferedTxOp::Upsert { .. } => {
                                // 128-bit hash collision: keep walking bucket chain.
                                continue;
                            }
                            _ => {
                                return Err(DbError::Corruption(format!(
                                    "PG CDC spill frame {} at offset {} did not match indexed upsert for '{target_table}'",
                                    entry.frame_idx, entry.offset
                                )));
                            }
                        }
                    }
                }
                if !(is_dirty_key && saw_aborted) {
                    return Ok(if last_trunc_off.is_some() {
                        Some(None)
                    } else {
                        None
                    });
                }
            } else {
                let mut need_fallback = false;
                let latest_entry: Option<SpillIndexEntry> =
                    if let Some(&top) = self.spill_pk_index.get(&key) {
                        if !self.aborted_subxids.contains(&top.subxid) {
                            Some(top)
                        } else if self.spill_dirty_keys.contains(&key) {
                            need_fallback = true;
                            None
                        } else {
                            self.spill_pk_prev.get(&key).and_then(|stack| {
                                stack
                                    .iter()
                                    .rev()
                                    .find(|e| !self.aborted_subxids.contains(&e.subxid))
                                    .copied()
                            })
                        }
                    } else {
                        None
                    };

                if !need_fallback {
                    match latest_entry {
                        None => {
                            return Ok(if last_trunc_off.is_some() {
                                Some(None)
                            } else {
                                None
                            });
                        }
                        Some(entry) => {
                            if last_trunc_off.is_some_and(|t_off| t_off > entry.offset)
                                || entry.is_delete
                            {
                                return Ok(Some(None));
                            }
                            if let Some((_subxid, op)) = self.read_spilled_op_at_offset(
                                entry.offset,
                                entry.frame_idx,
                                key_ring,
                            )? {
                                return match op {
                                    BufferedTxOp::Upsert {
                                        target_table: t,
                                        pk_values,
                                        row,
                                        ..
                                    } if t == target_table && pk_values == pk_filters => {
                                        Ok(Some(Some(row)))
                                    }
                                    _ => Err(DbError::Corruption(format!(
                                        "PG CDC spill frame {} at offset {} did not match indexed upsert for '{target_table}'",
                                        entry.frame_idx, entry.offset
                                    ))),
                                };
                            }
                        }
                    }
                }
            }
        }

        let mut latest: Option<Option<CustomRow>> = None;
        self.for_each_spilled_op(key_ring, |frame_idx, _subxid, op| {
            on_scan_frame(frame_idx)?;
            match op {
                BufferedTxOp::Truncate { target_table: t, .. } if t == target_table => {
                    latest = Some(None);
                }
                BufferedTxOp::Delete {
                    target_table: t,
                    pk_values,
                    ..
                } if t == target_table && pk_values == pk_filters => {
                    latest = Some(None);
                }
                BufferedTxOp::Upsert {
                    target_table: t,
                    pk_values,
                    row,
                    ..
                } if t == target_table && pk_values == pk_filters => {
                    latest = Some(Some(row));
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(latest)
    }

    /// Consume and materialize all surviving (non-aborted-subxid) ops from RAM or verified spill
    /// file, without the changes a later `TRUNCATE` of the same source relation supersedes.
    fn take_ops(&mut self, key_ring: Option<&KeyRing>) -> Result<Vec<BufferedTxOp>> {
        if !self.is_spilled() {
            let aborted = std::mem::take(&mut self.aborted_subxids);
            let raw = std::mem::take(&mut self.ops);
            self.approx_bytes = 0;
            self.total_ops = 0;
            return Ok(drop_ops_superseded_by_truncate(
                raw.into_iter()
                    .filter_map(|(sx, op)| if aborted.contains(&sx) { None } else { Some(op) })
                    .collect(),
            ));
        }
        if self.spill_path.is_some() {
            let mut out = Vec::with_capacity(self.spill_frames as usize);
            self.for_each_spilled_op(key_ring, |_idx, _subxid, op| {
                out.push(op);
                Ok(())
            })?;
            self.cleanup_spill_file();
            self.aborted_subxids.clear();
            self.total_ops = 0;
            Ok(drop_ops_superseded_by_truncate(out))
        } else {
            self.cleanup_spill_file();
            Ok(Vec::new())
        }
    }
}

/// Conservative check for whether a PostgreSQL column OID can ever be TOASTed (`'u'` in pgoutput).
/// Known fixed-width inline scalar types are never TOASTed by PostgreSQL; all variable-length,
/// composite, array, or unknown OIDs are conservatively treated as toastable.
fn pg_oid_is_toastable(type_oid: u32) -> bool {
    !matches!(
        type_oid,
        16   // bool
        | 18 // "char"
        | 20 // int8
        | 21 // int2
        | 23 // int4
        | 26 // oid
        | 700 // float4
        | 701 // float8
        | 1082 // date
        | 1083 // time
        | 1114 // timestamp
        | 1184 // timestamptz
        | 1186 // interval
        | 1266 // timetz
        | 2950 // uuid
    )
}

fn rel_has_toastable_cols(rel: &PgRelation) -> bool {
    rel.columns.iter().any(|c| pg_oid_is_toastable(c.type_oid))
}

/// Bounded in-memory hot-row cache accelerating `'u'` unchanged-TOAST hydrations (O(1) hit,
/// strict entry & byte caps, generation-guarded FIFO eviction so hot re-writes never suffer
/// stale-entry eviction or unbounded queue growth, exact invalidation on `Delete` and `Truncate`).
struct ToastRowCache {
    max_entries: usize,
    max_bytes: usize,
    cur_bytes: usize,
    next_gen: u64,
    map: HashMap<(String, String), (CustomRow, usize, u64)>,
    order: VecDeque<((String, String), u64)>,
}

impl ToastRowCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            cur_bytes: 0,
            next_gen: 1,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, target_table: &str, pk_key: &str) -> Option<&CustomRow> {
        self.map
            .get(&(target_table.to_string(), pk_key.to_string()))
            .map(|(r, _, _)| r)
    }

    fn put(&mut self, target_table: &str, pk_key: String, row: CustomRow) {
        if self.max_entries == 0 || self.max_bytes == 0 {
            return;
        }
        let est: usize = row.iter().fold(32usize, |acc, (k, v)| {
            acc.saturating_add(k.len())
                .saturating_add(estimate_json_value_bytes(v))
                .saturating_add(16)
        });
        if est > self.max_bytes {
            return;
        }
        let k = (target_table.to_string(), pk_key);
        if let Some((_, old_est, _)) = self.map.remove(&k) {
            self.cur_bytes = self.cur_bytes.saturating_sub(old_est);
        }
        while (self.map.len() >= self.max_entries || self.cur_bytes + est > self.max_bytes)
            && let Some((evict_k, evict_gen)) = self.order.pop_front()
        {
            if self
                .map
                .get(&evict_k)
                .is_some_and(|(_, _, cur_gen)| *cur_gen == evict_gen)
                && let Some((_, eb, _)) = self.map.remove(&evict_k)
            {
                self.cur_bytes = self.cur_bytes.saturating_sub(eb);
            }
        }
        let entry_gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        self.cur_bytes += est;
        self.map.insert(k.clone(), (row, est, entry_gen));
        self.order.push_back((k, entry_gen));
        if self.order.len() > self.map.len().saturating_mul(2).saturating_add(64) {
            let map_ref = &self.map;
            self.order.retain(|(ek, eg)| {
                map_ref
                    .get(ek)
                    .is_some_and(|(_, _, cur_gen)| *cur_gen == *eg)
            });
        }
    }

    fn remove(&mut self, target_table: &str, pk_key: &str) {
        let k = (target_table.to_string(), pk_key.to_string());
        if let Some((_, eb, _)) = self.map.remove(&k) {
            self.cur_bytes = self.cur_bytes.saturating_sub(eb);
        }
    }

    fn invalidate_table(&mut self, target_table: &str) {
        let mut freed = 0usize;
        self.map.retain(|(t, _), (_, eb, _)| {
            if t == target_table {
                freed = freed.saturating_add(*eb);
                false
            } else {
                true
            }
        });
        self.cur_bytes = self.cur_bytes.saturating_sub(freed);
        self.order.retain(|((t, _), _)| t != target_table);
    }

    fn rename_column(&mut self, target_table: &str, old_name: &str, new_name: &str) {
        for ((t, _), (row, _, _)) in &mut self.map {
            if t == target_table
                && let Some(v) = row.remove(old_name)
            {
                row.insert(new_name.to_string(), v);
            }
        }
    }
}

/// O(1) index over committed-but-unflushed `pending_batches` for unchanged-TOAST hydration.
#[derive(Default)]
struct PendingToastIndex {
    entries: HashMap<(String, String), Option<CustomRow>>,
    truncated_tables: HashSet<String>,
}

impl PendingToastIndex {
    fn record_ops(&mut self, ops: &[BufferedTxOp], toastable_targets: &HashSet<String>) {
        for op in ops {
            match op {
                BufferedTxOp::Upsert {
                    target_table,
                    pk_values,
                    row,
                    ..
                } => {
                    if toastable_targets.contains(target_table) {
                        self.entries.insert(
                            (target_table.clone(), pk_canonical_key(pk_values)),
                            Some(row.clone()),
                        );
                    }
                }
                BufferedTxOp::Delete {
                    target_table,
                    pk_values,
                    ..
                } => {
                    if toastable_targets.contains(target_table) {
                        self.entries.insert(
                            (target_table.clone(), pk_canonical_key(pk_values)),
                            None,
                        );
                    }
                }
                BufferedTxOp::Truncate { target_table, .. } => {
                    self.entries.retain(|(t, _), _| t != target_table);
                    self.truncated_tables.insert(target_table.clone());
                }
            }
        }
    }

    /// Returns `Some(Some(row))` on live pending upsert, `Some(None)` on pending delete/truncate,
    /// or `None` if `(target_table, pk_key)` was not touched in the current pending micro-batch.
    fn lookup(&self, target_table: &str, pk_key: &str) -> Option<Option<&CustomRow>> {
        if let Some(entry) = self
            .entries
            .get(&(target_table.to_string(), pk_key.to_string()))
        {
            return Some(entry.as_ref());
        }
        if self.truncated_tables.contains(target_table) {
            return Some(None);
        }
        None
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.truncated_tables.clear();
    }
}

/// Per-table row batcher used by `flush_committed_batches` and `flush_spilled_tx`.
/// Coalesces interleaved multi-table WAL transactions into one bounded chunk per table while
/// preserving exact commit order within each table and strict barriers around `TRUNCATE`.
struct PerTableRowStager {
    max_chunk_rows: usize,
    max_chunk_bytes: usize,
    max_total_bytes: usize,
    tables: Vec<(String, Vec<CustomRow>, usize)>,
    index: HashMap<String, usize>,
    total_bytes: usize,
}

impl PerTableRowStager {
    fn new(max_chunk_rows: usize, max_chunk_bytes: usize) -> Self {
        let max_chunk_rows = max_chunk_rows.max(1);
        let max_chunk_bytes = max_chunk_bytes.max(1024);
        let max_total_bytes = max_chunk_bytes.saturating_mul(4).max(16 * 1024 * 1024);
        Self {
            max_chunk_rows,
            max_chunk_bytes,
            max_total_bytes,
            tables: Vec::new(),
            index: HashMap::new(),
            total_bytes: 0,
        }
    }

    fn push<F>(
        &mut self,
        target_table: String,
        row: CustomRow,
        row_est: usize,
        flush_table: &mut F,
    ) -> Result<()>
    where
        F: FnMut(&str, Vec<CustomRow>) -> Result<()>,
    {
        let idx = if let Some(&existing) = self.index.get(&target_table) {
            existing
        } else {
            let new_idx = self.tables.len();
            self.index.insert(target_table.clone(), new_idx);
            self.tables.push((target_table, Vec::new(), 0));
            new_idx
        };

        let table_full = {
            let (_, ref rows, bytes) = self.tables[idx];
            !rows.is_empty()
                && (rows.len() >= self.max_chunk_rows
                    || bytes.saturating_add(row_est) > self.max_chunk_bytes)
        };
        if table_full {
            let (tbl, taken, bytes) = {
                let entry = &mut self.tables[idx];
                let taken = std::mem::take(&mut entry.1);
                let bytes = entry.2;
                entry.2 = 0;
                (entry.0.clone(), taken, bytes)
            };
            self.total_bytes = self.total_bytes.saturating_sub(bytes);
            if !taken.is_empty() {
                flush_table(&tbl, taken)?;
            }
        } else if self.total_bytes > 0
            && self.total_bytes.saturating_add(row_est) > self.max_total_bytes
            && let Some((largest_idx, _)) = self
                .tables
                .iter()
                .enumerate()
                .filter(|(_, (_, rows, _))| !rows.is_empty())
                .max_by_key(|(_, (_, _, b))| *b)
        {
            let (tbl, taken, bytes) = {
                let entry = &mut self.tables[largest_idx];
                let taken = std::mem::take(&mut entry.1);
                let bytes = entry.2;
                entry.2 = 0;
                (entry.0.clone(), taken, bytes)
            };
            self.total_bytes = self.total_bytes.saturating_sub(bytes);
            if !taken.is_empty() {
                flush_table(&tbl, taken)?;
            }
        }

        let entry = &mut self.tables[idx];
        entry.1.push(row);
        entry.2 = entry.2.saturating_add(row_est);
        self.total_bytes = self.total_bytes.saturating_add(row_est);
        Ok(())
    }

    fn flush_all<F>(&mut self, flush_table: &mut F) -> Result<()>
    where
        F: FnMut(&str, Vec<CustomRow>) -> Result<()>,
    {
        for (tbl, rows, _) in self.tables.drain(..) {
            if !rows.is_empty() {
                flush_table(&tbl, rows)?;
            }
        }
        self.index.clear();
        self.total_bytes = 0;
        Ok(())
    }
}

struct CachedRelInfo {
    full_key: String,
    target_table: String,
    mirrored: bool,
}

/// Shared monotonic WAL lag tracker synchronized between `run_replication_loop` and the
/// background streaming WAL lag sampler thread (`pg_current_wal_lsn()` / `pg_last_wal_replay_lsn()`).
struct StreamingLagTracker {
    confirmed_lsn: AtomicU64,
    server_wal_end: AtomicU64,
    update_mu: Mutex<()>,
}

impl StreamingLagTracker {
    fn new(confirmed_lsn: u64, initial_wal_end: u64) -> Self {
        Self {
            confirmed_lsn: AtomicU64::new(confirmed_lsn),
            server_wal_end: AtomicU64::new(initial_wal_end.max(confirmed_lsn)),
            update_mu: Mutex::new(()),
        }
    }

    fn current_wal_end(&self) -> u64 {
        self.server_wal_end.load(Ordering::Acquire)
    }

    fn observe_server_wal_end(&self, wal_end: u64) -> u64 {
        if wal_end == 0 {
            return self.server_wal_end.load(Ordering::Acquire);
        }
        self.server_wal_end
            .fetch_max(wal_end, Ordering::AcqRel)
            .max(wal_end)
    }

    fn record_and_publish(
        &self,
        metrics: &PgMirrorMetrics,
        server_wal_end: u64,
        confirmed_lsn: u64,
        max_lag_alert: Option<u64>,
    ) -> (u64, u64) {
        let _guard = self.update_mu.lock().ok();
        let eff_confirmed = if confirmed_lsn > 0 {
            self.confirmed_lsn
                .fetch_max(confirmed_lsn, Ordering::AcqRel)
                .max(confirmed_lsn)
        } else {
            self.confirmed_lsn.load(Ordering::Acquire)
        };
        let eff_wal_end = self
            .server_wal_end
            .fetch_max(server_wal_end.max(eff_confirmed), Ordering::AcqRel)
            .max(server_wal_end)
            .max(eff_confirmed);
        metrics.update_lag(eff_wal_end, eff_confirmed, max_lag_alert);
        (eff_wal_end, eff_confirmed)
    }
}

/// Order-independent 256-bit cryptographic row-set digest (`XOR` + `wrapping_add` over per-row
/// SHA-256 canonical hashes) — catches any 1-bit divergence in any column of any row!
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgRowSetDigest {
    pub row_count: u64,
    pub xor_hash: [u8; 32],
    pub sum_lanes: [u64; 4],
}

impl PgRowSetDigest {
    pub fn add_row(&mut self, pk_key: &str, canonical_row: &str) {
        let mut buf = Vec::with_capacity(pk_key.len() + 1 + canonical_row.len());
        buf.extend_from_slice(pk_key.as_bytes());
        buf.push(0x1f);
        buf.extend_from_slice(canonical_row.as_bytes());
        let h = sha256(&buf);
        for (dst, src) in self.xor_hash.iter_mut().zip(h.iter()) {
            *dst ^= *src;
        }
        for (dst, chunk) in self.sum_lanes.iter_mut().zip(h.as_chunks::<8>().0) {
            *dst = dst.wrapping_add(u64::from_le_bytes(*chunk));
        }
        self.row_count = self.row_count.saturating_add(1);
    }

    pub fn to_hex(&self) -> String {
        let mut combined = [0u8; 64];
        combined[0..32].copy_from_slice(&self.xor_hash);
        for (i, lane) in self.sum_lanes.iter().enumerate() {
            combined[32 + i * 8..32 + (i + 1) * 8].copy_from_slice(&lane.to_le_bytes());
        }
        hex_lower(&sha256(&combined))
    }
}

/// Cryptographic deep row-content parity report comparing PostgreSQL vs TrajectDB across all
/// columns (not just row counts) with exact diverging PK localization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgDeepParityReport {
    pub schema: String,
    pub pg_table: String,
    pub target_table: String,
    pub pg_row_count: u64,
    pub trajectdb_row_count: u64,
    pub pg_digest_hex: String,
    pub trajectdb_digest_hex: String,
    pub matched: bool,
    pub missing_in_trajectdb: Vec<String>,
    pub extra_in_trajectdb: Vec<String>,
    pub mismatched_pks: Vec<String>,
    /// PostgreSQL WAL LSN recorded at the `REPEATABLE READ` snapshot used for this parity scan
    /// (`0` if unavailable, e.g. mock PG server without `pg_current_wal_lsn()`).
    pub pg_read_lsn: u64,
    /// Mirror checkpoint `confirmed_flush_lsn` recorded right after waiting for catch-up during
    /// [`PgMirrorRunner::verify_parity_deep`].
    pub confirmed_flush_lsn: u64,
    /// True iff `pg_read_lsn == 0 || confirmed_flush_lsn >= pg_read_lsn` (the mirror had caught up
    /// to the PostgreSQL snapshot horizon before TrajectDB was scanned).
    pub caught_up: bool,
}

/// Compute strictly disjoint PostgreSQL physical heap `CTID` page ranges `[start_page, end_page)`
/// for parallel multi-worker `EXPORT_SNAPSHOT` copying (`end_page == None` on the final chunk so
/// any page appended before the snapshot horizon is guaranteed included!).
pub fn compute_ctid_ranges(total_pages: u64, workers: usize) -> Vec<(u64, Option<u64>)> {
    let w = workers.max(1);
    if w == 1 || total_pages < (w as u64).saturating_mul(4) {
        return vec![(0, None)];
    }
    let chunk = total_pages.div_ceil(w as u64).max(1);
    let mut out = Vec::with_capacity(w);
    let mut cur = 0u64;
    while cur < total_pages {
        let next = cur.saturating_add(chunk);
        if next >= total_pages || out.len() + 1 == w {
            out.push((cur, None));
            break;
        }
        out.push((cur, Some(next)));
        cur = next;
    }
    if out.is_empty() {
        out.push((0, None));
    }
    out
}

/// Canonical row digest representation across a fixed ordered column list (normalizes int/float
/// JSON representations deterministically so PG text & TrajectDB columnar values hash identically).
fn canonical_row_values_str(row: &CustomRow, cols: &[String]) -> String {
    let arr: Vec<JsonValue> = cols
        .iter()
        .map(|c| match row.get(c) {
            None | Some(JsonValue::Null) => JsonValue::Null,
            Some(JsonValue::Float(f)) if f.fract() == 0.0 && f.abs() < (1i64 << 53) as f64 => {
                JsonValue::Int(*f as i64)
            }
            Some(other) => other.clone(),
        })
        .collect();
    JsonValue::Array(arr).to_canonical_string()
}

/// Parity reconciliation summary for one mirrored PostgreSQL table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTableParityReport {
    pub schema: String,
    pub pg_table: String,
    pub target_table: String,
    pub pg_row_count: u64,
    pub trajectdb_row_count: u64,
    pub matched: bool,
}

#[derive(Debug, Clone, Default)]
struct PgSlotStatus {
    exists: bool,
    wal_status: Option<String>,
    conflicting: bool,
    invalidation_reason: Option<String>,
}

impl PgSlotStatus {
    fn is_invalidated(&self) -> bool {
        self.wal_status.as_deref() == Some("lost")
            || self.conflicting
            || self
                .invalidation_reason
                .as_deref()
                .is_some_and(|r| !r.is_empty())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PgPublicationTableFilter {
    /// `Some(set)` when PostgreSQL 15+ `pg_publication_tables.attnames` lists published columns.
    /// `None` on PostgreSQL < 15, minimal mock servers, or when any publication entry is unfiltered.
    published_columns: Option<BTreeSet<String>>,
    /// `true` only when every matching publication entry for this table declared an explicit
    /// PostgreSQL 15+ column list (`pg_publication_rel.prattrs IS NOT NULL`). When `false`,
    /// `pg_publication_tables.attnames` still omits generated columns on PostgreSQL 15–17 even
    /// though the user published the whole table (`FOR TABLE t` / `FOR ALL TABLES`), so
    /// unpublished generated columns must still fail closed.
    has_explicit_column_list: bool,
    /// `Some(expr)` when PostgreSQL 15+ `pg_publication_tables.rowfilter` restricts published rows.
    /// Multiple non-null filters for the same table are combined with `OR`; if any publication entry
    /// has a `NULL` row filter, all rows are published (`None`).
    row_filter: Option<String>,
}

fn is_missing_pg15_pub_filter_col_error(err: &DbError) -> bool {
    let msg = err.to_string();
    msg.contains("attnames") || msg.contains("rowfilter")
}

/// Detect whether `publication_name` publishes stored generated columns (`pg_publication.pubgencols = 's'`).
/// PostgreSQL 17 and earlier never publish generated columns over `pgoutput`.
fn fetch_publication_publishes_stored_generated_on_conn(
    sql_conn: &mut PgWireClient,
    publication_name: &str,
) -> bool {
    if sql_conn.server_version_num() < 180_000 {
        return false;
    }
    let escaped = publication_name.replace('\'', "''");
    let q = format!("SELECT pubgencols::text FROM pg_publication WHERE pubname = '{escaped}'");
    match sql_conn.simple_query(&q) {
        Ok(res) => {
            res.first()
                .and_then(|r| r.rows.first())
                .and_then(|row| row.first())
                .and_then(|v| v.as_deref())
                .map(str::trim)
                == Some("s")
        }
        Err(_) => false,
    }
}

fn parse_pg_pub_attnames(raw: &str) -> Result<BTreeSet<String>> {
    let val = json::parse(raw).map_err(|e| {
        DbError::Storage(format!(
            "failed to parse PostgreSQL publication attnames JSON '{raw}': {e}"
        ))
    })?;
    let arr = val.as_array().ok_or_else(|| {
        DbError::Storage(format!(
            "PostgreSQL publication attnames JSON was not an array: '{raw}'"
        ))
    })?;
    let mut cols = BTreeSet::new();
    for item in arr {
        let name = item.as_str().ok_or_else(|| {
            DbError::Storage(format!(
                "PostgreSQL publication attnames JSON contained non-string element: {item:?}"
            ))
        })?;
        cols.insert(name.to_string());
    }
    Ok(cols)
}

type PgPublicationTableRow = (String, String, Option<String>, Option<String>, Option<bool>);

fn merge_pg_publication_table_rows(
    rows: &[PgPublicationTableRow],
) -> Result<BTreeMap<String, PgPublicationTableFilter>> {
    type PubRuleSpecs<'a> = Vec<(&'a Option<String>, &'a Option<String>, Option<bool>)>;
    let mut grouped: BTreeMap<String, PubRuleSpecs<'_>> = BTreeMap::new();
    for (schema, table, attnames, rowfilter, explicit_col_list) in rows {
        grouped
            .entry(format!("{schema}.{table}"))
            .or_default()
            .push((attnames, rowfilter, *explicit_col_list));
    }
    let mut out = BTreeMap::new();
    for (key, entries) in grouped {
        let mut published_columns: Option<BTreeSet<String>> = Some(BTreeSet::new());
        let mut has_explicit_column_list = true;
        let mut saw_unfiltered_rows = false;
        let mut row_filters: Vec<String> = Vec::new();
        for (attnames_opt, rowfilter_opt, explicit_opt) in entries {
            match attnames_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => {
                    let parsed = parse_pg_pub_attnames(raw)?;
                    if let Some(ref mut acc) = published_columns {
                        acc.extend(parsed);
                    }
                    // When the server reported `prattrs IS NOT NULL`, honor it directly; when
                    // absent (e.g. legacy 4-column mock rows), treat a supplied `attnames` list
                    // as explicit so existing unit tests stay unchanged.
                    if explicit_opt == Some(false) {
                        has_explicit_column_list = false;
                    }
                }
                None => {
                    published_columns = None;
                    has_explicit_column_list = false;
                }
            }
            match rowfilter_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(expr) => {
                    if !row_filters.iter().any(|existing| existing == expr) {
                        row_filters.push(expr.to_string());
                    }
                }
                None => {
                    saw_unfiltered_rows = true;
                }
            }
        }
        let row_filter = if saw_unfiltered_rows || row_filters.is_empty() {
            None
        } else if row_filters.len() == 1 {
            row_filters.into_iter().next()
        } else {
            Some(
                row_filters
                    .into_iter()
                    .map(|e| format!("({e})"))
                    .collect::<Vec<_>>()
                    .join(" OR "),
            )
        };
        out.insert(
            key,
            PgPublicationTableFilter {
                published_columns,
                has_explicit_column_list,
                row_filter,
            },
        );
    }
    Ok(out)
}

fn build_pg_snapshot_copy_sql(
    schema: &str,
    pg_table: &str,
    col_list: &[String],
    ctid_predicate: Option<&str>,
    row_filter: Option<&str>,
) -> String {
    let cols = col_list.join(", ");
    let ctid = ctid_predicate.map(str::trim).filter(|s| !s.is_empty());
    let rf = row_filter.map(str::trim).filter(|s| !s.is_empty());
    match (ctid, rf) {
        (None, None) => format!(
            "COPY (SELECT {cols} FROM \"{schema}\".\"{pg_table}\") TO STDOUT (FORMAT text)"
        ),
        (Some(c), None) => format!(
            "COPY (SELECT {cols} FROM \"{schema}\".\"{pg_table}\" WHERE {c}) TO STDOUT (FORMAT text)"
        ),
        (None, Some(f)) => format!(
            "COPY (SELECT {cols} FROM \"{schema}\".\"{pg_table}\" WHERE ({f})) TO STDOUT (FORMAT text)"
        ),
        (Some(c), Some(f)) => format!(
            "COPY (SELECT {cols} FROM \"{schema}\".\"{pg_table}\" WHERE ({c}) AND ({f})) TO STDOUT (FORMAT text)"
        ),
    }
}

fn build_pg_count_sql(schema: &str, pg_table: &str, row_filter: Option<&str>) -> String {
    match row_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(f) => format!("SELECT COUNT(*) FROM \"{schema}\".\"{pg_table}\" WHERE ({f})"),
        None => format!("SELECT COUNT(*) FROM \"{schema}\".\"{pg_table}\""),
    }
}

/// Production-hardened PostgreSQL Logical Replication (`pgoutput`) CDC Mirror runner.
pub struct PgMirrorRunner {
    cfg: PgMirrorConfig,
    sink: Arc<dyn PgCdcSink>,
    metrics: Arc<PgMirrorMetrics>,
    checkpoint: Mutex<PgMirrorCheckpoint>,
    last_remote_checkpoint_put: Mutex<Option<Instant>>,
    /// Tracks columns dropped online via `ALTER TABLE ... DROP COLUMN` (`"schema.table" -> {col -> old_oid}`).
    dropped_columns: Mutex<HashMap<String, HashMap<String, u32>>>,
    /// Columns a `Relation` message reset by an `attnum` change in this runner, with the live
    /// attnum recorded for them (`"schema.table" -> {col -> attnum}`). The live `pg_attribute`
    /// lookup can be ahead of the decoded WAL, so the `DROP` of the old column can still follow
    /// in the stream while that recorded attnum is live under the same name; that `DROP` is
    /// applied, not refused as a live attnum (`TRA-252`).
    attnum_resets_ahead: Mutex<HashMap<String, HashMap<String, i16>>>,
    /// Per-table column DDL identity (`atttypmod`, `attnum`) captured during `introspect_and_create_table`.
    introspected_ddl_cache: Mutex<BTreeMap<String, PgTableColumnDdlState>>,
    /// True until a PostgreSQL < 15 server reports that `pg_publication_tables` lacks
    /// `attnames` / `rowfilter` columns.
    pub_filters_supported: AtomicBool,
    /// Cached PostgreSQL 15+ publication column lists and row filters keyed by `"schema.table"`.
    pub_table_filters: Mutex<BTreeMap<String, PgPublicationTableFilter>>,
    /// True when the connected PostgreSQL 18+ publication publishes stored generated columns
    /// (`pg_publication.pubgencols = 's'`).
    pub_publishes_stored_generated: AtomicBool,
    /// True once `pub_publishes_stored_generated` has been queried for the active connection /
    /// publication so repeated table introspections and live attnum lookups reuse the cached value.
    pub_publishes_stored_generated_checked: AtomicBool,
    /// Tracks whether the DLQ table has already been created lazily.
    dlq_initialized: AtomicBool,
    /// True when the connected PostgreSQL server exposes full `pg_publication.oid` catalog columns
    /// (always true on real PostgreSQL; false on minimal scripted mock servers).
    pg_catalog_available: AtomicBool,
    /// Tracks whether a durable checkpoint was loaded at startup or persisted by this runner
    /// (so slot ownership is known before any mid-snapshot crash reset).
    checkpoint_loaded: AtomicBool,
    /// Monotonic truncate epoch incremented whenever `TRUNCATE TABLE` is executed on the sink,
    /// mixed into content-bound chunk `Idempotency-Key`s so post-TRUNCATE replays never collide
    /// with cached pre-TRUNCATE 2xx responses.
    truncate_epoch: AtomicU64,
    /// Test-only one-shot fault armed via `PgMirrorRunner::arm_reset_fault_for_test`
    /// (`0` = disarmed, otherwise `PgResetFaultPoint::code`); never set by config, CLI or env.
    reset_fault_armed: AtomicUsize,
    /// `(schema.table, message)` of a row-size COPY error raised in the current session. When the
    /// session ends with that error, it is written to the halt marker.
    copy_halt: Mutex<Option<(String, String)>>,
    /// Set once `--clear-halt` has deleted the halt marker in this process.
    halt_cleared: AtomicBool,
    /// Set once an Object Store read found no halt marker; later sessions read the local marker
    /// only. Reset whenever this process writes a marker.
    halt_remote_absent: AtomicBool,
}

/// Points inside the mid-snapshot crash reset (`TRA-93`) where a test can inject a stop through
/// `PgMirrorRunner::arm_reset_fault_for_test`. Every TRUNCATE of the reset already goes through
/// `PgCdcSink::execute_ddl`, so a wrapping test sink covers failures during each TRUNCATE.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgResetFaultPoint {
    /// Right after `DROP_REPLICATION_SLOT` succeeded (reached only when the stale slot existed),
    /// before the cleared checkpoint is persisted.
    AfterSlotDrop,
    /// After every target TRUNCATE (and the slot drop, if any) succeeded, immediately before the
    /// cleared checkpoint is persisted.
    BeforeCheckpointSave,
    /// Not part of the reset: in the halt after a row the mirror could not copy, right after the
    /// local halt marker is fsynced. The halt stops there, as if the process were killed: no
    /// Object Store copy, no TRUNCATE and no slot drop.
    AfterHaltMarkerSave,
}

impl PgResetFaultPoint {
    fn code(self) -> usize {
        match self {
            PgResetFaultPoint::AfterSlotDrop => 1,
            PgResetFaultPoint::BeforeCheckpointSave => 2,
            PgResetFaultPoint::AfterHaltMarkerSave => 3,
        }
    }
}

impl PgMirrorRunner {
    /// Test-only seam (`TRA-93`): arm a ONE-SHOT injected stop at `point` inside the mid-snapshot
    /// crash reset. When the reset next reaches `point`, the session returns a transient
    /// `DbError::Http` without persisting anything (the state a crash at that point leaves behind),
    /// and `run_until_shutdown` reconnects and retries from the durable checkpoint.
    #[doc(hidden)]
    pub fn arm_reset_fault_for_test(&self, point: PgResetFaultPoint) {
        self.reset_fault_armed.store(point.code(), Ordering::Release);
    }

    /// Test-only: `true` while an armed reset fault has not fired yet.
    #[doc(hidden)]
    pub fn reset_fault_pending_for_test(&self) -> bool {
        self.reset_fault_armed.load(Ordering::Acquire) != 0
    }

    fn maybe_inject_reset_fault(&self, point: PgResetFaultPoint) -> Result<()> {
        if self
            .reset_fault_armed
            .compare_exchange(point.code(), 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Err(DbError::Http(format!(
                "injected stop in mid-snapshot reset at {point:?} for slot '{}'",
                self.cfg.slot_name
            )));
        }
        Ok(())
    }
}

/// Minimum gap between two non-forced remote checkpoint PUTs (GCS allows about one write per
/// second to one object). Forced saves ignore it.
const MIN_REMOTE_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(2);

/// Minimum gap between two Object Store checkpoint GETs inside the deep-parity catch-up wait.
const REMOTE_CHECKPOINT_RELOAD_POLL_INTERVAL: Duration = Duration::from_millis(250);

impl PgMirrorRunner {
    #[allow(clippy::too_many_arguments)]
    pub fn new(cfg: PgMirrorConfig, sink: Arc<dyn PgCdcSink>) -> Result<Self> {
        cfg.validate()?;
        sweep_orphan_spill_files(&cfg.checkpoint_path);
        let loaded_opt = PgMirrorCheckpoint::load(
            &cfg.checkpoint_path,
            cfg.key_ring.as_deref(),
            cfg.checkpoint_object_store.as_ref(),
        )?;
        let checkpoint_loaded = loaded_opt.is_some();
        let loaded = loaded_opt.unwrap_or_else(|| PgMirrorCheckpoint {
            slot_name: cfg.slot_name.clone(),
            publication_name: cfg.publication_name.clone(),
            ..PgMirrorCheckpoint::default()
        });
        let metrics = Arc::new(PgMirrorMetrics::default());
        metrics
            .confirmed_flush_lsn
            .store(loaded.confirmed_flush_lsn, Ordering::Release);
        metrics
            .snapshot_complete
            .store(loaded.snapshot_complete, Ordering::Release);
        metrics
            .tx_committed_total
            .store(loaded.tx_committed_total, Ordering::Relaxed);
        Ok(Self {
            cfg,
            sink,
            metrics,
            checkpoint: Mutex::new(loaded),
            last_remote_checkpoint_put: Mutex::new(None),
            dropped_columns: Mutex::new(HashMap::new()),
            attnum_resets_ahead: Mutex::new(HashMap::new()),
            introspected_ddl_cache: Mutex::new(BTreeMap::new()),
            pub_filters_supported: AtomicBool::new(true),
            pub_table_filters: Mutex::new(BTreeMap::new()),
            pub_publishes_stored_generated: AtomicBool::new(false),
            pub_publishes_stored_generated_checked: AtomicBool::new(false),
            dlq_initialized: AtomicBool::new(false),
            pg_catalog_available: AtomicBool::new(false),
            checkpoint_loaded: AtomicBool::new(checkpoint_loaded),
            truncate_epoch: AtomicU64::new(0),
            reset_fault_armed: AtomicUsize::new(0),
            copy_halt: Mutex::new(None),
            halt_cleared: AtomicBool::new(false),
            halt_remote_absent: AtomicBool::new(false),
        })
    }

    pub fn metrics(&self) -> Arc<PgMirrorMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn checkpoint_snapshot(&self) -> Result<PgMirrorCheckpoint> {
        let ck = self
            .checkpoint
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if (!ck.slot_name.is_empty() && ck.slot_name != self.cfg.slot_name)
            || (!ck.publication_name.is_empty()
                && ck.publication_name != self.cfg.publication_name)
        {
            return Err(DbError::InvalidArgument(format!(
                "checkpoint '{}' is bound to slot '{}' and publication '{}', but mirror requested slot '{}' and publication '{}'",
                self.cfg.checkpoint_path.display(),
                ck.slot_name,
                ck.publication_name,
                self.cfg.slot_name,
                self.cfg.publication_name
            )));
        }
        Ok(ck.clone())
    }

    /// Re-read the stored checkpoint so non-streaming one-shot runners (`--verify-parity-deep`,
    /// `--heal-drift`) see progress that a separate worker saved after this runner was built.
    ///
    /// Reads the local `PGCD01` file at `checkpoint_path` and, when `checkpoint_object_store` is
    /// configured, the Object Store copy as well. It never writes either copy. A stored copy
    /// replaces the in-memory checkpoint only when its `confirmed_flush_lsn` is higher (or equal
    /// with more tracked tables), so a newer in-process checkpoint is never rolled back. A worker
    /// on another host that persists only through the object store becomes visible after its next
    /// remote PUT; its non-forced saves PUT at most once per `MIN_REMOTE_CHECKPOINT_INTERVAL`.
    fn reload_checkpoint_from_disk(&self) -> Result<PgMirrorCheckpoint> {
        self.reload_stored_checkpoint(true)
    }

    /// `reload_checkpoint_from_disk` with the Object Store GET made optional, so the catch-up
    /// poll loop in `verify_parity_deep` can re-read the local file on every poll and the remote
    /// copy less often.
    fn reload_stored_checkpoint(&self, include_remote: bool) -> Result<PgMirrorCheckpoint> {
        let local_opt = PgMirrorCheckpoint::load(
            &self.cfg.checkpoint_path,
            self.cfg.key_ring.as_deref(),
            None,
        )?;
        let remote_opt = match self.cfg.checkpoint_object_store.as_ref() {
            Some(remote) if include_remote => {
                PgMirrorCheckpoint::load_remote_only(self.cfg.key_ring.as_deref(), remote)?
            }
            _ => None,
        };
        let mut ck = self
            .checkpoint
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        for (stored_opt, from_remote) in [(local_opt, false), (remote_opt, true)] {
            let Some(stored_ck) = stored_opt else {
                continue;
            };
            if (!stored_ck.slot_name.is_empty() && stored_ck.slot_name != self.cfg.slot_name)
                || (!stored_ck.publication_name.is_empty()
                    && stored_ck.publication_name != self.cfg.publication_name)
            {
                let source = match (from_remote, self.cfg.checkpoint_object_store.as_ref()) {
                    (true, Some((_, key))) => format!("checkpoint object '{key}'"),
                    _ => format!("checkpoint '{}'", self.cfg.checkpoint_path.display()),
                };
                return Err(DbError::InvalidArgument(format!(
                    "{source} is bound to slot '{}' and publication '{}', but mirror requested slot '{}' and publication '{}'",
                    stored_ck.slot_name,
                    stored_ck.publication_name,
                    self.cfg.slot_name,
                    self.cfg.publication_name
                )));
            }
            if stored_ck.confirmed_flush_lsn > ck.confirmed_flush_lsn
                || (stored_ck.confirmed_flush_lsn == ck.confirmed_flush_lsn
                    && stored_ck.tables.len() > ck.tables.len())
            {
                self.metrics
                    .confirmed_flush_lsn
                    .store(stored_ck.confirmed_flush_lsn, Ordering::Release);
                self.metrics
                    .snapshot_complete
                    .store(stored_ck.snapshot_complete, Ordering::Release);
                self.metrics
                    .tx_committed_total
                    .store(stored_ck.tx_committed_total, Ordering::Relaxed);
                *ck = stored_ck;
            }
        }
        if (!ck.slot_name.is_empty() && ck.slot_name != self.cfg.slot_name)
            || (!ck.publication_name.is_empty()
                && ck.publication_name != self.cfg.publication_name)
        {
            return Err(DbError::InvalidArgument(format!(
                "checkpoint '{}' is bound to slot '{}' and publication '{}', but mirror requested slot '{}' and publication '{}'",
                self.cfg.checkpoint_path.display(),
                ck.slot_name,
                ck.publication_name,
                self.cfg.slot_name,
                self.cfg.publication_name
            )));
        }
        Ok(ck.clone())
    }

    fn merge_introspected_ddl_into_checkpoint(&self, ck: &mut PgMirrorCheckpoint) {
        if let Ok(cache) = self.introspected_ddl_cache.lock() {
            for (key, cached) in cache.iter() {
                if !ck.tables.contains_key(key) {
                    continue;
                }
                let entry = ck.table_column_ddl.entry(key.clone()).or_default();
                if entry.type_mods.is_empty() && !cached.type_mods.is_empty() {
                    entry.type_mods = cached.type_mods.clone();
                }
                if entry.attnums.is_empty() && !cached.attnums.is_empty() {
                    entry.attnums = cached.attnums.clone();
                }
            }
        }
    }

    fn save_checkpoint_opts(&self, ck: &PgMirrorCheckpoint, force_remote: bool) -> Result<()> {
        let mut ck_with_ddl = ck.clone();
        self.merge_introspected_ddl_into_checkpoint(&mut ck_with_ddl);
        let ck = &ck_with_ddl;
        let previous_confirmed_flush_lsn =
            self.checkpoint.lock().ok().map(|g| g.confirmed_flush_lsn);
        // 1. Always fsync local atomic `0600` `PGCD01` file FIRST and update in-memory state.
        ck.save(&self.cfg.checkpoint_path, self.cfg.key_ring.as_deref(), None)
            .map_err(|e| {
                pg_cdc_storage_full_error("checkpoint", &self.cfg.checkpoint_path, None, e)
            })?;
        self.checkpoint_loaded.store(true, Ordering::Release);
        if let Ok(mut g) = self.checkpoint.lock() {
            *g = ck.clone();
        }
        // A drift-repair record is only used at the checkpoint position it names. Once the
        // checkpoint advances, an unreadable record beside it is deleted, so it cannot block
        // every later repair.
        if previous_confirmed_flush_lsn.is_some_and(|prev| ck.confirmed_flush_lsn > prev)
            && let Err(e) = remove_unreadable_heal_record(
                &heal_record_path(&self.cfg.checkpoint_path),
                self.cfg.key_ring.as_deref(),
            )
        {
            self.metrics.record_error(format!(
                "could not delete the unreadable drift repair record beside the checkpoint: {e}"
            ));
        }
        // 2. Mirror to remote ObjectStore only when forced (snapshot complete, schema evolution,
        //    graceful shutdown) OR >= 2 seconds elapsed since last remote PUT (respects GCS's
        //    1-write/sec per-object rate limit).
        if let Some((ref store, ref key)) = self.cfg.checkpoint_object_store {
            let should_put = if force_remote {
                true
            } else {
                self.last_remote_checkpoint_put.lock().ok().is_none_or(|g| {
                    g.is_none_or(|ts| ts.elapsed() >= MIN_REMOTE_CHECKPOINT_INTERVAL)
                })
            };
            if should_put {
                let put_res = std::fs::read(&self.cfg.checkpoint_path)
                    .map_err(DbError::Io)
                    .and_then(|sealed| store.put(key, &sealed));
                match put_res {
                    Ok(()) => {
                        if let Ok(mut g) = self.last_remote_checkpoint_put.lock() {
                            *g = Some(Instant::now());
                        }
                    }
                    Err(e) => {
                        if force_remote {
                            return Err(e);
                        }
                        // Non-forced periodic remote PUT failed transiently after local fsync
                        // succeeded: record metric and keep streaming instead of tearing down PG.
                        self.metrics.record_error(format!(
                            "transient remote checkpoint PUT failed (local checkpoint fsynced): {e}"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Run continuous CDC mirroring (transactional snapshot if needed -> continuous WAL streaming
    /// with exponential-backoff auto-reconnect) until `shutdown` becomes `true`.
    pub fn run_until_shutdown(&self, shutdown: Arc<AtomicBool>) -> Result<()> {
        let mut backoff = self.cfg.reconnect_base_delay;
        while !shutdown.load(Ordering::Acquire) {
            let entered_streaming = AtomicBool::new(false);
            match self.run_single_session_tracked(&shutdown, &entered_streaming) {
                Ok(()) => {
                    self.metrics.ready.store(false, Ordering::Release);
                    if shutdown.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    // Session ended cleanly without shutdown (e.g. server switchover): reconnect!
                    if entered_streaming.load(Ordering::Acquire) {
                        backoff = self.cfg.reconnect_base_delay;
                    }
                    self.metrics.reconnects_total.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    self.metrics.ready.store(false, Ordering::Release);
                    self.metrics.record_error(e.to_string());
                    if shutdown.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    // Fail fast on non-recoverable permission, configuration, or permanent
                    // checkpoint/slot/2PC/schema/TOAST corruption errors; keep transient spill,
                    // unknown-relation, COPY-DDL-race, and I/O errors retryable so reconnect recovers.
                    if is_fatal_cdc_error(&e) {
                        return Err(e);
                    }
                    if entered_streaming.load(Ordering::Acquire) {
                        backoff = self.cfg.reconnect_base_delay;
                    }
                    self.metrics.reconnects_total.fetch_add(1, Ordering::Relaxed);
                }
            }
            let jitter_ms = now_unix_nanos() % 150;
            let sleep_dur = backoff + Duration::from_millis(jitter_ms);
            let deadline = Instant::now() + sleep_dur;
            while Instant::now() < deadline && !shutdown.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(50));
            }
            backoff = (backoff * 2).min(self.cfg.reconnect_max_delay);
        }
        Ok(())
    }

    /// Run one full bootstrap + snapshot + WAL streaming session (returns `Ok(())` on graceful
    /// shutdown or `Err` on transient drop so [`run_until_shutdown`] can reconnect cleanly).
    pub fn run_single_session(&self, shutdown: &AtomicBool) -> Result<()> {
        let entered_streaming = AtomicBool::new(false);
        self.run_single_session_tracked(shutdown, &entered_streaming)
    }

    fn run_single_session_tracked(
        &self,
        shutdown: &AtomicBool,
        entered_streaming: &AtomicBool,
    ) -> Result<()> {
        // A row the mirror could not copy stopped an earlier run: refuse before touching
        // PostgreSQL or the sink, so a restart never truncates and copies the tables again.
        self.check_copy_halt_marker()?;
        if let Ok(mut armed) = self.copy_halt.lock() {
            *armed = None;
        }
        let res = self.run_session_body(shutdown, entered_streaming);
        if let Err(ref e) = res
            && let Some((table, message)) = self.take_copy_halt(e)
        {
            self.halt_on_copy_row_error(table, message);
        }
        res
    }

    /// Add the table name and row limit to a COPY error raised inside a mirror session (initial
    /// snapshot, late-table backfill or sibling key copy), and remember a row-size error so the
    /// session can write the halt marker if it ends with it.
    fn annotate_session_copy_error(&self, schema: &str, pg_table: &str, err: DbError) -> DbError {
        let err = annotate_copy_table_error(schema, pg_table, err, self.cfg.max_copy_row_bytes);
        if let DbError::PayloadTooLarge(ref msg) = err
            && let Ok(mut armed) = self.copy_halt.lock()
            && armed.is_none()
        {
            *armed = Some((format!("{schema}.{pg_table}"), msg.clone()));
        }
        err
    }

    /// A sink write of copied rows that failed after the COPY loop (the last batch of a table):
    /// name the table like [`name_sink_batch_error`] and arm the halt marker like a COPY error,
    /// because a retry would write the same rows and fail again.
    fn annotate_session_sink_error(&self, schema: &str, pg_table: &str, err: DbError) -> DbError {
        self.annotate_session_copy_error(
            schema,
            pg_table,
            name_sink_batch_error(schema, pg_table, err),
        )
    }

    /// The remembered row-size COPY error, when the session ended with it.
    fn take_copy_halt(&self, err: &DbError) -> Option<(String, String)> {
        let (table, message) = self.copy_halt.lock().ok()?.take()?;
        match err {
            DbError::PayloadTooLarge(msg) if msg.contains(&table) => Some((table, message)),
            _ => None,
        }
    }

    fn copy_halt_remote(&self) -> Option<(Arc<dyn ObjectStore>, String)> {
        self.cfg
            .checkpoint_object_store
            .as_ref()
            .map(|(store, key)| (Arc::clone(store), pg_copy_halt_marker_key(key)))
    }

    /// Refuse to start while a halt marker exists, locally or in the Object Store. With
    /// `clear_halt`, delete both copies instead (once per process). A read error other than
    /// not-found is returned, so the caller retries instead of starting without the check.
    fn check_copy_halt_marker(&self) -> Result<()> {
        let path = pg_copy_halt_marker_path(&self.cfg.checkpoint_path);
        let remote = self.copy_halt_remote();
        if self.cfg.clear_halt {
            if self.halt_cleared.load(Ordering::Acquire) {
                return Ok(());
            }
            // Delete the Object Store copy only when it exists, so a store whose DELETE of a
            // missing key reports an error never keeps a cleared mirror from starting.
            if let Some((store, key)) = remote.as_ref() {
                match store.get(key) {
                    Ok(_) => match store.delete(key) {
                        Ok(()) | Err(DbError::NotFound(_)) => {}
                        Err(e) => return Err(e),
                    },
                    Err(DbError::NotFound(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            match std::fs::remove_file(&path) {
                Ok(()) => eprintln!(
                    "[WARN] pg-mirror: --clear-halt removed halt marker '{}'",
                    path.display()
                ),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(DbError::Io(e)),
            }
            self.halt_cleared.store(true, Ordering::Release);
            return Ok(());
        }
        // The Object Store copy is read until one read finds no marker. After that only this
        // process can write one, and `halt_on_copy_row_error` resets the latch when it does, so
        // later sessions (streaming reconnects) read the local file only and an Object Store
        // outage does not keep them from reconnecting.
        let remote = if self.halt_remote_absent.load(Ordering::Acquire) {
            None
        } else {
            remote
        };
        match PgCopyHalt::load(&path, self.cfg.key_ring.as_deref(), remote.as_ref())? {
            Some(halt) => Err(halt.refusal(&path.display().to_string())),
            None => {
                if remote.is_some() {
                    self.halt_remote_absent.store(true, Ordering::Release);
                }
                Ok(())
            }
        }
    }

    /// Write the halt marker for a row-size COPY error, then release the replication slot when
    /// the error stopped the initial copy. The marker is fsynced before anything is truncated or
    /// dropped. Failures here are logged; the caller still returns the session error.
    fn halt_on_copy_row_error(&self, table: String, message: String) {
        let ck = match self.checkpoint.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => return,
        };
        let path = pg_copy_halt_marker_path(&self.cfg.checkpoint_path);
        let remote = self.copy_halt_remote();
        let key_ring = self.cfg.key_ring.as_deref();
        let mut halt = PgCopyHalt {
            table,
            message: redact_error_secrets(&message),
            slot_name: self.cfg.slot_name.clone(),
            during_initial_copy: !ck.snapshot_complete,
            slot_dropped: false,
            halted_at_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
        };
        // Later sessions of this process must read the Object Store copy written below.
        self.halt_remote_absent.store(false, Ordering::Release);
        // 1. Local marker (atomic `0600` write and fsync) before anything else.
        if let Err(e) = halt.save(&path, key_ring, None) {
            eprintln!(
                "[WARN] pg-mirror: could not write halt marker '{}': {}",
                path.display(),
                redact_error_secrets(&e.to_string())
            );
            // The checkpoint volume may be full or read-only. Still store the Object Store copy,
            // so a restart refuses instead of truncating and copying again. Nothing is truncated
            // or dropped without the local marker, so the slot is kept.
            if let Some((store, key)) = remote.as_ref() {
                match halt
                    .encode_sealed(key_ring)
                    .and_then(|sealed| store.put(key, &sealed))
                {
                    Ok(()) => eprintln!(
                        "[ERROR] pg-mirror: stopped on PostgreSQL table '{}'; stored halt marker object '{key}'. Later starts refuse until --clear-halt",
                        halt.table
                    ),
                    Err(e) => eprintln!(
                        "[WARN] pg-mirror: could not store halt marker object '{key}': {}",
                        redact_error_secrets(&e.to_string())
                    ),
                }
            }
            if halt.during_initial_copy {
                eprintln!(
                    "[WARN] pg-mirror: replication slot '{}' is kept and retains WAL on the primary; drop it in PostgreSQL if the mirror stays stopped",
                    self.cfg.slot_name
                );
            }
            return;
        }
        if self
            .maybe_inject_reset_fault(PgResetFaultPoint::AfterHaltMarkerSave)
            .is_err()
        {
            return;
        }
        // 2. Object Store copy, so a replacement pod with an empty disk also refuses to start.
        let remote_saved = match remote.as_ref() {
            Some((store, key)) => match std::fs::read(&path)
                .map_err(DbError::Io)
                .and_then(|sealed| store.put(key, &sealed))
            {
                Ok(()) => true,
                Err(e) => {
                    eprintln!(
                        "[WARN] pg-mirror: could not store halt marker object '{key}': {}",
                        redact_error_secrets(&e.to_string())
                    );
                    false
                }
            },
            None => false,
        };
        eprintln!(
            "[ERROR] pg-mirror: stopped on PostgreSQL table '{}'; wrote halt marker '{}'. Later starts refuse until --clear-halt",
            halt.table,
            path.display()
        );
        if !halt.during_initial_copy {
            // Streaming has started: the slot holds changes made after the copy, so keep it.
            return;
        }
        // 3. The initial copy has streamed no changes, so the slot only retains WAL on the
        //    primary. Drop it only when a lost marker cannot lead to a copy on top of the
        //    partial one: with an Object Store, once the marker and the checkpoint (which lists
        //    the partly copied tables) are stored there; without one, after the partly copied
        //    targets are truncated (the same order as the mid-snapshot reset).
        let safe_to_drop = if self.cfg.checkpoint_object_store.is_some() {
            remote_saved && self.save_checkpoint_opts(&ck, true).is_ok()
        } else {
            self.truncate_halted_copy_targets(&ck)
        };
        if !safe_to_drop {
            eprintln!(
                "[WARN] pg-mirror: replication slot '{}' is kept and retains WAL on the primary; drop it in PostgreSQL if the mirror stays stopped",
                self.cfg.slot_name
            );
            return;
        }
        match self.drop_slot_after_halt() {
            Ok(()) => {
                eprintln!("{}", halt_slot_dropped_warning(&self.cfg.slot_name));
                halt.slot_dropped = true;
                if let Err(e) = halt.save(&path, key_ring, remote.as_ref()) {
                    eprintln!(
                        "[WARN] pg-mirror: could not update halt marker '{}': {}",
                        path.display(),
                        redact_error_secrets(&e.to_string())
                    );
                }
            }
            Err(e) => eprintln!(
                "[WARN] pg-mirror: could not drop replication slot '{}' after the halt ({}); it retains WAL on the primary until dropped",
                self.cfg.slot_name,
                redact_error_secrets(&e.to_string())
            ),
        }
    }

    /// Truncate every destination the stopped initial copy had started. Returns `false` on the
    /// first failure.
    fn truncate_halted_copy_targets(&self, ck: &PgMirrorCheckpoint) -> bool {
        let targets: BTreeSet<String> = ck
            .tables
            .values()
            .map(|meta| meta.target_table.clone())
            .collect();
        for target_table in &targets {
            if validate_pg_ident(target_table, "target_table").is_err() {
                return false;
            }
            match self
                .sink
                .execute_ddl(&format!("TRUNCATE TABLE IF EXISTS `{target_table}`"))
            {
                Ok(()) | Err(DbError::NotFound(_)) => {}
                Err(e) => {
                    eprintln!(
                        "[WARN] pg-mirror: could not truncate '{target_table}' after the halt: {}",
                        redact_error_secrets(&e.to_string())
                    );
                    return false;
                }
            }
        }
        if !targets.is_empty() {
            eprintln!("{}", halt_truncated_targets_warning(&targets));
        }
        true
    }

    /// Drop the mirror's slot on a new replication connection. The stopped session's connection
    /// can hold the slot for a moment after it closes, so "is active" is retried for 10 s.
    fn drop_slot_after_halt(&self) -> Result<()> {
        let mut repl = PgWireClient::connect(&self.cfg, true)?;
        let drop_sql = format!("DROP_REPLICATION_SLOT \"{}\"", self.cfg.slot_name);
        let deadline = Instant::now() + Duration::from_secs(10);
        let res = loop {
            match repl.simple_query(&drop_sql) {
                Ok(_) => break Ok(()),
                Err(e) => match classify_slot_drop_error(&e.to_string()) {
                    SlotDropErrorKind::AlreadyDropped => break Ok(()),
                    SlotDropErrorKind::InUse if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    _ => break Err(e),
                },
            }
        };
        repl.terminate();
        res
    }

    fn run_session_body(
        &self,
        shutdown: &AtomicBool,
        entered_streaming: &AtomicBool,
    ) -> Result<()> {
        // 0. Validate checkpoint slot/publication binding BEFORE connecting or mutating PG/sink.
        let mut ck = self.checkpoint_snapshot()?;
        // 1. Open control SQL connection, pin deterministic formatting GUCs, & validate `wal_level = logical`.
        let mut sql_conn = PgWireClient::connect(&self.cfg, false)?;
        sql_conn.simple_query(
            "SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'; SET bytea_output = 'hex';",
        )?;
        let wal_res = sql_conn.simple_query("SHOW wal_level")?;
        let wal_level = wal_res
            .first()
            .and_then(|r| r.rows.first())
            .and_then(|row| row.first())
            .and_then(|v| v.as_deref())
            .unwrap_or("");
        if !wal_level.eq_ignore_ascii_case("logical") {
            sql_conn.terminate();
            return Err(DbError::InvalidArgument(format!(
                "PostgreSQL wal_level is '{wal_level}'; logical replication requires wal_level = logical"
            )));
        }

        // 2. Ensure publication exists & resolve mirrored table list (fail closed on dest collisions).
        let table_specs = self.ensure_publication_and_resolve_tables(&mut sql_conn, true)?;
        if table_specs.is_empty() {
            sql_conn.terminate();
            return Err(DbError::InvalidArgument(format!(
                "no tables found to mirror in publication '{}'",
                self.cfg.publication_name
            )));
        }

        // 3. Open logical replication connection & `IDENTIFY_SYSTEM`.
        let mut repl_conn = PgWireClient::connect(&self.cfg, true)?;
        let sys_res = repl_conn.simple_query("IDENTIFY_SYSTEM")?;
        let (system_id, timeline_id, server_xlogpos) = parse_identify_system(&sys_res)?;

        // 4. Create logical replication slot with `EXPORT_SNAPSHOT` if fresh, idempotently reset
        //    on mid-snapshot crash recovery, or fail closed if slot disappeared post-snapshot.
        if self.checkpoint_loaded.load(Ordering::Acquire)
            && !ck.slot_name.is_empty()
            && ck.slot_name != self.cfg.slot_name
        {
            sql_conn.terminate();
            repl_conn.terminate();
            return Err(DbError::InvalidArgument(format!(
                "checkpoint '{}' belongs to slot '{}', not '{}'; refusing to reuse it for another slot (use a separate checkpoint per slot)",
                self.cfg.checkpoint_path.display(),
                ck.slot_name,
                self.cfg.slot_name
            )));
        }
        if !ck.system_id.is_empty() && ck.system_id != system_id {
            sql_conn.terminate();
            repl_conn.terminate();
            return Err(DbError::InvalidArgument(format!(
                "PostgreSQL system_id mismatch: checkpoint has '{}' but connected server is '{}'",
                ck.system_id, system_id
            )));
        }
        ck.system_id = system_id;
        ck.timeline_id = timeline_id;
        ck.slot_name = self.cfg.slot_name.clone();
        ck.publication_name = self.cfg.publication_name.clone();

        let slot_status = self.check_slot_status(&mut sql_conn)?;
        let slot_exists = slot_status.exists;
        if ck.snapshot_complete
            && let Err(e) =
                self.validate_slot_usable_for_streaming(&slot_status, ck.confirmed_flush_lsn)
        {
            sql_conn.terminate();
            repl_conn.terminate();
            return Err(e);
        }

        // 5. Run transactional point-in-time initial snapshot pinned to ONE `EXPORT_SNAPSHOT`!
        if !ck.snapshot_complete {
            let has_owned_checkpoint = self.checkpoint_loaded.load(Ordering::Acquire);
            if slot_exists
                && !has_owned_checkpoint
                && !self.cfg.allow_rebootstrap_on_missing_checkpoint
            {
                sql_conn.terminate();
                repl_conn.terminate();
                if self.cfg.rebootstrap {
                    return Err(DbError::InvalidArgument(format!(
                        "--rebootstrap needs an unused replication slot, but PostgreSQL replication slot '{}' already exists and no PGCD01 checkpoint was found at '{}'; refusing to touch the slot or truncate mirrored tables (choose another unused NEW_SLOT, or restore this slot's checkpoint)",
                        self.cfg.slot_name,
                        self.cfg.checkpoint_path.display()
                    )));
                }
                return Err(DbError::InvalidArgument(format!(
                    "PostgreSQL replication slot '{}' already exists, but no PGCD01 checkpoint was found at '{}'; refusing to drop an unowned or live slot (restore the checkpoint or pass --allow-rebootstrap-on-missing-checkpoint to drop the slot, truncate mirrored tables, and re-snapshot)",
                    self.cfg.slot_name,
                    self.cfg.checkpoint_path.display()
                )));
            }
            // `--rebootstrap NEW_SLOT` with no checkpoint and no such slot yet: reset every resolved
            // destination, but only after the CREATE below succeeds and the checkpoint records the
            // new slot. Decided before any save below marks the checkpoint as owned.
            let fresh_replacement = self.cfg.rebootstrap && !has_owned_checkpoint && !slot_exists;
            // Decide reset from persisted checkpoint (`!ck.tables.is_empty()`) OR stale slot
            // (`slot_exists`) — never skip target truncation if the slot was already dropped
            // before an earlier crash or failed TRUNCATE (`TRA-93`).
            let needs_reset = slot_exists || !ck.tables.is_empty();
            // Capture pre-crash column lists for non-shared targets into
            // `ck.pending_drop_reconcile` before `ck.tables.clear()` and persist them atomically
            // with the reset save, so mid-snapshot crash recovery drops columns removed in
            // PostgreSQL during the outage even across subsequent transient errors, retries, or
            // failed `DROP COLUMN IF EXISTS` calls. Existing pending entries are merged (never
            // overwritten) across repeated resets.
            if needs_reset {
                let mut target_sources: BTreeMap<String, usize> = BTreeMap::new();
                for (schema, pg_table) in &table_specs {
                    *target_sources
                        .entry(self.cfg.destination_table_name(schema, pg_table))
                        .or_insert(0) += 1;
                }
                for (k, meta) in &ck.tables {
                    if target_sources.get(&meta.target_table).copied().unwrap_or(0) <= 1
                        && !self.is_shared_destination(&ck, k, &meta.target_table)
                    {
                        let entry = ck.pending_drop_reconcile.entry(k.clone()).or_default();
                        let mut merged: BTreeSet<String> = entry.drain(..).collect();
                        merged.extend(meta.columns.iter().map(|(c, _, _)| c.clone()));
                        *entry = merged.into_iter().collect();
                    }
                }
            }
            if needs_reset {
                if slot_exists && !has_owned_checkpoint {
                    eprintln!(
                        "[WARN] pg-mirror: missing checkpoint at '{}' while slot '{}' exists; allow_rebootstrap_on_missing_checkpoint=true — truncating {} target table(s), dropping slot, and re-bootstrapping",
                        self.cfg.checkpoint_path.display(),
                        self.cfg.slot_name,
                        table_specs.len()
                    );
                } else {
                    eprintln!(
                        "[WARN] pg-mirror: mid-snapshot crash recovery for slot '{}' (checkpoint '{}' has snapshot_complete=false, slot_exists={}, ck_tables={}); truncating target tables, dropping stale slot if present, and re-bootstrapping",
                        self.cfg.slot_name,
                        self.cfg.checkpoint_path.display(),
                        slot_exists,
                        ck.tables.len()
                    );
                }
                // 1. Truncate EVERY resolved target table FIRST (idempotent across retries), before
                //    dropping the slot and before clearing `ck.tables`. Any failure or kill at any
                //    point leaves `slot_exists || !ck.tables.is_empty()` true for the next attempt.
                let mut targets_to_truncate: BTreeSet<String> = BTreeSet::new();
                for (schema, pg_table) in &table_specs {
                    targets_to_truncate.insert(self.cfg.destination_table_name(schema, pg_table));
                }
                for meta in ck.tables.values() {
                    targets_to_truncate.insert(meta.target_table.clone());
                }
                for target_table in &targets_to_truncate {
                    validate_pg_ident(target_table, "target_table")?;
                    match self
                        .sink
                        .execute_ddl(&format!("TRUNCATE TABLE IF EXISTS `{target_table}`"))
                    {
                        Ok(()) | Err(DbError::NotFound(_)) => {}
                        Err(e) => {
                            sql_conn.terminate();
                            repl_conn.terminate();
                            return Err(e);
                        }
                    }
                }
                // 2. Drop the stale slot only if it still exists.
                if slot_exists {
                    let drop_sql = format!("DROP_REPLICATION_SLOT \"{}\"", self.cfg.slot_name);
                    repl_conn.simple_query(&drop_sql)?;
                    self.maybe_inject_reset_fault(PgResetFaultPoint::AfterSlotDrop)?;
                }
                // 3. Only after EVERY truncate and slot drop succeeded, clear checkpoint state and fsync!
                ck.tables.clear();
                ck.backfill_snapshots.clear();
                ck.pub_membership_ids.clear();
                ck.table_column_ddl.clear();
                ck.snapshot_consistent_lsn = 0;
                ck.confirmed_flush_lsn = 0;
                ck.applied_end_lsn = 0;
                ck.rows_applied_total = 0;
                self.maybe_inject_reset_fault(PgResetFaultPoint::BeforeCheckpointSave)?;
                self.save_checkpoint_opts(&ck, true)?;
            }
            let create_sql = if self.cfg.pgoutput_two_phase {
                format!(
                    "CREATE_REPLICATION_SLOT \"{}\" LOGICAL pgoutput (TWO_PHASE, SNAPSHOT 'export')",
                    self.cfg.slot_name
                )
            } else {
                format!(
                    "CREATE_REPLICATION_SLOT \"{}\" LOGICAL pgoutput EXPORT_SNAPSHOT",
                    self.cfg.slot_name
                )
            };
            let slot_res = repl_conn.simple_query(&create_sql)?;
            let (consistent_lsn, snapshot_name) = parse_create_slot(&slot_res)?;
            ck.snapshot_consistent_lsn = consistent_lsn;
            ck.confirmed_flush_lsn = consistent_lsn;
            ck.snapshot_complete = false;
            self.metrics
                .confirmed_flush_lsn
                .store(consistent_lsn, Ordering::Release);
            self.save_checkpoint_opts(&ck, true)?;
            if fresh_replacement {
                // The replacement slot now exists and the saved checkpoint owns it, so a failed
                // or interrupted TRUNCATE here is redone by the mid-snapshot reset above
                // (`slot_exists`) on the next attempt. A refused or concurrent CREATE returned
                // before any destination was touched.
                let mut targets: BTreeSet<String> = table_specs
                    .iter()
                    .map(|(schema, pg_table)| self.cfg.destination_table_name(schema, pg_table))
                    .collect();
                targets.extend(ck.tables.values().map(|meta| meta.target_table.clone()));
                for target_table in &targets {
                    validate_pg_ident(target_table, "target_table")?;
                }
                eprintln!(
                    "[WARN] pg-mirror: --rebootstrap created replacement slot '{}' (no checkpoint at '{}'); truncating {} mirror target table(s) and re-snapshotting; the previous slot is not touched",
                    self.cfg.slot_name,
                    self.cfg.checkpoint_path.display(),
                    targets.len()
                );
                for target_table in &targets {
                    match self
                        .sink
                        .execute_ddl(&format!("TRUNCATE TABLE IF EXISTS `{target_table}`"))
                    {
                        Ok(()) | Err(DbError::NotFound(_)) => {}
                        Err(e) => {
                            sql_conn.terminate();
                            repl_conn.terminate();
                            return Err(e);
                        }
                    }
                }
            }

            let pre_snap_membership = self.fetch_publication_membership(&mut sql_conn)?;
            self.with_copy_lag_sampler(consistent_lsn, shutdown, |eff_shutdown| {
                self.run_initial_snapshot(
                    &mut sql_conn,
                    &table_specs,
                    consistent_lsn,
                    &snapshot_name,
                    &mut ck,
                    eff_shutdown,
                )
            })?;
            if shutdown.load(Ordering::Acquire) {
                let _ = self.save_checkpoint_opts(&ck, true);
                sql_conn.terminate();
                repl_conn.terminate();
                return Ok(());
            }
            if let Some(pmap) = pre_snap_membership {
                for (schema, table) in &table_specs {
                    let key = format!("{schema}.{table}");
                    if let Some(mid) = pmap.get(&key) {
                        ck.pub_membership_ids.insert(key, mid.clone());
                    }
                }
            }
            ck.pending_drop_reconcile.clear();
            ck.snapshot_complete = true;
            ck.confirmed_flush_lsn = consistent_lsn;
            self.save_checkpoint_opts(&ck, true)?;
            self.metrics.snapshot_complete.store(true, Ordering::Release);
            if let Err(e) = self.refresh_lag_before_streaming(
                ck.confirmed_flush_lsn,
                server_xlogpos,
                "initial snapshot",
            ) {
                sql_conn.terminate();
                repl_conn.terminate();
                return Err(e);
            }
        } else {
            // Warm restart:
            // 1. Reconcile active mirrored table membership (`--tables` and `pg_publication_tables`).
            //    Any table removed from `--tables` or dropped from the publication is pruned from
            //    `ck.tables` (and persisted immediately) so a subsequent re-add triggers a full
            //    truncate-and-recopy reconciliation instead of silently missing gap changes (`TRA-248`).
            //    A pruned source whose destination another tracked source shares cannot be
            //    truncated on re-add, so it keeps a `PG_PRUNED_SHARED_TARGET_PREFIX` token naming
            //    that destination and its re-copy fails closed (`TRA-6`).
            // 2. Backfill ANY active table that is newly added, re-added (membership token changed),
            //    or whose prior backfill was interrupted (`snapshot_completed == false`) (`TRA-6`).
            let active_keys: BTreeSet<String> = table_specs
                .iter()
                .map(|(s, t)| format!("{s}.{t}"))
                .collect();
            let pub_membership = self.fetch_publication_membership(&mut sql_conn)?;
            let mut membership_pruned_or_updated = false;
            let stale_keys: Vec<String> = ck
                .tables
                .keys()
                .filter(|k| {
                    !active_keys.contains(*k)
                        || pub_membership
                            .as_ref()
                            .is_some_and(|pm| !pm.contains_key(*k))
                })
                .cloned()
                .collect();
            // Decided from the pre-prune entries so sources pruned together are all marked.
            let pruned_shared_targets: BTreeMap<String, String> = stale_keys
                .iter()
                .filter_map(|k| {
                    let target = ck.tables.get(k)?.target_table.clone();
                    let shared = ck
                        .tables
                        .iter()
                        .any(|(other, m)| other != k && m.target_table == target);
                    if shared {
                        Some((k.clone(), target))
                    } else {
                        None
                    }
                })
                .collect();
            for stale_k in stale_keys {
                ck.tables.remove(&stale_k);
                ck.backfill_snapshots.remove(&stale_k);
                match pruned_shared_targets.get(&stale_k) {
                    Some(target) => {
                        ck.pub_membership_ids.insert(
                            stale_k.clone(),
                            format!("{PG_PRUNED_SHARED_TARGET_PREFIX}{target}"),
                        );
                    }
                    None => {
                        ck.pub_membership_ids.remove(&stale_k);
                    }
                }
                ck.table_column_ddl.remove(&stale_k);
                membership_pruned_or_updated = true;
            }

            let mut tables_needing_backfill: Vec<(String, String)> = Vec::new();
            let mut seen_keys: BTreeSet<String> = BTreeSet::new();
            for (schema, table) in &table_specs {
                let key = format!("{schema}.{table}");
                // If PG catalog membership is available and this table is not in the publication,
                // do not backfill an unpublished table.
                if let Some(ref pm) = pub_membership
                    && !pm.contains_key(&key)
                {
                    continue;
                }
                let membership_changed = pub_membership
                    .as_ref()
                    .and_then(|pm| pm.get(&key))
                    .is_some_and(|cur_mid| {
                        ck.pub_membership_ids
                            .get(&key)
                            .is_some_and(|prev_mid| prev_mid != cur_mid)
                    });
                let needs = match ck.tables.get(&key) {
                    None => true,
                    Some(meta) => !meta.snapshot_completed || membership_changed,
                };
                if needs && seen_keys.insert(key.clone()) {
                    tables_needing_backfill.push((schema.clone(), table.clone()));
                } else if !needs {
                    if let Some(cur_mid) = pub_membership.as_ref().and_then(|pm| pm.get(&key))
                        && !ck.pub_membership_ids.contains_key(&key)
                    {
                        // Legacy checkpoint upgrade with unchanged table set: record continuity token
                        // without forcing an unnecessary re-copy.
                        ck.pub_membership_ids.insert(key.clone(), cur_mid.clone());
                        membership_pruned_or_updated = true;
                    }
                    // Legacy checkpoint upgrade: populate missing `pg_attribute` attnums for
                    // columns whose names still match live PostgreSQL so future `RENAME COLUMN`
                    // applies cleanly in place (while any already-renamed column stays absent
                    // and fails closed instead of silently dropping data).
                    let missing_attnums = ck.tables.get(&key).is_some_and(|meta| {
                        let existing_an = ck.table_column_ddl.get(&key);
                        meta.columns.iter().any(|(cname, _, _)| {
                            existing_an.is_none_or(|st| !st.attnums.contains_key(cname))
                        })
                    });
                    if missing_attnums
                        && let Ok(live_an) =
                            self.fetch_live_pg_column_attnums_on_conn(&mut sql_conn, schema, table)
                        && !live_an.is_empty()
                        && let Some(meta) = ck.tables.get(&key)
                    {
                        let st = ck.table_column_ddl.entry(key.clone()).or_default();
                        let mut added_any = false;
                        for (cname, _, _) in &meta.columns {
                            if !st.attnums.contains_key(cname)
                                && let Some(&an) = live_an.get(cname)
                            {
                                st.attnums.insert(cname.clone(), an);
                                added_any = true;
                            }
                        }
                        if added_any {
                            membership_pruned_or_updated = true;
                        }
                    }
                }
            }
            if membership_pruned_or_updated {
                self.save_checkpoint_opts(&ck, true)?;
            }
            if !tables_needing_backfill.is_empty() {
                let backfill_version = snapshot_cdc_version(ck.confirmed_flush_lsn);
                let backfill_flush_lsn = ck.confirmed_flush_lsn;
                self.with_copy_lag_sampler(backfill_flush_lsn, shutdown, |eff_shutdown| {
                    for (schema, table) in &tables_needing_backfill {
                        if eff_shutdown.load(Ordering::Acquire) {
                            return Ok(());
                        }
                        self.backfill_table_consistent(
                            &mut sql_conn,
                            schema,
                            table,
                            backfill_version,
                            &mut ck,
                            eff_shutdown,
                            None,
                        )?;
                    }
                    Ok(())
                })?;
                if shutdown.load(Ordering::Acquire) {
                    let _ = self.save_checkpoint_opts(&ck, true);
                    sql_conn.terminate();
                    repl_conn.terminate();
                    return Ok(());
                }
                if let Err(e) = self.refresh_lag_before_streaming(
                    ck.confirmed_flush_lsn,
                    server_xlogpos,
                    "warm-restart backfill",
                ) {
                    sql_conn.terminate();
                    repl_conn.terminate();
                    return Err(e);
                }
                // Re-verify slot state after warm-restart backfill before START_REPLICATION.
                let pre_start_status = self.check_slot_status(&mut sql_conn)?;
                if let Err(e) =
                    self.validate_slot_usable_for_streaming(&pre_start_status, ck.confirmed_flush_lsn)
                {
                    sql_conn.terminate();
                    repl_conn.terminate();
                    return Err(e);
                }
            } else if !membership_pruned_or_updated {
                self.save_checkpoint_opts(&ck, false)?;
            }
        }
        // 6. Start continuous `pgoutput` logical replication from durable `confirmed_flush_lsn`!
        let start_lsn = ck.confirmed_flush_lsn;
        if let Err(e) = repl_conn.start_replication_with_options(
            &self.cfg.slot_name,
            start_lsn,
            &self.cfg.publication_name,
            self.cfg.effective_proto_version(),
            self.cfg.pgoutput_streaming,
            self.cfg.pgoutput_two_phase,
            self.cfg.pgoutput_messages || self.cfg.heartbeat_interval.is_some(),
        ) {
            sql_conn.terminate();
            repl_conn.terminate();
            return Err(e);
        }
        entered_streaming.store(true, Ordering::Release);
        self.metrics.ready.store(true, Ordering::Release);

        // Keep `sql_conn` alive for the streaming WAL lag sampler so `trajectdb_pg_mirror_wal_lag_bytes`
        // and `trajectdb_pg_mirror_lag_alert_active` track PostgreSQL's true server WAL end rather than
        // only the logical walsender's decode position.
        let stream_res = self.with_streaming_lag_sampler(
            ck.confirmed_flush_lsn,
            server_xlogpos,
            Some(sql_conn),
            shutdown,
            |lag_tracker, eff_shutdown| {
                self.run_replication_loop(&mut repl_conn, &mut ck, lag_tracker, eff_shutdown)
            },
        );
        self.metrics.ready.store(false, Ordering::Release);
        repl_conn.terminate();
        stream_res
    }

    /// Query PostgreSQL's current WAL end LSN (`pg_current_wal_lsn()` on a primary, or
    /// `pg_last_wal_replay_lsn()` on a standby in recovery) on an existing SQL connection.
    fn query_server_wal_end_on_conn(conn: &mut PgWireClient) -> Result<Option<u64>> {
        let sets = conn.simple_query(
            "SELECT CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn()::text \
             ELSE pg_current_wal_lsn()::text END",
        )?;
        let Some(lsn_str) = sets
            .first()
            .and_then(|r| r.rows.first())
            .and_then(|row| row.first())
            .and_then(|v| v.as_deref())
        else {
            return Ok(None);
        };
        Ok(Some(parse_pg_lsn(lsn_str)?))
    }

    /// Query `pg_current_wal_lsn()` on a separate short SQL connection to update WAL lag metrics
    /// and enforce `max_slot_lag_hard_abort_bytes` while COPY/backfill blocks before streaming.
    fn sample_wal_lag_from_pg(&self, confirmed_flush_lsn: u64) -> Result<Option<u64>> {
        let mut conn = PgWireClient::connect(&self.cfg, false)?;
        let res = Self::query_server_wal_end_on_conn(&mut conn);
        conn.terminate();
        let Some(wal_end) = res? else {
            return Ok(None);
        };
        self.metrics.update_lag(
            wal_end.max(confirmed_flush_lsn),
            confirmed_flush_lsn,
            self.cfg.max_slot_lag_bytes,
        );
        self.check_slot_lag_circuit_breaker(wal_end, confirmed_flush_lsn)?;
        Ok(Some(wal_end))
    }

    /// Refresh WAL lag after a blocking COPY or backfill phase, before `START_REPLICATION`
    /// (`TRA-373`). The rules match the COPY-phase sampler:
    /// - a fresh `pg_current_wal_lsn()` reading updates the gauges and feeds the hard breaker;
    /// - a fatal error, including the `max_slot_lag_hard_abort_bytes` abort, stops the session;
    /// - a transient failure or an empty result is logged and the gauges keep the highest WAL end
    ///   already known (the last sampler reading, or `floor_wal_end` read earlier this session).
    ///
    /// A missing reading therefore never replaces a measured backlog with lag 0.
    fn refresh_lag_before_streaming(
        &self,
        confirmed_flush_lsn: u64,
        floor_wal_end: u64,
        phase: &str,
    ) -> Result<()> {
        let reason = match self.sample_wal_lag_from_pg(confirmed_flush_lsn) {
            Ok(Some(_)) => return Ok(()),
            Err(e) if is_fatal_cdc_error(&e) => return Err(e),
            Ok(None) => "pg_current_wal_lsn() returned no row".to_string(),
            Err(e) => redact_error_secrets(&e.to_string()),
        };
        eprintln!(
            "[WARN] pg-mirror: WAL lag sample after {phase} failed ({reason}); keeping the last known WAL lag until streaming reports a new one"
        );
        self.metrics.update_lag_from_best_known(
            floor_wal_end,
            confirmed_flush_lsn,
            self.cfg.max_slot_lag_bytes,
        );
        Ok(())
    }

    /// Execute `f` while a scoped background thread periodically samples `pg_current_wal_lsn()`
    /// every `self.cfg.status_interval`, updating lag metrics and propagating hard-abort errors.
    fn with_copy_lag_sampler<T, F>(
        &self,
        confirmed_flush_lsn: u64,
        shutdown: &AtomicBool,
        f: F,
    ) -> Result<T>
    where
        F: FnOnce(&AtomicBool) -> Result<T>,
    {
        self.metrics
            .confirmed_flush_lsn
            .store(confirmed_flush_lsn, Ordering::Release);
        let stop = AtomicBool::new(false);
        let hard_abort_err: Mutex<Option<DbError>> = Mutex::new(None);
        let combined_shutdown = AtomicBool::new(shutdown.load(Ordering::Acquire));
        let interval = self.cfg.status_interval.max(Duration::from_millis(100));

        let body_res = std::thread::scope(|s| {
            let stop_ref = &stop;
            let hard_err_ref = &hard_abort_err;
            let combined_ref = &combined_shutdown;
            let sampler = s.spawn(move || {
                let mut last_sample = Instant::now() - interval;
                let mut last_warn: Option<(String, Instant)> = None;
                while !stop_ref.load(Ordering::Acquire) {
                    if shutdown.load(Ordering::Acquire) {
                        combined_ref.store(true, Ordering::Release);
                        break;
                    }
                    if last_sample.elapsed() >= interval {
                        last_sample = Instant::now();
                        match self.sample_wal_lag_from_pg(confirmed_flush_lsn) {
                            Ok(_) => {}
                            Err(e) if is_fatal_cdc_error(&e) => {
                                if let Ok(mut g) = hard_err_ref.lock() {
                                    *g = Some(e);
                                }
                                combined_ref.store(true, Ordering::Release);
                                break;
                            }
                            Err(e) => {
                                // TRA-373: a transient failure keeps the last reading (the gauges
                                // are not reset) and is logged, once per distinct message per
                                // minute, so a blind lag gauge is visible to the operator.
                                let msg = redact_error_secrets(&e.to_string());
                                let emit = last_warn.as_ref().is_none_or(|(prev, at)| {
                                    *prev != msg || at.elapsed() >= Duration::from_secs(60)
                                });
                                if emit {
                                    eprintln!(
                                        "[WARN] pg-mirror: WAL lag sample during COPY/backfill failed ({msg}); lag gauges keep the last reading"
                                    );
                                    last_warn = Some((msg, Instant::now()));
                                }
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
            let res = f(&combined_shutdown);
            stop.store(true, Ordering::Release);
            let _ = sampler.join();
            res
        });

        if let Some(fatal_err) = hard_abort_err.into_inner().ok().flatten() {
            return Err(fatal_err);
        }
        body_res
    }

    /// Run `f` (the live logical replication loop) while a scoped background thread periodically
    /// samples PostgreSQL's real WAL end (`pg_current_wal_lsn()` / `pg_last_wal_replay_lsn()`),
    /// reusing a single SQL connection so `/metrics` WAL lag gauges and lag alerts reflect actual
    /// slot backlog during streaming even when PostgreSQL's logical walsender reports only its
    /// decode position in `XLogData` / `Keepalive` frames.
    fn with_streaming_lag_sampler<T, F>(
        &self,
        initial_confirmed_lsn: u64,
        floor_wal_end: u64,
        initial_sql_conn: Option<PgWireClient>,
        shutdown: &AtomicBool,
        f: F,
    ) -> Result<T>
    where
        F: FnOnce(&StreamingLagTracker, &AtomicBool) -> Result<T>,
    {
        let initial_wal_end = initial_confirmed_lsn
            .max(self.metrics.server_wal_end_lsn.load(Ordering::Acquire))
            .max(floor_wal_end);
        let tracker = StreamingLagTracker::new(initial_confirmed_lsn, initial_wal_end);
        tracker.record_and_publish(
            &self.metrics,
            initial_wal_end,
            initial_confirmed_lsn,
            self.cfg.max_slot_lag_bytes,
        );

        let stop = AtomicBool::new(false);
        let hard_abort_err: Mutex<Option<DbError>> = Mutex::new(None);
        let combined_shutdown = AtomicBool::new(shutdown.load(Ordering::Acquire));
        let interval = self
            .cfg
            .status_interval
            .clamp(Duration::from_millis(100), Duration::from_secs(10));

        let body_res = std::thread::scope(|s| {
            let stop_ref = &stop;
            let hard_err_ref = &hard_abort_err;
            let combined_ref = &combined_shutdown;
            let tracker_ref = &tracker;
            let sampler_timeout = self.cfg.socket_timeout.min(Duration::from_secs(1));
            let sampler = s.spawn(move || {
                let mut sql_conn = initial_sql_conn;
                if let Some(c) = sql_conn.as_mut() {
                    c.set_operation_timeout(sampler_timeout);
                }
                let mut last_sample = Instant::now() - interval;
                let mut last_warn: Option<(String, Instant)> = None;
                while !stop_ref.load(Ordering::Acquire) {
                    if shutdown.load(Ordering::Acquire) {
                        combined_ref.store(true, Ordering::Release);
                        break;
                    }
                    if last_sample.elapsed() >= interval {
                        last_sample = Instant::now();
                        let sample_res: Result<Option<u64>> = match sql_conn.take() {
                            Some(mut c) => match Self::query_server_wal_end_on_conn(&mut c) {
                                Ok(v) => {
                                    sql_conn = Some(c);
                                    Ok(v)
                                }
                                Err(e) if is_fatal_cdc_error(&e) => {
                                    c.terminate();
                                    Err(e)
                                }
                                Err(_) => {
                                    c.terminate();
                                    if stop_ref.load(Ordering::Acquire) {
                                        break;
                                    }
                                    match PgWireClient::connect(&self.cfg, false) {
                                        Ok(mut fresh) => {
                                            fresh.set_operation_timeout(sampler_timeout);
                                            let r = Self::query_server_wal_end_on_conn(&mut fresh);
                                            if r.is_ok() {
                                                sql_conn = Some(fresh);
                                            } else {
                                                fresh.terminate();
                                            }
                                            r
                                        }
                                        Err(ce) => Err(ce),
                                    }
                                }
                            },
                            None => {
                                if stop_ref.load(Ordering::Acquire) {
                                    break;
                                }
                                match PgWireClient::connect(&self.cfg, false) {
                                    Ok(mut fresh) => {
                                        fresh.set_operation_timeout(sampler_timeout);
                                        let r = Self::query_server_wal_end_on_conn(&mut fresh);
                                        if r.is_ok() {
                                            sql_conn = Some(fresh);
                                        } else {
                                            fresh.terminate();
                                        }
                                        r
                                    }
                                    Err(ce) => Err(ce),
                                }
                            }
                        };
                        if stop_ref.load(Ordering::Acquire) {
                            break;
                        }
                        match sample_res {
                            Ok(Some(measured_wal_end)) => {
                                let (eff_wal_end, eff_confirmed) = tracker_ref.record_and_publish(
                                    &self.metrics,
                                    measured_wal_end,
                                    0,
                                    self.cfg.max_slot_lag_bytes,
                                );
                                if let Err(e) =
                                    self.check_slot_lag_circuit_breaker(eff_wal_end, eff_confirmed)
                                {
                                    if let Ok(mut g) = hard_err_ref.lock() {
                                        *g = Some(e);
                                    }
                                    combined_ref.store(true, Ordering::Release);
                                    break;
                                }
                            }
                            Ok(None) => {}
                            Err(e) if is_fatal_cdc_error(&e) => {
                                if let Ok(mut g) = hard_err_ref.lock() {
                                    *g = Some(e);
                                }
                                combined_ref.store(true, Ordering::Release);
                                break;
                            }
                            Err(e) => {
                                let msg = redact_error_secrets(&e.to_string());
                                let emit = last_warn.as_ref().is_none_or(|(prev, at)| {
                                    *prev != msg || at.elapsed() >= Duration::from_secs(60)
                                });
                                if emit {
                                    eprintln!(
                                        "[WARN] pg-mirror: WAL lag sample during streaming failed ({msg}); lag gauges keep the last reading"
                                    );
                                    last_warn = Some((msg, Instant::now()));
                                }
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                if let Some(c) = sql_conn {
                    c.terminate();
                }
            });
            let res = f(&tracker, &combined_shutdown);
            stop.store(true, Ordering::Release);
            let _ = sampler.join();
            res
        });

        if let Some(fatal_err) = hard_abort_err.into_inner().ok().flatten() {
            return Err(fatal_err);
        }
        body_res
    }

    fn check_slot_status(&self, sql_conn: &mut PgWireClient) -> Result<PgSlotStatus> {
        let ver = sql_conn.server_version_num();
        let q = if ver >= 170_000 {
            format!(
                "SELECT slot_name, wal_status, conflicting, invalidation_reason FROM pg_replication_slots WHERE slot_name = '{}'",
                self.cfg.slot_name
            )
        } else if ver >= 160_000 {
            format!(
                "SELECT slot_name, wal_status, conflicting FROM pg_replication_slots WHERE slot_name = '{}'",
                self.cfg.slot_name
            )
        } else if ver >= 130_000 {
            format!(
                "SELECT slot_name, wal_status FROM pg_replication_slots WHERE slot_name = '{}'",
                self.cfg.slot_name
            )
        } else {
            format!(
                "SELECT slot_name FROM pg_replication_slots WHERE slot_name = '{}'",
                self.cfg.slot_name
            )
        };
        let res = sql_conn.simple_query(&q)?;
        let Some(row) = res.first().and_then(|r| r.rows.first()) else {
            return Ok(PgSlotStatus::default());
        };
        let wal_status = row.get(1).and_then(|v| v.clone()).filter(|s| !s.is_empty());
        let conflicting = row
            .get(2)
            .and_then(|v| v.as_deref())
            .is_some_and(|s| s == "t" || s.eq_ignore_ascii_case("true"));
        let invalidation_reason = row.get(3).and_then(|v| v.clone()).filter(|s| !s.is_empty());
        Ok(PgSlotStatus {
            exists: true,
            wal_status,
            conflicting,
            invalidation_reason,
        })
    }

    fn validate_slot_usable_for_streaming(
        &self,
        status: &PgSlotStatus,
        confirmed_flush_lsn: u64,
    ) -> Result<()> {
        if !status.exists {
            return Err(DbError::Corruption(format!(
                "PostgreSQL replication slot '{}' no longer exists while checkpoint reports snapshot_complete=true (confirmed_flush_lsn={}); WAL gap cannot be safely bridged without re-bootstrap",
                self.cfg.slot_name,
                format_pg_lsn(confirmed_flush_lsn)
            )));
        }
        if status.is_invalidated() {
            let reason = status
                .invalidation_reason
                .as_deref()
                .or(status.wal_status.as_deref())
                .unwrap_or(if status.conflicting {
                    "conflicting"
                } else {
                    "invalidated"
                });
            return Err(DbError::Corruption(format!(
                "PostgreSQL replication slot '{}' was invalidated (state={}, confirmed_flush_lsn={}); WAL gap cannot be safely bridged without re-bootstrap",
                self.cfg.slot_name,
                reason,
                format_pg_lsn(confirmed_flush_lsn)
            )));
        }
        if status.wal_status.as_deref() == Some("unreserved") {
            self.metrics.lag_alert_active.store(true, Ordering::Release);
            eprintln!(
                "[WARN] pg-mirror: replication slot '{}' has wal_status=unreserved (confirmed_flush_lsn={}); WAL may be recycled if lag grows further",
                self.cfg.slot_name,
                format_pg_lsn(confirmed_flush_lsn)
            );
        }
        Ok(())
    }

    /// Fetch deterministic publication membership tokens (`pub_oid:rel_oid:entry_oid`) for every
    /// table currently in `self.cfg.publication_name`.
    ///
    /// Returns `Ok(Some(map))` on real PostgreSQL (even when the publication has 0 tables, because
    /// the `LEFT JOIN` still yields the `pg_publication.oid` row), or `Ok(None)` when talking to a
    /// minimal scripted mock server that returns no catalog rows.
    fn fetch_publication_membership(
        &self,
        sql_conn: &mut PgWireClient,
    ) -> Result<Option<BTreeMap<String, String>>> {
        if !self.pg_catalog_available.load(Ordering::Acquire) {
            return Ok(None);
        }
        let pub_name = &self.cfg.publication_name;
        let q_pg15 = format!(
            concat!(
                "SELECT p.oid::text, pt.schemaname, pt.tablename, ",
                "CASE WHEN c.oid IS NULL THEN '' ELSE ",
                "  p.oid::text || ':' || c.oid::text || ':' || ",
                "  COALESCE(",
                "    (SELECT 'r:' || pr.oid::text FROM pg_publication_rel pr ",
                "     WHERE pr.prpubid = p.oid ",
                "       AND (pr.prrelid = c.oid OR pr.prrelid IN (SELECT relid FROM pg_partition_ancestors(c.oid))) ",
                "     ORDER BY pr.oid LIMIT 1), ",
                "    CASE WHEN p.puballtables THEN 'all' ",
                "    ELSE (SELECT 'ns:' || pn.oid::text FROM pg_publication_namespace pn ",
                "          WHERE pn.pnpubid = p.oid AND pn.pnnspid = n.oid LIMIT 1) ",
                "    END, ",
                "    'unknown'",
                "  ) ",
                "END ",
                "FROM pg_publication p ",
                "LEFT JOIN pg_publication_tables pt ON pt.pubname = p.pubname ",
                "LEFT JOIN pg_namespace n ON n.nspname = pt.schemaname ",
                "LEFT JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = pt.tablename ",
                "WHERE p.pubname = '{pub_name}'"
            ),
            pub_name = pub_name
        );
        let res = match sql_conn.simple_query(&q_pg15) {
            Ok(r) => r,
            Err(e) if e.to_string().contains("pg_publication_namespace") => {
                // PostgreSQL 12–14 compatibility fallback (no `pg_publication_namespace` catalog).
                let q_pg14 = format!(
                    concat!(
                        "SELECT p.oid::text, pt.schemaname, pt.tablename, ",
                        "CASE WHEN c.oid IS NULL THEN '' ELSE ",
                        "  p.oid::text || ':' || c.oid::text || ':' || ",
                        "  COALESCE(",
                        "    (SELECT 'r:' || pr.oid::text FROM pg_publication_rel pr ",
                        "     WHERE pr.prpubid = p.oid ",
                        "       AND (pr.prrelid = c.oid OR pr.prrelid IN (SELECT relid FROM pg_partition_ancestors(c.oid))) ",
                        "     ORDER BY pr.oid LIMIT 1), ",
                        "    CASE WHEN p.puballtables THEN 'all' ELSE 'pub' END",
                        "  ) ",
                        "END ",
                        "FROM pg_publication p ",
                        "LEFT JOIN pg_publication_tables pt ON pt.pubname = p.pubname ",
                        "LEFT JOIN pg_namespace n ON n.nspname = pt.schemaname ",
                        "LEFT JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = pt.tablename ",
                        "WHERE p.pubname = '{pub_name}'"
                    ),
                    pub_name = pub_name
                );
                sql_conn.simple_query(&q_pg14)?
            }
            Err(e) => return Err(e),
        };
        let Some(first) = res.first() else {
            return Ok(None);
        };
        if first.rows.is_empty() || first.rows[0].len() < 4 {
            return Ok(None);
        }
        let mut out = BTreeMap::new();
        for row in &first.rows {
            if let (Some(Some(s)), Some(Some(t)), Some(Some(mid))) =
                (row.get(1), row.get(2), row.get(3))
                && !mid.is_empty()
            {
                out.insert(format!("{s}.{t}"), mid.clone());
            }
        }
        Ok(Some(out))
    }

    /// Fetch the publication membership token for a single `(schema, pg_table)`.
    /// Returns `Ok(Some(token))` if currently published, `Ok(None)` if absent from the publication.
    fn fetch_table_pub_membership(
        &self,
        sql_conn: &mut PgWireClient,
        schema: &str,
        pg_table: &str,
    ) -> Result<Option<String>> {
        validate_pg_ident(schema, "schema")?;
        validate_pg_ident(pg_table, "pg_table")?;
        let pub_name = &self.cfg.publication_name;
        let q_pg15 = format!(
            concat!(
                "SELECT p.oid::text || ':' || c.oid::text || ':' || ",
                "COALESCE(",
                "  (SELECT 'r:' || pr.oid::text FROM pg_publication_rel pr ",
                "   WHERE pr.prpubid = p.oid ",
                "     AND (pr.prrelid = c.oid OR pr.prrelid IN (SELECT relid FROM pg_partition_ancestors(c.oid))) ",
                "   ORDER BY pr.oid LIMIT 1), ",
                "  CASE WHEN p.puballtables THEN 'all' ",
                "  ELSE (SELECT 'ns:' || pn.oid::text FROM pg_publication_namespace pn ",
                "        WHERE pn.pnpubid = p.oid AND pn.pnnspid = n.oid LIMIT 1) ",
                "  END, ",
                "  'unknown'",
                ") ",
                "FROM pg_publication p ",
                "JOIN pg_publication_tables pt ON pt.pubname = p.pubname ",
                "JOIN pg_namespace n ON n.nspname = pt.schemaname ",
                "JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = pt.tablename ",
                "WHERE p.pubname = '{pub_name}' AND n.nspname = '{schema}' AND c.relname = '{pg_table}'"
            ),
            pub_name = pub_name,
            schema = schema,
            pg_table = pg_table
        );
        let res = match sql_conn.simple_query(&q_pg15) {
            Ok(r) => r,
            Err(e) if e.to_string().contains("pg_publication_namespace") => {
                let q_pg14 = format!(
                    concat!(
                        "SELECT p.oid::text || ':' || c.oid::text || ':' || ",
                        "COALESCE(",
                        "  (SELECT 'r:' || pr.oid::text FROM pg_publication_rel pr ",
                        "   WHERE pr.prpubid = p.oid ",
                        "     AND (pr.prrelid = c.oid OR pr.prrelid IN (SELECT relid FROM pg_partition_ancestors(c.oid))) ",
                        "   ORDER BY pr.oid LIMIT 1), ",
                        "  CASE WHEN p.puballtables THEN 'all' ELSE 'pub' END",
                        ") ",
                        "FROM pg_publication p ",
                        "JOIN pg_publication_tables pt ON pt.pubname = p.pubname ",
                        "JOIN pg_namespace n ON n.nspname = pt.schemaname ",
                        "JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = pt.tablename ",
                        "WHERE p.pubname = '{pub_name}' AND n.nspname = '{schema}' AND c.relname = '{pg_table}'"
                    ),
                    pub_name = pub_name,
                    schema = schema,
                    pg_table = pg_table
                );
                sql_conn.simple_query(&q_pg14)?
            }
            Err(e) => return Err(e),
        };
        Ok(res
            .first()
            .and_then(|r| r.rows.first())
            .and_then(|row| row.first())
            .and_then(|v| v.clone())
            .filter(|s| !s.is_empty()))
    }

    fn cached_pub_table_filter(&self, key: &str) -> Option<PgPublicationTableFilter> {
        self.pub_table_filters
            .lock()
            .ok()
            .and_then(|g| g.get(key).cloned())
    }

    /// Introspect PostgreSQL 15+ `pg_publication_tables.attnames` (column lists) and `rowfilter`
    /// (row filters) for `self.cfg.publication_name`, caching the merged per-table filters on
    /// `self.pub_table_filters`. Gracefully degrades on PostgreSQL < 15 (where those columns do
    /// not exist) and on minimal scripted mock servers.
    fn fetch_publication_table_filters(
        &self,
        sql_conn: &mut PgWireClient,
    ) -> Result<BTreeMap<String, PgPublicationTableFilter>> {
        if !self.pg_catalog_available.load(Ordering::Acquire)
            || !self.pub_filters_supported.load(Ordering::Acquire)
        {
            return Ok(BTreeMap::new());
        }
        let q = format!(
            "SELECT pt.schemaname, pt.tablename, array_to_json(pt.attnames)::text, pt.rowfilter, \
             EXISTS (SELECT 1 FROM pg_publication p \
                     JOIN pg_publication_rel pr ON pr.prpubid = p.oid \
                     JOIN pg_class c ON (pr.prrelid = c.oid OR pr.prrelid IN (SELECT relid FROM pg_partition_ancestors(c.oid))) \
                     JOIN pg_namespace n ON n.oid = c.relnamespace \
                     WHERE p.pubname = pt.pubname AND n.nspname = pt.schemaname \
                       AND c.relname = pt.tablename AND pr.prattrs IS NOT NULL)::text \
             FROM pg_publication_tables pt WHERE pt.pubname = '{}' ORDER BY pt.schemaname, pt.tablename",
            self.cfg.publication_name
        );
        let res = match sql_conn.simple_query(&q) {
            Ok(r) => r,
            Err(e) if is_missing_pg15_pub_filter_col_error(&e) => {
                self.pub_filters_supported.store(false, Ordering::Release);
                if let Ok(mut g) = self.pub_table_filters.lock() {
                    g.clear();
                }
                return Ok(BTreeMap::new());
            }
            Err(e) => return Err(e),
        };
        let mut raw_rows: Vec<PgPublicationTableRow> = Vec::new();
        if let Some(first) = res.first() {
            for row in &first.rows {
                if let (Some(Some(s)), Some(Some(t))) = (row.first(), row.get(1)) {
                    let attnames = if row.len() >= 4 {
                        row.get(2).and_then(|v| v.clone())
                    } else {
                        None
                    };
                    let rowfilter = if row.len() >= 4 {
                        row.get(3).and_then(|v| v.clone())
                    } else {
                        None
                    };
                    let explicit_col_list = row
                        .get(4)
                        .and_then(|v| v.as_deref())
                        .map(|raw| matches!(raw.trim(), "t" | "true" | "1"));
                    raw_rows.push((s.clone(), t.clone(), attnames, rowfilter, explicit_col_list));
                }
            }
        }
        let merged = merge_pg_publication_table_rows(&raw_rows)?;
        if let Ok(mut g) = self.pub_table_filters.lock() {
            *g = merged.clone();
        }
        Ok(merged)
    }

    fn validate_pg_cdc_metadata_columns_on_conn(
        &self,
        sql_conn: &mut PgWireClient,
        schema: &str,
        pg_table: &str,
    ) -> Result<()> {
        if !self.pg_catalog_available.load(Ordering::Acquire) {
            return Ok(());
        }
        validate_pg_ident(schema, "schema")?;
        validate_pg_ident(pg_table, "pg_table")?;
        let q = pg_cdc_attribute_query(schema, pg_table, "a.attname");
        let columns = sql_conn.simple_query(&q)?;
        let Some(first) = columns.first() else {
            return Ok(());
        };
        let key = format!("{schema}.{pg_table}");
        let published_cols = self
            .cached_pub_table_filter(&key)
            .and_then(|f| f.published_columns);
        let names = first
            .rows
            .iter()
            .filter_map(|row| row.first().and_then(|value| value.as_deref()))
            .filter(|name| {
                published_cols
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(*name))
            });
        validate_pg_cdc_metadata_names(schema, pg_table, names, self.cfg.compat_columns)
    }

    fn refresh_publishes_stored_generated_on_conn(&self, sql_conn: &mut PgWireClient) -> bool {
        if sql_conn.server_version_num() < 180_000 {
            self.pub_publishes_stored_generated
                .store(false, Ordering::Release);
            self.pub_publishes_stored_generated_checked
                .store(true, Ordering::Release);
            return false;
        }
        if !self.pg_catalog_available.load(Ordering::Acquire) {
            return self.pub_publishes_stored_generated.load(Ordering::Acquire);
        }
        let publishes = fetch_publication_publishes_stored_generated_on_conn(
            sql_conn,
            &self.cfg.publication_name,
        );
        self.pub_publishes_stored_generated
            .store(publishes, Ordering::Release);
        self.pub_publishes_stored_generated_checked
            .store(true, Ordering::Release);
        publishes
    }

    fn ensure_publishes_stored_generated_on_conn(&self, sql_conn: &mut PgWireClient) -> bool {
        if self
            .pub_publishes_stored_generated_checked
            .load(Ordering::Acquire)
        {
            return self.pub_publishes_stored_generated.load(Ordering::Acquire);
        }
        self.refresh_publishes_stored_generated_on_conn(sql_conn)
    }

    fn ensure_publication_and_resolve_tables(
        &self,
        sql_conn: &mut PgWireClient,
        allow_create_pub: bool,
    ) -> Result<Vec<(String, String)>> {
        let pub_check = sql_conn.simple_query(&format!(
            "SELECT pubname, oid::text FROM pg_publication WHERE pubname = '{}'",
            self.cfg.publication_name
        ))?;
        let pub_exists = pub_check
            .first()
            .map(|r| !r.rows.is_empty())
            .unwrap_or(false);
        let has_catalog_oid = !pub_exists
            || pub_check
                .first()
                .and_then(|r| r.rows.first())
                .is_some_and(|row| {
                    row.len() >= 2 && row[1].as_deref().is_some_and(|s| !s.is_empty())
                });
        self.pg_catalog_available
            .store(has_catalog_oid, Ordering::Release);

        if !pub_exists {
            if !allow_create_pub || !self.cfg.auto_create_publication {
                return Err(DbError::NotFound(format!(
                    "PostgreSQL publication '{}' does not exist{}",
                    self.cfg.publication_name,
                    if allow_create_pub {
                        " (create it or pass --auto-create-publication)"
                    } else {
                        " (read-only parity verification will not create publications)"
                    }
                )));
            }
            let with_clause = if self.cfg.publish_via_partition_root {
                " WITH (publish_via_partition_root = true)"
            } else {
                ""
            };
            if self.cfg.tables.is_empty() {
                sql_conn.simple_query(&format!(
                    "CREATE PUBLICATION \"{}\" FOR ALL TABLES{with_clause}",
                    self.cfg.publication_name
                ))?;
            } else {
                let mut list = Vec::with_capacity(self.cfg.tables.len());
                for spec in &self.cfg.tables {
                    let (s, t) = parse_schema_table(spec)?;
                    list.push(format!("\"{s}\".\"{t}\""));
                }
                sql_conn.simple_query(&format!(
                    "CREATE PUBLICATION \"{}\" FOR TABLE {}{with_clause}",
                    self.cfg.publication_name,
                    list.join(", ")
                ))?;
            }
        }

        self.refresh_publishes_stored_generated_on_conn(sql_conn);

        let out = if !self.cfg.tables.is_empty() {
            let mut out = Vec::with_capacity(self.cfg.tables.len());
            for spec in &self.cfg.tables {
                out.push(parse_schema_table(spec)?);
            }
            let _ = self.fetch_publication_table_filters(sql_conn)?;
            out
        } else {
            let pg15_query = format!(
                "SELECT pt.schemaname, pt.tablename, array_to_json(pt.attnames)::text, pt.rowfilter, \
                 EXISTS (SELECT 1 FROM pg_publication p \
                         JOIN pg_publication_rel pr ON pr.prpubid = p.oid \
                         JOIN pg_class c ON (pr.prrelid = c.oid OR pr.prrelid IN (SELECT relid FROM pg_partition_ancestors(c.oid))) \
                         JOIN pg_namespace n ON n.oid = c.relnamespace \
                         WHERE p.pubname = pt.pubname AND n.nspname = pt.schemaname \
                           AND c.relname = pt.tablename AND pr.prattrs IS NOT NULL)::text \
                 FROM pg_publication_tables pt WHERE pt.pubname = '{}' ORDER BY pt.schemaname, pt.tablename",
                self.cfg.publication_name
            );
            let pg14_query = format!(
                "SELECT schemaname, tablename FROM pg_publication_tables WHERE pubname = '{}' ORDER BY schemaname, tablename",
                self.cfg.publication_name
            );
            let res = if self.pg_catalog_available.load(Ordering::Acquire)
                && self.pub_filters_supported.load(Ordering::Acquire)
            {
                match sql_conn.simple_query(&pg15_query) {
                    Ok(r) => r,
                    Err(e) if is_missing_pg15_pub_filter_col_error(&e) => {
                        self.pub_filters_supported.store(false, Ordering::Release);
                        if let Ok(mut g) = self.pub_table_filters.lock() {
                            g.clear();
                        }
                        sql_conn.simple_query(&pg14_query)?
                    }
                    Err(e) => return Err(e),
                }
            } else {
                sql_conn.simple_query(&pg14_query)?
            };
            let mut out = Vec::new();
            let mut seen_tables: BTreeSet<(String, String)> = BTreeSet::new();
            let mut filter_rows: Vec<PgPublicationTableRow> = Vec::new();
            if let Some(first) = res.first() {
                for row in &first.rows {
                    if let (Some(Some(s)), Some(Some(t))) = (row.first(), row.get(1)) {
                        validate_pg_ident(s, "schema")?;
                        validate_pg_ident(t, "table")?;
                        if seen_tables.insert((s.clone(), t.clone())) {
                            out.push((s.clone(), t.clone()));
                        }
                        if row.len() >= 4 {
                            let explicit_col_list = row
                                .get(4)
                                .and_then(|v| v.as_deref())
                                .map(|raw| matches!(raw.trim(), "t" | "true" | "1"));
                            filter_rows.push((
                                s.clone(),
                                t.clone(),
                                row.get(2).and_then(|v| v.clone()),
                                row.get(3).and_then(|v| v.clone()),
                                explicit_col_list,
                            ));
                        }
                    }
                }
            }
            if !filter_rows.is_empty() {
                let merged = merge_pg_publication_table_rows(&filter_rows)?;
                if let Ok(mut g) = self.pub_table_filters.lock() {
                    *g = merged;
                }
            }
            out
        };

        // Validate every published source schema before the snapshot can create a destination or
        // write rows. This keeps a later table's reserved metadata column from being discovered
        // only after an earlier table has already been copied.
        for (schema, pg_table) in &out {
            self.validate_pg_cdc_metadata_columns_on_conn(sql_conn, schema, pg_table)?;
        }

        // Fail closed on accidental cross-schema destination table name collisions (e.g.
        // `app.users` vs `auth.users`). Explicit `table_route_overrides` entries are permitted to
        // map multiple compatible source partitions to one destination table (`TRA-154`); their
        // column and PK schemas are checked at introspection time.
        let mut dest_seen: HashMap<String, String> = HashMap::new();
        for (s, t) in &out {
            let src = format!("{s}.{t}");
            let dest = self.cfg.destination_table_name(s, t);
            if let Some(prev) = dest_seen.get(&dest)
                && *prev != src
                && !self.allows_shared_destination(prev, &src)
            {
                return Err(DbError::InvalidArgument(format!(
                    "destination table name collision: '{prev}' and '{src}' both map to TrajectDB table '{dest}'"
                )));
            }
            dest_seen.entry(dest).or_insert(src);
        }
        Ok(out)
    }

    fn allows_shared_destination(&self, src_a: &str, src_b: &str) -> bool {
        self.cfg.table_route_overrides.contains_key(src_a)
            && self.cfg.table_route_overrides.contains_key(src_b)
    }

    /// Fail closed before re-copying `key` into a shared destination it already wrote to (`TRA-6`).
    ///
    /// A prior checkpoint entry for `key` routed to `target_table`, or the pruned-source token a
    /// warm restart left in `pub_membership_ids` when it removed such an entry, means an earlier
    /// backfill attempt (interrupted, so `snapshot_completed == false`) or an earlier publication
    /// or `--tables` membership window may have left this source's rows in the target. A
    /// non-shared target is truncated before the re-copy, but a target shared with another
    /// explicitly routed source has no per-source discriminator: truncating it would delete the
    /// sibling's live rows, and skipping the truncate would leave rows deleted or re-keyed in
    /// PostgreSQL since then live under `FINAL`. Returns a non-retryable `InvalidArgument` naming
    /// the table, the sibling and the target instead.
    fn refuse_shared_target_rebackfill(
        &self,
        ck: &PgMirrorCheckpoint,
        key: &str,
        target_table: &str,
    ) -> Result<()> {
        let wrote_target_before = ck
            .tables
            .get(key)
            .is_some_and(|prev| prev.target_table == target_table)
            || ck
                .pub_membership_ids
                .get(key)
                .and_then(|tok| tok.strip_prefix(PG_PRUNED_SHARED_TARGET_PREFIX))
                == Some(target_table);
        if !wrote_target_before {
            return Ok(());
        }
        if let Some((sibling, _)) = ck.tables.iter().find(|(k, m)| {
            k.as_str() != key
                && m.target_table == target_table
                && self.allows_shared_destination(k.as_str(), key)
        }) {
            return Err(DbError::InvalidArgument(format!(
                "cannot re-copy PostgreSQL table '{key}' into shared TrajectDB destination '{target_table}' (also routed from '{sibling}'): rows '{key}' wrote in an earlier interrupted backfill or publication or --tables membership window cannot be cleared without deleting '{sibling}' rows, and keeping them could leave rows deleted in PostgreSQL live; rebuild the mirror with a new slot, a fresh checkpoint and a clean destination, or remove the checkpoint and restart with --allow-rebootstrap-on-missing-checkpoint"
            )));
        }
        Ok(())
    }

    fn shared_destination_siblings(
        &self,
        ck: &PgMirrorCheckpoint,
        key: &str,
        target_table: &str,
    ) -> Vec<String> {
        let mut siblings: Vec<String> = ck
            .tables
            .iter()
            .filter(|(k, m)| k.as_str() != key && m.target_table == target_table)
            .map(|(k, _)| k.clone())
            .collect();
        for (src, dst) in &self.cfg.table_route_overrides {
            if src != key && dst == target_table && !siblings.iter().any(|s| s == src) {
                siblings.push(src.clone());
            }
        }
        siblings.sort();
        siblings
    }

    fn is_shared_destination(
        &self,
        ck: &PgMirrorCheckpoint,
        key: &str,
        target_table: &str,
    ) -> bool {
        !self
            .shared_destination_siblings(ck, key, target_table)
            .is_empty()
    }

    fn check_shared_destination_compat(
        &self,
        ck: &PgMirrorCheckpoint,
        key: &str,
        meta: &PgMirroredTableMeta,
    ) -> Result<bool> {
        let mut shared = false;
        for (prev_key, prev_meta) in &ck.tables {
            if prev_key == key || prev_meta.target_table != meta.target_table {
                continue;
            }
            if !self.allows_shared_destination(prev_key, key) {
                return Err(DbError::InvalidArgument(format!(
                    "destination table name collision: '{prev_key}' and '{key}' both map to TrajectDB table '{}'",
                    meta.target_table
                )));
            }
            if prev_meta.pk_columns != meta.pk_columns {
                return Err(DbError::InvalidArgument(format!(
                    "incompatible shared destination '{}' between '{prev_key}' and '{key}': primary keys differ ({:?} vs {:?})",
                    meta.target_table, prev_meta.pk_columns, meta.pk_columns
                )));
            }
            let prev_cols: Vec<(&str, String)> = prev_meta
                .columns
                .iter()
                .map(|(n, oid, _)| (n.as_str(), pg_oid_to_trajectdb_type(*oid, false)))
                .collect();
            let cur_cols: Vec<(&str, String)> = meta
                .columns
                .iter()
                .map(|(n, oid, _)| (n.as_str(), pg_oid_to_trajectdb_type(*oid, false)))
                .collect();
            if prev_cols != cur_cols {
                return Err(DbError::InvalidArgument(format!(
                    "incompatible shared destination '{}' between '{prev_key}' and '{key}': column schemas differ",
                    meta.target_table
                )));
            }
            shared = true;
        }
        Ok(shared)
    }

    fn introspect_and_create_table(
        &self,
        sql_conn: &mut PgWireClient,
        schema: &str,
        pg_table: &str,
    ) -> Result<PgMirroredTableMeta> {
        validate_pg_ident(schema, "schema")?;
        validate_pg_ident(pg_table, "pg_table")?;
        let publishes_stored_generated = self.ensure_publishes_stored_generated_on_conn(sql_conn);
        let cols_q = pg_cdc_attribute_query(
            schema,
            pg_table,
            "a.attname, a.atttypid::bigint, NOT a.attnotnull, a.atttypmod::bigint, a.attnum::bigint, a.attgenerated",
        );
        let cols_res = sql_conn.simple_query(&cols_q)?;
        let key = format!("{schema}.{pg_table}");
        let pub_filter = self.cached_pub_table_filter(&key);
        let published_cols = pub_filter.as_ref().and_then(|f| f.published_columns.clone());
        let has_explicit_col_list = pub_filter
            .as_ref()
            .is_some_and(|f| f.has_explicit_column_list);
        let mut columns = Vec::new();
        let mut attribute_names = Vec::new();
        let mut unsupported_generated_cols = Vec::new();
        let mut ddl_state = PgTableColumnDdlState::default();
        if let Some(first) = cols_res.first() {
            for row in &first.rows {
                let name = row
                    .first()
                    .and_then(|x| x.as_deref())
                    .ok_or_else(|| DbError::Storage("missing attname in pg_attribute".into()))?;
                let attgenerated = row
                    .get(5)
                    .and_then(|x| x.as_deref())
                    .map(str::trim)
                    .unwrap_or("");
                let excluded_by_pub = published_cols
                    .as_ref()
                    .is_some_and(|allowed_cols| !allowed_cols.contains(name));
                if !attgenerated.is_empty() {
                    // On PostgreSQL 15–17, `pg_publication_tables.attnames` always omits generated
                    // columns even when the publication has no column list (`FOR TABLE t` /
                    // `FOR ALL TABLES`). Only skip a generated column when the publication
                    // explicitly declared a column list (`prattrs IS NOT NULL`) that omits it.
                    if has_explicit_col_list && excluded_by_pub {
                        continue;
                    }
                    attribute_names.push(name.to_string());
                    if !(attgenerated == "s" && publishes_stored_generated) {
                        unsupported_generated_cols.push(name.to_string());
                        continue;
                    }
                } else {
                    if excluded_by_pub {
                        continue;
                    }
                    attribute_names.push(name.to_string());
                }
                validate_pg_ident(name, "column")?;
                let oid: u32 = row
                    .get(1)
                    .and_then(|x| x.as_deref())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(25);
                let nullable = row
                    .get(2)
                    .and_then(|x| x.as_deref())
                    .map(|s| s == "t" || s == "true")
                    .unwrap_or(true);
                if let Some(tm) = row
                    .get(3)
                    .and_then(|x| x.as_deref())
                    .and_then(|s| s.parse::<i32>().ok())
                {
                    ddl_state.type_mods.insert(name.to_string(), tm);
                }
                if let Some(an) = row
                    .get(4)
                    .and_then(|x| x.as_deref())
                    .and_then(|s| s.parse::<i16>().ok())
                {
                    ddl_state.attnums.insert(name.to_string(), an);
                }
                columns.push((name.to_string(), oid, nullable));
            }
        }
        validate_pg_cdc_metadata_names(
            schema,
            pg_table,
            attribute_names.iter().map(String::as_str),
            self.cfg.compat_columns,
        )?;
        if !unsupported_generated_cols.is_empty() {
            let cols_display = unsupported_generated_cols.join(", ");
            return Err(DbError::InvalidArgument(format!(
                "PostgreSQL table '{schema}.{pg_table}' has unpublished generated column(s) [{cols_display}] that PostgreSQL logical replication does not publish on this server/publication; exclude them with a PostgreSQL 15+ publication column list (for example, FOR TABLE {schema}.{pg_table} (<regular columns>)), enable publish_generated_columns = stored on PostgreSQL 18+ for stored generated columns, or materialize them as regular columns"
            )));
        }
        if !ddl_state.is_empty()
            && let Ok(mut cache) = self.introspected_ddl_cache.lock()
        {
            cache.insert(format!("{schema}.{pg_table}"), ddl_state);
        }
        if columns.is_empty() {
            return Err(DbError::NotFound(format!(
                "PostgreSQL table '{schema}.{pg_table}' not found or has 0 non-generated columns"
            )));
        }

        // Read `pg_class.relreplident` so that when `REPLICA IDENTITY USING INDEX` (`'i'`) is set
        // on a table that ALSO has a different `PRIMARY KEY`, we key the mirror on the replica
        // identity index columns (which PostgreSQL actually emits in DELETE / key-change UPDATE
        // `'K'` tuples) rather than the surrogate PK (which arrives as NULL).
        let relident_q = format!(
            concat!(
                "SELECT c.relreplident::text ",
                "FROM pg_class c ",
                "JOIN pg_namespace n ON c.relnamespace = n.oid ",
                "WHERE n.nspname = '{schema}' AND c.relname = '{pg_table}'"
            ),
            schema = schema,
            pg_table = pg_table
        );
        let relreplident: String = sql_conn
            .simple_query(&relident_q)?
            .first()
            .and_then(|r| r.rows.first())
            .and_then(|row| row.first())
            .and_then(|v| v.as_deref())
            .unwrap_or("d")
            .to_string();

        let ri_q = format!(
            concat!(
                "SELECT a.attname ",
                "FROM pg_index i ",
                "JOIN pg_class c ON i.indrelid = c.oid ",
                "JOIN pg_namespace n ON c.relnamespace = n.oid ",
                "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey) ",
                "WHERE n.nspname = '{schema}' AND c.relname = '{pg_table}' ",
                "  AND i.indisreplident AND i.indisunique ",
                "ORDER BY array_position(i.indkey, a.attnum)"
            ),
            schema = schema,
            pg_table = pg_table
        );
        let pk_q = format!(
            concat!(
                "SELECT a.attname ",
                "FROM pg_index i ",
                "JOIN pg_class c ON i.indrelid = c.oid ",
                "JOIN pg_namespace n ON c.relnamespace = n.oid ",
                "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey) ",
                "WHERE n.nspname = '{schema}' AND c.relname = '{pg_table}' AND i.indisprimary ",
                "ORDER BY array_position(i.indkey, a.attnum)"
            ),
            schema = schema,
            pg_table = pg_table
        );

        let mut pk_columns = Vec::new();
        if relreplident == "i" {
            let ri_res = sql_conn.simple_query(&ri_q)?;
            if let Some(first) = ri_res.first() {
                for row in &first.rows {
                    if let Some(Some(pk)) = row.first() {
                        validate_pg_ident(pk, "pk_column")?;
                        pk_columns.push(pk.clone());
                    }
                }
            }
        }
        if pk_columns.is_empty() {
            let pk_res = sql_conn.simple_query(&pk_q)?;
            if let Some(first) = pk_res.first() {
                for row in &first.rows {
                    if let Some(Some(pk)) = row.first() {
                        validate_pg_ident(pk, "pk_column")?;
                        pk_columns.push(pk.clone());
                    }
                }
            }
        }
        if pk_columns.is_empty() && relreplident != "i" {
            // Fall back ONLY to an explicit unique `REPLICA IDENTITY USING INDEX` (never arbitrary columns[0]).
            let ri_res = sql_conn.simple_query(&ri_q)?;
            if let Some(first) = ri_res.first() {
                for row in &first.rows {
                    if let Some(Some(pk)) = row.first() {
                        validate_pg_ident(pk, "pk_column")?;
                        pk_columns.push(pk.clone());
                    }
                }
            }
        }
        if pk_columns.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "PostgreSQL table '{schema}.{pg_table}' has no PRIMARY KEY and no unique REPLICA IDENTITY index; add a PRIMARY KEY or unique REPLICA IDENTITY index to mirror safely into ReplacingMergeTree"
            )));
        }

        let target_table = self.cfg.destination_table_name(schema, pg_table);
        let ddl = build_create_mirror_table_ddl(
            &target_table,
            &columns,
            &pk_columns,
            self.cfg.compat_columns,
        )?;
        self.sink.execute_ddl(&ddl)?;
        // When `target_table` already exists (for example after an interrupted initial copy or
        // warm-restart backfill reset), `CREATE TABLE IF NOT EXISTS` is a no-op; ensure every
        // currently published non-PK source column exists in the destination table catalog before
        // copying so `DESCRIBE` and subsequent `RENAME COLUMN` statements match PostgreSQL.
        for (name, oid, _) in &columns {
            if pk_columns.contains(name) {
                continue;
            }
            let tdb_ty = pg_oid_to_trajectdb_type(*oid, true);
            self.sink.execute_ddl(&format!(
                "ALTER TABLE `{target_table}` ADD COLUMN IF NOT EXISTS `{name}` {tdb_ty}"
            ))?;
        }

        Ok(PgMirroredTableMeta {
            schema: schema.to_string(),
            pg_table: pg_table.to_string(),
            target_table,
            pk_columns,
            columns,
            snapshot_completed: false,
            snapshot_rows: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn run_initial_snapshot(
        &self,
        sql_conn: &mut PgWireClient,
        table_specs: &[(String, String)],
        consistent_lsn: u64,
        snapshot_name: &str,
        ck: &mut PgMirrorCheckpoint,
        shutdown: &AtomicBool,
    ) -> Result<()> {
        if snapshot_name.is_empty()
            || !snapshot_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(DbError::InvalidArgument(format!(
                "unsafe PostgreSQL snapshot identifier '{snapshot_name}'"
            )));
        }
        // Begin point-in-time REPEATABLE READ READ ONLY snapshot transaction pinned to the slot!
        sql_conn.simple_query("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")?;
        if let Err(e) = sql_conn.simple_query(&format!("SET TRANSACTION SNAPSHOT '{snapshot_name}'"))
        {
            let _ = sql_conn.simple_query("ROLLBACK");
            return Err(e);
        }

        let ver_col = self.cfg.compat_columns.version_col();
        let del_col = self.cfg.compat_columns.is_deleted_col();
        let sync_col = self.cfg.compat_columns.synced_at_col();
        let snap_version = snapshot_cdc_version(consistent_lsn);
        let attempt_nonce = format!("{consistent_lsn:x}-{:x}", now_unix_nanos());
        let attempt_nonce_ref = attempt_nonce.as_str();
        let synced_at = format_unix_ms_iso(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
        );

        let mut target_sources: BTreeMap<String, usize> = BTreeMap::new();
        for (schema, pg_table) in table_specs {
            *target_sources
                .entry(self.cfg.destination_table_name(schema, pg_table))
                .or_insert(0) += 1;
        }
        let snap_result: Result<()> = (|| {
            for (schema, pg_table) in table_specs {
                if shutdown.load(Ordering::Acquire) {
                    return Ok(());
                }
                let key = format!("{schema}.{pg_table}");
                let mut meta = self.introspect_and_create_table(sql_conn, schema, pg_table)?;
                let shared_target = self.check_shared_destination_compat(ck, &key, &meta)?;
                // Reconcile any persisted pre-reset columns dropped during the outage before
                // recording `meta` in `ck.tables`. Errors are propagated so `pending_drop_reconcile`
                // stays persisted on disk and the retry repeats any incomplete `DROP COLUMN`.
                let mut had_pending_drop = false;
                if let Some(prev_cols) = ck.pending_drop_reconcile.get(&key) {
                    had_pending_drop = true;
                    if !shared_target
                        && target_sources.get(&meta.target_table).copied().unwrap_or(0) <= 1
                    {
                        let cur_col_names: BTreeSet<&str> =
                            meta.columns.iter().map(|(c, _, _)| c.as_str()).collect();
                        for old_col in prev_cols {
                            if !meta.pk_columns.contains(old_col)
                                && !cur_col_names.contains(old_col.as_str())
                            {
                                validate_pg_ident(old_col, "column")?;
                                self.sink.execute_ddl(&format!(
                                    "ALTER TABLE `{}` DROP COLUMN IF EXISTS `{old_col}`",
                                    meta.target_table
                                ))?;
                            }
                        }
                    }
                }
                if had_pending_drop {
                    ck.pending_drop_reconcile.remove(&key);
                }
                // Record table in checkpoint immediately so a mid-table crash knows to truncate it on reset!
                ck.tables.insert(key.clone(), meta.clone());
                self.save_checkpoint_opts(ck, false)?;

                let col_list: Vec<String> = meta
                    .columns
                    .iter()
                    .map(|(c, _, _)| format!("\"{c}\""))
                    .collect();
                let row_filter = self
                    .cached_pub_table_filter(&key)
                    .and_then(|f| f.row_filter);

                // Parallel CTID-partitioned multi-worker EXPORT_SNAPSHOT copy when `snapshot_parallelism > 1`!
                let mut used_parallel = false;
                let mut table_rows = 0u64;
                if self.cfg.snapshot_parallelism > 1 {
                    let size_q = format!(
                        concat!(
                            "SELECT c.relkind::text, pg_relation_size(c.oid)::bigint, ",
                            "current_setting('block_size')::bigint ",
                            "FROM pg_class c JOIN pg_namespace n ON c.relnamespace = n.oid ",
                            "WHERE n.nspname = '{schema}' AND c.relname = '{pg_table}'"
                        ),
                        schema = schema,
                        pg_table = pg_table
                    );
                    if let Ok(sz_res) = sql_conn.simple_query(&size_q)
                        && let Some(r) = sz_res.first().and_then(|rs| rs.rows.first())
                        && r.first().and_then(|x| x.as_deref()) == Some("r")
                        && let (Some(rel_bytes), Some(blk_bytes)) = (
                            r.get(1)
                                .and_then(|x| x.as_deref())
                                .and_then(|s| s.parse::<u64>().ok()),
                            r.get(2)
                                .and_then(|x| x.as_deref())
                                .and_then(|s| s.parse::<u64>().ok())
                                .filter(|&b| b > 0),
                        )
                    {
                        let total_pages = rel_bytes.div_ceil(blk_bytes);
                        let ranges = compute_ctid_ranges(total_pages, self.cfg.snapshot_parallelism);
                        if ranges.len() > 1 {
                            used_parallel = true;
                            let col_list_ref_slice = col_list.as_slice();
                            let row_filter_ref = row_filter.as_deref();
                            let meta_ref = &meta;
                            let synced_ref = synced_at.as_str();
                            let total_copied = AtomicU64::new(0);
                            let total_copied_ref = &total_copied;
                            let first_err: Mutex<Option<DbError>> = Mutex::new(None);
                            let first_err_ref = &first_err;
                            let abort_flag = AtomicBool::new(false);
                            let abort_ref = &abort_flag;

                            std::thread::scope(|scope| {
                                for (chunk_idx, &(start_pg, end_pg)) in ranges.iter().enumerate() {
                                    scope.spawn(move || {
                                        let run_chunk = || -> Result<u64> {
                                            let mut wconn = PgWireClient::connect(&self.cfg, false)?;
                                            wconn.simple_query(
                                                "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
                                            )?;
                                            if let Err(e) = wconn.simple_query(&format!(
                                                "SET TRANSACTION SNAPSHOT '{snapshot_name}'"
                                            )) {
                                                let _ = wconn.simple_query("ROLLBACK");
                                                wconn.terminate();
                                                return Err(e);
                                            }
                                            let ctid_pred = match end_pg {
                                                Some(end_p) => format!(
                                                    "ctid >= '({start_pg},0)'::tid AND ctid < '({end_p},0)'::tid"
                                                ),
                                                None => format!(
                                                    "ctid >= '({start_pg},0)'::tid"
                                                ),
                                            };
                                            let chunk_copy_sql = build_pg_snapshot_copy_sql(
                                                schema,
                                                pg_table,
                                                col_list_ref_slice,
                                                Some(&ctid_pred),
                                                row_filter_ref,
                                            );
                                            let mut batch: Vec<CustomRow> =
                                                Vec::with_capacity(self.cfg.snapshot_batch_rows);
                                            let mut batch_bytes = 0usize;
                                            let mut batch_seq = 0u64;
                                            let mut chunk_rows = 0u64;

                                            let copy_res = wconn.copy_out_stream(&chunk_copy_sql, |line| {
                                                if shutdown.load(Ordering::Acquire)
                                                    || abort_ref.load(Ordering::Acquire)
                                                {
                                                    return Err(DbError::Http(
                                                        "shutdown requested during parallel snapshot".into(),
                                                    ));
                                                }
                                                let fields = parse_pg_copy_text_row(line)?;
                                                if fields.len() != meta_ref.columns.len() {
                                                    return Err(DbError::Corruption(format!(
                                                        "COPY column count mismatch on {schema}.{pg_table}: expected {}, got {}",
                                                        meta_ref.columns.len(),
                                                        fields.len()
                                                    )));
                                                }
                                                let mut row: CustomRow = BTreeMap::new();
                                                let mut row_bytes = 0usize;
                                                for ((col_name, oid, _), val_opt) in
                                                    meta_ref.columns.iter().zip(fields)
                                                {
                                                    match val_opt {
                                                        Some(txt) => {
                                                            row_bytes += col_name.len() + txt.len() + 8;
                                                            row.insert(
                                                                col_name.clone(),
                                                                pg_text_value_to_json(*oid, &txt),
                                                            );
                                                        }
                                                        None => {
                                                            row.insert(col_name.clone(), JsonValue::Null);
                                                        }
                                                    }
                                                }
                                                row.insert(ver_col.to_string(), JsonValue::Int(snap_version));
                                                row.insert(del_col.to_string(), JsonValue::Int(0));
                                                row.insert(
                                                    sync_col.to_string(),
                                                    JsonValue::String(synced_ref.to_string()),
                                                );

                                                // A large row goes to the sink on its own.
                                                if snapshot_row_needs_preflush(
                                                    batch.len(),
                                                    batch_bytes,
                                                    row_bytes,
                                                    self.cfg.snapshot_batch_bytes,
                                                ) {
                                                    let flush_rows = std::mem::take(&mut batch);
                                                    let n = flush_rows.len() as u64;
                                                    let ik = format!(
                                                        "pgcdc-snap-{}-{}-{schema}.{pg_table}-{attempt_nonce_ref}-c{chunk_idx}-{batch_seq}",
                                                        self.cfg.slot_name, meta_ref.target_table
                                                    );
                                                    self.sink
                                                        .insert_rows(&meta_ref.target_table, flush_rows, &ik)
                                                        .map_err(|e| name_sink_batch_error(schema, pg_table, e))?;
                                                    self.metrics
                                                        .snapshot_rows_total
                                                        .fetch_add(n, Ordering::Relaxed);
                                                    batch_bytes = 0;
                                                    batch_seq += 1;
                                                }
                                                batch_bytes += row_bytes;
                                                batch.push(row);
                                                chunk_rows += 1;

                                                if batch.len() >= self.cfg.snapshot_batch_rows
                                                    || batch_bytes >= self.cfg.snapshot_batch_bytes
                                                {
                                                    let flush_rows = std::mem::take(&mut batch);
                                                    let n = flush_rows.len() as u64;
                                                    let ik = format!(
                                                        "pgcdc-snap-{}-{}-{schema}.{pg_table}-{attempt_nonce_ref}-c{chunk_idx}-{batch_seq}",
                                                        self.cfg.slot_name, meta_ref.target_table
                                                    );
                                                    self.sink
                                                        .insert_rows(&meta_ref.target_table, flush_rows, &ik)
                                                        .map_err(|e| name_sink_batch_error(schema, pg_table, e))?;
                                                    self.metrics
                                                        .snapshot_rows_total
                                                        .fetch_add(n, Ordering::Relaxed);
                                                    batch_bytes = 0;
                                                    batch_seq += 1;
                                                }
                                                Ok(())
                                            });
                                            if copy_res.is_ok() && !batch.is_empty() {
                                                let n = batch.len() as u64;
                                                let ik = format!(
                                                    "pgcdc-snap-{}-{}-{schema}.{pg_table}-{attempt_nonce_ref}-c{chunk_idx}-{batch_seq}",
                                                    self.cfg.slot_name, meta_ref.target_table
                                                );
                                                self.sink
                                                    .insert_rows(&meta_ref.target_table, batch, &ik)
                                                    .map_err(|e| {
                                                        self.annotate_session_sink_error(
                                                            schema, pg_table, e,
                                                        )
                                                    })?;
                                                self.metrics
                                                    .snapshot_rows_total
                                                    .fetch_add(n, Ordering::Relaxed);
                                            }
                                            if copy_res.is_err() || wconn.is_copy_out_aborted() {
                                                wconn.cancel_and_abort(&self.cfg);
                                                copy_res.map_err(|e| {
                                                    self.annotate_session_copy_error(
                                                        schema, pg_table, e,
                                                    )
                                                })?;
                                            } else {
                                                wconn.finish_copy_tx(&self.cfg, "COMMIT");
                                                wconn.terminate();
                                            }
                                            self.metrics
                                                .snapshot_parallel_chunks_total
                                                .fetch_add(1, Ordering::Relaxed);
                                            Ok(chunk_rows)
                                        };
                                        match run_chunk() {
                                            Ok(n) => {
                                                total_copied_ref.fetch_add(n, Ordering::Relaxed);
                                            }
                                            Err(e) => {
                                                // Record the error BEFORE raising the abort flag:
                                                // workers stopped by the flag fail with a generic
                                                // "shutdown requested" error, and must never be the
                                                // one the session reports instead of the root cause.
                                                if let Ok(mut g) = first_err_ref.lock()
                                                    && g.is_none()
                                                {
                                                    *g = Some(e);
                                                }
                                                abort_ref.store(true, Ordering::Release);
                                            }
                                        }
                                    });
                                }
                            });
                            if let Some(err) = first_err.into_inner().ok().flatten() {
                                return Err(err);
                            }
                            table_rows = total_copied.load(Ordering::Relaxed);
                        }
                    }
                }

                if !used_parallel {
                    let copy_sql = build_pg_snapshot_copy_sql(
                        schema,
                        pg_table,
                        &col_list,
                        None,
                        row_filter.as_deref(),
                    );

                    let mut batch: Vec<CustomRow> = Vec::with_capacity(self.cfg.snapshot_batch_rows);
                    let mut batch_bytes = 0usize;
                    let mut batch_seq = 0u64;

                    sql_conn.copy_out_stream(&copy_sql, |line| {
                        if shutdown.load(Ordering::Acquire) {
                            return Err(DbError::Http("shutdown requested during snapshot".into()));
                        }
                        let fields = parse_pg_copy_text_row(line)?;
                        if fields.len() != meta.columns.len() {
                            return Err(DbError::Corruption(format!(
                                "COPY column count mismatch on {schema}.{pg_table}: expected {}, got {}",
                                meta.columns.len(),
                                fields.len()
                            )));
                        }
                        let mut row: CustomRow = BTreeMap::new();
                        let mut row_bytes = 0usize;
                        for ((col_name, oid, _), val_opt) in meta.columns.iter().zip(fields) {
                            match val_opt {
                                Some(txt) => {
                                    row_bytes += col_name.len() + txt.len() + 8;
                                    row.insert(col_name.clone(), pg_text_value_to_json(*oid, &txt));
                                }
                                None => {
                                    row.insert(col_name.clone(), JsonValue::Null);
                                }
                            }
                        }
                        row.insert(ver_col.to_string(), JsonValue::Int(snap_version));
                        row.insert(del_col.to_string(), JsonValue::Int(0));
                        row.insert(sync_col.to_string(), JsonValue::String(synced_at.clone()));

                        // Write the pending rows first when this row would take the batch past
                        // its byte budget, so a large row goes to the sink on its own.
                        if snapshot_row_needs_preflush(
                            batch.len(),
                            batch_bytes,
                            row_bytes,
                            self.cfg.snapshot_batch_bytes,
                        ) {
                            let flush_rows = std::mem::take(&mut batch);
                            let n = flush_rows.len() as u64;
                            let ik = format!(
                                "pgcdc-snap-{}-{}-{schema}.{pg_table}-{attempt_nonce_ref}-{batch_seq}",
                                self.cfg.slot_name, meta.target_table
                            );
                            self.sink
                                .insert_rows(&meta.target_table, flush_rows, &ik)
                                .map_err(|e| name_sink_batch_error(schema, pg_table, e))?;
                            self.metrics
                                .snapshot_rows_total
                                .fetch_add(n, Ordering::Relaxed);
                            batch_bytes = 0;
                            batch_seq += 1;
                        }
                        batch_bytes += row_bytes;
                        batch.push(row);
                        table_rows += 1;

                        if batch.len() >= self.cfg.snapshot_batch_rows
                            || batch_bytes >= self.cfg.snapshot_batch_bytes
                        {
                            let flush_rows = std::mem::take(&mut batch);
                            let n = flush_rows.len() as u64;
                            let ik = format!(
                                "pgcdc-snap-{}-{}-{schema}.{pg_table}-{attempt_nonce_ref}-{batch_seq}",
                                self.cfg.slot_name, meta.target_table
                            );
                            self.sink
                                .insert_rows(&meta.target_table, flush_rows, &ik)
                                .map_err(|e| name_sink_batch_error(schema, pg_table, e))?;
                            self.metrics
                                .snapshot_rows_total
                                .fetch_add(n, Ordering::Relaxed);
                            batch_bytes = 0;
                            batch_seq += 1;
                        }
                        Ok(())
                    })
                    .map_err(|e| self.annotate_session_copy_error(schema, pg_table, e))?;

                    if !batch.is_empty() {
                        let n = batch.len() as u64;
                        let ik = format!(
                            "pgcdc-snap-{}-{}-{schema}.{pg_table}-{attempt_nonce_ref}-{batch_seq}",
                            self.cfg.slot_name, meta.target_table
                        );
                        self.sink
                            .insert_rows(&meta.target_table, batch, &ik)
                            .map_err(|e| self.annotate_session_sink_error(schema, pg_table, e))?;
                        self.metrics
                            .snapshot_rows_total
                            .fetch_add(n, Ordering::Relaxed);
                    }
                }

                meta.snapshot_completed = true;
                meta.snapshot_rows = table_rows;
                ck.rows_applied_total = ck.rows_applied_total.saturating_add(table_rows);
                ck.tables.insert(key, meta);
                self.save_checkpoint_opts(ck, false)?;
            }
            Ok(())
        })();

        sql_conn.finish_copy_tx(&self.cfg, "COMMIT");
        snap_result
    }

    /// Consistently backfill a single table that entered mirroring after initial bootstrap
    /// (warm-restart added table, interrupted mid-backfill resume, or dynamic `ALTER PUBLICATION ADD TABLE`).
    ///
    /// Persists `snapshot_completed = false` before copying, streams all rows from a
    /// `REPEATABLE READ READ ONLY` snapshot stamped with `backfill_version` (strictly below every
    /// WAL commit > `confirmed_flush_lsn` so subsequent WAL changes always win in `ReplacingMergeTree`),
    /// and sets `snapshot_completed = true` + fsyncs the checkpoint ONLY after the full copy succeeds.
    #[allow(clippy::too_many_arguments)]
    fn backfill_table_consistent(
        &self,
        sql_conn: &mut PgWireClient,
        schema: &str,
        pg_table: &str,
        backfill_version: i64,
        ck: &mut PgMirrorCheckpoint,
        shutdown: &AtomicBool,
        mut repl_keepalive: Option<(&mut PgWireClient, u64)>,
    ) -> Result<u64> {
        let key = format!("{schema}.{pg_table}");
        // A re-copy into a shared destination that this source already wrote to cannot clear its
        // stale rows safely: fail closed (non-retryable, names the table) BEFORE touching the sink or
        // overwriting the prior checkpoint entry (`TRA-6`).
        self.refuse_shared_target_rebackfill(
            ck,
            &key,
            &self.cfg.destination_table_name(schema, pg_table),
        )?;
        let _ = self.fetch_publication_table_filters(sql_conn)?;
        let prev_cols: Vec<String> = ck
            .tables
            .get(&key)
            .map(|m| m.columns.iter().map(|(c, _, _)| c.clone()).collect())
            .unwrap_or_default();
        let mut meta = match self.introspect_and_create_table(sql_conn, schema, pg_table) {
            Ok(m) => m,
            Err(DbError::NotFound(msg)) => {
                return Err(DbError::InvalidArgument(format!(
                    "cannot backfill PostgreSQL table '{key}': table does not exist in PostgreSQL ({msg})"
                )));
            }
            Err(e) => return Err(e),
        };
        meta.snapshot_completed = false;
        meta.snapshot_rows = 0;

        // Fail closed on accidental destination table name collision or incompatible shared-target
        // schema before inserting into checkpoint!
        let shared_target = self.check_shared_destination_compat(ck, &key, &meta)?;

        // Persist `snapshot_completed = false` immediately so any crash (`kill -9`) mid-copy
        // triggers a clean truncate-and-recopy backfill on restart (or, for a shared destination,
        // the fail-closed refusal above)!
        ck.tables.insert(key.clone(), meta.clone());
        ck.backfill_snapshots.remove(&key);
        if let Ok(cache) = self.introspected_ddl_cache.lock()
            && let Some(fresh_ddl) = cache.get(&key)
        {
            let entry = ck.table_column_ddl.entry(key.clone()).or_default();
            if !fresh_ddl.attnums.is_empty() {
                entry.attnums = fresh_ddl.attnums.clone();
            }
            if !fresh_ddl.type_mods.is_empty() {
                entry.type_mods = fresh_ddl.type_mods.clone();
            }
        }
        // The new entry records where this source writes, superseding any pruned-source token the
        // refusal above let through (one naming another destination, or a now unshared one).
        if ck
            .pub_membership_ids
            .get(&key)
            .is_some_and(|tok| tok.starts_with(PG_PRUNED_SHARED_TARGET_PREFIX))
        {
            ck.pub_membership_ids.remove(&key);
        }
        self.save_checkpoint_opts(ck, true)?;

        // Clear any partial/stale rows left by an interrupted prior backfill or removal window
        // so rows deleted or re-keyed between attempts never remain live under FINAL. A shared
        // target is never truncated here (that would delete sibling sources' rows): reaching this
        // point with `shared_target` means this source had no prior checkpoint entry or
        // pruned-source token routed to it, because `refuse_shared_target_rebackfill` already
        // refused every re-copy that did.
        if !shared_target {
            validate_pg_ident(&meta.target_table, "target_table")?;
            match self
                .sink
                .execute_ddl(&format!("TRUNCATE TABLE IF EXISTS `{}`", meta.target_table))
            {
                Ok(()) | Err(DbError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
            let cur_col_names: BTreeSet<&str> =
                meta.columns.iter().map(|(c, _, _)| c.as_str()).collect();
            for old_col in &prev_cols {
                if !cur_col_names.contains(old_col.as_str()) {
                    validate_pg_ident(old_col, "column")?;
                    let _ = self.sink.execute_ddl(&format!(
                        "ALTER TABLE `{}` DROP COLUMN IF EXISTS `{old_col}`",
                        meta.target_table
                    ));
                }
            }
            // The destination is empty now, so no pruned source's rows remain in it.
            ck.pub_membership_ids.retain(|_, tok| {
                tok.strip_prefix(PG_PRUNED_SHARED_TARGET_PREFIX) != Some(meta.target_table.as_str())
            });
        }

        let ver_col = self.cfg.compat_columns.version_col();
        let del_col = self.cfg.compat_columns.is_deleted_col();
        let sync_col = self.cfg.compat_columns.synced_at_col();
        let synced_at = format_unix_ms_iso(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
        );
        let col_list: Vec<String> = meta
            .columns
            .iter()
            .map(|(c, _, _)| format!("\"{c}\""))
            .collect();
        let row_filter = self
            .cached_pub_table_filter(&key)
            .and_then(|f| f.row_filter);
        let copy_sql = build_pg_snapshot_copy_sql(
            schema,
            pg_table,
            &col_list,
            None,
            row_filter.as_deref(),
        );

        // Capture the table's current publication membership token BEFORE starting the REPEATABLE READ
        // copy so that a subsequent DROP+ADD even during the copy is detected (`TRA-248`).
        let pre_copy_membership = self.fetch_table_pub_membership(sql_conn, schema, pg_table)?;

        sql_conn.simple_query("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")?;
        // Capture the exact MVCC snapshot visibility (`txid_current_snapshot()`) and current WAL
        // insert watermark inside the REPEATABLE READ transaction before COPY so WAL replay skips
        // pre-snapshot transactions already reflected in the COPY (even under synchronous_commit=off).
        // Fail the backfill rather than silently dropping snapshot alignment if capture fails.
        let snap_query_res = sql_conn.simple_query(
            "SELECT txid_current_snapshot()::text, \
             CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn()::text \
             ELSE pg_current_wal_insert_lsn()::text END",
        );
        let captured_snapshot: PgBackfillSnapshot = match snap_query_res {
            Ok(sets) => {
                let row = sets.first().and_then(|s| s.rows.first());
                let snap_txt = row.and_then(|r| r.first()).and_then(|v| v.as_deref());
                let lsn_txt = row.and_then(|r| r.get(1)).and_then(|v| v.as_deref());
                let parsed = snap_txt.zip(lsn_txt).and_then(|(st, lt)| {
                    let wal_lsn = parse_pg_lsn(lt).ok()?;
                    if wal_lsn == 0 {
                        return None;
                    }
                    PgBackfillSnapshot::parse(st, wal_lsn)
                });
                match parsed {
                    Some(s) => s,
                    None => {
                        let _ = sql_conn.simple_query("ROLLBACK");
                        return Err(DbError::Storage(format!(
                            "failed to capture/parse PostgreSQL backfill MVCC snapshot for '{key}' (snap={snap_txt:?}, lsn={lsn_txt:?})"
                        )));
                    }
                }
            }
            Err(e) => {
                let _ = sql_conn.simple_query("ROLLBACK");
                return Err(e);
            }
        };

        let attempt_nonce = now_unix_nanos();
        let mut table_rows = 0u64;
        let mut last_ka = Instant::now();
        let ka_interval = self.cfg.status_interval.min(Duration::from_secs(5));
        let copy_res: Result<()> = (|| {
            let mut batch: Vec<CustomRow> = Vec::with_capacity(self.cfg.snapshot_batch_rows);
            let mut batch_bytes = 0usize;
            let mut batch_seq = 0u64;

            sql_conn.copy_out_stream(&copy_sql, |line| {
                if shutdown.load(Ordering::Acquire) {
                    return Err(DbError::Http(
                        "shutdown requested during table backfill".into(),
                    ));
                }
                if let Some((ref mut rc, ack_lsn)) = repl_keepalive
                    && last_ka.elapsed() >= ka_interval
                {
                    let _ = rc.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false);
                    self.metrics
                        .keepalives_sent_total
                        .fetch_add(1, Ordering::Relaxed);
                    last_ka = Instant::now();
                }
                let fields = parse_pg_copy_text_row(line)?;
                if fields.len() != meta.columns.len() {
                    return Err(DbError::Corruption(format!(
                        "backfill COPY column count mismatch on {schema}.{pg_table}: expected {}, got {}",
                        meta.columns.len(),
                        fields.len()
                    )));
                }
                let mut row: CustomRow = BTreeMap::new();
                let mut row_bytes = 0usize;
                for ((col_name, oid, _), val_opt) in meta.columns.iter().zip(fields) {
                    match val_opt {
                        Some(txt) => {
                            row_bytes += col_name.len() + txt.len() + 8;
                            row.insert(col_name.clone(), pg_text_value_to_json(*oid, &txt));
                        }
                        None => {
                            row.insert(col_name.clone(), JsonValue::Null);
                        }
                    }
                }
                row.insert(ver_col.to_string(), JsonValue::Int(backfill_version));
                row.insert(del_col.to_string(), JsonValue::Int(0));
                row.insert(sync_col.to_string(), JsonValue::String(synced_at.clone()));

                // A large row goes to the sink on its own.
                if snapshot_row_needs_preflush(
                    batch.len(),
                    batch_bytes,
                    row_bytes,
                    self.cfg.snapshot_batch_bytes,
                ) {
                    let flush_rows = std::mem::take(&mut batch);
                    let n = flush_rows.len() as u64;
                    let ik = format!(
                        "pgcdc-backfill-{}-{}-{schema}.{pg_table}-{attempt_nonce}-{batch_seq}",
                        self.cfg.slot_name, meta.target_table
                    );
                    self.sink
                        .insert_rows(&meta.target_table, flush_rows, &ik)
                        .map_err(|e| name_sink_batch_error(schema, pg_table, e))?;
                    if let Some((ref mut rc, ack_lsn)) = repl_keepalive
                        && last_ka.elapsed() >= ka_interval
                    {
                        let _ = rc.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false);
                        self.metrics
                            .keepalives_sent_total
                            .fetch_add(1, Ordering::Relaxed);
                        last_ka = Instant::now();
                    }
                    self.metrics
                        .snapshot_rows_total
                        .fetch_add(n, Ordering::Relaxed);
                    batch_bytes = 0;
                    batch_seq += 1;
                }
                batch_bytes += row_bytes;
                batch.push(row);
                table_rows += 1;

                if batch.len() >= self.cfg.snapshot_batch_rows
                    || batch_bytes >= self.cfg.snapshot_batch_bytes
                {
                    if let Some((ref mut rc, ack_lsn)) = repl_keepalive
                        && last_ka.elapsed() >= ka_interval
                    {
                        let _ = rc.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false);
                        self.metrics
                            .keepalives_sent_total
                            .fetch_add(1, Ordering::Relaxed);
                        last_ka = Instant::now();
                    }
                    let flush_rows = std::mem::take(&mut batch);
                    let n = flush_rows.len() as u64;
                    let ik = format!(
                        "pgcdc-backfill-{}-{}-{schema}.{pg_table}-{attempt_nonce}-{batch_seq}",
                        self.cfg.slot_name, meta.target_table
                    );
                    self.sink
                        .insert_rows(&meta.target_table, flush_rows, &ik)
                        .map_err(|e| name_sink_batch_error(schema, pg_table, e))?;
                    if let Some((ref mut rc, ack_lsn)) = repl_keepalive
                        && last_ka.elapsed() >= ka_interval
                    {
                        let _ = rc.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false);
                        self.metrics
                            .keepalives_sent_total
                            .fetch_add(1, Ordering::Relaxed);
                        last_ka = Instant::now();
                    }
                    self.metrics
                        .snapshot_rows_total
                        .fetch_add(n, Ordering::Relaxed);
                    batch_bytes = 0;
                    batch_seq += 1;
                }
                Ok(())
            })
            .map_err(|e| self.annotate_session_copy_error(schema, pg_table, e))?;

            if !batch.is_empty() {
                if let Some((ref mut rc, ack_lsn)) = repl_keepalive
                    && last_ka.elapsed() >= ka_interval
                {
                    let _ = rc.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false);
                    self.metrics
                        .keepalives_sent_total
                        .fetch_add(1, Ordering::Relaxed);
                    last_ka = Instant::now();
                }
                let n = batch.len() as u64;
                let ik = format!(
                    "pgcdc-backfill-{}-{}-{schema}.{pg_table}-{attempt_nonce}-{batch_seq}",
                    self.cfg.slot_name, meta.target_table
                );
                self.sink
                    .insert_rows(&meta.target_table, batch, &ik)
                    .map_err(|e| self.annotate_session_sink_error(schema, pg_table, e))?;
                if let Some((ref mut rc, ack_lsn)) = repl_keepalive
                    && last_ka.elapsed() >= ka_interval
                {
                    let _ = rc.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false);
                    self.metrics
                        .keepalives_sent_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.metrics
                    .snapshot_rows_total
                    .fetch_add(n, Ordering::Relaxed);
            }
            Ok(())
        })();

        if let Err(err) = copy_res {
            sql_conn.finish_copy_tx(&self.cfg, "ROLLBACK");
            return Err(err);
        }
        sql_conn.finish_copy_tx(&self.cfg, "COMMIT");

        if shutdown.load(Ordering::Acquire) {
            return Ok(table_rows);
        }

        meta.snapshot_completed = true;
        meta.snapshot_rows = table_rows;
        ck.rows_applied_total = ck.rows_applied_total.saturating_add(table_rows);
        ck.backfill_snapshots.insert(key.clone(), captured_snapshot);
        if let Some(mid) = pre_copy_membership {
            ck.pub_membership_ids.insert(key.clone(), mid);
        }
        ck.tables.insert(key, meta);
        self.save_checkpoint_opts(ck, true)?;
        Ok(table_rows)
    }

    /// Cache a Relation for decoding. An uncovered Relation of a mirrored table was already
    /// checked for reserved metadata column names on the schema path. A Relation decoded inside
    /// a transaction that a copy covers skips that path and may describe a historic layout the
    /// copy supersedes, so it is not refused here: a mirrored table's layout that uses a
    /// reserved name is marked instead, and the first uncovered change that would decode rows
    /// with it stops the mirror (see `check_cached_relation_layout`). A published table that is
    /// not mirrored is cached unmarked: its changes are skipped anyway.
    fn cache_relation(
        &self,
        relations: &mut HashMap<u32, PgRelation>,
        reserved_layouts: &mut HashSet<u32>,
        rel: PgRelation,
        mirrored: bool,
    ) {
        let reserved = mirrored && self.check_cached_relation_layout(&rel).is_err();
        if reserved {
            reserved_layouts.insert(rel.rel_id);
        } else {
            reserved_layouts.remove(&rel.rel_id);
        }
        relations.insert(rel.rel_id, rel);
    }

    /// Refuse to decode a change with a cached layout whose columns use the mirror's reserved
    /// metadata names, so a source value is never overwritten by mirror metadata.
    fn check_cached_relation_layout(&self, rel: &PgRelation) -> Result<()> {
        validate_pg_cdc_metadata_names(
            &rel.namespace,
            &rel.name,
            rel.columns.iter().map(|column| column.name.as_str()),
            self.cfg.compat_columns,
        )
    }

    fn run_replication_loop(
        &self,
        repl_conn: &mut PgWireClient,
        ck: &mut PgMirrorCheckpoint,
        lag_tracker: &StreamingLagTracker,
        shutdown: &AtomicBool,
    ) -> Result<()> {
        let mut relations: HashMap<u32, PgRelation> = HashMap::new();
        let mut rel_infos: HashMap<u32, CachedRelInfo> = HashMap::new();
        let mut toastable_targets: HashSet<String> = HashSet::new();
        // Cached layouts of mirrored tables that use a reserved metadata column name.
        let mut reserved_layouts: HashSet<u32> = HashSet::new();
        let mut cur_tx = InFlightTx::default();
        // `pgoutput` v2+ interleaved concurrent streaming transactions keyed by top-level `xid`.
        let mut streaming_txs: HashMap<u32, InFlightTx> = HashMap::new();
        // Currently active streaming block `xid` (`Some(xid)` between `StreamStart` and `StreamStop`).
        let mut active_stream_xid: Option<u32> = None;
        // `pgoutput` v3+ two-phase commit prepared transactions keyed by `gid`.
        let mut prepared_txs: HashMap<String, InFlightTx> = HashMap::new();
        let mut toast_cache = ToastRowCache::new(
            self.cfg.toast_cache_max_entries,
            self.cfg.toast_cache_max_bytes,
        );
        let mut pending_batches: Vec<(u64, i64, Vec<BufferedTxOp>)> = Vec::new();
        let mut pending_toast_index = PendingToastIndex::default();
        let mut pending_rows = 0usize;
        let mut last_flush = Instant::now();
        let mut last_status_sent = Instant::now();
        let mut last_heartbeat_emit = Instant::now();
        let mut last_pub_membership_check = Instant::now();
        let mut highest_received_lsn = ck.confirmed_flush_lsn;
        let mut highest_applied_lsn = ck.confirmed_flush_lsn.max(ck.applied_end_lsn);
        let mut last_acked_lsn = ck.confirmed_flush_lsn;

        let min_prepare_hold = |preps: &HashMap<String, InFlightTx>| -> Option<u64> {
            preps.values().map(|tx| tx.prepare_hold_lsn.max(1)).min()
        };
        // Carry the earliest prepare hold through overlapping prepared transactions until the last
        // member resolves so out-of-order resolution never advances past a still-needed PREPARE.
        let take_prepared = |preps: &mut HashMap<String, InFlightTx>, gid: &str| -> Option<InFlightTx> {
            let resolved = preps.remove(gid)?;
            if let Some(other) = preps.values_mut().next() {
                other.prepare_hold_lsn = other.prepare_hold_lsn.min(resolved.prepare_hold_lsn);
            }
            Some(resolved)
        };
        let safe_ack_lsn = |confirmed: u64, hold: Option<u64>, ack_floor: u64| -> u64 {
            match hold {
                Some(h) => confirmed.min(h.saturating_sub(1).max(ack_floor)),
                None => confirmed,
            }
            .max(ack_floor)
        };

        // Build allowed source-table filter set from config (`tables` if specified, else all in pub).
        let allowed_filter: Option<BTreeSet<String>> = if self.cfg.tables.is_empty() {
            None
        } else {
            let mut set = BTreeSet::new();
            for spec in &self.cfg.tables {
                let (s, t) = parse_schema_table(spec)?;
                set.insert(format!("{s}.{t}"));
            }
            Some(set)
        };

        let mut xlog_frames_since_status: u64 = 0;
        while !shutdown.load(Ordering::Acquire) {
            let poll_dur = Duration::from_millis(100);
            match repl_conn.read_replication_msg(poll_dur)? {
                Some(PgReplFrame::XLogData {
                    wal_start,
                    wal_end,
                    payload,
                    ..
                }) => {
                    let eff_wal_end = lag_tracker.observe_server_wal_end(wal_end);
                    // Observe the hard slot-lag circuit breaker during active XLogData bursts (not
                    // only on idle Keepalives) and keep the walsender alive during long uncommitted
                    // transactions by repeating only already-acknowledged `last_acked_lsn`.
                    self.check_slot_lag_circuit_breaker(eff_wal_end, last_acked_lsn)?;
                    xlog_frames_since_status = xlog_frames_since_status.wrapping_add(1);
                    if xlog_frames_since_status.is_multiple_of(128)
                        && last_status_sent.elapsed() >= self.cfg.status_interval
                    {
                        repl_conn.send_standby_status_update(
                            last_acked_lsn,
                            last_acked_lsn,
                            last_acked_lsn,
                            false,
                        )?;
                        self.metrics
                            .keepalives_sent_total
                            .fetch_add(1, Ordering::Relaxed);
                        lag_tracker.record_and_publish(
                            &self.metrics,
                            eff_wal_end,
                            last_acked_lsn,
                            self.cfg.max_slot_lag_bytes,
                        );
                        last_status_sent = Instant::now();
                    }
                    if wal_start > highest_received_lsn {
                        highest_received_lsn = wal_start;
                    }
                    let (stream_subxid, msg) =
                        decode_pgoutput_in_stream(&payload, active_stream_xid.is_some())?;
                    match msg {
                        PgOutputMessage::Begin {
                            final_lsn,
                            commit_ts_pg_us,
                            xid,
                        } => {
                            cur_tx.reset();
                            cur_tx.active = true;
                            cur_tx.xid = xid;
                            cur_tx.final_lsn = final_lsn;
                            cur_tx.already_applied =
                                final_lsn > 0 && final_lsn < ck.applied_end_lsn;
                            cur_tx.commit_ts_pg_us = commit_ts_pg_us;
                        }
                        PgOutputMessage::BeginPrepare {
                            prepare_lsn,
                            end_lsn,
                            prepare_ts_pg_us,
                            xid,
                            gid,
                        } => {
                            cur_tx.reset();
                            cur_tx.active = true;
                            cur_tx.xid = xid;
                            cur_tx.final_lsn = end_lsn.max(prepare_lsn);
                            cur_tx.prepare_hold_lsn = if prepare_lsn > 0 {
                                prepare_lsn
                            } else {
                                end_lsn.max(wal_start)
                            };
                            cur_tx.commit_ts_pg_us = prepare_ts_pg_us;
                            cur_tx.gid = Some(gid);
                        }
                        PgOutputMessage::Prepare {
                            prepare_lsn,
                            end_lsn,
                            prepare_ts_pg_us,
                            xid,
                            gid,
                            ..
                        } => {
                            let mut prep = std::mem::take(&mut cur_tx);
                            prep.active = false;
                            prep.xid = xid;
                            prep.final_lsn = end_lsn.max(prep.final_lsn);
                            prep.prepare_hold_lsn = if prepare_lsn > 0 {
                                prepare_lsn
                            } else if prep.prepare_hold_lsn > 0 {
                                prep.prepare_hold_lsn
                            } else if end_lsn > 0 {
                                end_lsn
                            } else {
                                wal_start
                            };
                            prep.commit_ts_pg_us = prepare_ts_pg_us;
                            prep.gid = Some(gid.clone());
                            prepared_txs.insert(gid, prep);
                            self.metrics
                                .two_phase_prepared_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        PgOutputMessage::StreamStart { xid, first_segment } => {
                            // Do NOT pin `prepare_hold_lsn` to `StreamStart`'s `wal_start`: an
                            // interleaved ordinary commit can validly flush past `wal_start`
                            // before `StreamPrepare` arrives; PostgreSQL replays a prepared tx
                            // based on its `prepare_lsn` (`TRA-5`).
                            if first_segment {
                                streaming_txs.insert(xid, InFlightTx::new_active(xid));
                            } else {
                                streaming_txs
                                    .entry(xid)
                                    .or_insert_with(|| InFlightTx::new_active(xid));
                            }
                            active_stream_xid = Some(xid);
                        }
                        PgOutputMessage::StreamStop => {
                            active_stream_xid = None;
                        }
                        PgOutputMessage::StreamPrepare {
                            prepare_lsn,
                            end_lsn,
                            prepare_ts_pg_us,
                            xid,
                            gid,
                            ..
                        } => {
                            // Fail closed when STREAM PREPARE arrives without a preceding
                            // STREAM START transaction buffer (`TRA-5`): never commit 0 rows!
                            let Some(mut prep) = streaming_txs.remove(&xid) else {
                                return Err(DbError::Corruption(format!(
                                    "received pgoutput STREAM PREPARE for unknown streaming xid {xid} (gid '{gid}') at LSN {} (no matching STREAM START in session; failing closed to prevent silent data loss)",
                                    format_pg_lsn(end_lsn)
                                )));
                            };
                            prep.active = false;
                            prep.xid = xid;
                            prep.final_lsn = end_lsn.max(prep.final_lsn);
                            prep.prepare_hold_lsn = if prepare_lsn > 0 {
                                prepare_lsn
                            } else if end_lsn > 0 {
                                end_lsn
                            } else {
                                wal_start
                            };
                            prep.commit_ts_pg_us = prepare_ts_pg_us;
                            prep.gid = Some(gid.clone());
                            prepared_txs.insert(gid, prep);
                            self.metrics
                                .stream_prepared_total
                                .fetch_add(1, Ordering::Relaxed);
                            self.metrics
                                .two_phase_prepared_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        PgOutputMessage::StreamAbort { xid, subxid, .. } => {
                            if subxid == xid {
                                // Full transaction abort: drop & delete any spill file immediately!
                                streaming_txs.remove(&xid);
                            } else if let Some(tx) = streaming_txs.get_mut(&xid) {
                                // Savepoint / subtransaction rollback: discard ONLY `subxid` ops!
                                tx.abort_subxid(subxid);
                            }
                            self.metrics
                                .streamed_tx_aborted_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        PgOutputMessage::RollbackPrepared {
                            rollback_end_lsn,
                            rollback_ts_pg_us,
                            gid,
                            ..
                        } => {
                            take_prepared(&mut prepared_txs, &gid);
                            self.metrics
                                .two_phase_rolled_back_total
                                .fetch_add(1, Ordering::Relaxed);
                            if rollback_end_lsn > highest_received_lsn {
                                highest_received_lsn = rollback_end_lsn;
                            }
                            highest_applied_lsn = highest_applied_lsn.max(rollback_end_lsn);
                            let hold = min_prepare_hold(&prepared_txs);
                            if highest_applied_lsn > ck.confirmed_flush_lsn
                                && hold.is_none_or(|h| highest_applied_lsn < h)
                            {
                                pending_batches.push((
                                    highest_applied_lsn,
                                    pg_ts_us_to_unix_ms(rollback_ts_pg_us),
                                    Vec::new(),
                                ));
                            }
                        }
                        PgOutputMessage::Relation(mut rel) => {
                            let full_key = format!("{}.{}", rel.namespace, rel.name);
                            // A Relation decoded inside a transaction that the table's latest copy
                            // already covers describes a schema that copy supersedes (for example
                            // the pre-DROP layout of a same-transaction DROP + re-ADD). That
                            // transaction's changes are skipped at decode, so only register the
                            // Relation for decoding; schema evolution would undo the copy.
                            let relation_xid =
                                active_stream_xid.or_else(|| cur_tx.active.then_some(cur_tx.xid));
                            let covered_by_copy = relation_xid.is_some_and(|xid| {
                                is_covered_by_backfill_snapshot(ck, &full_key, xid, wal_start)
                            });
                            if !covered_by_copy
                                && allowed_filter
                                    .as_ref()
                                    .is_none_or(|f| f.contains(&full_key))
                            {
                                // Flush already-committed buffered batches BEFORE any Relation-path
                                // schema evolution (RENAME/DROP+ADD/retype) or re-add backfill so
                                // pre-DDL / pre-DROP ops land under the prior schema and LSN before
                                // ALTER TABLE or TRUNCATE+COPY executes.
                                if !pending_batches.is_empty() {
                                    self.flush_committed_batches(
                                        repl_conn,
                                        &mut pending_batches,
                                        ck,
                                        lag_tracker,
                                        min_prepare_hold(&prepared_txs),
                                        &mut highest_applied_lsn,
                                        &mut last_acked_lsn,
                                    )?;
                                    pending_toast_index.clear();
                                    pending_rows = 0;
                                    last_flush = Instant::now();
                                    last_status_sent = Instant::now();
                                }
                                let target_tbl = self
                                    .cfg
                                    .destination_table_name(&rel.namespace, &rel.name);
                                // TRA-94: spilled in-flight ops for this target carry the old column
                                // names and cannot be rewritten, so a rename must fail closed.
                                let inflight_spill_holds_target = (cur_tx.active
                                    && cur_tx.spill_may_hold_target(&target_tbl))
                                    || streaming_txs
                                        .values()
                                        .any(|tx| tx.spill_may_hold_target(&target_tbl))
                                    || prepared_txs
                                        .values()
                                        .any(|tx| tx.spill_may_hold_target(&target_tbl));
                                let hold = min_prepare_hold(&prepared_txs);
                                let ack_lsn = safe_ack_lsn(ck.confirmed_flush_lsn, hold, last_acked_lsn);
                                last_acked_lsn = last_acked_lsn.max(ack_lsn);
                                let (backfilled, renamed, effective_rel, cleared) = self
                                    .ensure_relation_schema_with_shutdown(
                                        &rel,
                                        ck,
                                        shutdown,
                                        Some((repl_conn, ack_lsn)),
                                        inflight_spill_holds_target,
                                    )?;
                                rel = effective_rel;
                                if backfilled {
                                    toast_cache.invalidate_table(&target_tbl);
                                    // TRA-248/TRA-252: ops that in-flight transactions buffered for
                                    // this table before the re-copy must not be applied on top of a
                                    // copy whose snapshot already reflects those transactions.
                                    drop_inflight_ops_covered_by_recopy(
                                        ck,
                                        &full_key,
                                        &target_tbl,
                                        &mut cur_tx,
                                        &mut streaming_txs,
                                        &mut prepared_txs,
                                    )?;
                                } else {
                                    for (old_c, new_c) in &renamed {
                                        toast_cache.rename_column(&target_tbl, old_c, new_c);
                                    }
                                }
                                if !renamed.is_empty() {
                                    // TRA-94: in-RAM ops buffered before this Relation (same-transaction
                                    // DML before the ALTER, or other in-flight transactions) were decoded
                                    // under the old column names; rewrite them to the renamed columns.
                                    rename_buffered_op_columns(&mut cur_tx.ops, &target_tbl, &renamed);
                                    for tx in streaming_txs.values_mut() {
                                        rename_buffered_op_columns(&mut tx.ops, &target_tbl, &renamed);
                                    }
                                    for tx in prepared_txs.values_mut() {
                                        rename_buffered_op_columns(&mut tx.ops, &target_tbl, &renamed);
                                    }
                                }
                                if !cleared.is_empty() {
                                    // TRA-252: in-RAM ops buffered before this Relation (same-transaction
                                    // DML before a DROP COLUMN or a DROP + re-ADD) still carry the value
                                    // the column held before the DROP. PostgreSQL no longer has it, so
                                    // strip it; the column then reads NULL, as in PostgreSQL.
                                    toast_cache.invalidate_table(&target_tbl);
                                    strip_buffered_op_columns(
                                        &mut cur_tx.ops,
                                        &target_tbl,
                                        &full_key,
                                        &cleared,
                                    );
                                    for tx in streaming_txs.values_mut() {
                                        strip_buffered_op_columns(
                                            &mut tx.ops,
                                            &target_tbl,
                                            &full_key,
                                            &cleared,
                                        );
                                    }
                                    for tx in prepared_txs.values_mut() {
                                        strip_buffered_op_columns(
                                            &mut tx.ops,
                                            &target_tbl,
                                            &full_key,
                                            &cleared,
                                        );
                                    }
                                }
                            }
                            let mirrored = allowed_filter
                                .as_ref()
                                .is_none_or(|f| f.contains(&full_key));
                            let rel_id = rel.rel_id;
                            let target_table = self
                                .cfg
                                .destination_table_name(&rel.namespace, &rel.name);
                            if mirrored && rel_has_toastable_cols(&rel) {
                                toastable_targets.insert(target_table.clone());
                            }
                            rel_infos.insert(
                                rel_id,
                                CachedRelInfo {
                                    full_key,
                                    target_table,
                                    mirrored,
                                },
                            );
                            self.cache_relation(
                                &mut relations,
                                &mut reserved_layouts,
                                rel,
                                mirrored,
                            );
                        }
                        PgOutputMessage::Insert { rel_id, tuple } => {
                            if active_stream_xid.is_none() && cur_tx.already_applied {
                                continue;
                            }
                            let rel = relations.get(&rel_id).ok_or_else(|| {
                                DbError::Corruption(format!(
                                    "received pgoutput INSERT for unknown relation OID {rel_id} without preceding Relation ('R') message"
                                ))
                            })?;
                            let rel_info = rel_infos.get(&rel_id).ok_or_else(|| {
                                DbError::Corruption(format!(
                                    "received pgoutput INSERT for uncached relation OID {rel_id}"
                                ))
                            })?;
                            if !rel_info.mirrored {
                                continue;
                            }
                            let full_key = rel_info.full_key.as_str();
                            let top_xid = active_stream_xid.unwrap_or(cur_tx.xid);
                            if is_covered_by_backfill_snapshot(ck, full_key, top_xid, wal_start) {
                                continue;
                            }
                            if reserved_layouts.contains(&rel_id) {
                                self.check_cached_relation_layout(rel)?;
                            }
                            let target = rel_info.target_table.as_str();
                            let op_res = (|| -> Result<BufferedTxOp> {
                                let pk_cols = self.pk_columns_for_rel_key(rel, full_key, ck)?;
                                let pk_values = extract_pk_values(rel, &pk_cols, &tuple)?;
                                let row = self.build_row_from_tuple(rel, &tuple, None, false)?;
                                Ok(BufferedTxOp::Upsert {
                                    target_table: target.to_string(),
                                    pk_values,
                                    row,
                                    is_insert: true,
                                    source_key: Some(full_key.to_string()),
                                })
                            })();
                            let tx_target = if let Some(sx) = active_stream_xid {
                                streaming_txs
                                    .entry(sx)
                                    .or_insert_with(|| InFlightTx::new_active(sx))
                            } else {
                                &mut cur_tx
                            };
                            let eff_subxid = stream_subxid.unwrap_or(tx_target.xid);
                            match op_res {
                                Ok(op) => {
                                    self.push_tx_op_sub(tx_target, eff_subxid, op)?;
                                }
                                Err(e) => {
                                    self.handle_row_error(
                                        e,
                                        wal_start,
                                        tx_target.xid,
                                        full_key,
                                        "INSERT",
                                    )?;
                                }
                            }
                        }
                        PgOutputMessage::Update {
                            rel_id,
                            old_tuple,
                            new_tuple,
                        } => {
                            if active_stream_xid.is_none() && cur_tx.already_applied {
                                continue;
                            }
                            let rel = relations.get(&rel_id).ok_or_else(|| {
                                DbError::Corruption(format!(
                                    "received pgoutput UPDATE for unknown relation OID {rel_id} without preceding Relation ('R') message"
                                ))
                            })?;
                            let rel_info = rel_infos.get(&rel_id).ok_or_else(|| {
                                DbError::Corruption(format!(
                                    "received pgoutput UPDATE for uncached relation OID {rel_id}"
                                ))
                            })?;
                            if !rel_info.mirrored {
                                continue;
                            }
                            let full_key = rel_info.full_key.as_str();
                            let top_xid = active_stream_xid.unwrap_or(cur_tx.xid);
                            if is_covered_by_backfill_snapshot(ck, full_key, top_xid, wal_start) {
                                continue;
                            }
                            if reserved_layouts.contains(&rel_id) {
                                self.check_cached_relation_layout(rel)?;
                            }
                            let target = rel_info.target_table.as_str();
                            let tx_target = if let Some(sx) = active_stream_xid {
                                streaming_txs
                                    .entry(sx)
                                    .or_insert_with(|| InFlightTx::new_active(sx))
                            } else {
                                &mut cur_tx
                            };
                            let eff_subxid = stream_subxid.unwrap_or(tx_target.xid);
                            let tx_xid = tx_target.xid;
                            let hold = min_prepare_hold(&prepared_txs);
                            let keepalive_ack = safe_ack_lsn(ck.confirmed_flush_lsn, hold, last_acked_lsn);
                            let upd_res = (|| -> std::result::Result<(Option<BufferedTxOp>, BufferedTxOp), UpdateError> {
                                let pk_cols = self
                                    .pk_columns_for_rel_key(rel, full_key, ck)
                                    .map_err(UpdateError::Row)?;
                                let is_pk_change = old_tuple.as_ref().is_some_and(|(_, old_cols)| {
                                    pk_changed(rel, &pk_cols, old_cols, &new_tuple)
                                });

                                // Hydrate unchanged `'u'` TOAST columns BEFORE pushing any PK-change tombstone!
                                let has_unchanged_toast = new_tuple
                                    .iter()
                                    .any(|c| matches!(c, PgTupleCol::UnchangedToast));
                                let prev_row = if has_unchanged_toast {
                                    self.hydrate_unchanged_toast(
                                        target,
                                        rel,
                                        &pk_cols,
                                        old_tuple.as_ref().map(|(f, cols)| (*f, cols.as_slice())),
                                        &new_tuple,
                                        is_pk_change,
                                        tx_target,
                                        &pending_toast_index,
                                        &mut toast_cache,
                                        Some((repl_conn, keepalive_ack, &mut last_status_sent)),
                                    )?
                                } else {
                                    None
                                };

                                let del_op = if is_pk_change
                                    && let Some((_is_full, ref old_cols)) = old_tuple
                                {
                                    let old_pk_values =
                                        extract_pk_values(rel, &pk_cols, old_cols).map_err(UpdateError::Row)?;
                                    let old_row =
                                        self.build_tombstone_from_tuple(rel, old_cols).map_err(UpdateError::Row)?;
                                    self.metrics.pk_changes_total.fetch_add(1, Ordering::Relaxed);
                                    Some(BufferedTxOp::Delete {
                                        target_table: target.to_string(),
                                        pk_values: old_pk_values,
                                        row: old_row,
                                        source_key: Some(full_key.to_string()),
                                    })
                                } else {
                                    None
                                };

                                let new_pk_values =
                                    extract_pk_values(rel, &pk_cols, &new_tuple).map_err(UpdateError::Row)?;
                                let row = self
                                    .build_row_from_tuple(
                                        rel,
                                        &new_tuple,
                                        prev_row.as_ref(),
                                        false,
                                    )
                                    .map_err(UpdateError::Row)?;
                                let upsert_op = BufferedTxOp::Upsert {
                                    target_table: target.to_string(),
                                    pk_values: new_pk_values,
                                    row,
                                    is_insert: false,
                                    source_key: Some(full_key.to_string()),
                                };
                                Ok((del_op, upsert_op))
                            })();
                            match upd_res {
                                Ok((del_opt, upsert_op)) => {
                                    if let Some(del_op) = del_opt {
                                        self.push_tx_op_sub(tx_target, eff_subxid, del_op)?;
                                    }
                                    self.push_tx_op_sub(tx_target, eff_subxid, upsert_op)?;
                                }
                                Err(UpdateError::Spill(e)) => {
                                    return Err(e);
                                }
                                Err(UpdateError::Row(e)) => {
                                    self.handle_row_error(
                                        e,
                                        wal_start,
                                        tx_xid,
                                        full_key,
                                        "UPDATE",
                                    )?;
                                }
                            }
                        }
                        PgOutputMessage::Delete {
                            rel_id, old_tuple, ..
                        } => {
                            if active_stream_xid.is_none() && cur_tx.already_applied {
                                continue;
                            }
                            let rel = relations.get(&rel_id).ok_or_else(|| {
                                DbError::Corruption(format!(
                                    "received pgoutput DELETE for unknown relation OID {rel_id} without preceding Relation ('R') message"
                                ))
                            })?;
                            let rel_info = rel_infos.get(&rel_id).ok_or_else(|| {
                                DbError::Corruption(format!(
                                    "received pgoutput DELETE for uncached relation OID {rel_id}"
                                ))
                            })?;
                            if !rel_info.mirrored {
                                continue;
                            }
                            let full_key = rel_info.full_key.as_str();
                            let top_xid = active_stream_xid.unwrap_or(cur_tx.xid);
                            if is_covered_by_backfill_snapshot(ck, full_key, top_xid, wal_start) {
                                continue;
                            }
                            if reserved_layouts.contains(&rel_id) {
                                self.check_cached_relation_layout(rel)?;
                            }
                            let target = rel_info.target_table.as_str();
                            let tx_target = if let Some(sx) = active_stream_xid {
                                streaming_txs
                                    .entry(sx)
                                    .or_insert_with(|| InFlightTx::new_active(sx))
                            } else {
                                &mut cur_tx
                            };
                            let eff_subxid = stream_subxid.unwrap_or(tx_target.xid);
                            let tx_xid = tx_target.xid;
                            let del_res = (|| -> Result<BufferedTxOp> {
                                let pk_cols = self.pk_columns_for_rel_key(rel, full_key, ck)?;
                                let pk_values = extract_pk_values(rel, &pk_cols, &old_tuple)?;
                                let row = self.build_tombstone_from_tuple(rel, &old_tuple)?;
                                Ok(BufferedTxOp::Delete {
                                    target_table: target.to_string(),
                                    pk_values,
                                    row,
                                    source_key: Some(full_key.to_string()),
                                })
                            })();
                            match del_res {
                                Ok(op) => {
                                    self.push_tx_op_sub(tx_target, eff_subxid, op)?;
                                }
                                Err(e) => {
                                    self.handle_row_error(
                                        e,
                                        wal_start,
                                        tx_xid,
                                        full_key,
                                        "DELETE",
                                    )?;
                                }
                            }
                        }
                        PgOutputMessage::Truncate { rel_ids, .. } => {
                            if active_stream_xid.is_none() && cur_tx.already_applied {
                                continue;
                            }
                            if !self.cfg.apply_truncate {
                                continue;
                            }
                            let tx_target = if let Some(sx) = active_stream_xid {
                                streaming_txs
                                    .entry(sx)
                                    .or_insert_with(|| InFlightTx::new_active(sx))
                            } else {
                                &mut cur_tx
                            };
                            let eff_subxid = stream_subxid.unwrap_or(tx_target.xid);
                            for rid in rel_ids {
                                if !relations.contains_key(&rid) {
                                    return Err(DbError::Corruption(format!(
                                        "received pgoutput TRUNCATE for unknown relation OID {rid} without preceding Relation ('R') message"
                                    )));
                                }
                                let rel_info = rel_infos.get(&rid).ok_or_else(|| {
                                    DbError::Corruption(format!(
                                        "received pgoutput TRUNCATE for uncached relation OID {rid}"
                                    ))
                                })?;
                                if !rel_info.mirrored {
                                    continue;
                                }
                                let full_key = rel_info.full_key.as_str();
                                let top_xid = active_stream_xid.unwrap_or(tx_target.xid);
                                if is_covered_by_backfill_snapshot(ck, full_key, top_xid, wal_start)
                                {
                                    continue;
                                }
                                self.push_tx_op_sub(
                                    tx_target,
                                    eff_subxid,
                                    BufferedTxOp::Truncate {
                                        target_table: rel_info.target_table.clone(),
                                        source_key: Some(rel_info.full_key.clone()),
                                    },
                                )?;
                            }
                        }
                        PgOutputMessage::Commit {
                            end_lsn,
                            commit_ts_pg_us,
                            ..
                        } => {
                            let effective_end = end_lsn.max(cur_tx.final_lsn);
                            if effective_end > highest_received_lsn {
                                highest_received_lsn = effective_end;
                            }
                            if cur_tx.already_applied || effective_end <= ck.applied_end_lsn {
                                highest_applied_lsn = highest_applied_lsn.max(effective_end);
                                cur_tx.reset();
                                continue;
                            }
                            let commit_ms = pg_ts_us_to_unix_ms(commit_ts_pg_us);
                            if cur_tx.is_spilled() {
                                if !pending_batches.is_empty() {
                                    self.flush_committed_batches(
                                        repl_conn,
                                        &mut pending_batches,
                                        ck,
                                        lag_tracker,
                                        min_prepare_hold(&prepared_txs),
                                        &mut highest_applied_lsn,
                                        &mut last_acked_lsn,
                                    )?;
                                    pending_toast_index.clear();
                                    pending_rows = 0;
                                }
                                if effective_end <= ck.confirmed_flush_lsn {
                                    cur_tx.reset();
                                    continue;
                                }
                                self.flush_spilled_tx(
                                    &mut cur_tx,
                                    effective_end,
                                    commit_ms,
                                    repl_conn,
                                    ck,
                                    lag_tracker,
                                    min_prepare_hold(&prepared_txs),
                                    &mut highest_applied_lsn,
                                    &mut last_acked_lsn,
                                    &mut toast_cache,
                                    &toastable_targets,
                                )?;
                                cur_tx.reset();
                                last_flush = Instant::now();
                                last_status_sent = Instant::now();
                                continue;
                            }
                            let ops = cur_tx.take_ops(self.cfg.key_ring.as_deref())?;
                            cur_tx.reset();
                            if effective_end <= ck.confirmed_flush_lsn {
                                continue;
                            }
                            update_toast_cache_from_ops(&mut toast_cache, &ops, &toastable_targets);
                            pending_toast_index.record_ops(&ops, &toastable_targets);
                            pending_rows += ops.len();
                            pending_batches.push((effective_end, commit_ms, ops));

                            if pending_rows >= self.cfg.flush_max_rows
                                || pending_batches.len() >= self.cfg.flush_max_rows
                                || last_flush.elapsed() >= self.cfg.flush_interval
                            {
                                self.flush_committed_batches(
                                    repl_conn,
                                    &mut pending_batches,
                                    ck,
                                    lag_tracker,
                                    min_prepare_hold(&prepared_txs),
                                    &mut highest_applied_lsn,
                                    &mut last_acked_lsn,
                                )?;
                                pending_toast_index.clear();
                                pending_rows = 0;
                                last_flush = Instant::now();
                                last_status_sent = Instant::now();
                            }
                        }
                        PgOutputMessage::StreamCommit {
                            xid,
                            end_lsn,
                            commit_ts_pg_us,
                            ..
                        } => {
                            // Fail closed when STREAM COMMIT arrives without a preceding
                            // STREAM START transaction buffer: never commit 0 rows!
                            let Some(mut tx) = streaming_txs.remove(&xid) else {
                                return Err(DbError::Corruption(format!(
                                    "received pgoutput STREAM COMMIT for unknown streaming xid {xid} at LSN {} (no matching STREAM START in session; failing closed to prevent silent data loss)",
                                    format_pg_lsn(end_lsn)
                                )));
                            };
                            let effective_end = end_lsn.max(tx.final_lsn);
                            if effective_end > highest_received_lsn {
                                highest_received_lsn = effective_end;
                            }
                            if effective_end <= ck.confirmed_flush_lsn
                                || effective_end <= ck.applied_end_lsn
                            {
                                highest_applied_lsn = highest_applied_lsn.max(effective_end);
                                tx.cleanup_spill_file();
                                let hold = min_prepare_hold(&prepared_txs);
                                if highest_applied_lsn > ck.confirmed_flush_lsn
                                    && hold.is_none_or(|h| highest_applied_lsn < h)
                                {
                                    pending_batches.push((
                                        highest_applied_lsn,
                                        pg_ts_us_to_unix_ms(commit_ts_pg_us),
                                        Vec::new(),
                                    ));
                                }
                                continue;
                            }
                            let commit_ms = pg_ts_us_to_unix_ms(commit_ts_pg_us);
                            self.metrics
                                .streamed_tx_committed_total
                                .fetch_add(1, Ordering::Relaxed);
                            if tx.is_spilled() {
                                if !pending_batches.is_empty() {
                                    self.flush_committed_batches(
                                        repl_conn,
                                        &mut pending_batches,
                                        ck,
                                        lag_tracker,
                                        min_prepare_hold(&prepared_txs),
                                        &mut highest_applied_lsn,
                                        &mut last_acked_lsn,
                                    )?;
                                    pending_toast_index.clear();
                                    pending_rows = 0;
                                }
                                if effective_end <= ck.confirmed_flush_lsn {
                                    tx.cleanup_spill_file();
                                    continue;
                                }
                                self.flush_spilled_tx(
                                    &mut tx,
                                    effective_end,
                                    commit_ms,
                                    repl_conn,
                                    ck,
                                    lag_tracker,
                                    min_prepare_hold(&prepared_txs),
                                    &mut highest_applied_lsn,
                                    &mut last_acked_lsn,
                                    &mut toast_cache,
                                    &toastable_targets,
                                )?;
                                last_flush = Instant::now();
                                last_status_sent = Instant::now();
                                continue;
                            }
                            let ops = tx.take_ops(self.cfg.key_ring.as_deref())?;
                            if effective_end <= ck.confirmed_flush_lsn {
                                continue;
                            }
                            update_toast_cache_from_ops(&mut toast_cache, &ops, &toastable_targets);
                            pending_toast_index.record_ops(&ops, &toastable_targets);
                            pending_rows += ops.len();
                            pending_batches.push((effective_end, commit_ms, ops));

                            if pending_rows >= self.cfg.flush_max_rows
                                || pending_batches.len() >= self.cfg.flush_max_rows
                                || last_flush.elapsed() >= self.cfg.flush_interval
                            {
                                self.flush_committed_batches(
                                    repl_conn,
                                    &mut pending_batches,
                                    ck,
                                    lag_tracker,
                                    min_prepare_hold(&prepared_txs),
                                    &mut highest_applied_lsn,
                                    &mut last_acked_lsn,
                                )?;
                                pending_toast_index.clear();
                                pending_rows = 0;
                                last_flush = Instant::now();
                                last_status_sent = Instant::now();
                            }
                        }
                        PgOutputMessage::CommitPrepared {
                            end_lsn,
                            commit_ts_pg_us,
                            gid,
                            ..
                        } => {
                            // Fail closed when COMMIT PREPARED arrives for an unknown gid:
                            // never silently commit 0 rows, advance LSN, or bump committed metric!
                            let Some(mut tx) = take_prepared(&mut prepared_txs, &gid) else {
                                return Err(DbError::Corruption(format!(
                                    "received pgoutput COMMIT PREPARED for unknown gid '{gid}' at LSN {} (no matching PREPARE in session; failing closed to prevent silent data loss)",
                                    format_pg_lsn(end_lsn)
                                )));
                            };
                            let effective_end = end_lsn.max(tx.final_lsn);
                            if effective_end > highest_received_lsn {
                                highest_received_lsn = effective_end;
                            }
                            if effective_end <= ck.confirmed_flush_lsn
                                || effective_end <= ck.applied_end_lsn
                            {
                                highest_applied_lsn = highest_applied_lsn.max(effective_end);
                                tx.cleanup_spill_file();
                                let hold = min_prepare_hold(&prepared_txs);
                                if highest_applied_lsn > ck.confirmed_flush_lsn
                                    && hold.is_none_or(|h| highest_applied_lsn < h)
                                {
                                    pending_batches.push((
                                        highest_applied_lsn,
                                        pg_ts_us_to_unix_ms(commit_ts_pg_us),
                                        Vec::new(),
                                    ));
                                }
                                continue;
                            }
                            let commit_ms = pg_ts_us_to_unix_ms(commit_ts_pg_us);
                            self.metrics
                                .two_phase_committed_total
                                .fetch_add(1, Ordering::Relaxed);
                            if tx.is_spilled() {
                                if !pending_batches.is_empty() {
                                    self.flush_committed_batches(
                                        repl_conn,
                                        &mut pending_batches,
                                        ck,
                                        lag_tracker,
                                        min_prepare_hold(&prepared_txs),
                                        &mut highest_applied_lsn,
                                        &mut last_acked_lsn,
                                    )?;
                                    pending_toast_index.clear();
                                    pending_rows = 0;
                                }
                                if effective_end <= ck.confirmed_flush_lsn {
                                    tx.cleanup_spill_file();
                                    continue;
                                }
                                self.flush_spilled_tx(
                                    &mut tx,
                                    effective_end,
                                    commit_ms,
                                    repl_conn,
                                    ck,
                                    lag_tracker,
                                    min_prepare_hold(&prepared_txs),
                                    &mut highest_applied_lsn,
                                    &mut last_acked_lsn,
                                    &mut toast_cache,
                                    &toastable_targets,
                                )?;
                                last_flush = Instant::now();
                                last_status_sent = Instant::now();
                                continue;
                            }
                            let ops = tx.take_ops(self.cfg.key_ring.as_deref())?;
                            if effective_end <= ck.confirmed_flush_lsn {
                                continue;
                            }
                            update_toast_cache_from_ops(&mut toast_cache, &ops, &toastable_targets);
                            pending_toast_index.record_ops(&ops, &toastable_targets);
                            pending_rows += ops.len();
                            pending_batches.push((effective_end, commit_ms, ops));

                            if pending_rows >= self.cfg.flush_max_rows
                                || pending_batches.len() >= self.cfg.flush_max_rows
                                || last_flush.elapsed() >= self.cfg.flush_interval
                            {
                                self.flush_committed_batches(
                                    repl_conn,
                                    &mut pending_batches,
                                    ck,
                                    lag_tracker,
                                    min_prepare_hold(&prepared_txs),
                                    &mut highest_applied_lsn,
                                    &mut last_acked_lsn,
                                )?;
                                pending_toast_index.clear();
                                pending_rows = 0;
                                last_flush = Instant::now();
                                last_status_sent = Instant::now();
                            }
                        }
                        PgOutputMessage::Message {
                            flags,
                            lsn,
                            prefix,
                            ..
                        } => {
                            // Safe idle-slot heartbeat (`pg_logical_emit_message(true, 'trajectdb_hb', ...)`)!
                            // Transactional (`flags & 1 != 0`) messages arrive strictly in commit order
                            // inside `Begin..Commit` (where `Commit` advances `confirmed_flush_lsn`).
                            // Non-transactional (`flags & 1 == 0`) messages only advance LSN when NO
                            // uncommitted transactions are active.
                            if prefix == PG_CDC_HEARTBEAT_PREFIX {
                                self.metrics
                                    .heartbeats_received_total
                                    .fetch_add(1, Ordering::Relaxed);
                                if (flags & 1) == 0
                                    && !cur_tx.active
                                    && streaming_txs.is_empty()
                                    && prepared_txs.is_empty()
                                    && lsn > ck.confirmed_flush_lsn
                                {
                                    let now_ms = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .map(|d| d.as_millis() as i64)
                                        .unwrap_or(0);
                                    lag_tracker.observe_server_wal_end(lsn);
                                    pending_batches.push((lsn, now_ms, Vec::new()));
                                    self.flush_committed_batches(
                                        repl_conn,
                                        &mut pending_batches,
                                        ck,
                                        lag_tracker,
                                        min_prepare_hold(&prepared_txs),
                                        &mut highest_applied_lsn,
                                        &mut last_acked_lsn,
                                    )?;
                                    pending_toast_index.clear();
                                    pending_rows = 0;
                                    last_flush = Instant::now();
                                    last_status_sent = Instant::now();
                                }
                            }
                        }
                        PgOutputMessage::Origin { .. } | PgOutputMessage::Type { .. } => {}
                    }
                }
                Some(PgReplFrame::Keepalive {
                    wal_end,
                    reply_requested,
                    ..
                }) => {
                    let eff_wal_end = lag_tracker.observe_server_wal_end(wal_end);
                    let hold = min_prepare_hold(&prepared_txs);
                    if !pending_batches.is_empty() {
                        self.flush_committed_batches(
                            repl_conn,
                            &mut pending_batches,
                            ck,
                            lag_tracker,
                            hold,
                            &mut highest_applied_lsn,
                            &mut last_acked_lsn,
                        )?;
                        pending_toast_index.clear();
                        pending_rows = 0;
                        last_flush = Instant::now();
                    }
                    // Check hard slot-lag circuit breaker BEFORE advancing on idle keepalive so a
                    // sudden WAL surge past `max_slot_lag_hard_abort_bytes` still trips cleanly.
                    let pre_ack_lsn = safe_ack_lsn(ck.confirmed_flush_lsn, hold, last_acked_lsn);
                    let (cur_wal_end, cur_ack) = lag_tracker.record_and_publish(
                        &self.metrics,
                        eff_wal_end,
                        pre_ack_lsn,
                        self.cfg.max_slot_lag_bytes,
                    );
                    self.check_slot_lag_circuit_breaker(cur_wal_end, cur_ack)?;

                    // When completely idle (no pending committed batches, no in-flight
                    // non-streamed TX, no in-flight pgoutput v2+ streamed TXs, and no pending 2PC
                    // prepared TXs), persist keepalive `wal_end` to the checkpoint and then
                    // acknowledge it so an idle publication never pins `pg_wal` on PG 15+.
                    let is_idle = pending_batches.is_empty()
                        && !cur_tx.active
                        && streaming_txs.is_empty()
                        && prepared_txs.is_empty();
                    let mut advanced_from_keepalive = false;
                    if is_idle && wal_end > ck.confirmed_flush_lsn {
                        ck.confirmed_flush_lsn = wal_end;
                        highest_applied_lsn = highest_applied_lsn.max(wal_end);
                        ck.backfill_snapshots.retain(|_, snap| {
                            snap.wal_lsn > 0 && ck.confirmed_flush_lsn < snap.wal_lsn
                        });
                        self.save_checkpoint_opts(ck, false)?;
                        advanced_from_keepalive = true;
                    }

                    let ack_lsn = safe_ack_lsn(ck.confirmed_flush_lsn, hold, last_acked_lsn);
                    if advanced_from_keepalive {
                        lag_tracker.record_and_publish(
                            &self.metrics,
                            eff_wal_end,
                            ack_lsn,
                            self.cfg.max_slot_lag_bytes,
                        );
                    }
                    if reply_requested
                        || advanced_from_keepalive
                        || last_status_sent.elapsed() >= self.cfg.status_interval
                    {
                        last_acked_lsn = last_acked_lsn.max(ack_lsn);
                        repl_conn.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false)?;
                        self.metrics
                            .keepalives_sent_total
                            .fetch_add(1, Ordering::Relaxed);
                        last_status_sent = Instant::now();
                    }
                }
                Some(PgReplFrame::Done) => {
                    let hold = min_prepare_hold(&prepared_txs);
                    if !pending_batches.is_empty() {
                        self.flush_committed_batches(
                            repl_conn,
                            &mut pending_batches,
                            ck,
                            lag_tracker,
                            hold,
                            &mut highest_applied_lsn,
                            &mut last_acked_lsn,
                        )?;
                        pending_toast_index.clear();
                    }
                    if shutdown.load(Ordering::Acquire) {
                        if let Err(e) = self.save_checkpoint_opts(ck, true) {
                            self.metrics.record_error(format!(
                                "graceful shutdown remote checkpoint sync failed: {e}"
                            ));
                        }
                        return Ok(());
                    }
                    return Err(DbError::Http(
                        "PostgreSQL server ended logical replication stream (CopyDone); reconnecting".into(),
                    ));
                }
                None => {
                    // Poll timeout: flush micro-batch if due, emit optional idle heartbeat, or send standby status.
                    self.check_slot_lag_circuit_breaker(
                        lag_tracker.current_wal_end(),
                        last_acked_lsn,
                    )?;
                    let hold = min_prepare_hold(&prepared_txs);
                    if !pending_batches.is_empty()
                        && last_flush.elapsed() >= self.cfg.flush_interval
                    {
                        self.flush_committed_batches(
                            repl_conn,
                            &mut pending_batches,
                            ck,
                            lag_tracker,
                            hold,
                            &mut highest_applied_lsn,
                            &mut last_acked_lsn,
                        )?;
                        pending_toast_index.clear();
                        pending_rows = 0;
                        last_flush = Instant::now();
                        last_status_sent = Instant::now();
                    } else if let Some(hb_iv) = self.cfg.heartbeat_interval
                        && last_heartbeat_emit.elapsed() >= hb_iv
                    {
                        if let Err(e) = self.emit_heartbeat() {
                            self.metrics.record_error(format!(
                                "periodic idle-slot heartbeat emit failed: {e}"
                            ));
                        }
                        last_heartbeat_emit = Instant::now();
                    } else if last_status_sent.elapsed() >= self.cfg.status_interval {
                        let ack_lsn = safe_ack_lsn(ck.confirmed_flush_lsn, hold, last_acked_lsn);
                        last_acked_lsn = last_acked_lsn.max(ack_lsn);
                        repl_conn.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false)?;
                        self.metrics
                            .keepalives_sent_total
                            .fetch_add(1, Ordering::Relaxed);
                        last_status_sent = Instant::now();
                    }
                    // Periodic idle publication-membership reconciliation (`TRA-248`): detect tables
                    // dropped from or re-added to the publication even if no post-ADD DML has arrived yet.
                    let pub_check_iv = self.cfg.status_interval.max(Duration::from_secs(1));
                    let is_idle_for_pub = pending_batches.is_empty()
                        && !cur_tx.active
                        && streaming_txs.is_empty()
                        && prepared_txs.is_empty();
                    if is_idle_for_pub
                        && !ck.pub_membership_ids.is_empty()
                        && last_pub_membership_check.elapsed() >= pub_check_iv
                    {
                        last_pub_membership_check = Instant::now();
                        if let Ok(mut sql_conn) = PgWireClient::connect(&self.cfg, false) {
                            let _ = sql_conn.simple_query(
                                "SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'; SET bytea_output = 'hex';",
                            );
                            if let Ok(Some(pmap)) = self.fetch_publication_membership(&mut sql_conn)
                            {
                                let mut ck_dirty = false;
                                let dropped_keys: Vec<String> = ck
                                    .tables
                                    .keys()
                                    .filter(|k| {
                                        !pmap.contains_key(*k)
                                            && ck.pub_membership_ids.get(*k).map(|s| s.as_str())
                                                != Some("__dropped__")
                                    })
                                    .cloned()
                                    .collect();
                                for dk in dropped_keys {
                                    ck.pub_membership_ids
                                        .insert(dk, "__dropped__".to_string());
                                    ck_dirty = true;
                                }
                                if ck_dirty {
                                    let _ = self.save_checkpoint_opts(ck, true);
                                }
                                let readd_candidates: Vec<(String, String)> = pmap
                                    .iter()
                                    .filter(|(k, cur_mid)| {
                                        allowed_filter
                                            .as_ref()
                                            .is_none_or(|f| f.contains(*k))
                                            && ck.pub_membership_ids.get(*k) != Some(*cur_mid)
                                    })
                                    .filter_map(|(k, _)| {
                                        let (s, t) = k.split_once('.')?;
                                        Some((s.to_string(), t.to_string()))
                                    })
                                    .collect();
                                for (s, t) in readd_candidates {
                                    if shutdown.load(Ordering::Acquire) {
                                        break;
                                    }
                                    let ack_lsn =
                                        safe_ack_lsn(ck.confirmed_flush_lsn, hold, last_acked_lsn);
                                    last_acked_lsn = last_acked_lsn.max(ack_lsn);
                                    let bf_ver = snapshot_cdc_version(ck.confirmed_flush_lsn);
                                    let bf_res = self.backfill_table_consistent(
                                        &mut sql_conn,
                                        &s,
                                        &t,
                                        bf_ver,
                                        ck,
                                        shutdown,
                                        Some((repl_conn, ack_lsn)),
                                    );
                                    if bf_res.is_ok() {
                                        let target = self.cfg.destination_table_name(&s, &t);
                                        toast_cache.invalidate_table(&target);
                                    } else if let Err(e) = bf_res {
                                        sql_conn.terminate();
                                        return Err(e);
                                    }
                                }
                            }
                            sql_conn.terminate();
                        }
                    }
                }
            }
        }

        // Graceful shutdown: drain any already-committed pending batches and force remote checkpoint sync!
        let hold = min_prepare_hold(&prepared_txs);
        if !pending_batches.is_empty() {
            self.flush_committed_batches(
                repl_conn,
                &mut pending_batches,
                ck,
                lag_tracker,
                hold,
                &mut highest_applied_lsn,
                &mut last_acked_lsn,
            )?;
            pending_toast_index.clear();
        }
        if let Err(e) = self.save_checkpoint_opts(ck, true) {
            self.metrics.record_error(format!(
                "graceful shutdown remote checkpoint sync failed: {e}"
            ));
        }
        let ack_lsn = safe_ack_lsn(ck.confirmed_flush_lsn, hold, last_acked_lsn);
        let _ = repl_conn.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false);
        Ok(())
    }

    fn push_tx_op_sub(&self, tx: &mut InFlightTx, subxid: u32, op: BufferedTxOp) -> Result<()> {
        tx.push_op(subxid, op, &self.cfg, &self.metrics)
    }

    fn check_slot_lag_circuit_breaker(&self, server_wal_end: u64, confirmed_flush: u64) -> Result<()> {
        if let Some(hard_cap) = self.cfg.max_slot_lag_hard_abort_bytes {
            let lag = server_wal_end.saturating_sub(confirmed_flush);
            if lag > hard_cap {
                self.metrics.lag_alert_active.store(true, Ordering::Release);
                return Err(DbError::InvalidArgument(format!(
                    "PostgreSQL replication slot '{}' WAL lag ({lag} bytes) exceeded hard circuit-breaker limit ({hard_cap} bytes). Mirror stopped, slot still retains WAL",
                    self.cfg.slot_name
                )));
            }
        }
        Ok(())
    }

    /// Emit a transactional `pg_logical_emit_message(true, 'trajectdb_hb', '<slot>')` on a short
    /// SQL connection so PostgreSQL safely advances `confirmed_flush_lsn` and reclaims `pg_wal`
    /// even when all published tables are idle (without ever skipping uncommitted transactions!).
    pub fn emit_heartbeat(&self) -> Result<u64> {
        let mut sql_conn = PgWireClient::connect(&self.cfg, false)?;
        let q = format!(
            "SELECT pg_logical_emit_message(true, '{}', '{}')::text",
            PG_CDC_HEARTBEAT_PREFIX, self.cfg.slot_name
        );
        let res = sql_conn.simple_query(&q);
        sql_conn.terminate();
        let sets = res?;
        let lsn_str = sets
            .first()
            .and_then(|s| s.rows.first())
            .and_then(|r| r.first())
            .and_then(|v| v.as_deref())
            .unwrap_or("0/0");
        Ok(parse_pg_lsn(lsn_str).unwrap_or(0))
    }

    fn handle_row_error(
        &self,
        err: DbError,
        lsn: u64,
        xid: u32,
        source_table: &str,
        op_kind: &str,
    ) -> Result<()> {
        match &self.cfg.error_policy {
            PgCdcErrorPolicy::FailClosed => Err(err),
            PgCdcErrorPolicy::DeadLetter { table_name } => {
                if !self.dlq_initialized.load(Ordering::Acquire) {
                    validate_pg_ident(table_name, "dlq_table")?;
                    let ddl = format!(
                        "CREATE TABLE IF NOT EXISTS `{table_name}` (\
                         `slot_name` String, \
                         `lsn` String, \
                         `xid` Int64, \
                         `source_table` String, \
                         `op` String, \
                         `error` String, \
                         `recorded_at` String\
                         ) ENGINE = MergeTree() ORDER BY (`slot_name`, `lsn`, `xid`)"
                    );
                    self.sink.execute_ddl(&ddl)?;
                    self.dlq_initialized.store(true, Ordering::Release);
                }
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                let mut row: CustomRow = BTreeMap::new();
                row.insert("slot_name".into(), JsonValue::String(self.cfg.slot_name.clone()));
                row.insert("lsn".into(), JsonValue::String(format_pg_lsn(lsn)));
                row.insert("xid".into(), JsonValue::Int(xid as i64));
                row.insert("source_table".into(), JsonValue::String(source_table.to_string()));
                row.insert("op".into(), JsonValue::String(op_kind.to_string()));
                row.insert("error".into(), JsonValue::String(err.to_string()));
                row.insert("recorded_at".into(), JsonValue::String(format_unix_ms_iso(now_ms)));
                let ik = format!("pgcdc-dlq-{}-{lsn}-{xid}", self.cfg.slot_name);
                self.sink.insert_rows(table_name, vec![row], &ik)?;
                self.metrics.dlq_rows_total.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .record_error(format!("routed {op_kind} on {source_table} to DLQ: {err}"));
                Ok(())
            }
        }
    }

    /// Two-Phase Flush-Before-ACK:
    /// 1. Apply all committed transaction ops to TrajectDB (`PgCdcSink`).
    /// 2. Atomically fsync `PGCD01` checkpoint with the new `confirmed_flush_lsn` (held at or
    ///    below `prepare_hold_lsn` whenever any 2PC prepared tx is pending, without regressing
    ///    below an already-acknowledged LSN, so crash/reconnect replays `PREPARE` before
    ///    `COMMIT PREPARED` — `TRA-5`).
    /// 3. ONLY THEN send monotonic `StandbyStatusUpdate(ack_lsn)` to PostgreSQL.
    #[allow(clippy::too_many_arguments)]
    fn flush_committed_batches(
        &self,
        repl_conn: &mut PgWireClient,
        pending: &mut Vec<(u64, i64, Vec<BufferedTxOp>)>,
        ck: &mut PgMirrorCheckpoint,
        lag_tracker: &StreamingLagTracker,
        prepare_hold_lsn: Option<u64>,
        highest_applied_lsn: &mut u64,
        last_acked_lsn: &mut u64,
    ) -> Result<()> {
        if pending.is_empty() {
            return Ok(());
        }
        let ver_col = self.cfg.compat_columns.version_col();
        let del_col = self.cfg.compat_columns.is_deleted_col();
        let sync_col = self.cfg.compat_columns.synced_at_col();

        let batches = std::mem::take(pending);
        let mut max_end_lsn = ck.confirmed_flush_lsn;
        let mut max_advancable_lsn = ck.confirmed_flush_lsn;
        let mut last_commit_ms = ck.last_commit_ts_ms;
        let mut tx_count = 0u64;
        let mut ins_count = 0u64;
        let mut upd_count = 0u64;
        let mut del_count = 0u64;
        let mut trunc_count = 0u64;

        // Group non-truncate rows per destination table in bounded chunks (rows & bytes) across
        // interleaved multi-table transactions while preserving exact commit order within each
        // table and strict barriers around TRUNCATE.
        let max_chunk_rows = self.cfg.snapshot_batch_rows.max(1);
        let max_chunk_bytes = self
            .cfg
            .snapshot_batch_bytes
            .clamp(64 * 1024, 8 * 1024 * 1024);
        let mut stager = PerTableRowStager::new(max_chunk_rows, max_chunk_bytes);
        let mut flush_table = |tbl: &str, rows: Vec<CustomRow>| -> Result<()> {
            if rows.is_empty() {
                return Ok(());
            }
            let trunc_epoch = self.truncate_epoch.load(Ordering::Acquire);
            let ik = build_cdc_chunk_idempotency_key(
                "wal",
                &self.cfg.slot_name,
                tbl,
                trunc_epoch,
                &rows,
            );
            self.sink.insert_rows(tbl, rows, &ik)?;
            Ok(())
        };

        for (end_lsn, commit_ms, ops) in batches {
            tx_count += 1;
            if end_lsn > max_end_lsn {
                max_end_lsn = end_lsn;
            }
            if end_lsn > *highest_applied_lsn {
                *highest_applied_lsn = end_lsn;
            }
            if prepare_hold_lsn.is_none_or(|hold| end_lsn < hold) && end_lsn > max_advancable_lsn {
                max_advancable_lsn = end_lsn;
            }
            last_commit_ms = commit_ms;
            let synced_str = format_unix_ms_iso(commit_ms);
            let version = deterministic_cdc_version(end_lsn);

            // Coalesce duplicate `(target_table, pk)` ops within each non-TRUNCATE segment so
            // every PK appears at most once per committed TX segment at unshifted `end_lsn`
            // (valid up to 8.0 Exabytes of WAL without LWW tie-break collisions!).
            let coalesced = coalesce_tx_ops_by_pk(ops);
            for op in coalesced {
                match op {
                    BufferedTxOp::Upsert {
                        target_table,
                        mut row,
                        is_insert,
                        ..
                    } => {
                        let row_est = row.iter().fold(64usize, |acc, (k, v)| {
                            acc.saturating_add(k.len())
                                .saturating_add(estimate_json_value_bytes(v))
                        });
                        row.insert(ver_col.to_string(), JsonValue::Int(version));
                        row.insert(del_col.to_string(), JsonValue::Int(0));
                        row.insert(sync_col.to_string(), JsonValue::String(synced_str.clone()));
                        if is_insert {
                            ins_count += 1;
                        } else {
                            upd_count += 1;
                        }
                        stager.push(target_table, row, row_est, &mut flush_table)?;
                    }
                    BufferedTxOp::Delete {
                        target_table,
                        mut row,
                        ..
                    } => {
                        let row_est = row.iter().fold(64usize, |acc, (k, v)| {
                            acc.saturating_add(k.len())
                                .saturating_add(estimate_json_value_bytes(v))
                        });
                        row.insert(ver_col.to_string(), JsonValue::Int(version));
                        row.insert(del_col.to_string(), JsonValue::Int(1));
                        row.insert(sync_col.to_string(), JsonValue::String(synced_str.clone()));
                        del_count += 1;
                        stager.push(target_table, row, row_est, &mut flush_table)?;
                    }
                    BufferedTxOp::Truncate {
                        target_table,
                        source_key,
                    } => {
                        // Flush all writes preceding TRUNCATE first so ordering is strictly preserved!
                        stager.flush_all(&mut flush_table)?;
                        self.apply_truncate_op(
                            ck,
                            &target_table,
                            source_key.as_deref(),
                            version,
                            &synced_str,
                        )?;
                        trunc_count += 1;
                    }
                }
            }
        }
        // Step 1: Durably write all staged rows to TrajectDB.
        stager.flush_all(&mut flush_table)?;
        let _ = max_end_lsn;

        // Step 2: Atomically fsync local `PGCD01` checkpoint BEFORE acknowledging PostgreSQL!
        // Remote ObjectStore mirroring is rate-limited (>= 2s) to respect GCS 1-write/sec limits.
        if prepare_hold_lsn.is_none_or(|hold| *highest_applied_lsn < hold) {
            max_advancable_lsn = max_advancable_lsn.max(*highest_applied_lsn);
        }
        let capped_lsn = match prepare_hold_lsn {
            Some(hold) => max_advancable_lsn.min(hold.saturating_sub(1)),
            None => max_advancable_lsn,
        };
        ck.confirmed_flush_lsn = ck.confirmed_flush_lsn.max(capped_lsn);
        ck.applied_end_lsn = ck.applied_end_lsn.max(*highest_applied_lsn);
        ck.backfill_snapshots
            .retain(|_, snap| snap.wal_lsn > 0 && ck.confirmed_flush_lsn < snap.wal_lsn);
        ck.last_commit_ts_ms = last_commit_ms;
        ck.tx_committed_total = ck.tx_committed_total.saturating_add(tx_count);
        ck.rows_applied_total = ck
            .rows_applied_total
            .saturating_add(ins_count + upd_count + del_count);
        self.save_checkpoint_opts(ck, false)?;

        // Step 3: ONLY NOW advance PostgreSQL's `confirmed_flush_lsn` monotonically (held at or
        // below `prepare_hold_lsn` while any 2PC PREPARE is pending, never regressing `last_acked_lsn`)!
        let ack_lsn = match prepare_hold_lsn {
            Some(hold) => ck
                .confirmed_flush_lsn
                .min(hold.saturating_sub(1).max(*last_acked_lsn)),
            None => ck.confirmed_flush_lsn,
        }
        .max(*last_acked_lsn);
        *last_acked_lsn = ack_lsn;
        repl_conn.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false)?;

        // Update Prometheus metrics
        self.metrics
            .tx_committed_total
            .fetch_add(tx_count, Ordering::Relaxed);
        self.metrics
            .rows_inserted_total
            .fetch_add(ins_count, Ordering::Relaxed);
        self.metrics
            .rows_updated_total
            .fetch_add(upd_count, Ordering::Relaxed);
        self.metrics
            .rows_deleted_total
            .fetch_add(del_count, Ordering::Relaxed);
        self.metrics
            .truncates_total
            .fetch_add(trunc_count, Ordering::Relaxed);
        self.metrics
            .keepalives_sent_total
            .fetch_add(1, Ordering::Relaxed);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if last_commit_ms > 0 {
            self.metrics
                .replication_lag_ms
                .store((now_ms - last_commit_ms).max(0), Ordering::Release);
        }
        lag_tracker.record_and_publish(
            &self.metrics,
            ack_lsn,
            ack_lsn,
            self.cfg.max_slot_lag_bytes,
        );
        Ok(())
    }

    /// Stream a committed spilled transaction directly from disk to `self.sink` in bounded
    /// row+byte chunks (NEVER reloading the entire transaction into RAM and NEVER exceeding the
    /// remote HTTP body size cap). Preserves exact last-op-wins semantics across chunk boundaries
    /// (including `DELETE` followed by `Upsert` on the same PK at identical `end_lsn`) and advances
    /// checkpoint + PG `confirmed_flush_lsn` strictly AFTER every chunk is durably written.
    #[allow(clippy::too_many_arguments)]
    fn flush_spilled_tx(
        &self,
        tx: &mut InFlightTx,
        end_lsn: u64,
        commit_ms: i64,
        repl_conn: &mut PgWireClient,
        ck: &mut PgMirrorCheckpoint,
        lag_tracker: &StreamingLagTracker,
        prepare_hold_lsn: Option<u64>,
        highest_applied_lsn: &mut u64,
        last_acked_lsn: &mut u64,
        toast_cache: &mut ToastRowCache,
        toastable_targets: &HashSet<String>,
    ) -> Result<()> {
        let ver_col = self.cfg.compat_columns.version_col();
        let del_col = self.cfg.compat_columns.is_deleted_col();
        let sync_col = self.cfg.compat_columns.synced_at_col();
        let synced_str = format_unix_ms_iso(commit_ms);
        let version = deterministic_cdc_version(end_lsn);
        let max_chunk_rows = self.cfg.snapshot_batch_rows.max(1);
        let max_chunk_bytes = self
            .cfg
            .snapshot_batch_bytes
            .clamp(64 * 1024, 8 * 1024 * 1024);

        // Keep walsender alive during multi-second spill scans without advancing the ack LSN
        // until every chunk is durably written to the sink.
        let mut last_status = Instant::now();
        let mut send_spill_keepalive = |frame: u64, conn: &mut PgWireClient| -> Result<()> {
            if frame.is_multiple_of(128) && last_status.elapsed() >= self.cfg.status_interval {
                let ack = *last_acked_lsn;
                conn.send_standby_status_update(ack, ack, ack, false)?;
                self.metrics
                    .keepalives_sent_total
                    .fetch_add(1, Ordering::Relaxed);
                last_status = Instant::now();
            }
            Ok(())
        };

        // Pass 1 (ONLY if the spill file contains any DELETE): identify earlier DELETE frames
        // superseded by a later Upsert or Delete for the same (table, pk) in the same non-TRUNCATE
        // segment. At identical `version = end_lsn`, ReplacingMergeTree breaks ties with
        // `is_deleted` (`1 > 0`), so omitting superseded DELETE frames guarantees cross-chunk
        // `DELETE -> Upsert` ends live! (`Upsert -> Upsert` and `Upsert -> Delete` already end at
        // the final op via `write_seq` / `is_deleted`.)
        // Changes to a source relation before a later `TRUNCATE` of that relation in this
        // transaction are superseded by it and never written (also on a shared destination,
        // where the `TRUNCATE` only tombstones rows from earlier transactions).
        let truncate_barriers = tx.spill_truncate_barriers();
        let mut suppressed_delete_frames: HashSet<u64> = HashSet::new();
        if tx.has_delete_in_spill {
            let mut active_deletes: HashMap<(String, String), u64> = HashMap::new();
            tx.for_each_spilled_op(self.cfg.key_ring.as_deref(), |frame_idx, _subxid, op| {
                send_spill_keepalive(frame_idx, repl_conn)?;
                if spilled_op_superseded_by_truncate(&op, frame_idx, &truncate_barriers) {
                    return Ok(());
                }
                match op {
                    BufferedTxOp::Delete {
                        target_table,
                        pk_values,
                        ..
                    } => {
                        let key = (target_table, pk_canonical_key(&pk_values));
                        if let Some(prev_del_idx) = active_deletes.insert(key, frame_idx) {
                            suppressed_delete_frames.insert(prev_del_idx);
                        }
                    }
                    BufferedTxOp::Upsert {
                        target_table,
                        pk_values,
                        ..
                    } => {
                        let key = (target_table, pk_canonical_key(&pk_values));
                        if let Some(prev_del_idx) = active_deletes.remove(&key) {
                            suppressed_delete_frames.insert(prev_del_idx);
                        }
                    }
                    BufferedTxOp::Truncate { target_table, .. } => {
                        active_deletes.retain(|(tbl, _), _| tbl != &target_table);
                    }
                }
                Ok(())
            })?;
        }

        // Pass 2: stream frames one-by-one into bounded chunks and flush each chunk immediately.
        let mut ins_count = 0u64;
        let mut upd_count = 0u64;
        let mut del_count = 0u64;
        let mut trunc_count = 0u64;
        let mut chunk_ops: Vec<BufferedTxOp> = Vec::new();
        let mut chunk_bytes = 0usize;
        let mut chunk_ordinal = 0u64;
        let mut chunk_first_frame: Option<u64> = None;
        let mut chunk_last_frame = 0u64;

        let flush_chunk = |chunk_ops: &mut Vec<BufferedTxOp>,
                           chunk_bytes: &mut usize,
                           chunk_ordinal: &mut u64,
                           chunk_first_frame: &mut Option<u64>,
                           chunk_last_frame: &mut u64,
                           ins_count: &mut u64,
                           upd_count: &mut u64,
                           del_count: &mut u64|
         -> Result<()> {
            if chunk_ops.is_empty() {
                return Ok(());
            }
            let cur_ordinal = *chunk_ordinal;
            let first_frame = chunk_first_frame.take().unwrap_or(0);
            let last_frame = *chunk_last_frame;
            *chunk_ordinal = cur_ordinal.saturating_add(1);
            let coalesced = coalesce_tx_ops_by_pk(std::mem::take(chunk_ops));
            *chunk_bytes = 0;
            let trunc_epoch = self.truncate_epoch.load(Ordering::Acquire);
            let mut stager = PerTableRowStager::new(max_chunk_rows, max_chunk_bytes);
            let mut flush_table = |tbl: &str, rows: Vec<CustomRow>| -> Result<()> {
                if rows.is_empty() {
                    return Ok(());
                }
                // Scope the spill chunk key by (end_lsn, chunk_ordinal, first_frame, last_frame)
                // in addition to row content so a PK flip-flopping A -> B -> A across chunks never
                // collides with an earlier chunk's HTTP 2xx idempotency cache entry while exact
                // replays remain deterministic.
                let ik = build_cdc_scoped_chunk_idempotency_key(
                    "spill",
                    &self.cfg.slot_name,
                    tbl,
                    trunc_epoch,
                    Some((end_lsn, cur_ordinal, first_frame, last_frame)),
                    &rows,
                );
                self.sink.insert_rows(tbl, rows, &ik)?;
                Ok(())
            };
            for op in coalesced {
                match op {
                    BufferedTxOp::Upsert {
                        target_table,
                        mut row,
                        is_insert,
                        ..
                    } => {
                        let row_est = row.iter().fold(64usize, |acc, (k, v)| {
                            acc.saturating_add(k.len())
                                .saturating_add(estimate_json_value_bytes(v))
                        });
                        row.insert(ver_col.to_string(), JsonValue::Int(version));
                        row.insert(del_col.to_string(), JsonValue::Int(0));
                        row.insert(sync_col.to_string(), JsonValue::String(synced_str.clone()));
                        if is_insert {
                            *ins_count += 1;
                        } else {
                            *upd_count += 1;
                        }
                        stager.push(target_table, row, row_est, &mut flush_table)?;
                    }
                    BufferedTxOp::Delete {
                        target_table,
                        mut row,
                        ..
                    } => {
                        let row_est = row.iter().fold(64usize, |acc, (k, v)| {
                            acc.saturating_add(k.len())
                                .saturating_add(estimate_json_value_bytes(v))
                        });
                        row.insert(ver_col.to_string(), JsonValue::Int(version));
                        row.insert(del_col.to_string(), JsonValue::Int(1));
                        row.insert(sync_col.to_string(), JsonValue::String(synced_str.clone()));
                        *del_count += 1;
                        stager.push(target_table, row, row_est, &mut flush_table)?;
                    }
                    BufferedTxOp::Truncate { .. } => {}
                }
            }
            stager.flush_all(&mut flush_table)?;
            Ok(())
        };

        tx.for_each_spilled_op(self.cfg.key_ring.as_deref(), |frame_idx, _subxid, op| {
            send_spill_keepalive(frame_idx, repl_conn)?;
            if suppressed_delete_frames.contains(&frame_idx)
                || spilled_op_superseded_by_truncate(&op, frame_idx, &truncate_barriers)
            {
                return Ok(());
            }
            match &op {
                BufferedTxOp::Upsert {
                    target_table,
                    pk_values,
                    row,
                    ..
                } => {
                    if toastable_targets.contains(target_table) {
                        toast_cache.put(target_table, pk_canonical_key(pk_values), row.clone());
                    }
                }
                BufferedTxOp::Delete {
                    target_table,
                    pk_values,
                    ..
                } => {
                    toast_cache.remove(target_table, &pk_canonical_key(pk_values));
                }
                BufferedTxOp::Truncate { target_table, .. } => {
                    toast_cache.invalidate_table(target_table);
                }
            }
            if let BufferedTxOp::Truncate {
                target_table,
                source_key,
            } = op
            {
                flush_chunk(
                    &mut chunk_ops,
                    &mut chunk_bytes,
                    &mut chunk_ordinal,
                    &mut chunk_first_frame,
                    &mut chunk_last_frame,
                    &mut ins_count,
                    &mut upd_count,
                    &mut del_count,
                )?;
                self.apply_truncate_op(
                    ck,
                    &target_table,
                    source_key.as_deref(),
                    version,
                    &synced_str,
                )?;
                trunc_count += 1;
                return Ok(());
            }
            let est = op.approx_bytes();
            if !chunk_ops.is_empty()
                && (chunk_ops.len() >= max_chunk_rows
                    || chunk_bytes.saturating_add(est) > max_chunk_bytes)
            {
                flush_chunk(
                    &mut chunk_ops,
                    &mut chunk_bytes,
                    &mut chunk_ordinal,
                    &mut chunk_first_frame,
                    &mut chunk_last_frame,
                    &mut ins_count,
                    &mut upd_count,
                    &mut del_count,
                )?;
            }
            if chunk_first_frame.is_none() {
                chunk_first_frame = Some(frame_idx);
            }
            chunk_last_frame = frame_idx;
            chunk_bytes = chunk_bytes.saturating_add(est);
            chunk_ops.push(op);
            Ok(())
        })?;

        flush_chunk(
            &mut chunk_ops,
            &mut chunk_bytes,
            &mut chunk_ordinal,
            &mut chunk_first_frame,
            &mut chunk_last_frame,
            &mut ins_count,
            &mut upd_count,
            &mut del_count,
        )?;
        tx.cleanup_spill_file();

        // Advance durable checkpoint & PG confirmed_flush_lsn ONLY after every chunk succeeded!
        if end_lsn > *highest_applied_lsn {
            *highest_applied_lsn = end_lsn;
        }
        let mut max_advancable_lsn = ck.confirmed_flush_lsn;
        if prepare_hold_lsn.is_none_or(|hold| end_lsn < hold) && end_lsn > max_advancable_lsn {
            max_advancable_lsn = end_lsn;
        }
        if prepare_hold_lsn.is_none_or(|hold| *highest_applied_lsn < hold) {
            max_advancable_lsn = max_advancable_lsn.max(*highest_applied_lsn);
        }
        let capped_lsn = match prepare_hold_lsn {
            Some(hold) => max_advancable_lsn.min(hold.saturating_sub(1)),
            None => max_advancable_lsn,
        };
        ck.confirmed_flush_lsn = ck.confirmed_flush_lsn.max(capped_lsn);
        ck.applied_end_lsn = ck.applied_end_lsn.max(*highest_applied_lsn);
        ck.backfill_snapshots
            .retain(|_, snap| snap.wal_lsn > 0 && ck.confirmed_flush_lsn < snap.wal_lsn);
        ck.last_commit_ts_ms = commit_ms;
        ck.tx_committed_total = ck.tx_committed_total.saturating_add(1);
        ck.rows_applied_total = ck
            .rows_applied_total
            .saturating_add(ins_count + upd_count + del_count);
        self.save_checkpoint_opts(ck, false)?;

        let ack_lsn = match prepare_hold_lsn {
            Some(hold) => ck
                .confirmed_flush_lsn
                .min(hold.saturating_sub(1).max(*last_acked_lsn)),
            None => ck.confirmed_flush_lsn,
        }
        .max(*last_acked_lsn);
        *last_acked_lsn = ack_lsn;
        repl_conn.send_standby_status_update(ack_lsn, ack_lsn, ack_lsn, false)?;

        self.metrics
            .tx_committed_total
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .rows_inserted_total
            .fetch_add(ins_count, Ordering::Relaxed);
        self.metrics
            .rows_updated_total
            .fetch_add(upd_count, Ordering::Relaxed);
        self.metrics
            .rows_deleted_total
            .fetch_add(del_count, Ordering::Relaxed);
        self.metrics
            .truncates_total
            .fetch_add(trunc_count, Ordering::Relaxed);
        self.metrics
            .keepalives_sent_total
            .fetch_add(1, Ordering::Relaxed);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if commit_ms > 0 {
            self.metrics
                .replication_lag_ms
                .store((now_ms - commit_ms).max(0), Ordering::Release);
        }
        lag_tracker.record_and_publish(
            &self.metrics,
            ack_lsn,
            ack_lsn,
            self.cfg.max_slot_lag_bytes,
        );
        Ok(())
    }

    /// Apply a `TRUNCATE` op: truncates 1:1 target tables directly, or on a shared destination
    /// tombstones only live target PKs absent from all sibling source tables in a consistent
    /// `REPEATABLE READ` PostgreSQL snapshot so sibling partitions are never wiped.
    fn apply_truncate_op(
        &self,
        ck: &PgMirrorCheckpoint,
        target_table: &str,
        source_key: Option<&str>,
        version: i64,
        synced_str: &str,
    ) -> Result<()> {
        validate_pg_ident(target_table, "target_table")?;
        let siblings = match source_key {
            Some(sk) => self.shared_destination_siblings(ck, sk, target_table),
            None => {
                let owners: Vec<String> = ck
                    .tables
                    .iter()
                    .filter(|(_, m)| m.target_table == target_table)
                    .map(|(k, _)| k.clone())
                    .collect();
                if owners.len() > 1 {
                    return Err(DbError::InvalidArgument(format!(
                        "cannot apply TRUNCATE to shared destination '{target_table}' without source table metadata (shared by {owners:?})"
                    )));
                }
                Vec::new()
            }
        };
        if siblings.is_empty() {
            self.sink
                .execute_ddl(&format!("TRUNCATE TABLE `{target_table}`"))?;
            let prev_epoch = self.truncate_epoch.load(Ordering::Acquire);
            let next_epoch = next_truncate_epoch(prev_epoch);
            self.truncate_epoch.store(next_epoch, Ordering::Release);
            return Ok(());
        }

        let meta = source_key
            .and_then(|sk| ck.tables.get(sk))
            .or_else(|| ck.tables.values().find(|m| m.target_table == target_table))
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "cannot apply shared-destination TRUNCATE for '{target_table}': missing table metadata in checkpoint"
                ))
            })?;
        if meta.pk_columns.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "cannot apply shared-destination TRUNCATE for '{target_table}': primary key columns are unknown"
            )));
        }
        let pk_cols = &meta.pk_columns;
        let ver_col = self.cfg.compat_columns.version_col();
        let del_col = self.cfg.compat_columns.is_deleted_col();
        let sync_col = self.cfg.compat_columns.synced_at_col();
        let tdb_rows = self
            .sink
            .fetch_live_rows_for_parity(target_table, pk_cols, del_col)?;
        if tdb_rows.is_empty() {
            return Ok(());
        }

        let mut sql_conn = PgWireClient::connect(&self.cfg, false)?;
        let _ = sql_conn.simple_query(
            "SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'; SET bytea_output = 'hex';",
        );
        sql_conn.simple_query("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")?;
        let sibling_pks_res: Result<HashSet<String>> = (|| {
            let mut pks = HashSet::new();
            for sib_key in &siblings {
                let Some((sib_schema, sib_table)) = sib_key.split_once('.') else {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid sibling table key '{sib_key}' for shared destination '{target_table}'"
                    )));
                };
                validate_pg_ident(sib_schema, "schema")?;
                validate_pg_ident(sib_table, "table")?;
                let sib_meta = ck.tables.get(sib_key).ok_or_else(|| {
                    DbError::InvalidArgument(format!(
                        "cannot apply shared-destination TRUNCATE for '{target_table}': sibling source '{sib_key}' is not tracked in checkpoint"
                    ))
                })?;
                let sib_pk_oids: Vec<(String, u32)> = sib_meta
                    .pk_columns
                    .iter()
                    .map(|pk_name| {
                        let oid = sib_meta
                            .columns
                            .iter()
                            .find(|(c, _, _)| c == pk_name)
                            .map(|(_, oid, _)| *oid)
                            .unwrap_or(25);
                        (pk_name.clone(), oid)
                    })
                    .collect();
                let select_cols: Vec<String> = sib_pk_oids
                    .iter()
                    .map(|(c, _)| format!("\"{c}\""))
                    .collect();
                let sib_row_filter = self
                    .cached_pub_table_filter(sib_key)
                    .and_then(|f| f.row_filter);
                let copy_sql = build_pg_snapshot_copy_sql(
                    sib_schema,
                    sib_table,
                    &select_cols,
                    None,
                    sib_row_filter.as_deref(),
                );
                sql_conn
                    .copy_out_stream(&copy_sql, |line| {
                        let fields = parse_pg_copy_text_row(line)?;
                        if fields.len() != sib_pk_oids.len() {
                            return Err(DbError::Storage(format!(
                                "sibling PK COPY column mismatch on {sib_key}"
                            )));
                        }
                        let pk_vals: Vec<(String, JsonValue)> = sib_pk_oids
                            .iter()
                            .zip(fields)
                            .map(|((cname, oid), val_opt)| {
                                let jv = match val_opt {
                                    Some(txt) => pg_text_value_to_json(*oid, &txt),
                                    None => JsonValue::Null,
                                };
                                (cname.clone(), jv)
                            })
                            .collect();
                        pks.insert(pk_canonical_key(&pk_vals));
                        Ok(())
                    })
                    .map_err(|e| self.annotate_session_copy_error(sib_schema, sib_table, e))?;
            }
            Ok(pks)
        })();
        sql_conn.finish_copy_tx(&self.cfg, "ROLLBACK");
        sql_conn.terminate();
        let sibling_pks = sibling_pks_res?;

        // Stamp tombstones at `version - 1` so rows from earlier transactions (ver <= version - 1)
        // are beaten (including on equal version via `is_deleted = 1 > 0`), while any post-TRUNCATE
        // INSERT inside the SAME transaction (ver == version) strictly outranks the tombstone.
        // Changes this transaction made to the truncated source BEFORE the TRUNCATE never reach
        // here: `drop_ops_superseded_by_truncate` and the spill barriers remove them first.
        let tomb_ver = if version > 0 { version - 1 } else { 0 };
        let max_chunk_rows = self.cfg.snapshot_batch_rows.max(1);
        let mut tomb_chunk: Vec<CustomRow> = Vec::new();
        let mut seen_tomb: HashSet<String> = HashSet::new();
        let mut chunk_ord = 0u64;
        let trunc_epoch = self.truncate_epoch.load(Ordering::Acquire);
        for row in tdb_rows {
            let pk_vals: Vec<(String, JsonValue)> = pk_cols
                .iter()
                .map(|p| (p.clone(), row.get(p).cloned().unwrap_or(JsonValue::Null)))
                .collect();
            let pk_k = pk_canonical_key(&pk_vals);
            if sibling_pks.contains(&pk_k) || !seen_tomb.insert(pk_k) {
                continue;
            }
            let mut tomb: CustomRow = BTreeMap::new();
            for (pk_col, val) in pk_vals {
                tomb.insert(pk_col, val);
            }
            tomb.insert(ver_col.to_string(), JsonValue::Int(tomb_ver));
            tomb.insert(del_col.to_string(), JsonValue::Int(1));
            tomb.insert(
                sync_col.to_string(),
                JsonValue::String(synced_str.to_string()),
            );
            tomb_chunk.push(tomb);
            if tomb_chunk.len() >= max_chunk_rows {
                let rows = std::mem::take(&mut tomb_chunk);
                let ik = build_cdc_scoped_chunk_idempotency_key(
                    "trunc",
                    &self.cfg.slot_name,
                    target_table,
                    trunc_epoch,
                    Some((version.max(0) as u64, chunk_ord, 0, rows.len() as u64)),
                    &rows,
                );
                self.sink.insert_rows(target_table, rows, &ik)?;
                chunk_ord += 1;
            }
        }
        if !tomb_chunk.is_empty() {
            let ik = build_cdc_scoped_chunk_idempotency_key(
                "trunc",
                &self.cfg.slot_name,
                target_table,
                trunc_epoch,
                Some((version.max(0) as u64, chunk_ord, 0, tomb_chunk.len() as u64)),
                &tomb_chunk,
            );
            self.sink.insert_rows(target_table, tomb_chunk, &ik)?;
        }
        Ok(())
    }

    /// Query live `(attname -> attnum)` from PostgreSQL `pg_attribute` on an existing SQL connection.
    fn fetch_live_pg_column_attnums_on_conn(
        &self,
        sql_conn: &mut PgWireClient,
        schema: &str,
        pg_table: &str,
    ) -> Result<BTreeMap<String, i16>> {
        validate_pg_ident(schema, "schema")?;
        validate_pg_ident(pg_table, "pg_table")?;
        let publishes_stored_generated = self.ensure_publishes_stored_generated_on_conn(sql_conn);
        let q = pg_cdc_live_attnums_query(schema, pg_table, publishes_stored_generated);
        let sets = sql_conn.simple_query(&q)?;
        let mut out = BTreeMap::new();
        if let Some(first) = sets.first() {
            for row in &first.rows {
                if let (Some(Some(name)), Some(Some(an_str))) = (row.first(), row.get(1))
                    && let Ok(an) = an_str.parse::<i16>()
                {
                    out.insert(name.clone(), an);
                }
            }
        }
        Ok(out)
    }

    /// Query current live `(attname -> attnum)` from PostgreSQL `pg_attribute` over a short side SQL
    /// connection so back-to-back DROP+ADD and RENAME COLUMN can be distinguished reliably.
    fn fetch_live_pg_column_attnums(
        &self,
        schema: &str,
        pg_table: &str,
    ) -> Result<BTreeMap<String, i16>> {
        validate_pg_ident(schema, "schema")?;
        validate_pg_ident(pg_table, "pg_table")?;
        let mut sql_conn = PgWireClient::connect(&self.cfg, false)?;
        let res = self.fetch_live_pg_column_attnums_on_conn(&mut sql_conn, schema, pg_table);
        sql_conn.terminate();
        res
    }

    /// Ensure destination TrajectDB table exists and apply live schema evolution (`ADD COLUMN`,
    /// `DROP COLUMN`, `RENAME COLUMN` detected via `pg_attribute.attnum`, and re-snapshot on
    /// non-binary-coercible retypes) whenever PostgreSQL emits a `Relation ('R')` message.
    #[cfg_attr(not(test), allow(dead_code))]
    fn ensure_relation_schema(
        &self,
        rel: &PgRelation,
        ck: &mut PgMirrorCheckpoint,
    ) -> Result<()> {
        let shutdown = AtomicBool::new(false);
        let _ = self.ensure_relation_schema_with_shutdown(rel, ck, &shutdown, None, false)?;
        Ok(())
    }

    /// Returns `Ok((backfilled, renamed_columns, effective_relation, cleared_columns))`:
    /// `backfilled == true` when a full table backfill or re-snapshot ran (so callers invalidate
    /// stale `ToastRowCache` entries and drop the in-flight ops the copy covers), `renamed_columns`
    /// lists `(old_col, new_col)` pairs for in-place `RENAME COLUMN` updates, `effective_relation`
    /// carries any historical pre-rename column names rewritten to their current target names
    /// during crash/replay, and `cleared_columns` lists the columns dropped on the target by this
    /// call (`DROP COLUMN`, or a `DROP` + re-`ADD` that resets the column empty), whose pre-DROP
    /// values the caller strips from in-RAM buffered ops (`TRA-252`).
    ///
    /// `inflight_spill_holds_target` must be `true` when any in-flight (uncommitted, streamed or
    /// prepared) transaction may hold spilled ops for this relation's target table: those rows
    /// carry pre-rename column names or pre-DROP column values and cannot be rewritten, so a
    /// verified rename (`TRA-94`), a `DROP COLUMN` or a `DROP` + re-`ADD` (`TRA-252`) fails closed
    /// before that change's target DDL runs. In-RAM buffered ops are rewritten by the caller.
    ///
    /// A `DROP` + re-`ADD` detected from a changed attnum in the live catalog re-copies the table
    /// instead (as a non-coercible retype does) and returns `backfilled == true` with no cleared
    /// columns: the copy holds the final state of every transaction its snapshot sees, so no
    /// buffered value needs stripping, and spilled ops of those transactions are filtered when
    /// they are decoded again.
    #[allow(clippy::type_complexity)]
    fn ensure_relation_schema_with_shutdown(
        &self,
        rel: &PgRelation,
        ck: &mut PgMirrorCheckpoint,
        shutdown: &AtomicBool,
        mut repl_keepalive: Option<(&mut PgWireClient, u64)>,
        inflight_spill_holds_target: bool,
    ) -> Result<(bool, Vec<(String, String)>, PgRelation, Vec<String>)> {
        validate_pg_ident(&rel.namespace, "schema")?;
        validate_pg_ident(&rel.name, "table")?;
        let key = format!("{}.{}", rel.namespace, rel.name);
        let target_table = self.cfg.destination_table_name(&rel.namespace, &rel.name);
        validate_pg_cdc_metadata_names(
            &rel.namespace,
            &rel.name,
            rel.columns.iter().map(|column| column.name.as_str()),
            self.cfg.compat_columns,
        )?;

        let mut needs_backfill = ck
            .tables
            .get(&key)
            .is_none_or(|meta| !meta.snapshot_completed);
        let mut reused_sql_conn: Option<PgWireClient> = None;

        // Live streaming continuity check (`TRA-248`): if we track a publication membership token
        // for `key`, verify on every `Relation ('R')` message (which pgoutput emits on session start
        // and after every publication/DDL invalidation) that the table was NOT dropped and re-added.
        if !needs_backfill
            && let Some(prev_mid) = ck.pub_membership_ids.get(&key).cloned()
        {
            let mut sql_conn = PgWireClient::connect(&self.cfg, false)?;
            sql_conn.simple_query(
                "SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'; SET bytea_output = 'hex';",
            )?;
            match self.fetch_table_pub_membership(&mut sql_conn, &rel.namespace, &rel.name) {
                Ok(Some(cur_mid)) => {
                    if cur_mid != prev_mid {
                        // Table was removed from publication and re-added (or recreated): force a
                        // full truncate-and-recopy reconciliation before applying post-ADD WAL!
                        needs_backfill = true;
                        reused_sql_conn = Some(sql_conn);
                    } else {
                        sql_conn.terminate();
                    }
                }
                Ok(None) => {
                    // Table is currently dropped from the publication while we decode pre-DROP WAL;
                    // poison its continuity token so a subsequent re-add is guaranteed to re-copy.
                    sql_conn.terminate();
                    if prev_mid != "__dropped__" {
                        ck.pub_membership_ids
                            .insert(key.clone(), "__dropped__".to_string());
                        self.save_checkpoint_opts(ck, true)?;
                    }
                }
                Err(e) => {
                    sql_conn.terminate();
                    return Err(e);
                }
            }
        }

        if needs_backfill {
            // Fail closed if another schema's table already owns `target_table` without explicit
            // shared `table_route_overrides`!
            if let Some((prev_key, _)) = ck
                .tables
                .iter()
                .find(|(k, m)| {
                    *k != &key
                        && m.target_table == target_table
                        && !self.allows_shared_destination(k, &key)
                })
            {
                if let Some(sc) = reused_sql_conn {
                    sc.terminate();
                }
                return Err(DbError::InvalidArgument(format!(
                    "destination table name collision: '{prev_key}' and '{key}' both map to TrajectDB table '{target_table}'"
                )));
            }
            // Brand-new or re-added table (or resuming an incomplete backfill):
            // NEVER silently create an empty mirror table with `snapshot_completed = true` (`TRA-6`/`TRA-248`)!
            // Open (or reuse) a control SQL connection to introspect PKs, truncate stale rows, and copy
            // existing rows from a consistent `REPEATABLE READ` snapshot before applying WAL changes!
            // Keep transient network/IO failures retryable (do NOT rewrap as fatal InvalidArgument).
            let mut sql_conn = match reused_sql_conn {
                Some(c) => c,
                None => match PgWireClient::connect(&self.cfg, false) {
                    Ok(mut c) => {
                        if let Err(e) = c.simple_query(
                            "SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'; SET bytea_output = 'hex';",
                        ) {
                            c.terminate();
                            return Err(e);
                        }
                        c
                    }
                    Err(e) => {
                        if rel.replica_identity == b'f'
                            && matches!(
                                e,
                                DbError::PermissionDenied(_) | DbError::InvalidArgument(_)
                            )
                        {
                            return Err(DbError::InvalidArgument(format!(
                                "PostgreSQL relation '{key}' uses REPLICA IDENTITY FULL and was not introspected at bootstrap; pgoutput marks every column as key so primary key cannot be inferred safely (SQL connect failed: {e})"
                            )));
                        }
                        return Err(e);
                    }
                },
            };
            let backfill_res = self
                .backfill_table_consistent(
                    &mut sql_conn,
                    &rel.namespace,
                    &rel.name,
                    snapshot_cdc_version(ck.confirmed_flush_lsn),
                    ck,
                    shutdown,
                    repl_keepalive.as_mut().map(|(c, l)| (&mut **c, *l)),
                )
                .map(|_| ());
            sql_conn.terminate();
            if shutdown.load(Ordering::Acquire) {
                return Ok((false, Vec::new(), rel.clone(), Vec::new()));
            }
            backfill_res?;
        }

        if ck.tables.contains_key(&key) {
            self.merge_introspected_ddl_into_checkpoint(ck);
            let mut ddl_state = ck.table_column_ddl.get(&key).cloned().unwrap_or_default();

            // Rewrite historical pre-rename column names in replayed `Relation` messages to their
            // already-applied current target names so crash/replay after a rename never drops the
            // renamed column or writes NULLs.
            let mut effective_rel = rel.clone();
            {
                let ex_ref = ck.tables.get(&key).unwrap();
                let ex_names: BTreeSet<&str> =
                    ex_ref.columns.iter().map(|(c, _, _)| c.as_str()).collect();
                let raw_rel_names: BTreeSet<&str> =
                    rel.columns.iter().map(|c| c.name.as_str()).collect();
                for col in &mut effective_rel.columns {
                    if !ex_names.contains(col.name.as_str())
                        && let Some(mapped) = ddl_state.rename_aliases.get(&col.name)
                        && ex_names.contains(mapped.as_str())
                        && !raw_rel_names.contains(mapped.as_str())
                    {
                        col.name = mapped.clone();
                    }
                }
            }

            let rel_col_names: BTreeSet<String> = effective_rel
                .columns
                .iter()
                .map(|c| c.name.clone())
                .collect();
            let (has_potential_rename, has_new_cols) = {
                let ex_ref = ck.tables.get(&key).unwrap();
                let ex_names: BTreeSet<&str> =
                    ex_ref.columns.iter().map(|(c, _, _)| c.as_str()).collect();
                let any_missing = ex_ref
                    .columns
                    .iter()
                    .any(|(c, _, _)| !rel_col_names.contains(c));
                let any_new = effective_rel
                    .columns
                    .iter()
                    .any(|c| !ex_names.contains(c.name.as_str()));
                (any_missing && any_new, any_new)
            };

            // Query live `pg_attribute` attnums when we have tracked attnums (to detect back-to-back
            // DROP + re-ADD and guard against dropping live columns), when new columns arrive (so
            // their live attnums are recorded immediately), OR when columns were simultaneously
            // removed and added (to distinguish RENAME COLUMN from DROP + ADD).
            let live_attnums_res: Option<Result<BTreeMap<String, i16>>> =
                if !ddl_state.attnums.is_empty() || has_potential_rename || has_new_cols {
                    Some(self.fetch_live_pg_column_attnums(&effective_rel.namespace, &effective_rel.name))
                } else {
                    None
                };
            let live_attnums: Option<BTreeMap<String, i16>> = match live_attnums_res {
                Some(Ok(m)) if !m.is_empty() => Some(m),
                Some(Ok(_)) if has_potential_rename => {
                    return Err(DbError::InvalidArgument(format!(
                        "possible RENAME COLUMN on '{key}' could not be verified: PostgreSQL pg_attribute returned no live columns; manual migration or re-bootstrap is required (see docs/guides/postgresql-cdc.md#rebuild-with-a-replacement-slot)"
                    )));
                }
                Some(Err(e)) if has_potential_rename => {
                    return Err(DbError::InvalidArgument(format!(
                        "possible RENAME COLUMN on '{key}' could not be verified against PostgreSQL pg_attribute ({e}); manual migration or re-bootstrap is required (see docs/guides/postgresql-cdc.md#rebuild-with-a-replacement-slot)"
                    )));
                }
                _ => None,
            };

            let existing = ck.tables.get_mut(&key).unwrap();
            let mut known_oids: HashMap<String, u32> = existing
                .columns
                .iter()
                .map(|(c, oid, _)| (c.clone(), *oid))
                .collect();
            let mut evolved = false;
            let mut renamed_columns: Vec<(String, String)> = Vec::new();
            let mut cleared_columns: Vec<String> = Vec::new();
            let mut unverifiable_missing_col: Option<String> = None;

            // 0a. Detect RENAME COLUMN (`ALTER TABLE ... RENAME COLUMN old TO new`) via matching `attnum`.
            //     The whole rename plan is validated BEFORE any target DDL runs, and a rename that
            //     arrives while an in-flight transaction has spilled rows for the target under the
            //     old column names fails closed before the target is touched (`TRA-94`).
            if has_potential_rename && let Some(ref live_an) = live_attnums {
                let missing_cols: Vec<(String, u32)> = existing
                    .columns
                    .iter()
                    .filter(|(c, _, _)| !rel_col_names.contains(c))
                    .map(|(c, oid, _)| (c.clone(), *oid))
                    .collect();
                let new_cols: Vec<&PgRelationColumn> = effective_rel
                    .columns
                    .iter()
                    .filter(|c| !known_oids.contains_key(&c.name))
                    .collect();
                // `(old_name, old_oid, resolved_attnum, new_name)` per verified rename.
                let mut rename_plan: Vec<(String, u32, Option<i16>, String)> = Vec::new();
                let mut claimed_new_names: HashSet<String> = HashSet::new();
                for (old_name, old_oid) in &missing_cols {
                    if let Some(&old_an) = ddl_state.attnums.get(old_name) {
                        let matched_new_col = new_cols
                            .iter()
                            .find(|nc| {
                                !claimed_new_names.contains(&nc.name)
                                    && live_an.get(&nc.name).copied() == Some(old_an)
                            })
                            .copied()
                            .or_else(|| {
                                // Support chained renames (e.g. a -> b -> c where live catalog is
                                // already at c while WAL streams b) when unambiguous.
                                if missing_cols.len() == 1
                                    && new_cols.len() == 1
                                    && !claimed_new_names.contains(&new_cols[0].name)
                                    && live_an.values().any(|&an| an == old_an)
                                    && !live_an.contains_key(&new_cols[0].name)
                                    && pg_oid_to_trajectdb_type(*old_oid, false)
                                        == pg_oid_to_trajectdb_type(new_cols[0].type_oid, false)
                                {
                                    Some(new_cols[0])
                                } else {
                                    None
                                }
                            });
                        if let Some(new_col) = matched_new_col {
                            validate_pg_ident(old_name, "column")?;
                            validate_pg_ident(&new_col.name, "column")?;
                            if existing.pk_columns.iter().any(|p| p == old_name) {
                                return Err(DbError::InvalidArgument(format!(
                                    "cannot rename primary key column '{key}.{old_name}' to '{}' online (ReplacingMergeTree ORDER BY is immutable); manual migration or re-bootstrap is required (see docs/guides/postgresql-cdc.md#rebuild-with-a-replacement-slot)",
                                    new_col.name
                                )));
                            }
                            claimed_new_names.insert(new_col.name.clone());
                            rename_plan.push((
                                old_name.clone(),
                                *old_oid,
                                Some(old_an),
                                new_col.name.clone(),
                            ));
                        } else if live_an.values().any(|&an| an == old_an) {
                            return Err(DbError::InvalidArgument(format!(
                                "possible RENAME COLUMN on '{key}.{old_name}' (attnum {old_an} is still live in pg_attribute but no matching target column was resolved); refusing silent DROP+ADD — manual migration or re-bootstrap is required (see docs/guides/postgresql-cdc.md#rebuild-with-a-replacement-slot)"
                            )));
                        }
                    } else {
                        // `old_name` has no tracked attnum in the checkpoint (for example,
                        // `ADD COLUMN extra` followed by `RENAME COLUMN extra TO extra2` while
                        // the mirror was behind or stopped, so live `pg_attribute` never held
                        // `extra` when the ADD Relation was processed). Never guess a rename:
                        // on a non-shared destination, reconcile via the TRUNCATE + consistent
                        // re-copy path below; on a shared destination, fail closed.
                        if existing.pk_columns.iter().any(|p| p == old_name) {
                            return Err(DbError::InvalidArgument(format!(
                                "possible RENAME COLUMN on primary key column '{key}.{old_name}' cannot be verified because checkpoint has no tracked PostgreSQL attnum for '{old_name}'; manual migration or re-bootstrap is required (see docs/guides/postgresql-cdc.md#rebuild-with-a-replacement-slot)"
                            )));
                        }
                        if unverifiable_missing_col.is_none() {
                            unverifiable_missing_col = Some(old_name.clone());
                        }
                    }
                }
                if unverifiable_missing_col.is_none()
                    && !rename_plan.is_empty()
                    && inflight_spill_holds_target
                {
                    let pairs: Vec<(&str, &str)> = rename_plan
                        .iter()
                        .map(|(old, _, _, new)| (old.as_str(), new.as_str()))
                        .collect();
                    return Err(DbError::InvalidArgument(format!(
                        "RENAME COLUMN {pairs:?} on '{key}' arrived while an in-flight PostgreSQL transaction has already spilled rows for TrajectDB table '{target_table}' to disk under the old column name(s); spilled rows cannot be rewritten, so the target was NOT renamed. Manual migration: stop the mirror, rename the column(s) on '{target_table}' to the new PostgreSQL name(s), then re-bootstrap the mirror (remove the PGCD01 checkpoint and restart with --allow-rebootstrap-on-missing-checkpoint) (see docs/guides/postgresql-cdc.md#rebuild-with-a-replacement-slot)"
                    )));
                }
                if unverifiable_missing_col.is_none() {
                    for (old_name, old_oid, old_an, new_name) in &rename_plan {
                        let rename_sql = format!(
                            "ALTER TABLE `{target_table}` RENAME COLUMN `{old_name}` TO `{new_name}`"
                        );
                        self.sink.execute_ddl(&rename_sql)?;
                        if let Some(slot) = existing.columns.iter_mut().find(|(c, _, _)| c == old_name)
                        {
                            slot.0 = new_name.clone();
                        }
                        known_oids.remove(old_name);
                        known_oids.insert(new_name.clone(), *old_oid);
                        ddl_state.attnums.remove(old_name);
                        if let Some(an) = old_an {
                            ddl_state.attnums.insert(new_name.clone(), *an);
                        }
                        if let Some(tm) = ddl_state.type_mods.remove(old_name) {
                            ddl_state.type_mods.insert(new_name.clone(), tm);
                        }
                        for target_name in ddl_state.rename_aliases.values_mut() {
                            if target_name.as_str() == old_name.as_str() {
                                *target_name = new_name.clone();
                            }
                        }
                        ddl_state
                            .rename_aliases
                            .insert(old_name.clone(), new_name.clone());
                        ddl_state.rename_aliases.remove(new_name);
                        renamed_columns.push((old_name.clone(), new_name.clone()));
                        self.metrics
                            .schema_evolutions_total
                            .fetch_add(1, Ordering::Relaxed);
                        evolved = true;
                    }
                }
            }

            // 0. Detect back-to-back DROP + re-ADD of a same-named column via `attnum` change,
            //    or an unverifiable missing-plus-new column pair (e.g. `ADD COLUMN` followed by
            //    `RENAME COLUMN` while behind or stopped, so the checkpoint has no tracked attnum
            //    for the missing column). A pgoutput Relation carries no attnum, and PostgreSQL
            //    can send one before any change of a transaction (after a reconnect or a cache
            //    invalidation), so the stream cannot place the DDL safely among the changes
            //    buffered around it. Re-copy the table instead, as for a non-coercible retype:
            //    the copy's snapshot already holds the final state of every transaction it sees,
            //    the caller drops the ops those transactions buffered, and their later ops and
            //    Relations are skipped at decode. A shared destination fails closed, as a retype
            //    does.
            if let Some(ref live_an) = live_attnums {
                let readded: Vec<(&PgRelationColumn, i16, i16)> = effective_rel
                    .columns
                    .iter()
                    .filter_map(|col| {
                        match (ddl_state.attnums.get(&col.name), live_an.get(&col.name)) {
                            (Some(&prev_an), Some(&cur_an)) if prev_an != cur_an => {
                                Some((col, prev_an, cur_an))
                            }
                            _ => None,
                        }
                    })
                    .collect();
                if !readded.is_empty() || unverifiable_missing_col.is_some() {
                    if self.is_shared_destination(ck, &key, &target_table) {
                        if let Some(&(first_col, prev_an, cur_an)) = readded.first() {
                            let first_name = first_col.name.as_str();
                            return Err(DbError::InvalidArgument(format!(
                                "PostgreSQL column '{key}.{first_name}' was dropped and re-added (attnum {prev_an} -> {cur_an}) on shared destination '{target_table}'; refusing the automatic TRUNCATE + re-copy that would wipe sibling source tables — re-bootstrap required (see docs/guides/postgresql-cdc.md#rebuild-with-a-replacement-slot)"
                            )));
                        }
                        let old_name = unverifiable_missing_col.as_deref().unwrap_or("");
                        return Err(DbError::InvalidArgument(format!(
                            "possible RENAME COLUMN or DROP+ADD on '{key}.{old_name}' cannot be verified because checkpoint has no tracked PostgreSQL attnum for '{old_name}', and shared destination '{target_table}' cannot use automatic TRUNCATE + re-copy without wiping sibling source tables — re-bootstrap required (see docs/guides/postgresql-cdc.md#rebuild-with-a-replacement-slot)"
                        )));
                    }
                    let readded_names: Vec<String> =
                        readded.iter().map(|(c, _, _)| c.name.clone()).collect();
                    let evolutions_count =
                        readded_names.len().max(usize::from(unverifiable_missing_col.is_some()));
                    for name in &readded_names {
                        validate_pg_ident(name, "column")?;
                    }
                    // The columns the checkpoint tracks before the copy replaces them with the
                    // live catalog's.
                    let tracked_cols: Vec<(String, u32)> = ck
                        .tables
                        .get(&key)
                        .map(|m| m.columns.iter().map(|(c, oid, _)| (c.clone(), *oid)).collect())
                        .unwrap_or_default();
                    let mut reconciled_drops: Vec<(String, u32)> = Vec::new();
                    // Keep transient network/IO failures retryable: until the re-copy completes,
                    // the checkpoint still holds the old attnum (or missing-attnum pair), so the
                    // next Relation for this table (sent again after a reconnect) re-copies it.
                    let mut sql_conn = PgWireClient::connect(&self.cfg, false)?;
                    let resnap_res = (|| -> Result<u64> {
                        sql_conn.simple_query(
                            "SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'; SET bytea_output = 'hex';",
                        )?;
                        // The target column still holds pre-DROP values and the old type, and
                        // this Relation can show the old layout: drop the column and add it back
                        // with its live PostgreSQL type before the copy refills the table.
                        // Refresh PG 15+ publication column lists and row filters before live
                        // introspection so online ADD COLUMN changes are never misclassified as
                        // stale during a DROP+re-ADD re-copy.
                        let _ = self.fetch_publication_table_filters(&mut sql_conn)?;
                        let live_meta = self.introspect_and_create_table(
                            &mut sql_conn,
                            &effective_rel.namespace,
                            &effective_rel.name,
                        )?;
                        // The copy reads the live column list, which can be ahead of this
                        // Relation: a column added or dropped in PostgreSQL by a later
                        // transaction that the copy also covers. That transaction's Relation is
                        // skipped as covered, so make the destination match the live catalog
                        // now: drop tracked columns that are no longer live (recorded as
                        // retired) and add live columns the destination does not have.
                        let live_col_names: BTreeSet<&str> =
                            live_meta.columns.iter().map(|(c, _, _)| c.as_str()).collect();
                        let stale: Vec<(String, u32)> = tracked_cols
                            .iter()
                            .filter(|(c, _)| !live_col_names.contains(c.as_str()))
                            .cloned()
                            .collect();
                        if !stale.is_empty() && inflight_spill_holds_target {
                            let names: Vec<&str> = stale.iter().map(|(c, _)| c.as_str()).collect();
                            return Err(DbError::InvalidArgument(format!(
                                "DROP COLUMN {names:?} on '{key}' was found while re-copying the table, and an in-flight PostgreSQL transaction has already spilled rows for TrajectDB table '{target_table}' to disk; spilled rows still carry the dropped column values and cannot be rewritten, so the column(s) were NOT dropped on the target. Re-bootstrap the mirror (remove the PGCD01 checkpoint and restart with --allow-rebootstrap-on-missing-checkpoint) (see docs/guides/postgresql-cdc.md#rebuild-with-a-replacement-slot)"
                            )));
                        }
                        for (name, _) in &stale {
                            validate_pg_ident(name, "column")?;
                            self.sink.execute_ddl(&format!(
                                "ALTER TABLE `{target_table}` DROP COLUMN IF EXISTS `{name}`"
                            ))?;
                        }
                        reconciled_drops = stale;
                        for (name, live_oid, _) in &live_meta.columns {
                            if readded_names.contains(name)
                                || tracked_cols.iter().any(|(c, _)| c == name)
                            {
                                continue;
                            }
                            validate_pg_ident(name, "column")?;
                            let tdb_ty = pg_oid_to_trajectdb_type(*live_oid, true);
                            self.sink.execute_ddl(&format!(
                                "ALTER TABLE `{target_table}` ADD COLUMN IF NOT EXISTS `{name}` {tdb_ty}"
                            ))?;
                        }
                        for name in &readded_names {
                            self.sink.execute_ddl(&format!(
                                "ALTER TABLE `{target_table}` DROP COLUMN IF EXISTS `{name}`"
                            ))?;
                            if let Some((_, live_oid, _)) =
                                live_meta.columns.iter().find(|(c, _, _)| c == name)
                            {
                                let tdb_ty = pg_oid_to_trajectdb_type(*live_oid, true);
                                self.sink.execute_ddl(&format!(
                                    "ALTER TABLE `{target_table}` ADD COLUMN IF NOT EXISTS `{name}` {tdb_ty}"
                                ))?;
                            }
                        }
                        self.backfill_table_consistent(
                            &mut sql_conn,
                            &effective_rel.namespace,
                            &effective_rel.name,
                            snapshot_cdc_version(ck.confirmed_flush_lsn),
                            ck,
                            shutdown,
                            repl_keepalive.as_mut().map(|(c, l)| (&mut **c, *l)),
                        )
                    })();
                    sql_conn.terminate();
                    if shutdown.load(Ordering::Acquire) {
                        return Ok((false, renamed_columns, effective_rel, Vec::new()));
                    }
                    resnap_res?;
                    // The copy re-read the columns, attnums and typmods from the live catalog;
                    // track those, so later Relations compare against the state the copy holds.
                    if let Ok(cache) = self.introspected_ddl_cache.lock()
                        && let Some(live) = cache.get(&key)
                    {
                        ddl_state.attnums = live.attnums.clone();
                        ddl_state.type_mods = live.type_mods.clone();
                    }
                    let live_names: BTreeSet<String> = ck
                        .tables
                        .get(&key)
                        .map(|m| m.columns.iter().map(|(c, _, _)| c.clone()).collect())
                        .unwrap_or_default();
                    ddl_state.retired_columns.retain(|c, _| !live_names.contains(c));
                    // Columns dropped above because PostgreSQL no longer has them are retired, as
                    // a DROP COLUMN Relation would record them.
                    for (name, oid) in &reconciled_drops {
                        if !live_names.contains(name) {
                            ddl_state.retired_columns.insert(name.clone(), *oid);
                            ddl_state.type_mods.remove(name);
                            ddl_state.attnums.remove(name);
                            ddl_state.rename_aliases.retain(|_, v| v.as_str() != name.as_str());
                        }
                    }
                    for name in &readded_names {
                        ddl_state.rename_aliases.remove(name);
                    }
                    if let Ok(mut ra) = self.attnum_resets_ahead.lock() {
                        ra.remove(&key);
                    }
                    if let Ok(mut dg) = self.dropped_columns.lock() {
                        dg.remove(&key);
                    }
                    ck.table_column_ddl.insert(key.clone(), ddl_state);
                    self.save_checkpoint_opts(ck, true)?;
                    self.metrics
                        .schema_evolutions_total
                        .fetch_add(evolutions_count as u64, Ordering::Relaxed);
                    // Ops that open transactions buffered before this Relation can still carry
                    // the dropped columns; the caller strips them, as for a DROP COLUMN.
                    let cleared: Vec<String> =
                        reconciled_drops.into_iter().map(|(name, _)| name).collect();
                    return Ok((true, renamed_columns, effective_rel, cleared));
                }
            }

            // 1. Detect dropped columns (`ALTER TABLE ... DROP COLUMN`) and drop them on the target
            //    so pre-drop values can never be resurrected by a later re-ADD. Never drop a column
            //    whose tracked `attnum` is still live in PostgreSQL `pg_attribute`, unless step 0
            //    of an earlier `Relation` recorded that attnum for this same name.
            let dropped: Vec<(String, u32)> = existing
                .columns
                .iter()
                .filter(|(c, _, _)| !rel_col_names.contains(c))
                .map(|(c, oid, _)| (c.clone(), *oid))
                .collect();
            if !dropped.is_empty() {
                if let Some(ref live_an) = live_attnums {
                    for (cname, _) in &dropped {
                        let Some(&old_an) = ddl_state.attnums.get(cname) else {
                            continue;
                        };
                        // Step 0 of an earlier `Relation` reset this column from a live catalog
                        // that was already past its re-ADD, so the attnum it recorded is live
                        // under the same name. This `Relation` is the DROP of the old column that
                        // the stream still carried (`TRA-252`), not a replay of a live column.
                        let reset_an = self
                            .attnum_resets_ahead
                            .lock()
                            .ok()
                            .and_then(|ra| ra.get(&key).and_then(|m| m.get(cname).copied()));
                        if reset_an == Some(old_an) && live_an.get(cname) == Some(&old_an) {
                            continue;
                        }
                        if live_an.values().any(|&an| an == old_an) {
                            return Err(DbError::InvalidArgument(format!(
                                "refusing to DROP column '{key}.{cname}': PostgreSQL attnum {old_an} is still live in pg_attribute (possible historical WAL replay or concurrent rename); manual migration or re-bootstrap is required"
                            )));
                        }
                    }
                }
                if inflight_spill_holds_target {
                    // The destination keeps undeclared keys, and a later re-ADD of the name
                    // promotes them, so spilled pre-DROP values must never be applied after the
                    // DROP (`TRA-252`).
                    let names: Vec<&str> = dropped.iter().map(|(c, _)| c.as_str()).collect();
                    return Err(DbError::InvalidArgument(format!(
                        "DROP COLUMN {names:?} on '{key}' arrived while an in-flight PostgreSQL transaction has already spilled rows for TrajectDB table '{target_table}' to disk; spilled rows still carry the dropped column values and cannot be rewritten, so the column(s) were NOT dropped on the target. Re-bootstrap the mirror (remove the PGCD01 checkpoint and restart with --allow-rebootstrap-on-missing-checkpoint)"
                    )));
                }
                for (cname, old_oid) in &dropped {
                    validate_pg_ident(cname, "column")?;
                    let drop_sql =
                        format!("ALTER TABLE `{target_table}` DROP COLUMN IF EXISTS `{cname}`");
                    self.sink.execute_ddl(&drop_sql)?;
                    cleared_columns.push(cname.clone());
                    ddl_state.retired_columns.insert(cname.clone(), *old_oid);
                    ddl_state.type_mods.remove(cname);
                    ddl_state.attnums.remove(cname);
                    ddl_state
                        .rename_aliases
                        .retain(|_, v| v.as_str() != cname.as_str());
                }
                if let Ok(mut dg) = self.dropped_columns.lock() {
                    let entry = dg.entry(key.clone()).or_default();
                    for (cname, old_oid) in &dropped {
                        entry.insert(cname.clone(), *old_oid);
                    }
                }
                // The DROP a step 0 reset was waiting for has now been applied.
                if let Ok(mut ra) = self.attnum_resets_ahead.lock()
                    && let Some(entry) = ra.get_mut(&key)
                {
                    for (cname, _) in &dropped {
                        entry.remove(cname);
                    }
                }
                existing
                    .columns
                    .retain(|(c, _, _)| rel_col_names.contains(c));
                self.metrics
                    .schema_evolutions_total
                    .fetch_add(dropped.len() as u64, Ordering::Relaxed);
                evolved = true;
            }

            // 2. Detect new columns (`ADD COLUMN`) and type/typmod changes (`ALTER COLUMN TYPE`)!
            let mut non_coercible_retypes: Vec<(String, u32, Option<i32>, u32, i32)> = Vec::new();
            for col in &effective_rel.columns {
                validate_pg_ident(&col.name, "column")?;
                if let Some(&prev_oid) = known_oids.get(&col.name) {
                    let prev_tm = ddl_state.type_mods.get(&col.name).copied();
                    let oid_changed = prev_oid != col.type_oid;
                    let tm_changed = prev_tm.is_some_and(|p| p != col.type_mod);
                    if oid_changed || tm_changed {
                        let prev_tdb = pg_oid_to_trajectdb_type(prev_oid, false);
                        let new_tdb = pg_oid_to_trajectdb_type(col.type_oid, false);
                        if prev_tdb != new_tdb {
                            return Err(DbError::InvalidArgument(format!(
                                "incompatible PostgreSQL column type change on '{key}.{}': OID {prev_oid} ({prev_tdb}) -> OID {} ({new_tdb})",
                                col.name, col.type_oid
                            )));
                        }
                        if is_binary_coercible_pg_type_change(
                            prev_oid,
                            prev_tm,
                            col.type_oid,
                            col.type_mod,
                        ) {
                            if let Some(slot) =
                                existing.columns.iter_mut().find(|(c, _, _)| *c == col.name)
                            {
                                slot.1 = col.type_oid;
                            }
                            ddl_state.type_mods.insert(col.name.clone(), col.type_mod);
                            self.metrics
                                .schema_evolutions_total
                                .fetch_add(1, Ordering::Relaxed);
                            evolved = true;
                        } else {
                            non_coercible_retypes.push((
                                col.name.clone(),
                                prev_oid,
                                prev_tm,
                                col.type_oid,
                                col.type_mod,
                            ));
                        }
                    } else if prev_tm.is_none() {
                        ddl_state.type_mods.insert(col.name.clone(), col.type_mod);
                    }
                } else {
                    let was_retired = ddl_state.retired_columns.remove(&col.name).is_some()
                        || self
                            .dropped_columns
                            .lock()
                            .ok()
                            .and_then(|mut dg| dg.get_mut(&key).and_then(|m| m.remove(&col.name)))
                            .is_some();
                    if was_retired {
                        if inflight_spill_holds_target {
                            return Err(DbError::InvalidArgument(format!(
                                "re-ADD of dropped column '{key}.{}' arrived while an in-flight PostgreSQL transaction has already spilled rows for TrajectDB table '{target_table}' to disk; spilled rows may still carry the column's pre-DROP values and cannot be rewritten, so the column was NOT re-added on the target. Re-bootstrap the mirror (remove the PGCD01 checkpoint and restart with --allow-rebootstrap-on-missing-checkpoint)",
                                col.name
                            )));
                        }
                        let drop_sql = format!(
                            "ALTER TABLE `{target_table}` DROP COLUMN IF EXISTS `{}`",
                            col.name
                        );
                        self.sink.execute_ddl(&drop_sql)?;
                        cleared_columns.push(col.name.clone());
                    }
                    let tdb_ty = pg_oid_to_trajectdb_type(col.type_oid, true);
                    let alter_sql = format!(
                        "ALTER TABLE `{target_table}` ADD COLUMN IF NOT EXISTS `{}` {tdb_ty}",
                        col.name
                    );
                    self.sink.execute_ddl(&alter_sql)?;
                    existing.columns.push((col.name.clone(), col.type_oid, true));
                    known_oids.insert(col.name.clone(), col.type_oid);
                    ddl_state.type_mods.insert(col.name.clone(), col.type_mod);
                    ddl_state.rename_aliases.remove(&col.name);
                    if let Some(ref live_an) = live_attnums
                        && let Some(&an) = live_an.get(&col.name)
                    {
                        ddl_state.attnums.insert(col.name.clone(), an);
                    }
                    self.metrics
                        .schema_evolutions_total
                        .fetch_add(1, Ordering::Relaxed);
                    evolved = true;
                }
            }

            if !non_coercible_retypes.is_empty() {
                let (ref first_col, prev_oid, prev_tm, new_oid, new_tm) = non_coercible_retypes[0];
                if self.is_shared_destination(ck, &key, &target_table) {
                    return Err(DbError::InvalidArgument(format!(
                        "PostgreSQL column '{key}.{first_col}' changed type/typmod (OID {prev_oid} typmod {prev_tm:?} -> OID {new_oid} typmod {new_tm}) on shared destination '{target_table}'; refusing automatic TRUNCATE+re-snapshot that would wipe sibling source tables — re-bootstrap required"
                    )));
                }
                let mut sql_conn = PgWireClient::connect(&self.cfg, false).map_err(|e| {
                    DbError::InvalidArgument(format!(
                        "PostgreSQL column '{key}.{first_col}' changed type/typmod (OID {prev_oid} typmod {prev_tm:?} -> OID {new_oid} typmod {new_tm}); PostgreSQL may have rewritten existing rows via ALTER COLUMN TYPE ... USING, so re-bootstrap or re-snapshot of '{key}' is required (automatic re-snapshot failed: {e})"
                    ))
                })?;
                let resnap_res = (|| -> Result<u64> {
                    sql_conn.simple_query(
                        "SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'; SET bytea_output = 'hex';",
                    )?;
                    // Defer `TRUNCATE TABLE` to `backfill_table_consistent` (after schema &
                    // generated-column introspection succeeds) so a validation refusal never
                    // empties the destination table.
                    let copied = self.backfill_table_consistent(
                        &mut sql_conn,
                        &effective_rel.namespace,
                        &effective_rel.name,
                        snapshot_cdc_version(ck.confirmed_flush_lsn),
                        ck,
                        shutdown,
                        repl_keepalive.as_mut().map(|(c, l)| (&mut **c, *l)),
                    )?;
                    Ok(copied)
                })();
                sql_conn.terminate();
                if shutdown.load(Ordering::Acquire) {
                    return Ok((false, renamed_columns, effective_rel, cleared_columns));
                }
                let _resnap_copied = resnap_res.map_err(|e| {
                    map_type_change_resnapshot_error(e, |other| {
                        format!(
                            "PostgreSQL column '{key}.{first_col}' changed type/typmod (OID {prev_oid} typmod {prev_tm:?} -> OID {new_oid} typmod {new_tm}); re-snapshot of '{key}' failed ({other}); re-bootstrap required"
                        )
                    })
                })?;
                // Sync checkpoint columns + type_mods with the Relation message after re-snapshot.
                if let Some(ex) = ck.tables.get_mut(&key) {
                    for (cname, _, _, new_oid, new_tm) in &non_coercible_retypes {
                        if let Some(slot) = ex.columns.iter_mut().find(|(c, _, _)| c == cname) {
                            slot.1 = *new_oid;
                        }
                        ddl_state.type_mods.insert(cname.clone(), *new_tm);
                    }
                    // Ensure any columns added/dropped in this same Relation message are reflected.
                    for col in &effective_rel.columns {
                        if !ex.columns.iter().any(|(c, _, _)| c == &col.name) {
                            let tdb_ty = pg_oid_to_trajectdb_type(col.type_oid, true);
                            let alter_sql = format!(
                                "ALTER TABLE `{target_table}` ADD COLUMN IF NOT EXISTS `{}` {tdb_ty}",
                                col.name
                            );
                            self.sink.execute_ddl(&alter_sql)?;
                            ex.columns.push((col.name.clone(), col.type_oid, true));
                        }
                        ddl_state.type_mods.insert(col.name.clone(), col.type_mod);
                    }
                    ex.columns.retain(|(c, _, _)| rel_col_names.contains(c));
                }
                self.metrics
                    .schema_evolutions_total
                    .fetch_add(non_coercible_retypes.len() as u64, Ordering::Relaxed);
                needs_backfill = true;
                evolved = true;
            }

            let existing = ck.tables.get_mut(&key).unwrap();
            // NEVER overwrite `existing.pk_columns` once populated (TrajectDB `ORDER BY` is
            // immutable) and NEVER derive PKs from `REPLICA IDENTITY FULL` (`b'f'`) where
            // PostgreSQL sets `is_key = true` on EVERY column!
            if effective_rel.replica_identity != b'f' && effective_rel.replica_identity != b'n' {
                let rel_pks: Vec<String> = effective_rel
                    .columns
                    .iter()
                    .filter(|c| c.is_key)
                    .map(|c| c.name.clone())
                    .collect();
                if existing.pk_columns.is_empty() {
                    if !rel_pks.is_empty() {
                        existing.pk_columns = rel_pks;
                        evolved = true;
                    }
                } else if !rel_pks.is_empty() {
                    let expected_set: BTreeSet<&str> =
                        existing.pk_columns.iter().map(|s| s.as_str()).collect();
                    let actual_set: BTreeSet<&str> = rel_pks.iter().map(|s| s.as_str()).collect();
                    if expected_set != actual_set {
                        return Err(DbError::InvalidArgument(format!(
                            "replica identity key mismatch on '{key}': mirror ORDER BY key is {:?} but PostgreSQL Relation message advertises key columns {:?} (replica_identity='{}'); manual migration or re-bootstrap is required",
                            existing.pk_columns,
                            rel_pks,
                            effective_rel.replica_identity as char
                        )));
                    }
                }
            }
            if !ddl_state.is_empty() {
                ck.table_column_ddl.insert(key.clone(), ddl_state);
            }
            if evolved {
                self.save_checkpoint_opts(ck, true)?;
            }
            return Ok((needs_backfill, renamed_columns, effective_rel, cleared_columns));
        }

        // Unreachable when backfill above succeeded cleanly; fail closed rather than creating an empty table.
        Err(DbError::InvalidArgument(format!(
            "PostgreSQL relation '{key}' is missing completed backfill metadata; refusing to create an empty mirror table"
        )))
    }

    #[cfg(test)]
    fn pk_columns_for_rel(&self, rel: &PgRelation, ck: &PgMirrorCheckpoint) -> Result<Vec<String>> {
        let key = format!("{}.{}", rel.namespace, rel.name);
        self.pk_columns_for_rel_key(rel, &key, ck)
            .map(std::borrow::Cow::into_owned)
    }

    fn pk_columns_for_rel_key<'a>(
        &self,
        rel: &PgRelation,
        key: &str,
        ck: &'a PgMirrorCheckpoint,
    ) -> Result<std::borrow::Cow<'a, [String]>> {
        if let Some(meta) = ck.tables.get(key)
            && !meta.pk_columns.is_empty()
        {
            return Ok(std::borrow::Cow::Borrowed(meta.pk_columns.as_slice()));
        }
        if rel.replica_identity == b'f' {
            return Err(DbError::InvalidArgument(format!(
                "PostgreSQL relation '{key}' uses REPLICA IDENTITY FULL without introspected PRIMARY KEY metadata"
            )));
        }
        let from_rel: Vec<String> = rel
            .columns
            .iter()
            .filter(|c| c.is_key)
            .map(|c| c.name.clone())
            .collect();
        if !from_rel.is_empty() {
            Ok(std::borrow::Cow::Owned(from_rel))
        } else {
            Err(DbError::InvalidArgument(format!(
                "PostgreSQL relation '{key}' has no PRIMARY KEY or unique REPLICA IDENTITY columns"
            )))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn hydrate_unchanged_toast(
        &self,
        target_table: &str,
        rel: &PgRelation,
        pk_cols: &[String],
        old_tuple: Option<(bool, &[PgTupleCol])>,
        new_tuple: &[PgTupleCol],
        is_pk_change: bool,
        cur_tx: &mut InFlightTx,
        pending_toast_index: &PendingToastIndex,
        toast_cache: &mut ToastRowCache,
        mut repl_keepalive: Option<(&mut PgWireClient, u64, &mut Instant)>,
    ) -> std::result::Result<Option<CustomRow>, UpdateError> {
        // Fast path 1: REPLICA IDENTITY FULL supplied full old tuple with all unchanged TOAST values.
        if let Some((true, old_cols)) = old_tuple
            && old_cols.len() == rel.columns.len()
        {
            let mut from_old: CustomRow = BTreeMap::new();
            let mut all_present = true;
            for ((col, new_v), old_v) in rel
                .columns
                .iter()
                .zip(new_tuple.iter())
                .zip(old_cols.iter())
            {
                if matches!(new_v, PgTupleCol::UnchangedToast) {
                    match old_v {
                        PgTupleCol::Text(s) => {
                            from_old
                                .insert(col.name.clone(), pg_text_value_to_json(col.type_oid, s));
                        }
                        PgTupleCol::Null => {
                            from_old.insert(col.name.clone(), JsonValue::Null);
                        }
                        PgTupleCol::UnchangedToast => {
                            all_present = false;
                        }
                    }
                }
            }
            if all_present {
                self.metrics
                    .toast_hydrations_total
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(Some(from_old));
            }
        }

        // Determine exact complete lookup PK: use OLD PK on PK-changing UPDATEs, else NEW PK!
        let lookup_tuple = if is_pk_change
            && let Some((_, old_cols)) = old_tuple
        {
            old_cols
        } else {
            new_tuple
        };
        let pk_filters = extract_pk_values(rel, pk_cols, lookup_tuple).map_err(UpdateError::Row)?;
        if pk_filters.len() != pk_cols.len() {
            return Err(UpdateError::Row(DbError::Corruption(format!(
                "incomplete primary key ({}/{}) for unchanged-TOAST hydration on '{}.{}'",
                pk_filters.len(),
                pk_cols.len(),
                rel.namespace,
                rel.name
            ))));
        }

        // Fast path 2: O(1) spill offset index (or bounded streaming fallback with standby
        // keepalive on index overflow) over current uncommitted TX ops, skipping aborted subxids.
        // Any spill I/O, CRC32C, AEAD, or standby-keepalive failure MUST fail closed (never DLQ!).
        let status_interval = self.cfg.status_interval;
        if let Some(in_tx_match) = cur_tx
            .find_latest_op_for_toast(
                target_table,
                &pk_filters,
                self.cfg.key_ring.as_deref(),
                |frame_idx| {
                    if frame_idx.is_multiple_of(128)
                        && let Some((conn, ack, last_status)) = repl_keepalive.as_mut()
                        && last_status.elapsed() >= status_interval
                    {
                        conn.send_standby_status_update(*ack, *ack, *ack, false)?;
                        self.metrics
                            .keepalives_sent_total
                            .fetch_add(1, Ordering::Relaxed);
                        **last_status = Instant::now();
                    }
                    Ok(())
                },
            )
            .map_err(UpdateError::Spill)?
        {
            if in_tx_match.is_some() {
                self.metrics
                    .toast_hydrations_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Ok(in_tx_match);
        }

        // Fast path 3: O(1) lookup over committed-but-unflushed micro-batches.
        let pk_key = pk_canonical_key(&pk_filters);
        if let Some(pending_match) = pending_toast_index.lookup(target_table, &pk_key) {
            if let Some(row) = pending_match {
                self.metrics
                    .toast_hydrations_total
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(Some(row.clone()));
            }
            return Ok(None);
        }

        // Fast path 4: O(1) bounded in-memory hot-row TOAST cache (zero sink SQL round-trip!).
        if let Some(cached) = toast_cache.get(target_table, &pk_key) {
            self.metrics
                .toast_cache_hits_total
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .toast_hydrations_total
                .fetch_add(1, Ordering::Relaxed);
            return Ok(Some(cached.clone()));
        }

        // Standard path: query existing committed row in TrajectDB sink by complete PK!
        let fetched = self
            .sink
            .fetch_latest_row_by_pk(target_table, &pk_filters)
            .map_err(UpdateError::Row)?;
        if let Some(ref row) = fetched {
            toast_cache.put(target_table, pk_key, row.clone());
            self.metrics
                .toast_hydrations_total
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(fetched)
    }

    fn build_row_from_tuple(
        &self,
        rel: &PgRelation,
        tuple: &[PgTupleCol],
        prev_row: Option<&CustomRow>,
        is_tombstone: bool,
    ) -> Result<CustomRow> {
        if tuple.len() != rel.columns.len() {
            return Err(DbError::Corruption(format!(
                "pgoutput tuple length {} does not match relation '{}.{}' column count {}",
                tuple.len(),
                rel.namespace,
                rel.name,
                rel.columns.len()
            )));
        }
        let mut row: CustomRow = BTreeMap::new();
        for (col, val) in rel.columns.iter().zip(tuple.iter()) {
            let jv = match val {
                PgTupleCol::Null => JsonValue::Null,
                PgTupleCol::Text(s) => pg_text_value_to_json(col.type_oid, s),
                PgTupleCol::UnchangedToast => {
                    if is_tombstone {
                        JsonValue::Null
                    } else if let Some(existing) = prev_row
                        .and_then(|p| p.get(&col.name))
                        .filter(|v| !matches!(v, JsonValue::Null))
                    {
                        existing.clone()
                    } else {
                        return Err(DbError::Corruption(format!(
                            "cannot hydrate unchanged TOAST column '{}' on '{}.{}': prior row value is missing or NULL (fail-closed to prevent NULL overwrite)",
                            col.name, rel.namespace, rel.name
                        )));
                    }
                }
            };
            row.insert(col.name.clone(), jv);
        }
        Ok(row)
    }

    fn build_tombstone_from_tuple(
        &self,
        rel: &PgRelation,
        old_tuple: &[PgTupleCol],
    ) -> Result<CustomRow> {
        self.build_row_from_tuple(rel, old_tuple, None, true)
    }

    /// Run exact row-count parity verification comparing PostgreSQL vs TrajectDB across all
    /// mirrored tables.
    pub fn verify_parity(&self) -> Result<Vec<PgTableParityReport>> {
        let mut sql_conn = PgWireClient::connect(&self.cfg, false)?;
        let table_specs = self.ensure_publication_and_resolve_tables(&mut sql_conn, false)?;
        let del_col = self.cfg.compat_columns.is_deleted_col();
        let mut pg_counts: Vec<(String, String, String, u64)> =
            Vec::with_capacity(table_specs.len());
        let mut target_pg_totals: HashMap<String, u64> = HashMap::new();
        let mut target_sources_count: HashMap<String, usize> = HashMap::new();
        for (schema, pg_table) in table_specs {
            let key = format!("{schema}.{pg_table}");
            let row_filter = self
                .cached_pub_table_filter(&key)
                .and_then(|f| f.row_filter);
            let count_sql = build_pg_count_sql(&schema, &pg_table, row_filter.as_deref());
            let res = sql_conn.simple_query(&count_sql)?;
            let raw_cnt = res
                .first()
                .and_then(|r| r.rows.first())
                .and_then(|row| row.first())
                .and_then(|v| v.as_deref());
            let pg_cnt = parse_pg_count_cell(&schema, &pg_table, raw_cnt)?;
            let target = self.cfg.destination_table_name(&schema, &pg_table);
            *target_pg_totals.entry(target.clone()).or_insert(0) += pg_cnt;
            *target_sources_count.entry(target.clone()).or_insert(0) += 1;
            pg_counts.push((schema, pg_table, target, pg_cnt));
        }
        sql_conn.terminate();
        let mut tdb_counts: HashMap<String, u64> = HashMap::new();
        let mut reports = Vec::with_capacity(pg_counts.len());
        for (schema, pg_table, target, pg_cnt) in pg_counts {
            let tdb_cnt = if let Some(&c) = tdb_counts.get(&target) {
                c
            } else {
                let c = self.sink.count_live_rows(&target, del_col)?;
                tdb_counts.insert(target.clone(), c);
                c
            };
            let is_shared = target_sources_count.get(&target).copied().unwrap_or(1) > 1;
            let expected_pg = if is_shared {
                target_pg_totals.get(&target).copied().unwrap_or(pg_cnt)
            } else {
                pg_cnt
            };
            reports.push(PgTableParityReport {
                schema,
                pg_table,
                target_table: target,
                pg_row_count: expected_pg,
                trajectdb_row_count: tdb_cnt,
                matched: expected_pg == tdb_cnt,
            });
        }
        Ok(reports)
    }

    /// Cryptographic order-independent deep parity verification comparing EVERY live row & column
    /// in PostgreSQL against TrajectDB via 256-bit SHA-256 XOR+SUM row-set digests, localizing
    /// exact missing, extra, and value-corrupted primary keys!
    ///
    /// Reads PostgreSQL inside a `REPEATABLE READ READ ONLY` snapshot, records the PG WAL LSN at
    /// snapshot time (`pg_read_lsn`), waits briefly for `confirmed_flush_lsn` to catch up to
    /// `pg_read_lsn` before scanning TrajectDB, and embeds `pg_read_lsn` in each report so
    /// [`Self::heal_table_drift`] can reject stale reports.
    pub fn verify_parity_deep(&self) -> Result<Vec<PgDeepParityReport>> {
        let mut sql_conn = PgWireClient::connect(&self.cfg, false)?;
        let table_specs = self.ensure_publication_and_resolve_tables(&mut sql_conn, false)?;
        let mut ck = self.reload_checkpoint_from_disk()?;
        let del_col = self.cfg.compat_columns.is_deleted_col();

        // Pre-resolve table metadata before starting the read-only snapshot transaction.
        let mut table_metas = Vec::with_capacity(table_specs.len());
        let mut requested_keys: HashSet<String> = HashSet::with_capacity(table_specs.len());
        for (schema, pg_table) in table_specs {
            let key = format!("{schema}.{pg_table}");
            requested_keys.insert(key.clone());
            let meta = if let Some(m) = ck.tables.get(&key) {
                m.clone()
            } else {
                self.introspect_and_create_table(&mut sql_conn, &schema, &pg_table)?
            };
            table_metas.push((schema, pg_table, key, meta));
        }

        // Identify any sibling source tables sharing a destination with a requested table that
        // were not themselves in `table_specs` (e.g. `--tables` subset) so they are scanned in the
        // exact same REPEATABLE READ snapshot and never flagged as extra rows.
        let mut extra_sibling_metas: Vec<(String, String, String, PgMirroredTableMeta)> =
            Vec::new();
        let mut seen_extra_sibs: HashSet<String> = HashSet::new();
        for (_, _, key, meta) in &table_metas {
            for sib_key in self.shared_destination_siblings(&ck, key, &meta.target_table) {
                if !requested_keys.contains(&sib_key)
                    && seen_extra_sibs.insert(sib_key.clone())
                    && let Some((sib_schema, sib_table)) = sib_key.split_once('.')
                {
                    let sib_meta = if let Some(m) = ck.tables.get(&sib_key) {
                        m.clone()
                    } else {
                        self.introspect_and_create_table(&mut sql_conn, sib_schema, sib_table)?
                    };
                    extra_sibling_metas.push((
                        sib_schema.to_string(),
                        sib_table.to_string(),
                        sib_key,
                        sib_meta,
                    ));
                }
            }
        }

        // 1. Stream all PostgreSQL tables from a single `REPEATABLE READ READ ONLY` snapshot and
        //    capture the PG WAL LSN at snapshot acquisition time.
        let _ = sql_conn.simple_query(
            "SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'; SET bytea_output = 'hex';",
        );
        sql_conn.simple_query("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")?;

        let pg_scan_res: Result<_> = (|| {
            let lsn_res = sql_conn.simple_query(
                "SELECT CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn()::text \
                 ELSE pg_current_wal_lsn()::text END",
            )?;
            let pg_read_lsn = lsn_res
                .first()
                .and_then(|r| r.rows.first())
                .and_then(|row| row.first())
                .and_then(|v| v.as_deref())
                .and_then(|s| parse_pg_lsn(s).ok())
                .unwrap_or(0);

            let mut pg_snapshots = Vec::with_capacity(table_metas.len());
            for (schema, pg_table, key, meta) in table_metas {
                let col_names: Vec<String> =
                    meta.columns.iter().map(|(c, _, _)| c.clone()).collect();
                let pg_cols_sql: Vec<String> =
                    col_names.iter().map(|c| format!("\"{c}\"")).collect();
                let row_filter = self
                    .cached_pub_table_filter(&key)
                    .and_then(|f| f.row_filter);
                let copy_sql = build_pg_snapshot_copy_sql(
                    &schema,
                    &pg_table,
                    &pg_cols_sql,
                    None,
                    row_filter.as_deref(),
                );
                let mut pg_digest = PgRowSetDigest::default();
                let mut pg_rows: BTreeMap<String, String> = BTreeMap::new();
                sql_conn.copy_out_stream(&copy_sql, |line| {
                    let fields = parse_pg_copy_text_row(line)?;
                    if fields.len() != meta.columns.len() {
                        return Err(DbError::Storage(format!(
                            "deep parity COPY column mismatch on {key}"
                        )));
                    }
                    let mut row: CustomRow = BTreeMap::new();
                    for ((cname, oid, _), val_opt) in meta.columns.iter().zip(fields) {
                        let jv = match val_opt {
                            Some(txt) => pg_text_value_to_json(*oid, &txt),
                            None => JsonValue::Null,
                        };
                        row.insert(cname.clone(), jv);
                    }
                    let pk_vals: Vec<(String, JsonValue)> = meta
                        .pk_columns
                        .iter()
                        .map(|p| (p.clone(), row.get(p).cloned().unwrap_or(JsonValue::Null)))
                        .collect();
                    let pk_k = pk_canonical_key(&pk_vals);
                    let canon = canonical_row_values_str(&row, &col_names);
                    pg_digest.add_row(&pk_k, &canon);
                    pg_rows.insert(pk_k, canon);
                    Ok(())
                })
                .map_err(|e| {
                    annotate_copy_table_error(&schema, &pg_table, e, self.cfg.max_copy_row_bytes)
                })?;
                pg_snapshots.push((schema, pg_table, meta, col_names, pg_digest, pg_rows));
            }
            let mut extra_sibling_pks: HashMap<String, HashSet<String>> = HashMap::new();
            for (sib_schema, sib_table, sib_key, sib_meta) in extra_sibling_metas {
                let sib_pk_oids: Vec<(String, u32)> = sib_meta
                    .pk_columns
                    .iter()
                    .map(|pk_name| {
                        let oid = sib_meta
                            .columns
                            .iter()
                            .find(|(c, _, _)| c == pk_name)
                            .map(|(_, oid, _)| *oid)
                            .unwrap_or(25);
                        (pk_name.clone(), oid)
                    })
                    .collect();
                let select_cols: Vec<String> = sib_pk_oids
                    .iter()
                    .map(|(c, _)| format!("\"{c}\""))
                    .collect();
                let sib_row_filter = self
                    .cached_pub_table_filter(&sib_key)
                    .and_then(|f| f.row_filter);
                let copy_sql = build_pg_snapshot_copy_sql(
                    &sib_schema,
                    &sib_table,
                    &select_cols,
                    None,
                    sib_row_filter.as_deref(),
                );
                let target_set = extra_sibling_pks
                    .entry(sib_meta.target_table.clone())
                    .or_default();
                sql_conn
                    .copy_out_stream(&copy_sql, |line| {
                        let fields = parse_pg_copy_text_row(line)?;
                        if fields.len() != sib_pk_oids.len() {
                            return Err(DbError::Storage(format!(
                                "deep parity sibling COPY column mismatch on {sib_key}"
                            )));
                        }
                        let pk_vals: Vec<(String, JsonValue)> = sib_pk_oids
                            .iter()
                            .zip(fields)
                            .map(|((cname, oid), val_opt)| {
                                let jv = match val_opt {
                                    Some(txt) => pg_text_value_to_json(*oid, &txt),
                                    None => JsonValue::Null,
                                };
                                (cname.clone(), jv)
                            })
                            .collect();
                        target_set.insert(pk_canonical_key(&pk_vals));
                        Ok(())
                    })
                    .map_err(|e| {
                        annotate_copy_table_error(
                            &sib_schema,
                            &sib_table,
                            e,
                            self.cfg.max_copy_row_bytes,
                        )
                    })?;
            }
            Ok((pg_read_lsn, pg_snapshots, extra_sibling_pks))
        })();

        sql_conn.finish_copy_tx(&self.cfg, "ROLLBACK");
        sql_conn.terminate();
        let (pg_read_lsn, pg_snapshots, extra_sibling_pks) = pg_scan_res?;

        // Build per-shared-destination union PK sets so sibling source partitions sharing one
        // destination table are never misclassified as `extra_in_trajectdb`.
        let mut target_source_count: HashMap<String, usize> = HashMap::new();
        for (_, _, meta, _, _, _) in &pg_snapshots {
            *target_source_count
                .entry(meta.target_table.clone())
                .or_insert(0) += 1;
        }
        for tgt in extra_sibling_pks.keys() {
            *target_source_count.entry(tgt.clone()).or_insert(0) += 1;
        }
        let mut shared_target_pks: HashMap<String, HashSet<String>> = HashMap::new();
        for (_, _, meta, _, _, pg_rows) in &pg_snapshots {
            if target_source_count.get(&meta.target_table).copied().unwrap_or(0) > 1 {
                let set = shared_target_pks
                    .entry(meta.target_table.clone())
                    .or_default();
                for pk in pg_rows.keys() {
                    set.insert(pk.clone());
                }
            }
        }
        for (tgt, sib_pks) in extra_sibling_pks {
            let set = shared_target_pks.entry(tgt).or_default();
            set.extend(sib_pks);
        }

        // 2. Wait until `confirmed_flush_lsn >= pg_read_lsn` before scanning TrajectDB so the
        //    mirror reflects at least the PG snapshot horizon. Every 10 ms poll re-reads the
        //    local checkpoint file, and the Object Store copy (when configured) at most once per
        //    `REMOTE_CHECKPOINT_RELOAD_POLL_INTERVAL`, so a one-shot runner sees progress that a
        //    separate worker saves to either copy. The wait stops after 5 s, or once the
        //    checkpoint has not advanced for 500 ms (`MIN_REMOTE_CHECKPOINT_INTERVAL` + 500 ms
        //    when an object store is configured, since a worker on another host updates the
        //    remote copy at most that often), so a stopped worker does not block verification.
        if pg_read_lsn > 0 {
            let stall_limit = if self.cfg.checkpoint_object_store.is_some() {
                MIN_REMOTE_CHECKPOINT_INTERVAL + Duration::from_millis(500)
            } else {
                Duration::from_millis(500)
            };
            let wait_start = Instant::now();
            ck = self.reload_checkpoint_from_disk()?;
            let mut last_remote_reload = Instant::now();
            let mut last_seen_lsn = ck.confirmed_flush_lsn;
            let mut last_progress = Instant::now();
            while ck.confirmed_flush_lsn < pg_read_lsn {
                if wait_start.elapsed() >= Duration::from_secs(5)
                    || last_progress.elapsed() >= stall_limit
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
                let include_remote =
                    last_remote_reload.elapsed() >= REMOTE_CHECKPOINT_RELOAD_POLL_INTERVAL;
                if include_remote {
                    last_remote_reload = Instant::now();
                }
                ck = self.reload_stored_checkpoint(include_remote)?;
                if ck.confirmed_flush_lsn > last_seen_lsn {
                    last_seen_lsn = ck.confirmed_flush_lsn;
                    last_progress = Instant::now();
                }
            }
        } else {
            ck = self.reload_checkpoint_from_disk()?;
        }
        let report_confirmed_flush_lsn = ck.confirmed_flush_lsn;
        let caught_up = pg_read_lsn == 0 || report_confirmed_flush_lsn >= pg_read_lsn;

        // 3. Fetch TrajectDB live rows and compare digests + exact PK diffs.
        let mut reports = Vec::with_capacity(pg_snapshots.len());
        for (schema, pg_table, meta, col_names, pg_digest, pg_rows) in pg_snapshots {
            let tdb_raw =
                self.sink
                    .fetch_live_rows_for_parity(&meta.target_table, &col_names, del_col)?;
            let mut tdb_digest = PgRowSetDigest::default();
            let mut tdb_rows: BTreeMap<String, String> = BTreeMap::new();
            for row in tdb_raw {
                let pk_vals: Vec<(String, JsonValue)> = meta
                    .pk_columns
                    .iter()
                    .map(|p| (p.clone(), row.get(p).cloned().unwrap_or(JsonValue::Null)))
                    .collect();
                let pk_k = pk_canonical_key(&pk_vals);
                let canon = canonical_row_values_str(&row, &col_names);
                tdb_digest.add_row(&pk_k, &canon);
                tdb_rows.insert(pk_k, canon);
            }

            let pg_hex = pg_digest.to_hex();
            let tdb_hex = tdb_digest.to_hex();
            let mut missing = Vec::new();
            let mut extra = Vec::new();
            let mut mismatched = Vec::new();
            let shared_union_pks = shared_target_pks.get(&meta.target_table);
            if let Some(union_pks) = shared_union_pks {
                for (pk, pg_v) in &pg_rows {
                    match tdb_rows.get(pk) {
                        None => missing.push(pk.clone()),
                        Some(tdb_v) if tdb_v != pg_v => mismatched.push(pk.clone()),
                        Some(_) => {}
                    }
                }
                for pk in tdb_rows.keys() {
                    if !union_pks.contains(pk) {
                        extra.push(pk.clone());
                    }
                }
            } else if pg_digest != tdb_digest {
                for (pk, pg_v) in &pg_rows {
                    match tdb_rows.get(pk) {
                        None => missing.push(pk.clone()),
                        Some(tdb_v) if tdb_v != pg_v => mismatched.push(pk.clone()),
                        Some(_) => {}
                    }
                }
                for pk in tdb_rows.keys() {
                    if !pg_rows.contains_key(pk) {
                        extra.push(pk.clone());
                    }
                }
            }
            let matched = if shared_union_pks.is_some() {
                missing.is_empty() && extra.is_empty() && mismatched.is_empty()
            } else {
                pg_digest == tdb_digest
                    && missing.is_empty()
                    && extra.is_empty()
                    && mismatched.is_empty()
            };
            reports.push(PgDeepParityReport {
                schema,
                pg_table,
                target_table: meta.target_table,
                pg_row_count: pg_digest.row_count,
                trajectdb_row_count: tdb_digest.row_count,
                pg_digest_hex: pg_hex,
                trajectdb_digest_hex: tdb_hex,
                matched,
                missing_in_trajectdb: missing,
                extra_in_trajectdb: extra,
                mismatched_pks: mismatched,
                pg_read_lsn,
                confirmed_flush_lsn: report_confirmed_flush_lsn,
                caught_up,
            });
        }
        Ok(reports)
    }

    /// One-shot surgical drift heal for a diverging [`PgDeepParityReport`]: re-checks ALL missing,
    /// mismatched, AND `extra_in_trajectdb` primary keys live against PostgreSQL before writing.
    /// Live PKs are upserted with PostgreSQL's current values; tombstones are emitted ONLY for
    /// `extra_in_trajectdb` PKs confirmed absent from PostgreSQL. Rejects stale reports when the
    /// checkpoint rolled back behind `report.confirmed_flush_lsn` or when an uncaught-up report
    /// has been superseded by the checkpoint advancing ahead of `report.pg_read_lsn`, while
    /// allowing one-shot healing when a stopped/lagging checkpoint is still at or behind
    /// `report.pg_read_lsn` (since every row is re-verified live against PostgreSQL and stamped
    /// with a version strictly below future WAL commits).
    ///
    /// Repeated repairs of one destination table while the checkpoint stays at one position each
    /// use a higher version (see [`PG_CDC_HEAL_VERSION_WINDOW`]), so a later repair of a key
    /// outranks an earlier one, including an earlier repair's tombstone. Each destination table
    /// has its own window. Once a table's window is used up, its repair is refused until the
    /// mirror resumes and the checkpoint advances. Repairs of one slot in one process run one at
    /// a time, so a repair that read PostgreSQL later never gets the lower version.
    pub fn heal_table_drift(&self, report: &PgDeepParityReport) -> Result<usize> {
        if report.matched {
            return Ok(0);
        }
        // Held from before the checkpoint reload until the rows are written, so repairs of this
        // slot take their PostgreSQL snapshots in the order of the versions they claim.
        let slot_state = heal_slot_state(&self.cfg.slot_name);
        let mut slot_guard = slot_state.lock().unwrap_or_else(|e| e.into_inner());
        // Reload the checkpoint BEFORE reading PostgreSQL: the repair version is derived from this
        // position, so any PG commit that lands after our PG read carries a strictly higher WAL
        // LSN and outranks this repair.
        let ck = self.reload_checkpoint_from_disk()?;
        if report.confirmed_flush_lsn > 0 && ck.confirmed_flush_lsn < report.confirmed_flush_lsn {
            return Err(DbError::InvalidArgument(format!(
                "stale deep parity report for '{}.{}': checkpoint confirmed_flush_lsn ({}) rolled back behind report confirmed_flush_lsn ({}); re-run verify_parity_deep() before healing",
                report.schema,
                report.pg_table,
                format_pg_lsn(ck.confirmed_flush_lsn),
                format_pg_lsn(report.confirmed_flush_lsn),
            )));
        }
        if report.pg_read_lsn > 0
            && !report.caught_up
            && ck.confirmed_flush_lsn > report.pg_read_lsn
        {
            return Err(DbError::InvalidArgument(format!(
                "stale deep parity report for '{}.{}': mirror checkpoint confirmed_flush_lsn ({}) moved ahead of uncaught-up report pg_read_lsn ({}); re-run verify_parity_deep() before healing",
                report.schema,
                report.pg_table,
                format_pg_lsn(ck.confirmed_flush_lsn),
                format_pg_lsn(report.pg_read_lsn),
            )));
        }
        let key = format!("{}.{}", report.schema, report.pg_table);
        let meta = ck.tables.get(&key).ok_or_else(|| {
            DbError::NotFound(format!(
                "cannot heal unknown table '{key}' (not present in CDC checkpoint)"
            ))
        })?;
        let col_names: Vec<String> = meta.columns.iter().map(|(c, _, _)| c.clone()).collect();
        let pg_cols_sql: Vec<String> = col_names.iter().map(|c| format!("\"{c}\"")).collect();

        let need_upsert: HashSet<&str> = report
            .missing_in_trajectdb
            .iter()
            .chain(report.mismatched_pks.iter())
            .map(String::as_str)
            .collect();
        let extra_candidates: HashSet<&str> = report
            .extra_in_trajectdb
            .iter()
            .map(String::as_str)
            .collect();
        let ver_col = self.cfg.compat_columns.version_col();
        let del_col = self.cfg.compat_columns.is_deleted_col();
        let sync_col = self.cfg.compat_columns.synced_at_col();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let synced_str = format_unix_ms_iso(now_ms);

        let mut repair_rows: Vec<CustomRow> = Vec::new();
        let mut seen_extra_in_pg: HashSet<String> = HashSet::new();
        let siblings = self.shared_destination_siblings(&ck, &key, &meta.target_table);
        if !need_upsert.is_empty() || !extra_candidates.is_empty() {
            let mut sql_conn = PgWireClient::connect(&self.cfg, false)?;
            let _ = self.fetch_publication_table_filters(&mut sql_conn)?;
            let _ = sql_conn.simple_query(
                "SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'; SET bytea_output = 'hex';",
            );
            sql_conn.simple_query("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")?;
            let copy_all_res: Result<()> = (|| {
                let row_filter = self
                    .cached_pub_table_filter(&key)
                    .and_then(|f| f.row_filter);
                let copy_sql = build_pg_snapshot_copy_sql(
                    &report.schema,
                    &report.pg_table,
                    &pg_cols_sql,
                    None,
                    row_filter.as_deref(),
                );
                sql_conn
                    .copy_out_stream(&copy_sql, |line| {
                        let fields = parse_pg_copy_text_row(line)?;
                        if fields.len() != meta.columns.len() {
                            return Ok(());
                        }
                        let mut row: CustomRow = BTreeMap::new();
                        for ((cname, oid, _), val_opt) in meta.columns.iter().zip(fields) {
                            let jv = match val_opt {
                                Some(txt) => pg_text_value_to_json(*oid, &txt),
                                None => JsonValue::Null,
                            };
                            row.insert(cname.clone(), jv);
                        }
                        let pk_vals: Vec<(String, JsonValue)> = meta
                            .pk_columns
                            .iter()
                            .map(|p| (p.clone(), row.get(p).cloned().unwrap_or(JsonValue::Null)))
                            .collect();
                        let pk_k = pk_canonical_key(&pk_vals);
                        let is_extra = extra_candidates.contains(pk_k.as_str());
                        if is_extra {
                            seen_extra_in_pg.insert(pk_k.clone());
                        }
                        if need_upsert.contains(pk_k.as_str()) || is_extra {
                            row.insert(del_col.to_string(), JsonValue::Int(0));
                            row.insert(sync_col.to_string(), JsonValue::String(synced_str.clone()));
                            repair_rows.push(row);
                        }
                        Ok(())
                    })
                    .map_err(|e| {
                        annotate_copy_table_error(
                            &report.schema,
                            &report.pg_table,
                            e,
                            self.cfg.max_copy_row_bytes,
                        )
                    })?;

                // On a shared destination, re-check EVERY sibling source table inside the SAME
                // REPEATABLE READ snapshot before tombstoning any `extra_in_trajectdb` PK so
                // sibling partitions' live rows are NEVER deleted by per-table drift healing.
                if !siblings.is_empty() && !extra_candidates.is_empty() {
                    for sib_key in &siblings {
                        let Some((sib_schema, sib_table)) = sib_key.split_once('.') else {
                            return Err(DbError::InvalidArgument(format!(
                                "cannot heal shared destination '{}': invalid sibling table key '{sib_key}'",
                                meta.target_table
                            )));
                        };
                        validate_pg_ident(sib_schema, "schema")?;
                        validate_pg_ident(sib_table, "table")?;
                        let sib_meta = ck.tables.get(sib_key).ok_or_else(|| {
                            DbError::InvalidArgument(format!(
                                "cannot heal shared destination '{}': sibling source '{sib_key}' is not tracked in CDC checkpoint (refusing to tombstone unverified sibling rows)",
                                meta.target_table
                            ))
                        })?;
                        let sib_cols_sql: Vec<String> = sib_meta
                            .columns
                            .iter()
                            .map(|(c, _, _)| format!("\"{c}\""))
                            .collect();
                        let sib_row_filter = self
                            .cached_pub_table_filter(sib_key)
                            .and_then(|f| f.row_filter);
                        let sib_copy_sql = build_pg_snapshot_copy_sql(
                            sib_schema,
                            sib_table,
                            &sib_cols_sql,
                            None,
                            sib_row_filter.as_deref(),
                        );
                        sql_conn
                            .copy_out_stream(&sib_copy_sql, |line| {
                                let fields = parse_pg_copy_text_row(line)?;
                                if fields.len() != sib_meta.columns.len() {
                                    return Ok(());
                                }
                                let mut row: CustomRow = BTreeMap::new();
                                for ((cname, oid, _), val_opt) in
                                    sib_meta.columns.iter().zip(fields)
                                {
                                    let jv = match val_opt {
                                        Some(txt) => pg_text_value_to_json(*oid, &txt),
                                        None => JsonValue::Null,
                                    };
                                    row.insert(cname.clone(), jv);
                                }
                                let pk_vals: Vec<(String, JsonValue)> = sib_meta
                                    .pk_columns
                                    .iter()
                                    .map(|p| {
                                        (p.clone(), row.get(p).cloned().unwrap_or(JsonValue::Null))
                                    })
                                    .collect();
                                let pk_k = pk_canonical_key(&pk_vals);
                                if extra_candidates.contains(pk_k.as_str())
                                    && seen_extra_in_pg.insert(pk_k)
                                {
                                    row.insert(del_col.to_string(), JsonValue::Int(0));
                                    row.insert(
                                        sync_col.to_string(),
                                        JsonValue::String(synced_str.clone()),
                                    );
                                    repair_rows.push(row);
                                }
                                Ok(())
                            })
                            .map_err(|e| {
                                annotate_copy_table_error(
                                    sib_schema,
                                    sib_table,
                                    e,
                                    self.cfg.max_copy_row_bytes,
                                )
                            })?;
                    }
                }
                Ok(())
            })();
            sql_conn.finish_copy_tx(&self.cfg, "ROLLBACK");
            sql_conn.terminate();
            copy_all_res?;
        }

        // Emit deterministic tombstones ONLY for extra PKs confirmed absent from PostgreSQL
        // (and absent from every sibling source when healing a shared destination).
        let mut tombstoned: HashSet<&str> = HashSet::new();
        for extra_pk_json in &report.extra_in_trajectdb {
            if seen_extra_in_pg.contains(extra_pk_json)
                || !tombstoned.insert(extra_pk_json.as_str())
            {
                continue;
            }
            if let Ok(JsonValue::Array(vals)) = json::parse(extra_pk_json)
                && vals.len() == meta.pk_columns.len()
            {
                let mut tomb: CustomRow = BTreeMap::new();
                for (pk_col, val) in meta.pk_columns.iter().zip(vals) {
                    tomb.insert(pk_col.clone(), val);
                }
                tomb.insert(del_col.to_string(), JsonValue::Int(1));
                tomb.insert(sync_col.to_string(), JsonValue::String(synced_str.clone()));
                repair_rows.push(tomb);
            }
        }

        let healed = repair_rows.len();
        if !repair_rows.is_empty() {
            // One version for every row of this repair, above every earlier repair of this
            // destination table at this checkpoint position. It is claimed only when there is
            // something to write, so a refused or empty repair uses no version.
            let repair_ver = self.claim_heal_repair_version(
                &meta.target_table,
                ver_col,
                ck.confirmed_flush_lsn,
                &mut slot_guard,
            )?;
            for row in &mut repair_rows {
                row.insert(ver_col.to_string(), JsonValue::Int(repair_ver));
            }
            // Content-bind the heal Idempotency-Key with a fresh nonce so repeated heals against a
            // frozen checkpoint never hit a stale cached 2xx HTTP response.
            let heal_nonce = now_unix_nanos();
            let ik = build_cdc_scoped_chunk_idempotency_key(
                "heal",
                &self.cfg.slot_name,
                &meta.target_table,
                heal_nonce,
                Some((repair_ver.max(0) as u64, 0, 0, healed as u64)),
                &repair_rows,
            );
            self.sink.insert_rows(&meta.target_table, repair_rows, &ik)?;
        }
        Ok(healed)
    }

    /// Choose and record the version for a drift repair of `target_table` at checkpoint position
    /// `confirmed_flush_lsn`. The caller holds the slot's repair lock (`slot_state`).
    ///
    /// The version is one above the highest version an earlier repair of the same destination
    /// table at the same position used, as seen in the destination's stored rows (tombstones
    /// included, where the sink can read them), in the repair record beside the checkpoint file
    /// and, when an object store is configured, in the record object beside the checkpoint
    /// object. Both records are written before any repair row, and a failed write of either one
    /// refuses the repair, so a crash can skip a version but never reuse one.
    fn claim_heal_repair_version(
        &self,
        target_table: &str,
        ver_col: &str,
        confirmed_flush_lsn: u64,
        slot_state: &mut HealSlotState,
    ) -> Result<i64> {
        let base = deterministic_cdc_version(confirmed_flush_lsn);
        let ceiling = base.saturating_add(PG_CDC_HEAL_VERSION_WINDOW);
        let from_destination =
            self.sink
                .max_stored_version_in_range(target_table, ver_col, base, ceiling)?;
        let slot = self.cfg.slot_name.as_str();
        let key_ring = self.cfg.key_ring.as_deref();
        let record_path = heal_record_path(&self.cfg.checkpoint_path);
        let mut versions = load_heal_record(&record_path, slot, key_ring, confirmed_flush_lsn)?;
        let remote: Option<(Arc<dyn ObjectStore>, String)> = self
            .cfg
            .checkpoint_object_store
            .as_ref()
            .map(|(store, key)| (Arc::clone(store), heal_record_object_key(key)));
        if let Some((store, key)) = &remote {
            let remote_versions =
                load_remote_heal_record(&**store, key, slot, key_ring, confirmed_flush_lsn)?;
            for (table, version) in remote_versions {
                let highest = versions.entry(table).or_insert(version);
                *highest = (*highest).max(version);
            }
        }
        let from_record = versions.get(target_table).copied();
        let version =
            next_heal_repair_version(confirmed_flush_lsn, from_destination.max(from_record))?;
        versions.insert(target_table.to_string(), version);
        save_heal_record(&record_path, slot, key_ring, confirmed_flush_lsn, &versions)?;
        if let Some((store, key)) = &remote {
            if let Some(last) = slot_state.last_remote_record_put {
                let elapsed = last.elapsed();
                if elapsed < HEAL_RECORD_REMOTE_PUT_INTERVAL {
                    std::thread::sleep(HEAL_RECORD_REMOTE_PUT_INTERVAL - elapsed);
                }
            }
            let put = save_remote_heal_record(
                &**store,
                key,
                slot,
                key_ring,
                confirmed_flush_lsn,
                &versions,
            );
            slot_state.last_remote_record_put = Some(Instant::now());
            put?;
        }
        Ok(version)
    }
}

fn hash_json_value_blake3(h: &mut Blake3Hasher, v: &JsonValue) {
    match v {
        JsonValue::Null => h.update(&[0u8]),
        JsonValue::Bool(b) => h.update(&[1u8, u8::from(*b)]),
        JsonValue::Int(i) => {
            h.update(&[2u8]);
            h.update(&i.to_be_bytes());
        }
        JsonValue::Float(f) => {
            h.update(&[3u8]);
            h.update(&f.to_bits().to_be_bytes());
        }
        JsonValue::String(s) => {
            h.update(&[4u8]);
            h.update(&(s.len() as u64).to_be_bytes());
            h.update(s.as_bytes());
        }
        JsonValue::Array(arr) => {
            h.update(&[5u8]);
            h.update(&(arr.len() as u64).to_be_bytes());
            for item in arr {
                hash_json_value_blake3(h, item);
            }
        }
        JsonValue::Object(map) => {
            h.update(&[6u8]);
            h.update(&(map.len() as u64).to_be_bytes());
            for (k, val) in map {
                h.update(&(k.len() as u64).to_be_bytes());
                h.update(k.as_bytes());
                hash_json_value_blake3(h, val);
            }
        }
    }
}

/// Build a compact (< 128 byte), content-bound BLAKE3 `Idempotency-Key` for a CDC insert chunk.
/// Binds the prefix (`wal`/`spill`/`heal`/`trunc`), slot name, target table, monotonic truncate
/// epoch (or heal nonce), optional `(end_lsn, chunk_ordinal, first_frame, last_frame)` scope,
/// row count, and exact ordered row payloads so replays with different batch groupings, cross-chunk
/// flip-flops (`A -> B -> A`), or post-`TRUNCATE` writes never collide with cached HTTP 2xx responses.
fn build_cdc_scoped_chunk_idempotency_key(
    prefix: &str,
    slot_name: &str,
    target_table: &str,
    truncate_epoch: u64,
    scope: Option<(u64, u64, u64, u64)>,
    rows: &[CustomRow],
) -> String {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-pgcdc-ik-v1\0");
    h.update(&(prefix.len() as u64).to_be_bytes());
    h.update(prefix.as_bytes());
    h.update(&(slot_name.len() as u64).to_be_bytes());
    h.update(slot_name.as_bytes());
    h.update(&(target_table.len() as u64).to_be_bytes());
    h.update(target_table.as_bytes());
    h.update(&truncate_epoch.to_be_bytes());
    if let Some((end_lsn, chunk_ord, first_frame, last_frame)) = scope {
        h.update(&[1u8]);
        h.update(&end_lsn.to_be_bytes());
        h.update(&chunk_ord.to_be_bytes());
        h.update(&first_frame.to_be_bytes());
        h.update(&last_frame.to_be_bytes());
    } else {
        h.update(&[0u8]);
    }
    h.update(&(rows.len() as u64).to_be_bytes());
    for row in rows {
        h.update(&(row.len() as u64).to_be_bytes());
        for (k, v) in row {
            h.update(&(k.len() as u64).to_be_bytes());
            h.update(k.as_bytes());
            hash_json_value_blake3(&mut h, v);
        }
    }
    let digest = h.finalize();
    format!("pgcdc-{prefix}-t{truncate_epoch:x}-{}", hex_lower(&digest))
}

fn build_cdc_chunk_idempotency_key(
    prefix: &str,
    slot_name: &str,
    target_table: &str,
    truncate_epoch: u64,
    rows: &[CustomRow],
) -> String {
    build_cdc_scoped_chunk_idempotency_key(prefix, slot_name, target_table, truncate_epoch, None, rows)
}

fn update_toast_cache_from_ops(
    cache: &mut ToastRowCache,
    ops: &[BufferedTxOp],
    toastable_targets: &HashSet<String>,
) {
    for op in ops {
        match op {
            BufferedTxOp::Upsert {
                target_table,
                pk_values,
                row,
                ..
            } => {
                if toastable_targets.contains(target_table) {
                    cache.put(target_table, pk_canonical_key(pk_values), row.clone());
                }
            }
            BufferedTxOp::Delete {
                target_table,
                pk_values,
                ..
            } => {
                cache.remove(target_table, &pk_canonical_key(pk_values));
            }
            BufferedTxOp::Truncate { target_table, .. } => {
                cache.invalidate_table(target_table);
            }
        }
    }
}

/// Rewrite row keys of in-RAM buffered `Upsert`/`Delete` ops for `target_table` after an in-place
/// `RENAME COLUMN` (`TRA-94`). Every buffered op was decoded under the previous `Relation`
/// message, so without this rewrite it would reach the sink under a column name the target no
/// longer has (and the renamed column would read `NULL`).
fn rename_buffered_op_columns(
    ops: &mut [(u32, BufferedTxOp)],
    target_table: &str,
    renames: &[(String, String)],
) {
    if renames.is_empty() {
        return;
    }
    for (_, op) in ops.iter_mut() {
        let (t, row) = match op {
            BufferedTxOp::Upsert {
                target_table: t,
                row,
                ..
            }
            | BufferedTxOp::Delete {
                target_table: t,
                row,
                ..
            } => (t, row),
            BufferedTxOp::Truncate { .. } => continue,
        };
        if t.as_str() != target_table {
            continue;
        }
        let moved: Vec<(String, JsonValue)> = renames
            .iter()
            .filter_map(|(old, new)| row.remove(old).map(|v| (new.clone(), v)))
            .collect();
        for (k, v) in moved {
            row.insert(k, v);
        }
    }
}

/// Remove `columns` from the rows of in-RAM buffered `Upsert`/`Delete` ops for `target_table`
/// after the target dropped them, or dropped and re-added them empty (`TRA-252`). Those ops were
/// decoded under the previous `Relation` message and still carry the value the column held
/// before the `DROP COLUMN`, which PostgreSQL no longer has. Applied unchanged, a re-added
/// column would read that stale value instead of `NULL`, and a dropped column would keep it as
/// an undeclared key that a later re-`ADD` of the name promotes.
///
/// Only ops decoded from `source_key` (`schema.table` of the relation whose column changed) are
/// stripped: another source routed to the same destination still has the column in PostgreSQL,
/// so its buffered values are kept. Ops that carry no source relation are matched by
/// `target_table` alone.
fn strip_buffered_op_columns(
    ops: &mut [(u32, BufferedTxOp)],
    target_table: &str,
    source_key: &str,
    columns: &[String],
) {
    if columns.is_empty() {
        return;
    }
    for (_, op) in ops.iter_mut() {
        let (t, sk, row) = match op {
            BufferedTxOp::Upsert {
                target_table: t,
                source_key: sk,
                row,
                ..
            }
            | BufferedTxOp::Delete {
                target_table: t,
                source_key: sk,
                row,
                ..
            } => (t, sk, row),
            BufferedTxOp::Truncate { .. } => continue,
        };
        if t.as_str() != target_table || sk.as_deref().is_some_and(|s| s != source_key) {
            continue;
        }
        for col in columns {
            row.remove(col.as_str());
        }
    }
}

fn estimate_json_value_bytes(v: &JsonValue) -> usize {
    match v {
        JsonValue::Null | JsonValue::Bool(_) => 4,
        JsonValue::Int(_) | JsonValue::Float(_) => 12,
        JsonValue::String(s) => s.len().saturating_add(8),
        JsonValue::Array(arr) => arr
            .iter()
            .fold(8usize, |acc, x| acc.saturating_add(estimate_json_value_bytes(x))),
        JsonValue::Object(map) => map.iter().fold(8usize, |acc, (k, x)| {
            acc.saturating_add(k.len())
                .saturating_add(estimate_json_value_bytes(x))
                .saturating_add(4)
        }),
    }
}

/// Remove orphan spill files (`.{base_name}.spill.<pid>_*.tmp`, including `.idx.tmp`) left by
/// crashed prior processes — including same-PID orphans left when a container restarts as PID 1 —
/// while preserving any spill file currently registered by an active in-process `InFlightTx`.
fn sweep_orphan_spill_files(checkpoint_path: &Path) {
    let parent = checkpoint_path.parent().unwrap_or_else(|| Path::new("."));
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let base_name = checkpoint_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pg_cdc");
    let prefix = format!(".{base_name}.spill.");
    let my_pid = std::process::id();
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if let Some(rest) = name.strip_prefix(&prefix)
            && name.ends_with(".tmp")
            && let Some(pid_str) = rest.split('_').next()
            && let Ok(pid) = pid_str.parse::<u32>()
            && (pid != my_pid || !is_active_spill_file(&entry.path()))
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn annotate_copy_table_error(
    schema: &str,
    pg_table: &str,
    err: DbError,
    row_limit_bytes: usize,
) -> DbError {
    let qualified = format!("{schema}.{pg_table}");
    match err {
        DbError::PayloadTooLarge(msg) if !msg.contains(&qualified) => {
            DbError::PayloadTooLarge(format!(
                "PostgreSQL table '{qualified}': {msg} (per-row COPY wire limit is {})",
                format_copy_row_limit(row_limit_bytes)
            ))
        }
        other => other,
    }
}

/// Name the table on a sink write of copied rows that was too large. The COPY row was read, so
/// the message must not point at the COPY wire limit: the local sink's limit is on the encoded
/// write (one custom-table WAL frame), which JSON escaping can make larger than the wire text.
fn name_sink_batch_error(schema: &str, pg_table: &str, err: DbError) -> DbError {
    let qualified = format!("{schema}.{pg_table}");
    match err {
        DbError::PayloadTooLarge(msg) if !msg.contains(&qualified) => DbError::PayloadTooLarge(
            format!("PostgreSQL table '{qualified}': the sink could not store copied rows: {msg}"),
        ),
        other => other,
    }
}

/// `true` when the pending snapshot batch must be written before a row of `row_bytes` joins it,
/// so the batch stays within `batch_budget` and a large row is written on its own.
fn snapshot_row_needs_preflush(
    batch_len: usize,
    batch_bytes: usize,
    row_bytes: usize,
    batch_budget: usize,
) -> bool {
    batch_len > 0 && batch_bytes.saturating_add(row_bytes) > batch_budget
}

/// How a failed `DROP_REPLICATION_SLOT` after a halt is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotDropErrorKind {
    /// `undefined_object`: the slot is already gone.
    AlreadyDropped,
    /// `object_in_use`: a closing walsender still holds the slot; retry.
    InUse,
    Other,
}

/// Classify a formatted PostgreSQL error by its SQLSTATE (`[42704]`, `[55006]`), which does not
/// depend on the server's `lc_messages`. The English message text is a fallback for errors that
/// carry no code.
fn classify_slot_drop_error(msg: &str) -> SlotDropErrorKind {
    if msg.contains("[42704]") {
        SlotDropErrorKind::AlreadyDropped
    } else if msg.contains("[55006]") {
        SlotDropErrorKind::InUse
    } else if msg.contains("does not exist") {
        SlotDropErrorKind::AlreadyDropped
    } else if msg.contains("is active") {
        SlotDropErrorKind::InUse
    } else {
        SlotDropErrorKind::Other
    }
}

/// Error of a failed re-snapshot after a column type change. A row the re-snapshot could not
/// copy keeps its `PayloadTooLarge` error, so the session writes the halt marker for it instead
/// of re-copying on every restart; any other error becomes the re-bootstrap error from
/// `describe`.
fn map_type_change_resnapshot_error(
    err: DbError,
    describe: impl FnOnce(DbError) -> String,
) -> DbError {
    match err {
        DbError::PayloadTooLarge(_) => err,
        other => DbError::InvalidArgument(describe(other)),
    }
}

/// `64 MiB` for whole MiB values, otherwise the byte count.
fn format_copy_row_limit(bytes: usize) -> String {
    const MIB: usize = 1024 * 1024;
    if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Local halt marker path: the checkpoint path with `.halt` appended.
pub fn pg_copy_halt_marker_path(checkpoint_path: &Path) -> PathBuf {
    let mut raw = checkpoint_path.as_os_str().to_owned();
    raw.push(".halt");
    PathBuf::from(raw)
}

/// Object Store key of the halt marker: the checkpoint key with `.halt` appended.
pub fn pg_copy_halt_marker_key(checkpoint_key: &str) -> String {
    format!("{checkpoint_key}.halt")
}

/// A row the mirror could not copy (for example one over the COPY row limit). No retry can fix
/// it, so the mirror records it in a sealed marker next to the checkpoint and refuses to start
/// until an operator passes `--clear-halt`. Without the marker, every supervisor restart would
/// reset the half-finished copy (truncate the targets and copy every table again) and stop at the
/// same row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgCopyHalt {
    /// Source table as `schema.table`.
    pub table: String,
    /// The error that stopped the copy, with credentials redacted.
    pub message: String,
    /// Replication slot of the mirror that stopped.
    pub slot_name: String,
    /// `true` when the stop happened before the initial snapshot completed.
    pub during_initial_copy: bool,
    /// `true` once the slot was dropped so it no longer retains WAL on the primary.
    pub slot_dropped: bool,
    /// Unix milliseconds when the marker was written.
    pub halted_at_ms: i64,
}

impl PgCopyHalt {
    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert("table".into(), JsonValue::String(self.table.clone()));
        m.insert("message".into(), JsonValue::String(self.message.clone()));
        m.insert("slot_name".into(), JsonValue::String(self.slot_name.clone()));
        m.insert(
            "during_initial_copy".into(),
            JsonValue::Bool(self.during_initial_copy),
        );
        m.insert("slot_dropped".into(), JsonValue::Bool(self.slot_dropped));
        m.insert("halted_at_ms".into(), JsonValue::Int(self.halted_at_ms));
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| DbError::Corruption("non-UTF-8 PG CDC halt marker JSON".into()))?;
        let v = json::parse(text)?;
        let s = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let b = |k: &str| v.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
        Ok(Self {
            table: s("table"),
            message: s("message"),
            slot_name: s("slot_name"),
            during_initial_copy: b("during_initial_copy"),
            slot_dropped: b("slot_dropped"),
            halted_at_ms: v.get("halted_at_ms").and_then(|x| x.as_i64()).unwrap_or(0),
        })
    }

    /// Write the marker atomically (`0600`, fsync, optional key ring) to `path`, then PUT the same
    /// sealed bytes to `remote` when given.
    pub fn save(
        &self,
        path: &Path,
        key_ring: Option<&KeyRing>,
        remote: Option<&(Arc<dyn ObjectStore>, String)>,
    ) -> Result<()> {
        save_sealed_envelope(
            path,
            PG_CDC_HALT_MAGIC,
            PG_CDC_HALT_AAD,
            &self.to_json_bytes(),
            key_ring,
            false,
        )?;
        if let Some((store, key)) = remote {
            let sealed = std::fs::read(path)?;
            store.put(key, &sealed)?;
        }
        Ok(())
    }

    /// The sealed bytes [`PgCopyHalt::save`] writes, built in memory (for an Object Store copy
    /// when the local file cannot be written).
    pub fn encode_sealed(&self, key_ring: Option<&KeyRing>) -> Result<Vec<u8>> {
        crate::streaming::encode_sealed_envelope(
            PG_CDC_HALT_MAGIC,
            PG_CDC_HALT_AAD,
            &self.to_json_bytes(),
            key_ring,
            false,
        )
    }

    /// Read the local marker, or the Object Store copy when there is no local file. Only a
    /// missing file or object means "no marker"; any other read error is returned.
    pub fn load(
        path: &Path,
        key_ring: Option<&KeyRing>,
        remote: Option<&(Arc<dyn ObjectStore>, String)>,
    ) -> Result<Option<Self>> {
        if path.try_exists()? {
            let payload = load_sealed_envelope(
                path,
                PG_CDC_HALT_MAGIC,
                PG_CDC_HALT_AAD,
                key_ring,
                MAX_STREAMING_STATE_FILE_BYTES,
            )?;
            return Ok(Some(Self::from_json_bytes(&payload)?));
        }
        if let Some((store, key)) = remote {
            let raw = match store.get(key) {
                Ok(raw) => raw,
                Err(DbError::NotFound(_)) => return Ok(None),
                Err(e) => return Err(e),
            };
            if raw.len() > MAX_STREAMING_STATE_FILE_BYTES {
                return Err(DbError::Corruption(format!(
                    "remote halt marker '{key}' ({} bytes) exceeds max allowed {} bytes",
                    raw.len(),
                    MAX_STREAMING_STATE_FILE_BYTES
                )));
            }
            let payload = crate::streaming::decode_sealed_envelope(
                &raw,
                PG_CDC_HALT_MAGIC,
                PG_CDC_HALT_AAD,
                key_ring,
            )?;
            return Ok(Some(Self::from_json_bytes(&payload)?));
        }
        Ok(None)
    }

    /// The error a start returns while this marker exists.
    fn refusal(&self, marker: &str) -> DbError {
        let slot_note = if self.slot_dropped {
            format!(
                " Replication slot '{}' was dropped, so the next run copies every table again.",
                self.slot_name
            )
        } else if self.during_initial_copy {
            format!(
                " Replication slot '{}' may still exist and retain WAL on the primary.",
                self.slot_name
            )
        } else {
            format!(
                " Replication slot '{}' is kept and retains WAL on the primary until the mirror resumes.",
                self.slot_name
            )
        };
        DbError::InvalidArgument(format!(
            "pg-mirror stopped earlier on PostgreSQL table '{}': {}. Halt marker '{marker}' blocks restarts so the mirror does not truncate and copy its tables again.{slot_note} Fix or delete the row, leave the table out of --tables, or raise --max-copy-row-mb, then run once with --clear-halt. A raised limit alone does not clear the marker.",
            self.table, self.message
        ))
    }
}

/// The WARN line printed after a halt during the initial copy dropped the replication slot.
fn halt_slot_dropped_warning(slot_name: &str) -> String {
    format!(
        "[WARN] pg-mirror: dropped replication slot '{slot_name}' after the halt during the initial copy; it no longer retains WAL on the primary, and the next run after --clear-halt copies every table again"
    )
}

/// The WARN line printed after a halt during the initial copy truncated the started destinations.
fn halt_truncated_targets_warning(targets: &BTreeSet<String>) -> String {
    let names: Vec<String> = targets.iter().map(|t| format!("'{t}'")).collect();
    format!(
        "[WARN] pg-mirror: truncated {} partly copied target table(s) after the halt: {}",
        targets.len(),
        names.join(", ")
    )
}

/// Turn a full-volume or exhausted-quota I/O error from a spill or checkpoint write into
/// [`DbError::StorageFull`] naming the path, the bytes being written and the remedies. Any other
/// error is returned unchanged.
fn pg_cdc_storage_full_error(what: &str, path: &Path, bytes: Option<u64>, err: DbError) -> DbError {
    match err {
        DbError::Io(ref io_err) if crate::error::is_storage_full_io(io_err) => {
            let bytes_part = bytes
                .map(|b| format!(" after {b} bytes"))
                .unwrap_or_default();
            DbError::StorageFull(format!(
                "PostgreSQL mirror {what} write to '{}' failed{bytes_part}: {io_err}. Free space on that volume, raise --tx-spill-threshold-mb to keep more of each transaction in memory, lower --max-tx-spill-mb so the per-transaction ceiling stops a transaction before the volume fills, or move --checkpoint to a larger volume; the mirror stops instead of reconnecting because the same write would fail again",
                path.display()
            ))
        }
        other => other,
    }
}

fn is_fatal_cdc_error(e: &DbError) -> bool {
    match e {
        DbError::PermissionDenied(_)
        | DbError::InvalidArgument(_)
        | DbError::PayloadTooLarge(_)
        | DbError::StorageFull(_) => true,
        // A full volume or an exhausted quota fails the same write again on reconnect.
        DbError::Io(io_err) => crate::error::is_storage_full_io(io_err),
        DbError::Corruption(msg) => {
            // Transient per-session spill file CRC/truncation errors and unknown relation OIDs on
            // a dropped stream recover cleanly on reconnect/replay. Permanent checkpoint/slot/2PC/
            // schema/COPY/TOAST errors fail fast.
            !(msg.contains("PG CDC spill") || msg.contains("unknown relation OID"))
        }
        _ => false,
    }
}

fn is_covered_by_backfill_snapshot(
    ck: &PgMirrorCheckpoint,
    full_key: &str,
    top_xid: u32,
    _wal_start: u64,
) -> bool {
    let Some(snap) = ck.backfill_snapshots.get(full_key) else {
        return false;
    };
    snap.sees_xid(top_xid)
}

/// `TRA-248`/`TRA-252`: after a truncate-and-recopy of source `full_key` into `target_table`
/// (re-added table or non-coercible retype), drop the ops that in-flight transactions buffered for
/// that table BEFORE the re-copy whenever the copy's MVCC snapshot already sees the transaction.
/// Otherwise those pre-copy ops (for example a same-transaction UPDATE decoded before the
/// `ALTER COLUMN TYPE`, or a prepared transaction committed before the copy) would be applied at
/// their commit LSN, above the copy's version, and revert copied rows. Transactions the snapshot
/// does not see keep their ops (the copy does not contain their effects).
///
/// Shared destinations are skipped: the copy only covers `full_key`, and a re-copy into a shared
/// destination is refused unless the source is new (`TRA-154`), so no in-flight ops for it exist.
///
/// When a covered transaction has spilled ops for `target_table` to disk they cannot be removed in
/// place; return a retryable error so the session reconnects and re-decodes the transaction from
/// the checkpoint, where the persisted backfill snapshot filters those ops at decode time.
fn drop_inflight_ops_covered_by_recopy(
    ck: &PgMirrorCheckpoint,
    full_key: &str,
    target_table: &str,
    cur_tx: &mut InFlightTx,
    streaming_txs: &mut HashMap<u32, InFlightTx>,
    prepared_txs: &mut HashMap<String, InFlightTx>,
) -> Result<()> {
    if ck
        .tables
        .iter()
        .any(|(k, m)| k.as_str() != full_key && m.target_table == target_table)
    {
        return Ok(());
    }
    let Some(snap) = ck.backfill_snapshots.get(full_key) else {
        return Ok(());
    };
    let mut blocked_xid: Option<u32> = None;
    let mut visit = |tx: &mut InFlightTx| {
        if snap.sees_xid(tx.xid) && !tx.drop_ops_for_target(target_table) && blocked_xid.is_none()
        {
            blocked_xid = Some(tx.xid);
        }
    };
    if cur_tx.active {
        visit(cur_tx);
    }
    for tx in streaming_txs.values_mut() {
        visit(tx);
    }
    for tx in prepared_txs.values_mut() {
        visit(tx);
    }
    if let Some(xid) = blocked_xid {
        return Err(DbError::Storage(format!(
            "re-copy of PostgreSQL table '{full_key}' completed, but in-flight transaction xid {xid} spilled ops for destination '{target_table}' to disk before the re-copy and they cannot be filtered in place; reconnecting to re-decode it from the checkpoint"
        )));
    }
    Ok(())
}

fn extract_pk_values(
    rel: &PgRelation,
    pk_cols: &[String],
    tuple: &[PgTupleCol],
) -> Result<Vec<(String, JsonValue)>> {
    if pk_cols.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "PostgreSQL relation '{}.{}' has no PRIMARY KEY or unique REPLICA IDENTITY columns",
            rel.namespace, rel.name
        )));
    }
    if tuple.len() != rel.columns.len() {
        return Err(DbError::InvalidArgument(format!(
            "pgoutput tuple length {} does not match relation '{}.{}' column count {}",
            tuple.len(),
            rel.namespace,
            rel.name,
            rel.columns.len()
        )));
    }
    let mut out = Vec::with_capacity(pk_cols.len());
    for pk in pk_cols {
        let Some((idx, col)) = rel
            .columns
            .iter()
            .enumerate()
            .find(|(_, c)| c.name == *pk)
        else {
            return Err(DbError::InvalidArgument(format!(
                "primary key column '{pk}' missing in pgoutput relation '{}.{}'",
                rel.namespace, rel.name
            )));
        };
        match &tuple[idx] {
            PgTupleCol::Text(s) => {
                out.push((col.name.clone(), pg_text_value_to_json(col.type_oid, s)));
            }
            PgTupleCol::Null => {
                return Err(DbError::InvalidArgument(format!(
                    "primary key column '{pk}' is NULL in pgoutput tuple for '{}.{}'",
                    rel.namespace, rel.name
                )));
            }
            PgTupleCol::UnchangedToast => {
                return Err(DbError::InvalidArgument(format!(
                    "primary key column '{pk}' arrived as unchanged TOAST in pgoutput tuple for '{}.{}'",
                    rel.namespace, rel.name
                )));
            }
        }
    }
    Ok(out)
}

fn pk_canonical_key(pk_values: &[(String, JsonValue)]) -> String {
    let arr: Vec<JsonValue> = pk_values.iter().map(|(_, v)| v.clone()).collect();
    JsonValue::Array(arr).to_canonical_string()
}

/// Coalesce duplicate `(target_table, pk_values)` DML ops within each non-`TRUNCATE` segment
/// of a single committed PostgreSQL transaction, keeping strictly the final operation per PK.
fn coalesce_tx_ops_by_pk(ops: Vec<BufferedTxOp>) -> Vec<BufferedTxOp> {
    if ops.len() <= 1 {
        return ops;
    }
    let mut result: Vec<BufferedTxOp> = Vec::with_capacity(ops.len());
    let mut seg_ops: Vec<Option<BufferedTxOp>> = Vec::new();
    let mut seg_index: HashMap<(String, String), usize> = HashMap::new();

    let flush_segment = |seg_ops: &mut Vec<Option<BufferedTxOp>>,
                         seg_index: &mut HashMap<(String, String), usize>,
                         result: &mut Vec<BufferedTxOp>| {
        for op in seg_ops.drain(..).flatten() {
            result.push(op);
        }
        seg_index.clear();
    };

    for op in ops {
        match &op {
            BufferedTxOp::Truncate { .. } => {
                flush_segment(&mut seg_ops, &mut seg_index, &mut result);
                result.push(op);
            }
            BufferedTxOp::Upsert {
                target_table,
                pk_values,
                ..
            }
            | BufferedTxOp::Delete {
                target_table,
                pk_values,
                ..
            } => {
                let key = (target_table.clone(), pk_canonical_key(pk_values));
                let idx = seg_ops.len();
                if let Some(prev_idx) = seg_index.insert(key, idx) {
                    seg_ops[prev_idx] = None;
                }
                seg_ops.push(Some(op));
            }
        }
    }
    flush_segment(&mut seg_ops, &mut seg_index, &mut result);
    result
}

fn pk_changed(
    rel: &PgRelation,
    pk_cols: &[String],
    old_tuple: &[PgTupleCol],
    new_tuple: &[PgTupleCol],
) -> bool {
    if old_tuple.len() != rel.columns.len() || new_tuple.len() != rel.columns.len() {
        return false;
    }
    for (idx, col) in rel.columns.iter().enumerate() {
        if pk_cols.contains(&col.name) && old_tuple[idx] != new_tuple[idx] {
            return true;
        }
    }
    false
}

fn build_create_mirror_table_ddl(
    target_table: &str,
    columns: &[(String, u32, bool)],
    pk_columns: &[String],
    compat: PgCdcCompatColumns,
) -> Result<String> {
    validate_pg_ident(target_table, "target_table")?;
    let mut col_defs = Vec::with_capacity(columns.len() + 3);
    let mut seen = BTreeSet::new();
    for (name, oid, nullable) in columns {
        validate_pg_ident(name, "column")?;
        let is_pk = pk_columns.contains(name);
        let tdb_ty = pg_oid_to_trajectdb_type(*oid, *nullable && !is_pk);
        col_defs.push(format!("`{name}` {tdb_ty}"));
        seen.insert(name.clone());
    }
    let ver_col = compat.version_col();
    let del_col = compat.is_deleted_col();
    let sync_col = compat.synced_at_col();
    if !seen.contains(ver_col) {
        col_defs.push(format!("`{ver_col}` Int64 DEFAULT 0"));
    }
    if !seen.contains(del_col) {
        col_defs.push(format!("`{del_col}` Int64 DEFAULT 0"));
    }
    if !seen.contains(sync_col) {
        col_defs.push(format!("`{sync_col}` String DEFAULT ''"));
    }
    let order_cols: Vec<String> = pk_columns.iter().map(|c| format!("`{c}`")).collect();
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS `{target_table}` ({}) ENGINE = ReplacingMergeTree(`{ver_col}`, `{del_col}`) ORDER BY ({})",
        col_defs.join(", "),
        order_cols.join(", ")
    ))
}

fn parse_identify_system(results: &[PgQueryResult]) -> Result<(String, u32, u64)> {
    let row = results
        .first()
        .and_then(|r| r.rows.first())
        .ok_or_else(|| DbError::Storage("IDENTIFY_SYSTEM returned no rows".into()))?;
    let sys_id = row
        .first()
        .and_then(|x| x.as_deref())
        .unwrap_or_default()
        .to_string();
    let timeline: u32 = row
        .get(1)
        .and_then(|x| x.as_deref())
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let xlogpos = row
        .get(2)
        .and_then(|x| x.as_deref())
        .map(parse_pg_lsn)
        .transpose()?
        .unwrap_or(0);
    Ok((sys_id, timeline, xlogpos))
}

fn parse_create_slot(results: &[PgQueryResult]) -> Result<(u64, String)> {
    let row = results
        .first()
        .and_then(|r| r.rows.first())
        .ok_or_else(|| DbError::Storage("CREATE_REPLICATION_SLOT returned no rows".into()))?;
    let consistent_lsn = row
        .get(1)
        .and_then(|x| x.as_deref())
        .ok_or_else(|| DbError::Storage("CREATE_REPLICATION_SLOT missing consistent_point".into()))
        .and_then(parse_pg_lsn)?;
    let snapshot_name = row
        .get(2)
        .and_then(|x| x.as_deref())
        .ok_or_else(|| DbError::Storage("CREATE_REPLICATION_SLOT missing snapshot_name".into()))?
        .to_string();
    Ok((consistent_lsn, snapshot_name))
}

// ============================================================================
// Lightweight HTTP Status / Prometheus `/metrics` / `/readyz` Server
// ============================================================================

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Spawn a lightweight bounded-concurrency status & Prometheus metrics endpoint for `trajectdb pg-mirror`.
pub fn spawn_pg_mirror_metrics_server(
    bind_addr: &str,
    slot_name: String,
    publication_name: String,
    metrics: Arc<PgMirrorMetrics>,
    shutdown: Arc<AtomicBool>,
) -> Result<(String, std::thread::JoinHandle<()>)> {
    let listener = std::net::TcpListener::bind(bind_addr).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("cannot bind --metrics-bind {bind_addr} for pg-mirror: {e}"),
        )
    })?;
    let local_addr = listener.local_addr()?.to_string();
    listener.set_nonblocking(true)?;
    let active_conns = Arc::new(AtomicUsize::new(0));
    let handle = std::thread::spawn(move || {
        while !shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_METRICS_CONNS {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    let guard = ActiveConnGuard(Arc::clone(&active_conns));
                    let slot = slot_name.clone();
                    let pub_name = publication_name.clone();
                    let m = Arc::clone(&metrics);
                    let _ = std::thread::spawn(move || {
                        let _guard = guard;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 2048];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let raw_path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let path = raw_path.split('?').next().unwrap_or(raw_path);
                        let (status, ctype, body) = match path {
                            "/metrics" => (
                                "200 OK",
                                "text/plain; version=0.0.4",
                                m.render_prometheus(&slot),
                            ),
                            "/readyz" => {
                                if m.ready.load(Ordering::Acquire) {
                                    (
                                        "200 OK",
                                        "application/json",
                                        m.to_status_json(&slot, &pub_name),
                                    )
                                } else {
                                    (
                                        "503 Service Unavailable",
                                        "application/json",
                                        m.to_status_json(&slot, &pub_name),
                                    )
                                }
                            }
                            "/health" | "/healthz" | "/status" | "/" => (
                                "200 OK",
                                "application/json",
                                m.to_status_json(&slot, &pub_name),
                            ),
                            _ => (
                                "404 Not Found",
                                "application/json",
                                r#"{"error":"not_found"}"#.to_string(),
                            ),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    });
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
    });
    Ok((local_addr, handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_copy_halt_slot_drop_and_truncate_warnings_name_slot_and_targets() {
        let drop_line = halt_slot_dropped_warning("slot_halt");
        assert!(drop_line.starts_with("[WARN] pg-mirror:"), "{drop_line}");
        assert!(drop_line.contains("'slot_halt'"), "{drop_line}");
        assert!(drop_line.contains("dropped replication slot"), "{drop_line}");

        let targets: BTreeSet<String> = ["orders".to_string(), "pg_items".to_string()].into();
        let truncate_line = halt_truncated_targets_warning(&targets);
        assert!(truncate_line.starts_with("[WARN] pg-mirror:"), "{truncate_line}");
        assert!(truncate_line.contains("truncated 2 "), "{truncate_line}");
        assert!(truncate_line.contains("'orders', 'pg_items'"), "{truncate_line}");
    }

    #[test]
    fn test_pg_cdc_reserved_metadata_columns_are_rejected_per_mode() {
        let native_columns = ["id", "is_deleted"];
        let err = validate_pg_cdc_metadata_names(
            "public",
            "events",
            native_columns,
            PgCdcCompatColumns::Native,
        )
        .expect_err("native metadata column must be rejected before snapshot writes");
        assert!(matches!(err, DbError::InvalidArgument(_)));
        assert!(err.to_string().contains("public.events"));
        assert!(err.to_string().contains("is_deleted"));

        let peerdb_columns = ["id", "_peerdb_is_deleted"];
        let err = validate_pg_cdc_metadata_names(
            "public",
            "events",
            peerdb_columns,
            PgCdcCompatColumns::PeerDb,
        )
        .expect_err("PeerDB metadata column must be rejected before snapshot writes");
        assert!(err.to_string().contains("_peerdb_is_deleted"));

        assert!(validate_pg_cdc_metadata_names(
            "public",
            "events",
            native_columns,
            PgCdcCompatColumns::PeerDb,
        )
        .is_ok());
        assert!(validate_pg_cdc_metadata_names(
            "public",
            "events",
            peerdb_columns,
            PgCdcCompatColumns::Native,
        )
        .is_ok());

        // Generated PostgreSQL attributes are source columns too: the catalog query must pass
        // their names through the same reservation check as ordinary attributes.
        let generated_peerdb_columns = ["id", "_peerdb_version"];
        let err = validate_pg_cdc_metadata_names(
            "public",
            "generated_events",
            generated_peerdb_columns,
            PgCdcCompatColumns::PeerDb,
        )
        .expect_err("generated PeerDB metadata column must be rejected before snapshot writes");
        assert!(err.to_string().contains("_peerdb_version"));
    }

    #[test]
    fn test_pg_cdc_relation_reserved_column_stops_before_sink_writes() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_relation_reserved_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sink = Arc::new(DdlRecordingSink::default());
        let cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_reserved",
            "pub_reserved",
            dir.join("ck.pgcd"),
        );
        let runner = PgMirrorRunner::new(cfg, sink.clone()).unwrap();
        let rel = PgRelation {
            rel_id: 11,
            namespace: "public".into(),
            name: "events".into(),
            replica_identity: b'd',
            columns: vec![
                PgRelationColumn {
                    is_key: true,
                    name: "id".into(),
                    type_oid: 20,
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: false,
                    name: "_peerdb_version".into(),
                    type_oid: 20,
                    type_mod: -1,
                },
            ],
        };
        let err = runner
            .ensure_relation_schema(&rel, &mut PgMirrorCheckpoint::default())
            .expect_err("a reserved source column must stop Relation handling");
        assert!(matches!(err, DbError::InvalidArgument(_)), "got {err:?}");
        assert!(err.to_string().contains("public.events"));
        assert!(err.to_string().contains("_peerdb_version"));
        assert!(sink.ddl.lock().unwrap().is_empty(), "no destination DDL before rejection");
        assert!(sink.rows.lock().unwrap().is_empty(), "no source row before rejection");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pg_cdc_covered_relation_reserved_layout_is_marked_and_refused_on_use() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_covered_relation_reserved_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sink = Arc::new(DdlRecordingSink::default());
        let cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_covered_reserved",
            "pub_covered_reserved",
            dir.join("ck.pgcd"),
        );
        let runner = PgMirrorRunner::new(cfg, sink.clone()).unwrap();
        let rel = PgRelation {
            rel_id: 12,
            namespace: "public".into(),
            name: "covered_events".into(),
            replica_identity: b'd',
            columns: vec![
                PgRelationColumn {
                    is_key: true,
                    name: "id".into(),
                    type_oid: 20,
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: false,
                    name: "_peerdb_is_deleted".into(),
                    type_oid: 20,
                    type_mod: -1,
                },
            ],
        };
        let mut relations = HashMap::new();
        let mut reserved_layouts = HashSet::new();
        // A published table that is not mirrored keeps its source column names: its changes
        // are skipped, so its Relation is cached unmarked.
        runner.cache_relation(&mut relations, &mut reserved_layouts, rel.clone(), false);
        assert!(relations.contains_key(&12));
        assert!(reserved_layouts.is_empty());

        // A covered transaction skips ensure_relation_schema and may carry a historic layout
        // that the copy supersedes, so caching it must not stop the mirror. The layout is
        // marked, and a later uncovered change that would decode rows with it is refused.
        runner.cache_relation(&mut relations, &mut reserved_layouts, rel.clone(), true);
        assert!(relations.contains_key(&12));
        assert!(reserved_layouts.contains(&12));
        let err = runner
            .check_cached_relation_layout(&relations[&12])
            .expect_err("a change using a reserved layout must be refused");
        assert!(matches!(err, DbError::InvalidArgument(_)), "got {err:?}");
        assert!(err.to_string().contains("public.covered_events"));
        assert!(err.to_string().contains("_peerdb_is_deleted"));

        // A later Relation for the same table without the reserved name clears the mark.
        let mut renamed = rel;
        renamed.columns[1].name = "source_is_deleted".into();
        runner.cache_relation(&mut relations, &mut reserved_layouts, renamed, true);
        assert!(reserved_layouts.is_empty(), "a clean layout must clear the mark");
        runner
            .check_cached_relation_layout(&relations[&12])
            .expect("a clean layout is accepted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pg_cdc_replication_loop_refuses_uncovered_dml_after_covered_reserved_relation() {
        use std::net::{TcpListener, TcpStream};
        use std::sync::mpsc;

        fn push_xlog_frame(wire: &mut Vec<u8>, wal_start: u64, wal_end: u64, payload: &[u8]) {
            wire.push(b'd');
            wire.extend_from_slice(&((25 + payload.len() + 4) as u32).to_be_bytes());
            wire.push(b'w');
            wire.extend_from_slice(&wal_start.to_be_bytes());
            wire.extend_from_slice(&wal_end.to_be_bytes());
            wire.extend_from_slice(&0i64.to_be_bytes());
            wire.extend_from_slice(payload);
        }

        fn encode_begin(final_lsn: u64, xid: u32) -> Vec<u8> {
            let mut out = vec![b'B'];
            out.extend_from_slice(&final_lsn.to_be_bytes());
            out.extend_from_slice(&0i64.to_be_bytes());
            out.extend_from_slice(&xid.to_be_bytes());
            out
        }

        fn encode_commit(end_lsn: u64) -> Vec<u8> {
            let mut out = vec![b'C', 0u8];
            out.extend_from_slice(&end_lsn.to_be_bytes());
            out.extend_from_slice(&end_lsn.to_be_bytes());
            out.extend_from_slice(&0i64.to_be_bytes());
            out
        }

        fn encode_relation(
            rel_id: u32,
            namespace: &str,
            name: &str,
            cols: &[(bool, &str, u32)],
        ) -> Vec<u8> {
            let mut out = vec![b'R'];
            out.extend_from_slice(&rel_id.to_be_bytes());
            out.extend_from_slice(namespace.as_bytes());
            out.push(0);
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            out.push(b'd');
            out.extend_from_slice(&(cols.len() as u16).to_be_bytes());
            for &(is_key, col_name, type_oid) in cols {
                out.push(u8::from(is_key));
                out.extend_from_slice(col_name.as_bytes());
                out.push(0);
                out.extend_from_slice(&type_oid.to_be_bytes());
                out.extend_from_slice(&(-1i32).to_be_bytes());
            }
            out
        }

        fn push_tuple(out: &mut Vec<u8>, vals: &[&str]) {
            out.extend_from_slice(&(vals.len() as u16).to_be_bytes());
            for val in vals {
                out.push(b't');
                out.extend_from_slice(&(val.len() as i32).to_be_bytes());
                out.extend_from_slice(val.as_bytes());
            }
        }

        fn encode_insert(rel_id: u32, vals: &[&str]) -> Vec<u8> {
            let mut out = vec![b'I'];
            out.extend_from_slice(&rel_id.to_be_bytes());
            out.push(b'N');
            push_tuple(&mut out, vals);
            out
        }

        fn encode_update(rel_id: u32, vals: &[&str]) -> Vec<u8> {
            let mut out = vec![b'U'];
            out.extend_from_slice(&rel_id.to_be_bytes());
            out.push(b'N');
            push_tuple(&mut out, vals);
            out
        }

        fn encode_delete(rel_id: u32, vals: &[&str]) -> Vec<u8> {
            let mut out = vec![b'D'];
            out.extend_from_slice(&rel_id.to_be_bytes());
            out.push(b'K');
            push_tuple(&mut out, vals);
            out
        }

        fn make_loop_checkpoint() -> PgMirrorCheckpoint {
            let mut ck = PgMirrorCheckpoint {
                slot_name: "slot_loop_reserved".into(),
                publication_name: "pub_loop_reserved".into(),
                confirmed_flush_lsn: 100,
                applied_end_lsn: 100,
                snapshot_complete: true,
                ..PgMirrorCheckpoint::default()
            };
            ck.tables.insert(
                "public.covered_events".into(),
                PgMirroredTableMeta {
                    schema: "public".into(),
                    pg_table: "covered_events".into(),
                    target_table: "covered_events".into(),
                    pk_columns: vec!["id".into()],
                    columns: vec![
                        ("id".into(), 20, false),
                        ("source_is_deleted".into(), 20, true),
                    ],
                    snapshot_completed: true,
                    snapshot_rows: 1,
                },
            );
            // Snapshot covers xid 100 (`xmin == 101`, `xmax == 101`) and does not cover xid 101.
            ck.backfill_snapshots.insert(
                "public.covered_events".into(),
                PgBackfillSnapshot {
                    xmin: 101,
                    xmax: 101,
                    xip: Vec::new(),
                    wal_lsn: 500,
                },
            );
            ck
        }

        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_loop_covered_reserved_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let reserved_rel = encode_relation(
            12,
            "public",
            "covered_events",
            &[(true, "id", 20), (false, "_peerdb_is_deleted", 20)],
        );
        let clean_rel = encode_relation(
            12,
            "public",
            "covered_events",
            &[(true, "id", 20), (false, "source_is_deleted", 20)],
        );

        // 1. Covered tx 100 caches a reserved-name Relation and its covered DML is skipped.
        //    Then uncovered tx 101 sends INSERT, UPDATE, or DELETE without a new Relation:
        //    run_replication_loop must refuse every uncovered DML arm before writing to the sink.
        for (label, uncovered_dml) in [
            ("INSERT", encode_insert(12, &["2", "1"])),
            ("UPDATE", encode_update(12, &["2", "1"])),
            ("DELETE", encode_delete(12, &["2", "1"])),
        ] {
            let sink = Arc::new(DdlRecordingSink::default());
            let mut cfg = PgMirrorConfig::new(
                "127.0.0.1",
                5432,
                "postgres",
                "u",
                "p",
                "slot_loop_reserved",
                "pub_loop_reserved",
                dir.join(format!("ck_{label}.pgcd")),
            );
            cfg.flush_max_rows = 1;
            cfg.flush_interval = Duration::from_secs(60);
            let runner = PgMirrorRunner::new(cfg, sink.clone()).unwrap();
            let mut ck = make_loop_checkpoint();
            let shutdown = AtomicBool::new(false);

            let mut wire = Vec::new();
            // Covered transaction (xid 100): reserved-name Relation + covered Insert + Commit.
            push_xlog_frame(&mut wire, 150, 200, &encode_begin(200, 100));
            push_xlog_frame(&mut wire, 160, 200, &reserved_rel);
            push_xlog_frame(&mut wire, 170, 200, &encode_insert(12, &["1", "0"]));
            push_xlog_frame(&mut wire, 200, 200, &encode_commit(200));
            // Uncovered transaction (xid 101): DML reuses cached reserved-name Relation 12.
            push_xlog_frame(&mut wire, 250, 300, &encode_begin(300, 101));
            push_xlog_frame(&mut wire, 260, 300, &uncovered_dml);
            push_xlog_frame(&mut wire, 300, 300, &encode_commit(300));

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (done_tx, done_rx) = mpsc::channel::<()>();
            let srv = std::thread::spawn(move || {
                let (mut server_tcp, _) = listener.accept().unwrap();
                server_tcp.write_all(&wire).unwrap();
                server_tcp.flush().unwrap();
                let _ = done_rx.recv_timeout(Duration::from_secs(5));
            });

            let client_tcp = TcpStream::connect(addr).unwrap();
            let mut repl_conn = PgWireClient {
                stream: Some(MaybeTlsStream::Plain(client_tcp)),
                timeout: Duration::from_secs(5),
                cur_read_timeout: None,
                read_buf: vec![0u8; 64 * 1024],
                read_pos: 0,
                read_end: 0,
                backend_key: None,
                server_version_num: 170_000,
                copy_out_aborted: false,
                max_message_bytes: MAX_PG_WIRE_FRAME_BYTES,
                max_copy_row_bytes: MAX_PG_COPY_LINE_BYTES,
            };
            let lag_tracker = StreamingLagTracker::new(ck.confirmed_flush_lsn, ck.confirmed_flush_lsn);

            let err = runner
                .run_replication_loop(&mut repl_conn, &mut ck, &lag_tracker, &shutdown)
                .expect_err("uncovered DML using a covered reserved-name Relation must fail");
            let _ = done_tx.send(());
            srv.join().unwrap();

            assert!(
                matches!(err, DbError::InvalidArgument(_)),
                "{label}: expected InvalidArgument, got {err:?}"
            );
            assert!(
                err.to_string().contains("public.covered_events"),
                "{label}: error must name table, got {err}"
            );
            assert!(
                err.to_string().contains("_peerdb_is_deleted"),
                "{label}: error must name reserved column, got {err}"
            );
            assert!(
                sink.ddl.lock().unwrap().is_empty(),
                "{label}: no destination DDL before rejection"
            );
            assert!(
                sink.rows.lock().unwrap().is_empty(),
                "{label}: no rows must be written before rejection"
            );
            assert!(
                ck.confirmed_flush_lsn < 300,
                "{label}: checkpoint must not advance past the refused transaction"
            );
        }

        // 2. When a clean Relation supersedes the covered reserved-name Relation before uncovered
        //    DML, run_replication_loop skips the covered DML and applies the uncovered DML.
        let sink = Arc::new(DdlRecordingSink::default());
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_loop_reserved",
            "pub_loop_reserved",
            dir.join("ck_clean_replacement.pgcd"),
        );
        cfg.flush_max_rows = 1;
        cfg.flush_interval = Duration::from_secs(60);
        let runner = PgMirrorRunner::new(cfg, sink.clone()).unwrap();
        let mut ck = make_loop_checkpoint();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown);

        let mut wire = Vec::new();
        // Covered transaction (xid 100): historic reserved-name Relation + covered Insert + Commit.
        push_xlog_frame(&mut wire, 150, 200, &encode_begin(200, 100));
        push_xlog_frame(&mut wire, 160, 200, &reserved_rel);
        push_xlog_frame(&mut wire, 170, 200, &encode_insert(12, &["1", "0"]));
        push_xlog_frame(&mut wire, 200, 200, &encode_commit(200));
        // Uncovered transaction (xid 101): clean Relation clears the reserved mark, then Insert.
        push_xlog_frame(&mut wire, 250, 300, &encode_begin(300, 101));
        push_xlog_frame(&mut wire, 255, 300, &clean_rel);
        push_xlog_frame(&mut wire, 260, 300, &encode_insert(12, &["2", "7"]));
        push_xlog_frame(&mut wire, 300, 300, &encode_commit(300));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut server_tcp, _) = listener.accept().unwrap();
            server_tcp
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            server_tcp.write_all(&wire).unwrap();
            server_tcp.flush().unwrap();
            // Wait for the client's StandbyStatusUpdate acknowledging flush_lsn >= 300.
            loop {
                let mut status_frame = [0u8; 39];
                server_tcp.read_exact(&mut status_frame).unwrap();
                assert_eq!(status_frame[0], b'd');
                assert_eq!(status_frame[5], b'r');
                let flush_lsn = u64::from_be_bytes(status_frame[14..22].try_into().unwrap());
                if flush_lsn >= 300 {
                    break;
                }
            }
            shutdown_srv.store(true, Ordering::Release);
            let _ = server_tcp.write_all(&[b'c', 0, 0, 0, 4]);
            let _ = server_tcp.flush();
        });

        let client_tcp = TcpStream::connect(addr).unwrap();
        let mut repl_conn = PgWireClient {
            stream: Some(MaybeTlsStream::Plain(client_tcp)),
            timeout: Duration::from_secs(5),
            cur_read_timeout: None,
            read_buf: vec![0u8; 64 * 1024],
            read_pos: 0,
            read_end: 0,
            backend_key: None,
            server_version_num: 170_000,
            copy_out_aborted: false,
            max_message_bytes: MAX_PG_WIRE_FRAME_BYTES,
            max_copy_row_bytes: MAX_PG_COPY_LINE_BYTES,
        };
        let lag_tracker = StreamingLagTracker::new(ck.confirmed_flush_lsn, ck.confirmed_flush_lsn);

        runner
            .run_replication_loop(&mut repl_conn, &mut ck, &lag_tracker, &shutdown)
            .expect("clean Relation replacing a covered reserved-name Relation must succeed");
        srv.join().unwrap();

        assert_eq!(ck.confirmed_flush_lsn, 300);
        let written = sink.rows.lock().unwrap();
        assert_eq!(written.len(), 1, "only uncovered tx 101 must be applied");
        assert_eq!(written[0].0, "covered_events");
        assert_eq!(written[0].1.len(), 1);
        let row = &written[0].1[0];
        assert_eq!(row.get("id"), Some(&JsonValue::Int(2)));
        assert_eq!(row.get("source_is_deleted"), Some(&JsonValue::Int(7)));
        assert_eq!(row.get("_peerdb_is_deleted"), Some(&JsonValue::Int(0)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pg_cdc_catalog_queries_include_generated_attributes() {
        let preflight = pg_cdc_attribute_query("public", "events", "a.attname");
        let introspection = pg_cdc_attribute_query(
            "public",
            "events",
            "a.attname, a.atttypid::bigint, NOT a.attnotnull, a.atttypmod::bigint, a.attnum::bigint, a.attgenerated",
        );
        for query in [&preflight, &introspection] {
            assert!(query.contains("a.attnum > 0"));
            assert!(query.contains("NOT a.attisdropped"));
            assert!(
                !query.contains("a.attgenerated = ''"),
                "generated columns must remain in the catalog result"
            );
        }
        assert!(
            introspection.contains("a.attgenerated"),
            "introspection must identify generated attributes to validate publication support"
        );

        let attnums_regular = pg_cdc_live_attnums_query("public", "events", false);
        assert!(attnums_regular.contains("AND a.attgenerated = ''"));
        assert!(!attnums_regular.contains("IN ('', 's')"));

        let attnums_with_stored = pg_cdc_live_attnums_query("public", "events", true);
        assert!(attnums_with_stored.contains("AND a.attgenerated IN ('', 's')"));
        assert!(!attnums_with_stored.contains("a.attgenerated = ''"));
    }

    #[test]
    fn test_lsn_parse_format_and_monotonic_version_above_8tb() {
        let lsn = parse_pg_lsn("0/16B3748").unwrap();
        assert_eq!(lsn, 0x16B_3748);
        assert_eq!(format_pg_lsn(lsn), "0/16B3748");
        let snap_v = snapshot_cdc_version(lsn);
        let v_same = deterministic_cdc_version(lsn);
        let v_next = deterministic_cdc_version(lsn + 1);
        assert!(snap_v < v_same);
        assert!(v_same < v_next);

        // Must remain strictly monotonic far past the old 8 TiB shift cliff (e.g. 16 TiB, 1 PiB)!
        let lsn_16tb = 16u64 * 1024 * 1024 * 1024 * 1024;
        let lsn_16tb_next = lsn_16tb + 64;
        assert!(deterministic_cdc_version(lsn_16tb) < deterministic_cdc_version(lsn_16tb_next));
        assert_eq!(deterministic_cdc_version(lsn_16tb), lsn_16tb as i64);
    }

    #[test]
    fn test_heal_repair_versions_climb_within_window_then_refuse() {
        let cfl = 0x1000u64;
        let base = deterministic_cdc_version(cfl);
        assert_eq!(next_heal_repair_version(cfl, None).unwrap(), base + 1);
        // A version at or below the checkpoint position is not an earlier repair.
        assert_eq!(next_heal_repair_version(cfl, Some(base)).unwrap(), base + 1);
        assert_eq!(next_heal_repair_version(cfl, Some(base - 7)).unwrap(), base + 1);
        assert_eq!(next_heal_repair_version(cfl, Some(base + 1)).unwrap(), base + 2);
        assert_eq!(
            next_heal_repair_version(cfl, Some(base + PG_CDC_HEAL_VERSION_WINDOW - 1)).unwrap(),
            base + PG_CDC_HEAL_VERSION_WINDOW
        );
        let err = next_heal_repair_version(cfl, Some(base + PG_CDC_HEAL_VERSION_WINDOW))
            .unwrap_err();
        assert!(matches!(err, DbError::InvalidArgument(_)), "{err:?}");
        assert!(err.to_string().contains("resume the mirror"), "{err}");

        // Every repair version stays below the earliest possible end of a commit that is not yet
        // applied, and below that commit's `TRUNCATE` tombstones (its end minus one), both when
        // the position is a record boundary and when it is one byte before a held `PREPARE`.
        for (position, next_record_start) in [(base, base), (base - 1, base)] {
            let earliest_unapplied_commit_end = next_record_start + PG_WAL_RECORD_HEADER_BYTES;
            assert!(position + PG_CDC_HEAL_VERSION_WINDOW < earliest_unapplied_commit_end - 1);
        }
    }

    #[test]
    fn test_heal_record_is_keyed_by_slot_and_checkpoint_position() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_heal_record_unit_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ck_path = dir.join("slot_a.pgcd");
        let rec = heal_record_path(&ck_path);
        assert_eq!(rec, dir.join("slot_a.pgcd.heal"));
        assert!(load_heal_record(&rec, "slot_a", None, 0x1000).unwrap().is_empty());

        // Versions are kept per destination table.
        let versions: HealVersions =
            BTreeMap::from([("ledger".to_string(), 0x1003), ("orders".to_string(), 0x1001)]);
        save_heal_record(&rec, "slot_a", None, 0x1000, &versions).unwrap();
        let loaded = load_heal_record(&rec, "slot_a", None, 0x1000).unwrap();
        assert_eq!(loaded, versions);
        assert_eq!(loaded.get("ledger"), Some(&0x1003));
        assert_eq!(loaded.get("orders"), Some(&0x1001));
        assert_eq!(loaded.get("other"), None);
        // A new checkpoint position, or another slot, starts a new window.
        assert!(load_heal_record(&rec, "slot_a", None, 0x2000).unwrap().is_empty());
        assert!(load_heal_record(&rec, "slot_b", None, 0x1000).unwrap().is_empty());
        // A readable record is kept when the checkpoint advances.
        assert!(!remove_unreadable_heal_record(&rec, None).unwrap());
        assert!(rec.is_file());

        // Sealed with a key ring, the record reads back with that key ring.
        let kr = KeyRing::new(1, [0x5Au8; 32]);
        let sealed_versions: HealVersions = BTreeMap::from([("ledger".to_string(), 0x1005)]);
        save_heal_record(&rec, "slot_a", Some(&kr), 0x1000, &sealed_versions).unwrap();
        assert_eq!(
            load_heal_record(&rec, "slot_a", Some(&kr), 0x1000).unwrap(),
            sealed_versions
        );

        // The record object beside the checkpoint object holds the same content.
        let store = crate::storage::object_store::InMemoryObjectStore::new();
        let key = heal_record_object_key("pg_mirror/slot_a.pgcd");
        assert_eq!(key, "pg_mirror/slot_a.pgcd.heal");
        assert!(load_remote_heal_record(&store, &key, "slot_a", Some(&kr), 0x1000)
            .unwrap()
            .is_empty());
        save_remote_heal_record(&store, &key, "slot_a", Some(&kr), 0x1000, &sealed_versions)
            .unwrap();
        assert_eq!(
            load_remote_heal_record(&store, &key, "slot_a", Some(&kr), 0x1000).unwrap(),
            sealed_versions
        );
        assert!(load_remote_heal_record(&store, &key, "slot_a", Some(&kr), 0x2000)
            .unwrap()
            .is_empty());
        let err = load_remote_heal_record(&store, &key, "slot_a", None, 0x1000).unwrap_err();
        assert!(matches!(err, DbError::Corruption(_)), "{err:?}");
        assert!(err.to_string().contains("delete the object"), "{err}");

        // A sealed record read without the key ring is unreadable and fails closed; the mirror
        // deletes it when its checkpoint advances, so the next repair can run.
        let err = load_heal_record(&rec, "slot_a", None, 0x1000).unwrap_err();
        assert!(matches!(err, DbError::Corruption(_)), "{err:?}");
        assert!(err.to_string().contains("resume the mirror"), "{err}");
        assert!(remove_unreadable_heal_record(&rec, None).unwrap());
        assert!(!rec.exists());
        assert!(load_heal_record(&rec, "slot_a", None, 0x2000).unwrap().is_empty());

        // An unreadable record fails closed instead of restarting the window.
        std::fs::write(&rec, b"not a repair record").unwrap();
        let err = load_heal_record(&rec, "slot_a", None, 0x1000).unwrap_err();
        assert!(matches!(err, DbError::Corruption(_)), "{err:?}");
        assert!(remove_unreadable_heal_record(&rec, Some(&kr)).unwrap());
        assert!(!rec.exists());
        assert!(!remove_unreadable_heal_record(&rec, None).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_dsn_percent_decode_preserves_plus_and_redacts_errors() {
        let cfg = PgMirrorConfig::from_dsn(
            "postgres://appuser:abc+def%2B123@db.example.com:5432/prod?sslmode=verify-full",
            "slot_a",
            "pub_a",
            "/tmp/test.pgcd",
        )
        .unwrap();
        assert_eq!(cfg.pg_password.expose(), "abc+def+123");
        assert_eq!(cfg.pg_tls_mode, PgTlsMode::VerifyFull);

        let err = PgMirrorConfig::from_dsn(
            "postgres://u:SuperSecret99%2@db.example.com:5432/prod",
            "slot_a",
            "pub_a",
            "/tmp/test.pgcd",
        )
        .unwrap_err()
        .to_string();
        assert!(!err.contains("SuperSecret99"), "raw password leaked in DSN error: {err}");
    }

    #[test]
    fn test_http_response_100_continue_and_rfc9112_chunked_decoding() {
        let raw = concat!(
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/1.1 200 OK\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Content-Type: application/x-ndjson\r\n\r\n",
            "11;ext=1\r\n",
            "{\"id\":1,\"a\":\"hi\"}\r\n",
            "1\r\n",
            "\n\r\n",
            "0\r\n\r\n"
        );
        let (status, body) = decode_http_response(raw.as_bytes()).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "{\"id\":1,\"a\":\"hi\"}\n");

        // Truncated chunked stream without 0\r\n terminator MUST fail closed!
        let bad = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
        assert!(decode_http_response(bad).is_err());
    }

    #[test]
    fn test_md5_rfc1321_vectors_and_pg_response() {
        assert_eq!(hex_lower(&md5_digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            hex_lower(&md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        let resp = pg_md5_password_response("postgres", "secret", &[1, 2, 3, 4]);
        assert!(resp.starts_with("md5") && resp.len() == 35);
    }

    #[test]
    fn test_pg_copy_text_row_unescaping() {
        let row = parse_pg_copy_text_row(b"42\t\\N\thello\\tworld\\nline2\\\\end\t\\x41\\102").unwrap();
        assert_eq!(
            row,
            vec![
                Some("42".to_string()),
                None,
                Some("hello\tworld\nline2\\end".to_string()),
                Some("AB".to_string()),
            ]
        );
    }

    #[test]
    fn test_scram_sha256_roundtrip_and_forged_sig_rejected() {
        let (mut cli, first) = ScramClientState::start().unwrap();
        assert!(first.starts_with("n,,n=,r="));
        let salt = b"0123456789abcdef";
        let server_nonce = format!("{}server999", cli.client_nonce);
        let server_first = format!("r={server_nonce},s={},i=4096", b64_encode(salt));
        let client_final = cli.process_server_first(&server_first, "supersecret").unwrap();
        assert!(client_final.contains(",p="));
        let expected_v = b64_encode(&cli.expected_server_sig.unwrap());
        assert!(cli.verify_server_final(&format!("v={expected_v}")).is_ok());
        assert!(cli
            .verify_server_final(&format!("v={}", b64_encode(&[0u8; 32])))
            .is_err());
    }

    #[test]
    fn test_pgoutput_binary_decode_all_message_types() {
        // Begin
        let mut b = vec![b'B'];
        b.extend_from_slice(&0x100u64.to_be_bytes());
        b.extend_from_slice(&123456i64.to_be_bytes());
        b.extend_from_slice(&77u32.to_be_bytes());
        assert_eq!(
            decode_pgoutput(&b).unwrap(),
            PgOutputMessage::Begin {
                final_lsn: 0x100,
                commit_ts_pg_us: 123456,
                xid: 77
            }
        );

        // Relation
        let mut r = vec![b'R'];
        r.extend_from_slice(&16384u32.to_be_bytes());
        r.extend_from_slice(b"public\0items\0");
        r.push(b'd');
        r.extend_from_slice(&2u16.to_be_bytes());
        r.push(1);
        r.extend_from_slice(b"id\0");
        r.extend_from_slice(&20u32.to_be_bytes());
        r.extend_from_slice(&(-1i32).to_be_bytes());
        r.push(0);
        r.extend_from_slice(b"payload\0");
        r.extend_from_slice(&25u32.to_be_bytes());
        r.extend_from_slice(&(-1i32).to_be_bytes());
        match decode_pgoutput(&r).unwrap() {
            PgOutputMessage::Relation(rel) => {
                assert_eq!(rel.rel_id, 16384);
                assert_eq!(rel.namespace, "public");
                assert_eq!(rel.name, "items");
                assert_eq!(rel.columns.len(), 2);
                assert!(rel.columns[0].is_key);
            }
            other => panic!("unexpected {other:?}"),
        }

        // Update with old key + unchanged TOAST
        let mut u = vec![b'U'];
        u.extend_from_slice(&16384u32.to_be_bytes());
        u.push(b'K');
        u.extend_from_slice(&2u16.to_be_bytes());
        u.push(b't');
        u.extend_from_slice(&1i32.to_be_bytes());
        u.extend_from_slice(b"1");
        u.push(b'n');
        u.push(b'N');
        u.extend_from_slice(&2u16.to_be_bytes());
        u.push(b't');
        u.extend_from_slice(&1i32.to_be_bytes());
        u.extend_from_slice(b"2");
        u.push(b'u');
        match decode_pgoutput(&u).unwrap() {
            PgOutputMessage::Update {
                old_tuple: Some((false, old)),
                new_tuple,
                ..
            } => {
                assert_eq!(old[0], PgTupleCol::Text("1".into()));
                assert_eq!(new_tuple[0], PgTupleCol::Text("2".into()));
                assert_eq!(new_tuple[1], PgTupleCol::UnchangedToast);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn test_status_json_includes_all_counters_and_metrics_strips_query_string() {
        let m = Arc::new(PgMirrorMetrics::default());
        m.ready.store(true, Ordering::Release);
        m.truncates_total.store(3, Ordering::Relaxed);
        m.toast_hydrations_total.store(7, Ordering::Relaxed);
        m.pk_changes_total.store(2, Ordering::Relaxed);
        m.keepalives_sent_total.store(11, Ordering::Relaxed);
        m.two_phase_prepared_total.store(5, Ordering::Relaxed);
        m.stream_prepared_total.store(4, Ordering::Relaxed);

        let parsed = json::parse(&m.to_status_json("slot_q", "pub_q")).unwrap();
        assert_eq!(parsed.get("truncates_total").and_then(|v| v.as_i64()), Some(3));
        assert_eq!(
            parsed.get("stream_prepared_total").and_then(|v| v.as_i64()),
            Some(4)
        );
        assert_eq!(
            parsed.get("two_phase_prepared_total").and_then(|v| v.as_i64()),
            Some(5)
        );
        let prom = m.render_prometheus("slot_q");
        assert!(prom.contains("# TYPE trajectdb_pg_mirror_stream_prepared_total counter\n"));
        assert!(prom.contains("trajectdb_pg_mirror_stream_prepared_total{slot=\"slot_q\"} 4\n"));
        assert!(prom.contains("trajectdb_pg_mirror_two_phase_prepared_total{slot=\"slot_q\"} 5\n"));
        assert_eq!(
            parsed.get("toast_hydrations_total").and_then(|v| v.as_i64()),
            Some(7)
        );
        assert_eq!(parsed.get("pk_changes_total").and_then(|v| v.as_i64()), Some(2));
        assert_eq!(
            parsed.get("keepalives_sent_total").and_then(|v| v.as_i64()),
            Some(11)
        );

        let shutdown = Arc::new(AtomicBool::new(false));
        let (addr, handle) = spawn_pg_mirror_metrics_server(
            "127.0.0.1:0",
            "slot_q".into(),
            "pub_q".into(),
            Arc::clone(&m),
            Arc::clone(&shutdown),
        )
        .unwrap();

        let get = |path: &str| -> (u16, String) {
            let mut s = std::net::TcpStream::connect(&addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            s.write_all(req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            let _ = s.read_to_end(&mut raw);
            decode_http_response(&raw).unwrap()
        };

        let (c1, b1) = get("/metrics?format=prometheus&debug=1");
        assert_eq!(c1, 200);
        assert!(b1.contains("trajectdb_pg_mirror_truncates_total{slot=\"slot_q\"} 3"));

        let (c2, b2) = get("/readyz?probe=k8s");
        assert_eq!(c2, 200);
        assert!(b2.contains("\"keepalives_sent_total\":11"));

        let (c3, _) = get("/status?pretty=1");
        assert_eq!(c3, 200);

        let (c4, _) = get("/unknown?foo=bar");
        assert_eq!(c4, 404);

        shutdown.store(true, Ordering::Release);
        handle.join().unwrap();
    }

    #[test]
    fn test_replica_identity_full_preserves_existing_pk_and_fails_closed_on_dynamic_table() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_rifull_unit_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_ri",
            "pub_ri",
            dir.join("ck.pgcd"),
        );
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();

        // 1. Existing introspected table with pk_columns=["id"] MUST NOT have pk_columns
        //    overwritten when Relation ('R') arrives with replica_identity == b'f' (all is_key=true)!
        let mut ck = PgMirrorCheckpoint::default();
        ck.tables.insert(
            "public.orders".into(),
            PgMirroredTableMeta {
                schema: "public".into(),
                pg_table: "orders".into(),
                target_table: "orders".into(),
                pk_columns: vec!["id".into()],
                columns: vec![
                    ("id".into(), 20, false),
                    ("note".into(), 25, true),
                ],
                snapshot_completed: true,
                snapshot_rows: 1,
            },
        );
        let rel_full = PgRelation {
            rel_id: 1,
            namespace: "public".into(),
            name: "orders".into(),
            replica_identity: b'f',
            columns: vec![
                PgRelationColumn {
                    is_key: true,
                    name: "id".into(),
                    type_oid: 20,
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: true,
                    name: "note".into(),
                    type_oid: 25,
                    type_mod: -1,
                },
            ],
        };
        runner.ensure_relation_schema(&rel_full, &mut ck).unwrap();
        assert_eq!(ck.tables["public.orders"].pk_columns, vec!["id"]);
        assert_eq!(runner.pk_columns_for_rel(&rel_full, &ck).unwrap(), vec!["id"]);

        // 2. Brand-new dynamically added table with replica_identity == b'f' MUST fail closed!
        let rel_new_full = PgRelation {
            rel_id: 2,
            namespace: "public".into(),
            name: "brand_new_full".into(),
            replica_identity: b'f',
            columns: vec![
                PgRelationColumn {
                    is_key: true,
                    name: "id".into(),
                    type_oid: 20,
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: true,
                    name: "payload".into(),
                    type_oid: 25,
                    type_mod: -1,
                },
            ],
        };
        let err = runner
            .ensure_relation_schema(&rel_new_full, &mut ck)
            .unwrap_err();
        assert!(
            matches!(err, DbError::InvalidArgument(_)) && err.to_string().contains("REPLICA IDENTITY FULL"),
            "expected InvalidArgument for unintrospected REPLICA IDENTITY FULL table, got {err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_remote_checkpoint_rate_limit_and_transient_error_resilience() {
        struct CountingFaultObjectStore {
            inner: crate::storage::object_store::LocalFsObjectStore,
            put_calls: AtomicUsize,
            fail_puts: AtomicBool,
        }
        impl ObjectStore for CountingFaultObjectStore {
            fn put(&self, key: &str, data: &[u8]) -> Result<()> {
                self.put_calls.fetch_add(1, Ordering::AcqRel);
                if self.fail_puts.load(Ordering::Acquire) {
                    return Err(DbError::Http("simulated GCS 429 rate limit".into()));
                }
                self.inner.put(key, data)
            }
            fn get(&self, key: &str) -> Result<Vec<u8>> {
                self.inner.get(key)
            }
            fn delete(&self, key: &str) -> Result<()> {
                self.inner.delete(key)
            }
            fn list(&self, prefix: &str) -> Result<Vec<String>> {
                self.inner.list(prefix)
            }
            fn exists(&self, key: &str) -> Result<bool> {
                self.inner.exists(key)
            }
            fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
                self.inner.put_if_none_match(key, data)
            }
            fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
                self.inner.get_range(key, start, end_inclusive)
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_ckpt_rl_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(CountingFaultObjectStore {
            inner: crate::storage::object_store::LocalFsObjectStore::new(dir.join("obj")).unwrap(),
            put_calls: AtomicUsize::new(0),
            fail_puts: AtomicBool::new(false),
        });
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(db));
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_rl",
            "pub_rl",
            dir.join("ck.pgcd"),
        );
        cfg.checkpoint_object_store = Some((store.clone() as Arc<dyn ObjectStore>, "pg/slot_rl.pgcd".into()));
        let runner = PgMirrorRunner::new(cfg.clone(), sink).unwrap();

        let mut ck = PgMirrorCheckpoint {
            slot_name: "slot_rl".into(),
            publication_name: "pub_rl".into(),
            confirmed_flush_lsn: 0x100,
            ..PgMirrorCheckpoint::default()
        };
        // First non-forced save does 1 remote PUT
        runner.save_checkpoint_opts(&ck, false).unwrap();
        assert_eq!(store.put_calls.load(Ordering::Acquire), 1);

        // Immediate subsequent non-forced saves (< 2s) MUST NOT hit remote ObjectStore,
        // while still fsyncing local PGCD01 checkpoint!
        ck.confirmed_flush_lsn = 0x200;
        runner.save_checkpoint_opts(&ck, false).unwrap();
        ck.confirmed_flush_lsn = 0x300;
        runner.save_checkpoint_opts(&ck, false).unwrap();
        assert_eq!(
            store.put_calls.load(Ordering::Acquire),
            1,
            "rapid non-forced checkpoints must be rate-limited to >= 2s to respect GCS 1-write/sec limit"
        );
        let local_ck = PgMirrorCheckpoint::load(&cfg.checkpoint_path, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(local_ck.confirmed_flush_lsn, 0x300);

        // Forced save bypasses throttle immediately
        ck.confirmed_flush_lsn = 0x400;
        runner.save_checkpoint_opts(&ck, true).unwrap();
        assert_eq!(store.put_calls.load(Ordering::Acquire), 2);

        // Transient failure on non-forced save records error metric and returns Ok(())!
        *runner.last_remote_checkpoint_put.lock().unwrap() = None;
        store.fail_puts.store(true, Ordering::Release);
        ck.confirmed_flush_lsn = 0x500;
        runner.save_checkpoint_opts(&ck, false).unwrap();
        assert_eq!(store.put_calls.load(Ordering::Acquire), 3);
        assert!(runner.metrics().errors_total.load(Ordering::Relaxed) >= 1);
        let local_ck2 = PgMirrorCheckpoint::load(&cfg.checkpoint_path, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(local_ck2.confirmed_flush_lsn, 0x500);

        // Forced save propagates error so critical transitions don't silently skip remote sync
        assert!(runner.save_checkpoint_opts(&ck, true).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra29_reload_checkpoint_reads_object_store_copy_without_writing_local_file() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_ckpt_reload_remote_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let remote_key = "pg/slot_reload.pgcd".to_string();
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(db));
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_reload",
            "pub_reload",
            dir.join("ck.pgcd"),
        );
        cfg.checkpoint_object_store = Some((Arc::clone(&store), remote_key.clone()));
        let remote = cfg.checkpoint_object_store.clone().unwrap();

        // This host's local checkpoint is at 0x100 and the remote object does not exist yet.
        let local = PgMirrorCheckpoint {
            slot_name: "slot_reload".into(),
            publication_name: "pub_reload".into(),
            confirmed_flush_lsn: 0x100,
            ..PgMirrorCheckpoint::default()
        };
        local.save(&cfg.checkpoint_path, None, None).unwrap();
        let runner = PgMirrorRunner::new(cfg.clone(), sink).unwrap();

        // 1. No remote object: the reload keeps the local checkpoint.
        assert_eq!(
            runner.reload_checkpoint_from_disk().unwrap().confirmed_flush_lsn,
            0x100
        );

        // 2. A worker on another host saves 0x900 only through the object store (its local file
        //    lives on that host). The reload must adopt it and must not rewrite this host's file.
        let other_host_path = dir.join("other_host.pgcd");
        let newer = PgMirrorCheckpoint {
            confirmed_flush_lsn: 0x900,
            ..local.clone()
        };
        newer.save(&other_host_path, None, Some(&remote)).unwrap();
        assert_eq!(
            runner.reload_checkpoint_from_disk().unwrap().confirmed_flush_lsn,
            0x900,
            "reload must see progress a worker on another host saved through the object store"
        );
        assert_eq!(
            runner.metrics().confirmed_flush_lsn.load(Ordering::Acquire),
            0x900
        );
        let local_after = PgMirrorCheckpoint::load(&cfg.checkpoint_path, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            local_after.confirmed_flush_lsn, 0x100,
            "reload must never write the local checkpoint file"
        );

        // 3. Skipping the remote GET, the older local file does not roll the checkpoint back.
        assert_eq!(
            runner.reload_stored_checkpoint(false).unwrap().confirmed_flush_lsn,
            0x900
        );

        // 4. An older remote copy does not roll the checkpoint back either.
        let older = PgMirrorCheckpoint {
            confirmed_flush_lsn: 0x200,
            ..local.clone()
        };
        older.save(&other_host_path, None, Some(&remote)).unwrap();
        assert_eq!(
            runner.reload_checkpoint_from_disk().unwrap().confirmed_flush_lsn,
            0x900
        );

        // 5. A remote copy bound to another slot fails closed.
        let foreign = PgMirrorCheckpoint {
            slot_name: "other_slot".into(),
            confirmed_flush_lsn: 0xA00,
            ..local.clone()
        };
        foreign.save(&other_host_path, None, Some(&remote)).unwrap();
        let err = runner.reload_checkpoint_from_disk().unwrap_err();
        assert!(
            matches!(err, DbError::InvalidArgument(_))
                && err
                    .to_string()
                    .contains("checkpoint object 'pg/slot_reload.pgcd' is bound to slot 'other_slot'"),
            "expected InvalidArgument for a remote checkpoint bound to another slot, got {err:?}"
        );

        // 6. A corrupt remote copy fails closed.
        store.put(&remote_key, b"not a checkpoint").unwrap();
        let err = runner.reload_checkpoint_from_disk().unwrap_err();
        assert!(
            matches!(err, DbError::Corruption(_)),
            "expected Corruption for an unreadable remote checkpoint, got {err:?}"
        );
        assert_eq!(
            runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn,
            0x900
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra6_error_classification_and_backfill_snapshot_visibility() {
        let rel = PgRelation {
            rel_id: 42,
            namespace: "public".into(),
            name: "items".into(),
            replica_identity: b'd',
            columns: vec![
                PgRelationColumn {
                    is_key: true,
                    name: "id".into(),
                    type_oid: 20,
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: false,
                    name: "body".into(),
                    type_oid: 25,
                    type_mod: -1,
                },
            ],
        };
        let pk_cols = vec!["id".to_string()];

        // 1. Positive control: valid PK extraction succeeds.
        let ok_pks = extract_pk_values(
            &rel,
            &pk_cols,
            &[PgTupleCol::Text("7".into()), PgTupleCol::Text("ok".into())],
        )
        .unwrap();
        assert_eq!(ok_pks, vec![("id".into(), JsonValue::Int(7))]);

        // 2. All 4 permanent extract_pk_values failures MUST be fatal InvalidArgument (never Storage loop).
        let e_len = extract_pk_values(&rel, &pk_cols, &[PgTupleCol::Text("7".into())]).unwrap_err();
        assert!(matches!(e_len, DbError::InvalidArgument(_)) && is_fatal_cdc_error(&e_len));

        let e_missing = extract_pk_values(
            &rel,
            &["nonexistent".to_string()],
            &[PgTupleCol::Text("7".into()), PgTupleCol::Text("ok".into())],
        )
        .unwrap_err();
        assert!(matches!(e_missing, DbError::InvalidArgument(_)) && is_fatal_cdc_error(&e_missing));

        let e_null = extract_pk_values(
            &rel,
            &pk_cols,
            &[PgTupleCol::Null, PgTupleCol::Text("ok".into())],
        )
        .unwrap_err();
        assert!(matches!(e_null, DbError::InvalidArgument(_)) && is_fatal_cdc_error(&e_null));

        let e_toast = extract_pk_values(
            &rel,
            &pk_cols,
            &[PgTupleCol::UnchangedToast, PgTupleCol::Text("ok".into())],
        )
        .unwrap_err();
        assert!(matches!(e_toast, DbError::InvalidArgument(_)) && is_fatal_cdc_error(&e_toast));

        // 3. Narrowed Corruption fail-fast: spill CRC / unknown rel OID stay retryable;
        //    COPY column mismatch / unknown gid / TOAST / checkpoint corruption fail fast.
        assert!(!is_fatal_cdc_error(&DbError::Corruption(
            "CRC32C mismatch on PG CDC spill frame 0".into()
        )));
        assert!(!is_fatal_cdc_error(&DbError::Corruption(
            "received pgoutput INSERT for unknown relation OID 99 without preceding Relation ('R') message".into()
        )));
        assert!(is_fatal_cdc_error(&DbError::Corruption(
            "backfill COPY column count mismatch on public.items: expected 2, got 3".into()
        )));
        assert!(is_fatal_cdc_error(&DbError::Corruption(
            "received pgoutput COMMIT PREPARED for unknown gid 'g1' at LSN 0/100".into()
        )));
        assert!(is_fatal_cdc_error(&DbError::Corruption(
            "cannot hydrate unchanged TOAST column 'v' on 'public.b'".into()
        )));
        assert!(!is_fatal_cdc_error(&DbError::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "transient drop"
        ))));

        // 4. PgBackfillSnapshot visibility & checkpoint JSON round-trip.
        let snap = PgBackfillSnapshot::parse("750:755:750,752", 0x5000).unwrap();
        assert!(!snap.sees_xid(0));
        assert!(!snap.sees_xid(2));
        assert!(snap.sees_xid(749));
        assert!(!snap.sees_xid(750)); // in-progress during COPY
        assert!(snap.sees_xid(751)); // committed before COPY
        assert!(!snap.sees_xid(752)); // in-progress during COPY
        assert!(snap.sees_xid(754)); // committed before COPY
        assert!(!snap.sees_xid(755)); // started at/after COPY

        let mut ck = PgMirrorCheckpoint {
            slot_name: "s".into(),
            publication_name: "p".into(),
            confirmed_flush_lsn: 0x1000,
            ..PgMirrorCheckpoint::default()
        };
        ck.backfill_snapshots.insert("public.c".into(), snap.clone());
        let rt = PgMirrorCheckpoint::from_json_bytes(&ck.to_json_bytes()).unwrap();
        assert_eq!(rt.backfill_snapshots.get("public.c"), Some(&snap));
        assert!(rt.pending_drop_reconcile.is_empty());
        assert!(is_covered_by_backfill_snapshot(&rt, "public.c", 749, 0x4000));
        assert!(!is_covered_by_backfill_snapshot(&rt, "public.c", 750, 0x4000));
        // Even under synchronous_commit=off where wal_start > wal_lsn, MVCC xid visibility is authoritative.
        assert!(is_covered_by_backfill_snapshot(&rt, "public.c", 749, 0x6000));
        assert!(!is_covered_by_backfill_snapshot(&rt, "public.a", 749, 0x4000)); // other table

        // Pending dropped-column reconciliation survives checkpoint JSON roundtrips.
        let mut ck_pending = ck.clone();
        ck_pending.pending_drop_reconcile.insert(
            "public.t_rec".into(),
            vec!["id".into(), "to_drop".into(), "v".into()],
        );
        let rt_pending =
            PgMirrorCheckpoint::from_json_bytes(&ck_pending.to_json_bytes()).unwrap();
        assert_eq!(
            rt_pending.pending_drop_reconcile.get("public.t_rec"),
            Some(&vec!["id".into(), "to_drop".into(), "v".into()])
        );

        // 5. Transient SQL connect error on Relation path MUST remain retryable (not InvalidArgument)!
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_transient_rel_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(db));
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            dead_port,
            "postgres",
            "u",
            "p",
            "slot_tr",
            "pub_tr",
            dir.join("ck.pgcd"),
        );
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();
        let mut ck2 = PgMirrorCheckpoint::default();
        let err = runner.ensure_relation_schema(&rel, &mut ck2).unwrap_err();
        assert!(
            !is_fatal_cdc_error(&err),
            "transient connect error during Relation backfill MUST stay retryable, got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra154_spill_auth_sweep_and_shared_route_overrides() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_tra154_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ck_path = dir.join("mirror.pgcd");

        // 1. Orphan spill file sweep removes other-PID spill files AND unregistered same-PID
        //    orphans (simulating container PID-1 restart after SIGKILL), while preserving any
        //    spill file registered as active by a live in-process transaction.
        let other_pid = std::process::id().wrapping_add(12345).max(1);
        let orphan = dir.join(format!(".mirror.pgcd.spill.{other_pid}_1_1.tmp"));
        let same_pid_orphan = dir.join(format!(".mirror.pgcd.spill.{}_9_9.tmp", std::process::id()));
        let same_pid_idx_orphan =
            dir.join(format!(".mirror.pgcd.spill.{}_9_9.idx.tmp", std::process::id()));
        let mine = dir.join(format!(".mirror.pgcd.spill.{}_1_1.tmp", std::process::id()));
        std::fs::write(&orphan, b"stale").unwrap();
        std::fs::write(&same_pid_orphan, b"stale-pid1").unwrap();
        std::fs::write(&same_pid_idx_orphan, b"stale-idx").unwrap();
        std::fs::write(&mine, b"active").unwrap();
        register_active_spill_file(&mine);
        sweep_orphan_spill_files(&ck_path);
        assert!(!orphan.exists(), "orphan spill file from dead/other PID must be swept");
        assert!(
            !same_pid_orphan.exists(),
            "unregistered same-PID orphan spill file (e.g. PID-1 restart) must be swept"
        );
        assert!(
            !same_pid_idx_orphan.exists(),
            "unregistered same-PID orphan spill index file must be swept"
        );
        assert!(mine.exists(), "active in-process spill file must not be deleted");
        unregister_active_spill_file(&mine);
        let _ = std::fs::remove_file(&mine);

        // 2. Authenticated spill frames: flipped subxid, flipped flags, swapped frames, and
        //    plaintext flags=0 under active KeyRing must all fail closed.
        let kr = Arc::new(KeyRing::new(1, [0x7Bu8; 32]));
        let make_op = |id: i64| -> BufferedTxOp {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("v".into(), JsonValue::String(format!("row_{id}")));
            BufferedTxOp::Upsert {
                target_table: "events".into(),
                pk_values: vec![("id".into(), JsonValue::Int(id))],
                row,
                is_insert: true,
                source_key: None,
            }
        };
        let make_spilled_tx = |use_kr: bool| -> (InFlightTx, PathBuf) {
            let mut cfg = PgMirrorConfig::new(
                "127.0.0.1",
                5432,
                "postgres",
                "u",
                "p",
                "slot_sp",
                "pub_sp",
                &ck_path,
            );
            cfg.tx_spill_threshold_bytes = Some(1);
            if use_kr {
                cfg.key_ring = Some(Arc::clone(&kr));
            }
            let metrics = PgMirrorMetrics::default();
            let mut tx = InFlightTx::new_active(42);
            tx.push_op(42, make_op(1), &cfg, &metrics).unwrap();
            tx.push_op(42, make_op(2), &cfg, &metrics).unwrap();
            tx.spill_writer.as_mut().unwrap().flush().unwrap();
            let path = tx.spill_path.clone().unwrap();
            (tx, path)
        };

        // 2a. Flipped subxid byte in frame 0 header -> Err
        {
            let (mut tx, path) = make_spilled_tx(true);
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[7] ^= 0x01;
            std::fs::write(&path, &bytes).unwrap();
            assert!(
                tx.take_ops(Some(&kr)).is_err(),
                "flipped subxid in spill header must fail closed"
            );
        }
        // 2b. Flipped flags byte in frame 0 header -> Err
        {
            let (mut tx, path) = make_spilled_tx(true);
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[20] = 0;
            std::fs::write(&path, &bytes).unwrap();
            assert!(
                tx.take_ops(Some(&kr)).is_err(),
                "downgraded flags=0 under active KeyRing must fail closed"
            );
        }
        // 2c. Swapped frame 0 and frame 1 -> Err (frame_idx bound into CRC + AAD!)
        {
            let (mut tx, path) = make_spilled_tx(false);
            let bytes = std::fs::read(&path).unwrap();
            let len0 = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            let split = 21 + len0;
            let mut swapped = Vec::with_capacity(bytes.len());
            swapped.extend_from_slice(&bytes[split..]);
            swapped.extend_from_slice(&bytes[..split]);
            std::fs::write(&path, &swapped).unwrap();
            assert!(
                tx.take_ops(None).is_err(),
                "swapped spill frames must fail closed due to bound frame_idx"
            );
        }
        // 2d. Valid plaintext spill file read with active KeyRing -> Err (flags=0 rejected)
        {
            let (mut tx, _path) = make_spilled_tx(false);
            assert!(
                tx.take_ops(Some(&kr)).is_err(),
                "plaintext flags=0 spill frame must be rejected when KeyRing has master key"
            );
        }

        // 3. Explicit multi-source `table_route_overrides` compatibility check.
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_rt",
            "pub_rt",
            &ck_path,
        );
        cfg.table_route_overrides
            .insert("public.events_p1".into(), "events".into());
        cfg.table_route_overrides
            .insert("public.events_p2".into(), "events".into());
        cfg.table_route_overrides
            .insert("public.events_p3".into(), "events".into());
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();
        let meta_ok = |tbl: &str| PgMirroredTableMeta {
            schema: "public".into(),
            pg_table: tbl.into(),
            target_table: "events".into(),
            pk_columns: vec!["id".into()],
            columns: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            snapshot_completed: true,
            snapshot_rows: 10,
        };
        let mut ck = PgMirrorCheckpoint::default();
        ck.tables.insert("public.events_p1".into(), meta_ok("events_p1"));
        assert!(runner
            .check_shared_destination_compat(&ck, "public.events_p2", &meta_ok("events_p2"))
            .unwrap());
        let mut meta_bad = meta_ok("events_p3");
        meta_bad.columns.push(("extra".into(), 20, true));
        assert!(
            runner
                .check_shared_destination_compat(&ck, "public.events_p3", &meta_bad)
                .is_err(),
            "shared destination with differing column schema must fail closed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra6_shared_destination_recopy_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "tra6_shared_recopy_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ck_path = dir.join("mirror.pgcd");
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_t6",
            "pub_t6",
            &ck_path,
        );
        cfg.table_route_overrides
            .insert("public.ev_p1".into(), "events".into());
        cfg.table_route_overrides
            .insert("public.ev_p2".into(), "events".into());
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();
        let meta = |tbl: &str, target: &str, done: bool| PgMirroredTableMeta {
            schema: "public".into(),
            pg_table: tbl.into(),
            target_table: target.into(),
            pk_columns: vec!["id".into()],
            columns: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            snapshot_completed: done,
            snapshot_rows: 0,
        };

        // 1. First copy of a new source into a shared destination: allowed (it has no stale rows).
        let mut ck = PgMirrorCheckpoint::default();
        ck.tables
            .insert("public.ev_p1".into(), meta("ev_p1", "events", true));
        runner
            .refuse_shared_target_rebackfill(&ck, "public.ev_p2", "events")
            .unwrap();

        // 2. Retry after an interrupted attempt (prior entry, snapshot_completed=false) into the
        //    shared destination: fatal InvalidArgument naming the source, the sibling and the target.
        ck.tables
            .insert("public.ev_p2".into(), meta("ev_p2", "events", false));
        let err = runner
            .refuse_shared_target_rebackfill(&ck, "public.ev_p2", "events")
            .unwrap_err();
        assert!(matches!(err, DbError::InvalidArgument(_)), "got {err:?}");
        assert!(is_fatal_cdc_error(&err), "must not be retried: {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("public.ev_p2") && msg.contains("public.ev_p1") && msg.contains("events"),
            "error must name the source, sibling and destination, got: {msg}"
        );

        // 3. Re-copy after a membership change (prior entry, snapshot completed) is refused too.
        ck.tables
            .insert("public.ev_p2".into(), meta("ev_p2", "events", true));
        assert!(runner
            .refuse_shared_target_rebackfill(&ck, "public.ev_p2", "events")
            .is_err());

        // 4. Non-shared destination: allowed (the caller truncates before re-copying).
        let mut solo = PgMirrorCheckpoint::default();
        solo.tables
            .insert("public.ev_p2".into(), meta("ev_p2", "events", false));
        runner
            .refuse_shared_target_rebackfill(&solo, "public.ev_p2", "events")
            .unwrap();

        // 5. Prior entry routed to another destination: this source never wrote the shared one.
        let mut moved = PgMirrorCheckpoint::default();
        moved
            .tables
            .insert("public.ev_p1".into(), meta("ev_p1", "events", true));
        moved
            .tables
            .insert("public.ev_p2".into(), meta("ev_p2", "ev_p2_old", false));
        runner
            .refuse_shared_target_rebackfill(&moved, "public.ev_p2", "events")
            .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra31_checkpoint_bound_to_slot_and_publication() {
        let dir = std::env::temp_dir().join(format!(
            "tra31_ck_bind_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ck_path = dir.join("mirror.pgcd");
        let ck = PgMirrorCheckpoint {
            slot_name: "slot_alpha".into(),
            publication_name: "pub_alpha".into(),
            snapshot_complete: true,
            confirmed_flush_lsn: 0x2000,
            ..PgMirrorCheckpoint::default()
        };
        ck.save(&ck_path, None, None).unwrap();

        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

        // Wrong slot name fails closed before connecting.
        let bad_slot_cfg = PgMirrorConfig::new(
            "127.0.0.1",
            1,
            "postgres",
            "u",
            "p",
            "slot_beta",
            "pub_alpha",
            &ck_path,
        );
        let runner_bad_slot = PgMirrorRunner::new(bad_slot_cfg, Arc::clone(&sink)).unwrap();
        let err = runner_bad_slot
            .run_single_session(&AtomicBool::new(false))
            .unwrap_err();
        assert!(is_fatal_cdc_error(&err), "mismatch must be fatal: {err}");
        assert!(err.to_string().contains("slot_alpha"), "got: {err}");
        assert!(err.to_string().contains("slot_beta"), "got: {err}");

        // Wrong publication name fails closed before connecting.
        let bad_pub_cfg = PgMirrorConfig::new(
            "127.0.0.1",
            1,
            "postgres",
            "u",
            "p",
            "slot_alpha",
            "pub_beta",
            &ck_path,
        );
        let runner_bad_pub = PgMirrorRunner::new(bad_pub_cfg, sink).unwrap();
        let err2 = runner_bad_pub
            .run_single_session(&AtomicBool::new(false))
            .unwrap_err();
        assert!(is_fatal_cdc_error(&err2), "mismatch must be fatal: {err2}");
        assert!(err2.to_string().contains("pub_alpha"), "got: {err2}");
        assert!(err2.to_string().contains("pub_beta"), "got: {err2}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra31_replacement_slot_rebootstrap_rejects_conflicting_mode() {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_replacement",
            "pub_alpha",
            "unused_tra31_replacement.pgcd",
        );
        assert!(!cfg.rebootstrap, "replacement-slot mode must be off by default");
        cfg.rebootstrap = true;
        cfg.validate().unwrap();
        // Dropping the existing slot and preserving it are mutually exclusive.
        cfg.allow_rebootstrap_on_missing_checkpoint = true;
        let err = cfg.validate().unwrap_err();
        assert!(matches!(err, DbError::InvalidArgument(_)), "got: {err}");
        assert!(err.to_string().contains("--rebootstrap"), "got: {err}");
        assert!(
            err.to_string()
                .contains("--allow-rebootstrap-on-missing-checkpoint"),
            "got: {err}"
        );
    }

    #[test]
    fn test_tra32_spill_ceiling_enforced_prewrite_with_cleanup() {
        let dir = std::env::temp_dir().join(format!(
            "tra32_spill_cap_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_cap",
            "pub_cap",
            dir.join("s.pgcd"),
        );
        cfg.tx_spill_threshold_bytes = Some(40);
        let metrics = PgMirrorMetrics::default();
        let op = BufferedTxOp::Truncate {
            target_table: "t".into(),
            source_key: None,
        };
        let frame_bytes = 21 + op.to_json_bytes().len() as u64;
        for limit in [frame_bytes - 1, frame_bytes, 2 * frame_bytes] {
            cfg.max_tx_spill_bytes = limit;
            let mut tx = InFlightTx::new_active(1);
            tx.push_op(1, op.clone(), &cfg, &metrics).unwrap();
            let res = tx.push_op(1, op.clone(), &cfg, &metrics);
            if limit == 2 * frame_bytes {
                res.unwrap();
                assert_eq!(tx.take_ops(None).unwrap().len(), 2);
            } else {
                let err = res.unwrap_err();
                assert!(is_fatal_cdc_error(&err), "must be fatal: {err}");
                assert!(err.to_string().contains("max_tx_spill_bytes"), "got: {err}");
                assert!(tx.spill_path.is_none(), "spill temp file must be cleaned up");
            }
        }
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "no orphan spill files may remain after ceiling abort"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A full volume or an exhausted quota stops the mirror instead of reconnecting: the same
    /// spill or checkpoint write would fail again on every retry.
    #[test]
    fn test_storage_full_is_fatal_and_named() {
        // Kinds and raw OS codes for a full volume or an exhausted quota are fatal.
        assert!(is_fatal_cdc_error(&DbError::Io(io::Error::from(
            io::ErrorKind::StorageFull
        ))));
        assert!(is_fatal_cdc_error(&DbError::Io(io::Error::from(
            io::ErrorKind::QuotaExceeded
        ))));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            // ENOSPC is 28 on Linux and macOS.
            assert!(is_fatal_cdc_error(&DbError::Io(io::Error::from_raw_os_error(28))));
            #[cfg(target_os = "linux")]
            let edquot = 122;
            #[cfg(target_os = "macos")]
            let edquot = 69;
            assert!(is_fatal_cdc_error(&DbError::Io(io::Error::from_raw_os_error(edquot))));
            // EIO stays retryable.
            assert!(!is_fatal_cdc_error(&DbError::Io(io::Error::from_raw_os_error(5))));
        }
        assert!(is_fatal_cdc_error(&DbError::StorageFull("x".into())));
        assert!(!is_fatal_cdc_error(&DbError::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "transient drop"
        ))));

        // The mapped error names the path, the bytes written and the remedies.
        let path = std::path::PathBuf::from("/var/lib/mirror/.s.pgcd.spill.1_2_3.tmp");
        let mapped = pg_cdc_storage_full_error(
            "spill",
            &path,
            Some(4096),
            DbError::Io(io::Error::from(io::ErrorKind::StorageFull)),
        );
        assert!(matches!(mapped, DbError::StorageFull(_)), "got: {mapped:?}");
        let msg = mapped.to_string();
        assert!(msg.contains(".s.pgcd.spill.1_2_3.tmp"), "got: {msg}");
        assert!(msg.contains("4096 bytes"), "got: {msg}");
        assert!(msg.contains("--max-tx-spill-mb"), "got: {msg}");
        assert!(msg.contains("--tx-spill-threshold-mb"), "got: {msg}");
        assert_eq!(mapped.error_code(), "ERR_STORAGE_FULL");
        assert!(!mapped.is_retryable());
        assert_eq!(
            crate::server::pgwire::pg_sqlstate(&mapped, false),
            "53100"
        );

        // Other errors pass through unchanged and stay retryable.
        let other = pg_cdc_storage_full_error(
            "spill",
            &path,
            None,
            DbError::Io(io::Error::new(io::ErrorKind::ConnectionReset, "reset")),
        );
        assert!(matches!(other, DbError::Io(_)));
        assert!(!is_fatal_cdc_error(&other));
    }

    /// A spill write that hits a full device fails with `StorageFull` naming the spill file, and
    /// the partial spill file is removed.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_spill_write_on_full_device_is_fatal_and_removes_spill_file() {
        let Ok(dev_full) = std::fs::OpenOptions::new().write(true).open("/dev/full") else {
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "pg_cdc_spill_enospc_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_full",
            "pub_full",
            dir.join("s.pgcd"),
        );
        cfg.tx_spill_threshold_bytes = Some(1);
        let metrics = PgMirrorMetrics::default();
        let spill_path = dir.join(".s.pgcd.spill.0_1_1.tmp");
        std::fs::write(&spill_path, b"").unwrap();
        let mut tx = InFlightTx::new_active(1);
        // A spill writer whose writes reach a device that always reports ENOSPC.
        tx.spill_path = Some(spill_path.clone());
        tx.spill_writer = Some(BufWriter::with_capacity(1, dev_full));
        let op = BufferedTxOp::Truncate {
            target_table: "t".into(),
            source_key: None,
        };
        let err = tx.push_op(1, op, &cfg, &metrics).unwrap_err();
        assert!(matches!(err, DbError::StorageFull(_)), "got: {err:?}");
        assert!(is_fatal_cdc_error(&err), "must not be retried: {err}");
        assert!(
            err.to_string().contains(".s.pgcd.spill.0_1_1.tmp"),
            "error must name the spill file: {err}"
        );
        assert!(tx.spill_path.is_none(), "spill state must be cleared");
        assert!(!spill_path.exists(), "partial spill file must be removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra252_unit_non_coercible_retype_and_drop_readd() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tra252_unit_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            dead_port,
            "postgres",
            "u",
            "p",
            "slot_252_u",
            "pub_252_u",
            dir.join("ck.pgcd"),
        );
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        let runner = PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap();

        // Check 1: int4 (23) -> int8 (20) on `public.o` MUST NOT silently return Ok with stale rows.
        sink.execute_ddl(
            "CREATE TABLE IF NOT EXISTS `o` (\
             `id` Int64, `amount` Int64, `note` Nullable(String), `_peerdb_version` Int64\
             ) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY (`id`)",
        )
        .unwrap();
        let rows: Vec<CustomRow> = (1..=3)
            .map(|id| {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(id));
                r.insert("amount".into(), JsonValue::Int(10));
                r.insert("note".into(), JsonValue::String(String::new()));
                r.insert("_peerdb_version".into(), JsonValue::Int(1));
                r
            })
            .collect();
        sink.insert_rows("o", rows, "seed-o").unwrap();

        let mut ck = PgMirrorCheckpoint {
            slot_name: "slot_252_u".into(),
            publication_name: "pub_252_u".into(),
            snapshot_complete: true,
            ..PgMirrorCheckpoint::default()
        };
        ck.tables.insert(
            "public.o".into(),
            PgMirroredTableMeta {
                schema: "public".into(),
                pg_table: "o".into(),
                target_table: "o".into(),
                pk_columns: vec!["id".into()],
                columns: vec![
                    ("id".into(), 23, false),
                    ("amount".into(), 23, true),
                    ("note".into(), 25, true),
                ],
                snapshot_completed: true,
                snapshot_rows: 3,
            },
        );
        let rel_retype = PgRelation {
            rel_id: 1001,
            namespace: "public".into(),
            name: "o".into(),
            replica_identity: b'd',
            columns: vec![
                PgRelationColumn {
                    is_key: true,
                    name: "id".into(),
                    type_oid: 23,
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: false,
                    name: "amount".into(),
                    type_oid: 20, // int8
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: false,
                    name: "note".into(),
                    type_oid: 25,
                    type_mod: -1,
                },
            ],
        };
        let err = runner
            .ensure_relation_schema(&rel_retype, &mut ck)
            .expect_err("non-binary-coercible int4->int8 without live re-snapshot must error");
        assert!(
            err.to_string().contains("amount"),
            "error must name column 'amount', got: {err}"
        );

        // Check 2: DROP COLUMN status then re-ADD status MUST clear old 'old' values.
        sink.execute_ddl(
            "CREATE TABLE IF NOT EXISTS `s` (\
             `id` Int64, `status` Nullable(String), `_peerdb_version` Int64\
             ) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY (`id`)",
        )
        .unwrap();
        let s_rows: Vec<CustomRow> = (1..=3)
            .map(|id| {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(id));
                r.insert("status".into(), JsonValue::String("old".into()));
                r.insert("_peerdb_version".into(), JsonValue::Int(1));
                r
            })
            .collect();
        sink.insert_rows("s", s_rows, "seed-s").unwrap();
        ck.tables.insert(
            "public.s".into(),
            PgMirroredTableMeta {
                schema: "public".into(),
                pg_table: "s".into(),
                target_table: "s".into(),
                pk_columns: vec!["id".into()],
                columns: vec![("id".into(), 23, false), ("status".into(), 25, true)],
                snapshot_completed: true,
                snapshot_rows: 3,
            },
        );
        let rel_dropped = PgRelation {
            rel_id: 1002,
            namespace: "public".into(),
            name: "s".into(),
            replica_identity: b'd',
            columns: vec![PgRelationColumn {
                is_key: true,
                name: "id".into(),
                type_oid: 23,
                type_mod: -1,
            }],
        };
        runner.ensure_relation_schema(&rel_dropped, &mut ck).unwrap();
        let rel_readded = PgRelation {
            rel_id: 1002,
            namespace: "public".into(),
            name: "s".into(),
            replica_identity: b'd',
            columns: vec![
                PgRelationColumn {
                    is_key: true,
                    name: "id".into(),
                    type_oid: 23,
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: false,
                    name: "status".into(),
                    type_oid: 25,
                    type_mod: -1,
                },
            ],
        };
        runner.ensure_relation_schema(&rel_readded, &mut ck).unwrap();
        let cnt = db
            .query("SELECT COUNT(*) FROM `s` FINAL WHERE `status` = 'old'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, 0, "re-added column must not resurrect pre-drop 'old' values");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `TRA-252`: DML buffered in the same transaction BEFORE a `DROP COLUMN` (and a later re-`ADD`
    /// of the same name) must not bring the dropped value back, and a spilled in-flight
    /// transaction that may hold such values must fail closed before the target is touched.
    #[test]
    fn test_tra252_unit_drop_readd_clears_buffered_ops_and_spill_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tra252_unit_clear_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            dead_port,
            "postgres",
            "u",
            "p",
            "slot_252_clear",
            "pub_252_clear",
            dir.join("ck.pgcd"),
        );
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        let runner = PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap();

        sink.execute_ddl(
            "CREATE TABLE IF NOT EXISTS `s` (\
             `id` Int64, `status` Nullable(String), `_peerdb_version` Int64\
             ) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY (`id`)",
        )
        .unwrap();
        let seed: Vec<CustomRow> = (1..=3)
            .map(|id| {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(id));
                r.insert("status".into(), JsonValue::String("old".into()));
                r.insert("_peerdb_version".into(), JsonValue::Int(1));
                r
            })
            .collect();
        sink.insert_rows("s", seed, "seed-s-clear").unwrap();
        let count_status = |v: &str| -> i64 {
            db.query(&format!("SELECT COUNT(*) FROM `s` FINAL WHERE `status` = '{v}'"))
                .unwrap()
                .rows[0][0]
                .as_i64()
                .unwrap()
        };

        let mut ck = PgMirrorCheckpoint {
            slot_name: "slot_252_clear".into(),
            publication_name: "pub_252_clear".into(),
            snapshot_complete: true,
            ..PgMirrorCheckpoint::default()
        };
        ck.tables.insert(
            "public.s".into(),
            PgMirroredTableMeta {
                schema: "public".into(),
                pg_table: "s".into(),
                target_table: "s".into(),
                pk_columns: vec!["id".into()],
                columns: vec![("id".into(), 23, false), ("status".into(), 25, true)],
                snapshot_completed: true,
                snapshot_rows: 3,
            },
        );
        let id_col = PgRelationColumn {
            is_key: true,
            name: "id".into(),
            type_oid: 23,
            type_mod: -1,
        };
        let rel_dropped = PgRelation {
            rel_id: 1003,
            namespace: "public".into(),
            name: "s".into(),
            replica_identity: b'd',
            columns: vec![id_col.clone()],
        };
        let rel_readded = PgRelation {
            rel_id: 1003,
            namespace: "public".into(),
            name: "s".into(),
            replica_identity: b'd',
            columns: vec![
                id_col,
                PgRelationColumn {
                    is_key: false,
                    name: "status".into(),
                    type_oid: 25,
                    type_mod: -1,
                },
            ],
        };
        // `UPDATE s SET status = 'x' WHERE id = 2` decoded under the pre-DROP Relation, plus an op
        // for another table that must be left alone.
        let make_upsert = |tbl: &str, id: i64, status: &str| -> BufferedTxOp {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("status".into(), JsonValue::String(status.into()));
            BufferedTxOp::Upsert {
                target_table: tbl.to_string(),
                pk_values: vec![("id".into(), JsonValue::Int(id))],
                row,
                is_insert: false,
                source_key: None,
            }
        };
        let mut ops: Vec<(u32, BufferedTxOp)> =
            vec![(9, make_upsert("s", 2, "x")), (9, make_upsert("other", 2, "keep"))];
        let shutdown = AtomicBool::new(false);

        // DROP while a spilled in-flight transaction may hold rows for `s`: fail closed, naming the
        // table and column, before the target or the checkpoint changes.
        let err = runner
            .ensure_relation_schema_with_shutdown(&rel_dropped, &mut ck, &shutdown, None, true)
            .expect_err("DROP COLUMN with spilled rows for the target must fail closed");
        let msg = err.to_string();
        assert!(
            matches!(err, DbError::InvalidArgument(_)) && msg.contains("public.s") && msg.contains("status"),
            "error must name table and column: {msg}"
        );
        assert!(
            ck.tables["public.s"].columns.iter().any(|(c, _, _)| c == "status"),
            "a refused DROP must not change the checkpoint"
        );
        assert_eq!(count_status("old"), 3, "a refused DROP must not touch the target");

        // DROP without spilled rows: the target column is dropped and reported as cleared.
        let (_bf, renamed, _rel, cleared) = runner
            .ensure_relation_schema_with_shutdown(&rel_dropped, &mut ck, &shutdown, None, false)
            .unwrap();
        assert!(renamed.is_empty());
        assert_eq!(cleared, vec!["status".to_string()]);
        strip_buffered_op_columns(&mut ops, "s", "public.s", &cleared);
        match &ops[0].1 {
            BufferedTxOp::Upsert { row, .. } => {
                assert!(!row.contains_key("status"), "pre-DROP value must be stripped: {row:?}");
                assert_eq!(row.get("id"), Some(&JsonValue::Int(2)));
            }
            other => panic!("unexpected op {other:?}"),
        }
        match &ops[1].1 {
            BufferedTxOp::Upsert { row, .. } => {
                assert_eq!(row.get("status"), Some(&JsonValue::String("keep".into())));
            }
            other => panic!("unexpected op {other:?}"),
        }

        // Re-ADD of the retired name while a spilled transaction may hold rows for `s`: fail closed.
        let err = runner
            .ensure_relation_schema_with_shutdown(&rel_readded, &mut ck, &shutdown, None, true)
            .expect_err("re-ADD with spilled rows for the target must fail closed");
        let msg = err.to_string();
        assert!(
            matches!(err, DbError::InvalidArgument(_)) && msg.contains("public.s") && msg.contains("status"),
            "error must name table and column: {msg}"
        );
        assert!(
            !ck.tables["public.s"].columns.iter().any(|(c, _, _)| c == "status"),
            "a refused re-ADD must not change the checkpoint"
        );

        // Re-ADD without spilled rows: the column comes back empty and is reported as cleared.
        let (_bf, _renamed, _rel, cleared) = runner
            .ensure_relation_schema_with_shutdown(&rel_readded, &mut ck, &shutdown, None, false)
            .unwrap();
        assert_eq!(cleared, vec!["status".to_string()]);

        // Commit applies the stripped op: id=2 reads NULL, as in PostgreSQL, never 'x' or 'old'.
        let BufferedTxOp::Upsert { row, .. } = &ops[0].1 else {
            panic!("unexpected op {:?}", ops[0].1);
        };
        let mut applied = row.clone();
        applied.insert("_peerdb_version".into(), JsonValue::Int(2));
        sink.insert_rows("s", vec![applied], "commit-s-clear").unwrap();
        assert_eq!(count_status("x"), 0, "stripped pre-DROP value must not reach the target");
        assert_eq!(count_status("old"), 0, "re-added column must not resurrect 'old'");
        let id2 = db
            .query("SELECT `status` FROM `s` FINAL WHERE `id` = 2")
            .unwrap();
        assert_eq!(id2.rows.len(), 1);
        assert_eq!(id2.rows[0][0], JsonValue::Null);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two sources routed to one destination: a column dropped (or dropped and re-added) in one
    /// source is stripped only from that source's buffered ops. The other source still has the
    /// column in PostgreSQL, so its buffered value is kept. An op without a source relation is
    /// matched by destination, and ops for another destination are left alone.
    #[test]
    fn stripped_columns_are_removed_only_from_ops_of_the_changed_source() {
        let op = |target: &str, source: Option<&str>, id: i64| -> (u32, BufferedTxOp) {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("status".into(), JsonValue::String(format!("s{id}")));
            (
                7,
                BufferedTxOp::Upsert {
                    target_table: target.to_string(),
                    pk_values: vec![("id".into(), JsonValue::Int(id))],
                    row,
                    is_insert: false,
                    source_key: source.map(str::to_string),
                },
            )
        };
        let mut ops = vec![
            op("events", Some("public.p1"), 1),
            op("events", Some("public.p2"), 2),
            op("events", None, 3),
            op("other", Some("public.p1"), 4),
        ];
        strip_buffered_op_columns(&mut ops, "events", "public.p1", &["status".to_string()]);
        let status_of = |idx: usize| match &ops[idx].1 {
            BufferedTxOp::Upsert { row, .. } => row.get("status").cloned(),
            other => panic!("unexpected op {other:?}"),
        };
        assert_eq!(status_of(0), None, "the changed source's value must be stripped");
        assert_eq!(
            status_of(1),
            Some(JsonValue::String("s2".into())),
            "a sibling source's value must be kept"
        );
        assert_eq!(status_of(2), None, "an op without a source is matched by destination");
        assert_eq!(
            status_of(3),
            Some(JsonValue::String("s4".into())),
            "ops for another destination must be left alone"
        );
    }

    #[test]
    fn test_tra94_unit_rename_rejected_without_pg_and_null_toast_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tra94_unit_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            dead_port,
            "postgres",
            "u",
            "p",
            "slot_94_u",
            "pub_94_u",
            dir.join("ck.pgcd"),
        );
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();

        let mut ck = PgMirrorCheckpoint {
            slot_name: "slot_94_u".into(),
            publication_name: "pub_94_u".into(),
            snapshot_complete: true,
            ..PgMirrorCheckpoint::default()
        };
        ck.tables.insert(
            "public.r".into(),
            PgMirroredTableMeta {
                schema: "public".into(),
                pg_table: "r".into(),
                target_table: "r".into(),
                pk_columns: vec!["id".into()],
                columns: vec![("id".into(), 20, false), ("a".into(), 25, true)],
                snapshot_completed: true,
                snapshot_rows: 1,
            },
        );
        let rel_renamed = PgRelation {
            rel_id: 2001,
            namespace: "public".into(),
            name: "r".into(),
            replica_identity: b'd',
            columns: vec![
                PgRelationColumn {
                    is_key: true,
                    name: "id".into(),
                    type_oid: 20,
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: false,
                    name: "b".into(),
                    type_oid: 25,
                    type_mod: -1,
                },
            ],
        };
        let err = runner
            .ensure_relation_schema(&rel_renamed, &mut ck)
            .expect_err("unverifiable potential RENAME COLUMN must fail closed");
        assert!(
            err.to_string().contains("RENAME COLUMN"),
            "expected RENAME COLUMN error, got: {err}"
        );

        let mut prev_row: CustomRow = BTreeMap::new();
        prev_row.insert("id".into(), JsonValue::Int(1));
        prev_row.insert("b".into(), JsonValue::Null);
        let toast_err = runner
            .build_row_from_tuple(
                &rel_renamed,
                &[PgTupleCol::Text("1".into()), PgTupleCol::UnchangedToast],
                Some(&prev_row),
                false,
            )
            .expect_err("UnchangedToast with NULL prior value must fail closed");
        assert!(
            matches!(toast_err, DbError::Corruption(_)),
            "expected Corruption on NULL TOAST hydration, got: {toast_err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra94_unit_buffered_ops_renamed_and_spill_holds_target() {
        let make_upsert = |tbl: &str, id: i64| -> BufferedTxOp {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("a".into(), JsonValue::String(format!("v{id}")));
            BufferedTxOp::Upsert {
                target_table: tbl.to_string(),
                pk_values: vec![("id".into(), JsonValue::Int(id))],
                row,
                is_insert: false,
                source_key: None,
            }
        };

        // In-RAM ops decoded under the pre-rename Relation are rewritten only for the target.
        let mut ops: Vec<(u32, BufferedTxOp)> = vec![
            (7, make_upsert("r", 1)),
            (7, make_upsert("other", 2)),
            (
                7,
                BufferedTxOp::Truncate {
                    target_table: "r".into(),
                    source_key: None,
                },
            ),
        ];
        rename_buffered_op_columns(&mut ops, "r", &[("a".to_string(), "b".to_string())]);
        match &ops[0].1 {
            BufferedTxOp::Upsert { row, .. } => {
                assert!(!row.contains_key("a"), "old key must be gone: {row:?}");
                assert_eq!(row.get("b"), Some(&JsonValue::String("v1".into())));
            }
            other => panic!("unexpected op {other:?}"),
        }
        match &ops[1].1 {
            BufferedTxOp::Upsert { row, .. } => {
                assert_eq!(row.get("a"), Some(&JsonValue::String("v2".into())));
                assert!(!row.contains_key("b"), "other tables must be untouched: {row:?}");
            }
            other => panic!("unexpected op {other:?}"),
        }

        // A spilled transaction that holds ops for `r` must be detected (rename fails closed).
        let dir = std::env::temp_dir().join(format!(
            "tdb_tra94_spill_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_tra94_spill",
            "pub_tra94_spill",
            dir.join("ck.pgcd"),
        );
        cfg.tx_spill_threshold_bytes = Some(1);
        let metrics = PgMirrorMetrics::default();
        let mut tx = InFlightTx::new_active(42);
        assert!(!tx.spill_may_hold_target("r"), "unspilled tx must answer false");
        tx.push_op(42, make_upsert("r", 1), &cfg, &metrics).unwrap();
        assert!(tx.is_spilled());
        assert!(tx.spill_may_hold_target("r"));
        assert!(!tx.spill_may_hold_target("other"));
        tx.cleanup_spill_file();
        assert!(!tx.spill_may_hold_target("r"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra251_unit_sqlstate_55000_is_fatal_and_secret_redaction() {
        // Build PG ErrorResponse payload: S=ERROR, C=55000, M=slot invalidated
        let mut payload = Vec::new();
        payload.push(b'S');
        payload.extend_from_slice(b"ERROR\0");
        payload.push(b'C');
        payload.extend_from_slice(b"55000\0");
        payload.push(b'M');
        payload.extend_from_slice(b"can no longer get changes from replication slot \"s\"\0");
        payload.push(0);

        let err = parse_pg_error_response(&payload);
        assert!(
            is_fatal_cdc_error(&err),
            "SQLSTATE 55000 ErrorResponse must be classified as fatal, got: {err:?}"
        );

        let mut payload_42704 = Vec::new();
        payload_42704.push(b'S');
        payload_42704.extend_from_slice(b"ERROR\0");
        payload_42704.push(b'C');
        payload_42704.extend_from_slice(b"42704\0");
        payload_42704.push(b'M');
        payload_42704.extend_from_slice(b"replication slot \"s\" does not exist\0");
        payload_42704.push(0);
        let err2 = parse_pg_error_response(&payload_42704);
        assert!(
            is_fatal_cdc_error(&err2),
            "SQLSTATE 42704 ErrorResponse must be classified as fatal, got: {err2:?}"
        );

        let redacted = redact_error_secrets(
            "connect failed for postgres://admin:s3cr3t@10.0.0.1:5432/db password=other_secret",
        );
        assert!(!redacted.contains("s3cr3t"));
        assert!(!redacted.contains("other_secret"));
        assert!(redacted.contains("***"));
    }

    /// TRA-251 acceptance check 4 (positive controls for the slot-state gate): a healthy slot
    /// (`reserved`, `extended`, or no `wal_status` column before PG 13) passes with no alert;
    /// `unreserved` passes but raises the lag alert; a dropped slot keeps the existing
    /// "no longer exists" fatal Corruption.
    #[test]
    fn test_tra251_slot_state_gate_positive_controls() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tra251_slot_gate_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_gate_251",
            "pub_gate_251",
            dir.join("ck.pgcd"),
        );
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();
        let lsn = 0x16B_3748u64;

        for wal_status in [Some("reserved"), Some("extended"), None] {
            let healthy = PgSlotStatus {
                exists: true,
                wal_status: wal_status.map(str::to_string),
                ..PgSlotStatus::default()
            };
            if let Err(e) = runner.validate_slot_usable_for_streaming(&healthy, lsn) {
                panic!("healthy slot (wal_status={wal_status:?}) must pass the gate, got {e:?}");
            }
            assert!(
                !runner.metrics.lag_alert_active.load(Ordering::Acquire),
                "healthy slot (wal_status={wal_status:?}) must not raise the lag alert"
            );
        }

        let unreserved = PgSlotStatus {
            exists: true,
            wal_status: Some("unreserved".to_string()),
            ..PgSlotStatus::default()
        };
        if let Err(e) = runner.validate_slot_usable_for_streaming(&unreserved, lsn) {
            panic!("wal_status=unreserved can still recover and must not stop the mirror, got {e:?}");
        }
        assert!(
            runner.metrics.lag_alert_active.load(Ordering::Acquire),
            "wal_status=unreserved must raise the lag alert"
        );

        let missing = PgSlotStatus::default();
        let err = runner
            .validate_slot_usable_for_streaming(&missing, lsn)
            .expect_err("a dropped slot after snapshot_complete must fail closed");
        assert!(
            matches!(err, DbError::Corruption(_)),
            "dropped slot must be Corruption, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("'slot_gate_251' no longer exists")
                && msg.contains("confirmed_flush_lsn=0/16B3748")
                && msg.contains("re-bootstrap"),
            "dropped-slot error must name the slot, the LSN and re-bootstrap, got: {msg}"
        );
        assert!(is_fatal_cdc_error(&err), "dropped-slot error must be fatal");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra34_spill_toast_offset_index_o1_subxid_truncate_delete_encrypted_and_overflow() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tra34_idx_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ck_path = dir.join("ck.pgcd");
        let kr = Arc::new(KeyRing::new(1, [0xA5u8; 32]));
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_tra34_idx",
            "pub_tra34_idx",
            &ck_path,
        );
        cfg.tx_spill_threshold_bytes = Some(1);
        cfg.key_ring = Some(Arc::clone(&kr));
        let metrics = PgMirrorMetrics::default();

        let make_upsert = |tbl: &str, id: i64, toast: &str| -> BufferedTxOp {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("big".into(), JsonValue::String(toast.to_string()));
            BufferedTxOp::Upsert {
                target_table: tbl.to_string(),
                pk_values: vec![("id".into(), JsonValue::Int(id))],
                row,
                is_insert: false,
                source_key: None,
            }
        };
        let make_delete = |tbl: &str, id: i64| -> BufferedTxOp {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            BufferedTxOp::Delete {
                target_table: tbl.to_string(),
                pk_values: vec![("id".into(), JsonValue::Int(id))],
                row,
                source_key: None,
            }
        };

        // 1. 5,200 spilled encrypted ops + O(1) indexed TOAST lookups (0 full scans!)
        let mut tx = InFlightTx::new_active(100);
        let t0 = Instant::now();
        for i in 1..=5_200i64 {
            let toast = format!("toast_payload_{i:05}");
            tx.push_op(100, make_upsert("docs", i, &toast), &cfg, &metrics)
                .unwrap();
        }
        assert!(tx.is_spilled());

        // Untouched key must return Ok(None) in O(1) with ZERO disk reads!
        let reads_before = tx.spill_offset_reads;
        let miss = tx
            .find_latest_op_for_toast(
                "docs",
                &[("id".into(), JsonValue::Int(999_999))],
                Some(&kr),
                |_| Ok(()),
            )
            .unwrap();
        assert!(miss.is_none());
        assert_eq!(tx.spill_offset_reads, reads_before);
        assert_eq!(tx.spill_full_scans, 0);

        // Perform 5,200 TOAST lookups across all spilled keys in O(1) each!
        for i in 1..=5_200i64 {
            let found = tx
                .find_latest_op_for_toast(
                    "docs",
                    &[("id".into(), JsonValue::Int(i))],
                    Some(&kr),
                    |_| Ok(()),
                )
                .unwrap()
                .expect("key must exist in TX")
                .expect("key must be an upsert");
            assert_eq!(
                found.get("big"),
                Some(&JsonValue::String(format!("toast_payload_{i:05}")))
            );
        }
        assert_eq!(
            tx.spill_full_scans, 0,
            "TRA-34: 5,200 spilled TOAST lookups must NOT perform full scans"
        );
        assert_eq!(tx.spill_offset_reads, 5_200);
        assert!(
            t0.elapsed() < Duration::from_secs(15),
            "TRA-34: 5,200 spilled TOAST lookups took too long: {:?}",
            t0.elapsed()
        );

        // 2. Subtransaction savepoint rollback (aborted overwrite + aborted TRUNCATE) restores exact prior TOAST!
        tx.push_op(101, make_upsert("docs", 42, "aborted_subxid_v2"), &cfg, &metrics)
            .unwrap();
        tx.push_op(
            101,
            BufferedTxOp::Truncate {
                target_table: "docs".into(),
                source_key: None,
            },
            &cfg,
            &metrics,
        )
        .unwrap();
        // Before abort, TRUNCATE in subxid 101 hides id=42 in O(1) without disk read.
        let reads_pre_trunc = tx.spill_offset_reads;
        assert_eq!(
            tx.find_latest_op_for_toast(
                "docs",
                &[("id".into(), JsonValue::Int(42))],
                Some(&kr),
                |_| Ok(()),
            )
            .unwrap(),
            Some(None)
        );
        assert_eq!(tx.spill_offset_reads, reads_pre_trunc);

        // Now abort subxid 101: both the overwrite and the TRUNCATE vanish; id=42 recovers original TOAST!
        tx.abort_subxid(101);
        let recovered = tx
            .find_latest_op_for_toast(
                "docs",
                &[("id".into(), JsonValue::Int(42))],
                Some(&kr),
                |_| Ok(()),
            )
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            recovered.get("big"),
            Some(&JsonValue::String("toast_payload_00042".into()))
        );
        assert_eq!(tx.spill_full_scans, 0);

        // 3. DELETE barrier returns Ok(Some(None)) in O(1) without disk read; subsequent Upsert wins!
        tx.push_op(100, make_delete("docs", 42), &cfg, &metrics)
            .unwrap();
        let reads_pre_del = tx.spill_offset_reads;
        assert_eq!(
            tx.find_latest_op_for_toast(
                "docs",
                &[("id".into(), JsonValue::Int(42))],
                Some(&kr),
                |_| Ok(()),
            )
            .unwrap(),
            Some(None)
        );
        assert_eq!(tx.spill_offset_reads, reads_pre_del);
        tx.push_op(100, make_upsert("docs", 42, "resurrected_42"), &cfg, &metrics)
            .unwrap();
        let res42 = tx
            .find_latest_op_for_toast(
                "docs",
                &[("id".into(), JsonValue::Int(42))],
                Some(&kr),
                |_| Ok(()),
            )
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            res42.get("big"),
            Some(&JsonValue::String("resurrected_42".into()))
        );

        // 4. Active TRUNCATE barrier hides earlier keys AND untouched keys in O(1) with 0 disk reads;
        //    post-TRUNCATE Upsert is visible.
        tx.push_op(
            100,
            BufferedTxOp::Truncate {
                target_table: "docs".into(),
                source_key: None,
            },
            &cfg,
            &metrics,
        )
        .unwrap();
        let reads_post_trunc = tx.spill_offset_reads;
        assert_eq!(
            tx.find_latest_op_for_toast(
                "docs",
                &[("id".into(), JsonValue::Int(42))],
                Some(&kr),
                |_| Ok(()),
            )
            .unwrap(),
            Some(None)
        );
        assert_eq!(
            tx.find_latest_op_for_toast(
                "docs",
                &[("id".into(), JsonValue::Int(888_888))],
                Some(&kr),
                |_| Ok(()),
            )
            .unwrap(),
            Some(None)
        );
        assert_eq!(tx.spill_offset_reads, reads_post_trunc);
        tx.push_op(100, make_upsert("docs", 42, "after_trunc_42"), &cfg, &metrics)
            .unwrap();
        let after_t = tx
            .find_latest_op_for_toast(
                "docs",
                &[("id".into(), JsonValue::Int(42))],
                Some(&kr),
                |_| Ok(()),
            )
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            after_t.get("big"),
            Some(&JsonValue::String("after_trunc_42".into()))
        );
        assert_eq!(tx.spill_full_scans, 0);

        // 5. Tampered spill frame must fail closed with Corruption during indexed TOAST lookup!
        tx.spill_writer.as_mut().unwrap().flush().unwrap();
        let spill_path = tx.spill_path.clone().unwrap();
        let mut raw = std::fs::read(&spill_path).unwrap();
        let last_idx = raw.len() - 1;
        raw[last_idx] ^= 0xFF;
        std::fs::write(&spill_path, &raw).unwrap();
        let tamper_err = tx
            .find_latest_op_for_toast(
                "docs",
                &[("id".into(), JsonValue::Int(42))],
                Some(&kr),
                |_| Ok(()),
            )
            .expect_err("tampered spill frame must fail closed during TOAST lookup");
        assert!(
            matches!(tamper_err, DbError::Corruption(_)),
            "expected Corruption, got: {tamper_err:?}"
        );
        drop(tx);

        // 6. Exceeding the in-RAM index cap promotes transparently to the fixed-RAM disk-backed
        //    hash-chain index (zero full scans, O(1) lookups for hits, misses, subxid aborts,
        //    DELETE barriers, and >64 TRUNCATE barriers!).
        let mut tx_ov = InFlightTx::new_active(200);
        tx_ov.spill_pk_index_limit = 3;
        for i in 1..=200i64 {
            tx_ov
                .push_op(
                    200,
                    make_upsert("docs", i, &format!("ov_payload_{i}")),
                    &cfg,
                    &metrics,
                )
                .unwrap();
        }
        assert!(tx_ov.spill_disk_index.is_some());
        assert!(tx_ov.spill_pk_index.is_empty());
        assert!(!tx_ov.spill_index_overflowed);
        let idx_path = tx_ov.spill_disk_index.as_ref().unwrap().path.clone();
        assert!(idx_path.exists());

        // Pre-overflow (id=2), post-overflow (id=150), and untouched (id=9999) keys all resolve
        // in O(1) with ZERO full scans!
        for check_id in [2i64, 5, 150, 200] {
            let ov_row = tx_ov
                .find_latest_op_for_toast(
                    "docs",
                    &[("id".into(), JsonValue::Int(check_id))],
                    Some(&kr),
                    |_| Ok(()),
                )
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(
                ov_row.get("big"),
                Some(&JsonValue::String(format!("ov_payload_{check_id}")))
            );
        }
        assert_eq!(
            tx_ov
                .find_latest_op_for_toast(
                    "docs",
                    &[("id".into(), JsonValue::Int(9999))],
                    Some(&kr),
                    |_| Ok(()),
                )
                .unwrap(),
            None
        );
        // Subxid abort after disk promotion restores prior payload with 0 full scans!
        tx_ov
            .push_op(201, make_upsert("docs", 5, "aborted_disk_v2"), &cfg, &metrics)
            .unwrap();
        tx_ov.abort_subxid(201);
        let restored = tx_ov
            .find_latest_op_for_toast(
                "docs",
                &[("id".into(), JsonValue::Int(5))],
                Some(&kr),
                |_| Ok(()),
            )
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            restored.get("big"),
            Some(&JsonValue::String("ov_payload_5".into()))
        );
        // >64 distinct-subxid TRUNCATE barriers on one table must NOT trigger full scans!
        for sx in 300u32..380u32 {
            tx_ov
                .push_op(
                    sx,
                    BufferedTxOp::Truncate {
                        target_table: "other_tbl".into(),
                        source_key: None,
                    },
                    &cfg,
                    &metrics,
                )
                .unwrap();
        }
        assert!(!tx_ov.spill_index_overflowed);
        assert_eq!(
            tx_ov.spill_full_scans, 0,
            "disk-backed spill index must avoid O(N^2) full scans even past cap and >64 truncates"
        );

        drop(tx_ov);
        assert!(
            !idx_path.exists(),
            "disk-backed spill index file must be cleaned up on InFlightTx drop"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `TRA-34`: a key written from more than `MAX_SPILL_PK_PREV_DEPTH + 1` distinct savepoint
    /// subxids is marked dirty and loses the versions between its RAM stack and its top. When
    /// its newest version is aborted (before or after promotion to the on-disk index), the lookup
    /// must take the exact full scan (with its per-frame keepalive hook) instead of returning an
    /// older surviving version.
    #[test]
    fn test_tra34_dirty_key_aborted_top_falls_back_to_exact_full_scan() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tra34_dirty_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_tra34_dirty",
            "pub_tra34_dirty",
            dir.join("ck.pgcd"),
        );
        cfg.tx_spill_threshold_bytes = Some(1);
        let metrics = PgMirrorMetrics::default();
        let upsert = |id: i64, body: &str| -> BufferedTxOp {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("big".into(), JsonValue::String(body.to_string()));
            BufferedTxOp::Upsert {
                target_table: "docs".into(),
                pk_values: vec![("id".into(), JsonValue::Int(id))],
                row,
                is_insert: false,
                source_key: None,
            }
        };
        let pk7 = [("id".to_string(), JsonValue::Int(7))];
        let dirty_key = ("docs".to_string(), pk_canonical_key(&pk7));
        // id=7 written from subxids 1001..=1018 (bodies v01..v18): the RAM stack keeps v01..v16,
        // v17 is dropped from the index (only the spill file holds it) and the key is dirty.
        let write_18 = |tx: &mut InFlightTx| {
            for n in 1..=18u32 {
                tx.push_op(1000 + n, upsert(7, &format!("v{n:02}")), &cfg, &metrics)
                    .unwrap();
            }
            assert!(tx.is_spilled());
            assert!(tx.spill_dirty_keys.contains(&dirty_key));
        };
        // Three more keys with `spill_pk_index_limit = 3` promote the index to disk.
        let promote = |tx: &mut InFlightTx| {
            for id in 101..=103i64 {
                tx.push_op(1000, upsert(id, &format!("other_{id}")), &cfg, &metrics)
                    .unwrap();
            }
            assert!(tx.spill_disk_index.is_some(), "index must be promoted to disk");
            assert!(tx.spill_pk_index.is_empty());
            assert!(!tx.spill_index_overflowed);
            assert!(
                tx.spill_dirty_keys.contains(&dirty_key),
                "the dirty mark must survive promotion"
            );
        };
        let lookup_body = |tx: &mut InFlightTx, scanned: &mut u64| -> String {
            let row = tx
                .find_latest_op_for_toast("docs", &pk7, None, |_| {
                    *scanned += 1;
                    Ok(())
                })
                .unwrap()
                .expect("key must exist in TX")
                .expect("key must be an upsert");
            match row.get("big") {
                Some(JsonValue::String(s)) => s.clone(),
                other => panic!("unexpected body {other:?}"),
            }
        };

        // A. Newest version aborted AFTER promotion: the disk walk skips aborted v18 and must not
        //    return v16; it falls back to the full scan, which finds v17.
        let mut tx_a = InFlightTx::new_active(1000);
        tx_a.spill_pk_index_limit = 3;
        write_18(&mut tx_a);
        promote(&mut tx_a);
        tx_a.abort_subxid(1018);
        let mut scanned_a = 0u64;
        assert_eq!(lookup_body(&mut tx_a, &mut scanned_a), "v17");
        assert_eq!(tx_a.spill_full_scans, 1);
        // 21 frames, minus the aborted v18 frame, which the scan skips before the hook.
        assert_eq!(scanned_a, 20);
        // An error from the per-frame keepalive hook aborts the scan (fail closed, no stale row).
        let hook_err = tx_a
            .find_latest_op_for_toast("docs", &pk7, None, |_| {
                Err(DbError::Storage("standby keepalive failed".into()))
            })
            .expect_err("a keepalive hook error must propagate out of the full scan");
        assert!(
            matches!(hook_err, DbError::Storage(ref m) if m.contains("keepalive")),
            "unexpected error: {hook_err:?}"
        );
        assert_eq!(tx_a.spill_full_scans, 2);
        drop(tx_a);

        // B. Newest version aborted BEFORE promotion: promotion keeps the dirty key's aborted
        //    entry so the walk still sees the abort and takes the full scan.
        let mut tx_b = InFlightTx::new_active(1000);
        tx_b.spill_pk_index_limit = 3;
        write_18(&mut tx_b);
        tx_b.abort_subxid(1018);
        promote(&mut tx_b);
        let mut scanned_b = 0u64;
        assert_eq!(lookup_body(&mut tx_b, &mut scanned_b), "v17");
        assert_eq!(tx_b.spill_full_scans, 1);
        assert_eq!(scanned_b, 20);
        drop(tx_b);

        // C. No promotion: the in-RAM lookup of a dirty key with an aborted top scans in full.
        let mut tx_c = InFlightTx::new_active(1000);
        write_18(&mut tx_c);
        tx_c.abort_subxid(1018);
        assert!(tx_c.spill_disk_index.is_none());
        let mut scanned_c = 0u64;
        assert_eq!(lookup_body(&mut tx_c, &mut scanned_c), "v17");
        assert_eq!(tx_c.spill_full_scans, 1);
        assert_eq!(scanned_c, 17);
        drop(tx_c);

        // D. A dirty key whose newest version is live stays an O(1) indexed read after promotion;
        //    once a post-promotion write and v18 are both aborted, the full scan finds v17.
        let mut tx_d = InFlightTx::new_active(1000);
        tx_d.spill_pk_index_limit = 3;
        write_18(&mut tx_d);
        promote(&mut tx_d);
        let mut scanned_d = 0u64;
        assert_eq!(lookup_body(&mut tx_d, &mut scanned_d), "v18");
        assert_eq!(tx_d.spill_full_scans, 0);
        assert_eq!(scanned_d, 0);
        tx_d.push_op(1019, upsert(7, "v19"), &cfg, &metrics).unwrap();
        tx_d.abort_subxid(1019);
        tx_d.abort_subxid(1018);
        assert_eq!(lookup_body(&mut tx_d, &mut scanned_d), "v17");
        assert_eq!(tx_d.spill_full_scans, 1);
        // 22 frames, minus the aborted v18 and v19 frames.
        assert_eq!(scanned_d, 20);
        drop(tx_d);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra373_lag_fallback_without_fresh_reading_keeps_measured_backlog() {
        const MIB: u64 = 1024 * 1024;
        let cap = Some(64 * MIB);

        // The COPY-phase sampler measured 100 MiB of retained WAL past the consistent point.
        let m = PgMirrorMetrics::default();
        let consistent = 0x4000_0000u64;
        m.update_lag(consistent + 100 * MIB, consistent, cap);
        assert!(m.lag_alert_active.load(Ordering::Acquire));

        // The post-COPY reading fails. IDENTIFY_SYSTEM ran before the slot existed, so its
        // position is below the consistent point; the old fallback derived lag 0 from it.
        m.update_lag_from_best_known(consistent - 4096, consistent, cap);
        assert_eq!(
            m.wal_lag_bytes.load(Ordering::Acquire),
            100 * MIB,
            "TRA-373: a failed post-COPY reading must not overwrite the measured backlog with 0"
        );
        assert!(m.lag_alert_active.load(Ordering::Acquire));
        assert_eq!(
            m.server_wal_end_lsn.load(Ordering::Acquire),
            consistent + 100 * MIB
        );
        assert_eq!(m.confirmed_flush_lsn.load(Ordering::Acquire), consistent);

        // A new process on warm restart with no reading yet: IDENTIFY_SYSTEM's position past the
        // checkpoint is a real lower bound of the backlog.
        let fresh = PgMirrorMetrics::default();
        let ck_lsn = 0x8000_0000u64;
        fresh.update_lag_from_best_known(ck_lsn + 80 * MIB, ck_lsn, cap);
        assert_eq!(fresh.wal_lag_bytes.load(Ordering::Acquire), 80 * MIB);
        assert!(fresh.lag_alert_active.load(Ordering::Acquire));
        assert_eq!(
            fresh.server_wal_end_lsn.load(Ordering::Acquire),
            ck_lsn + 80 * MIB
        );

        // Nothing known past the confirmed point: lag 0, alert off, and a non-zero WAL end.
        let unknown = PgMirrorMetrics::default();
        unknown.update_lag_from_best_known(ck_lsn - 1, ck_lsn, cap);
        assert_eq!(unknown.wal_lag_bytes.load(Ordering::Acquire), 0);
        assert!(!unknown.lag_alert_active.load(Ordering::Acquire));
        assert_eq!(unknown.server_wal_end_lsn.load(Ordering::Acquire), ck_lsn);
    }

    #[test]
    fn test_tra33_remote_http_single_row_over_64mib_fatal_and_content_bound_keys() {
        // 1. Single serialized NDJSON row > 64 MiB must fail immediately with fatal PayloadTooLarge
        //    BEFORE attempting any HTTP POST (target port is closed so any socket dial would return Io!).
        let closed_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let sink = RemoteHttpTrajectDbSink::from_url(
            &format!("http://127.0.0.1:{closed_port}"),
            None,
            None,
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap();
        let mut oversized_row: CustomRow = BTreeMap::new();
        oversized_row.insert("id".into(), JsonValue::Int(1));
        oversized_row.insert(
            "blob".into(),
            JsonValue::String("x".repeat(crate::server::http::MAX_DECOMPRESSED_HTTP_BODY_BYTES + 64)),
        );
        let err = sink
            .insert_rows("big_tbl", vec![oversized_row], "ik-oversized")
            .expect_err("single >64 MiB NDJSON row must fail immediately with PayloadTooLarge");
        assert!(
            matches!(err, DbError::PayloadTooLarge(_)),
            "expected PayloadTooLarge, got: {err:?}"
        );
        assert!(
            is_fatal_cdc_error(&err),
            "PayloadTooLarge must be classified as fatal CDC error: {err:?}"
        );

        // 2. Content-bound BLAKE3 Idempotency-Keys: compact, deterministic, sensitive to batch
        //    grouping, row contents, table, slot, and truncate epoch.
        let make_row = |id: i64, ver: i64| -> CustomRow {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(id));
            r.insert("_peerdb_version".into(), JsonValue::Int(ver));
            r
        };
        let r1 = make_row(1, 100);
        let r2 = make_row(2, 200);
        let long_slot = "s".repeat(63);
        let long_tbl = "t".repeat(63);
        let k_pair = build_cdc_chunk_idempotency_key(
            "wal",
            &long_slot,
            &long_tbl,
            0,
            &[r1.clone(), r2.clone()],
        );
        let k_pair_same = build_cdc_chunk_idempotency_key(
            "wal",
            &long_slot,
            &long_tbl,
            0,
            &[r1.clone(), r2.clone()],
        );
        let k_only_r1 = build_cdc_chunk_idempotency_key(
            "wal",
            &long_slot,
            &long_tbl,
            0,
            std::slice::from_ref(&r1),
        );
        let k_only_r2 = build_cdc_chunk_idempotency_key(
            "wal",
            &long_slot,
            &long_tbl,
            0,
            std::slice::from_ref(&r2),
        );
        let k_post_trunc = build_cdc_chunk_idempotency_key(
            "wal",
            &long_slot,
            &long_tbl,
            1,
            &[r1.clone(), r2.clone()],
        );
        let k_other_tbl = build_cdc_chunk_idempotency_key(
            "wal",
            &long_slot,
            "other_tbl",
            0,
            &[r1.clone(), r2.clone()],
        );
        let k_other_slot = build_cdc_chunk_idempotency_key(
            "wal",
            "other_slot",
            &long_tbl,
            0,
            &[r1, r2],
        );

        assert!(
            k_pair.len() <= 128,
            "content-bound key must stay compact (< 256 byte HTTP cap), got len={}",
            k_pair.len()
        );
        assert_eq!(k_pair, k_pair_same);
        assert_ne!(k_pair, k_only_r1);
        assert_ne!(k_pair, k_only_r2);
        assert_ne!(k_only_r1, k_only_r2);
        assert_ne!(k_pair, k_post_trunc);
        assert_ne!(k_pair, k_other_tbl);
        assert_ne!(k_pair, k_other_slot);

        // 3. Cross-process crash-replay after TRUNCATE: even if the process-local static counter
        //    starts fresh at 0 in a new OS process, `next_truncate_epoch(0)` draws fresh OS CSPRNG
        //    entropy so post-TRUNCATE keys never collide across process restarts!
        PG_CDC_TRUNCATE_EPOCH.store(0, Ordering::SeqCst);
        let e1 = next_truncate_epoch(0);
        PG_CDC_TRUNCATE_EPOCH.store(0, Ordering::SeqCst);
        let e2 = next_truncate_epoch(0);
        assert_ne!(e1, 0);
        assert_ne!(e2, 0);
        assert_ne!(
            e1, e2,
            "TRA-33: next_truncate_epoch must use OS CSPRNG entropy across fresh process restarts"
        );
        let k_proc1 = build_cdc_chunk_idempotency_key("wal", &long_slot, &long_tbl, e1, &[make_row(20, 400)]);
        let k_proc2 = build_cdc_chunk_idempotency_key("wal", &long_slot, &long_tbl, e2, &[make_row(20, 400)]);
        assert!(k_proc1.len() <= 128 && k_proc2.len() <= 128);
        assert_ne!(k_proc1, k_proc2);
    }

    #[cfg(unix)]
    #[test]
    fn tra31_unreadable_checkpoint_is_error_not_missing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_ck_unreadable_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ck.pgcd");
        PgMirrorCheckpoint::default().save(&path, None, None).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let still_visible = std::fs::metadata(&path).is_ok();
        let res = PgMirrorCheckpoint::load(&path, None, None);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        if still_visible {
            // Running as root: directory permissions are not enforced.
            return;
        }
        assert!(
            res.is_err(),
            "an unreadable checkpoint must be an error, not a missing checkpoint"
        );
    }

    fn tra154_meta(tbl: &str, target: &str) -> PgMirroredTableMeta {
        PgMirroredTableMeta {
            schema: "public".into(),
            pg_table: tbl.into(),
            target_table: target.into(),
            pk_columns: vec!["id".into()],
            columns: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            snapshot_completed: true,
            snapshot_rows: 0,
        }
    }

    #[test]
    fn test_spill_scoped_key_prevents_flip_flop_and_count_err_paths() {
        // 1. Cross-chunk flip-flop (A -> B -> A) at identical end_lsn produces distinct scoped keys,
        //    while exact replay of the same chunk produces the exact same key (< 128 bytes).
        let mut row_a: CustomRow = BTreeMap::new();
        row_a.insert("id".into(), JsonValue::Int(1));
        row_a.insert("v".into(), JsonValue::String("A".into()));
        row_a.insert("_peerdb_version".into(), JsonValue::Int(500));
        let k_chunk0 = build_cdc_scoped_chunk_idempotency_key(
            "spill",
            "slot_ff",
            "tbl",
            0,
            Some((500, 0, 0, 1)),
            std::slice::from_ref(&row_a),
        );
        let k_chunk0_replay = build_cdc_scoped_chunk_idempotency_key(
            "spill",
            "slot_ff",
            "tbl",
            0,
            Some((500, 0, 0, 1)),
            std::slice::from_ref(&row_a),
        );
        let k_chunk2 = build_cdc_scoped_chunk_idempotency_key(
            "spill",
            "slot_ff",
            "tbl",
            0,
            Some((500, 2, 4, 5)),
            std::slice::from_ref(&row_a),
        );
        assert!(k_chunk0.len() <= 128 && k_chunk2.len() <= 128);
        assert_eq!(k_chunk0, k_chunk0_replay);
        assert_ne!(
            k_chunk0, k_chunk2,
            "identical row payload in a later spill chunk must get a distinct Idempotency-Key"
        );

        // 2. count_live_rows must return Err (never silently 0) on a missing table.
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_cnt_err_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink = LocalTrajectDbSink::new(db);
        let err = sink
            .count_live_rows("does_not_exist_tbl", "_peerdb_is_deleted")
            .expect_err("count_live_rows on missing table must return Err, never 0");
        assert!(!err.to_string().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra154_count_cells_fail_closed_on_non_integer_and_unparseable_counts() {
        // 1. Local sink `COUNT(*)` cell, as parsed by `LocalTrajectDbSink::count_live_rows`.
        assert_eq!(
            local_live_row_count_from_cell("t", Some(&JsonValue::Int(7))).unwrap(),
            7
        );
        for bad in [
            JsonValue::String("not-a-count".into()),
            JsonValue::Float(1.5),
            JsonValue::Bool(true),
            JsonValue::Null,
        ] {
            let err = local_live_row_count_from_cell("t", Some(&bad))
                .expect_err("a non-integer local COUNT(*) cell must return Err, never 0");
            assert!(err.to_string().contains("non-integer cell"), "{err}");
        }
        let err = local_live_row_count_from_cell("t", Some(&JsonValue::Int(-1)))
            .expect_err("a negative local COUNT(*) cell must return Err");
        assert!(err.to_string().contains("negative count"), "{err}");
        let err = local_live_row_count_from_cell("t", None)
            .expect_err("a missing local COUNT(*) cell must return Err");
        assert!(err.to_string().contains("no count cell"), "{err}");

        // 2. PostgreSQL `COUNT(*)` text cell, as parsed by `PgMirrorRunner::verify_parity`.
        assert_eq!(
            parse_pg_count_cell("public", "t", Some(" 42 ")).unwrap(),
            42
        );
        for bad in ["", "abc", "-1", "1.5", "12abc"] {
            let err = parse_pg_count_cell("public", "t", Some(bad))
                .expect_err("an unparseable PostgreSQL COUNT(*) must return Err, never 0");
            assert!(err.to_string().contains("unparseable count"), "{err}");
            assert!(err.to_string().contains("public.t"), "{err}");
        }
        let err = parse_pg_count_cell("public", "t", None)
            .expect_err("a missing PostgreSQL COUNT(*) value must return Err");
        assert!(err.to_string().contains("returned no value"), "{err}");

        // 3. The local sink still counts live rows of a real mirror table through the helper.
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_cnt_ok_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink = LocalTrajectDbSink::new(db);
        let compat = PgCdcCompatColumns::PeerDb;
        let cnt_cols: [(String, u32, bool); 2] =
            [("id".to_string(), 20, false), ("v".to_string(), 25, true)];
        let cnt_pks: [String; 1] = ["id".to_string()];
        let ddl = build_create_mirror_table_ddl("cnt_ok", &cnt_cols, &cnt_pks, compat).unwrap();
        sink.execute_ddl(&ddl).unwrap();
        let rows: Vec<CustomRow> = [(1i64, 0i64), (2, 0), (3, 1)]
            .into_iter()
            .map(|(id, del)| {
                let mut r: CustomRow = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(id));
                r.insert("v".into(), JsonValue::String(format!("v{id}")));
                r.insert(compat.version_col().to_string(), JsonValue::Int(10));
                r.insert(compat.is_deleted_col().to_string(), JsonValue::Int(del));
                r
            })
            .collect();
        sink.insert_rows("cnt_ok", rows, "seed-cnt-ok").unwrap();
        assert_eq!(
            sink.count_live_rows("cnt_ok", compat.is_deleted_col()).unwrap(),
            2,
            "the deleted row must not be counted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rename_alias_replay_and_shared_destination_retype_guard() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_rename_alias_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(TrajectDb::open(crate::engine::DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            dead_port,
            "postgres",
            "u",
            "p",
            "slot_ra",
            "pub_ra",
            dir.join("ck.pgcd"),
        );
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.table_route_overrides
            .insert("public.p1".into(), "shared_t".into());
        cfg.table_route_overrides
            .insert("public.p2".into(), "shared_t".into());
        let runner = PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap();

        // 1. PgTableColumnDdlState rename_aliases JSON round-trip + crash-replay Relation rewrite:
        //    checkpoint already has renamed column `b` with alias `a -> b`; replaying historical
        //    Relation(id, a) must rewrite effective_rel to (id, b) and keep column `b` intact.
        sink.execute_ddl(
            "CREATE TABLE IF NOT EXISTS `r_alias` (\
             `id` Int64, `b` Nullable(String), `_peerdb_version` Int64\
             ) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY (`id`)",
        )
        .unwrap();
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(1));
        r.insert("b".into(), JsonValue::String("preserved".into()));
        r.insert("_peerdb_version".into(), JsonValue::Int(1));
        sink.insert_rows("r_alias", vec![r], "seed-ra").unwrap();

        let mut ddl = PgTableColumnDdlState::default();
        ddl.attnums.insert("id".into(), 1);
        ddl.attnums.insert("b".into(), 2);
        ddl.rename_aliases.insert("a".into(), "b".into());
        let roundtripped = PgTableColumnDdlState::from_json(&ddl.to_json());
        assert_eq!(roundtripped, ddl);

        let mut ck = PgMirrorCheckpoint {
            slot_name: "slot_ra".into(),
            publication_name: "pub_ra".into(),
            snapshot_complete: true,
            ..PgMirrorCheckpoint::default()
        };
        ck.tables.insert(
            "public.r_alias".into(),
            PgMirroredTableMeta {
                schema: "public".into(),
                pg_table: "r_alias".into(),
                target_table: "r_alias".into(),
                pk_columns: vec!["id".into()],
                columns: vec![("id".into(), 20, false), ("b".into(), 25, true)],
                snapshot_completed: true,
                snapshot_rows: 1,
            },
        );
        ck.table_column_ddl.insert("public.r_alias".into(), ddl);

        let pre_rename_rel = PgRelation {
            rel_id: 3001,
            namespace: "public".into(),
            name: "r_alias".into(),
            replica_identity: b'd',
            columns: vec![
                PgRelationColumn {
                    is_key: true,
                    name: "id".into(),
                    type_oid: 20,
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: false,
                    name: "a".into(),
                    type_oid: 25,
                    type_mod: -1,
                },
            ],
        };
        let shutdown = AtomicBool::new(false);
        let (_bf, renamed, eff_rel, cleared) = runner
            .ensure_relation_schema_with_shutdown(&pre_rename_rel, &mut ck, &shutdown, None, false)
            .expect("replayed pre-rename Relation must translate via rename_aliases without dropping b");
        assert!(renamed.is_empty());
        assert!(cleared.is_empty(), "a replayed pre-rename Relation must not clear any column");
        assert_eq!(eff_rel.columns[1].name, "b");
        let val = db
            .query("SELECT b FROM `r_alias` FINAL WHERE id = 1")
            .unwrap()
            .rows[0][0]
            .clone();
        assert_eq!(val, JsonValue::String("preserved".into()));

        // 2. Non-coercible retype on a shared destination must fail closed without truncating siblings.
        ck.tables.insert(
            "public.p1".into(),
            PgMirroredTableMeta {
                schema: "public".into(),
                pg_table: "p1".into(),
                target_table: "shared_t".into(),
                pk_columns: vec!["id".into()],
                columns: vec![("id".into(), 23, false), ("amount".into(), 23, true)],
                snapshot_completed: true,
                snapshot_rows: 1,
            },
        );
        ck.tables.insert(
            "public.p2".into(),
            PgMirroredTableMeta {
                schema: "public".into(),
                pg_table: "p2".into(),
                target_table: "shared_t".into(),
                pk_columns: vec!["id".into()],
                columns: vec![("id".into(), 23, false), ("amount".into(), 23, true)],
                snapshot_completed: true,
                snapshot_rows: 1,
            },
        );
        let shared_retype = PgRelation {
            rel_id: 3002,
            namespace: "public".into(),
            name: "p1".into(),
            replica_identity: b'd',
            columns: vec![
                PgRelationColumn {
                    is_key: true,
                    name: "id".into(),
                    type_oid: 23,
                    type_mod: -1,
                },
                PgRelationColumn {
                    is_key: false,
                    name: "amount".into(),
                    type_oid: 20,
                    type_mod: -1,
                },
            ],
        };
        let err = runner
            .ensure_relation_schema(&shared_retype, &mut ck)
            .expect_err("non-coercible retype on shared destination must fail closed");
        assert!(
            err.to_string().contains("shared destination"),
            "expected shared destination error, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra248_tra252_recopy_drops_only_covered_inflight_ops() {
        let dir = std::env::temp_dir().join(format!(
            "tra248_recopy_inflight_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ck_path = dir.join("ck.pgcd");
        let cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_rc",
            "pub_rc",
            &ck_path,
        );
        let mut spill_cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_rc",
            "pub_rc",
            &ck_path,
        );
        spill_cfg.tx_spill_threshold_bytes = Some(1);
        let metrics = PgMirrorMetrics::default();
        let up = |tbl: &str, id: i64| -> BufferedTxOp {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            BufferedTxOp::Upsert {
                target_table: tbl.to_string(),
                pk_values: vec![("id".into(), JsonValue::Int(id))],
                row,
                is_insert: false,
                source_key: None,
            }
        };
        let op_target = |op: &BufferedTxOp| -> String {
            match op {
                BufferedTxOp::Upsert { target_table, .. }
                | BufferedTxOp::Delete { target_table, .. }
                | BufferedTxOp::Truncate { target_table, .. } => target_table.clone(),
            }
        };

        let mut ck = PgMirrorCheckpoint::default();
        ck.tables.insert("public.o".into(), tra154_meta("o", "o"));
        // Re-copy snapshot: xids 100 and 120 committed before it, xid 200 still in progress.
        ck.backfill_snapshots.insert(
            "public.o".into(),
            PgBackfillSnapshot::parse("150:250:200", 0x5000).unwrap(),
        );

        // Same-transaction DML before the DDL (xid 100, committed before the copy): its pre-copy
        // op for `o` is dropped, its op for another table is kept.
        let mut cur_tx = InFlightTx::new_active(100);
        cur_tx.push_op(100, up("o", 3), &cfg, &metrics).unwrap();
        cur_tx.push_op(100, up("other", 3), &cfg, &metrics).unwrap();
        // Streamed transaction still in progress when the copy ran: the copy lacks its effects.
        let mut streaming: HashMap<u32, InFlightTx> = HashMap::new();
        let mut s = InFlightTx::new_active(200);
        s.push_op(200, up("o", 4), &cfg, &metrics).unwrap();
        streaming.insert(200, s);
        // Prepared transaction whose COMMIT PREPARED preceded the copy: already in the copy.
        let mut prepared: HashMap<String, InFlightTx> = HashMap::new();
        let mut p = InFlightTx::new_active(120);
        p.push_op(120, up("o", 5), &cfg, &metrics).unwrap();
        prepared.insert("gid_tra248".into(), p);

        drop_inflight_ops_covered_by_recopy(
            &ck,
            "public.o",
            "o",
            &mut cur_tx,
            &mut streaming,
            &mut prepared,
        )
        .unwrap();
        let cur_targets: Vec<String> = cur_tx.ops.iter().map(|(_, op)| op_target(op)).collect();
        assert_eq!(cur_targets, vec!["other".to_string()]);
        assert_eq!(cur_tx.total_ops, 1);
        assert_eq!(streaming[&200].ops.len(), 1, "unseen streamed tx keeps its op");
        assert!(prepared["gid_tra248"].ops.is_empty());

        // Shared destination: nothing is dropped (the copy covers only one source).
        ck.tables.insert("public.o_b".into(), tra154_meta("o_b", "o"));
        let mut shared_tx = InFlightTx::new_active(100);
        shared_tx.push_op(100, up("o", 6), &cfg, &metrics).unwrap();
        drop_inflight_ops_covered_by_recopy(
            &ck,
            "public.o",
            "o",
            &mut shared_tx,
            &mut HashMap::new(),
            &mut HashMap::new(),
        )
        .unwrap();
        assert_eq!(shared_tx.ops.len(), 1);
        ck.tables.remove("public.o_b");

        // A covered transaction that spilled ops for `o` cannot be filtered in place: retryable
        // error so the session re-decodes it from the checkpoint (where decode-time filtering
        // applies). A spilled covered transaction without ops for `o` is left alone.
        let mut spilled = InFlightTx::new_active(100);
        spilled.push_op(100, up("o", 7), &spill_cfg, &metrics).unwrap();
        assert!(spilled.is_spilled());
        let err = drop_inflight_ops_covered_by_recopy(
            &ck,
            "public.o",
            "o",
            &mut spilled,
            &mut HashMap::new(),
            &mut HashMap::new(),
        )
        .unwrap_err();
        assert!(!is_fatal_cdc_error(&err), "must reconnect, not stop: {err:?}");
        let mut spilled_other = InFlightTx::new_active(100);
        spilled_other
            .push_op(100, up("other", 8), &spill_cfg, &metrics)
            .unwrap();
        assert!(spilled_other.is_spilled());
        drop_inflight_ops_covered_by_recopy(
            &ck,
            "public.o",
            "o",
            &mut spilled_other,
            &mut HashMap::new(),
            &mut HashMap::new(),
        )
        .unwrap();
        drop(spilled);
        drop(spilled_other);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Object Store wrapper for halt marker tests: optional failing PUTs and GETs.
    struct HaltTestStore {
        inner: crate::storage::object_store::LocalFsObjectStore,
        fail_puts: AtomicBool,
        fail_gets: AtomicBool,
    }

    impl ObjectStore for HaltTestStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            if self.fail_puts.load(Ordering::Acquire) {
                return Err(DbError::Http("simulated object store outage".into()));
            }
            self.inner.put(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            if self.fail_gets.load(Ordering::Acquire) {
                return Err(DbError::Http("simulated object store outage".into()));
            }
            self.inner.get(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
    }

    /// Sink that records DDL and accepts everything else.
    #[derive(Default)]
    struct DdlRecordingSink {
        ddl: Mutex<Vec<String>>,
        rows: Mutex<Vec<(String, Vec<CustomRow>)>>,
    }

    impl PgCdcSink for DdlRecordingSink {
        fn execute_ddl(&self, sql: &str) -> Result<()> {
            self.ddl.lock().unwrap().push(sql.to_string());
            Ok(())
        }
        fn insert_rows(
            &self,
            target_table: &str,
            rows: Vec<CustomRow>,
            _k: &str,
        ) -> Result<usize> {
            let count = rows.len();
            self.rows
                .lock()
                .unwrap()
                .push((target_table.to_string(), rows));
            Ok(count)
        }
        fn fetch_latest_row_by_pk(
            &self,
            _t: &str,
            _pk: &[(String, JsonValue)],
        ) -> Result<Option<CustomRow>> {
            Ok(None)
        }
        fn count_live_rows(&self, _t: &str, _d: &str) -> Result<u64> {
            Ok(0)
        }
    }

    fn halt_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_halt_{tag}_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn src_upsert(src: &str, id: i64) -> BufferedTxOp {
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(id));
        BufferedTxOp::Upsert {
            target_table: "events".into(),
            pk_values: vec![("id".into(), JsonValue::Int(id))],
            row,
            is_insert: true,
            source_key: Some(src.into()),
        }
    }

    fn src_delete(src: &str, id: i64) -> BufferedTxOp {
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(id));
        BufferedTxOp::Delete {
            target_table: "events".into(),
            pk_values: vec![("id".into(), JsonValue::Int(id))],
            row,
            source_key: Some(src.into()),
        }
    }

    fn src_truncate(src: &str) -> BufferedTxOp {
        BufferedTxOp::Truncate {
            target_table: "events".into(),
            source_key: Some(src.into()),
        }
    }

    fn op_summary(op: &BufferedTxOp) -> String {
        match op {
            BufferedTxOp::Upsert {
                source_key, row, ..
            } => format!(
                "U {} {}",
                source_key.as_deref().unwrap_or("-"),
                row.get("id").and_then(JsonValue::as_i64).unwrap_or(-1)
            ),
            BufferedTxOp::Delete {
                source_key, row, ..
            } => format!(
                "D {} {}",
                source_key.as_deref().unwrap_or("-"),
                row.get("id").and_then(JsonValue::as_i64).unwrap_or(-1)
            ),
            BufferedTxOp::Truncate { source_key, .. } => {
                format!("T {}", source_key.as_deref().unwrap_or("-"))
            }
        }
    }

    #[test]
    fn truncate_supersedes_earlier_changes_of_its_source_only() {
        // BEGIN; INSERT p1 11; INSERT p2 21; DELETE p1 5; TRUNCATE p1; INSERT p1 12; COMMIT
        // with p1 and p2 routed to one destination.
        let ops = vec![
            src_upsert("public.p1", 11),
            src_upsert("public.p2", 21),
            src_delete("public.p1", 5),
            src_truncate("public.p1"),
            src_upsert("public.p1", 12),
        ];
        let kept: Vec<String> = drop_ops_superseded_by_truncate(ops)
            .iter()
            .map(op_summary)
            .collect();
        assert_eq!(kept, vec!["U public.p2 21", "T public.p1", "U public.p1 12"]);

        // `TRUNCATE p1, p2` (or CASCADE) decodes to one op per relation: each sets a barrier.
        let ops = vec![
            src_upsert("public.p1", 11),
            src_upsert("public.p2", 21),
            src_upsert("public.p3", 31),
            src_truncate("public.p1"),
            src_truncate("public.p2"),
            src_upsert("public.p2", 22),
        ];
        let kept: Vec<String> = drop_ops_superseded_by_truncate(ops)
            .iter()
            .map(op_summary)
            .collect();
        assert_eq!(
            kept,
            vec!["U public.p3 31", "T public.p1", "T public.p2", "U public.p2 22"]
        );

        // Two TRUNCATEs of one source: only changes after the last one survive.
        let ops = vec![
            src_upsert("public.p1", 1),
            src_truncate("public.p1"),
            src_upsert("public.p1", 2),
            src_truncate("public.p1"),
            src_upsert("public.p1", 3),
        ];
        let kept: Vec<String> = drop_ops_superseded_by_truncate(ops)
            .iter()
            .map(op_summary)
            .collect();
        assert_eq!(kept, vec!["T public.p1", "T public.p1", "U public.p1 3"]);

        // Ops without a source relation are never dropped.
        let anon = BufferedTxOp::Upsert {
            target_table: "events".into(),
            pk_values: vec![("id".into(), JsonValue::Int(9))],
            row: BTreeMap::new(),
            is_insert: true,
            source_key: None,
        };
        let kept = drop_ops_superseded_by_truncate(vec![anon, src_truncate("public.p1")]);
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn spill_frame_payload_keeps_source_relation() {
        for op in [
            src_upsert("public.p1", 11),
            src_delete("public.p2", 5),
            src_truncate("public.p3"),
        ] {
            let back = BufferedTxOp::from_json_bytes(&op.to_json_bytes()).unwrap();
            assert_eq!(op_summary(&back), op_summary(&op));
        }
        // A payload without the source field (no relation known) still decodes.
        let legacy = br#"{"i":true,"k":"U","p":[["id",1]],"r":{"id":1},"t":"events"}"#;
        let back = BufferedTxOp::from_json_bytes(legacy).unwrap();
        assert_eq!(op_summary(&back), "U - 1");
    }

    fn halt_test_store(dir: &Path) -> Arc<HaltTestStore> {
        Arc::new(HaltTestStore {
            inner: crate::storage::object_store::LocalFsObjectStore::new(dir.join("obj")).unwrap(),
            fail_puts: AtomicBool::new(false),
            fail_gets: AtomicBool::new(false),
        })
    }

    /// A closed loopback port: any PostgreSQL connection attempt fails at once.
    fn halt_test_cfg(dir: &Path) -> PgMirrorConfig {
        PgMirrorConfig::new(
            "127.0.0.1",
            1,
            "postgres",
            "u",
            "p",
            "slot_halt",
            "pub_halt",
            dir.join("ck.pgcd"),
        )
    }

    #[test]
    fn copy_halt_marker_round_trips_locally_and_from_the_object_store() {
        let dir = halt_test_dir("roundtrip");
        let store = halt_test_store(&dir);
        let remote: (Arc<dyn ObjectStore>, String) =
            (store.clone() as Arc<dyn ObjectStore>, "pg/ck.pgcd.halt".into());
        let path = pg_copy_halt_marker_path(&dir.join("ck.pgcd"));
        assert_eq!(path, dir.join("ck.pgcd.halt"));
        assert_eq!(pg_copy_halt_marker_key("pg/ck.pgcd"), "pg/ck.pgcd.halt");

        assert_eq!(PgCopyHalt::load(&path, None, Some(&remote)).unwrap(), None);
        let halt = PgCopyHalt {
            table: "public.z_bytea".into(),
            message: "PostgreSQL COPY row exceeded 64 MiB safety cap".into(),
            slot_name: "slot_halt".into(),
            during_initial_copy: true,
            slot_dropped: false,
            halted_at_ms: 1_700_000_000_000,
        };
        halt.save(&path, None, Some(&remote)).unwrap();
        assert_eq!(PgCopyHalt::load(&path, None, None).unwrap(), Some(halt.clone()));

        // A replacement pod with an empty disk still sees the marker through the Object Store.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(PgCopyHalt::load(&path, None, Some(&remote)).unwrap(), Some(halt.clone()));
        assert!(!path.exists(), "a remote read never writes the local file");

        // Only not-found means "no marker": any other GET error is returned.
        store.fail_gets.store(true, Ordering::Release);
        let err = PgCopyHalt::load(&path, None, Some(&remote)).unwrap_err();
        assert!(!is_fatal_cdc_error(&err), "a GET outage must be retried: {err:?}");
        store.fail_gets.store(false, Ordering::Release);

        // Unknown fields from a later release are ignored.
        let mut extended = halt.to_json_bytes();
        extended.pop();
        extended.extend_from_slice(br#","later_field":7}"#);
        assert_eq!(PgCopyHalt::from_json_bytes(&extended).unwrap(), halt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_halt_marker_refuses_start_until_clear_halt() {
        let dir = halt_test_dir("refuse");
        let store = halt_test_store(&dir);
        let mut cfg = halt_test_cfg(&dir);
        cfg.checkpoint_object_store =
            Some((store.clone() as Arc<dyn ObjectStore>, "pg/ck.pgcd".into()));
        let path = pg_copy_halt_marker_path(&cfg.checkpoint_path);
        let remote = (store.clone() as Arc<dyn ObjectStore>, "pg/ck.pgcd.halt".to_string());
        let halt = PgCopyHalt {
            table: "public.z_text".into(),
            message: "PostgreSQL COPY row exceeded 64 MiB safety cap".into(),
            slot_name: "slot_halt".into(),
            during_initial_copy: true,
            slot_dropped: true,
            halted_at_ms: 1,
        };
        halt.save(&path, None, Some(&remote)).unwrap();

        let sink = Arc::new(DdlRecordingSink::default());
        let runner = PgMirrorRunner::new(cfg.clone(), sink.clone()).unwrap();
        let shutdown = AtomicBool::new(false);
        let err = runner.run_single_session(&shutdown).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, DbError::InvalidArgument(_)), "{err:?}");
        assert!(is_fatal_cdc_error(&err), "a halted mirror must not retry: {err:?}");
        assert!(
            msg.contains("public.z_text") && msg.contains("--clear-halt"),
            "the refusal names the table and the remedy: {msg}"
        );
        assert!(sink.ddl.lock().unwrap().is_empty(), "no TRUNCATE before the refusal");

        // The Object Store copy alone also refuses.
        std::fs::remove_file(&path).unwrap();
        let err = runner.run_single_session(&shutdown).unwrap_err();
        assert!(err.to_string().contains("public.z_text"), "{err:?}");

        // `--clear-halt` deletes both copies; the session then proceeds to connect (and fails on
        // the closed port instead of refusing).
        halt.save(&path, None, Some(&remote)).unwrap();
        cfg.clear_halt = true;
        let runner = PgMirrorRunner::new(cfg, sink.clone()).unwrap();
        let err = runner.run_single_session(&shutdown).unwrap_err();
        assert!(!err.to_string().contains("Halt marker"), "{err:?}");
        assert!(!path.exists());
        assert!(matches!(
            store.get("pg/ck.pgcd.halt"),
            Err(DbError::NotFound(_))
        ));
        assert!(sink.ddl.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_session_copy_row_errors_arm_the_halt_marker() {
        let dir = halt_test_dir("arm");
        let mut cfg = halt_test_cfg(&dir);
        cfg.max_copy_row_bytes = 128 * 1024 * 1024;
        let runner = PgMirrorRunner::new(cfg, Arc::new(DdlRecordingSink::default())).unwrap();

        // A configuration error (for example wal_level) never arms the marker.
        let cfg_err = DbError::InvalidArgument("PostgreSQL wal_level is 'replica'".into());
        assert_eq!(runner.take_copy_halt(&cfg_err), None);

        // A row-size error from a session COPY names the table and the configured limit.
        let err = runner.annotate_session_copy_error(
            "public",
            "big",
            DbError::PayloadTooLarge("PostgreSQL COPY row exceeded 128 MiB safety cap".into()),
        );
        let msg = err.to_string();
        assert!(msg.contains("public.big") && msg.contains("128 MiB"), "{msg}");
        let (table, _) = runner.take_copy_halt(&err).expect("row-size error arms the marker");
        assert_eq!(table, "public.big");
        assert_eq!(runner.take_copy_halt(&err), None, "the arm is consumed");

        // A transient COPY error is annotated but does not arm the marker.
        let io_err = runner.annotate_session_copy_error(
            "public",
            "a",
            DbError::Http("PostgreSQL replication connection closed (EOF)".into()),
        );
        assert_eq!(runner.take_copy_halt(&io_err), None);

        // A different fatal error ending the session does not use an earlier arm.
        let _ = runner.annotate_session_copy_error(
            "public",
            "big",
            DbError::PayloadTooLarge("row".into()),
        );
        assert_eq!(runner.take_copy_halt(&cfg_err), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn halt_after_streaming_started_keeps_the_slot_and_targets() {
        let dir = halt_test_dir("streaming");
        let store = halt_test_store(&dir);
        let mut cfg = halt_test_cfg(&dir);
        cfg.checkpoint_object_store =
            Some((store.clone() as Arc<dyn ObjectStore>, "pg/ck.pgcd".into()));
        let sink = Arc::new(DdlRecordingSink::default());
        let runner = PgMirrorRunner::new(cfg.clone(), sink.clone()).unwrap();
        let mut ck = PgMirrorCheckpoint {
            slot_name: "slot_halt".into(),
            publication_name: "pub_halt".into(),
            snapshot_complete: true,
            ..PgMirrorCheckpoint::default()
        };
        ck.tables.insert("public.a".into(), tra154_meta("a", "a"));
        runner.save_checkpoint_opts(&ck, true).unwrap();

        runner.halt_on_copy_row_error("public.late".into(), "row too large".into());
        let path = pg_copy_halt_marker_path(&cfg.checkpoint_path);
        let halt = PgCopyHalt::load(&path, None, None).unwrap().expect("local marker");
        assert_eq!(halt.table, "public.late");
        assert!(!halt.during_initial_copy && !halt.slot_dropped);
        let remote = (store.clone() as Arc<dyn ObjectStore>, "pg/ck.pgcd.halt".to_string());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(PgCopyHalt::load(&path, None, Some(&remote)).unwrap(), Some(halt));
        assert!(sink.ddl.lock().unwrap().is_empty(), "streaming targets are never truncated");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn halt_during_initial_copy_truncates_before_dropping_the_slot_or_keeps_both() {
        // Without an Object Store: the partly copied targets are truncated before the slot drop
        // is attempted, so a lost marker leads to a clean copy, not duplicates. The drop fails
        // here (closed port), so the marker records the slot as kept.
        let dir = halt_test_dir("initial");
        let cfg = halt_test_cfg(&dir);
        let sink = Arc::new(DdlRecordingSink::default());
        let runner = PgMirrorRunner::new(cfg.clone(), sink.clone()).unwrap();
        let mut ck = PgMirrorCheckpoint {
            slot_name: "slot_halt".into(),
            publication_name: "pub_halt".into(),
            snapshot_complete: false,
            ..PgMirrorCheckpoint::default()
        };
        ck.tables.insert("public.a".into(), tra154_meta("a", "a"));
        ck.tables.insert("public.z_bytea".into(), tra154_meta("z_bytea", "z_bytea"));
        runner.save_checkpoint_opts(&ck, false).unwrap();
        runner.halt_on_copy_row_error("public.z_bytea".into(), "row too large".into());
        let halt = PgCopyHalt::load(&pg_copy_halt_marker_path(&cfg.checkpoint_path), None, None)
            .unwrap()
            .expect("marker");
        assert!(halt.during_initial_copy);
        assert!(!halt.slot_dropped, "the slot drop failed, so the marker says it is kept");
        let ddl = sink.ddl.lock().unwrap().clone();
        assert_eq!(
            ddl,
            vec![
                "TRUNCATE TABLE IF EXISTS `a`".to_string(),
                "TRUNCATE TABLE IF EXISTS `z_bytea`".to_string(),
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);

        // With an Object Store that refuses the marker PUT: nothing is truncated and the slot
        // is kept, because a replacement pod could not see the marker.
        let dir = halt_test_dir("initial_remote");
        let store = halt_test_store(&dir);
        let mut cfg = halt_test_cfg(&dir);
        cfg.checkpoint_object_store =
            Some((store.clone() as Arc<dyn ObjectStore>, "pg/ck.pgcd".into()));
        let sink = Arc::new(DdlRecordingSink::default());
        let runner = PgMirrorRunner::new(cfg.clone(), sink.clone()).unwrap();
        runner.save_checkpoint_opts(&ck, true).unwrap();
        store.fail_puts.store(true, Ordering::Release);
        runner.halt_on_copy_row_error("public.z_bytea".into(), "row too large".into());
        let halt = PgCopyHalt::load(&pg_copy_halt_marker_path(&cfg.checkpoint_path), None, None)
            .unwrap()
            .expect("local marker is written first");
        assert!(halt.during_initial_copy && !halt.slot_dropped);
        assert!(sink.ddl.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn max_copy_row_bytes_is_validated_and_reported_in_mib() {
        let dir = halt_test_dir("limit");
        let mut cfg = halt_test_cfg(&dir);
        assert_eq!(cfg.max_copy_row_bytes, MAX_PG_COPY_LINE_BYTES);
        cfg.validate().unwrap();
        cfg.max_copy_row_bytes = 512 * 1024;
        assert!(cfg.validate().is_err());
        cfg.max_copy_row_bytes = MAX_PG_COPY_ROW_LIMIT_BYTES + 1;
        assert!(cfg.validate().is_err());
        cfg.max_copy_row_bytes = MAX_PG_COPY_ROW_LIMIT_BYTES;
        cfg.validate().unwrap();
        assert_eq!(format_copy_row_limit(MAX_PG_COPY_LINE_BYTES), "64 MiB");
        assert_eq!(format_copy_row_limit(1024 * 1024 + 1), "1048577 bytes");
        let err = annotate_copy_table_error(
            "public",
            "t",
            DbError::PayloadTooLarge("x".into()),
            MAX_PG_COPY_LINE_BYTES,
        );
        assert!(err.to_string().contains("per-row COPY wire limit is 64 MiB"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn raised_copy_row_limit_needs_a_single_snapshot_worker() {
        let dir = halt_test_dir("limit_workers");
        let mut cfg = halt_test_cfg(&dir);
        cfg.snapshot_parallelism = 64;
        cfg.validate().unwrap();
        cfg.max_copy_row_bytes = MAX_PG_COPY_LINE_BYTES;
        cfg.validate().unwrap();
        cfg.max_copy_row_bytes = MAX_PG_COPY_LINE_BYTES + 1024 * 1024;
        cfg.snapshot_parallelism = 2;
        let err = cfg.validate().unwrap_err();
        assert!(matches!(err, DbError::InvalidArgument(_)), "{err:?}");
        assert!(err.to_string().contains("snapshot_parallelism 1"), "{err}");
        assert!(
            PgMirrorRunner::new(cfg.clone(), Arc::new(DdlRecordingSink::default())).is_err(),
            "the runner refuses the combination too"
        );
        cfg.snapshot_parallelism = 1;
        cfg.max_copy_row_bytes = MAX_PG_COPY_ROW_LIMIT_BYTES;
        cfg.validate().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversize_sink_writes_name_the_table_without_the_copy_wire_limit() {
        let frame_err = || {
            DbError::PayloadTooLarge(
                "WAL batch payload (140000000 bytes) exceeds maximum custom-table WAL frame size (134217728 bytes)".into(),
            )
        };
        let err = name_sink_batch_error("public", "t", frame_err());
        let msg = err.to_string();
        assert!(matches!(err, DbError::PayloadTooLarge(_)), "{err:?}");
        assert!(msg.contains("public.t") && msg.contains("WAL frame"), "{msg}");
        // The COPY step that wraps the sink error leaves it alone: the row was under the COPY
        // wire limit, so the message must not point at it.
        let wrapped = annotate_copy_table_error("public", "t", err, MAX_PG_COPY_LINE_BYTES);
        assert!(!wrapped.to_string().contains("COPY wire limit"), "{wrapped}");
        // Other errors pass through unchanged.
        let http = name_sink_batch_error("public", "t", DbError::Http("timeout".into()));
        assert!(matches!(http, DbError::Http(ref m) if m == "timeout"), "{http:?}");

        // The last batch of a table, written after the COPY loop, arms the halt marker.
        let dir = halt_test_dir("sink_arm");
        let runner =
            PgMirrorRunner::new(halt_test_cfg(&dir), Arc::new(DdlRecordingSink::default()))
                .unwrap();
        let err = runner.annotate_session_sink_error("public", "t", frame_err());
        let (table, _) = runner.take_copy_halt(&err).expect("sink row-size error arms the halt");
        assert_eq!(table, "public.t");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_snapshot_rows_are_written_on_their_own() {
        const MIB: usize = 1024 * 1024;
        // An empty batch never needs a write first, however large the row.
        assert!(!snapshot_row_needs_preflush(0, 0, 100 * MIB, 8 * MIB));
        // Small rows join the batch while it stays within the budget.
        assert!(!snapshot_row_needs_preflush(3, MIB, MIB, 8 * MIB));
        assert!(!snapshot_row_needs_preflush(3, 7 * MIB, MIB, 8 * MIB));
        // A row that would take the batch past the budget is written after the pending rows.
        assert!(snapshot_row_needs_preflush(3, 7 * MIB, MIB + 1, 8 * MIB));
        assert!(snapshot_row_needs_preflush(1, 1, 100 * MIB, 8 * MIB));
        assert!(snapshot_row_needs_preflush(1, usize::MAX, 1, 8 * MIB));
    }

    #[test]
    fn slot_drop_errors_are_classified_by_sqlstate() {
        // Localized server messages (lc_messages = de_DE) carry the same SQLSTATE.
        assert_eq!(
            classify_slot_drop_error(
                "PostgreSQL FEHLER [55006]: Replikations-Slot »s« ist aktiv für PID 4242"
            ),
            SlotDropErrorKind::InUse
        );
        assert_eq!(
            classify_slot_drop_error(
                "corruption: PostgreSQL FEHLER [42704]: Replikations-Slot »s« existiert nicht"
            ),
            SlotDropErrorKind::AlreadyDropped
        );
        // English text without a code is still understood.
        assert_eq!(
            classify_slot_drop_error("replication slot \"s\" is active for PID 7"),
            SlotDropErrorKind::InUse
        );
        assert_eq!(
            classify_slot_drop_error("replication slot \"s\" does not exist"),
            SlotDropErrorKind::AlreadyDropped
        );
        assert_eq!(
            classify_slot_drop_error("PostgreSQL ERROR [42501]: must be superuser"),
            SlotDropErrorKind::Other
        );
    }

    #[test]
    fn type_change_resnapshot_keeps_row_size_errors() {
        let too_large = DbError::PayloadTooLarge("PostgreSQL table 'public.t': row".into());
        let kept = map_type_change_resnapshot_error(too_large, |other| format!("wrapped {other}"));
        assert!(
            matches!(kept, DbError::PayloadTooLarge(ref m) if m == "PostgreSQL table 'public.t': row"),
            "a row-size error must reach the halt marker unchanged: {kept:?}"
        );
        let other = map_type_change_resnapshot_error(DbError::Http("eof".into()), |other| {
            format!("re-snapshot failed ({other}); re-bootstrap required")
        });
        assert!(matches!(other, DbError::InvalidArgument(ref m) if m.contains("re-bootstrap")));
    }

    #[test]
    fn halt_marker_reaches_the_object_store_when_the_local_write_fails() {
        let dir = halt_test_dir("local_fail");
        let store = halt_test_store(&dir);
        let mut cfg = halt_test_cfg(&dir);
        cfg.checkpoint_object_store =
            Some((store.clone() as Arc<dyn ObjectStore>, "pg/ck.pgcd".into()));
        let sink = Arc::new(DdlRecordingSink::default());
        let runner = PgMirrorRunner::new(cfg.clone(), sink.clone()).unwrap();
        let mut ck = PgMirrorCheckpoint {
            slot_name: "slot_halt".into(),
            publication_name: "pub_halt".into(),
            snapshot_complete: false,
            ..PgMirrorCheckpoint::default()
        };
        ck.tables.insert("public.a".into(), tra154_meta("a", "a"));
        runner.save_checkpoint_opts(&ck, true).unwrap();
        // A directory where the marker file goes: the local write fails.
        let path = pg_copy_halt_marker_path(&cfg.checkpoint_path);
        std::fs::create_dir_all(&path).unwrap();

        runner.halt_on_copy_row_error("public.a".into(), "row too large".into());
        let remote = (store.clone() as Arc<dyn ObjectStore>, "pg/ck.pgcd.halt".to_string());
        let halt = PgCopyHalt::load(&dir.join("absent.halt"), None, Some(&remote))
            .unwrap()
            .expect("the Object Store copy is written without the local file");
        assert_eq!(halt.table, "public.a");
        assert!(halt.during_initial_copy && !halt.slot_dropped);
        assert!(
            sink.ddl.lock().unwrap().is_empty(),
            "nothing is truncated without the local marker"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn object_store_outage_blocks_only_the_first_halt_check() {
        let dir = halt_test_dir("remote_once");
        let store = halt_test_store(&dir);
        let mut cfg = halt_test_cfg(&dir);
        cfg.checkpoint_object_store =
            Some((store.clone() as Arc<dyn ObjectStore>, "pg/ck.pgcd".into()));
        let runner =
            PgMirrorRunner::new(cfg.clone(), Arc::new(DdlRecordingSink::default())).unwrap();
        let shutdown = AtomicBool::new(false);
        let outage = |e: &DbError| e.to_string().contains("simulated object store outage");

        // The first session cannot start without reading the Object Store copy.
        store.fail_gets.store(true, Ordering::Release);
        let err = runner.run_single_session(&shutdown).unwrap_err();
        assert!(outage(&err), "{err:?}");
        // Once a read found no marker, later sessions (reconnects) read the local file only.
        store.fail_gets.store(false, Ordering::Release);
        let err = runner.run_single_session(&shutdown).unwrap_err();
        assert!(!outage(&err), "{err:?}");
        store.fail_gets.store(true, Ordering::Release);
        let err = runner.run_single_session(&shutdown).unwrap_err();
        assert!(!outage(&err), "an Object Store outage must not block a reconnect: {err:?}");
        store.fail_gets.store(false, Ordering::Release);

        // A marker this process writes is read from the Object Store again.
        let ck = PgMirrorCheckpoint {
            slot_name: "slot_halt".into(),
            publication_name: "pub_halt".into(),
            snapshot_complete: true,
            ..PgMirrorCheckpoint::default()
        };
        runner.save_checkpoint_opts(&ck, true).unwrap();
        runner.halt_on_copy_row_error("public.late".into(), "row too large".into());
        std::fs::remove_file(pg_copy_halt_marker_path(&cfg.checkpoint_path)).unwrap();
        let err = runner.run_single_session(&shutdown).unwrap_err();
        assert!(err.to_string().contains("public.late"), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_right_after_the_local_halt_marker_still_refuses_restarts() {
        // A process killed between the marker fsync and the rest of the halt: the local marker
        // alone refuses the restart, and nothing was truncated or dropped.
        let dir = halt_test_dir("killed");
        let store = halt_test_store(&dir);
        let mut cfg = halt_test_cfg(&dir);
        cfg.checkpoint_object_store =
            Some((store.clone() as Arc<dyn ObjectStore>, "pg/ck.pgcd".into()));
        let sink = Arc::new(DdlRecordingSink::default());
        let runner = PgMirrorRunner::new(cfg.clone(), sink.clone()).unwrap();
        let mut ck = PgMirrorCheckpoint {
            slot_name: "slot_halt".into(),
            publication_name: "pub_halt".into(),
            snapshot_complete: false,
            ..PgMirrorCheckpoint::default()
        };
        ck.tables.insert("public.a".into(), tra154_meta("a", "a"));
        runner.save_checkpoint_opts(&ck, true).unwrap();
        runner.arm_reset_fault_for_test(PgResetFaultPoint::AfterHaltMarkerSave);
        runner.halt_on_copy_row_error("public.a".into(), "row too large".into());
        assert!(!runner.reset_fault_pending_for_test(), "the stop point was reached");
        let path = pg_copy_halt_marker_path(&cfg.checkpoint_path);
        let halt = PgCopyHalt::load(&path, None, None).unwrap().expect("local marker");
        assert!(halt.during_initial_copy && !halt.slot_dropped);
        assert!(matches!(store.get("pg/ck.pgcd.halt"), Err(DbError::NotFound(_))));
        assert!(sink.ddl.lock().unwrap().is_empty(), "no TRUNCATE before the stop");

        let restarted = PgMirrorRunner::new(cfg, sink.clone()).unwrap();
        let err = restarted.run_single_session(&AtomicBool::new(false)).unwrap_err();
        assert!(is_fatal_cdc_error(&err), "{err:?}");
        assert!(err.to_string().contains("public.a"), "{err:?}");
        assert!(sink.ddl.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolled_back_truncate_supersedes_nothing_in_ram_and_spill() {
        let dir = std::env::temp_dir().join(format!(
            "truncate_barrier_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ck_path = dir.join("ck.pgcd");
        let cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_tb",
            "pub_tb",
            &ck_path,
        );
        let mut spill_cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_tb",
            "pub_tb",
            &ck_path,
        );
        spill_cfg.tx_spill_threshold_bytes = Some(1);
        let metrics = PgMirrorMetrics::default();

        for (label, push_cfg) in [("ram", &cfg), ("spill", &spill_cfg)] {
            // BEGIN; INSERT p1 11; INSERT p2 21; SAVEPOINT s; TRUNCATE p1; ROLLBACK TO s;
            // INSERT p1 12; COMMIT (streamed: subxid 2 is aborted by StreamAbort).
            let mut tx = InFlightTx::new_active(1);
            tx.push_op(1, src_upsert("public.p1", 11), push_cfg, &metrics).unwrap();
            tx.push_op(1, src_upsert("public.p2", 21), push_cfg, &metrics).unwrap();
            tx.push_op(2, src_truncate("public.p1"), push_cfg, &metrics).unwrap();
            assert_eq!(tx.is_spilled(), label == "spill", "{label}");
            if label == "spill" {
                assert_eq!(
                    tx.spill_truncate_barriers().get("public.p1"),
                    Some(&2),
                    "barrier at the TRUNCATE frame"
                );
            }
            tx.abort_subxid(2);
            tx.push_op(1, src_upsert("public.p1", 12), push_cfg, &metrics).unwrap();
            if label == "spill" {
                assert!(tx.spill_truncate_barriers().is_empty(), "aborted TRUNCATE sets no barrier");
            }
            let kept: Vec<String> = tx
                .take_ops(None)
                .unwrap()
                .iter()
                .map(op_summary)
                .collect();
            assert_eq!(
                kept,
                vec!["U public.p1 11", "U public.p2 21", "U public.p1 12"],
                "{label}"
            );

            // Same transaction without the rollback: the TRUNCATE supersedes p1's earlier row.
            let mut tx = InFlightTx::new_active(1);
            tx.push_op(1, src_upsert("public.p1", 11), push_cfg, &metrics).unwrap();
            tx.push_op(1, src_upsert("public.p2", 21), push_cfg, &metrics).unwrap();
            tx.push_op(2, src_truncate("public.p1"), push_cfg, &metrics).unwrap();
            tx.push_op(1, src_upsert("public.p1", 12), push_cfg, &metrics).unwrap();
            if label == "spill" {
                let barriers = tx.spill_truncate_barriers();
                assert!(spilled_op_superseded_by_truncate(
                    &src_upsert("public.p1", 11),
                    0,
                    &barriers
                ));
                assert!(!spilled_op_superseded_by_truncate(
                    &src_upsert("public.p2", 21),
                    1,
                    &barriers
                ));
                assert!(!spilled_op_superseded_by_truncate(
                    &src_upsert("public.p1", 12),
                    3,
                    &barriers
                ));
            }
            let kept: Vec<String> = tx
                .take_ops(None)
                .unwrap()
                .iter()
                .map(op_summary)
                .collect();
            assert_eq!(
                kept,
                vec!["U public.p2 21", "T public.p1", "U public.p1 12"],
                "{label}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_table_row_stager_coalesces_interleaved_tables_and_preserves_order() {
        let mut stager = PerTableRowStager::new(100, 1024 * 1024);
        let mut flushed: Vec<(String, Vec<i64>)> = Vec::new();
        let mut flush_fn = |tbl: &str, rows: Vec<CustomRow>| -> Result<()> {
            let ids: Vec<i64> = rows
                .iter()
                .map(|r| r.get("id").and_then(|v| v.as_i64()).unwrap())
                .collect();
            flushed.push((tbl.to_string(), ids));
            Ok(())
        };

        // Interleave 4 tables across 40 rows (10 rows per table).
        for i in 0..40i64 {
            let tbl = format!("t{}", i % 4);
            let mut row = CustomRow::new();
            row.insert("id".into(), JsonValue::Int(i));
            stager.push(tbl, row, 64, &mut flush_fn).unwrap();
        }
        stager.flush_all(&mut flush_fn).unwrap();

        assert_eq!(
            flushed.len(),
            4,
            "interleaved rows across 4 tables must flush in 4 batched calls, not 40"
        );
        assert_eq!(flushed[0].0, "t0");
        assert_eq!(flushed[0].1, vec![0, 4, 8, 12, 16, 20, 24, 28, 32, 36]);
        assert_eq!(flushed[1].0, "t1");
        assert_eq!(flushed[1].1, vec![1, 5, 9, 13, 17, 21, 25, 29, 33, 37]);
        assert_eq!(flushed[2].0, "t2");
        assert_eq!(flushed[2].1, vec![2, 6, 10, 14, 18, 22, 26, 30, 34, 38]);
        assert_eq!(flushed[3].0, "t3");
        assert_eq!(flushed[3].1, vec![3, 7, 11, 15, 19, 23, 27, 31, 35, 39]);

        // Verify per-table chunk row cap flushes only the full table without fragmenting others.
        let mut flushed2: Vec<(String, Vec<i64>)> = Vec::new();
        let mut flush_fn2 = |tbl: &str, rows: Vec<CustomRow>| -> Result<()> {
            let ids: Vec<i64> = rows
                .iter()
                .map(|r| r.get("id").and_then(|v| v.as_i64()).unwrap())
                .collect();
            flushed2.push((tbl.to_string(), ids));
            Ok(())
        };
        let mut small = PerTableRowStager::new(3, 1024 * 1024);
        for i in 0..5i64 {
            let mut r_a = CustomRow::new();
            r_a.insert("id".into(), JsonValue::Int(i));
            small.push("a".into(), r_a, 64, &mut flush_fn2).unwrap();
            let mut r_b = CustomRow::new();
            r_b.insert("id".into(), JsonValue::Int(100 + i));
            small.push("b".into(), r_b, 64, &mut flush_fn2).unwrap();
        }
        small.flush_all(&mut flush_fn2).unwrap();
        assert_eq!(
            flushed2,
            vec![
                ("a".to_string(), vec![0, 1, 2]),
                ("b".to_string(), vec![100, 101, 102]),
                ("a".to_string(), vec![3, 4]),
                ("b".to_string(), vec![103, 104]),
            ]
        );
    }

    #[test]
    fn toast_row_cache_generation_guard_prevents_stale_eviction_and_queue_leak() {
        let mut cache = ToastRowCache::new(3, 1024 * 1024);
        let mk = |v: i64| {
            let mut r = CustomRow::new();
            r.insert("v".into(), JsonValue::Int(v));
            r
        };

        // Repeatedly overwrite key "1" before inserting "2", "3", "4".
        cache.put("t", "1".into(), mk(10));
        for v in 11..=200 {
            cache.put("t", "1".into(), mk(v));
        }
        assert!(
            cache.order.len() <= 128,
            "order queue must stay compacted instead of leaking stale entries: len={}",
            cache.order.len()
        );
        cache.put("t", "2".into(), mk(20));
        cache.put("t", "3".into(), mk(30));
        // Key "1" was updated most recently before "2" and "3"; inserting "4" should evict "1"
        // only when its live generation reaches the front, NOT prematurely when updating "1" again!
        cache.put("t", "1".into(), mk(201));
        cache.put("t", "4".into(), mk(40));
        assert_eq!(
            cache.get("t", "1").and_then(|r| r.get("v")),
            Some(&JsonValue::Int(201)),
            "freshly re-inserted hot key must not be evicted by stale queue entries"
        );
        assert!(cache.get("t", "2").is_none(), "oldest live key '2' should be evicted");
        assert_eq!(cache.get("t", "3").and_then(|r| r.get("v")), Some(&JsonValue::Int(30)));
        assert_eq!(cache.get("t", "4").and_then(|r| r.get("v")), Some(&JsonValue::Int(40)));
    }

    #[test]
    fn streaming_lag_tracker_keeps_true_wal_end_when_decode_position_lags() {
        const MIB: u64 = 1024 * 1024;
        let metrics = PgMirrorMetrics::default();
        let tracker = StreamingLagTracker::new(0x1000, 0x1000);
        let cap = Some(64 * MIB);

        // Background sampler observes server WAL end 100 MiB ahead of confirmed_flush_lsn.
        let (wal_end, confirmed) =
            tracker.record_and_publish(&metrics, 0x1000 + 100 * MIB, 0, cap);
        assert_eq!(wal_end, 0x1000 + 100 * MIB);
        assert_eq!(confirmed, 0x1000);
        assert_eq!(metrics.wal_lag_bytes.load(Ordering::Acquire), 100 * MIB);
        assert!(metrics.lag_alert_active.load(Ordering::Acquire));

        // Logical walsender reports a low decode-position wal_end and flushes 4 MiB of WAL.
        let decode_wal_end = tracker.observe_server_wal_end(0x1000 + 4 * MIB);
        assert_eq!(decode_wal_end, 0x1000 + 100 * MIB);
        tracker.record_and_publish(&metrics, 0x1000 + 4 * MIB, 0x1000 + 4 * MIB, cap);
        assert_eq!(
            metrics.wal_lag_bytes.load(Ordering::Acquire),
            96 * MIB,
            "low logical walsender decode position must not reset wal_lag_bytes to 0"
        );
        assert!(metrics.lag_alert_active.load(Ordering::Acquire));

        // Catching up to server WAL end clears lag and alert.
        tracker.record_and_publish(&metrics, 0x1000 + 100 * MIB, 0x1000 + 100 * MIB, cap);
        assert_eq!(metrics.wal_lag_bytes.load(Ordering::Acquire), 0);
        assert!(!metrics.lag_alert_active.load(Ordering::Acquire));
    }

    #[test]
    fn pg_pub_filter_merge_column_lists_and_row_filters() {
        let rows = vec![
            (
                "public".to_string(),
                "cl".to_string(),
                Some("[\"id\",\"a\"]".to_string()),
                None,
                Some(true),
            ),
            (
                "public".to_string(),
                "rf".to_string(),
                Some("[\"id\",\"region\",\"v\"]".to_string()),
                Some("(region = 'eu'::text)".to_string()),
                Some(true),
            ),
            // Multi-publication union: two distinct row filters combine with OR and column lists union.
            (
                "public".to_string(),
                "multi_or".to_string(),
                Some("[\"id\",\"a\"]".to_string()),
                Some("(region = 'eu'::text)".to_string()),
                Some(true),
            ),
            (
                "public".to_string(),
                "multi_or".to_string(),
                Some("[\"id\",\"b\"]".to_string()),
                Some("(region = 'apac'::text)".to_string()),
                Some(true),
            ),
            // Multi-publication where one entry has NULL rowfilter: effective row_filter is None.
            (
                "public".to_string(),
                "multi_unfiltered".to_string(),
                Some("[\"id\",\"a\"]".to_string()),
                Some("(region = 'eu'::text)".to_string()),
                Some(true),
            ),
            (
                "public".to_string(),
                "multi_unfiltered".to_string(),
                None,
                None,
                Some(false),
            ),
            // PG < 15 / mock fallback: both None.
            ("public".to_string(), "pg14".to_string(), None, None, None),
        ];

        let merged = merge_pg_publication_table_rows(&rows).unwrap();

        let cl = merged.get("public.cl").unwrap();
        assert_eq!(
            cl.published_columns,
            Some(BTreeSet::from(["id".to_string(), "a".to_string()]))
        );
        assert_eq!(cl.row_filter, None);

        let rf = merged.get("public.rf").unwrap();
        assert_eq!(
            rf.published_columns,
            Some(BTreeSet::from([
                "id".to_string(),
                "region".to_string(),
                "v".to_string()
            ]))
        );
        assert_eq!(rf.row_filter.as_deref(), Some("(region = 'eu'::text)"));

        let multi_or = merged.get("public.multi_or").unwrap();
        assert_eq!(
            multi_or.published_columns,
            Some(BTreeSet::from([
                "id".to_string(),
                "a".to_string(),
                "b".to_string()
            ]))
        );
        assert_eq!(
            multi_or.row_filter.as_deref(),
            Some("((region = 'eu'::text)) OR ((region = 'apac'::text))")
        );

        let multi_unfiltered = merged.get("public.multi_unfiltered").unwrap();
        assert_eq!(multi_unfiltered.published_columns, None);
        assert_eq!(multi_unfiltered.row_filter, None);

        let pg14 = merged.get("public.pg14").unwrap();
        assert_eq!(pg14.published_columns, None);
        assert_eq!(pg14.row_filter, None);

        assert!(is_missing_pg15_pub_filter_col_error(&DbError::Storage(
            "PostgreSQL error: column \"attnames\" does not exist".into()
        )));
        assert!(is_missing_pg15_pub_filter_col_error(&DbError::Storage(
            "PostgreSQL error: column \"rowfilter\" does not exist".into()
        )));
        assert!(!is_missing_pg15_pub_filter_col_error(&DbError::Storage(
            "PostgreSQL error: permission denied".into()
        )));
    }

    #[test]
    fn pg_snapshot_copy_and_count_sql_with_row_filters() {
        let cols = vec!["\"id\"".to_string(), "\"a\"".to_string()];
        assert_eq!(
            build_pg_snapshot_copy_sql("public", "t", &cols, None, None),
            "COPY (SELECT \"id\", \"a\" FROM \"public\".\"t\") TO STDOUT (FORMAT text)"
        );
        assert_eq!(
            build_pg_snapshot_copy_sql(
                "public",
                "t",
                &cols,
                None,
                Some("(region = 'eu'::text)")
            ),
            "COPY (SELECT \"id\", \"a\" FROM \"public\".\"t\" WHERE ((region = 'eu'::text))) TO STDOUT (FORMAT text)"
        );
        assert_eq!(
            build_pg_snapshot_copy_sql(
                "public",
                "t",
                &cols,
                Some("ctid >= '(0,0)'::tid AND ctid < '(10,0)'::tid"),
                None
            ),
            "COPY (SELECT \"id\", \"a\" FROM \"public\".\"t\" WHERE ctid >= '(0,0)'::tid AND ctid < '(10,0)'::tid) TO STDOUT (FORMAT text)"
        );
        assert_eq!(
            build_pg_snapshot_copy_sql(
                "public",
                "t",
                &cols,
                Some("ctid >= '(0,0)'::tid AND ctid < '(10,0)'::tid"),
                Some("(region = 'eu'::text)")
            ),
            "COPY (SELECT \"id\", \"a\" FROM \"public\".\"t\" WHERE (ctid >= '(0,0)'::tid AND ctid < '(10,0)'::tid) AND ((region = 'eu'::text))) TO STDOUT (FORMAT text)"
        );
        assert_eq!(
            build_pg_count_sql("public", "t", None),
            "SELECT COUNT(*) FROM \"public\".\"t\""
        );
        assert_eq!(
            build_pg_count_sql("public", "t", Some("(region = 'eu'::text)")),
            "SELECT COUNT(*) FROM \"public\".\"t\" WHERE ((region = 'eu'::text))"
        );
    }

    enum MockSqlReply {
        Rows(Vec<Vec<Option<String>>>),
        CopyOut(Vec<String>),
        Error(&'static str, &'static str),
        CommandOk,
    }

    fn write_mock_pg_frame(stream: &mut std::net::TcpStream, tag: u8, payload: &[u8]) {
        let len = (payload.len() + 4) as u32;
        stream.write_all(&[tag]).unwrap();
        stream.write_all(&len.to_be_bytes()).unwrap();
        stream.write_all(payload).unwrap();
    }

    fn spawn_mock_pg_sql_client<F>(
        server_version_num: u32,
        mut handler: F,
    ) -> (PgWireClient, std::thread::JoinHandle<()>)
    where
        F: FnMut(&str) -> MockSqlReply + Send + 'static,
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut srv, _) = listener.accept().unwrap();
            srv.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut hdr = [0u8; 5];
            while srv.read_exact(&mut hdr).is_ok() {
                let tag = hdr[0];
                let total_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                let body_len = total_len.saturating_sub(4);
                let mut body = vec![0u8; body_len];
                if body_len > 0 && srv.read_exact(&mut body).is_err() {
                    break;
                }
                if tag == b'X' {
                    break;
                }
                if tag != b'Q' {
                    continue;
                }
                let sql =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).into_owned();
                match handler(&sql) {
                    MockSqlReply::Rows(rows) => {
                        for row in rows {
                            let mut payload = Vec::new();
                            payload.extend_from_slice(&(row.len() as u16).to_be_bytes());
                            for cell in row {
                                match cell {
                                    Some(val) => {
                                        payload
                                            .extend_from_slice(&(val.len() as i32).to_be_bytes());
                                        payload.extend_from_slice(val.as_bytes());
                                    }
                                    None => {
                                        payload.extend_from_slice(&(-1i32).to_be_bytes());
                                    }
                                }
                            }
                            write_mock_pg_frame(&mut srv, b'D', &payload);
                        }
                        write_mock_pg_frame(&mut srv, b'C', b"SELECT 0\0");
                        write_mock_pg_frame(&mut srv, b'Z', b"I");
                    }
                    MockSqlReply::CopyOut(lines) => {
                        write_mock_pg_frame(&mut srv, b'H', &[0, 0, 0]);
                        for line in lines {
                            let mut data = line.into_bytes();
                            data.push(b'\n');
                            write_mock_pg_frame(&mut srv, b'd', &data);
                        }
                        write_mock_pg_frame(&mut srv, b'c', &[]);
                        write_mock_pg_frame(&mut srv, b'C', b"COPY 1\0");
                        write_mock_pg_frame(&mut srv, b'Z', b"I");
                    }
                    MockSqlReply::Error(code, msg) => {
                        let mut payload = Vec::new();
                        payload.push(b'S');
                        payload.extend_from_slice(b"ERROR\0");
                        payload.push(b'C');
                        payload.extend_from_slice(code.as_bytes());
                        payload.push(0);
                        payload.push(b'M');
                        payload.extend_from_slice(msg.as_bytes());
                        payload.push(0);
                        payload.push(0);
                        write_mock_pg_frame(&mut srv, b'E', &payload);
                        write_mock_pg_frame(&mut srv, b'Z', b"I");
                    }
                    MockSqlReply::CommandOk => {
                        write_mock_pg_frame(&mut srv, b'C', b"OK\0");
                        write_mock_pg_frame(&mut srv, b'Z', b"I");
                    }
                }
                srv.flush().unwrap();
            }
        });
        let client_tcp = std::net::TcpStream::connect(addr).unwrap();
        let client = PgWireClient {
            stream: Some(MaybeTlsStream::Plain(client_tcp)),
            timeout: Duration::from_secs(5),
            cur_read_timeout: None,
            read_buf: vec![0u8; 64 * 1024],
            read_pos: 0,
            read_end: 0,
            backend_key: None,
            server_version_num,
            copy_out_aborted: false,
            max_message_bytes: MAX_PG_WIRE_FRAME_BYTES,
            max_copy_row_bytes: MAX_PG_COPY_LINE_BYTES,
        };
        (client, handle)
    }

    fn pg_attr_row(
        name: &str,
        oid: &str,
        nullable: &str,
        typmod: &str,
        attnum: &str,
        attgenerated: &str,
    ) -> Vec<Option<String>> {
        vec![
            Some(name.to_string()),
            Some(oid.to_string()),
            Some(nullable.to_string()),
            Some(typmod.to_string()),
            Some(attnum.to_string()),
            Some(attgenerated.to_string()),
        ]
    }

    #[test]
    fn test_fetch_publication_publishes_stored_generated_on_conn() {
        // PostgreSQL 17 and earlier never publish generated columns and issue no catalog query.
        let pg17_queries = Arc::new(Mutex::new(Vec::<String>::new()));
        let pg17_q = Arc::clone(&pg17_queries);
        let (mut conn17, srv17) = spawn_mock_pg_sql_client(170_000, move |sql| {
            pg17_q.lock().unwrap().push(sql.to_string());
            MockSqlReply::Rows(vec![vec![Some("s".to_string())]])
        });
        assert!(!fetch_publication_publishes_stored_generated_on_conn(
            &mut conn17,
            "pub_gen"
        ));
        conn17.terminate();
        srv17.join().unwrap();
        assert!(pg17_queries.lock().unwrap().is_empty());

        // PostgreSQL 18 with pubgencols = 's' returns true.
        let pg18_queries = Arc::new(Mutex::new(Vec::<String>::new()));
        let pg18_q = Arc::clone(&pg18_queries);
        let (mut conn18_s, srv18_s) = spawn_mock_pg_sql_client(180_000, move |sql| {
            pg18_q.lock().unwrap().push(sql.to_string());
            MockSqlReply::Rows(vec![vec![Some("s".to_string())]])
        });
        assert!(fetch_publication_publishes_stored_generated_on_conn(
            &mut conn18_s,
            "pub_gen"
        ));
        conn18_s.terminate();
        srv18_s.join().unwrap();
        assert_eq!(
            pg18_queries.lock().unwrap().as_slice(),
            ["SELECT pubgencols::text FROM pg_publication WHERE pubname = 'pub_gen'"]
        );

        // PostgreSQL 18 with pubgencols = 'n', absent row, or query error returns false.
        let (mut conn18_n, srv18_n) = spawn_mock_pg_sql_client(180_000, |_| {
            MockSqlReply::Rows(vec![vec![Some("n".to_string())]])
        });
        assert!(!fetch_publication_publishes_stored_generated_on_conn(
            &mut conn18_n,
            "pub_gen"
        ));
        conn18_n.terminate();
        srv18_n.join().unwrap();

        let (mut conn18_empty, srv18_empty) =
            spawn_mock_pg_sql_client(180_000, |_| MockSqlReply::Rows(Vec::new()));
        assert!(!fetch_publication_publishes_stored_generated_on_conn(
            &mut conn18_empty,
            "pub_gen"
        ));
        conn18_empty.terminate();
        srv18_empty.join().unwrap();

        let (mut conn18_err, srv18_err) = spawn_mock_pg_sql_client(180_000, |_| {
            MockSqlReply::Error("42703", "column \"pubgencols\" does not exist")
        });
        assert!(!fetch_publication_publishes_stored_generated_on_conn(
            &mut conn18_err,
            "pub_gen"
        ));
        conn18_err.terminate();
        srv18_err.join().unwrap();
    }

    #[test]
    fn test_generated_columns_fail_closed_when_unpublished_and_allow_column_list() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_gencols_unpub_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. PostgreSQL 17 table with stored generated column `b` fails closed with no DDL.
        let sink17 = Arc::new(DdlRecordingSink::default());
        let cfg17 = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_gen17",
            "pub_gen17",
            dir.join("ck17.pgcd"),
        );
        let runner17 = PgMirrorRunner::new(cfg17, sink17.clone()).unwrap();
        let (mut conn17, srv17) = spawn_mock_pg_sql_client(170_000, |sql| {
            if sql.contains("FROM pg_attribute") {
                MockSqlReply::Rows(vec![
                    pg_attr_row("id", "20", "f", "-1", "1", ""),
                    pg_attr_row("a", "20", "f", "-1", "2", ""),
                    pg_attr_row("b", "20", "t", "-1", "3", "s"),
                ])
            } else {
                MockSqlReply::Rows(Vec::new())
            }
        });
        let err17 = runner17
            .introspect_and_create_table(&mut conn17, "public", "orders")
            .expect_err("PG 17 stored generated column must fail closed");
        conn17.terminate();
        srv17.join().unwrap();
        assert!(matches!(err17, DbError::InvalidArgument(_)), "got {err17:?}");
        assert!(is_fatal_cdc_error(&err17));
        let msg17 = err17.to_string();
        assert!(msg17.contains("public.orders"), "{msg17}");
        assert!(msg17.contains("b"), "{msg17}");
        assert!(msg17.contains("publication column list"), "{msg17}");
        assert!(msg17.contains("publish_generated_columns = stored"), "{msg17}");
        assert!(
            sink17.ddl.lock().unwrap().is_empty(),
            "failed introspection must not create target table"
        );

        // 2. PostgreSQL 18 with pubgencols = 'n' also fails closed with no DDL.
        let sink18_n = Arc::new(DdlRecordingSink::default());
        let cfg18_n = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_gen18n",
            "pub_gen18n",
            dir.join("ck18n.pgcd"),
        );
        let runner18_n = PgMirrorRunner::new(cfg18_n, sink18_n.clone()).unwrap();
        runner18_n.pg_catalog_available.store(true, Ordering::Release);
        let (mut conn18_n, srv18_n) = spawn_mock_pg_sql_client(180_000, |sql| {
            if sql.contains("pubgencols") {
                MockSqlReply::Rows(vec![vec![Some("n".to_string())]])
            } else if sql.contains("FROM pg_attribute") {
                MockSqlReply::Rows(vec![
                    pg_attr_row("id", "20", "f", "-1", "1", ""),
                    pg_attr_row("a", "20", "f", "-1", "2", ""),
                    pg_attr_row("b", "20", "t", "-1", "3", "s"),
                ])
            } else {
                MockSqlReply::Rows(Vec::new())
            }
        });
        let err18_n = runner18_n
            .introspect_and_create_table(&mut conn18_n, "public", "orders")
            .expect_err("PG 18 pubgencols='n' generated column must fail closed");
        conn18_n.terminate();
        srv18_n.join().unwrap();
        assert!(
            matches!(err18_n, DbError::InvalidArgument(_)),
            "got {err18_n:?}"
        );
        let msg18_n = err18_n.to_string();
        assert!(msg18_n.contains("public.orders") && msg18_n.contains("b"), "{msg18_n}");
        assert!(sink18_n.ddl.lock().unwrap().is_empty());

        // 3. PG 15+ publication column list excluding generated column `b` succeeds cleanly.
        let sink_cl = Arc::new(DdlRecordingSink::default());
        let cfg_cl = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_gen_cl",
            "pub_gen_cl",
            dir.join("ck_cl.pgcd"),
        );
        let runner_cl = PgMirrorRunner::new(cfg_cl, sink_cl.clone()).unwrap();
        runner_cl.pub_table_filters.lock().unwrap().insert(
            "public.orders".to_string(),
            PgPublicationTableFilter {
                published_columns: Some(BTreeSet::from(["id".to_string(), "a".to_string()])),
                has_explicit_column_list: true,
                row_filter: None,
            },
        );
        let (mut conn_cl, srv_cl) = spawn_mock_pg_sql_client(170_000, |sql| {
            if sql.contains("FROM pg_attribute") {
                MockSqlReply::Rows(vec![
                    pg_attr_row("id", "20", "f", "-1", "1", ""),
                    pg_attr_row("a", "20", "f", "-1", "2", ""),
                    pg_attr_row("b", "20", "t", "-1", "3", "s"),
                ])
            } else if sql.contains("relreplident") {
                MockSqlReply::Rows(vec![vec![Some("d".to_string())]])
            } else if sql.contains("indisprimary") {
                MockSqlReply::Rows(vec![vec![Some("id".to_string())]])
            } else {
                MockSqlReply::Rows(Vec::new())
            }
        });
        let meta_cl = runner_cl
            .introspect_and_create_table(&mut conn_cl, "public", "orders")
            .expect("publication column list omitting generated column must succeed");
        conn_cl.terminate();
        srv_cl.join().unwrap();
        assert_eq!(
            meta_cl.columns,
            vec![("id".to_string(), 20, false), ("a".to_string(), 20, false)]
        );
        let ddl_cl = sink_cl.ddl.lock().unwrap();
        assert!(!ddl_cl.is_empty());
        assert!(ddl_cl[0].contains("`id`") && ddl_cl[0].contains("`a`"));
        assert!(!ddl_cl[0].contains("`b`"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_generated_columns_pg18_stored_included_virtual_rejected_and_attnums_tracked() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_gencols_pg18_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. PG 18 with pubgencols = 's' mirrors stored generated column `b` in DDL,
        //    meta.columns, snapshot COPY column list, copied rows, and live attnum tracking.
        let sink = Arc::new(DdlRecordingSink::default());
        let cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_gen18s",
            "pub_gen18s",
            dir.join("ck18s.pgcd"),
        );
        let runner = PgMirrorRunner::new(cfg, sink.clone()).unwrap();
        runner.pg_catalog_available.store(true, Ordering::Release);

        let seen_sql = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_sql_srv = Arc::clone(&seen_sql);
        let (mut conn, srv) = spawn_mock_pg_sql_client(180_000, move |sql| {
            seen_sql_srv.lock().unwrap().push(sql.to_string());
            if sql.contains("pubgencols") {
                MockSqlReply::Rows(vec![vec![Some("s".to_string())]])
            } else if sql.contains("a.attgenerated") && sql.contains("a.atttypid") {
                MockSqlReply::Rows(vec![
                    pg_attr_row("id", "20", "f", "-1", "1", ""),
                    pg_attr_row("a", "20", "f", "-1", "2", ""),
                    pg_attr_row("b", "20", "t", "-1", "3", "s"),
                ])
            } else if sql.contains("a.attgenerated IN ('', 's')") {
                MockSqlReply::Rows(vec![
                    vec![Some("id".to_string()), Some("1".to_string())],
                    vec![Some("a".to_string()), Some("2".to_string())],
                    vec![Some("b".to_string()), Some("3".to_string())],
                ])
            } else if sql.contains("relreplident") {
                MockSqlReply::Rows(vec![vec![Some("d".to_string())]])
            } else if sql.contains("indisprimary") {
                MockSqlReply::Rows(vec![vec![Some("id".to_string())]])
            } else if sql.starts_with("COPY ") {
                MockSqlReply::CopyOut(vec!["1\t5\t10".to_string()])
            } else {
                MockSqlReply::CommandOk
            }
        });

        let mut ck = PgMirrorCheckpoint {
            slot_name: "slot_gen18s".into(),
            publication_name: "pub_gen18s".into(),
            ..PgMirrorCheckpoint::default()
        };
        let shutdown = AtomicBool::new(false);
        runner
            .run_initial_snapshot(
                &mut conn,
                &[("public".to_string(), "orders".to_string())],
                0x2000,
                "snap_1",
                &mut ck,
                &shutdown,
            )
            .expect("PG 18 pubgencols='s' snapshot with stored generated column must succeed");

        let live_attnums = runner
            .fetch_live_pg_column_attnums_on_conn(&mut conn, "public", "orders")
            .expect("live attnums query must succeed");
        conn.terminate();
        srv.join().unwrap();

        let meta = ck.tables.get("public.orders").expect("table in checkpoint");
        assert_eq!(
            meta.columns,
            vec![
                ("id".to_string(), 20, false),
                ("a".to_string(), 20, false),
                ("b".to_string(), 20, true),
            ]
        );
        let ddl = sink.ddl.lock().unwrap();
        assert!(
            ddl[0].contains("`b` Nullable(Int64)"),
            "target CREATE TABLE DDL must include stored generated column: {}",
            ddl[0]
        );
        let queries = seen_sql.lock().unwrap();
        assert!(
            queries.iter().any(|q| {
                q == "COPY (SELECT \"id\", \"a\", \"b\" FROM \"public\".\"orders\") TO STDOUT (FORMAT text)"
            }),
            "snapshot COPY must include stored generated column `b`, got: {queries:?}"
        );
        assert!(
            queries
                .iter()
                .any(|q| q.contains("AND a.attgenerated IN ('', 's')")),
            "live attnum lookup must include stored generated columns on PG 18 pubgencols='s'"
        );
        let written = sink.rows.lock().unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].1.len(), 1);
        assert_eq!(written[0].1[0].get("id"), Some(&JsonValue::Int(1)));
        assert_eq!(written[0].1[0].get("a"), Some(&JsonValue::Int(5)));
        assert_eq!(written[0].1[0].get("b"), Some(&JsonValue::Int(10)));
        assert_eq!(live_attnums.get("b"), Some(&3));
        assert_eq!(
            runner
                .introspected_ddl_cache
                .lock()
                .unwrap()
                .get("public.orders")
                .and_then(|st| st.attnums.get("b")),
            Some(&3)
        );

        // 2. PG 18 with pubgencols = 's' still fails closed on virtual ('v') generated columns.
        let sink_v = Arc::new(DdlRecordingSink::default());
        let cfg_v = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_gen18v",
            "pub_gen18v",
            dir.join("ck18v.pgcd"),
        );
        let runner_v = PgMirrorRunner::new(cfg_v, sink_v.clone()).unwrap();
        runner_v.pg_catalog_available.store(true, Ordering::Release);
        let (mut conn_v, srv_v) = spawn_mock_pg_sql_client(180_000, |sql| {
            if sql.contains("pubgencols") {
                MockSqlReply::Rows(vec![vec![Some("s".to_string())]])
            } else if sql.contains("FROM pg_attribute") {
                MockSqlReply::Rows(vec![
                    pg_attr_row("id", "20", "f", "-1", "1", ""),
                    pg_attr_row("a", "20", "f", "-1", "2", ""),
                    pg_attr_row("b", "20", "t", "-1", "3", "s"),
                    pg_attr_row("v", "20", "t", "-1", "4", "v"),
                ])
            } else {
                MockSqlReply::Rows(Vec::new())
            }
        });
        let err_v = runner_v
            .introspect_and_create_table(&mut conn_v, "public", "orders")
            .expect_err("PG 18 virtual generated column must fail closed");
        conn_v.terminate();
        srv_v.join().unwrap();
        assert!(matches!(err_v, DbError::InvalidArgument(_)), "got {err_v:?}");
        let msg_v = err_v.to_string();
        assert!(msg_v.contains("public.orders") && msg_v.contains("[v]"), "{msg_v}");
        assert!(sink_v.ddl.lock().unwrap().is_empty());

        // 3. Unknown non-empty attgenerated values are conservatively rejected as unsupported.
        let sink_u = Arc::new(DdlRecordingSink::default());
        let cfg_u = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_gen18u",
            "pub_gen18u",
            dir.join("ck18u.pgcd"),
        );
        let runner_u = PgMirrorRunner::new(cfg_u, sink_u.clone()).unwrap();
        runner_u.pg_catalog_available.store(true, Ordering::Release);
        let (mut conn_u, srv_u) = spawn_mock_pg_sql_client(180_000, |sql| {
            if sql.contains("pubgencols") {
                MockSqlReply::Rows(vec![vec![Some("s".to_string())]])
            } else if sql.contains("FROM pg_attribute") {
                MockSqlReply::Rows(vec![
                    pg_attr_row("id", "20", "f", "-1", "1", ""),
                    pg_attr_row("u", "20", "t", "-1", "2", "x"),
                ])
            } else {
                MockSqlReply::Rows(Vec::new())
            }
        });
        let err_u = runner_u
            .introspect_and_create_table(&mut conn_u, "public", "orders")
            .expect_err("unknown attgenerated value must fail closed");
        conn_u.terminate();
        srv_u.join().unwrap();
        assert!(matches!(err_u, DbError::InvalidArgument(_)), "got {err_u:?}");
        assert!(err_u.to_string().contains("[u]"), "{err_u}");
        assert!(sink_u.ddl.lock().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_generated_columns_reserved_metadata_names_still_rejected_first() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_gencols_reserved_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        for (label, version, catalog_available) in [
            ("pg17", 170_000u32, false),
            ("pg18_stored", 180_000u32, true),
        ] {
            let sink = Arc::new(DdlRecordingSink::default());
            let cfg = PgMirrorConfig::new(
                "127.0.0.1",
                5432,
                "postgres",
                "u",
                "p",
                format!("slot_{label}"),
                format!("pub_{label}"),
                dir.join(format!("ck_{label}.pgcd")),
            );
            let runner = PgMirrorRunner::new(cfg, sink.clone()).unwrap();
            runner
                .pg_catalog_available
                .store(catalog_available, Ordering::Release);
            let (mut conn, srv) = spawn_mock_pg_sql_client(version, |sql| {
                if sql.contains("pubgencols") {
                    MockSqlReply::Rows(vec![vec![Some("s".to_string())]])
                } else if sql.contains("FROM pg_attribute") {
                    MockSqlReply::Rows(vec![
                        pg_attr_row("id", "20", "f", "-1", "1", ""),
                        pg_attr_row("_peerdb_version", "20", "t", "-1", "2", "s"),
                    ])
                } else {
                    MockSqlReply::Rows(Vec::new())
                }
            });
            let err = runner
                .introspect_and_create_table(&mut conn, "public", "orders")
                .expect_err("reserved metadata name on generated column must be rejected");
            conn.terminate();
            srv.join().unwrap();
            assert!(
                matches!(err, DbError::InvalidArgument(_)),
                "{label}: got {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("public.orders")
                    && msg.contains("_peerdb_version")
                    && msg.contains("reserved for PeerDB pg-mirror metadata"),
                "{label}: expected reserved-name error first, got: {msg}"
            );
            assert!(sink.ddl.lock().unwrap().is_empty(), "{label}: no DDL");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pg17_unlisted_publication_attnames_still_rejects_stored_generated_column_and_caches_pubgencols()
    {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_cdc_pg17_attnames_gen_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Real PG 15-17 behavior: `CREATE PUBLICATION p FOR TABLE public.t` (no column list,
        // so `prattrs IS NOT NULL` is 'f') returns `attnames = ["id","a"]` omitting stored
        // generated column `b`. Bootstrap MUST still fail closed naming `b`!
        let sink = Arc::new(DdlRecordingSink::default());
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_pg17_gen",
            "pub_pg17_gen",
            dir.join("ck17_gen.pgcd"),
        );
        cfg.tables = vec!["public.t".to_string()];
        let runner = PgMirrorRunner::new(cfg, sink.clone()).unwrap();
        runner.pg_catalog_available.store(true, Ordering::Release);
        let (mut conn, srv) = spawn_mock_pg_sql_client(170_000, |sql| {
            if sql.contains("FROM pg_publication_tables") {
                MockSqlReply::Rows(vec![vec![
                    Some("public".to_string()),
                    Some("t".to_string()),
                    Some("[\"id\",\"a\"]".to_string()),
                    None,
                    Some("f".to_string()),
                ]])
            } else if sql.contains("FROM pg_attribute") {
                MockSqlReply::Rows(vec![
                    pg_attr_row("id", "23", "f", "-1", "1", ""),
                    pg_attr_row("a", "23", "t", "-1", "2", ""),
                    pg_attr_row("b", "23", "t", "-1", "3", "s"),
                ])
            } else {
                MockSqlReply::Rows(Vec::new())
            }
        });
        let _ = runner.fetch_publication_table_filters(&mut conn).unwrap();
        let err = runner
            .introspect_and_create_table(&mut conn, "public", "t")
            .expect_err("PG 17 FOR TABLE public.t with stored generated column b must fail closed even though attnames omits b");
        conn.terminate();
        srv.join().unwrap();
        assert!(matches!(err, DbError::InvalidArgument(_)), "got {err:?}");
        assert!(err.to_string().contains("[b]"), "{err}");
        assert!(sink.ddl.lock().unwrap().is_empty());

        // 2. Explicit PG 15-17 column list (`FOR TABLE public.t (id, a)`, `prattrs IS NOT NULL` = 't')
        // intentionally excludes `b` and succeeds cleanly without `b`.
        let sink_ex = Arc::new(DdlRecordingSink::default());
        let mut cfg_ex = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_pg17_ex",
            "pub_pg17_ex",
            dir.join("ck17_ex.pgcd"),
        );
        cfg_ex.tables = vec!["public.t".to_string()];
        let runner_ex = PgMirrorRunner::new(cfg_ex, sink_ex.clone()).unwrap();
        runner_ex.pg_catalog_available.store(true, Ordering::Release);
        let (mut conn_ex, srv_ex) = spawn_mock_pg_sql_client(170_000, |sql| {
            if sql.contains("FROM pg_publication_tables") {
                MockSqlReply::Rows(vec![vec![
                    Some("public".to_string()),
                    Some("t".to_string()),
                    Some("[\"id\",\"a\"]".to_string()),
                    None,
                    Some("t".to_string()),
                ]])
            } else if sql.contains("FROM pg_attribute") {
                MockSqlReply::Rows(vec![
                    pg_attr_row("id", "23", "f", "-1", "1", ""),
                    pg_attr_row("a", "23", "t", "-1", "2", ""),
                    pg_attr_row("b", "23", "t", "-1", "3", "s"),
                ])
            } else if sql.contains("indisprimary") {
                MockSqlReply::Rows(vec![vec![Some("id".to_string())]])
            } else {
                MockSqlReply::Rows(Vec::new())
            }
        });
        let _ = runner_ex.fetch_publication_table_filters(&mut conn_ex).unwrap();
        let meta = runner_ex
            .introspect_and_create_table(&mut conn_ex, "public", "t")
            .expect("explicit column list excluding generated column b must succeed");
        conn_ex.terminate();
        srv_ex.join().unwrap();
        assert_eq!(
            meta.columns.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(),
            vec!["id", "a"]
        );

        // 3. Verify `pubgencols` is queried once per connection/publication and cached across
        // repeated introspections and live attnum lookups on PG 18.
        let sink_18 = Arc::new(DdlRecordingSink::default());
        let cfg_18 = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "slot_pg18_cache",
            "pub_pg18_cache",
            dir.join("ck18_cache.pgcd"),
        );
        let runner_18 = PgMirrorRunner::new(cfg_18, sink_18.clone()).unwrap();
        runner_18.pg_catalog_available.store(true, Ordering::Release);
        let pubgencols_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let q_cnt = Arc::clone(&pubgencols_queries);
        let (mut conn_18, srv_18) = spawn_mock_pg_sql_client(180_000, move |sql| {
            if sql.contains("pubgencols") {
                q_cnt.fetch_add(1, Ordering::SeqCst);
                MockSqlReply::Rows(vec![vec![Some("s".to_string())]])
            } else if sql.contains("SELECT a.attname, a.attnum::bigint") {
                MockSqlReply::Rows(vec![
                    vec![Some("id".to_string()), Some("1".to_string())],
                    vec![Some("b".to_string()), Some("2".to_string())],
                ])
            } else if sql.contains("FROM pg_attribute") {
                MockSqlReply::Rows(vec![
                    pg_attr_row("id", "23", "f", "-1", "1", ""),
                    pg_attr_row("b", "23", "t", "-1", "2", "s"),
                ])
            } else if sql.contains("indisprimary") {
                MockSqlReply::Rows(vec![vec![Some("id".to_string())]])
            } else {
                MockSqlReply::Rows(Vec::new())
            }
        });
        let _ = runner_18
            .introspect_and_create_table(&mut conn_18, "public", "t1")
            .unwrap();
        let _ = runner_18
            .introspect_and_create_table(&mut conn_18, "public", "t2")
            .unwrap();
        let _ = runner_18
            .fetch_live_pg_column_attnums_on_conn(&mut conn_18, "public", "t1")
            .unwrap();
        conn_18.terminate();
        srv_18.join().unwrap();
        assert_eq!(
            pubgencols_queries.load(Ordering::SeqCst),
            1,
            "pubgencols must be queried once per connection/publication and cached across calls"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
