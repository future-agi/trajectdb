//! Apply levels for Multi-Raft log entries.
//!
//! Each replica of a shard runs every committed log entry against its own copy of the data.
//! During a rolling upgrade, replicas run different builds. An apply level names one set of
//! apply semantics, so that a committed entry means the same thing on every build that accepts
//! it:
//!
//! - The leader stamps each log entry with the level it was proposed under, in the
//!   `apply_level` key of the log envelope (next to `purge_floor_ns`).
//! - A replica halts before an entry whose level it does not support, instead of applying it
//!   under other rules. Its applied index stays below the entry, `/readyz` reports 503 and the
//!   shard status shows the error, as for an unknown command.
//! - A replica refuses to open a shard whose recorded level (`apply_level.state` in the shard's
//!   directory) it does not support, before it opens the shard's Raft log. It also refuses a
//!   snapshot that carries such a level, before it installs anything, and reports the refusal in
//!   its log and, unless its apply is halted, in the shard status.
//! - Each chunk of the snapshot a shard writes when it compacts its log carries the shard's
//!   level in the same `apply_level` key. Followers keep the received chunk bytes, so a
//!   snapshot a follower passes on after it becomes leader keeps the level it was taken at.
//! - An entry or snapshot with no level was written by a build that predates apply levels. It is
//!   read as level 1 ([`APPLY_LEVEL_UNSTAMPED`]).
//! - Every reply to a Raft RPC and every shard status advertises the range of levels the replica
//!   supports (`apply_level_min`, `apply_level_max`), next to `supported_ops`. A replica that
//!   advertises `supported_ops` but no range predates apply levels and applies level-1 entries
//!   the same way; [`peer_apply_level_max`] counts it as level 1. A replica that advertises
//!   neither skips commands it does not know; it counts as level 0 and supports no level.
//!
//! | Level | Meaning |
//! |-------|---------|
//! | 1 | The baseline apply semantics used before a shard adopts level 2 (including during a mixed-version rolling upgrade from `v1.12.0` or while `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE` is set). Inside a Multi-Raft entry, the checks listed for level 2 keep their earlier, permissive behaviour, except that an SQL entry whose leader stamped it with `strict_write_values` (every peer advertised that capability) gets the value checks of a direct statement: undecodable `Array`, `Tuple` and `Map` text is refused, and so is a `Vector(N)` value that does not hold `N` finite numbers. A dataset write is checked strictly at apply only when the leader marks the payload with `_tdb_raft_strict_version`. A migration record or rollback whose statement fails with a deterministic error is recorded as the entry's outcome on every replica, which keeps applying ([`LEVEL_MIGRATION_STATEMENT_ERRORS`]). |
//! | 2 | Adopted automatically by a shard leader via a replicated `adopt_apply_level` entry once the leader has applied its no-op for the current term, every voting peer in the group has reported support for level 2 in the current term (without an unconfirmed RPC failure), and `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE` is off. An entry at level 2 applies the current single-node semantics for exact fractional interval multipliers and the calendar INTERVAL error ([`LEVEL_EXACT_INTERVAL_MULTIPLIER`]), NULL and nonnumeric INTERVAL counts ([`LEVEL_INTERVAL_COUNT_CHECKS`]), function-name checks in computed columns and analytics operands ([`LEVEL_ADDED_FUNCTION_CHECKS`]), the group key and aggregate argument check of an incremental materialized view body ([`LEVEL_MV_BODY_CHECKS`]), strict container text for `Array`, `Tuple` and `Map` columns ([`LEVEL_STRICT_CONTAINER_TEXT`]), strict temporal validation for `Date`, `Date32`, `DateTime`, `DateTime64`, `TIMESTAMPTZ` and `INTERVAL` literals, casts, comparisons, and DML writes ([`LEVEL_STRICT_TEMPORAL_VALUES`]), the numeric index of an `IN (subquery)` set for a declared column operand in DML ([`LEVEL_IN_SUBQUERY_DECLARED_OPERAND_INDEX`]), strict SQL three-valued NULL semantics for multi-column tuple `IN`/`NOT IN` and tuple equality ([`LEVEL_TUPLE_IN_3VL`]), unprojected window evaluation in `ORDER BY` and rejecting `SELECT DISTINCT ... ORDER BY <unprojected window>` ([`LEVEL_ORDER_BY_WINDOW_EVAL`]), coercing `'DOUBLE PRECISION'` in `JSONExtract` / `JSONExtractKeysAndValues` ([`LEVEL_DOUBLE_PRECISION_JSON_COERCE`]), skipping an empty regular expression match that starts where the previous match ended ([`LEVEL_REGEX_ADJACENT_EMPTY_MATCH_SKIP`]), exact typed integer aggregates, wide-integer `ORDER BY` / `GREATEST` / `LEAST` ordering, wide-integer subquery/set-op column typing ([`LEVEL_JOIN_EXACT_INT_AGG`]), the `not_found` error class on a ClickHouse HTTP insert into a table that does not exist ([`LEVEL_CLICKHOUSE_INSERT_MISSING_TABLE_CLASS`]), a halt, instead of a recorded client error, on a node-local span payload failure or a span `DELETE` over detached cold segments ([`LEVEL_REPLICATED_NODE_LOCAL_HALT`]), filling omitted non-`Nullable` custom-table columns without an explicit `DEFAULT` with their ClickHouse type default ([`LEVEL_OMITTED_NON_NULLABLE_TYPE_DEFAULTS`]), memory-budgeted untruncated `range()` evaluation ([`LEVEL_RANGE_UNTRUNCATED`]), halting Multi-Raft apply on `DbError::QueryCancelled` / HTTP 499 `cancelled` ([`LEVEL_QUERY_CANCELLED_HALTS_APPLY`]), no derived-subquery merging or scalar fast paths for a SELECT that contains a row-multiplying function such as `arrayJoin` ([`LEVEL_ARRAY_JOIN_DERIVED_NO_MERGE`]), backtick-quoted SQL text as `Token::QuotedIdent` with backtick stripping on `PREPARE`, `CREATE MATERIALIZED VIEW` and tuple `ENGINE(...)` headers ([`LEVEL_BACKTICK_QUOTED_IDENT`]), rejecting explicit `NULL` writes into non-`Nullable` `Float32`/`Float64` columns and adopting IEEE-754 non-finite float SQL evaluation semantics ([`LEVEL_NON_NULLABLE_FLOAT_CHECKS`]), per-model automatic span cost estimation rates ([`LEVEL_PER_MODEL_PRICING`]), quoted field names in `Tuple(...)` DDL column types ([`LEVEL_QUOTED_TUPLE_DDL_FIELD_NAMES`]), returning `InvalidArgument` instead of `NotFound` when a SQL mutation targets a built-in table or materialized view that does not support that statement ([`LEVEL_BUILTIN_UNSUPPORTED_DML_INVALID_ARG`]), enforcing source-table row-level security policies on materialized view readers ([`LEVEL_MV_SNAPSHOT_RLS`]), rejecting `ALTER TABLE ... RENAME COLUMN` on custom-table columns referenced by an incremental materialized view ([`LEVEL_MV_RENAME_COLUMN_GUARD`]), scoping `TRAJECTORY` evaluation strictly to RLS-visible spans and evaluating `TRAJECTORY` before span-level prefilters ([`LEVEL_TRAJECTORY_PREFILTER_ORDER`]), RBAC, ownership, source-table identity, and row-policy enforcement on dictionary lookup functions inside replicated DML/DDL along with strict non-default-database `DROP DICTIONARY` replay checks ([`LEVEL_DICTIONARY_READ_ACCESS_CONTROL`]), dictionary lookup errors, refusing replicated `FILE`-source `CREATE [OR REPLACE] DICTIONARY`, atomic table-backed `CREATE [OR REPLACE] DICTIONARY`, `LIFETIME(MIN a MAX b)`, deterministic `RELOAD DICTIONARY` missing-source errors and legacy scope stamping, scoped `SYSTEM RELOAD DICTIONARIES` (skips per-dictionary errors on direct calls and deterministic data, ownership, and cross-tenant denials in replicated apply), default/value coercion, precision-aware `dictGetDateTime`, and suppressing file dictionary auto-refresh during apply ([`LEVEL_DICTIONARY_LOOKUP_ERRORS`]), nested `/* ... */` block-comment depth tracking and unterminated-comment rejection in migration SQL splitting ([`LEVEL_NESTED_MIGRATION_COMMENTS`]), soft-deleting expired spans on `main` via `.tdv` deletion vectors in branch-pinned segments plus reclaiming unpinned zero-live cold-remote segments during `APPLY RETENTION` ([`LEVEL_BRANCH_PINNED_RETENTION_EXPIRY`]), erasing trace-linked Eval LSM records on GDPR user/trace erasure ([`LEVEL_GDPR_TRACE_LINKED_LSM_ERASURE`]), skipping the non-replicated process-local HTTP `Idempotency-Key` receipt cache during replicated apply ([`LEVEL_REPLICATED_HTTP_RECEIPT_BYPASS`]), replicated `SHRED ENCRYPTION KEY` with idempotent replay ([`LEVEL_REPLICATED_KMS_SHRED`]), strict unknown-trace/span refusal on score writes under active span RLS ([`LEVEL_STRICT_SCORE_TRACE_RLS`]), custom-table flush/compaction maintenance omitting retired named-key columns ([`LEVEL_RETIRED_KEY_MAINTENANCE`]), case-sensitive `hasToken` evaluation and `hasTokenCaseInsensitive` ([`LEVEL_HASTOKEN_CASE_SENSITIVE`]), value-only offloaded chat-message matching in `SEARCH_TEXT` ([`LEVEL_SEARCH_TEXT_VALUE_SCAN`]), geo-residency enforcement across structured write routes plus policy-drop deactivation ([`LEVEL_GEO_RESIDENCY_ENFORCEMENT`]), ClickHouse HTTP `param_*` TabSeparated unescaping, context-aware `Array(T)` literal rendering, and finite scientific-notation `Decimal` binding ([`LEVEL_CH_HTTP_PARAM_BINDING`]), IEEE-754 `NaN` and exact `Int64`/`Float64` SQL comparison semantics ([`LEVEL_IEEE_NAN_COMPARISONS`]), numeric-only `users`/`conversations` rollup `avg_score`/`score_count` ([`LEVEL_NUMERIC_ONLY_ROLLUP_SCORES`]), exact distinct `trace_count`/`conversation_count`/`session_count` on `users`/`conversations` rollups ([`LEVEL_EXACT_ROLLUP_DISTINCT_COUNTS`]), step-prefix Merkle divergence detection across mid-trajectory prompt rewrites ([`LEVEL_MERKLE_STEP_PREFIX_DIFF`]), returning an error when `RELOAD DICTIONARY` targets a table-backed dictionary whose source table does not exist ([`LEVEL_DICT_MISSING_SOURCE_RELOAD`]), LWW-deduplicated `attribute_catalog` counts with shared-tail mixed-type widening and NULL/NaN filtering ([`LEVEL_ATTRIBUTE_CATALOG_LWW_AND_TAIL`]), write-order `cleared_at_epoch` masking, `__trajectdb_write_epoch` stamping and client-value stripping, built-in extension resolution in compact span joins for `ALTER TABLE spans CLEAR COLUMN` ([`LEVEL_SPANS_CLEAR_COLUMN_WRITE_EPOCH`]), exact-integer epoch datetime scaling across pushed-down scans, `CompiledPredOp` string arms, generic declared-temporal comparisons, `CAST(... AS DateTime/DateTime64)`, `toDateTime`/`toDateTime64` Float normalization, four-scale `eval_expr_to_unix_ns` for non-`DateTime64(9)` declared temporal columns, `ASOF JOIN` on declared temporal columns, vectorized attribute predicates, and `IN (subquery)` ([`LEVEL_EPOCH_DATETIME_COMPARE`]), durable LWW span tombstones with updated secondary-index reconciliation during replicated WAL apply ([`LEVEL_DURABLE_LWW_TOMBSTONES`]), reserving the internal `__trajectdb_wan_tenant` span attribute key on replicated HTTP/ClickHouse/custom-row ingest ([`LEVEL_WAN_TENANT_PROVENANCE`]), declared custom-table `DateTime` / `DateTime64` instant comparison and epoch normalization in DML ([`LEVEL_DATETIME64_DML_INSTANT_COMPARE`]), enforcing column-alias and table-qualifier guards (plus `String` column eligibility) on the custom-table single-column columnar fast path ([`LEVEL_STREAMING_EXPORT_BUDGET`]), atomic edge-sync blob/Merkle payload resolution, derived metadata storage, and equal-version empty-payload span repair ([`LEVEL_EDGE_SYNC_BLOB_RESOLUTION`]), equal-`_version` live span replacement for changed payloads with auto-estimated cost provenance ([`LEVEL_EQUAL_VERSION_SPAN_REPLACE`]), retraction on global (no `GROUP BY`) incremental materialized views ([`LEVEL_GLOBAL_MV_RETRACTION`]), the Iceberg REST catalog semantics ([`LEVEL_ICEBERG_CATALOG_V2`]), positional `null` preservation and element validation for robotics sensor frames ([`LEVEL_SENSOR_FRAME_NULL_ALIGNMENT`]), spec `DataEnd` (`0x0F`) and linked-block LZ4 decoding for MCAP uploads ([`LEVEL_MCAP_SPEC_DECODE`]), leader-stamped trace-tenant resolution in geo-residency write gates ([`LEVEL_GEO_TRACE_TENANT_STORAGE_LOOKUP`]), route-level geo-residency checks on `POST /api/v1/memories` ([`LEVEL_MEMORY_HTTP_GEO_GATE`]), wildcard/role/scope filtering on `POST /api/v1/rl/signals` tenant scopes ([`LEVEL_RL_SIGNAL_TENANT_SCOPE_FILTER`]), strict `i64::MAX` span/OTLP timestamp bounds ([`LEVEL_STRICT_SPAN_UINT64_TIMESTAMP`]), lossless `JSONEachRow` `UInt64` parsing ([`LEVEL_STRICT_JSON_EACH_ROW_UINT64`]), strict `DateTime64` tick/nanosecond bounds ([`LEVEL_STRICT_DATETIME64_RANGE`]), PostgreSQL array casts, quantified comparisons, and virtual catalog/scalar compatibility ([`LEVEL_PG_ARRAY_CAST_AND_QUANTIFIED`]), lossless arbitrary trace/span IDs on annotations and `.tivf` builds ([`LEVEL_ARBITRARY_RAW_IDS`]), schema-qualified and PostgreSQL `oid`/`name`/`reg*` and `[]` array `CAST` targets ([`LEVEL_CAST_TARGET_WIDENING`]), extended score source codes `PROGRAMMATIC`, `RLVR` and `API` ([`LEVEL_EXTENDED_SCORE_SOURCES`]), unquoted `UInt64` numeric literals and JSON integers above `i64::MAX` ([`LEVEL_UINT64_LITERALS_AND_JSON`]), projecting `gen_ai.output.messages` arrays and structured message envelopes into `spans.output_text` ([`LEVEL_OTLP_OUTPUT_TEXT_PROJECTION`]), row-level security scoping for non-superuser `can_admin` roles on whole-store routes, trace deletes and `PURGE TRACE` ([`LEVEL_RLS_ADMIN_ROUTE_SCOPING`]), column-qualified branch tenant namespaces for RLS-scoped roles ([`LEVEL_BRANCH_QUALIFIED_TENANT`]), propagating the caller's evaluation context in custom-table global-aggregate `HAVING` and derived projections ([`LEVEL_FAST_AGG_CALLER_CONTEXT`]), refusing `SET ROLE` / `RESET ROLE` (including `PREPARE` wrappers) on ClickHouse/stateless listeners while recording originating SQL dialect flags on `PREPARE` and using them on `EXECUTE` ([`LEVEL_PREPARED_SET_ROLE_AND_DIALECT`]), relational user-table column type coercion, primary-key normalization, and non-finite IEEE float persistence (`NaN`/`Infinity` side-list encoding in `UserTable`, `StoredRow`, custom-table WAL, `.ctseg` segments, and level-2 snapshots) ([`LEVEL_RELATIONAL_TYPE_COERCION`]), refusing `COPY ... FROM '<path>'` inside replicated apply so replicas never read node-local files while direct statements use schema-typed `COPY FROM` parsing for relational and custom tables ([`LEVEL_COPY_SCHEMA_TYPED`]), and temporal normalization in array membership and search functions ([`LEVEL_ARRAY_TEMPORAL_NORMALIZATION`]). |
//! | 3 | Adopted automatically by a shard leader via a replicated `adopt_apply_level` entry once the leader has applied its no-op for the current term, every voting peer in the group has reported support for level 3 in the current term (without an unconfirmed RPC failure), and `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE` is off. An entry at level 3 activates the level 3 rules listed in `docs/operations/upgrades.md`. Below level 3 (levels 1 and 2), Multi-Raft apply keeps the v1.13.2 semantics so mixed-version rolling upgrades stay deterministic across replicas. |
//!
//! `docs/operations/upgrades.md` (*Apply level 3 rules*) is the single canonical list of level 3
//! rules: place any new level 3 constant directly after the constant that precedes it
//! alphabetically in `docs/operations/upgrades.md`, never at the end of this file, so concurrent
//! additions meet only when two new rules are neighbours (all level 3 rules ship in one release;
//! later rules take level 4 and raise [`APPLY_LEVEL_MAX`]).
//!
//! The leader stamps the shard's recorded level. Rules for later levels:
//!
//! - A shard may adopt a level above 1 only after its leader has applied its no-op for the
//!   current term and every voter has reported, in a reply received in that term, that it
//!   supports the level (`ShardRaftGroup::check_voters_support_apply_level`). A voter that is
//!   down delays the adoption; it does not block ordinary writes.
//! - A build with `APPLY_LEVEL_MIN = k` refuses to open a shard whose recorded level is below
//!   `k`, and halts on an entry stamped below `k`. Raising the minimum one release after a level
//!   is adopted lets the code for older levels be removed.
//! - A new field in the payload of an existing command that changes what apply does (for
//!   example a new key in a replicated span or score) belongs to a level as well, because the
//!   op name does not show it. Below that level the shard leader removes the field, or refuses
//!   the proposal with a retryable error, in its propose path after it decodes the command.
//!   Coordinators encode payloads without knowing the shard's level, so the payload encoders
//!   cannot make this check.
//!
//! In-process tests can run replicas of builds with different highest levels side by side, for
//! example a replica of the previous release next to replicas of the candidate:
//! `ShardRaftConfig::apply_level_max_override` replaces [`APPLY_LEVEL_MAX`] for one shard group.
//! While that group opens, applies entries, installs snapshots, answers Raft RPCs and checks
//! voter support, it holds a [`SupportedApplyLevelScope`] with its value, so every level check
//! and every advertised range on that thread uses it. Group code on any other path that checks
//! or advertises a level must enter that scope or take the group's level explicitly
//! ([`supported_apply_level_max`]). The override accepts values from [`APPLY_LEVEL_MIN`] to one
//! level above [`APPLY_LEVEL_MAX`]; the group refuses to open with any other value. No
//! command-line flag or configuration key sets the override; without it a replica uses
//! [`APPLY_LEVEL_MAX`].

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;

use crate::codec::json::JsonValue;
use crate::error::{DbError, Result};

/// Lowest apply level this build applies.
pub const APPLY_LEVEL_MIN: u32 = 1;

/// Highest apply level this build applies. An entry, snapshot or shard directory above it is
/// refused.
pub const APPLY_LEVEL_MAX: u32 = 3;

/// First level at which OTLP span decoding recognizes OpenLLMetry underscore prompt-cache token
/// aliases (`gen_ai.usage.cache_read_input_tokens` and `gen_ai.usage.cache_creation_input_tokens`)
/// and feeds them into automatic span cost estimation. Below level 3 (including rolling upgrades
/// with level-2 replicas), replicated OTLP apply keeps the dotted/OpenInference alias set only.
pub const LEVEL_OTLP_OPENLLMETRY_CACHE_ALIASES: u32 = 3;

/// First level at which robotics `SensorFrame` decoding treats omitted or `null` `ee_pose` and
/// `control_hz` as absent (non-finite sentinels, returning `NULL` for `control_hz` in SQL and
/// omitting absent `fps` / `observation.ee_pose` in LeRobot exports), requires 7 elements when
/// `ee_pose` is supplied, and tags stored WAL/LSM frames with `"optional_pose_hz": true`.
/// Below level 3 (including rolling upgrades with level-2 replicas), replicated apply keeps
/// `v1.13.2` default `[0; 7]` / `50.0 Hz` semantics.
pub const LEVEL_OPTIONAL_SENSOR_FRAME_POSE_HZ: u32 = 3;

/// First level at which Multi-Raft apply resolves wildcard-preceded `SELECT` expressions in
/// `ORDER BY` and `LIMIT BY` by projected row width (falling back to direct expression evaluation
/// when wildcards appear on both sides), matching direct queries and standalone migrations. Below
/// this level (levels 1 and 2, plus unstamped Multi-Raft entries), replicated apply keeps the
/// pre-level-3 cursor-counting loop so materialized views and DML subqueries store identical rows
/// across mixed-version replicas.
pub const LEVEL_ORDER_BY_WILDCARD_POSITION: u32 = 3;

/// First level at which Multi-Raft apply clamps Iceberg `last-updated-ms` and server-generated
/// `snapshot-log` timestamps to remain monotonic with existing log entries and derives server
/// timestamps from the replicated Raft log entry (`purge_floor_ns`) rather than each replica's
/// local clock. Below level 3 (rolling upgrades from `v1.13.2`), replicated apply preserves
/// level-2 behavior.
pub const LEVEL_ICEBERG_MONOTONIC_TIMESTAMPS: u32 = 3;

/// Level of a log entry or snapshot that carries no `apply_level` key, i.e. one written by a
/// build that predates apply levels.
pub const APPLY_LEVEL_UNSTAMPED: u32 = 1;

/// First level at which Multi-Raft apply and leader pre-proposal checks prevent
/// `Statement::CreateCustomTable` in the `default` database from shadowing an existing relational
/// table, regular view, snapshot materialized view, or incremental materialized view. Below level
/// 3, replicated apply preserves the earlier level-2 permissive behavior during rolling upgrades.
pub const LEVEL_CUSTOM_TABLE_COLLISION_GUARD: u32 = 3;

/// First level at which Multi-Raft apply scales a fixed-unit interval by a fractional
/// multiplier exactly and refuses a fractional multiplier on a calendar interval.
pub const LEVEL_EXACT_INTERVAL_MULTIPLIER: u32 = 2;

/// First level at which Multi-Raft apply evaluates a NULL INTERVAL count, or a nonnumeric count
/// of a fixed unit, to NULL instead of one unit.
pub const LEVEL_INTERVAL_COUNT_CHECKS: u32 = 2;

/// First level at which Multi-Raft apply checks function names in `MATERIALIZED` and `ALIAS`
/// column expressions and in analytics command operands.
pub const LEVEL_ADDED_FUNCTION_CHECKS: u32 = 2;

/// First level at which Multi-Raft apply runs the group key and aggregate argument check of an
/// incremental materialized view body.
pub const LEVEL_MV_BODY_CHECKS: u32 = 2;

/// First level at which Multi-Raft apply refuses undecodable `Array`, `Tuple` and `Map` text in
/// inserted and updated values. Below it, an SQL entry whose leader stamped it with
/// `strict_write_values` (every peer advertised that capability) is checked the same way.
pub const LEVEL_STRICT_CONTAINER_TEXT: u32 = 2;

/// First level at which Multi-Raft apply enforces strict date, timestamp and interval validation
/// in SQL casts (`CAST(... AS Date/DateTime/INTERVAL)`), literals, temporal `WHERE` comparisons,
/// and inserted/updated temporal columns. Level-1 entries — including entries stamped with
/// `strict_write_values` — keep the earlier permissive behaviour.
pub const LEVEL_STRICT_TEMPORAL_VALUES: u32 = 2;

/// First level at which Multi-Raft apply refuses `NULL` in non-Nullable `Float32`/`Float64`
/// columns on inserted and updated rows and adopts IEEE-754 non-finite float SQL evaluation
/// semantics (`inf`/`nan` identifiers, unary `+`, `toFloat*`/cast, and non-finite arithmetic).
/// Below it (even when `strict_write_values` is stamped), committed replicated entries keep the
/// earlier permissive coercion and legacy `NULL` float evaluation during rolling upgrades and log
/// replay.
pub const LEVEL_NON_NULLABLE_FLOAT_CHECKS: u32 = 2;

/// First level at which Multi-Raft apply builds the numeric index of an `IN (subquery)` set for a
/// declared column operand of a DML statement, as a direct statement does: an `Int64` 500 then
/// matches the text '500.0', and a `String` '500' matches the number 500. Below it, apply builds
/// the index only for a dynamic operand.
pub const LEVEL_IN_SUBQUERY_DECLARED_OPERAND_INDEX: u32 = 2;

/// First level at which Multi-Raft apply evaluates multi-column tuple `IN` / `NOT IN`
/// subqueries, literal tuple lists, and tuple equality with strict SQL three-valued NULL
/// semantics, as a direct statement does. Below it, apply keeps the pre-change canonical string
/// set matching so committed DML entries replay identically across rolling upgrades.
pub const LEVEL_TUPLE_IN_3VL: u32 = 2;

/// First level at which Multi-Raft apply evaluates unprojected window functions in `ORDER BY`
/// (including inside DML subqueries with `ORDER BY <window> ... LIMIT`) and rejects
/// `SELECT DISTINCT ... ORDER BY <unprojected window>`, as a direct statement does. Below it,
/// apply keeps the pre-change projection-only window detection so committed DML entries replay
/// identically across rolling upgrades.
pub const LEVEL_ORDER_BY_WINDOW_EVAL: u32 = 2;

/// First level at which Multi-Raft apply coerces `'DOUBLE PRECISION'` as a Float64 target type in
/// `JSONExtract` and `JSONExtractKeysAndValues`, as a direct statement does. Below it, apply
/// passes values through unchanged for `'DOUBLE PRECISION'` so committed DML entries replay
/// identically across rolling upgrades.
pub const LEVEL_DOUBLE_PRECISION_JSON_COERCE: u32 = 2;

/// First level at which Multi-Raft apply skips an empty regular expression match that starts
/// where the previous match ended (`extractAll('aaa-b', '(a*)')` is `['aaa', '', '']`), as a
/// direct statement does. Below it, every empty match counts.
pub const LEVEL_REGEX_ADJACENT_EMPTY_MATCH_SKIP: u32 = 2;

/// First level at which a ClickHouse HTTP insert into a table that does not exist reports the
/// `not_found` error class during Multi-Raft apply. A follower that lacks the table then halts
/// before the entry instead of recording a client error and skipping the committed rows.
pub const LEVEL_CLICKHOUSE_INSERT_MISSING_TABLE_CLASS: u32 = 2;

/// First level at which Multi-Raft apply uses exact typed integer accumulators (`sum`, `sumIf`,
/// `sum(DISTINCT ...)`, `avg`, `avgIf`, `min`, `max`, `minIf`, `maxIf`) across joins and general
/// aggregation, wide-integer numeric `ORDER BY` / window / set-operation / `GREATEST` / `LEAST`
/// ordering, and wide-integer subquery/set-op column typing, matching direct statements. Below it,
/// replicated SQL DML keeps the earlier `Float64` accumulation, default `compare_json_total`
/// ordering, and subquery column typing so committed entries apply identically on every replica.
pub const LEVEL_JOIN_EXACT_INT_AGG: u32 = 2;

/// First level at which Multi-Raft apply accepts backtick- or double-quoted field names (including
/// names containing spaces or commas) inside `Tuple(...)` DDL column types, as direct statements do.
pub const LEVEL_QUOTED_TUPLE_DDL_FIELD_NAMES: u32 = 2;

/// First level at which Multi-Raft apply halts, with a fixed sanitized `Storage` error, on a
/// node-local span payload failure (a missing or unreadable Merkle chunk during a payload-reading
/// `DELETE`, materialized view population, equal-version LWW payload comparison, or DML subquery
/// over `spans`) and on a span `DELETE` while cold segments are detached. The replica keeps its
/// applied index below the entry until the operator restores the data, instead of recording the
/// failure as a client error or changing the LWW outcome that the other replicas reach. Errors
/// that every replica reaches alike (an oversized blob, undecodable stored content) are recorded
/// at every level. Below this level the earlier behaviour applies, so replicas of different builds
/// record the same outcome.
pub const LEVEL_REPLICATED_NODE_LOCAL_HALT: u32 = 2;

/// First level at which Multi-Raft apply fills omitted non-`Nullable` custom-table columns that
/// declare no `DEFAULT` with their ClickHouse type default (`""`, `0`, `0.0`, `false`, epoch
/// date/timestamp, `[]`, `{}`), as a direct insert does. Below it, omitted columns without an
/// explicit `DEFAULT` keep the earlier behaviour so mixed-version replicas store identical rows.
pub const LEVEL_OMITTED_NON_NULLABLE_TYPE_DEFAULTS: u32 = 2;

/// First level at which Multi-Raft apply uses memory-budgeted untruncated `range()` evaluation
/// instead of the legacy silent 100,000-element truncation. Below it, replicated apply preserves
/// the 100,000-element cap so mixed-version replicas write identical rows.
pub const LEVEL_RANGE_UNTRUNCATED: u32 = 2;

/// First level at which Multi-Raft apply (direct and local HTTP write) halts on
/// `DbError::QueryCancelled` / HTTP 499 / `X-TrajectDB-Error-Class: cancelled` instead of
/// recording a `QueryExec` / client error and advancing. Below it, replicated apply keeps the
/// legacy advancing behavior.
pub const LEVEL_QUERY_CANCELLED_HALTS_APPLY: u32 = 2;

/// First level at which Multi-Raft apply refuses to merge derived subqueries or trigger scalar
/// fast-paths when a SELECT contains a row-multiplying function (`arrayJoin`, `unnest`, etc.).
/// Below it, replicated apply preserves the earlier planner behaviour for mixed-version parity.
pub const LEVEL_ARRAY_JOIN_DERIVED_NO_MERGE: u32 = 2;

/// First level at which untrusted span and OTLP timestamps above `i64::MAX` are rejected at
/// ingress instead of wrapping to negative signed 64-bit timestamps on read. Below it, replicated
/// apply preserves level-1 permissive ingress for rolling-upgrade parity.
pub const LEVEL_STRICT_SPAN_UINT64_TIMESTAMP: u32 = 2;

/// First level at which HTTP `JSONEachRow` preserves exact unsigned 64-bit integers above
/// `i64::MAX` for `UInt64` columns and rejects clamping float overflows instead of clamping to
/// `i64::MAX`.
pub const LEVEL_STRICT_JSON_EACH_ROW_UINT64: u32 = 2;

/// First level at which `DateTime64` writes validate signed 64-bit tick/nanosecond bounds instead
/// of accepting out-of-range timestamps past year 2262 and clamping numeric projections.
pub const LEVEL_STRICT_DATETIME64_RANGE: u32 = 2;

/// First level at which SQL array cast element coercion, PostgreSQL `{...}` array literal parsing,
/// quantified array comparisons (`ANY`/`SOME`/`ALL`), `pg_catalog.`/`T[]` type syntax, virtual
/// PG catalog tables, and PG/ClickHouse compatibility scalar functions are applied during
/// replicated SQL execution. Below it, replicated apply preserves level-1 behavior.
pub const LEVEL_PG_ARRAY_CAST_AND_QUANTIFIED: u32 = 2;

/// First level at which replicated annotation writes and `.tivf` vector builds preserve arbitrary
/// non-hex raw trace and span IDs. Below it, replicated apply preserves level-1 behavior.
pub const LEVEL_ARBITRARY_RAW_IDS: u32 = 2;

/// First level at which backtick-quoted SQL text lexes as `Token::QuotedIdent` and header
/// trimming strips backticks on `PREPARE`, `CREATE MATERIALIZED VIEW` and tuple `ENGINE(...)`
/// arguments. Below it, Multi-Raft apply keeps the earlier rule where backticks lex as plain
/// `Token::Ident` (so `` `true` ``, `` `false` ``, `` `null` ``, `` `case` ``, `` `array` ``,
/// `` `date` ``, `` `timestamp` `` and `` `interval` `` retain keyword meaning, unparseable
/// clauses such as `INSERT ... SELECT \`order\`` are refused, and legacy backtick-wrapped
/// materialized view names keep their literal backticks).
pub const LEVEL_BACKTICK_QUOTED_IDENT: u32 = 2;

/// First level at which Multi-Raft apply estimates missing span `cost_usd` using the updated
/// per-model pricing table (`lookup_pricing`: `o3`, `o1`, `claude-opus-4-5`/`4-6`,
/// `claude-haiku-4-5`/`5-5`, `claude-3-haiku`, `gpt-4.1`/`gpt-4.1-mini`, `gpt-5`/`gpt-5-mini`,
/// `gemini-2.5-flash`, `gemini-2.0`/`1.5` flash tiers, and snapshot-boundary matching), as a
/// direct write does. Below it, apply preserves the previous dev/level-1 pricing table
/// (`estimate_cost_usd_v1`) for level-1 entries rather than adopting the level-2 per-model rates.
pub const LEVEL_PER_MODEL_PRICING: u32 = 2;

/// First level at which Multi-Raft apply returns `InvalidArgument` instead of `NotFound` when a
/// SQL mutation targets a known built-in table or materialized view that does not support that
/// statement. Below it, replicated apply preserves the earlier `NotFound` fallback for
/// mixed-version parity.
pub const LEVEL_BUILTIN_UNSUPPORTED_DML_INVALID_ARG: u32 = 2;

/// First level at which Multi-Raft apply enforces source-table row-level security policies on
/// readers of snapshot and incremental materialized views (matching direct reads). Below it,
/// replicated apply preserves the earlier materialized-view read behavior for mixed-version parity.
pub const LEVEL_MV_SNAPSHOT_RLS: u32 = 2;

/// First level at which Multi-Raft apply rejects `ALTER TABLE ... RENAME COLUMN` on a custom-table
/// column referenced by a registered incremental materialized view. Below it, replicated apply
/// preserves the earlier unguarded column-rename behavior for mixed-version parity.
pub const LEVEL_MV_RENAME_COLUMN_GUARD: u32 = 2;

/// First level at which Multi-Raft leader pre-proposal checks and replicated apply enforce
/// deterministic geo-residency checks (and map engine errors to HTTP 403) across computer-use,
/// voice session/turn, media track/chunk, HTTP/MCP memory, RL signal, and robotics frame/plan
/// writes without consulting the node-local trace-tenant cache, and deactivate geo-residency
/// enforcement once the last policy is dropped when default-deny for unregistered tenants is off.
/// Below this level, Multi-Raft apply and leader pre-proposal checks keep the baseline level-1
/// route and disk-backed predicate behavior.
pub const LEVEL_GEO_RESIDENCY_ENFORCEMENT: u32 = 2;

/// First level at which Multi-Raft apply scopes `TRAJECTORY` evaluation strictly to RLS-visible
/// sibling spans across all trace-matching segments and memtable using a `trace_id`-only prefilter
/// (before span-level segment, FST, and time-bound pruning), evaluates exact `{==0}` and `{>=0}`
/// repeat quantifiers, and falls back from the spans fast path when a query has more than 64
/// distinct trajectory step name filters (65 or more), as a direct statement does. Below it,
/// replicated-apply `TRAJECTORY` reads (both policy-free and RLS-scoped, including on scoped pool
/// workers) keep the earlier pruning, fast-path, `{>=1}` repeat-clamp, and visibility semantics.
pub const LEVEL_TRAJECTORY_PREFILTER_ORDER: u32 = 2;

/// First level at which Multi-Raft apply enforces source-table `SELECT` grants, ownership,
/// source-table identity, and row policies on dictionary lookup functions (`dictGet*`, `dictHas`)
/// inside replicated DML/DDL, and stops swallowing `NotFound` for non-default database
/// `DROP DICTIONARY` statements on `ExecuteDdl` replay. Below it, replicated apply keeps the
/// earlier level-1 behavior so mixed-version replicas never diverge or halt on older log entries,
/// while leaders of this build refuse unauthorized or row-policy-scoped dictionary reads before
/// proposing to the Raft log.
pub const LEVEL_DICTIONARY_READ_ACCESS_CONTROL: u32 = 2;

/// First level at which Multi-Raft apply splits replicated migration SQL scripts with nested
/// `/* ... */` block-comment depth tracking and rejects unterminated block comments before any
/// statement executes, as single-node migration runs do. Below it, replicated migrations keep the
/// earlier non-nested block-comment splitter so mixed-version replicas execute identical statements.
pub const LEVEL_NESTED_MIGRATION_COMMENTS: u32 = 2;

/// First level at which Multi-Raft apply soft-deletes expired spans on `main` via `.tdv` deletion
/// vectors (and durable `SpanDelete` WAL records) inside branch-pinned segments and reclaims
/// unpinned zero-live cold-remote segments during `APPLY RETENTION`. At apply level 3 and on
/// direct single-node retention runs ([`LEVEL_EXPIRY_BY_FILE`]), Phase 3 replaces or retires a
/// branch-pinned or `.tdv`-marked shared-manifest segment (of any age when `.tdv`-marked) through
/// the shared object-store manifest when every due living row is also due with hidden rows included
/// and every locally hidden row is either due with hidden rows included (for files past policy
/// expiry) or recorded in the purge ledger at or above the file's `max_lsn` (otherwise pinned files
/// keep local `.tdv` marks while the bucket object stays, unpinned files with due living rows keep
/// the apply-level-3 shared-manifest rules, and single-server migrations do not expire rows of
/// pinned files as in `v1.13.2`). Below level 2,
/// replicated `APPLY RETENTION` keeps the earlier behaviour of skipping branch-pinned expired
/// segments so mixed-version replicas converge on identical retention outcomes.
pub const LEVEL_BRANCH_PINNED_RETENTION_EXPIRY: u32 = 2;

/// First level at which Multi-Raft apply erases trace-linked Eval LSM namespaces
/// (`PlanGraph`, per-item `Dataset` rewrites, trace/user-linked `Experiment`, `SensorFrame`,
/// and `RlSignal`) during `DELETE USER` and `PURGE TRACE`, as direct execution does. Below it,
/// Multi-Raft apply erases only the legacy namespace set so mixed-version replicas never diverge.
pub const LEVEL_GDPR_TRACE_LINKED_LSM_ERASURE: u32 = 2;

/// First level at which Multi-Raft apply skips the non-replicated process-local HTTP
/// `Idempotency-Key` receipt cache on `POST /mcp`, allowlisted mutating REST `POST` routes, and
/// ClickHouse HTTP `INSERT` so follower restarts cannot cause replica divergence while the shard
/// leader's proposer path handles HTTP receipt deduplication before appending to the Raft log.
/// Below this level, Multi-Raft apply keeps the legacy level-1 receipt check so mixed-version
/// replicas remain deterministic during rolling upgrades.
pub const LEVEL_REPLICATED_HTTP_RECEIPT_BYPASS: u32 = 2;

/// First level at which Multi-Raft accepts `SHRED ENCRYPTION KEY` with idempotent replay on
/// already-retired keys. Below it, `SHRED ENCRYPTION KEY` is refused before the Multi-Raft log.
pub const LEVEL_REPLICATED_KMS_SHRED: u32 = 2;

/// First level at which Multi-Raft apply rejects score writes targeting unknown or invisible
/// non-session traces or spans under active span RLS. Below it, apply keeps the earlier
/// behaviour of skipping missing-trace checks and validating only matching spans when present.
pub const LEVEL_STRICT_SCORE_TRACE_RLS: u32 = 2;

/// First level at which Multi-Raft apply allows custom-table flush and compaction to omit
/// durably retired named-key columns (and allows `SHRED ENCRYPTION KEY` to flush affected tables).
/// Below it, flush and compaction keep failing with `Corruption`/`PermissionDenied` on retired
/// keys without rewriting segments.
pub const LEVEL_RETIRED_KEY_MAINTENANCE: u32 = 2;

/// First level at which Multi-Raft apply replaces an earlier live span on an equal-`_version`
/// live write with a changed payload (later-write-wins via `lww_winner_replaces`, while keeping
/// identical retries as strict no-ops) across span storage, incremental materialized views, and
/// streaming rollups, and records `CostProvenance` (`CAE1`/`CEV2`/`COM2`) markers on
/// auto-priceable spans. Below it, an equal-`_version` live write keeps the earlier live row and
/// keeps `CostProvenance::Legacy` so mixed-build replicas store identical unflagged rows during
/// rolling upgrades. Outside Multi-Raft apply, later-write-wins and provenance tracking always
/// apply.
pub const LEVEL_EQUAL_VERSION_SPAN_REPLACE: u32 = 2;

/// First level at which Multi-Raft apply retracts prior contributions from a global (no
/// `GROUP BY`, empty `group_key`) incremental materialized view when an LWW update or tombstone
/// replaces a seen span. Below it, `retract_seen_record` returns early on an empty `group_key`,
/// matching earlier builds. Outside Multi-Raft apply, global MV retraction always applies.
pub const LEVEL_GLOBAL_MV_RETRACTION: u32 = 2;

/// First level at which Multi-Raft apply evaluates `hasToken(haystack, token)` case-sensitively
/// and accepts `hasTokenCaseInsensitive(haystack, token)`, as a direct statement does. Below it,
/// `hasToken` keeps its earlier case-folded matching and `hasTokenCaseInsensitive` is rejected as
/// an unknown function so committed replicated DML and materialized views never diverge during
/// rolling upgrades.
pub const LEVEL_HASTOKEN_CASE_SENSITIVE: u32 = 2;

/// First level at which replicated ClickHouse HTTP writes (`ApplyLocalHttpWrite`) use
/// TabSeparated unescaping for `param_*` string values, context-aware `[...]` literal rendering
/// for `Array(T)` parameters outside `IN`/`NOT IN`, and finite scientific-notation `Decimal`
/// parameter binding, matching direct single-node HTTP requests. Below it, replicated apply keeps
/// the level-1 parameter binder so mixed-version replicas and WAL replay produce identical SQL.
pub const LEVEL_CH_HTTP_PARAM_BINDING: u32 = 2;

/// First level at which Multi-Raft apply evaluates IEEE-754 `NaN` comparisons and exact
/// `Int64`-vs-`Float64` pushdown comparisons in SQL predicates (`=`, `!=`, `<`, `<=`, `>`, `>=`,
/// `BETWEEN`, `IN`, `NOT IN`, tuple equality, `val_eq_sql`, and column-to-column comparisons)
/// using standard IEEE unordered rules (`!=` true, ordered comparisons and `=` false) and exact
/// integer-float ordering, matching direct queries. Below it, apply keeps the earlier total-order
/// `NaN` and lossy `as f64` pushdown rules so replicated DML statements delete and update
/// identical rows during a rolling upgrade.
pub const LEVEL_IEEE_NAN_COMPARISONS: u32 = 2;

/// First level at which Multi-Raft apply computes `users.avg_score`, `users.score_count`,
/// `conversations.avg_score`, and `conversations.score_count` from numeric `value_num` scores
/// only (excluding boolean pass/fail scores), matching direct queries. Below it, apply keeps
/// the earlier `effective_numeric` coercion so replicated DML subqueries compute identical
/// results during a rolling upgrade.
pub const LEVEL_NUMERIC_ONLY_ROLLUP_SCORES: u32 = 2;

/// First level at which Multi-Raft apply computes exact distinct `trace_count`,
/// `conversation_count`, and `session_count` on the `users` and `conversations` columnar rollup
/// paths using exact sets, matching direct queries. Below it, apply keeps the earlier
/// deterministic HyperLogLog sketches and HLL memory reservations so replicated DML subqueries
/// compute identical results during a rolling upgrade.
pub const LEVEL_EXACT_ROLLUP_DISTINCT_COUNTS: u32 = 2;

/// First level at which Multi-Raft apply uses step-prefix Merkle divergence detection across
/// mid-trajectory prompt rewrites in `diff_trajectories_merkle` (`DIVERGENCE_POINT`, `MERKLE_LCA`,
/// `MERKLE_PREFIX_SHARE`, `DIFF TRAJECTORY`), matching direct queries. Below it, apply compares
/// only each trace's deepest prompt DAG head so replicated DML subqueries compute identical
/// results during a rolling upgrade.
pub const LEVEL_MERKLE_STEP_PREFIX_DIFF: u32 = 2;

/// First level at which Multi-Raft apply fails `RELOAD DICTIONARY` / `SYSTEM RELOAD DICTIONARY`
/// when a table-backed dictionary's source table does not resolve, matching direct statements.
/// Below it, apply keeps the earlier timestamp-bump no-op so mixed-version replicas record
/// identical outcomes during a rolling upgrade.
pub const LEVEL_DICT_MISSING_SOURCE_RELOAD: u32 = 2;

/// First level at which Multi-Raft apply reads `attribute_catalog` with LWW/tombstone resolution,
/// shared-tail overflow and mixed-type keys, deterministic type widening (`INT64`+`FLOAT64` ->
/// `FLOAT64`, other conflicts -> `STRING`), `NULL`/tombstone skipping, and `NaN`-excluded numeric
/// bounds, matching direct queries (with deterministic `segment_count` during replicated apply).
/// Below it, apply keeps the earlier shredded-only catalog and first-seen type behavior so
/// replicated DML subqueries produce identical rows during a rolling upgrade.
pub const LEVEL_ATTRIBUTE_CATALOG_LWW_AND_TAIL: u32 = 2;

/// First level at which Multi-Raft apply masks `ALTER TABLE spans CLEAR COLUMN` by monotonic
/// commit write epoch (`cleared_at_epoch`), stamps newly committed spans with and strips
/// client-supplied `__trajectdb_write_epoch`, enforces `spans_clear_modes` on replicated
/// `/api/v1/internal/shard/import`, and resolves built-in extension columns on compact span-join
/// projections (`compact_span_row_for_join_cols`). Below it, apply records only
/// `cleared_before_ns`, neither stamps nor strips `__trajectdb_write_epoch`, skips the replicated
/// import mode check, and preserves the level-1 raw attribute lookup in compact span joins so
/// rolling upgrades stay identical.
pub const LEVEL_SPANS_CLEAR_COLUMN_WRITE_EPOCH: u32 = 2;

/// First level at which Multi-Raft apply uses uncapped exact-integer (`u64`/`i128`) epoch scaling
/// for temporal comparisons across `push_ct_cmp_pred`, `CompiledPredOp` string arms,
/// `compare_number_text`, `compare_predicate_values_with_scales` (declared temporal columns
/// including integer/float-stored cells, without rescaling `AlreadyUnixNs` outputs such as
/// `CAST(... AS DateTime/DateTime64)` or `toDateTime`/`toDateTime64`; at level 2+, `CAST(... AS
/// DateTime/DateTime64)` normalizes non-negative Int/Float/integer-string inputs across all four
/// s/ms/µs/ns tiers—materializing `JsonValue::Int` when `<= i64::MAX`, exact 19-digit decimal
/// `JsonValue::String` in `(i64::MAX, 10^19)` for years 2262–2286 (preserved by direct queries,
/// CTEs, subqueries, `IN`, `ORDER BY`, `ASOF JOIN`, coordinator paths, and top-level / `Nullable` /
/// `LowCardinality` `DateTime*` write coercion on `INSERT`/`UPDATE`, memtable materialization,
/// and same-type post-`CLEAR COLUMN` segment filter pushdown without altering read-time
/// schema-evolution coercion, column defaults, or nested containers, and saturated to
/// `i64::MAX` (`2262-04-11 23:47:16.854775807`, matching baseline) for any 19-digit
/// `(i64::MAX, 10^19)` numeric string passed to `value_to_unix_ns` date-function consumers), and
/// raw `JsonValue::Int` for negative inputs—while `toDateTime`/`toDateTime64` adds four-scale Float
/// normalization),
/// `eval_expr_to_unix_ns` for non-`DateTime64(9)` declared temporal columns
/// (four-scale s/ms/µs/ns scaling), `ASOF JOIN` on declared temporal columns
/// (`compare_json_with_ts_scales`), `in_subquery_matches`, and vectorized
/// `AttrNumCmp`/`AttrStrCmp`/`AttrStrIn`. Below it (and on worker threads running under the
/// forwarded flag), `push_ct_cmp_pred` keeps the earlier numeric pushdown (scaled in storage via
/// `epoch_f64_to_ns`), `CompiledPredOp` keeps its earlier string-arm Int/Float matching, the
/// generic evaluator and `ASOF JOIN` keep declared temporal columns inactive (deriving `is_ts`
/// from the column name heuristic only) with unscaled comparisons, `CAST(... AS DateTime*)`,
/// `toDateTime`/`toDateTime64` Float inputs, and `eval_expr_to_unix_ns` keep their earlier level-1
/// scaling, and vectorized attribute predicates / `IN (subquery)` keep their earlier unscaled
/// comparisons so mixed-version clusters select identical rows. `epoch_f64_to_ns` keeps the
/// earlier `(f * scale).round()` formula at all levels; temporal `ZoneMapRange::Float` checks stay
/// conservative at all levels without altering query results.
pub const LEVEL_EPOCH_DATETIME_COMPARE: u32 = 2;

/// First level at which Multi-Raft apply evaluates `SEARCH_TEXT` on offloaded chat messages by
/// matching message field values (`role`, `content`, `name`, `tool_call_id`, and tool-call
/// fields) instead of scanning raw stored JSON bytes, matching direct SQL execution and inline
/// message matching. Below it, Multi-Raft apply keeps the earlier byte scan so committed entries
/// evaluate identically across mixed-version rolling upgrades.
pub const LEVEL_SEARCH_TEXT_VALUE_SCAN: u32 = 2;

std::thread_local! {
    static WORKER_LEGACY_EPOCH_DATETIME_COMPARE: Cell<bool> = const { Cell::new(false) };
}

/// `true` when epoch-literal scaling against ISO datetime strings is active on this thread.
/// Direct statements always return `true`. Inside a Multi-Raft entry below
/// [`LEVEL_EPOCH_DATETIME_COMPARE`] (or a pool worker executing under its captured flag),
/// returns `false` to preserve earlier row selection.
#[inline]
pub fn epoch_datetime_compare_active() -> bool {
    !(replicated_apply_below(LEVEL_EPOCH_DATETIME_COMPARE)
        || WORKER_LEGACY_EPOCH_DATETIME_COMPARE.with(|c| c.get()))
}

/// Snapshot the dedicated legacy epoch-compare flag for forwarding onto a worker thread.
#[inline]
pub fn capture_legacy_epoch_datetime_compare() -> bool {
    !epoch_datetime_compare_active()
}

/// RAII scope installing the forwarded legacy epoch-compare flag on a pool worker thread.
#[must_use]
pub struct LegacyEpochCompareScope {
    prev: bool,
}

impl LegacyEpochCompareScope {
    #[inline]
    pub fn enter(legacy: bool) -> Self {
        let prev = WORKER_LEGACY_EPOCH_DATETIME_COMPARE.with(|c| c.replace(legacy));
        Self { prev }
    }
}

impl Drop for LegacyEpochCompareScope {
    fn drop(&mut self) {
        WORKER_LEGACY_EPOCH_DATETIME_COMPARE.with(|c| c.set(self.prev));
    }
}

/// First level at which Multi-Raft apply records, clears, and consults durable LWW span
/// tombstones and applies the updated secondary index maintenance during replicated WAL apply.
/// Below this level, replicas keep the earlier in-memory tombstone and replay behavior.
pub const LEVEL_DURABLE_LWW_TOMBSTONES: u32 = 2;

/// First level at which Multi-Raft apply treats `__trajectdb_wan_tenant`
/// (`ATTR_WAN_TENANT_PROVENANCE`) as a reserved internal span attribute (stripped on JSON/OTLP/
/// ClickHouse HTTP `JSONEachRow` ingest and refused as an explicit column on ClickHouse native TCP
/// `INSERT`), as direct writes do. Below it, replicated apply keeps the earlier permissive
/// treatment so mixed-version level-1 entries proposed by a pre-upgrade leader replay identically
/// on every replica.
pub const LEVEL_WAN_TENANT_PROVENANCE: u32 = 2;

/// First level at which Multi-Raft apply uses declared custom-table `DateTime` / `DateTime64`
/// column types for instant comparison, widened ISO parsing, integer-epoch normalization,
/// `BETWEEN` / `val_eq_sql` / tuple equality & `IN` / temporal function typing, conditional
/// branch recursion, storage numeric/string predicates, fast-agg min/max and dict string
/// ordering, fast-agg HAVING/derived column-type binding, and exact-precision zone-map reads.
/// Below it, replicated apply keeps the pre-level-2 behaviour across those paths (and forwards
/// only the dedicated `CT_DATETIME64_LEGACY` flag to worker threads, never the whole apply
/// level).
pub const LEVEL_DATETIME64_DML_INSTANT_COMPARE: u32 = 2;

/// First level at which Multi-Raft apply enforces `FROM ... AS alias(col_aliases...)` and
/// table-qualifier guards (and enables `String` columns) on the custom-table single-column
/// columnar fast path, as a direct query does. Below it, replicated apply keeps the earlier
/// level-1 fast-path eligibility (`Int*`/`UInt*` only, without the `from_column_aliases` or
/// table-qualifier checks) so mixed-version replicas produce identical DML subquery results.
pub const LEVEL_STREAMING_EXPORT_BUDGET: u32 = 2;

/// First level at which Multi-Raft apply atomically resolves edge-sync `*_blob`,
/// `prompt_head_hash`, and memory `content_blob` references, stores derived recipe/Merkle metadata
/// chunks, and repairs equal-version empty-payload edge spans in place. Below it, replicated apply
/// keeps the earlier behaviour (storing chunks, spans, and memories without resolving blob
/// references) so mixed-version replicas never diverge or reject requests from an earlier
/// coordinator.
pub const LEVEL_EDGE_SYNC_BLOB_RESOLUTION: u32 = 2;

/// First level at which Multi-Raft apply runs the updated Iceberg REST catalog semantics:
/// exact case-sensitive namespace ACL, schema field-ID reservation on create, multi-action commits
/// (including metadata-only commits), branch-targeted commits, prefix-routed
/// `/v1/trajectdb/namespaces/...` routes, `HEAD` routes, `purgeRequested=true` local file removal
/// (with deterministic HTTP 501 recording on remote-location tables so apply never halts),
/// coordinator/leader-proposed fresh table UUIDs carried in the log envelope, and rollback-safe
/// metadata filenames and sequence numbers (including on snapshot-ref routes). Below this level,
/// catalog writes run through `ApplyLocalHttpWrite` keep the v1.12.0 apply semantics so
/// mixed-version replicas agree on every entry.
pub const LEVEL_ICEBERG_CATALOG_V2: u32 = 2;

/// First level at which Multi-Raft apply preserves positional `null` elements as NaN and validates
/// sensor frame array/element types (while still accepting finite numeric strings), marking
/// encoded rows with `"nan_positional": true` so WAL replay and reads distinguish them from
/// legacy level-1 rows. Below it, apply keeps the earlier drop-and-shift parsing and omits the
/// marker so mixed-version replicas agree on apply, WAL replay, and reads.
pub const LEVEL_SENSOR_FRAME_NULL_ALIGNMENT: u32 = 2;

/// First level at which Multi-Raft apply unconditionally decodes MCAP spec `DataEnd` (`0x0F`)
/// records and dependent/linked-block LZ4 chunks (`B.Indep=0`). Below it, apply decodes those
/// constructs only when the leader stamped the entry with `mcap_spec_decode` (after confirming
/// every peer advertised `MCAP_SPEC_DECODE_CAPABILITY`), while unstamped entries keep the exact
/// earlier reader behaviour (treating every `0x0A` record immediately as `DataEnd` and skipping
/// `0x0F`).
pub const LEVEL_MCAP_SPEC_DECODE: u32 = 2;

/// First level at which Multi-Raft apply uses leader-stamped resolved trace tenants from the
/// Raft log envelope (`resolved_trace_tenants`) in geo-residency write gates (scores, RL signals,
/// memories, and media), never consulting node-local `trace_tenant_cache`, stateless-S3, or
/// local segments during replicated apply. On direct non-replicated writes, durable-storage
/// lookup runs on cache miss without mutating the shared cache. Below this level (and during
/// snapshot install), Multi-Raft apply uses the in-memory trace tenant cache only.
pub const LEVEL_GEO_TRACE_TENANT_STORAGE_LOOKUP: u32 = 2;

/// First level at which Multi-Raft apply enforces geo-residency checks inside HTTP
/// `POST /api/v1/memories` (`store_memory_authorized`) using the leader-stamped trace tenant
/// when no explicit tenant attribute is present. Below it, replicated HTTP memory writes keep
/// the earlier route behaviour without the geo check.
pub const LEVEL_MEMORY_HTTP_GEO_GATE: u32 = 2;

/// First level at which Multi-Raft apply filters wildcard, `scope:*`, and `role:*` markers out
/// of `principal.tenant_scopes` before attributing `POST /api/v1/rl/signals` (falling back to
/// the leader-stamped trace tenant when no explicit tenant remains). Below it, a single-element
/// `tenant_scopes` entry is passed directly to `put_rl_signal_for_tenant`.
pub const LEVEL_RL_SIGNAL_TENANT_SCOPE_FILTER: u32 = 2;

/// First level at which Multi-Raft apply accepts schema-qualified (`pg_catalog.<type>` /
/// `schema.<type>`), `type[]` array, and PostgreSQL `oid`/`name`/`reg*` `CAST` targets, as a
/// direct statement does. Below it, apply keeps the earlier parser and target-type rules so
/// mixed-version replicas agree on DDL and DML statements.
pub const LEVEL_CAST_TARGET_WIDENING: u32 = 2;

/// First level at which Multi-Raft apply decodes `PROGRAMMATIC`, `RLVR` and `API` score sources
/// as their dedicated source codes (5–7), as a direct write does. Below it, replicated apply
/// maps them to `HEURISTIC` just like earlier builds so mixed-version replicas never diverge.
pub const LEVEL_EXTENDED_SCORE_SOURCES: u32 = 2;

/// First level at which Multi-Raft apply parses JSON integers in `(i64::MAX, u64::MAX]` as
/// `JsonValue::UInt` and lexes SQL integers above `i64::MAX` as `Literal::UInt`, as a direct
/// statement does. Below it, apply preserves the earlier `Float` / rejected-literal rules so
/// mixed-version replicas agree on replicated SQL and JSON payloads.
pub const LEVEL_UINT64_LITERALS_AND_JSON: u32 = 2;

/// First level at which Multi-Raft apply projects OTLP `gen_ai.output.messages` arrays and
/// structured message envelopes into `spans.output_text`, as direct OTLP ingest does. Below it,
/// apply preserves the earlier `get_attr_str` lookup so mixed-version replicas store identical
/// `output_text` values during rolling upgrades.
pub const LEVEL_OTLP_OUTPUT_TEXT_PROJECTION: u32 = 2;

/// First level at which Multi-Raft apply enforces row-level security scoping for non-superuser
/// `can_admin` roles on whole-store admin/audit/replication/shard/stream routes, `DELETE /api/v1/traces/{id}`,
/// and SQL `PURGE TRACE`. Below it, replicated apply keeps the previous level-1 admin gate so
/// mixed-version replicas record identical apply outcomes.
pub const LEVEL_RLS_ADMIN_ROUTE_SCOPING: u32 = 2;

/// First level at which Multi-Raft apply resolves branch tenant namespaces for RLS-scoped roles
/// using column-qualified `col=val` keys (and unambiguous legacy bare-key fallback) across
/// replicated branch writes and SQL branch operations. Below it, replicated apply preserves the
/// level-1 bare-value branch tenant resolver so mixed-version replicas write identical catalog keys.
pub const LEVEL_BRANCH_QUALIFIED_TENANT: u32 = 2;

/// First level at which Multi-Raft apply propagates the caller's evaluation context (`active_role`,
/// `active_actor`, `active_database`, `db`, `dictionaries`, `caller_tenant`, `is_admin`,
/// `is_superuser`, `dict_access`, and `extras`) into custom-table fast global-aggregate `HAVING`
/// and derived projection evaluation (e.g. `INSERT INTO ... SELECT currentUser(), count() FROM ...`).
/// Below it, replicated apply keeps the level-1 fast-aggregate evaluation context.
pub const LEVEL_FAST_AGG_CALLER_CONTEXT: u32 = 2;

/// First level at which Multi-Raft apply enforces `SET ROLE` / `RESET ROLE` refusal (including
/// inside `PREPARE`) on ClickHouse/stateless listeners and records the originating
/// `clickhouse_dialect` / `pg_dialect` flags on `PREPARE` for `EXECUTE` reparsing. Below it,
/// replicated apply preserves the level-1 `PREPARE` / `EXECUTE` (`SqlDialect::Standard`,
/// `pg_dialect = false`) behavior.
pub const LEVEL_PREPARED_SET_ROLE_AND_DIALECT: u32 = 2;

/// First level at which Multi-Raft apply coerces relational table column values to their declared
/// types on INSERT and UPDATE (rejecting invalid strings and integer overflow), normalizes
/// primary keys before uniqueness checks, and encodes non-finite IEEE float values (`NaN`,
/// `+/-Infinity`) through the `non_finite_floats` side list in `UserTable`, `StoredRow`,
/// custom-table WAL (including tagged ciphertext for `NamedKey`-encrypted columns), `.ctseg`
/// segments, and level-2 snapshots. Below it, Multi-Raft apply and level-1 snapshots keep the
/// earlier raw-JSON behaviour and omit the `non_finite_floats` side list on encode (serializing
/// non-finite floats as `null`) so mixed-version replicas never diverge, while decode always
/// restores any stored side list and single-node migrations preserve existing non-finite values.
pub const LEVEL_RELATIONAL_TYPE_COERCION: u32 = 2;

/// First level at which Multi-Raft apply refuses `COPY ... FROM '<path>'` with a deterministic
/// `InvalidArgument` error so replicas never read node-local files during replicated apply, while
/// direct statements use schema-typed `COPY FROM` parsing (preserving leading zeros and rejecting
/// malformed rows or blank lines) for both relational and custom columnar tables. Below it,
/// replicated apply keeps the earlier type-inferring CSV/JSONL parser and relational-only target
/// lookup so mixed-version replicas never diverge.
pub const LEVEL_COPY_SCHEMA_TYPED: u32 = 2;

/// First level at which Multi-Raft apply normalizes temporal values in array membership and search
/// functions (`has`, `hasAll`, `hasAny`, `indexOf`, `countEqual`). Below it, replicated apply keeps
/// the earlier raw-value comparison so mixed-version replicas never diverge.
pub const LEVEL_ARRAY_TEMPORAL_NORMALIZATION: u32 = 2;

/// First level at which Multi-Raft apply resolves 1-based integer `TUPLEELEMENT(Object, Int)`
/// indices against JSON/Struct objects via `_N` field names (matching direct queries). Below it
/// (including level 2 clusters running `v1.13.2`), replicated apply returns `default_v` so
/// rolling upgrades never diverge.
pub const LEVEL_TUPLE_ELEMENT_STRUCT_OBJECT: u32 = 3;

/// First level at which Multi-Raft apply activates the updated external Parquet and Iceberg lake
/// reader rules: Hive partition percent-decoding, Arrow `Map` decoding, literal `%2F`/`%5C`
/// external locations and artifact URIs, unified `NNNNN-<uuid>.metadata.json` discovery, current
/// schema selection and exact-first column lookup, `UInt64` join/predicate keys, delete-file
/// pruning and per-row equality-delete key budgeting, and strict `AS OF TIMESTAMP` expired/
/// off-branch `NotFound` resolution. Below this level (levels 1 and 2), replicated apply preserves
/// exact `v1.13.2` lake reader behavior.
pub const LEVEL_LAKE_READER_V3: u32 = 3;

/// First level at which Multi-Raft apply runs Iceberg REST `commit_table_updates` staged-commit
/// skipping (`assert-table-uuid` without `assert-ref-snapshot-id` or `set-snapshot-ref`), explicit
/// `parent-snapshot-id` mismatch skipping, and `remove-snapshots` `snapshot-log` trimming when the
/// log entry also carries `X-TrajectDB-Iceberg-Commit-Rules: 3` (or higher). Below this level
/// (levels 1 and 2) or without that header inside a log entry, replicated apply keeps exact
/// `v1.13.2` commit behavior.
pub const LEVEL_ICEBERG_STAGED_COMMIT: u32 = 3;

/// First level at which `ALTER TABLE ... MODIFY COLUMN` changing a `JSON` column (including
/// `Nullable(JSON)`) to a non-`JSON` type records its `col_id` in `json_fields_col_ids` so
/// readers and filters keep reconstructing shredded sub-columns from historical segments. Below
/// this level (levels 1 and 2), replicated apply leaves `json_fields_col_ids` unchanged so
/// mixed-version replicas match `v1.13.2` during rolling upgrades and log replay.
pub const LEVEL_JSON_TYPE_CHANGE: u32 = 3;

/// First level at which the custom-table `LEFT JOIN` `COUNT(right.col)` fast path uses recursive
/// `CustomColType::is_nullable()` so `LowCardinality(Nullable(...))` columns skip `NULL` values
/// identically to plain `Nullable(...)`. Below it (including level 2 clusters running `v1.13.2`),
/// replicated apply preserves outer-only `Nullable(_)` matching so rolling upgrades never diverge.
pub const LEVEL_LEFT_JOIN_LC_NULLABLE_COUNT: u32 = 3;

/// First level at which hot-segment merges on Multi-Raft shards check active LWW delete marks:
/// full merges keep matched late rows on disk (so replicated `DELETE` statements evaluate
/// identical stored rows across replicas), keep read-time LWW dedup enabled, and log affected
/// trace and span IDs, while partial merges (including `compact_tenant_partitioned` and the
/// background compactor) push lower delete marks as backfill barriers below open partial spans
/// that have older rows below them; adopting or opening a shard at this level also durably
/// restores read-time LWW dedup when active delete marks exist. Below this level (levels 1 and 2),
/// Multi-Raft compaction preserves `v1.13.2` behaviour.
pub const LEVEL_LWW_TOMBSTONE_FULL_MERGE_DEDUP: u32 = 3;

/// First level at which Multi-Raft apply derives the span ID of each MCAP frame from the trace ID,
/// the uploaded MCAP bytes, the frame index, the tenant and the master topic, so every replica (and
/// a second run of the same entry) stores the same span IDs when the entry carries the trace ID
/// that the coordinator sends (coordinators from `v1.13.0` on). The span of a frame whose publish
/// time is zero takes the log time of the message, so its time also comes from the file and not from
/// the entry. Without a usable log time either, it takes the leader timestamp of the entry
/// ([`LEVEL_SPAN_ENTRY_TIME`]). Below this level (levels 1 and 2), and for direct writes outside a
/// Multi-Raft entry, the span IDs stay random and a zero publish time becomes the time of the write,
/// as in `v1.13.2`.
pub const LEVEL_MCAP_DERIVED_SPAN_IDS: u32 = 3;

/// First level at which Multi-Raft apply checks tenant ownership against every live matching voice
/// session for a `session_id` rather than only the first live match in LSM key order
/// (`trace_hex:session_id`). Below it (levels 1 and 2), replicated apply keeps `v1.13.2`
/// first-live-match authorization during rolling upgrades.
pub const LEVEL_VOICE_SESSION_ALL_MATCH_AUTH: u32 = 3;

/// First level at which Multi-Raft apply skips constant-folding `true AND <literal>` and
/// `false OR <literal>` for numeric and string literals so runtime boolean evaluation produces a
/// boolean result. Below it (levels 1 and 2), replicated apply keeps `v1.13.2` literal identity
/// folding.
pub const LEVEL_BOOL_IDENTITY_LITERAL_FOLD: u32 = 3;

/// First level at which Multi-Raft apply compares `Bool` values with numeric constants written in
/// the statement as `1` and `0` in SQL predicates, `IN` lists/subqueries, and external-lake scans.
/// Below this level (levels 1 and 2), replicated apply keeps `v1.13.2` comparison and typed join
/// kernel behavior so mixed-version replicas never diverge.
pub const LEVEL_BOOL_NUMBER_COMPARE: u32 = 3;

/// First level at which `resolve_branch_view` omits attributes carrying reserved internal FastCDC
/// blob pointer prefixes (`__tdb_cdc__:` / `__tdb_cdc_json__:`) from branch overlay spans while
/// leaving base `main` spans untouched. Below it (levels 1 and 2, including on scoped worker pool
/// threads), replicated apply keeps `v1.13.2` overlay resolution behavior during rolling upgrades.
pub const LEVEL_BRANCH_OVERLAY_STRIP_CDC_PREFIX: u32 = 3;

/// First level at which Multi-Raft apply refuses non-UTC timezone arguments written as text to
/// temporal SQL functions (such as `formatDateTime`, `toDateTime`, `toHour`, and `date_trunc`)
/// and enables extended UTC timezone aliases in `toStartOfWeek`/`toLastDayOfWeek`. Below it
/// (levels 1 and 2, including on scoped worker pool threads), replicated apply keeps `v1.13.2`
/// behavior and ignores extra timezone arguments.
pub const LEVEL_STRICT_TEMPORAL_TIMEZONE_ARG: u32 = 3;

/// First level at which `SUM`, `SUMIF`, `AVG`, `AVGIF`, `AVG_DISTINCT`, and `AVG_DISTINCT_IF`
/// over stored `Bool` values count `true` as `1` (`1.0`) and `false` as `0` (`0.0`) across
/// `spans` (vectorized scans, coordinator derived-table aggregates, and legacy fallback branches)
/// and custom tables (columnar scans, unflushed memtable folds, promoted `JSON` sub-columns, and
/// `FINAL` queries), matching whole-row evaluation. Below it (levels 1 and 2, including on scoped
/// worker pool threads), Multi-Raft apply preserves the `v1.13.2` behaviour that skips stored
/// booleans on those paths. Direct statements and standalone single-server migrations always use
/// level 3.
pub const LEVEL_SUM_AVG_STORED_BOOL: u32 = 3;

/// First level at which replicated `RESTORE FROM TAPE` log entries restore `.ttape` archives
/// containing an entry above 256 MiB (`268,435,456` bytes), whether encoded as chunked version 2
/// or legacy single-block version 1 (up to 4 GiB per entry). Below it (levels 1 and 2),
/// replicated `RESTORE FROM TAPE` returns `DbError::Codec` matching `v1.13.2` before writing any
/// file; `ARCHIVE TO TAPE` and `APPLY RETENTION` may write version 2 at every level.
pub const LEVEL_TAPE_LARGE_ENTRY_RESTORE: u32 = 3;

/// First level at which Multi-Raft apply treats non-zero `UInt64` and wide-integer values as
/// truthy in `json_truthy` and `expr_val_truthy` (including on scoped worker pool threads). Below
/// it (levels 1 and 2), replicated apply keeps `v1.13.2` truthiness rules.
pub const LEVEL_UINT64_TRUTHINESS: u32 = 3;

/// First level at which Multi-Raft leader and coordinator pre-checks validate literal `Enum8` and
/// `Enum16` column values against their declared members before appending to the Raft log. Inside
/// committed replicated entries, enum values are stored without apply-time refusal at every level
/// so computed assignments and post-crash replays never diverge or halt replicas.
pub const LEVEL_STRICT_ENUM_VALUES: u32 = 3;

/// First level at which Multi-Raft apply declines fast typed columnar views for string-encoded
/// `Decimal` blocks in `.ctseg` segments so joins and aggregates fall back to the exact row path.
/// Below it (levels 1 and 2, including on scoped worker pool threads), replicated apply keeps
/// `v1.13.2` columnar block views.
pub const LEVEL_DECIMAL_STRING_ROW_FALLBACK: u32 = 3;

/// First level at which general `DELETE FROM spans` and `ALTER TABLE spans DELETE WHERE`
/// predicates and policy-scoped deletes evaluate each span's visible merged row inside replicated
/// Multi-Raft entries (without reading each replica's local `lww_read_dedup_needed` flag, and
/// treating client evaluation errors on rows shadowed by an active delete mark as non-matches).
/// Below this level (levels 1 and 2), replicated apply keeps the pre-change per-row delete loop.
pub const LEVEL_DELETE_BY_VISIBLE_SPAN: u32 = 3;

/// First level at which Multi-Raft apply treats only written SQL ordinals (`Expr::Ordinal`) as
/// 1-based projection positions in `ORDER BY`/`GROUP BY`, clears derived-table `ORDER BY` column
/// names when substituted with expressions, and resolves computed `GROUP BY` keys (that reference
/// a column sharing an output name) from the group's input row in `SELECT`, `HAVING`, and
/// `ORDER BY` during in-memory aggregation so memory and spilled-to-disk execution agree
/// (matching direct queries and standalone migrations). Below it (levels 1 and 2, matching
/// `v1.13.2`), replicated apply treats positive integer literals as 1-based positions, leaves
/// derived-table `ORDER BY` column names untouched, and keeps in-memory output-name resolution
/// before computed group keys so rolling upgrades remain deterministic with `v1.13.2`.
pub const LEVEL_SQL_ORDINAL_AND_ALIAS_RULES: u32 = 3;

/// First level at which Multi-Raft apply uses unified numeric Iceberg metadata selection across
/// `vN` and `NNNNN-<uuid>` filenames (including compressed suffixes), probes `vN.gz.metadata.json`
/// version hints, gunzip-decompresses `.gz.metadata.json` metadata files, refuses unsupported
/// compressed codecs with a clear error, refuses exports into `vN.gz.metadata.json` tables, and
/// lists metadata directories on export (matching direct reads, single-node migrations, and
/// exports). Below level 3, metadata selection and errors are exactly those of `v1.13.2`.
pub const LEVEL_ICEBERG_GZIP_METADATA: u32 = 3;

/// First level at which Multi-Raft apply enforces caller-role table grants, identifier-only
/// target parsing, caller-role scan execution (without overwriting global `table_stats` from
/// policy-bound scans), policy-bound admin `table_stats` read scoping, and policy-bound `LISTEN` refusal for `ANALYZE TABLE`
/// (matching direct statements), while classifying deterministic `ANALYZE TABLE` permission
/// refusals cleanly without halting followers (except inside a rollback). Below it (including level 1 and level 2 clusters
/// running `v1.13.2`), replicated apply keeps `v1.13.2` `ANALYZE TABLE` parsing, admin-only gate,
/// and unscoped scan/stats behavior so rolling upgrades never diverge or halt.
pub const LEVEL_ANALYZE_TABLE_SCOPED_ROLE: u32 = 3;

/// First level at which Multi-Raft leaders stamp their row-policy existence state (`none`,
/// `some`, or `some_not_caller`) into non-migration `execute_ddl` and `apply_local_http_write`
/// log envelopes so every replica evaluates `has_any_policy_effective` identically without
/// consulting node-local OIDC policies, accepts matching `some_not_caller` refusals without
/// halting, and ignores `oidc_rls_*` policies in `legacy_admin_dict_has_ambiguous_rls`. Below
/// level 3 (levels 1 and 2), no key is written and replicated apply keeps `v1.13.2` semantics.
pub const LEVEL_ANY_POLICY_IN_ENTRY: u32 = 3;
/// First level at which Multi-Raft apply validates `*Merge` aggregate combinators against both
/// stored materialized-view `AggregateState`s and inline `__ch_state__` partial states during
/// replicated SQL DML. Below it, replicated SQL DML preserves `v1.13.2` (level-2) apply semantics,
/// while direct and coordinator queries always validate combinators.
pub const LEVEL_MERGE_COMBINATOR_CHECK: u32 = 3;

/// First level at which Multi-Raft apply stores missing or unrecognized voice telemetry fields as
/// `UNKNOWN` / `NULL` (with strict monotonic latency derivation) instead of `v1.13.2` fabricated
/// defaults (`AGENT` / `USER` / `1.0` / `neutral` / `en-US` / `completed` / `0.0` / `25.0`,
/// preserved empty strings and negative latencies, and stage-sum fallback when `tts_first_audio_ns`
/// precedes `speech_end_ns` or `speech_end_ns == 0`). Below it, replicated apply keeps byte-identical
/// `v1.13.2` voice storage and SQL projection semantics during rolling upgrades.
pub const LEVEL_VOICE_TELEMETRY_NULLS: u32 = 3;

/// First level at which Multi-Raft apply enforces duplicate/empty rollup `GROUP BY` dimension
/// validation, per-tenant rollup view quotas (`MAX_VIEWS_PER_TENANT` / `MAX_SNAPSHOT_TOTAL_VIEWS`),
/// and deterministic per-view active-group byte budgets (`DEFAULT_MAX_GROUP_BYTES_PER_VIEW`)
/// without cross-thread shared tenant counters. Below it, replicated apply preserves exact
/// `v1.13.2` rollup registration and group-count-only eviction semantics.
pub const LEVEL_ROLLUP_BUDGET_AND_VALIDATION: u32 = 3;

/// First level at which a filling or rebuilding rollup view on local storage keeps newer live
/// spans without `_version` (including ones not counted on arrival because of `WHERE`,
/// `retained_from`, or a full view) ahead of older stored rows read from the pinned snapshot,
/// and tracks lost changed non-retractable fill rows until the fill finishes. Below this level
/// (levels 1 and 2) and in stateless S3 mode, filling views keep the earlier behavior.
pub const LEVEL_ROLLUP_FILL_KEEPS_LIVE: u32 = 3;

/// First level at which a filling or rebuilding rollup view with a non-retractable metric
/// (`MIN`, `MAX`, `DDSKETCH`, or `HLL`) marks itself stale (`stale_non_retractable`) when a
/// stored live row from the pinned snapshot loses to a newer view record (including a live row
/// hidden by an LWW delete mark whose delete reached the view) and would have matched `WHERE`,
/// fallen in a retained bucket, and contributed a value to a non-retractable metric. Below this
/// level (levels 1 and 2) and on standalone servers without a shard apply level, filling views
/// preserve the earlier behavior.
pub const LEVEL_ROLLUP_FILL_REFUSAL: u32 = 3;

/// First level at which Multi-Raft apply treats PCM16 codec aliases (`pcm_s16le`, `s16le`, `l16`,
/// `pcm`) as PCM16 audio during media chunk append. Below it, replicated apply matches only exact
/// `"pcm16"` at append (storing aliases as `RawLz4`, identical to `v1.13.2`), while read-only WAV
/// export always accepts the aliases.
pub const LEVEL_AUDIO_PCM_ALIASES: u32 = 3;

/// First level at which Multi-Raft apply infers rounded-up (ceiling) `end_ms` for PCM16 and
/// G.711 mu-law/A-law audio chunks when `end_ms <= start_ms`. Below it, replicated apply keeps
/// `v1.13.2` floor `analysis.duration_ms` inference for exact `"pcm16"` and leaves non-PCM16
/// `end_ms` unchanged.
pub const LEVEL_AUDIO_CEIL_END_MS: u32 = 3;

/// First level at which Multi-Raft apply returns `InvalidArgument` on wrong-width vector ranking
/// queries (and computes mixed-width `vector_leg_coverage` metadata) inside replicated SQL DML
/// such as `INSERT ... SELECT`. Below it, replicated apply preserves `v1.13.2` ranking semantics
/// during rolling upgrades.
pub const LEVEL_VECTOR_WIDTH_MISMATCH_ERROR: u32 = 3;

/// First level at which rollup views and incremental materialized views receive joined version-0
/// span parts across live ingest, open-time WAL replay, and full-scan view rebuilds, fills, and
/// `POPULATE` whenever all stored rows for the span are live with `_version == 0` and no delete
/// mark exists. Below this level (levels 1 and 2), replicated apply feeds each span part as sent
/// so rolling upgrades stay deterministic with `v1.13.2`.
pub const LEVEL_VIEW_FEED_JOINED_PARTS: u32 = 3;

/// First level at which Multi-Raft apply erases matching branch overlay spans, overlay evals, and
/// trace-matching branch tombstones within the caller's authorized branch tenant namespaces during
/// `DELETE USER`, `PURGE TRACE`, and `DELETE /api/v1/traces/{id}` (while keeping main-store and
/// branch-overlay decisions separate), matching direct and migration execution. Below it (including
/// level-2 clusters running `v1.13.2`), replicated apply preserves `v1.13.2` behavior without
/// touching branch overlays so rolling upgrades never diverge.
pub const LEVEL_GDPR_BRANCH_OVERLAY_ERASURE: u32 = 3;

/// First level at which Multi-Raft apply erases Merkle payload bytes and media ACL entries for
/// trace-linked media assets and media tracks with an empty `user_id` during `DELETE USER`,
/// matching direct single-node execution. Below it (including level-2 clusters running `v1.13.2`),
/// replicated apply matches media bytes and ACL entries strictly by `user_id == id` so
/// mixed-version rolling upgrades stay deterministic across replicas. Migrations on a single
/// server keep `v1.13.2` live behaviour (leaving row, bytes, and access entries intact).
pub const LEVEL_GDPR_TRACE_LINKED_MEDIA_BYTE_ERASURE: u32 = 3;

/// First level at which secondary HNSW vector index persistence writes a compact `THN3` oversize
/// marker instead of failing when a width's graph exceeds the 4 GiB unpacked graph limit or
/// 10,000,000 live vectors (keeping secondary indexes dirty so any entry below level 3 still
/// returns the `v1.13.2` `Codec` error). Below this level (levels 1 and 2), replicated apply
/// keeps `v1.13.2` `to_bytes` serialization semantics during rolling upgrades.
pub const LEVEL_HNSW_OVERSIZE_MARKER: u32 = 3;

/// First level at which span fallback pre-filtering evaluates row policies before caller `WHERE`
/// conjuncts (and isolates unread-policy or last-write-wins pre-filter evaluations in a probe
/// context). Below it (including level 1 and level 2 clusters running `v1.13.2`), replicated apply
/// keeps `v1.13.2` pre-filter evaluation order so rolling upgrades never diverge.
pub const LEVEL_SPAN_POLICY_BEFORE_PREFILTER: u32 = 3;

/// First level at which `SELECT` filters, values, and segment/plan pushdown hints over `spans`
/// honor added `spans` columns: non-`NULL`, non-volatile `DEFAULT` values on promoted added `spans`
/// columns (and `is_deleted`), plus added `organization_id` and `parent_id` columns (with or
/// without a non-volatile `DEFAULT`), across vectorized, light-row, row-prefilter, join,
/// last-write-wins aggregate, and `SIMILAR_TO` paths when no active row policy names the column,
/// and plan-hint reduction for
/// renamed, cleared, and defaulted added columns across standard, join, `EXPLAIN`, hybrid, and
/// vector top-K planning when no persisted built-in `ALTER TABLE` step already covers the current
/// log-entry step (inside a replicated log entry, plan hints stay unchanged when the `WHERE`
/// names a column cleared at level 1 or with a volatile `DEFAULT`). Below it (levels 1 and 2,
/// plus unstamped Multi-Raft entries), replicated apply keeps the `v1.13.2` filter and hint
/// semantics so rolling upgrades never diverge. Direct queries and standalone single-node
/// migrations always use level-3 behaviour.
pub const LEVEL_SPAN_SELECT_ADDED_COLUMNS: u32 = 3;

/// First level at which Multi-Raft apply slices matching source rows by `LIMIT`/`OFFSET` before
/// select-list projection in `finish_select_with_scratch`, resolves schema-qualified
/// `db.table.col` / `public.table.col` column prefixes (and strips `<db>.<table>.` / `<table>.`
/// column prefixes from `DELETE FROM`, `UPDATE`, and `ALTER TABLE ... DELETE WHERE` / `UPDATE`
/// expressions while preserving lambda parameters, declared dotted column names, and object/JSON
/// column qualifiers, so a number column compared with `'abc'` such as `items.val > 'abc'` is
/// refused as with the bare name), and applies
/// exact-case single-table column-pruning and top-k
/// qualifier guards during replicated SQL DML. Below it, replicated SQL DML preserves `v1.13.2`
/// (level-2) behavior, while direct queries and standalone migrations without a lower apply-level
/// scope always use level-3 semantics.
pub const LEVEL_PRE_PROJECTION_LIMIT: u32 = 3;

/// First level at which Multi-Raft apply parses OpenAI nested `function` / `custom` tool calls in
/// `ToolCall::from_json`, deduplicates `parts` tool calls against `tool_calls`, retains raw
/// `attributes["input"]` for large (>= 2 KiB) chat inputs unless represented losslessly in
/// `input_messages` (treating `"attributes": {"input": null}` like missing), and treats JSON
/// escape sequences (`\n`, `\r`, `\t`, `\b`, `\f`, `\uXXXX`) as word boundaries in PII
/// redaction (and skips re-redacting already-stored rows imported from level-3+ snapshots). Below
/// it (levels 1 and 2, matching `v1.13.2`), replicated apply keeps the prior semantics so
/// mixed-version replicas never diverge.
pub const LEVEL_OPENAI_CHAT_INPUT: u32 = 3;

/// First level at which Multi-Raft apply omits `items` from replicated dataset promote replies
/// for policy-bound roles (returning `name`, `version`, and `item_count` with no span scan inside
/// apply) and allows policy-bound roles with an explicit `GRANT WRITE ON datasets` to append to
/// datasets containing items outside their row policies. Below this level (levels 1 and 2),
/// replicated apply keeps the v1.13.2 full reply items so mixed-version replicas stay consistent,
/// and the leader refuses grant-based cross-policy appends before logging.
pub const LEVEL_DATASET_PROMOTE_REPLY: u32 = 3;

/// First level at which Multi-Raft apply evaluates dynamic `DEFAULT` expressions on added
/// `spans` and `scores` columns deterministically during SQL query execution: `generateUUIDv4()`
/// derives a stable UUID per row from a BLAKE3 hash of the row key (`trace_id` + `span_id` for
/// spans, `lsm_key()` for scores) and the column's `attr_key`, and every other `default_expr`
/// (such as `now()`, `now64(...)`, or `toUnixTimestamp64Nano(now64(9))`) is evaluated once at
/// the log entry's leader timestamp (`purge_floor_ns`) before scanning rows. Below this level
/// (levels 1 and 2), as well as on direct queries and standalone single-node migrations outside a
/// Multi-Raft apply scope, dynamic defaults on added columns continue to use wall-clock time or
/// fresh randomness.
pub const LEVEL_REPLICATED_VOLATILE_EXT_DEFAULTS: u32 = 3;

/// First level at which Multi-Raft shards rank equal-version span copies by write order
/// `(max_lsn, replaces_segment_id or segment_id, segment_id)` across reads, flushes, affinity
/// bucket splits, local merges, single-file rewrites, and manifest-backed read-only servers
/// (invalidating cached query results when a database's apply level changes). Below it (levels 1
/// and 2), shard members and read-only servers keep `v1.13.2` `segment_id` order and `start_ns`
/// flush order.
pub const LEVEL_SPAN_WRITE_ORDER: u32 = 3;

/// First level at which Multi-Raft apply adopts the updated dictionary semantics:
/// - lookup errors from `dictGet*`, `dictHas`, `dictGetOrDefault`, and `dictGetOrNull`
///   (unknown dictionary, unknown attribute, unparseable `FLAT` UInt64 key, or wrong key arity)
///   instead of returning `0` / default / `NULL`, as a direct query does;
/// - refusing `CREATE [OR REPLACE] DICTIONARY ... SOURCE(FILE(...))` inside replicated apply
///   with a deterministic `InvalidArgument` error (also refused pre-log in `ExecuteDdl` propose);
/// - atomic pre-load of table-backed `CREATE [OR REPLACE] DICTIONARY`;
/// - `LIFETIME(MIN a MAX b)` choosing the minimum positive value instead of the last literal;
/// - `RELOAD DICTIONARY` returning deterministic `InvalidArgument` inside replicated apply (and
///   `NotFound` on direct calls) when a table source is missing, and stamping verified creator
///   refresh scope onto legacy definitions that lacked one;
/// - `SYSTEM RELOAD DICTIONARIES` reloading each dictionary under its own stored scope (or admin
///   scope for unambiguous legacy admin dictionaries without RLS policies on the source table),
///   skipping per-dictionary errors on direct calls and skipping deterministic data/format errors
///   (`InvalidArgument`, `PayloadTooLarge`, `Json`), deterministic catalog ownership/cross-tenant
///   `PermissionDenied` denials (`"object access denied"`, `"only an admin may modify or drop an
///   unowned object"`, `"cross-tenant dictionary load denied "`, `"belongs to another tenant"`),
///   and ambiguous legacy/dangling entries in replicated apply while propagating `Io`,
///   `LockPoisoned`, non-deterministic `PermissionDenied`, `NotFound`, and `Conflict`
///   (`Io`/`LockPoisoned` and non-deterministic follower `PermissionDenied`/`NotFound` halt apply;
///   `Conflict` halts on the `ExecuteDdl` path and is recorded as a 409 outcome on HTTP replay);
/// - `DEFAULT` expression error propagation and type coercion on dictionary creation;
/// - updated `Int64` and `DateTime64` row value coercion, persisting `datetime_precision`,
///   `primary_key_types`, `refresh_*`, and `require_file_allowlist` definition metadata, and
///   deterministic definition-driven `dictGetDateTime` precision;
/// - skipping automatic `JsonFile` dictionary refresh inside apply so replicas stay deterministic.
///
/// Below it, replicated apply keeps the earlier behavior for all of these (including legacy
/// `v1.12.0` persisted dictionary definition metadata, synchronous expired-lookup `JsonFile`
/// refresh, and local `CREATE DICTIONARY ... SOURCE(FILE)`).
pub const LEVEL_DICTIONARY_LOOKUP_ERRORS: u32 = 2;

/// First level at which Multi-Raft apply records a migration record or rollback whose statement
/// or inverse fails with a deterministic error (an HTTP 5xx reply tagged `deterministic_client`)
/// and advances on every replica, as for any other recorded client error. The client gets the
/// statement's error and later writes keep applying. It is the lowest level, so every
/// entry this release applies, an unstamped one included, records such a failure: recording no
/// longer waits for a higher apply level. A node-local fault (I/O, storage, corruption, a lock,
/// or any error class other than `deterministic_client`) still halts apply at every level, while
/// a locked key ring or read-only replica named in the reply halts only when this server itself
/// is read-only or lacks a required key.
///
/// A replica whose outcome differs from the leader's, for example one that stopped part way
/// through a migration and fails its statement with "already exists" when it applies the entry
/// again, is reported by the apply results check but not repaired automatically. A replica of an
/// earlier release halts before such an entry, without applying it, until it is upgraded.
pub const LEVEL_MIGRATION_STATEMENT_ERRORS: u32 = APPLY_LEVEL_MIN;

/// First level at which Multi-Raft apply evaluates custom-table `Map` subscripts (`arrayElement`)
/// against custom-row `Map` objects (with case-insensitive field lookup) instead of routing
/// span-named columns (`metadata`, `attributes`, etc.) through `get_attribute`, and propagates
/// unsupported sub-expression outcomes inside incremental materialized view `coalesce`/`if`/
/// `empty`/`notEmpty`. Below this level (levels 1 and 2), replicated apply keeps the v1.13.2
/// materialized-view evaluator behaviour.
pub const LEVEL_MV_MAP_CUSTOM_ROW_ACCESS: u32 = 3;

/// First level at which incremental materialized views over `spans` with a one-value constant
/// `ARRAY JOIN` look up their suffixed seen keys (`0xFE` plus index `0`) in spilled seen-span
/// files (matching direct statements and standalone opens). Below this level (levels 1 and 2,
/// including open-time WAL replay on shards saved below level 3), lookup keeps the `v1.13.2`
/// plain-key lookup so mixed-version rolling upgrades stay deterministic across replicas.
pub const LEVEL_MV_ONE_VALUE_ARRAY_JOIN: u32 = 3;

/// First level at which a Multi-Raft leader stamps referenced OIDC-scoped role and optional
/// row-policy values into the log envelope and replicas ensure those pairs exist before applying
/// the entry (skipping re-creation while resuming a checkpointed migration from
/// `migration_entry.state`). Below this level (levels 1 and 2), no envelope key is written and
/// apply keeps `v1.13.2` behavior.
pub const LEVEL_OIDC_ROLE_IN_ENTRY: u32 = 3;

/// First level at which Multi-Raft apply runs incremental materialized view `WHERE` and aggregate
/// `-If` filter operand evaluation checks during apply (leaders validate pre-proposal at every
/// level). Below this level (levels 1 and 2), replicated apply keeps the v1.13.2 filter parsing
/// behaviour so views committed by a level-2 leader replay identically on every replica.
pub const LEVEL_MV_FILTER_OPERAND_CHECKS: u32 = 3;

/// First level at which Multi-Raft apply uses numeric wide-integer (`UInt64`, `Int128`, `UInt128`)
/// keys in custom-table Top-K queries (including `JsonValue::UInt` keying in `TopKKey::from_json`).
/// Below this level (levels 1 and 2), replicated apply keeps the v1.13.2 Top-K keying behaviour
/// so replicated DML subqueries with wide-integer `ORDER BY ... LIMIT` select identical rows
/// during rolling upgrades.
pub const LEVEL_WIDE_INT_TOPK: u32 = 3;

/// First level at which Multi-Raft apply uses the level-3 derived-subquery merge rules and
/// qualified `LIMIT BY` key resolution:
/// A derived subquery is not merged when an outer clause has a JSON path or dotted reference that
/// cannot be rewritten. Lookups on a plain column of the derived subquery are rewritten to that
/// column, and dotted attribute names are rewritten only when the innermost `FROM` is `spans` with
/// no `JOIN` at any level. When an unaliased dotted `attributes.<key>` select item shares its last
/// word with another select item or a nested column read outside an aggregate in another select
/// item, `HAVING`, or `ORDER BY` (without `WITH ROLLUP`, `LIMIT BY`, or an unexempt bare-word
/// reference), or when a merged derived column in `GROUP BY`, `HAVING`, `ORDER BY`, or `LIMIT BY`
/// clashes with an outer `SELECT` alias, the merge rewrites shadowed projection aliases to internal
/// output names and restores the visible column names afterwards (except for queries with window
/// functions, `WITH ROLLUP`, wildcards, or a lookup on the shadowed alias). Qualified `LIMIT BY`
/// columns check the full written name first: in ungrouped queries, dotted attribute names, paths
/// whose prefix before any dot is a row column, and join table aliases never fall back to the last
/// segment alone (missing values evaluate to `NULL`), span queries with dotted attribute `LIMIT BY`
/// keys load full rows and register table qualifiers, and `LIMIT BY` keys referencing text columns
/// or stored-apart attributes hydrate span payloads; in grouped queries, keys that match a
/// group-row full name or `SELECT` expression use it and otherwise fall back to the short name. A
/// statement that needed one of these rewrites reads the spans, not a materialized view.
/// Below this level (levels 1 and 2), replicated apply keeps the v1.13.2 behaviour.
pub const LEVEL_DERIVED_JSON_NO_MERGE: u32 = 3;

/// First level at which `APPLY RETENTION` chooses, logs, and removes or soft-deletes expired span
/// segments by exact file path rather than numeric `segment_id`, replaces or retires
/// branch-pinned and `.tdv`-marked shared-manifest segments in Phase 3 through the shared
/// object-store manifest only when every due living row and every locally hidden row is also due
/// with hidden rows included, or the hidden row is erased in the purge ledger (including
/// `.tdv`-marked shared-manifest files with no due living row
/// and `.tdv`-marked or pinned zero-live shared-manifest files of any age whose hidden rows all
/// pass the due-or-erased test — where a hidden row passes via the purge ledger at or above the
/// file's `max_lsn`, and for files younger than policy expiry only the purge ledger counts —
/// without emitting a WAL delete record or incrementing expiry counts; when the check fails, pinned
/// files keep local `.tdv` marks while the bucket object stays, unpinned files with due living rows
/// keep the apply-level-3 shared-manifest rules, and a warning naming the file and hidden row count
/// is logged as `hidden on this server only, neither due nor erased`), updates a `segment_id` tier record to
/// `Expired` only when every mounted file with that number is empty, expiring, or rewritten as
/// mixed in the run, and logs Phase 0 zero-live cold remote delete errors without aborting the
/// run. Phase 0 retires only unpinned zero-live shared-manifest segments. Single-server migrations
/// do not expire rows of pinned files (as in `v1.13.2`). Below this level (levels 1 and 2),
/// replicated apply keeps the `v1.13.2` numeric `segment_id` expiry selection, row logging,
/// removal, branch-pin local `.tdv`, Phase 0 shared-manifest filtering, tier-record, and Phase 0
/// error rules. Seven operations stay active at **every** apply level without a level gate and
/// therefore differ from `v1.13.2` when two mounted files share a numeric `segment_id` (rows are
/// selected by content at every level and segment numbers differ per server anyway): (1) atomic
/// exchange of a mixed segment by exact file path (`replace_segment_by_path`), (2) replay of a
/// logged `SpanDelete` by exact file path (`SpanDelete::replay_segments`), (3) duplicate-ID
/// protection for cold tier, retention tape, and `ARCHIVE TO TAPE ... OFFLOAD` transitions,
/// (4) local hot-segment compaction in `OPTIMIZE TABLE spans` and `VACUUM`
/// (`HotMergeOutput::prepare_commit` and `HotMergeOutput::commit`), (5) segments listed on a
/// shared object-store manifest (matched by path at every apply level for mixed files and for
/// unpinned empty files retired in Phase 0, with refused deletes of their retired bucket objects
/// only logged; for a file whose rows all expire, levels 1 and 2 take the first mounted file with
/// that number, listed or not, as in `v1.13.2`), (6) `DELETE FROM spans`, `DELETE USER`,
/// `PURGE TRACE`, and post-shard-move cleanup, and (7) last-write-wins supersession when writing
/// newer versions of a span.
pub const LEVEL_EXPIRY_BY_FILE: u32 = 3;

/// First level at which Multi-Raft apply blocks custom-table extra-column predicate pushdown when
/// a `WHERE` identifier matches an outer `SELECT` projection alias. Below this level (levels 1 and
/// 2), replicated apply keeps the v1.13.2 predicate pushdown behaviour.
pub const LEVEL_SELECT_ALIAS_PRED_PUSHDOWN: u32 = 3;

/// First level at which Multi-Raft apply evaluates `spans` columns added with `ALTER TABLE`
/// (including their `DEFAULT` values and `RENAME`/`CLEAR` metadata) during `DELETE FROM spans`
/// and `ALTER TABLE spans DELETE WHERE`, skips added columns in whole-row text searches, handles
/// volatile defaults and level-1 clock-cleared columns conservatively across replicas, and records
/// built-in column mutation steps alongside `builtin_schema_extensions.json` so replayed
/// multi-action `ALTER TABLE spans` entries skip already-completed actions. Below this level
/// (levels 1 and 2, plus unstamped Multi-Raft entries), replicated apply preserves the v1.13.2
/// behaviour where `DELETE` ignores added columns. Direct statements and standalone single-node
/// migrations use level-3 behaviour.
pub const LEVEL_SPAN_DELETE_ADDED_COLUMNS: u32 = 3;

/// First level at which Multi-Raft apply commits an in-batch span delete before applying a later
/// partial span for the same key in the same LWW batch so previously stored fields are not merged
/// back across the delete, unless a newer version of the span is stored already, then the delete
/// is stale (snapshot installs also apply the delete first). Such a batch triggers a memtable
/// flush when the deleted span is still in the memtable. Below this level (levels 1 and 2),
/// replicated apply keeps the v1.13.2 single-pass batch fold.
pub const LEVEL_SPAN_DELETE_BEFORE_PART: u32 = 3;

/// First level at which Multi-Raft apply keeps an active durable LWW delete mark intact when a
/// higher-version partial span (`has_incomplete_partial_mask()`) arrives across plain writes,
/// merged LWW writes, WAL log followers, and open-time WAL replay: only a complete higher-version
/// row clears the delete mark. Single servers, direct writes, and standalone migrations apply this
/// unconditionally; below level 3 (levels 1 and 2), replicated apply keeps the v1.13.2 behaviour.
pub const LEVEL_PARTIAL_KEEP_DELETE_MARK: u32 = 3;

/// First level at which Multi-Raft apply uses the log entry's leader timestamp (`purge_floor_ns`,
/// when positive) as the default `start_ns` when parsing spans pushed through
/// `POST /api/v1/edge/sync` without a start time and when replacing a zero `start_ns` during span
/// ingestion. Below this level (levels 1 and 2, plus unstamped entries), replicated apply keeps
/// the `v1.13.2` local-clock default so mixed-version rolling upgrades stay deterministic.
pub const LEVEL_SPAN_ENTRY_TIME: u32 = 3;

/// First level at which Multi-Raft apply hydrates stored internal CDC blob pointers copied from
/// earlier span parts during a partial span merge before re-ingesting the merged row. Below this
/// level (levels 1 and 2), replicated apply preserves the v1.13.2 behaviour so rolling upgrades
/// apply identically across replicas.
pub const LEVEL_SPAN_MERGE_LONG_VALUES: u32 = 3;

/// First level at which Multi-Raft apply preserves `LIKE`, `ILIKE`, `NOT LIKE`, `NOT ILIKE`,
/// `~`, `~*`, `!~`, and `!~*` operators in `expr_to_sql` (used for stored view and column default
/// definitions). Below this level (levels 1 and 2), replicated apply renders those operators as
/// `=` to match v1.13.2 stored view text.
pub const LEVEL_EXPR_TO_SQL_LIKE_REGEX: u32 = 3;

/// First level at which Multi-Raft apply enforces the 512-byte identifier cap on compaction edge
/// `trace_id`, `tenant_id`, and `strategy` fields (leaders always validate before proposing).
/// Below this level (levels 1 and 2), replicated apply keeps the v1.13.2 65,536-byte cap so
/// entries committed by a level-2 leader apply identically on every replica.
pub const LEVEL_COMPACTION_ID_CAP_512: u32 = 3;

/// First level at which plain `VACUUM` and `SYSTEM COMPACT` inside a Multi-Raft log entry compact
/// custom tables before the database-wide pass and halt apply with
/// [`crate::error::DbError::Storage`] on a node-local custom-table failure instead of recording a
/// client `InvalidArgument` error. Below this level (levels 1 and 2) and outside a cluster log
/// entry, both statements keep the `v1.13.2` order and error behavior.
pub const LEVEL_COMPACTION_NODE_FAULT_HALTS: u32 = 3;

/// First level at which Multi-Raft apply matches row-level security policies stored under a
/// built-in table's second name (such as `observations` for `spans` or `annotations` for `scores`)
/// when reading the built-in table or a linked table, records replicated row-policy read refusals
/// (on `datasets`/`generations` without an explicit `SELECT` grant, on unfiltered `query_log`/
/// `table_stats`, and on materialized views that omit a policy column, including for policies
/// written on the table's own name; `INSERT`/`UPDATE` row denials remain HTTP 403) as a
/// deterministic `InvalidArgument` (HTTP 400) with the fixed text `"a row policy does not allow
/// this statement to read one of its tables"` instead of `PermissionDenied` (HTTP 403), and
/// propagates storage read errors (mapping `Codec`/`NotFound` to `Corruption`) encountered while
/// resolving nested views for snapshot materialized-view policy checks. Below this level (levels 1 and 2), replicated apply keeps the v1.13.2 exact-name
/// policy lookup and pre-level-3 refusal behavior so committed entries replay identically across
/// rolling upgrades.
pub const LEVEL_SECOND_NAME_POLICIES: u32 = 3;

/// First level at which Multi-Raft apply skips `Float64` `NaN` values consistently across
/// `MIN`/`MAX`/`argMin`/`argMax` (including `*If`, `*State`, `*Merge`, window, spill, and
/// distributed coordinator accumulators), matching direct queries. Below this level (levels 1
/// and 2), replicated apply keeps the v1.13.2 `NaN` propagation semantics.
pub const LEVEL_MINMAX_SKIP_NAN: u32 = 3;

/// First level at which Multi-Raft leaders share proposer-side apply refusals with followers via
/// `AppendEntries` so followers record matching refusals instead of halting. Below level 3
/// (levels 1 and 2), leaders do not share proposer refusals (matching `v1.13.2`), while the
/// post-`v1.13.2` unconditional row-policy follower exception (absent in `v1.13.2`, where
/// followers halted and repaired via snapshot) remains active below level 3 and on shared-DB
/// multi-shard stores.
pub const LEVEL_REFUSALS_SHARED: u32 = 3;

/// First level at which Multi-Raft apply resolves dotted span paths (such as `attributes.<key>`
/// or JSON paths inside span text columns) during bounded `ORDER BY ... LIMIT` scans and skips
/// raw-column span fast paths for dotted sort keys. Below this level (levels 1 and 2, plus
/// unstamped Multi-Raft entries), replicated apply keeps the v1.13.2 raw-column top-N keying
/// behaviour so DML subqueries and view builds stay identical across mixed-version replicas.
pub const LEVEL_SPAN_PATH_TOP_N: u32 = 3;

/// First level at which Multi-Raft apply evaluates row-level security policies against stored
/// source columns before applying `FROM ... AS alias(col, ...)` column alias lists. Below this
/// level (levels 1 and 2), replicated apply keeps the v1.13.2 order; direct queries and
/// standalone single-node migrations outside Multi-Raft always use stored-column order.
pub const LEVEL_RLS_BEFORE_COLUMN_ALIASES: u32 = 3;

/// First level at which Multi-Raft apply folds flushed segment zone maps together with memtable
/// rows in the custom-table unsigned (`UInt8`/`UInt16`/`UInt32`/`UInt64`) `MIN`/`MAX` metadata
/// fast path for results up to `i64::MAX`. Below this level (levels 1 and 2), replicated apply
/// keeps the v1.13.2 metadata fast-path behaviour.
pub const LEVEL_CUSTOM_UINT_MINMAX_FOLD: u32 = 3;

/// First level at which nested `POSITION(<needle> IN <haystack>)` needle expressions count toward
/// the parser recursion depth limit (the outermost needle still adds zero depth). Below this level
/// (levels 1 and 2), replicated apply keeps uncounted needle depth so entries committed under
/// v1.13.2 parse identically on every replica.
pub const LEVEL_POSITION_NEEDLE_DEPTH: u32 = 3;

/// First level at which `bind_prepared_params` inserts a space between a trailing `-` and a
/// negative numeric literal (`base-$1` with `-1` binds as `base- -1` instead of a `--` line
/// comment) inside replicated Multi-Raft apply. Below level 3 (including rolling upgrades with
/// `v1.13.2` replicas), Multi-Raft apply keeps the `v1.13.2` unspaced binding so every replica
/// runs the same SQL text; direct statements and standalone migrations always separate the signs.
pub const LEVEL_PREPARED_NEGATIVE_PARAM: u32 = 3;

/// First level at which a Multi-Raft leader refuses `CREATE ROLE` when it stores that role with
/// an origin other than [`crate::security::RoleOrigin::OidcScoped`] (unless an earlier `DROP ROLE`
/// in the same migration body removes it), Multi-Raft apply replaces an existing
/// [`crate::security::RoleOrigin::OidcScoped`] sign-in role—or an existing
/// [`crate::security::RoleOrigin::SqlManaged`] role when the entry carries that role in its
/// `oidc_roles` list—on `CREATE ROLE` with a fresh [`crate::security::RoleOrigin::SqlManaged`]
/// record (clearing prior grants while leaving row policies unchanged), and replicated
/// `CREATE ROLE`, `GRANT`, `REVOKE`, and `DROP ROLE` statements stamp versions at least one
/// nanosecond above any stored revision (`role_exact_revision_ns`).
/// Apply behavior holds only inside a Multi-Raft entry stamped at this level or higher
/// (`scoped_apply_level()`).
pub const LEVEL_ROLE_STATEMENT_RULES: u32 = 3;

/// First level at which Multi-Raft leaders stamp referenced prepared-statement definitions into
/// the log envelope (`prepared_statements`) for replicated SQL writes (`execute_ddl` and
/// `apply_local_http_write`), refuse missing or post-snapshot stale prepared statements on the
/// leader before proposing (except for plain `EXPLAIN`, `EXPLAIN ESTIMATE`, and migration `down`
/// entries), and replicas install stamped definitions (and remove `null`-marked `down` names)
/// before running the SQL handler. Below level 3 (levels 1 and 2), no envelope key is written and
/// replicated apply keeps `v1.13.2` behavior.
pub const LEVEL_PREPARED_TEXT_IN_ENTRY: u32 = 3;

/// First level at which Multi-Raft apply skips local IVF vector indexes when evaluating
/// vector-ordered `spans` queries (reading stored rows directly so every replica computes the
/// same row order regardless of local index state or flush boundaries), joins multi-part spans
/// in vector-ordered and hybrid `RRF` `spans` queries (matching direct reads outside replicated
/// entries), and disables the `max_query_ms` query time limit for every SQL statement in a
/// replicated entry so node-local clock speed cannot halt followers. Below this level (levels 1
/// and 2), replicated apply keeps the v1.13.2 index lookup, single-row newest-copy span ranking,
/// and query time limit behaviour.
pub const LEVEL_VECTOR_RANK_READS_ROWS: u32 = 3;

/// First level at which Multi-Raft apply refuses `MATCHES`, `SIMILAR_TO`, and `TRAJECTORY`
/// predicates directly in `DELETE`, `UPDATE`, and `ALTER TABLE ... DELETE WHERE / UPDATE`
/// (returning deterministic `InvalidArgument`). Below this level (levels 1 and 2), replicated
/// apply preserves the v1.13.2 hit-less DML evaluation so committed entries from older leaders
/// apply identically across every replica.
pub const LEVEL_DML_SEARCH_PREDICATE_REFUSAL: u32 = 3;

/// First level at which Multi-Raft apply:
/// 1. Suppresses built-in span column planner hints (zonemap/bloom equality and range hints,
///    trigram bloom needles, and `trace_id` IN-list pruning) for dotted attribute names
///    (`attributes.<key>`, `attrs_string.<key>`, `attrs_number.<key>`, `attrs_bool.<key>`),
///    except `project_id`, `org_id`, and `workspace_id` string equality (whose segment index is
///    built from those attributes), skips transparent materialized view auto-rewrite for dotted
///    attribute column paths (such as `attrs_string.<key>`, `attrs_number.<key>`,
///    `attrs_bool.<key>`, and qualified `spans.attributes.<key>`) so those queries scan spans
///    instead of matching built-in column views.
/// 2. Treats array-indexed dotted attribute paths (`!is_shredded_path(key)`) as unindexed during
///    flushed-segment columnar prefiltering when both the path's first segment (`attr_path_root`)
///    is in `unindexed_attr_val_keys` and some shorter prefix is stored whole in the segment
///    (either as a dedicated subcolumn or inside a non-empty overflow tail), and leaves the span
///    fast path for filtered/non-aggregate array-indexed paths even on unflushed stores with no
///    segments yet (keeping unfiltered streaming array aggregates on the fast path). Flat scalar
///    keys and split plain objects keep their shredded columnar prefilter, while a `JOIN` of
///    `spans` on a real array and `LIKE` on a whole array element remain exceptions.
/// 3. Takes the first attribute map prefix in `extract_dotted_attr_col` (so e.g.
///    `attrs_string.http.attributes.method` resolves to key `http.attributes.method` instead of
///    matching `.attributes.` first as `method`), evaluates dotted attribute map names
///    (`attrs_string.<key>`, `attrs_number.<key>`, `attrs_bool.<key>`, and qualified
///    `<table>.attributes.<key>`) consistently across span `DELETE`, `ALTER TABLE ... DELETE
///    WHERE`, and whole-row `SELECT` / `UPDATE` / aggregation / window / top-N sorting paths
///    (reading `span_attr_value` of `attributes` first before any added `attrs_*` column,
///    deciding single-row comparisons via compiled scan predicates while keeping array paths out
///    of single-row compilation, returning `NULL` without error on non-numeric range/text `CAST`
///    over those names, matching `= true` for bare text truthiness, answering grouped key
///    expressions from the first row, using `span_attr_value` on unflushed spans, leaving the
///    fast path on segments with `incomplete_attr_index()` for dotted/`$` keys, hydrating
///    non-inline keys in top-N `ORDER BY` and single-node migrations), and resolves dotted span
///    attribute map names in `JOIN`s involving `spans` (reading `<prefix>.attributes` for span
///    aliases in `ComparisonSources::span_names` and plain `attributes` when `FROM` is `spans`,
///    gating `<prefix>.attrs_*` added-column fallback on `allow_added_col_fallback`, scoping
///    left-side prefilters, evaluating right-only `ON` attribute-map conditions uncut on merged
///    right rows, preserving written dotted attribute column names with case-sensitive
///    deduplication on pushed right `spans` projections, and falling back from narrow left
///    `spans` join scans for non-promoted dotted attribute names while reading promoted keys in
///    `compact_span_row_for_join_cols`).
/// 4. Evaluates rewritten `WHERE` copies for `metadata`, `resource_attrs`, and `attributes_extra`
///    (dotted, arrow, subscript, `mapContains`/`mapKeys`/`mapValues`, `JSONHas`, and
///    `JSONExtract*` forms, targeting a stored added column of the same name when present on the
///    span and `attributes` otherwise) during span `DELETE` and `ALTER TABLE ... DELETE WHERE` so
///    missing-key predicates keep spans that hold the value (`metadata.region = 'eu'` still
///    removes nothing; `attributes.region` works).
/// 5. Runs a second span `DELETE` / `ALTER TABLE ... DELETE WHERE` check when `spans` has an added
///    column whose name or `attr_key` is `attrs_string` and `WHERE` reads `attributes` or
///    `attrs_string` in any form: whenever the primary decision would delete a span whose stored
///    `attr_key` value holds keys missing from `attributes` (and the span is not cleared by epoch),
///    re-evaluates on a temporary copy augmented with those missing keys using fresh error slots
///    while keeping `attr_maps` and metadata-map copies, deleting only if both checks agree.
/// 6. Retains HTTP-ingested `attrs_string` entries (including values of 2,048 bytes or more,
///    objects, and lists, as well as keys also present in `metadata`, `resource_attrs`, or
///    `attributes_extra`) in span `attributes` alongside the added `attrs_string` column.
/// 7. Keeps a leading `$` that starts a key name (`$name`, `$items[0]`, `$a.b`) in
///    [`crate::codec::json::strip_json_path_root`] across `JsonValue::json_path`,
///    `resolve_json_nested_path`, and `eval_span_top_key_path`, stripping `$` only when it is
///    the entire path or followed by `.` or `[`. This applies to span attributes, custom `JSON`
///    columns, JSON extraction functions, `ORDER BY ... LIMIT` paths (`attributes.$x`,
///    `tool_args.$x`), and row-policy columns (`$tenant`, `$a.b`). Leader-materialized built-in
///    `INSERT` values follow `mat_level < LEVEL_DOTTED_ATTR_ROW_PATH` via
///    [`with_worker_legacy_dotted_attr_row_path`], coordinator-computed `INSERT` values use the
///    new rule immediately across all shard levels, and stored custom-table `TTL ... DELETE
///    WHERE` rules keep reading `'$name'` as `name` at every level (use `'$.$name'` in TTL
///    predicates to match literal `$name` under both rules).
///
/// Below this level (levels 1 and 2, plus unstamped Multi-Raft entries), replicated apply keeps
/// the v1.13.2 planner hint, fast-path, segment-prefilter, materialized view rewrite,
/// prefix-priority dotted attribute extraction, leading-`$` path stripping, whole-row span
/// evaluation / `DELETE`, and HTTP span extension pruning behaviour so entries committed under
/// earlier builds produce identical results across mixed-version replicas.
/// Standalone single-node migrations use level-3 behaviour.
pub const LEVEL_DOTTED_ATTR_ROW_PATH: u32 = 3;

/// First level at which `POST /api/v1/edge/sync` pushes carrying blob references mark held text
/// fields (`input`, `output`, `tool_args`, `tool_result`, and non-empty `status_message`) in the
/// span partial mask before ingest so subsequent partial span writes retain those texts. Below
/// this level (levels 1 and 2), replicated apply keeps earlier partial-mask handling so
/// mixed-version replicas converge on identical rows during rolling upgrades.
pub const LEVEL_EDGE_PUSH_TEXT_MARKS: u32 = 3;

/// First level at which SQL statements inside a replicated Multi-Raft log entry may use up to
/// four times the larger of `max_query_memory_bytes` and 1 GiB (`0` stays unlimited), while
/// keeping the spill-to-disk threshold at half of that base limit (and keeping the shard leader's
/// pre-append trial at the base limit). Below this level (levels 1 and 2), replicated entries use
/// the server's configured `max_query_memory_bytes` directly, matching `v1.13.2`.
pub const LEVEL_ENTRY_MEMORY_LIMIT: u32 = 3;

/// First level at which Multi-Raft apply uses a per-backup `.copy-<16 hex>.restore.tmp` staging
/// filename and caps copied outside archived-tape basenames at 241 bytes (falling back to
/// `<index>_archive.ttape`), matching single-node backups and standalone migrations. Below this
/// level (levels 1 and 2), replicated apply keeps the `v1.13.2` `<file>.restore.tmp` staging
/// filename and uncapped outside archived-tape basename so a replicated migration containing
/// `BACKUP TO` produces identical outcomes across mixed-version replicas.
pub const LEVEL_BACKUP_STAGING_NAME: u32 = 3;

/// First level at which scoped worker pool threads executing on behalf of a replicated Multi-Raft
/// apply entry (`skip_eval_budget_active()`) match the main apply thread's lenient `MATCHES`
/// operand parsing and `BM25_SCORE` evaluation rules. Below this level (levels 1 and 2), worker
/// threads keep the `v1.13.2` uncapped fulltext operand check and `BM25_SCORE` behavior so
/// committed entries apply identically across rolling upgrades.
pub const LEVEL_WORKER_FULLTEXT_APPLY: u32 = 3;

/// First level at which retention expiry, `VACUUM`, snapshot-install trace purges, and
/// secondary-index rebuilds preserve bucket-backed HNSW vector entries when bucket-only or pending
/// cold segments exist: open replay cleans expired retention span IDs by ID, `APPLY RETENTION`
/// cleans expired IDs by ID when bucket-only or pending cold segments exist (and persists rebuilt
/// local secondary indexes when only local files are mounted), `VACUUM` preserves existing
/// secondary indexes, sweeps leftover HNSW IDs across mounted files, leaves a remote `.tivf`
/// attached and masked, and repairs loaded HNSW graphs in place first when the multimodal
/// synthetic-ID stamp is missing, snapshot-install trace purges prune by trace ID while restoring
/// the prior unpersisted-erasure flag, and secondary-index rebuilds (`DELETE USER`, WAL follower
/// apply, and open-time or explicit `rebuild_secondary_indexes`) repair loaded HNSW vector graphs
/// in place without reading bucket files (falling back to the local-only rebuild while deferred
/// GDPR purges exist or, in `DELETE USER` and WAL follower apply, while a bucket file has an
/// unverified legacy CRC). Below this level (levels 1 and 2), replicated apply, direct shard calls,
/// and shard open replay preserve the `v1.13.2` behavior.
pub const LEVEL_INDEX_CLEANUP_BY_ID: u32 = 3;

/// Key of the apply level in a Multi-Raft log envelope and in a snapshot payload.
pub const APPLY_LEVEL_LOG_KEY: &str = "apply_level";

/// File in a shard's Raft directory that records the shard's apply level.
pub const APPLY_LEVEL_STATE_FILE: &str = "apply_level.state";

std::thread_local! {
    static CURRENT_APPLY_LEVEL: Cell<Option<u32>> = const { Cell::new(None) };
    /// Dedicated worker-side flags forwarding only the apply-level behaviors needed on pool
    /// workers (`legacy_order_by_window_active`, `legacy_tuple_in_active`,
    /// `legacy_double_precision_json_coerce_active`, `legacy_quoted_tuple_fields_active`,
    /// `legacy_ieee_nan_comparisons_active`, `legacy_numeric_only_rollup_scores_active`,
    /// `legacy_exact_rollup_distinct_counts_active`, `legacy_merkle_step_prefix_diff_active`,
    /// `legacy_attribute_catalog_active`, `legacy_spans_clear_epoch_active`,
    /// `legacy_search_text_byte_scan_active`, `legacy_wan_tenant_provenance_active`,
    /// `legacy_strict_datetime64_range_active`, `legacy_pg_array_cast_and_quantified_active`,
    /// `legacy_uint64_literals_and_json_active`, `legacy_cast_target_widening_active`, and
    /// `legacy_relational_type_coercion_active`) so unrelated apply-level gates on worker threads
    /// keep dev's exact level-1 behavior.
    static WORKER_LEGACY_ORDER_BY_WINDOW: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_TUPLE_IN: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_DOUBLE_PRECISION_JSON_COERCE: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_QUOTED_TUPLE_FIELDS: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_IEEE_NAN_COMPARISONS: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_NUMERIC_ONLY_ROLLUP_SCORES: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_EXACT_ROLLUP_DISTINCT_COUNTS: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_MERKLE_STEP_PREFIX_DIFF: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_ATTRIBUTE_CATALOG: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_SPANS_CLEAR_EPOCH: Cell<bool> = const { Cell::new(false) };
    /// Worker-side copy of whether offloaded `SEARCH_TEXT` message verification must keep the
    /// level-1 raw JSON byte scan on behalf of a Multi-Raft level-1 applying caller.
    static WORKER_LEGACY_SEARCH_TEXT_BYTE_SCAN: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_WAN_TENANT_PROVENANCE: Cell<Option<bool>> = const { Cell::new(None) };
    static WORKER_LEGACY_STRICT_DATETIME64_RANGE: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_PG_ARRAY_CAST_AND_QUANTIFIED: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_UINT64_LITERALS_AND_JSON: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_CAST_TARGET_WIDENING: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_RELATIONAL_TYPE_COERCION: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_MV_MAP_CUSTOM_ROW_ACCESS: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_WIDE_INT_TOPK: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_DERIVED_JSON_NO_MERGE: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_SELECT_ALIAS_PRED_PUSHDOWN: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_EXPR_TO_SQL_LIKE_REGEX: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_TUPLE_ELEMENT_OBJECT: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_LAKE_READER: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_LEFT_JOIN_LC_NULLABLE_COUNT: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_ICEBERG_GZIP_METADATA: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_ANALYZE_TABLE_SCOPED_ROLE: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_VOICE_TELEMETRY_NULLS: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_VECTOR_WIDTH_MISMATCH: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_GDPR_BRANCH_OVERLAY_ERASURE: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_VOICE_SESSION_ALL_MATCH_AUTH: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_BOOL_IDENTITY_LITERAL_FOLD: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_STRICT_TEMPORAL_TIMEZONE_ARG: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_UINT64_TRUTHINESS: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_DECIMAL_STRING_ROW_FALLBACK: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_MINMAX_SKIP_NAN: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_SPAN_POLICY_BEFORE_PREFILTER: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_RLS_ON_COLUMN_ALIASES: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_OTLP_OPENLLMETRY_CACHE_ALIASES: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_OPTIONAL_SENSOR_FRAME_POSE_HZ: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_MERGE_COMBINATOR_CHECK: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_PRE_PROJECTION_LIMIT: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_ICEBERG_MONOTONIC_TIMESTAMPS: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_SQL_ORDINAL_AND_ALIAS_RULES: Cell<bool> = const { Cell::new(false) };
    static WORKER_LEGACY_DOTTED_ATTR_ROW_PATH: Cell<bool> = const { Cell::new(false) };
    /// Thread-local override / worker-forwarded flag for [`legacy_chat_input_active`]: used by
    /// scoped worker pools, the level-1 equal-version gate, and leader-side rewrites below
    /// [`LEVEL_OPENAI_CHAT_INPUT`] without mutating `CURRENT_APPLY_LEVEL`.
    static LEGACY_CHAT_INPUT: Cell<bool> = const { Cell::new(false) };
    /// Worker-side copy of the caller's [`replicated_node_local_halt_active`] state, set by the
    /// scoped worker pool for each task it runs on behalf of a caller.
    static WORKER_NODE_LOCAL_HALT: Cell<bool> = const { Cell::new(false) };
    /// Worker-side copy of whether the payload hydration classifier should use its legacy
    /// level-1 rules (`replicated_apply_below(LEVEL_REPLICATED_NODE_LOCAL_HALT)`). Kept strictly
    /// separate from `CURRENT_APPLY_LEVEL` and `in_replicated_apply` so no unrelated apply-level
    /// gate on pool workers changes at level 1.
    static WORKER_LEGACY_PAYLOAD_CLASSIFIER: Cell<bool> = const { Cell::new(false) };
    /// Worker-side flag forwarding only `range()` level-1 truncation onto scoped morsel workers
    /// so no unrelated apply-level gate on worker threads changes at level 1.
    static WORKER_LEGACY_RANGE_TRUNCATE: Cell<bool> = const { Cell::new(false) };
    /// Worker-side flag forwarding only "skip eval memory budget during replicated apply" onto
    /// scoped morsel workers so node-local `max_query_memory_bytes` never diverges replicas.
    static WORKER_SKIP_EVAL_BUDGET: Cell<bool> = const { Cell::new(false) };
    /// Narrow open-time WAL replay flag set ONLY when replaying pre-level-2 Multi-Raft MVs and
    /// rollups so `LEVEL_EQUAL_VERSION_SPAN_REPLACE` and `LEVEL_GLOBAL_MV_RETRACTION` gates
    /// preserve level-1 parity without entering a broad `ApplyLevelScope` (which would affect
    /// unrelated level-2 gates).
    static LEGACY_EQVER_VIEW_REPLAY: Cell<bool> = const { Cell::new(false) };
    /// Active during level-1 Multi-Raft apply before `non_finite_float_v1` activates: span,
    /// custom-table, and catalog writes keep canonical RFC-8259 JSON (replacing non-finite floats
    /// in JSON-serialized span fields, custom-table rows, and MV catalog records with `Null`
    /// without emitting `\0__tdb_v1:` markers, leaving binary `cost_usd` untouched) so replicas,
    /// WAL replay, segment flushes, rollbacks, and canonical level-1 snapshots agree on those fields.
    static CANONICALIZE_NON_FINITE_FLOATS: Cell<bool> = const { Cell::new(false) };
    /// Active during level-1 Multi-Raft apply once `non_finite_float_v1` has activated so
    /// custom-table writes preserve non-finite floats even while `apply_level` is still 1.
    static NON_FINITE_FLOAT_FEATURE_ACTIVE: Cell<bool> = const { Cell::new(false) };
    /// Worker-side copy of whether the calling thread keeps pre-`LEVEL_HASTOKEN_CASE_SENSITIVE`
    /// `hasToken` semantics (case-folded matching, `Bool` ClickHouse type name,
    /// `hasTokenCaseInsensitive` unavailable). Scoped exclusively to `hasToken` so forwarding to
    /// pool/scoped worker threads never alters level-1 behaviour of unrelated existing apply-level
    /// gates on helper threads.
    static INHERITED_HASTOKEN_LEGACY: Cell<bool> = const { Cell::new(false) };
}

/// `true` while this thread must evaluate `hasToken` with pre-`LEVEL_HASTOKEN_CASE_SENSITIVE`
/// semantics (case-folded matching, `Bool` ClickHouse type name, `hasTokenCaseInsensitive`
/// unavailable): inside a Multi-Raft entry below `LEVEL_HASTOKEN_CASE_SENSITIVE`, inside a
/// `ReplicatedApplyGuard`, or on a scoped worker thread running on behalf of such a caller.
#[inline]
pub(crate) fn hastoken_legacy_for_current_thread() -> bool {
    match scoped_apply_level() {
        Some(l) => l < LEVEL_HASTOKEN_CASE_SENSITIVE,
        None => INHERITED_HASTOKEN_LEGACY.with(Cell::get) || crate::engine::in_replicated_apply(),
    }
}

/// Run `f` with this thread's inherited `hasToken` legacy worker flag set to `legacy`, restoring
/// the previous value on return or unwind.
#[inline]
pub(crate) fn with_inherited_hastoken_legacy<R>(legacy: bool, f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            INHERITED_HASTOKEN_LEGACY.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(INHERITED_HASTOKEN_LEGACY.with(|c| c.replace(legacy)));
    f()
}


/// Snapshot of the calling thread's dedicated worker-forwarded flags for propagation into scoped
/// worker threads (e.g. `query::morsel::ScopedWorkerPool` and `ingest_spans_internal`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ApplyContextSnapshot {
    legacy_order_by_window: bool,
    legacy_tuple_in: bool,
    legacy_double_precision_json_coerce: bool,
    hastoken_legacy: bool,
    legacy_quoted_tuple_fields: bool,
    legacy_ieee_nan_comparisons: bool,
    legacy_numeric_only_rollup_scores: bool,
    legacy_exact_rollup_distinct_counts: bool,
    legacy_merkle_step_prefix_diff: bool,
    legacy_attribute_catalog: bool,
    legacy_spans_clear_epoch: bool,
    legacy_search_text_byte_scan: bool,
    legacy_wan_tenant_provenance: bool,
    legacy_strict_datetime64_range: bool,
    legacy_pg_array_cast_and_quantified: bool,
    legacy_uint64_literals_and_json: bool,
    legacy_cast_target_widening: bool,
    legacy_relational_type_coercion: bool,
    legacy_mv_map_custom_row_access: bool,
    legacy_wide_int_topk: bool,
    legacy_derived_json_no_merge: bool,
    legacy_select_alias_pred_pushdown: bool,
    legacy_expr_to_sql_like_regex: bool,
    legacy_tuple_element_object: bool,
    legacy_lake_reader: bool,
    legacy_left_join_lc_nullable_count: bool,
    legacy_iceberg_gzip_metadata: bool,
    legacy_analyze_table_scoped_role: bool,
    legacy_voice_telemetry_defaults: bool,
    legacy_vector_width_mismatch: bool,
    legacy_gdpr_branch_overlay_erasure: bool,
    legacy_voice_session_all_match_auth: bool,
    legacy_bool_identity_literal_fold: bool,
    legacy_strict_temporal_timezone_arg: bool,
    legacy_uint64_truthiness: bool,
    legacy_decimal_string_row_fallback: bool,
    legacy_minmax_skip_nan: bool,
    legacy_span_policy_before_prefilter: bool,
    legacy_rls_on_column_aliases: bool,
    legacy_otlp_openllmetry_cache_aliases: bool,
    legacy_optional_sensor_frame_pose_hz: bool,
    legacy_merge_combinator_check: bool,
    legacy_pre_projection_limit: bool,
    legacy_iceberg_monotonic_timestamps: bool,
    legacy_sql_ordinal_and_alias_rules: bool,
    legacy_dotted_attr_row_path: bool,
    legacy_chat_input: bool,
}

impl ApplyContextSnapshot {
    #[inline]
    pub(crate) fn is_active(self) -> bool {
        self.legacy_order_by_window
            || self.legacy_tuple_in
            || self.legacy_double_precision_json_coerce
            || self.hastoken_legacy
            || self.legacy_quoted_tuple_fields
            || self.legacy_ieee_nan_comparisons
            || self.legacy_numeric_only_rollup_scores
            || self.legacy_exact_rollup_distinct_counts
            || self.legacy_merkle_step_prefix_diff
            || self.legacy_attribute_catalog
            || self.legacy_spans_clear_epoch
            || self.legacy_search_text_byte_scan
            || self.legacy_wan_tenant_provenance
            || self.legacy_strict_datetime64_range
            || self.legacy_pg_array_cast_and_quantified
            || self.legacy_uint64_literals_and_json
            || self.legacy_cast_target_widening
            || self.legacy_relational_type_coercion
            || self.legacy_mv_map_custom_row_access
            || self.legacy_wide_int_topk
            || self.legacy_derived_json_no_merge
            || self.legacy_select_alias_pred_pushdown
            || self.legacy_expr_to_sql_like_regex
            || self.legacy_tuple_element_object
            || self.legacy_lake_reader
            || self.legacy_left_join_lc_nullable_count
            || self.legacy_iceberg_gzip_metadata
            || self.legacy_analyze_table_scoped_role
            || self.legacy_voice_telemetry_defaults
            || self.legacy_vector_width_mismatch
            || self.legacy_gdpr_branch_overlay_erasure
            || self.legacy_voice_session_all_match_auth
            || self.legacy_bool_identity_literal_fold
            || self.legacy_strict_temporal_timezone_arg
            || self.legacy_uint64_truthiness
            || self.legacy_decimal_string_row_fallback
            || self.legacy_minmax_skip_nan
            || self.legacy_span_policy_before_prefilter
            || self.legacy_rls_on_column_aliases
            || self.legacy_otlp_openllmetry_cache_aliases
            || self.legacy_optional_sensor_frame_pose_hz
            || self.legacy_merge_combinator_check
            || self.legacy_pre_projection_limit
            || self.legacy_iceberg_monotonic_timestamps
            || self.legacy_sql_ordinal_and_alias_rules
            || self.legacy_dotted_attr_row_path
            || self.legacy_chat_input
    }
}

/// Returns `true` when Iceberg catalog and export commits must use monotonic `last-updated-ms` /
/// `snapshot-log` timestamps and leader-stamped replicated timestamps (`apply_level >= 3` or
/// standalone execution).
#[inline]
pub(crate) fn iceberg_monotonic_timestamps_active() -> bool {
    !replicated_apply_below(LEVEL_ICEBERG_MONOTONIC_TIMESTAMPS)
        && !WORKER_LEGACY_ICEBERG_MONOTONIC_TIMESTAMPS.with(Cell::get)
}

#[inline]
pub(crate) fn legacy_iceberg_monotonic_timestamps_active() -> bool {
    !iceberg_monotonic_timestamps_active()
}

/// Returns `true` when `ORDER BY` window evaluation must use level-1 legacy rules on this thread
/// or on a scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_order_by_window_active() -> bool {
    replicated_apply_below(LEVEL_ORDER_BY_WINDOW_EVAL)
        || WORKER_LEGACY_ORDER_BY_WINDOW.with(Cell::get)
}

/// Returns `true` when tuple-IN evaluation must use level-1 legacy rules on this thread or on a
/// scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_tuple_in_active() -> bool {
    replicated_apply_below(LEVEL_TUPLE_IN_3VL) || WORKER_LEGACY_TUPLE_IN.with(Cell::get)
}

/// Returns `true` when `JSONExtract(..., 'DOUBLE PRECISION')` coercion must use level-1 legacy
/// pass-through behavior on this thread or on a scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_double_precision_json_coerce_active() -> bool {
    replicated_apply_below(LEVEL_DOUBLE_PRECISION_JSON_COERCE)
        || WORKER_LEGACY_DOUBLE_PRECISION_JSON_COERCE.with(Cell::get)
}

/// Returns `true` when `Tuple(...)` DDL column type parsing must use level-1 legacy rules on this
/// thread or on a scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_quoted_tuple_fields_active() -> bool {
    replicated_apply_below(LEVEL_QUOTED_TUPLE_DDL_FIELD_NAMES)
        || WORKER_LEGACY_QUOTED_TUPLE_FIELDS.with(Cell::get)
}

/// Returns `true` when SQL `NaN` comparisons must use level-1 legacy rules on this thread or on a
/// scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_ieee_nan_comparisons_active() -> bool {
    replicated_apply_below(LEVEL_IEEE_NAN_COMPARISONS)
        || WORKER_LEGACY_IEEE_NAN_COMPARISONS.with(Cell::get)
}

/// Returns `true` when `users`/`conversations` rollup `avg_score` and `score_count` must use
/// level-1 legacy `effective_numeric` coercion on this thread or on a scoped worker executing on
/// its behalf.
#[inline]
pub(crate) fn legacy_numeric_only_rollup_scores_active() -> bool {
    replicated_apply_below(LEVEL_NUMERIC_ONLY_ROLLUP_SCORES)
        || WORKER_LEGACY_NUMERIC_ONLY_ROLLUP_SCORES.with(Cell::get)
}

/// Returns `true` when `users`/`conversations` columnar rollup distinct counts must use level-1
/// legacy HyperLogLog sketches on this thread or on a scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_exact_rollup_distinct_counts_active() -> bool {
    replicated_apply_below(LEVEL_EXACT_ROLLUP_DISTINCT_COUNTS)
        || WORKER_LEGACY_EXACT_ROLLUP_DISTINCT_COUNTS.with(Cell::get)
}

/// Returns `true` when `diff_trajectories_merkle` must use level-1 legacy deepest-head comparison
/// (without step-prefix divergence scanning) on this thread or on a scoped worker executing on its
/// behalf.
#[inline]
pub(crate) fn legacy_merkle_step_prefix_diff_active() -> bool {
    replicated_apply_below(LEVEL_MERKLE_STEP_PREFIX_DIFF)
        || WORKER_LEGACY_MERKLE_STEP_PREFIX_DIFF.with(Cell::get)
}

/// Returns `true` when `RELOAD DICTIONARY` / `SYSTEM RELOAD DICTIONARY` on a missing table source
/// must preserve level-1 legacy timestamp-bump behavior.
#[inline]
pub(crate) fn legacy_dict_missing_source_reload_active() -> bool {
    replicated_apply_below(LEVEL_DICT_MISSING_SOURCE_RELOAD)
}

/// Returns `true` when `attribute_catalog` must use level-1 legacy behavior (shredded-only SA02
/// reads without tail scanning, first-seen type retention, no unscoped LWW resolution, and legacy
/// NULL/NaN/segment_count behavior) on this thread or on a scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_attribute_catalog_active() -> bool {
    replicated_apply_below(LEVEL_ATTRIBUTE_CATALOG_LWW_AND_TAIL)
        || WORKER_LEGACY_ATTRIBUTE_CATALOG.with(Cell::get)
}

/// Returns `true` when `ALTER TABLE spans CLEAR COLUMN` epoch masking, `__trajectdb_write_epoch`
/// stamping/stripping, and compact span-join extension resolution must use level-1 legacy rules
/// on this thread or on a scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_spans_clear_epoch_active() -> bool {
    replicated_apply_below(LEVEL_SPANS_CLEAR_COLUMN_WRITE_EPOCH)
        || WORKER_LEGACY_SPANS_CLEAR_EPOCH.with(Cell::get)
}

/// Returns `true` when `SEARCH_TEXT` on offloaded chat messages must use the level-1 stored-JSON
/// byte scan (inside a Multi-Raft apply entry below [`LEVEL_SEARCH_TEXT_VALUE_SCAN`], or on a
/// scoped pool worker executing on its behalf). Direct statements, standalone schema migrations,
/// and Multi-Raft apply at or above [`LEVEL_SEARCH_TEXT_VALUE_SCAN`] match message field values
/// only.
#[inline]
pub(crate) fn legacy_search_text_byte_scan_active() -> bool {
    !apply_semantics_at_least(LEVEL_SEARCH_TEXT_VALUE_SCAN)
        || WORKER_LEGACY_SEARCH_TEXT_BYTE_SCAN.with(Cell::get)
}

#[cfg(test)]
pub(crate) fn with_legacy_search_text_byte_scan<R>(legacy: bool, f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            WORKER_LEGACY_SEARCH_TEXT_BYTE_SCAN.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(WORKER_LEGACY_SEARCH_TEXT_BYTE_SCAN.with(|c| c.replace(legacy)));
    f()
}

/// Returns `true` when `__trajectdb_wan_tenant` (`ATTR_WAN_TENANT_PROVENANCE`) must remain
/// unreserved for level-1 apply parity on this thread or on a scoped worker / group-commit
/// fallback executing on its behalf. Uses an explicit `Option<bool>` override inside
/// [`with_apply_context`] so coalesced group-commit batches apply each request's own captured
/// level accurately in both directions (direct leader committing a level-1 follower, and level-1
/// leader committing a direct/level-2 follower).
#[inline]
pub(crate) fn legacy_wan_tenant_provenance_active() -> bool {
    WORKER_LEGACY_WAN_TENANT_PROVENANCE
        .with(Cell::get)
        .unwrap_or_else(|| replicated_apply_below(LEVEL_WAN_TENANT_PROVENANCE))
}

/// Returns `true` when `DateTime64` timestamp conversions must use level-1 saturating arithmetic
/// on this thread or on a scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_strict_datetime64_range_active() -> bool {
    replicated_apply_below(LEVEL_STRICT_DATETIME64_RANGE)
        || WORKER_LEGACY_STRICT_DATETIME64_RANGE.with(Cell::get)
}

/// Returns `true` when PG array casts, quantified comparisons, virtual PG catalogs, and new
/// compatibility scalar functions must keep level-1 behavior on this thread or on a scoped worker
/// executing on its behalf.
#[inline]
pub(crate) fn legacy_pg_array_cast_and_quantified_active() -> bool {
    replicated_apply_below(LEVEL_PG_ARRAY_CAST_AND_QUANTIFIED)
        || WORKER_LEGACY_PG_ARRAY_CAST_AND_QUANTIFIED.with(Cell::get)
}

/// Returns `true` when JSON/SQL `UInt64` literal parsing must use level-1 legacy rules on this
/// thread or on a scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_uint64_literals_and_json_active() -> bool {
    replicated_apply_below(LEVEL_UINT64_LITERALS_AND_JSON)
        || WORKER_LEGACY_UINT64_LITERALS_AND_JSON.with(Cell::get)
}

/// Returns `true` when `CAST` target-type widening (`pg_catalog.<type>`, `oid`/`name`/`reg*`)
/// must keep level-1 legacy rules on this thread or on a scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_cast_target_widening_active() -> bool {
    replicated_apply_below(LEVEL_CAST_TARGET_WIDENING)
        || WORKER_LEGACY_CAST_TARGET_WIDENING.with(Cell::get)
}

/// Returns `true` when relational/custom-table coercion (including non-finite float string
/// parsing and exact high-precision Decimal coercion) must use level-1 legacy behavior on this
/// thread, on a scoped worker executing on its behalf, or during a level-1 snapshot/state export.
#[inline]
pub(crate) fn legacy_relational_type_coercion_active() -> bool {
    replicated_apply_below(LEVEL_RELATIONAL_TYPE_COERCION)
        || WORKER_LEGACY_RELATIONAL_TYPE_COERCION.with(Cell::get)
}

/// Returns `true` when incremental materialized view custom-row `Map` subscript access must use
/// v1.13.2 (level 1/2) behaviour on this thread or on a scoped worker executing on its behalf.
/// Standalone statements (including single-server migrations outside Multi-Raft) always use level 3.
#[inline]
pub(crate) fn legacy_mv_map_custom_row_access_active() -> bool {
    !apply_semantics_at_least(LEVEL_MV_MAP_CUSTOM_ROW_ACCESS)
        || WORKER_LEGACY_MV_MAP_CUSTOM_ROW_ACCESS.with(Cell::get)
}

/// Returns `true` when custom-table Top-K ordering must keep v1.13.2 (level 1/2) wide-integer
/// keying on this thread or on a scoped worker executing on its behalf.
/// Standalone statements (including single-server migrations outside Multi-Raft) always use level 3.
#[inline]
pub(crate) fn legacy_wide_int_topk_active() -> bool {
    !apply_semantics_at_least(LEVEL_WIDE_INT_TOPK) || WORKER_LEGACY_WIDE_INT_TOPK.with(Cell::get)
}

/// Returns `true` when derived-subquery merging must keep v1.13.2 (level 1/2) behaviour for
/// outer JSON path / dotted references on this thread or on a scoped worker executing on its
/// behalf.
/// Standalone statements (including single-server migrations outside Multi-Raft) always use level 3.
#[inline]
pub(crate) fn legacy_derived_json_no_merge_active() -> bool {
    !apply_semantics_at_least(LEVEL_DERIVED_JSON_NO_MERGE)
        || WORKER_LEGACY_DERIVED_JSON_NO_MERGE.with(Cell::get)
}

/// Returns `true` when custom-table extra-column predicate pushdown must keep v1.13.2 (level 1/2)
/// behaviour for `SELECT` projection aliases on this thread or on a scoped worker executing on its
/// behalf.
/// Standalone statements (including single-server migrations outside Multi-Raft) always use level 3.
#[inline]
pub(crate) fn legacy_select_alias_pred_pushdown_active() -> bool {
    !apply_semantics_at_least(LEVEL_SELECT_ALIAS_PRED_PUSHDOWN)
        || WORKER_LEGACY_SELECT_ALIAS_PRED_PUSHDOWN.with(Cell::get)
}

/// Returns `true` when `expr_to_sql` must keep v1.13.2 (level 1/2) `=` rendering for `LIKE`/regex
/// operators on this thread or on a scoped worker executing on its behalf.
/// Standalone statements (including single-server migrations outside Multi-Raft) always use level 3.
#[inline]
pub(crate) fn legacy_expr_to_sql_like_regex_active() -> bool {
    !apply_semantics_at_least(LEVEL_EXPR_TO_SQL_LIKE_REGEX)
        || WORKER_LEGACY_EXPR_TO_SQL_LIKE_REGEX.with(Cell::get)
}

/// Returns `true` when compaction edge / trace-head recording must keep the v1.13.2 (level 1/2)
/// 65,536-byte identifier cap instead of the level-3 512-byte cap during Multi-Raft apply.
#[inline]
pub(crate) fn legacy_compaction_id_cap_active() -> bool {
    !apply_semantics_at_least(LEVEL_COMPACTION_ID_CAP_512)
}

/// Returns `true` when `TUPLEELEMENT(Object, Int)` must keep pre-level-3 behavior (returning
/// `default_v` instead of looking up `_N`) on this thread or on a scoped worker executing on its
/// behalf.
/// Standalone statements (including single-server migrations outside Multi-Raft) always use level 3.
#[inline]
pub(crate) fn legacy_tuple_element_object_active() -> bool {
    !apply_semantics_at_least(LEVEL_TUPLE_ELEMENT_STRUCT_OBJECT)
        || WORKER_LEGACY_TUPLE_ELEMENT_OBJECT.with(Cell::get)
}

/// Returns `true` when external Parquet/Iceberg lake readers and external table URI validation
/// must keep pre-level-3 (`v1.13.2`) behavior on this thread or on a scoped worker executing on
/// its behalf.
#[inline]
pub(crate) fn legacy_lake_reader_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_LAKE_READER_V3)
        || WORKER_LEGACY_LAKE_READER.with(Cell::get)
}

/// Returns `true` when the custom-table `LEFT JOIN` `COUNT(right.col)` fast path must preserve
/// pre-level-3 nullability detection on this thread or on a scoped worker executing on its behalf.
///
/// Returns `false` for direct statements, standalone single-node migrations outside Multi-Raft,
/// and Multi-Raft entries at or above [`LEVEL_LEFT_JOIN_LC_NULLABLE_COUNT`].
#[inline]
pub(crate) fn legacy_left_join_lc_nullable_count_active() -> bool {
    !apply_semantics_at_least(LEVEL_LEFT_JOIN_LC_NULLABLE_COUNT)
        || WORKER_LEGACY_LEFT_JOIN_LC_NULLABLE_COUNT.with(Cell::get)
}

/// Returns `true` when Iceberg metadata discovery and parsing must keep pre-level-3 behavior
/// (no gzip decoding or `vN.gz` probing) on this thread or on a scoped worker executing on its
/// behalf. Uses `apply_semantics_at_least` so direct queries and single-node migrations always
/// decode gzip metadata cleanly.
#[inline]
pub(crate) fn legacy_iceberg_gzip_metadata_active() -> bool {
    !apply_semantics_at_least(LEVEL_ICEBERG_GZIP_METADATA)
        || WORKER_LEGACY_ICEBERG_GZIP_METADATA.with(Cell::get)
}

/// Returns `true` when `ANALYZE TABLE` (and policy-bound admin `table_stats` checks) must keep
/// pre-level-3 (`v1.13.2`) behavior on this thread or on a scoped worker executing on its behalf.
/// Standalone direct statements and standalone migrations (`scoped_apply_level().is_none()`)
/// always use level-3 scoped behavior.
#[inline]
pub(crate) fn legacy_analyze_table_scoped_role_active() -> bool {
    !apply_semantics_at_least(LEVEL_ANALYZE_TABLE_SCOPED_ROLE)
        || WORKER_LEGACY_ANALYZE_TABLE_SCOPED_ROLE.with(Cell::get)
}

/// Returns `true` when voice telemetry serialization, parsing, latency normalization, and SQL
/// table projection must keep exact pre-level-3 (`v1.13.2`) defaults on this thread or on a
/// scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_voice_telemetry_defaults_active() -> bool {
    !apply_semantics_at_least(LEVEL_VOICE_TELEMETRY_NULLS)
        || WORKER_LEGACY_VOICE_TELEMETRY_NULLS.with(Cell::get)
}

/// Returns `true` when vector ranking queries must keep pre-level-3 (`v1.13.2`) silent-mismatch
/// behavior on this thread or on a scoped worker executing on its behalf.
#[inline]
pub(crate) fn legacy_vector_width_mismatch_active() -> bool {
    !apply_semantics_at_least(LEVEL_VECTOR_WIDTH_MISMATCH_ERROR)
        || WORKER_LEGACY_VECTOR_WIDTH_MISMATCH.with(Cell::get)
}

/// Returns `true` when `DELETE USER`, `PURGE TRACE`, and `DELETE /api/v1/traces/{id}` must keep
/// pre-level-3 (`v1.13.2`) behavior without touching branch overlays on this thread or on a scoped
/// worker executing on its behalf.
///
/// Uses [`apply_semantics_at_least`] rather than [`replicated_apply_below`] so standalone
/// migrations (which run outside any Multi-Raft [`ApplyLevelScope`]) execute at level 3.
#[inline]
pub(crate) fn legacy_gdpr_branch_overlay_erasure_active() -> bool {
    !apply_semantics_at_least(LEVEL_GDPR_BRANCH_OVERLAY_ERASURE)
        || WORKER_LEGACY_GDPR_BRANCH_OVERLAY_ERASURE.with(Cell::get)
}

/// Returns `true` when `DELETE USER` must preserve `v1.13.2` media payload and media ACL matching
/// (`user_id == id` only, without erasing bytes or ACL entries for trace-linked media rows whose
/// `user_id` is empty). Direct single-node statements and Multi-Raft entries at or above
/// [`LEVEL_GDPR_TRACE_LINKED_MEDIA_BYTE_ERASURE`] pass `planned_media_keys` to erase unattributed
/// trace-linked media bytes and ACLs; migrations on a single server keep `v1.13.2` live behaviour
/// because `include_trace_linked` stays off.
#[inline]
pub(crate) fn legacy_gdpr_trace_linked_media_byte_erasure_active() -> bool {
    !apply_semantics_at_least(LEVEL_GDPR_TRACE_LINKED_MEDIA_BYTE_ERASURE)
}

/// Returns `true` when existing voice session authorization must check only the first live match
/// in LSM key order (`v1.13.2` parity below [`LEVEL_VOICE_SESSION_ALL_MATCH_AUTH`]). Uses
/// `!apply_semantics_at_least_forwarded` so direct queries and standalone migrations run at level 3
/// while Multi-Raft entries stamped at levels 1 and 2 keep `v1.13.2` semantics across worker pools.
#[inline]
pub(crate) fn legacy_voice_session_all_match_auth_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_VOICE_SESSION_ALL_MATCH_AUTH)
        || WORKER_LEGACY_VOICE_SESSION_ALL_MATCH_AUTH.with(Cell::get)
}

/// Returns `true` when `fold_constant_expr` must preserve pre-level-3 `true AND <literal>` /
/// `false OR <literal>` folding for numeric and string literals (Multi-Raft levels 1 and 2 only,
/// forwarded to worker threads; direct queries and standalone migrations run at level 3).
#[inline]
pub(crate) fn legacy_bool_identity_literal_fold_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_BOOL_IDENTITY_LITERAL_FOLD)
        || WORKER_LEGACY_BOOL_IDENTITY_LITERAL_FOLD.with(Cell::get)
}

/// Returns `true` when temporal SQL functions must preserve pre-level-3 handling of non-UTC
/// timezone arguments (Multi-Raft levels 1 and 2 only, forwarded to both `morsel::run_scoped*` and
/// `ScopedWorkerPool` workers; direct queries and standalone migrations run at level 3).
#[inline]
pub(crate) fn legacy_strict_temporal_timezone_arg_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_STRICT_TEMPORAL_TIMEZONE_ARG)
        || WORKER_LEGACY_STRICT_TEMPORAL_TIMEZONE_ARG.with(Cell::get)
}

/// Returns `true` when `json_truthy` and `expr_val_truthy` must keep pre-level-3 `UInt64` and
/// wide-integer truthiness semantics (Multi-Raft levels 1 and 2 only, forwarded to worker threads;
/// direct queries and standalone migrations run at level 3).
#[inline]
pub(crate) fn legacy_uint64_truthiness_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_UINT64_TRUTHINESS)
        || WORKER_LEGACY_UINT64_TRUTHINESS.with(Cell::get)
}

/// Returns `true` when `CtBlockView::parse_cached` must keep pre-level-3 columnar views for
/// string-encoded `Decimal` blocks instead of falling back to the row path (Multi-Raft levels 1
/// and 2 only, forwarded to worker threads; direct queries and standalone migrations run at
/// level 3).
#[inline]
pub(crate) fn legacy_decimal_string_row_fallback_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_DECIMAL_STRING_ROW_FALLBACK)
        || WORKER_LEGACY_DECIMAL_STRING_ROW_FALLBACK.with(Cell::get)
}

/// Returns `true` when `MIN`/`MAX`/`argMin`/`argMax` accumulators must keep v1.13.2 (level 1/2)
/// `NaN` propagation behavior on this thread or on a scoped worker executing on its behalf.
/// Standalone statements (including single-server migrations outside Multi-Raft) always use level 3.
#[inline]
pub(crate) fn legacy_minmax_skip_nan_active() -> bool {
    !apply_semantics_at_least(LEVEL_MINMAX_SKIP_NAN)
        || WORKER_LEGACY_MINMAX_SKIP_NAN.with(Cell::get)
}

/// Returns `true` when bounded span `ORDER BY ... LIMIT` scans must preserve pre-level-3
/// raw-column keying on this thread or on a scoped pool worker executing on its behalf.
///
/// Returns `false` for direct statements, standalone single-node migrations outside Multi-Raft,
/// and Multi-Raft entries at or above [`LEVEL_SPAN_PATH_TOP_N`].
#[inline]
pub(crate) fn legacy_span_path_top_n_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_SPAN_PATH_TOP_N)
}

/// Returns `true` when dotted span attribute names (`attributes.<key>`, `attrs_string.<key>`,
/// `attrs_number.<key>`, `attrs_bool.<key>`, and qualified `<table>.attributes.<key>`) and
/// HTTP-ingested `attrs_string` extension pruning must preserve pre-level-3 (`v1.13.2`)
/// planner hint, flushed-segment prefilter, materialized view auto-rewrite, prefix-priority
/// dotted attribute extraction, whole-row / `JOIN` evaluation / comparison / sorting / aggregation / span
/// `DELETE` / `ALTER TABLE ... DELETE WHERE`, and extension pruning behaviour on this thread or
/// on a scoped worker executing on its behalf.
///
/// Returns `false` for direct statements, standalone single-node migrations outside Multi-Raft,
/// and Multi-Raft entries at or above [`LEVEL_DOTTED_ATTR_ROW_PATH`].
#[inline]
pub(crate) fn legacy_dotted_attr_row_path_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_DOTTED_ATTR_ROW_PATH)
        || WORKER_LEGACY_DOTTED_ATTR_ROW_PATH.with(Cell::get)
}

/// Returns `true` when `ORDER BY` and `LIMIT BY` projection matching resolves wildcard-preceded
/// `SELECT` items by projected row width on this thread or on a scoped pool worker executing on
/// its behalf.
///
/// Returns `true` for direct statements, standalone single-node migrations outside Multi-Raft,
/// and Multi-Raft entries at or above [`LEVEL_ORDER_BY_WILDCARD_POSITION`].
#[inline]
pub(crate) fn order_by_wildcard_position_active() -> bool {
    apply_semantics_at_least_forwarded(LEVEL_ORDER_BY_WILDCARD_POSITION)
}

/// Returns `true` when span fallback pre-filtering must keep pre-level-3 (`v1.13.2`) evaluation
/// order on this thread or on a scoped worker executing on its behalf.
///
/// Returns `false` for direct statements, standalone single-node migrations outside Multi-Raft,
/// and Multi-Raft entries at or above [`LEVEL_SPAN_POLICY_BEFORE_PREFILTER`].
#[inline]
pub(crate) fn legacy_span_policy_before_prefilter_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_SPAN_POLICY_BEFORE_PREFILTER)
        || WORKER_LEGACY_SPAN_POLICY_BEFORE_PREFILTER.with(Cell::get)
}

/// Returns `true` when row-level security policies must evaluate against `FROM` column aliases
/// in the v1.13.2 order on this thread or on a scoped worker executing on its behalf.
///
/// Returns `false` for direct queries, standalone single-node migrations outside Multi-Raft,
/// and Multi-Raft entries at or above [`LEVEL_RLS_BEFORE_COLUMN_ALIASES`].
#[inline]
pub(crate) fn legacy_rls_on_column_aliases_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_RLS_BEFORE_COLUMN_ALIASES)
        || WORKER_LEGACY_RLS_ON_COLUMN_ALIASES.with(Cell::get)
}

#[inline]
pub(crate) fn legacy_otlp_openllmetry_cache_aliases_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_OTLP_OPENLLMETRY_CACHE_ALIASES)
        || WORKER_LEGACY_OTLP_OPENLLMETRY_CACHE_ALIASES.with(Cell::get)
}

#[inline]
pub(crate) fn legacy_optional_sensor_frame_pose_hz_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_OPTIONAL_SENSOR_FRAME_POSE_HZ)
        || WORKER_LEGACY_OPTIONAL_SENSOR_FRAME_POSE_HZ.with(Cell::get)
}

/// Returns `true` when SQL `ORDER BY` / `GROUP BY` ordinal, derived-table alias rewriting, and
/// in-memory computed group-key lookup must preserve `v1.13.2` (level 1/2) behavior inside a
/// Multi-Raft apply entry below [`LEVEL_SQL_ORDINAL_AND_ALIAS_RULES`] or on a scoped worker
/// executing on its behalf. Direct statements, standalone migrations, and Multi-Raft apply at or
/// above level 3 return `false`.
#[inline]
pub(crate) fn legacy_sql_ordinal_and_alias_rules_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_SQL_ORDINAL_AND_ALIAS_RULES)
        || WORKER_LEGACY_SQL_ORDINAL_AND_ALIAS_RULES.with(Cell::get)
}

/// Returns `true` when chat-input parsing (`ToolCall::from_json`, `ChatMessage` part-call
/// deduplication, `Span::from_json_inner` large-input raw retention / null attribute replacement)
/// and JSON-escape PII redaction boundaries must keep v1.13.2 (level 1/2) behaviour: inside a
/// Multi-Raft entry below [`LEVEL_OPENAI_CHAT_INPUT`], on a scoped worker running on behalf of
/// such a caller, or inside an explicit [`with_legacy_chat_input`] scope (used by the level-1
/// equal-version gate and leader-side rewrites below level 3).
///
/// Returns `false` for direct statements, standalone single-node migrations outside Multi-Raft,
/// and Multi-Raft entries at or above [`LEVEL_OPENAI_CHAT_INPUT`].
#[inline]
pub(crate) fn legacy_chat_input_active() -> bool {
    !apply_semantics_at_least_forwarded(LEVEL_OPENAI_CHAT_INPUT)
        || LEGACY_CHAT_INPUT.with(Cell::get)
}

/// Run `f` with this thread's [`legacy_chat_input_active`] override flag set to `legacy`,
/// restoring the previous value afterwards (also on unwind). Does not change `CURRENT_APPLY_LEVEL`
/// or any unrelated apply-level gate.
pub(crate) fn with_legacy_chat_input<R>(legacy: bool, f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            LEGACY_CHAT_INPUT.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(LEGACY_CHAT_INPUT.with(|c| c.replace(legacy)));
    f()
}

/// Run `f` with this thread's [`legacy_dotted_attr_row_path_active`] worker flag set to
/// `legacy`, restoring the previous value afterwards (also on unwind).
pub(crate) fn with_worker_legacy_dotted_attr_row_path<R>(
    legacy: bool,
    f: impl FnOnce() -> R,
) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            WORKER_LEGACY_DOTTED_ATTR_ROW_PATH.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(WORKER_LEGACY_DOTTED_ATTR_ROW_PATH.with(|c| c.replace(legacy)));
    f()
}

/// Run `f` with this thread's [`legacy_relational_type_coercion_active`] worker flag set to
/// `legacy`, restoring the previous value afterwards (also on unwind).
pub(crate) fn with_worker_legacy_relational_type_coercion<R>(
    legacy: bool,
    f: impl FnOnce() -> R,
) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            WORKER_LEGACY_RELATIONAL_TYPE_COERCION.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(WORKER_LEGACY_RELATIONAL_TYPE_COERCION.with(|c| c.replace(legacy)));
    f()
}

/// Returns `true` when `*Merge` combinator state-kind validation must be skipped for pre-level-3
/// replicated SQL DML parity on this thread or on a scoped worker executing on its behalf.
/// Direct queries, coordinator merges, and level-3+ replicated apply always return `false`.
#[inline]
pub(crate) fn legacy_merge_combinator_check_active() -> bool {
    replicated_apply_below(LEVEL_MERGE_COMBINATOR_CHECK)
        || WORKER_LEGACY_MERGE_COMBINATOR_CHECK.with(Cell::get)
}

/// Returns `true` when level-3 pre-projection `LIMIT`/`OFFSET` slicing, schema-qualified
/// `db.table.col` prefix resolution (including table- and database-qualified column prefixes in
/// `DELETE FROM`, `UPDATE`, and `ALTER TABLE ... DELETE WHERE` / `UPDATE` expressions), and
/// single-table
/// case-variant pruning/top-k guards must keep pre-level-3 replicated SQL DML parity on this
/// thread or on a scoped worker executing on its behalf. Direct queries, standalone migrations
/// (without a lower apply-level scope), and level-3+ replicated apply always return `false`.
#[inline]
pub(crate) fn legacy_pre_projection_limit_active() -> bool {
    !apply_semantics_at_least(LEVEL_PRE_PROJECTION_LIMIT)
        || WORKER_LEGACY_PRE_PROJECTION_LIMIT.with(Cell::get)
}

/// Run `f` with this thread's [`legacy_strict_temporal_timezone_arg_active`] flag set to
/// `legacy`, restoring the previous value afterwards (also on unwind).
pub(crate) fn with_worker_legacy_strict_temporal_timezone_arg<R>(
    legacy: bool,
    f: impl FnOnce() -> R,
) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            WORKER_LEGACY_STRICT_TEMPORAL_TIMEZONE_ARG.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(
        WORKER_LEGACY_STRICT_TEMPORAL_TIMEZONE_ARG.with(|c| c.replace(legacy)),
    );
    f()
}

/// Capture only the dedicated worker-forwarded flags (never `CURRENT_APPLY_LEVEL` or generic
/// replicated-apply state) so unrelated worker-side gates remain unchanged at level 1.
#[inline]
pub(crate) fn capture_apply_context() -> ApplyContextSnapshot {
    ApplyContextSnapshot {
        legacy_order_by_window: legacy_order_by_window_active(),
        legacy_tuple_in: legacy_tuple_in_active(),
        legacy_double_precision_json_coerce: legacy_double_precision_json_coerce_active(),
        hastoken_legacy: hastoken_legacy_for_current_thread(),
        legacy_quoted_tuple_fields: legacy_quoted_tuple_fields_active(),
        legacy_ieee_nan_comparisons: legacy_ieee_nan_comparisons_active(),
        legacy_numeric_only_rollup_scores: legacy_numeric_only_rollup_scores_active(),
        legacy_exact_rollup_distinct_counts: legacy_exact_rollup_distinct_counts_active(),
        legacy_merkle_step_prefix_diff: legacy_merkle_step_prefix_diff_active(),
        legacy_attribute_catalog: legacy_attribute_catalog_active(),
        legacy_spans_clear_epoch: legacy_spans_clear_epoch_active(),
        legacy_search_text_byte_scan: legacy_search_text_byte_scan_active(),
        legacy_wan_tenant_provenance: legacy_wan_tenant_provenance_active(),
        legacy_strict_datetime64_range: legacy_strict_datetime64_range_active(),
        legacy_pg_array_cast_and_quantified: legacy_pg_array_cast_and_quantified_active(),
        legacy_uint64_literals_and_json: legacy_uint64_literals_and_json_active(),
        legacy_cast_target_widening: legacy_cast_target_widening_active(),
        legacy_relational_type_coercion: legacy_relational_type_coercion_active(),
        legacy_mv_map_custom_row_access: legacy_mv_map_custom_row_access_active(),
        legacy_wide_int_topk: legacy_wide_int_topk_active(),
        legacy_derived_json_no_merge: legacy_derived_json_no_merge_active(),
        legacy_select_alias_pred_pushdown: legacy_select_alias_pred_pushdown_active(),
        legacy_expr_to_sql_like_regex: legacy_expr_to_sql_like_regex_active(),
        legacy_tuple_element_object: legacy_tuple_element_object_active(),
        legacy_lake_reader: legacy_lake_reader_active(),
        legacy_left_join_lc_nullable_count: legacy_left_join_lc_nullable_count_active(),
        legacy_iceberg_gzip_metadata: legacy_iceberg_gzip_metadata_active(),
        legacy_analyze_table_scoped_role: legacy_analyze_table_scoped_role_active(),
        legacy_voice_telemetry_defaults: legacy_voice_telemetry_defaults_active(),
        legacy_vector_width_mismatch: legacy_vector_width_mismatch_active(),
        legacy_gdpr_branch_overlay_erasure: legacy_gdpr_branch_overlay_erasure_active(),
        legacy_voice_session_all_match_auth: legacy_voice_session_all_match_auth_active(),
        legacy_bool_identity_literal_fold: legacy_bool_identity_literal_fold_active(),
        legacy_strict_temporal_timezone_arg: legacy_strict_temporal_timezone_arg_active(),
        legacy_uint64_truthiness: legacy_uint64_truthiness_active(),
        legacy_decimal_string_row_fallback: legacy_decimal_string_row_fallback_active(),
        legacy_minmax_skip_nan: legacy_minmax_skip_nan_active(),
        legacy_span_policy_before_prefilter: legacy_span_policy_before_prefilter_active(),
        legacy_rls_on_column_aliases: legacy_rls_on_column_aliases_active(),
        legacy_otlp_openllmetry_cache_aliases: legacy_otlp_openllmetry_cache_aliases_active(),
        legacy_optional_sensor_frame_pose_hz: legacy_optional_sensor_frame_pose_hz_active(),
        legacy_merge_combinator_check: legacy_merge_combinator_check_active(),
        legacy_pre_projection_limit: legacy_pre_projection_limit_active(),
        legacy_iceberg_monotonic_timestamps: legacy_iceberg_monotonic_timestamps_active(),
        legacy_sql_ordinal_and_alias_rules: legacy_sql_ordinal_and_alias_rules_active(),
        legacy_dotted_attr_row_path: legacy_dotted_attr_row_path_active(),
        legacy_chat_input: legacy_chat_input_active(),
    }
}

/// Run `f` with this thread's dedicated worker flags set to `ctx`, restoring the previous values
/// afterwards (also on unwind).
pub(crate) fn with_apply_context<R>(ctx: ApplyContextSnapshot, f: impl FnOnce() -> R) -> R {
    struct Restore {
        prev_window: bool,
        prev_tuple_in: bool,
        prev_dp_json: bool,
        prev_hastoken: bool,
        prev_quoted_tuple_fields: bool,
        prev_ieee_nan: bool,
        prev_rollup_scores: bool,
        prev_rollup_distinct: bool,
        prev_merkle_step_prefix: bool,
        prev_attribute_catalog: bool,
        prev_spans_clear_epoch: bool,
        prev_search_text_byte_scan: bool,
        prev_wan_tenant_provenance: Option<bool>,
        prev_strict_dt64: bool,
        prev_pg_array: bool,
        prev_uint64_literals_and_json: bool,
        prev_cast_target_widening: bool,
        prev_rel_coerce: bool,
        prev_mv_map_custom_row_access: bool,
        prev_wide_int_topk: bool,
        prev_derived_json_no_merge: bool,
        prev_select_alias_pred_pushdown: bool,
        prev_expr_to_sql_like_regex: bool,
        prev_tuple_elem_obj: bool,
        prev_lake_reader: bool,
        prev_left_join_lc_nullable: bool,
        prev_iceberg_gzip: bool,
        prev_analyze_table_scoped_role: bool,
        prev_voice_defaults: bool,
        prev_vector_width: bool,
        prev_gdpr_branch_overlay_erasure: bool,
        prev_voice_session_all_match: bool,
        prev_bool_identity_fold: bool,
        prev_strict_temporal_tz: bool,
        prev_uint64_truthiness: bool,
        prev_decimal_string_fallback: bool,
        prev_minmax_skip_nan: bool,
        prev_span_policy_before_prefilter: bool,
        prev_rls_on_column_aliases: bool,
        prev_otlp_cache_aliases: bool,
        prev_optional_sensor_frame_pose_hz: bool,
        prev_merge_combinator: bool,
        prev_pre_proj_limit: bool,
        prev_iceberg_ts: bool,
        prev_sql_ordinal_alias: bool,
        prev_dotted_attr_row_path: bool,
        prev_chat_input: bool,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            WORKER_LEGACY_ORDER_BY_WINDOW.with(|c| c.set(self.prev_window));
            WORKER_LEGACY_TUPLE_IN.with(|c| c.set(self.prev_tuple_in));
            WORKER_LEGACY_DOUBLE_PRECISION_JSON_COERCE.with(|c| c.set(self.prev_dp_json));
            INHERITED_HASTOKEN_LEGACY.with(|c| c.set(self.prev_hastoken));
            WORKER_LEGACY_QUOTED_TUPLE_FIELDS.with(|c| c.set(self.prev_quoted_tuple_fields));
            WORKER_LEGACY_IEEE_NAN_COMPARISONS.with(|c| c.set(self.prev_ieee_nan));
            WORKER_LEGACY_NUMERIC_ONLY_ROLLUP_SCORES.with(|c| c.set(self.prev_rollup_scores));
            WORKER_LEGACY_EXACT_ROLLUP_DISTINCT_COUNTS
                .with(|c| c.set(self.prev_rollup_distinct));
            WORKER_LEGACY_MERKLE_STEP_PREFIX_DIFF.with(|c| c.set(self.prev_merkle_step_prefix));
            WORKER_LEGACY_ATTRIBUTE_CATALOG.with(|c| c.set(self.prev_attribute_catalog));
            WORKER_LEGACY_SPANS_CLEAR_EPOCH.with(|c| c.set(self.prev_spans_clear_epoch));
            WORKER_LEGACY_SEARCH_TEXT_BYTE_SCAN
                .with(|c| c.set(self.prev_search_text_byte_scan));
            WORKER_LEGACY_WAN_TENANT_PROVENANCE.with(|c| c.set(self.prev_wan_tenant_provenance));
            WORKER_LEGACY_STRICT_DATETIME64_RANGE.with(|c| c.set(self.prev_strict_dt64));
            WORKER_LEGACY_PG_ARRAY_CAST_AND_QUANTIFIED.with(|c| c.set(self.prev_pg_array));
            WORKER_LEGACY_UINT64_LITERALS_AND_JSON
                .with(|c| c.set(self.prev_uint64_literals_and_json));
            WORKER_LEGACY_CAST_TARGET_WIDENING.with(|c| c.set(self.prev_cast_target_widening));
            WORKER_LEGACY_RELATIONAL_TYPE_COERCION.with(|c| c.set(self.prev_rel_coerce));
            WORKER_LEGACY_MV_MAP_CUSTOM_ROW_ACCESS
                .with(|c| c.set(self.prev_mv_map_custom_row_access));
            WORKER_LEGACY_WIDE_INT_TOPK.with(|c| c.set(self.prev_wide_int_topk));
            WORKER_LEGACY_DERIVED_JSON_NO_MERGE.with(|c| c.set(self.prev_derived_json_no_merge));
            WORKER_LEGACY_SELECT_ALIAS_PRED_PUSHDOWN
                .with(|c| c.set(self.prev_select_alias_pred_pushdown));
            WORKER_LEGACY_EXPR_TO_SQL_LIKE_REGEX.with(|c| c.set(self.prev_expr_to_sql_like_regex));
            WORKER_LEGACY_TUPLE_ELEMENT_OBJECT.with(|c| c.set(self.prev_tuple_elem_obj));
            WORKER_LEGACY_LAKE_READER.with(|c| c.set(self.prev_lake_reader));
            WORKER_LEGACY_LEFT_JOIN_LC_NULLABLE_COUNT.with(|c| c.set(self.prev_left_join_lc_nullable));
            WORKER_LEGACY_ICEBERG_GZIP_METADATA.with(|c| c.set(self.prev_iceberg_gzip));
            WORKER_LEGACY_ANALYZE_TABLE_SCOPED_ROLE
                .with(|c| c.set(self.prev_analyze_table_scoped_role));
            WORKER_LEGACY_VOICE_TELEMETRY_NULLS.with(|c| c.set(self.prev_voice_defaults));
            WORKER_LEGACY_VECTOR_WIDTH_MISMATCH.with(|c| c.set(self.prev_vector_width));
            WORKER_LEGACY_GDPR_BRANCH_OVERLAY_ERASURE
                .with(|c| c.set(self.prev_gdpr_branch_overlay_erasure));
            WORKER_LEGACY_VOICE_SESSION_ALL_MATCH_AUTH
                .with(|c| c.set(self.prev_voice_session_all_match));
            WORKER_LEGACY_BOOL_IDENTITY_LITERAL_FOLD
                .with(|c| c.set(self.prev_bool_identity_fold));
            WORKER_LEGACY_STRICT_TEMPORAL_TIMEZONE_ARG
                .with(|c| c.set(self.prev_strict_temporal_tz));
            WORKER_LEGACY_UINT64_TRUTHINESS.with(|c| c.set(self.prev_uint64_truthiness));
            WORKER_LEGACY_DECIMAL_STRING_ROW_FALLBACK
                .with(|c| c.set(self.prev_decimal_string_fallback));
            WORKER_LEGACY_MINMAX_SKIP_NAN.with(|c| c.set(self.prev_minmax_skip_nan));
            WORKER_LEGACY_SPAN_POLICY_BEFORE_PREFILTER
                .with(|c| c.set(self.prev_span_policy_before_prefilter));
            WORKER_LEGACY_RLS_ON_COLUMN_ALIASES.with(|c| c.set(self.prev_rls_on_column_aliases));
            WORKER_LEGACY_OTLP_OPENLLMETRY_CACHE_ALIASES
                .with(|c| c.set(self.prev_otlp_cache_aliases));
            WORKER_LEGACY_OPTIONAL_SENSOR_FRAME_POSE_HZ
                .with(|c| c.set(self.prev_optional_sensor_frame_pose_hz));
            WORKER_LEGACY_MERGE_COMBINATOR_CHECK.with(|c| c.set(self.prev_merge_combinator));
            WORKER_LEGACY_PRE_PROJECTION_LIMIT.with(|c| c.set(self.prev_pre_proj_limit));
            WORKER_LEGACY_ICEBERG_MONOTONIC_TIMESTAMPS.with(|c| c.set(self.prev_iceberg_ts));
            WORKER_LEGACY_SQL_ORDINAL_AND_ALIAS_RULES
                .with(|c| c.set(self.prev_sql_ordinal_alias));
            WORKER_LEGACY_DOTTED_ATTR_ROW_PATH.with(|c| c.set(self.prev_dotted_attr_row_path));
            LEGACY_CHAT_INPUT.with(|c| c.set(self.prev_chat_input));
        }
    }
    let _restore = Restore {
        prev_window: WORKER_LEGACY_ORDER_BY_WINDOW.with(|c| c.replace(ctx.legacy_order_by_window)),
        prev_tuple_in: WORKER_LEGACY_TUPLE_IN.with(|c| c.replace(ctx.legacy_tuple_in)),
        prev_dp_json: WORKER_LEGACY_DOUBLE_PRECISION_JSON_COERCE
            .with(|c| c.replace(ctx.legacy_double_precision_json_coerce)),
        prev_hastoken: INHERITED_HASTOKEN_LEGACY.with(|c| c.replace(ctx.hastoken_legacy)),
        prev_quoted_tuple_fields: WORKER_LEGACY_QUOTED_TUPLE_FIELDS
            .with(|c| c.replace(ctx.legacy_quoted_tuple_fields)),
        prev_ieee_nan: WORKER_LEGACY_IEEE_NAN_COMPARISONS
            .with(|c| c.replace(ctx.legacy_ieee_nan_comparisons)),
        prev_rollup_scores: WORKER_LEGACY_NUMERIC_ONLY_ROLLUP_SCORES
            .with(|c| c.replace(ctx.legacy_numeric_only_rollup_scores)),
        prev_rollup_distinct: WORKER_LEGACY_EXACT_ROLLUP_DISTINCT_COUNTS
            .with(|c| c.replace(ctx.legacy_exact_rollup_distinct_counts)),
        prev_merkle_step_prefix: WORKER_LEGACY_MERKLE_STEP_PREFIX_DIFF
            .with(|c| c.replace(ctx.legacy_merkle_step_prefix_diff)),
        prev_attribute_catalog: WORKER_LEGACY_ATTRIBUTE_CATALOG
            .with(|c| c.replace(ctx.legacy_attribute_catalog)),
        prev_spans_clear_epoch: WORKER_LEGACY_SPANS_CLEAR_EPOCH
            .with(|c| c.replace(ctx.legacy_spans_clear_epoch)),
        prev_search_text_byte_scan: WORKER_LEGACY_SEARCH_TEXT_BYTE_SCAN
            .with(|c| c.replace(ctx.legacy_search_text_byte_scan)),
        prev_wan_tenant_provenance: WORKER_LEGACY_WAN_TENANT_PROVENANCE
            .with(|c| c.replace(Some(ctx.legacy_wan_tenant_provenance))),
        prev_strict_dt64: WORKER_LEGACY_STRICT_DATETIME64_RANGE
            .with(|c| c.replace(ctx.legacy_strict_datetime64_range)),
        prev_pg_array: WORKER_LEGACY_PG_ARRAY_CAST_AND_QUANTIFIED
            .with(|c| c.replace(ctx.legacy_pg_array_cast_and_quantified)),
        prev_uint64_literals_and_json: WORKER_LEGACY_UINT64_LITERALS_AND_JSON
            .with(|c| c.replace(ctx.legacy_uint64_literals_and_json)),
        prev_cast_target_widening: WORKER_LEGACY_CAST_TARGET_WIDENING
            .with(|c| c.replace(ctx.legacy_cast_target_widening)),
        prev_rel_coerce: WORKER_LEGACY_RELATIONAL_TYPE_COERCION
            .with(|c| c.replace(ctx.legacy_relational_type_coercion)),
        prev_mv_map_custom_row_access: WORKER_LEGACY_MV_MAP_CUSTOM_ROW_ACCESS
            .with(|c| c.replace(ctx.legacy_mv_map_custom_row_access)),
        prev_wide_int_topk: WORKER_LEGACY_WIDE_INT_TOPK
            .with(|c| c.replace(ctx.legacy_wide_int_topk)),
        prev_derived_json_no_merge: WORKER_LEGACY_DERIVED_JSON_NO_MERGE
            .with(|c| c.replace(ctx.legacy_derived_json_no_merge)),
        prev_select_alias_pred_pushdown: WORKER_LEGACY_SELECT_ALIAS_PRED_PUSHDOWN
            .with(|c| c.replace(ctx.legacy_select_alias_pred_pushdown)),
        prev_expr_to_sql_like_regex: WORKER_LEGACY_EXPR_TO_SQL_LIKE_REGEX
            .with(|c| c.replace(ctx.legacy_expr_to_sql_like_regex)),
        prev_tuple_elem_obj: WORKER_LEGACY_TUPLE_ELEMENT_OBJECT
            .with(|c| c.replace(ctx.legacy_tuple_element_object)),
        prev_lake_reader: WORKER_LEGACY_LAKE_READER
            .with(|c| c.replace(ctx.legacy_lake_reader)),
        prev_left_join_lc_nullable: WORKER_LEGACY_LEFT_JOIN_LC_NULLABLE_COUNT
            .with(|c| c.replace(ctx.legacy_left_join_lc_nullable_count)),
        prev_iceberg_gzip: WORKER_LEGACY_ICEBERG_GZIP_METADATA
            .with(|c| c.replace(ctx.legacy_iceberg_gzip_metadata)),
        prev_analyze_table_scoped_role: WORKER_LEGACY_ANALYZE_TABLE_SCOPED_ROLE
            .with(|c| c.replace(ctx.legacy_analyze_table_scoped_role)),
        prev_voice_defaults: WORKER_LEGACY_VOICE_TELEMETRY_NULLS
            .with(|c| c.replace(ctx.legacy_voice_telemetry_defaults)),
        prev_vector_width: WORKER_LEGACY_VECTOR_WIDTH_MISMATCH
            .with(|c| c.replace(ctx.legacy_vector_width_mismatch)),
        prev_gdpr_branch_overlay_erasure: WORKER_LEGACY_GDPR_BRANCH_OVERLAY_ERASURE
            .with(|c| c.replace(ctx.legacy_gdpr_branch_overlay_erasure)),
        prev_voice_session_all_match: WORKER_LEGACY_VOICE_SESSION_ALL_MATCH_AUTH
            .with(|c| c.replace(ctx.legacy_voice_session_all_match_auth)),
        prev_bool_identity_fold: WORKER_LEGACY_BOOL_IDENTITY_LITERAL_FOLD
            .with(|c| c.replace(ctx.legacy_bool_identity_literal_fold)),
        prev_strict_temporal_tz: WORKER_LEGACY_STRICT_TEMPORAL_TIMEZONE_ARG
            .with(|c| c.replace(ctx.legacy_strict_temporal_timezone_arg)),
        prev_uint64_truthiness: WORKER_LEGACY_UINT64_TRUTHINESS
            .with(|c| c.replace(ctx.legacy_uint64_truthiness)),
        prev_decimal_string_fallback: WORKER_LEGACY_DECIMAL_STRING_ROW_FALLBACK
            .with(|c| c.replace(ctx.legacy_decimal_string_row_fallback)),
        prev_minmax_skip_nan: WORKER_LEGACY_MINMAX_SKIP_NAN
            .with(|c| c.replace(ctx.legacy_minmax_skip_nan)),
        prev_span_policy_before_prefilter: WORKER_LEGACY_SPAN_POLICY_BEFORE_PREFILTER
            .with(|c| c.replace(ctx.legacy_span_policy_before_prefilter)),
        prev_rls_on_column_aliases: WORKER_LEGACY_RLS_ON_COLUMN_ALIASES
            .with(|c| c.replace(ctx.legacy_rls_on_column_aliases)),
        prev_otlp_cache_aliases: WORKER_LEGACY_OTLP_OPENLLMETRY_CACHE_ALIASES
            .with(|c| c.replace(ctx.legacy_otlp_openllmetry_cache_aliases)),
        prev_optional_sensor_frame_pose_hz: WORKER_LEGACY_OPTIONAL_SENSOR_FRAME_POSE_HZ
            .with(|c| c.replace(ctx.legacy_optional_sensor_frame_pose_hz)),
        prev_merge_combinator: WORKER_LEGACY_MERGE_COMBINATOR_CHECK
            .with(|c| c.replace(ctx.legacy_merge_combinator_check)),
        prev_pre_proj_limit: WORKER_LEGACY_PRE_PROJECTION_LIMIT
            .with(|c| c.replace(ctx.legacy_pre_projection_limit)),
        prev_iceberg_ts: WORKER_LEGACY_ICEBERG_MONOTONIC_TIMESTAMPS
            .with(|c| c.replace(ctx.legacy_iceberg_monotonic_timestamps)),
        prev_sql_ordinal_alias: WORKER_LEGACY_SQL_ORDINAL_AND_ALIAS_RULES
            .with(|c| c.replace(ctx.legacy_sql_ordinal_and_alias_rules)),
        prev_dotted_attr_row_path: WORKER_LEGACY_DOTTED_ATTR_ROW_PATH
            .with(|c| c.replace(ctx.legacy_dotted_attr_row_path)),
        prev_chat_input: LEGACY_CHAT_INPUT.with(|c| c.replace(ctx.legacy_chat_input)),
    };
    f()
}

/// Snapshot of the calling thread's node-local halt and payload-hydration classifier state for
/// forwarding onto scoped worker-pool threads without altering any unrelated apply-level gate.
#[derive(Clone, Copy)]
pub(crate) struct WorkerApplyLevelState {
    node_local_halt: bool,
    legacy_payload_classifier: bool,
}

/// Capture the calling thread's [`replicated_node_local_halt_active`] and
/// [`legacy_payload_hydration_classifier_active`] state for a worker-pool task.
pub(crate) fn capture_worker_apply_level_state() -> WorkerApplyLevelState {
    WorkerApplyLevelState {
        node_local_halt: replicated_node_local_halt_active(),
        legacy_payload_classifier: legacy_payload_hydration_classifier_active(),
    }
}

/// `true` when the span payload hydration classifier must use its pre-change level-1 rules
/// (either on the applying thread below [`LEVEL_REPLICATED_NODE_LOCAL_HALT`], or on a scoped
/// worker-pool thread running a task on behalf of such a caller).
pub(crate) fn legacy_payload_hydration_classifier_active() -> bool {
    if scoped_apply_level().is_some() || crate::engine::in_replicated_apply() {
        replicated_apply_below(LEVEL_REPLICATED_NODE_LOCAL_HALT)
    } else {
        WORKER_LEGACY_PAYLOAD_CLASSIFIER.with(Cell::get)
    }
}

/// `true` while this thread (or a pool worker running a task for such a thread) applies a
/// replicated entry at or above [`LEVEL_REPLICATED_NODE_LOCAL_HALT`]. Node-local span payload
/// and detached-cold-segment failures then halt apply. Outside replicated apply, and in an
/// entry stamped below that level, it is `false`, so those paths keep their earlier behaviour.
pub fn replicated_node_local_halt_active() -> bool {
    let replicated = crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some();
    if replicated {
        !replicated_apply_below(LEVEL_REPLICATED_NODE_LOCAL_HALT)
    } else {
        WORKER_NODE_LOCAL_HALT.with(Cell::get)
    }
}

/// Run `f` with this thread's node-local halt and payload-hydration classifier state restored
/// from `state`, restoring the previous values afterwards (also on unwind).
pub(crate) fn with_worker_apply_level_state<R>(
    state: WorkerApplyLevelState,
    f: impl FnOnce() -> R,
) -> R {
    struct Restore {
        prev_halt: bool,
        prev_legacy_classifier: bool,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            let prev_halt = self.prev_halt;
            let prev_legacy_classifier = self.prev_legacy_classifier;
            WORKER_NODE_LOCAL_HALT.with(|c| c.set(prev_halt));
            WORKER_LEGACY_PAYLOAD_CLASSIFIER.with(|c| c.set(prev_legacy_classifier));
        }
    }
    let _restore = Restore {
        prev_halt: WORKER_NODE_LOCAL_HALT.with(|c| c.replace(state.node_local_halt)),
        prev_legacy_classifier: WORKER_LEGACY_PAYLOAD_CLASSIFIER
            .with(|c| c.replace(state.legacy_payload_classifier)),
    };
    f()
}

/// Narrow RAII guard for open-time MV/rollup WAL replay on a Multi-Raft database whose recorded
/// apply level is below `LEVEL_EQUAL_VERSION_SPAN_REPLACE`. Unlike [`ApplyLevelScope`], this
/// guard does NOT set `CURRENT_APPLY_LEVEL` or affect any unrelated apply-level gate; it is
/// consulted solely by [`equal_version_span_replace_active`] and [`global_mv_retraction_active`].
pub(crate) struct LegacyEqverViewReplayGuard {
    prev: bool,
}

impl LegacyEqverViewReplayGuard {
    pub(crate) fn enter(active: bool) -> Self {
        let prev = LEGACY_EQVER_VIEW_REPLAY.with(|c| c.replace(active));
        Self { prev }
    }
}

impl Drop for LegacyEqverViewReplayGuard {
    fn drop(&mut self) {
        LEGACY_EQVER_VIEW_REPLAY.with(|c| c.set(self.prev));
    }
}

/// `true` when equal-`_version` live span replacement is active (standalone, direct writes,
/// level-2+ Multi-Raft entries, and level-2+ open-time WAL replay). `false` inside Multi-Raft
/// entries below [`LEVEL_EQUAL_VERSION_SPAN_REPLACE`] or during open-time level-1 view replay.
#[inline]
pub(crate) fn equal_version_span_replace_active() -> bool {
    !LEGACY_EQVER_VIEW_REPLAY.with(Cell::get)
        && apply_semantics_at_least(LEVEL_EQUAL_VERSION_SPAN_REPLACE)
}

/// `true` when global (no `GROUP BY`) incremental materialized view retraction is active
/// (standalone, direct writes, level-2+ Multi-Raft entries, and level-2+ open-time WAL replay).
/// `false` inside Multi-Raft entries below [`LEVEL_GLOBAL_MV_RETRACTION`] or during open-time
/// level-1 view replay.
#[inline]
pub(crate) fn global_mv_retraction_active() -> bool {
    !LEGACY_EQVER_VIEW_REPLAY.with(Cell::get)
        && apply_semantics_at_least(LEVEL_GLOBAL_MV_RETRACTION)
}

/// Returns `true` when `range()` must apply its legacy 100,000-element truncation (either on the
/// applying thread below [`LEVEL_RANGE_UNTRUNCATED`], or on a scoped worker-pool thread executing
/// a task for such a caller).
pub(crate) fn legacy_range_truncate_active() -> bool {
    if replicated_apply_below(LEVEL_RANGE_UNTRUNCATED) {
        return true;
    }
    WORKER_LEGACY_RANGE_TRUNCATE.with(Cell::get)
}

/// Run `f` with this worker thread's [`legacy_range_truncate_active`] flag set to `legacy`,
/// restoring the previous value afterwards (also on unwind).
pub(crate) fn with_worker_legacy_range_truncate<R>(legacy: bool, f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            WORKER_LEGACY_RANGE_TRUNCATE.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(WORKER_LEGACY_RANGE_TRUNCATE.with(|c| c.replace(legacy)));
    f()
}

/// Returns `true` when eval memory budget checks must be skipped because this thread (or its
/// scoped worker-pool caller) is applying a replicated Multi-Raft log entry.
pub(crate) fn skip_eval_budget_active() -> bool {
    if crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
    {
        return true;
    }
    WORKER_SKIP_EVAL_BUDGET.with(Cell::get)
}

/// Run `f` with this worker thread's [`skip_eval_budget_active`] flag set to `skip`,
/// restoring the previous value afterwards (also on unwind).
pub(crate) fn with_worker_skip_eval_budget<R>(skip: bool, f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            WORKER_SKIP_EVAL_BUDGET.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(WORKER_SKIP_EVAL_BUDGET.with(|c| c.replace(skip)));
    f()
}

/// RAII scope that sets the apply level of the entry being applied on this thread. Dropping it
/// restores the enclosing level.
#[must_use]
pub struct ApplyLevelScope {
    prev: Option<u32>,
}

impl ApplyLevelScope {
    pub fn enter(level: u32) -> Self {
        let prev = CURRENT_APPLY_LEVEL.with(|c| c.replace(Some(level)));
        Self { prev }
    }
}

std::thread_local! {
    /// Worker-side copy of whether the calling thread must keep legacy (pre-level-2)
    /// non-finite float SQL, text-formatting, and coercion semantics. Scoped worker pools
    /// forward this dedicated flag instead of the full [`CURRENT_APPLY_LEVEL`] so unrelated
    /// apply-level gates on helper threads keep their existing behaviour.
    static NON_FINITE_FLOAT_LEGACY: Cell<bool> = const { Cell::new(false) };
}

/// `true` when this thread must keep legacy (below [`LEVEL_NON_NULLABLE_FLOAT_CHECKS`])
/// non-finite float semantics — either directly inside a pre-level-2 Multi-Raft entry or on a
/// scoped worker thread running on behalf of such a caller.
///
/// Returns `false` for direct statements, single-node migrations outside Multi-Raft, and
/// Multi-Raft entries at or above [`LEVEL_NON_NULLABLE_FLOAT_CHECKS`].
#[inline]
pub fn non_finite_float_legacy() -> bool {
    NON_FINITE_FLOAT_LEGACY.with(Cell::get)
        || !apply_semantics_at_least(LEVEL_NON_NULLABLE_FLOAT_CHECKS)
}

/// `true` when IEEE-754 non-finite float SQL, text-formatting, and coercion semantics are
/// active on this thread (the exact inverse of [`non_finite_float_legacy`]).
#[inline]
pub fn non_finite_float_semantics_enabled() -> bool {
    !non_finite_float_legacy()
}

/// Run `f` with this thread's [`non_finite_float_legacy`] worker flag set to `legacy`,
/// restoring the previous value afterwards (including on unwind).
pub fn with_non_finite_float_legacy<R>(legacy: bool, f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            let prev = self.0;
            NON_FINITE_FLOAT_LEGACY.with(|c| c.set(prev));
        }
    }
    let _restore = Restore(NON_FINITE_FLOAT_LEGACY.with(|c| c.replace(legacy)));
    f()
}

/// RAII guard active during level-1 Multi-Raft apply before `non_finite_float_v1` activates.
/// While active, span and custom-table writes canonicalize non-finite IEEE-754 floats in
/// JSON-serialized span fields and custom-table rows to `Null` before persisting (leaving binary
/// `cost_usd` untouched) so every replica, WAL replay, flush, and canonical level-1 snapshot agree
/// on those fields.
pub(crate) struct CanonicalizeNonFiniteFloatsScope {
    prev: bool,
}

impl CanonicalizeNonFiniteFloatsScope {
    pub(crate) fn enter(active: bool) -> Self {
        let prev = CANONICALIZE_NON_FINITE_FLOATS.with(|c| c.replace(active));
        Self { prev }
    }
}

impl Drop for CanonicalizeNonFiniteFloatsScope {
    fn drop(&mut self) {
        CANONICALIZE_NON_FINITE_FLOATS.with(|c| c.set(self.prev));
    }
}

#[inline]
pub(crate) fn canonicalize_non_finite_floats_active() -> bool {
    CANONICALIZE_NON_FINITE_FLOATS.with(Cell::get)
}

/// RAII guard active during Multi-Raft apply when `non_finite_float_v1` is active for the entry.
pub(crate) struct NonFiniteFloatFeatureScope {
    prev: bool,
}

impl NonFiniteFloatFeatureScope {
    pub(crate) fn enter(active: bool) -> Self {
        let prev = NON_FINITE_FLOAT_FEATURE_ACTIVE.with(|c| c.replace(active));
        Self { prev }
    }
}

impl Drop for NonFiniteFloatFeatureScope {
    fn drop(&mut self) {
        NON_FINITE_FLOAT_FEATURE_ACTIVE.with(|c| c.set(self.prev));
    }
}

#[inline]
pub(crate) fn non_finite_float_feature_active() -> bool {
    NON_FINITE_FLOAT_FEATURE_ACTIVE.with(Cell::get)
}

impl Drop for ApplyLevelScope {
    fn drop(&mut self) {
        CURRENT_APPLY_LEVEL.with(|c| c.set(self.prev));
    }
}

std::thread_local! {
    static SUPPORTED_APPLY_LEVEL_MAX: Cell<Option<u32>> = const { Cell::new(None) };
}

/// RAII scope that sets the highest apply level of the replica working on this thread, in place
/// of [`APPLY_LEVEL_MAX`]. `None` selects [`APPLY_LEVEL_MAX`]. Dropping it restores the enclosing
/// value. A shard group enters it with `ShardRaftConfig::apply_level_max_override`, which only
/// in-process tests set.
#[must_use]
pub struct SupportedApplyLevelScope {
    prev: Option<u32>,
}

impl SupportedApplyLevelScope {
    pub fn enter(max: Option<u32>) -> Self {
        let prev = SUPPORTED_APPLY_LEVEL_MAX.with(|c| c.replace(max));
        Self { prev }
    }
}

impl Drop for SupportedApplyLevelScope {
    fn drop(&mut self) {
        SUPPORTED_APPLY_LEVEL_MAX.with(|c| c.set(self.prev));
    }
}

/// Highest apply level the replica working on this thread applies and advertises: the value of
/// an enclosing [`SupportedApplyLevelScope`], otherwise [`APPLY_LEVEL_MAX`].
///
/// The result is a shard group's highest level only inside that group's scope
/// (`ShardRaftGroup::supported_apply_level_scope`). On a thread that has not entered it, the
/// result is the build's [`APPLY_LEVEL_MAX`] and ignores
/// `ShardRaftConfig::apply_level_max_override`, so a replica with an override would check or
/// advertise the wrong level there. The same holds for the functions built on it
/// ([`check_apply_level_supported`], [`parse_apply_level_field`],
/// [`insert_apply_level_range`]). Group code that checks or advertises a level must either
/// enter the group's scope first or take the group's level explicitly from
/// `ShardRaftGroup::apply_level_max`. Prefer the explicit value on peer worker and propose
/// threads.
pub fn supported_apply_level_max() -> u32 {
    SUPPORTED_APPLY_LEVEL_MAX
        .with(|c| c.get())
        .unwrap_or(APPLY_LEVEL_MAX)
}

/// Highest value a highest-level override may take: one level above [`APPLY_LEVEL_MAX`], which is
/// enough to run a replica of the next release next to replicas of this build.
const APPLY_LEVEL_OVERRIDE_MAX: u32 = APPLY_LEVEL_MAX + 1;

/// Refuse a highest-level override below [`APPLY_LEVEL_MIN`], where a replica would support no
/// level at all, or more than one level above [`APPLY_LEVEL_MAX`], where a replica would accept
/// entries, snapshots and shard directories stamped at levels far past any this build knows.
/// `None` (no override) is always accepted.
pub fn check_apply_level_override(max: Option<u32>) -> Result<()> {
    match max {
        Some(m) if m < APPLY_LEVEL_MIN => Err(DbError::InvalidArgument(format!(
            "apply level override {m} is below the lowest apply level this build applies \
             ({APPLY_LEVEL_MIN})"
        ))),
        Some(m) if m > APPLY_LEVEL_OVERRIDE_MAX => Err(DbError::InvalidArgument(format!(
            "apply level override {m} is above {APPLY_LEVEL_OVERRIDE_MAX}, one level past the \
             highest apply level this build applies ({APPLY_LEVEL_MAX})"
        ))),
        _ => Ok(()),
    }
}

/// Level of the entry applied on this thread: the level set by an enclosing [`ApplyLevelScope`],
/// otherwise [`APPLY_LEVEL_UNSTAMPED`] inside a Multi-Raft entry, otherwise `None`.
pub(crate) fn scoped_apply_level() -> Option<u32> {
    CURRENT_APPLY_LEVEL.with(|c| c.get()).or_else(|| {
        crate::cluster::multi_raft::current_raft_apply_entry().map(|_| APPLY_LEVEL_UNSTAMPED)
    })
}

/// `true` only while applying a Multi-Raft log entry stamped at or above
/// [`LEVEL_ROLE_STATEMENT_RULES`]. Returns `false` outside any Multi-Raft entry (direct
/// statements and standalone migrations) and inside entries below level 3.
pub(crate) fn role_statement_rules_active() -> bool {
    scoped_apply_level().is_some_and(|l| l >= LEVEL_ROLE_STATEMENT_RULES)
}

/// `true` only while applying a Multi-Raft log entry stamped at or above
/// [`LEVEL_MCAP_DERIVED_SPAN_IDS`]. Returns `false` outside any Multi-Raft entry (direct uploads on
/// a single server) and inside entries below level 3.
pub(crate) fn mcap_derived_span_ids_active() -> bool {
    scoped_apply_level().is_some_and(|l| l >= LEVEL_MCAP_DERIVED_SPAN_IDS)
}

/// `true` while this thread is inside an explicit [`ApplyLevelScope`] or a Multi-Raft apply entry.
pub(crate) fn in_scoped_apply_level() -> bool {
    scoped_apply_level().is_some()
}

/// `true` while executing inside a Multi-Raft apply scope ([`ApplyLevelScope`] or an active Raft
/// apply entry) or the replicated-apply entry point (`in_replicated_apply()`).
pub(crate) fn is_in_replicated_apply_scope() -> bool {
    scoped_apply_level().is_some() || crate::engine::in_replicated_apply()
}

/// Apply level of the Multi-Raft entry applied on this thread, or [`APPLY_LEVEL_MAX`] outside
/// any entry.
pub fn current_apply_level() -> u32 {
    scoped_apply_level().unwrap_or(APPLY_LEVEL_MAX)
}

thread_local! {
    /// Apply level forwarded from the calling thread to `morsel::run_scoped*` pool workers so
    /// level-gated evaluators produce identical results on workers and on the applying thread.
    static FORWARDED_APPLY_LEVEL: Cell<Option<u32>> = const { Cell::new(None) };
}

pub(crate) fn forwarded_apply_level() -> Option<u32> {
    FORWARDED_APPLY_LEVEL.with(Cell::get).or_else(scoped_apply_level)
}

pub(crate) fn with_forwarded_apply_level<R>(level: Option<u32>, f: impl FnOnce() -> R) -> R {
    let prev = FORWARDED_APPLY_LEVEL.with(|c| c.replace(level));
    struct Reset(Option<u32>);
    impl Drop for Reset {
        fn drop(&mut self) {
            FORWARDED_APPLY_LEVEL.with(|c| c.set(self.0));
        }
    }
    let _reset = Reset(prev);
    f()
}

/// Like [`apply_semantics_at_least`], but also honours the apply level forwarded across
/// `morsel::run_scoped*` worker pool threads.
pub fn apply_semantics_at_least_forwarded(level: u32) -> bool {
    forwarded_apply_level().is_none_or(|l| l >= level)
}

/// `true` when `Bool` values compare with written numeric constants as `1` and `0` in SQL
/// predicates, `IN` lists/subqueries, and external-lake scans. Active for direct statements,
/// standalone migrations, and Multi-Raft entries at or above [`LEVEL_BOOL_NUMBER_COMPARE`]
/// (including on `morsel::run_scoped*` pool worker threads).
#[inline]
pub(crate) fn bool_number_compare_active() -> bool {
    apply_semantics_at_least_forwarded(LEVEL_BOOL_NUMBER_COMPARE)
}

/// Returns `true` when `SUM`, `SUMIF`, `AVG`, `AVGIF`, `AVG_DISTINCT`, and `AVG_DISTINCT_IF` over
/// stored `Bool` values (in `spans`, custom tables, promoted `JSON` sub-columns, and `FINAL`
/// queries) count `true` as `1` (`1.0`) and `false` as `0` (`0.0`): outside a Multi-Raft apply
/// entry (including direct queries and standalone single-server migrations) and inside Multi-Raft
/// entries at or above [`LEVEL_SUM_AVG_STORED_BOOL`], including on scoped worker pool threads.
///
/// Read once on the calling thread and pass the resulting `bool` into inner loops and worker tasks.
#[inline]
pub(crate) fn sum_avg_stored_bool_enabled() -> bool {
    apply_semantics_at_least_forwarded(LEVEL_SUM_AVG_STORED_BOOL)
}

/// `true` outside a Multi-Raft entry. Inside one, `true` only when the entry's level is at least
/// `level`. Use it for a behaviour that Multi-Raft apply adopts at `level`, while statements run
/// directly, including migration statements, always use it.
pub fn apply_semantics_at_least(level: u32) -> bool {
    scoped_apply_level().is_none_or(|l| l >= level)
}

/// Worker-side copy of the caller's dictionary apply context, forwarded by
/// `crate::query::morsel::run_scoped` and `run_scoped_limited` so pool workers match the caller
/// thread's apply level and refresh suppression.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DictWorkerApplyContext {
    pub(crate) apply_level: Option<u32>,
    pub(crate) in_replicated_apply: bool,
}

std::thread_local! {
    static WORKER_DICT_APPLY_LEVEL: Cell<Option<u32>> = const { Cell::new(None) };
    static WORKER_IN_DICT_REPLICATED_APPLY: Cell<bool> = const { Cell::new(false) };
}

fn dict_effective_apply_level() -> Option<u32> {
    scoped_apply_level().or_else(|| WORKER_DICT_APPLY_LEVEL.with(Cell::get))
}

/// Capture the caller thread's dictionary apply context for forwarding to scoped pool workers.
pub(crate) fn dict_worker_apply_context() -> DictWorkerApplyContext {
    DictWorkerApplyContext {
        apply_level: dict_effective_apply_level(),
        in_replicated_apply: dict_in_replicated_apply(),
    }
}

/// Run `f` with this worker thread's dictionary apply context set to `ctx`, restoring the
/// previous value afterwards (including on unwind).
pub(crate) fn with_dict_worker_apply_context<R>(
    ctx: DictWorkerApplyContext,
    f: impl FnOnce() -> R,
) -> R {
    struct Restore(Option<u32>, bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            WORKER_DICT_APPLY_LEVEL.with(|c| c.set(self.0));
            WORKER_IN_DICT_REPLICATED_APPLY.with(|c| c.set(self.1));
        }
    }
    let prev_level = WORKER_DICT_APPLY_LEVEL.with(|c| c.replace(ctx.apply_level));
    let prev_in_apply = WORKER_IN_DICT_REPLICATED_APPLY.with(|c| c.replace(ctx.in_replicated_apply));
    let _restore = Restore(prev_level, prev_in_apply);
    f()
}

/// `true` when this thread (or the caller that dispatched this scoped worker task) is inside a
/// replicated apply entry or `ReplicatedApplyGuard`.
pub(crate) fn dict_in_replicated_apply() -> bool {
    WORKER_IN_DICT_REPLICATED_APPLY.with(Cell::get)
        || crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
}

/// Same as [`replicated_apply_below`], also honoring the context forwarded to scoped pool
/// workers.
pub(crate) fn dict_replicated_apply_below(level: u32) -> bool {
    match dict_effective_apply_level() {
        Some(l) => l < level,
        None => dict_in_replicated_apply(),
    }
}

/// `true` while the custom-table unsigned `MIN`/`MAX` metadata fast path must keep the pre-level-3
/// behaviour (inside Multi-Raft entries stamped below [`LEVEL_CUSTOM_UINT_MINMAX_FOLD`] and scoped
/// pool workers spawned from them; standalone migrations without an apply-level scope use the
/// current folding rule).
pub(crate) fn legacy_custom_uint_minmax_active() -> bool {
    dict_effective_apply_level().is_some_and(|l| l < LEVEL_CUSTOM_UINT_MINMAX_FOLD)
}

/// `true` while a statement must keep the behaviour from before the feature that `level`
/// introduces: inside a Multi-Raft entry stamped below `level`, or, outside any Multi-Raft
/// entry, while a statement runs through the replicated-apply entry point (a migration
/// statement). Use it where migration statements keep the earlier behaviour as well.
pub fn replicated_apply_below(level: u32) -> bool {
    match scoped_apply_level() {
        Some(l) => l < level,
        None => {
            crate::engine::in_replicated_apply()
        }
    }
}

/// Snapshot of the calling thread's replicated-apply context for forwarding into scoped worker
/// threads (such as parallel HTTP `JSONEachRow` parsing) so apply-level gating never depends on
/// payload size or worker thread scheduling.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WorkerApplyContext {
    scoped_level: Option<u32>,
    in_replicated_apply: bool,
}

pub(crate) fn capture_worker_apply_context() -> WorkerApplyContext {
    WorkerApplyContext {
        scoped_level: scoped_apply_level(),
        in_replicated_apply: crate::engine::in_replicated_apply(),
    }
}

pub(crate) fn with_worker_apply_context<R>(ctx: WorkerApplyContext, f: impl FnOnce() -> R) -> R {
    let eff_level = match ctx.scoped_level {
        Some(l) => Some(l),
        None if ctx.in_replicated_apply => Some(APPLY_LEVEL_UNSTAMPED),
        None => None,
    };
    struct Restore(Option<u32>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT_APPLY_LEVEL.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(CURRENT_APPLY_LEVEL.with(|c| c.replace(eff_level)));
    f()
}

/// Refuse `level` unless this build supports it: it must lie between [`APPLY_LEVEL_MIN`] and
/// [`supported_apply_level_max`]. `what` names the entry, snapshot or shard directory that
/// carries the level.
pub fn check_apply_level_supported(level: u32, what: &str) -> Result<()> {
    let max = supported_apply_level_max();
    if level > max {
        return Err(DbError::InvalidArgument(format!(
            "{what} requires apply level {level}, but this build supports apply levels \
             {APPLY_LEVEL_MIN} to {max}; upgrade this replica to a build that \
             supports level {level}"
        )));
    }
    if level < APPLY_LEVEL_MIN {
        return Err(DbError::InvalidArgument(format!(
            "{what} has apply level {level}, below the lowest level this build supports \
             ({APPLY_LEVEL_MIN}); restore this replica from a snapshot of a current replica"
        )));
    }
    Ok(())
}

/// Read the apply level of a log envelope or snapshot payload `obj`. A missing key reads as
/// [`APPLY_LEVEL_UNSTAMPED`]. A present key must be an integer level this build supports;
/// anything else is an error, never a default.
pub fn parse_apply_level_field(obj: &JsonValue, what: &str) -> Result<u32> {
    let level = match obj.get(APPLY_LEVEL_LOG_KEY) {
        None => APPLY_LEVEL_UNSTAMPED,
        Some(JsonValue::Int(i)) => u32::try_from(*i).map_err(|_| {
            DbError::InvalidArgument(format!("{what} has an invalid apply level {i}"))
        })?,
        Some(_) => {
            return Err(DbError::InvalidArgument(format!(
                "{what} has an invalid apply level: expected an integer"
            )));
        }
    };
    check_apply_level_supported(level, what)?;
    Ok(level)
}

/// `true` when `err` is a refusal from [`check_apply_level_supported`] or
/// [`parse_apply_level_field`]: a level this build does not support, or a level key it cannot
/// read. Other decode errors return `false`.
pub fn is_apply_level_refusal(err: &DbError) -> bool {
    matches!(err, DbError::InvalidArgument(msg) if msg.contains("apply level"))
}

/// Add the range of apply levels this build supports ([`APPLY_LEVEL_MIN`] to
/// [`supported_apply_level_max`]) to a Raft reply or status object.
pub fn insert_apply_level_range(m: &mut BTreeMap<String, JsonValue>) {
    m.insert("apply_level_min".into(), JsonValue::Int(i64::from(APPLY_LEVEL_MIN)));
    m.insert(
        "apply_level_max".into(),
        JsonValue::Int(i64::from(supported_apply_level_max())),
    );
}

/// Highest apply level a replica reports in a Raft reply or status object, or 0 when it reports
/// none (a build that predates apply levels).
pub fn reported_apply_level_max(v: &JsonValue) -> u32 {
    reported_level(v, "apply_level_max")
}

/// Lowest apply level a replica reports in a Raft reply or status object, or 0 when it reports
/// none.
pub fn reported_apply_level_min(v: &JsonValue) -> u32 {
    reported_level(v, "apply_level_min")
}

fn reported_level(v: &JsonValue, key: &str) -> u32 {
    v.get(key)
        .and_then(JsonValue::as_u64)
        .and_then(|l| u32::try_from(l).ok())
        .unwrap_or(0)
}

/// Highest apply level a peer supports, judged from a Raft reply `v`: the advertised
/// `apply_level_max`; otherwise [`APPLY_LEVEL_UNSTAMPED`] when it advertises `supported_ops`
/// (a build that predates apply levels but halts on commands it does not know); otherwise 0
/// (a build that skips commands it does not know, which supports no level).
pub fn peer_apply_level_max(v: &JsonValue) -> u32 {
    match reported_apply_level_max(v) {
        0 if v.get("supported_ops").and_then(JsonValue::as_array).is_some() => {
            APPLY_LEVEL_UNSTAMPED
        }
        reported => reported,
    }
}

/// Lowest apply level a peer applies, judged from a Raft reply `v`: the advertised
/// `apply_level_min`; otherwise [`APPLY_LEVEL_UNSTAMPED`] when the peer supports any level by
/// [`peer_apply_level_max`] (a build that predates apply levels applies level-1 entries);
/// otherwise 0. A peer applies a level only when it lies between this and
/// [`peer_apply_level_max`].
pub fn peer_apply_level_min(v: &JsonValue) -> u32 {
    match reported_apply_level_min(v) {
        0 if peer_apply_level_max(v) > 0 => APPLY_LEVEL_UNSTAMPED,
        reported => reported,
    }
}

/// Contents of `apply_level.state` for `level`.
pub fn encode_apply_level_state(level: u32) -> String {
    format!("active_level={level}\n")
}

/// Parse the contents of `apply_level.state`. Lines other than `active_level=` are ignored, so
/// a later build can add keys.
pub fn decode_apply_level_state(text: &str) -> Result<u32> {
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("active_level=") {
            return v.trim().parse::<u32>().map_err(|_| {
                DbError::Corruption(format!(
                    "corrupt {APPLY_LEVEL_STATE_FILE} value '{}'",
                    v.trim()
                ))
            });
        }
    }
    Err(DbError::Corruption(format!(
        "{APPLY_LEVEL_STATE_FILE} has no active_level line"
    )))
}

/// Read the apply level recorded at `path`, or `None` when the file does not exist.
pub fn load_apply_level_state(path: &Path) -> Result<Option<u32>> {
    match std::fs::read_to_string(path) {
        Ok(text) => decode_apply_level_state(&text).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::json;

    fn obj(text: &str) -> JsonValue {
        json::parse(text).unwrap()
    }

    #[test]
    fn missing_level_reads_as_unstamped_and_supported_levels_parse() {
        assert_eq!(APPLY_LEVEL_MAX, 3);
        assert_eq!(
            parse_apply_level_field(&obj(r#"{"op":"noop"}"#), "entry").unwrap(),
            APPLY_LEVEL_UNSTAMPED
        );
        assert_eq!(
            parse_apply_level_field(&obj(r#"{"op":"noop","apply_level":1}"#), "entry").unwrap(),
            1
        );
        assert_eq!(
            parse_apply_level_field(&obj(r#"{"op":"noop","apply_level":2}"#), "entry").unwrap(),
            2
        );
        assert_eq!(
            parse_apply_level_field(&obj(r#"{"op":"noop","apply_level":3}"#), "entry").unwrap(),
            3
        );
    }

    #[test]
    fn level_above_max_or_malformed_is_an_error_not_a_default() {
        let above = format!(r#"{{"op":"noop","apply_level":{}}}"#, APPLY_LEVEL_MAX + 1);
        let err = parse_apply_level_field(&obj(&above), "entry").unwrap_err();
        assert!(err.to_string().contains("upgrade this replica"), "{err}");
        for bad in [
            r#"{"op":"noop","apply_level":0}"#,
            r#"{"op":"noop","apply_level":-1}"#,
            r#"{"op":"noop","apply_level":"1"}"#,
            r#"{"op":"noop","apply_level":null}"#,
            r#"{"op":"noop","apply_level":1.5}"#,
            r#"{"op":"noop","apply_level":4294967297}"#,
        ] {
            assert!(
                parse_apply_level_field(&obj(bad), "entry").is_err(),
                "{bad} must be refused"
            );
        }
    }

    #[test]
    fn level_refusals_are_told_apart_from_other_errors() {
        let above = format!(r#"{{"apply_level":{}}}"#, APPLY_LEVEL_MAX + 1);
        for err in [
            parse_apply_level_field(&obj(&above), "snapshot").unwrap_err(),
            parse_apply_level_field(&obj(r#"{"apply_level":"1"}"#), "snapshot").unwrap_err(),
            parse_apply_level_field(&obj(r#"{"apply_level":-1}"#), "snapshot").unwrap_err(),
            check_apply_level_supported(0, "snapshot").unwrap_err(),
        ] {
            assert!(is_apply_level_refusal(&err), "{err}");
        }
        assert!(!is_apply_level_refusal(&DbError::Corruption("bad apply level".into())));
        assert!(!is_apply_level_refusal(&DbError::InvalidArgument(
            "stream snapshot chunk has an invalid fencing_term".into()
        )));
    }

    #[test]
    fn supported_range_check() {
        assert!(check_apply_level_supported(APPLY_LEVEL_MIN, "x").is_ok());
        assert!(check_apply_level_supported(APPLY_LEVEL_MAX, "x").is_ok());
        assert!(check_apply_level_supported(APPLY_LEVEL_MAX + 1, "x").is_err());
        assert!(check_apply_level_supported(0, "x").is_err());
    }

    #[test]
    fn scope_selects_semantics_by_entry_level() {
        // Outside any entry: current semantics, highest level.
        assert_eq!(current_apply_level(), APPLY_LEVEL_MAX);
        assert!(apply_semantics_at_least(LEVEL_STRICT_CONTAINER_TEXT));
        assert!(!replicated_apply_below(LEVEL_EXACT_INTERVAL_MULTIPLIER));

        // A migration statement outside Raft: `apply_semantics_at_least` stays current, while
        // `replicated_apply_below` keeps the earlier behaviour, as before apply levels existed.
        {
            let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(apply_semantics_at_least(LEVEL_STRICT_CONTAINER_TEXT));
            assert!(replicated_apply_below(LEVEL_EXACT_INTERVAL_MULTIPLIER));
        }

        // A Multi-Raft entry with no explicit level is an unstamped (level 1) entry.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 7, || {
            assert_eq!(current_apply_level(), APPLY_LEVEL_UNSTAMPED);
            assert!(!apply_semantics_at_least(LEVEL_STRICT_CONTAINER_TEXT));
            assert!(replicated_apply_below(LEVEL_EXACT_INTERVAL_MULTIPLIER));
            {
                let _level = ApplyLevelScope::enter(2);
                assert_eq!(current_apply_level(), 2);
                assert!(apply_semantics_at_least(LEVEL_STRICT_CONTAINER_TEXT));
                assert!(!replicated_apply_below(LEVEL_EXACT_INTERVAL_MULTIPLIER));
            }
            assert_eq!(current_apply_level(), APPLY_LEVEL_UNSTAMPED);
        });
        assert_eq!(current_apply_level(), APPLY_LEVEL_MAX);
    }

    #[test]
    fn state_file_round_trips_and_rejects_corruption() {
        assert_eq!(decode_apply_level_state(&encode_apply_level_state(1)).unwrap(), 1);
        assert_eq!(
            decode_apply_level_state("future_key=9\nactive_level=3\n").unwrap(),
            3,
            "unknown lines are ignored"
        );
        assert!(decode_apply_level_state("active_level=x\n").is_err());
        assert!(decode_apply_level_state("").is_err());

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_apply_level_state_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(APPLY_LEVEL_STATE_FILE);
        assert_eq!(load_apply_level_state(&path).unwrap(), None);
        std::fs::write(&path, encode_apply_level_state(1)).unwrap();
        assert_eq!(load_apply_level_state(&path).unwrap(), Some(1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_level_follows_what_the_peer_advertises() {
        let mut m = BTreeMap::new();
        insert_apply_level_range(&mut m);
        let v = JsonValue::Object(m);
        assert_eq!(reported_apply_level_min(&v), APPLY_LEVEL_MIN);
        assert_eq!(reported_apply_level_max(&v), APPLY_LEVEL_MAX);
        assert_eq!(peer_apply_level_max(&v), APPLY_LEVEL_MAX);
        assert_eq!(peer_apply_level_min(&v), APPLY_LEVEL_MIN);

        // Advertises its ops but no range: predates apply levels, applies level 1.
        let ops_only = obj(r#"{"term":1,"success":true,"supported_ops":["noop"]}"#);
        assert_eq!(reported_apply_level_max(&ops_only), 0);
        assert_eq!(reported_apply_level_min(&ops_only), 0);
        assert_eq!(peer_apply_level_max(&ops_only), APPLY_LEVEL_UNSTAMPED);
        assert_eq!(peer_apply_level_min(&ops_only), APPLY_LEVEL_UNSTAMPED);

        // Advertises nothing: skips unknown commands, supports no level.
        let bare = obj(r#"{"term":1,"success":true}"#);
        assert_eq!(peer_apply_level_max(&bare), 0);
        assert_eq!(peer_apply_level_min(&bare), 0);

        // An advertised range wins over the ops list.
        let future = obj(r#"{"supported_ops":["noop"],"apply_level_min":1,"apply_level_max":3}"#);
        assert_eq!(peer_apply_level_max(&future), 3);
        assert_eq!(peer_apply_level_min(&future), 1);
        let raised = obj(r#"{"supported_ops":["noop"],"apply_level_min":2,"apply_level_max":3}"#);
        assert_eq!(peer_apply_level_min(&raised), 2);
    }

    /// A highest-level override changes every check and every advertised range on its thread,
    /// in both directions, and dropping it restores the build's value.
    #[test]
    fn supported_level_scope_overrides_the_build_maximum_and_restores_it() {
        let next = APPLY_LEVEL_MAX + 1;
        let advertised_max = || {
            let mut m = BTreeMap::new();
            insert_apply_level_range(&mut m);
            reported_apply_level_max(&JsonValue::Object(m))
        };
        assert_eq!(supported_apply_level_max(), APPLY_LEVEL_MAX);
        assert!(check_apply_level_supported(next, "entry").is_err());
        let stamped_next = format!(r#"{{"op":"noop","apply_level":{next}}}"#);
        {
            // A replica of a build whose highest level is one above this build's.
            let _newer = SupportedApplyLevelScope::enter(Some(next));
            assert_eq!(supported_apply_level_max(), next);
            assert_eq!(advertised_max(), next);
            assert!(check_apply_level_supported(next, "entry").is_ok());
            assert_eq!(parse_apply_level_field(&obj(&stamped_next), "entry").unwrap(), next);
            let err = check_apply_level_supported(next + 1, "entry").unwrap_err();
            assert!(is_apply_level_refusal(&err), "{err}");
            assert!(err.to_string().contains(&format!("to {next}")), "{err}");
            {
                // `None` selects this build's value again, inside the override.
                let _build = SupportedApplyLevelScope::enter(None);
                assert_eq!(supported_apply_level_max(), APPLY_LEVEL_MAX);
                assert!(check_apply_level_supported(next, "entry").is_err());
            }
            assert_eq!(supported_apply_level_max(), next);
        }
        assert_eq!(supported_apply_level_max(), APPLY_LEVEL_MAX);
        assert_eq!(advertised_max(), APPLY_LEVEL_MAX);
        assert!(parse_apply_level_field(&obj(&stamped_next), "entry").is_err());
        {
            // A replica capped at the lowest level refuses every level above it.
            let _capped = SupportedApplyLevelScope::enter(Some(APPLY_LEVEL_MIN));
            assert_eq!(advertised_max(), APPLY_LEVEL_MIN);
            assert!(check_apply_level_supported(APPLY_LEVEL_MIN, "entry").is_ok());
            assert!(check_apply_level_supported(APPLY_LEVEL_MIN + 1, "entry").is_err());
        }
        assert!(check_apply_level_override(None).is_ok());
        assert!(check_apply_level_override(Some(APPLY_LEVEL_MIN)).is_ok());
        assert!(check_apply_level_override(Some(next)).is_ok());
        let err = check_apply_level_override(Some(APPLY_LEVEL_MIN - 1)).unwrap_err();
        assert!(err.to_string().contains("apply level"), "{err}");
        // An override may simulate at most the next release, so it cannot open a fence for
        // levels far past this build's.
        assert_eq!(APPLY_LEVEL_OVERRIDE_MAX, next);
        for far in [next + 1, u32::MAX] {
            let err = check_apply_level_override(Some(far)).unwrap_err();
            assert!(is_apply_level_refusal(&err), "{err}");
            assert!(err.to_string().contains(&format!("override {far}")), "{err}");
        }
    }

    /// Every level this build applies records migration statement errors
    /// ([`LEVEL_MIGRATION_STATEMENT_ERRORS`]): recording no longer waits for a higher
    /// apply level, so an unstamped entry, a level-1 entry and an entry of the next release all
    /// record a deterministic migration failure instead of halting. Raising the constant would
    /// bring back the permanent apply halt this ticket removed.
    #[test]
    fn migration_statement_errors_are_recorded_at_every_supported_level() {
        let highest = supported_apply_level_max();
        assert_eq!(highest, APPLY_LEVEL_MAX);
        assert!(
            check_apply_level_supported(LEVEL_MIGRATION_STATEMENT_ERRORS, "entry").is_ok(),
            "this build must apply an entry stamped at LEVEL_MIGRATION_STATEMENT_ERRORS"
        );
        let _next = SupportedApplyLevelScope::enter(Some(APPLY_LEVEL_OVERRIDE_MAX));
        for level in APPLY_LEVEL_MIN..=supported_apply_level_max() {
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 7, || {
                let _level = ApplyLevelScope::enter(level);
                assert!(
                    apply_semantics_at_least(LEVEL_MIGRATION_STATEMENT_ERRORS),
                    "an entry at level {level} must record migration statement errors"
                );
            });
        }
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 8, || {
            assert_eq!(current_apply_level(), APPLY_LEVEL_UNSTAMPED);
            assert!(
                apply_semantics_at_least(LEVEL_MIGRATION_STATEMENT_ERRORS),
                "an unstamped entry must record migration statement errors"
            );
        });
    }

    /// Open-time level-1 view replay uses [`LegacyEqverViewReplayGuard`], which disables ONLY
    /// equal-version span replace and global MV retraction without setting `CURRENT_APPLY_LEVEL`
    /// or flipping any unrelated level-2 gate (matching dev's unscoped open-time replay).
    #[test]
    fn legacy_eqver_view_replay_guard_does_not_set_broad_apply_level_scope() {
        assert_eq!(scoped_apply_level(), None);
        assert!(equal_version_span_replace_active());
        assert!(global_mv_retraction_active());
        assert!(!legacy_payload_hydration_classifier_active());
        assert!(apply_semantics_at_least(LEVEL_EXACT_INTERVAL_MULTIPLIER));
        assert!(!replicated_apply_below(LEVEL_EXACT_INTERVAL_MULTIPLIER));

        {
            let _guard = LegacyEqverViewReplayGuard::enter(true);
            assert_eq!(
                scoped_apply_level(),
                None,
                "narrow replay guard must never enter a broad ApplyLevelScope"
            );
            assert!(
                !legacy_payload_hydration_classifier_active(),
                "unrelated payload hydration classifier must stay untouched during open-time replay"
            );
            assert!(
                apply_semantics_at_least(LEVEL_EXACT_INTERVAL_MULTIPLIER),
                "unrelated level-2 gates must keep dev replay semantics"
            );
            assert!(
                !replicated_apply_below(LEVEL_EXACT_INTERVAL_MULTIPLIER),
                "replicated_apply_below must remain false for unrelated gates"
            );
            assert!(
                !equal_version_span_replace_active(),
                "equal-version span replace must obey legacy level-1 semantics under guard"
            );
            assert!(
                !global_mv_retraction_active(),
                "global MV retraction must obey legacy level-1 semantics under guard"
            );
        }

        assert_eq!(scoped_apply_level(), None);
        assert!(equal_version_span_replace_active());
        assert!(global_mv_retraction_active());
    }

    #[test]
    fn hastoken_legacy_forwards_to_pool_helpers_without_changing_other_gates() {
        use std::sync::{Arc, Barrier};

        let caller_tid = std::thread::current().id();
        let observe_helper = || {
            // Barrier(2) over 2 workers / 2 tasks forces exactly one task onto a pool helper
            // thread and one onto the caller thread, proving helper-thread execution even on a
            // 1-vCPU runner (ScopedWorkerPool::global() clamps to >= 2 helper threads).
            let barrier = Arc::new(Barrier::new(2));
            let rows = crate::query::morsel::run_scoped_map(2, 2, |_| {
                barrier.wait();
                (
                    std::thread::current().id(),
                    hastoken_legacy_for_current_thread(),
                    current_apply_level(),
                    apply_semantics_at_least(LEVEL_REGEX_ADJACENT_EMPTY_MATCH_SKIP),
                    replicated_apply_below(LEVEL_REGEX_ADJACENT_EMPTY_MATCH_SKIP),
                    replicated_apply_below(LEVEL_INTERVAL_COUNT_CHECKS),
                    replicated_apply_below(LEVEL_EXACT_INTERVAL_MULTIPLIER),
                    replicated_apply_below(LEVEL_IN_SUBQUERY_DECLARED_OPERAND_INDEX),
                    replicated_apply_below(LEVEL_STRICT_CONTAINER_TEXT),
                )
            });
            let helper_rows: Vec<_> = rows.into_iter().filter(|r| r.0 != caller_tid).collect();
            assert_eq!(
                helper_rows.len(),
                1,
                "expected exactly one task to execute on a helper thread"
            );
            let r = helper_rows[0];
            (r.1, r.2, r.3, r.4, r.5, r.6, r.7, r.8)
        };

        // Outside any entry: helper sees default semantics for hasToken and all other gates.
        assert_eq!(
            observe_helper(),
            (false, APPLY_LEVEL_MAX, true, false, false, false, false, false)
        );

        // Migration statement outside Raft: helper inherits hasToken legacy ONLY; every other
        // apply-level gate keeps its existing dev helper-thread behaviour.
        {
            let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
            assert_eq!(
                observe_helper(),
                (true, APPLY_LEVEL_MAX, true, false, false, false, false, false)
            );
        }

        // Multi-Raft entry: unstamped and level 1 forward hasToken legacy to helper threads
        // without changing any other level-2 gate on helpers; level 2 turns hasToken legacy off.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 7, || {
            assert_eq!(
                observe_helper(),
                (true, APPLY_LEVEL_MAX, true, false, false, false, false, false)
            );
            {
                let _level = ApplyLevelScope::enter(LEVEL_HASTOKEN_CASE_SENSITIVE - 1);
                assert_eq!(
                    observe_helper(),
                    (true, APPLY_LEVEL_MAX, true, false, false, false, false, false)
                );
            }
            {
                let _level = ApplyLevelScope::enter(LEVEL_HASTOKEN_CASE_SENSITIVE);
                assert_eq!(
                    observe_helper(),
                    (false, APPLY_LEVEL_MAX, true, false, false, false, false, false)
                );
            }
        });

        // After leaving all scopes, pooled helpers are cleanly restored to default semantics.
        assert_eq!(
            observe_helper(),
            (false, APPLY_LEVEL_MAX, true, false, false, false, false, false)
        );
    }

    #[test]
    fn scoped_worker_pool_forwards_legacy_quoted_tuple_fields_at_level_1() {
        use crate::query::morsel::ScopedWorkerPool;
        use crate::storage::custom_tables::CustomColType;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Barrier;

        let pool = ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        // Level-1 replicated entry: pool helper thread must observe
        // `legacy_quoted_tuple_fields_active() == true` and parse Tuple types with level-1 rules
        // (rejecting quoted field names and keeping legacy whitespace-split handling).
        let helper_checked_l1 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 11, || {
            let _level = ApplyLevelScope::enter(LEVEL_QUOTED_TUPLE_DDL_FIELD_NAMES - 1);
            assert!(legacy_quoted_tuple_fields_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_quoted_tuple_fields_active());
                assert!(
                    CustomColType::parse_ch_type(r#"Tuple("a b" Int64, `c, d` String)"#).is_err(),
                    "level-1 worker must reject quoted Tuple field names"
                );
                assert_eq!(
                    CustomColType::parse_ch_type("Tuple(a(b) Int64)").unwrap(),
                    CustomColType::Tuple(vec![CustomColType::Int64]),
                    "level-1 worker must keep legacy whitespace-split Tuple field parsing"
                );
                if std::thread::current().id() != caller_tid {
                    helper_checked_l1.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(
            helper_checked_l1.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 1"
        );

        // Level-2 replicated entry: helper thread must see the restored (false) flag and use
        // level-2 quoted-field Tuple parsing.
        let helper_checked_l2 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 12, || {
            let _level = ApplyLevelScope::enter(LEVEL_QUOTED_TUPLE_DDL_FIELD_NAMES);
            assert!(!legacy_quoted_tuple_fields_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_quoted_tuple_fields_active());
                assert_eq!(
                    CustomColType::parse_ch_type(r#"Tuple("a b" Int64, `c, d` String)"#).unwrap(),
                    CustomColType::Tuple(vec![CustomColType::Int64, CustomColType::String]),
                    "level-2 worker must accept quoted Tuple field names"
                );
                assert!(
                    CustomColType::parse_ch_type("Tuple(a(b) Int64)").is_err(),
                    "level-2 worker must reject invalid unquoted Tuple field names with parens"
                );
                if std::thread::current().id() != caller_tid {
                    helper_checked_l2.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(
            helper_checked_l2.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 2"
        );
    }

    #[test]
    fn scoped_worker_pool_forwards_legacy_datetime64_and_pg_compat_gates_at_level_1() {
        use crate::query::executor::eval_cast_value;
        use crate::query::morsel::ScopedWorkerPool;
        use crate::storage::custom_tables::CustomColType;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Barrier;

        let pool = ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        let helper_checked_l1 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 21, || {
            let _level = ApplyLevelScope::enter(LEVEL_PG_ARRAY_CAST_AND_QUANTIFIED - 1);
            assert!(legacy_strict_datetime64_range_active());
            assert!(legacy_pg_array_cast_and_quantified_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_strict_datetime64_range_active());
                assert!(legacy_pg_array_cast_and_quantified_active());
                assert!(
                    CustomColType::parse_ch_type("pg_catalog.int4[]").is_err(),
                    "level-1 worker must reject pg_catalog.int4[]"
                );
                assert!(
                    CustomColType::parse_ch_type("Int64[]").is_err(),
                    "level-1 worker must reject T[] array syntax"
                );
                assert_eq!(
                    eval_cast_value(JsonValue::String("[1,2]".into()), "Array(Int64)").unwrap(),
                    JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Int(2)]),
                    "level-1 worker must preserve JSON array text parsing"
                );
                assert_eq!(
                    eval_cast_value(JsonValue::String("{1,2}".into()), "Array(Int64)").unwrap(),
                    JsonValue::Array(vec![JsonValue::String("{1,2}".into())]),
                    "level-1 worker must not parse PG curly array literals"
                );
                if std::thread::current().id() != caller_tid {
                    helper_checked_l1.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(
            helper_checked_l1.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 1"
        );

        let helper_checked_l2 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 22, || {
            let _level = ApplyLevelScope::enter(LEVEL_PG_ARRAY_CAST_AND_QUANTIFIED);
            assert!(!legacy_strict_datetime64_range_active());
            assert!(!legacy_pg_array_cast_and_quantified_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_strict_datetime64_range_active());
                assert!(!legacy_pg_array_cast_and_quantified_active());
                assert_eq!(
                    CustomColType::parse_ch_type("pg_catalog.int4[]").unwrap(),
                    CustomColType::Array(Box::new(CustomColType::Int32))
                );
                assert_eq!(
                    eval_cast_value(JsonValue::String("{1,2}".into()), "Array(Int64)").unwrap(),
                    JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Int(2)])
                );
                if std::thread::current().id() != caller_tid {
                    helper_checked_l2.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(
            helper_checked_l2.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 2"
        );
    }

    #[test]
    fn worker_pool_forwards_legacy_uint64_literals_and_json() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();
        let helper_checked_l1 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 13, || {
            let _level = ApplyLevelScope::enter(APPLY_LEVEL_MIN);
            assert!(legacy_uint64_literals_and_json_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_uint64_literals_and_json_active());
                let parsed = crate::codec::json::parse("18446744073709551615").unwrap();
                assert!(
                    matches!(parsed, JsonValue::Float(_)),
                    "level-1 worker must parse >i64::MAX JSON integers as Float, got {parsed:?}"
                );
                assert!(
                    crate::query::parser::parse_query("SELECT 18446744073709551615").is_err(),
                    "level-1 worker must reject >i64::MAX SQL integer literals"
                );
                if std::thread::current().id() != caller_tid {
                    helper_checked_l1.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(
            helper_checked_l1.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 1"
        );
    }

    #[test]
    fn worker_pool_forwards_legacy_cast_target_widening() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();
        let helper_checked_l1 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 14, || {
            let _level = ApplyLevelScope::enter(APPLY_LEVEL_MIN);
            assert!(legacy_cast_target_widening_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_cast_target_widening_active());
                assert_eq!(
                    crate::query::executor::normalize_cast_target_type("pg_catalog.int4"),
                    "pg_catalog.int4",
                    "level-1 worker must preserve raw pg_catalog.int4 cast target"
                );
                assert_eq!(
                    crate::query::executor::normalize_cast_target_type("regclass"),
                    "regclass",
                    "level-1 worker must preserve raw regclass cast target"
                );
                if std::thread::current().id() != caller_tid {
                    helper_checked_l1.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(
            helper_checked_l1.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 1"
        );
    }

    #[test]
    fn worker_pool_forwards_legacy_sql_ordinal_and_alias_rules_at_level_1_2_and_clears_at_level_3() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_SQL_ORDINAL_AND_ALIAS_RULES, 3);
        // Direct statements and standalone migrations (`ReplicatedApplyGuard` without a Raft
        // `ApplyLevelScope`) run at level 3 (not legacy).
        assert!(!legacy_sql_ordinal_and_alias_rules_active());
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(1);
            assert!(
                !legacy_sql_ordinal_and_alias_rules_active(),
                "standalone ReplicatedApplyGuard (migrations) must run at level 3"
            );
            let _l1 = ApplyLevelScope::enter(1);
            assert!(
                legacy_sql_ordinal_and_alias_rules_active(),
                "ReplicatedApplyGuard + ApplyLevelScope(1) must activate legacy rules"
            );
        }

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        for level in [1u32, 2u32] {
            let helper_checked = AtomicBool::new(false);
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 40 + u64::from(level), || {
                let _level = ApplyLevelScope::enter(level);
                assert!(legacy_sql_ordinal_and_alias_rules_active());
                let worker_ctx = capture_worker_apply_context();
                let barrier = Barrier::new(2);
                pool.run_scoped_limited(2, 2, |_| {
                    barrier.wait();
                    assert!(legacy_sql_ordinal_and_alias_rules_active());
                    if std::thread::current().id() != caller_tid {
                        helper_checked.store(true, Ordering::SeqCst);
                    }
                });
                let worker_saw = std::thread::spawn(move || {
                    with_worker_apply_context(worker_ctx, legacy_sql_ordinal_and_alias_rules_active)
                })
                .join()
                .unwrap();
                assert!(worker_saw);
            });
            assert!(helper_checked.load(Ordering::SeqCst));
        }

        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 43, || {
            let _level = ApplyLevelScope::enter(LEVEL_SQL_ORDINAL_AND_ALIAS_RULES);
            assert!(!legacy_sql_ordinal_and_alias_rules_active());
            let worker_ctx = capture_worker_apply_context();
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_sql_ordinal_and_alias_rules_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
            let worker_saw_l3 = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, legacy_sql_ordinal_and_alias_rules_active)
            })
            .join()
            .unwrap();
            assert!(!worker_saw_l3);
        });
        assert!(helper_checked_l3.load(Ordering::SeqCst));
        assert!(!legacy_sql_ordinal_and_alias_rules_active());
    }

    #[test]
    fn worker_pool_forwards_legacy_tuple_element_object_at_level_2_and_clears_at_level_3() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_TUPLE_ELEMENT_STRUCT_OBJECT, 3);
        assert_eq!(LEVEL_LEFT_JOIN_LC_NULLABLE_COUNT, 3);
        assert_eq!(LEVEL_MINMAX_SKIP_NAN, 3);
        assert!(!legacy_tuple_element_object_active());
        assert!(!legacy_left_join_lc_nullable_count_active());
        assert!(!legacy_minmax_skip_nan_active());
        assert_eq!(LEVEL_RLS_BEFORE_COLUMN_ALIASES, 3);
        assert!(!legacy_rls_on_column_aliases_active());

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        let helper_checked_l2 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 31, || {
            let _level = ApplyLevelScope::enter(LEVEL_TUPLE_ELEMENT_STRUCT_OBJECT - 1);
            assert!(legacy_tuple_element_object_active());
            assert!(legacy_left_join_lc_nullable_count_active());
            assert!(legacy_rls_on_column_aliases_active());
            let worker_ctx = capture_worker_apply_context();
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_tuple_element_object_active());
                assert!(legacy_left_join_lc_nullable_count_active());
                assert!(legacy_minmax_skip_nan_active());
                assert!(legacy_rls_on_column_aliases_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l2.store(true, Ordering::SeqCst);
                }
            });
            let worker_saw_l2 = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, || {
                    legacy_tuple_element_object_active()
                        && legacy_left_join_lc_nullable_count_active()
                        && legacy_minmax_skip_nan_active()
                        && legacy_rls_on_column_aliases_active()
                })
            })
            .join()
            .unwrap();
            assert!(
                worker_saw_l2,
                "with_worker_apply_context must preserve level-2 legacy TUPLEELEMENT flag"
            );
        });
        assert!(
            helper_checked_l2.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 2"
        );

        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 32, || {
            let _level = ApplyLevelScope::enter(LEVEL_TUPLE_ELEMENT_STRUCT_OBJECT);
            assert!(!legacy_tuple_element_object_active());
            assert!(!legacy_left_join_lc_nullable_count_active());
            assert!(!legacy_rls_on_column_aliases_active());
            let worker_ctx = capture_worker_apply_context();
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_tuple_element_object_active());
                assert!(!legacy_left_join_lc_nullable_count_active());
                assert!(!legacy_minmax_skip_nan_active());
                assert!(!legacy_rls_on_column_aliases_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
            let worker_saw_l3 = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, || {
                    legacy_tuple_element_object_active()
                        || legacy_left_join_lc_nullable_count_active()
                        || legacy_minmax_skip_nan_active()
                        || legacy_rls_on_column_aliases_active()
                })
            })
            .join()
            .unwrap();
            assert!(
                !worker_saw_l3,
                "with_worker_apply_context must clear legacy TUPLEELEMENT flag at level 3"
            );
        });
        assert!(
            helper_checked_l3.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 3"
        );

        // Standalone single-node migrations enter `ReplicatedApplyGuard::enter(0)` outside
        // Multi-Raft (no `ApplyLevelScope`), so `legacy_left_join_lc_nullable_count_active()`
        // and `legacy_rls_on_column_aliases_active()` must stay false on both the caller thread
        // and scoped worker threads.
        let helper_checked_mig = AtomicBool::new(false);
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(!legacy_left_join_lc_nullable_count_active());
            assert!(!legacy_minmax_skip_nan_active());
            assert!(!legacy_rls_on_column_aliases_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_left_join_lc_nullable_count_active());
                assert!(!legacy_minmax_skip_nan_active());
                assert!(!legacy_rls_on_column_aliases_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_mig.store(true, Ordering::SeqCst);
                }
            });
        }
        assert!(
            helper_checked_mig.load(Ordering::SeqCst),
            "standalone migration check must execute on a ScopedWorkerPool helper thread"
        );
    }

    #[test]
    fn worker_pool_forwards_legacy_lake_reader_and_standalone_migrate_uses_level_3() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_LAKE_READER_V3, 3);
        assert_eq!(LEVEL_ICEBERG_STAGED_COMMIT, 3);
        assert!(!legacy_lake_reader_active());
        assert!(apply_semantics_at_least_forwarded(LEVEL_ICEBERG_STAGED_COMMIT));

        let caller_tid = std::thread::current().id();

        // Standalone migrate enters `ReplicatedApplyScope` without a Raft entry / `ApplyLevelScope`
        // and must stay on level-3 semantics (never downgraded by `replicated_apply_below`).
        let helper_checked_migrate = AtomicBool::new(false);
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(!legacy_lake_reader_active());
            assert!(apply_semantics_at_least_forwarded(LEVEL_ICEBERG_STAGED_COMMIT));
            let barrier = Barrier::new(2);
            crate::query::morsel::run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_lake_reader_active());
                assert!(apply_semantics_at_least_forwarded(LEVEL_ICEBERG_STAGED_COMMIT));
                if std::thread::current().id() != caller_tid {
                    helper_checked_migrate.store(true, Ordering::SeqCst);
                }
            });
        }
        assert!(helper_checked_migrate.load(Ordering::SeqCst));

        // Multi-Raft levels 1 and 2 must activate legacy lake/Iceberg behavior and forward to workers.
        for level in [1u32, 2u32] {
            let helper_checked = AtomicBool::new(false);
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 40 + u64::from(level), || {
                let _level = ApplyLevelScope::enter(level);
                assert!(legacy_lake_reader_active());
                assert!(!apply_semantics_at_least_forwarded(LEVEL_ICEBERG_STAGED_COMMIT));
                let worker_ctx = capture_worker_apply_context();
                let barrier = Barrier::new(2);
                crate::query::morsel::run_scoped_limited(2, 2, |_| {
                    barrier.wait();
                    assert!(legacy_lake_reader_active());
                    assert!(!apply_semantics_at_least_forwarded(LEVEL_ICEBERG_STAGED_COMMIT));
                    if std::thread::current().id() != caller_tid {
                        helper_checked.store(true, Ordering::SeqCst);
                    }
                });
                let worker_saw_legacy = std::thread::spawn(move || {
                    with_worker_apply_context(worker_ctx, || {
                        (
                            legacy_lake_reader_active(),
                            apply_semantics_at_least_forwarded(LEVEL_ICEBERG_STAGED_COMMIT),
                        )
                    })
                })
                .join()
                .unwrap();
                assert_eq!(worker_saw_legacy, (true, false));
            });
            assert!(helper_checked.load(Ordering::SeqCst));
        }

        // Multi-Raft level 3 must deactivate legacy lake/Iceberg behavior on caller and workers.
        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 43, || {
            let _level = ApplyLevelScope::enter(LEVEL_LAKE_READER_V3);
            assert!(!legacy_lake_reader_active());
            assert!(apply_semantics_at_least_forwarded(LEVEL_ICEBERG_STAGED_COMMIT));
            let worker_ctx = capture_worker_apply_context();
            let barrier = Barrier::new(2);
            crate::query::morsel::run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_lake_reader_active());
                assert!(apply_semantics_at_least_forwarded(LEVEL_ICEBERG_STAGED_COMMIT));
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
            let worker_saw_l3 = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, || {
                    (
                        legacy_lake_reader_active(),
                        apply_semantics_at_least_forwarded(LEVEL_ICEBERG_STAGED_COMMIT),
                    )
                })
            })
            .join()
            .unwrap();
            assert_eq!(worker_saw_l3, (false, true));
        });
        assert!(helper_checked_l3.load(Ordering::SeqCst));
    }

    #[test]
    fn worker_pool_forwards_level3_iceberg_gzip_flag_and_preserves_direct_migrations() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_ICEBERG_GZIP_METADATA, 3);
        assert!(!legacy_iceberg_gzip_metadata_active());

        // Single-node migration (ReplicatedApplyGuard without an ApplyLevelScope) must keep
        // direct level-3 gzip metadata decoding active.
        {
            let _migration_guard = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(
                !legacy_iceberg_gzip_metadata_active(),
                "apply_semantics_at_least must keep gzip decoding enabled outside ApplyLevelScope"
            );
        }

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        let helper_checked_l2 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 41, || {
            let _level = ApplyLevelScope::enter(LEVEL_ICEBERG_GZIP_METADATA - 1);
            assert!(legacy_iceberg_gzip_metadata_active());
            let worker_ctx = capture_worker_apply_context();
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_iceberg_gzip_metadata_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l2.store(true, Ordering::SeqCst);
                }
            });
            let seen_l2 = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, legacy_iceberg_gzip_metadata_active)
            })
            .join()
            .unwrap();
            assert!(seen_l2);
        });
        assert!(helper_checked_l2.load(Ordering::SeqCst));

        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 42, || {
            let _level = ApplyLevelScope::enter(LEVEL_ICEBERG_GZIP_METADATA);
            assert!(!legacy_iceberg_gzip_metadata_active());
            let worker_ctx = capture_worker_apply_context();
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_iceberg_gzip_metadata_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
            let seen_l3 = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, legacy_iceberg_gzip_metadata_active)
            })
            .join()
            .unwrap();
            assert!(!seen_l3);
        });
        assert!(helper_checked_l3.load(Ordering::SeqCst));
    }

    #[test]
    fn worker_pool_forwards_legacy_analyze_table_scoped_role_at_level_2_and_clears_at_level_3() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_ANALYZE_TABLE_SCOPED_ROLE, 3);
        assert!(!legacy_analyze_table_scoped_role_active());

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        let helper_checked_l2 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 41, || {
            let _level = ApplyLevelScope::enter(LEVEL_ANALYZE_TABLE_SCOPED_ROLE - 1);
            assert!(legacy_analyze_table_scoped_role_active());
            let worker_ctx = capture_worker_apply_context();
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_analyze_table_scoped_role_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l2.store(true, Ordering::SeqCst);
                }
            });
            let worker_saw_l2 = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, legacy_analyze_table_scoped_role_active)
            })
            .join()
            .unwrap();
            assert!(
                worker_saw_l2,
                "with_worker_apply_context must preserve level-2 legacy ANALYZE TABLE flag"
            );
        });
        assert!(
            helper_checked_l2.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 2"
        );

        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 42, || {
            let _level = ApplyLevelScope::enter(LEVEL_ANALYZE_TABLE_SCOPED_ROLE);
            assert!(!legacy_analyze_table_scoped_role_active());
            let worker_ctx = capture_worker_apply_context();
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_analyze_table_scoped_role_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
            let worker_saw_l3 = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, legacy_analyze_table_scoped_role_active)
            })
            .join()
            .unwrap();
            assert!(
                !worker_saw_l3,
                "with_worker_apply_context must clear legacy ANALYZE TABLE flag at level 3"
            );
        });
        assert!(
            helper_checked_l3.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 3"
        );
    }

    #[test]
    fn legacy_analyze_table_scoped_role_stays_off_for_standalone_migrations_and_active_at_levels_1_and_2() {
        assert!(!legacy_analyze_table_scoped_role_active());

        // Standalone migrations set `in_replicated_apply() == true` without an enclosing
        // Multi-Raft `ApplyLevelScope` (`scoped_apply_level().is_none()`); they must run at
        // level-3 scoped semantics rather than pre-level-3 unscoped v1.13.2 rules.
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(crate::engine::in_replicated_apply());
            assert!(!in_scoped_apply_level());
            assert!(
                !legacy_analyze_table_scoped_role_active(),
                "standalone migration must not activate pre-level-3 ANALYZE TABLE behavior"
            );
            let snap = capture_apply_context();
            assert!(!snap.legacy_analyze_table_scoped_role);
            let worker_legacy = std::thread::spawn(move || {
                with_apply_context(snap, legacy_analyze_table_scoped_role_active)
            })
            .join()
            .unwrap();
            assert!(!worker_legacy);
        }

        // Multi-Raft apply entries at levels 1 and 2 must keep pre-level-3 parity (both with and
        // without `ReplicatedApplyGuard`), while level 3 activates scoped rules.
        for level in [1u32, 2u32] {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            let _level = ApplyLevelScope::enter(level);
            assert!(
                legacy_analyze_table_scoped_role_active(),
                "Multi-Raft apply level {level} must activate pre-level-3 ANALYZE TABLE parity"
            );
        }
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            let _level = ApplyLevelScope::enter(LEVEL_ANALYZE_TABLE_SCOPED_ROLE);
            assert!(
                !legacy_analyze_table_scoped_role_active(),
                "Multi-Raft apply level 3 must enforce scoped ANALYZE TABLE rules"
            );
        }
    }

    #[test]
    fn level_3_constants_and_worker_forwarding_for_voice_and_vector_width() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_VOICE_TELEMETRY_NULLS, 3);
        assert_eq!(LEVEL_ROLLUP_BUDGET_AND_VALIDATION, 3);
        assert_eq!(LEVEL_AUDIO_PCM_ALIASES, 3);
        assert_eq!(LEVEL_AUDIO_CEIL_END_MS, 3);
        assert_eq!(LEVEL_VECTOR_WIDTH_MISMATCH_ERROR, 3);

        assert!(!legacy_voice_telemetry_defaults_active());
        assert!(!legacy_vector_width_mismatch_active());

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        for legacy_lvl in [1u32, 2u32] {
            let helper_checked = AtomicBool::new(false);
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 40 + legacy_lvl as u64, || {
                let _level = ApplyLevelScope::enter(legacy_lvl);
                assert!(legacy_voice_telemetry_defaults_active());
                assert!(legacy_vector_width_mismatch_active());
                let worker_ctx = capture_worker_apply_context();
                let barrier = Barrier::new(2);
                pool.run_scoped_limited(2, 2, |_| {
                    barrier.wait();
                    assert!(legacy_voice_telemetry_defaults_active());
                    assert!(legacy_vector_width_mismatch_active());
                    if std::thread::current().id() != caller_tid {
                        helper_checked.store(true, Ordering::SeqCst);
                    }
                });
                let (w_voice, w_vec) = std::thread::spawn(move || {
                    with_worker_apply_context(worker_ctx, || {
                        (
                            legacy_voice_telemetry_defaults_active(),
                            legacy_vector_width_mismatch_active(),
                        )
                    })
                })
                .join()
                .unwrap();
                assert!(w_voice, "worker must inherit legacy voice flag at level {legacy_lvl}");
                assert!(w_vec, "worker must inherit legacy vector width flag at level {legacy_lvl}");
            });
            assert!(
                helper_checked.load(Ordering::SeqCst),
                "regression test must run on ScopedWorkerPool helper at level {legacy_lvl}"
            );
        }

        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 43, || {
            let _level = ApplyLevelScope::enter(3);
            assert!(!legacy_voice_telemetry_defaults_active());
            assert!(!legacy_vector_width_mismatch_active());
            let worker_ctx = capture_worker_apply_context();
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_voice_telemetry_defaults_active());
                assert!(!legacy_vector_width_mismatch_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
            let (w_voice, w_vec) = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, || {
                    (
                        legacy_voice_telemetry_defaults_active(),
                        legacy_vector_width_mismatch_active(),
                    )
                })
            })
            .join()
            .unwrap();
            assert!(!w_voice);
            assert!(!w_vec);
        });
        assert!(helper_checked_l3.load(Ordering::SeqCst));

        // Standalone migration / non-Raft ReplicatedApplyGuard (scoped_apply_level() == None)
        // must keep level-3 semantics rather than downgrading to legacy level-1/2 behavior.
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(scoped_apply_level().is_none());
            assert!(!legacy_voice_telemetry_defaults_active());
            assert!(!legacy_vector_width_mismatch_active());
        }
    }

    #[test]
    fn gdpr_branch_overlay_erasure_gate_uses_level_3_and_propagates_to_workers() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Barrier;

        assert_eq!(LEVEL_GDPR_BRANCH_OVERLAY_ERASURE, 3);
        assert!(!legacy_gdpr_branch_overlay_erasure_active());
        {
            // Standalone migrations enter `ReplicatedApplyGuard` with no `ApplyLevelScope` and must
            // still execute at level 3.
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(!legacy_gdpr_branch_overlay_erasure_active());
        }

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        for legacy_lvl in [1u32, LEVEL_GDPR_BRANCH_OVERLAY_ERASURE - 1] {
            let helper_checked = AtomicBool::new(false);
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, u64::from(legacy_lvl), || {
                let _level = ApplyLevelScope::enter(legacy_lvl);
                assert!(legacy_gdpr_branch_overlay_erasure_active());
                let snap = capture_apply_context();
                assert!(snap.is_active());
                let worker_ctx = capture_worker_apply_context();
                let barrier = Barrier::new(2);
                pool.run_scoped_limited(2, 2, |_| {
                    barrier.wait();
                    assert!(legacy_gdpr_branch_overlay_erasure_active());
                    if std::thread::current().id() != caller_tid {
                        helper_checked.store(true, Ordering::SeqCst);
                    }
                });
                let worker_saw_snap = std::thread::spawn(move || {
                    with_apply_context(snap, legacy_gdpr_branch_overlay_erasure_active)
                })
                .join()
                .unwrap();
                assert!(
                    worker_saw_snap,
                    "with_apply_context must preserve legacy branch-overlay erasure flag at level {legacy_lvl}"
                );
                let worker_saw_ctx = std::thread::spawn(move || {
                    with_worker_apply_context(worker_ctx, legacy_gdpr_branch_overlay_erasure_active)
                })
                .join()
                .unwrap();
                assert!(
                    worker_saw_ctx,
                    "with_worker_apply_context must preserve legacy branch-overlay erasure flag at level {legacy_lvl}"
                );
            });
            assert!(
                helper_checked.load(Ordering::SeqCst),
                "regression test must execute on a ScopedWorkerPool helper thread at level {legacy_lvl}"
            );
        }

        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 33, || {
            let _level = ApplyLevelScope::enter(LEVEL_GDPR_BRANCH_OVERLAY_ERASURE);
            assert!(!legacy_gdpr_branch_overlay_erasure_active());
            let snap = capture_apply_context();
            let worker_ctx = capture_worker_apply_context();
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_gdpr_branch_overlay_erasure_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
            let worker_saw_snap = std::thread::spawn(move || {
                with_apply_context(snap, legacy_gdpr_branch_overlay_erasure_active)
            })
            .join()
            .unwrap();
            assert!(
                !worker_saw_snap,
                "with_apply_context must clear legacy branch-overlay erasure flag at level 3"
            );
            let worker_saw_ctx = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, legacy_gdpr_branch_overlay_erasure_active)
            })
            .join()
            .unwrap();
            assert!(
                !worker_saw_ctx,
                "with_worker_apply_context must clear legacy branch-overlay erasure flag at level 3"
            );
        });
        assert!(
            helper_checked_l3.load(Ordering::SeqCst),
            "regression test must execute on a ScopedWorkerPool helper thread at level 3"
        );
    }

    #[test]
    fn worker_pool_forwards_level3_voice_sql_and_decimal_flags_below_level3() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        let snapshot_flags = || {
            (
                legacy_voice_session_all_match_auth_active(),
                legacy_bool_identity_literal_fold_active(),
                legacy_strict_temporal_timezone_arg_active(),
                legacy_uint64_truthiness_active(),
                legacy_decimal_string_row_fallback_active(),
            )
        };
        let all_level3 = (false, false, false, false, false);
        let all_legacy = (true, true, true, true, true);
        assert_eq!(snapshot_flags(), all_level3, "direct execution must run at level 3");

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        // Standalone migrations enter ReplicatedApplyGuard without an ApplyLevelScope and must
        // keep level-3 semantics (never falling back to v1.13.2 level-1/2 behavior).
        {
            let _standalone_mig = crate::engine::ReplicatedApplyGuard::enter(1);
            assert_eq!(
                snapshot_flags(),
                all_level3,
                "standalone ReplicatedApplyGuard must run at level 3"
            );

            let mig_helper_ran = AtomicBool::new(false);
            let mig_barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                mig_barrier.wait();
                assert_eq!(
                    snapshot_flags(),
                    all_level3,
                    "standalone ReplicatedApplyGuard pool helper must run at level 3"
                );
                if std::thread::current().id() != caller_tid {
                    mig_helper_ran.store(true, Ordering::SeqCst);
                }
            });
            assert!(
                mig_helper_ran.load(Ordering::SeqCst),
                "expected ScopedWorkerPool helper execution under standalone ReplicatedApplyGuard"
            );
            let morsel_flags = crate::query::morsel::run_scoped_map(2, 4, |_| snapshot_flags());
            assert!(
                morsel_flags.iter().all(|f| *f == all_level3),
                "standalone ReplicatedApplyGuard morsel workers must run at level 3"
            );
        }

        for (lvl, expected) in [
            (1u32, all_legacy),
            (2u32, all_legacy),
            (3u32, all_level3),
        ] {
            let helper_ran = AtomicBool::new(false);
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 40 + u64::from(lvl), || {
                let _scope = ApplyLevelScope::enter(lvl);
                assert_eq!(snapshot_flags(), expected, "caller mismatch at level {lvl}");
                let worker_ctx = capture_worker_apply_context();
                let barrier = Barrier::new(2);
                pool.run_scoped_limited(2, 2, |_| {
                    barrier.wait();
                    assert_eq!(snapshot_flags(), expected, "pool helper mismatch at level {lvl}");
                    if std::thread::current().id() != caller_tid {
                        helper_ran.store(true, Ordering::SeqCst);
                    }
                });
                let morsel_flags = crate::query::morsel::run_scoped_map(2, 4, |_| snapshot_flags());
                assert!(
                    morsel_flags.iter().all(|f| *f == expected),
                    "morsel worker mismatch at level {lvl}"
                );
                let worker_saw = std::thread::spawn(move || {
                    with_worker_apply_context(worker_ctx, snapshot_flags)
                })
                .join()
                .unwrap();
                assert_eq!(
                    worker_saw, expected,
                    "with_worker_apply_context mismatch at level {lvl}"
                );
            });
            assert!(
                helper_ran.load(Ordering::SeqCst),
                "expected ScopedWorkerPool helper execution at level {lvl}"
            );
        }
    }

    #[test]
    fn worker_pool_forwards_legacy_span_policy_before_prefilter_and_clears_at_level_3() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_SPAN_POLICY_BEFORE_PREFILTER, 3);
        assert!(!legacy_span_policy_before_prefilter_active());

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        for level in [1u32, 2u32] {
            let helper_checked = AtomicBool::new(false);
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 50 + u64::from(level), || {
                let _level = ApplyLevelScope::enter(level);
                assert!(legacy_span_policy_before_prefilter_active());
                let worker_ctx = capture_worker_apply_context();
                let barrier = Barrier::new(2);
                pool.run_scoped_limited(2, 2, |_| {
                    barrier.wait();
                    assert!(legacy_span_policy_before_prefilter_active());
                    if std::thread::current().id() != caller_tid {
                        helper_checked.store(true, Ordering::SeqCst);
                    }
                });
                let saw_legacy = std::thread::spawn(move || {
                    with_worker_apply_context(
                        worker_ctx,
                        legacy_span_policy_before_prefilter_active,
                    )
                })
                .join()
                .unwrap();
                assert!(saw_legacy, "level={level} must preserve legacy span prefilter flag");
            });
            assert!(
                helper_checked.load(Ordering::SeqCst),
                "level={level}: helper thread must run"
            );
        }

        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 53, || {
            let _level = ApplyLevelScope::enter(LEVEL_SPAN_POLICY_BEFORE_PREFILTER);
            assert!(!legacy_span_policy_before_prefilter_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_span_policy_before_prefilter_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(helper_checked_l3.load(Ordering::SeqCst));

        // Standalone migrations outside Multi-Raft run at level 3.
        let helper_checked_mig = AtomicBool::new(false);
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(!legacy_span_policy_before_prefilter_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_span_policy_before_prefilter_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_mig.store(true, Ordering::SeqCst);
                }
            });
        }
        assert!(helper_checked_mig.load(Ordering::SeqCst));
    }

    #[test]
    fn worker_pool_forwards_level3_merge_combinator_gate() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Barrier;

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        assert!(!legacy_merge_combinator_check_active());

        let helper_checked_l2 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 33, || {
            let _level = ApplyLevelScope::enter(2);
            assert!(legacy_merge_combinator_check_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_merge_combinator_check_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l2.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(helper_checked_l2.load(Ordering::SeqCst));

        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 34, || {
            let _level = ApplyLevelScope::enter(3);
            assert!(!legacy_merge_combinator_check_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_merge_combinator_check_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(helper_checked_l3.load(Ordering::SeqCst));
    }

    #[test]
    fn worker_pool_forwards_level3_pre_projection_limit_gate() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Barrier;

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        assert!(!legacy_pre_projection_limit_active());

        let helper_checked_l2 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 33, || {
            let _level = ApplyLevelScope::enter(2);
            assert!(legacy_pre_projection_limit_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_pre_projection_limit_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l2.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(helper_checked_l2.load(Ordering::SeqCst));

        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 34, || {
            let _level = ApplyLevelScope::enter(3);
            assert!(!legacy_pre_projection_limit_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_pre_projection_limit_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(helper_checked_l3.load(Ordering::SeqCst));

        // Standalone migrations enter `ReplicatedApplyGuard::enter(0)` without an
        // `ApplyLevelScope` and must run at level 3 (not legacy v1.13.2).
        let helper_checked_standalone_mig = AtomicBool::new(false);
        {
            let _rep = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(!legacy_pre_projection_limit_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_pre_projection_limit_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_standalone_mig.store(true, Ordering::SeqCst);
                }
            });
        }
        assert!(helper_checked_standalone_mig.load(Ordering::SeqCst));
    }

    #[test]
    fn partial_keep_delete_mark_gate_uses_level_3() {
        assert_eq!(LEVEL_PARTIAL_KEEP_DELETE_MARK, 3);
        assert!(apply_semantics_at_least(LEVEL_PARTIAL_KEEP_DELETE_MARK));
        for legacy_lvl in [1u32, LEVEL_PARTIAL_KEEP_DELETE_MARK - 1] {
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(!apply_semantics_at_least(LEVEL_PARTIAL_KEEP_DELETE_MARK));
        }
        {
            let _level = ApplyLevelScope::enter(LEVEL_PARTIAL_KEEP_DELETE_MARK);
            assert!(apply_semantics_at_least(LEVEL_PARTIAL_KEEP_DELETE_MARK));
        }
    }

    #[test]
    fn gdpr_trace_linked_media_byte_erasure_gate_uses_level_3() {
        assert_eq!(LEVEL_GDPR_TRACE_LINKED_MEDIA_BYTE_ERASURE, 3);
        assert!(!legacy_gdpr_trace_linked_media_byte_erasure_active());
        for legacy_lvl in [1u32, LEVEL_GDPR_TRACE_LINKED_MEDIA_BYTE_ERASURE - 1] {
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(legacy_gdpr_trace_linked_media_byte_erasure_active());
        }
        {
            let _level = ApplyLevelScope::enter(LEVEL_GDPR_TRACE_LINKED_MEDIA_BYTE_ERASURE);
            assert!(!legacy_gdpr_trace_linked_media_byte_erasure_active());
        }
    }

    #[test]
    fn bool_number_compare_gate_uses_level_3_and_forwards_to_workers() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        let caller_tid = std::thread::current().id();
        assert_eq!(LEVEL_BOOL_NUMBER_COMPARE, 3);
        assert!(bool_number_compare_active());

        for legacy_lvl in [1u32, 2u32] {
            let helper_checked = AtomicBool::new(false);
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(!bool_number_compare_active());
            let barrier = Barrier::new(2);
            crate::query::morsel::run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(
                    !bool_number_compare_active(),
                    "level {legacy_lvl} must stay inactive on morsel worker threads"
                );
                if std::thread::current().id() != caller_tid {
                    helper_checked.store(true, Ordering::SeqCst);
                }
            });
            assert!(helper_checked.load(Ordering::SeqCst));
        }

        let helper_checked_l3 = AtomicBool::new(false);
        {
            let _level = ApplyLevelScope::enter(LEVEL_BOOL_NUMBER_COMPARE);
            assert!(bool_number_compare_active());
            let barrier = Barrier::new(2);
            crate::query::morsel::run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(
                    bool_number_compare_active(),
                    "level 3 must stay active on morsel worker threads"
                );
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
        }
        assert!(helper_checked_l3.load(Ordering::SeqCst));
    }

    #[test]
    fn worker_pool_forwards_level3_dotted_attr_row_path_gate() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_DOTTED_ATTR_ROW_PATH, 3);
        assert!(!legacy_dotted_attr_row_path_active());

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        // Unstamped Multi-Raft entry keeps legacy behavior on caller and pool helpers.
        let unstamped_helper = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 60, || {
            assert!(legacy_dotted_attr_row_path_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_dotted_attr_row_path_active());
                if std::thread::current().id() != caller_tid {
                    unstamped_helper.store(true, Ordering::SeqCst);
                }
            });
            let morsel_barrier = Barrier::new(2);
            let morsel_res = crate::query::morsel::run_scoped_map(2, 2, |_| {
                morsel_barrier.wait();
                (std::thread::current().id(), legacy_dotted_attr_row_path_active())
            });
            assert!(morsel_res.iter().any(|&(tid, _)| tid != caller_tid));
            assert!(morsel_res.iter().all(|&(_, active)| active));
        });
        assert!(unstamped_helper.load(Ordering::SeqCst));

        // Explicit levels 1 and 2 keep legacy behavior across both pool types and snapshots.
        for level in [1u32, LEVEL_DOTTED_ATTR_ROW_PATH - 1] {
            let helper_checked = AtomicBool::new(false);
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 60 + u64::from(level), || {
                let _level = ApplyLevelScope::enter(level);
                assert!(legacy_dotted_attr_row_path_active());
                let snap = capture_apply_context();
                let barrier = Barrier::new(2);
                pool.run_scoped_limited(2, 2, |_| {
                    barrier.wait();
                    assert!(legacy_dotted_attr_row_path_active());
                    if std::thread::current().id() != caller_tid {
                        helper_checked.store(true, Ordering::SeqCst);
                    }
                });
                let saw_legacy = std::thread::spawn(move || {
                    with_apply_context(snap, legacy_dotted_attr_row_path_active)
                })
                .join()
                .unwrap();
                assert!(saw_legacy, "level={level} must preserve legacy dotted-attr flag");
            });
            assert!(
                helper_checked.load(Ordering::SeqCst),
                "level={level}: helper thread must run"
            );
        }

        // Level 3 activates the updated behavior on caller and pool helpers.
        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 63, || {
            let _level = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH);
            assert!(!legacy_dotted_attr_row_path_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_dotted_attr_row_path_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(helper_checked_l3.load(Ordering::SeqCst));

        // Standalone single-node migrations outside Multi-Raft run at level 3.
        let helper_checked_mig = AtomicBool::new(false);
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(!legacy_dotted_attr_row_path_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_dotted_attr_row_path_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_mig.store(true, Ordering::SeqCst);
                }
            });
        }
        assert!(helper_checked_mig.load(Ordering::SeqCst));

        // Explicit worker override toggles the gate and restores on return and unwind.
        assert!(!legacy_dotted_attr_row_path_active());
        with_worker_legacy_dotted_attr_row_path(true, || {
            assert!(legacy_dotted_attr_row_path_active());
            with_worker_legacy_dotted_attr_row_path(false, || {
                assert!(!legacy_dotted_attr_row_path_active());
            });
            assert!(legacy_dotted_attr_row_path_active());
        });
        assert!(!legacy_dotted_attr_row_path_active());
        let unwound = std::panic::catch_unwind(|| {
            with_worker_legacy_dotted_attr_row_path(true, || {
                assert!(legacy_dotted_attr_row_path_active());
                panic!("unwind restore check");
            });
        });
        assert!(unwound.is_err());
        assert!(!legacy_dotted_attr_row_path_active());
    }

    #[test]
    fn mv_one_value_array_join_gate_uses_level_3() {
        assert_eq!(LEVEL_MV_ONE_VALUE_ARRAY_JOIN, 3);
        assert!(apply_semantics_at_least(LEVEL_MV_ONE_VALUE_ARRAY_JOIN));
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(apply_semantics_at_least(LEVEL_MV_ONE_VALUE_ARRAY_JOIN));
        }
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 77, || {
            assert!(!apply_semantics_at_least(LEVEL_MV_ONE_VALUE_ARRAY_JOIN));
            for lvl in [1u32, 2u32] {
                let _scope = ApplyLevelScope::enter(lvl);
                assert!(!apply_semantics_at_least(LEVEL_MV_ONE_VALUE_ARRAY_JOIN));
            }
            {
                let _scope = ApplyLevelScope::enter(LEVEL_MV_ONE_VALUE_ARRAY_JOIN);
                assert!(apply_semantics_at_least(LEVEL_MV_ONE_VALUE_ARRAY_JOIN));
            }
        });
    }

    /// Names of the `LEVEL_*` constants with the value 3. Real constants start at column 0.
    fn level_3_constants(source: &str) -> Vec<&str> {
        source
            .lines()
            .filter(|l| {
                l.starts_with("pub const LEVEL_") || l.starts_with("pub(crate) const LEVEL_")
            })
            .filter_map(|line| {
                let (name, value) = line
                    .split_once("const ")
                    .and_then(|(_, rest)| rest.split_once(": u32 = "))
                    .unwrap_or_else(|| panic!("write this constant on one line: {line}"));
                let value = value.trim_end_matches(';');
                assert!(
                    value == "APPLY_LEVEL_MIN" || value.parse::<u32>().is_ok(),
                    "write the level of {name} as a number"
                );
                (value == "3").then_some(name)
            })
            .collect()
    }

    /// Names in the list `**Apply level 3 rules**` of upgrades.md.
    fn level_3_rules_in_docs(markdown: &str) -> Vec<&str> {
        let (_, after) = markdown
            .split_once("**Apply level 3 rules**")
            .expect("upgrades.md has the list of level 3 rules");
        after
            .lines()
            .skip(1)
            .skip_while(|l| l.trim().is_empty())
            .take_while(|l| l.starts_with("- `LEVEL_"))
            .filter_map(|l| l.split('`').nth(1))
            .collect()
    }

    #[test]
    fn worker_pool_forwards_sum_avg_stored_bool_flag() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_SUM_AVG_STORED_BOOL, 3);
        assert!(sum_avg_stored_bool_enabled());

        let caller_tid = std::thread::current().id();

        // Standalone single-server migration runs under ReplicatedApplyGuard without a Multi-Raft
        // apply-level scope and must keep sum_avg_stored_bool_enabled() == true on caller + workers.
        let helper_checked_mig = AtomicBool::new(false);
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(sum_avg_stored_bool_enabled());
            let barrier = Barrier::new(2);
            crate::query::morsel::run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(sum_avg_stored_bool_enabled());
                if std::thread::current().id() != caller_tid {
                    helper_checked_mig.store(true, Ordering::SeqCst);
                }
            });
        }
        assert!(helper_checked_mig.load(Ordering::SeqCst));

        // Multi-Raft levels 1 and 2 must keep the flag OFF on caller and scoped worker threads.
        for level in [1u32, 2u32] {
            let helper_checked = AtomicBool::new(false);
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 70 + u64::from(level), || {
                let _level = ApplyLevelScope::enter(level);
                assert!(!sum_avg_stored_bool_enabled());
                let barrier = Barrier::new(2);
                crate::query::morsel::run_scoped_limited(2, 2, |_| {
                    barrier.wait();
                    assert!(!sum_avg_stored_bool_enabled());
                    if std::thread::current().id() != caller_tid {
                        helper_checked.store(true, Ordering::SeqCst);
                    }
                });
            });
            assert!(helper_checked.load(Ordering::SeqCst));
        }

        // Multi-Raft level 3 must turn the flag ON on caller and scoped worker threads.
        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 73, || {
            let _level = ApplyLevelScope::enter(LEVEL_SUM_AVG_STORED_BOOL);
            assert!(sum_avg_stored_bool_enabled());
            let barrier = Barrier::new(2);
            crate::query::morsel::run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(sum_avg_stored_bool_enabled());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(helper_checked_l3.load(Ordering::SeqCst));
    }

    #[test]
    fn order_by_wildcard_position_gate_uses_level_3() {
        assert_eq!(LEVEL_ORDER_BY_WILDCARD_POSITION, 3);
        assert!(order_by_wildcard_position_active());
        for legacy_lvl in [1u32, LEVEL_ORDER_BY_WILDCARD_POSITION - 1] {
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(!order_by_wildcard_position_active());
            with_forwarded_apply_level(Some(legacy_lvl), || {
                assert!(!order_by_wildcard_position_active());
            });
        }
        {
            let _level = ApplyLevelScope::enter(LEVEL_ORDER_BY_WILDCARD_POSITION);
            assert!(order_by_wildcard_position_active());
        }
        with_forwarded_apply_level(Some(LEVEL_ORDER_BY_WILDCARD_POSITION - 1), || {
            assert!(!order_by_wildcard_position_active());
        });
        with_forwarded_apply_level(Some(LEVEL_ORDER_BY_WILDCARD_POSITION), || {
            assert!(order_by_wildcard_position_active());
        });
    }

    #[test]
    fn lww_tombstone_full_merge_dedup_uses_level_3() {
        assert_eq!(LEVEL_LWW_TOMBSTONE_FULL_MERGE_DEDUP, 3);
    }

    #[test]
    fn level_3_constants_match_upgrades_doc_list() {
        let mut code = level_3_constants(include_str!("apply_level.rs"));
        let docs = level_3_rules_in_docs(include_str!("../../docs/operations/upgrades.md"));
        assert!(
            docs.windows(2).all(|p| p[0] < p[1]),
            "the list in upgrades.md is sorted and names each rule once"
        );
        code.sort_unstable();
        assert_eq!(code, docs, "level 3 constants (left) and the list in upgrades.md (right)");
    }

    #[test]
    fn expiry_by_file_gate_uses_level_3() {
        assert_eq!(LEVEL_EXPIRY_BY_FILE, 3);
        assert!(apply_semantics_at_least(LEVEL_EXPIRY_BY_FILE));
        for legacy_lvl in [1u32, LEVEL_EXPIRY_BY_FILE - 1] {
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(!apply_semantics_at_least(LEVEL_EXPIRY_BY_FILE));
        }
        {
            let _level = ApplyLevelScope::enter(LEVEL_EXPIRY_BY_FILE);
            assert!(apply_semantics_at_least(LEVEL_EXPIRY_BY_FILE));
        }
    }

    #[test]
    fn mcap_derived_span_ids_gate_uses_level_3() {
        assert_eq!(LEVEL_MCAP_DERIVED_SPAN_IDS, 3);
        const { assert!(LEVEL_MCAP_DERIVED_SPAN_IDS <= APPLY_LEVEL_MAX); }
        // A direct upload and a standalone replicated apply keep random span IDs.
        assert!(!mcap_derived_span_ids_active());
        {
            let _rep = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(!mcap_derived_span_ids_active());
        }
        // An entry without a level counts as level 1.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 77, || {
            assert!(!mcap_derived_span_ids_active());
        });
        for legacy_lvl in [1u32, LEVEL_MCAP_DERIVED_SPAN_IDS - 1] {
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(!mcap_derived_span_ids_active());
        }
        {
            let _level = ApplyLevelScope::enter(LEVEL_MCAP_DERIVED_SPAN_IDS);
            assert!(mcap_derived_span_ids_active());
        }
        assert!(!mcap_derived_span_ids_active());
    }

    #[test]
    fn index_cleanup_by_id_gate_uses_level_3() {
        assert_eq!(LEVEL_INDEX_CLEANUP_BY_ID, 3);
        const { assert!(LEVEL_INDEX_CLEANUP_BY_ID <= APPLY_LEVEL_MAX); }
        assert!(apply_semantics_at_least(LEVEL_INDEX_CLEANUP_BY_ID));
        for legacy_lvl in [1u32, LEVEL_INDEX_CLEANUP_BY_ID - 1] {
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(!apply_semantics_at_least(LEVEL_INDEX_CLEANUP_BY_ID));
        }
        {
            let _level = ApplyLevelScope::enter(LEVEL_INDEX_CLEANUP_BY_ID);
            assert!(apply_semantics_at_least(LEVEL_INDEX_CLEANUP_BY_ID));
        }
    }

    #[test]
    fn hnsw_oversize_marker_gate_uses_level_3() {
        assert_eq!(LEVEL_HNSW_OVERSIZE_MARKER, 3);
        assert!(apply_semantics_at_least(LEVEL_HNSW_OVERSIZE_MARKER));
        for legacy_lvl in [1u32, LEVEL_HNSW_OVERSIZE_MARKER - 1] {
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(!apply_semantics_at_least(LEVEL_HNSW_OVERSIZE_MARKER));
        }
        {
            let _level = ApplyLevelScope::enter(LEVEL_HNSW_OVERSIZE_MARKER);
            assert!(apply_semantics_at_least(LEVEL_HNSW_OVERSIZE_MARKER));
        }
    }

    #[test]
    fn branch_overlay_strip_cdc_prefix_gate_uses_level_3_and_forwards() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_BRANCH_OVERLAY_STRIP_CDC_PREFIX, 3);
        const { assert!(LEVEL_BRANCH_OVERLAY_STRIP_CDC_PREFIX <= APPLY_LEVEL_MAX); }
        assert!(apply_semantics_at_least_forwarded(
            LEVEL_BRANCH_OVERLAY_STRIP_CDC_PREFIX
        ));

        let caller_tid = std::thread::current().id();

        for legacy_lvl in [1u32, 2u32] {
            let helper_checked = AtomicBool::new(false);
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(!apply_semantics_at_least_forwarded(
                LEVEL_BRANCH_OVERLAY_STRIP_CDC_PREFIX
            ));
            let barrier = Barrier::new(2);
            crate::query::morsel::run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!apply_semantics_at_least_forwarded(
                    LEVEL_BRANCH_OVERLAY_STRIP_CDC_PREFIX
                ));
                if std::thread::current().id() != caller_tid {
                    helper_checked.store(true, Ordering::SeqCst);
                }
            });
            assert!(helper_checked.load(Ordering::SeqCst));
        }

        let helper_checked_l3 = AtomicBool::new(false);
        {
            let _level = ApplyLevelScope::enter(LEVEL_BRANCH_OVERLAY_STRIP_CDC_PREFIX);
            assert!(apply_semantics_at_least_forwarded(
                LEVEL_BRANCH_OVERLAY_STRIP_CDC_PREFIX
            ));
            let barrier = Barrier::new(2);
            crate::query::morsel::run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(apply_semantics_at_least_forwarded(
                    LEVEL_BRANCH_OVERLAY_STRIP_CDC_PREFIX
                ));
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
        }
        assert!(helper_checked_l3.load(Ordering::SeqCst));
    }

    #[test]
    fn json_type_change_gate_uses_level_3() {
        assert_eq!(LEVEL_JSON_TYPE_CHANGE, 3);
        assert!(apply_semantics_at_least(LEVEL_JSON_TYPE_CHANGE));
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(apply_semantics_at_least(LEVEL_JSON_TYPE_CHANGE));
        }
        for legacy_lvl in [1u32, LEVEL_JSON_TYPE_CHANGE - 1] {
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 41, || {
                let _level = ApplyLevelScope::enter(legacy_lvl);
                assert!(!apply_semantics_at_least(LEVEL_JSON_TYPE_CHANGE));
            });
        }
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 42, || {
            let _level = ApplyLevelScope::enter(LEVEL_JSON_TYPE_CHANGE);
            assert!(apply_semantics_at_least(LEVEL_JSON_TYPE_CHANGE));
        });
    }

    #[test]
    fn role_statement_rules_gate_requires_scoped_level_3() {
        assert_eq!(LEVEL_ROLE_STATEMENT_RULES, 3);
        assert!(!role_statement_rules_active());
        {
            let _rep = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(!role_statement_rules_active());
        }
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 41, || {
            assert!(!role_statement_rules_active());
        });
        for low_lvl in [1u32, LEVEL_ROLE_STATEMENT_RULES - 1] {
            let _level = ApplyLevelScope::enter(low_lvl);
            assert!(!role_statement_rules_active());
        }
        {
            let _level = ApplyLevelScope::enter(LEVEL_ROLE_STATEMENT_RULES);
            assert!(role_statement_rules_active());
        }
    }

    #[test]
    fn worker_pool_and_override_gate_legacy_chat_input_at_level_3() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        assert_eq!(LEVEL_OPENAI_CHAT_INPUT, 3);
        assert!(!legacy_chat_input_active());

        let pool = crate::query::morsel::ScopedWorkerPool::new(2);
        let caller_tid = std::thread::current().id();

        // Explicit `with_legacy_chat_input(true, ..)` toggles ONLY the chat-input gate without
        // setting `CURRENT_APPLY_LEVEL` or relaxing timestamp bounds, and forwards to workers.
        let helper_checked_override = AtomicBool::new(false);
        with_legacy_chat_input(true, || {
            assert!(legacy_chat_input_active());
            assert_eq!(scoped_apply_level(), None);
            assert!(!replicated_apply_below(LEVEL_STRICT_SPAN_UINT64_TIMESTAMP));
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(legacy_chat_input_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_override.store(true, Ordering::SeqCst);
                }
            });
        });
        assert!(!legacy_chat_input_active());
        assert!(helper_checked_override.load(Ordering::SeqCst));

        // Levels 1 and 2 inside Multi-Raft apply keep v1.13.2 chat-input semantics on caller and
        // worker threads; level 3 enables the new semantics.
        for level in [1u32, 2u32] {
            let helper_checked = AtomicBool::new(false);
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 40 + u64::from(level), || {
                let _level = ApplyLevelScope::enter(level);
                assert!(legacy_chat_input_active());
                let worker_ctx = capture_worker_apply_context();
                let apply_ctx = capture_apply_context();
                let barrier = Barrier::new(2);
                pool.run_scoped_limited(2, 2, |_| {
                    barrier.wait();
                    assert!(legacy_chat_input_active());
                    if std::thread::current().id() != caller_tid {
                        helper_checked.store(true, Ordering::SeqCst);
                    }
                });
                let worker_saw_legacy = std::thread::spawn(move || {
                    with_worker_apply_context(worker_ctx, || {
                        with_apply_context(apply_ctx, legacy_chat_input_active)
                    })
                })
                .join()
                .unwrap();
                assert!(worker_saw_legacy, "level {level} must stay legacy on parallel workers");
            });
            assert!(helper_checked.load(Ordering::SeqCst));
        }

        let helper_checked_l3 = AtomicBool::new(false);
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 43, || {
            let _level = ApplyLevelScope::enter(LEVEL_OPENAI_CHAT_INPUT);
            assert!(!legacy_chat_input_active());
            let worker_ctx = capture_worker_apply_context();
            let apply_ctx = capture_apply_context();
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_chat_input_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_l3.store(true, Ordering::SeqCst);
                }
            });
            let worker_saw_legacy = std::thread::spawn(move || {
                with_worker_apply_context(worker_ctx, || {
                    with_apply_context(apply_ctx, legacy_chat_input_active)
                })
            })
            .join()
            .unwrap();
            assert!(!worker_saw_legacy, "level 3 must clear legacy flag on parallel workers");
        });
        assert!(helper_checked_l3.load(Ordering::SeqCst));

        // Standalone single-node migrations outside Multi-Raft get level-3 semantics.
        let helper_checked_mig = AtomicBool::new(false);
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert!(!legacy_chat_input_active());
            let barrier = Barrier::new(2);
            pool.run_scoped_limited(2, 2, |_| {
                barrier.wait();
                assert!(!legacy_chat_input_active());
                if std::thread::current().id() != caller_tid {
                    helper_checked_mig.store(true, Ordering::SeqCst);
                }
            });
        }
        assert!(helper_checked_mig.load(Ordering::SeqCst));
    }

    #[test]
    fn tape_large_entry_restore_gate_uses_level_3() {
        assert_eq!(LEVEL_TAPE_LARGE_ENTRY_RESTORE, 3);
        assert!(!replicated_apply_below(LEVEL_TAPE_LARGE_ENTRY_RESTORE));
        for legacy_lvl in [1u32, LEVEL_TAPE_LARGE_ENTRY_RESTORE - 1] {
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(replicated_apply_below(LEVEL_TAPE_LARGE_ENTRY_RESTORE));
        }
        {
            let _level = ApplyLevelScope::enter(LEVEL_TAPE_LARGE_ENTRY_RESTORE);
            assert!(!replicated_apply_below(LEVEL_TAPE_LARGE_ENTRY_RESTORE));
        }
    }

    #[test]
    fn span_entry_time_gate_uses_level_3() {
        const ENTRY_TIME: u64 = 1_760_000_000_000_000_000;
        assert_eq!(LEVEL_SPAN_ENTRY_TIME, 3);
        const {
            assert!(LEVEL_SPAN_ENTRY_TIME <= APPLY_LEVEL_MAX);
        }
        // Outside replicated apply: None.
        assert_eq!(crate::engine::replicated_span_entry_time_ns(), None);
        // Replicated purge floor without a Multi-Raft apply scope: None.
        {
            let _floor = crate::engine::ReplicatedApplyGuard::enter(ENTRY_TIME);
            assert_eq!(crate::engine::replicated_span_entry_time_ns(), None);
        }
        // Unstamped Raft entry (counts as level 1): None.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 43, || {
            let _floor = crate::engine::ReplicatedApplyGuard::enter(ENTRY_TIME);
            assert_eq!(crate::engine::replicated_span_entry_time_ns(), None);
        });
        // Explicit levels 1 and 2: None.
        for legacy_lvl in [1u32, 2u32] {
            let _level = ApplyLevelScope::enter(legacy_lvl);
            let _floor = crate::engine::ReplicatedApplyGuard::enter(ENTRY_TIME);
            assert_eq!(crate::engine::replicated_span_entry_time_ns(), None);
        }
        // Level 3 without floor (e.g. direct IngestSpanBatch) or with floor 0: None.
        {
            let _level = ApplyLevelScope::enter(LEVEL_SPAN_ENTRY_TIME);
            assert_eq!(crate::engine::replicated_span_entry_time_ns(), None);
            let _zero = crate::engine::ReplicatedApplyGuard::enter(0);
            assert_eq!(crate::engine::replicated_span_entry_time_ns(), None);
        }
        // Level 3 with positive floor: Some(ENTRY_TIME).
        {
            let _level = ApplyLevelScope::enter(LEVEL_SPAN_ENTRY_TIME);
            let _floor = crate::engine::ReplicatedApplyGuard::enter(ENTRY_TIME);
            assert_eq!(
                crate::engine::replicated_span_entry_time_ns(),
                Some(ENTRY_TIME)
            );
        }
    }

    #[test]
    fn compaction_node_fault_halts_gate_uses_level_3() {
        assert_eq!(LEVEL_COMPACTION_NODE_FAULT_HALTS, 3);
        const { assert!(LEVEL_COMPACTION_NODE_FAULT_HALTS <= APPLY_LEVEL_MAX); }
        assert!(apply_semantics_at_least(LEVEL_COMPACTION_NODE_FAULT_HALTS));
        for legacy_lvl in [1u32, LEVEL_COMPACTION_NODE_FAULT_HALTS - 1] {
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 51, || {
                let _level = ApplyLevelScope::enter(legacy_lvl);
                assert!(!apply_semantics_at_least(LEVEL_COMPACTION_NODE_FAULT_HALTS));
            });
        }
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 52, || {
            let _level = ApplyLevelScope::enter(LEVEL_COMPACTION_NODE_FAULT_HALTS);
            assert!(apply_semantics_at_least(LEVEL_COMPACTION_NODE_FAULT_HALTS));
        });
    }

    #[test]
    fn prepared_text_in_entry_gate_uses_level_3() {
        assert_eq!(LEVEL_PREPARED_TEXT_IN_ENTRY, 3);
        const {
            assert!(LEVEL_PREPARED_TEXT_IN_ENTRY <= APPLY_LEVEL_MAX);
        }
        assert!(apply_semantics_at_least(LEVEL_PREPARED_TEXT_IN_ENTRY));
        for legacy_lvl in [1u32, LEVEL_PREPARED_TEXT_IN_ENTRY - 1] {
            let _level = ApplyLevelScope::enter(legacy_lvl);
            assert!(!apply_semantics_at_least(LEVEL_PREPARED_TEXT_IN_ENTRY));
        }
        {
            let _level = ApplyLevelScope::enter(LEVEL_PREPARED_TEXT_IN_ENTRY);
            assert!(apply_semantics_at_least(LEVEL_PREPARED_TEXT_IN_ENTRY));
        }
    }
}
