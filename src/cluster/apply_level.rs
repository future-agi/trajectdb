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
//! | 2 | Adopted automatically by a shard leader via a replicated `adopt_apply_level` entry once the leader has applied its no-op for the current term, every voting peer in the group has reported support for level 2 in the current term (without an unconfirmed RPC failure), and `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE` is off. An entry at level 2 applies the current single-node semantics for exact fractional interval multipliers and the calendar INTERVAL error ([`LEVEL_EXACT_INTERVAL_MULTIPLIER`]), NULL and nonnumeric INTERVAL counts ([`LEVEL_INTERVAL_COUNT_CHECKS`]), function-name checks in computed columns and analytics operands ([`LEVEL_ADDED_FUNCTION_CHECKS`]), the group key and aggregate argument check of an incremental materialized view body ([`LEVEL_MV_BODY_CHECKS`]), strict container text for `Array`, `Tuple` and `Map` columns ([`LEVEL_STRICT_CONTAINER_TEXT`]), the numeric index of an `IN (subquery)` set for a declared column operand in DML ([`LEVEL_IN_SUBQUERY_DECLARED_OPERAND_INDEX`]), strict SQL three-valued NULL semantics for multi-column tuple `IN`/`NOT IN` and tuple equality ([`LEVEL_TUPLE_IN_3VL`]), unprojected window evaluation in `ORDER BY` and rejecting `SELECT DISTINCT ... ORDER BY <unprojected window>` ([`LEVEL_ORDER_BY_WINDOW_EVAL`]), coercing `'DOUBLE PRECISION'` in `JSONExtract` / `JSONExtractKeysAndValues` ([`LEVEL_DOUBLE_PRECISION_JSON_COERCE`]), skipping an empty regular expression match that starts where the previous match ended ([`LEVEL_REGEX_ADJACENT_EMPTY_MATCH_SKIP`]), exact typed integer aggregates, wide-integer `ORDER BY` / `GREATEST` / `LEAST` ordering, wide-integer subquery/set-op column typing ([`LEVEL_JOIN_EXACT_INT_AGG`]), the `not_found` error class on a ClickHouse HTTP insert into a table that does not exist ([`LEVEL_CLICKHOUSE_INSERT_MISSING_TABLE_CLASS`]), a halt, instead of a recorded client error, on a node-local span payload failure or a span `DELETE` over detached cold segments ([`LEVEL_REPLICATED_NODE_LOCAL_HALT`]), filling omitted non-`Nullable` custom-table columns without an explicit `DEFAULT` with their ClickHouse type default ([`LEVEL_OMITTED_NON_NULLABLE_TYPE_DEFAULTS`]), memory-budgeted untruncated `range()` evaluation ([`LEVEL_RANGE_UNTRUNCATED`]), halting Multi-Raft apply on `DbError::QueryCancelled` / HTTP 499 `cancelled` ([`LEVEL_QUERY_CANCELLED_HALTS_APPLY`]), no derived-subquery merging or scalar fast paths for a SELECT that contains a row-multiplying function such as `arrayJoin` ([`LEVEL_ARRAY_JOIN_DERIVED_NO_MERGE`]), backtick-quoted SQL text as `Token::QuotedIdent` with backtick stripping on `PREPARE`, `CREATE MATERIALIZED VIEW` and tuple `ENGINE(...)` headers ([`LEVEL_BACKTICK_QUOTED_IDENT`]), per-model automatic span cost estimation rates ([`LEVEL_PER_MODEL_PRICING`]), quoted field names in `Tuple(...)` DDL column types ([`LEVEL_QUOTED_TUPLE_DDL_FIELD_NAMES`]), scoping `TRAJECTORY` evaluation strictly to RLS-visible spans and evaluating `TRAJECTORY` before span-level prefilters ([`LEVEL_TRAJECTORY_PREFILTER_ORDER`]), RBAC, ownership, source-table identity, and row-policy enforcement on dictionary lookup functions inside replicated DML/DDL along with strict non-default-database `DROP DICTIONARY` replay checks ([`LEVEL_DICTIONARY_READ_ACCESS_CONTROL`]), nested `/* ... */` block-comment depth tracking and unterminated-comment rejection in migration SQL splitting ([`LEVEL_NESTED_MIGRATION_COMMENTS`]), soft-deleting expired spans on `main` via `.tdv` deletion vectors in branch-pinned segments plus reclaiming unpinned zero-live cold-remote segments during `APPLY RETENTION` ([`LEVEL_BRANCH_PINNED_RETENTION_EXPIRY`]), erasing trace-linked Eval LSM records on GDPR user/trace erasure ([`LEVEL_GDPR_TRACE_LINKED_LSM_ERASURE`]), skipping the non-replicated process-local HTTP `Idempotency-Key` receipt cache during replicated apply ([`LEVEL_REPLICATED_HTTP_RECEIPT_BYPASS`]), replicated `SHRED ENCRYPTION KEY` with idempotent replay ([`LEVEL_REPLICATED_KMS_SHRED`]), strict unknown-trace/span refusal on score writes under active span RLS ([`LEVEL_STRICT_SCORE_TRACE_RLS`]), custom-table flush/compaction maintenance omitting retired named-key columns ([`LEVEL_RETIRED_KEY_MAINTENANCE`]), case-sensitive `hasToken` evaluation and `hasTokenCaseInsensitive` ([`LEVEL_HASTOKEN_CASE_SENSITIVE`]), geo-residency enforcement across structured write routes plus policy-drop deactivation ([`LEVEL_GEO_RESIDENCY_ENFORCEMENT`]), ClickHouse HTTP `param_*` TabSeparated unescaping, context-aware `Array(T)` literal rendering, and finite scientific-notation `Decimal` binding ([`LEVEL_CH_HTTP_PARAM_BINDING`]), IEEE-754 `NaN` and exact `Int64`/`Float64` SQL comparison semantics ([`LEVEL_IEEE_NAN_COMPARISONS`]), numeric-only `users`/`conversations` rollup `avg_score`/`score_count` ([`LEVEL_NUMERIC_ONLY_ROLLUP_SCORES`]), exact distinct `trace_count`/`conversation_count`/`session_count` on `users`/`conversations` rollups ([`LEVEL_EXACT_ROLLUP_DISTINCT_COUNTS`]), step-prefix Merkle divergence detection across mid-trajectory prompt rewrites ([`LEVEL_MERKLE_STEP_PREFIX_DIFF`]), returning an error when `RELOAD DICTIONARY` targets a table-backed dictionary whose source table does not exist ([`LEVEL_DICT_MISSING_SOURCE_RELOAD`]), LWW-deduplicated `attribute_catalog` counts with shared-tail mixed-type widening and NULL/NaN filtering ([`LEVEL_ATTRIBUTE_CATALOG_LWW_AND_TAIL`]), and write-order `cleared_at_epoch` masking, `__trajectdb_write_epoch` stamping and client-value stripping, built-in extension resolution in compact span joins for `ALTER TABLE spans CLEAR COLUMN` ([`LEVEL_SPANS_CLEAR_COLUMN_WRITE_EPOCH`]), and exact-integer epoch datetime scaling across pushed-down scans, `CompiledPredOp` string arms, generic declared-temporal comparisons, `CAST(... AS DateTime/DateTime64)`, `toDateTime`/`toDateTime64` Float normalization, four-scale `eval_expr_to_unix_ns` for non-`DateTime64(9)` declared temporal columns, `ASOF JOIN` on declared temporal columns, vectorized attribute predicates, and `IN (subquery)` ([`LEVEL_EPOCH_DATETIME_COMPARE`]). |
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
pub const APPLY_LEVEL_MAX: u32 = 2;

/// Level of a log entry or snapshot that carries no `apply_level` key, i.e. one written by a
/// build that predates apply levels.
pub const APPLY_LEVEL_UNSTAMPED: u32 = 1;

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
/// `DELETE`, materialized view population or DML subquery over `spans`) and on a span `DELETE`
/// while cold segments are detached. The replica keeps its applied index below the entry until
/// the operator restores the data, instead of recording the failure as a client error that the
/// other replicas do not record. Errors that every replica reaches alike (an oversized blob,
/// undecodable stored content) are recorded at every level. Below this level the earlier
/// behaviour applies, so replicas of different builds record the same outcome.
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
/// unpinned zero-live cold-remote segments during `APPLY RETENTION`, as single-node retention runs
/// do. Below it, replicated `APPLY RETENTION` keeps the earlier behaviour of skipping branch-pinned
/// expired segments so mixed-version replicas converge on identical retention outcomes.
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

/// First level at which Multi-Raft apply records a migration record or rollback whose statement
/// or inverse fails with a deterministic error (an HTTP 5xx reply tagged `deterministic_client`)
/// and advances on every replica, as for any other recorded client error. The client gets the
/// statement's error and later writes keep applying (`TRA-15`). It is the lowest level, so every
/// entry this release applies, an unstamped one included, records such a failure: recording no
/// longer waits for a higher apply level. A node-local fault (I/O, storage, corruption, a lock,
/// any error class other than `deterministic_client`, or a locked key ring or read-only replica
/// named in the reply) still halts apply at every level.
///
/// A replica whose outcome differs from the leader's, for example one that stopped part way
/// through a migration and fails its statement with "already exists" when it applies the entry
/// again, is reported by the apply results check but not repaired automatically. A replica of an
/// earlier release halts before such an entry, without applying it, until it is upgraded.
pub const LEVEL_MIGRATION_STATEMENT_ERRORS: u32 = APPLY_LEVEL_MIN;

/// Key of the apply level in a Multi-Raft log envelope and in a snapshot payload.
pub const APPLY_LEVEL_LOG_KEY: &str = "apply_level";

/// File in a shard's Raft directory that records the shard's apply level.
pub const APPLY_LEVEL_STATE_FILE: &str = "apply_level.state";

std::thread_local! {
    static CURRENT_APPLY_LEVEL: Cell<Option<u32>> = const { Cell::new(None) };
    /// Dedicated worker-side flags forwarding only the five apply-level behaviors needed on pool
    /// workers (`legacy_order_by_window_active`, `legacy_tuple_in_active`,
    /// `legacy_double_precision_json_coerce_active`, `legacy_quoted_tuple_fields_active`, and
    /// `legacy_spans_clear_epoch_active`) so unrelated apply-level gates on worker threads keep
    /// dev's exact level-1 behavior.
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
/// worker threads (e.g. `query::morsel::ScopedWorkerPool`).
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
    }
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
fn scoped_apply_level() -> Option<u32> {
    CURRENT_APPLY_LEVEL.with(|c| c.get()).or_else(|| {
        crate::cluster::multi_raft::current_raft_apply_entry().map(|_| APPLY_LEVEL_UNSTAMPED)
    })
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

/// `true` outside a Multi-Raft entry. Inside one, `true` only when the entry's level is at least
/// `level`. Use it for a behaviour that Multi-Raft apply adopts at `level`, while statements run
/// directly, including migration statements, always use it.
pub fn apply_semantics_at_least(level: u32) -> bool {
    scoped_apply_level().is_none_or(|l| l >= level)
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
        assert_eq!(APPLY_LEVEL_MAX, 2);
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
    /// ([`LEVEL_MIGRATION_STATEMENT_ERRORS`], `TRA-15`): recording no longer waits for a higher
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
}
