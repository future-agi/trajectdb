//! Resolve external reads at admission. Existing log entries keep their original meaning.
//!
//! A replicated statement that reads a Parquet or Iceberg source would make every replica read
//! it, each at its own time and with its own access. The leader reads the source once instead
//! and proposes the values. This covers a request with one DELETE or UPDATE whose WHERE is
//! `column [NOT] IN (SELECT column FROM <source>)`. Other statements that read one are refused.
//!
//! The values are proposed as `SELECT arrayJoin([...]) AS v`:
//! - It stays a subquery, so each apply level keeps its IN, NOT IN, NULL and numeric rules. An
//!   IN list of literals has other rules: it coerces text and fails on a type mismatch.
//! - A `UNION ALL` of literals keeps the rules too, but the parser accepts only 32 set
//!   operations per SELECT.
//! - Replicas compare against a set, so each distinct cell is sent once, NULL included.
//!
//! The list is limited to [`MAX_SOURCE_SQL`] bytes, and the source to [`MAX_SOURCE_ROWS`] rows.
//! Apply formats the parsed subquery again for every row it checks, so a longer list would hold
//! up the shard. For the same reason a subquery that formats to more than [`SHORT_APPLY_TEXT`]
//! bytes is refused when this length times the rows of the target is above [`MAX_APPLY_BYTES`].
//! A larger source has to be split, for example by key range, or stored in a replicated table
//! that the statement then reads.
//!
//! The read happens between two passes of the proposal, without any shard lock and with its own
//! deadline. The second pass uses the values only at the same term, apply level and catalog.
//!
//! Other writes enter the log during the read and do not repeat it. Rows of a replicated table,
//! a snapshot view, a built-in table or a dictionary could then be older than the entry with the
//! values, so the source may only read external sources and live views over them.
use super::pending_catalog::{bare_name, parse_as_applied, PendingCatalog, ViewBody};
use super::*;
use crate::cluster::geo_replication::{
    collect_referenced_tables_from_select, collect_tables_from_expr, collect_tables_from_ref,
};
use crate::query::ast::{
    AlterTableAction, ClickHouseColSpec, Expr, Literal, OrderByItem, SelectItem, SelectStmt,
    Statement, TableRef,
};
use crate::query::executor;
use crate::query::lexer::{LegacyClickHouseEscapes, SqlDialect};
use crate::query::parser::{parse_query, parse_query_with_dialect};
use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::mpsc::{self, RecvTimeoutError};

/// Rows read from one source, duplicates included.
const MAX_SOURCE_ROWS: usize = 65_536;
/// Encoded length of the distinct values.
const MAX_SOURCE_SQL: usize = 64 * 1024;
/// Formatted length up to which a subquery is accepted for a target of any size.
const SHORT_APPLY_TEXT: usize = 4 * 1024;
/// Bytes that apply may format for all rows of the target together. At the 300 MB/s of a test
/// build this takes about 14 s, as long as a plain DELETE that checks a few million rows.
const MAX_APPLY_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SOURCE_MEMORY: usize = 16 * 1024 * 1024;
/// Opening parentheses that are tried as the start of the subquery.
const MAX_SOURCE_STARTS: usize = 64;
/// Reads in progress per shard, including those that a proposal no longer waits for.
const MAX_SOURCE_READS: usize = 4;
const EMPTY_SOURCE: &str = "SELECT NULL WHERE 1 = 0";
const REFUSAL: &str = "this replicated statement reads an external source, which every replica would read for itself; the leader resolves only a single DELETE or UPDATE with WHERE column [NOT] IN (SELECT column FROM source) where the source reads external data only; otherwise SELECT the values first and pass them as literals, or insert them into a replicated table";
const TOO_LARGE: &str = "the external source has too many values for one replicated statement (at most 64 KiB of distinct values from 65536 rows); split the statement, for example by key range, or insert the values into a replicated table and read that table";
const TARGET_TOO_LARGE: &str = "the external source has too many values for a target table of this size, because every replica compares each row with all of them; split the statement, for example by key range, or insert the values into a replicated table and read that table";
const READ_FAILED: &str = "the leader could not read the external source of this statement; check its location, its columns and the access of the leader";
const READ_TIMED_OUT: &str = "the leader did not finish reading the external source in time; nothing was written";

fn refuse() -> DbError {
    DbError::InvalidArgument(REFUSAL.into())
}

fn too_large() -> DbError {
    DbError::InvalidArgument(TOO_LARGE.into())
}

/// `false` for a plain INSERT, which can carry a large body and reads no table without a
/// subquery.
pub(super) fn may_read_table(sql: &str) -> bool {
    !sql_starts_with_insert(sql)
        || sql
            .as_bytes()
            .windows(6)
            .any(|w| w[0] | 0x20 == b's' && w.eq_ignore_ascii_case(b"select"))
}

/// Whether a proposal of `cmd` can need a second pass, which starts from the original command.
pub(super) fn may_need_read(cmd: &MultiRaftCmd) -> bool {
    match cmd {
        MultiRaftCmd::ExecuteDdl { sql, .. } => may_read_table(sql),
        MultiRaftCmd::ApplyLocalHttpWrite { path, .. } => {
            is_migration_path(path) || path.trim_end_matches('/') == "/api/v1/query"
        }
        _ => false,
    }
}

/// A request that runs a stored schedule has no SQL, so [`http`] sees every request of this route.
pub(super) fn is_schedule_path(path: &str) -> bool {
    path.trim_end_matches('/') == "/api/v1/iceberg/schedules"
}

fn is_direct_uri(name: &str) -> bool {
    matches!(name, "__external_parquet__" | "__external_iceberg__")
}

fn column_exprs(column: &ClickHouseColSpec) -> impl Iterator<Item = &Expr> {
    [&column.default_expr, &column.materialized_expr, &column.alias_expr]
        .into_iter()
        .flatten()
}

/// The names that `SELECT * FROM {text}` reads. The executor builds this query in the Standard
/// dialect. A quoted name can hold a subquery, a join or a WHERE.
fn names_in_table_text(text: &str) -> BTreeSet<String> {
    match parse_as_applied(&format!("SELECT * FROM {text}"), SqlDialect::Standard) {
        Ok(stmt) => source_names(&stmt),
        // It does not run at apply either.
        Err(_) => BTreeSet::from([bare_name(text)]),
    }
}

/// Enumerate the tables actually read, including nested expressions. Targets alone are
/// not sources. The common SQL visitor handles JOIN, CTE, window and set-operation scope.
/// The list of statements is complete, so a new one does not compile until it has a place.
pub(super) fn source_names(stmt: &Statement) -> BTreeSet<String> {
    let empty = HashSet::new();
    let mut out = BTreeSet::new();
    let mut expr = |e: &Expr| collect_tables_from_expr(e, &empty, &mut out);
    match stmt {
        Statement::Select(s) => collect_referenced_tables_from_select(s, &empty, &mut out),
        Statement::SetOp {
            left,
            right,
            order_by,
            ..
        } => {
            for e in order_by.iter().filter_map(|k| k.expr.as_ref()) {
                expr(e);
            }
            out.extend(source_names(left));
            out.extend(source_names(right));
        }
        // ESTIMATE can count the rows of its query. Plain EXPLAIN only plans.
        Statement::ExplainAnalyze(s) | Statement::ExplainEstimate(s) => {
            return source_names(s);
        }
        Statement::Explain(_) => {}
        Statement::CopyTo { table, .. } => return names_in_table_text(table),
        Statement::AnalyzeTable { table_name, .. } => {
            // Later levels quote the name before they build the query.
            if crate::cluster::apply_level::legacy_analyze_table_scoped_role_active() {
                return names_in_table_text(table_name);
            }
            out.insert(bare_name(table_name));
        }
        Statement::AnalyzeCohortRetention {
            table,
            table_raw_name,
            entity_expr,
            bucket_expr,
            where_clause,
        }
        | Statement::AnalyzeDrift {
            table,
            table_raw_name,
            val_expr: entity_expr,
            split_expr: bucket_expr,
            where_clause,
            ..
        } => {
            [entity_expr, bucket_expr]
                .into_iter()
                .chain(where_clause)
                .for_each(&mut expr);
            collect_tables_from_ref(table, table_raw_name.as_deref(), &empty, &mut out);
        }
        Statement::DetectChangepoints {
            table,
            table_raw_name,
            val_expr,
            order_by,
            where_clause,
            ..
        } => {
            std::iter::once(val_expr)
                .chain(order_by.iter().filter_map(|k| k.expr.as_ref()))
                .chain(where_clause)
                .for_each(&mut expr);
            collect_tables_from_ref(table, table_raw_name.as_deref(), &empty, &mut out);
        }
        Statement::AnalyzeCorrelation {
            table,
            table_raw_name,
            columns,
            where_clause,
        } => {
            columns
                .iter()
                .map(|(_, e)| e)
                .chain(where_clause)
                .for_each(&mut expr);
            collect_tables_from_ref(table, table_raw_name.as_deref(), &empty, &mut out);
        }
        Statement::DeleteFrom { where_clause, .. }
        | Statement::PromoteDataset { where_clause, .. }
        | Statement::ClusterFailures { where_clause, .. }
        | Statement::DiffTrajectoryFailureCluster { where_clause, .. }
        | Statement::AnalyzeKvCache { where_clause, .. }
        | Statement::DetectAgentLoops { where_clause, .. } => {
            if let Some(e) = where_clause {
                expr(e);
            }
        }
        Statement::UpdateTable {
            assignments,
            where_clause,
            ..
        } => {
            for (_, e) in assignments {
                expr(e);
            }
            if let Some(e) = where_clause {
                expr(e);
            }
        }
        Statement::InsertInto { values, .. } => {
            for e in values.iter().flatten() {
                expr(e);
            }
        }
        Statement::CreateClickHouseMv { select, .. } => {
            collect_referenced_tables_from_select(select, &empty, &mut out);
        }
        // A dictionary loads from a custom table, never through the SQL name lookup.
        Statement::CreateCustomTable { columns, .. }
        | Statement::CreateDictionary { columns, .. } => {
            columns.iter().flat_map(column_exprs).for_each(expr);
        }
        Statement::AlterTable { actions, .. } => {
            for a in actions {
                match a {
                    AlterTableAction::Update {
                        assignments,
                        where_clause,
                    } => {
                        for (_, e) in assignments {
                            expr(e);
                        }
                        expr(where_clause);
                    }
                    AlterTableAction::DeleteWhere { where_clause } => expr(where_clause),
                    AlterTableAction::AddColumn { column, .. } => {
                        column_exprs(column).for_each(&mut expr);
                    }
                    AlterTableAction::ModifyColumn {
                        default_expr,
                        materialized_expr,
                        alias_expr,
                        ..
                    } => {
                        for e in [default_expr, materialized_expr, alias_expr]
                            .into_iter()
                            .flatten()
                        {
                            expr(e);
                        }
                    }
                    AlterTableAction::DropColumn { .. }
                    | AlterTableAction::RenameColumn { .. }
                    | AlterTableAction::ClearColumn { .. }
                    | AlterTableAction::AddIndex { .. }
                    | AlterTableAction::DropIndex { .. }
                    | AlterTableAction::MaterializeIndex { .. }
                    | AlterTableAction::ClearIndex { .. }
                    | AlterTableAction::AddProjection { .. }
                    | AlterTableAction::DropProjection { .. }
                    | AlterTableAction::MaterializeProjection { .. }
                    | AlterTableAction::ClearProjection { .. }
                    | AlterTableAction::ModifyTtl { .. }
                    | AlterTableAction::RemoveTtl
                    | AlterTableAction::ModifySetting { .. }
                    | AlterTableAction::ModifyComment { .. } => {}
                }
            }
        }
        // These carry SQL text or a stored name. `Sources` and the migration check resolve it.
        Statement::PrepareStmt { .. }
        | Statement::ExecutePrepared { .. }
        | Statement::DeallocatePrepared { .. }
        | Statement::CreateView { .. }
        | Statement::CreateMaterializedView { .. }
        | Statement::RefreshMaterializedView { .. }
        // These read only built-in storage, the catalog, or the table they change.
        | Statement::BeginTx { .. }
        | Statement::CommitTx { .. }
        | Statement::RollbackTx { .. }
        | Statement::Savepoint { .. }
        | Statement::ReleaseSavepoint { .. }
        | Statement::RollbackToSavepoint { .. }
        | Statement::CreateTable { .. }
        | Statement::RenameTable { .. }
        | Statement::TruncateTable { .. }
        | Statement::DropTable { .. }
        | Statement::CreateIndex { .. }
        | Statement::DropIndex { .. }
        | Statement::ShowIndexes
        | Statement::CreateRole { .. }
        | Statement::DropRole { .. }
        | Statement::GrantRole { .. }
        | Statement::RevokeRole { .. }
        | Statement::ShowRoles
        | Statement::SetRole { .. }
        | Statement::CreatePolicy { .. }
        | Statement::DropPolicy { .. }
        | Statement::ShowPolicies
        | Statement::CreateEncryptionKey { .. }
        | Statement::RotateEncryptionKey { .. }
        | Statement::ShredEncryptionKey { .. }
        | Statement::ShowEncryptionKeys
        | Statement::ShowEncryptionStatus
        | Statement::CopyFrom { .. }
        | Statement::Notify { .. }
        | Statement::Listen { .. }
        | Statement::CreateTrigger { .. }
        | Statement::DropTrigger { .. }
        | Statement::ShowTriggers
        | Statement::RestorePitr { .. }
        | Statement::ShowTree { .. }
        | Statement::ShowLineage
        | Statement::ShowTimeline { .. }
        | Statement::ShowTables
        | Statement::ShowViews
        | Statement::ShowTiers
        | Statement::ShowQueries { .. }
        | Statement::DescribeTable { .. }
        | Statement::DropMaterializedView { .. }
        | Statement::DropDictionary { .. }
        | Statement::ReloadDictionary { .. }
        | Statement::ShowDictionaries
        | Statement::ArchiveToTape { .. }
        | Statement::RestoreFromTape { .. }
        | Statement::ApplyRetention
        | Statement::BackupTo { .. }
        | Statement::DeleteUser { .. }
        | Statement::PurgeTrace { .. }
        | Statement::Vacuum
        | Statement::VacuumTable { .. }
        | Statement::OptimizeTable { .. }
        | Statement::CheckTable { .. }
        | Statement::ShowCreate { .. }
        | Statement::CreateDatabase { .. }
        | Statement::DropDatabase { .. }
        | Statement::ShowDatabases
        | Statement::UseDatabase { .. }
        | Statement::ShowProcesses
        | Statement::KillQuery { .. }
        | Statement::SystemCmd(_)
        | Statement::AnalyzeCache { .. }
        | Statement::AnalyzeVoice { .. }
        | Statement::SyncMultimodal { .. }
        | Statement::DiffExperiments { .. }
        | Statement::DiffTrajectories { .. }
        | Statement::ScanMerklePii { .. }
        | Statement::ScanMerklePatterns { .. }
        | Statement::SearchMerkleBm25 { .. }
        | Statement::DiscoverCausalForks { .. }
        | Statement::SimulateKvRouting { .. }
        | Statement::CreateExternalTable { .. }
        | Statement::DropExternalTable { .. }
        | Statement::ShowExternalTables
        | Statement::Replay { .. }
        | Statement::HybridSearch { .. }
        | Statement::MineDpo { .. }
        | Statement::MineGrpo { .. }
        | Statement::RecallMemory { .. }
        | Statement::ExportLeRobot { .. }
        | Statement::RehydrateTrajectory { .. }
        | Statement::AnalyzeCompaction { .. }
        | Statement::ProveTrace { .. }
        | Statement::ProveErasure { .. }
        | Statement::VerifyProof { .. }
        | Statement::ShowAttestationPublicKey
        | Statement::SliceVideo { .. }
        | Statement::UpdateTrainingPriority { .. }
        | Statement::ShowTrainingStreamStats { .. }
        | Statement::CreateBranch { .. }
        | Statement::ShowBranches { .. }
        | Statement::DiffBranch { .. }
        | Statement::MergeBranch { .. }
        | Statement::DropBranch { .. }
        | Statement::CreateContinuousAlert { .. }
        | Statement::ShowContinuousAlerts { .. }
        | Statement::DropContinuousAlert { .. }
        | Statement::ShowAlertHistory { .. }
        | Statement::MineScenarios { .. }
        | Statement::VerifyIntegrity
        | Statement::VerifyCompliance
        | Statement::CreateRollupView { .. }
        | Statement::ShowRollupViews { .. }
        | Statement::DropRollupView { .. }
        | Statement::ShowStreamSources { .. }
        | Statement::ShowCdcSinks { .. }
        | Statement::SetGeoResidencyPolicy { .. }
        | Statement::DropGeoResidencyPolicy { .. }
        | Statement::ShowGeoResidencyPolicies
        | Statement::ShowReplicationStatus
        | Statement::Stats
        | Statement::Flush
        | Statement::Compact => {}
    }
    out
}

struct Sources<'a> {
    db: &'a TrajectDb,
    role: Option<&'a str>,
    /// The role that the handler of this route looks prepared statements up with.
    prepared_role: Option<&'a str>,
    level: u32,
    prepared: HashMap<String, Option<(String, SqlDialect)>>,
    catalog: PendingCatalog,
    /// The statement is a `down` entry, which runs only after a failed migration.
    down: bool,
}

impl<'a> Sources<'a> {
    fn new(
        db: &'a TrajectDb,
        role: Option<&'a str>,
        prepared_role: Option<&'a str>,
        level: u32,
    ) -> Self {
        Self {
            db,
            role,
            prepared_role,
            level,
            prepared: HashMap::new(),
            catalog: PendingCatalog::default(),
            down: false,
        }
    }

    fn reads_lake(&mut self, stmt: &Statement, dialect: SqlDialect, depth: usize) -> Result<bool> {
        if depth > TrajectDb::MAX_PREPARED_EXECUTE_PREVIEW_DEPTH {
            return Err(DbError::InvalidArgument(
                "cannot resolve nested prepared statement".into(),
            ));
        }
        let mut names = match stmt {
            Statement::ExplainAnalyze(inner) => {
                return self.reads_lake(inner, dialect, depth);
            }
            // Plain EXPLAIN only plans, so nothing it names is read, created or dropped.
            Statement::Explain(_) => return Ok(false),
            Statement::PrepareStmt { name, sql_template } => {
                // Apply only stores the text. The EXECUTE that runs it is checked below.
                self.prepared.insert(
                    name.to_ascii_lowercase(),
                    Some((sql_template.clone(), dialect)),
                );
                return Ok(false);
            }
            Statement::DeallocatePrepared { name } => {
                self.prepared.insert(name.to_ascii_lowercase(), None);
                return Ok(false);
            }
            Statement::ExecutePrepared { name, params } => {
                let role = self.prepared_role;
                let pair = match self.prepared.get(&name.to_ascii_lowercase()) {
                    Some(v) => v.clone(),
                    None => match self.db.get_prepared_statement_with_dialect(role, name)? {
                        None if role.is_some() && self.db.is_role_superuser(role) => {
                            self.db.get_prepared_statement_with_dialect(None, name)?
                        }
                        other => other,
                    },
                };
                let Some((template, template_dialect)) = pair else {
                    // Missing/stale templates are handled by the existing prepared-entry gate.
                    return Ok(false);
                };
                let text = crate::security::bind_prepared_params(&template, params)?;
                let d = if self.level
                    < crate::cluster::apply_level::LEVEL_PREPARED_SET_ROLE_AND_DIALECT
                {
                    SqlDialect::Standard
                } else {
                    template_dialect
                };
                let bound = parse_as_applied(&text, d)?;
                return self.reads_lake(&bound, d, depth + 1);
            }
            // Creating a live view stores its text and reads nothing. The body counts
            // for the later statements that read the view.
            Statement::CreateView { .. } => BTreeSet::new(),
            Statement::CreateMaterializedView { query_sql, .. } => {
                source_names(&ViewBody::new(query_sql, dialect).parse()?)
            }
            Statement::RefreshMaterializedView { name } => {
                let mut names = BTreeSet::new();
                for body in self.catalog.refreshed_bodies(self.db, name, self.down)? {
                    names.extend(source_names(&body.parse()?));
                }
                names
            }
            _ => source_names(stmt),
        };
        // From this level ANALYZE runs as its caller. A caller who is not a superuser is then
        // denied a direct URI before any I/O, with the same recorded outcome on every replica.
        let uri_denied = matches!(stmt, Statement::AnalyzeTable { .. })
            && self.level >= crate::cluster::apply_level::LEVEL_ANALYZE_TABLE_SCOPED_ROLE
            && !self.db.is_role_superuser(self.role);
        let mut visited = HashSet::new();
        while let Some(name) = names.pop_first() {
            if !visited.insert(name.clone()) {
                continue;
            }
            if is_direct_uri(&name) {
                if uri_denied {
                    continue;
                }
                return Ok(true);
            }
            let reads = self.catalog.resolve(self.db, &name, self.down)?;
            if reads.external {
                return Ok(true);
            }
            for body in reads.bodies {
                names.extend(source_names(&body.parse()?));
            }
        }
        self.catalog.note(self.db, stmt, dialect, self.down)?;
        Ok(false)
    }
}

fn membership(stmt: &Statement) -> Option<(&Expr, &SelectStmt, bool)> {
    let predicate = match stmt {
        Statement::DeleteFrom { where_clause, .. }
        | Statement::UpdateTable { where_clause, .. } => where_clause.as_ref()?,
        _ => return None,
    };
    match predicate {
        Expr::InSubquery { expr, subquery } => Some((expr, subquery, false)),
        Expr::NotInSubquery { expr, subquery } => Some((expr, subquery, true)),
        _ => None,
    }
}

fn render_value(v: &JsonValue, dialect: SqlDialect) -> Result<String> {
    match v {
        JsonValue::Null => Ok("NULL".into()),
        JsonValue::Bool(b) => Ok(b.to_string()),
        JsonValue::Int(i) => Ok(i.to_string()),
        JsonValue::UInt(u) => Ok(u.to_string()),
        JsonValue::Float(f) if f.is_finite() => Ok(format!("{f:?}")),
        JsonValue::String(s) if s.len() > MAX_SOURCE_SQL => Err(too_large()),
        JsonValue::String(s) if !s.contains('\0') => {
            let mut escaped = s.replace('\'', "''");
            if dialect == SqlDialect::ClickHouse {
                escaped = escaped.replace('\\', "\\\\");
            }
            Ok(format!("'{escaped}'"))
        }
        _ => Err(refuse()),
    }
}

fn matches_value(expr: &Expr, value: &JsonValue) -> bool {
    match (expr, value) {
        (Expr::Literal(Literal::Null), JsonValue::Null) => true,
        (Expr::Literal(Literal::Bool(x)), JsonValue::Bool(y)) => x == y,
        (Expr::Literal(Literal::Int(x)), JsonValue::Int(y)) => x == y,
        (Expr::Literal(Literal::UInt(x)), JsonValue::UInt(y)) => x == y,
        (Expr::Literal(Literal::Float(x)), JsonValue::Float(y)) => x.to_bits() == y.to_bits(),
        (Expr::Literal(Literal::Str(x)), JsonValue::String(y)) => x == y,
        (Expr::UnaryNeg(inner), JsonValue::Int(y)) => {
            matches!(inner.as_ref(), Expr::Literal(Literal::Int(x)) if x.checked_neg() == Some(*y))
        }
        (Expr::UnaryNeg(inner), JsonValue::Float(y)) => {
            matches!(inner.as_ref(), Expr::Literal(Literal::Float(x)) if (-x).to_bits() == y.to_bits())
        }
        _ => false,
    }
}

/// The distinct cells of `rows` and the subquery that returns them. Two cells are the same only
/// with the same type and value, so `1`, `1.0` and `'1'` are all kept.
fn literal_query(
    rows: &[Vec<JsonValue>],
    dialect: SqlDialect,
) -> Result<(Vec<&JsonValue>, String)> {
    if rows.len() > MAX_SOURCE_ROWS {
        return Err(too_large());
    }
    let mut seen = HashSet::new();
    let (mut cells, mut list) = (Vec::new(), String::new());
    for row in rows {
        let [cell] = row.as_slice() else {
            return Err(refuse());
        };
        let text = render_value(cell, dialect)?;
        let start = list.len();
        if start > 0 {
            list.push_str(", ");
        }
        list.push_str(&text);
        if !seen.insert((std::mem::discriminant(cell), text)) {
            list.truncate(start);
            continue;
        }
        if list.len() > MAX_SOURCE_SQL {
            return Err(too_large());
        }
        cells.push(cell);
    }
    let query = if cells.is_empty() {
        EMPTY_SOURCE.into()
    } else {
        format!("SELECT arrayJoin([{list}]) AS v")
    };
    Ok((cells, query))
}

fn array_values(s: &SelectStmt) -> Option<&Vec<Expr>> {
    let [SelectItem::Expr { expr: Expr::Function { args: joined, .. }, .. }] =
        s.projections.as_slice()
    else {
        return None;
    };
    match joined.as_slice() {
        [Expr::Function { args: values, .. }] => Some(values),
        _ => None,
    }
}

fn check_literals(s: &SelectStmt, cells: &[&JsonValue]) -> bool {
    let shape = if cells.is_empty() {
        EMPTY_SOURCE
    } else {
        "SELECT arrayJoin([NULL]) AS v"
    };
    let Ok(Statement::Select(mut expected)) = parse_query(shape) else {
        return false;
    };
    if cells.is_empty() {
        return &expected == s;
    }
    let Some(values) = array_values(s) else {
        return false;
    };
    if values.len() != cells.len()
        || !values.iter().zip(cells).all(|(expr, cell)| matches_value(expr, cell))
    {
        return false;
    }
    // Apart from the values, the subquery must be exactly the one that was written.
    if let [SelectItem::Expr { expr: Expr::Function { args: joined, .. }, .. }] =
        expected.projections.as_mut_slice()
        && let [Expr::Function { args, .. }] = joined.as_mut_slice()
    {
        args.clone_from(values);
    }
    &expected == s
}

/// The byte range of the subquery text. Only the entire RHS of a single membership predicate can
/// be replaced without a general SQL printer, so the text must parse to exactly that subquery.
/// An assignment can have parentheses before it.
fn source_range(sql: &str, source: &SelectStmt, dialect: SqlDialect) -> Result<Range<usize>> {
    let end = sql.rfind(')').ok_or_else(refuse)?;
    sql.match_indices('(')
        .take(MAX_SOURCE_STARTS)
        .map(|(open, _)| open + 1..end)
        .find(|range| {
            let text = sql.get(range.clone()).unwrap_or_default();
            matches!(parse_as_applied(text, dialect), Ok(Statement::Select(s)) if &s == source)
        })
        .ok_or_else(refuse)
}

/// A source that the leader has to read before the statement can be proposed.
#[derive(Debug, Clone)]
pub(super) struct SourceRead {
    /// The statement with its volatile calls already replaced. The second pass proposes this
    /// text, because replacing them again would give other values.
    sql: String,
    dialect: SqlDialect,
    role: Option<String>,
    level: u32,
    source: SelectStmt,
}

/// The rows of a source, with the term and the last schema change of the catalog that gave the
/// source its meaning.
pub(super) struct SourceRows {
    read: SourceRead,
    rows: Vec<Vec<JsonValue>>,
    pub(super) epoch: (u64, u64),
}

/// What a request needs before it can enter the log.
#[derive(Debug)]
pub(super) enum Admission<T> {
    /// It reads no external source.
    Local,
    Read(Box<SourceRead>),
    /// The request with the values in place of the source.
    Frozen(T),
}

/// Whether an expression calls a dictionary lookup, also inside its subqueries. A dictionary has
/// no table name in the query, so the collected names do not show it.
fn expr_reads_dictionary(expr: &Expr) -> bool {
    let any = |list: &[Expr]| list.iter().any(expr_reads_dictionary);
    match expr {
        Expr::Function { name, args } => executor::is_dict_lookup_function(name) || any(args),
        Expr::Window {
            func,
            args,
            partition_by_exprs,
            order_by,
            ..
        } => {
            executor::is_dict_lookup_function(func)
                || any(args)
                || any(partition_by_exprs)
                || order_by_reads_dictionary(order_by)
        }
        Expr::Lambda { body, .. }
        | Expr::CountDistinct(body)
        | Expr::UnaryNeg(body)
        | Expr::Not(body)
        | Expr::Cast { expr: body, .. }
        | Expr::InList { expr: body, .. }
        | Expr::NotInList { expr: body, .. }
        | Expr::IsNull { expr: body, .. } => expr_reads_dictionary(body),
        Expr::InSubquery { expr, subquery } | Expr::NotInSubquery { expr, subquery } => {
            expr_reads_dictionary(expr) || select_reads_dictionary(subquery)
        }
        Expr::Exists(subquery) | Expr::ScalarSubquery(subquery) => {
            select_reads_dictionary(subquery)
        }
        Expr::Binary { left, right, .. } => {
            expr_reads_dictionary(left) || expr_reads_dictionary(right)
        }
        Expr::Between {
            expr, low, high, ..
        } => [expr, low, high].into_iter().any(|e| expr_reads_dictionary(e)),
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            [operand, else_expr]
                .into_iter()
                .flatten()
                .any(|e| expr_reads_dictionary(e))
                || branches
                    .iter()
                    .any(|(when, then)| expr_reads_dictionary(when) || expr_reads_dictionary(then))
        }
        Expr::Literal(_)
        | Expr::Ordinal(_)
        | Expr::Column(_)
        | Expr::JsonExtract { .. }
        | Expr::Matches(_)
        | Expr::SimilarTo { .. }
        | Expr::Trajectory(_)
        | Expr::QualifiedTrajectory(_) => false,
    }
}

fn order_by_reads_dictionary(items: &[OrderByItem]) -> bool {
    items.iter().filter_map(|item| item.expr.as_ref()).any(expr_reads_dictionary)
}

fn select_reads_dictionary(select: &SelectStmt) -> bool {
    let table = |t: &TableRef| matches!(t, TableRef::Subquery(s) if select_reads_dictionary(s));
    select.ctes.iter().any(|cte| select_reads_dictionary(&cte.query))
        || table(&select.from)
        || select
            .joins
            .iter()
            .any(|j| table(&j.table) || j.on.as_ref().is_some_and(expr_reads_dictionary))
        || select.array_joins.iter().any(|a| expr_reads_dictionary(&a.expr))
        || select.projections.iter().any(|item| {
            matches!(item, SelectItem::Expr { expr, .. } if expr_reads_dictionary(expr))
        })
        || select.where_clause.as_ref().is_some_and(expr_reads_dictionary)
        || select.group_by_exprs.iter().any(expr_reads_dictionary)
        || select.having.as_ref().is_some_and(expr_reads_dictionary)
        || order_by_reads_dictionary(&select.order_by)
        || select
            .limit_by
            .as_ref()
            .is_some_and(|(_, by)| by.iter().any(expr_reads_dictionary))
        || select.set_ops.iter().any(|(_, s)| select_reads_dictionary(s))
}

/// A view body is a SELECT or a set operation of them.
fn body_reads_dictionary(body: &Statement) -> bool {
    match body {
        Statement::Select(s) => select_reads_dictionary(s),
        Statement::SetOp {
            left,
            right,
            order_by,
            ..
        } => {
            body_reads_dictionary(left)
                || body_reads_dictionary(right)
                || order_by_reads_dictionary(order_by)
        }
        _ => false,
    }
}

/// Whether `source` and the live views behind it read nothing but external sources.
fn reads_external_only(db: &TrajectDb, source: &SelectStmt) -> Result<bool> {
    if select_reads_dictionary(source) {
        return Ok(false);
    }
    // The statement is the only one of its request, so no earlier one changes the catalog.
    let catalog = PendingCatalog::default();
    let mut names = BTreeSet::new();
    collect_referenced_tables_from_select(source, &HashSet::new(), &mut names);
    let mut visited = HashSet::new();
    while let Some(name) = names.pop_first() {
        if is_direct_uri(&name) || !visited.insert(name.clone()) {
            continue;
        }
        let reads = catalog.resolve(db, &name, false)?;
        if !reads.external && reads.bodies.is_empty() {
            return Ok(false);
        }
        for body in reads.bodies {
            let body = body.parse()?;
            if body_reads_dictionary(&body) {
                return Ok(false);
            }
            names.extend(source_names(&body));
        }
    }
    Ok(true)
}

/// Check the shape and the rights of a statement that reads a source, without reading it.
fn plan(
    db: &TrajectDb,
    sql: &str,
    stmt: &Statement,
    dialect: SqlDialect,
    role: Option<&str>,
    level: u32,
) -> Result<SourceRead> {
    let (lhs, source, _) = membership(stmt).ok_or_else(refuse)?;
    if !matches!(lhs, Expr::Column(_))
        || !matches!(
            &source.from,
            TableRef::ExternalParquet { .. }
                | TableRef::ExternalIceberg { .. }
                | TableRef::MaterializedView(_)
        )
        || !source.ctes.is_empty()
        || !source.joins.is_empty()
        || !source.array_joins.is_empty()
        || !source.set_ops.is_empty()
        || !matches!(
            source.projections.as_slice(),
            [SelectItem::Expr {
                expr: Expr::Column(_),
                ..
            }]
        )
        || source.sample.is_some()
        || source.branch.is_some()
        || executor::replicated_write_evaluates_volatile_function(stmt)
    {
        return Err(refuse());
    }
    source_range(sql, source, dialect)?;
    if matches!(
        &source.from,
        TableRef::ExternalParquet { .. } | TableRef::ExternalIceberg { .. }
    ) && !db.is_role_superuser(role)
    {
        return Err(access_denied());
    }
    executor::pre_check_dml_correlation(db, stmt, role).map_err(|e| match e {
        DbError::PermissionDenied(_) => access_denied(),
        _ => refuse(),
    })?;
    if !reads_external_only(db, source)? {
        return Err(refuse());
    }
    Ok(SourceRead {
        sql: sql.to_owned(),
        dialect,
        role: role.map(str::to_owned),
        level,
        source: source.clone(),
    })
}

fn access_denied() -> DbError {
    DbError::PermissionDenied("external source access denied".into())
}

/// Run the source query with the caller's rights. An error text can name the location, so it is
/// not passed on.
fn run_source(
    db: &TrajectDb,
    read: &SourceRead,
    deadline: Instant,
    cancel: Arc<AtomicBool>,
) -> Result<Vec<Vec<JsonValue>>> {
    let _level = crate::cluster::apply_level::ApplyLevelScope::enter(read.level);
    let _legacy = LegacyClickHouseEscapes::enter();
    let mut source = read.source.clone();
    source.limit = Some(source.limit.unwrap_or(usize::MAX).min(MAX_SOURCE_ROWS + 1));
    let mut context = db
        .default_query_ctx(Some(cancel))
        .with_clickhouse_dialect(read.dialect == SqlDialect::ClickHouse)
        .with_read_only(true);
    context.deadline = Some(context.deadline.unwrap_or(deadline).min(deadline));
    context.max_memory_bytes = match context.max_memory_bytes {
        0 => MAX_SOURCE_MEMORY,
        n => n.min(MAX_SOURCE_MEMORY),
    };
    let result = executor::execute_statement_with_ctx(
        db,
        Statement::Select(source),
        read.role.as_deref(),
        &crate::engine::next_stateless_tx_session_id("raft_source"),
        &context,
    )
    .map_err(|e| match e {
        DbError::PermissionDenied(_) => access_denied(),
        DbError::ResourceExhausted(_) | DbError::PayloadTooLarge(_) => too_large(),
        DbError::Timeout(_) | DbError::QueryCancelled(_) | DbError::Unavailable { .. } => {
            DbError::ResourceExhausted(READ_TIMED_OUT.into())
        }
        _ => DbError::InvalidArgument(READ_FAILED.into()),
    })?;
    if result.columns.len() != 1 {
        return Err(refuse());
    }
    Ok(result.rows)
}

struct ReadSlot(Arc<AtomicUsize>);

impl ReadSlot {
    fn take(slots: &Arc<AtomicUsize>) -> Result<Self> {
        let slot = Self(Arc::clone(slots));
        if slots.fetch_add(1, Ordering::AcqRel) >= MAX_SOURCE_READS {
            // The dropped slot takes its count back.
            return Err(DbError::ResourceExhausted(format!(
                "{LAKE_SOURCE_READS_BUSY_MSG}; nothing was written, retry the write"
            )));
        }
        Ok(slot)
    }
}

impl Drop for ReadSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Wait for `job` until `deadline` or until `stop`. A scan cannot be interrupted inside a request
/// to the object store, so it runs on its own thread and keeps its slot until it ends.
fn run_within<T: Send + 'static>(
    slots: &Arc<AtomicUsize>,
    deadline: Instant,
    stop: impl Fn() -> bool,
    job: impl FnOnce(Arc<AtomicBool>) -> Result<T> + Send + 'static,
) -> Result<T> {
    let slot = ReadSlot::take(slots)?;
    let cancel = Arc::new(AtomicBool::new(false));
    let cancelled = Arc::clone(&cancel);
    let (done, result) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("raft-source-read".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let _slot = slot;
            let _ = done.send(job(cancelled));
        })
        .map_err(DbError::Io)?;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match result.recv_timeout(left.min(Duration::from_millis(50))) {
            Ok(result) => return result,
            Err(RecvTimeoutError::Disconnected) => {
                return Err(DbError::InvalidArgument(READ_FAILED.into()));
            }
            Err(RecvTimeoutError::Timeout) if left.is_zero() || stop() => {
                cancel.store(true, Ordering::Release);
                return Err(DbError::ResourceExhausted(READ_TIMED_OUT.into()));
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Read the source of a planned statement. The caller holds no shard lock.
pub(super) fn read_source(
    db: &Arc<TrajectDb>,
    slots: &Arc<AtomicUsize>,
    read: SourceRead,
    epoch: (u64, u64),
    deadline: Instant,
    stop: impl Fn() -> bool,
) -> Result<SourceRows> {
    let (job_db, job_read) = (Arc::clone(db), read.clone());
    let rows = run_within(slots, deadline, stop, move |cancel| {
        run_source(&job_db, &job_read, deadline, cancel)
    })?;
    Ok(SourceRows { read, rows, epoch })
}

/// Stored rows of the target, which apply compares with the values one by one. A target without
/// a count gives `0`, so its statement is not refused here.
fn target_rows(db: &TrajectDb, stmt: &Statement) -> u64 {
    let (Statement::DeleteFrom { table, .. } | Statement::UpdateTable { table, .. }) = stmt else {
        return 0;
    };
    let is_spans = table.eq_ignore_ascii_case("spans");
    if !is_spans && let Some(name) = db.custom_tables().sql_table_name(table) {
        let count = db.custom_tables().count_rows_fast(&name, false);
        return count.ok().flatten().unwrap_or(0);
    }
    let Ok(inner) = db.inner.read() else {
        return 0;
    };
    let rows = if is_spans {
        inner.columnar.total_rows() + inner.total_memtable_len()
    } else {
        inner.eval_lsm.user_table_row_count(table).ok().flatten().unwrap_or(0)
    };
    rows as u64
}

/// Put the values in place of the source and reparse the result to verify the target, the
/// assignments, the operator and the literal types. `target_rows` counts the rows of the target.
fn freeze(rows: &SourceRows, target_rows: impl FnOnce(&Statement) -> u64) -> Result<String> {
    let SourceRead { sql, dialect, .. } = &rows.read;
    let stmt = parse_as_applied(sql, *dialect)?;
    let (lhs, source, negated) = membership(&stmt).ok_or_else(refuse)?;
    let (cells, replacement) = literal_query(&rows.rows, *dialect)?;
    let mut frozen = sql.clone();
    frozen.replace_range(source_range(sql, source, *dialect)?, &replacement);
    let parsed = parse_as_applied(&frozen, *dialect).map_err(|_| refuse())?;
    let target_unchanged = match (&stmt, &parsed) {
        (
            Statement::DeleteFrom {
                database: a,
                table: b,
                ..
            },
            Statement::DeleteFrom {
                database: c,
                table: d,
                ..
            },
        ) => a == c && b == d,
        (
            Statement::UpdateTable {
                database: a,
                table: b,
                assignments: l,
                ..
            },
            Statement::UpdateTable {
                database: c,
                table: d,
                assignments: r,
                ..
            },
        ) => a == c && b == d && l == r,
        _ => false,
    };
    let (new_lhs, constants, new_negated) = membership(&parsed).ok_or_else(refuse)?;
    if !target_unchanged
        || new_lhs != lhs
        || new_negated != negated
        || !source_names(&parsed).is_empty()
        || !check_literals(constants, &cells)
    {
        return Err(refuse());
    }
    // The text that apply builds for every row, which is much longer than the SQL.
    let length = format!("{constants:?}").len();
    if length > SHORT_APPLY_TEXT
        && target_rows(&stmt).saturating_mul(length as u64) > MAX_APPLY_BYTES
    {
        return Err(DbError::InvalidArgument(TARGET_TOO_LARGE.into()));
    }
    Ok(frozen)
}

/// Freeze the statement with `rows` when they were read for the same dialect, caller and level.
/// Otherwise ask for a read.
fn plan_or_freeze(
    db: &TrajectDb,
    sql: &str,
    stmt: &Statement,
    dialect: SqlDialect,
    role: Option<&str>,
    level: u32,
    rows: Option<&SourceRows>,
) -> Result<Admission<String>> {
    let usable = rows.filter(|r| {
        r.read.dialect == dialect && r.read.role.as_deref() == role && r.read.level == level
    });
    match usable {
        Some(rows) => freeze(rows, |stmt| target_rows(db, stmt)).map(Admission::Frozen),
        None => {
            let read = plan(db, sql, stmt, dialect, role, level)?;
            Ok(Admission::Read(Box::new(read)))
        }
    }
}

pub(super) fn ddl(
    db: &TrajectDb,
    sql: &str,
    role: Option<&str>,
    level: u32,
    rows: Option<&SourceRows>,
) -> Result<Admission<String>> {
    if !may_read_table(sql) {
        return Ok(Admission::Local);
    }
    let _level = crate::cluster::apply_level::ApplyLevelScope::enter(level);
    let stmt = parse_query(sql)?;
    let dialect = SqlDialect::Standard;
    if !Sources::new(db, role, role, level).reads_lake(&stmt, dialect, 0)? {
        return Ok(Admission::Local);
    }
    plan_or_freeze(db, sql, &stmt, dialect, role, level, rows)
}

fn replace_body(req: &HttpRequest, sql: &str, replacement: String) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(&req.body).map_err(|_| refuse())?;
    let Ok(JsonValue::Object(mut obj)) = json::parse(text) else {
        return if req.path == "/api/v1/query" && text.trim() == sql {
            Ok(replacement.into_bytes())
        } else {
            Err(refuse())
        };
    };
    match req.path.trim_end_matches('/') {
        "/api/v1/query" => {
            if obj.contains_key("query") && obj.contains_key("sql") {
                return Err(refuse());
            }
            let key = if obj.contains_key("query") {
                "query"
            } else {
                "sql"
            };
            obj.insert(key.into(), JsonValue::String(replacement));
        }
        "/api/v1/admin/migrations/rollback" => {
            if !matches!(obj.get("inverse_sqls"), Some(JsonValue::Array(items)) if items.len() == 1)
            {
                return Err(refuse());
            }
            obj.insert(
                "inverse_sqls".into(),
                JsonValue::Array(vec![JsonValue::String(replacement)]),
            );
        }
        "/api/v1/admin/migrations/record" => {
            if obj.contains_key("down")
                || (obj.contains_key("sql") && obj.contains_key("statements"))
                || obj
                    .get("statements")
                    .is_some_and(|v| !matches!(v, JsonValue::Array(items) if items.len() == 1))
            {
                return Err(refuse());
            }
            if obj
                .get("checksum")
                .and_then(JsonValue::as_str)
                .is_none_or(|s| s.trim().is_empty())
            {
                let original = obj.get("sql").and_then(JsonValue::as_str).unwrap_or(sql);
                let checksum = crate::storage::migrations::blake3_hex(original.as_bytes());
                obj.insert("checksum".into(), JsonValue::String(checksum));
            }
            if obj.contains_key("statements") {
                obj.insert(
                    "statements".into(),
                    JsonValue::Array(vec![JsonValue::String(replacement)]),
                );
            } else {
                obj.insert("sql".into(), JsonValue::String(replacement));
            }
        }
        _ => return Err(refuse()),
    }
    Ok(JsonValue::Object(obj).to_canonical_string().into_bytes())
}

pub(super) fn http(
    db: &TrajectDb,
    req: &HttpRequest,
    principal: &crate::engine::AuthenticatedPrincipal,
    level: u32,
    rows: Option<&SourceRows>,
) -> Result<Admission<Vec<u8>>> {
    let _level = crate::cluster::apply_level::ApplyLevelScope::enter(level);
    let texts: Vec<(String, SqlDialect, bool)> = if is_migration_path(&req.path) {
        let (texts, dialect) = replicated_http_write_sql_texts_tagged(db, req, level)?;
        texts.into_iter().map(|(sql, down)| (sql, dialect, down)).collect()
    } else if is_schedule_path(&req.path) {
        crate::server::routes::iceberg_schedule_query_at_apply(db, req)
            .into_iter()
            .map(|sql| (sql, SqlDialect::Standard, false))
            .collect()
    } else {
        replicated_http_write_sql_texts_with_dialect(db, req, level)?
            .into_iter()
            .map(|(sql, dialect)| (sql, dialect, false))
            .collect()
    };
    let role = principal.resolved_role.as_deref();
    let prepared_role = crate::server::routes::http_write_prepared_stmt_role(db, req, principal);
    let mut sources = Sources::new(db, role, prepared_role, level);
    for (sql, dialect, down) in &texts {
        if !may_read_table(sql) {
            continue;
        }
        sources.down = *down;
        let _legacy =
            (*dialect == SqlDialect::ClickHouse).then(LegacyClickHouseEscapes::enter);
        let stmt = match parse_query_with_dialect(sql, *dialect) {
            Ok(stmt) => stmt,
            Err(_) => {
                // The ordinary handler owns syntax errors. Inspect every parseable part
                // of a compound statement without rewriting an ambiguous request.
                for part in crate::storage::migrations::split_migration_sql_at(level, sql)? {
                    if let Ok(part) = parse_query_with_dialect(&part, *dialect)
                        && sources.reads_lake(&part, *dialect, 0)?
                    {
                        return Err(refuse());
                    }
                }
                continue;
            }
        };
        if !sources.reads_lake(&stmt, *dialect, 0)? {
            continue;
        }
        if texts.len() != 1
            || !matches!(
                req.path.trim_end_matches('/'),
                "/api/v1/query"
                    | "/api/v1/admin/migrations/record"
                    | "/api/v1/admin/migrations/rollback"
            )
            || role.is_none() && !principal.is_superuser
            || crate::server::routes::resolve_clickhouse_http_database(req)
                .is_ok_and(|(name, explicit)| explicit && !name.eq_ignore_ascii_case("default"))
        {
            return Err(refuse());
        }
        let replacement = match plan_or_freeze(db, sql, &stmt, *dialect, role, level, rows)? {
            Admission::Frozen(sql) => sql,
            Admission::Read(read) => return Ok(Admission::Read(read)),
            Admission::Local => continue,
        };
        let body = replace_body(req, sql, replacement)?;
        if body.len() > MAX_RPC_BODY_BYTES {
            return Err(too_large());
        }
        return Ok(Admission::Frozen(body));
    }
    Ok(Admission::Local)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_lake_membership_preserves_typed_cells_and_empty_sets() {
        for d in [SqlDialect::Standard, SqlDialect::ClickHouse] {
            for rows in [
                Vec::new(),
                vec![vec![JsonValue::Null]],
                vec![
                    vec![JsonValue::Int(9_007_199_254_740_993)],
                    vec![JsonValue::Int(9_007_199_254_740_993)],
                ],
                vec![vec![JsonValue::Float(1.25)]],
                vec![vec![JsonValue::String("O'Reilly \\ 東京".into())]],
            ] {
                let (cells, text) = literal_query(&rows, d).unwrap();
                let sql = format!("DELETE FROM t WHERE id NOT IN ({text})");
                let stmt = parse_query_with_dialect(&sql, d).unwrap();
                let (_, sub, negated) = membership(&stmt).unwrap();
                assert!(negated && check_literals(sub, &cells), "{sql}");
                assert!(source_names(&stmt).is_empty());
            }
        }
        for bad in [
            vec![vec![JsonValue::Null]; MAX_SOURCE_ROWS + 1],
            (0..MAX_SOURCE_ROWS as i64).map(|i| vec![JsonValue::Int(i)]).collect(),
            vec![vec![JsonValue::String("x".repeat(MAX_SOURCE_SQL))]],
            vec![vec![JsonValue::Float(f64::NAN)]],
            vec![vec![JsonValue::Array(Vec::new())]],
            vec![vec![JsonValue::Int(1), JsonValue::Int(2)]],
        ] {
            assert!(literal_query(&bad, SqlDialect::Standard).is_err());
        }
    }

    #[test]
    fn frozen_values_are_distinct_typed_cells_and_nothing_else() {
        let row = |v: JsonValue| vec![v];
        let distinct = [
            JsonValue::Int(1),
            JsonValue::Float(1.0),
            JsonValue::Bool(true),
            JsonValue::String("1".into()),
            JsonValue::String("a', 'b".into()),
            JsonValue::Null,
            JsonValue::Int(-7),
            JsonValue::Float(-0.0),
            JsonValue::Float(0.0),
        ];
        let rows: Vec<_> = distinct.iter().chain(&distinct).cloned().map(row).collect();
        let subquery = |text: &str| match parse_query(text).unwrap() {
            Statement::Select(s) => s,
            other => panic!("{other:?}"),
        };
        for d in [SqlDialect::Standard, SqlDialect::ClickHouse] {
            let (cells, text) = literal_query(&rows, d).unwrap();
            assert_eq!(cells.len(), distinct.len(), "{text}");
            assert!(check_literals(&subquery(&text), &cells), "{text}");
            assert!(!check_literals(&subquery(&text), &cells[1..]));
        }
        let one = [&JsonValue::Int(1)];
        assert!(check_literals(&subquery("SELECT arrayJoin([1]) AS v"), &one));
        for other in [
            "SELECT arrayJoin([1.0]) AS v",
            "SELECT arrayJoin(['1']) AS v",
            "SELECT arrayJoin([2]) AS v",
            "SELECT arrayMax([1]) AS v",
            "SELECT arrayJoin(tuple(1)) AS v",
            "SELECT arrayJoin([1]) AS v LIMIT 0",
            "SELECT arrayJoin([1]) AS v FROM t",
            "SELECT 1 AS v",
        ] {
            assert!(!check_literals(&subquery(other), &one), "{other}");
        }
    }

    /// The values are proposed in another form than the earlier `UNION ALL` of literals. Both
    /// forms must delete the same rows at every apply level.
    #[test]
    fn frozen_values_keep_the_membership_rules_of_a_subquery() {
        let (dir, db) = open_db("lake_values");
        let mut table = 0u64;
        let mut delete = |level: u32, column: &str, op: &str, subquery: &str| {
            table += 1;
            for sql in [
                format!("CREATE TABLE t{table} (id Int64, n Nullable(Int64), f Nullable(Float64), s Nullable(String)) ENGINE = MergeTree ORDER BY id"),
                format!("INSERT INTO t{table} VALUES (1, 1, 1.0, '1'), (2, 2, 1.5, 'x'), (3, 3, 2.0, '1.5'), (4, NULL, NULL, NULL)"),
            ] {
                db.query(&sql).unwrap();
            }
            let sql = format!("DELETE FROM t{table} WHERE {column} {op} ({subquery})");
            let outcome = {
                let _entry = ScopedRaftApplyEntry::enter(0, table);
                let _level = crate::cluster::apply_level::ApplyLevelScope::enter(level);
                db.query_as_role_replicated_apply(&sql, None).map(|_| ()).map_err(|e| e.http_status())
            };
            let left = db.query(&format!("SELECT id FROM t{table} ORDER BY id")).unwrap().rows;
            (outcome, left)
        };
        let sets = [
            vec![JsonValue::Int(1), JsonValue::Int(1), JsonValue::Int(3)],
            vec![JsonValue::Float(1.5), JsonValue::Float(2.0), JsonValue::Null],
            vec![JsonValue::String("1".into()), JsonValue::String("x".into())],
            vec![JsonValue::Null],
        ];
        for level in 1..=3 {
            for set in &sets {
                let rows: Vec<_> = set.iter().cloned().map(|v| vec![v]).collect();
                let (_, frozen) = literal_query(&rows, SqlDialect::Standard).unwrap();
                let union = set
                    .iter()
                    .map(|v| format!("SELECT {}", render_value(v, SqlDialect::Standard).unwrap()))
                    .collect::<Vec<_>>()
                    .join(" UNION ALL ");
                for column in ["n", "f", "s"] {
                    for op in ["IN", "NOT IN"] {
                        assert_eq!(
                            delete(level, column, op, &frozen),
                            delete(level, column, op, &union),
                            "level={level} {column} {op} ({frozen})"
                        );
                    }
                }
            }
        }
        let kept = |rows: &[i64]| rows.iter().map(|i| vec![JsonValue::Int(*i)]).collect::<Vec<_>>();
        let (outcome, left) = delete(3, "n", "IN", "SELECT arrayJoin([1, 3, NULL]) AS v");
        assert!(outcome.is_ok(), "{outcome:?}");
        assert_eq!(left, kept(&[2, 4]));
        assert_eq!(delete(3, "n", "NOT IN", "SELECT arrayJoin([1, NULL]) AS v").1, kept(&[1, 2, 3, 4]));
        assert_eq!(delete(3, "n", "NOT IN", EMPTY_SOURCE).1, kept(&[]));
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    fn source_rows(sql: &str, rows: Vec<Vec<JsonValue>>) -> SourceRows {
        let stmt = parse_query(sql).unwrap();
        let read = SourceRead {
            sql: sql.into(),
            dialect: SqlDialect::Standard,
            role: None,
            level: 1,
            source: membership(&stmt).unwrap().1.clone(),
        };
        SourceRows { read, rows, epoch: (1, 1) }
    }

    /// Apply compares every row of the target with the whole list, so the accepted length also
    /// depends on the number of rows.
    #[test]
    fn long_value_list_is_refused_only_for_a_large_target() {
        let (dir, db) = open_db("lake_target");
        let insert = |table: &str, ids: Range<i64>| {
            let values: Vec<String> = ids.map(|i| format!("({i}, 1)")).collect();
            db.query(&format!("INSERT INTO {table} VALUES {}", values.join(", "))).unwrap();
        };
        for table in ["small", "large"] {
            db.query(&format!(
                "CREATE TABLE {table} (id Int64, n Int64) ENGINE = MergeTree ORDER BY id"
            ))
            .unwrap();
        }
        for chunk in 0..7 {
            insert("large", chunk * 10_000..(chunk + 1) * 10_000);
        }
        let first = 100_000_000;
        let values: Vec<_> = (0..5_900).map(|i| vec![JsonValue::Int(first + i)]).collect();
        let delete = |table: &str| format!("DELETE FROM {table} WHERE id IN (SELECT id FROM src)");
        assert_eq!(target_rows(&db, &parse_query(&delete("large")).unwrap()), 70_000);
        assert_eq!(target_rows(&db, &parse_query(&delete("spans")).unwrap()), 0);

        let freeze = |rows: &SourceRows| super::freeze(rows, |stmt| target_rows(&db, stmt));
        let few = source_rows(&delete("large"), values[..50].to_vec());
        assert!(freeze(&few).is_ok());
        let refused = freeze(&source_rows(&delete("large"), values.clone()));
        assert!(
            matches!(&refused, Err(DbError::InvalidArgument(m)) if m == TARGET_TOO_LARGE),
            "{refused:?}"
        );

        // The same list is close to the longest one and still parses and applies.
        let frozen = freeze(&source_rows(&delete("small"), values.clone())).unwrap();
        assert!(frozen.len() > MAX_SOURCE_SQL - 1024, "{}", frozen.len());
        for level in 1..=3u32 {
            insert("small", first - 2..first + 2);
            {
                let _entry = ScopedRaftApplyEntry::enter(0, u64::from(level));
                let _level = crate::cluster::apply_level::ApplyLevelScope::enter(level);
                db.query_as_role_replicated_apply(&frozen, None).unwrap();
            }
            let left = db.query("SELECT DISTINCT id FROM small ORDER BY id").unwrap().rows;
            let kept = [first - 2, first - 1].map(|i| vec![JsonValue::Int(i)]);
            assert_eq!(left, kept, "level={level}");
        }
        // Parentheses in an assignment are not taken for the subquery.
        let update = "UPDATE small SET n = abs(n) WHERE id NOT IN (SELECT id FROM src)";
        let frozen = freeze(&source_rows(update, values[..2].to_vec())).unwrap();
        assert_eq!(
            frozen,
            "UPDATE small SET n = abs(n) WHERE id NOT IN (SELECT arrayJoin([100000000, 100000001]) AS v)"
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The limit counts the text that apply formats per row, not the SQL. A few dozen
    /// identifiers pass for a target of any size.
    #[test]
    fn target_size_limits_the_text_that_apply_formats() {
        let sql = "DELETE FROM t WHERE id IN (SELECT s.id FROM src s)";
        let ids = |id: fn(u64) -> String| -> Vec<Vec<JsonValue>> {
            (0..33).map(|i| vec![JsonValue::String(id(i))]).collect()
        };
        for few in [
            ids(|i| format!("{i:08x}-89ab-4def-8123-456789abcdef")),
            ids(|i| format!("{i:032x}")),
            ids(|i| format!("{i:064x}")),
            (0..33).map(|i| vec![JsonValue::Int(i64::MIN + 1 + i)]).collect(),
        ] {
            let result = freeze(&source_rows(sql, few), |_| u64::MAX);
            assert!(result.is_ok(), "{result:?}");
        }

        let many = source_rows(sql, (0..5_900).map(|i| vec![JsonValue::Int(100_000_000 + i)]).collect());
        let frozen = freeze(&many, |_| 0).unwrap();
        let stmt = parse_query(&frozen).unwrap();
        let formatted = format!("{:?}", membership(&stmt).unwrap().1).len() as u64;
        assert!(formatted > 2 * frozen.len() as u64);
        let allowed = MAX_APPLY_BYTES / formatted;
        assert!(freeze(&many, |_| allowed).is_ok());
        for rows in [allowed + 1, MAX_APPLY_BYTES / frozen.len() as u64, u64::MAX] {
            let refused = freeze(&many, |_| rows);
            assert!(
                matches!(&refused, Err(DbError::InvalidArgument(m)) if m == TARGET_TOO_LARGE),
                "{rows}: {refused:?}"
            );
        }
    }

    #[test]
    fn frozen_lake_sources_cover_nested_statements_and_prepared_sql() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_raft_source_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let db = TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();
        let sql = "DELETE FROM dst WHERE id IN (SELECT p.id FROM parquet('missing.parquet') p)";
        db.prepare_statement("external_delete", sql).unwrap();
        for level in 1..=3 {
            for query in [
                "EXECUTE external_delete".to_owned(),
                format!("EXPLAIN ANALYZE {sql}"),
                "DELETE FROM dst WHERE id IN (SELECT y.id FROM (SELECT p.id FROM parquet('missing.parquet') p) y)".to_owned(),
            ] {
                let err = ddl(&db, &query, None, level, None).unwrap_err();
                assert!(err.to_string().contains("replicated table"), "{err}");
                assert!(!err.to_string().contains("missing.parquet"));
            }
            assert!(matches!(
                ddl(
                    &db,
                    "DELETE FROM dst WHERE id IN (SELECT 1)",
                    None,
                    level,
                    None
                ),
                Ok(Admission::Local)
            ));
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Apply only stores the text of a template, so a PREPARE is accepted with any source. Each
    /// EXECUTE of it is checked, also in the request that prepares it.
    #[test]
    fn prepared_lake_source_is_checked_when_it_runs() {
        let (dir, db) = open_db("lake_prepared");
        let read = format!("{LAKE} WHERE id = $1");
        let delete = format!("DELETE FROM dst WHERE id IN ({LAKE})");
        for (name, template) in [("stored_read", &read), ("stored_delete", &delete)] {
            db.prepare_statement(name, template).unwrap();
        }
        for level in 1..=3 {
            let query = |sql: &str| {
                admit(&db, &post("/api/v1/query", &[], &format!(r#"{{"query":"{sql}"}}"#)), level)
            };
            for (template, execute) in [(&read, "EXECUTE p(1)"), (&delete, "EXECUTE p")] {
                let prepare = format!("PREPARE p AS {template}");
                let result = ddl(&db, &prepare, None, level, None);
                assert!(matches!(result, Ok(Admission::Local)), "{level} {prepare}: {result:?}");
                for result in [query(&prepare), admit(&db, &migration(&[&prepare], &[]), level)] {
                    assert!(matches!(result, Ok(false)), "{level} {prepare}: {result:?}");
                }
                let both = migration(&[&prepare, execute], &[]);
                assert_refused(admit(&db, &both, level), &format!("{level} {prepare} {execute}"));
            }
            for execute in ["EXECUTE stored_read(1)", "EXECUTE stored_delete"] {
                assert_refused(query(execute), &format!("{level} {execute}"));
                let result = ddl(&db, execute, None, level, None);
                assert!(
                    matches!(&result, Err(DbError::InvalidArgument(m)) if m == REFUSAL),
                    "{level} {execute}: {result:?}"
                );
            }
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    const LAKE: &str = "SELECT id FROM parquet('missing.parquet')";

    fn open_db(label: &str) -> (PathBuf, TrajectDb) {
        let dir = std::env::temp_dir().join(format!(
            "tdb_raft_{label}_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let db = TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();
        (dir, db)
    }

    fn post(path: &str, headers: &[(&str, &str)], body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn migration(statements: &[&str], down: &[&str]) -> HttpRequest {
        let list = |sqls: &[&str]| {
            JsonValue::Array(sqls.iter().map(|s| JsonValue::String((*s).into())).collect())
        };
        let body = BTreeMap::from([
            ("version".to_string(), JsonValue::String("m".into())),
            ("statements".to_string(), list(statements)),
            ("down".to_string(), list(down)),
        ]);
        post(
            "/api/v1/admin/migrations/record",
            &[],
            &JsonValue::Object(body).to_canonical_string(),
        )
    }

    /// Admission result of `req` for a superuser. `Ok(true)` when a source has to be read.
    fn admit(db: &TrajectDb, req: &HttpRequest, level: u32) -> Result<bool> {
        admit_as(db, req, level, None)
    }

    fn admit_as(
        db: &TrajectDb,
        req: &HttpRequest,
        level: u32,
        role: Option<&str>,
    ) -> Result<bool> {
        let principal = crate::engine::AuthenticatedPrincipal {
            actor: "admin".into(),
            resolved_role: role.map(str::to_owned),
            is_admin: true,
            is_superuser: db.is_role_superuser(role),
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: true,
            auth_method: "api_key",
            forwarding_credential: None,
        };
        http(db, req, &principal, level, None).map(|a| !matches!(a, Admission::Local))
    }

    fn assert_refused(result: Result<bool>, label: &str) {
        assert!(
            matches!(&result, Err(DbError::InvalidArgument(m)) if m == REFUSAL),
            "{label}: {result:?}"
        );
    }

    #[test]
    fn live_view_over_lake_source_is_created_and_counts_when_read() {
        let (dir, db) = open_db("lake_views");
        db.query("CREATE VIEW moving AS SELECT 1 AS id").unwrap();
        db.query("CREATE MATERIALIZED VIEW stored_rows AS SELECT id FROM moving").unwrap();
        db.query(&format!("CREATE OR REPLACE VIEW moving AS {LAKE}")).unwrap();
        let create = format!("CREATE VIEW v AS {LAKE}");
        let qualified = format!("CREATE VIEW default.v AS {LAKE}");
        let replace = format!("CREATE OR REPLACE VIEW v AS {LAKE}");
        let prepare = format!("PREPARE p AS {create}");
        let snapshot = format!("CREATE MATERIALIZED VIEW m AS {LAKE}");
        let keep = format!("CREATE VIEW IF NOT EXISTS v AS {LAKE}");
        let local = "CREATE OR REPLACE VIEW v AS SELECT 1 AS id";
        let read = "DELETE FROM dst WHERE id IN (SELECT id FROM v)";
        let explain = format!("EXPLAIN {read}");
        let analyze = format!("EXPLAIN ANALYZE {read}");
        for level in 1..=3 {
            let accepted: [&[&str]; 8] = [
                &[&create],
                &[&prepare, "EXECUTE p"],
                &[&create, "CREATE VIEW w AS SELECT id FROM v"],
                &[&create, local, read],
                &[&create, "DROP VIEW v", "DELETE FROM dst WHERE id IN (SELECT 1)"],
                &[&create, &explain],
                &[local, &keep, read],
                &["DELETE FROM dst WHERE id IN (SELECT id FROM stored_rows)"],
            ];
            for statements in accepted {
                let result = admit(&db, &migration(statements, &[]), level);
                assert!(matches!(result, Ok(false)), "{level} {statements:?}: {result:?}");
            }
            let refused: [&[&str]; 10] = [
                &[&create, read],
                &[&qualified, read],
                &[&create, "DELETE FROM dst WHERE id IN (SELECT id FROM default.V)"],
                &[&create, "CREATE VIEW w AS SELECT id FROM v", "DELETE FROM dst WHERE id IN (SELECT id FROM w)"],
                &[local, &replace, read],
                &[&create, "DROP VIEW v", &create, read],
                &[&prepare, "EXECUTE p", &analyze],
                &[&create, "CREATE MATERIALIZED VIEW m AS SELECT id FROM v"],
                &[&snapshot],
                &["REFRESH MATERIALIZED VIEW stored_rows"],
            ];
            for statements in refused {
                let label = format!("{level} {statements:?}");
                assert_refused(admit(&db, &migration(statements, &[]), level), &label);
            }
            // A failure between the two definitions leaves the first one for `down`.
            assert_refused(
                admit(&db, &migration(&[&create, local], &[read]), level),
                &format!("{level} down"),
            );
            assert!(matches!(admit(&db, &migration(&[local], &[read]), level), Ok(false)));
            assert!(matches!(ddl(&db, &create, None, level, None), Ok(Admission::Local)));
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicated_relation_hides_an_external_table_of_the_same_name() {
        use crate::storage::external_lake::{ExternalAccessPolicy, ExternalTableFormat};
        let (dir, db) = open_db("lake_names");
        let root = dir.join("lake_root");
        let file = root.join("ids.parquet");
        routed_replication_tests::write_test_parquet_i64(&file, "id", &[1]);
        let uri = crate::storage::iceberg::local_file_uri(&file);
        db.set_external_access_policy(ExternalAccessPolicy::with_local_root(&root)).unwrap();
        db.query("CREATE DATABASE analytics").unwrap();
        for sql in [
            "CREATE TABLE orders (id Int64) ENGINE = MergeTree ORDER BY id",
            "CREATE TABLE analytics.events (id Int64) ENGINE = MergeTree ORDER BY id",
            "CREATE VIEW seen AS SELECT 1 AS id",
            "CREATE MATERIALIZED VIEW stored_rows AS SELECT 1 AS id",
        ] {
            db.query(sql).unwrap();
        }
        for name in ["orders", "events", "seen", "stored_rows", "fresh", "only_lake"] {
            db.register_external_lake_table(
                "acme", name, ExternalTableFormat::Parquet, &uri, false, BTreeMap::new(),
            )
            .unwrap();
        }
        let read = |name: &str| format!("DELETE FROM dst WHERE id IN (SELECT id FROM {name})");
        let table = |name: &str| format!("CREATE TABLE {name} (id Int64) ENGINE = MergeTree ORDER BY id");
        for level in 1..=3 {
            let local: Vec<Vec<String>> = vec![
                vec![read("orders")],
                vec![read("ORDERS")],
                vec![read("analytics.events")],
                vec![read("seen")],
                vec![read("stored_rows")],
                vec![read("spans")],
                vec![read("nothing_here")],
                vec![table("fresh"), read("fresh")],
                vec!["RENAME TABLE orders TO fresh".into(), read("fresh")],
                vec!["CREATE VIEW fresh AS SELECT id FROM orders".into(), read("fresh")],
            ];
            for statements in &local {
                let sqls: Vec<&str> = statements.iter().map(String::as_str).collect();
                let result = admit(&db, &migration(&sqls, &[]), level);
                assert!(matches!(result, Ok(false)), "{level} {sqls:?}: {result:?}");
            }
            let external: Vec<Vec<String>> = vec![
                vec![read("orders"), read("only_lake")],
                vec!["DROP TABLE orders".into(), read("orders")],
                vec!["RENAME TABLE orders TO fresh".into(), read("orders")],
                vec!["DROP VIEW seen".into(), read("seen")],
                vec!["DROP DATABASE analytics".into(), read("events")],
                vec!["CREATE EXTERNAL TABLE added FORMAT PARQUET LOCATION 'x.parquet'".into(), read("added")],
            ];
            for statements in &external {
                let sqls: Vec<&str> = statements.iter().map(String::as_str).collect();
                let label = format!("{level} {sqls:?}");
                assert_refused(admit(&db, &migration(&sqls, &[]), level), &label);
            }
            // `down` can run before and after the statement that drops the table.
            let undo = migration(&["DROP TABLE orders"], &[&read("orders")]);
            assert_refused(admit(&db, &undo, level), &format!("{level} down"));
            let undo = migration(&[&table("fresh")], &[&read("orders")]);
            assert!(matches!(admit(&db, &undo, level), Ok(false)));
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A write admitted during the read does not repeat it, so a source with replicated rows
    /// could give values that are older than their place in the log.
    #[test]
    fn source_that_also_reads_replicated_rows_is_refused() {
        use crate::storage::external_lake::{ExternalAccessPolicy, ExternalTableFormat};
        let (dir, db) = open_db("lake_mixed");
        let root = dir.join("lake_root");
        let file = root.join("ids.parquet");
        routed_replication_tests::write_test_parquet_i64(&file, "id", &[1]);
        let uri = crate::storage::iceberg::local_file_uri(&file);
        db.set_external_access_policy(ExternalAccessPolicy::with_local_root(&root)).unwrap();
        db.register_external_lake_table(
            "acme", "registered", ExternalTableFormat::Parquet, &uri, false, BTreeMap::new(),
        )
        .unwrap();
        let lake = format!("parquet('{uri}')");
        for sql in [
            "CREATE TABLE dst (id Int64) ENGINE = MergeTree ORDER BY id".to_owned(),
            "CREATE TABLE keep (k Int64) ENGINE = MergeTree ORDER BY k".into(),
            "CREATE MATERIALIZED VIEW stored_rows AS SELECT 1 AS k".into(),
            format!("CREATE VIEW moving AS SELECT p.id AS id FROM {lake} p"),
            "CREATE VIEW moving_twice AS SELECT m.id AS id FROM moving m WHERE m.id NOT IN (SELECT 7)".into(),
            format!("CREATE VIEW kept AS SELECT p.id AS id FROM {lake} p WHERE p.id NOT IN (SELECT r.k FROM keep r)"),
            "CREATE VIEW kept_twice AS SELECT m.id AS id FROM kept m".into(),
            format!("CREATE VIEW joined AS SELECT p.id AS id FROM {lake} p JOIN stored_rows r ON p.id = r.k"),
        ] {
            db.query(&sql).unwrap();
        }
        // The rows of a dictionary are replicated too, and no table name shows the lookup.
        let lookups = [
            format!("SELECT p.id AS id FROM {lake} p WHERE dictHas('held', p.id) = 0"),
            "SELECT m.id AS id FROM lookup_0 m".into(),
            format!("SELECT p.id AS id FROM {lake} p JOIN moving m ON p.id = dictGetInt64('held', 'v', m.id)"),
            format!("WITH c AS (SELECT p.id AS id FROM {lake} p WHERE dictHas('held', p.id) = 0) SELECT c.id AS id FROM c"),
            format!("SELECT m.id AS id FROM moving m UNION ALL SELECT p.id AS id FROM {lake} p WHERE NOT dictHas('held', p.id)"),
            format!("SELECT m.id AS id FROM moving m UNION ALL SELECT p.id AS id FROM {lake} p ORDER BY dictGetInt64('held', 'v', id)"),
            format!("SELECT d.id AS id FROM (SELECT p.id AS id, CASE WHEN p.id > 1 THEN dictGetString('held', 'v', p.id) ELSE '' END AS tag FROM {lake} p) d"),
            format!("SELECT p.id AS id FROM {lake} p WHERE arrayExists(x -> dictHas('held', x) = 1, [p.id])"),
            format!("SELECT p.id AS id FROM {lake} p WHERE p.id BETWEEN 1 AND dictGetInt64('held', 'v', 7)"),
            format!("SELECT p.id AS id FROM {lake} p GROUP BY p.id HAVING dictHas('held', p.id) = 1"),
            format!("SELECT p.id AS id, row_number() OVER (PARTITION BY dictGetInt64('held', 'v', p.id) ORDER BY p.id) AS n FROM {lake} p"),
        ];
        for (i, body) in lookups.iter().enumerate() {
            db.query(&format!("CREATE VIEW lookup_{i} AS {body}")).unwrap();
        }
        let external = [
            format!("SELECT s.id FROM {lake} s"),
            "SELECT s.id FROM moving s".into(),
            "SELECT s.id FROM moving_twice s".into(),
            "SELECT s.id FROM registered s".into(),
            "SELECT s.id FROM moving s WHERE s.id NOT IN (SELECT o.id FROM registered o)".into(),
            "SELECT s.id FROM moving s WHERE abs(s.id) > 1".into(),
        ];
        let mut mixed = vec![
            "SELECT s.id FROM kept s".to_owned(),
            "SELECT s.id FROM kept_twice s".into(),
            "SELECT s.id FROM joined s".into(),
            "SELECT s.id FROM moving s WHERE s.id NOT IN (SELECT r.k FROM keep r)".into(),
            "SELECT s.id FROM moving s WHERE s.id NOT IN (SELECT r.k FROM stored_rows r)".into(),
            "SELECT s.id FROM moving s WHERE s.id NOT IN (SELECT t.step_index FROM spans t)".into(),
            format!("SELECT s.id FROM {lake} s WHERE s.id NOT IN (SELECT r.k FROM keep r)"),
            "SELECT r.k FROM keep r WHERE r.k IN (SELECT o.id FROM moving o)".into(),
            format!("SELECT s.id FROM {lake} s WHERE dictGet('held', 'v', s.id) = 1"),
            "SELECT s.id FROM moving s WHERE s.id NOT IN (SELECT o.id FROM moving o WHERE dictHas('held', o.id) = 1)".into(),
        ];
        mixed.extend((0..lookups.len()).map(|i| format!("SELECT s.id FROM lookup_{i} s")));
        for level in 1..=3 {
            let admit = |source: &str| {
                let sql = format!("DELETE FROM dst WHERE id IN ({source})");
                ddl(&db, &sql, None, level, None)
            };
            for source in &external {
                let result = admit(source);
                assert!(matches!(result, Ok(Admission::Read(_))), "{level} {source}: {result:?}");
            }
            for source in &mixed {
                let result = admit(source);
                assert!(
                    matches!(&result, Err(DbError::InvalidArgument(m)) if m == REFUSAL),
                    "{level} {source}: {result:?}"
                );
            }
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn source_read_ends_at_its_deadline_and_keeps_its_slot_until_it_stops() {
        let slots = Arc::new(AtomicUsize::new(0));
        let soon = || Instant::now() + Duration::from_millis(100);
        let late = || Instant::now() + Duration::from_secs(10);
        let is_refusal = |result: Result<u32>, text: &str| {
            assert!(
                matches!(&result, Err(DbError::ResourceExhausted(m)) if m.contains(text)),
                "{result:?}"
            );
        };
        let mut blocked = Vec::new();
        for _ in 0..MAX_SOURCE_READS {
            let (release, wait) = mpsc::channel::<()>();
            let started = Instant::now();
            let result = run_within(&slots, soon(), || false, move |cancel| {
                let _ = wait.recv();
                assert!(cancel.load(Ordering::Acquire));
                Ok(1)
            });
            is_refusal(result, READ_TIMED_OUT);
            assert!(started.elapsed() < Duration::from_secs(5));
            blocked.push(release);
        }
        assert_eq!(slots.load(Ordering::Acquire), MAX_SOURCE_READS);
        is_refusal(run_within(&slots, late(), || false, |_| Ok(1)), LAKE_SOURCE_READS_BUSY_MSG);
        // Another read of a slow source would probably end the same way, so it is not repeated.
        assert_eq!(ProposeRefusalClass::of_refusal(READ_TIMED_OUT), None);
        drop(blocked);
        let end = late();
        while slots.load(Ordering::Acquire) > 0 {
            assert!(Instant::now() < end, "a finished read must free its slot");
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(run_within(&slots, late(), || false, |_| Ok(7)).unwrap(), 7);
        // A shutdown ends the wait before the deadline.
        let (release, wait) = mpsc::channel::<()>();
        let stopped = run_within(&slots, late(), || true, move |_| {
            let _ = wait.recv();
            Ok(1)
        });
        is_refusal(stopped, READ_TIMED_OUT);
        drop(release);
    }

    #[test]
    fn plain_insert_is_not_parsed_again() {
        for sql in ["INSERT INTO t VALUES (1, 'x')", "insert into t FORMAT JSONEachRow {\"id\":1}"] {
            assert!(!may_read_table(sql), "{sql}");
        }
        for sql in [
            "INSERT INTO t VALUES ((SeLeCt max(id) FROM v))",
            "DELETE FROM t WHERE id = 1",
            "EXECUTE p",
        ] {
            assert!(may_read_table(sql), "{sql}");
        }
    }

    #[test]
    fn every_statement_that_reads_a_lake_source_is_found() {
        let (dir, db) = open_db("lake_statements");
        let uri = "parquet('missing.parquet')";
        db.query(&format!("CREATE VIEW v AS SELECT * FROM {uri}")).unwrap();
        let admin = crate::security::RoleDef {
            role_name: "ops".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: None,
            created_ns: 0,
        };
        db.create_role(admin).unwrap();
        let mut reads = vec![
            format!("EXPLAIN ANALYZE SELECT * FROM {uri}"),
            format!("EXPLAIN ESTIMATE SELECT * FROM {uri}"),
            "COPY v TO 'rows.csv'".into(),
            "COPY default.V TO 'rows.csv'".into(),
        ];
        // The quoted text stands behind `SELECT * FROM`, so it can be more than a name. The
        // parser accepts it only without a dot.
        let quoted = [
            "'(SELECT id FROM v)'",
            "'v WHERE id > 1'",
            "'local_rows WHERE id IN (SELECT id FROM v)'",
            "'local_rows JOIN v USING (id)'",
            "'local_rows UNION ALL SELECT id FROM v'",
            "'parquet(''missing'') p'",
        ];
        reads.extend(quoted.map(|text| format!("COPY {text} TO 'rows.csv'")));
        for source in ["v", uri] {
            reads.extend([
                format!("ANALYZE COHORT_RETENTION FROM {source} (id, day)"),
                format!("ANALYZE DRIFT FROM {source} (score, grp = 'a' VS 'b')"),
                format!("ANALYZE CORRELATION FROM {source} (a, b)"),
                format!("DETECT CHANGEPOINTS FROM {source} (score) ORDER BY day"),
            ]);
        }
        for statement in [
            "ANALYZE COHORT_RETENTION FROM spans (user_id, step_index)",
            "ANALYZE DRIFT FROM spans (duration_ms, name = 'a' VS 'b')",
            "ANALYZE CORRELATION FROM spans (duration_ms, step_index)",
            "DETECT CHANGEPOINTS FROM spans (duration_ms)",
            "ANALYZE KV_CACHE",
            "DETECT AGENT_LOOPS",
            "DIFF TRAJECTORY FAILURE_CLUSTER",
            "CLUSTER FAILURES",
            "PROMOTE TO DATASET 'golden'",
        ] {
            let local = format!("{statement} WHERE trace_id IN (SELECT 'a')");
            for level in 1..=3 {
                let result = admit(&db, &migration(&[&local], &[]), level);
                assert!(matches!(result, Ok(false)), "{level} {local}: {result:?}");
            }
            reads.push(format!("{statement} WHERE trace_id IN (SELECT id FROM v)"));
        }
        for level in 1..=3 {
            for sql in &reads {
                let label = format!("{level} {sql}");
                assert_refused(admit(&db, &migration(&[sql], &[]), level), &label);
            }
            for local in ["'(SELECT 1 AS id)'", "'local_rows WHERE id IN (SELECT 1)'", "'v v v'"] {
                let sql = format!("COPY {local} TO 'rows.csv'");
                let result = admit(&db, &migration(&[&sql], &[]), level);
                assert!(matches!(result, Ok(false)), "{level} {sql}: {result:?}");
            }
            for text in quoted {
                let sql = format!("ANALYZE TABLE {text}");
                let result = admit(&db, &migration(&[&sql], &[]), level);
                if level < 3 {
                    assert_refused(result, &format!("{level} {sql}"));
                } else {
                    // Only a name is accepted there, so the handler reports the syntax error.
                    assert!(matches!(result, Ok(false)), "{sql}: {result:?}");
                }
            }
            let analyze = migration(&["ANALYZE TABLE v"], &[]);
            assert_refused(admit(&db, &analyze, level), &format!("{level} ANALYZE"));
            // Before level 3 the scan runs without the caller's role and reads the file.
            let scoped = admit_as(&db, &analyze, level, Some("ops"));
            if level < 3 {
                assert_refused(scoped, &format!("{level} scoped ANALYZE"));
            } else {
                assert!(matches!(scoped, Ok(false)), "{scoped:?}");
            }
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Storing a schedule reads nothing. The query counts for a request that also runs it, and
    /// for one that runs a stored schedule, whose body does not have the query.
    #[test]
    fn iceberg_schedule_reads_its_source_only_when_the_request_runs_it() {
        let (dir, db) = open_db("lake_schedules");
        db.query(&format!("CREATE VIEW v AS {LAKE}")).unwrap();
        let view = "SELECT id FROM v";
        for (id, query) in [("direct", LAKE), ("view", view), ("local", "SELECT 1 AS id")] {
            let target = dir.join("exports").join(id);
            let schedule = crate::storage::iceberg::IcebergRefreshSchedule::new(
                id, "spans", target.to_string_lossy(), false, query, 3600,
            );
            db.add_iceberg_refresh_schedule(schedule.unwrap()).unwrap();
        }
        let mut accepted = vec![
            r#"{"id":"local","action":"run"}"#.to_owned(),
            r#"{"id":"local","run_now":true}"#.into(),
            r#"{"id":"absent","action":"run"}"#.into(),
            r#"{"id":"s","target":"s","run_now":true}"#.into(),
            // The run takes the stored query, not the one of the body.
            format!(r#"{{"id":"local","action":"trigger","target":"s","query":"{view}"}}"#),
        ];
        let mut refused = vec![
            r#"{"id":"direct","action":"run"}"#.to_owned(),
            r#"{"id":"view","action":" Trigger "}"#.into(),
            r#"{"id":"view","run_now":true}"#.into(),
            r#"{"id":"view","action":"run","target":"s","query":"SELECT 1 AS id"}"#.into(),
            format!(r#"{{"id":"s","path":"s","sql":"{view}","run_now":true}}"#),
        ];
        for query in [LAKE, view] {
            let body = |more: &str| {
                format!(r#"{{"schedule_id":"s","target":"s","query":"{query}"{more}}}"#)
            };
            accepted.extend(["", r#","enabled":false"#, r#","run_now":false"#].map(&body));
            refused.extend([r#","run_now":true"#, r#","enabled":false,"run_now":true"#].map(&body));
        }
        for level in 1..=3 {
            let send = |body: &str| {
                admit(&db, &post("/api/v1/iceberg/schedules", &[], body), level)
            };
            for body in &accepted {
                let result = send(body);
                assert!(matches!(result, Ok(false)), "{level} {body}: {result:?}");
            }
            for body in &refused {
                assert_refused(send(body), &format!("{level} {body}"));
            }
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn view_body_is_parsed_in_the_dialect_of_its_request() {
        let (dir, db) = open_db("lake_view_dialect");
        let ch = [("x-trajectdb-sql-dialect", "clickhouse")];
        let query = |sql: &str| {
            JsonValue::Object(BTreeMap::from([(
                "query".to_string(),
                JsonValue::String(sql.into()),
            )]))
            .to_canonical_string()
        };
        let local = r"SELECT id, 'it\'s ok' AS tag FROM pub_tbl";
        // The backslash keeps the literal open only in ClickHouse, which then reads the
        // lake source. The Standard dialect reads `pub_tbl` and sees a literal there.
        let mixed = r#"SELECT 'a\' AS t, id FROM pub_tbl WHERE t <> ' AS y, id FROM parquet("missing.parquet") --'"#;
        for level in 1..=3 {
            for kind in ["VIEW", "MATERIALIZED VIEW"] {
                let sql = format!("CREATE {kind} v AS {local}");
                for req in [post("/", &[], &sql), post("/api/v1/query", &ch, &query(&sql))] {
                    let result = admit(&db, &req, level);
                    assert!(matches!(result, Ok(false)), "{level} {kind}: {result:?}");
                }
            }
            let standard = |sql: &str| admit(&db, &post("/api/v1/query", &[], &query(sql)), level);
            let sql = format!("CREATE MATERIALIZED VIEW v AS {mixed}");
            assert_refused(admit(&db, &post("/", &[], &sql), level), &sql);
            let result = standard(&sql);
            assert!(matches!(result, Ok(false)), "{level}: {result:?}");
            let marked = format!("CREATE MATERIALIZED VIEW v AS /*__CH__*/{mixed}");
            assert_refused(standard(&marked), &marked);
            // The stored body runs in ClickHouse, where this literal never ends.
            let result = standard(r"CREATE MATERIALIZED VIEW v AS /*__CH__*/SELECT 'a\' AS t");
            assert!(matches!(result, Err(DbError::QueryParse(_))), "{level}: {result:?}");
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
