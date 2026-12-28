//! Resolve external reads at admission. Existing log entries keep their original meaning.
use super::pending_catalog::{bare_name, parse_as_applied, PendingCatalog, ViewBody};
use super::*;
use crate::cluster::geo_replication::{
    collect_referenced_tables_from_select, collect_tables_from_expr, collect_tables_from_ref,
};
use crate::query::ast::{
    AlterTableAction, ClickHouseColSpec, Expr, Literal, SelectItem, SelectStmt, SetOpKind,
    Statement, TableRef,
};
use crate::query::executor;
use crate::query::lexer::SqlDialect;
use crate::query::parser::parse_query_with_dialect;
use std::collections::BTreeSet;

// A nested SELECT permits 32 set operations. Keep the subquery shape, including for the
// empty set, so each level retains its own IN, NOT IN, NULL and numeric comparison rules.
const MAX_SOURCE_ROWS: usize = 33;
const MAX_SOURCE_SQL: usize = 1024 * 1024;
const REFUSAL: &str = "cannot freeze this external SQL source for replication, stage it into a replicated table first";

fn refuse() -> DbError {
    DbError::InvalidArgument(REFUSAL.into())
}

fn is_direct_uri(name: &str) -> bool {
    matches!(name, "__external_parquet__" | "__external_iceberg__")
}

fn column_exprs(column: &ClickHouseColSpec) -> impl Iterator<Item = &Expr> {
    [&column.default_expr, &column.materialized_expr, &column.alias_expr]
        .into_iter()
        .flatten()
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
        // Both run `SELECT * FROM` the named table or view.
        Statement::AnalyzeTable { table_name: table, .. } | Statement::CopyTo { table, .. } => {
            out.insert(bare_name(table));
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
    level: u32,
    prepared: HashMap<String, Option<(String, SqlDialect)>>,
    external: Option<HashSet<String>>,
    catalog: PendingCatalog,
    /// The statement is a `down` entry, which runs only after a failed migration.
    down: bool,
}

impl<'a> Sources<'a> {
    fn new(db: &'a TrajectDb, role: Option<&'a str>, level: u32) -> Self {
        Self {
            db,
            role,
            level,
            prepared: HashMap::new(),
            external: None,
            catalog: PendingCatalog::default(),
            down: false,
        }
    }

    fn is_external(&mut self, name: &str) -> Result<bool> {
        if is_direct_uri(name) {
            return Ok(true);
        }
        if self.external.is_none() {
            let mut names: HashSet<_> = self
                .db
                .migration_catalog_external_lake_tables()?
                .into_iter()
                .map(|t| t.name.to_ascii_lowercase())
                .collect();
            names.extend(
                self.db
                    .external_tables()
                    .list_all_tables()?
                    .into_iter()
                    .map(|t| t.name.to_ascii_lowercase()),
            );
            self.external = Some(names);
        }
        Ok(self.external.as_ref().is_some_and(|n| n.contains(name)))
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
                // A template is logged verbatim. A direct URI cannot be safely
                // materialized before its parameters are supplied.
                let template = replace_prepared_placeholders_with_zero(sql_template);
                if let Ok(body) = parse_query_with_dialect(&template, dialect)
                    && source_names(&body).iter().any(|n| is_direct_uri(n))
                {
                    return Err(refuse());
                }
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
                let pair = match self.prepared.get(&name.to_ascii_lowercase()) {
                    Some(v) => v.clone(),
                    None => match self
                        .db
                        .get_prepared_statement_with_dialect(self.role, name)?
                    {
                        None if self.role.is_some() && self.db.is_role_superuser(self.role) => {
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
            Statement::CreateExternalTable { name, .. } => {
                let name = name.to_ascii_lowercase();
                self.is_external(&name)?;
                self.external.get_or_insert_default().insert(name);
                return Ok(false);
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
            if !visited.insert(name.clone()) || (uri_denied && is_direct_uri(&name)) {
                continue;
            }
            if self.is_external(&name)? {
                return Ok(true);
            }
            for body in self.catalog.live_bodies(self.db, &name, self.down)? {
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
        JsonValue::String(s) if s.len() <= MAX_SOURCE_SQL && !s.contains('\0') => {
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

fn literal_query(rows: &[Vec<JsonValue>], dialect: SqlDialect) -> Result<String> {
    if rows.len() > MAX_SOURCE_ROWS {
        return Err(refuse());
    }
    if rows.is_empty() {
        return Ok("SELECT NULL WHERE 1 = 0".into());
    }
    let mut result = String::new();
    for row in rows {
        let [cell] = row.as_slice() else {
            return Err(refuse());
        };
        if !result.is_empty() {
            result.push_str(" UNION ALL ");
        }
        result.push_str("SELECT ");
        result.push_str(&render_value(cell, dialect)?);
        if result.len() > MAX_SOURCE_SQL {
            return Err(refuse());
        }
    }
    Ok(result)
}

fn check_literals(s: &SelectStmt, rows: &[Vec<JsonValue>]) -> bool {
    if rows.is_empty() {
        return matches!(crate::query::parser::parse_query("SELECT NULL WHERE 1 = 0"), Ok(Statement::Select(empty)) if &empty == s);
    }
    if s.set_ops.len() + 1 != rows.len()
        || s.set_ops.iter().any(|(op, _)| *op != SetOpKind::UnionAll)
    {
        return false;
    }
    std::iter::once(s).chain(s.set_ops.iter().map(|(_, arm)|arm))
        .zip(rows).all(|(arm, row)| {
            matches!(&arm.from, TableRef::MaterializedView(name) if name == "__dual__")
            && arm.where_clause.is_none()
            && matches!(arm.projections.as_slice(), [SelectItem::Expr{expr, alias: None}] if matches_value(expr, &row[0]))
        })
}

// Only the entire RHS of a single membership predicate can be replaced without a
// general SQL printer. Check its AST against the exact byte range first and reparse
// the result to verify target, assignments, operator, and literal types.
fn freeze(
    db: &TrajectDb,
    sql: &str,
    stmt: &Statement,
    dialect: SqlDialect,
    role: Option<&str>,
    deadline: Instant,
) -> Result<String> {
    let (lhs, source, negated) = membership(stmt).ok_or_else(refuse)?;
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
    let start = sql.find('(').ok_or_else(refuse)? + 1;
    let end = sql.rfind(')').ok_or_else(refuse)?;
    let Some(text) = sql.get(start..end) else {
        return Err(refuse());
    };
    if !matches!(parse_query_with_dialect(text, dialect), Ok(Statement::Select(ref parsed)) if parsed == source)
    {
        return Err(refuse());
    }
    if matches!(
        &source.from,
        TableRef::ExternalParquet { .. } | TableRef::ExternalIceberg { .. }
    ) && !db.is_role_superuser(role)
    {
        return Err(DbError::PermissionDenied(
            "external source access denied".into(),
        ));
    }
    executor::pre_check_dml_correlation(db, stmt, role).map_err(|e| match e {
        DbError::PermissionDenied(_) => {
            DbError::PermissionDenied("external source access denied".into())
        }
        _ => refuse(),
    })?;
    let mut bounded = source.clone();
    bounded.limit = Some(bounded.limit.unwrap_or(usize::MAX).min(MAX_SOURCE_ROWS + 1));
    let mut context = db
        .default_query_ctx(None)
        .with_clickhouse_dialect(dialect == SqlDialect::ClickHouse)
        .with_read_only(true);
    context.deadline = Some(context.deadline.unwrap_or(deadline).min(deadline));
    let cap = 16 * 1024 * 1024;
    context.max_memory_bytes = match context.max_memory_bytes {
        0 => cap,
        n => n.min(cap),
    };
    let result = executor::execute_statement_with_ctx(
        db,
        Statement::Select(bounded),
        role,
        &crate::engine::next_stateless_tx_session_id("raft_source"),
        &context,
    )
    .map_err(|e| match e {
        DbError::PermissionDenied(_) => {
            DbError::PermissionDenied("external source access denied".into())
        }
        DbError::ResourceExhausted(_) | DbError::QueryCancelled(_) => {
            DbError::ResourceExhausted(REFUSAL.into())
        }
        _ => refuse(),
    })?;
    if Instant::now() >= deadline {
        return Err(DbError::ResourceExhausted(
            "source read exceeded proposal deadline".into(),
        ));
    }
    if result.columns.len() != 1 {
        return Err(refuse());
    }
    let replacement = literal_query(&result.rows, dialect)?;
    let mut frozen = sql.to_owned();
    frozen.replace_range(start..end, &replacement);
    let parsed = parse_query_with_dialect(&frozen, dialect).map_err(|_| refuse())?;
    let target_unchanged = match (stmt, &parsed) {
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
        || !check_literals(constants, &result.rows)
    {
        return Err(refuse());
    }
    Ok(frozen)
}

pub(super) fn ddl(
    db: &TrajectDb,
    sql: &str,
    role: Option<&str>,
    level: u32,
    deadline: Instant,
) -> Result<Option<String>> {
    let _level = crate::cluster::apply_level::ApplyLevelScope::enter(level);
    let stmt = crate::query::parser::parse_query(sql)?;
    if Sources::new(db, role, level).reads_lake(&stmt, SqlDialect::Standard, 0)? {
        return freeze(db, sql, &stmt, SqlDialect::Standard, role, deadline).map(Some);
    }
    Ok(None)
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
    deadline: Instant,
) -> Result<Option<Vec<u8>>> {
    let _level = crate::cluster::apply_level::ApplyLevelScope::enter(level);
    let texts: Vec<(String, SqlDialect, bool)> = if is_migration_path(&req.path) {
        let (texts, dialect) = replicated_http_write_sql_texts_tagged(db, req, level)?;
        texts.into_iter().map(|(sql, down)| (sql, dialect, down)).collect()
    } else {
        replicated_http_write_sql_texts_with_dialect(db, req, level)?
            .into_iter()
            .map(|(sql, dialect)| (sql, dialect, false))
            .collect()
    };
    let role = principal.resolved_role.as_deref();
    let mut sources = Sources::new(db, role, level);
    for (sql, dialect, down) in &texts {
        sources.down = *down;
        let _legacy = (*dialect == SqlDialect::ClickHouse)
            .then(crate::query::lexer::LegacyClickHouseEscapes::enter);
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
        let replacement = freeze(db, sql, &stmt, *dialect, role, deadline)?;
        let body = replace_body(req, sql, replacement)?;
        if body.len() > MAX_RPC_BODY_BYTES {
            return Err(refuse());
        }
        return Ok(Some(body));
    }
    Ok(None)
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
                let text = literal_query(&rows, d).unwrap();
                let sql = format!("DELETE FROM t WHERE id NOT IN ({text})");
                let stmt = parse_query_with_dialect(&sql, d).unwrap();
                let (_, sub, negated) = membership(&stmt).unwrap();
                assert!(negated && check_literals(sub, &rows), "{sql}");
                assert!(source_names(&stmt).is_empty());
            }
        }
        for bad in [
            vec![vec![JsonValue::Int(1)]; MAX_SOURCE_ROWS + 1],
            vec![vec![JsonValue::String("x".repeat(MAX_SOURCE_SQL))]],
            vec![vec![JsonValue::Float(f64::NAN)]],
            vec![vec![JsonValue::Array(Vec::new())]],
            vec![vec![JsonValue::Int(1), JsonValue::Int(2)]],
        ] {
            assert!(literal_query(&bad, SqlDialect::Standard).is_err());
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
            let deadline = Instant::now() + Duration::from_secs(5);
            for query in [
                "EXECUTE external_delete".to_owned(),
                format!("EXPLAIN ANALYZE {sql}"),
                "DELETE FROM dst WHERE id IN (SELECT y.id FROM (SELECT p.id FROM parquet('missing.parquet') p) y)".to_owned(),
            ] {
                let err = ddl(&db, &query, None, level, deadline).unwrap_err();
                assert!(err.to_string().contains("replicated table"), "{err}");
                assert!(!err.to_string().contains("missing.parquet"));
            }
            assert!(
                ddl(
                    &db,
                    "DELETE FROM dst WHERE id IN (SELECT 1)",
                    None,
                    level,
                    deadline
                )
                .unwrap()
                .is_none()
            );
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

    /// Admission result of `req` for a superuser. `Ok(true)` when a source was frozen.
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
        let deadline = Instant::now() + Duration::from_secs(5);
        http(db, req, &principal, level, deadline).map(|body| body.is_some())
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
            assert!(ddl(&db, &create, None, level, Instant::now()).unwrap().is_none());
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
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
