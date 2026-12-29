//! Bind SQL names before planning. The physical catalog, grants and file paths use
//! bare names; a database qualifier may be removed only after matching the catalog.

use super::ast::*;
use crate::engine::TrajectDb;
use crate::error::{DbError, Result};

pub(crate) fn split_name<'a>(name: &'a str, active: &'a str) -> (&'a str, &'a str) {
    name.split_once('.').unwrap_or((active, name))
}

/// In an unbound SELECT, only a bare source name can refer to a CTE.
/// Call before removing the database qualifier for catalog lookup.
pub(crate) fn references_cte(raw: Option<&str>, ctes: &std::collections::HashSet<String>) -> bool {
    !ctes.is_empty()
        && raw.is_some_and(|name| !name.contains('.') && ctes.contains(&name.to_ascii_lowercase()))
}

// A leading dot cannot occur in a parsed table identifier. Keep bound CTE keys
// disjoint from catalog keys, but expose the SQL spelling for implicit aliases.
const CTE_PREFIX: char = '.';

pub(crate) fn cte_key(name: &str) -> String {
    let mut key = format!("{CTE_PREFIX}{name}");
    key.make_ascii_lowercase();
    key
}

// ASCII unit separator cannot occur in SQL identifiers; keeps `(database, name)`
// shuffle-map keys disjoint from CTE keys and canonical built-in keys.
const QUALIFIED_SHUFFLE_PREFIX: char = '\x1f';

pub(crate) fn shuffle_table_key(database: &str, bare: &str) -> String {
    let db = database
        .trim()
        .trim_matches(|c| c == '`' || c == '"')
        .to_ascii_lowercase();
    let tbl = bare.trim().trim_matches(|c| c == '`' || c == '"');
    format!("{QUALIFIED_SHUFFLE_PREFIX}{db}{QUALIFIED_SHUFFLE_PREFIX}{tbl}")
}

pub(super) fn implicit_alias(name: &str) -> &str {
    name.strip_prefix(CTE_PREFIX).unwrap_or(name)
}

pub(crate) fn bind_statement(
    db: &TrajectDb,
    stmt: &mut Statement,
    active: &str,
    wire_catalog: bool,
) -> Result<()> {
    bind_statement_in_session(db, stmt, active, wire_catalog, "")
}

pub(crate) fn bind_statement_in_session(
    db: &TrajectDb,
    stmt: &mut Statement,
    active: &str,
    wire_catalog: bool,
    session_id: &str,
) -> Result<()> {
    Binder { db, active, wire_catalog, allow_missing: false, session_id, ctes: Vec::new() }
        .statement(stmt)
}

/// Bind SQL names while allowing `NotFound` table lookups (for example, pre-checking a
/// view body in a migration after an earlier statement created or renamed tables).
pub(crate) fn bind_statement_allow_missing(
    db: &TrajectDb,
    stmt: &mut Statement,
    active: &str,
    wire_catalog: bool,
) -> Result<()> {
    Binder { db, active, wire_catalog, allow_missing: true, session_id: "", ctes: Vec::new() }
        .statement(stmt)
}

struct Binder<'a> {
    db: &'a TrajectDb,
    active: &'a str,
    wire_catalog: bool,
    allow_missing: bool,
    session_id: &'a str,
    ctes: Vec<String>,
}

impl Binder<'_> {
    fn check(&self, name: &str, database: Option<&str>) -> Result<()> {
        match self.db.custom_tables().check_table_database(name, database.unwrap_or(self.active)) {
            Ok(()) => Ok(()),
            Err(DbError::NotFound(_)) if self.allow_missing => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn table(&self, name: &mut String) -> Result<()> {
        let (database, table) = split_name(name, self.active);
        match self.db.custom_tables().check_table_database(table, database) {
            Ok(()) => {}
            Err(DbError::NotFound(_)) if self.allow_missing => {}
            Err(e) => return Err(e),
        }
        let prefix = name.len() - table.len();
        if prefix != 0 {
            name.replace_range(..prefix, "");
        }
        Ok(())
    }

    // Catalogs without a database field cannot represent non-default objects.
    fn default_object(&self, name: &mut String, creating: bool) -> Result<()> {
        let (database, object) = split_name(name, self.active);
        if !database.eq_ignore_ascii_case("default") {
            if creating {
                return Err(DbError::InvalidArgument(format!(
                    "cannot create '{database}.{object}': this object type is supported only in 'default'; use 'default.{object}'"
                )));
            }
            return Err(DbError::NotFound(format!("object '{database}.{object}' not found")));
        }
        let prefix = name.len() - object.len();
        if prefix != 0 {
            name.replace_range(..prefix, "");
        }
        Ok(())
    }

    fn statement(&mut self, stmt: &mut Statement) -> Result<()> {
        match stmt {
            Statement::Select(sel) => self.select(sel)?,
            // Bind the entire plan before EXPLAIN access checks. The executor must
            // not rebind a stripped name against the session database.
            Statement::SetOp { left, right, order_by, .. } => {
                self.statement(left)?;
                self.statement(right)?;
                self.order(order_by)?;
            }
            Statement::Explain(inner)
            | Statement::ExplainAnalyze(inner)
            | Statement::ExplainEstimate(inner) => self.statement(inner)?,
            Statement::DescribeTable { database, table: name } => {
                if !database
                    .as_deref()
                    .unwrap_or(self.active)
                    .eq_ignore_ascii_case("system")
                {
                    self.check(name, database.as_deref())?;
                }
            }
            Statement::DropTable { database, name, .. }
            | Statement::TruncateTable { database, name, .. }
            | Statement::VacuumTable { database, table: name }
            | Statement::OptimizeTable { database, table: name, .. }
            | Statement::CheckTable { database, table: name }
            | Statement::ShowCreate { database, kind: ShowCreateKind::Table, name }
            | Statement::AnalyzeTable { database, table_name: name } => {
                self.check(name, database.as_deref())?;
            }
            Statement::RenameTable { old_database, old_name, new_database, .. } => {
                let source = old_database.as_deref().unwrap_or(self.active);
                self.db.custom_tables().check_table_database(old_name, source)?;
                if !source.eq_ignore_ascii_case(new_database.as_deref().unwrap_or(self.active)) {
                    return Err(DbError::InvalidArgument("RENAME TABLE across databases is not supported".into()));
                }
            }
            Statement::GrantRole { table, .. } | Statement::RevokeRole { table, .. }
                if table.as_str() != "*" => self.table(table)?,
            Statement::ShowCreate { database, name, .. } => {
                let database = database.as_deref().unwrap_or(self.active);
                if !database.eq_ignore_ascii_case("default") {
                    return Err(DbError::NotFound(format!("object '{database}.{name}' not found")));
                }
            }
            Statement::CreateIndex { table_name: table, .. }
            | Statement::CreateTrigger { table_name: table, .. }
            | Statement::CreatePolicy { table_name: table, .. }
            | Statement::SystemCmd(SystemCommand::Compact { table: Some(table) }
                | SystemCommand::StartMerges { table: Some(table) }
                | SystemCommand::StopMerges { table: Some(table) }
                | SystemCommand::SyncReplica { table: Some(table) }) => self.table(table)?,
            Statement::InsertInto { database, table, values, .. } => {
                let is_builtin_insert = matches!(
                    table.trim().trim_matches('"').trim_matches('`').to_ascii_lowercase().as_str(),
                    "spans"
                        | "observations"
                        | "tracer_observation_span"
                        | "tracer_observation_span_v2"
                        | "scores"
                        | "annotations"
                        | "tracer_eval_logger"
                );
                let eff_db = match database.as_deref() {
                    Some(db)
                        if db.eq_ignore_ascii_case("public")
                            && is_builtin_insert
                            && !crate::cluster::apply_level::replicated_apply_below(2) =>
                    {
                        Some("default")
                    }
                    other => other,
                };
                self.check(table, eff_db)?;
                for row in values {
                    for value in row { self.expr(value)?; }
                }
            }
            Statement::UpdateTable { database, table, assignments, where_clause } => {
                self.check(table, database.as_deref())?;
                for (_, value) in assignments.iter_mut() { self.expr(value)?; }
                self.filter(where_clause)?;
                if !crate::cluster::apply_level::legacy_pre_projection_limit_active() {
                    let prefixes = self.dml_table_col_prefixes(database.as_deref(), table, &[]);
                    if !prefixes.is_empty() {
                        for (_, value) in assignments.iter_mut() {
                            strip_dml_expr_col_prefixes(value, &prefixes);
                        }
                        if let Some(where_clause) = where_clause {
                            strip_dml_expr_col_prefixes(where_clause, &prefixes);
                        }
                    }
                }
            }
            Statement::DeleteFrom { database, table, where_clause } => {
                self.check(table, database.as_deref())?;
                self.filter(where_clause)?;
                if !crate::cluster::apply_level::legacy_pre_projection_limit_active()
                    && let Some(where_clause) = where_clause
                {
                    let prefixes = self.dml_table_col_prefixes(database.as_deref(), table, &[]);
                    if !prefixes.is_empty() {
                        strip_dml_expr_col_prefixes(where_clause, &prefixes);
                    }
                }
            }
            Statement::AlterTable { database, table, actions } => {
                self.check(table, database.as_deref())?;
                let dml_prefixes = (!crate::cluster::apply_level::legacy_pre_projection_limit_active()
                    && actions.iter().any(|action| {
                        matches!(
                            action,
                            AlterTableAction::Update { .. } | AlterTableAction::DeleteWhere { .. }
                        )
                    }))
                .then(|| self.dml_table_col_prefixes(database.as_deref(), table, actions))
                .filter(|prefixes| !prefixes.is_empty());
                for action in actions {
                    match action {
                        AlterTableAction::AddColumn { column, .. } => self.column(column)?,
                        AlterTableAction::ModifyColumn {
                            default_expr, materialized_expr, alias_expr, ..
                        } => {
                            self.filter(default_expr)?;
                            self.filter(materialized_expr)?;
                            self.filter(alias_expr)?;
                        }
                        AlterTableAction::Update { assignments, where_clause } => {
                            for (_, value) in assignments.iter_mut() { self.expr(value)?; }
                            self.expr(where_clause)?;
                            if let Some(ref prefixes) = dml_prefixes {
                                for (_, value) in assignments.iter_mut() {
                                    strip_dml_expr_col_prefixes(value, prefixes);
                                }
                                strip_dml_expr_col_prefixes(where_clause, prefixes);
                            }
                        }
                        AlterTableAction::DeleteWhere { where_clause } => {
                            self.expr(where_clause)?;
                            if let Some(ref prefixes) = dml_prefixes {
                                strip_dml_expr_col_prefixes(where_clause, prefixes);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Statement::CreateClickHouseMv { name, target_table, select, .. } => {
                self.default_object(name, true)?;
                if let Some(target) = target_table { self.table(target)?; }
                // Bind incremental view bodies in the same namespace as stored SQL views.
                Binder {
                    db: self.db,
                    active: "default",
                    wire_catalog: false,
                    allow_missing: self.allow_missing,
                    session_id: self.session_id,
                    ctes: Vec::new(),
                }
                .select(select)?;
            }
            Statement::CreateCustomTable { columns, .. } => {
                for column in columns { self.column(column)?; }
            }
            Statement::CreateDictionary { name, source, columns, .. } => {
                self.default_object(name, true)?;
                if let ClickHouseDictSourceSpec::Table(table) = source { self.table(table)?; }
                for column in columns { self.column(column)?; }
            }
            Statement::CreateExternalTable { name, .. }
            | Statement::CreateView { name, .. }
            | Statement::CreateMaterializedView { name, .. }
            | Statement::CreateRollupView { name, .. } => self.default_object(name, true)?,
            Statement::DropExternalTable { name, .. }
            | Statement::RefreshMaterializedView { name }
            | Statement::DropMaterializedView { name, .. }
            | Statement::DropRollupView { name, .. }
            | Statement::DropDictionary { name, .. }
            | Statement::ReloadDictionary { name }
            | Statement::CopyFrom { table: name, .. } => self.default_object(name, false)?,
            Statement::PromoteDataset { where_clause, .. }
            | Statement::ClusterFailures { where_clause, .. }
            | Statement::DiffTrajectoryFailureCluster { where_clause, .. }
            | Statement::AnalyzeKvCache { where_clause, .. }
            | Statement::DetectAgentLoops { where_clause, .. } => self.filter(where_clause)?,
            Statement::AnalyzeCohortRetention {
                table, table_raw_name, entity_expr, bucket_expr, where_clause,
            }
            | Statement::AnalyzeDrift {
                table, table_raw_name, val_expr: entity_expr, split_expr: bucket_expr, where_clause, ..
            } => {
                self.source(table, table_raw_name)?;
                self.expr(entity_expr)?;
                self.expr(bucket_expr)?;
                self.filter(where_clause)?;
            }
            Statement::DetectChangepoints {
                table, table_raw_name, val_expr, order_by, where_clause, ..
            } => {
                self.source(table, table_raw_name)?;
                self.expr(val_expr)?;
                if let Some(item) = order_by { self.filter(&mut item.expr)?; }
                self.filter(where_clause)?;
            }
            Statement::AnalyzeCorrelation { table, table_raw_name, columns, where_clause } => {
                self.source(table, table_raw_name)?;
                for (_, expr) in columns { self.expr(expr)?; }
                self.filter(where_clause)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn column(&mut self, column: &mut ClickHouseColSpec) -> Result<()> {
        self.filter(&mut column.default_expr)?;
        self.filter(&mut column.materialized_expr)?;
        self.filter(&mut column.alias_expr)
    }

    fn source(&mut self, table: &mut TableRef, raw: &mut Option<String>) -> Result<()> {
        let _ = self.source_with_db_prefix(table, raw, None)?;
        Ok(())
    }

    /// Bind a `FROM`/`JOIN` source and, when the table is unaliased and resolved inside a database,
    /// return `(db_table_dot, table_dot)` so 3-part `db.table.col` column references in the same
    /// `SELECT` scope strip their database prefix in lockstep with the bound table name.
    fn source_with_db_prefix(
        &mut self,
        table: &mut TableRef,
        raw: &mut Option<String>,
        alias: Option<&str>,
    ) -> Result<Vec<DbColPrefixRule>> {
        if let TableRef::Subquery(sub) = table {
            self.select(sub)?;
            return Ok(Vec::new());
        }
        if let Some(name) = raw {
            let low = name.to_ascii_lowercase();
            if low.starts_with("system.") {
                return Ok(Vec::new());
            }
            if !crate::cluster::apply_level::legacy_pg_array_cast_and_quantified_active()
                && let Some((db_pfx, bare_tbl)) = name.split_once('.')
                && (db_pfx.eq_ignore_ascii_case("pg_catalog")
                    || db_pfx.eq_ignore_ascii_case("information_schema"))
            {
                let bare_low = bare_tbl.to_ascii_lowercase();
                let is_known_virtual = if db_pfx.eq_ignore_ascii_case("pg_catalog") {
                    crate::server::pgwire::is_known_virtual_pg_catalog_table(&bare_low)
                } else {
                    crate::server::pgwire::is_known_virtual_information_schema_table(&bare_low)
                };
                // Prefer any physical user table in a database named `pg_catalog` or
                // `information_schema`; only route to a known virtual catalog view if none exists.
                let has_physical = matches!(
                    self.db
                        .custom_tables()
                        .resolve_sql_source(bare_tbl, Some(db_pfx)),
                    Ok(true)
                );
                if is_known_virtual && !has_physical {
                    let canonical = format!("{}.{bare_low}", db_pfx.to_ascii_lowercase());
                    *name = canonical.clone();
                    *table = TableRef::MaterializedView(canonical);
                    return Ok(Vec::new());
                }
            }
            if !self.ctes.is_empty() && !name.contains('.')
                && self.ctes.iter().any(|c| c.eq_ignore_ascii_case(name))
            {
                name.insert(0, CTE_PREFIX);
                *table = TableRef::MaterializedView(name.clone());
                return Ok(Vec::new());
            }
            // A non-default physical `traces` must never route to the default virtual
            // rollup based on its projected columns. The same applies to other aliases.
            let mut written_schemas: Vec<&str> = Vec::new();
            let (database, bare) = match name.rsplit_once('.') {
                // Only FROM/JOIN on these two protocols use the advertised, flat
                // `public` schema. DDL and write targets always require the real DB.
                Some((schema, bare))
                    if self.wire_catalog
                        && (schema.eq_ignore_ascii_case("public")
                            || schema.eq_ignore_ascii_case("trajectdb.public")) =>
                {
                    written_schemas.push(schema);
                    if schema.eq_ignore_ascii_case("trajectdb.public") {
                        written_schemas.push("public");
                    }
                    (None, bare)
                }
                Some((db, bare)) => {
                    written_schemas.push(db);
                    (Some(db), bare)
                }
                None => {
                    if self.wire_catalog {
                        written_schemas.push("trajectdb.public");
                        written_schemas.push("public");
                    }
                    written_schemas.push(self.active);
                    (Some(self.active), name.as_str())
                }
            };
            let physical = match self.db.custom_tables().resolve_sql_source(bare, database) {
                Ok(p) => p,
                Err(DbError::NotFound(_)) if self.allow_missing => {
                    database.is_some_and(|d| !d.eq_ignore_ascii_case("default"))
                }
                Err(e) => return Err(e),
            };
            let mut db_rewrites: Vec<DbColPrefixRule> = Vec::new();
            if alias.is_none() && !bare.is_empty() && !written_schemas.is_empty() {
                let custom_schema = self
                    .db
                    .custom_tables()
                    .sql_table_name(bare)
                    .and_then(|actual| self.db.custom_tables().describe_table(&actual).ok());
                let declared_cols: Option<Vec<String>> = custom_schema.as_ref().and_then(|schema| {
                    if schema.allow_extra_columns {
                        Some(schema.columns.iter().map(|c| c.name.clone()).collect())
                    } else {
                        None
                    }
                });
                let to_prefix = format!("{bare}.");
                for schema_pfx in written_schemas {
                    if schema_pfx.is_empty() {
                        continue;
                    }
                    let root_pfx = schema_pfx.split('.').next().unwrap_or(schema_pfx);
                    let shadows_object_col = custom_schema.as_ref().is_some_and(|schema| {
                        schema.columns.iter().any(|c| {
                            c.col_type.can_have_nested_field()
                                && (c.name.eq_ignore_ascii_case(schema_pfx)
                                    || c.name.eq_ignore_ascii_case(root_pfx))
                        })
                    });
                    if shadows_object_col {
                        continue;
                    }
                    let from_prefix = format!("{schema_pfx}.{bare}.");
                    if !db_rewrites
                        .iter()
                        .any(|r| r.from_prefix.eq_ignore_ascii_case(&from_prefix))
                    {
                        db_rewrites.push(DbColPrefixRule {
                            from_prefix,
                            to_prefix: to_prefix.clone(),
                            declared_cols: declared_cols.clone(),
                        });
                    }
                }
            }
            let prefix = name.len() - bare.len();
            if prefix != 0 {
                name.replace_range(..prefix, "");
            }
            if physical && !matches!(table, TableRef::MaterializedView(_)) {
                *table = TableRef::MaterializedView(name.clone());
            }
            return Ok(db_rewrites);
        }
        Ok(Vec::new())
    }

    fn select(&mut self, sel: &mut SelectStmt) -> Result<()> {
        let scope = self.ctes.len();
        for cte in &mut sel.ctes {
            self.select(&mut cte.query)?;
            self.ctes.push(cte.name.clone());
            cte.name.insert(0, CTE_PREFIX);
        }
        let mut db_prefixes: Vec<DbColPrefixRule> = Vec::new();
        db_prefixes.extend(self.source_with_db_prefix(
            &mut sel.from,
            &mut sel.from_raw_name,
            sel.from_alias.as_deref(),
        )?);
        for join in &mut sel.joins {
            db_prefixes.extend(self.source_with_db_prefix(
                &mut join.table,
                &mut join.table_raw_name,
                join.alias.as_deref(),
            )?);
            self.filter(&mut join.on)?;
        }
        for join in &mut sel.array_joins { self.expr(&mut join.expr)?; }
        for item in &mut sel.projections {
            if let SelectItem::Expr { expr, .. } = item { self.expr(expr)?; }
        }
        self.filter(&mut sel.where_clause)?;
        for expr in &mut sel.group_by_exprs { self.expr(expr)?; }
        self.filter(&mut sel.having)?;
        self.order(&mut sel.order_by)?;
        if let Some((_, exprs)) = &mut sel.limit_by {
            for expr in exprs { self.expr(expr)?; }
        }
        if !db_prefixes.is_empty()
            && !crate::cluster::apply_level::legacy_pre_projection_limit_active()
        {
            strip_select_db_col_prefixes(sel, &db_prefixes);
        }
        for (_, branch) in &mut sel.set_ops { self.select(branch)?; }
        self.ctes.truncate(scope);
        Ok(())
    }

    fn dml_shadows_db_object_col(
        &self,
        table: &str,
        eff_db: &str,
        alter_actions: &[AlterTableAction],
    ) -> bool {
        use crate::storage::custom_tables::CustomColType;

        let root_pfx = eff_db.split('.').next().unwrap_or(eff_db);
        let matches_db = |name: &str| {
            name.eq_ignore_ascii_case(eff_db) || name.eq_ignore_ascii_case(root_pfx)
        };
        let custom_schema = self
            .db
            .custom_tables()
            .sql_table_name(table)
            .and_then(|actual| self.db.custom_tables().describe_table(&actual).ok());
        let user_cols = if custom_schema.is_none() {
            self.db
                .inner
                .read()
                .ok()
                .and_then(|g| {
                    crate::engine::load_effective_table_columns_in(
                        &g,
                        self.session_id,
                        &table.to_ascii_lowercase(),
                    )
                    .ok()
                })
                .flatten()
        } else {
            None
        };
        let builtin_exts = if custom_schema.is_none() && user_cols.is_none() {
            super::executor::normalize_builtin_extensible_table(table)
                .map(|b| self.db.builtin_table_extensions(b))
        } else {
            None
        };
        let existing_has_nested = |pred: &dyn Fn(&str) -> bool| -> bool {
            if let Some(ref schema) = custom_schema {
                schema
                    .columns
                    .iter()
                    .any(|c| c.col_type.can_have_nested_field() && pred(&c.name))
            } else if let Some(ref cols) = user_cols {
                cols.iter().any(|c| {
                    pred(&c.name)
                        && CustomColType::parse_ch_type(&c.col_type)
                            .is_ok_and(|t| t.can_have_nested_field())
                })
            } else if let Some(ref exts) = builtin_exts {
                exts.iter()
                    .any(|c| c.col_type.can_have_nested_field() && pred(&c.name))
            } else {
                false
            }
        };
        if existing_has_nested(&matches_db) {
            return true;
        }
        let alter_defines_nested = |name: &str| -> bool {
            alter_actions.iter().any(|a| match a {
                AlterTableAction::AddColumn { column, .. } => {
                    column.name.eq_ignore_ascii_case(name)
                        && CustomColType::parse_ch_type(&column.ch_type)
                            .is_ok_and(|t| t.can_have_nested_field())
                }
                AlterTableAction::ModifyColumn {
                    name: col_name,
                    ch_type,
                    ..
                } => {
                    col_name.eq_ignore_ascii_case(name)
                        && CustomColType::parse_ch_type(ch_type)
                            .is_ok_and(|t| t.can_have_nested_field())
                }
                _ => false,
            })
        };
        alter_actions.iter().any(|action| match action {
            AlterTableAction::AddColumn { column, .. } => {
                matches_db(&column.name)
                    && CustomColType::parse_ch_type(&column.ch_type)
                        .is_ok_and(|t| t.can_have_nested_field())
            }
            AlterTableAction::ModifyColumn { name, ch_type, .. } => {
                matches_db(name)
                    && CustomColType::parse_ch_type(ch_type)
                        .is_ok_and(|t| t.can_have_nested_field())
            }
            AlterTableAction::RenameColumn {
                old_name, new_name, ..
            } => {
                (matches_db(old_name) || matches_db(new_name))
                    && (existing_has_nested(&|n| {
                        n.eq_ignore_ascii_case(old_name) || n.eq_ignore_ascii_case(new_name)
                    }) || alter_defines_nested(old_name)
                        || alter_defines_nested(new_name))
            }
            AlterTableAction::DropColumn { name, .. } => matches_db(name),
            _ => false,
        })
    }

    fn dml_table_col_prefixes(
        &self,
        database: Option<&str>,
        table: &str,
        alter_actions: &[AlterTableAction],
    ) -> DmlColPrefixRules {
        if table.is_empty() {
            return DmlColPrefixRules::default();
        }
        let eff_db = database.unwrap_or(self.active);

        // Read columns with the active session so relational tables created or altered in the
        // same open transaction are visible; if no list of columns can be read, do not strip.
        let Some(existing_cols) =
            super::executor::resolve_outer_dml_cols_in(self.db, self.session_id, table)
        else {
            return DmlColPrefixRules::default();
        };

        let mut alter_changed_cols = std::collections::HashSet::new();
        for action in alter_actions {
            match action {
                AlterTableAction::AddColumn { column, .. } => {
                    alter_changed_cols.insert(column.name.to_ascii_lowercase());
                }
                AlterTableAction::RenameColumn {
                    old_name, new_name, ..
                } => {
                    alter_changed_cols.insert(old_name.to_ascii_lowercase());
                    alter_changed_cols.insert(new_name.to_ascii_lowercase());
                }
                AlterTableAction::DropColumn { name, .. } => {
                    alter_changed_cols.insert(name.to_ascii_lowercase());
                }
                _ => {}
            }
        }

        // Preserve any reference whose whole name is a declared column (e.g. `` `ev.kind` ``)
        // before applying any stripping rule.
        let mut declared_whole_cols: Vec<String> = existing_cols.iter().cloned().collect();
        for col in &alter_changed_cols {
            if !existing_cols.contains(col) {
                declared_whole_cols.push(col.clone());
            }
        }

        // When a column has the table's own name (including one added, renamed, or dropped by
        // the same ALTER), restrict `<table>.` stripping to existing declared columns that are
        // NOT added, renamed (old or new name), or dropped by the same ALTER statement so both
        // the initial run and a post-crash replay resolve the JSON field identically.
        let table_low = table.to_ascii_lowercase();
        let has_table_named_col =
            existing_cols.contains(&table_low) || alter_changed_cols.contains(&table_low);
        let table_declared_cols: Option<Vec<String>> = if has_table_named_col {
            Some(
                existing_cols
                    .into_iter()
                    .filter(|c| !alter_changed_cols.contains(c))
                    .collect(),
            )
        } else {
            None
        };

        let mut rules = Vec::with_capacity(2);
        if !eff_db.is_empty() && !self.dml_shadows_db_object_col(table, eff_db, alter_actions) {
            rules.push(DbColPrefixRule {
                from_prefix: format!("{eff_db}.{table}."),
                to_prefix: String::new(),
                declared_cols: None,
            });
        }
        rules.push(DbColPrefixRule {
            from_prefix: format!("{table}."),
            to_prefix: String::new(),
            declared_cols: table_declared_cols,
        });
        DmlColPrefixRules {
            rules,
            declared_whole_cols,
        }
    }

    fn filter(&mut self, expr: &mut Option<Expr>) -> Result<()> {
        if let Some(e) = expr { self.expr(e)?; }
        Ok(())
    }

    fn order(&mut self, order: &mut [OrderByItem]) -> Result<()> {
        for item in order { self.filter(&mut item.expr)?; }
        Ok(())
    }

    // Bind nested sources before decorrelation, CTE expansion or vectorized joins
    // can move them out of their original scope. No work in the row evaluator.
    fn expr(&mut self, expr: &mut Expr) -> Result<()> {
        match expr {
            Expr::Exists(sub) | Expr::ScalarSubquery(sub) => self.select(sub)?,
            Expr::InSubquery { expr, subquery } | Expr::NotInSubquery { expr, subquery } => {
                self.expr(expr)?;
                self.select(subquery)?;
            }
            Expr::Function { args, .. } => {
                for arg in args { self.expr(arg)?; }
            }
            Expr::Window { args, partition_by_exprs, order_by, .. } => {
                for arg in args.iter_mut().chain(partition_by_exprs) { self.expr(arg)?; }
                self.order(order_by)?;
            }
            Expr::Binary { left, right, .. } => {
                self.expr(left)?;
                self.expr(right)?;
            }
            Expr::Lambda { body: e, .. } | Expr::Not(e) | Expr::UnaryNeg(e)
            | Expr::CountDistinct(e) | Expr::Cast { expr: e, .. } | Expr::IsNull { expr: e, .. }
            | Expr::InList { expr: e, .. } | Expr::NotInList { expr: e, .. } => self.expr(e)?,
            Expr::Between { expr, low, high, .. } => {
                self.expr(expr)?;
                self.expr(low)?;
                self.expr(high)?;
            }
            Expr::Case { operand, branches, else_expr } => {
                if let Some(e) = operand { self.expr(e)?; }
                for (cond, value) in branches {
                    self.expr(cond)?;
                    self.expr(value)?;
                }
                if let Some(e) = else_expr { self.expr(e)?; }
            }
            _ => {}
        }
        Ok(())
    }
}

struct DbColPrefixRule {
    from_prefix: String,
    to_prefix: String,
    declared_cols: Option<Vec<String>>,
}

#[derive(Default)]
struct DmlColPrefixRules {
    rules: Vec<DbColPrefixRule>,
    declared_whole_cols: Vec<String>,
}

impl DmlColPrefixRules {
    fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

fn first_ident_part(col: &str) -> &str {
    col.split('.').next().unwrap_or(col)
}

fn is_lambda_param(ident: &str, lambda_params: &[String]) -> bool {
    lambda_params.iter().any(|p| p.eq_ignore_ascii_case(ident))
}

fn strip_db_prefix_from_col(
    col: &mut String,
    prefixes: &[DbColPrefixRule],
    declared_whole_cols: &[String],
    lambda_params: &[String],
) {
    if !lambda_params.is_empty() && is_lambda_param(first_ident_part(col), lambda_params) {
        return;
    }
    if declared_whole_cols
        .iter()
        .any(|declared| declared.eq_ignore_ascii_case(col))
    {
        return;
    }
    for rule in prefixes {
        let plen = rule.from_prefix.len();
        if col.len() > plen
            && col.is_char_boundary(plen)
            && col[..plen].eq_ignore_ascii_case(&rule.from_prefix)
        {
            if let Some(ref declared) = rule.declared_cols {
                let rest = &col[plen..];
                let head = rest.split('.').next().unwrap_or(rest);
                if head != "*" && !declared.iter().any(|c| c.eq_ignore_ascii_case(head)) {
                    continue;
                }
            }
            if !lambda_params.is_empty() {
                let after_first = if rule.to_prefix.is_empty() {
                    first_ident_part(&col[plen..])
                } else {
                    first_ident_part(&rule.to_prefix)
                };
                if is_lambda_param(after_first, lambda_params)
                    || super::executor::canonical_span_alias(after_first)
                        .is_some_and(|canon| is_lambda_param(canon, lambda_params))
                {
                    return;
                }
            }
            col.replace_range(..plen, &rule.to_prefix);
            return;
        }
    }
}

fn strip_expr_db_col_prefixes(expr: &mut Expr, prefixes: &[DbColPrefixRule]) {
    strip_expr_db_col_prefixes_inner(expr, prefixes, &[], None);
}

fn strip_dml_expr_col_prefixes(expr: &mut Expr, prefixes: &DmlColPrefixRules) {
    let mut lambda_params = Vec::new();
    strip_expr_db_col_prefixes_inner(
        expr,
        &prefixes.rules,
        &prefixes.declared_whole_cols,
        Some(&mut lambda_params),
    );
}

fn strip_expr_db_col_prefixes_inner(
    expr: &mut Expr,
    prefixes: &[DbColPrefixRule],
    declared_whole_cols: &[String],
    mut lambda_params: Option<&mut Vec<String>>,
) {
    match expr {
        Expr::Column(c) => strip_db_prefix_from_col(
            c,
            prefixes,
            declared_whole_cols,
            lambda_params.as_deref().map_or(&[], Vec::as_slice),
        ),
        Expr::JsonExtract { column, .. } => strip_db_prefix_from_col(
            column,
            prefixes,
            declared_whole_cols,
            lambda_params.as_deref().map_or(&[], Vec::as_slice),
        ),
        Expr::Function { args, .. } => {
            for arg in args {
                strip_expr_db_col_prefixes_inner(
                    arg,
                    prefixes,
                    declared_whole_cols,
                    lambda_params.as_deref_mut(),
                );
            }
        }
        Expr::Window {
            args,
            partition_by,
            partition_by_exprs,
            order_by,
            ..
        } => {
            let active = lambda_params.as_deref().map_or(&[][..], Vec::as_slice);
            for p in partition_by {
                strip_db_prefix_from_col(p, prefixes, declared_whole_cols, active);
            }
            for ob in &mut *order_by {
                strip_db_prefix_from_col(&mut ob.column, prefixes, declared_whole_cols, active);
            }
            for arg in args.iter_mut().chain(partition_by_exprs) {
                strip_expr_db_col_prefixes_inner(
                    arg,
                    prefixes,
                    declared_whole_cols,
                    lambda_params.as_deref_mut(),
                );
            }
            for ob in order_by {
                if let Some(ref mut e) = ob.expr {
                    strip_expr_db_col_prefixes_inner(
                        e,
                        prefixes,
                        declared_whole_cols,
                        lambda_params.as_deref_mut(),
                    );
                }
            }
        }
        Expr::Binary { left, right, .. } => {
            strip_expr_db_col_prefixes_inner(
                left,
                prefixes,
                declared_whole_cols,
                lambda_params.as_deref_mut(),
            );
            strip_expr_db_col_prefixes_inner(
                right,
                prefixes,
                declared_whole_cols,
                lambda_params.as_deref_mut(),
            );
        }
        Expr::Lambda { params, body } => {
            if let Some(stack) = lambda_params.as_deref_mut() {
                let saved = stack.len();
                stack.extend(params.iter().cloned());
                strip_expr_db_col_prefixes_inner(body, prefixes, declared_whole_cols, Some(stack));
                stack.truncate(saved);
            } else {
                strip_expr_db_col_prefixes_inner(body, prefixes, declared_whole_cols, None);
            }
        }
        Expr::Not(e)
        | Expr::UnaryNeg(e)
        | Expr::CountDistinct(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. }
        | Expr::InList { expr: e, .. }
        | Expr::NotInList { expr: e, .. } => {
            strip_expr_db_col_prefixes_inner(e, prefixes, declared_whole_cols, lambda_params);
        }
        Expr::Between { expr, low, high, .. } => {
            strip_expr_db_col_prefixes_inner(
                expr,
                prefixes,
                declared_whole_cols,
                lambda_params.as_deref_mut(),
            );
            strip_expr_db_col_prefixes_inner(
                low,
                prefixes,
                declared_whole_cols,
                lambda_params.as_deref_mut(),
            );
            strip_expr_db_col_prefixes_inner(
                high,
                prefixes,
                declared_whole_cols,
                lambda_params.as_deref_mut(),
            );
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            if let Some(e) = operand {
                strip_expr_db_col_prefixes_inner(
                    e,
                    prefixes,
                    declared_whole_cols,
                    lambda_params.as_deref_mut(),
                );
            }
            for (cond, value) in branches {
                strip_expr_db_col_prefixes_inner(
                    cond,
                    prefixes,
                    declared_whole_cols,
                    lambda_params.as_deref_mut(),
                );
                strip_expr_db_col_prefixes_inner(
                    value,
                    prefixes,
                    declared_whole_cols,
                    lambda_params.as_deref_mut(),
                );
            }
            if let Some(e) = else_expr {
                strip_expr_db_col_prefixes_inner(
                    e,
                    prefixes,
                    declared_whole_cols,
                    lambda_params.as_deref_mut(),
                );
            }
        }
        // Strip only the outer LHS expression; do not descend into subqueries because they bind
        // and rewrite their own FROM scope.
        Expr::InSubquery { expr, .. } | Expr::NotInSubquery { expr, .. } => {
            strip_expr_db_col_prefixes_inner(expr, prefixes, declared_whole_cols, lambda_params);
        }
        Expr::Exists(_)
        | Expr::ScalarSubquery(_)
        | Expr::Literal(_)
        | Expr::Ordinal(_)
        | Expr::Matches(_)
        | Expr::SimilarTo { .. }
        | Expr::Trajectory(_)
        | Expr::QualifiedTrajectory(_) => {}
    }
}

fn strip_select_db_col_prefixes(sel: &mut SelectStmt, prefixes: &[DbColPrefixRule]) {
    for join in &mut sel.joins {
        if let Some(ref mut on) = join.on {
            strip_expr_db_col_prefixes(on, prefixes);
        }
    }
    for aj in &mut sel.array_joins {
        strip_expr_db_col_prefixes(&mut aj.expr, prefixes);
    }
    for item in &mut sel.projections {
        if let SelectItem::Expr { expr, .. } = item {
            strip_expr_db_col_prefixes(expr, prefixes);
        }
    }
    if let Some(ref mut w) = sel.where_clause {
        strip_expr_db_col_prefixes(w, prefixes);
    }
    for g in &mut sel.group_by {
        strip_db_prefix_from_col(g, prefixes, &[], &[]);
    }
    for ge in &mut sel.group_by_exprs {
        strip_expr_db_col_prefixes(ge, prefixes);
    }
    if let Some(ref mut h) = sel.having {
        strip_expr_db_col_prefixes(h, prefixes);
    }
    for ob in &mut sel.order_by {
        strip_db_prefix_from_col(&mut ob.column, prefixes, &[], &[]);
        if let Some(ref mut e) = ob.expr {
            strip_expr_db_col_prefixes(e, prefixes);
        }
    }
    if let Some((_, ref mut exprs)) = sel.limit_by {
        for e in exprs {
            strip_expr_db_col_prefixes(e, prefixes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::ast::OrderByItem;

    #[test]
    fn strip_expr_db_col_prefixes_handles_window_partition_by_and_in_subquery_lhs_only() {
        let prefixes = vec![DbColPrefixRule { from_prefix: "mydb.events.".to_string(), to_prefix: "events.".to_string(), declared_cols: None }];

        let mut win = Expr::Window {
            func: "row_number".to_string(),
            args: vec![Expr::Column("mydb.events.ts".to_string())],
            partition_by: vec!["mydb.events.tenant".to_string()],
            partition_by_exprs: vec![Expr::Column("mydb.events.kind".to_string())],
            order_by: vec![OrderByItem {
                column: "mydb.events.ts".to_string(),
                expr: Some(Expr::Column("mydb.events.ts".to_string())),
                desc: true,
                nulls_first: None,
            }],
            frame: None,
        };
        strip_expr_db_col_prefixes(&mut win, &prefixes);
        match win {
            Expr::Window {
                args,
                partition_by,
                partition_by_exprs,
                order_by,
                ..
            } => {
                assert_eq!(args, vec![Expr::Column("events.ts".to_string())]);
                assert_eq!(partition_by, vec!["events.tenant".to_string()]);
                assert_eq!(partition_by_exprs, vec![Expr::Column("events.kind".to_string())]);
                assert_eq!(order_by[0].column, "events.ts");
                assert_eq!(order_by[0].expr, Some(Expr::Column("events.ts".to_string())));
            }
            other => panic!("unexpected expr: {other:?}"),
        }

        let inner_sel = match crate::query::parser::parse_query(
            "SELECT mydb.events.ts FROM other_tbl",
        )
        .unwrap()
        {
            crate::query::ast::Statement::Select(s) => s,
            other => panic!("expected Select, got {other:?}"),
        };
        for is_not_in in [false, true] {
            let mut expr = if is_not_in {
                Expr::NotInSubquery {
                    expr: Box::new(Expr::Column("mydb.events.ts".to_string())),
                    subquery: Box::new(inner_sel.clone()),
                }
            } else {
                Expr::InSubquery {
                    expr: Box::new(Expr::Column("mydb.events.ts".to_string())),
                    subquery: Box::new(inner_sel.clone()),
                }
            };
            strip_expr_db_col_prefixes(&mut expr, &prefixes);
            let (lhs, sub) = match expr {
                Expr::InSubquery { expr, subquery } | Expr::NotInSubquery { expr, subquery } => {
                    (expr, subquery)
                }
                other => panic!("unexpected expr: {other:?}"),
            };
            assert_eq!(*lhs, Expr::Column("events.ts".to_string()));
            // Inner subquery must remain untouched so it resolves against its own FROM scope.
            assert_eq!(
                sub.projections[0],
                SelectItem::Expr {
                    expr: Expr::Column("mydb.events.ts".to_string()),
                    alias: None,
                }
            );
        }
    }

    #[test]
    fn span_delete_strips_table_and_db_prefixes_and_preserves_lambda_params() {
        use crate::cluster::apply_level::ApplyLevelScope;
        use crate::engine::DbConfig;
        use crate::model::ids::SpanId;
        use crate::query::parser::parse_query;

        let dir = std::env::temp_dir().join(format!(
            "tdb_ns_span_del_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        let extract_where = |stmt: Statement| -> Expr {
            match stmt {
                Statement::DeleteFrom {
                    where_clause: Some(w),
                    ..
                } => w,
                Statement::AlterTable { actions, .. } => match actions.into_iter().next() {
                    Some(AlterTableAction::DeleteWhere { where_clause }) => where_clause,
                    other => panic!("expected DeleteWhere, got {other:?}"),
                },
                other => panic!("expected DeleteFrom or AlterTable DeleteWhere, got {other:?}"),
            }
        };
        let raw_where = |sql: &str| extract_where(parse_query(sql).unwrap());
        let bound_where = |sql: &str| {
            let mut stmt = parse_query(sql).unwrap();
            bind_statement(&db, &mut stmt, "default", false).unwrap();
            extract_where(stmt)
        };

        // Bound WHERE equals the bare WHERE across CASE, BETWEEN, lambda, bracket, arrow,
        // mapContains, and ALTER TABLE built-in span aliases.
        for (qualified, bare) in [
            (
                "DELETE FROM spans WHERE CASE WHEN spans.environment IS NULL THEN spans.name ELSE default.spans.user_id END = 's1'",
                "DELETE FROM spans WHERE CASE WHEN environment IS NULL THEN name ELSE user_id END = 's1'",
            ),
            (
                "DELETE FROM spans WHERE CASE spans.environment WHEN 'prod' THEN spans.input_tokens ELSE 0 END > 0",
                "DELETE FROM spans WHERE CASE environment WHEN 'prod' THEN input_tokens ELSE 0 END > 0",
            ),
            (
                "DELETE FROM spans WHERE spans.input_tokens BETWEEN default.spans.output_tokens AND spans.total_tokens",
                "DELETE FROM spans WHERE input_tokens BETWEEN output_tokens AND total_tokens",
            ),
            (
                "DELETE FROM spans WHERE arrayExists(t -> t = spans.name, tags)",
                "DELETE FROM spans WHERE arrayExists(t -> t = name, tags)",
            ),
            (
                "DELETE FROM spans WHERE arrayExists(t -> t = spans.id, tags)",
                "DELETE FROM spans WHERE arrayExists(t -> t = id, tags)",
            ),
            (
                "DELETE FROM spans WHERE arrayExists(t -> t = default.spans.name, spans.tags)",
                "DELETE FROM spans WHERE arrayExists(t -> t = name, tags)",
            ),
            (
                "DELETE FROM spans WHERE spans.attributes['region'] IS NULL",
                "DELETE FROM spans WHERE attributes['region'] IS NULL",
            ),
            (
                "DELETE FROM spans WHERE default.spans.attributes['region'] IS NULL",
                "DELETE FROM spans WHERE attributes['region'] IS NULL",
            ),
            (
                "DELETE FROM spans WHERE spans.attributes->'region' IS NULL",
                "DELETE FROM spans WHERE attributes->'region' IS NULL",
            ),
            (
                "DELETE FROM spans WHERE default.spans.attributes->'region' IS NULL",
                "DELETE FROM spans WHERE attributes->'region' IS NULL",
            ),
            (
                "DELETE FROM spans WHERE NOT mapContains(spans.attrs_string, 'region')",
                "DELETE FROM spans WHERE NOT mapContains(attrs_string, 'region')",
            ),
            (
                "DELETE FROM spans WHERE NOT mapContains(default.spans.attrs_string, 'region')",
                "DELETE FROM spans WHERE NOT mapContains(attrs_string, 'region')",
            ),
            (
                "DELETE FROM spans WHERE spans.attributes.region IS NULL OR spans.name = 's1'",
                "DELETE FROM spans WHERE attributes.region IS NULL OR name = 's1'",
            ),
            (
                "ALTER TABLE observations DELETE WHERE observations.environment IS NULL",
                "ALTER TABLE observations DELETE WHERE environment IS NULL",
            ),
            (
                "ALTER TABLE default.observations DELETE WHERE default.observations.environment IS NULL",
                "ALTER TABLE observations DELETE WHERE environment IS NULL",
            ),
            (
                "ALTER TABLE tracer_observation_span DELETE WHERE tracer_observation_span.environment IS NULL",
                "ALTER TABLE tracer_observation_span DELETE WHERE environment IS NULL",
            ),
            (
                "ALTER TABLE tracer_observation_span_v2 DELETE WHERE tracer_observation_span_v2.environment IS NULL",
                "ALTER TABLE tracer_observation_span_v2 DELETE WHERE environment IS NULL",
            ),
            (
                "DELETE FROM spans WHERE arrayExists(name -> name = spans.name, tags) OR spans.name = 's1'",
                "DELETE FROM spans WHERE arrayExists(name -> name = spans.name, tags) OR name = 's1'",
            ),
        ] {
            assert_eq!(
                bound_where(qualified),
                raw_where(bare),
                "bound WHERE for `{qualified}` must equal bare `{bare}`"
            );
        }

        // Lambda parameters (current or outer, in any case, matching before or after the strip,
        // or via canonical span alias) and non-matching table prefixes stay untouched.
        for unchanged in [
            "DELETE FROM spans WHERE arrayExists(spans -> spans.name = 'x', events)",
            "DELETE FROM spans WHERE arrayExists(SPANS -> spans.name = 'x', events)",
            "DELETE FROM spans WHERE arrayExists(name -> name = spans.name, tags)",
            "DELETE FROM spans WHERE arrayExists(NAME -> NAME = spans.name, tags)",
            "DELETE FROM spans WHERE arrayExists(span_id -> span_id = spans.id, tags)",
            "DELETE FROM spans WHERE arrayExists(SPAN_ID -> SPAN_ID = spans.id, tags)",
            "DELETE FROM spans WHERE arrayExists(Span_Id -> Span_Id = spans.ID, tags)",
            "DELETE FROM spans WHERE arrayExists(user_id -> user_id = spans.end_user_id, tags)",
            "DELETE FROM spans WHERE arrayExists(kind -> kind = spans.observation_type, tags)",
            "DELETE FROM spans WHERE arrayExists(span_id -> arrayExists(t -> t = default.spans.id, tags), tags)",
            "ALTER TABLE observations DELETE WHERE arrayExists(span_id -> span_id = observations.id, tags)",
            "DELETE FROM spans WHERE arrayExists(name -> arrayExists(t -> t = spans.name, tags), tags)",
            "DELETE FROM spans WHERE arrayExists(spans -> arrayExists(t -> spans.name = t, tags), events)",
            "DELETE FROM spans WHERE arrayExists(default -> default.spans.name = 'x', events)",
            "DELETE FROM spans WHERE arrayExists(attributes -> attributes = spans.attributes['region'], tags)",
            "DELETE FROM spans WHERE other.environment IS NULL",
            "ALTER TABLE observations DELETE WHERE spans.environment IS NULL",
        ] {
            assert_eq!(
                bound_where(unchanged),
                raw_where(unchanged),
                "bound WHERE for `{unchanged}` must stay unchanged"
            );
        }

        // SELECT keeps its existing db.table.col -> table.col rewriting inside lambdas.
        let mut sel_stmt = parse_query(
            "SELECT 1 FROM default.spans WHERE arrayExists(spans -> default.spans.name = 'x', events)",
        )
        .unwrap();
        bind_statement(&db, &mut sel_stmt, "default", false).unwrap();
        let expected_sel = parse_query(
            "SELECT 1 FROM spans WHERE arrayExists(spans -> spans.name = 'x', events)",
        )
        .unwrap();
        match (sel_stmt, expected_sel) {
            (Statement::Select(got), Statement::Select(want)) => {
                assert_eq!(got.where_clause, want.where_clause);
            }
            other => panic!("expected Select, got {other:?}"),
        }

        // Apply-level gating: levels 1 and 2 keep legacy unstripped WHERE; level 3 strips it.
        for sql in [
            "DELETE FROM spans WHERE spans.environment IS NULL",
            "ALTER TABLE observations DELETE WHERE observations.environment IS NULL",
        ] {
            for level in [1u32, 2u32] {
                let _lvl = ApplyLevelScope::enter(level);
                assert_eq!(
                    bound_where(sql),
                    raw_where(sql),
                    "level {level} must not strip `{sql}`"
                );
            }
            {
                let _lvl = ApplyLevelScope::enter(3);
                assert_eq!(
                    bound_where(sql),
                    raw_where("DELETE FROM spans WHERE environment IS NULL"),
                    "level 3 must strip `{sql}`"
                );
            }
        }

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn other_table_dml_strips_prefixes_and_guards_table_and_db_json_cols() {
        use crate::cluster::apply_level::ApplyLevelScope;
        use crate::engine::DbConfig;
        use crate::model::ids::SpanId;
        use crate::query::parser::parse_query;

        let dir = std::env::temp_dir().join(format!(
            "tdb_ns_other_dml_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        db.query("CREATE TABLE items (id Int64, val Nullable(Int64), tags Array(Int64)) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("CREATE TABLE items_legacy (id INT, val INT)").unwrap();
        db.query("CREATE TABLE ev (id Int64, ev JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("CREATE DATABASE events").unwrap();
        db.query("CREATE TABLE events.raw (events JSON)").unwrap();

        let extract_dml = |stmt: Statement| -> (Vec<Expr>, Option<Expr>) {
            match stmt {
                Statement::DeleteFrom { where_clause, .. } => (Vec::new(), where_clause),
                Statement::UpdateTable {
                    assignments,
                    where_clause,
                    ..
                } => (assignments.into_iter().map(|(_, v)| v).collect(), where_clause),
                Statement::AlterTable { actions, .. } => match actions.into_iter().find(|a| matches!(a, AlterTableAction::DeleteWhere { .. } | AlterTableAction::Update { .. })) {
                    Some(AlterTableAction::DeleteWhere { where_clause }) => {
                        (Vec::new(), Some(where_clause))
                    }
                    Some(AlterTableAction::Update {
                        assignments,
                        where_clause,
                    }) => (
                        assignments.into_iter().map(|(_, v)| v).collect(),
                        Some(where_clause),
                    ),
                    other => panic!("expected DeleteWhere or Update action, got {other:?}"),
                },
                other => panic!("expected DML statement, got {other:?}"),
            }
        };
        let raw_dml = |sql: &str| extract_dml(parse_query(sql).unwrap());
        let bound_dml = |sql: &str| {
            let mut stmt = parse_query(sql).unwrap();
            bind_statement(&db, &mut stmt, "default", false).unwrap();
            extract_dml(stmt)
        };

        // Custom table + legacy table: DELETE, UPDATE (values & WHERE), ALTER TABLE DELETE/UPDATE.
        for (qualified, bare) in [
            (
                "DELETE FROM items WHERE items.val IS NULL",
                "DELETE FROM items WHERE val IS NULL",
            ),
            (
                "DELETE FROM default.items WHERE default.items.val IS NULL",
                "DELETE FROM items WHERE val IS NULL",
            ),
            (
                "UPDATE items SET val = items.val + 1 WHERE id = 1",
                "UPDATE items SET val = val + 1 WHERE id = 1",
            ),
            (
                "UPDATE items SET val = default.items.val + 1 WHERE default.items.id = 1",
                "UPDATE items SET val = val + 1 WHERE id = 1",
            ),
            (
                "ALTER TABLE items DELETE WHERE items.val IS NULL",
                "ALTER TABLE items DELETE WHERE val IS NULL",
            ),
            (
                "ALTER TABLE items UPDATE val = items.val + 1 WHERE items.id = 1",
                "ALTER TABLE items UPDATE val = val + 1 WHERE id = 1",
            ),
            (
                "DELETE FROM items_legacy WHERE items_legacy.val IS NULL",
                "DELETE FROM items_legacy WHERE val IS NULL",
            ),
            (
                "UPDATE items_legacy SET val = items_legacy.val + 1 WHERE items_legacy.id = 1",
                "UPDATE items_legacy SET val = val + 1 WHERE id = 1",
            ),
            (
                "ALTER TABLE items_legacy UPDATE val = items_legacy.val + 1 WHERE items_legacy.id = 1",
                "ALTER TABLE items_legacy UPDATE val = val + 1 WHERE id = 1",
            ),
            // Non-shadowed lambda in custom table DELETE & UPDATE strips cleanly.
            (
                "DELETE FROM items WHERE arrayExists(t -> t = items.val, items.tags)",
                "DELETE FROM items WHERE arrayExists(t -> t = val, tags)",
            ),
            (
                "UPDATE items SET val = arrayExists(t -> t = items.val, items.tags) WHERE items.id = 1",
                "UPDATE items SET val = arrayExists(t -> t = val, tags) WHERE id = 1",
            ),
            // Shadowed lambda parameter preserved in SET value while WHERE still strips.
            (
                "UPDATE items SET val = arrayExists(val -> val = items.val, items.tags) WHERE items.id = 1",
                "UPDATE items SET val = arrayExists(val -> val = items.val, tags) WHERE id = 1",
            ),
            // Table `ev (id Int64, ev JSON)`: declared cols strip, JSON paths stay intact.
            (
                "DELETE FROM ev WHERE ev.id = 1",
                "DELETE FROM ev WHERE id = 1",
            ),
            (
                "DELETE FROM ev WHERE ev.ev.status = 'x'",
                "DELETE FROM ev WHERE ev.status = 'x'",
            ),
            (
                "UPDATE ev SET id = ev.id + 1 WHERE ev.status = 'x'",
                "UPDATE ev SET id = id + 1 WHERE ev.status = 'x'",
            ),
            // Same-ALTER on `ev (id, ev JSON)`: untouched declared column `ev.id` still strips,
            // while columns added, renamed (old or new name), or dropped in the same ALTER stay
            // unstripped so both run 1 and post-crash replay resolve the JSON field.
            (
                "ALTER TABLE ev ADD COLUMN IF NOT EXISTS kind String DEFAULT 'a', UPDATE id = ev.id + 1 WHERE ev.kind = 'a'",
                "ALTER TABLE ev ADD COLUMN IF NOT EXISTS kind String DEFAULT 'a', UPDATE id = id + 1 WHERE ev.kind = 'a'",
            ),
            (
                "ALTER TABLE ev DELETE WHERE ev.id = 1, ADD COLUMN IF NOT EXISTS kind String DEFAULT 'a'",
                "ALTER TABLE ev DELETE WHERE id = 1, ADD COLUMN IF NOT EXISTS kind String DEFAULT 'a'",
            ),
        ] {
            assert_eq!(
                bound_dml(qualified),
                raw_dml(bare),
                "bound DML for `{qualified}` must equal bare `{bare}`"
            );
        }

        // Guarded cases stay unchanged: shadowed lambda params, non-declared `ev.status`,
        // columns added/renamed/dropped in the same ALTER on a table with a column named like
        // the table, and JSON column named like the database (`events.raw.id` on `events.raw (events JSON)`).
        for unchanged in [
            "DELETE FROM items WHERE arrayExists(val -> val = items.val, tags)",
            "DELETE FROM items WHERE arrayExists(items -> items.val = 1, tags)",
            "DELETE FROM ev WHERE ev.status = 'x'",
            "ALTER TABLE ev DELETE WHERE ev.kind IS NULL, ADD COLUMN kind String",
            "ALTER TABLE ev ADD COLUMN IF NOT EXISTS kind String DEFAULT 'a', DELETE WHERE ev.kind = 'a'",
            "ALTER TABLE ev RENAME COLUMN IF EXISTS id TO item_id, DELETE WHERE ev.item_id = 1",
            "ALTER TABLE ev RENAME COLUMN IF EXISTS id TO item_id, DELETE WHERE ev.id = 1",
            "ALTER TABLE ev DELETE WHERE ev.ghost = 'a', DROP COLUMN IF EXISTS ghost",
            "DELETE FROM events.raw WHERE events.raw.id = 7",
            "UPDATE events.raw SET events = events.raw.id WHERE events.raw.id = 7",
            "ALTER TABLE events.raw DELETE WHERE events.raw.id = 7",
            "ALTER TABLE events.raw UPDATE events = events.raw.id WHERE events.raw.id = 7",
        ] {
            assert_eq!(
                bound_dml(unchanged),
                raw_dml(unchanged),
                "bound DML for `{unchanged}` must stay unchanged"
            );
        }

        // 1. Column whose own name begins with the table's name (and case-insensitive match):
        //    left intact before any prefix rule runs, while qualified regular columns still strip.
        db.query("CREATE TABLE ev_dotted (id Int64, `ev_dotted.kind` Nullable(String), `default.ev_dotted.full` Nullable(String)) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        for unchanged in [
            "DELETE FROM ev_dotted WHERE `ev_dotted.kind` IS NULL",
            "DELETE FROM ev_dotted WHERE `EV_DOTTED.KIND` IS NULL",
            "UPDATE ev_dotted SET `ev_dotted.kind` = `ev_dotted.kind` WHERE `ev_dotted.kind` IS NULL",
            "DELETE FROM ev_dotted WHERE `default.ev_dotted.full` IS NULL",
        ] {
            assert_eq!(
                bound_dml(unchanged),
                raw_dml(unchanged),
                "dotted whole column name `{unchanged}` must stay unchanged"
            );
        }
        assert_eq!(
            bound_dml("DELETE FROM ev_dotted WHERE ev_dotted.id = 1"),
            raw_dml("DELETE FROM ev_dotted WHERE id = 1"),
        );

        // 2. Relational table created in an open transaction:
        //    - with the active session, `tx_ev` sees column `tx_ev` (strips `tx_ev.id`, keeps `tx_ev.status`);
        //    - without the session (no column list readable), neither `tx_ev.status` nor `tx_ev.id` strips.
        let tx_sess = "ns_open_tx_sess";
        db.query_in_session("BEGIN", None, tx_sess).unwrap();
        db.query_in_session("CREATE TABLE tx_ev (id INT, tx_ev TEXT)", None, tx_sess)
            .unwrap();
        let bound_in_sess = |sql: &str, sess: &str| {
            let mut stmt = parse_query(sql).unwrap();
            bind_statement_in_session(&db, &mut stmt, "default", false, sess).unwrap();
            extract_dml(stmt)
        };
        assert_eq!(
            bound_in_sess("DELETE FROM tx_ev WHERE tx_ev.status IS NULL", tx_sess),
            raw_dml("DELETE FROM tx_ev WHERE tx_ev.status IS NULL"),
            "open-tx session must see column `tx_ev` and preserve `tx_ev.status`"
        );
        assert_eq!(
            bound_in_sess("DELETE FROM tx_ev WHERE tx_ev.id = 1", tx_sess),
            raw_dml("DELETE FROM tx_ev WHERE id = 1"),
            "open-tx session must still strip declared column `tx_ev.id`"
        );
        assert_eq!(
            bound_in_sess("DELETE FROM tx_ev WHERE tx_ev.status IS NULL", ""),
            raw_dml("DELETE FROM tx_ev WHERE tx_ev.status IS NULL"),
            "missing column list must not strip `tx_ev.status`"
        );
        assert_eq!(
            bound_in_sess("DELETE FROM tx_ev WHERE tx_ev.id = 1", ""),
            raw_dml("DELETE FROM tx_ev WHERE tx_ev.id = 1"),
            "missing column list must not strip `tx_ev.id`"
        );
        db.query_in_session("ROLLBACK", None, tx_sess).unwrap();

        // 3. Added or dropped column with the table's own name still counts for `has_table_named_col`.
        db.query("CREATE TABLE ev_self (id Int64, note String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        assert_eq!(
            bound_dml("ALTER TABLE ev_self ADD COLUMN IF NOT EXISTS ev_self JSON, DELETE WHERE ev_self.status = 'x'"),
            raw_dml("ALTER TABLE ev_self ADD COLUMN IF NOT EXISTS ev_self JSON, DELETE WHERE ev_self.status = 'x'"),
        );
        assert_eq!(
            bound_dml("ALTER TABLE ev_self ADD COLUMN IF NOT EXISTS ev_self JSON, DELETE WHERE ev_self.id = 1"),
            raw_dml("ALTER TABLE ev_self ADD COLUMN IF NOT EXISTS ev_self JSON, DELETE WHERE id = 1"),
        );
        assert_eq!(
            bound_dml("ALTER TABLE ev_self DELETE WHERE ev_self.status = 'x', DROP COLUMN IF EXISTS ev_self"),
            raw_dml("ALTER TABLE ev_self DELETE WHERE ev_self.status = 'x', DROP COLUMN IF EXISTS ev_self"),
        );

        // Apply-level gating: levels 1 and 2 do not strip; level 3 strips.
        for (sql, bare) in [
            (
                "DELETE FROM items WHERE items.val IS NULL",
                "DELETE FROM items WHERE val IS NULL",
            ),
            (
                "UPDATE items SET val = items.val + 1 WHERE items.id = 1",
                "UPDATE items SET val = val + 1 WHERE id = 1",
            ),
            (
                "ALTER TABLE items UPDATE val = items.val + 1 WHERE items.id = 1",
                "ALTER TABLE items UPDATE val = val + 1 WHERE id = 1",
            ),
            (
                "ALTER TABLE ev DELETE WHERE ev.id = 1, ADD COLUMN IF NOT EXISTS kind String DEFAULT 'a'",
                "ALTER TABLE ev DELETE WHERE id = 1, ADD COLUMN IF NOT EXISTS kind String DEFAULT 'a'",
            ),
        ] {
            for level in [1u32, 2u32] {
                let _lvl = ApplyLevelScope::enter(level);
                assert_eq!(
                    bound_dml(sql),
                    raw_dml(sql),
                    "level {level} must not strip `{sql}`"
                );
            }
            {
                let _lvl = ApplyLevelScope::enter(3);
                assert_eq!(
                    bound_dml(sql),
                    raw_dml(bare),
                    "level 3 must strip `{sql}`"
                );
            }
        }

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
