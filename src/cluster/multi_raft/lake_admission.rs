//! Resolve external reads at admission. Existing log entries keep their original meaning.
use super::*;
use crate::cluster::geo_replication::{
    collect_referenced_tables_from_select, collect_tables_from_expr,
};
use crate::query::ast::{
    AlterTableAction, Expr, Literal, SelectItem, SelectStmt, SetOpKind, Statement, TableRef,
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

/// Enumerate the tables actually read, including nested expressions. Targets alone are
/// not sources. The common SQL visitor handles JOIN, CTE, window and set-operation scope.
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
        Statement::Explain(s) | Statement::ExplainAnalyze(s) | Statement::ExplainEstimate(s) => {
            return source_names(s);
        }
        Statement::DeleteFrom { where_clause, .. }
        | Statement::PromoteDataset { where_clause, .. } => {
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
        Statement::CreateCustomTable { columns, .. } => {
            for c in columns {
                for e in [&c.default_expr, &c.materialized_expr, &c.alias_expr]
                    .into_iter()
                    .flatten()
                {
                    expr(e);
                }
            }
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
                        for e in [
                            &column.default_expr,
                            &column.materialized_expr,
                            &column.alias_expr,
                        ]
                        .into_iter()
                        .flatten()
                        {
                            expr(e);
                        }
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
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out
}

struct Sources<'a> {
    db: &'a TrajectDb,
    role: Option<&'a str>,
    level: u32,
    prepared: HashMap<String, Option<(String, SqlDialect)>>,
    external: Option<HashSet<String>>,
}

impl<'a> Sources<'a> {
    fn new(db: &'a TrajectDb, role: Option<&'a str>, level: u32) -> Self {
        Self {
            db,
            role,
            level,
            prepared: HashMap::new(),
            external: None,
        }
    }

    fn is_external(&mut self, name: &str) -> Result<bool> {
        if matches!(name, "__external_parquet__" | "__external_iceberg__") {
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
            return Err(refuse());
        }
        let stmt = unwrap_explain_stmt(stmt);
        let mut names = match stmt {
            Statement::PrepareStmt { name, sql_template } => {
                // A template is logged verbatim. A direct URI cannot be safely
                // materialized before its parameters are supplied.
                let template = replace_prepared_placeholders_with_zero(sql_template);
                if let Ok(body) = parse_query_with_dialect(&template, dialect)
                    && source_names(&body).iter().any(|n| {
                        matches!(n.as_str(), "__external_parquet__" | "__external_iceberg__")
                    })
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
                let text = crate::security::bind_prepared_params(&template, params)
                    .map_err(|_| refuse())?;
                let d = if self.level
                    < crate::cluster::apply_level::LEVEL_PREPARED_SET_ROLE_AND_DIALECT
                {
                    SqlDialect::Standard
                } else {
                    template_dialect
                };
                let bound = parse_query_with_dialect(&text, d).map_err(|_| refuse())?;
                return self.reads_lake(&bound, d, depth + 1);
            }
            Statement::CreateExternalTable { name, .. } => {
                let name = name.to_ascii_lowercase();
                self.is_external(&name)?;
                self.external.get_or_insert_default().insert(name);
                return Ok(false);
            }
            Statement::CreateView { query_sql, .. }
            | Statement::CreateMaterializedView { query_sql, .. } => {
                let (view, _) =
                    executor::parse_view_sql_with_dialect(query_sql).map_err(|_| refuse())?;
                source_names(&view)
            }
            Statement::RefreshMaterializedView { name } => {
                BTreeSet::from([name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase()])
            }
            _ => source_names(stmt),
        };
        let mut visited = HashSet::new();
        while let Some(name) = names.pop_first() {
            if !visited.insert(name.clone()) {
                continue;
            }
            if self.is_external(&name)? {
                return Ok(true);
            }
            let view = self.db.migration_catalog_stored_view(&name)?;
            if let Some(view) = view {
                let sql = view
                    .query_sql
                    .strip_prefix(crate::engine::LIVE_VIEW_PREFIX)
                    .unwrap_or(&view.query_sql);
                let (parsed, _) =
                    executor::parse_view_sql_with_dialect(sql).map_err(|_| refuse())?;
                names.extend(source_names(&parsed));
            }
        }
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
    let texts = replicated_http_write_sql_texts_with_dialect(db, req, level)?;
    let role = principal.resolved_role.as_deref();
    let mut sources = Sources::new(db, role, level);
    for (sql, dialect) in &texts {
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
}
