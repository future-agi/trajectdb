//! The views that later statements of one request will read: the stored ones, changed by the
//! statements before them that have not run yet.
use super::*;
use crate::query::ast::Statement;
use crate::query::executor;
use crate::query::lexer::{LegacyClickHouseEscapes, SqlDialect};
use crate::query::parser::parse_query_with_dialect;

/// Parse SQL as replicated apply does. Its ClickHouse literals keep the earlier escapes.
pub(super) fn parse_as_applied(sql: &str, dialect: SqlDialect) -> Result<Statement> {
    let _legacy = LegacyClickHouseEscapes::enter();
    parse_query_with_dialect(sql, dialect)
}

/// Catalog keys and the names collected from a statement are bare and lowercase.
pub(super) fn bare_name(name: &str) -> String {
    let (_, bare) = crate::query::namespace::split_name(name, "default");
    bare.trim_matches(|c| c == '"' || c == '`').to_ascii_lowercase()
}

/// A view body with the dialect of the request that carries it.
#[derive(Clone)]
pub(super) struct ViewBody {
    sql: String,
    dialect: SqlDialect,
}

impl ViewBody {
    pub(super) fn new(sql: &str, dialect: SqlDialect) -> Self {
        Self {
            sql: sql.to_owned(),
            dialect,
        }
    }

    /// The executor adds the ClickHouse marker when it stores the body, so a body that is
    /// still in the request has the request's dialect unless it carries the marker already.
    pub(super) fn parse(&self) -> Result<Statement> {
        let (sql, marked) = executor::strip_view_dialect_prefix(&self.sql);
        let dialect = if marked {
            SqlDialect::ClickHouse
        } else {
            self.dialect
        };
        parse_as_applied(sql, dialect)
    }
}

#[derive(Clone)]
struct View {
    body: ViewBody,
    /// A live view runs its body for every reader. A snapshot runs it on REFRESH only.
    live: bool,
}

impl View {
    fn stored(db: &TrajectDb, name: &str) -> Result<Option<Self>> {
        Ok(db.migration_catalog_stored_view(name)?.map(|view| {
            let live = view.query_sql.strip_prefix(crate::engine::LIVE_VIEW_PREFIX);
            Self {
                body: ViewBody::new(live.unwrap_or(&view.query_sql), SqlDialect::Standard),
                live: live.is_some(),
            }
        }))
    }
}

#[derive(Default)]
pub(super) struct PendingCatalog {
    /// The current definition per name, `None` after a drop.
    views: HashMap<String, Option<View>>,
    /// Every definition of the request. A `down` statement runs after a failure at an unknown
    /// point, so it can meet any of them.
    seen: HashMap<String, Vec<View>>,
}

impl PendingCatalog {
    /// Record what `stmt` changes for the statements after it.
    pub(super) fn note(
        &mut self,
        db: &TrajectDb,
        stmt: &Statement,
        dialect: SqlDialect,
        down: bool,
    ) -> Result<()> {
        let (name, view) = match stmt {
            Statement::CreateView {
                name, query_sql, ..
            } => (name, Some((query_sql, true))),
            Statement::CreateMaterializedView { name, query_sql } => {
                (name, Some((query_sql, false)))
            }
            Statement::DropMaterializedView { name, .. } => (name, None),
            _ => return Ok(()),
        };
        let name = bare_name(name);
        let view = view.map(|(sql, live)| View {
            body: ViewBody::new(sql, dialect),
            live,
        });
        if let Some(view) = &view {
            self.seen.entry(name.clone()).or_default().push(view.clone());
        }
        let keeps_existing = matches!(
            stmt,
            Statement::CreateView { or_replace: false, if_not_exists: true, .. }
        ) && self.current(db, &name)?.is_some();
        if !down && !keeps_existing {
            self.views.insert(name, view);
        }
        Ok(())
    }

    fn current(&self, db: &TrajectDb, name: &str) -> Result<Option<View>> {
        match self.views.get(name) {
            Some(view) => Ok(view.clone()),
            None => View::stored(db, name),
        }
    }

    fn definitions(&self, db: &TrajectDb, name: &str, down: bool) -> Result<Vec<View>> {
        let mut views: Vec<View> = self.current(db, name)?.into_iter().collect();
        if down {
            views.extend(View::stored(db, name)?);
            views.extend(self.seen.get(name).into_iter().flatten().cloned());
        }
        Ok(views)
    }

    /// The bodies that run when a statement reads `name`. Snapshot views hold their rows.
    pub(super) fn live_bodies(
        &self,
        db: &TrajectDb,
        name: &str,
        down: bool,
    ) -> Result<Vec<ViewBody>> {
        let views = self.definitions(db, name, down)?;
        Ok(views.into_iter().filter(|v| v.live).map(|v| v.body).collect())
    }

    /// The bodies that `REFRESH MATERIALIZED VIEW name` can run.
    pub(super) fn refreshed_bodies(
        &self,
        db: &TrajectDb,
        name: &str,
        down: bool,
    ) -> Result<Vec<ViewBody>> {
        let views = self.definitions(db, &bare_name(name), down)?;
        Ok(views.into_iter().map(|v| v.body).collect())
    }
}
