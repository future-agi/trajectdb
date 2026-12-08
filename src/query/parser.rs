//! Recursive-descent parser for ANSI SQL + ATQL Agent, RL, Memory, Robotics & Admin Commands
//! with strict recursion-depth protection.

use crate::error::{DbError, Result};
use crate::query::ast::*;
use crate::query::lexer::{tokenize_query, Token};
use crate::storage::custom_tables::ColumnEncryption;
use crate::storage::relations::ColumnDef;

const MAX_PARSE_DEPTH: usize = 64;

pub fn parse_query(sql: &str) -> Result<Statement> {
    parse_query_inner(sql, true)
}

fn parse_query_inner(sql: &str, allow_view_ddl: bool) -> Result<Statement> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if allow_view_ddl {
        let upper = trimmed.to_ascii_uppercase();
        // Intercept `PREPARE <name> AS <sql_template>` preserving `$1`, `$2` placeholders verbatim!
        if upper.starts_with("PREPARE ")
            && let Some(as_pos) = upper.find(" AS ")
        {
            let header = trimmed[..as_pos].trim();
            let sql_template = trimmed[as_pos + 4..].trim().to_string();
            let parts: Vec<&str> = header.split_whitespace().collect();
            if parts.len() == 2
                && parts[0].eq_ignore_ascii_case("PREPARE")
                && !sql_template.is_empty()
            {
                let name = parts[1].trim_matches('\'').trim_matches('"').to_string();
                return Ok(Statement::PrepareStmt { name, sql_template });
            }
        }
        // Intercept legacy `CREATE MATERIALIZED VIEW <name> AS <query_sql>` before tokenizing to preserve
        // exact SQL text, EXCEPT when ClickHouse DDL clauses (`OR REPLACE`, `IF NOT EXISTS`, `TO`,
        // `ENGINE`, `ORDER BY`) or `*State` combinators are used (those route to `CreateClickHouseMv`).
        if upper.starts_with("CREATE ")
            && upper.contains("MATERIALIZED VIEW ")
            && let Some(as_pos) = upper.find(" AS ")
        {
            let header = trimmed[..as_pos].trim();
            let query_sql = trimmed[as_pos + 4..].trim().to_string();
            let parts: Vec<&str> = header.split_whitespace().collect();
            if parts.len() == 4
                && parts[0].eq_ignore_ascii_case("CREATE")
                && parts[1].eq_ignore_ascii_case("MATERIALIZED")
                && parts[2].eq_ignore_ascii_case("VIEW")
                && !query_sql.is_empty()
            {
                let name = parts[3].trim_matches('\'').trim_matches('"').to_string();
                // Validate the inner SQL parses cleanly (forbidding nested CREATE VIEW DDL!).
                let inner_stmt = parse_query_inner(&query_sql, false)?;
                if !matches!(&inner_stmt, Statement::Select(_) | Statement::SetOp { .. }) {
                    return Err(DbError::QueryParse(
                        "CREATE MATERIALIZED VIEW body must be a SELECT or UNION query".into(),
                    ));
                }
                let uses_state_combinator = matches!(&inner_stmt, Statement::Select(sel) if select_uses_mv_state_combinators(sel));
                if !uses_state_combinator {
                    return Ok(Statement::CreateMaterializedView { name, query_sql });
                }
            }
        }

        // Intercept standard & ClickHouse `CREATE [OR REPLACE] VIEW [IF NOT EXISTS] <name> [ON CLUSTER ...] AS <select>`
        // preserving exact raw SQL text after `AS` for live view evaluation!
        if let Some(view_res) = try_parse_create_view(trimmed) {
            return view_res;
        }
    } else if eat_header_kw(trimmed, "CREATE").is_some() {
        return Err(DbError::QueryParse(
            "nested CREATE DDL is not allowed inside a view body".into(),
        ));
    }

    let tokens = tokenize_query(sql)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
        expr_nodes: 0,
    };
    let stmt = p.parse_statement()?;
    if matches!(p.peek(), Token::Semicolon) {
        p.advance();
    }
    if !matches!(p.peek(), Token::Eof) {
        return Err(DbError::QueryParse(format!(
            "unexpected trailing token: {:?}",
            p.peek()
        )));
    }
    Ok(stmt)
}

/// Skip leading whitespace and SQL comments (`-- ...` and `/* ... */`) and return the remaining slice.
fn skip_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("--") {
            match rest.find('\n') {
                Some(idx) => s = &rest[idx + 1..],
                None => return "",
            }
        } else if let Some(rest) = s.strip_prefix("/*") {
            match rest.find("*/") {
                Some(idx) => s = &rest[idx + 2..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}

/// Consume a single SQL keyword/word (case-insensitive) if present at the start of `s` (after comments/ws).
fn eat_header_kw<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let s = skip_ws_and_comments(s);
    let prefix = s.get(..kw.len())?;
    if !prefix.eq_ignore_ascii_case(kw) {
        return None;
    }
    let after = &s[kw.len()..];
    if let Some(ch) = after.chars().next()
        && (ch.is_ascii_alphanumeric() || ch == '_')
    {
        return None;
    }
    Some(after)
}

/// Consume a possibly-quoted identifier or single-quoted string token from the header.
fn eat_header_ident(s: &str) -> Option<(String, &str)> {
    let s = skip_ws_and_comments(s);
    let first = s.chars().next()?;
    if first == '\'' || first == '"' || first == '`' {
        let quote = first;
        let mut chars = s[quote.len_utf8()..].char_indices();
        let mut val = String::new();
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' && quote != '`' {
                if let Some((_, esc)) = chars.next() {
                    val.push(esc);
                }
                continue;
            }
            if ch == quote {
                let rest = &s[quote.len_utf8() + idx + ch.len_utf8()..];
                if rest.starts_with(quote) {
                    val.push(quote);
                    let _ = chars.next();
                    continue;
                }
                return Some((val, rest));
            }
            val.push(ch);
        }
        return None;
    }
    let end = s
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '$'))
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    Some((s[..end].to_string(), &s[end..]))
}

/// Parse `CREATE [OR REPLACE] VIEW [IF NOT EXISTS] [db.]<name> [ON CLUSTER ...] [COMMENT '...'] AS <select>`.
fn try_parse_create_view(sql: &str) -> Option<Result<Statement>> {
    let mut rest = eat_header_kw(sql, "CREATE")?;
    let or_replace = if let Some(r1) = eat_header_kw(rest, "OR") {
        let r2 = eat_header_kw(r1, "REPLACE")?;
        rest = r2;
        true
    } else {
        false
    };
    // Must be plain `VIEW` (not `MATERIALIZED VIEW`).
    rest = eat_header_kw(rest, "VIEW")?;
    let if_not_exists = if let Some(r1) = eat_header_kw(rest, "IF") {
        let r2 = match eat_header_kw(r1, "NOT") {
            Some(r) => r,
            None => return Some(Err(DbError::QueryParse("expected NOT after IF in CREATE VIEW".into()))),
        };
        let r3 = match eat_header_kw(r2, "EXISTS") {
            Some(r) => r,
            None => return Some(Err(DbError::QueryParse("expected EXISTS after IF NOT in CREATE VIEW".into()))),
        };
        rest = r3;
        true
    } else {
        false
    };

    let (first_ident, after_first) = match eat_header_ident(rest) {
        Some(v) => v,
        None => return Some(Err(DbError::QueryParse("expected view name in CREATE VIEW".into()))),
    };
    let after_first_ws = skip_ws_and_comments(after_first);
    let (name, after_name) = if let Some(after_dot) = after_first_ws.strip_prefix('.') {
        match eat_header_ident(after_dot) {
            Some((tbl, r)) => (tbl, r),
            None => return Some(Err(DbError::QueryParse("expected view name after '.' in CREATE VIEW".into()))),
        }
    } else {
        (first_ident, after_first)
    };
    rest = after_name;

    // Optional ClickHouse `ON CLUSTER <name>` and `COMMENT '...'` before `AS`.
    loop {
        if let Some(r1) = eat_header_kw(rest, "ON")
            && let Some(r2) = eat_header_kw(r1, "CLUSTER")
        {
            match eat_header_ident(r2) {
                Some((_, r3)) => {
                    rest = r3;
                    continue;
                }
                None => {
                    return Some(Err(DbError::QueryParse(
                        "expected cluster name after ON CLUSTER in CREATE VIEW".into(),
                    )));
                }
            }
        }
        if let Some(r1) = eat_header_kw(rest, "COMMENT") {
            match eat_header_ident(r1) {
                Some((_, r2)) => {
                    rest = r2;
                    continue;
                }
                None => {
                    return Some(Err(DbError::QueryParse(
                        "expected comment string after COMMENT in CREATE VIEW".into(),
                    )));
                }
            }
        }
        break;
    }

    let after_as = match eat_header_kw(rest, "AS") {
        Some(r) => r,
        None => {
            return Some(Err(DbError::QueryParse(
                "expected AS <SELECT ...> in CREATE VIEW".into(),
            )));
        }
    };
    let query_sql = skip_ws_and_comments(after_as)
        .trim_end_matches(';')
        .trim()
        .to_string();
    if query_sql.is_empty() {
        return Some(Err(DbError::QueryParse(
            "empty SELECT body in CREATE VIEW".into(),
        )));
    }
    match parse_query_inner(&query_sql, false) {
        Ok(Statement::Select(_)) | Ok(Statement::SetOp { .. }) => Some(Ok(Statement::CreateView {
            name,
            or_replace,
            if_not_exists,
            query_sql,
        })),
        Ok(_) => Some(Err(DbError::QueryParse(
            "CREATE VIEW body must be a SELECT or UNION query".into(),
        ))),
        Err(e) => Some(Err(e)),
    }
}

const MAX_EXPR_NODES: usize = 2_048;

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
    expr_nodes: usize,
}

impl Parser {
    fn bump_expr_node(&mut self) -> Result<()> {
        self.expr_nodes += 1;
        if self.expr_nodes > MAX_EXPR_NODES {
            return Err(DbError::QueryParse(
                "query expression complexity limit exceeded (max 2048 AST nodes)".into(),
            ));
        }
        Ok(())
    }
    fn enter_depth(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(DbError::QueryParse("query nesting depth exceeded".into()));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens.get(self.pos + offset).unwrap_or(&Token::Eof)
    }

    fn advance(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn peek_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Token::Ident(s) if s.eq_ignore_ascii_case(kw))
    }

    fn peek_kw_at(&self, offset: usize, kw: &str) -> bool {
        matches!(self.peek_at(offset), Token::Ident(s) if s.eq_ignore_ascii_case(kw))
    }

    fn skip_optional_on_cluster(&mut self) -> Result<()> {
        if self.peek_kw("ON") && self.peek_kw_at(1, "CLUSTER") {
            self.advance();
            self.advance();
            let _ = self.expect_str_or_ident()?;
        }
        Ok(())
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.peek_kw(kw) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<()> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(DbError::QueryParse(format!(
                "expected keyword '{kw}', found {:?}",
                self.peek()
            )))
        }
    }

    fn expect_str_or_ident(&mut self) -> Result<String> {
        match self.advance() {
            Token::StringLit(s) | Token::Ident(s) => Ok(s),
            other => Err(DbError::QueryParse(format!(
                "expected string or identifier, found {other:?}"
            ))),
        }
    }

    fn expect_f64(&mut self) -> Result<f64> {
        match self.advance() {
            Token::FloatLit(f) => Ok(f),
            Token::IntLit(i) => Ok(i as f64),
            other => Err(DbError::QueryParse(format!("expected number, found {other:?}"))),
        }
    }

    fn expect_u64(&mut self, label: &str) -> Result<u64> {
        if matches!(self.peek(), Token::Minus) {
            return Err(DbError::InvalidArgument(format!(
                "{label} must be a non-negative integer"
            )));
        }
        match self.advance() {
            Token::IntLit(i) if i >= 0 => Ok(i as u64),
            Token::StringLit(s) => s.trim().parse::<u64>().map_err(|_| {
                DbError::QueryParse(format!("expected unsigned integer for {label}, found '{s}'"))
            }),
            other => Err(DbError::QueryParse(format!(
                "expected unsigned integer for {label}, found {other:?}"
            ))),
        }
    }

    fn expect_i64(&mut self, label: &str) -> Result<i64> {
        let neg = if matches!(self.peek(), Token::Minus) {
            self.advance();
            true
        } else {
            false
        };
        match self.advance() {
            Token::IntLit(i) => {
                if neg {
                    i.checked_neg().ok_or_else(|| {
                        DbError::InvalidArgument(format!("{label} integer overflow"))
                    })
                } else {
                    Ok(i)
                }
            }
            Token::StringLit(s) if !neg => s.trim().parse::<i64>().map_err(|_| {
                DbError::QueryParse(format!("expected integer for {label}, found '{s}'"))
            }),
            other => Err(DbError::QueryParse(format!(
                "expected integer for {label}, found {other:?}"
            ))),
        }
    }

    fn parse_optional_time_travel(
        &mut self,
    ) -> Result<Option<crate::storage::iceberg_catalog::IcebergReadTarget>> {
        if !(self.peek_kw("AS") && self.peek_kw_at(1, "OF")) {
            return Ok(None);
        }
        self.advance(); // AS
        self.advance(); // OF
        if self.eat_kw("SNAPSHOT") {
            let snap_id = self.expect_i64("AS OF SNAPSHOT")?;
            if snap_id <= 0 {
                return Err(DbError::InvalidArgument(format!(
                    "AS OF SNAPSHOT id must be > 0, got {snap_id}"
                )));
            }
            return Ok(Some(
                crate::storage::iceberg_catalog::IcebergReadTarget::SnapshotId(snap_id),
            ));
        }
        if self.eat_kw("VERSION") {
            let ref_name = self.expect_str_or_ident()?;
            crate::storage::iceberg_catalog::validate_iceberg_ref_name(&ref_name)?;
            return Ok(Some(
                crate::storage::iceberg_catalog::IcebergReadTarget::RefName(ref_name),
            ));
        }
        if self.eat_kw("TIMESTAMP") {
            let ts_ms = self.expect_i64("AS OF TIMESTAMP")?;
            return Ok(Some(
                crate::storage::iceberg_catalog::IcebergReadTarget::TimestampMs(ts_ms),
            ));
        }
        Err(DbError::QueryParse(
            "expected SNAPSHOT, VERSION, or TIMESTAMP after AS OF".into(),
        ))
    }

    fn expect_bounded_usize(&mut self, label: &str, min: usize, max: usize) -> Result<usize> {
        let neg = if matches!(self.peek(), Token::Minus) {
            self.advance();
            true
        } else {
            false
        };
        match self.advance() {
            Token::IntLit(i) => {
                if neg || i < (min as i64) || i > (max as i64) {
                    return Err(DbError::InvalidArgument(format!(
                        "{label} must be an integer in {min}..={max}"
                    )));
                }
                Ok(i as usize)
            }
            other => Err(DbError::QueryParse(format!(
                "expected integer for {label}, found {other:?}"
            ))),
        }
    }

    fn expect_finite_f64(&mut self, label: &str, allow_negative: bool) -> Result<f64> {
        let neg = if matches!(self.peek(), Token::Minus) {
            self.advance();
            true
        } else {
            false
        };
        let raw = match self.advance() {
            Token::FloatLit(f) => f,
            Token::IntLit(i) => i as f64,
            other => {
                return Err(DbError::QueryParse(format!(
                    "expected number for {label}, found {other:?}"
                )));
            }
        };
        let val = if neg { -raw } else { raw };
        if !val.is_finite() {
            return Err(DbError::InvalidArgument(format!("{label} must be finite")));
        }
        if !allow_negative && val < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "{label} must be >= 0.0, got {val}"
            )));
        }
        Ok(val)
    }

    fn expect_scalar_value_string(&mut self) -> Result<String> {
        if matches!(self.peek(), Token::Minus) {
            self.advance();
            return match self.advance() {
                Token::IntLit(i) => Ok(format!("-{i}")),
                Token::FloatLit(f) => Ok(format!("-{f}")),
                other => Err(DbError::QueryParse(format!(
                    "expected numeric literal after '-', found {other:?}"
                ))),
            };
        }
        match self.advance() {
            Token::StringLit(s) => Ok(s),
            Token::Ident(s) => {
                if s.eq_ignore_ascii_case("true") {
                    Ok("true".into())
                } else if s.eq_ignore_ascii_case("false") {
                    Ok("false".into())
                } else {
                    Ok(s)
                }
            }
            Token::IntLit(i) => Ok(i.to_string()),
            Token::FloatLit(f) => Ok(f.to_string()),
            other => Err(DbError::QueryParse(format!(
                "expected literal value, found {other:?}"
            ))),
        }
    }

    fn parse_single_order_by_item(&mut self) -> Result<OrderByItem> {
        let expr = self.parse_expr()?;
        let desc = if self.eat_kw("DESC") {
            true
        } else {
            let _ = self.eat_kw("ASC");
            false
        };
        let column = expr_display_name(&expr);
        Ok(OrderByItem {
            column,
            desc,
            expr: Some(expr),
        })
    }

    fn parse_statement(&mut self) -> Result<Statement> {
        self.enter_depth()?;
        let res = self.parse_statement_inner();
        self.leave_depth();
        res
    }

    fn parse_statement_inner(&mut self) -> Result<Statement> {
        if self.eat_kw("EXPLAIN") {
            if self.eat_kw("ESTIMATE") {
                let inner = self.parse_statement()?;
                return Ok(Statement::ExplainEstimate(Box::new(inner)));
            }
            let analyze = self.eat_kw("ANALYZE");
            if !analyze {
                // Accept optional ClickHouse EXPLAIN mode keywords (PLAN / PIPELINE / SYNTAX / AST)
                let _ = self.eat_kw("PLAN")
                    || self.eat_kw("PIPELINE")
                    || self.eat_kw("SYNTAX")
                    || self.eat_kw("AST");
            }
            let inner = self.parse_statement()?;
            return Ok(if analyze {
                Statement::ExplainAnalyze(Box::new(inner))
            } else {
                Statement::Explain(Box::new(inner))
            });
        }
        if self.eat_kw("WITH") {
            let ctes = self.parse_ctes()?;
            self.expect_kw("SELECT")?;
            let mut sel = self.parse_select()?;
            sel.ctes = ctes;
            return self.parse_optional_set_ops(Statement::Select(sel));
        }
        if self.eat_kw("SELECT") {
            let sel = self.parse_select()?;
            return self.parse_optional_set_ops(Statement::Select(sel));
        }
        if self.eat_kw("BEGIN") {
            let _ = self.eat_kw("TRANSACTION");
            return Ok(Statement::BeginTx);
        }
        if self.eat_kw("COMMIT") {
            let _ = self.eat_kw("TRANSACTION");
            return Ok(Statement::CommitTx);
        }
        if self.eat_kw("SAVEPOINT") {
            let name = self.expect_str_or_ident()?;
            return Ok(Statement::Savepoint { name });
        }
        if self.eat_kw("ROLLBACK") {
            if self.eat_kw("TO") {
                let _ = self.eat_kw("SAVEPOINT");
                let name = self.expect_str_or_ident()?;
                return Ok(Statement::RollbackToSavepoint { name });
            }
            let _ = self.eat_kw("TRANSACTION");
            return Ok(Statement::RollbackTx);
        }
        if self.eat_kw("CREATE") {
            return self.parse_create_stmt();
        }
        if self.eat_kw("ALTER") {
            return self.parse_alter_table_stmt();
        }
        if self.eat_kw("RENAME") {
            if !self.eat_kw("TABLE") && !self.eat_kw("TABLES") {
                return Err(DbError::QueryParse(
                    "expected TABLE after RENAME".into(),
                ));
            }
            let old_name = self.parse_qualified_table_ident()?;
            self.expect_kw("TO")?;
            let new_name = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            return Ok(Statement::RenameTable { old_name, new_name });
        }
        if self.eat_kw("TRUNCATE") {
            let _ = self.eat_kw("TABLE");
            let if_exists = self.parse_if_exists()?;
            let name = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            return Ok(Statement::TruncateTable { name, if_exists });
        }
        if self.eat_kw("SYSTEM") {
            return self.parse_system_stmt();
        }
        if self.eat_kw("OPTIMIZE") {
            self.expect_kw("TABLE")?;
            let table = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            if self.eat_kw("PARTITION") {
                let _ = self.parse_expr()?;
            }
            let mut final_modifier = false;
            let mut deduplicate = false;
            loop {
                if self.eat_kw("FINAL") {
                    final_modifier = true;
                } else if self.eat_kw("DEDUPLICATE") {
                    deduplicate = true;
                    if self.eat_kw("BY") {
                        let _ = self.parse_key_list()?;
                    }
                } else {
                    break;
                }
            }
            if self.eat_kw("SETTINGS") {
                self.parse_clickhouse_settings()?;
            }
            return Ok(Statement::OptimizeTable {
                table,
                final_modifier,
                deduplicate,
            });
        }
        if self.eat_kw("CHECK") {
            self.expect_kw("TABLE")?;
            let table = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            if self.eat_kw("SETTINGS") {
                self.parse_clickhouse_settings()?;
            }
            return Ok(Statement::CheckTable { table });
        }
        if self.eat_kw("USE") {
            let name = self.expect_str_or_ident()?;
            return Ok(Statement::UseDatabase { name });
        }
        if self.eat_kw("KILL") {
            self.expect_kw("QUERY")?;
            self.skip_optional_on_cluster()?;
            let query_id = if self.eat_kw("WHERE") {
                let _lhs = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::Eq) {
                    return Err(DbError::QueryParse(
                        "expected '=' in KILL QUERY WHERE query_id = '...'".into(),
                    ));
                }
                self.expect_str_or_ident()?
            } else {
                self.expect_str_or_ident()?
            };
            let sync = if self.eat_kw("SYNC") {
                true
            } else {
                let _ = self.eat_kw("ASYNC") || self.eat_kw("TEST");
                false
            };
            return Ok(Statement::KillQuery { query_id, sync });
        }
        if self.eat_kw("RELOAD") {
            if self.eat_kw("DICTIONARIES") {
                return Ok(Statement::SystemCmd(SystemCommand::ReloadDictionaries));
            }
            self.expect_kw("DICTIONARY")?;
            let name = self.parse_qualified_table_ident()?;
            return Ok(Statement::ReloadDictionary { name });
        }
        if self.eat_kw("INSERT") {
            self.expect_kw("INTO")?;
            let table = self.parse_qualified_table_ident()?;
            let mut columns = Vec::new();
            if matches!(self.peek(), Token::LParen) {
                self.advance();
                loop {
                    columns.push(self.expect_str_or_ident()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse("expected ')' after INSERT columns".into()));
                }
            }
            self.expect_kw("VALUES")?;
            let mut values = Vec::new();
            loop {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse("expected '(' in VALUES tuple".into()));
                }
                let mut tuple = Vec::new();
                loop {
                    tuple.push(self.parse_expr()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse("expected ')' closing VALUES tuple".into()));
                }
                values.push(tuple);
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            return Ok(Statement::InsertInto {
                table,
                columns,
                values,
            });
        }
        if self.eat_kw("UPDATE") {
            if self.peek_kw("TRAINING") && self.peek_kw_at(1, "PRIORITY") {
                self.advance(); // TRAINING
                self.advance(); // PRIORITY
                let sample_id = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::Eq) {
                    return Err(DbError::QueryParse(
                        "expected '=' in UPDATE TRAINING PRIORITY '<sample_id>' = <priority>"
                            .into(),
                    ));
                }
                let priority = self.expect_finite_f64("priority", false)?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::UpdateTrainingPriority {
                    sample_id,
                    priority,
                    tenant,
                });
            }
            let table = self.parse_qualified_table_ident()?;
            self.expect_kw("SET")?;
            let mut assignments = Vec::new();
            loop {
                let col = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::Eq) {
                    return Err(DbError::QueryParse("expected '=' in UPDATE SET".into()));
                }
                let val = self.parse_expr()?;
                assignments.push((col, val));
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            let where_clause = if self.eat_kw("WHERE") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            return Ok(Statement::UpdateTable {
                table,
                assignments,
                where_clause,
            });
        }
        if self.eat_kw("GRANT") {
            let mut can_write = false;
            if self.eat_kw("ALL") || self.eat_kw("WRITE") || self.eat_kw("INSERT") {
                can_write = true;
            } else {
                let _ = self.eat_kw("SELECT") || self.eat_kw("READ");
            }
            self.expect_kw("ON")?;
            let table = if matches!(self.peek(), Token::Star) {
                self.advance();
                "*".to_string()
            } else {
                self.expect_str_or_ident()?
            };
            self.expect_kw("TO")?;
            let role_name = self.expect_str_or_ident()?;
            return Ok(Statement::GrantRole {
                role_name,
                table,
                can_write,
            });
        }
        if self.eat_kw("SET") {
            if self.eat_kw("GEO") {
                self.expect_kw("RESIDENCY")?;
                self.expect_kw("POLICY")?;
                let tenant_id = self.expect_str_or_ident()?;
                self.expect_kw("REGION")?;
                let home_region = self.expect_str_or_ident()?;
                let mut replica_regions: Vec<String> = Vec::new();
                let mut strict_pinned = true;
                loop {
                    if self.eat_kw("REPLICAS") || self.eat_kw("REPLICA") {
                        strict_pinned = false;
                        let raw = self.expect_str_or_ident()?;
                        for part in raw.split(',') {
                            let p = part.trim();
                            if !p.is_empty() {
                                replica_regions.push(p.to_string());
                            }
                        }
                        while matches!(self.peek(), Token::Comma) {
                            self.advance();
                            let more = self.expect_str_or_ident()?;
                            for part in more.split(',') {
                                let p = part.trim();
                                if !p.is_empty() {
                                    replica_regions.push(p.to_string());
                                }
                            }
                        }
                    } else if self.eat_kw("ALLOWED") {
                        let raw = self.expect_str_or_ident()?;
                        for part in raw.split(',') {
                            let p = part.trim();
                            if !p.is_empty() {
                                replica_regions.push(p.to_string());
                            }
                        }
                    } else if self.eat_kw("MODE") {
                        let m = self.expect_str_or_ident()?.to_ascii_lowercase();
                        match m.as_str() {
                            "strict" | "strict_pinned" | "pinned" => strict_pinned = true,
                            "active_active" | "active_active_replicated" | "replicated" => {
                                strict_pinned = false;
                            }
                            other => {
                                return Err(DbError::QueryParse(format!(
                                    "unknown GEO RESIDENCY MODE '{other}' (expected STRICT or ACTIVE_ACTIVE)"
                                )));
                            }
                        }
                    } else {
                        break;
                    }
                }
                return Ok(Statement::SetGeoResidencyPolicy {
                    tenant_id,
                    home_region,
                    replica_regions,
                    strict_pinned,
                });
            }
            self.expect_kw("ROLE")?;
            let role_name = if self.eat_kw("NONE") {
                None
            } else {
                Some(self.expect_str_or_ident()?)
            };
            return Ok(Statement::SetRole { role_name });
        }
        if self.eat_kw("RESET") {
            self.expect_kw("ROLE")?;
            return Ok(Statement::SetRole { role_name: None });
        }
        if self.eat_kw("EXECUTE") {
            let name = self.expect_str_or_ident()?;
            let mut params = Vec::new();
            if matches!(self.peek(), Token::LParen) {
                self.advance();
                if !matches!(self.peek(), Token::RParen) {
                    loop {
                        let p = match self.advance() {
                            Token::StringLit(s) => s,
                            Token::IntLit(i) => i.to_string(),
                            Token::FloatLit(f) => f.to_string(),
                            Token::Ident(s) => s,
                            other => {
                                return Err(DbError::QueryParse(format!(
                                    "unexpected EXECUTE param {other:?}"
                                )))
                            }
                        };
                        params.push(p);
                        if matches!(self.peek(), Token::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse("expected ')' in EXECUTE".into()));
                }
            }
            return Ok(Statement::ExecutePrepared { name, params });
        }
        if self.eat_kw("DEALLOCATE") {
            let name = self.expect_str_or_ident()?;
            return Ok(Statement::DeallocatePrepared { name });
        }
        if self.eat_kw("COPY") {
            let table = self.expect_str_or_ident()?;
            let is_to = if self.eat_kw("TO") {
                true
            } else {
                self.expect_kw("FROM")?;
                false
            };
            let path = self.expect_str_or_ident()?;
            let mut format = "CSV".to_string();
            if matches!(self.peek(), Token::LParen) {
                self.advance();
                let _ = self.eat_kw("FORMAT");
                format = self.expect_str_or_ident()?;
                if matches!(self.peek(), Token::RParen) {
                    self.advance();
                }
            } else if self.eat_kw("FORMAT") {
                format = self.expect_str_or_ident()?;
            }
            return Ok(if is_to {
                Statement::CopyTo {
                    table,
                    path,
                    format,
                }
            } else {
                Statement::CopyFrom {
                    table,
                    path,
                    format,
                }
            });
        }
        if self.eat_kw("NOTIFY") {
            let channel = self.expect_str_or_ident()?;
            let payload = if matches!(self.peek(), Token::Comma) {
                self.advance();
                self.expect_str_or_ident()?
            } else if matches!(self.peek(), Token::StringLit(_)) {
                self.expect_str_or_ident()?
            } else {
                String::new()
            };
            return Ok(Statement::Notify { channel, payload });
        }
        if self.eat_kw("LISTEN") {
            let channel = self.expect_str_or_ident()?;
            let limit = if self.eat_kw("LIMIT") {
                match self.advance() {
                    Token::IntLit(i) if i > 0 => i.min(1000) as usize,
                    _ => 50,
                }
            } else {
                50
            };
            return Ok(Statement::Listen { channel, limit });
        }
        if self.eat_kw("SHOW") {
            if self.eat_kw("CREATE") {
                let kind = if self.eat_kw("DICTIONARY") {
                    ShowCreateKind::Dictionary
                } else if self.eat_kw("MATERIALIZED") {
                    self.expect_kw("VIEW")?;
                    ShowCreateKind::View
                } else if self.eat_kw("VIEW") {
                    ShowCreateKind::View
                } else {
                    let _ = self.eat_kw("TABLE");
                    ShowCreateKind::Table
                };
                let name = self.parse_qualified_table_ident()?;
                return Ok(Statement::ShowCreate { kind, name });
            }
            if self.eat_kw("DATABASES") {
                if self.eat_kw("LIKE") {
                    let _ = self.expect_str_or_ident()?;
                }
                return Ok(Statement::ShowDatabases);
            }
            if self.eat_kw("PROCESSES") || self.eat_kw("PROCESSLIST") {
                return Ok(Statement::ShowProcesses);
            }
            if self.eat_kw("LINEAGE") {
                return Ok(Statement::ShowLineage);
            }
            if self.eat_kw("TIMELINE") {
                let trace_id = self.expect_str_or_ident()?;
                return Ok(Statement::ShowTimeline { trace_id });
            }
            if self.eat_kw("TABLES") {
                if self.eat_kw("FROM") || self.eat_kw("IN") {
                    let _ = self.expect_str_or_ident()?;
                }
                if self.eat_kw("LIKE") {
                    let _ = self.expect_str_or_ident()?;
                }
                return Ok(Statement::ShowTables);
            }
            if self.eat_kw("VIEWS") {
                return Ok(Statement::ShowViews);
            }
            if self.eat_kw("DICTIONARIES") {
                return Ok(Statement::ShowDictionaries);
            }
            if self.eat_kw("TIERS") {
                return Ok(Statement::ShowTiers);
            }
            if self.eat_kw("QUERIES") {
                let limit = if self.eat_kw("LIMIT") {
                    match self.advance() {
                        Token::IntLit(i) if i > 0 => i.min(256) as usize,
                        _ => 25,
                    }
                } else {
                    25
                };
                return Ok(Statement::ShowQueries { limit });
            }
            if self.eat_kw("INDEXES") {
                return Ok(Statement::ShowIndexes);
            }
            if self.eat_kw("ROLES") {
                return Ok(Statement::ShowRoles);
            }
            if self.eat_kw("POLICIES") {
                return Ok(Statement::ShowPolicies);
            }
            if self.eat_kw("TRIGGERS") {
                return Ok(Statement::ShowTriggers);
            }
            if self.eat_kw("ENCRYPTION") {
                if self.eat_kw("KEYS") {
                    return Ok(Statement::ShowEncryptionKeys);
                }
                self.expect_kw("STATUS")?;
                return Ok(Statement::ShowEncryptionStatus);
            }
            if self.eat_kw("EXTERNAL") {
                self.expect_kw("TABLES")?;
                return Ok(Statement::ShowExternalTables);
            }
            if self.eat_kw("ROLLUP") {
                self.expect_kw("VIEWS")?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowRollupViews { tenant });
            }
            if self.eat_kw("STREAM") {
                self.expect_kw("SOURCES")?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowStreamSources { tenant });
            }
            if self.eat_kw("CDC") {
                self.expect_kw("SINKS")?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowCdcSinks { tenant });
            }
            if self.eat_kw("GEO") {
                self.expect_kw("RESIDENCY")?;
                self.expect_kw("POLICIES")?;
                return Ok(Statement::ShowGeoResidencyPolicies);
            }
            if self.eat_kw("REPLICATION") {
                self.expect_kw("STATUS")?;
                return Ok(Statement::ShowReplicationStatus);
            }
            if self.eat_kw("ATTESTATION") {
                self.expect_kw("PUBLIC")?;
                self.expect_kw("KEY")?;
                return Ok(Statement::ShowAttestationPublicKey);
            }
            if self.eat_kw("TRAINING") {
                self.expect_kw("STREAM")?;
                self.expect_kw("STATS")?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowTrainingStreamStats { tenant });
            }
            if self.eat_kw("BRANCHES") {
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowBranches { tenant });
            }
            if self.eat_kw("CONTINUOUS") {
                self.expect_kw("ALERTS")?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ShowContinuousAlerts { tenant });
            }
            if self.eat_kw("ALERT") {
                self.expect_kw("HISTORY")?;
                let mut limit = 100usize;
                let mut tenant = None;
                loop {
                    if self.eat_kw("LIMIT") {
                        limit = self.expect_bounded_usize("LIMIT", 1, 10_000)?;
                    } else if self.eat_kw("TENANT") {
                        tenant = Some(self.expect_str_or_ident()?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::ShowAlertHistory { limit, tenant });
            }
            self.expect_kw("TREE")?;
            let trace_id = self.expect_str_or_ident()?;
            return Ok(Statement::ShowTree { trace_id });
        }
        if self.eat_kw("DESCRIBE") || self.eat_kw("DESC") {
            let _ = self.eat_kw("TABLE");
            let table = self.parse_qualified_table_ident()?;
            return Ok(Statement::DescribeTable { table });
        }
        if self.eat_kw("REFRESH") {
            self.expect_kw("MATERIALIZED")?;
            self.expect_kw("VIEW")?;
            let name = self.parse_qualified_table_ident()?;
            return Ok(Statement::RefreshMaterializedView { name });
        }
        if self.eat_kw("DROP") {
            if self.eat_kw("EXTERNAL") {
                self.expect_kw("TABLE")?;
                let if_exists = self.parse_if_exists()?;
                let name = self.parse_qualified_table_ident()?;
                self.skip_optional_on_cluster()?;
                return Ok(Statement::DropExternalTable { name, if_exists });
            }
            if self.eat_kw("DATABASE") {
                let if_exists = self.parse_if_exists()?;
                let name = self.expect_str_or_ident()?;
                self.skip_optional_on_cluster()?;
                return Ok(Statement::DropDatabase { name, if_exists });
            }
            if self.eat_kw("TABLE") {
                let if_exists = self.parse_if_exists()?;
                let name = self.parse_qualified_table_ident()?;
                self.skip_optional_on_cluster()?;
                return Ok(Statement::DropTable { name, if_exists });
            }
            if self.eat_kw("DICTIONARY") {
                let if_exists = self.parse_if_exists()?;
                let name = self.parse_qualified_table_ident()?;
                self.skip_optional_on_cluster()?;
                return Ok(Statement::DropDictionary { name, if_exists });
            }
            if self.eat_kw("INDEX") {
                let index_name = self.expect_str_or_ident()?;
                return Ok(Statement::DropIndex { index_name });
            }
            if self.eat_kw("ROLE") {
                let role_name = self.expect_str_or_ident()?;
                return Ok(Statement::DropRole { role_name });
            }
            if self.eat_kw("POLICY") {
                let policy_name = self.expect_str_or_ident()?;
                return Ok(Statement::DropPolicy { policy_name });
            }
            if self.eat_kw("TRIGGER") {
                let trigger_name = self.expect_str_or_ident()?;
                return Ok(Statement::DropTrigger { trigger_name });
            }
            if self.eat_kw("ENCRYPTION") {
                self.expect_kw("KEY")?;
                let if_exists = self.parse_if_exists()?;
                let name = self.expect_str_or_ident()?;
                return Ok(Statement::ShredEncryptionKey { name, if_exists });
            }
            if self.eat_kw("BRANCH") {
                let if_exists = self.parse_if_exists()?;
                let name = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::DropBranch {
                    name,
                    if_exists,
                    tenant,
                });
            }
            if self.eat_kw("CONTINUOUS") {
                self.expect_kw("ALERT")?;
                let if_exists = self.parse_if_exists()?;
                let name = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::DropContinuousAlert {
                    name,
                    if_exists,
                    tenant,
                });
            }
            if self.eat_kw("ROLLUP") {
                self.expect_kw("VIEW")?;
                let if_exists = self.parse_if_exists()?;
                let name = self.parse_qualified_table_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::DropRollupView {
                    name,
                    if_exists,
                    tenant,
                });
            }
            if self.eat_kw("GEO") {
                self.expect_kw("RESIDENCY")?;
                self.expect_kw("POLICY")?;
                let if_exists = self.parse_if_exists()?;
                let tenant_id = self.expect_str_or_ident()?;
                return Ok(Statement::DropGeoResidencyPolicy {
                    tenant_id,
                    if_exists,
                });
            }
            let _ = self.eat_kw("MATERIALIZED");
            self.expect_kw("VIEW")?;
            let if_exists = self.parse_if_exists()?;
            let name = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            return Ok(Statement::DropMaterializedView { name, if_exists });
        }
        if self.eat_kw("ROTATE") {
            self.expect_kw("ENCRYPTION")?;
            self.expect_kw("KEY")?;
            let name = self.expect_str_or_ident()?;
            let secret = if self.eat_kw("FROM") {
                self.expect_kw("SECRET")?;
                Some(self.expect_str_or_ident()?)
            } else {
                None
            };
            return Ok(Statement::RotateEncryptionKey { name, secret });
        }
        if self.eat_kw("SHRED") {
            self.expect_kw("ENCRYPTION")?;
            self.expect_kw("KEY")?;
            let if_exists = self.parse_if_exists()?;
            let name = self.expect_str_or_ident()?;
            return Ok(Statement::ShredEncryptionKey { name, if_exists });
        }
        if self.eat_kw("ARCHIVE") {
            let _ = self.eat_kw("TO");
            self.expect_kw("TAPE")?;
            let tape_path = self.expect_str_or_ident()?;
            let mut before_ns = None;
            let mut offload = false;
            loop {
                if self.eat_kw("BEFORE") {
                    if let Token::IntLit(i) = self.advance()
                        && i >= 0 {
                            before_ns = Some(i as u64);
                        }
                } else if self.eat_kw("OFFLOAD") {
                    offload = true;
                } else {
                    break;
                }
            }
            return Ok(Statement::ArchiveToTape {
                tape_path,
                before_ns,
                offload,
            });
        }
        if self.eat_kw("RESTORE") {
            if self.eat_kw("PITR") {
                let source_dir = self.expect_str_or_ident()?;
                self.expect_kw("TO")?;
                let target_dir = self.expect_str_or_ident()?;
                self.expect_kw("LSN")?;
                let target_lsn = match self.advance() {
                    Token::IntLit(i) if i >= 0 => i as u64,
                    other => {
                        return Err(DbError::QueryParse(format!(
                            "expected integer LSN, found {other:?}"
                        )))
                    }
                };
                return Ok(Statement::RestorePitr {
                    source_dir,
                    target_dir,
                    target_lsn,
                });
            }
            let _ = self.eat_kw("FROM");
            self.expect_kw("TAPE")?;
            let tape_path = self.expect_str_or_ident()?;
            return Ok(Statement::RestoreFromTape { tape_path });
        }
        if self.eat_kw("APPLY") {
            self.expect_kw("RETENTION")?;
            return Ok(Statement::ApplyRetention);
        }
        if self.eat_kw("BACKUP") {
            let _ = self.eat_kw("TO");
            let dir = self.expect_str_or_ident()?;
            return Ok(Statement::BackupTo { dir });
        }
        if self.eat_kw("DELETE") {
            if self.eat_kw("FROM") {
                let table = self.parse_qualified_table_ident()?;
                let where_clause = if self.eat_kw("WHERE") {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                return Ok(Statement::DeleteFrom {
                    table,
                    where_clause,
                });
            }
            self.expect_kw("USER")?;
            let user_id = self.expect_str_or_ident()?;
            return Ok(Statement::DeleteUser { user_id });
        }
        if self.eat_kw("PURGE") {
            self.expect_kw("TRACE")?;
            let trace_id = self.expect_str_or_ident()?;
            return Ok(Statement::PurgeTrace { trace_id });
        }
        if self.eat_kw("VACUUM") {
            if self.eat_kw("TABLE") {
                let table = self.parse_qualified_table_ident()?;
                return Ok(Statement::VacuumTable { table });
            }
            if !matches!(self.peek(), Token::Eof | Token::Semicolon) {
                let table = self.parse_qualified_table_ident()?;
                return Ok(Statement::VacuumTable { table });
            }
            return Ok(Statement::Vacuum);
        }
        if self.eat_kw("ANALYZE") {
            if self.eat_kw("COHORT_RETENTION") {
                self.expect_kw("FROM")?;
                let (table, table_raw_name) = self.parse_table_ref_with_raw()?;
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after table name in ANALYZE COHORT_RETENTION".into(),
                    ));
                }
                let entity_expr = self.parse_expr()?;
                if !matches!(self.advance(), Token::Comma) {
                    return Err(DbError::QueryParse(
                        "expected ',' between entity_col and bucket_col in ANALYZE COHORT_RETENTION"
                            .into(),
                    ));
                }
                let bucket_expr = self.parse_expr()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing column list in ANALYZE COHORT_RETENTION".into(),
                    ));
                }
                let where_clause = if self.eat_kw("WHERE") {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                return Ok(Statement::AnalyzeCohortRetention {
                    table,
                    table_raw_name,
                    entity_expr,
                    bucket_expr,
                    where_clause,
                });
            }
            if self.eat_kw("DRIFT") {
                self.expect_kw("FROM")?;
                let (table, table_raw_name) = self.parse_table_ref_with_raw()?;
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after table name in ANALYZE DRIFT".into(),
                    ));
                }
                let val_expr = self.parse_expr()?;
                if !matches!(self.advance(), Token::Comma) {
                    return Err(DbError::QueryParse(
                        "expected ',' after value column in ANALYZE DRIFT".into(),
                    ));
                }
                let split_eq = self.parse_expr()?;
                let (split_expr, baseline_value) = match split_eq {
                    Expr::Binary {
                        left,
                        op: BinOp::Eq,
                        right,
                    } => (*left, extract_drift_literal_value(*right)?),
                    _ => {
                        return Err(DbError::QueryParse(
                            "expected `split_col = '<base>' VS '<curr>'` in ANALYZE DRIFT".into(),
                        ));
                    }
                };
                self.expect_kw("VS")?;
                let current_value = self.expect_scalar_value_string()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing arguments in ANALYZE DRIFT".into(),
                    ));
                }
                let mut bins = 20usize;
                let mut where_clause = None;
                loop {
                    if self.eat_kw("BINS") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        bins = self.expect_bounded_usize("BINS", 1, 4096)?;
                    } else if self.eat_kw("WHERE") {
                        if where_clause.is_some() {
                            return Err(DbError::QueryParse(
                                "duplicate WHERE clause in ANALYZE DRIFT".into(),
                            ));
                        }
                        where_clause = Some(self.parse_expr()?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::AnalyzeDrift {
                    table,
                    table_raw_name,
                    val_expr,
                    split_expr,
                    baseline_value,
                    current_value,
                    bins,
                    where_clause,
                });
            }
            if self.eat_kw("CORRELATION") {
                self.expect_kw("FROM")?;
                let (table, table_raw_name) = self.parse_table_ref_with_raw()?;
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after table name in ANALYZE CORRELATION".into(),
                    ));
                }
                let mut columns: Vec<(String, Expr)> = Vec::new();
                if matches!(self.peek(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "ANALYZE CORRELATION requires at least 2 columns".into(),
                    ));
                }
                loop {
                    let expr = self.parse_expr()?;
                    let name = expr_display_name(&expr);
                    columns.push((name, expr));
                    if columns.len() > 32 {
                        return Err(DbError::InvalidArgument(
                            "ANALYZE CORRELATION supports at most 32 columns".into(),
                        ));
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing column list in ANALYZE CORRELATION".into(),
                    ));
                }
                if columns.len() < 2 {
                    return Err(DbError::InvalidArgument(
                        "ANALYZE CORRELATION requires at least 2 columns".into(),
                    ));
                }
                let where_clause = if self.eat_kw("WHERE") {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                return Ok(Statement::AnalyzeCorrelation {
                    table,
                    table_raw_name,
                    columns,
                    where_clause,
                });
            }
            if self.eat_kw("KV_CACHE") {
                let where_clause = if self.eat_kw("WHERE") {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                let limit = if self.eat_kw("LIMIT") {
                    if let Token::IntLit(i) = self.advance() {
                        Some(i.clamp(1, 10_000) as usize)
                    } else {
                        None
                    }
                } else {
                    None
                };
                return Ok(Statement::AnalyzeKvCache {
                    where_clause,
                    limit,
                });
            }
            if self.eat_kw("CACHE") {
                let trace_id = self.expect_str_or_ident()?;
                return Ok(Statement::AnalyzeCache { trace_id });
            }
            if self.eat_kw("COMPACTION") {
                let trace_id = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::AnalyzeCompaction { trace_id, tenant });
            }
            if self.eat_kw("VOICE") {
                let target_id = self.expect_str_or_ident()?;
                return Ok(Statement::AnalyzeVoice { target_id });
            }
            let _ = self.eat_kw("TABLE");
            let table_name = self.parse_qualified_table_ident()?;
            return Ok(Statement::AnalyzeTable { table_name });
        }
        if self.eat_kw("DETECT") {
            if self.eat_kw("CHANGEPOINTS") {
                self.expect_kw("FROM")?;
                let (table, table_raw_name) = self.parse_table_ref_with_raw()?;
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after table name in DETECT CHANGEPOINTS".into(),
                    ));
                }
                let val_expr = self.parse_expr()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing column in DETECT CHANGEPOINTS".into(),
                    ));
                }
                let mut order_by: Option<OrderByItem> = None;
                let mut drift_k: f64 = 0.5;
                let mut threshold_h: f64 = 5.0;
                let mut mad_window: Option<usize> = None;
                let mut mad_z: Option<f64> = None;
                let mut where_clause: Option<Expr> = None;
                let mut limit: Option<usize> = None;
                loop {
                    if self.eat_kw("ORDER") {
                        self.expect_kw("BY")?;
                        order_by = Some(self.parse_single_order_by_item()?);
                    } else if self.eat_kw("DRIFT") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        drift_k = self.expect_finite_f64("DRIFT", false)?;
                    } else if self.eat_kw("THRESHOLD") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        let h = self.expect_finite_f64("THRESHOLD", false)?;
                        if h <= 0.0 {
                            return Err(DbError::InvalidArgument(
                                "THRESHOLD must be finite and > 0".into(),
                            ));
                        }
                        threshold_h = h;
                    } else if self.eat_kw("MAD_WINDOW") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        mad_window = Some(self.expect_bounded_usize("MAD_WINDOW", 1, 100_000)?);
                    } else if self.eat_kw("MAD_Z") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        let z = self.expect_finite_f64("MAD_Z", false)?;
                        if z <= 0.0 {
                            return Err(DbError::InvalidArgument(
                                "MAD_Z must be finite and > 0".into(),
                            ));
                        }
                        mad_z = Some(z);
                    } else if self.eat_kw("WHERE") {
                        if where_clause.is_some() {
                            return Err(DbError::QueryParse(
                                "duplicate WHERE clause in DETECT CHANGEPOINTS".into(),
                            ));
                        }
                        where_clause = Some(self.parse_expr()?);
                    } else if self.eat_kw("LIMIT") {
                        limit = Some(self.expect_bounded_usize("LIMIT", 1, 10_000)?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::DetectChangepoints {
                    table,
                    table_raw_name,
                    val_expr,
                    order_by,
                    drift_k,
                    threshold_h,
                    mad_window,
                    mad_z,
                    where_clause,
                    limit,
                });
            }
            self.expect_kw("AGENT_LOOPS")?;
            let where_clause = if self.eat_kw("WHERE") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            let limit = if self.eat_kw("LIMIT") {
                if let Token::IntLit(i) = self.advance() {
                    i.clamp(1, 10_000) as usize
                } else {
                    100
                }
            } else {
                100
            };
            return Ok(Statement::DetectAgentLoops {
                where_clause,
                limit,
            });
        }
        if self.eat_kw("SCAN") {
            if self.eat_kw("MERKLE_PII") {
                let mut tenant: Option<String> = None;
                let mut limit: Option<usize> = None;
                loop {
                    if self.eat_kw("TENANT") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        let t = self.expect_str_or_ident()?;
                        let trimmed = t.trim().to_string();
                        if trimmed.is_empty() || trimmed.len() > 256 {
                            return Err(DbError::InvalidArgument(
                                "TENANT must be 1..=256 bytes".into(),
                            ));
                        }
                        tenant = Some(trimmed);
                    } else if self.eat_kw("LIMIT") {
                        limit = Some(self.expect_bounded_usize("LIMIT", 1, 10_000)?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::ScanMerklePii { tenant, limit });
            }
            if self.eat_kw("MERKLE_PATTERNS") {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' starting pattern list in SCAN MERKLE_PATTERNS".into(),
                    ));
                }
                let mut patterns: Vec<String> = Vec::new();
                if matches!(self.peek(), Token::RParen) {
                    return Err(DbError::InvalidArgument(
                        "SCAN MERKLE_PATTERNS requires between 1 and 64 patterns".into(),
                    ));
                }
                loop {
                    let pat = self.expect_str_or_ident()?;
                    if pat.is_empty() || pat.len() > 4096 {
                        return Err(DbError::InvalidArgument(
                            "each SCAN MERKLE_PATTERNS pattern must be 1..=4096 bytes".into(),
                        ));
                    }
                    patterns.push(pat);
                    if patterns.len() > 64 {
                        return Err(DbError::InvalidArgument(
                            "SCAN MERKLE_PATTERNS supports at most 64 patterns".into(),
                        ));
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing pattern list in SCAN MERKLE_PATTERNS".into(),
                    ));
                }
                let mut case_insensitive = false;
                let mut tenant: Option<String> = None;
                let mut limit: Option<usize> = None;
                loop {
                    if self.eat_kw("CASE_INSENSITIVE") {
                        case_insensitive = true;
                    } else if self.eat_kw("TENANT") {
                        let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                        let t = self.expect_str_or_ident()?;
                        let trimmed = t.trim().to_string();
                        if trimmed.is_empty() || trimmed.len() > 256 {
                            return Err(DbError::InvalidArgument(
                                "TENANT must be 1..=256 bytes".into(),
                            ));
                        }
                        tenant = Some(trimmed);
                    } else if self.eat_kw("LIMIT") {
                        limit = Some(self.expect_bounded_usize("LIMIT", 1, 10_000)?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::ScanMerklePatterns {
                    patterns,
                    case_insensitive,
                    tenant,
                    limit,
                });
            }
            return Err(DbError::QueryParse(
                "expected MERKLE_PII or MERKLE_PATTERNS after SCAN".into(),
            ));
        }
        if self.eat_kw("SEARCH") {
            self.expect_kw("MERKLE_BM25")?;
            let query = self.expect_str_or_ident()?;
            if query.trim().is_empty() || query.len() > 65_536 {
                return Err(DbError::InvalidArgument(
                    "SEARCH MERKLE_BM25 query must be non-empty and <= 65536 bytes".into(),
                ));
            }
            let mut tenant: Option<String> = None;
            let mut limit = 20usize;
            loop {
                if self.eat_kw("TENANT") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let t = self.expect_str_or_ident()?;
                    let trimmed = t.trim().to_string();
                    if trimmed.is_empty() || trimmed.len() > 256 {
                        return Err(DbError::InvalidArgument(
                            "TENANT must be 1..=256 bytes".into(),
                        ));
                    }
                    tenant = Some(trimmed);
                } else if self.eat_kw("LIMIT") {
                    limit = self.expect_bounded_usize("LIMIT", 1, 10_000)?;
                } else {
                    break;
                }
            }
            return Ok(Statement::SearchMerkleBm25 {
                query,
                tenant,
                limit,
            });
        }
        if self.eat_kw("DISCOVER") {
            self.expect_kw("CAUSAL_FORKS")?;
            let mut min_support: u64 = 5;
            let mut min_lift: f64 = 0.0;
            let mut min_chi2: f64 = 0.0;
            let mut tenant: Option<String> = None;
            let mut limit: usize = 20;
            loop {
                if self.eat_kw("MIN_SUPPORT") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    min_support =
                        self.expect_bounded_usize("MIN_SUPPORT", 1, 10_000_000)? as u64;
                } else if self.eat_kw("MIN_LIFT") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    min_lift = self.expect_finite_f64("MIN_LIFT", true)?;
                } else if self.eat_kw("MIN_CHI2") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    min_chi2 = self.expect_finite_f64("MIN_CHI2", false)?;
                } else if self.eat_kw("TENANT") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let t = self.expect_str_or_ident()?;
                    let trimmed = t.trim().to_string();
                    if trimmed.is_empty() || trimmed.len() > 256 {
                        return Err(DbError::InvalidArgument(
                            "TENANT must be 1..=256 bytes".into(),
                        ));
                    }
                    tenant = Some(trimmed);
                } else if self.eat_kw("LIMIT") {
                    limit = self.expect_bounded_usize("LIMIT", 1, 10_000)?;
                } else {
                    break;
                }
            }
            return Ok(Statement::DiscoverCausalForks {
                min_support,
                min_lift,
                min_chi2,
                tenant,
                limit,
            });
        }
        if self.eat_kw("SIMULATE") {
            self.expect_kw("KV_ROUTING")?;
            let mut replicas: usize = 8;
            let mut input_usd_per_1m: f64 = 3.0;
            let mut cached_input_usd_per_1m: f64 = 0.30;
            let mut strip_dynamic_root_prefix = true;
            let mut max_context_turns: Option<u32> = None;
            let mut tenant: Option<String> = None;
            loop {
                if self.eat_kw("REPLICAS") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    replicas = self.expect_bounded_usize("REPLICAS", 1, 1024)?;
                } else if self.eat_kw("INPUT_USD") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    input_usd_per_1m = self.expect_finite_f64("INPUT_USD", false)?;
                } else if self.eat_kw("CACHED_USD") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    cached_input_usd_per_1m = self.expect_finite_f64("CACHED_USD", false)?;
                } else if self.eat_kw("MAX_TURNS") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    max_context_turns =
                        Some(self.expect_bounded_usize("MAX_TURNS", 1, 250_000)? as u32);
                } else if self.eat_kw("NO_STRIP_DYNAMIC") {
                    strip_dynamic_root_prefix = false;
                } else if self.eat_kw("TENANT") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let t = self.expect_str_or_ident()?;
                    let trimmed = t.trim().to_string();
                    if trimmed.is_empty() || trimmed.len() > 256 {
                        return Err(DbError::InvalidArgument(
                            "TENANT must be 1..=256 bytes".into(),
                        ));
                    }
                    tenant = Some(trimmed);
                } else {
                    break;
                }
            }
            return Ok(Statement::SimulateKvRouting {
                replicas,
                input_usd_per_1m,
                cached_input_usd_per_1m,
                strip_dynamic_root_prefix,
                max_context_turns,
                tenant,
            });
        }
        if self.eat_kw("SYNC") {
            let _ = self.eat_kw("MULTIMODAL");
            let trace_id = self.expect_str_or_ident()?;
            let mut start_ms = None;
            let mut end_ms = None;
            if self.eat_kw("FROM")
                && let Token::IntLit(v) = self.advance()
                && v >= 0
            {
                start_ms = Some(v as u64);
            }
            if self.eat_kw("TO")
                && let Token::IntLit(v) = self.advance()
                && v >= 0
            {
                end_ms = Some(v as u64);
            }
            return Ok(Statement::SyncMultimodal {
                trace_id,
                start_ms,
                end_ms,
            });
        }
        if self.eat_kw("MINE") {
            if self.eat_kw("DPO") {
                let _ = self.eat_kw("PAIRS");
                let min_margin = if self.eat_kw("MIN_MARGIN") {
                    self.expect_f64()?
                } else {
                    0.2
                };
                return Ok(Statement::MineDpo { min_margin });
            }
            if self.eat_kw("GRPO") {
                let _ = self.eat_kw("GROUPS");
                let min_std = if self.eat_kw("MIN_STD") {
                    self.expect_f64()?
                } else {
                    0.01
                };
                return Ok(Statement::MineGrpo { min_std });
            }
            if self.eat_kw("SCENARIOS") || self.eat_kw("SCENARIO") {
                let mut ttc_below = None;
                let mut disengagement = false;
                let mut hard_brake_g = None;
                let mut pre_ms = 5_000u64;
                let mut post_ms = 5_000u64;
                let mut limit = None;
                let mut tenant = None;
                loop {
                    if self.eat_kw("TTC_BELOW") {
                        ttc_below = Some(self.expect_finite_f64("TTC_BELOW", false)?);
                    } else if self.eat_kw("DISENGAGEMENT") {
                        disengagement = true;
                    } else if self.eat_kw("HARD_BRAKE_G") {
                        hard_brake_g = Some(self.expect_finite_f64("HARD_BRAKE_G", false)?);
                    } else if self.eat_kw("PRE_MS") {
                        pre_ms = self.expect_bounded_usize("PRE_MS", 0, 3_600_000)? as u64;
                    } else if self.eat_kw("POST_MS") {
                        post_ms = self.expect_bounded_usize("POST_MS", 0, 3_600_000)? as u64;
                    } else if self.eat_kw("LIMIT") {
                        limit = Some(self.expect_bounded_usize("LIMIT", 1, 10_000)?);
                    } else if self.eat_kw("TENANT") {
                        tenant = Some(self.expect_str_or_ident()?);
                    } else {
                        break;
                    }
                }
                return Ok(Statement::MineScenarios {
                    ttc_below,
                    disengagement,
                    hard_brake_g,
                    pre_ms,
                    post_ms,
                    limit,
                    tenant,
                });
            }
            return Err(DbError::QueryParse(
                "expected DPO, GRPO, or SCENARIOS after MINE".into(),
            ));
        }
        if self.eat_kw("REHYDRATE") {
            self.expect_kw("TRAJECTORY")?;
            let trace_id = self.expect_str_or_ident()?;
            let mut mode = crate::query::compaction::RehydrateMode::FullLossless;
            let mut tenant = None;
            loop {
                if self.eat_kw("EXACT_LLM") || self.eat_kw("EXACT_LLM_VIEW") {
                    mode = crate::query::compaction::RehydrateMode::ExactLlmView;
                } else if self.eat_kw("FULL_LOSSLESS") {
                    mode = crate::query::compaction::RehydrateMode::FullLossless;
                } else if self.eat_kw("AT") {
                    let _ = self.eat_kw("TURN");
                    let n = self.expect_bounded_usize("AT TURN", 0, 1_000_000)?;
                    mode = crate::query::compaction::RehydrateMode::AtTurn(n);
                } else if self.eat_kw("TENANT") {
                    tenant = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::RehydrateTrajectory {
                trace_id,
                mode,
                tenant,
            });
        }
        if self.eat_kw("SLICE") {
            self.expect_kw("VIDEO")?;
            let target = self.expect_str_or_ident()?;
            self.expect_kw("FROM")?;
            let start_ns = self.expect_u64("SLICE VIDEO FROM start_ns")?;
            self.expect_kw("TO")?;
            let end_ns = self.expect_u64("SLICE VIDEO TO end_ns")?;
            let mut format = "MP4".to_string();
            let mut tenant = None;
            loop {
                if self.eat_kw("FORMAT") {
                    format = self.expect_str_or_ident()?;
                } else if self.eat_kw("TENANT") {
                    tenant = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::SliceVideo {
                target,
                start_ns,
                end_ns,
                format,
                tenant,
            });
        }
        if self.eat_kw("PROVE") {
            if self.eat_kw("TRACE") {
                let trace_id = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::ProveTrace { trace_id, tenant });
            }
            if self.eat_kw("ERASURE") {
                let key_name = self.expect_str_or_ident()?;
                return Ok(Statement::ProveErasure { key_name });
            }
            return Err(DbError::QueryParse(
                "expected TRACE or ERASURE after PROVE".into(),
            ));
        }
        if self.eat_kw("MERGE") {
            self.expect_kw("BRANCH")?;
            let source = self.expect_str_or_ident()?;
            self.expect_kw("INTO")?;
            let target = self.expect_str_or_ident()?;
            let mut policy = crate::storage::branching::MergeConflictPolicy::FailOnConflict;
            let mut tenant = None;
            loop {
                if self.eat_kw("WITH") {
                    let _ = self.eat_kw("CONFLICT");
                    let pol_raw = self.expect_str_or_ident()?;
                    policy = match pol_raw.trim().to_ascii_uppercase().as_str() {
                        "FAIL" | "FAIL_ON_CONFLICT" | "ABORT" => {
                            crate::storage::branching::MergeConflictPolicy::FailOnConflict
                        }
                        "SOURCE_WINS" | "SOURCE" => {
                            crate::storage::branching::MergeConflictPolicy::SourceWins
                        }
                        "TARGET_WINS" | "TARGET" => {
                            crate::storage::branching::MergeConflictPolicy::TargetWins
                        }
                        other => {
                            return Err(DbError::QueryParse(format!(
                                "invalid MERGE BRANCH conflict policy '{other}' (expected FAIL, SOURCE_WINS, or TARGET_WINS)"
                            )))
                        }
                    };
                } else if self.eat_kw("CONFLICT") {
                    let pol_raw = self.expect_str_or_ident()?;
                    policy = match pol_raw.trim().to_ascii_uppercase().as_str() {
                        "FAIL" | "FAIL_ON_CONFLICT" | "ABORT" => {
                            crate::storage::branching::MergeConflictPolicy::FailOnConflict
                        }
                        "SOURCE_WINS" | "SOURCE" => {
                            crate::storage::branching::MergeConflictPolicy::SourceWins
                        }
                        "TARGET_WINS" | "TARGET" => {
                            crate::storage::branching::MergeConflictPolicy::TargetWins
                        }
                        other => {
                            return Err(DbError::QueryParse(format!(
                                "invalid MERGE BRANCH conflict policy '{other}' (expected FAIL, SOURCE_WINS, or TARGET_WINS)"
                            )))
                        }
                    };
                } else if self.eat_kw("TENANT") {
                    tenant = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::MergeBranch {
                source,
                target,
                policy,
                tenant,
            });
        }
        if self.eat_kw("RECALL") {
            let _ = self.eat_kw("MEMORY");
            let query = self.expect_str_or_ident()?;
            let mut user_id = None;
            let mut as_of_ns = None;
            let mut limit = 10usize;
            loop {
                if self.eat_kw("USER") {
                    user_id = Some(self.expect_str_or_ident()?);
                } else if self.eat_kw("AS") {
                    let _ = self.eat_kw("OF");
                    if let Token::IntLit(ts) = self.advance()
                        && ts >= 0 {
                            as_of_ns = Some(ts as u64);
                        }
                } else if self.eat_kw("LIMIT") {
                    if let Token::IntLit(i) = self.advance() {
                        limit = i.clamp(1, 1000) as usize;
                    }
                } else {
                    break;
                }
            }
            return Ok(Statement::RecallMemory {
                query,
                user_id,
                as_of_ns,
                limit,
            });
        }
        if self.eat_kw("EXPORT") {
            self.expect_kw("LEROBOT")?;
            let episode_id = self.expect_str_or_ident()?;
            return Ok(Statement::ExportLeRobot { episode_id });
        }
        if self.eat_kw("VERIFY") {
            if self.eat_kw("COMPLIANCE") {
                return Ok(Statement::VerifyCompliance);
            }
            if self.eat_kw("PROOF") {
                let proof_json = self.expect_str_or_ident()?;
                return Ok(Statement::VerifyProof { proof_json });
            }
            let _ = self.eat_kw("INTEGRITY");
            return Ok(Statement::VerifyIntegrity);
        }
        if self.eat_kw("DIFF") {
            if self.eat_kw("EXPERIMENTS") || self.eat_kw("EXPERIMENT") {
                let exp_a = self.expect_str_or_ident()?;
                self.expect_kw("VS")?;
                let exp_b = self.expect_str_or_ident()?;
                let metric = if self.eat_kw("METRIC") {
                    self.expect_str_or_ident()?
                } else {
                    "correctness".to_string()
                };
                return Ok(Statement::DiffExperiments {
                    exp_a,
                    exp_b,
                    metric,
                });
            }
            if self.eat_kw("TRAJECTORIES") || self.eat_kw("TRAJECTORY") {
                if self.eat_kw("FAILURE_CLUSTER") || self.eat_kw("FAILURE_CLUSTERS") {
                    let where_clause = if self.eat_kw("WHERE") {
                        Some(self.parse_expr()?)
                    } else {
                        None
                    };
                    let limit = if self.eat_kw("LIMIT") {
                        if let Token::IntLit(i) = self.advance() {
                            i.clamp(1, 1000) as usize
                        } else {
                            20
                        }
                    } else {
                        20
                    };
                    return Ok(Statement::DiffTrajectoryFailureCluster {
                        where_clause,
                        limit,
                    });
                }
                let trace_a = self.expect_str_or_ident()?;
                if !self.eat_kw("VS") && !self.eat_kw("AND") {
                    return Err(DbError::QueryParse(
                        "expected VS or AND between trace IDs in DIFF TRAJECTORY".into(),
                    ));
                }
                let trace_b = self.expect_str_or_ident()?;
                return Ok(Statement::DiffTrajectories { trace_a, trace_b });
            }
            if self.eat_kw("BRANCH") || self.eat_kw("BRANCHES") {
                let base = self.expect_str_or_ident()?;
                let _ = self.eat_kw("VS") || self.eat_kw("AND") || self.eat_kw("TO");
                let target = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::DiffBranch {
                    base,
                    target,
                    tenant,
                });
            }
            return Err(DbError::QueryParse(
                "expected EXPERIMENTS, TRAJECTORIES, or BRANCH after DIFF".into(),
            ));
        }
        if self.eat_kw("PROMOTE") {
            let _ = self.eat_kw("TO");
            self.expect_kw("DATASET")?;
            let dataset_name = self.expect_str_or_ident()?;
            let _ = self.eat_kw("FROM");
            let _ = self.eat_kw("TRACES");
            let where_clause = if self.eat_kw("WHERE") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            return Ok(Statement::PromoteDataset {
                dataset_name,
                where_clause,
            });
        }
        if self.eat_kw("REPLAY") {
            let trace_id = self.expect_str_or_ident()?;
            let _ = self.eat_kw("FROM");
            let _ = self.eat_kw("STEP");
            let from_step = match self.advance() {
                Token::IntLit(i) if i >= 0 && i <= u32::MAX as i64 => i as u32,
                other => {
                    return Err(DbError::QueryParse(format!(
                        "expected valid step integer, found {other:?}"
                    )))
                }
            };
            return Ok(Statement::Replay {
                trace_id,
                from_step,
            });
        }
        if self.eat_kw("CLUSTER") {
            let entity = if self.eat_kw("FAILURES") {
                "failures".to_string()
            } else if self.eat_kw("SPANS") {
                "spans".to_string()
            } else if self.eat_kw("TRACES") {
                "traces".to_string()
            } else if self.eat_kw("USERS") {
                "users".to_string()
            } else if self.eat_kw("SESSIONS") || self.eat_kw("CONVERSATIONS") {
                "sessions".to_string()
            } else {
                return Err(DbError::QueryParse(
                    "expected FAILURES, SPANS, TRACES, USERS, or SESSIONS after CLUSTER".into(),
                ));
            };
            let mut k = 4usize;
            let mut experiment = None;
            let mut where_clause = None;
            loop {
                if self.eat_kw("K") {
                    if matches!(self.peek(), Token::Eq) {
                        self.advance();
                    }
                    if let Token::IntLit(i) = self.advance() {
                        k = i.clamp(1, 100) as usize;
                    }
                } else if self.eat_kw("EXPERIMENT") {
                    if matches!(self.peek(), Token::Eq) {
                        self.advance();
                    }
                    experiment = Some(self.expect_str_or_ident()?);
                } else if self.eat_kw("WHERE") {
                    where_clause = Some(self.parse_expr()?);
                    break;
                } else {
                    break;
                }
            }
            return Ok(Statement::ClusterFailures {
                k,
                experiment,
                entity,
                where_clause,
            });
        }
        if self.eat_kw("HYBRID") {
            self.expect_kw("SEARCH")?;
            let query = self.expect_str_or_ident()?;
            let limit = if self.eat_kw("LIMIT") {
                match self.advance() {
                    Token::IntLit(i) if i > 0 => i.min(1000) as usize,
                    _ => 10,
                }
            } else {
                10
            };
            return Ok(Statement::HybridSearch { query, limit });
        }
        if self.eat_kw("STATS") {
            return Ok(Statement::Stats);
        }
        if self.eat_kw("FLUSH") {
            return Ok(Statement::Flush);
        }
        if self.eat_kw("COMPACT") {
            return Ok(Statement::Compact);
        }

        Err(DbError::QueryParse(format!(
            "unrecognized statement starting with {:?}",
            self.peek()
        )))
    }

    fn parse_select(&mut self) -> Result<SelectStmt> {
        let distinct = self.eat_kw("DISTINCT");
        let mut projections = Vec::new();
        loop {
            if matches!(self.peek(), Token::Star) {
                self.advance();
                if self.eat_kw("EXCEPT") {
                    let excluded = self.parse_except_col_list()?;
                    let mut args = Vec::with_capacity(1 + excluded.len());
                    args.push(Expr::Column("*".into()));
                    for c in excluded {
                        args.push(Expr::Literal(Literal::Str(c)));
                    }
                    projections.push(SelectItem::Expr {
                        expr: Expr::Function {
                            name: "__WILDCARD_EXCEPT__".into(),
                            args,
                        },
                        alias: None,
                    });
                } else {
                    projections.push(SelectItem::Wildcard);
                }
            } else if let Token::Ident(tbl) = self.peek().clone()
                && matches!(self.peek_at(1), Token::Dot)
                && matches!(self.peek_at(2), Token::Star)
            {
                self.advance(); // tbl
                self.advance(); // .
                self.advance(); // *
                let qualified_star = format!("{tbl}.*");
                if self.eat_kw("EXCEPT") {
                    let excluded = self.parse_except_col_list()?;
                    let mut args = Vec::with_capacity(1 + excluded.len());
                    args.push(Expr::Column(qualified_star));
                    for c in excluded {
                        args.push(Expr::Literal(Literal::Str(c)));
                    }
                    projections.push(SelectItem::Expr {
                        expr: Expr::Function {
                            name: "__WILDCARD_EXCEPT__".into(),
                            args,
                        },
                        alias: None,
                    });
                } else {
                    projections.push(SelectItem::Expr {
                        expr: Expr::Column(qualified_star),
                        alias: None,
                    });
                }
            } else {
                if let Token::Ident(s) = self.peek()
                    && matches!(
                        s.to_ascii_uppercase().as_str(),
                        "FROM"
                            | "PREWHERE"
                            | "WHERE"
                            | "GROUP"
                            | "HAVING"
                            | "ORDER"
                            | "LIMIT"
                            | "OFFSET"
                            | "SETTINGS"
                            | "UNION"
                            | "INTERSECT"
                            | "EXCEPT"
                    )
                {
                    return Err(DbError::QueryParse(format!(
                        "expected expression in SELECT projection list, found keyword '{s}'"
                    )));
                }
                let expr = self.parse_expr()?;
                let alias = if self.eat_kw("AS") {
                    Some(self.expect_str_or_ident()?)
                } else if let Token::Ident(s) = self.peek() {
                    if !is_clause_keyword(s) {
                        Some(self.expect_str_or_ident()?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                projections.push(SelectItem::Expr { expr, alias });
            }
            if matches!(self.peek(), Token::Comma) {
                self.advance();
            } else {
                break;
            }
        }

        let (from, from_raw_name, final_modifier, from_alias, time_travel) = if self.eat_kw("FROM") {
            let (tbl, raw) = self.parse_table_ref_with_raw()?;
            let mut is_final = self.eat_kw("FINAL");
            let mut time_travel = self.parse_optional_time_travel()?;
            let alias = self.parse_optional_alias()?;
            if time_travel.is_none() {
                time_travel = self.parse_optional_time_travel()?;
            }
            if self.eat_kw("FINAL") {
                is_final = true;
            }
            (tbl, raw, is_final, alias, time_travel)
        } else {
            (
                TableRef::MaterializedView("__dual__".into()),
                None,
                false,
                None,
                None,
            )
        };

        let sample = if self.eat_kw("SAMPLE") {
            Some(self.expect_f64()?)
        } else {
            None
        };

        let mut joins = Vec::new();
        let mut array_joins = Vec::new();
        loop {
            if self.peek_kw("LEFT") && self.peek_kw_at(1, "ARRAY") && self.peek_kw_at(2, "JOIN") {
                self.advance();
                self.advance();
                self.advance();
                loop {
                    let expr = self.parse_expr()?;
                    let alias = self.parse_optional_alias()?;
                    array_joins.push(ArrayJoinClause {
                        expr,
                        alias,
                        left: true,
                    });
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                continue;
            }
            if self.peek_kw("INNER") && self.peek_kw_at(1, "ARRAY") && self.peek_kw_at(2, "JOIN") {
                self.advance();
                self.advance();
                self.advance();
                loop {
                    let expr = self.parse_expr()?;
                    let alias = self.parse_optional_alias()?;
                    array_joins.push(ArrayJoinClause {
                        expr,
                        alias,
                        left: false,
                    });
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                continue;
            }
            if self.peek_kw("ARRAY") && self.peek_kw_at(1, "JOIN") {
                self.advance();
                self.advance();
                loop {
                    let expr = self.parse_expr()?;
                    let alias = self.parse_optional_alias()?;
                    array_joins.push(ArrayJoinClause {
                        expr,
                        alias,
                        left: false,
                    });
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                continue;
            }
            let saved_join_pos = self.pos;
            let _ = self.eat_kw("GLOBAL");
            #[derive(Clone, Copy, PartialEq, Eq)]
            enum JoinStrictness {
                Any,
                All,
                Semi,
                Anti,
                Asof,
            }
            let eat_strictness = |p: &mut Self| -> Option<JoinStrictness> {
                if p.eat_kw("ANY") {
                    Some(JoinStrictness::Any)
                } else if p.eat_kw("ALL") {
                    Some(JoinStrictness::All)
                } else if p.eat_kw("SEMI") {
                    Some(JoinStrictness::Semi)
                } else if p.eat_kw("ANTI") {
                    Some(JoinStrictness::Anti)
                } else if p.eat_kw("ASOF") {
                    Some(JoinStrictness::Asof)
                } else {
                    None
                }
            };
            let pre_strictness = eat_strictness(self);
            let mut any_strictness = false;
            let kind = if self.eat_kw("INNER") {
                let strictness = pre_strictness.or_else(|| eat_strictness(self));
                self.expect_kw("JOIN")?;
                match strictness {
                    None | Some(JoinStrictness::All) => Some(JoinKind::Inner),
                    Some(JoinStrictness::Any) => {
                        any_strictness = true;
                        Some(JoinKind::Inner)
                    }
                    Some(JoinStrictness::Asof) => {
                        return Err(DbError::QueryParse("ASOF JOIN is not supported".into()));
                    }
                    Some(JoinStrictness::Semi | JoinStrictness::Anti) => {
                        return Err(DbError::QueryParse(
                            "SEMI/ANTI modifier is only supported with LEFT or RIGHT JOIN".into(),
                        ));
                    }
                }
            } else if self.eat_kw("LEFT") {
                let _ = self.eat_kw("OUTER");
                let strictness = pre_strictness.or_else(|| eat_strictness(self));
                self.expect_kw("JOIN")?;
                match strictness {
                    None | Some(JoinStrictness::All) => Some(JoinKind::Left),
                    Some(JoinStrictness::Any) => {
                        any_strictness = true;
                        Some(JoinKind::Left)
                    }
                    Some(JoinStrictness::Semi) => Some(JoinKind::LeftSemi),
                    Some(JoinStrictness::Anti) => Some(JoinKind::LeftAnti),
                    Some(JoinStrictness::Asof) => {
                        return Err(DbError::QueryParse("ASOF JOIN is not supported".into()));
                    }
                }
            } else if self.eat_kw("RIGHT") {
                let _ = self.eat_kw("OUTER");
                let strictness = pre_strictness.or_else(|| eat_strictness(self));
                self.expect_kw("JOIN")?;
                match strictness {
                    None | Some(JoinStrictness::All) => Some(JoinKind::Right),
                    Some(JoinStrictness::Any) => {
                        any_strictness = true;
                        Some(JoinKind::Right)
                    }
                    Some(JoinStrictness::Semi) => Some(JoinKind::RightSemi),
                    Some(JoinStrictness::Anti) => Some(JoinKind::RightAnti),
                    Some(JoinStrictness::Asof) => {
                        return Err(DbError::QueryParse("ASOF JOIN is not supported".into()));
                    }
                }
            } else if self.eat_kw("FULL") {
                let _ = self.eat_kw("OUTER");
                let strictness = pre_strictness.or_else(|| eat_strictness(self));
                self.expect_kw("JOIN")?;
                match strictness {
                    None | Some(JoinStrictness::All) => Some(JoinKind::Full),
                    Some(JoinStrictness::Any | JoinStrictness::Asof) => {
                        return Err(DbError::QueryParse("ANY/ASOF FULL JOIN is not supported".into()));
                    }
                    Some(JoinStrictness::Semi | JoinStrictness::Anti) => {
                        return Err(DbError::QueryParse(
                            "SEMI/ANTI modifier is only supported with LEFT or RIGHT JOIN".into(),
                        ));
                    }
                }
            } else if self.eat_kw("CROSS") {
                if let Some(JoinStrictness::Any | JoinStrictness::Asof) = pre_strictness {
                    return Err(DbError::QueryParse("ANY/ASOF CROSS JOIN is not supported".into()));
                }
                if let Some(JoinStrictness::Semi | JoinStrictness::Anti) = pre_strictness {
                    return Err(DbError::QueryParse(
                        "SEMI/ANTI modifier is only supported with LEFT or RIGHT JOIN".into(),
                    ));
                }
                self.expect_kw("JOIN")?;
                Some(JoinKind::Cross)
            } else if self.eat_kw("JOIN") {
                match pre_strictness {
                    None | Some(JoinStrictness::All) => Some(JoinKind::Inner),
                    Some(JoinStrictness::Any) => {
                        any_strictness = true;
                        Some(JoinKind::Inner)
                    }
                    Some(JoinStrictness::Semi) => Some(JoinKind::LeftSemi),
                    Some(JoinStrictness::Anti) => Some(JoinKind::LeftAnti),
                    Some(JoinStrictness::Asof) => {
                        return Err(DbError::QueryParse("ASOF JOIN is not supported".into()));
                    }
                }
            } else {
                self.pos = saved_join_pos;
                None
            };
            let Some(jk) = kind else { break };
            let (jtable, jraw) = self.parse_table_ref_with_raw()?;
            let mut jfinal = self.eat_kw("FINAL");
            let mut jtime_travel = self.parse_optional_time_travel()?;
            let jalias = self.parse_optional_alias()?;
            if jtime_travel.is_none() {
                jtime_travel = self.parse_optional_time_travel()?;
            }
            if self.eat_kw("FINAL") {
                jfinal = true;
            }
            let on = if self.eat_kw("ON") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            joins.push(JoinClause {
                kind: jk,
                any_strictness,
                table: jtable,
                table_raw_name: jraw,
                final_modifier: jfinal,
                alias: jalias,
                time_travel: jtime_travel,
                on,
            });
        }

        let prewhere_clause = if self.eat_kw("PREWHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let raw_where = if self.eat_kw("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let where_clause = match (prewhere_clause, raw_where) {
            (Some(pw), Some(w)) => Some(Expr::Binary {
                left: Box::new(pw),
                op: BinOp::And,
                right: Box::new(w),
            }),
            (Some(pw), None) => Some(pw),
            (None, Some(w)) => Some(w),
            (None, None) => None,
        };

        let mut group_by = Vec::new();
        let mut group_by_exprs = Vec::new();
        let mut with_rollup = false;
        if self.eat_kw("GROUP") {
            self.expect_kw("BY")?;
            loop {
                let expr = self.parse_expr()?;
                group_by.push(expr_to_group_label(&expr));
                group_by_exprs.push(expr);
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            if self.eat_kw("WITH") && self.eat_kw("ROLLUP") {
                with_rollup = true;
            }
        }

        let having = if self.eat_kw("HAVING") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let mut order_by = Vec::new();
        if self.eat_kw("ORDER") {
            self.expect_kw("BY")?;
            loop {
                let expr = self.parse_expr()?;
                let column = expr_to_group_label(&expr);
                let desc = if self.eat_kw("DESC") {
                    true
                } else {
                    let _ = self.eat_kw("ASC");
                    false
                };
                order_by.push(OrderByItem {
                    column,
                    desc,
                    expr: Some(expr),
                });
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
        }

        let mut limit_by: Option<(usize, Vec<Expr>)> = None;
        let mut limit: Option<usize> = None;
        let mut offset: usize = 0;

        if self.eat_kw("LIMIT") {
            let first = match self.advance() {
                Token::IntLit(i) if i >= 0 => i as usize,
                other => return Err(DbError::QueryParse(format!("invalid LIMIT {other:?}"))),
            };
            if self.eat_kw("BY") {
                let mut by_exprs = Vec::new();
                loop {
                    by_exprs.push(self.parse_expr()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                limit_by = Some((first, by_exprs));
                if self.eat_kw("LIMIT") {
                    let l1 = match self.advance() {
                        Token::IntLit(i) if i >= 0 => i as usize,
                        other => {
                            return Err(DbError::QueryParse(format!("invalid LIMIT {other:?}")))
                        }
                    };
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                        let l2 = match self.advance() {
                            Token::IntLit(i) if i >= 0 => i as usize,
                            other => {
                                return Err(DbError::QueryParse(format!(
                                    "invalid LIMIT count {other:?}"
                                )))
                            }
                        };
                        offset = l1;
                        limit = Some(l2);
                    } else {
                        limit = Some(l1);
                    }
                }
            } else if matches!(self.peek(), Token::Comma) {
                self.advance();
                let count = match self.advance() {
                    Token::IntLit(i) if i >= 0 => i as usize,
                    other => {
                        return Err(DbError::QueryParse(format!(
                            "invalid LIMIT count {other:?}"
                        )))
                    }
                };
                offset = first;
                limit = Some(count);
            } else {
                limit = Some(first);
            }
        }

        if self.eat_kw("OFFSET") {
            offset = match self.advance() {
                Token::IntLit(i) if i >= 0 => i as usize,
                other => return Err(DbError::QueryParse(format!("invalid OFFSET {other:?}"))),
            };
        }

        if self.eat_kw("SETTINGS") {
            self.parse_clickhouse_settings()?;
        }

        Ok(SelectStmt {
            ctes: Vec::new(),
            distinct,
            projections,
            from,
            from_raw_name,
            final_modifier,
            from_alias,
            time_travel,
            joins,
            array_joins,
            sample,
            where_clause,
            group_by,
            group_by_exprs,
            with_rollup,
            having,
            order_by,
            limit_by,
            limit,
            offset,
            set_ops: Vec::new(),
        })
    }

    /// Parse `EXCEPT (col1, col2, ...)` or `EXCEPT col1` following `*` or `alias.*`.
    fn parse_except_col_list(&mut self) -> Result<Vec<String>> {
        let mut cols = Vec::new();
        if matches!(self.peek(), Token::LParen) {
            self.advance();
            if !matches!(self.peek(), Token::RParen) {
                loop {
                    cols.push(self.expect_str_or_ident()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            }
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse(
                    "expected ')' closing EXCEPT column list".into(),
                ));
            }
        } else {
            cols.push(self.expect_str_or_ident()?);
        }
        Ok(cols)
    }

    /// Parse a nested SELECT statement that may have its own `WITH` CTEs and trailing
    /// `UNION [ALL | DISTINCT] / INTERSECT / EXCEPT` branches (used inside subqueries/CTEs/IN).
    fn parse_select_with_ctes_and_set_ops(&mut self) -> Result<SelectStmt> {
        const MAX_SET_OPS: usize = 32;
        self.enter_depth()?;
        let res = (|| -> Result<SelectStmt> {
            let ctes = if self.eat_kw("WITH") {
                self.parse_ctes()?
            } else {
                Vec::new()
            };
            self.expect_kw("SELECT")?;
            let mut base = self.parse_select()?;
            base.ctes = ctes;
            let mut set_ops_count = 0usize;
            loop {
                let op = if self.eat_kw("UNION") {
                    if self.eat_kw("ALL") {
                        Some(SetOpKind::UnionAll)
                    } else {
                        let _ = self.eat_kw("DISTINCT");
                        Some(SetOpKind::Union)
                    }
                } else if self.eat_kw("INTERSECT") {
                    Some(SetOpKind::Intersect)
                } else if self.eat_kw("EXCEPT") {
                    Some(SetOpKind::Except)
                } else {
                    None
                };
                let Some(op) = op else { break };
                set_ops_count += 1;
                if set_ops_count > MAX_SET_OPS {
                    return Err(DbError::QueryParse(
                        "excessive chained UNION/INTERSECT/EXCEPT set operations (max 32)".into(),
                    ));
                }
                self.expect_kw("SELECT")?;
                let right = self.parse_select()?;
                base.set_ops.push((op, right));
            }
            if self.eat_kw("SETTINGS") {
                self.parse_clickhouse_settings()?;
            }
            Ok(base)
        })();
        self.leave_depth();
        res
    }

    fn parse_clickhouse_settings(&mut self) -> Result<()> {
        let _ = self.parse_clickhouse_settings_map()?;
        Ok(())
    }

    fn parse_clickhouse_settings_map(&mut self) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        loop {
            let key = self.expect_str_or_ident()?;
            if !matches!(self.advance(), Token::Eq) {
                return Err(DbError::QueryParse("expected '=' in SETTINGS clause".into()));
            }
            let neg = if matches!(self.peek(), Token::Minus) {
                self.advance();
                true
            } else {
                if matches!(self.peek(), Token::Plus) {
                    self.advance();
                }
                false
            };
            let val = match self.advance() {
                Token::IntLit(i) => {
                    if neg {
                        (-i).to_string()
                    } else {
                        i.to_string()
                    }
                }
                Token::FloatLit(f) => {
                    if neg {
                        (-f).to_string()
                    } else {
                        f.to_string()
                    }
                }
                Token::StringLit(s) | Token::Ident(s) => s,
                other => {
                    return Err(DbError::QueryParse(format!(
                        "invalid value in SETTINGS clause: {other:?}"
                    )))
                }
            };
            out.push((key, val));
            if matches!(self.peek(), Token::Comma) && matches!(self.peek_at(2), Token::Eq) {
                self.advance();
            } else {
                break;
            }
        }
        Ok(out)
    }

    fn parse_optional_alias(&mut self) -> Result<Option<String>> {
        if self.eat_kw("AS") {
            return Ok(Some(self.expect_str_or_ident()?));
        }
        if self.peek_kw("ARRAY") && self.peek_kw_at(1, "JOIN") {
            return Ok(None);
        }
        if (self.peek_kw("ANY")
            || self.peek_kw("ALL")
            || self.peek_kw("SEMI")
            || self.peek_kw("ANTI")
            || self.peek_kw("ASOF")
            || self.peek_kw("GLOBAL"))
            && (self.peek_kw_at(1, "JOIN")
                || self.peek_kw_at(1, "LEFT")
                || self.peek_kw_at(1, "RIGHT")
                || self.peek_kw_at(1, "INNER")
                || self.peek_kw_at(1, "FULL")
                || self.peek_kw_at(1, "CROSS")
                || self.peek_kw_at(1, "ANY")
                || self.peek_kw_at(1, "ALL")
                || self.peek_kw_at(1, "SEMI")
                || self.peek_kw_at(1, "ANTI")
                || self.peek_kw_at(1, "ASOF"))
        {
            return Ok(None);
        }
        if let Token::Ident(s) = self.peek()
            && !is_clause_keyword(s) {
                return Ok(Some(self.expect_str_or_ident()?));
            }
        Ok(None)
    }

    fn parse_ctes(&mut self) -> Result<Vec<CteDef>> {
        let mut ctes = Vec::new();
        loop {
            let name = self.expect_str_or_ident()?;
            self.expect_kw("AS")?;
            if !matches!(self.advance(), Token::LParen) {
                return Err(DbError::QueryParse("expected '(' after CTE AS".into()));
            }
            let query = self.parse_select_with_ctes_and_set_ops()?;
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' closing CTE".into()));
            }
            ctes.push(CteDef { name, query });
            if matches!(self.peek(), Token::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        Ok(ctes)
    }

    fn parse_optional_set_ops(&mut self, mut left: Statement) -> Result<Statement> {
        const MAX_SET_OPS: usize = 32;
        let mut set_ops = 0usize;
        loop {
            let op = if self.eat_kw("UNION") {
                if self.eat_kw("ALL") {
                    Some(SetOpKind::UnionAll)
                } else {
                    let _ = self.eat_kw("DISTINCT");
                    Some(SetOpKind::Union)
                }
            } else if self.eat_kw("INTERSECT") {
                Some(SetOpKind::Intersect)
            } else if self.eat_kw("EXCEPT") {
                Some(SetOpKind::Except)
            } else {
                None
            };
            let Some(op) = op else { break };
            set_ops += 1;
            if set_ops > MAX_SET_OPS {
                return Err(DbError::QueryParse(
                    "excessive chained UNION/INTERSECT/EXCEPT set operations (max 32)".into(),
                ));
            }
            self.enter_depth()?;
            self.expect_kw("SELECT")?;
            let right_res = self.parse_select();
            self.leave_depth();
            let right = Statement::Select(right_res?);
            left = Statement::SetOp {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        if self.eat_kw("SETTINGS") {
            self.parse_clickhouse_settings()?;
        }
        Ok(left)
    }

    fn parse_if_not_exists(&mut self) -> Result<bool> {
        if self.eat_kw("IF") {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn parse_if_exists(&mut self) -> Result<bool> {
        if self.eat_kw("IF") {
            self.expect_kw("EXISTS")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Parse `<name>` or `<db>.<name>`, stripping any database prefix (e.g. `default.tbl` -> `tbl`).
    fn parse_qualified_table_ident(&mut self) -> Result<String> {
        let (_, tbl) = self.parse_db_and_table_ident()?;
        Ok(tbl)
    }

    /// Parse `<name>` or `<db>.<name>`, returning `(Some(db), name)` or `(None, name)`.
    fn parse_db_and_table_ident(&mut self) -> Result<(Option<String>, String)> {
        let first = self.expect_str_or_ident()?;
        if matches!(self.peek(), Token::Dot) {
            let mut db = first;
            let mut name = String::new();
            while matches!(self.peek(), Token::Dot) {
                self.advance();
                if !name.is_empty() {
                    db = name;
                }
                name = self.expect_str_or_ident()?;
            }
            Ok((Some(db), name))
        } else {
            Ok((None, first))
        }
    }

    fn parse_system_stmt(&mut self) -> Result<Statement> {
        if self.eat_kw("FLUSH") {
            let _ = self.eat_kw("LOGS");
            return Ok(Statement::SystemCmd(SystemCommand::FlushLogs));
        }
        if self.eat_kw("STOP") {
            self.expect_kw("MERGES")?;
            let table = if !matches!(self.peek(), Token::Eof | Token::Semicolon) {
                Some(self.parse_qualified_table_ident()?)
            } else {
                None
            };
            return Ok(Statement::SystemCmd(SystemCommand::StopMerges { table }));
        }
        if self.eat_kw("START") {
            self.expect_kw("MERGES")?;
            let table = if !matches!(self.peek(), Token::Eof | Token::Semicolon) {
                Some(self.parse_qualified_table_ident()?)
            } else {
                None
            };
            return Ok(Statement::SystemCmd(SystemCommand::StartMerges { table }));
        }
        if self.eat_kw("RELOAD") {
            if self.eat_kw("DICTIONARIES") {
                return Ok(Statement::SystemCmd(SystemCommand::ReloadDictionaries));
            }
            self.expect_kw("DICTIONARY")?;
            let name = self.parse_qualified_table_ident()?;
            return Ok(Statement::ReloadDictionary { name });
        }
        if self.eat_kw("COMPACT") {
            let table = if !matches!(self.peek(), Token::Eof | Token::Semicolon) {
                Some(self.parse_qualified_table_ident()?)
            } else {
                None
            };
            return Ok(Statement::SystemCmd(SystemCommand::Compact { table }));
        }
        if self.eat_kw("DROP") {
            let _ = self.eat_kw("MARK")
                || self.eat_kw("UNCOMPRESSED")
                || self.eat_kw("QUERY")
                || self.eat_kw("COMPILED")
                || self.eat_kw("EXPRESSION");
            self.expect_kw("CACHE")?;
            return Ok(Statement::SystemCmd(SystemCommand::DropMarkCache));
        }
        if self.eat_kw("SYNC") {
            self.expect_kw("REPLICA")?;
            let table = if !matches!(self.peek(), Token::Eof | Token::Semicolon) {
                Some(self.parse_qualified_table_ident()?)
            } else {
                None
            };
            return Ok(Statement::SystemCmd(SystemCommand::SyncReplica { table }));
        }
        Err(DbError::QueryParse(format!(
            "unsupported SYSTEM command near {:?}",
            self.peek()
        )))
    }

    /// Capture the tokens inside a balanced `(...)` block as a formatted SQL fragment (without outer parens).
    fn capture_balanced_parens_text(&mut self) -> Result<String> {
        const MAX_PAREN_DEPTH: usize = 64;
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse("expected '('".into()));
        }
        let mut depth = 1usize;
        let mut toks = Vec::new();
        while depth > 0 {
            let tok = self.advance();
            match tok {
                Token::LParen => {
                    depth += 1;
                    if depth > MAX_PAREN_DEPTH {
                        return Err(DbError::QueryParse(
                            "excessive parenthesis nesting in DDL clause (max 64)".into(),
                        ));
                    }
                    toks.push(tok);
                }
                Token::RParen => {
                    depth -= 1;
                    if depth > 0 {
                        toks.push(tok);
                    }
                }
                Token::Eof => {
                    return Err(DbError::QueryParse("unterminated '(' in DDL clause".into()));
                }
                other => toks.push(other),
            }
        }
        Ok(tokens_to_sql_fragment(&toks))
    }

    /// Parse a table-level `TTL ...` clause (supporting multiple comma-separated rules with
    /// `DELETE`, `TO VOLUME '...'`, `TO DISK '...'`, `RECOMPRESS CODEC(...)`, `WHERE ...`).
    fn parse_table_ttl_clause(&mut self) -> Result<String> {
        let mut toks = Vec::new();
        let mut depth = 0usize;
        while !matches!(self.peek(), Token::Eof | Token::Semicolon) {
            if depth == 0 {
                if matches!(self.peek(), Token::RParen) {
                    break;
                }
                // Inside comma-separated `ALTER TABLE ... MODIFY TTL <expr>, <next_action>`:
                // stop before `,` when the next token begins another ALTER TABLE action!
                if matches!(self.peek(), Token::Comma)
                    && let Token::Ident(next_kw) = self.peek_at(1)
                    && (matches!(
                        next_kw.to_ascii_uppercase().as_str(),
                        "ADD"
                            | "DROP"
                            | "MODIFY"
                            | "REMOVE"
                            | "RENAME"
                            | "CLEAR"
                            | "MATERIALIZE"
                            | "UPDATE"
                    ) || (next_kw.eq_ignore_ascii_case("DELETE")
                        && self.peek_kw_at(2, "WHERE")))
                {
                    break;
                }
                if let Token::Ident(s) = self.peek()
                    && matches!(
                        s.to_ascii_uppercase().as_str(),
                        "SETTINGS"
                            | "COMMENT"
                            | "ENGINE"
                            | "ORDER"
                            | "PRIMARY"
                            | "PARTITION"
                            | "SAMPLE"
                            | "AS"
                            | "POPULATE"
                    )
                {
                    break;
                }
            }
            let tok = self.advance();
            match tok {
                Token::LParen => depth += 1,
                Token::RParen => depth = depth.saturating_sub(1),
                _ => {}
            }
            toks.push(tok);
        }
        if toks.is_empty() {
            return Err(DbError::QueryParse("expected expression after TTL".into()));
        }
        Ok(tokens_to_sql_fragment(&toks))
    }

    /// Parse a column-level `TTL ...` modifier inside `CREATE TABLE (...)` or `ALTER TABLE`.
    fn parse_column_ttl_clause(&mut self) -> Result<String> {
        let mut toks = Vec::new();
        let mut depth = 0usize;
        while !matches!(self.peek(), Token::Eof | Token::Semicolon) {
            if depth == 0 {
                if matches!(self.peek(), Token::Comma | Token::RParen) {
                    break;
                }
                if let Token::Ident(s) = self.peek()
                    && matches!(
                        s.to_ascii_uppercase().as_str(),
                        "CODEC"
                            | "COMMENT"
                            | "FIRST"
                            | "AFTER"
                            | "SETTINGS"
                            | "DEFAULT"
                            | "MATERIALIZED"
                            | "ALIAS"
                    )
                {
                    break;
                }
            }
            let tok = self.advance();
            match tok {
                Token::LParen => depth += 1,
                Token::RParen => depth = depth.saturating_sub(1),
                _ => {}
            }
            toks.push(tok);
        }
        if toks.is_empty() {
            return Err(DbError::QueryParse(
                "expected TTL expression after column TTL".into(),
            ));
        }
        if depth > 0 {
            return Err(DbError::QueryParse(
                "unterminated '(' in column TTL clause".into(),
            ));
        }
        Ok(tokens_to_sql_fragment(&toks))
    }

    /// Parse a ClickHouse skipping index spec: `<name> <expr> TYPE <type>[([args])] [GRANULARITY <n>]`.
    fn parse_clickhouse_index_spec(&mut self) -> Result<ClickHouseIndexSpec> {
        let name = self.expect_str_or_ident()?;
        let mut expr_toks = Vec::new();
        let mut depth = 0usize;
        while !matches!(self.peek(), Token::Eof | Token::Semicolon) {
            if depth == 0 && self.peek_kw("TYPE") {
                break;
            }
            if depth == 0 && matches!(self.peek(), Token::Comma | Token::RParen) {
                return Err(DbError::QueryParse(format!(
                    "expected TYPE in INDEX '{name}' definition"
                )));
            }
            let tok = self.advance();
            match tok {
                Token::LParen => depth += 1,
                Token::RParen => depth = depth.saturating_sub(1),
                _ => {}
            }
            expr_toks.push(tok);
        }
        if expr_toks.is_empty() {
            return Err(DbError::QueryParse(format!(
                "expected expression in INDEX '{name}' definition before TYPE"
            )));
        }
        if depth > 0 {
            return Err(DbError::QueryParse(format!(
                "unterminated '(' in INDEX '{name}' expression"
            )));
        }
        self.expect_kw("TYPE")?;
        let index_type = self.parse_clickhouse_type()?;
        let granularity = if self.eat_kw("GRANULARITY") {
            match self.advance() {
                Token::IntLit(i) if i >= 0 => i as u32,
                other => {
                    return Err(DbError::QueryParse(format!(
                        "expected integer GRANULARITY, found {other:?}"
                    )))
                }
            }
        } else {
            1
        };
        Ok(ClickHouseIndexSpec {
            name,
            expr: tokens_to_sql_fragment(&expr_toks),
            index_type,
            granularity,
        })
    }

    /// Check whether the current `INDEX` token starts a table-level `INDEX <name> <expr> TYPE ...`
    /// definition inside `CREATE TABLE (...)` (as opposed to a column named `index`).
    fn looks_like_inline_table_index(&self) -> bool {
        if !self.peek_kw("INDEX") {
            return false;
        }
        let mut i = 1usize;
        let mut depth = 0usize;
        while let Some(tok) = self.tokens.get(self.pos + i) {
            match tok {
                Token::LParen => depth += 1,
                Token::RParen => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                }
                Token::Comma if depth == 0 => return false,
                Token::Ident(s) if depth == 0 && i >= 2 && s.eq_ignore_ascii_case("TYPE") => {
                    return true;
                }
                Token::Eof => return false,
                _ => {}
            }
            i += 1;
        }
        false
    }

    /// Check whether the current `PROJECTION` token starts a table-level `PROJECTION <name> (...)`.
    fn looks_like_inline_table_projection(&self) -> bool {
        self.peek_kw("PROJECTION")
            && matches!(self.peek_at(1), Token::Ident(_) | Token::StringLit(_))
            && matches!(self.peek_at(2), Token::LParen)
    }

    /// Parse `PARTITION BY <expr>` tokens cleanly into a SQL expression string.
    fn parse_partition_by_sql(&mut self) -> Result<String> {
        let mut toks = Vec::new();
        let mut depth = 0usize;
        while !matches!(self.peek(), Token::Eof | Token::Semicolon) {
            if depth == 0 {
                if matches!(self.peek(), Token::RParen) {
                    break;
                }
                if let Token::Ident(s) = self.peek()
                    && matches!(
                        s.to_ascii_uppercase().as_str(),
                        "ORDER"
                            | "PRIMARY"
                            | "SAMPLE"
                            | "TTL"
                            | "SETTINGS"
                            | "COMMENT"
                            | "ENGINE"
                            | "AS"
                            | "POPULATE"
                    )
                {
                    break;
                }
            }
            let tok = self.advance();
            match tok {
                Token::LParen => depth += 1,
                Token::RParen => depth = depth.saturating_sub(1),
                _ => {}
            }
            toks.push(tok);
        }
        Ok(tokens_to_sql_fragment(&toks))
    }

    /// Parse a ClickHouse type expression such as `String`, `Nullable(UUID)`, `DateTime64(6, 'UTC')`,
    /// `LowCardinality(String)`, `Map(String, String)`, `Array(Float64)`, `JSON`, `Object('json')`,
    /// `Dynamic`, `Variant(String, Int64)`, `INT`, `TEXT`.
    fn parse_clickhouse_type(&mut self) -> Result<String> {
        const MAX_TYPE_DEPTH: usize = 32;
        let mut out = self.expect_str_or_ident()?;
        if matches!(self.peek(), Token::LParen) {
            self.advance();
            out.push('(');
            let mut depth = 1usize;
            while depth > 0 {
                let needs_space = !out.ends_with('(')
                    && !out.ends_with(' ')
                    && !out.ends_with('.')
                    && !out.ends_with('-');
                match self.advance() {
                    Token::LParen => {
                        depth += 1;
                        if depth > MAX_TYPE_DEPTH {
                            return Err(DbError::QueryParse(
                                "excessive nesting depth in ClickHouse column type (max 32)".into(),
                            ));
                        }
                        out.push('(');
                    }
                    Token::RParen => {
                        depth -= 1;
                        out.push(')');
                    }
                    Token::Comma => out.push_str(", "),
                    Token::Dot => out.push('.'),
                    Token::Ident(s) => {
                        if needs_space {
                            out.push(' ');
                        }
                        out.push_str(&s);
                    }
                    Token::StringLit(s) => {
                        if needs_space {
                            out.push(' ');
                        }
                        out.push('\'');
                        out.push_str(&s);
                        out.push('\'');
                    }
                    Token::IntLit(i) => {
                        if needs_space {
                            out.push(' ');
                        }
                        out.push_str(&i.to_string());
                    }
                    Token::FloatLit(f) => {
                        if needs_space {
                            out.push(' ');
                        }
                        out.push_str(&f.to_string());
                    }
                    Token::Eq => out.push_str(" = "),
                    Token::Minus => out.push('-'),
                    Token::Eof => {
                        return Err(DbError::QueryParse(
                            "unterminated '(' in ClickHouse column type".into(),
                        ));
                    }
                    other => {
                        return Err(DbError::QueryParse(format!(
                            "unexpected token {other:?} inside column type"
                        )));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Skip a balanced parenthesized block `(...)`.
    fn skip_balanced_parens(&mut self) -> Result<()> {
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse("expected '('".into()));
        }
        let mut depth = 1usize;
        while depth > 0 {
            match self.advance() {
                Token::LParen => depth += 1,
                Token::RParen => depth -= 1,
                Token::Eof => {
                    return Err(DbError::QueryParse("unterminated '(' in DDL clause".into()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Parse `ORDER BY (k1, k2)` or `ORDER BY k1` or `ORDER BY tuple()`.
    fn parse_key_list(&mut self) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        if matches!(self.peek(), Token::LParen) {
            self.advance();
            if !matches!(self.peek(), Token::RParen) {
                loop {
                    let expr = self.parse_expr()?;
                    let lbl = expr_to_group_label(&expr);
                    if !lbl.is_empty() && !lbl.eq_ignore_ascii_case("tuple()") {
                        keys.push(lbl);
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            }
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' closing key list".into()));
            }
        } else if self.eat_kw("TUPLE") {
            if matches!(self.peek(), Token::LParen) {
                self.skip_balanced_parens()?;
            }
        } else {
            loop {
                let k = self.expect_str_or_ident()?;
                keys.push(k);
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
        }
        Ok(keys)
    }

    fn parse_create_stmt(&mut self) -> Result<Statement> {
        let or_replace = if self.eat_kw("OR") {
            self.expect_kw("REPLACE")?;
            true
        } else {
            false
        };

        if self.eat_kw("EXTERNAL") {
            self.expect_kw("TABLE")?;
            let if_not_exists = self.parse_if_not_exists()? || or_replace;
            let name = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            if matches!(self.peek(), Token::LParen) {
                self.skip_balanced_parens()?;
            }
            if self.eat_kw("FORMAT") {
                let engine = self.expect_str_or_ident()?;
                self.expect_kw("LOCATION")?;
                let location = self.expect_str_or_ident()?;
                let tenant = if self.eat_kw("TENANT") {
                    Some(self.expect_str_or_ident()?)
                } else {
                    None
                };
                return Ok(Statement::CreateExternalTable {
                    name,
                    if_not_exists,
                    engine,
                    location,
                    is_format_syntax: true,
                    tenant,
                });
            }
            self.expect_kw("ENGINE")?;
            if matches!(self.peek(), Token::Eq) {
                self.advance();
            }
            let engine = self.expect_str_or_ident()?;
            let location = if matches!(self.peek(), Token::LParen) {
                self.advance();
                let loc = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' after EXTERNAL TABLE ENGINE location".into(),
                    ));
                }
                loc
            } else if self.eat_kw("LOCATION") {
                self.expect_str_or_ident()?
            } else {
                return Err(DbError::QueryParse(
                    "expected FORMAT PARQUET|ICEBERG LOCATION '<uri>' or ENGINE = Parquet('<uri>') / Iceberg('<uri>')".into(),
                ));
            };
            return Ok(Statement::CreateExternalTable {
                name,
                if_not_exists,
                engine,
                location,
                is_format_syntax: false,
                tenant: None,
            });
        }

        if self.eat_kw("ROLLUP") {
            self.expect_kw("VIEW")?;
            let if_not_exists = self.parse_if_not_exists()? || or_replace;
            let name = self.parse_qualified_table_ident()?;
            return self.parse_create_rollup_view_body(name, if_not_exists);
        }

        if self.eat_kw("DATABASE") {
            let if_not_exists = self.parse_if_not_exists()?;
            let name = self.expect_str_or_ident()?;
            self.skip_optional_on_cluster()?;
            loop {
                if self.eat_kw("ENGINE") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let _ = self.expect_str_or_ident()?;
                    if matches!(self.peek(), Token::LParen) {
                        self.skip_balanced_parens()?;
                    }
                } else if self.eat_kw("COMMENT") {
                    let _ = self.expect_str_or_ident()?;
                } else if self.eat_kw("SETTINGS") {
                    self.parse_clickhouse_settings()?;
                } else {
                    break;
                }
            }
            return Ok(Statement::CreateDatabase {
                name,
                if_not_exists,
            });
        }

        if self.eat_kw("MATERIALIZED") {
            self.expect_kw("VIEW")?;
            let if_not_exists = self.parse_if_not_exists()?;
            let name = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            let mut target_table: Option<String> = None;
            let mut order_by: Vec<String> = Vec::new();
            let mut populate = false;

            loop {
                if self.eat_kw("TO") {
                    target_table = Some(self.parse_qualified_table_ident()?);
                } else if self.eat_kw("ENGINE") {
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let _engine_name = self.expect_str_or_ident()?;
                    if matches!(self.peek(), Token::LParen) {
                        self.skip_balanced_parens()?;
                    }
                } else if self.eat_kw("ORDER") {
                    self.expect_kw("BY")?;
                    order_by = self.parse_key_list()?;
                } else if self.eat_kw("PRIMARY") {
                    self.expect_kw("KEY")?;
                    let pk = self.parse_key_list()?;
                    if order_by.is_empty() {
                        order_by = pk;
                    }
                } else if self.eat_kw("PARTITION") {
                    self.expect_kw("BY")?;
                    let _ = self.parse_partition_by_sql()?;
                } else if self.eat_kw("TTL") {
                    let _ = self.parse_table_ttl_clause()?;
                } else if self.eat_kw("POPULATE") {
                    populate = true;
                } else if self.eat_kw("SETTINGS") {
                    self.parse_clickhouse_settings()?;
                } else if self.eat_kw("COMMENT") {
                    let _ = self.expect_str_or_ident()?;
                } else {
                    break;
                }
            }

            self.expect_kw("AS")?;
            self.expect_kw("SELECT")?;
            let select = self.parse_select()?;
            return Ok(Statement::CreateClickHouseMv {
                name,
                or_replace,
                if_not_exists,
                target_table,
                order_by,
                populate,
                select: Box::new(select),
            });
        }

        if self.eat_kw("DICTIONARY") {
            let if_not_exists = self.parse_if_not_exists()?;
            let name = self.parse_qualified_table_ident()?;
            self.skip_optional_on_cluster()?;
            if !matches!(self.advance(), Token::LParen) {
                return Err(DbError::QueryParse(
                    "expected '(' in CREATE DICTIONARY".into(),
                ));
            }
            let mut columns = Vec::new();
            while !matches!(self.peek(), Token::RParen | Token::Eof) {
                let col_name = self.expect_str_or_ident()?;
                let ch_type = self.parse_clickhouse_type()?;
                let mut default_expr = None;
                let mut comment = None;
                loop {
                    if self.eat_kw("DEFAULT") {
                        default_expr = Some(self.parse_expr()?);
                    } else if self.eat_kw("HIERARCHICAL")
                        || self.eat_kw("INJECTIVE")
                        || self.eat_kw("IS_OBJECT_ID")
                        || self.eat_kw("NOT") && self.eat_kw("NULL")
                    {
                        // Accepted attribute modifiers.
                    } else if self.eat_kw("EXPRESSION") {
                        let _ = self.parse_expr()?;
                    } else if self.eat_kw("COMMENT") {
                        comment = Some(self.expect_str_or_ident()?);
                    } else {
                        break;
                    }
                }
                columns.push(ClickHouseColSpec {
                    name: col_name,
                    ch_type,
                    default_expr,
                    materialized_expr: None,
                    alias_expr: None,
                    codec: None,
                    comment,
                    ttl: None,
                    encryption: None,
                });
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse(
                    "expected ')' closing CREATE DICTIONARY column list".into(),
                ));
            }

            let mut primary_keys: Vec<String> = Vec::new();
            let mut source = ClickHouseDictSourceSpec::Inline;
            let mut layout: Option<String> = None;
            let mut lifetime_secs: u64 = 60;

            loop {
                if self.eat_kw("PRIMARY") {
                    self.expect_kw("KEY")?;
                    primary_keys = self.parse_key_list()?;
                } else if self.eat_kw("SOURCE") {
                    source = self.parse_dict_source_clause()?;
                } else if self.eat_kw("LAYOUT") {
                    layout = Some(self.parse_dict_layout_clause()?);
                } else if self.eat_kw("LIFETIME") {
                    lifetime_secs = self.parse_dict_lifetime_clause()?;
                } else if self.eat_kw("SETTINGS") {
                    if matches!(self.peek(), Token::LParen) {
                        self.skip_balanced_parens()?;
                    } else {
                        self.parse_clickhouse_settings()?;
                    }
                } else if self.eat_kw("COMMENT") {
                    let _ = self.expect_str_or_ident()?;
                } else {
                    break;
                }
            }

            if primary_keys.is_empty()
                && let Some(first_col) = columns.first()
            {
                primary_keys.push(first_col.name.clone());
            }
            let effective_layout = layout.unwrap_or_else(|| {
                if primary_keys.len() > 1 {
                    "COMPLEX_KEY_HASHED".into()
                } else {
                    "HASHED".into()
                }
            });

            return Ok(Statement::CreateDictionary {
                name,
                or_replace,
                if_not_exists,
                columns,
                primary_keys,
                source,
                layout: effective_layout,
                lifetime_secs,
            });
        }

        if self.eat_kw("TABLE") {
            let if_not_exists = self.parse_if_not_exists()?;
            let (database, name) = self.parse_db_and_table_ident()?;
            self.skip_optional_on_cluster()?;
            if !matches!(self.advance(), Token::LParen) {
                return Err(DbError::QueryParse("expected '(' in CREATE TABLE".into()));
            }
            let mut legacy_cols = Vec::new();
            let mut ch_cols = Vec::new();
            let mut indexes: Vec<ClickHouseIndexSpec> = Vec::new();
            let mut projections: Vec<ClickHouseProjectionSpec> = Vec::new();
            let mut any_ch_col_feature = false;

            while !matches!(self.peek(), Token::RParen | Token::Eof) {
                // Inline table-level `INDEX <name> <expr> TYPE <type> [GRANULARITY <n>]`
                if self.looks_like_inline_table_index() {
                    self.advance(); // INDEX
                    any_ch_col_feature = true;
                    indexes.push(self.parse_clickhouse_index_spec()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    }
                    continue;
                }
                // Inline table-level `PROJECTION <name> (SELECT ...)`
                if self.looks_like_inline_table_projection() {
                    self.advance(); // PROJECTION
                    any_ch_col_feature = true;
                    let proj_name = self.expect_str_or_ident()?;
                    let proj_query = self.capture_balanced_parens_text()?;
                    projections.push(ClickHouseProjectionSpec {
                        name: proj_name,
                        query: proj_query,
                    });
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    }
                    continue;
                }
                // Inline table-level `CONSTRAINT ...` or `PRIMARY KEY (...)`
                if self.eat_kw("CONSTRAINT")
                    || (self.peek_kw("PRIMARY") && self.peek_kw_at(1, "KEY"))
                {
                    let mut depth = 0usize;
                    while !matches!(self.peek(), Token::Eof) {
                        if depth == 0 && matches!(self.peek(), Token::Comma | Token::RParen) {
                            break;
                        }
                        match self.advance() {
                            Token::LParen => depth += 1,
                            Token::RParen => depth = depth.saturating_sub(1),
                            _ => {}
                        }
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    }
                    continue;
                }
                let col_name = self.expect_str_or_ident()?;
                let raw_type = self.parse_clickhouse_type()?;
                let mut primary_key = false;
                let mut not_null = false;
                let mut default_expr: Option<Expr> = None;
                let mut materialized_expr: Option<Expr> = None;
                let mut alias_expr: Option<Expr> = None;
                let mut codec: Option<String> = None;
                let mut comment: Option<String> = None;
                let mut col_ttl: Option<String> = None;
                let mut encryption: Option<ColumnEncryption> = None;

                if is_clickhouse_specific_type(&raw_type) {
                    any_ch_col_feature = true;
                }
                loop {
                    if self.eat_kw("PRIMARY") {
                        self.expect_kw("KEY")?;
                        primary_key = true;
                        not_null = true;
                    } else if self.eat_kw("NOT") {
                        self.expect_kw("NULL")?;
                        not_null = true;
                    } else if self.eat_kw("NULL") {
                        // Nullable modifier
                    } else if self.eat_kw("DEFAULT") {
                        any_ch_col_feature = true;
                        default_expr = Some(self.parse_expr()?);
                    } else if self.eat_kw("MATERIALIZED") {
                        any_ch_col_feature = true;
                        materialized_expr = Some(self.parse_expr()?);
                    } else if self.eat_kw("ALIAS") {
                        any_ch_col_feature = true;
                        alias_expr = Some(self.parse_expr()?);
                    } else if self.eat_kw("EPHEMERAL") {
                        any_ch_col_feature = true;
                        if !matches!(self.peek(), Token::Comma | Token::RParen | Token::Eof)
                            && !self.peek_kw("CODEC")
                            && !self.peek_kw("COMMENT")
                            && !self.peek_kw("TTL")
                            && !self.peek_kw("ENCRYPTED")
                        {
                            let _ = self.parse_expr()?;
                        }
                    } else if self.eat_kw("CODEC") {
                        any_ch_col_feature = true;
                        if matches!(self.peek(), Token::LParen) {
                            codec = Some(self.capture_balanced_parens_text()?);
                        }
                    } else if self.eat_kw("TTL") {
                        any_ch_col_feature = true;
                        col_ttl = Some(self.parse_column_ttl_clause()?);
                    } else if self.eat_kw("ENCRYPTED") {
                        any_ch_col_feature = true;
                        if self.eat_kw("WITH") {
                            self.expect_kw("KEY")?;
                            let key_name = self.expect_str_or_ident()?;
                            encryption = Some(ColumnEncryption::NamedKey(key_name));
                        } else {
                            encryption = Some(ColumnEncryption::DatabaseKey);
                        }
                    } else if self.eat_kw("COMMENT") {
                        any_ch_col_feature = true;
                        comment = Some(self.expect_str_or_ident()?);
                    } else {
                        break;
                    }
                }

                legacy_cols.push(ColumnDef {
                    name: col_name.clone(),
                    col_type: raw_type.to_ascii_uppercase(),
                    primary_key,
                    not_null,
                });
                ch_cols.push(ClickHouseColSpec {
                    name: col_name,
                    ch_type: raw_type,
                    default_expr,
                    materialized_expr,
                    alias_expr,
                    codec,
                    comment,
                    ttl: col_ttl,
                    encryption,
                });
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' closing CREATE TABLE".into()));
            }

            let mut engine: Option<ClickHouseTableEngineSpec> = None;
            let mut partition_by: Option<String> = None;
            let mut primary_key: Vec<String> = Vec::new();
            let mut order_by: Vec<String> = Vec::new();
            let mut ttl: Option<String> = None;
            let mut settings: Vec<(String, String)> = Vec::new();
            let mut comment: Option<String> = None;
            let mut allow_extra_columns: Option<bool> = None;
            let mut has_ch_table_clause = false;

            loop {
                if self.eat_kw("ENGINE") {
                    has_ch_table_clause = true;
                    let _ = matches!(self.peek(), Token::Eq).then(|| self.advance());
                    let eng_name = self.expect_str_or_ident()?;
                    let mut eng_args: Vec<String> = Vec::new();
                    if matches!(self.peek(), Token::LParen) {
                        self.advance();
                        if !matches!(self.peek(), Token::RParen) {
                            loop {
                                if matches!(self.peek(), Token::LParen) {
                                    // Tuple argument e.g. `SummingMergeTree((a, b))`
                                    let inner = self.capture_balanced_parens_text()?;
                                    for part in inner.split(',') {
                                        let p = part.trim().trim_matches('\'').trim_matches('"');
                                        if !p.is_empty() {
                                            eng_args.push(p.to_string());
                                        }
                                    }
                                } else {
                                    eng_args.push(self.expect_str_or_ident()?);
                                }
                                if matches!(self.peek(), Token::Comma) {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' closing ENGINE(...)".into(),
                            ));
                        }
                    }
                    let eng_low = eng_name.to_ascii_lowercase();
                    // Replicated*MergeTree engines take (zk_path, replica_name, ...) as their first 2 args.
                    let param_offset = if eng_low.starts_with("replicated") { 2 } else { 0 };
                    engine = Some(if eng_low.contains("replacingmergetree") {
                        ClickHouseTableEngineSpec::ReplacingMergeTree {
                            version_col: eng_args.get(param_offset).cloned(),
                            is_deleted_col: eng_args.get(param_offset + 1).cloned(),
                        }
                    } else if eng_low.contains("aggregatingmergetree") {
                        ClickHouseTableEngineSpec::AggregatingMergeTree
                    } else if eng_low.contains("summingmergetree") {
                        let cols = if eng_args.len() > param_offset {
                            eng_args[param_offset..].to_vec()
                        } else {
                            Vec::new()
                        };
                        ClickHouseTableEngineSpec::SummingMergeTree { cols }
                    } else if eng_low.contains("versionedcollapsingmergetree") {
                        let sign_col = eng_args
                            .get(param_offset)
                            .cloned()
                            .unwrap_or_else(|| "sign".into());
                        let version_col = eng_args
                            .get(param_offset + 1)
                            .cloned()
                            .unwrap_or_else(|| "version".into());
                        ClickHouseTableEngineSpec::VersionedCollapsingMergeTree {
                            sign_col,
                            version_col,
                        }
                    } else if eng_low.contains("collapsingmergetree") {
                        let sign_col = eng_args
                            .get(param_offset)
                            .cloned()
                            .unwrap_or_else(|| "sign".into());
                        ClickHouseTableEngineSpec::CollapsingMergeTree { sign_col }
                    } else {
                        ClickHouseTableEngineSpec::MergeTree
                    });
                } else if self.eat_kw("ORDER") {
                    has_ch_table_clause = true;
                    self.expect_kw("BY")?;
                    order_by = self.parse_key_list()?;
                } else if self.eat_kw("PRIMARY") {
                    has_ch_table_clause = true;
                    self.expect_kw("KEY")?;
                    primary_key = self.parse_key_list()?;
                } else if self.eat_kw("PARTITION") {
                    has_ch_table_clause = true;
                    self.expect_kw("BY")?;
                    let pb = self.parse_partition_by_sql()?;
                    if !pb.is_empty() {
                        partition_by = Some(pb);
                    }
                } else if self.eat_kw("SAMPLE") {
                    has_ch_table_clause = true;
                    self.expect_kw("BY")?;
                    let _ = self.parse_expr()?;
                } else if self.eat_kw("TTL") {
                    has_ch_table_clause = true;
                    ttl = Some(self.parse_table_ttl_clause()?);
                } else if self.eat_kw("SETTINGS") {
                    has_ch_table_clause = true;
                    for (k, v) in self.parse_clickhouse_settings_map()? {
                        if k.eq_ignore_ascii_case("allow_extra_columns") {
                            let v_low = v.trim().to_ascii_lowercase();
                            allow_extra_columns =
                                Some(matches!(v_low.as_str(), "1" | "true" | "yes" | "on"));
                        }
                        settings.push((k, v));
                    }
                } else if self.eat_kw("COMMENT") {
                    has_ch_table_clause = true;
                    comment = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }

            if order_by.is_empty() && !primary_key.is_empty() {
                order_by = primary_key.clone();
            }

            if has_ch_table_clause || if_not_exists || any_ch_col_feature || database.is_some() {
                return Ok(Statement::CreateCustomTable {
                    database,
                    name,
                    if_not_exists,
                    columns: ch_cols,
                    engine: engine.unwrap_or(ClickHouseTableEngineSpec::MergeTree),
                    partition_by,
                    primary_key,
                    order_by,
                    ttl,
                    settings,
                    comment,
                    indexes,
                    projections,
                    allow_extra_columns,
                });
            }
            return Ok(Statement::CreateTable {
                name,
                columns: legacy_cols,
            });
        }
        if self.eat_kw("INDEX") {
            let index_name = self.expect_str_or_ident()?;
            self.expect_kw("ON")?;
            let table_name = self.expect_str_or_ident()?;
            if !matches!(self.advance(), Token::LParen) {
                return Err(DbError::QueryParse("expected '(' in CREATE INDEX".into()));
            }
            let column_name = self.expect_str_or_ident()?;
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' in CREATE INDEX".into()));
            }
            let index_kind = if self.eat_kw("USING") {
                self.expect_str_or_ident()?.to_ascii_uppercase()
            } else {
                "HASH".into()
            };
            return Ok(Statement::CreateIndex {
                index_name,
                table_name,
                column_name,
                index_kind,
            });
        }
        if self.eat_kw("ROLE") {
            let role_name = self.expect_str_or_ident()?;
            let mut is_superuser = false;
            let mut can_write = false;
            let mut api_key = None;
            loop {
                if self.eat_kw("SUPERUSER") {
                    is_superuser = true;
                    can_write = true;
                } else if self.eat_kw("WRITE") {
                    can_write = true;
                } else if self.eat_kw("API_KEY") {
                    api_key = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::CreateRole {
                role_name,
                is_superuser,
                can_write,
                api_key,
            });
        }
        if self.eat_kw("POLICY") {
            let policy_name = self.expect_str_or_ident()?;
            self.expect_kw("ON")?;
            let table_name = self.expect_str_or_ident()?;
            self.expect_kw("FOR")?;
            let role_name = self.expect_str_or_ident()?;
            self.expect_kw("USING")?;
            let wrapped = matches!(self.peek(), Token::LParen);
            if wrapped {
                self.advance();
            }
            let filter_column = self.expect_str_or_ident()?;
            if !matches!(self.advance(), Token::Eq) {
                return Err(DbError::QueryParse("expected '=' in CREATE POLICY USING".into()));
            }
            let filter_value = self.expect_str_or_ident()?;
            if wrapped && matches!(self.peek(), Token::RParen) {
                self.advance();
            }
            return Ok(Statement::CreatePolicy {
                policy_name,
                table_name,
                role_name,
                filter_column,
                filter_value,
            });
        }
        if self.eat_kw("ENCRYPTION") {
            self.expect_kw("KEY")?;
            let name = self.expect_str_or_ident()?;
            let mut cipher = None;
            let mut secret = None;
            loop {
                if cipher.is_none() && self.eat_kw("USING") {
                    self.expect_kw("CIPHER")?;
                    cipher = Some(self.expect_str_or_ident()?);
                } else if secret.is_none() && self.eat_kw("FROM") {
                    self.expect_kw("SECRET")?;
                    secret = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::CreateEncryptionKey {
                name,
                cipher,
                secret,
            });
        }
        if self.eat_kw("BRANCH") {
            let name = self.expect_str_or_ident()?;
            let mut parent = None;
            let mut description = String::new();
            let mut tenant = None;
            loop {
                if self.eat_kw("FROM") {
                    parent = Some(self.expect_str_or_ident()?);
                } else if self.eat_kw("DESCRIPTION") {
                    description = self.expect_str_or_ident()?;
                    if description.len() > 4096 {
                        return Err(DbError::QueryParse(
                            "CREATE BRANCH DESCRIPTION exceeds maximum length of 4096 bytes".into(),
                        ));
                    }
                } else if self.eat_kw("TENANT") {
                    tenant = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::CreateBranch {
                name,
                parent,
                description,
                tenant,
            });
        }
        if self.eat_kw("CONTINUOUS") {
            self.expect_kw("ALERT")?;
            let if_not_exists = self.parse_if_not_exists()?;
            let name = self.expect_str_or_ident()?;
            self.expect_kw("ON")?;
            let metric = self.expect_str_or_ident()?;
            self.expect_kw("CONDITION")?;
            let condition_type = self.expect_str_or_ident()?;
            let mut threshold = 0.0f64;
            let mut has_threshold = false;
            let mut severity = None;
            let mut cooldown_ms = None;
            let mut webhook_url = None;
            let mut tenant = None;
            loop {
                if !has_threshold && self.eat_kw("THRESHOLD") {
                    threshold = self.expect_finite_f64("THRESHOLD", true)?;
                    has_threshold = true;
                } else if severity.is_none() && self.eat_kw("SEVERITY") {
                    severity = Some(self.expect_str_or_ident()?);
                } else if cooldown_ms.is_none() && self.eat_kw("COOLDOWN_MS") {
                    cooldown_ms =
                        Some(self.expect_bounded_usize("COOLDOWN_MS", 0, 86_400_000)? as u64);
                } else if webhook_url.is_none() && self.eat_kw("WEBHOOK") {
                    webhook_url = Some(self.expect_str_or_ident()?);
                } else if tenant.is_none() && self.eat_kw("TENANT") {
                    tenant = Some(self.expect_str_or_ident()?);
                } else {
                    break;
                }
            }
            return Ok(Statement::CreateContinuousAlert {
                name,
                metric,
                condition_type,
                threshold,
                severity,
                cooldown_ms,
                webhook_url,
                tenant,
                if_not_exists,
            });
        }
        if self.eat_kw("TRIGGER") {
            let trigger_name = self.expect_str_or_ident()?;
            self.expect_kw("ON")?;
            let table_name = self.expect_str_or_ident()?;
            self.expect_kw("WHEN")?;
            let field_name = self.expect_str_or_ident()?;
            if !matches!(self.advance(), Token::Eq) {
                return Err(DbError::QueryParse("expected '=' in CREATE TRIGGER WHEN".into()));
            }
            let expected_value = self.expect_str_or_ident()?;
            self.expect_kw("NOTIFY")?;
            let notify_channel = self.expect_str_or_ident()?;
            return Ok(Statement::CreateTrigger {
                trigger_name,
                table_name,
                field_name,
                expected_value,
                notify_channel,
            });
        }
        Err(DbError::QueryParse(format!(
            "unsupported CREATE statement near {:?}",
            self.peek()
        )))
    }

    fn parse_dotted_ident(&mut self) -> Result<String> {
        let mut s = self.expect_str_or_ident()?;
        while matches!(self.peek(), Token::Dot) {
            self.advance();
            let part = self.expect_str_or_ident()?;
            s.push('.');
            s.push_str(&part);
        }
        Ok(s)
    }

    fn parse_rollup_bucket_ns(&mut self) -> Result<u64> {
        fn unit_multiplier(unit: &str) -> Option<u64> {
            match unit.trim().to_ascii_lowercase().as_str() {
                "ns" | "nanosecond" | "nanoseconds" => Some(1),
                "us" | "microsecond" | "microseconds" => Some(1_000),
                "ms" | "millisecond" | "milliseconds" => Some(1_000_000),
                "s" | "sec" | "secs" | "second" | "seconds" => Some(1_000_000_000),
                "m" | "min" | "mins" | "minute" | "minutes" => Some(60_000_000_000),
                "h" | "hr" | "hrs" | "hour" | "hours" => Some(3_600_000_000_000),
                "d" | "day" | "days" => Some(86_400_000_000_000),
                _ => None,
            }
        }
        match self.advance() {
            Token::IntLit(n) => {
                if n <= 0 {
                    return Err(DbError::InvalidArgument(
                        "CREATE ROLLUP VIEW BUCKET duration must be > 0".into(),
                    ));
                }
                let mult = if let Token::Ident(u) = self.peek()
                    && let Some(m) = unit_multiplier(u)
                {
                    self.advance();
                    m
                } else {
                    1_000_000_000
                };
                (n as u64)
                    .checked_mul(mult)
                    .ok_or_else(|| DbError::InvalidArgument("BUCKET duration overflows u64".into()))
            }
            Token::StringLit(s) => {
                let trimmed = s.trim();
                let split = trimmed
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(trimmed.len());
                let (num_str, unit_str) = trimmed.split_at(split);
                let n: u64 = num_str.parse().map_err(|_| {
                    DbError::QueryParse(format!("invalid BUCKET duration '{trimmed}'"))
                })?;
                if n == 0 {
                    return Err(DbError::InvalidArgument(
                        "CREATE ROLLUP VIEW BUCKET duration must be > 0".into(),
                    ));
                }
                let mult = if unit_str.trim().is_empty() {
                    1_000_000_000
                } else {
                    unit_multiplier(unit_str).ok_or_else(|| {
                        DbError::QueryParse(format!(
                            "unknown BUCKET duration unit '{}' in '{trimmed}'",
                            unit_str.trim()
                        ))
                    })?
                };
                n.checked_mul(mult)
                    .ok_or_else(|| DbError::InvalidArgument("BUCKET duration overflows u64".into()))
            }
            other => Err(DbError::QueryParse(format!(
                "expected duration after BUCKET (e.g. 60s, 5m, 1h), found {other:?}"
            ))),
        }
    }

    fn parse_rollup_metric_spec(
        &mut self,
    ) -> Result<crate::streaming::incremental_mv::RollupMetricSpec> {
        use crate::streaming::incremental_mv::RollupMetricSpec;
        let func = self.expect_str_or_ident()?.to_ascii_uppercase();
        let mut spec = match func.as_str() {
            "COUNT" => {
                if matches!(self.peek(), Token::LParen) {
                    self.advance();
                    if matches!(self.peek(), Token::Star) {
                        self.advance();
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' after COUNT(*)".into(),
                            ));
                        }
                        RollupMetricSpec::count()
                    } else if self.eat_kw("DISTINCT") {
                        let field = self.parse_dotted_ident()?;
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' after COUNT(DISTINCT <field>)".into(),
                            ));
                        }
                        RollupMetricSpec::uniq_hll(field)
                    } else {
                        let _ = self.advance();
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' after COUNT(...)".into(),
                            ));
                        }
                        RollupMetricSpec::count()
                    }
                } else {
                    RollupMetricSpec::count()
                }
            }
            "SUM" | "MIN" | "MAX" | "AVG" | "HLL" | "UNIQ" | "COUNT_DISTINCT" => {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(format!(
                        "expected '(' after {func} in ROLLUP VIEW METRICS"
                    )));
                }
                let field = self.parse_dotted_ident()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(format!(
                        "expected ')' after {func}({field})"
                    )));
                }
                match func.as_str() {
                    "SUM" => RollupMetricSpec::sum(field),
                    "MIN" => RollupMetricSpec::min(field),
                    "MAX" => RollupMetricSpec::max(field),
                    "AVG" => RollupMetricSpec::avg(field),
                    _ => RollupMetricSpec::uniq_hll(field),
                }
            }
            "DDSKETCH" | "QUANTILE" | "QUANTILES" => {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(format!(
                        "expected '(' after {func} in ROLLUP VIEW METRICS"
                    )));
                }
                let field = self.parse_dotted_ident()?;
                let alpha = if matches!(self.peek(), Token::Comma) {
                    self.advance();
                    let a = self.expect_finite_f64("DDSKETCH alpha", false)?;
                    if !(0.0001..0.5).contains(&a) {
                        return Err(DbError::InvalidArgument(format!(
                            "DDSKETCH alpha must be in (0.0001, 0.5), got {a}"
                        )));
                    }
                    a
                } else {
                    0.005
                };
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(format!(
                        "expected ')' after {func}({field})"
                    )));
                }
                let alias = format!("quantiles_{field}");
                RollupMetricSpec::QuantileDDSketch {
                    field,
                    alias,
                    alpha,
                }
            }
            other => {
                return Err(DbError::QueryParse(format!(
                    "unsupported ROLLUP VIEW metric '{other}' (expected COUNT, SUM, MIN, MAX, AVG, DDSKETCH, HLL)"
                )));
            }
        };
        if self.eat_kw("AS") {
            let custom_alias = self.expect_str_or_ident()?;
            match &mut spec {
                RollupMetricSpec::Count { alias }
                | RollupMetricSpec::Sum { alias, .. }
                | RollupMetricSpec::Min { alias, .. }
                | RollupMetricSpec::Max { alias, .. }
                | RollupMetricSpec::Avg { alias, .. }
                | RollupMetricSpec::QuantileDDSketch { alias, .. }
                | RollupMetricSpec::UniqHll { alias, .. } => *alias = custom_alias,
            }
        }
        Ok(spec)
    }

    fn parse_rollup_where_filters(
        &mut self,
    ) -> Result<Vec<crate::streaming::incremental_mv::RollupFilter>> {
        use crate::streaming::incremental_mv::RollupFilter;
        let mut filters = Vec::new();
        loop {
            let field = self.parse_dotted_ident()?;
            let flt = if self.eat_kw("IN") {
                if !matches!(self.advance(), Token::LParen) {
                    return Err(DbError::QueryParse(
                        "expected '(' after IN in ROLLUP VIEW WHERE".into(),
                    ));
                }
                let mut values = Vec::new();
                while !matches!(self.peek(), Token::RParen | Token::Eof) {
                    values.push(self.expect_str_or_ident()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' after IN (...) in ROLLUP VIEW WHERE".into(),
                    ));
                }
                RollupFilter::In { field, values }
            } else {
                match self.peek() {
                    Token::Eq => {
                        self.advance();
                        let val = self.expect_str_or_ident()?;
                        RollupFilter::Eq { field, value: val }
                    }
                    Token::Neq => {
                        self.advance();
                        let val = self.expect_str_or_ident()?;
                        RollupFilter::NotEq { field, value: val }
                    }
                    Token::Gt => {
                        self.advance();
                        let v = self.expect_finite_f64("WHERE > value", true)?;
                        RollupFilter::Gt { field, value: v }
                    }
                    Token::Ge => {
                        self.advance();
                        let v = self.expect_finite_f64("WHERE >= value", true)?;
                        RollupFilter::Gte { field, value: v }
                    }
                    Token::Lt => {
                        self.advance();
                        let v = self.expect_finite_f64("WHERE < value", true)?;
                        RollupFilter::Lt { field, value: v }
                    }
                    Token::Le => {
                        self.advance();
                        let v = self.expect_finite_f64("WHERE <= value", true)?;
                        RollupFilter::Lte { field, value: v }
                    }
                    other => {
                        return Err(DbError::QueryParse(format!(
                            "expected comparison operator in ROLLUP VIEW WHERE, found {other:?}"
                        )));
                    }
                }
            };
            filters.push(flt);
            if !self.eat_kw("AND") {
                break;
            }
        }
        Ok(filters)
    }

    fn parse_create_rollup_view_body(
        &mut self,
        name: String,
        if_not_exists: bool,
    ) -> Result<Statement> {
        let mut tenant: Option<String> = None;
        let mut time_bucket_ns: Option<u64> = None;
        let mut group_by_fields: Vec<String> = Vec::new();
        let mut where_filters = Vec::new();
        let mut metrics = Vec::new();
        let mut max_groups_per_view: Option<usize> = None;

        loop {
            if self.eat_kw("BUCKET") {
                time_bucket_ns = Some(self.parse_rollup_bucket_ns()?);
            } else if self.eat_kw("GROUP") {
                self.expect_kw("BY")?;
                loop {
                    group_by_fields.push(self.parse_dotted_ident()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            } else if self.eat_kw("WHERE") {
                where_filters.extend(self.parse_rollup_where_filters()?);
            } else if self.eat_kw("METRICS") || self.eat_kw("METRIC") {
                loop {
                    metrics.push(self.parse_rollup_metric_spec()?);
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            } else if self.eat_kw("TENANT") {
                tenant = Some(self.expect_str_or_ident()?);
            } else if self.eat_kw("MAX_GROUPS") {
                max_groups_per_view =
                    Some(self.expect_bounded_usize("MAX_GROUPS", 1, 10_000_000)?);
            } else {
                break;
            }
        }

        let bucket_ns = time_bucket_ns.ok_or_else(|| {
            DbError::QueryParse(
                "CREATE ROLLUP VIEW requires BUCKET <duration> (e.g. BUCKET 60s)".into(),
            )
        })?;
        if metrics.is_empty() {
            return Err(DbError::QueryParse(
                "CREATE ROLLUP VIEW requires METRICS <spec, ...> (e.g. METRICS COUNT, SUM(cost_usd))"
                    .into(),
            ));
        }

        Ok(Statement::CreateRollupView {
            name,
            if_not_exists,
            tenant,
            time_bucket_ns: bucket_ns,
            group_by_fields,
            where_filters,
            metrics,
            max_groups_per_view,
        })
    }

    fn parse_alter_table_stmt(&mut self) -> Result<Statement> {
        const MAX_ALTER_ACTIONS: usize = 256;
        const MAX_COL_MODIFIERS: usize = 32;
        const MAX_UPDATE_ASSIGNMENTS: usize = 256;
        self.enter_depth()?;
        let res = (|| -> Result<Statement> {
        self.expect_kw("TABLE")?;
        let table = self.parse_qualified_table_ident()?;
        self.skip_optional_on_cluster()?;
        let mut actions = Vec::new();
        loop {
            if actions.len() >= MAX_ALTER_ACTIONS {
                return Err(DbError::QueryParse(
                    "excessive ALTER TABLE actions in single statement (max 256)".into(),
                ));
            }
            let action = if self.eat_kw("ADD") {
                if self.eat_kw("INDEX") {
                    let if_not_exists = self.parse_if_not_exists()?;
                    let index = self.parse_clickhouse_index_spec()?;
                    if self.eat_kw("FIRST") {
                        // optional positioning
                    } else if self.eat_kw("AFTER") {
                        let _ = self.expect_str_or_ident()?;
                    }
                    AlterTableAction::AddIndex {
                        if_not_exists,
                        index,
                    }
                } else if self.eat_kw("PROJECTION") {
                    let if_not_exists = self.parse_if_not_exists()?;
                    let proj_name = self.expect_str_or_ident()?;
                    let proj_query = self.capture_balanced_parens_text()?;
                    AlterTableAction::AddProjection {
                        if_not_exists,
                        projection: ClickHouseProjectionSpec {
                            name: proj_name,
                            query: proj_query,
                        },
                    }
                } else {
                    let _ = self.eat_kw("COLUMN");
                    let if_not_exists = self.parse_if_not_exists()?;
                    let col_name = self.expect_str_or_ident()?;
                    let ch_type = self.parse_clickhouse_type()?;
                    let mut primary_key = false;
                    let mut not_null = false;
                    let mut default_expr: Option<Expr> = None;
                    let mut materialized_expr: Option<Expr> = None;
                    let mut alias_expr: Option<Expr> = None;
                    let mut codec: Option<String> = None;
                    let mut comment: Option<String> = None;
                    let mut col_ttl: Option<String> = None;
                    let mut encryption: Option<ColumnEncryption> = None;
                    let mut position = AlterColumnPosition::End;
                    let mut mod_count = 0usize;
                    loop {
                        if mod_count >= MAX_COL_MODIFIERS {
                            return Err(DbError::QueryParse(
                                "excessive column modifiers in ALTER TABLE ADD COLUMN (max 32)"
                                    .into(),
                            ));
                        }
                        if self.eat_kw("PRIMARY") {
                            self.expect_kw("KEY")?;
                            primary_key = true;
                            not_null = true;
                        } else if self.eat_kw("NOT") {
                            self.expect_kw("NULL")?;
                            not_null = true;
                        } else if self.eat_kw("NULL") {
                            // Nullable modifier
                        } else if self.eat_kw("DEFAULT") {
                            default_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("MATERIALIZED") {
                            materialized_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("ALIAS") {
                            alias_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("EPHEMERAL") {
                            if !matches!(self.peek(), Token::Comma | Token::Semicolon | Token::Eof)
                                && !self.peek_kw("CODEC")
                                && !self.peek_kw("COMMENT")
                                && !self.peek_kw("TTL")
                                && !self.peek_kw("ENCRYPTED")
                                && !self.peek_kw("FIRST")
                                && !self.peek_kw("AFTER")
                            {
                                let _ = self.parse_expr()?;
                            }
                        } else if self.eat_kw("CODEC") {
                            if !matches!(self.peek(), Token::LParen) {
                                return Err(DbError::QueryParse(
                                    "expected '(' after CODEC in ALTER TABLE ADD COLUMN".into(),
                                ));
                            }
                            codec = Some(self.capture_balanced_parens_text()?);
                        } else if self.eat_kw("TTL") {
                            col_ttl = Some(self.parse_column_ttl_clause()?);
                        } else if self.eat_kw("ENCRYPTED") {
                            if self.eat_kw("WITH") {
                                self.expect_kw("KEY")?;
                                let key_name = self.expect_str_or_ident()?;
                                encryption = Some(ColumnEncryption::NamedKey(key_name));
                            } else {
                                encryption = Some(ColumnEncryption::DatabaseKey);
                            }
                        } else if self.eat_kw("COMMENT") {
                            comment = Some(self.expect_str_or_ident()?);
                        } else if self.eat_kw("FIRST") {
                            position = AlterColumnPosition::First;
                        } else if self.eat_kw("AFTER") {
                            let after_col = self.expect_str_or_ident()?;
                            position = AlterColumnPosition::After(after_col);
                        } else {
                            break;
                        }
                        mod_count += 1;
                    }
                    AlterTableAction::AddColumn {
                        if_not_exists,
                        column: ClickHouseColSpec {
                            name: col_name,
                            ch_type,
                            default_expr,
                            materialized_expr,
                            alias_expr,
                            codec,
                            comment,
                            ttl: col_ttl,
                            encryption,
                        },
                        primary_key,
                        not_null,
                        position,
                    }
                }
            } else if self.eat_kw("DROP") {
                if self.eat_kw("INDEX") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    AlterTableAction::DropIndex { if_exists, name }
                } else if self.eat_kw("PROJECTION") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    AlterTableAction::DropProjection { if_exists, name }
                } else {
                    let _ = self.eat_kw("COLUMN");
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    AlterTableAction::DropColumn { if_exists, name }
                }
            } else if self.eat_kw("MATERIALIZE") {
                if self.eat_kw("INDEX") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    let partition = if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        Some(expr_to_group_label(&self.parse_expr()?))
                    } else {
                        None
                    };
                    AlterTableAction::MaterializeIndex {
                        if_exists,
                        name,
                        partition,
                    }
                } else if self.eat_kw("PROJECTION") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    let partition = if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        Some(expr_to_group_label(&self.parse_expr()?))
                    } else {
                        None
                    };
                    AlterTableAction::MaterializeProjection {
                        if_exists,
                        name,
                        partition,
                    }
                } else if self.eat_kw("TTL") {
                    if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        let _ = self.parse_expr()?;
                    }
                    AlterTableAction::ModifySetting {
                        settings: Vec::new(),
                    }
                } else {
                    return Err(DbError::QueryParse(format!(
                        "expected INDEX, PROJECTION, or TTL after MATERIALIZE, found {:?}",
                        self.peek()
                    )));
                }
            } else if self.eat_kw("MODIFY") {
                if self.eat_kw("TTL") {
                    let ttl = self.parse_table_ttl_clause()?;
                    if ttl.trim().is_empty() {
                        return Err(DbError::QueryParse(
                            "expected TTL expression after MODIFY TTL".into(),
                        ));
                    }
                    AlterTableAction::ModifyTtl { ttl }
                } else if self.eat_kw("SETTING") || self.eat_kw("SETTINGS") {
                    let settings = self.parse_clickhouse_settings_map()?;
                    AlterTableAction::ModifySetting { settings }
                } else if self.eat_kw("COMMENT") {
                    let comment = self.expect_str_or_ident()?;
                    AlterTableAction::ModifyComment { comment }
                } else {
                    let _ = self.eat_kw("COLUMN");
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    let ch_type = self.parse_clickhouse_type()?;
                    let mut default_expr: Option<Expr> = None;
                    let mut materialized_expr: Option<Expr> = None;
                    let mut alias_expr: Option<Expr> = None;
                    let mut codec: Option<String> = None;
                    let mut comment: Option<String> = None;
                    let mut col_ttl: Option<String> = None;
                    let mut mod_count = 0usize;
                    loop {
                        if mod_count >= MAX_COL_MODIFIERS {
                            return Err(DbError::QueryParse(
                                "excessive column modifiers in ALTER TABLE MODIFY COLUMN (max 32)"
                                    .into(),
                            ));
                        }
                        if self.eat_kw("NOT") {
                            self.expect_kw("NULL")?;
                        } else if self.eat_kw("NULL") {
                            // Accepted
                        } else if self.eat_kw("DEFAULT") {
                            default_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("MATERIALIZED") {
                            materialized_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("ALIAS") {
                            alias_expr = Some(self.parse_expr()?);
                        } else if self.eat_kw("CODEC") {
                            if !matches!(self.peek(), Token::LParen) {
                                return Err(DbError::QueryParse(
                                    "expected '(' after CODEC in ALTER TABLE MODIFY COLUMN".into(),
                                ));
                            }
                            codec = Some(self.capture_balanced_parens_text()?);
                        } else if self.eat_kw("TTL") {
                            col_ttl = Some(self.parse_column_ttl_clause()?);
                        } else if self.eat_kw("COMMENT") {
                            comment = Some(self.expect_str_or_ident()?);
                        } else if self.eat_kw("REMOVE") {
                            let _ = self.expect_str_or_ident()?;
                        } else if self.eat_kw("FIRST") {
                            // Accepted
                        } else if self.eat_kw("AFTER") {
                            let _ = self.expect_str_or_ident()?;
                        } else {
                            break;
                        }
                        mod_count += 1;
                    }
                    AlterTableAction::ModifyColumn {
                        if_exists,
                        name,
                        ch_type,
                        default_expr,
                        materialized_expr,
                        alias_expr,
                        codec,
                        comment,
                        ttl: col_ttl,
                    }
                }
            } else if self.eat_kw("REMOVE") {
                self.expect_kw("TTL")?;
                AlterTableAction::RemoveTtl
            } else if self.eat_kw("RENAME") {
                let _ = self.eat_kw("COLUMN");
                let if_exists = self.parse_if_exists()?;
                let old_name = self.expect_str_or_ident()?;
                self.expect_kw("TO")?;
                let new_name = self.expect_str_or_ident()?;
                AlterTableAction::RenameColumn {
                    if_exists,
                    old_name,
                    new_name,
                }
            } else if self.eat_kw("CLEAR") {
                if self.eat_kw("INDEX") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    let partition = if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        Some(expr_to_group_label(&self.parse_expr()?))
                    } else {
                        None
                    };
                    AlterTableAction::ClearIndex {
                        if_exists,
                        name,
                        partition,
                    }
                } else if self.eat_kw("PROJECTION") {
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    let partition = if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        Some(expr_to_group_label(&self.parse_expr()?))
                    } else {
                        None
                    };
                    AlterTableAction::ClearProjection {
                        if_exists,
                        name,
                        partition,
                    }
                } else {
                    let _ = self.eat_kw("COLUMN");
                    let if_exists = self.parse_if_exists()?;
                    let name = self.expect_str_or_ident()?;
                    if self.eat_kw("IN") {
                        self.expect_kw("PARTITION")?;
                        let _ = self.parse_expr()?;
                    }
                    AlterTableAction::ClearColumn { if_exists, name }
                }
            } else if self.eat_kw("UPDATE") {
                let mut assignments = Vec::new();
                loop {
                    if assignments.len() >= MAX_UPDATE_ASSIGNMENTS {
                        return Err(DbError::QueryParse(
                            "excessive assignments in ALTER TABLE UPDATE (max 256)".into(),
                        ));
                    }
                    let col = self.expect_str_or_ident()?;
                    if !matches!(self.advance(), Token::Eq) {
                        return Err(DbError::QueryParse(
                            "expected '=' in ALTER TABLE UPDATE".into(),
                        ));
                    }
                    let val = self.parse_expr()?;
                    assignments.push((col, val));
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect_kw("WHERE")?;
                let where_clause = self.parse_expr()?;
                AlterTableAction::Update {
                    assignments,
                    where_clause,
                }
            } else if self.eat_kw("DELETE") {
                self.expect_kw("WHERE")?;
                let where_clause = self.parse_expr()?;
                AlterTableAction::DeleteWhere { where_clause }
            } else {
                return Err(DbError::QueryParse(format!(
                    "unsupported ALTER TABLE action near {:?}",
                    self.peek()
                )));
            };
            actions.push(action);
            if matches!(self.peek(), Token::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        if self.eat_kw("SETTINGS") {
            self.parse_clickhouse_settings()?;
        }
        Ok(Statement::AlterTable { table, actions })
        })();
        self.leave_depth();
        res
    }

    fn parse_group_or_order_col(&mut self) -> Result<String> {
        let mut col = self.expect_str_or_ident()?;
        while matches!(self.peek(), Token::Dot) {
            self.advance();
            let next = self.expect_str_or_ident()?;
            col.push('.');
            col.push_str(&next);
        }
        if matches!(self.peek(), Token::Arrow) {
            self.advance();
            let path = self.expect_str_or_ident()?;
            return Ok(format!("{}->{path}", normalize_map_column(&col)));
        }
        if matches!(self.peek(), Token::LBracket) {
            self.advance();
            let key = self.expect_str_or_ident()?;
            if !matches!(self.advance(), Token::RBracket) {
                return Err(DbError::QueryParse(
                    "expected ']' closing map subscript".into(),
                ));
            }
            return Ok(format!("{}->{key}", normalize_map_column(&col)));
        }
        Ok(col)
    }

    fn parse_dict_source_clause(&mut self) -> Result<ClickHouseDictSourceSpec> {
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse("expected '(' after SOURCE".into()));
        }
        let mut depth = 1usize;
        let mut tokens_inside = Vec::new();
        while depth > 0 {
            let tok = self.advance();
            match tok {
                Token::LParen => {
                    depth += 1;
                    tokens_inside.push(tok);
                }
                Token::RParen => {
                    depth -= 1;
                    if depth > 0 {
                        tokens_inside.push(tok);
                    }
                }
                Token::Eof => {
                    return Err(DbError::QueryParse("unterminated SOURCE(...)".into()));
                }
                other => tokens_inside.push(other),
            }
        }
        // Inspect tokens for TABLE <name> or PATH <file_path>
        for i in 0..tokens_inside.len() {
            if let Token::Ident(ref kw) = tokens_inside[i] {
                if kw.eq_ignore_ascii_case("TABLE") {
                    let mut j = i + 1;
                    if matches!(tokens_inside.get(j), Some(Token::LParen | Token::Eq)) {
                        j += 1;
                    }
                    if let Some(Token::StringLit(t) | Token::Ident(t)) = tokens_inside.get(j) {
                        return Ok(ClickHouseDictSourceSpec::Table(t.clone()));
                    }
                } else if kw.eq_ignore_ascii_case("PATH") || kw.eq_ignore_ascii_case("JSONFILE") {
                    let mut j = i + 1;
                    if matches!(tokens_inside.get(j), Some(Token::LParen | Token::Eq)) {
                        j += 1;
                    }
                    if let Some(Token::StringLit(p) | Token::Ident(p)) = tokens_inside.get(j) {
                        return Ok(ClickHouseDictSourceSpec::JsonFile(p.clone()));
                    }
                }
            }
        }
        Ok(ClickHouseDictSourceSpec::Inline)
    }

    fn parse_dict_layout_clause(&mut self) -> Result<String> {
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse("expected '(' after LAYOUT".into()));
        }
        let layout_name = self.expect_str_or_ident()?.to_ascii_uppercase();
        if matches!(self.peek(), Token::LParen) {
            self.skip_balanced_parens()?;
        }
        if !matches!(self.advance(), Token::RParen) {
            return Err(DbError::QueryParse("expected ')' closing LAYOUT(...)".into()));
        }
        Ok(layout_name)
    }

    fn parse_dict_lifetime_clause(&mut self) -> Result<u64> {
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse("expected '(' after LIFETIME".into()));
        }
        let mut secs: u64 = 60;
        let mut depth = 1usize;
        while depth > 0 {
            match self.advance() {
                Token::LParen => depth += 1,
                Token::RParen => depth -= 1,
                Token::IntLit(i) if i >= 0 => {
                    secs = i as u64;
                }
                Token::Eof => {
                    return Err(DbError::QueryParse("unterminated LIFETIME(...)".into()));
                }
                _ => {}
            }
        }
        Ok(secs)
    }

    fn parse_table_ref_with_raw(&mut self) -> Result<(TableRef, Option<String>)> {
        if matches!(self.peek(), Token::LParen) {
            self.advance();
            let sub = self.parse_select_with_ctes_and_set_ops()?;
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' closing subquery table".into()));
            }
            return Ok((TableRef::Subquery(Box::new(sub)), None));
        }
        let mut name = self.expect_str_or_ident()?;
        while matches!(self.peek(), Token::Dot) {
            self.advance();
            let part = self.expect_str_or_ident()?;
            name.push('.');
            name.push_str(&part);
        }
        if let Some((db_pfx, tbl)) = name.rsplit_once('.')
            && db_pfx.eq_ignore_ascii_case("system")
        {
            let sys_tbl = tbl.to_ascii_lowercase();
            let raw_sys = format!("system.{sys_tbl}");
            return Ok((TableRef::MaterializedView(raw_sys.clone()), Some(raw_sys)));
        }
        let bare_name = name
            .rsplit_once('.')
            .map(|(_, tbl)| tbl.to_string())
            .unwrap_or_else(|| name.clone());
        let raw_opt = Some(bare_name.clone());
        let tref = match bare_name.to_ascii_lowercase().as_str() {
            "spans" | "observations" | "tracer_observation_span" | "tracer_observation_span_v2" => {
                TableRef::Spans
            }
            "traces" | "tracer_trace" => TableRef::Traces,
            "conversations" | "sessions" | "trace_sessions" => TableRef::Conversations,
            "users" | "end_users" => TableRef::Users,
            "scores"
            | "eval_results"
            | "annotations"
            | "tracer_eval_logger"
            | "tracer_eval_logger_v2"
            | "model_hub_score" => TableRef::Scores,
            "datasets" => TableRef::Datasets,
            "dataset" => {
                if !matches!(self.peek(), Token::LParen) {
                    return Ok((TableRef::Datasets, raw_opt));
                }
                self.advance();
                let ds_name = self.expect_str_or_ident()?;
                let version = if matches!(self.peek(), Token::Comma) {
                    self.advance();
                    match self.advance() {
                        Token::IntLit(v) if v > 0 && v <= u32::MAX as i64 => Some(v as u32),
                        _ => None,
                    }
                } else {
                    None
                };
                if matches!(self.peek(), Token::RParen) {
                    self.advance();
                }
                return Ok((
                    TableRef::DatasetNamed {
                        name: ds_name,
                        version,
                    },
                    None,
                ));
            }
            "experiments" | "dataset_runs" => TableRef::Experiments,
            "experiment" => {
                if !matches!(self.peek(), Token::LParen) {
                    return Ok((TableRef::Experiments, raw_opt));
                }
                self.advance();
                let id = self.expect_str_or_ident()?;
                if matches!(self.peek(), Token::RParen) {
                    self.advance();
                }
                return Ok((TableRef::ExperimentNamed { id }, None));
            }
            "checkpoints" => TableRef::Checkpoints,
            "prompt_cache_stats" => TableRef::PromptCacheStats,
            "rollout_forest" => {
                let mut prompt_group = None;
                let mut project_id = None;
                let mut gamma = None;
                let mut gae_lambda = None;
                let mut method = None;
                let mut hydrate_top_k = None;
                if matches!(self.peek(), Token::LParen) {
                    self.advance();
                    while !matches!(self.peek(), Token::RParen | Token::Eof) {
                        let key = self.expect_str_or_ident()?.to_ascii_lowercase();
                        if !matches!(self.peek(), Token::Eq) {
                            return Err(DbError::QueryParse(format!(
                                "expected '=' after ROLLOUT_FOREST parameter '{key}'"
                            )));
                        }
                        self.advance();
                        match key.as_str() {
                            "prompt_group" | "group" | "group_id" => {
                                prompt_group = Some(self.expect_str_or_ident()?);
                            }
                            "project_id" | "project" => {
                                project_id = Some(self.expect_str_or_ident()?);
                            }
                            "gamma" => {
                                gamma = Some(self.expect_f64()?);
                            }
                            "gae_lambda" | "lambda" => {
                                gae_lambda = Some(self.expect_f64()?);
                            }
                            "method" => {
                                method = Some(self.expect_str_or_ident()?);
                            }
                            "hydrate_top_k" | "hydrate" => match self.advance() {
                                Token::IntLit(i) if i >= 0 => {
                                    hydrate_top_k = Some((i as usize).min(256));
                                }
                                other => {
                                    return Err(DbError::QueryParse(format!(
                                        "expected non-negative integer for hydrate_top_k, found {other:?}"
                                    )));
                                }
                            },
                            other => {
                                return Err(DbError::QueryParse(format!(
                                    "unknown ROLLOUT_FOREST parameter '{other}'"
                                )));
                            }
                        }
                        if matches!(self.peek(), Token::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse(
                            "expected ')' closing ROLLOUT_FOREST(...)".into(),
                        ));
                    }
                }
                TableRef::RolloutForest {
                    prompt_group,
                    project_id,
                    gamma,
                    gae_lambda,
                    method,
                    hydrate_top_k,
                }
            }
            "memories" => TableRef::Memories,
            "generations" => TableRef::Generations,
            "rl_signals" => TableRef::RlSignals,
            "sensor_frames" => TableRef::SensorFrames,
            "plans" => TableRef::Plans,
            "media_assets" | "media" => TableRef::MediaAssets,
            "computer_actions" | "computer_use" => TableRef::ComputerActions,
            "voice_sessions" | "calls" => TableRef::VoiceSessions,
            "voice_turns" => TableRef::VoiceTurns,
            "media_tracks" | "streams" => TableRef::MediaTracks,
            "storage_tiers" | "tiers" => TableRef::StorageTiers,
            "query_log" | "system.query_log" => TableRef::QueryLog,
            "table_stats" | "pg_stats" => TableRef::TableStats,
            "attribute_catalog" | "observed_attribute_keys" | "property_definition_catalog" => {
                TableRef::AttributeCatalog
            }
            "parquet" if matches!(self.peek(), Token::LParen) => {
                self.advance();
                let uri = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing parquet('<uri>') table function".into(),
                    ));
                }
                return Ok((TableRef::ExternalParquet { uri }, None));
            }
            "iceberg" if matches!(self.peek(), Token::LParen) => {
                self.advance();
                let uri = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing iceberg('<uri>') table function".into(),
                    ));
                }
                return Ok((TableRef::ExternalIceberg { uri }, None));
            }
            "rollup" if matches!(self.peek(), Token::LParen) => {
                self.advance();
                let view_name = self.expect_str_or_ident()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse(
                        "expected ')' closing rollup('<name>') table function".into(),
                    ));
                }
                return Ok((TableRef::RollupView { name: view_name }, None));
            }
            _ => TableRef::MaterializedView(bare_name),
        };
        Ok((tref, raw_opt))
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        self.enter_depth()?;
        let r = self.parse_or();
        self.leave_depth();
        r
    }

    fn parse_or(&mut self) -> Result<Expr> {
        let mut left = self.parse_and()?;
        while self.eat_kw("OR") {
            self.bump_expr_node()?;
            let right = self.parse_and()?;
            left = Expr::Binary {
                left: Box::new(left),
                op: BinOp::Or,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr> {
        let mut left = self.parse_not()?;
        while self.eat_kw("AND") {
            self.bump_expr_node()?;
            let right = self.parse_not()?;
            left = Expr::Binary {
                left: Box::new(left),
                op: BinOp::And,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr> {
        if self.eat_kw("NOT") {
            self.enter_depth()?;
            let inner = self.parse_not();
            self.leave_depth();
            return Ok(Expr::Not(Box::new(inner?)));
        }
        self.parse_comparison()
    }

    fn parse_comparison(&mut self) -> Result<Expr> {
        if self.eat_kw("MATCHES") {
            let q = self.expect_str_or_ident()?;
            return Ok(Expr::Matches(q));
        }
        if self.eat_kw("SIMILAR_TO") {
            let text = self.expect_str_or_ident()?;
            let top_k = if self.eat_kw("TOP") {
                match self.advance() {
                    Token::IntLit(i) if i > 0 => i.min(10_000) as usize,
                    _ => 20,
                }
            } else {
                20
            };
            return Ok(Expr::SimilarTo { text, top_k });
        }
        if self.eat_kw("TRAJECTORY") {
            let pat = self.expect_str_or_ident()?;
            return Ok(Expr::Trajectory(pat));
        }

        if self.eat_kw("EXISTS") {
            if !matches!(self.advance(), Token::LParen) {
                return Err(DbError::QueryParse("expected '(' after EXISTS".into()));
            }
            let sub = self.parse_select_with_ctes_and_set_ops()?;
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse("expected ')' closing EXISTS".into()));
            }
            return Ok(Expr::Exists(Box::new(sub)));
        }
        let left = self.parse_additive()?;

        if self.eat_kw("IS") {
            let negated = self.eat_kw("NOT");
            self.expect_kw("NULL")?;
            return Ok(Expr::IsNull {
                expr: Box::new(left),
                negated,
            });
        }
        // ClickHouse `GLOBAL [NOT] IN (...)`
        let has_global = self.eat_kw("GLOBAL");
        if self.eat_kw("IN") {
            return self.parse_in_rhs(left, false);
        }
        if has_global {
            if self.eat_kw("NOT") && self.eat_kw("IN") {
                return self.parse_in_rhs(left, true);
            }
            return Err(DbError::QueryParse(
                "expected IN or NOT IN after GLOBAL".into(),
            ));
        }
        if self.eat_kw("BETWEEN") {
            let low = self.parse_additive()?;
            self.expect_kw("AND")?;
            let high = self.parse_additive()?;
            return Ok(Expr::Between {
                expr: Box::new(left),
                low: Box::new(low),
                high: Box::new(high),
                negated: false,
            });
        }
        if self.eat_kw("NOT") {
            if self.eat_kw("BETWEEN") {
                let low = self.parse_additive()?;
                self.expect_kw("AND")?;
                let high = self.parse_additive()?;
                return Ok(Expr::Between {
                    expr: Box::new(left),
                    low: Box::new(low),
                    high: Box::new(high),
                    negated: true,
                });
            }
            let _ = self.eat_kw("GLOBAL");
            if self.eat_kw("IN") {
                return self.parse_in_rhs(left, true);
            }
            if self.eat_kw("LIKE") {
                let right = self.parse_additive()?;
                return Ok(Expr::Binary {
                    left: Box::new(left),
                    op: BinOp::NotLike,
                    right: Box::new(right),
                });
            }
            if self.eat_kw("ILIKE") {
                let right = self.parse_additive()?;
                return Ok(Expr::Binary {
                    left: Box::new(left),
                    op: BinOp::NotILike,
                    right: Box::new(right),
                });
            }
            if self.eat_kw("REGEXP") || self.eat_kw("RLIKE") {
                let right = self.parse_additive()?;
                return Ok(Expr::Binary {
                    left: Box::new(left),
                    op: BinOp::NotRegex,
                    right: Box::new(right),
                });
            }
            return Err(DbError::QueryParse(
                "expected BETWEEN, IN, LIKE, ILIKE, or REGEXP after NOT".into(),
            ));
        }
        if self.eat_kw("LIKE") {
            let right = self.parse_additive()?;
            return Ok(Expr::Binary {
                left: Box::new(left),
                op: BinOp::Like,
                right: Box::new(right),
            });
        }
        if self.eat_kw("ILIKE") {
            let right = self.parse_additive()?;
            return Ok(Expr::Binary {
                left: Box::new(left),
                op: BinOp::ILike,
                right: Box::new(right),
            });
        }
        if self.eat_kw("REGEXP") || self.eat_kw("RLIKE") {
            let right = self.parse_additive()?;
            return Ok(Expr::Binary {
                left: Box::new(left),
                op: BinOp::Regex,
                right: Box::new(right),
            });
        }

        let op = match self.peek() {
            Token::Eq => Some(BinOp::Eq),
            Token::Neq => Some(BinOp::Neq),
            Token::Lt => Some(BinOp::Lt),
            Token::Le => Some(BinOp::Le),
            Token::Gt => Some(BinOp::Gt),
            Token::Ge => Some(BinOp::Ge),
            Token::Regex => Some(BinOp::Regex),
            Token::IRegex => Some(BinOp::IRegex),
            Token::NotRegex => Some(BinOp::NotRegex),
            Token::NotIRegex => Some(BinOp::NotIRegex),
            _ => None,
        };
        if let Some(op) = op {
            self.advance();
            let right = self.parse_additive()?;
            return Ok(Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            });
        }

        Ok(left)
    }

    fn parse_in_rhs(&mut self, left: Expr, negated: bool) -> Result<Expr> {
        // ClickHouse also allows `x IN ['a', 'b']` (array literal) alongside `x IN (...)`!
        // Parse bracketed list with identical SQL 3VL NULL & case-sensitive semantics as `IN (...)`.
        let is_bracket = matches!(self.peek(), Token::LBracket);
        if is_bracket {
            self.advance();
            if matches!(self.peek(), Token::RBracket) {
                self.advance();
                return Ok(if negated {
                    Expr::NotInList {
                        expr: Box::new(left),
                        list: Vec::new(),
                    }
                } else {
                    Expr::InList {
                        expr: Box::new(left),
                        list: Vec::new(),
                    }
                });
            }
            let mut exprs = Vec::new();
            loop {
                exprs.push(self.parse_expr()?);
                if matches!(self.peek(), Token::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            if !matches!(self.advance(), Token::RBracket) {
                return Err(DbError::QueryParse("expected ']' closing IN list".into()));
            }
            if exprs.iter().all(|e| matches!(e, Expr::Literal(_))) {
                let list = exprs
                    .into_iter()
                    .map(|e| match e {
                        Expr::Literal(l) => l,
                        _ => unreachable!(),
                    })
                    .collect();
                return Ok(if negated {
                    Expr::NotInList {
                        expr: Box::new(left),
                        list,
                    }
                } else {
                    Expr::InList {
                        expr: Box::new(left),
                        list,
                    }
                });
            }
            let mut args = Vec::with_capacity(1 + exprs.len());
            args.push(left);
            args.extend(exprs);
            return Ok(Expr::Function {
                name: if negated {
                    "__NOT_IN_EXPR_LIST__".into()
                } else {
                    "__IN_EXPR_LIST__".into()
                },
                args,
            });
        }
        if !matches!(self.advance(), Token::LParen) {
            return Err(DbError::QueryParse(if negated {
                "expected '(' after NOT IN".into()
            } else {
                "expected '(' after IN".into()
            }));
        }
        if self.peek_kw("SELECT") || self.peek_kw("WITH") {
            let sub = self.parse_select_with_ctes_and_set_ops()?;
            if !matches!(self.advance(), Token::RParen) {
                return Err(DbError::QueryParse(
                    "expected ')' closing IN subquery".into(),
                ));
            }
            return Ok(if negated {
                Expr::NotInSubquery {
                    expr: Box::new(left),
                    subquery: Box::new(sub),
                }
            } else {
                Expr::InSubquery {
                    expr: Box::new(left),
                    subquery: Box::new(sub),
                }
            });
        }
        if matches!(self.peek(), Token::RParen) {
            self.advance();
            return Ok(if negated {
                Expr::NotInList {
                    expr: Box::new(left),
                    list: Vec::new(),
                }
            } else {
                Expr::InList {
                    expr: Box::new(left),
                    list: Vec::new(),
                }
            });
        }
        let mut exprs = Vec::new();
        loop {
            exprs.push(self.parse_expr()?);
            if matches!(self.peek(), Token::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        if !matches!(self.advance(), Token::RParen) {
            return Err(DbError::QueryParse("expected ')' closing IN list".into()));
        }
        if exprs.iter().all(|e| matches!(e, Expr::Literal(_))) {
            let list = exprs
                .into_iter()
                .map(|e| match e {
                    Expr::Literal(l) => l,
                    _ => unreachable!(),
                })
                .collect();
            return Ok(if negated {
                Expr::NotInList {
                    expr: Box::new(left),
                    list,
                }
            } else {
                Expr::InList {
                    expr: Box::new(left),
                    list,
                }
            });
        }
        let mut args = Vec::with_capacity(1 + exprs.len());
        args.push(left);
        args.extend(exprs);
        Ok(Expr::Function {
            name: if negated {
                "__NOT_IN_EXPR_LIST__".into()
            } else {
                "__IN_EXPR_LIST__".into()
            },
            args,
        })
    }

    fn parse_additive(&mut self) -> Result<Expr> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek() {
                Token::Plus => Some(BinOp::Add),
                Token::Minus => Some(BinOp::Sub),
                Token::Concat => Some(BinOp::Concat),
                _ => None,
            };
            let Some(op) = op else { break };
            self.bump_expr_node()?;
            self.advance();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Token::Star => Some(BinOp::Mul),
                Token::Slash => Some(BinOp::Div),
                Token::Percent => Some(BinOp::Mod),
                _ => None,
            };
            let Some(op) = op else { break };
            self.bump_expr_node()?;
            self.advance();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        if matches!(self.peek(), Token::Minus) {
            self.advance();
            self.enter_depth()?;
            let inner = self.parse_unary();
            self.leave_depth();
            return Ok(Expr::UnaryNeg(Box::new(inner?)));
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            // Tuple 1-based positional access: `expr.1`, `argMax(tuple(x), _version).1`, `s.9.1`
            if matches!(self.peek(), Token::Dot) && matches!(self.peek_at(1), Token::IntLit(_)) {
                self.advance(); // .
                let idx = match self.advance() {
                    Token::IntLit(i) if i >= 1 => i,
                    other => {
                        return Err(DbError::QueryParse(format!(
                            "tuple element index must be a positive integer >= 1, got {other:?}"
                        )));
                    }
                };
                self.bump_expr_node()?;
                expr = Expr::Function {
                    name: "TUPLEELEMENT".into(),
                    args: vec![expr, Expr::Literal(Literal::Int(idx))],
                };
            } else if matches!(self.peek(), Token::LBracket) {
                self.advance(); // [
                let idx_expr = self.parse_expr()?;
                if !matches!(self.advance(), Token::RBracket) {
                    return Err(DbError::QueryParse(
                        "expected ']' closing subscript".into(),
                    ));
                }
                self.bump_expr_node()?;
                if let (Expr::Column(col), Expr::Literal(Literal::Str(key))) = (&expr, &idx_expr)
                    && is_attr_map_column(col)
                {
                    expr = Expr::JsonExtract {
                        column: normalize_map_column(col),
                        path: key.clone(),
                    };
                } else {
                    expr = Expr::Function {
                        name: "ARRAYELEMENT".into(),
                        args: vec![expr, idx_expr],
                    };
                }
            } else if matches!(self.peek(), Token::DoubleColon) {
                self.advance(); // ::
                let target_type = self.parse_clickhouse_type()?.to_ascii_uppercase();
                self.bump_expr_node()?;
                expr = Expr::Cast {
                    expr: Box::new(expr),
                    target_type,
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        match self.peek().clone() {
            Token::LParen => {
                self.advance();
                let first = self.parse_expr()?;
                if matches!(self.peek(), Token::Comma) {
                    let mut items = vec![first];
                    while matches!(self.peek(), Token::Comma) {
                        self.advance();
                        items.push(self.parse_expr()?);
                    }
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse("expected ')' closing tuple".into()));
                    }
                    return Ok(Expr::Function {
                        name: "TUPLE".into(),
                        args: items,
                    });
                }
                if !matches!(self.advance(), Token::RParen) {
                    return Err(DbError::QueryParse("expected ')'".into()));
                }
                Ok(first)
            }
            Token::LBracket => {
                self.advance();
                let mut items = Vec::new();
                if !matches!(self.peek(), Token::RBracket) {
                    loop {
                        items.push(self.parse_expr()?);
                        if matches!(self.peek(), Token::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                if !matches!(self.advance(), Token::RBracket) {
                    return Err(DbError::QueryParse("expected ']' closing array literal".into()));
                }
                Ok(Expr::Function {
                    name: "ARRAY".into(),
                    args: items,
                })
            }
            Token::IntLit(i) => {
                self.advance();
                Ok(Expr::Literal(Literal::Int(i)))
            }
            Token::FloatLit(f) => {
                self.advance();
                Ok(Expr::Literal(Literal::Float(f)))
            }
            Token::StringLit(s) => {
                self.advance();
                Ok(Expr::Literal(Literal::Str(s)))
            }
            Token::Ident(name) => {
                self.advance();
                if name.eq_ignore_ascii_case("TRUE") {
                    return Ok(Expr::Literal(Literal::Bool(true)));
                }
                if name.eq_ignore_ascii_case("FALSE") {
                    return Ok(Expr::Literal(Literal::Bool(false)));
                }
                if name.eq_ignore_ascii_case("NULL") {
                    return Ok(Expr::Literal(Literal::Null));
                }
                if name.eq_ignore_ascii_case("CASE") {
                    let mut branches = Vec::new();
                    while self.eat_kw("WHEN") {
                        let cond = self.parse_expr()?;
                        self.expect_kw("THEN")?;
                        let val = self.parse_expr()?;
                        branches.push((cond, val));
                    }
                    let else_expr = if self.eat_kw("ELSE") {
                        Some(Box::new(self.parse_expr()?))
                    } else {
                        None
                    };
                    self.expect_kw("END")?;
                    return Ok(Expr::Case {
                        branches,
                        else_expr,
                    });
                }
                if name.eq_ignore_ascii_case("CAST") && matches!(self.peek(), Token::LParen) {
                    self.advance();
                    let inner = self.parse_expr()?;
                    let target_type = if self.eat_kw("AS") {
                        self.parse_clickhouse_type()?.to_ascii_uppercase()
                    } else if matches!(self.peek(), Token::Comma) {
                        self.advance();
                        match self.peek().clone() {
                            Token::StringLit(s) => {
                                self.advance();
                                s.trim().to_ascii_uppercase()
                            }
                            _ => self.parse_clickhouse_type()?.to_ascii_uppercase(),
                        }
                    } else {
                        return Err(DbError::QueryParse(
                            "expected AS or ',' in CAST(...)".into(),
                        ));
                    };
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse("expected ')' in CAST".into()));
                    }
                    return Ok(Expr::Cast {
                        expr: Box::new(inner),
                        target_type,
                    });
                }
                if name.eq_ignore_ascii_case("INTERVAL")
                    && matches!(
                        self.peek(),
                        Token::IntLit(_) | Token::FloatLit(_) | Token::StringLit(_)
                    )
                {
                    let n_expr = match self.advance() {
                        Token::IntLit(i) => Expr::Literal(Literal::Int(i)),
                        Token::FloatLit(f) => Expr::Literal(Literal::Float(f)),
                        Token::StringLit(s) => {
                            if let Ok(i) = s.trim().parse::<i64>() {
                                Expr::Literal(Literal::Int(i))
                            } else if let Ok(f) = s.trim().parse::<f64>() {
                                Expr::Literal(Literal::Float(f))
                            } else {
                                Expr::Literal(Literal::Str(s))
                            }
                        }
                        _ => unreachable!(),
                    };
                    let unit = self.expect_str_or_ident()?.to_ascii_uppercase();
                    return Ok(Expr::Function {
                        name: "INTERVAL".into(),
                        args: vec![n_expr, Expr::Literal(Literal::Str(unit))],
                    });
                }
                if matches!(self.peek(), Token::LParen) {
                    self.advance();
                    if name.eq_ignore_ascii_case("COUNT") && self.eat_kw("DISTINCT") {
                        let inner = self.parse_expr()?;
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' in COUNT(DISTINCT ...)".into(),
                            ));
                        }
                        if self.eat_kw("FILTER") {
                            if !matches!(self.advance(), Token::LParen) {
                                return Err(DbError::QueryParse(
                                    "expected '(' after FILTER".into(),
                                ));
                            }
                            self.expect_kw("WHERE")?;
                            let cond = self.parse_expr()?;
                            if !matches!(self.advance(), Token::RParen) {
                                return Err(DbError::QueryParse(
                                    "expected ')' closing FILTER".into(),
                                ));
                            }
                            return Ok(Expr::Function {
                                name: "UNIQEXACTIF".into(),
                                args: vec![inner, cond],
                            });
                        }
                        return Ok(Expr::CountDistinct(Box::new(inner)));
                    }
                    let is_higher_order = matches!(
                        name.to_ascii_uppercase().as_str(),
                        "ARRAYMAP"
                            | "ARRAYEXISTS"
                            | "ARRAYALL"
                            | "ARRAYFILTER"
                            | "ARRAYFIRST"
                            | "ARRAYFIRSTINDEX"
                            | "ARRAYLAST"
                            | "ARRAYLASTINDEX"
                            | "ARRAYCOUNT"
                            | "ARRAYSUM"
                            | "ARRAYMIN"
                            | "ARRAYMAX"
                            | "ARRAYAVG"
                            | "ARRAYSORT"
                            | "ARRAYREVERSESORT"
                            | "ARRAYSPLIT"
                            | "ARRAYFOLD"
                            | "MAPFILTER"
                    );
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Token::RParen) {
                        loop {
                            if matches!(self.peek(), Token::Star) {
                                self.advance();
                                args.push(Expr::Column("*".into()));
                            } else if is_higher_order
                                && let Some(lam) = self.try_parse_lambda()?
                            {
                                args.push(lam);
                            } else {
                                args.push(self.parse_expr()?);
                            }
                            if matches!(self.peek(), Token::Comma) {
                                self.advance();
                            } else {
                                break;
                            }
                        }
                    }
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(DbError::QueryParse("expected ')' in function call".into()));
                    }
                    let mut func_upper = name.to_ascii_uppercase();
                    // ClickHouse parametric aggregate syntax:
                    // `quantile(0.95)(duration_ms)`, `quantileExactWeightedIf(0.5)(val, weight, cond)`,
                    // `quantilesTDigestState(0.5, 0.95, 0.99)(duration_ms)`, etc.
                    // Mutates `(func_upper, args)` in place so trailing `FILTER (WHERE ...)` and
                    // `OVER (PARTITION BY ...)` compose cleanly on parametric aggregates too!
                    if is_parametric_quantile_func(&func_upper)
                        && !args.is_empty()
                        && matches!(self.peek(), Token::LParen)
                    {
                        self.advance();
                        let mut val_args = Vec::new();
                        if !matches!(self.peek(), Token::RParen) {
                            loop {
                                val_args.push(self.parse_expr()?);
                                if matches!(self.peek(), Token::Comma) {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' in parametric quantile(...)(...)".into(),
                            ));
                        }
                        let is_plain_single = matches!(
                            func_upper.as_str(),
                            "QUANTILE" | "QUANTILEEXACT" | "QUANTILESTDIGEST" | "QUANTILETDIGEST"
                        ) && args.len() == 1
                            && val_args.len() == 1;
                        args.extend(val_args);
                        if is_plain_single {
                            func_upper = "QUANTILE".into();
                        }
                    }
                    // ClickHouse parametric aggregate syntax for `topK(k)(expr)`, `topKIf(k)(expr, cond)`,
                    // `groupArray(max_size)(expr)`, `groupArraySorted(max_size)(expr)`,
                    // `groupArraySortedForEach(max_size)(expr)`, `groupUniqArray(max_size)(expr)`, and `*If` variants.
                    if matches!(
                        func_upper.as_str(),
                        "TOPK"
                            | "TOP_K"
                            | "TOPKIF"
                            | "TOP_K_IF"
                            | "GROUPARRAY"
                            | "GROUP_ARRAY"
                            | "GROUPARRAYIF"
                            | "GROUP_ARRAY_IF"
                            | "GROUPARRAYSORTED"
                            | "GROUP_ARRAY_SORTED"
                            | "GROUPARRAYSORTEDIF"
                            | "GROUP_ARRAY_SORTED_IF"
                            | "GROUPARRAYSORTEDFOREACH"
                            | "GROUP_ARRAY_SORTED_FOR_EACH"
                            | "GROUPUNIQARRAY"
                            | "GROUP_UNIQ_ARRAY"
                            | "GROUPUNIQARRAYIF"
                            | "GROUP_UNIQ_ARRAY_IF"
                    ) && !args.is_empty()
                        && matches!(self.peek(), Token::LParen)
                    {
                        self.advance();
                        let mut val_args = Vec::new();
                        if !matches!(self.peek(), Token::RParen) {
                            loop {
                                val_args.push(self.parse_expr()?);
                                if matches!(self.peek(), Token::Comma) {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' in parametric aggregate(...)(...)".into(),
                            ));
                        }
                        val_args.extend(args);
                        args = val_args;
                    }
                    // PostgreSQL ordered-set aggregate syntax: `PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY col [ASC|DESC])`
                    if matches!(func_upper.as_str(), "PERCENTILE_CONT" | "PERCENTILE_DISC")
                        && args.len() == 1
                        && self.eat_kw("WITHIN")
                    {
                        self.expect_kw("GROUP")?;
                        if !matches!(self.advance(), Token::LParen) {
                            return Err(DbError::QueryParse(
                                "expected '(' after WITHIN GROUP".into(),
                            ));
                        }
                        self.expect_kw("ORDER")?;
                        self.expect_kw("BY")?;
                        let val_expr = self.parse_expr()?;
                        let is_desc = if self.eat_kw("DESC") {
                            true
                        } else {
                            let _ = self.eat_kw("ASC");
                            false
                        };
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse(
                                "expected ')' closing WITHIN GROUP".into(),
                            ));
                        }
                        let mut q_expr = args.pop().unwrap();
                        if is_desc {
                            q_expr = match q_expr {
                                Expr::Literal(Literal::Float(q)) => {
                                    Expr::Literal(Literal::Float((1.0 - q).clamp(0.0, 1.0)))
                                }
                                Expr::Literal(Literal::Int(q)) => {
                                    Expr::Literal(Literal::Float((1.0 - q as f64).clamp(0.0, 1.0)))
                                }
                                other => Expr::Binary {
                                    left: Box::new(Expr::Literal(Literal::Float(1.0))),
                                    op: BinOp::Sub,
                                    right: Box::new(other),
                                },
                            };
                        }
                        return Ok(Expr::Function {
                            name: "QUANTILE".into(),
                            args: vec![q_expr, val_expr],
                        });
                    }
                    // SQL-standard `<agg>(...) FILTER (WHERE cond)` generalized across ALL aggregates!
                    if self.eat_kw("FILTER") {
                        if !matches!(self.advance(), Token::LParen) {
                            return Err(DbError::QueryParse("expected '(' after FILTER".into()));
                        }
                        self.expect_kw("WHERE")?;
                        let cond = self.parse_expr()?;
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse("expected ')' closing FILTER".into()));
                        }
                        match func_upper.as_str() {
                            "COUNT" => {
                                let is_star = args.is_empty()
                                    || matches!(args.first(), Some(Expr::Column(c)) if c == "*");
                                let effective_cond = if is_star {
                                    cond
                                } else if args.len() == 1 {
                                    let col_expr = args.pop().unwrap();
                                    Expr::Binary {
                                        left: Box::new(cond),
                                        op: BinOp::And,
                                        right: Box::new(Expr::IsNull {
                                            expr: Box::new(col_expr),
                                            negated: true,
                                        }),
                                    }
                                } else {
                                    return Err(DbError::QueryParse(
                                        "COUNT(...) FILTER (WHERE ...) expects at most 1 argument"
                                            .into(),
                                    ));
                                };
                                func_upper = "COUNT_IF".into();
                                args = vec![effective_cond];
                            }
                            "SUM" | "SUMORNULL" if args.len() == 1 => {
                                func_upper = "SUM_IF".into();
                                args.push(cond);
                            }
                            "SUMKAHAN" if args.len() == 1 => {
                                func_upper = "SUMKAHANIF".into();
                                args.push(cond);
                            }
                            "AVG" | "AVGORNULL" if args.len() == 1 => {
                                func_upper = "AVG_IF".into();
                                args.push(cond);
                            }
                            "MIN" | "MINORNULL" if args.len() == 1 => {
                                func_upper = "MINIF".into();
                                args.push(cond);
                            }
                            "MAX" | "MAXORNULL" if args.len() == 1 => {
                                func_upper = "MAXIF".into();
                                args.push(cond);
                            }
                            "ANY" | "ANYHEAVY" if args.len() == 1 => {
                                func_upper = "ANYIF".into();
                                args.push(cond);
                            }
                            "ANYLAST" | "ANY_LAST" if args.len() == 1 => {
                                func_upper = "ANYLASTIF".into();
                                args.push(cond);
                            }
                            "UNIQ" | "UNIQCOMBINED" | "UNIQCOMBINED64" | "UNIQHLL12"
                                if args.len() == 1 =>
                            {
                                func_upper = "UNIQIF".into();
                                args.push(cond);
                            }
                            "UNIQEXACT" | "UNIQ_EXACT" if args.len() == 1 => {
                                func_upper = "UNIQEXACTIF".into();
                                args.push(cond);
                            }
                            "ARGMAX" | "ARG_MAX" if args.len() == 2 => {
                                func_upper = "ARGMAXIF".into();
                                args.push(cond);
                            }
                            "ARGMIN" | "ARG_MIN" if args.len() == 2 => {
                                func_upper = "ARGMINIF".into();
                                args.push(cond);
                            }
                            "GROUPARRAY" | "GROUP_ARRAY" | "ARRAY_AGG" if !args.is_empty() => {
                                func_upper = "GROUPARRAYIF".into();
                                args.insert(1, cond);
                            }
                            "GROUPUNIQARRAY" | "GROUP_UNIQ_ARRAY" if !args.is_empty() => {
                                func_upper = "GROUPUNIQARRAYIF".into();
                                args.insert(1, cond);
                            }
                            "GROUPARRAYSORTED" | "GROUP_ARRAY_SORTED" if !args.is_empty() => {
                                func_upper = "GROUPARRAYSORTEDIF".into();
                                args.insert(1, cond);
                            }
                            "GROUPUNIQARRAYARRAY" if args.len() == 1 => {
                                func_upper = "GROUPUNIQARRAYARRAYIF".into();
                                args.push(cond);
                            }
                            "GROUPARRAYARRAY" if args.len() == 1 => {
                                func_upper = "GROUPARRAYARRAYIF".into();
                                args.push(cond);
                            }
                            "TOPK" | "TOP_K" if !args.is_empty() => {
                                func_upper = "TOPKIF".into();
                                args.insert(1, cond);
                            }
                            "QUANTILE" | "QUANTILEEXACT" | "QUANTILETDIGEST" if args.len() == 2 => {
                                func_upper = "QUANTILEIF".into();
                                args.push(cond);
                            }
                            "QUANTILES" | "QUANTILESEXACT" | "QUANTILESTDIGEST"
                                if args.len() >= 2 =>
                            {
                                func_upper = "QUANTILESIF".into();
                                args.push(cond);
                            }
                            "QUANTILEEXACTWEIGHTED" if args.len() == 3 => {
                                func_upper = "QUANTILEEXACTWEIGHTEDIF".into();
                                args.push(cond);
                            }
                            _ => {
                                return Err(DbError::QueryParse(format!(
                                    "FILTER (WHERE ...) is not supported for '{func_upper}'"
                                )));
                            }
                        }
                    }
                    // Check for Postgres/ClickHouse Window Function `OVER ([PARTITION BY ...] [ORDER BY ...])`!
                    if self.eat_kw("OVER") {
                        if !matches!(self.advance(), Token::LParen) {
                            return Err(DbError::QueryParse("expected '(' after OVER".into()));
                        }
                        let mut partition_by = Vec::new();
                        if self.eat_kw("PARTITION") {
                            self.expect_kw("BY")?;
                            loop {
                                partition_by.push(self.parse_group_or_order_col()?);
                                if matches!(self.peek(), Token::Comma) {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                        let mut order_by = Vec::new();
                        if self.eat_kw("ORDER") {
                            self.expect_kw("BY")?;
                            loop {
                                let column = self.parse_group_or_order_col()?;
                                let desc = if self.eat_kw("DESC") {
                                    true
                                } else {
                                    let _ = self.eat_kw("ASC");
                                    false
                                };
                                order_by.push(OrderByItem {
                                    column,
                                    desc,
                                    expr: None,
                                });
                                if matches!(self.peek(), Token::Comma) {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                        if !matches!(self.advance(), Token::RParen) {
                            return Err(DbError::QueryParse("expected ')' closing OVER(...)".into()));
                        }
                        return Ok(Expr::Window {
                            func: func_upper,
                            args,
                            partition_by,
                            order_by,
                        });
                    }
                    // ClickHouse `multiIf(c1, v1, c2, v2, ..., else_v)` -> SQL `CASE WHEN ... ELSE ... END`
                    if func_upper == "MULTIIF" {
                        if args.len() < 3 || args.len() % 2 == 0 {
                            return Err(DbError::QueryParse(
                                "multiIf expects an odd number of arguments >= 3 (cond1, val1, ..., else_val)"
                                    .into(),
                            ));
                        }
                        let else_expr = Some(Box::new(args.pop().unwrap()));
                        let mut branches = Vec::with_capacity(args.len() / 2);
                        let mut iter = args.into_iter();
                        while let (Some(cond), Some(val)) = (iter.next(), iter.next()) {
                            branches.push((cond, val));
                        }
                        return Ok(Expr::Case {
                            branches,
                            else_expr,
                        });
                    }
                    // ClickHouse `mapContains(attrs_string|attrs_number|attrs_bool|attributes, 'key')` -> `attributes->'key' IS NOT NULL`
                    if func_upper == "MAPCONTAINS"
                        && args.len() == 2
                        && let (Expr::Column(col), Expr::Literal(Literal::Str(key))) =
                            (&args[0], &args[1])
                        && is_attr_map_column(col)
                    {
                        return Ok(Expr::IsNull {
                            expr: Box::new(Expr::JsonExtract {
                                column: normalize_map_column(col),
                                path: key.clone(),
                            }),
                            negated: true,
                        });
                    }
                    return Ok(Expr::Function {
                        name: func_upper,
                        args,
                    });
                }
                let mut full_name = name;
                while matches!(self.peek(), Token::Dot) {
                    // Tuple positional access `ident.1`, `ident.2` (1-based, not inside a dotted JSON path
                    // like `payload.items.0.name`) is handled in `parse_postfix`.
                    if let Token::IntLit(i) = self.peek_at(1)
                        && *i >= 1
                        && !full_name.contains('.')
                        && !(matches!(self.peek_at(2), Token::Dot)
                            && matches!(self.peek_at(3), Token::Ident(_)))
                    {
                        break;
                    }
                    // ClickHouse 25.x typed JSON path access: `col.path.sub.:Type`
                    if matches!(self.peek_at(1), Token::Colon) {
                        self.advance(); // .
                        self.advance(); // :
                        let target_type = self.parse_clickhouse_type()?.to_ascii_uppercase();
                        let parts: Vec<&str> = full_name.split('.').collect();
                        let (col_name, json_path) = if parts.len() >= 3
                            && !is_json_container_col(parts[0])
                            && is_json_container_col(parts[1])
                        {
                            (
                                format!("{}.{}", parts[0], parts[1]),
                                parts[2..].join("."),
                            )
                        } else if parts.len() >= 2 {
                            (parts[0].to_string(), parts[1..].join("."))
                        } else {
                            return Ok(Expr::Cast {
                                expr: Box::new(Expr::Column(full_name)),
                                target_type,
                            });
                        };
                        let col_resolved = if col_name
                            .rsplit('.')
                            .next()
                            .unwrap_or(&col_name)
                            .eq_ignore_ascii_case("attributes_extra")
                        {
                            col_name
                        } else {
                            normalize_map_column(&col_name)
                        };
                        let extracted = Expr::JsonExtract {
                            column: col_resolved,
                            path: json_path,
                        };
                        return Ok(Expr::Cast {
                            expr: Box::new(extracted),
                            target_type,
                        });
                    }
                    self.advance();
                    let next = match self.peek() {
                        Token::IntLit(i) => {
                            let s = i.to_string();
                            self.advance();
                            s
                        }
                        _ => self.expect_str_or_ident()?,
                    };
                    full_name.push('.');
                    full_name.push_str(&next);
                }
                if matches!(self.peek(), Token::Arrow) {
                    self.advance();
                    let mut path = self.expect_str_or_ident()?;
                    while matches!(self.peek(), Token::Arrow) {
                        self.advance();
                        let seg = match self.peek() {
                            Token::IntLit(i) => {
                                let s = i.to_string();
                                self.advance();
                                s
                            }
                            _ => self.expect_str_or_ident()?,
                        };
                        path.push('.');
                        path.push_str(&seg);
                    }
                    return Ok(Expr::JsonExtract {
                        column: normalize_map_column(&full_name),
                        path,
                    });
                }
                Ok(Expr::Column(full_name))
            }
            other => Err(DbError::QueryParse(format!(
                "unexpected token in expression: {other:?}"
            ))),
        }
    }

    fn try_parse_lambda(&mut self) -> Result<Option<Expr>> {
        // Single-parameter lambda: `x -> expr`
        if let Token::Ident(param) = self.peek().clone()
            && matches!(self.peek_at(1), Token::Arrow)
        {
            self.advance(); // param
            self.advance(); // ->
            let body = self.parse_expr()?;
            return Ok(Some(Expr::Lambda {
                params: vec![param],
                body: Box::new(body),
            }));
        }
        // Multi-parameter lambda: `(x, y) -> expr`
        if matches!(self.peek(), Token::LParen) {
            let saved = self.pos;
            self.advance(); // (
            let mut params = Vec::new();
            let mut ok = true;
            if !matches!(self.peek(), Token::RParen) {
                loop {
                    if let Token::Ident(p) = self.peek().clone() {
                        self.advance();
                        params.push(p);
                    } else {
                        ok = false;
                        break;
                    }
                    if matches!(self.peek(), Token::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            }
            if ok && matches!(self.peek(), Token::RParen) && matches!(self.peek_at(1), Token::Arrow) {
                self.advance(); // )
                self.advance(); // ->
                let body = self.parse_expr()?;
                return Ok(Some(Expr::Lambda {
                    params,
                    body: Box::new(body),
                }));
            }
            self.pos = saved;
        }
        Ok(None)
    }
}

fn is_clause_keyword(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "FROM"
            | "FINAL"
            | "PREWHERE"
            | "WHERE"
            | "GROUP"
            | "HAVING"
            | "ORDER"
            | "LIMIT"
            | "OFFSET"
            | "SETTINGS"
            | "BY"
            | "AND"
            | "OR"
            | "WHEN"
            | "THEN"
            | "ELSE"
            | "END"
            | "JOIN"
            | "INNER"
            | "LEFT"
            | "RIGHT"
            | "FULL"
            | "CROSS"
            | "OUTER"
            | "ON"
            | "UNION"
            | "INTERSECT"
            | "EXCEPT"
            | "SAMPLE"
            | "WITH"
            | "SET"
            | "INTO"
            | "VALUES"
            | "OVER"
    )
}

fn is_json_container_col(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "attributes_extra" | "resource_attrs" | "metadata" | "attributes" | "span_attributes_raw"
    )
}

fn is_attr_map_column(full_name: &str) -> bool {
    let base = full_name.rsplit('.').next().unwrap_or(full_name);
    matches!(
        base.to_ascii_lowercase().as_str(),
        "attrs_string" | "attrs_number" | "attrs_bool" | "attributes" | "attributes_extra"
    )
}

fn normalize_map_column(full_name: &str) -> String {
    if let Some((prefix, col)) = full_name.rsplit_once('.') {
        if is_attr_map_column(col) {
            return format!("{prefix}.attributes");
        }
    } else if is_attr_map_column(full_name) {
        return "attributes".to_string();
    }
    full_name.to_string()
}

fn expr_to_group_label(expr: &Expr) -> String {
    match expr {
        Expr::Column(c) => c.clone(),
        Expr::JsonExtract { column, path } => format!("{column}->{path}"),
        Expr::Literal(Literal::Int(i)) => i.to_string(),
        Expr::Literal(Literal::Str(s)) => s.clone(),
        Expr::Function { name, args } => {
            let rendered: Vec<String> = args.iter().map(expr_to_group_label).collect();
            format!("{}({})", name.to_ascii_lowercase(), rendered.join(", "))
        }
        Expr::CountDistinct(inner) => format!("count_distinct({})", expr_to_group_label(inner)),
        other => format!("{other:?}"),
    }
}

fn tokens_to_sql_fragment(tokens: &[Token]) -> String {
    let mut out = String::new();
    let mut prev: Option<&Token> = None;
    for tok in tokens {
        let needs_space = !matches!(
            (prev, tok),
            (None, _)
                | (_, Token::Comma | Token::RParen | Token::RBracket | Token::Dot | Token::Semicolon)
                | (Some(Token::LParen | Token::LBracket | Token::Dot), _)
                | (Some(Token::Ident(_)), Token::LParen | Token::LBracket)
        );
        if needs_space {
            out.push(' ');
        }
        match tok {
            Token::Ident(s) => out.push_str(s),
            Token::StringLit(s) => {
                out.push('\'');
                out.push_str(&s.replace('\'', "''"));
                out.push('\'');
            }
            Token::IntLit(i) => out.push_str(&i.to_string()),
            Token::FloatLit(f) => out.push_str(&f.to_string()),
            Token::Comma => out.push(','),
            Token::Dot => out.push('.'),
            Token::Star => out.push('*'),
            Token::Plus => out.push('+'),
            Token::Minus => out.push('-'),
            Token::Slash => out.push('/'),
            Token::Percent => out.push('%'),
            Token::Concat => out.push_str("||"),
            Token::LParen => out.push('('),
            Token::RParen => out.push(')'),
            Token::LBracket => out.push('['),
            Token::RBracket => out.push(']'),
            Token::Eq => out.push('='),
            Token::Neq => out.push_str("!="),
            Token::Lt => out.push('<'),
            Token::Le => out.push_str("<="),
            Token::Gt => out.push('>'),
            Token::Ge => out.push_str(">="),
            Token::Regex => out.push('~'),
            Token::IRegex => out.push_str("~*"),
            Token::NotRegex => out.push_str("!~"),
            Token::NotIRegex => out.push_str("!~*"),
            Token::Arrow => out.push_str("->"),
            Token::Colon => out.push(':'),
            Token::DoubleColon => out.push_str("::"),
            Token::Semicolon => out.push(';'),
            Token::Eof => {}
        }
        prev = Some(tok);
    }
    out
}

fn is_clickhouse_specific_type(raw_type: &str) -> bool {
    let low = raw_type.trim().to_ascii_lowercase();
    low.starts_with("nullable(")
        || low.starts_with("lowcardinality(")
        || low.starts_with("aggregatefunction(")
        || low.starts_with("simpleaggregatefunction(")
        || low.starts_with("datetime64")
        || low.starts_with("datetime")
        || low.starts_with("map(")
        || low.starts_with("array(")
        || low.starts_with("tuple(")
        || low.starts_with("vector(")
        || low.starts_with("fixedstring(")
        || low.starts_with("enum")
        || low.starts_with("decimal")
        || low.starts_with("json(")
        || low.starts_with("object(")
        || low.starts_with("dynamic(")
        || low.starts_with("variant(")
        || matches!(
            low.as_str(),
            "string"
                | "uuid"
                | "date"
                | "date32"
                | "ipv4"
                | "ipv6"
                | "json"
                | "jsonb"
                | "dynamic"
                | "int8"
                | "int16"
                | "int32"
                | "int64"
                | "int128"
                | "uint8"
                | "uint16"
                | "uint32"
                | "uint64"
                | "uint128"
                | "float32"
                | "float64"
        )
}

fn is_parametric_quantile_func(func_upper: &str) -> bool {
    matches!(
        func_upper,
        "QUANTILE"
            | "QUANTILES"
            | "QUANTILEEXACT"
            | "QUANTILESEXACT"
            | "QUANTILESTDIGEST"
            | "QUANTILETDIGEST"
            | "QUANTILEIF"
            | "QUANTILESIF"
            | "QUANTILEEXACTIF"
            | "QUANTILESEXACTIF"
            | "QUANTILEEXACTWEIGHTED"
            | "QUANTILEEXACTWEIGHTEDIF"
            | "QUANTILESEXACTWEIGHTED"
            | "QUANTILESEXACTWEIGHTEDIF"
            | "QUANTILETDIGESTIF"
            | "QUANTILESTDIGESTIF"
            | "QUANTILESTATE"
            | "QUANTILESSTATE"
            | "QUANTILEEXACTSTATE"
            | "QUANTILESEXACTSTATE"
            | "QUANTILETDIGESTSTATE"
            | "QUANTILESTDIGESTSTATE"
            | "QUANTILEIFSTATE"
            | "QUANTILESTATEIF"
            | "QUANTILESSTATEIF"
            | "QUANTILEEXACTSTATEIF"
            | "QUANTILETDIGESTIFSTATE"
            | "QUANTILETDIGESTSTATEIF"
            | "QUANTILESTDIGESTIFSTATE"
            | "QUANTILESTDIGESTSTATEIF"
            | "QUANTILEMERGE"
            | "QUANTILESMERGE"
            | "QUANTILEEXACTMERGE"
            | "QUANTILESEXACTMERGE"
            | "QUANTILETDIGESTMERGE"
            | "QUANTILESTDIGESTMERGE"
            | "QUANTILEMERGEIF"
            | "QUANTILEIFMERGE"
            | "QUANTILEEXACTIFMERGE"
            | "QUANTILESTDIGESTMERGEIF"
    )
}

fn expr_uses_mv_state_combinator(expr: &Expr) -> bool {
    match expr {
        Expr::Function { name, args } => {
            let up = name.to_ascii_uppercase();
            let is_state = matches!(
                up.as_str(),
                "COUNTSTATE"
                    | "COUNTIFSTATE"
                    | "COUNTSTATEIF"
                    | "SUMSTATE"
                    | "SUMIFSTATE"
                    | "SUMSTATEIF"
                    | "AVGSTATE"
                    | "AVGIFSTATE"
                    | "AVGSTATEIF"
                    | "MINSTATE"
                    | "MINIFSTATE"
                    | "MINSTATEIF"
                    | "MAXSTATE"
                    | "MAXIFSTATE"
                    | "MAXSTATEIF"
                    | "UNIQSTATE"
                    | "UNIQEXACTSTATE"
                    | "UNIQIFSTATE"
                    | "UNIQSTATEIF"
                    | "UNIQEXACTIFSTATE"
                    | "UNIQEXACTSTATEIF"
                    | "QUANTILESTATE"
                    | "QUANTILESSTATE"
                    | "QUANTILEEXACTSTATE"
                    | "QUANTILETDIGESTSTATE"
                    | "QUANTILESTDIGESTSTATE"
                    | "QUANTILEIFSTATE"
                    | "QUANTILESTATEIF"
                    | "QUANTILESSTATEIF"
                    | "QUANTILEEXACTSTATEIF"
                    | "QUANTILETDIGESTIFSTATE"
                    | "QUANTILETDIGESTSTATEIF"
                    | "QUANTILESTDIGESTIFSTATE"
                    | "QUANTILESTDIGESTSTATEIF"
                    | "ARGMAXSTATE"
                    | "ARGMAXIFSTATE"
                    | "ARGMAXSTATEIF"
                    | "ARGMINSTATE"
                    | "ARGMINIFSTATE"
                    | "ARGMINSTATEIF"
            );
            is_state || args.iter().any(expr_uses_mv_state_combinator)
        }
        Expr::Binary { left, right, .. } => {
            expr_uses_mv_state_combinator(left) || expr_uses_mv_state_combinator(right)
        }
        Expr::Not(e)
        | Expr::UnaryNeg(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. }
        | Expr::CountDistinct(e) => expr_uses_mv_state_combinator(e),
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, v)| expr_uses_mv_state_combinator(c) || expr_uses_mv_state_combinator(v))
                || else_expr
                    .as_deref()
                    .is_some_and(expr_uses_mv_state_combinator)
        }
        _ => false,
    }
}

fn select_uses_mv_state_combinators(stmt: &SelectStmt) -> bool {
    stmt.projections.iter().any(|p| match p {
        SelectItem::Expr { expr, .. } => expr_uses_mv_state_combinator(expr),
        _ => false,
    })
}

fn extract_drift_literal_value(expr: Expr) -> Result<String> {
    match expr {
        Expr::Literal(Literal::Str(s)) => Ok(s),
        Expr::Literal(Literal::Int(i)) => Ok(i.to_string()),
        Expr::Literal(Literal::Float(f)) => Ok(f.to_string()),
        Expr::Literal(Literal::Bool(b)) => Ok(if b { "true".into() } else { "false".into() }),
        Expr::Column(s) => Ok(s),
        Expr::UnaryNeg(inner) => match *inner {
            Expr::Literal(Literal::Int(i)) => Ok(format!("-{i}")),
            Expr::Literal(Literal::Float(f)) => Ok(format!("-{f}")),
            _ => Err(DbError::QueryParse(
                "expected scalar literal for baseline value in ANALYZE DRIFT".into(),
            )),
        },
        _ => Err(DbError::QueryParse(
            "expected scalar literal for baseline value in ANALYZE DRIFT".into(),
        )),
    }
}

pub(crate) fn expr_display_name(expr: &Expr) -> String {
    match expr {
        Expr::Column(c) => c.clone(),
        Expr::JsonExtract { column, path } => format!("{column}->'{path}'"),
        Expr::Function { name, .. } => name.to_ascii_lowercase(),
        Expr::Cast { expr, target_type } => format!("CAST({} AS {target_type})", expr_display_name(expr)),
        other => format!("{other:?}"),
    }
}

/// Strictly parse a single table reference string (rejecting any trailing tokens) for HTTP/MCP handlers.
pub(crate) fn parse_table_ref_str(raw: &str) -> Result<(TableRef, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(DbError::InvalidArgument(
            "table name must be non-empty and <= 256 bytes".into(),
        ));
    }
    let tokens = tokenize_query(trimmed)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
        expr_nodes: 0,
    };
    let res = p.parse_table_ref_with_raw()?;
    if !matches!(p.peek(), Token::Eof) {
        return Err(DbError::QueryParse(format!(
            "unexpected trailing token in table reference: {:?}",
            p.peek()
        )));
    }
    Ok(res)
}

/// Strictly parse a single SQL expression string (rejecting any trailing tokens) for HTTP/MCP handlers.
pub(crate) fn parse_expr_str(raw: &str) -> Result<Expr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 {
        return Err(DbError::InvalidArgument(
            "expression must be non-empty and <= 8192 bytes".into(),
        ));
    }
    let tokens = tokenize_query(trimmed)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
        expr_nodes: 0,
    };
    let expr = p.parse_expr()?;
    if !matches!(p.peek(), Token::Eof) {
        return Err(DbError::QueryParse(format!(
            "unexpected trailing token in expression: {:?}",
            p.peek()
        )));
    }
    Ok(expr)
}

/// Strictly parse a single `ORDER BY` item (`col [ASC|DESC]`) for HTTP/MCP handlers.
pub(crate) fn parse_order_by_item_str(raw: &str) -> Result<OrderByItem> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(DbError::InvalidArgument(
            "order_by must be non-empty and <= 1024 bytes".into(),
        ));
    }
    let tokens = tokenize_query(trimmed)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
        expr_nodes: 0,
    };
    let item = p.parse_single_order_by_item()?;
    if !matches!(p.peek(), Token::Eof) {
        return Err(DbError::QueryParse(format!(
            "unexpected trailing token in order_by: {:?}",
            p.peek()
        )));
    }
    Ok(item)
}
