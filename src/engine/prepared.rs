//! Statement templates share a database budget across connections and roles.
use super::{DbError, PreparedStatementEntry, Result, TrajectDb};
use crate::query::lexer::SqlDialect;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

const GLOBAL_COUNT: usize = 4096;
const GLOBAL_BYTES: usize = 32 << 20;
const ROLE_COUNT: usize = 512;
// Allow two large chained definitions that still fit individual replication entries.
const ROLE_BYTES: usize = 8 << 20;
const HTTP_TTL: Duration = crate::server::ch_http_format::CH_HTTP_SESSION_TTL;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PreparedKey {
    role: Option<String>,
    session: Option<Arc<str>>,
    name: String,
}

impl PreparedKey {
    fn bytes(&self, sql: &str) -> usize {
        self.name
            .len()
            .saturating_add(self.role.as_ref().map_or(0, String::len))
            .saturating_add(self.session.as_deref().map_or(0, str::len))
            .saturating_add(sql.len())
    }
}

#[derive(Default, Clone, Copy)]
struct Usage {
    count: usize,
    bytes: usize,
}

#[derive(Default)]
pub(super) struct Registry {
    pub(super) entries: HashMap<PreparedKey, PreparedStatementEntry>,
    bytes: usize,
    roles: HashMap<Option<String>, Usage>,
    http_sessions: HashMap<Arc<str>, Instant>,
}

impl Registry {
    fn check(&self, key: &PreparedKey, sql: &str) -> Result<(usize, Usage)> {
        let previous = self.entries.get(key);
        let extra = usize::from(previous.is_none());
        let old = previous.map_or(0, |entry| key.bytes(&entry.sql_template));
        let new = key.bytes(sql);
        let total = (self.bytes - old).saturating_add(new);
        let mut usage = self.roles.get(&key.role).copied().unwrap_or_default();
        usage.bytes = (usage.bytes - old).saturating_add(new);
        usage.count += extra;
        if self.entries.len() + extra > GLOBAL_COUNT
            || total > GLOBAL_BYTES
            || usage.count > ROLE_COUNT
            || usage.bytes > ROLE_BYTES
        {
            return Err(DbError::ResourceExhausted(
                "prepared statement capacity reached, DEALLOCATE unused statements".into(),
            ));
        }
        Ok((total, usage))
    }

    pub(super) fn store(
        &mut self,
        key: PreparedKey,
        sql: &str,
        sql_dialect: SqlDialect,
        pg_dialect: bool,
    ) -> Result<()> {
        self.expire_http();
        let (total, usage) = self.check(&key, sql)?;
        let entry = PreparedStatementEntry {
            sql_template: sql.to_owned(),
            sql_dialect,
            pg_dialect,
            stale_after_snapshot: false,
        };
        if let Some(session) = &key.session
            && session.starts_with("http:")
        {
            self.http_sessions.insert(session.clone(), Instant::now());
        }
        self.roles.insert(key.role.clone(), usage);
        self.bytes = total;
        self.entries.insert(key, entry);
        Ok(())
    }

    pub(super) fn remove(&mut self, key: &PreparedKey) {
        if let Some(entry) = self.entries.remove(key) {
            let bytes = key.bytes(&entry.sql_template);
            self.bytes -= bytes;
            let usage = self
                .roles
                .get_mut(&key.role)
                .expect("stored role has a usage total");
            usage.bytes -= bytes;
            usage.count -= 1;
            if usage.count == 0 {
                self.roles.remove(&key.role);
            }
            if let Some(session) = &key.session
                && session.starts_with("http:")
                && !self.entries.keys().any(|k| k.session == key.session)
            {
                self.http_sessions.remove(session);
            }
        }
    }

    fn close(&mut self, session: &str) {
        let keys: Vec<_> = self
            .entries
            .keys()
            .filter(|key| key.session.as_deref() == Some(session))
            .cloned()
            .collect();
        for key in keys {
            self.remove(&key);
        }
    }

    fn expire_http(&mut self) {
        let expired: Vec<_> = self
            .http_sessions
            .iter()
            .filter(|(_, last)| last.elapsed() >= HTTP_TTL)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.close(&id);
        }
    }
}

// Keep all lookups in the same namespace, including nested EXECUTE, validation
// and metadata probes. Embedded and unlabelled HTTP calls keep role scope.
type Scope = (u64, Arc<str>);
thread_local! {
    static SESSION: RefCell<Option<Scope>> = const { RefCell::new(None) };
}
pub(crate) struct PreparedSession(Option<Scope>);

impl Drop for PreparedSession {
    fn drop(&mut self) {
        SESSION.with(|s| s.replace(self.0.take()));
    }
}

impl TrajectDb {
    pub(crate) fn prepared_session(&self, session: &str) -> PreparedSession {
        PreparedSession(SESSION.with(|s| s.replace(Some((self.instance_id, session.into())))))
    }

    pub(crate) fn http_prepared_session(&self, key: &str) -> PreparedSession {
        let id = format!("http:{key}");
        if let Ok(mut db) = self.inner.write() {
            db.prepared_stmts.expire_http();
            if let Some(ts) = db.prepared_stmts.http_sessions.get_mut(id.as_str()) {
                *ts = Instant::now();
            }
        }
        self.prepared_session(&id)
    }

    pub(crate) fn close_prepared_session(&self, session: &str) {
        if let Ok(mut db) = self.inner.write() {
            db.prepared_stmts.close(session);
        }
    }

    pub(super) fn prepared_stmt_key(&self, role: Option<&str>, name: &str) -> PreparedKey {
        let session = SESSION.with(|slot| {
            slot.borrow()
                .as_ref()
                .filter(|(db, _)| *db == self.instance_id)
                .map(|(_, id)| id.clone())
        });
        PreparedKey {
            role: role.map(str::to_ascii_lowercase),
            name: name.to_ascii_lowercase(),
            session,
        }
    }

    pub(crate) fn check_prepared_capacity(
        &self,
        role: Option<&str>,
        name: &str,
        sql: &str,
    ) -> Result<()> {
        let key = self.prepared_stmt_key(role, name);
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.prepared_stmts.check(&key, sql).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DbConfig, SpanId};

    fn database(test: impl FnOnce(&TrajectDb)) {
        let dir = std::env::temp_dir().join(format!("prepared-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        test(&db);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prepared_registry_count_and_role_names_are_independent() {
        database(|db| {
            for role in 0..8 {
                let role = format!("role{role}");
                for i in 0..ROLE_COUNT {
                    db.prepare_statement_as_role(&format!("p{i}"), "SELECT 1", Some(&role))
                        .unwrap();
                }
                assert!(matches!(
                    db.prepare_statement_as_role("extra", "SELECT 2", Some(&role)),
                    Err(DbError::ResourceExhausted(_))
                ));
            }
            assert!(matches!(
                db.prepare_statement("extra", "SELECT 2"),
                Err(DbError::ResourceExhausted(_))
            ));
            db.prepare_statement_as_role("P0", "SELECT 2", Some("ROLE0"))
                .unwrap();
            for _ in 0..2 {
                db.deallocate_prepared_as_role("p0", Some("ROLE0")).unwrap();
            }
            db.prepare_statement("extra", "SELECT 3").unwrap();
            assert!(
                db.get_prepared_statement(Some("__admin__"), "extra")
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                db.get_prepared_statement(None, "EXTRA").unwrap().as_deref(),
                Some("SELECT 3")
            );
            assert_eq!(
                db.inner.read().unwrap().prepared_stmts.entries.len(),
                GLOBAL_COUNT
            );
        });
    }

    #[test]
    fn prepared_registry_bytes_and_atomic_replacement() {
        database(|db| {
            let big = "a".repeat(ROLE_BYTES - 8);
            for role in ["one", "two", "three", "four"] {
                db.prepare_statement_as_role("x", &big, Some(role)).unwrap();
                db.prepare_statement_as_role("X", &big, Some(role)).unwrap();
                assert!(matches!(
                    db.prepare_statement_as_role("x", &"b".repeat(ROLE_BYTES), Some(role)),
                    Err(DbError::ResourceExhausted(_))
                ));
                assert_eq!(
                    db.get_prepared_statement(Some(role), "x")
                        .unwrap()
                        .as_deref(),
                    Some(big.as_str())
                );
            }
            assert!(matches!(
                db.prepare_statement("new", &"a".repeat(64)),
                Err(DbError::ResourceExhausted(_))
            ));
            db.prepare_statement_as_role("x", "SELECT 1", Some("two"))
                .unwrap();
            db.prepare_statement("new", &"a".repeat(64)).unwrap();
            db.deallocate_prepared("new").unwrap();
            db.deallocate_prepared_as_role("x", Some("two")).unwrap();
            assert_eq!(
                db.inner.read().unwrap().prepared_stmts.bytes,
                3 * big.len() + 3 + 3 + 5 + 4
            );
        });
    }

    #[test]
    fn prepared_registry_session_lifetime_and_role_quota() {
        database(|db| {
            db.query("PREPARE p AS SELECT 1").unwrap();
            for (session, n) in [("pg_first", 2), ("chtcp-second", 3)] {
                let _scope = db.prepared_session(session);
                db.query(&format!("PREPARE p AS SELECT {n}")).unwrap();
                assert_eq!(db.query("EXECUTE p").unwrap().rows[0][0].as_i64(), Some(n));
            }
            db.close_prepared_session("pg_first");
            {
                let _scope = db.prepared_session("pg_first");
                assert!(matches!(db.query("EXECUTE p"), Err(DbError::NotFound(_))));
            }
            db.close_prepared_session("chtcp-second");
            assert_eq!(db.query("EXECUTE p").unwrap().rows[0][0].as_i64(), Some(1));
            {
                let _scope = db.http_prepared_session("reader");
                db.query("PREPARE p AS SELECT 4").unwrap();
            }
            {
                let _scope = db.http_prepared_session("reader");
                assert_eq!(db.query("EXECUTE p").unwrap().rows[0][0].as_i64(), Some(4));
            }
            {
                let mut inner = db.inner.write().unwrap();
                for ts in inner.prepared_stmts.http_sessions.values_mut() {
                    *ts -= HTTP_TTL;
                }
            }
            let _scope = db.http_prepared_session("reader");
            assert!(matches!(db.query("EXECUTE p"), Err(DbError::NotFound(_))));
            assert_eq!(db.inner.read().unwrap().prepared_stmts.entries.len(), 1);
        });
    }
}
