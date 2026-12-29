//! Statement templates share a database budget across connections and roles.
use super::{DbError, PreparedStatementEntry, Result, TrajectDb};
use crate::query::lexer::SqlDialect;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const GLOBAL_COUNT: usize = 4096;
const GLOBAL_BYTES: usize = 32 << 20;
// Connections of one pool share a role, so each session has its own count within the role.
const ROLE_COUNT: usize = 2048;
const SCOPE_COUNT: usize = 512;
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

impl Usage {
    /// Usage after a template of `old` bytes gives way to one of `new` bytes.
    fn replace(mut self, old: Option<usize>, new: Option<usize>) -> Self {
        if let Some(bytes) = old {
            self.count -= 1;
            self.bytes -= bytes;
        }
        if let Some(bytes) = new {
            self.count += 1;
            self.bytes = self.bytes.saturating_add(bytes);
        }
        self
    }

    /// `true` when going from `before` to `self` grows past a limit. Usage that committed
    /// entries already took above a limit may still shrink or stay as it is.
    fn grows_past(self, before: Self, count: usize, bytes: usize) -> bool {
        (self.count > count && self.count > before.count)
            || (self.bytes > bytes && self.bytes > before.bytes)
    }
}

/// What a template counts against: the database, its role, and its role within one session or,
/// without one, within the role scope.
#[derive(Clone, Copy)]
struct Shares {
    total: Usage,
    role: Usage,
    scope: Usage,
}

impl Shares {
    fn at_count_limit(self) -> bool {
        self.total.count >= GLOBAL_COUNT
            || self.role.count >= ROLE_COUNT
            || self.scope.count >= SCOPE_COUNT
    }

    fn replace(self, old: Option<usize>, new: Option<usize>) -> Self {
        Self {
            total: self.total.replace(old, new),
            role: self.role.replace(old, new),
            scope: self.scope.replace(old, new),
        }
    }
}

type ScopeKey = (Option<String>, Option<Arc<str>>);

/// Time of the last request of an HTTP session. Readers refresh it under the shared lock.
struct LastUse(AtomicI64);

impl LastUse {
    fn now_ms() -> i64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as i64
    }

    fn new() -> Self {
        Self(AtomicI64::new(Self::now_ms()))
    }

    fn expired(&self) -> bool {
        Self::now_ms() - self.0.load(Ordering::Relaxed) >= HTTP_TTL.as_millis() as i64
    }

    fn refresh(&self) {
        self.0.fetch_max(Self::now_ms(), Ordering::Relaxed);
    }
}

/// A statement name with the template that a write stores under it, or `None` when the write
/// drops it.
pub(crate) type PreparedChange = (String, Option<String>);

/// `DEALLOCATE ALL`, unless a statement has that name.
pub(crate) fn is_deallocate_all((name, sql): &PreparedChange) -> bool {
    sql.is_none() && name.eq_ignore_ascii_case("all")
}

#[derive(Default)]
pub(super) struct Registry {
    pub(super) entries: HashMap<PreparedKey, PreparedStatementEntry>,
    /// Live templates. Entries from before a snapshot install stay readable, but only this
    /// replica holds them, so they take no share of the limits.
    total: Usage,
    roles: HashMap<Option<String>, Usage>,
    scopes: HashMap<ScopeKey, Usage>,
    http_sessions: HashMap<Arc<str>, LastUse>,
}

impl Registry {
    fn live_bytes(&self, key: &PreparedKey) -> Option<usize> {
        self.entries
            .get(key)
            .filter(|entry| !entry.stale_after_snapshot)
            .map(|entry| key.bytes(&entry.sql_template))
    }

    fn shares(&self, key: &PreparedKey) -> Shares {
        let scope = (key.role.clone(), key.session.clone());
        Shares {
            total: self.total,
            role: self.roles.get(&key.role).copied().unwrap_or_default(),
            scope: self.scopes.get(&scope).copied().unwrap_or_default(),
        }
    }

    fn set_shares(&mut self, key: &PreparedKey, shares: Shares) {
        fn put<K: std::hash::Hash + Eq>(map: &mut HashMap<K, Usage>, key: K, usage: Usage) {
            if usage.count == 0 {
                map.remove(&key);
            } else {
                map.insert(key, usage);
            }
        }
        self.total = shares.total;
        put(&mut self.roles, key.role.clone(), shares.role);
        put(&mut self.scopes, (key.role.clone(), key.session.clone()), shares.scope);
    }

    fn check(before: Shares, after: Shares) -> Result<()> {
        if after.total.grows_past(before.total, GLOBAL_COUNT, GLOBAL_BYTES)
            || after.role.grows_past(before.role, ROLE_COUNT, ROLE_BYTES)
            || after.scope.grows_past(before.scope, SCOPE_COUNT, ROLE_BYTES)
        {
            return Err(DbError::ResourceExhausted(
                "prepared statement capacity reached, DEALLOCATE unused statements".into(),
            ));
        }
        Ok(())
    }

    /// Check the changes of one write in statement order, each against the usage that the ones
    /// before it leave.
    fn check_changes(&self, role: Option<&str>, changes: &[PreparedChange]) -> Result<()> {
        let role = role.map(str::to_ascii_lowercase);
        let mut usage = self.shares(&PreparedKey {
            role: role.clone(),
            session: None,
            name: String::new(),
        });
        let mut pending: HashMap<PreparedKey, Option<usize>> = HashMap::new();
        for change in changes {
            let (name, sql) = change;
            let key = PreparedKey {
                role: role.clone(),
                session: None,
                name: name.to_ascii_lowercase(),
            };
            let old = pending.get(&key).copied().unwrap_or_else(|| self.live_bytes(&key));
            // A log entry drops one name, on every build. Say so where the caller needs the room.
            if old.is_none()
                && is_deallocate_all(change)
                && usage.at_count_limit()
            {
                return Err(DbError::ResourceExhausted(
                    "prepared statement capacity reached and DEALLOCATE ALL frees nothing on a \
                     replicated database, DEALLOCATE unused statements by name"
                        .into(),
                ));
            }
            let new = sql.as_deref().map(|sql| key.bytes(sql));
            let next = usage.replace(old, new);
            Self::check(usage, next)?;
            usage = next;
            pending.insert(key, new);
        }
        Ok(())
    }

    /// `limited` is false only for an entry of the replicated log. Its leader has checked the
    /// limits, and a replica that refused it now would stop applying the log.
    pub(super) fn store(
        &mut self,
        key: PreparedKey,
        sql: &str,
        sql_dialect: SqlDialect,
        pg_dialect: bool,
        limited: bool,
    ) -> Result<()> {
        self.expire_http();
        let old = self.live_bytes(&key);
        let new = Some(key.bytes(sql));
        let before = self.shares(&key);
        let after = before.replace(old, new);
        if limited {
            Self::check(before, after)?;
        }
        let entry = PreparedStatementEntry {
            sql_template: sql.to_owned(),
            sql_dialect,
            pg_dialect,
            stale_after_snapshot: false,
        };
        if let Some(session) = &key.session
            && session.starts_with("http:")
        {
            self.http_sessions.insert(session.clone(), LastUse::new());
        }
        self.set_shares(&key, after);
        self.entries.insert(key, entry);
        Ok(())
    }

    pub(super) fn remove(&mut self, key: &PreparedKey) {
        let live = self.live_bytes(key);
        if self.entries.remove(key).is_none() {
            return;
        }
        if live.is_some() {
            self.set_shares(key, self.shares(key).replace(live, None));
        }
        if let Some(session) = &key.session
            && session.starts_with("http:")
            && !self.entries.keys().any(|k| k.session == key.session)
        {
            self.http_sessions.remove(session);
        }
    }

    pub(super) fn mark_stale_after_snapshot(&mut self) {
        for entry in self.entries.values_mut() {
            entry.stale_after_snapshot = true;
        }
        self.total = Usage::default();
        self.roles.clear();
        self.scopes.clear();
    }

    /// Remove every template of the role and session of `key`.
    pub(super) fn remove_scope(&mut self, key: &PreparedKey) {
        let keys: Vec<_> = self
            .entries
            .keys()
            .filter(|k| k.role == key.role && k.session == key.session)
            .cloned()
            .collect();
        for key in keys {
            self.remove(&key);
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
            .filter(|(_, last)| last.expired())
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
        let _ = self.expire_http_prepared(Some(&id));
        self.prepared_session(&id)
    }

    /// Retire the templates of idle HTTP sessions and refresh `active`. Every request with a
    /// session ID comes through here, so the exclusive database lock is taken only when a
    /// session has expired.
    fn expire_http_prepared(&self, active: Option<&str>) -> Result<()> {
        {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let sessions = &db.prepared_stmts.http_sessions;
            // An expired session must not come back to life before it is retired.
            if let Some(last) = active.and_then(|id| sessions.get(id))
                && !last.expired()
            {
                last.refresh();
            }
            if !sessions.values().any(LastUse::expired) {
                return Ok(());
            }
        }
        self.inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .prepared_stmts
            .expire_http();
        Ok(())
    }

    pub(crate) fn close_prepared_session(&self, session: &str) {
        if let Ok(mut db) = self.inner.write() {
            db.prepared_stmts.close(session);
        }
    }

    pub(super) fn prepared_stmt_key(&self, role: Option<&str>, name: &str) -> PreparedKey {
        // A log entry names no session, so it uses the role scope on every replica, also when
        // the thread that applies it serves a connection.
        let session = if crate::cluster::apply_level::in_scoped_apply_level() {
            None
        } else {
            SESSION.with(|slot| {
                slot.borrow()
                    .as_ref()
                    .filter(|(db, _)| *db == self.instance_id)
                    .map(|(_, id)| id.clone())
            })
        };
        PreparedKey {
            role: role.map(str::to_ascii_lowercase),
            name: name.to_ascii_lowercase(),
            session,
        }
    }

    /// Check the templates that a replicated write stores, before its leader logs it. This is
    /// the only place where the limits apply to such a write (see [`Registry::store`]).
    pub(crate) fn check_prepared_capacity(
        &self,
        role: Option<&str>,
        changes: &[PreparedChange],
    ) -> Result<()> {
        self.expire_http_prepared(None)?;
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.prepared_stmts.check_changes(role, changes)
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
                for i in 0..SCOPE_COUNT {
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

    /// Connections of one pool share a role. Each brings its own few statements.
    #[test]
    fn prepared_registry_sessions_of_a_role_have_their_own_count() {
        database(|db| {
            let prepare = |session: usize, name: &str| {
                let _scope = db.prepared_session(&format!("pg_{session}"));
                db.prepare_statement_as_role(name, "SELECT 1", Some("app"))
            };
            for session in 0..400 {
                for name in ["a", "b", "c"] {
                    prepare(session, name).unwrap();
                }
            }
            // One session still has a limit, and so do all sessions of a role together.
            for i in 3..SCOPE_COUNT {
                prepare(0, &format!("p{i}")).unwrap();
            }
            assert!(matches!(prepare(0, "extra"), Err(DbError::ResourceExhausted(_))));
            let used = 400 * 3 + SCOPE_COUNT - 3;
            for i in used..ROLE_COUNT {
                prepare(1000 + i, "p").unwrap();
            }
            assert!(matches!(prepare(1, "extra"), Err(DbError::ResourceExhausted(_))));
            db.prepare_statement_as_role("p", "SELECT 1", Some("other")).unwrap();
            db.close_prepared_session("pg_0");
            prepare(1, "extra").unwrap();
        });
    }

    #[test]
    fn prepared_registry_deallocate_all_clears_the_callers_scope() {
        use crate::cluster::apply_level::ApplyLevelScope;
        database(|db| {
            let fill = || {
                for i in 0..SCOPE_COUNT {
                    db.prepare_statement(&format!("p{i}"), "SELECT 1").unwrap();
                }
            };
            fill();
            db.prepare_statement_as_role("p", "SELECT 1", Some("other")).unwrap();
            {
                let _scope = db.prepared_session("pg_other");
                db.prepare_statement("p", "SELECT 1").unwrap();
                db.query("DEALLOCATE ALL").unwrap();
                assert!(db.get_prepared_statement(None, "p").unwrap().is_none());
            }
            assert!(db.prepare_statement("extra", "SELECT 1").is_err());
            db.query("DEALLOCATE ALL").unwrap();
            assert_eq!(db.inner.read().unwrap().prepared_stmts.entries.len(), 1);
            fill();
            // An entry of the replicated log keeps dropping only a statement of that name.
            for level in 1..=3 {
                let _entry = ApplyLevelScope::enter(level);
                db.deallocate_prepared("all").unwrap();
            }
            assert_eq!(db.inner.read().unwrap().prepared_stmts.entries.len(), SCOPE_COUNT + 1);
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
                db.inner.read().unwrap().prepared_stmts.total.bytes,
                3 * big.len() + 3 + 3 + 5 + 4
            );
        });
    }

    #[test]
    fn prepared_registry_checks_a_write_in_statement_order() {
        database(|db| {
            let store = |name: &str| (name.to_owned(), Some("SELECT 1".to_owned()));
            let drop_one = |name: &str| (name.to_owned(), None);
            let batch = |n: usize| (0..n).map(|i| store(&format!("p{i}"))).collect::<Vec<_>>();
            let check = |changes: &[PreparedChange]| db.check_prepared_capacity(Some("R"), changes);
            check(&batch(SCOPE_COUNT)).unwrap();
            assert!(matches!(
                check(&batch(SCOPE_COUNT + 1)),
                Err(DbError::ResourceExhausted(_))
            ));
            for i in 0..SCOPE_COUNT {
                db.prepare_statement_as_role(&format!("p{i}"), "SELECT 1", Some("r"))
                    .unwrap();
            }
            // A replacement and a freed slot need no new room, in either letter case.
            check(&[store("P0"), store("p0")]).unwrap();
            check(&[drop_one("P0"), store("next")]).unwrap();
            check(&[drop_one("absent")]).unwrap();
            assert!(check(&[drop_one("ALL")]).is_err());
            check(&[drop_one("p0"), drop_one("all")]).unwrap();
            assert!(check(&[store("next"), drop_one("p0")]).is_err());
            assert!(check(&[drop_one("p0"), drop_one("P0"), store("a"), store("b")]).is_err());
            // Another connection's session never changes the role scope of a log entry.
            let _scope = db.prepared_session("pg_other");
            check(&[store("p0")]).unwrap();
            assert!(check(&[store("next")]).is_err());
            assert!(
                check(&[drop_one("p0"), ("p0".into(), Some("a".repeat(ROLE_BYTES)))]).is_err()
            );
        });
    }

    #[test]
    fn prepared_registry_committed_entries_and_snapshots_never_refuse() {
        use crate::cluster::apply_level::ApplyLevelScope;
        database(|db| {
            let live = |db: &TrajectDb| db.inner.read().unwrap().prepared_stmts.total.count;
            for i in 0..SCOPE_COUNT {
                db.prepare_statement(&format!("p{i}"), "SELECT 1").unwrap();
            }
            // Templates from before a snapshot stay readable and leave the limits to new ones.
            db.mark_prepared_statements_stale_after_snapshot().unwrap();
            assert_eq!(live(db), 0);
            db.deallocate_prepared("p1").unwrap();
            assert!(db.get_prepared_statement(None, "p0").unwrap().is_some());
            for i in 0..SCOPE_COUNT {
                db.prepare_statement(&format!("q{i}"), "SELECT 1").unwrap();
            }
            assert!(db.prepare_statement("p0", "SELECT 2").is_err());
            assert_eq!(live(db), SCOPE_COUNT);

            for level in 1..=3 {
                let _entry = ApplyLevelScope::enter(level);
                let _scope = db.prepared_session("pg_serving_thread");
                db.prepare_statement(&format!("over{level}"), &"a".repeat(ROLE_BYTES))
                    .unwrap();
            }
            assert_eq!(live(db), SCOPE_COUNT + 3);
            assert!(db.get_prepared_statement(None, "over3").unwrap().is_some());
            // Above the limits a statement can still be replaced or dropped, but not added.
            db.prepare_statement("over1", "SELECT 1").unwrap();
            assert!(db.prepare_statement("more", "SELECT 1").is_err());
            db.query_as_role_replicated_apply("PREPARE q0 AS SELECT 3", None)
                .unwrap();
            assert!(
                db.query_as_role_replicated_apply("PREPARE more AS SELECT 1", None)
                    .is_err(),
                "a migration on a single server keeps the limits"
            );
        });
    }

    #[test]
    fn prepared_registry_http_reads_share_the_database_lock() {
        database(|db| {
            {
                let _scope = db.http_prepared_session("active");
                db.query("PREPARE p AS SELECT 4").unwrap();
            }
            let last_use = |back_ms: i64| {
                let inner = db.inner.read().unwrap();
                let last = inner.prepared_stmts.http_sessions.values().next().unwrap();
                last.0.fetch_sub(back_ms, Ordering::Relaxed) - back_ms
            };
            // Both a session with templates and one without get their scope while another
            // reader holds the lock, and the active one is refreshed.
            let old = last_use(HTTP_TTL.as_millis() as i64 / 2);
            std::thread::scope(|threads| {
                let (done, finished) = std::sync::mpsc::channel();
                let reader = db.inner.read().unwrap();
                threads.spawn(move || {
                    for id in ["active", "reader"] {
                        let _scope = db.http_prepared_session(id);
                    }
                    let _ = done.send(());
                });
                let outcome = finished.recv_timeout(Duration::from_secs(20));
                drop(reader);
                outcome.expect("a request with a session ID waited for the exclusive lock");
            });
            assert!(last_use(0) > old);
            // The check before a replicated write frees what expired sessions still hold.
            last_use(HTTP_TTL.as_millis() as i64);
            db.check_prepared_capacity(None, &[("p".into(), Some("SELECT 1".into()))])
                .unwrap();
            let inner = db.inner.read().unwrap();
            assert!(inner.prepared_stmts.entries.is_empty());
            assert!(inner.prepared_stmts.http_sessions.is_empty());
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
                let inner = db.inner.read().unwrap();
                for last in inner.prepared_stmts.http_sessions.values() {
                    last.0.fetch_sub(HTTP_TTL.as_millis() as i64, Ordering::Relaxed);
                }
            }
            let _scope = db.http_prepared_session("reader");
            assert!(matches!(db.query("EXECUTE p"), Err(DbError::NotFound(_))));
            assert_eq!(db.inner.read().unwrap().prepared_stmts.entries.len(), 1);
        });
    }
}
