//! Request attribution and statement outcomes. These labels are only for
//! observability. Authorization continues to use the original role and request.
use super::*;

#[derive(Clone)]
pub(crate) struct AuditLabels {
    actor: String,
    role: String,
    tenant: String,
}

/// Connection-login rights snapshot used by lock-free control statements (`SHOW PROCESSLIST`,
/// `KILL QUERY`) so they can enforce admin, superuser, and row-level security scope checks
/// without waiting for the main database lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallerControlRights {
    pub(crate) role_name: Option<String>,
    pub(crate) is_superuser: bool,
    pub(crate) can_admin: bool,
    /// `Some(true)` if the role has any RLS policy, `Some(false)` if verified unscoped, or
    /// `None` if RLS binding was not available when entering the request scope.
    pub(crate) is_rls_bound: Option<bool>,
    /// Monotonic `TrajectDb::auth_epoch` observed when these login rights were captured.
    pub(crate) auth_epoch: u64,
}

impl CallerControlRights {
    pub(crate) fn from_principal(
        principal: &AuthenticatedPrincipal,
        is_rls_bound: Option<bool>,
        auth_epoch: u64,
    ) -> Self {
        let inferred_rls_bound = if principal.is_superuser
            || (principal.is_admin && principal.resolved_role.is_none())
        {
            Some(false)
        } else if !principal.is_admin
            || principal
                .tenant_scopes
                .iter()
                .any(|s| s.starts_with("rls:"))
        {
            Some(true)
        } else {
            is_rls_bound
        };
        Self {
            role_name: principal
                .resolved_role
                .as_ref()
                .map(|r| r.trim().to_ascii_lowercase()),
            is_superuser: principal.is_superuser,
            can_admin: principal.is_admin,
            is_rls_bound: inferred_rls_bound,
            auth_epoch,
        }
    }
}

thread_local! {
    static LABELS: std::cell::RefCell<Option<AuditLabels>> = const { std::cell::RefCell::new(None) };
    static CALLER_RIGHTS: std::cell::RefCell<Option<CallerControlRights>> = const { std::cell::RefCell::new(None) };
    static STATEMENT_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PREPARED_RESOURCE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

pub(crate) struct CallerControlRightsGuard {
    previous: Option<CallerControlRights>,
}

impl CallerControlRightsGuard {
    pub(crate) fn enter(rights: Option<CallerControlRights>) -> Self {
        Self {
            previous: CALLER_RIGHTS.replace(rights),
        }
    }

    pub(crate) fn current() -> Option<CallerControlRights> {
        CALLER_RIGHTS.with_borrow(|r| r.clone())
    }
}

impl Drop for CallerControlRightsGuard {
    fn drop(&mut self) {
        CALLER_RIGHTS.set(self.previous.take());
    }
}

pub(crate) struct PreparedAuditGuard {
    previous: Option<String>,
}

impl PreparedAuditGuard {
    pub(crate) fn enter(name: &str) -> Self {
        let redacted = format!("EXECUTE {name} ([PARAMS REDACTED])");
        Self {
            previous: PREPARED_RESOURCE.replace(Some(redacted)),
        }
    }
}

impl Drop for PreparedAuditGuard {
    fn drop(&mut self) {
        PREPARED_RESOURCE.set(self.previous.take());
    }
}

struct DepthGuard;
impl Drop for DepthGuard {
    fn drop(&mut self) {
        STATEMENT_DEPTH.set(STATEMENT_DEPTH.get().saturating_sub(1));
    }
}

pub(crate) struct AuditRequest {
    previous: Option<AuditLabels>,
    _rights: CallerControlRightsGuard,
    _actor: AuditActorGuard,
}

impl AuditRequest {
    pub(crate) fn enter_with_db(db: &TrajectDb, principal: &AuthenticatedPrincipal) -> Self {
        let rights = db.login_control_rights_for_principal(principal);
        Self::enter_with_rights(principal, rights)
    }

    fn enter_with_rights(
        principal: &AuthenticatedPrincipal,
        rights: CallerControlRights,
    ) -> Self {
        let labels = AuditLabels {
            actor: principal.actor.clone(),
            role: principal
                .resolved_role
                .as_deref()
                .unwrap_or("admin")
                .to_owned(),
            tenant: principal.tenant_label(),
        };
        Self {
            previous: LABELS.replace(Some(labels)),
            _rights: CallerControlRightsGuard::enter(Some(rights)),
            _actor: AuditActorGuard::enter(&principal.actor),
        }
    }
}

impl Drop for AuditRequest {
    fn drop(&mut self) {
        LABELS.set(self.previous.take());
    }
}

impl AuditLabels {
    pub(crate) fn current(actor: Option<&str>, role: Option<&str>) -> Self {
        LABELS
            .with_borrow(|labels| labels.clone())
            .unwrap_or_else(|| Self {
                actor: actor
                    .or(role)
                    .map(str::to_owned)
                    .unwrap_or_else(current_audit_actor),
                role: role.unwrap_or("admin").to_owned(),
                tenant: role.unwrap_or("*").to_owned(),
            })
    }

    pub(crate) fn record(
        &self,
        db: &TrajectDb,
        action: &str,
        resource: &str,
        outcome: &str,
        buffered: bool,
    ) {
        let logger = db.audit_logger();
        let logged = if buffered {
            logger.log_event_buffered(
                &self.actor,
                &self.role,
                &self.tenant,
                action,
                resource,
                outcome,
            )
        } else {
            logger.log_event(
                &self.actor,
                &self.role,
                &self.tenant,
                action,
                resource,
                outcome,
            )
        };
        if let Err(e) = logged {
            // Returning an apparent execution failure for a committed operation
            // could prompt an unsafe retry. Surface the sink error separately.
            eprintln!("[trajectdb] audit outcome append failed for {action}: {e}");
        }
    }

    /// Append a record for an authenticated login (synced when `audit_fsync` is on, the default)
    /// and apply `--audit-on-failure` when it cannot be written. Returns `Err(message)` naming SQLSTATE 58030 when the login must be
    /// refused (fail-operation); logs a warning and returns `Ok` under continue; exits the process
    /// under shutdown. Only for the node that accepts the login, never during replicated apply.
    pub(crate) fn record_login(
        &self,
        db: &TrajectDb,
        action: &str,
        resource: &str,
    ) -> std::result::Result<(), String> {
        let logged = db.audit_logger().log_event(
            &self.actor,
            &self.role,
            &self.tenant,
            action,
            resource,
            "allow",
        );
        match logged {
            Ok(_) => Ok(()),
            Err(err) => login_audit_failure(db, action, &err),
        }
    }
}

/// Apply `--audit-on-failure` to a login whose `action` record could not be appended.
pub(crate) fn login_audit_failure(
    db: &TrajectDb,
    action: &str,
    err: &DbError,
) -> std::result::Result<(), String> {
    use crate::security::enterprise::AuditFailurePolicy;
    match db.audit_logger().failure_policy() {
        AuditFailurePolicy::Continue => {
            if db.audit_logger().append_failures().is_power_of_two() {
                eprintln!(
                    "WARN: accepting logins without their {action} audit record (--audit-on-failure continue): {err}"
                );
            }
            Ok(())
        }
        AuditFailurePolicy::Shutdown => {
            eprintln!(
                "FATAL: {action} audit record could not be written; stopping (--audit-on-failure shutdown): {err}"
            );
            std::process::exit(1);
        }
        AuditFailurePolicy::FailOperation => Err(format!(
            "audit record could not be written; login refused (SQLSTATE 58030): {err}"
        )),
    }
}

pub(crate) fn outcome<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "allow",
        Err(DbError::PermissionDenied(_)) => "deny",
        Err(DbError::InvalidArgument(msg) | DbError::QueryExec(msg))
            if msg.to_ascii_lowercase().contains("permission denied") =>
        {
            "deny"
        }
        Err(_) => "error",
    }
}

pub(crate) fn requires_intent(stmt: &crate::query::ast::Statement) -> bool {
    // COMMIT is permitted in a read-only session but can publish staged writes.
    matches!(stmt, crate::query::ast::Statement::CommitTx { .. })
        || !crate::query::executor::is_read_only_sql_stmt(stmt)
}

impl TrajectDb {
    /// Append the intent before starting a client mutation. Replicated apply
    /// must not make a committed command depend on a replica's local sink.
    pub(crate) fn require_audit_intent(&self, actor: Option<&str>, resource: &str) -> Result<()> {
        if in_replicated_apply() {
            return Ok(());
        }
        let labels = AuditLabels::current(actor, actor);
        self.audit_logger()
            .log_event(
                &labels.actor,
                &labels.role,
                &labels.tenant,
                "mutation.intent",
                resource,
                "requested",
            )
            .map(|_| ())
            .map_err(|err| {
                eprintln!("[trajectdb] audit intent append failed: {err}");
                DbError::Storage("audit intent unavailable, mutation not started".into())
            })
    }

    pub(crate) fn audited_statement<T>(
        &self,
        role: Option<&str>,
        actor: Option<&str>,
        resource: &str,
        pure_select: bool,
        mutating: bool,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let prepared_override = PREPARED_RESOURCE.with_borrow(|r| r.clone());
        let effective_resource = prepared_override.as_deref().unwrap_or(resource);
        let nested_prepared = prepared_override.is_some() && STATEMENT_DEPTH.get() > 0;
        let labels = AuditLabels::current(actor, role);
        let _actor = AuditActorGuard::enter(&labels.actor);
        STATEMENT_DEPTH.set(STATEMENT_DEPTH.get().saturating_add(1));
        let _depth = DepthGuard;
        let result = if mutating && !nested_prepared {
            self.require_audit_intent(Some(&labels.actor), effective_resource)
                .and_then(|()| run())
        } else {
            run()
        };
        if !nested_prepared {
            labels.record(
                self,
                "sql.query",
                effective_resource,
                outcome(&result),
                pure_select && result.is_ok(),
            );
        }
        result
    }
}
