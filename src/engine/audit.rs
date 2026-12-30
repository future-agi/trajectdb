//! Request attribution and statement outcomes. These labels are only for
//! observability. Authorization continues to use the original role and request.
use super::*;

#[derive(Debug, Clone)]
pub(crate) struct AuditLabels {
    actor: String,
    role: String,
    tenant: String,
}

thread_local! {
    static LABELS: std::cell::RefCell<Option<AuditLabels>> = const { std::cell::RefCell::new(None) };
    static STATEMENT_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PREPARED_RESOURCE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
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
    _actor: AuditActorGuard,
}

impl AuditRequest {
    pub(crate) fn enter(principal: &AuthenticatedPrincipal) -> Self {
        Self {
            previous: LABELS.replace(Some(AuditLabels::of_principal(principal))),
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
    pub(crate) fn of_principal(principal: &AuthenticatedPrincipal) -> Self {
        Self {
            actor: principal.actor.clone(),
            role: principal
                .resolved_role
                .as_deref()
                .unwrap_or("admin")
                .to_owned(),
            tenant: principal.tenant_label(),
        }
    }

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

/// `(actor, role)` for a security event raised below a request: its authenticated caller, or on a
/// connection without request labels (PGwire, embedded SQL) the caller that the `sql.query` record
/// of the running statement names. `fallback` names work that no caller started, such as a stream
/// ingest.
///
/// A replicated apply always records `fallback`, so every replica names the same actor for one
/// entry, whichever build it runs.
pub(crate) fn event_caller(fallback: (&str, &str)) -> (String, String) {
    if !crate::storage::custom_tables::ct_int_expr_legacy() {
        if let Some(labels) = LABELS.with_borrow(|labels| labels.clone()) {
            return (labels.actor, labels.role);
        }
        let statement_caller = CURRENT_AUDIT_ACTOR.with_borrow(|actor| actor.clone());
        if let Some(actor) = statement_caller.filter(|actor| !actor.is_empty()) {
            return (actor.clone(), actor);
        }
    }
    (fallback.0.to_owned(), fallback.1.to_owned())
}

pub(crate) fn outcome<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "allow",
        Err(DbError::PermissionDenied(_)) => "deny",
        Err(DbError::InvalidArgument(msg) | DbError::QueryExec(msg))
            if crate::error::is_rights_refusal_text(msg)
                || msg.contains(crate::query::executor::REPLICATED_POLICY_REFUSAL_MSG) =>
        {
            "deny"
        }
        Err(_) => "error",
    }
}

pub(crate) fn requires_intent(stmt: &crate::query::ast::Statement) -> bool {
    // COMMIT is permitted in a read-only session but can publish staged writes.
    matches!(stmt, crate::query::ast::Statement::CommitTx { .. })
        || !crate::query::executor::stmt_never_writes(stmt)
}

/// Start of every refusal of an operation whose audit record could not be written. The propose
/// path reads it to tell this refusal from other storage errors.
pub(crate) const AUDIT_REFUSAL_PREFIX: &str = "audit record could not be written; ";

/// Longest statement text in an audit record, in characters.
const AUDIT_STATEMENT_CHARS: usize = 256;

/// The intent a shard leader records before it appends a replicated mutation to the Raft log: who
/// asked, and the statement or, where the target is personal data, a fixed operation name.
#[derive(Debug, Clone)]
pub(crate) struct PendingIntent {
    labels: AuditLabels,
    resource: String,
}

impl PendingIntent {
    /// Intent for a SQL statement, or `None` when it does not need one. The text follows the rule
    /// of the statement record on a single server: secrets are removed, then personal data when
    /// the server redacts it, and only then the text is cut.
    pub(crate) fn for_statement(
        db: &TrajectDb,
        labels: AuditLabels,
        stmt: &crate::query::ast::Statement,
        sql: &str,
    ) -> Option<Self> {
        requires_intent(stmt).then(|| Self {
            labels,
            resource: db
                .sql_audit_resource(crate::server::routes::format_safe_stmt_for_audit(
                    stmt,
                    sql.trim(),
                ))
                .chars()
                .take(AUDIT_STATEMENT_CHARS)
                .collect(),
        })
    }

    /// Intent for an operation that is recorded under a fixed name, never with its target or any
    /// other text of the request, which could be long, secret or personal.
    pub(crate) fn for_operation(labels: AuditLabels, operation: &'static str) -> Self {
        Self { labels, resource: operation.into() }
    }

    /// Write and sync the record, and apply `--audit-on-failure` when that fails: `continue`
    /// warns and goes on, `shutdown` stops the process, and `fail-operation` refuses the mutation
    /// with SQLSTATE 58030. An I/O error, from which the ledger recovers by itself, is refused as
    /// `ResourceExhausted`, which can be sent again; any other failure needs an operator and is
    /// refused as `Storage`.
    pub(crate) fn record(self, db: &TrajectDb) -> Result<RecordedIntent> {
        use crate::security::enterprise::AuditFailurePolicy;
        let logged = db.audit_logger().log_event(
            &self.labels.actor,
            &self.labels.role,
            &self.labels.tenant,
            "mutation.intent",
            &self.resource,
            "requested",
        );
        let err = match logged {
            Ok(event) => {
                return Ok(RecordedIntent {
                    labels: self.labels,
                    record: Some((event.seq, event.entry_hash)),
                });
            }
            Err(err) => err,
        };
        match db.audit_logger().failure_policy() {
            AuditFailurePolicy::Continue => {
                if db.audit_logger().append_failures().is_power_of_two() {
                    eprintln!(
                        "WARN: replicating writes without their mutation.intent audit record (--audit-on-failure continue): {err}"
                    );
                }
                Ok(RecordedIntent { labels: self.labels, record: None })
            }
            AuditFailurePolicy::Shutdown => {
                eprintln!(
                    "FATAL: mutation.intent audit record could not be written; stopping (--audit-on-failure shutdown): {err}"
                );
                std::process::exit(1);
            }
            AuditFailurePolicy::FailOperation => {
                let msg =
                    format!("{AUDIT_REFUSAL_PREFIX}write not started (SQLSTATE 58030): {err}");
                Err(if matches!(err, DbError::Io(_)) {
                    DbError::ResourceExhausted(msg)
                } else {
                    DbError::Storage(msg)
                })
            }
        }
    }
}

/// A [`PendingIntent`] after its record was written, or was allowed to be missing
/// (`--audit-on-failure continue`).
#[derive(Debug, Clone)]
pub(crate) struct RecordedIntent {
    labels: AuditLabels,
    /// Sequence number and hash of the record in this server's ledger.
    record: Option<(u64, String)>,
}

impl RecordedIntent {
    /// Sequence number of the intent in this server's ledger, or `none`.
    pub(crate) fn number(&self) -> String {
        self.record.as_ref().map_or_else(|| "none".into(), |(seq, _)| seq.to_string())
    }

    pub(crate) fn record(&self) -> Option<&(u64, String)> {
        self.record.as_ref()
    }

    pub(crate) fn actor(&self) -> &str {
        &self.labels.actor
    }

    /// Best-effort record of what became of the mutation. A failure is only reported, because an
    /// error for a committed write could prompt an unsafe retry.
    pub(crate) fn record_outcome(&self, db: &TrajectDb, resource: &str, outcome: &str) {
        self.labels.record(db, "mutation.outcome", resource, outcome, false);
    }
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

    /// [`Self::require_audit_intent`] for an operation that is recorded under a fixed name, never
    /// with its target or any other text of the request, which could be long, secret or personal.
    pub(crate) fn require_operation_intent(
        &self,
        actor: Option<&str>,
        operation: &'static str,
    ) -> Result<()> {
        self.require_audit_intent(actor, operation)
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
        // Without any caller the labels hold the placeholder `admin`. The slot stays empty then,
        // so that [`event_caller`] uses the fallback of its event.
        let has_caller = actor.or(role).is_some()
            || LABELS.with_borrow(Option::is_some)
            || CURRENT_AUDIT_ACTOR.with_borrow(|a| a.as_deref().is_some_and(|a| !a.is_empty()));
        let _actor = AuditActorGuard::enter(if has_caller { &labels.actor } else { "" });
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

#[cfg(test)]
mod outcome_tests {
    use super::outcome;
    use crate::error::DbError;

    #[test]
    fn audit_outcome_distinguishes_rights_refusal_from_echoed_client_value() {
        assert_eq!(outcome::<()>(&Ok(())), "allow");
        assert_eq!(
            outcome::<()>(&Err(DbError::PermissionDenied("denied".into()))),
            "deny"
        );
        for msg in [
            "permission denied: x",
            "permission denied for role 'a' on table 't'",
            "Permission denied on dictionary 'd'",
            "allowed_local_root '/x' is inaccessible: Permission denied (os error 13)",
        ] {
            assert_eq!(
                outcome::<()>(&Err(DbError::InvalidArgument(msg.into()))),
                "deny",
                "InvalidArgument({msg:?})"
            );
            assert_eq!(
                outcome::<()>(&Err(DbError::QueryExec(msg.into()))),
                "deny",
                "QueryExec({msg:?})"
            );
        }
        assert_eq!(
            outcome::<()>(&Err(DbError::InvalidArgument(
                "unsupported dateAdd unit 'permission denied'".into()
            ))),
            "error"
        );
        assert_eq!(
            outcome::<()>(&Err(DbError::QueryExec(
                "unsupported dateAdd unit 'permission denied'".into()
            ))),
            "error"
        );
    }
}
