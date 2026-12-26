//! Resolve the final set of startup CLI roles before touching the role catalog.
//! Writable servers and read-only readers share the exact same ownership checks.
use super::*;

pub(super) struct Plan {
    batch: Batch,
    warnings: Vec<String>,
    admin_changes: Vec<String>,
}

/// One atomic recovery unit. Existing SQL role DDL keeps its RolePut/RoleDrop format.
pub(super) struct Batch {
    at: u64,
    puts: Vec<GrantedRole>,
    drops: Vec<String>,
}

impl Batch {
    fn changed(&self) -> bool {
        !self.puts.is_empty() || !self.drops.is_empty()
    }

    fn encode(&self) -> Vec<u8> {
        JsonValue::Object(BTreeMap::from([
            ("at".into(), JsonValue::Int(self.at as i64)),
            (
                "puts".into(),
                JsonValue::Array(
                    self.puts
                        .iter()
                        .map(|role| role.to_storage_json_with_origin(RoleOrigin::CliManaged))
                        .collect(),
                ),
            ),
            (
                "drops".into(),
                JsonValue::Array(self.drops.iter().cloned().map(JsonValue::String).collect()),
            ),
        ]))
        .to_canonical_string()
        .into_bytes()
    }

    pub(super) fn decode(payload: &[u8]) -> Result<Self> {
        let invalid = || DbError::Corruption("invalid CLI role batch".into());
        let value =
            crate::codec::json::parse(std::str::from_utf8(payload).map_err(|_| invalid())?)?;
        let at = value
            .get("at")
            .and_then(JsonValue::as_u64)
            .ok_or_else(invalid)?;
        let mut names = HashSet::new();
        let mut batch = Batch {
            at,
            puts: Vec::new(),
            drops: Vec::new(),
        };
        for row in value
            .get("puts")
            .and_then(JsonValue::as_array)
            .ok_or_else(invalid)?
        {
            let (role, origin) = RoleDef::from_json_with_origin(row)?;
            if origin != RoleOrigin::CliManaged
                || role.created_ns != at
                || !names.insert(role.role_name.to_ascii_lowercase())
            {
                return Err(invalid());
            }
            batch.puts.push(role);
        }
        for item in value
            .get("drops")
            .and_then(JsonValue::as_array)
            .ok_or_else(invalid)?
        {
            let name = item.as_str().ok_or_else(invalid)?;
            if !names.insert(name.to_ascii_lowercase()) {
                return Err(invalid());
            }
            batch.drops.push(name.to_string());
        }
        Ok(batch)
    }

    pub(super) fn install(&self, eval: &mut EvalLsmStore) {
        eval.install_cli_roles(&self.drops, &self.puts, self.at);
    }
}

pub(super) fn configured_roles(entries: &[(Option<String>, String)]) -> Result<Vec<GrantedRole>> {
    let mut roles = Vec::with_capacity(entries.len());
    let mut names = HashSet::new();
    let mut bindings = HashMap::new();
    let mut unnamed = 0usize;
    for (name, value) in entries {
        let name = match name {
            Some(name) => name.trim().to_ascii_lowercase(),
            None => {
                let index = unnamed;
                unnamed += 1;
                if index == 0 {
                    "admin".to_owned()
                } else {
                    format!("user_{index}")
                }
            }
        };
        if name.is_empty() || value.is_empty() {
            return Err(DbError::InvalidArgument("empty CLI role or binding".into()));
        }
        if !names.insert(name.clone()) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate CLI role '{name}'"
            )));
        }
        let admin = matches!(name.as_str(), "admin" | "superuser" | "root");
        let readonly = is_cli_readonly_role_name(&name);
        let role = GrantedRole::from(RoleDef {
            role_name: name,
            is_superuser: admin,
            can_admin: admin,
            can_write: !readonly,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(crate::security::ensure_hashed_api_key(value)),
            created_ns: 0,
        });
        if let Some(id) = role.api_key_b3_bytes()
            && let Some(previous) = bindings.insert(id, role.role_name.clone())
        {
            return Err(binding_conflict(&previous));
        }
        roles.push(role);
    }
    Ok(roles)
}

fn binding_conflict(name: &str) -> DbError {
    DbError::InvalidArgument(format!("API key is already bound to another role '{name}'"))
}

/// Refusal for a keys-file role whose name matches a role that the keys file does not own.
/// The message names the other role's origin and the remedy for that origin. The keys file never
/// takes over such a role, and nothing is changed when this is returned.
fn cli_role_origin_conflict(name: &str, origin: RoleOrigin) -> DbError {
    let (owner, remedy) = match origin {
        RoleOrigin::OidcScoped => (
            "an OIDC-scoped role of the same name".to_string(),
            "rename the role on that line of --api-keys-file, then restart".to_string(),
        ),
        _ => (
            "a role of the same name created by SQL".to_string(),
            format!(
                "rename the role on that line of --api-keys-file, or run DROP ROLE {name} as an admin, then restart"
            ),
        ),
    };
    DbError::InvalidArgument(format!(
        "CLI role '{name}' conflicts with a separately managed role: --api-keys-file lists '{name}', which is {owner}; no roles were changed. Fix: {remedy}"
    ))
}

/// What reconciling the startup API-key roles (`--api-keys-file` and `TRAJECTDB_API_KEYS`) would
/// change at the next start, computed without changing anything. Returned by
/// [`TrajectDb::preview_cli_api_key_roles`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliRolePreview {
    /// Keys-file roles whose stored record would be created or rewritten: a new role, a new key
    /// binding or changed privilege flags. Roles that stay unchanged are not listed.
    pub binds: Vec<String>,
    /// Keys-file roles that would be removed because the key list no longer names them.
    pub drops: Vec<String>,
    /// Messages the start logs as `[SECURITY WARNING]`: a key binding that moves to another role,
    /// and pre-upgrade keyed roles that are kept because their origin is unknown.
    pub warnings: Vec<String>,
    /// Changes to an existing role's `can_admin` or `is_superuser` flag, which the start logs as
    /// `[SECURITY WARNING] CLI role reconciliation changed ...`.
    pub privilege_changes: Vec<String>,
}

impl Plan {
    fn build(
        configured: &[GrantedRole],
        db: &DbInner,
        eval: &EvalLsmStore,
        reader: bool,
    ) -> Result<Self> {
        // An older CLI overlay may hide a role from a newly mounted run. Start
        // from the durable generation and retain unrelated in-memory roles.
        let mut existing: BTreeMap<_, _> = eval
            .all_roles_with_origin()?
            .into_iter()
            .map(|(role, origin)| (role.role_name.to_ascii_lowercase(), (role, origin)))
            .collect();
        for (name, entry) in &db.ephemeral_roles {
            if entry.1 != RoleOrigin::CliManaged {
                existing.insert(name.clone(), entry.clone());
            } else if reader {
                existing
                    .entry(name.clone())
                    .or_insert_with(|| entry.clone());
            }
        }
        let at = existing.values().fold(now_unix_nanos(), |time, (role, _)| {
            time.max(role.created_ns.saturating_add(1))
        });
        let mut plan = Self {
            batch: Batch {
                at,
                puts: Vec::new(),
                drops: Vec::new(),
            },
            warnings: Vec::new(),
            admin_changes: Vec::new(),
        };
        let names: HashSet<_> = configured.iter().map(|r| r.role_name.as_str()).collect();
        let mut reserved = HashMap::new();
        let mut previous = HashMap::new();
        for (name, (role, origin)) in &existing {
            let listed = names.contains(name.as_str());
            let managed = match origin {
                RoleOrigin::CliManaged => true,
                RoleOrigin::Legacy => {
                    listed
                        || (role.api_key.is_some()
                            && (!configured.is_empty()
                                || is_legacy_cli_revokable_on_empty_list(role)))
                }
                RoleOrigin::SqlManaged | RoleOrigin::OidcScoped => false,
            };
            if !managed && listed {
                return Err(cli_role_origin_conflict(name, *origin));
            }
            if managed && !listed {
                plan.batch.drops.push(name.clone());
            } else if !managed && *origin == RoleOrigin::Legacy && role.api_key.is_some() {
                plan.warnings.push(format!(
                    "Preserved pre-upgrade legacy non-superuser custom-named API-key role '{name}' on empty CLI key list (origin unknown; classified as non-CLI to avoid deleting pre-upgrade SQL roles). Run `DROP ROLE {name}` or add it to `--api-keys-file` to bring it under CLI lifecycle management."
                ));
            }
            if let Some(id) = role.api_key_b3_bytes() {
                if managed {
                    previous.insert(id, name);
                } else {
                    reserved.insert(id, name);
                }
            }
        }
        for target in configured {
            let mut role = target.clone();
            let name = role.role_name.clone();
            let binding = role.api_key_b3_bytes();
            if let Some(id) = binding {
                if let Some(owner) = reserved.get(&id) {
                    return Err(binding_conflict(owner));
                }
                if let Some(old) = previous.get(&id)
                    && **old != name
                {
                    plan.warnings.push(format!(
                        "CLI binding moved from role '{old}' to role '{name}' (superuser={})",
                        role.is_superuser
                    ));
                }
            }
            if let Some((old, origin)) = existing.get(&name) {
                // Stored grants belong to the role and survive restarts,
                // including per-table write grants and exceptions.
                role.definition.can_write = old.can_write;
                role.definition.allowed_tables.clone_from(&old.allowed_tables);
                role.write_tables.clone_from(&old.write_tables);
                role.write_exceptions.clone_from(&old.write_exceptions);
                role.legacy_broad_write = old.legacy_broad_write;
                role.suppress_cli_write_default = old.suppress_cli_write_default;
                if old.can_admin != role.can_admin || old.is_superuser != role.is_superuser {
                    plan.admin_changes.push(format!(
                        "role={name} can_write={} -> {} can_admin={} -> {} is_superuser={} -> {}",
                        old.can_write,
                        role.can_write,
                        old.can_admin,
                        role.can_admin,
                        old.is_superuser,
                        role.is_superuser
                    ));
                } else if !reader
                    && *origin == RoleOrigin::CliManaged
                    && old.api_key_b3_bytes() == binding
                {
                    // No change to this record. Preserve its stored revision.
                    continue;
                }
            }
            if reader {
                role.definition.can_write = false;
                role.write_tables.clear();
            }
            role.definition.created_ns = at;
            plan.batch.puts.push(role);
        }
        Ok(plan)
    }

    pub(super) fn install_reader(self, db: &mut DbInner, latch_exists: bool, has_configured: bool) {
        for message in self.warnings {
            eprintln!("[SECURITY WARNING] {message}");
        }
        db.ephemeral_roles
            .retain(|_, (_, origin)| *origin != RoleOrigin::CliManaged);
        if self.batch.changed() || has_configured || latch_exists {
            db.config.auth_required = true;
        }
        for name in self.batch.drops {
            db.ephemeral_revoked_roles.insert(name);
        }
        for role in self.batch.puts {
            db.ephemeral_revoked_roles.remove(&role.role_name);
            db.ephemeral_roles
                .insert(role.role_name.clone(), (role, RoleOrigin::CliManaged));
        }
    }
}

/// Remove in-memory `OidcScoped` roles from `ephemeral_roles` when the staged store already
/// carries a non-superuser, non-admin record of the same name so writer role changes take effect
/// on the next reader refresh.
///
/// - Stored role with `!is_superuser && !can_admin`: remove the ephemeral entry.
/// - Stored role with `is_superuser || can_admin`: keep the ephemeral entry so active requests do
///   not inherit elevated privileges.
/// - No stored role (`Ok(None)`, including delete markers): keep the ephemeral entry because the
///   writer's record may not have arrived yet.
/// - Lookup error (`Err(_)`): remove all `OidcScoped` entries and stop inspecting so the refresh
///   completes and the stored catalog decides.
pub(super) fn prune_reader_ephemeral_oidc_roles(
    ephemeral_roles: &mut HashMap<String, (GrantedRole, RoleOrigin)>,
    staged: &EvalLsmStore,
) {
    let mut to_remove = Vec::new();
    let mut drop_all_oidc = false;
    for (name, (_, origin)) in ephemeral_roles.iter() {
        if *origin != RoleOrigin::OidcScoped {
            continue;
        }
        match staged.get_role_with_origin(name) {
            Ok(Some((stored, _))) => {
                if !stored.is_superuser && !stored.can_admin {
                    to_remove.push(name.clone());
                }
            }
            Ok(None) => {}
            Err(_) => {
                drop_all_oidc = true;
                break;
            }
        }
    }
    if drop_all_oidc {
        ephemeral_roles.retain(|_, (_, origin)| *origin != RoleOrigin::OidcScoped);
    } else {
        for name in to_remove {
            ephemeral_roles.remove(&name);
        }
    }
}

impl TrajectDb {
    pub(super) fn plan_reader_roles(
        &self,
        db: &DbInner,
        staged: &EvalLsmStore,
    ) -> Result<Option<(Plan, bool)>> {
        let configured = self
            .cli_reconciled_roles
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        configured
            .as_ref()
            .map(|roles| {
                let plan = Plan::build(roles, db, staged, true)?;
                Ok((plan, !roles.is_empty()))
            })
            .transpose()
    }

    /// Fail closed when a freshly published catalog conflicts with the
    /// reader's CLI overlay. The catalog itself must continue to advance so
    /// revocations and new data are not stranded behind a stale manifest.
    pub(super) fn revoke_reader_cli_roles(&self, db: &mut DbInner, reason: &DbError) {
        let mut revoked = HashSet::new();
        db.ephemeral_roles.retain(|name, (_, origin)| {
            if *origin == RoleOrigin::CliManaged {
                revoked.insert(name.clone());
                false
            } else {
                true
            }
        });
        if let Ok(configured) = self.cli_reconciled_roles.lock()
            && let Some(roles) = configured.as_ref()
        {
            revoked.extend(roles.iter().map(|role| role.role_name.to_ascii_lowercase()));
        }
        db.ephemeral_revoked_roles.extend(revoked.iter().cloned());
        db.config.auth_required = true;
        self.rebuild_auth_cache_locked(db);
        eprintln!(
            "[SECURITY WARNING] reader CLI role overlay revoked during manifest refresh: {reason}"
        );
    }

    /// Compute what [`Self::sync_cli_api_key_roles`] would change for `api_keys` without changing
    /// anything: no role, WAL record, `cli_auth_latched` file or audit record is written. Returns
    /// the error that call would return, for example when a keys-file role has the name of a role
    /// created by SQL or of an OIDC-scoped role. Fails when eval SSTs that can hold roles are
    /// stored in an object store this handle has not attached, because the role catalog read here
    /// would then be incomplete.
    pub fn preview_cli_api_key_roles(
        &self,
        api_keys: &[(Option<String>, String)],
    ) -> Result<CliRolePreview> {
        let configured = configured_roles(api_keys)?;
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if db.eval_lsm.has_pending_remote_ssts() {
            return Err(DbError::InvalidArgument(
                "the role catalog includes eval SSTs in an object store that is not attached, so the roles cannot be checked from this data directory alone".into(),
            ));
        }
        let plan = Plan::build(&configured, &db, &db.eval_lsm, self.read_only)?;
        Ok(CliRolePreview {
            binds: plan
                .batch
                .puts
                .iter()
                .map(|role| role.role_name.clone())
                .collect(),
            drops: plan.batch.drops,
            warnings: plan.warnings,
            privilege_changes: plan.admin_changes,
        })
    }

    /// Validate the full CLI mapping before updating any role. Grant defaults
    /// apply on first creation only. Readers publish an in-memory overlay.
    pub fn sync_cli_api_key_roles(&self, api_keys: &[(Option<String>, String)]) -> Result<()> {
        let configured = configured_roles(api_keys)?;
        if !self.read_only {
            self.ensure_writable()?;
        }
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let plan = Plan::build(&configured, &db, &db.eval_lsm, self.read_only)?;
        let latch = self.storage_root.join("cli_auth_latched");
        if self.read_only {
            let mut active = self
                .cli_reconciled_roles
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let has_configured = !configured.is_empty();
            plan.install_reader(&mut db, latch.exists(), has_configured);
            *active = Some(configured);
            self.rebuild_auth_cache_locked(&db);
            return Ok(());
        }

        let actor = current_audit_actor();
        let changed = plan.batch.changed();
        if changed {
            self.require_audit_intent(Some(&actor), "rbac.cli_reconcile")?;
        }
        let require = !configured.is_empty() || !plan.batch.drops.is_empty() || latch.exists();
        if require && !latch.exists() {
            persist_cli_auth_latch(&latch)?;
        }
        if changed {
            let payload = plan.batch.encode();
            db.eval_lsm.prepare_cli_roles(payload.len())?;
            db.wal.append(WalRecordType::CliRoleBatch, &payload)?;
            plan.batch.install(&mut db.eval_lsm);
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        db.config.auth_required |= require;
        self.rebuild_auth_cache_locked(&db);
        drop(db);

        for warning in plan.warnings {
            eprintln!("[SECURITY WARNING] {warning}");
        }
        for detail in plan.admin_changes {
            eprintln!("[SECURITY WARNING] CLI role reconciliation changed {detail}");
            self.audit_logger.log_event(
                "system",
                "system",
                "*",
                "rbac.cli_privileges_changed",
                detail,
                "success",
            )?;
        }
        if changed {
            self.sync_stateless_rbac_state()?;
            for detail in plan
                .batch
                .drops
                .iter()
                .map(|name| format!("drop_role:{name}"))
                .chain(
                    plan.batch
                        .puts
                        .iter()
                        .map(|role| format!("create_role:{}", role.role_name)),
                )
            {
                let _ = self.audit_logger.log_event(
                    &actor,
                    &actor,
                    "*",
                    "rbac.change",
                    detail,
                    "success",
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_cli_overlay_conflict_revokes_keys_without_blocking_catalog() {
        let dir = std::env::temp_dir().join(format!(
            "tdb-tra342-reader-conflict-{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let db = TrajectDb::open(DbConfig::new(&dir).with_read_only(true)).unwrap();
        db.sync_cli_api_key_roles(&[
            (Some("admin".into()), "K1".into()),
            (Some("dashboard".into()), "K9".into()),
        ])
        .unwrap();
        assert_eq!(
            db.resolve_api_key_role(Some("K9")).as_deref(),
            Some("dashboard")
        );
        {
            let mut inner = db.inner.write().unwrap();
            db.revoke_reader_cli_roles(
                &mut inner,
                &DbError::InvalidArgument("CLI role conflicts with SQL-managed role".into()),
            );
        }
        assert_eq!(db.resolve_api_key_role(Some("K1")), None);
        assert_eq!(db.resolve_api_key_role(Some("K9")), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn keys_file_conflict_with_oidc_scoped_role_names_its_origin_and_remedy() {
        let dir = std::env::temp_dir().join(format!(
            "tdb-tra342-oidc-conflict-{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        {
            let mut inner = db.inner.write().unwrap();
            let role = GrantedRole::from(RoleDef {
                role_name: "tenant_acme".into(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: HashSet::from(["*".to_string()]),
                api_key: None,
                created_ns: 1,
            });
            inner
                .ephemeral_roles
                .insert("tenant_acme".into(), (role, RoleOrigin::OidcScoped));
        }
        let start = db.wal_last_lsn();
        let err = db
            .sync_cli_api_key_roles(&[(Some("tenant_acme".into()), "K1".into())])
            .expect_err("a keys-file line must never take over an OIDC-scoped role");
        let msg = err.to_string();
        assert!(
            msg.contains("CLI role 'tenant_acme' conflicts with a separately managed role"),
            "{msg}"
        );
        assert!(msg.contains("OIDC-scoped"), "{msg}");
        assert!(msg.contains("no roles were changed"), "{msg}");
        assert!(msg.contains("rename the role"), "{msg}");
        assert!(
            !msg.contains("DROP ROLE"),
            "DROP ROLE is not the remedy for an OIDC-scoped role: {msg}"
        );
        assert_eq!(db.wal_last_lsn(), start);
        assert_eq!(db.resolve_api_key_role(Some("K1")), None);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn keys_file_conflict_message_depends_on_role_origin() {
        let sql = cli_role_origin_conflict("independent", RoleOrigin::SqlManaged).to_string();
        assert!(sql.contains("created by SQL"), "{sql}");
        assert!(sql.contains("DROP ROLE independent"), "{sql}");
        assert!(sql.contains("no roles were changed"), "{sql}");
        let oidc = cli_role_origin_conflict("tenant_acme", RoleOrigin::OidcScoped).to_string();
        assert!(oidc.contains("OIDC-scoped"), "{oidc}");
        assert!(!oidc.contains("DROP ROLE"), "{oidc}");
        assert!(!oidc.contains("created by SQL"), "{oidc}");
    }

    #[test]
    fn prune_reader_ephemeral_oidc_roles_keeps_entry_on_delete_mark() {
        let dir = std::env::temp_dir().join(format!(
            "tdb-reader-oidc-prune-{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let mut staged = EvalLsmStore::open(&dir, 512 * 1024).unwrap();
        staged.delete_role("oidc_viewer_abc", 100).unwrap();
        let role = GrantedRole::from(RoleDef {
            role_name: "oidc_viewer_abc".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: None,
            created_ns: 1,
        });
        let mut ephemeral = HashMap::new();
        ephemeral.insert("oidc_viewer_abc".into(), (role, RoleOrigin::OidcScoped));
        prune_reader_ephemeral_oidc_roles(&mut ephemeral, &staged);
        assert!(ephemeral.contains_key("oidc_viewer_abc"));
        drop(staged);
        let _ = std::fs::remove_dir_all(dir);
    }
}
