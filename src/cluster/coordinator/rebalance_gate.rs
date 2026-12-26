//! Pre-cutover access inventory verification for manual and automatic shard rebalances.
//!
//! Compares authentication mode, effective OIDC settings, roles, row-level security policies,
//! geo-residency policies, and `--region-id` geo enforcement between every source shard and every
//! target endpoint so a ring swap never runs with missing or mismatched access rules.
use super::*;

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RoleFingerprint {
    pub(super) flags: String,
    pub(super) tables: String,
    pub(super) writes: String,
    pub(super) key: String,
}

impl RoleFingerprint {
    fn from_json(v: &JsonValue) -> Option<Self> {
        if let Some(obj) = v.as_object() {
            Some(Self {
                flags: obj
                    .get("flags")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string(),
                tables: obj
                    .get("tables")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string(),
                writes: obj
                    .get("writes")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string(),
                key: obj
                    .get("key")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string(),
            })
        } else {
            v.as_str().map(|s| Self {
                flags: s.to_string(),
                tables: String::new(),
                writes: String::new(),
                key: String::new(),
            })
        }
    }

    fn diff_parts(&self, other: &Self) -> Vec<&'static str> {
        let mut parts = Vec::new();
        if self.flags != other.flags {
            parts.push("flags");
        }
        if self.tables != other.tables {
            parts.push("tables");
        }
        if self.writes != other.writes {
            parts.push("writes");
        }
        if self.key != other.key {
            parts.push("key");
        }
        parts
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct RebalanceInventory {
    pub(super) auth_required: bool,
    pub(super) oidc_configured: bool,
    pub(super) oidc_fingerprint: Option<String>,
    pub(super) geo_enforced: bool,
    pub(super) roles: BTreeMap<String, RoleFingerprint>,
    pub(super) policies: BTreeMap<String, String>,
    pub(super) geo_policies: BTreeMap<String, String>,
}

impl RebalanceInventory {
    pub(super) fn from_json(v: &JsonValue) -> Result<Self> {
        let Some(root) = v.as_object() else {
            return Err(DbError::Codec(
                "rebalance_inventory response must be a JSON object".into(),
            ));
        };
        let str_map = |key: &str| -> BTreeMap<String, String> {
            root.get(key)
                .and_then(JsonValue::as_object)
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, val)| {
                            val.as_str().map(|s| (k.to_ascii_lowercase(), s.to_string()))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let roles = root
            .get("roles")
            .and_then(JsonValue::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, val)| {
                        RoleFingerprint::from_json(val).map(|fp| (k.to_ascii_lowercase(), fp))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let oidc_fingerprint = root
            .get("oidc_fingerprint")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let oidc_configured = root
            .get("oidc_configured")
            .and_then(JsonValue::as_bool)
            .unwrap_or(oidc_fingerprint.is_some());
        Ok(Self {
            auth_required: root
                .get("auth_required")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            oidc_configured,
            oidc_fingerprint,
            geo_enforced: root
                .get("geo_enforced")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            roles,
            policies: str_map("policies"),
            geo_policies: str_map("geo_policies"),
        })
    }
}

pub(super) struct RebalanceCheckContext {
    pub(super) new_shard_id: u32,
    pub(super) is_multi_raft: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InventoryCheckError {
    pub(super) status: u16,
    /// Full diagnostic detail returned only to admin callers and logged on the coordinator.
    pub(super) detail: String,
    /// Neutral summary stored in `RebalancePhase::Aborted` so non-admin status readers never see
    /// policy, role, or tenant names.
    pub(super) neutral: String,
    /// True when a shard returned HTTP 404 (requires upgrade, never retried).
    pub(super) upgrade_required: bool,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct InventoryRetryPolicy {
    pub(super) diff_retries: u8,
    pub(super) diff_pause: Duration,
    pub(super) transient_5xx_timeout: Duration,
    pub(super) transient_5xx_pause: Duration,
}

impl InventoryRetryPolicy {
    pub(super) const fn none() -> Self {
        Self {
            diff_retries: 0,
            diff_pause: Duration::ZERO,
            transient_5xx_timeout: Duration::ZERO,
            transient_5xx_pause: Duration::ZERO,
        }
    }

    /// Post-flush pre-cutover retry policy: retry real parity differences briefly (3x, 100ms)
    /// and retry unreachable/5xx shards for ~30 seconds so a restarting shard does not discard a
    /// completed backfill. HTTP 401, 403, and 404 still refuse immediately.
    pub(super) const fn pre_cutover() -> Self {
        Self {
            diff_retries: 3,
            diff_pause: Duration::from_millis(100),
            transient_5xx_timeout: Duration::from_secs(30),
            transient_5xx_pause: Duration::from_millis(250),
        }
    }
}

impl InventoryCheckError {
    fn is_parity_diff(&self) -> bool {
        self.status == 409 && !self.upgrade_required
    }

    fn is_server_or_transport_error(&self) -> bool {
        (500..=599).contains(&self.status)
    }
}

fn evaluate_inventory_refusal(
    sources: &[(u32, RebalanceInventory)],
    targets: &[(String, RebalanceInventory)],
    new_shard_id: u32,
) -> Vec<String> {
    let mut reasons: Vec<String> = Vec::new();
    if sources.is_empty() || targets.is_empty() {
        return reasons;
    }

    let any_geo_policies = sources.iter().any(|(_, s)| !s.geo_policies.is_empty())
        || targets.iter().any(|(_, t)| !t.geo_policies.is_empty());

    // 1. Access configuration parity (auth_required, OIDC settings fingerprint, and --region-id
    //    geo-residency enforcement when any geo policy exists).
    if let Some((first_sid, first_src)) = sources.first() {
        for (other_sid, other_src) in sources.iter().skip(1) {
            if first_src.auth_required != other_src.auth_required {
                reasons.push(format!(
                    "source shard {other_sid} auth_required ({}) differs from source shard {first_sid} ({})",
                    other_src.auth_required, first_src.auth_required
                ));
            }
            if first_src.oidc_configured != other_src.oidc_configured
                || first_src.oidc_fingerprint != other_src.oidc_fingerprint
            {
                reasons.push(format!(
                    "source shard {other_sid} OIDC settings differ from source shard {first_sid}"
                ));
            }
            if any_geo_policies && first_src.geo_enforced != other_src.geo_enforced {
                reasons.push(format!(
                    "source shard {other_sid} geo-residency enforcement (--region-id set: {}) differs from source shard {first_sid} ({})",
                    other_src.geo_enforced, first_src.geo_enforced
                ));
            }
        }
    }
    for (src_sid, src) in sources {
        for (t_ep, tgt) in targets {
            if src.auth_required != tgt.auth_required {
                reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) auth_required ({}) differs from source shard {src_sid} ({})",
                    tgt.auth_required, src.auth_required
                ));
            }
            if src.oidc_configured != tgt.oidc_configured {
                reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) oidc_configured ({}) differs from source shard {src_sid} ({})",
                    tgt.oidc_configured, src.oidc_configured
                ));
            } else if src.oidc_fingerprint != tgt.oidc_fingerprint {
                reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) OIDC settings differ from source shard {src_sid}"
                ));
            }
            if any_geo_policies && src.geo_enforced != tgt.geo_enforced {
                reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) geo-residency enforcement (--region-id set: {}) differs from source shard {src_sid} ({})",
                    tgt.geo_enforced, src.geo_enforced
                ));
            }
        }
    }

    // 2. Roles parity (missing shard named, differing parts named: flags/tables/writes/key,
    //    source divergence, or extra role on target).
    let mut role_names: BTreeSet<&str> = BTreeSet::new();
    for (_, src) in sources {
        for name in src.roles.keys() {
            role_names.insert(name.as_str());
        }
    }
    for role_name in &role_names {
        let Some((ref_sid, ref_fp)) = sources
            .iter()
            .find_map(|(sid, s)| s.roles.get(*role_name).map(|fp| (*sid, fp)))
        else {
            continue;
        };
        let mut sources_agree = true;
        for (sid, src) in sources {
            match src.roles.get(*role_name) {
                None => {
                    sources_agree = false;
                    reasons.push(format!(
                        "source shard {sid} is missing role '{role_name}' (present on source shard {ref_sid})"
                    ));
                }
                Some(fp) if fp != ref_fp => {
                    sources_agree = false;
                    let parts = ref_fp.diff_parts(fp).join(", ");
                    reasons.push(format!(
                        "source shard {sid} role '{role_name}' differs from source shard {ref_sid} ({parts})"
                    ));
                }
                Some(_) => {}
            }
        }
        for (t_ep, tgt) in targets {
            match tgt.roles.get(*role_name) {
                None => reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) is missing role '{role_name}'"
                )),
                Some(tfp) if tfp != ref_fp => {
                    let parts = ref_fp.diff_parts(tfp).join(", ");
                    reasons.push(format!(
                        "target shard {new_shard_id} ({t_ep}) role '{role_name}' differs from source shard {ref_sid} ({parts})"
                    ));
                }
                Some(_) if !sources_agree => {
                    reasons.push(format!(
                        "target shard {new_shard_id} ({t_ep}) role '{role_name}' cannot match diverging source shards"
                    ));
                }
                Some(_) => {}
            }
        }
    }
    for (t_ep, tgt) in targets {
        for role_name in tgt.roles.keys() {
            if !role_names.contains(role_name.as_str()) {
                reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) defines extra role '{role_name}' absent from source shards"
                ));
            }
        }
    }

    // 3. RLS policy parity (missing shard named, differing definition, source divergence, or extra).
    let mut pol_names: BTreeSet<&str> = BTreeSet::new();
    for (_, src) in sources {
        for name in src.policies.keys() {
            pol_names.insert(name.as_str());
        }
    }
    for pol_name in &pol_names {
        let Some((ref_sid, ref_fp)) = sources
            .iter()
            .find_map(|(sid, s)| s.policies.get(*pol_name).map(|fp| (*sid, fp)))
        else {
            continue;
        };
        let mut sources_agree = true;
        for (sid, src) in sources {
            match src.policies.get(*pol_name) {
                None => {
                    sources_agree = false;
                    reasons.push(format!(
                        "source shard {sid} is missing policy '{pol_name}' (present on source shard {ref_sid})"
                    ));
                }
                Some(fp) if fp != ref_fp => {
                    sources_agree = false;
                    reasons.push(format!(
                        "source shard {sid} policy '{pol_name}' definition differs from source shard {ref_sid}"
                    ));
                }
                Some(_) => {}
            }
        }
        for (t_ep, tgt) in targets {
            match tgt.policies.get(*pol_name) {
                None => reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) is missing policy '{pol_name}'"
                )),
                Some(tfp) if tfp != ref_fp => reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) policy '{pol_name}' definition differs from source shard {ref_sid}"
                )),
                Some(_) if !sources_agree => reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) policy '{pol_name}' cannot match diverging source shards"
                )),
                Some(_) => {}
            }
        }
    }
    for (t_ep, tgt) in targets {
        for pol_name in tgt.policies.keys() {
            if !pol_names.contains(pol_name.as_str()) {
                reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) defines extra policy '{pol_name}' absent from source shards"
                ));
            }
        }
    }

    // 4. Geo-residency policy parity (missing shard named, differing definition, source divergence, or extra).
    let mut geo_tenants: BTreeSet<&str> = BTreeSet::new();
    for (_, src) in sources {
        for tenant in src.geo_policies.keys() {
            geo_tenants.insert(tenant.as_str());
        }
    }
    for tenant in &geo_tenants {
        let Some((ref_sid, ref_fp)) = sources
            .iter()
            .find_map(|(sid, s)| s.geo_policies.get(*tenant).map(|fp| (*sid, fp)))
        else {
            continue;
        };
        let mut sources_agree = true;
        for (sid, src) in sources {
            match src.geo_policies.get(*tenant) {
                None => {
                    sources_agree = false;
                    reasons.push(format!(
                        "source shard {sid} is missing geo-residency policy for '{tenant}' (present on source shard {ref_sid})"
                    ));
                }
                Some(fp) if fp != ref_fp => {
                    sources_agree = false;
                    reasons.push(format!(
                        "source shard {sid} geo-residency policy for '{tenant}' differs from source shard {ref_sid}"
                    ));
                }
                Some(_) => {}
            }
        }
        for (t_ep, tgt) in targets {
            match tgt.geo_policies.get(*tenant) {
                None => reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) is missing geo-residency policy for '{tenant}'"
                )),
                Some(tfp) if tfp != ref_fp => reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) geo-residency policy for '{tenant}' differs from source shard {ref_sid}"
                )),
                Some(_) if !sources_agree => reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) geo-residency policy for '{tenant}' cannot match diverging source shards"
                )),
                Some(_) => {}
            }
        }
    }
    for (t_ep, tgt) in targets {
        for tenant in tgt.geo_policies.keys() {
            if !geo_tenants.contains(tenant.as_str()) {
                reasons.push(format!(
                    "target shard {new_shard_id} ({t_ep}) defines extra geo-residency policy for '{tenant}' absent from source shards"
                ));
            }
        }
    }

    reasons
}

#[cfg(test)]
pub(super) fn rebalance_inventory_refusal(
    sources: &[(u32, RebalanceInventory)],
    targets: &[(String, RebalanceInventory)],
) -> Option<String> {
    let reasons = evaluate_inventory_refusal(sources, targets, 3);
    if reasons.is_empty() {
        None
    } else {
        Some(format!(
            "rebalance refused before cutover: {}",
            reasons.join("; ")
        ))
    }
}

fn fetch_and_check_rebalance_inventory_once<F>(
    fetch: &mut F,
    sources: &[(u32, Vec<String>)],
    target_endpoints: &[String],
    ctx: &RebalanceCheckContext,
) -> std::result::Result<(), InventoryCheckError>
where
    F: FnMut(&[String], &str, &str, &[u8]) -> Result<(u16, Vec<u8>)>,
{
    const PATH: &str = "/api/v1/internal/shard/rebalance_inventory";

    let mut source_invs: Vec<(u32, RebalanceInventory)> = Vec::with_capacity(sources.len());
    for (sid, eps) in sources {
        match fetch(eps, "GET", PATH, &[]) {
            Ok((200..=299, b)) => {
                let txt = std::str::from_utf8(&b).map_err(|e| InventoryCheckError {
                    status: 502,
                    detail: format!("source shard {sid} inventory invalid UTF-8: {e}"),
                    neutral: "inventory check failed".into(),
                    upgrade_required: false,
                })?;
                let v = json::parse(txt).map_err(|e| InventoryCheckError {
                    status: 502,
                    detail: format!("source shard {sid} inventory invalid JSON: {e}"),
                    neutral: "inventory check failed".into(),
                    upgrade_required: false,
                })?;
                let inv = RebalanceInventory::from_json(&v).map_err(|e| InventoryCheckError {
                    status: 502,
                    detail: format!("source shard {sid} inventory parse error: {e}"),
                    neutral: "inventory check failed".into(),
                    upgrade_required: false,
                })?;
                source_invs.push((*sid, inv));
            }
            Ok((404, _)) => {
                return Err(InventoryCheckError {
                    status: 409,
                    detail: format!(
                        "upgrade shard {sid} first (shard {sid} does not support {PATH})"
                    ),
                    neutral: "inventory check refused: shard upgrade required".into(),
                    upgrade_required: true,
                });
            }
            Ok((code @ (401 | 403), b)) => {
                return Err(InventoryCheckError {
                    status: code,
                    detail: format!(
                        "source shard {sid} rebalance inventory refused HTTP {code}: {}",
                        String::from_utf8_lossy(&b)
                    ),
                    neutral: "inventory check failed: unauthorized".into(),
                    upgrade_required: false,
                });
            }
            Ok((code, b)) => {
                return Err(InventoryCheckError {
                    status: 502,
                    detail: format!(
                        "source shard {sid} rebalance inventory returned HTTP {code}: {}",
                        String::from_utf8_lossy(&b)
                    ),
                    neutral: "inventory check failed".into(),
                    upgrade_required: false,
                });
            }
            Err(e) => {
                return Err(InventoryCheckError {
                    status: 502,
                    detail: format!("source shard {sid} rebalance inventory unreachable: {e}"),
                    neutral: "inventory check failed".into(),
                    upgrade_required: false,
                });
            }
        }
    }

    let mut target_invs: Vec<(String, RebalanceInventory)> =
        Vec::with_capacity(target_endpoints.len());
    for ep in target_endpoints {
        let single = std::slice::from_ref(ep);
        match fetch(single, "GET", PATH, &[]) {
            Ok((200..=299, b)) => {
                let txt = std::str::from_utf8(&b).map_err(|e| InventoryCheckError {
                    status: 502,
                    detail: format!("target {ep} inventory invalid UTF-8: {e}"),
                    neutral: "inventory check failed".into(),
                    upgrade_required: false,
                })?;
                let v = json::parse(txt).map_err(|e| InventoryCheckError {
                    status: 502,
                    detail: format!("target {ep} inventory invalid JSON: {e}"),
                    neutral: "inventory check failed".into(),
                    upgrade_required: false,
                })?;
                let inv = RebalanceInventory::from_json(&v).map_err(|e| InventoryCheckError {
                    status: 502,
                    detail: format!("target {ep} inventory parse error: {e}"),
                    neutral: "inventory check failed".into(),
                    upgrade_required: false,
                })?;
                target_invs.push((ep.clone(), inv));
            }
            Ok((404, _)) => {
                return Err(InventoryCheckError {
                    status: 409,
                    detail: format!(
                        "upgrade shard {} first (target {ep} does not support {PATH})",
                        ctx.new_shard_id
                    ),
                    neutral: "inventory check refused: shard upgrade required".into(),
                    upgrade_required: true,
                });
            }
            Ok((code @ (401 | 403), b)) => {
                return Err(InventoryCheckError {
                    status: code,
                    detail: format!(
                        "target {ep} rebalance inventory refused HTTP {code}: {}",
                        String::from_utf8_lossy(&b)
                    ),
                    neutral: "inventory check failed: unauthorized".into(),
                    upgrade_required: false,
                });
            }
            Ok((code, b)) => {
                return Err(InventoryCheckError {
                    status: 502,
                    detail: format!(
                        "target {ep} rebalance inventory returned HTTP {code}: {}",
                        String::from_utf8_lossy(&b)
                    ),
                    neutral: "inventory check failed".into(),
                    upgrade_required: false,
                });
            }
            Err(e) => {
                return Err(InventoryCheckError {
                    status: 502,
                    detail: format!("target {ep} rebalance inventory unreachable: {e}"),
                    neutral: "inventory check failed".into(),
                    upgrade_required: false,
                });
            }
        }
    }

    let reasons = evaluate_inventory_refusal(&source_invs, &target_invs, ctx.new_shard_id);
    if reasons.is_empty() {
        return Ok(());
    }
    let count = reasons.len();
    let neutral = if count == 1 {
        "inventory check refused: 1 difference".to_string()
    } else {
        format!("inventory check refused: {count} differences")
    };
    let mut detail = format!("rebalance refused before cutover: {}", reasons.join("; "));
    if ctx.is_multi_raft {
        detail.push_str(
            " (for Multi-Raft shard groups that refuse direct writes, provision matching roles and \
             policies on the new group through a second, temporary coordinator configured with only \
             the new shard group before retrying)",
        );
    }
    Err(InventoryCheckError {
        status: 409,
        detail,
        neutral,
        upgrade_required: false,
    })
}

/// Fetch access inventories from all source shards and every target endpoint, applying `policy`
/// for transient parity differences and server/transport errors (never retrying 401, 403, or 404).
pub(super) fn fetch_and_check_rebalance_inventory_with_policy<F>(
    mut fetch: F,
    sources: &[(u32, Vec<String>)],
    target_endpoints: &[String],
    ctx: &RebalanceCheckContext,
    policy: InventoryRetryPolicy,
) -> std::result::Result<(), InventoryCheckError>
where
    F: FnMut(&[String], &str, &str, &[u8]) -> Result<(u16, Vec<u8>)>,
{
    let started = Instant::now();
    let mut diff_attempts = 0u8;
    loop {
        match fetch_and_check_rebalance_inventory_once(&mut fetch, sources, target_endpoints, ctx) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if err.is_parity_diff() && diff_attempts < policy.diff_retries {
                    diff_attempts += 1;
                    if !policy.diff_pause.is_zero() {
                        thread::sleep(policy.diff_pause);
                    }
                    continue;
                }
                if err.is_server_or_transport_error()
                    && !policy.transient_5xx_timeout.is_zero()
                    && started.elapsed() < policy.transient_5xx_timeout
                {
                    let remaining = policy
                        .transient_5xx_timeout
                        .saturating_sub(started.elapsed());
                    let sleep_for = policy.transient_5xx_pause.min(remaining);
                    if !sleep_for.is_zero() {
                        thread::sleep(sleep_for);
                    }
                    continue;
                }
                return Err(err);
            }
        }
    }
}

pub(super) fn fetch_and_check_rebalance_inventory<F>(
    fetch: F,
    sources: &[(u32, Vec<String>)],
    target_endpoints: &[String],
    ctx: &RebalanceCheckContext,
) -> std::result::Result<(), InventoryCheckError>
where
    F: FnMut(&[String], &str, &str, &[u8]) -> Result<(u16, Vec<u8>)>,
{
    fetch_and_check_rebalance_inventory_with_policy(
        fetch,
        sources,
        target_endpoints,
        ctx,
        InventoryRetryPolicy::none(),
    )
}

pub(super) fn check_rebalance_inventory_for_cluster(
    state: &CoordinatorState,
    sources: &[(u32, Vec<String>)],
    target_endpoints: &[String],
    new_shard_id: u32,
    internal_hdrs: &[(String, String)],
    policy: InventoryRetryPolicy,
) -> std::result::Result<(), InventoryCheckError> {
    let leader_sources: Vec<(u32, Vec<String>)> = sources
        .iter()
        .map(|(sid, eps)| (*sid, leader_first_read_endpoints(state, *sid, eps)))
        .collect();
    let ctx = RebalanceCheckContext {
        new_shard_id,
        is_multi_raft: state.multi_raft_router.is_some(),
    };
    fetch_and_check_rebalance_inventory_with_policy(
        |eps, method, path, body| {
            send_with_safe_failover(
                state,
                eps,
                method,
                path,
                body,
                internal_hdrs,
                true,
                state.max_fanin_bytes,
            )
        },
        &leader_sources,
        target_endpoints,
        &ctx,
        policy,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::geo_replication::{GeoResidencyPolicy, RegionId, ResidencyMode};
    use crate::engine::{DbConfig, TrajectDb};
    use crate::model::ids::now_unix_nanos;
    use crate::security::{RlsPolicy, RoleDef};
    use std::collections::HashSet;
    use std::time::Duration;

    fn temp_db_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tdb_rebalance_gate_{tag}_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn rfp(flags: &str, tables: &str, writes: &str, key: &str) -> RoleFingerprint {
        RoleFingerprint {
            flags: flags.into(),
            tables: tables.into(),
            writes: writes.into(),
            key: key.into(),
        }
    }

    #[test]
    fn rebalance_inventory_ignores_created_ns_non_right_flags_and_superuser_tables() {
        let dir_src = temp_db_dir("created_ns_src");
        let dir_dst = temp_db_dir("created_ns_dst");

        let db_src = TrajectDb::open(DbConfig::new(&dir_src)).expect("open src");
        db_src
            .create_role_cli_managed_or_replace(RoleDef {
                role_name: "acme_reader".into(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: HashSet::from(["*".to_string()]),
                api_key: Some("secret-acme".into()),
                created_ns: 1_000,
            })
            .expect("create src role");
        db_src
            .create_role_cli_managed_or_replace(RoleDef {
                role_name: "ops_su".into(),
                is_superuser: true,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["*".to_string()]),
                api_key: Some("secret-su".into()),
                created_ns: 1_000,
            })
            .expect("create src su");
        db_src
            .create_policy(RlsPolicy {
                policy_name: "p_acme".into(),
                table_name: "spans".into(),
                role_name: "acme_reader".into(),
                filter_column: "project_id".into(),
                filter_value: "acme".into(),
                created_ns: 2_000,
            })
            .expect("create src policy");

        std::thread::sleep(Duration::from_millis(5));

        let db_dst = TrajectDb::open(DbConfig::new(&dir_dst)).expect("open dst");
        db_dst
            .create_role_cli_managed_or_replace(RoleDef {
                role_name: "acme_reader".into(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: HashSet::from(["*".to_string()]),
                api_key: Some("secret-acme".into()),
                created_ns: 9_999_999_999,
            })
            .expect("create dst role");
        // Superuser on dst has different allowed_tables, yet must match because superusers compare
        // only name, flags, and key.
        db_dst
            .create_role_cli_managed_or_replace(RoleDef {
                role_name: "ops_su".into(),
                is_superuser: true,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["spans".to_string()]),
                api_key: Some("secret-su".into()),
                created_ns: 9_999_999_999,
            })
            .expect("create dst su");
        db_dst
            .create_policy(RlsPolicy {
                policy_name: "p_acme".into(),
                table_name: "spans".into(),
                role_name: "acme_reader".into(),
                filter_column: "project_id".into(),
                filter_value: "acme".into(),
                created_ns: 8_888_888_888,
            })
            .expect("create dst policy");

        // Flip internal non-right flags on dst role; fingerprints must still match.
        {
            let mut inner = db_dst.inner.write().unwrap();
            let (mut role, origin) = inner
                .eval_lsm
                .get_role_with_origin("acme_reader")
                .unwrap()
                .expect("role");
            role.legacy_broad_write = true;
            role.suppress_cli_write_default = true;
            inner.eval_lsm.put_role_with_origin(&role, origin).unwrap();
        }

        let inv_src = RebalanceInventory::from_json(
            &db_src.rebalance_inventory().expect("src inv"),
        )
        .expect("parse src inv");
        let inv_dst = RebalanceInventory::from_json(
            &db_dst.rebalance_inventory().expect("dst inv"),
        )
        .expect("parse dst inv");

        assert_eq!(inv_src.roles, inv_dst.roles);
        assert_eq!(inv_src.policies, inv_dst.policies);
        assert_eq!(
            rebalance_inventory_refusal(&[(0, inv_src)], &[("http://dst".into(), inv_dst)]),
            None
        );

        drop(db_src);
        drop(db_dst);
        let _ = std::fs::remove_dir_all(&dir_src);
        let _ = std::fs::remove_dir_all(&dir_dst);
    }

    #[test]
    fn rebalance_inventory_compares_oidc_named_policy_on_non_oidc_role() {
        let dir_src = temp_db_dir("oidc_name_src");
        let dir_dst = temp_db_dir("oidc_name_dst");

        let db_src = TrajectDb::open(DbConfig::new(&dir_src)).expect("open src");
        let db_dst = TrajectDb::open(DbConfig::new(&dir_dst)).expect("open dst");
        for db in [&db_src, &db_dst] {
            db.create_role_cli_managed_or_replace(RoleDef {
                role_name: "acme_reader".into(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: HashSet::from(["*".to_string()]),
                api_key: Some("secret-acme".into()),
                created_ns: 1,
            })
            .expect("create role");
        }
        db_src
            .create_policy(RlsPolicy {
                policy_name: "oidc_rls_0123456789ab".into(),
                table_name: "*".into(),
                role_name: "acme_reader".into(),
                filter_column: "project_id".into(),
                filter_value: "acme".into(),
                created_ns: 2,
            })
            .expect("create policy");

        let inv_src = RebalanceInventory::from_json(
            &db_src.rebalance_inventory().expect("src inv"),
        )
        .expect("parse src inv");
        let inv_dst = RebalanceInventory::from_json(
            &db_dst.rebalance_inventory().expect("dst inv"),
        )
        .expect("parse dst inv");
        assert!(inv_src.policies.contains_key("oidc_rls_0123456789ab"));

        let refusal = rebalance_inventory_refusal(
            &[(0, inv_src)],
            &[("http://dst".into(), inv_dst)],
        )
        .expect("missing policy on non-OIDC role must refuse");
        assert!(refusal.contains("oidc_rls_0123456789ab"), "{refusal}");

        drop(db_src);
        drop(db_dst);
        let _ = std::fs::remove_dir_all(&dir_src);
        let _ = std::fs::remove_dir_all(&dir_dst);
    }

    #[test]
    fn rebalance_inventory_refuses_extra_role_extra_policy_oidc_diff_and_role_parts() {
        let mut src0 = RebalanceInventory::default();
        let mut src1 = RebalanceInventory::default();
        let mut dst = RebalanceInventory::default();

        src0.oidc_configured = true;
        src0.oidc_fingerprint = Some("oidc_fp_a".into());
        src1.oidc_configured = true;
        src1.oidc_fingerprint = Some("oidc_fp_a".into());
        dst.oidc_configured = true;
        dst.oidc_fingerprint = Some("oidc_fp_b".into());

        // Target-only role and target-only policy
        dst.roles
            .insert("revoked_key_role".into(), rfp("f", "t", "w", "k"));
        dst.policies
            .insert("extra_target_policy".into(), "fp1".into());

        // Role differing in writes across source shards and in key on target
        src0.roles
            .insert("r_app".into(), rfp("f0", "t0", "w0", "k0"));
        src1.roles
            .insert("r_app".into(), rfp("f0", "t0", "w1", "k0"));
        dst.roles
            .insert("r_app".into(), rfp("f0", "t0", "w0", "k_diff"));

        // Policy missing on source shard 1
        src0.policies.insert("p_tenant".into(), "fp_p0".into());
        dst.policies.insert("p_tenant".into(), "fp_p0".into());

        src0.geo_policies.insert("acme".into(), "fp_g0".into());
        src1.geo_policies.insert("acme".into(), "fp_g1".into());
        dst.geo_policies.insert("acme".into(), "fp_g0".into());

        let msg = rebalance_inventory_refusal(
            &[(0, src0), (1, src1)],
            &[("http://dst".into(), dst)],
        )
        .expect("must refuse");
        assert!(msg.contains("OIDC settings differ"), "{msg}");
        assert!(msg.contains("extra role 'revoked_key_role'"), "{msg}");
        assert!(msg.contains("extra policy 'extra_target_policy'"), "{msg}");
        assert!(
            msg.contains("source shard 1 role 'r_app' differs from source shard 0 (writes)"),
            "{msg}"
        );
        assert!(
            msg.contains("target shard 3 (http://dst) role 'r_app' differs from source shard 0 (key)"),
            "{msg}"
        );
        assert!(
            msg.contains("source shard 1 is missing policy 'p_tenant'"),
            "{msg}"
        );
        assert!(msg.contains("acme"), "{msg}");
    }

    #[test]
    fn rebalance_inventory_refuses_geo_enforced_mismatch_when_geo_policy_exists() {
        let dir_src = temp_db_dir("geo_enf_src");
        let dir_dst = temp_db_dir("geo_enf_dst");

        let cfg_src = DbConfig::new(&dir_src).with_region_id("eu-west-1");
        let db_src = TrajectDb::open(cfg_src).expect("open src with region_id");
        let db_dst = TrajectDb::open(DbConfig::new(&dir_dst)).expect("open dst without region_id");

        // Without any geo policies, differing --region-id alone must NOT refuse.
        let inv_src_empty = RebalanceInventory::from_json(
            &db_src.rebalance_inventory().expect("src inv empty"),
        )
        .unwrap();
        let inv_dst_empty = RebalanceInventory::from_json(
            &db_dst.rebalance_inventory().expect("dst inv empty"),
        )
        .unwrap();
        assert!(inv_src_empty.geo_enforced);
        assert!(!inv_dst_empty.geo_enforced);
        assert_eq!(
            rebalance_inventory_refusal(
                &[(0, inv_src_empty)],
                &[("http://dst".into(), inv_dst_empty)]
            ),
            None
        );

        // Once a geo policy exists on both shards, missing --region-id on dst MUST refuse with 409
        // naming --region-id!
        let eu = RegionId::new("eu-west-1").expect("valid region");
        let gp = GeoResidencyPolicy {
            tenant_id: "acme".into(),
            mode: ResidencyMode::StrictPinned {
                home_region: eu.clone(),
                allowed_regions: vec![eu],
            },
            compliance_tags: vec!["gdpr".into()],
            require_tls: true,
            policy_version: 1,
            created_ns: 1,
            updated_ns: 1,
        };
        db_src.set_geo_residency_policy(gp.clone()).expect("src geo");
        db_dst.set_geo_residency_policy(gp).expect("dst geo");

        let inv_src = RebalanceInventory::from_json(
            &db_src.rebalance_inventory().expect("src inv"),
        )
        .unwrap();
        let inv_dst = RebalanceInventory::from_json(
            &db_dst.rebalance_inventory().expect("dst inv"),
        )
        .unwrap();
        let refusal = rebalance_inventory_refusal(
            &[(0, inv_src)],
            &[("http://dst".into(), inv_dst)],
        )
        .expect("geo enforcement mismatch with geo policy must refuse");
        assert!(refusal.contains("--region-id"), "{refusal}");

        drop(db_src);
        drop(db_dst);
        let _ = std::fs::remove_dir_all(&dir_src);
        let _ = std::fs::remove_dir_all(&dir_dst);
    }

    #[test]
    fn rebalance_inventory_refuses_legacy_404_with_upgrade_first() {
        let ctx = RebalanceCheckContext {
            new_shard_id: 3,
            is_multi_raft: false,
        };
        let sources = vec![(0u32, vec!["http://src0".to_string()])];
        let targets = vec!["http://dst3".to_string()];

        // Source shard returns 404 -> refuse immediately (zero retries) with 409 "upgrade shard 0 first"
        let mut calls = 0u32;
        let fast_policy = InventoryRetryPolicy {
            diff_retries: 3,
            diff_pause: Duration::ZERO,
            transient_5xx_timeout: Duration::from_secs(2),
            transient_5xx_pause: Duration::from_millis(5),
        };
        let err_src = fetch_and_check_rebalance_inventory_with_policy(
            |_eps, _method, _path, _body| {
                calls += 1;
                Ok((404, br#"{"error":"route not found"}"#.to_vec()))
            },
            &sources,
            &targets,
            &ctx,
            fast_policy,
        )
        .expect_err("legacy source shard must refuse");
        assert_eq!(err_src.status, 409);
        assert_eq!(calls, 1, "404 upgrade refusal must never retry");
        assert!(err_src.detail.contains("upgrade shard 0 first"), "{}", err_src.detail);
        assert!(err_src.neutral.contains("upgrade required"), "{}", err_src.neutral);

        // Target shard returns 404 -> refuse immediately with 409 "upgrade shard 3 first"
        let empty_inv = br#"{"auth_required":false,"geo_enforced":false,"oidc_configured":false,"oidc_fingerprint":null,"policies":{},"roles":{},"geo_policies":{}}"#.to_vec();
        let err_tgt = fetch_and_check_rebalance_inventory(
            |eps, _method, _path, _body| {
                if eps[0] == "http://src0" {
                    Ok((200, empty_inv.clone()))
                } else {
                    Ok((404, br#"{"error":"route not found"}"#.to_vec()))
                }
            },
            &sources,
            &targets,
            &ctx,
        )
        .expect_err("legacy target shard must refuse");
        assert_eq!(err_tgt.status, 409);
        assert!(err_tgt.detail.contains("upgrade shard 3 first"), "{}", err_tgt.detail);
    }

    #[test]
    fn rebalance_inventory_post_flush_retries_transient_diff_and_5xx_not_auth() {
        let ctx = RebalanceCheckContext {
            new_shard_id: 3,
            is_multi_raft: false,
        };
        let sources = vec![(0u32, vec!["http://src0".to_string()])];
        let targets = vec!["http://dst3".to_string()];
        let inv_with_role = br#"{"auth_required":true,"geo_enforced":false,"oidc_configured":false,"oidc_fingerprint":null,"roles":{"r1":{"flags":"f","tables":"t","writes":"w","key":"k"}},"policies":{},"geo_policies":{}}"#.to_vec();
        let inv_without_role = br#"{"auth_required":true,"geo_enforced":false,"oidc_configured":false,"oidc_fingerprint":null,"roles":{},"policies":{},"geo_policies":{}}"#.to_vec();

        let fast_policy = InventoryRetryPolicy {
            diff_retries: 3,
            diff_pause: Duration::ZERO,
            transient_5xx_timeout: Duration::from_secs(2),
            transient_5xx_pause: Duration::from_millis(5),
        };

        // 1. Transient difference + 5 consecutive connection-refused/503 retries (beyond diff_retries=3)
        //    succeed once the restarting shard returns 200 within transient_5xx_timeout.
        let mut round = 0u32;
        let res = fetch_and_check_rebalance_inventory_with_policy(
            |eps, _method, _path, _body| {
                if eps[0] == "http://src0" {
                    round += 1;
                    if (2..=6).contains(&round) {
                        return Err(DbError::Http("connection refused".into()));
                    }
                    Ok((200, inv_with_role.clone()))
                } else if round == 1 {
                    Ok((200, inv_without_role.clone()))
                } else {
                    Ok((200, inv_with_role.clone()))
                }
            },
            &sources,
            &targets,
            &ctx,
            fast_policy,
        );
        assert_eq!(res, Ok(()));
        assert_eq!(round, 7);

        // 2. Persistent real parity diff stops after 1 initial + 3 retries (4 reads total).
        let mut diff_rounds = 0u32;
        let err_diff = fetch_and_check_rebalance_inventory_with_policy(
            |eps, _method, _path, _body| {
                if eps[0] == "http://src0" {
                    diff_rounds += 1;
                    Ok((200, inv_with_role.clone()))
                } else {
                    Ok((200, inv_without_role.clone()))
                }
            },
            &sources,
            &targets,
            &ctx,
            fast_policy,
        )
        .expect_err("persistent diff must refuse");
        assert_eq!(err_diff.status, 409);
        assert_eq!(diff_rounds, 4);

        // 3. 401 and 403 refuse immediately without retrying
        for code in [401u16, 403u16] {
            let mut hits = 0u32;
            let err = fetch_and_check_rebalance_inventory_with_policy(
                |_eps, _method, _path, _body| {
                    hits += 1;
                    Ok((code, b"denied".to_vec()))
                },
                &sources,
                &targets,
                &ctx,
                fast_policy,
            )
            .expect_err("auth error must refuse");
            assert_eq!(err.status, code);
            assert_eq!(hits, 1, "HTTP {code} must not retry");
        }
    }

    #[test]
    fn rebalance_inventory_neutral_summary_hides_names_and_includes_multiraft_hint() {
        let ctx = RebalanceCheckContext {
            new_shard_id: 1,
            is_multi_raft: true,
        };
        let sources = vec![(0u32, vec!["http://src0".to_string()])];
        let targets = vec!["http://dst1".to_string()];
        let src_inv = br#"{"auth_required":true,"geo_enforced":false,"oidc_configured":false,"oidc_fingerprint":null,"roles":{"secret_role":{"flags":"f","tables":"t","writes":"w","key":"k"}},"policies":{"secret_policy":"fp2"},"geo_policies":{}}"#.to_vec();
        let tgt_inv = br#"{"auth_required":true,"geo_enforced":false,"oidc_configured":false,"oidc_fingerprint":null,"roles":{"secret_role":{"flags":"f","tables":"t","writes":"w","key":"k"}},"policies":{},"geo_policies":{}}"#.to_vec();

        let err = fetch_and_check_rebalance_inventory(
            |eps, _method, _path, _body| {
                if eps[0] == "http://src0" {
                    Ok((200, src_inv.clone()))
                } else {
                    Ok((200, tgt_inv.clone()))
                }
            },
            &sources,
            &targets,
            &ctx,
        )
        .expect_err("missing policy must refuse");
        assert_eq!(err.status, 409);
        assert_eq!(err.neutral, "inventory check refused: 1 difference");
        assert!(!err.neutral.contains("secret_policy"));
        assert!(!err.neutral.contains("secret_role"));
        assert!(err.detail.contains("policy 'secret_policy'"), "{}", err.detail);
        assert!(
            err.detail.contains("temporary coordinator"),
            "Multi-Raft 409 must guide operator to temporary coordinator: {}",
            err.detail
        );
    }
}
