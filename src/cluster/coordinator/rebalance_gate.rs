//! Pre-cutover access inventory verification for manual and automatic shard rebalances.
//!
//! Compares authentication mode, effective OIDC settings, roles, row-level security policies,
//! and geo-residency policies between every source shard and every target endpoint so a ring swap
//! never runs with missing or mismatched access rules.
use super::*;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct RebalanceInventory {
    pub(super) auth_required: bool,
    pub(super) oidc_configured: bool,
    pub(super) oidc_fingerprint: Option<String>,
    pub(super) roles: BTreeMap<String, String>,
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
            roles: str_map("roles"),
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
}

fn evaluate_inventory_refusal(
    sources: &[(u32, RebalanceInventory)],
    targets: &[(String, RebalanceInventory)],
) -> Vec<String> {
    let mut reasons: Vec<String> = Vec::new();
    if sources.is_empty() || targets.is_empty() {
        return reasons;
    }

    // 1. Access configuration parity (auth_required, OIDC enabled & effective settings fingerprint).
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
        }
    }
    for (src_sid, src) in sources {
        for (t_ep, tgt) in targets {
            if src.auth_required != tgt.auth_required {
                reasons.push(format!(
                    "target {t_ep} auth_required ({}) differs from source shard {src_sid} ({})",
                    tgt.auth_required, src.auth_required
                ));
            }
            if src.oidc_configured != tgt.oidc_configured {
                reasons.push(format!(
                    "target {t_ep} oidc_configured ({}) differs from source shard {src_sid} ({})",
                    tgt.oidc_configured, src.oidc_configured
                ));
            } else if src.oidc_fingerprint != tgt.oidc_fingerprint {
                reasons.push(format!(
                    "target {t_ep} OIDC settings differ from source shard {src_sid}"
                ));
            }
        }
    }

    // 2. Roles parity (missing, different, source divergence, or extra role on target).
    let mut source_roles: BTreeMap<&str, (BTreeSet<&str>, usize)> = BTreeMap::new();
    for (_, src) in sources {
        for (name, fp) in &src.roles {
            let entry = source_roles.entry(name.as_str()).or_default();
            entry.0.insert(fp.as_str());
            entry.1 += 1;
        }
    }
    for (role_name, (src_fps, src_count)) in &source_roles {
        if src_fps.len() != 1 || *src_count != sources.len() {
            reasons.push(format!(
                "source shards disagree on role {role_name} definition"
            ));
        }
        for (t_ep, tgt) in targets {
            match tgt.roles.get(*role_name) {
                None => reasons.push(format!("target {t_ep} is missing role {role_name}")),
                Some(tfp) if !(src_fps.len() == 1 && src_fps.contains(tfp.as_str())) => {
                    reasons.push(format!(
                        "target {t_ep} role {role_name} definition differs from source shards"
                    ));
                }
                Some(_) => {}
            }
        }
    }
    for (t_ep, tgt) in targets {
        for role_name in tgt.roles.keys() {
            if !source_roles.contains_key(role_name.as_str()) {
                reasons.push(format!(
                    "target {t_ep} defines extra role {role_name} absent from source shards"
                ));
            }
        }
    }

    // 3. RLS policy parity (missing, different, source divergence, or extra policy on target).
    let mut source_policies: BTreeMap<&str, (BTreeSet<&str>, usize)> = BTreeMap::new();
    for (_, src) in sources {
        for (name, fp) in &src.policies {
            let entry = source_policies.entry(name.as_str()).or_default();
            entry.0.insert(fp.as_str());
            entry.1 += 1;
        }
    }
    for (pol_name, (src_fps, src_count)) in &source_policies {
        if src_fps.len() != 1 || *src_count != sources.len() {
            reasons.push(format!(
                "source shards disagree on policy {pol_name} definition"
            ));
        }
        for (t_ep, tgt) in targets {
            match tgt.policies.get(*pol_name) {
                None => reasons.push(format!("target {t_ep} is missing policy {pol_name}")),
                Some(tfp) if !(src_fps.len() == 1 && src_fps.contains(tfp.as_str())) => {
                    reasons.push(format!(
                        "target {t_ep} policy {pol_name} definition differs from source shards"
                    ));
                }
                Some(_) => {}
            }
        }
    }
    for (t_ep, tgt) in targets {
        for pol_name in tgt.policies.keys() {
            if !source_policies.contains_key(pol_name.as_str()) {
                reasons.push(format!(
                    "target {t_ep} defines extra policy {pol_name} absent from source shards"
                ));
            }
        }
    }

    // 4. Geo-residency policy parity (missing, different, source divergence, or extra on target).
    let mut source_geo: BTreeMap<&str, (BTreeSet<&str>, usize)> = BTreeMap::new();
    for (_, src) in sources {
        for (tenant, fp) in &src.geo_policies {
            let entry = source_geo.entry(tenant.as_str()).or_default();
            entry.0.insert(fp.as_str());
            entry.1 += 1;
        }
    }
    for (tenant, (src_fps, src_count)) in &source_geo {
        if src_fps.len() != 1 || *src_count != sources.len() {
            reasons.push(format!(
                "source shards disagree on geo-residency policy for {tenant}"
            ));
        }
        for (t_ep, tgt) in targets {
            match tgt.geo_policies.get(*tenant) {
                None => reasons.push(format!(
                    "target {t_ep} is missing geo-residency policy for {tenant}"
                )),
                Some(tfp) if !(src_fps.len() == 1 && src_fps.contains(tfp.as_str())) => {
                    reasons.push(format!(
                        "target {t_ep} geo-residency policy for {tenant} differs from source shards"
                    ));
                }
                Some(_) => {}
            }
        }
    }
    for (t_ep, tgt) in targets {
        for tenant in tgt.geo_policies.keys() {
            if !source_geo.contains_key(tenant.as_str()) {
                reasons.push(format!(
                    "target {t_ep} defines extra geo-residency policy for {tenant} absent from source shards"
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
    let reasons = evaluate_inventory_refusal(sources, targets);
    if reasons.is_empty() {
        None
    } else {
        Some(format!(
            "rebalance refused before cutover: {}",
            reasons.join("; ")
        ))
    }
}

/// Fetch access inventories from all source shards and every target endpoint.
/// If any shard returns HTTP 404 on `/api/v1/internal/shard/rebalance_inventory`, refuse
/// immediately with HTTP 409 `"upgrade shard N first"` rather than falling back to partial checks.
pub(super) fn fetch_and_check_rebalance_inventory<F>(
    mut fetch: F,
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
                })?;
                let v = json::parse(txt).map_err(|e| InventoryCheckError {
                    status: 502,
                    detail: format!("source shard {sid} inventory invalid JSON: {e}"),
                    neutral: "inventory check failed".into(),
                })?;
                let inv = RebalanceInventory::from_json(&v).map_err(|e| InventoryCheckError {
                    status: 502,
                    detail: format!("source shard {sid} inventory parse error: {e}"),
                    neutral: "inventory check failed".into(),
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
                });
            }
            Err(e) => {
                return Err(InventoryCheckError {
                    status: 502,
                    detail: format!("source shard {sid} rebalance inventory unreachable: {e}"),
                    neutral: "inventory check failed".into(),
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
                })?;
                let v = json::parse(txt).map_err(|e| InventoryCheckError {
                    status: 502,
                    detail: format!("target {ep} inventory invalid JSON: {e}"),
                    neutral: "inventory check failed".into(),
                })?;
                let inv = RebalanceInventory::from_json(&v).map_err(|e| InventoryCheckError {
                    status: 502,
                    detail: format!("target {ep} inventory parse error: {e}"),
                    neutral: "inventory check failed".into(),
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
                });
            }
            Err(e) => {
                return Err(InventoryCheckError {
                    status: 502,
                    detail: format!("target {ep} rebalance inventory unreachable: {e}"),
                    neutral: "inventory check failed".into(),
                });
            }
        }
    }

    let reasons = evaluate_inventory_refusal(&source_invs, &target_invs);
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
    })
}

pub(super) fn check_rebalance_inventory_for_cluster(
    state: &CoordinatorState,
    sources: &[(u32, Vec<String>)],
    target_endpoints: &[String],
    new_shard_id: u32,
    internal_hdrs: &[(String, String)],
) -> std::result::Result<(), InventoryCheckError> {
    let leader_sources: Vec<(u32, Vec<String>)> = sources
        .iter()
        .map(|(sid, eps)| (*sid, leader_first_read_endpoints(state, *sid, eps)))
        .collect();
    let ctx = RebalanceCheckContext {
        new_shard_id,
        is_multi_raft: state.multi_raft_router.is_some(),
    };
    fetch_and_check_rebalance_inventory(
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
    )
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn rebalance_inventory_ignores_created_ns_and_non_right_role_flags() {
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
    fn rebalance_inventory_refuses_extra_role_extra_policy_oidc_diff_and_source_divergence() {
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
        dst.roles.insert("revoked_key_role".into(), "fp_rev".into());
        dst.policies
            .insert("extra_target_policy".into(), "fp1".into());

        // Source-vs-source divergence on role, policy, geo policy while target matches shard 0
        src0.roles.insert("r_app".into(), "fp_r0".into());
        src1.roles.insert("r_app".into(), "fp_r1".into());
        dst.roles.insert("r_app".into(), "fp_r0".into());

        src0.policies.insert("p_tenant".into(), "fp_p0".into());
        src1.policies.insert("p_tenant".into(), "fp_p1".into());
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
        assert!(msg.contains("extra role revoked_key_role"), "{msg}");
        assert!(msg.contains("extra policy extra_target_policy"), "{msg}");
        assert!(msg.contains("r_app"), "{msg}");
        assert!(msg.contains("p_tenant"), "{msg}");
        assert!(msg.contains("acme"), "{msg}");
    }

    #[test]
    fn rebalance_inventory_refuses_legacy_404_with_upgrade_first() {
        let ctx = RebalanceCheckContext {
            new_shard_id: 3,
            is_multi_raft: false,
        };
        let sources = vec![(0u32, vec!["http://src0".to_string()])];
        let targets = vec!["http://dst3".to_string()];

        // Source shard returns 404 -> refuse immediately with 409 "upgrade shard 0 first"
        let err_src = fetch_and_check_rebalance_inventory(
            |_eps, _method, _path, _body| Ok((404, br#"{"error":"route not found"}"#.to_vec())),
            &sources,
            &targets,
            &ctx,
        )
        .expect_err("legacy source shard must refuse");
        assert_eq!(err_src.status, 409);
        assert!(err_src.detail.contains("upgrade shard 0 first"), "{}", err_src.detail);
        assert!(err_src.neutral.contains("upgrade required"), "{}", err_src.neutral);

        // Target shard returns 404 -> refuse immediately with 409 "upgrade shard 3 first"
        let empty_inv = br#"{"auth_required":false,"oidc_configured":false,"oidc_fingerprint":null,"roles":{},"policies":{},"geo_policies":{}}"#.to_vec();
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
    fn rebalance_inventory_neutral_summary_hides_names_and_includes_multiraft_hint() {
        let ctx = RebalanceCheckContext {
            new_shard_id: 1,
            is_multi_raft: true,
        };
        let sources = vec![(0u32, vec!["http://src0".to_string()])];
        let targets = vec!["http://dst1".to_string()];
        let src_inv = br#"{"auth_required":true,"oidc_configured":false,"oidc_fingerprint":null,"roles":{"secret_role":"fp1"},"policies":{"secret_policy":"fp2"},"geo_policies":{}}"#.to_vec();
        let tgt_inv = br#"{"auth_required":true,"oidc_configured":false,"oidc_fingerprint":null,"roles":{"secret_role":"fp1"},"policies":{},"geo_policies":{}}"#.to_vec();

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
        assert!(err.detail.contains("policy secret_policy"), "{}", err.detail);
        assert!(
            err.detail.contains("temporary coordinator"),
            "Multi-Raft 409 must guide operator to temporary coordinator: {}",
            err.detail
        );
    }
}
