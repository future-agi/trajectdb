//! Pre-cutover inventory verification for manual and automatic shard rebalances.
//!
//! Compares access settings, roles, policies, schema objects, broadcast/dictionary row counts,
//! and unmigrated moving records between source shards and every target endpoint so a ring swap
//! never runs with missing policies/schema or orphaned non-copied state.
use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TableInventoryEntry {
    pub(super) fingerprint: String,
    pub(super) engine: String,
    pub(super) has_final_merge_semantics: bool,
    pub(super) row_count: u64,
    pub(super) first_moving_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ViewInventoryEntry {
    pub(super) fingerprint: String,
    pub(super) reads_spans_or_scores: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DictInventoryEntry {
    pub(super) fingerprint: String,
    pub(super) row_count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct RebalanceInventory {
    pub(super) auth_required: bool,
    pub(super) oidc_configured: bool,
    pub(super) roles: BTreeMap<String, String>,
    pub(super) policies: BTreeMap<String, String>,
    pub(super) geo_policies: BTreeMap<String, String>,
    pub(super) databases: BTreeSet<String>,
    pub(super) custom_tables: BTreeMap<String, TableInventoryEntry>,
    pub(super) user_tables: BTreeMap<String, TableInventoryEntry>,
    pub(super) views: BTreeMap<String, ViewInventoryEntry>,
    pub(super) materialized_views: BTreeMap<String, ViewInventoryEntry>,
    pub(super) dictionaries: BTreeMap<String, DictInventoryEntry>,
    pub(super) moving_memories_count: u64,
    pub(super) moving_memory_samples: Vec<String>,
    pub(super) moving_datasets_count: u64,
    pub(super) moving_dataset_samples: Vec<String>,
    pub(super) non_main_branches: Vec<String>,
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
        let table_map = |key: &str| -> BTreeMap<String, TableInventoryEntry> {
            root.get(key)
                .and_then(JsonValue::as_object)
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, val)| {
                            let obj = val.as_object()?;
                            Some((
                                k.to_ascii_lowercase(),
                                TableInventoryEntry {
                                    fingerprint: obj
                                        .get("fingerprint")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("")
                                        .to_string(),
                                    engine: obj
                                        .get("engine")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("")
                                        .to_string(),
                                    has_final_merge_semantics: obj
                                        .get("has_final_merge_semantics")
                                        .and_then(JsonValue::as_bool)
                                        .unwrap_or(false),
                                    row_count: obj
                                        .get("row_count")
                                        .and_then(JsonValue::as_u64)
                                        .unwrap_or(0),
                                    first_moving_key: obj
                                        .get("first_moving_key")
                                        .and_then(JsonValue::as_str)
                                        .map(str::to_string),
                                },
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let view_map = |key: &str| -> BTreeMap<String, ViewInventoryEntry> {
            root.get(key)
                .and_then(JsonValue::as_object)
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, val)| {
                            let obj = val.as_object()?;
                            Some((
                                k.to_ascii_lowercase(),
                                ViewInventoryEntry {
                                    fingerprint: obj
                                        .get("fingerprint")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("")
                                        .to_string(),
                                    reads_spans_or_scores: obj
                                        .get("reads_spans_or_scores")
                                        .and_then(JsonValue::as_bool)
                                        .unwrap_or(false),
                                },
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let dictionaries = root
            .get("dictionaries")
            .and_then(JsonValue::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, val)| {
                        let obj = val.as_object()?;
                        Some((
                            k.to_ascii_lowercase(),
                            DictInventoryEntry {
                                fingerprint: obj
                                    .get("fingerprint")
                                    .and_then(JsonValue::as_str)
                                    .unwrap_or("")
                                    .to_string(),
                                row_count: obj
                                    .get("row_count")
                                    .and_then(JsonValue::as_u64)
                                    .unwrap_or(0),
                            },
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let databases = root
            .get("databases")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_ascii_lowercase)
                    .collect()
            })
            .unwrap_or_default();
        let str_list = |obj_key: &str, field: &str| -> Vec<String> {
            root.get(obj_key)
                .and_then(|o| o.get(field))
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let non_main_branches = root
            .get("non_main_branches")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        Ok(Self {
            auth_required: root
                .get("auth_required")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            oidc_configured: root
                .get("oidc_configured")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            roles: str_map("roles"),
            policies: str_map("policies"),
            geo_policies: str_map("geo_policies"),
            databases,
            custom_tables: table_map("custom_tables"),
            user_tables: table_map("user_tables"),
            views: view_map("views"),
            materialized_views: view_map("materialized_views"),
            dictionaries,
            moving_memories_count: root
                .get("moving_memories")
                .and_then(|o| o.get("count"))
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            moving_memory_samples: str_list("moving_memories", "sample_keys"),
            moving_datasets_count: root
                .get("moving_datasets")
                .and_then(|o| o.get("count"))
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            moving_dataset_samples: str_list("moving_datasets", "sample_names"),
            non_main_branches,
        })
    }
}

pub(super) struct RebalanceCheckContext<'a> {
    pub(super) new_shard_id: u32,
    pub(super) min_existing_shard_id: Option<u32>,
    pub(super) prune_source: bool,
    pub(super) broadcast_dimension_tables: &'a HashSet<String>,
    pub(super) check_data: bool,
}

#[derive(Debug, Default)]
struct RefusalBreakdown {
    non_lag_reasons: Vec<String>,
    broadcast_lag_reasons: Vec<String>,
}

impl RefusalBreakdown {
    fn all_reasons(&self) -> Vec<String> {
        let mut out = self.non_lag_reasons.clone();
        out.extend(self.broadcast_lag_reasons.iter().cloned());
        out
    }

    fn has_only_broadcast_lag(&self) -> bool {
        self.non_lag_reasons.is_empty() && !self.broadcast_lag_reasons.is_empty()
    }
}

fn evaluate_inventory_refusal(
    sources: &[(u32, RebalanceInventory)],
    targets: &[(String, RebalanceInventory)],
    ctx: &RebalanceCheckContext<'_>,
) -> RefusalBreakdown {
    let mut br = RefusalBreakdown::default();
    if sources.is_empty() || targets.is_empty() {
        return br;
    }

    // 1. Access configuration parity (auth_required, oidc_configured).
    for (src_sid, src) in sources {
        for (t_ep, tgt) in targets {
            if src.auth_required != tgt.auth_required {
                br.non_lag_reasons.push(format!(
                    "target {t_ep} auth_required ({}) differs from source shard {src_sid} ({})",
                    tgt.auth_required, src.auth_required
                ));
            }
            if src.oidc_configured != tgt.oidc_configured {
                br.non_lag_reasons.push(format!(
                    "target {t_ep} oidc_configured ({}) differs from source shard {src_sid} ({})",
                    tgt.oidc_configured, src.oidc_configured
                ));
            }
        }
    }

    // 2. Roles parity (every source role must match on every target endpoint).
    let mut source_roles: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (_, src) in sources {
        for (name, fp) in &src.roles {
            source_roles.entry(name.as_str()).or_default().insert(fp.as_str());
        }
    }
    for (role_name, src_fps) in &source_roles {
        for (t_ep, tgt) in targets {
            match tgt.roles.get(*role_name) {
                None => br.non_lag_reasons.push(format!(
                    "target {t_ep} is missing role '{role_name}'"
                )),
                Some(tfp) if !src_fps.contains(tfp.as_str()) => br.non_lag_reasons.push(format!(
                    "target {t_ep} role '{role_name}' definition differs from source shards"
                )),
                Some(_) => {}
            }
        }
    }

    // 3. RLS & geo-residency policy parity (missing/different OR extra policy on target).
    let mut source_policies: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (_, src) in sources {
        for (name, fp) in &src.policies {
            source_policies.entry(name.as_str()).or_default().insert(fp.as_str());
        }
    }
    for (pol_name, src_fps) in &source_policies {
        for (t_ep, tgt) in targets {
            match tgt.policies.get(*pol_name) {
                None => br.non_lag_reasons.push(format!(
                    "target {t_ep} is missing policy '{pol_name}'"
                )),
                Some(tfp) if !src_fps.contains(tfp.as_str()) => br.non_lag_reasons.push(format!(
                    "target {t_ep} policy '{pol_name}' definition differs from source shards"
                )),
                Some(_) => {}
            }
        }
    }
    for (t_ep, tgt) in targets {
        for pol_name in tgt.policies.keys() {
            if !source_policies.contains_key(pol_name.as_str()) {
                br.non_lag_reasons.push(format!(
                    "target {t_ep} defines extra policy '{pol_name}' absent from source shards"
                ));
            }
        }
    }

    let mut source_geo: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (_, src) in sources {
        for (tenant, fp) in &src.geo_policies {
            source_geo.entry(tenant.as_str()).or_default().insert(fp.as_str());
        }
    }
    for (tenant, src_fps) in &source_geo {
        for (t_ep, tgt) in targets {
            match tgt.geo_policies.get(*tenant) {
                None => br.non_lag_reasons.push(format!(
                    "target {t_ep} is missing geo-residency policy for '{tenant}'"
                )),
                Some(tfp) if !src_fps.contains(tfp.as_str()) => br.non_lag_reasons.push(format!(
                    "target {t_ep} geo-residency policy for '{tenant}' differs from source shards"
                )),
                Some(_) => {}
            }
        }
    }
    for (t_ep, tgt) in targets {
        for tenant in tgt.geo_policies.keys() {
            if !source_geo.contains_key(tenant.as_str()) {
                br.non_lag_reasons.push(format!(
                    "target {t_ep} defines extra geo-residency policy for '{tenant}' absent from source shards"
                ));
            }
        }
    }

    // 4. Schema object parity (databases, custom tables, user tables, views, MVs, dictionaries).
    let mut source_dbs: BTreeSet<&str> = BTreeSet::new();
    for (_, src) in sources {
        for d in &src.databases {
            source_dbs.insert(d.as_str());
        }
    }
    for db_name in &source_dbs {
        for (t_ep, tgt) in targets {
            if !tgt.databases.contains(*db_name) {
                br.non_lag_reasons.push(format!(
                    "target {t_ep} is missing database '{db_name}'"
                ));
            }
        }
    }
    for (t_ep, tgt) in targets {
        for db_name in &tgt.databases {
            if !source_dbs.contains(db_name.as_str()) {
                br.non_lag_reasons.push(format!(
                    "target {t_ep} has database '{db_name}' matching no source shard"
                ));
            }
        }
    }

    let check_schema_fps = |label: &str,
                            src_fps_by_name: &BTreeMap<&str, BTreeSet<&str>>,
                            tgt_entries: &[(&str, &str, &str)],
                            reasons: &mut Vec<String>| {
        // tgt_entries: (t_ep, name, fp)
        let mut by_ep: BTreeMap<&str, BTreeMap<&str, &str>> = BTreeMap::new();
        for (ep, _) in targets {
            by_ep.insert(ep.as_str(), BTreeMap::new());
        }
        for &(ep, name, fp) in tgt_entries {
            by_ep.entry(ep).or_default().insert(name, fp);
        }
        for (name, src_fps) in src_fps_by_name {
            for (ep, map) in &by_ep {
                match map.get(name) {
                    None => reasons.push(format!("target {ep} is missing {label} '{name}'")),
                    Some(tfp) if !src_fps.contains(tfp) => reasons.push(format!(
                        "target {ep} {label} '{name}' definition matches no source shard"
                    )),
                    Some(_) => {}
                }
            }
        }
        for (ep, map) in &by_ep {
            for name in map.keys() {
                if !src_fps_by_name.contains_key(name) {
                    reasons.push(format!(
                        "target {ep} has {label} '{name}' matching no source shard"
                    ));
                }
            }
        }
    };

    let mut src_custom_fps: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut tgt_custom_fps: Vec<(&str, &str, &str)> = Vec::new();
    for (_, src) in sources {
        for (name, entry) in &src.custom_tables {
            src_custom_fps
                .entry(name.as_str())
                .or_default()
                .insert(entry.fingerprint.as_str());
        }
    }
    for (ep, tgt) in targets {
        for (name, entry) in &tgt.custom_tables {
            tgt_custom_fps.push((ep.as_str(), name.as_str(), entry.fingerprint.as_str()));
        }
    }
    check_schema_fps(
        "custom table",
        &src_custom_fps,
        &tgt_custom_fps,
        &mut br.non_lag_reasons,
    );

    let mut src_ut_fps: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut tgt_ut_fps: Vec<(&str, &str, &str)> = Vec::new();
    for (_, src) in sources {
        for (name, entry) in &src.user_tables {
            src_ut_fps
                .entry(name.as_str())
                .or_default()
                .insert(entry.fingerprint.as_str());
        }
    }
    for (ep, tgt) in targets {
        for (name, entry) in &tgt.user_tables {
            tgt_ut_fps.push((ep.as_str(), name.as_str(), entry.fingerprint.as_str()));
        }
    }
    check_schema_fps(
        "table",
        &src_ut_fps,
        &tgt_ut_fps,
        &mut br.non_lag_reasons,
    );

    let mut src_view_fps: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut tgt_view_fps: Vec<(&str, &str, &str)> = Vec::new();
    for (_, src) in sources {
        for (name, entry) in &src.views {
            src_view_fps
                .entry(name.as_str())
                .or_default()
                .insert(entry.fingerprint.as_str());
        }
    }
    for (ep, tgt) in targets {
        for (name, entry) in &tgt.views {
            tgt_view_fps.push((ep.as_str(), name.as_str(), entry.fingerprint.as_str()));
        }
    }
    check_schema_fps("view", &src_view_fps, &tgt_view_fps, &mut br.non_lag_reasons);

    let mut src_mv_fps: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut tgt_mv_fps: Vec<(&str, &str, &str)> = Vec::new();
    for (_, src) in sources {
        for (name, entry) in &src.materialized_views {
            src_mv_fps
                .entry(name.as_str())
                .or_default()
                .insert(entry.fingerprint.as_str());
        }
    }
    for (ep, tgt) in targets {
        for (name, entry) in &tgt.materialized_views {
            tgt_mv_fps.push((ep.as_str(), name.as_str(), entry.fingerprint.as_str()));
        }
    }
    check_schema_fps(
        "materialized view",
        &src_mv_fps,
        &tgt_mv_fps,
        &mut br.non_lag_reasons,
    );

    let mut src_dict_fps: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut tgt_dict_fps: Vec<(&str, &str, &str)> = Vec::new();
    for (_, src) in sources {
        for (name, entry) in &src.dictionaries {
            src_dict_fps
                .entry(name.as_str())
                .or_default()
                .insert(entry.fingerprint.as_str());
        }
    }
    for (ep, tgt) in targets {
        for (name, entry) in &tgt.dictionaries {
            tgt_dict_fps.push((ep.as_str(), name.as_str(), entry.fingerprint.as_str()));
        }
    }
    check_schema_fps(
        "dictionary",
        &src_dict_fps,
        &tgt_dict_fps,
        &mut br.non_lag_reasons,
    );

    if !ctx.check_data {
        return br;
    }

    // 5. Unmigrated moving records, branches, custom rows, shard ID order, broadcast counts, views.
    for (src_sid, src) in sources {
        if src.moving_memories_count > 0 {
            let sample = if src.moving_memory_samples.is_empty() {
                String::new()
            } else {
                format!(" (e.g. {})", src.moving_memory_samples.join(", "))
            };
            br.non_lag_reasons.push(format!(
                "source shard {src_sid} holds {} moving memories{sample} that are not copied by online rebalance",
                src.moving_memories_count
            ));
        }
        if src.moving_datasets_count > 0 {
            let sample = if src.moving_dataset_samples.is_empty() {
                String::new()
            } else {
                format!(" (e.g. {})", src.moving_dataset_samples.join(", "))
            };
            br.non_lag_reasons.push(format!(
                "source shard {src_sid} holds {} moving datasets{sample} that are not copied by online rebalance",
                src.moving_datasets_count
            ));
        }
        if !src.non_main_branches.is_empty() {
            br.non_lag_reasons.push(format!(
                "source shard {src_sid} has non-main branches ({}) that are not copied by online rebalance",
                src.non_main_branches.join(", ")
            ));
        }
        for (tname, tbl) in &src.custom_tables {
            if ctx.broadcast_dimension_tables.contains(tname) {
                continue;
            }
            if let Some(ref key) = tbl.first_moving_key
                && (tbl.has_final_merge_semantics || tname == "traces")
            {
                br.non_lag_reasons.push(format!(
                    "source shard {src_sid} custom table '{tname}' ({}) holds moving row key '{key}' that is not copied by online rebalance",
                    tbl.engine
                ));
            }
        }
    }

    if let Some(min_id) = ctx.min_existing_shard_id
        && ctx.new_shard_id < min_id
        && sources.iter().any(|(_, s)| !s.custom_tables.is_empty())
    {
        br.non_lag_reasons.push(format!(
            "target shard_id {} is lower than existing minimum shard_id {min_id} while custom tables exist",
            ctx.new_shard_id
        ));
    }

    if !ctx.prune_source {
        let mut span_score_views: BTreeSet<String> = BTreeSet::new();
        for (_, src) in sources {
            for (name, v) in &src.views {
                if v.reads_spans_or_scores {
                    span_score_views.insert(name.clone());
                }
            }
            for (name, mv) in &src.materialized_views {
                if mv.reads_spans_or_scores {
                    span_score_views.insert(name.clone());
                }
            }
        }
        if !span_score_views.is_empty() {
            let names: Vec<String> = span_score_views.into_iter().collect();
            br.non_lag_reasons.push(format!(
                "prune_source=false is not supported while views or materialized views read spans or scores ({})",
                names.join(", ")
            ));
        }
    }

    // Broadcast dimension tables & dictionaries: target FINAL row count must be >= max source count.
    for btable in ctx.broadcast_dimension_tables {
        let btable_low = btable.to_ascii_lowercase();
        let max_src = sources
            .iter()
            .filter_map(|(_, s)| s.custom_tables.get(&btable_low).map(|t| t.row_count))
            .max();
        if let Some(max_src_rows) = max_src
            && max_src_rows > 0
        {
            for (t_ep, tgt) in targets {
                if let Some(t_tbl) = tgt.custom_tables.get(&btable_low)
                    && t_tbl.row_count < max_src_rows
                {
                    br.broadcast_lag_reasons.push(format!(
                        "target {t_ep} broadcast table '{btable_low}' has {} rows (expected >= {max_src_rows})",
                        t_tbl.row_count
                    ));
                }
            }
        }
    }
    let mut dict_max_src: BTreeMap<&str, u64> = BTreeMap::new();
    for (_, src) in sources {
        for (dname, d) in &src.dictionaries {
            let entry = dict_max_src.entry(dname.as_str()).or_insert(0);
            *entry = (*entry).max(d.row_count);
        }
    }
    for (dname, max_src_rows) in dict_max_src {
        if max_src_rows == 0 {
            continue;
        }
        for (t_ep, tgt) in targets {
            if let Some(t_dict) = tgt.dictionaries.get(dname)
                && t_dict.row_count < max_src_rows
            {
                br.broadcast_lag_reasons.push(format!(
                    "target {t_ep} dictionary '{dname}' has {} rows (expected >= {max_src_rows})",
                    t_dict.row_count
                ));
            }
        }
    }

    br
}

#[cfg(test)]
pub(super) fn rebalance_inventory_refusal(
    sources: &[(u32, RebalanceInventory)],
    targets: &[(String, RebalanceInventory)],
    ctx: &RebalanceCheckContext<'_>,
) -> Option<String> {
    let br = evaluate_inventory_refusal(sources, targets, ctx);
    let reasons = br.all_reasons();
    if reasons.is_empty() {
        None
    } else {
        Some(format!(
            "rebalance refused before cutover: {}",
            reasons.join("; ")
        ))
    }
}

/// Exact shape of an auto-provisioned OIDC policy (`oidc_rls_<12 hex>` on `*` for role
/// `oidc_*<same 12 hex>`) used in the `v1.13.2` `SHOW POLICIES` fallback.
pub(super) fn is_legacy_oidc_auto_policy(policy_name: &str, table_name: &str, role_name: &str) -> bool {
    let pname = policy_name.to_ascii_lowercase();
    let rname = role_name.to_ascii_lowercase();
    let Some(hex) = pname.strip_prefix("oidc_rls_") else {
        return false;
    };
    hex.len() == 12
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && table_name.trim() == "*"
        && rname.starts_with("oidc_")
        && rname.ends_with(hex)
}

fn is_legacy_oidc_auto_role(role_name: &str) -> bool {
    let rname = role_name.to_ascii_lowercase();
    let Some(rest) = rname.strip_prefix("oidc_") else {
        return false;
    };
    rest.len() >= 12
        && rest[rest.len() - 12..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
}

fn is_route_not_found(status: u16, body: &[u8]) -> bool {
    if status != 404 {
        return false;
    }
    String::from_utf8_lossy(body)
        .to_ascii_lowercase()
        .contains("route not found")
}

fn url_encode_filter_param(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

type SqlQueryRows = (Vec<String>, Vec<Vec<JsonValue>>);

fn parse_query_rows_from_body(body: &[u8]) -> Result<SqlQueryRows> {
    let txt = std::str::from_utf8(body)
        .map_err(|e| DbError::Codec(format!("invalid UTF-8 in SQL response: {e}")))?;
    let val = json::parse(txt)?;
    let cols: Vec<String> = val
        .get("columns")
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let raw_rows = val
        .get("rows")
        .and_then(JsonValue::as_array)
        .map(|a| a.to_vec())
        .unwrap_or_default();
    let rows = MergedQueryResult::take_positional_rows(&cols, raw_rows);
    Ok((cols, rows))
}

fn query_shard_sql_rows<F>(
    fetch: &mut F,
    eps: &[String],
    sql: &str,
) -> std::result::Result<SqlQueryRows, (u16, String)>
where
    F: FnMut(&[String], &str, &str, &[u8]) -> Result<(u16, Vec<u8>)>,
{
    let mut payload = BTreeMap::new();
    payload.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(payload).to_canonical_string();
    match fetch(eps, "POST", "/api/v1/query", body.as_bytes()) {
        Ok((200..=299, b)) => parse_query_rows_from_body(&b).map_err(|e| (502, e.to_string())),
        Ok((code @ (401 | 403), b)) => Err((code, String::from_utf8_lossy(&b).to_string())),
        Ok((code, b)) => Err((
            502,
            format!(
                "SQL '{sql}' failed with HTTP {code}: {}",
                String::from_utf8_lossy(&b)
            ),
        )),
        Err(e) => Err((502, format!("SQL '{sql}' failed: {e}"))),
    }
}

fn legacy_shard_needs_upgrade<F>(
    fetch: &mut F,
    label: &str,
    eps: &[String],
) -> std::result::Result<Option<String>, (u16, String)>
where
    F: FnMut(&[String], &str, &str, &[u8]) -> Result<(u16, Vec<u8>)>,
{
    let mut reasons = Vec::new();
    match fetch(eps, "GET", "/api/v1/stats", &[]) {
        Ok((200..=299, b)) => {
            if let Ok(v) = json::parse(&String::from_utf8_lossy(&b)) {
                let mems = v.get("memories_count").and_then(JsonValue::as_u64).unwrap_or(0);
                let dss = v.get("datasets_count").and_then(JsonValue::as_u64).unwrap_or(0);
                if mems > 0 {
                    reasons.push(format!("{mems} memories"));
                }
                if dss > 0 {
                    reasons.push(format!("{dss} datasets"));
                }
            }
        }
        Ok((code @ (401 | 403), b)) => return Err((code, String::from_utf8_lossy(&b).to_string())),
        Ok((code, b)) => {
            return Err((
                502,
                format!(
                    "{label} /api/v1/stats returned HTTP {code}: {}",
                    String::from_utf8_lossy(&b)
                ),
            ));
        }
        Err(e) => return Err((502, format!("{label} /api/v1/stats error: {e}"))),
    }

    if let Ok((cols, rows)) = query_shard_sql_rows(fetch, eps, "SHOW TABLES") {
        let eng_idx = cols
            .iter()
            .position(|c| c.eq_ignore_ascii_case("engine"))
            .unwrap_or(1);
        let has_non_builtin = rows.iter().any(|r| {
            let eng = r.get(eng_idx).and_then(JsonValue::as_str).unwrap_or("");
            eng.ends_with("MergeTree")
                || eng.eq_ignore_ascii_case("USER_TABLE")
                || eng.eq_ignore_ascii_case("VIEW")
                || eng.eq_ignore_ascii_case("MATERIALIZED_VIEW")
                || eng.eq_ignore_ascii_case("DICTIONARY")
        });
        if has_non_builtin {
            reasons.push("custom tables, views, or dictionaries".into());
        }
    }
    if let Ok((_, rows)) = query_shard_sql_rows(fetch, eps, "SHOW MATERIALIZED VIEWS")
        && !rows.is_empty()
    {
        reasons.push(format!("{} materialized views", rows.len()));
    }
    if let Ok((_, rows)) = query_shard_sql_rows(fetch, eps, "SHOW DICTIONARIES")
        && !rows.is_empty()
    {
        reasons.push(format!("{} dictionaries", rows.len()));
    }

    if reasons.is_empty() {
        Ok(None)
    } else {
        Ok(Some(format!(
            "upgrade {label} first (older shard holds {})",
            reasons.join(", ")
        )))
    }
}

fn legacy_rebalance_fallback_check<F>(
    fetch: &mut F,
    sources: &[(u32, Vec<String>)],
    target_endpoints: &[String],
    legacy_shards: &[(String, Vec<String>)],
) -> std::result::Result<(), (u16, String)>
where
    F: FnMut(&[String], &str, &str, &[u8]) -> Result<(u16, Vec<u8>)>,
{
    let mut reasons: Vec<String> = Vec::new();
    for (label, eps) in legacy_shards {
        if let Some(msg) = legacy_shard_needs_upgrade(fetch, label, eps)? {
            reasons.push(msg);
        }
    }

    let parse_policies = |rows: Vec<Vec<JsonValue>>| -> BTreeMap<String, (String, String, String)> {
        let mut map = BTreeMap::new();
        for r in rows {
            let pname = r.first().and_then(JsonValue::as_str).unwrap_or("").to_string();
            let tname = r.get(1).and_then(JsonValue::as_str).unwrap_or("").to_string();
            let rname = r.get(2).and_then(JsonValue::as_str).unwrap_or("").to_string();
            let pred = r.get(3).and_then(JsonValue::as_str).unwrap_or("").to_string();
            if is_legacy_oidc_auto_policy(&pname, &tname, &rname) {
                continue;
            }
            map.insert(
                pname.to_ascii_lowercase(),
                (
                    tname.to_ascii_lowercase(),
                    rname.to_ascii_lowercase(),
                    pred,
                ),
            );
        }
        map
    };
    let parse_roles = |cols: &[String], rows: Vec<Vec<JsonValue>>| -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for r in rows {
            let Some(rname) = r.first().and_then(JsonValue::as_str) else {
                continue;
            };
            if is_legacy_oidc_auto_role(rname) {
                continue;
            }
            let mut obj = BTreeMap::new();
            for (i, c) in cols.iter().enumerate() {
                if c.eq_ignore_ascii_case("created_ns") {
                    continue;
                }
                if let Some(val) = r.get(i) {
                    obj.insert(c.to_ascii_lowercase(), val.clone());
                }
            }
            map.insert(
                rname.to_ascii_lowercase(),
                JsonValue::Object(obj).to_canonical_string(),
            );
        }
        map
    };

    let mut src_policies: BTreeMap<String, BTreeSet<(String, String, String)>> = BTreeMap::new();
    let mut src_roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, eps) in sources {
        let (_, prows) = query_shard_sql_rows(fetch, eps, "SHOW POLICIES")?;
        for (k, v) in parse_policies(prows) {
            src_policies.entry(k).or_default().insert(v);
        }
        let (rcols, rrows) = query_shard_sql_rows(fetch, eps, "SHOW ROLES")?;
        for (k, v) in parse_roles(&rcols, rrows) {
            src_roles.entry(k).or_default().insert(v);
        }
    }

    for ep in target_endpoints {
        let single = std::slice::from_ref(ep);
        let (_, prows) = query_shard_sql_rows(fetch, single, "SHOW POLICIES")?;
        let tpols = parse_policies(prows);
        for (pname, svs) in &src_policies {
            match tpols.get(pname) {
                None => reasons.push(format!("target {ep} is missing policy '{pname}'")),
                Some(tv) if !svs.contains(tv) => reasons.push(format!(
                    "target {ep} policy '{pname}' differs from source shards"
                )),
                Some(_) => {}
            }
        }
        for pname in tpols.keys() {
            if !src_policies.contains_key(pname) {
                reasons.push(format!(
                    "target {ep} defines extra policy '{pname}' absent from source shards"
                ));
            }
        }

        let (rcols, rrows) = query_shard_sql_rows(fetch, single, "SHOW ROLES")?;
        let troles = parse_roles(&rcols, rrows);
        for (rname, svs) in &src_roles {
            match troles.get(rname) {
                None => reasons.push(format!("target {ep} is missing role '{rname}'")),
                Some(tv) if !svs.contains(tv) => reasons.push(format!(
                    "target {ep} role '{rname}' differs from source shards"
                )),
                Some(_) => {}
            }
        }
    }

    if reasons.is_empty() {
        Ok(())
    } else {
        Err((
            409,
            format!("rebalance refused before cutover: {}", reasons.join("; ")),
        ))
    }
}

/// Fetch rebalance inventories from all source shards (first) and every target endpoint (last),
/// falling back to `SHOW POLICIES` + `SHOW ROLES` on `v1.13.2` shards that return 404
/// `route not found`, and retrying up to 3 times if only broadcast/dictionary row counts lag.
pub(super) fn fetch_and_check_rebalance_inventory<F>(
    mut fetch: F,
    sources: &[(u32, Vec<String>)],
    target_endpoints: &[String],
    target_ring: &ConsistentHashRing,
    ctx: &RebalanceCheckContext<'_>,
) -> std::result::Result<(), (u16, String)>
where
    F: FnMut(&[String], &str, &str, &[u8]) -> Result<(u16, Vec<u8>)>,
{
    let filter_raw = crate::query::executor::RebalanceExcludeFilter::encode_header(
        ctx.new_shard_id,
        target_ring,
    );
    let path = format!(
        "/api/v1/internal/shard/rebalance_inventory?target_ring_filter={}",
        url_encode_filter_param(&filter_raw)
    );

    let mut legacy_shards: Vec<(String, Vec<String>)> = Vec::new();
    let mut source_invs: Vec<(u32, RebalanceInventory)> = Vec::with_capacity(sources.len());
    for (sid, eps) in sources {
        match fetch(eps, "GET", &path, &[]) {
            Ok((200..=299, b)) => {
                let v = json::parse(&String::from_utf8_lossy(&b))
                    .map_err(|e| (502, format!("shard {sid} inventory invalid JSON: {e}")))?;
                let inv = RebalanceInventory::from_json(&v)
                    .map_err(|e| (502, format!("shard {sid} inventory parse error: {e}")))?;
                source_invs.push((*sid, inv));
            }
            Ok((404, b)) if is_route_not_found(404, &b) => {
                legacy_shards.push((format!("shard {sid}"), eps.clone()));
            }
            Ok((code @ (401 | 403), b)) => {
                return Err((
                    code,
                    format!(
                        "source shard {sid} rebalance inventory refused HTTP {code}: {}",
                        String::from_utf8_lossy(&b)
                    ),
                ));
            }
            Ok((code, b)) => {
                return Err((
                    502,
                    format!(
                        "source shard {sid} rebalance inventory returned HTTP {code}: {}",
                        String::from_utf8_lossy(&b)
                    ),
                ));
            }
            Err(e) => {
                return Err((
                    502,
                    format!("source shard {sid} rebalance inventory unreachable: {e}"),
                ));
            }
        }
    }

    // Read every target endpoint LAST so concurrent broadcast/dictionary writes have settled.
    let read_targets = |fetch: &mut F, legacy: &mut Vec<(String, Vec<String>)>| -> std::result::Result<Vec<(String, RebalanceInventory)>, (u16, String)> {
        let mut out = Vec::with_capacity(target_endpoints.len());
        for ep in target_endpoints {
            let single = std::slice::from_ref(ep);
            match fetch(single, "GET", &path, &[]) {
                Ok((200..=299, b)) => {
                    let v = json::parse(&String::from_utf8_lossy(&b))
                        .map_err(|e| (502, format!("target {ep} inventory invalid JSON: {e}")))?;
                    let inv = RebalanceInventory::from_json(&v)
                        .map_err(|e| (502, format!("target {ep} inventory parse error: {e}")))?;
                    out.push((ep.clone(), inv));
                }
                Ok((404, b)) if is_route_not_found(404, &b) => {
                    legacy.push((format!("target shard {} ({ep})", ctx.new_shard_id), vec![ep.clone()]));
                }
                Ok((code @ (401 | 403), b)) => {
                    return Err((
                        code,
                        format!(
                            "target {ep} rebalance inventory refused HTTP {code}: {}",
                            String::from_utf8_lossy(&b)
                        ),
                    ));
                }
                Ok((code, b)) => {
                    return Err((
                        502,
                        format!(
                            "target {ep} rebalance inventory returned HTTP {code}: {}",
                            String::from_utf8_lossy(&b)
                        ),
                    ));
                }
                Err(e) => {
                    return Err((
                        502,
                        format!("target {ep} rebalance inventory unreachable: {e}"),
                    ));
                }
            }
        }
        Ok(out)
    };

    let mut target_invs = read_targets(&mut fetch, &mut legacy_shards)?;
    if !legacy_shards.is_empty() {
        return legacy_rebalance_fallback_check(&mut fetch, sources, target_endpoints, &legacy_shards);
    }

    let mut attempt = 0u8;
    loop {
        let br = evaluate_inventory_refusal(&source_invs, &target_invs, ctx);
        if br.has_only_broadcast_lag() && attempt < 3 {
            attempt += 1;
            thread::sleep(Duration::from_millis(50));
            let mut retry_legacy = Vec::new();
            target_invs = read_targets(&mut fetch, &mut retry_legacy)?;
            if !retry_legacy.is_empty() {
                return legacy_rebalance_fallback_check(
                    &mut fetch,
                    sources,
                    target_endpoints,
                    &retry_legacy,
                );
            }
            continue;
        }
        let reasons = br.all_reasons();
        if reasons.is_empty() {
            return Ok(());
        }
        return Err((
            409,
            format!("rebalance refused before cutover: {}", reasons.join("; ")),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_rebalance_inventory_for_cluster(
    state: &CoordinatorState,
    sources: &[(u32, Vec<String>)],
    target_endpoints: &[String],
    target_ring: &ConsistentHashRing,
    new_shard_id: u32,
    prune_source: bool,
    check_data: bool,
    internal_hdrs: &[(String, String)],
) -> std::result::Result<(), (u16, String)> {
    let leader_sources: Vec<(u32, Vec<String>)> = sources
        .iter()
        .map(|(sid, eps)| (*sid, leader_first_read_endpoints(state, *sid, eps)))
        .collect();
    let min_existing_shard_id = sources.iter().map(|(sid, _)| *sid).min();
    let ctx = RebalanceCheckContext {
        new_shard_id,
        min_existing_shard_id,
        prune_source,
        broadcast_dimension_tables: &state.broadcast_dimension_tables,
        check_data,
    };
    fetch_and_check_rebalance_inventory(
        |eps, method, path, body| {
            let mut hdrs = internal_hdrs.to_vec();
            if method == "POST" {
                hdrs.push(("Content-Type".into(), "application/json".into()));
            }
            send_with_safe_failover(
                state,
                eps,
                method,
                path,
                body,
                &hdrs,
                true,
                state.max_fanin_bytes,
            )
        },
        &leader_sources,
        target_endpoints,
        target_ring,
        &ctx,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{DbConfig, TrajectDb};
    use crate::model::ids::now_unix_nanos;
    use crate::query::executor::RebalanceExcludeFilter;
    use crate::security::{RlsPolicy, RoleDef};
    use std::collections::HashSet;
    use std::time::Duration;

    fn ring_with_shards(ids: &[u32]) -> ConsistentHashRing {
        let mut ring = ConsistentHashRing::new(128);
        for &id in ids {
            ring.add_shard(id, vec![format!("http://127.0.0.1:{}", 10000 + id)]);
        }
        ring
    }

    fn test_ring_filter() -> RebalanceExcludeFilter {
        let ring = ring_with_shards(&[0, 1, 2, 3]);
        let encoded = RebalanceExcludeFilter::encode_header(3, &ring);
        RebalanceExcludeFilter::parse_header(&encoded).expect("parse encoded ring filter")
    }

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
    fn rebalance_inventory_ignores_created_ns_and_table_uuid() {
        let dir_src = temp_db_dir("created_ns_src");
        let dir_dst = temp_db_dir("created_ns_dst");
        let filter = test_ring_filter();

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
        db_src
            .query("CREATE TABLE events (trace_id String, score UInt64) ENGINE = MergeTree ORDER BY trace_id")
            .expect("create src table");
        db_src
            .query("CREATE VIEW v_events AS SELECT trace_id, score FROM events")
            .expect("create src view");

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
        db_dst
            .query("CREATE TABLE events (trace_id String, score UInt64) ENGINE = MergeTree ORDER BY trace_id")
            .expect("create dst table");
        db_dst
            .query("CREATE VIEW v_events AS SELECT trace_id, score FROM events")
            .expect("create dst view");

        let inv_src = RebalanceInventory::from_json(
            &db_src.rebalance_inventory(&filter).expect("src inv"),
        )
        .expect("parse src inv");
        let inv_dst = RebalanceInventory::from_json(
            &db_dst.rebalance_inventory(&filter).expect("dst inv"),
        )
        .expect("parse dst inv");

        assert_eq!(inv_src.roles, inv_dst.roles);
        assert_eq!(inv_src.policies, inv_dst.policies);
        assert_eq!(
            inv_src.custom_tables.get("events").map(|t| &t.fingerprint),
            inv_dst.custom_tables.get("events").map(|t| &t.fingerprint)
        );
        assert_eq!(inv_src.views, inv_dst.views);

        let bcast = HashSet::new();
        let ctx = RebalanceCheckContext {
            new_shard_id: 3,
            min_existing_shard_id: Some(0),
            prune_source: true,
            broadcast_dimension_tables: &bcast,
            check_data: true,
        };
        assert_eq!(
            rebalance_inventory_refusal(&[(0, inv_src)], &[("http://dst".into(), inv_dst)], &ctx),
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
        let filter = test_ring_filter();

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
        // Policy named like an OIDC auto-policy, attached to a CLI-managed role:
        // must NOT be skipped by name alone.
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
            &db_src.rebalance_inventory(&filter).expect("src inv"),
        )
        .expect("parse src inv");
        let inv_dst = RebalanceInventory::from_json(
            &db_dst.rebalance_inventory(&filter).expect("dst inv"),
        )
        .expect("parse dst inv");
        assert!(inv_src.policies.contains_key("oidc_rls_0123456789ab"));

        let bcast = HashSet::new();
        let ctx = RebalanceCheckContext {
            new_shard_id: 3,
            min_existing_shard_id: Some(0),
            prune_source: true,
            broadcast_dimension_tables: &bcast,
            check_data: true,
        };
        let refusal = rebalance_inventory_refusal(
            &[(0, inv_src)],
            &[("http://dst".into(), inv_dst)],
            &ctx,
        )
        .expect("missing policy on non-OIDC role must refuse");
        assert!(refusal.contains("oidc_rls_0123456789ab"), "{refusal}");

        drop(db_src);
        drop(db_dst);
        let _ = std::fs::remove_dir_all(&dir_src);
        let _ = std::fs::remove_dir_all(&dir_dst);
    }

    #[test]
    fn rebalance_inventory_refuses_extra_policy_low_id_and_unpruned_view() {
        let mut src = RebalanceInventory::default();
        let mut dst = RebalanceInventory::default();
        dst.policies
            .insert("extra_target_policy".into(), "fp1".into());
        src.custom_tables.insert(
            "events".into(),
            TableInventoryEntry {
                fingerprint: "fp_t".into(),
                engine: "MergeTree".into(),
                has_final_merge_semantics: false,
                row_count: 0,
                first_moving_key: None,
            },
        );
        dst.custom_tables.insert(
            "events".into(),
            TableInventoryEntry {
                fingerprint: "fp_t".into(),
                engine: "MergeTree".into(),
                has_final_merge_semantics: false,
                row_count: 0,
                first_moving_key: None,
            },
        );
        src.views.insert(
            "v_spans".into(),
            ViewInventoryEntry {
                fingerprint: "fp_v".into(),
                reads_spans_or_scores: true,
            },
        );
        dst.views.insert(
            "v_spans".into(),
            ViewInventoryEntry {
                fingerprint: "fp_v".into(),
                reads_spans_or_scores: true,
            },
        );
        let bcast = HashSet::new();
        let ctx = RebalanceCheckContext {
            new_shard_id: 0,
            min_existing_shard_id: Some(1),
            prune_source: false,
            broadcast_dimension_tables: &bcast,
            check_data: true,
        };
        let msg = rebalance_inventory_refusal(&[(1, src)], &[("http://dst".into(), dst)], &ctx)
            .expect("must refuse");
        assert!(msg.contains("extra_target_policy"), "{msg}");
        assert!(msg.contains("is lower than existing minimum shard_id"), "{msg}");
        assert!(msg.contains("prune_source=false"), "{msg}");
    }

    #[test]
    fn rebalance_inventory_legacy_404_fallback() {
        let ring = ring_with_shards(&[0, 3]);
        let bcast = HashSet::new();
        let ctx = RebalanceCheckContext {
            new_shard_id: 3,
            min_existing_shard_id: Some(0),
            prune_source: true,
            broadcast_dimension_tables: &bcast,
            check_data: true,
        };
        let sources = vec![(0u32, vec!["http://src0".to_string()])];
        let targets = vec!["http://dst3".to_string()];

        let make_sql_resp = |cols: &[&str], rows: Vec<Vec<&str>>| -> Vec<u8> {
            let mut m = BTreeMap::new();
            m.insert(
                "columns".into(),
                JsonValue::Array(
                    cols.iter()
                        .map(|c| JsonValue::String((*c).to_string()))
                        .collect(),
                ),
            );
            m.insert(
                "rows".into(),
                JsonValue::Array(
                    rows.into_iter()
                        .map(|r| {
                            JsonValue::Array(
                                r.into_iter()
                                    .map(|v| JsonValue::String(v.to_string()))
                                    .collect(),
                            )
                        })
                        .collect(),
                ),
            );
            JsonValue::Object(m).to_canonical_string().into_bytes()
        };

        // Case A: legacy shard with matching policy, OIDC auto-policy only on src, empty aux stores -> Ok
        let res_ok = fetch_and_check_rebalance_inventory(
            |eps, method, path, body| {
                let ep = eps[0].as_str();
                if path.starts_with("/api/v1/internal/shard/rebalance_inventory") {
                    return Ok((404, br#"{"error":"route not found"}"#.to_vec()));
                }
                if path == "/api/v1/stats" {
                    return Ok((200, br#"{"memories_count":0,"datasets_count":0}"#.to_vec()));
                }
                if method == "POST" && path == "/api/v1/query" {
                    let q = String::from_utf8_lossy(body);
                    if q.contains("SHOW POLICIES") {
                        let mut rows = vec![vec!["p", "spans", "acme_reader", "project_id", "acme"]];
                        if ep == "http://src0" {
                            rows.push(vec![
                                "oidc_rls_0123456789ab",
                                "*",
                                "oidc_user_0123456789ab",
                                "project_id",
                                "acme",
                            ]);
                        }
                        return Ok((
                            200,
                            make_sql_resp(
                                &["policy_name", "table_name", "role_name", "filter_column", "filter_value"],
                                rows,
                            ),
                        ));
                    }
                    if q.contains("SHOW ROLES") {
                        return Ok((
                            200,
                            make_sql_resp(
                                &["role_name", "is_superuser", "can_write", "can_admin", "allowed_tables"],
                                vec![vec!["acme_reader", "false", "false", "false", "*"]],
                            ),
                        ));
                    }
                    return Ok((200, make_sql_resp(&["name"], vec![])));
                }
                unreachable!("unexpected request: {method} {path}")
            },
            &sources,
            &targets,
            &ring,
            &ctx,
        );
        assert_eq!(res_ok, Ok(()));

        // Case B: legacy shard holding memories -> refuses with "upgrade shard 0 first"
        let res_upgrade = fetch_and_check_rebalance_inventory(
            |eps, method, path, body| {
                let ep = eps[0].as_str();
                if path.starts_with("/api/v1/internal/shard/rebalance_inventory") {
                    return Ok((404, br#"{"error":"route not found"}"#.to_vec()));
                }
                if path == "/api/v1/stats" {
                    let mem = if ep == "http://src0" { 2 } else { 0 };
                    return Ok((
                        200,
                        format!(r#"{{"memories_count":{mem},"datasets_count":0}}"#).into_bytes(),
                    ));
                }
                if method == "POST" && path == "/api/v1/query" {
                    let q = String::from_utf8_lossy(body);
                    if q.contains("SHOW POLICIES") {
                        return Ok((
                            200,
                            make_sql_resp(
                                &["policy_name", "table_name", "role_name", "filter_column", "filter_value"],
                                vec![],
                            ),
                        ));
                    }
                    if q.contains("SHOW ROLES") {
                        return Ok((
                            200,
                            make_sql_resp(
                                &["role_name", "is_superuser", "can_write", "can_admin", "allowed_tables"],
                                vec![],
                            ),
                        ));
                    }
                    return Ok((200, make_sql_resp(&["name"], vec![])));
                }
                unreachable!("unexpected request: {method} {path}")
            },
            &sources,
            &targets,
            &ring,
            &ctx,
        );
        let (code, msg) = res_upgrade.expect_err("legacy shard with memories must refuse");
        assert_eq!(code, 409);
        assert!(msg.contains("upgrade shard 0 first"), "{msg}");

        // Case C: legacy shard with oidc_rls_0123456789ab on non-OIDC role acme_reader -> refused
        let res_non_oidc = fetch_and_check_rebalance_inventory(
            |eps, method, path, body| {
                let ep = eps[0].as_str();
                if path.starts_with("/api/v1/internal/shard/rebalance_inventory") {
                    return Ok((404, br#"{"error":"route not found"}"#.to_vec()));
                }
                if path == "/api/v1/stats" {
                    return Ok((200, br#"{"memories_count":0,"datasets_count":0}"#.to_vec()));
                }
                if method == "POST" && path == "/api/v1/query" {
                    let q = String::from_utf8_lossy(body);
                    if q.contains("SHOW POLICIES") {
                        let rows = if ep == "http://src0" {
                            vec![vec![
                                "oidc_rls_0123456789ab",
                                "*",
                                "acme_reader",
                                "project_id",
                                "acme",
                            ]]
                        } else {
                            vec![]
                        };
                        return Ok((
                            200,
                            make_sql_resp(
                                &["policy_name", "table_name", "role_name", "filter_column", "filter_value"],
                                rows,
                            ),
                        ));
                    }
                    if q.contains("SHOW ROLES") {
                        return Ok((
                            200,
                            make_sql_resp(
                                &["role_name", "is_superuser", "can_write", "can_admin", "allowed_tables"],
                                vec![vec!["acme_reader", "false", "false", "false", "*"]],
                            ),
                        ));
                    }
                    return Ok((200, make_sql_resp(&["name"], vec![])));
                }
                unreachable!("unexpected request: {method} {path}")
            },
            &sources,
            &targets,
            &ring,
            &ctx,
        );
        let (code, msg) = res_non_oidc.expect_err("oidc-named policy on acme_reader must refuse");
        assert_eq!(code, 409);
        assert!(msg.contains("oidc_rls_0123456789ab"), "{msg}");
    }
}
