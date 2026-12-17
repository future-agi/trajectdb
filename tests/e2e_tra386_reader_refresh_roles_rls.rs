//! TRA-386: role and RLS changes made on an object-store writer reach a running read-only
//! replica (`trajectdb reader`) on its next manifest refresh, without a restart.
//!
//! Roles and policies live in the writer's eval LSM, which every flush publishes to the shared
//! object store. The reader's refresh mounts the new eval SSTs and rebuilds its auth cache, so a
//! new role and policy, a replaced policy and a dropped role must all take effect on the reader.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::{
    DbConfig, QueryResult, RlsPolicy, RoleDef, Span, SpanId, SpanKind, SpanStatus, TraceId,
    TrajectDb,
};

const PREFIX: &str = "tra386-shard";
const ROLE: &str = "analyst";
const NAMES_SQL: &str = "SELECT name FROM spans ORDER BY name";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "tra386_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn project_span(name: &str, project: &str, idx: u64) -> Span {
    let start_ns = 1_745_000_000_000_000_000u64 + idx * 1_000_000;
    let mut attributes = BTreeMap::new();
    attributes.insert("project_id".to_string(), JsonValue::String(project.to_string()));
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns,
        end_ns: start_ns + 500_000,
        status: SpanStatus::Ok,
        attributes,
        ..Default::default()
    }
}

fn policy(name: &str, project: &str) -> RlsPolicy {
    RlsPolicy {
        policy_name: name.to_string(),
        table_name: "spans".to_string(),
        role_name: ROLE.to_string(),
        filter_column: "project_id".to_string(),
        filter_value: project.to_string(),
        created_ns: now_unix_nanos(),
    }
}

fn names(res: &QueryResult) -> Vec<String> {
    res.rows
        .iter()
        .map(|row| row[0].as_str().expect("name column").to_string())
        .collect()
}

fn role_names(db: &TrajectDb) -> HashSet<String> {
    db.list_roles()
        .unwrap()
        .iter()
        .map(|r| r.role_name.to_ascii_lowercase())
        .collect()
}

fn policy_names(db: &TrajectDb) -> HashSet<String> {
    db.list_policies()
        .unwrap()
        .into_iter()
        .map(|p| p.policy_name.to_ascii_lowercase())
        .collect()
}

/// Refresh the reader and require that it mounted a newer manifest epoch.
fn refresh(reader: &TrajectDb, stage: &str) {
    let before = reader.reader_manifest_epoch();
    let after = reader
        .refresh_object_store_manifest()
        .unwrap_or_else(|e| panic!("[{stage}] reader refresh failed: {e}"));
    assert!(
        after > before,
        "[{stage}] the writer's flush must publish a newer manifest epoch ({before} -> {after})"
    );
}

#[test]
fn tra386_role_and_rls_changes_reach_running_reader_after_refresh() {
    let tmp = TempDir::new("roles_rls");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    let mut w_cfg = DbConfig::new(tmp.path().join("writer"));
    w_cfg.cold_store = Some(Arc::clone(&store));
    w_cfg.object_store_primary = true;
    w_cfg.object_store_prefix = PREFIX.into();
    let writer = TrajectDb::open(w_cfg).expect("open writer");
    writer
        .ingest_spans(vec![
            project_span("acme_1", "acme", 1),
            project_span("acme_2", "acme", 2),
            project_span("beta_1", "beta", 3),
            project_span("beta_2", "beta", 4),
        ])
        .expect("ingest spans");
    writer.flush().expect("writer flush (spans)");

    // A running reader, configured like `trajectdb reader`.
    let mut r_cfg = DbConfig::new(tmp.path().join("reader")).with_read_only(true);
    r_cfg.cold_store = Some(Arc::clone(&store));
    r_cfg.object_store_primary = true;
    r_cfg.object_store_prefix = PREFIX.into();
    let reader = TrajectDb::open(r_cfg).expect("open reader");
    assert!(reader.is_read_only());
    let all = ["acme_1", "acme_2", "beta_1", "beta_2"];
    assert_eq!(names(&reader.query(NAMES_SQL).unwrap()), all);
    assert!(!role_names(&reader).contains(ROLE));

    // 1. The writer creates the role and a policy limiting it to project acme.
    writer
        .create_role(RoleDef {
            role_name: ROLE.into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".to_string()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .expect("create role on writer");
    writer
        .create_policy(policy("analyst_acme", "acme"))
        .expect("create acme policy on writer");
    writer.flush().expect("writer flush (role + acme policy)");
    assert_eq!(
        names(&writer.query_as_role(NAMES_SQL, Some(ROLE)).unwrap()),
        vec!["acme_1", "acme_2"],
        "writer control: the acme policy filters the role's rows"
    );

    // The reader serves its mounted catalog until it refreshes.
    let stale = reader
        .query_as_role(NAMES_SQL, Some(ROLE))
        .expect_err("the role is not visible on the reader before its refresh");
    assert!(stale.to_string().contains("unknown role"), "{stale}");

    refresh(&reader, "create");
    assert!(role_names(&reader).contains(ROLE), "reader must see the new role");
    assert_eq!(
        policy_names(&reader),
        HashSet::from(["analyst_acme".to_string()]),
        "reader must see the new policy"
    );
    assert_eq!(
        names(&reader.query_as_role(NAMES_SQL, Some(ROLE)).unwrap()),
        vec!["acme_1", "acme_2"],
        "the reader must apply the acme policy after refresh"
    );

    // 2. The writer replaces the policy: the role now sees project beta only.
    writer
        .drop_policy("analyst_acme")
        .expect("drop acme policy on writer");
    writer
        .create_policy(policy("analyst_beta", "beta"))
        .expect("create beta policy on writer");
    writer.flush().expect("writer flush (policy change)");

    refresh(&reader, "policy change");
    assert_eq!(
        policy_names(&reader),
        HashSet::from(["analyst_beta".to_string()]),
        "the dropped policy must be gone from the reader and the new one present"
    );
    assert_eq!(
        names(&reader.query_as_role(NAMES_SQL, Some(ROLE)).unwrap()),
        vec!["beta_1", "beta_2"],
        "the reader must filter with the new policy after refresh, never the dropped one"
    );

    // 3. The writer drops the role.
    writer.drop_role(ROLE).expect("drop role on writer");
    writer.flush().expect("writer flush (drop role)");

    refresh(&reader, "drop role");
    assert!(
        !role_names(&reader).contains(ROLE),
        "the dropped role must be gone from the reader after refresh"
    );
    let gone = reader
        .query_as_role(NAMES_SQL, Some(ROLE))
        .expect_err("a dropped role must not be authorized on the reader after refresh");
    assert!(gone.to_string().contains("unknown role"), "{gone}");

    // Positive control: an unscoped reader query still returns every span.
    assert_eq!(names(&reader.query(NAMES_SQL).unwrap()), all);
}
