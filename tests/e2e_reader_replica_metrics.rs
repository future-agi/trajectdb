//! a reader's `/metrics` must cover every mounted database, including every replica
//! mount of a logical shard (`--object-store-prefixes 0=a,0=b,...`), not only the replica that
//! currently serves reads. `render_reader_groups_prometheus_metrics` backs both the `:8081`
//! listener and the main-port untargeted `GET /metrics`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::server::http::{
    reader_replica, render_reader_groups_prometheus_metrics, ReaderGroup, ReaderGroups,
};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "tra376_{tag}_{}_{nanos}",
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

/// Publish one flushed span under `prefix`, as a writer for that replica would.
fn publish_prefix(dir: &Path, store: &Arc<dyn ObjectStore>, prefix: &str) {
    let mut cfg = DbConfig::new(dir.join(format!("w_{prefix}")));
    cfg.cold_store = Some(Arc::clone(store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.into();
    let writer = TrajectDb::open(cfg).unwrap();
    let start_ns = 1_745_000_000_000_000_000u64;
    writer
        .ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("tra376_{prefix}"),
            kind: SpanKind::Llm,
            start_ns,
            end_ns: start_ns + 500_000,
            status: SpanStatus::Ok,
            ..Default::default()
        })
        .unwrap();
    writer.flush().unwrap();
}

fn open_reader(dir: &Path, store: &Arc<dyn ObjectStore>, prefix: &str) -> Arc<TrajectDb> {
    let mut cfg = DbConfig::new(dir.join(format!("r_{prefix}"))).with_read_only(true);
    cfg.cold_store = Some(Arc::clone(store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.into();
    Arc::new(TrajectDb::open(cfg).unwrap())
}

/// Path of the manifest one epoch past the newest one published under `prefix`.
fn next_epoch_manifest(obj_dir: &Path, prefix: &str) -> PathBuf {
    let dir = obj_dir.join(prefix).join("manifests");
    let mut max_epoch = 0u64;
    for ent in std::fs::read_dir(&dir).unwrap().flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if let Some(epoch) = name
            .strip_prefix('v')
            .and_then(|s| s.strip_suffix(".json"))
            .and_then(|s| s.parse::<u64>().ok())
        {
            max_epoch = max_epoch.max(epoch);
        }
    }
    assert!(max_epoch >= 1, "no manifest published under {prefix}");
    dir.join(format!("v{:016}.json", max_epoch + 1))
}

/// Value of the exact series `series` (name plus labels) in a Prometheus text body.
fn metric_value(body: &str, series: &str) -> Option<u64> {
    body.lines().find_map(|line| {
        line.strip_prefix(series)
            .and_then(|rest| rest.strip_prefix(' '))
            .and_then(|v| v.trim().parse::<u64>().ok())
    })
}

fn value(body: &str, series: &str) -> u64 {
    metric_value(body, series).unwrap_or_else(|| panic!("missing series {series} in:\n{body}"))
}

/// Every family has one `# TYPE` line and no full series (name plus labels) repeats.
fn assert_well_formed(body: &str) {
    let mut types = HashSet::new();
    let mut series = HashSet::new();
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let family = rest.split_whitespace().next().unwrap_or_default();
            assert!(types.insert(family.to_string()), "duplicate # TYPE for {family}:\n{body}");
        } else if !line.starts_with('#') && !line.trim().is_empty() {
            let (key, _) = line
                .rsplit_once(' ')
                .unwrap_or_else(|| panic!("sample without a value: {line}"));
            assert!(series.insert(key.to_string()), "duplicate series {key}:\n{body}");
        }
    }
}

const Q_R0: &str = "trajectdb_queries_total{shard=\"0\",replica=\"0\"}";
const Q_R1: &str = "trajectdb_queries_total{shard=\"0\",replica=\"1\"}";
const Q_S1: &str = "trajectdb_queries_total{shard=\"1\"}";
const ERR_R0: &str = "trajectdb_reader_refresh_errors_total{shard=\"0\",replica=\"0\"}";
const ERR_R1: &str = "trajectdb_reader_refresh_errors_total{shard=\"0\",replica=\"1\"}";
const ERR_S1: &str = "trajectdb_reader_refresh_errors_total{shard=\"1\"}";

#[test]
fn reader_metrics_export_every_replica_mount_of_a_logical_shard() {
    let tmp = TempDir::new("replicas");
    let obj_dir = tmp.path().join("obj");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    for prefix in ["s0r0", "s0r1", "s1"] {
        publish_prefix(tmp.path(), &store, prefix);
    }
    let r0 = open_reader(tmp.path(), &store, "s0r0");
    let r1 = open_reader(tmp.path(), &store, "s0r1");
    let s1 = open_reader(tmp.path(), &store, "s1");

    // Logical shard 0 has two replica mounts; logical shard 1 has one.
    let mut groups = ReaderGroups::new();
    groups.insert(
        0,
        ReaderGroup {
            replicas: vec![Arc::clone(&r0), Arc::clone(&r1)],
            require_checkpoint: true,
        },
    );
    groups.insert(
        1,
        ReaderGroup {
            replicas: vec![Arc::clone(&s1)],
            require_checkpoint: true,
        },
    );
    let ids = [0usize, 1];

    // Queries on each replica are counted on that replica's own series.
    let before = render_reader_groups_prometheus_metrics(&groups, &ids, false);
    for _ in 0..7 {
        r1.query("SELECT 1").expect("query on replica 1 of shard 0");
    }
    for _ in 0..3 {
        r0.query("SELECT 1").expect("query on replica 0 of shard 0");
    }
    for _ in 0..5 {
        s1.query("SELECT 1").expect("query on shard 1");
    }
    let after = render_reader_groups_prometheus_metrics(&groups, &ids, false);
    assert_eq!(value(&after, Q_R1) - value(&before, Q_R1), 7, "{after}");
    assert_eq!(value(&after, Q_R0) - value(&before, Q_R0), 3, "{after}");
    assert_eq!(value(&after, Q_S1) - value(&before, Q_S1), 5, "{after}");

    // A failing refresh on the non-serving replica reaches the scrape; the others are unchanged.
    std::fs::write(next_epoch_manifest(&obj_dir, "s0r1"), b"not json").unwrap();
    assert!(
        r1.refresh_object_store_manifest_nonblocking().is_err(),
        "an invalid next-epoch manifest must fail the refresh"
    );
    let failed = render_reader_groups_prometheus_metrics(&groups, &ids, false);
    assert_eq!(value(&failed, ERR_R1) - value(&after, ERR_R1), 1, "{failed}");
    assert_eq!(value(&failed, ERR_R0), value(&after, ERR_R0), "{failed}");
    assert_eq!(value(&failed, ERR_S1), value(&after, ERR_S1), "{failed}");

    // Each mount exports its own manifest epoch.
    for (series, db) in [
        ("trajectdb_reader_manifest_epoch{shard=\"0\",replica=\"0\"}", &r0),
        ("trajectdb_reader_manifest_epoch{shard=\"0\",replica=\"1\"}", &r1),
        ("trajectdb_reader_manifest_epoch{shard=\"1\"}", &s1),
    ] {
        assert_eq!(value(&failed, series), db.reader_manifest_epoch(), "{series}:\n{failed}");
    }

    // The selection gauge matches the replica the router would serve from.
    let serving = reader_replica(0, &groups[&0]);
    for (idx, db) in [(0, &r0), (1, &r1)] {
        let expected = u64::from(serving.is_some_and(|s| std::ptr::eq(s, Arc::as_ref(db))));
        assert_eq!(
            value(
                &failed,
                &format!("trajectdb_reader_replica_selected{{shard=\"0\",replica=\"{idx}\"}}")
            ),
            expected,
            "{failed}"
        );
    }
    assert!(
        !failed.contains("trajectdb_reader_replica_selected{shard=\"1\""),
        "a shard with one mount has no selection series:\n{failed}"
    );

    // One # TYPE per family, no repeated series, process-wide families once.
    assert_well_formed(&failed);
    assert_eq!(
        failed
            .lines()
            .filter(|l| l.starts_with("trajectdb_column_cache_hits_total"))
            .count(),
        1,
        "{failed}"
    );
    assert!(failed.contains("trajectdb_component_ready{role=\"reader\"}"), "{failed}");
    assert!(failed.contains("trajectdb_reader_mounted_shards 2\n"), "{failed}");

    // One logical shard with two replica mounts still exports both replicas.
    let mut one_id = ReaderGroups::new();
    one_id.insert(
        0,
        ReaderGroup {
            replicas: vec![Arc::clone(&r0), Arc::clone(&r1)],
            require_checkpoint: true,
        },
    );
    let body = render_reader_groups_prometheus_metrics(&one_id, &[0], false);
    assert_eq!(value(&body, ERR_R1), value(&failed, ERR_R1), "{body}");
    assert_eq!(value(&body, Q_R0), value(&failed, Q_R0), "{body}");
    assert!(
        !body.lines().any(|l| l.starts_with("trajectdb_queries_total ")),
        "replicas that share an ID must not collapse into one unlabelled series:\n{body}"
    );
    assert!(body.contains("trajectdb_reader_mounted_shards 1\n"), "{body}");
    assert_well_formed(&body);

    // Positive control: a single-mount reader keeps unlabelled series and counts its queries.
    let mut single = ReaderGroups::new();
    single.insert(
        0,
        ReaderGroup {
            replicas: vec![Arc::clone(&s1)],
            require_checkpoint: false,
        },
    );
    let single_before = render_reader_groups_prometheus_metrics(&single, &[0], false);
    for _ in 0..4 {
        s1.query("SELECT 1").expect("query on single mount");
    }
    let single_after = render_reader_groups_prometheus_metrics(&single, &[0], false);
    assert_eq!(
        value(&single_after, "trajectdb_queries_total") - value(&single_before, "trajectdb_queries_total"),
        4,
        "{single_after}"
    );
    assert!(!single_after.contains("shard=\""), "{single_after}");
    assert!(single_after.contains("trajectdb_reader_mounted_shards 1\n"), "{single_after}");
}
