//! TRA-53: span views keep their LWW identity history across checkpoints, WAL replay,
//! reopen and catalog transfer, and refuse direct reads once that history is lost.
use std::{
    fs,
    path::{Path, PathBuf},
};
use trajectdb::{
    codec::json::{self, JsonValue},
    model::{
        ids::{SpanId, TraceId},
        span::Span,
    },
    storage::materialized_views::{
        MaterializedViewCatalog, MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey,
        MvSourceTable,
    },
};

const REFUSED: &str = "corrupted or incomplete state";

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Dir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("seen-replay-{}", SpanId::new_random().to_hex())))
    }
    fn open(&self) -> MaterializedViewCatalog {
        MaterializedViewCatalog::open(&self.0).unwrap()
    }
    fn init(&self) -> MaterializedViewCatalog {
        let cat = self.open();
        cat.create_mv(
            MaterializedViewDef::new(
                "cost_view",
                MvSourceTable::Spans,
                Some("cost_target".into()),
                vec![MvGroupKey::Column("model".into())],
                None,
                vec![
                    MvAggregateSpec::new("n", MvAggregateFunc::Count, "*"),
                    MvAggregateSpec::new("s", MvAggregateFunc::Sum, "cost_usd"),
                    MvAggregateSpec::new("a", MvAggregateFunc::Avg, "cost_usd"),
                ],
            ),
            false,
        )
        .unwrap();
        cat
    }
}

fn row(id: u64, version: i64, deleted: bool) -> Span {
    Span {
        trace_id: TraceId([0x53; 16]),
        span_id: SpanId((id + 1).to_be_bytes()),
        model: "sample".into(),
        cost_usd: version as f64,
        attributes: [
            ("_version".into(), JsonValue::Int(version)),
            ("is_deleted".into(), JsonValue::Bool(deleted)),
        ]
        .into(),
        ..Default::default()
    }
}

fn apply(cat: &MaterializedViewCatalog, n: u64, v: i64, deleted: bool) -> usize {
    (0..n)
        .step_by(10_000)
        .map(|start| {
            let spans: Vec<_> = (start..n.min(start + 10_000))
                .map(|i| row(i, v, deleted))
                .collect();
            cat.on_spans_ingested(&spans).unwrap()
        })
        .sum()
}

/// `n` live spans, each at version `v` with cost `v`, through the view and its target.
fn check(cat: &MaterializedViewCatalog, n: u64, v: u64) {
    for name in ["cost_view", "cost_target"] {
        let rows = cat.query_mv_rows(name).unwrap();
        assert_eq!(rows.len(), usize::from(n > 0), "v{v} {name}");
        if n > 0 {
            let values = &rows[0].values;
            assert_eq!(values["n"].as_u64(), Some(n), "v{v} {name}");
            assert_eq!(values["s"].as_f64(), Some((v * n) as f64), "v{v} {name}");
            assert_eq!(values["a"].as_f64(), Some(v as f64), "v{v} {name}");
        }
    }
}

fn assert_refused(cat: &MaterializedViewCatalog) {
    for name in ["cost_view", "cost_target"] {
        let e = cat
            .query_mv_rows(name)
            .expect_err("a view without its identity history must refuse direct reads");
        assert!(e.to_string().contains(REFUSED), "{e}");
    }
    assert!(!cat.is_span_coverage_valid());
    assert!(cat.list_span_rewrite_candidates().unwrap().is_empty());
}

/// The bundle an exporter without identity history would have sent.
fn strip_identity_history(bundle: &[u8]) -> Vec<u8> {
    let parsed = json::parse(std::str::from_utf8(bundle).unwrap()).unwrap();
    let mut root = parsed.as_object().unwrap().clone();
    let views = root["views"]
        .as_array()
        .unwrap()
        .iter()
        .map(|view| {
            let mut view = view.as_object().unwrap().clone();
            assert!(
                view.remove("seen_chunks").is_some(),
                "a span view exports its identity history"
            );
            JsonValue::Object(view)
        })
        .collect();
    root.insert("views".into(), JsonValue::Array(views));
    JsonValue::Object(root).to_canonical_string().into_bytes()
}

#[test]
fn changed_cost_above_legacy_limit_survives_checkpoint_wal_and_reopen() {
    let n = 250_000;
    let dir = Dir::new();
    let cat = dir.init();
    assert_eq!(apply(&cat, n, 1, false), n as usize);
    check(&cat, n, 1);
    cat.flush().unwrap();
    drop(cat);
    let cat = dir.open();
    check(&cat, n, 1);
    let changed = apply(&cat, n, 2, false);
    check(&cat, n, 2);
    assert_eq!(changed, n as usize);
    assert_eq!(apply(&cat, n, 2, false), 0);
    drop(cat);
    let cat = dir.open();
    check(&cat, n, 2);
    assert_eq!(apply(&cat, n, 3, true), n as usize);
    check(&cat, 0, 3);
    drop(cat);
    let cat = dir.open();
    check(&cat, 0, 3);
    assert_eq!(apply(&cat, n, 2, false), 0);
    check(&cat, 0, 3);
}

#[test]
fn transferred_catalog_retracts_after_reopen() {
    let src = Dir::new();
    let cat = src.init();
    apply(&cat, 2, 1, false);
    cat.flush().unwrap();
    // History now spans an immutable run and memory, including a tombstone.
    cat.on_spans_ingested(&[row(2, 1, false), row(1, 3, true)])
        .unwrap();
    check(&cat, 2, 1);
    let dst = Dir::new();
    let out = dst.open();
    out.import_state_bytes(&cat.export_state_bytes().unwrap())
        .unwrap();
    drop(out);
    let out = dst.open();
    check(&out, 2, 1);
    // Rows 0 and 2 retract their imported value; row 1 stays deleted.
    assert_eq!(apply(&out, 3, 2, false), 2);
    check(&out, 2, 2);
    assert_eq!(apply(&out, 3, 4, true), 3);
    check(&out, 0, 4);
}

#[test]
fn lost_plaintext_history_never_silently_changes_direct_results() {
    let dir = Dir::new();
    let cat = dir.init();
    apply(&cat, 10, 1, false);
    check(&cat, 10, 1);
    cat.flush().unwrap();
    drop(cat);
    let path = fs::read_dir(dir.0.join("mv_states"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "sst"))
        .unwrap();
    fs::remove_file(path).unwrap();
    for _ in 0..2 {
        let cat = dir.open();
        for name in ["cost_view", "cost_target"] {
            let e = cat
                .query_mv_rows(name)
                .expect_err("missing seen data must fence direct reads");
            assert!(e.to_string().contains("rebuild"), "{e}");
        }
        assert!(!cat.is_span_coverage_valid());
        assert!(cat.list_span_rewrite_candidates().unwrap().is_empty());
    }
}

#[test]
fn bundle_without_identity_history_imports_fenced_until_rebuilt() {
    let src = Dir::new();
    let cat = src.init();
    apply(&cat, 3, 1, false);
    check(&cat, 3, 1);
    let old = strip_identity_history(&cat.export_state_bytes().unwrap());
    let dst = Dir::new();
    let out = dst.open();
    out.import_state_bytes(&old).unwrap();
    assert_refused(&out);
    // A later update could not retract the imported value: neither ingest nor an
    // in-place backfill may touch the groups.
    assert_eq!(apply(&out, 3, 2, false), 0);
    let e = out
        .populate_mv_from_spans("cost_view", &[row(0, 2, false)])
        .expect_err("an in-place backfill must not count a span twice");
    assert!(e.to_string().contains("CREATE OR REPLACE"), "{e}");
    drop(out);
    assert_refused(&dst.open());

    // A view that never counted a span has nothing to retract.
    let empty = Dir::new();
    let bundle = strip_identity_history(&empty.init().export_state_bytes().unwrap());
    let dst = Dir::new();
    let out = dst.open();
    out.import_state_bytes(&bundle).unwrap();
    check(&out, 0, 1);
    assert_eq!(apply(&out, 2, 1, false), 2);
    check(&out, 2, 1);
}

/// Damage the files of a view with a checkpoint and newer log frames, then reopen twice.
fn damaged_files_refuse_direct_reads(damage: impl FnOnce(&Path)) {
    let dir = Dir::new();
    let cat = dir.init();
    apply(&cat, 10, 1, false);
    cat.flush().unwrap();
    apply(&cat, 10, 2, false);
    check(&cat, 10, 2);
    drop(cat);
    damage(dir.0.join("mv_states").as_path());
    for _ in 0..2 {
        assert_refused(&dir.open());
    }
}

#[test]
fn span_view_log_without_its_checkpoint_refuses_direct_reads() {
    damaged_files_refuse_direct_reads(|states| {
        assert!(states.join("cost_view.wal").is_file());
        fs::remove_file(states.join("cost_view.bin")).unwrap();
    });
}

#[test]
fn corrupt_span_view_checkpoint_refuses_direct_reads() {
    damaged_files_refuse_direct_reads(|states| {
        let path = states.join("cost_view.bin");
        let mut bytes = fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&path, bytes).unwrap();
    });
}

#[test]
fn corrupt_span_view_log_refuses_direct_reads() {
    damaged_files_refuse_direct_reads(|states| {
        let path = states.join("cost_view.wal");
        let mut bytes = fs::read(&path).unwrap();
        bytes[..4].copy_from_slice(b"JUNK");
        fs::write(&path, bytes).unwrap();
    });
}
