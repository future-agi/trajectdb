//! Fresh and reopened catalogs must agree on source writes and trace-scoped edits.
use std::{collections::BTreeMap, fs, path::PathBuf};
use trajectdb::codec::json::JsonValue;
use trajectdb::storage::branching::{
    BranchCatalog, MAIN_BRANCH, MergeConflictPolicy::FailOnConflict,
};
use trajectdb::{EvalScore, ScoreSource, Span, SpanId, TraceId};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("branch_{}", SpanId::new_random().to_hex())))
    }
    fn open(&self) -> BranchCatalog {
        BranchCatalog::open(&self.0, None).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
const T: &str = "test";
fn fork(cat: &BranchCatalog, name: &str, parent: &str) {
    cat.create_branch(name, Some(parent), T, 10, vec![1], [0; 32], "test")
        .unwrap();
}
fn span(trace: u8, id: u64, output: &str) -> Span {
    Span {
        trace_id: TraceId([trace; 16]),
        span_id: SpanId(id.to_be_bytes()),
        name: "step".into(),
        output_text: output.into(),
        start_ns: 1760000000000000000,
        end_ns: 1760000000000001000,
        ..Span::default()
    }
}
fn score(trace: u8, value: f64) -> EvalScore {
    EvalScore {
        score_id: format!("e{trace}"),
        trace_id: TraceId([trace; 16]),
        span_id: None,
        name: "accuracy".into(),
        value_num: Some(value),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: String::new(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 1760000000000000000,
        version_ns: 1760000000000000000,
    }
}
fn edit(cat: &BranchCatalog, name: &str, id: u8) {
    cat.write_span_to_branch(name, T, span(id, id.into(), &format!("s{id}")))
        .unwrap();
    cat.write_eval_to_branch(name, T, score(id, 0.75)).unwrap();
    cat.write_table_row_to_branch(
        name,
        T,
        "notes",
        BTreeMap::from([("id".into(), JsonValue::Int(id.into()))]),
    )
    .unwrap();
}

#[test]
fn bidirectional_repeated_syncs_survive_reopen_and_do_not_echo() {
    for (src, dst) in [("exp", MAIN_BRANCH), (MAIN_BRANCH, "exp")] {
        let dir = Temp::new();
        let cat = dir.open();
        let original = span(9, 9, "remove");
        cat.write_span_to_branch(MAIN_BRANCH, T, original.clone())
            .unwrap();
        fork(&cat, "exp", MAIN_BRANCH);
        cat.delete_span_in_branch(src, T, &original.display_span_id())
            .unwrap();
        for id in [1, 3] {
            edit(&cat, src, id);
            edit(&cat, dst, id + 1);
            let sync = cat.merge_branch(dst, src, T, FailOnConflict).unwrap();
            assert_eq!(
                (sync.spans_merged, sync.evals_merged, sync.table_rows_merged),
                (1, 1, 1)
            );
        }
        // Later target edits must survive the return trip of older imported copies.
        cat.write_span_to_branch(dst, T, span(2, 2, "newer"))
            .unwrap();
        cat.write_eval_to_branch(dst, T, score(2, 0.85)).unwrap();
        drop(cat);
        let cat = dir.open();
        let back = cat.merge_branch(src, dst, T, FailOnConflict).unwrap();
        assert_eq!(
            (
                back.spans_merged,
                back.evals_merged,
                back.table_rows_merged,
                back.tombstones_merged,
                back.conflicts_detected
            ),
            (2, 2, 2, 1, 0)
        );
        drop(cat);
        let cat = dir.open();
        for branch in [src, dst] {
            let v = cat
                .resolve_branch_view(branch, T, std::slice::from_ref(&original), &[])
                .unwrap();
            assert_eq!(v.spans.len(), 4);
            assert_eq!(v.evals.len(), 4);
            let mut ids = v.overlay_table_rows["notes"]
                .iter()
                .map(|row| row["id"].as_i64().unwrap())
                .collect::<Vec<_>>();
            ids.sort_unstable();
            assert_eq!(ids, vec![1, 2, 3, 4]);
            assert!(v.spans.iter().all(|s| s.trace_id != original.trace_id));
            if branch == dst {
                assert!(v.spans.iter().any(|s| s.output_text == "newer"));
                assert!(v.evals.iter().any(|s| s.value_num == Some(0.85)));
            }
        }
        let again = cat.merge_branch(src, dst, T, FailOnConflict).unwrap();
        assert_eq!(
            (
                again.spans_merged,
                again.evals_merged,
                again.table_rows_merged,
                again.tombstones_merged,
                again.conflicts_detected
            ),
            (0, 0, 0, 0, 0)
        );
    }
}

#[test]
fn third_branch_writes_propagate_and_new_conflicts_still_abort() {
    let cat = BranchCatalog::in_memory();
    fork(&cat, "exp", MAIN_BRANCH);
    fork(&cat, "other", MAIN_BRANCH);
    edit(&cat, "other", 1);
    cat.merge_branch("other", "exp", T, FailOnConflict).unwrap();
    edit(&cat, MAIN_BRANCH, 2);
    cat.merge_branch(MAIN_BRANCH, "exp", T, FailOnConflict)
        .unwrap();
    let back = cat
        .merge_branch("exp", MAIN_BRANCH, T, FailOnConflict)
        .unwrap();
    assert_eq!(
        (back.spans_merged, back.evals_merged, back.table_rows_merged),
        (1, 1, 1)
    );
    cat.write_eval_to_branch(MAIN_BRANCH, T, score(1, 0.6))
        .unwrap();
    cat.write_eval_to_branch("exp", T, score(1, 0.4)).unwrap();
    let err = cat
        .merge_branch("exp", MAIN_BRANCH, T, FailOnConflict)
        .unwrap_err();
    assert!(
        err.to_string().to_ascii_lowercase().contains("eval"),
        "{err}"
    );
}

///  checks 1 and 3: one edit replaces only its own trace; a batch with
/// both corrected spans keeps both. Run on the fresh catalog and after reopen.
fn assert_same_id_views(cat: &BranchCatalog, base: &[Span]) {
    for name in ["exp", "child", "batch"] {
        let v = cat.resolve_branch_view(name, T, base, &[]).unwrap();
        assert_eq!(v.spans.len(), 2, "{name}");
        assert_eq!(v.spans[0].trace_id, base[0].trace_id, "{name}");
        assert_eq!(v.spans[1].trace_id, base[1].trace_id, "{name}");
        assert_eq!(v.spans[0].output_text, "a-fixed", "{name}");
        assert_eq!(
            v.spans[1].output_text,
            if name == "batch" { "b-fixed" } else { "b" },
            "{name}"
        );
        assert_eq!(
            v.stats.overlay_spans_applied,
            if name == "batch" { 2 } else { 1 },
            "{name}"
        );
    }
    assert_eq!(
        cat.get_branch("batch", T)
            .unwrap()
            .summary()
            .overlay_span_count,
        2
    );
}

#[test]
fn same_id_edits_and_batches_survive_diff_fork_and_merge() {
    let dir = Temp::new();
    let cat = dir.open();
    let base = [span(1, 1, "a"), span(2, 1, "b")];
    fork(&cat, "exp", MAIN_BRANCH);
    cat.write_span_to_branch("exp", T, span(1, 1, "a-fixed"))
        .unwrap();
    fork(&cat, "child", "exp");
    fork(&cat, "batch", MAIN_BRANCH);
    cat.write_spans_to_branch(
        "batch",
        T,
        vec![span(1, 1, "a-fixed"), span(2, 1, "b-fixed")],
    )
    .unwrap();
    // Fresh catalog first, then the same checks after close and reopen.
    assert_same_id_views(&cat, &base);
    drop(cat);
    let cat = dir.open();
    assert_same_id_views(&cat, &base);
    let diff = cat
        .diff_branches_with_base(MAIN_BRANCH, "exp", T, &base, &[])
        .unwrap();
    assert!(diff.added_spans.is_empty(), "{:?}", diff.added_spans);
    assert!(diff.deleted_spans.is_empty(), "{:?}", diff.deleted_spans);
    assert_eq!(diff.modified_spans.len(), 1);
    let change = &diff.modified_spans[0];
    assert_eq!(change.base_span.trace_id, base[0].trace_id);
    assert_eq!(change.target_span.trace_id, base[0].trace_id);
    assert_eq!(change.base_span.output_text, "a");
    assert_eq!(change.target_span.output_text, "a-fixed");
    assert_eq!(
        change.span_id,
        trajectdb::storage::branching::span_overlay_key_for(&base[0])
    );
    cat.merge_branch("exp", MAIN_BRANCH, T, FailOnConflict)
        .unwrap();
    let resolved = cat.resolve_branch_view(MAIN_BRANCH, T, &base, &[]).unwrap();
    assert_eq!(resolved.spans.len(), 2);
    assert_eq!(resolved.spans[0].trace_id, base[0].trace_id);
    assert_eq!(resolved.spans[0].output_text, "a-fixed");
    assert_eq!(resolved.spans[1].trace_id, base[1].trace_id);
    assert_eq!(resolved.spans[1].output_text, "b");
}

///  check 2 with canonical hex IDs: span 0000000000000001 exists in
/// traces 1 and 2, and the trace-scoped delete removes only trace 1's span.
fn assert_hex_scoped_delete(cat: &BranchCatalog, base: &[Span]) {
    for branch in ["hexdel", "hexchild"] {
        let v = cat.resolve_branch_view(branch, T, base, &[]).unwrap();
        assert_eq!(v.stats.tombstones_applied, 1, "{branch}");
        assert_eq!(v.stats.overlay_spans_applied, 0, "{branch}");
        assert_eq!(v.spans.len(), 1, "{branch}");
        assert_eq!(v.spans[0].trace_id, base[1].trace_id, "{branch}");
        assert_eq!(v.spans[0].output_text, "b-orig", "{branch}");
        let diff = cat
            .diff_branches_with_base(MAIN_BRANCH, branch, T, base, &[])
            .unwrap();
        assert!(diff.added_spans.is_empty(), "{branch}");
        assert!(diff.modified_spans.is_empty(), "{branch}");
        assert_eq!(
            diff.deleted_spans,
            vec![trajectdb::storage::branching::span_overlay_key_for(&base[0])],
            "{branch}"
        );
    }
}

#[test]
fn hex_id_trace_scoped_delete_fresh_and_reopened() {
    let dir = Temp::new();
    let cat = dir.open();
    let a = span(1, 1, "a-orig");
    let b = span(2, 1, "b-orig");
    let hex_span = "0000000000000001";
    let hex_trace_1 = "01".repeat(16);
    assert_eq!(a.display_span_id(), hex_span);
    assert_eq!(b.display_span_id(), hex_span);
    assert_eq!(a.display_trace_id(), hex_trace_1.as_str());
    let base = [a.clone(), b.clone()];
    fork(&cat, "hexdel", MAIN_BRANCH);
    cat.delete_span_in_branch_for_trace("hexdel", T, &hex_trace_1, hex_span)
        .unwrap();
    fork(&cat, "hexchild", "hexdel");
    assert_hex_scoped_delete(&cat, &base);
    drop(cat);
    let cat = dir.open();
    assert_hex_scoped_delete(&cat, &base);
    // Merging the delete into main still removes only trace 1's span.
    let merged = cat
        .merge_branch("hexdel", MAIN_BRANCH, T, FailOnConflict)
        .unwrap();
    assert_eq!(
        (merged.conflicts_detected, merged.tombstones_merged),
        (0, 1)
    );
    let v = cat.resolve_branch_view(MAIN_BRANCH, T, &base, &[]).unwrap();
    assert_eq!(v.spans.len(), 1);
    assert_eq!(v.spans[0].trace_id, b.trace_id);
    assert_eq!(v.spans[0].output_text, "b-orig");
}

#[test]
fn scoped_deletes_diffs_and_conflicts_use_both_ids() {
    let dir = Temp::new();
    let cat = dir.open();
    let mut a = span(1, 1, "a");
    let mut b = span(2, 1, "b");
    a.set_raw_ids(Some("episode::A"), Some("step-1"), None);
    b.set_raw_ids(Some("episode::B"), Some("step-1"), None);
    let base = [a.clone(), b.clone()];
    fork(&cat, "delete", MAIN_BRANCH);
    cat.delete_span_in_branch_for_trace("delete", T, "episode::A", "step-1")
        .unwrap();
    fork(&cat, "child", "delete");
    fork(&cat, "edited", MAIN_BRANCH);
    cat.write_spans_to_branch("edited", T, base.to_vec())
        .unwrap();
    assert!(cat.delete_span_in_branch("edited", T, "step-1").is_err());
    fork(&cat, "legacy", MAIN_BRANCH);
    cat.delete_span_in_branch("legacy", T, "step-1").unwrap();
    let check_scoped = |cat: &BranchCatalog| {
        for branch in ["delete", "child"] {
            let view = cat.resolve_branch_view(branch, T, &base, &[]).unwrap();
            assert_eq!(view.stats.tombstones_applied, 1);
            assert_eq!(view.spans.len(), 1);
            assert_eq!(view.spans[0].display_trace_id(), "episode::B");
            assert_eq!(view.spans[0].output_text, "b");
            let diff = cat
                .diff_branches_with_base(MAIN_BRANCH, branch, T, &base, &[])
                .unwrap();
            assert_eq!(
                diff.deleted_spans,
                vec![trajectdb::storage::branching::span_overlay_key_for(&a)]
            );
        }
    };
    // Fresh catalog first, then the same checks after close and reopen.
    check_scoped(&cat);
    drop(cat);
    let cat = dir.open();
    check_scoped(&cat);
    assert!(cat.resolve_branch_view("legacy", T, &base, &[]).is_err());
    cat.delete_span_in_branch_for_trace("legacy", T, "episode::A", "step-1")
        .unwrap();
    assert_eq!(
        cat.resolve_branch_view("legacy", T, &base, &[])
            .unwrap()
            .spans
            .len(),
        1
    );
    b.output_text = "b-updated".into();
    cat.write_span_to_branch(MAIN_BRANCH, T, b).unwrap();
    let merged = cat
        .merge_branch("delete", MAIN_BRANCH, T, FailOnConflict)
        .unwrap();
    assert_eq!(
        (merged.conflicts_detected, merged.tombstones_merged),
        (0, 1)
    );
    let v = cat.resolve_branch_view(MAIN_BRANCH, T, &base, &[]).unwrap();
    assert_eq!(v.spans.len(), 1);
    assert_eq!(v.spans[0].output_text, "b-updated");
}

#[test]
fn legacy_live_keys_migrate_without_key_collisions() {
    let dir = Temp::new();
    let cat = dir.open();
    fork(&cat, "exp", MAIN_BRANCH);
    let a = span(1, 1, "a");
    let b = span(2, 1, "b");
    cat.write_span_to_branch("exp", T, span(1, 1, "fixed"))
        .unwrap();
    cat.delete_span_in_branch("exp", T, "external").unwrap();
    drop(cat);
    let path = dir.0.join("branches/catalog.json");
    let mut catalog = trajectdb::codec::json::parse(&fs::read_to_string(&path).unwrap()).unwrap();
    let JsonValue::Object(root) = &mut catalog else {
        panic!()
    };
    root.insert("version".into(), JsonValue::Int(1));
    let JsonValue::Array(branches) = root.get_mut("branches").unwrap() else {
        panic!()
    };
    let JsonValue::Object(meta) = &mut branches[0] else {
        panic!()
    };
    meta.remove("span_key_version");
    let bare = a.display_span_id().into_owned();
    meta.insert(
        "overlay_span_ids".into(),
        JsonValue::Array(vec![JsonValue::String(bare.clone())]),
    );
    for map in ["overlay_spans", "span_write_seqs"] {
        let JsonValue::Object(entries) = meta.get_mut(map).unwrap() else {
            panic!()
        };
        let val = entries
            .remove(&trajectdb::storage::branching::span_overlay_key_for(&a))
            .unwrap();
        entries.insert(bare.clone(), val);
    }
    fs::write(path, catalog.to_canonical_string()).unwrap();
    let cat = dir.open();
    let v = cat.resolve_branch_view("exp", T, &[a, b], &[]).unwrap();
    assert_eq!(v.spans[0].output_text, "fixed");
    assert_eq!(v.spans[1].output_text, "b");
    assert_eq!(
        cat.merge_branch("exp", MAIN_BRANCH, T, FailOnConflict)
            .unwrap()
            .spans_merged,
        1
    );
    let key = trajectdb::storage::branching::span_overlay_key;
    assert_ne!(key("a::b", "c"), key("a", "b::c"));
    assert_ne!(key("a%3A", "c"), key("a:", "c"));
}
