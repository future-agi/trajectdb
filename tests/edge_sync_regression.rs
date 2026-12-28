//! Peer sync: compaction roots and keyed Prolly deltas.

use trajectdb::edge::TrajectEdgeDb;

fn compaction_root(db: &TrajectEdgeDb) -> [u8; 32] {
    db.compaction_prolly_summary().root_hash
}

/// Apply everything `from` has. Returns the number of new items.
fn sync_compaction(from: &TrajectEdgeDb, to: &mut TrajectEdgeDb) -> usize {
    let applied = to
        .apply_compaction_sync_delta(&from.export_compaction_sync_delta().unwrap())
        .unwrap();
    assert_eq!(compaction_root(from), compaction_root(to), "equal after a one-way sync");
    let again = to
        .apply_compaction_sync_delta(&from.export_compaction_sync_delta().unwrap())
        .unwrap();
    assert_eq!(again, 0, "a second apply changes nothing");
    applied
}

fn rehydrated_turns(db: &TrajectEdgeDb, trace_id: &str) -> usize {
    let json = db.rehydrate_compaction_json(trace_id, "exact_llm").unwrap();
    let val = trajectdb::codec::json::parse(&json).unwrap();
    val.get("turns").and_then(|v| v.as_array()).unwrap().len()
}

#[test]
fn compaction_root_changes_with_trace_head() {
    let (mut a, mut b) = (TrajectEdgeDb::new(), TrajectEdgeDb::new());
    let t0 = a.record_compaction_turn("T", "X", None, "user", "one", None).unwrap();
    a.record_compaction_turn("T", "X", Some(t0), "assistant", "two", None).unwrap();
    sync_compaction(&a, &mut b);
    a.record_compaction_head("T", "X", t0).unwrap();
    assert_ne!(compaction_root(&a), compaction_root(&b));
    assert_eq!(sync_compaction(&a, &mut b), 1);
    assert_eq!(rehydrated_turns(&b, "T"), 1);
}

#[test]
fn compaction_root_changes_with_new_trace_on_a_stored_turn() {
    let (mut a, mut b) = (TrajectEdgeDb::new(), TrajectEdgeDb::new());
    let t0 = a.record_compaction_turn("T", "X", None, "user", "one", None).unwrap();
    sync_compaction(&a, &mut b);
    for (trace, tenant) in [("T2", "X"), ("T3", "Y")] {
        let hash = a.record_compaction_turn(trace, tenant, None, "user", "one", None).unwrap();
        assert_eq!(hash, t0);
        assert_ne!(compaction_root(&a), compaction_root(&b), "{trace}");
        sync_compaction(&a, &mut b);
    }
    assert_eq!(rehydrated_turns(&b, "T2"), 1);
}

#[test]
fn compaction_root_changes_with_a_new_turn_owner_only() {
    let (mut a, mut b) = (TrajectEdgeDb::new(), TrajectEdgeDb::new());
    let t0 = a.record_compaction_turn("T", "X", None, "user", "one", None).unwrap();
    let y1 = a.record_compaction_turn("T3", "Y", None, "user", "three", None).unwrap();
    sync_compaction(&a, &mut b);
    assert_eq!(a.record_compaction_turn("T3", "Y", None, "user", "one", None).unwrap(), t0);
    a.record_compaction_head("T3", "Y", y1).unwrap();
    assert_ne!(compaction_root(&a), compaction_root(&b));
    assert_eq!(sync_compaction(&a, &mut b), 0);
}

#[test]
fn compaction_root_does_not_depend_on_history() {
    let (mut a, mut b) = (TrajectEdgeDb::new(), TrajectEdgeDb::new());
    // Both traces own the turn "one", so its owner list is built in opposite orders.
    let traces = [("T1", "X"), ("T2", "Y")];
    for (db, order) in [(&mut a, [traces[0], traces[1]]), (&mut b, [traces[1], traces[0]])] {
        for (trace, tenant) in order {
            db.record_compaction_turn(trace, tenant, None, "user", "one", None).unwrap();
            db.record_compaction_turn(trace, tenant, None, "user", trace, None).unwrap();
        }
    }
    assert_eq!(compaction_root(&a), compaction_root(&b));
}
