//! Peer sync: compaction roots and keyed Prolly deltas.

use trajectdb::edge::{EdgeSpanMeta, EdgeSyncDelta, TrajectEdgeDb};
use trajectdb::edge_abi::{traject_edge_close, traject_edge_open_bytes};

use crate::edge_exec::exec;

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

const TURNS: usize = 1_000;

/// Two stores with one span over `TURNS` turns, where `a` then adds a span with one more turn.
fn conversation_and_one_new_turn() -> (TrajectEdgeDb, TrajectEdgeDb) {
    let turns: Vec<(String, String)> =
        (0..=TURNS).map(|i| ("user".to_string(), format!("turn {i}"))).collect();
    let span = |id: &str| EdgeSpanMeta { span_id: Some(id.into()), ..Default::default() };
    let mut a = TrajectEdgeDb::new();
    a.ingest_messages("t", &turns[..TURNS], span("s1")).unwrap();
    let b = a.clone();
    a.ingest_messages("t", &turns, span("s2")).unwrap();
    (a, b)
}

#[test]
fn keyed_delta_for_one_new_turn_sends_one_node() {
    let (a, mut b) = conversation_and_one_new_turn();
    let diff = TrajectEdgeDb::prolly_reconcile_diff(&a.prolly_sync_tree(), &b.prolly_sync_tree());
    assert_eq!(diff.missing_on_remote.len(), 3);
    let delta = a.build_sync_delta_for_keys(&diff.missing_on_remote);
    assert!(!delta.has_more);
    assert_eq!(delta.merkle_nodes.len(), 1);
    assert_eq!((delta.spans.len(), delta.chunks.len()), (1, 1));
    b.apply_sync_delta(&delta).unwrap();
    assert_eq!(b.stats().spans, 2);
    assert_eq!(a.prolly_sync_summary().root_hash, b.prolly_sync_summary().root_hash);

    // A complete list still fills an empty peer in one pass.
    let mut empty = TrajectEdgeDb::new();
    let all = TrajectEdgeDb::prolly_reconcile_diff(&a.prolly_sync_tree(), &empty.prolly_sync_tree());
    let mut cursor = 0;
    loop {
        let page = a.build_sync_page_for_keys(&all.missing_on_remote, cursor);
        empty.apply_sync_delta(&page).unwrap();
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor.unwrap();
    }
    assert_eq!(a.prolly_sync_summary().root_hash, empty.prolly_sync_summary().root_hash);
}

#[test]
fn keyed_delta_include_ancestors_returns_the_full_chain() {
    let (a, mut b) = conversation_and_one_new_turn();
    let bytes = a.to_bytes().unwrap();
    // SAFETY: `bytes` is readable for its length.
    let h = unsafe { traject_edge_open_bytes(bytes.as_ptr(), bytes.len()) };
    assert!(!h.is_null());
    let page = |flag: &str| {
        let req = format!(r#"{{"op":"build_sync_delta_for_keys","keys":["span:s2"]{flag}}}"#);
        EdgeSyncDelta::from_json(&exec(h, &req).unwrap()).unwrap()
    };
    assert_eq!(page(r#","include_ancestors":true"#).merkle_nodes.len(), TURNS + 1);
    let partial = page("");
    assert!(partial.merkle_nodes.is_empty());
    let err = b.apply_sync_delta(&partial).unwrap_err().to_string();
    assert!(err.contains("sync span references missing Merkle head"), "{err}");
    assert_eq!(b.stats().spans, 1);
    // SAFETY: `h` is live and closed once.
    unsafe { traject_edge_close(h) };
}
