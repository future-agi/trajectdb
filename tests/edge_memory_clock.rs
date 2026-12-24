//!  memory sync LWW write-clock and convergence checks.
use trajectdb::edge::{EdgeSyncDelta, TrajectEdgeDb};

const VALID: u64 = 1_700_000_000_000;

fn write(db: &mut TrajectEdgeDb, text: &str, valid_from_ms: u64) {
    db.remember("dock", "r1", text, None, valid_from_ms, 0.7)
        .unwrap();
}

fn delta(db: &TrajectEdgeDb) -> EdgeSyncDelta {
    let d = db.build_sync_delta(&Default::default(), 0);
    EdgeSyncDelta::from_json(&d.to_json()).unwrap()
}

fn content(db: &TrajectEdgeDb) -> String {
    db.recall_memory("r1", "", None, None, 1)[0].content.clone()
}

#[test]
fn same_validity_and_backdated_corrections_reach_peers() {
    for valid in [VALID, VALID - 10_000_000] {
        let (mut a, mut b) = (TrajectEdgeDb::new(), TrajectEdgeDb::new());
        write(&mut a, "room 4B", VALID);
        let old = delta(&a);
        assert_eq!(b.apply_sync_delta(&old).unwrap().memories_inserted, 1);
        write(&mut a, "room 2A", valid);
        assert_eq!(b.apply_sync_delta(&delta(&a)).unwrap().memories_updated, 1);
        assert_eq!(a.apply_sync_delta(&delta(&b)).unwrap().memories_updated, 0);
        assert_eq!(b.apply_sync_delta(&old).unwrap().memories_updated, 0);
        for db in [&a, &b] {
            assert_eq!(content(db), "room 2A");
            assert_eq!(delta(db).memories[0].valid_from_ms, valid);
            assert!(
                db.recall_memory("r1", "", None, Some(valid - 1), 1)
                    .is_empty()
            );
        }
        let diff =
            TrajectEdgeDb::prolly_reconcile_diff(&a.prolly_sync_tree(), &b.prolly_sync_tree());
        assert!(diff.missing_on_local.is_empty() && diff.missing_on_remote.is_empty());
    }
}

#[test]
fn snapshot_and_prolly_merge_advance_the_write_clock() {
    let mut a = TrajectEdgeDb::new();
    write(&mut a, "room 4B", VALID);
    let mut b = TrajectEdgeDb::new();
    let missing =
        TrajectEdgeDb::prolly_reconcile_diff(&a.prolly_sync_tree(), &b.prolly_sync_tree());
    let mut incoming = a.build_sync_delta_for_keys(&missing.missing_on_remote);
    let future = 4_000_000_000_000;
    incoming.memories[0].ingested_at_ms = future;
    b.apply_sync_delta(&incoming).unwrap();
    let mut b = TrajectEdgeDb::from_bytes(&b.to_bytes().unwrap()).unwrap();
    write(&mut b, "room 2A", 0);
    let correction = delta(&b);
    assert!(correction.memories[0].ingested_at_ms > future);
    assert_eq!(correction.memories[0].valid_from_ms, 0);
    assert_eq!(
        a.apply_sync_delta(&correction).unwrap().memories_updated,
        1
    );
    assert_eq!(content(&a), "room 2A");
}

#[test]
fn concurrent_equal_versions_converge_in_both_orders() {
    let mut a = TrajectEdgeDb::new();
    let mut b = TrajectEdgeDb::new();
    write(&mut a, "room A", VALID);
    write(&mut b, "room B", VALID);
    let mut da = delta(&a);
    let mut db = delta(&b);
    da.memories[0].ingested_at_ms = VALID;
    db.memories[0].ingested_at_ms = VALID;
    let mut x = TrajectEdgeDb::new();
    let mut y = TrajectEdgeDb::new();
    x.apply_sync_delta(&da).unwrap();
    x.apply_sync_delta(&db).unwrap();
    y.apply_sync_delta(&db).unwrap();
    y.apply_sync_delta(&da).unwrap();
    assert_eq!(content(&x), content(&y));
    assert_eq!(
        x.prolly_sync_summary().root_hash,
        y.prolly_sync_summary().root_hash
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn wal_replay_and_positive_controls_preserve_write_order() {
    let path = std::env::temp_dir().join(format!("edge-clock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    let mut b = TrajectEdgeDb::new();
    let file = path.join("robot.tedge");
    let mut a = TrajectEdgeDb::open_persistent(&file).unwrap();
    write(&mut a, "future", 4_000_000_000_000);
    let old = delta(&a);
    write(&mut a, "now", VALID);
    let corrected = delta(&a);
    assert_eq!(b.apply_sync_delta(&corrected).unwrap().memories_inserted, 1);
    drop(a);
    let mut a = TrajectEdgeDb::open_persistent(&file).unwrap();
    assert_eq!(content(&a), "now");
    assert_eq!(
        delta(&a).memories[0].ingested_at_ms,
        corrected.memories[0].ingested_at_ms
    );
    assert_eq!(b.apply_sync_delta(&delta(&a)).unwrap().memories_updated, 0);
    assert_ne!(
        old.memories[0].ingested_at_ms,
        old.memories[0].valid_from_ms
    );
    assert!(corrected.memories[0].ingested_at_ms > old.memories[0].ingested_at_ms);

    // Positive control: SQ8-quantized embedding round-trip must not falsely trigger LWW update.
    a.remember(
        "emb-mem",
        "r2",
        "pose calibration",
        Some(vec![0.039, 0.313, 0.779]),
        VALID,
        0.8,
    )
    .unwrap();
    assert_eq!(b.apply_sync_delta(&delta(&a)).unwrap().memories_inserted, 1);
    assert_eq!(a.apply_sync_delta(&delta(&b)).unwrap().memories_updated, 0);

    // Positive control: invalidate_memory tie-break still propagates.
    assert!(a.invalidate_memory("dock", VALID + 5_000).unwrap());
    assert_eq!(b.apply_sync_delta(&delta(&a)).unwrap().memories_updated, 1);
    assert!(
        b.recall_memory("r1", "", None, Some(VALID + 6_000), 1)
            .is_empty()
    );

    drop(a);
    std::fs::remove_dir_all(path).unwrap();
}
