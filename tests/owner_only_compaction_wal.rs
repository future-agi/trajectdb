//! Owner-only compaction deltas must be durable across WAL replay.

use std::fs;
use trajectdb::edge::TrajectEdgeDb;

#[test]
fn owner_only_compaction_delta_survives_wal_reopen() {
    let path = std::env::temp_dir().join(format!(
        "trajectdb_owner_delta_{}_{}.tedge",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let wal_path = TrajectEdgeDb::wal_path_for(&path);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&wal_path);

    let mut from = TrajectEdgeDb::new();
    from.record_compaction_turn("trace-a", "tenant-a", None, "user", "shared", None)
        .unwrap();
    let other = from
        .record_compaction_turn("trace-b", "tenant-b", None, "user", "other", None)
        .unwrap();

    let root_after_initial;
    {
        let mut to = TrajectEdgeDb::open_persistent(&path).unwrap();
        to.apply_compaction_sync_delta(&from.export_compaction_sync_delta().unwrap())
            .unwrap();
        to.checkpoint().unwrap();
        root_after_initial = to.compaction_prolly_root_hash();
    }

    // Reuse the existing content under the already-known trace-b owner. This
    // changes only the cowner entry, so merge_pending returns zero.
    from.record_compaction_turn("trace-b", "tenant-b", None, "user", "shared", None)
        .unwrap();
    // Keep the trace head unchanged so the delta contains only the new cowner entry.
    from.record_compaction_head("trace-b", "tenant-b", other).unwrap();
    let delta = from.export_compaction_sync_delta().unwrap();
    let root_after_owner;
    let wal_len;
    {
        let mut to = TrajectEdgeDb::open_persistent(&path).unwrap();
        assert_eq!(to.compaction_prolly_root_hash(), root_after_initial);
        let merged = to.apply_compaction_sync_delta(&delta).unwrap();
        assert_eq!(merged, 0, "owner-only delta has no new turn, edge, or head");
        root_after_owner = to.compaction_prolly_root_hash();
        assert_ne!(root_after_owner, root_after_initial);
        wal_len = fs::metadata(&wal_path).unwrap().len();
        assert!(wal_len > 0);
    }

    let reopened = TrajectEdgeDb::open_persistent(&path).unwrap();
    assert_eq!(reopened.compaction_prolly_root_hash(), root_after_owner);
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), wal_len);
    drop(reopened);
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(wal_path);
}
