//! TRA-45 regression test: Edge WAL append errors (e.g. oversize > 32 MiB frame) must
//! propagate as errors without mutating in-memory state (no dangling Merkle prefix node)
//! so subsequent writes and reopens always succeed.
//!
//! Uses `let _ = db.ingest_messages(...)` so this test compiles and runs against both
//! the pre-fix baseline and the fix commit.


use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::fs;
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use trajectdb::edge::{EdgeSpanMeta, TrajectEdgeDb};
use trajectdb::edge_abi::{
    traject_edge_close, traject_edge_exec_json, traject_edge_free_str, traject_edge_last_error,
    traject_edge_open_persistent,
};

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra45_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn tra45_oversize_ingest_messages_leaves_no_dangling_merkle_prefix_and_reopen_succeeds() {
    let dir = unique_dir("native");
    let db_path = dir.join("agent.tedge");

    // 33 MiB user turn exceeds MAX_EDGE_WAL_FRAME_BYTES (32 MiB).
    let huge_user = "A".repeat(33 << 20);
    let turns1 = vec![("user".to_string(), huge_user.clone())];
    let turns2 = vec![
        ("user".to_string(), huge_user),
        ("assistant".to_string(), "ok".to_string()),
    ];
    let normal_turns = vec![
        ("user".to_string(), "hello".to_string()),
        ("assistant".to_string(), "world".to_string()),
    ];

    {
        let mut db = TrajectEdgeDb::open_persistent(&db_path).expect("open_persistent");

        // Positive control: normal ingest succeeds.
        db.ingest_messages(
            "t-ok",
            &normal_turns,
            EdgeSpanMeta {
                span_id: Some("s-ok".into()),
                ..Default::default()
            },
        )
        .expect("positive control ingest_messages must succeed");
        assert_eq!(db.stats().spans, 1, "positive control span must be recorded");

        // Step 2: oversize 33 MiB ingest_messages must fail with NO span or Merkle mutation.
        let err1 = db
            .ingest_messages(
                "t1",
                &turns1,
                EdgeSpanMeta {
                    span_id: Some("s1".into()),
                    ..Default::default()
                },
            )
            .expect_err("oversize ingest_messages must return Err");
        assert!(err1.to_string().contains("WAL frame exceeds max"), "{err1}");
        assert!(
            db.wal_stats()
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("WAL frame exceeds max")),
            "TRA-45: oversize WAL error must be recorded, got: {:?}",
            db.wal_stats().last_error
        );
        assert_eq!(
            db.stats().spans,
            1,
            "TRA-45: rejected oversize ingest_messages must NOT mutate in-memory span count"
        );

        // Step 3: follow-up turn with the same huge user prompt + assistant also exceeds 32 MiB
        // (because no Merkle prefix node was left behind by step 2!) and must ALSO not corrupt WAL.
        let err2 = db
            .ingest_messages(
                "t1",
                &turns2,
                EdgeSpanMeta {
                    span_id: Some("s2".into()),
                    ..Default::default()
                },
            )
            .expect_err("follow-up oversize ingest_messages must return Err");
        assert!(err2.to_string().contains("WAL frame exceeds max"), "{err2}");
        assert_eq!(
            db.stats().spans,
            1,
            "TRA-45: follow-up oversize ingest_messages must also not mutate span count"
        );
        // Drop WITHOUT checkpoint!
    }

    // Step 5: Reopen MUST succeed (before the fix this fails with "WAL references unknown Merkle prefix")!
    let reopened = TrajectEdgeDb::open_persistent(&db_path)
        .expect("TRA-45: open_persistent must succeed after rejected oversize ingest_messages");
    assert_eq!(
        reopened.stats().spans,
        1,
        "TRA-45: reopened DB must contain exactly the acknowledged spans"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra45_c_abi_oversize_ingest_messages_returns_error_and_reopen_succeeds() {
    let dir = unique_dir("cabi");
    let db_path = dir.join("cabi.tedge");
    let path_str = db_path.to_str().unwrap();

    // 33 MiB payload
    let huge_user = "B".repeat(33 << 20);
    let req_ok = CString::new(
        r#"{"op":"ingest_messages","trace_id":"t-ok","span_id":"s-ok","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .unwrap();
    let req1 = CString::new(format!(
        r#"{{"op":"ingest_messages","trace_id":"t1","span_id":"s1","messages":[{{"role":"user","content":"{huge_user}"}}]}}"#
    ))
    .unwrap();
    let req2 = CString::new(format!(
        r#"{{"op":"ingest_messages","trace_id":"t1","span_id":"s2","messages":[{{"role":"user","content":"{huge_user}"}},{{"role":"assistant","content":"ok"}}]}}"#
    ))
    .unwrap();

    unsafe {
        let h = traject_edge_open_persistent(
            path_str.as_ptr() as *const c_char,
            path_str.len(),
            std::ptr::null(),
            0,
            0,
            0,
        );
        assert!(!h.is_null(), "open_persistent C-ABI");

        // Positive control succeeds
        let r_ok = traject_edge_exec_json(h, req_ok.as_ptr(), req_ok.as_bytes().len());
        assert!(!r_ok.is_null(), "positive control ingest_messages must succeed");
        traject_edge_free_str(r_ok);

        // Oversize call MUST return NULL (error) with descriptive error message
        let r1 = traject_edge_exec_json(h, req1.as_ptr(), req1.as_bytes().len());
        assert!(
            r1.is_null(),
            "TRA-45: C-ABI oversize ingest_messages must return NULL (error), not success JSON"
        );
        let err_ptr = traject_edge_last_error();
        assert!(!err_ptr.is_null());
        let err_str = CStr::from_ptr(err_ptr).to_str().unwrap();
        assert!(
            err_str.contains("WAL frame exceeds max"),
            "TRA-45: expected 'WAL frame exceeds max', got: {err_str}"
        );

        let r2 = traject_edge_exec_json(h, req2.as_ptr(), req2.as_bytes().len());
        assert!(
            r2.is_null(),
            "TRA-45: follow-up C-ABI oversize ingest_messages must also return NULL"
        );

        traject_edge_close(h);

        // Reopen MUST succeed!
        let h2 = traject_edge_open_persistent(
            path_str.as_ptr() as *const c_char,
            path_str.len(),
            std::ptr::null(),
            0,
            0,
            0,
        );
        assert!(
            !h2.is_null(),
            "TRA-45: C-ABI reopen must succeed after rejected oversize ingest_messages"
        );
        traject_edge_close(h2);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra45_oversize_ingest_span_never_mutates_merkle_prefix_or_breaks_reopen() {
    let dir = unique_dir("oversize_ingest_span");
    let path = dir.join("state.tedge");
    let mut db = TrajectEdgeDb::open_persistent(&path).expect("open");

    let shared_turn = ("user".to_string(), "shared prefix turn".to_string());
    let oversize_span = trajectdb::edge::EdgeSpan {
        span_id: "sp_oversize".into(),
        trace_id: "tr_oversize".into(),
        messages: Some(vec![
            shared_turn.clone(),
            ("assistant".to_string(), "reply".to_string()),
        ]),
        output_text: Some("X".repeat(33 * 1024 * 1024)),
        ..Default::default()
    };
    assert!(
        db.ingest_span(oversize_span).is_err(),
        "oversize ingest_span must fail on WAL frame limit"
    );
    assert_eq!(db.stats().spans, 0);
    assert_eq!(db.stats().merkle_nodes, 0);

    // Follow-up ingest_messages sharing the user turn must not reference an unlogged prefix.
    let res = db
        .ingest_messages(
            "tr_followup",
            &[shared_turn.clone(), ("assistant".to_string(), "ok".to_string())],
            EdgeSpanMeta::default(),
        )
        .expect("follow-up ingest_messages");
    drop(db);

    let reopened = TrajectEdgeDb::open_persistent(&path).expect("reopen must succeed");
    assert_eq!(reopened.stats().spans, 1);
    assert_eq!(
        reopened
            .reconstruct_conversation(&res.head_hash)
            .expect("reconstruct"),
        vec![shared_turn, ("assistant".to_string(), "ok".to_string())]
    );
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra45_compressible_oversize_put_blob_and_put_frame_rejected_and_reopen_succeeds() {
    let dir = unique_dir("compressible_oversize_blob_frame");
    let path = dir.join("blob_frame.tedge");

    let huge_zeros = vec![0u8; 33 << 20];
    let ok_blob_hash: String;
    let ok_frame_hash: String;
    let followup_blob_hash: String;

    {
        let mut db = TrajectEdgeDb::open_persistent(&path).expect("open_persistent");
        ok_blob_hash = db.put_blob(b"small-blob-ok").expect("put small blob");
        ok_frame_hash = db
            .put_frame(b"small-frame-ok", None, 4, 4, "raw")
            .expect("put small frame");

        // 33 MiB all-zero payload compresses down to ~130 KiB under LZ4, but replay caps
        // uncompressed `raw_len` at 32 MiB (`MAX_EDGE_WAL_FRAME_BYTES`). Both `put_blob` and
        // `put_frame` MUST reject BEFORE compression so reopen is never bricked.
        let blob_err = db
            .put_blob(&huge_zeros)
            .expect_err("33 MiB compressible put_blob must be rejected before LZ4 compression");
        assert!(
            matches!(blob_err, trajectdb::error::DbError::PayloadTooLarge(_)),
            "expected PayloadTooLarge for oversize put_blob, got: {blob_err:?}"
        );
        assert!(
            db.wal_stats()
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("WAL frame exceeds max")),
            "expected wal_last_error to record oversize blob rejection, got: {:?}",
            db.wal_stats().last_error
        );

        let frame_err = db
            .put_frame(&huge_zeros, None, 4096, 2048, "raw")
            .expect_err("33 MiB compressible put_frame must be rejected before LZ4 compression");
        assert!(
            matches!(frame_err, trajectdb::error::DbError::PayloadTooLarge(_)),
            "expected PayloadTooLarge for oversize put_frame, got: {frame_err:?}"
        );

        followup_blob_hash = db
            .put_blob(b"after-oversize-ok")
            .expect("follow-up small put_blob must succeed");
        // Drop without checkpoint so reopen replays the WAL directly.
    }

    let reopened = TrajectEdgeDb::open_persistent(&path)
        .expect("reopen must succeed after rejected 33 MiB compressible put_blob/put_frame");
    assert_eq!(reopened.get_blob(&ok_blob_hash).unwrap(), b"small-blob-ok");
    assert_eq!(
        reopened.get_frame(&ok_frame_hash).unwrap(),
        b"small-frame-ok"
    );
    assert_eq!(
        reopened.get_blob(&followup_blob_hash).unwrap(),
        b"after-oversize-ok"
    );
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra45_stale_persistent_clone_and_wal_length_fence_prevent_overwrite() {
    use std::io::Write;

    let dir = unique_dir("stale_clone_wal_fence");
    let path = dir.join("fence.tedge");
    let wal_path = TrajectEdgeDb::wal_path_for(&path);

    let b1: String;
    let b2: String;
    {
        let mut db = TrajectEdgeDb::open_persistent(&path).expect("open_persistent");
        b1 = db.put_blob(b"acknowledged-one").expect("put b1");

        // Clone of a persistent handle must NEVER overwrite or advance the live on-disk WAL.
        let mut stale_clone = db.clone();
        b2 = db.put_blob(b"acknowledged-two").expect("put b2");
        let wal_bytes_before_clone_write = fs::read(&wal_path).expect("read wal before clone");

        let _ = stale_clone
            .put_blob(b"clone-isolated-write")
            .expect("in-memory clone write");
        let wal_bytes_after_clone_write = fs::read(&wal_path).expect("read wal after clone");
        assert_eq!(
            wal_bytes_before_clone_write, wal_bytes_after_clone_write,
            "stale clone write MUST NOT touch or overwrite the live persistent WAL"
        );
        drop(stale_clone);

        // Simulate external WAL advancement (another writer advancing the WAL past this handle's
        // tracked `wal_bytes_since_checkpoint`): appending MUST fail closed without seeking back
        // and overwriting acknowledged frames!
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .expect("open wal for external advance");
            f.write_all(b"EXTERNAL_ADVANCE").expect("append to wal");
            f.sync_all().expect("sync external advance");
        }
        let wal_after_advance = fs::read(&wal_path).expect("read advanced wal");
        let err_advance = db
            .put_blob(b"must-fail-on-advanced-wal")
            .expect_err("append must reject WAL length mismatch when WAL advanced");
        assert!(
            matches!(err_advance, trajectdb::error::DbError::InvalidArgument(_)),
            "expected InvalidArgument on advanced WAL mismatch, got: {err_advance:?}"
        );
        assert_eq!(
            fs::read(&wal_path).expect("read wal after rejected append"),
            wal_after_advance,
            "rejected append must NOT overwrite acknowledged WAL bytes"
        );

        // Restore valid WAL bytes so reopen verifies b1 & b2 remained completely intact,
        // and verify truncation mismatch is also rejected before restoring.
        fs::write(&wal_path, &wal_bytes_before_clone_write[..wal_bytes_before_clone_write.len().min(5)])
            .expect("simulate external WAL truncation");
        let err_trunc = db
            .put_blob(b"must-fail-on-truncated-wal")
            .expect_err("append must reject WAL length mismatch when WAL truncated");
        assert!(
            matches!(err_trunc, trajectdb::error::DbError::InvalidArgument(_)),
            "expected InvalidArgument on truncated WAL mismatch, got: {err_trunc:?}"
        );

        // Restore original acknowledged WAL bytes before closing so reopen confirms integrity.
        fs::write(&wal_path, &wal_bytes_before_clone_write).expect("restore acknowledged wal");
    }

    let reopened = TrajectEdgeDb::open_persistent(&path).expect("reopen acknowledged wal");
    assert_eq!(reopened.get_blob(&b1).unwrap(), b"acknowledged-one");
    assert_eq!(reopened.get_blob(&b2).unwrap(), b"acknowledged-two");
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra45_compressible_put_blob_over_frame_cap_is_rejected_and_reopen_succeeds() {
    let dir = unique_dir("blob_raw_cap");
    let db_path = dir.join("blob.tedge");

    let ok = {
        let mut db = TrajectEdgeDb::open_persistent(&db_path).expect("open_persistent");

        // 33 MiB raw, far below 32 MiB once LZ4-compressed; replay caps the raw length.
        let big = vec![b'A'; 33 << 20];
        let err = db
            .put_blob(&big)
            .expect_err("TRA-45: put_blob over the replay cap must return Err");
        assert!(
            err.to_string().contains("uncompressed blob size"),
            "TRA-45: expected raw-size cap error, got: {err}"
        );

        // Drop WITHOUT checkpoint!
        db.put_blob(b"after").expect("later put_blob")
    };

    let reopened = TrajectEdgeDb::open_persistent(&db_path)
        .expect("TRA-45: open_persistent must succeed after rejected oversize put_blob");
    assert_eq!(reopened.get_blob(&ok).unwrap(), b"after");

    let _ = fs::remove_dir_all(&dir);
}

fn open_peer(path: &Path, key: Option<[u8; 32]>) -> TrajectEdgeDb {
    let opened = match key {
        Some(k) => TrajectEdgeDb::open_persistent_encrypted(path, k),
        None => TrajectEdgeDb::open_persistent(path),
    };
    opened.expect("TRA-45: persistent open must succeed")
}

fn span_meta(span_id: &str) -> EdgeSpanMeta {
    EdgeSpanMeta {
        span_id: Some(span_id.into()),
        ..Default::default()
    }
}

fn turns(texts: &[(&str, &str)]) -> Vec<(String, String)> {
    texts
        .iter()
        .map(|(role, content)| (role.to_string(), content.to_string()))
        .collect()
}

// A sync page can end after its Merkle nodes, before the spans that reference them.
// A later local turn then logs only a prefix hash naming the synced nodes. Before the
// fix those nodes had no WAL record, so every reopen failed with "WAL references
// unknown Merkle prefix".
#[test]
fn tra45_sync_merkle_nodes_without_spans_survive_reopen_under_a_prefix_only_turn() {
    for key in [None, Some([0x45u8; 32])] {
        let dir = unique_dir(if key.is_some() { "sync_nodes_enc" } else { "sync_nodes" });
        let path = dir.join("peer.tedge");
        let synced = turns(&[("user", "plan the survey flight"), ("assistant", "route uploaded")]);
        let mut extended = synced.clone();
        extended.push(("user".to_string(), "add a second waypoint".to_string()));

        let mut source = TrajectEdgeDb::new();
        source
            .ingest_messages("t-sync", &synced, span_meta("s-src"))
            .expect("source ingest");
        let mut delta = source.build_sync_delta(&HashSet::new(), 0);
        assert!(!delta.has_more);
        assert_eq!(delta.merkle_nodes.len(), 2);
        delta.spans.clear();

        let follow_up = {
            let mut db = open_peer(&path, key);
            let applied = db.apply_sync_delta(&delta).expect("apply nodes-only page");
            assert_eq!(applied.merkle_nodes_inserted, 2);
            assert_eq!(db.stats().spans, 0);
            let res = db
                .ingest_messages("t-local", &extended, span_meta("s-local"))
                .expect("local turn on the synced prefix");
            // Both synced nodes are reused, so this frame records only their prefix hash.
            assert_eq!(res.reused_prefix_turns, 2);
            res
            // Dropped without a checkpoint: reopen must replay the WAL.
        };

        let reopened = open_peer(&path, key);
        assert_eq!(reopened.stats().spans, 1);
        assert_eq!(reopened.stats().merkle_nodes, 3);
        assert_eq!(
            reopened
                .reconstruct_conversation(&follow_up.head_hash)
                .expect("reconstruct after reopen"),
            extended
        );
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }
}

// A blob recipe a sync page added has no WAL record of its own. A later put_blob of the
// same bytes must not log a bare reference to it: replay skips unknown references, so the
// acknowledged blob would be gone after a reopen.
#[test]
fn tra45_put_blob_after_sync_logs_bytes_and_survives_reopen() {
    let dir = unique_dir("sync_blob_ref");
    let path = dir.join("peer.tedge");
    let bytes = b"calibration table shipped by the peer".to_vec();

    let mut source = TrajectEdgeDb::new();
    let hash = source.put_blob(&bytes).expect("source put_blob");
    let delta = source.build_sync_delta(&HashSet::new(), 0);
    assert!(delta.blobs.iter().any(|b| b.hash == hash));

    {
        let mut db = open_peer(&path, None);
        db.apply_sync_delta(&delta).expect("apply blob page");
        assert_eq!(db.put_blob(&bytes).expect("local put_blob"), hash);
        // Dropped without a checkpoint.
    }

    let reopened = open_peer(&path, None);
    assert_eq!(
        reopened.get_blob(&hash).expect("TRA-45: acknowledged put_blob must survive reopen"),
        bytes
    );
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

// The sync apply's WAL append fails because another writer moved the file. The call must
// return Err and leave no node, span or memory behind; otherwise a later prefix-only turn
// names an unlogged node, or a reopen drops rows the handle already served.
#[test]
fn tra45_failed_sync_append_leaves_no_state_and_reopen_holds_only_ok_calls() {
    use std::io::Write;

    let dir = unique_dir("sync_append_fault");
    let path = dir.join("peer.tedge");
    let wal_path = TrajectEdgeDb::wal_path_for(&path);
    let synced = turns(&[("user", "hold position"), ("assistant", "holding")]);

    let mut source = TrajectEdgeDb::new();
    source
        .ingest_messages("t-sync", &synced, span_meta("s-src"))
        .expect("source ingest");
    source
        .remember("m-src", "pilot", "battery swap at 40 percent", None, 1, 0.5)
        .expect("source remember");
    let delta = source.build_sync_delta(&HashSet::new(), 0);
    assert_eq!(delta.spans.len(), 1);
    assert_eq!(delta.memories.len(), 1);

    let acknowledged_blob = {
        let mut db = open_peer(&path, None);
        let blob = db
            .put_blob(b"acknowledged before sync")
            .expect("positive control");
        let before = db.stats();
        let acknowledged = fs::read(&wal_path).expect("read WAL");
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .expect("open WAL for external advance");
            f.write_all(b"EXTERNAL_ADVANCE").expect("advance WAL");
            f.sync_all().expect("sync external advance");
        }
        let err = db
            .apply_sync_delta(&delta)
            .expect_err("TRA-45: sync apply must fail when its WAL append fails");
        assert!(
            matches!(err, trajectdb::error::DbError::InvalidArgument(ref m) if m.contains("WAL length mismatch")),
            "TRA-45: expected the WAL length-mismatch refusal, got: {err:?}"
        );
        // The refused batch wrote nothing, so its rollback must not cut the other writer's bytes.
        assert_eq!(
            fs::read(&wal_path).expect("read WAL after the refused apply"),
            [acknowledged.as_slice(), &b"EXTERNAL_ADVANCE"[..]].concat(),
            "TRA-45: a refused sync apply must leave the advanced WAL byte-identical"
        );
        let after = db.stats();
        assert_eq!(
            (after.spans, after.merkle_nodes, after.memories, after.blobs),
            (before.spans, before.merkle_nodes, before.memories, before.blobs),
            "TRA-45: a failed sync apply must leave no state behind"
        );

        fs::write(&wal_path, acknowledged).expect("restore acknowledged WAL");
        let res = db
            .ingest_messages("t-local", &synced, span_meta("s-local"))
            .expect("local ingest after the WAL is restored");
        assert_eq!(
            res.reused_prefix_turns, 0,
            "TRA-45: no synced Merkle node may survive the failed apply"
        );
        blob
        // Dropped without a checkpoint.
    };

    let reopened = open_peer(&path, None);
    assert_eq!(reopened.stats().spans, 1);
    assert_eq!(reopened.stats().memories, 0);
    assert_eq!(reopened.stats().merkle_nodes, 2);
    assert_eq!(
        reopened.get_blob(&acknowledged_blob).unwrap(),
        b"acknowledged before sync"
    );
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}
