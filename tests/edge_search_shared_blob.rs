//!  shared-blob full-text deduplication, deferred rebuild, and binary-field recovery.
use std::{collections::HashSet, time::Instant};
use trajectdb::codec::{base64::hex_decode, lz4};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::edge::{EdgeSpan, TrajectEdgeDb};

fn read_vm_hwm_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

#[test]
fn shared_tool_result() {
    let bytes = {
        let mut source = TrajectEdgeDb::new();
        let _ = source.ingest_span(EdgeSpan {
            span_id: "s0".into(),
            trace_id: "t".into(),
            tool_result: Some(format!("{} sharedword", "x".repeat(400 * 1024))),
            ..Default::default()
        });
        let mut delta = source.build_sync_delta(&HashSet::new(), 0);
        // Clone the span metadata only, referencing the same 400 KiB BLAKE3 blob.
        for i in 1..100_000 {
            let mut span = delta.spans[0].clone();
            span.span_id = format!("s{i}");
            delta.spans.push(span);
        }
        let mut receiver = TrajectEdgeDb::new();
        assert_eq!(
            receiver.apply_sync_delta(&delta).unwrap().spans_inserted,
            100_000
        );
        receiver.to_bytes().unwrap()
    };
    let start_open = Instant::now();
    let restored = TrajectEdgeDb::from_bytes(&bytes).unwrap();
    let open_elapsed = start_open.elapsed();
    let start_search = Instant::now();
    let hits = restored.search_text("sharedword", Some("spans"), 100_000);
    let search_elapsed = start_search.elapsed();
    let hwm_kib = read_vm_hwm_kib().unwrap_or(0);
    eprintln!(
        "TRA-262 100k shared-blob: snapshot={} bytes, open={:?}, first_search={:?}, VmHWM={} KiB",
        bytes.len(),
        open_elapsed,
        search_elapsed,
        hwm_kib
    );
    let ids: HashSet<_> = hits.into_iter().map(|h| h.id).collect();
    assert_eq!(ids.len(), 100_000);
    assert!((0..100_000).all(|i| ids.contains(&format!("s{i}"))));
}

#[test]
fn replacing_vector_without_text_clears_the_index() {
    let mut db = TrajectEdgeDb::new();
    db.upsert_vector("v", "ns", &[1.], Some("erase"), Default::default())
        .unwrap();
    assert_eq!(db.search_text("erase", None, 2).len(), 1);
    db.upsert_vector("v", "ns", &[1.], None, Default::default())
        .unwrap();
    assert!(db.search_text("erase", None, 2).is_empty());
    let db = TrajectEdgeDb::from_bytes(&db.to_bytes().unwrap()).unwrap();
    assert!(db.search_text("erase", None, 2).is_empty());
}

#[test]
fn cold_reload_indexes_wal_updates_then_tracks_edits_and_sync() {
    let dir = std::env::temp_dir().join(format!("text-replay-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("robot.tedge");
    let open = || TrajectEdgeDb::open_persistent_encrypted(&path, [0x25; 32]).unwrap();
    let mut db = open();
    db.remember("m", "u", "retired", None, 1, 0.5).unwrap();
    db.upsert_vector("v", "docs", &[1.0], Some("needle"), Default::default())
        .unwrap();
    db.checkpoint().unwrap();
    db.remember("m", "u", "revised", None, 1, 0.5).unwrap();
    drop(db);

    let mut db = open();
    assert_eq!(db.wal_stats().recovered_frames, 1);
    assert_eq!(db.unreadable_text_blobs(), None);
    let cold = db.clone();
    assert_eq!(db.recall_memory("u", "revised", None, None, 1)[0].id, "m");
    assert!(db.search_text("retired", None, 1).is_empty());
    assert_eq!(db.unreadable_text_blobs(), Some(0));
    assert_eq!(cold.unreadable_text_blobs(), None);
    assert_eq!(cold.search_text("needle", None, 1)[0].id, "v");

    db.upsert_vector("v", "docs", &[1.0], None, Default::default())
        .unwrap();
    assert!(db.search_text("needle", None, 1).is_empty());
    let mut source = TrajectEdgeDb::new();
    source
        .ingest_span(EdgeSpan {
            name: "frompeer".into(),
            span_id: "s".into(),
            trace_id: "t".into(),
            ..Default::default()
        })
        .unwrap();
    db.apply_sync_delta(&source.build_sync_delta(&HashSet::new(), 0))
        .unwrap();
    assert_eq!(db.search_text("frompeer", None, 1)[0].id, "s");
    drop(db);
    let reopened = open();
    assert_eq!(reopened.unreadable_text_blobs(), None);
    assert_eq!(reopened.search_text("frompeer", None, 1)[0].id, "s");
    assert!(reopened.search_text("needle", None, 1).is_empty());
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn legacy_binary_field_keeps_other_text_searchable_and_missing_blob_fails() {
    let mut db = TrajectEdgeDb::new();
    let placeholder_text = "unique_placeholder_tool_result_blob_marker";
    db.ingest_span(EdgeSpan {
        span_id: "s".into(),
        trace_id: "t".into(),
        name: "legacyword".into(),
        tool_result: Some(placeholder_text.into()),
        ..Default::default()
    })
    .unwrap();
    let bin_hash_hex = db.put_blob(&[0xff, 0xfe]).unwrap();
    let bin_hash: [u8; 32] = hex_decode(&bin_hash_hex).unwrap().try_into().unwrap();
    let placeholder_hash_hex = db.build_sync_delta(&HashSet::new(), 0).spans[0]
        .tool_result_blob
        .clone()
        .unwrap();
    let placeholder_hash: [u8; 32] = hex_decode(&placeholder_hash_hex)
        .unwrap()
        .try_into()
        .unwrap();
    db.remember("m", "u", "memoryword", None, 1, 1.0).unwrap();

    let snap = db.to_bytes().unwrap();
    let raw = lz4::decompress(&snap[14..]).unwrap();
    // Replace the span's `tool_result_blob` (last occurrence of `placeholder_hash` in `raw`)
    // with `bin_hash` (an existing binary blob) and then with `[0x51; 32]` (a missing blob).
    let pos = raw
        .windows(32)
        .rposition(|w| w == placeholder_hash)
        .expect("span tool_result_blob hash present");

    let repack = |new_hash: [u8; 32]| -> Vec<u8> {
        let mut patched_raw = raw.clone();
        patched_raw[pos..pos + 32].copy_from_slice(&new_hash);
        let compressed = lz4::compress(&patched_raw);
        let crc = crc32c(&compressed);
        let mut out = Vec::with_capacity(14 + compressed.len());
        out.extend_from_slice(&snap[..6]);
        out.extend_from_slice(&(patched_raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&compressed);
        out
    };

    let restored = TrajectEdgeDb::from_bytes(&repack(bin_hash)).unwrap();
    assert_eq!(restored.unreadable_text_blobs(), None);
    assert_eq!(restored.search_text("legacyword", None, 1)[0].id, "s");
    assert_eq!(restored.unreadable_text_blobs(), Some(1));
    assert_eq!(
        restored.recall_memory("u", "memoryword", None, None, 1)[0].id,
        "m"
    );

    let err = TrajectEdgeDb::from_bytes(&repack([0x51; 32])).unwrap_err();
    assert!(err.to_string().contains("missing blob"));
}
