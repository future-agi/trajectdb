//! Native coverage of the new cursor, byte bounds and manifest contract.
use trajectdb::edge::{EdgeSpan, EdgeSpanMeta, EdgeSyncDelta, EdgeSyncManifest, TrajectEdgeDb};

#[test]
fn unchanged_records_are_omitted_and_edges_are_indexed_after_reload() {
    let mut a = TrajectEdgeDb::new();
    let mut b = TrajectEdgeDb::new();
    for id in ["m1", "m2"] {
        a.remember(id, "u", "room", None, 1, 0.8).unwrap();
    }
    a.add_memory_edge_checked("m1", "near", "m2").unwrap();
    a.ingest_span(EdgeSpan::default()).unwrap();
    let base = a.build_sync_page(&b.sync_manifest(), 0);
    assert_eq!(b.apply_sync_delta(&base).unwrap().edges_inserted, 1);
    let mut b = TrajectEdgeDb::from_bytes(&b.to_bytes().unwrap()).unwrap();
    assert!(!b.add_memory_edge_checked("m1", "near", "m2").unwrap());
    let remote = EdgeSyncManifest::from_json(&b.sync_manifest().to_json()).unwrap();
    let empty = a.build_sync_page(&remote, 0);
    assert!(empty.spans.is_empty() && empty.chunks.is_empty() && empty.blobs.is_empty());
    assert!(empty.memories.is_empty() && empty.memory_edges.is_empty());
    a.invalidate_memory("m2", 2).unwrap();
    a.add_memory_edge_checked("m2", "near", "m1").unwrap();
    let changed = a.build_sync_page(&remote, 0);
    assert_eq!(changed.memories.len(), 1);
    assert_eq!(changed.memories[0].id, "m2");
    assert_eq!(changed.memory_edges.len(), 1);
    assert_eq!(changed.memory_edges[0].from_id, "m2");
    b.apply_sync_delta(&changed).unwrap();
    assert_eq!(
        a.prolly_sync_summary().root_hash,
        b.prolly_sync_summary().root_hash
    );
}

#[test]
fn duplicate_conflicts_fail_before_all_writes() {
    let mut a = TrajectEdgeDb::new();
    a.ingest_messages(
        "t",
        &[("user".into(), "first".into())],
        EdgeSpanMeta::default(),
    )
    .unwrap();
    let mut page = a.build_sync_page(&Default::default(), 0);
    let mut b = TrajectEdgeDb::new();
    page.spans.push(page.spans[0].clone());
    page.spans[1].latency_ms += 1.;
    assert!(
        b.apply_sync_delta(&page)
            .unwrap_err()
            .to_string()
            .contains("span_id conflict")
    );
    assert_eq!(b.stats().spans, 0);
    assert_eq!(b.dedup_stats().unique_chunks, 0);
    assert_eq!(b.stats().merkle_nodes, 0);
}

#[test]
#[ignore = "large edge sync probe"]
fn paged_merkle_and_prolly_dependencies() {
    let mut a = TrajectEdgeDb::new();
    let mut b = TrajectEdgeDb::new();
    for i in 0..15_000 {
        a.ingest_messages(
            "t",
            &[
                ("user".into(), "shared".into()),
                ("assistant".into(), format!("answer {i}")),
            ],
            EdgeSpanMeta {
                span_id: Some(format!("s{i}")),
                timestamp_ms: 1,
                ..Default::default()
            },
        )
        .unwrap();
    }
    let remote = b.sync_manifest();
    let diff = TrajectEdgeDb::prolly_reconcile_diff(&a.prolly_sync_tree(), &b.prolly_sync_tree());
    for prolly in [false, true] {
        b = TrajectEdgeDb::new();
        let mut cursor = 0;
        let mut pages = 0;
        loop {
            let page = if prolly {
                a.build_sync_page_for_keys(&diff.missing_on_remote, cursor)
            } else {
                a.build_sync_page(&remote, cursor)
            };
            let json = page.to_json();
            assert!(json.to_canonical_string().len() < 32 * 1024 * 1024);
            let wire = EdgeSyncDelta::from_json(&json).unwrap();
            let report = b.apply_sync_delta(&wire).unwrap();
            assert_eq!(report.spans_skipped, 0);
            pages += 1;
            if !wire.has_more {
                break;
            }
            let next = wire.next_cursor.unwrap();
            assert!(next > cursor);
            cursor = next;
        }
        assert!(pages > 1);
        assert_eq!(b.stats().spans, 15_000);
        assert_eq!(
            b.prolly_sync_summary().root_hash,
            a.prolly_sync_summary().root_hash
        );
    }
}

#[test]
fn interleaved_local_and_page_duplicates_compare_the_correct_records() {
    let mut a = TrajectEdgeDb::new();
    let mut b = TrajectEdgeDb::new();
    for id in ["first", "second", "third"] {
        a.ingest_span(EdgeSpan {
            span_id: id.into(),
            trace_id: "trace".into(),
            name: id.into(),
            timestamp_ms: 1,
            ..Default::default()
        })
        .unwrap();
    }
    let mut page = a.build_sync_page(&Default::default(), 0);
    let mut seed = page.clone();
    seed.spans.truncate(1);
    b.apply_sync_delta(&seed).unwrap();
    // Repeat records both before and after a skipped known row so validated-slot
    // indexing differs from raw delta index.
    page.spans.swap(0, 1);
    page.spans.push(page.spans[0].clone());
    page.spans.push(page.spans[2].clone());
    let mut conflict = page.clone();
    conflict.spans[4].cost_usd = 3.0;
    let before = b.to_bytes().unwrap();
    assert!(
        b.apply_sync_delta(&conflict)
            .unwrap_err()
            .to_string()
            .contains("span_id conflict: third")
    );
    assert_eq!(b.to_bytes().unwrap(), before);
    let result = b.apply_sync_delta(&page).unwrap();
    assert_eq!((result.spans_inserted, result.spans_skipped), (2, 3));
    assert!(a.build_sync_page(&b.sync_manifest(), 0).spans.is_empty());
}

#[test]
fn repeated_sender_ids_emit_the_first_span_once_across_retries() {
    let mut source = TrajectEdgeDb::new();
    for (ts, name) in [(1, "first"), (2, "second")] {
        source.ingest_span(EdgeSpan {
            span_id: "repeated".into(),
            trace_id: "trace".into(),
            timestamp_ms: ts,
            name: name.into(),
            ..Default::default()
        }).unwrap();
    }
    source.remember("tail", "u", "later", None, 1, 0.5).unwrap();
    let source = TrajectEdgeDb::from_bytes(&source.to_bytes().unwrap()).unwrap();
    let mut peer = TrajectEdgeDb::new();
    let page = source.build_sync_page(&peer.sync_manifest(), 0);
    assert_eq!(page.spans.len(), 1);
    assert_eq!(page.spans[0].name, "first");
    assert_eq!(peer.apply_sync_delta(&page).unwrap().spans_inserted, 1);
    assert_eq!(peer.stats().memories, 1);
    assert!(source.build_sync_page(&peer.sync_manifest(), 0).spans.is_empty());
    assert!(peer.build_sync_page(&source.sync_manifest(), 0).spans.is_empty());
    let legacy = source.build_sync_delta(&Default::default(), 2);
    assert_eq!(legacy.spans.len(), 1);
    assert_eq!(peer.apply_sync_delta(&legacy).unwrap().spans_skipped, 1);
    let keys = source.build_sync_delta_for_keys(&["span:repeated".into()]);
    assert_eq!(keys.spans.len(), 1);
    assert_eq!(keys.spans[0].name, "first");
}

fn send_legacy_pages(span_count: usize, memory_count: usize) {
    let mut source = TrajectEdgeDb::new();
    for i in 0..span_count {
        source.ingest_span(EdgeSpan {
            span_id: format!("s{i}"),
            trace_id: "t".into(),
            timestamp_ms: 1,
            ..Default::default()
        }).unwrap();
    }
    for i in 0..memory_count {
        source.remember(&format!("m{i}"), "u", "known content", None, 1, 0.8).unwrap();
    }
    let mut peer = TrajectEdgeDb::new();
    peer.put_blob(b"known content").unwrap();
    let chunks = peer.sync_manifest().chunk_hashes.into_iter().collect();
    let mut page = source.build_sync_delta(&chunks, 9_999);
    let mut cursor = 0;
    let mut pages = 0;
    loop {
        let report = peer.apply_sync_delta(&page).unwrap();
        assert_eq!(report.spans_skipped, 0);
        pages += 1;
        if !page.has_more {
            break;
        }
        let next = page.next_cursor.unwrap();
        assert!(next > cursor);
        cursor = next;
        page = source.build_sync_delta_page(&chunks, cursor);
    }
    assert!(pages > 1);
    assert_eq!(peer.stats().spans, span_count);
    assert_eq!(peer.stats().memories, memory_count);
}

#[test]
fn legacy_continuation_delivers_spans_and_trailing_memories() {
    send_legacy_pages(14_000, 2);
}

#[test]
#[ignore = "100,001 records per collection"]
fn legacy_continuation_covers_full_offline_backlog() {
    send_legacy_pages(100_001, 0);
    send_legacy_pages(0, 100_001);
}
