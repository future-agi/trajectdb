//! Regressions, usable against an earlier revision without new page helpers.
use trajectdb::edge::{EdgeSpan, EdgeSpanMeta, TrajectEdgeDb};

fn send(from: &TrajectEdgeDb, to: &mut TrajectEdgeDb) -> usize {
    let manifest = to.sync_manifest();
    let page = from.build_sync_delta(
        &manifest.chunk_hashes.into_iter().collect(),
        to.stats().spans,
    );
    to.apply_sync_delta(&page).unwrap().spans_inserted
}

#[test]
fn unrelated_receiver_rows_are_not_a_cursor() {
    for shared in [false, true] {
        let (mut hub, mut a) = (TrajectEdgeDb::new(), TrajectEdgeDb::new());
        for i in 1..=3 {
            let _ = hub.ingest_messages(
                "c",
                &[("user".into(), format!("robot C {i}"))],
                EdgeSpanMeta {
                    span_id: Some(format!("c{i}")),
                    ..Default::default()
                },
            );
        }
        let mut conversation = vec![];
        for i in 1..=4 {
            if !shared {
                conversation.clear();
            }
            conversation.push(("user".into(), format!("robot A {i}")));
            let _ = a.ingest_messages(
                "a",
                &conversation,
                EdgeSpanMeta {
                    span_id: Some(format!("a{i}")),
                    ..Default::default()
                },
            );
            if i == 1 {
                assert_eq!(send(&a, &mut hub), 1);
            }
        }
        assert_eq!(send(&a, &mut hub), 3);
        assert_eq!(
            hub.sync_manifest().span_ids,
            ["c1", "c2", "c3", "a1", "a2", "a3", "a4"]
        );
        assert_eq!(send(&a, &mut hub), 0);
    }
}

#[test]
fn offline_ids_and_prolly() {
    let (mut a, mut b) = (TrajectEdgeDb::new(), TrajectEdgeDb::new());
    for (db, text) in [(&mut a, "gripper"), (&mut b, "lidar")] {
        let _ = db.ingest_messages("", &[("user".into(), text.into())], EdgeSpanMeta::default());
        assert_eq!(db.stats().spans, 1);
    }
    let da = a.build_sync_delta(&Default::default(), 0);
    let db = b.build_sync_delta(&Default::default(), 0);
    assert_ne!(da.spans[0].span_id, db.spans[0].span_id);
    assert_ne!(da.spans[0].trace_id, db.spans[0].trace_id);
    let diff = TrajectEdgeDb::prolly_reconcile_diff(&a.prolly_sync_tree(), &b.prolly_sync_tree());
    let ab = a.build_sync_delta_for_keys(&diff.missing_on_remote);
    let ba = b.build_sync_delta_for_keys(&diff.missing_on_local);
    assert_eq!(b.apply_sync_delta(&ab).unwrap().spans_inserted, 1);
    assert_eq!(a.apply_sync_delta(&ba).unwrap().spans_inserted, 1);
    for db in [&a, &b] {
        assert_eq!(db.stats().spans, 2);
        for word in ["gripper", "lidar"] {
            assert_eq!(db.search_text(word, None, 2).len(), 1);
        }
    }
    assert_eq!(
        a.prolly_sync_summary().root_hash,
        b.prolly_sync_summary().root_hash
    );
}

#[test]
fn identical_replay_skips_and_distinct_reuse_conflicts() {
    let (mut a, mut b) = (TrajectEdgeDb::new(), TrajectEdgeDb::new());
    let _ = a.ingest_span(EdgeSpan {
        span_id: "fixed".into(),
        trace_id: "t".into(),
        ..Default::default()
    });
    let mut delta = a.build_sync_delta(&Default::default(), 0);
    assert_eq!(b.apply_sync_delta(&delta).unwrap().spans_inserted, 1);
    assert_eq!(b.apply_sync_delta(&delta).unwrap().spans_skipped, 1);
    delta.spans[0].trace_id = "different".into();
    assert!(b.apply_sync_delta(&delta).is_err());
    assert_eq!(b.stats().spans, 1);
}

#[test]
#[ignore = "100,001 records per collection"]
fn first_page_is_accepted() {
    for spans in [false, true] {
        let (mut a, mut b) = (TrajectEdgeDb::new(), TrajectEdgeDb::new());
        for i in 0..100_001 {
            if spans {
                let _ = a.ingest_span(EdgeSpan {
                    span_id: format!("s{i}"),
                    trace_id: "t".into(),
                    ..Default::default()
                });
            } else {
                a.remember(&format!("m{i}"), "fleet", "ok", None, 1, 0.7)
                    .unwrap();
            }
        }
        let d = a.build_sync_delta(&Default::default(), 0);
        b.apply_sync_delta(&d).unwrap();
        assert!(b.stats().spans + b.stats().memories > 0);
    }
}
