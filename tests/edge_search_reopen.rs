//!  full-text search parity across checkpoint, reopen, and encryption.
use trajectdb::edge::{EdgeSpanMeta, TrajectEdgeDb};

const QUERIES: [&str; 20] = [
    "alphahead",
    "zulutail",
    "charging dock",
    "maintenance",
    "4B",
    "manual",
    "room",
    "dock",
    "charging",
    "dock maintenance",
    "assistant",
    "llm",
    "chat",
    "llm.chat",
    "message",
    "manual dock",
    "zebraquartz",
    "zebramem",
    "neverpresent",
    "turn",
];

fn hits(db: &TrajectEdgeDb) -> Vec<(Vec<String>, Vec<String>)> {
    QUERIES
        .iter()
        .map(|q| {
            (
                db.search_text(q, None, 10)
                    .into_iter()
                    .map(|s| s.id)
                    .collect(),
                db.recall_memory("u", q, None, None, 10)
                    .into_iter()
                    .map(|s| s.id)
                    .collect(),
            )
        })
        .collect()
}

fn probe(count: usize, encrypted: bool) {
    let path = std::env::temp_dir().join(format!(
        "search-{count}-{encrypted}-{}.tedge",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("tedge.wal"));
    let key = encrypted.then_some([0x57; 32]);
    let open = || match key {
        Some(k) => TrajectEdgeDb::open_persistent_encrypted(&path, k).unwrap(),
        None => TrajectEdgeDb::open_persistent(&path).unwrap(),
    };
    let mut db = open();
    db.set_wal_checkpoint_threshold(0);
    let body = "x".repeat(2048);
    for i in 1..=count {
        let token = if i == 1 {
            "alphahead"
        } else if i == count {
            "zulutail"
        } else {
            "message"
        };
        let _ = db.ingest_messages(
            &format!("t{i:05}"),
            &[
                ("user".into(), format!("turn {i}")),
                ("assistant".into(), format!("{body} {token} {i}")),
            ],
            EdgeSpanMeta {
                span_id: Some(format!("s{i}")),
                timestamp_ms: i as u64,
                ..Default::default()
            },
        );
    }
    assert_eq!(db.stats().spans, count);
    db.remember("m1", "u", "charging dock is in room 4B", None, 1, 0.8)
        .unwrap();
    db.upsert_vector(
        "v1",
        "docs",
        &[1., 0., 0., 0.],
        Some("dock maintenance manual"),
        Default::default(),
    )
    .unwrap();
    if count == 0 {
        db.upsert_vector(
            "big",
            "docs",
            &[1., 0., 0., 0.],
            Some(&format!("{} zebraquartz", "x".repeat(600 * 1024))),
            Default::default(),
        )
        .unwrap();
        db.remember(
            "m2",
            "u",
            &format!("{} zebramem", "x".repeat(200 * 1024)),
            None,
            1,
            0.8,
        )
        .unwrap();
    }
    db.checkpoint().unwrap();
    let before = hits(&db);
    assert_eq!(before[2].1, ["m1"]);
    assert_eq!(before[3].0, ["v1"]);
    if count == 0 {
        assert_eq!(before[16].0, ["big"]);
        assert_eq!(before[17].1, ["m2"]);
    } else {
        assert_eq!(before[0].0, ["s1"]);
        assert_eq!(before[1].0, [format!("s{count}")]);
    }
    let bytes = db.to_bytes().unwrap();
    drop(db);
    let reopened = open();
    let after = hits(&reopened);
    drop(reopened);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("tedge.wal"));
    let restored = TrajectEdgeDb::from_snapshot_bytes_with_key(&bytes, key).unwrap();
    let from_bytes = hits(&restored);
    assert_eq!(before, after);
    assert_eq!(before, from_bytes);
}

#[test]
fn small_control() {
    probe(3, false);
}

#[test]
fn oversized_text() {
    probe(0, false);
}

#[test]
fn oversized_encrypted() {
    probe(0, true);
}

#[test]
fn many_spans() {
    probe(20_000, false);
}

#[test]
fn many_encrypted() {
    probe(20_000, true);
}
