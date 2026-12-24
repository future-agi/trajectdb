use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra263_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_span(tid: TraceId, hex_sid: &str) -> Span {
    Span {
        trace_id: tid,
        span_id: SpanId::from_hex(hex_sid).unwrap(),
        name: format!("span-{hex_sid}"),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        ..Span::default()
    }
}

fn run_checks(db: &TrajectDb, stage: &str, sid_a: &str, sid_b: &str, sid_c: &str) {
    // 1. Query 3: SELECT s.span_id, r.id, r.verdict FROM spans s LEFT JOIN reviews r ...
    let r = db
        .query("SELECT s.span_id, r.id, r.verdict FROM spans s LEFT JOIN reviews r ON r.span_id = s.span_id ORDER BY s.span_id")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![
            vec![
                JsonValue::String(sid_a.into()),
                JsonValue::String("rv-1".into()),
                JsonValue::String("ok".into()),
            ],
            vec![
                JsonValue::String(sid_b.into()),
                JsonValue::Null,
                JsonValue::Null,
            ],
            vec![
                JsonValue::String(sid_c.into()),
                JsonValue::Null,
                JsonValue::Null,
            ],
        ],
        "{stage}: LEFT JOIN projection must NULL-pad unmatched right columns"
    );

    // 2. Query 4: anti-join WHERE r.id IS NULL
    let r = db
        .query("SELECT s.span_id FROM spans s LEFT JOIN reviews r ON r.span_id = s.span_id WHERE r.id IS NULL ORDER BY s.span_id")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![
            vec![JsonValue::String(sid_b.into())],
            vec![JsonValue::String(sid_c.into())],
        ],
        "{stage}: WHERE r.id IS NULL must return unmatched spans B and C"
    );

    // 3. Query 5: COUNT(r.id) grouped by trace_id
    let r = db
        .query("SELECT s.trace_id, COUNT(r.id) FROM spans s LEFT JOIN reviews r ON r.span_id = s.span_id GROUP BY s.trace_id")
        .unwrap();
    assert_eq!(r.rows.len(), 1);
    assert_eq!(
        r.rows[0][1],
        JsonValue::Int(1),
        "{stage}: COUNT(r.id) must count only matched non-NULL reviews"
    );

    // 4. Empty right table: reviews_empty
    let r = db
        .query("SELECT s.span_id FROM spans s LEFT JOIN reviews_empty r ON r.span_id = s.span_id WHERE r.id IS NULL ORDER BY s.span_id")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![
            vec![JsonValue::String(sid_a.into())],
            vec![JsonValue::String(sid_b.into())],
            vec![JsonValue::String(sid_c.into())],
        ],
        "{stage}: LEFT JOIN against empty right table must return all spans for r.id IS NULL"
    );

    // 5. GROUP BY r.id must group unmatched rows under NULL, not left span_id
    let r = db
        .query("SELECT r.id, COUNT(*) FROM spans s LEFT JOIN reviews r ON r.span_id = s.span_id GROUP BY r.id ORDER BY r.id")
        .unwrap();
    assert_eq!(
        r.rows.len(),
        2,
        "{stage}: GROUP BY r.id should produce 2 groups ('rv-1' and NULL), got {:?}",
        r.rows
    );

    // 6. Int64-key custom-table variant (exercises i64-key hash join)
    let r = db
        .query("SELECT c.call_id, c.span_id, r.id FROM calls c LEFT JOIN call_reviews r ON r.call_id = c.call_id ORDER BY c.call_id")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![
            vec![
                JsonValue::Int(1),
                JsonValue::String("s1".into()),
                JsonValue::Int(10),
            ],
            vec![
                JsonValue::Int(2),
                JsonValue::String("s2".into()),
                JsonValue::Null,
            ],
        ],
        "{stage}: i64-key LEFT JOIN must NULL-pad unmatched right columns"
    );

    // 7. RIGHT JOIN mirror check: unmatched right row must have s.id = NULL (not right span_id)
    let r = db
        .query("SELECT r.id, s.id FROM spans s RIGHT JOIN reviews_extra r ON r.span_id = s.span_id ORDER BY r.id")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![
            vec![
                JsonValue::String("rv-1".into()),
                JsonValue::String(sid_a.into()),
            ],
            vec![
                JsonValue::String("rv-orphan".into()),
                JsonValue::Null,
            ],
        ],
        "{stage}: RIGHT JOIN must NULL-pad unmatched left columns"
    );

    // 8. Positive controls
    let r = db
        .query("SELECT s.span_id FROM spans s LEFT JOIN reviews r ON r.span_id = s.span_id WHERE r.verdict IS NULL ORDER BY s.span_id")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![
            vec![JsonValue::String(sid_b.into())],
            vec![JsonValue::String(sid_c.into())],
        ]
    );
    let r = db
        .query("SELECT s.span_id, r.id, r.verdict FROM spans s INNER JOIN reviews r ON r.span_id = s.span_id")
        .unwrap();
    assert_eq!(r.rows.len(), 1);
    assert_eq!(r.rows[0][0], JsonValue::String(sid_a.into()));

    // Unqualified alias `id` -> `span_id` still works on spans
    let r = db
        .query(&format!("SELECT id FROM spans WHERE span_id = '{sid_a}'"))
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::String(sid_a.into())]]);
}

#[test]
fn test_left_and_right_join_null_padding_memtable_and_flushed() {
    let dir = TempDirGuard::new("nullpad");
    let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();

    let tid = TraceId::from_hex("0102030405060708090a0b0c0d0e0f10").unwrap();
    let sid_a = "0102030405060701";
    let sid_b = "0102030405060702";
    let sid_c = "0102030405060703";
    db.ingest_spans(vec![
        make_span(tid, sid_a),
        make_span(tid, sid_b),
        make_span(tid, sid_c),
    ])
    .unwrap();

    db.query("CREATE TABLE reviews (id String, span_id String, verdict String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(&format!(
        "INSERT INTO reviews VALUES ('rv-1', '{sid_a}', 'ok')"
    ))
    .unwrap();

    db.query("CREATE TABLE reviews_empty (id String, span_id String, verdict String) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    db.query("CREATE TABLE reviews_extra (id String, span_id String, verdict String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(&format!(
        "INSERT INTO reviews_extra VALUES ('rv-1', '{sid_a}', 'ok'), ('rv-orphan', 'ffffffffffffffff', 'none')"
    ))
    .unwrap();

    db.query("CREATE TABLE calls (call_id Int64, span_id String) ENGINE = MergeTree ORDER BY call_id")
        .unwrap();
    db.query("INSERT INTO calls VALUES (1, 's1'), (2, 's2')")
        .unwrap();
    db.query("CREATE TABLE call_reviews (id Int64, call_id Int64, verdict String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO call_reviews VALUES (10, 1, 'ok')")
        .unwrap();

    // Run before flush (memtable emitter)
    run_checks(&db, "memtable", sid_a, sid_b, sid_c);

    // Flush and run again (segment emitter)
    db.flush().unwrap();
    run_checks(&db, "flushed", sid_a, sid_b, sid_c);
}
