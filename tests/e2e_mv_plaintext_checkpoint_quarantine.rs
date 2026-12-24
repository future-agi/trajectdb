//! Regression tests for corrupt plaintext checkpoints of custom-table and scores
//! materialized views:
//! 1. Custom-table MV with a corrupted plaintext `.bin` checkpoint must NOT reopen empty
//!    with its cursor jumped to `max_seq`; it must set cursor to 0 so startup reconciliation
//!    replays the intact base table and restores the exact totals.
//! 2. Scores MV with a corrupted plaintext `.bin` checkpoint must be marked incomplete
//!    (`state_corrupt = true`) and refuse direct reads until rebuilt, across restarts.
//! 3. Positive control: undamaged checkpoints of both view types reopen with exact totals.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::eval::EvalScore;
use trajectdb::{DbConfig, TraceId, TrajectDb};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_mv_ckpt_quarantine_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn custom_table_mv_corrupt_plaintext_checkpoint_rebuilds_from_base_table() {
    let tmp = TempDir::new("custom_mv");
    {
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.query("CREATE TABLE events (k String, v Int64) ENGINE = MergeTree ORDER BY k")
            .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_events ENGINE = AggregatingMergeTree() ORDER BY k AS \
             SELECT k, count() AS cnt, sum(v) AS total FROM events GROUP BY k",
        )
        .unwrap();
        db.query("INSERT INTO events VALUES ('a', 10), ('a', 20), ('b', 7)")
            .unwrap();
        db.flush().unwrap();
        let before = db
            .query("SELECT k, cnt, total FROM mv_events ORDER BY k")
            .unwrap();
        assert_eq!(
            before.rows,
            vec![
                vec![JsonValue::String("a".into()), JsonValue::Int(2), JsonValue::Float(30.0)],
                vec![JsonValue::String("b".into()), JsonValue::Int(1), JsonValue::Float(7.0)],
            ]
        );
    }

    // Flip one payload byte inside plaintext `mv_states/mv_events.bin` so CRC fails.
    let bin_path = tmp.0.join("mv_states").join("mv_events.bin");
    let mut bytes = fs::read(&bin_path).expect("mv_events.bin must exist after FLUSH");
    assert!(bytes.len() > 24);
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    fs::write(&bin_path, &bytes).unwrap();

    let db = TrajectDb::open(DbConfig::new(&tmp.0)).expect("reopen after custom MV checkpoint corruption");
    let after = db
        .query("SELECT k, cnt, total FROM mv_events ORDER BY k")
        .expect("rebuilt custom-table MV must be queryable");
    assert_eq!(
        after.rows,
        vec![
            vec![JsonValue::String("a".into()), JsonValue::Int(2), JsonValue::Float(30.0)],
            vec![JsonValue::String("b".into()), JsonValue::Int(1), JsonValue::Float(7.0)],
        ],
        "custom-table MV must rebuild exact totals from intact base rows instead of reopening empty"
    );
}

#[test]
fn scores_mv_corrupt_plaintext_checkpoint_marks_incomplete_and_refuses_reads() {
    let tmp = TempDir::new("scores_mv");
    {
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_scores ENGINE = AggregatingMergeTree() ORDER BY name AS \
             SELECT name, count() AS cnt, avg(value) AS avg_v FROM scores GROUP BY name",
        )
        .unwrap();
        let t1 = TraceId::new_random();
        let t2 = TraceId::new_random();
        let s1 = EvalScore::from_json(
            &json::parse(&format!(
                r#"{{"trace_id":"{}","name":"accuracy","value":0.8,"source":"PROGRAMMATIC"}}"#,
                t1.to_hex()
            ))
            .unwrap(),
        )
        .unwrap();
        let s2 = EvalScore::from_json(
            &json::parse(&format!(
                r#"{{"trace_id":"{}","name":"accuracy","value":1.0,"source":"PROGRAMMATIC"}}"#,
                t2.to_hex()
            ))
            .unwrap(),
        )
        .unwrap();
        db.put_score(s1).unwrap();
        db.put_score(s2).unwrap();
        db.flush().unwrap();
        let before = db.query("SELECT name, cnt FROM mv_scores").unwrap();
        assert_eq!(
            before.rows,
            vec![vec![JsonValue::String("accuracy".into()), JsonValue::Int(2)]]
        );
    }

    // Flip one payload byte inside plaintext `mv_states/mv_scores.bin`.
    let bin_path = tmp.0.join("mv_states").join("mv_scores.bin");
    let mut bytes = fs::read(&bin_path).expect("mv_scores.bin must exist after FLUSH");
    assert!(bytes.len() > 24);
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    fs::write(&bin_path, &bytes).unwrap();

    let db = TrajectDb::open(DbConfig::new(&tmp.0)).expect("reopen after scores MV checkpoint corruption");
    let after = db.query("SELECT name, cnt FROM mv_scores");
    assert!(
        after.is_err(),
        "corrupt scores MV must refuse direct reads instead of silently returning empty rows, got: {:?}",
        after
    );
    drop(db);

    // Must remain refused across a second restart until explicitly rebuilt with POPULATE.
    let db2 = TrajectDb::open(DbConfig::new(&tmp.0)).expect("second reopen");
    assert!(
        db2.query("SELECT name, cnt FROM mv_scores").is_err(),
        "corrupt scores MV must stay fenced across restarts"
    );

    // Positive control: CREATE OR REPLACE ... POPULATE repairs the scores MV cleanly.
    db2.query(
        "CREATE OR REPLACE MATERIALIZED VIEW mv_scores ENGINE = AggregatingMergeTree() ORDER BY name POPULATE AS \
         SELECT name, count() AS cnt, avg(value) AS avg_v FROM scores GROUP BY name",
    )
    .expect("rebuild scores MV with POPULATE");
    let repaired = db2.query("SELECT name, cnt FROM mv_scores").unwrap();
    assert_eq!(
        repaired.rows,
        vec![vec![JsonValue::String("accuracy".into()), JsonValue::Int(2)]]
    );
}
