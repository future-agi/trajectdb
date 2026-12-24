//! Regression tests for TRA-338:
//! In `--stateless-s3` mode, `WHERE MATCHES '<terms>'` must evaluate against the live S3 span
//! corpus (supporting tokens, `-term` negation, `key=val` JSON path predicates, fresh reader
//! pods, and LWW tombstones) instead of returning 0 from the empty local index.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra338_{label}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u32, output: &str, err_code: Option<i64>) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&0x7A33_8001u32.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A33_8002u32.to_le_bytes());
    let mut attrs = BTreeMap::new();
    if let Some(c) = err_code {
        attrs.insert("error.code".into(), JsonValue::Int(c));
    }
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: format!("s_{idx}"),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + (idx as u64) * 1_000,
        end_ns: 1_750_000_000_000_000_500 + (idx as u64) * 1_000,
        output_text: output.to_string(),
        attributes: attrs,
        ..Span::default()
    }
}

#[test]
fn test_tra338_stateless_s3_matches_tokens_negation_reader_pod_and_lww_tombstone() {
    let tmp = TempDir::new("s3");
    let bucket_dir = tmp.0.join("bucket");
    fs::create_dir_all(&bucket_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&bucket_dir).unwrap());

    let s3_cfg = StatelessS3Config {
        prefix: "tra338-test".into(),
        durability: StatelessDurability::Sync,
        local_cache_dir: tmp.0.join("writer_cache"),
        manifest_poll_ttl_ms: 0,
        ..Default::default()
    };

    let writer = TrajectDb::open_stateless_s3(Arc::clone(&store), s3_cfg.clone(), None).unwrap();

    let mut batch = Vec::with_capacity(10);
    for i in 1..=5u32 {
        batch.push(make_span(i, "upstream timeout", Some(504)));
    }
    for i in 6..=10u32 {
        batch.push(make_span(i, "db timeout", Some(429)));
    }
    let victim_tid = batch[5].trace_id;
    let victim_sid = batch[5].span_id;
    writer.ingest_spans(batch.clone()).unwrap();

    // 1. Writer: MATCHES 'timeout' -> 10, MATCHES 'timeout -upstream' -> 5, JSON path -> 5
    assert_eq!(
        writer
            .query("SELECT count() FROM spans WHERE MATCHES 'timeout'")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(10)]],
        "stateless writer MATCHES 'timeout' must return 10"
    );
    assert_eq!(
        writer
            .query("SELECT count() FROM spans WHERE MATCHES 'timeout -upstream'")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(5)]],
        "stateless writer MATCHES 'timeout -upstream' must return 5"
    );
    assert_eq!(
        writer
            .query("SELECT count() FROM spans WHERE MATCHES 'error.code=429'")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(5)]],
        "stateless writer MATCHES 'error.code=429' must return 5"
    );
    // Positive control: SEARCH_TEXT('timeout') -> 10
    assert_eq!(
        writer
            .query("SELECT count() FROM spans WHERE SEARCH_TEXT('timeout')")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(10)]]
    );

    // 3. Fresh second stateless reader pod on the same prefix (zero local state!)
    let mut reader_cfg = s3_cfg.clone();
    reader_cfg.local_cache_dir = tmp.0.join("reader_cache");
    let reader = TrajectDb::open_stateless_s3(Arc::clone(&store), reader_cfg, None).unwrap();
    assert_eq!(
        reader
            .query("SELECT count() FROM spans WHERE MATCHES 'timeout'")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(10)]],
        "fresh stateless reader MATCHES 'timeout' must return 10"
    );
    assert_eq!(
        reader
            .query("SELECT count() FROM spans WHERE MATCHES 'timeout -upstream'")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(5)]],
        "fresh stateless reader MATCHES 'timeout -upstream' must return 5"
    );

    // 4. LWW tombstone (`is_deleted = 1`) for one "db timeout" span -> MATCHES 'timeout' returns 9
    let mut tomb = make_span(6, "db timeout", Some(429));
    tomb.trace_id = victim_tid;
    tomb.span_id = victim_sid;
    tomb.attributes.insert("_version".into(), JsonValue::Int(2));
    tomb.attributes
        .insert("is_deleted".into(), JsonValue::Int(1));
    writer.ingest_spans(vec![tomb]).unwrap();

    let after_del = reader
        .query("SELECT span_id FROM spans WHERE MATCHES 'timeout'")
        .unwrap();
    assert_eq!(
        after_del.rows.len(),
        9,
        "after LWW tombstone, stateless MATCHES 'timeout' must return 9"
    );
    let victim_hex = victim_sid.to_hex();
    assert!(
        !after_del
            .rows
            .iter()
            .any(|r| r[0].as_str() == Some(victim_hex.as_str())),
        "tombstoned span must not appear in MATCHES result"
    );

    // 5. Local non-stateless positive control
    let local_dir = tmp.0.join("local");
    let local_db = TrajectDb::open(DbConfig::new(&local_dir)).unwrap();
    local_db.ingest_spans(batch).unwrap();
    assert_eq!(
        local_db
            .query("SELECT count() FROM spans WHERE MATCHES 'timeout'")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(10)]]
    );
    assert_eq!(
        local_db
            .query("SELECT count() FROM spans WHERE MATCHES 'timeout -upstream'")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(5)]]
    );
}


#[test]
fn stateless_traces_filter() {
    let tmp = TempDir::new("traces_promoted");
    let bucket_dir = tmp.0.join("bucket");
    fs::create_dir_all(&bucket_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&bucket_dir).unwrap());

    let writer_cfg = StatelessS3Config {
        prefix: "traces-promoted-test".into(),
        durability: StatelessDurability::Sync,
        local_cache_dir: tmp.0.join("writer_cache"),
        manifest_poll_ttl_ms: 0,
        ..Default::default()
    };
    let writer = TrajectDb::open_stateless_s3(Arc::clone(&store), writer_cfg, None).unwrap();

    let base_ns = 1_751_000_000_000_000_000u64;
    let make_pair = |proj: Option<&str>, offset: u64| -> (TraceId, Vec<Span>) {
        let tid = TraceId::new_random();
        let root_id = SpanId::new_random();
        let child_id = SpanId::new_random();
        let mut attrs = BTreeMap::new();
        if let Some(pv) = proj {
            attrs.insert("project_id".into(), JsonValue::String(pv.into()));
        }
        let root = Span {
            trace_id: tid,
            span_id: root_id,
            name: "root".into(),
            kind: SpanKind::Llm,
            start_ns: base_ns + offset,
            end_ns: base_ns + offset + 10_000,
            attributes: attrs.clone(),
            ..Span::default()
        };
        let child = Span {
            trace_id: tid,
            span_id: child_id,
            parent_span_id: Some(root_id),
            name: "child".into(),
            kind: SpanKind::Llm,
            start_ns: base_ns + offset + 2_000,
            end_ns: base_ns + offset + 8_000,
            attributes: attrs,
            ..Span::default()
        };
        (tid, vec![root, child])
    };

    let (tid_p, sp_p) = make_pair(Some("p"), 0);
    let (_tid_q, sp_q) = make_pair(Some("q"), 100_000);
    let (tid_none, sp_none) = make_pair(None, 200_000);
    let mut all = Vec::new();
    all.extend(sp_p);
    all.extend(sp_q);
    all.extend(sp_none);
    writer.ingest_spans(all).unwrap();

    let reader_cfg = StatelessS3Config {
        prefix: "traces-promoted-test".into(),
        durability: StatelessDurability::Sync,
        local_cache_dir: tmp.0.join("reader_cache"),
        manifest_poll_ttl_ms: 0,
        ..Default::default()
    };
    let reader = TrajectDb::open_stateless_s3(Arc::clone(&store), reader_cfg, None).unwrap();

    for (label, db) in [("writer", &writer), ("reader", &reader)] {
        let r_star = db
            .query("SELECT * FROM traces WHERE project_id = 'p'")
            .unwrap();
        assert_eq!(r_star.rows.len(), 1, "{label}: SELECT * WHERE project_id = 'p'");
        assert_eq!(r_star.rows[0][0].as_str(), Some(tid_p.to_hex().as_str()));

        let r_tid = db
            .query("SELECT trace_id FROM traces WHERE project_id = 'p'")
            .unwrap();
        assert_eq!(r_tid.rows.len(), 1, "{label}: SELECT trace_id WHERE project_id = 'p'");
        assert_eq!(r_tid.rows[0][0].as_str(), Some(tid_p.to_hex().as_str()));

        let r_depth = db
            .query("SELECT trace_id, max_depth FROM traces WHERE project_id = 'p'")
            .unwrap();
        assert_eq!(
            r_depth.rows.len(),
            1,
            "{label}: SELECT trace_id, max_depth WHERE project_id = 'p'"
        );

        let r_null = db
            .query("SELECT * FROM traces WHERE project_id IS NULL")
            .unwrap();
        assert_eq!(r_null.rows.len(), 1, "{label}: SELECT * WHERE project_id IS NULL");
        assert_eq!(r_null.rows[0][0].as_str(), Some(tid_none.to_hex().as_str()));
    }
}
