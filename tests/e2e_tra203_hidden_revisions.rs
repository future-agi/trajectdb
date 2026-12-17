//! Stateless user erasure of hidden revisions (`TRA-203`) and payload-free
//! deletion watermarks (`TRA-204`). Check physical manifest rows as well as
//! the live query view. All objects are in-memory, including those read after
//! reopening the engine.
use std::{fs, path::PathBuf, sync::Arc};
use trajectdb::{
    Result, Span, SpanId, TraceId, TrajectDb,
    codec::json::JsonValue as J,
    model::span::ChatMessage,
    query::compaction::RehydrateMode,
    storage::{object_store::InMemoryObjectStore, stateless_ingest::StatelessS3Config},
};

struct Fixture(PathBuf, Arc<InMemoryObjectStore>);
impl Fixture {
    fn new() -> Self {
        Self(
            std::env::temp_dir().join(format!("tra203_hidden_{}", SpanId::new_random().to_hex())),
            Arc::new(InMemoryObjectStore::new()),
        )
    }
    fn open(&self) -> Result<TrajectDb> {
        TrajectDb::open_stateless_s3(
            self.1.clone(),
            StatelessS3Config::new("erasure", &self.0).with_manifest_poll_ttl_ms(0),
            None,
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn revision(user: &str, version: i64, deleted: bool) -> Span {
    let mut span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        start_ns: 1_730_000_000_000_000_000,
        end_ns: 1_730_000_000_001_000_000,
        name: format!("call-{user}"),
        user_id: user.into(),
        input_messages: vec![ChatMessage::new("user", user)],
        output_text: format!("result-{user}"),
        tool_args: format!("argument-{user}"),
        tool_result: format!("tool-{user}"),
        ..Span::default()
    };
    span.attributes
        .insert("_peerdb_version".into(), J::Int(version));
    span.attributes
        .insert("_peerdb_is_deleted".into(), J::Bool(deleted));
    span.attributes
        .insert("label".into(), J::String(format!("label-{user}")));
    span
}

fn same_key(old: &Span, user: &str, version: i64, deleted: bool) -> Span {
    Span {
        trace_id: old.trace_id,
        span_id: old.span_id,
        ..revision(user, version, deleted)
    }
}

fn physical(db: &TrajectDb) -> Result<Vec<Span>> {
    let engine = db.stateless_s3().unwrap();
    let mut rows = Vec::new();
    for seg in engine.list_active_segments()? {
        rows.extend(engine.read_spans(&seg, None)?);
    }
    Ok(rows)
}

fn no_erased_payload(spans: &[Span]) {
    for sp in spans {
        assert!(
            !sp.to_json().to_canonical_string().contains("retired-user"),
            "active segment retained erased content"
        );
    }
}

#[test]
fn superseded_only_user_is_erased_and_surviving_inline_head_is_selected() -> Result<()> {
    let f = Fixture::new();
    let db = f.open()?;
    let old = revision("retired-user", 1, false);
    let new = same_key(&old, "survivor", 2, false);
    let trace = old.trace_id.to_hex();
    db.ingest_spans_lww(vec![old])?;
    let head = db
        .rehydrate_trajectory(&trace, "default", RehydrateMode::FullLossless)?
        .turns[0]
        .node_hash;
    db.record_compaction_trace_head(&trace, "default", head)?;
    db.ingest_spans_lww(vec![new])?;
    assert_eq!(physical(&db)?.len(), 2);
    // Ordinary SQL predicates select live rows, not expired revisions.
    db.query("DELETE FROM spans WHERE user_id = 'retired-user'")?;
    assert_eq!(physical(&db)?.len(), 2);
    db.query("DELETE USER 'retired-user'")?;
    let rows = physical(&db)?;
    assert_eq!(rows.len(), 1);
    no_erased_payload(&rows);
    assert_eq!(rows[0].user_id, "survivor");
    let read = db.rehydrate_trajectory(&trace, "default", RehydrateMode::FullLossless)?;
    assert_eq!(read.turns.len(), 1);
    assert_eq!(read.turns[0].content, "survivor");
    drop(db);
    let reader = f.open()?;
    no_erased_payload(&physical(&reader)?);
    assert_eq!(
        reader.query("SELECT user_id FROM spans")?.rows,
        vec![vec![J::String("survivor".into())]]
    );
    Ok(())
}

#[test]
fn only_tombstoned_rows_keep_a_payload_free_watermark_across_reopen() -> Result<()> {
    let f = Fixture::new();
    let db = f.open()?;
    let old = revision("retired-user", 1, false);
    let tomb = same_key(&old, "retired-user", 3, true);
    db.ingest_spans_lww(vec![old.clone()])?;
    db.ingest_spans_lww(vec![tomb])?;
    assert!(db.get_trace_spans(&old.trace_id)?.is_empty());
    assert_eq!(physical(&db)?.len(), 2);
    db.delete_user_data("retired-user")?;
    let rows = physical(&db)?;
    assert_eq!(rows.len(), 1);
    no_erased_payload(&rows);
    assert!(rows[0].is_lww_deleted());
    assert_eq!(rows[0].lww_key(), old.lww_key());
    assert_eq!(rows[0].lww_version(), 3);
    assert!(rows[0].input_messages.is_empty());
    assert!(rows[0].user_id.is_empty());
    // A repeated erasure finds nothing left to rewrite.
    let eng = db.stateless_s3().unwrap();
    let version = eng.reader().current_manifest_version();
    db.delete_user_data("retired-user")?;
    assert_eq!(eng.refresh_manifest()?.unwrap().version, version);
    drop(db);
    // The retained watermark still suppresses a stale resend after reopen.
    let db = f.open()?;
    db.ingest_spans(vec![same_key(&old, "stale", 2, false)])?;
    assert!(db.get_trace_spans(&old.trace_id)?.is_empty());
    db.ingest_spans_lww(vec![same_key(&old, "survivor", 4, false)])?;
    assert_eq!(db.get_trace_spans(&old.trace_id)?[0].user_id, "survivor");
    Ok(())
}

#[test]
fn same_segment_losers_do_not_select_survivors_and_full_version_is_kept() -> Result<()> {
    let f = Fixture::new();
    let db = f.open()?;
    let eng = db.stateless_s3().unwrap();
    let old = revision("retired-user", 1, false);
    let changed = same_key(&old, "survivor", 3, false);
    let mut tomb = revision("retired-user", 3, true);
    tomb.set_raw_ids(None, Some("non-canonical-span-77"), None);
    tomb.stamp_rls_tenant_scope("project_id=fixture");
    tomb.attributes
        .insert("_version".into(), J::String(u64::MAX.to_string()));
    let key = tomb.lww_key();
    let other = revision("retired-user", 2, false);
    eng.ingest(vec![old, tomb, changed, other])?;
    db.delete_user_data("retired-user")?;
    let rows = physical(&db)?;
    no_erased_payload(&rows);
    assert_eq!(rows.len(), 2);
    let watermark = rows.iter().find(|s| s.is_lww_deleted()).unwrap();
    assert_eq!(watermark.lww_key(), key);
    assert_eq!(watermark.lww_version(), u64::MAX);
    assert_eq!(rows.iter().filter(|s| s.user_id == "survivor").count(), 1);
    Ok(())
}
