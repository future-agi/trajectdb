use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use trajectdb::TrajectDb;
use trajectdb::codec::json::JsonValue;
use trajectdb::error::Result;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId, now_unix_nanos};
use trajectdb::model::span::Span;
use trajectdb::server::http::{HttpRequest, HttpResponse};
use trajectdb::server::routes::handle_request;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::StatelessS3ServerEngine;

pub struct Dir(pub PathBuf);

impl Default for Dir {
    fn default() -> Self {
        Self(std::env::temp_dir().join(format!("linked-rls-{}", TraceId::new_random().to_hex())))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn roles(db: &TrajectDb) -> Result<()> {
    db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'test_owner'")?;
    for sql in [
        "CREATE ROLE tenant_reader API_KEY 'test_reader'",
        "GRANT SELECT ON * TO tenant_reader",
        "CREATE POLICY tenant_spans ON spans FOR tenant_reader USING (project_id = 'acme')",
    ] {
        db.query_as_role(sql, Some("owner_su"))?;
    }
    Ok(())
}

pub fn span(trace_id: TraceId, id: u64, tenant: &str) -> Span {
    let mut sp = Span {
        trace_id,
        span_id: SpanId(id.to_be_bytes()),
        start_ns: now_unix_nanos(),
        name: "work".into(),
        experiment_id: tenant.into(),
        ..Span::default()
    };
    sp.end_ns = sp.start_ns + 100;
    sp.attributes.insert("project_id".into(), JsonValue::String(tenant.into()));
    let tag = if tenant == "acme" { "llm.model_name" } else { "globex_internal_key" };
    sp.attributes.insert(tag.into(), JsonValue::Bool(true));
    sp
}

pub fn score(trace_id: TraceId, id: Option<u64>, name: &str) -> EvalScore {
    EvalScore {
        score_id: name.into(),
        trace_id,
        span_id: id.map(|v| SpanId(v.to_be_bytes())),
        name: name.into(),
        value_num: Some(0.9),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: String::new(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    }
}

pub fn autocomplete(db: &TrajectDb, prefix: &str) -> HttpResponse {
    handle_request(db, &HttpRequest {
        method: "GET".into(),
        path: "/api/v1/autocomplete".into(),
        query: format!("prefix={prefix}"),
        headers: HashMap::from([("x-api-key".into(), "test_reader".into())]),
        body: Vec::new(),
    })
}

#[derive(Default)]
pub struct CountingStore {
    inner: InMemoryObjectStore,
    reads: Mutex<HashMap<String, usize>>,
    /// Set this flag on the next segment object read, then disarm.
    pub cancel_on_read: Mutex<Option<Arc<AtomicBool>>>,
}

impl CountingStore {
    // Ingest and control queries must not warm the measured reader's segment
    // handles or range cache. Keep the same store and committed manifest.
    pub fn attach_cold_reader(self: &Arc<Self>, db: &mut TrajectDb, dir: &Dir) -> Result<()> {
        let mut cfg = db.stateless_s3().expect("stateless fixture").reader().config().clone();
        cfg.local_cache_dir = dir.0.join("cold-reader");
        let reader = StatelessS3ServerEngine::new(self.clone(), cfg, None)?;
        db.attach_stateless_s3(Arc::new(reader));
        Ok(())
    }

    fn record(&self, key: &str) {
        if key.ends_with(".tseg") {
            let mut reads = self.reads.lock().expect("segment read counts");
            *reads.entry(key.into()).or_default() += 1;
            if let Some(cancel) = self.cancel_on_read.lock().expect("cancel hook").take() {
                cancel.store(true, Ordering::Relaxed);
            }
        }
    }

    pub fn take_reads(&self) -> HashMap<String, usize> {
        std::mem::take(&mut *self.reads.lock().expect("segment read counts"))
    }
}

impl ObjectStore for CountingStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.record(key);
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end: u64) -> Result<Vec<u8>> {
        self.record(key);
        self.inner.get_range(key, start, end)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}
