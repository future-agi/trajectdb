use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
use trajectdb::{
    DbError, Result, Span, SpanId, TraceId,
    storage::{
        object_store::{InMemoryObjectStore, ObjectStore},
        stateless_ingest::{StatelessS3Config, StatelessS3ServerEngine},
    },
};

#[derive(Default)]
struct InterruptedUpload {
    inner: InMemoryObjectStore,
    failures: AtomicUsize,
}
impl ObjectStore for InterruptedUpload {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if key.ends_with(".tseg") {
            match self.failures.swap(0, Ordering::SeqCst) {
                1 => return Err(DbError::Storage("synthetic upload failure".into())),
                2 => panic!("synthetic upload panic"),
                _ => {}
            }
        }
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, k: &str, d: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(k, d)
    }
    fn get(&self, k: &str) -> Result<Vec<u8>> {
        self.inner.get(k)
    }
    fn get_range(&self, k: &str, a: u64, b: u64) -> Result<Vec<u8>> {
        self.inner.get_range(k, a, b)
    }
    fn exists(&self, k: &str) -> Result<bool> {
        self.inner.exists(k)
    }
    fn delete(&self, k: &str) -> Result<()> {
        self.inner.delete(k)
    }
    fn list(&self, k: &str) -> Result<Vec<String>> {
        self.inner.list(k)
    }
}
fn sample(i: usize) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("test-{i}"),
        start_ns: i as u64 + 1,
        end_ns: i as u64 + 2,
        ..Span::default()
    }
}

fn recovery(failure: usize) {
    let root = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let store = Arc::new(InterruptedUpload::default());
    let engine = Arc::new(
        StatelessS3ServerEngine::new(store.clone(), StatelessS3Config::new("lake", &root), None)
            .unwrap(),
    );
    store.failures.store(failure, Ordering::SeqCst);
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.ingest(vec![sample(0)])
    }));
    if failure == 2 {
        assert!(first.is_err());
    } else {
        assert!(
            first
                .unwrap()
                .unwrap_err()
                .to_string()
                .contains("synthetic upload failure")
        );
    }
    assert!(engine.list_active_segments().unwrap().is_empty());

    // A poisoned writer used to strand the next pending group. Its following
    // caller then waited forever on a channel whose sender was still in that group.
    let (tx, rx) = mpsc::channel();
    let worker = engine.clone();
    let upload = thread::spawn(move || {
        let next = worker.ingest_sync(vec![sample(1)]);
        let following = worker.ingest(vec![sample(2)]);
        tx.send((next, following)).unwrap();
    });
    let (next, following) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("sync caller stranded after leader failure");
    upload.join().unwrap();
    assert_eq!(next.unwrap().spans_accepted, 1);
    assert_eq!(following.unwrap(), 1);
    let mut names = engine
        .read_all_spans(None, None)
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, ["test-1", "test-2"]);
    drop(engine);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn recover_after_unwinding_sync_upload() {
    recovery(2)
}
#[test]
fn recover_after_failed_sync_upload() {
    recovery(1)
}
