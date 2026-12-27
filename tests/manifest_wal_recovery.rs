//! Fault injection through the public storage APIs. Also builds against an earlier revision.
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::storage::columnar_seg::{ColumnarSegment, ColumnarStore};
use trajectdb::{Span, SpanId, TraceId, TrajectDb};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("tdb-recovery-{}", SpanId::new_random().to_hex()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn span() -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_000_000_001,
        name: "flush test".into(),
        ..Span::default()
    }
}

fn segment_files(dir: &Path) -> Vec<String> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("seg_") && (n.ends_with(".tseg") || n.ends_with(".tidx")))
        .collect();
    files.sort();
    files
}

fn count(db: &TrajectDb) -> i64 {
    db.query("SELECT count(*) FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap()
}

#[test]
fn failed_sync_flush_is_retryable_without_duplicates() {
    let root = Scratch::new();
    let dir = root.0.join("segments");
    let db = TrajectDb::open_path(&root.0).unwrap();
    db.ingest_spans((0..100).map(|_| span()).collect()).unwrap();
    let before = db.stats().unwrap();
    assert_eq!(before.memtable_spans, 100);
    let files = segment_files(&dir);
    fs::create_dir(dir.join("MANIFEST.tmp")).unwrap();
    let err = db.flush().unwrap_err();
    let failed = db.stats().unwrap();
    let after_error = count(&db);
    let failed_files = segment_files(&dir);
    fs::remove_dir(dir.join("MANIFEST.tmp")).unwrap();
    db.flush().unwrap();
    let retried = count(&db);
    let manifest = fs::read_to_string(dir.join("MANIFEST")).unwrap();
    let lines = manifest.lines().filter(|s| s.starts_with("seg=")).count();
    let data_files = segment_files(&dir)
        .iter()
        .filter(|s| s.ends_with(".tseg"))
        .count();
    drop(db);
    let reopened = TrajectDb::open_path(&root.0).unwrap();
    let after_restart = count(&reopened);
    eprintln!(
        "flush error {err}, lsn {} -> {}, segments {} -> {}, rows {after_error}/{retried}/{after_restart}, manifest {lines}, files {data_files}",
        before.flushed_lsn, failed.flushed_lsn, before.columnar_segments, failed.columnar_segments
    );
    assert_eq!(
        (
            failed.flushed_lsn,
            failed.columnar_segments,
            failed.memtable_spans,
            after_error,
            lines,
            data_files,
            retried,
            after_restart
        ),
        (
            before.flushed_lsn,
            before.columnar_segments,
            100,
            100,
            1,
            1,
            100,
            100
        )
    );
    assert_eq!(failed_files, files);
}

#[test]
fn rejected_writes_leave_live_catalog_and_existing_files_untouched() {
    let root = Scratch::new();
    let mut store = ColumnarStore::open(&root.0).unwrap();
    let id = store
        .flush_spans(&[span()], 1, 1)
        .unwrap()
        .zonemap
        .segment_id;
    let initial = segment_files(&root.0);
    let manifest = fs::read(root.0.join("MANIFEST")).unwrap();
    fs::create_dir(root.0.join("MANIFEST.tmp")).unwrap();
    for kind in ["single", "buckets", "prebuilt"] {
        let err = match kind {
            "single" => store.flush_spans(&[span()], 2, 2).err(),
            "buckets" => store
                .flush_span_buckets(&[vec![span()], vec![span()]], 2, 3)
                .err(),
            _ => {
                let (sid, _) = store.reserve_offlock_flush_slot();
                let segment = ColumnarSegment::write(&root.0, sid, 2, 2, &[span()]).unwrap();
                store.commit_prebuilt_segment(segment, 2).err()
            }
        };
        assert!(err.is_some(), "{kind}");
        assert_eq!(store.flushed_lsn, 1, "{kind}");
        assert_eq!(store.segments.len(), 1, "{kind}");
        assert_eq!(
            store.segment_ids_overlapping_time(None, None),
            vec![id],
            "{kind}"
        );
        assert_eq!(segment_files(&root.0), initial, "{kind}");
        assert_eq!(fs::read(root.0.join("MANIFEST")).unwrap(), manifest);
    }
    fs::remove_dir(root.0.join("MANIFEST.tmp")).unwrap();
    store
        .flush_span_buckets(&[vec![span()], vec![span()]], 2, 3)
        .unwrap();
    assert_eq!((store.segments.len(), store.flushed_lsn), (3, 3));
}

#[test]
fn failed_restore_does_not_publish_or_delete_the_source() {
    let root = Scratch::new();
    let mut store = ColumnarStore::open(&root.0).unwrap();
    let source = ColumnarSegment::write(&root.0, 17, 1, 10, &[span()])
        .unwrap()
        .path
        .clone();
    fs::create_dir(root.0.join("MANIFEST.tmp")).unwrap();
    assert!(store.register_restored_segment(&source).is_err());
    assert!(source.exists());
    assert_eq!((store.segments.len(), store.flushed_lsn), (0, 0));
    assert!(store.segment_ids_overlapping_time(None, None).is_empty());
    fs::remove_dir(root.0.join("MANIFEST.tmp")).unwrap();
    assert_eq!(store.register_restored_segment(&source).unwrap(), 17);
    assert_eq!(store.register_restored_segment(&source).unwrap(), 17);
    assert_eq!((store.segments.len(), store.flushed_lsn), (1, 10));
    drop(store);
    let reopened = ColumnarStore::open(&root.0).unwrap();
    assert_eq!((reopened.segments.len(), reopened.flushed_lsn), (1, 10));
}

#[test]
fn failed_restore_keeps_the_existing_cold_entry() {
    use std::sync::Arc;
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

    let root = Scratch::new();
    let mut store = ColumnarStore::open(&root.0).unwrap();
    let segment = store.flush_spans(&[span()], 1, 1).unwrap();
    let source = segment.path.clone();
    let id = segment.zonemap.segment_id;
    let key = "cold/one.tseg";
    let bytes = fs::read(&source).unwrap();
    let memory = Arc::new(InMemoryObjectStore::new());
    memory.put(key, &bytes).unwrap();
    assert!(store.mark_segment_cold(id, key.into(), memory).unwrap());
    assert!(store.segments[0].is_cold_remote());
    let manifest = fs::read(root.0.join("MANIFEST")).unwrap();
    let original = Arc::clone(&store.segments[0]);
    fs::write(&source, bytes).unwrap();
    fs::create_dir(root.0.join("MANIFEST.tmp")).unwrap();
    assert!(store.register_restored_segment(&source).is_err());
    // The restored local path now exists, so compare the committed handle and key.
    assert!(Arc::ptr_eq(&store.segments[0], &original));
    assert_eq!(store.segments[0].remote_key.as_deref(), Some(key));
    assert_eq!(fs::read(root.0.join("MANIFEST")).unwrap(), manifest);
    fs::remove_dir(root.0.join("MANIFEST.tmp")).unwrap();
    assert_eq!(store.register_restored_segment(&source).unwrap(), id);
    assert!(store.segments[0].remote_key.is_none());
    assert!(
        fs::read_to_string(root.0.join("MANIFEST"))
            .unwrap()
            .lines()
            .any(|s| s.starts_with("seg="))
    );
    assert!(!store.segments[0].is_cold_remote());
    assert_eq!(store.segments[0].read_all_spans().unwrap().len(), 1);
}

use trajectdb::DbError;
use trajectdb::storage::wal::{SyncMode, WalRecordType, WriteAheadLog};

fn wal_fixture(dir: &Path, ty: WalRecordType) -> PathBuf {
    let (mut wal, _, _) = WriteAheadLog::open(dir, 1024 * 1024, SyncMode::Always).unwrap();
    for k in 1..=10 {
        assert_eq!(
            wal.append(ty, format!("span-{k:02}").as_bytes()).unwrap(),
            k
        );
    }
    let path = dir.join("wal_00000001.log");
    assert_eq!(fs::metadata(&path).unwrap().len(), 248);
    path
}

#[test]
fn a_later_valid_frame_prevents_destructive_tail_repair() {
    let root = Scratch::new();
    let path = wal_fixture(&root.0, WalRecordType::Span);
    let original = fs::read(&path).unwrap();
    let mut failures = Vec::new();
    for k in 1..=9 {
        let pos = 8 + (k - 1) * 24;
        for len in [0x7f000010u32, u32::MAX, (original.len() - pos - 8) as u32] {
            let mut modified = original.clone();
            modified[pos..pos + 4].copy_from_slice(&len.to_le_bytes());
            fs::write(&path, &modified).unwrap();
            let opened = WriteAheadLog::open(&root.0, 1024 * 1024, SyncMode::Always);
            let after = fs::read(&path).unwrap();
            if !matches!(opened, Err(DbError::Corruption(_))) || after != modified {
                failures.push((k, len, after.len()));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "lost or accepted frames (index, length, final size) {failures:?}"
    );
    fs::write(path, original).unwrap();
    let (_, entries, report) = WriteAheadLog::open(&root.0, 1024 * 1024, SyncMode::Always).unwrap();
    assert_eq!(entries.len(), 10);
    assert_eq!(report.truncated_corrupt_tail_bytes, 0);
}

#[test]
fn torn_body_repairs_and_accepts_next_frame() {
    let root = Scratch::new();
    let path = wal_fixture(&root.0, WalRecordType::Span);
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(236)
        .unwrap();
    let (mut wal, entries, report) =
        WriteAheadLog::open(&root.0, 1024 * 1024, SyncMode::Always).unwrap();
    assert_eq!(
        (entries.len(), report.truncated_corrupt_tail_bytes),
        (9, 12)
    );
    assert_eq!(fs::metadata(&path).unwrap().len(), 224);
    assert_eq!(wal.append(WalRecordType::Span, b"span-10").unwrap(), 10);
    drop(wal);
    let (_, entries, report) = WriteAheadLog::open(&root.0, 1024 * 1024, SyncMode::Always).unwrap();
    assert_eq!(entries.len(), 10);
    assert_eq!(report.truncated_corrupt_tail_bytes, 0);
}

#[test]
fn db_stats_report_bytes_actually_repaired() {
    let root = Scratch::new();
    let path = wal_fixture(&root.0.join("wal"), WalRecordType::FlushMarker);
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(236)
        .unwrap();
    let db = TrajectDb::open_path(&root.0).unwrap();
    let stats = db.stats().unwrap();
    assert_eq!(stats.recovery.truncated_corrupt_tail_bytes, 12);
    assert_eq!(
        stats
            .to_json()
            .get("truncated_corrupt_tail_bytes")
            .and_then(|v| v.as_u64()),
        Some(12)
    );
}

#[test]
fn repetitive_torn_body_and_valid_suffix_are_distinguished() {
    let root = Scratch::new();
    let (mut wal, _, _) = WriteAheadLog::open(&root.0, 1024 * 1024, SyncMode::Always).unwrap();
    wal.append(WalRecordType::Span, b"prefix").unwrap();
    // Many overlapping plausible frame lengths, with unrelated checksums.
    let repeated = 1025u64.to_le_bytes().repeat(8192);
    wal.append(WalRecordType::Span, &repeated).unwrap();
    wal.append(WalRecordType::Span, &[7; 1024]).unwrap();
    drop(wal);
    let path = root.0.join("wal_00000001.log");
    let pos = 8 + 17 + b"prefix".len();
    let mut raw = fs::read(&path).unwrap();
    raw[pos..pos + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(&path, &raw).unwrap();
    assert!(matches!(
        WriteAheadLog::open(&root.0, 1024 * 1024, SyncMode::Always),
        Err(DbError::Corruption(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), raw);

    let torn_len = pos + 17 + repeated.len() - 1;
    fs::write(&path, &raw[..torn_len]).unwrap();
    let (_, rows, report) = WriteAheadLog::open(&root.0, 1024 * 1024, SyncMode::Always).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(report.truncated_corrupt_tail_bytes, (torn_len - pos) as u64);
    assert_eq!(fs::metadata(&path).unwrap().len(), pos as u64);
}
