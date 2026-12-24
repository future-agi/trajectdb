//! TRA-80 compatibility and range accounting for initial and repeated cold opens.
//! Inputs are assembled in memory so neither object-store nor file caches mask I/O.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use trajectdb::codec::{columnar::encode_u64_column_fast, lz4, varint};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::storage::bloom::BloomFilter;
use trajectdb::storage::columnar_seg::{ColMask, ColumnarSegment, SegmentZoneMap};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::{DbError, Result};

const KEY: &str = "sample/seg_00000041.tseg";

#[derive(Default)]
struct Metered {
    inner: InMemoryObjectStore,
    reads: Mutex<Vec<(u64, usize)>>,
    full: Mutex<usize>,
}

impl Metered {
    fn open(self: &Arc<Self>, bytes: &[u8]) -> Result<ColumnarSegment> {
        self.put(KEY, bytes)?;
        ColumnarSegment::open_remote(
            "in-memory-only/seg_00000041.tseg".into(),
            KEY.into(),
            bytes.len() as u64,
            self.clone(),
            None,
        )
    }

    fn stats(&self) -> (usize, usize, usize) {
        let reads = self.reads.lock().unwrap();
        (
            *self.full.lock().unwrap(),
            reads.len(),
            reads.iter().map(|r| r.1).sum(),
        )
    }
}

impl ObjectStore for Metered {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.inner.put(key, bytes)
    }
    fn put_if_none_match(&self, key: &str, bytes: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, bytes)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        if key == KEY {
            *self.full.lock().unwrap() += 1;
        }
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end: u64) -> Result<Vec<u8>> {
        let bytes = self.inner.get_range(key, start, end)?;
        if key == KEY {
            self.reads.lock().unwrap().push((start, bytes.len()));
        }
        Ok(bytes)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
}

fn zone() -> SegmentZoneMap {
    let bloom = || BloomFilter::with_capacity(1, 12);
    SegmentZoneMap {
        segment_id: 41,
        row_count: 1,
        min_lsn: 1,
        max_lsn: 1,
        min_start_ns: 123,
        max_start_ns: 123,
        min_duration_ns: 9,
        max_duration_ns: 9,
        min_cost_usd: 0.,
        max_cost_usd: 0.,
        min_input_tokens: 0,
        max_input_tokens: 0,
        min_output_tokens: 0,
        max_output_tokens: 0,
        models: Default::default(),
        providers: Default::default(),
        agents: Default::default(),
        tools: Default::default(),
        experiments: Default::default(),
        kinds: Default::default(),
        statuses: Default::default(),
        trace_bloom: bloom(),
        span_bloom: bloom(),
        tool_bloom: bloom(),
        experiment_bloom: bloom(),
        user_bloom: bloom(),
        conversation_bloom: bloom(),
        project_bloom: None,
        exact_projects: None,
        trigram_bloom: None,
        attr_val_bloom: None,
        attr_trigram_bloom: None,
        unindexed_attr_val_keys: Default::default(),
        payload_trigram_bloom: None,
        unique_attr_keys: 0,
        shredded_attr_keys: 0,
        has_upper_case_expansion: false,
        unicode_folded_blooms: true,
        payload_bloom_effective_text: true,
        may_have_duplicate_span_ids: false,
        explicit_embedding_dim_counts: None,
    }
}

// A minimal v2 segment with two real encoded columns and a variable-sized,
// unprojected extension. Omit the entire checksum directory for legacy files.
fn segment(size: usize, directory: bool, omit: Option<&str>) -> Vec<u8> {
    let mut file = b"TSEG\x02\0\0\0".to_vec();
    let mut offsets = BTreeMap::new();
    let mut crcs = BTreeMap::new();
    for (name, bytes) in [
        ("zonemap", lz4::compress(&zone().encode())),
        ("col_start_ns", encode_u64_column_fast(&[123])),
        ("col_duration_ns", encode_u64_column_fast(&[9])),
        ("extension", vec![7; size]),
    ] {
        offsets.insert(name, (file.len() as u64, bytes.len() as u32));
        if Some(name) != omit {
            crcs.insert(name, crc32c(&bytes));
        }
        file.extend_from_slice(&bytes);
    }
    if directory {
        let mut table = b"SCRC".to_vec();
        table.extend_from_slice(&(crcs.len() as u32).to_le_bytes());
        for (name, crc) in crcs {
            table.extend_from_slice(&(name.len() as u16).to_le_bytes());
            table.extend_from_slice(name.as_bytes());
            table.extend_from_slice(&crc.to_le_bytes());
        }
        table.extend_from_slice(&crc32c(&table).to_le_bytes());
        offsets.insert("section_crcs", (file.len() as u64, table.len() as u32));
        file.extend_from_slice(&table);
    }
    let footer = file.len();
    varint::encode_u64(offsets.len() as u64, &mut file);
    for (name, (off, len)) in offsets {
        varint::encode_u64(name.len() as u64, &mut file);
        file.extend_from_slice(name.as_bytes());
        file.extend_from_slice(&off.to_le_bytes());
        file.extend_from_slice(&len.to_le_bytes());
    }
    let len = file.len() - footer;
    file.extend_from_slice(&(footer as u64).to_le_bytes());
    file.extend_from_slice(&(len as u32).to_le_bytes());
    file.extend_from_slice(&crc32c(&file).to_le_bytes());
    file.extend_from_slice(b"TSEG");
    file
}

#[test]
fn cold_reopen_reads_only_metadata_and_defers_one_bounded_legacy_scan() {
    for current in [false, true] {
        let mut measurements = Vec::new();
        for size in [32 * 1024, 2 * 1024 * 1024 + 17] {
            let bytes = segment(size, current, None);
            let store = Arc::new(Metered::default());
            let seg = store.open(&bytes).unwrap();
            let on_open = store.stats();
            let col = seg
                .read_projected_columns(ColMask(ColMask::START_NS))
                .unwrap();
            assert_eq!(col.start_ns.unwrap().get(0), 123);
            let first = store.stats();
            let other = seg
                .clone()
                .read_projected_columns(ColMask(ColMask::DURATION_NS))
                .unwrap();
            assert_eq!(other.duration_ns.unwrap().get(0), 9);
            let second = store.stats();
            eprintln!(
                "current={current} bytes={} (full GETs, ranges, range bytes) open={on_open:?} first={first:?} second={second:?}",
                bytes.len()
            );
            measurements.push((bytes.len(), on_open, first, second));
            if !current {
                assert!(
                    store
                        .reads
                        .lock()
                        .unwrap()
                        .iter()
                        .all(|&(_, n)| n <= 1024 * 1024)
                );
            }
        }
        for &(size, on_open, first, second) in &measurements {
            assert_eq!(second.0, 0, "whole-object GET");
            assert!(on_open.2 < 4096);
            assert!(second.2 - first.2 < 512, "clone scanned twice");
            if current {
                assert!(first.2 - on_open.2 < 512);
            } else {
                assert!((size - 8..size + 512).contains(&(first.2 - on_open.2)));
            }
        }
        assert_eq!(measurements[0].1, measurements[1].1);
    }
}

#[test]
fn legacy_damage_fails_first_projection_including_warm_columns() {
    let store = Arc::new(Metered::default());
    let mut bytes = segment(48 * 1024, false, None);
    let mask = ColMask(ColMask::START_NS | ColMask::DURATION_NS);
    store
        .open(&bytes)
        .unwrap()
        .read_projected_columns(mask)
        .unwrap();
    bytes[20_000] ^= 1;
    let reopened = store
        .open(&bytes)
        .expect("unrelated payload bytes are outside metadata");
    assert!(
        matches!(reopened.read_projected_columns(mask), Err(DbError::Corruption(m)) if m.contains("CRC32C"))
    );
}

#[test]
fn a_present_checksum_directory_must_cover_every_named_section() {
    let store = Arc::new(Metered::default());
    for omitted in ["zonemap", "col_start_ns", "extension"] {
        let result = store.open(&segment(1024, true, Some(omitted)));
        assert!(
            matches!(result, Err(DbError::Corruption(ref msg)) if msg.contains(omitted)),
            "{omitted}: {result:?}"
        );
    }
}
