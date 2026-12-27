//! Regression tests:
//! Every `.tseg` section (`col_trace_ids`, `col_start_ns`, `col_cost_usd`, `zonemap`) MUST enforce
//! hardware CRC32C on decode across local `ColumnarStore::open` (mmap & pread) AND cold remote
//! `ColumnarSegment::open_remote_with_keyring` over `ObjectStore`, returning `Corruption`/`Codec`
//! errors instead of silent corrupted values.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use trajectdb::codec::{lz4, varint};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::storage::bloom::BloomFilter;
use trajectdb::storage::columnar_seg::{ColumnarSegment, ColumnarStore, SegmentZoneMap};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_e2e_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_spans(n: u32) -> Vec<Span> {
    (0..n)
        .map(|i| {
            let mut tb = [0u8; 16];
            tb[0..4].copy_from_slice(&i.to_le_bytes());
            tb[4..8].copy_from_slice(&0x7A80_0001u32.to_le_bytes());
            let mut sb = [0u8; 8];
            sb[0..4].copy_from_slice(&i.to_le_bytes());
            sb[4..8].copy_from_slice(&0x7A80_0002u32.to_le_bytes());
            Span {
                trace_id: TraceId(tb),
                span_id: SpanId(sb),
                name: format!("span_{i:04}"),
                kind: SpanKind::Llm,
                start_ns: 1_750_000_000_000_000_000 + (i as u64) * 10_000,
                end_ns: 1_750_000_000_000_005_000 + (i as u64) * 10_000,
                cost_usd: 0.001 + (i as f64) * 0.000123456789,
                output_text: format!("payload output text for row {i}"),
                ..Span::default()
            }
        })
        .collect()
}

/// Parse the `.tseg` footer directory to find exact `(offset, len)` of every section.
fn parse_tseg_sections(data: &[u8]) -> BTreeMap<String, (u64, u32)> {
    let footer_offset =
        u64::from_le_bytes(data[data.len() - 20..data.len() - 12].try_into().unwrap()) as usize;
    let footer_len =
        u32::from_le_bytes(data[data.len() - 12..data.len() - 8].try_into().unwrap()) as usize;
    let fslice = &data[footer_offset..footer_offset + footer_len];
    let mut pos = 0usize;
    let count = varint::decode_u64(fslice, &mut pos).unwrap() as usize;
    let mut out = BTreeMap::new();
    for _ in 0..count {
        let nlen = varint::decode_u64(fslice, &mut pos).unwrap() as usize;
        let name = std::str::from_utf8(&fslice[pos..pos + nlen])
            .unwrap()
            .to_string();
        pos += nlen;
        let off = u64::from_le_bytes(fslice[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let len = u32::from_le_bytes(fslice[pos..pos + 4].try_into().unwrap());
        pos += 4;
        out.insert(name, (off, len));
    }
    out
}

fn assert_corruption_or_codec(res: Result<(), DbError>, ctx: &str) {
    match res {
        Err(DbError::Corruption(_)) | Err(DbError::Codec(_)) => {}
        Err(other) => panic!("{ctx}: expected Corruption or Codec error, got {other:?}"),
        Ok(()) => panic!("{ctx}: expected Corruption/Codec error on 1-byte flip, but read succeeded silently!"),
    }
}

fn copy_dir_flat(src: &PathBuf, dst: &PathBuf) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let p = entry.path();
        if p.is_file() {
            fs::copy(&p, dst.join(entry.file_name())).unwrap();
        }
    }
}

#[test]
fn test_tseg_section_crc32c_local_and_remote() {
    let base_dir = temp_dir("base");
    let spans = make_spans(512);
    let mut store = ColumnarStore::open(&base_dir).unwrap();
    store.flush_spans(&spans, 1, spans.len() as u64).unwrap();
    let orig_path = store.segments[0].path.clone();
    let rel_path = orig_path.strip_prefix(&base_dir).unwrap().to_path_buf();
    drop(store);

    let orig_bytes = fs::read(&orig_path).unwrap();
    let sections = parse_tseg_sections(&orig_bytes);

    // Positive control: uncorrupted segment opens & reads cleanly via local ColumnarStore and remote ObjectStore.
    {
        let ctrl_dir = temp_dir("ctrl_local");
        copy_dir_flat(&base_dir, &ctrl_dir);
        let cs = ColumnarStore::open(&ctrl_dir).unwrap();
        assert_eq!(cs.segments.len(), 1, "expected 1 segment in positive control");
        let proj = cs.segments[0].read_analytical_projection().unwrap();
        assert_eq!(proj.trace_ids.len(), 512);
        assert_eq!(proj.start_ns.len(), 512);
        assert_eq!(proj.cost_usd.len(), 512);
        let _ = fs::remove_dir_all(&ctrl_dir);

        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        obj_store.put("cold/seg_00000001.tseg", &orig_bytes).unwrap();
        let rseg = ColumnarSegment::open_remote_with_keyring(
            temp_dir("ctrl_remote").join("seg_00000001.tseg"),
            "cold/seg_00000001.tseg".into(),
            orig_bytes.len() as u64,
            obj_store,
            None,
        )
        .unwrap();
        let rproj = rseg.read_analytical_projection().unwrap();
        assert_eq!(rproj.cost_usd.len(), 512);
    }

    // Flip 1 payload byte (middle of section, never header/footer/tail) in each target section.
    for target_sec in [
        "col_trace_ids",
        "col_start_ns",
        "col_cost_usd",
        "col_name",
        "col_kind",
        "zonemap",
        "section_crcs",
    ] {
        let &(off, len) = sections
            .get(target_sec)
            .unwrap_or_else(|| panic!("section `{target_sec}` not found in .tseg footer"));
        assert!(len >= 4, "section `{target_sec}` too short ({len}B)");
        let flip_idx = (off as usize) + (len as usize) / 2;

        let mut corrupted = orig_bytes.clone();
        corrupted[flip_idx] ^= 0xFF;

        // 1. Local ColumnarStore startup (mmap enabled).
        let local_dir = temp_dir(&format!("local_mmap_{target_sec}"));
        copy_dir_flat(&base_dir, &local_dir);
        let dst = local_dir.join(&rel_path);
        fs::write(&dst, &corrupted).unwrap();
        let local_res = ColumnarStore::open(&local_dir).and_then(|cs| {
            cs.segments[0].read_analytical_projection().map(|_| ())
        });
        assert_corruption_or_codec(
            local_res,
            &format!("local ColumnarStore(mmap) flip in `{target_sec}`"),
        );
        let _ = fs::remove_dir_all(&local_dir);

        // 2. Local non-mmap (pread) open.
        let pread_dir = temp_dir(&format!("local_pread_{target_sec}"));
        let pread_path = pread_dir.join("seg_00000001.tseg");
        fs::write(&pread_path, &corrupted).unwrap();
        let pread_res = ColumnarSegment::open_footer_only_with_options(&pread_path, None, false)
            .and_then(|seg| seg.read_analytical_projection().map(|_| ()));
        assert_corruption_or_codec(
            pread_res,
            &format!("local open_footer_only(pread) flip in `{target_sec}`"),
        );
        let _ = fs::remove_dir_all(&pread_dir);

        // 3. Cold remote open_remote_with_keyring over InMemoryObjectStore.
        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let rkey = format!("cold/corrupt_{target_sec}.tseg");
        obj_store.put(&rkey, &corrupted).unwrap();
        let remote_placeholder = temp_dir(&format!("remote_{target_sec}")).join("seg_00000001.tseg");
        let remote_res = ColumnarSegment::open_remote_with_keyring(
            remote_placeholder,
            rkey,
            corrupted.len() as u64,
            obj_store,
            None,
        )
        .and_then(|seg| seg.read_analytical_projection().map(|_| ()));
        assert_corruption_or_codec(
            remote_res,
            &format!("remote open_remote_with_keyring flip in `{target_sec}`"),
        );
    }

    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn test_remote_partial_sa02_subcolumn_and_catalog_prefix_crc32c() {
    use trajectdb::codec::json::JsonValue;
    use trajectdb::storage::attr_store::{Sa02DirParseResult, ShreddedAttrBlock};

    // Build a segment whose `shredded_attrs` exceeds 64 KiB so remote opens exercise the
    // zero-amplification `SA02` partial byte-range subcolumn & catalog-prefix paths!
    let base_dir = temp_dir("sa02_remote_crc");
    let mut spans = make_spans(2048);
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    for (i, sp) in spans.iter_mut().enumerate() {
        sp.attributes
            .insert("score".into(), JsonValue::Float(10.0 + (i as f64) * 0.25));
        let mut pad = String::with_capacity(96);
        for _ in 0..6 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            pad.push_str(&format!("{state:016x}"));
        }
        sp.attributes
            .insert("blob_pad".into(), JsonValue::String(pad));
    }
    let mut store = ColumnarStore::open(&base_dir).unwrap();
    store.flush_spans(&spans, 1, spans.len() as u64).unwrap();
    let orig_path = store.segments[0].path.clone();
    drop(store);

    let orig_bytes = fs::read(&orig_path).unwrap();
    let sections = parse_tseg_sections(&orig_bytes);
    let &(sa_off, sa_len) = sections
        .get("shredded_attrs")
        .expect("shredded_attrs section missing");
    assert!(
        sa_len > 64 * 1024,
        "test fixture must exceed 64 KiB partial-range threshold (got {sa_len}B)"
    );
    let sa_slice = &orig_bytes[sa_off as usize..(sa_off as usize + sa_len as usize)];
    let dir = match ShreddedAttrBlock::parse_sa02_remote_dir_from_prefix(sa_slice, sa_len as u64)
        .unwrap()
    {
        Sa02DirParseResult::Parsed(d) => d,
        _ => panic!("expected SA02 directory"),
    };

    // Positive control: uncorrupted cold remote segment reads `score` subcolumn and catalog cleanly.
    {
        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        obj_store.put("cold/sa02_ok.tseg", &orig_bytes).unwrap();
        let rseg = ColumnarSegment::open_remote_with_keyring(
            temp_dir("sa02_ok").join("seg_00000001.tseg"),
            "cold/sa02_ok.tseg".into(),
            orig_bytes.len() as u64,
            obj_store,
            None,
        )
        .unwrap();
        assert!(rseg.has_sa02_dir());
        let cols = rseg
            .read_shredded_attributes_cached(&["score".into()])
            .unwrap();
        assert!(cols.contains_key("score"));
        let cat = rseg.read_attribute_catalog().unwrap();
        assert!(cat.contains_key("score"));
    }

    // 1. Flip 1 payload byte inside the `score` SA02 subcolumn -> remote partial read MUST fail
    //    closed with Corruption (never silently decode a corrupted float)!
    {
        let &(rel_off, sub_len) = dir.subcols.get("score").expect("score subcolumn missing");
        assert!(sub_len >= 4);
        let mut bad = orig_bytes.clone();
        bad[(sa_off + rel_off + sub_len / 2) as usize] ^= 0xFF;

        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        obj_store.put("cold/sa02_bad_subcol.tseg", &bad).unwrap();
        let rseg = ColumnarSegment::open_remote_with_keyring(
            temp_dir("sa02_bad_subcol").join("seg_00000001.tseg"),
            "cold/sa02_bad_subcol.tseg".into(),
            bad.len() as u64,
            obj_store,
            None,
        )
        .unwrap();
        let res = rseg
            .read_shredded_attributes_cached(&["score".into()])
            .map(|_| ());
        assert_corruption_or_codec(res, "remote partial SA02 subcolumn 1-byte flip");
    }

    // 2. Flip 1 byte inside the SA02 directory prefix -> remote `read_attribute_catalog` MUST fail
    //    closed with Corruption!
    {
        assert!(dir.prefix_len >= 20);
        let mut bad = orig_bytes.clone();
        bad[(sa_off + dir.prefix_len / 2) as usize] ^= 0xFF;

        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        obj_store.put("cold/sa02_bad_prefix.tseg", &bad).unwrap();
        let rseg = ColumnarSegment::open_remote_with_keyring(
            temp_dir("sa02_bad_prefix").join("seg_00000001.tseg"),
            "cold/sa02_bad_prefix.tseg".into(),
            bad.len() as u64,
            obj_store,
            None,
        )
        .unwrap();
        let res = rseg.read_attribute_catalog().map(|_| ());
        assert_corruption_or_codec(res, "remote SA02 catalog prefix 1-byte flip");
    }

    let _ = fs::remove_dir_all(&base_dir);
}

/// Pre-directory files ended directly with their section offsets and the
/// file CRC. Reconstruct that format from the public writer, including on
/// the original revision where no directory is emitted.
fn legacy_segment(bytes: &[u8]) -> Vec<u8> {
    let mut sections = parse_tseg_sections(bytes);
    let Some((checksum_offset, _)) = sections.remove("section_crcs") else {
        return bytes.to_vec();
    };
    let mut out = bytes[..checksum_offset as usize].to_vec();
    let footer_offset = out.len();
    varint::encode_u64(sections.len() as u64, &mut out);
    for (name, (offset, len)) in sections {
        varint::encode_u64(name.len() as u64, &mut out);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
    }
    let footer_len = out.len() - footer_offset;
    out.extend_from_slice(&(footer_offset as u64).to_le_bytes());
    out.extend_from_slice(&(footer_len as u32).to_le_bytes());
    let crc = trajectdb::crypto::crc32c::crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&bytes[bytes.len() - 4..]);
    out
}

#[test]
fn legacy_segments_verify_the_whole_file_before_serving_local_and_remote_reads() {
    let root = temp_dir("legacy");
    let spans = make_spans(512);
    let mut store = ColumnarStore::open(&root).unwrap();
    store.flush_spans(&spans, 1, spans.len() as u64).unwrap();
    let path = store.segments[0].path.clone();
    drop(store);
    let original = legacy_segment(&fs::read(&path).unwrap());
    let sections = parse_tseg_sections(&original);
    assert!(!sections.contains_key("section_crcs"));
    let check = |seg: &ColumnarSegment| -> Result<(), DbError> {
        let projection = seg.read_analytical_projection()?;
        assert_eq!(projection.trace_ids.len(), 512);
        assert_eq!(projection.start_ns[0], spans[0].start_ns);
        assert_eq!(
            projection.cost_usd[0].to_bits(),
            spans[0].cost_usd.to_bits()
        );
        Ok(())
    };
    let remote = |bytes: &[u8]| -> Result<(), DbError> {
        let store = Arc::new(InMemoryObjectStore::new());
        let key = "legacy/segment.tseg";
        store.put(key, bytes)?;
        let seg = ColumnarSegment::open_remote_with_keyring(
            root.join("remote.tseg"),
            key.into(),
            bytes.len() as u64,
            store,
            None,
        )?;
        check(&seg)
    };
    let local = |bytes: &[u8], mmap: bool| -> Result<(), DbError> {
        fs::write(&path, bytes)?;
        if mmap {
            let db = ColumnarStore::open(&root)?;
            check(&db.segments[0])
        } else {
            let seg = ColumnarSegment::open_footer_only_with_options(&path, None, false)?;
            check(&seg)
        }
    };

    local(&original, true).unwrap();
    local(&original, false).unwrap();
    remote(&original).unwrap();
    for name in [
        "col_trace_ids",
        "col_start_ns",
        "col_cost_usd",
        "col_name",
        "col_kind",
        "zonemap",
    ] {
        let &(start, len) = sections.get(name).unwrap();
        let mut corrupted = original.clone();
        corrupted[start as usize + len as usize / 2] ^= 0x40;
        assert_corruption_or_codec(local(&corrupted, true), &format!("legacy mmap {name}"));
        assert_corruption_or_codec(local(&corrupted, false), &format!("legacy pread {name}"));
        assert_corruption_or_codec(remote(&corrupted), &format!("legacy remote {name}"));
    }
    fs::remove_dir_all(root).unwrap();
}

/// Replace the zonemap of a legacy segment with an edited copy that still decodes, and keep the
/// file's original whole-file CRC32C. The copy is appended after the data sections and the footer
/// points to it, so only that checksum shows the file was changed.
fn legacy_with_edited_zonemap(legacy: &[u8], edit: impl FnOnce(&mut SegmentZoneMap)) -> Vec<u8> {
    let mut sections = parse_tseg_sections(legacy);
    let &(zm_offset, zm_len) = sections.get("zonemap").unwrap();
    let start = zm_offset as usize;
    let raw = lz4::decompress(&legacy[start..start + zm_len as usize]).unwrap();
    let mut zonemap = SegmentZoneMap::decode(&raw).unwrap();
    edit(&mut zonemap);
    let section = lz4::compress(&zonemap.encode());
    let footer_offset = u64::from_le_bytes(
        legacy[legacy.len() - 20..legacy.len() - 12].try_into().unwrap(),
    ) as usize;
    let mut out = legacy[..footer_offset].to_vec();
    sections.insert("zonemap".into(), (out.len() as u64, section.len() as u32));
    out.extend_from_slice(&section);
    let new_footer_offset = out.len();
    varint::encode_u64(sections.len() as u64, &mut out);
    for (name, (off, size)) in &sections {
        varint::encode_u64(name.len() as u64, &mut out);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
    }
    let footer_len = out.len() - new_footer_offset;
    out.extend_from_slice(&(new_footer_offset as u64).to_le_bytes());
    out.extend_from_slice(&(footer_len as u32).to_le_bytes());
    // The stored whole-file CRC32C and the trailing magic stay as they were.
    out.extend_from_slice(&legacy[legacy.len() - 8..]);
    out
}

fn tseg_files(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "tseg"))
        .collect();
    out.sort();
    out
}

/// A damaged legacy zonemap that still decodes must not answer an aggregate or hide a trace.
/// The SQL metadata answer and trace lookups by ID check the deferred whole-file CRC32C before
/// they trust the zonemap, so both fail with the CRC error instead of returning values.
#[test]
fn legacy_zonemap_damage_that_still_decodes_fails_aggregates_and_trace_reads() {
    let root = temp_dir("legacy_zonemap_db");
    let spans = make_spans(512);
    let target = spans[7].trace_id;
    let open = || {
        let mut cfg = DbConfig::new(&root);
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg)
    };
    {
        let db = open().unwrap();
        db.ingest_spans(spans.clone()).unwrap();
        db.flush().unwrap();
    }
    let seg_dir = root.join("segments");
    let files = tseg_files(&seg_dir);
    assert_eq!(files.len(), 1, "expected one flushed segment: {files:?}");
    let path = files[0].clone();
    let legacy = legacy_segment(&fs::read(&path).unwrap());
    assert!(!parse_tseg_sections(&legacy).contains_key("section_crcs"));

    let aggregate = "SELECT COUNT(*), MIN(cost_usd), MAX(cost_usd) FROM spans";
    let max_cost = spans.iter().map(|s| s.cost_usd).fold(f64::MIN, f64::max);

    // Positive control: the intact legacy segment serves both reads.
    fs::write(&path, &legacy).unwrap();
    {
        let db = open().unwrap();
        let found = db.get_trace_spans(&target).unwrap();
        assert_eq!(found.len(), 1, "intact legacy segment must serve the trace");
        assert_eq!(found[0].trace_id, target);
        let rows = db.query(aggregate).unwrap().rows;
        assert!(
            rows[0][0].as_f64().is_some_and(|n| (n - 512.0).abs() < 0.5),
            "{rows:?}"
        );
        assert!(
            rows[0][2].as_f64().is_some_and(|v| (v - max_cost).abs() < 1e-12),
            "{rows:?}"
        );
        // Persist any index state the open rebuilt, so the next open reads no segment data.
        db.flush().unwrap();
    }
    assert_eq!(
        tseg_files(&seg_dir),
        vec![path.clone()],
        "the control run must not rewrite the legacy segment"
    );

    // Damage: an empty trace Bloom and a wrong cost range, re-encoded so the zonemap decodes.
    let damaged = legacy_with_edited_zonemap(&legacy, |zm| {
        zm.trace_bloom = BloomFilter::with_capacity(512, 10);
        zm.min_cost_usd = 900.0;
        zm.max_cost_usd = 1000.0;
    });
    let probe = temp_dir("legacy_zonemap_probe").join("seg_00000001.tseg");
    fs::write(&probe, &damaged).unwrap();
    {
        // The damaged zonemap opens and would hide the trace; only the file CRC catches it.
        let seg = ColumnarSegment::open_footer_only_with_options(&probe, None, false).unwrap();
        assert!(!seg.zonemap.may_match_trace(&target));
        assert_eq!(seg.zonemap.max_cost_usd.to_bits(), 1000.0f64.to_bits());
        // A trace-Bloom miss must not return "no spans" before the file CRC is checked.
        assert_corruption_or_codec(
            seg.read_trace_spans(&target).map(|_| ()),
            "read_trace_spans on a damaged legacy zonemap",
        );
        assert_corruption_or_codec(seg.verify_legacy_crc(), "damaged legacy zonemap");
    }

    fs::write(&path, &damaged).unwrap();
    let db = open().unwrap();
    let crc_error = |res: Result<(), DbError>, what: &str| match res {
        Err(e) => assert!(e.to_string().contains("CRC32C mismatch"), "{what}: {e}"),
        Ok(()) => panic!("{what}: answered from a damaged legacy zonemap without an error"),
    };
    crc_error(db.query(aggregate).map(|_| ()), "COUNT/MIN/MAX");
    crc_error(db.get_trace_spans(&target).map(|_| ()), "trace lookup");
    crc_error(
        db.get_trace_spans_hydrated(&target).map(|_| ()),
        "hydrated trace lookup",
    );
    drop(db);
    let _ = fs::remove_dir_all(probe.parent().unwrap());
    fs::remove_dir_all(root).unwrap();
}

/// Live deletes on a damaged legacy zonemap that still decodes (empty trace and user Blooms).
/// SQL `DELETE`, `DELETE USER` and `PURGE TRACE` check the deferred whole-file CRC32C of every
/// legacy segment before they log anything, so each fails with the CRC error. Once the intact
/// bytes are back, a reopen serves the trace, which shows that no delete or purge record was
/// logged and replayed. On the intact legacy segment, `DELETE USER` deletes normally.
#[test]
fn legacy_zonemap_damage_fails_deletes_before_logging() {
    let root = temp_dir("legacy_live_deletes");
    let control_root = temp_dir("legacy_live_deletes_control");
    let mut spans = make_spans(512);
    spans[7].user_id = "tdb-user".into();
    let target = spans[7].trace_id;
    let open = |dir: &PathBuf| {
        let mut cfg = DbConfig::new(dir);
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg)
    };
    // Flush one segment in `dir`, replace it with its legacy form, and check that an open serves
    // the trace from it without rewriting it. Returns the segment path and the legacy bytes.
    let setup = |dir: &PathBuf| -> (PathBuf, Vec<u8>) {
        {
            let db = open(dir).unwrap();
            db.ingest_spans(spans.clone()).unwrap();
            db.flush().unwrap();
        }
        let seg_dir = dir.join("segments");
        let files = tseg_files(&seg_dir);
        assert_eq!(files.len(), 1, "expected one flushed segment: {files:?}");
        let path = files[0].clone();
        let legacy = legacy_segment(&fs::read(&path).unwrap());
        assert!(!parse_tseg_sections(&legacy).contains_key("section_crcs"));
        fs::write(&path, &legacy).unwrap();
        {
            let db = open(dir).unwrap();
            let found = db.get_trace_spans(&target).unwrap();
            assert_eq!(found.len(), 1, "intact legacy segment must serve the trace");
            // Persist any index state the open rebuilt, so the next open reads no segment data.
            db.flush().unwrap();
        }
        assert_eq!(
            tseg_files(&seg_dir),
            vec![path.clone()],
            "the control run must not rewrite the legacy segment"
        );
        (path, legacy)
    };

    let (path, legacy) = setup(&root);
    let damaged = legacy_with_edited_zonemap(&legacy, |zm| {
        zm.trace_bloom = BloomFilter::with_capacity(512, 10);
        zm.user_bloom = BloomFilter::with_capacity(512, 10);
    });
    fs::write(&path, &damaged).unwrap();
    let crc_error = |res: Result<(), DbError>, what: &str| match res {
        Err(e) => assert!(e.to_string().contains("CRC32C mismatch"), "{what}: {e}"),
        Ok(()) => panic!("{what}: deleted over a damaged legacy zonemap without an error"),
    };
    {
        let db = open(&root).unwrap();
        // The SQL DELETE goes first: without the check it logs the delete and returns Ok(0).
        crc_error(
            db.query(&format!(
                "DELETE FROM spans WHERE trace_id = '{}'",
                target.to_hex()
            ))
            .map(|_| ()),
            "SQL DELETE by trace_id",
        );
        crc_error(db.delete_user_data("tdb-user").map(|_| ()), "DELETE USER");
        crc_error(db.purge_trace(&target).map(|_| ()), "PURGE TRACE");
    }

    // No delete or purge record was logged: with the intact bytes back, nothing is replayed.
    fs::write(&path, &legacy).unwrap();
    {
        let db = open(&root).unwrap();
        let found = db.get_trace_spans(&target).unwrap();
        assert_eq!(found.len(), 1, "a failed delete must not be logged and replayed");
        assert_eq!(found[0].user_id, "tdb-user");
    }

    // Positive control: on the intact legacy segment, DELETE USER deletes the user's span.
    setup(&control_root);
    {
        let db = open(&control_root).unwrap();
        db.delete_user_data("tdb-user").unwrap();
        assert!(
            db.get_trace_spans(&target).unwrap().is_empty(),
            "DELETE USER on an intact legacy segment must delete the span"
        );
    }
    fs::remove_dir_all(root).unwrap();
    fs::remove_dir_all(control_root).unwrap();
}

/// Open-time WAL replay of a logged `DELETE USER` or trace `DELETE` checks every legacy segment
/// first. Each leg logs its delete against the intact legacy segment and stops without a flush,
/// so the next open replays the record. With a damaged legacy zonemap that still decodes, that
/// open fails with the CRC error and names the segment file. With the intact bytes back, the
/// open succeeds and the trace is still served. Local mode: the post-replay index rebuild also
/// fails such an open, so this leg is a regression check; the store-level discriminating test is
/// `columnar_seg::tests::pending_legacy_segments_are_verified_before_replay`.
#[test]
fn replayed_deletes_refuse_open_on_damaged_legacy_zonemap() {
    for leg in ["user", "trace"] {
        let root = temp_dir(&format!("legacy_replay_{leg}"));
        let spans = make_spans(512);
        let target = spans[7].trace_id;
        let open = || {
            let mut cfg = DbConfig::new(&root);
            cfg.enable_query_cache = false;
            TrajectDb::open(cfg)
        };
        {
            let db = open().unwrap();
            db.ingest_spans(spans.clone()).unwrap();
            db.flush().unwrap();
        }
        let seg_dir = root.join("segments");
        let files = tseg_files(&seg_dir);
        assert_eq!(files.len(), 1, "{leg}: expected one flushed segment: {files:?}");
        let path = files[0].clone();
        let legacy = legacy_segment(&fs::read(&path).unwrap());
        assert!(!parse_tseg_sections(&legacy).contains_key("section_crcs"));
        fs::write(&path, &legacy).unwrap();

        // Log the delete, then drop without a flush so the record stays above `flushed_lsn`.
        {
            let db = open().unwrap();
            if leg == "user" {
                db.delete_user_data("tdb-absent-user").unwrap();
            } else {
                db.query(&format!(
                    "DELETE FROM spans WHERE trace_id = '{}'",
                    TraceId::new_random().to_hex()
                ))
                .unwrap();
            }
        }
        assert_eq!(
            tseg_files(&seg_dir),
            vec![path.clone()],
            "{leg}: the delete must not replace the legacy segment"
        );
        assert!(
            fs::read(&path).unwrap() == legacy,
            "{leg}: the delete must not rewrite the legacy segment"
        );

        let damaged = legacy_with_edited_zonemap(&legacy, |zm| {
            zm.user_bloom = BloomFilter::with_capacity(512, 10);
            zm.trace_bloom = BloomFilter::with_capacity(512, 10);
        });
        fs::write(&path, &damaged).unwrap();
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap()
            .to_string();
        match open() {
            Err(e) => {
                let msg = e.to_string();
                assert!(msg.contains("CRC32C mismatch"), "{leg}: {msg}");
                assert!(msg.contains(&file_name), "{leg}: {msg}");
            }
            Ok(_) => panic!("{leg}: replayed a logged delete over a damaged legacy zonemap"),
        }

        // The intact bytes open and still serve the trace.
        fs::write(&path, &legacy).unwrap();
        {
            let db = open().unwrap();
            let found = db.get_trace_spans(&target).unwrap();
            assert_eq!(found.len(), 1, "{leg}: the intact legacy segment must serve the trace");
        }
        fs::remove_dir_all(&root).unwrap();
    }
}

/// Stateless S3: a trace-filtered scan checks the trace Bloom of each segment it has not cached
/// through range reads before it downloads the segment. A legacy segment's zonemap there is
/// unverified, so a damaged one that still decodes (an empty trace Bloom) must not prune the
/// segment: the scan downloads it, and the whole-file CRC32C fails the read instead of
/// returning no rows. The intact legacy segment is the positive control.
#[test]
fn stateless_trace_scan_does_not_prune_on_an_unverified_legacy_zonemap() {
    use trajectdb::storage::stateless_ingest::{
        stateless_manifest_key, ManifestFormat, StatelessManifestEntry, StatelessS3Config,
        StatelessS3Ingestor, StatelessS3Reader, StatelessScanFilter,
    };

    let root = temp_dir("stateless_legacy_zonemap");
    let prefix = "tdb-stateless-legacy";
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let spans = make_spans(64);
    let target = spans[7].trace_id;
    let ingestor =
        StatelessS3Ingestor::new(Arc::clone(&store), StatelessS3Config::new(prefix, root.join("w")));
    let receipt = ingestor.ingest_and_flush(spans).unwrap();
    let object_key = receipt.segment_key.clone().expect("one committed segment");
    let manifest_key = stateless_manifest_key(prefix, receipt.manifest_version);
    let modern = store.get(&object_key).unwrap();
    let legacy = legacy_segment(&modern);
    assert!(!parse_tseg_sections(&legacy).contains_key("section_crcs"));

    // Replace the segment object and record its new size in the manifest that lists it.
    let publish = |bytes: &[u8]| {
        store.put(&object_key, bytes).unwrap();
        let raw = store.get(&manifest_key).unwrap();
        let (mut entry, queue) = StatelessManifestEntry::from_json_bytes_with_queue(&raw).unwrap();
        let listed = match &mut entry.format {
            ManifestFormat::Full { segments } => segments,
            ManifestFormat::Delta { added_segments, .. } => added_segments,
        };
        let seg = listed
            .iter_mut()
            .find(|s| s.object_key == object_key)
            .expect("the manifest lists the segment");
        seg.file_size_bytes = bytes.len() as u64;
        store
            .put(&manifest_key, &entry.to_json_bytes_with_queue(queue.as_ref()))
            .unwrap();
    };
    let mut readers = 0;
    let mut scan = |bytes: &[u8]| {
        publish(bytes);
        readers += 1;
        let reader = StatelessS3Reader::new(
            Arc::clone(&store),
            StatelessS3Config::new(prefix, root.join(format!("r{readers}"))),
        )
        .unwrap();
        reader.refresh_manifest().unwrap();
        let filter = StatelessScanFilter {
            trace_id: Some(target),
            ..Default::default()
        };
        reader
            .scan_progressive_newest_first_filtered(100, &filter, |_| true)
            .map(|res| res.spans.len())
    };

    // Positive control: the intact legacy segment serves the trace.
    assert_eq!(scan(&legacy).unwrap(), 1, "the intact legacy segment must serve the trace");

    let damaged = legacy_with_edited_zonemap(&legacy, |zm| {
        zm.trace_bloom = BloomFilter::with_capacity(512, 10);
    });
    match scan(&damaged) {
        Err(e) => assert!(e.to_string().contains("CRC32C mismatch"), "{e}"),
        Ok(n) => panic!("a damaged legacy zonemap pruned the segment: {n} spans, no error"),
    }
    fs::remove_dir_all(root).unwrap();
}

/// A database in `dir` that reads a copy of `store` through a new stateless engine. In the copy,
/// `object_key` holds `bytes`, and every manifest that lists it records their size.
fn stateless_db(
    store: &dyn ObjectStore,
    prefix: &str,
    object_key: &str,
    bytes: &[u8],
    dir: PathBuf,
) -> TrajectDb {
    use trajectdb::storage::stateless_ingest::{
        ManifestFormat, StatelessManifestEntry, StatelessS3Config, StatelessS3ServerEngine,
    };

    let copy: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    for key in store.list("").unwrap() {
        copy.put(&key, &store.get(&key).unwrap()).unwrap();
    }
    copy.put(object_key, bytes).unwrap();
    let mut listed_by = 0;
    for key in copy.list(prefix).unwrap() {
        if !key.contains("stateless_manifests/") || !key.ends_with(".json") {
            continue;
        }
        let raw = copy.get(&key).unwrap();
        let Ok(parsed) = StatelessManifestEntry::from_json_bytes_with_queue(&raw) else {
            continue;
        };
        let (mut entry, queue) = parsed;
        let listed = match &mut entry.format {
            ManifestFormat::Full { segments } => segments,
            ManifestFormat::Delta { added_segments, .. } => added_segments,
        };
        let Some(seg) = listed.iter_mut().find(|s| s.object_key == object_key) else {
            continue;
        };
        seg.file_size_bytes = bytes.len() as u64;
        let json = entry.to_json_bytes_with_queue(queue.as_ref());
        copy.put(&key, &json).unwrap();
        listed_by += 1;
    }
    assert!(listed_by > 0, "no manifest lists {object_key}");
    let mut db = TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap();
    let config = StatelessS3Config::new(prefix, dir.join("cache"));
    let engine = StatelessS3ServerEngine::new(copy, config, None).unwrap();
    db.attach_stateless_s3(Arc::new(engine));
    db
}

/// Stateless S3: a tenant-scoped linked read, here `attribute_catalog` under a row-level policy,
/// skips a segment whose zonemap holds no row of the tenant's project. A legacy segment's
/// zonemap is unverified, so a damaged one that still decodes must not hide the segment: the
/// read checks the whole-file CRC32C first and fails. The intact legacy segment is the positive
/// control.
#[test]
fn stateless_tenant_catalog_does_not_prune_on_an_unverified_legacy_zonemap() {
    use std::collections::BTreeSet;
    use trajectdb::codec::json::JsonValue;
    use trajectdb::storage::stateless_ingest::{StatelessS3Config, StatelessS3Ingestor};

    let root = temp_dir("stateless_legacy_catalog");
    let prefix = "tdb-stateless-catalog";
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let mut spans = make_spans(64);
    for sp in &mut spans {
        sp.attributes
            .insert("project_id".into(), JsonValue::String("acme".into()));
        sp.attributes
            .insert("llm.model_name".into(), JsonValue::Bool(true));
    }
    let ingestor =
        StatelessS3Ingestor::new(Arc::clone(&store), StatelessS3Config::new(prefix, root.join("w")));
    let receipt = ingestor.ingest_and_flush(spans).unwrap();
    let object_key = receipt.segment_key.clone().expect("one committed segment");
    let legacy = legacy_segment(&store.get(&object_key).unwrap());
    assert!(!parse_tseg_sections(&legacy).contains_key("section_crcs"));

    let catalog = |bytes: &[u8], label: &str| -> Result<Vec<Vec<JsonValue>>, DbError> {
        let db = stateless_db(store.as_ref(), prefix, &object_key, bytes, root.join(label));
        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'tdb_owner'")?;
        for sql in [
            "CREATE ROLE tenant_reader API_KEY 'tdb_reader'",
            "GRANT SELECT ON * TO tenant_reader",
            "CREATE POLICY tenant_spans ON spans FOR tenant_reader USING (project_id = 'acme')",
        ] {
            db.query_as_role(sql, Some("owner_su"))?;
        }
        db.query_as_role("SELECT attr_key FROM attribute_catalog", Some("tenant_reader"))
            .map(|res| res.rows)
    };

    // Positive control: the intact legacy segment serves the tenant's attribute.
    let rows = catalog(&legacy, "control").unwrap();
    let model = vec![JsonValue::String("llm.model_name".into())];
    assert!(
        rows.contains(&model),
        "the intact legacy segment must serve the catalog: {rows:?}"
    );

    // Damage: the project index names only another tenant, re-encoded so the zonemap decodes.
    let damaged = legacy_with_edited_zonemap(&legacy, |zm| {
        zm.exact_projects = Some(BTreeSet::from(["globex".to_string()]));
        zm.project_bloom = Some(BloomFilter::with_capacity(16, 10));
    });
    {
        // The damaged zonemap opens and would prune the tenant's segment.
        let probe: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        probe.put("legacy/damaged.tseg", &damaged).unwrap();
        let seg = ColumnarSegment::open_remote_with_keyring(
            root.join("probe.tseg"),
            "legacy/damaged.tseg".into(),
            damaged.len() as u64,
            probe,
            None,
        )
        .unwrap();
        assert!(!seg.zonemap.may_match_project("acme"));
    }
    match catalog(&damaged, "damaged") {
        Err(e) => assert!(e.to_string().contains("CRC32C mismatch"), "{e}"),
        Ok(rows) => panic!("a damaged legacy zonemap pruned the tenant's segment: {rows:?}"),
    }
    fs::remove_dir_all(root).unwrap();
}

/// Stateless S3: a newer version of a span can sit in a segment outside the query's time window.
/// The read does not scan that segment, but it probes it for rival versions of each trace it
/// returns, and skips the probe when the segment's zonemap trace Bloom excludes the trace. A
/// legacy segment's zonemap is unverified, so a damaged one that still decodes must not skip the
/// probe: the probe checks the whole-file CRC32C and fails instead of returning the stale
/// version. The intact legacy segment is the positive control.
#[test]
fn stateless_lww_rival_probe_does_not_skip_an_unverified_legacy_zonemap() {
    use trajectdb::codec::json::JsonValue;
    use trajectdb::storage::stateless_ingest::{StatelessS3Config, StatelessS3Ingestor};

    const HOUR_NS: u64 = 3_600_000_000_000;
    let root = temp_dir("stateless_legacy_rival");
    let prefix = "tdb-stateless-rival";
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let mut spans = make_spans(2);
    spans[0]
        .attributes
        .insert("_version".into(), JsonValue::Int(1));
    let (from, to) = (spans[0].start_ns, spans[0].start_ns + HOUR_NS / 2);
    // Version 2 of the first span, moved five hours later, outside the query window.
    let mut moved = spans[0].clone();
    moved.start_ns += 5 * HOUR_NS;
    moved.end_ns += 5 * HOUR_NS;
    moved.name = "moved".into();
    moved
        .attributes
        .insert("_version".into(), JsonValue::Int(2));
    let ingestor =
        StatelessS3Ingestor::new(Arc::clone(&store), StatelessS3Config::new(prefix, root.join("w")));
    ingestor.ingest_and_flush(spans).unwrap();
    let receipt = ingestor.ingest_and_flush(vec![moved]).unwrap();
    let object_key = receipt.segment_key.clone().expect("a second segment");
    let legacy = legacy_segment(&store.get(&object_key).unwrap());
    assert!(!parse_tseg_sections(&legacy).contains_key("section_crcs"));

    let sql = format!("SELECT name FROM spans WHERE start_ns >= {from} AND start_ns <= {to}");
    let names = |bytes: &[u8], label: &str| -> Result<Vec<Vec<JsonValue>>, DbError> {
        let db = stateless_db(store.as_ref(), prefix, &object_key, bytes, root.join(label));
        Ok(db.query(&sql)?.rows)
    };

    // Positive control: version 2 hides version 1, so only the second span is in the window.
    assert_eq!(
        names(&legacy, "control").unwrap(),
        vec![vec![JsonValue::String("span_0001".into())]],
        "the intact legacy segment must supersede the older version"
    );

    let damaged = legacy_with_edited_zonemap(&legacy, |zm| {
        zm.trace_bloom = BloomFilter::with_capacity(512, 10);
    });
    match names(&damaged, "damaged") {
        Err(e) => assert!(e.to_string().contains("CRC32C mismatch"), "{e}"),
        Ok(n) => panic!("a damaged legacy zonemap skipped the newer version: {n:?}"),
    }
    fs::remove_dir_all(root).unwrap();
}

/// Replace the zonemap of a legacy segment in place without changing the file's total length,
/// keeping the original whole-file CRC32C so only checksum verification detects the edit.
fn legacy_with_edited_zonemap_same_size(
    legacy: &[u8],
    edit: impl FnOnce(&mut SegmentZoneMap),
) -> Vec<u8> {
    let sections = parse_tseg_sections(legacy);
    let &(zm_offset, zm_len) = sections.get("zonemap").unwrap();
    let start = zm_offset as usize;
    let raw = lz4::decompress(&legacy[start..start + zm_len as usize]).unwrap();
    let mut zonemap = SegmentZoneMap::decode(&raw).unwrap();
    edit(&mut zonemap);
    let section = lz4::compress(&zonemap.encode());
    assert!(
        section.len() <= zm_len as usize,
        "edited zonemap ({}B) must fit inside original section ({zm_len}B)",
        section.len()
    );
    let mut out = legacy.to_vec();
    out[start..start + section.len()].copy_from_slice(&section);
    // Update only the fixed 4-byte section length in the footer so the total file size is unchanged.
    let footer_offset = u64::from_le_bytes(
        out[out.len() - 20..out.len() - 12].try_into().unwrap(),
    ) as usize;
    let footer_len =
        u32::from_le_bytes(out[out.len() - 12..out.len() - 8].try_into().unwrap()) as usize;
    let fslice = &out[footer_offset..footer_offset + footer_len];
    let mut pos = 0usize;
    let count = varint::decode_u64(fslice, &mut pos).unwrap() as usize;
    let mut len_field_abs = None;
    for _ in 0..count {
        let nlen = varint::decode_u64(fslice, &mut pos).unwrap() as usize;
        let name = std::str::from_utf8(&fslice[pos..pos + nlen]).unwrap();
        pos += nlen;
        pos += 8; // fixed offset
        if name == "zonemap" {
            len_field_abs = Some(footer_offset + pos);
            break;
        }
        pos += 4; // fixed length
    }
    let abs = len_field_abs.expect("zonemap entry in footer");
    out[abs..abs + 4].copy_from_slice(&(section.len() as u32).to_le_bytes());
    assert_eq!(out.len(), legacy.len());
    out
}

/// A damaged legacy zonemap that still decodes must not be trusted by LWW/dedup probes, branch
/// pinning, or deferred cold-tier GDPR purges: every path verifies the deferred whole-file CRC32C
/// and fails closed with a CRC mismatch instead of silently skipping the segment.
#[test]
fn legacy_zonemap_damage_fails_lww_dedup_branch_and_deferred_cold_purge() {
    use trajectdb::RetentionPolicy;
    use trajectdb::codec::json::JsonValue;

    let root = temp_dir("legacy_lww_branch_cold");
    let mut spans = make_spans(128);
    spans[5].user_id = "legacy-target-user".into();
    spans[5]
        .attributes
        .insert("project_id".into(), JsonValue::String("proj-legacy".into()));
    spans[5]
        .attributes
        .insert("_version".into(), JsonValue::Int(1));
    let target_trace = spans[5].trace_id;
    let target_span = spans[5].span_id;
    let base_ns = spans[5].start_ns;

    let open = |dir: &PathBuf| {
        let mut cfg = DbConfig::new(dir);
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg)
    };

    // 1. LWW/dedup probe + branch creation on a local legacy segment.
    {
        let local_dir = root.join("local");
        {
            let db = open(&local_dir).unwrap();
            db.ingest_spans(spans.clone()).unwrap();
            db.flush().unwrap();
        }
        let seg_dir = local_dir.join("segments");
        let path = tseg_files(&seg_dir)[0].clone();
        let legacy = legacy_segment(&fs::read(&path).unwrap());
        assert!(!parse_tseg_sections(&legacy).contains_key("section_crcs"));

        // Reopen once on the intact legacy segment and flush any rebuilt indexes so subsequent
        // opens leave the deferred legacy CRC pending until first use.
        fs::write(&path, &legacy).unwrap();
        {
            let db = open(&local_dir).unwrap();
            assert_eq!(db.get_trace_spans(&target_trace).unwrap().len(), 1);
            db.flush().unwrap();
        }

        let damaged = legacy_with_edited_zonemap_same_size(&legacy, |zm| {
            zm.trace_bloom = BloomFilter::with_capacity(128, 10);
            zm.span_bloom = BloomFilter::with_capacity(128, 10);
            zm.user_bloom = BloomFilter::with_capacity(128, 10);
            zm.exact_projects = None;
            zm.project_bloom = None;
            zm.attr_val_bloom = Some(BloomFilter::with_capacity(128, 10));
        });
        fs::write(&path, &damaged).unwrap();

        let mut tomb = spans[5].clone();
        tomb.attributes
            .insert("_version".into(), JsonValue::Int(2));
        tomb.attributes
            .insert("is_deleted".into(), JsonValue::Bool(true));

        let db = open(&local_dir).unwrap();
        let lww_err = db
            .ingest_spans_dedup(vec![tomb.clone()])
            .expect_err("LWW dedup must not skip a damaged legacy segment on its unverified zonemap");
        assert!(
            lww_err.to_string().contains("CRC32C mismatch"),
            "unexpected LWW dedup error: {lww_err}"
        );
        let br_err = db
            .create_branch("legacy-br", None, "proj-legacy", "verify crc")
            .expect_err("create_branch must verify legacy segment CRCs before pinning by zonemap");
        assert!(
            br_err.to_string().contains("CRC32C mismatch"),
            "unexpected create_branch error: {br_err}"
        );
        drop(db);

        // Positive control: restoring the intact legacy segment allows both branch creation and LWW tombstone.
        fs::write(&path, &legacy).unwrap();
        let db = open(&local_dir).unwrap();
        let meta = db
            .create_branch("legacy-br", None, "proj-legacy", "intact legacy")
            .unwrap();
        assert!(
            !meta.base_segment_ids.is_empty(),
            "intact legacy segment must be pinned for its tenant"
        );
        db.ingest_spans_dedup(vec![tomb]).unwrap();
        assert!(
            db.get_trace_spans(&target_trace).unwrap().is_empty(),
            "intact legacy segment row must be tombstoned by LWW dedup"
        );
    }

    // 2. Deferred GDPR purge on cold attach must not skip a damaged legacy cold segment.
    {
        let cold_dir = root.join("cold");
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        {
            let db = open(&cold_dir).unwrap();
            db.ingest_spans(spans.clone()).unwrap();
            db.flush().unwrap();
        }
        // Convert the local segment to legacy format before offloading it to cold storage.
        let seg_dir = cold_dir.join("segments");
        let path = tseg_files(&seg_dir)[0].clone();
        let legacy = legacy_segment(&fs::read(&path).unwrap());
        fs::write(&path, &legacy).unwrap();
        {
            let mut cfg = DbConfig::new(&cold_dir);
            cfg.enable_query_cache = false;
            cfg.cold_store = Some(Arc::clone(&store));
            let db = TrajectDb::open(cfg).unwrap();
            db.set_retention_policy(RetentionPolicy {
                policy_id: "legacy_cold_1h".into(),
                warm_after_secs: Some(60),
                cold_after_secs: Some(3_600),
                tape_after_secs: None,
                expire_after_secs: None,
                keep_eval_scores_forever: true,
                rules: Vec::new(),
                created_ns: base_ns,
            })
            .unwrap();
            let ret = db
                .apply_retention(None, None, Some(base_ns + 7_200 * 1_000_000_000))
                .unwrap();
            assert_eq!(ret.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
        }

        let cold_key = store
            .list("")
            .unwrap()
            .into_iter()
            .find(|k| k.ends_with(".tseg"))
            .expect("offloaded cold .tseg object");
        let cold_legacy = store.get(&cold_key).unwrap();
        assert!(!parse_tseg_sections(&cold_legacy).contains_key("section_crcs"));

        // Record a deferred GDPR user purge while the cold segment is detached (e.g. from WAL replay).
        {
            let mut cs = ColumnarStore::open(&seg_dir).unwrap();
            cs.purge_user_during_replay("legacy-target-user").unwrap();
        }

        // Replace the remote cold legacy object with a same-size damaged zonemap (empty user/trace Blooms).
        let damaged_cold = legacy_with_edited_zonemap_same_size(&cold_legacy, |zm| {
            zm.user_bloom = BloomFilter::with_capacity(128, 10);
            zm.trace_bloom = BloomFilter::with_capacity(128, 10);
            zm.span_bloom = BloomFilter::with_capacity(128, 10);
        });
        store.put(&cold_key, &damaged_cold).unwrap();

        // Attaching cold storage with a deferred purge must fail closed on CRC mismatch rather than
        // skipping the purge and mounting the unverified legacy segment.
        {
            let db = open(&cold_dir).unwrap();
            let err = db
                .attach_cold_object_store(Arc::clone(&store))
                .expect_err("attach with deferred purge must fail closed on damaged legacy cold zonemap");
            assert!(
                err.to_string().contains("CRC32C mismatch"),
                "unexpected deferred cold purge error: {err}"
            );
        }

        // Positive control: restoring the intact cold legacy object succeeds and purges the user's span.
        store.put(&cold_key, &cold_legacy).unwrap();
        {
            let db = open(&cold_dir).unwrap();
            let mounted = db.attach_cold_object_store(Arc::clone(&store)).unwrap();
            assert_eq!(mounted, 1);
            let remaining = db.get_trace_spans(&target_trace).unwrap();
            assert!(
                remaining.iter().all(|s| s.span_id != target_span),
                "deferred GDPR purge must erase target span from intact legacy cold segment"
            );
        }
    }

    let _ = fs::remove_dir_all(&root);
}


#[test]
fn apply_retention_damaged_segment_cleans_unrecorded_tapes_for_both_triggers() {
    use std::time::{SystemTime, UNIX_EPOCH};
    use trajectdb::storage::tiering::{RetentionPolicy, RetentionRule};

    let now_ns = || -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    };
    let make_span = |name: &str, start_ns: u64| -> Span {
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: name.to_string(),
            kind: SpanKind::Llm,
            start_ns,
            end_ns: start_ns + 1_000,
            output_text: format!("retention payload for {name}"),
            ..Span::default()
        }
    };
    let corrupt_rg0 = |tseg_path: &std::path::Path| {
        let mut bytes = fs::read(tseg_path).unwrap();
        let sections = parse_tseg_sections(&bytes);
        let &(off, len) = sections
            .get("rg_0")
            .expect("expected rg_0 section in .tseg file");
        assert!(len >= 4, "rg_0 section too short ({len}B)");
        bytes[(off as usize) + (len as usize) / 2] ^= 0xFF;
        fs::write(tseg_path, &bytes).unwrap();
    };
    let tapes_entries = |dir: &std::path::Path| -> Vec<String> {
        let tapes_dir = dir.join("tapes");
        if !tapes_dir.exists() {
            return Vec::new();
        }
        let mut out: Vec<String> = fs::read_dir(&tapes_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        out.sort();
        out
    };
    let assert_no_show_tiers_tape_path = |db: &TrajectDb, ctx: &str| {
        let tiers = db.query("SHOW TIERS").unwrap();
        if let Some(col) = tiers.columns.iter().position(|c| c == "tape_path") {
            for row in &tiers.rows {
                assert!(
                    row[col].as_str().is_none_or(|s| s.is_empty()),
                    "{ctx}: SHOW TIERS must not reference any unrecorded tape: {row:?}"
                );
            }
        }
    };

    // Trigger 1: tape_after_secs = 3600 (no expiry), two 2-hour-old segments,
    // 1 flipped byte in `rg_0` of one file -> 3 APPLY RETENTION runs all fail
    // with `CRC32C mismatch` and leave `tapes/` empty.
    {
        let dir = temp_dir("retention_damaged_trigger1");
        let two_hours_ago = now_ns().saturating_sub(2 * 3600 * 1_000_000_000);
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.set_retention_policy(RetentionPolicy {
                policy_id: "tape_1h".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: Some(3600),
                expire_after_secs: None,
                keep_eval_scores_forever: true,
                created_ns: 0,
                rules: Vec::new(),
            })
            .unwrap();
            db.ingest_span(make_span("trig1_a", two_hours_ago)).unwrap();
            db.flush().unwrap();
            db.ingest_span(make_span("trig1_b", two_hours_ago + 10_000))
                .unwrap();
            db.flush().unwrap();
        }

        let segs = tseg_files(&dir.join("segments"));
        assert_eq!(segs.len(), 2, "expected 2 flushed segments for trigger 1");
        corrupt_rg0(&segs[1]);

        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for attempt in 1..=3 {
            let err = db
                .query("APPLY RETENTION")
                .expect_err("trigger 1 APPLY RETENTION must fail on damaged rg_0");
            let msg = err.to_string();
            assert!(
                msg.contains("CRC32C mismatch"),
                "trigger 1 attempt {attempt}: expected CRC32C mismatch, got: {msg}"
            );
            assert!(
                tapes_entries(&dir).is_empty(),
                "trigger 1 attempt {attempt}: tapes/ must be empty, found {:?}",
                tapes_entries(&dir)
            );
            assert_no_show_tiers_tape_path(&db, "trigger 1");
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    // Trigger 2: tape_after_secs = 3600, expire_after_secs = 86400, rule matching
    // `user_id = keep` with `never_expire = true`; three segments (2h old, 2d old,
    // new but damaged in `rg_0`) -> 3 APPLY RETENTION runs all fail with
    // `CRC32C mismatch` and leave `tapes/` empty.
    {
        let dir = temp_dir("retention_damaged_trigger2");
        let t_now = now_ns();
        let two_hours_ago = t_now.saturating_sub(2 * 3600 * 1_000_000_000);
        let two_days_ago = t_now.saturating_sub(2 * 86_400 * 1_000_000_000);
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.set_retention_policy(RetentionPolicy {
                policy_id: "tape_1h_expire_1d_rule".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: Some(3600),
                expire_after_secs: Some(86_400),
                keep_eval_scores_forever: true,
                created_ns: 0,
                rules: vec![RetentionRule {
                    rule_id: "keep_user".into(),
                    match_field: "user_id".into(),
                    match_value: Some("keep".into()),
                    warm_after_secs: None,
                    cold_after_secs: None,
                    tape_after_secs: None,
                    expire_after_secs: None,
                    never_expire: true,
                }],
            })
            .unwrap();
            db.ingest_span(make_span("trig2_old_2h", two_hours_ago))
                .unwrap();
            db.flush().unwrap();
            db.ingest_span(make_span("trig2_old_2d", two_days_ago))
                .unwrap();
            db.flush().unwrap();
            db.ingest_span(make_span("trig2_new_damaged", t_now))
                .unwrap();
            db.flush().unwrap();
        }

        let segs = tseg_files(&dir.join("segments"));
        assert_eq!(segs.len(), 3, "expected 3 flushed segments for trigger 2");
        // The third flushed segment is the new one (highest segment_id).
        corrupt_rg0(&segs[2]);

        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for attempt in 1..=3 {
            let err = db
                .query("APPLY RETENTION")
                .expect_err("trigger 2 APPLY RETENTION must fail on damaged new segment");
            let msg = err.to_string();
            assert!(
                msg.contains("CRC32C mismatch"),
                "trigger 2 attempt {attempt}: expected CRC32C mismatch, got: {msg}"
            );
            assert!(
                tapes_entries(&dir).is_empty(),
                "trigger 2 attempt {attempt}: tapes/ must be empty, found {:?}",
                tapes_entries(&dir)
            );
            assert_no_show_tiers_tape_path(&db, "trigger 2");
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
