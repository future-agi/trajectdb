//! Regression tests for TRA-80:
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
        "trajectdb_tra80_{label}_{}",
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
fn test_tra80_tseg_section_crc32c_local_and_remote() {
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
fn test_tra80_remote_partial_sa02_subcolumn_and_catalog_prefix_crc32c() {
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
