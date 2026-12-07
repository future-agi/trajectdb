//! Adversarial fuzzing, bit-flip corruption detection, deep-tree/cycle safety,
//! zero-copy dataset resolution, LSM score tombstone, and ObjectStore sync tests.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use trajectdb::codec::{columnar, json, lz4, protobuf};
use trajectdb::model::ids::Rng64;
use trajectdb::query::parser::parse_query;
use trajectdb::storage::columnar_seg::ColumnarSegment;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::trajectory::{TraceTree, TrajectoryPattern};
use trajectdb::{
    ChatMessage, EvalScore, ScoreSource, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb,
};

#[test]
fn test_fuzz_parsers_and_decoders_never_panic() {
    let mut rng = Rng64::from_seed(0xDEAD_BEEF_CAFE_1234);

    // 1. Fuzz LZ4 decompressor & columnar codecs & protobuf decoder on arbitrary garbage
    for _ in 0..500 {
        let len = rng.next_usize(128);
        let buf: Vec<u8> = (0..len).map(|_| (rng.next_u64() & 0xFF) as u8).collect();
        let _ = lz4::decompress(&buf);
        let _ = columnar::decode_i64_column(&buf);
        let _ = columnar::decode_f64_column(&buf);
        let _ = columnar::decode_string_column(&buf);
        let mut pr = protobuf::ProtoReader::new(&buf);
        let mut steps = 0;
        while steps < 64 {
            steps += 1;
            match pr.read_tag() {
                Ok(Some((_, w))) => {
                    if pr.skip(w).is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    // 2. Fuzz JSON parser & SQL/ATQL parser & TrajectoryPattern parser
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789{}[]\":,.-_=<>'()->* \n\t\\u0041";
    for _ in 0..500 {
        let len = rng.next_usize(96);
        let s: String = (0..len)
            .map(|_| alphabet[rng.next_usize(alphabet.len())] as char)
            .collect();
        let _ = json::parse(&s);
        let _ = parse_query(&s);
        let _ = TrajectoryPattern::parse(&s);
    }

    // 3. Fuzz LZ4 roundtrip on random pseudo-structured payloads
    for _ in 0..200 {
        let len = rng.next_usize(4096);
        let mut buf = Vec::with_capacity(len);
        while buf.len() < len {
            let pat = (rng.next_u64() & 0x0F) as u8;
            let rep = 1 + rng.next_usize(20);
            for _ in 0..rep {
                if buf.len() < len {
                    buf.push(pat);
                }
            }
        }
        let comp = lz4::compress(&buf);
        let dec = lz4::decompress(&comp).expect("valid lz4 roundtrip");
        assert_eq!(buf, dec);
    }
}

#[test]
fn test_bitflip_corruption_detected_by_crc32c() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_bitflip_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();
    db.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        input_tokens: 100,
        output_tokens: 50,
        output_text: "hello".into(),
        ..Span::default()
    })
    .unwrap();
    db.flush().unwrap();
    drop(db);

    // Flip 1 bit in the middle of seg_00000001.tseg
    let seg_path = dir.join("segments/seg_00000001.tseg");
    let mut data = Vec::new();
    fs::File::open(&seg_path).unwrap().read_to_end(&mut data).unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0x01;
    {
        let mut f = OpenOptions::new().write(true).open(&seg_path).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&data).unwrap();
    }

    let err = ColumnarSegment::open(&seg_path).unwrap_err();
    assert!(
        err.to_string().contains("CRC32C"),
        "expected CRC32C error, got: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_deep_tree_and_cycle_resilience() {
    let tid = TraceId::new_random();
    let mut spans = Vec::new();
    let mut prev = None;
    for i in 0..250u32 {
        let sid = SpanId::new_random();
        spans.push(Span {
            trace_id: tid,
            span_id: sid,
            parent_span_id: prev,
            kind: SpanKind::Tool,
            tool_name: "step".into(),
            step_index: i,
            start_ns: (i as u64) * 100,
            end_ns: (i as u64) * 100 + 50,
            ..Span::default()
        });
        prev = Some(sid);
    }
    // Also inject a 2-node parent cycle to ensure cycle-safety without hanging!
    let c1 = SpanId::new_random();
    let c2 = SpanId::new_random();
    spans.push(Span {
        trace_id: tid,
        span_id: c1,
        parent_span_id: Some(c2),
        kind: SpanKind::Custom,
        ..Span::default()
    });
    spans.push(Span {
        trace_id: tid,
        span_id: c2,
        parent_span_id: Some(c1),
        kind: SpanKind::Custom,
        ..Span::default()
    });

    let tree = TraceTree::build(tid, spans);
    assert_eq!(tree.span_count, 252);
    assert_eq!(tree.max_depth, 249);
}

#[test]
fn test_zero_copy_dataset_tombstone_and_object_store_sync() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_zc_sync_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();
    let tid = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "claude-4-sonnet".into(),
        status: SpanStatus::Error,
        status_message: "tool crash".into(),
        input_messages: vec![
            ChatMessage::new("system", "Zero-copy system instructions"),
            ChatMessage::new("user", "Reproduce production edge case"),
        ],
        ..Span::default()
    })
    .unwrap();

    // Score upsert -> delete tombstone -> compact -> verify deleted!
    let sc = EvalScore {
        score_id: "del_me".into(),
        trace_id: tid,
        span_id: None,
        name: "bad_label".into(),
        value_num: Some(0.1),
        value_bool: Some(false),
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: "v1".into(),
        rationale: "mistake".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 100,
        version_ns: 100,
    };
    let lsm_key = sc.lsm_key();
    db.put_score(sc).unwrap();
    assert_eq!(db.stats().unwrap().eval_scores_count, 1);
    db.delete_score(&lsm_key).unwrap();
    db.compact().unwrap();
    assert_eq!(db.stats().unwrap().eval_scores_count, 0);

    // Zero-copy dataset promotion -> resolve messages from Merkle-DAG
    let snap = db
        .promote_traces_to_dataset("prod_edge_cases", &[tid], "zero-copy snapshot")
        .unwrap();
    assert_eq!(snap.items.len(), 1);
    assert!(snap.items[0].input.is_none()); // Zero-copy!
    let resolved = db.resolve_dataset_item_messages(&snap.items[0]).unwrap();
    assert_eq!(resolved.len(), 2);
    assert_eq!(resolved[0].content, "Zero-copy system instructions");

    // Replicate to ObjectStore
    let mem_store = InMemoryObjectStore::new();
    let uploaded = db.sync_to_object_store(&mem_store).unwrap();
    assert!(uploaded >= 4);
    let keys = mem_store.list("").unwrap();
    assert!(keys.iter().any(|k| k.ends_with(".tseg")));
    assert!(keys.iter().any(|k| k.ends_with(".pak")));

    let _ = fs::remove_dir_all(&dir);
}
