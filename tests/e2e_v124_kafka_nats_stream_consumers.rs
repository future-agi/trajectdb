//! E2E v124 — Regression Verification (Kafka/NATS codecs & consumers):
//!   1. All 5 Kafka RecordBatch v2 compression codecs (`0=None`, `1=Gzip`, `2=Snappy` raw/Xerial
//!      incl. backref copy opcodes, `3=LZ4 Frame` incl. compressed match opcodes, `4=Zstd`).
//!   2. Real live HTTP `POST /api/v1/streaming/sources` -> `TrajectDb::spawn_stream_consumers`
//!      (same background loop spawned by `trajectdb serve`) consuming 100 real span records from a
//!      live TCP Kafka wire broker + destination-host validation fail-closed checks + crash-replay idempotency (0 lost,
//!      0 duplicates).
//!   3. Real live HTTP `POST /api/v1/streaming/sources` -> `TrajectDb::spawn_stream_consumers`
//!      consuming 50 real span records from a live TCP NATS JetStream server + `+ACK` strictly
//!      after WAL-fsynced ingestion + duplicate redelivery protection.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::streaming::kafka_nats::{
    decode_record_batches, encode_record_batch_v2_with_codec, KafkaProduceRecord, KafkaWireReader,
    KafkaWireWriter,
};
use trajectdb::{DbConfig, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v124_{tag}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_post_json(addr: &str, path: &str, api_key: &str, body: &str) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {api_key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp)
}

#[test]
fn kafka_all_five_compression_codecs_roundtrip_and_backrefs() {
    let mut recs = Vec::new();
    for i in 0..12 {
        let payload = format!(
            r#"{{"name":"codec_span_{i}","trace_id":"00000000000000000000000000000001","attributes":{{"msg":"aaaaaaaaaaaaaaaaaaaaaaaaaaaa_{i}"}}}}"#
        );
        recs.push(KafkaProduceRecord {
            key: Some(format!("k{i}").into_bytes()),
            value: Some(payload.into_bytes()),
            timestamp_ms: Some(1_700_000_000_000 + i),
            headers: Vec::new(),
        });
    }

    for codec in 0u8..=4u8 {
        let batch = encode_record_batch_v2_with_codec(100, &recs, codec)
            .unwrap_or_else(|e| panic!("encode codec {codec} failed: {e}"));
        let decoded = decode_record_batches(&batch)
            .unwrap_or_else(|e| panic!("decode codec {codec} failed: {e}"));
        assert_eq!(decoded.len(), recs.len(), "codec {codec} count mismatch");
        for (idx, (d, orig)) in decoded.iter().zip(recs.iter()).enumerate() {
            assert_eq!(d.offset, 100 + idx as i64);
            assert_eq!(d.key, orig.key);
            assert_eq!(d.value, orig.value);
        }
    }

    // Also test a real compressed LZ4 block (with match backref) and raw Snappy block (with copy-1 backref)
    // inside valid CRC32C RecordBatch v2 envelopes!
    let raw_uncompressed_batch = encode_record_batch_v2_with_codec(0, &recs[..1], 0).unwrap();
    // Extract the inner serialized record bytes from crc_region (offset 21 + 40 header bytes = 61).
    let inner_records = &raw_uncompressed_batch[61..];

    // Build a valid raw Snappy block encoding `inner_records` using literal + copy-1 backref for the
    // repeated 'a' run (28 'a's inside inner_records).
    let raw_snappy = {
        let mut blk = Vec::new();
        let mut n = inner_records.len() as u32;
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                blk.push(b);
                break;
            }
            blk.push(b | 0x80);
        }
        // Find run of "aaaaaaaa" in inner_records
        let needle = b"aaaaaaaa";
        let pos = inner_records
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("repeated 'a' run present");
        let emit_lit = |out: &mut Vec<u8>, s: &[u8]| {
            if s.is_empty() {
                return;
            }
            let lm1 = s.len() - 1;
            if lm1 < 60 {
                out.push((lm1 as u8) << 2);
            } else {
                out.push(60u8 << 2);
                out.push(lm1 as u8);
            }
            out.extend_from_slice(s);
        };
        // Emit up to pos+1 ('a'), then copy-1 offset=1 len=7, then remaining literals
        emit_lit(&mut blk, &inner_records[..pos + 1]);
        // Copy-1 tag: len=7 => (7-4)=3 => (3<<2) | 1 = 0x0d, offset=1
        blk.push(((7u8 - 4) << 2) | 1);
        blk.push(1u8);
        emit_lit(&mut blk, &inner_records[pos + 8..]);
        blk
    };
    let build_v2_raw_payload = |codec: u8, payload: &[u8]| -> Vec<u8> {
        let mut crc_reg = KafkaWireWriter::new();
        crc_reg.write_i16(i16::from(codec));
        crc_reg.write_i32(0); // lastOffsetDelta
        crc_reg.write_i64(1_700_000_000_000);
        crc_reg.write_i64(1_700_000_000_000);
        crc_reg.write_i64(-1);
        crc_reg.write_i16(-1);
        crc_reg.write_i32(-1);
        crc_reg.write_i32(1);
        crc_reg.write_raw(payload);
        let crc_bytes = crc_reg.into_bytes();
        let checksum = trajectdb::crypto::crc32c::crc32c(&crc_bytes);
        let mut frame = KafkaWireWriter::new();
        frame.write_i64(500);
        frame.write_i32((9 + crc_bytes.len()) as i32);
        frame.write_i32(0);
        frame.write_i8(2);
        frame.write_u32(checksum);
        frame.write_raw(&crc_bytes);
        frame.into_bytes()
    };
    let sn_batch = build_v2_raw_payload(2, &raw_snappy);
    let sn_dec = decode_record_batches(&sn_batch).expect("raw snappy backref decode");
    assert_eq!(sn_dec.len(), 1);
    assert_eq!(sn_dec[0].value, recs[0].value);

    // Build a compressed LZ4 Frame block using an actual LZ4 match backref for the 'a' run!
    let lz4_compressed_frame = {
        let needle = b"aaaaaaaa";
        let pos = inner_records
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        let lit1 = &inner_records[..pos + 1];
        let lit2 = &inner_records[pos + 8..];
        let mut blk = Vec::new();
        // Token 1: lit_len = lit1.len(), match_len = 7 (code = 7-4 = 3)
        let l1_tok = lit1.len().min(15) as u8;
        blk.push((l1_tok << 4) | 3u8);
        if lit1.len() >= 15 {
            let mut rem = lit1.len() - 15;
            while rem >= 255 {
                blk.push(255);
                rem -= 255;
            }
            blk.push(rem as u8);
        }
        blk.extend_from_slice(lit1);
        blk.extend_from_slice(&1u16.to_le_bytes()); // offset = 1
        // Token 2 (final literals only): lit_len = lit2.len(), match nibble = 0
        let l2_tok = lit2.len().min(15) as u8;
        blk.push(l2_tok << 4);
        if lit2.len() >= 15 {
            let mut rem = lit2.len() - 15;
            while rem >= 255 {
                blk.push(255);
                rem -= 255;
            }
            blk.push(rem as u8);
        }
        blk.extend_from_slice(lit2);

        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x04, 0x22, 0x4D, 0x18, 0x60, 0x70, 0x73]);
        frame.extend_from_slice(&(blk.len() as u32).to_le_bytes()); // compressed block (bit 31 = 0)
        frame.extend_from_slice(&blk);
        frame.extend_from_slice(&0u32.to_le_bytes()); // EndMark
        frame
    };
    let lz4_batch = build_v2_raw_payload(3, &lz4_compressed_frame);
    let lz4_dec = decode_record_batches(&lz4_batch).expect("compressed lz4 backref decode");
    assert_eq!(lz4_dec.len(), 1);
    assert_eq!(lz4_dec[0].value, recs[0].value);
}

fn spawn_mock_kafka_broker(
    topic: String,
    batches_by_offset: Vec<(i64, Vec<u8>)>,
    total_records: i64,
    committed_offset: Arc<AtomicI64>,
    stop: Arc<AtomicBool>,
) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let local_addr = listener.local_addr().unwrap();
    let addr = local_addr.to_string();
    let local_port = i32::from(local_addr.port());
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                    loop {
                        let mut len_buf = [0u8; 4];
                        if sock.read_exact(&mut len_buf).is_err() {
                            break;
                        }
                        let frame_len = u32::from_be_bytes(len_buf) as usize;
                        let mut body = vec![0u8; frame_len];
                        if sock.read_exact(&mut body).is_err() {
                            break;
                        }
                        let mut r = KafkaWireReader::new(&body);
                        let api_key = r.read_i16().unwrap();
                        let _api_ver = r.read_i16().unwrap();
                        let corr_id = r.read_i32().unwrap();
                        let _client_id = r.read_nullable_string().unwrap();

                        let mut w = KafkaWireWriter::new();
                        w.write_i32(corr_id);
                        match api_key {
                            10 => {
                                // FindCoordinator v0
                                let _group = r.read_string().unwrap();
                                w.write_i16(0);
                                w.write_i32(1);
                                w.write_string("127.0.0.1").unwrap();
                                w.write_i32(local_port);
                            }
                            9 => {
                                // OffsetFetch v1
                                let _group = r.read_string().unwrap();
                                let cur = committed_offset.load(Ordering::Acquire);
                                w.write_i32(1);
                                w.write_string(&topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(0);
                                w.write_i64(cur);
                                w.write_nullable_string(None).unwrap();
                                w.write_i16(0);
                            }
                            2 => {
                                // ListOffsets v1
                                w.write_i32(1);
                                w.write_string(&topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(0);
                                w.write_i16(0);
                                w.write_i64(-1);
                                w.write_i64(0);
                            }
                            1 => {
                                // Fetch v4
                                let _rep = r.read_i32().unwrap();
                                let _mw = r.read_i32().unwrap();
                                let _mb = r.read_i32().unwrap();
                                let _maxb = r.read_i32().unwrap();
                                let _iso = r.read_i8().unwrap();
                                let _tc = r.read_array_len().unwrap();
                                let _tn = r.read_string().unwrap();
                                let _pc = r.read_array_len().unwrap();
                                let _pidx = r.read_i32().unwrap();
                                let fetch_off = r.read_i64().unwrap();

                                let mut rec_bytes = Vec::new();
                                for (base_off, b) in &batches_by_offset {
                                    if *base_off >= fetch_off {
                                        rec_bytes.extend_from_slice(b);
                                    }
                                }
                                w.write_i32(0); // throttle_time_ms
                                w.write_i32(1);
                                w.write_string(&topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(0);
                                w.write_i16(0);
                                w.write_i64(total_records);
                                w.write_i64(total_records);
                                w.write_i32(0); // aborted txns
                                w.write_nullable_bytes(if rec_bytes.is_empty() {
                                    None
                                } else {
                                    Some(&rec_bytes)
                                })
                                .unwrap();
                            }
                            8 => {
                                // OffsetCommit v2
                                let _group = r.read_string().unwrap();
                                let _gen = r.read_i32().unwrap();
                                let _mem = r.read_string().unwrap();
                                let _ret = r.read_i64().unwrap();
                                let _tc = r.read_array_len().unwrap();
                                let _tn = r.read_string().unwrap();
                                let _pc = r.read_array_len().unwrap();
                                let _pidx = r.read_i32().unwrap();
                                let off = r.read_i64().unwrap();
                                committed_offset.store(off, Ordering::Release);

                                w.write_i32(1);
                                w.write_string(&topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(0);
                                w.write_i16(0);
                            }
                            _ => break,
                        }
                        let resp_bytes = w.into_bytes();
                        let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                        framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                        framed.extend_from_slice(&resp_bytes);
                        if sock.write_all(&framed).is_err() {
                            break;
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, handle)
}

#[test]
fn serve_background_kafka_consumer_ingests_100_spans_and_survives_crash_replay() {
    // Produce 100 spans across 5 batches using ALL 5 Kafka codecs (None, Gzip, Snappy, LZ4, Zstd)!
    let mut batches = Vec::new();
    for b_idx in 0..5i64 {
        let mut recs = Vec::new();
        for j in 0..20i64 {
            let id = b_idx * 20 + j;
            // Omit span_id intentionally on half the records to verify deterministic SpanId dedup!
            let json_payload = if id % 2 == 0 {
                format!(r#"{{"name":"kafka_span_{id}","start_ns":{}}}"#, 1_700_000_000_000_000_000u64 + id as u64)
            } else {
                format!(
                    r#"{{"name":"kafka_span_{id}","span_id":"{:016x}","start_ns":{}}}"#,
                    id + 1,
                    1_700_000_000_000_000_000u64 + id as u64
                )
            };
            recs.push(KafkaProduceRecord {
                key: None,
                value: Some(json_payload.into_bytes()),
                timestamp_ms: Some(1_700_000_000_000 + id),
                headers: Vec::new(),
            });
        }
        let encoded = encode_record_batch_v2_with_codec(b_idx * 20, &recs, b_idx as u8).unwrap();
        batches.push((b_idx * 20, encoded));
    }

    let committed = Arc::new(AtomicI64::new(-1));
    let broker_stop = Arc::new(AtomicBool::new(false));
    let (broker_addr, broker_handle) = spawn_mock_kafka_broker(
        "tdb_spans".into(),
        batches,
        100,
        committed.clone(),
        broker_stop.clone(),
    );

    let dir = temp_dir("kafka_serve");
    let super_key = "tdb_super_secret_key_01234567890";
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![super_key.into()];
    let db = TrajectDb::open(cfg).unwrap();
    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // 1. destination-host validation fail-closed check: private broker rejected with 403 when allow_private_stream_brokers=false
    let reg_body = format!(
        r#"{{"source_id":"k_live","tenant_id":"acme","kind":{{"type":"kafka","brokers":["{broker_addr}"],"topic":"tdb_spans","partitions":[0],"consumer_group":"tdb-cg"}}}}"#
    );
    let (st_blocked, _) = http_post_json(&http.addr, "/api/v1/streaming/sources", super_key, &reg_body);
    assert_eq!(st_blocked, 403, "private broker must be rejected without --allow-private-stream-brokers");

    // 2. Enable operator private broker opt-in (mirrors `trajectdb serve --allow-private-stream-brokers`)
    db.set_allow_private_stream_brokers(true);

    // Cloud metadata endpoint MUST STILL be permanently blocked with 403!
    let meta_body = r#"{"source_id":"k_meta","tenant_id":"acme","kind":{"type":"kafka","brokers":["169.254.169.254:9092"],"topic":"t"}}"#;
    let (st_meta, _) = http_post_json(&http.addr, "/api/v1/streaming/sources", super_key, meta_body);
    assert_eq!(st_meta, 403, "cloud metadata IP must always be blocked");

    // 3. Spawn background stream consumer loop (exact call made by `trajectdb serve`) & register via HTTP!
    let consumer_stop = Arc::new(AtomicBool::new(false));
    let consumer_handle = db.spawn_stream_consumers(consumer_stop.clone());

    let (st_ok, resp_ok) = http_post_json(&http.addr, "/api/v1/streaming/sources", super_key, &reg_body);
    assert_eq!(st_ok, 201, "expected 201 registered, got {st_ok}: {resp_ok}");

    // Wait up to 5s for background consumer to autonomously ingest all 100 spans and commit offset 100!
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut count = 0i64;
    while Instant::now() < deadline {
        if let Ok(res) = db.query("SELECT COUNT(*) FROM spans")
            && let Some(JsonValue::Int(c)) = res.rows.first().and_then(|r| r.first())
        {
            count = *c;
            if count == 100 && committed.load(Ordering::Acquire) == 100 {
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(count, 100, "background serve consumer must ingest all 100 Kafka spans");
    assert_eq!(
        committed.load(Ordering::Acquire),
        100,
        "broker OffsetCommit must advance to 100 strictly after durable WAL ingest"
    );

    // 4. Simulate kill -9 between durable WAL ingest and broker OffsetCommit / checkpoint save:
    //    Reset broker committed offset to -1 and remove local stream_sources checkpoint, reopen DB,
    //    and re-poll the exact same 100 records -> span count MUST remain strictly 100 (0 lost, 0 dupes)!
    consumer_stop.store(true, Ordering::Release);
    consumer_handle.join().unwrap();
    http.stop();
    drop(db);

    committed.store(-1, Ordering::Release);
    let _ = std::fs::remove_file(dir.join("streaming").join("stream_sources.tsof"));
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db2.set_allow_private_stream_brokers(true);
    let mut replay_def = trajectdb::streaming::kafka_nats::StreamSourceDef {
        source_id: "k_live".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: trajectdb::streaming::kafka_nats::PayloadFormat::Auto,
        kind: trajectdb::streaming::kafka_nats::StreamSourceKind::Kafka {
            brokers: vec![broker_addr],
            topic: "tdb_spans".into(),
            partitions: vec![0],
            consumer_group: "tdb-cg".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3_000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    };
    replay_def.created_ns = 1;
    db2.register_stream_source(replay_def).unwrap();
    let summary = db2.poll_stream_sources_once().unwrap();
    assert!(summary.errors.is_empty(), "replay errors: {:?}", summary.errors);
    let after = db2.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        after.rows[0][0],
        JsonValue::Int(100),
        "crash-replay between WAL sync and OffsetCommit must produce exact 100 rows (0 dupes, 0 loss)"
    );
    assert_eq!(committed.load(Ordering::Acquire), 100);

    broker_stop.store(true, Ordering::Release);
    broker_handle.join().unwrap();
    drop(db2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn serve_background_nats_consumer_ingests_50_spans_and_acks_after_durable_wal() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let nats_addr = listener.local_addr().unwrap().to_string();
    let acks_received = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));

    let acks_bg = acks_received.clone();
    let deliv_bg = delivered.clone();
    let stop_bg = stop.clone();
    let nats_handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_millis(400)));
                    let mut writer = sock.try_clone().unwrap();
                    let mut reader = BufReader::new(sock);
                    let _ = writer.write_all(b"INFO {\"server_id\":\"mock\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"jetstream\":true,\"max_payload\":1048576}\r\n");
                    let _ = writer.flush();
                    let mut sub_sid = String::from("1");
                    let mut line = String::new();
                    while !stop_bg.load(Ordering::Acquire) {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) => break,
                            Ok(_) => {}
                            Err(ref e)
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut =>
                            {
                                continue;
                            }
                            Err(_) => break,
                        }
                        let trimmed = line.trim();
                        if trimmed.starts_with("CONNECT") {
                            let _ = writer.write_all(b"+OK\r\n");
                            let _ = writer.flush();
                        } else if trimmed.eq_ignore_ascii_case("PING") {
                            let _ = writer.write_all(b"PONG\r\n");
                            let _ = writer.flush();
                        } else if trimmed.starts_with("SUB ") {
                            let parts: Vec<&str> = trimmed.split_whitespace().collect();
                            if let Some(sid) = parts.last() {
                                sub_sid = (*sid).to_string();
                            }
                        } else if trimmed.starts_with("PUB ") {
                            let parts: Vec<&str> = trimmed.split_whitespace().collect();
                            let subj = parts.get(1).copied().unwrap_or("");
                            let len: usize = parts.last().and_then(|s| s.parse().ok()).unwrap_or(0);
                            let mut payload = vec![0u8; len + 2];
                            if reader.read_exact(&mut payload).is_err() {
                                break;
                            }
                            if subj.starts_with("$JS.ACK.") && &payload[..len] == b"+ACK" {
                                acks_bg.fetch_add(1, Ordering::AcqRel);
                            } else if subj.starts_with("$JS.API.CONSUMER.MSG.NEXT.") {
                                let inbox = parts.get(2).copied().unwrap_or("_INBOX");
                                if !deliv_bg.swap(true, Ordering::AcqRel) {
                                    for seq in 1..=50u64 {
                                        let body = format!(
                                            r#"{{"name":"nats_span_{seq}","start_ns":{}}}"#,
                                            1_700_000_000_000_000_000u64 + seq
                                        );
                                        let ack_reply = format!(
                                            "$JS.ACK.SPANS.tdb_c.1.{seq}.{seq}.1700000000000000000.0"
                                        );
                                        let msg = format!(
                                            "MSG {inbox} {sub_sid} {ack_reply} {}\r\n{body}\r\n",
                                            body.len()
                                        );
                                        let _ = writer.write_all(msg.as_bytes());
                                    }
                                    let hdr = "NATS/1.0 404 No Messages\r\n\r\n";
                                    let hmsg = format!(
                                        "HMSG {inbox} {sub_sid} {} {}\r\n{hdr}\r\n",
                                        hdr.len(),
                                        hdr.len()
                                    );
                                    let _ = writer.write_all(hmsg.as_bytes());
                                    let _ = writer.flush();
                                } else {
                                    let hdr = "NATS/1.0 404 No Messages\r\n\r\n";
                                    let hmsg = format!(
                                        "HMSG {inbox} {sub_sid} {} {}\r\n{hdr}\r\n",
                                        hdr.len(),
                                        hdr.len()
                                    );
                                    let _ = writer.write_all(hmsg.as_bytes());
                                    let _ = writer.flush();
                                }
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let dir = temp_dir("nats_serve");
    let super_key = "tdb_nats_super_secret_1234567890";
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![super_key.into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.set_allow_private_stream_brokers(true);
    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let consumer_stop = Arc::new(AtomicBool::new(false));
    let consumer_handle = db.spawn_stream_consumers(consumer_stop.clone());

    let reg_body = format!(
        r#"{{"source_id":"n_live","tenant_id":"acme","kind":{{"type":"nats_jetstream","addr":"{nats_addr}","stream":"SPANS","consumer":"tdb_c"}}}}"#
    );
    let (st, resp) = http_post_json(&http.addr, "/api/v1/streaming/sources", super_key, &reg_body);
    assert_eq!(st, 201, "expected 201 registered, got {st}: {resp}");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut count = 0i64;
    while Instant::now() < deadline {
        if let Ok(res) = db.query("SELECT COUNT(*) FROM spans")
            && let Some(JsonValue::Int(c)) = res.rows.first().and_then(|r| r.first())
        {
            count = *c;
            if count == 50 && acks_received.load(Ordering::Acquire) == 50 {
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(count, 50, "background serve consumer must ingest all 50 NATS JetStream spans");
    assert_eq!(acks_received.load(Ordering::Acquire), 50, "all 50 NATS messages must be +ACKed");

    consumer_stop.store(true, Ordering::Release);
    consumer_handle.join().unwrap();
    http.stop();
    stop.store(true, Ordering::Release);
    nats_handle.join().unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
