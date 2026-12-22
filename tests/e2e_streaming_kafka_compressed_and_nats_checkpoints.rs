//! End-to-end regression suite for:
//! 1. Compressed Kafka fetches (zstd/gzip/lz4) whose decompressed payload exceeds 16 MiB or
//!    100,000 records per fetch advancing incrementally without stalling at offset 0, while
//!    blocking single-batch decompression bombs without OOM.
//! 2. NATS JetStream source target changes (re-POST same `source_id` with a different stream)
//!    and stream delete/recreate under the same name resetting stale checkpoints instead of
//!    silently `+ACK`ing valid messages below the old checkpoint.
//! 3. NATS (and Kafka) `DELETE` + re-registration of the same `source_id` scoping deterministic
//!    span/trace IDs by persisted monotonic registration generation and target identity so
//!    id-less messages never collide under LWW while within-registration retries stay identical.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::streaming::kafka_nats::{
    KAFKA_API_FETCH, KAFKA_API_FIND_COORDINATOR, KAFKA_API_LIST_OFFSETS, KAFKA_API_OFFSET_COMMIT,
    KAFKA_API_OFFSET_FETCH, KAFKA_OFFSET_LATEST, KafkaWireReader, KafkaWireWriter,
    MAX_KAFKA_DECOMPRESSED_BATCH_BYTES, MAX_KAFKA_FRAME_BYTES, OFFSET_STORE_MAGIC, PayloadFormat,
    StreamSourceCatalog, StreamSourceDef, StreamSourceKind,
};
use trajectdb::streaming::save_sealed_envelope;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_stream_e2e_{label}_{}_{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn query_span_count(db: &TrajectDb) -> i64 {
    let res = db.query("SELECT COUNT(*) FROM spans").unwrap();
    match res.rows.first().and_then(|r| r.first()) {
        Some(JsonValue::Int(n)) => *n,
        other => panic!("unexpected COUNT(*) result: {other:?}"),
    }
}

// ============================================================================
// Pure-Rust Compressed Kafka RecordBatch v2 Builders (Gzip, LZ4 Frame, Zstd)
// ============================================================================

fn compress_lz4_frame_compressed(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + raw.len() / 8);
    out.extend_from_slice(&[0x04, 0x22, 0x4D, 0x18]); // LZ4 frame magic LE
    out.push(0x60); // version=01, B.Indep=1
    out.push(0x70); // max block size 4 MiB
    out.push(0x73); // HC
    for chunk in raw.chunks(4 * 1024 * 1024) {
        let mut blk = Vec::new();
        let mut table = [usize::MAX; 4096];
        let mut anchor = 0usize;
        let mut pos = 0usize;
        while pos + 12 <= chunk.len() {
            let v = u32::from_le_bytes(chunk[pos..pos + 4].try_into().unwrap());
            let h = (v.wrapping_mul(2_654_435_761) >> 20) as usize;
            let cand = table[h];
            table[h] = pos;
            if cand != usize::MAX
                && pos > cand
                && pos - cand <= 65_535
                && chunk[cand..cand + 4] == chunk[pos..pos + 4]
            {
                let mut mlen = 4usize;
                let limit = chunk.len().saturating_sub(5);
                while pos + mlen < limit && chunk[cand + mlen] == chunk[pos + mlen] {
                    mlen += 1;
                }
                let lit = &chunk[anchor..pos];
                let lit_len = lit.len();
                let m_extra = mlen - 4;
                let token = ((lit_len.min(15) as u8) << 4) | (m_extra.min(15) as u8);
                blk.push(token);
                if lit_len >= 15 {
                    let mut rem = lit_len - 15;
                    while rem >= 255 {
                        blk.push(255);
                        rem -= 255;
                    }
                    blk.push(rem as u8);
                }
                blk.extend_from_slice(lit);
                blk.extend_from_slice(&((pos - cand) as u16).to_le_bytes());
                if m_extra >= 15 {
                    let mut rem = m_extra - 15;
                    while rem >= 255 {
                        blk.push(255);
                        rem -= 255;
                    }
                    blk.push(rem as u8);
                }
                pos += mlen;
                anchor = pos;
            } else {
                pos += 1;
            }
        }
        let lit = &chunk[anchor..];
        let lit_len = lit.len();
        blk.push((lit_len.min(15) as u8) << 4);
        if lit_len >= 15 {
            let mut rem = lit_len - 15;
            while rem >= 255 {
                blk.push(255);
                rem -= 255;
            }
            blk.push(rem as u8);
        }
        blk.extend_from_slice(lit);
        if blk.len() < chunk.len() {
            out.extend_from_slice(&(blk.len() as u32).to_le_bytes());
            out.extend_from_slice(&blk);
        } else {
            let hdr = (chunk.len() as u32) | 0x8000_0000;
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

fn encode_v2_record(offset_delta: i32, value: &[u8]) -> Vec<u8> {
    let mut body = KafkaWireWriter::with_capacity(value.len() + 16);
    body.write_i8(0); // attributes
    body.write_varlong_i64(0); // timestamp delta
    body.write_varint_i32(offset_delta);
    body.write_varint_i32(-1); // null key
    body.write_varint_i32(value.len() as i32);
    body.write_raw(value);
    body.write_varint_i32(0); // 0 headers
    let body_bytes = body.into_bytes();
    let mut rec = KafkaWireWriter::with_capacity(body_bytes.len() + 8);
    rec.write_varint_i32(body_bytes.len() as i32);
    rec.write_raw(&body_bytes);
    rec.into_bytes()
}

fn build_compressed_v2_batch(
    base_offset: i64,
    records_count: i32,
    last_offset_delta: i32,
    codec: u8,
    raw_records: &[u8],
) -> Vec<u8> {
    let compressed = match codec {
        0 => raw_records.to_vec(),
        1 => {
            let mut enc =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(raw_records).unwrap();
            enc.finish().unwrap()
        }
        3 => compress_lz4_frame_compressed(raw_records),
        4 => zstd::stream::encode_all(raw_records, 3).unwrap(),
        other => panic!("unsupported codec {other}"),
    };
    let mut crc_region = KafkaWireWriter::with_capacity(40 + compressed.len());
    crc_region.write_i16(i16::from(codec & 0x07));
    crc_region.write_i32(last_offset_delta);
    crc_region.write_i64(1_700_000_000_000);
    crc_region.write_i64(1_700_000_000_000);
    crc_region.write_i64(-1);
    crc_region.write_i16(-1);
    crc_region.write_i32(-1);
    crc_region.write_i32(records_count);
    crc_region.write_raw(&compressed);
    let crc_bytes = crc_region.into_bytes();
    let checksum = crc32c(&crc_bytes);
    let batch_len = (9 + crc_bytes.len()) as i32;
    let mut out = KafkaWireWriter::with_capacity(21 + crc_bytes.len());
    out.write_i64(base_offset);
    out.write_i32(batch_len);
    out.write_i32(0); // partitionLeaderEpoch
    out.write_i8(2); // magic = 2
    out.write_u32(checksum);
    out.write_raw(&crc_bytes);
    out.into_bytes()
}

// ============================================================================
// Mock Kafka Broker (serves compressed RecordBatch v2 entries honoring max_bytes)
// ============================================================================

struct MockKafkaBatch {
    last_offset: i64,
    wire: Vec<u8>,
}

struct MockKafkaBroker {
    addr: String,
    committed: Arc<AtomicI64>,
    fetch_calls: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockKafkaBroker {
    fn spawn(topic: String, batches: Vec<MockKafkaBatch>, high_watermark: i64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let local_addr = listener.local_addr().unwrap();
        let addr = local_addr.to_string();
        let local_port = local_addr.port() as i32;
        let committed = Arc::new(AtomicI64::new(-1));
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let committed_bg = committed.clone();
        let fetch_bg = fetch_calls.clone();
        let stop_bg = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                        while !stop_bg.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = i32::from_be_bytes(len_buf);
                            if frame_len <= 0 || (frame_len as usize) > MAX_KAFKA_FRAME_BYTES {
                                break;
                            }
                            let mut req = vec![0u8; frame_len as usize];
                            if sock.read_exact(&mut req).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&req);
                            let Ok(api_key) = r.read_i16() else { break };
                            let Ok(_api_ver) = r.read_i16() else { break };
                            let Ok(corr_id) = r.read_i32() else { break };
                            let Ok(_client_id) = r.read_nullable_string() else {
                                break;
                            };

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap_or_default();
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    let _ = w.write_string("127.0.0.1");
                                    w.write_i32(local_port);
                                }
                                KAFKA_API_OFFSET_FETCH => {
                                    w.write_i32(1);
                                    let _ = w.write_string(&topic);
                                    w.write_i32(1);
                                    w.write_i32(0);
                                    w.write_i64(committed_bg.load(Ordering::Acquire));
                                    let _ = w.write_nullable_string(None);
                                    w.write_i16(0);
                                }
                                KAFKA_API_LIST_OFFSETS => {
                                    let _replica = r.read_i32().unwrap_or(-1);
                                    let _t_n = r.read_array_len().unwrap_or(0);
                                    let _t = r.read_string().unwrap_or_default();
                                    let _p_n = r.read_array_len().unwrap_or(0);
                                    let _p = r.read_i32().unwrap_or(0);
                                    let ts = r.read_i64().unwrap_or(-2);
                                    let off = if ts == KAFKA_OFFSET_LATEST {
                                        high_watermark
                                    } else {
                                        0
                                    };
                                    w.write_i32(1);
                                    let _ = w.write_string(&topic);
                                    w.write_i32(1);
                                    w.write_i32(0);
                                    w.write_i16(0);
                                    w.write_i64(0);
                                    w.write_i64(off);
                                }
                                KAFKA_API_FETCH => {
                                    fetch_bg.fetch_add(1, Ordering::AcqRel);
                                    let _replica = r.read_i32().unwrap_or(-1);
                                    let _max_wait = r.read_i32().unwrap_or(0);
                                    let _min_bytes = r.read_i32().unwrap_or(0);
                                    let max_bytes =
                                        r.read_i32().unwrap_or(1024 * 1024).max(1024) as usize;
                                    let _iso = r.read_i8().unwrap_or(0);
                                    let _t_n = r.read_array_len().unwrap_or(0);
                                    let _t = r.read_string().unwrap_or_default();
                                    let _p_n = r.read_array_len().unwrap_or(0);
                                    let _p = r.read_i32().unwrap_or(0);
                                    let fetch_off = r.read_i64().unwrap_or(0);
                                    let part_max =
                                        r.read_i32().unwrap_or(max_bytes as i32).max(1024) as usize;
                                    let byte_cap = max_bytes.min(part_max);

                                    let mut payload = Vec::new();
                                    for b in &batches {
                                        if b.last_offset < fetch_off {
                                            continue;
                                        }
                                        // Per KIP-74, always deliver at least the first full batch
                                        // containing fetch_off, then pack additional batches up to byte_cap.
                                        if !payload.is_empty()
                                            && payload.len().saturating_add(b.wire.len()) > byte_cap
                                        {
                                            break;
                                        }
                                        payload.extend_from_slice(&b.wire);
                                    }
                                    w.write_i32(0); // throttle_time_ms
                                    w.write_i32(1); // topics
                                    let _ = w.write_string(&topic);
                                    w.write_i32(1); // partitions
                                    w.write_i32(0);
                                    w.write_i16(0);
                                    w.write_i64(high_watermark);
                                    w.write_i64(high_watermark);
                                    w.write_i32(0); // aborted txns
                                    let _ = w.write_nullable_bytes(Some(&payload));
                                }
                                KAFKA_API_OFFSET_COMMIT => {
                                    let _grp = r.read_string().unwrap_or_default();
                                    let _gen_id = r.read_i32().unwrap_or(-1);
                                    let _mem = r.read_string().unwrap_or_default();
                                    let _ret = r.read_i64().unwrap_or(-1);
                                    let _t_n = r.read_array_len().unwrap_or(0);
                                    let _t = r.read_string().unwrap_or_default();
                                    let _p_n = r.read_array_len().unwrap_or(0);
                                    let _p = r.read_i32().unwrap_or(0);
                                    let off = r.read_i64().unwrap_or(0);
                                    committed_bg.store(off, Ordering::Release);
                                    w.write_i32(1);
                                    let _ = w.write_string(&topic);
                                    w.write_i32(1);
                                    w.write_i32(0);
                                    w.write_i16(0);
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            committed,
            fetch_calls,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockKafkaBroker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(&self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ============================================================================
// Mock Multi-Stream NATS JetStream Broker (with STREAM.INFO & Delete/Recreate)
// ============================================================================

struct MockJsStream {
    created: String,
    first_seq: u64,
    last_seq: u64,
    pending: VecDeque<(u64, u64, Vec<u8>)>, // (seq, ts_ns, payload)
    delivered: HashMap<u64, (u64, Vec<u8>)>,
    acked_seqs: Vec<u64>,
    support_stream_info: bool,
}

impl MockJsStream {
    fn new(created: &str, support_stream_info: bool) -> Self {
        Self {
            created: created.to_string(),
            first_seq: 1,
            last_seq: 0,
            pending: VecDeque::new(),
            delivered: HashMap::new(),
            acked_seqs: Vec::new(),
            support_stream_info,
        }
    }

    fn push_idless_spans(&mut self, prefix: &str, count: u64, base_ts_ns: u64, ts_step_ns: u64) {
        for i in 1..=count {
            self.last_seq += 1;
            let seq = self.last_seq;
            let msg_ts = if base_ts_ns == 0 {
                0
            } else {
                base_ts_ns + i * ts_step_ns
            };
            let body = format!(
                r#"{{"name":"{prefix}_{seq}","start_ns":{}}}"#,
                1_700_000_000_000_000_000u64 + seq
            )
            .into_bytes();
            self.pending.push_back((seq, msg_ts, body));
        }
    }
}

struct MockNatsBroker {
    addr: String,
    streams: Arc<Mutex<HashMap<String, MockJsStream>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockNatsBroker {
    fn spawn(initial_streams: HashMap<String, MockJsStream>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let streams = Arc::new(Mutex::new(initial_streams));
        let stop = Arc::new(AtomicBool::new(false));

        let streams_bg = streams.clone();
        let stop_bg = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                        let mut writer = sock.try_clone().unwrap();
                        let mut reader = BufReader::new(sock);
                        let _ = writer.write_all(
                            b"INFO {\"server_id\":\"mock-js\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"jetstream\":true,\"max_payload\":16777216}\r\n",
                        );
                        let _ = writer.flush();
                        let mut subs: HashMap<String, String> = HashMap::new();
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
                                if parts.len() >= 3 {
                                    subs.insert(
                                        parts[1].to_string(),
                                        (*parts.last().unwrap()).to_string(),
                                    );
                                }
                            } else if trimmed.starts_with("UNSUB ") {
                                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                                if let Some(sid) = parts.get(1) {
                                    subs.retain(|_, v| v != sid);
                                }
                            } else if trimmed.starts_with("PUB ") {
                                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                                let (subj, reply, nbytes) = match parts.as_slice() {
                                    [_, s, n] => (*s, None, n.parse::<usize>().unwrap_or(0)),
                                    [_, s, r, n] => {
                                        (*s, Some(*r), n.parse::<usize>().unwrap_or(0))
                                    }
                                    _ => continue,
                                };
                                let mut buf = vec![0u8; nbytes + 2];
                                if reader.read_exact(&mut buf).is_err() {
                                    break;
                                }
                                let body = &buf[..nbytes];

                                if let Some(rest) = subj.strip_prefix("$JS.ACK.") {
                                    let segs: Vec<&str> = rest.split('.').collect();
                                    if segs.len() >= 5
                                        && let Ok(seq) = segs[3].parse::<u64>()
                                    {
                                        let stream_name = segs[0];
                                        let mut guard = streams_bg.lock().unwrap();
                                        if let Some(st) = guard.get_mut(stream_name) {
                                            if body == b"+ACK" {
                                                st.acked_seqs.push(seq);
                                            } else if body == b"-NAK"
                                                && let Some((ts_ns, data)) =
                                                    st.delivered.get(&seq).cloned()
                                            {
                                                st.pending.push_front((seq, ts_ns, data));
                                            }
                                        }
                                    }
                                } else if let Some(stream_name) =
                                    subj.strip_prefix("$JS.API.STREAM.INFO.")
                                    && let Some(inbox) = reply
                                    && let Some(sid) = subs.get(inbox).cloned()
                                {
                                    let resp_opt = {
                                        let guard = streams_bg.lock().unwrap();
                                        guard.get(stream_name).and_then(|st| {
                                            st.support_stream_info.then(|| {
                                                format!(
                                                    r#"{{"type":"io.nats.jetstream.api.v1.stream_info_response","created":"{}","state":{{"first_seq":{},"last_seq":{}}}}}"#,
                                                    st.created, st.first_seq, st.last_seq
                                                )
                                            })
                                        })
                                    };
                                    if let Some(resp_json) = resp_opt {
                                        let msg = format!(
                                            "MSG {inbox} {sid} {}\r\n{resp_json}\r\n",
                                            resp_json.len()
                                        );
                                        let _ = writer.write_all(msg.as_bytes());
                                        let _ = writer.flush();
                                    }
                                } else if let Some(rest) =
                                    subj.strip_prefix("$JS.API.CONSUMER.MSG.NEXT.")
                                    && let Some(inbox) = reply
                                    && let Some(sid) = subs.get(inbox).cloned()
                                {
                                    let mut segs = rest.split('.');
                                    let stream_name = segs.next().unwrap_or("");
                                    let consumer = segs.next().unwrap_or("c1");
                                    let req_batch = std::str::from_utf8(body)
                                        .ok()
                                        .and_then(|s| json::parse(s).ok())
                                        .and_then(|v| v.get("batch").and_then(|x| x.as_u64()))
                                        .unwrap_or(1)
                                        as usize;

                                    let pulled: Vec<(u64, u64, Vec<u8>, usize)> = {
                                        let mut guard = streams_bg.lock().unwrap();
                                        let mut out = Vec::new();
                                        if let Some(st) = guard.get_mut(stream_name) {
                                            while out.len() < req_batch {
                                                let Some((seq, ts_ns, payload)) =
                                                    st.pending.pop_front()
                                                else {
                                                    break;
                                                };
                                                st.delivered
                                                    .insert(seq, (ts_ns, payload.clone()));
                                                let rem = st.pending.len();
                                                out.push((seq, ts_ns, payload, rem));
                                            }
                                        }
                                        out
                                    };

                                    for (seq, ts_ns, payload, rem) in &pulled {
                                        let ack_reply = format!(
                                            "$JS.ACK.{stream_name}.{consumer}.1.{seq}.{seq}.{ts_ns}.{rem}"
                                        );
                                        let hdr = format!(
                                            "MSG telemetry.spans {sid} {ack_reply} {}\r\n",
                                            payload.len()
                                        );
                                        let _ = writer.write_all(hdr.as_bytes());
                                        let _ = writer.write_all(payload);
                                        let _ = writer.write_all(b"\r\n");
                                    }
                                    if pulled.len() < req_batch {
                                        let hdr = "NATS/1.0 404 No Messages\r\n\r\n";
                                        let hmsg = format!(
                                            "HMSG {inbox} {sid} {} {}\r\n{hdr}\r\n",
                                            hdr.len(),
                                            hdr.len()
                                        );
                                        let _ = writer.write_all(hmsg.as_bytes());
                                    }
                                    let _ = writer.flush();
                                }
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            streams,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockNatsBroker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(&self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn nats_source_def(source_id: &str, addr: &str, stream: &str, consumer: &str) -> StreamSourceDef {
    StreamSourceDef {
        source_id: source_id.into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::NatsJetStream {
            addr: addr.into(),
            stream: stream.into(),
            consumer: consumer.into(),
            subject_filter: None,
            auth_token: None,
            username: None,
            password: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3_000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    }
}

// ============================================================================
// 1. Compressed Kafka Fetches > 16 MiB (3,000 x 8.3 KiB) across Zstd/Gzip/LZ4
// ============================================================================

#[test]
fn kafka_compressed_fetch_exceeding_16mib_zstd_gzip_lz4_ingests_all_3000_records() {
    let padding = "a".repeat(8_200);
    // Test multi-batch compressed fetches for all three codecs (gzip=1, lz4=3, zstd=4)
    // AND a single oversized compressed zstd batch containing all 3,000 x 8.3 KiB records.
    let cases: [(&str, u8, usize); 4] = [
        ("gzip_multi", 1, 100),
        ("lz4_multi", 3, 100),
        ("zstd_multi", 4, 100),
        ("zstd_single", 4, 3_000),
    ];

    for (label, codec, per_batch) in cases {
        let total_records = 3_000usize;
        let mut batches = Vec::new();
        let mut total_wire = 0usize;
        let mut base = 0i64;
        while (base as usize) < total_records {
            let count = per_batch.min(total_records - base as usize);
            let mut raw = Vec::new();
            for j in 0..count {
                let id = base + j as i64;
                let payload = format!(
                    r#"{{"name":"{label}_{id}","start_ns":{},"attributes":{{"pad":"{padding}"}}}}"#,
                    1_700_000_000_000_000_000u64 + id as u64
                );
                raw.extend_from_slice(&encode_v2_record(j as i32, payload.as_bytes()));
            }
            let wire = build_compressed_v2_batch(
                base,
                count as i32,
                (count - 1) as i32,
                codec,
                &raw,
            );
            total_wire += wire.len();
            batches.push(MockKafkaBatch {
                last_offset: base + count as i64 - 1,
                wire,
            });
            base += count as i64;
        }
        assert!(
            total_wire < 1024 * 1024,
            "{label}: compressed wire ({total_wire}B) must fit inside a 1 MiB Fetch response"
        );

        let broker = MockKafkaBroker::spawn(
            format!("topic_{label}"),
            batches,
            total_records as i64,
        );
        let dir = unique_temp_dir(label);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.set_allow_private_stream_brokers(true);
        db.register_stream_source(StreamSourceDef {
            source_id: format!("k_{label}"),
            tenant_id: "acme".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::Kafka {
                brokers: vec![broker.addr.clone()],
                topic: format!("topic_{label}"),
                partitions: vec![0],
                consumer_group: "cg_compressed".into(),
                sasl_plain: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 5_000,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: 1,
        })
        .unwrap();

        for poll_idx in 0..8 {
            let summary = db.poll_stream_sources_once().unwrap();
            assert!(
                summary.errors.is_empty(),
                "{label} poll #{poll_idx} stalled with errors: {:?}",
                summary.errors
            );
            if broker.committed.load(Ordering::Acquire) >= total_records as i64 {
                break;
            }
        }
        assert_eq!(
            broker.committed.load(Ordering::Acquire),
            total_records as i64,
            "{label}: broker committed offset must reach {total_records}"
        );
        assert_eq!(
            query_span_count(&db),
            total_records as i64,
            "{label}: all {total_records} compressed records (> 16 MiB decompressed) must ingest"
        );
        assert!(
            broker.fetch_calls.load(Ordering::Acquire) >= 2,
            "{label}: expected multi-poll incremental drain"
        );
        drop(db);
        drop(broker);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ============================================================================
// 2. Compressed Kafka Fetch with 150,000 Small Records (Zstd & LZ4)
// ============================================================================

#[test]
fn kafka_compressed_fetch_150k_small_records_zstd_and_lz4_ingests_all_without_stall() {
    let total_records = 150_000usize;
    for (label, codec) in [("zstd_150k", 4u8), ("lz4_150k", 3u8)] {
        let per_batch = 1_000usize;
        let mut batches = Vec::new();
        let mut total_wire = 0usize;
        for b in 0..(total_records / per_batch) {
            let base = (b * per_batch) as i64;
            let mut raw = Vec::new();
            for j in 0..per_batch {
                raw.extend_from_slice(&encode_v2_record(j as i32, br#"{"name":"m"}"#));
            }
            let wire = build_compressed_v2_batch(
                base,
                per_batch as i32,
                (per_batch - 1) as i32,
                codec,
                &raw,
            );
            total_wire += wire.len();
            batches.push(MockKafkaBatch {
                last_offset: base + per_batch as i64 - 1,
                wire,
            });
        }
        assert!(
            total_wire < 1024 * 1024,
            "{label}: 150k compressed wire ({total_wire}B) must fit inside a 1 MiB Fetch response"
        );

        let broker = MockKafkaBroker::spawn(
            format!("topic_{label}"),
            batches,
            total_records as i64,
        );
        let mut cat = StreamSourceCatalog::new();
        cat.register_source(StreamSourceDef {
            source_id: format!("k_{label}"),
            tenant_id: "acme".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::Kafka {
                brokers: vec![broker.addr.clone()],
                topic: format!("topic_{label}"),
                partitions: vec![0],
                consumer_group: "cg_150k".into(),
                sasl_plain: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 5_000,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: 1,
        })
        .unwrap();

        let mut ingested_total = 0usize;
        for _ in 0..6 {
            let batch = cat
                .poll_kafka_with_ingest(
                    &format!("k_{label}"),
                    0,
                    1024 * 1024,
                    None,
                    true,
                    None,
                    None,
                    |spans| {
                        ingested_total += spans.len();
                        Ok(())
                    },
                )
                .unwrap_or_else(|e| panic!("{label}: poll must not stall: {e}"));
            if batch.spans.is_empty() {
                break;
            }
        }
        assert_eq!(
            ingested_total, total_records,
            "{label}: all 150,000 small compressed records must ingest without stalling"
        );
        assert_eq!(
            broker.committed.load(Ordering::Acquire),
            total_records as i64
        );
        assert_eq!(
            cat.checkpoints().next_offset(&format!("k_{label}"), 0),
            Some(total_records as u64)
        );
    }
}

// ============================================================================
// 3. Decompression-Bomb Protection on Oversized Single Compressed Batch
// ============================================================================

#[test]
fn kafka_compressed_single_batch_decompression_bomb_rejected_without_oom() {
    // Part A (discriminating vs dev AND vs 64 MiB per-batch cap): a single VALID compressed
    // batch decompressing to ~70 MiB (7,000 x 10 KiB JSON spans in < 1 MiB Zstd) must stream
    // forward across bounded fetches and ingest all 7,000 records.
    {
        let padding = "p".repeat(10_000);
        let records = 7_000i32;
        let mut raw_recs = Vec::with_capacity(records as usize * 10_050);
        for j in 0..records {
            let val = format!(r#"{{"name":"big70_{j}","pad":"{padding}"}}"#);
            raw_recs.extend_from_slice(&encode_v2_record(j, val.as_bytes()));
        }
        assert!(raw_recs.len() > MAX_KAFKA_DECOMPRESSED_BATCH_BYTES);
        let big_wire = build_compressed_v2_batch(0, records, records - 1, 4, &raw_recs);
        assert!(big_wire.len() < 1024 * 1024);

        let broker_ok = MockKafkaBroker::spawn(
            "topic_big70".into(),
            vec![MockKafkaBatch {
                last_offset: i64::from(records - 1),
                wire: big_wire,
            }],
            i64::from(records),
        );
        let dir_ok = unique_temp_dir("kafka_big70");
        let db_ok = TrajectDb::open(DbConfig::new(&dir_ok)).unwrap();
        db_ok.set_allow_private_stream_brokers(true);
        db_ok
            .register_stream_source(StreamSourceDef {
                source_id: "k_big70".into(),
                tenant_id: "acme".into(),
                org_id: None,
                payload_format: PayloadFormat::Auto,
                kind: StreamSourceKind::Kafka {
                    brokers: vec![broker_ok.addr.clone()],
                    topic: "topic_big70".into(),
                    partitions: vec![0],
                    consumer_group: "cg_big70".into(),
                    sasl_plain: None,
                    use_tls: false,
                    tls_server_name: None,
                    timeout_ms: 10_000,
                    allow_private_endpoints_for_test: true,
                },
                enabled: true,
                created_ns: 1,
            })
            .unwrap();

        for _ in 0..10 {
            let s = db_ok.poll_stream_sources_once().unwrap();
            assert!(
                s.errors.is_empty(),
                "valid 70 MiB single compressed batch must not stall: {:?}",
                s.errors
            );
            if query_span_count(&db_ok) == i64::from(records) {
                break;
            }
        }
        assert_eq!(query_span_count(&db_ok), i64::from(records));
        assert_eq!(
            broker_ok.committed.load(Ordering::Acquire),
            i64::from(records)
        );
        drop(db_ok);
        drop(broker_ok);
        let _ = std::fs::remove_dir_all(&dir_ok);
    }

    // Part B: 66 MiB single valid-header record (> 16 MiB MAX_KAFKA_FRAME_BYTES) compressed into
    // < 64 KiB Zstd RecordBatch v2, AND a 140 x 1 MiB zero-record multi-batch bomb
    // (> 128 MiB MAX_KAFKA_DECOMPRESSED_FETCH_BYTES), must both be rejected with PayloadTooLarge
    // and mark the partition stalled without OOM.
    let bomb_val = vec![b'z'; 66 * 1024 * 1024];
    let bomb_rec = encode_v2_record(0, &bomb_val);
    let bomb_wire = build_compressed_v2_batch(0, 1, 0, 4, &bomb_rec);
    assert!(bomb_wire.len() < 64 * 1024);

    let one_mib = vec![0u8; 1024 * 1024];
    let empty_batch = build_compressed_v2_batch(0, 0, 10, 4, &one_mib);
    let mut multi_bomb = Vec::new();
    for _ in 0..140 {
        multi_bomb.extend_from_slice(&empty_batch);
    }

    for (label, wire) in [("single_rec_bomb", bomb_wire), ("multi_empty_bomb", multi_bomb)] {
        let broker = MockKafkaBroker::spawn(
            format!("topic_{label}"),
            vec![MockKafkaBatch {
                last_offset: 0,
                wire,
            }],
            1,
        );
        let dir = unique_temp_dir(label);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.set_allow_private_stream_brokers(true);
        db.register_stream_source(StreamSourceDef {
            source_id: format!("k_{label}"),
            tenant_id: "acme".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::Kafka {
                brokers: vec![broker.addr.clone()],
                topic: format!("topic_{label}"),
                partitions: vec![0],
                consumer_group: format!("cg_{label}"),
                sasl_plain: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 5_000,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: 1,
        })
        .unwrap();

        let summary = db.poll_stream_sources_once().unwrap();
        assert!(
            !summary.errors.is_empty(),
            "{label}: oversized compressed bomb must be rejected"
        );
        let err_text = &summary.errors[0].1;
        assert!(
            err_text.contains("MAX_KAFKA_"),
            "{label}: expected PayloadTooLarge limit error, got: {err_text}"
        );
        let sources = db.list_stream_sources(Some("acme")).unwrap();
        assert_eq!(
            sources[0].get("stalled").and_then(JsonValue::as_bool),
            Some(true),
            "{label}: rejected bomb must mark source stalled"
        );
        assert_eq!(query_span_count(&db), 0);
        assert_eq!(broker.committed.load(Ordering::Acquire), -1);

        drop(db);
        drop(broker);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ============================================================================
// 4. NATS Source Target Change (Re-POST same source_id -> different stream)
// ============================================================================

#[test]
fn nats_source_repost_target_change_resets_checkpoint_and_ingests_all_new_stream_messages() {
    let mut streams = HashMap::new();
    let mut stream_a = MockJsStream::new("2026-04-12T10:00:00Z", true);
    stream_a.push_idless_spans("a", 500, 1_700_000_000_000_000_000, 1_000);
    let mut stream_b = MockJsStream::new("2026-04-12T10:01:00Z", true);
    stream_b.push_idless_spans("b", 300, 1_700_000_000_000_000_000, 1_000);
    streams.insert("STREAM_A".to_string(), stream_a);
    streams.insert("STREAM_B".to_string(), stream_b);

    let broker = MockNatsBroker::spawn(streams);
    let dir = unique_temp_dir("nats_repost_target");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_allow_private_stream_brokers(true);

    // 1. Register source S pointing at STREAM_A and drain all 500 messages.
    db.register_stream_source(nats_source_def("nats_retarget", &broker.addr, "STREAM_A", "c1"))
        .unwrap();
    for _ in 0..5 {
        let s = db.poll_stream_sources_once().unwrap();
        assert!(s.errors.is_empty(), "STREAM_A poll errors: {:?}", s.errors);
        if query_span_count(&db) == 500 {
            break;
        }
    }
    assert_eq!(query_span_count(&db), 500);
    assert_eq!(
        broker.streams.lock().unwrap().get("STREAM_A").unwrap().acked_seqs.len(),
        500
    );

    // 2. Re-POST the SAME source_id pointing at STREAM_B (sequences 1..=300 < old checkpoint 501).
    db.register_stream_source(nats_source_def("nats_retarget", &broker.addr, "STREAM_B", "c1"))
        .unwrap();
    for _ in 0..5 {
        let s = db.poll_stream_sources_once().unwrap();
        assert!(s.errors.is_empty(), "STREAM_B poll errors: {:?}", s.errors);
        if broker
            .streams
            .lock()
            .unwrap()
            .get("STREAM_B")
            .unwrap()
            .pending
            .is_empty()
        {
            break;
        }
    }
    assert_eq!(
        broker.streams.lock().unwrap().get("STREAM_B").unwrap().acked_seqs.len(),
        300
    );
    assert_eq!(
        query_span_count(&db),
        800,
        "re-pointing source_id from STREAM_A to STREAM_B must ingest all 300 STREAM_B messages without stale-checkpoint drops or ID collisions"
    );

    drop(db);
    drop(broker);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 5. NATS Stream Delete & Recreate Under Same Name (Timestamp + STREAM.INFO)
// ============================================================================

#[test]
fn nats_stream_delete_and_recreate_same_name_resets_checkpoint_and_ingests_all_new_messages() {
    // Subtest A: Realistic broker timestamps advance across stream delete/recreate.
    {
        let mut streams = HashMap::new();
        let mut inc1 = MockJsStream::new("2026-04-12T10:00:00Z", true);
        inc1.push_idless_spans("inc1", 500, 1_700_000_000_000_000_000, 1_000);
        streams.insert("ORDERS".to_string(), inc1);

        let broker = MockNatsBroker::spawn(streams);
        let dir = unique_temp_dir("nats_recreate_ts");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.set_allow_private_stream_brokers(true);
        db.register_stream_source(nats_source_def("nats_orders", &broker.addr, "ORDERS", "c1"))
            .unwrap();

        for _ in 0..5 {
            let s = db.poll_stream_sources_once().unwrap();
            assert!(s.errors.is_empty(), "inc1 errors: {:?}", s.errors);
            if query_span_count(&db) == 500 {
                break;
            }
        }
        assert_eq!(query_span_count(&db), 500);

        // Delete & recreate stream ORDERS with 300 new messages (seq 1..=300 < old checkpoint 501).
        {
            let mut inc2 = MockJsStream::new("2026-04-12T10:05:00Z", true);
            inc2.push_idless_spans("inc2", 300, 1_700_000_010_000_000_000, 1_000);
            broker
                .streams
                .lock()
                .unwrap()
                .insert("ORDERS".to_string(), inc2);
        }

        for _ in 0..5 {
            let s = db.poll_stream_sources_once().unwrap();
            assert!(s.errors.is_empty(), "inc2 errors: {:?}", s.errors);
            if broker
                .streams
                .lock()
                .unwrap()
                .get("ORDERS")
                .unwrap()
                .pending
                .is_empty()
            {
                break;
            }
        }
        assert_eq!(
            query_span_count(&db),
            800,
            "all 300 messages from recreated ORDERS stream must ingest (not silently +ACKed below checkpoint 501)"
        );

        // Genuine redelivery of seq 1..=10 from incarnation 2 (same timestamps!) must still dedup.
        {
            let mut guard = broker.streams.lock().unwrap();
            let st = guard.get_mut("ORDERS").unwrap();
            for seq in 1..=10u64 {
                let (ts_ns, data) = st.delivered.get(&seq).unwrap().clone();
                st.pending.push_back((seq, ts_ns, data));
            }
        }
        let s = db.poll_stream_sources_once().unwrap();
        assert!(s.errors.is_empty());
        assert_eq!(
            query_span_count(&db),
            800,
            "redelivered messages from the same stream incarnation must stay deduplicated"
        );

        drop(db);
        drop(broker);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Subtest B: Even with zero message timestamps, STREAM.INFO last_seq/created detects recreate.
    {
        let mut streams = HashMap::new();
        let mut inc1 = MockJsStream::new("2026-04-12T10:00:00Z", true);
        inc1.push_idless_spans("z1", 500, 0, 0);
        streams.insert("ORDERS_INFO".to_string(), inc1);

        let broker = MockNatsBroker::spawn(streams);
        let dir = unique_temp_dir("nats_recreate_info");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.set_allow_private_stream_brokers(true);
        db.register_stream_source(nats_source_def(
            "nats_orders_info",
            &broker.addr,
            "ORDERS_INFO",
            "c1",
        ))
        .unwrap();

        for _ in 0..5 {
            let s = db.poll_stream_sources_once().unwrap();
            assert!(s.errors.is_empty(), "z1 errors: {:?}", s.errors);
            if query_span_count(&db) == 500 {
                break;
            }
        }
        assert_eq!(query_span_count(&db), 500);

        {
            let mut inc2 = MockJsStream::new("2026-04-12T10:05:00Z", true);
            inc2.push_idless_spans("z2", 120, 0, 0);
            broker
                .streams
                .lock()
                .unwrap()
                .insert("ORDERS_INFO".to_string(), inc2);
        }

        for _ in 0..5 {
            let s = db.poll_stream_sources_once().unwrap();
            assert!(s.errors.is_empty(), "z2 errors: {:?}", s.errors);
            if broker
                .streams
                .lock()
                .unwrap()
                .get("ORDERS_INFO")
                .unwrap()
                .pending
                .is_empty()
            {
                break;
            }
        }
        assert_eq!(
            query_span_count(&db),
            620,
            "STREAM.INFO sequence regression must detect stream recreate even with zero message timestamps"
        );

        drop(db);
        drop(broker);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ============================================================================
// 6. NATS DELETE + Re-Registration: No Deterministic-ID Collisions + Retry Idempotency
// ============================================================================

#[test]
fn nats_delete_and_reregister_idless_messages_no_deterministic_id_collision_and_retry_idempotency()
{
    let mut streams = HashMap::new();
    let mut stream_a = MockJsStream::new("2026-04-12T10:00:00Z", true);
    stream_a.push_idless_spans("reg1_a", 500, 1_700_000_000_000_000_000, 1_000);
    let mut stream_b = MockJsStream::new("2026-04-12T10:01:00Z", true);
    stream_b.push_idless_spans("reg2_b", 300, 1_700_000_001_000_000_000, 1_000);
    streams.insert("STREAM_A".to_string(), stream_a);
    streams.insert("STREAM_B".to_string(), stream_b);

    let broker = MockNatsBroker::spawn(streams);
    let dir = unique_temp_dir("nats_reregister_ids");

    // 1. Registration #1: source "nats_reuse" on STREAM_A ingests 500 id-less spans.
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_allow_private_stream_brokers(true);
    db.register_stream_source(nats_source_def("nats_reuse", &broker.addr, "STREAM_A", "c1"))
        .unwrap();
    for _ in 0..5 {
        let s = db.poll_stream_sources_once().unwrap();
        assert!(s.errors.is_empty(), "reg1 poll errors: {:?}", s.errors);
        if query_span_count(&db) == 500 {
            break;
        }
    }
    assert_eq!(query_span_count(&db), 500);

    // Within-registration retry determinism: redeliver seq 1..=25 of STREAM_A with identical
    // timestamps (simulating at-least-once broker retry) -> MUST remain strictly 500 rows.
    {
        let mut guard = broker.streams.lock().unwrap();
        let st = guard.get_mut("STREAM_A").unwrap();
        for seq in 1..=25u64 {
            let (ts_ns, data) = st.delivered.get(&seq).unwrap().clone();
            st.pending.push_back((seq, ts_ns, data));
        }
    }
    let s = db.poll_stream_sources_once().unwrap();
    assert!(s.errors.is_empty());
    assert_eq!(query_span_count(&db), 500);

    // 2. DELETE source "nats_reuse" and restart DB from disk to verify monotonic registration
    //    generation survives persistence across restarts.
    assert!(db.drop_stream_source("nats_reuse", "acme").unwrap());
    drop(db);

    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db2.set_allow_private_stream_brokers(true);

    // 3. Re-register SAME source_id "nats_reuse" on STREAM_B (seq 1..=300, id-less).
    db2.register_stream_source(nats_source_def("nats_reuse", &broker.addr, "STREAM_B", "c1"))
        .unwrap();
    for _ in 0..5 {
        let s = db2.poll_stream_sources_once().unwrap();
        assert!(s.errors.is_empty(), "reg2 poll errors: {:?}", s.errors);
        if broker
            .streams
            .lock()
            .unwrap()
            .get("STREAM_B")
            .unwrap()
            .pending
            .is_empty()
        {
            break;
        }
    }
    assert_eq!(
        query_span_count(&db2),
        800,
        "DELETE + re-registration on STREAM_B must not collide with STREAM_A deterministic IDs"
    );

    // 4. DELETE + re-register SAME source_id "nats_reuse" on the SAME stream name STREAM_B
    //    (recreated with 100 fresh id-less spans, seq 1..=100) -> monotonic registration_gen
    //    prevents collisions even when the target stream name is identical!
    assert!(db2.drop_stream_source("nats_reuse", "acme").unwrap());
    {
        let mut stream_b2 = MockJsStream::new("2026-04-12T10:05:00Z", true);
        stream_b2.push_idless_spans("reg3_b", 100, 1_700_000_005_000_000_000, 1_000);
        broker
            .streams
            .lock()
            .unwrap()
            .insert("STREAM_B".to_string(), stream_b2);
    }
    db2.register_stream_source(nats_source_def("nats_reuse", &broker.addr, "STREAM_B", "c1"))
        .unwrap();
    for _ in 0..4 {
        let s = db2.poll_stream_sources_once().unwrap();
        assert!(s.errors.is_empty(), "reg3 poll errors: {:?}", s.errors);
        if broker
            .streams
            .lock()
            .unwrap()
            .get("STREAM_B")
            .unwrap()
            .pending
            .is_empty()
        {
            break;
        }
    }
    assert_eq!(
        query_span_count(&db2),
        900,
        "DELETE + re-registration on the same stream name must still avoid deterministic-ID collisions"
    );

    // Verify within-registration retry determinism on registration #3: restart DB (keeping
    // stream_sources.tsof) and verify that a direct poll retry of seq 1..=10 keeps 900 rows.
    drop(db2);
    let db3 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db3.set_allow_private_stream_brokers(true);
    {
        let mut guard = broker.streams.lock().unwrap();
        let st = guard.get_mut("STREAM_B").unwrap();
        for seq in 1..=10u64 {
            let (ts_ns, data) = st.delivered.get(&seq).unwrap().clone();
            st.pending.push_back((seq, ts_ns, data));
        }
    }
    let s = db3.poll_stream_sources_once().unwrap();
    assert!(s.errors.is_empty());
    assert_eq!(
        query_span_count(&db3),
        900,
        "retrying messages within the same registration after restart must stay idempotent"
    );

    drop(db3);
    drop(broker);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nats_and_kafka_within_registration_crash_retry_keeps_identical_ids_while_reregister_changes_ids()
{
    // 1. NATS un-checkpointed retry (crash between WAL ingest and checkpoint/+ACK) MUST produce
    //    bit-for-bit identical deterministic (trace_id, span_id) pairs.
    let mut streams = HashMap::new();
    let mut s1 = MockJsStream::new("2026-04-12T11:00:00Z", true);
    s1.push_idless_spans("retry_a", 20, 1_700_000_000_000_000_000, 1_000);
    let mut s2 = MockJsStream::new("2026-04-12T11:01:00Z", true);
    s2.push_idless_spans("retry_b", 20, 1_700_000_001_000_000_000, 1_000);
    streams.insert("RETRY_A".to_string(), s1);
    streams.insert("RETRY_B".to_string(), s2);
    let nats_broker = MockNatsBroker::spawn(streams);

    let mut cat = StreamSourceCatalog::new();
    cat.register_source(nats_source_def("retry_src", &nats_broker.addr, "RETRY_A", "c1"))
        .unwrap();

    let mut first_try_ids: std::collections::BTreeMap<String, ([u8; 16], [u8; 8])> =
        std::collections::BTreeMap::new();
    let crash_res = cat.poll_nats_with_ingest(
        "retry_src",
        20,
        200_000_000,
        None,
        None,
        None,
        |spans| {
            first_try_ids = spans
                .iter()
                .map(|sp| (sp.name.clone(), (sp.trace_id.0, sp.span_id.0)))
                .collect();
            Err(trajectdb::error::DbError::Storage(
                "simulated crash after WAL ingest before +ACK".into(),
            ))
        },
    );
    assert!(crash_res.is_err());
    assert_eq!(first_try_ids.len(), 20);

    // Because poll_nats_with_ingest sent -NAK on ingest error, the broker redelivers the exact
    // same 20 messages (seq 1..=20) with no committed checkpoint.
    let mut second_try_ids: std::collections::BTreeMap<String, ([u8; 16], [u8; 8])> =
        std::collections::BTreeMap::new();
    let ok_batch = cat
        .poll_nats_with_ingest(
            "retry_src",
            20,
            200_000_000,
            None,
            None,
            None,
            |spans| {
                second_try_ids = spans
                    .iter()
                    .map(|sp| (sp.name.clone(), (sp.trace_id.0, sp.span_id.0)))
                    .collect();
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(ok_batch.spans.len(), 20);
    assert_eq!(
        first_try_ids, second_try_ids,
        "at-least-once retry within the SAME NATS registration must derive identical deterministic IDs"
    );

    // After DELETE + re-registration on RETRY_B, seq 1..=20 MUST derive completely disjoint IDs.
    assert!(cat.remove_source("retry_src"));
    cat.register_source(nats_source_def("retry_src", &nats_broker.addr, "RETRY_B", "c1"))
        .unwrap();
    let mut rereg_ids: Vec<([u8; 16], [u8; 8])> = Vec::new();
    cat.poll_nats_with_ingest(
        "retry_src",
        20,
        200_000_000,
        None,
        None,
        None,
        |spans| {
            rereg_ids = spans.iter().map(|sp| (sp.trace_id.0, sp.span_id.0)).collect();
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(rereg_ids.len(), 20);
    let prior_span_ids: std::collections::BTreeSet<[u8; 8]> =
        second_try_ids.values().map(|(_, s)| *s).collect();
    let prior_trace_ids: std::collections::BTreeSet<[u8; 16]> =
        second_try_ids.values().map(|(t, _)| *t).collect();
    for (tid, sid) in &rereg_ids {
        assert!(
            !prior_span_ids.contains(sid),
            "DELETE + re-registration must not collide on deterministic span_id"
        );
        assert!(
            !prior_trace_ids.contains(tid),
            "DELETE + re-registration must not collide on deterministic trace_id"
        );
    }

    // 2. Kafka DELETE + re-registration of same source_id on a new topic avoids LWW ID collision.
    let mk_kafka_broker = |topic: &str, prefix: &str| {
        let mut raw = Vec::new();
        for j in 0..25i32 {
            let body = format!(
                r#"{{"name":"{prefix}_{j}","start_ns":{}}}"#,
                1_700_000_000_000_000_000u64 + j as u64
            );
            raw.extend_from_slice(&encode_v2_record(j, body.as_bytes()));
        }
        let wire = build_compressed_v2_batch(0, 25, 24, 4, &raw);
        MockKafkaBroker::spawn(
            topic.to_string(),
            vec![MockKafkaBatch {
                last_offset: 24,
                wire,
            }],
            25,
        )
    };
    let k_broker_a = mk_kafka_broker("topic_a", "ka");
    let k_broker_b = mk_kafka_broker("topic_b", "kb");
    let dir = unique_temp_dir("kafka_reregister_ids");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_allow_private_stream_brokers(true);

    let mk_kafka_def = |addr: &str, topic: &str| StreamSourceDef {
        source_id: "k_reuse".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr.into()],
            topic: topic.into(),
            partitions: vec![0],
            consumer_group: "cg_reuse".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 5_000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    };

    db.register_stream_source(mk_kafka_def(&k_broker_a.addr, "topic_a"))
        .unwrap();
    let s1 = db.poll_stream_sources_once().unwrap();
    assert!(s1.errors.is_empty(), "kafka reg1 errors: {:?}", s1.errors);
    assert_eq!(query_span_count(&db), 25);

    assert!(db.drop_stream_source("k_reuse", "acme").unwrap());
    db.register_stream_source(mk_kafka_def(&k_broker_b.addr, "topic_b"))
        .unwrap();
    let s2 = db.poll_stream_sources_once().unwrap();
    assert!(s2.errors.is_empty(), "kafka reg2 errors: {:?}", s2.errors);
    assert_eq!(
        query_span_count(&db),
        50,
        "Kafka DELETE + re-registration on topic_b must not collide with topic_a deterministic IDs"
    );

    drop(db);
    drop(k_broker_a);
    drop(k_broker_b);
    drop(nats_broker);
    let _ = std::fs::remove_dir_all(&dir);
}

fn write_v112_catalog(path: &std::path::Path, sources: Vec<StreamSourceDef>, cps: Vec<(&str, i32, u64, u64)>) {
    let mut root = BTreeMap::new();
    root.insert("kind".into(), JsonValue::String("stream_catalog_v1".into()));
    root.insert(
        "sources".into(),
        JsonValue::Array(sources.into_iter().map(|s| s.to_json()).collect()),
    );
    let mut cp_arr = Vec::new();
    for (sid, part, next_offset, updated_ns) in cps {
        let mut cp = BTreeMap::new();
        cp.insert("next_offset".into(), JsonValue::Int(next_offset as i64));
        cp.insert("last_timestamp_ns".into(), JsonValue::Int(1_700_000_000_000_000_000));
        cp.insert("records_consumed".into(), JsonValue::Int(next_offset.saturating_sub(1) as i64));
        cp.insert("updated_ns".into(), JsonValue::Int(updated_ns as i64));
        let mut entry = BTreeMap::new();
        entry.insert("source_id".into(), JsonValue::String(sid.to_string()));
        entry.insert("partition".into(), JsonValue::Int(part as i64));
        entry.insert("checkpoint".into(), JsonValue::Object(cp));
        cp_arr.push(JsonValue::Object(entry));
    }
    root.insert("checkpoints".into(), JsonValue::Array(cp_arr));
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let raw = JsonValue::Object(root).to_canonical_string().into_bytes();
    save_sealed_envelope(
        path,
        OFFSET_STORE_MAGIC,
        b"trajectdb.streaming.offsets.v1",
        &raw,
        None,
        false,
    )
    .unwrap();
}

#[test]
fn nats_legacy_v112_checkpoint_revalidates_recreated_stream_even_past_old_seq() {
    // 2026-04-12T10:05:00Z in Unix nanoseconds.
    let recreate_ts_ns = 1_775_988_300_000_000_000u64;
    let old_cp_updated_ns = recreate_ts_ns - 300_000_000_000; // 10:00:00Z

    let mut streams = HashMap::new();
    // Recreated stream has 600 messages (last_seq = 600 > old checkpoint next_offset = 501).
    let mut recreated = MockJsStream::new("2026-04-12T10:05:00Z", true);
    recreated.push_idless_spans("leg_rec", 600, recreate_ts_ns, 1_000);
    streams.insert("LEGACY_REC".to_string(), recreated);

    // Subtest B: broker without timestamps (0), recreated stream shrank (last_seq = 300 < 500).
    let mut shrank = MockJsStream::new("2026-04-12T10:05:00Z", true);
    shrank.push_idless_spans("leg_shr", 300, 0, 0);
    streams.insert("LEGACY_SHR".to_string(), shrank);

    // Subtest C: genuine redelivery on un-recreated stream created BEFORE updated_ns.
    let mut same = MockJsStream::new("2026-04-12T10:00:00Z", true);
    same.last_seq = 600;
    for seq in 1..=10u64 {
        let body = format!(r#"{{"name":"same_{seq}","start_ns":{}}}"#, old_cp_updated_ns - 1_000 + seq)
            .into_bytes();
        same.pending.push_back((seq, old_cp_updated_ns - 1_000, body));
    }
    streams.insert("LEGACY_SAME".to_string(), same);

    let broker = MockNatsBroker::spawn(streams);
    let dir = unique_temp_dir("nats_legacy_v112");
    let catalog_path = dir.join("streaming").join("stream_sources.tsof");
    write_v112_catalog(
        &catalog_path,
        vec![
            nats_source_def("leg_rec", &broker.addr, "LEGACY_REC", "c1"),
            nats_source_def("leg_shr", &broker.addr, "LEGACY_SHR", "c1"),
            nats_source_def("leg_same", &broker.addr, "LEGACY_SAME", "c1"),
        ],
        vec![
            ("leg_rec", 0, 501, old_cp_updated_ns),
            ("leg_shr", 0, 501, old_cp_updated_ns),
            ("leg_same", 0, 501, old_cp_updated_ns + 60_000_000_000),
        ],
    );

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_allow_private_stream_brokers(true);
    for _ in 0..6 {
        let s = db.poll_stream_sources_once().unwrap();
        assert!(s.errors.is_empty(), "legacy poll errors: {:?}", s.errors);
        if query_span_count(&db) == 900 {
            break;
        }
    }
    assert_eq!(
        query_span_count(&db),
        900,
        "legacy v1.12.0 checkpoints must detect both recreated streams (600 + 300) without replaying the genuine redelivery (0)"
    );
    let reloaded = StreamSourceCatalog::load_from_path(&catalog_path, None).unwrap();
    assert_eq!(
        reloaded
            .checkpoints()
            .get("leg_same", 0)
            .and_then(|cp| cp.stream_created.as_deref()),
        Some("2026-04-12T10:00:00Z"),
        "legacy checkpoint must pin stream_created on first use even on a duplicate-only poll"
    );

    drop(db);
    drop(broker);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn consumer_only_repost_keeps_checkpoint_without_replay_kafka_and_nats() {
    let mut streams = HashMap::new();
    let mut st = MockJsStream::new("2026-04-12T10:00:00Z", true);
    st.push_idless_spans("c_only", 100, 1_700_000_000_000_000_000, 1_000);
    streams.insert("ORDERS".to_string(), st);
    let nats_broker = MockNatsBroker::spawn(streams);

    let mut raw = Vec::new();
    for j in 0..50i32 {
        let body = format!(r#"{{"name":"kc_{j}","start_ns":{}}}"#, 1_700_000_000_000_000_000u64 + j as u64);
        raw.extend_from_slice(&encode_v2_record(j, body.as_bytes()));
    }
    let k_broker = MockKafkaBroker::spawn(
        "topic_cg".into(),
        vec![MockKafkaBatch {
            last_offset: 49,
            wire: build_compressed_v2_batch(0, 50, 49, 4, &raw),
        }],
        50,
    );

    let dir = unique_temp_dir("consumer_only_repost");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_allow_private_stream_brokers(true);

    // 1. NATS: ingest 100 spans under consumer c_old, then re-POST changing only consumer -> c_new
    //    and redeliver seq 1..=100; checkpoint must stay intact and zero duplicates may be written.
    db.register_stream_source(nats_source_def("n_cg", &nats_broker.addr, "ORDERS", "c_old"))
        .unwrap();
    let s1 = db.poll_stream_sources_once().unwrap();
    assert!(s1.errors.is_empty());
    assert_eq!(query_span_count(&db), 100);

    {
        let mut guard = nats_broker.streams.lock().unwrap();
        let orders = guard.get_mut("ORDERS").unwrap();
        for seq in 1..=100u64 {
            let (ts_ns, data) = orders.delivered.get(&seq).unwrap().clone();
            orders.pending.push_back((seq, ts_ns, data));
        }
    }
    db.register_stream_source(nats_source_def("n_cg", &nats_broker.addr, "ORDERS", "c_new"))
        .unwrap();
    let s2 = db.poll_stream_sources_once().unwrap();
    assert!(s2.errors.is_empty());
    assert_eq!(query_span_count(&db), 100);
    assert_eq!(
        nats_broker.streams.lock().unwrap().get("ORDERS").unwrap().acked_seqs.len(),
        200,
        "redelivered messages below preserved checkpoint must be +ACKed as duplicates"
    );

    // 2. Kafka: ingest 50 spans under cg_old, then re-POST changing only consumer_group -> cg_new.
    let mk_kafka = |cg: &str| StreamSourceDef {
        source_id: "k_cg".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![k_broker.addr.clone()],
            topic: "topic_cg".into(),
            partitions: vec![0],
            consumer_group: cg.into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 5_000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    };
    db.register_stream_source(mk_kafka("cg_old")).unwrap();
    let s3 = db.poll_stream_sources_once().unwrap();
    assert!(s3.errors.is_empty());
    assert_eq!(query_span_count(&db), 150);

    // Reset mock broker committed offset to simulate a brand-new consumer group with no commit yet.
    k_broker.committed.store(-1, Ordering::Release);
    db.register_stream_source(mk_kafka("cg_new")).unwrap();
    let s4 = db.poll_stream_sources_once().unwrap();
    assert!(s4.errors.is_empty());
    assert_eq!(query_span_count(&db), 150);

    drop(db);
    drop(k_broker);
    drop(nats_broker);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v112_rollback_roundtrip_preserves_generations_and_avoids_id_collisions() {
    let mut streams = HashMap::new();
    let mut rb_a = MockJsStream::new("2026-04-12T10:00:00Z", true);
    rb_a.push_idless_spans("rba", 50, 1_700_000_000_000_000_000, 1_000);
    let mut rb_b = MockJsStream::new("2026-04-12T10:01:00Z", true);
    rb_b.push_idless_spans("rbb", 50, 1_700_000_001_000_000_000, 1_000);
    streams.insert("RB_A".to_string(), rb_a);
    streams.insert("RB_B".to_string(), rb_b);
    let broker = MockNatsBroker::spawn(streams);

    let dir = unique_temp_dir("v112_rollback_e2e");
    let catalog_path = dir.join("streaming").join("stream_sources.tsof");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_allow_private_stream_brokers(true);

    db.register_stream_source(nats_source_def("s_rb", &broker.addr, "RB_A", "c1"))
        .unwrap();
    assert!(db.poll_stream_sources_once().unwrap().errors.is_empty());
    assert_eq!(query_span_count(&db), 50);

    assert!(db.drop_stream_source("s_rb", "acme").unwrap());
    db.register_stream_source(nats_source_def("s_rb", &broker.addr, "RB_B", "c1"))
        .unwrap();
    assert!(db.poll_stream_sources_once().unwrap().errors.is_empty());
    assert_eq!(query_span_count(&db), 100);
    drop(db);

    // Simulate rollback to v1.12.0 rewriting stream_sources.tsof without generation/epoch fields
    // while leaving stream_generations.tsof intact.
    write_v112_catalog(
        &catalog_path,
        vec![nats_source_def("s_rb", &broker.addr, "RB_B", "c1")],
        vec![("s_rb", 0, 51, 1_700_000_002_000_000_000)],
    );

    // Roll forward: delete and re-register on recreated RB_B; generations must not reset to 1/2.
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db2.set_allow_private_stream_brokers(true);
    assert!(db2.drop_stream_source("s_rb", "acme").unwrap());
    {
        let mut rb_b2 = MockJsStream::new("2026-04-12T10:05:00Z", true);
        rb_b2.push_idless_spans("rbb2", 50, 1_700_000_005_000_000_000, 1_000);
        broker
            .streams
            .lock()
            .unwrap()
            .insert("RB_B".to_string(), rb_b2);
    }
    db2.register_stream_source(nats_source_def("s_rb", &broker.addr, "RB_B", "c1"))
        .unwrap();
    assert!(db2.poll_stream_sources_once().unwrap().errors.is_empty());
    assert_eq!(
        query_span_count(&db2),
        150,
        "rolling back to v1.12.0 and forward must preserve generation numbers so re-registered sources never collide"
    );

    drop(db2);
    drop(broker);
    let _ = std::fs::remove_dir_all(&dir);
}

fn write_v112_catalog_with_keyring(
    path: &std::path::Path,
    sources: Vec<StreamSourceDef>,
    cps: Vec<(&str, i32, u64, u64)>,
    keyring: Option<&KeyRing>,
) {
    let mut root = BTreeMap::new();
    root.insert("kind".into(), JsonValue::String("stream_catalog_v1".into()));
    root.insert(
        "sources".into(),
        JsonValue::Array(sources.into_iter().map(|s| s.to_json()).collect()),
    );
    let mut cp_arr = Vec::new();
    for (sid, part, next_offset, updated_ns) in cps {
        let mut cp = BTreeMap::new();
        cp.insert("next_offset".into(), JsonValue::Int(next_offset as i64));
        cp.insert("last_timestamp_ns".into(), JsonValue::Int(1_700_000_000_000_000_000));
        cp.insert("records_consumed".into(), JsonValue::Int(next_offset.saturating_sub(1) as i64));
        cp.insert("updated_ns".into(), JsonValue::Int(updated_ns as i64));
        let mut entry = BTreeMap::new();
        entry.insert("source_id".into(), JsonValue::String(sid.to_string()));
        entry.insert("partition".into(), JsonValue::Int(part as i64));
        entry.insert("checkpoint".into(), JsonValue::Object(cp));
        cp_arr.push(JsonValue::Object(entry));
    }
    root.insert("checkpoints".into(), JsonValue::Array(cp_arr));
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let raw = JsonValue::Object(root).to_canonical_string().into_bytes();
    save_sealed_envelope(
        path,
        OFFSET_STORE_MAGIC,
        b"trajectdb.streaming.offsets.v1",
        &raw,
        keyring,
        false,
    )
    .unwrap();
}

#[test]
fn open_succeeds_with_plaintext_or_retired_kid_sidecar() {
    let kr1 = KeyRing::new(1, [0x11; 32]);
    let kr2 = KeyRing::new(2, [0x22; 32]);

    // Case A: plaintext stream_generations.tsof alongside KMS-encrypted stream_sources.tsof
    // (e.g., rolled back to v1.12.0, enabled TDE, then rolled forward).
    let dir_a = unique_temp_dir("sidecar_plaintext_tde");
    let catalog_a = dir_a.join("streaming").join("stream_sources.tsof");
    let sidecar_a = dir_a.join("streaming").join("stream_generations.tsof");
    let src_a = nats_source_def("src_plain", "127.0.0.1:4222", "S_PLAIN", "c1");
    write_v112_catalog_with_keyring(&catalog_a, vec![src_a], vec![("src_plain", 0, 10, 1_000)], Some(&kr1));
    let mut sc_root = BTreeMap::new();
    sc_root.insert("kind".into(), JsonValue::String("stream_generations_v1".into()));
    sc_root.insert("next_registration_gen".into(), JsonValue::Int(7));
    sc_root.insert("registrations".into(), JsonValue::Object(BTreeMap::new()));
    sc_root.insert("stream_epochs".into(), JsonValue::Array(Vec::new()));
    save_sealed_envelope(
        &sidecar_a,
        OFFSET_STORE_MAGIC,
        b"trajectdb.streaming.generations.v1",
        &JsonValue::Object(sc_root.clone()).to_canonical_string().into_bytes(),
        None,
        false,
    )
    .unwrap();

    let mut cfg_a = DbConfig::new(&dir_a);
    cfg_a.key_ring = Some(kr1.clone());
    let db_a = TrajectDb::open(cfg_a).expect("open must succeed with plaintext sidecar under TDE");
    let srcs_a = db_a.list_stream_sources(Some("acme")).unwrap();
    assert_eq!(srcs_a.len(), 1);
    let reloaded_a = StreamSourceCatalog::load_from_path(&catalog_a, Some(&kr1)).unwrap();
    assert!(
        reloaded_a.next_registration_gen() > 1_000_000,
        "ignored plaintext sidecar must fall back to the monotonic floor"
    );
    drop(db_a);
    let _ = std::fs::remove_dir_all(&dir_a);

    // Case B: sidecar sealed under a retired KMS kid while catalog uses active kid 2.
    let dir_b = unique_temp_dir("sidecar_retired_kid");
    let catalog_b = dir_b.join("streaming").join("stream_sources.tsof");
    let sidecar_b = dir_b.join("streaming").join("stream_generations.tsof");
    let src_b = nats_source_def("src_ret", "127.0.0.1:4222", "S_RET", "c1");
    write_v112_catalog_with_keyring(&catalog_b, vec![src_b], vec![("src_ret", 0, 10, 1_000)], Some(&kr2));
    save_sealed_envelope(
        &sidecar_b,
        OFFSET_STORE_MAGIC,
        b"trajectdb.streaming.generations.v1",
        &JsonValue::Object(sc_root.clone()).to_canonical_string().into_bytes(),
        Some(&kr1),
        false,
    )
    .unwrap();

    let mut cfg_b = DbConfig::new(&dir_b);
    cfg_b.key_ring = Some(kr2.clone());
    let db_b = TrajectDb::open(cfg_b).expect("open must succeed with retired-kid sidecar");
    let srcs_b = db_b.list_stream_sources(Some("acme")).unwrap();
    assert_eq!(srcs_b.len(), 1);
    let reloaded_b = StreamSourceCatalog::load_from_path(&catalog_b, Some(&kr2)).unwrap();
    assert!(
        reloaded_b.next_registration_gen() > 1_000_000,
        "ignored retired-kid sidecar must fall back to the monotonic floor"
    );
    drop(db_b);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[test]
fn nats_sidecar_ahead_of_legacy_checkpoint_never_drops_recreated_stream() {
    // 2026-04-12T10:05:00Z in Unix nanoseconds.
    let recreate_ts_ns = 1_775_988_300_000_000_000u64;
    let old_cp_updated_ns = recreate_ts_ns - 300_000_000_000;

    let mut streams = HashMap::new();
    let mut recreated = MockJsStream::new("2026-04-12T10:05:00Z", true);
    recreated.push_idless_spans("crash_rec", 600, recreate_ts_ns, 1_000);
    streams.insert("ORDERS_CRASH".to_string(), recreated);
    let broker = MockNatsBroker::spawn(streams);

    let dir = unique_temp_dir("sidecar_ahead_crash");
    let catalog_path = dir.join("streaming").join("stream_sources.tsof");
    let sidecar_path = dir.join("streaming").join("stream_generations.tsof");
    let def = nats_source_def("crash_src", &broker.addr, "ORDERS_CRASH", "c1");
    let target_key = def.kind.target_key();

    // Catalog still has the legacy v1.12.0 checkpoint at next_offset = 501 (no stream_created).
    write_v112_catalog(
        &catalog_path,
        vec![def],
        vec![("crash_src", 0, 501, old_cp_updated_ns)],
    );

    // Sidecar reflects a staged recreate (epoch 1, next_offset 1, created = 2026-04-12T10:05:00Z)
    // as if a crash occurred between sidecar rename and catalog rename.
    let mut ep = BTreeMap::new();
    ep.insert("source_id".into(), JsonValue::String("crash_src".into()));
    ep.insert("partition".into(), JsonValue::Int(0));
    ep.insert("stream_epoch".into(), JsonValue::Int(1));
    ep.insert("stream_created".into(), JsonValue::String("2026-04-12T10:05:00Z".into()));
    ep.insert("stream_first_seq".into(), JsonValue::Int(1));
    ep.insert("next_offset".into(), JsonValue::Int(1));
    ep.insert("updated_ns".into(), JsonValue::Int((recreate_ts_ns + 1_000) as i64));
    ep.insert("target_key".into(), JsonValue::String(target_key));
    let mut sc_root = BTreeMap::new();
    sc_root.insert("kind".into(), JsonValue::String("stream_generations_v1".into()));
    sc_root.insert("next_registration_gen".into(), JsonValue::Int(2));
    sc_root.insert("registrations".into(), JsonValue::Object(BTreeMap::new()));
    sc_root.insert("stream_epochs".into(), JsonValue::Array(vec![JsonValue::Object(ep)]));
    save_sealed_envelope(
        &sidecar_path,
        OFFSET_STORE_MAGIC,
        b"trajectdb.streaming.generations.v1",
        &JsonValue::Object(sc_root.clone()).to_canonical_string().into_bytes(),
        None,
        false,
    )
    .unwrap();

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_allow_private_stream_brokers(true);
    for _ in 0..6 {
        let s = db.poll_stream_sources_once().unwrap();
        assert!(s.errors.is_empty(), "crash recovery poll errors: {:?}", s.errors);
        if query_span_count(&db) == 600 {
            break;
        }
    }
    assert_eq!(
        query_span_count(&db),
        600,
        "ahead sidecar must not backfill onto a mismatched legacy checkpoint and drop recreated messages"
    );
    let reloaded = StreamSourceCatalog::load_from_path(&catalog_path, None).unwrap();
    assert!(
        reloaded
            .checkpoints()
            .get("crash_src", 0)
            .unwrap()
            .stream_epoch
            >= 2,
        "recreated stream epoch must advance past the sidecar high-water mark (1)"
    );

    drop(db);
    drop(broker);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nats_legacy_checkpoint_stream_info_timeout_naks_and_sets_recoverable_error() {
    let old_cp_updated_ns = 1_775_988_000_000_000_000u64;
    let mut streams = HashMap::new();
    let mut st = MockJsStream::new("2026-04-12T10:05:00Z", false);
    st.push_idless_spans("to_rec", 10, 0, 0);
    streams.insert("ORDERS_TO".to_string(), st);
    let broker = MockNatsBroker::spawn(streams);

    let dir = unique_temp_dir("legacy_probe_timeout");
    let catalog_path = dir.join("streaming").join("stream_sources.tsof");
    let mut def = nats_source_def("to_src", &broker.addr, "ORDERS_TO", "c1");
    if let StreamSourceKind::NatsJetStream {
        ref mut timeout_ms, ..
    } = def.kind
    {
        *timeout_ms = 300;
    }
    write_v112_catalog(
        &catalog_path,
        vec![def],
        vec![("to_src", 0, 501, old_cp_updated_ns)],
    );

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_allow_private_stream_brokers(true);

    let s1 = db.poll_stream_sources_once().unwrap();
    assert!(
        !s1.errors.is_empty(),
        "STREAM.INFO timeout on legacy checkpoint with suspected duplicates must return an error"
    );
    assert_eq!(query_span_count(&db), 0);
    {
        let guard = broker.streams.lock().unwrap();
        let orders = guard.get("ORDERS_TO").unwrap();
        assert!(
            orders.acked_seqs.is_empty(),
            "batch must not be +ACKed when STREAM.INFO times out: {:?}",
            orders.acked_seqs
        );
        assert_eq!(
            orders.pending.len(),
            10,
            "all 10 messages must remain unacknowledged/-NAKed for retry"
        );
    }
    let statuses = db.list_stream_sources(Some("acme")).unwrap();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].get("stalled").and_then(JsonValue::as_bool), Some(true));
    let err_msg = statuses[0]
        .get("last_error")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    assert!(
        err_msg.contains("cannot verify target identity"),
        "expected recoverable identity error in source status, got: {err_msg}"
    );

    // Once STREAM.INFO recovers, the next poll clears stalled status and ingests all 10 messages.
    broker
        .streams
        .lock()
        .unwrap()
        .get_mut("ORDERS_TO")
        .unwrap()
        .support_stream_info = true;
    let s2 = db.poll_stream_sources_once().unwrap();
    assert!(s2.errors.is_empty(), "recovery poll errors: {:?}", s2.errors);
    assert_eq!(query_span_count(&db), 10);
    let statuses_after = db.list_stream_sources(Some("acme")).unwrap();
    assert_eq!(
        statuses_after[0].get("stalled").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert!(matches!(
        statuses_after[0].get("last_error"),
        Some(JsonValue::Null)
    ));

    drop(db);
    drop(broker);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nats_recreated_stream_v112_rollback_roundtrip_restores_epoch_and_avoids_id_collision() {
    // 2026-04-12T10:00:00Z / 10:05:00Z / 10:10:00Z in Unix nanoseconds.
    let t0 = 1_775_988_000_000_000_000u64;
    let t1 = t0 + 300_000_000_000;
    let t2 = t0 + 600_000_000_000;

    let mut streams = HashMap::new();
    let mut orig = MockJsStream::new("2026-04-12T10:00:00Z", true);
    orig.push_idless_spans("orig", 100, t0, 1_000);
    streams.insert("ORDERS_RB_EP".to_string(), orig);
    let broker = MockNatsBroker::spawn(streams);

    let dir = unique_temp_dir("recreated_v112_epoch_rb");
    let catalog_path = dir.join("streaming").join("stream_sources.tsof");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_allow_private_stream_brokers(true);

    // 1. Ingest seq 1..=100 from the original stream incarnation (stream_epoch = 0).
    db.register_stream_source(nats_source_def("src_rb_ep", &broker.addr, "ORDERS_RB_EP", "c1"))
        .unwrap();
    assert!(db.poll_stream_sources_once().unwrap().errors.is_empty());
    assert_eq!(query_span_count(&db), 100);

    // 2. Delete & recreate ORDERS_RB_EP and ingest seq 1..=30 under stream_epoch = 1.
    {
        let mut rec1 = MockJsStream::new("2026-04-12T10:05:00Z", true);
        rec1.push_idless_spans("rec1", 30, t1, 1_000);
        broker
            .streams
            .lock()
            .unwrap()
            .insert("ORDERS_RB_EP".to_string(), rec1);
    }
    assert!(db.poll_stream_sources_once().unwrap().errors.is_empty());
    assert_eq!(query_span_count(&db), 130);
    let pre_rb = StreamSourceCatalog::load_from_path(&catalog_path, None).unwrap();
    let pre_cp = pre_rb.checkpoints().get("src_rb_ep", 0).unwrap();
    assert_eq!(pre_cp.stream_epoch, 1);
    assert_eq!(pre_cp.next_offset, 31);
    drop(db);

    // 3. Simulate a v1.12.0 rollback round trip that advances the checkpoint on the same recreated
    //    stream (consuming seq 31..=50 and rewriting stream_sources.tsof without stream_epoch or
    //    stream_created) while stream_generations.tsof retains stream_epoch = 1 from step 2.
    {
        let mut guard = broker.streams.lock().unwrap();
        let st = guard.get_mut("ORDERS_RB_EP").unwrap();
        st.push_idless_spans("rec1_v112", 20, t1 + 10_000_000_000, 1_000);
        st.pending.clear();
        st.push_idless_spans("rec1_post_rb", 30, t1 + 20_000_000_000, 1_000);
    }
    write_v112_catalog(
        &catalog_path,
        vec![nats_source_def("src_rb_ep", &broker.addr, "ORDERS_RB_EP", "c1")],
        vec![("src_rb_ep", 0, 51, t1 + 60_000_000_000)],
    );

    // 4. Roll forward and poll seq 51..=80 from the recreated stream. Restoring stream_epoch = 1
    //    from the sidecar prevents deterministic ID reuse against the deleted stream's epoch-0
    //    seq 51..=80 while still re-verifying stream_created via STREAM.INFO.
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db2.set_allow_private_stream_brokers(true);
    let s2 = db2.poll_stream_sources_once().unwrap();
    assert!(s2.errors.is_empty(), "post-rollback poll errors: {:?}", s2.errors);
    assert_eq!(
        query_span_count(&db2),
        160,
        "seq 51..=80 on the recreated stream after v1.12.0 rollback must keep stream_epoch = 1 and not collide with deleted epoch-0 spans"
    );
    let post_rb = StreamSourceCatalog::load_from_path(&catalog_path, None).unwrap();
    let post_cp = post_rb.checkpoints().get("src_rb_ep", 0).unwrap();
    assert_eq!(post_cp.stream_epoch, 1);
    assert_eq!(
        post_cp.stream_created.as_deref(),
        Some("2026-04-12T10:05:00Z")
    );
    assert_eq!(post_cp.next_offset, 81);

    // 5. A subsequent stream delete & recreate advances stream_epoch to 2 cleanly.
    {
        let mut rec2 = MockJsStream::new("2026-04-12T10:10:00Z", true);
        rec2.push_idless_spans("rec2", 20, t2, 1_000);
        broker
            .streams
            .lock()
            .unwrap()
            .insert("ORDERS_RB_EP".to_string(), rec2);
    }
    let s3 = db2.poll_stream_sources_once().unwrap();
    assert!(s3.errors.is_empty(), "second recreate poll errors: {:?}", s3.errors);
    assert_eq!(query_span_count(&db2), 180);
    let post_rec2 = StreamSourceCatalog::load_from_path(&catalog_path, None).unwrap();
    assert_eq!(
        post_rec2.checkpoints().get("src_rb_ep", 0).unwrap().stream_epoch,
        2
    );

    drop(db2);
    drop(broker);
    let _ = std::fs::remove_dir_all(&dir);
}
