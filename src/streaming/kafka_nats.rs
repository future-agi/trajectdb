//! Native Pure-Rust Zero-Crate Kafka Binary Wire Protocol, NATS Core & JetStream Client,
//! Stream Source Catalog, and Durable KMS-Encrypted Offset Checkpoint Store (`TSOF01`).
//!
//! Security guarantees:
//! - Strict SSRF + DNS-rebinding protection via [`crate::streaming::connect_validated_stream`]
//!   (private/loopback/link-local/metadata IPs blocked by default unless explicit
//!   `allow_private_endpoints_for_test` is enabled).
//! - Hard frame-size caps (`MAX_KAFKA_FRAME_BYTES = 16 MiB`, `MAX_NATS_LINE_BYTES = 64 KiB`,
//!   `MAX_NATS_PAYLOAD_BYTES = 16 MiB`) enforced BEFORE allocation to prevent OOM DoS.
//! - SASL PLAIN & NATS auth secrets held in [`SecretString`] (volatile-zeroized on drop,
//!   never emitted in `Debug` or `to_json()`), with fail-closed KMS AEAD encryption (`0600`)
//!   on disk whenever credentials are persisted.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{zeroize_bytes, KeyRing};
use crate::crypto::crc32c::crc32c;
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig};
use crate::error::{DbError, Result};
use crate::ingest::mcap::crc32_ieee;
use crate::ingest::otlp::{parse_otlp_json_value_with_id_flags, parse_otlp_protobuf_with_id_flags};
use crate::model::ids::now_unix_nanos;
use crate::model::span::Span;
use crate::streaming::{
    connect_endpoint, connect_validated_stream_with_deadline_cancel, load_sealed_envelope,
    parse_host_port, save_sealed_envelope, validate_endpoint_host_syntax_and_policy,
    EndpointConnectError, EndpointConnectParams, NetworkEndpointPolicy, SecretString,
    MAX_STREAMING_STATE_FILE_BYTES,
};

/// Hard upper bound on any single Kafka request or response wire frame (16 MiB).
pub const MAX_KAFKA_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound on any Kafka wire array length to prevent OOM bombs.
pub const MAX_KAFKA_ARRAY_LEN: usize = 100_000;
/// Hard upper bound on records decoded from a single Kafka RecordBatch.
pub const MAX_KAFKA_RECORDS_PER_BATCH: usize = 100_000;
/// Legacy per-batch decompression cap constant (64 MiB), retained for API compatibility.
///
/// The consumer fetch path ([`decode_record_batches_from`]) now stream-decodes RecordBatch v2
/// payloads record by record without buffering an entire decompressed batch in memory, bounded by
/// [`MAX_KAFKA_FRAME_BYTES`] (16 MiB) per returned record and
/// [`MAX_KAFKA_DECOMPRESSED_FETCH_BYTES`] (128 MiB) of total decompression work per fetch.
pub const MAX_KAFKA_DECOMPRESSED_BATCH_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound on total decompression work (bytes) done for one consumer fetch (128 MiB).
/// When reached after at least one record was decoded, the fetch returns the records so far and
/// the next poll resumes after them. A single batch whose decompressed prefix before emitting a
/// record (e.g., skipping committed records below `min_offset` or a zero-record bomb) exceeds
/// this limit fails with `PayloadTooLarge` and stalls the partition (`stalled: true`).
pub const MAX_KAFKA_DECOMPRESSED_FETCH_BYTES: usize = 128 * 1024 * 1024;

/// Hard upper bound on a single NATS control line (64 KiB).
pub const MAX_NATS_LINE_BYTES: usize = 64 * 1024;
/// Hard upper bound on a single NATS message payload (16 MiB).
pub const MAX_NATS_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound on non-data control frames consumed within a single NATS read operation.
pub const MAX_NATS_NON_DATA_FRAMES: usize = 64;

/// Binary magic header for durable offset checkpoint & stream source state (`TSOF01`).
pub const OFFSET_STORE_MAGIC: &[u8; 6] = b"TSOF01";
const OFFSET_STORE_AAD: &[u8] = b"trajectdb.streaming.offsets.v1";
const GENERATIONS_STORE_AAD: &[u8] = b"trajectdb.streaming.generations.v1";

/// Kafka `ListOffsets` timestamp sentinel for earliest available offset.
pub const KAFKA_OFFSET_EARLIEST: i64 = -2;
/// Kafka `ListOffsets` timestamp sentinel for latest (log-end) offset.
pub const KAFKA_OFFSET_LATEST: i64 = -1;

// Kafka API Keys
pub const KAFKA_API_PRODUCE: i16 = 0;
pub const KAFKA_API_FETCH: i16 = 1;
pub const KAFKA_API_LIST_OFFSETS: i16 = 2;
pub const KAFKA_API_METADATA: i16 = 3;
pub const KAFKA_API_OFFSET_COMMIT: i16 = 8;
pub const KAFKA_API_OFFSET_FETCH: i16 = 9;
pub const KAFKA_API_FIND_COORDINATOR: i16 = 10;
pub const KAFKA_API_SASL_HANDSHAKE: i16 = 17;
pub const KAFKA_API_API_VERSIONS: i16 = 18;
pub const KAFKA_API_SASL_AUTHENTICATE: i16 = 36;

// Kafka coordinator protocol error codes
const KAFKA_ERR_COORDINATOR_LOAD_IN_PROGRESS: i16 = 14;
const KAFKA_ERR_COORDINATOR_NOT_AVAILABLE: i16 = 15;
const KAFKA_ERR_NOT_COORDINATOR: i16 = 16;

const KAFKA_COORDINATOR_MAX_ATTEMPTS: usize = 5;
const KAFKA_COORDINATOR_BACKOFF_MS: [u64; 4] = [100, 150, 250, 400];

static NATS_INBOX_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Kafka Wire Primitives (Big-Endian + ZigZag Varint/Varlong)
// ============================================================================

/// Big-endian Kafka wire buffer builder.
#[derive(Debug, Default, Clone)]
pub struct KafkaWireWriter {
    buf: Vec<u8>,
}

impl KafkaWireWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn write_i8(&mut self, v: i8) {
        self.buf.push(v as u8);
    }

    #[inline]
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[inline]
    pub fn write_i16(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    #[inline]
    pub fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    #[inline]
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    #[inline]
    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_string(&mut self, s: &str) -> Result<()> {
        let len = i16::try_from(s.len())
            .map_err(|_| DbError::InvalidArgument("Kafka string exceeds i16::MAX bytes".into()))?;
        self.write_i16(len);
        self.buf.extend_from_slice(s.as_bytes());
        Ok(())
    }

    pub fn write_nullable_string(&mut self, s: Option<&str>) -> Result<()> {
        match s {
            Some(st) => self.write_string(st),
            None => {
                self.write_i16(-1);
                Ok(())
            }
        }
    }

    pub fn write_bytes(&mut self, b: &[u8]) -> Result<()> {
        let len = i32::try_from(b.len())
            .map_err(|_| DbError::PayloadTooLarge("Kafka bytes exceed i32::MAX".into()))?;
        self.write_i32(len);
        self.buf.extend_from_slice(b);
        Ok(())
    }

    pub fn write_nullable_bytes(&mut self, b: Option<&[u8]>) -> Result<()> {
        match b {
            Some(slice) => self.write_bytes(slice),
            None => {
                self.write_i32(-1);
                Ok(())
            }
        }
    }

    /// Encode Kafka signed zigzag varint (`i32`).
    #[inline]
    pub fn write_varint_i32(&mut self, v: i32) {
        let mut u = ((v << 1) ^ (v >> 31)) as u32;
        while u >= 0x80 {
            self.buf.push(((u as u8) & 0x7F) | 0x80);
            u >>= 7;
        }
        self.buf.push(u as u8);
    }

    /// Encode Kafka signed zigzag varlong (`i64`).
    #[inline]
    pub fn write_varlong_i64(&mut self, v: i64) {
        let mut u = ((v << 1) ^ (v >> 63)) as u64;
        while u >= 0x80 {
            self.buf.push(((u as u8) & 0x7F) | 0x80);
            u >>= 7;
        }
        self.buf.push(u as u8);
    }
}

/// Bounds-checked big-endian Kafka wire reader.
pub struct KafkaWireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> KafkaWireReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    pub fn pos(&self) -> usize {
        self.pos
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[inline]
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| DbError::Codec("Kafka wire offset overflow".into()))?;
        if end > self.data.len() {
            return Err(DbError::Codec(format!(
                "unexpected EOF reading {n} bytes from Kafka frame (remaining {})",
                self.remaining()
            )));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    pub fn read_i8(&mut self) -> Result<i8> {
        Ok(self.take(1)?[0] as i8)
    }

    #[inline]
    pub fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    #[inline]
    pub fn read_bool(&mut self) -> Result<bool> {
        Ok(self.read_u8()? != 0)
    }

    #[inline]
    pub fn read_i16(&mut self) -> Result<i16> {
        let b = self.take(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }

    #[inline]
    pub fn read_i32(&mut self) -> Result<i32> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    pub fn read_u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    pub fn read_i64(&mut self) -> Result<i64> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes(b.try_into().unwrap()))
    }

    pub fn read_string(&mut self) -> Result<String> {
        let len = self.read_i16()?;
        if len < 0 {
            return Err(DbError::Codec("unexpected null for non-nullable Kafka string".into()));
        }
        let raw = self.take(len as usize)?;
        std::str::from_utf8(raw)
            .map(|s| s.to_string())
            .map_err(|e| DbError::Codec(format!("invalid UTF-8 in Kafka string: {e}")))
    }

    pub fn read_nullable_string(&mut self) -> Result<Option<String>> {
        let len = self.read_i16()?;
        if len < 0 {
            return Ok(None);
        }
        let raw = self.take(len as usize)?;
        let s = std::str::from_utf8(raw)
            .map_err(|e| DbError::Codec(format!("invalid UTF-8 in Kafka nullable string: {e}")))?;
        Ok(Some(s.to_string()))
    }

    pub fn read_bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.read_i32()?;
        if len < 0 {
            return Err(DbError::Codec("unexpected null for non-nullable Kafka bytes".into()));
        }
        if (len as usize) > MAX_KAFKA_FRAME_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "Kafka bytes field ({len}) exceeds MAX_KAFKA_FRAME_BYTES"
            )));
        }
        Ok(self.take(len as usize)?.to_vec())
    }

    pub fn read_nullable_bytes(&mut self) -> Result<Option<Vec<u8>>> {
        let len = self.read_i32()?;
        if len < 0 {
            return Ok(None);
        }
        if (len as usize) > MAX_KAFKA_FRAME_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "Kafka nullable bytes field ({len}) exceeds MAX_KAFKA_FRAME_BYTES"
            )));
        }
        Ok(Some(self.take(len as usize)?.to_vec()))
    }

    pub fn read_array_len(&mut self) -> Result<usize> {
        let n = self.read_i32()?;
        if n <= 0 {
            return Ok(0);
        }
        let u = n as usize;
        if u > MAX_KAFKA_ARRAY_LEN {
            return Err(DbError::PayloadTooLarge(format!(
                "Kafka array length {u} exceeds cap {MAX_KAFKA_ARRAY_LEN}"
            )));
        }
        Ok(u)
    }

    /// Decode Kafka signed zigzag varint (`i32`).
    #[inline]
    pub fn read_varint_i32(&mut self) -> Result<i32> {
        let mut u: u32 = 0;
        let mut shift: u32 = 0;
        loop {
            let b = self.read_u8()?;
            if shift >= 32 || (shift == 28 && (b & 0x7F) > 0x0F) {
                return Err(DbError::Codec("Kafka varint i32 overflow".into()));
            }
            u |= ((b & 0x7F) as u32) << shift;
            if (b & 0x80) == 0 {
                return Ok(((u >> 1) as i32) ^ (-((u & 1) as i32)));
            }
            shift += 7;
        }
    }

    /// Decode Kafka signed zigzag varlong (`i64`).
    #[inline]
    pub fn read_varlong_i64(&mut self) -> Result<i64> {
        let mut u: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            let b = self.read_u8()?;
            if shift >= 64 || (shift == 63 && (b & 0x7F) > 1) {
                return Err(DbError::Codec("Kafka varlong i64 overflow".into()));
            }
            u |= ((b & 0x7F) as u64) << shift;
            if (b & 0x80) == 0 {
                return Ok(((u >> 1) as i64) ^ (-((u & 1) as i64)));
            }
            shift += 7;
        }
    }
}

// ============================================================================
// Kafka RecordBatch v2 & MessageSet v0/v1 Codec
// ============================================================================

/// Kafka record header key/value pair (RecordBatch v2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaRecordHeader {
    pub key: String,
    pub value: Option<Vec<u8>>,
}

/// Decoded Kafka record from either RecordBatch v2 (magic 2) or MessageSet v0/v1 (magic 0/1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaRecord {
    pub offset: i64,
    pub timestamp_ms: i64,
    pub key: Option<Vec<u8>>,
    pub value: Option<Vec<u8>>,
    pub headers: Vec<KafkaRecordHeader>,
}

/// Outbound record input for [`encode_record_batch_v2`] and [`KafkaWireClient::produce`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaProduceRecord {
    pub key: Option<Vec<u8>>,
    pub value: Option<Vec<u8>>,
    pub timestamp_ms: Option<i64>,
    pub headers: Vec<KafkaRecordHeader>,
}

/// Encode a spec-exact Kafka RecordBatch v2 (magic = 2) with hardware-accelerated CRC32C.
pub fn encode_record_batch_v2(
    base_offset: i64,
    records: &[KafkaProduceRecord],
) -> Result<Vec<u8>> {
    encode_record_batch_v2_with_codec(base_offset, records, 0)
}

/// Encode a Kafka RecordBatch v2 with explicit compression codec:
/// `0` = None, `1` = Gzip, `2` = Snappy (Xerial framing), `3` = LZ4 Frame, `4` = Zstd.
pub fn encode_record_batch_v2_with_codec(
    base_offset: i64,
    records: &[KafkaProduceRecord],
    codec: u8,
) -> Result<Vec<u8>> {
    if codec > 4 {
        return Err(DbError::InvalidArgument(format!(
            "unsupported Kafka RecordBatch v2 compression codec {codec} (expected 0..=4)"
        )));
    }
    if records.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot encode empty Kafka RecordBatch v2".into(),
        ));
    }
    if records.len() > MAX_KAFKA_RECORDS_PER_BATCH {
        return Err(DbError::PayloadTooLarge(format!(
            "Kafka RecordBatch count {} exceeds limit {MAX_KAFKA_RECORDS_PER_BATCH}",
            records.len()
        )));
    }
    let now_ms = (now_unix_nanos() / 1_000_000) as i64;
    let base_ts = records[0].timestamp_ms.unwrap_or(now_ms);
    let mut max_ts = base_ts;

    let mut records_buf = KafkaWireWriter::with_capacity(records.len() * 64);
    let mut rec_body = KafkaWireWriter::with_capacity(128);
    for (idx, rec) in records.iter().enumerate() {
        let ts = rec.timestamp_ms.unwrap_or(base_ts);
        if ts > max_ts {
            max_ts = ts;
        }
        rec_body.buf.clear();
        rec_body.write_i8(0); // record attributes (unused)
        rec_body.write_varlong_i64(ts.saturating_sub(base_ts));
        rec_body.write_varint_i32(idx as i32);
        match &rec.key {
            Some(k) => {
                let kl = i32::try_from(k.len())
                    .map_err(|_| DbError::PayloadTooLarge("Kafka record key too large".into()))?;
                rec_body.write_varint_i32(kl);
                rec_body.write_raw(k);
            }
            None => rec_body.write_varint_i32(-1),
        }
        match &rec.value {
            Some(v) => {
                let vl = i32::try_from(v.len()).map_err(|_| {
                    DbError::PayloadTooLarge("Kafka record value too large".into())
                })?;
                rec_body.write_varint_i32(vl);
                rec_body.write_raw(v);
            }
            None => rec_body.write_varint_i32(-1),
        }
        let hc = i32::try_from(rec.headers.len())
            .map_err(|_| DbError::PayloadTooLarge("too many Kafka record headers".into()))?;
        rec_body.write_varint_i32(hc);
        for h in &rec.headers {
            let hkl = i32::try_from(h.key.len())
                .map_err(|_| DbError::PayloadTooLarge("Kafka header key too large".into()))?;
            rec_body.write_varint_i32(hkl);
            rec_body.write_raw(h.key.as_bytes());
            match &h.value {
                Some(hv) => {
                    let hvl = i32::try_from(hv.len()).map_err(|_| {
                        DbError::PayloadTooLarge("Kafka header value too large".into())
                    })?;
                    rec_body.write_varint_i32(hvl);
                    rec_body.write_raw(hv);
                }
                None => rec_body.write_varint_i32(-1),
            }
        }
        let body_len = i32::try_from(rec_body.buf.len())
            .map_err(|_| DbError::PayloadTooLarge("Kafka record exceeds i32::MAX".into()))?;
        records_buf.write_varint_i32(body_len);
        records_buf.write_raw(&rec_body.buf);
    }

    let raw_records_bytes = records_buf.into_bytes();
    let payload_bytes = match codec {
        0 => raw_records_bytes,
        1 => compress_kafka_gzip(&raw_records_bytes)?,
        2 => compress_kafka_snappy_xerial(&raw_records_bytes),
        3 => compress_kafka_lz4_frame(&raw_records_bytes),
        4 => zstd::stream::encode_all(raw_records_bytes.as_slice(), 3)
            .map_err(|e| DbError::Codec(format!("Kafka Zstd compress failed: {e}")))?,
        _ => unreachable!(),
    };
    // CRC covers attributes(2) + lastOffsetDelta(4) + baseTimestamp(8) + maxTimestamp(8)
    // + producerId(8) + producerEpoch(2) + baseSequence(4) + recordsCount(4) + payload_bytes
    let mut crc_region = KafkaWireWriter::with_capacity(40 + payload_bytes.len());
    crc_region.write_i16(i16::from(codec & 0x07)); // attributes: codec, CreateTime, non-transactional
    crc_region.write_i32((records.len() - 1) as i32); // lastOffsetDelta
    crc_region.write_i64(base_ts);
    crc_region.write_i64(max_ts);
    crc_region.write_i64(-1); // producerId
    crc_region.write_i16(-1); // producerEpoch
    crc_region.write_i32(-1); // baseSequence
    crc_region.write_i32(records.len() as i32);
    crc_region.write_raw(&payload_bytes);
    let crc_bytes = crc_region.into_bytes();

    let batch_len = 9usize
        .checked_add(crc_bytes.len())
        .ok_or_else(|| DbError::PayloadTooLarge("Kafka RecordBatch length overflow".into()))?;
    let total_len = 12usize
        .checked_add(batch_len)
        .ok_or_else(|| DbError::PayloadTooLarge("Kafka RecordBatch length overflow".into()))?;
    if total_len > MAX_KAFKA_FRAME_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "Kafka RecordBatch ({total_len} bytes) exceeds MAX_KAFKA_FRAME_BYTES"
        )));
    }
    let checksum = crc32c(&crc_bytes);

    let mut out = KafkaWireWriter::with_capacity(total_len);
    out.write_i64(base_offset);
    out.write_i32(batch_len as i32);
    out.write_i32(0); // partitionLeaderEpoch
    out.write_i8(2); // magic = 2 (RecordBatch v2)
    out.write_u32(checksum);
    out.write_raw(&crc_bytes);
    Ok(out.into_bytes())
}

/// Encode a legacy Kafka MessageSet v1 (magic = 1) with IEEE CRC32 (useful for v1 interop/tests).
pub fn encode_message_set_v1(
    base_offset: i64,
    records: &[KafkaProduceRecord],
) -> Result<Vec<u8>> {
    let now_ms = (now_unix_nanos() / 1_000_000) as i64;
    let mut out = KafkaWireWriter::new();
    for (idx, rec) in records.iter().enumerate() {
        let mut msg_body = KafkaWireWriter::new();
        msg_body.write_i8(1); // magic = 1
        msg_body.write_i8(0); // attributes = uncompressed
        msg_body.write_i64(rec.timestamp_ms.unwrap_or(now_ms));
        msg_body.write_nullable_bytes(rec.key.as_deref())?;
        msg_body.write_nullable_bytes(rec.value.as_deref())?;
        let body = msg_body.into_bytes();
        let crc = crc32_ieee(&body);
        let msg_size = i32::try_from(4 + body.len())
            .map_err(|_| DbError::PayloadTooLarge("Kafka MessageSet v1 entry too large".into()))?;
        out.write_i64(base_offset.saturating_add(idx as i64));
        out.write_i32(msg_size);
        out.write_u32(crc);
        out.write_raw(&body);
    }
    Ok(out.into_bytes())
}

/// Decode one or more Kafka RecordBatches (v2, magic = 2) and/or legacy MessageSets (v0/v1,
/// magic = 0/1) from raw `Fetch` partition record bytes, strictly verifying CRC32C / CRC32 and
/// enforcing cumulative record-count and decompressed-byte budgets across all batches to prevent
/// multi-batch Zstd zip-bomb OOM attacks.
pub fn decode_record_batches(raw: &[u8]) -> Result<Vec<KafkaRecord>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut total_records = 0usize;
    let mut total_decoded_bytes = 0usize;
    while pos < raw.len() {
        if raw.len() - pos < 12 {
            if !out.is_empty() {
                // Per Kafka Fetch spec, a trailing partial batch truncated by max_bytes is ignored.
                break;
            }
            return Err(DbError::Corruption("truncated Kafka batch header".into()));
        }
        let first_offset = i64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap());
        let len_i32 = i32::from_be_bytes(raw[pos + 8..pos + 12].try_into().unwrap());
        if len_i32 < 0 {
            return Err(DbError::Corruption(format!(
                "negative Kafka batch/message length {len_i32}"
            )));
        }
        let entry_len = 12usize
            .checked_add(len_i32 as usize)
            .ok_or_else(|| DbError::Corruption("Kafka batch length overflow".into()))?;
        if pos + entry_len > raw.len() {
            if !out.is_empty() {
                break;
            }
            return Err(DbError::Corruption(format!(
                "truncated Kafka batch payload: need {entry_len} bytes, have {}",
                raw.len() - pos
            )));
        }
        if entry_len < 17 {
            return Err(DbError::Corruption(
                "Kafka batch/message too short to contain magic byte".into(),
            ));
        }
        let magic = raw[pos + 16];
        match magic {
            2 => {
                decode_record_batch_v2_entry(
                    first_offset,
                    &raw[pos..pos + entry_len],
                    &mut out,
                    &mut total_records,
                    &mut total_decoded_bytes,
                )?;
            }
            0 | 1 => {
                decode_message_set_v0_v1_entry(
                    first_offset,
                    magic,
                    &raw[pos..pos + entry_len],
                    &mut out,
                    &mut total_records,
                    &mut total_decoded_bytes,
                )?;
            }
            other => {
                return Err(DbError::Corruption(format!(
                    "unsupported Kafka record magic byte {other}"
                )));
            }
        }
        pos += entry_len;
    }
    Ok(out)
}

/// Decode Kafka `Fetch` partition record bytes for a consumer that resumes at `min_offset`.
///
/// Unlike [`decode_record_batches`], RecordBatch v2 payloads are stream-decoded record by record
/// without buffering the entire decompressed batch in memory. Once returned records reach
/// [`MAX_KAFKA_RECORDS_PER_BATCH`] records or [`MAX_KAFKA_FRAME_BYTES`] bytes (or total
/// decompression work reaches [`MAX_KAFKA_DECOMPRESSED_FETCH_BYTES`]), decoding stops and returns
/// what it has. The caller commits up to the last returned offset and fetches again from the next
/// one. Records below `min_offset` (the start of a batch the broker re-sends) are skipped without
/// heap allocation and do not count toward the returned-record budget.
///
/// Decompression-bomb safety and remaining limits: peak returned-record memory is capped at
/// [`MAX_KAFKA_FRAME_BYTES`] (16 MiB), and total decompression work per call is capped at
/// [`MAX_KAFKA_DECOMPRESSED_FETCH_BYTES`] (128 MiB). A single record above
/// [`MAX_KAFKA_FRAME_BYTES`], a zero-record compressed bomb exceeding
/// [`MAX_KAFKA_DECOMPRESSED_FETCH_BYTES`], or a single batch whose decompressed prefix before
/// emitting the next record exceeds [`MAX_KAFKA_DECOMPRESSED_FETCH_BYTES`] fails with
/// `PayloadTooLarge` and stalls that partition (`stalled: true` in source status).
pub fn decode_record_batches_from(raw: &[u8], min_offset: i64) -> Result<Vec<KafkaRecord>> {
    decode_record_batches_resumable(raw, min_offset).map(|(records, _)| records)
}

/// [`decode_record_batches_from`] plus the number of records skipped below `min_offset`.
fn decode_record_batches_resumable(raw: &[u8], min_offset: i64) -> Result<(Vec<KafkaRecord>, usize)> {
    let decoded = decode_record_batches_resumable_filtered(raw, min_offset, None, &[])?;
    Ok((decoded.records, decoded.skipped_below_min))
}

struct DecodedFetchBatches {
    records: Vec<KafkaRecord>,
    skipped_below_min: usize,
    aborted_skipped: usize,
    highest_consumed_offset: Option<i64>,
}

fn decode_record_batches_resumable_filtered(
    raw: &[u8],
    min_offset: i64,
    read_committed_lso: Option<i64>,
    aborted_txs: &[KafkaAbortedTransaction],
) -> Result<DecodedFetchBatches> {
    let mut budget = ResumableDecodeBudget {
        min_offset,
        out: Vec::new(),
        emitted_bytes: 0,
        decompressed_work: 0,
        skipped_below_min: 0,
        aborted_skipped: 0,
        highest_consumed_offset: None,
        read_committed_lso,
        active_aborted: aborted_txs
            .iter()
            .map(|ab| (ab.producer_id, ab.first_offset))
            .collect(),
    };
    let mut pos = 0usize;
    while pos < raw.len() {
        if raw.len() - pos < 12 {
            if pos > 0 {
                break;
            }
            return Err(DbError::Corruption("truncated Kafka batch header".into()));
        }
        let first_offset = i64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap());
        let len_i32 = i32::from_be_bytes(raw[pos + 8..pos + 12].try_into().unwrap());
        if len_i32 < 0 {
            return Err(DbError::Corruption(format!(
                "negative Kafka batch/message length {len_i32}"
            )));
        }
        let entry_len = 12usize
            .checked_add(len_i32 as usize)
            .ok_or_else(|| DbError::Corruption("Kafka batch length overflow".into()))?;
        if pos + entry_len > raw.len() {
            // Per Kafka Fetch spec, a trailing partial batch truncated by max_bytes is ignored.
            if pos > 0 {
                break;
            }
            return Err(DbError::Corruption(format!(
                "truncated Kafka batch payload: need {entry_len} bytes, have {}",
                raw.len() - pos
            )));
        }
        if entry_len < 17 {
            return Err(DbError::Corruption(
                "Kafka batch/message too short to contain magic byte".into(),
            ));
        }
        let entry = &raw[pos..pos + entry_len];
        let more = match raw[pos + 16] {
            2 => decode_record_batch_v2_resumable(first_offset, entry, &mut budget)?,
            magic @ (0 | 1) => {
                decode_message_set_entry_resumable(first_offset, magic, entry, &mut budget)?
            }
            other => {
                return Err(DbError::Corruption(format!(
                    "unsupported Kafka record magic byte {other}"
                )));
            }
        };
        if !more {
            break;
        }
        pos += entry_len;
    }
    Ok(DecodedFetchBatches {
        records: budget.out,
        skipped_below_min: budget.skipped_below_min,
        aborted_skipped: budget.aborted_skipped,
        highest_consumed_offset: budget.highest_consumed_offset,
    })
}

struct ResumableDecodeBudget {
    min_offset: i64,
    out: Vec<KafkaRecord>,
    emitted_bytes: usize,
    decompressed_work: usize,
    skipped_below_min: usize,
    aborted_skipped: usize,
    highest_consumed_offset: Option<i64>,
    read_committed_lso: Option<i64>,
    active_aborted: Vec<(i64, i64)>,
}

impl ResumableDecodeBudget {
    fn note_consumed_offset(&mut self, offset: i64) {
        note_consumed_offset(
            &mut self.highest_consumed_offset,
            self.min_offset,
            self.read_committed_lso,
            offset,
        );
    }

    /// In `read_committed` mode, records at or above the last stable offset are not visible yet.
    fn is_past_lso(&self, offset: i64) -> bool {
        self.read_committed_lso.is_some_and(|lso| offset >= lso)
    }

    fn is_aborted(&self, producer_id: i64, offset: i64) -> bool {
        producer_id >= 0
            && self
                .active_aborted
                .iter()
                .any(|&(pid, first_off)| pid == producer_id && offset >= first_off)
    }

    fn close_aborted_at_marker(&mut self, producer_id: i64, marker_offset: i64) {
        if producer_id >= 0 {
            self.active_aborted
                .retain(|&(pid, first_off)| !(pid == producer_id && first_off <= marker_offset));
        }
    }

    /// Returns `Ok(false)` when the record does not fit in this fetch and decoding must stop;
    /// errors only when the record could never fit (nothing has been returned yet).
    fn admit(&mut self, record_bytes: usize) -> Result<bool> {
        let fits = self.out.len() < MAX_KAFKA_RECORDS_PER_BATCH
            && self.emitted_bytes.saturating_add(record_bytes) <= MAX_KAFKA_FRAME_BYTES;
        if fits {
            self.emitted_bytes = self.emitted_bytes.saturating_add(record_bytes);
            return Ok(true);
        }
        if self.out.is_empty() {
            return Err(DbError::PayloadTooLarge(format!(
                "single Kafka record ({record_bytes} bytes) exceeds MAX_KAFKA_FRAME_BYTES"
            )));
        }
        Ok(false)
    }
}

/// The one place that moves the consumed offset of a fetch: never back before `min_offset`, and in
/// `read_committed` mode never to the last stable offset (`lso`) or beyond it.
fn note_consumed_offset(
    highest: &mut Option<i64>,
    min_offset: i64,
    lso: Option<i64>,
    offset: i64,
) {
    if offset >= min_offset && lso.is_none_or(|lso| offset < lso) {
        *highest = Some(highest.map_or(offset, |cur| cur.max(offset)));
    }
}

/// Whether the control batch with these `records` ends its transaction with an abort. The key of a
/// control record is `version: i16, type: i16`, with type `0` for ABORT and `1` for COMMIT. A batch
/// whose marker was removed by compaction, and any other type, does not end an aborted range.
fn is_abort_marker(records: &[u8], records_count: i32) -> Result<bool> {
    if records_count == 0 {
        return Ok(false);
    }
    let mut r = KafkaWireReader::new(records);
    let _record_len = r.read_varint_i32()?;
    let _record_attributes = r.read_i8()?;
    let _timestamp_delta = r.read_varlong_i64()?;
    let _offset_delta = r.read_varint_i32()?;
    let key_len = r.read_varint_i32()?;
    if key_len < 4 {
        return Err(DbError::Corruption(format!(
            "invalid Kafka control record key length {key_len}"
        )));
    }
    let version = r.read_i16()?;
    if version < 0 {
        return Err(DbError::Corruption(format!(
            "invalid Kafka control record key version {version}"
        )));
    }
    Ok(r.read_i16()? == 0)
}

/// Chunked streaming reader for Xerial-framed Kafka Snappy payloads (`\x82SNAPPY\x00`).
struct XerialSnappyReader<'a> {
    src: &'a [u8],
    pos: usize,
    buf: Vec<u8>,
    read_pos: usize,
    max_bytes: usize,
    emitted: usize,
    done: bool,
    exceeded: bool,
}

impl<'a> XerialSnappyReader<'a> {
    fn new(src: &'a [u8], max_bytes: usize) -> Self {
        Self {
            src,
            pos: 16, // 8B magic + 4B version + 4B compat
            buf: Vec::new(),
            read_pos: 0,
            max_bytes,
            emitted: 0,
            done: false,
            exceeded: false,
        }
    }

    fn load_next_chunk(&mut self) -> io::Result<bool> {
        if self.done || self.pos >= self.src.len() {
            self.done = true;
            return Ok(false);
        }
        if self.pos + 4 > self.src.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated Kafka Xerial Snappy chunk length",
            ));
        }
        let clen = u32::from_be_bytes(self.src[self.pos..self.pos + 4].try_into().unwrap()) as usize;
        self.pos += 4;
        if self.pos.checked_add(clen).is_none_or(|end| end > self.src.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated Kafka Xerial Snappy chunk payload",
            ));
        }
        self.buf.clear();
        let rem = self.max_bytes.saturating_sub(self.emitted);
        match decompress_snappy_block(&self.src[self.pos..self.pos + clen], &mut self.buf, rem) {
            Ok(()) => {
                self.emitted = self.emitted.saturating_add(self.buf.len());
                self.pos += clen;
                self.read_pos = 0;
                Ok(true)
            }
            Err(DbError::PayloadTooLarge(m)) => {
                self.exceeded = true;
                Err(io::Error::new(io::ErrorKind::InvalidData, m))
            }
            Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
        }
    }
}

impl Read for XerialSnappyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.read_pos >= self.buf.len() {
            if !self.load_next_chunk()? {
                return Ok(0);
            }
        }
        let avail = &self.buf[self.read_pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.read_pos += n;
        Ok(n)
    }
}

/// Block-by-block streaming reader for standard LZ4 Frame Format (`0x184D2204`) payloads.
/// Keeps only the current block (plus a 64 KiB history window for dependent blocks) in RAM.
struct Lz4FrameReader<'a> {
    src: &'a [u8],
    pos: usize,
    b_indep: bool,
    has_block_checksum: bool,
    has_content_checksum: bool,
    buf: Vec<u8>,
    read_pos: usize,
    max_bytes: usize,
    emitted: usize,
    done: bool,
    exceeded: bool,
}

impl<'a> Lz4FrameReader<'a> {
    fn new(src: &'a [u8], max_bytes: usize) -> Result<Self> {
        if src.len() < 7 || src[..4] != [0x04, 0x22, 0x4D, 0x18] {
            return Err(DbError::Codec("invalid Kafka LZ4 frame magic".into()));
        }
        let flg = src[4];
        let version = (flg >> 6) & 0x03;
        if version != 1 {
            return Err(DbError::Codec(format!("unsupported LZ4 frame version {version}")));
        }
        let b_indep = (flg & 0x20) != 0;
        let has_block_checksum = (flg & 0x10) != 0;
        let has_content_size = (flg & 0x08) != 0;
        let has_content_checksum = (flg & 0x04) != 0;
        let has_dict_id = (flg & 0x01) != 0;
        let mut pos = 6usize;
        if has_content_size {
            if pos + 8 > src.len() {
                return Err(DbError::Codec("truncated LZ4 frame content size".into()));
            }
            let csize = u64::from_le_bytes(src[pos..pos + 8].try_into().unwrap());
            if csize > max_bytes as u64 {
                return Err(DbError::PayloadTooLarge(
                    "Kafka LZ4 frame declared content size exceeds MAX_KAFKA_DECOMPRESSED_FETCH_BYTES"
                        .into(),
                ));
            }
            pos += 8;
        }
        if has_dict_id {
            if pos + 4 > src.len() {
                return Err(DbError::Codec("truncated LZ4 frame dict id".into()));
            }
            pos += 4;
        }
        if pos >= src.len() {
            return Err(DbError::Codec("truncated LZ4 frame header checksum".into()));
        }
        pos += 1; // HC byte
        Ok(Self {
            src,
            pos,
            b_indep,
            has_block_checksum,
            has_content_checksum,
            buf: Vec::new(),
            read_pos: 0,
            max_bytes,
            emitted: 0,
            done: false,
            exceeded: false,
        })
    }

    fn load_next_block(&mut self) -> io::Result<bool> {
        if self.done {
            return Ok(false);
        }
        if self.pos + 4 > self.src.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated LZ4 frame block header",
            ));
        }
        let raw_blk_size = u32::from_le_bytes(self.src[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        if raw_blk_size == 0 {
            if self.has_content_checksum && self.pos + 4 > self.src.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated LZ4 frame content checksum",
                ));
            }
            self.done = true;
            return Ok(false);
        }
        let uncompressed = (raw_blk_size & 0x8000_0000) != 0;
        let blk_len = (raw_blk_size & 0x7fff_ffff) as usize;
        if self.pos.checked_add(blk_len).is_none_or(|e| e > self.src.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated LZ4 frame block payload",
            ));
        }
        let blk = &self.src[self.pos..self.pos + blk_len];
        self.pos += blk_len;
        if self.has_block_checksum {
            if self.pos + 4 > self.src.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated LZ4 frame block checksum",
                ));
            }
            self.pos += 4;
        }
        if self.b_indep {
            self.buf.clear();
        } else {
            let keep_drop = self.buf.len().saturating_sub(65_535);
            if keep_drop > 0 {
                self.buf.drain(..keep_drop);
            }
        }
        let prefix_len = self.buf.len();
        let rem = self.max_bytes.saturating_sub(self.emitted);
        if uncompressed {
            if blk.len() > rem {
                self.exceeded = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Kafka LZ4 batch exceeded MAX_KAFKA_DECOMPRESSED_FETCH_BYTES",
                ));
            }
            self.buf.extend_from_slice(blk);
        } else {
            let cap = prefix_len.saturating_add(rem);
            match decompress_lz4_raw_block(blk, &mut self.buf, cap) {
                Ok(()) => {}
                Err(DbError::PayloadTooLarge(m)) => {
                    self.exceeded = true;
                    return Err(io::Error::new(io::ErrorKind::InvalidData, m));
                }
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
            }
        }
        let produced = self.buf.len() - prefix_len;
        self.emitted = self.emitted.saturating_add(produced);
        self.read_pos = prefix_len;
        Ok(true)
    }
}

impl Read for Lz4FrameReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.read_pos >= self.buf.len() {
            if !self.load_next_block()? {
                return Ok(0);
            }
        }
        let avail = &self.buf[self.read_pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.read_pos += n;
        Ok(n)
    }
}

enum KafkaBatchStream<'a> {
    Raw(io::Cursor<&'a [u8]>),
    Gzip(Box<flate2::read::GzDecoder<&'a [u8]>>),
    SnappyXerial(XerialSnappyReader<'a>),
    SnappyRaw(io::Cursor<Vec<u8>>),
    Lz4(Lz4FrameReader<'a>),
    Zstd(zstd::stream::read::Decoder<'static, io::BufReader<&'a [u8]>>),
}

impl KafkaBatchStream<'_> {
    fn is_exceeded(&self) -> bool {
        match self {
            Self::Lz4(r) => r.exceeded,
            Self::SnappyXerial(r) => r.exceeded,
            _ => false,
        }
    }
}

impl Read for KafkaBatchStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Raw(r) => r.read(buf),
            Self::Gzip(r) => r.read(buf),
            Self::SnappyXerial(r) => r.read(buf),
            Self::SnappyRaw(r) => r.read(buf),
            Self::Lz4(r) => r.read(buf),
            Self::Zstd(r) => r.read(buf),
        }
    }
}

struct BoundedCountingReader<'a, 'b> {
    inner: KafkaBatchStream<'a>,
    decompressed_work: &'b mut usize,
    limit: usize,
    exceeded: bool,
    is_compressed: bool,
}

impl BoundedCountingReader<'_, '_> {
    fn is_exceeded(&self) -> bool {
        self.exceeded || self.inner.is_exceeded()
    }
}

impl Read for BoundedCountingReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.is_compressed {
            return self.inner.read(buf);
        }
        let rem = self.limit.saturating_sub(*self.decompressed_work);
        if rem == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n == 0 {
                return Ok(0);
            }
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Kafka batch decompression exceeded MAX_KAFKA_DECOMPRESSED_FETCH_BYTES",
            ));
        }
        let max_read = buf.len().min(rem);
        let n = self.inner.read(&mut buf[..max_read])?;
        *self.decompressed_work = self.decompressed_work.saturating_add(n);
        Ok(n)
    }
}

#[inline]
fn read_byte_tracked(r: &mut BoundedCountingReader<'_, '_>) -> Result<u8> {
    let mut b = [0u8; 1];
    match r.read_exact(&mut b) {
        Ok(()) => Ok(b[0]),
        Err(e) if r.is_exceeded() => Err(DbError::PayloadTooLarge(e.to_string())),
        Err(e) => Err(DbError::Codec(format!("unexpected EOF reading Kafka stream: {e}"))),
    }
}

fn read_varint_i32_tracked(
    r: &mut BoundedCountingReader<'_, '_>,
    bytes_read: &mut usize,
) -> Result<i32> {
    let mut u: u32 = 0;
    let mut shift: u32 = 0;
    loop {
        let b = read_byte_tracked(r)?;
        *bytes_read += 1;
        if shift >= 32 || (shift == 28 && (b & 0x7F) > 0x0F) {
            return Err(DbError::Codec("Kafka varint i32 overflow".into()));
        }
        u |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            return Ok(((u >> 1) as i32) ^ (-((u & 1) as i32)));
        }
        shift += 7;
    }
}

fn read_varlong_i64_tracked(
    r: &mut BoundedCountingReader<'_, '_>,
    bytes_read: &mut usize,
) -> Result<i64> {
    let mut u: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let b = read_byte_tracked(r)?;
        *bytes_read += 1;
        if shift >= 64 || (shift == 63 && (b & 0x7F) > 1) {
            return Err(DbError::Codec("Kafka varlong i64 overflow".into()));
        }
        u |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(((u >> 1) as i64) ^ (-((u & 1) as i64)));
        }
        shift += 7;
    }
}

fn skip_exact_bytes(r: &mut impl Read, mut remaining: usize) -> io::Result<()> {
    let mut scratch = [0u8; 8192];
    while remaining > 0 {
        let chunk = remaining.min(scratch.len());
        let n = r.read(&mut scratch[..chunk])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF skipping Kafka record body",
            ));
        }
        remaining -= n;
    }
    Ok(())
}

/// Returns `Ok(true)` when decoding may continue with the next batch.
fn decode_record_batch_v2_resumable(
    base_offset: i64,
    entry: &[u8],
    budget: &mut ResumableDecodeBudget,
) -> Result<bool> {
    if entry.len() < 61 {
        return Err(DbError::Corruption(format!(
            "Kafka RecordBatch v2 shorter than 61B header ({}B)",
            entry.len()
        )));
    }
    let stored_crc = u32::from_be_bytes(entry[17..21].try_into().unwrap());
    let crc_region = &entry[21..];
    let actual_crc = crc32c(crc_region);
    if actual_crc != stored_crc {
        return Err(DbError::Corruption(format!(
            "Kafka RecordBatch v2 CRC32C mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
        )));
    }
    let mut r = KafkaWireReader::new(crc_region);
    let attributes = r.read_i16()?;
    let last_offset_delta = r.read_i32()?;
    let base_timestamp = r.read_i64()?;
    let _max_timestamp = r.read_i64()?;
    let producer_id = r.read_i64()?;
    let _producer_epoch = r.read_i16()?;
    let _base_sequence = r.read_i32()?;
    let records_count = r.read_i32()?;
    if records_count < 0 {
        return Err(DbError::Corruption(format!(
            "invalid Kafka RecordBatch v2 recordsCount {records_count}"
        )));
    }
    let is_transactional = (attributes & 0x0010) != 0;
    let is_control = (attributes & 0x0020) != 0;
    let batch_last_offset = base_offset.saturating_add(i64::from(last_offset_delta.max(0)));
    // In read_committed mode (KIP-98), stop at last_stable_offset regardless of whether a batch
    // is transactional, since an open transaction at LSO gates visibility of all higher offsets.
    if budget.is_past_lso(base_offset) {
        return Ok(false);
    }
    let raw_records = &crc_region[r.pos()..];
    // Control batches (commit/abort markers, bit 5) contain no user data. Only an ABORT marker
    // closes the aborted range of its producer, so that a later committed transaction of the same
    // producer is kept. A COMMIT marker belongs to another transaction and closes nothing.
    if is_control {
        if budget.is_aborted(producer_id, base_offset)
            && is_abort_marker(raw_records, records_count)?
        {
            budget.close_aborted_at_marker(producer_id, base_offset);
        }
        budget.note_consumed_offset(batch_last_offset);
        return Ok(true);
    }
    // Skip transactional batches whose producer/offset falls in the broker's aborted list.
    if is_transactional && budget.is_aborted(producer_id, base_offset) {
        budget.aborted_skipped = budget.aborted_skipped.saturating_add(records_count as usize);
        budget.note_consumed_offset(batch_last_offset);
        return Ok(true);
    }
    if batch_last_offset < budget.min_offset {
        budget.skipped_below_min = budget.skipped_below_min.saturating_add(records_count as usize);
        return Ok(true);
    }
    // An empty batch without a payload has nothing to decompress, whatever codec it names.
    let codec = if records_count == 0 && raw_records.is_empty() {
        0
    } else {
        attributes & 0x0007
    };
    let rem_work = MAX_KAFKA_DECOMPRESSED_FETCH_BYTES.saturating_sub(budget.decompressed_work);
    if codec != 0 && rem_work == 0 {
        if budget.out.is_empty() {
            return Err(DbError::PayloadTooLarge(
                "Kafka fetch exceeded MAX_KAFKA_DECOMPRESSED_FETCH_BYTES before any record".into(),
            ));
        }
        return Ok(false);
    }
    const XERIAL_MAGIC: [u8; 8] = [0x82, b'S', b'N', b'A', b'P', b'P', b'Y', 0x00];
    let stream = match codec {
        0 => KafkaBatchStream::Raw(io::Cursor::new(raw_records)),
        1 => KafkaBatchStream::Gzip(Box::new(flate2::read::GzDecoder::new(raw_records))),
        2 if raw_records.len() >= 16 && raw_records[..8] == XERIAL_MAGIC => {
            KafkaBatchStream::SnappyXerial(XerialSnappyReader::new(raw_records, rem_work))
        }
        2 => match decompress_kafka_snappy(raw_records, rem_work) {
            Ok(buf) => KafkaBatchStream::SnappyRaw(io::Cursor::new(buf)),
            Err(DbError::PayloadTooLarge(_)) if !budget.out.is_empty() => return Ok(false),
            Err(e) => return Err(e),
        },
        3 => match Lz4FrameReader::new(raw_records, rem_work) {
            Ok(lz4) => KafkaBatchStream::Lz4(lz4),
            Err(DbError::PayloadTooLarge(_)) if !budget.out.is_empty() => return Ok(false),
            Err(e) => return Err(e),
        },
        4 => {
            let dec = zstd::stream::read::Decoder::new(raw_records)
                .map_err(|e| DbError::Codec(format!("Kafka Zstd init failed: {e}")))?;
            KafkaBatchStream::Zstd(dec)
        }
        other => {
            return Err(DbError::Codec(format!(
                "unsupported Kafka RecordBatch v2 compression codec {other}"
            )));
        }
    };
    let mut reader = BoundedCountingReader {
        inner: stream,
        decompressed_work: &mut budget.decompressed_work,
        limit: MAX_KAFKA_DECOMPRESSED_FETCH_BYTES,
        exceeded: false,
        is_compressed: codec != 0,
    };

    if records_count == 0 && codec != 0 {
        // Drain compressed zero-record batch so bomb caps still apply.
        let mut scratch = [0u8; 8192];
        loop {
            match reader.read(&mut scratch) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if reader.is_exceeded() => {
                    if !budget.out.is_empty() {
                        return Ok(false);
                    }
                    return Err(DbError::PayloadTooLarge(e.to_string()));
                }
                Err(e) => {
                    return Err(DbError::Codec(format!(
                        "Kafka compressed empty batch decode failed: {e}"
                    )));
                }
            }
        }
    }

    budget.out.reserve((records_count as usize).min(4096));
    for _ in 0..records_count {
        let mut _len_bytes = 0usize;
        let rec_len = match read_varint_i32_tracked(&mut reader, &mut _len_bytes) {
            Ok(v) => v,
            Err(DbError::PayloadTooLarge(_)) if !budget.out.is_empty() => return Ok(false),
            Err(e) => return Err(e),
        };
        if rec_len <= 0 {
            return Err(DbError::Corruption(format!(
                "corrupt Kafka v2 record length {rec_len}"
            )));
        }
        let rec_len_u = rec_len as usize;
        let mut hdr_bytes = 0usize;
        let _rec_attrs = match read_byte_tracked(&mut reader) {
            Ok(v) => {
                hdr_bytes += 1;
                v
            }
            Err(DbError::PayloadTooLarge(_)) if !budget.out.is_empty() => return Ok(false),
            Err(e) => return Err(e),
        };
        let ts_delta = match read_varlong_i64_tracked(&mut reader, &mut hdr_bytes) {
            Ok(v) => v,
            Err(DbError::PayloadTooLarge(_)) if !budget.out.is_empty() => return Ok(false),
            Err(e) => return Err(e),
        };
        let offset_delta = match read_varint_i32_tracked(&mut reader, &mut hdr_bytes) {
            Ok(v) => v,
            Err(DbError::PayloadTooLarge(_)) if !budget.out.is_empty() => return Ok(false),
            Err(e) => return Err(e),
        };
        if hdr_bytes > rec_len_u {
            return Err(DbError::Corruption(format!(
                "corrupt Kafka v2 record length {rec_len}: header exceeds body ({hdr_bytes} > {rec_len_u})"
            )));
        }
        let rem_body = rec_len_u - hdr_bytes;
        let offset = base_offset.saturating_add(i64::from(offset_delta));
        if budget.read_committed_lso.is_some_and(|lso| offset >= lso) {
            return Ok(false);
        }
        if offset < budget.min_offset {
            if let Err(e) = skip_exact_bytes(&mut reader, rem_body) {
                if reader.is_exceeded() {
                    if !budget.out.is_empty() {
                        return Ok(false);
                    }
                    return Err(DbError::PayloadTooLarge(e.to_string()));
                }
                return Err(DbError::Corruption(format!(
                    "truncated Kafka v2 record body while skipping: {e}"
                )));
            }
            budget.skipped_below_min += 1;
            continue;
        }
        if is_transactional
            && producer_id >= 0
            && budget
                .active_aborted
                .iter()
                .any(|&(pid, first_off)| pid == producer_id && offset >= first_off)
        {
            if let Err(e) = skip_exact_bytes(&mut reader, rem_body) {
                if reader.is_exceeded() {
                    if !budget.out.is_empty() {
                        return Ok(false);
                    }
                    return Err(DbError::PayloadTooLarge(e.to_string()));
                }
                return Err(DbError::Corruption(format!(
                    "truncated Kafka v2 record body while skipping aborted record: {e}"
                )));
            }
            budget.aborted_skipped += 1;
            note_consumed_offset(
                &mut budget.highest_consumed_offset,
                budget.min_offset,
                budget.read_committed_lso,
                offset,
            );
            continue;
        }
        let fits = budget.out.len() < MAX_KAFKA_RECORDS_PER_BATCH
            && budget.emitted_bytes.saturating_add(rec_len_u) <= MAX_KAFKA_FRAME_BYTES;
        if !fits {
            if budget.out.is_empty() {
                return Err(DbError::PayloadTooLarge(format!(
                    "single Kafka record ({rec_len_u} bytes) exceeds MAX_KAFKA_FRAME_BYTES"
                )));
            }
            return Ok(false);
        }
        budget.emitted_bytes = budget.emitted_bytes.saturating_add(rec_len_u);
        let mut body_tail = vec![0u8; rem_body];
        if rem_body > 0
            && let Err(e) = reader.read_exact(&mut body_tail)
        {
            if reader.is_exceeded() {
                if !budget.out.is_empty() {
                    return Ok(false);
                }
                return Err(DbError::PayloadTooLarge(e.to_string()));
            }
            return Err(DbError::Corruption(format!(
                "truncated Kafka v2 record body: {e}"
            )));
        }
        let mut r_rec = KafkaWireReader::new(&body_tail);
        let key_len = r_rec.read_varint_i32()?;
        let key = if key_len < 0 {
            None
        } else {
            let kl = key_len as usize;
            if kl > r_rec.remaining() {
                return Err(DbError::Corruption("Kafka v2 record key out of bounds".into()));
            }
            Some(r_rec.take(kl)?.to_vec())
        };
        let val_len = r_rec.read_varint_i32()?;
        let value = if val_len < 0 {
            None
        } else {
            let vl = val_len as usize;
            if vl > r_rec.remaining() {
                return Err(DbError::Corruption("Kafka v2 record value out of bounds".into()));
            }
            Some(r_rec.take(vl)?.to_vec())
        };
        let headers_count = r_rec.read_varint_i32()?;
        if headers_count < 0 || (headers_count as usize) > 1024 {
            return Err(DbError::Corruption(format!(
                "invalid Kafka v2 record headersCount {headers_count}"
            )));
        }
        let hc = headers_count as usize;
        let mut headers = Vec::with_capacity(hc.min(r_rec.remaining()));
        for _ in 0..hc {
            let hkl = r_rec.read_varint_i32()?;
            if hkl < 0 || (hkl as usize) > r_rec.remaining() {
                return Err(DbError::Corruption("Kafka v2 header key out of bounds".into()));
            }
            let hk_bytes = r_rec.take(hkl as usize)?;
            let hkey = std::str::from_utf8(hk_bytes)
                .map_err(|e| DbError::Codec(format!("invalid UTF-8 Kafka header key: {e}")))?
                .to_string();
            let hvl = r_rec.read_varint_i32()?;
            let hval = if hvl < 0 {
                None
            } else {
                if (hvl as usize) > r_rec.remaining() {
                    return Err(DbError::Corruption("Kafka v2 header value out of bounds".into()));
                }
                Some(r_rec.take(hvl as usize)?.to_vec())
            };
            headers.push(KafkaRecordHeader {
                key: hkey,
                value: hval,
            });
        }
        budget.out.push(KafkaRecord {
            offset,
            timestamp_ms: base_timestamp.saturating_add(ts_delta),
            key,
            value,
            headers,
        });
        note_consumed_offset(
            &mut budget.highest_consumed_offset,
            budget.min_offset,
            budget.read_committed_lso,
            offset,
        );
    }
    // Compacted topics can emit batches whose trailing (or all) offsets were removed by log
    // compaction while `batch_last_offset` advances the partition log. Once the entire batch
    // has been read without hitting `read_committed_lso` or the byte budget, advance the
    // consumed offset through `batch_last_offset` so the consumer never stalls re-fetching.
    budget.note_consumed_offset(batch_last_offset);
    Ok(true)
}

/// Returns `Ok(true)` when decoding may continue with the next entry.
fn decode_message_set_entry_resumable(
    offset: i64,
    magic: u8,
    entry: &[u8],
    budget: &mut ResumableDecodeBudget,
) -> Result<bool> {
    if offset < budget.min_offset {
        budget.skipped_below_min += 1;
        return Ok(true);
    }
    // Old messages carry no transaction, but an open transaction hides everything behind it.
    if budget.is_past_lso(offset) {
        return Ok(false);
    }
    if !budget.admit(entry.len())? {
        return Ok(false);
    }
    let (mut records, mut bytes) = (0usize, 0usize);
    decode_message_set_v0_v1_entry(offset, magic, entry, &mut budget.out, &mut records, &mut bytes)?;
    if let Some(last) = budget.out.last() {
        budget.note_consumed_offset(last.offset);
    }
    Ok(true)
}

fn decode_record_batch_v2_entry(
    base_offset: i64,
    entry: &[u8],
    out: &mut Vec<KafkaRecord>,
    total_records: &mut usize,
    total_decoded_bytes: &mut usize,
) -> Result<()> {
    if entry.len() < 61 {
        return Err(DbError::Corruption(format!(
            "Kafka RecordBatch v2 shorter than 61B header ({}B)",
            entry.len()
        )));
    }
    let stored_crc = u32::from_be_bytes(entry[17..21].try_into().unwrap());
    let crc_region = &entry[21..];
    let actual_crc = crc32c(crc_region);
    if actual_crc != stored_crc {
        return Err(DbError::Corruption(format!(
            "Kafka RecordBatch v2 CRC32C mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
        )));
    }
    let mut r = KafkaWireReader::new(crc_region);
    let attributes = r.read_i16()?;
    let _last_offset_delta = r.read_i32()?;
    let base_timestamp = r.read_i64()?;
    let _max_timestamp = r.read_i64()?;
    let _producer_id = r.read_i64()?;
    let _producer_epoch = r.read_i16()?;
    let _base_sequence = r.read_i32()?;
    let records_count = r.read_i32()?;
    if records_count < 0 || (records_count as usize) > MAX_KAFKA_RECORDS_PER_BATCH {
        return Err(DbError::Corruption(format!(
            "invalid Kafka RecordBatch v2 recordsCount {records_count}"
        )));
    }
    // Control batches (commit/abort markers, bit 5) contain no user data.
    if (attributes & 0x0020) != 0 {
        return Ok(());
    }
    let rc = records_count as usize;
    let remaining_records = MAX_KAFKA_RECORDS_PER_BATCH.saturating_sub(*total_records);
    if rc > remaining_records {
        return Err(DbError::PayloadTooLarge(format!(
            "cumulative Kafka decoded records ({}) exceeds MAX_KAFKA_RECORDS_PER_BATCH ({MAX_KAFKA_RECORDS_PER_BATCH})",
            total_records.saturating_add(rc)
        )));
    }

    let raw_records = &crc_region[r.pos()..];
    let remaining_bytes = MAX_KAFKA_FRAME_BYTES.saturating_sub(*total_decoded_bytes);
    let decompressed_owned: Vec<u8>;
    let records_slice: &[u8] = match attributes & 0x0007 {
        0 => {
            if raw_records.len() > remaining_bytes {
                return Err(DbError::PayloadTooLarge(
                    "cumulative Kafka RecordBatches exceed MAX_KAFKA_FRAME_BYTES".into(),
                ));
            }
            *total_decoded_bytes = total_decoded_bytes.saturating_add(raw_records.len());
            raw_records
        }
        1 => {
            let buf = decompress_kafka_gzip(raw_records, remaining_bytes)?;
            *total_decoded_bytes = total_decoded_bytes.saturating_add(buf.len());
            decompressed_owned = buf;
            &decompressed_owned
        }
        2 => {
            let buf = decompress_kafka_snappy(raw_records, remaining_bytes)?;
            *total_decoded_bytes = total_decoded_bytes.saturating_add(buf.len());
            decompressed_owned = buf;
            &decompressed_owned
        }
        3 => {
            let buf = decompress_kafka_lz4_frame(raw_records, remaining_bytes)?;
            *total_decoded_bytes = total_decoded_bytes.saturating_add(buf.len());
            decompressed_owned = buf;
            &decompressed_owned
        }
        4 => {
            let mut decoder = zstd::stream::read::Decoder::new(raw_records)
                .map_err(|e| DbError::Codec(format!("Kafka Zstd init failed: {e}")))?;
            let mut buf = Vec::new();
            decoder
                .by_ref()
                .take((remaining_bytes as u64).saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| DbError::Codec(format!("Kafka Zstd decompress failed: {e}")))?;
            if buf.len() > remaining_bytes {
                return Err(DbError::PayloadTooLarge(
                    "cumulative decompressed Kafka Zstd RecordBatches exceed MAX_KAFKA_FRAME_BYTES"
                        .into(),
                ));
            }
            *total_decoded_bytes = total_decoded_bytes.saturating_add(buf.len());
            decompressed_owned = buf;
            &decompressed_owned
        }
        codec => {
            return Err(DbError::Codec(format!(
                "unsupported Kafka RecordBatch v2 compression codec {codec}"
            )));
        }
    };

    let mut rr = KafkaWireReader::new(records_slice);
    // Bound pre-allocation strictly to both remaining wire bytes and a safe per-batch cap.
    out.reserve(rc.min(records_slice.len()).min(4096));
    for _ in 0..rc {
        let rec_len = rr.read_varint_i32()?;
        if rec_len < 0 || (rec_len as usize) > rr.remaining() {
            return Err(DbError::Corruption(format!(
                "corrupt Kafka v2 record length {rec_len}"
            )));
        }
        // Slice exact record body upfront so sub-parsing can never read past record boundary
        // or rewind the parent cursor into earlier records.
        let rec_slice = rr.take(rec_len as usize)?;
        let mut r_rec = KafkaWireReader::new(rec_slice);
        let _rec_attrs = r_rec.read_i8()?;
        let ts_delta = r_rec.read_varlong_i64()?;
        let offset_delta = r_rec.read_varint_i32()?;
        let key_len = r_rec.read_varint_i32()?;
        let key = if key_len < 0 {
            None
        } else {
            let kl = key_len as usize;
            if kl > r_rec.remaining() {
                return Err(DbError::Corruption("Kafka v2 record key out of bounds".into()));
            }
            Some(r_rec.take(kl)?.to_vec())
        };
        let val_len = r_rec.read_varint_i32()?;
        let value = if val_len < 0 {
            None
        } else {
            let vl = val_len as usize;
            if vl > r_rec.remaining() {
                return Err(DbError::Corruption(
                    "Kafka v2 record value out of bounds".into(),
                ));
            }
            Some(r_rec.take(vl)?.to_vec())
        };
        let headers_count = r_rec.read_varint_i32()?;
        if headers_count < 0 || (headers_count as usize) > 1024 {
            return Err(DbError::Corruption(format!(
                "invalid Kafka v2 record headersCount {headers_count}"
            )));
        }
        let hc = headers_count as usize;
        let mut headers = Vec::with_capacity(hc.min(r_rec.remaining()));
        for _ in 0..hc {
            let hkl = r_rec.read_varint_i32()?;
            if hkl < 0 || (hkl as usize) > r_rec.remaining() {
                return Err(DbError::Corruption("Kafka v2 header key out of bounds".into()));
            }
            let hk_bytes = r_rec.take(hkl as usize)?;
            let hkey = std::str::from_utf8(hk_bytes)
                .map_err(|e| DbError::Codec(format!("invalid UTF-8 Kafka header key: {e}")))?
                .to_string();
            let hvl = r_rec.read_varint_i32()?;
            let hval = if hvl < 0 {
                None
            } else {
                if (hvl as usize) > r_rec.remaining() {
                    return Err(DbError::Corruption(
                        "Kafka v2 header value out of bounds".into(),
                    ));
                }
                Some(r_rec.take(hvl as usize)?.to_vec())
            };
            headers.push(KafkaRecordHeader {
                key: hkey,
                value: hval,
            });
        }
        *total_records = total_records.saturating_add(1);
        out.push(KafkaRecord {
            offset: base_offset.saturating_add(offset_delta as i64),
            timestamp_ms: base_timestamp.saturating_add(ts_delta),
            key,
            value,
            headers,
        });
    }
    Ok(())
}

// ============================================================================
// Pure-Rust Kafka Compression Codecs (Gzip, Snappy Raw/Xerial, LZ4 Frame)
// ============================================================================

fn compress_kafka_gzip(raw: &[u8]) -> Result<Vec<u8>> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(raw)
        .map_err(|e| DbError::Codec(format!("Kafka Gzip compress write failed: {e}")))?;
    enc.finish()
        .map_err(|e| DbError::Codec(format!("Kafka Gzip compress finish failed: {e}")))
}

fn decompress_kafka_gzip(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let mut decoder = flate2::read::GzDecoder::new(raw);
    let mut buf = Vec::new();
    decoder
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| DbError::Codec(format!("Kafka Gzip decompress failed: {e}")))?;
    if buf.len() > max_bytes {
        return Err(DbError::PayloadTooLarge(
            "cumulative decompressed Kafka Gzip RecordBatches exceed MAX_KAFKA_FRAME_BYTES".into(),
        ));
    }
    Ok(buf)
}

/// Encode raw bytes as a valid Xerial Snappy stream (the exact framing format used by Apache Kafka
/// Java / librdkafka / Redpanda producers for codec 2).
fn compress_kafka_snappy_xerial(raw: &[u8]) -> Vec<u8> {
    const XERIAL_MAGIC: [u8; 8] = [0x82, b'S', b'N', b'A', b'P', b'P', b'Y', 0x00];
    let mut out = Vec::with_capacity(24 + raw.len());
    out.extend_from_slice(&XERIAL_MAGIC);
    out.extend_from_slice(&1u32.to_be_bytes()); // version = 1
    out.extend_from_slice(&1u32.to_be_bytes()); // compat version = 1
    // Encode a single valid raw Snappy block (varint len + literal chunks of <= 65536 bytes).
    let mut blk = Vec::with_capacity(raw.len() + 16);
    let mut n = raw.len() as u32;
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            blk.push(byte);
            break;
        }
        blk.push(byte | 0x80);
    }
    for chunk in raw.chunks(65_536) {
        let len_m1 = chunk.len() - 1;
        if len_m1 < 60 {
            blk.push((len_m1 as u8) << 2);
        } else if len_m1 <= 0xff {
            blk.push(60u8 << 2);
            blk.push(len_m1 as u8);
        } else {
            blk.push(61u8 << 2);
            blk.extend_from_slice(&(len_m1 as u16).to_le_bytes());
        }
        blk.extend_from_slice(chunk);
    }
    out.extend_from_slice(&(blk.len() as u32).to_be_bytes());
    out.extend_from_slice(&blk);
    out
}

/// Pure-Rust Snappy decompressor supporting both Xerial Snappy framing (`\x82SNAPPY\x00`, used by
/// Kafka Java/librdkafka/Redpanda) and raw unframed Snappy blocks.
fn decompress_kafka_snappy(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    const XERIAL_MAGIC: [u8; 8] = [0x82, b'S', b'N', b'A', b'P', b'P', b'Y', 0x00];
    let mut out = Vec::new();
    if raw.len() >= 16 && raw[..8] == XERIAL_MAGIC {
        let mut pos = 16usize; // 8B magic + 4B version + 4B compat
        while pos < raw.len() {
            if pos + 4 > raw.len() {
                return Err(DbError::Codec("truncated Kafka Xerial Snappy chunk length".into()));
            }
            let clen = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos.checked_add(clen).is_none_or(|end| end > raw.len()) {
                return Err(DbError::Codec("truncated Kafka Xerial Snappy chunk payload".into()));
            }
            decompress_snappy_block(&raw[pos..pos + clen], &mut out, max_bytes)?;
            pos += clen;
        }
        Ok(out)
    } else {
        decompress_snappy_block(raw, &mut out, max_bytes)?;
        Ok(out)
    }
}

fn decompress_snappy_block(src: &[u8], out: &mut Vec<u8>, max_bytes: usize) -> Result<()> {
    let mut pos = 0usize;
    let mut uncomp_len: u64 = 0;
    let mut shift = 0u32;
    loop {
        if pos >= src.len() || shift >= 35 {
            return Err(DbError::Codec("invalid Snappy uncompressed length varint".into()));
        }
        let b = src[pos];
        pos += 1;
        uncomp_len |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    let expected = usize::try_from(uncomp_len)
        .map_err(|_| DbError::PayloadTooLarge("Snappy length overflow".into()))?;
    let start_out = out.len();
    if start_out.checked_add(expected).is_none_or(|tot| tot > max_bytes) {
        return Err(DbError::PayloadTooLarge(
            "cumulative decompressed Kafka Snappy RecordBatches exceed MAX_KAFKA_FRAME_BYTES"
                .into(),
        ));
    }
    out.reserve(expected.min(65_536));

    while pos < src.len() {
        let tag = src[pos];
        pos += 1;
        match tag & 0x03 {
            0 => {
                // Literal
                let len_code = (tag >> 2) as usize;
                let lit_len = if len_code < 60 {
                    len_code + 1
                } else {
                    let nbytes = len_code - 59; // 1..=4
                    if pos + nbytes > src.len() {
                        return Err(DbError::Codec("truncated Snappy literal length".into()));
                    }
                    let mut v = 0usize;
                    for i in 0..nbytes {
                        v |= (src[pos + i] as usize) << (8 * i);
                    }
                    pos += nbytes;
                    v.checked_add(1)
                        .ok_or_else(|| DbError::Codec("Snappy literal length overflow".into()))?
                };
                if pos.checked_add(lit_len).is_none_or(|e| e > src.len()) {
                    return Err(DbError::Codec("truncated Snappy literal bytes".into()));
                }
                if out.len().saturating_add(lit_len) > start_out + expected {
                    return Err(DbError::Codec("Snappy literal exceeds declared uncompressed size".into()));
                }
                out.extend_from_slice(&src[pos..pos + lit_len]);
                pos += lit_len;
            }
            1 => {
                // Copy with 1-byte offset
                if pos >= src.len() {
                    return Err(DbError::Codec("truncated Snappy copy-1 offset".into()));
                }
                let copy_len = (((tag >> 2) & 0x07) as usize) + 4;
                let offset = (((tag >> 5) as usize) << 8) | (src[pos] as usize);
                pos += 1;
                snappy_apply_copy(out, start_out, expected, offset, copy_len)?;
            }
            2 => {
                // Copy with 2-byte offset
                if pos + 2 > src.len() {
                    return Err(DbError::Codec("truncated Snappy copy-2 offset".into()));
                }
                let copy_len = ((tag >> 2) as usize) + 1;
                let offset = u16::from_le_bytes(src[pos..pos + 2].try_into().unwrap()) as usize;
                pos += 2;
                snappy_apply_copy(out, start_out, expected, offset, copy_len)?;
            }
            _ => {
                // Copy with 4-byte offset
                if pos + 4 > src.len() {
                    return Err(DbError::Codec("truncated Snappy copy-4 offset".into()));
                }
                let copy_len = ((tag >> 2) as usize) + 1;
                let offset = u32::from_le_bytes(src[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                snappy_apply_copy(out, start_out, expected, offset, copy_len)?;
            }
        }
    }
    if out.len() - start_out != expected {
        return Err(DbError::Codec(format!(
            "Snappy block size mismatch: declared {expected}, decoded {}",
            out.len() - start_out
        )));
    }
    Ok(())
}

fn snappy_apply_copy(
    out: &mut Vec<u8>,
    start_out: usize,
    expected: usize,
    offset: usize,
    copy_len: usize,
) -> Result<()> {
    let produced = out.len() - start_out;
    if offset == 0 || offset > produced {
        return Err(DbError::Codec(format!(
            "invalid Snappy copy offset {offset} (produced={produced})"
        )));
    }
    if produced.saturating_add(copy_len) > expected {
        return Err(DbError::Codec("Snappy copy exceeds declared uncompressed size".into()));
    }
    for _ in 0..copy_len {
        let b = out[out.len() - offset];
        out.push(b);
    }
    Ok(())
}

/// Encode raw bytes into a valid standard LZ4 Frame (`0x184D2204`) for Kafka codec 3.
fn compress_kafka_lz4_frame(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + raw.len());
    out.extend_from_slice(&[0x04, 0x22, 0x4D, 0x18]); // LZ4 frame magic LE
    let flg: u8 = 0x60; // version=01, B.Indep=1, no checksums/content-size/dict
    let bd: u8 = 0x70; // max block size 4 MiB
    // xxHash32([flg, bd], seed=0) >> 8 & 0xff = 0x73 for (0x60, 0x70)
    out.push(flg);
    out.push(bd);
    out.push(0x73);
    for chunk in raw.chunks(4 * 1024 * 1024) {
        let hdr = (chunk.len() as u32) | 0x8000_0000; // uncompressed block flag
        out.extend_from_slice(&hdr.to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // EndMark
    out
}

/// Pure-Rust LZ4 Frame Format (`0x184D2204`) decompressor used by Apache Kafka / Redpanda codec 3.
fn decompress_kafka_lz4_frame(src: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    if src.len() < 7 || src[..4] != [0x04, 0x22, 0x4D, 0x18] {
        return Err(DbError::Codec("invalid Kafka LZ4 frame magic".into()));
    }
    let flg = src[4];
    let version = (flg >> 6) & 0x03;
    if version != 1 {
        return Err(DbError::Codec(format!("unsupported LZ4 frame version {version}")));
    }
    let has_block_checksum = (flg & 0x10) != 0;
    let has_content_size = (flg & 0x08) != 0;
    let has_content_checksum = (flg & 0x04) != 0;
    let has_dict_id = (flg & 0x01) != 0;
    let mut pos = 6usize; // magic(4) + FLG(1) + BD(1)
    if has_content_size {
        if pos + 8 > src.len() {
            return Err(DbError::Codec("truncated LZ4 frame content size".into()));
        }
        let csize = u64::from_le_bytes(src[pos..pos + 8].try_into().unwrap());
        if csize > max_bytes as u64 {
            return Err(DbError::PayloadTooLarge(
                "Kafka LZ4 frame declared content size exceeds MAX_KAFKA_FRAME_BYTES".into(),
            ));
        }
        pos += 8;
    }
    if has_dict_id {
        if pos + 4 > src.len() {
            return Err(DbError::Codec("truncated LZ4 frame dict id".into()));
        }
        pos += 4;
    }
    if pos >= src.len() {
        return Err(DbError::Codec("truncated LZ4 frame header checksum".into()));
    }
    pos += 1; // HC byte

    let mut out = Vec::new();
    loop {
        if pos + 4 > src.len() {
            return Err(DbError::Codec("truncated LZ4 frame block header".into()));
        }
        let raw_blk_size = u32::from_le_bytes(src[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if raw_blk_size == 0 {
            if has_content_checksum && pos + 4 > src.len() {
                return Err(DbError::Codec("truncated LZ4 frame content checksum".into()));
            }
            break;
        }
        let uncompressed = (raw_blk_size & 0x8000_0000) != 0;
        let blk_len = (raw_blk_size & 0x7fff_ffff) as usize;
        if pos.checked_add(blk_len).is_none_or(|e| e > src.len()) {
            return Err(DbError::Codec("truncated LZ4 frame block payload".into()));
        }
        let blk = &src[pos..pos + blk_len];
        pos += blk_len;
        if has_block_checksum {
            if pos + 4 > src.len() {
                return Err(DbError::Codec("truncated LZ4 frame block checksum".into()));
            }
            pos += 4;
        }
        if uncompressed {
            if out.len().saturating_add(blk.len()) > max_bytes {
                return Err(DbError::PayloadTooLarge(
                    "cumulative decompressed Kafka LZ4 RecordBatches exceed MAX_KAFKA_FRAME_BYTES"
                        .into(),
                ));
            }
            out.extend_from_slice(blk);
        } else {
            decompress_lz4_raw_block(blk, &mut out, max_bytes)?;
        }
    }
    Ok(out)
}

fn decompress_lz4_raw_block(blk: &[u8], out: &mut Vec<u8>, max_bytes: usize) -> Result<()> {
    let mut p = 0usize;
    while p < blk.len() {
        let token = blk[p];
        p += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if p >= blk.len() {
                    return Err(DbError::Codec("truncated LZ4 literal length".into()));
                }
                let extra = blk[p] as usize;
                p += 1;
                lit_len = lit_len
                    .checked_add(extra)
                    .ok_or_else(|| DbError::Codec("LZ4 literal length overflow".into()))?;
                if extra != 255 {
                    break;
                }
            }
        }
        if p.checked_add(lit_len).is_none_or(|e| e > blk.len()) {
            return Err(DbError::Codec("truncated LZ4 literals".into()));
        }
        if out.len().saturating_add(lit_len) > max_bytes {
            return Err(DbError::PayloadTooLarge(
                "cumulative decompressed Kafka LZ4 RecordBatches exceed MAX_KAFKA_FRAME_BYTES"
                    .into(),
            ));
        }
        out.extend_from_slice(&blk[p..p + lit_len]);
        p += lit_len;
        if p >= blk.len() {
            break;
        }
        if p + 2 > blk.len() {
            return Err(DbError::Codec("truncated LZ4 match offset".into()));
        }
        let offset = u16::from_le_bytes(blk[p..p + 2].try_into().unwrap()) as usize;
        p += 2;
        if offset == 0 || offset > out.len() {
            return Err(DbError::Codec(format!(
                "invalid LZ4 match offset {offset} (out={})",
                out.len()
            )));
        }
        let mut match_len = ((token & 0x0f) as usize) + 4;
        if (token & 0x0f) == 15 {
            loop {
                if p >= blk.len() {
                    return Err(DbError::Codec("truncated LZ4 match length".into()));
                }
                let extra = blk[p] as usize;
                p += 1;
                match_len = match_len
                    .checked_add(extra)
                    .ok_or_else(|| DbError::Codec("LZ4 match length overflow".into()))?;
                if extra != 255 {
                    break;
                }
            }
        }
        if out.len().saturating_add(match_len) > max_bytes {
            return Err(DbError::PayloadTooLarge(
                "cumulative decompressed Kafka LZ4 RecordBatches exceed MAX_KAFKA_FRAME_BYTES"
                    .into(),
            ));
        }
        for _ in 0..match_len {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }
    Ok(())
}

/// Registration & stream-incarnation identity bound into deterministic span/trace IDs for
/// id-less stream messages.
///
/// - Retries within one registration (same generation, stream epoch, and target) produce
///   identical IDs, so at-least-once redelivery stays idempotent.
/// - `DELETE` + re-registration of the same `source_id`, a target change on re-POST, or a
///   detected NATS JetStream stream delete/recreate produces a new scope so new messages never
///   collide with rows written for an earlier registration or stream incarnation.
/// - Kafka sources currently fix `stream_epoch` to `0` and do not automatically detect topic
///   delete/recreate; re-POST a target change or `DELETE` + re-POST to advance `registration_gen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamIdScope<'a> {
    pub registration_gen: u64,
    pub stream_epoch: u64,
    pub target: &'a str,
}

fn push_stream_id_scope(buf: &mut Vec<u8>, scope: Option<StreamIdScope<'_>>) {
    // Legacy sources loaded from pre-generation catalogs keep their original IDs until
    // re-registered or recreated.
    let Some(scope) = scope else { return };
    buf.extend_from_slice(b"\0reg\0");
    buf.extend_from_slice(&scope.registration_gen.to_le_bytes());
    buf.extend_from_slice(&scope.stream_epoch.to_le_bytes());
    buf.extend_from_slice(&(scope.target.len() as u64).to_le_bytes());
    buf.extend_from_slice(scope.target.as_bytes());
}

fn derive_deterministic_stream_span_id(
    domain: &[u8],
    source_id: &str,
    partition: i32,
    seq_or_offset: u64,
    sub_idx: usize,
    scope: Option<StreamIdScope<'_>>,
) -> crate::model::ids::SpanId {
    let mut buf = Vec::with_capacity(domain.len() + source_id.len() + 24);
    buf.extend_from_slice(domain);
    buf.push(0);
    buf.extend_from_slice(source_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&partition.to_le_bytes());
    buf.extend_from_slice(&seq_or_offset.to_le_bytes());
    buf.extend_from_slice(&(sub_idx as u64).to_le_bytes());
    push_stream_id_scope(&mut buf, scope);
    let digest = crate::crypto::blake3::hash(&buf);
    let mut id_bytes = [0u8; 8];
    id_bytes.copy_from_slice(&digest[..8]);
    if id_bytes == [0u8; 8] {
        id_bytes[7] = 1;
    }
    crate::model::ids::SpanId(id_bytes)
}

fn derive_deterministic_stream_trace_id(
    domain: &[u8],
    source_id: &str,
    partition: i32,
    seq_or_offset: u64,
    sub_idx: usize,
    scope: Option<StreamIdScope<'_>>,
) -> crate::model::ids::TraceId {
    let mut buf = Vec::with_capacity(domain.len() + source_id.len() + 24);
    buf.extend_from_slice(domain);
    buf.push(1);
    buf.extend_from_slice(source_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&partition.to_le_bytes());
    buf.extend_from_slice(&seq_or_offset.to_le_bytes());
    buf.extend_from_slice(&(sub_idx as u64).to_le_bytes());
    push_stream_id_scope(&mut buf, scope);
    let digest = crate::crypto::blake3::hash(&buf);
    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&digest[..16]);
    if id_bytes == [0u8; 16] {
        id_bytes[15] = 1;
    }
    crate::model::ids::TraceId(id_bytes)
}

fn decode_message_set_v0_v1_entry(
    offset: i64,
    magic: u8,
    entry: &[u8],
    out: &mut Vec<KafkaRecord>,
    total_records: &mut usize,
    total_decoded_bytes: &mut usize,
) -> Result<()> {
    if *total_records >= MAX_KAFKA_RECORDS_PER_BATCH {
        return Err(DbError::PayloadTooLarge(format!(
            "cumulative Kafka decoded records exceeds MAX_KAFKA_RECORDS_PER_BATCH ({MAX_KAFKA_RECORDS_PER_BATCH})"
        )));
    }
    let remaining_bytes = MAX_KAFKA_FRAME_BYTES.saturating_sub(*total_decoded_bytes);
    if entry.len() > remaining_bytes {
        return Err(DbError::PayloadTooLarge(
            "cumulative Kafka MessageSet bytes exceed MAX_KAFKA_FRAME_BYTES".into(),
        ));
    }
    let stored_crc = u32::from_be_bytes(entry[12..16].try_into().unwrap());
    let crc_region = &entry[16..];
    let actual_crc = crc32_ieee(crc_region);
    if actual_crc != stored_crc {
        return Err(DbError::Corruption(format!(
            "Kafka MessageSet v{magic} CRC32 mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
        )));
    }
    let mut r = KafkaWireReader::new(crc_region);
    let _magic = r.read_i8()?;
    let attrs = r.read_i8()?;
    if (attrs & 0x07) != 0 {
        return Err(DbError::Codec(format!(
            "compressed legacy Kafka MessageSet v{magic} codec {} is unsupported",
            attrs & 0x07
        )));
    }
    let timestamp_ms = if magic >= 1 { r.read_i64()? } else { 0 };
    let key = r.read_nullable_bytes()?;
    let value = r.read_nullable_bytes()?;
    *total_decoded_bytes = total_decoded_bytes.saturating_add(entry.len());
    *total_records = total_records.saturating_add(1);
    out.push(KafkaRecord {
        offset,
        timestamp_ms,
        key,
        value,
        headers: Vec::new(),
    });
    Ok(())
}

// ============================================================================
// Kafka Wire Protocol Client (TCP / Optional TLS 1.3 + SASL PLAIN)
// ============================================================================

/// SASL/PLAIN credentials for Kafka/Redpanda brokers (zeroized on Drop, never serialized to plaintext JSON).
#[derive(Clone, PartialEq, Eq)]
pub struct KafkaSaslPlain {
    pub username: String,
    pub password: SecretString,
}

impl std::fmt::Debug for KafkaSaslPlain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KafkaSaslPlain")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Configuration for [`KafkaWireClient`].
#[derive(Debug, Clone)]
pub struct KafkaClientConfig {
    pub broker: String,
    pub client_id: String,
    pub use_tls: bool,
    pub tls_server_name: Option<String>,
    pub sasl_plain: Option<KafkaSaslPlain>,
    pub timeout_ms: u64,
    pub allow_private_endpoints_for_test: bool,
}

impl Default for KafkaClientConfig {
    fn default() -> Self {
        Self {
            broker: String::new(),
            client_id: "trajectdb".into(),
            use_tls: false,
            tls_server_name: None,
            sasl_plain: None,
            timeout_ms: 10_000,
            allow_private_endpoints_for_test: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaApiVersionRange {
    pub api_key: i16,
    pub min_version: i16,
    pub max_version: i16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaBrokerInfo {
    pub node_id: i32,
    pub host: String,
    pub port: i32,
    pub rack: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaCoordinator {
    pub node_id: i32,
    pub host: String,
    pub port: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaPartitionMeta {
    pub error_code: i16,
    pub partition_index: i32,
    pub leader_id: i32,
    pub replica_nodes: Vec<i32>,
    pub isr_nodes: Vec<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaTopicMeta {
    pub error_code: i16,
    pub name: String,
    pub is_internal: bool,
    pub partitions: Vec<KafkaPartitionMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaMetadataResponse {
    pub brokers: Vec<KafkaBrokerInfo>,
    pub controller_id: i32,
    pub topics: Vec<KafkaTopicMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaAbortedTransaction {
    pub producer_id: i64,
    pub first_offset: i64,
}

#[derive(Debug, Clone)]
pub struct KafkaFetchRequest {
    /// Supported versions: `4` (default) or `11`.
    pub api_version: i16,
    pub topic: String,
    pub partition: i32,
    pub fetch_offset: i64,
    pub max_wait_ms: i32,
    pub min_bytes: i32,
    pub max_bytes: i32,
    pub isolation_level: i8,
}

impl KafkaFetchRequest {
    pub fn new(topic: impl Into<String>, partition: i32, fetch_offset: i64) -> Self {
        Self {
            api_version: 4,
            topic: topic.into(),
            partition,
            fetch_offset,
            max_wait_ms: 500,
            min_bytes: 1,
            max_bytes: 4 * 1024 * 1024,
            isolation_level: 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct KafkaFetchResponse {
    pub throttle_time_ms: i32,
    pub topic: String,
    pub partition: i32,
    pub error_code: i16,
    pub high_watermark: i64,
    pub last_stable_offset: i64,
    pub aborted_transactions: Vec<KafkaAbortedTransaction>,
    /// Records at or after the requested `fetch_offset`, bounded per fetch (see
    /// [`decode_record_batches_from`]); fetch again from the next offset for the rest.
    pub records: Vec<KafkaRecord>,
    /// Records the broker re-sent from before `fetch_offset` (start of a batch), skipped.
    pub records_below_fetch_offset: usize,
    /// Transactional records skipped because their producer/offset matched `aborted_transactions`.
    pub aborted_records_skipped: usize,
    /// Highest offset processed in this fetch (including skipped aborted/control batches below LSO).
    pub highest_consumed_offset: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaProducePartitionResponse {
    pub topic: String,
    pub partition: i32,
    pub error_code: i16,
    pub base_offset: i64,
    pub log_append_time_ms: i64,
}

/// Least time a stream source gives one broker for a full try, however short `timeout_ms` is.
/// Silence counts against a broker only when it lasted at least this long.
const KAFKA_FULL_TRY_MIN: Duration = Duration::from_millis(1_500);
/// Absolute end of one broker call of a stream source, even while data is still arriving.
const KAFKA_CALL_MAX: Duration = Duration::from_secs(60);

/// Time limits for the broker calls of a stream source. They start with each call and do not
/// depend on how much of the poll round is left.
#[derive(Clone, Copy)]
struct KafkaCallLimits {
    /// Longest wait without a single byte once the broker has started to answer (`timeout_ms`).
    idle: Duration,
    /// Common end for a group of calls, such as every attempt of one `OffsetCommit`.
    deadline: Option<Instant>,
}

impl KafkaCallLimits {
    fn from_timeout_ms(timeout_ms: u64) -> Self {
        Self {
            idle: Duration::from_millis(timeout_ms.max(100)).min(KAFKA_CALL_MAX),
            deadline: None,
        }
    }

    /// Longest wait for the first byte of an answer, and for one whole connection attempt.
    fn full_try(self) -> Duration {
        self.idle.max(KAFKA_FULL_TRY_MIN)
    }

    /// Absolute end of a call that started at `started`.
    fn call_end(self, started: Instant) -> Instant {
        let end = started + KAFKA_CALL_MAX;
        self.deadline.map_or(end, |deadline| deadline.min(end))
    }

    /// End of a full try that started at `started`.
    fn try_end(self, started: Instant) -> Instant {
        (started + self.full_try()).min(self.call_end(started))
    }

    /// Limits for the first of `calls` calls that share the common end, so that a silent broker
    /// leaves time to ask the others. A call never gets less than the least full try.
    fn share_of(self, calls: usize) -> Self {
        let now = Instant::now();
        let deadline = self.deadline.map(|end| {
            let rest = end.saturating_duration_since(now);
            let share = rest / u32::try_from(calls.max(1)).unwrap_or(u32::MAX);
            end.min(now + share.max(KAFKA_FULL_TRY_MIN))
        });
        Self { deadline, ..self }
    }

    /// Server-side wait of a fetch: at most half of `timeout_ms`, so the empty answer of an idle
    /// partition arrives in time even with the smallest `timeout_ms`.
    fn fetch_wait_ms(self, wanted_ms: i32) -> i32 {
        let half_idle = i32::try_from(self.idle.as_millis() / 2).unwrap_or(i32::MAX);
        wanted_ms.clamp(0, half_idle)
    }
}

/// When a broker last sent something. All connections of the stream sources to one broker share it,
/// so that one slow answer is not taken for a broker that is down.
#[derive(Clone, Default)]
struct BrokerLastAnswer(Arc<Mutex<Option<Instant>>>);

impl BrokerLastAnswer {
    fn note(&self) {
        if let Ok(mut last) = self.0.lock() {
            *last = Some(Instant::now());
        }
    }

    fn is_after(&self, started: Instant) -> bool {
        self.0
            .lock()
            .is_ok_and(|last| last.is_some_and(|at| at > started))
    }
}

/// A broker call of a stream source that failed for good.
struct KafkaCallFailure {
    /// The broker to mark for every source. Set only when the broker itself is down: its name did
    /// not resolve, it could not be reached, or it sent nothing on any connection for a full try.
    /// Any other failure belongs to this source only.
    down_broker: Option<String>,
    err: DbError,
}

impl KafkaCallFailure {
    fn source_only(err: DbError) -> Self {
        Self {
            down_broker: None,
            err,
        }
    }
}

/// Pure-Rust zero-crate Apache Kafka / Redpanda binary wire protocol client.
pub struct KafkaWireClient {
    stream: MaybeTlsStream,
    client_id: String,
    next_corr_id: i32,
    /// Limits for the calls of a stream source; `None` uses `base_timeout` for each wait.
    call_limits: Option<KafkaCallLimits>,
    /// Start of the most recent request.
    call_started: Instant,
    /// Whether the broker has sent at least one byte of an answer since `call_started`. Over TLS
    /// only decrypted data counts: a session ticket or another TLS message is not an answer.
    answered: bool,
    /// The last request has no complete answer. The rest may still arrive, so the connection
    /// cannot be used for another call and does not go back to the pool.
    unfinished: bool,
    /// Shared with the other connections to the same broker.
    last_answer: BrokerLastAnswer,
    base_timeout: Duration,
    /// The last `Fetch` answer carried a throttle time. A broker may stay silent on this connection
    /// until that time is over, so it does not go back to the pool and its silence marks nothing.
    throttled: bool,
}

/// Target partition and acknowledgement policy for a Kafka `Produce` request.
#[derive(Clone, Copy)]
pub struct KafkaProduceTarget<'a> {
    pub topic: &'a str,
    pub partition: i32,
    pub acks: i16,
    pub timeout_ms: i32,
}

/// Optional deadline and cancellation flag controlling Kafka wire I/O.
#[derive(Clone, Copy, Default)]
pub struct KafkaIoControl<'a> {
    pub deadline: Option<Instant>,
    pub cancel: Option<&'a AtomicBool>,
}

struct OffsetCommitEntry<'a> {
    group_id: &'a str,
    topic: &'a str,
    partition: i32,
    committed_offset: i64,
    metadata: Option<&'a str>,
}

pub(crate) struct SequenceCommitParams<'a> {
    pub source_id: &'a str,
    pub partition: i32,
    pub seq: u64,
    pub initial_base: u64,
    pub records_delta: u64,
    pub last_timestamp_ns: u64,
    pub source_ts_ns: u64,
    pub stream_created: Option<&'a str>,
    pub stream_first_seq: Option<u64>,
}

pub(crate) struct KafkaPollParams<'a> {
    pub source_id: &'a str,
    pub partition: i32,
    pub max_bytes: i32,
    /// Longest server-side wait for new records, cut to half of `timeout_ms`.
    pub max_wait_ms: i32,
    pub tls_cfg: Option<&'a TlsClientConfig>,
    pub commit_immediately: bool,
    /// Connections, metadata and broker marks shared with the other polls.
    pub pool: Option<&'a KafkaSessionPool>,
    /// Poll round of this call: a broker failure counts once per round (`0` counts every one).
    pub round_id: u64,
}

impl KafkaWireClient {
    /// Connect to a Kafka/Redpanda broker over SSRF-validated TCP or TLS 1.3 and optionally
    /// authenticate via SASL PLAIN (`SaslHandshake` + `SaslAuthenticate`).
    pub fn connect(
        cfg: &KafkaClientConfig,
        tls_cfg: Option<&TlsClientConfig>,
    ) -> Result<Self> {
        Self::connect_with_deadline_cancel(cfg, tls_cfg, None, None)
    }

    /// Connect to a Kafka/Redpanda broker enforcing one overall wall-clock `deadline` and polling
    /// optional `cancel` across connect, TLS handshake, and SASL PLAIN authentication.
    pub fn connect_with_deadline_cancel(
        cfg: &KafkaClientConfig,
        tls_cfg: Option<&TlsClientConfig>,
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self> {
        let deadline = deadline
            .unwrap_or_else(|| Instant::now() + Duration::from_millis(cfg.timeout_ms.max(100)));
        Self::connect_endpoint_noted(cfg, tls_cfg, deadline, cancel, BrokerLastAnswer::default())
            .map_err(DbError::from)
    }

    /// [`Self::connect_with_deadline_cancel`] that reports how far a failed attempt got, and notes
    /// in `last_answer` when the broker answers the login.
    fn connect_endpoint_noted(
        cfg: &KafkaClientConfig,
        tls_cfg: Option<&TlsClientConfig>,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
        last_answer: BrokerLastAnswer,
    ) -> std::result::Result<Self, EndpointConnectError> {
        let (host, port) = parse_host_port(&cfg.broker, Some(9092))?;
        let policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: cfg.allow_private_endpoints_for_test,
        };
        let stream = connect_endpoint(EndpointConnectParams {
            host: &host,
            port,
            use_tls: cfg.use_tls,
            tls_server_name: cfg.tls_server_name.as_deref(),
            tls_cfg,
            deadline,
            cancel,
            policy: &policy,
        })?;
        let mut client = Self {
            stream,
            client_id: if cfg.client_id.is_empty() {
                "trajectdb".into()
            } else {
                cfg.client_id.clone()
            },
            next_corr_id: 1,
            call_limits: None,
            call_started: Instant::now(),
            answered: false,
            unfinished: false,
            last_answer,
            throttled: false,
            base_timeout: Duration::from_millis(cfg.timeout_ms.max(100)),
        };
        if let Some(ref creds) = cfg.sasl_plain {
            let mechs = client
                .sasl_handshake_with_io("PLAIN", Some(deadline), cancel)
                .map_err(|e| match e {
                    // A finished TLS handshake alone does not show that the broker works.
                    DbError::Timeout(_) if !client.answered => EndpointConnectError::Silent(e),
                    other => EndpointConnectError::Other(other),
                })?;
            if !mechs.iter().any(|m| m.eq_ignore_ascii_case("PLAIN")) {
                return Err(EndpointConnectError::Other(DbError::PermissionDenied(format!(
                    "Kafka broker does not advertise SASL/PLAIN (supported: {:?})",
                    mechs
                ))));
            }
            client.sasl_authenticate_plain_with_io(creds, Some(deadline), cancel)?;
        }
        // Restore OS socket timeouts to the configured `base_timeout` so the time left of the
        // connect deadline never stays behind on a pooled socket.
        client.restore_base_timeouts();
        Ok(client)
    }

    /// Connect for a stream source. The attempt always gets a full try, and the failure names the
    /// broker when it is down.
    fn connect_for_source(
        cfg: &KafkaClientConfig,
        tls_cfg: Option<&TlsClientConfig>,
        limits: KafkaCallLimits,
        pool: Option<&KafkaSessionPool>,
    ) -> std::result::Result<Self, KafkaCallFailure> {
        let last_answer = pool
            .map(|p| p.last_answer(&cfg.broker))
            .unwrap_or_default();
        let started = Instant::now();
        let try_end = limits.try_end(started);
        match Self::connect_endpoint_noted(cfg, tls_cfg, try_end, None, last_answer.clone()) {
            Ok(mut client) => {
                client.call_limits = Some(limits);
                Ok(client)
            }
            Err(failure) => {
                // A commit deadline can end an attempt early, and one attempt can be slow while the
                // broker answers other connections. Neither means that the broker is down.
                let silent =
                    started.elapsed() >= KAFKA_FULL_TRY_MIN && !last_answer.is_after(started);
                let down = match &failure {
                    EndpointConnectError::Resolve(_) => true,
                    EndpointConnectError::Connect(DbError::Timeout(_))
                    | EndpointConnectError::Silent(_) => silent,
                    EndpointConnectError::Connect(_) => true,
                    EndpointConnectError::Other(_) => false,
                };
                Err(KafkaCallFailure {
                    down_broker: down.then(|| cfg.broker.clone()),
                    err: failure.into(),
                })
            }
        }
    }

    /// Wrap an already-connected `MaybeTlsStream` (useful for unit tests).
    pub fn from_stream(stream: MaybeTlsStream, client_id: impl Into<String>) -> Self {
        Self {
            stream,
            client_id: client_id.into(),
            next_corr_id: 1,
            call_limits: None,
            call_started: Instant::now(),
            answered: false,
            unfinished: false,
            last_answer: BrokerLastAnswer::default(),
            throttled: false,
            base_timeout: Duration::from_secs(10),
        }
    }

    pub(crate) fn set_base_timeout(&mut self, timeout: Duration) {
        self.base_timeout = timeout.max(Duration::from_millis(100));
        self.restore_base_timeouts();
    }

    fn set_call_limits(&mut self, limits: Option<KafkaCallLimits>) {
        self.call_limits = limits;
    }

    pub(crate) fn restore_base_timeouts(&self) {
        let _ = self.stream.set_read_timeout(Some(self.base_timeout));
        let _ = self.stream.set_write_timeout(Some(self.base_timeout));
    }

    /// Describe the call that just failed with `err` on this connection to `broker`. The broker is
    /// down only if it sent nothing at all for a full try, on this or on any other connection; a
    /// connection that it closed or reset says nothing about other sources, and a broker that is
    /// really down refuses the next connect.
    fn call_failure(&self, broker: &str, err: DbError) -> KafkaCallFailure {
        let down = matches!(err, DbError::Timeout(_))
            && !self.answered
            && self.call_started.elapsed() >= KAFKA_FULL_TRY_MIN
            && !self.last_answer.is_after(self.call_started)
            && !self.throttled;
        KafkaCallFailure {
            down_broker: down.then(|| broker.to_string()),
            err,
        }
    }

    pub(crate) fn is_idle_alive(&self) -> bool {
        self.stream.is_idle_alive()
    }

    fn send_request_only_with_io(
        &mut self,
        api_key: i16,
        api_version: i16,
        body: &[u8],
        zeroize_frame: bool,
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<i32> {
        self.call_started = Instant::now();
        self.answered = false;
        self.unfinished = true;
        let corr_id = self.next_corr_id;
        self.next_corr_id = self.next_corr_id.wrapping_add(1).max(1);

        let mut req = KafkaWireWriter::with_capacity(16 + self.client_id.len() + body.len());
        req.write_i16(api_key);
        req.write_i16(api_version);
        req.write_i32(corr_id);
        req.write_nullable_string(Some(&self.client_id))?;
        req.write_raw(body);
        let mut payload = req.into_bytes();

        if payload.len() > MAX_KAFKA_FRAME_BYTES {
            if zeroize_frame {
                zeroize_bytes(&mut payload);
            }
            return Err(DbError::PayloadTooLarge(format!(
                "Kafka request frame ({} bytes) exceeds MAX_KAFKA_FRAME_BYTES",
                payload.len()
            )));
        }
        let len_prefix = (payload.len() as i32).to_be_bytes();
        let write_res = self
            .stream
            .write_all_with_deadline_cancel(&len_prefix, deadline, cancel)
            .and_then(|()| {
                self.stream
                    .write_all_with_deadline_cancel(&payload, deadline, cancel)
            })
            .and_then(|()| self.stream.flush_with_deadline_cancel(deadline, cancel));
        if zeroize_frame {
            zeroize_bytes(&mut payload);
        }
        write_res?;
        Ok(corr_id)
    }

    fn send_rpc(
        &mut self,
        api_key: i16,
        api_version: i16,
        body: &[u8],
        zeroize_frame: bool,
    ) -> Result<Vec<u8>> {
        let Some(limits) = self.call_limits else {
            return self.send_rpc_with_io(api_key, api_version, body, zeroize_frame, None, None);
        };
        if self.unfinished {
            // The late answer of that call would be taken for the answer of this one.
            return Err(DbError::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "an earlier call on this Kafka connection got no complete answer",
            )));
        }
        let started = Instant::now();
        let end = limits.call_end(started);
        let corr_id = self.send_request_only_with_io(
            api_key,
            api_version,
            body,
            zeroize_frame,
            Some(limits.try_end(started)),
            None,
        )?;
        // Once the broker has started to answer, every byte that arrives extends the wait, up to
        // the absolute end of the call. TLS messages before that do not extend the first wait.
        let mut last_byte = Instant::now();
        let resp = self.read_response(corr_id, |stream, buf, answered| {
            let wait = if answered {
                limits.idle
            } else {
                limits.full_try()
            };
            let step = stream.read_step_with_deadline(buf, (last_byte + wait).min(end));
            if answered || matches!(step, Ok(Some(_))) {
                last_byte = Instant::now();
            }
            step
        })?;
        self.restore_base_timeouts();
        Ok(resp)
    }

    fn send_rpc_with_io(
        &mut self,
        api_key: i16,
        api_version: i16,
        body: &[u8],
        zeroize_frame: bool,
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<u8>> {
        let corr_id = self.send_request_only_with_io(
            api_key,
            api_version,
            body,
            zeroize_frame,
            deadline,
            cancel,
        )?;
        self.read_response(corr_id, |stream, buf, _| {
            stream
                .read_chunk_with_deadline_cancel(buf, deadline, cancel)
                .map(Some)
        })
    }

    /// Read one response frame. `read_step` reads once, given whether the broker has already sent
    /// something on this call; `Ok(None)` means that TLS bytes arrived without new data yet.
    fn read_response(
        &mut self,
        corr_id: i32,
        mut read_step: impl FnMut(&mut MaybeTlsStream, &mut [u8], bool) -> Result<Option<usize>>,
    ) -> Result<Vec<u8>> {
        let mut resp_len_buf = [0u8; 4];
        self.fill_from_broker(&mut resp_len_buf, &mut read_step)?;
        let resp_len = i32::from_be_bytes(resp_len_buf);
        if resp_len < 4 {
            return Err(DbError::Codec(format!(
                "invalid Kafka response frame length {resp_len}"
            )));
        }
        if (resp_len as usize) > MAX_KAFKA_FRAME_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "Kafka response frame ({resp_len} bytes) exceeds MAX_KAFKA_FRAME_BYTES"
            )));
        }
        let mut resp = vec![0u8; resp_len as usize];
        self.fill_from_broker(&mut resp, &mut read_step)?;
        let resp_corr = i32::from_be_bytes(resp[0..4].try_into().unwrap());
        if resp_corr != corr_id {
            return Err(DbError::Codec(format!(
                "Kafka correlation_id mismatch: expected {corr_id}, got {resp_corr}"
            )));
        }
        self.unfinished = false;
        Ok(resp[4..].to_vec())
    }

    /// Fill `buf` with `read_step` and note that the broker has answered.
    fn fill_from_broker(
        &mut self,
        mut buf: &mut [u8],
        mut read_step: impl FnMut(&mut MaybeTlsStream, &mut [u8], bool) -> Result<Option<usize>>,
    ) -> Result<()> {
        while !buf.is_empty() {
            let filled = match read_step(&mut self.stream, buf, self.answered)? {
                Some(0) => {
                    return Err(DbError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    )));
                }
                Some(n) => n,
                None => continue,
            };
            self.answered = true;
            self.last_answer.note();
            buf = &mut buf[filled..];
        }
        Ok(())
    }

    /// `ApiVersions` (API key `18`, v0–v2).
    pub fn api_versions(&mut self, version: i16) -> Result<Vec<KafkaApiVersionRange>> {
        if !(0..=2).contains(&version) {
            return Err(DbError::InvalidArgument(format!(
                "ApiVersions supports v0..=v2, got v{version}"
            )));
        }
        let resp = self.send_rpc(KAFKA_API_API_VERSIONS, version, &[], false)?;
        let mut r = KafkaWireReader::new(&resp);
        let error_code = r.read_i16()?;
        if error_code != 0 {
            return Err(DbError::Http(format!(
                "Kafka ApiVersions error_code={error_code}"
            )));
        }
        let n = r.read_array_len()?;
        let mut apis = Vec::with_capacity(n);
        for _ in 0..n {
            apis.push(KafkaApiVersionRange {
                api_key: r.read_i16()?,
                min_version: r.read_i16()?,
                max_version: r.read_i16()?,
            });
        }
        if version >= 1 && r.remaining() >= 4 {
            let _throttle_ms = r.read_i32()?;
        }
        Ok(apis)
    }

    /// `Metadata` (API key `3`, v1) — topic/partition leader discovery.
    pub fn metadata(&mut self, topics: Option<&[&str]>) -> Result<KafkaMetadataResponse> {
        let mut w = KafkaWireWriter::new();
        match topics {
            None => w.write_i32(-1),
            Some(list) => {
                w.write_i32(list.len() as i32);
                for t in list {
                    w.write_string(t)?;
                }
            }
        }
        let resp = self.send_rpc(KAFKA_API_METADATA, 1, w.as_slice(), false)?;
        let mut r = KafkaWireReader::new(&resp);
        let broker_count = r.read_array_len()?;
        let mut brokers = Vec::with_capacity(broker_count);
        for _ in 0..broker_count {
            brokers.push(KafkaBrokerInfo {
                node_id: r.read_i32()?,
                host: r.read_string()?,
                port: r.read_i32()?,
                rack: r.read_nullable_string()?,
            });
        }
        let controller_id = r.read_i32()?;
        let topic_count = r.read_array_len()?;
        let mut topic_metas = Vec::with_capacity(topic_count);
        for _ in 0..topic_count {
            let error_code = r.read_i16()?;
            let name = r.read_string()?;
            let is_internal = r.read_bool()?;
            let part_count = r.read_array_len()?;
            let mut partitions = Vec::with_capacity(part_count);
            for _ in 0..part_count {
                let p_err = r.read_i16()?;
                let p_idx = r.read_i32()?;
                let leader_id = r.read_i32()?;
                let rep_n = r.read_array_len()?;
                let mut replica_nodes = Vec::with_capacity(rep_n);
                for _ in 0..rep_n {
                    replica_nodes.push(r.read_i32()?);
                }
                let isr_n = r.read_array_len()?;
                let mut isr_nodes = Vec::with_capacity(isr_n);
                for _ in 0..isr_n {
                    isr_nodes.push(r.read_i32()?);
                }
                partitions.push(KafkaPartitionMeta {
                    error_code: p_err,
                    partition_index: p_idx,
                    leader_id,
                    replica_nodes,
                    isr_nodes,
                });
            }
            topic_metas.push(KafkaTopicMeta {
                error_code,
                name,
                is_internal,
                partitions,
            });
        }
        Ok(KafkaMetadataResponse {
            brokers,
            controller_id,
            topics: topic_metas,
        })
    }

    /// `ListOffsets` (API key `2`, v1) — resolve earliest (`-2`), latest (`-1`), or timestamp offset.
    pub fn list_offsets(
        &mut self,
        topic: &str,
        partition: i32,
        timestamp: i64,
    ) -> Result<i64> {
        self.list_offsets_with_code(topic, partition, timestamp)
            .map_err(|(_, e)| e)
    }

    fn list_offsets_with_code(
        &mut self,
        topic: &str,
        partition: i32,
        timestamp: i64,
    ) -> std::result::Result<i64, (Option<i16>, DbError)> {
        let mut w = KafkaWireWriter::new();
        w.write_i32(-1); // replica_id
        w.write_i32(1); // 1 topic
        w.write_string(topic).map_err(|e| (None, e))?;
        w.write_i32(1); // 1 partition
        w.write_i32(partition);
        w.write_i64(timestamp);

        let resp = self
            .send_rpc(KAFKA_API_LIST_OFFSETS, 1, w.as_slice(), false)
            .map_err(|e| (None, e))?;
        let mut r = KafkaWireReader::new(&resp);
        let t_count = r.read_array_len().map_err(|e| (None, e))?;
        for _ in 0..t_count {
            let t_name = r.read_string().map_err(|e| (None, e))?;
            let p_count = r.read_array_len().map_err(|e| (None, e))?;
            for _ in 0..p_count {
                let p_idx = r.read_i32().map_err(|e| (None, e))?;
                let error_code = r.read_i16().map_err(|e| (None, e))?;
                let _ts = r.read_i64().map_err(|e| (None, e))?;
                let offset = r.read_i64().map_err(|e| (None, e))?;
                if t_name == topic && p_idx == partition {
                    if error_code != 0 {
                        return Err((
                            Some(error_code),
                            DbError::Http(format!(
                                "Kafka ListOffsets error_code={error_code} for {topic}[{partition}]"
                            )),
                        ));
                    }
                    return Ok(offset);
                }
            }
        }
        Err((
            None,
            DbError::NotFound(format!(
                "Kafka ListOffsets missing response for {topic}[{partition}]"
            )),
        ))
    }

    /// `Fetch` (API key `1`, v4 or v11) — parses both MessageSet v0/v1 and RecordBatch v2 (CRC32C).
    pub fn fetch(&mut self, req: &KafkaFetchRequest) -> Result<KafkaFetchResponse> {
        self.fetch_with_code(req).map_err(|(_, e)| e)
    }

    fn fetch_with_code(
        &mut self,
        req: &KafkaFetchRequest,
    ) -> std::result::Result<KafkaFetchResponse, (Option<i16>, DbError)> {
        let ver = match req.api_version {
            4 | 11 => req.api_version,
            other => {
                return Err((
                    None,
                    DbError::InvalidArgument(format!(
                        "Kafka Fetch supports v4 or v11, got v{other}"
                    )),
                ));
            }
        };
        let bounded_max = req.max_bytes.clamp(1024, (MAX_KAFKA_FRAME_BYTES - 4096) as i32);
        let mut w = KafkaWireWriter::new();
        w.write_i32(-1); // replica_id
        w.write_i32(req.max_wait_ms.max(0));
        w.write_i32(req.min_bytes.max(0));
        w.write_i32(bounded_max);
        w.write_i8(req.isolation_level);
        if ver == 11 {
            w.write_i32(0); // session_id
            w.write_i32(-1); // session_epoch
        }
        w.write_i32(1); // topics count
        w.write_string(&req.topic).map_err(|e| (None, e))?;
        w.write_i32(1); // partitions count
        w.write_i32(req.partition);
        if ver == 11 {
            w.write_i32(-1); // current_leader_epoch
        }
        w.write_i64(req.fetch_offset);
        if ver == 11 {
            w.write_i64(-1); // log_start_offset
        }
        w.write_i32(bounded_max); // partition_max_bytes
        if ver == 11 {
            w.write_i32(0); // forgotten_topics_data
            w.write_string("").map_err(|e| (None, e))?; // rack_id
        }

        let resp = self
            .send_rpc(KAFKA_API_FETCH, ver, w.as_slice(), false)
            .map_err(|e| (None, e))?;
        let mut r = KafkaWireReader::new(&resp);
        let throttle_time_ms = r.read_i32().map_err(|e| (None, e))?;
        self.throttled = throttle_time_ms > 0;
        if ver == 11 {
            let top_err = r.read_i16().map_err(|e| (None, e))?;
            let _session_id = r.read_i32().map_err(|e| (None, e))?;
            if top_err != 0 {
                return Err((
                    Some(top_err),
                    DbError::Http(format!("Kafka Fetch v11 top-level error_code={top_err}")),
                ));
            }
        }
        let t_count = r.read_array_len().map_err(|e| (None, e))?;
        for _ in 0..t_count {
            let t_name = r.read_string().map_err(|e| (None, e))?;
            let p_count = r.read_array_len().map_err(|e| (None, e))?;
            for _ in 0..p_count {
                let p_idx = r.read_i32().map_err(|e| (None, e))?;
                let error_code = r.read_i16().map_err(|e| (None, e))?;
                let high_watermark = r.read_i64().map_err(|e| (None, e))?;
                let last_stable_offset = r.read_i64().map_err(|e| (None, e))?;
                if ver == 11 {
                    let _log_start_offset = r.read_i64().map_err(|e| (None, e))?;
                }
                let aborted_n = r.read_array_len().map_err(|e| (None, e))?;
                let mut aborted_transactions = Vec::with_capacity(aborted_n);
                for _ in 0..aborted_n {
                    let producer_id = r.read_i64().map_err(|e| (None, e))?;
                    let first_offset = r.read_i64().map_err(|e| (None, e))?;
                    aborted_transactions.push(KafkaAbortedTransaction {
                        producer_id,
                        first_offset,
                    });
                }
                if ver == 11 {
                    let _preferred_read_replica = r.read_i32().map_err(|e| (None, e))?;
                }
                let record_bytes = r.read_nullable_bytes().map_err(|e| (None, e))?;
                if t_name == req.topic && p_idx == req.partition {
                    if error_code != 0 {
                        return Err((
                            Some(error_code),
                            DbError::Http(format!(
                                "Kafka Fetch error_code={error_code} for {}[{}]",
                                req.topic, req.partition
                            )),
                        ));
                    }
                    // Resume inside the fetched batches and filter aborted transactions when
                    // `isolation_level == 1` (`read_committed`).
                    let read_committed_lso = if req.isolation_level == 1 && last_stable_offset >= 0
                    {
                        Some(last_stable_offset)
                    } else {
                        None
                    };
                    let active_aborted: &[KafkaAbortedTransaction] = if req.isolation_level == 1 {
                        &aborted_transactions
                    } else {
                        &[]
                    };
                    let decoded = match record_bytes {
                        Some(ref raw) if !raw.is_empty() => {
                            decode_record_batches_resumable_filtered(
                                raw,
                                req.fetch_offset,
                                read_committed_lso,
                                active_aborted,
                            )
                            .map_err(|e| (None, e))?
                        }
                        _ => DecodedFetchBatches {
                            records: Vec::new(),
                            skipped_below_min: 0,
                            aborted_skipped: 0,
                            highest_consumed_offset: None,
                        },
                    };
                    return Ok(KafkaFetchResponse {
                        throttle_time_ms,
                        topic: t_name,
                        partition: p_idx,
                        error_code,
                        high_watermark,
                        last_stable_offset,
                        aborted_transactions,
                        records: decoded.records,
                        records_below_fetch_offset: decoded.skipped_below_min,
                        aborted_records_skipped: decoded.aborted_skipped,
                        highest_consumed_offset: decoded.highest_consumed_offset,
                    });
                }
            }
        }
        Err((
            None,
            DbError::NotFound(format!(
                "Kafka Fetch missing response for {}[{}]",
                req.topic, req.partition
            )),
        ))
    }

    /// `FindCoordinator` (API key `10`, v0) — discover the consumer group coordinator broker.
    pub fn find_coordinator(&mut self, group_id: &str) -> Result<KafkaCoordinator> {
        self.find_coordinator_with_code(group_id).map_err(|(_, e)| e)
    }

    pub(crate) fn find_coordinator_with_code(
        &mut self,
        group_id: &str,
    ) -> std::result::Result<KafkaCoordinator, (Option<i16>, DbError)> {
        let mut w = KafkaWireWriter::new();
        w.write_string(group_id).map_err(|e| (None, e))?;

        let resp = self
            .send_rpc(KAFKA_API_FIND_COORDINATOR, 0, w.as_slice(), false)
            .map_err(|e| (None, e))?;
        let mut r = KafkaWireReader::new(&resp);
        let error_code = r.read_i16().map_err(|e| (None, e))?;
        if error_code != 0 {
            return Err((
                Some(error_code),
                DbError::Http(format!(
                    "Kafka FindCoordinator error_code={error_code} for group '{group_id}'"
                )),
            ));
        }
        let node_id = r.read_i32().map_err(|e| (None, e))?;
        let host = r.read_string().map_err(|e| (None, e))?;
        let port = r.read_i32().map_err(|e| (None, e))?;
        if host.trim().is_empty() || port <= 0 || u16::try_from(port).is_err() {
            return Err((
                None,
                DbError::Codec(format!(
                    "Kafka FindCoordinator returned invalid endpoint '{host}:{port}'"
                )),
            ));
        }
        Ok(KafkaCoordinator {
            node_id,
            host,
            port,
        })
    }

    /// `OffsetCommit` (API key `8`, v2).
    pub fn offset_commit(
        &mut self,
        group_id: &str,
        topic: &str,
        partition: i32,
        committed_offset: i64,
        metadata: Option<&str>,
    ) -> Result<()> {
        self.offset_commit_with_code(group_id, topic, partition, committed_offset, metadata)
            .map_err(|(_, e)| e)
    }

    pub(crate) fn offset_commit_with_code(
        &mut self,
        group_id: &str,
        topic: &str,
        partition: i32,
        committed_offset: i64,
        metadata: Option<&str>,
    ) -> std::result::Result<(), (Option<i16>, DbError)> {
        let mut w = KafkaWireWriter::new();
        w.write_string(group_id).map_err(|e| (None, e))?;
        w.write_i32(-1); // generation_id (-1 for standalone commit)
        w.write_string("").map_err(|e| (None, e))?; // member_id
        w.write_i64(-1); // retention_time_ms
        w.write_i32(1); // 1 topic
        w.write_string(topic).map_err(|e| (None, e))?;
        w.write_i32(1); // 1 partition
        w.write_i32(partition);
        w.write_i64(committed_offset);
        w.write_nullable_string(metadata).map_err(|e| (None, e))?;

        let resp = self
            .send_rpc(KAFKA_API_OFFSET_COMMIT, 2, w.as_slice(), false)
            .map_err(|e| (None, e))?;
        let mut r = KafkaWireReader::new(&resp);
        let t_count = r.read_array_len().map_err(|e| (None, e))?;
        for _ in 0..t_count {
            let t_name = r.read_string().map_err(|e| (None, e))?;
            let p_count = r.read_array_len().map_err(|e| (None, e))?;
            for _ in 0..p_count {
                let p_idx = r.read_i32().map_err(|e| (None, e))?;
                let error_code = r.read_i16().map_err(|e| (None, e))?;
                if t_name == topic && p_idx == partition {
                    if error_code != 0 {
                        return Err((
                            Some(error_code),
                            DbError::Http(format!(
                                "Kafka OffsetCommit error_code={error_code}"
                            )),
                        ));
                    }
                    return Ok(());
                }
            }
        }
        Err((
            None,
            DbError::NotFound(format!(
                "Kafka OffsetCommit missing response for {topic}[{partition}]"
            )),
        ))
    }

    /// `OffsetFetch` (API key `9`, v1). Returns `partition -> committed_offset` (`-1` if none).
    pub fn offset_fetch(
        &mut self,
        group_id: &str,
        topic: &str,
        partitions: &[i32],
    ) -> Result<BTreeMap<i32, i64>> {
        self.offset_fetch_with_code(group_id, topic, partitions)
            .map_err(|(_, e)| e)
    }

    pub(crate) fn offset_fetch_with_code(
        &mut self,
        group_id: &str,
        topic: &str,
        partitions: &[i32],
    ) -> std::result::Result<BTreeMap<i32, i64>, (Option<i16>, DbError)> {
        let mut w = KafkaWireWriter::new();
        w.write_string(group_id).map_err(|e| (None, e))?;
        w.write_i32(1); // 1 topic
        w.write_string(topic).map_err(|e| (None, e))?;
        w.write_i32(partitions.len() as i32);
        for &p in partitions {
            w.write_i32(p);
        }

        let resp = self
            .send_rpc(KAFKA_API_OFFSET_FETCH, 1, w.as_slice(), false)
            .map_err(|e| (None, e))?;
        let mut r = KafkaWireReader::new(&resp);
        let mut out = BTreeMap::new();
        let t_count = r.read_array_len().map_err(|e| (None, e))?;
        for _ in 0..t_count {
            let t_name = r.read_string().map_err(|e| (None, e))?;
            let p_count = r.read_array_len().map_err(|e| (None, e))?;
            for _ in 0..p_count {
                let p_idx = r.read_i32().map_err(|e| (None, e))?;
                let offset = r.read_i64().map_err(|e| (None, e))?;
                let _meta = r.read_nullable_string().map_err(|e| (None, e))?;
                let error_code = r.read_i16().map_err(|e| (None, e))?;
                if t_name == topic {
                    if error_code != 0 {
                        return Err((
                            Some(error_code),
                            DbError::Http(format!(
                                "Kafka OffsetFetch error_code={error_code} for {topic}[{p_idx}]"
                            )),
                        ));
                    }
                    out.insert(p_idx, offset);
                }
            }
        }
        Ok(out)
    }

    /// `Produce` (API key `0`, v3) encoding a valid CRC32C Kafka RecordBatch v2.
    pub fn produce(
        &mut self,
        topic: &str,
        partition: i32,
        acks: i16,
        timeout_ms: i32,
        records: &[KafkaProduceRecord],
    ) -> Result<KafkaProducePartitionResponse> {
        self.produce_with_version_io(
            3,
            KafkaProduceTarget {
                topic,
                partition,
                acks,
                timeout_ms,
            },
            records,
            KafkaIoControl::default(),
        )
    }

    /// `Produce` (API key `0`, v3) enforcing one overall wall-clock `deadline` and polling
    /// optional `cancel` during writes and response reads.
    #[allow(clippy::too_many_arguments)]
    pub fn produce_with_deadline_cancel(
        &mut self,
        topic: &str,
        partition: i32,
        acks: i16,
        timeout_ms: i32,
        records: &[KafkaProduceRecord],
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<KafkaProducePartitionResponse> {
        self.produce_with_opts(
            KafkaProduceTarget {
                topic,
                partition,
                acks,
                timeout_ms,
            },
            records,
            KafkaIoControl { deadline, cancel },
        )
    }

    /// `Produce` (API key `0`, v3) using typed [`KafkaProduceTarget`] and [`KafkaIoControl`]
    /// options.
    pub fn produce_with_opts(
        &mut self,
        target: KafkaProduceTarget<'_>,
        records: &[KafkaProduceRecord],
        io_ctl: KafkaIoControl<'_>,
    ) -> Result<KafkaProducePartitionResponse> {
        self.produce_with_version_io(3, target, records, io_ctl)
    }

    /// `Produce` (API key `0`, v3 or v7) encoding a valid CRC32C Kafka RecordBatch v2.
    pub fn produce_with_version(
        &mut self,
        api_version: i16,
        topic: &str,
        partition: i32,
        acks: i16,
        timeout_ms: i32,
        records: &[KafkaProduceRecord],
    ) -> Result<KafkaProducePartitionResponse> {
        self.produce_with_version_io(
            api_version,
            KafkaProduceTarget {
                topic,
                partition,
                acks,
                timeout_ms,
            },
            records,
            KafkaIoControl::default(),
        )
    }

    fn produce_with_version_io(
        &mut self,
        api_version: i16,
        target: KafkaProduceTarget<'_>,
        records: &[KafkaProduceRecord],
        io_ctl: KafkaIoControl<'_>,
    ) -> Result<KafkaProducePartitionResponse> {
        let KafkaProduceTarget {
            topic,
            partition,
            acks,
            timeout_ms,
        } = target;
        let KafkaIoControl { deadline, cancel } = io_ctl;
        if api_version != 3 && api_version != 7 {
            return Err(DbError::InvalidArgument(format!(
                "Kafka Produce supports v3 or v7, got v{api_version}"
            )));
        }
        if partition < 0 {
            return Err(DbError::InvalidArgument(format!(
                "Kafka Produce partition must be >= 0, got {partition}"
            )));
        }
        if !matches!(acks, -1..=1) {
            return Err(DbError::InvalidArgument(format!(
                "Kafka Produce acks must be -1, 0, or 1, got {acks}"
            )));
        }
        let batch = encode_record_batch_v2(0, records)?;
        let broker_timeout_ms = if deadline.is_some() {
            timeout_ms.max(1)
        } else {
            timeout_ms.max(100)
        };
        let mut w = KafkaWireWriter::with_capacity(64 + topic.len() + batch.len());
        w.write_nullable_string(None)?; // transactional_id
        w.write_i16(acks);
        w.write_i32(broker_timeout_ms);
        w.write_i32(1); // 1 topic
        w.write_string(topic)?;
        w.write_i32(1); // 1 partition
        w.write_i32(partition);
        w.write_nullable_bytes(Some(&batch))?;

        // Per Kafka wire protocol, acks=0 produces no broker response frame.
        if acks == 0 {
            self.send_request_only_with_io(
                KAFKA_API_PRODUCE,
                api_version,
                w.as_slice(),
                false,
                deadline,
                cancel,
            )?;
            self.unfinished = false;
            return Ok(KafkaProducePartitionResponse {
                topic: topic.to_string(),
                partition,
                error_code: 0,
                base_offset: -1,
                log_append_time_ms: -1,
            });
        }

        let resp = self.send_rpc_with_io(
            KAFKA_API_PRODUCE,
            api_version,
            w.as_slice(),
            false,
            deadline,
            cancel,
        )?;
        let mut r = KafkaWireReader::new(&resp);
        let t_count = r.read_array_len()?;
        for _ in 0..t_count {
            let t_name = r.read_string()?;
            let p_count = r.read_array_len()?;
            for _ in 0..p_count {
                let p_idx = r.read_i32()?;
                let error_code = r.read_i16()?;
                let base_offset = r.read_i64()?;
                let log_append_time_ms = r.read_i64()?;
                if api_version == 7 {
                    let _log_start_offset = r.read_i64()?;
                }
                if t_name == topic && p_idx == partition {
                    if error_code != 0 {
                        return Err(DbError::Http(format!(
                            "Kafka Produce error_code={error_code} for {topic}[{partition}]"
                        )));
                    }
                    return Ok(KafkaProducePartitionResponse {
                        topic: t_name,
                        partition: p_idx,
                        error_code,
                        base_offset,
                        log_append_time_ms,
                    });
                }
            }
        }
        Err(DbError::NotFound(format!(
            "Kafka Produce missing response for {topic}[{partition}]"
        )))
    }

    /// `SaslHandshake` (API key `17`, v1).
    pub fn sasl_handshake(&mut self, mechanism: &str) -> Result<Vec<String>> {
        self.sasl_handshake_with_io(mechanism, None, None)
    }

    fn sasl_handshake_with_io(
        &mut self,
        mechanism: &str,
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<String>> {
        let mut w = KafkaWireWriter::new();
        w.write_string(mechanism)?;
        let resp =
            self.send_rpc_with_io(KAFKA_API_SASL_HANDSHAKE, 1, w.as_slice(), false, deadline, cancel)?;
        let mut r = KafkaWireReader::new(&resp);
        let error_code = r.read_i16()?;
        let n = r.read_array_len()?;
        let mut mechs = Vec::with_capacity(n);
        for _ in 0..n {
            mechs.push(r.read_string()?);
        }
        if error_code != 0 {
            return Err(DbError::PermissionDenied(format!(
                "Kafka SaslHandshake rejected mechanism '{mechanism}' (error_code={error_code})"
            )));
        }
        Ok(mechs)
    }

    /// `SaslAuthenticate` (API key `36`, v1) for SASL PLAIN (`\0user\0pass`).
    /// Zeroizes all wire authentication buffers immediately after sending.
    pub fn sasl_authenticate_plain(&mut self, creds: &KafkaSaslPlain) -> Result<()> {
        self.sasl_authenticate_plain_with_io(creds, None, None)
    }

    fn sasl_authenticate_plain_with_io(
        &mut self,
        creds: &KafkaSaslPlain,
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        let user_bytes = creds.username.as_bytes();
        let pass_bytes = creds.password.expose().as_bytes();
        let mut auth_bytes = Vec::with_capacity(2 + user_bytes.len() + pass_bytes.len());
        auth_bytes.push(0);
        auth_bytes.extend_from_slice(user_bytes);
        auth_bytes.push(0);
        auth_bytes.extend_from_slice(pass_bytes);

        let mut w = KafkaWireWriter::with_capacity(4 + auth_bytes.len());
        w.write_bytes(&auth_bytes)?;
        zeroize_bytes(&mut auth_bytes);

        let mut body = w.into_bytes();
        let resp_res =
            self.send_rpc_with_io(KAFKA_API_SASL_AUTHENTICATE, 1, &body, true, deadline, cancel);
        zeroize_bytes(&mut body);
        let resp = resp_res?;

        let mut r = KafkaWireReader::new(&resp);
        let error_code = r.read_i16()?;
        let error_msg = r.read_nullable_string()?;
        let _server_auth = r.read_bytes()?;
        if r.remaining() >= 8 {
            let _session_lifetime_ms = r.read_i64()?;
        }
        if error_code != 0 {
            return Err(DbError::PermissionDenied(format!(
                "Kafka SaslAuthenticate failed (error_code={error_code}): {}",
                error_msg.unwrap_or_else(|| "authentication failed".into())
            )));
        }
        Ok(())
    }
}

#[inline]
fn is_retryable_coordinator_error(code: i16) -> bool {
    matches!(
        code,
        KAFKA_ERR_COORDINATOR_LOAD_IN_PROGRESS
            | KAFKA_ERR_COORDINATOR_NOT_AVAILABLE
            | KAFKA_ERR_NOT_COORDINATOR
    )
}

fn normalize_kafka_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.to_ascii_lowercase()
}

fn format_kafka_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.contains(':') {
        format!("[{unbracketed}]:{port}")
    } else {
        format!("{unbracketed}:{port}")
    }
}

struct CoordinatorConnectCtx<'a> {
    brokers: &'a [String],
    base_cfg: &'a KafkaClientConfig,
    tls_cfg: Option<&'a TlsClientConfig>,
    pool: Option<&'a KafkaSessionPool>,
    round_id: u64,
    limits: KafkaCallLimits,
}

fn check_kafka_deadline(deadline: Option<Instant>, context: &str) -> Result<()> {
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Err(DbError::Timeout(format!(
            "Kafka {context} did not finish within its time limit"
        )));
    }
    Ok(())
}

fn sleep_bounded_to_deadline(delay_ms: u64, deadline: Option<Instant>, context: &str) -> Result<()> {
    let delay = Duration::from_millis(delay_ms);
    std::thread::sleep(deadline.map_or(delay, |dl| {
        delay.min(dl.saturating_duration_since(Instant::now()))
    }));
    check_kafka_deadline(deadline, context)
}

impl CoordinatorConnectCtx<'_> {
    /// Configured brokers other than `bootstrap_broker` that are not paused.
    fn alternates(&self, bootstrap_broker: &str) -> Vec<&str> {
        let mut seen = HashSet::from([normalize_broker_key(bootstrap_broker)]);
        self.brokers
            .iter()
            .filter(|broker| {
                seen.insert(normalize_broker_key(broker))
                    && self
                        .pool
                        .is_none_or(|p| p.check_broker_backoff(broker).is_none())
            })
            .map(String::as_str)
            .collect()
    }

    /// Connect again to the broker that the partition is read from.
    fn reconnect(
        &self,
        broker: &str,
    ) -> std::result::Result<KafkaWireClient, KafkaCallFailure> {
        let mut cfg = self.base_cfg.clone();
        cfg.broker = broker.to_string();
        KafkaWireClient::connect_for_source(&cfg, self.tls_cfg, self.limits, self.pool)
    }

    /// Ask one other configured broker for the coordinator, over a pooled connection if there is
    /// one. The connection goes back to the pool if the broker has answered.
    fn ask_alternate(
        &self,
        broker: &str,
        limits: KafkaCallLimits,
        group_id: &str,
    ) -> std::result::Result<KafkaCoordinator, (Option<i16>, KafkaCallFailure)> {
        let mut cfg = self.base_cfg.clone();
        cfg.broker = broker.to_string();
        let mut idle_client = self.pool.and_then(|p| p.take_idle(&cfg));
        loop {
            let pooled = idle_client.is_some();
            let mut client = match idle_client.take() {
                Some(mut client) => {
                    client.set_call_limits(Some(limits));
                    client
                }
                None => KafkaWireClient::connect_for_source(&cfg, self.tls_cfg, limits, self.pool)
                    .map_err(|failure| (None, failure))?,
            };
            let answer = match client.find_coordinator_with_code(group_id) {
                // The broker may close an idle pooled connection at any time: ask on a new one.
                Err((None, DbError::Io(_))) if pooled => continue,
                Ok(coord) => Ok(coord),
                Err((code, err)) => Err((code, client.call_failure(broker, err))),
            };
            if let Some(p) = self.pool {
                p.checkin(&cfg, client);
            }
            return answer;
        }
    }
}

/// Ask the broker that the partition is read from for the coordinator of `group_id`, and the other
/// configured brokers when it closes the connection or stays silent.
fn find_coordinator_with_retries(
    bootstrap_client: &mut KafkaWireClient,
    bootstrap_broker: &str,
    ctx: &CoordinatorConnectCtx<'_>,
    group_id: &str,
) -> std::result::Result<KafkaCoordinator, KafkaCallFailure> {
    let mut last_err: Option<DbError> = None;
    for attempt in 0..KAFKA_COORDINATOR_MAX_ATTEMPTS {
        check_kafka_deadline(ctx.limits.deadline, "FindCoordinator")
            .map_err(KafkaCallFailure::source_only)?;
        let alternates = ctx.alternates(bootstrap_broker);
        // The lookups share the time limit of a commit with the commit itself.
        let first_limits = if alternates.is_empty() {
            ctx.limits
        } else {
            ctx.limits.share_of(alternates.len() + 2)
        };
        let paused = ctx
            .pool
            .filter(|_| ctx.limits.deadline.is_some())
            .and_then(|p| p.check_broker_backoff(bootstrap_broker));
        let asked = if let Some(err) = &paused {
            // Commits run one after another. An earlier one has just found this broker down, so do
            // not make the partitions behind it wait for it again.
            Err((
                None,
                DbError::Http(format!("Kafka broker '{bootstrap_broker}' backed off: {err}")),
            ))
        } else {
            bootstrap_client.set_call_limits(Some(first_limits));
            let asked = bootstrap_client.find_coordinator_with_code(group_id);
            bootstrap_client.set_call_limits(Some(ctx.limits));
            asked
        };
        match asked {
            Ok(coord) => return Ok(coord),
            Err((Some(code), err)) if is_retryable_coordinator_error(code) => {
                last_err = Some(err);
            }
            Err((Some(_), err)) => return Err(KafkaCallFailure::source_only(err)),
            Err((None, err)) => {
                let ask_once = paused.is_some() || matches!(err, DbError::Timeout(_));
                let waited = bootstrap_client.call_started.elapsed();
                let first_failure = bootstrap_client.call_failure(bootstrap_broker, err);
                let mut found_retryable = false;
                let mut alt_err: Option<DbError> = None;
                for (idx, alt_broker) in alternates.iter().enumerate() {
                    if check_kafka_deadline(ctx.limits.deadline, "FindCoordinator").is_err() {
                        break;
                    }
                    let limits = ctx.limits.share_of(alternates.len() - idx + 1);
                    match ctx.ask_alternate(alt_broker, limits, group_id) {
                        Ok(coord) => {
                            // The partition was just read from the silent broker. A wait that was
                            // cut short for the others is not enough to pause it for that.
                            if let Some(p) = ctx.pool
                                && waited >= ctx.limits.full_try()
                            {
                                p.note_call_failure(&first_failure, ctx.round_id);
                            }
                            return Ok(coord);
                        }
                        Err((Some(code), failure)) if is_retryable_coordinator_error(code) => {
                            alt_err = Some(failure.err);
                            found_retryable = true;
                        }
                        Err((Some(_), failure)) => return Err(failure),
                        Err((None, failure)) => {
                            if let Some(p) = ctx.pool {
                                p.note_call_failure(&failure, ctx.round_id);
                            }
                            alt_err = Some(failure.err);
                        }
                    }
                }
                if ask_once {
                    // The partition is read from this broker too, so do not wait for it again. No
                    // broker has answered, so the silent one is paused after its share of the time
                    // limit, which is never less than the least full try.
                    return Err(first_failure);
                }
                let err = alt_err.unwrap_or(first_failure.err);
                if !found_retryable
                    && !matches!(err, DbError::Io(_) | DbError::Timeout(_) | DbError::Http(_))
                {
                    return Err(KafkaCallFailure::source_only(err));
                }
                last_err = Some(err);
                if attempt + 1 < KAFKA_COORDINATOR_MAX_ATTEMPTS {
                    match ctx.reconnect(bootstrap_broker) {
                        Ok(reconnected) => *bootstrap_client = reconnected,
                        Err(failure) if failure.down_broker.is_some() => return Err(failure),
                        Err(_) => {}
                    }
                }
            }
        }
        if attempt + 1 < KAFKA_COORDINATOR_MAX_ATTEMPTS {
            let delay = KAFKA_COORDINATOR_BACKOFF_MS
                [attempt.min(KAFKA_COORDINATOR_BACKOFF_MS.len() - 1)];
            sleep_bounded_to_deadline(delay, ctx.limits.deadline, "FindCoordinator")
                .map_err(KafkaCallFailure::source_only)?;
        }
    }
    Err(KafkaCallFailure::source_only(last_err.unwrap_or_else(|| {
        DbError::Http(format!(
            "Kafka FindCoordinator failed for group '{group_id}' after {KAFKA_COORDINATOR_MAX_ATTEMPTS} attempts"
        ))
    })))
}

struct KafkaCoordinatorSession {
    base_endpoint: (String, u16),
    dedicated: Option<((String, u16), KafkaWireClient)>,
    uses_bootstrap: Option<bool>,
}

impl KafkaCoordinatorSession {
    fn new(base_cfg: &KafkaClientConfig) -> Result<Self> {
        let (host, port) = parse_host_port(&base_cfg.broker, Some(9092))?;
        Ok(Self {
            base_endpoint: (normalize_kafka_host(&host), port),
            dedicated: None,
            uses_bootstrap: None,
        })
    }

    fn ensure_connected(
        &mut self,
        bootstrap_client: &mut KafkaWireClient,
        bootstrap_broker: &str,
        ctx: &CoordinatorConnectCtx<'_>,
        group_id: &str,
        force_refresh: bool,
    ) -> std::result::Result<(), KafkaCallFailure> {
        if !force_refresh && self.uses_bootstrap.is_some() {
            return Ok(());
        }
        let coord = if !force_refresh
            && let Some(p) = ctx.pool
            && let Some(cached) = p.cached_coordinator(ctx.brokers, group_id, ctx.base_cfg)
        {
            cached
        } else {
            let discovered =
                find_coordinator_with_retries(bootstrap_client, bootstrap_broker, ctx, group_id)?;
            if let Some(p) = ctx.pool {
                p.cache_coordinator(ctx.brokers, group_id, ctx.base_cfg, discovered.clone());
            }
            discovered
        };
        let coord_port = u16::try_from(coord.port).map_err(|_| {
            KafkaCallFailure::source_only(DbError::Codec(format!(
                "Kafka FindCoordinator returned out-of-range port {}",
                coord.port
            )))
        })?;
        let endpoint = (normalize_kafka_host(&coord.host), coord_port);
        if endpoint == self.base_endpoint {
            self.release_dedicated(ctx.pool, ctx.base_cfg);
            self.uses_bootstrap = Some(true);
            return Ok(());
        }
        if let Some((ref cur_ep, _)) = self.dedicated
            && *cur_ep == endpoint
        {
            self.uses_bootstrap = Some(false);
            return Ok(());
        }
        self.release_dedicated(ctx.pool, ctx.base_cfg);
        let mut coord_cfg = ctx.base_cfg.clone();
        coord_cfg.broker = format_kafka_host_port(&endpoint.0, endpoint.1);
        if let Some(p) = ctx.pool
            && p.check_broker_backoff(&coord_cfg.broker).is_some()
        {
            // Advertised coordinator is already marked unreachable; fall back cleanly to
            // bootstrap (works immediately behind port-forwards and fails fast on real clusters).
            self.uses_bootstrap = Some(true);
            return Ok(());
        }
        let connected = match ctx.pool {
            Some(p) => p.checkout(&coord_cfg, ctx.tls_cfg, ctx.limits),
            None => KafkaWireClient::connect_for_source(&coord_cfg, ctx.tls_cfg, ctx.limits, None),
        };
        match connected {
            Ok(coord_client) => {
                self.dedicated = Some((endpoint, coord_client));
                self.uses_bootstrap = Some(false);
            }
            Err(failure) => {
                if let Some(p) = ctx.pool {
                    p.note_call_failure(&failure, ctx.round_id);
                }
                // When the broker-advertised coordinator host:port cannot be used from TrajectDB
                // (e.g. private/internal advertised listener behind a TCP proxy or port-forward),
                // fall back cleanly to the already-connected bootstrap broker.
                self.uses_bootstrap = Some(true);
            }
        }
        Ok(())
    }

    fn active_broker(&self, bootstrap_broker: &str) -> String {
        if self.uses_bootstrap == Some(false)
            && let Some(((ref host, port), _)) = self.dedicated
        {
            return format_kafka_host_port(host, port);
        }
        bootstrap_broker.to_string()
    }

    fn return_to_pool(mut self, pool: Option<&KafkaSessionPool>, base_cfg: &KafkaClientConfig) {
        self.release_dedicated(pool, base_cfg);
    }

    /// Give up the connection to the coordinator. The pool keeps it if it can be used again.
    fn release_dedicated(
        &mut self,
        pool: Option<&KafkaSessionPool>,
        base_cfg: &KafkaClientConfig,
    ) {
        if let Some(((host, port), client)) = self.dedicated.take()
            && let Some(p) = pool
        {
            let mut cfg = base_cfg.clone();
            cfg.broker = format_kafka_host_port(&host, port);
            p.checkin(&cfg, client);
        }
    }

    fn client_mut<'a>(
        &'a mut self,
        bootstrap_client: &'a mut KafkaWireClient,
    ) -> &'a mut KafkaWireClient {
        if self.uses_bootstrap == Some(false)
            && let Some((_, ref mut coord_client)) = self.dedicated
        {
            return coord_client;
        }
        bootstrap_client
    }

    fn offset_fetch_with_retry(
        &mut self,
        bootstrap_client: &mut KafkaWireClient,
        bootstrap_broker: &str,
        ctx: &CoordinatorConnectCtx<'_>,
        group_id: &str,
        topic: &str,
        partitions: &[i32],
    ) -> std::result::Result<BTreeMap<i32, i64>, KafkaCallFailure> {
        self.call_coordinator_with_retry(
            bootstrap_client,
            bootstrap_broker,
            ctx,
            group_id,
            "OffsetFetch",
            |client| client.offset_fetch_with_code(group_id, topic, partitions),
        )
    }

    fn offset_commit_with_retry(
        &mut self,
        bootstrap_client: &mut KafkaWireClient,
        bootstrap_broker: &str,
        ctx: &CoordinatorConnectCtx<'_>,
        entry: OffsetCommitEntry<'_>,
    ) -> std::result::Result<(), KafkaCallFailure> {
        let OffsetCommitEntry {
            group_id,
            topic,
            partition,
            committed_offset,
            metadata,
        } = entry;
        self.call_coordinator_with_retry(
            bootstrap_client,
            bootstrap_broker,
            ctx,
            group_id,
            "OffsetCommit",
            |client| {
                client.offset_commit_with_code(
                    group_id,
                    topic,
                    partition,
                    committed_offset,
                    metadata,
                )
            },
        )
    }

    /// Run `call` against the group coordinator. A coordinator that moved, is still loading, or
    /// closed the connection is looked up again; every other failure ends the call.
    fn call_coordinator_with_retry<T>(
        &mut self,
        bootstrap_client: &mut KafkaWireClient,
        bootstrap_broker: &str,
        ctx: &CoordinatorConnectCtx<'_>,
        group_id: &str,
        api_name: &str,
        mut call: impl FnMut(&mut KafkaWireClient) -> std::result::Result<T, (Option<i16>, DbError)>,
    ) -> std::result::Result<T, KafkaCallFailure> {
        let mut force_refresh = false;
        let mut last_err: Option<DbError> = None;
        for attempt in 0..KAFKA_COORDINATOR_MAX_ATTEMPTS {
            check_kafka_deadline(ctx.limits.deadline, api_name)
                .map_err(KafkaCallFailure::source_only)?;
            self.ensure_connected(bootstrap_client, bootstrap_broker, ctx, group_id, force_refresh)?;
            let active_addr = self.active_broker(bootstrap_broker);
            if self.uses_bootstrap == Some(true)
                && bootstrap_client.unfinished
                && ctx
                    .pool
                    .is_none_or(|p| p.check_broker_backoff(bootstrap_broker).is_none())
            {
                // Another broker named the coordinator after this connection had failed.
                *bootstrap_client = ctx.reconnect(bootstrap_broker)?;
            }
            if ctx.limits.deadline.is_some()
                && let Some(p) = ctx.pool
                && let Some(err) = p.check_broker_backoff(&active_addr)
            {
                // Commits run one after another. Another partition has just found this broker down,
                // so do not make the partitions behind this one wait for it again.
                self.release_dedicated(ctx.pool, ctx.base_cfg);
                self.uses_bootstrap = None;
                return Err(KafkaCallFailure::source_only(DbError::Http(format!(
                    "Kafka broker '{active_addr}' backed off: {err}"
                ))));
            }
            let client = self.client_mut(bootstrap_client);
            client.set_call_limits(Some(ctx.limits));
            let (code, err) = match call(client) {
                Ok(done) => {
                    if let Some(p) = ctx.pool {
                        p.clear_broker_backoff(&active_addr);
                    }
                    return Ok(done);
                }
                Err(failed) => failed,
            };
            let failure = client.call_failure(&active_addr, err);
            let Some(code) = code else {
                // The connection cannot be used any more.
                let dedicated = self.uses_bootstrap == Some(false);
                if dedicated {
                    self.dedicated = None;
                    self.uses_bootstrap = None;
                }
                if !dedicated || !matches!(failure.err, DbError::Io(_)) {
                    return Err(failure);
                }
                // The coordinator may close an idle pooled connection at any time.
                if let Some(p) = ctx.pool {
                    p.invalidate_coordinator(ctx.brokers, group_id, ctx.base_cfg);
                }
                last_err = Some(failure.err);
                force_refresh = true;
                continue;
            };
            if let Some(p) = ctx.pool {
                p.clear_broker_backoff(&active_addr);
            }
            if !is_retryable_coordinator_error(code) {
                return Err(failure);
            }
            if let Some(p) = ctx.pool {
                p.invalidate_coordinator(ctx.brokers, group_id, ctx.base_cfg);
            }
            last_err = Some(failure.err);
            force_refresh = true;
            if attempt + 1 < KAFKA_COORDINATOR_MAX_ATTEMPTS {
                let delay = KAFKA_COORDINATOR_BACKOFF_MS
                    [attempt.min(KAFKA_COORDINATOR_BACKOFF_MS.len() - 1)];
                sleep_bounded_to_deadline(delay, ctx.limits.deadline, api_name)
                    .map_err(KafkaCallFailure::source_only)?;
            }
        }
        Err(KafkaCallFailure::source_only(last_err.unwrap_or_else(|| {
            DbError::Http(format!(
                "Kafka {api_name} failed for group '{group_id}' after {KAFKA_COORDINATOR_MAX_ATTEMPTS} attempts"
            ))
        })))
    }
}

const KAFKA_META_TTL: Duration = Duration::from_secs(30);
const KAFKA_MAX_IDLE_CONNS_PER_BROKER: usize = 16;
const KAFKA_IDLE_CONN_TTL: Duration = Duration::from_secs(60);
const KAFKA_BACKOFF_BASE_SECS: u64 = 15;
const KAFKA_BACKOFF_MAX_SECS: u64 = 60;

#[inline]
fn is_retryable_leader_error(code: i16) -> bool {
    // 3 = UNKNOWN_TOPIC_OR_PARTITION, 5 = LEADER_NOT_AVAILABLE, 6 = NOT_LEADER_OR_FOLLOWER
    matches!(code, 3 | 5 | 6)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct KafkaPoolScopeKey {
    use_tls: bool,
    tls_server_name: Option<String>,
    sasl_username: Option<String>,
    sasl_password_hash: Option<[u8; 32]>,
    allow_private_endpoints_for_test: bool,
}

impl KafkaPoolScopeKey {
    fn from_cfg(cfg: &KafkaClientConfig) -> Self {
        let (sasl_username, sasl_password_hash) = match cfg.sasl_plain.as_ref() {
            Some(s) => {
                let mut h = crate::crypto::blake3::Blake3Hasher::new();
                h.update(b"tdb-kafka-pool-sasl-v1\0");
                h.update(s.username.as_bytes());
                h.update(b"\0");
                h.update(s.password.expose().as_bytes());
                (Some(s.username.clone()), Some(h.finalize()))
            }
            None => (None, None),
        };
        Self {
            use_tls: cfg.use_tls,
            tls_server_name: cfg.tls_server_name.clone(),
            sasl_username,
            sasl_password_hash,
            allow_private_endpoints_for_test: cfg.allow_private_endpoints_for_test,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BrokerPoolKey {
    broker: String,
    /// Each source has its own client ID, which every request carries. Brokers use it for quotas,
    /// metrics and request logs, so a connection is never used for another source.
    client_id: String,
    scope: KafkaPoolScopeKey,
}

impl BrokerPoolKey {
    fn from_cfg(cfg: &KafkaClientConfig) -> Self {
        Self {
            broker: normalize_broker_key(&cfg.broker),
            client_id: cfg.client_id.clone(),
            scope: KafkaPoolScopeKey::from_cfg(cfg),
        }
    }
}

/// Cached topic partition leader map discovered via Kafka `Metadata` (API key 3).
#[derive(Debug, Clone)]
pub(crate) struct TopicRouteSnapshot {
    pub(crate) fetched_at: Instant,
    pub(crate) supports_metadata: bool,
    pub(crate) partitions: Vec<i32>,
    pub(crate) leaders: HashMap<i32, String>,
}

type KafkaMetaKey = (Vec<String>, String, KafkaPoolScopeKey);
type KafkaNegativeMetaKey = (Vec<String>, String, KafkaPoolScopeKey, String);
type KafkaCoordCache = HashMap<(Vec<String>, String, KafkaPoolScopeKey), (Instant, KafkaCoordinator)>;

type KafkaBackoffEntry = (Instant, u32, u64, String);
type KafkaBackoffMap = HashMap<String, KafkaBackoffEntry>;

struct PooledKafkaConn {
    client: KafkaWireClient,
    returned_at: Instant,
}

fn normalize_broker_key(broker: &str) -> String {
    match parse_host_port(broker, Some(9092)) {
        Ok((host, port)) => format_kafka_host_port(&normalize_kafka_host(&host), port),
        Err(_) => broker.trim().to_ascii_lowercase(),
    }
}

fn exponential_backoff_duration(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(4);
    let secs = KAFKA_BACKOFF_BASE_SECS
        .saturating_mul(1u64 << shift)
        .min(KAFKA_BACKOFF_MAX_SECS);
    Duration::from_secs(secs)
}

/// Record a failure under `key` and return how long its pause lasts. One poll round counts as one
/// failure, however many threads report it. A pause that has already ended while the round is
/// still running starts again with the same count, so the rest of a long round does not wait for
/// the same broker again.
fn note_failure_for_round(
    map: &mut KafkaBackoffMap,
    key: String,
    round_id: u64,
    err: String,
) -> Duration {
    let now = Instant::now();
    let failures = match map.get(&key) {
        Some((until, failures, round, _)) if round_id != 0 && *round == round_id => {
            let rest = until.saturating_duration_since(now);
            if !rest.is_zero() {
                return rest;
            }
            *failures
        }
        Some((_, failures, _, _)) => failures.saturating_add(1),
        None => 1,
    };
    let pause = exponential_backoff_duration(failures);
    map.insert(key, (now + pause, failures, round_id, err));
    pause
}

/// Close the idle connections that are too old or whose source `keep` rejects.
fn retain_idle(
    map: &mut HashMap<BrokerPoolKey, Vec<PooledKafkaConn>>,
    keep: impl Fn(&str) -> bool,
) {
    let now = Instant::now();
    map.retain(|key, bucket| {
        if !keep(&key.client_id) {
            return false;
        }
        bucket.retain(|conn| {
            now.saturating_duration_since(conn.returned_at) < KAFKA_IDLE_CONN_TTL
        });
        !bucket.is_empty()
    });
}

/// Reusable thread-safe Kafka broker connection pool and topic metadata/coordinator cache.
pub(crate) struct KafkaSessionPool {
    conns: Mutex<HashMap<BrokerPoolKey, Vec<PooledKafkaConn>>>,
    meta_cache: RwLock<HashMap<KafkaMetaKey, TopicRouteSnapshot>>,
    negative_meta_cache: RwLock<HashMap<KafkaNegativeMetaKey, TopicRouteSnapshot>>,
    coord_cache: RwLock<KafkaCoordCache>,
    source_failure_backoff: RwLock<KafkaBackoffMap>,
    broker_failure_backoff: RwLock<KafkaBackoffMap>,
    last_answers: Mutex<HashMap<String, BrokerLastAnswer>>,
    poll_round_seq: std::sync::atomic::AtomicU64,
    active_client_ids: RwLock<Option<HashSet<String>>>,
}

impl Default for KafkaSessionPool {
    fn default() -> Self {
        Self::new()
    }
}

impl KafkaSessionPool {
    pub(crate) fn new() -> Self {
        Self {
            conns: Mutex::new(HashMap::new()),
            meta_cache: RwLock::new(HashMap::new()),
            negative_meta_cache: RwLock::new(HashMap::new()),
            coord_cache: RwLock::new(HashMap::new()),
            source_failure_backoff: RwLock::new(HashMap::new()),
            broker_failure_backoff: RwLock::new(HashMap::new()),
            last_answers: Mutex::new(HashMap::new()),
            poll_round_seq: std::sync::atomic::AtomicU64::new(1),
            active_client_ids: RwLock::new(None),
        }
    }

    pub(crate) fn next_poll_round_id(&self) -> u64 {
        self.poll_round_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn check_source_backoff(&self, client_id: &str) -> Option<String> {
        let guard = self.source_failure_backoff.read().ok()?;
        let (until, _, _, err) = guard.get(client_id)?;
        if Instant::now() < *until {
            Some(err.clone())
        } else {
            None
        }
    }

    pub(crate) fn note_source_unreachable_for_round(
        &self,
        client_id: &str,
        round_id: u64,
        err: String,
    ) -> Duration {
        match self.source_failure_backoff.write() {
            Ok(mut guard) => note_failure_for_round(&mut guard, client_id.to_string(), round_id, err),
            Err(_) => Duration::from_secs(KAFKA_BACKOFF_BASE_SECS),
        }
    }

    pub(crate) fn clear_source_backoff(&self, client_id: &str) {
        if let Ok(mut guard) = self.source_failure_backoff.write() {
            guard.remove(client_id);
        }
    }

    pub(crate) fn check_broker_backoff(&self, broker: &str) -> Option<String> {
        let key = normalize_broker_key(broker);
        let guard = self.broker_failure_backoff.read().ok()?;
        let (until, _, _, err) = guard.get(&key)?;
        if Instant::now() < *until {
            Some(err.clone())
        } else {
            None
        }
    }

    pub(crate) fn broker_backoff_state(&self, broker: &str) -> Option<(u32, u64)> {
        let key = normalize_broker_key(broker);
        let guard = self.broker_failure_backoff.read().ok()?;
        let (until, failures, _, _) = guard.get(&key)?;
        let now = Instant::now();
        if now < *until {
            Some((*failures, until.saturating_duration_since(now).as_millis() as u64))
        } else {
            None
        }
    }

    pub(crate) fn expire_broker_backoff_for_test(&self, broker: &str) {
        let key = normalize_broker_key(broker);
        if let Ok(mut guard) = self.broker_failure_backoff.write()
            && let Some(entry) = guard.get_mut(&key)
        {
            entry.0 = Instant::now() - Duration::from_millis(1);
        }
    }

    #[cfg(test)]
    pub(crate) fn note_broker_unreachable(&self, broker: &str, err: String) -> Duration {
        self.note_broker_unreachable_for_round(broker, 0, err)
    }

    pub(crate) fn note_broker_unreachable_for_round(
        &self,
        broker: &str,
        round_id: u64,
        err: String,
    ) -> Duration {
        let key = normalize_broker_key(broker);
        match self.broker_failure_backoff.write() {
            Ok(mut guard) => note_failure_for_round(&mut guard, key, round_id, err),
            Err(_) => Duration::from_secs(KAFKA_BACKOFF_BASE_SECS),
        }
    }

    /// Mark the broker that `failure` found down, if any, for every source.
    fn note_call_failure(&self, failure: &KafkaCallFailure, round_id: u64) {
        if let Some(broker) = &failure.down_broker {
            let _ =
                self.note_broker_unreachable_for_round(broker, round_id, failure.err.to_string());
        }
    }

    pub(crate) fn clear_broker_backoff(&self, broker: &str) {
        let key = normalize_broker_key(broker);
        if let Ok(mut guard) = self.broker_failure_backoff.write() {
            guard.remove(&key);
        }
    }

    pub(crate) fn all_brokers_backed_off(&self, brokers: &[String]) -> Option<String> {
        if brokers.is_empty() {
            return None;
        }
        let mut last_err = None;
        for b in brokers {
            last_err = Some(self.check_broker_backoff(b)?);
        }
        last_err
    }

    /// Synchronize the set of live Kafka source `client_id`s and immediately close any idle
    /// pooled connections belonging to removed sources (including closing all connections and
    /// caches when the last Kafka source is removed).
    pub(crate) fn sync_active_kafka_sources(&self, active_ids: &HashSet<String>) {
        if let Ok(mut guard) = self.active_client_ids.write() {
            *guard = Some(active_ids.clone());
        }
        if let Ok(mut map) = self.conns.lock() {
            retain_idle(&mut map, |client_id| active_ids.contains(client_id));
        }
        if active_ids.is_empty() {
            if let Ok(mut guard) = self.meta_cache.write() {
                guard.clear();
            }
            if let Ok(mut guard) = self.negative_meta_cache.write() {
                guard.clear();
            }
            if let Ok(mut guard) = self.coord_cache.write() {
                guard.clear();
            }
        }
    }

    /// Whether a live source uses `broker`: it is one of the configured brokers of a list in
    /// `live`, or a leader or group coordinator that was found through such a list.
    fn broker_in_use(&self, broker: &str, live: &[Vec<String>]) -> bool {
        let key = normalize_broker_key(broker);
        let same = |other: &str| normalize_broker_key(other) == key;
        live.iter().flatten().any(|b| same(b))
            || self.meta_cache.read().is_ok_and(|cache| {
                cache.iter().any(|((brokers, _, _), route)| {
                    live.contains(brokers) && route.leaders.values().any(|leader| same(leader))
                })
            })
            || self.coord_cache.read().is_ok_and(|cache| {
                cache.iter().any(|((brokers, _, _), (_, coord))| {
                    live.contains(brokers)
                        && u16::try_from(coord.port)
                            .is_ok_and(|port| same(&format_kafka_host_port(&coord.host, port)))
                })
            })
    }

    /// Clear per-source failure backoff, negative Metadata cache entries and idle pooled
    /// connections owned by this source when it is re-registered or dropped. The backoff marks of
    /// its `brokers` are cleared too, except for a broker that another live source uses: `live`
    /// holds the broker lists of these sources, and they still need the mark.
    pub(crate) fn clear_source_state(
        &self,
        client_id: &str,
        brokers: &[String],
        live: &[Vec<String>],
    ) {
        self.clear_source_backoff(client_id);
        for b in brokers {
            if !self.broker_in_use(b, live) {
                self.clear_broker_backoff(b);
            }
        }
        if let Ok(mut guard) = self.negative_meta_cache.write() {
            guard.retain(|(_, _, _, cid), _| cid != client_id);
        }
        if let Ok(mut map) = self.conns.lock() {
            retain_idle(&mut map, |owner| owner != client_id);
        }
    }

    pub(crate) fn idle_bucket_count(&self) -> usize {
        self.conns.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub(crate) fn take_idle(&self, cfg: &KafkaClientConfig) -> Option<KafkaWireClient> {
        let key = BrokerPoolKey::from_cfg(cfg);
        let mut map = self.conns.lock().ok()?;
        let now = Instant::now();
        let mut result = None;
        if let Some(bucket) = map.get_mut(&key) {
            while let Some(entry) = bucket.pop() {
                if now.saturating_duration_since(entry.returned_at) >= KAFKA_IDLE_CONN_TTL {
                    continue;
                }
                if entry.client.is_idle_alive() {
                    let mut client = entry.client;
                    client.set_base_timeout(Duration::from_millis(cfg.timeout_ms.max(100)));
                    result = Some(client);
                    break;
                }
            }
            if bucket.is_empty() {
                map.remove(&key);
            }
        }
        result
    }

    fn checkout(
        &self,
        cfg: &KafkaClientConfig,
        tls_cfg: Option<&TlsClientConfig>,
        limits: KafkaCallLimits,
    ) -> std::result::Result<KafkaWireClient, KafkaCallFailure> {
        if let Some(mut client) = self.take_idle(cfg) {
            client.set_call_limits(Some(limits));
            return Ok(client);
        }
        KafkaWireClient::connect_for_source(cfg, tls_cfg, limits, Some(self))
    }

    /// The time at which `broker` last sent something, shared by all connections to it.
    fn last_answer(&self, broker: &str) -> BrokerLastAnswer {
        let Ok(mut map) = self.last_answers.lock() else {
            return BrokerLastAnswer::default();
        };
        // An entry is of use only as long as a connection, or an attempt to connect, holds it.
        map.retain(|_, answer| Arc::strong_count(&answer.0) > 1);
        map.entry(normalize_broker_key(broker)).or_default().clone()
    }

    pub(crate) fn checkin(&self, cfg: &KafkaClientConfig, mut client: KafkaWireClient) {
        if client.throttled || client.unfinished {
            return;
        }
        if let Ok(guard) = self.active_client_ids.read()
            && let Some(ref active) = *guard
            && !active.contains(&cfg.client_id)
        {
            drop(client);
            return;
        }
        client.set_call_limits(None);
        let key = BrokerPoolKey::from_cfg(cfg);
        if let Ok(mut map) = self.conns.lock() {
            let now = Instant::now();
            // Evict expired idle sockets across buckets opportunistically.
            retain_idle(&mut map, |_| true);
            let bucket = map.entry(key).or_default();
            if bucket.len() < KAFKA_MAX_IDLE_CONNS_PER_BROKER {
                bucket.push(PooledKafkaConn {
                    client,
                    returned_at: now,
                });
            }
        }
    }

    fn cached_coordinator(
        &self,
        brokers: &[String],
        group_id: &str,
        base_cfg: &KafkaClientConfig,
    ) -> Option<KafkaCoordinator> {
        let key = (
            brokers.to_vec(),
            group_id.to_string(),
            KafkaPoolScopeKey::from_cfg(base_cfg),
        );
        let guard = self.coord_cache.read().ok()?;
        let (ts, coord) = guard.get(&key)?;
        if ts.elapsed() < KAFKA_META_TTL {
            Some(coord.clone())
        } else {
            None
        }
    }

    fn cache_coordinator(
        &self,
        brokers: &[String],
        group_id: &str,
        base_cfg: &KafkaClientConfig,
        coord: KafkaCoordinator,
    ) {
        let key = (
            brokers.to_vec(),
            group_id.to_string(),
            KafkaPoolScopeKey::from_cfg(base_cfg),
        );
        if let Ok(mut guard) = self.coord_cache.write() {
            guard.insert(key, (Instant::now(), coord));
        }
    }

    fn invalidate_coordinator(
        &self,
        brokers: &[String],
        group_id: &str,
        base_cfg: &KafkaClientConfig,
    ) {
        let key = (
            brokers.to_vec(),
            group_id.to_string(),
            KafkaPoolScopeKey::from_cfg(base_cfg),
        );
        if let Ok(mut guard) = self.coord_cache.write() {
            guard.remove(&key);
        }
    }

    pub(crate) fn invalidate_topic(
        &self,
        brokers: &[String],
        topic: &str,
        base_cfg: &KafkaClientConfig,
    ) {
        let scope = KafkaPoolScopeKey::from_cfg(base_cfg);
        let key = (brokers.to_vec(), topic.to_string(), scope.clone());
        if let Ok(mut guard) = self.meta_cache.write() {
            guard.remove(&key);
        }
        let neg_key = (
            brokers.to_vec(),
            topic.to_string(),
            scope,
            base_cfg.client_id.clone(),
        );
        if let Ok(mut guard) = self.negative_meta_cache.write() {
            guard.remove(&neg_key);
        }
    }

    /// Leaders of `topic`, from the cache unless `force_refresh` is set. When no configured broker
    /// can be reached, only this source is paused.
    pub(crate) fn resolve_topic_route(
        &self,
        brokers: &[String],
        base_cfg: &KafkaClientConfig,
        topic: &str,
        tls_cfg: Option<&TlsClientConfig>,
        force_refresh: bool,
        round_id: u64,
    ) -> Result<TopicRouteSnapshot> {
        let scope = KafkaPoolScopeKey::from_cfg(base_cfg);
        let key = (brokers.to_vec(), topic.to_string(), scope.clone());
        let neg_key = (
            brokers.to_vec(),
            topic.to_string(),
            scope,
            base_cfg.client_id.clone(),
        );
        if !force_refresh {
            // Check the pause of this source first, so that a cached entry is not used while the
            // source is paused.
            if let Some(err) = self.check_source_backoff(&base_cfg.client_id) {
                return Err(DbError::Http(err));
            }
            if let Ok(guard) = self.meta_cache.read()
                && let Some(snap) = guard.get(&key)
                && snap.fetched_at.elapsed() < KAFKA_META_TTL
            {
                return Ok(snap.clone());
            }
            if let Ok(guard) = self.negative_meta_cache.read()
                && let Some(snap) = guard.get(&neg_key)
                && snap.fetched_at.elapsed() < KAFKA_META_TTL
            {
                return Ok(snap.clone());
            }
        }
        let route = match fetch_topic_route_uncached(
            brokers,
            base_cfg,
            topic,
            tls_cfg,
            Some(self),
            round_id,
        ) {
            Ok(route) => route,
            Err(err) => {
                // Pause ONLY this source (not sibling sources) when all brokers failed (including
                // login/TLS/policy/config errors).
                let _ = self.note_source_unreachable_for_round(
                    &base_cfg.client_id,
                    round_id,
                    err.to_string(),
                );
                return Err(err);
            }
        };
        self.clear_source_backoff(&base_cfg.client_id);
        if route.supports_metadata {
            if let Ok(mut guard) = self.meta_cache.write() {
                guard.insert(key, route.clone());
            }
            if let Ok(mut guard) = self.negative_meta_cache.write() {
                guard.remove(&neg_key);
            }
        } else if let Ok(mut guard) = self.negative_meta_cache.write() {
            // Scope negative Metadata results to this source/client_id so another source
            // never inherits a failed probe.
            guard.insert(neg_key, route.clone());
        }
        Ok(route)
    }
}

/// Ask the configured brokers in turn for the leaders of `topic`. A broker that is reachable but
/// does not answer `Metadata` still gives a route, without leaders; the error of the last broker is
/// returned when none can be reached.
fn fetch_topic_route_uncached(
    brokers: &[String],
    base_cfg: &KafkaClientConfig,
    topic: &str,
    tls_cfg: Option<&TlsClientConfig>,
    pool: Option<&KafkaSessionPool>,
    round_id: u64,
) -> Result<TopicRouteSnapshot> {
    let policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: base_cfg.allow_private_endpoints_for_test,
    };
    let limits = KafkaCallLimits::from_timeout_ms(base_cfg.timeout_ms);
    let mut any_broker_connected = false;
    let mut last_err: Option<DbError> = None;
    for broker in brokers {
        if let Some(p) = pool
            && let Some(backoff_err) = p.check_broker_backoff(broker)
        {
            last_err = Some(DbError::Http(format!(
                "broker '{broker}' backed off: {backoff_err}"
            )));
            continue;
        }
        let mut cfg = base_cfg.clone();
        cfg.broker = broker.clone();
        let mut idle_client = pool.and_then(|p| p.take_idle(&cfg));
        let answer = loop {
            let pooled = idle_client.is_some();
            let mut client = match idle_client.take() {
                Some(mut client) => {
                    client.set_call_limits(Some(limits));
                    client
                }
                None => match KafkaWireClient::connect_for_source(&cfg, tls_cfg, limits, pool) {
                    Ok(client) => client,
                    Err(failure) => break Err((failure, false)),
                },
            };
            match client.metadata(Some(&[topic])) {
                Ok(meta) => break Ok((meta, client)),
                // The broker may close an idle pooled connection at any time: ask on a new one.
                Err(DbError::Io(_)) if pooled => {}
                Err(err) => break Err((client.call_failure(broker, err), true)),
            }
        };
        let (meta, client) = match answer {
            Ok(answer) => answer,
            Err((failure, accepted)) => {
                // A broker that accepted the connection and is not down (e.g. a minimal broker that
                // does not implement Metadata v1 and closes the socket on unknown API key 3) can
                // still serve the partitions; keep trying remaining brokers before falling back.
                any_broker_connected |= accepted && failure.down_broker.is_none();
                if let Some(p) = pool {
                    p.note_call_failure(&failure, round_id);
                }
                last_err = Some(failure.err);
                continue;
            }
        };
        if let Some(p) = pool {
            p.clear_broker_backoff(broker);
            p.checkin(&cfg, client);
        }
        let mut node_addrs: HashMap<i32, String> = HashMap::with_capacity(meta.brokers.len());
        for b in &meta.brokers {
            if let Ok(port) = u16::try_from(b.port)
                && port > 0
                && validate_endpoint_host_syntax_and_policy(&b.host, port, &policy).is_ok()
            {
                node_addrs.insert(b.node_id, format_kafka_host_port(&b.host, port));
            }
        }
        let mut leaders = HashMap::new();
        let mut partitions = Vec::new();
        if let Some(tmeta) = meta.topics.iter().find(|t| t.name == topic && t.error_code == 0) {
            for pm in &tmeta.partitions {
                partitions.push(pm.partition_index);
                if pm.leader_id >= 0
                    && let Some(addr) = node_addrs.get(&pm.leader_id)
                {
                    leaders.insert(pm.partition_index, addr.clone());
                }
            }
            partitions.sort_unstable();
            partitions.dedup();
        }
        return Ok(TopicRouteSnapshot {
            fetched_at: Instant::now(),
            supports_metadata: true,
            partitions,
            leaders,
        });
    }
    if any_broker_connected {
        return Ok(TopicRouteSnapshot {
            fetched_at: Instant::now(),
            supports_metadata: false,
            partitions: Vec::new(),
            leaders: HashMap::new(),
        });
    }
    Err(last_err
        .unwrap_or_else(|| DbError::Http("all configured Kafka brokers unreachable".into())))
}

// ============================================================================
// Pure-Rust NATS Core & JetStream Client
// ============================================================================

/// Configuration for [`NatsJetStreamClient`].
#[derive(Debug, Clone)]
pub struct NatsClientConfig {
    pub addr: String,
    pub client_name: String,
    pub auth_token: Option<SecretString>,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    pub use_tls: bool,
    pub tls_server_name: Option<String>,
    pub timeout_ms: u64,
    pub allow_private_endpoints_for_test: bool,
}

impl Default for NatsClientConfig {
    fn default() -> Self {
        Self {
            addr: String::new(),
            client_name: "trajectdb".into(),
            auth_token: None,
            username: None,
            password: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 10_000,
            allow_private_endpoints_for_test: false,
        }
    }
}

/// Parsed NATS server `INFO` handshake metadata.
#[derive(Debug, Clone, Default)]
pub struct NatsServerInfo {
    pub server_id: String,
    pub version: String,
    pub max_payload: usize,
    pub headers: bool,
    pub jetstream: bool,
    pub tls_required: bool,
}

/// Parsed JetStream publish acknowledgement (`{"stream": "...", "seq": N, "duplicate": bool}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JetStreamPubAck {
    pub stream: String,
    pub seq: u64,
    pub duplicate: bool,
}

/// Subset of NATS JetStream `$JS.API.STREAM.INFO.<stream>` metadata used to detect
/// stream deletion and recreation under the same stream name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JetStreamStreamInfo {
    pub created: Option<String>,
    pub created_ns: Option<u64>,
    pub first_seq: u64,
    pub last_seq: u64,
}

/// Parsed JetStream acknowledgement metadata from `$JS.ACK.<stream>.<consumer>...` reply subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JetStreamMsgMeta {
    pub stream: String,
    pub consumer: String,
    pub delivered_count: u64,
    pub stream_seq: u64,
    pub consumer_seq: u64,
}

/// A received NATS `MSG` or `HMSG` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsMessage {
    pub subject: String,
    pub sid: String,
    pub reply_to: Option<String>,
    pub status_code: Option<u16>,
    pub headers: BTreeMap<String, String>,
    pub payload: Vec<u8>,
}

impl NatsMessage {
    /// Parse JetStream `$JS.ACK.<stream>.<consumer>.<delivered>.<sseq>.<cseq>...` metadata
    /// from `reply_to` if present.
    pub fn jetstream_meta(&self) -> Option<JetStreamMsgMeta> {
        let reply = self.reply_to.as_deref()?;
        let rest = reply.strip_prefix("$JS.ACK.")?;
        let parts: Vec<&str> = rest.split('.').collect();
        // Format: $JS.ACK.<stream>.<consumer>.<num_delivered>.<stream_seq>.<consumer_seq>.<ts>.<pending>
        // (Or with domain/acc hash prefix when >= 9 parts.)
        if parts.len() >= 5 {
            let offset = if parts.len() >= 9 { 2 } else { 0 };
            if parts.len() >= offset + 5 {
                let stream = parts[offset].to_string();
                let consumer = parts[offset + 1].to_string();
                let delivered_count = parts[offset + 2].parse::<u64>().ok()?;
                let stream_seq = parts[offset + 3].parse::<u64>().ok()?;
                let consumer_seq = parts[offset + 4].parse::<u64>().ok()?;
                return Some(JetStreamMsgMeta {
                    stream,
                    consumer,
                    delivered_count,
                    stream_seq,
                    consumer_seq,
                });
            }
        }
        None
    }

    /// Broker store timestamp (Unix nanos) from the `$JS.ACK...` reply subject, if present.
    pub fn jetstream_timestamp_ns(&self) -> Option<u64> {
        let rest = self.reply_to.as_deref()?.strip_prefix("$JS.ACK.")?;
        let parts: Vec<&str> = rest.split('.').collect();
        let offset = if parts.len() >= 9 { 2 } else { 0 };
        parts.get(offset + 5)?.parse::<u64>().ok().filter(|&ts| ts > 0)
    }
}

fn validate_nats_token(label: &str, token: &str) -> Result<()> {
    if token.is_empty()
        || token.len() > 1024
        || !token.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid NATS {label} '{token}'"
        )));
    }
    Ok(())
}

/// Strict JetStream stream/consumer identifier validator (`[A-Za-z0-9_-]`, 1..=256 bytes)
/// preventing dot/wildcard subject pivoting in `$JS.API.CONSUMER.MSG.NEXT.<stream>.<consumer>`.
pub(crate) fn validate_jetstream_ident(label: &str, ident: &str) -> Result<()> {
    if ident.is_empty()
        || ident.len() > 256
        || !ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid JetStream {label} identifier '{ident}': must be 1..=256 ASCII [A-Za-z0-9_-]"
        )));
    }
    Ok(())
}

/// Strict NATS publish subject validator: printable ASCII `0x21..=0x7e`, no `*` or `>` wildcards,
/// and no empty `.`-delimited segments.
pub(crate) fn validate_nats_publish_subject(label: &str, subject: &str) -> Result<()> {
    if subject.is_empty()
        || subject.len() > 1024
        || !subject
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'*' && b != b'>')
        || subject.split('.').any(|seg| seg.is_empty())
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid NATS {label} '{subject}': must be non-empty ASCII without wildcards or empty segments"
        )));
    }
    Ok(())
}

/// Strict NATS subscription subject validator: printable ASCII `0x21..=0x7e`, no empty `.` segments,
/// `*` only as a full token, and `>` only as the final full token.
fn validate_nats_subscribe_subject(label: &str, subject: &str) -> Result<()> {
    if subject.is_empty()
        || subject.len() > 1024
        || !subject.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid NATS {label} '{subject}'"
        )));
    }
    let parts: Vec<&str> = subject.split('.').collect();
    for (idx, seg) in parts.iter().enumerate() {
        if seg.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "invalid NATS {label} '{subject}': empty segment"
            )));
        }
        if seg.contains('*') && *seg != "*" {
            return Err(DbError::InvalidArgument(format!(
                "invalid NATS {label} '{subject}': malformed '*' wildcard"
            )));
        }
        if seg.contains('>') && (*seg != ">" || idx + 1 != parts.len()) {
            return Err(DbError::InvalidArgument(format!(
                "invalid NATS {label} '{subject}': '>' wildcard must be final full segment"
            )));
        }
    }
    Ok(())
}

#[inline]
fn trim_nats_ascii_ws(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// Pure-Rust zero-crate NATS Core & JetStream protocol client over TCP or TLS 1.3.
pub struct NatsJetStreamClient {
    stream: MaybeTlsStream,
    read_buf: Vec<u8>,
    read_pos: usize,
    server_info: NatsServerInfo,
    next_sid: u64,
    timeout: Duration,
}

impl NatsJetStreamClient {
    /// Connect to a NATS / JetStream server via SSRF-validated TCP/TLS and perform
    /// `INFO` -> `CONNECT` -> `PING`/`PONG` handshake.
    pub fn connect(
        cfg: &NatsClientConfig,
        tls_cfg: Option<&TlsClientConfig>,
    ) -> Result<Self> {
        Self::connect_with_deadline_cancel(cfg, tls_cfg, None, None)
    }

    /// Connect to a NATS / JetStream server enforcing one overall wall-clock `deadline` and
    /// polling optional `cancel` across TCP connect, TLS handshake, `INFO`, `CONNECT`, and
    /// `PING`/`PONG`.
    pub fn connect_with_deadline_cancel(
        cfg: &NatsClientConfig,
        tls_cfg: Option<&TlsClientConfig>,
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self> {
        let (host, port) = parse_host_port(&cfg.addr, Some(4222))?;
        let policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: cfg.allow_private_endpoints_for_test,
        };
        let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
        let eff_deadline = deadline.unwrap_or_else(|| Instant::now() + timeout);
        let stream = connect_validated_stream_with_deadline_cancel(
            &host,
            port,
            cfg.use_tls,
            cfg.tls_server_name.as_deref(),
            tls_cfg,
            eff_deadline,
            cancel,
            &policy,
        )?;
        let mut client = Self {
            stream,
            read_buf: Vec::with_capacity(8192),
            read_pos: 0,
            server_info: NatsServerInfo::default(),
            next_sid: 1,
            timeout,
        };
        // 1. Read server INFO line within connect wall-clock deadline
        let info_line = client.read_line_with_deadline_cancel(eff_deadline, cancel)?;
        let info_json_str = info_line
            .strip_prefix("INFO ")
            .or_else(|| info_line.strip_prefix("info "))
            .or_else(|| info_line.strip_prefix("INFO\t"))
            .or_else(|| info_line.strip_prefix("info\t"))
            .ok_or_else(|| {
                DbError::Http(format!("expected NATS INFO greeting, got '{info_line}'"))
            })?;
        let info_val = json::parse(info_json_str.trim())?;
        let tls_verify = info_val
            .get("tls_verify")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        client.server_info = NatsServerInfo {
            server_id: info_val
                .get("server_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            version: info_val
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            max_payload: info_val
                .get("max_payload")
                .and_then(|v| v.as_u64())
                .unwrap_or(1024 * 1024) as usize,
            headers: info_val
                .get("headers")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            jetstream: info_val
                .get("jetstream")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            tls_required: info_val
                .get("tls_required")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        };

        // Fail closed BEFORE constructing or transmitting CONNECT (which may carry credentials)
        // whenever the server advertises TLS is required while client TLS is disabled.
        if (client.server_info.tls_required || tls_verify) && !cfg.use_tls {
            return Err(DbError::PermissionDenied(
                "NATS server requires TLS (tls_required=true) but client use_tls is false".into(),
            ));
        }

        // 2. Send CONNECT {...}\r\n (zeroizing wire bytes if credentials present)
        let mut conn_obj = BTreeMap::new();
        conn_obj.insert("verbose".into(), JsonValue::Bool(false));
        conn_obj.insert("pedantic".into(), JsonValue::Bool(false));
        conn_obj.insert("tls_required".into(), JsonValue::Bool(cfg.use_tls));
        conn_obj.insert("name".into(), JsonValue::String(cfg.client_name.clone()));
        conn_obj.insert("lang".into(), JsonValue::String("rust".into()));
        conn_obj.insert("version".into(), JsonValue::String(env!("CARGO_PKG_VERSION").into()));
        conn_obj.insert("protocol".into(), JsonValue::Int(1));
        conn_obj.insert("headers".into(), JsonValue::Bool(true));
        conn_obj.insert("no_responders".into(), JsonValue::Bool(true));
        let has_secret = cfg.auth_token.is_some() || cfg.password.is_some();
        if let Some(ref tok) = cfg.auth_token {
            conn_obj.insert("auth_token".into(), JsonValue::String(tok.expose().to_string()));
        }
        if let Some(ref u) = cfg.username {
            conn_obj.insert("user".into(), JsonValue::String(u.clone()));
        }
        if let Some(ref p) = cfg.password {
            conn_obj.insert("pass".into(), JsonValue::String(p.expose().to_string()));
        }
        let mut connect_wire = format!(
            "CONNECT {}\r\n",
            JsonValue::Object(conn_obj).to_canonical_string()
        )
        .into_bytes();
        let write_res = client
            .stream
            .write_all_with_deadline_cancel(&connect_wire, Some(eff_deadline), cancel)
            .and_then(|()| {
                client
                    .stream
                    .flush_with_deadline_cancel(Some(eff_deadline), cancel)
            });
        if has_secret {
            zeroize_bytes(&mut connect_wire);
        }
        write_res?;

        // 3. PING / PONG verification within connect deadline
        client.ping_with_deadline_cancel(eff_deadline, cancel)?;
        Ok(client)
    }

    pub fn server_info(&self) -> &NatsServerInfo {
        &self.server_info
    }

    fn compact_buf(&mut self) {
        if self.read_pos > 0 {
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            } else if self.read_pos >= 4096 {
                self.read_buf.drain(..self.read_pos);
                self.read_pos = 0;
            }
        }
    }

    fn fill_buf_with_deadline_cancel(
        &mut self,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<usize> {
        self.compact_buf();
        let mut chunk = [0u8; 4096];
        let n = self
            .stream
            .read_chunk_with_deadline_cancel(&mut chunk, Some(deadline), cancel)?;
        if n > 0 {
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
        Ok(n)
    }

    fn read_line_with_deadline_cancel(
        &mut self,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<String> {
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(DbError::QueryCancelled("NATS read cancelled".into()));
            }
            let slice = &self.read_buf[self.read_pos..];
            if let Some(rel_nl) = slice.iter().position(|&b| b == b'\n') {
                if rel_nl > MAX_NATS_LINE_BYTES {
                    return Err(DbError::PayloadTooLarge(
                        "NATS control line exceeds MAX_NATS_LINE_BYTES".into(),
                    ));
                }
                let line_end = if rel_nl > 0 && slice[rel_nl - 1] == b'\r' {
                    rel_nl - 1
                } else {
                    rel_nl
                };
                let line = std::str::from_utf8(&slice[..line_end])
                    .map_err(|e| DbError::Codec(format!("invalid UTF-8 in NATS line: {e}")))?
                    .to_string();
                self.read_pos += rel_nl + 1;
                return Ok(line);
            }
            if slice.len() > MAX_NATS_LINE_BYTES {
                return Err(DbError::PayloadTooLarge(
                    "NATS control line exceeds MAX_NATS_LINE_BYTES".into(),
                ));
            }
            let n = self.fill_buf_with_deadline_cancel(deadline, cancel)?;
            if n == 0 {
                return Err(DbError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "NATS server closed connection while reading line",
                )));
            }
        }
    }

    fn read_exact_bytes_with_deadline_cancel(
        &mut self,
        len: usize,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<u8>> {
        if len > MAX_NATS_PAYLOAD_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "NATS payload ({len} bytes) exceeds MAX_NATS_PAYLOAD_BYTES"
            )));
        }
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(DbError::QueryCancelled("NATS read cancelled".into()));
            }
            let avail = self.read_buf.len().saturating_sub(self.read_pos);
            if avail > 0 {
                let take = avail.min(len - out.len());
                out.extend_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
                self.read_pos += take;
            } else {
                let n = self.fill_buf_with_deadline_cancel(deadline, cancel)?;
                if n == 0 {
                    return Err(DbError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "NATS server closed connection mid-payload",
                    )));
                }
            }
        }
        Ok(out)
    }

    fn consume_crlf_with_deadline_cancel(
        &mut self,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        let crlf = self.read_exact_bytes_with_deadline_cancel(2, deadline, cancel)?;
        if crlf != b"\r\n" {
            return Err(DbError::Codec("expected CRLF terminator after NATS payload".into()));
        }
        Ok(())
    }

    /// Send `PING\r\n` and wait for `PONG\r\n` (ensuring server processed prior commands).
    pub fn ping(&mut self) -> Result<()> {
        let deadline = Instant::now() + self.timeout;
        self.ping_with_deadline_cancel(deadline, None)
    }

    /// Send `PING\r\n` and wait for `PONG\r\n` enforcing `deadline` and optional `cancel`.
    pub fn ping_with_deadline_cancel(
        &mut self,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        self.stream
            .write_all_with_deadline_cancel(b"PING\r\n", Some(deadline), cancel)?;
        self.stream
            .flush_with_deadline_cancel(Some(deadline), cancel)?;
        let mut non_pong_frames = 0usize;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(DbError::QueryCancelled("NATS PING cancelled".into()));
            }
            if Instant::now() >= deadline {
                return Err(DbError::Timeout("NATS PING deadline exceeded".into()));
            }
            let line = self.read_line_with_deadline_cancel(deadline, cancel)?;
            let trimmed = trim_nats_ascii_ws(&line);
            if trimmed.eq_ignore_ascii_case("PONG") {
                return Ok(());
            } else if trimmed.eq_ignore_ascii_case("+OK") || trimmed.is_empty() {
                non_pong_frames += 1;
                if non_pong_frames > MAX_NATS_NON_DATA_FRAMES {
                    return Err(DbError::Http(
                        "NATS server exceeded non-PONG control frame limit".into(),
                    ));
                }
                continue;
            } else if trimmed.eq_ignore_ascii_case("PING") {
                non_pong_frames += 1;
                if non_pong_frames > MAX_NATS_NON_DATA_FRAMES {
                    return Err(DbError::Http(
                        "NATS server exceeded PING control frame limit".into(),
                    ));
                }
                self.stream
                    .write_all_with_deadline_cancel(b"PONG\r\n", Some(deadline), cancel)?;
                self.stream
                    .flush_with_deadline_cancel(Some(deadline), cancel)?;
            } else if trimmed.len() >= 4
                && trimmed[..4].eq_ignore_ascii_case("-ERR")
                && (trimmed.len() == 4 || matches!(trimmed.as_bytes()[4], b' ' | b'\t'))
            {
                return Err(DbError::Http(format!(
                    "NATS server error: {}",
                    trim_nats_ascii_ws(&trimmed[4..])
                )));
            } else {
                return Err(DbError::Http(format!(
                    "unexpected NATS response while awaiting PONG: '{line}'"
                )));
            }
        }
    }

    /// Publish a core NATS `PUB` message.
    pub fn publish(
        &mut self,
        subject: &str,
        reply_to: Option<&str>,
        payload: &[u8],
    ) -> Result<()> {
        self.publish_with_deadline_cancel(subject, reply_to, payload, None, None)
    }

    /// Publish a core NATS `PUB` message enforcing `deadline` and optional `cancel`.
    pub fn publish_with_deadline_cancel(
        &mut self,
        subject: &str,
        reply_to: Option<&str>,
        payload: &[u8],
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        validate_nats_publish_subject("subject", subject)?;
        if let Some(r) = reply_to {
            validate_nats_publish_subject("reply_to", r)?;
        }
        if payload.len() > MAX_NATS_PAYLOAD_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "NATS PUB payload ({} bytes) exceeds MAX_NATS_PAYLOAD_BYTES",
                payload.len()
            )));
        }
        let header = match reply_to {
            Some(r) => format!("PUB {subject} {r} {}\r\n", payload.len()),
            None => format!("PUB {subject} {}\r\n", payload.len()),
        };
        self.stream
            .write_all_with_deadline_cancel(header.as_bytes(), deadline, cancel)?;
        self.stream
            .write_all_with_deadline_cancel(payload, deadline, cancel)?;
        self.stream
            .write_all_with_deadline_cancel(b"\r\n", deadline, cancel)?;
        self.stream.flush_with_deadline_cancel(deadline, cancel)?;
        Ok(())
    }

    /// Publish a NATS `HPUB` message with `NATS/1.0` headers.
    pub fn publish_with_headers(
        &mut self,
        subject: &str,
        reply_to: Option<&str>,
        headers: &BTreeMap<String, String>,
        payload: &[u8],
    ) -> Result<()> {
        self.publish_with_headers_with_deadline_cancel(
            subject, reply_to, headers, payload, None, None,
        )
    }

    /// Publish a NATS `HPUB` message with `NATS/1.0` headers enforcing `deadline` and optional `cancel`.
    pub fn publish_with_headers_with_deadline_cancel(
        &mut self,
        subject: &str,
        reply_to: Option<&str>,
        headers: &BTreeMap<String, String>,
        payload: &[u8],
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        validate_nats_publish_subject("subject", subject)?;
        if let Some(r) = reply_to {
            validate_nats_publish_subject("reply_to", r)?;
        }
        let mut hdr_block = String::from("NATS/1.0\r\n");
        for (k, v) in headers {
            if k.is_empty()
                || k.bytes().any(|b| b <= 0x20 || b == b':' || b == 0x7f)
                || v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err(DbError::InvalidArgument(format!(
                    "invalid NATS header '{k}'"
                )));
            }
            hdr_block.push_str(k);
            hdr_block.push_str(": ");
            hdr_block.push_str(v);
            hdr_block.push_str("\r\n");
        }
        hdr_block.push_str("\r\n");
        let hdr_bytes = hdr_block.as_bytes();
        let total = hdr_bytes
            .len()
            .checked_add(payload.len())
            .ok_or_else(|| DbError::PayloadTooLarge("NATS HPUB total size overflow".into()))?;
        if total > MAX_NATS_PAYLOAD_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "NATS HPUB payload ({total} bytes) exceeds MAX_NATS_PAYLOAD_BYTES"
            )));
        }
        let cmd = match reply_to {
            Some(r) => format!("HPUB {subject} {r} {} {total}\r\n", hdr_bytes.len()),
            None => format!("HPUB {subject} {} {total}\r\n", hdr_bytes.len()),
        };
        self.stream
            .write_all_with_deadline_cancel(cmd.as_bytes(), deadline, cancel)?;
        self.stream
            .write_all_with_deadline_cancel(hdr_bytes, deadline, cancel)?;
        self.stream
            .write_all_with_deadline_cancel(payload, deadline, cancel)?;
        self.stream
            .write_all_with_deadline_cancel(b"\r\n", deadline, cancel)?;
        self.stream.flush_with_deadline_cancel(deadline, cancel)?;
        Ok(())
    }

    /// Subscribe to `subject` (with optional `queue_group`), returning the assigned `sid`.
    pub fn subscribe(&mut self, subject: &str, queue_group: Option<&str>) -> Result<String> {
        self.subscribe_with_deadline_cancel(subject, queue_group, None, None)
    }

    fn subscribe_with_deadline_cancel(
        &mut self,
        subject: &str,
        queue_group: Option<&str>,
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String> {
        validate_nats_subscribe_subject("subject", subject)?;
        let sid = self.next_sid.to_string();
        self.next_sid = self.next_sid.wrapping_add(1);
        let cmd = match queue_group {
            Some(q) => {
                validate_nats_token("queue_group", q)?;
                format!("SUB {subject} {q} {sid}\r\n")
            }
            None => format!("SUB {subject} {sid}\r\n"),
        };
        self.stream
            .write_all_with_deadline_cancel(cmd.as_bytes(), deadline, cancel)?;
        self.stream.flush_with_deadline_cancel(deadline, cancel)?;
        Ok(sid)
    }

    /// Unsubscribe `sid` (immediately or after `max_msgs`).
    pub fn unsubscribe(&mut self, sid: &str, max_msgs: Option<u64>) -> Result<()> {
        self.unsubscribe_with_deadline_cancel(sid, max_msgs, None, None)
    }

    fn unsubscribe_with_deadline_cancel(
        &mut self,
        sid: &str,
        max_msgs: Option<u64>,
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        validate_nats_token("sid", sid)?;
        let cmd = match max_msgs {
            Some(m) => format!("UNSUB {sid} {m}\r\n"),
            None => format!("UNSUB {sid}\r\n"),
        };
        self.stream
            .write_all_with_deadline_cancel(cmd.as_bytes(), deadline, cancel)?;
        self.stream.flush_with_deadline_cancel(deadline, cancel)?;
        Ok(())
    }

    /// Read the next `MSG` or `HMSG` frame (auto-answering server `PING`s, skipping `+OK`).
    /// Returns `Ok(None)` cleanly on socket read timeout / wall-clock deadline.
    pub fn next_message(&mut self) -> Result<Option<NatsMessage>> {
        let deadline = Instant::now() + self.timeout;
        self.next_message_with_deadline_cancel(deadline, None)
    }

    fn next_message_with_deadline(&mut self, deadline: Instant) -> Result<Option<NatsMessage>> {
        self.next_message_with_deadline_cancel(deadline, None)
    }

    fn next_message_with_deadline_cancel(
        &mut self,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<NatsMessage>> {
        let mut non_data_frames = 0usize;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(DbError::QueryCancelled("NATS read cancelled".into()));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            let line = match self.read_line_with_deadline_cancel(deadline, cancel) {
                Ok(l) => l,
                Err(DbError::Timeout(_)) => return Ok(None),
                Err(DbError::QueryCancelled(e)) => return Err(DbError::QueryCancelled(e)),
                Err(DbError::Io(ref e))
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };
            let trimmed = trim_nats_ascii_ws(&line);
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("+OK")
                || trimmed.eq_ignore_ascii_case("PONG")
            {
                non_data_frames += 1;
                if non_data_frames > MAX_NATS_NON_DATA_FRAMES {
                    return Err(DbError::Http(
                        "NATS server exceeded non-data control frame limit".into(),
                    ));
                }
                continue;
            }
            if trimmed.eq_ignore_ascii_case("PING") {
                non_data_frames += 1;
                if non_data_frames > MAX_NATS_NON_DATA_FRAMES {
                    return Err(DbError::Http(
                        "NATS server exceeded PING control frame limit".into(),
                    ));
                }
                self.stream
                    .write_all_with_deadline_cancel(b"PONG\r\n", Some(deadline), cancel)?;
                self.stream
                    .flush_with_deadline_cancel(Some(deadline), cancel)?;
                continue;
            }
            if trimmed.len() >= 4
                && trimmed[..4].eq_ignore_ascii_case("INFO")
                && (trimmed.len() == 4 || matches!(trimmed.as_bytes()[4], b' ' | b'\t'))
            {
                non_data_frames += 1;
                if non_data_frames > MAX_NATS_NON_DATA_FRAMES {
                    return Err(DbError::Http(
                        "NATS server exceeded async INFO control frame limit".into(),
                    ));
                }
                continue;
            }
            if trimmed.len() >= 4
                && trimmed[..4].eq_ignore_ascii_case("-ERR")
                && (trimmed.len() == 4 || matches!(trimmed.as_bytes()[4], b' ' | b'\t'))
            {
                return Err(DbError::Http(format!(
                    "NATS server error: {}",
                    trim_nats_ascii_ws(&trimmed[4..])
                )));
            }
            // Split strictly on ASCII space (' ') and horizontal tab ('\t') per NATS wire spec.
            let tokens: Vec<&str> = trimmed
                .split([' ', '\t'])
                .filter(|s| !s.is_empty())
                .collect();
            if tokens.first().is_some_and(|t| t.eq_ignore_ascii_case("MSG")) {
                // MSG <subject> <sid> [reply-to] <#bytes>
                let (subject, sid, reply_to, len_str) = match tokens.as_slice() {
                    [_, subj, sid, len] => (*subj, *sid, None, *len),
                    [_, subj, sid, reply, len] => (*subj, *sid, Some((*reply).to_string()), *len),
                    _ => {
                        return Err(DbError::Codec(format!("malformed NATS MSG line: '{line}'")));
                    }
                };
                let nbytes: usize = len_str
                    .parse()
                    .map_err(|_| DbError::Codec(format!("invalid NATS MSG length '{len_str}'")))?;
                let payload =
                    self.read_exact_bytes_with_deadline_cancel(nbytes, deadline, cancel)?;
                self.consume_crlf_with_deadline_cancel(deadline, cancel)?;
                return Ok(Some(NatsMessage {
                    subject: subject.to_string(),
                    sid: sid.to_string(),
                    reply_to,
                    status_code: None,
                    headers: BTreeMap::new(),
                    payload,
                }));
            }
            if tokens
                .first()
                .is_some_and(|t| t.eq_ignore_ascii_case("HMSG"))
            {
                // HMSG <subject> <sid> [reply-to] <#hdr-bytes> <#total-bytes>
                let (subject, sid, reply_to, hdr_len_s, total_len_s) = match tokens.as_slice() {
                    [_, subj, sid, hl, tl] => (*subj, *sid, None, *hl, *tl),
                    [_, subj, sid, reply, hl, tl] => {
                        (*subj, *sid, Some((*reply).to_string()), *hl, *tl)
                    }
                    _ => {
                        return Err(DbError::Codec(format!("malformed NATS HMSG line: '{line}'")));
                    }
                };
                let hdr_len: usize = hdr_len_s.parse().map_err(|_| {
                    DbError::Codec(format!("invalid NATS HMSG header length '{hdr_len_s}'"))
                })?;
                let total_len: usize = total_len_s.parse().map_err(|_| {
                    DbError::Codec(format!("invalid NATS HMSG total length '{total_len_s}'"))
                })?;
                if hdr_len > total_len || total_len > MAX_NATS_PAYLOAD_BYTES {
                    return Err(DbError::PayloadTooLarge(
                        "invalid or oversized NATS HMSG lengths".into(),
                    ));
                }
                let raw =
                    self.read_exact_bytes_with_deadline_cancel(total_len, deadline, cancel)?;
                self.consume_crlf_with_deadline_cancel(deadline, cancel)?;
                let (status_code, headers) = parse_nats_headers(&raw[..hdr_len])?;
                let payload = raw[hdr_len..].to_vec();
                return Ok(Some(NatsMessage {
                    subject: subject.to_string(),
                    sid: sid.to_string(),
                    reply_to,
                    status_code,
                    headers,
                    payload,
                }));
            }
            return Err(DbError::Codec(format!(
                "unrecognized NATS protocol line: '{line}'"
            )));
        }
    }

    fn next_inbox() -> String {
        let seq = NATS_INBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("_INBOX.trajectdb.{:x}.{:x}", now_unix_nanos(), seq)
    }

    /// Publish to a NATS JetStream subject and verify the broker's JSON `PubAck`.
    pub fn jetstream_publish(
        &mut self,
        subject: &str,
        headers: Option<&BTreeMap<String, String>>,
        payload: &[u8],
    ) -> Result<JetStreamPubAck> {
        self.jetstream_publish_with_deadline_cancel(subject, headers, payload, None, None)
    }

    /// Publish to a NATS JetStream subject and verify the broker's JSON `PubAck`, clamping the
    /// overall wall-clock deadline to `min(now + self.timeout, caller_deadline)` and polling
    /// optional `cancel` across every write and read step.
    pub fn jetstream_publish_with_deadline_cancel(
        &mut self,
        subject: &str,
        headers: Option<&BTreeMap<String, String>>,
        payload: &[u8],
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<JetStreamPubAck> {
        validate_nats_publish_subject("subject", subject)?;
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(DbError::QueryCancelled(
                "NATS JetStream publish cancelled".into(),
            ));
        }
        let now = Instant::now();
        let eff_deadline = match deadline {
            Some(dl) => {
                if now >= dl {
                    return Err(DbError::Timeout(format!(
                        "timed out before NATS JetStream publish on '{subject}'"
                    )));
                }
                (now + self.timeout).min(dl)
            }
            None => now + self.timeout,
        };
        let inbox = Self::next_inbox();
        let sid = self.subscribe_with_deadline_cancel(&inbox, None, Some(eff_deadline), cancel)?;
        self.unsubscribe_with_deadline_cancel(&sid, Some(1), Some(eff_deadline), cancel)?;
        match headers {
            Some(h) if !h.is_empty() => {
                self.publish_with_headers_with_deadline_cancel(
                    subject,
                    Some(&inbox),
                    h,
                    payload,
                    Some(eff_deadline),
                    cancel,
                )?;
            }
            _ => {
                self.publish_with_deadline_cancel(
                    subject,
                    Some(&inbox),
                    payload,
                    Some(eff_deadline),
                    cancel,
                )?;
            }
        }
        let mut skipped_non_matching = 0usize;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(DbError::QueryCancelled(
                    "NATS JetStream publish cancelled".into(),
                ));
            }
            if Instant::now() >= eff_deadline {
                return Err(DbError::Timeout(format!(
                    "timed out waiting for NATS JetStream PubAck on '{subject}'"
                )));
            }
            let Some(msg) = self.next_message_with_deadline_cancel(eff_deadline, cancel)? else {
                return Err(DbError::Timeout(format!(
                    "timed out waiting for NATS JetStream PubAck on '{subject}'"
                )));
            };
            if msg.sid != sid {
                skipped_non_matching += 1;
                if skipped_non_matching > MAX_NATS_NON_DATA_FRAMES {
                    return Err(DbError::Http(
                        "NATS server flooded unrelated frames while awaiting JetStream PubAck"
                            .into(),
                    ));
                }
                continue;
            }
            if msg.status_code == Some(503) {
                return Err(DbError::Http(format!(
                    "NATS JetStream no responders for subject '{subject}'"
                )));
            }
            let body = std::str::from_utf8(&msg.payload)
                .map_err(|e| DbError::Codec(format!("non-UTF8 JetStream PubAck: {e}")))?;
            let val = json::parse(body)?;
            if let Some(err_obj) = val.get("error") {
                let code = err_obj.get("code").and_then(|v| v.as_u64()).unwrap_or(500);
                let desc = err_obj
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown JetStream error");
                return Err(DbError::Http(format!(
                    "NATS JetStream publish error ({code}): {desc}"
                )));
            }
            let stream = val
                .get("stream")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DbError::Codec("JetStream PubAck missing 'stream'".into()))?
                .to_string();
            let seq = val
                .get("seq")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| DbError::Codec("JetStream PubAck missing 'seq'".into()))?;
            let duplicate = val
                .get("duplicate")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            return Ok(JetStreamPubAck {
                stream,
                seq,
                duplicate,
            });
        }
    }

    /// Pull up to `batch` messages from a NATS JetStream durable pull consumer via
    /// `PUB $JS.API.CONSUMER.MSG.NEXT.<stream>.<consumer> <inbox> ...`.
    pub fn jetstream_pull_batch(
        &mut self,
        stream: &str,
        consumer: &str,
        batch: usize,
        expires_ns: u64,
        no_wait: bool,
    ) -> Result<Vec<NatsMessage>> {
        validate_jetstream_ident("stream", stream)?;
        validate_jetstream_ident("consumer", consumer)?;
        let batch = batch.clamp(1, 10_000);
        let wait_dur = if expires_ns > 0 {
            self.timeout
                .min(Duration::from_nanos(expires_ns).saturating_add(Duration::from_millis(500)))
        } else {
            self.timeout
        };
        let deadline = Instant::now() + wait_dur;
        let inbox = Self::next_inbox();
        let sid = self.subscribe(&inbox, None)?;
        let req_subject = format!("$JS.API.CONSUMER.MSG.NEXT.{stream}.{consumer}");
        let mut req_obj = BTreeMap::new();
        req_obj.insert("batch".into(), JsonValue::Int(batch as i64));
        if expires_ns > 0 {
            req_obj.insert("expires".into(), JsonValue::Int(expires_ns as i64));
        }
        if no_wait {
            req_obj.insert("no_wait".into(), JsonValue::Bool(true));
        }
        let req_payload = JsonValue::Object(req_obj).to_canonical_string();
        self.publish(&req_subject, Some(&inbox), req_payload.as_bytes())?;

        let mut msgs = Vec::with_capacity(batch.min(256));
        let mut non_data_msgs = 0usize;
        while msgs.len() < batch {
            if Instant::now() >= deadline {
                break;
            }
            match self.next_message_with_deadline(deadline)? {
                None => break,
                Some(msg) => {
                    if msg.sid != sid {
                        non_data_msgs += 1;
                        if non_data_msgs > MAX_NATS_NON_DATA_FRAMES {
                            let _ = self.unsubscribe(&sid, None);
                            return Err(DbError::Http(
                                "NATS server flooded non-matching messages during JetStream pull"
                                    .into(),
                            ));
                        }
                        continue;
                    }
                    // JetStream signals empty/timeout/heartbeat via HMSG status codes (404/408/100)
                    if let Some(code) = msg.status_code {
                        if code == 404 || code == 408 {
                            break;
                        }
                        if code == 100 {
                            non_data_msgs += 1;
                            if non_data_msgs > MAX_NATS_NON_DATA_FRAMES {
                                let _ = self.unsubscribe(&sid, None);
                                return Err(DbError::Http(
                                    "NATS server flooded 100 heartbeat frames during JetStream pull"
                                        .into(),
                                ));
                            }
                            continue;
                        }
                        if code >= 400 {
                            let _ = self.unsubscribe(&sid, None);
                            return Err(DbError::Http(format!(
                                "NATS JetStream pull status error {code}"
                            )));
                        }
                    }
                    msgs.push(msg);
                }
            }
        }
        let _ = self.unsubscribe(&sid, None);
        Ok(msgs)
    }

    /// Explicitly acknowledge a JetStream message (`+ACK`).
    pub fn ack(&mut self, msg: &NatsMessage) -> Result<()> {
        let reply = msg.reply_to.as_deref().ok_or_else(|| {
            DbError::InvalidArgument("cannot +ACK NATS message without reply_to".into())
        })?;
        self.ack_reply(reply)
    }

    /// Explicitly negative-acknowledge a JetStream message (`-NAK`).
    pub fn nak(&mut self, msg: &NatsMessage) -> Result<()> {
        let reply = msg.reply_to.as_deref().ok_or_else(|| {
            DbError::InvalidArgument("cannot -NAK NATS message without reply_to".into())
        })?;
        self.nak_reply(reply)
    }

    /// Send `+ACK` to a JetStream ack reply subject.
    pub fn ack_reply(&mut self, reply_to: &str) -> Result<()> {
        self.publish(reply_to, None, b"+ACK")
    }

    /// Send `-NAK` to a JetStream ack reply subject.
    pub fn nak_reply(&mut self, reply_to: &str) -> Result<()> {
        self.publish(reply_to, None, b"-NAK")
    }

    /// Best-effort `$JS.API.STREAM.INFO.<stream>` probe with a bounded timeout.
    ///
    /// Returns `Ok(None)` cleanly if the server does not respond within `probe_timeout`,
    /// returns a 4xx/503 status (e.g., JetStream API disabled or stream absent), or returns
    /// an unrecognized payload.
    pub fn jetstream_stream_info_optional(
        &mut self,
        stream: &str,
        probe_timeout: Duration,
    ) -> Result<Option<JetStreamStreamInfo>> {
        validate_jetstream_ident("stream", stream)?;
        let inbox = Self::next_inbox();
        let sid = self.subscribe(&inbox, None)?;
        let req_subject = format!("$JS.API.STREAM.INFO.{stream}");
        self.publish(&req_subject, Some(&inbox), b"{}")?;

        let deadline = Instant::now() + self.timeout.min(probe_timeout);
        let mut non_matching = 0usize;
        while Instant::now() < deadline {
            match self.next_message_with_deadline(deadline)? {
                None => break,
                Some(msg) => {
                    if msg.sid != sid {
                        non_matching += 1;
                        if non_matching > MAX_NATS_NON_DATA_FRAMES {
                            break;
                        }
                        continue;
                    }
                    let _ = self.unsubscribe(&sid, None);
                    if msg.status_code.is_some_and(|c| c >= 400) || msg.payload.is_empty() {
                        return Ok(None);
                    }
                    let Ok(text) = std::str::from_utf8(&msg.payload) else {
                        return Ok(None);
                    };
                    let Ok(val) = json::parse(text) else {
                        return Ok(None);
                    };
                    if val.get("error").is_some() {
                        return Ok(None);
                    }
                    let created = val
                        .get("created")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let state = val.get("state");
                    if created.is_none() && state.is_none() {
                        return Ok(None);
                    }
                    let created_ns = created.as_deref().and_then(parse_rfc3339_nanos);
                    let first_seq = state
                        .and_then(|s| s.get("first_seq"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    let last_seq = state
                        .and_then(|s| s.get("last_seq"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    return Ok(Some(JetStreamStreamInfo {
                        created,
                        created_ns,
                        first_seq,
                        last_seq,
                    }));
                }
            }
        }
        let _ = self.unsubscribe(&sid, None);
        Ok(None)
    }
}

/// Parse an RFC3339 / RFC3339Nano timestamp (as emitted by NATS JetStream `created`) into
/// Unix nanoseconds.
fn parse_rfc3339_nanos(ts: &str) -> Option<u64> {
    let s = ts.trim();
    let (date_part, rest) = s.split_once('T').or_else(|| s.split_once('t'))?;
    let (time_part, tz_offset_secs): (&str, i64) =
        if let Some(t) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
            (t, 0)
        } else {
            let tz_idx = rest.rfind(['+', '-'])?;
            if tz_idx < 8 {
                return None;
            }
            let sign: i64 = if rest.as_bytes()[tz_idx] == b'+' { 1 } else { -1 };
            let (oh_str, om_str) = rest[tz_idx + 1..].split_once(':')?;
            let oh: i64 = oh_str.parse().ok()?;
            let om: i64 = om_str.parse().ok()?;
            if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
                return None;
            }
            (&rest[..tz_idx], sign * (oh * 3600 + om * 60))
        };
    let mut dp = date_part.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let mon: i64 = dp.next()?.parse().ok()?;
    let day: i64 = dp.next()?.parse().ok()?;
    if dp.next().is_some() {
        return None;
    }
    let (hms_part, frac_opt) = match time_part.split_once('.') {
        Some((hms, frac)) => (hms, Some(frac)),
        None => (time_part, None),
    };
    let mut tp = hms_part.split(':');
    let hour: i64 = tp.next()?.parse().ok()?;
    let min: i64 = tp.next()?.parse().ok()?;
    let sec: i64 = tp.next()?.parse().ok()?;
    if tp.next().is_some()
        || year < 1970
        || !(1..=12).contains(&mon)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let nanos: u64 = match frac_opt {
        None => 0,
        Some(frac) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut n = 0u64;
            let mut digits = 0usize;
            for b in frac.bytes().take(9) {
                n = n * 10 + u64::from(b - b'0');
                digits += 1;
            }
            for _ in digits..9 {
                n *= 10;
            }
            n
        }
    };
    let y = year - if mon <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = mon + if mon > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?
        .checked_sub(tz_offset_secs)?;
    u64::try_from(total_secs)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(nanos)
}

fn parse_nats_headers(raw: &[u8]) -> Result<(Option<u16>, BTreeMap<String, String>)> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| DbError::Codec(format!("invalid UTF-8 in NATS HMSG headers: {e}")))?;
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut status_code = None;
    if let Some(rest) = first.strip_prefix("NATS/1.0") {
        let rest = trim_nats_ascii_ws(rest);
        if let Some(code_str) = rest.split([' ', '\t']).find(|s| !s.is_empty())
            && let Ok(code) = code_str.parse::<u16>()
        {
            status_code = Some(code);
        }
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Ok((status_code, headers))
}

// ============================================================================
// Payload Decoder (JSON / OTLP JSON / OTLP Protobuf -> Vec<Span>)
// ============================================================================

/// Wire payload encoding for ingested Kafka / NATS JetStream messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PayloadFormat {
    #[default]
    Auto,
    TrajectJson,
    OtlpJson,
    OtlpProtobuf,
}

impl PayloadFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::TrajectJson => "json",
            Self::OtlpJson => "otlp_json",
            Self::OtlpProtobuf => "otlp_protobuf",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(Self::Auto),
            "json" | "traject_json" | "ndjson" => Ok(Self::TrajectJson),
            "otlp_json" | "otlp-json" => Ok(Self::OtlpJson),
            "otlp_protobuf" | "otlp-protobuf" | "protobuf" | "otlp" => Ok(Self::OtlpProtobuf),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported stream payload format '{other}'"
            ))),
        }
    }
}

/// Decode a Kafka/NATS message payload into TrajectDB [`Span`] records and enforce tenant/org
/// binding so cross-tenant spoofing is impossible.
pub fn decode_stream_payload_to_spans(
    payload: &[u8],
    format: PayloadFormat,
    tenant_id: &str,
    org_id: Option<&str>,
) -> Result<Vec<Span>> {
    Ok(
        decode_stream_payload_to_spans_with_id_flags(payload, format, tenant_id, org_id)?
            .into_iter()
            .map(|(sp, _, _)| sp)
            .collect(),
    )
}

/// Decode a Kafka/NATS message payload returning `(span, had_explicit_trace_id,
/// had_explicit_span_id)` per span so stream consumers derive deterministic BLAKE3 IDs ONLY where
/// the decoder found none (preserving binary OTLP protobuf IDs, JSON `"id"`, and handling mixed
/// multi-span messages accurately).
pub fn decode_stream_payload_to_spans_with_id_flags(
    payload: &[u8],
    format: PayloadFormat,
    tenant_id: &str,
    org_id: Option<&str>,
) -> Result<Vec<(Span, bool, bool)>> {
    let mut spans = match format {
        PayloadFormat::OtlpProtobuf => parse_otlp_protobuf_with_id_flags(payload)?,
        PayloadFormat::OtlpJson => {
            let s = std::str::from_utf8(payload)
                .map_err(|e| DbError::Json(format!("non-UTF8 OTLP JSON payload: {e}")))?;
            parse_stream_otlp_json(s)?
        }
        PayloadFormat::TrajectJson => {
            let s = std::str::from_utf8(payload)
                .map_err(|e| DbError::Json(format!("non-UTF8 span JSON payload: {e}")))?;
            parse_traject_json_spans_with_id_flags(s)?
        }
        PayloadFormat::Auto => {
            if let Ok(s) = std::str::from_utf8(payload) {
                let trimmed = s.trim();
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    if trimmed.contains("\"resourceSpans\"") || trimmed.contains("\"resource_spans\"") {
                        parse_stream_otlp_json(trimmed)?
                    } else {
                        parse_traject_json_spans_with_id_flags(trimmed)?
                    }
                } else {
                    parse_otlp_protobuf_with_id_flags(payload)?
                }
            } else {
                parse_otlp_protobuf_with_id_flags(payload)?
            }
        }
    };

    for (sp, _, _) in &mut spans {
        if !tenant_id.is_empty() {
            sp.attributes
                .insert("tenant_id".into(), JsonValue::String(tenant_id.to_string()));
            sp.attributes
                .insert("project_id".into(), JsonValue::String(tenant_id.to_string()));
            // Stamp canonical server-side RLS tenant scope into reserved `__trajectdb_rls_scope`
            // for LWW key isolation while keeping bare `tenant_scope` unchanged.
            sp.stamp_rls_tenant_scope(&format!("tenant_id={tenant_id}"));
        }
        if let Some(org) = org_id
            && !org.is_empty()
        {
            sp.attributes
                .insert("org_id".into(), JsonValue::String(org.to_string()));
        }
    }
    Ok(spans)
}

// The HTTP decoder tolerates malformed repeated items. A stream offset
// covers the whole message, so never accept a partially decoded export.
fn parse_stream_otlp_json(body: &str) -> Result<Vec<(Span, bool, bool)>> {
    fn items<'a>(parent: &'a JsonValue, key: &str, alias: &str) -> Result<&'a [JsonValue]> {
        let Some(value) = parent.get(key).or_else(|| parent.get(alias)) else {
            return Ok(&[]);
        };
        match value {
            JsonValue::Array(values) if values.iter().all(|v| v.as_object().is_some()) => Ok(values),
            _ => Err(DbError::Json(format!("OTLP {key} must contain objects"))),
        }
    }
    let root = json::parse(body)?;
    for resource in items(&root, "resourceSpans", "resource_spans")? {
        for scope in items(resource, "scopeSpans", "scope_spans")? {
            items(scope, "spans", "spans")?;
        }
    }
    parse_otlp_json_value_with_id_flags(root)
}

fn parse_single_traject_json_span_with_flags(v: &JsonValue) -> Result<(Span, bool, bool)> {
    if v.as_object().is_none() {
        return Err(DbError::Json("stream span must be a JSON object".into()));
    }
    let had_tid = v
        .get("trace_id")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let had_sid = ["span_id", "id"]
        .iter()
        .filter_map(|k| v.get(k).and_then(|x| x.as_str()).map(str::trim))
        .any(|s| !s.is_empty());
    let sp = Span::from_json(v)?;
    let explicit_tid = had_tid && !sp.trace_id.is_zero();
    let explicit_sid = had_sid && !sp.span_id.is_zero();
    Ok((sp, explicit_tid, explicit_sid))
}

fn parse_traject_json_spans_with_id_flags(text: &str) -> Result<Vec<(Span, bool, bool)>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(DbError::Json("empty stream JSON payload".into()));
    }
    if let Ok(val) = json::parse(trimmed) {
        return match val {
            JsonValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in &items {
                    out.push(parse_single_traject_json_span_with_flags(item)?);
                }
                Ok(out)
            }
            JsonValue::Object(_) => {
                if let Some(items) = val.get("spans") {
                    let arr = items.as_array()
                        .ok_or_else(|| DbError::Json("spans must be a JSON array".into()))?;
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        out.push(parse_single_traject_json_span_with_flags(item)?);
                    }
                    Ok(out)
                } else {
                    Ok(vec![parse_single_traject_json_span_with_flags(&val)?])
                }
            }
            _ => Err(DbError::Json(
                "expected JSON object or array for stream span payload".into(),
            )),
        };
    }
    // Fallback: NDJSON (one span JSON object per line)
    let mut out = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let val = json::parse(l)?;
        out.push(parse_single_traject_json_span_with_flags(&val)?);
    }
    Ok(out)
}

// ============================================================================
// Durable Offset Checkpoint Store & Stream Source Catalog (`TSOF01`)
// ============================================================================

/// Committed offset checkpoint for one `(source_id, partition)` stream slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionCheckpoint {
    pub next_offset: u64,
    pub last_timestamp_ns: u64,
    pub records_consumed: u64,
    pub updated_ns: u64,
    /// Out-of-order sequences `>= next_offset` already committed (e.g., JetStream redelivery gaps).
    pub out_of_order_seen: BTreeSet<u64>,
    /// Permanent message decode failures committed with this partition.
    pub skipped_count: u64,
    pub last_skipped_offset: Option<u64>,
    pub last_skipped_ns: u64,
    pub last_decode_error: Option<String>,
    /// Newest broker store timestamp (Unix nanos) among committed messages (NATS JetStream).
    /// Within one stream, sequences grow with time, so an already-committed sequence arriving
    /// with a newer timestamp means the stream was deleted and recreated.
    pub last_source_ts_ns: u64,
    /// Monotonic incarnation counter incremented whenever a stream delete/recreate is detected
    /// under the same source registration, scoping deterministic IDs away from deleted streams.
    pub stream_epoch: u64,
    /// Last observed NATS JetStream stream creation timestamp (`STREAM.INFO.created`), if any.
    pub stream_created: Option<String>,
    /// Last observed NATS JetStream `STREAM.INFO.state.first_seq`, if known and non-zero.
    pub stream_first_seq: Option<u64>,
}

const MAX_OUT_OF_ORDER_SEEN: usize = 65_536;

impl PartitionCheckpoint {
    /// Highest committed sequence/offset recorded in this checkpoint (accounting for out-of-order
    /// sequences above `next_offset`).
    pub fn highest_committed_seq(&self) -> u64 {
        let contig = self.next_offset.saturating_sub(1);
        self.out_of_order_seen
            .last()
            .copied()
            .map_or(contig, |hi| hi.max(contig))
    }

    /// Returns `true` iff `seq` has not yet been committed under this checkpoint.
    pub fn should_process_seq(&self, seq: u64) -> bool {
        seq >= self.next_offset && !self.out_of_order_seen.contains(&seq)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("next_offset".into(), JsonValue::Int(self.next_offset as i64));
        m.insert(
            "last_timestamp_ns".into(),
            JsonValue::Int(self.last_timestamp_ns as i64),
        );
        m.insert(
            "records_consumed".into(),
            JsonValue::Int(self.records_consumed as i64),
        );
        m.insert("updated_ns".into(), JsonValue::Int(self.updated_ns as i64));
        m.insert("skipped_count".into(), JsonValue::Int(self.skipped_count as i64));
        if let Some(offset) = self.last_skipped_offset {
            m.insert("last_skipped_offset".into(), JsonValue::Int(offset as i64));
            m.insert("last_skipped_ns".into(), JsonValue::Int(self.last_skipped_ns as i64));
        }
        if let Some(error) = &self.last_decode_error {
            m.insert("last_decode_error".into(), JsonValue::String(error.clone()));
        }
        if self.last_source_ts_ns > 0 {
            m.insert("last_source_ts_ns".into(), JsonValue::Int(self.last_source_ts_ns as i64));
        }
        if self.stream_epoch > 0 {
            m.insert("stream_epoch".into(), JsonValue::Int(self.stream_epoch as i64));
        }
        if let Some(ref created) = self.stream_created {
            m.insert("stream_created".into(), JsonValue::String(created.clone()));
        }
        if let Some(first_seq) = self.stream_first_seq
            && first_seq > 0
        {
            m.insert("stream_first_seq".into(), JsonValue::Int(first_seq as i64));
        }
        if !self.out_of_order_seen.is_empty() {
            m.insert(
                "out_of_order_seen".into(),
                JsonValue::Array(
                    self.out_of_order_seen
                        .iter()
                        .map(|&s| JsonValue::Int(s as i64))
                        .collect(),
                ),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let next_offset = v
            .get("next_offset")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Codec("checkpoint missing next_offset".into()))?;
        let mut out_of_order_seen = BTreeSet::new();
        if let Some(arr) = v.get("out_of_order_seen").and_then(|x| x.as_array()) {
            if arr.len() > MAX_OUT_OF_ORDER_SEEN {
                return Err(DbError::Corruption(format!(
                    "checkpoint out_of_order_seen length {} exceeds cap {MAX_OUT_OF_ORDER_SEEN}",
                    arr.len()
                )));
            }
            for item in arr {
                if let Some(s) = item.as_u64()
                    && s >= next_offset
                {
                    out_of_order_seen.insert(s);
                }
            }
        }
        Ok(Self {
            next_offset,
            last_timestamp_ns: v
                .get("last_timestamp_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            records_consumed: v
                .get("records_consumed")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            updated_ns: v.get("updated_ns").and_then(|x| x.as_u64()).unwrap_or(0),
            out_of_order_seen,
            skipped_count: v.get("skipped_count").and_then(JsonValue::as_u64).unwrap_or(0),
            last_skipped_offset: v.get("last_skipped_offset").and_then(JsonValue::as_u64),
            last_skipped_ns: v.get("last_skipped_ns").and_then(JsonValue::as_u64).unwrap_or(0),
            last_decode_error: v.get("last_decode_error").and_then(JsonValue::as_str).map(str::to_owned),
            last_source_ts_ns: v.get("last_source_ts_ns").and_then(JsonValue::as_u64).unwrap_or(0),
            stream_epoch: v.get("stream_epoch").and_then(JsonValue::as_u64).unwrap_or(0),
            stream_created: v.get("stream_created").and_then(JsonValue::as_str).map(str::to_owned),
            stream_first_seq: v
                .get("stream_first_seq")
                .and_then(JsonValue::as_u64)
                .filter(|&s| s > 0),
        })
    }
}

/// Durable atomic `0600` checkpoint store (`TSOF01` + CRC32C + optional KMS AEAD) tracking
/// `(source_id, partition) -> next_offset` with idempotent deduplication across restarts.
#[derive(Debug, Clone, Default)]
pub struct OffsetCheckpointStore {
    checkpoints: BTreeMap<(String, i32), PartitionCheckpoint>,
}

impl OffsetCheckpointStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the next offset expected to be consumed for `(source_id, partition)`.
    pub fn next_offset(&self, source_id: &str, partition: i32) -> Option<u64> {
        self.checkpoints
            .get(&(source_id.to_string(), partition))
            .map(|c| c.next_offset)
    }

    /// Idempotent deduplication check: returns `true` iff `offset` has NOT already been committed
    /// (neither below the contiguous `next_offset` watermark nor in `out_of_order_seen`).
    pub fn should_process(&self, source_id: &str, partition: i32, offset: u64) -> bool {
        match self.checkpoints.get(&(source_id.to_string(), partition)) {
            Some(cp) => offset >= cp.next_offset && !cp.out_of_order_seen.contains(&offset),
            None => true,
        }
    }

    /// Advance and record the committed checkpoint after consuming `consumed_offset`.
    /// Returns the new monotonic `next_offset = max(existing, consumed_offset + 1)`.
    pub fn commit_offset(
        &mut self,
        source_id: &str,
        partition: i32,
        consumed_offset: u64,
        records_delta: u64,
        last_timestamp_ns: u64,
    ) -> u64 {
        let candidate_next = consumed_offset.saturating_add(1);
        let now = now_unix_nanos();
        let entry = self
            .checkpoints
            .entry((source_id.to_string(), partition))
            .or_insert_with(|| PartitionCheckpoint {
                next_offset: 0,
                last_timestamp_ns: 0,
                records_consumed: 0,
                updated_ns: now,
                out_of_order_seen: BTreeSet::new(),
                skipped_count: 0,
                last_skipped_offset: None,
                last_skipped_ns: 0,
                last_decode_error: None,
                last_source_ts_ns: 0,
                stream_epoch: 0,
                stream_created: None,
                stream_first_seq: None,
            });
        if candidate_next > entry.next_offset {
            entry.next_offset = candidate_next;
            entry.out_of_order_seen.retain(|&s| s >= entry.next_offset);
        }
        if last_timestamp_ns > entry.last_timestamp_ns {
            entry.last_timestamp_ns = last_timestamp_ns;
        }
        entry.records_consumed = entry.records_consumed.saturating_add(records_delta);
        entry.updated_ns = now;
        entry.next_offset
    }

    /// Record an individual consumed sequence (e.g., NATS JetStream `stream_seq`, 1-based)
    /// without skipping unseen lower sequences.
    ///
    /// Advances `next_offset` ONLY contiguously when `seq == next_offset` (folding adjacent
    /// entries from `out_of_order_seen`), while recording out-of-order higher sequences in
    /// `out_of_order_seen` so a later redelivery of an unseen lower sequence is still processed.
    pub fn commit_sequence(
        &mut self,
        source_id: &str,
        partition: i32,
        seq: u64,
        initial_base: u64,
        records_delta: u64,
        last_timestamp_ns: u64,
    ) -> u64 {
        self.commit_sequence_with_metadata(SequenceCommitParams {
            source_id,
            partition,
            seq,
            initial_base,
            records_delta,
            last_timestamp_ns,
            source_ts_ns: 0,
            stream_created: None,
            stream_first_seq: None,
        })
    }

    pub(crate) fn commit_sequence_with_metadata(&mut self, params: SequenceCommitParams<'_>) -> u64 {
        let SequenceCommitParams {
            source_id,
            partition,
            seq,
            initial_base,
            records_delta,
            last_timestamp_ns,
            source_ts_ns,
            stream_created,
            stream_first_seq,
        } = params;
        let now = now_unix_nanos();
        let entry = self
            .checkpoints
            .entry((source_id.to_string(), partition))
            .or_insert_with(|| PartitionCheckpoint {
                next_offset: initial_base.min(seq),
                last_timestamp_ns: 0,
                records_consumed: 0,
                updated_ns: now,
                out_of_order_seen: BTreeSet::new(),
                skipped_count: 0,
                last_skipped_offset: None,
                last_skipped_ns: 0,
                last_decode_error: None,
                last_source_ts_ns: 0,
                stream_epoch: 0,
                stream_created: None,
                stream_first_seq: None,
            });
        if seq == entry.next_offset {
            entry.next_offset = entry.next_offset.saturating_add(1);
            while entry.out_of_order_seen.remove(&entry.next_offset) {
                entry.next_offset = entry.next_offset.saturating_add(1);
            }
        } else if seq > entry.next_offset {
            entry.out_of_order_seen.insert(seq);
            while entry.out_of_order_seen.len() > MAX_OUT_OF_ORDER_SEEN {
                if let Some(first) = entry.out_of_order_seen.pop_first() {
                    entry.next_offset = entry.next_offset.max(first.saturating_add(1));
                    while entry.out_of_order_seen.remove(&entry.next_offset) {
                        entry.next_offset = entry.next_offset.saturating_add(1);
                    }
                }
            }
        }
        if last_timestamp_ns > entry.last_timestamp_ns {
            entry.last_timestamp_ns = last_timestamp_ns;
        }
        if source_ts_ns > entry.last_source_ts_ns {
            entry.last_source_ts_ns = source_ts_ns;
        }
        if let Some(created) = stream_created {
            entry.stream_created = Some(created.to_string());
        }
        if let Some(first_seq) = stream_first_seq.filter(|&s| s > 0) {
            entry.stream_first_seq = Some(first_seq);
        }
        entry.records_consumed = entry.records_consumed.saturating_add(records_delta);
        entry.updated_ns = now;
        entry.next_offset
    }

    /// Pin observed NATS JetStream `STREAM.INFO` metadata onto an existing checkpoint without
    /// advancing `next_offset` or `records_consumed`.
    pub(crate) fn pin_stream_metadata(
        &mut self,
        source_id: &str,
        partition: i32,
        stream_created: Option<&str>,
        stream_first_seq: Option<u64>,
    ) -> bool {
        let Some(entry) = self.checkpoints.get_mut(&(source_id.to_string(), partition)) else {
            return false;
        };
        let mut changed = false;
        if let Some(created) = stream_created
            && entry.stream_created.as_deref() != Some(created)
        {
            entry.stream_created = Some(created.to_string());
            changed = true;
        }
        if let Some(first_seq) = stream_first_seq.filter(|&s| s > 0)
            && entry.stream_first_seq != Some(first_seq)
        {
            entry.stream_first_seq = Some(first_seq);
            changed = true;
        }
        changed
    }

    /// Reset a NATS JetStream partition checkpoint after detecting stream delete & recreate
    /// under the same stream name, advancing `stream_epoch` so new sequences `1..N` are
    /// processed cleanly and never collide with deterministic IDs from the deleted stream.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn reset_for_recreated_stream(
        &mut self,
        source_id: &str,
        partition: i32,
        stream_created: Option<String>,
    ) -> u64 {
        self.reset_for_recreated_stream_with_meta(source_id, partition, stream_created, None, 0)
    }

    pub(crate) fn reset_for_recreated_stream_with_meta(
        &mut self,
        source_id: &str,
        partition: i32,
        stream_created: Option<String>,
        stream_first_seq: Option<u64>,
        min_prev_epoch: u64,
    ) -> u64 {
        let now = now_unix_nanos();
        let entry = self
            .checkpoints
            .entry((source_id.to_string(), partition))
            .or_insert_with(|| PartitionCheckpoint {
                next_offset: 1,
                last_timestamp_ns: 0,
                records_consumed: 0,
                updated_ns: now,
                out_of_order_seen: BTreeSet::new(),
                skipped_count: 0,
                last_skipped_offset: None,
                last_skipped_ns: 0,
                last_decode_error: None,
                last_source_ts_ns: 0,
                stream_epoch: 0,
                stream_created: None,
                stream_first_seq: None,
            });
        entry.next_offset = 1;
        entry.out_of_order_seen.clear();
        entry.last_source_ts_ns = 0;
        entry.stream_epoch = entry.stream_epoch.max(min_prev_epoch).saturating_add(1);
        entry.stream_created = stream_created;
        entry.stream_first_seq = stream_first_seq.filter(|&s| s > 0);
        entry.updated_ns = now;
        entry.stream_epoch
    }

    /// Explicitly set `next_offset` (e.g., reset or initial cursor seeding).
    pub fn set_next_offset(&mut self, source_id: &str, partition: i32, next_offset: u64) {
        let now = now_unix_nanos();
        let entry = self
            .checkpoints
            .entry((source_id.to_string(), partition))
            .or_insert_with(|| PartitionCheckpoint {
                next_offset,
                last_timestamp_ns: 0,
                records_consumed: 0,
                updated_ns: now,
                out_of_order_seen: BTreeSet::new(),
                skipped_count: 0,
                last_skipped_offset: None,
                last_skipped_ns: 0,
                last_decode_error: None,
                last_source_ts_ns: 0,
                stream_epoch: 0,
                stream_created: None,
                stream_first_seq: None,
            });
        entry.next_offset = next_offset;
        entry.out_of_order_seen.retain(|&s| s >= next_offset);
        entry.updated_ns = now;
    }

    /// Remove all partition checkpoints belonging to `source_id`.
    /// Returns the number of partition checkpoint entries removed.
    pub fn remove_source(&mut self, source_id: &str) -> usize {
        let before = self.checkpoints.len();
        self.checkpoints.retain(|(src, _), _| src != source_id);
        before - self.checkpoints.len()
    }

    pub fn get(&self, source_id: &str, partition: i32) -> Option<&PartitionCheckpoint> {
        self.checkpoints.get(&(source_id.to_string(), partition))
    }

    pub fn all(&self) -> &BTreeMap<(String, i32), PartitionCheckpoint> {
        &self.checkpoints
    }

    pub fn to_json(&self) -> JsonValue {
        let mut arr = Vec::with_capacity(self.checkpoints.len());
        for ((src, part), cp) in &self.checkpoints {
            let mut m = BTreeMap::new();
            m.insert("source_id".into(), JsonValue::String(src.clone()));
            m.insert("partition".into(), JsonValue::Int(*part as i64));
            m.insert("checkpoint".into(), cp.to_json());
            arr.push(JsonValue::Object(m));
        }
        JsonValue::Array(arr)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let arr = v
            .as_array()
            .ok_or_else(|| DbError::Codec("expected array for OffsetCheckpointStore".into()))?;
        let mut checkpoints = BTreeMap::new();
        for item in arr {
            let src = item
                .get("source_id")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Codec("checkpoint entry missing source_id".into()))?
                .to_string();
            let part = item
                .get("partition")
                .and_then(|x| x.as_i64())
                .ok_or_else(|| DbError::Codec("checkpoint entry missing partition".into()))?
                as i32;
            let cp = PartitionCheckpoint::from_json(
                item.get("checkpoint")
                    .ok_or_else(|| DbError::Codec("checkpoint entry missing checkpoint".into()))?,
            )?;
            checkpoints.insert((src, part), cp);
        }
        Ok(Self { checkpoints })
    }

    /// Atomically persist checkpoints with `0600` permissions, `TSOF01` magic, CRC32C, and optional
    /// KMS `KeyRing` AEAD encryption.
    pub fn save_to_path(&self, path: &Path, keyring: Option<&KeyRing>) -> Result<()> {
        let mut root = BTreeMap::new();
        root.insert("kind".into(), JsonValue::String("offset_store_v1".into()));
        root.insert("checkpoints".into(), self.to_json());
        let raw = JsonValue::Object(root).to_canonical_string().into_bytes();
        save_sealed_envelope(
            path,
            OFFSET_STORE_MAGIC,
            OFFSET_STORE_AAD,
            &raw,
            keyring,
            false,
        )
    }

    /// Load and verify checkpoints written by [`Self::save_to_path`].
    pub fn load_from_path(path: &Path, keyring: Option<&KeyRing>) -> Result<Self> {
        let raw = load_sealed_envelope(
            path,
            OFFSET_STORE_MAGIC,
            OFFSET_STORE_AAD,
            keyring,
            MAX_STREAMING_STATE_FILE_BYTES,
        )?;
        let s = std::str::from_utf8(&raw)
            .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in offset store: {e}")))?;
        let val = json::parse(s)?;
        let cps = val
            .get("checkpoints")
            .ok_or_else(|| DbError::Corruption("offset store missing 'checkpoints'".into()))?;
        Self::from_json(cps)
    }
}

/// Drop repeated partitions and keep the order of the first ones, so that a poll round never reads
/// the same partition twice.
fn dedup_partitions(partitions: &mut Vec<i32>) {
    let mut seen = HashSet::with_capacity(partitions.len());
    partitions.retain(|p| seen.insert(*p));
}

/// Source transport specification for [`StreamSourceDef`].
#[derive(Debug, Clone)]
pub enum StreamSourceKind {
    Kafka {
        brokers: Vec<String>,
        topic: String,
        partitions: Vec<i32>,
        consumer_group: String,
        sasl_plain: Option<KafkaSaslPlain>,
        use_tls: bool,
        tls_server_name: Option<String>,
        timeout_ms: u64,
        allow_private_endpoints_for_test: bool,
    },
    NatsJetStream {
        addr: String,
        stream: String,
        consumer: String,
        subject_filter: Option<String>,
        auth_token: Option<SecretString>,
        username: Option<String>,
        password: Option<SecretString>,
        use_tls: bool,
        tls_server_name: Option<String>,
        timeout_ms: u64,
        allow_private_endpoints_for_test: bool,
    },
}

impl StreamSourceKind {
    /// Canonical target identity used to detect target changes on source re-registration
    /// and to scope deterministic span/trace IDs for id-less stream messages.
    ///
    /// Deliberately excludes consumer identity (`consumer_group` for Kafka, `consumer` for
    /// NATS JetStream) so re-POSTing a source that only changes consumer identity preserves its
    /// checkpoint, registration generation, and deterministic ID scope instead of replaying.
    pub fn target_key(&self) -> String {
        match self {
            Self::Kafka {
                brokers,
                topic,
                ..
            } => {
                let mut sorted: Vec<&str> = brokers.iter().map(|b| b.trim()).collect();
                sorted.sort_unstable();
                sorted.dedup();
                format!("kafka\0{}\0{topic}", sorted.join(","))
            }
            Self::NatsJetStream {
                addr,
                stream,
                subject_filter,
                ..
            } => {
                format!(
                    "nats_jetstream\0{}\0{stream}\0{}",
                    addr.trim(),
                    subject_filter.as_deref().unwrap_or("")
                )
            }
        }
    }

    pub fn contains_secrets(&self) -> bool {
        match self {
            Self::Kafka { sasl_plain, .. } => sasl_plain.is_some(),
            Self::NatsJetStream {
                auth_token,
                password,
                ..
            } => auth_token.is_some() || password.is_some(),
        }
    }

    /// Public JSON representation with ALL credentials strictly redacted.
    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(false)
    }

    fn to_json_inner(&self, include_secrets_for_encrypted_disk: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            Self::Kafka {
                brokers,
                topic,
                partitions,
                consumer_group,
                sasl_plain,
                use_tls,
                tls_server_name,
                timeout_ms,
                allow_private_endpoints_for_test,
            } => {
                m.insert("type".into(), JsonValue::String("kafka".into()));
                m.insert(
                    "brokers".into(),
                    JsonValue::Array(
                        brokers
                            .iter()
                            .map(|b| JsonValue::String(b.clone()))
                            .collect(),
                    ),
                );
                m.insert("topic".into(), JsonValue::String(topic.clone()));
                m.insert(
                    "partitions".into(),
                    JsonValue::Array(partitions.iter().map(|&p| JsonValue::Int(p as i64)).collect()),
                );
                m.insert(
                    "consumer_group".into(),
                    JsonValue::String(consumer_group.clone()),
                );
                m.insert("use_tls".into(), JsonValue::Bool(*use_tls));
                if let Some(sni) = tls_server_name {
                    m.insert("tls_server_name".into(), JsonValue::String(sni.clone()));
                }
                m.insert("timeout_ms".into(), JsonValue::Int(*timeout_ms as i64));
                m.insert(
                    "allow_private_endpoints_for_test".into(),
                    JsonValue::Bool(*allow_private_endpoints_for_test),
                );
                if let Some(creds) = sasl_plain {
                    let mut sm = BTreeMap::new();
                    sm.insert("username".into(), JsonValue::String(creds.username.clone()));
                    if include_secrets_for_encrypted_disk {
                        sm.insert(
                            "password".into(),
                            JsonValue::String(creds.password.expose().to_string()),
                        );
                    } else {
                        sm.insert("password".into(), JsonValue::String("[REDACTED]".into()));
                    }
                    m.insert("sasl_plain".into(), JsonValue::Object(sm));
                }
            }
            Self::NatsJetStream {
                addr,
                stream,
                consumer,
                subject_filter,
                auth_token,
                username,
                password,
                use_tls,
                tls_server_name,
                timeout_ms,
                allow_private_endpoints_for_test,
            } => {
                m.insert("type".into(), JsonValue::String("nats_jetstream".into()));
                m.insert("addr".into(), JsonValue::String(addr.clone()));
                m.insert("stream".into(), JsonValue::String(stream.clone()));
                m.insert("consumer".into(), JsonValue::String(consumer.clone()));
                if let Some(sf) = subject_filter {
                    m.insert("subject_filter".into(), JsonValue::String(sf.clone()));
                }
                if let Some(u) = username {
                    m.insert("username".into(), JsonValue::String(u.clone()));
                }
                if let Some(tok) = auth_token {
                    let val = if include_secrets_for_encrypted_disk {
                        tok.expose().to_string()
                    } else {
                        "[REDACTED]".into()
                    };
                    m.insert("auth_token".into(), JsonValue::String(val));
                }
                if let Some(pw) = password {
                    let val = if include_secrets_for_encrypted_disk {
                        pw.expose().to_string()
                    } else {
                        "[REDACTED]".into()
                    };
                    m.insert("password".into(), JsonValue::String(val));
                }
                m.insert("use_tls".into(), JsonValue::Bool(*use_tls));
                if let Some(sni) = tls_server_name {
                    m.insert("tls_server_name".into(), JsonValue::String(sni.clone()));
                }
                m.insert("timeout_ms".into(), JsonValue::Int(*timeout_ms as i64));
                m.insert(
                    "allow_private_endpoints_for_test".into(),
                    JsonValue::Bool(*allow_private_endpoints_for_test),
                );
            }
        }
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let kind = v
            .get("type")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Codec("StreamSourceKind missing type".into()))?;
        match kind {
            "kafka" => {
                let brokers = v
                    .get("brokers")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let topic = v
                    .get("topic")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Codec("Kafka source missing topic".into()))?
                    .to_string();
                let mut partitions = v
                    .get("partitions")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_i64().map(|p| p as i32))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                dedup_partitions(&mut partitions);
                let consumer_group = v
                    .get("consumer_group")
                    .and_then(|x| x.as_str())
                    .unwrap_or("trajectdb-consumer")
                    .to_string();
                let sasl_plain = v.get("sasl_plain").and_then(|so| {
                    let username = so.get("username")?.as_str()?.to_string();
                    let pass = so.get("password")?.as_str()?;
                    Some(KafkaSaslPlain {
                        username,
                        password: SecretString::new(pass),
                    })
                });
                Ok(Self::Kafka {
                    brokers,
                    topic,
                    partitions,
                    consumer_group,
                    sasl_plain,
                    use_tls: v.get("use_tls").and_then(|x| x.as_bool()).unwrap_or(false),
                    tls_server_name: v
                        .get("tls_server_name")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string()),
                    timeout_ms: v
                        .get("timeout_ms")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(10_000),
                    allow_private_endpoints_for_test: v
                        .get("allow_private_endpoints_for_test")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                })
            }
            "nats_jetstream" => {
                let addr = v
                    .get("addr")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Codec("NATS source missing addr".into()))?
                    .to_string();
                let stream = v
                    .get("stream")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Codec("NATS source missing stream".into()))?
                    .to_string();
                let consumer = v
                    .get("consumer")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Codec("NATS source missing consumer".into()))?
                    .to_string();
                Ok(Self::NatsJetStream {
                    addr,
                    stream,
                    consumer,
                    subject_filter: v
                        .get("subject_filter")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string()),
                    auth_token: v
                        .get("auth_token")
                        .and_then(|x| x.as_str())
                        .map(SecretString::new),
                    username: v
                        .get("username")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string()),
                    password: v
                        .get("password")
                        .and_then(|x| x.as_str())
                        .map(SecretString::new),
                    use_tls: v.get("use_tls").and_then(|x| x.as_bool()).unwrap_or(false),
                    tls_server_name: v
                        .get("tls_server_name")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string()),
                    timeout_ms: v
                        .get("timeout_ms")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(10_000),
                    allow_private_endpoints_for_test: v
                        .get("allow_private_endpoints_for_test")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                })
            }
            other => Err(DbError::Codec(format!(
                "unknown StreamSourceKind type '{other}'"
            ))),
        }
    }
}

/// Declarative Kafka/Redpanda or NATS JetStream ingestion source definition.
#[derive(Debug, Clone)]
pub struct StreamSourceDef {
    pub source_id: String,
    pub tenant_id: String,
    pub org_id: Option<String>,
    pub payload_format: PayloadFormat,
    pub kind: StreamSourceKind,
    pub enabled: bool,
    pub created_ns: u64,
}

impl StreamSourceDef {
    pub fn contains_secrets(&self) -> bool {
        self.kind.contains_secrets()
    }

    /// Public JSON view with ALL credentials redacted.
    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(false)
    }

    fn to_json_inner(&self, include_secrets_for_encrypted_disk: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("source_id".into(), JsonValue::String(self.source_id.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        if let Some(ref org) = self.org_id {
            m.insert("org_id".into(), JsonValue::String(org.clone()));
        }
        m.insert(
            "payload_format".into(),
            JsonValue::String(self.payload_format.as_str().into()),
        );
        m.insert(
            "kind".into(),
            self.kind.to_json_inner(include_secrets_for_encrypted_disk),
        );
        m.insert("enabled".into(), JsonValue::Bool(self.enabled));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            source_id: v
                .get("source_id")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Codec("StreamSourceDef missing source_id".into()))?
                .to_string(),
            tenant_id: v
                .get("tenant_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            org_id: v
                .get("org_id")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string()),
            payload_format: PayloadFormat::parse(
                v.get("payload_format")
                    .and_then(|x| x.as_str())
                    .unwrap_or("auto"),
            )?,
            kind: StreamSourceKind::from_json(
                v.get("kind")
                    .ok_or_else(|| DbError::Codec("StreamSourceDef missing kind".into()))?,
            )?,
            enabled: v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_with_runtime_policy(false)
    }

    /// Validate source syntax and SSRF policy honoring an ephemeral runtime
    /// `allow_private_runtime` opt-in (`--allow-private-stream-brokers`) WITHOUT persisting
    /// `allow_private_endpoints_for_test = true` onto the catalog entry.
    pub fn validate_with_runtime_policy(&self, allow_private_runtime: bool) -> Result<()> {
        if self.source_id.trim().is_empty() || self.source_id.len() > 128 {
            return Err(DbError::InvalidArgument(
                "stream source_id must be 1..=128 characters".into(),
            ));
        }
        match &self.kind {
            StreamSourceKind::Kafka {
                brokers,
                topic,
                allow_private_endpoints_for_test,
                ..
            } => {
                if brokers.is_empty() {
                    return Err(DbError::InvalidArgument(
                        "Kafka source requires at least one broker".into(),
                    ));
                }
                if topic.trim().is_empty() {
                    return Err(DbError::InvalidArgument(
                        "Kafka source requires non-empty topic".into(),
                    ));
                }
                let policy = NetworkEndpointPolicy {
                    allow_private_endpoints_for_test: *allow_private_endpoints_for_test
                        || allow_private_runtime,
                };
                for b in brokers {
                    let (h, p) = parse_host_port(b, Some(9092))?;
                    validate_endpoint_host_syntax_and_policy(&h, p, &policy)?;
                }
            }
            StreamSourceKind::NatsJetStream {
                addr,
                stream,
                consumer,
                subject_filter,
                allow_private_endpoints_for_test,
                ..
            } => {
                validate_jetstream_ident("stream", stream)?;
                validate_jetstream_ident("consumer", consumer)?;
                if let Some(sf) = subject_filter {
                    validate_nats_subscribe_subject("subject_filter", sf)?;
                }
                let policy = NetworkEndpointPolicy {
                    allow_private_endpoints_for_test: *allow_private_endpoints_for_test
                        || allow_private_runtime,
                };
                let (h, p) = parse_host_port(addr, Some(4222))?;
                validate_endpoint_host_syntax_and_policy(&h, p, &policy)?;
            }
        }
        Ok(())
    }
}

/// Skip only errors that depend on this payload. Never expose raw decoder
/// text, which can contain customer data. Apply to the staged checkpoint
/// only after the caller durably ingests the other spans in this batch.
#[derive(Default)]
struct DecodeFailures {
    count: u64,
    last: Option<(u64, String)>,
}

impl DecodeFailures {
    fn record(&mut self, offset: u64, format: PayloadFormat, error: DbError) -> Result<()> {
        if !matches!(error, DbError::Json(_) | DbError::Protobuf(_) | DbError::Codec(_)
            | DbError::InvalidArgument(_) | DbError::PayloadTooLarge(_))
        {
            return Err(error);
        }
        self.count += 1;
        self.last = Some((offset, format!(
            "{} decode failed at offset/sequence {} ({})", format.as_str(), offset, error.error_code()
        )));
        Ok(())
    }

    fn apply(self, store: &mut OffsetCheckpointStore, id: &str, part: i32) {
        if let Some((offset, message)) = self.last {
            let cp = store.checkpoints.get_mut(&(id.to_owned(), part))
                .expect("a skipped message has a staged checkpoint");
            cp.skipped_count = cp.skipped_count.saturating_add(self.count);
            cp.last_skipped_offset = Some(offset);
            cp.last_skipped_ns = now_unix_nanos();
            cp.last_decode_error = Some(message);
        }
    }
}

/// Batch of spans polled from Kafka along with offset bounds for post-ingest commit.
#[derive(Debug, Clone)]
pub struct KafkaPollBatch {
    pub source_id: String,
    pub topic: String,
    pub partition: i32,
    pub spans: Vec<Span>,
    pub raw_records_fetched: usize,
    pub duplicates_skipped: usize,
    pub highest_offset: Option<u64>,
    pub high_watermark: i64,
    pub resolved_fetch_offset: i64,
}

/// Batch of spans pulled from NATS JetStream.
#[derive(Debug, Clone)]
pub struct NatsPollBatch {
    pub source_id: String,
    pub stream: String,
    pub consumer: String,
    pub spans: Vec<Span>,
    pub messages_pulled: usize,
    pub duplicates_skipped: usize,
    pub acked_count: usize,
    pub highest_stream_seq: Option<u64>,
}

fn generations_sidecar_path(catalog_path: &Path) -> std::path::PathBuf {
    let stem = catalog_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("stream_sources");
    let file_name = if stem == "stream_sources" {
        "stream_generations.tsof".to_string()
    } else {
        format!("{stem}.generations.tsof")
    };
    catalog_path.with_file_name(file_name)
}

#[derive(Debug, Clone, Default)]
struct SidecarRegEntry {
    registration_gen: u64,
    created_ns: u64,
    target_key: String,
}

#[derive(Debug, Clone, Default)]
struct SidecarEpochEntry {
    stream_epoch: u64,
    stream_created: Option<String>,
    stream_first_seq: Option<u64>,
    next_offset: Option<u64>,
    updated_ns: Option<u64>,
    target_key: String,
}

/// Companion sealed file persisted alongside `stream_sources.tsof` so monotonic registration
/// generations and per-partition stream epochs survive a rollback round trip to v1.12.0 (which
/// ignores and drops unknown fields when rewriting `stream_sources.tsof`).
#[derive(Debug, Clone, Default)]
struct StreamGenerationsSidecar {
    next_registration_gen: u64,
    registrations: BTreeMap<String, SidecarRegEntry>,
    stream_epochs: BTreeMap<(String, i32), SidecarEpochEntry>,
}

impl StreamGenerationsSidecar {
    fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "kind".into(),
            JsonValue::String("stream_generations_v1".into()),
        );
        root.insert(
            "next_registration_gen".into(),
            JsonValue::Int(self.next_registration_gen as i64),
        );
        let mut regs = BTreeMap::new();
        for (sid, entry) in &self.registrations {
            let mut m = BTreeMap::new();
            m.insert(
                "registration_gen".into(),
                JsonValue::Int(entry.registration_gen as i64),
            );
            m.insert("created_ns".into(), JsonValue::Int(entry.created_ns as i64));
            m.insert("target_key".into(), JsonValue::String(entry.target_key.clone()));
            regs.insert(sid.clone(), JsonValue::Object(m));
        }
        root.insert("registrations".into(), JsonValue::Object(regs));
        let mut epochs = Vec::with_capacity(self.stream_epochs.len());
        for ((sid, part), entry) in &self.stream_epochs {
            let mut m = BTreeMap::new();
            m.insert("source_id".into(), JsonValue::String(sid.clone()));
            m.insert("partition".into(), JsonValue::Int(*part as i64));
            m.insert(
                "stream_epoch".into(),
                JsonValue::Int(entry.stream_epoch as i64),
            );
            if let Some(ref created) = entry.stream_created {
                m.insert("stream_created".into(), JsonValue::String(created.clone()));
            }
            if let Some(first_seq) = entry.stream_first_seq
                && first_seq > 0
            {
                m.insert("stream_first_seq".into(), JsonValue::Int(first_seq as i64));
            }
            if let Some(next_offset) = entry.next_offset {
                m.insert("next_offset".into(), JsonValue::Int(next_offset as i64));
            }
            if let Some(updated_ns) = entry.updated_ns {
                m.insert("updated_ns".into(), JsonValue::Int(updated_ns as i64));
            }
            m.insert("target_key".into(), JsonValue::String(entry.target_key.clone()));
            epochs.push(JsonValue::Object(m));
        }
        root.insert("stream_epochs".into(), JsonValue::Array(epochs));
        JsonValue::Object(root)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let mut registrations = BTreeMap::new();
        let mut max_gen = 0u64;
        if let Some(obj) = v.get("registrations").and_then(JsonValue::as_object) {
            for (sid, entry) in obj {
                if let Some(reg_gen) = entry.get("registration_gen").and_then(JsonValue::as_u64)
                    && reg_gen > 0
                {
                    max_gen = max_gen.max(reg_gen);
                    registrations.insert(
                        sid.clone(),
                        SidecarRegEntry {
                            registration_gen: reg_gen,
                            created_ns: entry
                                .get("created_ns")
                                .and_then(JsonValue::as_u64)
                                .unwrap_or(0),
                            target_key: entry
                                .get("target_key")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string(),
                        },
                    );
                }
            }
        }
        let mut stream_epochs = BTreeMap::new();
        if let Some(arr) = v.get("stream_epochs").and_then(JsonValue::as_array) {
            for item in arr {
                let Some(sid) = item.get("source_id").and_then(JsonValue::as_str) else {
                    continue;
                };
                let Some(part) = item.get("partition").and_then(JsonValue::as_i64) else {
                    continue;
                };
                stream_epochs.insert(
                    (sid.to_string(), part as i32),
                    SidecarEpochEntry {
                        stream_epoch: item
                            .get("stream_epoch")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                        stream_created: item
                            .get("stream_created")
                            .and_then(JsonValue::as_str)
                            .map(str::to_owned),
                        stream_first_seq: item
                            .get("stream_first_seq")
                            .and_then(JsonValue::as_u64)
                            .filter(|&s| s > 0),
                        next_offset: item.get("next_offset").and_then(JsonValue::as_u64),
                        updated_ns: item.get("updated_ns").and_then(JsonValue::as_u64),
                        target_key: item
                            .get("target_key")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string(),
                    },
                );
            }
        }
        let next_registration_gen = v
            .get("next_registration_gen")
            .and_then(JsonValue::as_u64)
            .unwrap_or(1)
            .max(max_gen.saturating_add(1))
            .max(1);
        Ok(Self {
            next_registration_gen,
            registrations,
            stream_epochs,
        })
    }

    fn encode(&self, keyring: Option<&KeyRing>) -> Result<Vec<u8>> {
        let raw = self.to_json().to_canonical_string().into_bytes();
        crate::streaming::encode_sealed_envelope(
            OFFSET_STORE_MAGIC,
            GENERATIONS_STORE_AAD,
            &raw,
            keyring,
            false,
        )
    }

    fn load_from_path(path: &Path, keyring: Option<&KeyRing>) -> Result<Self> {
        let raw = load_sealed_envelope(
            path,
            OFFSET_STORE_MAGIC,
            GENERATIONS_STORE_AAD,
            keyring,
            MAX_STREAMING_STATE_FILE_BYTES,
        )?;
        let s = std::str::from_utf8(&raw).map_err(|e| {
            DbError::Corruption(format!("invalid UTF-8 in stream generations sidecar: {e}"))
        })?;
        let val = json::parse(s)?;
        Self::from_json(&val)
    }
}

/// Catalog managing configured Kafka/NATS JetStream ingestion sources together with their
/// durable KMS-encrypted [`OffsetCheckpointStore`].
#[derive(Debug, Clone)]
pub struct StreamSourceCatalog {
    sources: BTreeMap<String, Arc<StreamSourceDef>>,
    /// Persisted monotonic registration generation per active `source_id`.
    /// Preserved across same-target updates (including consumer-only changes); incremented on
    /// target changes and on `DELETE` + re-registration so id-less deterministic IDs never
    /// collide with prior registrations under the same `source_id`.
    registrations: BTreeMap<String, u64>,
    next_registration_gen: u64,
    /// Monotonic high-water mark for per-partition `stream_epoch` so recreated-stream epochs
    /// are never reused even across checkpoint resets or rollback round trips to v1.12.0.
    stream_epoch_hwm: BTreeMap<(String, i32), u64>,
    // Runtime failures belong to the exact registration and partition. Keep
    // them under the catalog lock, never under a second lock in reverse order.
    poll_errors: BTreeMap<(String, i32), String>,
    /// Runtime high-watermark observed per `(source_id, partition)` for lag reporting.
    partition_hwm: BTreeMap<(String, i32), i64>,
    /// Runtime starting offset resolved via `OffsetFetch`/`ListOffsets(EARLIEST)` per
    /// `(source_id, partition)` so uncheckpointed pruned empty partitions report zero lag.
    partition_base_offset: BTreeMap<(String, i32), i64>,
    /// Runtime partition list discovered via Kafka `Metadata` when configured `partitions` is empty.
    discovered_partitions: BTreeMap<String, Vec<i32>>,
    /// Index of the partition that the next poll round starts with: the first one that had no turn
    /// in the last round.
    partition_cursor: BTreeMap<String, usize>,
    /// Partitions that had no turn because the poll round was over, until they are read again.
    partition_deferred: BTreeMap<(String, i32), DeferredPartition>,
    checkpoints: OffsetCheckpointStore,
}

/// Rounds in a row without a turn after which a partition is reported as stalled.
const DEFERRED_ROUNDS_UNTIL_STALLED: u32 = 3;

/// A partition that had no turn in at least one poll round since it was last read.
#[derive(Debug, Clone, Copy)]
struct DeferredPartition {
    /// Rounds without a turn since the offset last moved.
    rounds: u32,
    /// `next_offset` while these rounds are counted.
    next_offset: Option<u64>,
    /// Whether the most recent round was one of them.
    in_last_round: bool,
}

impl Default for StreamSourceCatalog {
    fn default() -> Self {
        Self {
            sources: BTreeMap::new(),
            registrations: BTreeMap::new(),
            next_registration_gen: 1,
            stream_epoch_hwm: BTreeMap::new(),
            poll_errors: BTreeMap::new(),
            partition_hwm: BTreeMap::new(),
            partition_base_offset: BTreeMap::new(),
            discovered_partitions: BTreeMap::new(),
            partition_cursor: BTreeMap::new(),
            partition_deferred: BTreeMap::new(),
            checkpoints: OffsetCheckpointStore::new(),
        }
    }
}

impl StreamSourceCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    fn allocate_registration_gen(&mut self) -> u64 {
        let reg_gen = self.next_registration_gen.max(1);
        self.next_registration_gen = reg_gen.saturating_add(1);
        reg_gen
    }

    /// Persisted monotonic registration generation for `source_id` (`None` only for legacy
    /// catalogs loaded before registration generations existed).
    pub fn registration_gen(&self, source_id: &str) -> Option<u64> {
        self.registrations.get(source_id).copied()
    }

    /// Next monotonic registration generation that will be assigned on new/re-targeted source
    /// registration.
    pub fn next_registration_gen(&self) -> u64 {
        self.next_registration_gen
    }

    /// Build an isolated single-source worker catalog for off-lock polling while preserving
    /// the persisted registration generation and checkpoints from `self`.
    pub(crate) fn spawn_poll_worker(&self, id: &str, def: StreamSourceDef) -> Result<Self> {
        let mut worker = Self::new();
        worker.register_source(def)?;
        if let Some(reg_gen) = self.registrations.get(id).copied() {
            worker.registrations.insert(id.to_string(), reg_gen);
        } else {
            worker.registrations.remove(id);
        }
        for ((sid, part), &epoch) in &self.stream_epoch_hwm {
            if sid == id {
                worker.stream_epoch_hwm.insert((sid.clone(), *part), epoch);
            }
        }
        worker.merge_source_checkpoints(id, &self.checkpoints);
        Ok(worker)
    }

    /// Build an isolated single-partition worker catalog copying only `(id, partition)` state
    /// so concurrent or sequential per-partition polls never carry stale sibling checkpoints.
    pub(crate) fn spawn_partition_poll_worker(
        &self,
        id: &str,
        partition: i32,
        def: StreamSourceDef,
    ) -> Result<Self> {
        let mut worker = Self::new();
        worker.register_source(def)?;
        if let Some(reg_gen) = self.registrations.get(id).copied() {
            worker.registrations.insert(id.to_string(), reg_gen);
        } else {
            worker.registrations.remove(id);
        }
        if let Some(&epoch) = self.stream_epoch_hwm.get(&(id.to_string(), partition)) {
            worker
                .stream_epoch_hwm
                .insert((id.to_string(), partition), epoch);
        }
        worker.merge_partition_checkpoint(id, partition, &self.checkpoints);
        Ok(worker)
    }

    pub fn register_source(&mut self, def: StreamSourceDef) -> Result<()> {
        self.register_source_with_runtime_policy(def, false)
    }

    pub fn register_source_with_runtime_policy(
        &mut self,
        mut def: StreamSourceDef,
        allow_private_runtime: bool,
    ) -> Result<()> {
        if let StreamSourceKind::Kafka { partitions, .. } = &mut def.kind {
            dedup_partitions(partitions);
        }
        def.validate_with_runtime_policy(allow_private_runtime)?;
        let target_changed = if let Some(existing) = self.sources.get(&def.source_id) {
            if existing.tenant_id != def.tenant_id {
                return Err(DbError::PermissionDenied(format!(
                    "stream source '{}' already exists under a different tenant",
                    def.source_id
                )));
            }
            existing.kind.target_key() != def.kind.target_key()
        } else {
            true
        };
        self.poll_errors.retain(|(id, _), _| id != &def.source_id);
        self.partition_deferred
            .retain(|(id, _), _| id != &def.source_id);
        if target_changed {
            // Reset any stale checkpoint from a previous target and advance the monotonic
            // registration generation so the new target ingests from scratch without colliding
            // with deterministic IDs from the earlier target or registration.
            self.checkpoints.remove_source(&def.source_id);
            self.partition_hwm.retain(|(id, _), _| id != &def.source_id);
            self.partition_base_offset
                .retain(|(id, _), _| id != &def.source_id);
            self.discovered_partitions.remove(&def.source_id);
            self.partition_cursor.remove(&def.source_id);
            let reg_gen = self.allocate_registration_gen();
            self.registrations.insert(def.source_id.clone(), reg_gen);
        }
        self.sources.insert(def.source_id.clone(), Arc::new(def));
        Ok(())
    }

    pub fn remove_source(&mut self, source_id: &str) -> bool {
        let removed = self.sources.remove(source_id).is_some();
        self.registrations.remove(source_id);
        self.poll_errors.retain(|(id, _), _| id != source_id);
        self.partition_hwm.retain(|(id, _), _| id != source_id);
        self.partition_base_offset
            .retain(|(id, _), _| id != source_id);
        self.discovered_partitions.remove(source_id);
        self.partition_cursor.remove(source_id);
        self.partition_deferred
            .retain(|(id, _), _| id != source_id);
        self.checkpoints.remove_source(source_id);
        removed
    }

    pub fn get_source(&self, source_id: &str) -> Option<&StreamSourceDef> {
        self.sources.get(source_id).map(AsRef::as_ref)
    }

    pub fn list_sources(&self, tenant_id: Option<&str>) -> Vec<&StreamSourceDef> {
        self.sources
            .values()
            .map(AsRef::as_ref)
            .filter(|s| tenant_id.is_none_or(|t| s.tenant_id == t))
            .collect()
    }

    /// `(source_id, brokers)` of every enabled Kafka source.
    pub(crate) fn enabled_kafka_sources(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.sources.values().filter(|def| def.enabled).filter_map(|def| match &def.kind {
            StreamSourceKind::Kafka { brokers, .. } => {
                Some((def.source_id.as_str(), brokers.as_slice()))
            }
            _ => None,
        })
    }

    pub(crate) fn same_registration(&self, snapshot: &Self, id: &str) -> bool {
        self.sources.get(id).zip(snapshot.sources.get(id))
            .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
    }

    pub(crate) fn set_poll_error(&mut self, id: &str, partition: i32, error: Option<String>) {
        let key = (id.to_owned(), partition);
        if let Some(error) = error {
            self.poll_errors.insert(key, error);
        } else {
            self.poll_errors.remove(&key);
        }
    }

    pub(crate) fn set_partition_hwm_and_base(
        &mut self,
        id: &str,
        partition: i32,
        hwm: i64,
        base_offset: i64,
    ) {
        if hwm >= 0 {
            self.partition_hwm.insert((id.to_owned(), partition), hwm);
        }
        if base_offset >= 0 {
            self.partition_base_offset
                .insert((id.to_owned(), partition), base_offset);
        }
    }

    pub(crate) fn set_discovered_partitions(&mut self, id: &str, parts: Vec<i32>) {
        if !parts.is_empty() {
            self.discovered_partitions.insert(id.to_owned(), parts);
        }
    }

    pub(crate) fn discovered_partitions_for_source(&self, id: &str) -> Option<&[i32]> {
        self.discovered_partitions
            .get(id)
            .filter(|p| !p.is_empty())
            .map(Vec::as_slice)
    }

    pub(crate) fn partition_cursor(&self, id: &str) -> usize {
        self.partition_cursor.get(id).copied().unwrap_or(0)
    }

    pub(crate) fn set_partition_cursor(&mut self, id: &str, cursor: usize) {
        self.partition_cursor.insert(id.to_owned(), cursor);
    }

    /// Record that the poll round was over before `partition` had its turn.
    pub(crate) fn note_partition_deferred(&mut self, id: &str, partition: i32) {
        let next_offset = self.checkpoints.next_offset(id, partition);
        let entry = self
            .partition_deferred
            .entry((id.to_owned(), partition))
            .or_insert(DeferredPartition {
                rounds: 0,
                next_offset,
                in_last_round: true,
            });
        if entry.next_offset != next_offset {
            entry.rounds = 0;
            entry.next_offset = next_offset;
        }
        entry.rounds = entry.rounds.saturating_add(1);
        entry.in_last_round = true;
    }

    /// Record that the round did not leave out `partition` for lack of time. Only a successful
    /// read ends the count of rounds without a turn.
    pub(crate) fn note_partition_polled(&mut self, id: &str, partition: i32, read: bool) {
        let key = (id.to_owned(), partition);
        if read {
            self.partition_deferred.remove(&key);
        } else if let Some(entry) = self.partition_deferred.get_mut(&key) {
            entry.in_last_round = false;
        }
    }

    pub(crate) fn known_partitions_for_source(&self, id: &str) -> Vec<i32> {
        if let Some(def) = self.sources.get(id)
            && let StreamSourceKind::Kafka { partitions, .. } = &def.kind
            && !partitions.is_empty()
        {
            return partitions.clone();
        }
        if let Some(parts) = self.discovered_partitions.get(id)
            && !parts.is_empty()
        {
            return parts.clone();
        }
        vec![0]
    }

    pub(crate) fn status(&self, source: &StreamSourceDef) -> JsonValue {
        let mut json = source.to_json();
        let JsonValue::Object(ref mut obj) = json else { return json };
        let parts: &[i32] = match &source.kind {
            StreamSourceKind::Kafka { partitions, .. } if !partitions.is_empty() => partitions,
            StreamSourceKind::Kafka { .. } => self
                .discovered_partitions
                .get(&source.source_id)
                .filter(|p| !p.is_empty())
                .map(Vec::as_slice)
                .unwrap_or(&[0]),
            _ => &[0],
        };
        let mut skipped = 0u64;
        let mut latest_skip = None;
        let mut latest_skip_ns = 0;
        let mut failure = None;
        let mut statuses = Vec::new();
        let mut total_lag: i64 = 0;
        let mut has_any_hwm = false;
        let mut deferred_count = 0u64;
        for &part in parts {
            let cp = self.checkpoints.get(&source.source_id, part);
            let without_turn = self
                .partition_deferred
                .get(&(source.source_id.clone(), part));
            let stalled = self
                .poll_errors
                .get(&(source.source_id.clone(), part))
                .cloned()
                .or_else(|| {
                    without_turn
                        .filter(|d| d.rounds >= DEFERRED_ROUNDS_UNTIL_STALLED)
                        .map(|d| {
                            format!(
                                "not read in {} poll rounds: timeout_ms was over before its turn",
                                d.rounds
                            )
                        })
                });
            let deferred = without_turn.is_some_and(|d| d.in_last_round);
            if deferred {
                deferred_count = deferred_count.saturating_add(1);
            }
            let mut status = BTreeMap::new();
            let count = cp.map_or(0, |c| c.skipped_count);
            skipped = skipped.saturating_add(count);
            let next_off_i64 = cp
                .map(|c| i64::try_from(c.next_offset).unwrap_or(i64::MAX))
                .or_else(|| {
                    self.partition_base_offset
                        .get(&(source.source_id.clone(), part))
                        .copied()
                })
                .unwrap_or(0i64);
            if let Some(cp) = cp {
                status.insert("next_offset".into(), JsonValue::Int(cp.next_offset as i64));
                if let Some(offset) = cp.last_skipped_offset {
                    status.insert("last_skipped_offset".into(), JsonValue::Int(offset as i64));
                }
                if let Some(error) = &cp.last_decode_error
                    && cp.last_skipped_ns >= latest_skip_ns
                {
                    latest_skip_ns = cp.last_skipped_ns;
                    latest_skip = Some(error);
                }
            }
            if let Some(&hwm) = self.partition_hwm.get(&(source.source_id.clone(), part)) {
                has_any_hwm = true;
                let lag = hwm.saturating_sub(next_off_i64).max(0);
                total_lag = total_lag.saturating_add(lag);
                status.insert("high_watermark".into(), JsonValue::Int(hwm));
                status.insert("lag".into(), JsonValue::Int(lag));
            }
            status.insert("partition".into(), JsonValue::Int(part as i64));
            status.insert("skipped_count".into(), JsonValue::Int(count as i64));
            status.insert("stalled".into(), JsonValue::Bool(stalled.is_some()));
            status.insert("deferred".into(), JsonValue::Bool(deferred));
            if stalled.is_some() {
                failure = stalled.clone();
            }
            let error = stalled.or_else(|| cp.and_then(|c| c.last_decode_error.clone()));
            status.insert("last_error".into(), error.map_or(JsonValue::Null, JsonValue::String));
            statuses.push(JsonValue::Object(status));
        }
        obj.insert("partition_status".into(), JsonValue::Array(statuses));
        obj.insert("skipped_count".into(), JsonValue::Int(skipped as i64));
        obj.insert("stalled".into(), JsonValue::Bool(failure.is_some()));
        obj.insert("deferred_partitions".into(), JsonValue::Int(deferred_count as i64));
        if has_any_hwm {
            obj.insert("lag".into(), JsonValue::Int(total_lag));
        }
        let error = failure
            .or_else(|| latest_skip.cloned())
            .map_or(JsonValue::Null, JsonValue::String);
        obj.insert("last_error".into(), error);
        json
    }

    pub fn checkpoints(&self) -> &OffsetCheckpointStore {
        &self.checkpoints
    }

    pub fn checkpoints_mut(&mut self) -> &mut OffsetCheckpointStore {
        &mut self.checkpoints
    }

    pub fn contains_secrets(&self) -> bool {
        self.sources.values().any(|s| s.contains_secrets())
    }

    /// Public redacted JSON snapshot (ZERO secrets exposed).
    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(false)
    }

    fn to_json_inner_with_checkpoints(
        &self,
        include_secrets_for_encrypted_disk: bool,
        checkpoints: &OffsetCheckpointStore,
    ) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("kind".into(), JsonValue::String("stream_catalog_v1".into()));
        root.insert(
            "sources".into(),
            JsonValue::Array(
                self.sources
                    .values()
                    .map(|s| s.to_json_inner(include_secrets_for_encrypted_disk))
                    .collect(),
            ),
        );
        root.insert("checkpoints".into(), checkpoints.to_json());
        root.insert(
            "next_registration_gen".into(),
            JsonValue::Int(self.next_registration_gen as i64),
        );
        if !self.registrations.is_empty() {
            let mut regs = BTreeMap::new();
            for (sid, &reg_gen) in &self.registrations {
                regs.insert(sid.clone(), JsonValue::Int(reg_gen as i64));
            }
            root.insert("source_registrations".into(), JsonValue::Object(regs));
        }
        JsonValue::Object(root)
    }

    fn to_json_inner(&self, include_secrets_for_encrypted_disk: bool) -> JsonValue {
        self.to_json_inner_with_checkpoints(include_secrets_for_encrypted_disk, &self.checkpoints)
    }

    /// Persist sources + checkpoints atomically with `0600` perms, `TSOF01` magic, CRC32C,
    /// and KMS `KeyRing` AEAD encryption. Refuses to write plaintext secrets when `keyring` is `None`.
    pub fn save_to_path(&self, path: &Path, keyring: Option<&KeyRing>) -> Result<()> {
        self.save_to_path_with_checkpoints(path, keyring, &self.checkpoints, || Ok(()))
    }

    fn build_generations_sidecar(
        &self,
        checkpoints: &OffsetCheckpointStore,
    ) -> StreamGenerationsSidecar {
        let mut registrations = BTreeMap::new();
        for (sid, &reg_gen) in &self.registrations {
            if let Some(def) = self.sources.get(sid) {
                registrations.insert(
                    sid.clone(),
                    SidecarRegEntry {
                        registration_gen: reg_gen,
                        created_ns: def.created_ns,
                        target_key: def.kind.target_key(),
                    },
                );
            }
        }
        let mut stream_epochs = BTreeMap::new();
        for ((sid, part), &epoch) in &self.stream_epoch_hwm {
            if epoch > 0 {
                let target_key = self
                    .sources
                    .get(sid)
                    .map(|d| d.kind.target_key())
                    .unwrap_or_default();
                stream_epochs.insert(
                    (sid.clone(), *part),
                    SidecarEpochEntry {
                        stream_epoch: epoch,
                        stream_created: None,
                        stream_first_seq: None,
                        next_offset: None,
                        updated_ns: None,
                        target_key,
                    },
                );
            }
        }
        for ((sid, part), cp) in checkpoints.all() {
            let target_key = self
                .sources
                .get(sid)
                .map(|d| d.kind.target_key())
                .unwrap_or_default();
            let entry = stream_epochs
                .entry((sid.clone(), *part))
                .or_insert_with(|| SidecarEpochEntry {
                    stream_epoch: 0,
                    stream_created: None,
                    stream_first_seq: None,
                    next_offset: None,
                    updated_ns: None,
                    target_key: target_key.clone(),
                });
            entry.stream_epoch = entry.stream_epoch.max(cp.stream_epoch);
            if cp.stream_created.is_some() {
                entry.stream_created = cp.stream_created.clone();
            }
            if cp.stream_first_seq.is_some() {
                entry.stream_first_seq = cp.stream_first_seq;
            }
            entry.next_offset = Some(cp.next_offset);
            entry.updated_ns = Some(cp.updated_ns);
            entry.target_key = target_key;
        }
        StreamGenerationsSidecar {
            next_registration_gen: self.next_registration_gen,
            registrations,
            stream_epochs,
        }
    }

    /// Write and sync the file that [`Self::save_to_path_with_checkpoints`] would publish, and then
    /// discard it. Shows that the state can be saved before a broker is told to retire messages.
    pub(crate) fn check_save_to_path(
        &self,
        path: &Path,
        keyring: Option<&KeyRing>,
        checkpoints: &OffsetCheckpointStore,
    ) -> Result<()> {
        let mut staged = false;
        let discarded = self.save_to_path_with_checkpoints(path, keyring, checkpoints, || {
            staged = true;
            Err(DbError::QueryCancelled("checkpoint file staged only".into()))
        });
        if staged { Ok(()) } else { discarded }
    }

    pub(crate) fn save_to_path_with_checkpoints(
        &self,
        path: &Path,
        keyring: Option<&KeyRing>,
        checkpoints: &OffsetCheckpointStore,
        before_publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let has_secrets = self.contains_secrets();
        if has_secrets && keyring.is_none() {
            return Err(DbError::PermissionDenied(
                "refusing to persist plaintext credentials without a KMS KeyRing".into(),
            ));
        }
        // Encode the companion generation/epoch high-water mark sidecar before publishing so
        // encoding errors fail closed prior to broker +ACKs, then persist it strictly AFTER the
        // catalog rename succeeds so a failed +ACK or mid-publish crash never leaves a newer
        // sidecar ahead of the catalog.
        let sidecar_bytes = self.build_generations_sidecar(checkpoints).encode(keyring)?;
        let mut raw = self
            .to_json_inner_with_checkpoints(keyring.is_some(), checkpoints)
            .to_canonical_string()
            .into_bytes();
        let res = crate::streaming::save_sealed_envelope_staged(
            path,
            OFFSET_STORE_MAGIC,
            OFFSET_STORE_AAD,
            &raw,
            keyring,
            has_secrets,
            before_publish,
        );
        if has_secrets {
            zeroize_bytes(&mut raw);
        }
        res?;
        let sidecar_path = generations_sidecar_path(path);
        if let Err(err) = crate::streaming::write_atomic_0600(&sidecar_path, &sidecar_bytes) {
            eprintln!(
                "[trajectdb][streaming] warning: failed to update stream generations sidecar '{}': {err}",
                sidecar_path.display()
            );
        }
        Ok(())
    }

    /// Load and verify a catalog persisted by [`Self::save_to_path`].
    pub fn load_from_path(path: &Path, keyring: Option<&KeyRing>) -> Result<Self> {
        let mut raw = load_sealed_envelope(
            path,
            OFFSET_STORE_MAGIC,
            OFFSET_STORE_AAD,
            keyring,
            MAX_STREAMING_STATE_FILE_BYTES,
        )?;
        let parsed = (|| -> Result<Self> {
            let s = std::str::from_utf8(&raw).map_err(|e| {
                DbError::Corruption(format!("invalid UTF-8 in stream source catalog: {e}"))
            })?;
            let val = json::parse(s)?;
            let mut sources = BTreeMap::new();
            if let Some(arr) = val.get("sources").and_then(|x| x.as_array()) {
                for item in arr {
                    let def = StreamSourceDef::from_json(item)?;
                    sources.insert(def.source_id.clone(), Arc::new(def));
                }
            }
            let mut checkpoints = match val.get("checkpoints") {
                Some(cp) => OffsetCheckpointStore::from_json(cp)?,
                None => OffsetCheckpointStore::new(),
            };
            let mut registrations = BTreeMap::new();
            let mut max_gen = 0u64;
            if let Some(obj) = val
                .get("source_registrations")
                .and_then(|x| x.as_object())
            {
                for (sid, v) in obj {
                    if let Some(reg_gen) = v.as_u64()
                        && reg_gen > 0
                    {
                        max_gen = max_gen.max(reg_gen);
                        registrations.insert(sid.clone(), reg_gen);
                    }
                }
            }
            let file_has_next_gen = val.get("next_registration_gen").is_some();
            let mut next_registration_gen = val
                .get("next_registration_gen")
                .and_then(|x| x.as_u64())
                .unwrap_or(1)
                .max(max_gen.saturating_add(1))
                .max(1);
            let mut stream_epoch_hwm = BTreeMap::new();
            for ((sid, part), cp) in checkpoints.all() {
                if cp.stream_epoch > 0 {
                    stream_epoch_hwm.insert((sid.clone(), *part), cp.stream_epoch);
                }
            }

            let sidecar_path = generations_sidecar_path(path);
            let loaded_sidecar = if sidecar_path.exists() {
                match StreamGenerationsSidecar::load_from_path(&sidecar_path, keyring) {
                    Ok(sc) => Some(sc),
                    Err(err) => {
                        // Treat an unreadable, plaintext-under-TDE, or retired-key sidecar as
                        // absent with a warning so rollback/key-rotation transitions never block
                        // database open.
                        eprintln!(
                            "[trajectdb][streaming] warning: ignoring unreadable stream generations sidecar '{}': {err}",
                            sidecar_path.display()
                        );
                        None
                    }
                }
            } else {
                None
            };
            if let Some(sc) = loaded_sidecar {
                next_registration_gen = next_registration_gen.max(sc.next_registration_gen);
                for (sid, def) in &sources {
                    if !registrations.contains_key(sid)
                        && let Some(entry) = sc.registrations.get(sid)
                    {
                        if entry.created_ns == def.created_ns
                            && entry.target_key == def.kind.target_key()
                        {
                            registrations.insert(sid.clone(), entry.registration_gen);
                            next_registration_gen =
                                next_registration_gen.max(entry.registration_gen.saturating_add(1));
                        } else {
                            // Source was re-registered or retargeted while rolled back on v1.12.0;
                            // assign a fresh monotonic generation so IDs never collide with prior runs.
                            let fresh = next_registration_gen.max(1);
                            next_registration_gen = fresh.saturating_add(1);
                            registrations.insert(sid.clone(), fresh);
                        }
                    }
                }
                for ((sid, part), ep) in &sc.stream_epochs {
                    if ep.stream_epoch > 0 {
                        stream_epoch_hwm
                            .entry((sid.clone(), *part))
                            .and_modify(|e| *e = (*e).max(ep.stream_epoch))
                            .or_insert(ep.stream_epoch);
                    }
                    if let Some(cp) = checkpoints.checkpoints.get_mut(&(sid.clone(), *part)) {
                        let target_matches = sources
                            .get(sid)
                            .is_some_and(|d| d.kind.target_key() == ep.target_key);
                        // Always restore `stream_epoch` when the source still targets the same
                        // stream so a v1.12.0 rollback round trip (which drops `stream_epoch` and
                        // may advance `next_offset`/`updated_ns`) never reverts a recreated stream
                        // back to epoch 0 and reuses the deleted stream's deterministic IDs.
                        //
                        // Only backfill stream identity metadata (`stream_created`,
                        // `stream_first_seq`) when the sidecar entry matches this exact catalog
                        // checkpoint (same target, next_offset, updated_ns, and compatible epoch);
                        // otherwise leave `stream_created` unset so the first poll re-verifies
                        // identity against STREAM.INFO.
                        let checkpoint_matches = ep.next_offset == Some(cp.next_offset)
                            && cp.updated_ns > 0
                            && ep.updated_ns == Some(cp.updated_ns)
                            && (cp.stream_epoch == 0 || cp.stream_epoch == ep.stream_epoch);
                        if target_matches {
                            cp.stream_epoch = cp.stream_epoch.max(ep.stream_epoch);
                            if checkpoint_matches {
                                if cp.stream_created.is_none() {
                                    cp.stream_created = ep.stream_created.clone();
                                }
                                if cp.stream_first_seq.is_none() {
                                    cp.stream_first_seq = ep.stream_first_seq;
                                }
                            }
                        }
                    }
                }
            } else if !file_has_next_gen && (!sources.is_empty() || !checkpoints.all().is_empty()) {
                // No usable sidecar and no `next_registration_gen` (e.g., rolled back to v1.12.0
                // from a build without the sidecar, or sidecar unreadable after TDE/key rotation):
                // seed a monotonic floor from wall-clock millis so future registrations never
                // reuse small sequential generation numbers.
                let millis_floor = ((now_unix_nanos() / 1_000_000) << 16)
                    .min((i64::MAX / 2) as u64)
                    .max(1);
                next_registration_gen = next_registration_gen.max(millis_floor);
            }

            Ok(Self {
                sources,
                registrations,
                next_registration_gen,
                stream_epoch_hwm,
                checkpoints,
                poll_errors: BTreeMap::new(),
                partition_hwm: BTreeMap::new(),
                partition_base_offset: BTreeMap::new(),
                discovered_partitions: BTreeMap::new(),
                partition_cursor: BTreeMap::new(),
                partition_deferred: BTreeMap::new(),
            })
        })();
        zeroize_bytes(&mut raw);
        parsed
    }

    /// Merge updated partition checkpoints for a single `source_id` from an off-lock worker poll.
    pub fn merge_source_checkpoints(&mut self, source_id: &str, other: &OffsetCheckpointStore) {
        for ((sid, part), cp) in other.all() {
            if sid == source_id {
                self.merge_single_checkpoint(sid, *part, cp);
            }
        }
    }

    /// Merge ONLY the single `(source_id, partition)` checkpoint updated by a per-partition worker,
    /// preserving all sibling partitions' offsets, skipped counts, and decode errors and never
    /// regressing `next_offset` within the same stream epoch.
    pub fn merge_partition_checkpoint(
        &mut self,
        source_id: &str,
        partition: i32,
        other: &OffsetCheckpointStore,
    ) {
        if let Some(cp) = other.get(source_id, partition) {
            self.merge_single_checkpoint(source_id, partition, cp);
        }
    }

    fn merge_single_checkpoint(&mut self, source_id: &str, partition: i32, cp: &PartitionCheckpoint) {
        if cp.stream_epoch > 0 {
            self.stream_epoch_hwm
                .entry((source_id.to_string(), partition))
                .and_modify(|e| *e = (*e).max(cp.stream_epoch))
                .or_insert(cp.stream_epoch);
        }
        let key = (source_id.to_string(), partition);
        if let Some(existing) = self.checkpoints.checkpoints.get(&key)
            && (existing.stream_epoch > cp.stream_epoch
                || (existing.stream_epoch == cp.stream_epoch && existing.next_offset > cp.next_offset))
        {
            return;
        }
        self.checkpoints.checkpoints.insert(key, cp.clone());
    }

    /// Poll a Kafka source partition, decode all records into tenant-bound [`Span`]s, invoke
    /// `ingest_fn` strictly BEFORE committing offsets to the broker or persisting durable
    /// checkpoints, and commit staged checkpoint updates to `self.checkpoints` ONLY AFTER
    /// `ingest_fn`, broker `OffsetCommit`, and disk save (`TSOF01`) all succeed.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_kafka_with_ingest<F>(
        &mut self,
        source_id: &str,
        partition: i32,
        max_bytes: i32,
        tls_cfg: Option<&TlsClientConfig>,
        commit_immediately: bool,
        persist_path: Option<&Path>,
        keyring: Option<&KeyRing>,
        ingest_fn: F,
    ) -> Result<KafkaPollBatch>
    where
        F: FnOnce(&[Span]) -> Result<()>,
    {
        if commit_immediately && persist_path.is_some() && self.contains_secrets() && keyring.is_none()
        {
            return Err(DbError::PermissionDenied(
                "refusing to persist plaintext credentials without a KMS KeyRing".into(),
            ));
        }
        self.poll_kafka_staged(
            KafkaPollParams {
                source_id,
                partition,
                max_bytes,
                max_wait_ms: 500,
                tls_cfg,
                commit_immediately,
                pool: None,
                round_id: 0,
            },
            ingest_fn,
            |catalog, staged, acknowledge| match persist_path {
                Some(path) => catalog.save_to_path_with_checkpoints(path, keyring, staged, acknowledge),
                None => acknowledge(),
            },
        )
    }

    /// Poll one Kafka partition. Once started, the poll is limited per broker call only: it goes on
    /// for as long as the broker keeps sending, and a batch that was fetched and decoded is always
    /// handed to `ingest_fn`.
    pub(crate) fn poll_kafka_staged<F, P>(
        &mut self,
        params: KafkaPollParams<'_>,
        ingest_fn: F,
        persist: P,
    ) -> Result<KafkaPollBatch>
    where
        F: FnOnce(&[Span]) -> Result<()>,
        P: FnOnce(&Self, &OffsetCheckpointStore, &mut dyn FnMut() -> Result<()>) -> Result<()>,
    {
        let KafkaPollParams {
            source_id,
            partition,
            max_bytes,
            max_wait_ms,
            tls_cfg,
            commit_immediately,
            pool,
            round_id,
        } = params;
        let def = self
            .sources
            .get(source_id)
            .ok_or_else(|| DbError::NotFound(format!("stream source '{source_id}' not found")))?
            .clone();
        if !def.enabled {
            return Err(DbError::InvalidArgument(format!(
                "stream source '{source_id}' is disabled"
            )));
        }
        let StreamSourceKind::Kafka {
            brokers,
            topic,
            consumer_group,
            sasl_plain,
            use_tls,
            tls_server_name,
            timeout_ms,
            allow_private_endpoints_for_test,
            ..
        } = &def.kind
        else {
            return Err(DbError::InvalidArgument(format!(
                "stream source '{source_id}' is not a Kafka source"
            )));
        };

        let first_broker = brokers
            .first()
            .ok_or_else(|| DbError::InvalidArgument("Kafka source has no brokers".into()))?;
        let base_cfg = KafkaClientConfig {
            broker: first_broker.clone(),
            client_id: format!("trajectdb-{source_id}"),
            use_tls: *use_tls,
            tls_server_name: tls_server_name.clone(),
            sasl_plain: sasl_plain.clone(),
            timeout_ms: *timeout_ms,
            allow_private_endpoints_for_test: *allow_private_endpoints_for_test,
        };

        let limits = KafkaCallLimits::from_timeout_ms(*timeout_ms);
        // Mark the broker of a failed call when it is down, and pause this source once none of its
        // configured brokers is left.
        let note_failure = |failure: KafkaCallFailure| -> DbError {
            if let Some(p) = pool
                && failure.down_broker.is_some()
            {
                p.note_call_failure(&failure, round_id);
                p.invalidate_topic(brokers, topic, &base_cfg);
                p.invalidate_coordinator(brokers, consumer_group, &base_cfg);
                if p.all_brokers_backed_off(brokers).is_some() {
                    let _ = p.note_source_unreachable_for_round(
                        &base_cfg.client_id,
                        round_id,
                        failure.err.to_string(),
                    );
                }
            }
            failure.err
        };
        // Returns `(leader_cfg, client, using_fallback)`. The bool is `true` when Metadata named
        // another broker as the leader, but that one is paused or cannot be reached, so a
        // configured bootstrap broker is used instead (e.g. Docker / port-forward).
        let connect_leader =
            |force_refresh: bool| -> Result<(KafkaClientConfig, KafkaWireClient, bool)> {
                if let Some(p) = pool
                    && !force_refresh
                    && let Some(err) = p.check_source_backoff(&base_cfg.client_id)
                {
                    return Err(DbError::Http(format!(
                        "Kafka source '{source_id}' backed off after broker failure: {err}"
                    )));
                }
                let route = match pool {
                    Some(p) => p.resolve_topic_route(
                        brokers,
                        &base_cfg,
                        topic,
                        tls_cfg,
                        force_refresh,
                        round_id,
                    )?,
                    None => fetch_topic_route_uncached(
                        brokers, &base_cfg, topic, tls_cfg, None, round_id,
                    )?,
                };
                // Try the Metadata-advertised partition leader first, then fall back to configured
                // bootstrap brokers that are not backed off (so port-forward / Docker deployments
                // where the advertised listener is unreachable keep working like v1.13.2 while a
                // non-leader on a real cluster answers NOT_LEADER_OR_FOLLOWER immediately).
                let advertised_leader = route.leaders.get(&partition).cloned();
                let advertised_leader_norm = advertised_leader.as_deref().map(normalize_broker_key);
                let mut candidates: Vec<(String, bool)> = Vec::with_capacity(brokers.len() + 1);
                let mut seen_norm: HashSet<String> = HashSet::with_capacity(brokers.len() + 1);
                if let Some(ref leader_addr) = advertised_leader {
                    seen_norm.insert(normalize_broker_key(leader_addr));
                    candidates.push((leader_addr.clone(), false));
                }
                for b in brokers {
                    let norm = normalize_broker_key(b);
                    if seen_norm.insert(norm.clone()) {
                        let is_fallback = advertised_leader_norm
                            .as_ref()
                            .is_some_and(|ln| *ln != norm);
                        candidates.push((b.clone(), is_fallback));
                    }
                }
                let mut last_err: Option<DbError> = None;
                let mut saw_source_only_err = false;
                let active_cands: Vec<(String, bool)> = candidates
                    .into_iter()
                    .filter(|(addr, _)| {
                        if let Some(p) = pool
                            && let Some(err) = p.check_broker_backoff(addr)
                        {
                            last_err.get_or_insert_with(|| {
                                DbError::Http(format!("Kafka broker '{addr}' backed off: {err}"))
                            });
                            false
                        } else {
                            true
                        }
                    })
                    .collect();
                // The advertised leader comes first, so a fallback broker is only reached when the
                // leader is paused or the connection to it has just failed.
                for (addr, is_fallback) in active_cands {
                    let mut cfg = base_cfg.clone();
                    cfg.broker = addr;
                    let connected = match pool {
                        Some(p) if !force_refresh => p.checkout(&cfg, tls_cfg, limits),
                        _ => KafkaWireClient::connect_for_source(&cfg, tls_cfg, limits, pool),
                    };
                    match connected {
                        Ok(c) => {
                            // Do NOT clear broker backoff on TCP connect alone — a tarpit broker
                            // that accepts TCP and never replies must keep growing its backoff
                            // until it actually answers a Kafka RPC!
                            return Ok((cfg, c, is_fallback));
                        }
                        Err(failure) => {
                            saw_source_only_err |= failure.down_broker.is_none();
                            if let Some(p) = pool {
                                p.note_call_failure(&failure, round_id);
                            }
                            last_err = Some(failure.err);
                        }
                    }
                }
                let err = last_err.unwrap_or_else(|| {
                    DbError::Http(format!(
                        "failed to connect to any Kafka broker for '{source_id}'"
                    ))
                });
                if let Some(p) = pool
                    && (p.all_brokers_backed_off(brokers).is_some() || saw_source_only_err)
                {
                    let _ = p.note_source_unreachable_for_round(
                        &base_cfg.client_id,
                        round_id,
                        err.to_string(),
                    );
                }
                Err(err)
            };

        // A broker that answers that it is not the leader gets the metadata refreshed. If a
        // refresh still ends at a fallback broker, the leader is not available and it stops there.
        let may_refresh = |attempt: u32, using_fallback: bool| attempt < if using_fallback { 1 } else { 2 };

        let (mut leader_cfg, mut client, mut using_fallback) = connect_leader(false)?;
        let mut coordinator = KafkaCoordinatorSession::new(&leader_cfg)?;

        let fetch_offset = match self.checkpoints.next_offset(source_id, partition) {
            Some(off) => off as i64,
            None => {
                // Propagate `OffsetFetch` errors fail-closed (never silently reset to EARLIEST on
                // broker/network errors); only fall back to EARLIEST when the group has no
                // committed offset (`-1` / absent).
                let coord_ctx = CoordinatorConnectCtx {
                    brokers,
                    base_cfg: &base_cfg,
                    tls_cfg,
                    pool,
                    round_id,
                    limits,
                };
                let fetched = match coordinator.offset_fetch_with_retry(
                    &mut client,
                    &leader_cfg.broker,
                    &coord_ctx,
                    consumer_group,
                    topic,
                    &[partition],
                ) {
                    Ok(f) => f,
                    Err(failure) => {
                        coordinator.return_to_pool(pool, &base_cfg);
                        if let Some(p) = pool {
                            p.checkin(&leader_cfg, client);
                        }
                        return Err(note_failure(failure));
                    }
                };
                match fetched.get(&partition).copied() {
                    Some(off) if off >= 0 => off,
                    _ => {
                        let mut attempt = 0;
                        loop {
                            match client.list_offsets_with_code(topic, partition, KAFKA_OFFSET_EARLIEST)
                            {
                                Ok(off) => {
                                    if let Some(p) = pool {
                                        p.clear_broker_backoff(&leader_cfg.broker);
                                        p.clear_source_backoff(&base_cfg.client_id);
                                    }
                                    break off;
                                }
                                Err((Some(code), _))
                                    if is_retryable_leader_error(code)
                                        && may_refresh(attempt, using_fallback) =>
                                {
                                    if let Some(p) = pool {
                                        p.clear_broker_backoff(&leader_cfg.broker);
                                        p.invalidate_topic(brokers, topic, &base_cfg);
                                        p.checkin(&leader_cfg, client);
                                    }
                                }
                                // The broker may close an idle pooled connection at any time:
                                // connect again once.
                                Err((None, DbError::Io(_))) if attempt == 0 => {}
                                Err((code, err)) => {
                                    let failure = client.call_failure(&leader_cfg.broker, err);
                                    coordinator.return_to_pool(pool, &base_cfg);
                                    if code.is_some()
                                        && let Some(p) = pool
                                    {
                                        p.clear_broker_backoff(&leader_cfg.broker);
                                        p.checkin(&leader_cfg, client);
                                    }
                                    return Err(note_failure(failure));
                                }
                            }
                            attempt += 1;
                            coordinator.return_to_pool(pool, &base_cfg);
                            (leader_cfg, client, using_fallback) = connect_leader(true)?;
                            coordinator = KafkaCoordinatorSession::new(&leader_cfg)?;
                        }
                    }
                }
            }
        };

        let mut req = KafkaFetchRequest::new(topic.clone(), partition, fetch_offset);
        req.max_bytes = max_bytes.max(1024);
        req.max_wait_ms = limits.fetch_wait_ms(max_wait_ms);

        let mut attempt = 0;
        let resp = loop {
            match client.fetch_with_code(&req) {
                Ok(r) => {
                    if let Some(p) = pool {
                        p.clear_broker_backoff(&leader_cfg.broker);
                        p.clear_source_backoff(&base_cfg.client_id);
                    }
                    break r;
                }
                Err((Some(code), _))
                    if is_retryable_leader_error(code) && may_refresh(attempt, using_fallback) =>
                {
                    if let Some(p) = pool {
                        p.clear_broker_backoff(&leader_cfg.broker);
                        p.invalidate_topic(brokers, topic, &base_cfg);
                        p.checkin(&leader_cfg, client);
                    }
                }
                // The broker may close an idle pooled connection at any time: connect again once.
                Err((None, DbError::Io(_))) if attempt == 0 => {}
                Err((code, err)) => {
                    let failure = client.call_failure(&leader_cfg.broker, err);
                    coordinator.return_to_pool(pool, &base_cfg);
                    if code.is_some()
                        && let Some(p) = pool
                    {
                        p.clear_broker_backoff(&leader_cfg.broker);
                        p.checkin(&leader_cfg, client);
                    }
                    return Err(note_failure(failure));
                }
            }
            attempt += 1;
            coordinator.return_to_pool(pool, &base_cfg);
            (leader_cfg, client, using_fallback) = connect_leader(true)?;
            coordinator = KafkaCoordinatorSession::new(&leader_cfg)?;
        };

        let mut spans = Vec::new();
        let mut duplicates_skipped = resp.records_below_fetch_offset;
        let mut highest_offset: Option<u64> = resp
            .highest_consumed_offset
            .filter(|&o| o >= 0)
            .map(|o| o as u64)
            .filter(|&o| self.checkpoints.should_process(source_id, partition, o));
        let mut highest_ts_ns: u64 = 0;

        let target_key = def.kind.target_key();
        let id_scope = self
            .registration_gen(source_id)
            .map(|registration_gen| StreamIdScope {
                registration_gen,
                stream_epoch: 0,
                target: &target_key,
            });

        let mut failures = DecodeFailures::default();
        for rec in &resp.records {
            if rec.offset < 0 {
                continue;
            }
            let off = rec.offset as u64;
            if !self.checkpoints.should_process(source_id, partition, off) {
                duplicates_skipped += 1;
                continue;
            }
            highest_offset = Some(highest_offset.map_or(off, |cur| cur.max(off)));
            if let Some(ref val) = rec.value {
                let decoded = match decode_stream_payload_to_spans_with_id_flags(
                    val,
                    def.payload_format,
                    &def.tenant_id,
                    def.org_id.as_deref(),
                ) {
                    Ok(spans) => spans,
                    Err(error) => {
                        failures.record(off, def.payload_format, error)?;
                        continue;
                    }
                };
                for (sub_idx, (mut sp, had_explicit_trace, had_explicit_span)) in
                    decoded.into_iter().enumerate()
                {
                    if !had_explicit_span || sp.span_id.is_zero() {
                        sp.span_id = derive_deterministic_stream_span_id(
                            b"tdb-kafka-span-v1",
                            source_id,
                            partition,
                            off,
                            sub_idx,
                            id_scope,
                        );
                    }
                    if !had_explicit_trace || sp.trace_id == crate::model::ids::TraceId::ZERO {
                        sp.trace_id = derive_deterministic_stream_trace_id(
                            b"tdb-kafka-trace-v1",
                            source_id,
                            partition,
                            off,
                            sub_idx,
                            id_scope,
                        );
                    }
                    if sp.start_ns > highest_ts_ns {
                        highest_ts_ns = sp.start_ns;
                    }
                    spans.push(sp);
                }
            }
        }

        // Run caller ingestion strictly BEFORE broker OffsetCommit, disk save, or checkpoint mutation.
        let ingest_res = ingest_fn(&spans);
        if let Err(e) = ingest_res {
            coordinator.return_to_pool(pool, &base_cfg);
            if let Some(p) = pool {
                p.checkin(&leader_cfg, client);
            }
            return Err(e);
        }

        if commit_immediately && let Some(max_off) = highest_offset {
            let mut staged_checkpoints = self.checkpoints.clone();
            let next_off = staged_checkpoints.commit_offset(
                source_id,
                partition,
                max_off,
                spans.len() as u64,
                highest_ts_ns,
            );
            failures.apply(&mut staged_checkpoints, source_id, partition);
            // OffsetCommit has its own time limit (at least 5s), so a slow save never prevents
            // advancing the broker offset.
            let commit_budget = Duration::from_millis((*timeout_ms).clamp(5_000, 10_000));
            let mut commit_failure: Option<KafkaCallFailure> = None;
            let persist_res = persist(self, &staged_checkpoints, &mut || {
                // `persist` calls this when it is the turn of this partition. The limit starts
                // here, so that waiting for the other partitions does not use it up.
                let coord_ctx = CoordinatorConnectCtx {
                    brokers,
                    base_cfg: &base_cfg,
                    tls_cfg,
                    pool,
                    round_id,
                    limits: KafkaCallLimits {
                        deadline: Some(Instant::now() + commit_budget),
                        ..limits
                    },
                };
                coordinator
                    .offset_commit_with_retry(
                        &mut client,
                        &leader_cfg.broker,
                        &coord_ctx,
                        OffsetCommitEntry {
                            group_id: consumer_group,
                            topic,
                            partition,
                            committed_offset: next_off as i64,
                            metadata: Some("trajectdb"),
                        },
                    )
                    .map_err(|failure| {
                        // Mark ONLY the broker that is down (never leader b1 when coordinator b3
                        // failed), before the next partition gets the lock and asks it as well.
                        if let Some(p) = pool {
                            p.note_call_failure(&failure, round_id);
                        }
                        let err = failure.err.clone_class();
                        commit_failure = Some(failure);
                        err
                    })
            });
            if let Err(e) = persist_res {
                coordinator.return_to_pool(pool, &base_cfg);
                if let Some(p) = pool {
                    p.checkin(&leader_cfg, client);
                }
                if let Some(failure) = commit_failure {
                    return Err(note_failure(failure));
                }
                // Local checkpoint persistence error (e.g. disk error): NEVER mark any Kafka
                // broker unreachable.
                return Err(e);
            }
            self.checkpoints = staged_checkpoints;
            if let Some(p) = pool {
                // This source can commit, so a pause that another partition started meanwhile ends.
                p.clear_source_backoff(&base_cfg.client_id);
            }
        }

        coordinator.return_to_pool(pool, &base_cfg);
        if let Some(p) = pool {
            p.checkin(&leader_cfg, client);
        }

        Ok(KafkaPollBatch {
            source_id: source_id.to_string(),
            topic: topic.clone(),
            partition,
            spans,
            raw_records_fetched: resp.records.len(),
            duplicates_skipped,
            highest_offset,
            high_watermark: resp.high_watermark,
            resolved_fetch_offset: fetch_offset,
        })
    }

    /// Pull a batch from a NATS JetStream pull consumer, decode the ENTIRE batch before sending
    /// any `+ACK`, invoke `ingest_fn` strictly BEFORE broker `+ACK` or checkpoint persistence,
    /// track exact seen JetStream sequences so out-of-order lower sequences are processed rather
    /// than silently dropped, and commit staged checkpoints to `self.checkpoints` ONLY AFTER
    /// broker `+ACK`/`PING` and disk save (`TSOF01`) all succeed.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_nats_with_ingest<F>(
        &mut self,
        source_id: &str,
        batch: usize,
        expires_ns: u64,
        tls_cfg: Option<&TlsClientConfig>,
        persist_path: Option<&Path>,
        keyring: Option<&KeyRing>,
        ingest_fn: F,
    ) -> Result<NatsPollBatch>
    where
        F: FnOnce(&[Span]) -> Result<()>,
    {
        if persist_path.is_some() && self.contains_secrets() && keyring.is_none() {
            return Err(DbError::PermissionDenied(
                "refusing to persist plaintext credentials without a KMS KeyRing".into(),
            ));
        }
        self.poll_nats_staged(
            source_id, batch, expires_ns, tls_cfg, ingest_fn,
            |catalog, staged, acknowledge| match persist_path {
                Some(path) => catalog.save_to_path_with_checkpoints(path, keyring, staged, acknowledge),
                None => acknowledge(),
            },
        )
    }

    pub(crate) fn poll_nats_staged<F, P>(
        &mut self,
        source_id: &str,
        batch: usize,
        expires_ns: u64,
        tls_cfg: Option<&TlsClientConfig>,
        ingest_fn: F,
        persist: P,
    ) -> Result<NatsPollBatch>
    where
        F: FnOnce(&[Span]) -> Result<()>,
        P: FnOnce(&Self, &OffsetCheckpointStore, &mut dyn FnMut() -> Result<()>) -> Result<()>,
    {
        let def = self
            .sources
            .get(source_id)
            .ok_or_else(|| DbError::NotFound(format!("stream source '{source_id}' not found")))?
            .clone();
        if !def.enabled {
            return Err(DbError::InvalidArgument(format!(
                "stream source '{source_id}' is disabled"
            )));
        }
        let StreamSourceKind::NatsJetStream {
            addr,
            stream,
            consumer,
            auth_token,
            username,
            password,
            use_tls,
            tls_server_name,
            timeout_ms,
            allow_private_endpoints_for_test,
            ..
        } = &def.kind
        else {
            return Err(DbError::InvalidArgument(format!(
                "stream source '{source_id}' is not a NATS JetStream source"
            )));
        };

        let cfg = NatsClientConfig {
            addr: addr.clone(),
            client_name: format!("trajectdb-{source_id}"),
            auth_token: auth_token.clone(),
            username: username.clone(),
            password: password.clone(),
            use_tls: *use_tls,
            tls_server_name: tls_server_name.clone(),
            timeout_ms: *timeout_ms,
            allow_private_endpoints_for_test: *allow_private_endpoints_for_test,
        };
        let mut client = NatsJetStreamClient::connect(&cfg, tls_cfg)?;
        let msgs = client.jetstream_pull_batch(stream, consumer, batch, expires_ns, false)?;

        // Clone checkpoints upfront so stream delete/recreate detection can stage a clean
        // checkpoint reset + stream_epoch bump without mutating `self.checkpoints` before
        // Phase 2 ingest and Phase 3 persist/+ACK succeed.
        //
        // Legacy v1.12.0 checkpoints lack `stream_created` (and `last_source_ts_ns`). Treat them
        // as unverified: probe `STREAM.INFO` on first use and compare `created`, `first_seq`,
        // `last_seq`, and `updated_ns` (bounded by a clock-skew guard) before trusting them.
        const LEGACY_CLOCK_SKEW_TOLERANCE_NS: u64 = 5_000_000_000;
        let mut staged_checkpoints = self.checkpoints.clone();
        let mut probed_stream_created: Option<String> = None;
        let mut probed_stream_first_seq: Option<u64> = None;
        let mut recreated = false;
        let mut legacy_meta_pinned = false;
        let mut probe_err: Option<String> = None;
        if let Some(cp) = self.checkpoints.get(source_id, 0) {
            let is_legacy_unverified = cp.stream_created.is_none();
            let now_ns = now_unix_nanos();
            let mut has_suspected_dup = false;
            let mut recreated_by_ts = false;
            for msg in &msgs {
                if let Some(meta) = msg.jetstream_meta()
                    && !cp.should_process_seq(meta.stream_seq)
                {
                    has_suspected_dup = true;
                    if let Some(ts) = msg.jetstream_timestamp_ns() {
                        if cp.last_source_ts_ns > 0 && ts > cp.last_source_ts_ns {
                            recreated_by_ts = true;
                            break;
                        }
                        if is_legacy_unverified
                            && cp.last_source_ts_ns == 0
                            && cp.updated_ns > 0
                            && ts > cp.updated_ns
                            && ts <= now_ns.saturating_add(LEGACY_CLOCK_SKEW_TOLERANCE_NS)
                        {
                            recreated_by_ts = true;
                            break;
                        }
                    }
                }
            }
            recreated = recreated_by_ts;
            if (has_suspected_dup || is_legacy_unverified) && !recreated {
                const STREAM_INFO_PROBE_CAP: Duration = Duration::from_millis(2_000);
                let probe_res =
                    client.jetstream_stream_info_optional(stream, STREAM_INFO_PROBE_CAP);
                let mut probe_failure_reason: Option<String> = None;
                match probe_res {
                    Ok(Some(info)) => {
                        let created_changed = cp.stream_created.as_deref().is_some_and(|prev| {
                            info.created.as_deref().is_some_and(|cur| cur != prev)
                        });
                        // Only treat `STREAM.INFO.created > last_source_ts_ns` as proof of a newly
                        // created stream when no prior `stream_created` was recorded AND at least one
                        // message in this batch carries a timestamp at or after `created_ns` (confirming
                        // `created` and message timestamps share a consistent clock, not clock skew).
                        let created_after_last_msg = cp.stream_created.is_none()
                            && info.created_ns.is_some_and(|c_ns| {
                                cp.last_source_ts_ns > 0
                                    && c_ns > cp.last_source_ts_ns
                                    && msgs.iter().any(|m| {
                                        m.jetstream_timestamp_ns()
                                            .is_some_and(|msg_ts| msg_ts >= c_ns)
                                    })
                            });
                        // Legacy v1.12.0 checkpoint: no `stream_created` and no `last_source_ts_ns`.
                        // Compare `STREAM.INFO.created` against the wall-clock `updated_ns` saved by
                        // v1.12.0, guarding against a broker clock running ahead of local wall clock.
                        let created_after_legacy_updated = is_legacy_unverified
                            && cp.last_source_ts_ns == 0
                            && cp.updated_ns > 0
                            && info.created_ns.is_some_and(|c_ns| {
                                c_ns > cp.updated_ns
                                    && c_ns <= now_ns.saturating_add(LEGACY_CLOCK_SKEW_TOLERANCE_NS)
                                    && (msgs.is_empty()
                                        || msgs.iter().any(|m| {
                                            m.jetstream_timestamp_ns()
                                                .is_some_and(|msg_ts| msg_ts >= c_ns)
                                        }))
                            });
                        let first_seq_regressed = cp
                            .stream_first_seq
                            .is_some_and(|prev| info.first_seq > 0 && info.first_seq < prev);
                        let last_seq_regressed =
                            info.last_seq > 0 && info.last_seq < cp.highest_committed_seq();
                        probed_stream_created = info.created;
                        probed_stream_first_seq = (info.first_seq > 0).then_some(info.first_seq);
                        if created_changed
                            || created_after_last_msg
                            || created_after_legacy_updated
                            || first_seq_regressed
                            || last_seq_regressed
                        {
                            recreated = true;
                        } else if is_legacy_unverified && probed_stream_created.is_some() {
                            legacy_meta_pinned = staged_checkpoints.pin_stream_metadata(
                                source_id,
                                0,
                                probed_stream_created.as_deref(),
                                probed_stream_first_seq,
                            );
                        } else if is_legacy_unverified
                            && has_suspected_dup
                            && probed_stream_created.is_none()
                        {
                            probe_failure_reason = Some(
                                "STREAM.INFO response omitted stream creation timestamp".into(),
                            );
                        }
                    }
                    Ok(None) if has_suspected_dup => {
                        probe_failure_reason = Some(
                            "STREAM.INFO probe timed out, failed, or returned incomplete metadata"
                                .into(),
                        );
                    }
                    Err(e) if has_suspected_dup => {
                        probe_failure_reason = Some(e.to_string());
                    }
                    Ok(None) | Err(_) => {}
                }
                if let Some(reason) = probe_failure_reason {
                    for m in &msgs {
                        if m.reply_to.is_some() {
                            let _ = client.nak(m);
                        }
                    }
                    let _ = client.ping();
                    probe_err = Some(format!(
                        "cannot verify target identity for NATS stream '{stream}' before acknowledging suspected duplicates: {reason}"
                    ));
                }
            }
            if probe_err.is_none() && recreated {
                let min_epoch = self
                    .stream_epoch_hwm
                    .get(&(source_id.to_string(), 0))
                    .copied()
                    .unwrap_or(0);
                staged_checkpoints.reset_for_recreated_stream_with_meta(
                    source_id,
                    0,
                    probed_stream_created.clone(),
                    probed_stream_first_seq,
                    min_epoch,
                );
            }
        }
        if let Some(msg) = probe_err {
            self.set_poll_error(source_id, 0, Some(msg.clone()));
            return Err(DbError::Timeout(msg));
        }

        let stream_epoch = staged_checkpoints
            .get(source_id, 0)
            .map_or(0, |cp| cp.stream_epoch);
        let target_key = def.kind.target_key();
        let id_scope = match (self.registration_gen(source_id), stream_epoch) {
            (Some(registration_gen), epoch) => Some(StreamIdScope {
                registration_gen,
                stream_epoch: epoch,
                target: &target_key,
            }),
            (None, 0) => None,
            (None, epoch) => Some(StreamIdScope {
                registration_gen: 0,
                stream_epoch: epoch,
                target: &target_key,
            }),
        };

        // Stage successful messages and terminal dispositions separately.
        let mut failures = DecodeFailures::default();
        let mut term_replies = Vec::new();
        let mut spans = Vec::new();
        let mut duplicates_skipped = 0usize;
        let mut seen_in_batch: BTreeSet<u64> = BTreeSet::new();
        let mut seqs_to_commit: Vec<(u64, u64, u64, u64)> = Vec::new();
        let mut ack_replies: Vec<String> = Vec::new();
        let mut highest_seq: Option<u64> = None;

        for msg in &msgs {
            let stream_seq = msg.jetstream_meta().map(|m| m.stream_seq);
            let msg_source_ts_ns = msg.jetstream_timestamp_ns().unwrap_or(0);
            let is_duplicate = stream_seq.is_some_and(|seq| {
                !staged_checkpoints.should_process(source_id, 0, seq)
                    || !seen_in_batch.insert(seq)
            });
            if is_duplicate {
                duplicates_skipped += 1;
                if let Some(ref reply) = msg.reply_to {
                    ack_replies.push(reply.clone());
                }
                continue;
            }
            match decode_stream_payload_to_spans_with_id_flags(
                &msg.payload,
                def.payload_format,
                &def.tenant_id,
                def.org_id.as_deref(),
            ) {
                Ok(decoded) => {
                    let mut msg_highest_ts_ns = 0u64;
                    let n_spans = decoded.len() as u64;
                    for (sub_idx, (mut sp, had_explicit_trace, had_explicit_span)) in
                        decoded.into_iter().enumerate()
                    {
                        if let Some(seq) = stream_seq {
                            if !had_explicit_span || sp.span_id.is_zero() {
                                sp.span_id = derive_deterministic_stream_span_id(
                                    b"tdb-nats-span-v1",
                                    source_id,
                                    0,
                                    seq,
                                    sub_idx,
                                    id_scope,
                                );
                            }
                            if !had_explicit_trace
                                || sp.trace_id == crate::model::ids::TraceId::ZERO
                            {
                                sp.trace_id = derive_deterministic_stream_trace_id(
                                    b"tdb-nats-trace-v1",
                                    source_id,
                                    0,
                                    seq,
                                    sub_idx,
                                    id_scope,
                                );
                            }
                        }
                        if sp.start_ns > msg_highest_ts_ns {
                            msg_highest_ts_ns = sp.start_ns;
                        }
                        spans.push(sp);
                    }
                    if let Some(ref reply) = msg.reply_to {
                        ack_replies.push(reply.clone());
                    }
                    if let Some(seq) = stream_seq {
                        seqs_to_commit.push((seq, n_spans, msg_highest_ts_ns, msg_source_ts_ns));
                        highest_seq = Some(highest_seq.map_or(seq, |c| c.max(seq)));
                    }
                }
                Err(error) => {
                    let (Some(seq), Some(reply)) = (stream_seq, &msg.reply_to) else {
                        // Without JetStream metadata we cannot record or retire this message.
                        return Err(error);
                    };
                    failures.record(seq, def.payload_format, error)?;
                    seqs_to_commit.push((seq, 0, 0, msg_source_ts_ns));
                    highest_seq = Some(highest_seq.map_or(seq, |c| c.max(seq)));
                    term_replies.push(reply.clone());
                }
            }
        }

        // Phase 2: Invoke caller ingestion strictly BEFORE sending any +ACK or saving checkpoints.
        if let Err(e) = ingest_fn(&spans) {
            for m in &msgs {
                if m.reply_to.is_some() {
                    let _ = client.nak(m);
                }
            }
            let _ = client.ping();
            return Err(e);
        }

        // Phase 3: Commit staged checkpoint updates, send +ACKs + PING, persist to disk, and
        // install staged checkpoints into self.checkpoints ONLY AFTER all succeed.
        for &(seq, n_spans, msg_ts_ns, msg_source_ts_ns) in &seqs_to_commit {
            staged_checkpoints.commit_sequence_with_metadata(SequenceCommitParams {
                source_id,
                partition: 0,
                seq,
                initial_base: 1,
                records_delta: n_spans,
                last_timestamp_ns: msg_ts_ns,
                source_ts_ns: msg_source_ts_ns,
                stream_created: probed_stream_created.as_deref(),
                stream_first_seq: probed_stream_first_seq,
            });
        }

        failures.apply(&mut staged_checkpoints, source_id, 0);
        let acked_count = ack_replies.len();
        let mut acknowledge = || {
            for reply in &ack_replies {
                client.ack_reply(reply)?;
            }
            for reply in &term_replies {
                client.publish(reply, None, b"+TERM")?;
            }
            if acked_count > 0 || !term_replies.is_empty() {
                client.ping()?;
            }
            Ok(())
        };
        if seqs_to_commit.is_empty() && !recreated && !legacy_meta_pinned {
            acknowledge()?;
        } else {
            persist(self, &staged_checkpoints, &mut acknowledge)?;
            if let Some(cp) = staged_checkpoints.get(source_id, 0)
                && cp.stream_epoch > 0
            {
                self.stream_epoch_hwm
                    .entry((source_id.to_string(), 0))
                    .and_modify(|e| *e = (*e).max(cp.stream_epoch))
                    .or_insert(cp.stream_epoch);
            }
            self.checkpoints = staged_checkpoints;
        }

        self.set_poll_error(source_id, 0, None);
        Ok(NatsPollBatch {
            source_id: source_id.to_string(),
            stream: stream.clone(),
            consumer: consumer.clone(),
            spans,
            messages_pulled: msgs.len(),
            duplicates_skipped,
            acked_count,
            highest_stream_seq: highest_seq,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compress_lz4_frame_for_test(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + raw.len() / 8);
        out.extend_from_slice(&[0x04, 0x22, 0x4D, 0x18]);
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

    fn build_compressed_v2_batch_raw(
        base_offset: i64,
        records_count: i32,
        last_offset_delta: i32,
        codec: u8,
        raw_records: &[u8],
    ) -> Vec<u8> {
        let compressed = match codec {
            0 => raw_records.to_vec(),
            1 => compress_kafka_gzip(raw_records).unwrap(),
            3 => compress_lz4_frame_for_test(raw_records),
            4 => zstd::stream::encode_all(raw_records, 3).unwrap(),
            _ => unreachable!(),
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
        out.write_i32(0);
        out.write_i8(2);
        out.write_u32(checksum);
        out.write_raw(&crc_bytes);
        out.into_bytes()
    }

    fn encode_v2_record_wire(offset_delta: i32, value: &[u8]) -> Vec<u8> {
        let mut body = KafkaWireWriter::with_capacity(value.len() + 16);
        body.write_i8(0);
        body.write_varlong_i64(0);
        body.write_varint_i32(offset_delta);
        body.write_varint_i32(-1);
        body.write_varint_i32(value.len() as i32);
        body.write_raw(value);
        body.write_varint_i32(0);
        let body_bytes = body.into_bytes();
        let mut rec = KafkaWireWriter::with_capacity(body_bytes.len() + 8);
        rec.write_varint_i32(body_bytes.len() as i32);
        rec.write_raw(&body_bytes);
        rec.into_bytes()
    }

    #[test]
    fn test_decode_record_batches_from_resumes_large_zstd_gzip_lz4_batches() {
        let padding = "x".repeat(8_200);
        for codec in [1u8, 3u8, 4u8] {
            let mut wire = Vec::new();
            let batches = 30i64;
            let per_batch = 100i64;
            for b in 0..batches {
                let mut raw_recs = Vec::new();
                for j in 0..per_batch {
                    let off = b * per_batch + j;
                    let val = format!("{{\"name\":\"s_{off}\",\"pad\":\"{padding}\"}}");
                    raw_recs.extend_from_slice(&encode_v2_record_wire(j as i32, val.as_bytes()));
                }
                wire.extend_from_slice(&build_compressed_v2_batch_raw(
                    b * per_batch,
                    per_batch as i32,
                    (per_batch - 1) as i32,
                    codec,
                    &raw_recs,
                ));
            }
            assert!(
                wire.len() < 1024 * 1024,
                "codec {codec}: compressed wire {}B should fit under 1 MiB",
                wire.len()
            );
            // Strict single-shot decoder still enforces the 16 MiB cap.
            assert!(matches!(
                decode_record_batches(&wire),
                Err(DbError::PayloadTooLarge(_))
            ));
            // Resumable consumer decoder drains all 3,000 records across bounded chunks.
            let mut cursor = 0i64;
            let mut total = 0usize;
            let mut chunks = 0usize;
            while cursor < batches * per_batch {
                let got = decode_record_batches_from(&wire, cursor).unwrap();
                assert!(!got.is_empty(), "codec {codec}: must make progress at {cursor}");
                for rec in &got {
                    assert_eq!(rec.offset, cursor);
                    cursor += 1;
                    total += 1;
                }
                chunks += 1;
                assert!(chunks <= 4);
            }
            assert_eq!(total, 3_000);
            assert!(chunks >= 2, "codec {codec}: expected chunked progress");
        }
    }

    #[test]
    fn test_decode_record_batches_from_resumes_150k_small_records_zstd_and_lz4() {
        let total_records = 150_000i64;
        for codec in [3u8, 4u8] {
            let mut wire = Vec::new();
            let per_batch = 1_000i64;
            for b in 0..(total_records / per_batch) {
                let mut raw_recs = Vec::new();
                for j in 0..per_batch {
                    raw_recs.extend_from_slice(&encode_v2_record_wire(j as i32, br#"{"name":"m"}"#));
                }
                wire.extend_from_slice(&build_compressed_v2_batch_raw(
                    b * per_batch,
                    per_batch as i32,
                    (per_batch - 1) as i32,
                    codec,
                    &raw_recs,
                ));
            }
            assert!(
                wire.len() < 1024 * 1024,
                "codec {codec}: 150k compressed wire {}B should fit under 1 MiB",
                wire.len()
            );
            let p1 = decode_record_batches_from(&wire, 0).unwrap();
            assert_eq!(p1.len(), MAX_KAFKA_RECORDS_PER_BATCH);
            assert_eq!(p1.first().unwrap().offset, 0);
            assert_eq!(p1.last().unwrap().offset, 99_999);
            let p2 = decode_record_batches_from(&wire, 100_000).unwrap();
            assert_eq!(p2.len(), 50_000);
            assert_eq!(p2.first().unwrap().offset, 100_000);
            assert_eq!(p2.last().unwrap().offset, 149_999);
        }
    }

    #[test]
    fn test_decode_record_batches_from_streams_single_batch_over_64_mib() {
        // Single valid compressed RecordBatch v2 decompressing to ~70 MiB (> 64 MiB old cap,
        // <= 128 MiB per-fetch cap) drains completely across bounded <= 16 MiB fetches.
        let padding = "p".repeat(10_000);
        let records = 7_000i32;
        let mut raw_recs = Vec::with_capacity(records as usize * 10_050);
        for j in 0..records {
            let val = format!("{{\"name\":\"big_{j}\",\"pad\":\"{padding}\"}}");
            raw_recs.extend_from_slice(&encode_v2_record_wire(j, val.as_bytes()));
        }
        assert!(
            raw_recs.len() > MAX_KAFKA_DECOMPRESSED_BATCH_BYTES,
            "fixture must exceed 64 MiB ({}B)",
            raw_recs.len()
        );
        assert!(raw_recs.len() < MAX_KAFKA_DECOMPRESSED_FETCH_BYTES);

        for codec in [1u8, 3u8, 4u8] {
            let wire = build_compressed_v2_batch_raw(0, records, records - 1, codec, &raw_recs);
            assert!(
                wire.len() < 1024 * 1024,
                "codec {codec}: compressed wire {}B should fit under 1 MiB",
                wire.len()
            );
            let mut cursor = 0i64;
            let mut total = 0usize;
            let mut chunks = 0usize;
            while cursor < i64::from(records) {
                let got = decode_record_batches_from(&wire, cursor).unwrap();
                assert!(!got.is_empty(), "codec {codec}: must make forward progress at {cursor}");
                for rec in &got {
                    assert_eq!(rec.offset, cursor);
                    cursor += 1;
                    total += 1;
                }
                chunks += 1;
                assert!(chunks <= 8, "codec {codec}: too many chunks ({chunks})");
            }
            assert_eq!(total, records as usize);
            assert!(chunks >= 4, "codec {codec}: expected chunked streaming");
        }
    }

    #[test]
    fn test_decode_record_batches_from_blocks_decompression_bomb() {
        // 1. Single valid-header record decompressing to 65 MiB (> MAX_KAFKA_FRAME_BYTES).
        let huge_val = vec![b'z'; MAX_KAFKA_DECOMPRESSED_BATCH_BYTES + 1024 * 1024];
        let huge_rec = encode_v2_record_wire(0, &huge_val);
        let single_bomb = build_compressed_v2_batch_raw(0, 1, 0, 4, &huge_rec);
        assert!(single_bomb.len() < 64 * 1024);
        assert!(matches!(
            decode_record_batches_from(&single_bomb, 0),
            Err(DbError::PayloadTooLarge(_))
        ));

        // 2. Multi-batch zero-record bomb exceeding MAX_KAFKA_DECOMPRESSED_FETCH_BYTES.
        let one_mib = vec![0u8; 1024 * 1024];
        let empty_batch = build_compressed_v2_batch_raw(0, 0, 10, 4, &one_mib);
        let mut multi_bomb = Vec::new();
        for _ in 0..140 {
            multi_bomb.extend_from_slice(&empty_batch);
        }
        assert!(matches!(
            decode_record_batches_from(&multi_bomb, 0),
            Err(DbError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn test_parse_rfc3339_nanos_and_checkpoint_stream_recreate_roundtrip() {
        assert_eq!(parse_rfc3339_nanos("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_nanos("1970-01-01T00:00:01.5Z"),
            Some(1_500_000_000)
        );
        assert_eq!(
            parse_rfc3339_nanos("1970-01-01T01:00:00.000000042+01:00"),
            Some(42)
        );
        let t1 = parse_rfc3339_nanos("2026-04-12T10:00:00.123456789Z").unwrap();
        let t2 = parse_rfc3339_nanos("2026-04-12T10:00:01.123456789Z").unwrap();
        assert_eq!(t2 - t1, 1_000_000_000);

        let mut store = OffsetCheckpointStore::new();
        for seq in 1..=5u64 {
            store.commit_sequence_with_metadata(SequenceCommitParams {
                source_id: "s1",
                partition: 0,
                seq,
                initial_base: 1,
                records_delta: 1,
                last_timestamp_ns: 100 + seq,
                source_ts_ns: 1_000 + seq,
                stream_created: Some("2026-04-12T10:00:00Z"),
                stream_first_seq: Some(1),
            });
        }
        let cp = store.get("s1", 0).unwrap();
        assert_eq!(cp.next_offset, 6);
        assert_eq!(cp.last_source_ts_ns, 1_005);
        assert_eq!(cp.stream_epoch, 0);
        assert_eq!(cp.stream_created.as_deref(), Some("2026-04-12T10:00:00Z"));
        assert_eq!(cp.stream_first_seq, Some(1));
        assert_eq!(cp.highest_committed_seq(), 5);

        let epoch = store.reset_for_recreated_stream("s1", 0, Some("2026-04-12T10:05:00Z".into()));
        assert_eq!(epoch, 1);
        let roundtrip = OffsetCheckpointStore::from_json(&store.to_json()).unwrap();
        let cp2 = roundtrip.get("s1", 0).unwrap();
        assert_eq!(cp2.next_offset, 1);
        assert_eq!(cp2.last_source_ts_ns, 0);
        assert_eq!(cp2.stream_epoch, 1);
        assert_eq!(cp2.stream_created.as_deref(), Some("2026-04-12T10:05:00Z"));
    }

    #[test]
    fn test_catalog_registration_gen_persistence_and_target_change_reset() {
        let mk_nats = |stream: &str, timeout_ms: u64| StreamSourceDef {
            source_id: "src_1".into(),
            tenant_id: "acme".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::NatsJetStream {
                addr: "127.0.0.1:4222".into(),
                stream: stream.into(),
                consumer: "c1".into(),
                subject_filter: None,
                auth_token: None,
                username: None,
                password: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: 1,
        };

        let mut cat = StreamSourceCatalog::new();
        cat.register_source(mk_nats("STREAM_A", 3_000)).unwrap();
        assert_eq!(cat.registration_gen("src_1"), Some(1));
        assert_eq!(cat.next_registration_gen(), 2);
        cat.checkpoints_mut().commit_sequence("src_1", 0, 1, 1, 1, 10);
        assert_eq!(cat.checkpoints().next_offset("src_1", 0), Some(2));

        // Same-target update preserves checkpoint and registration_gen.
        cat.register_source(mk_nats("STREAM_A", 5_000)).unwrap();
        assert_eq!(cat.registration_gen("src_1"), Some(1));
        assert_eq!(cat.checkpoints().next_offset("src_1", 0), Some(2));

        // Target change resets checkpoint and increments registration_gen.
        cat.register_source(mk_nats("STREAM_B", 5_000)).unwrap();
        assert_eq!(cat.registration_gen("src_1"), Some(2));
        assert_eq!(cat.checkpoints().next_offset("src_1", 0), None);

        // DELETE + persist + reload preserves monotonic next_registration_gen.
        assert!(cat.remove_source("src_1"));
        assert_eq!(cat.registration_gen("src_1"), None);
        assert_eq!(cat.next_registration_gen(), 3);

        let dir = std::env::temp_dir().join(format!(
            "tdb_stream_reg_gen_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stream_sources.tsof");
        cat.save_to_path(&path, None).unwrap();
        let mut reloaded = StreamSourceCatalog::load_from_path(&path, None).unwrap();
        assert_eq!(reloaded.next_registration_gen(), 3);
        reloaded.register_source(mk_nats("STREAM_B", 5_000)).unwrap();
        assert_eq!(reloaded.registration_gen("src_1"), Some(3));
        let _ = std::fs::remove_dir_all(&dir);

        // Deterministic ID scoping: same scope => identical IDs; different gen/epoch/target => distinct IDs.
        let s_a = StreamIdScope {
            registration_gen: 1,
            stream_epoch: 0,
            target: "nats_jetstream\x00127.0.0.1:4222\0STREAM_A\0",
        };
        let s_b = StreamIdScope {
            registration_gen: 2,
            stream_epoch: 0,
            target: "nats_jetstream\x00127.0.0.1:4222\0STREAM_A\0",
        };
        let s_epoch = StreamIdScope {
            registration_gen: 1,
            stream_epoch: 1,
            target: "nats_jetstream\x00127.0.0.1:4222\0STREAM_A\0",
        };
        let id1 = derive_deterministic_stream_span_id(b"tdb-nats-span-v1", "src_1", 0, 1, 0, Some(s_a));
        let id1_retry = derive_deterministic_stream_span_id(b"tdb-nats-span-v1", "src_1", 0, 1, 0, Some(s_a));
        let id2 = derive_deterministic_stream_span_id(b"tdb-nats-span-v1", "src_1", 0, 1, 0, Some(s_b));
        let id3 = derive_deterministic_stream_span_id(b"tdb-nats-span-v1", "src_1", 0, 1, 0, Some(s_epoch));
        assert_eq!(id1, id1_retry);
        assert_ne!(id1, id2);
        assert_ne!(id1, id3);
        assert_ne!(id2, id3);
    }

    #[test]
    fn test_consumer_only_repost_preserves_checkpoint_and_generation() {
        let mut cat = StreamSourceCatalog::new();
        let mk_kafka = |cg: &str| StreamSourceDef {
            source_id: "k1".into(),
            tenant_id: "acme".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::Kafka {
                brokers: vec!["127.0.0.1:9092".into()],
                topic: "spans".into(),
                partitions: vec![0],
                consumer_group: cg.into(),
                sasl_plain: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 3_000,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: 10,
        };
        cat.register_source(mk_kafka("cg_old")).unwrap();
        let g1 = cat.registration_gen("k1");
        cat.checkpoints_mut().commit_offset("k1", 0, 42, 43, 100);
        // Changing only consumer_group keeps checkpoint and registration_gen intact.
        cat.register_source(mk_kafka("cg_new")).unwrap();
        assert_eq!(cat.registration_gen("k1"), g1);
        assert_eq!(cat.checkpoints().next_offset("k1", 0), Some(43));

        let mk_nats = |consumer: &str| StreamSourceDef {
            source_id: "n1".into(),
            tenant_id: "acme".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::NatsJetStream {
                addr: "127.0.0.1:4222".into(),
                stream: "ORDERS".into(),
                consumer: consumer.into(),
                subject_filter: Some("orders.>".into()),
                auth_token: None,
                username: None,
                password: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 3_000,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: 11,
        };
        cat.register_source(mk_nats("c_old")).unwrap();
        let n_gen = cat.registration_gen("n1");
        cat.checkpoints_mut().commit_sequence("n1", 0, 1, 1, 1, 200);
        // Changing only NATS consumer keeps checkpoint and registration_gen intact.
        cat.register_source(mk_nats("c_new")).unwrap();
        assert_eq!(cat.registration_gen("n1"), n_gen);
        assert_eq!(cat.checkpoints().next_offset("n1", 0), Some(2));
    }

    #[test]
    fn test_v112_rollback_roundtrip_preserves_generations_and_epochs() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_stream_rollback_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stream_sources.tsof");

        let mk_nats = |stream: &str, created_ns: u64| StreamSourceDef {
            source_id: "src_rb".into(),
            tenant_id: "acme".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::NatsJetStream {
                addr: "127.0.0.1:4222".into(),
                stream: stream.into(),
                consumer: "c1".into(),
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
            created_ns,
        };

        let mut cat = StreamSourceCatalog::new();
        cat.register_source(mk_nats("STREAM_A", 100)).unwrap();
        cat.checkpoints_mut()
            .commit_sequence_with_metadata(SequenceCommitParams {
                source_id: "src_rb",
                partition: 0,
                seq: 1,
                initial_base: 1,
                records_delta: 1,
                last_timestamp_ns: 50,
                source_ts_ns: 500,
                stream_created: Some("2026-04-12T10:00:00Z"),
                stream_first_seq: Some(1),
            });
        let ep = cat.checkpoints_mut().reset_for_recreated_stream_with_meta(
            "src_rb",
            0,
            Some("2026-04-12T10:05:00Z".into()),
            Some(1),
            0,
        );
        assert_eq!(ep, 1);
        cat.register_source(mk_nats("STREAM_B", 200)).unwrap();
        assert_eq!(cat.registration_gen("src_rb"), Some(2));
        cat.checkpoints_mut()
            .commit_sequence_with_metadata(SequenceCommitParams {
                source_id: "src_rb",
                partition: 0,
                seq: 1,
                initial_base: 1,
                records_delta: 1,
                last_timestamp_ns: 60,
                source_ts_ns: 600,
                stream_created: Some("2026-04-12T10:06:00Z"),
                stream_first_seq: Some(1),
            });
        cat.checkpoints_mut().reset_for_recreated_stream_with_meta(
            "src_rb",
            0,
            Some("2026-04-12T10:07:00Z".into()),
            Some(1),
            0,
        );
        let saved_cp = cat.checkpoints().get("src_rb", 0).unwrap().clone();
        cat.save_to_path(&path, None).unwrap();
        assert!(generations_sidecar_path(&path).exists());

        // 1. Exact rollback round trip (v1.12.0 strips unknown fields while keeping next_offset
        //    and updated_ns): sidecar restores registration_gen, next_registration_gen,
        //    stream_epoch, stream_created, and stream_first_seq.
        let write_v112 = |next_offset: u64, updated_ns: u64, kr: Option<&KeyRing>| {
            let mut v112_root = BTreeMap::new();
            v112_root.insert("kind".into(), JsonValue::String("stream_catalog_v1".into()));
            v112_root.insert(
                "sources".into(),
                JsonValue::Array(vec![mk_nats("STREAM_B", 200).to_json_inner(false)]),
            );
            let mut v112_cp = BTreeMap::new();
            v112_cp.insert("next_offset".into(), JsonValue::Int(next_offset as i64));
            v112_cp.insert("last_timestamp_ns".into(), JsonValue::Int(60));
            v112_cp.insert("records_consumed".into(), JsonValue::Int(4));
            v112_cp.insert("updated_ns".into(), JsonValue::Int(updated_ns as i64));
            let mut v112_entry = BTreeMap::new();
            v112_entry.insert("source_id".into(), JsonValue::String("src_rb".into()));
            v112_entry.insert("partition".into(), JsonValue::Int(0));
            v112_entry.insert("checkpoint".into(), JsonValue::Object(v112_cp));
            v112_root.insert(
                "checkpoints".into(),
                JsonValue::Array(vec![JsonValue::Object(v112_entry)]),
            );
            let v112_raw = JsonValue::Object(v112_root).to_canonical_string().into_bytes();
            save_sealed_envelope(&path, OFFSET_STORE_MAGIC, OFFSET_STORE_AAD, &v112_raw, kr, false)
                .unwrap();
        };

        write_v112(saved_cp.next_offset, saved_cp.updated_ns, None);
        let mut rolled_forward = StreamSourceCatalog::load_from_path(&path, None).unwrap();
        assert_eq!(rolled_forward.registration_gen("src_rb"), Some(2));
        assert_eq!(rolled_forward.next_registration_gen(), 3);
        let cp = rolled_forward.checkpoints().get("src_rb", 0).unwrap();
        assert_eq!(cp.stream_epoch, 1);
        assert_eq!(cp.stream_created.as_deref(), Some("2026-04-12T10:07:00Z"));
        assert_eq!(cp.stream_first_seq, Some(1));
        rolled_forward.remove_source("src_rb");
        rolled_forward.register_source(mk_nats("STREAM_B", 300)).unwrap();
        assert_eq!(rolled_forward.registration_gen("src_rb"), Some(3));

        // 2. Diverged checkpoint on the same target (e.g., v1.12.0 advanced
        //    next_offset/updated_ns, or sidecar was ahead of a legacy checkpoint): sidecar still
        //    preserves monotonic generations, stream_epoch_hwm, and cp.stream_epoch (so new
        //    messages on the recreated stream never collide with epoch-0 IDs), while MUST NOT
        //    backfill stream_created/stream_first_seq onto the mismatched checkpoint.
        write_v112(501, 1_000, None);
        let diverged = StreamSourceCatalog::load_from_path(&path, None).unwrap();
        assert_eq!(diverged.registration_gen("src_rb"), Some(2));
        assert_eq!(diverged.next_registration_gen(), 3);
        assert_eq!(diverged.stream_epoch_hwm.get(&("src_rb".into(), 0)), Some(&1));
        let dcp = diverged.checkpoints().get("src_rb", 0).unwrap();
        assert_eq!(dcp.stream_epoch, 1);
        assert!(dcp.stream_created.is_none());
        assert!(dcp.stream_first_seq.is_none());

        // 2b. Retargeted source during v1.12.0 rollback (different target stream): sidecar MUST
        //     NOT copy the old stream's epoch/metadata onto the new target's checkpoint, and must
        //     assign a fresh monotonic registration_gen.
        {
            let mut retarget_root = BTreeMap::new();
            retarget_root.insert("kind".into(), JsonValue::String("stream_catalog_v1".into()));
            retarget_root.insert(
                "sources".into(),
                JsonValue::Array(vec![mk_nats("STREAM_C", 200).to_json_inner(false)]),
            );
            let mut retarget_cp = BTreeMap::new();
            retarget_cp.insert("next_offset".into(), JsonValue::Int(10));
            retarget_cp.insert("last_timestamp_ns".into(), JsonValue::Int(60));
            retarget_cp.insert("records_consumed".into(), JsonValue::Int(9));
            retarget_cp.insert("updated_ns".into(), JsonValue::Int(2_000));
            let mut retarget_entry = BTreeMap::new();
            retarget_entry.insert("source_id".into(), JsonValue::String("src_rb".into()));
            retarget_entry.insert("partition".into(), JsonValue::Int(0));
            retarget_entry.insert("checkpoint".into(), JsonValue::Object(retarget_cp));
            retarget_root.insert(
                "checkpoints".into(),
                JsonValue::Array(vec![JsonValue::Object(retarget_entry)]),
            );
            let raw = JsonValue::Object(retarget_root)
                .to_canonical_string()
                .into_bytes();
            save_sealed_envelope(&path, OFFSET_STORE_MAGIC, OFFSET_STORE_AAD, &raw, None, false)
                .unwrap();
            let retargeted = StreamSourceCatalog::load_from_path(&path, None).unwrap();
            assert_eq!(retargeted.registration_gen("src_rb"), Some(3));
            let rcp = retargeted.checkpoints().get("src_rb", 0).unwrap();
            assert_eq!(rcp.stream_epoch, 0);
            assert!(rcp.stream_created.is_none());
            assert!(rcp.stream_first_seq.is_none());
        }

        // 3. Failing `before_publish` leaves the sidecar untouched on disk.
        let sidecar_before = std::fs::read(generations_sidecar_path(&path)).unwrap();
        let mut advanced_cp = cat.checkpoints().clone();
        advanced_cp.reset_for_recreated_stream_with_meta(
            "src_rb",
            0,
            Some("2026-04-12T10:09:00Z".into()),
            Some(1),
            0,
        );
        let staged_err = cat.save_to_path_with_checkpoints(&path, None, &advanced_cp, || {
            Err(DbError::Io(std::io::Error::other("simulated ACK failure")))
        });
        assert!(staged_err.is_err());
        assert_eq!(
            std::fs::read(generations_sidecar_path(&path)).unwrap(),
            sidecar_before,
            "sidecar must not be published before catalog rename / before_publish succeeds"
        );

        // 4. Plaintext sidecar while a KMS KeyRing is configured: load succeeds, ignores sidecar,
        //    and applies the monotonic wall-clock floor.
        let kr1 = KeyRing::new(1, [0x11; 32]);
        write_v112(saved_cp.next_offset, saved_cp.updated_ns, Some(&kr1));
        let plain_loaded = StreamSourceCatalog::load_from_path(&path, Some(&kr1)).unwrap();
        assert!(plain_loaded.next_registration_gen() > 1_000_000);
        assert!(plain_loaded.checkpoints().get("src_rb", 0).unwrap().stream_created.is_none());

        // 5. Sidecar sealed under a retired KMS kid: load succeeds, ignores sidecar, and applies
        //    the monotonic wall-clock floor.
        cat.save_to_path(&path, Some(&kr1)).unwrap();
        let kr2 = KeyRing::new(2, [0x22; 32]);
        write_v112(saved_cp.next_offset, saved_cp.updated_ns, Some(&kr2));
        let retired_loaded = StreamSourceCatalog::load_from_path(&path, Some(&kr2)).unwrap();
        assert!(retired_loaded.next_registration_gen() > 1_000_000);
        assert!(
            retired_loaded
                .checkpoints()
                .get("src_rb", 0)
                .unwrap()
                .stream_created
                .is_none()
        );

        // 6. Even if the sidecar is absent on a v1.12.0 catalog, next_registration_gen jumps to a
        //    high wall-clock floor so small sequential generations (1, 2, 3) are never reused.
        let _ = std::fs::remove_file(generations_sidecar_path(&path));
        write_v112(5, 1_000, None);
        let floor_loaded = StreamSourceCatalog::load_from_path(&path, None).unwrap();
        assert!(floor_loaded.next_registration_gen() > 1_000_000);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compacted_empty_batch_advances_consumed_offset_and_dedups_partitions() {
        // Construct a valid RecordBatch v2 with records_count=0 and last_offset_delta=5
        // (compacted batch covering offsets 10..=15) and verify consumed offset advances to 15.
        let mut crc_body = KafkaWireWriter::new();
        crc_body.write_i16(0); // attributes: plain, uncompressed
        crc_body.write_i32(5); // last_offset_delta -> batch_last_offset = 15
        crc_body.write_i64(1_700_000_000_000); // base_timestamp
        crc_body.write_i64(1_700_000_000_000); // max_timestamp
        crc_body.write_i64(-1); // producer_id
        crc_body.write_i16(-1); // producer_epoch
        crc_body.write_i32(-1); // base_sequence
        crc_body.write_i32(0); // records_count = 0 (all records compacted)
        let crc_bytes = crc_body.into_bytes();
        let crc = crc32c(&crc_bytes);
        let mut batch = KafkaWireWriter::new();
        batch.write_i64(10); // base_offset
        batch.write_i32((4 + 1 + 4 + crc_bytes.len()) as i32); // batchLength
        batch.write_i32(0); // partitionLeaderEpoch
        batch.write_i8(2); // magic = 2
        batch.write_i32(crc as i32);
        batch.write_raw(&crc_bytes);
        let raw = batch.into_bytes();

        let dec = decode_record_batches_resumable_filtered(&raw, 10, Some(20), &[]).unwrap();
        assert!(dec.records.is_empty());
        assert_eq!(
            dec.highest_consumed_offset,
            Some(15),
            "empty compacted batch below LSO must advance consumed offset to batch_last_offset"
        );
        // When LSO == 15 (<= batch_last_offset), must NOT advance past LSO.
        let dec_lso = decode_record_batches_resumable_filtered(&raw, 10, Some(15), &[]).unwrap();
        assert_eq!(dec_lso.highest_consumed_offset, None);

        // Duplicate partition entries are deduplicated preserving order on registration.
        let mut cat = StreamSourceCatalog::new();
        cat.register_source_with_runtime_policy(
            StreamSourceDef {
                source_id: "dedup_parts".into(),
                tenant_id: "t1".into(),
                org_id: None,
                payload_format: PayloadFormat::Auto,
                kind: StreamSourceKind::Kafka {
                    brokers: vec!["127.0.0.1:9092".into()],
                    topic: "t".into(),
                    partitions: vec![2, 0, 2, 1, 0, 3],
                    consumer_group: "cg".into(),
                    sasl_plain: None,
                    use_tls: false,
                    tls_server_name: None,
                    timeout_ms: 1000,
                    allow_private_endpoints_for_test: true,
                },
                enabled: true,
                created_ns: 0,
            },
            true,
        )
        .unwrap();
        let stored = cat.get_source("dedup_parts").unwrap();
        match &stored.kind {
            StreamSourceKind::Kafka { partitions, .. } => {
                assert_eq!(partitions, &vec![2, 0, 1, 3]);
            }
            _ => panic!("expected kafka"),
        }

        // Per-broker exponential backoff grows 15s -> 30s -> 60s and is isolated per broker.
        let pool = KafkaSessionPool::new();
        let d1 = pool.note_broker_unreachable("127.0.0.1:19091", "refused".into());
        let d2 = pool.note_broker_unreachable("127.0.0.1:19091", "refused".into());
        let d3 = pool.note_broker_unreachable("127.0.0.1:19091", "refused".into());
        assert_eq!(d1, Duration::from_secs(15));
        assert_eq!(d2, Duration::from_secs(30));
        assert_eq!(d3, Duration::from_secs(60));
        // Clearing a healthy sibling broker must NOT clear the failing broker's backoff.
        pool.clear_broker_backoff("127.0.0.1:19092");
        assert!(pool.check_broker_backoff("127.0.0.1:19091").is_some());
        assert!(pool.check_broker_backoff("127.0.0.1:19092").is_none());
    }

    /// A broker that answers the login of one connection is not down, although another connection
    /// that was opened at the same time gets nothing.
    #[test]
    fn kafka_login_answer_on_one_connection_counts_for_the_broker() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let broker = listener.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let mut socks: Vec<_> = (0..2).map(|_| listener.accept().unwrap().0).collect();
            let mut corr_id = Vec::new();
            for sock in &mut socks {
                let mut len = [0u8; 4];
                sock.read_exact(&mut len).unwrap();
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                sock.read_exact(&mut body).unwrap();
                corr_id = body[4..8].to_vec();
            }
            // Answer the last login request only, and then nothing on any connection.
            let mut answer = KafkaWireWriter::with_capacity(32);
            answer.write_raw(&corr_id);
            answer.write_i16(0);
            answer.write_i32(1);
            answer.write_string("PLAIN").unwrap();
            let answer = answer.into_bytes();
            let len = u32::try_from(answer.len()).unwrap().to_be_bytes();
            socks[1].write_all(&len).unwrap();
            socks[1].write_all(&answer).unwrap();
            // Keep both connections open until both clients have given up.
            for sock in &mut socks {
                let _ = sock.read_to_end(&mut Vec::new());
            }
        });
        let pool = KafkaSessionPool::new();
        let cfg = KafkaClientConfig {
            broker,
            client_id: "login".into(),
            use_tls: false,
            tls_server_name: None,
            sasl_plain: Some(KafkaSaslPlain {
                username: "user".into(),
                password: SecretString::new("password"),
            }),
            timeout_ms: 100,
            allow_private_endpoints_for_test: true,
        };
        let limits = KafkaCallLimits::from_timeout_ms(cfg.timeout_ms);
        let failures: Vec<KafkaCallFailure> = std::thread::scope(|scope| {
            let attempts: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| {
                        KafkaWireClient::connect_for_source(&cfg, None, limits, Some(&pool))
                            .err()
                            .expect("no login can complete")
                    })
                })
                .collect();
            attempts.into_iter().map(|a| a.join().unwrap()).collect()
        });
        server.join().unwrap();
        for failure in failures {
            assert!(matches!(failure.err, DbError::Timeout(_)), "{}", failure.err);
            assert_eq!(failure.down_broker, None, "the broker has answered a login");
        }
    }

    #[test]
    fn kafka_failure_classification_round_dedup_and_uppercase_pool_key() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = KafkaWireClient::from_stream(
            MaybeTlsStream::Plain(std::net::TcpStream::connect(addr).unwrap()),
            "trajectdb-classify",
        );
        let b1 = "127.0.0.1:19092";

        // On an accepted connection, only silence for a full try marks the broker.
        client.call_started = Instant::now() - KAFKA_FULL_TRY_MIN;
        for err in [
            DbError::PermissionDenied("Kafka SASL authentication failed".into()),
            DbError::Http("Kafka Fetch error_code=6".into()),
            DbError::Io(io::ErrorKind::ConnectionReset.into()),
            DbError::Io(io::ErrorKind::BrokenPipe.into()),
            DbError::Io(io::ErrorKind::UnexpectedEof.into()),
        ] {
            assert_eq!(client.call_failure(b1, err).down_broker, None);
        }
        let timed_out = || DbError::Timeout("stream read deadline exceeded".into());
        assert_eq!(
            client.call_failure(b1, timed_out()).down_broker.as_deref(),
            Some(b1)
        );
        client.answered = true;
        assert_eq!(client.call_failure(b1, timed_out()).down_broker, None);
        client.answered = false;
        // A broker that has answered on another connection since the call started is up. An answer
        // of another broker, or one from before the call, says nothing.
        let answers = KafkaSessionPool::new();
        client.last_answer = answers.last_answer(b1);
        answers.last_answer("127.0.0.1:19093").note();
        client.last_answer.note();
        client.call_started = Instant::now();
        std::thread::sleep(KAFKA_FULL_TRY_MIN);
        assert_eq!(
            client.call_failure(b1, timed_out()).down_broker.as_deref(),
            Some(b1)
        );
        answers.last_answer(b1).note();
        assert_eq!(client.call_failure(b1, timed_out()).down_broker, None);
        client.call_started = Instant::now();
        assert_eq!(client.call_failure(b1, timed_out()).down_broker, None);

        // A refused connect marks the broker at once.
        drop(client);
        drop(listener);
        let refused_cfg = KafkaClientConfig {
            broker: addr.to_string(),
            timeout_ms: 1_000,
            allow_private_endpoints_for_test: true,
            ..KafkaClientConfig::default()
        };
        let limits = KafkaCallLimits::from_timeout_ms(refused_cfg.timeout_ms);
        let refused = KafkaWireClient::connect_for_source(&refused_cfg, None, limits, None)
            .err()
            .expect("connect to a closed port must fail");
        assert_eq!(refused.down_broker, Some(addr.to_string()));

        // Multiple threads reporting the same broker in one round count as a single failure.
        let pool = KafkaSessionPool::new();
        let r1 = pool.next_poll_round_id();
        for _ in 0..8 {
            let _ = pool.note_broker_unreachable_for_round("127.0.0.1:19999", r1, "refused".into());
        }
        assert_eq!(pool.broker_backoff_state("127.0.0.1:19999").unwrap().0, 1);
        // A pause that ended within the same round starts again with the same count.
        pool.expire_broker_backoff_for_test("127.0.0.1:19999");
        assert!(pool.broker_backoff_state("127.0.0.1:19999").is_none());
        let _ = pool.note_broker_unreachable_for_round("127.0.0.1:19999", r1, "refused".into());
        assert_eq!(pool.broker_backoff_state("127.0.0.1:19999").unwrap().0, 1);
        let r2 = pool.next_poll_round_id();
        let _ = pool.note_broker_unreachable_for_round("127.0.0.1:19999", r2, "refused".into());
        assert_eq!(pool.broker_backoff_state("127.0.0.1:19999").unwrap().0, 2);

        // Uppercase coordinator hostname maps to the exact same BrokerPoolKey.
        let cfg_upper = KafkaClientConfig {
            broker: "LOCALHOST:9092".into(),
            client_id: "trajectdb-case".into(),
            use_tls: false,
            tls_server_name: None,
            sasl_plain: None,
            timeout_ms: 1000,
            allow_private_endpoints_for_test: true,
        };
        let mut cfg_lower = cfg_upper.clone();
        cfg_lower.broker = "localhost:9092".into();
        assert_eq!(
            BrokerPoolKey::from_cfg(&cfg_upper),
            BrokerPoolKey::from_cfg(&cfg_lower)
        );
    }

    #[test]
    fn kafka_call_limits_give_a_full_try_and_an_absolute_end() {
        let started = Instant::now();
        let short = KafkaCallLimits::from_timeout_ms(500);
        assert_eq!(short.idle, Duration::from_millis(500));
        assert_eq!(short.try_end(started), started + Duration::from_millis(1_500));
        assert_eq!(short.call_end(started), started + Duration::from_secs(60));
        // The server-side wait of a fetch is at most half of the longest wait for a byte.
        assert_eq!(short.fetch_wait_ms(150), 150);
        assert_eq!(short.fetch_wait_ms(500), 250);
        assert_eq!(KafkaCallLimits::from_timeout_ms(1).fetch_wait_ms(150), 50);
        // A long `timeout_ms` counts for the first byte too, up to the absolute end.
        let long = KafkaCallLimits::from_timeout_ms(600_000);
        assert_eq!(long.try_end(started), started + Duration::from_secs(60));
        // The common end of a group of calls ends each of them.
        let deadline = started + Duration::from_secs(1);
        let commit = KafkaCallLimits {
            deadline: Some(deadline),
            ..short
        };
        assert_eq!(commit.try_end(started), deadline);
        assert_eq!(commit.call_end(started), deadline);
    }

    #[test]
    fn kafka_call_ends_at_its_absolute_end_while_data_still_arrives() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Announces a long answer and then sends one byte of it at a time for up to 5 seconds.
        let peer = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.write_all(&1_000_000i32.to_be_bytes()).unwrap();
            for _ in 0..250 {
                if sock.write_all(&[0]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let mut client = KafkaWireClient::from_stream(
            MaybeTlsStream::Plain(std::net::TcpStream::connect(addr).unwrap()),
            "trajectdb-call-end",
        );
        client.set_call_limits(Some(KafkaCallLimits {
            deadline: Some(Instant::now() + Duration::from_secs(1)),
            ..KafkaCallLimits::from_timeout_ms(10_000)
        }));
        let err = client.metadata(None).unwrap_err();
        assert!(matches!(err, DbError::Timeout(_)), "{err}");
        assert!(client.answered, "the broker was still sending when the call ended");
        drop(client);
        peer.join().unwrap();
    }

    /// RecordBatch v2 with exactly these fields. A producer ID of `-1` means that there is none.
    fn raw_batch_v2(
        base_offset: i64,
        last_offset_delta: i32,
        attributes: i16,
        producer_id: i64,
        records_count: i32,
        records: &[u8],
    ) -> Vec<u8> {
        let mut body = KafkaWireWriter::new();
        body.write_i16(attributes);
        body.write_i32(last_offset_delta);
        body.write_i64(1_700_000_000_000); // base_timestamp
        body.write_i64(1_700_000_000_000); // max_timestamp
        body.write_i64(producer_id);
        body.write_i16(0); // producer_epoch
        body.write_i32(-1); // base_sequence
        body.write_i32(records_count);
        body.write_raw(records);
        let body = body.into_bytes();
        let mut batch = KafkaWireWriter::new();
        batch.write_i64(base_offset);
        batch.write_i32((4 + 1 + 4 + body.len()) as i32);
        batch.write_i32(0); // partition_leader_epoch
        batch.write_i8(2); // magic
        batch.write_i32(crc32c(&body) as i32);
        batch.write_raw(&body);
        batch.into_bytes()
    }

    fn marker_batch(offset: i64, producer_id: i64, key: &[u8]) -> Vec<u8> {
        // Length, attributes, timestamp delta, offset delta, key, value of 6 bytes, no headers.
        let mut record = vec![0u8, 0, 0, (key.len() as u8) << 1];
        record.extend_from_slice(key);
        record.push(6 << 1);
        record.extend_from_slice(&[0; 6]);
        record.push(0);
        record.insert(0, (record.len() as u8) << 1);
        raw_batch_v2(offset, 0, 0x0030, producer_id, 1, &record)
    }

    fn transactional_batch(offset: i64, producer_id: i64) -> Vec<u8> {
        // One record with an empty value and no key.
        raw_batch_v2(offset, 0, 0x0010, producer_id, 1, &[12, 0, 0, 0, 1, 0, 0])
    }

    #[test]
    fn kafka_compressed_empty_batches_move_the_consumed_offset() {
        let streams: [(i16, &str, Vec<u8>); 6] = [
            (0, "none", Vec::new()),
            (1, "gzip", compress_kafka_gzip(&[]).unwrap()),
            (2, "snappy", compress_kafka_snappy_xerial(&[])),
            (2, "raw snappy", vec![0]),
            (3, "lz4", compress_kafka_lz4_frame(&[])),
            (4, "zstd", zstd::stream::encode_all(&[][..], 3).unwrap()),
        ];
        let mut cases: Vec<(String, Vec<u8>)> = streams
            .into_iter()
            .map(|(codec, name, stream)| {
                (name.to_string(), raw_batch_v2(10, 5, codec, -1, 0, &stream))
            })
            .collect();
        // Log compaction can leave a batch that names a codec and has no payload at all.
        for codec in 1..=4 {
            cases.push((
                format!("codec {codec} without a payload"),
                raw_batch_v2(10, 5, codec, -1, 0, &[]),
            ));
        }
        for (name, mut raw) in cases {
            let decode = |raw: &[u8], min_offset, lso| {
                decode_record_batches_resumable_filtered(raw, min_offset, lso, &[])
                    .unwrap_or_else(|e| panic!("{name}: {e}"))
            };
            for min_offset in [10, 13] {
                let empty = decode(&raw, min_offset, Some(16));
                assert!(empty.records.is_empty(), "{name}");
                assert_eq!(empty.highest_consumed_offset, Some(15), "{name}");
            }
            assert_eq!(decode(&raw, 10, None).highest_consumed_offset, Some(15), "{name}");
            // The last stable offset is inside of the empty range.
            assert_eq!(decode(&raw, 10, Some(15)).highest_consumed_offset, None, "{name}");
            // The batch behind the empty one is read in the same fetch.
            raw.extend_from_slice(&raw_batch_v2(16, 0, 0, -1, 1, &[12, 0, 0, 0, 1, 0, 0]));
            let both = decode(&raw, 10, Some(17));
            assert_eq!(both.records.len(), 1, "{name}");
            assert_eq!(both.highest_consumed_offset, Some(16), "{name}");
        }
    }

    #[test]
    fn kafka_only_an_abort_marker_ends_an_aborted_range() {
        const ABORT: [u8; 4] = [0, 0, 0, 0];
        const COMMIT: [u8; 4] = [0, 0, 0, 1];
        let aborted = [KafkaAbortedTransaction {
            producer_id: 7,
            first_offset: 0,
        }];
        let read = |marker: Vec<u8>| {
            let raw = [transactional_batch(0, 7), marker, transactional_batch(2, 7)].concat();
            decode_record_batches_resumable_filtered(&raw, 0, Some(3), &aborted)
        };
        let offsets = |marker: Vec<u8>| -> (Vec<i64>, usize, Option<i64>) {
            let decoded = read(marker).unwrap();
            (
                decoded.records.iter().map(|r| r.offset).collect(),
                decoded.aborted_skipped,
                decoded.highest_consumed_offset,
            )
        };
        assert_eq!(offsets(marker_batch(1, 7, &ABORT)), (vec![2], 1, Some(2)));
        // A later version of the key can have more fields.
        assert_eq!(offsets(marker_batch(1, 7, &[0, 1, 0, 0, 9])), (vec![2], 1, Some(2)));
        // These do not end the range: a commit, an unknown type, the abort of another producer, and
        // a marker that log compaction has removed.
        for marker in [
            marker_batch(1, 7, &COMMIT),
            marker_batch(1, 7, &[0, 0, 0, 5]),
            marker_batch(1, 8, &ABORT),
            raw_batch_v2(1, 0, 0x0030, 7, 0, &[]),
        ] {
            assert_eq!(offsets(marker), (vec![], 2, Some(2)));
        }
        // A key that cannot be read stops the partition instead of guessing what is committed.
        for key in [&[][..], &[0, 0, 0], &[0xff, 0xff, 0, 0]] {
            assert!(
                matches!(read(marker_batch(1, 7, key)), Err(DbError::Corruption(_))),
                "{key:?}"
            );
        }
        // Without an aborted transaction there is nothing to decide.
        let raw = marker_batch(1, 7, &[]);
        let decoded = decode_record_batches_resumable_filtered(&raw, 0, Some(3), &[]).unwrap();
        assert_eq!(decoded.highest_consumed_offset, Some(1));
    }

    #[test]
    fn kafka_consumed_offset_stays_below_the_last_stable_offset() {
        let aborted = [KafkaAbortedTransaction {
            producer_id: 7,
            first_offset: 0,
        }];
        // Whole batches that are skipped: an aborted one, a control batch and an empty one.
        for (attributes, producer_id) in [(0x0010, 7), (0x0030, 9), (0, -1)] {
            let raw = raw_batch_v2(0, 5, attributes, producer_id, 0, &[]);
            let consumed = |lso| {
                decode_record_batches_resumable_filtered(&raw, 0, Some(lso), &aborted)
                    .unwrap()
                    .highest_consumed_offset
            };
            assert_eq!(consumed(6), Some(5), "attributes {attributes:#06x}");
            for lso in 0..=5 {
                assert_eq!(consumed(lso), None, "attributes {attributes:#06x}, lso {lso}");
            }
        }
    }

    #[test]
    fn kafka_old_message_sets_are_read_up_to_the_last_stable_offset() {
        let message = |magic: u8, offset: i64| {
            let mut body = KafkaWireWriter::new();
            body.write_i8(magic as i8);
            body.write_i8(0); // attributes
            if magic == 1 {
                body.write_i64(1_700_000_000_000);
            }
            body.write_nullable_bytes(None).unwrap();
            body.write_nullable_bytes(Some(b"value")).unwrap();
            let body = body.into_bytes();
            let mut entry = KafkaWireWriter::new();
            entry.write_i64(offset);
            entry.write_i32((4 + body.len()) as i32);
            entry.write_i32(crc32_ieee(&body) as i32);
            entry.write_raw(&body);
            entry.into_bytes()
        };
        for magic in [0u8, 1] {
            let raw: Vec<u8> = (0..4).flat_map(|offset| message(magic, offset)).collect();
            let read = |lso| {
                let decoded =
                    decode_record_batches_resumable_filtered(&raw, 1, lso, &[]).unwrap();
                (decoded.records.len(), decoded.highest_consumed_offset)
            };
            assert_eq!(read(None), (3, Some(3)), "magic {magic}");
            assert_eq!(read(Some(4)), (3, Some(3)), "magic {magic}");
            assert_eq!(read(Some(3)), (2, Some(2)), "magic {magic}");
            assert_eq!(read(Some(1)), (0, None), "magic {magic}");
            assert_eq!(read(Some(0)), (0, None), "magic {magic}");
        }
    }

    /// How a TLS broker of [`silent_tls_broker`] behaves before it goes silent.
    #[derive(Clone, Copy, PartialEq)]
    enum TlsBroker {
        /// Sends only a part of the TLS handshake.
        PartOfHandshake,
        /// Completes the TLS handshake, which includes session tickets.
        Handshake,
        /// Sends four bytes of an answer as well.
        PartOfAnswer,
    }

    fn silent_tls_broker(
        behavior: TlsBroker,
    ) -> (KafkaClientConfig, TlsClientConfig, std::thread::JoinHandle<()>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let server = crate::crypto::tls::TlsServerConfig::from_pem_bytes(
            cert.cert.pem().as_bytes(),
            cert.key_pair.serialize_pem().as_bytes(),
            None,
        )
        .unwrap();
        let client = TlsClientConfig::from_pem_bytes(cert.cert.pem().as_bytes(), None).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let cfg = KafkaClientConfig {
            broker: listener.local_addr().unwrap().to_string(),
            client_id: "tls-silence".into(),
            use_tls: true,
            tls_server_name: Some("localhost".into()),
            sasl_plain: None,
            timeout_ms: 100,
            allow_private_endpoints_for_test: true,
        };
        let broker = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            if behavior == TlsBroker::PartOfHandshake {
                // The header of a handshake record of 100 bytes and nothing else.
                sock.write_all(&[22, 3, 3, 0, 100]).unwrap();
                let _ = sock.read_to_end(&mut Vec::new());
                return;
            }
            let mut tls = server.accept(sock).unwrap();
            let mut buf = [0u8; 1024];
            let wait = || Some(Instant::now() + Duration::from_secs(20));
            if behavior == TlsBroker::PartOfAnswer {
                tls.read_chunk_with_deadline_cancel(&mut buf, wait(), None).unwrap();
                tls.write_all_with_deadline_cancel(&[0, 0, 0, 100], wait(), None).unwrap();
                tls.flush_with_deadline_cancel(wait(), None).unwrap();
            }
            // Keep the connection open until the client gives up.
            while matches!(tls.read_chunk_with_deadline_cancel(&mut buf, wait(), None), Ok(1..)) {}
        });
        (cfg, client, broker)
    }

    /// Only decrypted data shows that a TLS broker works. One that goes silent during or after the
    /// TLS handshake is down, although it has sent handshake messages and session tickets.
    #[test]
    fn kafka_tls_broker_without_any_data_is_down() {
        let limits = KafkaCallLimits::from_timeout_ms(100);
        let call = |behavior, login: bool| -> KafkaCallFailure {
            let (mut cfg, tls_cfg, broker) = silent_tls_broker(behavior);
            if login {
                cfg.sasl_plain = Some(KafkaSaslPlain {
                    username: "user".into(),
                    password: SecretString::new("password"),
                });
            }
            let pool = KafkaSessionPool::new();
            let started = Instant::now();
            let failure =
                match KafkaWireClient::connect_for_source(&cfg, Some(&tls_cfg), limits, Some(&pool))
                {
                    Err(failure) => failure,
                    Ok(mut client) => {
                        let err = client.metadata(None).unwrap_err();
                        assert!(client.unfinished);
                        client.call_failure(&cfg.broker, err)
                    }
                };
            assert!(matches!(failure.err, DbError::Timeout(_)), "{}", failure.err);
            assert!(started.elapsed() < Duration::from_secs(10));
            broker.join().unwrap();
            if let Some(down) = &failure.down_broker {
                assert_eq!(*down, cfg.broker);
            }
            failure
        };
        std::thread::scope(|scope| {
            for (behavior, login, down) in [
                (TlsBroker::PartOfHandshake, false, true),
                (TlsBroker::Handshake, true, true),
                (TlsBroker::Handshake, false, true),
                (TlsBroker::PartOfAnswer, true, false),
                (TlsBroker::PartOfAnswer, false, false),
            ] {
                let call = &call;
                scope.spawn(move || {
                    assert_eq!(call(behavior, login).down_broker.is_some(), down, "{login}");
                });
            }
        });
    }

    fn pool_test_cfg(broker: &str, client_id: &str) -> KafkaClientConfig {
        KafkaClientConfig {
            broker: broker.into(),
            client_id: client_id.into(),
            allow_private_endpoints_for_test: true,
            ..KafkaClientConfig::default()
        }
    }

    #[test]
    fn kafka_pool_gives_a_connection_only_to_its_own_source_and_only_when_usable() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let broker = listener.local_addr().unwrap().to_string();
        let (cfg_a, cfg_b) = (pool_test_cfg(&broker, "a"), pool_test_cfg(&broker, "b"));
        let connect = || {
            let stream = MaybeTlsStream::Plain(std::net::TcpStream::connect(&broker).unwrap());
            (KafkaWireClient::from_stream(stream, "a"), listener.accept().unwrap())
        };
        let pool = KafkaSessionPool::new();
        let (client, _peer) = connect();
        pool.checkin(&cfg_a, client);
        assert!(pool.take_idle(&cfg_b).is_none(), "the connection belongs to source a");
        let client = pool.take_idle(&cfg_a).expect("source a must get its connection back");
        assert_eq!(client.client_id, "a");

        // The answer to an earlier request may still arrive on this connection.
        let mut late = client;
        late.set_call_limits(Some(KafkaCallLimits {
            deadline: Some(Instant::now() + Duration::from_millis(50)),
            ..KafkaCallLimits::from_timeout_ms(100)
        }));
        assert!(matches!(late.metadata(None), Err(DbError::Timeout(_))));
        assert!(matches!(late.metadata(None), Err(DbError::Io(_))));
        pool.checkin(&cfg_a, late);
        assert_eq!(pool.idle_bucket_count(), 0);

        // Dropping one source closes its own connections only.
        let ((client_a, _peer_a), (client_b, _peer_b)) = (connect(), connect());
        pool.checkin(&cfg_a, client_a);
        pool.checkin(&cfg_b, client_b);
        pool.clear_source_state("a", &[], &[]);
        assert!(pool.take_idle(&cfg_a).is_none());
        assert!(pool.take_idle(&cfg_b).is_some());
    }

    /// The mark of a broker stays while a live source uses the broker, whether the source has it in
    /// its own list or found it as a leader or as the coordinator of its group.
    #[test]
    fn kafka_broker_mark_stays_while_a_live_source_uses_the_broker() {
        let (down, seed) = ("127.0.0.1:19101", "127.0.0.1:19102");
        let seeds = vec![seed.to_string()];
        let cfg = pool_test_cfg(seed, "live");
        let clear = |pool: &KafkaSessionPool, live: &[Vec<String>]| {
            let _ = pool.note_broker_unreachable(down, "refused".into());
            pool.clear_source_state("dropped", &[down.to_string()], live);
            pool.check_broker_backoff(down).is_none()
        };

        let pool = KafkaSessionPool::new();
        assert!(clear(&pool, &[]));
        assert!(clear(&pool, std::slice::from_ref(&seeds)));
        assert!(!clear(&pool, &[seeds.clone(), vec![down.to_string()]]));

        let route = TopicRouteSnapshot {
            fetched_at: Instant::now(),
            supports_metadata: true,
            partitions: vec![0],
            leaders: HashMap::from([(0, down.to_string())]),
        };
        let key = (seeds.clone(), "topic".to_string(), KafkaPoolScopeKey::from_cfg(&cfg));
        pool.meta_cache.write().unwrap().insert(key, route);
        assert!(!clear(&pool, std::slice::from_ref(&seeds)), "leader of a live source");
        assert!(clear(&pool, &[]), "the cached leader belongs to no live source");

        let pool = KafkaSessionPool::new();
        let coordinator = KafkaCoordinator {
            node_id: 1,
            host: "127.0.0.1".into(),
            port: 19101,
        };
        pool.cache_coordinator(&seeds, "group", &cfg, coordinator);
        assert!(!clear(&pool, std::slice::from_ref(&seeds)), "coordinator of a live source");
        assert!(clear(&pool, &[]));
    }

    #[test]
    fn kafka_lookups_share_the_time_limit_of_a_commit() {
        let now = Instant::now();
        let commit = |secs| KafkaCallLimits {
            deadline: Some(now + Duration::from_secs(secs)),
            ..KafkaCallLimits::from_timeout_ms(10_000)
        };
        let share = |secs, calls| {
            let end = commit(secs).share_of(calls).deadline.unwrap();
            end.duration_since(now).as_secs_f64()
        };
        assert!((share(9, 3) - 3.0).abs() < 0.5);
        assert!((share(9, 1) - 9.0).abs() < 0.5);
        // Never shorter than the least full try, and never longer than the common end.
        assert!((share(9, 100) - 1.5).abs() < 0.5);
        assert!((share(1, 3) - 1.0).abs() < 0.1);
        // Without a common end, every call has its own full try.
        assert!(KafkaCallLimits::from_timeout_ms(500).share_of(3).deadline.is_none());
    }
}
