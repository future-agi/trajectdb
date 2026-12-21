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

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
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
    connect_validated_stream, load_sealed_envelope, parse_host_port, save_sealed_envelope,
    validate_endpoint_host_syntax_and_policy, NetworkEndpointPolicy, SecretString,
    MAX_STREAMING_STATE_FILE_BYTES,
};

/// Hard upper bound on any single Kafka request or response wire frame (16 MiB).
pub const MAX_KAFKA_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound on any Kafka wire array length to prevent OOM bombs.
pub const MAX_KAFKA_ARRAY_LEN: usize = 100_000;
/// Hard upper bound on records decoded from a single Kafka RecordBatch.
pub const MAX_KAFKA_RECORDS_PER_BATCH: usize = 100_000;

/// Hard upper bound on a single NATS control line (64 KiB).
pub const MAX_NATS_LINE_BYTES: usize = 64 * 1024;
/// Hard upper bound on a single NATS message payload (16 MiB).
pub const MAX_NATS_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound on non-data control frames consumed within a single NATS read operation.
pub const MAX_NATS_NON_DATA_FRAMES: usize = 64;

/// Binary magic header for durable offset checkpoint & stream source state (`TSOF01`).
pub const OFFSET_STORE_MAGIC: &[u8; 6] = b"TSOF01";
const OFFSET_STORE_AAD: &[u8] = b"trajectdb.streaming.offsets.v1";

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

fn derive_deterministic_stream_span_id(
    domain: &[u8],
    source_id: &str,
    partition: i32,
    seq_or_offset: u64,
    sub_idx: usize,
) -> crate::model::ids::SpanId {
    let mut buf = Vec::with_capacity(domain.len() + source_id.len() + 24);
    buf.extend_from_slice(domain);
    buf.push(0);
    buf.extend_from_slice(source_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&partition.to_le_bytes());
    buf.extend_from_slice(&seq_or_offset.to_le_bytes());
    buf.extend_from_slice(&(sub_idx as u64).to_le_bytes());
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
) -> crate::model::ids::TraceId {
    let mut buf = Vec::with_capacity(domain.len() + source_id.len() + 24);
    buf.extend_from_slice(domain);
    buf.push(1);
    buf.extend_from_slice(source_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&partition.to_le_bytes());
    buf.extend_from_slice(&seq_or_offset.to_le_bytes());
    buf.extend_from_slice(&(sub_idx as u64).to_le_bytes());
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
            isolation_level: 0,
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
    pub records: Vec<KafkaRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaProducePartitionResponse {
    pub topic: String,
    pub partition: i32,
    pub error_code: i16,
    pub base_offset: i64,
    pub log_append_time_ms: i64,
}

/// Pure-Rust zero-crate Apache Kafka / Redpanda binary wire protocol client.
pub struct KafkaWireClient {
    stream: MaybeTlsStream,
    client_id: String,
    next_corr_id: i32,
}

impl KafkaWireClient {
    /// Connect to a Kafka/Redpanda broker over SSRF-validated TCP or TLS 1.3 and optionally
    /// authenticate via SASL PLAIN (`SaslHandshake` + `SaslAuthenticate`).
    pub fn connect(
        cfg: &KafkaClientConfig,
        tls_cfg: Option<&TlsClientConfig>,
    ) -> Result<Self> {
        let (host, port) = parse_host_port(&cfg.broker, Some(9092))?;
        let policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: cfg.allow_private_endpoints_for_test,
        };
        let stream = connect_validated_stream(
            &host,
            port,
            cfg.use_tls,
            cfg.tls_server_name.as_deref(),
            tls_cfg,
            Duration::from_millis(cfg.timeout_ms.max(100)),
            &policy,
        )?;
        let mut client = Self {
            stream,
            client_id: if cfg.client_id.is_empty() {
                "trajectdb".into()
            } else {
                cfg.client_id.clone()
            },
            next_corr_id: 1,
        };
        if let Some(ref creds) = cfg.sasl_plain {
            let mechs = client.sasl_handshake("PLAIN")?;
            if !mechs.iter().any(|m| m.eq_ignore_ascii_case("PLAIN")) {
                return Err(DbError::PermissionDenied(format!(
                    "Kafka broker does not advertise SASL/PLAIN (supported: {:?})",
                    mechs
                )));
            }
            client.sasl_authenticate_plain(creds)?;
        }
        Ok(client)
    }

    /// Wrap an already-connected `MaybeTlsStream` (useful for unit tests).
    pub fn from_stream(stream: MaybeTlsStream, client_id: impl Into<String>) -> Self {
        Self {
            stream,
            client_id: client_id.into(),
            next_corr_id: 1,
        }
    }

    fn send_request_only(
        &mut self,
        api_key: i16,
        api_version: i16,
        body: &[u8],
        zeroize_frame: bool,
    ) -> Result<i32> {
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
            .write_all(&len_prefix)
            .and_then(|()| self.stream.write_all(&payload))
            .and_then(|()| self.stream.flush());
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
        let corr_id = self.send_request_only(api_key, api_version, body, zeroize_frame)?;

        let mut resp_len_buf = [0u8; 4];
        self.stream.read_exact(&mut resp_len_buf)?;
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
        self.stream.read_exact(&mut resp)?;
        let resp_corr = i32::from_be_bytes(resp[0..4].try_into().unwrap());
        if resp_corr != corr_id {
            return Err(DbError::Codec(format!(
                "Kafka correlation_id mismatch: expected {corr_id}, got {resp_corr}"
            )));
        }
        Ok(resp[4..].to_vec())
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
        let mut w = KafkaWireWriter::new();
        w.write_i32(-1); // replica_id
        w.write_i32(1); // 1 topic
        w.write_string(topic)?;
        w.write_i32(1); // 1 partition
        w.write_i32(partition);
        w.write_i64(timestamp);

        let resp = self.send_rpc(KAFKA_API_LIST_OFFSETS, 1, w.as_slice(), false)?;
        let mut r = KafkaWireReader::new(&resp);
        let t_count = r.read_array_len()?;
        for _ in 0..t_count {
            let t_name = r.read_string()?;
            let p_count = r.read_array_len()?;
            for _ in 0..p_count {
                let p_idx = r.read_i32()?;
                let error_code = r.read_i16()?;
                let _ts = r.read_i64()?;
                let offset = r.read_i64()?;
                if t_name == topic && p_idx == partition {
                    if error_code != 0 {
                        return Err(DbError::Http(format!(
                            "Kafka ListOffsets error_code={error_code} for {topic}[{partition}]"
                        )));
                    }
                    return Ok(offset);
                }
            }
        }
        Err(DbError::NotFound(format!(
            "Kafka ListOffsets missing response for {topic}[{partition}]"
        )))
    }

    /// `Fetch` (API key `1`, v4 or v11) — parses both MessageSet v0/v1 and RecordBatch v2 (CRC32C).
    pub fn fetch(&mut self, req: &KafkaFetchRequest) -> Result<KafkaFetchResponse> {
        let ver = match req.api_version {
            4 | 11 => req.api_version,
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "Kafka Fetch supports v4 or v11, got v{other}"
                )));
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
        w.write_string(&req.topic)?;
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
            w.write_string("")?; // rack_id
        }

        let resp = self.send_rpc(KAFKA_API_FETCH, ver, w.as_slice(), false)?;
        let mut r = KafkaWireReader::new(&resp);
        let throttle_time_ms = r.read_i32()?;
        if ver == 11 {
            let top_err = r.read_i16()?;
            let _session_id = r.read_i32()?;
            if top_err != 0 {
                return Err(DbError::Http(format!(
                    "Kafka Fetch v11 top-level error_code={top_err}"
                )));
            }
        }
        let t_count = r.read_array_len()?;
        for _ in 0..t_count {
            let t_name = r.read_string()?;
            let p_count = r.read_array_len()?;
            for _ in 0..p_count {
                let p_idx = r.read_i32()?;
                let error_code = r.read_i16()?;
                let high_watermark = r.read_i64()?;
                let last_stable_offset = r.read_i64()?;
                if ver == 11 {
                    let _log_start_offset = r.read_i64()?;
                }
                let aborted_n = r.read_array_len()?;
                for _ in 0..aborted_n {
                    let _prod_id = r.read_i64()?;
                    let _first_off = r.read_i64()?;
                }
                if ver == 11 {
                    let _preferred_read_replica = r.read_i32()?;
                }
                let record_bytes = r.read_nullable_bytes()?;
                if t_name == req.topic && p_idx == req.partition {
                    if error_code != 0 {
                        return Err(DbError::Http(format!(
                            "Kafka Fetch error_code={error_code} for {}[{}]",
                            req.topic, req.partition
                        )));
                    }
                    let records = match record_bytes {
                        Some(ref raw) if !raw.is_empty() => decode_record_batches(raw)?,
                        _ => Vec::new(),
                    };
                    return Ok(KafkaFetchResponse {
                        throttle_time_ms,
                        topic: t_name,
                        partition: p_idx,
                        error_code,
                        high_watermark,
                        last_stable_offset,
                        records,
                    });
                }
            }
        }
        Err(DbError::NotFound(format!(
            "Kafka Fetch missing response for {}[{}]",
            req.topic, req.partition
        )))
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
        self.produce_with_version(3, topic, partition, acks, timeout_ms, records)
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
        let mut w = KafkaWireWriter::with_capacity(64 + topic.len() + batch.len());
        w.write_nullable_string(None)?; // transactional_id
        w.write_i16(acks);
        w.write_i32(timeout_ms.max(100));
        w.write_i32(1); // 1 topic
        w.write_string(topic)?;
        w.write_i32(1); // 1 partition
        w.write_i32(partition);
        w.write_nullable_bytes(Some(&batch))?;

        // Per Kafka wire protocol, acks=0 produces no broker response frame.
        if acks == 0 {
            self.send_request_only(KAFKA_API_PRODUCE, api_version, w.as_slice(), false)?;
            return Ok(KafkaProducePartitionResponse {
                topic: topic.to_string(),
                partition,
                error_code: 0,
                base_offset: -1,
                log_append_time_ms: -1,
            });
        }

        let resp = self.send_rpc(KAFKA_API_PRODUCE, api_version, w.as_slice(), false)?;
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
        let mut w = KafkaWireWriter::new();
        w.write_string(mechanism)?;
        let resp = self.send_rpc(KAFKA_API_SASL_HANDSHAKE, 1, w.as_slice(), false)?;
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
        let resp_res = self.send_rpc(KAFKA_API_SASL_AUTHENTICATE, 1, &body, true);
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
}

fn find_coordinator_with_retries(
    bootstrap_client: &mut KafkaWireClient,
    ctx: &CoordinatorConnectCtx<'_>,
    group_id: &str,
) -> Result<KafkaCoordinator> {
    let mut last_err: Option<DbError> = None;
    for attempt in 0..KAFKA_COORDINATOR_MAX_ATTEMPTS {
        match bootstrap_client.find_coordinator_with_code(group_id) {
            Ok(coord) => return Ok(coord),
            Err((Some(code), err)) if is_retryable_coordinator_error(code) => {
                last_err = Some(err);
            }
            Err((Some(_), err)) => return Err(err),
            Err((None, err)) => {
                last_err = Some(err);
                let mut found_retryable = false;
                for alt_broker in ctx.brokers.iter().skip(1) {
                    let mut alt_cfg = ctx.base_cfg.clone();
                    alt_cfg.broker = alt_broker.clone();
                    match KafkaWireClient::connect(&alt_cfg, ctx.tls_cfg) {
                        Ok(mut alt_client) => {
                            match alt_client.find_coordinator_with_code(group_id) {
                                Ok(coord) => return Ok(coord),
                                Err((Some(code), e)) if is_retryable_coordinator_error(code) => {
                                    last_err = Some(e);
                                    found_retryable = true;
                                }
                                Err((Some(_), e)) => return Err(e),
                                Err((None, e)) => {
                                    last_err = Some(e);
                                }
                            }
                        }
                        Err(e) => {
                            last_err = Some(e);
                        }
                    }
                }
                if !found_retryable
                    && !matches!(
                        last_err,
                        Some(DbError::Io(_) | DbError::Timeout(_) | DbError::Http(_))
                    )
                    && let Some(err) = last_err
                {
                    return Err(err);
                }
                if attempt + 1 < KAFKA_COORDINATOR_MAX_ATTEMPTS
                    && let Ok(reconnected) = KafkaWireClient::connect(ctx.base_cfg, ctx.tls_cfg)
                {
                    *bootstrap_client = reconnected;
                }
            }
        }
        if attempt + 1 < KAFKA_COORDINATOR_MAX_ATTEMPTS {
            let delay = KAFKA_COORDINATOR_BACKOFF_MS
                [attempt.min(KAFKA_COORDINATOR_BACKOFF_MS.len() - 1)];
            std::thread::sleep(Duration::from_millis(delay));
        }
    }
    Err(last_err.unwrap_or_else(|| {
        DbError::Http(format!(
            "Kafka FindCoordinator failed for group '{group_id}' after {KAFKA_COORDINATOR_MAX_ATTEMPTS} attempts"
        ))
    }))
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
        ctx: &CoordinatorConnectCtx<'_>,
        group_id: &str,
        force_refresh: bool,
    ) -> Result<()> {
        if !force_refresh && self.uses_bootstrap.is_some() {
            return Ok(());
        }
        let coord = find_coordinator_with_retries(bootstrap_client, ctx, group_id)?;
        let coord_port = u16::try_from(coord.port).map_err(|_| {
            DbError::Codec(format!(
                "Kafka FindCoordinator returned out-of-range port {}",
                coord.port
            ))
        })?;
        let endpoint = (normalize_kafka_host(&coord.host), coord_port);
        if endpoint == self.base_endpoint {
            self.dedicated = None;
            self.uses_bootstrap = Some(true);
            return Ok(());
        }
        if let Some((ref cur_ep, _)) = self.dedicated
            && *cur_ep == endpoint
        {
            self.uses_bootstrap = Some(false);
            return Ok(());
        }
        let mut coord_cfg = ctx.base_cfg.clone();
        coord_cfg.broker = format_kafka_host_port(&coord.host, coord_port);
        let coord_client = KafkaWireClient::connect(&coord_cfg, ctx.tls_cfg)?;
        self.dedicated = Some((endpoint, coord_client));
        self.uses_bootstrap = Some(false);
        Ok(())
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
        ctx: &CoordinatorConnectCtx<'_>,
        group_id: &str,
        topic: &str,
        partitions: &[i32],
    ) -> Result<BTreeMap<i32, i64>> {
        let mut force_refresh = false;
        let mut last_err: Option<DbError> = None;
        for attempt in 0..KAFKA_COORDINATOR_MAX_ATTEMPTS {
            self.ensure_connected(bootstrap_client, ctx, group_id, force_refresh)?;
            match self
                .client_mut(bootstrap_client)
                .offset_fetch_with_code(group_id, topic, partitions)
            {
                Ok(offsets) => return Ok(offsets),
                Err((Some(code), err)) if is_retryable_coordinator_error(code) => {
                    last_err = Some(err);
                    force_refresh = true;
                    if attempt + 1 < KAFKA_COORDINATOR_MAX_ATTEMPTS {
                        let delay = KAFKA_COORDINATOR_BACKOFF_MS
                            [attempt.min(KAFKA_COORDINATOR_BACKOFF_MS.len() - 1)];
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                }
                Err((_, err)) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            DbError::Http(format!(
                "Kafka OffsetFetch failed for group '{group_id}' after {KAFKA_COORDINATOR_MAX_ATTEMPTS} attempts"
            ))
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn offset_commit_with_retry(
        &mut self,
        bootstrap_client: &mut KafkaWireClient,
        ctx: &CoordinatorConnectCtx<'_>,
        group_id: &str,
        topic: &str,
        partition: i32,
        committed_offset: i64,
        metadata: Option<&str>,
    ) -> Result<()> {
        let mut force_refresh = false;
        let mut last_err: Option<DbError> = None;
        for attempt in 0..KAFKA_COORDINATOR_MAX_ATTEMPTS {
            self.ensure_connected(bootstrap_client, ctx, group_id, force_refresh)?;
            match self.client_mut(bootstrap_client).offset_commit_with_code(
                group_id,
                topic,
                partition,
                committed_offset,
                metadata,
            ) {
                Ok(()) => return Ok(()),
                Err((Some(code), err)) if is_retryable_coordinator_error(code) => {
                    last_err = Some(err);
                    force_refresh = true;
                    if attempt + 1 < KAFKA_COORDINATOR_MAX_ATTEMPTS {
                        let delay = KAFKA_COORDINATOR_BACKOFF_MS
                            [attempt.min(KAFKA_COORDINATOR_BACKOFF_MS.len() - 1)];
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                }
                Err((_, err)) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            DbError::Http(format!(
                "Kafka OffsetCommit failed for group '{group_id}' after {KAFKA_COORDINATOR_MAX_ATTEMPTS} attempts"
            ))
        }))
    }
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
        let (host, port) = parse_host_port(&cfg.addr, Some(4222))?;
        let policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: cfg.allow_private_endpoints_for_test,
        };
        let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
        let deadline = Instant::now() + timeout;
        let stream = connect_validated_stream(
            &host,
            port,
            cfg.use_tls,
            cfg.tls_server_name.as_deref(),
            tls_cfg,
            timeout,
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
        let info_line = client.read_line_with_deadline(deadline)?;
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
            .write_all(&connect_wire)
            .and_then(|()| client.stream.flush());
        if has_secret {
            zeroize_bytes(&mut connect_wire);
        }
        write_res?;

        // 3. PING / PONG verification within connect deadline
        client.ping_with_deadline(deadline)?;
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

    fn fill_buf_with_deadline(&mut self, deadline: Instant) -> Result<usize> {
        let Some(rem) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(DbError::Timeout("NATS read deadline exceeded".into()));
        };
        let _ = self.stream.set_read_timeout(Some(rem));
        self.compact_buf();
        let mut chunk = [0u8; 4096];
        match self.stream.read(&mut chunk) {
            Ok(n) => {
                if n > 0 {
                    self.read_buf.extend_from_slice(&chunk[..n]);
                }
                Ok(n)
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                Err(DbError::Timeout("NATS read timed out".into()))
            }
            Err(e) => Err(DbError::Io(e)),
        }
    }

    fn read_line_with_deadline(&mut self, deadline: Instant) -> Result<String> {
        loop {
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
            let n = self.fill_buf_with_deadline(deadline)?;
            if n == 0 {
                return Err(DbError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "NATS server closed connection while reading line",
                )));
            }
        }
    }

    fn read_exact_bytes_with_deadline(&mut self, len: usize, deadline: Instant) -> Result<Vec<u8>> {
        if len > MAX_NATS_PAYLOAD_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "NATS payload ({len} bytes) exceeds MAX_NATS_PAYLOAD_BYTES"
            )));
        }
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let avail = self.read_buf.len().saturating_sub(self.read_pos);
            if avail > 0 {
                let take = avail.min(len - out.len());
                out.extend_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
                self.read_pos += take;
            } else {
                let n = self.fill_buf_with_deadline(deadline)?;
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

    fn consume_crlf_with_deadline(&mut self, deadline: Instant) -> Result<()> {
        let crlf = self.read_exact_bytes_with_deadline(2, deadline)?;
        if crlf != b"\r\n" {
            return Err(DbError::Codec("expected CRLF terminator after NATS payload".into()));
        }
        Ok(())
    }

    /// Send `PING\r\n` and wait for `PONG\r\n` (ensuring server processed prior commands).
    pub fn ping(&mut self) -> Result<()> {
        let deadline = Instant::now() + self.timeout;
        self.ping_with_deadline(deadline)
    }

    fn ping_with_deadline(&mut self, deadline: Instant) -> Result<()> {
        self.stream.write_all(b"PING\r\n")?;
        self.stream.flush()?;
        let mut non_pong_frames = 0usize;
        loop {
            if Instant::now() >= deadline {
                return Err(DbError::Timeout("NATS PING deadline exceeded".into()));
            }
            let line = self.read_line_with_deadline(deadline)?;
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
                self.stream.write_all(b"PONG\r\n")?;
                self.stream.flush()?;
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
        self.stream.write_all(header.as_bytes())?;
        self.stream.write_all(payload)?;
        self.stream.write_all(b"\r\n")?;
        self.stream.flush()?;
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
        self.stream.write_all(cmd.as_bytes())?;
        self.stream.write_all(hdr_bytes)?;
        self.stream.write_all(payload)?;
        self.stream.write_all(b"\r\n")?;
        self.stream.flush()?;
        Ok(())
    }

    /// Subscribe to `subject` (with optional `queue_group`), returning the assigned `sid`.
    pub fn subscribe(&mut self, subject: &str, queue_group: Option<&str>) -> Result<String> {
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
        self.stream.write_all(cmd.as_bytes())?;
        self.stream.flush()?;
        Ok(sid)
    }

    /// Unsubscribe `sid` (immediately or after `max_msgs`).
    pub fn unsubscribe(&mut self, sid: &str, max_msgs: Option<u64>) -> Result<()> {
        validate_nats_token("sid", sid)?;
        let cmd = match max_msgs {
            Some(m) => format!("UNSUB {sid} {m}\r\n"),
            None => format!("UNSUB {sid}\r\n"),
        };
        self.stream.write_all(cmd.as_bytes())?;
        self.stream.flush()?;
        Ok(())
    }

    /// Read the next `MSG` or `HMSG` frame (auto-answering server `PING`s, skipping `+OK`).
    /// Returns `Ok(None)` cleanly on socket read timeout / wall-clock deadline.
    pub fn next_message(&mut self) -> Result<Option<NatsMessage>> {
        let deadline = Instant::now() + self.timeout;
        self.next_message_with_deadline(deadline)
    }

    fn next_message_with_deadline(&mut self, deadline: Instant) -> Result<Option<NatsMessage>> {
        let mut non_data_frames = 0usize;
        loop {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            let line = match self.read_line_with_deadline(deadline) {
                Ok(l) => l,
                Err(DbError::Timeout(_)) => return Ok(None),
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
                self.stream.write_all(b"PONG\r\n")?;
                self.stream.flush()?;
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
                let payload = self.read_exact_bytes_with_deadline(nbytes, deadline)?;
                self.consume_crlf_with_deadline(deadline)?;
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
                let raw = self.read_exact_bytes_with_deadline(total_len, deadline)?;
                self.consume_crlf_with_deadline(deadline)?;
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
        validate_nats_publish_subject("subject", subject)?;
        let deadline = Instant::now() + self.timeout;
        let inbox = Self::next_inbox();
        let sid = self.subscribe(&inbox, None)?;
        self.unsubscribe(&sid, Some(1))?;
        match headers {
            Some(h) if !h.is_empty() => {
                self.publish_with_headers(subject, Some(&inbox), h, payload)?;
            }
            _ => {
                self.publish(subject, Some(&inbox), payload)?;
            }
        }
        let mut skipped_non_matching = 0usize;
        loop {
            if Instant::now() >= deadline {
                return Err(DbError::Timeout(format!(
                    "timed out waiting for NATS JetStream PubAck on '{subject}'"
                )));
            }
            let Some(msg) = self.next_message_with_deadline(deadline)? else {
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
/// multi-span messages accurately — `TRA-4`).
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
            // for LWW key isolation while keeping bare `tenant_scope()` unchanged (`TRA-13`).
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
}

const MAX_OUT_OF_ORDER_SEEN: usize = 65_536;

impl PartitionCheckpoint {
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
        entry.records_consumed = entry.records_consumed.saturating_add(records_delta);
        entry.updated_ns = now;
        entry.next_offset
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
                let partitions = v
                    .get("partitions")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_i64().map(|p| p as i32))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_else(|| vec![0]);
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
    /// `allow_private_endpoints_for_test = true` onto the catalog entry (`TRA-4`).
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

/// Catalog managing configured Kafka/NATS JetStream ingestion sources together with their
/// durable KMS-encrypted [`OffsetCheckpointStore`].
#[derive(Debug, Clone, Default)]
pub struct StreamSourceCatalog {
    sources: BTreeMap<String, Arc<StreamSourceDef>>,
    // Runtime failures belong to the exact registration and partition. Keep
    // them under the catalog lock, never under a second lock in reverse order.
    poll_errors: BTreeMap<(String, i32), String>,
    checkpoints: OffsetCheckpointStore,
}

impl StreamSourceCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_source(&mut self, def: StreamSourceDef) -> Result<()> {
        self.register_source_with_runtime_policy(def, false)
    }

    pub fn register_source_with_runtime_policy(
        &mut self,
        def: StreamSourceDef,
        allow_private_runtime: bool,
    ) -> Result<()> {
        def.validate_with_runtime_policy(allow_private_runtime)?;
        if let Some(existing) = self.sources.get(&def.source_id)
            && existing.tenant_id != def.tenant_id
        {
            return Err(DbError::PermissionDenied(format!(
                "stream source '{}' already exists under a different tenant",
                def.source_id
            )));
        }
        self.poll_errors.retain(|(id, _), _| id != &def.source_id);
        self.sources.insert(def.source_id.clone(), Arc::new(def));
        Ok(())
    }

    pub fn remove_source(&mut self, source_id: &str) -> bool {
        let removed = self.sources.remove(source_id).is_some();
        self.poll_errors.retain(|(id, _), _| id != source_id);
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

    pub(crate) fn status(&self, source: &StreamSourceDef) -> JsonValue {
        let mut json = source.to_json();
        let JsonValue::Object(ref mut obj) = json else { return json };
        let parts: &[i32] = match &source.kind {
            StreamSourceKind::Kafka { partitions, .. } if !partitions.is_empty() => partitions,
            _ => &[0],
        };
        let mut skipped = 0u64;
        let mut latest_skip = None;
        let mut latest_skip_ns = 0;
        let mut failure = None;
        let mut statuses = Vec::new();
        for &part in parts {
            let cp = self.checkpoints.get(&source.source_id, part);
            let stalled = self.poll_errors.get(&(source.source_id.clone(), part));
            let mut status = BTreeMap::new();
            let count = cp.map_or(0, |c| c.skipped_count);
            skipped = skipped.saturating_add(count);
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
            if let Some(error) = stalled {
                failure = Some(error);
            }
            let error = stalled.or_else(|| cp.and_then(|c| c.last_decode_error.as_ref()));
            status.insert("partition".into(), JsonValue::Int(part as i64));
            status.insert("skipped_count".into(), JsonValue::Int(count as i64));
            status.insert("stalled".into(), JsonValue::Bool(stalled.is_some()));
            status.insert("last_error".into(), error.cloned().map_or(JsonValue::Null, JsonValue::String));
            statuses.push(JsonValue::Object(status));
        }
        obj.insert("partition_status".into(), JsonValue::Array(statuses));
        obj.insert("skipped_count".into(), JsonValue::Int(skipped as i64));
        obj.insert("stalled".into(), JsonValue::Bool(failure.is_some()));
        let error = failure.or(latest_skip).cloned().map_or(JsonValue::Null, JsonValue::String);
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

    pub(crate) fn save_to_path_with_checkpoints(
        &self,
        path: &Path,
        keyring: Option<&KeyRing>,
        checkpoints: &OffsetCheckpointStore,
        before_publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let has_secrets = self.contains_secrets();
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
        res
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
            let checkpoints = match val.get("checkpoints") {
                Some(cp) => OffsetCheckpointStore::from_json(cp)?,
                None => OffsetCheckpointStore::new(),
            };
            Ok(Self {
                sources,
                checkpoints,
                poll_errors: BTreeMap::new(),
            })
        })();
        zeroize_bytes(&mut raw);
        parsed
    }

    /// Merge updated partition checkpoints for a single `source_id` from an off-lock worker poll.
    pub fn merge_source_checkpoints(&mut self, source_id: &str, other: &OffsetCheckpointStore) {
        for ((sid, part), cp) in other.all() {
            if sid == source_id {
                self.checkpoints
                    .checkpoints
                    .insert((sid.clone(), *part), cp.clone());
            }
        }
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
            source_id, partition, max_bytes, tls_cfg, commit_immediately, ingest_fn,
            |catalog, staged, acknowledge| match persist_path {
                Some(path) => catalog.save_to_path_with_checkpoints(path, keyring, staged, acknowledge),
                None => acknowledge(),
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn poll_kafka_staged<F, P>(
        &mut self,
        source_id: &str,
        partition: i32,
        max_bytes: i32,
        tls_cfg: Option<&TlsClientConfig>,
        commit_immediately: bool,
        ingest_fn: F,
        persist: P,
    ) -> Result<KafkaPollBatch>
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

        let broker = brokers
            .first()
            .ok_or_else(|| DbError::InvalidArgument("Kafka source has no brokers".into()))?;
        let cfg = KafkaClientConfig {
            broker: broker.clone(),
            client_id: format!("trajectdb-{source_id}"),
            use_tls: *use_tls,
            tls_server_name: tls_server_name.clone(),
            sasl_plain: sasl_plain.clone(),
            timeout_ms: *timeout_ms,
            allow_private_endpoints_for_test: *allow_private_endpoints_for_test,
        };
        let mut client = KafkaWireClient::connect(&cfg, tls_cfg)?;
        let coord_ctx = CoordinatorConnectCtx {
            brokers,
            base_cfg: &cfg,
            tls_cfg,
        };
        let mut coordinator = KafkaCoordinatorSession::new(&cfg)?;

        let fetch_offset = match self.checkpoints.next_offset(source_id, partition) {
            Some(off) => off as i64,
            None => {
                // Propagate `OffsetFetch` errors fail-closed (never silently reset to EARLIEST on
                // broker/network errors); only fall back to EARLIEST when the group has no
                // committed offset (`-1` / absent).
                let fetched = coordinator.offset_fetch_with_retry(
                    &mut client,
                    &coord_ctx,
                    consumer_group,
                    topic,
                    &[partition],
                )?;
                match fetched.get(&partition).copied() {
                    Some(off) if off >= 0 => off,
                    _ => client.list_offsets(topic, partition, KAFKA_OFFSET_EARLIEST)?,
                }
            }
        };

        let mut req = KafkaFetchRequest::new(topic.clone(), partition, fetch_offset);
        req.max_bytes = max_bytes.max(1024);
        let resp = client.fetch(&req)?;

        let mut spans = Vec::new();
        let mut duplicates_skipped = 0usize;
        let mut highest_offset: Option<u64> = None;
        let mut highest_ts_ns: u64 = 0;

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
                        );
                    }
                    if !had_explicit_trace || sp.trace_id == crate::model::ids::TraceId::ZERO {
                        sp.trace_id = derive_deterministic_stream_trace_id(
                            b"tdb-kafka-trace-v1",
                            source_id,
                            partition,
                            off,
                            sub_idx,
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
        ingest_fn(&spans)?;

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
            persist(self, &staged_checkpoints, &mut || {
                coordinator.offset_commit_with_retry(
                    &mut client,
                    &coord_ctx,
                    consumer_group,
                    topic,
                    partition,
                    next_off as i64,
                    Some("trajectdb"),
                )
            })?;
            self.checkpoints = staged_checkpoints;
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

    #[allow(clippy::too_many_arguments)]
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

        // Stage successful messages and terminal dispositions separately.
        let mut failures = DecodeFailures::default();
        let mut term_replies = Vec::new();
        let mut spans = Vec::new();
        let mut duplicates_skipped = 0usize;
        let mut seen_in_batch: BTreeSet<u64> = BTreeSet::new();
        let mut seqs_to_commit: Vec<(u64, u64, u64)> = Vec::new();
        let mut ack_replies: Vec<String> = Vec::new();
        let mut highest_seq: Option<u64> = None;

        for msg in &msgs {
            let stream_seq = msg.jetstream_meta().map(|m| m.stream_seq);
            let is_duplicate = stream_seq.is_some_and(|seq| {
                !self.checkpoints.should_process(source_id, 0, seq) || !seen_in_batch.insert(seq)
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
                        seqs_to_commit.push((seq, n_spans, msg_highest_ts_ns));
                        highest_seq = Some(highest_seq.map_or(seq, |c| c.max(seq)));
                    }
                }
                Err(error) => {
                    let (Some(seq), Some(reply)) = (stream_seq, &msg.reply_to) else {
                        // Without JetStream metadata we cannot record or retire this message.
                        return Err(error);
                    };
                    failures.record(seq, def.payload_format, error)?;
                    seqs_to_commit.push((seq, 0, 0));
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

        // Phase 3: Stage checkpoint updates on a cloned OffsetCheckpointStore, send +ACKs + PING,
        // persist to disk, and commit staged checkpoints to self.checkpoints ONLY AFTER all succeed.
        let mut staged_checkpoints = self.checkpoints.clone();
        for &(seq, n_spans, msg_ts_ns) in &seqs_to_commit {
            staged_checkpoints.commit_sequence(source_id, 0, seq, 1, n_spans, msg_ts_ns);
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
        if seqs_to_commit.is_empty() {
            acknowledge()?;
        } else {
            persist(self, &staged_checkpoints, &mut acknowledge)?;
            self.checkpoints = staged_checkpoints;
        }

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
