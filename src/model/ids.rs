//! Strongly-typed 128-bit TraceId, 64-bit SpanId, 256-bit BLAKE3 Hash256,
//! and a fast Xoshiro256** PRNG for IDs, HNSW levels, and bootstrap resampling.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::codec::base64::{base64_decode, hex_decode, hex_encode};
use crate::error::{DbError, Result};

/// Internal attribute key storing the exact original non-canonical `span_id`
/// (UUID, ULID, uppercase hex, or arbitrary FutureAGI `ObservationSpan.id`).
/// Omitted completely (zero overhead) for canonical 16-lowercase-hex OpenTelemetry span IDs.
pub const ATTR_RAW_SPAN_ID: &str = "__trajectdb_raw_span_id";
/// Internal attribute key storing the exact original non-canonical `trace_id`
/// (e.g. dashed UUID `550e8400-e29b-41d4-a716-446655440000`, uppercase hex, or arbitrary string).
/// Omitted completely (zero overhead) for canonical 32-lowercase-hex OpenTelemetry trace IDs.
pub const ATTR_RAW_TRACE_ID: &str = "__trajectdb_raw_trace_id";
/// Internal attribute key storing the exact original non-canonical `parent_span_id`.
/// Omitted completely (zero overhead) for canonical 16-lowercase-hex OpenTelemetry parent span IDs.
pub const ATTR_RAW_PARENT_SPAN_ID: &str = "__trajectdb_raw_parent_span_id";
/// Server-stamped internal attribute key recording the writer's enforced RLS tenant scope
/// (canonical `col=val[;col2=val2]` sorted by column name). Clients can NEVER set or
/// spoof this key; it is stripped/rejected on every ingest entrypoint and hidden from public JSON.
pub const ATTR_RLS_TENANT_SCOPE: &str = "__trajectdb_rls_scope";
/// Server-stamped internal attribute key recording the monotonic table clear epoch active when
/// this span was committed. Omitted when no extension column has been cleared (epoch 0).
pub const ATTR_WRITE_EPOCH: &str = "__trajectdb_write_epoch";
/// Server-stamped internal attribute key recording the canonical per-field presence bitmask and
/// explicitly cleared attribute key set for partial span updates. Stripped/rejected on public
/// client ingest, hidden from public JSON, and preserved verbatim across internal replication hops.
pub const ATTR_PARTIAL_MASK: &str = "__trajectdb_partial_mask";
/// Internal attribute key stamped on WAN-received extended-tenant spans so receiver-initiated
/// erasures preserve the original WAN tenant and column even when the receiving region has a
/// different or unset OIDC `tenant_rls_column`. Clients can NEVER set or override this key; it is
/// stripped/rejected on client JSON/OTLP/ClickHouse ingest and coordinator span writes,
/// preserved across trusted internal replication/rebalance/shard export-import hops, and hidden
/// from public JSON.
pub const ATTR_WAN_TENANT_PROVENANCE: &str = "__trajectdb_wan_tenant";
/// Server-stamped internal attribute key on trace-linked auxiliary records (`voice_sessions`,
/// `voice_turns`, `media_tracks`, `media_assets`, `computer_actions`, `sensor_frames`) storing
/// a JSON object of server-verified row-level security column values. Clients can never supply
/// or override this key; it is stripped on client ingest and hidden from public SQL output.
pub const ATTR_LINKED_RLS_STAMP: &str = "__trajectdb_rls_stamp";

/// Internal SQL row-map key carrying a record's dedicated server-stamped RLS policy map
/// (`rls_stamp`) during query evaluation. Populated strictly from the record's top-level
/// `rls_stamp` field (never from `attributes`) and stripped before SQL projection.
pub const ROW_INTERNAL_RLS_STAMP: &str = "__tdb_rls_stamp";

/// Remove the internal server-stamped RLS metadata key from a serialized record's `attributes`
/// object before returning JSON to HTTP, timeline, CDC, or export callers.
pub fn strip_internal_rls_stamp_from_json(
    mut val: crate::codec::json::JsonValue,
) -> crate::codec::json::JsonValue {
    if let crate::codec::json::JsonValue::Object(ref mut map) = val
        && let Some(crate::codec::json::JsonValue::Object(attrs)) = map.get_mut("attributes")
    {
        attrs.remove(ATTR_LINKED_RLS_STAMP);
    }
    val
}

/// Returns `true` when `key` is an internal TrajectDB system attribute key (lossless raw IDs,
/// server-stamped RLS tenant scope, partial span presence/clear mask, or WAN tenant provenance
/// at direct/level-2+ execution) that must be stripped/rejected on client ingest and hidden from
/// public JSON `attributes` output.
/// During level-1 replicated apply (`legacy_wan_tenant_provenance_active()`, forwarded onto scoped
/// worker threads and group-commit fallback commits), `ATTR_WAN_TENANT_PROVENANCE` is left
/// unreserved for mixed-version apply parity with `v1.12.0`.
#[inline]
pub fn is_internal_raw_id_attr(key: &str) -> bool {
    match key {
        ATTR_RAW_SPAN_ID
        | ATTR_RAW_TRACE_ID
        | ATTR_RAW_PARENT_SPAN_ID
        | ATTR_RLS_TENANT_SCOPE
        | ATTR_PARTIAL_MASK => true,
        ATTR_WAN_TENANT_PROVENANCE => {
            !crate::cluster::apply_level::legacy_wan_tenant_provenance_active()
        }
        _ => false,
    }
}

/// Returns `true` when `key` is an internal `spans` attribute that must be hidden from public
/// span output and stripped from client span inputs (all [`is_internal_raw_id_attr`] keys, plus
/// [`ATTR_WRITE_EPOCH`] whenever apply level 2+ write-epoch semantics are active).
///
/// Kept separate from [`is_internal_raw_id_attr`] so custom tables with a user column named
/// `__trajectdb_write_epoch`, background `.tidx` FST indexers, PII redaction, and fulltext
/// indexers while `span_clear_epoch == 0` (level 1) keep exact `v1.12.0` behavior without
/// depending on apply-thread state.
#[inline]
pub fn is_hidden_span_attr(key: &str) -> bool {
    is_internal_raw_id_attr(key)
        || (key == ATTR_WRITE_EPOCH
            && !crate::cluster::apply_level::legacy_spans_clear_epoch_active())
        || (key == ATTR_LINKED_RLS_STAMP
            && !crate::cluster::apply_level::legacy_linked_rls_stamped_rows_active())
}

static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Deterministic / seedable Xoshiro256** PRNG.
#[derive(Debug, Clone)]
pub struct Rng64 {
    s: [u64; 4],
}

impl Rng64 {
    pub fn from_seed(mut seed: u64) -> Self {
        let mut s = [0u64; 4];
        for slot in &mut s {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *slot = z ^ (z >> 31);
        }
        Self { s }
    }

    pub fn from_entropy() -> Self {
        let ctr = ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let t = now_unix_nanos();
        let addr = &ctr as *const u64 as u64;
        Self::from_seed(t ^ ctr.wrapping_mul(0x517C_C1B7_2722_0A95) ^ addr.rotate_left(17))
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let result = (self.s[1].wrapping_mul(5)).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Uniform float in [0.0, 1.0).
    #[inline]
    pub fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    #[inline]
    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TraceId(pub [u8; 16]);

impl TraceId {
    pub const ZERO: Self = Self([0u8; 16]);

    pub fn new_random() -> Self {
        let mut rng = Rng64::from_entropy();
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&rng.next_u64().to_be_bytes());
        b[8..16].copy_from_slice(&rng.next_u64().to_be_bytes());
        if b == [0u8; 16] {
            b[15] = 1;
        }
        Self(b)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let clean = s.trim().replace('-', "");
        let bytes = hex_decode(&clean)?;
        if bytes.len() != 16 {
            return Err(DbError::InvalidArgument(format!(
                "TraceId must be 16 bytes (32 hex chars), got {} bytes",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Accept either 32-char hex OR base64-encoded 16 bytes (OTLP/HTTP JSON) OR arbitrary string hashed into 16 bytes.
    pub fn parse_flexible(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(Self::ZERO);
        }
        if let Ok(id) = Self::from_hex(trimmed) {
            return Ok(id);
        }
        if let Ok(bytes) = base64_decode(trimmed)
            && bytes.len() == 16 {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&bytes);
                return Ok(Self(arr));
            }
        // Deterministically hash non-standard string trace IDs via BLAKE3
        let h = crate::crypto::blake3::hash(trimmed.as_bytes());
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&h[..16]);
        Ok(Self(arr))
    }

    /// Losslessly parse a `TraceId` from canonical 32-lowercase-hex OR any non-canonical string
    /// (dashed UUID `550e8400-e29b-41d4-a716-446655440000`, uppercase hex, base64, ULID, or
    /// arbitrary string).
    ///
    /// Returns `(parsed_id, None)` when `raw` is already canonical 32-lowercase-hex
    /// (`raw == parsed_id.to_hex()`), and `(parsed_id, Some(raw.to_string()))` otherwise.
    pub fn parse_lossless(raw: &str) -> (TraceId, Option<String>) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return (Self::ZERO, None);
        }
        if raw.len() == 32
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && let Ok(id) = Self::from_hex(raw)
        {
            return (id, None);
        }
        let parsed = Self::parse_flexible(trimmed).unwrap_or(Self::ZERO);
        if raw == parsed.to_hex() {
            (parsed, None)
        } else {
            (parsed, Some(raw.to_string()))
        }
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 16]
    }
}

impl fmt::Debug for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TraceId({})", self.to_hex())
    }
}

impl fmt::Display for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SpanId(pub [u8; 8]);

impl SpanId {
    pub const ZERO: Self = Self([0u8; 8]);

    pub fn new_random() -> Self {
        let mut rng = Rng64::from_entropy();
        let mut b = rng.next_u64().to_be_bytes();
        if b == [0u8; 8] {
            b[7] = 1;
        }
        Self(b)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let clean = s.trim().replace('-', "");
        let bytes = hex_decode(&clean)?;
        if bytes.len() != 8 {
            return Err(DbError::InvalidArgument(format!(
                "SpanId must be 8 bytes (16 hex chars), got {} bytes",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    pub fn parse_flexible(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(Self::ZERO);
        }
        if let Ok(id) = Self::from_hex(trimmed) {
            return Ok(id);
        }
        if let Ok(bytes) = base64_decode(trimmed)
            && bytes.len() == 8 {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&bytes);
                return Ok(Self(arr));
            }
        let h = crate::crypto::blake3::hash(trimmed.as_bytes());
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&h[..8]);
        Ok(Self(arr))
    }

    /// Losslessly parse a `SpanId` from canonical 16-lowercase-hex OR any non-canonical string
    /// (dashed UUID, uppercase hex, ULID, base64, or arbitrary FutureAGI `ObservationSpan.id`).
    ///
    /// Returns `(parsed_id, None)` when `raw` is already canonical 16-lowercase-hex
    /// (`raw == parsed_id.to_hex()`), and `(parsed_id, Some(raw.to_string()))` otherwise.
    pub fn parse_lossless(raw: &str) -> (SpanId, Option<String>) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return (Self::ZERO, None);
        }
        if raw.len() == 16
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && let Ok(id) = Self::from_hex(raw)
        {
            return (id, None);
        }
        let parsed = Self::parse_flexible(trimmed).unwrap_or(Self::ZERO);
        if raw == parsed.to_hex() {
            (parsed, None)
        } else {
            (parsed, Some(raw.to_string()))
        }
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 8]
    }
}

impl fmt::Debug for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpanId({})", self.to_hex())
    }
}

impl fmt::Display for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn of(data: &[u8]) -> Self {
        Self(crate::crypto::blake3::hash(data))
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex_decode(s.trim())?;
        if bytes.len() != 32 {
            return Err(DbError::InvalidArgument("Hash256 must be 32 bytes".into()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({}..)", &self.to_hex()[..12])
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}
