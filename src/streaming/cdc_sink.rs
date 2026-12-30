//! Durable Outbound Change Data Capture (CDC) Sink Manager.
//!
//! Supports 3 real wire targets:
//! 1. **HTTP/HTTPS Webhook** (`CdcSinkTarget::Webhook`) — batched canonical JSON CDC envelopes
//!    signed with `X-TrajectDB-Signature: sha256=<HMAC-SHA256>`, `X-TrajectDB-Delivery-Id`,
//!    strict SSRF + DNS-rebinding protection (no redirect following), bounded exponential-backoff
//!    retries, and durable Dead-Letter Queue (`dlq`).
//! 2. **Kafka / Redpanda Produce** (`CdcSinkTarget::KafkaProduce`) — spec-exact Kafka RecordBatch v2
//!    with hardware-accelerated CRC32C via [`KafkaWireClient::produce`].
//! 3. **NATS Core / JetStream Publish** (`CdcSinkTarget::NatsPublish`) — native NATS/JetStream
//!    publishing via [`NatsJetStreamClient`].
//!
//! Durable catalog, cursor (`last_delivered_seq`), and DLQ persistence uses atomic `0600`
//! files (`TCDC01` + CRC32C + fail-closed KMS `KeyRing` AEAD encryption) with zero credential
//! leaks in `Debug` or `to_json()`.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::codec::base64::hex_encode;
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{zeroize_bytes, KeyRing};
use crate::crypto::blake3::hmac_sha256;
use crate::crypto::tls::TlsClientConfig;
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::model::span::Span;
use crate::streaming::kafka_nats::{
    validate_nats_publish_subject, KafkaClientConfig, KafkaProduceRecord, KafkaRecordHeader,
    KafkaSaslPlain, KafkaWireClient, NatsClientConfig, NatsJetStreamClient,
};
use crate::streaming::{
    connect_validated_stream_with_deadline_cancel, load_sealed_envelope, parse_host_port,
    save_sealed_envelope, validate_endpoint_host_syntax_and_policy, NetworkEndpointPolicy,
    SecretString, MAX_STREAMING_STATE_FILE_BYTES,
};

/// Binary magic header for durable CDC sink catalog, cursors, and DLQ (`TCDC01`).
pub const CDC_SINK_MAGIC: &[u8; 6] = b"TCDC01";
const CDC_SINK_AAD: &[u8] = b"trajectdb.streaming.cdc.v1";

/// Maximum HTTP webhook response bytes read from downstream endpoint (1 MiB).
pub const MAX_WEBHOOK_RESPONSE_BYTES: usize = 1024 * 1024;
/// Default maximum DLQ entries retained in memory and on disk.
pub const DEFAULT_MAX_DLQ_ENTRIES: usize = 10_000;
/// Default maximum serialized DLQ payload bytes retained in memory and on disk (48 MiB),
/// keeping `cdc_sinks.tcdc` strictly below `MAX_STREAMING_STATE_FILE_BYTES` (64 MiB)
/// with headroom for sink definitions, metadata, and AEAD envelope framing.
pub const DEFAULT_MAX_DLQ_BYTES: usize = 48 * 1024 * 1024;
/// Hard serialized catalog payload ceiling before AEAD envelope framing (64 MiB - 64 KiB)
/// so `cdc_sinks.tcdc` can never exceed `MAX_STREAMING_STATE_FILE_BYTES` on reopen.
const MAX_PERSISTED_CDC_CATALOG_BYTES: usize = MAX_STREAMING_STATE_FILE_BYTES - 64 * 1024;
/// Maximum exponential backoff cap per retry attempt (5 seconds).
const MAX_BACKOFF_MS: u64 = 5_000;

static DELIVERY_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Webhook HMAC-SHA256 Signing & Constant-Time Verification
// ============================================================================

/// Compute canonical `X-TrajectDB-Signature` header value: `sha256=<64-lowercase-hex>`.
pub fn compute_webhook_signature(secret: &str, body: &[u8]) -> String {
    let mac = hmac_sha256(secret.as_bytes(), body);
    format!("sha256={}", hex_encode(&mac))
}

/// Constant-time verification of an incoming `X-TrajectDB-Signature` webhook header.
pub fn verify_webhook_signature(secret: &str, body: &[u8], signature_header: &str) -> bool {
    let expected = compute_webhook_signature(secret, body);
    let a = expected.as_bytes();
    let b = signature_header.trim().as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// CDC Event Record & Sink Target Definitions
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdcOp {
    Insert,
    Update,
    Delete,
}

impl CdcOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "INSERT" | "CREATE" => Ok(Self::Insert),
            "UPDATE" | "UPSERT" => Ok(Self::Update),
            "DELETE" | "TOMBSTONE" => Ok(Self::Delete),
            other => Err(DbError::Codec(format!("unknown CdcOp '{other}'"))),
        }
    }
}

/// One outbound Change Data Capture record with monotonic sequence number and tenant scope.
#[derive(Debug, Clone)]
pub struct CdcRecord {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub tenant_id: String,
    pub table: String,
    pub op: CdcOp,
    pub payload: JsonValue,
}

impl CdcRecord {
    /// Build a CDC record from an ingested TrajectDB [`Span`].
    pub fn from_span(seq: u64, op: CdcOp, span: &Span) -> Self {
        Self {
            seq,
            timestamp_ns: if span.start_ns > 0 {
                span.start_ns
            } else {
                now_unix_nanos()
            },
            tenant_id: span.routing_tenant().into_owned(),
            table: "spans".into(),
            op,
            payload: span.to_json(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("seq".into(), JsonValue::Int(self.seq as i64));
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns as i64));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert("table".into(), JsonValue::String(self.table.clone()));
        m.insert("op".into(), JsonValue::String(self.op.as_str().into()));
        m.insert("payload".into(), self.payload.clone());
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            seq: v
                .get("seq")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::Codec("CdcRecord missing seq".into()))?,
            timestamp_ns: v
                .get("timestamp_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            tenant_id: v
                .get("tenant_id")
                .and_then(crate::model::span::tenant_value)
                .unwrap_or_default()
                .into_owned(),
            table: v
                .get("table")
                .and_then(|x| x.as_str())
                .unwrap_or("spans")
                .to_string(),
            op: CdcOp::parse(v.get("op").and_then(|x| x.as_str()).unwrap_or("INSERT"))?,
            payload: v.get("payload").cloned().unwrap_or(JsonValue::Null),
        })
    }
}

/// Redact any query string (e.g. `?api_key=...`) in a URL so embedded secrets never leak into
/// public JSON views or `Debug` output.
fn redact_url_query(url: &str) -> String {
    match url.find('?') {
        Some(idx) => format!("{}?[REDACTED]", &url[..idx]),
        None => url.to_string(),
    }
}

/// Outbound CDC sink destination target.
#[derive(Clone)]
pub enum CdcSinkTarget {
    Webhook {
        url: String,
        hmac_secret: Option<SecretString>,
        headers: BTreeMap<String, String>,
        secret_headers: BTreeMap<String, SecretString>,
        timeout_ms: u64,
        max_retries: u32,
        initial_backoff_ms: u64,
        allow_private_endpoints_for_test: bool,
    },
    KafkaProduce {
        broker: String,
        topic: String,
        partition: i32,
        acks: i16,
        sasl_plain: Option<KafkaSaslPlain>,
        use_tls: bool,
        tls_server_name: Option<String>,
        timeout_ms: u64,
        max_retries: u32,
        initial_backoff_ms: u64,
        allow_private_endpoints_for_test: bool,
    },
    NatsPublish {
        addr: String,
        subject: String,
        jetstream_ack: bool,
        auth_token: Option<SecretString>,
        username: Option<String>,
        password: Option<SecretString>,
        use_tls: bool,
        tls_server_name: Option<String>,
        timeout_ms: u64,
        max_retries: u32,
        initial_backoff_ms: u64,
        allow_private_endpoints_for_test: bool,
    },
}

impl fmt::Debug for CdcSinkTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Webhook {
                url,
                hmac_secret,
                headers,
                secret_headers,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test,
            } => f
                .debug_struct("Webhook")
                .field("url", &redact_url_query(url))
                .field("hmac_secret", hmac_secret)
                .field("headers", headers)
                .field("secret_headers", secret_headers)
                .field("timeout_ms", timeout_ms)
                .field("max_retries", max_retries)
                .field("initial_backoff_ms", initial_backoff_ms)
                .field(
                    "allow_private_endpoints_for_test",
                    allow_private_endpoints_for_test,
                )
                .finish(),
            Self::KafkaProduce {
                broker,
                topic,
                partition,
                acks,
                sasl_plain,
                use_tls,
                tls_server_name,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test,
            } => f
                .debug_struct("KafkaProduce")
                .field("broker", broker)
                .field("topic", topic)
                .field("partition", partition)
                .field("acks", acks)
                .field("sasl_plain", sasl_plain)
                .field("use_tls", use_tls)
                .field("tls_server_name", tls_server_name)
                .field("timeout_ms", timeout_ms)
                .field("max_retries", max_retries)
                .field("initial_backoff_ms", initial_backoff_ms)
                .field(
                    "allow_private_endpoints_for_test",
                    allow_private_endpoints_for_test,
                )
                .finish(),
            Self::NatsPublish {
                addr,
                subject,
                jetstream_ack,
                auth_token,
                username,
                password,
                use_tls,
                tls_server_name,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test,
            } => f
                .debug_struct("NatsPublish")
                .field("addr", addr)
                .field("subject", subject)
                .field("jetstream_ack", jetstream_ack)
                .field("auth_token", auth_token)
                .field("username", username)
                .field("password", password)
                .field("use_tls", use_tls)
                .field("tls_server_name", tls_server_name)
                .field("timeout_ms", timeout_ms)
                .field("max_retries", max_retries)
                .field("initial_backoff_ms", initial_backoff_ms)
                .field(
                    "allow_private_endpoints_for_test",
                    allow_private_endpoints_for_test,
                )
                .finish(),
        }
    }
}

impl CdcSinkTarget {
    pub fn contains_secrets(&self) -> bool {
        match self {
            Self::Webhook {
                url,
                hmac_secret,
                secret_headers,
                ..
            } => hmac_secret.is_some() || !secret_headers.is_empty() || url.contains('?'),
            Self::KafkaProduce { sasl_plain, .. } => sasl_plain.is_some(),
            Self::NatsPublish {
                auth_token,
                password,
                ..
            } => auth_token.is_some() || password.is_some(),
        }
    }

    pub fn has_secrets(&self) -> bool {
        self.contains_secrets()
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Webhook {
                url,
                headers,
                secret_headers,
                allow_private_endpoints_for_test,
                ..
            } => {
                let parsed = parse_webhook_url(url)?;
                let policy = NetworkEndpointPolicy {
                    allow_private_endpoints_for_test: *allow_private_endpoints_for_test,
                };
                validate_endpoint_host_syntax_and_policy(&parsed.host, parsed.port, &policy)?;
                for (k, v) in headers {
                    validate_custom_http_header(k, v)?;
                }
                for (k, v) in secret_headers {
                    validate_custom_http_header(k, v.expose())?;
                }
            }
            Self::KafkaProduce {
                broker,
                topic,
                partition,
                acks,
                allow_private_endpoints_for_test,
                ..
            } => {
                if topic.trim().is_empty() {
                    return Err(DbError::InvalidArgument(
                        "KafkaProduce sink requires non-empty topic".into(),
                    ));
                }
                if *partition < 0 {
                    return Err(DbError::InvalidArgument(format!(
                        "KafkaProduce sink partition must be >= 0, got {partition}"
                    )));
                }
                if *acks != -1 && *acks != 1 {
                    return Err(DbError::InvalidArgument(format!(
                        "KafkaProduce sink acks must be -1 or 1 for durable delivery, got {acks}"
                    )));
                }
                let (h, p) = parse_host_port(broker, Some(9092))?;
                let policy = NetworkEndpointPolicy {
                    allow_private_endpoints_for_test: *allow_private_endpoints_for_test,
                };
                validate_endpoint_host_syntax_and_policy(&h, p, &policy)?;
            }
            Self::NatsPublish {
                addr,
                subject,
                allow_private_endpoints_for_test,
                ..
            } => {
                validate_nats_publish_subject("publish subject", subject)?;
                let (h, p) = parse_host_port(addr, Some(4222))?;
                let policy = NetworkEndpointPolicy {
                    allow_private_endpoints_for_test: *allow_private_endpoints_for_test,
                };
                validate_endpoint_host_syntax_and_policy(&h, p, &policy)?;
            }
        }
        Ok(())
    }

    /// Public redacted JSON view — NEVER leaks secrets!
    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(false)
    }

    fn to_json_inner(&self, include_secrets_for_encrypted_disk: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            Self::Webhook {
                url,
                hmac_secret,
                headers,
                secret_headers,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test,
            } => {
                m.insert("type".into(), JsonValue::String("webhook".into()));
                let url_val = if include_secrets_for_encrypted_disk {
                    url.clone()
                } else {
                    redact_url_query(url)
                };
                m.insert("url".into(), JsonValue::String(url_val));
                if let Some(sec) = hmac_secret {
                    let val = if include_secrets_for_encrypted_disk {
                        sec.expose().to_string()
                    } else {
                        "[REDACTED]".into()
                    };
                    m.insert("hmac_secret".into(), JsonValue::String(val));
                }
                let hdrs = headers
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                    .collect();
                m.insert("headers".into(), JsonValue::Object(hdrs));
                if !secret_headers.is_empty() {
                    let shdrs = secret_headers
                        .iter()
                        .map(|(k, v)| {
                            let val = if include_secrets_for_encrypted_disk {
                                v.expose().to_string()
                            } else {
                                "[REDACTED]".into()
                            };
                            (k.clone(), JsonValue::String(val))
                        })
                        .collect();
                    m.insert("secret_headers".into(), JsonValue::Object(shdrs));
                }
                m.insert("timeout_ms".into(), JsonValue::Int(*timeout_ms as i64));
                m.insert("max_retries".into(), JsonValue::Int(*max_retries as i64));
                m.insert(
                    "initial_backoff_ms".into(),
                    JsonValue::Int(*initial_backoff_ms as i64),
                );
                m.insert(
                    "allow_private_endpoints_for_test".into(),
                    JsonValue::Bool(*allow_private_endpoints_for_test),
                );
            }
            Self::KafkaProduce {
                broker,
                topic,
                partition,
                acks,
                sasl_plain,
                use_tls,
                tls_server_name,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test,
            } => {
                m.insert("type".into(), JsonValue::String("kafka_produce".into()));
                m.insert("broker".into(), JsonValue::String(broker.clone()));
                m.insert("topic".into(), JsonValue::String(topic.clone()));
                m.insert("partition".into(), JsonValue::Int(*partition as i64));
                m.insert("acks".into(), JsonValue::Int(*acks as i64));
                if let Some(sp) = sasl_plain {
                    let mut sm = BTreeMap::new();
                    sm.insert("username".into(), JsonValue::String(sp.username.clone()));
                    let pw = if include_secrets_for_encrypted_disk {
                        sp.password.expose().to_string()
                    } else {
                        "[REDACTED]".into()
                    };
                    sm.insert("password".into(), JsonValue::String(pw));
                    m.insert("sasl_plain".into(), JsonValue::Object(sm));
                }
                m.insert("use_tls".into(), JsonValue::Bool(*use_tls));
                if let Some(sni) = tls_server_name {
                    m.insert("tls_server_name".into(), JsonValue::String(sni.clone()));
                }
                m.insert("timeout_ms".into(), JsonValue::Int(*timeout_ms as i64));
                m.insert("max_retries".into(), JsonValue::Int(*max_retries as i64));
                m.insert(
                    "initial_backoff_ms".into(),
                    JsonValue::Int(*initial_backoff_ms as i64),
                );
                m.insert(
                    "allow_private_endpoints_for_test".into(),
                    JsonValue::Bool(*allow_private_endpoints_for_test),
                );
            }
            Self::NatsPublish {
                addr,
                subject,
                jetstream_ack,
                auth_token,
                username,
                password,
                use_tls,
                tls_server_name,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test,
            } => {
                m.insert("type".into(), JsonValue::String("nats_publish".into()));
                m.insert("addr".into(), JsonValue::String(addr.clone()));
                m.insert("subject".into(), JsonValue::String(subject.clone()));
                m.insert("jetstream_ack".into(), JsonValue::Bool(*jetstream_ack));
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
                m.insert("max_retries".into(), JsonValue::Int(*max_retries as i64));
                m.insert(
                    "initial_backoff_ms".into(),
                    JsonValue::Int(*initial_backoff_ms as i64),
                );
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
            .ok_or_else(|| DbError::Codec("CdcSinkTarget missing type".into()))?;
        match kind {
            "webhook" => {
                let url = v
                    .get("url")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Codec("Webhook sink missing url".into()))?
                    .to_string();
                let hmac_secret = v
                    .get("hmac_secret")
                    .and_then(|x| x.as_str())
                    .map(SecretString::new);
                let mut headers = BTreeMap::new();
                if let Some(obj) = v.get("headers").and_then(|x| x.as_object()) {
                    for (k, val) in obj {
                        if let Some(s) = val.as_str() {
                            headers.insert(k.clone(), s.to_string());
                        }
                    }
                }
                let mut secret_headers = BTreeMap::new();
                if let Some(obj) = v.get("secret_headers").and_then(|x| x.as_object()) {
                    for (k, val) in obj {
                        if let Some(s) = val.as_str() {
                            secret_headers.insert(k.clone(), SecretString::new(s));
                        }
                    }
                }
                Ok(Self::Webhook {
                    url,
                    hmac_secret,
                    headers,
                    secret_headers,
                    timeout_ms: v
                        .get("timeout_ms")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(5_000),
                    max_retries: v
                        .get("max_retries")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(3) as u32,
                    initial_backoff_ms: v
                        .get("initial_backoff_ms")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(50),
                    allow_private_endpoints_for_test: v
                        .get("allow_private_endpoints_for_test")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                })
            }
            "kafka_produce" => {
                let broker = v
                    .get("broker")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Codec("KafkaProduce sink missing broker".into()))?
                    .to_string();
                let topic = v
                    .get("topic")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Codec("KafkaProduce sink missing topic".into()))?
                    .to_string();
                let sasl_plain = v.get("sasl_plain").and_then(|so| {
                    let username = so.get("username")?.as_str()?.to_string();
                    let password = SecretString::new(so.get("password")?.as_str()?);
                    Some(KafkaSaslPlain { username, password })
                });
                Ok(Self::KafkaProduce {
                    broker,
                    topic,
                    partition: v.get("partition").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
                    acks: v.get("acks").and_then(|x| x.as_i64()).unwrap_or(1) as i16,
                    sasl_plain,
                    use_tls: v.get("use_tls").and_then(|x| x.as_bool()).unwrap_or(false),
                    tls_server_name: v
                        .get("tls_server_name")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string()),
                    timeout_ms: v
                        .get("timeout_ms")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(5_000),
                    max_retries: v
                        .get("max_retries")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(3) as u32,
                    initial_backoff_ms: v
                        .get("initial_backoff_ms")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(50),
                    allow_private_endpoints_for_test: v
                        .get("allow_private_endpoints_for_test")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                })
            }
            "nats_publish" => {
                let addr = v
                    .get("addr")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Codec("NatsPublish sink missing addr".into()))?
                    .to_string();
                let subject = v
                    .get("subject")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::Codec("NatsPublish sink missing subject".into()))?
                    .to_string();
                Ok(Self::NatsPublish {
                    addr,
                    subject,
                    jetstream_ack: v
                        .get("jetstream_ack")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(true),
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
                        .unwrap_or(5_000),
                    max_retries: v
                        .get("max_retries")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(3) as u32,
                    initial_backoff_ms: v
                        .get("initial_backoff_ms")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(50),
                    allow_private_endpoints_for_test: v
                        .get("allow_private_endpoints_for_test")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                })
            }
            other => Err(DbError::Codec(format!(
                "unknown CdcSinkTarget type '{other}'"
            ))),
        }
    }
}

/// Declarative outbound CDC sink definition.
#[derive(Debug, Clone)]
pub struct CdcSinkDef {
    pub sink_id: String,
    pub tenant_id: String,
    pub target: CdcSinkTarget,
    pub batch_size: usize,
    pub enabled: bool,
    pub created_ns: u64,
}

impl CdcSinkDef {
    pub fn validate(&self) -> Result<()> {
        if self.sink_id.is_empty()
            || self.sink_id.len() > 128
            || !self.sink_id.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-')
            })
        {
            return Err(DbError::InvalidArgument(
                "CDC sink_id must be 1..=128 ASCII characters in [A-Za-z0-9_.:-]".into(),
            ));
        }
        if self.batch_size == 0 || self.batch_size > 10_000 {
            return Err(DbError::InvalidArgument(
                "CDC batch_size must be in 1..=10000".into(),
            ));
        }
        self.target.validate()
    }

    pub fn contains_secrets(&self) -> bool {
        self.target.contains_secrets()
    }

    pub fn has_secrets(&self) -> bool {
        self.contains_secrets()
    }

    /// Public redacted JSON view (ZERO secrets exposed).
    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(false)
    }

    fn to_json_inner(&self, include_secrets_for_encrypted_disk: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("sink_id".into(), JsonValue::String(self.sink_id.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "target".into(),
            self.target.to_json_inner(include_secrets_for_encrypted_disk),
        );
        m.insert("batch_size".into(), JsonValue::Int(self.batch_size as i64));
        m.insert("enabled".into(), JsonValue::Bool(self.enabled));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            sink_id: v
                .get("sink_id")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Codec("CdcSinkDef missing sink_id".into()))?
                .to_string(),
            tenant_id: v
                .get("tenant_id")
                .and_then(crate::model::span::tenant_value)
                .unwrap_or_default()
                .into_owned(),
            target: CdcSinkTarget::from_json(
                v.get("target")
                    .ok_or_else(|| DbError::Codec("CdcSinkDef missing target".into()))?,
            )?,
            batch_size: v
                .get("batch_size")
                .and_then(|x| x.as_u64())
                .unwrap_or(100) as usize,
            enabled: v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }
}

/// Durable delivery state & cursor for one registered CDC sink.
#[derive(Debug, Clone)]
pub struct CdcSinkState {
    pub def: CdcSinkDef,
    pub last_delivered_seq: u64,
    pub delivered_batches: u64,
    pub delivered_records: u64,
    pub failed_deliveries: u64,
    pub dlq_entries: u64,
    pub dlq_evicted_entries: u64,
    pub dlq_evicted_records: u64,
}

impl CdcSinkState {
    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(false)
    }

    fn to_json_inner(&self, include_secrets_for_encrypted_disk: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "def".into(),
            self.def.to_json_inner(include_secrets_for_encrypted_disk),
        );
        m.insert(
            "last_delivered_seq".into(),
            JsonValue::Int(self.last_delivered_seq as i64),
        );
        m.insert(
            "delivered_batches".into(),
            JsonValue::Int(self.delivered_batches as i64),
        );
        m.insert(
            "delivered_records".into(),
            JsonValue::Int(self.delivered_records as i64),
        );
        m.insert(
            "failed_deliveries".into(),
            JsonValue::Int(self.failed_deliveries as i64),
        );
        m.insert("dlq_entries".into(), JsonValue::Int(self.dlq_entries as i64));
        m.insert(
            "dlq_evicted_entries".into(),
            JsonValue::Int(self.dlq_evicted_entries as i64),
        );
        m.insert(
            "dlq_evicted_records".into(),
            JsonValue::Int(self.dlq_evicted_records as i64),
        );
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            def: CdcSinkDef::from_json(
                v.get("def")
                    .ok_or_else(|| DbError::Codec("CdcSinkState missing def".into()))?,
            )?,
            last_delivered_seq: v
                .get("last_delivered_seq")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            delivered_batches: v
                .get("delivered_batches")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            delivered_records: v
                .get("delivered_records")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            failed_deliveries: v
                .get("failed_deliveries")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            dlq_entries: v.get("dlq_entries").and_then(|x| x.as_u64()).unwrap_or(0),
            dlq_evicted_entries: v
                .get("dlq_evicted_entries")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            dlq_evicted_records: v
                .get("dlq_evicted_records")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
        })
    }
}

/// Durable Dead-Letter Queue entry persisted on permanent outbound CDC delivery failure.
#[derive(Debug, Clone)]
pub struct DlqEntry {
    pub delivery_id: String,
    pub sink_id: String,
    pub tenant_id: String,
    pub failed_at_ns: u64,
    pub attempts: u32,
    pub http_status: Option<u16>,
    pub last_error: String,
    pub batch_start_seq: u64,
    pub batch_end_seq: u64,
    pub records: Vec<CdcRecord>,
}

impl DlqEntry {
    pub fn encoded_byte_len(&self) -> usize {
        self.to_json().to_canonical_string().len()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "delivery_id".into(),
            JsonValue::String(self.delivery_id.clone()),
        );
        m.insert("sink_id".into(), JsonValue::String(self.sink_id.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "failed_at_ns".into(),
            JsonValue::Int(self.failed_at_ns as i64),
        );
        m.insert("attempts".into(), JsonValue::Int(self.attempts as i64));
        if let Some(st) = self.http_status {
            m.insert("http_status".into(), JsonValue::Int(st as i64));
        }
        m.insert(
            "last_error".into(),
            JsonValue::String(self.last_error.clone()),
        );
        m.insert(
            "batch_start_seq".into(),
            JsonValue::Int(self.batch_start_seq as i64),
        );
        m.insert(
            "batch_end_seq".into(),
            JsonValue::Int(self.batch_end_seq as i64),
        );
        m.insert(
            "records".into(),
            JsonValue::Array(self.records.iter().map(|r| r.to_json()).collect()),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let records = v
            .get("records")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().map(CdcRecord::from_json).collect::<Result<Vec<_>>>())
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            delivery_id: v
                .get("delivery_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            sink_id: v
                .get("sink_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            tenant_id: v
                .get("tenant_id")
                .and_then(crate::model::span::tenant_value)
                .unwrap_or_default()
                .into_owned(),
            failed_at_ns: v.get("failed_at_ns").and_then(|x| x.as_u64()).unwrap_or(0),
            attempts: v.get("attempts").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            http_status: v
                .get("http_status")
                .and_then(|x| x.as_u64())
                .map(|c| c as u16),
            last_error: v
                .get("last_error")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            batch_start_seq: v
                .get("batch_start_seq")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            batch_end_seq: v
                .get("batch_end_seq")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            records,
        })
    }
}

/// Result summary for a single CDC batch delivery invocation.
#[derive(Debug, Clone)]
pub struct CdcDeliveryReport {
    pub delivery_id: String,
    pub sink_id: String,
    pub delivered: bool,
    pub records_sent: usize,
    pub skipped_already_delivered: usize,
    pub attempts: u32,
    pub http_status: Option<u16>,
    pub dlq_enqueued: bool,
    pub last_delivered_seq: u64,
    pub last_error: Option<String>,
}

/// Read-only snapshot of an enabled CDC sink for off-lock delivery execution.
#[derive(Debug, Clone)]
pub struct EnabledCdcSinkSnapshot {
    pub sink_id: String,
    pub tenant_id: String,
    pub batch_size: usize,
    pub last_delivered_seq: u64,
    pub target: CdcSinkTarget,
}

/// Completed off-lock DLQ replay attempt ready to commit back into [`CdcSinkManager`].
#[derive(Debug, Clone)]
pub struct CdcDlqReplayResult {
    pub sink_id: String,
    pub tenant_id: String,
    pub delivery_id: String,
    pub ok: bool,
    pub attempts: u32,
    pub http_status: Option<u16>,
    pub last_error: Option<String>,
}
/// Completed off-lock delivery outcome ready to commit back into [`CdcSinkManager`].
#[derive(Debug, Clone)]
pub struct CdcUnlockedDeliveryOutcome {
    pub delivery_id: String,
    pub sink_id: String,
    pub tenant_id: String,
    pub batch_start_seq: u64,
    pub batch_end_seq: u64,
    pub records: Vec<CdcRecord>,
    pub delivered: bool,
    pub attempts: u32,
    pub http_status: Option<u16>,
    pub last_error: Option<String>,
}

// ============================================================================
// Pure-Rust SSRF-Validated HTTP/1.1 Webhook Client
// ============================================================================

struct ParsedWebhookUrl {
    use_tls: bool,
    host: String,
    port: u16,
    request_target: String,
}

fn parse_webhook_url(url: &str) -> Result<ParsedWebhookUrl> {
    let trimmed = url.trim();
    let (use_tls, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err(DbError::InvalidArgument(format!(
            "webhook URL must start with http:// or https://, got '{url}'"
        )));
    };
    if rest.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(DbError::InvalidArgument(
            "webhook URL contains forbidden control/whitespace characters".into(),
        ));
    }
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let auth = &rest[..idx];
            let tail = &rest[idx..];
            let target = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, target)
        }
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') {
        return Err(DbError::InvalidArgument(
            "webhook URL must not contain embedded userinfo credentials".into(),
        ));
    }
    // Strip any fragment (`#...`)
    let request_target = path_and_query
        .split('#')
        .next()
        .unwrap_or("/")
        .to_string();
    let (host, port) = parse_host_port(authority, Some(default_port))?;
    Ok(ParsedWebhookUrl {
        use_tls,
        host,
        port,
        request_target,
    })
}

/// RFC 9110 Section 5.6.2 HTTP header field-name token character (`tchar`).
#[inline]
fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn validate_http_header(name: &str, value: &str) -> Result<()> {
    if name.is_empty() || name.len() > 256 || !name.bytes().all(is_http_tchar) {
        return Err(DbError::InvalidArgument(format!(
            "invalid HTTP header name '{name}'"
        )));
    }
    if value.len() > 8192
        || value
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        || value.chars().any(|c| c.is_control() && c != '\t')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid HTTP header value for '{name}'"
        )));
    }
    Ok(())
}

fn is_reserved_webhook_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("content-type")
        || name.eq_ignore_ascii_case("x-trajectdb-signature")
        || name.eq_ignore_ascii_case("x-trajectdb-delivery-id")
        || name.eq_ignore_ascii_case("x-trajectdb-timestamp")
}

fn validate_custom_http_header(name: &str, value: &str) -> Result<()> {
    validate_http_header(name, value)?;
    if is_reserved_webhook_header(name) {
        return Err(DbError::InvalidArgument(format!(
            "HTTP header '{name}' is reserved and cannot be overridden"
        )));
    }
    Ok(())
}

struct WebhookAttemptOutcome {
    status_code: Option<u16>,
    retryable: bool,
    err_msg: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn send_webhook_once(
    url: &str,
    delivery_id: &str,
    hmac_secret: Option<&SecretString>,
    headers: &BTreeMap<String, String>,
    secret_headers: &BTreeMap<String, SecretString>,
    body: &[u8],
    deadline: Instant,
    allow_private_endpoints_for_test: bool,
    tls_cfg: Option<&TlsClientConfig>,
    cancel: Option<&AtomicBool>,
) -> Result<WebhookAttemptOutcome> {
    // Validate URL, delivery_id, and ALL headers/secret_headers BEFORE connecting or writing
    // any bytes into `req` so invalid configs fail cleanly with zero leaked secret bytes.
    let parsed = parse_webhook_url(url)?;
    validate_http_header("X-TrajectDB-Delivery-Id", delivery_id)?;
    for (k, v) in headers {
        validate_custom_http_header(k, v)?;
    }
    for (k, v) in secret_headers {
        validate_custom_http_header(k, v.expose())?;
    }

    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Ok(WebhookAttemptOutcome {
            status_code: None,
            retryable: false,
            err_msg: Some("webhook delivery cancelled".into()),
        });
    }
    if Instant::now() >= deadline {
        return Ok(WebhookAttemptOutcome {
            status_code: None,
            retryable: true,
            err_msg: Some("webhook delivery timed out (wall-clock deadline exceeded)".into()),
        });
    }

    let policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test,
    };
    // SSRF + DNS-rebinding check occurs BEFORE connecting; PermissionDenied propagates immediately!
    let mut stream = match connect_validated_stream_with_deadline_cancel(
        &parsed.host,
        parsed.port,
        parsed.use_tls,
        Some(&parsed.host),
        tls_cfg,
        deadline,
        cancel,
        &policy,
    ) {
        Ok(s) => s,
        Err(e @ DbError::PermissionDenied(_)) | Err(e @ DbError::InvalidArgument(_)) => {
            return Err(e);
        }
        Err(DbError::QueryCancelled(msg)) => {
            return Ok(WebhookAttemptOutcome {
                status_code: None,
                retryable: false,
                err_msg: Some(msg),
            });
        }
        Err(e) => {
            return Ok(WebhookAttemptOutcome {
                status_code: None,
                retryable: true,
                err_msg: Some(e.to_string()),
            });
        }
    };

    let host_header = if (parsed.use_tls && parsed.port == 443)
        || (!parsed.use_tls && parsed.port == 80)
    {
        parsed.host.clone()
    } else if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    let ts_secs = now_unix_nanos() / 1_000_000_000;
    let mut req = Vec::with_capacity(512 + body.len());
    let _ = write!(
        req,
        concat!("POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: TrajectDB-CDC/", env!("CARGO_PKG_VERSION"), "\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-TrajectDB-Delivery-Id: {}\r\nX-TrajectDB-Timestamp: {}\r\n"),
        parsed.request_target,
        host_header,
        body.len(),
        delivery_id,
        ts_secs
    );
    if let Some(sec) = hmac_secret {
        let sig = compute_webhook_signature(sec.expose(), body);
        let _ = write!(req, "X-TrajectDB-Signature: {sig}\r\n");
    }
    for (k, v) in headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    let has_secret_wire = !secret_headers.is_empty() || url.contains('?');
    for (k, v) in secret_headers {
        let _ = write!(req, "{k}: {}\r\n", v.expose());
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body);

    let write_res = stream
        .write_all_with_deadline_cancel(&req, Some(deadline), cancel)
        .and_then(|()| stream.flush_with_deadline_cancel(Some(deadline), cancel));
    if has_secret_wire {
        zeroize_bytes(&mut req);
    }
    if let Err(e) = write_res {
        return Ok(WebhookAttemptOutcome {
            status_code: None,
            retryable: !matches!(e, DbError::QueryCancelled(_)),
            err_msg: Some(format!("webhook write failed: {e}")),
        });
    }

    // Read bounded response status line + headers within overall wall-clock deadline
    // (never follow redirects!), polling in 50ms slices when `cancel` is provided so
    // graceful shutdown or request cancellation interrupts black-holed sockets promptly.
    let mut resp = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read_chunk_with_deadline_cancel(&mut chunk, Some(deadline), cancel) {
            Ok(0) => break,
            Ok(n) => {
                let prev_len = resp.len();
                let take = n.min(MAX_WEBHOOK_RESPONSE_BYTES.saturating_sub(prev_len));
                resp.extend_from_slice(&chunk[..take]);
                if resp.len() >= MAX_WEBHOOK_RESPONSE_BYTES {
                    break;
                }
                // O(N) incremental scan for `\r\n\r\n` only over newly arrived bytes + 3-byte overlap.
                let scan_start = prev_len.saturating_sub(3);
                if resp[scan_start..].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(DbError::QueryCancelled(msg)) => {
                return Ok(WebhookAttemptOutcome {
                    status_code: None,
                    retryable: false,
                    err_msg: Some(msg),
                });
            }
            Err(e) => {
                return Ok(WebhookAttemptOutcome {
                    status_code: None,
                    retryable: true,
                    err_msg: Some(format!("webhook read failed: {e}")),
                });
            }
        }
    }

    let Some(status) = parse_http_status_code(&resp) else {
        return Ok(WebhookAttemptOutcome {
            status_code: None,
            retryable: true,
            err_msg: Some("malformed or empty HTTP response from webhook".into()),
        });
    };

    if (200..=299).contains(&status) {
        Ok(WebhookAttemptOutcome {
            status_code: Some(status),
            retryable: false,
            err_msg: None,
        })
    } else if (300..=399).contains(&status) {
        // Strictly refuse HTTP redirects to prevent SSRF redirect bypasses.
        Ok(WebhookAttemptOutcome {
            status_code: Some(status),
            retryable: false,
            err_msg: Some(format!(
                "webhook returned HTTP redirect {status} (redirects disabled for SSRF safety)"
            )),
        })
    } else if status == 429 || status >= 500 {
        Ok(WebhookAttemptOutcome {
            status_code: Some(status),
            retryable: true,
            err_msg: Some(format!("webhook returned retryable HTTP {status}")),
        })
    } else {
        Ok(WebhookAttemptOutcome {
            status_code: Some(status),
            retryable: false,
            err_msg: Some(format!("webhook rejected batch with HTTP {status}")),
        })
    }
}

fn parse_http_status_code(resp: &[u8]) -> Option<u16> {
    let line_end = resp.iter().position(|&b| b == b'\n')?;
    let line = std::str::from_utf8(&resp[..line_end]).ok()?.trim();
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

// ============================================================================
// Durable CDC Sink Manager
// ============================================================================

/// Outbound CDC Sink Manager maintaining registered sinks, delivery cursors (`last_delivered_seq`),
/// retries with exponential backoff, a durable Dead-Letter Queue (`dlq`), and KMS-encrypted
/// atomic `0600` catalog persistence (`TCDC01`).
#[derive(Debug, Clone)]
pub struct CdcSinkManager {
    sinks: BTreeMap<String, CdcSinkState>,
    dlq: VecDeque<DlqEntry>,
    dlq_approx_bytes: usize,
    max_dlq_entries: usize,
    max_dlq_bytes: usize,
    dlq_evicted_entries: u64,
    dlq_evicted_records: u64,
}

impl Default for CdcSinkManager {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_DLQ_ENTRIES)
    }
}

impl CdcSinkManager {
    pub fn new(max_dlq_entries: usize) -> Self {
        Self::new_with_limits(max_dlq_entries, DEFAULT_MAX_DLQ_BYTES)
    }

    pub fn new_with_limits(max_dlq_entries: usize, max_dlq_bytes: usize) -> Self {
        Self {
            sinks: BTreeMap::new(),
            dlq: VecDeque::new(),
            dlq_approx_bytes: 0,
            max_dlq_entries: max_dlq_entries.max(1),
            max_dlq_bytes: max_dlq_bytes.clamp(1, DEFAULT_MAX_DLQ_BYTES),
            dlq_evicted_entries: 0,
            dlq_evicted_records: 0,
        }
    }

    /// Register a new CDC sink after validating endpoint syntax, headers, and SSRF policy.
    /// Rejects cross-tenant hijack when `sink_id` already exists under a different `tenant_id`.
    pub fn register_sink(&mut self, def: CdcSinkDef) -> Result<()> {
        def.validate()?;
        if let Some(existing) = self.sinks.get(&def.sink_id)
            && existing.def.tenant_id != def.tenant_id
        {
            return Err(DbError::PermissionDenied(format!(
                "CDC sink '{}' already exists under a different tenant",
                def.sink_id
            )));
        }
        let id = def.sink_id.clone();
        self.sinks.insert(
            id,
            CdcSinkState {
                def,
                last_delivered_seq: 0,
                delivered_batches: 0,
                delivered_records: 0,
                failed_deliveries: 0,
                dlq_entries: 0,
                dlq_evicted_entries: 0,
                dlq_evicted_records: 0,
            },
        );
        Ok(())
    }

    pub fn remove_sink(&mut self, sink_id: &str) -> bool {
        if let Some(removed) = self.sinks.remove(sink_id) {
            let tenant_id = removed.def.tenant_id;
            self.dlq
                .retain(|e| !(e.sink_id == sink_id && e.tenant_id == tenant_id));
            self.recompute_dlq_bytes();
            true
        } else {
            false
        }
    }

    fn recompute_dlq_bytes(&mut self) {
        self.dlq_approx_bytes = self.dlq.iter().map(DlqEntry::encoded_byte_len).sum();
    }

    pub fn dlq_bytes(&self) -> usize {
        self.dlq_approx_bytes
    }

    pub fn max_dlq_entries(&self) -> usize {
        self.max_dlq_entries
    }

    pub fn max_dlq_bytes(&self) -> usize {
        self.max_dlq_bytes
    }

    pub fn dlq_evicted_entries(&self) -> u64 {
        self.dlq_evicted_entries
    }

    pub fn dlq_evicted_records(&self) -> u64 {
        self.dlq_evicted_records
    }

    fn record_dlq_eviction(&mut self, sink_id: &str, tenant_id: &str, records_lost: usize, reason: &str) {
        let recs = records_lost as u64;
        self.dlq_evicted_entries = self.dlq_evicted_entries.saturating_add(1);
        self.dlq_evicted_records = self.dlq_evicted_records.saturating_add(recs);
        if let Some(st) = self.sinks.get_mut(sink_id)
            && st.def.tenant_id == tenant_id
        {
            st.dlq_evicted_entries = st.dlq_evicted_entries.saturating_add(1);
            st.dlq_evicted_records = st.dlq_evicted_records.saturating_add(recs);
        }
        if self.dlq_evicted_entries == 1 || self.dlq_evicted_entries.is_multiple_of(100) {
            eprintln!(
                "[trajectdb][cdc-sink] DLQ eviction ({reason}): sink='{sink_id}' records={recs} (cumulative_evicted_entries={}, cumulative_evicted_records={})",
                self.dlq_evicted_entries, self.dlq_evicted_records
            );
        }
    }

    fn push_dlq_entry(&mut self, entry: DlqEntry) -> bool {
        let entry_bytes = entry.encoded_byte_len();
        if entry_bytes > self.max_dlq_bytes {
            self.record_dlq_eviction(
                &entry.sink_id,
                &entry.tenant_id,
                entry.records.len(),
                "single entry exceeds max_dlq_bytes",
            );
            return false;
        }
        while !self.dlq.is_empty()
            && (self.dlq.len() >= self.max_dlq_entries
                || self.dlq_approx_bytes.saturating_add(entry_bytes) > self.max_dlq_bytes)
        {
            if let Some(evicted) = self.dlq.pop_front() {
                let evicted_bytes = evicted.encoded_byte_len();
                self.dlq_approx_bytes = self.dlq_approx_bytes.saturating_sub(evicted_bytes);
                let reason = if self.dlq.len() + 1 >= self.max_dlq_entries {
                    "max_dlq_entries cap"
                } else {
                    "max_dlq_bytes cap"
                };
                self.record_dlq_eviction(
                    &evicted.sink_id,
                    &evicted.tenant_id,
                    evicted.records.len(),
                    reason,
                );
            }
        }
        self.dlq_approx_bytes = self.dlq_approx_bytes.saturating_add(entry_bytes);
        self.dlq.push_back(entry);
        true
    }

    pub fn get_sink(&self, sink_id: &str) -> Option<&CdcSinkState> {
        self.sinks.get(sink_id)
    }

    pub fn list_sinks(&self, tenant_id: Option<&str>) -> Vec<&CdcSinkState> {
        self.sinks
            .values()
            .filter(|s| tenant_id.is_none_or(|t| s.def.tenant_id == t))
            .collect()
    }

    pub fn dlq(&self) -> &VecDeque<DlqEntry> {
        &self.dlq
    }

    pub fn dlq_for_sink(&self, sink_id: &str) -> Vec<&DlqEntry> {
        let Some(state) = self.sinks.get(sink_id) else {
            return Vec::new();
        };
        let tenant_id = state.def.tenant_id.as_str();
        self.dlq
            .iter()
            .filter(|e| e.sink_id == sink_id && e.tenant_id == tenant_id)
            .collect()
    }

    /// Return `true` when at least one registered sink is enabled.
    pub fn has_enabled_sinks(&self) -> bool {
        self.sinks.values().any(|s| s.def.enabled)
    }

    /// Return `true` when at least one entry is currently queued in the DLQ.
    pub fn has_dlq_entries(&self) -> bool {
        !self.dlq.is_empty()
    }

    /// Return `true` when at least one DLQ entry belongs to `sink_id`.
    pub fn has_dlq_entries_for(&self, sink_id: &str) -> bool {
        self.dlq.iter().any(|e| e.sink_id == sink_id)
    }

    /// Highest CDC record sequence number recorded across all sink cursors and DLQ entries,
    /// so freshly opened engines assign post-restart sequence numbers strictly above all
    /// previously delivered or dead-lettered batches.
    pub fn max_seen_seq(&self) -> u64 {
        let sink_max = self
            .sinks
            .values()
            .map(|s| s.last_delivered_seq)
            .max()
            .unwrap_or(0);
        let dlq_max = self
            .dlq
            .iter()
            .map(|e| e.batch_end_seq)
            .max()
            .unwrap_or(0);
        sink_max.max(dlq_max)
    }

    /// Snapshot all enabled sinks so network delivery can execute completely off-lock.
    pub fn enabled_sink_snapshots(&self) -> Vec<EnabledCdcSinkSnapshot> {
        self.sinks
            .values()
            .filter(|s| s.def.enabled)
            .map(|s| EnabledCdcSinkSnapshot {
                sink_id: s.def.sink_id.clone(),
                tenant_id: s.def.tenant_id.clone(),
                batch_size: s.def.batch_size.max(1),
                last_delivered_seq: s.last_delivered_seq,
                target: s.def.target.clone(),
            })
            .collect()
    }

    /// Snapshot a single enabled sink so per-sink workers can deliver completely off-lock.
    pub fn enabled_sink_snapshot(&self, sink_id: &str) -> Option<EnabledCdcSinkSnapshot> {
        self.sinks
            .get(sink_id)
            .filter(|s| s.def.enabled)
            .map(|s| EnabledCdcSinkSnapshot {
                sink_id: s.def.sink_id.clone(),
                tenant_id: s.def.tenant_id.clone(),
                batch_size: s.def.batch_size.max(1),
                last_delivered_seq: s.last_delivered_seq,
                target: s.def.target.clone(),
            })
    }

    /// Execute one batch delivery against `snapshot.target` completely off-lock.
    pub fn deliver_snapshot_batch_unlocked(
        snapshot: &EnabledCdcSinkSnapshot,
        records: &[CdcRecord],
        tls_cfg: Option<&TlsClientConfig>,
        cancel: Option<&AtomicBool>,
    ) -> Result<CdcUnlockedDeliveryOutcome> {
        let delivery_id = format!(
            "cdc-{}-{:x}-{}",
            snapshot.sink_id,
            now_unix_nanos(),
            DELIVERY_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let batch_start_seq = records.iter().map(|r| r.seq).min().unwrap_or(0);
        let batch_end_seq = records.iter().map(|r| r.seq).max().unwrap_or(0);
        let (delivered, attempts, http_status, last_error) = Self::execute_target_delivery(
            &snapshot.sink_id,
            &snapshot.tenant_id,
            &delivery_id,
            batch_start_seq,
            batch_end_seq,
            records,
            &snapshot.target,
            tls_cfg,
            cancel,
            None,
        )?;
        Ok(CdcUnlockedDeliveryOutcome {
            delivery_id,
            sink_id: snapshot.sink_id.clone(),
            tenant_id: snapshot.tenant_id.clone(),
            batch_start_seq,
            batch_end_seq,
            records: records.to_vec(),
            delivered,
            attempts,
            http_status,
            last_error,
        })
    }

    /// Apply a completed off-lock delivery outcome to sink stats, cursor, and DLQ.
    /// Returns `None` if the sink was removed or replaced by a different tenant while in flight.
    pub fn apply_delivery_outcome(
        &mut self,
        outcome: CdcUnlockedDeliveryOutcome,
    ) -> Option<CdcDeliveryReport> {
        {
            let state_ref = self.sinks.get(&outcome.sink_id)?;
            if state_ref.def.tenant_id != outcome.tenant_id {
                return None;
            }
        }
        let mut dlq_enqueued = false;
        let record_count = outcome.records.len();
        if outcome.delivered {
            let state_mut = self.sinks.get_mut(&outcome.sink_id)?;
            state_mut.last_delivered_seq =
                state_mut.last_delivered_seq.max(outcome.batch_end_seq);
            state_mut.delivered_batches = state_mut.delivered_batches.saturating_add(1);
            state_mut.delivered_records = state_mut
                .delivered_records
                .saturating_add(record_count as u64);
        } else {
            if let Some(state_mut) = self.sinks.get_mut(&outcome.sink_id) {
                state_mut.failed_deliveries = state_mut.failed_deliveries.saturating_add(1);
            }
            let entry = DlqEntry {
                delivery_id: outcome.delivery_id.clone(),
                sink_id: outcome.sink_id.clone(),
                tenant_id: outcome.tenant_id.clone(),
                failed_at_ns: now_unix_nanos(),
                attempts: outcome.attempts,
                http_status: outcome.http_status,
                last_error: outcome
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "CDC delivery failed".into()),
                batch_start_seq: outcome.batch_start_seq,
                batch_end_seq: outcome.batch_end_seq,
                records: outcome.records,
            };
            if self.push_dlq_entry(entry) {
                if let Some(state_mut) = self.sinks.get_mut(&outcome.sink_id) {
                    state_mut.dlq_entries = state_mut.dlq_entries.saturating_add(1);
                }
                dlq_enqueued = true;
            }
        }
        let last_delivered_seq = self
            .sinks
            .get(&outcome.sink_id)
            .map(|s| s.last_delivered_seq)
            .unwrap_or(0);
        Some(CdcDeliveryReport {
            delivery_id: outcome.delivery_id,
            sink_id: outcome.sink_id,
            delivered: outcome.delivered,
            records_sent: if outcome.delivered { record_count } else { 0 },
            skipped_already_delivered: 0,
            attempts: outcome.attempts,
            http_status: outcome.http_status,
            dlq_enqueued,
            last_delivered_seq,
            last_error: outcome.last_error,
        })
    }

    /// Snapshot DLQ entries eligible for off-lock replay (optionally filtered to one `sink_id`).
    pub fn snapshot_dlq_for_replay(
        &self,
        sink_id_filter: Option<&str>,
    ) -> Result<Vec<(DlqEntry, CdcSinkTarget)>> {
        if let Some(sid) = sink_id_filter
            && !self.sinks.contains_key(sid)
        {
            return Err(DbError::NotFound(format!("CDC sink '{sid}' not found")));
        }
        let mut out = Vec::new();
        for entry in &self.dlq {
            if let Some(sid) = sink_id_filter
                && entry.sink_id != sid
            {
                continue;
            }
            if let Some(st) = self.sinks.get(&entry.sink_id)
                && st.def.enabled
                && st.def.tenant_id == entry.tenant_id
            {
                out.push((entry.clone(), st.def.target.clone()));
            }
        }
        Ok(out)
    }

    /// Attempt off-lock delivery of a single DLQ entry.
    pub fn replay_dlq_entry_unlocked(
        entry: &DlqEntry,
        target: &CdcSinkTarget,
        tls_cfg: Option<&TlsClientConfig>,
        cancel: Option<&AtomicBool>,
        deadline: Option<Instant>,
    ) -> Result<(bool, u32, Option<u16>, Option<String>)> {
        Self::execute_target_delivery(
            &entry.sink_id,
            &entry.tenant_id,
            &entry.delivery_id,
            entry.batch_start_seq,
            entry.batch_end_seq,
            &entry.records,
            target,
            tls_cfg,
            cancel,
            deadline,
        )
    }

    /// Apply the result of an off-lock DLQ replay attempt by `delivery_id`.
    /// Returns `true` if a matching DLQ entry was found and updated/removed.
    pub fn apply_dlq_replay_result(&mut self, res: CdcDlqReplayResult) -> bool {
        let Some(pos) = self.dlq.iter().position(|e| {
            e.delivery_id == res.delivery_id
                && e.sink_id == res.sink_id
                && e.tenant_id == res.tenant_id
        }) else {
            return false;
        };
        if res.ok {
            if let Some(entry) = self.dlq.remove(pos) {
                self.dlq_approx_bytes = self
                    .dlq_approx_bytes
                    .saturating_sub(entry.encoded_byte_len());
                if let Some(st) = self.sinks.get_mut(&res.sink_id)
                    && st.def.tenant_id == res.tenant_id
                {
                    st.last_delivered_seq = st.last_delivered_seq.max(entry.batch_end_seq);
                    st.delivered_batches = st.delivered_batches.saturating_add(1);
                    st.delivered_records = st
                        .delivered_records
                        .saturating_add(entry.records.len() as u64);
                }
            }
        } else if let Some(entry) = self.dlq.get_mut(pos) {
            let old_len = entry.encoded_byte_len();
            entry.attempts = entry.attempts.saturating_add(res.attempts);
            entry.http_status = res.http_status;
            if let Some(e) = res.last_error {
                entry.last_error = e;
            }
            entry.failed_at_ns = now_unix_nanos();
            let new_len = entry.encoded_byte_len();
            self.dlq_approx_bytes = self
                .dlq_approx_bytes
                .saturating_sub(old_len)
                .saturating_add(new_len);
        }
        true
    }

    pub fn contains_secrets(&self) -> bool {
        self.sinks.values().any(|s| s.def.contains_secrets())
    }

    pub fn has_secrets(&self) -> bool {
        self.contains_secrets()
    }

    /// Public redacted JSON snapshot — ZERO secrets (`hmac_secret`, `secret_headers`,
    /// `sasl_plain.password`, `auth_token`, `password`) ever appear!
    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(false)
    }

    fn to_json_inner(&self, include_secrets_for_encrypted_disk: bool) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("kind".into(), JsonValue::String("cdc_sink_manager_v1".into()));
        root.insert(
            "max_dlq_entries".into(),
            JsonValue::Int(self.max_dlq_entries as i64),
        );
        root.insert(
            "max_dlq_bytes".into(),
            JsonValue::Int(self.max_dlq_bytes as i64),
        );
        root.insert(
            "dlq_evicted_entries".into(),
            JsonValue::Int(self.dlq_evicted_entries as i64),
        );
        root.insert(
            "dlq_evicted_records".into(),
            JsonValue::Int(self.dlq_evicted_records as i64),
        );
        root.insert(
            "sinks".into(),
            JsonValue::Array(
                self.sinks
                    .values()
                    .map(|s| s.to_json_inner(include_secrets_for_encrypted_disk))
                    .collect(),
            ),
        );
        root.insert(
            "dlq".into(),
            JsonValue::Array(self.dlq.iter().map(|d| d.to_json()).collect()),
        );
        JsonValue::Object(root)
    }

    fn serialize_bounded_mut(&mut self, include_secrets: bool) -> Vec<u8> {
        let mut raw = self
            .to_json_inner(include_secrets)
            .to_canonical_string()
            .into_bytes();
        while raw.len() > MAX_PERSISTED_CDC_CATALOG_BYTES && !self.dlq.is_empty() {
            if let Some(evicted) = self.dlq.pop_front() {
                let evicted_bytes = evicted.encoded_byte_len();
                self.dlq_approx_bytes = self.dlq_approx_bytes.saturating_sub(evicted_bytes);
                self.record_dlq_eviction(
                    &evicted.sink_id,
                    &evicted.tenant_id,
                    evicted.records.len(),
                    "cdc_sinks.tcdc 64 MiB state-file ceiling",
                );
            }
            if include_secrets {
                zeroize_bytes(&mut raw);
            }
            raw = self
                .to_json_inner(include_secrets)
                .to_canonical_string()
                .into_bytes();
        }
        raw
    }

    /// Persist sink definitions, cursors (`last_delivered_seq`), and DLQ atomically (`0600`,
    /// `TCDC01` + CRC32C + KMS `KeyRing` AEAD), trimming oldest DLQ entries if needed so the
    /// serialized payload stays strictly below `MAX_STREAMING_STATE_FILE_BYTES` (64 MiB).
    /// Refuses to write plaintext secrets without a `KeyRing`.
    pub fn save_to_path_bounded(&mut self, path: &Path, keyring: Option<&KeyRing>) -> Result<()> {
        let has_secrets = self.contains_secrets();
        let mut raw = self.serialize_bounded_mut(keyring.is_some());
        let res = save_sealed_envelope(
            path,
            CDC_SINK_MAGIC,
            CDC_SINK_AAD,
            &raw,
            keyring,
            has_secrets,
        );
        if has_secrets {
            zeroize_bytes(&mut raw);
        }
        res
    }

    /// Persist sink definitions, cursors (`last_delivered_seq`), and DLQ atomically (`0600`,
    /// `TCDC01` + CRC32C + KMS `KeyRing` AEAD). Refuses to write plaintext secrets without a `KeyRing`.
    pub fn save_to_path(&self, path: &Path, keyring: Option<&KeyRing>) -> Result<()> {
        let has_secrets = self.contains_secrets();
        let mut raw = self
            .to_json_inner(keyring.is_some())
            .to_canonical_string()
            .into_bytes();
        if raw.len() > MAX_PERSISTED_CDC_CATALOG_BYTES && !self.dlq.is_empty() {
            if has_secrets {
                zeroize_bytes(&mut raw);
            }
            let mut bounded = self.clone();
            return bounded.save_to_path_bounded(path, keyring);
        }
        let res = save_sealed_envelope(
            path,
            CDC_SINK_MAGIC,
            CDC_SINK_AAD,
            &raw,
            keyring,
            has_secrets,
        );
        if has_secrets {
            zeroize_bytes(&mut raw);
        }
        res
    }

    /// Recover a [`CdcSinkManager`] from a `TCDC01` catalog file.
    pub fn load_from_path(path: &Path, keyring: Option<&KeyRing>) -> Result<Self> {
        let mut raw = load_sealed_envelope(
            path,
            CDC_SINK_MAGIC,
            CDC_SINK_AAD,
            keyring,
            MAX_STREAMING_STATE_FILE_BYTES,
        )?;
        let parsed = (|| -> Result<Self> {
            let s = std::str::from_utf8(&raw)
                .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in CDC catalog: {e}")))?;
            let val = json::parse(s)?;
            let max_dlq_entries = val
                .get("max_dlq_entries")
                .and_then(|x| x.as_u64())
                .unwrap_or(DEFAULT_MAX_DLQ_ENTRIES as u64) as usize;
            let max_dlq_bytes = val
                .get("max_dlq_bytes")
                .and_then(|x| x.as_u64())
                .unwrap_or(DEFAULT_MAX_DLQ_BYTES as u64) as usize;
            let dlq_evicted_entries = val
                .get("dlq_evicted_entries")
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let dlq_evicted_records = val
                .get("dlq_evicted_records")
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let mut sinks = BTreeMap::new();
            if let Some(arr) = val.get("sinks").and_then(|x| x.as_array()) {
                for item in arr {
                    let st = CdcSinkState::from_json(item)?;
                    sinks.insert(st.def.sink_id.clone(), st);
                }
            }
            let mut dlq = VecDeque::new();
            let mut dlq_approx_bytes = 0usize;
            if let Some(arr) = val.get("dlq").and_then(|x| x.as_array()) {
                for item in arr {
                    let entry = DlqEntry::from_json(item)?;
                    dlq_approx_bytes = dlq_approx_bytes.saturating_add(entry.encoded_byte_len());
                    dlq.push_back(entry);
                }
            }
            Ok(Self {
                sinks,
                dlq,
                dlq_approx_bytes,
                max_dlq_entries: max_dlq_entries.max(1),
                max_dlq_bytes: max_dlq_bytes.clamp(1, DEFAULT_MAX_DLQ_BYTES),
                dlq_evicted_entries,
                dlq_evicted_records,
            })
        })();
        zeroize_bytes(&mut raw);
        parsed
    }

    /// Deliver a batch of CDC records to `sink_id`, enforcing tenant isolation, cursor
    /// deduplication (`seq > last_delivered_seq`), SSRF checks, bounded exponential-backoff
    /// retries, and DLQ fallback on permanent failure.
    pub fn deliver_batch(
        &mut self,
        sink_id: &str,
        records: &[CdcRecord],
        tls_cfg: Option<&TlsClientConfig>,
    ) -> Result<CdcDeliveryReport> {
        let state = self
            .sinks
            .get(sink_id)
            .ok_or_else(|| DbError::NotFound(format!("CDC sink '{sink_id}' not found")))?;
        if !state.def.enabled {
            return Err(DbError::InvalidArgument(format!(
                "CDC sink '{sink_id}' is disabled"
            )));
        }
        let tenant = state.def.tenant_id.clone();
        let cursor = state.last_delivered_seq;
        let target = state.def.target.clone();
        let batch_cap = state.def.batch_size;

        let mut skipped_already_delivered = 0usize;
        let mut eligible: Vec<CdcRecord> = Vec::new();
        for rec in records {
            if !tenant.is_empty() && rec.tenant_id != tenant {
                continue;
            }
            if rec.seq <= cursor {
                skipped_already_delivered += 1;
                continue;
            }
            eligible.push(rec.clone());
            if eligible.len() >= batch_cap {
                break;
            }
        }

        let delivery_id = format!(
            "cdc-{}-{:x}-{}",
            sink_id,
            now_unix_nanos(),
            DELIVERY_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        if eligible.is_empty() {
            return Ok(CdcDeliveryReport {
                delivery_id,
                sink_id: sink_id.to_string(),
                delivered: true,
                records_sent: 0,
                skipped_already_delivered,
                attempts: 0,
                http_status: None,
                dlq_enqueued: false,
                last_delivered_seq: cursor,
                last_error: None,
            });
        }

        let batch_start_seq = eligible.iter().map(|r| r.seq).min().unwrap_or(0);
        let batch_end_seq = eligible.iter().map(|r| r.seq).max().unwrap_or(0);

        let (delivered, attempts, http_status, last_error) = Self::execute_target_delivery(
            sink_id,
            &tenant,
            &delivery_id,
            batch_start_seq,
            batch_end_seq,
            &eligible,
            &target,
            tls_cfg,
            None,
            None,
        )?;

        let mut dlq_enqueued = false;
        if delivered {
            let state_mut = self.sinks.get_mut(sink_id).unwrap();
            state_mut.last_delivered_seq = state_mut.last_delivered_seq.max(batch_end_seq);
            state_mut.delivered_batches = state_mut.delivered_batches.saturating_add(1);
            state_mut.delivered_records = state_mut
                .delivered_records
                .saturating_add(eligible.len() as u64);
        } else {
            if let Some(state_mut) = self.sinks.get_mut(sink_id) {
                state_mut.failed_deliveries = state_mut.failed_deliveries.saturating_add(1);
            }
            let entry = DlqEntry {
                delivery_id: delivery_id.clone(),
                sink_id: sink_id.to_string(),
                tenant_id: tenant,
                failed_at_ns: now_unix_nanos(),
                attempts,
                http_status,
                last_error: last_error
                    .clone()
                    .unwrap_or_else(|| "CDC delivery failed".into()),
                batch_start_seq,
                batch_end_seq,
                records: eligible.clone(),
            };
            if self.push_dlq_entry(entry) {
                if let Some(state_mut) = self.sinks.get_mut(sink_id) {
                    state_mut.dlq_entries = state_mut.dlq_entries.saturating_add(1);
                }
                dlq_enqueued = true;
            }
        }
        let new_cursor = self.sinks.get(sink_id).unwrap().last_delivered_seq;

        Ok(CdcDeliveryReport {
            delivery_id,
            sink_id: sink_id.to_string(),
            delivered,
            records_sent: if delivered { eligible.len() } else { 0 },
            skipped_already_delivered,
            attempts,
            http_status,
            dlq_enqueued,
            last_delivered_seq: new_cursor,
            last_error,
        })
    }

    /// Re-attempt delivery of all DLQ entries for `sink_id`, removing entries that now succeed
    /// and advancing `last_delivered_seq`. Returns `(replayed_ok, remaining_failed)`.
    pub fn replay_dlq(
        &mut self,
        sink_id: &str,
        tls_cfg: Option<&TlsClientConfig>,
    ) -> Result<(usize, usize)> {
        let state = self
            .sinks
            .get(sink_id)
            .ok_or_else(|| DbError::NotFound(format!("CDC sink '{sink_id}' not found")))?;
        let target = state.def.target.clone();
        let tenant = state.def.tenant_id.clone();

        let mut remaining = VecDeque::with_capacity(self.dlq.len());
        let mut replayed_ok = 0usize;
        let mut remaining_failed = 0usize;

        while let Some(mut entry) = self.dlq.pop_front() {
            if entry.sink_id != sink_id || entry.tenant_id != tenant {
                remaining.push_back(entry);
                continue;
            }
            let (ok, attempts, http_status, err) = match Self::execute_target_delivery(
                sink_id,
                &tenant,
                &entry.delivery_id,
                entry.batch_start_seq,
                entry.batch_end_seq,
                &entry.records,
                &target,
                tls_cfg,
                None,
                None,
            ) {
                Ok(outcome) => outcome,
                Err(e) => {
                    remaining.push_back(entry);
                    remaining.append(&mut self.dlq);
                    self.dlq = remaining;
                    self.recompute_dlq_bytes();
                    return Err(e);
                }
            };
            if ok {
                replayed_ok += 1;
                if let Some(st) = self.sinks.get_mut(sink_id) {
                    st.last_delivered_seq = st.last_delivered_seq.max(entry.batch_end_seq);
                    st.delivered_batches = st.delivered_batches.saturating_add(1);
                    st.delivered_records = st
                        .delivered_records
                        .saturating_add(entry.records.len() as u64);
                }
            } else {
                remaining_failed += 1;
                entry.attempts = entry.attempts.saturating_add(attempts);
                entry.http_status = http_status;
                if let Some(e) = err {
                    entry.last_error = e;
                }
                entry.failed_at_ns = now_unix_nanos();
                remaining.push_back(entry);
            }
        }
        self.dlq = remaining;
        self.recompute_dlq_bytes();
        Ok((replayed_ok, remaining_failed))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_target_delivery(
        sink_id: &str,
        tenant_id: &str,
        delivery_id: &str,
        batch_start_seq: u64,
        batch_end_seq: u64,
        records: &[CdcRecord],
        target: &CdcSinkTarget,
        tls_cfg: Option<&TlsClientConfig>,
        cancel: Option<&AtomicBool>,
        deadline: Option<Instant>,
    ) -> Result<(bool, u32, Option<u16>, Option<String>)> {
        let is_cancelled = || cancel.is_some_and(|c| c.load(Ordering::Acquire));
        let deadline_reached = || deadline.is_some_and(|d| Instant::now() >= d);
        let compute_attempt_deadline = |timeout_ms: u64| -> Option<Instant> {
            let now = Instant::now();
            match deadline {
                Some(dl) => {
                    if now >= dl {
                        None
                    } else {
                        Some((now + Duration::from_millis(timeout_ms.max(1))).min(dl))
                    }
                }
                None => Some(now + Duration::from_millis(timeout_ms.max(100))),
            }
        };
        let mut envelope = BTreeMap::new();
        envelope.insert("delivery_id".into(), JsonValue::String(delivery_id.into()));
        envelope.insert("sink_id".into(), JsonValue::String(sink_id.into()));
        envelope.insert("tenant_id".into(), JsonValue::String(tenant_id.into()));
        envelope.insert(
            "batch_start_seq".into(),
            JsonValue::Int(batch_start_seq as i64),
        );
        envelope.insert("batch_end_seq".into(), JsonValue::Int(batch_end_seq as i64));
        envelope.insert("record_count".into(), JsonValue::Int(records.len() as i64));
        envelope.insert(
            "records".into(),
            JsonValue::Array(records.iter().map(|r| r.to_json()).collect()),
        );
        let body_bytes = JsonValue::Object(envelope).to_canonical_string().into_bytes();

        match target {
            CdcSinkTarget::Webhook {
                url,
                hmac_secret,
                headers,
                secret_headers,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test,
            } => {
                let total_attempts = max_retries.saturating_add(1).max(1);
                let mut attempts = 0u32;
                let mut last_status = None;
                let mut last_err = None;
                for attempt in 0..total_attempts {
                    if is_cancelled() {
                        return Ok((
                            false,
                            attempts,
                            last_status,
                            Some("delivery cancelled during shutdown".into()),
                        ));
                    }
                    let Some(attempt_deadline) = compute_attempt_deadline(*timeout_ms) else {
                        return Ok((
                            false,
                            attempts,
                            last_status,
                            Some("delivery deadline exceeded".into()),
                        ));
                    };
                    attempts += 1;
                    let outcome = send_webhook_once(
                        url,
                        delivery_id,
                        hmac_secret.as_ref(),
                        headers,
                        secret_headers,
                        &body_bytes,
                        attempt_deadline,
                        *allow_private_endpoints_for_test,
                        tls_cfg,
                        cancel,
                    )?;
                    last_status = outcome.status_code;
                    if outcome.err_msg.is_none() {
                        return Ok((true, attempts, last_status, None));
                    }
                    last_err = outcome.err_msg;
                    if !outcome.retryable
                        || attempt + 1 >= total_attempts
                        || is_cancelled()
                        || deadline_reached()
                    {
                        break;
                    }
                    sleep_backoff_cancelable(*initial_backoff_ms, attempt, cancel, deadline);
                }
                Ok((false, attempts, last_status, last_err))
            }
            CdcSinkTarget::KafkaProduce {
                broker,
                topic,
                partition,
                acks,
                sasl_plain,
                use_tls,
                tls_server_name,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test,
            } => {
                let produce_recs: Vec<KafkaProduceRecord> = records
                    .iter()
                    .map(|r| KafkaProduceRecord {
                        key: Some(format!("{}:{}", r.tenant_id, r.seq).into_bytes()),
                        value: Some(r.to_json().to_canonical_string().into_bytes()),
                        timestamp_ms: Some((r.timestamp_ns / 1_000_000) as i64),
                        headers: vec![
                            KafkaRecordHeader {
                                key: "x-trajectdb-delivery-id".into(),
                                value: Some(delivery_id.as_bytes().to_vec()),
                            },
                            KafkaRecordHeader {
                                key: "x-trajectdb-op".into(),
                                value: Some(r.op.as_str().as_bytes().to_vec()),
                            },
                        ],
                    })
                    .collect();
                let total_attempts = max_retries.saturating_add(1).max(1);
                let mut attempts = 0u32;
                let mut last_err = None;
                for attempt in 0..total_attempts {
                    if is_cancelled() {
                        return Ok((
                            false,
                            attempts,
                            None,
                            Some("delivery cancelled during shutdown".into()),
                        ));
                    }
                    let Some(attempt_deadline) = compute_attempt_deadline(*timeout_ms) else {
                        return Ok((
                            false,
                            attempts,
                            None,
                            Some("delivery deadline exceeded".into()),
                        ));
                    };
                    let eff_timeout_ms = attempt_deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .clamp(1, u64::MAX as u128) as u64;
                    let cfg = KafkaClientConfig {
                        broker: broker.clone(),
                        client_id: format!("trajectdb-cdc-{sink_id}"),
                        use_tls: *use_tls,
                        tls_server_name: tls_server_name.clone(),
                        sasl_plain: sasl_plain.clone(),
                        timeout_ms: eff_timeout_ms,
                        allow_private_endpoints_for_test: *allow_private_endpoints_for_test,
                    };
                    attempts += 1;
                    let res = KafkaWireClient::connect_with_deadline_cancel(
                        &cfg,
                        tls_cfg,
                        Some(attempt_deadline),
                        cancel,
                    )
                    .and_then(|mut c| {
                        if is_cancelled() {
                            return Err(DbError::QueryCancelled(
                                "delivery cancelled during shutdown".into(),
                            ));
                        }
                        let Some(rem) = attempt_deadline
                            .checked_duration_since(Instant::now())
                            .filter(|d| !d.is_zero())
                        else {
                            return Err(DbError::Timeout("delivery deadline exceeded".into()));
                        };
                        let prod_timeout_ms =
                            rem.as_millis().clamp(1, i32::MAX as u128) as i32;
                        c.produce_with_opts(
                            crate::streaming::kafka_nats::KafkaProduceTarget {
                                topic,
                                partition: *partition,
                                acks: *acks,
                                timeout_ms: prod_timeout_ms,
                            },
                            &produce_recs,
                            crate::streaming::kafka_nats::KafkaIoControl {
                                deadline: Some(attempt_deadline),
                                cancel,
                            },
                        )
                    });
                    match res {
                        Ok(_) => return Ok((true, attempts, None, None)),
                        Err(e @ DbError::PermissionDenied(_))
                        | Err(e @ DbError::InvalidArgument(_)) => return Err(e),
                        Err(e) => {
                            last_err = Some(e.to_string());
                            if is_cancelled() || deadline_reached() {
                                break;
                            }
                            if attempt + 1 < total_attempts {
                                sleep_backoff_cancelable(
                                    *initial_backoff_ms,
                                    attempt,
                                    cancel,
                                    deadline,
                                );
                            }
                        }
                    }
                }
                Ok((false, attempts, None, last_err))
            }
            CdcSinkTarget::NatsPublish {
                addr,
                subject,
                jetstream_ack,
                auth_token,
                username,
                password,
                use_tls,
                tls_server_name,
                timeout_ms,
                max_retries,
                initial_backoff_ms,
                allow_private_endpoints_for_test,
            } => {
                let mut nats_hdrs = BTreeMap::new();
                nats_hdrs.insert("Nats-Msg-Id".into(), delivery_id.to_string());
                nats_hdrs.insert("X-TrajectDB-Sink-Id".into(), sink_id.to_string());

                let total_attempts = max_retries.saturating_add(1).max(1);
                let mut attempts = 0u32;
                let mut last_err = None;
                for attempt in 0..total_attempts {
                    if is_cancelled() {
                        return Ok((
                            false,
                            attempts,
                            None,
                            Some("delivery cancelled during shutdown".into()),
                        ));
                    }
                    let Some(attempt_deadline) = compute_attempt_deadline(*timeout_ms) else {
                        return Ok((
                            false,
                            attempts,
                            None,
                            Some("delivery deadline exceeded".into()),
                        ));
                    };
                    let eff_timeout_ms = attempt_deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .clamp(1, u64::MAX as u128) as u64;
                    let cfg = NatsClientConfig {
                        addr: addr.clone(),
                        client_name: format!("trajectdb-cdc-{sink_id}"),
                        auth_token: auth_token.clone(),
                        username: username.clone(),
                        password: password.clone(),
                        use_tls: *use_tls,
                        tls_server_name: tls_server_name.clone(),
                        timeout_ms: eff_timeout_ms,
                        allow_private_endpoints_for_test: *allow_private_endpoints_for_test,
                    };
                    attempts += 1;
                    let res = NatsJetStreamClient::connect_with_deadline_cancel(
                        &cfg,
                        tls_cfg,
                        Some(attempt_deadline),
                        cancel,
                    )
                    .and_then(|mut c| {
                        if is_cancelled() {
                            return Err(DbError::QueryCancelled(
                                "delivery cancelled during shutdown".into(),
                            ));
                        }
                        if Instant::now() >= attempt_deadline {
                            return Err(DbError::Timeout("delivery deadline exceeded".into()));
                        }
                        if *jetstream_ack {
                            c.jetstream_publish_with_deadline_cancel(
                                subject,
                                Some(&nats_hdrs),
                                &body_bytes,
                                Some(attempt_deadline),
                                cancel,
                            )?;
                        } else {
                            c.publish_with_headers_with_deadline_cancel(
                                subject,
                                None,
                                &nats_hdrs,
                                &body_bytes,
                                Some(attempt_deadline),
                                cancel,
                            )?;
                            c.ping_with_deadline_cancel(attempt_deadline, cancel)?;
                        }
                        Ok(())
                    });
                    match res {
                        Ok(()) => return Ok((true, attempts, None, None)),
                        Err(e @ DbError::PermissionDenied(_))
                        | Err(e @ DbError::InvalidArgument(_)) => return Err(e),
                        Err(e) => {
                            last_err = Some(e.to_string());
                            if is_cancelled() || deadline_reached() {
                                break;
                            }
                            if attempt + 1 < total_attempts {
                                sleep_backoff_cancelable(
                                    *initial_backoff_ms,
                                    attempt,
                                    cancel,
                                    deadline,
                                );
                            }
                        }
                    }
                }
                Ok((false, attempts, None, last_err))
            }
        }
    }
}

fn sleep_backoff_cancelable(
    initial_ms: u64,
    attempt: u32,
    cancel: Option<&AtomicBool>,
    deadline: Option<Instant>,
) {
    let shift = attempt.min(10);
    let total_ms = initial_ms
        .max(1)
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_MS);
    let mut slept = Duration::ZERO;
    let total = Duration::from_millis(total_ms);
    while slept < total {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            break;
        }
        let mut step = (total - slept).min(Duration::from_millis(25));
        if let Some(dl) = deadline {
            let Some(rem) = dl
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                break;
            };
            step = step.min(rem);
        }
        thread::sleep(step);
        slept = slept.saturating_add(step);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;

    fn sample_dlq_entry(sink_id: &str) -> DlqEntry {
        DlqEntry {
            delivery_id: format!("dlq-{sink_id}-1"),
            sink_id: sink_id.to_string(),
            tenant_id: String::new(),
            failed_at_ns: now_unix_nanos(),
            attempts: 1,
            http_status: None,
            last_error: "prior failure".into(),
            batch_start_seq: 1,
            batch_end_seq: 1,
            records: vec![CdcRecord {
                seq: 1,
                timestamp_ns: 1_700_000_000_000_000_000,
                tenant_id: String::new(),
                table: "spans".into(),
                op: CdcOp::Insert,
                payload: JsonValue::Object(BTreeMap::new()),
            }],
        }
    }

    #[test]
    fn cdc_replay_webhook_enforces_wall_clock_deadline_and_cancel_on_stalled_and_dripping_peer() {
        // 1. Slow-dripping peer: drips 1 byte every 20 ms without finishing headers.
        //    Overall wall-clock deadline must NOT be reset by partial reads.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let srv = thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                let mut conns = Vec::new();
                while !stop_srv.load(Ordering::Acquire) {
                    if let Ok((mut s, _)) = listener.accept() {
                        let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 4096];
                        let _ = s.read(&mut buf);
                        let stop_drip = Arc::clone(&stop_srv);
                        conns.push(thread::spawn(move || {
                            let bytes = b"HTTP/1.1 200 OK\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
                            for b in bytes {
                                if stop_drip.load(Ordering::Acquire) {
                                    break;
                                }
                                if s.write_all(&[*b]).is_err() {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(20));
                            }
                        }));
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
                for h in conns {
                    let _ = h.join();
                }
            });

            let entry = sample_dlq_entry("wh_drip");
            let target = CdcSinkTarget::Webhook {
                url: format!("http://{addr}/hook"),
                hmac_secret: None,
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                timeout_ms: 30_000,
                max_retries: 2,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: true,
            };
            let t0 = Instant::now();
            let (ok, _attempts, _status, _err) = CdcSinkManager::replay_dlq_entry_unlocked(
                &entry,
                &target,
                None,
                None,
                Some(Instant::now() + Duration::from_millis(140)),
            )
            .unwrap();
            let elapsed = t0.elapsed();
            stop.store(true, Ordering::Release);
            let _ = srv.join();
            assert!(!ok, "dripping peer must fail on wall-clock deadline");
            assert!(
                elapsed < Duration::from_millis(700),
                "dripping webhook peer overshot wall-clock deadline: {elapsed:?}"
            );
        }

        // 2. Short remaining budget (< 100 ms) must NOT be floored at 100 ms.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let srv = thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                let mut held = Vec::new();
                while !stop_srv.load(Ordering::Acquire) {
                    if let Ok((s, _)) = listener.accept() {
                        held.push(s);
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            });

            let entry = sample_dlq_entry("wh_short");
            let target = CdcSinkTarget::Webhook {
                url: format!("http://{addr}/hook"),
                hmac_secret: None,
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                timeout_ms: 30_000,
                max_retries: 0,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: true,
            };
            let t0 = Instant::now();
            for _ in 0..4 {
                let (ok, _attempts, _status, _err) = CdcSinkManager::replay_dlq_entry_unlocked(
                    &entry,
                    &target,
                    None,
                    None,
                    Some(Instant::now() + Duration::from_millis(20)),
                )
                .unwrap();
                assert!(!ok);
            }
            let elapsed = t0.elapsed();
            stop.store(true, Ordering::Release);
            let _ = srv.join();
            assert!(
                elapsed < Duration::from_millis(350),
                "4 x 20ms budgets were floored at >=100ms each: {elapsed:?}"
            );
        }

        // 3. Stalled peer during large write & response read responds promptly to shutdown cancel
        //    even when timeout_ms and deadline are 30 s.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let accepted = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let accepted_srv = Arc::clone(&accepted);
            let srv = thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                let mut held = Vec::new();
                while !stop_srv.load(Ordering::Acquire) {
                    if let Ok((s, _)) = listener.accept() {
                        accepted_srv.store(true, Ordering::Release);
                        // Intentionally never read so large writes hit socket backpressure.
                        held.push(s);
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            });

            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_bg = Arc::clone(&cancel);
            let url = format!("http://{addr}/hook");
            let big_body = vec![b'x'; 16 * 1024 * 1024];
            // 3a. Wall-clock deadline bounds stalled writes even without cancel.
            let t_wdl = Instant::now();
            let dl_outcome = send_webhook_once(
                &url,
                "dlq-write-deadline-1",
                None,
                &BTreeMap::new(),
                &BTreeMap::new(),
                &big_body,
                Instant::now() + Duration::from_millis(160),
                true,
                None,
                None,
            )
            .unwrap();
            let wdl_elapsed = t_wdl.elapsed();
            assert!(dl_outcome.err_msg.is_some());
            assert!(
                wdl_elapsed < Duration::from_millis(800),
                "stalled webhook write overshot wall-clock deadline: {wdl_elapsed:?}"
            );

            // 3b. Shutdown cancel interrupts stalled write promptly under a 30 s deadline.
            accepted.store(false, Ordering::Release);
            let h = thread::spawn(move || {
                send_webhook_once(
                    &url,
                    "dlq-write-cancel-1",
                    None,
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    &big_body,
                    Instant::now() + Duration::from_secs(30),
                    true,
                    None,
                    Some(&cancel_bg),
                )
            });

            let wait_start = Instant::now();
            while !accepted.load(Ordering::Acquire) && wait_start.elapsed() < Duration::from_secs(5)
            {
                thread::sleep(Duration::from_millis(5));
            }
            assert!(accepted.load(Ordering::Acquire), "mock webhook never accepted");
            thread::sleep(Duration::from_millis(40));
            let t_cancel = Instant::now();
            cancel.store(true, Ordering::Release);
            let outcome = h.join().unwrap().unwrap();
            let after_cancel = t_cancel.elapsed();
            stop.store(true, Ordering::Release);
            let _ = srv.join();
            assert!(outcome.err_msg.is_some());
            assert!(!outcome.retryable, "cancelled write must be non-retryable");
            assert!(
                after_cancel < Duration::from_millis(800),
                "cancelled webhook stalled-write took {after_cancel:?} after cancel"
            );
        }
    }

    #[test]
    fn cdc_replay_kafka_enforces_wall_clock_deadline_and_cancel_on_stalled_broker() {
        // Helper to read a Kafka request frame and extract (api_key, corr_id).
        fn read_kafka_frame(stream: &mut std::net::TcpStream) -> std::io::Result<(i16, i32)> {
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf)?;
            let len = i32::from_be_bytes(len_buf) as usize;
            let mut frame = vec![0u8; len];
            stream.read_exact(&mut frame)?;
            let api_key = i16::from_be_bytes([frame[0], frame[1]]);
            let corr_id = i32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]);
            Ok((api_key, corr_id))
        }

        // 1. Multi-phase SASL + Produce cumulative wall-clock deadline:
        //    SaslHandshake sleeps 180 ms before replying; SaslAuthenticate stalls forever.
        //    With a 260 ms overall deadline, total elapsed must stay near ~260 ms (< 420 ms),
        //    NOT restart a fresh 260 ms socket timeout for SaslAuthenticate (~440+ ms).
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let srv = thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                let mut held = Vec::new();
                while !stop_srv.load(Ordering::Acquire) {
                    if let Ok((mut s, _)) = listener.accept() {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        if let Ok((17, corr_id)) = read_kafka_frame(&mut s) {
                            thread::sleep(Duration::from_millis(180));
                            // SaslHandshake v1 response: corr_id, err=0, array[1]="PLAIN"
                            let mut body = Vec::new();
                            body.extend_from_slice(&corr_id.to_be_bytes());
                            body.extend_from_slice(&0i16.to_be_bytes());
                            body.extend_from_slice(&1i32.to_be_bytes());
                            body.extend_from_slice(&5i16.to_be_bytes());
                            body.extend_from_slice(b"PLAIN");
                            let _ = s.write_all(&(body.len() as i32).to_be_bytes());
                            let _ = s.write_all(&body);
                            let _ = s.flush();
                            // Read SaslAuthenticate request and intentionally stall without replying.
                            let _ = read_kafka_frame(&mut s);
                        }
                        held.push(s);
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            });

            let entry = sample_dlq_entry("kf_dl");
            let target = CdcSinkTarget::KafkaProduce {
                broker: addr.to_string(),
                topic: "tdb.cdc".into(),
                partition: 0,
                acks: 1,
                sasl_plain: Some(KafkaSaslPlain {
                    username: "u".into(),
                    password: SecretString::new("p"),
                }),
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 30_000,
                max_retries: 2,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: true,
            };
            let t0 = Instant::now();
            let (ok, _attempts, _status, _err) = CdcSinkManager::replay_dlq_entry_unlocked(
                &entry,
                &target,
                None,
                None,
                Some(Instant::now() + Duration::from_millis(260)),
            )
            .unwrap();
            let elapsed = t0.elapsed();
            stop.store(true, Ordering::Release);
            let _ = srv.join();
            assert!(!ok, "stalled Kafka broker must fail on wall-clock deadline");
            assert!(
                elapsed < Duration::from_millis(420),
                "Kafka multi-phase replay restarted per-phase timeout: {elapsed:?}"
            );
        }

        // 2. Shutdown cancel while stalled waiting for Kafka Produce response with 30 s budget.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let req_seen = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let req_seen_srv = Arc::clone(&req_seen);
            let srv = thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                let mut held = Vec::new();
                while !stop_srv.load(Ordering::Acquire) {
                    if let Ok((mut s, _)) = listener.accept() {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        if read_kafka_frame(&mut s).is_ok() {
                            req_seen_srv.store(true, Ordering::Release);
                        }
                        held.push(s);
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            });

            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_bg = Arc::clone(&cancel);
            let entry = sample_dlq_entry("kf_cancel");
            let target = CdcSinkTarget::KafkaProduce {
                broker: addr.to_string(),
                topic: "tdb.cdc".into(),
                partition: 0,
                acks: 1,
                sasl_plain: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 30_000,
                max_retries: 2,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: true,
            };
            let h = thread::spawn(move || {
                CdcSinkManager::replay_dlq_entry_unlocked(
                    &entry,
                    &target,
                    None,
                    Some(&cancel_bg),
                    Some(Instant::now() + Duration::from_secs(30)),
                )
            });

            let wait_start = Instant::now();
            while !req_seen.load(Ordering::Acquire) && wait_start.elapsed() < Duration::from_secs(5)
            {
                thread::sleep(Duration::from_millis(5));
            }
            assert!(req_seen.load(Ordering::Acquire), "mock Kafka broker never saw Produce");
            let t_cancel = Instant::now();
            cancel.store(true, Ordering::Release);
            let (ok, _attempts, _status, _err) = h.join().unwrap().unwrap();
            let after_cancel = t_cancel.elapsed();
            stop.store(true, Ordering::Release);
            let _ = srv.join();
            assert!(!ok);
            assert!(
                after_cancel < Duration::from_millis(800),
                "cancelled Kafka Produce replay took {after_cancel:?} after cancel"
            );
        }
    }

    /// A broker that closes the connection during the login can be about to restart, so the
    /// delivery is tried again.
    #[test]
    fn cdc_kafka_delivery_is_tried_again_when_the_connection_ends_during_the_login() {
        use crate::streaming::kafka_nats::{
            KafkaWireReader, KafkaWireWriter, KAFKA_API_SASL_AUTHENTICATE, KAFKA_API_SASL_HANDSHAKE,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Closes the first connection after its first request and serves the second one.
        let broker = thread::spawn(move || {
            for connection in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut len_buf = [0u8; 4];
                while sock.read_exact(&mut len_buf).is_ok() {
                    let mut frame = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                    sock.read_exact(&mut frame).unwrap();
                    if connection == 0 {
                        break;
                    }
                    let mut r = KafkaWireReader::new(&frame);
                    let api_key = r.read_i16().unwrap();
                    let _api_version = r.read_i16().unwrap();
                    let corr_id = r.read_i32().unwrap();
                    let mut w = KafkaWireWriter::new();
                    w.write_i32(corr_id);
                    match api_key {
                        KAFKA_API_SASL_HANDSHAKE => {
                            w.write_i16(0);
                            w.write_i32(1);
                            w.write_string("PLAIN").unwrap();
                        }
                        KAFKA_API_SASL_AUTHENTICATE => {
                            w.write_i16(0);
                            w.write_nullable_string(None).unwrap();
                            w.write_bytes(&[]).unwrap();
                            w.write_i64(0);
                        }
                        // Produce: one topic with partition 0, stored at offset 0.
                        _ => {
                            w.write_i32(1);
                            w.write_string("tdb.cdc").unwrap();
                            w.write_i32(1);
                            w.write_i32(0);
                            w.write_i16(0);
                            w.write_i64(0);
                            w.write_i64(-1);
                            w.write_i32(0);
                        }
                    }
                    let answer = w.into_bytes();
                    sock.write_all(&(answer.len() as u32).to_be_bytes())
                        .unwrap();
                    sock.write_all(&answer).unwrap();
                }
            }
        });

        let target = CdcSinkTarget::KafkaProduce {
            broker: addr.to_string(),
            topic: "tdb.cdc".into(),
            partition: 0,
            acks: 1,
            sasl_plain: Some(KafkaSaslPlain {
                username: "u".into(),
                password: SecretString::new("p"),
            }),
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 5_000,
            max_retries: 2,
            initial_backoff_ms: 10,
            allow_private_endpoints_for_test: true,
        };
        let (ok, attempts, _status, err) = CdcSinkManager::replay_dlq_entry_unlocked(
            &sample_dlq_entry("kf_login"),
            &target,
            None,
            None,
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .unwrap();
        assert!(ok, "the second attempt must deliver the batch: {err:?}");
        assert_eq!(attempts, 2);
        broker.join().unwrap();
    }

    #[test]
    fn cdc_replay_nats_enforces_wall_clock_deadline_and_cancel_on_stalled_broker() {
        fn spawn_mock_nats(
            connect_pong_delay: Duration,
            stop: Arc<AtomicBool>,
            pub_seen: Arc<AtomicBool>,
        ) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let h = thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                let mut held = Vec::new();
                while !stop.load(Ordering::Acquire) {
                    if let Ok((s, _)) = listener.accept() {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut writer = s.try_clone().unwrap();
                        let _ = writer.write_all(
                            b"INFO {\"server_id\":\"mock\",\"version\":\"2.10.0\",\"max_payload\":1048576,\"headers\":true,\"jetstream\":true}\r\n",
                        );
                        let _ = writer.flush();
                        let mut reader = BufReader::new(s);
                        let mut line = String::new();
                        let mut pong_sent = false;
                        while !stop.load(Ordering::Acquire) {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    let trimmed = line.trim();
                                    if !pong_sent && trimmed.eq_ignore_ascii_case("PING") {
                                        if !connect_pong_delay.is_zero() {
                                            thread::sleep(connect_pong_delay);
                                        }
                                        let _ = writer.write_all(b"PONG\r\n");
                                        let _ = writer.flush();
                                        pong_sent = true;
                                    } else if trimmed.starts_with("HPUB ") || trimmed.starts_with("PUB ") {
                                        pub_seen.store(true, Ordering::Release);
                                        // Intentionally never send JetStream PubAck.
                                        break;
                                    }
                                }
                            }
                        }
                        held.push((reader, writer));
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            });
            (addr, h)
        }

        // 1. Cumulative wall-clock deadline across NATS connect (200 ms) + JetStream PubAck stall:
        //    With a 300 ms overall deadline, jetstream_publish must clamp to the caller deadline
        //    (not start a fresh 300 ms timeout after connect!), finishing in < 460 ms.
        {
            let stop = Arc::new(AtomicBool::new(false));
            let pub_seen = Arc::new(AtomicBool::new(false));
            let (addr, srv) = spawn_mock_nats(
                Duration::from_millis(200),
                Arc::clone(&stop),
                Arc::clone(&pub_seen),
            );

            let entry = sample_dlq_entry("nats_dl");
            let target = CdcSinkTarget::NatsPublish {
                addr: addr.to_string(),
                subject: "tdb.cdc".into(),
                jetstream_ack: true,
                auth_token: None,
                username: None,
                password: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 30_000,
                max_retries: 2,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: true,
            };
            let t0 = Instant::now();
            let (ok, _attempts, _status, _err) = CdcSinkManager::replay_dlq_entry_unlocked(
                &entry,
                &target,
                None,
                None,
                Some(Instant::now() + Duration::from_millis(300)),
            )
            .unwrap();
            let elapsed = t0.elapsed();
            stop.store(true, Ordering::Release);
            let _ = srv.join();
            assert!(pub_seen.load(Ordering::Acquire), "NATS mock never received HPUB");
            assert!(!ok, "stalled JetStream PubAck must fail on wall-clock deadline");
            assert!(
                elapsed < Duration::from_millis(460),
                "NATS jetstream_publish started a fresh timeout instead of clamping to caller deadline: {elapsed:?}"
            );
        }

        // 2. Shutdown cancel while stalled waiting for JetStream PubAck with 30 s budget.
        {
            let stop = Arc::new(AtomicBool::new(false));
            let pub_seen = Arc::new(AtomicBool::new(false));
            let (addr, srv) =
                spawn_mock_nats(Duration::ZERO, Arc::clone(&stop), Arc::clone(&pub_seen));

            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_bg = Arc::clone(&cancel);
            let entry = sample_dlq_entry("nats_cancel");
            let target = CdcSinkTarget::NatsPublish {
                addr: addr.to_string(),
                subject: "tdb.cdc".into(),
                jetstream_ack: true,
                auth_token: None,
                username: None,
                password: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 30_000,
                max_retries: 2,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: true,
            };
            let h = thread::spawn(move || {
                CdcSinkManager::replay_dlq_entry_unlocked(
                    &entry,
                    &target,
                    None,
                    Some(&cancel_bg),
                    Some(Instant::now() + Duration::from_secs(30)),
                )
            });

            let wait_start = Instant::now();
            while !pub_seen.load(Ordering::Acquire) && wait_start.elapsed() < Duration::from_secs(5)
            {
                thread::sleep(Duration::from_millis(5));
            }
            assert!(pub_seen.load(Ordering::Acquire), "NATS mock never received HPUB");
            let t_cancel = Instant::now();
            cancel.store(true, Ordering::Release);
            let (ok, _attempts, _status, _err) = h.join().unwrap().unwrap();
            let after_cancel = t_cancel.elapsed();
            stop.store(true, Ordering::Release);
            let _ = srv.join();
            assert!(!ok);
            assert!(
                after_cancel < Duration::from_millis(800),
                "cancelled NATS JetStream replay took {after_cancel:?} after cancel"
            );
        }
    }
}
