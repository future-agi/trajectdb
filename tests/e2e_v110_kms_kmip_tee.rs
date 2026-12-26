//! Comprehensive E2E Verification Suite for TrajectDB v1.10.0:
//! 1. Azure Key Vault REST API 7.4 over HTTPS/TLS 1.3 + Azure IMDS & Entra ID OAuth2 Token Refresh
//! 2. OASIS KMIP 2.1 Binary TTLV HSM KMS Provider over Mandatory TLS 1.3 mTLS + resource-limit Defenses
//! 3. AWS IMDSv2 / STS AssumeRole & GCP Metadata / OAuth2 / Service Account JWT Refresh + KmsDekCache
//! 4. Confidential Computing TEE Attestation: Intel TDX DCAP Quote v4 & AMD SEV-SNP Report v2

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::json;
use trajectdb::crypto::aead::{decrypt_aead, derive_key_from_secret, encrypt_aead_with_kid};
use trajectdb::crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::enterprise::{
    base64url_decode, base64url_encode, rsa_verify_pkcs1v15_sha256, AwsKmsProvider,
    AwsStsImdsCredentialManager, AzureKeyVaultKmsProvider, AzureKeyWrapAlgorithm,
    AzureTokenManager, GcpKmsProvider, GcpOAuthCredentialManager, KmipCipherMode,
    KmipHsmKmsProvider, KmipTtlvItem, KmipTtlvValue, KmsDekCache, KmsEnvelopeManager, KmsProvider,
    KMIP_MODE_CBC, KMIP_MODE_GCM, KMIP_OP_DECRYPT, KMIP_OP_ENCRYPT, KMIP_OP_GET,
    KMIP_RESULT_OPERATION_FAILED, KMIP_RESULT_SUCCESS, KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG,
    KMIP_TAG_BATCH_COUNT, KMIP_TAG_BATCH_ITEM, KMIP_TAG_BLOCK_CIPHER_MODE,
    KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS, KMIP_TAG_DATA, KMIP_TAG_IV_COUNTER_NONCE,
    KMIP_TAG_OPERATION, KMIP_TAG_PROTOCOL_VERSION, KMIP_TAG_PROTOCOL_VERSION_MAJOR,
    KMIP_TAG_PROTOCOL_VERSION_MINOR, KMIP_TAG_REQUEST_HEADER, KMIP_TAG_REQUEST_MESSAGE,
    KMIP_TAG_REQUEST_PAYLOAD, KMIP_TAG_RESPONSE_HEADER, KMIP_TAG_RESPONSE_MESSAGE,
    KMIP_TAG_RESPONSE_PAYLOAD, KMIP_TAG_RESULT_MESSAGE, KMIP_TAG_RESULT_STATUS,
    KMIP_TAG_UNIQUE_IDENTIFIER, MAX_TTLV_BYTES,
};
use trajectdb::security::tee_attestation::{
    compute_tee_report_data_binding, ecdsa_p256_public_key, ecdsa_p384_public_key,
    verify_tee_attestation, SevSnpReportV2, TdxQuoteHeader, TdxQuoteSignatureData, TdxQuoteV4,
    TdxReportBody, TeeAttestationBundle, TeeMeasurementPolicy, TeePlatform, TeeProvider,
    INTEL_QE_VENDOR_ID, SEV_SNP_POLICY_DEBUG, SEV_SNP_POLICY_MIGRATE_MA,
    SEV_SNP_POLICY_RESERVED_MUST_BE_ONE, SEV_SNP_POLICY_SMT, SEV_SNP_REPORT_V2_LEN,
    SEV_SNP_REPORT_VERSION_2, SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384, TDX_ATT_KEY_TYPE_ECDSA_P256,
    TDX_QUOTE_VERSION_4, TDX_TDATTR_DEBUG, TDX_TEE_TYPE,
};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v110_t3_{prefix}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Generate a fresh CA, server certificate (for `localhost` / `127.0.0.1`), and client cert for TLS/mTLS tests.
struct TestPki {
    ca_pem: Vec<u8>,
    srv_cert_pem: Vec<u8>,
    srv_key_pem: Vec<u8>,
    cli_cert_pem: Vec<u8>,
    cli_key_pem: Vec<u8>,
}

impl TestPki {
    fn generate() -> Self {
        let mut ca_params = rcgen::CertificateParams::new(vec!["trajectdb-v110-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let srv_params =
            rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let cli_params = rcgen::CertificateParams::new(vec!["trajectdb-kms-client".into()]).unwrap();
        let cli_key = rcgen::KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

        Self {
            ca_pem: ca_cert.pem().into_bytes(),
            srv_cert_pem: srv_cert.pem().into_bytes(),
            srv_key_pem: srv_key.serialize_pem().into_bytes(),
            cli_cert_pem: cli_cert.pem().into_bytes(),
            cli_key_pem: cli_key.serialize_pem().into_bytes(),
        }
    }

    fn server_tls(&self, require_mtls: bool) -> TlsServerConfig {
        TlsServerConfig::from_pem_bytes(
            &self.srv_cert_pem,
            &self.srv_key_pem,
            if require_mtls {
                Some(&self.ca_pem)
            } else {
                None
            },
        )
        .unwrap()
    }

    fn client_tls(&self, with_mtls: bool) -> TlsClientConfig {
        if with_mtls {
            TlsClientConfig::from_mtls_pem_bytes(&self.ca_pem, &self.cli_cert_pem, &self.cli_key_pem)
                .unwrap()
        } else {
            TlsClientConfig::from_pem_bytes(&self.ca_pem, None).unwrap()
        }
    }
}

struct HttpReq {
    method: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_http_req(stream: &mut impl Read) -> Option<HttpReq> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos;
                    break;
                }
            }
            Err(_) => return None,
        }
    }
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kl == "content-length" {
                content_len = vt.parse().unwrap_or(0);
            }
            headers.insert(kl, vt);
        }
    }
    let mut body = raw[header_end + 4..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    body.truncate(content_len);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target, None),
    };
    Some(HttpReq {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn write_http_resp(
    stream: &mut impl Write,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

struct MockServerHandle {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServerHandle {
    fn spawn<F>(tls: Option<TlsServerConfig>, handler: F) -> Self
    where
        F: Fn(MaybeTlsStream) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handler = Arc::new(handler);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let stream = match &tls {
                            Some(cfg) => match cfg.accept(tcp) {
                                Ok(s) => s,
                                Err(_) => continue,
                            },
                            None => MaybeTlsStream::Plain(tcp),
                        };
                        let h = handler.clone();
                        thread::spawn(move || h(stream));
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
            stop,
            handle: Some(handle),
        }
    }

    fn port(&self) -> u16 {
        self.addr.rsplit(':').next().unwrap().parse().unwrap()
    }
}

impl Drop for MockServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn format_future_iso8601_utc(offset_secs: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let secs = (now + offset_secs).max(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

// ============================================================================
// TEST 1: Azure Key Vault REST API 7.4 (HTTPS TLS 1.3 + IMDS + OAuth2 + destination-host validation)
// ============================================================================

#[test]
fn test_1_azure_key_vault_74_https_imds_oauth2_and_envelope_manager() {
    let pki = TestPki::generate();
    let dir = TempDirGuard::new("azure_kv");

    let valid_tokens: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![
        "static-az-token-v1".into(),
        "imds-token-1".into(),
        "imds-token-2".into(),
        "aad-token-1".into(),
        "aad-token-2".into(),
    ]));
    let wrap_calls = Arc::new(AtomicUsize::new(0));
    let unwrap_calls = Arc::new(AtomicUsize::new(0));
    let last_alg = Arc::new(Mutex::new(String::new()));
    let return_bad_b64 = Arc::new(AtomicBool::new(false));
    let kek = derive_key_from_secret("azure-kv-mock-hsm-kek-74");

    let vt_bg = valid_tokens.clone();
    let wc_bg = wrap_calls.clone();
    let uc_bg = unwrap_calls.clone();
    let la_bg = last_alg.clone();
    let bad_b64_bg = return_bad_b64.clone();

    let kv_server = MockServerHandle::spawn(Some(pki.server_tls(false)), move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        let auth = req.headers.get("authorization").cloned().unwrap_or_default();
        let token = auth.strip_prefix("Bearer ").unwrap_or("");
        if !vt_bg.lock().unwrap().iter().any(|t| t == token) {
            write_http_resp(
                &mut stream,
                401,
                "Unauthorized",
                "application/json",
                r#"{"error":{"code":"Unauthorized","message":"invalid bearer token"}}"#,
            );
            return;
        }
        if req.query.as_deref() != Some("api-version=7.4") {
            write_http_resp(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                r#"{"error":{"code":"BadParameter","message":"api-version=7.4 required"}}"#,
            );
            return;
        }
        let parsed = match json::parse(&String::from_utf8_lossy(&req.body)) {
            Ok(v) => v,
            Err(_) => {
                write_http_resp(&mut stream, 400, "Bad Request", "application/json", "{}");
                return;
            }
        };
        let alg = parsed.get("alg").and_then(|v| v.as_str()).unwrap_or("");
        let val_str = parsed.get("value").and_then(|v| v.as_str()).unwrap_or("");
        // Enforce strict Base64URL (no '+', '/', or '=' padding per Azure Key Vault 7.4 spec!)
        if val_str.contains('+') || val_str.contains('/') || val_str.contains('=') {
            write_http_resp(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                r#"{"error":{"code":"BadParameter","message":"value must be unpadded base64url"}}"#,
            );
            return;
        }
        let Ok(raw_val) = base64url_decode(val_str) else {
            write_http_resp(&mut stream, 400, "Bad Request", "application/json", "{}");
            return;
        };
        *la_bg.lock().unwrap() = alg.to_string();

        if req.method == "POST" && req.path.starts_with("/keys/") && req.path.ends_with("/wrapkey") {
            wc_bg.fetch_add(1, Ordering::Relaxed);
            let aad = format!("{}|{alg}", req.path.trim_end_matches("/wrapkey"));
            let sealed = encrypt_aead_with_kid(1, &kek, aad.as_bytes(), &raw_val).unwrap();
            let encoded = if bad_b64_bg.load(Ordering::Relaxed) {
                format!("{}==+", base64_encode(&sealed))
            } else {
                base64url_encode(&sealed)
            };
            let kid = format!("https://localhost{}", req.path.trim_end_matches("/wrapkey"));
            let resp = format!(r#"{{"kid":"{kid}","value":"{encoded}"}}"#);
            write_http_resp(&mut stream, 200, "OK", "application/json", &resp);
        } else if req.method == "POST"
            && req.path.starts_with("/keys/")
            && req.path.ends_with("/unwrapkey")
        {
            uc_bg.fetch_add(1, Ordering::Relaxed);
            let aad = format!("{}|{alg}", req.path.trim_end_matches("/unwrapkey"));
            match decrypt_aead(&kek, aad.as_bytes(), &raw_val) {
                Ok(pt) => {
                    let kid = format!("https://localhost{}", req.path.trim_end_matches("/unwrapkey"));
                    let resp = format!(r#"{{"kid":"{kid}","value":"{}"}}"#, base64url_encode(&pt));
                    write_http_resp(&mut stream, 200, "OK", "application/json", &resp);
                }
                Err(_) => {
                    write_http_resp(
                        &mut stream,
                        400,
                        "Bad Request",
                        "application/json",
                        r#"{"error":{"code":"BadParameter","message":"unwrap failed"}}"#,
                    );
                }
            }
        } else {
            write_http_resp(&mut stream, 404, "Not Found", "application/json", "{}");
        }
    });

    let kv_https_url = format!("https://localhost:{}", kv_server.port());
    let cli_tls = pki.client_tls(false);

    // 1A. Static Bearer token over live HTTPS/TLS 1.3 + RSA-OAEP-256, RSA-OAEP, A256KW
    for alg in [
        AzureKeyWrapAlgorithm::RsaOaep256,
        AzureKeyWrapAlgorithm::RsaOaep,
        AzureKeyWrapAlgorithm::A256Kw,
    ] {
        let az = AzureKeyVaultKmsProvider::new(&kv_https_url, "static-az-token-v1")
            .unwrap()
            .with_algorithm(alg)
            .with_tls(Some(cli_tls.clone()));
        let (dek, wrapped) = az.generate_data_key("trajectdb-kek/v2026").unwrap();
        assert_eq!(dek.len(), 32);
        assert_eq!(*last_alg.lock().unwrap(), alg.as_str());
        let unwrapped = az.decrypt_data_key("trajectdb-kek/v2026", &wrapped).unwrap();
        assert_eq!(dek, unwrapped);
    }

    // Wrong static bearer token fails closed
    let bad_az = AzureKeyVaultKmsProvider::new(&kv_https_url, "wrong-token")
        .unwrap()
        .with_tls(Some(cli_tls.clone()));
    assert!(bad_az.generate_data_key("trajectdb-kek/v1").is_err());

    // Strict Base64URL response enforcement: non-base64url response fails closed!
    return_bad_b64.store(true, Ordering::Relaxed);
    let az_strict = AzureKeyVaultKmsProvider::new(&kv_https_url, "static-az-token-v1")
        .unwrap()
        .with_tls(Some(cli_tls.clone()));
    assert!(az_strict.generate_data_key("trajectdb-kek/v1").is_err());
    return_bad_b64.store(false, Ordering::Relaxed);

    // 1B. Azure IMDS Managed Identity token server (with Metadata: true & expiry refresh)
    let imds_calls = Arc::new(AtomicUsize::new(0));
    let imds_calls_bg = imds_calls.clone();
    let imds_server = MockServerHandle::spawn(None, move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        if req.headers.get("metadata").map(String::as_str) != Some("true") {
            write_http_resp(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                r#"{"error":"missing Metadata: true header"}"#,
            );
            return;
        }
        if req.method != "GET" || req.path != "/metadata/identity/oauth2/token" {
            write_http_resp(&mut stream, 404, "Not Found", "application/json", "{}");
            return;
        }
        let n = imds_calls_bg.fetch_add(1, Ordering::Relaxed) + 1;
        let tok = if n == 1 { "imds-token-1" } else { "imds-token-2" };
        // Real Azure IMDS encodes expires_in as a string!
        let resp = format!(
            r#"{{"access_token":"{tok}","expires_in":"3599","resource":"https://vault.azure.net","token_type":"Bearer"}}"#
        );
        write_http_resp(&mut stream, 200, "OK", "application/json", &resp);
    });
    let imds_url = format!("http://{}", imds_server.addr);
    let az_imds = AzureKeyVaultKmsProvider::with_imds(
        &kv_https_url,
        Some(&imds_url),
        Some("mi-client-123".into()),
    )
    .unwrap()
    .with_key_version("ver42")
    .unwrap()
    .with_tls(Some(cli_tls.clone()));

    let (d1, w1) = az_imds.generate_data_key("prod-master").unwrap();
    let u1 = az_imds.decrypt_data_key("prod-master", &w1).unwrap();
    assert_eq!(d1, u1);
    assert_eq!(imds_calls.load(Ordering::Relaxed), 1, "IMDS token MUST be cached across calls");
    assert_eq!(az_imds.token_manager().refresh_count(), 1);

    // Force invalidation -> refreshes automatically to imds-token-2!
    az_imds.token_manager().invalidate();
    let u2 = az_imds.decrypt_data_key("prod-master", &w1).unwrap();
    assert_eq!(d1, u2);
    assert_eq!(imds_calls.load(Ordering::Relaxed), 2);
    assert_eq!(az_imds.token_manager().refresh_count(), 2);

    // 1C. Azure AD / Entra ID OAuth2 Client-Credentials token server (with automatic expiry refresh)
    let aad_calls = Arc::new(AtomicUsize::new(0));
    let aad_calls_bg = aad_calls.clone();
    let aad_server = MockServerHandle::spawn(None, move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        if req.method != "POST" || req.path != "/tenant-acme-99/oauth2/v2.0/token" {
            write_http_resp(&mut stream, 404, "Not Found", "application/json", "{}");
            return;
        }
        let body = String::from_utf8_lossy(&req.body);
        if !body.contains("grant_type=client_credentials")
            || !body.contains("client_id=app-client-1")
            || !body.contains("client_secret=super-secret-val")
        {
            write_http_resp(&mut stream, 401, "Unauthorized", "application/json", "{}");
            return;
        }
        let n = aad_calls_bg.fetch_add(1, Ordering::Relaxed) + 1;
        // Return expires_in=30 on first call (< 60s refresh margin -> triggers refresh on next call!)
        let (tok, exp) = if n == 1 {
            ("aad-token-1", 30)
        } else {
            ("aad-token-2", 3600)
        };
        let resp = format!(r#"{{"token_type":"Bearer","expires_in":{exp},"access_token":"{tok}"}}"#);
        write_http_resp(&mut stream, 200, "OK", "application/json", &resp);
    });
    let aad_url = format!("http://{}", aad_server.addr);
    let az_aad = AzureKeyVaultKmsProvider::with_client_credentials(
        &kv_https_url,
        Some(&aad_url),
        "tenant-acme-99",
        "app-client-1",
        "super-secret-val",
    )
    .unwrap()
    .with_tls(Some(cli_tls.clone()));
    let (da, wa) = az_aad.generate_data_key("aad-key/v1").unwrap();
    // Because expires_in=30 <= 60s refresh margin, next call MUST refresh automatically!
    let ua = az_aad.decrypt_data_key("aad-key/v1", &wa).unwrap();
    assert_eq!(da, ua);
    assert_eq!(aad_calls.load(Ordering::Relaxed), 2);
    // Third call hits cached aad-token-2 (expires_in=3600)!
    let ua2 = az_aad.decrypt_data_key("aad-key/v1", &wa).unwrap();
    assert_eq!(da, ua2);
    assert_eq!(aad_calls.load(Ordering::Relaxed), 2);

    // 1D. Path traversal, header control-character validation, and destination-host validation fail-closed defenses
    assert!(AzureKeyVaultKmsProvider::new("http://evil.vault.azure.net", "tok").is_err());
    assert!(AzureKeyVaultKmsProvider::new("http://169.254.169.254", "tok").is_err());
    assert!(AzureKeyVaultKmsProvider::new(&kv_https_url, "tok\r\nX-Evil: 1").is_err());
    assert!(AzureTokenManager::imds(Some("http://evil.example.com"), None, None).is_err());
    assert!(
        AzureTokenManager::client_credentials(None, "../evil", "cid", "sec").is_err(),
        "tenant_id traversal must be rejected"
    );
    for bad_key in [
        "",
        "../secret",
        "key/../other",
        "key/v1?api-version=1.0",
        "key/v1#frag",
        "key/v1/extra",
        "/leading",
        "trailing/",
    ] {
        assert!(
            az_aad.generate_data_key(bad_key).is_err(),
            "bad Azure key_id '{bad_key}' MUST be rejected"
        );
    }

    // 1E. Full KmsEnvelopeManager + TrajectDb encrypted write, rotation, & cold reopen with Azure KV!
    let db_dir = dir.path().join("azure_db");
    let t1 = TraceId::new_random();
    {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.kms_provider = Some(Arc::new(az_imds.clone()));
        cfg.kms_key_id = Some("trajectdb-prod/v1".into());
        let db = TrajectDb::open(cfg).unwrap();
        let s1 = Span {
            trace_id: t1,
            span_id: SpanId::new_random(),
            name: "azure_span_kid1".into(),
            kind: SpanKind::Llm,
            start_ns: 1_750_000_000_000_000_000,
            end_ns: 1_750_000_000_100_000_000,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        db.ingest_span(s1).unwrap();
        db.flush().unwrap();

        let mgr = db.kms_envelope_manager().unwrap();
        let rot = mgr.rotate_active_key().unwrap();
        assert_eq!(rot.provider, "azure_key_vault");
        assert_eq!(rot.new_kid, 2);

        let s2 = Span {
            trace_id: t1,
            span_id: SpanId::new_random(),
            name: "azure_span_kid2".into(),
            kind: SpanKind::Tool,
            start_ns: 1_750_000_001_000_000_000,
            end_ns: 1_750_000_001_100_000_000,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        db.ingest_span(s2).unwrap();
        db.flush().unwrap();
    }
    {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.kms_provider = Some(Arc::new(az_imds));
        cfg.kms_key_id = Some("trajectdb-prod/v1".into());
        let db2 = TrajectDb::open(cfg).unwrap();
        let qr = db2
            .query("SELECT name FROM spans ORDER BY start_ns ASC")
            .unwrap();
        assert_eq!(qr.rows.len(), 2);
        assert_eq!(qr.rows[0][0].as_str(), Some("azure_span_kid1"));
        assert_eq!(qr.rows[1][0].as_str(), Some("azure_span_kid2"));
    }
    assert!(wrap_calls.load(Ordering::Relaxed) >= 5);
    assert!(unwrap_calls.load(Ordering::Relaxed) >= 5);
}

// ============================================================================
// TEST 2: OASIS KMIP 2.1 Binary TTLV HSM over Mandatory mTLS + resource-limit Defenses
// ============================================================================

#[test]
fn test_2_kmip_21_ttlv_binary_mtls_hsm_and_dos_defenses() {
    let pki = TestPki::generate();
    let dir = TempDirGuard::new("kmip_hsm");

    let hsm_keys: Arc<Mutex<HashMap<String, [u8; 32]>>> = Arc::new(Mutex::new({
        let mut m = HashMap::new();
        m.insert(
            "hsm-key-trajectdb-01".to_string(),
            derive_key_from_secret("kmip-hsm-fips-kek-01"),
        );
        m
    }));
    let encrypt_count = Arc::new(AtomicUsize::new(0));
    let decrypt_count = Arc::new(AtomicUsize::new(0));
    let get_count = Arc::new(AtomicUsize::new(0));

    let keys_bg = hsm_keys.clone();
    let ec_bg = encrypt_count.clone();
    let dc_bg = decrypt_count.clone();
    let gc_bg = get_count.clone();

    // Live OASIS KMIP 2.1 Binary TTLV HSM server enforcing MANDATORY mTLS!
    let kmip_server = MockServerHandle::spawn(Some(pki.server_tls(true)), move |mut stream| {
        let Ok(req) = KmipTtlvItem::read_from_stream(&mut stream) else {
            return;
        };
        if req.tag != KMIP_TAG_REQUEST_MESSAGE {
            return;
        }
        let Some(hdr) = req.find_child(KMIP_TAG_REQUEST_HEADER) else {
            return;
        };
        let pv = hdr.find_child(KMIP_TAG_PROTOCOL_VERSION);
        let major = pv
            .and_then(|p| p.find_child(KMIP_TAG_PROTOCOL_VERSION_MAJOR))
            .and_then(|c| c.as_integer())
            .unwrap_or(0);
        let minor = pv
            .and_then(|p| p.find_child(KMIP_TAG_PROTOCOL_VERSION_MINOR))
            .and_then(|c| c.as_integer())
            .unwrap_or(0);
        if (major, minor) != (2, 1) {
            return;
        }
        let Some(batch_item) = req.find_child(KMIP_TAG_BATCH_ITEM) else {
            return;
        };
        let op = batch_item
            .find_child(KMIP_TAG_OPERATION)
            .and_then(|c| c.as_enumeration())
            .unwrap_or(0);
        let Some(payload) = batch_item.find_child(KMIP_TAG_REQUEST_PAYLOAD) else {
            return;
        };
        let uid = payload
            .find_child(KMIP_TAG_UNIQUE_IDENTIFIER)
            .and_then(|c| c.as_str())
            .unwrap_or("");
        let mode = payload
            .find_child(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS)
            .and_then(|cp| cp.find_child(KMIP_TAG_BLOCK_CIPHER_MODE))
            .and_then(|c| c.as_enumeration())
            .unwrap_or(KMIP_MODE_GCM);

        let key_opt = keys_bg.lock().unwrap().get(uid).copied();
        let make_resp = |status: u32, resp_payload: Option<KmipTtlvItem>, err_msg: Option<&str>| {
            let mut bi = vec![
                KmipTtlvItem::enumeration(KMIP_TAG_OPERATION, op),
                KmipTtlvItem::enumeration(KMIP_TAG_RESULT_STATUS, status),
            ];
            if let Some(m) = err_msg {
                bi.push(KmipTtlvItem::text(KMIP_TAG_RESULT_MESSAGE, m));
            }
            if let Some(p) = resp_payload {
                bi.push(p);
            }
            KmipTtlvItem::structure(
                KMIP_TAG_RESPONSE_MESSAGE,
                vec![
                    KmipTtlvItem::structure(
                        KMIP_TAG_RESPONSE_HEADER,
                        vec![
                            KmipTtlvItem::structure(
                                KMIP_TAG_PROTOCOL_VERSION,
                                vec![
                                    KmipTtlvItem::integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, 2),
                                    KmipTtlvItem::integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, 1),
                                ],
                            ),
                            KmipTtlvItem::integer(KMIP_TAG_BATCH_COUNT, 1),
                        ],
                    ),
                    KmipTtlvItem::structure(KMIP_TAG_BATCH_ITEM, bi),
                ],
            )
        };

        let resp = match key_opt {
            None => make_resp(
                KMIP_RESULT_OPERATION_FAILED,
                None,
                Some("key not found or revoked in HSM"),
            ),
            Some(kek) => match op {
                KMIP_OP_GET => {
                    gc_bg.fetch_add(1, Ordering::Relaxed);
                    make_resp(
                        KMIP_RESULT_SUCCESS,
                        Some(KmipTtlvItem::structure(
                            KMIP_TAG_RESPONSE_PAYLOAD,
                            vec![KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, uid)],
                        )),
                        None,
                    )
                }
                KMIP_OP_ENCRYPT => {
                    ec_bg.fetch_add(1, Ordering::Relaxed);
                    let pt = payload
                        .find_child(KMIP_TAG_DATA)
                        .and_then(|c| c.as_bytes())
                        .unwrap_or(&[]);
                    let iv = payload
                        .find_child(KMIP_TAG_IV_COUNTER_NONCE)
                        .and_then(|c| c.as_bytes())
                        .unwrap_or(&[]);
                    if mode == KMIP_MODE_GCM && iv.len() == 12 {
                        let cipher = Aes256Gcm::new_from_slice(&kek).unwrap();
                        let ct_and_tag = cipher.encrypt(Nonce::from_slice(iv), pt).unwrap();
                        let split = ct_and_tag.len() - 16;
                        make_resp(
                            KMIP_RESULT_SUCCESS,
                            Some(KmipTtlvItem::structure(
                                KMIP_TAG_RESPONSE_PAYLOAD,
                                vec![
                                    KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, uid),
                                    KmipTtlvItem::bytes(KMIP_TAG_DATA, ct_and_tag[..split].to_vec()),
                                    KmipTtlvItem::bytes(KMIP_TAG_IV_COUNTER_NONCE, iv.to_vec()),
                                    KmipTtlvItem::bytes(
                                        KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG,
                                        ct_and_tag[split..].to_vec(),
                                    ),
                                ],
                            )),
                            None,
                        )
                    } else if mode == KMIP_MODE_CBC && iv.len() == 16 {
                        // Use real AEAD bound to CBC IV inside mock HSM
                        let sealed = encrypt_aead_with_kid(1, &kek, iv, pt).unwrap();
                        make_resp(
                            KMIP_RESULT_SUCCESS,
                            Some(KmipTtlvItem::structure(
                                KMIP_TAG_RESPONSE_PAYLOAD,
                                vec![
                                    KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, uid),
                                    KmipTtlvItem::bytes(KMIP_TAG_DATA, sealed),
                                    KmipTtlvItem::bytes(KMIP_TAG_IV_COUNTER_NONCE, iv.to_vec()),
                                ],
                            )),
                            None,
                        )
                    } else {
                        make_resp(KMIP_RESULT_OPERATION_FAILED, None, Some("bad mode or IV"))
                    }
                }
                KMIP_OP_DECRYPT => {
                    dc_bg.fetch_add(1, Ordering::Relaxed);
                    let ct = payload
                        .find_child(KMIP_TAG_DATA)
                        .and_then(|c| c.as_bytes())
                        .unwrap_or(&[]);
                    let iv = payload
                        .find_child(KMIP_TAG_IV_COUNTER_NONCE)
                        .and_then(|c| c.as_bytes())
                        .unwrap_or(&[]);
                    let tag = payload
                        .find_child(KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG)
                        .and_then(|c| c.as_bytes())
                        .unwrap_or(&[]);
                    let dec_res = if mode == KMIP_MODE_GCM && iv.len() == 12 && tag.len() == 16 {
                        let cipher = Aes256Gcm::new_from_slice(&kek).unwrap();
                        let mut combined = Vec::with_capacity(ct.len() + tag.len());
                        combined.extend_from_slice(ct);
                        combined.extend_from_slice(tag);
                        cipher
                            .decrypt(Nonce::from_slice(iv), combined.as_slice())
                            .map_err(|_| ())
                    } else if mode == KMIP_MODE_CBC && iv.len() == 16 {
                        decrypt_aead(&kek, iv, ct).map_err(|_| ())
                    } else {
                        Err(())
                    };
                    match dec_res {
                        Ok(pt) => make_resp(
                            KMIP_RESULT_SUCCESS,
                            Some(KmipTtlvItem::structure(
                                KMIP_TAG_RESPONSE_PAYLOAD,
                                vec![
                                    KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, uid),
                                    KmipTtlvItem::bytes(KMIP_TAG_DATA, pt),
                                ],
                            )),
                            None,
                        ),
                        Err(()) => make_resp(
                            KMIP_RESULT_OPERATION_FAILED,
                            None,
                            Some("AEAD authentication tag verification failed"),
                        ),
                    }
                }
                _ => make_resp(KMIP_RESULT_OPERATION_FAILED, None, Some("unsupported op")),
            },
        };
        if let Ok(wire) = resp.encode() {
            let _ = stream.write_all(&wire);
            let _ = stream.flush();
        }
    });

    // 2A. Valid mTLS client -> KMIP 2.1 Encrypt/Decrypt (GCM + CBC) + Get + TrajectDb integration!
    let mtls_cfg = pki.client_tls(true);
    let kmip_gcm = KmipHsmKmsProvider::new("localhost", kmip_server.port(), mtls_cfg.clone())
        .unwrap()
        .with_protocol_version(2, 1)
        .with_cipher_mode(KmipCipherMode::Aes256Gcm);

    let obj = kmip_gcm.get_managed_object("hsm-key-trajectdb-01").unwrap();
    assert_eq!(
        obj.find_child(KMIP_TAG_UNIQUE_IDENTIFIER)
            .and_then(|c| c.as_str()),
        Some("hsm-key-trajectdb-01")
    );
    assert_eq!(get_count.load(Ordering::Relaxed), 1);

    let (dek_g, wrapped_g) = kmip_gcm.generate_data_key("hsm-key-trajectdb-01").unwrap();
    assert_eq!(dek_g.len(), 32);
    assert_eq!(
        kmip_gcm
            .decrypt_data_key("hsm-key-trajectdb-01", &wrapped_g)
            .unwrap(),
        dek_g
    );

    // Flip 1 bit in wrapped GCM tag/ciphertext -> HSM MUST fail closed!
    let mut tampered = wrapped_g.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(kmip_gcm
        .decrypt_data_key("hsm-key-trajectdb-01", &tampered)
        .is_err());

    // Unknown / revoked key -> ResultStatus != Success -> FAILS CLOSED!
    assert!(kmip_gcm.generate_data_key("revoked-key-999").is_err());

    // CBC mode also round-trips cleanly
    let kmip_cbc = KmipHsmKmsProvider::new("localhost", kmip_server.port(), mtls_cfg.clone())
        .unwrap()
        .with_cipher_mode(KmipCipherMode::Aes256Cbc);
    let (dek_c, wrapped_c) = kmip_cbc.generate_data_key("hsm-key-trajectdb-01").unwrap();
    assert_eq!(
        kmip_cbc
            .decrypt_data_key("hsm-key-trajectdb-01", &wrapped_c)
            .unwrap(),
        dek_c
    );

    // Client WITHOUT mTLS certificate MUST be rejected by mandatory mTLS KMIP HSM!
    let no_mtls_cfg = pki.client_tls(false);
    let kmip_no_cert =
        KmipHsmKmsProvider::new("localhost", kmip_server.port(), no_mtls_cfg).unwrap();
    assert!(kmip_no_cert
        .generate_data_key("hsm-key-trajectdb-01")
        .is_err());

    // Plaintext non-loopback KMIP MUST be rejected!
    assert!(KmipHsmKmsProvider::new_plaintext_loopback("hsm.prod.internal", 5696).is_err());

    // Full KmsEnvelopeManager + TrajectDb integration over mTLS KMIP 2.1 HSM!
    let db_dir = dir.path().join("kmip_db");
    let t1 = TraceId::new_random();
    {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.kms_provider = Some(Arc::new(kmip_gcm.clone()));
        cfg.kms_key_id = Some("hsm-key-trajectdb-01".into());
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_span(Span {
            trace_id: t1,
            span_id: SpanId::new_random(),
            name: "kmip_hsm_span_1".into(),
            kind: SpanKind::Llm,
            start_ns: 1_750_000_000_000_000_000,
            end_ns: 1_750_000_000_100_000_000,
            status: SpanStatus::Ok,
            ..Span::default()
        })
        .unwrap();
        db.flush().unwrap();
        let rot = db
            .kms_envelope_manager()
            .unwrap()
            .rotate_active_key()
            .unwrap();
        assert_eq!(rot.provider, "kmip_hsm");
        assert_eq!(rot.new_kid, 2);
        db.ingest_span(Span {
            trace_id: t1,
            span_id: SpanId::new_random(),
            name: "kmip_hsm_span_2".into(),
            kind: SpanKind::Agent,
            start_ns: 1_750_000_001_000_000_000,
            end_ns: 1_750_000_001_100_000_000,
            status: SpanStatus::Ok,
            ..Span::default()
        })
        .unwrap();
        db.flush().unwrap();
    }
    {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.kms_provider = Some(Arc::new(kmip_gcm));
        cfg.kms_key_id = Some("hsm-key-trajectdb-01".into());
        let db2 = TrajectDb::open(cfg).unwrap();
        let qr = db2
            .query("SELECT name FROM spans ORDER BY start_ns ASC")
            .unwrap();
        assert_eq!(qr.rows.len(), 2);
        assert_eq!(qr.rows[0][0].as_str(), Some("kmip_hsm_span_1"));
        assert_eq!(qr.rows[1][0].as_str(), Some("kmip_hsm_span_2"));
    }
    assert!(encrypt_count.load(Ordering::Relaxed) >= 4);
    assert!(decrypt_count.load(Ordering::Relaxed) >= 4);

    // 2B. Malicious KMIP TTLV Server resource-limit & Wire-Corruption Defenses!
    // (i) Deeply nested TTLV (depth 20 > MAX_TTLV_DEPTH = 16) MUST be rejected!
    let mut deep_bytes = vec![
        0x42, 0x00, 0x0D, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00,
    ];
    for _ in 0..20 {
        let mut wrapped = Vec::with_capacity(8 + deep_bytes.len());
        wrapped.extend_from_slice(&[0x42, 0x00, 0x7B, 0x01]);
        wrapped.extend_from_slice(&(deep_bytes.len() as u32).to_be_bytes());
        wrapped.extend_from_slice(&deep_bytes);
        deep_bytes = wrapped;
    }
    assert!(
        KmipTtlvItem::decode(&deep_bytes).is_err(),
        "depth-20 nested TTLV MUST fail closed"
    );

    // (ii) Oversized TTLV length header (> MAX_TTLV_BYTES = 1 MiB) rejected BEFORE body read!
    let mut huge_hdr = vec![0x42, 0x00, 0x7B, 0x01];
    huge_hdr.extend_from_slice(&((MAX_TTLV_BYTES as u32) + 64).to_be_bytes());
    let mut cursor = std::io::Cursor::new(huge_hdr);
    assert!(
        KmipTtlvItem::read_from_stream(&mut cursor).is_err(),
        "oversized TTLV length header MUST be rejected immediately"
    );

    // (iii) Non-zero padding byte in ByteString MUST fail closed!
    let mut padded_item = KmipTtlvItem::bytes(KMIP_TAG_DATA, vec![0xAA, 0xBB, 0xCC])
        .encode()
        .unwrap();
    let last_idx = padded_item.len() - 1;
    padded_item[last_idx] = 0x01; // corrupt padding byte!
    assert!(KmipTtlvItem::decode(&padded_item).is_err());

    // (iv) Truncated TTLV frame & live hostile TCP server returning garbage MUST fail closed!
    assert!(KmipTtlvItem::decode(&padded_item[..padded_item.len() - 2]).is_err());
    let hostile_srv = MockServerHandle::spawn(None, move |mut stream| {
        let mut sink = [0u8; 512];
        let _ = stream.read(&mut sink);
        // Send depth-20 nested payload over live TCP
        let _ = stream.write_all(&deep_bytes);
        let _ = stream.flush();
    });
    let kmip_hostile =
        KmipHsmKmsProvider::new_plaintext_loopback("127.0.0.1", hostile_srv.port()).unwrap();
    assert!(kmip_hostile.generate_data_key("k1").is_err());

    // Verify all TTLV scalar types round-trip with exact 8-byte alignment!
    let rich = KmipTtlvItem::structure(
        KMIP_TAG_RESPONSE_MESSAGE,
        vec![
            KmipTtlvItem::integer(0x42000D, -42),
            KmipTtlvItem {
                tag: 0x420092,
                value: KmipTtlvValue::DateTime(1_796_622_351),
            },
            KmipTtlvItem {
                tag: 0x420010,
                value: KmipTtlvValue::Boolean(true),
            },
            KmipTtlvItem {
                tag: 0x420012,
                value: KmipTtlvValue::LongInteger(9_000_000_000),
            },
            KmipTtlvItem {
                tag: 0x420013,
                value: KmipTtlvValue::Interval(3600),
            },
            KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, "abc"),
            KmipTtlvItem::bytes(KMIP_TAG_DATA, vec![1, 2, 3, 4, 5]),
        ],
    );
    let enc = rich.encode().unwrap();
    assert_eq!(enc.len() % 8, 0);
    assert_eq!(KmipTtlvItem::decode(&enc).unwrap(), rich);
}

// ============================================================================
// TEST 3: AWS IMDSv2 / STS + GCP Metadata / OAuth2 / SA JWT + KmsDekCache
// ============================================================================

#[test]
fn test_3_aws_imdsv2_sts_gcp_metadata_oauth_refresh_and_kms_dek_cache() {
    let dir = TempDirGuard::new("cred_cache");
    let kms_kek = derive_key_from_secret("cloud-kms-kek-v110");

    // 3A. Live Mock AWS IMDSv2 + AWS KMS server
    let imds_token_puts = Arc::new(AtomicUsize::new(0));
    let imds_cred_gets = Arc::new(AtomicUsize::new(0));
    let itp_bg = imds_token_puts.clone();
    let icg_bg = imds_cred_gets.clone();
    let aws_imds_srv = MockServerHandle::spawn(None, move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        if req.method == "PUT" && req.path == "/latest/api/token" {
            if !req
                .headers
                .contains_key("x-aws-ec2-metadata-token-ttl-seconds")
            {
                write_http_resp(&mut stream, 400, "Bad Request", "text/plain", "missing ttl");
                return;
            }
            itp_bg.fetch_add(1, Ordering::Relaxed);
            write_http_resp(&mut stream, 200, "OK", "text/plain", "imdsv2-session-tok-xyz");
            return;
        }
        if req.headers.get("x-aws-ec2-metadata-token").map(String::as_str)
            != Some("imdsv2-session-tok-xyz")
        {
            write_http_resp(&mut stream, 401, "Unauthorized", "text/plain", "IMDSv2 required");
            return;
        }
        if req.method == "GET" && req.path == "/latest/meta-data/iam/security-credentials/" {
            write_http_resp(&mut stream, 200, "OK", "text/plain", "trajectdb-node-role\n");
            return;
        }
        if req.method == "GET"
            && req.path == "/latest/meta-data/iam/security-credentials/trajectdb-node-role"
        {
            let n = icg_bg.fetch_add(1, Ordering::Relaxed) + 1;
            let exp = format_future_iso8601_utc(3600);
            let resp = format!(
                r#"{{"Code":"Success","AccessKeyId":"ASIAIMDS{n:04}","SecretAccessKey":"imds-secret-{n}","Token":"imds-st-{n}","Expiration":"{exp}"}}"#
            );
            write_http_resp(&mut stream, 200, "OK", "application/json", &resp);
            return;
        }
        write_http_resp(&mut stream, 404, "Not Found", "text/plain", "not found");
    });

    // Live Mock AWS STS AssumeRole XML server
    let sts_calls = Arc::new(AtomicUsize::new(0));
    let sts_bg = sts_calls.clone();
    let aws_sts_srv = MockServerHandle::spawn(None, move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        let auth = req.headers.get("authorization").cloned().unwrap_or_default();
        let body = String::from_utf8_lossy(&req.body);
        if !auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIASTSMANAGER/")
            || !auth.contains("/us-east-1/sts/aws4_request")
            || !body.contains("Action=AssumeRole")
            || !body.contains("Version=2011-06-15")
        {
            write_http_resp(&mut stream, 403, "Forbidden", "text/xml", "<Error/>");
            return;
        }
        let n = sts_bg.fetch_add(1, Ordering::Relaxed) + 1;
        // First call expires in 20s (< 60s margin -> auto-refresh on second call!), second expires in 3600s
        let exp = format_future_iso8601_utc(if n == 1 { 20 } else { 3600 });
        let xml = format!(
            "<AssumeRoleResponse><AssumeRoleResult><Credentials>\
             <AccessKeyId>ASIASTS{n:04}</AccessKeyId>\
             <SecretAccessKey>sts-secret-{n}</SecretAccessKey>\
             <SessionToken>sts-token-{n}</SessionToken>\
             <Expiration>{exp}</Expiration>\
             </Credentials></AssumeRoleResult></AssumeRoleResponse>"
        );
        write_http_resp(&mut stream, 200, "OK", "text/xml", &xml);
    });

    // Live Mock AWS KMS server verifying SigV4 + X-Amz-Security-Token
    let aws_kms_tokens_seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let aws_kms_decrypt_calls = Arc::new(AtomicUsize::new(0));
    let aws_revoked = Arc::new(AtomicBool::new(false));
    let seen_bg = aws_kms_tokens_seen.clone();
    let adc_bg = aws_kms_decrypt_calls.clone();
    let rev_bg = aws_revoked.clone();
    let aws_kms_srv = MockServerHandle::spawn(None, move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        let auth = req.headers.get("authorization").cloned().unwrap_or_default();
        let sec_tok = req
            .headers
            .get("x-amz-security-token")
            .cloned()
            .unwrap_or_default();
        if !auth.starts_with("AWS4-HMAC-SHA256 ") || sec_tok.is_empty() {
            write_http_resp(&mut stream, 403, "Forbidden", "application/json", "{}");
            return;
        }
        if rev_bg.load(Ordering::Relaxed) {
            write_http_resp(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                r#"{"__type":"DisabledException","message":"KMS key revoked"}"#,
            );
            return;
        }
        seen_bg.lock().unwrap().push(sec_tok);
        let target = req.headers.get("x-amz-target").cloned().unwrap_or_default();
        let doc = json::parse(&String::from_utf8_lossy(&req.body)).unwrap();
        let key_id = doc.get("KeyId").and_then(|v| v.as_str()).unwrap_or("");
        if target == "TrentService.GenerateDataKey" {
            let mut dek = [0u8; 32];
            getrandom::getrandom(&mut dek).unwrap();
            let ct = encrypt_aead_with_kid(1, &kms_kek, key_id.as_bytes(), &dek).unwrap();
            let resp = format!(
                r#"{{"Plaintext":"{}","CiphertextBlob":"{}"}}"#,
                base64_encode(&dek),
                base64_encode(&ct)
            );
            write_http_resp(&mut stream, 200, "OK", "application/x-amz-json-1.1", &resp);
        } else if target == "TrentService.Decrypt" {
            adc_bg.fetch_add(1, Ordering::Relaxed);
            let ct_b64 = doc.get("CiphertextBlob").and_then(|v| v.as_str()).unwrap();
            let ct = base64_decode(ct_b64).unwrap();
            let pt = decrypt_aead(&kms_kek, key_id.as_bytes(), &ct).unwrap();
            let resp = format!(r#"{{"Plaintext":"{}"}}"#, base64_encode(&pt));
            write_http_resp(&mut stream, 200, "OK", "application/x-amz-json-1.1", &resp);
        } else {
            write_http_resp(&mut stream, 400, "Bad Request", "application/json", "{}");
        }
    });

    let aws_kms_url = format!("http://{}", aws_kms_srv.addr);
    let imds_mgr = Arc::new(
        AwsStsImdsCredentialManager::imds_v2(Some(&format!("http://{}", aws_imds_srv.addr)), None)
            .unwrap(),
    );
    let aws_imds_kms =
        AwsKmsProvider::with_credential_refresh(&aws_kms_url, "us-east-1", imds_mgr.clone())
            .unwrap();
    let (dek_a1, ct_a1) = aws_imds_kms.generate_data_key("alias/trajectdb").unwrap();
    let pt_a1 = aws_imds_kms
        .decrypt_data_key("alias/trajectdb", &ct_a1)
        .unwrap();
    assert_eq!(dek_a1, pt_a1);
    assert_eq!(imds_token_puts.load(Ordering::Relaxed), 1);
    assert_eq!(imds_cred_gets.load(Ordering::Relaxed), 1);
    assert_eq!(imds_mgr.refresh_count(), 1);
    // Invalidate IMDS creds -> refreshes cleanly to imds-st-2!
    imds_mgr.invalidate();
    assert_eq!(
        aws_imds_kms
            .decrypt_data_key("alias/trajectdb", &ct_a1)
            .unwrap(),
        dek_a1
    );
    assert_eq!(imds_mgr.refresh_count(), 2);

    // STS AssumeRole auto-refresh on near-expiry!
    let sts_mgr = Arc::new(
        AwsStsImdsCredentialManager::sts_assume_role_with_endpoint(
            &format!("http://{}", aws_sts_srv.addr),
            "us-east-1",
            "AKIASTSMANAGER",
            "base-sts-secret-key",
            "arn:aws:iam::123456789012:role/TrajectDbKmsRole",
            "trajectdb-session",
        )
        .unwrap(),
    );
    let aws_sts_kms =
        AwsKmsProvider::with_credential_refresh(&aws_kms_url, "us-east-1", sts_mgr.clone())
            .unwrap();
    let (dek_s, ct_s) = aws_sts_kms.generate_data_key("alias/sts-key").unwrap();
    // First STS token had 20s expiry (< 60s margin) -> second call auto-refreshes to sts-token-2!
    assert_eq!(
        aws_sts_kms.decrypt_data_key("alias/sts-key", &ct_s).unwrap(),
        dek_s
    );
    assert_eq!(sts_calls.load(Ordering::Relaxed), 2);
    // Third call hits cached sts-token-2!
    assert_eq!(
        aws_sts_kms.decrypt_data_key("alias/sts-key", &ct_s).unwrap(),
        dek_s
    );
    assert_eq!(sts_calls.load(Ordering::Relaxed), 2);
    let seen = aws_kms_tokens_seen.lock().unwrap().clone();
    assert!(seen.contains(&"imds-st-1".to_string()));
    assert!(seen.contains(&"imds-st-2".to_string()));
    assert!(seen.contains(&"sts-token-1".to_string()));
    assert!(seen.contains(&"sts-token-2".to_string()));

    // 3B. Live Mock GCP Metadata Server + GCP OAuth2 (refresh_token & SA RS256 JWT) + GCP KMS v1
    let gcp_meta_calls = Arc::new(AtomicUsize::new(0));
    let gmc_bg = gcp_meta_calls.clone();
    let gcp_meta_srv = MockServerHandle::spawn(None, move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        if req.headers.get("metadata-flavor").map(String::as_str) != Some("Google") {
            write_http_resp(&mut stream, 403, "Forbidden", "text/plain", "missing Metadata-Flavor");
            return;
        }
        if req.path == "/computeMetadata/v1/instance/service-accounts/default/token" {
            let n = gmc_bg.fetch_add(1, Ordering::Relaxed) + 1;
            let exp = if n == 1 { 15 } else { 3600 };
            let resp = format!(
                r#"{{"access_token":"ya29.gcp-meta-{n}","expires_in":{exp},"token_type":"Bearer"}}"#
            );
            write_http_resp(&mut stream, 200, "OK", "application/json", &resp);
        } else {
            write_http_resp(&mut stream, 404, "Not Found", "text/plain", "");
        }
    });

    // Deterministic 2048-bit RSA keypair for real Google Service Account RS256 JWT assertion test
    const RSA_N_B64U: &str = "mMkqDk5vh1w6LWlag4m30vf7ODHfxJjyOPnNI41JnNaDHZWac9A5abam2bE4g1lqhK4dcUTbE7EoZchf5ruv6EghPLL5lc4e5c7i08_DFAZmhW4A1hDtoI0lVVguqQOao6keM7xRApRUBP4uEKgGBPBvvAQzmcQzLkhWpk22N3zj1NJ_3UVKPiw07SZM9sShFKjLMpPI0re4BfSHbW75zoW3Ofr9dcA_reKf7IkN6lUyV5cOouEjqlHiFzOLm6LTtayfzZoBG-bgbTwVy56LtInrfncqREJoQdfIGwbFtUcAbf-suqgotyBiFV41P7Sdyae7SB7tGsUyjUi23208qw";
    const RSA_E_B64U: &str = "AQAB";
    const RSA_D_B64U: &str = "By7F3GBRm_J5BbODPtXVn4Rq-gxWMb7i_Ey6GSbGRCpNhbGHzlQGrvKYS3mqZ3pnqI8q8S1Eg1t7w7U01PsT3P6vGVRsqV9EUpd0UHLe_-0BGtq-DVJEaZzZGXcI0odJ2NHViqcaw91HSejNL5lGlyraheNIrbzsjwt1j2Ht5BPXYcEGwAzKrUc3kdZqxOn2mfI4S31XR2I_dK0XdTBeagJG1JKuCpSHib6KB_6ZbDiHpYKqjiPHJ_LyxDObZXmA_Zs7wGiH7vFPULGASfbNMiEjw35Bv3cTXa6RYbhP6grUCilexpKGFj3_5Ma_lpHXJOaeu5bMrjoQQqGDX7wg0Q";
    let rsa_n = base64url_decode(RSA_N_B64U).unwrap();
    let rsa_e = base64url_decode(RSA_E_B64U).unwrap();
    let rsa_d = base64url_decode(RSA_D_B64U).unwrap();

    let rsa_n_bg = rsa_n.clone();
    let rsa_e_bg = rsa_e.clone();
    let gcp_oauth_srv = MockServerHandle::spawn(None, move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        if req.method != "POST" || req.path != "/token" {
            write_http_resp(&mut stream, 404, "Not Found", "application/json", "{}");
            return;
        }
        let body = String::from_utf8_lossy(&req.body);
        if body.contains("grant_type=refresh_token") && body.contains("refresh_token=rt-xyz") {
            write_http_resp(
                &mut stream,
                200,
                "OK",
                "application/json",
                r#"{"access_token":"ya29.gcp-rt-1","expires_in":3600,"token_type":"Bearer"}"#,
            );
            return;
        }
        if let Some(jwt_enc) = body.split("assertion=").nth(1) {
            let jwt = jwt_enc.split('&').next().unwrap_or("");
            let parts: Vec<&str> = jwt.split('.').collect();
            if parts.len() == 3 {
                let signing_input = format!("{}.{}", parts[0], parts[1]);
                if let Ok(sig) = base64url_decode(parts[2])
                    && rsa_verify_pkcs1v15_sha256(&rsa_n_bg, &rsa_e_bg, signing_input.as_bytes(), &sig)
                        .unwrap_or(false)
                {
                    write_http_resp(
                        &mut stream,
                        200,
                        "OK",
                        "application/json",
                        r#"{"access_token":"ya29.gcp-sa-jwt-1","expires_in":3600,"token_type":"Bearer"}"#,
                    );
                    return;
                }
            }
        }
        write_http_resp(&mut stream, 401, "Unauthorized", "application/json", "{}");
    });

    let gcp_kms_srv = MockServerHandle::spawn(None, move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        let auth = req.headers.get("authorization").cloned().unwrap_or_default();
        if !auth.starts_with("Bearer ya29.gcp-") {
            write_http_resp(&mut stream, 401, "Unauthorized", "application/json", "{}");
            return;
        }
        let doc = json::parse(&String::from_utf8_lossy(&req.body)).unwrap();
        if req.path.ends_with(":encrypt") {
            let pt = base64_decode(doc.get("plaintext").unwrap().as_str().unwrap()).unwrap();
            let aad = req.path.trim_end_matches(":encrypt");
            let ct = encrypt_aead_with_kid(1, &kms_kek, aad.as_bytes(), &pt).unwrap();
            write_http_resp(
                &mut stream,
                200,
                "OK",
                "application/json",
                &format!(r#"{{"ciphertext":"{}"}}"#, base64_encode(&ct)),
            );
        } else if req.path.ends_with(":decrypt") {
            let ct = base64_decode(doc.get("ciphertext").unwrap().as_str().unwrap()).unwrap();
            let aad = req.path.trim_end_matches(":decrypt");
            let pt = decrypt_aead(&kms_kek, aad.as_bytes(), &ct).unwrap();
            write_http_resp(
                &mut stream,
                200,
                "OK",
                "application/json",
                &format!(r#"{{"plaintext":"{}"}}"#, base64_encode(&pt)),
            );
        } else {
            write_http_resp(&mut stream, 404, "Not Found", "application/json", "{}");
        }
    });

    let gcp_kms_url = format!("http://{}", gcp_kms_srv.addr);
    let gcp_key = "projects/example-project/locations/global/keyRings/r1/cryptoKeys/k1";

    // GCP Metadata Server auto-refresh (15s expiry on 1st call -> refreshes on 2nd call -> cached on 3rd!)
    let gcp_meta_mgr = Arc::new(
        GcpOAuthCredentialManager::metadata_server(
            Some(&format!("http://{}", gcp_meta_srv.addr)),
            None,
        )
        .unwrap(),
    );
    let gcp_meta_kms =
        GcpKmsProvider::with_credential_refresh(&gcp_kms_url, gcp_meta_mgr.clone()).unwrap();
    let (dg1, wg1) = gcp_meta_kms.generate_data_key(gcp_key).unwrap();
    assert_eq!(gcp_meta_kms.decrypt_data_key(gcp_key, &wg1).unwrap(), dg1);
    assert_eq!(gcp_meta_calls.load(Ordering::Relaxed), 2);
    assert_eq!(gcp_meta_kms.decrypt_data_key(gcp_key, &wg1).unwrap(), dg1);
    assert_eq!(gcp_meta_calls.load(Ordering::Relaxed), 2);

    // GCP OAuth2 refresh_token flow
    let gcp_rt_mgr = Arc::new(
        GcpOAuthCredentialManager::oauth2_refresh(
            Some(&format!("http://{}", gcp_oauth_srv.addr)),
            "cid-1",
            "csec-1",
            "rt-xyz",
        )
        .unwrap(),
    );
    let gcp_rt_kms = GcpKmsProvider::with_credential_refresh(&gcp_kms_url, gcp_rt_mgr).unwrap();
    let (dg2, wg2) = gcp_rt_kms.generate_data_key(gcp_key).unwrap();
    assert_eq!(gcp_rt_kms.decrypt_data_key(gcp_key, &wg2).unwrap(), dg2);

    // GCP Service Account RS256 JWT Bearer Assertion flow (real RSA-2048 signature verified by server!)
    let gcp_sa_mgr = Arc::new(
        GcpOAuthCredentialManager::service_account_jwt(
            Some(&format!("http://{}", gcp_oauth_srv.addr)),
            "trajectdb@prod.iam.gserviceaccount.com",
            rsa_n,
            rsa_d,
            None,
        )
        .unwrap(),
    );
    let gcp_sa_kms = GcpKmsProvider::with_credential_refresh(&gcp_kms_url, gcp_sa_mgr).unwrap();
    let (dg3, wg3) = gcp_sa_kms.generate_data_key(gcp_key).unwrap();
    assert_eq!(gcp_sa_kms.decrypt_data_key(gcp_key, &wg3).unwrap(), dg3);

    // 3C. KmsDekCache bounded eviction, TTL expiry, invalidate_key, and KmsEnvelopeManager revocation!
    let cache = KmsDekCache::with_ttl_duration(2, Duration::from_millis(80));
    cache.insert("aws_kms", "key-a", b"wrap-1", [1u8; 32]);
    cache.insert("aws_kms", "key-b", b"wrap-2", [2u8; 32]);
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.get("aws_kms", "key-a", b"wrap-1"), Some([1u8; 32]));
    // Insert 3rd entry -> evicts LRU (`key-b`, since `key-a` was just accessed!)
    cache.insert("aws_kms", "key-c", b"wrap-3", [3u8; 32]);
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.get("aws_kms", "key-b", b"wrap-2"), None);
    assert_eq!(cache.get("aws_kms", "key-a", b"wrap-1"), Some([1u8; 32]));
    assert!(cache.stats().evictions >= 1);

    // invalidate_key removes ONLY key-a
    assert_eq!(cache.invalidate_key("key-a"), 1);
    assert_eq!(cache.get("aws_kms", "key-a", b"wrap-1"), None);
    assert_eq!(cache.get("aws_kms", "key-c", b"wrap-3"), Some([3u8; 32]));

    // Wait for TTL expiry -> automatic miss + zeroize!
    thread::sleep(Duration::from_millis(110));
    assert_eq!(cache.get("aws_kms", "key-c", b"wrap-3"), None);
    assert_eq!(cache.len(), 0);

    // Wire into KmsEnvelopeManager with live AWS KMS server: verify cache hit, rotation invalidation,
    // and IMMEDIATE zero-stale-reuse on revocation + vault-lock!
    let env_path = dir.path().join("envelopes.json");
    let before_dec = aws_kms_decrypt_calls.load(Ordering::Relaxed);
    let mgr = KmsEnvelopeManager::open(
        Arc::new(aws_sts_kms),
        "alias/cached-key",
        &env_path,
        Duration::from_secs(300),
    )
    .unwrap();
    let kr = mgr.bootstrap_keyring().unwrap();
    // Reading active kid=1 hits cache -> ZERO extra AWS KMS Decrypt calls!
    let _ = mgr.get_dek(1).unwrap();
    let _ = mgr.get_dek(1).unwrap();
    assert_eq!(aws_kms_decrypt_calls.load(Ordering::Relaxed), before_dec);
    assert!(mgr.dek_cache_stats().hits >= 2);

    // Rotate active key -> immediately invalidates old cached kid=1 entry!
    mgr.rotate_active_key().unwrap();
    let _ = mgr.get_dek(1).unwrap();
    assert_eq!(
        aws_kms_decrypt_calls.load(Ordering::Relaxed),
        before_dec + 1,
        "rotate_active_key MUST invalidate prior cached DEK so unwrap re-verifies with KMS!"
    );

    // Now revoke KMS key on server AND invoke lock_and_zeroize() -> BOTH cache and KeyRing wiped!
    aws_revoked.store(true, Ordering::Relaxed);
    mgr.lock_and_zeroize().unwrap();
    assert_eq!(mgr.dek_cache().len(), 0);
    assert!(
        !kr.has_master_key(),
        "attached KeyRing MUST be immediately zeroized on lock_and_zeroize"
    );
    assert!(
        mgr.get_dek(1).is_err(),
        "revoked KMS key MUST fail closed immediately with ZERO stale cached DEK reuse!"
    );
    assert!(mgr.get_dek(2).is_err());
}

// ============================================================================
// TEST 4: Intel TDX DCAP Quote v4 & AMD SEV-SNP Attestation Report v2
// ============================================================================

fn build_valid_tdx_quote(
    privkey: &[u8; 32],
    pck_privkey: &[u8; 32],
    mrtd: [u8; 48],
    rtmr3: [u8; 48],
    tdattributes: u64,
    cluster_pubkey: &[u8],
    nonce: &[u8],
) -> TdxQuoteV4 {
    let binding = compute_tee_report_data_binding(cluster_pubkey, nonce);
    let mut reportdata = [0u8; 64];
    reportdata[..32].copy_from_slice(&binding);

    let mut q = TdxQuoteV4 {
        header: TdxQuoteHeader {
            version: TDX_QUOTE_VERSION_4,
            att_key_type: TDX_ATT_KEY_TYPE_ECDSA_P256,
            tee_type: TDX_TEE_TYPE,
            qe_svn: 0,
            pce_svn: 0,
            qe_vendor_id: INTEL_QE_VENDOR_ID,
            user_data: [0u8; 20],
        },
        report_body: TdxReportBody {
            tee_tcb_svn: [3u8; 16],
            mrseam: [0x11u8; 48],
            mrsignerseam: [0u8; 48],
            seamattributes: 0,
            tdattributes,
            xfam: 0xE7,
            mrtd,
            mrconfigid: [0u8; 48],
            mrowner: [0u8; 48],
            mrownerconfig: [0u8; 48],
            rtmr0: [0xA0u8; 48],
            rtmr1: [0xA1u8; 48],
            rtmr2: [0xA2u8; 48],
            rtmr3,
            reportdata,
        },
        sig_data: TdxQuoteSignatureData {
            ecdsa_signature: [0u8; 64],
            ecdsa_attestation_key: ecdsa_p256_public_key(privkey).unwrap(),
            qe_cert_data_type: 6,
            qe_cert_data: Vec::new(),
        },
        signed_body_sha256: [0u8; 32],
    };
    q.sign_with_p256_and_pck_key(privkey, pck_privkey, b"AUTH", b"-----BEGIN CERT-")
        .unwrap();
    q
}

fn build_valid_sev_snp_report(
    vcek_privkey: &[u8; 48],
    measurement: [u8; 48],
    policy: u64,
    vmpl: u32,
    cluster_pubkey: &[u8],
    nonce: &[u8],
) -> SevSnpReportV2 {
    let binding = compute_tee_report_data_binding(cluster_pubkey, nonce);
    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(&binding);

    let mut r = SevSnpReportV2 {
        version: SEV_SNP_REPORT_VERSION_2,
        guest_svn: 3,
        policy,
        family_id: [0x22u8; 16],
        image_id: [0x33u8; 16],
        vmpl,
        signature_algo: SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384,
        current_tcb: 0x0300_0000_0000_0801,
        platform_info: 0x03,
        author_key_en: 0,
        report_data,
        measurement,
        host_data: [0x44u8; 32],
        id_key_digest: [0x55u8; 48],
        author_key_digest: [0u8; 48],
        report_id: [0x66u8; 32],
        report_id_ma: [0xFFu8; 32],
        reported_tcb: 0x0300_0000_0000_0801,
        chip_id: [0x77u8; 64],
        committed_tcb: 0x0300_0000_0000_0801,
        current_build: 12,
        current_minor: 55,
        current_major: 1,
        committed_build: 12,
        committed_minor: 55,
        committed_major: 1,
        launch_tcb: 0x0300_0000_0000_0801,
        sig_r_le: [0u8; 72],
        sig_s_le: [0u8; 72],
        signed_body_sha384: [0u8; 48],
        raw_signed_body: None,
    };
    r.sign_with_p384_key(vcek_privkey).unwrap();
    r
}

#[test]
fn test_4_intel_tdx_dcap_quote_v4_and_amd_sev_snp_v2_attestation() {
    let dir = TempDirGuard::new("tee_attest");
    let cluster_pubkey = b"trajectdb-cluster-attestation-ed25519-pub-v1";
    let nonce = b"challenge-nonce-9988776655443322";

    // ---- 4A. Intel TDX DCAP Quote v4 ----
    let tdx_priv: [u8; 32] = [0x42u8; 32];
    let pck_priv: [u8; 32] = [0x63u8; 32];
    let pck_pub = ecdsa_p256_public_key(&pck_priv).unwrap();
    let good_mrtd = [0xDEu8; 48];
    let good_rtmr3 = [0xB3u8; 48];
    let good_tdx = build_valid_tdx_quote(
        &tdx_priv,
        &pck_priv,
        good_mrtd,
        good_rtmr3,
        0,
        cluster_pubkey,
        nonce,
    );
    let tdx_bytes = good_tdx.encode();

    // Parse exact binary & verify round-trip
    let parsed_tdx = TdxQuoteV4::parse(&tdx_bytes).unwrap();
    assert_eq!(parsed_tdx.header.version, 4);
    assert_eq!(parsed_tdx.header.att_key_type, 2);
    assert_eq!(parsed_tdx.header.tee_type, 0x0000_0081);
    assert_eq!(parsed_tdx.report_body.mrtd, good_mrtd);
    assert_eq!(parsed_tdx.report_body.rtmr3, good_rtmr3);
    assert!(parsed_tdx.verify_ecdsa_p256());
    assert!(parsed_tdx.verify_qe_report_chain(&pck_pub).is_ok());

    let tdx_policy = TeeMeasurementPolicy::strict()
        .with_allowed_mrtd(good_mrtd)
        .with_allowed_rtmr(3, good_rtmr3)
        .with_tdx_pck_pubkey_p256(pck_pub);

    // TeeProvider::QuoteFile -> TeeAttestationBundle JSON round-trip -> verify_tee_attestation PASSES!
    let tdx_file = dir.path().join("tdx_quote_v4.bin");
    fs::write(&tdx_file, &tdx_bytes).unwrap();
    let provider = TeeProvider::from_quote_file(TeePlatform::IntelTdx, &tdx_file);
    let bundle = provider
        .collect_attestation(cluster_pubkey, nonce)
        .unwrap();
    let bundle_rt = TeeAttestationBundle::from_json_str(&bundle.to_json_string()).unwrap();
    let rep = verify_tee_attestation(&bundle_rt, &tdx_policy, cluster_pubkey, nonce).unwrap();
    assert_eq!(rep.platform, TeePlatform::IntelTdx);
    assert!(rep.ecdsa_verified);
    assert!(!rep.debug_enabled);

    // Strict TDX policy WITHOUT PCK trust anchor MUST fail closed!
    let unanchored_tdx_policy = TeeMeasurementPolicy::strict()
        .with_allowed_mrtd(good_mrtd)
        .with_allowed_rtmr(3, good_rtmr3);
    assert!(verify_tee_attestation(&bundle_rt, &unanchored_tdx_policy, cluster_pubkey, nonce).is_err());

    // TDX Fail-Closed Negative Cases:
    // 1. Debug-enabled TD (tdattributes & 0x01 != 0) MUST fail closed under default policy!
    let dbg_tdx = build_valid_tdx_quote(
        &tdx_priv,
        &pck_priv,
        good_mrtd,
        good_rtmr3,
        TDX_TDATTR_DEBUG,
        cluster_pubkey,
        nonce,
    );
    let dbg_bundle = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        dbg_tdx.encode(),
        cluster_pubkey.to_vec(),
        nonce.to_vec(),
    );
    assert!(verify_tee_attestation(&dbg_bundle, &tdx_policy, cluster_pubkey, nonce).is_err());
    // Permitted ONLY if policy explicitly sets allow_debug = true
    assert!(verify_tee_attestation(
        &dbg_bundle,
        &tdx_policy.clone().with_allow_debug(true),
        cluster_pubkey,
        nonce
    )
    .is_ok());

    // 2. Wrong MRTD -> REJECTED!
    let bad_mrtd_tdx = build_valid_tdx_quote(
        &tdx_priv,
        &pck_priv,
        [0x99u8; 48],
        good_rtmr3,
        0,
        cluster_pubkey,
        nonce,
    );
    assert!(verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::IntelTdx,
            bad_mrtd_tdx.encode(),
            cluster_pubkey.to_vec(),
            nonce.to_vec(),
        ),
        &tdx_policy,
        cluster_pubkey,
        nonce
    )
    .is_err());

    // 3. Wrong RTMR3 -> REJECTED!
    let bad_rtmr_tdx = build_valid_tdx_quote(
        &tdx_priv,
        &pck_priv,
        good_mrtd,
        [0xEEu8; 48],
        0,
        cluster_pubkey,
        nonce,
    );
    assert!(verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::IntelTdx,
            bad_rtmr_tdx.encode(),
            cluster_pubkey.to_vec(),
            nonce.to_vec(),
        ),
        &tdx_policy,
        cluster_pubkey,
        nonce
    )
    .is_err());

    // 4. Empty measurement allowlist under strict policy -> fail-closed!
    assert!(verify_tee_attestation(
        &bundle_rt,
        &TeeMeasurementPolicy::strict(),
        cluster_pubkey,
        nonce
    )
    .is_err());

    // 5. Wrong REPORT_DATA binding (wrong nonce or wrong pubkey) -> REJECTED!
    assert!(verify_tee_attestation(&bundle_rt, &tdx_policy, cluster_pubkey, b"wrong-nonce").is_err());
    assert!(verify_tee_attestation(&bundle_rt, &tdx_policy, b"wrong-pubkey", nonce).is_err());
    let wrong_binding_tdx = build_valid_tdx_quote(
        &tdx_priv,
        &pck_priv,
        good_mrtd,
        good_rtmr3,
        0,
        cluster_pubkey,
        b"different-nonce",
    );
    assert!(verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::IntelTdx,
            wrong_binding_tdx.encode(),
            cluster_pubkey.to_vec(),
            nonce.to_vec(),
        ),
        &tdx_policy,
        cluster_pubkey,
        nonce
    )
    .is_err());

    // 6. 1-bit tamper in quote body after ECDSA-P256 signing -> signature verification REJECTS!
    let mut tampered_tdx = tdx_bytes.clone();
    tampered_tdx[100] ^= 0x01; // flip 1 bit in mrseam
    assert!(verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::IntelTdx,
            tampered_tdx,
            cluster_pubkey.to_vec(),
            nonce.to_vec(),
        ),
        &tdx_policy,
        cluster_pubkey,
        nonce
    )
    .is_err());

    // 7. Zero ECDSA signature -> REJECTED at parse!
    let mut zero_sig_tdx = tdx_bytes.clone();
    for b in &mut zero_sig_tdx[636..700] {
        *b = 0;
    }
    assert!(TdxQuoteV4::parse(&zero_sig_tdx).is_err());

    // 8. Truncated quote & trailing garbage -> REJECTED!
    assert!(TdxQuoteV4::parse(&tdx_bytes[..500]).is_err());
    assert!(TdxQuoteV4::parse(&tdx_bytes[..tdx_bytes.len() - 1]).is_err());
    let mut trailing = tdx_bytes.clone();
    trailing.push(0x00);
    assert!(TdxQuoteV4::parse(&trailing).is_err());

    // ---- 4B. AMD SEV-SNP Attestation Report v2 (1,184 bytes) ----
    let vcek_priv: [u8; 48] = [0x37u8; 48];
    let vcek_pub = ecdsa_p384_public_key(&vcek_priv).unwrap();
    let good_sev_meas = [0xCAu8; 48];
    let good_sev = build_valid_sev_snp_report(
        &vcek_priv,
        good_sev_meas,
        SEV_SNP_POLICY_RESERVED_MUST_BE_ONE,
        0,
        cluster_pubkey,
        nonce,
    );
    let sev_bytes = good_sev.encode();
    assert_eq!(sev_bytes.len(), SEV_SNP_REPORT_V2_LEN);
    // Verify exact ABI Table 22 offsets: report_data @ 80, measurement @ 144!
    assert_eq!(
        &sev_bytes[80..112],
        &compute_tee_report_data_binding(cluster_pubkey, nonce)
    );
    assert_eq!(&sev_bytes[144..192], &good_sev_meas);

    let parsed_sev = SevSnpReportV2::parse(&sev_bytes).unwrap();
    assert_eq!(parsed_sev.version, 2);
    assert_eq!(parsed_sev.vmpl, 0);
    assert_eq!(parsed_sev.signature_algo, 1);
    assert!(parsed_sev.verify_ecdsa_p384(&vcek_pub));

    let sev_policy = TeeMeasurementPolicy::strict()
        .with_allowed_sev_measurement(good_sev_meas)
        .with_sev_vcek_pubkey_p384(vcek_pub);

    let sev_file = dir.path().join("sev_snp_report_v2.bin");
    fs::write(&sev_file, sev_bytes).unwrap();
    let sev_provider = TeeProvider::from_quote_file(TeePlatform::AmdSevSnp, &sev_file);
    let sev_bundle = sev_provider
        .collect_attestation(cluster_pubkey, nonce)
        .unwrap();
    let sev_bundle_rt = TeeAttestationBundle::from_json_str(&sev_bundle.to_json_string()).unwrap();
    let sev_rep = verify_tee_attestation(&sev_bundle_rt, &sev_policy, cluster_pubkey, nonce).unwrap();
    assert_eq!(sev_rep.platform, TeePlatform::AmdSevSnp);
    assert_eq!(sev_rep.vmpl, Some(0));
    assert!(sev_rep.ecdsa_verified);
    assert!(!sev_rep.debug_enabled);

    // Strict SEV-SNP policy WITHOUT VCEK P-384 trust anchor MUST fail closed!
    let unanchored_sev_policy =
        TeeMeasurementPolicy::strict().with_allowed_sev_measurement(good_sev_meas);
    assert!(
        verify_tee_attestation(&sev_bundle_rt, &unanchored_sev_policy, cluster_pubkey, nonce)
            .is_err()
    );

    // SEV-SNP Fail-Closed Negative Cases:
    // 1. DEBUG bit 19 enabled -> REJECTED!
    let dbg_sev = build_valid_sev_snp_report(
        &vcek_priv,
        good_sev_meas,
        SEV_SNP_POLICY_RESERVED_MUST_BE_ONE | SEV_SNP_POLICY_DEBUG,
        0,
        cluster_pubkey,
        nonce,
    );
    assert!(verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::AmdSevSnp,
            dbg_sev.encode().to_vec(),
            cluster_pubkey.to_vec(),
            nonce.to_vec(),
        ),
        &sev_policy,
        cluster_pubkey,
        nonce
    )
    .is_err());

    // 2. MIGRATE_MA bit 18 & SMT bit 16 -> REJECTED unless allowed!
    let mig_sev = build_valid_sev_snp_report(
        &vcek_priv,
        good_sev_meas,
        SEV_SNP_POLICY_RESERVED_MUST_BE_ONE | SEV_SNP_POLICY_MIGRATE_MA,
        0,
        cluster_pubkey,
        nonce,
    );
    assert!(verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::AmdSevSnp,
            mig_sev.encode().to_vec(),
            cluster_pubkey.to_vec(),
            nonce.to_vec(),
        ),
        &sev_policy,
        cluster_pubkey,
        nonce
    )
    .is_err());

    let smt_sev = build_valid_sev_snp_report(
        &vcek_priv,
        good_sev_meas,
        SEV_SNP_POLICY_RESERVED_MUST_BE_ONE | SEV_SNP_POLICY_SMT,
        0,
        cluster_pubkey,
        nonce,
    );
    let smt_bundle = TeeAttestationBundle::new(
        TeePlatform::AmdSevSnp,
        smt_sev.encode().to_vec(),
        cluster_pubkey.to_vec(),
        nonce.to_vec(),
    );
    assert!(verify_tee_attestation(&smt_bundle, &sev_policy, cluster_pubkey, nonce).is_err());
    assert!(verify_tee_attestation(
        &smt_bundle,
        &sev_policy.clone().with_allow_sev_smt(true),
        cluster_pubkey,
        nonce
    )
    .is_ok());

    // 3. Non-zero VMPL (vmpl = 1) -> REJECTED!
    let vmpl1_sev = build_valid_sev_snp_report(
        &vcek_priv,
        good_sev_meas,
        SEV_SNP_POLICY_RESERVED_MUST_BE_ONE,
        1,
        cluster_pubkey,
        nonce,
    );
    assert!(verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::AmdSevSnp,
            vmpl1_sev.encode().to_vec(),
            cluster_pubkey.to_vec(),
            nonce.to_vec(),
        ),
        &sev_policy,
        cluster_pubkey,
        nonce
    )
    .is_err());

    // 4. Wrong MEASUREMENT -> REJECTED!
    let bad_meas_sev = build_valid_sev_snp_report(
        &vcek_priv,
        [0x12u8; 48],
        SEV_SNP_POLICY_RESERVED_MUST_BE_ONE,
        0,
        cluster_pubkey,
        nonce,
    );
    assert!(verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::AmdSevSnp,
            bad_meas_sev.encode().to_vec(),
            cluster_pubkey.to_vec(),
            nonce.to_vec(),
        ),
        &sev_policy,
        cluster_pubkey,
        nonce
    )
    .is_err());

    // 5. 1-bit tamper in report body -> VCEK ECDSA-P384 verification REJECTS!
    let mut tampered_sev = sev_bytes;
    tampered_sev[200] ^= 0x01; // flip 1 bit in host_data
    assert!(verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::AmdSevSnp,
            tampered_sev.to_vec(),
            cluster_pubkey.to_vec(),
            nonce.to_vec(),
        ),
        &sev_policy,
        cluster_pubkey,
        nonce
    )
    .is_err());

    // 6. Zero ECDSA signature OR non-zero upper padding bytes in 72B r/s slots -> REJECTED!
    let mut zero_sev = sev_bytes;
    for b in &mut zero_sev[672..816] {
        *b = 0;
    }
    assert!(SevSnpReportV2::parse(&zero_sev).is_err());
    let mut bad_pad_sev = sev_bytes;
    bad_pad_sev[672 + 70] = 0x01; // non-zero upper padding byte in r[48..72]
    assert!(SevSnpReportV2::parse(&bad_pad_sev).is_err());

    // 7. Truncated report -> REJECTED!
    assert!(SevSnpReportV2::parse(&sev_bytes[..1183]).is_err());

    // 8. Missing quote file & AutoDetect on non-TEE host MUST fail closed (ZERO mock shortcuts!)
    let missing = TeeProvider::from_quote_file(TeePlatform::IntelTdx, dir.path().join("nope.bin"));
    assert!(missing.collect_attestation(cluster_pubkey, nonce).is_err());
    if !Path::new("/dev/tdx_guest").exists() && !Path::new("/dev/sev-guest").exists() {
        assert!(TeeProvider::AutoDetect
            .collect_attestation(cluster_pubkey, nonce)
            .is_err());
    }
    // Pre-provisioned quote file with mismatched nonce MUST fail closed at collect time too!
    assert!(sev_provider
        .collect_attestation(cluster_pubkey, b"wrong-nonce")
        .is_err());
}

#[test]
fn report_uses_current_verified_evidence_only() -> trajectdb::Result<()> {
    use trajectdb::security::compliance::{verify_compliance_bundle, COMPLIANCE_BUNDLE_VERSION};

    let dir = TempDirGuard::new("report_attestation");
    let db = TrajectDb::open_path(dir.path())?;
    let public = db.attestation_verifying_key()?;
    let nonce = b"local-quote-test";
    let measurement = [0xDE; 48];
    let fixture_anchor = [0x63; 32];
    let quote = build_valid_tdx_quote(
        &[0x42; 32],
        &fixture_anchor,
        measurement,
        [0xB3; 48],
        0,
        &public.to_bytes(),
        nonce,
    );
    db.set_tee_attestation_bundle(Some(TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        quote.encode(),
        public.to_bytes(),
        nonce.to_vec(),
    )));
    let policy = TeeMeasurementPolicy::strict()
        .with_allowed_mrtd(measurement)
        .with_tdx_pck_pubkey_p256(ecdsa_p256_public_key(&fixture_anchor).unwrap());
    let verified = db.verify_compliance_with_tee(&policy, nonce)?;
    assert_eq!(verified.bundle_version, COMPLIANCE_BUNDLE_VERSION);
    assert!(verified.security_posture.tee_attestation_verified);
    assert!(verify_compliance_bundle(&verified, &public)?);

    let ordinary = db.verify_compliance()?;
    assert!(!ordinary.security_posture.tee_attestation_verified);
    assert!(verify_compliance_bundle(&ordinary, &public)?);
    assert!(db.verify_compliance_with_tee(&policy, b"other-nonce").is_err());
    let mut other = policy.clone();
    other.allowed_mrtds = vec![[0x12; 48]];
    assert!(db.verify_compliance_with_tee(&other, nonce).is_err());
    let other = policy
        .clone()
        .with_tdx_pck_pubkey_p256(ecdsa_p256_public_key(&[0x24; 32]).unwrap());
    assert!(db.verify_compliance_with_tee(&other, nonce).is_err());
    let unpinned = TeeMeasurementPolicy::strict()
        .with_allowed_mrtd(measurement)
        .with_allow_unanchored_self_signed(true);
    assert!(matches!(
        db.verify_compliance_with_tee(&unpinned, nonce),
        Err(trajectdb::DbError::InvalidArgument(msg)) if msg.contains("pinned platform public key")
    ));
    Ok(())
}
