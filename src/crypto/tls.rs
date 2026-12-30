//! Production Native Post-Quantum Hybrid TLS 1.3 (`X25519MLKEM768` / `0x11ec`) & Mutual TLS (mTLS)
//! Transport powered by `rustls` + `ring` + pure-Rust NIST FIPS 203 `ML-KEM-768` + RFC 7748 `X25519`.
//!
//! Implements IETF `draft-ietf-tls-ecdhe-mlkem` `X25519MLKEM768` (`0x11ec`) as the #1 preferred
//! TLS 1.3 key-exchange group (with automatic 1-RTT classical `X25519` / `secp256r1` / `secp384r1`
//! fallback for non-PQ peers). Wraps `std::net::TcpStream` cleanly via `MaybeTlsStream` so
//! HTTP/OTLP, PostgreSQL Wire Protocol (`SSLRequest` -> `'S'` upgrade), S3 HTTPS egress,
//! Coordinator forwarding, and inter-node Raft RPCs all share quantum-resistant TLS 1.3 & mTLS!

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::version::{TLS12, TLS13};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, PeerMisbehaved, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConnection,
};

use crate::crypto::mlkem768::{
    MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_SS_LEN, MlKem768Ciphertext,
    MlKem768EncapsulationKey, MlKem768KeyPair,
};
use crate::crypto::x25519::{X25519_KEY_LEN, X25519PublicKey, X25519SecretKey};
use crate::crypto::xchacha20::zeroize_bytes;
use crate::error::{DbError, Result};

/// Verified peer certificate `(san_entries, subject_common_names)` extracted from an X.509 leaf.
pub type PeerCertIdentities = (Vec<(u8, String)>, Vec<String>);

/// Wire length of an IETF `X25519MLKEM768` (`0x11ec`) client key share:
/// `ML-KEM-768 ek (1184 B) || X25519 pk (32 B) = 1216 B`.
pub const X25519MLKEM768_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_KEY_LEN;
/// Wire length of an IETF `X25519MLKEM768` (`0x11ec`) server key share:
/// `ML-KEM-768 ct (1088 B) || X25519 pk (32 B) = 1120 B`.
pub const X25519MLKEM768_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_KEY_LEN;
/// Wire length of an IETF `X25519MLKEM768` (`0x11ec`) combined shared secret:
/// `ML-KEM-768 ss (32 B) || X25519 ss (32 B) = 64 B`.
pub const X25519MLKEM768_SHARED_SECRET_LEN: usize = MLKEM768_SS_LEN + X25519_KEY_LEN;

const INVALID_KEY_SHARE: rustls::Error =
    rustls::Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Wire-standard IETF `draft-ietf-tls-ecdhe-mlkem` `X25519MLKEM768` (`0x11ec`) TLS 1.3
/// post-quantum hybrid key exchange group.
///
/// Layout per IETF `draft-ietf-tls-ecdhe-mlkem`:
/// - Client key share (`pub_key`): `ML-KEM-768 ek (1184 B) || X25519 pk (32 B)` (`1216 B`)
/// - Server key share (`start_and_complete`): `ML-KEM-768 ct (1088 B) || X25519 pk (32 B)` (`1120 B`)
/// - Combined shared secret: `ML-KEM-768 ss (32 B) || X25519 ss (32 B)` (`64 B`)
///
/// Fail-closed validation:
/// - Rejects any key share with invalid length,
/// - Rejects any ML-KEM-768 encapsulation key with coefficient `>= 3329` (FIPS 203 Section 7.2),
/// - Rejects any low-order Curve25519 peer public key producing an all-zero X25519 shared secret.
#[derive(Debug)]
pub struct X25519MlKem768KxGroup;

/// Global static [`SupportedKxGroup`] for `X25519MLKEM768` (`0x11ec`).
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768KxGroup;

struct ActiveX25519MlKem768 {
    mlkem_kp: Box<MlKem768KeyPair>,
    x25519_sk: X25519SecretKey,
    combined_pub_key: [u8; X25519MLKEM768_CLIENT_SHARE_LEN],
}

impl SupportedKxGroup for X25519MlKem768KxGroup {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let mlkem_kp = MlKem768KeyPair::generate()
            .map_err(|e| rustls::Error::General(format!("ML-KEM-768 keygen failed: {e}")))?;
        let x25519_sk = X25519SecretKey::generate()
            .map_err(|e| rustls::Error::General(format!("X25519 keygen failed: {e}")))?;
        let x25519_pk = x25519_sk.public_key();

        let mut combined_pub_key = [0u8; X25519MLKEM768_CLIENT_SHARE_LEN];
        combined_pub_key[..MLKEM768_EK_LEN]
            .copy_from_slice(mlkem_kp.encapsulation_key().as_bytes());
        combined_pub_key[MLKEM768_EK_LEN..].copy_from_slice(x25519_pk.as_bytes());

        Ok(Box::new(ActiveX25519MlKem768 {
            mlkem_kp: Box::new(mlkem_kp),
            x25519_sk,
            combined_pub_key,
        }))
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> std::result::Result<CompletedKeyExchange, rustls::Error> {
        if client_share.len() != X25519MLKEM768_CLIENT_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ek_bytes, x25519_pk_bytes) = client_share.split_at(MLKEM768_EK_LEN);

        // Strict FIPS 203 Section 7.2 encapsulation key validation (rejects coeff >= 3329).
        let client_ek =
            MlKem768EncapsulationKey::from_bytes(ek_bytes).map_err(|_| INVALID_KEY_SHARE)?;
        let client_x25519_pk =
            X25519PublicKey::from_bytes(x25519_pk_bytes).map_err(|_| INVALID_KEY_SHARE)?;

        let (mlkem_ss, mlkem_ct) = client_ek
            .encapsulate()
            .map_err(|e| rustls::Error::General(format!("ML-KEM-768 encapsulate failed: {e}")))?;

        let server_x25519_sk = X25519SecretKey::generate()
            .map_err(|e| rustls::Error::General(format!("X25519 keygen failed: {e}")))?;
        // Strict RFC 7748 contributory check (rejects all-zero low-order shared secrets).
        let x25519_ss = server_x25519_sk
            .diffie_hellman(&client_x25519_pk)
            .map_err(|_| INVALID_KEY_SHARE)?;
        let server_x25519_pk = server_x25519_sk.public_key();

        let mut pub_key = Vec::with_capacity(X25519MLKEM768_SERVER_SHARE_LEN);
        pub_key.extend_from_slice(mlkem_ct.as_bytes());
        pub_key.extend_from_slice(server_x25519_pk.as_bytes());

        let mut combined_ss = [0u8; X25519MLKEM768_SHARED_SECRET_LEN];
        combined_ss[..MLKEM768_SS_LEN].copy_from_slice(mlkem_ss.as_bytes());
        combined_ss[MLKEM768_SS_LEN..].copy_from_slice(x25519_ss.as_bytes());
        let secret = SharedSecret::from(&combined_ss[..]);
        zeroize_bytes(&mut combined_ss);

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, server_share: &[u8]) -> std::result::Result<SharedSecret, rustls::Error> {
        if server_share.len() != X25519MLKEM768_SERVER_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ct_bytes, x25519_pk_bytes) = server_share.split_at(MLKEM768_CT_LEN);

        let ct = MlKem768Ciphertext::from_bytes(ct_bytes).map_err(|_| INVALID_KEY_SHARE)?;
        let server_x25519_pk =
            X25519PublicKey::from_bytes(x25519_pk_bytes).map_err(|_| INVALID_KEY_SHARE)?;

        // Fail closed on low-order X25519 points before combining with ML-KEM-768 decapsulation.
        let x25519_ss = self
            .x25519_sk
            .diffie_hellman(&server_x25519_pk)
            .map_err(|_| INVALID_KEY_SHARE)?;
        let mlkem_ss = self.mlkem_kp.decapsulate_fast(&ct);

        let mut combined_ss = [0u8; X25519MLKEM768_SHARED_SECRET_LEN];
        combined_ss[..MLKEM768_SS_LEN].copy_from_slice(mlkem_ss.as_bytes());
        combined_ss[MLKEM768_SS_LEN..].copy_from_slice(x25519_ss.as_bytes());
        let secret = SharedSecret::from(&combined_ss[..]);
        zeroize_bytes(&mut combined_ss);
        Ok(secret)
    }

    /// Expose the classical `X25519` key share so classical-only TLS 1.3 servers can negotiate
    /// `X25519` in 1-RTT without requiring a `HelloRetryRequest`.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.combined_pub_key[MLKEM768_EK_LEN..]))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, rustls::Error> {
        let peer_pk = X25519PublicKey::from_bytes(peer_pub_key).map_err(|_| INVALID_KEY_SHARE)?;
        let x25519_ss = self
            .x25519_sk
            .diffie_hellman(&peer_pk)
            .map_err(|_| INVALID_KEY_SHARE)?;
        Ok(SharedSecret::from(x25519_ss.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Build TrajectDB's Post-Quantum Hybrid `CryptoProvider` based on `ring` with
/// [`X25519MLKEM768`] (`0x11ec`) prepended as the #1 preferred key exchange group,
/// falling back cleanly to `X25519`, `secp256r1`, and `secp384r1` for classical TLS 1.3 peers.
pub fn pq_hybrid_crypto_provider() -> CryptoProvider {
    let mut provider = classical_crypto_provider();
    let mut kx_groups = Vec::with_capacity(provider.kx_groups.len() + 1);
    kx_groups.push(X25519MLKEM768);
    kx_groups.extend(provider.kx_groups);
    provider.kx_groups = kx_groups;
    provider
}

/// Build a classical-only `ring` `CryptoProvider` (`X25519`, `secp256r1`, `secp384r1` without PQ)
/// useful for interoperability and classical fallback testing.
pub fn classical_crypto_provider() -> CryptoProvider {
    // rustls 0.23.48 deprecated `ring::default_provider` because `ring` itself lacks PQ KEX;
    // TrajectDB injects its own pure-Rust FIPS 203 `X25519MLKEM768` in `pq_hybrid_crypto_provider`
    // without introducing CMake / aws-lc-sys build dependencies, and pins deterministic
    // classical fallback preference (`X25519`, `secp256r1`, `secp384r1`).
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups.sort_by_key(|g| match g.name() {
        NamedGroup::X25519 => 0u8,
        NamedGroup::secp256r1 => 1,
        NamedGroup::secp384r1 => 2,
        _ => 3,
    });
    provider
}

static CRYPTO_INIT: Once = Once::new();

/// Install TrajectDB's Post-Quantum Hybrid (`X25519MLKEM768` + `ring`) CryptoProvider once per process.
pub fn ensure_tls_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = pq_hybrid_crypto_provider().install_default();
    });
}

fn parse_certs_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| DbError::InvalidArgument(format!("invalid PEM certificate: {e}")))?;
    if certs.is_empty() {
        return Err(DbError::InvalidArgument(
            "PEM certificate file contains no certificates".into(),
        ));
    }
    Ok(certs)
}

fn parse_private_key_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem)
        .map_err(|e| DbError::InvalidArgument(format!("invalid PEM private key: {e}")))
}

/// Server-side TLS 1.3 / mTLS configuration shared across HTTP, PGwire, Coordinator, and Raft servers.
#[derive(Clone)]
pub struct TlsServerConfig {
    pub inner: Arc<ServerConfig>,
    pub require_client_auth: bool,
}

impl std::fmt::Debug for TlsServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerConfig")
            .field("require_client_auth", &self.require_client_auth)
            .finish()
    }
}

impl TlsServerConfig {
    /// Build a TLS 1.3 server config from PEM certificate chain + private key, with optional
    /// mandatory mTLS client CA verification (`client_ca_pem`), preferring `X25519MLKEM768` (`0x11ec`)
    /// post-quantum hybrid key exchange with classical TLS 1.3 fallback.
    pub fn from_pem_bytes(
        cert_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: Option<&[u8]>,
    ) -> Result<Self> {
        ensure_tls_provider();
        Self::from_pem_bytes_with_provider(
            cert_pem,
            key_pem,
            client_ca_pem,
            Arc::new(pq_hybrid_crypto_provider()),
        )
    }

    /// Build a TLS 1.3 server config using an explicit [`CryptoProvider`] (e.g., [`classical_crypto_provider`]).
    pub fn from_pem_bytes_with_provider(
        cert_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: Option<&[u8]>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self> {
        let certs = parse_certs_pem(cert_pem)?;
        let key = parse_private_key_pem(key_pem)?;

        let (cfg, require_client_auth) = if let Some(ca_bytes) = client_ca_pem {
            let mut roots = RootCertStore::empty();
            for c in parse_certs_pem(ca_bytes)? {
                roots
                    .add(c)
                    .map_err(|e| DbError::InvalidArgument(format!("invalid client CA cert: {e}")))?;
            }
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(|e| {
                        DbError::InvalidArgument(format!("mTLS verifier build error: {e}"))
                    })?;
            let cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&TLS13])
                .map_err(|e| DbError::InvalidArgument(format!("TLS 1.3 protocol error: {e}")))?
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|e| DbError::InvalidArgument(format!("TLS server config error: {e}")))?;
            (cfg, true)
        } else {
            let cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&TLS13])
                .map_err(|e| DbError::InvalidArgument(format!("TLS 1.3 protocol error: {e}")))?
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| DbError::InvalidArgument(format!("TLS server config error: {e}")))?;
            (cfg, false)
        };

        Ok(Self {
            inner: Arc::new(cfg),
            require_client_auth,
        })
    }

    /// Return a cloned server config advertising ALPN `["h2", "http/1.1"]` for HTTP/2 + gRPC listeners
    /// (kept separate from PGwire/Raft TLS so libpq `postgresql` ALPN handshakes succeed cleanly!).
    pub fn with_h2_alpn(&self) -> Self {
        let mut cfg = (*self.inner).clone();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Self {
            inner: Arc::new(cfg),
            require_client_auth: self.require_client_auth,
        }
    }

    pub fn from_pem_files(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
        client_ca_path: Option<&Path>,
    ) -> Result<Self> {
        let cert = std::fs::read(cert_path)?;
        let mut key = std::fs::read(key_path)?;
        let ca = match client_ca_path {
            Some(p) => match std::fs::read(p) {
                Ok(b) => Some(b),
                Err(e) => {
                    zeroize_bytes(&mut key);
                    return Err(e.into());
                }
            },
            None => None,
        };
        let res = Self::from_pem_bytes(&cert, &key, ca.as_deref());
        zeroize_bytes(&mut key);
        res
    }

    /// Upgrade an accepted TCP connection to TLS 1.3 / mTLS with a strict default 10s overall deadline.
    pub fn accept(&self, stream: TcpStream) -> Result<MaybeTlsStream> {
        self.accept_with_deadline(stream, Instant::now() + Duration::from_secs(10))
    }

    /// Upgrade an accepted TCP connection to TLS 1.3 / mTLS enforcing ONE overall deadline across
    /// every handshake read/write step (prevents slow-drip pre-auth TLS Slowloris exhaustion!).
    pub fn accept_with_deadline(
        &self,
        mut stream: TcpStream,
        deadline: Instant,
    ) -> Result<MaybeTlsStream> {
        let mut conn = ServerConnection::new(self.inner.clone())
            .map_err(|e| DbError::Http(format!("TLS server connection init failed: {e}")))?;
        while conn.is_handshaking() {
            let now = Instant::now();
            if now >= deadline {
                return Err(DbError::Http("TLS server handshake deadline exceeded".into()));
            }
            let rem = (deadline - now).max(Duration::from_millis(1));
            let _ = stream.set_read_timeout(Some(rem));
            let _ = stream.set_write_timeout(Some(rem));
            if conn.wants_write() {
                conn.write_tls(&mut stream)
                    .map_err(|e| DbError::Http(format!("TLS handshake write failed: {e}")))?;
            }
            if conn.wants_read() {
                let n = conn
                    .read_tls(&mut stream)
                    .map_err(|e| DbError::Http(format!("TLS handshake read failed: {e}")))?;
                if n == 0 {
                    return Err(DbError::Http("TLS handshake unexpected EOF".into()));
                }
                conn.process_new_packets()
                    .map_err(|e| DbError::Http(format!("TLS handshake alert/error: {e}")))?;
            }
        }
        // Flush any trailing server Finished / session tickets before returning
        while conn.wants_write() {
            let now = Instant::now();
            if now >= deadline {
                return Err(DbError::Http("TLS server handshake flush deadline exceeded".into()));
            }
            let _ = stream.set_write_timeout(Some((deadline - now).max(Duration::from_millis(1))));
            conn.write_tls(&mut stream)
                .map_err(|e| DbError::Http(format!("TLS handshake final flush failed: {e}")))?;
        }
        Ok(MaybeTlsStream::TlsServer(TlsServerGuard(Box::new(
            rustls::StreamOwned::new(conn, stream),
        ))))
    }

    /// Create a raw non-blocking `rustls::ServerConnection` for multiplexed pre-auth gates.
    pub fn new_server_connection(&self) -> Result<ServerConnection> {
        ServerConnection::new(self.inner.clone())
            .map_err(|e| DbError::Http(format!("TLS server connection init failed: {e}")))
    }

    /// Wrap an already-handshaken `(ServerConnection, TcpStream)` into a blocking [`MaybeTlsStream`].
    pub fn wrap_established(conn: ServerConnection, stream: TcpStream) -> MaybeTlsStream {
        MaybeTlsStream::TlsServer(TlsServerGuard(Box::new(rustls::StreamOwned::new(
            conn, stream,
        ))))
    }
}

/// Client-side TLS 1.3 / mTLS configuration for S3 HTTPS, Coordinator->Shard RPCs, and Raft peer RPCs.
#[derive(Clone)]
pub struct TlsClientConfig {
    pub inner: Arc<ClientConfig>,
    pub has_client_auth: bool,
}

impl std::fmt::Debug for TlsClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsClientConfig")
            .field("has_client_auth", &self.has_client_auth)
            .finish()
    }
}

impl TlsClientConfig {
    /// Build a TLS 1.3-only client config trusting `root_ca_pem` with optional client cert + key for mTLS,
    /// preferring `X25519MLKEM768` (`0x11ec`) post-quantum hybrid key exchange with classical fallback.
    pub fn from_pem_bytes(
        root_ca_pem: &[u8],
        client_auth: Option<(&[u8], &[u8])>,
    ) -> Result<Self> {
        ensure_tls_provider();
        Self::from_pem_bytes_with_provider(
            root_ca_pem,
            client_auth,
            Arc::new(pq_hybrid_crypto_provider()),
        )
    }

    /// Build a TLS 1.3-only client config using an explicit [`CryptoProvider`] (e.g., [`classical_crypto_provider`]).
    pub fn from_pem_bytes_with_provider(
        root_ca_pem: &[u8],
        client_auth: Option<(&[u8], &[u8])>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        for c in parse_certs_pem(root_ca_pem)? {
            roots
                .add(c)
                .map_err(|e| DbError::InvalidArgument(format!("invalid root CA cert: {e}")))?;
        }
        Self::from_roots_with_provider(roots, client_auth, provider)
    }

    /// The TLS 1.3-only builder behind [`Self::from_pem_bytes_with_provider`], taking roots that
    /// are already loaded. The Windows certificate store path uses it too, so every platform
    /// builds the same config from its roots.
    fn from_roots_with_provider(
        roots: RootCertStore,
        client_auth: Option<(&[u8], &[u8])>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self> {
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| DbError::InvalidArgument(format!("TLS 1.3 protocol error: {e}")))?
            .with_root_certificates(roots);
        let (cfg, has_client_auth) = if let Some((cert_pem, key_pem)) = client_auth {
            let certs = parse_certs_pem(cert_pem)?;
            let key = parse_private_key_pem(key_pem)?;
            let c = builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| DbError::InvalidArgument(format!("mTLS client cert error: {e}")))?;
            (c, true)
        } else {
            (builder.with_no_client_auth(), false)
        };
        Ok(Self {
            inner: Arc::new(cfg),
            has_client_auth,
        })
    }

    /// Build a strict mutual-TLS (mTLS) client config for inter-shard (Coordinator <-> Shard)
    /// and Raft peer-to-peer links, requiring root CA + client certificate + private key.
    pub fn from_mtls_pem_bytes(
        root_ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        Self::from_pem_bytes(root_ca_pem, Some((client_cert_pem, client_key_pem)))
    }

    /// Build a strict mutual-TLS (mTLS) client config from PEM files on disk.
    pub fn from_mtls_pem_files(
        root_ca_path: impl AsRef<Path>,
        client_cert_path: impl AsRef<Path>,
        client_key_path: impl AsRef<Path>,
    ) -> Result<Self> {
        Self::from_pem_files(
            Some(root_ca_path.as_ref()),
            Some(client_cert_path.as_ref()),
            Some(client_key_path.as_ref()),
        )
    }

    /// Returns true if this client config presents a client certificate for mutual TLS (mTLS).
    pub fn is_mtls(&self) -> bool {
        self.has_client_auth
    }

    /// Build a TLS 1.2+1.3 client config from PEM files (or host OS CA bundle) strictly for
    /// outbound connections to external PostgreSQL servers/proxies that may negotiate TLS 1.2.
    /// On Windows, with no CA file, the roots come from the Windows certificate store instead.
    pub fn from_pem_files_tls12_plus(root_ca_path: Option<&Path>) -> Result<Self> {
        ensure_tls_provider();
        let ca_bytes = if let Some(p) = root_ca_path {
            std::fs::read(p)?
        } else {
            // Windows has no CA bundle file, and the Unix paths below would resolve against the
            // root of the current drive, where any local user may be able to create them. Use
            // the Windows certificate store and never read those paths.
            #[cfg(windows)]
            {
                return Self::from_windows_root_store_tls12_plus();
            }
            #[cfg(not(windows))]
            {
                let mut found = None;
                for candidate in [
                    "/etc/ssl/certs/ca-certificates.crt",
                    "/etc/ssl/cert.pem",
                    "/etc/pki/tls/certs/ca-bundle.crt",
                    "/opt/homebrew/etc/ca-certificates/cert.pem",
                ] {
                    if let Ok(b) = std::fs::read(candidate)
                        && !b.is_empty()
                    {
                        found = Some(b);
                        break;
                    }
                }
                found.ok_or_else(|| {
                    DbError::InvalidArgument(
                        "no system root CA bundle found; pass --pg-ca-cert explicitly".into(),
                    )
                })?
            }
        };
        let mut roots = RootCertStore::empty();
        for c in parse_certs_pem(&ca_bytes)? {
            roots
                .add(c)
                .map_err(|e| DbError::InvalidArgument(format!("invalid root CA cert: {e}")))?;
        }
        let cfg = ClientConfig::builder_with_provider(Arc::new(pq_hybrid_crypto_provider()))
            .with_protocol_versions(&[&TLS13, &TLS12])
            .map_err(|e| DbError::InvalidArgument(format!("TLS 1.2/1.3 protocol error: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            inner: Arc::new(cfg),
            has_client_auth: false,
        })
    }

    /// Build a TLS 1.3-only client config from PEM files on disk.
    /// If `root_ca_path` is `None`, loads the first non-empty host OS CA bundle of
    /// `/etc/ssl/certs/ca-certificates.crt`, `/etc/ssl/cert.pem`,
    /// `/etc/pki/tls/certs/ca-bundle.crt` or `/opt/homebrew/etc/ca-certificates/cert.pem`. On
    /// Windows it trusts the roots in the Windows certificate store instead and never reads those
    /// paths.
    pub fn from_pem_files(
        root_ca_path: Option<&Path>,
        client_cert_path: Option<&Path>,
        client_key_path: Option<&Path>,
    ) -> Result<Self> {
        let ca_bytes = if let Some(p) = root_ca_path {
            std::fs::read(p)?
        } else {
            // Windows has no CA bundle file, and the Unix paths below would resolve against the
            // root of the current drive, where any local user may be able to create them. Use
            // the Windows certificate store and never read those paths.
            #[cfg(windows)]
            {
                return Self::from_windows_root_store(client_cert_path, client_key_path);
            }
            #[cfg(not(windows))]
            {
                let mut found = None;
                for candidate in [
                    "/etc/ssl/certs/ca-certificates.crt",
                    "/etc/ssl/cert.pem",
                    "/etc/pki/tls/certs/ca-bundle.crt",
                    "/opt/homebrew/etc/ca-certificates/cert.pem",
                ] {
                    if let Ok(b) = std::fs::read(candidate)
                        && !b.is_empty()
                    {
                        found = Some(b);
                        break;
                    }
                }
                found.ok_or_else(|| {
                    DbError::InvalidArgument(
                        "no system root CA bundle found; pass --ca-cert / --s3-ca-cert explicitly"
                            .into(),
                    )
                })?
            }
        };
        let mut cli_pair = match (client_cert_path, client_key_path) {
            (Some(cp), Some(kp)) => Some((std::fs::read(cp)?, std::fs::read(kp)?)),
            (None, None) => None,
            _ => {
                return Err(DbError::InvalidArgument(
                    "both client cert and client key paths must be provided for mTLS".into(),
                ));
            }
        };
        let res = {
            let cli_ref = cli_pair
                .as_ref()
                .map(|(c, k)| (c.as_slice(), k.as_slice()));
            Self::from_pem_bytes(&ca_bytes, cli_ref)
        };
        if let Some((_, ref mut key_bytes)) = cli_pair {
            zeroize_bytes(key_bytes);
        }
        res
    }

    /// Upgrade an outbound `TcpStream` to TLS 1.3 / mTLS verifying `server_name` with a strict 10s deadline.
    pub fn connect(&self, server_name: &str, stream: TcpStream) -> Result<MaybeTlsStream> {
        self.connect_with_deadline(server_name, stream, Instant::now() + Duration::from_secs(10))
    }

    /// Upgrade an outbound `TcpStream` to TLS 1.3 / mTLS enforcing one overall handshake deadline.
    pub fn connect_with_deadline(
        &self,
        server_name: &str,
        stream: TcpStream,
        deadline: Instant,
    ) -> Result<MaybeTlsStream> {
        self.connect_with_deadline_cancel(server_name, stream, deadline, None)
    }

    /// Upgrade an outbound `TcpStream` to TLS 1.3 / mTLS enforcing one overall handshake deadline
    /// and polling optional `cancel` in [`STREAM_CANCEL_POLL_SLICE`] (50 ms) slices.
    pub fn connect_with_deadline_cancel(
        &self,
        server_name: &str,
        mut stream: TcpStream,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<MaybeTlsStream> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(DbError::QueryCancelled(
                "TLS client handshake cancelled".into(),
            ));
        }
        if Instant::now() >= deadline {
            return Err(DbError::Timeout(
                "TLS client handshake deadline exceeded".into(),
            ));
        }
        let sn = ServerName::try_from(server_name.to_string()).map_err(|e| {
            DbError::InvalidArgument(format!("invalid TLS server name '{server_name}': {e}"))
        })?;
        let mut conn = ClientConnection::new(self.inner.clone(), sn)
            .map_err(|e| DbError::Http(format!("TLS client init failed: {e}")))?;
        while conn.is_handshaking() {
            let slice = match next_io_slice(
                Some(deadline),
                cancel,
                "TLS client handshake deadline exceeded",
                "TLS client handshake cancelled",
            ) {
                Ok(Some(dur)) => dur,
                Ok(None) => Duration::from_millis(1),
                Err(e) => {
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(1)));
                    return Err(e);
                }
            };
            let _ = stream.set_read_timeout(Some(slice));
            let _ = stream.set_write_timeout(Some(slice));
            if conn.wants_write() {
                match conn.write_tls(&mut stream) {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => {
                        return Err(DbError::Http(format!(
                            "TLS client handshake write failed: {e}"
                        )));
                    }
                }
            }
            if conn.wants_read() {
                let read_slice = match next_io_slice(
                    Some(deadline),
                    cancel,
                    "TLS client handshake deadline exceeded",
                    "TLS client handshake cancelled",
                ) {
                    Ok(Some(dur)) => dur,
                    Ok(None) => Duration::from_millis(1),
                    Err(e) => {
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(1)));
                        return Err(e);
                    }
                };
                let _ = stream.set_read_timeout(Some(read_slice));
                match conn.read_tls(&mut stream) {
                    Ok(0) => {
                        return Err(DbError::Http(
                            "TLS client handshake unexpected EOF".into(),
                        ));
                    }
                    Ok(_) => {
                        conn.process_new_packets().map_err(|e| {
                            DbError::Http(format!("TLS client handshake alert/error: {e}"))
                        })?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => {
                        return Err(DbError::Http(format!(
                            "TLS client handshake read failed: {e}"
                        )));
                    }
                }
            }
        }
        while conn.wants_write() {
            let slice = match next_io_slice(
                Some(deadline),
                cancel,
                "TLS client handshake flush deadline exceeded",
                "TLS client handshake cancelled",
            ) {
                Ok(Some(dur)) => dur,
                Ok(None) => Duration::from_millis(1),
                Err(e) => {
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(1)));
                    return Err(e);
                }
            };
            let _ = stream.set_write_timeout(Some(slice));
            match conn.write_tls(&mut stream) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    return Err(DbError::Http(format!(
                        "TLS client handshake final flush failed: {e}"
                    )));
                }
            }
        }
        Ok(MaybeTlsStream::TlsClient(TlsClientGuard(Box::new(
            rustls::StreamOwned::new(conn, stream),
        ))))
    }

    /// Connect TCP to `addr` and upgrade to TLS 1.3 / mTLS verifying `server_name` within `timeout`.
    pub fn connect_addr(
        &self,
        addr: &str,
        server_name: &str,
        timeout: Duration,
    ) -> Result<MaybeTlsStream> {
        use std::net::ToSocketAddrs;
        let deadline = Instant::now() + timeout.max(Duration::from_millis(100));
        let sock_addr = addr
            .to_socket_addrs()
            .map_err(|e| DbError::Http(format!("resolve TLS peer '{addr}' failed: {e}")))?
            .next()
            .ok_or_else(|| DbError::Http(format!("no socket addresses resolved for '{addr}'")))?;
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        let stream = TcpStream::connect_timeout(&sock_addr, rem)
            .map_err(|e| DbError::Http(format!("TCP connect to '{addr}' failed: {e}")))?;
        self.connect_with_deadline(server_name, stream, deadline)
    }
}

/// Windows forms of the "no CA file" branches above. They trust the roots in the Windows
/// certificate store and otherwise build the same configs as the PEM paths.
#[cfg(windows)]
impl TlsClientConfig {
    /// [`Self::from_pem_files`] with no CA file: TLS 1.3 only, with the same optional client
    /// certificate and key for mTLS, which must be given together.
    fn from_windows_root_store(
        client_cert_path: Option<&Path>,
        client_key_path: Option<&Path>,
    ) -> Result<Self> {
        let roots = windows_roots::load_root_cert_store(
            "no system root CA bundle found; pass --ca-cert / --s3-ca-cert explicitly",
        )?;
        let mut cli_pair = match (client_cert_path, client_key_path) {
            (Some(cp), Some(kp)) => Some((std::fs::read(cp)?, std::fs::read(kp)?)),
            (None, None) => None,
            _ => {
                return Err(DbError::InvalidArgument(
                    "both client cert and client key paths must be provided for mTLS".into(),
                ));
            }
        };
        let res = {
            let cli_ref = cli_pair
                .as_ref()
                .map(|(c, k)| (c.as_slice(), k.as_slice()));
            ensure_tls_provider();
            Self::from_roots_with_provider(roots, cli_ref, Arc::new(pq_hybrid_crypto_provider()))
        };
        if let Some((_, ref mut key_bytes)) = cli_pair {
            zeroize_bytes(key_bytes);
        }
        res
    }

    /// [`Self::from_pem_files_tls12_plus`] with no CA file.
    fn from_windows_root_store_tls12_plus() -> Result<Self> {
        let roots = windows_roots::load_root_cert_store(
            "no system root CA bundle found; pass --pg-ca-cert explicitly",
        )?;
        let cfg = ClientConfig::builder_with_provider(Arc::new(pq_hybrid_crypto_provider()))
            .with_protocol_versions(&[&TLS13, &TLS12])
            .map_err(|e| DbError::InvalidArgument(format!("TLS 1.2/1.3 protocol error: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            inner: Arc::new(cfg),
            has_client_auth: false,
        })
    }
}

/// Root certificates from the Windows certificate store, used when no CA file is given.
///
/// The `crypt32` functions this needs are declared here directly, so no extra crate is
/// required.
#[cfg(windows)]
mod windows_roots {
    use std::collections::HashSet;
    use std::ffi::{CStr, c_char, c_void};
    use std::io::Write as _;
    use std::sync::Once;

    use rustls::RootCertStore;
    use rustls::pki_types::CertificateDer;

    use crate::error::{DbError, Result};

    /// The Win32 `CERT_CONTEXT` structure. It is only read through pointers that `crypt32`
    /// returns, never created here.
    #[repr(C)]
    struct CertContext {
        cert_encoding_type: u32,
        cert_encoded: *const u8,
        cert_encoded_len: u32,
        cert_info: *mut c_void,
        cert_store: *mut c_void,
    }

    /// The Win32 `CERT_ENHKEY_USAGE` structure: the purposes a certificate may be used for,
    /// as a list of object identifier strings. `CertGetEnhancedKeyUsage` fills it in.
    #[repr(C)]
    struct CertEnhkeyUsage {
        count: u32,
        ids: *const *const c_char,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CertOpenSystemStoreW(h_prov: usize, subsystem_protocol: *const u16) -> *mut c_void;
        fn CertEnumCertificatesInStore(
            cert_store: *mut c_void,
            prev_cert_context: *const CertContext,
        ) -> *const CertContext;
        fn CertCloseStore(cert_store: *mut c_void, flags: u32) -> i32;
        fn CertVerifyTimeValidity(time_to_verify: *const c_void, cert_info: *const c_void) -> i32;
        fn CertGetEnhancedKeyUsage(
            cert_context: *const CertContext,
            flags: u32,
            usage: *mut CertEnhkeyUsage,
            usage_len: *mut u32,
        ) -> i32;
        #[cfg(test)]
        fn CertCreateCertificateContext(
            cert_encoding_type: u32,
            cert_encoded: *const u8,
            cert_encoded_len: u32,
        ) -> *const CertContext;
        #[cfg(test)]
        fn CertAddEnhancedKeyUsageIdentifier(
            cert_context: *const CertContext,
            usage_identifier: *const c_char,
        ) -> i32;
        #[cfg(test)]
        fn CertFreeCertificateContext(cert_context: *const CertContext) -> i32;
    }

    /// The object identifier of TLS server authentication.
    const SERVER_AUTH_OID: &CStr = c"1.3.6.1.5.5.7.3.1";
    /// `CRYPT_E_NOT_FOUND` as `GetLastError` reports it. After `CertGetEnhancedKeyUsage` lists
    /// no purpose it means "every purpose"; after `CertEnumCertificatesInStore` returns null it
    /// means the end of the store.
    const CRYPT_E_NOT_FOUND: i32 = 0x8009_2004_u32 as i32;
    /// `ERROR_NO_MORE_FILES`, which also marks the end of the store for some kinds of store.
    const ERROR_NO_MORE_FILES: i32 = 18;

    static SKIPPED_NOTICE: Once = Once::new();

    /// The certificates read from the Windows `ROOT` store.
    pub(super) struct StoreRoots {
        /// The DER encoding of each root that Windows trusts for TLS server authentication now.
        pub(super) ders: Vec<Vec<u8>>,
        /// How many roots were left out because they are outside their validity period, are
        /// not allowed for TLS server authentication, or are in the `Disallowed` store.
        pub(super) filtered: usize,
    }

    /// Reads the store that `CertOpenSystemStoreW(0, "ROOT")` opens: the current user's view of
    /// the trusted root certificates, which also contains the local machine's trusted roots.
    /// A root is kept only when Windows would accept it for TLS server authentication now: the
    /// current time is within its validity period, the purposes Windows records for it allow
    /// server authentication, and the same certificate is not in the `Disallowed` store.
    pub(super) fn system_root_ders() -> std::io::Result<StoreRoots> {
        let (disallowed, _) = read_store("Disallowed", false)?;
        let disallowed: HashSet<Vec<u8>> = disallowed.into_iter().collect();
        let (mut ders, mut filtered) = read_store("ROOT", true)?;
        let before = ders.len();
        ders.retain(|der| !disallowed.contains(der));
        filtered += before - ders.len();
        Ok(StoreRoots { ders, filtered })
    }

    /// Copies the DER encoding of the certificates in the current user's view of the system
    /// store `name`. When `server_auth_only` is set, a certificate is copied only when
    /// [`usable_for_server_auth`] accepts it, and the second value counts the ones left out.
    /// A failure to open the store, or to read it to the end, is an error, never a partial list.
    fn read_store(name: &str, server_auth_only: bool) -> std::io::Result<(Vec<Vec<u8>>, usize)> {
        let with_store_name = |e: std::io::Error| {
            std::io::Error::new(e.kind(), format!("the Windows {name} certificate store: {e}"))
        };
        let store_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `store_name` is a NUL-terminated UTF-16 string that outlives the call, and a
        // zero provider handle selects the default provider.
        let store = unsafe { CertOpenSystemStoreW(0, store_name.as_ptr()) };
        if store.is_null() {
            return Err(with_store_name(std::io::Error::last_os_error()));
        }
        let mut ders = Vec::new();
        let mut left_out = 0usize;
        let mut ctx: *const CertContext = std::ptr::null();
        // Each call frees the context passed to it, and the last call, which returns null, frees
        // the final one. So the loop body never leaves through `return`, `?` or `break` while a
        // context is live: it only moves on with `continue`, and only a null result ends it.
        let end = loop {
            // SAFETY: `store` is open, and `ctx` is null or the context returned by the
            // previous call. That context is freed by this call and not used afterwards.
            ctx = unsafe { CertEnumCertificatesInStore(store, ctx) };
            if ctx.is_null() {
                // Null means either the end of the store or a failure, and only the error code
                // tells which. Read it now, before any other call can change it.
                break std::io::Error::last_os_error();
            }
            // SAFETY: `ctx` is the live context returned just above.
            if server_auth_only && !unsafe { usable_for_server_auth(ctx) } {
                left_out += 1;
                continue;
            }
            // SAFETY: `ctx` is the live context returned just above. Its encoded bytes stay
            // valid until it is passed to the next call, and they are copied out before that.
            let der = unsafe {
                let c = &*ctx;
                let len = c.cert_encoded_len as usize;
                if c.cert_encoded.is_null() || len == 0 {
                    None
                } else {
                    Some(std::slice::from_raw_parts(c.cert_encoded, len).to_vec())
                }
            };
            if let Some(der) = der {
                ders.push(der);
            }
        };
        // SAFETY: `store` was opened above and is closed exactly once. The enumeration returned
        // null, so no certificate context from it is still held.
        unsafe { CertCloseStore(store, 0) };
        match end.raw_os_error() {
            Some(CRYPT_E_NOT_FOUND | ERROR_NO_MORE_FILES) => Ok((ders, left_out)),
            _ => Err(with_store_name(end)),
        }
    }

    /// Whether Windows allows the certificate `ctx` to anchor TLS server certificates now. The
    /// current time must be within its validity period, and its purposes must include server
    /// authentication or be unrestricted. Those purposes combine the certificate's own
    /// extended key usage with any purposes set on it in the store, which is how Windows
    /// usually withdraws a root from server authentication without deleting it. A failure to
    /// read any of this counts as "not allowed".
    ///
    /// # Safety
    ///
    /// `ctx` must point to a live certificate context returned by `crypt32`.
    unsafe fn usable_for_server_auth(ctx: *const CertContext) -> bool {
        // SAFETY: the caller guarantees `ctx` is live, and a null time means the current time.
        let validity = unsafe { CertVerifyTimeValidity(std::ptr::null(), (*ctx).cert_info) };
        if validity != 0 {
            return false;
        }
        let mut len = 0u32;
        // SAFETY: `ctx` is live, and a null buffer asks only for the size, written to `len`.
        if unsafe { CertGetEnhancedKeyUsage(ctx, 0, std::ptr::null_mut(), &mut len) } == 0 {
            return false;
        }
        let len_bytes = len as usize;
        if len_bytes < std::mem::size_of::<CertEnhkeyUsage>() {
            return false;
        }
        // A buffer of `usize` keeps the structure and the pointers inside it aligned.
        let mut buf = vec![0usize; len_bytes.div_ceil(std::mem::size_of::<usize>())];
        let usage = buf.as_mut_ptr().cast::<CertEnhkeyUsage>();
        // SAFETY: `ctx` is live, and `usage` points to at least `len` writable, aligned bytes.
        let ok = unsafe { CertGetEnhancedKeyUsage(ctx, 0, usage, &mut len) };
        // Read the error code at once: when no purpose is listed, it tells "every purpose"
        // from "no purpose".
        let last_error = std::io::Error::last_os_error().raw_os_error();
        if ok == 0 {
            return false;
        }
        // SAFETY: the call succeeded, so `usage` holds a filled-in structure. Its identifier
        // pointers point to NUL-terminated strings inside `buf`, which is still alive.
        unsafe {
            let usage = &*usage;
            if usage.count == 0 {
                // No purpose listed: every purpose when the error code is CRYPT_E_NOT_FOUND,
                // and no purpose at all when it is zero or anything else.
                return last_error == Some(CRYPT_E_NOT_FOUND);
            }
            (0..usage.count as usize).any(|i| {
                let id = *usage.ids.add(i);
                !id.is_null() && CStr::from_ptr(id) == SERVER_AUTH_OID
            })
        }
    }

    /// Test only: runs [`usable_for_server_auth`] on a certificate context made from `der`,
    /// after adding each of `store_purposes` to the purposes recorded on that context, the
    /// same record Windows keeps for a root whose purposes are restricted in the store.
    #[cfg(test)]
    pub(super) fn der_usable_for_server_auth(der: &[u8], store_purposes: &[&CStr]) -> bool {
        const X509_ASN_ENCODING: u32 = 1;
        let der_len = u32::try_from(der.len()).expect("test certificate length fits in a u32");
        // SAFETY: `der` is a live slice of `der_len` bytes, and crypt32 copies it.
        let ctx =
            unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der_len) };
        assert!(
            !ctx.is_null(),
            "crypt32 rejected the test certificate: {}",
            std::io::Error::last_os_error()
        );
        let mut purposes_recorded = true;
        for oid in store_purposes {
            // SAFETY: `ctx` is live, and `oid` is a NUL-terminated string.
            purposes_recorded &=
                unsafe { CertAddEnhancedKeyUsageIdentifier(ctx, oid.as_ptr()) } != 0;
        }
        // SAFETY: `ctx` is live until it is freed just below.
        let usable = unsafe { usable_for_server_auth(ctx) };
        // SAFETY: `ctx` came from `CertCreateCertificateContext` and is freed exactly once.
        unsafe { CertFreeCertificateContext(ctx) };
        assert!(purposes_recorded, "could not record a purpose on the test certificate");
        usable
    }

    /// Adds every DER certificate that the trust-anchor parser accepts and returns how many
    /// it rejected. One bad certificate never stops the others from loading.
    pub(super) fn add_der_roots(roots: &mut RootCertStore, ders: Vec<Vec<u8>>) -> usize {
        let mut skipped = 0usize;
        for der in ders {
            if roots.add(CertificateDer::from(der)).is_err() {
                skipped += 1;
            }
        }
        skipped
    }

    /// Loads the Windows root store into a [`RootCertStore`]. `missing` is the caller's
    /// "no system root CA bundle found" message, returned when the `ROOT` or `Disallowed`
    /// store cannot be opened or read, or when no usable root is left.
    pub(super) fn load_root_cert_store(missing: &str) -> Result<RootCertStore> {
        let StoreRoots { ders, filtered } = system_root_ders()
            .map_err(|e| DbError::InvalidArgument(format!("{missing} (cannot read {e})")))?;
        let mut roots = RootCertStore::empty();
        let unparsable = add_der_roots(&mut roots, ders);
        if unparsable > 0 {
            // Some callers build a config per connection, so report this once per process.
            // Roots left out by the Windows checks are normal on most machines, so they alone
            // print nothing. The write ignores errors: a panic here would poison the `Once`
            // and make every later call panic too.
            SKIPPED_NOTICE.call_once(|| {
                let _ = writeln!(
                    std::io::stderr(),
                    "trajectdb: skipped {unparsable} certificate(s) in the Windows ROOT certificate store that cannot be used as TLS trust anchors; {} root(s) loaded; {filtered} more left out because Windows does not trust them for TLS server authentication now (expired, not yet valid, restricted to other purposes, or in the Disallowed store)",
                    roots.len()
                );
            });
        }
        if roots.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "{missing} (the Windows ROOT certificate store has no usable root certificate; {filtered} left out because Windows does not trust them for TLS server authentication now)"
            )));
        }
        Ok(roots)
    }
}

/// Convenience helper for inter-shard / Raft mTLS client connections: connects TCP to `addr`
/// and completes a strict TLS 1.3 / mTLS handshake verifying `server_name` within `timeout`.
pub fn connect_tls_client(
    tls: &TlsClientConfig,
    addr: &str,
    server_name: &str,
    timeout: Duration,
) -> Result<MaybeTlsStream> {
    tls.connect_addr(addr, server_name, timeout)
}

/// RAII wrapper that flushes & sends an RFC 8446 TLS `close_notify` alert on drop.
pub struct TlsServerGuard(pub Box<rustls::StreamOwned<ServerConnection, TcpStream>>);

impl Drop for TlsServerGuard {
    fn drop(&mut self) {
        let _ = self.0.flush();
        self.0.conn.send_close_notify();
        while self.0.conn.wants_write() {
            if self.0.conn.write_tls(&mut self.0.sock).is_err() {
                break;
            }
        }
        let _ = self.0.sock.flush();
    }
}

/// RAII wrapper that flushes & sends an RFC 8446 TLS `close_notify` alert on drop.
pub struct TlsClientGuard(pub Box<rustls::StreamOwned<ClientConnection, TcpStream>>);

impl Drop for TlsClientGuard {
    fn drop(&mut self) {
        let _ = self.0.flush();
        self.0.conn.send_close_notify();
        while self.0.conn.wants_write() {
            if self.0.conn.write_tls(&mut self.0.sock).is_err() {
                break;
            }
        }
        let _ = self.0.sock.flush();
    }
}

/// Maximum per-syscall socket timeout slice when polling a cancellation flag (50 ms).
pub const STREAM_CANCEL_POLL_SLICE: Duration = Duration::from_millis(50);

fn next_io_slice(
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
    timeout_msg: &str,
    cancel_msg: &str,
) -> Result<Option<Duration>> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(DbError::QueryCancelled(cancel_msg.to_string()));
    }
    match deadline {
        Some(dl) => {
            let Some(rem) = dl
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return Err(DbError::Timeout(timeout_msg.to_string()));
            };
            let slice = if cancel.is_some() {
                rem.min(STREAM_CANCEL_POLL_SLICE)
            } else {
                rem
            };
            Ok(Some(slice.max(Duration::from_millis(1))))
        }
        None => Ok(cancel.map(|_| STREAM_CANCEL_POLL_SLICE)),
    }
}

fn tls_read_chunk_with_deadline_cancel<C, D>(
    conn: &mut C,
    sock: &mut TcpStream,
    buf: &mut [u8],
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Result<usize>
where
    C: std::ops::DerefMut<Target = rustls::ConnectionCommon<D>>,
    D: rustls::SideData,
{
    loop {
        if let Some(n) = tls_read_step(conn, sock, buf, deadline, cancel)? {
            return Ok(n);
        }
    }
}

/// One step of [`tls_read_chunk_with_deadline_cancel`]. `Ok(None)` means that bytes arrived on the
/// socket; the data they complete, if any, is returned by the next step.
fn tls_read_step<C, D>(
    conn: &mut C,
    sock: &mut TcpStream,
    buf: &mut [u8],
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Result<Option<usize>>
where
    C: std::ops::DerefMut<Target = rustls::ConnectionCommon<D>>,
    D: rustls::SideData,
{
    if buf.is_empty() {
        let _ = next_io_slice(
            deadline,
            cancel,
            "stream read deadline exceeded",
            "stream read cancelled",
        )?;
        return Ok(Some(0));
    }
    loop {
        let slice = match next_io_slice(
            deadline,
            cancel,
            "stream read deadline exceeded",
            "stream read cancelled",
        ) {
            Ok(s) => s,
            Err(e) => {
                let _ = sock.set_write_timeout(Some(Duration::from_millis(1)));
                return Err(e);
            }
        };
        match conn.reader().read(buf) {
            Ok(n) => return Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(DbError::Io(e)),
        }
        if conn.wants_write() {
            if let Some(dur) = slice {
                let _ = sock.set_write_timeout(Some(dur));
            }
            match conn.write_tls(sock) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if cancel.is_some() || deadline.is_some() {
                        continue;
                    }
                    return Err(DbError::Timeout("stream read timed out".into()));
                }
                Err(e) => return Err(DbError::Io(e)),
            }
        }
        if conn.wants_read() {
            let read_slice = match next_io_slice(
                deadline,
                cancel,
                "stream read deadline exceeded",
                "stream read cancelled",
            ) {
                Ok(s) => s,
                Err(e) => {
                    let _ = sock.set_write_timeout(Some(Duration::from_millis(1)));
                    return Err(e);
                }
            };
            if let Some(dur) = read_slice {
                let _ = sock.set_read_timeout(Some(dur));
            }
            match conn.read_tls(sock) {
                Ok(0) => {
                    return match conn.reader().read(buf) {
                        Ok(n) => Ok(Some(n)),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(DbError::Io(
                            io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "peer closed connection without sending TLS close_notify",
                            ),
                        )),
                        Err(e) => Err(DbError::Io(e)),
                    };
                }
                Ok(_) => {
                    conn.process_new_packets()
                        .map_err(|e| DbError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
                    return Ok(None);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if cancel.is_some() || deadline.is_some() {
                        continue;
                    }
                    return Err(DbError::Timeout("stream read timed out".into()));
                }
                Err(e) => return Err(DbError::Io(e)),
            }
        } else if !conn.wants_write() {
            return match conn.reader().read(buf) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Some(0)),
                Err(e) => Err(DbError::Io(e)),
            };
        }
    }
}

/// Unified stream abstraction supporting plaintext TCP or live TLS 1.3 / mTLS transparently.
pub enum MaybeTlsStream {
    Plain(TcpStream),
    TlsServer(TlsServerGuard),
    TlsClient(TlsClientGuard),
    Closed,
}

impl MaybeTlsStream {
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_read_timeout(dur),
            Self::TlsServer(g) => g.0.sock.set_read_timeout(dur),
            Self::TlsClient(g) => g.0.sock.set_read_timeout(dur),
            Self::Closed => Ok(()),
        }
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_write_timeout(dur),
            Self::TlsServer(g) => g.0.sock.set_write_timeout(dur),
            Self::TlsClient(g) => g.0.sock.set_write_timeout(dur),
            Self::Closed => Ok(()),
        }
    }

    pub fn is_tls(&self) -> bool {
        matches!(self, Self::TlsServer(_) | Self::TlsClient(_))
    }

    /// Return the underlying OS socket descriptor on Unix for non-blocking `poll(2)` multiplexing.
    #[cfg(unix)]
    pub fn as_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd;
        match self {
            Self::Plain(s) => Some(s.as_raw_fd()),
            Self::TlsServer(g) => Some(g.0.sock.as_raw_fd()),
            Self::TlsClient(g) => Some(g.0.sock.as_raw_fd()),
            Self::Closed => None,
        }
    }

    /// Returns `true` if a TLS stream already holds decrypted plaintext bytes in userspace
    /// (for example, from a pipelined second HTTP request that arrived in the same TLS record).
    pub fn has_pending_tls_plaintext(&mut self) -> bool {
        match self {
            Self::TlsServer(g) => g
                .0
                .conn
                .process_new_packets()
                .is_ok_and(|io| io.plaintext_bytes_to_read() > 0),
            Self::TlsClient(g) => g
                .0
                .conn
                .process_new_packets()
                .is_ok_and(|io| io.plaintext_bytes_to_read() > 0),
            Self::Plain(_) | Self::Closed => false,
        }
    }

    /// Return the negotiated TLS 1.3 key exchange [`NamedGroup`] (e.g. `NamedGroup::X25519MLKEM768`
    /// (`0x11ec`) or `NamedGroup::X25519` (`0x001d`)), or `None` for plaintext/uninitialized streams.
    pub fn negotiated_kx_group(&self) -> Option<NamedGroup> {
        match self {
            Self::TlsServer(g) => g.0.conn.negotiated_key_exchange_group().map(|k| k.name()),
            Self::TlsClient(g) => g.0.conn.negotiated_key_exchange_group().map(|k| k.name()),
            Self::Plain(_) | Self::Closed => None,
        }
    }

    /// Return a human-readable identifier for the negotiated TLS 1.3 key exchange group including
    /// its IANA wire codepoint (e.g. `"X25519MLKEM768 (0x11ec)"` or `"X25519 (0x001d)"`).
    pub fn negotiated_kx_group_name(&self) -> Option<String> {
        self.negotiated_kx_group()
            .map(|g| format!("{g:?} (0x{:04x})", u16::from(g)))
    }

    /// Returns `true` iff this stream completed a post-quantum hybrid `X25519MLKEM768` (`0x11ec`)
    /// TLS 1.3 handshake.
    pub fn is_post_quantum_kx(&self) -> bool {
        self.negotiated_kx_group() == Some(NamedGroup::X25519MLKEM768)
    }

    /// Probe whether an idle Keep-Alive connection is still alive and clean before sending
    /// a new request. Evicts sockets whose peer already sent FIN/RST (e.g. after a shard
    /// SIGKILL/restart) or unsolicited unread bytes (e.g. TLS `close_notify` alert) BEFORE
    /// writing a single request byte.
    pub fn is_idle_alive(&self) -> bool {
        let tcp = match self {
            Self::Plain(s) => s,
            Self::TlsServer(g) => &g.0.sock,
            Self::TlsClient(g) => &g.0.sock,
            Self::Closed => return false,
        };
        if tcp.set_nonblocking(true).is_err() {
            return false;
        }
        let mut buf = [0u8; 1];
        let alive = matches!(
            tcp.peek(&mut buf),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock
        );
        if tcp.set_nonblocking(false).is_err() {
            return false;
        }
        alive
    }

    /// Extract verified client-certificate X.509 v3 SubjectAltName entries (`(tag, value)`)
    /// where `tag == 0x82` is `dNSName` and `tag == 0x86` is `uniformResourceIdentifier`.
    pub fn peer_dns_sans(&self) -> Option<Vec<String>> {
        let Self::TlsServer(g) = self else {
            return None;
        };
        let certs = g.0.conn.peer_certificates()?;
        let leaf = certs.first()?;
        Some(
            extract_der_san_entries(leaf.as_ref())
                .into_iter()
                .filter_map(|(tag, val)| if tag == 0x82 { Some(val) } else { None })
                .collect(),
        )
    }

    /// Cryptographically verify that the mTLS peer's leaf certificate carries an EXACT (non-wildcard)
    /// SubjectAltName matching `expected` (`0x86` URI SAN if `expected` contains `://`, otherwise
    /// strictly `0x82` `dNSName` SAN — preventing URI SANs from spoofing DNS SANs!).
    pub fn peer_has_exact_identity(&self, expected: &str) -> bool {
        let target = expected.trim();
        if target.is_empty() || target.contains('*') {
            return false;
        }
        let Self::TlsServer(g) = self else {
            return false;
        };
        let Some(certs) = g.0.conn.peer_certificates() else {
            return false;
        };
        let Some(leaf) = certs.first() else {
            return false;
        };
        let want_tag: u8 = if target.contains("://") { 0x86 } else { 0x82 };
        extract_der_san_entries(leaf.as_ref())
            .into_iter()
            .any(|(tag, san)| tag == want_tag && !san.contains('*') && san.eq_ignore_ascii_case(target))
    }

    /// Return verified client-certificate `(san_entries, subject_common_names)` on a TLS server
    /// connection (`(tag, value)` where `0x82` is `dNSName` and `0x86` is `URI`, plus X.509
    /// Subject `CN` OID `2.5.4.3` values). Returns `None` if plaintext or no client certificate
    /// was presented.
    pub fn peer_cert_identities(&self) -> Option<PeerCertIdentities> {
        let Self::TlsServer(g) = self else {
            return None;
        };
        let certs = g.0.conn.peer_certificates()?;
        let leaf = certs.first()?;
        let sans = extract_der_san_entries(leaf.as_ref());
        let cns = extract_der_subject_cns(leaf.as_ref());
        Some((sans, cns))
    }

    /// Take the underlying plaintext `TcpStream` (for in-place STARTTLS / PGwire `SSLRequest` upgrade).
    pub fn take_plain(&mut self) -> Option<TcpStream> {
        if matches!(self, Self::Plain(_)) {
            match std::mem::replace(self, Self::Closed) {
                Self::Plain(s) => Some(s),
                _ => None,
            }
        } else {
            None
        }
    }

    /// Write `buf` completely while enforcing one overall wall-clock `deadline` (recomputing the
    /// remaining budget before every syscall so a slow-reading peer cannot restart the timeout)
    /// and polling optional `cancel` in [`STREAM_CANCEL_POLL_SLICE`] (50 ms) slices.
    pub fn write_all_with_deadline_cancel(
        &mut self,
        buf: &[u8],
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        if buf.is_empty() {
            let _ = next_io_slice(
                deadline,
                cancel,
                "stream write deadline exceeded",
                "stream write cancelled",
            )?;
            return Ok(());
        }
        match self {
            Self::Plain(sock) => {
                let mut written = 0usize;
                while written < buf.len() {
                    let slice = match next_io_slice(
                        deadline,
                        cancel,
                        "stream write deadline exceeded",
                        "stream write cancelled",
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = sock.set_write_timeout(Some(Duration::from_millis(1)));
                            return Err(e);
                        }
                    };
                    if let Some(dur) = slice {
                        let _ = sock.set_write_timeout(Some(dur));
                    }
                    match sock.write(&buf[written..]) {
                        Ok(0) => {
                            return Err(DbError::Io(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "failed to write whole buffer",
                            )));
                        }
                        Ok(n) => written += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) && (cancel.is_some() || deadline.is_some()) =>
                        {
                            continue;
                        }
                        Err(e) => return Err(DbError::Io(e)),
                    }
                }
                Ok(())
            }
            Self::TlsClient(g) => {
                let mut written = 0usize;
                while written < buf.len() {
                    while g.0.conn.wants_write() {
                        let slice = match next_io_slice(
                            deadline,
                            cancel,
                            "stream write deadline exceeded",
                            "stream write cancelled",
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                let _ = g.0.sock.set_write_timeout(Some(Duration::from_millis(1)));
                                return Err(e);
                            }
                        };
                        if let Some(dur) = slice {
                            let _ = g.0.sock.set_write_timeout(Some(dur));
                        }
                        match g.0.conn.write_tls(&mut g.0.sock) {
                            Ok(0) => {
                                return Err(DbError::Io(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "failed to write TLS ciphertext",
                                )));
                            }
                            Ok(_) => {}
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                ) && (cancel.is_some() || deadline.is_some()) =>
                            {
                                continue;
                            }
                            Err(e) => return Err(DbError::Io(e)),
                        }
                    }
                    let _ = next_io_slice(
                        deadline,
                        cancel,
                        "stream write deadline exceeded",
                        "stream write cancelled",
                    )?;
                    let end = (written + 16_384).min(buf.len());
                    let n = g.0.conn.writer().write(&buf[written..end])?;
                    if n == 0 {
                        return Err(DbError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to buffer TLS plaintext",
                        )));
                    }
                    written += n;
                }
                self.flush_with_deadline_cancel(deadline, cancel)
            }
            Self::TlsServer(g) => {
                let mut written = 0usize;
                while written < buf.len() {
                    while g.0.conn.wants_write() {
                        let slice = match next_io_slice(
                            deadline,
                            cancel,
                            "stream write deadline exceeded",
                            "stream write cancelled",
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                let _ = g.0.sock.set_write_timeout(Some(Duration::from_millis(1)));
                                return Err(e);
                            }
                        };
                        if let Some(dur) = slice {
                            let _ = g.0.sock.set_write_timeout(Some(dur));
                        }
                        match g.0.conn.write_tls(&mut g.0.sock) {
                            Ok(0) => {
                                return Err(DbError::Io(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "failed to write TLS ciphertext",
                                )));
                            }
                            Ok(_) => {}
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                ) && (cancel.is_some() || deadline.is_some()) =>
                            {
                                continue;
                            }
                            Err(e) => return Err(DbError::Io(e)),
                        }
                    }
                    let _ = next_io_slice(
                        deadline,
                        cancel,
                        "stream write deadline exceeded",
                        "stream write cancelled",
                    )?;
                    let end = (written + 16_384).min(buf.len());
                    let n = g.0.conn.writer().write(&buf[written..end])?;
                    if n == 0 {
                        return Err(DbError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to buffer TLS plaintext",
                        )));
                    }
                    written += n;
                }
                self.flush_with_deadline_cancel(deadline, cancel)
            }
            Self::Closed => Err(DbError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream closed",
            ))),
        }
    }

    /// Flush buffered TLS/socket writes while enforcing `deadline` and optional `cancel`.
    pub fn flush_with_deadline_cancel(
        &mut self,
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        match self {
            Self::Plain(sock) => {
                let _ = next_io_slice(
                    deadline,
                    cancel,
                    "stream flush deadline exceeded",
                    "stream flush cancelled",
                )?;
                sock.flush()?;
                Ok(())
            }
            Self::TlsClient(g) => {
                while g.0.conn.wants_write() {
                    let slice = match next_io_slice(
                        deadline,
                        cancel,
                        "stream flush deadline exceeded",
                        "stream flush cancelled",
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = g.0.sock.set_write_timeout(Some(Duration::from_millis(1)));
                            return Err(e);
                        }
                    };
                    if let Some(dur) = slice {
                        let _ = g.0.sock.set_write_timeout(Some(dur));
                    }
                    match g.0.conn.write_tls(&mut g.0.sock) {
                        Ok(0) => {
                            return Err(DbError::Io(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "failed to flush TLS ciphertext",
                            )));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) && (cancel.is_some() || deadline.is_some()) =>
                        {
                            continue;
                        }
                        Err(e) => return Err(DbError::Io(e)),
                    }
                }
                g.0.sock.flush()?;
                Ok(())
            }
            Self::TlsServer(g) => {
                while g.0.conn.wants_write() {
                    let slice = match next_io_slice(
                        deadline,
                        cancel,
                        "stream flush deadline exceeded",
                        "stream flush cancelled",
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = g.0.sock.set_write_timeout(Some(Duration::from_millis(1)));
                            return Err(e);
                        }
                    };
                    if let Some(dur) = slice {
                        let _ = g.0.sock.set_write_timeout(Some(dur));
                    }
                    match g.0.conn.write_tls(&mut g.0.sock) {
                        Ok(0) => {
                            return Err(DbError::Io(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "failed to flush TLS ciphertext",
                            )));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) && (cancel.is_some() || deadline.is_some()) =>
                        {
                            continue;
                        }
                        Err(e) => return Err(DbError::Io(e)),
                    }
                }
                g.0.sock.flush()?;
                Ok(())
            }
            Self::Closed => Ok(()),
        }
    }

    /// Read up to `buf.len()` bytes while enforcing `deadline` and polling optional `cancel`
    /// in [`STREAM_CANCEL_POLL_SLICE`] (50 ms) slices.
    ///
    /// For TLS streams, drives `conn.read_tls` / `conn.write_tls` one syscall per deadline and
    /// cancel check (instead of delegating to `rustls::StreamOwned::read`'s internal `complete_io`
    /// loop) so a peer dripping partial TLS records faster than the slice cannot stall replay or
    /// shutdown.
    pub fn read_chunk_with_deadline_cancel(
        &mut self,
        buf: &mut [u8],
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<usize> {
        match self {
            Self::Plain(sock) => {
                if buf.is_empty() {
                    let _ = next_io_slice(
                        deadline,
                        cancel,
                        "stream read deadline exceeded",
                        "stream read cancelled",
                    )?;
                    return Ok(0);
                }
                loop {
                    let slice = match next_io_slice(
                        deadline,
                        cancel,
                        "stream read deadline exceeded",
                        "stream read cancelled",
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = sock.set_write_timeout(Some(Duration::from_millis(1)));
                            return Err(e);
                        }
                    };
                    if let Some(dur) = slice {
                        let _ = sock.set_read_timeout(Some(dur));
                    }
                    match sock.read(buf) {
                        Ok(n) => return Ok(n),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            if cancel.is_some() || deadline.is_some() {
                                continue;
                            }
                            return Err(DbError::Timeout("stream read timed out".into()));
                        }
                        Err(e) => return Err(DbError::Io(e)),
                    }
                }
            }
            Self::TlsClient(g) => tls_read_chunk_with_deadline_cancel(
                &mut g.0.conn,
                &mut g.0.sock,
                buf,
                deadline,
                cancel,
            ),
            Self::TlsServer(g) => tls_read_chunk_with_deadline_cancel(
                &mut g.0.conn,
                &mut g.0.sock,
                buf,
                deadline,
                cancel,
            ),
            Self::Closed => {
                let _ = next_io_slice(
                    deadline,
                    cancel,
                    "stream read deadline exceeded",
                    "stream read cancelled",
                )?;
                Ok(0)
            }
        }
    }

    /// One read step that gives up at `deadline`, for a caller that limits the wait between two
    /// bytes. `Ok(None)` means that bytes of a TLS record arrived on the socket and that there is no
    /// decrypted data to return yet. They can belong to a TLS message without any data, such as a
    /// session ticket, so they are not an answer of the peer.
    pub(crate) fn read_step_with_deadline(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
    ) -> Result<Option<usize>> {
        match self {
            Self::TlsClient(g) => {
                tls_read_step(&mut g.0.conn, &mut g.0.sock, buf, Some(deadline), None)
            }
            Self::TlsServer(g) => {
                tls_read_step(&mut g.0.conn, &mut g.0.sock, buf, Some(deadline), None)
            }
            Self::Plain(_) | Self::Closed => self
                .read_chunk_with_deadline_cancel(buf, Some(deadline), None)
                .map(Some),
        }
    }

    /// Fill `buf` completely while enforcing `deadline` and polling optional `cancel`
    /// in [`STREAM_CANCEL_POLL_SLICE`] (50 ms) slices.
    pub fn read_exact_with_deadline_cancel(
        &mut self,
        mut buf: &mut [u8],
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        while !buf.is_empty() {
            match self.read_chunk_with_deadline_cancel(buf, deadline, cancel)? {
                0 => {
                    return Err(DbError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    )));
                }
                n => buf = &mut buf[n..],
            }
        }
        Ok(())
    }
}

impl Read for MaybeTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::TlsServer(g) => g.0.read(buf),
            Self::TlsClient(g) => g.0.read(buf),
            Self::Closed => Ok(0),
        }
    }
}

impl Write for MaybeTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::TlsServer(g) => g.0.write(buf),
            Self::TlsClient(g) => g.0.write(buf),
            Self::Closed => Err(io::Error::new(io::ErrorKind::BrokenPipe, "stream closed")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::TlsServer(g) => g.0.flush(),
            Self::TlsClient(g) => g.0.flush(),
            Self::Closed => Ok(()),
        }
    }
}

/// Parse ASN.1 DER tag + length header safely, returning `(tag, value_slice, next_offset)`.
fn read_der_tlv(data: &[u8], offset: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *data.get(offset)?;
    let l0 = *data.get(offset + 1)? as usize;
    let (len, hdr_len) = if l0 < 0x80 {
        (l0, 2usize)
    } else {
        let nbytes = l0 & 0x7f;
        if nbytes == 0 || nbytes > 4 || offset + 2 + nbytes > data.len() {
            return None;
        }
        let mut v = 0usize;
        for i in 0..nbytes {
            v = (v << 8) | (*data.get(offset + 2 + i)? as usize);
        }
        (v, 2 + nbytes)
    };
    let start = offset.checked_add(hdr_len)?;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[start..end], end))
}

/// Extract X.509 Subject CommonName (`OID 2.5.4.3`) string values from a verified DER leaf cert.
/// Walks `Certificate -> TBSCertificate -> Subject (Name) -> RDNSequence -> AttributeTypeAndValue`.
fn extract_der_subject_cns(cert_der: &[u8]) -> Vec<String> {
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
    let mut out = Vec::new();
    let Some((0x30, cert_seq, _)) = read_der_tlv(cert_der, 0) else {
        return out;
    };
    let Some((0x30, tbs, _)) = read_der_tlv(cert_seq, 0) else {
        return out;
    };
    // TBSCertificate fields: [0] version (optional), serialNumber, signature, issuer, validity, subject
    let mut pos = 0usize;
    let Some((first_tag, _, next)) = read_der_tlv(tbs, pos) else {
        return out;
    };
    if first_tag == 0xA0 {
        pos = next; // skip explicit [0] version
    }
    // Skip serialNumber, signature, issuer, validity (4 fields) to reach subject (SEQUENCE)
    for _ in 0..4 {
        let Some((_, _, n)) = read_der_tlv(tbs, pos) else {
            return out;
        };
        pos = n;
    }
    let Some((0x30, subject, _)) = read_der_tlv(tbs, pos) else {
        return out;
    };
    let mut spos = 0usize;
    while spos < subject.len() {
        let Some((0x31, rdn_set, snext)) = read_der_tlv(subject, spos) else {
            break;
        };
        spos = snext;
        let mut rpos = 0usize;
        while rpos < rdn_set.len() {
            let Some((0x30, atv, rnext)) = read_der_tlv(rdn_set, rpos) else {
                break;
            };
            rpos = rnext;
            if let Some((0x06, oid, vpos)) = read_der_tlv(atv, 0)
                && oid == OID_CN
                && let Some((vtag, vval, _)) = read_der_tlv(atv, vpos)
                && matches!(vtag, 0x0C | 0x13 | 0x14 | 0x16)
                && let Ok(s) = std::str::from_utf8(vval)
            {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
    out
}

/// Extract X.509 v3 SubjectAltName `(tag, value)` pairs (`0x82` `dNSName`, `0x86` `URI`) from a
/// `rustls`-verified DER leaf certificate. Walks the exact ASN.1 X.509 certificate structure:
/// Certificate -> TBSCertificate -> [3] Extensions -> SEQUENCE OF Extension -> OID 2.5.29.17.
fn extract_der_san_entries(cert_der: &[u8]) -> Vec<(u8, String)> {
    const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
    let mut out = Vec::new();
    let Some((0x30, cert_seq, _)) = read_der_tlv(cert_der, 0) else {
        return out;
    };
    let Some((0x30, tbs, _)) = read_der_tlv(cert_seq, 0) else {
        return out;
    };
    // Walk TBSCertificate children looking for context-specific [3] explicit extensions (tag 0xA3)
    let mut pos = 0usize;
    while pos < tbs.len() {
        let Some((tag, val, next)) = read_der_tlv(tbs, pos) else {
            break;
        };
        pos = next;
        if tag != 0xA3 {
            continue;
        }
        let Some((0x30, exts_seq, _)) = read_der_tlv(val, 0) else {
            continue;
        };
        let mut epos = 0usize;
        while epos < exts_seq.len() {
            let Some((0x30, ext, enext)) = read_der_tlv(exts_seq, epos) else {
                break;
            };
            epos = enext;
            let Some((0x06, oid, mut xpos)) = read_der_tlv(ext, 0) else {
                continue;
            };
            if oid != OID_SAN {
                continue;
            }
            // Optional BOOLEAN critical flag (tag 0x01)
            if let Some((0x01, _, after_crit)) = read_der_tlv(ext, xpos) {
                xpos = after_crit;
            }
            // extnValue OCTET STRING (tag 0x04) containing GeneralNames SEQUENCE (tag 0x30)
            let Some((0x04, octets, _)) = read_der_tlv(ext, xpos) else {
                continue;
            };
            let Some((0x30, gn_seq, _)) = read_der_tlv(octets, 0) else {
                continue;
            };
            let mut gpos = 0usize;
            while gpos < gn_seq.len() {
                let Some((gtag, gval, gnext)) = read_der_tlv(gn_seq, gpos) else {
                    break;
                };
                gpos = gnext;
                if (gtag == 0x82 || gtag == 0x86)
                    && let Ok(s) = std::str::from_utf8(gval)
                {
                    out.push((gtag, s.to_string()));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519_mlkem768_kx_group_protocol_invariants_and_fail_closed() {
        assert_eq!(X25519MLKEM768.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(u16::from(X25519MLKEM768.name()), 0x11ec);
        assert!(!X25519MLKEM768.fips());
        assert!(X25519MLKEM768.ffdhe_group().is_none());
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));

        // 1. Valid client <-> server hybrid key exchange produces identical 64-byte shared secret
        let client_kx = X25519MLKEM768.start().expect("client start");
        assert_eq!(client_kx.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(client_kx.pub_key().len(), X25519MLKEM768_CLIENT_SHARE_LEN);

        let server_done = X25519MLKEM768
            .start_and_complete(client_kx.pub_key())
            .expect("server encapsulate + x25519");
        assert_eq!(server_done.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server_done.pub_key.len(), X25519MLKEM768_SERVER_SHARE_LEN);
        assert_eq!(
            server_done.secret.secret_bytes().len(),
            X25519MLKEM768_SHARED_SECRET_LEN
        );

        let client_ss = client_kx
            .complete(&server_done.pub_key)
            .expect("client decapsulate + x25519");
        assert_eq!(client_ss.secret_bytes(), server_done.secret.secret_bytes());

        // 2. Reject invalid client/server share lengths
        assert!(X25519MLKEM768.start_and_complete(&[0u8; 1215]).is_err());
        assert!(X25519MLKEM768.start_and_complete(&[0u8; 1217]).is_err());
        let kx_short = X25519MLKEM768.start().unwrap();
        assert!(kx_short.complete(&[0u8; 1119]).is_err());

        // 3. Reject invalid ML-KEM-768 encapsulation key modulus (coeff >= 3329 = 0x0D01)
        let kx_valid = X25519MLKEM768.start().unwrap();
        let mut bad_mod_share = kx_valid.pub_key().to_vec();
        bad_mod_share[0] = 0x01; // 0x0D01 = 3329 (invalid >= q)
        bad_mod_share[1] = (bad_mod_share[1] & 0xF0) | 0x0D;
        assert!(
            X25519MLKEM768.start_and_complete(&bad_mod_share).is_err(),
            "server must reject ML-KEM-768 ek with coeff >= 3329"
        );

        // 4. Reject low-order all-zero X25519 peer public key on BOTH server and client sides!
        let mut low_order_client_share = kx_valid.pub_key().to_vec();
        low_order_client_share[MLKEM768_EK_LEN..].fill(0u8);
        assert!(
            X25519MLKEM768
                .start_and_complete(&low_order_client_share)
                .is_err(),
            "server must reject low-order all-zero X25519 share"
        );

        let mut low_order_server_share = server_done.pub_key.clone();
        low_order_server_share[MLKEM768_CT_LEN..].fill(0u8);
        assert!(
            kx_valid.complete(&low_order_server_share).is_err(),
            "client must reject low-order all-zero X25519 share"
        );

        // 5. Classical 1-RTT hybrid_component fallback completes cleanly with X25519
        let client_hybrid = X25519MLKEM768.start().unwrap();
        let (comp_group, comp_pk) = client_hybrid
            .hybrid_component()
            .expect("hybrid_component must expose X25519");
        assert_eq!(comp_group, NamedGroup::X25519);
        assert_eq!(comp_pk.len(), X25519_KEY_LEN);
        let peer_sk = X25519SecretKey::generate().unwrap();
        let peer_pk = peer_sk.public_key();
        let expected_ss = peer_sk
            .diffie_hellman(&X25519PublicKey::from_bytes(comp_pk).unwrap())
            .unwrap();
        let client_classical_ss = client_hybrid
            .complete_hybrid_component(peer_pk.as_bytes())
            .unwrap();
        assert_eq!(client_classical_ss.secret_bytes(), expected_ss.as_bytes());
    }

    fn unit_temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb-tls-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_ca() -> (rcgen::Certificate, rcgen::KeyPair) {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "TLS unit test CA");
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert, key)
    }

    /// An explicit CA file is used as given on every platform: a PEM CA file builds both client
    /// configs, and a missing file or a file with no certificate is an error, never a fallback
    /// to the system roots.
    #[test]
    fn test_explicit_ca_file_is_used_as_given() {
        let dir = unit_temp_dir("explicit-ca");
        let (ca_cert, _ca_key) = test_ca();
        let ca_path = dir.join("ca.pem");
        let no_cert_path = dir.join("no-cert.pem");
        let missing_path = dir.join("missing.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&no_cert_path, b"not a certificate\n").unwrap();

        let tls13 = TlsClientConfig::from_pem_files(Some(ca_path.as_path()), None, None)
            .expect("TLS 1.3 client config from an explicit CA file");
        assert!(!tls13.is_mtls());
        let tls12 = TlsClientConfig::from_pem_files_tls12_plus(Some(ca_path.as_path()))
            .expect("TLS 1.2+ client config from an explicit CA file");
        assert!(!tls12.is_mtls());

        for path in [&missing_path, &no_cert_path] {
            let err13 = TlsClientConfig::from_pem_files(Some(path.as_path()), None, None)
                .expect_err("a bad explicit CA file must be rejected");
            let err12 = TlsClientConfig::from_pem_files_tls12_plus(Some(path.as_path()))
                .expect_err("a bad explicit CA file must be rejected");
            for err in [err13, err12] {
                assert!(
                    !err.to_string().contains("no system root CA bundle"),
                    "an explicit CA file must not fall back to the system roots: {err}"
                );
            }
        }
        assert!(matches!(
            TlsClientConfig::from_pem_files(Some(missing_path.as_path()), None, None),
            Err(DbError::Io(_))
        ));
        let no_cert_msg = TlsClientConfig::from_pem_files(Some(no_cert_path.as_path()), None, None)
            .expect_err("a CA file with no certificate must be rejected")
            .to_string();
        assert!(no_cert_msg.contains("contains no certificates"), "{no_cert_msg}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tls_read_enforces_wall_clock_deadline_and_cancel_on_dripping_record() {
        use std::net::TcpListener;
        use std::thread;

        let (ca_cert, ca_key) = test_ca();
        let leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let srv_cfg = TlsServerConfig::from_pem_bytes(
            leaf.pem().as_bytes(),
            leaf_key.serialize_pem().as_bytes(),
            None,
        )
        .unwrap();
        let cli_cfg = TlsClientConfig::from_pem_bytes(ca_cert.pem().as_bytes(), None).unwrap();

        fn spawn_tls_server(
            srv_cfg: TlsServerConfig,
            drip_delay: Option<Duration>,
            payload: Vec<u8>,
            stop: Arc<AtomicBool>,
            handshake_done: Arc<AtomicBool>,
        ) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                let mut workers = Vec::new();
                while !stop.load(Ordering::Acquire) {
                    if let Ok((mut sock, _)) = listener.accept() {
                        let cfg = srv_cfg.clone();
                        let pay = payload.clone();
                        let stop_w = Arc::clone(&stop);
                        let done_w = Arc::clone(&handshake_done);
                        workers.push(thread::spawn(move || {
                            let _ = sock.set_nonblocking(false);
                            let _ = sock.set_nodelay(true);
                            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                            let mut conn = ServerConnection::new(cfg.inner.clone()).unwrap();
                            while conn.is_handshaking() || conn.wants_write() {
                                while conn.wants_write() {
                                    if conn.write_tls(&mut sock).is_err() {
                                        return;
                                    }
                                }
                                if conn.is_handshaking() {
                                    match conn.read_tls(&mut sock) {
                                        Ok(0) | Err(_) => return,
                                        Ok(_) => {
                                            if conn.process_new_packets().is_err() {
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                            let _ = sock.flush();
                            // Encrypt one 512-byte application-data TLS record in memory so we can
                            // drip ciphertext 1 byte at a time faster than the 50 ms poll slice.
                            if conn.writer().write_all(&pay).is_err() {
                                return;
                            }
                            let mut ciphertext = Vec::new();
                            while conn.wants_write() {
                                if conn.write_tls(&mut ciphertext).is_err() {
                                    return;
                                }
                            }
                            done_w.store(true, Ordering::Release);
                            if let Some(delay) = drip_delay {
                                for b in &ciphertext {
                                    if stop_w.load(Ordering::Acquire) {
                                        break;
                                    }
                                    if sock.write_all(&[*b]).is_err() {
                                        break;
                                    }
                                    thread::sleep(delay);
                                }
                            } else {
                                let _ = sock.write_all(&ciphertext);
                                let _ = sock.flush();
                            }
                        }));
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            });
            (addr, handle)
        }

        // 1. Dripping TLS ciphertext (1 byte every 15 ms < 50 ms poll slice) must still fail on
        //    the 140 ms wall-clock deadline instead of looping inside rustls for ~8 s.
        {
            let stop = Arc::new(AtomicBool::new(false));
            let hs_done = Arc::new(AtomicBool::new(false));
            let (addr, srv) = spawn_tls_server(
                srv_cfg.clone(),
                Some(Duration::from_millis(15)),
                vec![b'A'; 512],
                Arc::clone(&stop),
                Arc::clone(&hs_done),
            );
            let tcp = TcpStream::connect(addr).unwrap();
            let mut stream = cli_cfg
                .connect_with_deadline_cancel(
                    "localhost",
                    tcp,
                    Instant::now() + Duration::from_secs(5),
                    None,
                )
                .unwrap();
            let wait_hs = Instant::now();
            while !hs_done.load(Ordering::Acquire) && wait_hs.elapsed() < Duration::from_secs(5) {
                thread::sleep(Duration::from_millis(5));
            }
            let mut buf = [0u8; 512];
            let t0 = Instant::now();
            let res = stream.read_chunk_with_deadline_cancel(
                &mut buf,
                Some(Instant::now() + Duration::from_millis(140)),
                None,
            );
            let elapsed = t0.elapsed();
            stop.store(true, Ordering::Release);
            drop(stream);
            let _ = srv.join();
            assert!(
                matches!(res, Err(DbError::Timeout(_))),
                "expected Timeout on dripping TLS record, got {res:?}"
            );
            assert!(
                elapsed < Duration::from_millis(600),
                "dripping TLS record stalled past wall-clock deadline: {elapsed:?}"
            );
        }

        // 2. Shutdown cancel interrupts a dripping TLS record promptly under a 30 s deadline.
        {
            let stop = Arc::new(AtomicBool::new(false));
            let hs_done = Arc::new(AtomicBool::new(false));
            let (addr, srv) = spawn_tls_server(
                srv_cfg.clone(),
                Some(Duration::from_millis(15)),
                vec![b'B'; 512],
                Arc::clone(&stop),
                Arc::clone(&hs_done),
            );
            let tcp = TcpStream::connect(addr).unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_bg = Arc::clone(&cancel);
            let mut stream = cli_cfg
                .connect_with_deadline_cancel(
                    "localhost",
                    tcp,
                    Instant::now() + Duration::from_secs(5),
                    Some(&cancel),
                )
                .unwrap();
            let wait_hs = Instant::now();
            while !hs_done.load(Ordering::Acquire) && wait_hs.elapsed() < Duration::from_secs(5) {
                thread::sleep(Duration::from_millis(5));
            }
            let reader = thread::spawn(move || {
                let mut buf = [0u8; 512];
                stream.read_chunk_with_deadline_cancel(
                    &mut buf,
                    Some(Instant::now() + Duration::from_secs(30)),
                    Some(&cancel_bg),
                )
            });
            thread::sleep(Duration::from_millis(45));
            let t_cancel = Instant::now();
            cancel.store(true, Ordering::Release);
            let res = reader.join().unwrap();
            let after_cancel = t_cancel.elapsed();
            stop.store(true, Ordering::Release);
            let _ = srv.join();
            assert!(
                matches!(res, Err(DbError::QueryCancelled(_))),
                "expected QueryCancelled on dripping TLS record, got {res:?}"
            );
            assert!(
                after_cancel < Duration::from_millis(500),
                "cancelled dripping TLS read took {after_cancel:?} after cancel"
            );
        }

        // 3. Complete TLS record still reads cleanly with deadline + cancel enabled.
        {
            let stop = Arc::new(AtomicBool::new(false));
            let hs_done = Arc::new(AtomicBool::new(false));
            let expected = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
            let (addr, srv) = spawn_tls_server(
                srv_cfg,
                None,
                expected.clone(),
                Arc::clone(&stop),
                Arc::clone(&hs_done),
            );
            let tcp = TcpStream::connect(addr).unwrap();
            let cancel = AtomicBool::new(false);
            let mut stream = cli_cfg
                .connect_with_deadline_cancel(
                    "localhost",
                    tcp,
                    Instant::now() + Duration::from_secs(5),
                    Some(&cancel),
                )
                .unwrap();
            let mut got = vec![0u8; expected.len()];
            stream
                .read_exact_with_deadline_cancel(
                    &mut got,
                    Some(Instant::now() + Duration::from_secs(5)),
                    Some(&cancel),
                )
                .unwrap();
            stop.store(true, Ordering::Release);
            drop(stream);
            let _ = srv.join();
            assert_eq!(got, expected);
        }
    }

    /// With no CA file, Windows trusts the roots in its certificate store: the store yields at
    /// least one usable root, both client configs build, and the mTLS pair is still honoured
    /// and still required as a pair.
    #[cfg(windows)]
    #[test]
    fn test_windows_store_roots_build_client_configs_without_ca_file() {
        let store = windows_roots::system_root_ders()
            .expect("read the Windows ROOT and Disallowed certificate stores");
        assert!(
            !store.ders.is_empty(),
            "the Windows ROOT certificate store returned no certificate trusted for TLS server authentication"
        );
        let roots = windows_roots::load_root_cert_store("no system root CA bundle found")
            .expect("at least one usable root in the Windows ROOT certificate store");
        assert!(!roots.is_empty());

        let tls13 = TlsClientConfig::from_pem_files(None, None, None)
            .expect("TLS 1.3 client config from the Windows certificate store");
        assert!(!tls13.is_mtls());
        let tls12 = TlsClientConfig::from_pem_files_tls12_plus(None)
            .expect("TLS 1.2+ client config from the Windows certificate store");
        assert!(!tls12.is_mtls());

        let dir = unit_temp_dir("windows-store-mtls");
        let (ca_cert, ca_key) = test_ca();
        let leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        let cert_path = dir.join("client.pem");
        let key_path = dir.join("client.key");
        std::fs::write(&cert_path, leaf.pem()).unwrap();
        std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();

        let mtls = TlsClientConfig::from_pem_files(
            None,
            Some(cert_path.as_path()),
            Some(key_path.as_path()),
        )
        .expect("mTLS client config with roots from the Windows certificate store");
        assert!(mtls.is_mtls());
        let err = TlsClientConfig::from_pem_files(None, Some(cert_path.as_path()), None)
            .expect_err("a client cert without its key must be rejected");
        assert!(
            err.to_string()
                .contains("both client cert and client key paths"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A certificate the trust-anchor parser rejects is skipped and counted, and the others
    /// still load.
    #[cfg(windows)]
    #[test]
    fn test_windows_store_skips_unparsable_certificates() {
        let (ca_cert, _ca_key) = test_ca();
        let mut roots = RootCertStore::empty();
        let skipped = windows_roots::add_der_roots(
            &mut roots,
            vec![b"not a certificate".to_vec(), ca_cert.der().to_vec()],
        );
        assert_eq!(skipped, 1);
        assert_eq!(roots.len(), 1);
    }

    /// The store filter keeps a root only when Windows allows it for TLS server authentication
    /// now. A root with no purpose restriction, or with server authentication among its
    /// purposes, is kept. A code-signing-only root is left out, whether the restriction is in
    /// the certificate or recorded on it in the store, and so are expired and not yet valid
    /// roots.
    #[cfg(windows)]
    #[test]
    fn test_windows_store_filter_keeps_only_current_server_auth_roots() {
        use rcgen::ExtendedKeyUsagePurpose::{CodeSigning, ServerAuth};
        const CODE_SIGNING_OID: &std::ffi::CStr = c"1.3.6.1.5.5.7.3.3";
        let root = |purposes: Vec<rcgen::ExtendedKeyUsagePurpose>, years: Option<(i32, i32)>| {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "TLS unit test CA");
            params.extended_key_usages = purposes;
            if let Some((from, to)) = years {
                params.not_before = rcgen::date_time_ymd(from, 1, 1);
                params.not_after = rcgen::date_time_ymd(to, 1, 1);
            }
            let key = rcgen::KeyPair::generate().unwrap();
            params.self_signed(&key).unwrap().der().to_vec()
        };

        assert!(
            windows_roots::der_usable_for_server_auth(&root(vec![], None), &[]),
            "a root with no purpose restriction must be kept"
        );
        assert!(
            windows_roots::der_usable_for_server_auth(
                &root(vec![CodeSigning, ServerAuth], None),
                &[]
            ),
            "a root allowed for server authentication must be kept"
        );
        assert!(
            !windows_roots::der_usable_for_server_auth(&root(vec![CodeSigning], None), &[]),
            "a root whose certificate allows only code signing must be left out"
        );
        assert!(
            !windows_roots::der_usable_for_server_auth(&root(vec![], None), &[CODE_SIGNING_OID]),
            "a root restricted to code signing in the store must be left out"
        );
        assert!(
            !windows_roots::der_usable_for_server_auth(&root(vec![], Some((2000, 2001))), &[]),
            "an expired root must be left out"
        );
        assert!(
            !windows_roots::der_usable_for_server_auth(&root(vec![], Some((4000, 4096))), &[]),
            "a root that is not yet valid must be left out"
        );
    }
}
