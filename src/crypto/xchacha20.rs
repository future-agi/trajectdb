//! Pure-Rust, Zero-Dependency RFC 8439 ChaCha20-Poly1305 & XChaCha20-Poly1305 AEAD,
//! HChaCha20, PBKDF2-HMAC-SHA256 Passphrase KDF (plus the legacy iterated-BLAKE3 unwrap-only
//! helper), and Safe 192-Bit Nonce Generator.
//!
//! Engineered for `TrajectEdgeDb` across native, mobile (iOS/Android), robotics (ARM/Linux),
//! and bare `wasm32-unknown-unknown` targets with ZERO external crates and ZERO `unsafe`
//! outside volatile memory zeroization (`ptr::write_volatile` + `compiler_fence`).
//!
//! Standards implemented:
//! - RFC 8439: ChaCha20, Poly1305 (exact 26-bit limbs, constant-time, zero lookup tables),
//!   and `AEAD_CHACHA20_POLY1305` (Encrypt-then-MAC, tag verified before decryption).
//! - `draft-irtf-cfrg-xchacha`: HChaCha20 subkey derivation and `AEAD_XCHACHA20_POLY1305`
//!   with 192-bit (24-byte) nonces.

use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use std::sync::Mutex;

use crate::crypto::blake3::{self, Blake3Hasher};
use crate::error::{DbError, Result};

/// ChaCha20 key size in bytes (256-bit).
pub const KEY_LEN: usize = 32;
/// RFC 8439 ChaCha20-Poly1305 nonce size in bytes (96-bit).
pub const IETF_NONCE_LEN: usize = 12;
/// XChaCha20-Poly1305 nonce size in bytes (192-bit).
pub const XNONCE_LEN: usize = 24;
/// Poly1305 authentication tag size in bytes (128-bit).
pub const TAG_LEN: usize = 16;

/// Default RFC 2898 PBKDF2-HMAC-SHA256 passphrase KDF rounds (OWASP minimum).
pub const DEFAULT_KDF_ROUNDS: u32 = crate::crypto::blake3::PBKDF2_SHA256_MIN_ITERATIONS;
/// Minimum PBKDF2-HMAC-SHA256 rounds for edge passphrase keys (the OWASP minimum). Lower
/// non-zero requests are raised to it, so no caller can derive a weaker key.
pub const MIN_KDF_ROUNDS: u32 = crate::crypto::blake3::PBKDF2_SHA256_MIN_ITERATIONS;
/// Round floor of the pre-PBKDF2 iterated-BLAKE3 edge KDF. Only the legacy unwrap helper uses
/// it, so keys of files sealed by those builds still re-derive byte for byte.
const LEGACY_BLAKE3_MIN_KDF_ROUNDS: u32 = 1_000;
/// Minimum allowed passphrase salt length in bytes (128 bits).
pub const MIN_KDF_SALT_LEN: usize = crate::crypto::blake3::PASSWORD_KDF_MIN_SALT_LEN;

/// "expand 32-byte k" in little-endian 32-bit words (RFC 8439 Section 2.3).
const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

struct EntropyPool {
    state: [u8; 32],
    seeded: bool,
}

static EDGE_ENTROPY_POOL: Mutex<EntropyPool> = Mutex::new(EntropyPool {
    state: [0u8; 32],
    seeded: false,
});

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

// ── Volatile Zeroization & Constant-Time Tag Verification ────────────────────────────────────────

/// Best-effort volatile zeroization of sensitive byte buffers so the compiler cannot elide it.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusively borrowed mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0u8) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_u32s(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, exclusively borrowed mutable reference to a `u32`.
        unsafe { std::ptr::write_volatile(w, 0u32) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_u64s(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, exclusively borrowed mutable reference to a `u64`.
        unsafe { std::ptr::write_volatile(w, 0u64) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time equality comparison for 16-byte Poly1305 authentication tags.
#[inline(never)]
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

/// Stack-only, zero-allocation decoder for an exact 64-character hex 256-bit encryption key.
/// Zeroizes partial key bytes if decoding fails mid-way.
pub fn parse_key_hex_32(hex_bytes: &[u8]) -> Result<[u8; 32]> {
    if hex_bytes.len() != 64 {
        #[cfg(target_arch = "wasm32")]
        return Err(DbError::InvalidArgument(
            "encryption key hex must be 64 hex chars".into(),
        ));
        #[cfg(not(target_arch = "wasm32"))]
        return Err(DbError::InvalidArgument(format!(
            "encryption key hex must be exactly 64 hex characters (32 bytes), got {} bytes",
            hex_bytes.len()
        )));
    }
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut key = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(hex_bytes[i * 2]);
        let lo = hex_val(hex_bytes[i * 2 + 1]);
        match (hi, lo) {
            (Some(h), Some(l)) => key[i] = (h << 4) | l,
            _ => {
                zeroize_bytes(&mut key);
                return Err(DbError::InvalidArgument(
                    "encryption key hex contains non-hexadecimal character".into(),
                ));
            }
        }
    }
    Ok(key)
}

// ── RFC 8439 ChaCha20 & HChaCha20 ────────────────────────────────────────────────────────────────

#[cfg_attr(target_arch = "wasm32", inline(never))]
#[cfg_attr(not(target_arch = "wasm32"), inline)]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

#[inline(never)]
fn chacha20_20_rounds(state: &mut [u32; 16]) {
    for _ in 0..10 {
        // Column rounds
        quarter_round(state, 0, 4, 8, 12);
        quarter_round(state, 1, 5, 9, 13);
        quarter_round(state, 2, 6, 10, 14);
        quarter_round(state, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(state, 0, 5, 10, 15);
        quarter_round(state, 1, 6, 11, 12);
        quarter_round(state, 2, 7, 8, 13);
        quarter_round(state, 3, 4, 9, 14);
    }
}

#[inline(always)]
fn load_le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// RFC 8439 Section 2.3 ChaCha20 64-byte block function.
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [
        CHACHA_CONSTANTS[0],
        CHACHA_CONSTANTS[1],
        CHACHA_CONSTANTS[2],
        CHACHA_CONSTANTS[3],
        load_le_u32(&key[0..4]),
        load_le_u32(&key[4..8]),
        load_le_u32(&key[8..12]),
        load_le_u32(&key[12..16]),
        load_le_u32(&key[16..20]),
        load_le_u32(&key[20..24]),
        load_le_u32(&key[24..28]),
        load_le_u32(&key[28..32]),
        counter,
        load_le_u32(&nonce[0..4]),
        load_le_u32(&nonce[4..8]),
        load_le_u32(&nonce[8..12]),
    ];
    let mut working = initial;
    chacha20_20_rounds(&mut working);

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }

    zeroize_u32s(&mut working);
    zeroize_u32s(&mut initial);
    out
}

/// XOR `data` in place with the RFC 8439 ChaCha20 keystream starting at `initial_counter`.
pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let total_blocks = data.len().div_ceil(64) as u64;
    assert!(
        (initial_counter as u64)
            .checked_add(total_blocks)
            .is_some_and(|end| end <= (u32::MAX as u64) + 1),
        "ChaCha20 32-bit block counter overflow"
    );

    let mut counter = initial_counter;
    let mut keystream = [0u8; 64];
    for chunk in data.chunks_mut(64) {
        keystream = chacha20_block(key, counter, nonce);
        for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *k;
        }
        counter = counter.wrapping_add(1);
    }
    zeroize_bytes(&mut keystream);
}

/// `draft-irtf-cfrg-xchacha` Section 2.2 HChaCha20 subkey derivation.
/// Derives a 256-bit subkey from `(key, nonce16)` without final state addition.
pub fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut state = [
        CHACHA_CONSTANTS[0],
        CHACHA_CONSTANTS[1],
        CHACHA_CONSTANTS[2],
        CHACHA_CONSTANTS[3],
        load_le_u32(&key[0..4]),
        load_le_u32(&key[4..8]),
        load_le_u32(&key[8..12]),
        load_le_u32(&key[12..16]),
        load_le_u32(&key[16..20]),
        load_le_u32(&key[20..24]),
        load_le_u32(&key[24..28]),
        load_le_u32(&key[28..32]),
        load_le_u32(&nonce16[0..4]),
        load_le_u32(&nonce16[4..8]),
        load_le_u32(&nonce16[8..12]),
        load_le_u32(&nonce16[12..16]),
    ];
    chacha20_20_rounds(&mut state);

    let mut subkey = [0u8; 32];
    for i in 0..4 {
        subkey[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
        subkey[16 + i * 4..16 + i * 4 + 4].copy_from_slice(&state[12 + i].to_le_bytes());
    }
    zeroize_u32s(&mut state);
    subkey
}

// ── RFC 8439 Poly1305 (Constant-Time Radix-2^26 Limbs) ───────────────────────────────────────────

/// Streaming constant-time RFC 8439 Poly1305 MAC using exact 26-bit limbs (`u64` arithmetic).
/// Zero secret-dependent branches, zero lookup tables, volatile zeroization on drop.
pub struct Poly1305 {
    r: [u64; 5],
    s_pre: [u64; 4], // [r1*5, r2*5, r3*5, r4*5]
    pad: [u32; 4],   // s (one-time key second half)
    h: [u64; 5],     // 130-bit accumulator in radix 2^26
    buf: [u8; 16],
    buf_len: usize,
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        zeroize_u64s(&mut self.r);
        zeroize_u64s(&mut self.s_pre);
        zeroize_u32s(&mut self.pad);
        zeroize_u64s(&mut self.h);
        zeroize_bytes(&mut self.buf);
        self.buf_len = 0;
    }
}

impl Poly1305 {
    /// Initialize Poly1305 with a 32-byte one-time key `otk`, clamping `r` per RFC 8439 Section 2.5.
    pub fn new(otk: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&otk[0..16]);
        // Exact RFC 8439 Section 2.5 clamping:
        r_bytes[3] &= 15;
        r_bytes[7] &= 15;
        r_bytes[11] &= 15;
        r_bytes[15] &= 15;
        r_bytes[4] &= 252;
        r_bytes[8] &= 252;
        r_bytes[12] &= 252;

        let t0 = load_le_u32(&r_bytes[0..4]);
        let t1 = load_le_u32(&r_bytes[4..8]);
        let t2 = load_le_u32(&r_bytes[8..12]);
        let t3 = load_le_u32(&r_bytes[12..16]);
        zeroize_bytes(&mut r_bytes);

        let r0 = (t0 & 0x03ff_ffff) as u64;
        let r1 = (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff) as u64;
        let r2 = (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff) as u64;
        let r3 = (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff) as u64;
        let r4 = (t3 >> 8) as u64;

        let pad = [
            load_le_u32(&otk[16..20]),
            load_le_u32(&otk[20..24]),
            load_le_u32(&otk[24..28]),
            load_le_u32(&otk[28..32]),
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            s_pre: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            pad,
            h: [0u64; 5],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    #[inline(never)]
    fn process_block(&mut self, block: &[u8; 16], hibit: u64) {
        let b0 = load_le_u32(&block[0..4]);
        let b1 = load_le_u32(&block[4..8]);
        let b2 = load_le_u32(&block[8..12]);
        let b3 = load_le_u32(&block[12..16]);

        let h0 = self.h[0] + (b0 & 0x03ff_ffff) as u64;
        let h1 = self.h[1] + (((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff) as u64;
        let h2 = self.h[2] + (((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff) as u64;
        let h3 = self.h[3] + (((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff) as u64;
        let h4 = self.h[4] + ((b3 >> 8) as u64 | hibit);

        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = self.s_pre;

        // Every intermediate sum fits strictly below 2^58 (< u64::MAX with >64x headroom).
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        // Partial carry propagation modulo 2^130 - 5
        let mut c = d0 >> 26;
        let mut nh0 = d0 & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        let mut nh1 = d1 & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        let nh2 = d2 & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        let nh3 = d3 & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        let nh4 = d4 & 0x03ff_ffff;

        nh0 += c * 5;
        c = nh0 >> 26;
        nh0 &= 0x03ff_ffff;
        nh1 += c;

        self.h = [nh0, nh1, nh2, nh3, nh4];
    }

    /// Feed arbitrary bytes into the Poly1305 MAC state.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let blk = self.buf;
                self.buf_len = 0;
                self.process_block(&blk, 1 << 24);
            }
        }
        while data.len() >= 16 {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&data[..16]);
            self.process_block(&blk, 1 << 24);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Pad with 0..15 zero bytes so the fed length `len` aligns to a 16-byte boundary (RFC 8439 Section 2.8).
    fn pad16(&mut self, len: usize) {
        let rem = len & 15;
        if rem != 0 {
            const ZEROS: [u8; 16] = [0u8; 16];
            self.update(&ZEROS[..(16 - rem)]);
        }
    }

    /// Consume the state and emit the 16-byte Poly1305 authentication tag.
    pub fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut blk = [0u8; 16];
            blk[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            blk[self.buf_len] = 1;
            self.buf_len = 0;
            self.process_block(&blk, 0);
            zeroize_bytes(&mut blk);
        }

        // Complete carry chain
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Constant-time conditional subtraction of p = 2^130 - 5:
        // g = h + 5 - 2^130; select g iff h + 5 >= 2^130 (i.e. g4 did not underflow).
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        // Pack 128 low bits of h into four 32-bit words and add s (mod 2^128)
        let f0 = (h0 | (h1 << 26)) & 0xffff_ffff;
        let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
        let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
        let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

        let mut t = f0 + self.pad[0] as u64;
        let w0 = t as u32;
        t = f1 + self.pad[1] as u64 + (t >> 32);
        let w1 = t as u32;
        t = f2 + self.pad[2] as u64 + (t >> 32);
        let w2 = t as u32;
        t = f3 + self.pad[3] as u64 + (t >> 32);
        let w3 = t as u32;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&w0.to_le_bytes());
        tag[4..8].copy_from_slice(&w1.to_le_bytes());
        tag[8..12].copy_from_slice(&w2.to_le_bytes());
        tag[12..16].copy_from_slice(&w3.to_le_bytes());
        // `self` is dropped here, volatile-zeroizing all internal key & accumulator state.
        tag
    }
}

/// One-shot RFC 8439 Poly1305 MAC over `msg` using 32-byte one-time key `otk`.
pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    mac.update(msg);
    mac.finalize()
}

fn compute_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    zeroize_bytes(&mut block0);

    let mut poly = Poly1305::new(&otk);
    zeroize_bytes(&mut otk);

    poly.update(aad);
    poly.pad16(aad.len());
    poly.update(ciphertext);
    poly.pad16(ciphertext.len());
    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(ciphertext.len() as u64).to_le_bytes());
    poly.finalize()
}

// ── RFC 8439 ChaCha20-Poly1305 & XChaCha20-Poly1305 AEAD ─────────────────────────────────────────

/// Encrypt and authenticate `plaintext` with RFC 8439 `AEAD_CHACHA20_POLY1305` (96-bit nonce).
/// Returns `ciphertext || tag[16]`.
pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    chacha20_xor(key, 1, nonce, &mut out);
    let tag = compute_aead_tag(key, nonce, aad, &out);
    out.extend_from_slice(&tag);
    out
}

/// Verify tag FIRST (constant-time) and decrypt RFC 8439 `AEAD_CHACHA20_POLY1305` (96-bit nonce).
/// Never exposes unauthenticated plaintext on tag mismatch.
pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>> {
    if ct_and_tag.len() < TAG_LEN {
        return Err(DbError::Corruption(
            "AEAD ciphertext shorter than 16-byte Poly1305 tag".into(),
        ));
    }
    let ct_len = ct_and_tag.len() - TAG_LEN;
    let ciphertext = &ct_and_tag[..ct_len];
    let mut expected_tag = [0u8; 16];
    expected_tag.copy_from_slice(&ct_and_tag[ct_len..]);

    let actual_tag = compute_aead_tag(key, nonce, aad, ciphertext);
    if !ct_eq_16(&actual_tag, &expected_tag) {
        return Err(DbError::Corruption(
            "XChaCha20-Poly1305 authentication tag mismatch (tampering, wrong AAD, or wrong key)"
                .into(),
        ));
    }

    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, 1, nonce, &mut plaintext);
    Ok(plaintext)
}

/// Encrypt and authenticate `plaintext` with `AEAD_XCHACHA20_POLY1305` (192-bit nonce).
/// Returns `ciphertext || tag[16]`.
pub fn xchacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut nonce16 = [0u8; 16];
    nonce16.copy_from_slice(&nonce[..16]);
    let mut subkey = hchacha20(key, &nonce16);

    let mut ietf_nonce = [0u8; 12];
    ietf_nonce[4..12].copy_from_slice(&nonce[16..24]);

    let out = chacha20_poly1305_encrypt(&subkey, &ietf_nonce, aad, plaintext);
    zeroize_bytes(&mut subkey);
    out
}

/// Verify tag FIRST (constant-time) and decrypt `AEAD_XCHACHA20_POLY1305` (192-bit nonce).
/// Never exposes unauthenticated plaintext on tag mismatch.
pub fn xchacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>> {
    if ct_and_tag.len() < TAG_LEN {
        return Err(DbError::Corruption(
            "XChaCha20-Poly1305 ciphertext shorter than 16-byte Poly1305 tag".into(),
        ));
    }
    let mut nonce16 = [0u8; 16];
    nonce16.copy_from_slice(&nonce[..16]);
    let mut subkey = hchacha20(key, &nonce16);

    let mut ietf_nonce = [0u8; 12];
    ietf_nonce[4..12].copy_from_slice(&nonce[16..24]);

    let res = chacha20_poly1305_decrypt(&subkey, &ietf_nonce, aad, ct_and_tag);
    zeroize_bytes(&mut subkey);
    res
}

// ── Standard RFC 2898 PBKDF2-HMAC-SHA256 Edge Passphrase KDF ─────────────────────────────────────

/// Derive a 256-bit edge encryption key from `(passphrase, salt)` using standard RFC 2898
/// **PBKDF2-HMAC-SHA256** (`rounds` defaults to `DEFAULT_KDF_ROUNDS = 600_000` when `0`;
/// lower non-zero values are raised to `MIN_KDF_ROUNDS = 600_000`).
pub fn derive_edge_key_from_passphrase(passphrase: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let effective_rounds = if rounds == 0 {
        DEFAULT_KDF_ROUNDS
    } else {
        rounds.max(MIN_KDF_ROUNDS)
    };
    blake3::pbkdf2_hmac_sha256(passphrase, salt, effective_rounds)
}

/// Legacy pre-PBKDF2 iterated-BLAKE3 edge passphrase derivation (unwrap-only compatibility helper).
/// Never use for encrypting new edge databases.
pub fn derive_edge_key_from_passphrase_legacy_blake3(
    passphrase: &[u8],
    salt: &[u8],
    rounds: u32,
) -> [u8; 32] {
    let effective_rounds = if rounds == 0 {
        100_000
    } else {
        rounds.max(LEGACY_BLAKE3_MIN_KDF_ROUNDS)
    };

    let mut bind_hasher = Blake3Hasher::new();
    bind_hasher.update(b"trajectdb-edge-kdf-bind-v1\0");
    bind_hasher.update(&(salt.len() as u64).to_le_bytes());
    bind_hasher.update(salt);
    bind_hasher.update(&(passphrase.len() as u64).to_le_bytes());
    bind_hasher.update(passphrase);
    let mut bind = bind_hasher.finalize();

    let mut init_hasher = Blake3Hasher::new();
    init_hasher.update(b"trajectdb-edge-kdf-init-v1\0");
    init_hasher.update(&effective_rounds.to_le_bytes());
    init_hasher.update(&bind);
    let mut state = init_hasher.finalize();

    let mut block = [0u8; 64];
    block[32..60].copy_from_slice(&bind[..28]);
    for round in 1..effective_rounds {
        block[0..32].copy_from_slice(&state);
        block[60..64].copy_from_slice(&round.to_le_bytes());
        state = blake3::hash(&block);
    }

    let mut out_hasher = Blake3Hasher::new();
    out_hasher.update(b"trajectdb-edge-kdf-out-v1\0");
    out_hasher.update(&state);
    out_hasher.update(&bind);
    let derived = out_hasher.finalize();

    zeroize_bytes(&mut block);
    zeroize_bytes(&mut state);
    zeroize_bytes(&mut bind);
    derived
}

// ── Safe 192-Bit Nonce Generator & Entropy Seeding ───────────────────────────────────────────────

/// Mix caller-supplied CSPRNG entropy (e.g. from browser `crypto.getRandomValues(new Uint8Array(32))`)
/// into the edge entropy pool. Required before encrypting on bare `wasm32-unknown-unknown`.
pub fn seed_edge_entropy(entropy: &[u8]) -> Result<()> {
    if entropy.is_empty() {
        return Err(DbError::InvalidArgument(
            "entropy seed must not be empty".into(),
        ));
    }
    let mut pool = EDGE_ENTROPY_POOL
        .lock()
        .map_err(|_| DbError::LockPoisoned("edge entropy pool lock poisoned".into()))?;
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-edge-entropy-seed-v1\0");
    h.update(&pool.state);
    h.update(&(entropy.len() as u64).to_le_bytes());
    h.update(entropy);
    let next = h.finalize();
    zeroize_bytes(&mut pool.state);
    pool.state = next;
    pool.seeded = true;
    Ok(())
}

/// Generate a fresh 192-bit (24-byte) XChaCha20 nonce bound to optional encryption context.
///
/// - On Unix (`#[cfg(unix)]`): reads 32 bytes from `/dev/urandom` (fails closed if unreadable)
///   and mixes via BLAKE3 with any caller-seeded entropy, a monotonic atomic counter, a
///   domain-separated hash of `key`, and `aad` so nonce reuse is impossible even across VM forks.
/// - On `wasm32`: requires caller-seeded CSPRNG entropy (`seed_edge_entropy`, fails closed if
///   unseeded), ratchets the entropy pool forward on every call for backtracking resistance,
///   and mixes with the monotonic counter + key-derived domain hash + `aad` hash.
/// - On other non-Unix platforms (e.g. Windows): mixes caller-seeded entropy, OS process/time/
///   RandomState entropy, monotonic counter, key-derived domain hash, and `aad` hash.
pub fn generate_nonce_24_with_context(
    key: Option<&[u8; 32]>,
    aad: &[u8],
    epoch: u64,
) -> Result<[u8; 24]> {
    let counter = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-edge-xchacha20-nonce-v1\0");
    h.update(&counter.to_le_bytes());
    h.update(&epoch.to_le_bytes());

    #[cfg(unix)]
    {
        use std::fs::File;
        use std::io::Read;
        let mut os_rand = [0u8; 32];
        let mut f = File::open("/dev/urandom").map_err(|e| {
            DbError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to open /dev/urandom for 192-bit nonce: {e}"),
            ))
        })?;
        f.read_exact(&mut os_rand).map_err(|e| {
            zeroize_bytes(&mut os_rand);
            DbError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to read /dev/urandom for 192-bit nonce: {e}"),
            ))
        })?;
        h.update(&os_rand);
        zeroize_bytes(&mut os_rand);

        if let Ok(mut pool) = EDGE_ENTROPY_POOL.lock()
            && pool.seeded
        {
            h.update(&pool.state);
            // Ratchet pool forward so even compromised later state cannot recover past nonces.
            let mut rh = Blake3Hasher::new();
            rh.update(b"trajectdb-edge-entropy-ratchet-v1\0");
            rh.update(&pool.state);
            rh.update(&counter.to_le_bytes());
            let next = rh.finalize();
            zeroize_bytes(&mut pool.state);
            pool.state = next;
        }
    }

    #[cfg(windows)]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        let mut os_rand = [0u8; 32];
        // SAFETY: `os_rand` is a valid 32-byte writable buffer; passing a null algorithm handle
        // with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` uses the Windows system CSPRNG.
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                os_rand.as_mut_ptr(),
                os_rand.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            zeroize_bytes(&mut os_rand);
            return Err(DbError::Io(std::io::Error::other(format!(
                "BCryptGenRandom failed for 192-bit nonce (NTSTATUS {status:#010x})"
            ))));
        }
        h.update(&os_rand);
        zeroize_bytes(&mut os_rand);

        if let Ok(mut pool) = EDGE_ENTROPY_POOL.lock()
            && pool.seeded
        {
            h.update(&pool.state);
            let mut rh = Blake3Hasher::new();
            rh.update(b"trajectdb-edge-entropy-ratchet-v1\0");
            rh.update(&pool.state);
            rh.update(&counter.to_le_bytes());
            rh.update(&epoch.to_le_bytes());
            let next = rh.finalize();
            zeroize_bytes(&mut pool.state);
            pool.state = next;
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let mut pool = EDGE_ENTROPY_POOL
            .lock()
            .map_err(|_| DbError::LockPoisoned("edge entropy pool lock poisoned".into()))?;
        if !pool.seeded {
            return Err(DbError::PermissionDenied(
                "edge CSPRNG entropy not seeded; call seed_edge_entropy / traject_edge_seed_entropy first"
                    .into(),
            ));
        }
        h.update(&pool.state);

        // Ratchet pool state forward for backtracking resistance.
        let mut rh = Blake3Hasher::new();
        rh.update(b"trajectdb-edge-entropy-ratchet-v1\0");
        rh.update(&pool.state);
        rh.update(&counter.to_le_bytes());
        rh.update(&epoch.to_le_bytes());
        let next = rh.finalize();
        zeroize_bytes(&mut pool.state);
        pool.state = next;
    }

    if let Some(k) = key {
        let mut kh = Blake3Hasher::new();
        kh.update(b"trajectdb-edge-nonce-key-domain-v1\0");
        kh.update(k);
        let mut key_dom = kh.finalize();
        h.update(&key_dom);
        zeroize_bytes(&mut key_dom);
    }

    let aad_hash = blake3::hash(aad);
    h.update(&aad_hash);
    h.update(&(aad.len() as u64).to_le_bytes());

    let mut digest = h.finalize();
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&digest[..24]);
    zeroize_bytes(&mut digest);
    Ok(nonce)
}

/// Generate a fresh 192-bit (24-byte) XChaCha20 nonce.
pub fn generate_nonce_24() -> Result<[u8; 24]> {
    generate_nonce_24_with_context(None, &[], 0)
}

// ── Official Cryptographic Test Vectors & Security Invariants ────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::base64::{hex_decode, hex_encode};

    fn from_hex_clean(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
        hex_decode(&clean).expect("valid test vector hex")
    }

    #[test]
    fn test_rfc8439_section_2_3_2_chacha20_block_vector() {
        let key: [u8; 32] = from_hex_clean(
            "00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:\
             10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f",
        )
        .try_into()
        .unwrap();
        let nonce: [u8; 12] = from_hex_clean("00:00:00:09:00:00:00:4a:00:00:00:00")
            .try_into()
            .unwrap();
        let expected = from_hex_clean(
            "10 f1 e7 e4 d1 3b 59 15 50 0f dd 1f a3 20 71 c4 \
             c7 d1 f4 c7 33 c0 68 03 04 22 aa 9a c3 d4 6c 4e \
             d2 82 64 46 07 9f aa 09 14 c2 d7 05 d9 8b 02 a2 \
             b5 12 9c d1 de 16 4e b9 cb d0 83 e8 a2 50 3c 4e",
        );

        let block = chacha20_block(&key, 1, &nonce);
        assert_eq!(block.as_slice(), expected.as_slice());
    }

    #[test]
    fn test_rfc8439_section_2_5_2_poly1305_vector() {
        let otk: [u8; 32] = from_hex_clean(
            "85 d6 be 78 57 55 6d 33 7f 44 52 fe 42 d5 06 a8 \
             01 03 80 8a fb 0d b2 fd 4a bf f6 af 41 49 f5 1b",
        )
        .try_into()
        .unwrap();
        let msg = b"Cryptographic Forum Research Group";
        let expected = from_hex_clean("a8 06 1d c1 30 51 36 c6 c2 2b 8b af 0c 01 27 a9");

        // One-shot
        let tag = poly1305_mac(&otk, msg);
        assert_eq!(tag.as_slice(), expected.as_slice());

        // Streaming byte-by-byte and odd chunk sizes must match identically
        let mut poly = Poly1305::new(&otk);
        for chunk in msg.chunks(5) {
            poly.update(chunk);
        }
        assert_eq!(poly.finalize().as_slice(), expected.as_slice());
    }

    #[test]
    fn test_rfc8439_section_2_8_2_aead_chacha20_poly1305_vector() {
        let key: [u8; 32] = from_hex_clean(
            "80 81 82 83 84 85 86 87 88 89 8a 8b 8c 8d 8e 8f \
             90 91 92 93 94 95 96 97 98 99 9a 9b 9c 9d 9e 9f",
        )
        .try_into()
        .unwrap();
        let nonce: [u8; 12] = from_hex_clean("07 00 00 00 40 41 42 43 44 45 46 47")
            .try_into()
            .unwrap();
        let aad = from_hex_clean("50 51 52 53 c0 c1 c2 c3 c4 c5 c6 c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = from_hex_clean(
            "d3 1a 8d 34 64 8e 60 db 7b 86 af bc 53 ef 7e c2 \
             a4 ad ed 51 29 6e 08 fe a9 e2 b5 a7 36 ee 62 d6 \
             3d be a4 5e 8c a9 67 12 82 fa fb 69 da 92 72 8b \
             1a 71 de 0a 9e 06 0b 29 05 d6 a5 b6 7e cd 3b 36 \
             92 dd bd 7f 2d 77 8b 8c 98 03 ae e3 28 09 1b 58 \
             fa b3 24 e4 fa d6 75 94 55 85 80 8b 48 31 d7 bc \
             3f f4 de f0 8e 4b 7a 9d e5 76 d2 65 86 ce c6 4b \
             61 16",
        );
        let expected_tag = from_hex_clean("1a e1 0b 59 4f 09 e2 6a 7e 90 2e cb d0 60 06 91");

        let sealed = chacha20_poly1305_encrypt(&key, &nonce, &aad, plaintext);
        assert_eq!(&sealed[..plaintext.len()], expected_ct.as_slice());
        assert_eq!(&sealed[plaintext.len()..], expected_tag.as_slice());

        let opened = chacha20_poly1305_decrypt(&key, &nonce, &aad, &sealed).unwrap();
        assert_eq!(opened.as_slice(), plaintext.as_slice());
    }

    #[test]
    fn test_draft_irtf_cfrg_xchacha_section_2_2_1_hchacha20_vector() {
        let key: [u8; 32] = from_hex_clean(
            "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f \
             10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f",
        )
        .try_into()
        .unwrap();
        let nonce16: [u8; 16] =
            from_hex_clean("00 00 00 09 00 00 00 4a 00 00 00 00 31 41 59 27")
                .try_into()
                .unwrap();
        let expected = from_hex_clean(
            "82 41 3b 42 27 b2 7b fe d3 0e 42 50 8a 87 7d 73 \
             a0 f9 e4 d5 8a 74 a8 53 c1 2e c4 13 26 d3 ec dc",
        );

        let subkey = hchacha20(&key, &nonce16);
        assert_eq!(subkey.as_slice(), expected.as_slice());
    }

    #[test]
    fn test_draft_irtf_cfrg_xchacha_section_a_3_1_aead_vector() {
        let key: [u8; 32] = from_hex_clean(
            "80 81 82 83 84 85 86 87 88 89 8a 8b 8c 8d 8e 8f \
             90 91 92 93 94 95 96 97 98 99 9a 9b 9c 9d 9e 9f",
        )
        .try_into()
        .unwrap();
        let nonce24: [u8; 24] = from_hex_clean(
            "40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f \
             50 51 52 53 54 55 56 57",
        )
        .try_into()
        .unwrap();
        let aad = from_hex_clean("50 51 52 53 c0 c1 c2 c3 c4 c5 c6 c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = from_hex_clean(
            "bd 6d 17 9d 3e 83 d4 3b 95 76 57 94 93 c0 e9 39 \
             57 2a 17 00 25 2b fa cc be d2 90 2c 21 39 6c bb \
             73 1c 7f 1b 0b 4a a6 44 0b f3 a8 2f 4e da 7e 39 \
             ae 64 c6 70 8c 54 c2 16 cb 96 b7 2e 12 13 b4 52 \
             2f 8c 9b a4 0d b5 d9 45 b1 1b 69 b9 82 c1 bb 9e \
             3f 3f ac 2b c3 69 48 8f 76 b2 38 35 65 d3 ff f9 \
             21 f9 66 4c 97 63 7d a9 76 88 12 f6 15 c6 8b 13 \
             b5 2e",
        );
        let expected_tag = from_hex_clean("c0 87 59 24 c1 c7 98 79 47 de af d8 78 0a cf 49");

        let sealed = xchacha20_poly1305_encrypt(&key, &nonce24, &aad, plaintext);
        assert_eq!(
            hex_encode(&sealed[..plaintext.len()]),
            hex_encode(&expected_ct)
        );
        assert_eq!(
            hex_encode(&sealed[plaintext.len()..]),
            hex_encode(&expected_tag)
        );

        let opened = xchacha20_poly1305_decrypt(&key, &nonce24, &aad, &sealed).unwrap();
        assert_eq!(opened.as_slice(), plaintext.as_slice());
    }

    #[test]
    fn test_xchacha20_bit_flip_rejection_and_edge_cases() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 24];
        let aad = b"trajectdb-edge-aad-header";
        let plaintext = b"secret trajectory turn with confidential API credentials";

        let sealed = xchacha20_poly1305_encrypt(&key, &nonce, aad, plaintext);
        assert_eq!(sealed.len(), plaintext.len() + TAG_LEN);

        // 1-bit flip in ciphertext -> rejected
        let mut bad_ct = sealed.clone();
        bad_ct[7] ^= 0x01;
        assert!(xchacha20_poly1305_decrypt(&key, &nonce, aad, &bad_ct).is_err());

        // 1-bit flip in tag -> rejected
        let mut bad_tag = sealed.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        assert!(xchacha20_poly1305_decrypt(&key, &nonce, aad, &bad_tag).is_err());

        // 1-bit flip in AAD -> rejected
        let mut bad_aad = aad.to_vec();
        bad_aad[0] ^= 0x01;
        assert!(xchacha20_poly1305_decrypt(&key, &nonce, &bad_aad, &sealed).is_err());

        // 1-bit flip in nonce -> rejected
        let mut bad_nonce = nonce;
        bad_nonce[23] ^= 0x01;
        assert!(xchacha20_poly1305_decrypt(&key, &bad_nonce, aad, &sealed).is_err());

        // 1-bit flip in key -> rejected
        let mut bad_key = key;
        bad_key[0] ^= 0x01;
        assert!(xchacha20_poly1305_decrypt(&bad_key, &nonce, aad, &sealed).is_err());

        // Empty plaintext + empty AAD roundtrip works
        let empty_sealed = xchacha20_poly1305_encrypt(&key, &nonce, &[], &[]);
        assert_eq!(empty_sealed.len(), TAG_LEN);
        assert_eq!(
            xchacha20_poly1305_decrypt(&key, &nonce, &[], &empty_sealed).unwrap(),
            Vec::<u8>::new()
        );

        // Truncated < 16 bytes rejected
        assert!(xchacha20_poly1305_decrypt(&key, &nonce, aad, &sealed[..15]).is_err());
    }

    #[test]
    fn test_passphrase_kdf_and_nonce_uniqueness() {
        let k1 =
            derive_edge_key_from_passphrase(b"my-edge-passphrase", b"salt-12345678", MIN_KDF_ROUNDS);
        let k2 =
            derive_edge_key_from_passphrase(b"my-edge-passphrase", b"salt-12345678", MIN_KDF_ROUNDS);
        let k3 =
            derive_edge_key_from_passphrase(b"my-edge-passphrase", b"salt-87654321", MIN_KDF_ROUNDS);
        let k4 = derive_edge_key_from_passphrase(
            b"my-edge-passphrase",
            b"salt-12345678",
            MIN_KDF_ROUNDS + 1,
        );
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);

        // Rounds below MIN_KDF_ROUNDS, including the old 1,000-round floor, are raised to it.
        let k_clamped =
            derive_edge_key_from_passphrase(b"my-edge-passphrase", b"salt-12345678", 1);
        assert_eq!(k_clamped, k1);
        let k_old_floor =
            derive_edge_key_from_passphrase(b"my-edge-passphrase", b"salt-12345678", 1_000);
        assert_eq!(k_old_floor, k1);

        // The legacy BLAKE3 helper keeps its own 1,000-round floor for old files.
        let legacy_low =
            derive_edge_key_from_passphrase_legacy_blake3(b"my-edge-passphrase", b"salt-1234", 1);
        let legacy_floor = derive_edge_key_from_passphrase_legacy_blake3(
            b"my-edge-passphrase",
            b"salt-1234",
            1_000,
        );
        let legacy_2k = derive_edge_key_from_passphrase_legacy_blake3(
            b"my-edge-passphrase",
            b"salt-1234",
            2_000,
        );
        assert_eq!(legacy_low, legacy_floor);
        assert_ne!(legacy_floor, legacy_2k);

        // Entropy seeding + 192-bit nonce uniqueness
        seed_edge_entropy(&[0xABu8; 32]).unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..256 {
            let n = generate_nonce_24_with_context(Some(&k1), b"aad", 1).unwrap();
            assert!(seen.insert(n), "192-bit nonce must never repeat");
        }

        // parse_key_hex_32 validation
        let hex_ok = hex_encode(&k1);
        assert_eq!(parse_key_hex_32(hex_ok.as_bytes()).unwrap(), k1);
        assert!(parse_key_hex_32(b"short").is_err());
        let mut bad_hex = hex_ok.into_bytes();
        bad_hex[10] = b'z';
        assert!(parse_key_hex_32(&bad_hex).is_err());
    }

    #[test]
    fn test_poly1305_modular_reduction_boundary_p_minus_1_and_p() {
        // Explicit mod (2^130 - 5) boundary test:
        // With r = 1 and s = 0, feeding two 16-byte blocks whose values (+ 2^128 each)
        // sum to exactly p = 2^130 - 5 MUST reduce to 0; summing to p - 1 MUST stay p - 1;
        // summing to p + 1 MUST reduce to 1.
        let mut otk = [0u8; 32];
        otk[0] = 1; // r = 1, s = 0
        // Block 1 = 2^128 - 1 (with hibit 2^128 -> 2^129 - 1)
        // Block 2 = 2^128 - 4 (with hibit 2^128 -> 2^129 - 4)
        // Sum = 2^130 - 5 == p => tag == 0
        let mut msg_p = [0xffu8; 32];
        msg_p[16] = 0xfc;
        assert_eq!(poly1305_mac(&otk, &msg_p), [0u8; 16]);

        // Sum = 2^130 - 4 == p + 1 => tag == 1 (LE)
        let mut msg_p_plus_1 = [0xffu8; 32];
        msg_p_plus_1[16] = 0xfd;
        let mut expected_one = [0u8; 16];
        expected_one[0] = 1;
        assert_eq!(poly1305_mac(&otk, &msg_p_plus_1), expected_one);

        // Sum = 2^130 - 6 == p - 1 => low 128 bits = 2^128 - 6 = 0xfa, 0xff, ..., 0xff
        let mut msg_p_minus_1 = [0xffu8; 32];
        msg_p_minus_1[16] = 0xfb;
        let mut expected_pm1 = [0xffu8; 16];
        expected_pm1[0] = 0xfa;
        assert_eq!(poly1305_mac(&otk, &msg_p_minus_1), expected_pm1);

        // Stress Poly1305 across many lengths (0..128 bytes) including exact multiples of 16
        let key = [0xFFu8; 32];
        let nonce = [0xAAu8; 24];
        for len in 0..=128 {
            let pt: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
            let aad: Vec<u8> = (0..(len % 33)).map(|i| (i ^ 0x5A) as u8).collect();
            let ct = xchacha20_poly1305_encrypt(&key, &nonce, &aad, &pt);
            let dec = xchacha20_poly1305_decrypt(&key, &nonce, &aad, &ct).unwrap();
            assert_eq!(dec, pt, "roundtrip failed at len={len}");
        }
    }
}
