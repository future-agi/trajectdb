//! Pure-Rust, Zero-Dependency **RFC 7748 `X25519`** Elliptic-Curve Diffie-Hellman
//! over Curve25519 (`GF(2^255 - 19)`).
//!
//! Engineering & Security Properties:
//! - Constant-time Montgomery ladder (RFC 7748 Section 5, `a24 = 121665`) using
//!   5x51-bit `u64`/`u128` field arithmetic with ZERO secret-dependent branches or table lookups.
//! - Constant-time conditional swap (`cswap`) hardened with `core::hint::black_box`.
//! - Proper RFC 7748 scalar clamping (`k[0] &= 248; k[31] &= 127; k[31] |= 64`) and
//!   MSB masking of incoming u-coordinates (`u[31] &= 127`).
//! - Constant-time contributory check rejecting all-zero shared secrets caused by
//!   low-order Curve25519 peer public keys (RFC 7748 Section 6.1).
//! - Volatile memory zeroization (`Drop`) on all secret keys and shared secrets.

use core::sync::atomic::{Ordering, compiler_fence};

use crate::error::{DbError, Result};

/// `X25519` public key, secret key, and shared secret size in bytes (`32`).
pub const X25519_KEY_LEN: usize = 32;

/// RFC 7748 Curve25519 basepoint `u = 9` in 32-byte little-endian encoding.
pub const X25519_BASEPOINT: [u8; X25519_KEY_LEN] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

const MASK51: u64 = (1u64 << 51) - 1;
/// `4 * p` in 5x51-bit limbs for underflow-free subtraction without intermediate carry passes.
const FOUR_P_0: u64 = 4 * ((1u64 << 51) - 19);
const FOUR_P_14: u64 = 4 * ((1u64 << 51) - 1);
/// Montgomery curve constant `(A - 2) / 4 = (486662 - 2) / 4 = 121665` (RFC 7748 Section 5).
const A24: u128 = 121_665;

// ── Volatile Zeroization & Constant-Time Helpers ─────────────────────────────────────────────────

#[inline(never)]
fn zeroize_u8(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusively borrowed mutable reference to `u8`.
        unsafe { core::ptr::write_volatile(b, 0u8) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_u64(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, exclusively borrowed mutable reference to `u64`.
        unsafe { core::ptr::write_volatile(w, 0u64) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time check returning `true` iff all 32 bytes are zero.
#[inline(never)]
fn ct_is_all_zero_32(buf: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in buf {
        acc |= core::hint::black_box(b);
    }
    core::hint::black_box(acc) == 0
}

// ── GF(2^255 - 19) Field Element (5 x 51-bit limbs) ──────────────────────────────────────────────

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Decode a 32-byte little-endian RFC 7748 u-coordinate (masks bit 255 per RFC 7748 §5).
    #[inline]
    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let load8 = |off: usize| -> u64 {
            u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
        };
        let h0 = load8(0) & MASK51;
        let h1 = (load8(6) >> 3) & MASK51;
        let h2 = (load8(12) >> 6) & MASK51;
        let h3 = (load8(19) >> 1) & MASK51;
        // Bit 255 is at position 63 of `load8(24)`; `(load8(24) >> 12) & MASK51` clears bit 255.
        let h4 = (load8(24) >> 12) & MASK51;
        Self([h0, h1, h2, h3, h4])
    }

    /// Canonical constant-time serialization to 32 little-endian bytes modulo `2^255 - 19`.
    fn to_bytes(self) -> [u8; 32] {
        // Two full carry passes guarantee every limb < 2^51 (total value < 2^255).
        let mut h0 = self.0[0];
        let mut h1 = self.0[1];
        let mut h2 = self.0[2];
        let mut h3 = self.0[3];
        let mut h4 = self.0[4];

        let mut c = h0 >> 51;
        h0 &= MASK51;
        h1 += c;
        c = h1 >> 51;
        h1 &= MASK51;
        h2 += c;
        c = h2 >> 51;
        h2 &= MASK51;
        h3 += c;
        c = h3 >> 51;
        h3 &= MASK51;
        h4 += c;
        c = h4 >> 51;
        h4 &= MASK51;
        h0 += c * 19;

        c = h0 >> 51;
        h0 &= MASK51;
        h1 += c;
        c = h1 >> 51;
        h1 &= MASK51;
        h2 += c;
        c = h2 >> 51;
        h2 &= MASK51;
        h3 += c;
        c = h3 >> 51;
        h3 &= MASK51;
        h4 += c;
        c = h4 >> 51;
        h4 &= MASK51;
        h0 += c * 19;

        // Constant-time conditional subtraction of p = 2^255 - 19:
        // q == 1 iff h >= 2^255 - 19, else q == 0.
        let mut q = (h0 + 19) >> 51;
        q = (h1 + q) >> 51;
        q = (h2 + q) >> 51;
        q = (h3 + q) >> 51;
        q = (h4 + q) >> 51;

        h0 += 19 * q;
        c = h0 >> 51;
        h0 &= MASK51;
        h1 += c;
        c = h1 >> 51;
        h1 &= MASK51;
        h2 += c;
        c = h2 >> 51;
        h2 &= MASK51;
        h3 += c;
        c = h3 >> 51;
        h3 &= MASK51;
        h4 += c;
        h4 &= MASK51; // discards 2^255 carry when q == 1

        let w0 = h0 | (h1 << 51);
        let w1 = (h1 >> 13) | (h2 << 38);
        let w2 = (h2 >> 26) | (h3 << 25);
        let w3 = (h3 >> 39) | (h4 << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self([
            (self.0[0] + FOUR_P_0) - rhs.0[0],
            (self.0[1] + FOUR_P_14) - rhs.0[1],
            (self.0[2] + FOUR_P_14) - rhs.0[2],
            (self.0[3] + FOUR_P_14) - rhs.0[3],
            (self.0[4] + FOUR_P_14) - rhs.0[4],
        ])
    }

    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;

        let b0 = rhs.0[0] as u128;
        let b1 = rhs.0[1] as u128;
        let b2 = rhs.0[2] as u128;
        let b3 = rhs.0[3] as u128;
        let b4 = rhs.0[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mut r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let mut r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;

        let c = t4 >> 51;
        let t0_wrap = (r0 as u128) + c * 19;
        r0 = (t0_wrap as u64) & MASK51;
        r1 += (t0_wrap >> 51) as u64;

        Self([r0, r1, r2, r3, r4])
    }

    #[inline(always)]
    fn sq(self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;

        let d0 = a0 * 2;
        let d1 = a1 * 2;
        let d2 = a2 * 2;
        let a3_19 = a3 * 19;
        let a4_19 = a4 * 19;

        let t0 = a0 * a0 + d1 * a4_19 + d2 * a3_19;
        let mut t1 = d0 * a1 + d2 * a4_19 + a3 * a3_19;
        let mut t2 = d0 * a2 + a1 * a1 + (a3 * 2) * a4_19;
        let mut t3 = d0 * a3 + d1 * a2 + a4 * a4_19;
        let mut t4 = d0 * a4 + d1 * a3 + a2 * a2;

        let mut r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let mut r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;

        let c = t4 >> 51;
        let t0_wrap = (r0 as u128) + c * 19;
        r0 = (t0_wrap as u64) & MASK51;
        r1 += (t0_wrap >> 51) as u64;

        Self([r0, r1, r2, r3, r4])
    }

    #[inline(always)]
    fn mul_a24(self) -> Self {
        let t0 = (self.0[0] as u128) * A24;
        let mut r0 = (t0 as u64) & MASK51;
        let t1 = (self.0[1] as u128) * A24 + (t0 >> 51);
        let mut r1 = (t1 as u64) & MASK51;
        let t2 = (self.0[2] as u128) * A24 + (t1 >> 51);
        let r2 = (t2 as u64) & MASK51;
        let t3 = (self.0[3] as u128) * A24 + (t2 >> 51);
        let r3 = (t3 as u64) & MASK51;
        let t4 = (self.0[4] as u128) * A24 + (t3 >> 51);
        let r4 = (t4 as u64) & MASK51;

        let t0_wrap = (r0 as u128) + (t4 >> 51) * 19;
        r0 = (t0_wrap as u64) & MASK51;
        r1 += (t0_wrap >> 51) as u64;

        Self([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn sq_n(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.sq();
        }
        self
    }

    /// Multiplicative inverse in `GF(2^255 - 19)` via `z^{2^255 - 21}` (254 squarings, 11 muls).
    fn invert(self) -> Self {
        let z2 = self.sq(); // 2
        let z9 = z2.sq_n(2).mul(self); // 9
        let z11 = z9.mul(z2); // 11
        let z_5_0 = z11.sq().mul(z9); // 2^5 - 1
        let z_10_0 = z_5_0.sq_n(5).mul(z_5_0); // 2^10 - 1
        let z_20_0 = z_10_0.sq_n(10).mul(z_10_0); // 2^20 - 1
        let z_40_0 = z_20_0.sq_n(20).mul(z_20_0); // 2^40 - 1
        let z_50_0 = z_40_0.sq_n(10).mul(z_10_0); // 2^50 - 1
        let z_100_0 = z_50_0.sq_n(50).mul(z_50_0); // 2^100 - 1
        let z_200_0 = z_100_0.sq_n(100).mul(z_100_0); // 2^200 - 1
        let z_250_0 = z_200_0.sq_n(50).mul(z_50_0); // 2^250 - 1
        z_250_0.sq_n(5).mul(z11) // 2^255 - 21
    }
}

/// Constant-time conditional swap of two field elements (`swap` must be `0` or `1`).
#[inline(always)]
fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = core::hint::black_box(0u64.wrapping_sub(swap & 1));
    for i in 0..5 {
        let x = mask & (a.0[i] ^ b.0[i]);
        a.0[i] ^= x;
        b.0[i] ^= x;
    }
}

/// Raw RFC 7748 Section 5 `X25519(k, u)` Montgomery ladder scalar multiplication.
///
/// Performs proper RFC 7748 scalar clamping and MSB masking of `u`. Does NOT reject
/// all-zero outputs (use `X25519SecretKey::diffie_hellman` for contributory enforcement).
pub fn x25519_raw(scalar: &[u8; X25519_KEY_LEN], u_coord: &[u8; X25519_KEY_LEN]) -> [u8; X25519_KEY_LEN] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x_1 = Fe::from_bytes(u_coord);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let k_t = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= k_t;
        cswap(swap, &mut x_2, &mut x_3);
        cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);

        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_a24()));
    }

    cswap(swap, &mut x_2, &mut x_3);
    cswap(swap, &mut z_2, &mut z_3);

    let out = x_2.mul(z_2.invert()).to_bytes();

    // Zeroize stack-resident clamped scalar and ladder coordinates
    zeroize_u8(&mut k);
    zeroize_u64(&mut x_2.0);
    zeroize_u64(&mut z_2.0);
    zeroize_u64(&mut x_3.0);
    zeroize_u64(&mut z_3.0);

    out
}

/// Compute `X25519(scalar, basepoint_9)` (public key derivation).
pub fn x25519_basepoint(scalar: &[u8; X25519_KEY_LEN]) -> [u8; X25519_KEY_LEN] {
    x25519_raw(scalar, &X25519_BASEPOINT)
}

// ── Public Ergonomic X25519 Key Types ────────────────────────────────────────────────────────────

/// `X25519` 32-byte Public Key (little-endian Montgomery u-coordinate).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct X25519PublicKey(pub [u8; X25519_KEY_LEN]);

impl std::fmt::Debug for X25519PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519PublicKey")
            .field("prefix", &&self.0[..4])
            .finish()
    }
}

impl X25519PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != X25519_KEY_LEN {
            return Err(DbError::InvalidArgument(format!(
                "X25519 public key must be {X25519_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; X25519_KEY_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }
}

/// `X25519` 32-byte Shared Secret with volatile zeroization on `Drop`.
#[derive(Clone)]
pub struct X25519SharedSecret(pub [u8; X25519_KEY_LEN]);

impl Drop for X25519SharedSecret {
    fn drop(&mut self) {
        zeroize_u8(&mut self.0);
    }
}

impl std::fmt::Debug for X25519SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519SharedSecret")
            .field("bytes", &"<REDACTED>")
            .finish()
    }
}

impl X25519SharedSecret {
    pub fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }
}

/// `X25519` 32-byte Secret Key with volatile zeroization on `Drop`.
pub struct X25519SecretKey {
    bytes: [u8; X25519_KEY_LEN],
}

impl Drop for X25519SecretKey {
    fn drop(&mut self) {
        zeroize_u8(&mut self.bytes);
    }
}

impl std::fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519SecretKey")
            .field("bytes", &"<REDACTED>")
            .finish()
    }
}

impl X25519SecretKey {
    /// Construct an `X25519SecretKey` from 32 raw secret bytes (clamping applied during ladder).
    pub fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Generate a fresh `X25519SecretKey` from OS CSPRNG (`getrandom`).
    #[cfg(feature = "full")]
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; X25519_KEY_LEN];
        getrandom::getrandom(&mut bytes).map_err(|e| {
            DbError::Io(std::io::Error::other(format!(
                "OS CSPRNG getrandom failed for X25519 secret key: {e}"
            )))
        })?;
        Ok(Self { bytes })
    }

    /// Derive the corresponding 32-byte `X25519PublicKey`.
    pub fn public_key(&self) -> X25519PublicKey {
        X25519PublicKey(x25519_basepoint(&self.bytes))
    }

    /// Execute RFC 7748 Diffie-Hellman key agreement with `peer_public`, rejecting low-order
    /// points that yield the all-zero shared secret (RFC 7748 Section 6.1).
    pub fn diffie_hellman(&self, peer_public: &X25519PublicKey) -> Result<X25519SharedSecret> {
        let mut ss = x25519_raw(&self.bytes, &peer_public.0);
        if ct_is_all_zero_32(&ss) {
            zeroize_u8(&mut ss);
            return Err(DbError::Corruption(
                "X25519 contributory check failed: low-order peer public key produced all-zero secret"
                    .into(),
            ));
        }
        Ok(X25519SharedSecret(ss))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::base64::{hex_decode, hex_encode};

    fn hex32(s: &str) -> [u8; 32] {
        hex_decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn test_rfc7748_section_5_2_and_6_1_vectors() {
        // RFC 7748 Section 5.2 Vector 1
        let k1 = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u1 = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            hex_encode(&x25519_raw(&k1, &u1)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );

        // RFC 7748 Section 5.2 Vector 2
        let k2 = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u2 = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assert_eq!(
            hex_encode(&x25519_raw(&k2, &u2)),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );

        // RFC 7748 Section 5.2 Iterated 1x & 1000x
        let mut k = X25519_BASEPOINT;
        let mut u = X25519_BASEPOINT;
        for iter in 1..=1000 {
            let next = x25519_raw(&k, &u);
            u = k;
            k = next;
            if iter == 1 {
                assert_eq!(
                    hex_encode(&k),
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
                );
            }
            if iter == 1000 {
                assert_eq!(
                    hex_encode(&k),
                    "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
                );
            }
        }

        // RFC 7748 Section 6.1 Alice-Bob DH
        let alice_sk = X25519SecretKey::from_bytes(hex32(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let bob_sk = X25519SecretKey::from_bytes(hex32(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));
        let alice_pk = alice_sk.public_key();
        let bob_pk = bob_sk.public_key();
        assert_eq!(
            hex_encode(alice_pk.as_bytes()),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            hex_encode(bob_pk.as_bytes()),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let ss_a = alice_sk.diffie_hellman(&bob_pk).unwrap();
        let ss_b = bob_sk.diffie_hellman(&alice_pk).unwrap();
        assert_eq!(
            hex_encode(ss_a.as_bytes()),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
        assert_eq!(ss_a.as_bytes(), ss_b.as_bytes());

        // Low-order point rejection (all-zero public key, order-2 point, order-4/8 points)
        let low_order_points = [
            [0u8; 32],
            hex32("0100000000000000000000000000000000000000000000000000000000000000"),
            hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ];
        for pt in low_order_points {
            assert!(
                alice_sk.diffie_hellman(&X25519PublicKey(pt)).is_err(),
                "must reject low-order Curve25519 point {}",
                hex_encode(&pt)
            );
        }
    }
}
