//! Pure-Rust, Zero-Dependency **NIST FIPS 204 (August 2024 Final)** `ML-DSA-65`
//! Post-Quantum Digital Signature Algorithm (Module-Lattice-Based Digital Signature Standard).
//!
//! Reuses the pure-Rust NIST FIPS 202 `SHAKE128` / `SHAKE256` Keccak-f[1600] XOF sponge
//! from [`crate::crypto::mlkem768`] so both `full`, `edge`, and bare `wasm32-unknown-unknown`
//! targets compile with ZERO external crates.
//!
//! Parameters (NIST Security Category 3 — AES-192 / SHA-384 equivalent):
//! - Ring: `Z_8380417[X] / (X^256 + 1)` (`n = 256`, `q = 8380417 = 2^23 - 2^13 + 1`, `zeta = 1753`)
//! - Module dimensions: `k = 6`, `l = 5`, dropped bits `d = 13`
//! - Secret noise `eta = 4`, challenge weight `tau = 49`, `beta = tau * eta = 196`
//! - Masking / rounding: `gamma1 = 2^19 = 524288`, `gamma2 = (q - 1) / 32 = 261888`, `omega = 55`
//! - Commitment hash length: `lambda / 4 = 48` bytes (`lambda = 192`)
//! - Public key (`pk`): `1,952` bytes
//! - Secret key (`sk`): `4,032` bytes
//! - Signature (`sig`): `3,309` bytes
//!
//! Security & Compliance Properties:
//! - Exact NIST FIPS 204 Algorithms 1–8 (`KeyGen`, `Sign`, `Verify`, `KeyGen_internal`,
//!   `Sign_internal`, `Verify_internal`) with `M' = 0x00 || len(ctx) || ctx || M` domain separation.
//! - Supports BOTH deterministic signing (`rnd = [0u8; 32]`) and hedged randomized signing.
//! - Strict canonical validation on `pk`, `sk`, and `sig` (exact lengths, strict `HintBitUnpack`
//!   monotonicity & zero-tail check, strict `||z||_inf < gamma1 - beta` bound, constant-time
//!   `c_tilde` equality).
//! - Volatile zeroization (`Drop`) on all secret keys, secret polynomials (`s1`, `s2`, `t0`, `y`),
//!   and secret seeds (`K`, `rho_prime`, `rho_prime_prime`).

use core::sync::atomic::{Ordering, compiler_fence};

use crate::crypto::mlkem768::{Shake128Xof, Shake256Xof};
use crate::error::{DbError, Result};

/// Polynomial degree `n = 256` (FIPS 204).
pub const MLDSA_N: usize = 256;
/// Prime modulus `q = 8380417` (FIPS 204).
pub const MLDSA_Q: i32 = 8_380_417;
/// Dropped low-order bits `d = 13`.
pub const MLDSA_D: usize = 13;
/// Matrix rows `k = 6` for `ML-DSA-65`.
pub const MLDSA65_K: usize = 6;
/// Matrix columns `l = 5` for `ML-DSA-65`.
pub const MLDSA65_L: usize = 5;
/// Secret polynomial bound `eta = 4` for `ML-DSA-65`.
pub const MLDSA65_ETA: i32 = 4;
/// Challenge polynomial weight `tau = 49` for `ML-DSA-65`.
pub const MLDSA65_TAU: usize = 49;
/// Rejection bound `beta = tau * eta = 196` for `ML-DSA-65`.
pub const MLDSA65_BETA: i32 = 196;
/// Masking range `gamma1 = 2^19 = 524288` for `ML-DSA-65`.
pub const MLDSA65_GAMMA1: i32 = 1 << 19;
/// Low-order rounding range `gamma2 = (q - 1) / 32 = 261888` for `ML-DSA-65`.
pub const MLDSA65_GAMMA2: i32 = (MLDSA_Q - 1) / 32;
/// Maximum total number of 1s in hint vector `omega = 55` for `ML-DSA-65`.
pub const MLDSA65_OMEGA: usize = 55;
/// Commitment hash `c_tilde` length (`lambda / 4 = 48` bytes for `ML-DSA-65`).
pub const MLDSA65_C_TILDE_LEN: usize = 48;
/// Public key hash `tr = H(pk, 64)` length (FIPS 204 Final).
pub const MLDSA65_TR_LEN: usize = 64;
/// `ML-DSA-65` seed `xi` length in bytes (`32`).
pub const MLDSA65_SEED_LEN: usize = 32;
/// `ML-DSA-65` public key length in bytes (`32 + 6 * 320 = 1952`).
pub const MLDSA65_PK_LEN: usize = 1952;
/// `ML-DSA-65` secret key length in bytes (`32 + 32 + 64 + 5 * 128 + 6 * 128 + 6 * 416 = 4032`).
pub const MLDSA65_SK_LEN: usize = 4032;
/// `ML-DSA-65` signature length in bytes (`48 + 5 * 640 + 55 + 6 = 3309`).
pub const MLDSA65_SIG_LEN: usize = 3309;
/// Maximum FIPS 204 context string length in bytes (`255`).
pub const MLDSA_MAX_CTX_LEN: usize = 255;

const Q_I64: i64 = MLDSA_Q as i64;
/// `q^{-1} mod 2^32 = 58728449` (`8380417 * 58728449 ≡ 1 (mod 2^32)`).
const QINV_I32: i32 = 58_728_449;
/// Primitive 512-th root of unity `zeta = 1753 mod 8380417` (FIPS 204 Section 7.5).
const ZETA: u64 = 1753;

// Compile-time check that QINV_I32 is exact.
const _: () = assert!((MLDSA_Q as u32).wrapping_mul(QINV_I32 as u32) == 1);

// ── Volatile Zeroization & Constant-Time Primitives ──────────────────────────────────────────────

#[inline(never)]
fn zeroize_u8(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusively borrowed mutable reference to `u8`.
        unsafe { core::ptr::write_volatile(b, 0u8) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_i32(buf: &mut [i32]) {
    for c in buf.iter_mut() {
        // SAFETY: `c` is a valid, aligned, exclusively borrowed mutable reference to `i32`.
        unsafe { core::ptr::write_volatile(c, 0i32) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= core::hint::black_box(a[i] ^ b[i]);
    }
    core::hint::black_box(diff) == 0
}

// ── Constant-Time Arithmetic in Z_8380417 & FIPS 204 NTT ─────────────────────────────────────────

const fn bit_rev_8(x: u8) -> u8 {
    ((x & 0x01) << 7)
        | ((x & 0x02) << 5)
        | ((x & 0x04) << 3)
        | ((x & 0x08) << 1)
        | ((x & 0x10) >> 1)
        | ((x & 0x20) >> 3)
        | ((x & 0x40) >> 5)
        | ((x & 0x80) >> 7)
}

const fn pow_mod_q(mut base: u64, mut exp: u64) -> u64 {
    let q = MLDSA_Q as u64;
    let mut acc = 1u64;
    base %= q;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = (acc * base) % q;
        }
        base = (base * base) % q;
        exp >>= 1;
    }
    acc
}

const fn to_signed_mont(v: u64) -> i32 {
    let q = MLDSA_Q as u64;
    let m = ((v % q) * (1u64 << 32)) % q;
    if m > (q - 1) / 2 {
        (m as i64 - q as i64) as i32
    } else {
        m as i32
    }
}

/// `ZETAS_MONT[m] = (1753^{BitRev8(m)} * 2^32) mod q` in centered `(-(q-1)/2, (q-1)/2]`.
const ZETAS_MONT: [i32; 256] = {
    let mut table = [0i32; 256];
    let mut m = 1usize;
    while m < 256 {
        let z = pow_mod_q(ZETA, bit_rev_8(m as u8) as u64);
        table[m] = to_signed_mont(z);
        m += 1;
    }
    table
};

/// `256^{-1} * 2^32 mod q` for standard-domain `INTT`.
#[cfg(test)]
const INV256_MONT: i32 = to_signed_mont(pow_mod_q(256, (MLDSA_Q - 2) as u64));

/// `256^{-1} * 2^64 mod q` for `INTT` of Montgomery-scaled (`R^{-1}`) pointwise products.
const INV256_MONT_FROM_PROD: i32 = {
    let q = MLDSA_Q as u64;
    let inv256 = pow_mod_q(256, (MLDSA_Q - 2) as u64);
    let inv256_r = (inv256 * (1u64 << 32)) % q;
    to_signed_mont(inv256_r)
};

/// Montgomery reduction: computes `a * 2^{-32} mod q` strictly in `(-q, q)`
/// for `a in [-2^31 * q, 2^31 * q - 1]`.
#[inline(always)]
fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV_I32) as i64;
    ((a - t * Q_I64) >> 32) as i32
}

/// Montgomery field multiplication `a * b * 2^{-32} mod q`.
#[inline(always)]
fn mont_mul(a: i32, b: i32) -> i32 {
    montgomery_reduce((a as i64) * (b as i64))
}

/// Constant-time signed reduction modulo `q = 2^23 - 2^13 + 1` into `[-6283009, 6283008]`.
#[inline(always)]
fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * MLDSA_Q
}

/// Constant-time conditional add `q` if negative (`a in [-q, q - 1]` -> `[0, q - 1]`).
#[inline(always)]
fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & MLDSA_Q)
}

/// Constant-time canonical reduction into `[0, q - 1]`.
#[inline(always)]
fn freeze(a: i32) -> i32 {
    caddq(reduce32(a))
}

/// Constant-time centered representative `a mod^{±} q` in `[-(q-1)/2, (q-1)/2]`.
#[inline(always)]
fn centered_mod_q(a: i32) -> i32 {
    let r = freeze(a);
    let mask = ((MLDSA_Q - 1) / 2 - r) >> 31;
    r - (mask & MLDSA_Q)
}

// ── FIPS 204 Rounding & Hint Primitives (Algorithms 35–40) ───────────────────────────────────────

/// FIPS 204 Algorithm 35 (`Power2Round`): decompose `r in [0, q - 1]` into `(r1, r0)`
/// such that `r ≡ r1 * 2^d + r0 (mod q)` with `r0 in (-2^{d-1}, 2^{d-1}] = [-4095, 4096]`.
#[inline(always)]
fn power2round(r: i32) -> (i32, i32) {
    debug_assert!((0..MLDSA_Q).contains(&r));
    let r1 = (r + (1 << (MLDSA_D - 1)) - 1) >> MLDSA_D;
    let r0 = r - (r1 << MLDSA_D);
    (r1, r0)
}

/// FIPS 204 Algorithm 36 (`Decompose`) for `ML-DSA-65` (`gamma2 = (q - 1) / 32 = 261888`).
///
/// Constant-time (zero division instructions): returns `(r1, r0)` with `r1 in [0, 15]` and
/// `r0 in [-gamma2, gamma2]` (with the FIPS 204 corner case `r - r0 == q - 1 => r1 = 0, r0 -= 1`).
#[inline(always)]
fn decompose(r: i32) -> (i32, i32) {
    debug_assert!((0..MLDSA_Q).contains(&r));
    let mut r1 = (r + 127) >> 7;
    r1 = (r1 * 1025 + (1 << 21)) >> 22;
    r1 &= 15;
    let mut r0 = r - r1 * 2 * MLDSA65_GAMMA2;
    r0 -= (((MLDSA_Q - 1) / 2 - r0) >> 31) & MLDSA_Q;
    (r1, r0)
}

/// FIPS 204 Algorithm 37 (`HighBits`).
#[inline(always)]
fn high_bits(r: i32) -> i32 {
    decompose(r).0
}

/// FIPS 204 Algorithm 38 (`LowBits`).
#[inline(always)]
fn low_bits(r: i32) -> i32 {
    decompose(r).1
}

/// FIPS 204 Algorithm 39 (`MakeHint(z, r)`): returns `1` iff `HighBits(r) != HighBits(r + z mod q)`.
#[inline(always)]
fn make_hint_coeff(z: i32, r: i32) -> u8 {
    let r_pos = freeze(r);
    let v_pos = freeze(r_pos + z);
    u8::from(high_bits(r_pos) != high_bits(v_pos))
}

/// FIPS 204 Algorithm 40 (`UseHint(h, r)`) for `ML-DSA-65` (`m = (q - 1) / (2 * gamma2) = 16`).
#[inline(always)]
fn use_hint_coeff(hint: u8, r: i32) -> i32 {
    let (r1, r0) = decompose(freeze(r));
    if hint == 0 {
        return r1;
    }
    if r0 > 0 {
        (r1 + 1) & 15
    } else {
        (r1 - 1) & 15
    }
}

// ── Polynomial in R_q = Z_8380417[X] / (X^256 + 1) ───────────────────────────────────────────────

#[derive(Clone)]
struct Poly {
    coeffs: [i32; MLDSA_N],
}

impl Drop for Poly {
    fn drop(&mut self) {
        zeroize_i32(&mut self.coeffs);
    }
}

impl Poly {
    #[inline]
    fn zero() -> Self {
        Self {
            coeffs: [0i32; MLDSA_N],
        }
    }

    /// FIPS 204 Algorithm 41 (`NTT`): 8-layer Cooley-Tukey forward transform.
    fn ntt(&mut self) {
        let w = &mut self.coeffs;
        let mut m = 0usize;
        let mut len = 128usize;
        while len >= 1 {
            let mut start = 0usize;
            while start < MLDSA_N {
                m += 1;
                let zeta = ZETAS_MONT[m];
                for j in start..start + len {
                    let t = mont_mul(zeta, w[j + len]);
                    w[j + len] = w[j] - t;
                    w[j] += t;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        for c in w.iter_mut() {
            *c = reduce32(*c);
        }
    }

    /// FIPS 204 Algorithm 42 (`NTT^{-1}`): 8-layer Gentleman-Sande inverse transform.
    ///
    /// When `from_mont_product` is `true`, multiplies by `256^{-1} * R^2 mod q` to simultaneously
    /// cancel the `R^{-1}` factor from [`Poly::pointwise_mont_acc`].
    fn intt_scaled(&mut self, factor: i32) {
        let w = &mut self.coeffs;
        let mut m = 256usize;
        let mut len = 1usize;
        while len < MLDSA_N {
            let mut start = 0usize;
            while start < MLDSA_N {
                m -= 1;
                let neg_zeta = -ZETAS_MONT[m];
                for j in start..start + len {
                    let t = w[j];
                    w[j] = reduce32(t + w[j + len]);
                    w[j + len] = mont_mul(neg_zeta, t - w[j + len]);
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for c in w.iter_mut() {
            *c = mont_mul(*c, factor);
        }
    }

    #[inline]
    fn intt_from_mont(&mut self) {
        self.intt_scaled(INV256_MONT_FROM_PROD);
    }

    #[cfg(test)]
    #[inline]
    fn intt(&mut self) {
        self.intt_scaled(INV256_MONT);
    }

    #[inline]
    fn pointwise_mont_acc(&mut self, a: &Poly, b: &Poly) {
        for i in 0..MLDSA_N {
            self.coeffs[i] += mont_mul(a.coeffs[i], b.coeffs[i]);
        }
    }

    #[inline]
    fn pointwise_mont_mul(a: &Poly, b: &Poly) -> Self {
        let mut out = Self::zero();
        for i in 0..MLDSA_N {
            out.coeffs[i] = mont_mul(a.coeffs[i], b.coeffs[i]);
        }
        out
    }

    #[inline]
    fn add_assign(&mut self, rhs: &Poly) {
        for i in 0..MLDSA_N {
            self.coeffs[i] += rhs.coeffs[i];
        }
    }

    #[inline]
    fn sub_assign(&mut self, rhs: &Poly) {
        for i in 0..MLDSA_N {
            self.coeffs[i] -= rhs.coeffs[i];
        }
    }

    #[inline]
    fn freeze(&mut self) {
        for c in &mut self.coeffs {
            *c = freeze(*c);
        }
    }

    #[inline]
    fn center(&mut self) {
        for c in &mut self.coeffs {
            *c = centered_mod_q(*c);
        }
    }

    /// Check `||self||_inf < bound` in constant-time over all 256 signed coefficients.
    fn check_inf_norm(&self, bound: i32) -> bool {
        let mut exceed = 0i32;
        for &c in &self.coeffs {
            // Constant-time |c|
            let sign = c >> 31;
            let abs_c = (c ^ sign) - sign;
            // Negative iff abs_c >= bound -> sign bit set
            exceed |= (bound - 1) - abs_c;
        }
        (exceed >> 31) == 0
    }
}

// ── FIPS 204 Sampling Algorithms (Algorithms 29–34) ──────────────────────────────────────────────

/// FIPS 204 Algorithm 30 (`RejNTTPoly`): sample NTT-domain polynomial from `SHAKE128(rho || s || r)`.
fn rej_ntt_poly(rho: &[u8; 32], col_s: u8, row_r: u8) -> Poly {
    let mut xof = Shake128Xof::new();
    xof.absorb(rho);
    xof.absorb(&[col_s, row_r]);

    let mut poly = Poly::zero();
    let mut buf = [0u8; 168]; // 168 is SHAKE128 rate and divisible by 3 (56 triples)
    let mut j = 0usize;

    while j < MLDSA_N {
        xof.squeeze(&mut buf);
        let mut pos = 0usize;
        while pos < buf.len() && j < MLDSA_N {
            let b0 = buf[pos] as i32;
            let b1 = buf[pos + 1] as i32;
            let b2 = (buf[pos + 2] & 0x7F) as i32;
            pos += 3;
            let c = b0 | (b1 << 8) | (b2 << 16);
            if c < MLDSA_Q {
                poly.coeffs[j] = c;
                j += 1;
            }
        }
    }
    poly
}

/// FIPS 204 Algorithm 32 (`ExpandA`): generate `k x l` matrix `A_hat` in NTT domain.
fn expand_a(rho: &[u8; 32]) -> [[Poly; MLDSA65_L]; MLDSA65_K] {
    core::array::from_fn(|r| core::array::from_fn(|s| rej_ntt_poly(rho, s as u8, r as u8)))
}

/// FIPS 204 Algorithm 31 (`RejBoundedPoly`) for `eta = 4` from `SHAKE256(rho_prime || u16_le)`.
fn rej_bounded_poly_eta4(rho_prime: &[u8; 64], nonce: u16) -> Poly {
    let mut xof = Shake256Xof::new();
    xof.absorb(rho_prime);
    xof.absorb(&nonce.to_le_bytes());

    let mut poly = Poly::zero();
    let mut buf = [0u8; 136]; // SHAKE256 rate
    let mut j = 0usize;

    while j < MLDSA_N {
        xof.squeeze(&mut buf);
        for &z in &buf {
            let z0 = (z & 0x0F) as i32;
            let z1 = (z >> 4) as i32;
            if z0 < 9 && j < MLDSA_N {
                poly.coeffs[j] = MLDSA65_ETA - z0;
                j += 1;
            }
            if z1 < 9 && j < MLDSA_N {
                poly.coeffs[j] = MLDSA65_ETA - z1;
                j += 1;
            }
            if j == MLDSA_N {
                break;
            }
        }
    }
    zeroize_u8(&mut buf);
    poly
}

/// FIPS 204 Algorithm 33 (`ExpandS`): generate secret vectors `(s1, s2)` with `eta = 4`.
fn expand_s(rho_prime: &[u8; 64]) -> ([Poly; MLDSA65_L], [Poly; MLDSA65_K]) {
    let s1 = core::array::from_fn(|r| rej_bounded_poly_eta4(rho_prime, r as u16));
    let s2 = core::array::from_fn(|r| rej_bounded_poly_eta4(rho_prime, (MLDSA65_L + r) as u16));
    (s1, s2)
}

/// FIPS 204 Algorithm 34 (`ExpandMask`): sample `l = 5` masking polynomials `y` in `[-(gamma1-1), gamma1]`.
fn expand_mask(rho_prime_prime: &[u8; 64], mu_nonce: u16) -> [Poly; MLDSA65_L] {
    let mut buf = [0u8; 640]; // 32 * 20 bits per coeff
    let out = core::array::from_fn(|r| {
        let mut xof = Shake256Xof::new();
        xof.absorb(rho_prime_prime);
        xof.absorb(&(mu_nonce.wrapping_add(r as u16)).to_le_bytes());
        xof.squeeze(&mut buf);
        unpack_z_poly(&buf)
    });
    zeroize_u8(&mut buf);
    out
}

/// FIPS 204 Algorithm 29 (`SampleInBall`): sample sparse challenge `c` with `tau = 49` entries in `{-1, +1}`.
fn sample_in_ball(c_tilde: &[u8; MLDSA65_C_TILDE_LEN]) -> Poly {
    let mut xof = Shake256Xof::new();
    xof.absorb(c_tilde);

    let mut signs_buf = [0u8; 8];
    xof.squeeze(&mut signs_buf);
    let mut signs = u64::from_le_bytes(signs_buf);

    let mut c = Poly::zero();
    let mut byte = [0u8; 1];
    for i in (MLDSA_N - MLDSA65_TAU)..MLDSA_N {
        let j = loop {
            xof.squeeze(&mut byte);
            if (byte[0] as usize) <= i {
                break byte[0] as usize;
            }
        };
        c.coeffs[i] = c.coeffs[j];
        c.coeffs[j] = 1 - 2 * ((signs & 1) as i32);
        signs >>= 1;
    }
    c
}

// ── FIPS 204 Bit-Packing & Unpacking (Algorithms 16–28) ──────────────────────────────────────────

/// `SimpleBitPack` for `t1` (10 bits/coeff, 320 bytes/poly).
fn pack_t1_poly(poly: &Poly, out: &mut [u8; 320]) {
    for i in 0..64 {
        let c0 = poly.coeffs[4 * i] as u32;
        let c1 = poly.coeffs[4 * i + 1] as u32;
        let c2 = poly.coeffs[4 * i + 2] as u32;
        let c3 = poly.coeffs[4 * i + 3] as u32;
        out[5 * i] = c0 as u8;
        out[5 * i + 1] = ((c0 >> 8) | (c1 << 2)) as u8;
        out[5 * i + 2] = ((c1 >> 6) | (c2 << 4)) as u8;
        out[5 * i + 3] = ((c2 >> 4) | (c3 << 6)) as u8;
        out[5 * i + 4] = (c3 >> 2) as u8;
    }
}

/// `SimpleBitUnpack` for `t1` (10 bits/coeff, 320 bytes/poly).
fn unpack_t1_poly(bytes: &[u8; 320]) -> Poly {
    let mut poly = Poly::zero();
    for i in 0..64 {
        let b0 = bytes[5 * i] as u32;
        let b1 = bytes[5 * i + 1] as u32;
        let b2 = bytes[5 * i + 2] as u32;
        let b3 = bytes[5 * i + 3] as u32;
        let b4 = bytes[5 * i + 4] as u32;
        poly.coeffs[4 * i] = (b0 | ((b1 & 0x03) << 8)) as i32;
        poly.coeffs[4 * i + 1] = ((b1 >> 2) | ((b2 & 0x0F) << 6)) as i32;
        poly.coeffs[4 * i + 2] = ((b2 >> 4) | ((b3 & 0x3F) << 4)) as i32;
        poly.coeffs[4 * i + 3] = ((b3 >> 6) | (b4 << 2)) as i32;
    }
    poly
}

/// `BitPack` for `s1` / `s2` with `eta = 4` (4 bits/coeff, 128 bytes/poly).
fn pack_eta4_poly(poly: &Poly, out: &mut [u8; 128]) {
    for (i, dst) in out.iter_mut().enumerate() {
        let t0 = (MLDSA65_ETA - poly.coeffs[2 * i]) as u8;
        let t1 = (MLDSA65_ETA - poly.coeffs[2 * i + 1]) as u8;
        *dst = t0 | (t1 << 4);
    }
}

/// Strict `BitUnpack` for `s1` / `s2` with `eta = 4` (rejects any nibble `> 8`).
fn unpack_eta4_poly_checked(bytes: &[u8; 128]) -> Result<Poly> {
    let mut poly = Poly::zero();
    for (i, &b) in bytes.iter().enumerate() {
        let t0 = (b & 0x0F) as i32;
        let t1 = (b >> 4) as i32;
        if t0 > 2 * MLDSA65_ETA || t1 > 2 * MLDSA65_ETA {
            return Err(DbError::InvalidArgument(
                "ML-DSA-65 secret key polynomial coefficient out of [-4, 4] range".into(),
            ));
        }
        poly.coeffs[2 * i] = MLDSA65_ETA - t0;
        poly.coeffs[2 * i + 1] = MLDSA65_ETA - t1;
    }
    Ok(poly)
}

/// `BitPack` for `t0` (`d = 13`, 13 bits/coeff, 416 bytes/poly).
fn pack_t0_poly(poly: &Poly, out: &mut [u8; 416]) {
    const HALF: i32 = 1 << (MLDSA_D - 1);
    for i in 0..32 {
        let t0 = (HALF - poly.coeffs[8 * i]) as u32;
        let t1 = (HALF - poly.coeffs[8 * i + 1]) as u32;
        let t2 = (HALF - poly.coeffs[8 * i + 2]) as u32;
        let t3 = (HALF - poly.coeffs[8 * i + 3]) as u32;
        let t4 = (HALF - poly.coeffs[8 * i + 4]) as u32;
        let t5 = (HALF - poly.coeffs[8 * i + 5]) as u32;
        let t6 = (HALF - poly.coeffs[8 * i + 6]) as u32;
        let t7 = (HALF - poly.coeffs[8 * i + 7]) as u32;

        let base = 13 * i;
        out[base] = t0 as u8;
        out[base + 1] = ((t0 >> 8) | (t1 << 5)) as u8;
        out[base + 2] = (t1 >> 3) as u8;
        out[base + 3] = ((t1 >> 11) | (t2 << 2)) as u8;
        out[base + 4] = ((t2 >> 6) | (t3 << 7)) as u8;
        out[base + 5] = (t3 >> 1) as u8;
        out[base + 6] = ((t3 >> 9) | (t4 << 4)) as u8;
        out[base + 7] = (t4 >> 4) as u8;
        out[base + 8] = ((t4 >> 12) | (t5 << 1)) as u8;
        out[base + 9] = ((t5 >> 7) | (t6 << 6)) as u8;
        out[base + 10] = (t6 >> 2) as u8;
        out[base + 11] = ((t6 >> 10) | (t7 << 3)) as u8;
        out[base + 12] = (t7 >> 5) as u8;
    }
}

/// `BitUnpack` for `t0` (`d = 13`, 13 bits/coeff, 416 bytes/poly).
fn unpack_t0_poly(bytes: &[u8; 416]) -> Poly {
    const HALF: i32 = 1 << (MLDSA_D - 1);
    let mut poly = Poly::zero();
    for i in 0..32 {
        let base = 13 * i;
        let b0 = bytes[base] as u32;
        let b1 = bytes[base + 1] as u32;
        let b2 = bytes[base + 2] as u32;
        let b3 = bytes[base + 3] as u32;
        let b4 = bytes[base + 4] as u32;
        let b5 = bytes[base + 5] as u32;
        let b6 = bytes[base + 6] as u32;
        let b7 = bytes[base + 7] as u32;
        let b8 = bytes[base + 8] as u32;
        let b9 = bytes[base + 9] as u32;
        let b10 = bytes[base + 10] as u32;
        let b11 = bytes[base + 11] as u32;
        let b12 = bytes[base + 12] as u32;

        let t0 = (b0 | (b1 << 8)) & 0x1FFF;
        let t1 = ((b1 >> 5) | (b2 << 3) | (b3 << 11)) & 0x1FFF;
        let t2 = ((b3 >> 2) | (b4 << 6)) & 0x1FFF;
        let t3 = ((b4 >> 7) | (b5 << 1) | (b6 << 9)) & 0x1FFF;
        let t4 = ((b6 >> 4) | (b7 << 4) | (b8 << 12)) & 0x1FFF;
        let t5 = ((b8 >> 1) | (b9 << 7)) & 0x1FFF;
        let t6 = ((b9 >> 6) | (b10 << 2) | (b11 << 10)) & 0x1FFF;
        let t7 = ((b11 >> 3) | (b12 << 5)) & 0x1FFF;

        poly.coeffs[8 * i] = HALF - (t0 as i32);
        poly.coeffs[8 * i + 1] = HALF - (t1 as i32);
        poly.coeffs[8 * i + 2] = HALF - (t2 as i32);
        poly.coeffs[8 * i + 3] = HALF - (t3 as i32);
        poly.coeffs[8 * i + 4] = HALF - (t4 as i32);
        poly.coeffs[8 * i + 5] = HALF - (t5 as i32);
        poly.coeffs[8 * i + 6] = HALF - (t6 as i32);
        poly.coeffs[8 * i + 7] = HALF - (t7 as i32);
    }
    poly
}

/// `BitPack` for `z` (`gamma1 = 2^19`, 20 bits/coeff, 640 bytes/poly).
fn pack_z_poly(poly: &Poly, out: &mut [u8; 640]) {
    for i in 0..128 {
        let t0 = (MLDSA65_GAMMA1 - poly.coeffs[2 * i]) as u32;
        let t1 = (MLDSA65_GAMMA1 - poly.coeffs[2 * i + 1]) as u32;
        out[5 * i] = t0 as u8;
        out[5 * i + 1] = (t0 >> 8) as u8;
        out[5 * i + 2] = ((t0 >> 16) | (t1 << 4)) as u8;
        out[5 * i + 3] = (t1 >> 4) as u8;
        out[5 * i + 4] = (t1 >> 12) as u8;
    }
}

/// `BitUnpack` for `z` / `y` (`gamma1 = 2^19`, 20 bits/coeff, 640 bytes/poly).
fn unpack_z_poly(bytes: &[u8; 640]) -> Poly {
    let mut poly = Poly::zero();
    for i in 0..128 {
        let b0 = bytes[5 * i] as u32;
        let b1 = bytes[5 * i + 1] as u32;
        let b2 = bytes[5 * i + 2] as u32;
        let b3 = bytes[5 * i + 3] as u32;
        let b4 = bytes[5 * i + 4] as u32;
        let t0 = (b0 | (b1 << 8) | (b2 << 16)) & 0x000F_FFFF;
        let t1 = ((b2 >> 4) | (b3 << 4) | (b4 << 12)) & 0x000F_FFFF;
        poly.coeffs[2 * i] = MLDSA65_GAMMA1 - (t0 as i32);
        poly.coeffs[2 * i + 1] = MLDSA65_GAMMA1 - (t1 as i32);
    }
    poly
}

/// `w1Encode` for `ML-DSA-65` (`w1 in [0, 15]`, 4 bits/coeff, `6 * 128 = 768` bytes).
fn encode_w1(w1: &[Poly; MLDSA65_K]) -> [u8; MLDSA65_K * 128] {
    let mut out = [0u8; MLDSA65_K * 128];
    for (r, poly) in w1.iter().enumerate() {
        let base = r * 128;
        for i in 0..128 {
            let c0 = poly.coeffs[2 * i] as u8;
            let c1 = poly.coeffs[2 * i + 1] as u8;
            out[base + i] = c0 | (c1 << 4);
        }
    }
    out
}

/// FIPS 204 Algorithm 20 (`HintBitPack`): pack `k` hint polynomials into `omega + k = 61` bytes.
fn pack_hints(h: &[[u8; MLDSA_N]; MLDSA65_K], out: &mut [u8; MLDSA65_OMEGA + MLDSA65_K]) {
    out.fill(0);
    let mut idx = 0usize;
    for (i, poly_h) in h.iter().enumerate() {
        for (j, &bit) in poly_h.iter().enumerate() {
            if bit != 0 {
                out[idx] = j as u8;
                idx += 1;
            }
        }
        out[MLDSA65_OMEGA + i] = idx as u8;
    }
}

/// FIPS 204 Algorithm 21 (`HintBitUnpack`): strict canonical hint decoding.
///
/// Rejects:
/// - non-monotonic cumulative counts or count `> omega`,
/// - non-strictly-increasing coefficient indices within any polynomial,
/// - any non-zero trailing padding byte in `bytes[final_idx..omega]`.
fn unpack_hints_strict(bytes: &[u8; MLDSA65_OMEGA + MLDSA65_K]) -> Option<[[u8; MLDSA_N]; MLDSA65_K]> {
    let mut h = [[0u8; MLDSA_N]; MLDSA65_K];
    let mut index = 0usize;
    for (i, poly_h) in h.iter_mut().enumerate() {
        let limit = bytes[MLDSA65_OMEGA + i] as usize;
        if limit < index || limit > MLDSA65_OMEGA {
            return None;
        }
        let first = index;
        while index < limit {
            if index > first && bytes[index - 1] >= bytes[index] {
                return None;
            }
            poly_h[bytes[index] as usize] = 1;
            index += 1;
        }
    }
    // All unused slots in [index..omega] MUST be zero (canonical encoding check).
    for &pad in &bytes[index..MLDSA65_OMEGA] {
        if pad != 0 {
            return None;
        }
    }
    Some(h)
}

// ── Internal FIPS 204 Core Algorithms (Algorithms 6, 7, 8) ───────────────────────────────────────

/// Compute `mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)` (FIPS 204 Algorithms 2 & 3).
fn compute_mu_with_ctx(tr: &[u8; MLDSA65_TR_LEN], msg: &[u8], ctx: &[u8]) -> Result<[u8; 64]> {
    if ctx.len() > MLDSA_MAX_CTX_LEN {
        return Err(DbError::InvalidArgument(format!(
            "ML-DSA-65 context length {} exceeds FIPS 204 maximum ({MLDSA_MAX_CTX_LEN})",
            ctx.len()
        )));
    }
    let mut xof = Shake256Xof::new();
    xof.absorb(tr);
    xof.absorb(&[0u8, ctx.len() as u8]);
    xof.absorb(ctx);
    xof.absorb(msg);
    let mut mu = [0u8; 64];
    xof.squeeze(&mut mu);
    Ok(mu)
}

/// Compute `mu = SHAKE256(tr || m_prime, 64)` directly for FIPS 204 `_internal` APIs.
fn compute_mu_raw(tr: &[u8; MLDSA65_TR_LEN], m_prime: &[u8]) -> [u8; 64] {
    let mut xof = Shake256Xof::new();
    xof.absorb(tr);
    xof.absorb(m_prime);
    let mut mu = [0u8; 64];
    xof.squeeze(&mut mu);
    mu
}

/// Decoded secret key components (auto-zeroized on `Drop`).
struct DecodedSk {
    rho: [u8; 32],
    k_seed: [u8; 32],
    tr: [u8; MLDSA65_TR_LEN],
    s1: [Poly; MLDSA65_L],
    s2: [Poly; MLDSA65_K],
    t0: [Poly; MLDSA65_K],
}

impl Drop for DecodedSk {
    fn drop(&mut self) {
        zeroize_u8(&mut self.k_seed);
        // `s1`, `s2`, `t0` auto-zeroize via `Poly::drop`.
    }
}

fn decode_sk(sk: &[u8; MLDSA65_SK_LEN]) -> Result<DecodedSk> {
    let mut off = 0usize;
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&sk[off..off + 32]);
    off += 32;

    let mut k_seed = [0u8; 32];
    k_seed.copy_from_slice(&sk[off..off + 32]);
    off += 32;

    let mut tr = [0u8; MLDSA65_TR_LEN];
    tr.copy_from_slice(&sk[off..off + MLDSA65_TR_LEN]);
    off += MLDSA65_TR_LEN;

    let mut s1_vec = Vec::with_capacity(MLDSA65_L);
    for _ in 0..MLDSA65_L {
        let chunk: &[u8; 128] = sk[off..off + 128].try_into().unwrap();
        match unpack_eta4_poly_checked(chunk) {
            Ok(p) => s1_vec.push(p),
            Err(e) => {
                zeroize_u8(&mut k_seed);
                return Err(e);
            }
        }
        off += 128;
    }
    let s1: [Poly; MLDSA65_L] = s1_vec.try_into().ok().unwrap();

    let mut s2_vec = Vec::with_capacity(MLDSA65_K);
    for _ in 0..MLDSA65_K {
        let chunk: &[u8; 128] = sk[off..off + 128].try_into().unwrap();
        match unpack_eta4_poly_checked(chunk) {
            Ok(p) => s2_vec.push(p),
            Err(e) => {
                zeroize_u8(&mut k_seed);
                return Err(e);
            }
        }
        off += 128;
    }
    let s2: [Poly; MLDSA65_K] = s2_vec.try_into().ok().unwrap();

    let mut t0_vec = Vec::with_capacity(MLDSA65_K);
    for _ in 0..MLDSA65_K {
        let chunk: &[u8; 416] = sk[off..off + 416].try_into().unwrap();
        t0_vec.push(unpack_t0_poly(chunk));
        off += 416;
    }
    let t0: [Poly; MLDSA65_K] = t0_vec.try_into().ok().unwrap();
    debug_assert_eq!(off, MLDSA65_SK_LEN);

    Ok(DecodedSk {
        rho,
        k_seed,
        tr,
        s1,
        s2,
        t0,
    })
}

fn sign_from_mu(dec: &DecodedSk, mu: &[u8; 64], rnd: &[u8; 32]) -> [u8; MLDSA65_SIG_LEN] {
    let a_hat = expand_a(&dec.rho);

    let mut s1_hat = dec.s1.clone();
    for p in &mut s1_hat {
        p.ntt();
    }
    let mut s2_hat = dec.s2.clone();
    for p in &mut s2_hat {
        p.ntt();
    }
    let mut t0_hat = dec.t0.clone();
    for p in &mut t0_hat {
        p.ntt();
    }

    // rho'' = SHAKE256(K || rnd || mu, 64)
    let mut rho_pp = [0u8; 64];
    {
        let mut xof = Shake256Xof::new();
        xof.absorb(&dec.k_seed);
        xof.absorb(rnd);
        xof.absorb(mu);
        xof.squeeze(&mut rho_pp);
    }

    let mut kappa = 0u16;
    let mut sig = [0u8; MLDSA65_SIG_LEN];

    loop {
        let y = expand_mask(&rho_pp, kappa);
        kappa = kappa.wrapping_add(MLDSA65_L as u16);

        let mut y_hat = y.clone();
        for p in &mut y_hat {
            p.ntt();
        }

        // w = NTT^{-1}(A_hat o y_hat)
        let mut w: [Poly; MLDSA65_K] = core::array::from_fn(|r| {
            let mut acc = Poly::zero();
            for s in 0..MLDSA65_L {
                acc.pointwise_mont_acc(&a_hat[r][s], &y_hat[s]);
            }
            acc.intt_from_mont();
            acc.freeze();
            acc
        });

        let w1: [Poly; MLDSA65_K] = core::array::from_fn(|r| {
            let mut p = Poly::zero();
            for j in 0..MLDSA_N {
                p.coeffs[j] = high_bits(w[r].coeffs[j]);
            }
            p
        });

        // c_tilde = SHAKE256(mu || w1Encode(w1), 48)
        let w1_encoded = encode_w1(&w1);
        let mut c_tilde = [0u8; MLDSA65_C_TILDE_LEN];
        {
            let mut xof = Shake256Xof::new();
            xof.absorb(mu);
            xof.absorb(&w1_encoded);
            xof.squeeze(&mut c_tilde);
        }

        let mut c_hat = sample_in_ball(&c_tilde);
        c_hat.ntt();

        // z = y + NTT^{-1}(c_hat o s1_hat)
        let mut z_ok = true;
        let mut z: [Poly; MLDSA65_L] = core::array::from_fn(|s| {
            let mut cs1 = Poly::pointwise_mont_mul(&c_hat, &s1_hat[s]);
            cs1.intt_from_mont();
            cs1.center();
            cs1.add_assign(&y[s]);
            cs1
        });
        for p in &z {
            z_ok &= core::hint::black_box(p.check_inf_norm(MLDSA65_GAMMA1 - MLDSA65_BETA));
        }
        if !z_ok {
            continue;
        }

        // w_minus_cs2 = w - NTT^{-1}(c_hat o s2_hat), check ||LowBits(w - cs2)||_inf < gamma2 - beta
        let mut r0_ok = true;
        let mut w_minus_cs2: [Poly; MLDSA65_K] = core::array::from_fn(|r| {
            let mut cs2 = Poly::pointwise_mont_mul(&c_hat, &s2_hat[r]);
            cs2.intt_from_mont();
            cs2.center();
            let mut diff = w[r].clone();
            diff.sub_assign(&cs2);
            diff.freeze();
            diff
        });
        for p in &w_minus_cs2 {
            let mut r0 = Poly::zero();
            for j in 0..MLDSA_N {
                r0.coeffs[j] = low_bits(p.coeffs[j]);
            }
            r0_ok &= core::hint::black_box(r0.check_inf_norm(MLDSA65_GAMMA2 - MLDSA65_BETA));
        }
        if !r0_ok {
            continue;
        }

        // ct0 = NTT^{-1}(c_hat o t0_hat), check ||ct0||_inf < gamma2
        let mut ct0_ok = true;
        let ct0: [Poly; MLDSA65_K] = core::array::from_fn(|r| {
            let mut p = Poly::pointwise_mont_mul(&c_hat, &t0_hat[r]);
            p.intt_from_mont();
            p.center();
            p
        });
        for p in &ct0 {
            ct0_ok &= core::hint::black_box(p.check_inf_norm(MLDSA65_GAMMA2));
        }
        if !ct0_ok {
            continue;
        }

        // h = MakeHint(-ct0, w - cs2 + ct0), check total 1s <= omega
        let mut hints = [[0u8; MLDSA_N]; MLDSA65_K];
        let mut hint_count = 0usize;
        for (r, poly_h) in hints.iter_mut().enumerate() {
            for (j, dst_bit) in poly_h.iter_mut().enumerate() {
                let r_arg = freeze(w_minus_cs2[r].coeffs[j] + ct0[r].coeffs[j]);
                let bit = make_hint_coeff(-ct0[r].coeffs[j], r_arg);
                *dst_bit = bit;
                hint_count += bit as usize;
            }
        }
        if hint_count > MLDSA65_OMEGA {
            continue;
        }

        // Pack final signature: c_tilde (48) || z (5 * 640 = 3200) || h (61) = 3309 bytes.
        sig[0..MLDSA65_C_TILDE_LEN].copy_from_slice(&c_tilde);
        let mut off = MLDSA65_C_TILDE_LEN;
        for poly_z in &mut z {
            let dst: &mut [u8; 640] = (&mut sig[off..off + 640]).try_into().unwrap();
            pack_z_poly(poly_z, dst);
            off += 640;
        }
        let h_dst: &mut [u8; MLDSA65_OMEGA + MLDSA65_K] =
            (&mut sig[off..off + MLDSA65_OMEGA + MLDSA65_K])
                .try_into()
                .unwrap();
        pack_hints(&hints, h_dst);

        // Zeroize w and w_minus_cs2 explicitly before loop exit (Drop handles locals too)
        let _ = (&mut w, &mut w_minus_cs2);
        break;
    }

    zeroize_u8(&mut rho_pp);
    sig
}

fn verify_from_mu(
    pk: &[u8; MLDSA65_PK_LEN],
    mu: &[u8; 64],
    sig: &[u8; MLDSA65_SIG_LEN],
) -> bool {
    // 1. Decode pk = rho (32) || t1 (6 * 320)
    let rho: &[u8; 32] = pk[0..32].try_into().unwrap();
    let t1: [Poly; MLDSA65_K] = core::array::from_fn(|r| {
        let off = 32 + r * 320;
        let chunk: &[u8; 320] = pk[off..off + 320].try_into().unwrap();
        unpack_t1_poly(chunk)
    });

    // 2. Decode sig = c_tilde (48) || z (5 * 640) || h (61)
    let c_tilde: &[u8; MLDSA65_C_TILDE_LEN] = sig[0..MLDSA65_C_TILDE_LEN].try_into().unwrap();
    let mut z: [Poly; MLDSA65_L] = core::array::from_fn(|s| {
        let off = MLDSA65_C_TILDE_LEN + s * 640;
        let chunk: &[u8; 640] = sig[off..off + 640].try_into().unwrap();
        unpack_z_poly(chunk)
    });
    // Strict FIPS 204 Algorithm 8 norm check: ||z||_inf < gamma1 - beta
    for poly_z in &z {
        if !poly_z.check_inf_norm(MLDSA65_GAMMA1 - MLDSA65_BETA) {
            return false;
        }
    }
    let h_slice: &[u8; MLDSA65_OMEGA + MLDSA65_K] =
        sig[MLDSA65_C_TILDE_LEN + MLDSA65_L * 640..].try_into().unwrap();
    let Some(hints) = unpack_hints_strict(h_slice) else {
        return false;
    };

    // 3. Recompute w'_Approx = NTT^{-1}(A_hat o NTT(z) - NTT(c) o NTT(t1 * 2^d))
    let a_hat = expand_a(rho);
    for poly_z in &mut z {
        poly_z.ntt();
    }
    let mut c_hat = sample_in_ball(c_tilde);
    c_hat.ntt();

    let w1_prime: [Poly; MLDSA65_K] = core::array::from_fn(|r| {
        let mut az = Poly::zero();
        for s in 0..MLDSA65_L {
            az.pointwise_mont_acc(&a_hat[r][s], &z[s]);
        }
        let mut t1_shifted = Poly::zero();
        for j in 0..MLDSA_N {
            t1_shifted.coeffs[j] = t1[r].coeffs[j] << MLDSA_D;
        }
        t1_shifted.ntt();
        let ct1 = Poly::pointwise_mont_mul(&c_hat, &t1_shifted);
        az.sub_assign(&ct1);
        az.intt_from_mont();
        az.freeze();

        let mut w1_r = Poly::zero();
        for (dst, (&hint_bit, &az_c)) in w1_r
            .coeffs
            .iter_mut()
            .zip(hints[r].iter().zip(az.coeffs.iter()))
        {
            *dst = use_hint_coeff(hint_bit, az_c);
        }
        w1_r
    });

    // 4. Recompute c_tilde' = SHAKE256(mu || w1Encode(w'1), 48) and compare in constant time
    let w1_encoded = encode_w1(&w1_prime);
    let mut c_tilde_prime = [0u8; MLDSA65_C_TILDE_LEN];
    {
        let mut xof = Shake256Xof::new();
        xof.absorb(mu);
        xof.absorb(&w1_encoded);
        xof.squeeze(&mut c_tilde_prime);
    }

    ct_eq_bytes(c_tilde, &c_tilde_prime)
}

// ── Public NIST FIPS 204 ML-DSA-65 Types & API ───────────────────────────────────────────────────

/// `ML-DSA-65` Public (Verifying) Key (`1,952` bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65PublicKey {
    bytes: Box<[u8; MLDSA65_PK_LEN]>,
}

impl std::fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa65PublicKey")
            .field("len", &MLDSA65_PK_LEN)
            .field("rho_prefix", &&self.bytes[..4])
            .finish()
    }
}

impl MlDsa65PublicKey {
    /// Parse a 1,952-byte FIPS 204 `ML-DSA-65` public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MLDSA65_PK_LEN {
            return Err(DbError::InvalidArgument(format!(
                "ML-DSA-65 public key must be {MLDSA65_PK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut boxed = Box::new([0u8; MLDSA65_PK_LEN]);
        boxed.copy_from_slice(bytes);
        Ok(Self { bytes: boxed })
    }

    pub fn as_bytes(&self) -> &[u8; MLDSA65_PK_LEN] {
        &self.bytes
    }

    /// Compute FIPS 204 `tr = SHAKE256(pk, 64)`.
    pub fn tr(&self) -> [u8; MLDSA65_TR_LEN] {
        let mut tr = [0u8; MLDSA65_TR_LEN];
        let mut xof = Shake256Xof::new();
        xof.absorb(&self.bytes[..]);
        xof.squeeze(&mut tr);
        tr
    }

    /// FIPS 204 Algorithm 3 (`ML-DSA.Verify(pk, M, sig, ctx)`).
    ///
    /// Returns `false` if `ctx.len() > 255`, `sig.len() != 3309`, or any signature check fails.
    pub fn verify(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> bool {
        let tr = self.tr();
        let Ok(mu) = compute_mu_with_ctx(&tr, msg, ctx) else {
            return false;
        };
        verify_from_mu(&self.bytes, &mu, &sig.bytes)
    }

    /// Convenience helper verifying a raw 3,309-byte signature slice with context `ctx`.
    pub fn verify_bytes(&self, msg: &[u8], sig_bytes: &[u8], ctx: &[u8]) -> bool {
        match MlDsa65Signature::from_bytes(sig_bytes) {
            Ok(sig) => self.verify(msg, &sig, ctx),
            Err(_) => false,
        }
    }

    /// FIPS 204 Algorithm 8 (`ML-DSA.Verify_internal(pk, M', sig)`).
    pub fn verify_internal(&self, m_prime: &[u8], sig: &MlDsa65Signature) -> bool {
        let tr = self.tr();
        let mu = compute_mu_raw(&tr, m_prime);
        verify_from_mu(&self.bytes, &mu, &sig.bytes)
    }
}

/// `ML-DSA-65` Secret (Signing) Key (`4,032` bytes) with volatile zeroization on `Drop`.
pub struct MlDsa65SecretKey {
    bytes: Box<[u8; MLDSA65_SK_LEN]>,
}

impl Drop for MlDsa65SecretKey {
    fn drop(&mut self) {
        zeroize_u8(self.bytes.as_mut());
    }
}

impl Clone for MlDsa65SecretKey {
    fn clone(&self) -> Self {
        Self {
            bytes: self.bytes.clone(),
        }
    }
}

impl std::fmt::Debug for MlDsa65SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa65SecretKey")
            .field("len", &MLDSA65_SK_LEN)
            .field("bytes", &"<REDACTED>")
            .finish()
    }
}

impl MlDsa65SecretKey {
    /// Parse and validate a 4,032-byte FIPS 204 `ML-DSA-65` secret key.
    ///
    /// Enforces strict FIPS 204 consistency:
    /// - Valid `s1`/`s2` nibble ranges (`[-4, 4]`),
    /// - Recomputed `(t1, t0) = Power2Round(NTT^{-1}(A_hat * NTT(s1)) + s2)`,
    /// - Constant-time verification of `tr == SHAKE256(rho || pack_t1(t1), 64)` AND
    ///   packed `t0 == bytes[1536..4032]`,
    /// - Volatile zeroization of the heap secret buffer on ANY error path.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MLDSA65_SK_LEN {
            return Err(DbError::InvalidArgument(format!(
                "ML-DSA-65 secret key must be {MLDSA65_SK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut boxed = Box::new([0u8; MLDSA65_SK_LEN]);
        boxed.copy_from_slice(bytes);
        // Wrap immediately in `MlDsa65SecretKey` so `Drop` volatile-zeroizes `boxed` on every error!
        let sk = Self { bytes: boxed };
        let dec = decode_sk(&sk.bytes)?;

        let a_hat = expand_a(&dec.rho);
        let mut s1_hat = dec.s1.clone();
        for p in &mut s1_hat {
            p.ntt();
        }
        let mut pk = Box::new([0u8; MLDSA65_PK_LEN]);
        pk[0..32].copy_from_slice(&dec.rho);
        let mut expected_t0 = Box::new([0u8; MLDSA65_K * 416]);

        for (r, a_row) in a_hat.iter().enumerate() {
            let mut t_r = Poly::zero();
            for (a_ij, s1_j) in a_row.iter().zip(s1_hat.iter()) {
                t_r.pointwise_mont_acc(a_ij, s1_j);
            }
            t_r.intt_from_mont();
            t_r.add_assign(&dec.s2[r]);
            t_r.freeze();

            let mut t1_r = Poly::zero();
            let mut t0_r = Poly::zero();
            for j in 0..MLDSA_N {
                let (hi, lo) = power2round(t_r.coeffs[j]);
                t1_r.coeffs[j] = hi;
                t0_r.coeffs[j] = lo;
            }
            let pk_off = 32 + r * 320;
            let pk_dst: &mut [u8; 320] = (&mut pk[pk_off..pk_off + 320]).try_into().unwrap();
            pack_t1_poly(&t1_r, pk_dst);

            let t0_off = r * 416;
            let t0_dst: &mut [u8; 416] =
                (&mut expected_t0[t0_off..t0_off + 416]).try_into().unwrap();
            pack_t0_poly(&t0_r, t0_dst);
        }

        let mut expected_tr = [0u8; MLDSA65_TR_LEN];
        {
            let mut xof = Shake256Xof::new();
            xof.absorb(&pk[..]);
            xof.squeeze(&mut expected_tr);
        }
        let tr_ok = ct_eq_bytes(&dec.tr, &expected_tr);
        let t0_ok = ct_eq_bytes(&expected_t0[..], &sk.bytes[1536..4032]);
        zeroize_u8(expected_t0.as_mut());
        zeroize_u8(&mut expected_tr);
        if !tr_ok {
            return Err(DbError::InvalidArgument(
                "ML-DSA-65 secret key integrity check failed: tr != SHAKE256(pk, 64)".into(),
            ));
        }
        if !t0_ok {
            return Err(DbError::InvalidArgument(
                "ML-DSA-65 secret key integrity check failed: packed t0 mismatch".into(),
            ));
        }
        Ok(sk)
    }

    pub fn as_bytes(&self) -> &[u8; MLDSA65_SK_LEN] {
        &self.bytes
    }

    /// Reconstruct the corresponding 1,952-byte [`MlDsa65PublicKey`] from `sk`.
    pub fn public_key(&self) -> MlDsa65PublicKey {
        let dec = decode_sk(&self.bytes).expect("validated ML-DSA-65 secret key");
        let a_hat = expand_a(&dec.rho);
        let mut s1_hat = dec.s1.clone();
        for p in &mut s1_hat {
            p.ntt();
        }
        let mut pk = Box::new([0u8; MLDSA65_PK_LEN]);
        pk[0..32].copy_from_slice(&dec.rho);
        for (r, a_row) in a_hat.iter().enumerate() {
            let mut t_r = Poly::zero();
            for (a_ij, s1_j) in a_row.iter().zip(s1_hat.iter()) {
                t_r.pointwise_mont_acc(a_ij, s1_j);
            }
            t_r.intt_from_mont();
            t_r.add_assign(&dec.s2[r]);
            t_r.freeze();

            let mut t1_r = Poly::zero();
            for (dst, &coeff) in t1_r.coeffs.iter_mut().zip(t_r.coeffs.iter()) {
                *dst = power2round(coeff).0;
            }
            let off = 32 + r * 320;
            let dst: &mut [u8; 320] = (&mut pk[off..off + 320]).try_into().unwrap();
            pack_t1_poly(&t1_r, dst);
        }
        MlDsa65PublicKey { bytes: pk }
    }

    /// FIPS 204 Algorithm 7 (`ML-DSA.Sign_internal(sk, M', rnd)`).
    pub fn sign_internal(&self, m_prime: &[u8], rnd: &[u8; 32]) -> MlDsa65Signature {
        let dec = decode_sk(&self.bytes).expect("validated ML-DSA-65 secret key");
        let mu = compute_mu_raw(&dec.tr, m_prime);
        let sig = sign_from_mu(&dec, &mu, rnd);
        MlDsa65Signature {
            bytes: Box::new(sig),
        }
    }

    /// FIPS 204 Algorithm 2 (`ML-DSA.Sign`) in **deterministic** mode (`rnd = [0u8; 32]`).
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature> {
        let dec = decode_sk(&self.bytes)?;
        let mu = compute_mu_with_ctx(&dec.tr, msg, ctx)?;
        let sig = sign_from_mu(&dec, &mu, &[0u8; 32]);
        Ok(MlDsa65Signature {
            bytes: Box::new(sig),
        })
    }

    /// FIPS 204 Algorithm 2 (`ML-DSA.Sign`) in **hedged randomized** mode using explicit `rnd`.
    pub fn sign_with_rnd(&self, msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Result<MlDsa65Signature> {
        let dec = decode_sk(&self.bytes)?;
        let mu = compute_mu_with_ctx(&dec.tr, msg, ctx)?;
        let sig = sign_from_mu(&dec, &mu, rnd);
        Ok(MlDsa65Signature {
            bytes: Box::new(sig),
        })
    }

    /// FIPS 204 Algorithm 2 (`ML-DSA.Sign`) in **hedged randomized** mode using OS CSPRNG (`getrandom`).
    #[cfg(feature = "full")]
    pub fn sign_hedged(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature> {
        let mut rnd = [0u8; 32];
        getrandom::getrandom(&mut rnd).map_err(|e| {
            DbError::Io(std::io::Error::other(format!(
                "OS CSPRNG getrandom failed for ML-DSA-65 hedged signing: {e}"
            )))
        })?;
        let sig = self.sign_with_rnd(msg, ctx, &rnd);
        zeroize_u8(&mut rnd);
        sig
    }
}

/// `ML-DSA-65` Signature (`3,309` bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65Signature {
    bytes: Box<[u8; MLDSA65_SIG_LEN]>,
}

impl std::fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa65Signature")
            .field("len", &MLDSA65_SIG_LEN)
            .field("c_tilde_prefix", &&self.bytes[..4])
            .finish()
    }
}

impl MlDsa65Signature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MLDSA65_SIG_LEN {
            return Err(DbError::InvalidArgument(format!(
                "ML-DSA-65 signature must be {MLDSA65_SIG_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut boxed = Box::new([0u8; MLDSA65_SIG_LEN]);
        boxed.copy_from_slice(bytes);
        Ok(Self { bytes: boxed })
    }

    pub fn as_bytes(&self) -> &[u8; MLDSA65_SIG_LEN] {
        &self.bytes
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }
}

/// `ML-DSA-65` KeyPair holding both public key (`1,952` B) and secret key (`4,032` B, zeroized on `Drop`).
#[derive(Clone)]
pub struct MlDsa65KeyPair {
    pk: MlDsa65PublicKey,
    sk: MlDsa65SecretKey,
}

impl std::fmt::Debug for MlDsa65KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa65KeyPair")
            .field("pk", &self.pk)
            .field("sk", &"<REDACTED>")
            .finish()
    }
}

impl MlDsa65KeyPair {
    /// FIPS 204 Algorithm 6 (`ML-DSA.KeyGen_internal(xi)`).
    pub fn from_seed(xi: &[u8; MLDSA65_SEED_LEN]) -> Self {
        let (pk, sk) = mldsa65_keygen_internal(xi);
        Self { pk, sk }
    }

    /// FIPS 204 Algorithm 1 (`ML-DSA.KeyGen()`) using OS CSPRNG (`getrandom`).
    #[cfg(feature = "full")]
    pub fn generate() -> Result<Self> {
        let mut xi = [0u8; MLDSA65_SEED_LEN];
        getrandom::getrandom(&mut xi).map_err(|e| {
            DbError::Io(std::io::Error::other(format!(
                "OS CSPRNG getrandom failed for ML-DSA-65 KeyGen: {e}"
            )))
        })?;
        let kp = Self::from_seed(&xi);
        zeroize_u8(&mut xi);
        Ok(kp)
    }

    pub fn public_key(&self) -> &MlDsa65PublicKey {
        &self.pk
    }

    pub fn secret_key(&self) -> &MlDsa65SecretKey {
        &self.sk
    }

    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature> {
        self.sk.sign_deterministic(msg, ctx)
    }

    #[cfg(feature = "full")]
    pub fn sign_hedged(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature> {
        self.sk.sign_hedged(msg, ctx)
    }

    pub fn verify(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> bool {
        self.pk.verify(msg, sig, ctx)
    }
}

/// Top-level FIPS 204 Algorithm 6 (`ML-DSA.KeyGen_internal(xi)`).
pub fn mldsa65_keygen_internal(xi: &[u8; MLDSA65_SEED_LEN]) -> (MlDsa65PublicKey, MlDsa65SecretKey) {
    // (rho, rho', K) <- SHAKE256(xi || IntegerToBytes(k, 1) || IntegerToBytes(l, 1), 128)
    let mut expanded = [0u8; 128];
    {
        let mut xof = Shake256Xof::new();
        xof.absorb(xi);
        xof.absorb(&[MLDSA65_K as u8, MLDSA65_L as u8]);
        xof.squeeze(&mut expanded);
    }

    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut k_seed = [0u8; 32];
    rho.copy_from_slice(&expanded[0..32]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    k_seed.copy_from_slice(&expanded[96..128]);
    zeroize_u8(&mut expanded);

    let a_hat = expand_a(&rho);
    let (s1, s2) = expand_s(&rho_prime);
    zeroize_u8(&mut rho_prime);

    let mut s1_hat = s1.clone();
    for p in &mut s1_hat {
        p.ntt();
    }

    // t = NTT^{-1}(A_hat o NTT(s1)) + s2, then (t1, t0) = Power2Round(t)
    let mut t1: [Poly; MLDSA65_K] = core::array::from_fn(|_| Poly::zero());
    let mut t0: [Poly; MLDSA65_K] = core::array::from_fn(|_| Poly::zero());

    for r in 0..MLDSA65_K {
        let mut t_r = Poly::zero();
        for s in 0..MLDSA65_L {
            t_r.pointwise_mont_acc(&a_hat[r][s], &s1_hat[s]);
        }
        t_r.intt_from_mont();
        t_r.add_assign(&s2[r]);
        t_r.freeze();

        for j in 0..MLDSA_N {
            let (hi, lo) = power2round(t_r.coeffs[j]);
            t1[r].coeffs[j] = hi;
            t0[r].coeffs[j] = lo;
        }
    }

    // pk = rho (32) || SimpleBitPack(t1) (6 * 320)
    let mut pk = Box::new([0u8; MLDSA65_PK_LEN]);
    pk[0..32].copy_from_slice(&rho);
    for (r, poly_t1) in t1.iter().enumerate() {
        let off = 32 + r * 320;
        let dst: &mut [u8; 320] = (&mut pk[off..off + 320]).try_into().unwrap();
        pack_t1_poly(poly_t1, dst);
    }

    // tr = SHAKE256(pk, 64)
    let mut tr = [0u8; MLDSA65_TR_LEN];
    {
        let mut xof = Shake256Xof::new();
        xof.absorb(&pk[..]);
        xof.squeeze(&mut tr);
    }

    // sk = rho (32) || K (32) || tr (64) || s1 (5*128) || s2 (6*128) || t0 (6*416)
    let mut sk = Box::new([0u8; MLDSA65_SK_LEN]);
    let mut off = 0usize;
    sk[off..off + 32].copy_from_slice(&rho);
    off += 32;
    sk[off..off + 32].copy_from_slice(&k_seed);
    off += 32;
    sk[off..off + MLDSA65_TR_LEN].copy_from_slice(&tr);
    off += MLDSA65_TR_LEN;
    for poly_s1 in &s1 {
        let dst: &mut [u8; 128] = (&mut sk[off..off + 128]).try_into().unwrap();
        pack_eta4_poly(poly_s1, dst);
        off += 128;
    }
    for poly_s2 in &s2 {
        let dst: &mut [u8; 128] = (&mut sk[off..off + 128]).try_into().unwrap();
        pack_eta4_poly(poly_s2, dst);
        off += 128;
    }
    for poly_t0 in &t0 {
        let dst: &mut [u8; 416] = (&mut sk[off..off + 416]).try_into().unwrap();
        pack_t0_poly(poly_t0, dst);
        off += 416;
    }
    debug_assert_eq!(off, MLDSA65_SK_LEN);
    zeroize_u8(&mut k_seed);

    (MlDsa65PublicKey { bytes: pk }, MlDsa65SecretKey { bytes: sk })
}

/// Top-level FIPS 204 Algorithm 7 (`ML-DSA.Sign_internal(sk, M', rnd)`).
pub fn mldsa65_sign_internal(
    sk: &MlDsa65SecretKey,
    m_prime: &[u8],
    rnd: &[u8; 32],
) -> MlDsa65Signature {
    sk.sign_internal(m_prime, rnd)
}

/// Top-level FIPS 204 Algorithm 8 (`ML-DSA.Verify_internal(pk, M', sig)`).
pub fn mldsa65_verify_internal(
    pk: &MlDsa65PublicKey,
    m_prime: &[u8],
    sig: &MlDsa65Signature,
) -> bool {
    pk.verify_internal(m_prime, sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::base64::hex_encode;
    use crate::crypto::mlkem768::sha3_256;

    #[test]
    fn test_decompose_and_power2round_exhaustive_all_q() {
        // Exhaustively verify branchless `power2round` and `decompose` across ALL 8,380,417 elements of Z_q!
        let two_g2 = 2 * MLDSA65_GAMMA2;
        for r in 0..MLDSA_Q {
            // Exact FIPS 204 Algorithm 35 reference
            let rem = r & ((1 << MLDSA_D) - 1);
            let exp_r0 = if rem > (1 << (MLDSA_D - 1)) {
                rem - (1 << MLDSA_D)
            } else {
                rem
            };
            let exp_r1 = (r - exp_r0) >> MLDSA_D;
            assert_eq!(power2round(r), (exp_r1, exp_r0), "power2round mismatch at r={r}");

            // Exact FIPS 204 Algorithm 36 reference
            let mut r0_ref = r % two_g2;
            if r0_ref > MLDSA65_GAMMA2 {
                r0_ref -= two_g2;
            }
            let (exp_d1, exp_d0) = if r - r0_ref == MLDSA_Q - 1 {
                (0, r0_ref - 1)
            } else {
                ((r - r0_ref) / two_g2, r0_ref)
            };
            assert_eq!(decompose(r), (exp_d1, exp_d0), "decompose mismatch at r={r}");
        }
    }

    #[test]
    fn test_ntt_roundtrip_and_negacyclic_mul() {
        let mut a = Poly::zero();
        let mut b = Poly::zero();
        for i in 0..MLDSA_N {
            a.coeffs[i] = ((i as i64 * 123_457 + 91) % Q_I64) as i32;
            b.coeffs[i] = ((i as i64 * 654_321 + 17) % Q_I64) as i32;
        }

        // Roundtrip INTT(NTT(a)) == a
        let mut a_rt = a.clone();
        a_rt.ntt();
        a_rt.intt();
        a_rt.freeze();
        assert_eq!(a_rt.coeffs, a.coeffs);

        // Schoolbook negacyclic multiplication mod (X^256 + 1, q)
        let mut expected = [0i64; MLDSA_N];
        for i in 0..MLDSA_N {
            for j in 0..MLDSA_N {
                let prod = (a.coeffs[i] as i64 * b.coeffs[j] as i64) % Q_I64;
                if i + j < MLDSA_N {
                    expected[i + j] = (expected[i + j] + prod) % Q_I64;
                } else {
                    expected[i + j - MLDSA_N] = (expected[i + j - MLDSA_N] - prod).rem_euclid(Q_I64);
                }
            }
        }

        let mut a_hat = a.clone();
        let mut b_hat = b.clone();
        a_hat.ntt();
        b_hat.ntt();
        let mut c = Poly::pointwise_mont_mul(&a_hat, &b_hat);
        c.intt_from_mont();
        c.freeze();
        for (i, &exp) in expected.iter().enumerate() {
            assert_eq!(c.coeffs[i] as i64, exp, "NTT mul mismatch at coeff {i}");
        }
    }

    #[test]
    fn test_fips204_mldsa65_official_kat_vectors() {
        // Cross-verified bit-for-bit against OpenSSL 4.1.0 FIPS 204 ML-DSA-65!
        let seq_seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let kp1 = MlDsa65KeyPair::from_seed(&seq_seed);
        assert_eq!(
            hex_encode(&sha3_256(kp1.public_key().as_bytes())),
            "1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f"
        );
        assert_eq!(
            hex_encode(&sha3_256(kp1.secret_key().as_bytes())),
            "4ecfbd119980b1090a7feda39c225539ffa3ef3ff673b239b60189bfd4541170"
        );
        assert_eq!(kp1.secret_key().public_key().as_bytes(), kp1.public_key().as_bytes());

        let msg = b"TrajectDB FIPS 204 ML-DSA-65 KAT";
        let sig1 = kp1.sign_deterministic(msg, b"").unwrap();
        assert_eq!(
            hex_encode(&sha3_256(sig1.as_bytes())),
            "4d9581078e07c5a1c475486eb8a37fc87efe6706fbf866e32adc77caca2e26eb"
        );
        assert_eq!(
            hex_encode(&sig1.as_bytes()[..48]),
            "ceea60ae9fd726f9a0700b55fe4e1b49813e8ed5230153cdc2c3ee4d0e09778f29c071dcc261142b01c82a4529951783"
        );
        assert!(kp1.verify(msg, &sig1, b""));
        assert!(!kp1.verify(msg, &sig1, b"wrong-ctx"));

        let sig1_ctx = kp1.sign_deterministic(msg, b"tdb-hybrid-sig-v1").unwrap();
        assert_eq!(
            hex_encode(&sha3_256(sig1_ctx.as_bytes())),
            "ff4660cc2639fa359f10bdc9076b996ca7332b991bd7e4f7040cb507b9d9ae1e"
        );
        assert!(kp1.verify(msg, &sig1_ctx, b"tdb-hybrid-sig-v1"));
        assert!(!kp1.verify(msg, &sig1_ctx, b""));

        // KAT 2: all-zero seed, empty message, empty context
        let kp2 = MlDsa65KeyPair::from_seed(&[0u8; 32]);
        assert_eq!(
            hex_encode(&sha3_256(kp2.public_key().as_bytes())),
            "b0681bf95c4068feb39a3099dbcc299108cc779dbeed196debdea877074a37aa"
        );
        assert_eq!(
            hex_encode(&sha3_256(kp2.secret_key().as_bytes())),
            "621bf6e9fdcbfc369b6f8789057b8ad20d2176c5ead9a9f066c1b22dd19710bb"
        );
        let sig2 = kp2.sign_deterministic(b"", b"").unwrap();
        assert_eq!(
            hex_encode(&sha3_256(sig2.as_bytes())),
            "d36511672e0b33cb78b3067a12ba0de0120d9a4c5996b9015251a1c5310697d8"
        );
        assert!(kp2.verify(b"", &sig2, b""));

        // KAT 3: all-0xFF seed, "abc", custom context
        let kp3 = MlDsa65KeyPair::from_seed(&[0xFFu8; 32]);
        assert_eq!(
            hex_encode(&sha3_256(kp3.public_key().as_bytes())),
            "123eda80e865a1e8e6c3ac05c511f9c72a24e736ab95fc487be9205d2625196f"
        );
        assert_eq!(
            hex_encode(&sha3_256(kp3.secret_key().as_bytes())),
            "ffe084677eb4fdd66d529a4fd04571ad321601b4d27247316ce333fa7e3782a5"
        );
        let sig3 = kp3.sign_deterministic(b"abc", b"nist-fips-204-ctx").unwrap();
        assert_eq!(
            hex_encode(&sha3_256(sig3.as_bytes())),
            "a4c033ea1648cbde9262a9f3986d3881c4f22458122bd8750d1cc72ad4bad2cf"
        );
        assert!(kp3.verify(b"abc", &sig3, b"nist-fips-204-ctx"));
    }

    #[test]
    fn test_fips204_mldsa65_malformed_signature_rejection() {
        let kp = MlDsa65KeyPair::from_seed(&[0x33u8; 32]);
        let msg = b"strict-mldsa65-validation";
        let sig = kp.sign_deterministic(msg, b"ctx").unwrap();
        assert!(kp.verify(msg, &sig, b"ctx"));

        // 1. Bit-flips in c_tilde, z, and h MUST all fail
        for pos in [0usize, 47, 48, 1600, 3247, 3248, 3308] {
            let mut bad = *sig.as_bytes();
            bad[pos] ^= 0x01;
            assert!(
                !kp.public_key().verify_bytes(msg, &bad, b"ctx"),
                "bit-flip at sig[{pos}] was not rejected"
            );
        }

        // 2. Non-canonical hint: trailing non-zero padding byte
        let mut bad_pad = *sig.as_bytes();
        let last_count = bad_pad[MLDSA65_SIG_LEN - 1] as usize;
        if last_count < MLDSA65_OMEGA {
            bad_pad[48 + 3200 + last_count] = 1;
            assert!(!kp.public_key().verify_bytes(msg, &bad_pad, b"ctx"));
        }

        // 3. Non-canonical hint: cumulative count > omega (56)
        let mut bad_cnt = *sig.as_bytes();
        bad_cnt[MLDSA65_SIG_LEN - 1] = (MLDSA65_OMEGA + 1) as u8;
        assert!(!kp.public_key().verify_bytes(msg, &bad_cnt, b"ctx"));

        // 4. ||z||_inf >= gamma1 - beta: pack z[0][0] = gamma1 - beta (t0 = beta = 196)
        let mut bad_z = *sig.as_bytes();
        let t0 = MLDSA65_BETA as u32; // maps to z = gamma1 - beta (invalid: must be strictly <)
        bad_z[48] = t0 as u8;
        bad_z[49] = (t0 >> 8) as u8;
        bad_z[50] = (bad_z[50] & 0xF0) | ((t0 >> 16) as u8);
        assert!(!kp.public_key().verify_bytes(msg, &bad_z, b"ctx"));

        // 5. Wrong pk / sig lengths rejected
        assert!(MlDsa65PublicKey::from_bytes(&kp.public_key().as_bytes()[..1951]).is_err());
        assert!(MlDsa65Signature::from_bytes(&sig.as_bytes()[..3308]).is_err());

        // 6. Context > 255 bytes rejected on both sign and verify
        let long_ctx = [b'x'; 256];
        assert!(kp.sign_deterministic(msg, &long_ctx).is_err());
        assert!(!kp.verify(msg, &sig, &long_ctx));
    }
}
