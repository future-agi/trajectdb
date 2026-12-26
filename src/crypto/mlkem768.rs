//! Pure-Rust, Zero-Dependency **NIST FIPS 203 (August 2024 Final)** `ML-KEM-768`
//! Post-Quantum Key Encapsulation Mechanism + **NIST FIPS 202** Keccak-f[1600]
//! (`SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`).
//!
//! Parameters (NIST Security Category 3 — AES-192 / SHA-384 equivalent):
//! - Ring: `Z_3329[X] / (X^256 + 1)` (`n = 256`, `q = 3329`, primitive 256-th root `zeta = 17`)
//! - Module rank: `k = 3`, centered binomial noise `eta1 = 2`, `eta2 = 2`
//! - Compression: `du = 10`, `dv = 4`
//! - Encapsulation key (`ek`): `1,184` bytes
//! - Decapsulation key (`dk`): `2,400` bytes (`dk_pke || ek || H(ek) || z`)
//! - Ciphertext (`ct`): `1,088` bytes
//! - Shared secret (`ss`): `32` bytes
//!
//! Security properties:
//! - Constant-time Montgomery/Barrett arithmetic and constant-time magic-multiplier `Compress_d`
//!   (ZERO secret-dependent division instructions or secret-dependent branches).
//! - Strict FIPS 203 Section 7.2 encapsulation-key modulus check (`ByteDecode_12` rejects any
//!   coefficient `>= 3329`) and Section 7.3 decapsulation-key `H(ek)` integrity verification.
//! - Constant-time Fujisaki-Okamoto ciphertext re-encryption comparison with implicit rejection
//!   `K_bar = SHAKE256(z || c, 32)`.
//! - Volatile zeroization (`Drop`) on all secret keys, shared secrets, and Keccak sponge states.

use core::sync::atomic::{Ordering, compiler_fence};

use crate::error::{DbError, Result};

/// Polynomial degree `n` (FIPS 203).
pub const MLKEM_N: usize = 256;
/// Prime modulus `q = 3329` (FIPS 203).
pub const MLKEM_Q: u16 = 3329;
/// Module rank `k = 3` for `ML-KEM-768`.
pub const MLKEM768_K: usize = 3;
/// Encapsulation key length in bytes (`384 * k + 32 = 1184`).
pub const MLKEM768_EK_LEN: usize = 1184;
/// Decapsulation key length in bytes (`768 * k + 96 = 2400`).
pub const MLKEM768_DK_LEN: usize = 2400;
/// Ciphertext length in bytes (`32 * (10 * k + 4) = 1088`).
pub const MLKEM768_CT_LEN: usize = 1088;
/// Shared secret length in bytes (`32`).
pub const MLKEM768_SS_LEN: usize = 32;
/// KeyGen deterministic seed length (`d || z = 64`).
pub const MLKEM768_SEED_LEN: usize = 64;

const Q_I32: i32 = 3329;
/// Signed inverse `q^{-1} mod 2^16 = -3327` (`3329 * (-3327) ≡ 1 (mod 65536)`).
const QINV_I16: i16 = -3327;
/// `R^2 mod q = 2^32 mod 3329 = 1353` (converts `R^{-1}` domain back to standard domain via `fqmul`).
const R2_MOD_Q: i16 = 1353;
/// `128^{-1} * R mod q = 512` (`512 * 128 = 65536 = R`, so `fqmul(x, 512) = x * 128^{-1} mod q`).
const INV128_MONT: i16 = 512;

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
fn zeroize_u64(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, exclusively borrowed mutable reference to `u64`.
        unsafe { core::ptr::write_volatile(w, 0u64) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_i16(buf: &mut [i16]) {
    for c in buf.iter_mut() {
        // SAFETY: `c` is a valid, aligned, exclusively borrowed mutable reference to `i16`.
        unsafe { core::ptr::write_volatile(c, 0i16) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time comparison returning `0x00` if `a == b` and `0xFF` otherwise.
#[inline(never)]
fn ct_neq_mask(a: &[u8], b: &[u8]) -> u8 {
    debug_assert_eq!(a.len(), b.len());
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= core::hint::black_box(a[i] ^ b[i]);
    }
    // Fold any non-zero bit into bit 0, then convert 0 -> 0x00, 1 -> 0xFF.
    let d = core::hint::black_box(diff as u32);
    let nz = ((d | d.wrapping_neg()) >> 31) & 1;
    0u8.wrapping_sub(nz as u8)
}

/// Constant-time conditional select: returns `if_equal` when `neq_mask == 0x00`, `if_neq` when `0xFF`.
#[inline(never)]
fn ct_select_32(if_equal: &[u8; 32], if_neq: &[u8; 32], neq_mask: u8) -> [u8; 32] {
    let m = core::hint::black_box(neq_mask);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = if_equal[i] ^ (m & (if_equal[i] ^ if_neq[i]));
    }
    out
}

#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    ct_neq_mask(a, b) == 0
}

// ── NIST FIPS 202: Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256 ────────────────────────

/// Exact FIPS 202 Keccak-f[1600] 24 round constants computed at compile time from the
/// FIPS 202 Algorithm 5 LFSR (`x^8 + x^6 + x^5 + x^4 + 1`).
const KECCAK_RC: [u64; 24] = {
    let mut rcs = [0u64; 24];
    let mut r: u8 = 1;
    let mut ir = 0usize;
    while ir < 24 {
        let mut rc = 0u64;
        let mut j = 0u32;
        while j < 7 {
            if (r & 1) != 0 {
                rc ^= 1u64 << ((1u32 << j) - 1);
            }
            let hi = (r & 0x80) != 0;
            r <<= 1;
            if hi {
                r ^= 0x71;
            }
            j += 1;
        }
        rcs[ir] = rc;
        ir += 1;
    }
    rcs
};

const PI_LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const RHO_OFFSETS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// In-place NIST FIPS 202 Keccak-f[1600] permutation (24 rounds).
#[inline]
fn keccak_f1600(a: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        // Theta
        let c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        let c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        let c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        let c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        let c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];

        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        a[0] ^= d0;
        a[5] ^= d0;
        a[10] ^= d0;
        a[15] ^= d0;
        a[20] ^= d0;

        a[1] ^= d1;
        a[6] ^= d1;
        a[11] ^= d1;
        a[16] ^= d1;
        a[21] ^= d1;

        a[2] ^= d2;
        a[7] ^= d2;
        a[12] ^= d2;
        a[17] ^= d2;
        a[22] ^= d2;

        a[3] ^= d3;
        a[8] ^= d3;
        a[13] ^= d3;
        a[18] ^= d3;
        a[23] ^= d3;

        a[4] ^= d4;
        a[9] ^= d4;
        a[14] ^= d4;
        a[19] ^= d4;
        a[24] ^= d4;

        // Rho + Pi
        let mut cur = a[1];
        for i in 0..24 {
            let j = PI_LANES[i];
            let tmp = a[j];
            a[j] = cur.rotate_left(RHO_OFFSETS[i]);
            cur = tmp;
        }

        // Chi
        for row in (0..25).step_by(5) {
            let t0 = a[row];
            let t1 = a[row + 1];
            let t2 = a[row + 2];
            let t3 = a[row + 3];
            let t4 = a[row + 4];
            a[row] = t0 ^ ((!t1) & t2);
            a[row + 1] = t1 ^ ((!t2) & t3);
            a[row + 2] = t2 ^ ((!t3) & t4);
            a[row + 3] = t3 ^ ((!t4) & t0);
            a[row + 4] = t4 ^ ((!t0) & t1);
        }

        // Iota
        a[0] ^= rc;
    }
}

/// Generic Keccak sponge state with volatile zeroization on drop.
struct KeccakSponge<const RATE: usize, const SUFFIX: u8> {
    state: [u64; 25],
    pos: usize,
    finalized: bool,
}

impl<const RATE: usize, const SUFFIX: u8> Drop for KeccakSponge<RATE, SUFFIX> {
    fn drop(&mut self) {
        zeroize_u64(&mut self.state);
        self.pos = 0;
    }
}

impl<const RATE: usize, const SUFFIX: u8> KeccakSponge<RATE, SUFFIX> {
    #[inline]
    fn new() -> Self {
        Self {
            state: [0u64; 25],
            pos: 0,
            finalized: false,
        }
    }

    #[inline]
    fn xor_byte(&mut self, idx: usize, byte: u8) {
        let lane = idx >> 3;
        let shift = (idx & 7) << 3;
        self.state[lane] ^= (byte as u64) << shift;
    }

    fn absorb(&mut self, mut input: &[u8]) {
        debug_assert!(!self.finalized);
        // Handle partial buffered block first
        if self.pos > 0 {
            let take = (RATE - self.pos).min(input.len());
            for &b in &input[..take] {
                self.xor_byte(self.pos, b);
                self.pos += 1;
            }
            input = &input[take..];
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
        // Fast full-block lane-aligned absorption
        let rate_lanes = RATE / 8;
        while input.len() >= RATE {
            let (block, rest) = input.split_at(RATE);
            for (lane_idx, chunk) in block.as_chunks::<8>().0.iter().enumerate().take(rate_lanes) {
                self.state[lane_idx] ^= u64::from_le_bytes(*chunk);
            }
            keccak_f1600(&mut self.state);
            input = rest;
        }
        // Remaining tail bytes
        for &b in input {
            self.xor_byte(self.pos, b);
            self.pos += 1;
        }
    }

    fn finalize_pad(&mut self) {
        if self.finalized {
            return;
        }
        self.xor_byte(self.pos, SUFFIX);
        self.xor_byte(RATE - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.finalized = true;
    }

    fn squeeze(&mut self, mut out: &mut [u8]) {
        self.finalize_pad();
        while !out.is_empty() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            // Fast path when aligned to lane boundary and draining >= RATE bytes
            if self.pos == 0 && out.len() >= RATE {
                let (dst, rest) = out.split_at_mut(RATE);
                for (lane_idx, chunk) in dst.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                    *chunk = self.state[lane_idx].to_le_bytes();
                }
                self.pos = RATE;
                out = rest;
                continue;
            }
            let avail = RATE - self.pos;
            let take = avail.min(out.len());
            for dst_b in &mut out[..take] {
                let lane = self.pos >> 3;
                let shift = (self.pos & 7) << 3;
                *dst_b = (self.state[lane] >> shift) as u8;
                self.pos += 1;
            }
            out = &mut out[take..];
        }
    }

    #[inline]
    fn squeeze_block(&mut self, dst: &mut [u8; RATE]) {
        self.finalize_pad();
        if self.pos == RATE {
            keccak_f1600(&mut self.state);
        }
        for (lane_idx, chunk) in dst.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *chunk = self.state[lane_idx].to_le_bytes();
        }
        self.pos = RATE;
    }
}

/// Compute NIST FIPS 202 `SHA3-256` (`H` in FIPS 203).
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut sp = KeccakSponge::<136, 0x06>::new();
    sp.absorb(data);
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

/// Compute NIST FIPS 202 `SHA3-512` (`G` in FIPS 203).
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut sp = KeccakSponge::<72, 0x06>::new();
    sp.absorb(data);
    let mut out = [0u8; 64];
    sp.squeeze(&mut out);
    out
}

/// Compute NIST FIPS 202 `SHAKE128` into `out`.
pub fn shake128(data: &[u8], out: &mut [u8]) {
    let mut sp = KeccakSponge::<168, 0x1F>::new();
    sp.absorb(data);
    sp.squeeze(out);
}

/// Compute NIST FIPS 202 `SHAKE256` into `out`.
pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut sp = KeccakSponge::<136, 0x1F>::new();
    sp.absorb(data);
    sp.squeeze(out);
}

/// Streaming NIST FIPS 202 `SHAKE128` XOF reader/absorber.
pub struct Shake128Xof {
    inner: KeccakSponge<168, 0x1F>,
}

impl Shake128Xof {
    pub fn new() -> Self {
        Self {
            inner: KeccakSponge::new(),
        }
    }

    pub fn absorb(&mut self, data: &[u8]) {
        self.inner.absorb(data);
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.inner.squeeze(out);
    }
}

impl Default for Shake128Xof {
    fn default() -> Self {
        Self::new()
    }
}

/// Streaming NIST FIPS 202 `SHAKE256` XOF reader/absorber.
pub struct Shake256Xof {
    inner: KeccakSponge<136, 0x1F>,
}

impl Shake256Xof {
    pub fn new() -> Self {
        Self {
            inner: KeccakSponge::new(),
        }
    }

    pub fn absorb(&mut self, data: &[u8]) {
        self.inner.absorb(data);
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.inner.squeeze(out);
    }
}

impl Default for Shake256Xof {
    fn default() -> Self {
        Self::new()
    }
}

/// `G(a || b)` = `SHA3-512(a || b)` returning `(first 32B, second 32B)`.
#[inline]
fn hash_g_pair(a: &[u8], b: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut sp = KeccakSponge::<72, 0x06>::new();
    sp.absorb(a);
    sp.absorb(b);
    let mut out = [0u8; 64];
    sp.squeeze(&mut out);
    let mut left = [0u8; 32];
    let mut right = [0u8; 32];
    left.copy_from_slice(&out[..32]);
    right.copy_from_slice(&out[32..]);
    zeroize_u8(&mut out);
    (left, right)
}

/// `J(z || c)` = `SHAKE256(z || c, 32)` (FIPS 203 implicit rejection KDF).
#[inline]
fn hash_j(z: &[u8; 32], c: &[u8]) -> [u8; 32] {
    let mut sp = KeccakSponge::<136, 0x1F>::new();
    sp.absorb(z);
    sp.absorb(c);
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

/// `PRF_2(s, b)` = `SHAKE256(s || [b], 128)` (FIPS 203 `eta = 2`).
#[inline]
fn prf_eta2(seed: &[u8; 32], nonce: u8) -> [u8; 128] {
    let mut sp = KeccakSponge::<136, 0x1F>::new();
    sp.absorb(seed);
    sp.absorb(&[nonce]);
    let mut out = [0u8; 128];
    sp.squeeze(&mut out);
    out
}

// ── Constant-Time Arithmetic in Z_3329 & FIPS 203 NTT ────────────────────────────────────────────

const fn bit_rev_7(x: u8) -> u8 {
    ((x & 0x01) << 6)
        | ((x & 0x02) << 4)
        | ((x & 0x04) << 2)
        | (x & 0x08)
        | ((x & 0x10) >> 2)
        | ((x & 0x20) >> 4)
        | ((x & 0x40) >> 6)
}

const fn pow_mod_q(mut base: u32, mut exp: u32) -> u32 {
    let mut acc = 1u32;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = (acc * base) % 3329;
        }
        base = (base * base) % 3329;
        exp >>= 1;
    }
    acc
}

const fn to_signed_mont(v: u32) -> i16 {
    let m = ((v as u64 * 65536) % 3329) as i32;
    if m > 1664 {
        (m - 3329) as i16
    } else {
        m as i16
    }
}

/// `ZETAS_MONT[i] = (17^{BitRev7(i)} * 2^16) mod 3329` in centered range `[-1664, 1664]`.
const ZETAS_MONT: [i16; 128] = {
    let mut table = [0i16; 128];
    let mut i = 0usize;
    while i < 128 {
        let z = pow_mod_q(17, bit_rev_7(i as u8) as u32);
        table[i] = to_signed_mont(z);
        i += 1;
    }
    table
};

/// `GAMMAS_MONT[i] = (17^{2 * BitRev7(i) + 1} * 2^16) mod 3329` for FIPS 203 Algorithm 12.
const GAMMAS_MONT: [i16; 128] = {
    let mut table = [0i16; 128];
    let mut i = 0usize;
    while i < 128 {
        let g = pow_mod_q(17, (2 * (bit_rev_7(i as u8) as u32)) + 1);
        table[i] = to_signed_mont(g);
        i += 1;
    }
    table
};

/// Montgomery reduction: computes `a * 2^{-16} mod q` for `a in [-q * 2^15, q * 2^15 - 1]`.
#[inline(always)]
fn montgomery_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV_I16) as i32;
    ((a - t * Q_I32) >> 16) as i16
}

/// Field multiplication modulo `q = 3329` with Montgomery factor `2^{-16}`.
#[inline(always)]
fn fqmul(a: i16, b: i16) -> i16 {
    montgomery_reduce((a as i32) * (b as i32))
}

/// Constant-time Barrett reduction modulo `q = 3329` into `[-1664, 1664]`.
#[inline(always)]
fn barrett_reduce(a: i16) -> i16 {
    const V: i32 = 20159; // round(2^26 / 3329)
    let t = (V * (a as i32) + (1 << 25)) >> 26;
    ((a as i32) - t * Q_I32) as i16
}

/// Constant-time canonical reduction of any `i16` into `[0, 3328]`.
#[inline(always)]
fn to_canonical(a: i16) -> u16 {
    let r = barrett_reduce(a);
    let mask = r >> 15; // -1 if r < 0, 0 otherwise
    (r + (mask & (MLKEM_Q as i16))) as u16
}

/// Constant-time FIPS 203 `Compress_d(x) = round((2^d / q) * x) mod 2^d` for `x in [0, 3328]`.
///
/// Uses exact 64-bit Barrett magic multiplier `ceil(2^36 / 3329) = 20_642_679` with ZERO
/// division instructions (guaranteed exact for all `x in [0, 3328]` and `d in 1..=11`).
#[inline(always)]
fn compress_d(x: u16, d: u32) -> u16 {
    debug_assert!(x < MLKEM_Q);
    debug_assert!((1..=11).contains(&d));
    const MAGIC_DIV_3329: u64 = 20_642_679; // ceil(2^36 / 3329)
    let num = ((x as u64) << d) + 1664;
    let q_div = (num * MAGIC_DIV_3329) >> 36;
    (q_div as u16) & ((1u16 << d) - 1)
}

/// Constant-time FIPS 203 `Decompress_d(y) = round((q / 2^d) * y)` for `y in [0, 2^d - 1]`.
#[inline(always)]
fn decompress_d(y: u16, d: u32) -> u16 {
    debug_assert!((1..=11).contains(&d));
    ((((y as u32) * (MLKEM_Q as u32)) + (1u32 << (d - 1))) >> d) as u16
}

/// Polynomial in `R_q = Z_3329[X]/(X^256 + 1)`.
#[derive(Clone)]
struct Poly {
    coeffs: [i16; MLKEM_N],
}

impl Drop for Poly {
    fn drop(&mut self) {
        zeroize_i16(&mut self.coeffs);
    }
}

impl Poly {
    #[inline]
    fn zero() -> Self {
        Self {
            coeffs: [0i16; MLKEM_N],
        }
    }

    /// FIPS 203 Algorithm 9 (`NTT`): Cooley-Tukey forward transform in normal domain.
    fn ntt(&mut self) {
        let f = &mut self.coeffs;
        let mut i = 1usize;
        let mut len = 128usize;
        while len >= 2 {
            let mut start = 0usize;
            while start < MLKEM_N {
                let zeta = ZETAS_MONT[i];
                i += 1;
                for j in start..start + len {
                    let t = fqmul(zeta, f[j + len]);
                    f[j + len] = f[j] - t;
                    f[j] += t;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        for c in f.iter_mut() {
            *c = barrett_reduce(*c);
        }
    }

    /// FIPS 203 Algorithm 10 (`NTT^{-1}`): Gentleman-Sande inverse transform in normal domain.
    fn intt(&mut self) {
        let f = &mut self.coeffs;
        let mut i = 127usize;
        let mut len = 2usize;
        while len <= 128 {
            let mut start = 0usize;
            while start < MLKEM_N {
                let zeta = ZETAS_MONT[i];
                i -= 1;
                for j in start..start + len {
                    let t = f[j];
                    f[j] = barrett_reduce(t + f[j + len]);
                    f[j + len] = fqmul(zeta, f[j + len] - t);
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for c in f.iter_mut() {
            *c = fqmul(*c, INV128_MONT);
        }
    }

    #[inline]
    fn add_assign(&mut self, rhs: &Poly) {
        for i in 0..MLKEM_N {
            self.coeffs[i] += rhs.coeffs[i];
        }
    }

    #[inline]
    fn sub_assign(&mut self, rhs: &Poly) {
        for i in 0..MLKEM_N {
            self.coeffs[i] -= rhs.coeffs[i];
        }
    }

    /// Accumulate `a * b * R^{-1}` in NTT domain (FIPS 203 Algorithms 11 & 12).
    #[inline]
    fn basemul_acc_div_r(&mut self, a: &Poly, b: &Poly) {
        for (i, &gamma) in GAMMAS_MONT.iter().enumerate() {
            let idx = 2 * i;
            let a0 = a.coeffs[idx];
            let a1 = a.coeffs[idx + 1];
            let b0 = b.coeffs[idx];
            let b1 = b.coeffs[idx + 1];

            let a1b1 = fqmul(a1, b1);
            let c0 = fqmul(a0, b0) + fqmul(a1b1, gamma);
            let c1 = fqmul(a0, b1) + fqmul(a1, b0);
            self.coeffs[idx] += c0;
            self.coeffs[idx + 1] += c1;
        }
    }

    /// Convert accumulated `R^{-1}`-scaled NTT dot product back to standard domain.
    #[inline]
    fn finish_dot_product(&mut self) {
        for c in self.coeffs.iter_mut() {
            *c = barrett_reduce(fqmul(*c, R2_MOD_Q));
        }
    }
}

/// FIPS 203 Algorithm 7 (`SampleNTT`): rejection sampling from `SHAKE128(rho || j || i)`.
fn sample_ntt(rho: &[u8; 32], col_j: u8, row_i: u8) -> Poly {
    let mut sp = KeccakSponge::<168, 0x1F>::new();
    sp.absorb(rho);
    sp.absorb(&[col_j, row_i]);

    let mut poly = Poly::zero();
    let mut buf = [0u8; 168];
    let mut j = 0usize;

    while j < MLKEM_N {
        sp.squeeze_block(&mut buf);
        // 168 is a multiple of 3 (56 triples per SHAKE128 block)
        let mut pos = 0usize;
        while pos < 168 && j < MLKEM_N {
            let b0 = buf[pos] as u16;
            let b1 = buf[pos + 1] as u16;
            let b2 = buf[pos + 2] as u16;
            pos += 3;

            let d1 = b0 | ((b1 & 0x0F) << 8);
            let d2 = (b1 >> 4) | (b2 << 4);
            if d1 < MLKEM_Q {
                poly.coeffs[j] = d1 as i16;
                j += 1;
            }
            if d2 < MLKEM_Q && j < MLKEM_N {
                poly.coeffs[j] = d2 as i16;
                j += 1;
            }
        }
    }
    poly
}

/// FIPS 203 Algorithm 8 (`SamplePolyCBD_2`): centered binomial distribution with `eta = 2`.
fn sample_poly_cbd2(bytes: &[u8; 128]) -> Poly {
    let mut poly = Poly::zero();
    for (idx, &t) in bytes.iter().enumerate() {
        let x0 = (t & 1) + ((t >> 1) & 1);
        let y0 = ((t >> 2) & 1) + ((t >> 3) & 1);
        poly.coeffs[2 * idx] = (x0 as i16) - (y0 as i16);

        let x1 = ((t >> 4) & 1) + ((t >> 5) & 1);
        let y1 = ((t >> 6) & 1) + ((t >> 7) & 1);
        poly.coeffs[2 * idx + 1] = (x1 as i16) - (y1 as i16);
    }
    poly
}

// ── FIPS 203 ByteEncode_d / ByteDecode_d (Algorithms 5 & 6) ──────────────────────────────────────

fn byte_encode_12(poly: &Poly, out: &mut [u8; 384]) {
    for i in 0..128 {
        let c0 = to_canonical(poly.coeffs[2 * i]);
        let c1 = to_canonical(poly.coeffs[2 * i + 1]);
        out[3 * i] = c0 as u8;
        out[3 * i + 1] = ((c0 >> 8) | (c1 << 4)) as u8;
        out[3 * i + 2] = (c1 >> 4) as u8;
    }
}

/// Strict FIPS 203 `ByteDecode_12`: rejects ANY 12-bit integer `>= 3329` (Section 7.2 check).
fn byte_decode_12_checked(bytes: &[u8; 384]) -> Result<Poly> {
    let mut poly = Poly::zero();
    for i in 0..128 {
        let b0 = bytes[3 * i] as u16;
        let b1 = bytes[3 * i + 1] as u16;
        let b2 = bytes[3 * i + 2] as u16;
        let c0 = b0 | ((b1 & 0x0F) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);
        if c0 >= MLKEM_Q || c1 >= MLKEM_Q {
            return Err(DbError::InvalidArgument(
                "ML-KEM-768 key modulus check failed: coefficient >= 3329".into(),
            ));
        }
        poly.coeffs[2 * i] = c0 as i16;
        poly.coeffs[2 * i + 1] = c1 as i16;
    }
    Ok(poly)
}

fn byte_encode_10_compressed(poly: &Poly, out: &mut [u8; 320]) {
    for i in 0..64 {
        let c0 = compress_d(to_canonical(poly.coeffs[4 * i]), 10);
        let c1 = compress_d(to_canonical(poly.coeffs[4 * i + 1]), 10);
        let c2 = compress_d(to_canonical(poly.coeffs[4 * i + 2]), 10);
        let c3 = compress_d(to_canonical(poly.coeffs[4 * i + 3]), 10);
        out[5 * i] = c0 as u8;
        out[5 * i + 1] = ((c0 >> 8) | (c1 << 2)) as u8;
        out[5 * i + 2] = ((c1 >> 6) | (c2 << 4)) as u8;
        out[5 * i + 3] = ((c2 >> 4) | (c3 << 6)) as u8;
        out[5 * i + 4] = (c3 >> 2) as u8;
    }
}

fn byte_decode_10_decompressed(bytes: &[u8; 320]) -> Poly {
    let mut poly = Poly::zero();
    for i in 0..64 {
        let b0 = bytes[5 * i] as u16;
        let b1 = bytes[5 * i + 1] as u16;
        let b2 = bytes[5 * i + 2] as u16;
        let b3 = bytes[5 * i + 3] as u16;
        let b4 = bytes[5 * i + 4] as u16;
        let c0 = b0 | ((b1 & 0x03) << 8);
        let c1 = (b1 >> 2) | ((b2 & 0x0F) << 6);
        let c2 = (b2 >> 4) | ((b3 & 0x3F) << 4);
        let c3 = (b3 >> 6) | (b4 << 2);
        poly.coeffs[4 * i] = decompress_d(c0, 10) as i16;
        poly.coeffs[4 * i + 1] = decompress_d(c1, 10) as i16;
        poly.coeffs[4 * i + 2] = decompress_d(c2, 10) as i16;
        poly.coeffs[4 * i + 3] = decompress_d(c3, 10) as i16;
    }
    poly
}

fn byte_encode_4_compressed(poly: &Poly, out: &mut [u8; 128]) {
    for (i, dst) in out.iter_mut().enumerate() {
        let c0 = compress_d(to_canonical(poly.coeffs[2 * i]), 4) as u8;
        let c1 = compress_d(to_canonical(poly.coeffs[2 * i + 1]), 4) as u8;
        *dst = c0 | (c1 << 4);
    }
}

fn byte_decode_4_decompressed(bytes: &[u8; 128]) -> Poly {
    let mut poly = Poly::zero();
    for (i, &b) in bytes.iter().enumerate() {
        poly.coeffs[2 * i] = decompress_d((b & 0x0F) as u16, 4) as i16;
        poly.coeffs[2 * i + 1] = decompress_d((b >> 4) as u16, 4) as i16;
    }
    poly
}

fn byte_encode_1_compressed(poly: &Poly) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, dst) in out.iter_mut().enumerate() {
        let mut byte = 0u8;
        for bit in 0..8 {
            let c = compress_d(to_canonical(poly.coeffs[8 * i + bit]), 1) as u8;
            byte |= c << bit;
        }
        *dst = byte;
    }
    out
}

fn byte_decode_1_decompressed(msg: &[u8; 32]) -> Poly {
    let mut poly = Poly::zero();
    for (i, &byte) in msg.iter().enumerate() {
        for bit in 0..8 {
            let b = ((byte >> bit) & 1) as u16;
            poly.coeffs[8 * i + bit] = decompress_d(b, 1) as i16;
        }
    }
    poly
}

// ── K-PKE (FIPS 203 Algorithms 13, 14, 15) ───────────────────────────────────────────────────────

fn generate_matrix_a(rho: &[u8; 32]) -> [[Poly; MLKEM768_K]; MLKEM768_K] {
    core::array::from_fn(|i| core::array::from_fn(|j| sample_ntt(rho, j as u8, i as u8)))
}

type KpkeKeygenFull = (
    [u8; MLKEM768_EK_LEN],
    [u8; 1152],
    [[Poly; MLKEM768_K]; MLKEM768_K],
    [Poly; MLKEM768_K],
    [Poly; MLKEM768_K],
);

/// FIPS 203 Algorithm 13 (`K-PKE.KeyGen`) returning `(ek_pke, dk_pke, a_hat, t_hat, s_hat)`.
fn kpke_keygen_full(d: &[u8; 32]) -> KpkeKeygenFull {
    // FIPS 203 Final Section 5.1 Algorithm 13 line 1: (rho, sigma) <- G(d || k) with k = 3!
    let (rho, mut sigma) = hash_g_pair(d, &[MLKEM768_K as u8]);
    let a_hat = generate_matrix_a(&rho);

    let mut n = 0u8;
    let mut s_hat: [Poly; MLKEM768_K] = core::array::from_fn(|_| {
        let mut prf_out = prf_eta2(&sigma, n);
        n += 1;
        let mut p = sample_poly_cbd2(&prf_out);
        zeroize_u8(&mut prf_out);
        p.ntt();
        p
    });
    let e_hat: [Poly; MLKEM768_K] = core::array::from_fn(|_| {
        let mut prf_out = prf_eta2(&sigma, n);
        n += 1;
        let mut p = sample_poly_cbd2(&prf_out);
        zeroize_u8(&mut prf_out);
        p.ntt();
        p
    });
    zeroize_u8(&mut sigma);

    // t_hat = A_hat * s_hat + e_hat
    let t_hat: [Poly; MLKEM768_K] = core::array::from_fn(|i| {
        let mut acc = Poly::zero();
        for j in 0..MLKEM768_K {
            acc.basemul_acc_div_r(&a_hat[i][j], &s_hat[j]);
        }
        acc.finish_dot_product();
        acc.add_assign(&e_hat[i]);
        acc
    });

    let mut ek_pke = [0u8; MLKEM768_EK_LEN];
    let mut dk_pke = [0u8; 1152];
    for i in 0..MLKEM768_K {
        let ek_chunk: &mut [u8; 384] = (&mut ek_pke[i * 384..(i + 1) * 384]).try_into().unwrap();
        byte_encode_12(&t_hat[i], ek_chunk);

        let dk_chunk: &mut [u8; 384] = (&mut dk_pke[i * 384..(i + 1) * 384]).try_into().unwrap();
        byte_encode_12(&s_hat[i], dk_chunk);
    }
    ek_pke[1152..1184].copy_from_slice(&rho);

    // Normalize s_hat coeffs to canonical [0, q-1] matching ByteDecode_12(dk_pke)
    for p in &mut s_hat {
        for c in &mut p.coeffs {
            *c = to_canonical(*c) as i16;
        }
    }
    (ek_pke, dk_pke, a_hat, t_hat, s_hat)
}

/// FIPS 203 Algorithm 14 (`K-PKE.Encrypt`) using pre-expanded `(a_hat, t_hat)`.
fn kpke_encrypt_expanded(
    a_hat: &[[Poly; MLKEM768_K]; MLKEM768_K],
    t_hat: &[Poly; MLKEM768_K],
    msg: &[u8; 32],
    r: &[u8; 32],
) -> [u8; MLKEM768_CT_LEN] {
    let mut n = 0u8;
    let y_hat: [Poly; MLKEM768_K] = core::array::from_fn(|_| {
        let mut prf_out = prf_eta2(r, n);
        n += 1;
        let mut p = sample_poly_cbd2(&prf_out);
        zeroize_u8(&mut prf_out);
        p.ntt();
        p
    });
    let e1: [Poly; MLKEM768_K] = core::array::from_fn(|_| {
        let mut prf_out = prf_eta2(r, n);
        n += 1;
        let p = sample_poly_cbd2(&prf_out);
        zeroize_u8(&mut prf_out);
        p
    });
    let e2 = {
        let mut prf_out = prf_eta2(r, n);
        let p = sample_poly_cbd2(&prf_out);
        zeroize_u8(&mut prf_out);
        p
    };

    // u = NTT^{-1}(A_hat^T * y_hat) + e1
    let mut ct = [0u8; MLKEM768_CT_LEN];
    for i in 0..MLKEM768_K {
        let mut u_i = Poly::zero();
        for j in 0..MLKEM768_K {
            // (A_hat^T)[i][j] = A_hat[j][i]
            u_i.basemul_acc_div_r(&a_hat[j][i], &y_hat[j]);
        }
        u_i.finish_dot_product();
        u_i.intt();
        u_i.add_assign(&e1[i]);
        let dst: &mut [u8; 320] = (&mut ct[i * 320..(i + 1) * 320]).try_into().unwrap();
        byte_encode_10_compressed(&u_i, dst);
    }

    // v = NTT^{-1}(t_hat^T * y_hat) + e2 + Decompress_1(ByteDecode_1(msg))
    let mut v = Poly::zero();
    for j in 0..MLKEM768_K {
        v.basemul_acc_div_r(&t_hat[j], &y_hat[j]);
    }
    v.finish_dot_product();
    v.intt();
    v.add_assign(&e2);
    let mu = byte_decode_1_decompressed(msg);
    v.add_assign(&mu);
    let v_dst: &mut [u8; 128] = (&mut ct[960..1088]).try_into().unwrap();
    byte_encode_4_compressed(&v, v_dst);

    ct
}

/// FIPS 203 Algorithm 15 (`K-PKE.Decrypt`) using pre-decoded `s_hat`.
fn kpke_decrypt_expanded(s_hat: &[Poly; MLKEM768_K], ct: &[u8; MLKEM768_CT_LEN]) -> [u8; 32] {
    let mut u_hat: [Poly; MLKEM768_K] = core::array::from_fn(|i| {
        let src: &[u8; 320] = ct[i * 320..(i + 1) * 320].try_into().unwrap();
        let mut p = byte_decode_10_decompressed(src);
        p.ntt();
        p
    });
    let v_prime = byte_decode_4_decompressed(ct[960..1088].try_into().unwrap());

    let mut su = Poly::zero();
    for j in 0..MLKEM768_K {
        su.basemul_acc_div_r(&s_hat[j], &u_hat[j]);
    }
    su.finish_dot_product();
    su.intt();

    let mut w = v_prime;
    w.sub_assign(&su);
    let m = byte_encode_1_compressed(&w);
    // Drop clears `u_hat`, `su`, `w` automatically via `Poly::drop`.
    let _ = &mut u_hat;
    m
}

// ── Public NIST FIPS 203 ML-KEM-768 Types & API ──────────────────────────────────────────────────

/// Validated `ML-KEM-768` Encapsulation Key (`ek`, 1,184 bytes).
///
/// Guarantees FIPS 203 Section 7.2 modulus validation (`all coefficients < 3329`) upon construction.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem768EncapsulationKey {
    bytes: [u8; MLKEM768_EK_LEN],
}

impl std::fmt::Debug for MlKem768EncapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem768EncapsulationKey")
            .field("len", &MLKEM768_EK_LEN)
            .field("h_ek_prefix", &&self.hash()[..4])
            .finish()
    }
}

impl MlKem768EncapsulationKey {
    /// Validate and construct an encapsulation key from 1,184 raw bytes (FIPS 203 Section 7.2).
    ///
    /// Rejects any slice whose length is not `1184` or where any 12-bit coefficient is `>= 3329`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MLKEM768_EK_LEN {
            return Err(DbError::InvalidArgument(format!(
                "ML-KEM-768 encapsulation key must be {MLKEM768_EK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        for i in 0..MLKEM768_K {
            let chunk: &[u8; 384] = bytes[i * 384..(i + 1) * 384].try_into().unwrap();
            let _ = byte_decode_12_checked(chunk)?;
        }
        let mut arr = [0u8; MLKEM768_EK_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self { bytes: arr })
    }

    /// Borrow the 1,184-byte canonical FIPS 203 encapsulation key encoding.
    pub fn as_bytes(&self) -> &[u8; MLKEM768_EK_LEN] {
        &self.bytes
    }

    /// Compute `H(ek) = SHA3-256(ek)` (FIPS 203).
    pub fn hash(&self) -> [u8; 32] {
        sha3_256(&self.bytes)
    }

    /// FIPS 203 Algorithm 17 (`ML-KEM.Encaps_internal(ek, m)`).
    pub fn encapsulate_internal(&self, m: &[u8; 32]) -> (MlKem768SharedSecret, MlKem768Ciphertext) {
        let t_hat: [Poly; MLKEM768_K] = core::array::from_fn(|i| {
            let chunk: &[u8; 384] = self.bytes[i * 384..(i + 1) * 384].try_into().unwrap();
            byte_decode_12_checked(chunk).expect("validated encapsulation key")
        });
        let rho: &[u8; 32] = self.bytes[1152..1184].try_into().unwrap();
        let a_hat = generate_matrix_a(rho);
        let h_ek = sha3_256(&self.bytes);

        let (k, mut r) = hash_g_pair(m, &h_ek);
        let ct = kpke_encrypt_expanded(&a_hat, &t_hat, m, &r);
        zeroize_u8(&mut r);
        (MlKem768SharedSecret(k), MlKem768Ciphertext(ct))
    }

    /// FIPS 203 Algorithm 20 (`ML-KEM.Encaps(ek)`) using OS CSPRNG (`getrandom`).
    #[cfg(feature = "full")]
    pub fn encapsulate(&self) -> Result<(MlKem768SharedSecret, MlKem768Ciphertext)> {
        let mut m = [0u8; 32];
        getrandom::getrandom(&mut m).map_err(|e| {
            DbError::Io(std::io::Error::other(format!(
                "OS CSPRNG getrandom failed for ML-KEM-768 encapsulation randomness: {e}"
            )))
        })?;
        let out = self.encapsulate_internal(&m);
        zeroize_u8(&mut m);
        Ok(out)
    }
}

/// `ML-KEM-768` Decapsulation Key (`dk`, 2,400 bytes) with volatile zeroization on `Drop`.
pub struct MlKem768DecapsulationKey {
    bytes: [u8; MLKEM768_DK_LEN],
}

impl Drop for MlKem768DecapsulationKey {
    fn drop(&mut self) {
        zeroize_u8(&mut self.bytes);
    }
}

impl std::fmt::Debug for MlKem768DecapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem768DecapsulationKey")
            .field("len", &MLKEM768_DK_LEN)
            .field("bytes", &"<REDACTED>")
            .finish()
    }
}

impl MlKem768DecapsulationKey {
    /// Validate and parse a 2,400-byte FIPS 203 decapsulation key (`dk_pke || ek || H(ek) || z`).
    ///
    /// Performs FIPS 203 Section 7.3 integrity checks:
    /// - exact length (`2400` bytes),
    /// - strict modulus check on both `dk_pke` and embedded `ek` (`coeff < 3329`),
    /// - constant-time check that `SHA3-256(ek) == h`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MLKEM768_DK_LEN {
            return Err(DbError::InvalidArgument(format!(
                "ML-KEM-768 decapsulation key must be {MLKEM768_DK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        // Validate dk_pke modulus
        for i in 0..MLKEM768_K {
            let chunk: &[u8; 384] = bytes[i * 384..(i + 1) * 384].try_into().unwrap();
            let _ = byte_decode_12_checked(chunk)?;
        }
        // Validate embedded ek modulus
        let ek_slice = &bytes[1152..2336];
        let _ = MlKem768EncapsulationKey::from_bytes(ek_slice)?;
        // Validate H(ek) hash check (FIPS 203 Section 7.3)
        let expected_h = sha3_256(ek_slice);
        let stored_h: &[u8; 32] = bytes[2336..2368].try_into().unwrap();
        if !ct_eq_32(&expected_h, stored_h) {
            return Err(DbError::InvalidArgument(
                "ML-KEM-768 decapsulation key failed H(ek) hash integrity check".into(),
            ));
        }
        let mut arr = [0u8; MLKEM768_DK_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self { bytes: arr })
    }

    /// Borrow the raw 2,400-byte decapsulation key bytes.
    pub fn as_bytes(&self) -> &[u8; MLKEM768_DK_LEN] {
        &self.bytes
    }

    /// Extract the embedded validated 1,184-byte encapsulation key (`ek`).
    pub fn encapsulation_key(&self) -> MlKem768EncapsulationKey {
        let mut ek = [0u8; MLKEM768_EK_LEN];
        ek.copy_from_slice(&self.bytes[1152..2336]);
        MlKem768EncapsulationKey { bytes: ek }
    }

    /// FIPS 203 Algorithm 18 (`ML-KEM.Decaps_internal(dk, c)`) with constant-time implicit rejection.
    pub fn decapsulate(&self, ct: &MlKem768Ciphertext) -> MlKem768SharedSecret {
        let s_hat: [Poly; MLKEM768_K] = core::array::from_fn(|i| {
            let chunk: &[u8; 384] = self.bytes[i * 384..(i + 1) * 384].try_into().unwrap();
            byte_decode_12_checked(chunk).expect("validated decapsulation key")
        });
        let ek_slice = &self.bytes[1152..2336];
        let t_hat: [Poly; MLKEM768_K] = core::array::from_fn(|i| {
            let chunk: &[u8; 384] = ek_slice[i * 384..(i + 1) * 384].try_into().unwrap();
            byte_decode_12_checked(chunk).expect("validated embedded ek")
        });
        let rho: &[u8; 32] = ek_slice[1152..1184].try_into().unwrap();
        let a_hat = generate_matrix_a(rho);
        let h_ek: &[u8; 32] = self.bytes[2336..2368].try_into().unwrap();
        let z: &[u8; 32] = self.bytes[2368..2400].try_into().unwrap();

        decapsulate_expanded(&a_hat, &t_hat, &s_hat, h_ek, z, &ct.0)
    }

    /// Decapsulate from a raw ciphertext byte slice (validates exact length `1088`).
    pub fn decapsulate_bytes(&self, ct_bytes: &[u8]) -> Result<MlKem768SharedSecret> {
        let ct = MlKem768Ciphertext::from_bytes(ct_bytes)?;
        Ok(self.decapsulate(&ct))
    }
}

fn decapsulate_expanded(
    a_hat: &[[Poly; MLKEM768_K]; MLKEM768_K],
    t_hat: &[Poly; MLKEM768_K],
    s_hat: &[Poly; MLKEM768_K],
    h_ek: &[u8; 32],
    z: &[u8; 32],
    ct: &[u8; MLKEM768_CT_LEN],
) -> MlKem768SharedSecret {
    let mut m_prime = kpke_decrypt_expanded(s_hat, ct);
    let (mut k_prime, mut r_prime) = hash_g_pair(&m_prime, h_ek);
    let mut k_bar = hash_j(z, ct);
    let mut ct_prime = kpke_encrypt_expanded(a_hat, t_hat, &m_prime, &r_prime);

    let neq_mask = ct_neq_mask(ct, &ct_prime);
    let k_out = ct_select_32(&k_prime, &k_bar, neq_mask);

    zeroize_u8(&mut m_prime);
    zeroize_u8(&mut k_prime);
    zeroize_u8(&mut r_prime);
    zeroize_u8(&mut k_bar);
    zeroize_u8(&mut ct_prime);

    MlKem768SharedSecret(k_out)
}

/// `ML-KEM-768` Ciphertext (`1,088` bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem768Ciphertext(pub [u8; MLKEM768_CT_LEN]);

impl std::fmt::Debug for MlKem768Ciphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem768Ciphertext")
            .field("len", &MLKEM768_CT_LEN)
            .finish()
    }
}

impl MlKem768Ciphertext {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MLKEM768_CT_LEN {
            return Err(DbError::InvalidArgument(format!(
                "ML-KEM-768 ciphertext must be {MLKEM768_CT_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; MLKEM768_CT_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; MLKEM768_CT_LEN] {
        &self.0
    }
}

/// `ML-KEM-768` 32-byte Shared Secret with volatile zeroization on `Drop`.
#[derive(Clone)]
pub struct MlKem768SharedSecret(pub [u8; MLKEM768_SS_LEN]);

impl Drop for MlKem768SharedSecret {
    fn drop(&mut self) {
        zeroize_u8(&mut self.0);
    }
}

impl std::fmt::Debug for MlKem768SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem768SharedSecret")
            .field("bytes", &"<REDACTED>")
            .finish()
    }
}

impl MlKem768SharedSecret {
    pub fn as_bytes(&self) -> &[u8; MLKEM768_SS_LEN] {
        &self.0
    }
}

/// Pre-expanded `ML-KEM-768` KeyPair caching `A_hat`, `t_hat`, `s_hat`, and `H(ek)` for
/// high-throughput per-block hybrid envelope encryption (`TAE3` Suite 6) with identical
/// bit-for-bit FIPS 203 outputs and automatic volatile zeroization on `Drop`.
pub struct MlKem768KeyPair {
    ek: MlKem768EncapsulationKey,
    dk: MlKem768DecapsulationKey,
    a_hat: [[Poly; MLKEM768_K]; MLKEM768_K],
    t_hat: [Poly; MLKEM768_K],
    s_hat: [Poly; MLKEM768_K],
    h_ek: [u8; 32],
    z: [u8; 32],
}

impl Drop for MlKem768KeyPair {
    fn drop(&mut self) {
        zeroize_u8(&mut self.z);
        // `dk` and all `Poly` members (`s_hat`, etc.) volatile-zeroize in their own `Drop`.
    }
}

impl std::fmt::Debug for MlKem768KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem768KeyPair")
            .field("ek", &self.ek)
            .field("dk", &"<REDACTED>")
            .finish()
    }
}

impl MlKem768KeyPair {
    /// FIPS 203 Algorithm 16 (`ML-KEM.KeyGen_internal(d, z)`).
    pub fn from_seed(d: &[u8; 32], z: &[u8; 32]) -> Self {
        let (ek_pke, mut dk_pke, a_hat, t_hat, s_hat) = kpke_keygen_full(d);
        let h_ek = sha3_256(&ek_pke);

        let mut dk_bytes = [0u8; MLKEM768_DK_LEN];
        dk_bytes[0..1152].copy_from_slice(&dk_pke);
        dk_bytes[1152..2336].copy_from_slice(&ek_pke);
        dk_bytes[2336..2368].copy_from_slice(&h_ek);
        dk_bytes[2368..2400].copy_from_slice(z);
        zeroize_u8(&mut dk_pke);

        Self {
            ek: MlKem768EncapsulationKey { bytes: ek_pke },
            dk: MlKem768DecapsulationKey { bytes: dk_bytes },
            a_hat,
            t_hat,
            s_hat,
            h_ek,
            z: *z,
        }
    }

    /// FIPS 203 Algorithm 19 (`ML-KEM.KeyGen()`) using OS CSPRNG (`getrandom`).
    #[cfg(feature = "full")]
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; MLKEM768_SEED_LEN];
        getrandom::getrandom(&mut seed).map_err(|e| {
            DbError::Io(std::io::Error::other(format!(
                "OS CSPRNG getrandom failed for ML-KEM-768 KeyGen: {e}"
            )))
        })?;
        let d: &[u8; 32] = seed[..32].try_into().unwrap();
        let z: &[u8; 32] = seed[32..].try_into().unwrap();
        let kp = Self::from_seed(d, z);
        zeroize_u8(&mut seed);
        Ok(kp)
    }

    pub fn encapsulation_key(&self) -> &MlKem768EncapsulationKey {
        &self.ek
    }

    pub fn decapsulation_key(&self) -> &MlKem768DecapsulationKey {
        &self.dk
    }

    pub fn ek_hash(&self) -> &[u8; 32] {
        &self.h_ek
    }

    /// Fast FIPS 203 `ML-KEM.Encaps_internal` reusing pre-expanded public `A_hat` and `t_hat`.
    /// Output is bit-for-bit identical to `self.encapsulation_key().encapsulate_internal(m)`.
    pub fn encapsulate_internal_fast(
        &self,
        m: &[u8; 32],
    ) -> (MlKem768SharedSecret, MlKem768Ciphertext) {
        let (k, mut r) = hash_g_pair(m, &self.h_ek);
        let ct = kpke_encrypt_expanded(&self.a_hat, &self.t_hat, m, &r);
        zeroize_u8(&mut r);
        (MlKem768SharedSecret(k), MlKem768Ciphertext(ct))
    }

    /// Fast FIPS 203 `ML-KEM.Encaps` using OS CSPRNG and pre-expanded public `A_hat` and `t_hat`.
    #[cfg(feature = "full")]
    pub fn encapsulate_fast(&self) -> Result<(MlKem768SharedSecret, MlKem768Ciphertext)> {
        let mut m = [0u8; 32];
        getrandom::getrandom(&mut m).map_err(|e| {
            DbError::Io(std::io::Error::other(format!(
                "OS CSPRNG getrandom failed for ML-KEM-768 Encaps: {e}"
            )))
        })?;
        let out = self.encapsulate_internal_fast(&m);
        zeroize_u8(&mut m);
        Ok(out)
    }

    /// Fast FIPS 203 `ML-KEM.Decaps_internal` reusing pre-expanded `A_hat`, `t_hat`, `s_hat`.
    /// Output is bit-for-bit identical to `self.decapsulation_key().decapsulate(ct)`.
    pub fn decapsulate_fast(&self, ct: &MlKem768Ciphertext) -> MlKem768SharedSecret {
        decapsulate_expanded(
            &self.a_hat,
            &self.t_hat,
            &self.s_hat,
            &self.h_ek,
            &self.z,
            &ct.0,
        )
    }
}

/// Top-level FIPS 203 `ML-KEM.KeyGen_internal(d, z)` returning `(ek, dk)`.
pub fn mlkem768_keygen_internal(
    d: &[u8; 32],
    z: &[u8; 32],
) -> (MlKem768EncapsulationKey, MlKem768DecapsulationKey) {
    let kp = MlKem768KeyPair::from_seed(d, z);
    (kp.ek.clone(), MlKem768DecapsulationKey { bytes: kp.dk.bytes })
}

/// Top-level FIPS 203 `ML-KEM.Encaps_internal(ek, m)` returning `(ss, ct)`.
pub fn mlkem768_encaps_internal(
    ek: &MlKem768EncapsulationKey,
    m: &[u8; 32],
) -> (MlKem768SharedSecret, MlKem768Ciphertext) {
    ek.encapsulate_internal(m)
}

/// Top-level FIPS 203 `ML-KEM.Decaps_internal(dk, ct)` returning `ss` (with implicit rejection).
pub fn mlkem768_decaps_internal(
    dk: &MlKem768DecapsulationKey,
    ct: &MlKem768Ciphertext,
) -> MlKem768SharedSecret {
    dk.decapsulate(ct)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::base64::hex_encode;

    #[test]
    fn test_barrett_and_compress_exhaustive() {
        // Exhaustively verify `to_canonical` across ALL 65,536 i16 inputs!
        for x in i16::MIN..=i16::MAX {
            let expected = (x as i32).rem_euclid(3329) as u16;
            assert_eq!(to_canonical(x), expected, "to_canonical failed for {x}");
        }
        // Exhaustively verify constant-time `compress_d` against exact division for all x in 0..3329!
        for d in [1u32, 4, 10] {
            for x in 0..MLKEM_Q {
                let exact = ((((x as u64) << d) + 1664) / 3329) & ((1u64 << d) - 1);
                assert_eq!(
                    compress_d(x, d),
                    exact as u16,
                    "compress_d mismatch at d={d}, x={x}"
                );
            }
        }
    }

    #[test]
    fn test_ntt_roundtrip() {
        let mut orig = Poly::zero();
        for (i, coeff) in orig.coeffs.iter_mut().enumerate().take(MLKEM_N) {
            *coeff = ((i * 137 + 42) % 3329) as i16;
        }
        let mut p = orig.clone();
        p.ntt();
        p.intt();
        for (got, expected) in p.coeffs.iter().zip(orig.coeffs.iter()).take(MLKEM_N) {
            assert_eq!(to_canonical(*got), *expected as u16);
        }
    }

    #[test]
    fn test_fips202_official_kat_vectors() {
        assert_eq!(
            hex_encode(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex_encode(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex_encode(&sha3_512(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(
            hex_encode(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        let mut out32 = [0u8; 32];
        shake128(b"", &mut out32);
        assert_eq!(
            hex_encode(&out32),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        shake128(b"abc", &mut out32);
        assert_eq!(
            hex_encode(&out32),
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
        );
        let mut out64 = [0u8; 64];
        shake256(b"", &mut out64);
        assert_eq!(
            hex_encode(&out64),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        );
        shake256(b"abc", &mut out64);
        assert_eq!(
            hex_encode(&out64),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
        );
    }

    #[test]
    fn test_fips203_c2sp_cctv_accumulated_100_vectors() {
        // Official NIST FIPS 203 Final / C2SP CCTV accumulated 100-iteration test vector
        // (matching Go 1.24 FIPS-140-3 certified `crypto/mlkem` TestAccumulated -short).
        let mut rng = Shake128Xof::new();
        let mut acc = Shake128Xof::new();
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut m = [0u8; 32];
        let mut ct1 = [0u8; MLKEM768_CT_LEN];

        for _ in 0..100 {
            rng.squeeze(&mut d);
            rng.squeeze(&mut z);
            let kp = MlKem768KeyPair::from_seed(&d, &z);
            acc.absorb(kp.encapsulation_key().as_bytes());

            rng.squeeze(&mut m);
            let (k, ct) = kp.encapsulate_internal_fast(&m);
            let (k_slow, ct_slow) = kp.encapsulation_key().encapsulate_internal(&m);
            assert_eq!(k.as_bytes(), k_slow.as_bytes());
            assert_eq!(ct.as_bytes(), ct_slow.as_bytes());

            acc.absorb(ct.as_bytes());
            acc.absorb(k.as_bytes());

            let kk = kp.decapsulate_fast(&ct);
            let kk_slow = kp.decapsulation_key().decapsulate(&ct);
            assert_eq!(kk.as_bytes(), k.as_bytes());
            assert_eq!(kk_slow.as_bytes(), k.as_bytes());

            rng.squeeze(&mut ct1);
            let bad_ct = MlKem768Ciphertext(ct1);
            let k1 = kp.decapsulate_fast(&bad_ct);
            let k1_slow = kp.decapsulation_key().decapsulate(&bad_ct);
            assert_eq!(k1.as_bytes(), k1_slow.as_bytes());
            acc.absorb(k1.as_bytes());
        }

        let mut digest = [0u8; 32];
        acc.squeeze(&mut digest);
        assert_eq!(
            hex_encode(&digest),
            "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415"
        );
    }

    #[test]
    fn test_fips203_c2sp_cctv_accumulated_10000_vectors() {
        // Official NIST FIPS 203 Final / C2SP CCTV accumulated 10,000-iteration test vector.
        let mut rng = Shake128Xof::new();
        let mut acc = Shake128Xof::new();
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut m = [0u8; 32];
        let mut ct1 = [0u8; MLKEM768_CT_LEN];

        for _ in 0..10_000 {
            rng.squeeze(&mut d);
            rng.squeeze(&mut z);
            let kp = MlKem768KeyPair::from_seed(&d, &z);
            acc.absorb(kp.encapsulation_key().as_bytes());

            rng.squeeze(&mut m);
            let (k, ct) = kp.encapsulate_internal_fast(&m);
            acc.absorb(ct.as_bytes());
            acc.absorb(k.as_bytes());

            let kk = kp.decapsulate_fast(&ct);
            assert_eq!(kk.as_bytes(), k.as_bytes());

            rng.squeeze(&mut ct1);
            let k1 = kp.decapsulate_fast(&MlKem768Ciphertext(ct1));
            acc.absorb(k1.as_bytes());
        }

        let mut digest = [0u8; 32];
        acc.squeeze(&mut digest);
        assert_eq!(
            hex_encode(&digest),
            "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc"
        );
    }
}
