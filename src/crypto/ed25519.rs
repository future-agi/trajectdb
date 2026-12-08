//! Pure-Rust, Zero-Dependency **RFC 8032 `Ed25519`** Digital Signatures +
//! **NIST FIPS 180-4 `SHA-512`**.
//!
//! Works identically across native `full`, `edge`, and bare `wasm32-unknown-unknown` builds
//! with ZERO external dependencies and ZERO `unsafe` outside volatile memory zeroization.
//!
//! Security & Compliance Properties:
//! - Exact RFC 8032 §5.1 twisted Edwards curve `-x^2 + y^2 = 1 + d*x^2*y^2` over `GF(2^255 - 19)`
//!   using extended homogeneous coordinates `(X:Y:Z:T)` with complete unified addition (`add-2008-hwcd-3`)
//!   and dedicated doubling (`dbl-2008-hwcd`).
//! - Constant-time fixed-window (4-bit) scalar multiplication with constant-time table lookup
//!   for all secret-scalar operations (`[s]B`, `[r]B`) and constant-time 512-bit modular scalar
//!   reduction mod `L` (ZERO secret-dependent branches or secret-indexed memory accesses).
//! - Strict RFC 8032 / ZIP-215 / `verify_strict` malleability & small-order rejection:
//!   - Rejects non-canonical scalars `S >= L`.
//!   - Rejects non-canonical y-coordinates `Y >= 2^255 - 19` and negative zero `(x = 0, sign = 1)`.
//!   - Rejects all 8 small-order torsion points (`8*P == O`) for BOTH public key `A` and signature `R`.
//!   - Verifies exact group equation `[S]B == R + [k]A`.
//! - Volatile zeroization (`Drop`) on secret signing keys, expanded scalars/prefixes, and SHA-512 states.

use core::sync::atomic::{Ordering, compiler_fence};

use crate::error::{DbError, Result};

/// `Ed25519` secret seed length in bytes (`32`).
pub const ED25519_SEED_LEN: usize = 32;
/// `Ed25519` compressed public key length in bytes (`32`).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// `Ed25519` signature length in bytes (`64`).
pub const ED25519_SIGNATURE_LEN: usize = 64;

const MASK51: u64 = (1u64 << 51) - 1;
/// `4 * p` in 5x51-bit limbs for underflow-free subtraction.
const FOUR_P_0: u64 = 4 * ((1u64 << 51) - 19);
const FOUR_P_14: u64 = 4 * ((1u64 << 51) - 1);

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

// ── NIST FIPS 180-4 SHA-512 (Pure Rust, Zero External Crates) ────────────────────────────────────

const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
];

/// Streaming NIST FIPS 180-4 `SHA-512` hasher with volatile zeroization on `Drop`.
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Drop for Sha512 {
    fn drop(&mut self) {
        zeroize_u64(&mut self.state);
        zeroize_u8(&mut self.buf);
        self.buf_len = 0;
        self.total_len = 0;
    }
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    pub fn new() -> Self {
        Self {
            state: SHA512_IV,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                block[8 * i],
                block[8 * i + 1],
                block[8 * i + 2],
                block[8 * i + 3],
                block[8 * i + 4],
                block[8 * i + 5],
                block[8 * i + 6],
                block[8 * i + 7],
            ]);
        }
        for t in 16..80 {
            let s0 = w[t - 15].rotate_right(1) ^ w[t - 15].rotate_right(8) ^ (w[t - 15] >> 7);
            let s1 = w[t - 2].rotate_right(19) ^ w[t - 2].rotate_right(61) ^ (w[t - 2] >> 6);
            w[t] = s1
                .wrapping_add(w[t - 7])
                .wrapping_add(s0)
                .wrapping_add(w[t - 16]);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for t in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);

        zeroize_u64(&mut w);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let mut block = self.buf;
                Self::compress(&mut self.state, &block);
                zeroize_u8(&mut block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 128 {
            let (blk, rest) = data.split_at(128);
            let blk_arr: &[u8; 128] = blk.try_into().unwrap();
            Self::compress(&mut self.state, blk_arr);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            self.buf[self.buf_len..128].fill(0);
            let mut block = self.buf;
            Self::compress(&mut self.state, &block);
            zeroize_u8(&mut block);
            self.buf.fill(0);
            self.buf_len = 0;
        } else {
            self.buf[self.buf_len..112].fill(0);
        }
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let mut block = self.buf;
        Self::compress(&mut self.state, &block);
        zeroize_u8(&mut block);

        let mut out = [0u8; 64];
        for i in 0..8 {
            out[8 * i..8 * (i + 1)].copy_from_slice(&self.state[i].to_be_bytes());
        }
        out
    }
}

/// One-shot NIST FIPS 180-4 `SHA-512` digest.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

// ── GF(2^255 - 19) Field Element (5 x 51-bit limbs) ──────────────────────────────────────────────

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Twisted Edwards curve parameter `d = -121665 / 121666 mod (2^255 - 19)`.
    const D: Self = Self([
        929_955_233_495_203,
        466_365_720_129_213,
        1_662_059_464_998_953,
        2_033_849_074_728_123,
        1_442_794_654_840_575,
    ]);
    /// `2 * d mod (2^255 - 19)`.
    const D2: Self = Self([
        1_859_910_466_990_425,
        932_731_440_258_426,
        1_072_319_116_312_658,
        1_815_898_335_770_999,
        633_789_495_995_903,
    ]);
    /// `sqrt(-1) = 2^{(p-1)/4} mod (2^255 - 19)`.
    const SQRT_M1: Self = Self([
        1_718_705_420_411_056,
        234_908_883_556_509,
        2_233_514_472_574_048,
        2_117_202_627_021_982,
        765_476_049_583_133,
    ]);
    /// RFC 8032 basepoint `B.x`.
    const BX: Self = Self([
        1_738_742_601_995_546,
        1_146_398_526_822_698,
        2_070_867_633_025_821,
        562_264_141_797_630,
        587_772_402_128_613,
    ]);
    /// RFC 8032 basepoint `B.y = 4/5 mod p`.
    const BY: Self = Self([
        1_801_439_850_948_184,
        1_351_079_888_211_148,
        450_359_962_737_049,
        900_719_925_474_099,
        1_801_439_850_948_198,
    ]);
    /// RFC 8032 basepoint `B.x * B.y mod p`.
    const BT: Self = Self([
        1_841_354_044_333_475,
        16_398_895_984_059,
        755_974_180_946_558,
        900_171_276_175_154,
        1_821_297_809_914_039,
    ]);

    /// Strictly decode a 32-byte little-endian y-coordinate (bit 255 cleared by caller),
    /// rejecting ANY non-canonical value `y >= 2^255 - 19`.
    fn from_canonical_y_bytes(bytes: &[u8; 32]) -> Option<Self> {
        // p = 2^255 - 19 = [0xed, 0xff, ..., 0xff, 0x7f] in little-endian.
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;

        let all_mid_ff = y_bytes[1..31].iter().all(|&b| b == 0xff);
        if y_bytes[31] == 0x7f && all_mid_ff && y_bytes[0] >= 0xed {
            return None;
        }

        let load8 = |off: usize| -> u64 {
            u64::from_le_bytes(y_bytes[off..off + 8].try_into().unwrap())
        };
        let h0 = load8(0) & MASK51;
        let h1 = (load8(6) >> 3) & MASK51;
        let h2 = (load8(12) >> 6) & MASK51;
        let h3 = (load8(19) >> 1) & MASK51;
        let h4 = (load8(24) >> 12) & MASK51;
        Some(Self([h0, h1, h2, h3, h4]))
    }

    #[inline(always)]
    fn reduce_weak(self) -> Self {
        let mut h0 = self.0[0];
        let mut h1 = self.0[1];
        let mut h2 = self.0[2];
        let mut h3 = self.0[3];
        let mut h4 = self.0[4];

        let c0 = h0 >> 51;
        h0 &= MASK51;
        h1 += c0;
        let c1 = h1 >> 51;
        h1 &= MASK51;
        h2 += c1;
        let c2 = h2 >> 51;
        h2 &= MASK51;
        h3 += c2;
        let c3 = h3 >> 51;
        h3 &= MASK51;
        h4 += c3;
        let c4 = h4 >> 51;
        h4 &= MASK51;
        h0 += c4 * 19;

        Self([h0, h1, h2, h3, h4])
    }

    /// Canonical constant-time serialization to 32 little-endian bytes modulo `2^255 - 19`.
    fn to_bytes(self) -> [u8; 32] {
        let mut h0 = self.0[0];
        let mut h1 = self.0[1];
        let mut h2 = self.0[2];
        let mut h3 = self.0[3];
        let mut h4 = self.0[4];

        for _ in 0..2 {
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
        }

        let mut q = (h0 + 19) >> 51;
        q = (h1 + q) >> 51;
        q = (h2 + q) >> 51;
        q = (h3 + q) >> 51;
        q = (h4 + q) >> 51;

        h0 += 19 * q;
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
        h4 &= MASK51;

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
        let r = rhs.reduce_weak();
        Self([
            (self.0[0] + FOUR_P_0) - r.0[0],
            (self.0[1] + FOUR_P_14) - r.0[1],
            (self.0[2] + FOUR_P_14) - r.0[2],
            (self.0[3] + FOUR_P_14) - r.0[3],
            (self.0[4] + FOUR_P_14) - r.0[4],
        ])
    }

    #[inline(always)]
    fn neg(self) -> Self {
        Self::ZERO.sub(self).reduce_weak()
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

    #[inline]
    fn sq_n(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.sq();
        }
        self
    }

    /// Compute `(z^{2^250 - 1}, z^{11})` shared by `invert` and `pow22523`.
    fn pow250_1(self) -> (Self, Self) {
        let z2 = self.sq();
        let z9 = z2.sq_n(2).mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.sq().mul(z9);
        let z_10_0 = z_5_0.sq_n(5).mul(z_5_0);
        let z_20_0 = z_10_0.sq_n(10).mul(z_10_0);
        let z_40_0 = z_20_0.sq_n(20).mul(z_20_0);
        let z_50_0 = z_40_0.sq_n(10).mul(z_10_0);
        let z_100_0 = z_50_0.sq_n(50).mul(z_50_0);
        let z_200_0 = z_100_0.sq_n(100).mul(z_100_0);
        let z_250_0 = z_200_0.sq_n(50).mul(z_50_0);
        (z_250_0, z11)
    }

    /// Multiplicative inverse `z^{p - 2} = z^{2^255 - 21}`.
    fn invert(self) -> Self {
        let (z_250_0, z11) = self.pow250_1();
        z_250_0.sq_n(5).mul(z11)
    }

    /// Compute `z^{(p - 5) / 8} = z^{2^252 - 3}` for RFC 8032 square-root decompression.
    fn pow22523(self) -> Self {
        let (z_250_0, _) = self.pow250_1();
        z_250_0.sq_n(2).mul(self)
    }

    fn eq_ct(self, rhs: Self) -> bool {
        ct_eq_bytes(&self.to_bytes(), &rhs.to_bytes())
    }

    fn is_zero_ct(self) -> bool {
        ct_eq_bytes(&self.to_bytes(), &[0u8; 32])
    }
}

// ── Extended Twisted Edwards Point (X : Y : Z : T) ───────────────────────────────────────────────

#[derive(Clone, Copy)]
struct ExtendedPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtendedPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    const BASEPOINT: Self = Self {
        x: Fe::BX,
        y: Fe::BY,
        z: Fe::ONE,
        t: Fe::BT,
    };

    /// Complete unified twisted Edwards point addition (`add-2008-hwcd-3`, `a = -1`).
    /// Valid for all point pairs including doubling, inverses, and identity.
    #[inline]
    fn add(&self, other: &Self) -> Self {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(Fe::D2).mul(other.t);
        let z1z2 = self.z.mul(other.z);
        let d = z1z2.add(z1z2);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Dedicated twisted Edwards point doubling (`dbl-2008-hwcd`, `a = -1`).
    #[inline]
    fn double(&self) -> Self {
        let a = self.x.sq();
        let b = self.y.sq();
        let z2 = self.z.sq();
        let c = z2.add(z2);
        let ab = a.add(b);
        let e = self.x.add(self.y).sq().sub(ab);
        let g = b.sub(a);
        let f = g.sub(c);
        let h = Fe::ZERO.sub(ab);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Projective equality check (`X1*Z2 == X2*Z1 && Y1*Z2 == Y2*Z1`).
    fn eq_point(&self, other: &Self) -> bool {
        let x_eq = self.x.mul(other.z).eq_ct(other.x.mul(self.z));
        let y_eq = self.y.mul(other.z).eq_ct(other.y.mul(self.z));
        x_eq && y_eq
    }

    /// Returns `true` iff `self` is one of the 8 small-order torsion points (`8 * P == Identity`).
    fn is_small_order(&self) -> bool {
        let p8 = self.double().double().double();
        p8.eq_point(&Self::IDENTITY)
    }

    /// Encode point to canonical 32-byte RFC 8032 compressed representation.
    fn to_bytes(self) -> [u8; 32] {
        let recip = self.z.invert();
        let x = self.x.mul(recip);
        let y = self.y.mul(recip);
        let mut bytes = y.to_bytes();
        let x_bytes = x.to_bytes();
        bytes[31] |= (x_bytes[0] & 1) << 7;
        bytes
    }

    /// Strictly decompress a 32-byte RFC 8032 point:
    /// rejects non-canonical `Y >= p`, off-curve points, and negative zero `(x == 0, sign == 1)`.
    fn from_bytes_strict(bytes: &[u8; 32]) -> Option<Self> {
        let sign_bit = (bytes[31] >> 7) & 1;
        let y = Fe::from_canonical_y_bytes(bytes)?;
        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = Fe::D.mul(y2).add(Fe::ONE);

        // Candidate x = u * v^3 * (u * v^7)^{(p-5)/8} (RFC 8032 §5.1.3)
        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let uv3 = u.mul(v3);
        let uv7 = u.mul(v7);
        let mut x = uv3.mul(uv7.pow22523());

        let vx2 = v.mul(x.sq());
        if !vx2.eq_ct(u) {
            if vx2.eq_ct(u.neg()) {
                x = x.mul(Fe::SQRT_M1);
            } else {
                return None;
            }
        }

        // Strict canonical zero check (RFC 8032 §5.1.3): x == 0 with sign_bit == 1 is invalid!
        if x.is_zero_ct() && sign_bit == 1 {
            return None;
        }

        let x_bytes = x.to_bytes();
        if (x_bytes[0] & 1) != sign_bit {
            x = x.neg();
        }
        let x = x.reduce_weak();
        let t = x.mul(y);
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t,
        })
    }

    /// Constant-time conditional select from a 16-entry precomputed point table.
    #[inline(never)]
    fn ct_table_lookup(table: &[ExtendedPoint; 16], index: u8) -> Self {
        let target = core::hint::black_box(index as u64);
        let mut rx = [0u64; 5];
        let mut ry = [0u64; 5];
        let mut rz = [0u64; 5];
        let mut rt = [0u64; 5];

        for (i, pt) in table.iter().enumerate() {
            let diff = core::hint::black_box((i as u64) ^ target);
            // eq_bit == 1 iff diff == 0, else 0.
            let nz = ((diff | diff.wrapping_neg()) >> 63) & 1;
            let mask = core::hint::black_box(0u64.wrapping_sub(1 ^ nz));
            for limb in 0..5 {
                rx[limb] |= mask & pt.x.0[limb];
                ry[limb] |= mask & pt.y.0[limb];
                rz[limb] |= mask & pt.z.0[limb];
                rt[limb] |= mask & pt.t.0[limb];
            }
        }

        Self {
            x: Fe(rx),
            y: Fe(ry),
            z: Fe(rz),
            t: Fe(rt),
        }
    }

    /// Constant-time fixed-window (4-bit) scalar multiplication `[scalar] * self`.
    fn scalar_mul_ct(&self, scalar: &[u8; 32]) -> Self {
        let mut table = [Self::IDENTITY; 16];
        table[1] = *self;
        for i in 2..16 {
            table[i] = table[i - 1].add(self);
        }

        let mut acc = Self::IDENTITY;
        let mut first = true;
        for byte_idx in (0..32).rev() {
            let b = scalar[byte_idx];
            let hi = (b >> 4) & 0x0F;
            let lo = b & 0x0F;

            if first {
                acc = Self::ct_table_lookup(&table, hi);
                first = false;
            } else {
                acc = acc.double().double().double().double();
                let pt = Self::ct_table_lookup(&table, hi);
                acc = acc.add(&pt);
            }
            acc = acc.double().double().double().double();
            let pt = Self::ct_table_lookup(&table, lo);
            acc = acc.add(&pt);
        }

        // Zeroize precomputed table entries from stack
        for pt in &mut table {
            zeroize_u64(&mut pt.x.0);
            zeroize_u64(&mut pt.y.0);
            zeroize_u64(&mut pt.z.0);
            zeroize_u64(&mut pt.t.0);
        }
        acc
    }

    /// Constant-time scalar multiplication against the Ed25519 basepoint `B`.
    fn scalar_mul_basepoint_ct(scalar: &[u8; 32]) -> Self {
        Self::BASEPOINT.scalar_mul_ct(scalar)
    }
}

// ── Scalar Arithmetic Modulo Group Order L ───────────────────────────────────────────────────────

/// Ed25519 subgroup order `L = 2^252 + 27742317777372353535851937790883648493` in little-endian `u64` limbs.
const L_WORDS: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

#[inline]
fn bytes32_to_words(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes(b[0..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..16].try_into().unwrap()),
        u64::from_le_bytes(b[16..24].try_into().unwrap()),
        u64::from_le_bytes(b[24..32].try_into().unwrap()),
    ]
}

#[inline]
fn words_to_bytes32(w: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w[0].to_le_bytes());
    out[8..16].copy_from_slice(&w[1].to_le_bytes());
    out[16..24].copy_from_slice(&w[2].to_le_bytes());
    out[24..32].copy_from_slice(&w[3].to_le_bytes());
    out
}

/// Subtract `b` from `a`, returning `(a - b mod 2^256, borrow)` where `borrow in {0, 1}`.
#[inline(always)]
fn sub_256(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1) + u64::from(b2);
    }
    (out, borrow)
}

/// Constant-time check that 32-byte little-endian scalar `s` satisfies `0 <= s < L`.
#[inline]
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let words = bytes32_to_words(s);
    let (_, borrow) = sub_256(words, L_WORDS);
    borrow != 0
}

/// Constant-time exact reduction of a 512-bit little-endian integer `[u64; 8]` modulo `L`.
///
/// Since `2 * L < 2^254 < 2^256`, the 256-bit accumulator never overflows during shift-and-subtract.
#[inline(never)]
fn reduce_512_words_mod_l(x: &[u64; 8]) -> [u8; 32] {
    let mut acc = [0u64; 4];
    for bit_idx in (0..512usize).rev() {
        let word_idx = bit_idx >> 6;
        let bit = (x[word_idx] >> (bit_idx & 63)) & 1;

        // acc = (acc << 1) | bit
        let c0 = acc[0] >> 63;
        let c1 = acc[1] >> 63;
        let c2 = acc[2] >> 63;
        acc[0] = (acc[0] << 1) | bit;
        acc[1] = (acc[1] << 1) | c0;
        acc[2] = (acc[2] << 1) | c1;
        acc[3] = (acc[3] << 1) | c2;

        // Constant-time conditional subtraction of L whenever acc >= L (borrow == 0).
        let (diff, borrow) = sub_256(acc, L_WORDS);
        let take_diff_mask = core::hint::black_box(0u64.wrapping_sub(1 ^ (borrow & 1)));
        for i in 0..4 {
            acc[i] ^= take_diff_mask & (acc[i] ^ diff[i]);
        }
    }
    let out = words_to_bytes32(&acc);
    zeroize_u64(&mut acc);
    out
}

/// Constant-time reduction of a 64-byte little-endian SHA-512 output modulo `L`.
fn scalar_reduce_64_mod_l(bytes: &[u8; 64]) -> [u8; 32] {
    let mut words = [0u64; 8];
    for i in 0..8 {
        words[i] = u64::from_le_bytes(bytes[8 * i..8 * (i + 1)].try_into().unwrap());
    }
    let out = reduce_512_words_mod_l(&words);
    zeroize_u64(&mut words);
    out
}

/// Constant-time computation of `(r + k * a) mod L` where `r, k < L` and `a < 2^255`.
///
/// Maximum value `r + k * a < 2^253 + 2^253 * 2^255 < 2^509 < 2^512`, so `[u64; 8]` never overflows.
fn scalar_mul_add_mod_l(k: &[u8; 32], a: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let kw = bytes32_to_words(k);
    let mut aw = bytes32_to_words(a);
    let mut rw = bytes32_to_words(r);

    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let sum = (prod[i + j] as u128) + (kw[i] as u128) * (aw[j] as u128) + carry;
            prod[i + j] = sum as u64;
            carry = sum >> 64;
        }
        prod[i + 4] = carry as u64;
    }

    // Add r (4 limbs) into prod
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (prod[i] as u128) + (rw[i] as u128) + carry;
        prod[i] = sum as u64;
        carry = sum >> 64;
    }
    for word in &mut prod[4..8] {
        let sum = (*word as u128) + carry;
        *word = sum as u64;
        carry = sum >> 64;
    }

    let out = reduce_512_words_mod_l(&prod);
    zeroize_u64(&mut prod);
    zeroize_u64(&mut aw);
    zeroize_u64(&mut rw);
    out
}

// ── Public RFC 8032 Ed25519 Types & API ──────────────────────────────────────────────────────────

/// 64-byte `Ed25519` digital signature (`R (32 B) || S (32 B)`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ed25519Signature(pub [u8; ED25519_SIGNATURE_LEN]);

impl std::fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519Signature")
            .field("r_prefix", &&self.0[..4])
            .field("s_prefix", &&self.0[32..36])
            .finish()
    }
}

impl Ed25519Signature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ED25519_SIGNATURE_LEN {
            return Err(DbError::InvalidArgument(format!(
                "Ed25519 signature must be {ED25519_SIGNATURE_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; ED25519_SIGNATURE_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; ED25519_SIGNATURE_LEN] {
        &self.0
    }
}

/// Validated 32-byte `Ed25519` verifying (public) key.
///
/// Guarantees upon construction that the encoded point has canonical `Y < 2^255 - 19`, lies on
/// the Ed25519 curve, is not negative zero, and is NOT a small-order torsion point (`8 * A != O`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ed25519VerifyingKey {
    bytes: [u8; ED25519_PUBLIC_KEY_LEN],
}

impl std::fmt::Debug for Ed25519VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519VerifyingKey")
            .field("prefix", &&self.bytes[..4])
            .finish()
    }
}

impl Ed25519VerifyingKey {
    /// Validate and parse a 32-byte RFC 8032 `Ed25519` public key.
    ///
    /// Rejects non-canonical encodings (`Y >= p`), off-curve bytes, negative zero, and all 8
    /// small-order torsion points.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ED25519_PUBLIC_KEY_LEN {
            return Err(DbError::InvalidArgument(format!(
                "Ed25519 public key must be {ED25519_PUBLIC_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; ED25519_PUBLIC_KEY_LEN];
        arr.copy_from_slice(bytes);
        let point = ExtendedPoint::from_bytes_strict(&arr).ok_or_else(|| {
            DbError::InvalidArgument(
                "Ed25519 public key failed canonical curve decompression".into(),
            )
        })?;
        if point.is_small_order() {
            return Err(DbError::InvalidArgument(
                "Ed25519 public key rejected: small-order torsion point".into(),
            ));
        }
        Ok(Self { bytes: arr })
    }

    pub fn as_bytes(&self) -> &[u8; ED25519_PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// Strict RFC 8032 signature verification (`verify_strict`):
    /// - Rejects `S >= L` (signature malleability).
    /// - Rejects non-canonical `R` (`Y >= p`, negative zero, off-curve) and small-order `R` (`8*R == O`).
    /// - Rejects small-order public key `A` (`8*A == O`).
    /// - Checks exact group equation `[S]B == R + [k]A`.
    pub fn verify(&self, message: &[u8], signature: &Ed25519Signature) -> bool {
        let r_bytes: &[u8; 32] = signature.0[0..32].try_into().unwrap();
        let s_bytes: &[u8; 32] = signature.0[32..64].try_into().unwrap();

        // 1. Strict scalar malleability check: S MUST be strictly < L.
        if !scalar_is_canonical(s_bytes) {
            return false;
        }

        // 2. Strict canonical decompression & small-order rejection for public key A and R.
        let Some(point_a) = ExtendedPoint::from_bytes_strict(&self.bytes) else {
            return false;
        };
        if point_a.is_small_order() {
            return false;
        }
        let Some(point_r) = ExtendedPoint::from_bytes_strict(r_bytes) else {
            return false;
        };
        if point_r.is_small_order() {
            return false;
        }

        // 3. Challenge scalar k = SHA-512(R || A || M) mod L
        let mut h = Sha512::new();
        h.update(r_bytes);
        h.update(&self.bytes);
        h.update(message);
        let digest = h.finalize();
        let k = scalar_reduce_64_mod_l(&digest);

        // 4. Verify exact equation [S]B == R + [k]A
        let lhs = ExtendedPoint::scalar_mul_basepoint_ct(s_bytes);
        let rhs = point_r.add(&point_a.scalar_mul_ct(&k));
        lhs.eq_point(&rhs)
    }

    /// Convenience wrapper verifying a raw 64-byte signature slice.
    pub fn verify_bytes(&self, message: &[u8], sig_bytes: &[u8]) -> bool {
        match Ed25519Signature::from_bytes(sig_bytes) {
            Ok(sig) => self.verify(message, &sig),
            Err(_) => false,
        }
    }
}

/// 32-byte `Ed25519` signing (secret) key with volatile zeroization on `Drop`.
pub struct Ed25519SigningKey {
    seed: [u8; ED25519_SEED_LEN],
    scalar: [u8; 32],
    prefix: [u8; 32],
    public_key: Ed25519VerifyingKey,
}

impl Drop for Ed25519SigningKey {
    fn drop(&mut self) {
        zeroize_u8(&mut self.seed);
        zeroize_u8(&mut self.scalar);
        zeroize_u8(&mut self.prefix);
    }
}

impl Clone for Ed25519SigningKey {
    fn clone(&self) -> Self {
        Self {
            seed: self.seed,
            scalar: self.scalar,
            prefix: self.prefix,
            public_key: self.public_key,
        }
    }
}

impl std::fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("public_key", &self.public_key)
            .field("seed", &"<REDACTED>")
            .finish()
    }
}

impl Ed25519SigningKey {
    /// Construct an `Ed25519SigningKey` deterministically from a 32-byte RFC 8032 secret seed.
    pub fn from_bytes(seed: [u8; ED25519_SEED_LEN]) -> Self {
        let mut h = sha512(&seed);
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&h[0..32]);
        // RFC 8032 §5.1.5 secret scalar clamping
        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;

        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&h[32..64]);
        zeroize_u8(&mut h);

        let pub_bytes = ExtendedPoint::scalar_mul_basepoint_ct(&scalar).to_bytes();
        Self {
            seed,
            scalar,
            prefix,
            public_key: Ed25519VerifyingKey { bytes: pub_bytes },
        }
    }

    /// Construct from a 32-byte slice.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ED25519_SEED_LEN {
            return Err(DbError::InvalidArgument(format!(
                "Ed25519 signing seed must be {ED25519_SEED_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut seed = [0u8; ED25519_SEED_LEN];
        seed.copy_from_slice(bytes);
        let sk = Self::from_bytes(seed);
        zeroize_u8(&mut seed);
        Ok(sk)
    }

    /// Generate a fresh `Ed25519SigningKey` from OS CSPRNG (`getrandom`).
    #[cfg(feature = "full")]
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; ED25519_SEED_LEN];
        getrandom::getrandom(&mut seed).map_err(|e| {
            DbError::Io(std::io::Error::other(format!(
                "OS CSPRNG getrandom failed for Ed25519 keygen: {e}"
            )))
        })?;
        let sk = Self::from_bytes(seed);
        zeroize_u8(&mut seed);
        Ok(sk)
    }

    /// Borrow the raw 32-byte RFC 8032 secret seed.
    pub fn as_bytes(&self) -> &[u8; ED25519_SEED_LEN] {
        &self.seed
    }

    /// Return the corresponding validated 32-byte [`Ed25519VerifyingKey`].
    pub fn verifying_key(&self) -> Ed25519VerifyingKey {
        self.public_key
    }

    /// Produce a deterministic RFC 8032 §5.1.6 `Ed25519` signature over `message`.
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        // 1. Nonce r = SHA-512(prefix || M) mod L
        let mut hr = Sha512::new();
        hr.update(&self.prefix);
        hr.update(message);
        let mut r_hash = hr.finalize();
        let mut r = scalar_reduce_64_mod_l(&r_hash);
        zeroize_u8(&mut r_hash);

        // 2. R = [r]B
        let r_bytes = ExtendedPoint::scalar_mul_basepoint_ct(&r).to_bytes();

        // 3. Challenge k = SHA-512(R || A || M) mod L
        let mut hk = Sha512::new();
        hk.update(&r_bytes);
        hk.update(&self.public_key.bytes);
        hk.update(message);
        let k_hash = hk.finalize();
        let k = scalar_reduce_64_mod_l(&k_hash);

        // 4. S = (r + k * a) mod L
        let s_bytes = scalar_mul_add_mod_l(&k, &self.scalar, &r);
        zeroize_u8(&mut r);

        let mut sig = [0u8; ED25519_SIGNATURE_LEN];
        sig[0..32].copy_from_slice(&r_bytes);
        sig[32..64].copy_from_slice(&s_bytes);
        Ed25519Signature(sig)
    }
}

/// Derive a 32-byte RFC 8032 `Ed25519` public key from a 32-byte seed.
pub fn ed25519_public_key_from_seed(seed: &[u8; ED25519_SEED_LEN]) -> [u8; ED25519_PUBLIC_KEY_LEN] {
    *Ed25519SigningKey::from_bytes(*seed).verifying_key().as_bytes()
}

/// Sign `message` deterministically using an RFC 8032 `Ed25519` 32-byte seed.
pub fn ed25519_sign(seed: &[u8; ED25519_SEED_LEN], message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
    Ed25519SigningKey::from_bytes(*seed).sign(message).0
}

/// Strictly verify an RFC 8032 `Ed25519` signature (rejects `S >= L`, non-canonical `Y >= p`,
/// and small-order public key / `R` points).
pub fn ed25519_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(vk) = Ed25519VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    vk.verify_bytes(message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::base64::{hex_decode, hex_encode};

    fn hex32(s: &str) -> [u8; 32] {
        hex_decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn test_fips180_4_sha512_official_kat_vectors() {
        assert_eq!(
            hex_encode(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex_encode(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        // NIST 896-bit two-block message
        let msg896 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            hex_encode(&sha512(msg896)),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
        // Streaming chunked update matches one-shot across block boundaries
        let mut h = Sha512::new();
        for chunk in msg896.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), sha512(msg896));
    }

    #[test]
    fn test_ed25519_curve_algebra_and_group_order() {
        // Verify sqrt(-1)^2 == -1
        assert!(Fe::SQRT_M1.sq().eq_ct(Fe::ONE.neg()));
        // Verify basepoint B lies on -x^2 + y^2 == 1 + d*x^2*y^2
        let x2 = Fe::BX.sq();
        let y2 = Fe::BY.sq();
        let lhs = y2.sub(x2);
        let rhs = Fe::ONE.add(Fe::D.mul(x2).mul(y2));
        assert!(lhs.eq_ct(rhs));
        // Verify [L] * B == Identity
        let l_bytes = words_to_bytes32(&L_WORDS);
        assert!(
            ExtendedPoint::scalar_mul_basepoint_ct(&l_bytes).eq_point(&ExtendedPoint::IDENTITY),
            "[L]B must equal identity"
        );
    }

    #[test]
    fn test_rfc8032_section_7_1_vectors_and_strict_malleability_rejection() {
        // RFC 8032 §7.1 Vector 1 (empty message)
        let sk1 = Ed25519SigningKey::from_bytes(hex32(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        ));
        assert_eq!(
            hex_encode(sk1.verifying_key().as_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig1 = sk1.sign(b"");
        assert_eq!(
            hex_encode(sig1.as_bytes()),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(sk1.verifying_key().verify(b"", &sig1));

        // RFC 8032 §7.1 Vector 2 (1-byte message 0x72)
        let sk2 = Ed25519SigningKey::from_bytes(hex32(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        ));
        assert_eq!(
            hex_encode(sk2.verifying_key().as_bytes()),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        );
        let sig2 = sk2.sign(&[0x72]);
        assert_eq!(
            hex_encode(sig2.as_bytes()),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        );
        assert!(sk2.verifying_key().verify(&[0x72], &sig2));

        // RFC 8032 §7.1 Vector 3 (2-byte message 0xaf82)
        let sk3 = Ed25519SigningKey::from_bytes(hex32(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        ));
        assert_eq!(
            hex_encode(sk3.verifying_key().as_bytes()),
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
        );
        let sig3 = sk3.sign(&[0xaf, 0x82]);
        assert_eq!(
            hex_encode(sig3.as_bytes()),
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        );
        assert!(sk3.verifying_key().verify(&[0xaf, 0x82], &sig3));

        // RFC 8032 §7.1 TEST SHA(abc)
        let sk_sha = Ed25519SigningKey::from_bytes(hex32(
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        ));
        assert_eq!(
            hex_encode(sk_sha.verifying_key().as_bytes()),
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"
        );
        let msg_sha = sha512(b"abc");
        let sig_sha = sk_sha.sign(&msg_sha);
        assert_eq!(
            hex_encode(sig_sha.as_bytes()),
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"
        );
        assert!(sk_sha.verifying_key().verify(&msg_sha, &sig_sha));

        // Malleability check: S + L MUST be rejected!
        let mut s_words = bytes32_to_words(sig1.0[32..64].try_into().unwrap());
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = (s_words[i] as u128) + (L_WORDS[i] as u128) + carry;
            s_words[i] = sum as u64;
            carry = sum >> 64;
        }
        let mut malleable_sig = sig1.0;
        malleable_sig[32..64].copy_from_slice(&words_to_bytes32(&s_words));
        assert!(
            !sk1.verifying_key().verify(b"", &Ed25519Signature(malleable_sig)),
            "malleable S + L signature MUST be rejected"
        );

        // Non-canonical Y >= p check
        let non_canonical_p = hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        assert!(Ed25519VerifyingKey::from_bytes(&non_canonical_p).is_err());

        // All 8 small-order torsion points MUST be rejected as public key AND as R
        let small_order_points = [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        ];
        for pt_hex in small_order_points {
            let pt = hex32(pt_hex);
            assert!(
                Ed25519VerifyingKey::from_bytes(&pt).is_err(),
                "small-order pk {pt_hex} MUST be rejected"
            );
            let mut bad_r = [0u8; 64];
            bad_r[0..32].copy_from_slice(&pt);
            assert!(
                !sk1.verifying_key().verify(b"", &Ed25519Signature(bad_r)),
                "small-order R {pt_hex} MUST be rejected"
            );
        }
    }
}
