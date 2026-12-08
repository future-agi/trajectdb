//! Real Confidential Computing TEE Attestation Binary Parsers, Cryptographic Binding,
//! Pure-Rust NIST P-256 / P-384 ECDSA Verification, and Fail-Closed Policy Enforcement.
//!
//! Implements exact hardware wire layouts with ZERO external cryptographic crate additions:
//! - **Intel TDX DCAP Quote v4** (`TdxQuoteV4`):
//!   - 48-byte Quote Header (`version == 4`, `att_key_type == 2` ECDSA-P256, `tee_type == 0x00000081`)
//!   - 584-byte TD Report Body (`tee_tcb_svn`, `mrseam`, `mrsignerseam`, `seamattributes`,
//!     `tdattributes`, `xfam`, `mrtd`, `mrconfigid`, `mrowner`, `mrownerconfig`, `rtmr0..3`, `reportdata`)
//!   - `sig_data_len` (u32 LE) + ECDSA-P256 signature (`r||s`) + P-256 attestation public key
//!     (`x||y`) + QE Certification Data exact bounds & structure verification
//!   - Real pure-Rust NIST P-256 ECDSA verification over `SHA-256(quote[0..632])`!
//! - **AMD SEV-SNP Attestation Report v2** (`SevSnpReportV2`):
//!   - Exact 1,184-byte ABI Specification Table 22 layout (`version == 2`, `guest_svn`, `policy`,
//!     `family_id`, `image_id`, `vmpl`, `signature_algo == 1`, `current_tcb`, `platform_info`,
//!     `author_key_en`, `report_data` @ 80, `measurement` @ 144, `host_data`, `id_key_digest`,
//!     `author_key_digest`, `report_id`, `chip_id`, `signature` @ 672 with canonical LE P-384 `r`/`s`)
//!   - Optional pure-Rust NIST P-384 ECDSA-SHA384 verification over `SHA-384(report[0..672])` when
//!     a VCEK P-384 public key is supplied in [`TeeMeasurementPolicy`].
//! - **Cryptographic Report-Data Binding**:
//!   `report_data[..32] == BLAKE3("tdb-tee-attestation-v1\0" || cluster_attestation_pubkey || nonce)`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha384};

use crate::codec::base64::{base64_decode, base64_encode, hex_decode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::zeroize_bytes;
use crate::crypto::blake3::{sha256, Blake3Hasher};
use crate::error::{DbError, Result};
use crate::security::enterprise::ct_bytes_eq;

/// Domain separation prefix for TrajectDB TEE attestation `REPORT_DATA[..32]` binding.
pub const TEE_ATTESTATION_DOMAIN: &[u8] = b"tdb-tee-attestation-v1\0";

/// Intel TDX DCAP Quote v4 header size in bytes.
pub const TDX_QUOTE_V4_HEADER_LEN: usize = 48;
/// Intel TDX 1.0 TD Report Body size in bytes.
pub const TDX_QUOTE_V4_BODY_LEN: usize = 584;
/// Offset where `sig_data_len: u32` starts in an Intel TDX DCAP Quote v4.
pub const TDX_QUOTE_V4_SIGNED_LEN: usize = TDX_QUOTE_V4_HEADER_LEN + TDX_QUOTE_V4_BODY_LEN; // 632
/// Minimum bytes inside Quote Signature Data (`64B sig + 64B pubkey + 6B QE cert header`).
pub const TDX_QUOTE_V4_MIN_SIG_DATA_LEN: usize = 64 + 64 + 6; // 134
/// Intel TDX TEE type identifier in Quote v4 header (`0x0000_0081`).
pub const TDX_TEE_TYPE: u32 = 0x0000_0081;
/// Intel DCAP Quote v4 version number.
pub const TDX_QUOTE_VERSION_4: u16 = 4;
/// Intel DCAP ECDSA-256-with-P256 attestation key type.
pub const TDX_ATT_KEY_TYPE_ECDSA_P256: u16 = 2;
/// `tdattributes` bit 0: TD runs in debug mode (`0x01`).
pub const TDX_TDATTR_DEBUG: u64 = 1 << 0;
/// Maximum allowed TDX quote signature data size (64 KiB DoS guardrail).
pub const MAX_TDX_SIG_DATA_LEN: usize = 64 * 1024;
/// Maximum allowed raw quote file size read by [`TeeProvider`] (128 KiB).
pub const MAX_TEE_QUOTE_FILE_BYTES: usize = 128 * 1024;

/// Exact byte length of an AMD SEV-SNP Attestation Report v2 (ABI Spec Table 22).
pub const SEV_SNP_REPORT_V2_LEN: usize = 1184;
/// Signed region length of an AMD SEV-SNP Attestation Report v2 (`0..672`).
pub const SEV_SNP_REPORT_V2_SIGNED_LEN: usize = 672;
/// AMD SEV-SNP report version 2.
pub const SEV_SNP_REPORT_VERSION_2: u32 = 2;
/// AMD SEV-SNP signature algorithm 1: `ECDSA-P384-with-SHA384`.
pub const SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384: u32 = 1;
/// AMD SEV-SNP guest policy bit 16: `SMT` (Simultaneous Multithreading allowed).
pub const SEV_SNP_POLICY_SMT: u64 = 1 << 16;
/// AMD SEV-SNP guest policy bit 17: Reserved bit (set to 1 in SEV-SNP v2 ABI).
pub const SEV_SNP_POLICY_RESERVED_MUST_BE_ONE: u64 = 1 << 17;
/// AMD SEV-SNP guest policy bit 18: `MIGRATE_MA` (Migration Agent association allowed).
pub const SEV_SNP_POLICY_MIGRATE_MA: u64 = 1 << 18;
/// AMD SEV-SNP guest policy bit 19: `DEBUG` (Debugging allowed — MUST be rejected by default!).
pub const SEV_SNP_POLICY_DEBUG: u64 = 1 << 19;

/// Official Intel QE Vendor ID (`939A7233-F79C-4CA9-940A-0DB3957F0607`).
pub const INTEL_QE_VENDOR_ID: [u8; 16] = [
    0x93, 0x9A, 0x72, 0x33, 0xF7, 0x9C, 0x4C, 0xA9, 0x94, 0x0A, 0x0D, 0xB3, 0x95, 0x7F, 0x06, 0x07,
];

/// Compute the 32-byte cryptographic binding expected in `report_data[..32]`:
/// `BLAKE3("tdb-tee-attestation-v1\0" || cluster_attestation_pubkey || nonce)`.
pub fn compute_tee_report_data_binding(
    cluster_attestation_pubkey: &[u8],
    nonce: &[u8],
) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(TEE_ATTESTATION_DOMAIN);
    h.update(cluster_attestation_pubkey);
    h.update(nonce);
    h.finalize()
}

// ============================================================================
// Pure-Rust Fixed-Width Montgomery Modular Arithmetic & NIST P-256 / P-384 ECDSA
// ============================================================================

/// Fixed-width unsigned integer stored as `N` little-endian 64-bit limbs (`N <= 6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LimbInt<const N: usize> {
    limbs: [u64; N],
}

impl<const N: usize> LimbInt<N> {
    const ZERO: Self = Self { limbs: [0u64; N] };

    fn one() -> Self {
        let mut limbs = [0u64; N];
        limbs[0] = 1;
        Self { limbs }
    }

    fn is_zero(&self) -> bool {
        self.limbs.iter().all(|&w| w == 0)
    }

    fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != N * 8 {
            return None;
        }
        let mut limbs = [0u64; N];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = (N - 1 - i) * 8;
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&bytes[start..start + 8]);
            *limb = u64::from_be_bytes(chunk);
        }
        Some(Self { limbs })
    }

    fn to_be_bytes(self) -> Vec<u8> {
        let mut out = vec![0u8; N * 8];
        for (i, &limb) in self.limbs.iter().enumerate() {
            let start = (N - 1 - i) * 8;
            out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..N).rev() {
            let c = self.limbs[i].cmp(&other.limbs[i]);
            if c != std::cmp::Ordering::Equal {
                return c;
            }
        }
        std::cmp::Ordering::Equal
    }

    fn get_bit(&self, bit: usize) -> bool {
        let limb = bit / 64;
        if limb >= N {
            return false;
        }
        ((self.limbs[limb] >> (bit % 64)) & 1) == 1
    }

    fn sub_u64(&self, rhs: u64) -> Self {
        let mut out = self.limbs;
        let (v, mut borrow) = out[0].overflowing_sub(rhs);
        out[0] = v;
        for limb in out.iter_mut().skip(1) {
            if !borrow {
                break;
            }
            let (nv, nb) = limb.overflowing_sub(1);
            *limb = nv;
            borrow = nb;
        }
        Self { limbs: out }
    }
}

/// Montgomery arithmetic context for an odd `64*N`-bit prime modulus `m` (`N` in `{4, 6}`).
#[derive(Clone, Copy)]
struct MontPrime<const N: usize> {
    m: LimbInt<N>,
    m0_prime: u64,
    r_mod_m: LimbInt<N>,
    r2_mod_m: LimbInt<N>,
}

impl<const N: usize> MontPrime<N> {
    fn new(m: LimbInt<N>) -> Self {
        debug_assert!(N <= 6);
        debug_assert!(m.limbs[0] & 1 == 1);
        // Newton-Raphson: m0 * inv ≡ 1 (mod 2^64)
        let m0 = m.limbs[0];
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        }
        let m0_prime = inv.wrapping_neg();

        // Compute R mod m and R^2 mod m by repeated doubling modulo m.
        let mut acc = LimbInt::<N>::one();
        let half_steps = N * 64;
        let mut r_mod_m = LimbInt::ZERO;
        for step in 0..(half_steps * 2) {
            let mut carry = 0u64;
            for limb in &mut acc.limbs {
                let next_carry = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next_carry;
            }
            if carry != 0 || acc.cmp_val(&m) != std::cmp::Ordering::Less {
                acc = Self::sub_raw(acc, m);
            }
            if step + 1 == half_steps {
                r_mod_m = acc;
            }
        }
        Self {
            m,
            m0_prime,
            r_mod_m,
            r2_mod_m: acc,
        }
    }

    #[inline]
    fn sub_raw(a: LimbInt<N>, b: LimbInt<N>) -> LimbInt<N> {
        let mut out = [0u64; N];
        let mut borrow = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let av = a.limbs[i] as u128;
            let bv = (b.limbs[i] as u128) + borrow;
            if av >= bv {
                *slot = (av - bv) as u64;
                borrow = 0;
            } else {
                *slot = ((1u128 << 64) + av - bv) as u64;
                borrow = 1;
            }
        }
        LimbInt { limbs: out }
    }

    #[inline]
    fn add(&self, a: LimbInt<N>, b: LimbInt<N>) -> LimbInt<N> {
        let mut out = [0u64; N];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let s = (a.limbs[i] as u128) + (b.limbs[i] as u128) + carry;
            *slot = s as u64;
            carry = s >> 64;
        }
        let res = LimbInt { limbs: out };
        if carry != 0 || res.cmp_val(&self.m) != std::cmp::Ordering::Less {
            Self::sub_raw(res, self.m)
        } else {
            res
        }
    }

    #[inline]
    fn sub(&self, a: LimbInt<N>, b: LimbInt<N>) -> LimbInt<N> {
        if a.cmp_val(&b) != std::cmp::Ordering::Less {
            Self::sub_raw(a, b)
        } else {
            // (a + m) - b = m - (b - a)
            Self::sub_raw(self.m, Self::sub_raw(b, a))
        }
    }

    #[inline]
    fn double(&self, a: LimbInt<N>) -> LimbInt<N> {
        self.add(a, a)
    }

    /// Montgomery CIOS multiplication: `a * b * R^{-1} mod m`.
    fn mont_mul(&self, a: LimbInt<N>, b: LimbInt<N>) -> LimbInt<N> {
        let mut t = [0u64; 8]; // N <= 6 => N + 2 <= 8
        for &b_limb in &b.limbs {
            let bi = b_limb as u128;
            let mut c = 0u128;
            for (tj, &aj) in t.iter_mut().zip(a.limbs.iter()) {
                let prod = (*tj as u128) + (aj as u128) * bi + c;
                *tj = prod as u64;
                c = prod >> 64;
            }
            let sum = (t[N] as u128) + c;
            t[N] = sum as u64;
            t[N + 1] = (sum >> 64) as u64;

            let q = t[0].wrapping_mul(self.m0_prime) as u128;
            let mut c = ((t[0] as u128) + q * (self.m.limbs[0] as u128)) >> 64;
            for j in 1..N {
                let prod = (t[j] as u128) + q * (self.m.limbs[j] as u128) + c;
                t[j - 1] = prod as u64;
                c = prod >> 64;
            }
            let sum = (t[N] as u128) + c;
            t[N - 1] = sum as u64;
            t[N] = t[N + 1].wrapping_add((sum >> 64) as u64);
            t[N + 1] = 0;
        }
        let mut out = [0u64; N];
        out.copy_from_slice(&t[..N]);
        let res = LimbInt { limbs: out };
        if t[N] != 0 || res.cmp_val(&self.m) != std::cmp::Ordering::Less {
            Self::sub_raw(res, self.m)
        } else {
            res
        }
    }

    #[inline]
    fn mont_sqr(&self, a: LimbInt<N>) -> LimbInt<N> {
        self.mont_mul(a, a)
    }

    #[inline]
    fn encode_mont(&self, a: LimbInt<N>) -> LimbInt<N> {
        self.mont_mul(a, self.r2_mod_m)
    }

    #[inline]
    fn decode_mont(&self, a_m: LimbInt<N>) -> LimbInt<N> {
        self.mont_mul(a_m, LimbInt::one())
    }

    /// Reduce `a` modulo `m` (assuming `a < 2*m` or arbitrary `N`-limb integer).
    fn reduce(&self, mut a: LimbInt<N>) -> LimbInt<N> {
        while a.cmp_val(&self.m) != std::cmp::Ordering::Less {
            a = Self::sub_raw(a, self.m);
        }
        a
    }

    /// Compute `a_m^{exp} mod m` in Montgomery form.
    fn mont_pow(&self, base_m: LimbInt<N>, exp: LimbInt<N>) -> LimbInt<N> {
        let mut acc = self.r_mod_m;
        for bit in (0..(N * 64)).rev() {
            acc = self.mont_sqr(acc);
            if exp.get_bit(bit) {
                acc = self.mont_mul(acc, base_m);
            }
        }
        acc
    }

    /// Compute modular inverse `a_m^{-1} mod m` in Montgomery form (Fermat's little theorem for prime `m`).
    fn mont_inv(&self, a_m: LimbInt<N>) -> LimbInt<N> {
        let exp = self.m.sub_u64(2);
        self.mont_pow(a_m, exp)
    }
}

/// Short Weierstrass prime curve `y^2 = x^3 - 3x + b (mod p)` (cofactor 1: NIST P-256 & P-384).
struct WeierstrassCurve<const N: usize> {
    fp: MontPrime<N>,
    fn_ord: MontPrime<N>,
    b_m: LimbInt<N>,
    gx_m: LimbInt<N>,
    gy_m: LimbInt<N>,
}

#[derive(Clone, Copy)]
struct JacPoint<const N: usize> {
    x: LimbInt<N>,
    y: LimbInt<N>,
    z: LimbInt<N>,
    infinity: bool,
}

impl<const N: usize> WeierstrassCurve<N> {
    fn new(
        p: LimbInt<N>,
        n: LimbInt<N>,
        b: LimbInt<N>,
        gx: LimbInt<N>,
        gy: LimbInt<N>,
    ) -> Self {
        let fp = MontPrime::new(p);
        let fn_ord = MontPrime::new(n);
        let b_m = fp.encode_mont(b);
        let gx_m = fp.encode_mont(gx);
        let gy_m = fp.encode_mont(gy);
        Self {
            fp,
            fn_ord,
            b_m,
            gx_m,
            gy_m,
        }
    }

    fn generator(&self) -> JacPoint<N> {
        JacPoint {
            x: self.gx_m,
            y: self.gy_m,
            z: self.fp.r_mod_m,
            infinity: false,
        }
    }

    fn infinity() -> JacPoint<N> {
        JacPoint {
            x: LimbInt::ZERO,
            y: LimbInt::ZERO,
            z: LimbInt::ZERO,
            infinity: true,
        }
    }

    /// Validate that affine `(x, y)` satisfies `0 <= x, y < p` and `y^2 ≡ x^3 - 3x + b (mod p)`.
    fn is_on_curve(&self, x: LimbInt<N>, y: LimbInt<N>) -> bool {
        if x.cmp_val(&self.fp.m) != std::cmp::Ordering::Less
            || y.cmp_val(&self.fp.m) != std::cmp::Ordering::Less
        {
            return false;
        }
        let xm = self.fp.encode_mont(x);
        let ym = self.fp.encode_mont(y);
        let lhs = self.fp.mont_sqr(ym);
        let x2 = self.fp.mont_sqr(xm);
        let x3 = self.fp.mont_mul(x2, xm);
        let three_x = self.fp.add(self.fp.double(xm), xm);
        let rhs = self.fp.add(self.fp.sub(x3, three_x), self.b_m);
        lhs == rhs
    }

    /// Jacobian point doubling for `a = -3` (`dbl-2001-b`).
    fn double_point(&self, p: JacPoint<N>) -> JacPoint<N> {
        if p.infinity || p.y.is_zero() {
            return Self::infinity();
        }
        let delta = self.fp.mont_sqr(p.z);
        let gamma = self.fp.mont_sqr(p.y);
        let beta = self.fp.mont_mul(p.x, gamma);
        let x_minus_d = self.fp.sub(p.x, delta);
        let x_plus_d = self.fp.add(p.x, delta);
        let t = self.fp.mont_mul(x_minus_d, x_plus_d);
        let alpha = self.fp.add(self.fp.double(t), t); // 3 * (X - Z^2) * (X + Z^2)
        let alpha2 = self.fp.mont_sqr(alpha);
        let beta2 = self.fp.double(beta);
        let beta4 = self.fp.double(beta2);
        let beta8 = self.fp.double(beta4);
        let x3 = self.fp.sub(alpha2, beta8);

        let y_plus_z = self.fp.add(p.y, p.z);
        let z3 = self
            .fp
            .sub(self.fp.sub(self.fp.mont_sqr(y_plus_z), gamma), delta);

        let gamma2 = self.fp.mont_sqr(gamma);
        let gamma8 = self.fp.double(self.fp.double(self.fp.double(gamma2)));
        let y3 = self
            .fp
            .sub(self.fp.mont_mul(alpha, self.fp.sub(beta4, x3)), gamma8);

        JacPoint {
            x: x3,
            y: y3,
            z: z3,
            infinity: false,
        }
    }

    /// Jacobian point addition (`add-1998-cmo-2`).
    fn add_points(&self, p: JacPoint<N>, q: JacPoint<N>) -> JacPoint<N> {
        if p.infinity {
            return q;
        }
        if q.infinity {
            return p;
        }
        let z1z1 = self.fp.mont_sqr(p.z);
        let z2z2 = self.fp.mont_sqr(q.z);
        let u1 = self.fp.mont_mul(p.x, z2z2);
        let u2 = self.fp.mont_mul(q.x, z1z1);
        let s1 = self.fp.mont_mul(p.y, self.fp.mont_mul(q.z, z2z2));
        let s2 = self.fp.mont_mul(q.y, self.fp.mont_mul(p.z, z1z1));

        if u1 == u2 {
            if s1 == s2 {
                return self.double_point(p);
            } else {
                return Self::infinity();
            }
        }
        let h = self.fp.sub(u2, u1);
        let r = self.fp.sub(s2, s1);
        let hh = self.fp.mont_sqr(h);
        let hhh = self.fp.mont_mul(h, hh);
        let v = self.fp.mont_mul(u1, hh);

        let x3 = self
            .fp
            .sub(self.fp.sub(self.fp.mont_sqr(r), hhh), self.fp.double(v));
        let y3 = self.fp.sub(
            self.fp.mont_mul(r, self.fp.sub(v, x3)),
            self.fp.mont_mul(s1, hhh),
        );
        let z3 = self.fp.mont_mul(h, self.fp.mont_mul(p.z, q.z));
        JacPoint {
            x: x3,
            y: y3,
            z: z3,
            infinity: false,
        }
    }

    /// Scalar multiplication `k * P`.
    fn scalar_mul(&self, k: LimbInt<N>, p: JacPoint<N>) -> JacPoint<N> {
        let mut acc = Self::infinity();
        for bit in (0..(N * 64)).rev() {
            acc = self.double_point(acc);
            if k.get_bit(bit) {
                acc = self.add_points(acc, p);
            }
        }
        acc
    }

    fn to_affine(&self, p: JacPoint<N>) -> Option<(LimbInt<N>, LimbInt<N>)> {
        if p.infinity || p.z.is_zero() {
            return None;
        }
        let z_inv = self.fp.mont_inv(p.z);
        let z_inv2 = self.fp.mont_sqr(z_inv);
        let z_inv3 = self.fp.mont_mul(z_inv2, z_inv);
        let x = self.fp.decode_mont(self.fp.mont_mul(p.x, z_inv2));
        let y = self.fp.decode_mont(self.fp.mont_mul(p.y, z_inv3));
        Some((x, y))
    }

    fn derive_public_key(&self, privkey: LimbInt<N>) -> Option<(LimbInt<N>, LimbInt<N>)> {
        if privkey.is_zero() || privkey.cmp_val(&self.fn_ord.m) != std::cmp::Ordering::Less {
            return None;
        }
        self.to_affine(self.scalar_mul(privkey, self.generator()))
    }

    fn verify_ecdsa_digest(
        &self,
        qx: LimbInt<N>,
        qy: LimbInt<N>,
        digest_int: LimbInt<N>,
        r: LimbInt<N>,
        s: LimbInt<N>,
    ) -> bool {
        if r.is_zero()
            || r.cmp_val(&self.fn_ord.m) != std::cmp::Ordering::Less
            || s.is_zero()
            || s.cmp_val(&self.fn_ord.m) != std::cmp::Ordering::Less
        {
            return false;
        }
        if !self.is_on_curve(qx, qy) {
            return false;
        }
        let z = self.fn_ord.reduce(digest_int);
        let s_m = self.fn_ord.encode_mont(s);
        let w_m = self.fn_ord.mont_inv(s_m);
        let z_m = self.fn_ord.encode_mont(z);
        let r_m = self.fn_ord.encode_mont(r);
        let u1 = self.fn_ord.decode_mont(self.fn_ord.mont_mul(z_m, w_m));
        let u2 = self.fn_ord.decode_mont(self.fn_ord.mont_mul(r_m, w_m));

        let q_pt = JacPoint {
            x: self.fp.encode_mont(qx),
            y: self.fp.encode_mont(qy),
            z: self.fp.r_mod_m,
            infinity: false,
        };
        let p1 = self.scalar_mul(u1, self.generator());
        let p2 = self.scalar_mul(u2, q_pt);
        let sum = self.add_points(p1, p2);
        let Some((rx, _)) = self.to_affine(sum) else {
            return false;
        };
        let rx_mod_n = self.fn_ord.reduce(rx);
        ct_bytes_eq(&rx_mod_n.to_be_bytes(), &r.to_be_bytes())
    }

    fn sign_ecdsa_digest(
        &self,
        privkey: LimbInt<N>,
        digest_int: LimbInt<N>,
    ) -> Result<(LimbInt<N>, LimbInt<N>)> {
        if privkey.is_zero() || privkey.cmp_val(&self.fn_ord.m) != std::cmp::Ordering::Less {
            return Err(DbError::InvalidArgument(
                "ECDSA private key scalar must be in 1..n".into(),
            ));
        }
        let z = self.fn_ord.reduce(digest_int);
        let z_m = self.fn_ord.encode_mont(z);
        let d_m = self.fn_ord.encode_mont(privkey);
        let mut raw_k = vec![0u8; N * 8];
        for _ in 0..64 {
            getrandom::getrandom(&mut raw_k)
                .map_err(|e| DbError::Corruption(format!("CSPRNG failed during ECDSA sign: {e}")))?;
            let k = LimbInt::<N>::from_be_bytes(&raw_k).unwrap();
            if k.is_zero() || k.cmp_val(&self.fn_ord.m) != std::cmp::Ordering::Less {
                continue;
            }
            let Some((rx, _)) = self.to_affine(self.scalar_mul(k, self.generator())) else {
                continue;
            };
            let r = self.fn_ord.reduce(rx);
            if r.is_zero() {
                continue;
            }
            let k_m = self.fn_ord.encode_mont(k);
            let k_inv_m = self.fn_ord.mont_inv(k_m);
            let r_m = self.fn_ord.encode_mont(r);
            let rd_m = self.fn_ord.mont_mul(r_m, d_m);
            let num_m = self.fn_ord.add(z_m, rd_m);
            let s = self.fn_ord.decode_mont(self.fn_ord.mont_mul(k_inv_m, num_m));
            if s.is_zero() {
                continue;
            }
            zeroize_bytes(&mut raw_k);
            return Ok((r, s));
        }
        zeroize_bytes(&mut raw_k);
        Err(DbError::Corruption("ECDSA signing failed to sample valid nonce".into()))
    }
}

fn p256_curve() -> WeierstrassCurve<4> {
    let p = LimbInt {
        limbs: [
            0xFFFF_FFFF_FFFF_FFFF,
            0x0000_0000_FFFF_FFFF,
            0x0000_0000_0000_0000,
            0xFFFF_FFFF_0000_0001,
        ],
    };
    let n = LimbInt {
        limbs: [
            0xF3B9_CAC2_FC63_2551,
            0xBCE6_FAAD_A717_9E84,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_0000_0000,
        ],
    };
    let b = LimbInt {
        limbs: [
            0x3BCE_3C3E_27D2_604B,
            0x651D_06B0_CC53_B0F6,
            0xB3EB_BD55_7698_86BC,
            0x5AC6_35D8_AA3A_93E7,
        ],
    };
    let gx = LimbInt {
        limbs: [
            0xF4A1_3945_D898_C296,
            0x7703_7D81_2DEB_33A0,
            0xF8BC_E6E5_63A4_40F2,
            0x6B17_D1F2_E12C_4247,
        ],
    };
    let gy = LimbInt {
        limbs: [
            0xCBB6_4068_37BF_51F5,
            0x2BCE_3357_6B31_5ECE,
            0x8EE7_EB4A_7C0F_9E16,
            0x4FE3_42E2_FE1A_7F9B,
        ],
    };
    WeierstrassCurve::new(p, n, b, gx, gy)
}

fn p384_curve() -> WeierstrassCurve<6> {
    let p = LimbInt {
        limbs: [
            0x0000_0000_FFFF_FFFF,
            0xFFFF_FFFF_0000_0000,
            0xFFFF_FFFF_FFFF_FFFE,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
        ],
    };
    let n = LimbInt {
        limbs: [
            0xECEC_196A_CCC5_2973,
            0x581A_0DB2_48B0_A77A,
            0xC763_4D81_F437_2DDF,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
        ],
    };
    let b = LimbInt {
        limbs: [
            0x2A85_C8ED_D3EC_2AEF,
            0xC656_398D_8A2E_D19D,
            0x0314_088F_5013_875A,
            0x181D_9C6E_FE81_4112,
            0x988E_056B_E3F8_2D19,
            0xB331_2FA7_E23E_E7E4,
        ],
    };
    let gx = LimbInt {
        limbs: [
            0x3A54_5E38_7276_0AB7,
            0x5502_F25D_BF55_296C,
            0x59F7_41E0_8254_2A38,
            0x6E1D_3B62_8BA7_9B98,
            0x8EB1_C71E_F320_AD74,
            0xAA87_CA22_BE8B_0537,
        ],
    };
    let gy = LimbInt {
        limbs: [
            0x7A43_1D7C_90EA_0E5F,
            0x0A60_B1CE_1D7E_819D,
            0xE9DA_3113_B5F0_B8C0,
            0xF8F4_1DBD_289A_147C,
            0x5D9E_98BF_9292_DC29,
            0x3617_DE4A_9626_2C6F,
        ],
    };
    WeierstrassCurve::new(p, n, b, gx, gy)
}

/// Derive uncompressed 64-byte NIST P-256 public key (`x || y` big-endian) from a 32-byte scalar.
pub fn ecdsa_p256_public_key(privkey: &[u8; 32]) -> Result<[u8; 64]> {
    let curve = p256_curve();
    let d = LimbInt::<4>::from_be_bytes(privkey).unwrap();
    let (qx, qy) = curve.derive_public_key(d).ok_or_else(|| {
        DbError::InvalidArgument("invalid NIST P-256 private key scalar".into())
    })?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&qx.to_be_bytes());
    out[32..].copy_from_slice(&qy.to_be_bytes());
    Ok(out)
}

/// Sign `message` with NIST P-256 ECDSA-SHA256, returning 64-byte raw `r || s` (big-endian).
pub fn ecdsa_p256_sign_sha256(privkey: &[u8; 32], message: &[u8]) -> Result<[u8; 64]> {
    let curve = p256_curve();
    let d = LimbInt::<4>::from_be_bytes(privkey).unwrap();
    let digest = sha256(message);
    let z = LimbInt::<4>::from_be_bytes(&digest).unwrap();
    let (r, s) = curve.sign_ecdsa_digest(d, z)?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&r.to_be_bytes());
    out[32..].copy_from_slice(&s.to_be_bytes());
    Ok(out)
}

/// Verify raw 64-byte NIST P-256 ECDSA-SHA256 signature (`r || s` BE) against uncompressed `x || y` BE pubkey.
pub fn ecdsa_p256_verify_sha256(pubkey: &[u8; 64], message: &[u8], sig: &[u8; 64]) -> bool {
    let curve = p256_curve();
    let qx = LimbInt::<4>::from_be_bytes(&pubkey[..32]).unwrap();
    let qy = LimbInt::<4>::from_be_bytes(&pubkey[32..]).unwrap();
    let r = LimbInt::<4>::from_be_bytes(&sig[..32]).unwrap();
    let s = LimbInt::<4>::from_be_bytes(&sig[32..]).unwrap();
    let digest = sha256(message);
    let z = LimbInt::<4>::from_be_bytes(&digest).unwrap();
    curve.verify_ecdsa_digest(qx, qy, z, r, s)
}

/// Derive uncompressed 96-byte NIST P-384 public key (`x || y` big-endian) from a 48-byte scalar.
pub fn ecdsa_p384_public_key(privkey: &[u8; 48]) -> Result<[u8; 96]> {
    let curve = p384_curve();
    let d = LimbInt::<6>::from_be_bytes(privkey).unwrap();
    let (qx, qy) = curve.derive_public_key(d).ok_or_else(|| {
        DbError::InvalidArgument("invalid NIST P-384 private key scalar".into())
    })?;
    let mut out = [0u8; 96];
    out[..48].copy_from_slice(&qx.to_be_bytes());
    out[48..].copy_from_slice(&qy.to_be_bytes());
    Ok(out)
}

/// Sign `message` with NIST P-384 ECDSA-SHA384, returning 96-byte raw `r || s` (big-endian).
pub fn ecdsa_p384_sign_sha384(privkey: &[u8; 48], message: &[u8]) -> Result<[u8; 96]> {
    let curve = p384_curve();
    let d = LimbInt::<6>::from_be_bytes(privkey).unwrap();
    let digest: [u8; 48] = Sha384::digest(message).into();
    let z = LimbInt::<6>::from_be_bytes(&digest).unwrap();
    let (r, s) = curve.sign_ecdsa_digest(d, z)?;
    let mut out = [0u8; 96];
    out[..48].copy_from_slice(&r.to_be_bytes());
    out[48..].copy_from_slice(&s.to_be_bytes());
    Ok(out)
}

/// Verify raw 96-byte NIST P-384 ECDSA-SHA384 signature (`r || s` BE) against uncompressed `x || y` BE pubkey.
pub fn ecdsa_p384_verify_sha384(pubkey: &[u8; 96], message: &[u8], sig: &[u8; 96]) -> bool {
    let curve = p384_curve();
    let qx = LimbInt::<6>::from_be_bytes(&pubkey[..48]).unwrap();
    let qy = LimbInt::<6>::from_be_bytes(&pubkey[48..]).unwrap();
    let r = LimbInt::<6>::from_be_bytes(&sig[..48]).unwrap();
    let s = LimbInt::<6>::from_be_bytes(&sig[48..]).unwrap();
    let digest: [u8; 48] = Sha384::digest(message).into();
    let z = LimbInt::<6>::from_be_bytes(&digest).unwrap();
    curve.verify_ecdsa_digest(qx, qy, z, r, s)
}

fn is_valid_p256_scalar_be(bytes: &[u8; 32]) -> bool {
    let curve = p256_curve();
    let v = LimbInt::<4>::from_be_bytes(bytes).unwrap();
    !v.is_zero() && v.cmp_val(&curve.fn_ord.m) == std::cmp::Ordering::Less
}

fn is_valid_p384_scalar_be(bytes: &[u8; 48]) -> bool {
    let curve = p384_curve();
    let v = LimbInt::<6>::from_be_bytes(bytes).unwrap();
    !v.is_zero() && v.cmp_val(&curve.fn_ord.m) == std::cmp::Ordering::Less
}

fn copy_array<const N: usize>(slice: &[u8], offset: usize) -> [u8; N] {
    let mut arr = [0u8; N];
    arr.copy_from_slice(&slice[offset..offset + N]);
    arr
}

fn read_u16_le(slice: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(copy_array::<2>(slice, offset))
}

fn read_u32_le(slice: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(copy_array::<4>(slice, offset))
}

fn read_u64_le(slice: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(copy_array::<8>(slice, offset))
}

// ============================================================================
// Intel TDX DCAP Quote v4 Binary Parser & Encoder
// ============================================================================

/// Intel TDX DCAP Quote v4 Header (exact 48-byte binary layout, offsets `0..48`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdxQuoteHeader {
    pub version: u16,
    pub att_key_type: u16,
    pub tee_type: u32,
    pub qe_svn: u16,
    pub pce_svn: u16,
    pub qe_vendor_id: [u8; 16],
    pub user_data: [u8; 20],
}

/// Intel TDX 1.0 TD Report Body (exact 584-byte binary layout, offsets `48..632`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdxReportBody {
    pub tee_tcb_svn: [u8; 16],
    pub mrseam: [u8; 48],
    pub mrsignerseam: [u8; 48],
    pub seamattributes: u64,
    pub tdattributes: u64,
    pub xfam: u64,
    pub mrtd: [u8; 48],
    pub mrconfigid: [u8; 48],
    pub mrowner: [u8; 48],
    pub mrownerconfig: [u8; 48],
    pub rtmr0: [u8; 48],
    pub rtmr1: [u8; 48],
    pub rtmr2: [u8; 48],
    pub rtmr3: [u8; 48],
    pub reportdata: [u8; 64],
}

/// Intel TDX DCAP Quote v4 Signature Data (starting after `sig_data_len` at offset `636`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdxQuoteSignatureData {
    /// Raw ECDSA-P256 signature (`r: [u8; 32] || s: [u8; 32]`, big-endian).
    pub ecdsa_signature: [u8; 64],
    /// Uncompressed ECDSA-P256 attestation public key (`x: [u8; 32] || y: [u8; 32]`, big-endian).
    pub ecdsa_attestation_key: [u8; 64],
    /// QE Certification Data Type (`1..=6`; `5` = PCK Cert Chain, `6` = QE Report Cert Data).
    pub qe_cert_data_type: u16,
    /// Raw QE Certification Data payload bytes (exact length validated against `sig_data_len`).
    pub qe_cert_data: Vec<u8>,
}

/// Parsed Intel TDX DCAP Quote v4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdxQuoteV4 {
    pub header: TdxQuoteHeader,
    pub report_body: TdxReportBody,
    pub sig_data: TdxQuoteSignatureData,
    /// SHA-256 digest over the exact 632-byte signed prefix (`header || report_body`).
    pub signed_body_sha256: [u8; 32],
}

impl TdxQuoteV4 {
    /// Parse and structurally validate a raw binary Intel TDX DCAP Quote v4.
    ///
    /// Fails closed on:
    /// - Truncation or trailing unauthenticated bytes
    /// - `version != 4`, `att_key_type != 2` (ECDSA-P256), or `tee_type != 0x00000081` (TDX)
    /// - Oversized `sig_data_len > MAX_TDX_SIG_DATA_LEN` or mismatched `qe_cert_data_size`
    /// - Zero or non-canonical ECDSA-P256 signature scalars (`r == 0 || s == 0 || r >= n || s >= n`)
    /// - Attestation public key `(x, y)` not lying on the NIST P-256 curve
    /// - Invalid QE Certification Data type or malformed QE Report Cert Data (`type == 6`) bounds
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let min_total = TDX_QUOTE_V4_SIGNED_LEN + 4 + TDX_QUOTE_V4_MIN_SIG_DATA_LEN;
        if raw.len() < min_total {
            return Err(DbError::Corruption(format!(
                "truncated Intel TDX DCAP Quote v4: got {} bytes, minimum is {min_total}",
                raw.len()
            )));
        }

        // 1. Header (0..48)
        let version = read_u16_le(raw, 0);
        if version != TDX_QUOTE_VERSION_4 {
            return Err(DbError::Corruption(format!(
                "unsupported Intel TDX quote version {version} (expected {TDX_QUOTE_VERSION_4})"
            )));
        }
        let att_key_type = read_u16_le(raw, 2);
        if att_key_type != TDX_ATT_KEY_TYPE_ECDSA_P256 {
            return Err(DbError::Corruption(format!(
                "unsupported Intel TDX attestation key type {att_key_type} (expected {TDX_ATT_KEY_TYPE_ECDSA_P256} ECDSA-P256)"
            )));
        }
        let tee_type = read_u32_le(raw, 4);
        if tee_type != TDX_TEE_TYPE {
            return Err(DbError::Corruption(format!(
                "invalid Intel TDX tee_type 0x{tee_type:08x} (expected 0x{TDX_TEE_TYPE:08x})"
            )));
        }
        let header = TdxQuoteHeader {
            version,
            att_key_type,
            tee_type,
            qe_svn: read_u16_le(raw, 8),
            pce_svn: read_u16_le(raw, 10),
            qe_vendor_id: copy_array::<16>(raw, 12),
            user_data: copy_array::<20>(raw, 28),
        };

        // 2. TD Report Body (48..632)
        let b = &raw[TDX_QUOTE_V4_HEADER_LEN..TDX_QUOTE_V4_SIGNED_LEN];
        let report_body = TdxReportBody {
            tee_tcb_svn: copy_array::<16>(b, 0),
            mrseam: copy_array::<48>(b, 16),
            mrsignerseam: copy_array::<48>(b, 64),
            seamattributes: read_u64_le(b, 112),
            tdattributes: read_u64_le(b, 120),
            xfam: read_u64_le(b, 128),
            mrtd: copy_array::<48>(b, 136),
            mrconfigid: copy_array::<48>(b, 184),
            mrowner: copy_array::<48>(b, 232),
            mrownerconfig: copy_array::<48>(b, 280),
            rtmr0: copy_array::<48>(b, 328),
            rtmr1: copy_array::<48>(b, 376),
            rtmr2: copy_array::<48>(b, 424),
            rtmr3: copy_array::<48>(b, 472),
            reportdata: copy_array::<64>(b, 520),
        };

        // 3. Signature Data Length (632..636) & exact bounds check
        let sig_data_len = read_u32_le(raw, TDX_QUOTE_V4_SIGNED_LEN) as usize;
        if sig_data_len < TDX_QUOTE_V4_MIN_SIG_DATA_LEN {
            return Err(DbError::Corruption(format!(
                "TDX quote sig_data_len {sig_data_len} smaller than minimum {TDX_QUOTE_V4_MIN_SIG_DATA_LEN}"
            )));
        }
        if sig_data_len > MAX_TDX_SIG_DATA_LEN {
            return Err(DbError::PayloadTooLarge(format!(
                "TDX quote sig_data_len {sig_data_len} exceeds {MAX_TDX_SIG_DATA_LEN}-byte limit"
            )));
        }
        let expected_total = TDX_QUOTE_V4_SIGNED_LEN
            .checked_add(4)
            .and_then(|v| v.checked_add(sig_data_len))
            .ok_or_else(|| DbError::Corruption("TDX quote length overflow".into()))?;
        if raw.len() != expected_total {
            return Err(DbError::Corruption(format!(
                "TDX quote length mismatch: buffer has {} bytes, header declares {expected_total} bytes",
                raw.len()
            )));
        }

        let sd = &raw[TDX_QUOTE_V4_SIGNED_LEN + 4..expected_total];
        let ecdsa_signature = copy_array::<64>(sd, 0);
        let ecdsa_attestation_key = copy_array::<64>(sd, 64);

        // Validate canonical non-zero P-256 signature scalars (r, s in 1..n)
        let sig_r = copy_array::<32>(&ecdsa_signature, 0);
        let sig_s = copy_array::<32>(&ecdsa_signature, 32);
        if !is_valid_p256_scalar_be(&sig_r) || !is_valid_p256_scalar_be(&sig_s) {
            return Err(DbError::Corruption(
                "TDX quote ECDSA-P256 signature contains zero or out-of-range scalar".into(),
            ));
        }

        // Validate P-256 attestation public key lies strictly on curve
        let curve = p256_curve();
        let qx = LimbInt::<4>::from_be_bytes(&ecdsa_attestation_key[..32]).unwrap();
        let qy = LimbInt::<4>::from_be_bytes(&ecdsa_attestation_key[32..]).unwrap();
        if !curve.is_on_curve(qx, qy) {
            return Err(DbError::Corruption(
                "TDX quote ECDSA-P256 attestation key is not a valid point on NIST P-256".into(),
            ));
        }

        // Validate QE Certification Data header & exact bounds
        let qe_cert_data_type = read_u16_le(sd, 128);
        let qe_cert_data_size = read_u32_le(sd, 130) as usize;
        if !(1..=6).contains(&qe_cert_data_type) {
            return Err(DbError::Corruption(format!(
                "invalid TDX QE certification data type {qe_cert_data_type} (expected 1..=6)"
            )));
        }
        let expected_sd_len = 134usize
            .checked_add(qe_cert_data_size)
            .ok_or_else(|| DbError::Corruption("TDX QE cert data size overflow".into()))?;
        if expected_sd_len != sd.len() {
            return Err(DbError::Corruption(format!(
                "TDX QE certification data bounds mismatch: declared {qe_cert_data_size} bytes, available {}",
                sd.len().saturating_sub(134)
            )));
        }
        let qe_cert_data = sd[134..].to_vec();
        if qe_cert_data.is_empty() {
            return Err(DbError::Corruption(
                "TDX QE certification data payload must not be empty".into(),
            ));
        }

        // For type 6 (QE Report Certification Data), enforce nested QE Report + Signature + Auth + Cert bounds!
        if qe_cert_data_type == 6 {
            // 384B QE Report + 64B QE Report Sig + 2B auth_data_size + 6B inner cert header = 456B min
            if qe_cert_data.len() < 456 {
                return Err(DbError::Corruption(format!(
                    "truncated TDX QE Report Certification Data (type 6): {} bytes < 456",
                    qe_cert_data.len()
                )));
            }
            let qe_sig_r = copy_array::<32>(&qe_cert_data, 384);
            let qe_sig_s = copy_array::<32>(&qe_cert_data, 416);
            if !is_valid_p256_scalar_be(&qe_sig_r) || !is_valid_p256_scalar_be(&qe_sig_s) {
                return Err(DbError::Corruption(
                    "TDX QE Report signature contains zero or out-of-range P-256 scalar".into(),
                ));
            }
            let auth_len = read_u16_le(&qe_cert_data, 448) as usize;
            let inner_hdr_off = 450usize
                .checked_add(auth_len)
                .ok_or_else(|| DbError::Corruption("TDX QE auth_data_size overflow".into()))?;
            if inner_hdr_off + 6 > qe_cert_data.len() {
                return Err(DbError::Corruption(
                    "TDX QE auth_data_size exceeds QE certification data bounds".into(),
                ));
            }
            let inner_cert_type = read_u16_le(&qe_cert_data, inner_hdr_off);
            let inner_cert_size = read_u32_le(&qe_cert_data, inner_hdr_off + 2) as usize;
            if !(1..=5).contains(&inner_cert_type) {
                return Err(DbError::Corruption(format!(
                    "invalid nested TDX PCK cert_data_type {inner_cert_type} (expected 1..=5)"
                )));
            }
            let inner_end = inner_hdr_off
                .checked_add(6)
                .and_then(|v| v.checked_add(inner_cert_size))
                .ok_or_else(|| DbError::Corruption("TDX nested cert_data_size overflow".into()))?;
            if inner_end != qe_cert_data.len() {
                return Err(DbError::Corruption(format!(
                    "TDX nested PCK cert_data bounds mismatch: expected total {}, got {}",
                    inner_end,
                    qe_cert_data.len()
                )));
            }
        }

        let signed_body_sha256 = sha256(&raw[..TDX_QUOTE_V4_SIGNED_LEN]);
        Ok(Self {
            header,
            report_body,
            sig_data: TdxQuoteSignatureData {
                ecdsa_signature,
                ecdsa_attestation_key,
                qe_cert_data_type,
                qe_cert_data,
            },
            signed_body_sha256,
        })
    }

    /// Encode this Intel TDX DCAP Quote v4 to its exact wire binary representation.
    pub fn encode(&self) -> Vec<u8> {
        let sig_data_len = 64 + 64 + 6 + self.sig_data.qe_cert_data.len();
        let mut out = Vec::with_capacity(TDX_QUOTE_V4_SIGNED_LEN + 4 + sig_data_len);
        // Header (48 bytes)
        out.extend_from_slice(&self.header.version.to_le_bytes());
        out.extend_from_slice(&self.header.att_key_type.to_le_bytes());
        out.extend_from_slice(&self.header.tee_type.to_le_bytes());
        out.extend_from_slice(&self.header.qe_svn.to_le_bytes());
        out.extend_from_slice(&self.header.pce_svn.to_le_bytes());
        out.extend_from_slice(&self.header.qe_vendor_id);
        out.extend_from_slice(&self.header.user_data);
        debug_assert_eq!(out.len(), TDX_QUOTE_V4_HEADER_LEN);
        // TD Report Body (584 bytes)
        out.extend_from_slice(&self.report_body.tee_tcb_svn);
        out.extend_from_slice(&self.report_body.mrseam);
        out.extend_from_slice(&self.report_body.mrsignerseam);
        out.extend_from_slice(&self.report_body.seamattributes.to_le_bytes());
        out.extend_from_slice(&self.report_body.tdattributes.to_le_bytes());
        out.extend_from_slice(&self.report_body.xfam.to_le_bytes());
        out.extend_from_slice(&self.report_body.mrtd);
        out.extend_from_slice(&self.report_body.mrconfigid);
        out.extend_from_slice(&self.report_body.mrowner);
        out.extend_from_slice(&self.report_body.mrownerconfig);
        out.extend_from_slice(&self.report_body.rtmr0);
        out.extend_from_slice(&self.report_body.rtmr1);
        out.extend_from_slice(&self.report_body.rtmr2);
        out.extend_from_slice(&self.report_body.rtmr3);
        out.extend_from_slice(&self.report_body.reportdata);
        debug_assert_eq!(out.len(), TDX_QUOTE_V4_SIGNED_LEN);
        // Signature data length + signature data
        out.extend_from_slice(&(sig_data_len as u32).to_le_bytes());
        out.extend_from_slice(&self.sig_data.ecdsa_signature);
        out.extend_from_slice(&self.sig_data.ecdsa_attestation_key);
        out.extend_from_slice(&self.sig_data.qe_cert_data_type.to_le_bytes());
        out.extend_from_slice(&(self.sig_data.qe_cert_data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.sig_data.qe_cert_data);
        out
    }

    /// Returns true if the TD's `tdattributes` `DEBUG` bit (bit 0) is set.
    pub fn is_debug_enabled(&self) -> bool {
        (self.report_body.tdattributes & TDX_TDATTR_DEBUG) != 0
    }

    /// Verify the quote's ECDSA-P256 signature over `SHA-256(header || report_body)` using its
    /// embedded `ecdsa_attestation_key`.
    pub fn verify_ecdsa_p256(&self) -> bool {
        let encoded = self.encode();
        ecdsa_p256_verify_sha256(
            &self.sig_data.ecdsa_attestation_key,
            &encoded[..TDX_QUOTE_V4_SIGNED_LEN],
            &self.sig_data.ecdsa_signature,
        )
    }

    /// Sign the quote header + report body with a NIST P-256 attestation private key, updating
    /// `ecdsa_attestation_key`, `ecdsa_signature`, and `signed_body_sha256`.
    pub fn sign_with_p256_key(&mut self, privkey: &[u8; 32]) -> Result<()> {
        let pubkey = ecdsa_p256_public_key(privkey)?;
        let encoded = self.encode();
        let sig = ecdsa_p256_sign_sha256(privkey, &encoded[..TDX_QUOTE_V4_SIGNED_LEN])?;
        self.sig_data.ecdsa_attestation_key = pubkey;
        self.sig_data.ecdsa_signature = sig;
        self.signed_body_sha256 = sha256(&encoded[..TDX_QUOTE_V4_SIGNED_LEN]);
        Ok(())
    }

    /// Sign this Intel TDX DCAP Quote v4 with an ECDSA-P256 attestation key AND construct a valid
    /// Type-6 QE Report Certification Data chain anchored to `pck_privkey`:
    /// - Sets `header.qe_vendor_id = INTEL_QE_VENDOR_ID`
    /// - Sets `qe_report[320..352] = SHA-256(ecdsa_attestation_key || qe_auth_data)`
    /// - Signs `qe_report[0..384]` using `pck_privkey` (ECDSA-P256-SHA256)
    /// - Packs Type-6 QE Report Certification Data with nested Type-5 PCK cert chain (`pck_cert_chain`)
    /// - Signs `header || report_body` using `att_privkey`.
    pub fn sign_with_p256_and_pck_key(
        &mut self,
        att_privkey: &[u8; 32],
        pck_privkey: &[u8; 32],
        qe_auth_data: &[u8],
        pck_cert_chain: &[u8],
    ) -> Result<()> {
        if qe_auth_data.len() > u16::MAX as usize {
            return Err(DbError::InvalidArgument(
                "TDX QE auth_data exceeds u16::MAX bytes".into(),
            ));
        }
        if pck_cert_chain.is_empty() {
            return Err(DbError::InvalidArgument(
                "TDX Type-6 nested PCK cert chain must not be empty".into(),
            ));
        }
        let att_pubkey = ecdsa_p256_public_key(att_privkey)?;
        self.header.qe_vendor_id = INTEL_QE_VENDOR_ID;
        self.sig_data.ecdsa_attestation_key = att_pubkey;

        let mut qe_report = [0u8; 384];
        qe_report[0] = 0x01; // non-zero CPUSVN
        let mut ak_auth = Vec::with_capacity(64 + qe_auth_data.len());
        ak_auth.extend_from_slice(&att_pubkey);
        ak_auth.extend_from_slice(qe_auth_data);
        let ak_hash = sha256(&ak_auth);
        qe_report[320..352].copy_from_slice(&ak_hash);

        let qe_report_sig = ecdsa_p256_sign_sha256(pck_privkey, &qe_report)?;

        let mut qe_cert =
            Vec::with_capacity(384 + 64 + 2 + qe_auth_data.len() + 6 + pck_cert_chain.len());
        qe_cert.extend_from_slice(&qe_report);
        qe_cert.extend_from_slice(&qe_report_sig);
        qe_cert.extend_from_slice(&(qe_auth_data.len() as u16).to_le_bytes());
        qe_cert.extend_from_slice(qe_auth_data);
        qe_cert.extend_from_slice(&5u16.to_le_bytes()); // Type 5 = PCK Cert Chain
        qe_cert.extend_from_slice(&(pck_cert_chain.len() as u32).to_le_bytes());
        qe_cert.extend_from_slice(pck_cert_chain);

        self.sig_data.qe_cert_data_type = 6;
        self.sig_data.qe_cert_data = qe_cert;

        self.sign_with_p256_key(att_privkey)
    }

    /// Strictly verify the Intel TDX DCAP Type-6 QE Report chain against a trusted 64-byte
    /// uncompressed NIST P-256 PCK public key (`pck_pubkey_p256`):
    /// 1. `header.qe_vendor_id == INTEL_QE_VENDOR_ID`
    /// 2. `sig_data.qe_cert_data_type == 6` with non-empty nested cert data (`inner_cert_size > 0`)
    /// 3. `qe_report[320..352] == SHA-256(ecdsa_attestation_key || qe_auth_data)`
    /// 4. `ecdsa_p256_verify_sha256(pck_pubkey_p256, &qe_report[0..384], &qe_report_sig)`.
    pub fn verify_qe_report_chain(&self, pck_pubkey_p256: &[u8; 64]) -> Result<()> {
        if !ct_bytes_eq(&self.header.qe_vendor_id, &INTEL_QE_VENDOR_ID) {
            return Err(DbError::PermissionDenied(
                "Intel TDX quote rejected: qe_vendor_id does not match INTEL_QE_VENDOR_ID".into(),
            ));
        }
        if self.sig_data.qe_cert_data_type != 6 {
            return Err(DbError::PermissionDenied(format!(
                "Intel TDX quote rejected: strict verification requires Type-6 QE Report Certification Data, got type {}",
                self.sig_data.qe_cert_data_type
            )));
        }
        let cert = &self.sig_data.qe_cert_data;
        if cert.len() < 456 {
            return Err(DbError::PermissionDenied(
                "Intel TDX quote rejected: truncated Type-6 QE Report Certification Data".into(),
            ));
        }
        let qe_report = &cert[0..384];
        let qe_report_sig = copy_array::<64>(cert, 384);
        let auth_len = read_u16_le(cert, 448) as usize;
        let inner_hdr_off = 450usize.checked_add(auth_len).ok_or_else(|| {
            DbError::PermissionDenied("Intel TDX quote rejected: QE auth_data_size overflow".into())
        })?;
        if inner_hdr_off + 6 > cert.len() {
            return Err(DbError::PermissionDenied(
                "Intel TDX quote rejected: QE auth_data exceeds Type-6 cert data bounds".into(),
            ));
        }
        let inner_cert_type = read_u16_le(cert, inner_hdr_off);
        let inner_cert_size = read_u32_le(cert, inner_hdr_off + 2) as usize;
        if !(1..=5).contains(&inner_cert_type) || inner_cert_size == 0 {
            return Err(DbError::PermissionDenied(format!(
                "Intel TDX quote rejected: invalid nested PCK cert header (type={inner_cert_type}, size={inner_cert_size})"
            )));
        }
        let inner_end = inner_hdr_off
            .checked_add(6)
            .and_then(|v| v.checked_add(inner_cert_size))
            .ok_or_else(|| {
                DbError::PermissionDenied(
                    "Intel TDX quote rejected: nested PCK cert size overflow".into(),
                )
            })?;
        if inner_end != cert.len() {
            return Err(DbError::PermissionDenied(
                "Intel TDX quote rejected: nested PCK cert bounds mismatch".into(),
            ));
        }

        let qe_auth_data = &cert[450..inner_hdr_off];
        let mut ak_auth = Vec::with_capacity(64 + qe_auth_data.len());
        ak_auth.extend_from_slice(&self.sig_data.ecdsa_attestation_key);
        ak_auth.extend_from_slice(qe_auth_data);
        let expected_ak_hash = sha256(&ak_auth);
        if !ct_bytes_eq(&qe_report[320..352], &expected_ak_hash) {
            return Err(DbError::PermissionDenied(
                "Intel TDX quote rejected: QE Report REPORTDATA[0..32] does not bind ecdsa_attestation_key || qe_auth_data"
                    .into(),
            ));
        }
        if !ecdsa_p256_verify_sha256(pck_pubkey_p256, qe_report, &qe_report_sig) {
            return Err(DbError::PermissionDenied(
                "Intel TDX quote rejected: QE Report ECDSA-P256 signature verification against trusted PCK key failed"
                    .into(),
            ));
        }
        Ok(())
    }
}

// ============================================================================
// AMD SEV-SNP Attestation Report v2 Binary Parser & Encoder (1,184 bytes)
// ============================================================================

/// Parsed AMD SEV-SNP Attestation Report v2 (exact 1,184-byte ABI Table 22 layout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SevSnpReportV2 {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub family_id: [u8; 16],
    pub image_id: [u8; 16],
    pub vmpl: u32,
    pub signature_algo: u32,
    pub current_tcb: u64,
    pub platform_info: u64,
    pub author_key_en: u32,
    pub report_data: [u8; 64],
    /// 48-byte SHA-384 guest launch measurement digest (offset 144).
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
    pub id_key_digest: [u8; 48],
    pub author_key_digest: [u8; 48],
    pub report_id: [u8; 32],
    pub report_id_ma: [u8; 32],
    pub reported_tcb: u64,
    pub chip_id: [u8; 64],
    pub committed_tcb: u64,
    pub current_build: u8,
    pub current_minor: u8,
    pub current_major: u8,
    pub committed_build: u8,
    pub committed_minor: u8,
    pub committed_major: u8,
    pub launch_tcb: u64,
    /// Raw 72-byte little-endian `r` scalar slot from signature (`0..72`, upper 24 bytes zero).
    pub sig_r_le: [u8; 72],
    /// Raw 72-byte little-endian `s` scalar slot from signature (`72..144`, upper 24 bytes zero).
    pub sig_s_le: [u8; 72],
    /// SHA-384 digest over the exact 672-byte signed report region (`0..672`).
    pub signed_body_sha384: [u8; 48],
    /// Exact raw 672-byte signed report body (`0..672`) preserved across `parse()` / `encode()` so
    /// firmware-populated reserved/extension bytes (e.g. offsets `392..416`, `491`, `495`, `504..672`)
    /// round-trip losslessly for ECDSA-P384 verification across AMD SEV-SNP firmware revisions.
    pub raw_signed_body: Option<[u8; SEV_SNP_REPORT_V2_SIGNED_LEN]>,
}

impl SevSnpReportV2 {
    /// Parse and structurally validate a raw 1,184-byte AMD SEV-SNP Attestation Report v2.
    ///
    /// Fails closed on:
    /// - Any length other than `1,184` bytes
    /// - `version != 2` or `signature_algo != 1` (ECDSA-P384-SHA384)
    /// - Non-zero `reserved0` field at offset 76
    /// - Non-canonical P-384 signature scalars (zero `r`/`s`, out-of-range `>= P384_ORDER`, or
    ///   non-zero upper 24 padding bytes in the 72-byte `r` or `s` slots)
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != SEV_SNP_REPORT_V2_LEN {
            return Err(DbError::Corruption(format!(
                "invalid AMD SEV-SNP Report v2 length: expected {SEV_SNP_REPORT_V2_LEN} bytes, got {}",
                raw.len()
            )));
        }

        let version = read_u32_le(raw, 0);
        if version != SEV_SNP_REPORT_VERSION_2 {
            return Err(DbError::Corruption(format!(
                "unsupported AMD SEV-SNP report version {version} (expected {SEV_SNP_REPORT_VERSION_2})"
            )));
        }
        let guest_svn = read_u32_le(raw, 4);
        let policy = read_u64_le(raw, 8);
        let family_id = copy_array::<16>(raw, 16);
        let image_id = copy_array::<16>(raw, 32);
        let vmpl = read_u32_le(raw, 48);
        let signature_algo = read_u32_le(raw, 52);
        if signature_algo != SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384 {
            return Err(DbError::Corruption(format!(
                "unsupported AMD SEV-SNP signature_algo {signature_algo} (expected {SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384} ECDSA-P384-SHA384)"
            )));
        }
        let current_tcb = read_u64_le(raw, 56);
        let platform_info = read_u64_le(raw, 64);
        let author_key_en = read_u32_le(raw, 72);
        let reserved0 = read_u32_le(raw, 76);
        if reserved0 != 0 {
            return Err(DbError::Corruption(format!(
                "AMD SEV-SNP report reserved0 field must be 0, got 0x{reserved0:08x}"
            )));
        }

        let report_data = copy_array::<64>(raw, 80);
        let measurement = copy_array::<48>(raw, 144);
        let host_data = copy_array::<32>(raw, 192);
        let id_key_digest = copy_array::<48>(raw, 224);
        let author_key_digest = copy_array::<48>(raw, 272);
        let report_id = copy_array::<32>(raw, 320);
        let report_id_ma = copy_array::<32>(raw, 352);
        let reported_tcb = read_u64_le(raw, 384);
        // 392..416: reserved1 (24B)
        let chip_id = copy_array::<64>(raw, 416);
        let committed_tcb = read_u64_le(raw, 480);
        let current_build = raw[488];
        let current_minor = raw[489];
        let current_major = raw[490];
        let committed_build = raw[492];
        let committed_minor = raw[493];
        let committed_major = raw[494];
        let launch_tcb = read_u64_le(raw, 496);

        // Signature at offset 672 (512 bytes: r[72] LE + s[72] LE + reserved[368])
        let sig_r_le = copy_array::<72>(raw, 672);
        let sig_s_le = copy_array::<72>(raw, 672 + 72);
        if sig_r_le[48..].iter().any(|&b| b != 0) || sig_s_le[48..].iter().any(|&b| b != 0) {
            return Err(DbError::Corruption(
                "AMD SEV-SNP ECDSA-P384 signature has non-zero upper padding bytes".into(),
            ));
        }
        let mut r_be = [0u8; 48];
        let mut s_be = [0u8; 48];
        for i in 0..48 {
            r_be[i] = sig_r_le[47 - i];
            s_be[i] = sig_s_le[47 - i];
        }
        if !is_valid_p384_scalar_be(&r_be) || !is_valid_p384_scalar_be(&s_be) {
            return Err(DbError::Corruption(
                "AMD SEV-SNP ECDSA-P384 signature contains zero or out-of-range scalar".into(),
            ));
        }

        let raw_signed_body = Some(copy_array::<SEV_SNP_REPORT_V2_SIGNED_LEN>(raw, 0));
        let signed_body_sha384: [u8; 48] = Sha384::digest(&raw[..SEV_SNP_REPORT_V2_SIGNED_LEN]).into();
        Ok(Self {
            version,
            guest_svn,
            policy,
            family_id,
            image_id,
            vmpl,
            signature_algo,
            current_tcb,
            platform_info,
            author_key_en,
            report_data,
            measurement,
            host_data,
            id_key_digest,
            author_key_digest,
            report_id,
            report_id_ma,
            reported_tcb,
            chip_id,
            committed_tcb,
            current_build,
            current_minor,
            current_major,
            committed_build,
            committed_minor,
            committed_major,
            launch_tcb,
            sig_r_le,
            sig_s_le,
            signed_body_sha384,
            raw_signed_body,
        })
    }

    /// Encode this AMD SEV-SNP Attestation Report v2 into its exact 1,184-byte ABI binary layout.
    pub fn encode(&self) -> [u8; SEV_SNP_REPORT_V2_LEN] {
        let mut out = [0u8; SEV_SNP_REPORT_V2_LEN];
        if let Some(ref raw_body) = self.raw_signed_body {
            out[..SEV_SNP_REPORT_V2_SIGNED_LEN].copy_from_slice(raw_body);
        }
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.guest_svn.to_le_bytes());
        out[8..16].copy_from_slice(&self.policy.to_le_bytes());
        out[16..32].copy_from_slice(&self.family_id);
        out[32..48].copy_from_slice(&self.image_id);
        out[48..52].copy_from_slice(&self.vmpl.to_le_bytes());
        out[52..56].copy_from_slice(&self.signature_algo.to_le_bytes());
        out[56..64].copy_from_slice(&self.current_tcb.to_le_bytes());
        out[64..72].copy_from_slice(&self.platform_info.to_le_bytes());
        out[72..76].copy_from_slice(&self.author_key_en.to_le_bytes());
        out[76..80].copy_from_slice(&0u32.to_le_bytes());
        out[80..144].copy_from_slice(&self.report_data);
        out[144..192].copy_from_slice(&self.measurement);
        out[192..224].copy_from_slice(&self.host_data);
        out[224..272].copy_from_slice(&self.id_key_digest);
        out[272..320].copy_from_slice(&self.author_key_digest);
        out[320..352].copy_from_slice(&self.report_id);
        out[352..384].copy_from_slice(&self.report_id_ma);
        out[384..392].copy_from_slice(&self.reported_tcb.to_le_bytes());
        out[416..480].copy_from_slice(&self.chip_id);
        out[480..488].copy_from_slice(&self.committed_tcb.to_le_bytes());
        out[488] = self.current_build;
        out[489] = self.current_minor;
        out[490] = self.current_major;
        out[492] = self.committed_build;
        out[493] = self.committed_minor;
        out[494] = self.committed_major;
        out[496..504].copy_from_slice(&self.launch_tcb.to_le_bytes());
        out[672..744].copy_from_slice(&self.sig_r_le);
        out[744..816].copy_from_slice(&self.sig_s_le);
        out
    }

    pub fn is_debug_enabled(&self) -> bool {
        (self.policy & SEV_SNP_POLICY_DEBUG) != 0
    }

    pub fn is_smt_allowed(&self) -> bool {
        (self.policy & SEV_SNP_POLICY_SMT) != 0
    }

    pub fn is_migrate_ma_allowed(&self) -> bool {
        (self.policy & SEV_SNP_POLICY_MIGRATE_MA) != 0
    }

    /// Extract the 96-byte big-endian `(r || s)` ECDSA-P384 signature from AMD's 72B LE slots.
    pub fn ecdsa_p384_signature_be(&self) -> [u8; 96] {
        let mut sig = [0u8; 96];
        for i in 0..48 {
            sig[i] = self.sig_r_le[47 - i];
            sig[48 + i] = self.sig_s_le[47 - i];
        }
        sig
    }

    /// Verify the ECDSA-P384-SHA384 signature over `report[0..672]` against an uncompressed
    /// 96-byte big-endian NIST P-384 VCEK/VLEK public key (`x || y`).
    pub fn verify_ecdsa_p384(&self, vcek_pubkey_be: &[u8; 96]) -> bool {
        let encoded = self.encode();
        let sig_be = self.ecdsa_p384_signature_be();
        ecdsa_p384_verify_sha384(
            vcek_pubkey_be,
            &encoded[..SEV_SNP_REPORT_V2_SIGNED_LEN],
            &sig_be,
        )
    }

    /// Sign the 672-byte report body with a NIST P-384 private key (writing canonical LE `r`/`s`
    /// into `sig_r_le` / `sig_s_le` and updating `signed_body_sha384`).
    pub fn sign_with_p384_key(&mut self, privkey: &[u8; 48]) -> Result<()> {
        let encoded = self.encode();
        self.raw_signed_body = Some(copy_array::<SEV_SNP_REPORT_V2_SIGNED_LEN>(&encoded, 0));
        let sig_be = ecdsa_p384_sign_sha384(privkey, &encoded[..SEV_SNP_REPORT_V2_SIGNED_LEN])?;
        self.sig_r_le = [0u8; 72];
        self.sig_s_le = [0u8; 72];
        for i in 0..48 {
            self.sig_r_le[i] = sig_be[47 - i];
            self.sig_s_le[i] = sig_be[95 - i];
        }
        self.signed_body_sha384 = Sha384::digest(&encoded[..SEV_SNP_REPORT_V2_SIGNED_LEN]).into();
        Ok(())
    }
}

// ============================================================================
// Unified TEE Policy, Attestation Bundle, Verifier & Hardware/File Provider
// ============================================================================

/// Supported Confidential Computing hardware TEE platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeePlatform {
    IntelTdx,
    AmdSevSnp,
}

impl TeePlatform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IntelTdx => "intel_tdx",
            Self::AmdSevSnp => "amd_sev_snp",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "intel_tdx" | "tdx" | "intel-tdx" => Ok(Self::IntelTdx),
            "amd_sev_snp" | "sev_snp" | "sev-snp" | "amd-sev-snp" => Ok(Self::AmdSevSnp),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported TEE platform '{other}' (expected 'intel_tdx' or 'amd_sev_snp')"
            ))),
        }
    }
}

/// Fail-closed hardware measurement and security policy for TEE attestation verification.
#[derive(Debug, Clone)]
pub struct TeeMeasurementPolicy {
    /// Reject debug-enabled TDs (`tdattributes & 0x01`) and SEV-SNP guests (`policy & (1<<19)`) unless true.
    pub allow_debug: bool,
    /// Allowlist of accepted 48-byte Intel TDX `MRTD` SHA-384 digests.
    pub allowed_mrtds: Vec<[u8; 48]>,
    /// Optional allowlists for Intel TDX runtime measurement registers `RTMR0..RTMR3`.
    pub allowed_rtmr0: Vec<[u8; 48]>,
    pub allowed_rtmr1: Vec<[u8; 48]>,
    pub allowed_rtmr2: Vec<[u8; 48]>,
    pub allowed_rtmr3: Vec<[u8; 48]>,
    /// Allowlist of accepted 48-byte AMD SEV-SNP `MEASUREMENT` SHA-384 launch digests.
    pub allowed_sev_measurements: Vec<[u8; 48]>,
    /// When true (default), require a non-empty allowlist for the attested platform (never wildcard-allow!).
    pub require_measurement_allowlist: bool,
    /// Enforce `vmpl == 0` for AMD SEV-SNP reports (default true).
    pub require_sev_vmpl_zero: bool,
    /// Allow AMD SEV-SNP `SMT` policy bit 16 (default false — strict isolation).
    pub allow_sev_smt: bool,
    /// Allow AMD SEV-SNP `MIGRATE_MA` policy bit 18 (default false).
    pub allow_sev_migrate_ma: bool,
    /// Minimum required AMD SEV-SNP `guest_svn` (default 0).
    pub min_sev_guest_svn: u32,
    /// Verify Intel TDX ECDSA-P256 quote signature over `SHA-256(quote[0..632])` (default true).
    pub verify_tdx_ecdsa_p256: bool,
    /// Trusted 64-byte uncompressed NIST P-256 Intel PCK public key (`x || y` BE) anchoring
    /// Intel TDX Type-6 QE Report verification. Required under `strict()` (`!allow_unanchored_self_signed`).
    pub tdx_pck_pubkey_p256: Option<[u8; 64]>,
    /// Allow unanchored self-signed Intel TDX quotes without a trusted PCK key (default `false` — fail closed!).
    pub allow_unanchored_self_signed: bool,
    /// Require NIST P-384 ECDSA-SHA384 VCEK signature verification for AMD SEV-SNP reports (default `true` — fail closed!).
    pub require_sev_ecdsa_p384: bool,
    /// Optional 96-byte uncompressed NIST P-384 VCEK public key (`x || y` BE) to verify AMD SEV-SNP signatures.
    pub sev_vcek_pubkey_p384: Option<[u8; 96]>,
}

impl Default for TeeMeasurementPolicy {
    fn default() -> Self {
        Self {
            allow_debug: false,
            allowed_mrtds: Vec::new(),
            allowed_rtmr0: Vec::new(),
            allowed_rtmr1: Vec::new(),
            allowed_rtmr2: Vec::new(),
            allowed_rtmr3: Vec::new(),
            allowed_sev_measurements: Vec::new(),
            require_measurement_allowlist: true,
            require_sev_vmpl_zero: true,
            allow_sev_smt: false,
            allow_sev_migrate_ma: false,
            min_sev_guest_svn: 0,
            verify_tdx_ecdsa_p256: true,
            tdx_pck_pubkey_p256: None,
            allow_unanchored_self_signed: false,
            require_sev_ecdsa_p384: true,
            sev_vcek_pubkey_p384: None,
        }
    }
}

impl TeeMeasurementPolicy {
    pub fn strict() -> Self {
        Self::default()
    }

    pub fn with_allowed_mrtd(mut self, mrtd: [u8; 48]) -> Self {
        self.allowed_mrtds.push(mrtd);
        self
    }

    pub fn with_allowed_rtmr(mut self, idx: usize, rtmr: [u8; 48]) -> Self {
        match idx {
            0 => self.allowed_rtmr0.push(rtmr),
            1 => self.allowed_rtmr1.push(rtmr),
            2 => self.allowed_rtmr2.push(rtmr),
            3 => self.allowed_rtmr3.push(rtmr),
            _ => {}
        }
        self
    }

    pub fn with_allowed_sev_measurement(mut self, measurement: [u8; 48]) -> Self {
        self.allowed_sev_measurements.push(measurement);
        self
    }

    pub fn with_allow_debug(mut self, allow: bool) -> Self {
        self.allow_debug = allow;
        self
    }

    pub fn with_allow_sev_smt(mut self, allow: bool) -> Self {
        self.allow_sev_smt = allow;
        self
    }

    pub fn with_allow_sev_migrate_ma(mut self, allow: bool) -> Self {
        self.allow_sev_migrate_ma = allow;
        self
    }

    pub fn with_tdx_pck_pubkey_p256(mut self, pubkey: [u8; 64]) -> Self {
        self.tdx_pck_pubkey_p256 = Some(pubkey);
        self
    }

    pub fn with_allow_unanchored_self_signed(mut self, allow: bool) -> Self {
        self.allow_unanchored_self_signed = allow;
        self
    }

    pub fn with_require_sev_ecdsa_p384(mut self, require: bool) -> Self {
        self.require_sev_ecdsa_p384 = require;
        self
    }

    pub fn with_sev_vcek_pubkey_p384(mut self, pubkey: [u8; 96]) -> Self {
        self.sev_vcek_pubkey_p384 = Some(pubkey);
        self
    }
}

/// Wire-serializable JSON bundle transporting a hardware TEE quote and its TrajectDB binding inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeeAttestationBundle {
    pub platform: TeePlatform,
    pub quote_bytes: Vec<u8>,
    pub cluster_attestation_pubkey: Vec<u8>,
    pub nonce: Vec<u8>,
    pub collected_at_unix_secs: u64,
    pub cert_chain_pem: Option<String>,
}

impl TeeAttestationBundle {
    pub fn new(
        platform: TeePlatform,
        quote_bytes: Vec<u8>,
        cluster_attestation_pubkey: Vec<u8>,
        nonce: Vec<u8>,
    ) -> Self {
        let collected_at_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            platform,
            quote_bytes,
            cluster_attestation_pubkey,
            nonce,
            collected_at_unix_secs,
            cert_chain_pem: None,
        }
    }

    pub fn with_cert_chain_pem(mut self, pem: Option<String>) -> Self {
        self.cert_chain_pem = pem.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "platform".into(),
            JsonValue::String(self.platform.as_str().into()),
        );
        m.insert(
            "quote_b64".into(),
            JsonValue::String(base64_encode(&self.quote_bytes)),
        );
        m.insert(
            "cluster_attestation_pubkey_b64".into(),
            JsonValue::String(base64_encode(&self.cluster_attestation_pubkey)),
        );
        m.insert(
            "nonce_b64".into(),
            JsonValue::String(base64_encode(&self.nonce)),
        );
        m.insert(
            "collected_at_unix_secs".into(),
            JsonValue::Int(self.collected_at_unix_secs as i64),
        );
        if let Some(ref pem) = self.cert_chain_pem {
            m.insert("cert_chain_pem".into(), JsonValue::String(pem.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_canonical_string()
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let platform_str = v
            .get("platform")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("TEE bundle missing 'platform'".into()))?;
        let platform = TeePlatform::parse(platform_str)?;
        let quote_b64 = v
            .get("quote_b64")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("TEE bundle missing 'quote_b64'".into()))?;
        let quote_bytes = base64_decode(quote_b64)?;
        if quote_bytes.len() > MAX_TEE_QUOTE_FILE_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "TEE bundle quote exceeds {MAX_TEE_QUOTE_FILE_BYTES}-byte limit"
            )));
        }
        let pubkey_b64 = v
            .get("cluster_attestation_pubkey_b64")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                DbError::InvalidArgument(
                    "TEE bundle missing 'cluster_attestation_pubkey_b64'".into(),
                )
            })?;
        let cluster_attestation_pubkey = base64_decode(pubkey_b64)?;
        let nonce_b64 = v
            .get("nonce_b64")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("TEE bundle missing 'nonce_b64'".into()))?;
        let nonce = base64_decode(nonce_b64)?;
        let collected_at_unix_secs = v
            .get("collected_at_unix_secs")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let cert_chain_pem = v
            .get("cert_chain_pem")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        Ok(Self {
            platform,
            quote_bytes,
            cluster_attestation_pubkey,
            nonce,
            collected_at_unix_secs,
            cert_chain_pem,
        })
    }

    pub fn from_json_str(s: &str) -> Result<Self> {
        let val = json::parse(s)?;
        Self::from_json(&val)
    }
}

/// Verified hardware attestation summary returned by [`verify_tee_attestation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeeVerificationReport {
    pub platform: TeePlatform,
    pub measurement_hex: String,
    pub rtmr_hex: Option<[String; 4]>,
    pub report_data_binding_hex: String,
    pub debug_enabled: bool,
    pub ecdsa_verified: bool,
    pub vmpl: Option<u32>,
}

impl TeeVerificationReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "platform".into(),
            JsonValue::String(self.platform.as_str().into()),
        );
        m.insert(
            "measurement_hex".into(),
            JsonValue::String(self.measurement_hex.clone()),
        );
        if let Some(ref rtmrs) = self.rtmr_hex {
            m.insert(
                "rtmr_hex".into(),
                JsonValue::Array(rtmrs.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        m.insert(
            "report_data_binding_hex".into(),
            JsonValue::String(self.report_data_binding_hex.clone()),
        );
        m.insert("debug_enabled".into(), JsonValue::Bool(self.debug_enabled));
        m.insert("ecdsa_verified".into(), JsonValue::Bool(self.ecdsa_verified));
        if let Some(v) = self.vmpl {
            m.insert("vmpl".into(), JsonValue::Int(v as i64));
        }
        JsonValue::Object(m)
    }
}

fn check_measurement_in_allowlist(actual: &[u8; 48], allowlist: &[[u8; 48]]) -> bool {
    allowlist.iter().any(|allowed| ct_bytes_eq(actual, allowed))
}

/// Strictly verify a [`TeeAttestationBundle`] against a [`TeeMeasurementPolicy`], expected
/// TrajectDB cluster attestation public key, and expected anti-replay challenge `nonce`.
///
/// Fails closed on ANY binary corruption, unsupported version, debug flag, non-zero VMPL,
/// forbidden SEV policy flags (`SMT`/`MIGRATE_MA`), measurement mismatch, `REPORT_DATA` binding
/// mismatch, or invalid ECDSA signature!
pub fn verify_tee_attestation(
    bundle: &TeeAttestationBundle,
    policy: &TeeMeasurementPolicy,
    expected_pubkey: &[u8],
    expected_nonce: &[u8],
) -> Result<TeeVerificationReport> {
    if expected_pubkey.is_empty() {
        return Err(DbError::InvalidArgument(
            "expected cluster attestation public key must not be empty".into(),
        ));
    }
    if expected_nonce.is_empty() {
        return Err(DbError::InvalidArgument(
            "expected attestation challenge nonce must not be empty".into(),
        ));
    }
    if !ct_bytes_eq(&bundle.cluster_attestation_pubkey, expected_pubkey) {
        return Err(DbError::PermissionDenied(
            "TEE attestation bundle cluster_attestation_pubkey mismatch".into(),
        ));
    }
    if !ct_bytes_eq(&bundle.nonce, expected_nonce) {
        return Err(DbError::PermissionDenied(
            "TEE attestation bundle challenge nonce mismatch".into(),
        ));
    }
    let expected_binding = compute_tee_report_data_binding(expected_pubkey, expected_nonce);

    match bundle.platform {
        TeePlatform::IntelTdx => {
            let quote = TdxQuoteV4::parse(&bundle.quote_bytes)?;
            let debug_enabled = quote.is_debug_enabled();
            if debug_enabled && !policy.allow_debug {
                return Err(DbError::PermissionDenied(
                    "Intel TDX quote rejected: TD debug mode (tdattributes bit 0) is enabled".into(),
                ));
            }
            if !ct_bytes_eq(&quote.report_body.reportdata[..32], &expected_binding) {
                return Err(DbError::PermissionDenied(
                    "Intel TDX quote rejected: REPORT_DATA[..32] does not match expected BLAKE3 binding"
                        .into(),
                ));
            }
            if policy.require_measurement_allowlist && policy.allowed_mrtds.is_empty() {
                return Err(DbError::PermissionDenied(
                    "Intel TDX policy fail-closed: allowed_mrtds allowlist is empty".into(),
                ));
            }
            if !policy.allowed_mrtds.is_empty()
                && !check_measurement_in_allowlist(&quote.report_body.mrtd, &policy.allowed_mrtds)
            {
                return Err(DbError::PermissionDenied(format!(
                    "Intel TDX quote rejected: MRTD {} is not in allowed_mrtds",
                    hex_encode(&quote.report_body.mrtd)
                )));
            }
            let rtmr_checks = [
                (0usize, &quote.report_body.rtmr0, &policy.allowed_rtmr0),
                (1usize, &quote.report_body.rtmr1, &policy.allowed_rtmr1),
                (2usize, &quote.report_body.rtmr2, &policy.allowed_rtmr2),
                (3usize, &quote.report_body.rtmr3, &policy.allowed_rtmr3),
            ];
            for (idx, actual, allowed) in rtmr_checks {
                if !allowed.is_empty() && !check_measurement_in_allowlist(actual, allowed) {
                    return Err(DbError::PermissionDenied(format!(
                        "Intel TDX quote rejected: RTMR{idx} {} is not in policy allowlist",
                        hex_encode(actual)
                    )));
                }
            }
            let ecdsa_verified = if let Some(ref pck_pub) = policy.tdx_pck_pubkey_p256 {
                // Anchored verification: verify BOTH Type-6 QE Report chain (PCK -> QE Report -> AK)
                // AND outer ECDSA-P256 Quote signature (AK -> Quote Header || TD Report Body).
                quote.verify_qe_report_chain(pck_pub)?;
                if !ecdsa_p256_verify_sha256(
                    &quote.sig_data.ecdsa_attestation_key,
                    &bundle.quote_bytes[..TDX_QUOTE_V4_SIGNED_LEN],
                    &quote.sig_data.ecdsa_signature,
                ) {
                    return Err(DbError::PermissionDenied(
                        "Intel TDX quote rejected: ECDSA-P256 signature verification failed".into(),
                    ));
                }
                true
            } else if !policy.allow_unanchored_self_signed {
                return Err(DbError::PermissionDenied(
                    "Intel TDX policy fail-closed: tdx_pck_pubkey_p256 hardware trust anchor is required (unanchored self-signed quotes are rejected)"
                        .into(),
                ));
            } else if policy.verify_tdx_ecdsa_p256 {
                if !ecdsa_p256_verify_sha256(
                    &quote.sig_data.ecdsa_attestation_key,
                    &bundle.quote_bytes[..TDX_QUOTE_V4_SIGNED_LEN],
                    &quote.sig_data.ecdsa_signature,
                ) {
                    return Err(DbError::PermissionDenied(
                        "Intel TDX quote rejected: ECDSA-P256 signature verification failed".into(),
                    ));
                }
                true
            } else {
                false
            };

            Ok(TeeVerificationReport {
                platform: TeePlatform::IntelTdx,
                measurement_hex: hex_encode(&quote.report_body.mrtd),
                rtmr_hex: Some([
                    hex_encode(&quote.report_body.rtmr0),
                    hex_encode(&quote.report_body.rtmr1),
                    hex_encode(&quote.report_body.rtmr2),
                    hex_encode(&quote.report_body.rtmr3),
                ]),
                report_data_binding_hex: hex_encode(&expected_binding),
                debug_enabled,
                ecdsa_verified,
                vmpl: None,
            })
        }
        TeePlatform::AmdSevSnp => {
            let report = SevSnpReportV2::parse(&bundle.quote_bytes)?;
            let debug_enabled = report.is_debug_enabled();
            if debug_enabled && !policy.allow_debug {
                return Err(DbError::PermissionDenied(
                    "AMD SEV-SNP report rejected: DEBUG policy bit 19 is enabled".into(),
                ));
            }
            if report.is_migrate_ma_allowed() && !policy.allow_sev_migrate_ma {
                return Err(DbError::PermissionDenied(
                    "AMD SEV-SNP report rejected: MIGRATE_MA policy bit 18 is forbidden by policy"
                        .into(),
                ));
            }
            if report.is_smt_allowed() && !policy.allow_sev_smt {
                return Err(DbError::PermissionDenied(
                    "AMD SEV-SNP report rejected: SMT policy bit 16 is forbidden by policy".into(),
                ));
            }
            if policy.require_sev_vmpl_zero && report.vmpl != 0 {
                return Err(DbError::PermissionDenied(format!(
                    "AMD SEV-SNP report rejected: VMPL {} != 0 (unprivileged guest level)",
                    report.vmpl
                )));
            }
            if report.guest_svn < policy.min_sev_guest_svn {
                return Err(DbError::PermissionDenied(format!(
                    "AMD SEV-SNP report rejected: guest_svn {} < minimum {}",
                    report.guest_svn, policy.min_sev_guest_svn
                )));
            }
            if !ct_bytes_eq(&report.report_data[..32], &expected_binding) {
                return Err(DbError::PermissionDenied(
                    "AMD SEV-SNP report rejected: REPORT_DATA[..32] does not match expected BLAKE3 binding"
                        .into(),
                ));
            }
            if policy.require_measurement_allowlist && policy.allowed_sev_measurements.is_empty() {
                return Err(DbError::PermissionDenied(
                    "AMD SEV-SNP policy fail-closed: allowed_sev_measurements allowlist is empty"
                        .into(),
                ));
            }
            if !policy.allowed_sev_measurements.is_empty()
                && !check_measurement_in_allowlist(
                    &report.measurement,
                    &policy.allowed_sev_measurements,
                )
            {
                return Err(DbError::PermissionDenied(format!(
                    "AMD SEV-SNP report rejected: MEASUREMENT {} is not in allowed_sev_measurements",
                    hex_encode(&report.measurement)
                )));
            }
            let ecdsa_verified = if let Some(ref vcek_pub) = policy.sev_vcek_pubkey_p384 {
                let sig_be = report.ecdsa_p384_signature_be();
                if !ecdsa_p384_verify_sha384(
                    vcek_pub,
                    &bundle.quote_bytes[..SEV_SNP_REPORT_V2_SIGNED_LEN],
                    &sig_be,
                ) {
                    return Err(DbError::PermissionDenied(
                        "AMD SEV-SNP report rejected: ECDSA-P384-SHA384 VCEK signature verification failed"
                            .into(),
                    ));
                }
                true
            } else if policy.require_sev_ecdsa_p384 {
                return Err(DbError::PermissionDenied(
                    "AMD SEV-SNP policy fail-closed: sev_vcek_pubkey_p384 trust anchor is required"
                        .into(),
                ));
            } else {
                false
            };

            Ok(TeeVerificationReport {
                platform: TeePlatform::AmdSevSnp,
                measurement_hex: hex_encode(&report.measurement),
                rtmr_hex: None,
                report_data_binding_hex: hex_encode(&expected_binding),
                debug_enabled,
                ecdsa_verified,
                vmpl: Some(report.vmpl),
            })
        }
    }
}

/// Confidential Computing TEE hardware / pre-provisioned quote collector.
///
/// Strictly **fail-closed**: never synthesizes fake quotes when hardware devices
/// (`/dev/tdx_guest`, `/dev/sev-guest`) or pre-provisioned quote files are absent, unreadable,
/// truncated, or unbound to the requested `(cluster_attestation_pubkey, nonce)`!
#[derive(Debug, Clone)]
pub enum TeeProvider {
    /// Probe `/dev/tdx_guest` then `/dev/sev-guest`; fail closed if neither hardware device exists.
    AutoDetect,
    /// Explicit Intel TDX guest character device path (default `/dev/tdx_guest`).
    TdxDevice(PathBuf),
    /// Explicit AMD SEV-SNP guest character device path (default `/dev/sev-guest`).
    SevGuestDevice(PathBuf),
    /// Pre-provisioned binary quote/report file (e.g. from sidecar QGS / configfs-tsm / SNP attest).
    QuoteFile {
        platform: TeePlatform,
        path: PathBuf,
        cert_chain_pem_path: Option<PathBuf>,
    },
}

impl TeeProvider {
    pub fn default_tdx_device() -> Self {
        Self::TdxDevice(PathBuf::from("/dev/tdx_guest"))
    }

    pub fn default_sev_device() -> Self {
        Self::SevGuestDevice(PathBuf::from("/dev/sev-guest"))
    }

    pub fn from_quote_file(platform: TeePlatform, path: impl AsRef<Path>) -> Self {
        Self::QuoteFile {
            platform,
            path: path.as_ref().to_path_buf(),
            cert_chain_pem_path: None,
        }
    }

    pub fn from_quote_file_with_certs(
        platform: TeePlatform,
        path: impl AsRef<Path>,
        cert_chain_pem_path: impl AsRef<Path>,
    ) -> Self {
        Self::QuoteFile {
            platform,
            path: path.as_ref().to_path_buf(),
            cert_chain_pem_path: Some(cert_chain_pem_path.as_ref().to_path_buf()),
        }
    }

    fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
        let mut f = fs::File::open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                DbError::NotFound(format!("TEE quote source '{}' not found", path.display()))
            } else {
                DbError::Io(e)
            }
        })?;
        let mut buf = Vec::new();
        (&mut f)
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "TEE quote source '{}' exceeded {max_bytes}-byte limit",
                path.display()
            )));
        }
        if buf.is_empty() {
            return Err(DbError::Corruption(format!(
                "TEE quote source '{}' is empty",
                path.display()
            )));
        }
        Ok(buf)
    }

    /// Collect a hardware-bound [`TeeAttestationBundle`] for `(cluster_attestation_pubkey, nonce)`.
    ///
    /// Always parses and validates the raw quote binary and verifies `REPORT_DATA[..32]` matches
    /// `BLAKE3("tdb-tee-attestation-v1\0" || cluster_attestation_pubkey || nonce)` before returning!
    pub fn collect_attestation(
        &self,
        cluster_attestation_pubkey: &[u8],
        nonce: &[u8],
    ) -> Result<TeeAttestationBundle> {
        if cluster_attestation_pubkey.is_empty() || nonce.is_empty() {
            return Err(DbError::InvalidArgument(
                "TEE attestation requires non-empty cluster_attestation_pubkey and nonce".into(),
            ));
        }
        let expected_binding = compute_tee_report_data_binding(cluster_attestation_pubkey, nonce);

        match self {
            Self::AutoDetect => {
                let tdx = Path::new("/dev/tdx_guest");
                if tdx.exists() {
                    return Self::TdxDevice(tdx.to_path_buf())
                        .collect_attestation(cluster_attestation_pubkey, nonce);
                }
                let sev = Path::new("/dev/sev-guest");
                if sev.exists() {
                    return Self::SevGuestDevice(sev.to_path_buf())
                        .collect_attestation(cluster_attestation_pubkey, nonce);
                }
                Err(DbError::NotFound(
                    "no Confidential Computing TEE hardware device found (/dev/tdx_guest or /dev/sev-guest); refusing to fabricate attestation"
                        .into(),
                ))
            }
            Self::TdxDevice(path) => {
                if !path.exists() {
                    return Err(DbError::NotFound(format!(
                        "Intel TDX guest device '{}' not found",
                        path.display()
                    )));
                }
                // Linux configfs-tsm / QGS integration requires kernel ioctl TDX_CMD_GET_QUOTE;
                // without an active kernel driver response we strictly fail closed.
                Err(DbError::PermissionDenied(format!(
                    "direct kernel ioctl on '{}' requires Linux TDX TSM/QGS runtime; provision a verified quote via configfs-tsm and TeeProvider::QuoteFile",
                    path.display()
                )))
            }
            Self::SevGuestDevice(path) => {
                if !path.exists() {
                    return Err(DbError::NotFound(format!(
                        "AMD SEV-SNP guest device '{}' not found",
                        path.display()
                    )));
                }
                Err(DbError::PermissionDenied(format!(
                    "direct kernel ioctl on '{}' requires Linux SEV-SNP guest driver runtime; provision a verified report via configfs-tsm and TeeProvider::QuoteFile",
                    path.display()
                )))
            }
            Self::QuoteFile {
                platform,
                path,
                cert_chain_pem_path,
            } => {
                let quote_bytes = Self::read_bounded_file(path, MAX_TEE_QUOTE_FILE_BYTES)?;
                match platform {
                    TeePlatform::IntelTdx => {
                        let parsed = TdxQuoteV4::parse(&quote_bytes)?;
                        if !ct_bytes_eq(&parsed.report_body.reportdata[..32], &expected_binding) {
                            return Err(DbError::PermissionDenied(
                                "pre-provisioned Intel TDX quote REPORT_DATA[..32] does not match requested pubkey/nonce binding"
                                    .into(),
                            ));
                        }
                    }
                    TeePlatform::AmdSevSnp => {
                        let parsed = SevSnpReportV2::parse(&quote_bytes)?;
                        if !ct_bytes_eq(&parsed.report_data[..32], &expected_binding) {
                            return Err(DbError::PermissionDenied(
                                "pre-provisioned AMD SEV-SNP report REPORT_DATA[..32] does not match requested pubkey/nonce binding"
                                    .into(),
                            ));
                        }
                    }
                }
                let cert_chain_pem = match cert_chain_pem_path {
                    Some(cp) => {
                        let raw_pem = Self::read_bounded_file(cp, MAX_TEE_QUOTE_FILE_BYTES)?;
                        Some(
                            String::from_utf8(raw_pem).map_err(|_| {
                                DbError::Codec("TEE cert chain PEM is not valid UTF-8".into())
                            })?,
                        )
                    }
                    None => None,
                };
                Ok(TeeAttestationBundle::new(
                    *platform,
                    quote_bytes,
                    cluster_attestation_pubkey.to_vec(),
                    nonce.to_vec(),
                )
                .with_cert_chain_pem(cert_chain_pem))
            }
        }
    }
}

/// Decode a 96-character hex string into a 48-byte SHA-384 TEE measurement (`MRTD`, `RTMR`, or SEV `MEASUREMENT`).
pub fn decode_measurement_48_hex(hex_str: &str) -> Result<[u8; 48]> {
    let raw = hex_decode(hex_str.trim())?;
    if raw.len() != 48 {
        return Err(DbError::InvalidArgument(format!(
            "TEE measurement must be 48 bytes (96 hex chars), got {} bytes",
            raw.len()
        )));
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p256_rfc6979_official_vector_and_sign_verify() {
        // RFC 6979 Appendix A.2.5 — ECDSA P-256 with SHA-256, message = "sample"
        let qx = hex_decode("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6")
            .unwrap();
        let qy = hex_decode("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
            .unwrap();
        let r = hex_decode("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716")
            .unwrap();
        let s = hex_decode("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
            .unwrap();
        let privkey_vec =
            hex_decode("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")
                .unwrap();

        let mut privkey = [0u8; 32];
        privkey.copy_from_slice(&privkey_vec);
        let derived_pub = ecdsa_p256_public_key(&privkey).unwrap();
        assert_eq!(&derived_pub[..32], qx.as_slice());
        assert_eq!(&derived_pub[32..], qy.as_slice());

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r);
        sig[32..].copy_from_slice(&s);
        assert!(ecdsa_p256_verify_sha256(&derived_pub, b"sample", &sig));

        // Flip 1 bit -> MUST fail!
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(!ecdsa_p256_verify_sha256(&derived_pub, b"sample", &bad_sig));
        assert!(!ecdsa_p256_verify_sha256(&derived_pub, b"tamper", &sig));

        // Fresh randomized sign + verify roundtrip
        let sig2 = ecdsa_p256_sign_sha256(&privkey, b"trajectdb-tdx-quote-v4").unwrap();
        assert!(ecdsa_p256_verify_sha256(
            &derived_pub,
            b"trajectdb-tdx-quote-v4",
            &sig2
        ));
    }

    #[test]
    fn test_p384_rfc6979_official_vector_and_sign_verify() {
        // RFC 6979 Appendix A.2.6 — ECDSA P-384 with SHA-384, message = "sample"
        let privkey_vec = hex_decode(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
        )
        .unwrap();
        let qx = hex_decode(
            "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13",
        )
        .unwrap();
        let qy = hex_decode(
            "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720",
        )
        .unwrap();
        let r = hex_decode(
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
        )
        .unwrap();
        let s = hex_decode(
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
        )
        .unwrap();

        let mut privkey = [0u8; 48];
        privkey.copy_from_slice(&privkey_vec);
        let derived_pub = ecdsa_p384_public_key(&privkey).unwrap();
        assert_eq!(&derived_pub[..48], qx.as_slice());
        assert_eq!(&derived_pub[48..], qy.as_slice());

        let mut sig = [0u8; 96];
        sig[..48].copy_from_slice(&r);
        sig[48..].copy_from_slice(&s);
        assert!(ecdsa_p384_verify_sha384(&derived_pub, b"sample", &sig));

        let mut bad_sig = sig;
        bad_sig[95] ^= 0x01;
        assert!(!ecdsa_p384_verify_sha384(&derived_pub, b"sample", &bad_sig));

        let sig2 = ecdsa_p384_sign_sha384(&privkey, b"trajectdb-sev-snp-v2").unwrap();
        assert!(ecdsa_p384_verify_sha384(
            &derived_pub,
            b"trajectdb-sev-snp-v2",
            &sig2
        ));
    }
}
