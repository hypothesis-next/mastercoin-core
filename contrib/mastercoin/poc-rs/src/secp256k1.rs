//! Pure-Rust secp256k1 field, scalar, and Jacobian point arithmetic.
//!
//! PROTOTYPE — NOT FOR MAINNET KEY HANDLING (pending independent audit and
//! assembly/statistical side-channel verification).
//!
//! Hardening status (hardened toward constant time; NOT formally verified at
//! machine-code level):
//!   - Field arithmetic (`Fe::add`, `Fe::sub`, `Fe::neg`, `Fe::mul`, `Fe::sq`,
//!     `Fe::inv` with fixed public exponent `P - 2`) and scalar arithmetic
//!     (`Scalar::add`, `Scalar::sub`, `Scalar::mul`, `Scalar::from_be_bytes_mod_n`,
//!     `Scalar::inv` with fixed public exponent `N - 2`) are fixed-iteration and
//!     branchless at the Rust source level, with `core::hint::black_box` barriers
//!     on selection masks (`ct_select_u64`) to inhibit LLVM branchification.
//!   - Complete Jacobian point arithmetic (`JacPoint::add_ct`, `JacPoint::double_ct`,
//!     `JacPoint::to_affine_ct`, `AffinePoint::to_jac_ct`, `point_add_ct`)
//!     eliminates infinity / doubling / inverse branches, including `z == 0`.
//!   - Secret-bearing prover scalar multiplications (`mul_g_ct`, `mul_h_ct`,
//!     `scalar_mul_ct`, `pedersen_commit`, `pedersen_commit_asset`) and
//!     range-proof bit paths (`bulletproofs.rs`, `shielded.rs`) run
//!     fixed-sequence ladders with branchless selection and `to_affine_ct`.
//!   - Verifier paths operate on public data only and intentionally remain
//!     variable-time (`mul_g`, `scalar_mul`, `msm` with zero-skip).
//!
//! What REMAINS unverified or variable-time, honestly:
//!   - Compiled machine code has not yet been formally verified with `ctgrind` /
//!     per-target disassembly audit; pure-Rust `black_box` barriers and Welch's
//!     t-test measurements (`tests/timing_harness.rs`, run with `--ignored`) are
//!     empirical checks, not a formal constant-time proof.
//!   - `Fe::pow` / `Scalar::pow` branch on exponent bits (safe for `inv()` and
//!     `sqrt()` only because `P - 2`, `N - 2`, and `(P + 1) / 4` are public
//!     constants; do NOT call with secret exponents).
//!   - `JacPoint::to_affine` (public verifier path) checks `z == 0` once; secret
//!     paths use `JacPoint::to_affine_ct` which runs `self.z.inv()` unconditionally.
//!   - `hash_to_curve` is try-and-increment: its inputs here are public
//!     (note public keys, generator derivation), but the loop count varies.
//!   - `random_scalar_from_urandom` reduces 256 CSPRNG bits mod N and retries
//!     only if 0 (probability < 2^-255).
//!   - `prove_ring_spend` (legacy v1 linear ring, retired in v2/M2 Triptych) and
//!     `prove_asset_surjection` (`surjection.rs`) traverse the ring starting at
//!     `(secret_index + 1) % n` and write `responses[secret_index]` last, so
//!     memory-access order depends on the secret index.
//!   - The Python PoC (`contrib/mastercoin/poc/crypto.py`) has no constant-time
//!     guarantees at all (CPython big-ints are inherently variable-time) and is
//!     retired from live signing paths.
//!
//! Matches the exact secp256k1 parameters, SEC1 encoding, and hash-to-curve
//! domain separation of contrib/mastercoin/poc/crypto.py so Python and Rust
//! cross-verify each other's proofs and state roots.

use crate::sha256::{sha256, Sha256};
use std::sync::OnceLock;

/// Field prime P = 2^256 - 2^32 - 977 (little-endian u64 limbs).
pub const P: [u64; 4] = [
    0xFFFFFFFEFFFFFC2F,
    0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
];

/// Group order N (little-endian u64 limbs).
pub const N: [u64; 4] = [
    0xBFD25E8CD0364141,
    0xBAAEDCE6AF48A03B,
    0xFFFFFFFFFFFFFFFE,
    0xFFFFFFFFFFFFFFFF,
];

/// 2^256 - P = 2^32 + 977
const P_COMPLEMENT: u64 = 0x1000003D1;

/// 2^256 - N (little-endian u64 limbs: 0x1_4551231950b75fc4_402da1732fc9bebf)
const N_COMPLEMENT: [u64; 3] = [0x402DA1732FC9BEBF, 0x4551231950B75FC4, 1];

pub const GX: [u64; 4] = [
    0x59F2815B16F81798,
    0x029BFCDB2DCE28D9,
    0x55A06295CE870B07,
    0x79BE667EF9DCBBAC,
];

pub const GY: [u64; 4] = [
    0x9C47D08FFB10D4B8,
    0xFD17B448A6855419,
    0x5DA4FBFC0E1108A8,
    0x483ADA7726A3C465,
];

// ---------------------------------------------------------------------------
// 256-bit unsigned helpers (little-endian [u64; 4])
// ---------------------------------------------------------------------------
#[inline]
fn cmp_u256(a: &[u64; 4], b: &[u64; 4]) -> std::cmp::Ordering {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    std::cmp::Ordering::Equal
}

#[inline]
fn add_u256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = s as u64;
        carry = s >> 64;
    }
    (out, carry != 0)
}

#[inline]
#[allow(dead_code)]
fn sub_u256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let av = a[i] as u128;
        let bv = (b[i] as u128) + borrow;
        if av >= bv {
            out[i] = (av - bv) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + av - bv) as u64;
            borrow = 1;
        }
    }
    (out, borrow != 0)
}

/// Branchless 256-bit subtraction without conditional branches.
#[inline(always)]
fn sub_u256_ct(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
    }
    (out, borrow)
}

#[inline(always)]
fn ct_select_u256_limbs(choice: u64, a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    [
        ct_select_u64(choice, a[0], b[0]),
        ct_select_u64(choice, a[1], b[1]),
        ct_select_u64(choice, a[2], b[2]),
        ct_select_u64(choice, a[3], b[3]),
    ]
}

/// Zeroize a byte slice with volatile writes + compiler fence so LLVM cannot elide it.
#[inline(never)]
#[allow(dead_code)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed `&mut u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Zeroize a u64 limb slice with volatile writes + compiler fence.
#[inline(never)]
#[allow(dead_code)]
pub fn zeroize_u64s(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, uniquely borrowed `&mut u64`.
        unsafe { core::ptr::write_volatile(w, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn mul_u256_wide(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        let ai = a[i] as u128;
        for j in 0..4 {
            let prod = ai * (b[j] as u128) + (out[i + j] as u128) + carry;
            out[i + j] = prod as u64;
            carry = prod >> 64;
        }
        out[i + 4] = carry as u64;
    }
    out
}

pub fn from_be_bytes(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
    ]
}

pub fn to_be_bytes(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// FieldElement mod P
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fe(pub [u64; 4]);

impl Fe {
    pub const ZERO: Fe = Fe([0, 0, 0, 0]);
    pub const ONE: Fe = Fe([1, 0, 0, 0]);

    #[inline]
    pub fn from_u64(v: u64) -> Self {
        Fe([v, 0, 0, 0])
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = from_be_bytes(bytes);
        if cmp_u256(&limbs, &P) == std::cmp::Ordering::Less {
            Some(Fe(limbs))
        } else {
            None
        }
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        to_be_bytes(&self.0)
    }

    /// Branchless constant-time check: returns 1 if `self == 0`, else 0.
    #[inline(always)]
    pub fn ct_is_zero(self) -> u64 {
        let or_all = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        // Collapse non-zero to bit 63 = 1, then invert.
        let nz = (or_all | or_all.wrapping_neg()) >> 63;
        nz ^ 1
    }

    /// Branchless constant-time equality: returns 1 if `self == rhs`, else 0.
    #[inline(always)]
    pub fn ct_eq(self, rhs: Fe) -> u64 {
        let diff = (self.0[0] ^ rhs.0[0])
            | (self.0[1] ^ rhs.0[1])
            | (self.0[2] ^ rhs.0[2])
            | (self.0[3] ^ rhs.0[3]);
        let nz = (diff | diff.wrapping_neg()) >> 63;
        nz ^ 1
    }

    #[inline]
    pub fn is_zero(self) -> bool {
        self.ct_is_zero() == 1
    }

    #[inline]
    pub fn is_odd(self) -> bool {
        (self.0[0] & 1) == 1
    }

    #[inline]
    pub fn add(self, rhs: Fe) -> Fe {
        let (s, carry) = add_u256(&self.0, &rhs.0);
        let (r, borrow) = sub_u256_ct(&s, &P);
        // Reduce iff carry == true OR s >= P (borrow == 0).
        let reduce = (carry as u64) | (borrow ^ 1);
        ct_select_fe(reduce, Fe(r), Fe(s))
    }

    #[inline]
    pub fn sub(self, rhs: Fe) -> Fe {
        let (d, borrow) = sub_u256_ct(&self.0, &rhs.0);
        let (r, _) = add_u256(&d, &P);
        ct_select_fe(borrow, Fe(r), Fe(d))
    }

    #[inline]
    pub fn neg(self) -> Fe {
        let (r, _) = sub_u256_ct(&P, &self.0);
        ct_select_fe(self.ct_is_zero(), Fe::ZERO, Fe(r))
    }

    #[inline]
    pub fn mul(self, rhs: Fe) -> Fe {
        let t = mul_u256_wide(&self.0, &rhs.0);
        // Reduce 512-bit t mod P using 2^256 === P_COMPLEMENT (mod P), branchlessly.
        let c = P_COMPLEMENT as u128;
        let mut acc = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..4 {
            let v = (t[i] as u128) + (t[i + 4] as u128) * c + carry;
            acc[i] = v as u64;
            carry = v >> 64;
        }
        acc[4] = carry as u64;

        // Second fold: acc[4] * P_COMPLEMENT into acc[0..4]
        let mut out = [0u64; 4];
        let prod = (acc[4] as u128) * c;
        let v0 = (acc[0] as u128) + (prod & 0xFFFFFFFFFFFFFFFF);
        out[0] = v0 as u64;
        let mut carry2 = (v0 >> 64) + (prod >> 64);
        for i in 1..4 {
            let vi = (acc[i] as u128) + carry2;
            out[i] = vi as u64;
            carry2 = vi >> 64;
        }
        // Unconditional third fold for carry2 (0 or 1).
        let (s3, c3) = add_u256(&out, &[P_COMPLEMENT.wrapping_mul(carry2 as u64), 0, 0, 0]);
        out = s3;
        // Two branchless conditional subtractions of P guarantee out < P since out < 2P.
        let (r1, b1) = sub_u256_ct(&out, &P);
        out = ct_select_u256_limbs((c3 as u64) | (b1 ^ 1), r1, out);
        let (r2, b2) = sub_u256_ct(&out, &P);
        out = ct_select_u256_limbs(b2 ^ 1, r2, out);
        Fe(out)
    }

    #[inline]
    pub fn sq(self) -> Fe {
        self.mul(self)
    }

    pub fn pow(self, exp: &[u64; 4]) -> Fe {
        let mut res = Fe::ONE;
        let mut base = self;
        for limb in exp.iter() {
            let mut w = *limb;
            for _ in 0..64 {
                if (w & 1) == 1 {
                    res = res.mul(base);
                }
                base = base.sq();
                w >>= 1;
            }
        }
        res
    }

    pub fn inv(self) -> Fe {
        // P - 2
        let exp = [
            0xFFFFFFFEFFFFFC2D,
            0xFFFFFFFFFFFFFFFF,
            0xFFFFFFFFFFFFFFFF,
            0xFFFFFFFFFFFFFFFF,
        ];
        self.pow(&exp)
    }

    pub fn sqrt(self) -> Option<Fe> {
        // (P + 1) / 4
        let exp = [
            0xFFFFFFFFBFFFFF0C,
            0xFFFFFFFFFFFFFFFF,
            0xFFFFFFFFFFFFFFFF,
            0x3FFFFFFFFFFFFFFF,
        ];
        let y = self.pow(&exp);
        if y.sq() == self {
            Some(y)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Scalar mod N
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scalar(pub [u64; 4]);

impl Scalar {
    pub const ZERO: Scalar = Scalar([0, 0, 0, 0]);
    pub const ONE: Scalar = Scalar([1, 0, 0, 0]);

    pub fn from_u64(v: u64) -> Self {
        Scalar([v, 0, 0, 0])
    }

    pub fn from_be_bytes_mod_n(bytes: &[u8; 32]) -> Self {
        let limbs = from_be_bytes(bytes);
        let (r, b) = sub_u256_ct(&limbs, &N);
        Scalar(ct_select_u256_limbs(b ^ 1, r, limbs))
    }

    pub fn from_be_bytes_exact(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = from_be_bytes(bytes);
        if cmp_u256(&limbs, &N) == std::cmp::Ordering::Less {
            Some(Scalar(limbs))
        } else {
            None
        }
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        to_be_bytes(&self.0)
    }

    pub fn is_zero(self) -> bool {
        let or_all = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        or_all == 0
    }

    pub fn add(self, rhs: Scalar) -> Scalar {
        let (s, carry) = add_u256(&self.0, &rhs.0);
        let (r, borrow) = sub_u256_ct(&s, &N);
        let reduce = (carry as u64) | (borrow ^ 1);
        Scalar(ct_select_u256_limbs(reduce, r, s))
    }

    pub fn sub(self, rhs: Scalar) -> Scalar {
        let (d, borrow) = sub_u256_ct(&self.0, &rhs.0);
        let (r, _) = add_u256(&d, &N);
        Scalar(ct_select_u256_limbs(borrow, r, d))
    }

    #[inline(never)]
    pub fn mul(self, rhs: Scalar) -> Scalar {
        let t = mul_u256_wide(&self.0, &rhs.0);
        // Fixed-iteration branchless reduction mod N using 2^256 === N_COMPLEMENT (< 2^129).
        // Fold 1: t[0..4] + t[4..8] * N_COMPLEMENT -> fits in 7 limbs (acc1[0..7], < 2^385).
        let mut acc1 = [0u64; 8];
        acc1[0..4].copy_from_slice(&t[0..4]);
        for i in 0..4 {
            let hi = t[i + 4] as u128;
            let mut carry = 0u128;
            for j in 0..3 {
                let prod = hi * (N_COMPLEMENT[j] as u128) + (acc1[i + j] as u128) + carry;
                acc1[i + j] = prod as u64;
                carry = prod >> 64;
            }
            for k in (i + 3)..8 {
                let s = (acc1[k] as u128) + carry;
                acc1[k] = s as u64;
                carry = s >> 64;
            }
        }
        // Fold 2: acc1[0..4] + acc1[4..7] * N_COMPLEMENT -> fits in 5 limbs (acc2[0..5], acc2[4] <= 2).
        let mut acc2 = [0u64; 6];
        acc2[0..4].copy_from_slice(&acc1[0..4]);
        for i in 0..3 {
            let hi = acc1[i + 4] as u128;
            let mut carry = 0u128;
            for j in 0..3 {
                let prod = hi * (N_COMPLEMENT[j] as u128) + (acc2[i + j] as u128) + carry;
                acc2[i + j] = prod as u64;
                carry = prod >> 64;
            }
            for k in (i + 3)..6 {
                let s = (acc2[k] as u128) + carry;
                acc2[k] = s as u64;
                carry = s >> 64;
            }
        }
        // Fold 3: acc2[0..4] + acc2[4] * N_COMPLEMENT -> < 2^256 + 3*2^129 < 2*N (carry3 in {0,1}).
        let mut out = [acc2[0], acc2[1], acc2[2], acc2[3]];
        let hi = acc2[4] as u128;
        let mut carry = 0u128;
        for j in 0..3 {
            let prod = hi * (N_COMPLEMENT[j] as u128) + (out[j] as u128) + carry;
            out[j] = prod as u64;
            carry = prod >> 64;
        }
        let s3 = (out[3] as u128) + carry;
        out[3] = s3 as u64;
        let carry3 = (s3 >> 64) as u64;

        // Two branchless conditional subtractions of N guarantee out < N.
        let (r1, b1) = sub_u256_ct(&out, &N);
        out = ct_select_u256_limbs(carry3 | (b1 ^ 1), r1, out);
        let (r2, b2) = sub_u256_ct(&out, &N);
        out = ct_select_u256_limbs(b2 ^ 1, r2, out);
        Scalar(out)
    }

    pub fn pow(self, exp: &[u64; 4]) -> Scalar {
        let mut res = Scalar::ONE;
        let mut base = self;
        for limb in exp.iter() {
            let mut w = *limb;
            for _ in 0..64 {
                if (w & 1) == 1 {
                    res = res.mul(base);
                }
                base = base.mul(base);
                w >>= 1;
            }
        }
        res
    }

    pub fn inv(self) -> Scalar {
        // N - 2
        let exp = [
            0xBFD25E8CD036413F,
            0xBAAEDCE6AF48A03B,
            0xFFFFFFFFFFFFFFFE,
            0xFFFFFFFFFFFFFFFF,
        ];
        self.pow(&exp)
    }
}

// ---------------------------------------------------------------------------
// Jacobian Point on secp256k1 (y^2 = x^3 + 7)
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug)]
pub struct JacPoint {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AffinePoint {
    pub x: Fe,
    pub y: Fe,
    pub infinity: bool,
}

impl AffinePoint {
    pub const INFINITY: AffinePoint = AffinePoint {
        x: Fe::ZERO,
        y: Fe::ZERO,
        infinity: true,
    };

    pub const G: AffinePoint = AffinePoint {
        x: Fe(GX),
        y: Fe(GY),
        infinity: false,
    };

    pub fn is_on_curve(self) -> bool {
        if self.infinity {
            return false;
        }
        let lhs = self.y.sq();
        let rhs = self.x.sq().mul(self.x).add(Fe::from_u64(7));
        lhs == rhs
    }

    pub fn to_jac(self) -> JacPoint {
        if self.infinity {
            JacPoint::INFINITY
        } else {
            JacPoint {
                x: self.x,
                y: self.y,
                z: Fe::ONE,
            }
        }
    }

    /// Branchless conversion to Jacobian coordinates (avoids branching on `self.infinity`).
    #[inline]
    pub fn to_jac_ct(self) -> JacPoint {
        ct_select_jac(
            self.infinity as u64,
            JacPoint::INFINITY,
            JacPoint {
                x: self.x,
                y: self.y,
                z: Fe::ONE,
            },
        )
    }

    pub fn neg(self) -> AffinePoint {
        if self.infinity {
            AffinePoint::INFINITY
        } else {
            AffinePoint {
                x: self.x,
                y: self.y.neg(),
                infinity: false,
            }
        }
    }

    pub fn to_bytes(self) -> [u8; 33] {
        if self.infinity {
            return [0u8; 33];
        }
        let mut out = [0u8; 33];
        out[0] = if self.y.is_odd() { 0x03 } else { 0x02 };
        out[1..33].copy_from_slice(&self.x.to_be_bytes());
        out
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != 33 {
            return Err("compressed point must be 33 bytes");
        }
        if data.iter().all(|&b| b == 0) {
            return Ok(AffinePoint::INFINITY);
        }
        let prefix = data[0];
        if prefix != 2 && prefix != 3 {
            return Err("invalid compressed point prefix");
        }
        let x_bytes: [u8; 32] = data[1..33].try_into().unwrap();
        let x = Fe::from_be_bytes(&x_bytes).ok_or("x out of field range")?;
        let y_sq = x.sq().mul(x).add(Fe::from_u64(7));
        let mut y = y_sq.sqrt().ok_or("point not on secp256k1")?;
        if (y.is_odd() as u8) != (prefix & 1) {
            y = y.neg();
        }
        Ok(AffinePoint {
            x,
            y,
            infinity: false,
        })
    }
}

impl JacPoint {
    pub const INFINITY: JacPoint = JacPoint {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    #[inline]
    pub fn double(self) -> JacPoint {
        if self.z.is_zero() || self.y.is_zero() {
            return JacPoint::INFINITY;
        }
        let y_sq = self.y.sq();
        let s = self.x.mul(y_sq);
        let s = s.add(s);
        let s = s.add(s); // 4 * x * y^2
        let x_sq = self.x.sq();
        let m = x_sq.add(x_sq).add(x_sq); // 3 * x^2
        let x3 = m.sq().sub(s.add(s));
        let y4 = y_sq.sq();
        let y4_2 = y4.add(y4);
        let y4_4 = y4_2.add(y4_2);
        let y4_8 = y4_4.add(y4_4);
        let y3 = m.mul(s.sub(x3)).sub(y4_8);
        let yz = self.y.mul(self.z);
        let z3 = yz.add(yz);
        JacPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    #[inline]
    pub fn add(self, rhs: JacPoint) -> JacPoint {
        if self.z.is_zero() {
            return rhs;
        }
        if rhs.z.is_zero() {
            return self;
        }
        let z1_sq = self.z.sq();
        let z2_sq = rhs.z.sq();
        let u1 = self.x.mul(z2_sq);
        let u2 = rhs.x.mul(z1_sq);
        let s1 = self.y.mul(z2_sq).mul(rhs.z);
        let s2 = rhs.y.mul(z1_sq).mul(self.z);
        if u1 == u2 {
            if s1 != s2 {
                return JacPoint::INFINITY;
            }
            return self.double();
        }
        let h = u2.sub(u1);
        let r = s2.sub(s1);
        let h_sq = h.sq();
        let h_cu = h.mul(h_sq);
        let u1_h_sq = u1.mul(h_sq);
        let x3 = r.sq().sub(h_cu).sub(u1_h_sq.add(u1_h_sq));
        let y3 = r.mul(u1_h_sq.sub(x3)).sub(s1.mul(h_cu));
        let z3 = h.mul(self.z).mul(rhs.z);
        JacPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Branchless constant-time Jacobian doubling (eliminates infinity/y==0 branch).
    #[inline]
    pub fn double_ct(self) -> JacPoint {
        let y_sq = self.y.sq();
        let s = self.x.mul(y_sq);
        let s = s.add(s);
        let s = s.add(s);
        let x_sq = self.x.sq();
        let m = x_sq.add(x_sq).add(x_sq);
        let x3 = m.sq().sub(s.add(s));
        let y4 = y_sq.sq();
        let y4_2 = y4.add(y4);
        let y4_4 = y4_2.add(y4_2);
        let y4_8 = y4_4.add(y4_4);
        let y3 = m.mul(s.sub(x3)).sub(y4_8);
        let yz = self.y.mul(self.z);
        let z3 = yz.add(yz);
        let res = JacPoint {
            x: x3,
            y: y3,
            z: z3,
        };
        let is_inf = self.z.ct_is_zero() | self.y.ct_is_zero();
        ct_select_jac(is_inf, JacPoint::INFINITY, res)
    }

    /// Branchless constant-time complete Jacobian addition (eliminates all exceptional-case
    /// branches: infinity, equal points, and inverse points).
    #[inline]
    pub fn add_ct(self, rhs: JacPoint) -> JacPoint {
        let z1_zero = self.z.ct_is_zero();
        let z2_zero = rhs.z.ct_is_zero();
        let z1_sq = self.z.sq();
        let z2_sq = rhs.z.sq();
        let u1 = self.x.mul(z2_sq);
        let u2 = rhs.x.mul(z1_sq);
        let s1 = self.y.mul(z2_sq).mul(rhs.z);
        let s2 = rhs.y.mul(z1_sq).mul(self.z);

        let h = u2.sub(u1);
        let r = s2.sub(s1);
        let h_sq = h.sq();
        let h_cu = h.mul(h_sq);
        let u1_h_sq = u1.mul(h_sq);
        let x3 = r.sq().sub(h_cu).sub(u1_h_sq.add(u1_h_sq));
        let y3 = r.mul(u1_h_sq.sub(x3)).sub(s1.mul(h_cu));
        let z3 = h.mul(self.z).mul(rhs.z);
        let general = JacPoint {
            x: x3,
            y: y3,
            z: z3,
        };

        let doubled = self.double_ct();
        let u_eq = u1.ct_eq(u2);
        let s_eq = s1.ct_eq(s2);
        // When u1 == u2: if s1 == s2 -> doubled, else -> INFINITY.
        let eq_case = ct_select_jac(s_eq, doubled, JacPoint::INFINITY);
        let mut out = ct_select_jac(u_eq, eq_case, general);
        // Handle identity operands branchlessly.
        out = ct_select_jac(z2_zero, self, out);
        out = ct_select_jac(z1_zero, rhs, out);
        out
    }

    pub fn to_affine(self) -> AffinePoint {
        if self.z.is_zero() {
            return AffinePoint::INFINITY;
        }
        let z_inv = self.z.inv();
        let z_inv2 = z_inv.sq();
        let z_inv3 = z_inv2.mul(z_inv);
        AffinePoint {
            x: self.x.mul(z_inv2),
            y: self.y.mul(z_inv3),
            infinity: false,
        }
    }

    /// Branchless affine conversion: runs `self.z.inv()` unconditionally so
    /// `z == 0` (e.g., `0 * P` on a secret zero bit/scalar) does not shortcut
    /// past field inversion.
    pub fn to_affine_ct(self) -> AffinePoint {
        let z_is_zero = self.z.ct_is_zero();
        let z_inv = self.z.inv();
        let z_inv2 = z_inv.sq();
        let z_inv3 = z_inv2.mul(z_inv);
        let x = ct_select_fe(z_is_zero, Fe::ZERO, self.x.mul(z_inv2));
        let y = ct_select_fe(z_is_zero, Fe::ZERO, self.y.mul(z_inv3));
        AffinePoint {
            x,
            y,
            infinity: core::hint::black_box(z_is_zero) == 1,
        }
    }
}

/// Hardened branchless affine point addition via complete `JacPoint::add_ct`.
pub fn point_add_ct(a: AffinePoint, b: AffinePoint) -> AffinePoint {
    a.to_jac_ct().add_ct(b.to_jac_ct()).to_affine_ct()
}

pub fn point_add(a: AffinePoint, b: AffinePoint) -> AffinePoint {
    if a.infinity {
        return b;
    }
    if b.infinity {
        return a;
    }
    a.to_jac().add(b.to_jac()).to_affine()
}

pub fn point_sub(a: AffinePoint, b: AffinePoint) -> AffinePoint {
    point_add(a, b.neg())
}

pub fn scalar_mul(k: Scalar, pt: AffinePoint) -> AffinePoint {
    if k.is_zero() || pt.infinity {
        return AffinePoint::INFINITY;
    }
    let mut res = JacPoint::INFINITY;
    let mut addend = pt.to_jac();
    for limb in k.0.iter() {
        let mut w = *limb;
        for _ in 0..64 {
            if (w & 1) == 1 {
                res = res.add(addend);
            }
            addend = addend.double();
            w >>= 1;
        }
    }
    res.to_affine()
}

// ---------------------------------------------------------------------------
// Domain-separated hashing & generators (exact match with Python crypto.py)
// ---------------------------------------------------------------------------
pub fn hash_scalar(domain: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut h = Sha256::new();
    h.update(domain);
    for p in parts {
        h.update(&(p.len() as u32).to_be_bytes());
        h.update(p);
    }
    let digest = h.finalize();
    let s = Scalar::from_be_bytes_mod_n(&digest);
    if s.is_zero() {
        Scalar::ONE
    } else {
        s
    }
}

pub fn hash_to_curve(domain: &[u8], data: &[u8]) -> AffinePoint {
    let mut counter: u32 = 0;
    loop {
        let mut h = Sha256::new();
        h.update(domain);
        h.update(data);
        h.update(&counter.to_be_bytes());
        let digest = h.finalize();
        if let Some(x) = Fe::from_be_bytes(&digest) {
            let y_sq = x.sq().mul(x).add(Fe::from_u64(7));
            if let Some(mut y) = y_sq.sqrt() {
                if y.is_odd() {
                    y = y.neg();
                }
                return AffinePoint {
                    x,
                    y,
                    infinity: false,
                };
            }
        }
        counter = counter.wrapping_add(1);
    }
}

pub fn generator_h() -> AffinePoint {
    static H_PT: OnceLock<AffinePoint> = OnceLock::new();
    *H_PT.get_or_init(|| hash_to_curve(b"Mastercoin:Pedersen:H:v1", b"secp256k1"))
}

fn g_table() -> &'static [JacPoint; 256] {
    static TBL: OnceLock<[JacPoint; 256]> = OnceLock::new();
    TBL.get_or_init(|| {
        let mut arr = [JacPoint::INFINITY; 256];
        let mut cur = AffinePoint::G.to_jac();
        for slot in arr.iter_mut() {
            *slot = cur;
            cur = cur.double();
        }
        arr
    })
}

fn h_table() -> &'static [JacPoint; 256] {
    static TBL: OnceLock<[JacPoint; 256]> = OnceLock::new();
    TBL.get_or_init(|| {
        let mut arr = [JacPoint::INFINITY; 256];
        let mut cur = generator_h().to_jac();
        for slot in arr.iter_mut() {
            *slot = cur;
            cur = cur.double();
        }
        arr
    })
}

pub fn mul_g(k: Scalar) -> AffinePoint {
    if k.is_zero() {
        return AffinePoint::INFINITY;
    }
    let tbl = g_table();
    let mut res = JacPoint::INFINITY;
    for (limb_idx, &limb) in k.0.iter().enumerate() {
        let mut w = limb;
        let base = limb_idx * 64;
        for bit in 0..64 {
            if (w & 1) == 1 {
                res = res.add(tbl[base + bit]);
            }
            w >>= 1;
        }
    }
    res.to_affine()
}

pub fn mul_h(k: Scalar) -> AffinePoint {
    if k.is_zero() {
        return AffinePoint::INFINITY;
    }
    let tbl = h_table();
    let mut res = JacPoint::INFINITY;
    for (limb_idx, &limb) in k.0.iter().enumerate() {
        let mut w = limb;
        let base = limb_idx * 64;
        for bit in 0..64 {
            if (w & 1) == 1 {
                res = res.add(tbl[base + bit]);
            }
            w >>= 1;
        }
    }
    res.to_affine()
}

/// Constant-time select: returns `a` if `choice == 1`, `b` if `choice == 0` (branchless).
///
/// Uses `core::hint::black_box` on the derived mask (same barrier pattern as `subtle::Choice`)
/// to discourage LLVM from converting the bitwise selection back into a conditional branch.
#[inline(always)]
fn ct_select_u64(choice: u64, a: u64, b: u64) -> u64 {
    let mask = core::hint::black_box(0u64.wrapping_sub(choice & 1));
    (a & mask) | (b & !mask)
}

/// Constant-time scalar select: returns `a` if `choice == 1`, `b` if `choice == 0`.
#[inline(always)]
pub fn ct_select_scalar(choice: u64, a: Scalar, b: Scalar) -> Scalar {
    Scalar(ct_select_u256_limbs(choice, a.0, b.0))
}

#[inline(always)]
fn ct_select_fe(choice: u64, a: Fe, b: Fe) -> Fe {
    Fe([
        ct_select_u64(choice, a.0[0], b.0[0]),
        ct_select_u64(choice, a.0[1], b.0[1]),
        ct_select_u64(choice, a.0[2], b.0[2]),
        ct_select_u64(choice, a.0[3], b.0[3]),
    ])
}

#[inline(always)]
fn ct_select_jac(choice: u64, a: JacPoint, b: JacPoint) -> JacPoint {
    JacPoint {
        x: ct_select_fe(choice, a.x, b.x),
        y: ct_select_fe(choice, a.y, b.y),
        z: ct_select_fe(choice, a.z, b.z),
    }
}

/// Hardened fixed-256-bit basepoint multiplication (branchless field + Jacobian ops).
pub fn mul_g_ct(k: Scalar) -> AffinePoint {
    let tbl = g_table();
    let mut res = JacPoint::INFINITY;
    for (limb_idx, &limb) in k.0.iter().enumerate() {
        let base = limb_idx * 64;
        for bit in 0..64 {
            let b = (limb >> bit) & 1;
            let added = res.add_ct(tbl[base + bit]);
            res = ct_select_jac(b, added, res);
        }
    }
    res.to_affine_ct()
}

/// Hardened fixed-256-bit variable-base scalar multiplication (branchless field + Jacobian ops).
pub fn scalar_mul_ct(k: Scalar, p: AffinePoint) -> AffinePoint {
    let mut acc = JacPoint::INFINITY;
    let mut cur = p.to_jac_ct();
    for &limb in k.0.iter() {
        for bit in 0..64 {
            let b = (limb >> bit) & 1;
            let added = acc.add_ct(cur);
            acc = ct_select_jac(b, added, acc);
            cur = cur.double_ct();
        }
    }
    acc.to_affine_ct()
}

/// Hardened multiplication by the Pedersen generator H (`scalar_mul_ct` ladder).
pub fn mul_h_ct(k: Scalar) -> AffinePoint {
    scalar_mul_ct(k, generator_h())
}

pub fn pedersen_commit(value: u64, blinding: Scalar) -> AffinePoint {
    point_add_ct(mul_h_ct(Scalar::from_u64(value)), mul_g_ct(blinding))
}

/// Nothing-up-my-sleeve Confidential Asset generator for an Omni property ID.
pub fn asset_generator(asset_id: u32) -> AffinePoint {
    hash_to_curve(b"Mastercoin:AssetGen:v1", &asset_id.to_be_bytes())
}

/// Asset-bound Pedersen commitment: C = value * H_{asset_id} + blinding * G.
pub fn pedersen_commit_asset(value: u64, blinding: Scalar, asset_id: u32) -> AffinePoint {
    let h_a = asset_generator(asset_id);
    point_add_ct(scalar_mul_ct(Scalar::from_u64(value), h_a), mul_g_ct(blinding))
}

pub fn hash_point_for_nullifier(pub_pt: AffinePoint) -> AffinePoint {
    hash_to_curve(b"Mastercoin:Nullifier:Hp:v1", &pub_pt.to_bytes())
}

pub fn compute_nullifier(note_sk: Scalar, note_pk: AffinePoint) -> AffinePoint {
    scalar_mul_ct(note_sk, hash_point_for_nullifier(note_pk))
}

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG.
///
/// Uses Win32 `BCryptGenRandom` (`BCRYPT_USE_SYSTEM_PREFERRED_RNG`) on Windows
/// (`x86_64-pc-windows-gnu` and `x86_64-pc-windows-msvc`) and `/dev/urandom` on
/// Unix / non-Windows platforms, keeping the crate zero-dependency.
#[cfg(windows)]
pub fn fill_os_random(buf: &mut [u8]) {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    for chunk in buf.chunks_mut(u32::MAX as usize) {
        // SAFETY: `chunk` is a valid mutable slice whose length fits in `u32`,
        // and `h_algorithm` is NULL as required by `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        assert!(
            status >= 0,
            "BCryptGenRandom failed with NTSTATUS 0x{:08x}",
            status as u32
        );
    }
}

#[cfg(not(windows))]
pub fn fill_os_random(buf: &mut [u8]) {
    use std::fs::File;
    use std::io::Read;
    if buf.is_empty() {
        return;
    }
    let mut f = File::open("/dev/urandom").expect("failed to open /dev/urandom");
    f.read_exact(buf).expect("failed to read /dev/urandom");
}

/// Sample a uniform non-zero secp256k1 scalar from the OS CSPRNG
/// (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix).
pub fn random_scalar_from_urandom() -> Scalar {
    let mut buf = [0u8; 32];
    loop {
        fill_os_random(&mut buf);
        let s = Scalar::from_be_bytes_mod_n(&buf);
        if !s.is_zero() {
            zeroize_bytes(&mut buf);
            return s;
        }
    }
}

/// Deterministic PRNG for benchmarks if desired, or SHA-256 helper re-export.
#[allow(dead_code)]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    sha256(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fill_os_random_nonzero_and_distinct() {
        fill_os_random(&mut []);

        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        fill_os_random(&mut a);
        fill_os_random(&mut b);

        assert_ne!(a, [0u8; 32], "OS CSPRNG returned all zeros");
        assert_ne!(b, [0u8; 32], "OS CSPRNG returned all zeros");
        assert_ne!(a, b, "OS CSPRNG returned identical 32-byte outputs");

        let mut large = [0u8; 256];
        fill_os_random(&mut large);
        assert!(large.iter().any(|&byte| byte != 0));
        assert_ne!(&large[..128], &large[128..]);
    }

    #[test]
    fn test_random_scalar_from_urandom_nonzero_and_distinct() {
        let s1 = random_scalar_from_urandom();
        let s2 = random_scalar_from_urandom();
        assert!(!s1.is_zero());
        assert!(!s2.is_zero());
        assert_ne!(s1, s2);
    }
}
