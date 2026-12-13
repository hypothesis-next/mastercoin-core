//! Milestone 8: Trustless Cross-Curve XMR <-> Mastercoin L2 Atomic Swaps.
//!
//! Rust port of the Python reference implementation
//! `contrib/mastercoin/poc/xmr_swap.py` (495 lines, merged via PR #26):
//! RFC 8032 Ed25519 arithmetic, the secp256k1 <-> Ed25519 cross-curve DLEQ
//! proof (Gugger/COMIT 1-bit challenge protocol, zero modular-wrap), and
//! secp256k1 Schnorr adaptor signatures, plus the `XMRSwapSpec` /
//! `XMRSwapEscrow` crypto-layer types. No networking, no wallet RPC, no
//! live chains in this stage.
//!
//! =====================================================================
//! PARITY NOTES (Python reference quirks preserved exactly, do not "fix")
//! =====================================================================
//! 1. DLEQ challenge derivation (CHANGED by the M8 audit F4 fix,
//!    job 20261212-0524): every field is length-prefixed with an 8-byte
//!    big-endian length under the domain separator
//!    `Mastercoin:CrossCurveDLEQ:v2`, exactly like Python's
//!    `CrossCurveDLEQProof.challenge_bits`. (The v1 transcript hashed
//!    the caller `context` RAW between the domain and the points; the
//!    parity vectors were regenerated when the transcript changed.)
//!    Challenge bits are expanded from SHA-256 via SHAKE-256,
//!    least-significant-bit first per byte. The DLEQ context is
//!    mandatory and non-empty in both implementations (audit F5).
//! 2. `hash_scalar` (shared with the rest of the crate) maps a zero digest
//!    to 1 instead of 0; the adaptor challenge inherits this.
//! 3. Python's `bytes_to_point` maps the all-zero 33-byte encoding to the
//!    point at infinity and `point_to_bytes(None)` maps it back; the Rust
//!    `AffinePoint` INFINITY handling reproduces this bit-for-bit,
//!    including inside `adaptor_pre_verify` / `adaptor_complete`.
//! 4. Python integers are unbounded: a completed adaptor signature scalar
//!    `s >= N` is silently reduced mod N by `mul_G` inside
//!    `verify_completed_adaptor_sig`. The Rust `Scalar` type cannot even
//!    represent `s >= N`, so the reduction is structural here.
//! 5. KNOWN PYTHON BUG (not ported): `ed_mul_g` precomputes only 252
//!    basepoint doublings, so it raises `IndexError` for every scalar
//!    whose residue mod L lies in [2^252, L) - including `ED_L - 1`
//!    itself. The range is unreachable from xmr_swap.py's own call sites
//!    (DLEQ secrets < 2^192, nonces < 2^250, responses < 2^251), and the
//!    scheme is unaffected, but the library function is broken on that
//!    interval. This port uses a 253-entry table: outputs are identical
//!    on every input where the Python function returns, and correct on
//!    the interval where Python crashes. Flagged for Antony 2026-12-11.
//! 6. Ed25519 decoding follows Python's `_ed_recover_x` exactly, including
//!    the `(p + 3) / 8` root candidate and the single multiplication by
//!    `I = sqrt(-1)` on failure. Since the M8 audit F3 fix
//!    (job 20261212-0524), BOTH implementations additionally reject
//!    small-order encodings at decode time (identity and the order
//!    2/4/8 torsion points, via the [8]P == identity cofactor check);
//!    before the fix the order-2 point y = -1 decoded fine in both.
//!
//! =====================================================================
//! SECURITY NOTES
//! =====================================================================
//! * Constant-time: every secret-scalar multiplication in this module is
//!   constant-time. The secp256k1 side reuses the crate's M4 CT ladder
//!   (`mul_g_ct` / `scalar_mul_ct`); the Ed25519 side mirrors it
//!   (`ed_mul_g_ct` / `ed_scalar_mul_ct`, fixed 253-bit ladders with
//!   branchless conditional selection). This covers the adaptor secret
//!   `t` (both curves), DLEQ nonces `k_j`, and adaptor signing nonce /
//!   secret key. DLEQ responses select between `k_j` and `k_j + t` with a
//!   branchless mask.
//! * Variable-time (fine): proof *verification* operates only on public
//!   data and uses the fast table paths (`mul_g`, `ed_mul_g`), as do
//!   point encodings/decodings and all field arithmetic on public points.
//!   Field inversion uses Fermat exponentiation with data-independent
//!   structure on the exponent but secret-dependent *values* flow through
//!   the same fixed operation sequence as the rest of the crate.
//! * Secret hygiene: `AdaptorSecret` and the `s_hat` field of
//!   `AdaptorPreSignature` are secret-bearing. Both types implement
//!   `Debug` manually and print `[redacted]` for secret material, and no
//!   secret-bearing type in this module is serializable. The raw
//!   difference `(s - s_hat) mod N` is never exposed unchecked:
//!   `adaptor_extract` validates the recovered scalar against BOTH
//!   committed curve points and returns `None` on mismatch (Python's
//!   `adaptor_extract` returns the raw difference and leaves the check
//!   to the engine in `claim_l2_with_adaptor`; the checked behavior is
//!   folded into the Rust API - valid-case outputs are identical).
//! * Zeroization: NONE, matching the existing poc-rs crate pattern (the
//!   crate is zero-dependency, has no zeroize facility, and its `Scalar`
//!   type is a plain copyable value). Secrets live in stack values and
//!   are dropped, not scrubbed. This is a documented limitation of the
//!   whole PoC crate, not a property introduced by this module.
//! * The Python reference is variable-time throughout and MUST NEVER
//!   handle live secrets; this Rust port is the only production-secret
//!   path for Milestone 8 cryptography.
//! * Small-order points: because DLEQ verification checks
//!   `s_j * G == R_j (+ T)` by exact encoding equality on BOTH curves,
//!   and `s_j * G` always lands in the prime-order subgroup, a `T` or
//!   `R` carrying a small-order component can never satisfy a bit-1
//!   (resp. bit-0) round - verification implicitly enforces subgroup
//!   membership of the committed points. Decoding alone does not.

use std::fmt;
use std::sync::OnceLock;

use crate::keccak::shake256;
use crate::secp256k1::{
    fill_os_random, from_be_bytes, hash_scalar, mul_g, mul_g_ct, point_add, scalar_mul,
    to_be_bytes, zeroize_bytes, zeroize_u64s, AffinePoint, Scalar, N as SECP_N,
};
use crate::sha256::Sha256;
use crate::shielded::SchnorrProof;

// ---------------------------------------------------------------------------
// U256: minimal 256-bit unsigned integer (little-endian limbs, crate style)
// for DLEQ scalars, which live in [0, 2^251) and fit neither group's scalar
// type before reduction.
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

// Numeric ordering must compare from the MOST significant limb; the
// derived Ord on a little-endian limb array would compare limb 0 first
// and is therefore wrong - do not re-derive it.
impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl U256 {
    pub const ZERO: U256 = U256([0, 0, 0, 0]);

    pub fn from_u64(v: u64) -> Self {
        U256([v, 0, 0, 0])
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        U256(from_be_bytes(bytes))
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        to_be_bytes(&self.0)
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn bit(self, i: usize) -> u64 {
        (self.0[i >> 6] >> (i & 63)) & 1
    }

    /// Wrapping add plus carry-out (operands here are always < 2^251).
    pub fn add(self, rhs: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        (U256(out), carry != 0)
    }

    /// Branchless wrapping sub plus borrow-out (u64 in {0, 1}).
    #[inline(always)]
    pub fn sub_ct(self, rhs: U256) -> (U256, u64) {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = (b1 as u64) | (b2 as u64);
        }
        (U256(out), borrow)
    }

    /// Wrapping sub plus borrow-out.
    pub fn sub(self, rhs: U256) -> (U256, bool) {
        let (out, b) = self.sub_ct(rhs);
        (out, b != 0)
    }

    /// Exact secp256k1 scalar if `< N` (always true for values < 2^251).
    pub fn to_secp_scalar(self) -> Option<Scalar> {
        Scalar::from_be_bytes_exact(&self.to_be_bytes())
    }
}

/// Branchless select between two U256 values (`choice` must be 0 or 1).
fn ct_select_u256(choice: u64, a: U256, b: U256) -> U256 {
    let mask = 0u64.wrapping_sub(choice & 1);
    U256([
        (a.0[0] & mask) | (b.0[0] & !mask),
        (a.0[1] & mask) | (b.0[1] & !mask),
        (a.0[2] & mask) | (b.0[2] & !mask),
        (a.0[3] & mask) | (b.0[3] & !mask),
    ])
}

fn ct_select_u64(choice: u64, a: u64, b: u64) -> u64 {
    let mask = 0u64.wrapping_sub(choice & 1);
    (a & mask) | (b & !mask)
}

// ---------------------------------------------------------------------------
// Ed25519 field arithmetic mod p = 2^255 - 19
// ---------------------------------------------------------------------------
pub const ED_P_LIMBS: [u64; 4] = [
    0xFFFFFFFFFFFFFFED,
    0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
    0x7FFFFFFFFFFFFFFF,
];
/// Group order L = 2^252 + 27742317777372353535851937790883648493.
pub const ED_L: U256 = U256([0x5812631A5CF5D3ED, 0x14DEF9DEA2F79CD6, 0, 0x1000000000000000]);
/// d = -121665 / 121666 mod p.
const ED_D_LIMBS: [u64; 4] = [
    0x75EB4DCA135978A3,
    0x00700A4D4141D8AB,
    0x8CC740797779E898,
    0x52036CEE2B6FFE73,
];
/// I = 2^((p-1)/4) mod p = sqrt(-1).
const ED_I_LIMBS: [u64; 4] = [
    0xC4EE1B274A0EA0B0,
    0x2F431806AD2FE478,
    0x2B4D00993DFBD7A7,
    0x2B8324804FC1DF0B,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdFe(pub [u64; 4]);

impl EdFe {
    pub const ZERO: EdFe = EdFe([0, 0, 0, 0]);
    pub const ONE: EdFe = EdFe([1, 0, 0, 0]);
    pub const D: EdFe = EdFe(ED_D_LIMBS);
    pub const I: EdFe = EdFe(ED_I_LIMBS);

    pub fn from_u64(v: u64) -> Self {
        EdFe([v, 0, 0, 0])
    }

    #[inline(always)]
    pub fn ct_is_zero(self) -> u64 {
        let or_all = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        let nz = (or_all | or_all.wrapping_neg()) >> 63;
        nz ^ 1
    }

    pub fn is_zero(self) -> bool {
        self.ct_is_zero() == 1
    }

    pub fn is_odd(self) -> bool {
        (self.0[0] & 1) == 1
    }

    fn cmp_p(limbs: &[u64; 4]) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match limbs[i].cmp(&ED_P_LIMBS[i]) {
                std::cmp::Ordering::Equal => continue,
                other => return other,
            }
        }
        std::cmp::Ordering::Equal
    }

    pub fn add(self, rhs: EdFe) -> EdFe {
        // Values are < p < 2^255, so sum < 2p < 2^256 (carry-out impossible).
        let (sum, _) = U256(self.0).add(U256(rhs.0));
        let (r, borrow) = sum.sub_ct(U256(ED_P_LIMBS));
        ct_select_edfe(borrow ^ 1, EdFe(r.0), EdFe(sum.0))
    }

    pub fn sub(self, rhs: EdFe) -> EdFe {
        let (d, borrow) = U256(self.0).sub_ct(U256(rhs.0));
        let (r, _) = d.add(U256(ED_P_LIMBS));
        ct_select_edfe(borrow, EdFe(r.0), EdFe(d.0))
    }

    pub fn neg(self) -> EdFe {
        let (r, _) = U256(ED_P_LIMBS).sub_ct(U256(self.0));
        ct_select_edfe(self.ct_is_zero(), EdFe::ZERO, EdFe(r.0))
    }

    pub fn mul(self, rhs: EdFe) -> EdFe {
        // 512-bit product, branchless reduction mod p = 2^255 - 19.
        let mut t = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            let ai = self.0[i] as u128;
            for j in 0..4 {
                let prod = ai * (rhs.0[j] as u128) + (t[i + j] as u128) + carry;
                t[i + j] = prod as u64;
                carry = prod >> 64;
            }
            t[i + 4] = carry as u64;
        }
        // Fold mod p using 2^256 === 38 (mod p): acc = lo + 38 * hi.
        let mut acc = [0u128; 5];
        for i in 0..4 {
            acc[i] += t[i] as u128;
            acc[i] += 38u128 * (t[i + 4] as u128);
        }
        let mut limbs = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..5 {
            let v = acc[i] + carry;
            limbs[i] = v as u64;
            carry = v >> 64;
        }
        debug_assert_eq!(carry, 0);
        // Second fold: limbs[4] (< 2^6) times 38 into limb 0.
        let mut out = [limbs[0], limbs[1], limbs[2], limbs[3]];
        let mut c = 38u128 * (limbs[4] as u128);
        for i in 0..4 {
            let v = (out[i] as u128) + c;
            out[i] = v as u64;
            c = v >> 64;
        }
        // Fold top bit 255 (value >= 2^255) using 2^255 === 19 (mod p), branchlessly.
        let top_bits = ((c as u64) << 1) | (out[3] >> 63);
        out[3] &= 0x7FFF_FFFF_FFFF_FFFF;
        let mut c2 = 19u128 * (top_bits as u128);
        for i in 0..4 {
            let v = (out[i] as u128) + c2;
            out[i] = v as u64;
            c2 = v >> 64;
        }
        // At most two branchless conditional subtractions of p suffice.
        let (r1, b1) = U256(out).sub_ct(U256(ED_P_LIMBS));
        let out = ct_select_u256(b1 ^ 1, r1, U256(out));
        let (r2, b2) = out.sub_ct(U256(ED_P_LIMBS));
        let out = ct_select_u256(b2 ^ 1, r2, out);
        EdFe(out.0)
    }

    pub fn sq(self) -> EdFe {
        self.mul(self)
    }

    pub fn pow(self, exp: &[u64; 4]) -> EdFe {
        let mut res = EdFe::ONE;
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

    pub fn inv(self) -> EdFe {
        // p - 2
        let exp = [
            0xFFFFFFFFFFFFFFEB,
            0xFFFFFFFFFFFFFFFF,
            0xFFFFFFFFFFFFFFFF,
            0x7FFFFFFFFFFFFFFF,
        ];
        self.pow(&exp)
    }
}

fn ct_select_edfe(choice: u64, a: EdFe, b: EdFe) -> EdFe {
    EdFe([
        ct_select_u64(choice, a.0[0], b.0[0]),
        ct_select_u64(choice, a.0[1], b.0[1]),
        ct_select_u64(choice, a.0[2], b.0[2]),
        ct_select_u64(choice, a.0[3], b.0[3]),
    ])
}

// ---------------------------------------------------------------------------
// Ed25519 points in extended projective coordinates (X, Y, Z, T),
// x = X/Z, y = Y/Z, x*y = T/Z. Mirrors the Python tuple representation.
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdPoint {
    pub x: EdFe,
    pub y: EdFe,
    pub z: EdFe,
    pub t: EdFe,
}

impl EdPoint {
    pub const IDENTITY: EdPoint = EdPoint {
        x: EdFe::ZERO,
        y: EdFe::ONE,
        z: EdFe::ONE,
        t: EdFe::ZERO,
    };
}

/// x-recovery from y and a sign bit, byte-for-byte the Python algorithm.
fn ed_recover_x(y: EdFe, sign: u64) -> Option<EdFe> {
    let y2 = y.sq();
    let u = y2.sub(EdFe::ONE);
    let v = EdFe::D.mul(y2).add(EdFe::ONE);
    let x2 = u.mul(v.inv());
    if x2.is_zero() {
        return if sign == 0 { Some(EdFe::ZERO) } else { None };
    }
    // (p + 3) / 8
    let exp = [
        0xFFFFFFFFFFFFFFFE,
        0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF,
        0x0FFFFFFFFFFFFFFF,
    ];
    let mut x = x2.pow(&exp);
    if x.sq() != x2 {
        x = x.mul(EdFe::I);
    }
    if x.sq() != x2 {
        return None;
    }
    if (x.is_odd() as u64) != sign {
        x = x.neg();
    }
    Some(x)
}

fn make_ed_basepoint() -> EdPoint {
    let y = EdFe::from_u64(4).mul(EdFe::from_u64(5).inv());
    let x = ed_recover_x(y, 0).expect("basepoint x recovery");
    EdPoint {
        x,
        y,
        z: EdFe::ONE,
        t: x.mul(y),
    }
}

pub fn ed_basepoint() -> EdPoint {
    static G: OnceLock<EdPoint> = OnceLock::new();
    *G.get_or_init(make_ed_basepoint)
}

/// Unified extended twisted-Edwards addition (Hisil et al. add-2008-hwcd),
/// operation-for-operation the Python `ed_add`.
pub fn ed_add(p: EdPoint, q: EdPoint) -> EdPoint {
    let a = p.y.sub(p.x).mul(q.y.sub(q.x));
    let b = p.y.add(p.x).mul(q.y.add(q.x));
    let two_d = EdFe::D.add(EdFe::D);
    let c = two_d.mul(p.t).mul(q.t);
    let two = EdFe::ONE.add(EdFe::ONE);
    let dd = two.mul(p.z).mul(q.z);
    let e = b.sub(a);
    let f = dd.sub(c);
    let g = dd.add(c);
    let h = b.add(a);
    EdPoint {
        x: e.mul(f),
        y: g.mul(h),
        z: f.mul(g),
        t: e.mul(h),
    }
}

pub fn ed_double(p: EdPoint) -> EdPoint {
    ed_add(p, p)
}

fn ed_point_to_affine_xy(p: EdPoint) -> (EdFe, EdFe) {
    let z_inv = p.z.inv();
    (p.x.mul(z_inv), p.y.mul(z_inv))
}

/// RFC 8032 compressed encoding (32 bytes), identical to Python.
pub fn ed_point_to_bytes(p: EdPoint) -> [u8; 32] {
    let (ax, ay) = ed_point_to_affine_xy(p);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&ay.0[i].to_le_bytes());
    }
    if ax.is_odd() {
        out[31] |= 0x80;
    }
    out
}

/// Decode a compressed Ed25519 point; mirrors Python `ed_bytes_to_point`
/// (including rejection of `y >= p` and of y with no square root for x).
/// M8 audit F3: small-order points (order 1, 2, 4, 8 — exactly those
/// with [8]P == identity) are rejected, identically in both
/// implementations.
pub fn ed_bytes_to_point(b: &[u8]) -> Result<EdPoint, &'static str> {
    if b.len() != 32 {
        return Err("Ed25519 point must be 32 bytes");
    }
    let sign = (b[31] >> 7) as u64;
    let mut y_limbs = [0u64; 4];
    for i in 0..4 {
        y_limbs[i] = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    }
    y_limbs[3] &= 0x7FFFFFFFFFFFFFFF;
    if EdFe::cmp_p(&y_limbs) != std::cmp::Ordering::Less {
        return Err("Invalid Ed25519 point encoding");
    }
    let y = EdFe(y_limbs);
    let x = ed_recover_x(y, sign).ok_or("Invalid Ed25519 point encoding")?;
    let pt = EdPoint {
        x,
        y,
        z: EdFe::ONE,
        t: x.mul(y),
    };
    if ed_equal(pt, EdPoint::IDENTITY)
        || !ed_equal(ed_scalar_mul_unreduced(ED_L, pt), EdPoint::IDENTITY)
    {
        return Err("Ed25519 point not in prime-order subgroup (rejected)");
    }
    Ok(pt)
}

/// Encoding equality, exactly like Python `ed_equal`.
pub fn ed_equal(p: EdPoint, q: EdPoint) -> bool {
    ed_point_to_bytes(p) == ed_point_to_bytes(q)
}

fn ct_select_edpoint(choice: u64, a: EdPoint, b: EdPoint) -> EdPoint {
    EdPoint {
        x: ct_select_edfe(choice, a.x, b.x),
        y: ct_select_edfe(choice, a.y, b.y),
        z: ct_select_edfe(choice, a.z, b.z),
        t: ct_select_edfe(choice, a.t, b.t),
    }
}

const fn u256_shl(v: [u64; 4], s: u32) -> U256 {
    if s == 0 {
        return U256(v);
    }
    let inv = 64 - s;
    U256([
        v[0] << s,
        (v[1] << s) | (v[0] >> inv),
        (v[2] << s) | (v[1] >> inv),
        (v[3] << s) | (v[2] >> inv),
    ])
}

/// Branchless constant-time reduction of any 256-bit scalar mod L.
/// Since 8*L < 2^256 < 16*L, 4 conditional subtractions of 8L, 4L, 2L, L are exact.
fn ed_reduce_mod_l(k: U256) -> U256 {
    const ED_L_8: U256 = u256_shl(ED_L.0, 3);
    const ED_L_4: U256 = u256_shl(ED_L.0, 2);
    const ED_L_2: U256 = u256_shl(ED_L.0, 1);
    let mut v = k;
    for mult in [ED_L_8, ED_L_4, ED_L_2, ED_L] {
        let (r, borrow) = v.sub_ct(mult);
        v = ct_select_u256(borrow ^ 1, r, v);
    }
    v
}

/// Unreduced variable-base scalar multiplication (used for prime-order subgroup check [L]P == O).
fn ed_scalar_mul_unreduced(mut k: U256, p: EdPoint) -> EdPoint {
    let mut res = EdPoint::IDENTITY;
    let mut cur = p;
    while !k.is_zero() {
        if k.bit(0) == 1 {
            res = ed_add(res, cur);
        }
        cur = ed_double(cur);
        let mut limbs = k.0;
        for i in 0..3 {
            limbs[i] = (limbs[i] >> 1) | (limbs[i + 1] << 63);
        }
        limbs[3] >>= 1;
        k = U256(limbs);
    }
    res
}

fn ed_g_pow2_table() -> &'static [EdPoint; 253] {
    static TBL: OnceLock<[EdPoint; 253]> = OnceLock::new();
    TBL.get_or_init(|| {
        let mut arr = [EdPoint::IDENTITY; 253];
        let mut cur = ed_basepoint();
        for slot in arr.iter_mut() {
            *slot = cur;
            cur = ed_double(cur);
        }
        arr
    })
}

/// Basepoint multiplication, variable-time (public data only: DLEQ
/// verification, encodings). Mirrors Python `ed_mul_g` on every input
/// where Python returns; see PARITY NOTES item 5 for the [2^252, L)
/// interval where Python crashes and this implementation is correct.
pub fn ed_mul_g(k: U256) -> EdPoint {
    let k = ed_reduce_mod_l(k);
    let tbl = ed_g_pow2_table();
    let mut res = EdPoint::IDENTITY;
    for i in 0..253 {
        if k.bit(i) == 1 {
            res = ed_add(res, tbl[i]);
        }
    }
    res
}

/// Constant-time basepoint multiplication for secret scalars: fixed
/// 253-bit ladder, branchless conditional accumulation. Output identical
/// to `ed_mul_g`.
pub fn ed_mul_g_ct(k: U256) -> EdPoint {
    let k = ed_reduce_mod_l(k);
    let tbl = ed_g_pow2_table();
    let mut res = EdPoint::IDENTITY;
    for i in 0..253 {
        let added = ed_add(res, tbl[i]);
        res = ct_select_edpoint(k.bit(i), added, res);
    }
    res
}

/// Variable-base scalar multiplication, variable-time (public data).
/// Mirrors Python `ed_scalar_mul` (which reduces k mod L first).
pub fn ed_scalar_mul(k: U256, p: EdPoint) -> EdPoint {
    let mut k = ed_reduce_mod_l(k);
    let mut res = EdPoint::IDENTITY;
    let mut cur = p;
    while !k.is_zero() {
        if k.bit(0) == 1 {
            res = ed_add(res, cur);
        }
        cur = ed_double(cur);
        // logical shift right by 1
        let mut limbs = k.0;
        for i in 0..3 {
            limbs[i] = (limbs[i] >> 1) | (limbs[i + 1] << 63);
        }
        limbs[3] >>= 1;
        k = U256(limbs);
    }
    res
}

/// Constant-time variable-base scalar multiplication for secret scalars:
/// fixed 253-bit ladder with branchless conditional accumulation.
pub fn ed_scalar_mul_ct(k: U256, p: EdPoint) -> EdPoint {
    let k = ed_reduce_mod_l(k);
    let mut acc = EdPoint::IDENTITY;
    let mut cur = p;
    for i in 0..253 {
        let added = ed_add(acc, cur);
        acc = ct_select_edpoint(k.bit(i), added, acc);
        cur = ed_double(cur);
    }
    acc
}

// ---------------------------------------------------------------------------
// Adaptor secret t in [1, 2^192): the cross-curve secret shared by
// T_secp = t * G_secp and T_ed = t * G_ed. Secret-bearing: Debug is
// redacted and there is deliberately no serialization.
// ---------------------------------------------------------------------------
#[allow(dead_code)]
pub const ADAPTOR_SECRET_BITS: u32 = 192;
/// DLEQ nonces live in [0, 2^250).
pub const DLEQ_NONCE_LIMIT: U256 = U256([0, 0, 0, 1 << 58]);
/// Fixed 128-bit non-interactive DLEQ soundness (prover-chosen rounds rejected).
pub const REQUIRED_DLEQ_ROUNDS: u32 = 128;
pub const DEFAULT_DLEQ_ROUNDS: u32 = REQUIRED_DLEQ_ROUNDS;

fn adaptor_secret_limit() -> U256 {
    // 2^192
    U256([0, 0, 0, 1])
}

fn dleq_max_response() -> U256 {
    // 2^250 + 2^192 (exclusive bound)
    DLEQ_NONCE_LIMIT.add(adaptor_secret_limit()).0
}

#[derive(Clone, PartialEq, Eq)]
pub struct AdaptorSecret(U256);

impl Drop for AdaptorSecret {
    fn drop(&mut self) {
        zeroize_u64s(&mut self.0 .0);
    }
}

impl AdaptorSecret {
    /// Checked construction: only `1 <= t < 2^192` is a valid adaptor secret.
    pub fn from_u256(v: U256) -> Option<Self> {
        if v.is_zero() || v >= adaptor_secret_limit() {
            return None;
        }
        Some(AdaptorSecret(v))
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Option<Self> {
        Self::from_u256(U256::from_be_bytes(bytes))
    }

    pub fn to_u256(&self) -> U256 {
        self.0
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        self.0.to_be_bytes()
    }

    /// The same secret as a secp256k1 scalar (exact; t < 2^192 < N).
    pub fn to_secp_scalar(&self) -> Scalar {
        self.0.to_secp_scalar().expect("adaptor secret < N")
    }
}

impl fmt::Debug for AdaptorSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AdaptorSecret([redacted])")
    }
}

/// Extracted cross-curve adaptor scalar supporting BOTH positive Delta in [1, 2^250 + 2^192)
/// and negative Delta = -u (with u = N_secp - t_secp in [1, 2^250 + 2^192)) mapped to
/// Ed25519 scalar L_ed - u (Issue #96 Finding 1).
#[derive(Clone, PartialEq, Eq)]
pub struct ExtractedAdaptorScalar {
    pub secp: Scalar,
    pub ed: U256,
    pub negative: bool,
}

impl Drop for ExtractedAdaptorScalar {
    fn drop(&mut self) {
        zeroize_u64s(&mut self.secp.0);
        zeroize_u64s(&mut self.ed.0);
    }
}

impl fmt::Debug for ExtractedAdaptorScalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractedAdaptorScalar")
            .field("secp", &"[redacted]")
            .field("ed", &"[redacted]")
            .field("negative", &self.negative)
            .finish()
    }
}

impl ExtractedAdaptorScalar {
    pub fn as_adaptor_secret(&self) -> Option<AdaptorSecret> {
        if self.negative {
            return None;
        }
        AdaptorSecret::from_u256(self.ed)
    }
}

fn read_os_random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    fill_os_random(&mut buf);
    buf
}

fn random_nonce_250() -> U256 {
    let mut b = [0u8; 32];
    fill_os_random(&mut b);
    b[0] &= 0x03; // mask to 250 bits: uniform on [0, 2^250)
    let out = U256::from_be_bytes(&b);
    zeroize_bytes(&mut b);
    out
}

/// Generate a cross-curve adaptor secret t in [1, 2^192) and its
/// (T_secp, T_ed) pair, using constant-time scalar multiplication on
/// both curves. Mirrors Python `generate_adaptor_secret`.
pub fn generate_adaptor_secret() -> (AdaptorSecret, [u8; 33], [u8; 32]) {
    let mut raw = [0u8; 24];
    let mut b = [0u8; 32];
    loop {
        fill_os_random(&mut raw);
        b[0..8].fill(0);
        b[8..32].copy_from_slice(&raw);
        if let Some(t) = AdaptorSecret::from_be_bytes(&b) {
            zeroize_bytes(&mut raw);
            zeroize_bytes(&mut b);
            let t_secp = mul_g_ct(t.to_secp_scalar()).to_bytes();
            let t_ed = ed_point_to_bytes(ed_mul_g_ct(t.to_u256()));
            return (t, t_secp, t_ed);
        }
    }
}

// ---------------------------------------------------------------------------
// Cross-Curve DLEQ Proof (secp256k1 <-> Ed25519, zero modular-wrap)
// ---------------------------------------------------------------------------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossCurveDLEQProof {
    pub rounds: u32,
    pub r_secp: Vec<[u8; 33]>, // rounds x 33 bytes
    pub r_ed: Vec<[u8; 32]>,   // rounds x 32 bytes
    pub responses: Vec<U256>,  // rounds x s_j in [0, 2^251)
}

impl CrossCurveDLEQProof {
    /// Fiat-Shamir challenge bits, byte-for-byte the Python derivation:
    /// SHA-256 over the v2 domain and every field, each length-prefixed
    /// with an 8-byte big-endian length (M8 audit F4), expanded via
    /// SHAKE-256, LSB-first.
    pub fn challenge_bits(&self, t_secp_bytes: &[u8], t_ed_bytes: &[u8], context: &[u8]) -> Vec<u8> {
        let mut h = Sha256::new();
        fn upd(h: &mut Sha256, field: &[u8]) {
            h.update(&(field.len() as u64).to_be_bytes());
            h.update(field);
        }
        upd(&mut h, b"Mastercoin:CrossCurveDLEQ:v2");
        upd(&mut h, context);
        upd(&mut h, t_secp_bytes);
        upd(&mut h, t_ed_bytes);
        for (rs, re) in self.r_secp.iter().zip(self.r_ed.iter()) {
            upd(&mut h, rs);
            upd(&mut h, re);
        }
        let digest = h.finalize();
        let nbytes = ((self.rounds as usize) + 7) / 8;
        let stream = shake256(&digest, nbytes);
        (0..self.rounds as usize)
            .map(|i| (stream[i >> 3] >> (i & 7)) & 1)
            .collect()
    }
}

/// Deterministic DLEQ prover with caller-supplied nonces (each in
/// [0, 2^250)); the production entry point is `prove_cross_curve_dleq`.
/// All secret-scalar multiplications (t and the nonces, both curves) are
/// constant-time.
pub fn prove_cross_curve_dleq_with_nonces(
    t: &AdaptorSecret,
    context: &[u8],
    rounds: u32,
    nonces: &[U256],
) -> Result<([u8; 33], [u8; 32], CrossCurveDLEQProof), &'static str> {
    // M8 audit F5: context binding is mandatory — no empty context.
    if context.is_empty() {
        return Err("DLEQ context is mandatory and must be non-empty (M8 audit F5)");
    }
    if rounds != REQUIRED_DLEQ_ROUNDS {
        return Err("DLEQ rounds is fixed at 128 (prover-chosen rounds rejected)");
    }
    if nonces.len() != rounds as usize {
        return Err("nonce count must equal rounds");
    }
    for n in nonces {
        if *n >= DLEQ_NONCE_LIMIT {
            return Err("DLEQ nonce out of range [0, 2^250)");
        }
    }
    let t_u = t.to_u256();
    let t_secp_bytes = mul_g_ct(t.to_secp_scalar()).to_bytes();
    let t_ed_bytes = ed_point_to_bytes(ed_mul_g_ct(t_u));

    let mut r_secp = Vec::with_capacity(rounds as usize);
    let mut r_ed = Vec::with_capacity(rounds as usize);
    for k in nonces {
        r_secp.push(mul_g_ct(k.to_secp_scalar().expect("nonce < N")).to_bytes());
        r_ed.push(ed_point_to_bytes(ed_mul_g_ct(*k)));
    }

    let shell = CrossCurveDLEQProof {
        rounds,
        r_secp: r_secp.clone(),
        r_ed: r_ed.clone(),
        responses: Vec::new(),
    };
    let bits = shell.challenge_bits(&t_secp_bytes, &t_ed_bytes, context);
    let mut responses = Vec::with_capacity(rounds as usize);
    for (i, k) in nonces.iter().enumerate() {
        let (sum, carry) = k.add(t_u);
        debug_assert!(!carry);
        // Branchless: response is k when bit == 0, k + t when bit == 1.
        responses.push(ct_select_u256(bits[i] as u64, sum, *k));
    }
    Ok((
        t_secp_bytes,
        t_ed_bytes,
        CrossCurveDLEQProof {
            rounds,
            r_secp,
            r_ed,
            responses,
        },
    ))
}

/// Prove that T_secp = t*G_secp and T_ed = t*G_ed share the exact same
/// secret scalar t. Mirrors Python `prove_cross_curve_dleq`.
pub fn prove_cross_curve_dleq(
    t: &AdaptorSecret,
    context: &[u8],
    rounds: u32,
) -> Result<([u8; 33], [u8; 32], CrossCurveDLEQProof), &'static str> {
    if rounds != REQUIRED_DLEQ_ROUNDS {
        return Err("DLEQ rounds is fixed at 128 (prover-chosen rounds rejected)");
    }
    let mut nonces: Vec<U256> = (0..rounds).map(|_| random_nonce_250()).collect();
    let res = prove_cross_curve_dleq_with_nonces(t, context, rounds, &nonces);
    for n in nonces.iter_mut() {
        zeroize_u64s(&mut n.0);
    }
    res
}

/// Verify a secp256k1 <-> Ed25519 Cross-Curve DLEQ proof. Mirrors Python
/// `verify_cross_curve_dleq` check-for-check. Public data only:
/// variable-time fast paths are used deliberately.
pub fn verify_cross_curve_dleq(
    t_secp_bytes: &[u8],
    t_ed_bytes: &[u8],
    proof: &CrossCurveDLEQProof,
    context: &[u8],
) -> bool {
    // M8 audit F5: an empty context never verifies.
    if context.is_empty() {
        return false;
    }
    // Issue #96: enforce exact fixed 128 rounds (reject prover-chosen rounds / DoS).
    if proof.rounds != REQUIRED_DLEQ_ROUNDS
        || proof.r_secp.len() != REQUIRED_DLEQ_ROUNDS as usize
        || proof.r_ed.len() != REQUIRED_DLEQ_ROUNDS as usize
        || proof.responses.len() != REQUIRED_DLEQ_ROUNDS as usize
    {
        return false;
    }
    let t_secp = match AffinePoint::from_bytes(t_secp_bytes) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let t_ed = match ed_bytes_to_point(t_ed_bytes) {
        Ok(p) => p,
        Err(_) => return false,
    };
    if !t_secp.is_on_curve() {
        return false;
    }

    let bits = proof.challenge_bits(t_secp_bytes, t_ed_bytes, context);
    // max_s = 2^250 + 2^192 (exclusive bound, as in Python)
    let max_s = dleq_max_response();
    for i in 0..REQUIRED_DLEQ_ROUNDS as usize {
        let s_i = proof.responses[i];
        if s_i >= max_s {
            return false;
        }
        let rs = match AffinePoint::from_bytes(&proof.r_secp[i]) {
            Ok(p) if p.is_on_curve() => p,
            _ => return false,
        };
        let re = match ed_bytes_to_point(&proof.r_ed[i]) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let s_scalar = match s_i.to_secp_scalar() {
            Some(s) => s,
            None => return false,
        };
        let lhs_secp = mul_g(s_scalar);
        let lhs_ed = ed_mul_g(s_i);
        if bits[i] == 0 {
            if lhs_secp != rs || !ed_equal(lhs_ed, re) {
                return false;
            }
        } else {
            if lhs_secp != point_add(rs, t_secp) {
                return false;
            }
            if !ed_equal(lhs_ed, ed_add(re, t_ed)) {
                return false;
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// secp256k1 Schnorr Adaptor Signatures
// ---------------------------------------------------------------------------
#[derive(Clone, PartialEq, Eq)]
pub struct AdaptorPreSignature {
    pub r_point: [u8; 33], // nonce commitment R = k*G (public)
    pub s_hat: Scalar,      // pre-signature scalar k - e*sk (SECRET-bearing)
}

impl Drop for AdaptorPreSignature {
    fn drop(&mut self) {
        zeroize_u64s(&mut self.s_hat.0);
    }
}

impl fmt::Debug for AdaptorPreSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdaptorPreSignature")
            .field("r_point", &self.r_point)
            .field("s_hat", &"[redacted]")
            .finish()
    }
}

fn adaptor_challenge(r_plus_t_bytes: &[u8], pub_bytes: &[u8], msg: &[u8]) -> Scalar {
    hash_scalar(b"Mastercoin:AdaptorSig:v1", &[msg, pub_bytes, r_plus_t_bytes])
}

/// Deterministic adaptor pre-sign with a caller-supplied nonce (parity
/// vectors / tests); production code uses `adaptor_pre_sign`. Returns
/// None when `sk == 0`, `k == 0`, `t_secp_bytes` is not on curve (or is
/// point at infinity), or `R + T` is infinity.
pub fn adaptor_pre_sign_with_nonce(
    sk: Scalar,
    t_secp_bytes: &[u8],
    msg: &[u8],
    k: Scalar,
) -> Option<AdaptorPreSignature> {
    if sk.is_zero() || k.is_zero() {
        return None;
    }
    let t_pt = AffinePoint::from_bytes(t_secp_bytes).ok()?;
    if !t_pt.is_on_curve() {
        return None;
    }
    let pub_pt = mul_g_ct(sk);
    if !pub_pt.is_on_curve() {
        return None;
    }
    let pub_bytes = pub_pt.to_bytes();
    let r_pt = mul_g_ct(k);
    if !r_pt.is_on_curve() {
        return None;
    }
    let r_plus_t = point_add(r_pt, t_pt);
    if !r_plus_t.is_on_curve() {
        return None;
    }
    let e = adaptor_challenge(&r_plus_t.to_bytes(), &pub_bytes, msg);
    let s_hat = k.sub(e.mul(sk));
    Some(AdaptorPreSignature {
        r_point: r_pt.to_bytes(),
        s_hat,
    })
}

/// Hedged adaptor nonce derivation (M8 audit F7), byte-for-byte the
/// Python `_adaptor_hedged_nonce`.
fn hedged_adaptor_nonce(sk: Scalar, t_secp_bytes: &[u8], msg: &[u8]) -> Scalar {
    let mut rand = read_os_random_bytes(32);
    let mut sk_bytes = sk.to_be_bytes();
    let k = hash_scalar(
        b"Mastercoin:AdaptorNonce:v1",
        &[&sk_bytes, msg, t_secp_bytes, &rand],
    );
    zeroize_bytes(&mut rand);
    zeroize_bytes(&mut sk_bytes);
    k
}

/// Create a Schnorr adaptor pre-signature locked to T_secp = t*G.
/// Mirrors Python `adaptor_pre_sign`; the signing nonce and the secret
/// key only ever flow through constant-time scalar multiplication.
pub fn adaptor_pre_sign(sk: Scalar, t_secp_bytes: &[u8], msg: &[u8]) -> Option<AdaptorPreSignature> {
    if sk.is_zero() {
        return None;
    }
    let k = hedged_adaptor_nonce(sk, t_secp_bytes, msg);
    adaptor_pre_sign_with_nonce(sk, t_secp_bytes, msg, k)
}

/// Verify that `pre_sig` becomes a valid Schnorr signature once shifted
/// by the secret t. Mirrors Python `adaptor_pre_verify`.
pub fn adaptor_pre_verify(
    pk_bytes: &[u8],
    t_secp_bytes: &[u8],
    msg: &[u8],
    pre_sig: &AdaptorPreSignature,
) -> bool {
    let pub_pt = match AffinePoint::from_bytes(pk_bytes) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let t_pt = match AffinePoint::from_bytes(t_secp_bytes) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let r_pt = match AffinePoint::from_bytes(&pre_sig.r_point) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let r_plus_t = point_add(r_pt, t_pt);
    if !r_plus_t.is_on_curve() {
        return false;
    }
    let e = adaptor_challenge(&r_plus_t.to_bytes(), pk_bytes, msg);
    let lhs = point_add(mul_g(pre_sig.s_hat), scalar_mul(e, pub_pt));
    lhs == r_pt
}

/// Complete an adaptor pre-signature using secret t, yielding a valid
/// Schnorr signature. Rejects infinity / off-curve points and mismatched t.
pub fn adaptor_complete(
    pre_sig: &AdaptorPreSignature,
    t: &AdaptorSecret,
    t_secp_bytes: &[u8],
) -> Option<SchnorrProof> {
    let r_pt = AffinePoint::from_bytes(&pre_sig.r_point).ok()?;
    let t_pt = AffinePoint::from_bytes(t_secp_bytes).ok()?;
    if !r_pt.is_on_curve() || !t_pt.is_on_curve() {
        return None;
    }
    if mul_g_ct(t.to_secp_scalar()).to_bytes() != t_secp_bytes {
        return None;
    }
    let r_final = point_add(r_pt, t_pt);
    if !r_final.is_on_curve() {
        return None;
    }
    let s_final = pre_sig.s_hat.add(t.to_secp_scalar());
    Some(SchnorrProof {
        r_point: r_final.to_bytes(),
        s: s_final,
    })
}

/// Verify a completed adaptor Schnorr signature. Rejects point at infinity.
pub fn verify_completed_adaptor_sig(pk_bytes: &[u8], msg: &[u8], sig: &SchnorrProof) -> bool {
    let pub_pt = match AffinePoint::from_bytes(pk_bytes) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let r_pt = match AffinePoint::from_bytes(&sig.r_point) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let e = adaptor_challenge(&sig.r_point, pk_bytes, msg);
    let lhs = point_add(mul_g(sig.s), scalar_mul(e, pub_pt));
    lhs == r_pt
}

/// Map a secp256k1 adaptor scalar `t_secp` to the corresponding Ed25519 scalar, handling
/// BOTH positive Delta in [1, 2^250 + 2^192) and negative Delta = -u (with u = N_secp - t_secp
/// in [1, 2^250 + 2^192)) mapped to L_ed - u, and verifying BOTH T_secp and T_ed.
pub fn extract_cross_curve_scalar(
    t_secp: Scalar,
    t_secp_bytes: &[u8],
    t_ed_bytes: &[u8],
) -> Option<ExtractedAdaptorScalar> {
    if t_secp.is_zero() {
        return None;
    }
    // Validate both curve points upfront (on-curve non-infinity & prime-order subgroup).
    let t_secp_pt = AffinePoint::from_bytes(t_secp_bytes).ok()?;
    if !t_secp_pt.is_on_curve() {
        return None;
    }
    let _ = ed_bytes_to_point(t_ed_bytes).ok()?;

    let max_s = dleq_max_response();
    let t_u256 = U256::from_be_bytes(&t_secp.to_be_bytes());
    let (ed_scalar, negative) = if t_u256 < max_s {
        (t_u256, false)
    } else {
        let (u, borrow) = U256(SECP_N).sub(t_u256);
        if borrow || u.is_zero() || u >= max_s {
            return None;
        }
        // Since u < 2^250 + 2^192 < ED_L, ED_L - u is exact in [1, ED_L).
        let (ed_neg, ed_borrow) = ED_L.sub(u);
        if ed_borrow {
            return None;
        }
        (ed_neg, true)
    };

    if mul_g_ct(t_secp).to_bytes() != t_secp_bytes {
        return None;
    }
    if ed_point_to_bytes(ed_mul_g_ct(ed_scalar)) != t_ed_bytes {
        return None;
    }
    Some(ExtractedAdaptorScalar {
        secp: t_secp,
        ed: ed_scalar,
        negative,
    })
}

/// Extract the signed cross-curve adaptor scalar from `(pre_sig, completed_sig)` after
/// verifying `completed_sig`, `pre_sig`, `completed_sig.r_point == R + T_secp`, and both
/// curve commitments `T_secp` / `T_ed` (handles negative Delta, Issue #96 Findings 1 & 7).
pub fn adaptor_extract_signed(
    pre_sig: &AdaptorPreSignature,
    completed_sig: &SchnorrProof,
    pk_bytes: &[u8],
    msg: &[u8],
    t_secp_bytes: &[u8],
    t_ed_bytes: &[u8],
) -> Option<ExtractedAdaptorScalar> {
    if !verify_completed_adaptor_sig(pk_bytes, msg, completed_sig) {
        return None;
    }
    if !adaptor_pre_verify(pk_bytes, t_secp_bytes, msg, pre_sig) {
        return None;
    }
    let r_pt = AffinePoint::from_bytes(&pre_sig.r_point).ok()?;
    let t_pt = AffinePoint::from_bytes(t_secp_bytes).ok()?;
    if !r_pt.is_on_curve() || !t_pt.is_on_curve() {
        return None;
    }
    if point_add(r_pt, t_pt).to_bytes() != completed_sig.r_point {
        return None;
    }
    let t_scalar = completed_sig.s.sub(pre_sig.s_hat);
    extract_cross_curve_scalar(t_scalar, t_secp_bytes, t_ed_bytes)
}

/// Extract an honest positive 192-bit `AdaptorSecret` from `(pre_sig, completed_sig)`
/// with full signature, pre-signature, r_point, and dual-curve verification.
pub fn adaptor_extract(
    pre_sig: &AdaptorPreSignature,
    completed_sig: &SchnorrProof,
    pk_bytes: &[u8],
    msg: &[u8],
    t_secp_bytes: &[u8],
    t_ed_bytes: &[u8],
) -> Option<AdaptorSecret> {
    let extracted = adaptor_extract_signed(
        pre_sig,
        completed_sig,
        pk_bytes,
        msg,
        t_secp_bytes,
        t_ed_bytes,
    )?;
    extracted.as_adaptor_secret()
}

// ---------------------------------------------------------------------------
// Swap state / spec types (crypto layer only - no engine, no networking)
// ---------------------------------------------------------------------------

/// The parts of the Python `HybridShieldedAddress` relevant at the
/// crypto layer: classical spend key plus Hybrid PQ view key components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapShieldedAddress {
    pub spend_pk: [u8; 33],
    pub pq_view_x25519_pk: [u8; 32],
    pub pq_view_mlkem768_ek: Vec<u8>,
}

/// Mirror of the Python `XMRSwapSpec` dataclass, field for field.
/// Constructed by the swap engine in a later stage (and by tests here).
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XMRSwapSpec {
    pub swap_id: [u8; 32],
    pub l2_asset_id: u32,
    pub l2_amount: u64,
    pub xmr_piconeros: u64,
    pub t_secp_bytes: [u8; 33],
    pub t_ed_bytes: [u8; 32],
    pub maker_pk: [u8; 33],
    pub taker_address: SwapShieldedAddress,
    pub maker_refund_address: SwapShieldedAddress,
    pub refund_epoch: u64,
}

fn push_lp_bytes(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u64).to_be_bytes());
    out.extend_from_slice(field);
}

fn push_hybrid_address(out: &mut Vec<u8>, addr: &SwapShieldedAddress) {
    push_lp_bytes(out, &addr.spend_pk);
    push_lp_bytes(out, &addr.pq_view_x25519_pk);
    push_lp_bytes(out, &addr.pq_view_mlkem768_ek);
}

impl XMRSwapSpec {
    /// Authenticated claim message (v2, length-prefixed), byte-for-byte the Python
    /// construction: binds full taker_address (spend_pk + PQ view keys) and
    /// maker_refund_address (spend_pk + PQ view keys).
    pub fn claim_message(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_lp_bytes(&mut out, b"Mastercoin:XMRSwapClaim:v2");
        push_lp_bytes(&mut out, &self.swap_id);
        let mut nums = [0u8; 28];
        nums[0..4].copy_from_slice(&self.l2_asset_id.to_be_bytes());
        nums[4..12].copy_from_slice(&self.l2_amount.to_be_bytes());
        nums[12..20].copy_from_slice(&self.xmr_piconeros.to_be_bytes());
        nums[20..28].copy_from_slice(&self.refund_epoch.to_be_bytes());
        push_lp_bytes(&mut out, &nums);
        push_lp_bytes(&mut out, &self.t_secp_bytes);
        push_lp_bytes(&mut out, &self.t_ed_bytes);
        push_lp_bytes(&mut out, &self.maker_pk);
        push_hybrid_address(&mut out, &self.taker_address);
        push_hybrid_address(&mut out, &self.maker_refund_address);
        out
    }

    /// Authenticated refund message (v2, length-prefixed), byte-for-byte the Python
    /// construction: binds swap_id, amounts, refund_epoch, maker_pk,
    /// maker_refund_address, and taker_address.
    #[allow(dead_code)]
    pub fn refund_message(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_lp_bytes(&mut out, b"Mastercoin:XMRSwapRefund:v2");
        push_lp_bytes(&mut out, &self.swap_id);
        let mut nums = [0u8; 28];
        nums[0..4].copy_from_slice(&self.l2_asset_id.to_be_bytes());
        nums[4..12].copy_from_slice(&self.l2_amount.to_be_bytes());
        nums[12..20].copy_from_slice(&self.xmr_piconeros.to_be_bytes());
        nums[20..28].copy_from_slice(&self.refund_epoch.to_be_bytes());
        push_lp_bytes(&mut out, &nums);
        push_lp_bytes(&mut out, &self.maker_pk);
        push_hybrid_address(&mut out, &self.maker_refund_address);
        push_hybrid_address(&mut out, &self.taker_address);
        out
    }
}

/// Mirror of the Python `XMRSwapEscrow` dataclass (state container only;
/// the engine that transitions it is a later stage).
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct XMRSwapEscrow {
    pub spec: XMRSwapSpec,
    pub dleq_proof: CrossCurveDLEQProof,
    pub pre_sig: AdaptorPreSignature,
    pub escrow_commitment: [u8; 33],
    pub claimed: bool,
    pub refunded: bool,
}

// ---------------------------------------------------------------------------
// Tests: parity vectors generated from the Python reference (see
// gen_m8_vectors.py), the ported Python test assertions, and the
// adversarial suite required by Antony's 2026-12-11 addendum.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use crate::xmr_swap_vectors as v;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0);
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn unhex32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    fn unhex33(s: &str) -> [u8; 33] {
        unhex(s).try_into().unwrap()
    }

    fn u256_hex(s: &str) -> U256 {
        U256::from_be_bytes(&unhex32(s))
    }

    fn scalar_hex(s: &str) -> Scalar {
        Scalar::from_be_bytes_exact(&unhex32(s)).unwrap()
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn chunks_u256(s: &str) -> Vec<U256> {
        s.as_bytes()
            .chunks(64)
            .map(|c| u256_hex(std::str::from_utf8(c).unwrap()))
            .collect()
    }

    fn chunks_33(s: &str) -> Vec<[u8; 33]> {
        s.as_bytes()
            .chunks(66)
            .map(|c| unhex33(std::str::from_utf8(c).unwrap()))
            .collect()
    }

    fn chunks_32(s: &str) -> Vec<[u8; 32]> {
        s.as_bytes()
            .chunks(64)
            .map(|c| unhex32(std::str::from_utf8(c).unwrap()))
            .collect()
    }

    #[test]
    fn test_m8_ed25519_constants_and_group_laws() {
        // The hardcoded d constant really is -121665/121666 mod p, and I
        // really is sqrt(-1): guards against limb transcription errors.
        let d_check = EdFe::from_u64(121665).neg().mul(EdFe::from_u64(121666).inv());
        assert_eq!(d_check, EdFe::D);
        assert_eq!(EdFe::I.sq(), EdFe::from_u64(1).neg());

        // Basepoint lies on -x^2 + y^2 = 1 + d x^2 y^2 and encodes to the
        // canonical RFC 8032 basepoint encoding (vector-checked below).
        let g = ed_basepoint();
        let lhs = g.y.sq().sub(g.x.sq());
        let rhs = EdFe::ONE.add(EdFe::D.mul(g.x.sq()).mul(g.y.sq()));
        assert_eq!(lhs, rhs);
        assert!(ed_equal(ed_add(g, EdPoint::IDENTITY), g));
        assert!(ed_equal(ed_double(g), ed_add(g, g)));

        // Ported Python assertions: 123456*G + 789012*G == (123456+789012)*G
        let p1 = ed_mul_g(U256::from_u64(123456));
        let p2 = ed_mul_g(U256::from_u64(789012));
        let p_sum = ed_mul_g(U256::from_u64(123456 + 789012));
        assert!(ed_equal(ed_add(p1, p2), p_sum));
        let enc = ed_point_to_bytes(p_sum);
        assert_eq!(enc.len(), 32);
        assert!(ed_equal(ed_bytes_to_point(&enc).unwrap(), p_sum));
    }

    #[test]
    fn test_m8_ed25519_encoding_vectors() {
        let cases: [(&str, &str); 9] = [
            (v::ED_MUL_G_ZERO_SCALAR, v::ED_MUL_G_ZERO_ENC),
            (v::ED_MUL_G_ONE_SCALAR, v::ED_MUL_G_ONE_ENC),
            (v::ED_MUL_G_TWO_SCALAR, v::ED_MUL_G_TWO_ENC),
            (v::ED_MUL_G_A_SCALAR, v::ED_MUL_G_A_ENC),
            (v::ED_MUL_G_B_SCALAR, v::ED_MUL_G_B_ENC),
            (v::ED_MUL_G_SUM_SCALAR, v::ED_MUL_G_SUM_ENC),
            (v::ED_MUL_G_L_MINUS_1_SCALAR, v::ED_MUL_G_L_MINUS_1_ENC),
            (v::ED_MUL_G_HIGH_SCALAR, v::ED_MUL_G_HIGH_ENC),
            (v::ED_MUL_G_BIT252_SCALAR, v::ED_MUL_G_BIT252_ENC),
        ];
        for (scalar_hex, enc_hex) in cases {
            let k = u256_hex(scalar_hex);
            let enc = ed_point_to_bytes(ed_mul_g(k));
            assert_eq!(to_hex(&enc), enc_hex, "ed_mul_g({})", scalar_hex);
            // CT basepoint path must agree exactly (it carries secrets).
            assert_eq!(ed_point_to_bytes(ed_mul_g_ct(k)), enc);
            // Decode/encode roundtrip — except the zero scalar, whose
            // encoding is the identity, rejected at decode since F3.
            if scalar_hex != v::ED_MUL_G_ZERO_SCALAR {
                let pt = ed_bytes_to_point(&enc).unwrap();
                assert_eq!(ed_point_to_bytes(pt), enc);
            }
        }
        // Non-basepoint multiplication vectors.
        let base7 = ed_bytes_to_point(&unhex(v::ED_BASE7_ENC)).unwrap();
        assert_eq!(
            to_hex(&ed_point_to_bytes(ed_scalar_mul(U256::from_u64(11), base7))),
            v::ED_BASE7_MUL_11_ENC
        );
        assert_eq!(
            to_hex(&ed_point_to_bytes(ed_scalar_mul(U256::ZERO, base7))),
            v::ED_BASE7_MUL_0_ENC
        );
        // CT variable-base path agrees.
        assert_eq!(
            ed_point_to_bytes(ed_scalar_mul_ct(U256::from_u64(11), base7)),
            ed_point_to_bytes(ed_scalar_mul(U256::from_u64(11), base7))
        );
        // Identity and order-2 encodings are REJECTED since the M8
        // audit F3 fix, identically in Python and Rust (before the fix
        // both decoded and round-tripped).
        for enc_hex in [v::ED_ENC_IDENTITY, v::ED_ENC_ORDER2] {
            let enc = unhex(enc_hex);
            assert!(ed_bytes_to_point(&enc).is_err(), "small-order encoding must be rejected (F3)");
        }
        // Order-4 encodings (y = 0, either sign bit) are rejected too.
        assert!(ed_bytes_to_point(&[0u8; 32]).is_err());
        let mut y0_sign1 = [0u8; 32];
        y0_sign1[31] = 0x80;
        assert!(ed_bytes_to_point(&y0_sign1).is_err());
    }

    #[test]
    fn test_m8_ed25519_invalid_encodings_rejected() {
        // y == p (non-canonical): Python raises ValueError.
        assert!(ed_bytes_to_point(&unhex(v::ED_ENC_Y_EQ_P)).is_err());
        // y with no square root for x: Python raises ValueError.
        assert!(ed_bytes_to_point(&unhex(v::ED_ENC_NO_ROOT)).is_err());
        // Wrong lengths.
        assert!(ed_bytes_to_point(&[0u8; 31]).is_err());
        assert!(ed_bytes_to_point(&[0u8; 33]).is_err());
        assert!(ed_bytes_to_point(&[]).is_err());
        // No-panic sweep over mutated encodings.
        let valid = unhex(v::ED_MUL_G_ONE_ENC);
        for i in 0..32 {
            for delta in [1u8, 0x80, 0xFF] {
                let mut m = valid.clone();
                m[i] = m[i].wrapping_add(delta);
                let _ = ed_bytes_to_point(&m);
            }
        }
        for b0 in 0..=255u8 {
            let mut m = valid.clone();
            m[0] = b0;
            let _ = ed_bytes_to_point(&m);
        }
    }

    #[test]
    fn test_m8_ed_mul_g_full_range() {
        // Scalars in [2^252, L): the Python ed_mul_g crashes here
        // (PARITY NOTES item 5). The Rust port must produce the correct
        // points - the vectors were generated via Python ed_scalar_mul.
        for (scalar_hex, enc_hex) in [
            (v::ED_MUL_G_L_MINUS_1_SCALAR, v::ED_MUL_G_L_MINUS_1_ENC),
            (v::ED_MUL_G_BIT252_SCALAR, v::ED_MUL_G_BIT252_ENC),
        ] {
            let k = u256_hex(scalar_hex);
            assert_eq!(to_hex(&ed_point_to_bytes(ed_mul_g(k))), enc_hex);
            assert_eq!(
                ed_point_to_bytes(ed_mul_g(k)),
                ed_point_to_bytes(ed_scalar_mul(k, ed_basepoint()))
            );
        }
        // L * G is the identity; 0 * G likewise.
        assert_eq!(
            ed_point_to_bytes(ed_mul_g(ED_L)),
            unhex32(v::ED_ENC_IDENTITY)
        );
    }

    struct DleqVec {
        t: U256,
        ctx: Vec<u8>,
        rounds: u32,
        t_secp: [u8; 33],
        t_ed: [u8; 32],
        nonces: Vec<U256>,
        r_secp: Vec<[u8; 33]>,
        r_ed: Vec<[u8; 32]>,
        responses: Vec<U256>,
        bits: Vec<u8>,
    }

    fn dleq_vec(
        t: &str,
        ctx: &str,
        rounds: u32,
        t_secp: &str,
        t_ed: &str,
        nonces: &str,
        r_secp: &str,
        r_ed: &str,
        responses: &str,
        bits: &str,
    ) -> DleqVec {
        DleqVec {
            t: u256_hex(t),
            ctx: unhex(ctx),
            rounds,
            t_secp: unhex33(t_secp),
            t_ed: unhex32(t_ed),
            nonces: chunks_u256(nonces),
            r_secp: chunks_33(r_secp),
            r_ed: chunks_32(r_ed),
            responses: chunks_u256(responses),
            bits: bits.bytes().map(|b| b - b'0').collect(),
        }
    }

    fn all_dleq_vecs() -> Vec<DleqVec> {
        vec![
            dleq_vec(
                v::DLEQ_V1_T,
                v::DLEQ_V1_CTX,
                v::DLEQ_V1_ROUNDS,
                v::DLEQ_V1_T_SECP,
                v::DLEQ_V1_T_ED,
                v::DLEQ_V1_NONCES,
                v::DLEQ_V1_R_SECP,
                v::DLEQ_V1_R_ED,
                v::DLEQ_V1_RESPONSES,
                v::DLEQ_V1_BITS,
            ),
            dleq_vec(
                v::DLEQ_V2_T,
                v::DLEQ_V2_CTX,
                v::DLEQ_V2_ROUNDS,
                v::DLEQ_V2_T_SECP,
                v::DLEQ_V2_T_ED,
                v::DLEQ_V2_NONCES,
                v::DLEQ_V2_R_SECP,
                v::DLEQ_V2_R_ED,
                v::DLEQ_V2_RESPONSES,
                v::DLEQ_V2_BITS,
            ),
            dleq_vec(
                v::DLEQ_V3_T,
                v::DLEQ_V3_CTX,
                v::DLEQ_V3_ROUNDS,
                v::DLEQ_V3_T_SECP,
                v::DLEQ_V3_T_ED,
                v::DLEQ_V3_NONCES,
                v::DLEQ_V3_R_SECP,
                v::DLEQ_V3_R_ED,
                v::DLEQ_V3_RESPONSES,
                v::DLEQ_V3_BITS,
            ),
        ]
    }

    #[test]
    fn test_m8_dleq_parity_vectors() {
        for vec in all_dleq_vecs() {
            let secret = AdaptorSecret::from_u256(vec.t).unwrap();
            let (t_secp, t_ed, proof) =
                prove_cross_curve_dleq_with_nonces(&secret, &vec.ctx, vec.rounds, &vec.nonces)
                    .unwrap();
            // Byte-for-byte parity with the Python prover.
            assert_eq!(t_secp, vec.t_secp);
            assert_eq!(t_ed, vec.t_ed);
            assert_eq!(proof.r_secp, vec.r_secp);
            assert_eq!(proof.r_ed, vec.r_ed);
            assert_eq!(proof.responses, vec.responses);
            assert_eq!(
                proof.challenge_bits(&t_secp, &t_ed, &vec.ctx),
                vec.bits,
                "challenge bits must match Python exactly"
            );
            // And the proof verifies.
            assert!(verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &vec.ctx));
        }
    }

    #[test]
    fn test_m8_dleq_adversarial() {
        let vec = &all_dleq_vecs()[0];
        let secret = AdaptorSecret::from_u256(vec.t).unwrap();
        let (t_secp, t_ed, proof) =
            prove_cross_curve_dleq_with_nonces(&secret, &vec.ctx, vec.rounds, &vec.nonces).unwrap();
        assert!(verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &vec.ctx));

        // Wrong context must fail (ported Python assertion).
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &proof, b"wrong-ctx"));

        // T_ed generated from a DIFFERENT secret must fail (ported
        // Python assertion): secp and ed points from different secrets.
        let other = &all_dleq_vecs()[1];
        assert!(!verify_cross_curve_dleq(
            &t_secp,
            &other.t_ed,
            &proof,
            &vec.ctx
        ));
        assert!(!verify_cross_curve_dleq(
            &other.t_secp,
            &t_ed,
            &proof,
            &vec.ctx
        ));

        // Tampered response.
        let mut p = proof.clone();
        p.responses[0] = p.responses[0].add(U256::from_u64(1)).0;
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &p, &vec.ctx));

        // Response at the exclusive upper bound 2^250 + 2^192.
        let mut p = proof.clone();
        p.responses[0] = U256([0, 0, 0, (1 << 58) + 1]);
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &p, &vec.ctx));

        // Swapped responses.
        let mut p = proof.clone();
        p.responses.swap(0, 1);
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &p, &vec.ctx));

        // Tampered commitment point (invalid encoding: y == p).
        let mut p = proof.clone();
        p.r_ed[0] = unhex32(v::ED_ENC_Y_EQ_P);
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &p, &vec.ctx));

        // Infinity secp commitment / statement points.
        let mut p = proof.clone();
        p.r_secp[0] = [0u8; 33];
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &p, &vec.ctx));
        assert!(!verify_cross_curve_dleq(&[0u8; 33], &t_ed, &proof, &vec.ctx));
        assert!(!verify_cross_curve_dleq(&t_secp, &[0u8; 32], &proof, &vec.ctx));

        // Malformed lengths: truncated proof, rounds below the 32 floor,
        // and truncated statement encodings - all rejected, no panic.
        let mut p = proof.clone();
        p.responses.pop();
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &p, &vec.ctx));
        let mut p = proof.clone();
        p.rounds = 16;
        p.r_secp.truncate(16);
        p.r_ed.truncate(16);
        p.responses.truncate(16);
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &p, &vec.ctx));
        assert!(!verify_cross_curve_dleq(&t_secp[..32], &t_ed, &proof, &vec.ctx));
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed[..31], &proof, &vec.ctx));

        // Prover-side range enforcement.
        assert!(AdaptorSecret::from_u256(U256::ZERO).is_none());
        assert!(AdaptorSecret::from_u256(adaptor_secret_limit()).is_none());
        assert!(prove_cross_curve_dleq_with_nonces(
            &secret,
            &vec.ctx,
            vec.rounds,
            &vec.nonces[..vec.nonces.len() - 1]
        )
        .is_err());
        let mut bad_nonces = vec.nonces.clone();
        bad_nonces[0] = DLEQ_NONCE_LIMIT;
        assert!(
            prove_cross_curve_dleq_with_nonces(&secret, &vec.ctx, vec.rounds, &bad_nonces).is_err()
        );
    }

    fn test_spec() -> XMRSwapSpec {
        XMRSwapSpec {
            swap_id: unhex32(v::SPEC_SWAP_ID),
            l2_asset_id: 31,
            l2_amount: 500_000_000_000,
            xmr_piconeros: 25_000_000_000_000,
            t_secp_bytes: unhex33(v::SPEC_T_SECP),
            t_ed_bytes: unhex32(v::SPEC_T_ED),
            maker_pk: unhex33(v::ADAPTOR_PUB),
            taker_address: SwapShieldedAddress {
                spend_pk: unhex33(v::SPEC_TAKER_SPEND_PK),
                pq_view_x25519_pk: unhex32(v::SPEC_TAKER_X25519_PK),
                pq_view_mlkem768_ek: unhex(v::SPEC_TAKER_MLKEM_EK),
            },
            maker_refund_address: SwapShieldedAddress {
                spend_pk: unhex33(v::SPEC_MAKER_SPEND_PK),
                pq_view_x25519_pk: unhex32(v::SPEC_MAKER_X25519_PK),
                pq_view_mlkem768_ek: unhex(v::SPEC_MAKER_MLKEM_EK),
            },
            refund_epoch: 60,
        }
    }

    #[test]
    fn test_m8_spec_claim_message_parity() {
        let spec = test_spec();
        assert_eq!(to_hex(&spec.claim_message()), v::SPEC_CLAIM_MESSAGE);
        assert_eq!(to_hex(&spec.refund_message()), v::SPEC_REFUND_MESSAGE);
    }

    #[test]
    fn test_m8_adaptor_parity_and_roundtrip() {
        let sk = scalar_hex(v::ADAPTOR_SK);
        let k = scalar_hex(v::ADAPTOR_K);
        let pub_bytes = unhex(v::ADAPTOR_PUB);
        let t1 = AdaptorSecret::from_u256(u256_hex(v::DLEQ_V1_T)).unwrap();
        let t1_secp = unhex(v::ADAPTOR_T1_SECP);
        let t1_ed = unhex32(v::DLEQ_V1_T_ED);
        let msg = unhex(v::ADAPTOR_MSG);

        // Case A1: plain message.
        let pre = adaptor_pre_sign_with_nonce(sk, &t1_secp, &msg, k).unwrap();
        assert_eq!(pre.r_point, unhex33(v::ADAPTOR_PRE_R));
        assert_eq!(pre.s_hat, scalar_hex(v::ADAPTOR_PRE_S_HAT));
        assert!(adaptor_pre_verify(&pub_bytes, &t1_secp, &msg, &pre));
        let comp = adaptor_complete(&pre, &t1, &t1_secp).unwrap();
        assert_eq!(comp.r_point, unhex33(v::ADAPTOR_COMP_R));
        assert_eq!(comp.s, scalar_hex(v::ADAPTOR_COMP_S));
        assert!(verify_completed_adaptor_sig(&pub_bytes, &msg, &comp));
        // complete -> extract round-trip recovers exactly t (both impls).
        let extracted = adaptor_extract(&pre, &comp, &pub_bytes, &msg, &t1_secp, &t1_ed).unwrap();
        assert_eq!(extracted, t1);

        // Case A2: pre-sign over the real XMRSwapSpec claim message.
        let spec = test_spec();
        let claim = spec.claim_message();
        let t2 = AdaptorSecret::from_u256(u256_hex(v::DLEQ_V2_T)).unwrap();
        let k2 = scalar_hex(v::ADAPTOR2_K);
        let pre2 = adaptor_pre_sign_with_nonce(sk, &spec.t_secp_bytes, &claim, k2).unwrap();
        assert_eq!(pre2.r_point, unhex33(v::ADAPTOR2_PRE_R));
        assert_eq!(pre2.s_hat, scalar_hex(v::ADAPTOR2_PRE_S_HAT));
        assert!(adaptor_pre_verify(
            &pub_bytes,
            &spec.t_secp_bytes,
            &claim,
            &pre2
        ));
        let comp2 = adaptor_complete(&pre2, &t2, &spec.t_secp_bytes).unwrap();
        assert_eq!(comp2.r_point, unhex33(v::ADAPTOR2_COMP_R));
        assert_eq!(comp2.s, scalar_hex(v::ADAPTOR2_COMP_S));
        assert!(verify_completed_adaptor_sig(&pub_bytes, &claim, &comp2));
        assert_eq!(
            adaptor_extract(
                &pre2,
                &comp2,
                &pub_bytes,
                &claim,
                &spec.t_secp_bytes,
                &spec.t_ed_bytes
            )
            .unwrap(),
            t2
        );
    }

    #[test]
    fn test_m8_adaptor_adversarial() {
        let sk = scalar_hex(v::ADAPTOR_SK);
        let k = scalar_hex(v::ADAPTOR_K);
        let pub_bytes = unhex(v::ADAPTOR_PUB);
        let t1 = AdaptorSecret::from_u256(u256_hex(v::DLEQ_V1_T)).unwrap();
        let t2 = AdaptorSecret::from_u256(u256_hex(v::DLEQ_V2_T)).unwrap();
        let t1_secp = unhex(v::ADAPTOR_T1_SECP);
        let t1_ed = unhex32(v::DLEQ_V1_T_ED);
        let t2_ed = unhex32(v::DLEQ_V2_T_ED);
        let msg = unhex(v::ADAPTOR_MSG);
        let pre = adaptor_pre_sign_with_nonce(sk, &t1_secp, &msg, k).unwrap();
        let comp = adaptor_complete(&pre, &t1, &t1_secp).unwrap();

        // Wrong message / wrong key fail pre-verification.
        assert!(!adaptor_pre_verify(&pub_bytes, &t1_secp, b"other msg", &pre));
        let other_pub = mul_g_ct(scalar_hex(v::ADAPTOR_K)).to_bytes();
        assert!(!adaptor_pre_verify(&other_pub, &t1_secp, &msg, &pre));

        // Tampered pre-signature scalar fails pre-verification.
        let mut bad_pre = pre.clone();
        bad_pre.s_hat = bad_pre.s_hat.add(Scalar::ONE);
        assert!(!adaptor_pre_verify(&pub_bytes, &t1_secp, &msg, &bad_pre));

        // Completing with the WRONG secret is an error at completion
        // time since the F6 fix (None here, ValueError in Python).
        assert!(adaptor_complete(&pre, &t2, &t1_secp).is_none());

        // Tampered completed signature: verification fails AND checked
        // extraction returns None (never a silently wrong t).
        let mut comp_tampered = comp.clone();
        comp_tampered.s = comp_tampered.s.add(Scalar::ONE);
        assert!(!verify_completed_adaptor_sig(&pub_bytes, &msg, &comp_tampered));
        assert!(adaptor_extract(&pre, &comp_tampered, &pub_bytes, &msg, &t1_secp, &t1_ed).is_none());

        // Tampered r_point on completed signature fails extraction (Issue #96 Finding 7).
        let mut comp_bad_r = comp.clone();
        comp_bad_r.r_point = [0u8; 33];
        assert!(adaptor_extract(&pre, &comp_bad_r, &pub_bytes, &msg, &t1_secp, &t1_ed).is_none());

        // Extraction against the wrong curve commitments or wrong msg fails.
        assert!(adaptor_extract(&pre, &comp, &pub_bytes, &msg, &t1_secp, &t2_ed).is_none());
        assert!(adaptor_extract(&pre, &comp, &pub_bytes, &msg, &unhex(v::SPEC_T_SECP), &t1_ed).is_none());
        assert!(adaptor_extract(&pre, &comp, &pub_bytes, b"wrong msg", &t1_secp, &t1_ed).is_none());
        // Extraction from a mismatched pre-signature fails.
        assert!(adaptor_extract(&bad_pre, &comp, &pub_bytes, &msg, &t1_secp, &t1_ed).is_none());

        // Malformed point encodings are rejected without panic.
        assert!(adaptor_pre_sign_with_nonce(sk, &[0xFFu8; 33], &msg, k).is_none());
        assert!(!adaptor_pre_verify(&pub_bytes, &[0xFFu8; 33], &msg, &pre));
        assert!(!adaptor_pre_verify(&[0xFFu8; 33], &t1_secp, &msg, &pre));
        assert!(adaptor_complete(&pre, &t1, &[0xFFu8; 33]).is_none());
        assert!(!verify_completed_adaptor_sig(&pub_bytes, &msg, &SchnorrProof {
            r_point: [0xFFu8; 33],
            s: comp.s,
        }));
    }

    #[test]
    fn test_m8_secret_hygiene_debug_redaction() {
        let t1 = AdaptorSecret::from_u256(u256_hex(v::DLEQ_V1_T)).unwrap();
        let dbg = format!("{:?}", t1);
        assert_eq!(dbg, "AdaptorSecret([redacted])");
        assert!(!dbg.contains(&v::DLEQ_V1_T[..16]));

        let sk = scalar_hex(v::ADAPTOR_SK);
        let k = scalar_hex(v::ADAPTOR_K);
        let pre = adaptor_pre_sign_with_nonce(sk, &unhex(v::ADAPTOR_T1_SECP), b"m", k).unwrap();
        let s_hat_hex = to_hex(&pre.s_hat.to_be_bytes());
        let dbg = format!("{:?}", pre);
        assert!(dbg.contains("[redacted]"));
        assert!(!dbg.contains(&s_hat_hex));

        // The escrow container's Debug must not leak the pre-signature
        // scalar either (its member uses the redacted impl).
        let vec = &all_dleq_vecs()[0];
        let escrow = XMRSwapEscrow {
            spec: test_spec(),
            dleq_proof: CrossCurveDLEQProof {
                rounds: vec.rounds,
                r_secp: vec.r_secp.clone(),
                r_ed: vec.r_ed.clone(),
                responses: vec.responses.clone(),
            },
            pre_sig: pre,
            escrow_commitment: [7u8; 33],
            claimed: false,
            refunded: false,
        };
        let dbg = format!("{:?}", escrow);
        assert!(!dbg.contains(&s_hat_hex));
    }

    #[test]
    fn test_m8_random_production_paths_roundtrip() {
        // The production (randomized) entry points: secret generation,
        // DLEQ prove/verify, adaptor sign/complete/extract end to end.
        let (t, t_secp, t_ed) = generate_adaptor_secret();
        let (ts, te, proof) = prove_cross_curve_dleq(&t, b"roundtrip-ctx", DEFAULT_DLEQ_ROUNDS).unwrap();
        assert_eq!(ts, t_secp);
        assert_eq!(te, t_ed);
        assert!(verify_cross_curve_dleq(&t_secp, &t_ed, &proof, b"roundtrip-ctx"));

        let sk = scalar_hex(v::ADAPTOR_SK);
        let pub_bytes = unhex(v::ADAPTOR_PUB);
        let msg = b"live roundtrip message";
        let pre = adaptor_pre_sign(sk, &t_secp, msg).unwrap();
        assert!(adaptor_pre_verify(&pub_bytes, &t_secp, msg, &pre));
        let comp = adaptor_complete(&pre, &t, &t_secp).unwrap();
        assert!(verify_completed_adaptor_sig(&pub_bytes, msg, &comp));
        assert_eq!(adaptor_extract(&pre, &comp, &pub_bytes, msg, &t_secp, &t_ed).unwrap(), t);
    }

    #[test]
    fn test_m8_audit_fixes_0524() {
        // F5: the DLEQ context is mandatory — proving with an empty
        // context errors and verification under an empty context fails.
        let (t, t_secp, t_ed) = generate_adaptor_secret();
        assert!(prove_cross_curve_dleq(&t, b"", DEFAULT_DLEQ_ROUNDS).is_err());
        let (_ts, _te, proof) =
            prove_cross_curve_dleq(&t, b"fixes-ctx", DEFAULT_DLEQ_ROUNDS).unwrap();
        assert!(verify_cross_curve_dleq(&t_secp, &t_ed, &proof, b"fixes-ctx"));
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &proof, b""));

        // F3: a DLEQ statement carrying the identity as T_ed is rejected
        // at decode time inside verification.
        let identity = unhex32(v::ED_ENC_IDENTITY);
        assert!(!verify_cross_curve_dleq(&t_secp, &identity, &proof, b"fixes-ctx"));

        // F7: two hedged pre-signatures over the same key/message/point
        // use different nonces and both complete to valid signatures.
        let sk = scalar_hex(v::ADAPTOR_SK);
        let pub_bytes = unhex(v::ADAPTOR_PUB);
        let msg = b"hedged nonce test";
        let pre_a = adaptor_pre_sign(sk, &t_secp, msg).unwrap();
        let pre_b = adaptor_pre_sign(sk, &t_secp, msg).unwrap();
        assert_ne!(pre_a.r_point, pre_b.r_point);
        let comp_a = adaptor_complete(&pre_a, &t, &t_secp).unwrap();
        let comp_b = adaptor_complete(&pre_b, &t, &t_secp).unwrap();
        assert_ne!(comp_a.r_point, comp_b.r_point);
        assert!(verify_completed_adaptor_sig(&pub_bytes, msg, &comp_a));
        assert!(verify_completed_adaptor_sig(&pub_bytes, msg, &comp_b));
    }

    #[test]
    fn test_issue96_all_security_fixes() {
        // 1. Negative-delta DLEQ soundness & signed extraction (Delta = -1).
        let u = U256::from_u64(1);
        let t_secp_neg_scalar = Scalar::ZERO.sub(Scalar::ONE); // N - 1
        let t_ed_neg_scalar = ED_L.sub(u).0; // L - 1
        let t_secp_neg = mul_g_ct(t_secp_neg_scalar).to_bytes();
        let t_ed_neg = ed_point_to_bytes(ed_mul_g_ct(t_ed_neg_scalar));
        let ctx = b"issue96-neg-delta-rs";
        let nonces: Vec<U256> = (0..REQUIRED_DLEQ_ROUNDS)
            .map(|i| U256::from_u64(100 + (i as u64) * 7919))
            .collect();
        let r_secp: Vec<[u8; 33]> = nonces
            .iter()
            .map(|k| mul_g_ct(k.to_secp_scalar().unwrap()).to_bytes())
            .collect();
        let r_ed: Vec<[u8; 32]> = nonces
            .iter()
            .map(|k| ed_point_to_bytes(ed_mul_g_ct(*k)))
            .collect();
        let shell = CrossCurveDLEQProof {
            rounds: REQUIRED_DLEQ_ROUNDS,
            r_secp: r_secp.clone(),
            r_ed: r_ed.clone(),
            responses: Vec::new(),
        };
        let bits = shell.challenge_bits(&t_secp_neg, &t_ed_neg, ctx);
        let responses: Vec<U256> = nonces
            .iter()
            .enumerate()
            .map(|(i, k)| if bits[i] == 0 { *k } else { k.sub(u).0 })
            .collect();
        let neg_proof = CrossCurveDLEQProof {
            rounds: REQUIRED_DLEQ_ROUNDS,
            r_secp,
            r_ed,
            responses,
        };
        assert!(verify_cross_curve_dleq(&t_secp_neg, &t_ed_neg, &neg_proof, ctx));

        let sk = scalar_hex(v::ADAPTOR_SK);
        let pub_bytes = unhex(v::ADAPTOR_PUB);
        let msg = b"issue96-neg-delta-msg";
        let pre = adaptor_pre_sign(sk, &t_secp_neg, msg).unwrap();
        let r_final = point_add(
            AffinePoint::from_bytes(&pre.r_point).unwrap(),
            AffinePoint::from_bytes(&t_secp_neg).unwrap(),
        );
        let completed = SchnorrProof {
            r_point: r_final.to_bytes(),
            s: pre.s_hat.add(t_secp_neg_scalar),
        };
        assert!(verify_completed_adaptor_sig(&pub_bytes, msg, &completed));
        let extracted =
            adaptor_extract_signed(&pre, &completed, &pub_bytes, msg, &t_secp_neg, &t_ed_neg)
                .expect("negative-delta extraction must recover exact Ed25519 scalar L - u");
        assert!(extracted.negative);
        assert_eq!(extracted.secp, t_secp_neg_scalar);
        assert_eq!(extracted.ed, t_ed_neg_scalar);

        // 2. Fixed 128 rounds: prover-chosen 32, 64, 256 rounds rejected.
        assert_eq!(DEFAULT_DLEQ_ROUNDS, 128);
        let (t, t_secp, t_ed) = generate_adaptor_secret();
        for bad_rounds in [32u32, 64, 127, 129, 256] {
            assert!(prove_cross_curve_dleq(&t, b"ctx", bad_rounds).is_err());
        }
        let mut bad_p = neg_proof.clone();
        bad_p.rounds = 32;
        bad_p.r_secp.truncate(32);
        bad_p.r_ed.truncate(32);
        bad_p.responses.truncate(32);
        assert!(!verify_cross_curve_dleq(&t_secp_neg, &t_ed_neg, &bad_p, ctx));

        // 3. Point-at-infinity and zero sk/k rejected across all adaptor functions.
        let inf = [0u8; 33];
        assert!(adaptor_pre_sign(sk, &inf, msg).is_none());
        assert!(adaptor_pre_sign(Scalar::ZERO, &t_secp, msg).is_none());
        assert!(adaptor_pre_sign_with_nonce(Scalar::ZERO, &t_secp, msg, Scalar::ONE).is_none());
        assert!(adaptor_pre_sign_with_nonce(sk, &t_secp, msg, Scalar::ZERO).is_none());
        assert!(!adaptor_pre_verify(&inf, &t_secp, msg, &pre));
        assert!(!adaptor_pre_verify(&pub_bytes, &inf, msg, &pre));
        let inf_pre = AdaptorPreSignature {
            r_point: inf,
            s_hat: Scalar::ZERO,
        };
        assert!(!adaptor_pre_verify(&pub_bytes, &t_secp, msg, &inf_pre));
        assert!(!verify_completed_adaptor_sig(
            &inf,
            msg,
            &SchnorrProof {
                r_point: inf,
                s: Scalar::ZERO,
            }
        ));

        // 4. Claim & refund messages bind maker_refund_address and taker PQ keys.
        let spec_a = test_spec();
        let mut spec_b = spec_a.clone();
        spec_b.maker_refund_address.spend_pk[1] ^= 0x01;
        assert_ne!(spec_a.claim_message(), spec_b.claim_message());
        assert_ne!(spec_a.refund_message(), spec_b.refund_message());
        let mut spec_c = spec_a.clone();
        spec_c.taker_address.pq_view_x25519_pk[0] ^= 0x80;
        assert_ne!(spec_a.claim_message(), spec_c.claim_message());
        let mut spec_d = spec_a.clone();
        spec_d.taker_address.pq_view_mlkem768_ek[0] ^= 0x40;
        assert_ne!(spec_a.claim_message(), spec_d.claim_message());

        // 5. Mixed-order Ed25519 point G_ed + T_2 rejected at decode time.
        let t2_pt = EdPoint {
            x: EdFe::ZERO,
            y: EdFe(ED_P_LIMBS).sub(EdFe::ONE),
            z: EdFe::ONE,
            t: EdFe::ZERO,
        };
        let mixed = ed_add(ed_basepoint(), t2_pt);
        let mixed_enc = ed_point_to_bytes(mixed);
        assert!(ed_bytes_to_point(&mixed_enc).is_err());

        // 6. Branchless ed_reduce_mod_l agrees on high/edge values.
        assert_eq!(ed_reduce_mod_l(ED_L), U256::ZERO);
        let max_u256 = U256([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);
        let r = ed_reduce_mod_l(max_u256);
        assert!(r < ED_L);
        let _ = t_ed;
    }
}
