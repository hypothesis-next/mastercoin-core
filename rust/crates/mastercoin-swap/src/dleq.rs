//! Zero-dependency Cross-Curve DLEQ Proofs (`secp256k1 <-> Ed25519`, `Mastercoin:CrossCurveDLEQ:v2`)
//! and constant-time RFC 8032 Ed25519 arithmetic.
//!
//! Proves in zero knowledge that a 192-bit adaptor secret `t in [1, 2^192)` satisfies BOTH:
//!   - `T_secp = t * G_secp` (Bitcoin Taproot BIP-340 adaptor point)
//!   - `T_ed   = t * G_ed`   (Monero Ed25519 spend-key share)
//!
//! Matches the audited `Mastercoin:CrossCurveDLEQ:v2` transcript (length-prefixed fields,
//! mandatory non-empty context binding, small-order Ed25519 point rejection, and constant-time
//! secret scalar multiplications on both curves).

use std::fmt;
use std::sync::OnceLock;

use mastercoin_wire::hash::sha256;

use crate::secp340::{mul_g_ct, point_add, scalar_mul_public, AffinePoint, Scalar, N as SECP_N};

#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_u64s(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(w, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Fill `buf` with OS CSPRNG bytes (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix).
pub fn fill_os_random(buf: &mut [u8]) {
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            assert!(status >= 0, "BCryptGenRandom failed with NTSTATUS 0x{:08x}", status as u32);
        }
    }
    #[cfg(not(windows))]
    {
        use std::fs::File;
        use std::io::Read;
        let mut f = File::open("/dev/urandom").expect("open /dev/urandom");
        f.read_exact(buf).expect("read /dev/urandom");
    }
}

// ---------------------------------------------------------------------------
// U256 (little-endian limbs) for cross-curve scalars in [0, 2^251)
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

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

    pub fn from_be_bytes(b: &[u8; 32]) -> Self {
        U256([
            u64::from_be_bytes(b[24..32].try_into().unwrap()),
            u64::from_be_bytes(b[16..24].try_into().unwrap()),
            u64::from_be_bytes(b[8..16].try_into().unwrap()),
            u64::from_be_bytes(b[0..8].try_into().unwrap()),
        ])
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    pub fn from_le_bytes(b: &[u8; 32]) -> Self {
        U256([
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
            u64::from_le_bytes(b[24..32].try_into().unwrap()),
        ])
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[0].to_le_bytes());
        out[8..16].copy_from_slice(&self.0[1].to_le_bytes());
        out[16..24].copy_from_slice(&self.0[2].to_le_bytes());
        out[24..32].copy_from_slice(&self.0[3].to_le_bytes());
        out
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn bit(self, i: usize) -> u64 {
        (self.0[i >> 6] >> (i & 63)) & 1
    }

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

    pub fn sub(self, rhs: U256) -> (U256, bool) {
        let (out, b) = self.sub_ct(rhs);
        (out, b != 0)
    }

    pub fn to_secp_scalar(self) -> Option<Scalar> {
        Scalar::from_be_bytes_exact(&self.to_be_bytes())
    }
}

#[inline(always)]
fn ct_select_u64(choice: u64, a: u64, b: u64) -> u64 {
    let mask = 0u64.wrapping_sub(choice & 1);
    (a & mask) | (b & !mask)
}

#[inline(always)]
fn ct_select_u256(choice: u64, a: U256, b: U256) -> U256 {
    U256([
        ct_select_u64(choice, a.0[0], b.0[0]),
        ct_select_u64(choice, a.0[1], b.0[1]),
        ct_select_u64(choice, a.0[2], b.0[2]),
        ct_select_u64(choice, a.0[3], b.0[3]),
    ])
}

// ---------------------------------------------------------------------------
// SHAKE-256 (FIPS 202, rate = 136, pad = 0x1f) for DLEQ challenge expansion
// ---------------------------------------------------------------------------
const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];
const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut cur = state[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = state[j];
            state[j] = cur.rotate_left(KECCAK_RHO[i]);
            cur = tmp;
        }
        for y in 0..5 {
            let base = 5 * y;
            let t = [
                state[base],
                state[base + 1],
                state[base + 2],
                state[base + 3],
                state[base + 4],
            ];
            for x in 0..5 {
                state[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

fn shake256(input: &[u8], out_len: usize) -> Vec<u8> {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut block = [0u8; RATE];
    let mut pos = 0;
    while pos + RATE <= input.len() {
        for i in 0..(RATE / 8) {
            let off = pos + i * 8;
            state[i] ^= u64::from_le_bytes(input[off..off + 8].try_into().unwrap());
        }
        keccak_f1600(&mut state);
        pos += RATE;
    }
    let rem = &input[pos..];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x1f;
    block[RATE - 1] ^= 0x80;
    for i in 0..(RATE / 8) {
        let off = i * 8;
        state[i] ^= u64::from_le_bytes(block[off..off + 8].try_into().unwrap());
    }
    keccak_f1600(&mut state);

    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        for i in 0..(RATE / 8) {
            let bytes = state[i].to_le_bytes();
            let take = (out_len - out.len()).min(8);
            out.extend_from_slice(&bytes[..take]);
            if out.len() == out_len {
                break;
            }
        }
        if out.len() < out_len {
            keccak_f1600(&mut state);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Ed25519 Field & Curve Arithmetic (constant-time `ed_mul_g_ct`)
// ---------------------------------------------------------------------------
const ED_P_LIMBS: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFED,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
];
pub const ED_L: U256 = U256([0x5812_631A_5CF5_D3ED, 0x14DE_F9DE_A2F7_9CD6, 0, 0x1000_0000_0000_0000]);
const ED_D_LIMBS: [u64; 4] = [
    0x75EB_4DCA_1359_78A3,
    0x0070_0A4D_4141_D8AB,
    0x8CC7_4079_7779_E898,
    0x5203_6CEE_2B6F_FE73,
];
const ED_I_LIMBS: [u64; 4] = [
    0xC4EE_1B27_4A0E_A0B0,
    0x2F43_1806_AD2F_E478,
    0x2B4D_0099_3DFB_D7A7,
    0x2B83_2480_4FC1_DF0B,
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
        let mut out = [limbs[0], limbs[1], limbs[2], limbs[3]];
        let mut c = 38u128 * (limbs[4] as u128);
        for i in 0..4 {
            let v = (out[i] as u128) + c;
            out[i] = v as u64;
            c = v >> 64;
        }
        let top_bits = ((c as u64) << 1) | (out[3] >> 63);
        out[3] &= 0x7FFF_FFFF_FFFF_FFFF;
        let mut c2 = 19u128 * (top_bits as u128);
        for i in 0..4 {
            let v = (out[i] as u128) + c2;
            out[i] = v as u64;
            c2 = v >> 64;
        }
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
        for &limb in exp.iter() {
            let mut w = limb;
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
        let exp = [
            0xFFFF_FFFF_FFFF_FFEB,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
            0x7FFF_FFFF_FFFF_FFFF,
        ];
        self.pow(&exp)
    }
}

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

fn ct_select_edfe(choice: u64, a: EdFe, b: EdFe) -> EdFe {
    EdFe([
        ct_select_u64(choice, a.0[0], b.0[0]),
        ct_select_u64(choice, a.0[1], b.0[1]),
        ct_select_u64(choice, a.0[2], b.0[2]),
        ct_select_u64(choice, a.0[3], b.0[3]),
    ])
}

fn ct_select_edpoint(choice: u64, a: EdPoint, b: EdPoint) -> EdPoint {
    EdPoint {
        x: ct_select_edfe(choice, a.x, b.x),
        y: ct_select_edfe(choice, a.y, b.y),
        z: ct_select_edfe(choice, a.z, b.z),
        t: ct_select_edfe(choice, a.t, b.t),
    }
}

fn ed_recover_x(y: EdFe, sign: u64) -> Option<EdFe> {
    let y2 = y.sq();
    let u = y2.sub(EdFe::ONE);
    let v = EdFe::D.mul(y2).add(EdFe::ONE);
    let x2 = u.mul(v.inv());
    if x2.is_zero() {
        return if sign == 0 { Some(EdFe::ZERO) } else { None };
    }
    let exp = [
        0xFFFF_FFFF_FFFF_FFFE,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
        0x0FFF_FFFF_FFFF_FFFF,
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

pub fn ed_basepoint() -> EdPoint {
    static G: OnceLock<EdPoint> = OnceLock::new();
    *G.get_or_init(|| {
        let y = EdFe::from_u64(4).mul(EdFe::from_u64(5).inv());
        let x = ed_recover_x(y, 0).expect("ed25519 basepoint");
        EdPoint {
            x,
            y,
            z: EdFe::ONE,
            t: x.mul(y),
        }
    })
}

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

pub fn ed_point_to_bytes(p: EdPoint) -> [u8; 32] {
    let z_inv = p.z.inv();
    let ax = p.x.mul(z_inv);
    let ay = p.y.mul(z_inv);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&ay.0[i].to_le_bytes());
    }
    if ax.is_odd() {
        out[31] |= 0x80;
    }
    out
}

pub fn ed_equal(p: EdPoint, q: EdPoint) -> bool {
    ed_point_to_bytes(p) == ed_point_to_bytes(q)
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
pub fn ed_reduce_mod_l(k: U256) -> U256 {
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

/// Constant-time modular addition `(a + b) mod ED_L` for Ed25519 / Monero scalars.
pub fn ed_add_mod_l(a: U256, b: U256) -> U256 {
    let a_red = ed_reduce_mod_l(a);
    let b_red = ed_reduce_mod_l(b);
    let (sum, carry) = a_red.add(b_red);
    debug_assert!(!carry);
    let (diff, borrow) = sum.sub_ct(ED_L);
    ct_select_u256(borrow, sum, diff)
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

pub fn ed_scalar_mul(k: U256, p: EdPoint) -> EdPoint {
    let mut k = ed_reduce_mod_l(k);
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

/// Decode compressed 32-byte Ed25519 point, rejecting invalid encodings and small-order torsion points.
pub fn ed_bytes_to_point(b: &[u8]) -> Result<EdPoint, &'static str> {
    if b.len() != 32 {
        return Err("Ed25519 point must be 32 bytes");
    }
    let sign = (b[31] >> 7) as u64;
    let mut y_limbs = [0u64; 4];
    for i in 0..4 {
        y_limbs[i] = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    }
    y_limbs[3] &= 0x7FFF_FFFF_FFFF_FFFF;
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
        return Err("Ed25519 point not in prime-order subgroup");
    }
    Ok(pt)
}

// ---------------------------------------------------------------------------
// Cross-Curve Adaptor Secret (192-bit) & `Mastercoin:CrossCurveDLEQ:v2`
// ---------------------------------------------------------------------------
pub const DLEQ_NONCE_LIMIT: U256 = U256([0, 0, 0, 1 << 58]);
pub const REQUIRED_DLEQ_ROUNDS: u32 = 128;
pub const DEFAULT_DLEQ_ROUNDS: u32 = REQUIRED_DLEQ_ROUNDS;
const ADAPTOR_SECRET_LIMIT: U256 = U256([0, 0, 0, 1]); // 2^192

#[derive(Clone, PartialEq, Eq)]
pub struct AdaptorSecret(U256);

impl Drop for AdaptorSecret {
    fn drop(&mut self) {
        zeroize_u64s(&mut self.0 .0);
    }
}

impl AdaptorSecret {
    pub fn from_u256(v: U256) -> Option<Self> {
        if v.is_zero() || v >= ADAPTOR_SECRET_LIMIT {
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
        self.secp.zeroize();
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

/// Map a revealed secp256k1 adaptor scalar `t_secp` to the matching Ed25519 scalar across
/// mismatched group orders `N_secp != L_ed`, handling negative Delta = -u explicitly and
/// verifying against BOTH `t_secp_bytes` and `t_ed_bytes`.
pub fn extract_cross_curve_scalar(
    t_secp: Scalar,
    t_secp_bytes: &[u8],
    t_ed_bytes: &[u8],
) -> Option<ExtractedAdaptorScalar> {
    if t_secp.is_zero() {
        return None;
    }
    let _ = secp_from_compressed(t_secp_bytes)?;
    let _ = ed_bytes_to_point(t_ed_bytes).ok()?;
    let (max_s, _) = DLEQ_NONCE_LIMIT.add(ADAPTOR_SECRET_LIMIT);
    let t_u256 = U256::from_be_bytes(&t_secp.to_be_bytes());
    let (ed_scalar, negative) = if t_u256 < max_s {
        (t_u256, false)
    } else {
        let (u, borrow) = U256(SECP_N).sub(t_u256);
        if borrow || u.is_zero() || u >= max_s {
            return None;
        }
        let (ed_neg, ed_borrow) = ED_L.sub(u);
        if ed_borrow {
            return None;
        }
        (ed_neg, true)
    };
    if mul_g_ct(t_secp).to_compressed_bytes() != t_secp_bytes {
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

/// Convert a canonical 32-byte big-endian secp256k1 adaptor scalar `t_secp` into its matching
/// cross-curve Ed25519 scalar modulo `ED_L`, accurately mapping negative cross-curve DLEQ
/// witnesses `t_secp = N_secp - u` (`0 < u < 2^250 + 2^192`) to `ED_L - u` instead of
/// `(N_secp - u) mod ED_L`.
pub fn map_secp_adaptor_secret_to_ed_scalar(adaptor_secret_be: &[u8; 32]) -> Option<U256> {
    let mut t_secp = Scalar::from_be_bytes_exact(adaptor_secret_be)?;
    if t_secp.is_zero() {
        return None;
    }
    let mut t_bytes = t_secp.to_be_bytes();
    t_secp.zeroize();
    let t_u256 = U256::from_be_bytes(&t_bytes);
    zeroize_bytes(&mut t_bytes);

    let (max_s, _) = DLEQ_NONCE_LIMIT.add(ADAPTOR_SECRET_LIMIT);
    let ed_scalar = if t_u256 < max_s {
        ed_reduce_mod_l(t_u256)
    } else {
        let (u, borrow) = U256(SECP_N).sub(t_u256);
        if !borrow && !u.is_zero() && u < max_s {
            let u_mod_l = ed_reduce_mod_l(u);
            if u_mod_l.is_zero() {
                return None;
            }
            let (ed_neg, ed_borrow) = ED_L.sub(u_mod_l);
            if ed_borrow {
                return None;
            }
            ed_neg
        } else {
            ed_reduce_mod_l(t_u256)
        }
    };
    if ed_scalar.is_zero() {
        return None;
    }
    Some(ed_scalar)
}

fn random_nonce_250() -> U256 {
    let mut b = [0u8; 32];
    fill_os_random(&mut b);
    b[0] &= 0x03;
    let out = U256::from_be_bytes(&b);
    zeroize_bytes(&mut b);
    out
}

/// Generate a fresh 192-bit cross-curve adaptor secret `t` and `(T_secp_33B, T_ed_32B)`.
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
            let t_secp = mul_g_ct(t.to_secp_scalar()).to_compressed_bytes();
            let t_ed = ed_point_to_bytes(ed_mul_g_ct(t.to_u256()));
            return (t, t_secp, t_ed);
        }
    }
}

/// Cross-curve DLEQ proof (`Mastercoin:CrossCurveDLEQ:v2`) proving `T_secp = t*G_secp` and `T_ed = t*G_ed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossCurveDLEQProof {
    pub rounds: u32,
    pub r_secp: Vec<[u8; 33]>,
    pub r_ed: Vec<[u8; 32]>,
    pub responses: Vec<U256>,
}

impl CrossCurveDLEQProof {
    pub fn challenge_bits(&self, t_secp_bytes: &[u8], t_ed_bytes: &[u8], context: &[u8]) -> Vec<u8> {
        let mut transcript = Vec::new();
        let mut push_field = |field: &[u8]| {
            transcript.extend_from_slice(&(field.len() as u64).to_be_bytes());
            transcript.extend_from_slice(field);
        };
        push_field(b"Mastercoin:CrossCurveDLEQ:v2");
        push_field(context);
        push_field(t_secp_bytes);
        push_field(t_ed_bytes);
        for (rs, re) in self.r_secp.iter().zip(self.r_ed.iter()) {
            push_field(rs);
            push_field(re);
        }
        let digest = sha256(&transcript);
        let nbytes = (self.rounds as usize).div_ceil(8);
        let stream = shake256(&digest, nbytes);
        (0..self.rounds as usize)
            .map(|i| (stream[i >> 3] >> (i & 7)) & 1)
            .collect()
    }
}

fn secp_from_compressed(b: &[u8]) -> Option<AffinePoint> {
    if b.len() != 33 {
        return None;
    }
    let rx: [u8; 32] = b[1..33].try_into().ok()?;
    let pt = AffinePoint::lift_x(&rx)?;
    match b[0] {
        0x02 => Some(pt),
        0x03 => Some(pt.neg()),
        _ => None,
    }
}

/// Prove that `T_secp = t*G_secp` and `T_ed = t*G_ed` share the exact same 192-bit secret `t`.
pub fn prove_cross_curve_dleq(
    t: &AdaptorSecret,
    context: &[u8],
    rounds: u32,
) -> Result<([u8; 33], [u8; 32], CrossCurveDLEQProof), &'static str> {
    if context.is_empty() {
        return Err("DLEQ context must be non-empty");
    }
    if rounds != REQUIRED_DLEQ_ROUNDS {
        return Err("DLEQ rounds is fixed at 128 (prover-chosen rounds rejected)");
    }
    let mut nonces: Vec<U256> = (0..rounds).map(|_| random_nonce_250()).collect();
    let t_u = t.to_u256();
    let t_secp_bytes = mul_g_ct(t.to_secp_scalar()).to_compressed_bytes();
    let t_ed_bytes = ed_point_to_bytes(ed_mul_g_ct(t_u));

    let mut r_secp = Vec::with_capacity(rounds as usize);
    let mut r_ed = Vec::with_capacity(rounds as usize);
    for k in &nonces {
        r_secp.push(mul_g_ct(k.to_secp_scalar().expect("nonce < N")).to_compressed_bytes());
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
        responses.push(ct_select_u256(bits[i] as u64, sum, *k));
    }
    for n in nonces.iter_mut() {
        zeroize_u64s(&mut n.0);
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

/// Verify a `Mastercoin:CrossCurveDLEQ:v2` proof across secp256k1 and Ed25519.
pub fn verify_cross_curve_dleq(
    t_secp_bytes: &[u8],
    t_ed_bytes: &[u8],
    proof: &CrossCurveDLEQProof,
    context: &[u8],
) -> bool {
    if context.is_empty()
        || proof.rounds != REQUIRED_DLEQ_ROUNDS
        || proof.r_secp.len() != REQUIRED_DLEQ_ROUNDS as usize
        || proof.r_ed.len() != REQUIRED_DLEQ_ROUNDS as usize
        || proof.responses.len() != REQUIRED_DLEQ_ROUNDS as usize
    {
        return false;
    }
    let t_secp = match secp_from_compressed(t_secp_bytes) {
        Some(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let t_ed = match ed_bytes_to_point(t_ed_bytes) {
        Ok(p) => p,
        Err(_) => return false,
    };

    let bits = proof.challenge_bits(t_secp_bytes, t_ed_bytes, context);
    let (max_s, _) = DLEQ_NONCE_LIMIT.add(ADAPTOR_SECRET_LIMIT);

    for i in 0..REQUIRED_DLEQ_ROUNDS as usize {
        let s_i = proof.responses[i];
        if s_i >= max_s {
            return false;
        }
        let rs = match secp_from_compressed(&proof.r_secp[i]) {
            Some(p) if p.is_on_curve() => p,
            _ => return false,
        };
        let re = match ed_bytes_to_point(&proof.r_ed[i]) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let s_secp = match s_i.to_secp_scalar() {
            Some(sc) => sc,
            None => return false,
        };
        let lhs_secp = scalar_mul_public(s_secp, AffinePoint::G);
        let lhs_ed = ed_mul_g(s_i);
        let (rhs_secp, rhs_ed) = if bits[i] == 1 {
            (point_add(rs, t_secp), ed_add(re, t_ed))
        } else {
            (rs, re)
        };
        if lhs_secp != rhs_secp || !ed_equal(lhs_ed, rhs_ed) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp340::{bip340_adaptor_complete, bip340_adaptor_presign, bip340_adaptor_preverify};

    #[test]
    fn test_dleq_fixed_128_rounds_and_negative_delta_extraction() {
        assert_eq!(DEFAULT_DLEQ_ROUNDS, 128);
        let (secret, t_secp, t_ed) = generate_adaptor_secret();
        for bad_rounds in [32u32, 64, 127, 129, 256] {
            assert!(prove_cross_curve_dleq(&secret, b"ctx", bad_rounds).is_err());
        }
        let (_, _, proof) = prove_cross_curve_dleq(&secret, b"ctx", DEFAULT_DLEQ_ROUNDS).unwrap();
        assert!(verify_cross_curve_dleq(&t_secp, &t_ed, &proof, b"ctx"));
        let mut bad_p = proof.clone();
        bad_p.rounds = 32;
        bad_p.r_secp.truncate(32);
        bad_p.r_ed.truncate(32);
        bad_p.responses.truncate(32);
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &bad_p, b"ctx"));

        // Negative delta = -1: T_secp = -G_secp, T_ed = -G_ed
        let u = U256::from_u64(1);
        let t_secp_neg_sc = Scalar::ZERO.sub(Scalar::ONE);
        let t_ed_neg_sc = ED_L.sub(u).0;
        let t_secp_neg = mul_g_ct(t_secp_neg_sc).to_compressed_bytes();
        let t_ed_neg = ed_point_to_bytes(ed_mul_g_ct(t_ed_neg_sc));
        let extracted = extract_cross_curve_scalar(t_secp_neg_sc, &t_secp_neg, &t_ed_neg)
            .expect("negative-delta extraction must map N-u to L-u");
        assert!(extracted.negative);
        assert_eq!(extracted.secp, t_secp_neg_sc);
        assert_eq!(extracted.ed, t_ed_neg_sc);
    }

    #[test]
    fn test_ed25519_rejects_mixed_order_point() {
        let t2 = EdPoint {
            x: EdFe::ZERO,
            y: EdFe(ED_P_LIMBS).sub(EdFe::ONE),
            z: EdFe::ONE,
            t: EdFe::ZERO,
        };
        let mixed = ed_add(ed_basepoint(), t2);
        let enc = ed_point_to_bytes(mixed);
        assert!(ed_bytes_to_point(&enc).is_err());
    }

    #[test]
    fn test_bip340_adaptor_rejects_infinity_and_off_curve() {
        let sk = Scalar::from_u64(0x123456789);
        let pk_x = mul_g_ct(sk).x_only_bytes();
        let msg = [0xAAu8; 32];
        let nonce_seed = [0xBBu8; 32];
        assert!(bip340_adaptor_presign(sk, AffinePoint::INFINITY, &msg, &nonce_seed).is_err());
        let t = Scalar::from_u64(777);
        let t_pt = mul_g_ct(t);
        let pre = bip340_adaptor_presign(sk, t_pt, &msg, &nonce_seed).unwrap();
        assert!(!bip340_adaptor_preverify(&pk_x, AffinePoint::INFINITY, &msg, &pre));
        assert!(bip340_adaptor_complete(&pre, t, AffinePoint::INFINITY).is_err());
        assert!(bip340_adaptor_complete(&pre, Scalar::ZERO, t_pt).is_err());
        assert!(bip340_adaptor_complete(&pre, Scalar::from_u64(778), t_pt).is_err());
    }
}
