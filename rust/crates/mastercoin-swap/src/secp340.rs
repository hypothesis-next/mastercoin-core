//! Zero-dependency BIP-340 Schnorr, BIP-341 Taproot tweaks, BIP-340 Adaptor Signatures,
//! and BIP-350 Bech32m P2TR address encoding over secp256k1.
//!
//! Secret scalar multiplications (`mul_g_ct`) use a fixed-256-bit branchless selection
//! loop so secret keys and adaptor nonces never drive secret-dependent control flow.

use mastercoin_wire::hash::sha256;

/// Field prime p = 2^256 - 2^32 - 977 (little-endian u64 limbs).
const P: [u64; 4] = [
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// Group order n (little-endian u64 limbs).
pub const N: [u64; 4] = [
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];

const P_COMPLEMENT: u64 = 0x1_0000_03D1;
const N_COMPLEMENT: [u64; 3] = [0x402D_A173_2FC9_BEBF, 0x4551_2319_50B7_5FC4, 1];

const GX: [u64; 4] = [
    0x59F2_815B_16F8_1798,
    0x029B_FCDB_2DCE_28D9,
    0x55A0_6295_CE87_0B07,
    0x79BE_667E_F9DC_BBAC,
];

const GY: [u64; 4] = [
    0x9C47_D08F_FB10_D4B8,
    0xFD17_B448_A685_5419,
    0x5DA4_FBFC_0E11_08A8,
    0x483A_DA77_26A3_C465,
];

#[inline(always)]
fn ct_select_u64(choice: u64, a: u64, b: u64) -> u64 {
    let mask = 0u64.wrapping_sub(choice & 1);
    (a & mask) | (b & !mask)
}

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

#[inline]
fn sub_u256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let (out, b) = sub_u256_ct(a, b);
    (out, b != 0)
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

fn from_be(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(b[24..32].try_into().unwrap()),
        u64::from_be_bytes(b[16..24].try_into().unwrap()),
        u64::from_be_bytes(b[8..16].try_into().unwrap()),
        u64::from_be_bytes(b[0..8].try_into().unwrap()),
    ]
}

fn to_be(l: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&l[3].to_be_bytes());
    out[8..16].copy_from_slice(&l[2].to_be_bytes());
    out[16..24].copy_from_slice(&l[1].to_be_bytes());
    out[24..32].copy_from_slice(&l[0].to_be_bytes());
    out
}

/// Field element mod p.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fe([u64; 4]);

impl Fe {
    pub const ZERO: Fe = Fe([0, 0, 0, 0]);
    pub const ONE: Fe = Fe([1, 0, 0, 0]);

    pub fn from_be_bytes_exact(b: &[u8; 32]) -> Option<Self> {
        let l = from_be(b);
        if cmp_u256(&l, &P) == std::cmp::Ordering::Less {
            Some(Fe(l))
        } else {
            None
        }
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        to_be(&self.0)
    }

    #[inline(always)]
    pub fn ct_is_zero(self) -> u64 {
        let or_all = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        let nz = (or_all | or_all.wrapping_neg()) >> 63;
        nz ^ 1
    }

    #[inline(always)]
    pub fn ct_eq(self, rhs: Fe) -> u64 {
        let diff = (self.0[0] ^ rhs.0[0])
            | (self.0[1] ^ rhs.0[1])
            | (self.0[2] ^ rhs.0[2])
            | (self.0[3] ^ rhs.0[3]);
        let nz = (diff | diff.wrapping_neg()) >> 63;
        nz ^ 1
    }

    pub fn is_zero(self) -> bool {
        self.ct_is_zero() == 1
    }

    pub fn is_odd(self) -> bool {
        (self.0[0] & 1) == 1
    }

    pub fn add(self, rhs: Fe) -> Fe {
        let (s, c) = add_u256(&self.0, &rhs.0);
        let (r, b) = sub_u256_ct(&s, &P);
        ct_select_fe((c as u64) | (b ^ 1), Fe(r), Fe(s))
    }

    pub fn sub(self, rhs: Fe) -> Fe {
        let (d, b) = sub_u256_ct(&self.0, &rhs.0);
        let (r, _) = add_u256(&d, &P);
        ct_select_fe(b, Fe(r), Fe(d))
    }

    pub fn neg(self) -> Fe {
        let (r, _) = sub_u256_ct(&P, &self.0);
        ct_select_fe(self.ct_is_zero(), Fe::ZERO, Fe(r))
    }

    pub fn mul(self, rhs: Fe) -> Fe {
        let w = mul_u256_wide(&self.0, &rhs.0);
        Self::reduce_wide(&w)
    }

    pub fn sq(self) -> Fe {
        self.mul(self)
    }

    fn reduce_wide(w: &[u64; 8]) -> Fe {
        // w = lo + hi * 2^256 ≡ lo + hi * P_COMPLEMENT (mod p)
        let mut t = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..4 {
            let v = (w[i] as u128) + (w[i + 4] as u128) * (P_COMPLEMENT as u128) + carry;
            t[i] = v as u64;
            carry = v >> 64;
        }
        t[4] = carry as u64;

        let mut out = [0u64; 4];
        let mut c2 = (t[4] as u128) * (P_COMPLEMENT as u128);
        for i in 0..4 {
            let v = (t[i] as u128) + c2;
            out[i] = v as u64;
            c2 = v >> 64;
        }
        if c2 != 0 {
            let extra = (c2 as u64) * P_COMPLEMENT;
            let (s, _) = add_u256(&out, &[extra, 0, 0, 0]);
            out = s;
        }
        if cmp_u256(&out, &P) != std::cmp::Ordering::Less {
            out = sub_u256(&out, &P).0;
        }
        Fe(out)
    }

    pub fn pow_bytes(self, exp_be: &[u8; 32]) -> Fe {
        let mut res = Fe::ONE;
        for &byte in exp_be {
            for bit in (0..8).rev() {
                res = res.sq();
                if ((byte >> bit) & 1) == 1 {
                    res = res.mul(self);
                }
            }
        }
        res
    }

    pub fn inv(self) -> Fe {
        // p - 2
        let exp = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
            0xFF, 0xFF, 0xFC, 0x2D,
        ];
        self.pow_bytes(&exp)
    }

    pub fn sqrt(self) -> Option<Fe> {
        // (p + 1) / 4
        let exp = [
            0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xBF, 0xFF, 0xFF, 0x0C,
        ];
        let r = self.pow_bytes(&exp);
        if r.sq() == self {
            Some(r)
        } else {
            None
        }
    }
}

/// Scalar element mod n.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scalar([u64; 4]);

impl Scalar {
    pub const ZERO: Scalar = Scalar([0, 0, 0, 0]);
    pub const ONE: Scalar = Scalar([1, 0, 0, 0]);

    pub fn from_u64(v: u64) -> Self {
        Scalar([v, 0, 0, 0])
    }

    #[inline(never)]
    pub fn zeroize(&mut self) {
        for w in self.0.iter_mut() {
            unsafe { core::ptr::write_volatile(w, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    pub fn from_be_bytes_exact(b: &[u8; 32]) -> Option<Self> {
        let l = from_be(b);
        if cmp_u256(&l, &N) == std::cmp::Ordering::Less {
            Some(Scalar(l))
        } else {
            None
        }
    }

    pub fn from_be_bytes_mod_n(b: &[u8; 32]) -> Self {
        let mut l = from_be(b);
        if cmp_u256(&l, &N) != std::cmp::Ordering::Less {
            l = sub_u256(&l, &N).0;
        }
        Scalar(l)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        to_be(&self.0)
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn add(self, rhs: Scalar) -> Scalar {
        let (s, c) = add_u256(&self.0, &rhs.0);
        if c || cmp_u256(&s, &N) != std::cmp::Ordering::Less {
            Scalar(sub_u256(&s, &N).0)
        } else {
            Scalar(s)
        }
    }

    pub fn sub(self, rhs: Scalar) -> Scalar {
        let (d, b) = sub_u256(&self.0, &rhs.0);
        if b {
            Scalar(add_u256(&d, &N).0)
        } else {
            Scalar(d)
        }
    }

    pub fn neg(self) -> Scalar {
        if self.is_zero() {
            Scalar::ZERO
        } else {
            Scalar(sub_u256(&N, &self.0).0)
        }
    }

    pub fn mul(self, rhs: Scalar) -> Scalar {
        let w = mul_u256_wide(&self.0, &rhs.0);
        Self::reduce_wide(&w)
    }

    fn reduce_wide(w: &[u64; 8]) -> Scalar {
        // Reduce 512-bit product mod N using 2^256 ≡ N_COMPLEMENT (mod N)
        let mut acc = [0u64; 7];
        for i in 0..4 {
            acc[i] = w[i];
        }
        for i in 0..4 {
            let hi = w[i + 4] as u128;
            let mut carry = 0u128;
            for j in 0..3 {
                let prod = hi * (N_COMPLEMENT[j] as u128) + (acc[i + j] as u128) + carry;
                acc[i + j] = prod as u64;
                carry = prod >> 64;
            }
            let mut k = i + 3;
            while carry > 0 {
                let sum = (acc[k] as u128) + carry;
                acc[k] = sum as u64;
                carry = sum >> 64;
                k += 1;
            }
        }
        // Second pass for limbs 4..7
        let mut out = [acc[0], acc[1], acc[2], acc[3]];
        let mut top = [acc[4], acc[5], acc[6]];
        while top != [0, 0, 0] {
            let mut next_top = [0u64; 3];
            for i in 0..3 {
                let hi = top[i] as u128;
                if hi == 0 {
                    continue;
                }
                let mut carry = 0u128;
                for j in 0..3 {
                    let idx = i + j;
                    if idx < 4 {
                        let prod = hi * (N_COMPLEMENT[j] as u128) + (out[idx] as u128) + carry;
                        out[idx] = prod as u64;
                        carry = prod >> 64;
                    } else {
                        let prod =
                            hi * (N_COMPLEMENT[j] as u128) + (next_top[idx - 4] as u128) + carry;
                        next_top[idx - 4] = prod as u64;
                        carry = prod >> 64;
                    }
                }
                let mut k = i + 3;
                while carry > 0 {
                    if k < 4 {
                        let s = (out[k] as u128) + carry;
                        out[k] = s as u64;
                        carry = s >> 64;
                    } else {
                        let s = (next_top[k - 4] as u128) + carry;
                        next_top[k - 4] = s as u64;
                        carry = s >> 64;
                    }
                    k += 1;
                }
            }
            top = next_top;
        }
        while cmp_u256(&out, &N) != std::cmp::Ordering::Less {
            out = sub_u256(&out, &N).0;
        }
        Scalar(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AffinePoint {
    pub x: Fe,
    pub y: Fe,
    pub infinity: bool,
}

#[derive(Clone, Copy, Debug)]
struct JacPoint {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl JacPoint {
    const INFINITY: JacPoint = JacPoint {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    fn double(self) -> JacPoint {
        if self.z.is_zero() || self.y.is_zero() {
            return JacPoint::INFINITY;
        }
        let y2 = self.y.sq();
        let s = self.x.mul(y2);
        let s2 = s.add(s);
        let s4 = s2.add(s2);
        let x2 = self.x.sq();
        let m = x2.add(x2).add(x2);
        let x3 = m.sq().sub(s4.add(s4));
        let y4 = y2.sq();
        let y4_2 = y4.add(y4);
        let y4_4 = y4_2.add(y4_2);
        let y4_8 = y4_4.add(y4_4);
        let y3 = m.mul(s4.sub(x3)).sub(y4_8);
        let z3 = self.y.mul(self.z);
        let z3 = z3.add(z3);
        JacPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(self, rhs: JacPoint) -> JacPoint {
        if self.z.is_zero() {
            return rhs;
        }
        if rhs.z.is_zero() {
            return self;
        }
        let z1z1 = self.z.sq();
        let z2z2 = rhs.z.sq();
        let u1 = self.x.mul(z2z2);
        let u2 = rhs.x.mul(z1z1);
        let s1 = self.y.mul(rhs.z).mul(z2z2);
        let s2 = rhs.y.mul(self.z).mul(z1z1);
        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            } else {
                return JacPoint::INFINITY;
            }
        }
        let h = u2.sub(u1);
        let r = s2.sub(s1);
        let hh = h.sq();
        let hhh = h.mul(hh);
        let v = u1.mul(hh);
        let x3 = r.sq().sub(hhh).sub(v.add(v));
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(hhh));
        let z3 = self.z.mul(rhs.z).mul(h);
        JacPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn double_ct(self) -> JacPoint {
        let y_sq = self.y.sq();
        let s = self.x.mul(y_sq);
        let s2 = s.add(s);
        let s4 = s2.add(s2);
        let x_sq = self.x.sq();
        let m = x_sq.add(x_sq).add(x_sq);
        let x3 = m.sq().sub(s4.add(s4));
        let y4 = y_sq.sq();
        let y4_2 = y4.add(y4);
        let y4_4 = y4_2.add(y4_2);
        let y4_8 = y4_4.add(y4_4);
        let y3 = m.mul(s4.sub(x3)).sub(y4_8);
        let z3 = self.y.mul(self.z);
        let z3 = z3.add(z3);
        let res = JacPoint {
            x: x3,
            y: y3,
            z: z3,
        };
        let is_inf = self.z.ct_is_zero() | self.y.ct_is_zero();
        ct_select_jac(is_inf, JacPoint::INFINITY, res)
    }

    fn add_ct(self, rhs: JacPoint) -> JacPoint {
        let z1_zero = self.z.ct_is_zero();
        let z2_zero = rhs.z.ct_is_zero();
        let z1z1 = self.z.sq();
        let z2z2 = rhs.z.sq();
        let u1 = self.x.mul(z2z2);
        let u2 = rhs.x.mul(z1z1);
        let s1 = self.y.mul(rhs.z).mul(z2z2);
        let s2 = rhs.y.mul(self.z).mul(z1z1);
        let h = u2.sub(u1);
        let r = s2.sub(s1);
        let hh = h.sq();
        let hhh = h.mul(hh);
        let v = u1.mul(hh);
        let x3 = r.sq().sub(hhh).sub(v.add(v));
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(hhh));
        let z3 = self.z.mul(rhs.z).mul(h);
        let general = JacPoint {
            x: x3,
            y: y3,
            z: z3,
        };
        let doubled = self.double_ct();
        let u_eq = u1.ct_eq(u2);
        let s_eq = s1.ct_eq(s2);
        let eq_case = ct_select_jac(s_eq, doubled, JacPoint::INFINITY);
        let mut out = ct_select_jac(u_eq, eq_case, general);
        out = ct_select_jac(z2_zero, self, out);
        out = ct_select_jac(z1_zero, rhs, out);
        out
    }

    fn to_affine(self) -> AffinePoint {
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
}

fn ct_select_fe(choice: u64, a: Fe, b: Fe) -> Fe {
    Fe([
        ct_select_u64(choice, a.0[0], b.0[0]),
        ct_select_u64(choice, a.0[1], b.0[1]),
        ct_select_u64(choice, a.0[2], b.0[2]),
        ct_select_u64(choice, a.0[3], b.0[3]),
    ])
}

fn ct_select_jac(choice: u64, a: JacPoint, b: JacPoint) -> JacPoint {
    JacPoint {
        x: ct_select_fe(choice, a.x, b.x),
        y: ct_select_fe(choice, a.y, b.y),
        z: ct_select_fe(choice, a.z, b.z),
    }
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
        let rhs = self.x.sq().mul(self.x).add(Fe([7, 0, 0, 0]));
        lhs == rhs
    }

    fn to_jac(self) -> JacPoint {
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

    pub fn is_odd_y(self) -> bool {
        !self.infinity && self.y.is_odd()
    }

    pub fn neg(self) -> AffinePoint {
        if self.infinity {
            self
        } else {
            AffinePoint {
                x: self.x,
                y: self.y.neg(),
                infinity: false,
            }
        }
    }

    pub fn x_only_bytes(self) -> [u8; 32] {
        self.x.to_be_bytes()
    }

    pub fn to_compressed_bytes(self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = if self.y.is_odd() { 0x03 } else { 0x02 };
        out[1..33].copy_from_slice(&self.x.to_be_bytes());
        out
    }

    /// BIP-340 `lift_x`: recover the unique curve point with x-coordinate `x_bytes` and even y.
    pub fn lift_x(x_bytes: &[u8; 32]) -> Option<AffinePoint> {
        let x = Fe::from_be_bytes_exact(x_bytes)?;
        let y2 = x.sq().mul(x).add(Fe([7, 0, 0, 0]));
        let y = y2.sqrt()?;
        let y_even = if y.is_odd() { y.neg() } else { y };
        Some(AffinePoint {
            x,
            y: y_even,
            infinity: false,
        })
    }
}

pub fn point_add(a: AffinePoint, b: AffinePoint) -> AffinePoint {
    a.to_jac().add(b.to_jac()).to_affine()
}

/// Branchless constant-time basepoint multiplication for secret keys/nonces.
pub fn mul_g_ct(k: Scalar) -> AffinePoint {
    let mut acc = JacPoint::INFINITY;
    let mut cur = AffinePoint::G.to_jac();
    for &limb in k.0.iter() {
        for bit in 0..64 {
            let b = (limb >> bit) & 1;
            let added = acc.add_ct(cur);
            acc = ct_select_jac(b, added, acc);
            cur = cur.double_ct();
        }
    }
    acc.to_affine()
}

/// Variable-time scalar multiplication (public points only, e.g. verification).
pub fn scalar_mul_public(k: Scalar, p: AffinePoint) -> AffinePoint {
    if k.is_zero() || p.infinity {
        return AffinePoint::INFINITY;
    }
    let mut acc = JacPoint::INFINITY;
    let mut cur = p.to_jac();
    for &limb in k.0.iter() {
        let mut w = limb;
        for _ in 0..64 {
            if (w & 1) == 1 {
                acc = acc.add(cur);
            }
            cur = cur.double();
            w >>= 1;
        }
    }
    acc.to_affine()
}

// ---------------------------------------------------------------------------
// BIP-340 Tagged Hashes & BIP-341 Taproot Tweak
// ---------------------------------------------------------------------------
pub fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let tag_hash = sha256(tag);
    let mut buf = Vec::with_capacity(64 + parts.iter().map(|p| p.len()).sum::<usize>());
    buf.extend_from_slice(&tag_hash);
    buf.extend_from_slice(&tag_hash);
    for p in parts {
        buf.extend_from_slice(p);
    }
    sha256(&buf)
}

/// Compute BIP-341 TapLeaf hash for leaf version 0xc0 (Tapscript).
pub fn tapleaf_hash(script: &[u8]) -> [u8; 32] {
    let mut cs = Vec::new();
    let len = script.len();
    if len < 0xfd {
        cs.push(len as u8);
    } else if len <= 0xffff {
        cs.push(0xfd);
        cs.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        cs.push(0xfe);
        cs.extend_from_slice(&(len as u32).to_le_bytes());
    }
    tagged_hash(b"TapLeaf", &[&[0xc0u8], &cs, script])
}

/// Compute BIP-341 Taproot tweaked output key `Q = lift_x(internal_xonly) + H_TapTweak(P_x || root)*G`.
/// Returns `(Q, tweak_scalar, output_parity_is_odd)`.
pub fn taproot_tweak_pubkey(
    internal_xonly: &[u8; 32],
    merkle_root: Option<&[u8; 32]>,
) -> Result<(AffinePoint, Scalar, bool), String> {
    let p = AffinePoint::lift_x(internal_xonly).ok_or("invalid internal x-only pubkey")?;
    let tweak_hash = match merkle_root {
        Some(r) => tagged_hash(b"TapTweak", &[internal_xonly, r]),
        None => tagged_hash(b"TapTweak", &[internal_xonly]),
    };
    let t = Scalar::from_be_bytes_exact(&tweak_hash).ok_or("tweak >= N")?;
    let q = point_add(p, mul_g_ct(t));
    if q.infinity {
        return Err("tweaked output key is infinity".to_string());
    }
    Ok((q, t, q.is_odd_y()))
}

/// Tweak a secret key `sk` (corresponding to `internal_xonly`) for BIP-341 key-path spending.
/// Returns the even-y normalized tweaked secret key `q` such that `mul_g_ct(q)` has even y
/// and `x_only == Q_x`.
pub fn taproot_tweak_seckey(
    internal_sk: Scalar,
    merkle_root: Option<&[u8; 32]>,
) -> Result<(Scalar, [u8; 32]), String> {
    let p = mul_g_ct(internal_sk);
    if p.infinity {
        return Err("zero secret key".to_string());
    }
    let sk_even = if p.is_odd_y() {
        internal_sk.neg()
    } else {
        internal_sk
    };
    let p_x = p.x_only_bytes();
    let (q_pt, tweak, odd_y) = taproot_tweak_pubkey(&p_x, merkle_root)?;
    let q_sk = sk_even.add(tweak);
    let q_sk_even = if odd_y { q_sk.neg() } else { q_sk };
    Ok((q_sk_even, q_pt.x_only_bytes()))
}

// ---------------------------------------------------------------------------
// BIP-340 Schnorr Sign / Verify & BIP-340 Adaptor Signatures
// ---------------------------------------------------------------------------

/// Produce a standard 64-byte BIP-340 Schnorr signature for `msg` under secret key `sk`.
pub fn bip340_sign(sk: Scalar, msg: &[u8; 32], aux_rand: &[u8; 32]) -> Result<[u8; 64], String> {
    if sk.is_zero() {
        return Err("zero secret key".to_string());
    }
    let p = mul_g_ct(sk);
    let d = if p.is_odd_y() { sk.neg() } else { sk };
    let pk_x = p.x_only_bytes();

    // t = d XOR tagged_hash("BIP0340/aux", aux_rand)
    let aux_hash = tagged_hash(b"BIP0340/aux", &[aux_rand]);
    let d_bytes = d.to_be_bytes();
    let mut masked = [0u8; 32];
    for i in 0..32 {
        masked[i] = d_bytes[i] ^ aux_hash[i];
    }
    let k_hash = tagged_hash(b"BIP0340/nonce", &[&masked, &pk_x, msg]);
    let k0 = Scalar::from_be_bytes_mod_n(&k_hash);
    if k0.is_zero() {
        return Err("zero nonce".to_string());
    }
    let r_pt = mul_g_ct(k0);
    let k = if r_pt.is_odd_y() { k0.neg() } else { k0 };
    let r_x = r_pt.x_only_bytes();
    let e_hash = tagged_hash(b"BIP0340/challenge", &[&r_x, &pk_x, msg]);
    let e = Scalar::from_be_bytes_mod_n(&e_hash);
    let s = k.add(e.mul(d));

    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_x);
    sig[32..64].copy_from_slice(&s.to_be_bytes());
    Ok(sig)
}

pub fn bip340_verify(pk_xonly: &[u8; 32], msg: &[u8; 32], sig: &[u8; 64]) -> bool {
    let p = match AffinePoint::lift_x(pk_xonly) {
        Some(pt) => pt,
        None => return false,
    };
    let rx: [u8; 32] = sig[0..32].try_into().unwrap();
    let s_bytes: [u8; 32] = sig[32..64].try_into().unwrap();
    let r_fe = match Fe::from_be_bytes_exact(&rx) {
        Some(f) => f,
        None => return false,
    };
    let s = match Scalar::from_be_bytes_exact(&s_bytes) {
        Some(sc) => sc,
        None => return false,
    };
    let e_hash = tagged_hash(b"BIP0340/challenge", &[&rx, pk_xonly, msg]);
    let e = Scalar::from_be_bytes_mod_n(&e_hash);

    // R = s*G - e*P must have even y and x == rx
    let r_pt = point_add(
        scalar_mul_public(s, AffinePoint::G),
        scalar_mul_public(e, p).neg(),
    );
    !r_pt.infinity && !r_pt.is_odd_y() && r_pt.x == r_fe
}

/// BIP-340 Schnorr adaptor pre-signature locked to adaptor point `T = t * G`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bip340AdaptorPreSig {
    /// Nonce commitment `R = k * G` (33-byte compressed so verifier checks `R + T` parity).
    pub r_compressed: [u8; 33],
    /// Pre-signature scalar `s_hat` such that completing with `t` yields a valid BIP-340 sig.
    pub s_hat: [u8; 32],
    /// True iff `R + T` had odd y, so completion subtracts `t` (`s = s_hat - t mod n`)
    /// to yield `-(R + T)` with even y.
    pub negated_t: bool,
}

/// Produce a BIP-340 adaptor pre-signature for `msg` under even-y secret key `sk` locked to `t_pt`.
pub fn bip340_adaptor_presign(
    sk: Scalar,
    t_pt: AffinePoint,
    msg: &[u8; 32],
    nonce_seed: &[u8; 32],
) -> Result<Bip340AdaptorPreSig, String> {
    if sk.is_zero() || !t_pt.is_on_curve() {
        return Err("invalid sk or adaptor point".to_string());
    }
    let p = mul_g_ct(sk);
    let d = if p.is_odd_y() { sk.neg() } else { sk };
    let pk_x = p.x_only_bytes();

    // Deterministic nonce k = H_BIP0340/nonce(nonce_seed || d || pk_x || msg || T)
    let k_hash = tagged_hash(
        b"BIP0340/nonce",
        &[nonce_seed, &d.to_be_bytes(), &pk_x, msg, &t_pt.to_compressed_bytes()],
    );
    let k = Scalar::from_be_bytes_mod_n(&k_hash);
    if k.is_zero() {
        return Err("zero nonce".to_string());
    }
    let r_pt = mul_g_ct(k);
    let r_eff = point_add(r_pt, t_pt);
    if r_eff.infinity {
        return Err("R + T is infinity".to_string());
    }
    let negated_t = r_eff.is_odd_y();
    let k_adj = if negated_t { k.neg() } else { k };
    let r_eff_x = r_eff.x_only_bytes();
    let e_hash = tagged_hash(b"BIP0340/challenge", &[&r_eff_x, &pk_x, msg]);
    let e = Scalar::from_be_bytes_mod_n(&e_hash);

    // s_hat = k_adj + e * d (mod n)
    let s_hat = k_adj.add(e.mul(d));
    Ok(Bip340AdaptorPreSig {
        r_compressed: r_pt.to_compressed_bytes(),
        s_hat: s_hat.to_be_bytes(),
        negated_t,
    })
}

/// Verify a BIP-340 adaptor pre-signature before locking counterparty funds.
pub fn bip340_adaptor_preverify(
    pk_xonly: &[u8; 32],
    t_pt: AffinePoint,
    msg: &[u8; 32],
    pre: &Bip340AdaptorPreSig,
) -> bool {
    if !t_pt.is_on_curve() {
        return false;
    }
    let p = match AffinePoint::lift_x(pk_xonly) {
        Some(pt) => pt,
        None => return false,
    };
    let rx: [u8; 32] = pre.r_compressed[1..33].try_into().unwrap();
    let mut r_pt = match AffinePoint::lift_x(&rx) {
        Some(pt) => pt,
        None => return false,
    };
    if pre.r_compressed[0] == 0x03 {
        r_pt = r_pt.neg();
    } else if pre.r_compressed[0] != 0x02 {
        return false;
    }
    let r_eff = point_add(r_pt, t_pt);
    if r_eff.infinity || r_eff.is_odd_y() != pre.negated_t {
        return false;
    }
    let s_hat = match Scalar::from_be_bytes_exact(&pre.s_hat) {
        Some(sc) => sc,
        None => return false,
    };
    let r_eff_x = r_eff.x_only_bytes();
    let e_hash = tagged_hash(b"BIP0340/challenge", &[&r_eff_x, pk_xonly, msg]);
    let e = Scalar::from_be_bytes_mod_n(&e_hash);

    // Check s_hat*G - e*P == R_adj (where R_adj = -R if negated_t else R)
    let expected_r = if pre.negated_t { r_pt.neg() } else { r_pt };
    let lhs = point_add(
        scalar_mul_public(s_hat, AffinePoint::G),
        scalar_mul_public(e, p).neg(),
    );
    lhs == expected_r
}

/// Complete a BIP-340 adaptor pre-signature with adaptor secret `t` -> 64-byte valid BIP-340 signature.
pub fn bip340_adaptor_complete(
    pre: &Bip340AdaptorPreSig,
    t: Scalar,
    t_pt: AffinePoint,
) -> Result<[u8; 64], String> {
    if t.is_zero() || !t_pt.is_on_curve() {
        return Err("invalid adaptor secret or adaptor point".to_string());
    }
    if mul_g_ct(t) != t_pt {
        return Err("adaptor secret does not match adaptor point".to_string());
    }
    let rx: [u8; 32] = pre.r_compressed[1..33].try_into().unwrap();
    let mut r_pt = AffinePoint::lift_x(&rx).ok_or("invalid R in pre-sig")?;
    if pre.r_compressed[0] == 0x03 {
        r_pt = r_pt.neg();
    } else if pre.r_compressed[0] != 0x02 {
        return Err("invalid R prefix in pre-sig".to_string());
    }
    let r_eff = point_add(r_pt, t_pt);
    if !r_eff.is_on_curve() {
        return Err("R + T is infinity".to_string());
    }
    let s_hat = Scalar::from_be_bytes_exact(&pre.s_hat).ok_or("invalid s_hat")?;
    let s_final = if pre.negated_t {
        s_hat.sub(t)
    } else {
        s_hat.add(t)
    };
    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_eff.x_only_bytes());
    sig[32..64].copy_from_slice(&s_final.to_be_bytes());
    Ok(sig)
}

/// Extract the adaptor secret `t` from `(pre_sig, completed_bip340_sig)`.
pub fn bip340_adaptor_extract(
    pre: &Bip340AdaptorPreSig,
    completed_sig: &[u8; 64],
) -> Result<Scalar, String> {
    let s_hat = Scalar::from_be_bytes_exact(&pre.s_hat).ok_or("invalid s_hat")?;
    let s_bytes: [u8; 32] = completed_sig[32..64].try_into().unwrap();
    let s = Scalar::from_be_bytes_exact(&s_bytes).ok_or("invalid s in sig")?;
    Ok(if pre.negated_t {
        s_hat.sub(s)
    } else {
        s.sub(s_hat)
    })
}

// ---------------------------------------------------------------------------
// BIP-350 Bech32m Encoding for P2TR (Witness v1, `bc1p...` / `tb1p...` / `bcrt1p...`)
// ---------------------------------------------------------------------------
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        v.push(b >> 5);
    }
    v.push(0);
    for b in hrp.bytes() {
        v.push(b & 31);
    }
    v
}

/// Encode a 32-byte x-only Taproot output key as a BIP-350 Bech32m P2TR address.
pub fn encode_bech32m_p2tr(hrp: &str, xonly_q: &[u8; 32]) -> String {
    let mut data = Vec::with_capacity(53);
    data.push(1u8); // witness version 1 (Taproot)
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &b in xonly_q {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }

    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32M_CONST;
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in data {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        let c = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[c] as char);
    }
    out
}
