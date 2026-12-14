//! Zero-dependency 64-bit Bulletproofs range proof over secp256k1.
//!
//! Implements Bünz et al. (2018) single-value range proof (n = 64 bits, 6 IPA rounds)
//! for Pedersen commitments C = v*H + r*G.
//!
//! Proof size: 688 bytes (4 points A,S,T1,T2 + 12 IPA points L,R + 5 scalars),
//! compared to 5,162 bytes for the 40-bit AOS bit-decomposition range proof (~7.5x smaller
//! while upgrading from 40-bit to full 64-bit range, still with zero trusted setup).

use crate::secp256k1::{
    ct_select_scalar, generator_h, hash_scalar, hash_to_curve, mul_g, mul_g_ct, point_add,
    point_add_ct, random_scalar_from_urandom, scalar_mul, scalar_mul_ct, zeroize_u64s,
    AffinePoint, JacPoint, Scalar,
};
use std::sync::OnceLock;

pub const BP_BITS: usize = 64;
pub const BP_LOG2: usize = 6; // log2(64)

fn bp_generators() -> &'static ([AffinePoint; BP_BITS], [AffinePoint; BP_BITS]) {
    static GENS: OnceLock<([AffinePoint; BP_BITS], [AffinePoint; BP_BITS])> = OnceLock::new();
    GENS.get_or_init(|| {
        let mut gs = [AffinePoint::INFINITY; BP_BITS];
        let mut hs = [AffinePoint::INFINITY; BP_BITS];
        for i in 0..BP_BITS {
            let idx = (i as u32).to_be_bytes();
            gs[i] = hash_to_curve(b"Mastercoin:BP:G:v1", &idx);
            hs[i] = hash_to_curve(b"Mastercoin:BP:H:v1", &idx);
        }
        (gs, hs)
    })
}

fn inner_product(a: &[Scalar], b: &[Scalar]) -> Scalar {
    let mut acc = Scalar::ZERO;
    for (x, y) in a.iter().zip(b.iter()) {
        acc = acc.add(x.mul(*y));
    }
    acc
}

fn msm(scalars: &[Scalar], points: &[AffinePoint]) -> AffinePoint {
    let mut acc = JacPoint::INFINITY;
    for (&s, &p) in scalars.iter().zip(points.iter()) {
        if !s.is_zero() && !p.infinity {
            acc = acc.add(scalar_mul(s, p).to_jac());
        }
    }
    acc.to_affine()
}

/// Hardened MSM for secret scalar vectors (prover side only): no
/// zero-skip, every term goes through the fixed-ladder `scalar_mul_ct`,
/// branchless `to_jac_ct`, complete `JacPoint::add_ct`, and `to_affine_ct`.
fn msm_ct(scalars: &[Scalar], points: &[AffinePoint]) -> AffinePoint {
    let mut acc = JacPoint::INFINITY;
    for (&s, &p) in scalars.iter().zip(points.iter()) {
        acc = acc.add_ct(scalar_mul_ct(s, p).to_jac_ct());
    }
    acc.to_affine_ct()
}

#[derive(Clone, Debug)]
pub struct BulletproofRangeProof {
    pub a_pt: [u8; 33],
    pub s_pt: [u8; 33],
    pub t1_pt: [u8; 33],
    pub t2_pt: [u8; 33],
    pub tau_x: Scalar,
    pub mu: Scalar,
    pub t_hat: Scalar,
    pub l_vec: [[u8; 33]; BP_LOG2],
    pub r_vec: [[u8; 33]; BP_LOG2],
    pub ipa_a: Scalar,
    pub ipa_b: Scalar,
}

impl BulletproofRangeProof {
    pub const BYTE_LEN: usize = 4 * 33 + 3 * 32 + 2 * BP_LOG2 * 33 + 2 * 32; // 688 bytes

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_LEN);
        out.extend_from_slice(&self.a_pt);
        out.extend_from_slice(&self.s_pt);
        out.extend_from_slice(&self.t1_pt);
        out.extend_from_slice(&self.t2_pt);
        out.extend_from_slice(&self.tau_x.to_be_bytes());
        out.extend_from_slice(&self.mu.to_be_bytes());
        out.extend_from_slice(&self.t_hat.to_be_bytes());
        for l in &self.l_vec {
            out.extend_from_slice(l);
        }
        for r in &self.r_vec {
            out.extend_from_slice(r);
        }
        out.extend_from_slice(&self.ipa_a.to_be_bytes());
        out.extend_from_slice(&self.ipa_b.to_be_bytes());
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        if data.len() != Self::BYTE_LEN {
            return Err(format!(
                "invalid bulletproof length: expected {}, got {}",
                Self::BYTE_LEN,
                data.len()
            ));
        }
        let mut pos = 0usize;
        let read_33 = |p: &mut usize| -> [u8; 33] {
            let arr: [u8; 33] = data[*p..*p + 33].try_into().unwrap();
            *p += 33;
            arr
        };
        let read_sc = |p: &mut usize| -> Result<Scalar, String> {
            let arr: [u8; 32] = data[*p..*p + 32].try_into().unwrap();
            *p += 32;
            Scalar::from_be_bytes_exact(&arr).ok_or_else(|| "bulletproof scalar >= N".to_string())
        };
        let a_pt = read_33(&mut pos);
        let s_pt = read_33(&mut pos);
        let t1_pt = read_33(&mut pos);
        let t2_pt = read_33(&mut pos);
        let tau_x = read_sc(&mut pos)?;
        let mu = read_sc(&mut pos)?;
        let t_hat = read_sc(&mut pos)?;
        let mut l_vec = [[0u8; 33]; BP_LOG2];
        for l in &mut l_vec {
            *l = read_33(&mut pos);
        }
        let mut r_vec = [[0u8; 33]; BP_LOG2];
        for r in &mut r_vec {
            *r = read_33(&mut pos);
        }
        let ipa_a = read_sc(&mut pos)?;
        let ipa_b = read_sc(&mut pos)?;
        Ok(BulletproofRangeProof {
            a_pt,
            s_pt,
            t1_pt,
            t2_pt,
            tau_x,
            mu,
            t_hat,
            l_vec,
            r_vec,
            ipa_a,
            ipa_b,
        })
    }
}

pub fn prove_bulletproof_64(value: u64, gamma: Scalar, context: &[u8]) -> BulletproofRangeProof {
    prove_bulletproof_64_with_base(value, gamma, generator_h(), context)
}

pub fn prove_bulletproof_64_with_base(
    value: u64,
    mut gamma: Scalar,
    h_val: AffinePoint,
    context: &[u8],
) -> BulletproofRangeProof {
    let (g_vec_arr, h_vec_arr) = bp_generators();
    let v_commit = point_add_ct(scalar_mul_ct(Scalar::from_u64(value), h_val), mul_g_ct(gamma));
    let v_bytes = v_commit.to_bytes();
    let h_val_bytes = h_val.to_bytes();

    // 1. Branchless bit decomposition a_L, a_R = a_L - 1
    let mut a_l = [Scalar::ZERO; BP_BITS];
    let mut a_r = [Scalar::ZERO; BP_BITS];
    let neg_one = Scalar::ZERO.sub(Scalar::ONE);
    for i in 0..BP_BITS {
        let bit = (value >> i) & 1;
        a_l[i] = ct_select_scalar(bit, Scalar::ONE, Scalar::ZERO);
        a_r[i] = ct_select_scalar(bit, Scalar::ZERO, neg_one);
    }

    let mut alpha = random_scalar_from_urandom();
    let mut rho = random_scalar_from_urandom();
    let mut s_l = [Scalar::ZERO; BP_BITS];
    let mut s_r = [Scalar::ZERO; BP_BITS];
    for i in 0..BP_BITS {
        s_l[i] = random_scalar_from_urandom();
        s_r[i] = random_scalar_from_urandom();
    }

    // a_L/a_R/s_L/s_R are secret vectors (value bits and blindings): the
    // commitments to them are computed with the constant-time MSM.
    let a_pt = point_add_ct(
        mul_g_ct(alpha),
        point_add_ct(msm_ct(&a_l, g_vec_arr), msm_ct(&a_r, h_vec_arr)),
    );
    let s_pt = point_add_ct(
        mul_g_ct(rho),
        point_add_ct(msm_ct(&s_l, g_vec_arr), msm_ct(&s_r, h_vec_arr)),
    );
    let a_bytes = a_pt.to_bytes();
    let s_bytes = s_pt.to_bytes();

    // 2. Fiat-Shamir challenges y, z
    let y = hash_scalar(
        b"Mastercoin:BP:y:v1",
        &[context, &h_val_bytes, &v_bytes, &a_bytes, &s_bytes],
    );
    let z = hash_scalar(
        b"Mastercoin:BP:z:v1",
        &[
            context,
            &h_val_bytes,
            &v_bytes,
            &a_bytes,
            &s_bytes,
            &y.to_be_bytes(),
        ],
    );
    let z_sq = z.mul(z);

    // Powers of y and 2
    let mut y_pows = [Scalar::ONE; BP_BITS];
    let mut two_pows = [Scalar::ONE; BP_BITS];
    for i in 1..BP_BITS {
        y_pows[i] = y_pows[i - 1].mul(y);
        two_pows[i] = two_pows[i - 1].add(two_pows[i - 1]);
    }

    // l(X) = l0 + l1 * X, r(X) = r0 + r1 * X
    let mut l0 = [Scalar::ZERO; BP_BITS];
    let mut r0 = [Scalar::ZERO; BP_BITS];
    let mut r1 = [Scalar::ZERO; BP_BITS];
    for i in 0..BP_BITS {
        l0[i] = a_l[i].sub(z);
        r0[i] = y_pows[i].mul(a_r[i].add(z)).add(z_sq.mul(two_pows[i]));
        r1[i] = y_pows[i].mul(s_r[i]);
    }

    let mut t1 = inner_product(&l0, &r1).add(inner_product(&s_l, &r0));
    let mut t2 = inner_product(&s_l, &r1);

    let mut tau1 = random_scalar_from_urandom();
    let mut tau2 = random_scalar_from_urandom();
    let t1_pt = point_add_ct(scalar_mul_ct(t1, h_val), mul_g_ct(tau1));
    let t2_pt = point_add_ct(scalar_mul_ct(t2, h_val), mul_g_ct(tau2));
    let t1_bytes = t1_pt.to_bytes();
    let t2_bytes = t2_pt.to_bytes();

    // 3. Challenge x
    let x = hash_scalar(
        b"Mastercoin:BP:x:v1",
        &[
            context,
            &h_val_bytes,
            &v_bytes,
            &a_bytes,
            &s_bytes,
            &y.to_be_bytes(),
            &z.to_be_bytes(),
            &t1_bytes,
            &t2_bytes,
        ],
    );
    let x_sq = x.mul(x);

    let mut l_vec_s = vec![Scalar::ZERO; BP_BITS];
    let mut r_vec_s = vec![Scalar::ZERO; BP_BITS];
    for i in 0..BP_BITS {
        l_vec_s[i] = l0[i].add(s_l[i].mul(x));
        r_vec_s[i] = r0[i].add(r1[i].mul(x));
    }
    let t_hat = inner_product(&l_vec_s, &r_vec_s);
    let tau_x = tau2.mul(x_sq).add(tau1.mul(x)).add(z_sq.mul(gamma));
    let mu = alpha.add(rho.mul(x));

    // 4. Inner-Product Argument (6 rounds of halving)
    let u_chal = hash_scalar(
        b"Mastercoin:BP:u:v1",
        &[
            context,
            &x.to_be_bytes(),
            &t_hat.to_be_bytes(),
            &tau_x.to_be_bytes(),
            &mu.to_be_bytes(),
        ],
    );
    let u_pt = scalar_mul(u_chal, generator_h());

    let y_inv = y.inv();
    let mut y_inv_pow = Scalar::ONE;
    let mut g_ipa: Vec<AffinePoint> = g_vec_arr.to_vec();
    let mut h_ipa: Vec<AffinePoint> = Vec::with_capacity(BP_BITS);
    for i in 0..BP_BITS {
        h_ipa.push(scalar_mul(y_inv_pow, h_vec_arr[i]));
        y_inv_pow = y_inv_pow.mul(y_inv);
    }

    let mut a_ipa = l_vec_s;
    let mut b_ipa = r_vec_s;
    let mut l_pts = [[0u8; 33]; BP_LOG2];
    let mut r_pts = [[0u8; 33]; BP_LOG2];
    let mut transcript_x = u_chal;

    for round in 0..BP_LOG2 {
        let half = a_ipa.len() / 2;
        let (a_lo, a_hi) = a_ipa.split_at(half);
        let (b_lo, b_hi) = b_ipa.split_at(half);
        let (g_lo, g_hi) = g_ipa.split_at(half);
        let (h_lo, h_hi) = h_ipa.split_at(half);

        let c_l = inner_product(a_lo, b_hi);
        let c_r = inner_product(a_hi, b_lo);

        // IPA vectors are secret until the final round reveals a/b: CT MSMs
        // and CT cross-term multiplications (c_l/c_r are secret inner products).
        let l_pt = point_add_ct(
            point_add_ct(msm_ct(a_lo, g_hi), msm_ct(b_hi, h_lo)),
            scalar_mul_ct(c_l, u_pt),
        );
        let r_pt = point_add_ct(
            point_add_ct(msm_ct(a_hi, g_lo), msm_ct(b_lo, h_hi)),
            scalar_mul_ct(c_r, u_pt),
        );
        l_pts[round] = l_pt.to_bytes();
        r_pts[round] = r_pt.to_bytes();

        let x_r = hash_scalar(
            b"Mastercoin:BP:IPA:v1",
            &[&transcript_x.to_be_bytes(), &l_pts[round], &r_pts[round]],
        );
        transcript_x = x_r;
        let x_r_inv = x_r.inv();

        let mut next_a = Vec::with_capacity(half);
        let mut next_b = Vec::with_capacity(half);
        let mut next_g = Vec::with_capacity(half);
        let mut next_h = Vec::with_capacity(half);
        for i in 0..half {
            next_a.push(a_lo[i].mul(x_r).add(a_hi[i].mul(x_r_inv)));
            next_b.push(b_lo[i].mul(x_r_inv).add(b_hi[i].mul(x_r)));
            next_g.push(point_add(scalar_mul(x_r_inv, g_lo[i]), scalar_mul(x_r, g_hi[i])));
            next_h.push(point_add(scalar_mul(x_r, h_lo[i]), scalar_mul(x_r_inv, h_hi[i])));
        }
        for s in &mut a_ipa {
            zeroize_u64s(&mut s.0);
        }
        for s in &mut b_ipa {
            zeroize_u64s(&mut s.0);
        }
        a_ipa = next_a;
        b_ipa = next_b;
        g_ipa = next_g;
        h_ipa = next_h;
    }

    let ipa_a = a_ipa[0];
    let ipa_b = b_ipa[0];

    // Scrub secret prover witness vectors, blindings, and polynomial intermediates.
    for s in &mut a_l {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut a_r {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut s_l {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut s_r {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut l0 {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut r0 {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut r1 {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut a_ipa {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut b_ipa {
        zeroize_u64s(&mut s.0);
    }
    zeroize_u64s(&mut alpha.0);
    zeroize_u64s(&mut rho.0);
    zeroize_u64s(&mut tau1.0);
    zeroize_u64s(&mut tau2.0);
    zeroize_u64s(&mut t1.0);
    zeroize_u64s(&mut t2.0);
    zeroize_u64s(&mut gamma.0);

    BulletproofRangeProof {
        a_pt: a_bytes,
        s_pt: s_bytes,
        t1_pt: t1_bytes,
        t2_pt: t2_bytes,
        tau_x,
        mu,
        t_hat,
        l_vec: l_pts,
        r_vec: r_pts,
        ipa_a,
        ipa_b,
    }
}

pub fn verify_bulletproof_64(
    v_commit: AffinePoint,
    proof: &BulletproofRangeProof,
    context: &[u8],
) -> bool {
    verify_bulletproof_64_with_base(v_commit, generator_h(), proof, context)
}

pub fn verify_bulletproof_64_with_base(
    v_commit: AffinePoint,
    h_val: AffinePoint,
    proof: &BulletproofRangeProof,
    context: &[u8],
) -> bool {
    if !v_commit.is_on_curve() || !h_val.is_on_curve() {
        return false;
    }
    let a_pt = match AffinePoint::from_bytes(&proof.a_pt) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let s_pt = match AffinePoint::from_bytes(&proof.s_pt) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let t1_pt = match AffinePoint::from_bytes(&proof.t1_pt) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let t2_pt = match AffinePoint::from_bytes(&proof.t2_pt) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };

    let (g_vec_arr, h_vec_arr) = bp_generators();
    let v_bytes = v_commit.to_bytes();
    let h_val_bytes = h_val.to_bytes();

    // 1. Recompute Fiat-Shamir challenges y, z, x
    let y = hash_scalar(
        b"Mastercoin:BP:y:v1",
        &[context, &h_val_bytes, &v_bytes, &proof.a_pt, &proof.s_pt],
    );
    let z = hash_scalar(
        b"Mastercoin:BP:z:v1",
        &[
            context,
            &h_val_bytes,
            &v_bytes,
            &proof.a_pt,
            &proof.s_pt,
            &y.to_be_bytes(),
        ],
    );
    let z_sq = z.mul(z);
    let z_cu = z_sq.mul(z);

    let x = hash_scalar(
        b"Mastercoin:BP:x:v1",
        &[
            context,
            &h_val_bytes,
            &v_bytes,
            &proof.a_pt,
            &proof.s_pt,
            &y.to_be_bytes(),
            &z.to_be_bytes(),
            &proof.t1_pt,
            &proof.t2_pt,
        ],
    );
    let x_sq = x.mul(x);

    // 2. Compute delta(y, z) = (z - z^2)*sum(y^i) - z^3*sum(2^i)
    let mut y_pows = [Scalar::ONE; BP_BITS];
    let mut two_pows = [Scalar::ONE; BP_BITS];
    let mut sum_y = Scalar::ONE;
    let mut sum_two = Scalar::ONE;
    for i in 1..BP_BITS {
        y_pows[i] = y_pows[i - 1].mul(y);
        two_pows[i] = two_pows[i - 1].add(two_pows[i - 1]);
        sum_y = sum_y.add(y_pows[i]);
        sum_two = sum_two.add(two_pows[i]);
    }
    let delta = z.sub(z_sq).mul(sum_y).sub(z_cu.mul(sum_two));

    // Check polynomial commitment: t_hat*H_val + tau_x*G == z^2*V + delta*H_val + x*T1 + x^2*T2
    let lhs_t = point_add(scalar_mul(proof.t_hat, h_val), mul_g(proof.tau_x));
    let rhs_t = point_add(
        point_add(scalar_mul(z_sq, v_commit), scalar_mul(delta, h_val)),
        point_add(scalar_mul(x, t1_pt), scalar_mul(x_sq, t2_pt)),
    );
    if lhs_t != rhs_t {
        return false;
    }

    // 3. Reconstruct IPA challenges and verify folded commitment in one MSM
    let u_chal = hash_scalar(
        b"Mastercoin:BP:u:v1",
        &[
            context,
            &x.to_be_bytes(),
            &proof.t_hat.to_be_bytes(),
            &proof.tau_x.to_be_bytes(),
            &proof.mu.to_be_bytes(),
        ],
    );
    let u_pt = scalar_mul(u_chal, generator_h());

    let mut x_rounds = [Scalar::ZERO; BP_LOG2];
    let mut x_invs = [Scalar::ZERO; BP_LOG2];
    let mut l_pts = [AffinePoint::INFINITY; BP_LOG2];
    let mut r_pts = [AffinePoint::INFINITY; BP_LOG2];
    let mut transcript_x = u_chal;
    for r in 0..BP_LOG2 {
        l_pts[r] = match AffinePoint::from_bytes(&proof.l_vec[r]) {
            Ok(p) if p.is_on_curve() => p,
            _ => return false,
        };
        r_pts[r] = match AffinePoint::from_bytes(&proof.r_vec[r]) {
            Ok(p) if p.is_on_curve() => p,
            _ => return false,
        };
        let xr = hash_scalar(
            b"Mastercoin:BP:IPA:v1",
            &[&transcript_x.to_be_bytes(), &proof.l_vec[r], &proof.r_vec[r]],
        );
        transcript_x = xr;
        x_rounds[r] = xr;
        x_invs[r] = xr.inv();
    }

    // Compute s_i for i in 0..64: s_i = prod_{j=0..5} x_j^{b(i,j)}
    let mut s_vec = [Scalar::ONE; BP_BITS];
    for i in 0..BP_BITS {
        let mut prod = Scalar::ONE;
        for j in 0..BP_LOG2 {
            let bit = (i >> (BP_LOG2 - 1 - j)) & 1;
            if bit == 1 {
                prod = prod.mul(x_rounds[j]);
            } else {
                prod = prod.mul(x_invs[j]);
            }
        }
        s_vec[i] = prod;
    }

    // LHS of IPA check: a*s_vec*G + b*(s_vec^-1 * y^-i)*H + (a*b)*U
    // RHS of IPA check: A + x*S - mu*G + sum(-z*G_i + (z + z^2*2^i*y^-i)*H_i) + t_hat*U
    //                   + sum(x_j^2 * L_j + x_j^-2 * R_j)
    let y_inv = y.inv();
    let mut y_inv_pow = Scalar::ONE;
    let mut g_scalars = [Scalar::ZERO; BP_BITS];
    let mut h_scalars = [Scalar::ZERO; BP_BITS];
    for i in 0..BP_BITS {
        let s_inv_i = s_vec[BP_BITS - 1 - i]; // s_{n-1-i} == s_i^{-1}
        // Move everything to LHS - RHS == 0:
        // G_i coeff: a*s_i - (-z) = a*s_i + z
        g_scalars[i] = proof.ipa_a.mul(s_vec[i]).add(z);
        // H_i coeff: (b*s_inv_i - z^2*2^i)*y^-i - z
        h_scalars[i] = proof
            .ipa_b
            .mul(s_inv_i)
            .sub(z_sq.mul(two_pows[i]))
            .mul(y_inv_pow)
            .sub(z);
        y_inv_pow = y_inv_pow.mul(y_inv);
    }

    let mut acc = JacPoint::INFINITY;
    acc = acc.add(msm(&g_scalars, g_vec_arr).to_jac());
    acc = acc.add(msm(&h_scalars, h_vec_arr).to_jac());
    // + (a*b - t_hat) * U
    acc = acc.add(scalar_mul(proof.ipa_a.mul(proof.ipa_b).sub(proof.t_hat), u_pt).to_jac());
    // + mu * G
    acc = acc.add(mul_g(proof.mu).to_jac());
    // - A - x*S
    acc = acc.add(a_pt.neg().to_jac());
    acc = acc.add(scalar_mul(x, s_pt).neg().to_jac());
    // - sum(x_j^2 * L_j + x_j^-2 * R_j)
    for j in 0..BP_LOG2 {
        let xj_sq = x_rounds[j].mul(x_rounds[j]);
        let xj_inv_sq = x_invs[j].mul(x_invs[j]);
        acc = acc.add(scalar_mul(xj_sq, l_pts[j]).neg().to_jac());
        acc = acc.add(scalar_mul(xj_inv_sq, r_pts[j]).neg().to_jac());
    }

    acc.to_affine().infinity
}
