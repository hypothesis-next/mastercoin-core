//! Zero-dependency Triptych-style O(log N) linkable anonymity-set proof over secp256k1.
//!
//! Based on Groth-Kohlweiss (2015) / Noether Triptych (2020) with binary base m = 2:
//! For a public note set of size N = 2^d, proves in O(d) = O(log N) space that there
//! exists a secret index l in 0..N such that:
//!   1. P_l = sk * G                  (spend authorization)
//!   2. U   = sk * J   (J = sk^-1 * U) (deterministic, unlinkable nullifier / linking tag)
//!   3. C_in' - C_l = delta * G       (re-randomized value commitment bound to leaf l)
//!
//! Proof size for N = 2^d notes:
//!   (4 + 3*d) compressed points + (4 + d) scalars
//!   - N = 64   (d = 6):  22 pts + 10 scalars = 1,046 bytes  (vs 4,132 B linear ring)
//!   - N = 256  (d = 8):  28 pts + 12 scalars = 1,308 bytes  (vs 16,420 B linear ring)
//!   - N = 1024 (d = 10): 34 pts + 14 scalars = 1,570 bytes  (vs 65,572 B linear ring)

use crate::secp256k1::{
    hash_scalar, hash_to_curve, mul_g, mul_g_ct, point_add, point_add_ct, point_sub,
    random_scalar_from_urandom, scalar_mul, scalar_mul_ct, zeroize_u64s, AffinePoint, JacPoint,
    Scalar,
};
use std::sync::OnceLock;

pub const MAX_DEPTH: usize = 12; // Up to N = 4,096 notes in PoC

/// Fixed nothing-up-my-sleeve generator U for Triptych linking tags J = sk^-1 * U.
pub fn generator_u() -> AffinePoint {
    static U_PT: OnceLock<AffinePoint> = OnceLock::new();
    *U_PT.get_or_init(|| hash_to_curve(b"Mastercoin:Triptych:U:v1", b"secp256k1"))
}

/// Bit-commitment vector generators H_bit[0..MAX_DEPTH] for Groth-Kohlweiss (A, B, C, D).
fn bit_generators() -> &'static [AffinePoint; MAX_DEPTH] {
    static GENS: OnceLock<[AffinePoint; MAX_DEPTH]> = OnceLock::new();
    GENS.get_or_init(|| {
        let mut arr = [AffinePoint::INFINITY; MAX_DEPTH];
        for i in 0..MAX_DEPTH {
            arr[i] = hash_to_curve(b"Mastercoin:Triptych:BitG:v1", &(i as u32).to_be_bytes());
        }
        arr
    })
}

/// Deterministic Triptych nullifier (linking tag) J = sk^-1 * U.
/// Secret-key bearing: computed with the constant-time ladder.
pub fn compute_triptych_nullifier(note_sk: Scalar) -> AffinePoint {
    scalar_mul_ct(note_sk.inv(), generator_u())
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
/// zero-skip — the skip in `msm` would leak which secret coefficients are 0 —
/// using branchless `to_jac_ct`, complete `JacPoint::add_ct`, and `to_affine_ct`.
fn msm_ct(scalars: &[Scalar], points: &[AffinePoint]) -> AffinePoint {
    let mut acc = JacPoint::INFINITY;
    for (&s, &p) in scalars.iter().zip(points.iter()) {
        acc = acc.add_ct(scalar_mul_ct(s, p).to_jac_ct());
    }
    acc.to_affine_ct()
}

/// Multiply polynomial `poly` (coeffs ascending) by linear factor `(c0 + c1 * X)`.
fn poly_mul_linear(poly: &[Scalar], c0: Scalar, c1: Scalar) -> Vec<Scalar> {
    let mut out = vec![Scalar::ZERO; poly.len() + 1];
    for (i, &p) in poly.iter().enumerate() {
        out[i] = out[i].add(p.mul(c0));
        out[i + 1] = out[i + 1].add(p.mul(c1));
    }
    out
}

#[derive(Clone, Debug)]
pub struct TriptychProof {
    pub depth: u8,
    pub a_pt: [u8; 33],
    pub b_pt: [u8; 33],
    pub c_pt: [u8; 33],
    pub d_pt: [u8; 33],
    pub x_pts: Vec<[u8; 33]>, // len = depth
    pub y_pts: Vec<[u8; 33]>, // len = depth
    pub w_pts: Vec<[u8; 33]>, // len = depth
    pub f_scalars: Vec<Scalar>, // len = depth
    pub z_a: Scalar,
    pub z_c: Scalar,
    pub z_sk: Scalar,
    pub z_delta: Scalar,
}

impl TriptychProof {
    pub fn serialize(&self) -> Vec<u8> {
        let d = self.depth as usize;
        let mut out = Vec::with_capacity(1 + (4 + 3 * d) * 33 + (4 + d) * 32);
        out.push(self.depth);
        out.extend_from_slice(&self.a_pt);
        out.extend_from_slice(&self.b_pt);
        out.extend_from_slice(&self.c_pt);
        out.extend_from_slice(&self.d_pt);
        for p in &self.x_pts {
            out.extend_from_slice(p);
        }
        for p in &self.y_pts {
            out.extend_from_slice(p);
        }
        for p in &self.w_pts {
            out.extend_from_slice(p);
        }
        for f in &self.f_scalars {
            out.extend_from_slice(&f.to_be_bytes());
        }
        out.extend_from_slice(&self.z_a.to_be_bytes());
        out.extend_from_slice(&self.z_c.to_be_bytes());
        out.extend_from_slice(&self.z_sk.to_be_bytes());
        out.extend_from_slice(&self.z_delta.to_be_bytes());
        out
    }

    /// Inverse of `serialize`. Rejects truncated/overlong buffers and
    /// out-of-range depths/scalars so a malformed proof cannot alias a
    /// valid one.
    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        if data.is_empty() {
            return Err("triptych proof: empty".to_string());
        }
        let depth = data[0] as usize;
        if depth == 0 || depth > MAX_DEPTH {
            return Err(format!("triptych proof: invalid depth {}", depth));
        }
        let expected = 1 + (4 + 3 * depth) * 33 + (4 + depth) * 32;
        if data.len() != expected {
            return Err(format!(
                "triptych proof: length {} != expected {} for depth {}",
                data.len(),
                expected,
                depth
            ));
        }
        let mut pos = 1usize;
        let read_pt = |pos: &mut usize| -> [u8; 33] {
            let b: [u8; 33] = data[*pos..*pos + 33].try_into().unwrap();
            *pos += 33;
            b
        };
        let a_pt = read_pt(&mut pos);
        let b_pt = read_pt(&mut pos);
        let c_pt = read_pt(&mut pos);
        let d_pt = read_pt(&mut pos);
        let mut x_pts = Vec::with_capacity(depth);
        let mut y_pts = Vec::with_capacity(depth);
        let mut w_pts = Vec::with_capacity(depth);
        for _ in 0..depth {
            x_pts.push(read_pt(&mut pos));
        }
        for _ in 0..depth {
            y_pts.push(read_pt(&mut pos));
        }
        for _ in 0..depth {
            w_pts.push(read_pt(&mut pos));
        }
        let read_scalar = |pos: &mut usize| -> Result<Scalar, String> {
            let b: [u8; 32] = data[*pos..*pos + 32].try_into().unwrap();
            *pos += 32;
            Scalar::from_be_bytes_exact(&b)
                .ok_or_else(|| "triptych proof: scalar >= N".to_string())
        };
        let mut f_scalars = Vec::with_capacity(depth);
        for _ in 0..depth {
            f_scalars.push(read_scalar(&mut pos)?);
        }
        let z_a = read_scalar(&mut pos)?;
        let z_c = read_scalar(&mut pos)?;
        let z_sk = read_scalar(&mut pos)?;
        let z_delta = read_scalar(&mut pos)?;
        Ok(TriptychProof {
            depth: depth as u8,
            a_pt,
            b_pt,
            c_pt,
            d_pt,
            x_pts,
            y_pts,
            w_pts,
            f_scalars,
            z_a,
            z_c,
            z_sk,
            z_delta,
        })
    }
}

/// Deterministic nothing-up-my-sleeve padding of a non-empty ring slice up to the
/// next power of two >= 2 (`N = 2^depth`, `1 <= depth <= MAX_DEPTH`).
///
/// When `sub_ring.len()` is already a power of two >= 2, no padding entries are added.
/// Padding slots use independent hash-to-curve points whose discrete logarithms w.r.t.
/// `G` are unknown, so no prover can spend a padding slot.
pub fn padded_triptych_ring(
    sub_ring: &[(AffinePoint, AffinePoint)],
) -> Result<(Vec<(AffinePoint, AffinePoint)>, usize), String> {
    if sub_ring.is_empty() {
        return Err("triptych ring must be non-empty".to_string());
    }
    let target_len = sub_ring.len().max(2).next_power_of_two();
    let depth = target_len.trailing_zeros() as usize;
    if depth == 0 || depth > MAX_DEPTH {
        return Err(format!(
            "triptych padded ring size {} exceeds MAX_DEPTH {}",
            target_len, MAX_DEPTH
        ));
    }
    let mut padded = Vec::with_capacity(target_len);
    for &(c_i, p_i) in sub_ring {
        if !c_i.is_on_curve() || !p_i.is_on_curve() {
            return Err("triptych ring contains off-curve point".to_string());
        }
        padded.push((c_i, p_i));
    }
    for i in sub_ring.len()..target_len {
        let idx_bytes = (i as u32).to_be_bytes();
        let c_pad = hash_to_curve(b"Mastercoin:Triptych:PadC:v1", &idx_bytes);
        let p_pad = hash_to_curve(b"Mastercoin:Triptych:PadP:v1", &idx_bytes);
        padded.push((c_pad, p_pad));
    }
    Ok((padded, depth))
}

/// Strong Fiat-Shamir challenge transcript for Triptych: binds the message, depth,
/// EVERY ring point `(C_i, P_i)` in order, `c_in_blinded`, `nullifier_j`, and all
/// first-round commitments `(A, B, C, D, X_k, Y_k, W_k)`.
#[allow(clippy::too_many_arguments)]
fn triptych_challenge(
    ring: &[(AffinePoint, AffinePoint)],
    depth: usize,
    c_in_blinded: AffinePoint,
    nullifier_j: AffinePoint,
    message: &[u8],
    a_pt: &[u8; 33],
    b_pt: &[u8; 33],
    c_pt: &[u8; 33],
    d_pt: &[u8; 33],
    x_pts: &[[u8; 33]],
    y_pts: &[[u8; 33]],
    w_pts: &[[u8; 33]],
) -> Scalar {
    let mut ring_bytes = Vec::with_capacity(ring.len() * 66);
    for &(c_i, p_i) in ring {
        ring_bytes.extend_from_slice(&c_i.to_bytes());
        ring_bytes.extend_from_slice(&p_i.to_bytes());
    }
    let depth_byte = [depth as u8];
    let c_in_bytes = c_in_blinded.to_bytes();
    let j_bytes = nullifier_j.to_bytes();

    let mut parts: Vec<&[u8]> = Vec::with_capacity(9 + 3 * depth);
    parts.push(message);
    parts.push(&depth_byte);
    parts.push(&ring_bytes);
    parts.push(&c_in_bytes);
    parts.push(&j_bytes);
    parts.push(a_pt);
    parts.push(b_pt);
    parts.push(c_pt);
    parts.push(d_pt);
    for k in 0..depth {
        parts.push(&x_pts[k]);
        parts.push(&y_pts[k]);
        parts.push(&w_pts[k]);
    }
    hash_scalar(b"Mastercoin:Triptych:x:v2", &parts)
}

pub fn prove_triptych(
    ring: &[(AffinePoint, AffinePoint)], // len must be 2^depth
    depth: usize,
    secret_index: usize,
    mut delta: Scalar,
    mut note_sk: Scalar,
    c_in_blinded: AffinePoint,
    nullifier_j: AffinePoint,
    message: &[u8],
) -> Result<TriptychProof, String> {
    let n = 1usize << depth;
    if depth == 0 || depth > MAX_DEPTH || ring.len() != n || secret_index >= n {
        return Err("invalid depth, ring size, or secret_index".to_string());
    }
    if !c_in_blinded.is_on_curve() || !nullifier_j.is_on_curve() {
        return Err("c_in_blinded or nullifier_j not on curve".to_string());
    }
    for &(c_i, p_i) in ring {
        if !c_i.is_on_curve() || !p_i.is_on_curve() {
            return Err("ring point not on curve".to_string());
        }
    }
    let gens = &bit_generators()[..depth];

    // 1. Decompose secret_index into bits l_j in {0, 1} and commit (A, B, C, D)
    let mut l_bits = vec![Scalar::ZERO; depth];
    let mut a_masks = vec![Scalar::ZERO; depth];
    let mut c_coeffs = vec![Scalar::ZERO; depth];
    let mut d_coeffs = vec![Scalar::ZERO; depth];

    for j in 0..depth {
        let bit = ((secret_index >> j) & 1) as u64;
        let lj = Scalar::from_u64(bit);
        let aj = random_scalar_from_urandom();
        l_bits[j] = lj;
        a_masks[j] = aj;
        // c_j = a_j * (1 - 2 * l_j)
        let one_minus_2l = Scalar::ONE.sub(lj.add(lj));
        c_coeffs[j] = aj.mul(one_minus_2l);
        // d_j = -a_j^2
        d_coeffs[j] = Scalar::ZERO.sub(aj.mul(aj));
    }

    let mut r_a = random_scalar_from_urandom();
    let mut r_b = random_scalar_from_urandom();
    let mut r_c = random_scalar_from_urandom();
    let mut r_d = random_scalar_from_urandom();

    // A/B/C/D commit to the secret index bits and their masks: CT throughout.
    let a_pt = point_add_ct(mul_g_ct(r_a), msm_ct(&a_masks, gens)).to_bytes();
    let b_pt = point_add_ct(mul_g_ct(r_b), msm_ct(&l_bits, gens)).to_bytes();
    let c_pt = point_add_ct(mul_g_ct(r_c), msm_ct(&c_coeffs, gens)).to_bytes();
    let d_pt = point_add_ct(mul_g_ct(r_d), msm_ct(&d_coeffs, gens)).to_bytes();

    // 2. Compute polynomial coefficients p_{i,k} for every i in 0..2^d, k in 0..d
    // p_i(X) = prod_{j=0..d-1} (bit_j(i) ? (l_j*X + a_j) : ((1-l_j)*X - a_j))
    let mut sum_p_k = vec![JacPoint::INFINITY; depth];
    let mut sum_q_k = vec![JacPoint::INFINITY; depth];

    for (i, &(c_i, p_i)) in ring.iter().enumerate() {
        let mut poly = vec![Scalar::ONE];
        for j in 0..depth {
            let bit_i = (i >> j) & 1;
            let (c0, c1) = if bit_i == 1 {
                (a_masks[j], l_bits[j])
            } else {
                (Scalar::ZERO.sub(a_masks[j]), Scalar::ONE.sub(l_bits[j]))
            };
            poly = poly_mul_linear(&poly, c0, c1);
        }
        let q_i = point_sub(c_in_blinded, c_i);
        for k in 0..depth {
            // Polynomial coefficients are secret-dependent (they encode the
            // secret index bits): no zero-skip, CT ladder, to_jac_ct, and add_ct.
            sum_p_k[k] = sum_p_k[k].add_ct(scalar_mul_ct(poly[k], p_i).to_jac_ct());
            sum_q_k[k] = sum_q_k[k].add_ct(scalar_mul_ct(poly[k], q_i).to_jac_ct());
        }
    }

    // 3. Mask polynomial commitments X_k, Y_k, W_k
    let mut rho = vec![Scalar::ZERO; depth];
    let mut tau = vec![Scalar::ZERO; depth];
    let mut x_pts = Vec::with_capacity(depth);
    let mut y_pts = Vec::with_capacity(depth);
    let mut w_pts = Vec::with_capacity(depth);

    for k in 0..depth {
        rho[k] = random_scalar_from_urandom();
        tau[k] = random_scalar_from_urandom();
        let xk = point_add_ct(sum_p_k[k].to_affine_ct(), mul_g_ct(rho[k])).to_bytes();
        let yk = scalar_mul_ct(rho[k], nullifier_j).to_bytes();
        let wk = point_add_ct(sum_q_k[k].to_affine_ct(), mul_g_ct(tau[k])).to_bytes();
        x_pts.push(xk);
        y_pts.push(yk);
        w_pts.push(wk);
    }

    // 4. Strong Fiat-Shamir challenge x (binds full ring points (C_i, P_i))
    let x = triptych_challenge(
        ring,
        depth,
        c_in_blinded,
        nullifier_j,
        message,
        &a_pt,
        &b_pt,
        &c_pt,
        &d_pt,
        &x_pts,
        &y_pts,
        &w_pts,
    );

    // 5. Responses
    let mut f_scalars = Vec::with_capacity(depth);
    for j in 0..depth {
        f_scalars.push(l_bits[j].mul(x).add(a_masks[j]));
    }
    let z_a = r_b.mul(x).add(r_a);
    let z_c = r_c.mul(x).add(r_d);

    let mut x_pow = Scalar::ONE;
    let mut rho_eval = Scalar::ZERO;
    let mut tau_eval = Scalar::ZERO;
    for k in 0..depth {
        rho_eval = rho_eval.add(rho[k].mul(x_pow));
        tau_eval = tau_eval.add(tau[k].mul(x_pow));
        x_pow = x_pow.mul(x);
    }
    // Now x_pow == x^depth
    let z_sk = note_sk.mul(x_pow).sub(rho_eval);
    let z_delta = delta.mul(x_pow).sub(tau_eval);

    // Scrub secret prover witnesses, bit-commitment masks, and polynomial masks.
    for s in &mut l_bits {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut a_masks {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut c_coeffs {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut d_coeffs {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut rho {
        zeroize_u64s(&mut s.0);
    }
    for s in &mut tau {
        zeroize_u64s(&mut s.0);
    }
    zeroize_u64s(&mut r_a.0);
    zeroize_u64s(&mut r_b.0);
    zeroize_u64s(&mut r_c.0);
    zeroize_u64s(&mut r_d.0);
    zeroize_u64s(&mut rho_eval.0);
    zeroize_u64s(&mut tau_eval.0);
    zeroize_u64s(&mut delta.0);
    zeroize_u64s(&mut note_sk.0);

    Ok(TriptychProof {
        depth: depth as u8,
        a_pt,
        b_pt,
        c_pt,
        d_pt,
        x_pts,
        y_pts,
        w_pts,
        f_scalars,
        z_a,
        z_c,
        z_sk,
        z_delta,
    })
}

pub fn verify_triptych(
    ring: &[(AffinePoint, AffinePoint)],
    c_in_blinded: AffinePoint,
    nullifier_j: AffinePoint,
    message: &[u8],
    proof: &TriptychProof,
) -> bool {
    let depth = proof.depth as usize;
    if depth == 0 || depth > MAX_DEPTH || ring.len() != (1usize << depth) {
        return false;
    }
    if proof.x_pts.len() != depth
        || proof.y_pts.len() != depth
        || proof.w_pts.len() != depth
        || proof.f_scalars.len() != depth
    {
        return false;
    }
    if !c_in_blinded.is_on_curve() || !nullifier_j.is_on_curve() {
        return false;
    }
    for &(c_i, p_i) in ring {
        if !c_i.is_on_curve() || !p_i.is_on_curve() {
            return false;
        }
    }

    let a_pt = match AffinePoint::from_bytes(&proof.a_pt) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let b_pt = match AffinePoint::from_bytes(&proof.b_pt) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let c_pt = match AffinePoint::from_bytes(&proof.c_pt) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let d_pt = match AffinePoint::from_bytes(&proof.d_pt) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };

    let mut x_pts = Vec::with_capacity(depth);
    let mut y_pts = Vec::with_capacity(depth);
    let mut w_pts = Vec::with_capacity(depth);
    for k in 0..depth {
        match (
            AffinePoint::from_bytes(&proof.x_pts[k]),
            AffinePoint::from_bytes(&proof.y_pts[k]),
            AffinePoint::from_bytes(&proof.w_pts[k]),
        ) {
            (Ok(xp), Ok(yp), Ok(wp)) if xp.is_on_curve() && yp.is_on_curve() && wp.is_on_curve() => {
                x_pts.push(xp);
                y_pts.push(yp);
                w_pts.push(wp);
            }
            _ => return false,
        }
    }

    // Recompute strong Fiat-Shamir challenge x (binds full ring points (C_i, P_i))
    let x = triptych_challenge(
        ring,
        depth,
        c_in_blinded,
        nullifier_j,
        message,
        &proof.a_pt,
        &proof.b_pt,
        &proof.c_pt,
        &proof.d_pt,
        &proof.x_pts,
        &proof.y_pts,
        &proof.w_pts,
    );

    // Check 1 & 2: Bit-commitment checks (proves every l_j in {0, 1})
    // x*B + A == z_a*G + sum(f_j * H_bit[j])
    // x*C + D == z_c*G + sum(f_j*(x - f_j) * H_bit[j])
    let gens = &bit_generators()[..depth];
    let lhs1 = point_add(scalar_mul(x, b_pt), a_pt);
    let rhs1 = point_add(mul_g(proof.z_a), msm(&proof.f_scalars, gens));
    if lhs1 != rhs1 {
        return false;
    }

    let mut f_x_minus_f = Vec::with_capacity(depth);
    for j in 0..depth {
        f_x_minus_f.push(proof.f_scalars[j].mul(x.sub(proof.f_scalars[j])));
    }
    let lhs2 = point_add(scalar_mul(x, c_pt), d_pt);
    let rhs2 = point_add(mul_g(proof.z_c), msm(&f_x_minus_f, gens));
    if lhs2 != rhs2 {
        return false;
    }

    // Evaluate p_i(x) for every i in 0..2^d in O(N) field multiplications
    let n = 1usize << depth;
    let mut p_eval = vec![Scalar::ONE; n];
    for j in 0..depth {
        let f1 = proof.f_scalars[j];
        let f0 = x.sub(f1);
        let step = 1usize << j;
        for i in 0..n {
            if (i & step) != 0 {
                p_eval[i] = p_eval[i].mul(f1);
            } else {
                p_eval[i] = p_eval[i].mul(f0);
            }
        }
    }

    // Check 3: Spend auth: sum(p_i(x)*P_i) - sum(x^k * X_k) == z_sk * G
    // Check 4: Nullifier:  x^d * U         - sum(x^k * Y_k) == z_sk * J
    // Check 5: Value tie:  sum(p_i(x)*Q_i) - sum(x^k * W_k) == z_delta * G
    let mut sum_p = JacPoint::INFINITY;
    let mut sum_q = JacPoint::INFINITY;
    for (i, &(c_i, p_i)) in ring.iter().enumerate() {
        if !c_i.is_on_curve() || !p_i.is_on_curve() {
            return false;
        }
        let pi = p_eval[i];
        sum_p = sum_p.add(scalar_mul(pi, p_i).to_jac());
        let q_i = point_sub(c_in_blinded, c_i);
        sum_q = sum_q.add(scalar_mul(pi, q_i).to_jac());
    }

    let mut x_pow = Scalar::ONE;
    let mut sum_x = JacPoint::INFINITY;
    let mut sum_y = JacPoint::INFINITY;
    let mut sum_w = JacPoint::INFINITY;
    for k in 0..depth {
        sum_x = sum_x.add(scalar_mul(x_pow, x_pts[k]).to_jac());
        sum_y = sum_y.add(scalar_mul(x_pow, y_pts[k]).to_jac());
        sum_w = sum_w.add(scalar_mul(x_pow, w_pts[k]).to_jac());
        x_pow = x_pow.mul(x);
    }
    // x_pow == x^depth

    let lhs_sk = point_sub(sum_p.to_affine(), sum_x.to_affine());
    if lhs_sk != mul_g(proof.z_sk) {
        return false;
    }

    let lhs_nf = point_sub(scalar_mul(x_pow, generator_u()), sum_y.to_affine());
    if lhs_nf != scalar_mul(proof.z_sk, nullifier_j) {
        return false;
    }

    let lhs_val = point_sub(sum_q.to_affine(), sum_w.to_affine());
    if lhs_val != mul_g(proof.z_delta) {
        return false;
    }

    true
}
