//! Confidential Asset Blinding & 1-of-K Asset Surjection Proofs (Milestone 2).
//!
//! Hides *which* Omni property an output carries while preserving strict per-asset
//! value conservation across multi-asset transfers and Atomic Shielded DEX Swaps:
//!
//!   - Blinded asset tag:     A_out = H_{asset_id} + r_a * G
//!   - Output commitment:     C_out = v * A_out + r_v * G
//!                                  = v * H_{asset_id} + (v * r_a + r_v) * G
//!   - Bulletproof range:     proves 0 <= v < 2^64 with value base A_out
//!   - Asset surjection:      1-of-K ring signature proving A_out - H_{a_j} = r_a * G
//!                            for some allowed pool asset a_j without revealing j.

use crate::secp256k1::{
    asset_generator, hash_scalar, mul_g, mul_g_ct, point_add, point_add_ct, point_sub,
    random_scalar_from_urandom, scalar_mul, zeroize_u64s, AffinePoint, Scalar,
};

/// Division-free, branchless `(idx + 1) % len` for `0 <= idx < len`.
#[inline(always)]
fn wrap_inc_ct(idx: usize, len: usize) -> usize {
    let next = idx + 1;
    let diff = next ^ len;
    let nz = (diff | diff.wrapping_neg()) >> (usize::BITS - 1);
    let mask = core::hint::black_box(0usize.wrapping_sub(nz));
    next & mask
}

#[derive(Clone, Debug)]
pub struct AssetSurjectionProof {
    pub c0: Scalar,
    pub responses: Vec<Scalar>,
}

impl AssetSurjectionProof {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 32 + self.responses.len() * 32);
        out.extend_from_slice(&(self.responses.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.c0.to_be_bytes());
        for s in &self.responses {
            out.extend_from_slice(&s.to_be_bytes());
        }
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        if data.len() < 34 {
            return Err("surjection proof too short".to_string());
        }
        let k = u16::from_be_bytes(data[0..2].try_into().unwrap()) as usize;
        if data.len() != 34 + k * 32 {
            return Err(format!(
                "surjection proof length mismatch: expected {}, got {}",
                34 + k * 32,
                data.len()
            ));
        }
        let c0 = Scalar::from_be_bytes_exact(&data[2..34].try_into().unwrap())
            .ok_or_else(|| "surjection c0 >= N".to_string())?;
        let mut responses = Vec::with_capacity(k);
        let mut pos = 34;
        for _ in 0..k {
            let s = Scalar::from_be_bytes_exact(&data[pos..pos + 32].try_into().unwrap())
                .ok_or_else(|| "surjection response >= N".to_string())?;
            responses.push(s);
            pos += 32;
        }
        Ok(AssetSurjectionProof { c0, responses })
    }
}

/// Create a blinded asset tag A_out = H_{asset_id} + r_a * G.
pub fn blind_asset_tag(asset_id: u32) -> (AffinePoint, Scalar) {
    let r_a = random_scalar_from_urandom();
    let tag = point_add_ct(asset_generator(asset_id), mul_g_ct(r_a));
    (tag, r_a)
}

/// Prove that `blinded_tag` is a blinding of `allowed_asset_ids[secret_pos]` (without revealing `secret_pos`).
///
/// Uses division-free `wrap_inc_ct` for ring-index wraparound and CT scalar
/// multiplication for the secret nonce `alpha`. Note: ring-index memory write
/// order still starts at `secret_pos + 1` (known cache-access pattern of AOS
/// rings; documented as remaining side-channel work).
pub fn prove_asset_surjection(
    allowed_asset_ids: &[u32],
    secret_pos: usize,
    mut r_a: Scalar,
    blinded_tag: AffinePoint,
    context: &[u8],
) -> Result<AssetSurjectionProof, String> {
    let k = allowed_asset_ids.len();
    if k == 0 || secret_pos >= k {
        zeroize_u64s(&mut r_a.0);
        return Err("invalid allowed_asset_ids or secret_pos".to_string());
    }
    let tag_bytes = blinded_tag.to_bytes();
    let mut challenges = vec![Scalar::ZERO; k];
    let mut responses = vec![Scalar::ZERO; k];

    let mut alpha = random_scalar_from_urandom();
    let l_k = mul_g_ct(alpha);
    let next_idx = wrap_inc_ct(secret_pos, k);
    challenges[next_idx] = hash_scalar(
        b"Mastercoin:AssetSurjection:v2",
        &[context, &tag_bytes, &l_k.to_bytes()],
    );

    let mut idx = next_idx;
    while idx != secret_pos {
        let s_i = random_scalar_from_urandom();
        responses[idx] = s_i;
        let diff_i = point_sub(blinded_tag, asset_generator(allowed_asset_ids[idx]));
        let l_i = point_add(mul_g(s_i), scalar_mul(challenges[idx], diff_i));
        let next_i = wrap_inc_ct(idx, k);
        challenges[next_i] = hash_scalar(
            b"Mastercoin:AssetSurjection:v2",
            &[context, &tag_bytes, &l_i.to_bytes()],
        );
        idx = next_i;
    }

    responses[secret_pos] = alpha.sub(challenges[secret_pos].mul(r_a));
    zeroize_u64s(&mut alpha.0);
    zeroize_u64s(&mut r_a.0);
    Ok(AssetSurjectionProof {
        c0: challenges[0],
        responses,
    })
}

/// Verify a 1-of-K Asset Surjection Proof over `allowed_asset_ids`.
pub fn verify_asset_surjection(
    allowed_asset_ids: &[u32],
    blinded_tag: AffinePoint,
    context: &[u8],
    proof: &AssetSurjectionProof,
) -> bool {
    let k = allowed_asset_ids.len();
    if k == 0 || proof.responses.len() != k || !blinded_tag.is_on_curve() || proof.c0.is_zero() {
        return false;
    }
    let tag_bytes = blinded_tag.to_bytes();
    let mut c = proof.c0;
    for (i, &aid) in allowed_asset_ids.iter().enumerate() {
        let diff_i = point_sub(blinded_tag, asset_generator(aid));
        let l_i = point_add(mul_g(proof.responses[i]), scalar_mul(c, diff_i));
        c = hash_scalar(
            b"Mastercoin:AssetSurjection:v2",
            &[context, &tag_bytes, &l_i.to_bytes()],
        );
    }
    c == proof.c0
}
