//! Wire-compatible Rust prover, verifier, and stateless pool log replayer
//! for the Mastercoin Shielded Layer PoC.
//!
//! Matches contrib/mastercoin/poc/crypto.py byte-for-byte so Python and Rust
//! act as two independent implementations verifying each other's proofs and
//! replaying the same pool transcript to the same state root.

use crate::bulletproofs::{
    prove_bulletproof_64, verify_bulletproof_64, BulletproofRangeProof,
};
use crate::secp256k1::{
    compute_nullifier, ct_select_scalar, generator_h, hash_point_for_nullifier, hash_scalar,
    mul_g, mul_g_ct, mul_h, pedersen_commit, point_add, point_add_ct, point_sub,
    random_scalar_from_urandom, scalar_mul, scalar_mul_ct, zeroize_u64s, AffinePoint, JacPoint,
    Scalar,
};
use crate::sha256::Sha256;
use std::collections::BTreeSet;

pub const RANGE_BITS: usize = 40;

#[derive(Clone, Debug)]
pub struct BitProof {
    pub c_bit: [u8; 33],
    pub c0: Scalar,
    pub s0: Scalar,
    pub s1: Scalar,
}

#[derive(Clone, Debug)]
pub struct RangeProof {
    pub bits: Vec<BitProof>,
}

#[derive(Clone, Debug)]
pub struct RingProof {
    pub c0: Scalar,
    pub responses: Vec<(Scalar, Scalar)>,
}

#[derive(Clone, Debug)]
pub struct SchnorrProof {
    pub r_point: [u8; 33],
    pub s: Scalar,
}

#[derive(Clone, Debug)]
pub struct ShieldedOutput {
    pub commitment: [u8; 33],
    pub note_pk: [u8; 33],
    pub envelope_bytes: Vec<u8>,
    pub range_proof: RangeProof,
}

#[derive(Clone, Debug)]
pub struct ShieldedTransfer {
    pub ring_size: u32,
    pub c_in_blinded: [u8; 33],
    pub nullifier: [u8; 33],
    pub outputs: Vec<ShieldedOutput>,
    pub exit_amount: u64,
    pub exit_address: String,
    pub ring_proof: RingProof,
    pub balance_proof: SchnorrProof,
}

pub const MAX_WIRE_RANGE_BITS: usize = 64;
pub const MAX_WIRE_RING_SIZE: usize = 65_536;
pub const MAX_WIRE_ENVELOPE_BYTES: usize = 131_072;

// ---------------------------------------------------------------------------
// Binary Cursor Reader
// ---------------------------------------------------------------------------
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.remaining() < n {
            return Err(format!("unexpected EOF at {} (need {})", self.pos, n));
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn finish(&self) -> Result<(), String> {
        if self.pos != self.data.len() {
            return Err(format!(
                "trailing {} bytes after deserialized payload",
                self.data.len() - self.pos
            ));
        }
        Ok(())
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_be_bytes(self.read_exact(2)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.read_exact(4)?.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_be_bytes(self.read_exact(8)?.try_into().unwrap()))
    }

    fn read_33(&mut self) -> Result<[u8; 33], String> {
        Ok(self.read_exact(33)?.try_into().unwrap())
    }

    fn read_scalar(&mut self) -> Result<Scalar, String> {
        let b: [u8; 32] = self.read_exact(32)?.try_into().unwrap();
        Scalar::from_be_bytes_exact(&b).ok_or_else(|| "scalar >= N".to_string())
    }
}

// ---------------------------------------------------------------------------
// Serialization & Deserialization
// ---------------------------------------------------------------------------
impl RangeProof {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.bits.len() * 129);
        out.extend_from_slice(&(self.bits.len() as u16).to_be_bytes());
        for b in &self.bits {
            out.extend_from_slice(&b.c_bit);
            out.extend_from_slice(&b.c0.to_be_bytes());
            out.extend_from_slice(&b.s0.to_be_bytes());
            out.extend_from_slice(&b.s1.to_be_bytes());
        }
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let count = cur.read_u16()? as usize;
        if count > MAX_WIRE_RANGE_BITS || cur.remaining() < count.saturating_mul(129) {
            return Err(format!("invalid range proof bit count {}", count));
        }
        let mut bits = Vec::with_capacity(count);
        for _ in 0..count {
            let c_bit = cur.read_33()?;
            let c0 = cur.read_scalar()?;
            let s0 = cur.read_scalar()?;
            let s1 = cur.read_scalar()?;
            bits.push(BitProof { c_bit, c0, s0, s1 });
        }
        cur.finish()?;
        Ok(RangeProof { bits })
    }
}

impl RingProof {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36 + self.responses.len() * 64);
        out.extend_from_slice(&(self.responses.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.c0.to_be_bytes());
        for (sd, sk) in &self.responses {
            out.extend_from_slice(&sd.to_be_bytes());
            out.extend_from_slice(&sk.to_be_bytes());
        }
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let n = cur.read_u32()? as usize;
        if n > MAX_WIRE_RING_SIZE {
            return Err(format!("ring proof size {} exceeds limit {}", n, MAX_WIRE_RING_SIZE));
        }
        let c0 = cur.read_scalar()?;
        if cur.remaining() < n.saturating_mul(64) {
            return Err(format!("truncated ring proof for {} responses", n));
        }
        let mut responses = Vec::with_capacity(n);
        for _ in 0..n {
            let sd = cur.read_scalar()?;
            let sk = cur.read_scalar()?;
            responses.push((sd, sk));
        }
        cur.finish()?;
        Ok(RingProof { c0, responses })
    }
}

impl SchnorrProof {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(65);
        out.extend_from_slice(&self.r_point);
        out.extend_from_slice(&self.s.to_be_bytes());
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let r_point = cur.read_33()?;
        let s = cur.read_scalar()?;
        cur.finish()?;
        Ok(SchnorrProof { r_point, s })
    }
}

impl ShieldedOutput {
    pub fn serialize(&self) -> Vec<u8> {
        let rp = self.range_proof.serialize();
        let mut out = Vec::with_capacity(66 + 8 + self.envelope_bytes.len() + rp.len());
        out.extend_from_slice(&self.commitment);
        out.extend_from_slice(&self.note_pk);
        out.extend_from_slice(&(self.envelope_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&(rp.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.envelope_bytes);
        out.extend_from_slice(&rp);
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let commitment = cur.read_33()?;
        let note_pk = cur.read_33()?;
        let ev_len = cur.read_u32()? as usize;
        if ev_len > MAX_WIRE_ENVELOPE_BYTES {
            return Err(format!("envelope length {} exceeds limit", ev_len));
        }
        let rp_len = cur.read_u32()? as usize;
        let envelope_bytes = cur.read_exact(ev_len)?.to_vec();
        let rp_bytes = cur.read_exact(rp_len)?;
        let range_proof = RangeProof::deserialize(rp_bytes)?;
        cur.finish()?;
        Ok(ShieldedOutput {
            commitment,
            note_pk,
            envelope_bytes,
            range_proof,
        })
    }
}

impl ShieldedTransfer {
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"Mastercoin:ShieldedTx:v1");
        h.update(&self.ring_size.to_be_bytes());
        h.update(&self.exit_amount.to_be_bytes());
        h.update(self.exit_address.as_bytes());
        h.update(&self.c_in_blinded);
        h.update(&self.nullifier);
        for out in &self.outputs {
            h.update(&out.commitment);
            h.update(&out.note_pk);
            h.update(&out.envelope_bytes);
        }
        h.finalize()
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.ring_size.to_be_bytes());
        out.extend_from_slice(&self.exit_amount.to_be_bytes());
        let addr_bytes = self.exit_address.as_bytes();
        out.extend_from_slice(&(addr_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(addr_bytes);
        out.extend_from_slice(&self.c_in_blinded);
        out.extend_from_slice(&self.nullifier);
        out.extend_from_slice(&(self.outputs.len() as u16).to_be_bytes());
        for o in &self.outputs {
            let ob = o.serialize();
            out.extend_from_slice(&(ob.len() as u32).to_be_bytes());
            out.extend_from_slice(&ob);
        }
        let rp = self.ring_proof.serialize();
        let bp = self.balance_proof.serialize();
        out.extend_from_slice(&(rp.len() as u32).to_be_bytes());
        out.extend_from_slice(&(bp.len() as u32).to_be_bytes());
        out.extend_from_slice(&rp);
        out.extend_from_slice(&bp);
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let ring_size = cur.read_u32()?;
        let exit_amount = cur.read_u64()?;
        let addr_len = cur.read_u16()? as usize;
        let addr_bytes = cur.read_exact(addr_len)?;
        let exit_address =
            String::from_utf8(addr_bytes.to_vec()).map_err(|_| "invalid utf8 exit_address")?;
        let c_in_blinded = cur.read_33()?;
        let nullifier = cur.read_33()?;
        let num_outputs = cur.read_u16()? as usize;
        let mut outputs = Vec::with_capacity(num_outputs);
        for _ in 0..num_outputs {
            let ob_len = cur.read_u32()? as usize;
            let ob = cur.read_exact(ob_len)?;
            outputs.push(ShieldedOutput::deserialize(ob)?);
        }
        let rp_len = cur.read_u32()? as usize;
        let bp_len = cur.read_u32()? as usize;
        let rp_bytes = cur.read_exact(rp_len)?;
        let bp_bytes = cur.read_exact(bp_len)?;
        let ring_proof = RingProof::deserialize(rp_bytes)?;
        let balance_proof = SchnorrProof::deserialize(bp_bytes)?;
        Ok(ShieldedTransfer {
            ring_size,
            c_in_blinded,
            nullifier,
            outputs,
            exit_amount,
            exit_address,
            ring_proof,
            balance_proof,
        })
    }
}

// ---------------------------------------------------------------------------
// Proving & Verification
// ---------------------------------------------------------------------------
/// Division-free, branchless `(idx + 1) % len` for `0 <= idx < len`.
#[inline(always)]
fn wrap_inc_ct(idx: usize, len: usize) -> usize {
    let next = idx + 1;
    let diff = next ^ len;
    let nz = (diff | diff.wrapping_neg()) >> (usize::BITS - 1);
    let mask = core::hint::black_box(0usize.wrapping_sub(nz));
    next & mask
}

/// Branchless per-bit OR-proof step for `prove_range`: evaluates both `b_i == 0`
/// and `b_i == 1` candidates unconditionally with CT ladders / `point_add_ct` and
/// selects `(c0, s0, s1)` via `ct_select_scalar(b_i, ...)`.
#[allow(clippy::too_many_arguments)]
fn prove_range_bit_ct(
    b_i: u64,
    mut r_i: Scalar,
    c_i: AffinePoint,
    c_i_bytes: &[u8; 33],
    c_i_minus_h: AffinePoint,
    idx_bytes: &[u8; 2],
    context: &[u8],
    mut k0: Scalar,
    mut s1_0: Scalar,
    mut k1: Scalar,
    mut s0_1: Scalar,
) -> (Scalar, Scalar, Scalar) {
    let a0_0 = mul_g_ct(k0);
    let mut c1_0 = hash_scalar(
        b"Mastercoin:RangeBit0:v1",
        &[context, idx_bytes, c_i_bytes, &a0_0.to_bytes()],
    );
    let a1_0 = point_add_ct(mul_g_ct(s1_0), scalar_mul_ct(c1_0, c_i_minus_h));
    let mut c0_0 = hash_scalar(
        b"Mastercoin:RangeBit1:v1",
        &[context, idx_bytes, c_i_bytes, &a1_0.to_bytes()],
    );
    let mut s0_0 = k0.sub(c0_0.mul(r_i));

    let a1_1 = mul_g_ct(k1);
    let mut c0_1 = hash_scalar(
        b"Mastercoin:RangeBit1:v1",
        &[context, idx_bytes, c_i_bytes, &a1_1.to_bytes()],
    );
    let a0_1 = point_add_ct(mul_g_ct(s0_1), scalar_mul_ct(c0_1, c_i));
    let mut c1_1 = hash_scalar(
        b"Mastercoin:RangeBit0:v1",
        &[context, idx_bytes, c_i_bytes, &a0_1.to_bytes()],
    );
    let mut s1_1 = k1.sub(c1_1.mul(r_i));

    let c0 = ct_select_scalar(b_i, c0_1, c0_0);
    let s0 = ct_select_scalar(b_i, s0_1, s0_0);
    let s1 = ct_select_scalar(b_i, s1_1, s1_0);

    zeroize_u64s(&mut r_i.0);
    zeroize_u64s(&mut k0.0);
    zeroize_u64s(&mut s1_0.0);
    zeroize_u64s(&mut k1.0);
    zeroize_u64s(&mut s0_1.0);
    zeroize_u64s(&mut c1_0.0);
    zeroize_u64s(&mut c0_0.0);
    zeroize_u64s(&mut s0_0.0);
    zeroize_u64s(&mut c0_1.0);
    zeroize_u64s(&mut c1_1.0);
    zeroize_u64s(&mut s1_1.0);
    (c0, s0, s1)
}

pub fn prove_range(value: u64, mut blinding: Scalar, context: &[u8]) -> Result<RangeProof, String> {
    if value >= (1u64 << RANGE_BITS) {
        zeroize_u64s(&mut blinding.0);
        return Err(format!("value {} out of range [0, 2^{})", value, RANGE_BITS));
    }
    let h_pt = generator_h();
    let neg_h_pt = h_pt.neg();
    let mut r_bits = Vec::with_capacity(RANGE_BITS);
    let mut weighted_sum = Scalar::ZERO;
    for i in 0..(RANGE_BITS - 1) {
        let r_i = random_scalar_from_urandom();
        let w = Scalar::from_u64(1u64 << i);
        weighted_sum = weighted_sum.add(w.mul(r_i));
        r_bits.push(r_i);
    }
    let inv_top = Scalar::from_u64(1u64 << (RANGE_BITS - 1)).inv();
    let mut r_last = blinding.sub(weighted_sum).mul(inv_top);
    r_bits.push(r_last);

    let mut bits = Vec::with_capacity(RANGE_BITS);
    for (i, &r_i) in r_bits.iter().enumerate() {
        let b_i = (value >> i) & 1;
        let c_i = pedersen_commit(b_i, r_i);
        let c_i_bytes = c_i.to_bytes();
        let c_i_minus_h = point_add_ct(c_i, neg_h_pt);
        let idx_bytes = (i as u16).to_be_bytes();

        let mut k0 = random_scalar_from_urandom();
        let mut s1_0 = random_scalar_from_urandom();
        let mut k1 = random_scalar_from_urandom();
        let mut s0_1 = random_scalar_from_urandom();
        let (c0, s0, s1) = prove_range_bit_ct(
            b_i,
            r_i,
            c_i,
            &c_i_bytes,
            c_i_minus_h,
            &idx_bytes,
            context,
            k0,
            s1_0,
            k1,
            s0_1,
        );
        zeroize_u64s(&mut k0.0);
        zeroize_u64s(&mut s1_0.0);
        zeroize_u64s(&mut k1.0);
        zeroize_u64s(&mut s0_1.0);

        bits.push(BitProof {
            c_bit: c_i_bytes,
            c0,
            s0,
            s1,
        });
    }
    for r in &mut r_bits {
        zeroize_u64s(&mut r.0);
    }
    zeroize_u64s(&mut weighted_sum.0);
    zeroize_u64s(&mut r_last.0);
    zeroize_u64s(&mut blinding.0);
    Ok(RangeProof { bits })
}

pub fn verify_range(commitment: AffinePoint, proof: &RangeProof, context: &[u8]) -> bool {
    if proof.bits.len() != RANGE_BITS || !commitment.is_on_curve() {
        return false;
    }
    let h_pt = generator_h();
    let mut acc = JacPoint::INFINITY;
    for (i, bp) in proof.bits.iter().enumerate() {
        if bp.c0.is_zero() {
            return false;
        }
        let c_i = match AffinePoint::from_bytes(&bp.c_bit) {
            Ok(p) if p.is_on_curve() => p,
            _ => return false,
        };
        let c_i_minus_h = point_sub(c_i, h_pt);
        let idx_bytes = (i as u16).to_be_bytes();

        let a0 = point_add(mul_g(bp.s0), scalar_mul(bp.c0, c_i));
        let c1 = hash_scalar(
            b"Mastercoin:RangeBit0:v1",
            &[context, &idx_bytes, &bp.c_bit, &a0.to_bytes()],
        );
        let a1 = point_add(mul_g(bp.s1), scalar_mul(c1, c_i_minus_h));
        let c0_check = hash_scalar(
            b"Mastercoin:RangeBit1:v1",
            &[context, &idx_bytes, &bp.c_bit, &a1.to_bytes()],
        );
        if c0_check != bp.c0 {
            return false;
        }

        // Accumulate 2^i * C_i via i doublings
        let mut scaled = c_i.to_jac();
        for _ in 0..i {
            scaled = scaled.double();
        }
        acc = acc.add(scaled);
    }
    acc.to_affine() == commitment
}

pub fn prove_ring_spend(
    ring: &[(AffinePoint, AffinePoint)],
    secret_index: usize,
    mut delta: Scalar,
    mut note_sk: Scalar,
    c_in_blinded: AffinePoint,
    nullifier: AffinePoint,
    message: &[u8],
) -> RingProof {
    let n_ring = ring.len();
    let mut challenges = vec![Scalar::ZERO; n_ring];
    let mut responses = vec![(Scalar::ZERO, Scalar::ZERO); n_ring];

    let (_, p_k) = ring[secret_index];
    let mut a_delta = random_scalar_from_urandom();
    let mut a_sk = random_scalar_from_urandom();
    let hp_k = hash_point_for_nullifier(p_k);
    // Secret-bearing multiplications (blinding-delta nonce, spend-key nonce):
    // constant-time ladder; ring wraparound uses division-free `wrap_inc_ct`.
    // The per-index loop below only combines public Fiat-Shamir challenges with
    // random responses published in the proof (legacy v1 ring, retired in v2/M2).
    let l_k = mul_g_ct(a_delta);
    let m_k = mul_g_ct(a_sk);
    let r_k = scalar_mul_ct(a_sk, hp_k);

    let next_idx = wrap_inc_ct(secret_index, n_ring);
    challenges[next_idx] = hash_scalar(
        b"Mastercoin:RingSpend:v1",
        &[message, &l_k.to_bytes(), &m_k.to_bytes(), &r_k.to_bytes()],
    );

    let mut idx = next_idx;
    while idx != secret_index {
        let (c_i, p_i) = ring[idx];
        let s_d = random_scalar_from_urandom();
        let s_k = random_scalar_from_urandom();
        responses[idx] = (s_d, s_k);

        let ci = challenges[idx];
        let diff_i = point_sub(c_in_blinded, c_i);
        let hp_i = hash_point_for_nullifier(p_i);

        let l_i = point_add(mul_g(s_d), scalar_mul(ci, diff_i));
        let m_i = point_add(mul_g(s_k), scalar_mul(ci, p_i));
        let r_i = point_add(scalar_mul(s_k, hp_i), scalar_mul(ci, nullifier));

        let next_i = wrap_inc_ct(idx, n_ring);
        challenges[next_i] = hash_scalar(
            b"Mastercoin:RingSpend:v1",
            &[message, &l_i.to_bytes(), &m_i.to_bytes(), &r_i.to_bytes()],
        );
        idx = next_i;
    }

    let ck = challenges[secret_index];
    responses[secret_index] = (a_delta.sub(ck.mul(delta)), a_sk.sub(ck.mul(note_sk)));
    zeroize_u64s(&mut a_delta.0);
    zeroize_u64s(&mut a_sk.0);
    zeroize_u64s(&mut delta.0);
    zeroize_u64s(&mut note_sk.0);
    RingProof {
        c0: challenges[0],
        responses,
    }
}

pub fn verify_ring_spend(
    ring: &[(AffinePoint, AffinePoint)],
    c_in_blinded: AffinePoint,
    nullifier: AffinePoint,
    message: &[u8],
    proof: &RingProof,
) -> bool {
    let n_ring = ring.len();
    if n_ring == 0 || proof.responses.len() != n_ring {
        return false;
    }
    if !c_in_blinded.is_on_curve() || !nullifier.is_on_curve() || proof.c0.is_zero() {
        return false;
    }

    let mut c = proof.c0;
    for (i, &(c_i, p_i)) in ring.iter().enumerate() {
        if !c_i.is_on_curve() || !p_i.is_on_curve() {
            return false;
        }
        let (s_d, s_k) = proof.responses[i];
        let diff_i = point_sub(c_in_blinded, c_i);
        let hp_i = hash_point_for_nullifier(p_i);

        let l_i = point_add(mul_g(s_d), scalar_mul(c, diff_i));
        let m_i = point_add(mul_g(s_k), scalar_mul(c, p_i));
        let r_i = point_add(scalar_mul(s_k, hp_i), scalar_mul(c, nullifier));

        c = hash_scalar(
            b"Mastercoin:RingSpend:v1",
            &[message, &l_i.to_bytes(), &m_i.to_bytes(), &r_i.to_bytes()],
        );
    }
    c == proof.c0
}

pub fn prove_schnorr(secret: Scalar, context: &[u8]) -> SchnorrProof {
    let k = random_scalar_from_urandom();
    let r_pt = mul_g_ct(k);
    let r_bytes = r_pt.to_bytes();
    let pub_bytes = mul_g_ct(secret).to_bytes();
    let e = hash_scalar(b"Mastercoin:Balance:v1", &[context, &pub_bytes, &r_bytes]);
    let s = k.sub(e.mul(secret));
    SchnorrProof {
        r_point: r_bytes,
        s,
    }
}

pub fn verify_schnorr(pub_pt: AffinePoint, proof: &SchnorrProof, context: &[u8]) -> bool {
    let r_pt = match AffinePoint::from_bytes(&proof.r_point) {
        Ok(p) if p.is_on_curve() => p,
        _ => return false,
    };
    let e = hash_scalar(
        b"Mastercoin:Balance:v1",
        &[context, &pub_pt.to_bytes(), &proof.r_point],
    );
    let lhs = point_add(mul_g(proof.s), scalar_mul(e, pub_pt));
    lhs == r_pt
}

pub fn verify_shielded_transfer(
    ring: &[(AffinePoint, AffinePoint)],
    tx: &ShieldedTransfer,
) -> Result<(), String> {
    if tx.ring_size == 0 || (tx.ring_size as usize) > ring.len() {
        return Err("invalid ring_size".to_string());
    }
    if tx.exit_amount >= (1u64 << RANGE_BITS) {
        return Err("exit_amount out of range".to_string());
    }
    if tx.exit_amount > 0 && tx.exit_address.is_empty() {
        return Err("exit_amount > 0 requires exit_address".to_string());
    }
    if tx.exit_amount == 0 && !tx.exit_address.is_empty() {
        return Err("in-pool transfer must not set exit_address".to_string());
    }
    if tx.outputs.is_empty() && tx.exit_amount == 0 {
        return Err("transfer must have at least one output or exit".to_string());
    }

    let c_in_blinded =
        AffinePoint::from_bytes(&tx.c_in_blinded).map_err(|e| format!("c_in_blinded: {}", e))?;
    let nullifier =
        AffinePoint::from_bytes(&tx.nullifier).map_err(|e| format!("nullifier: {}", e))?;
    if !c_in_blinded.is_on_curve() || !nullifier.is_on_curve() {
        return Err("input commitment or nullifier not on curve".to_string());
    }

    let msg = tx.digest();
    let sub_ring = &ring[..(tx.ring_size as usize)];

    if !verify_ring_spend(sub_ring, c_in_blinded, nullifier, &msg, &tx.ring_proof) {
        return Err("ring spend proof invalid".to_string());
    }

    let mut sum_out = AffinePoint::INFINITY;
    for (idx, out) in tx.outputs.iter().enumerate() {
        let c_out =
            AffinePoint::from_bytes(&out.commitment).map_err(|e| format!("c_out: {}", e))?;
        let p_out = AffinePoint::from_bytes(&out.note_pk).map_err(|e| format!("p_out: {}", e))?;
        if !c_out.is_on_curve() || !p_out.is_on_curve() {
            return Err("output point not on curve".to_string());
        }
        let mut rp_ctx = Vec::with_capacity(33 + 2 + 33);
        rp_ctx.extend_from_slice(&tx.nullifier);
        rp_ctx.extend_from_slice(&(idx as u16).to_be_bytes());
        rp_ctx.extend_from_slice(&out.note_pk);
        if !verify_range(c_out, &out.range_proof, &rp_ctx) {
            return Err(format!("output {} range proof invalid", idx));
        }
        sum_out = point_add(sum_out, c_out);
    }

    if tx.exit_amount > 0 {
        sum_out = point_add(sum_out, mul_h(Scalar::from_u64(tx.exit_amount)));
    }
    let diff = point_sub(c_in_blinded, sum_out);
    if !verify_schnorr(diff, &tx.balance_proof, &msg) {
        return Err("value conservation proof invalid".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Independent Stateless Pool Transcript Replay
// ---------------------------------------------------------------------------
#[derive(Debug)]
pub struct ReplayResult {
    pub state_root_hex: String,
    pub total_notes: usize,
    pub total_nullifiers: usize,
    pub pegged_in: u64,
    pub pegged_out: u64,
    pub verified_transfers: usize,
}

pub fn replay_pool_transcript(data: &[u8]) -> Result<ReplayResult, String> {
    let mut cur = Cursor::new(data);
    let property_id = cur.read_u32()?;
    let event_count = cur.read_u32()? as usize;

    let mut notes: Vec<(AffinePoint, AffinePoint)> = Vec::new();
    let mut nullifiers: BTreeSet<[u8; 33]> = BTreeSet::new();
    let mut pegged_in: u64 = 0;
    let mut pegged_out: u64 = 0;
    let mut verified_transfers: usize = 0;

    for seq in 0..event_count {
        let kind = cur.read_u8()?;
        match kind {
            0 => {
                // pegin
                let pub_amt = cur.read_u64()?;
                let note_cnt = cur.read_u16()? as usize;
                pegged_in = pegged_in.checked_add(pub_amt).ok_or("pegged_in overflow")?;
                for _ in 0..note_cnt {
                    let c_bytes = cur.read_33()?;
                    let p_bytes = cur.read_33()?;
                    let c_pt = AffinePoint::from_bytes(&c_bytes)?;
                    let p_pt = AffinePoint::from_bytes(&p_bytes)?;
                    if !c_pt.is_on_curve() || !p_pt.is_on_curve() {
                        return Err(format!("pegin event {} has off-curve note", seq));
                    }
                    notes.push((c_pt, p_pt));
                }
            }
            1 | 2 => {
                // 1 = in-pool transfer, 2 = pegout
                let tx_len = cur.read_u32()? as usize;
                let tx_bytes = cur.read_exact(tx_len)?;
                let tx = ShieldedTransfer::deserialize(tx_bytes)?;
                if nullifiers.contains(&tx.nullifier) {
                    return Err(format!("event {} reuses nullifier", seq));
                }
                verify_shielded_transfer(&notes, &tx)
                    .map_err(|e| format!("event {} verification failed: {}", seq, e))?;
                nullifiers.insert(tx.nullifier);
                for out in &tx.outputs {
                    let c_pt = AffinePoint::from_bytes(&out.commitment)?;
                    let p_pt = AffinePoint::from_bytes(&out.note_pk)?;
                    notes.push((c_pt, p_pt));
                }
                if kind == 2 {
                    pegged_out = pegged_out
                        .checked_add(tx.exit_amount)
                        .ok_or("pegged_out overflow")?;
                }
                verified_transfers += 1;
            }
            other => return Err(format!("unknown event kind {} at seq {}", other, seq)),
        }
    }

    if pegged_out > pegged_in {
        return Err(format!(
            "supply violation: pegged_out={} > pegged_in={}",
            pegged_out, pegged_in
        ));
    }

    let mut h = Sha256::new();
    h.update(b"Mastercoin:PoolRoot:v1");
    h.update(&property_id.to_be_bytes());
    h.update(&pegged_in.to_be_bytes());
    h.update(&pegged_out.to_be_bytes());
    for (c_pt, p_pt) in &notes {
        h.update(&c_pt.to_bytes());
        h.update(&p_pt.to_bytes());
    }
    for nf in &nullifiers {
        h.update(nf);
    }
    let root = h.finalize();
    let hex: String = root.iter().map(|b| format!("{:02x}", b)).collect();

    Ok(ReplayResult {
        state_root_hex: hex,
        total_notes: notes.len(),
        total_nullifiers: nullifiers.len(),
        pegged_in,
        pegged_out,
        verified_transfers,
    })
}

/// Build a synthetic valid ShieldedTransfer in Rust for benchmarking prove/verify speed.
pub fn build_bench_transfer(ring_size: usize) -> (Vec<(AffinePoint, AffinePoint)>, ShieldedTransfer, f64) {
    let mut ring = Vec::with_capacity(ring_size);
    let note_sk = random_scalar_from_urandom();
    let p_k = mul_g_ct(note_sk);
    let input_val: u64 = 10_000_000_000;
    let input_blind = random_scalar_from_urandom();
    let c_k = pedersen_commit(input_val, input_blind);
    ring.push((c_k, p_k));
    for i in 1..ring_size {
        let sk_i = random_scalar_from_urandom();
        let bl_i = random_scalar_from_urandom();
        ring.push((pedersen_commit(1_000_000 + i as u64, bl_i), mul_g_ct(sk_i)));
    }

    let t0 = std::time::Instant::now();
    let delta = random_scalar_from_urandom();
    let c_in_blinded = point_add_ct(c_k, mul_g_ct(delta));
    let nullifier = compute_nullifier(note_sk, p_k);
    let nf_bytes = nullifier.to_bytes();

    let out_vals = [3_000_000_000u64, 7_000_000_000u64];
    let mut out_blindings = Vec::with_capacity(2);
    let mut outputs = Vec::with_capacity(2);
    for (idx, &val) in out_vals.iter().enumerate() {
        let r_out = random_scalar_from_urandom();
        let c_out = pedersen_commit(val, r_out);
        let p_out = mul_g_ct(random_scalar_from_urandom());
        let p_out_bytes = p_out.to_bytes();
        let mut rp_ctx = Vec::with_capacity(68);
        rp_ctx.extend_from_slice(&nf_bytes);
        rp_ctx.extend_from_slice(&(idx as u16).to_be_bytes());
        rp_ctx.extend_from_slice(&p_out_bytes);
        let rp = prove_range(val, r_out, &rp_ctx).unwrap();
        outputs.push(ShieldedOutput {
            commitment: c_out.to_bytes(),
            note_pk: p_out_bytes,
            envelope_bytes: vec![0u8; 96],
            range_proof: rp,
        });
        out_blindings.push(r_out);
    }

    let mut tx = ShieldedTransfer {
        ring_size: ring_size as u32,
        c_in_blinded: c_in_blinded.to_bytes(),
        nullifier: nf_bytes,
        outputs,
        exit_amount: 0,
        exit_address: String::new(),
        ring_proof: RingProof {
            c0: Scalar::ZERO,
            responses: Vec::new(),
        },
        balance_proof: SchnorrProof {
            r_point: [0u8; 33],
            s: Scalar::ZERO,
        },
    };
    let msg = tx.digest();
    tx.ring_proof = prove_ring_spend(&ring, 0, delta, note_sk, c_in_blinded, nullifier, &msg);
    let dr = input_blind
        .add(delta)
        .sub(out_blindings[0])
        .sub(out_blindings[1]);
    tx.balance_proof = prove_schnorr(dr, &msg);
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    (ring, tx, prove_ms)
}

// ---------------------------------------------------------------------------
// V2 Privacy Transfer: Fixed 2-Output Arity + 688-byte 64-bit Bulletproofs
// ---------------------------------------------------------------------------
#[derive(Clone, Debug)]
pub struct ShieldedOutputV2 {
    pub commitment: [u8; 33],
    pub note_pk: [u8; 33],
    pub envelope_bytes: [u8; 96], // Fixed-size encrypted envelope (no memo length leak)
    pub range_proof: BulletproofRangeProof,
}

#[derive(Clone, Debug)]
pub struct ShieldedTransferV2 {
    pub ring_size: u32,
    pub c_in_blinded: [u8; 33],
    pub nullifier: [u8; 33],
    pub outputs: [ShieldedOutputV2; 2], // Always exactly 2 outputs (zero-value dummy padded)
    pub ring_proof: RingProof,
    pub balance_proof: SchnorrProof,
}

impl ShieldedTransferV2 {
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"Mastercoin:ShieldedTxV2:v1");
        h.update(&self.ring_size.to_be_bytes());
        h.update(&self.c_in_blinded);
        h.update(&self.nullifier);
        for out in &self.outputs {
            h.update(&out.commitment);
            h.update(&out.note_pk);
            h.update(&out.envelope_bytes);
        }
        h.finalize()
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.ring_size.to_be_bytes());
        out.extend_from_slice(&self.c_in_blinded);
        out.extend_from_slice(&self.nullifier);
        for o in &self.outputs {
            out.extend_from_slice(&o.commitment);
            out.extend_from_slice(&o.note_pk);
            out.extend_from_slice(&o.envelope_bytes);
            out.extend_from_slice(&o.range_proof.serialize());
        }
        out.extend_from_slice(&self.ring_proof.serialize());
        out.extend_from_slice(&self.balance_proof.serialize());
        out
    }
}

pub fn verify_shielded_transfer_v2(
    ring: &[(AffinePoint, AffinePoint)],
    tx: &ShieldedTransferV2,
) -> Result<(), String> {
    if tx.ring_size == 0 || (tx.ring_size as usize) > ring.len() {
        return Err("invalid ring_size".to_string());
    }
    let c_in_blinded =
        AffinePoint::from_bytes(&tx.c_in_blinded).map_err(|e| format!("c_in_blinded: {}", e))?;
    let nullifier =
        AffinePoint::from_bytes(&tx.nullifier).map_err(|e| format!("nullifier: {}", e))?;
    if !c_in_blinded.is_on_curve() || !nullifier.is_on_curve() {
        return Err("input commitment or nullifier not on curve".to_string());
    }
    let msg = tx.digest();
    let sub_ring = &ring[..(tx.ring_size as usize)];
    if !verify_ring_spend(sub_ring, c_in_blinded, nullifier, &msg, &tx.ring_proof) {
        return Err("ring spend proof invalid".to_string());
    }

    let mut sum_out = AffinePoint::INFINITY;
    for (idx, out) in tx.outputs.iter().enumerate() {
        let c_out =
            AffinePoint::from_bytes(&out.commitment).map_err(|e| format!("c_out: {}", e))?;
        let p_out = AffinePoint::from_bytes(&out.note_pk).map_err(|e| format!("p_out: {}", e))?;
        if !c_out.is_on_curve() || !p_out.is_on_curve() {
            return Err("output point not on curve".to_string());
        }
        let mut rp_ctx = Vec::with_capacity(68);
        rp_ctx.extend_from_slice(&tx.nullifier);
        rp_ctx.extend_from_slice(&(idx as u16).to_be_bytes());
        rp_ctx.extend_from_slice(&out.note_pk);
        if !verify_bulletproof_64(c_out, &out.range_proof, &rp_ctx) {
            return Err(format!("output {} bulletproof invalid", idx));
        }
        sum_out = point_add(sum_out, c_out);
    }

    let diff = point_sub(c_in_blinded, sum_out);
    if !verify_schnorr(diff, &tx.balance_proof, &msg) {
        return Err("value conservation proof invalid".to_string());
    }
    Ok(())
}

pub fn build_bench_transfer_v2(
    ring_size: usize,
    out0_val: u64,
    out1_val: u64,
) -> (Vec<(AffinePoint, AffinePoint)>, ShieldedTransferV2, f64) {
    let input_val = out0_val.checked_add(out1_val).expect("overflow");
    let mut ring = Vec::with_capacity(ring_size);
    let note_sk = random_scalar_from_urandom();
    let p_k = mul_g(note_sk);
    let input_blind = random_scalar_from_urandom();
    let c_k = pedersen_commit(input_val, input_blind);
    ring.push((c_k, p_k));
    for i in 1..ring_size {
        let sk_i = random_scalar_from_urandom();
        let bl_i = random_scalar_from_urandom();
        ring.push((pedersen_commit(1_000_000 + i as u64, bl_i), mul_g(sk_i)));
    }

    let t0 = std::time::Instant::now();
    let delta = random_scalar_from_urandom();
    let c_in_blinded = point_add(c_k, mul_g_ct(delta));
    let nullifier = compute_nullifier(note_sk, p_k);
    let nf_bytes = nullifier.to_bytes();

    let out_vals = [out0_val, out1_val];
    let mut out_blindings = [Scalar::ZERO; 2];
    let mut built_outs: Vec<ShieldedOutputV2> = Vec::with_capacity(2);
    for (idx, &val) in out_vals.iter().enumerate() {
        let r_out = random_scalar_from_urandom();
        let c_out = pedersen_commit(val, r_out);
        let p_out = mul_g(random_scalar_from_urandom());
        let p_out_bytes = p_out.to_bytes();
        let mut rp_ctx = Vec::with_capacity(68);
        rp_ctx.extend_from_slice(&nf_bytes);
        rp_ctx.extend_from_slice(&(idx as u16).to_be_bytes());
        rp_ctx.extend_from_slice(&p_out_bytes);
        let rp = prove_bulletproof_64(val, r_out, &rp_ctx);
        built_outs.push(ShieldedOutputV2 {
            commitment: c_out.to_bytes(),
            note_pk: p_out_bytes,
            envelope_bytes: [0u8; 96],
            range_proof: rp,
        });
        out_blindings[idx] = r_out;
    }

    let [o0, o1]: [ShieldedOutputV2; 2] = built_outs.try_into().unwrap();
    let mut tx = ShieldedTransferV2 {
        ring_size: ring_size as u32,
        c_in_blinded: c_in_blinded.to_bytes(),
        nullifier: nf_bytes,
        outputs: [o0, o1],
        ring_proof: RingProof {
            c0: Scalar::ZERO,
            responses: Vec::new(),
        },
        balance_proof: SchnorrProof {
            r_point: [0u8; 33],
            s: Scalar::ZERO,
        },
    };
    let msg = tx.digest();
    tx.ring_proof = prove_ring_spend(&ring, 0, delta, note_sk, c_in_blinded, nullifier, &msg);
    let dr = input_blind
        .add(delta)
        .sub(out_blindings[0])
        .sub(out_blindings[1]);
    tx.balance_proof = prove_schnorr(dr, &msg);
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    (ring, tx, prove_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prove_range_bit0_and_bit1_branchless_transcript_identical() {
        let h_pt = generator_h();
        let r_i = Scalar::from_u64(0x1234_5678_9abc_def0);
        let k0 = Scalar::from_u64(0x0fed_cba9_8765_4321);
        let s1_0 = Scalar::from_u64(0x1111_2222_3333_4444);
        let k1 = Scalar::from_u64(0x5555_6666_7777_8888);
        let s0_1 = Scalar::from_u64(0x9999_aaaa_bbbb_cccc);
        let ctx = b"range-bit-transcript-parity-v1";

        for idx in [0u16, 1, 19, 39] {
            let idx_bytes = idx.to_be_bytes();
            for b_i in [0u64, 1u64] {
                let c_i = pedersen_commit(b_i, r_i);
                let c_i_bytes = c_i.to_bytes();
                let c_i_minus_h = point_sub(c_i, h_pt);

                let (c0, s0, s1) = prove_range_bit_ct(
                    b_i,
                    r_i,
                    c_i,
                    &c_i_bytes,
                    c_i_minus_h,
                    &idx_bytes,
                    ctx,
                    k0,
                    s1_0,
                    k1,
                    s0_1,
                );

                // Legacy branching reference formula (must match byte-for-byte):
                let (ref_c0, ref_s0, ref_s1) = if b_i == 0 {
                    let a0 = mul_g(k0);
                    let c1 = hash_scalar(
                        b"Mastercoin:RangeBit0:v1",
                        &[ctx, &idx_bytes, &c_i_bytes, &a0.to_bytes()],
                    );
                    let a1 = point_add(mul_g(s1_0), scalar_mul(c1, c_i_minus_h));
                    let c0 = hash_scalar(
                        b"Mastercoin:RangeBit1:v1",
                        &[ctx, &idx_bytes, &c_i_bytes, &a1.to_bytes()],
                    );
                    let s0 = k0.sub(c0.mul(r_i));
                    (c0, s0, s1_0)
                } else {
                    let a1 = mul_g(k1);
                    let c0 = hash_scalar(
                        b"Mastercoin:RangeBit1:v1",
                        &[ctx, &idx_bytes, &c_i_bytes, &a1.to_bytes()],
                    );
                    let a0 = point_add(mul_g(s0_1), scalar_mul(c0, c_i));
                    let c1 = hash_scalar(
                        b"Mastercoin:RangeBit0:v1",
                        &[ctx, &idx_bytes, &c_i_bytes, &a0.to_bytes()],
                    );
                    let s1 = k1.sub(c1.mul(r_i));
                    (c0, s0_1, s1)
                };

                assert_eq!(c0.to_be_bytes(), ref_c0.to_be_bytes(), "c0 mismatch for b_i={b_i}, idx={idx}");
                assert_eq!(s0.to_be_bytes(), ref_s0.to_be_bytes(), "s0 mismatch for b_i={b_i}, idx={idx}");
                assert_eq!(s1.to_be_bytes(), ref_s1.to_be_bytes(), "s1 mismatch for b_i={b_i}, idx={idx}");

                // Directly check the verifier ring equations for this bit.
                let a0_v = point_add(mul_g(s0), scalar_mul(c0, c_i));
                let c1_v = hash_scalar(
                    b"Mastercoin:RangeBit0:v1",
                    &[ctx, &idx_bytes, &c_i_bytes, &a0_v.to_bytes()],
                );
                let a1_v = point_add(mul_g(s1), scalar_mul(c1_v, c_i_minus_h));
                let c0_check = hash_scalar(
                    b"Mastercoin:RangeBit1:v1",
                    &[ctx, &idx_bytes, &c_i_bytes, &a1_v.to_bytes()],
                );
                assert_eq!(c0_check, c0, "bit verifier failed for b_i={b_i}, idx={idx}");
            }
        }
    }

    #[test]
    fn test_prove_range_verify_and_wire_format_for_bit0_and_bit1_values() {
        let ctx = b"range-wire-format-v1";
        let expected_wire_len = 2 + RANGE_BITS * (33 + 32 + 32 + 32);
        assert_eq!(expected_wire_len, 5162);

        let test_values = [
            0u64,                        // all bit-0
            1u64,                        // LSB bit-1, rest bit-0
            1u64 << (RANGE_BITS - 1),    // MSB bit-1, rest bit-0
            0x55_5555_5555u64,           // alternating 0/1 bits
            0xAA_AAAA_AAAAu64,           // alternating 1/0 bits
            (1u64 << RANGE_BITS) - 1,    // all bit-1
        ];
        for (k, &val) in test_values.iter().enumerate() {
            let blinding = Scalar::from_u64(0xCAFE_BABE_0001 + (k as u64) * 97);
            let commit = pedersen_commit(val, blinding);
            let proof = prove_range(val, blinding, ctx).expect("prove_range failed");
            assert_eq!(proof.bits.len(), RANGE_BITS);
            assert!(
                verify_range(commit, &proof, ctx),
                "verify_range failed for val=0x{val:x}"
            );

            // Wire/transcript format unchanged: 2-byte big-endian bit count + 40 * 129-byte BitProofs.
            let wire = proof.serialize();
            assert_eq!(wire.len(), expected_wire_len);
            assert_eq!(&wire[0..2], &(RANGE_BITS as u16).to_be_bytes());
            let decoded = RangeProof::deserialize(&wire).expect("deserialize failed");
            assert_eq!(decoded.serialize(), wire);
            assert!(verify_range(commit, &decoded, ctx));

            // Wrong context or wrong commitment must reject.
            assert!(!verify_range(commit, &decoded, b"wrong-ctx"));
            let wrong_commit = pedersen_commit(val ^ 1, blinding);
            assert!(!verify_range(wrong_commit, &decoded, ctx));
        }
    }
}
