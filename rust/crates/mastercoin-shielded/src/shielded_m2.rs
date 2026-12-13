//! Mastercoin Privacy Foundation Milestone 2 (`ShieldedTransferM2`, wire version 3-alpha / M2):
//!   - Decoy ring indices (`ring_indices: Vec<u32>`, strictly ascending unique indices)
//!     giving O(1) proof size regardless of total pool size N.
//!   - Blinded Confidential Asset tags (`A_out = H_asset + r_a * G`) + 1-of-K Asset Surjection
//!     Proofs (`surjection.rs`) hiding BOTH amounts AND which Omni property moved!
//!   - 64-bit Bulletproofs over `A_out` (`C_out = v * A_out + r_v * G`)
//!   - Multi-input atomic multi-asset balance conservation (supports Blinded Atomic DEX Swaps!).

use crate::bulletproofs::{
    prove_bulletproof_64_with_base, verify_bulletproof_64_with_base, BulletproofRangeProof,
};
use crate::secp256k1::{
    asset_generator, mul_g_ct, point_add, point_sub, random_scalar_from_urandom, scalar_mul,
    scalar_mul_ct, AffinePoint, Scalar,
};
use crate::sha256::Sha256;
use crate::shielded::{prove_schnorr, verify_schnorr, RingProof, SchnorrProof};
use crate::shielded_v2::{triptych_depth, InputProofV2, ShieldedExitV2};
use crate::triptych::{compute_triptych_nullifier, prove_triptych, verify_triptych};
use crate::surjection::{
    blind_asset_tag, prove_asset_surjection, verify_asset_surjection, AssetSurjectionProof,
};
use std::collections::BTreeSet;

pub const WIRE_VERSION_M2: u8 = 0x22; // v2.2: Decoy rings + Blinded Confidential Assets

#[derive(Clone, Debug)]
pub struct DecoyInputM2 {
    /// Strictly ascending unique indices into the pool note list (O(1) fixed decoy ring).
    pub ring_indices: Vec<u32>,
    pub c_in_blinded: [u8; 33],
    pub nullifier: [u8; 33],
    /// Kind-tagged membership/spend proof (see `shielded_v2::InputProofV2`):
    /// M2 mandates power-of-two decoy rings >= 2 and Triptych proofs only (`P4-F7`).
    pub proof: InputProofV2,
}

#[derive(Clone, Debug)]
pub struct BlindedOutputM2 {
    pub commitment: [u8; 33],
    pub blinded_asset_tag: [u8; 33], // A_out = H_asset + r_a * G
    pub note_pk: [u8; 33],
    pub envelope_bytes: Vec<u8>,
    pub range_proof: BulletproofRangeProof,
    pub surjection_proof: AssetSurjectionProof,
}

#[derive(Clone, Debug)]
pub struct ShieldedTransferM2 {
    pub version: u8,
    pub pool_id: [u8; 32],
    pub inputs: Vec<DecoyInputM2>,
    pub outputs: Vec<BlindedOutputM2>,
    pub exits: Vec<ShieldedExitV2>,
    pub balance_proof: SchnorrProof,
}

#[derive(Clone)]
pub struct DecoyInputWitnessM2 {
    pub ring_indices: Vec<u32>,
    pub secret_pos_in_ring: usize,
    #[allow(dead_code)]
    pub amount: u64,
    #[allow(dead_code)]
    pub asset_id: u32,
    pub blinding: Scalar, // total G-blinding of C_k = amount * H_asset + blinding * G
    pub note_sk: Scalar,
}

impl std::fmt::Debug for DecoyInputWitnessM2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecoyInputWitnessM2")
            .field("ring_len", &self.ring_indices.len())
            .field("secret_pos_in_ring", &self.secret_pos_in_ring)
            .field("blinding", &"[redacted]")
            .field("note_sk", &"[redacted]")
            .finish()
    }
}

#[derive(Clone)]
pub struct BlindedOutputSpecM2 {
    pub amount: u64,
    pub asset_id: u32,
    pub note_pk: [u8; 33],
    pub envelope_bytes: Vec<u8>,
    /// Optional caller-supplied asset blinding `r_a` and value blinding `r_v`
    /// so external wallets can pre-compute `C_out` and encrypt `total_blinding = v*r_a + r_v`
    /// inside Hybrid PQ envelopes before calling `prove-m2`.
    pub r_a: Option<Scalar>,
    pub r_v: Option<Scalar>,
}

impl std::fmt::Debug for BlindedOutputSpecM2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindedOutputSpecM2")
            .field("amount", &self.amount)
            .field("asset_id", &self.asset_id)
            .field("envelope_len", &self.envelope_bytes.len())
            .field("r_a", &self.r_a.as_ref().map(|_| "[redacted]"))
            .field("r_v", &self.r_v.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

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
    fn read_32(&mut self) -> Result<[u8; 32], String> {
        Ok(self.read_exact(32)?.try_into().unwrap())
    }
    fn read_33(&mut self) -> Result<[u8; 33], String> {
        Ok(self.read_exact(33)?.try_into().unwrap())
    }
    fn read_scalar(&mut self) -> Result<Scalar, String> {
        let b = self.read_32()?;
        Scalar::from_be_bytes_exact(&b).ok_or_else(|| "scalar >= N".to_string())
    }
}

impl ShieldedTransferM2 {
    /// Canonical transaction digest binding pool_id, every referenced ring note's
    /// `(index, commitment C_i, note_pk P_i)`, input commitments & nullifiers,
    /// outputs (commitments, blinded asset tags, note pubkeys, envelopes), and exits.
    pub fn digest(&self, pool_notes: &[(AffinePoint, AffinePoint)]) -> Result<[u8; 32], String> {
        let mut h = Sha256::new();
        h.update(b"Mastercoin:ShieldedTx:M2:v2");
        h.update(&[self.version]);
        h.update(&self.pool_id);
        h.update(&(self.inputs.len() as u16).to_be_bytes());
        for inp in &self.inputs {
            h.update(&(inp.ring_indices.len() as u16).to_be_bytes());
            for &idx in &inp.ring_indices {
                let &(c_i, p_i) = pool_notes
                    .get(idx as usize)
                    .ok_or_else(|| format!("M2 digest: ring index {} out of range", idx))?;
                if !c_i.is_on_curve() || !p_i.is_on_curve() {
                    return Err(format!("M2 digest: ring note {} off-curve", idx));
                }
                h.update(&idx.to_be_bytes());
                h.update(&c_i.to_bytes());
                h.update(&p_i.to_bytes());
            }
            h.update(&inp.c_in_blinded);
            h.update(&inp.nullifier);
        }
        h.update(&(self.outputs.len() as u16).to_be_bytes());
        for out in &self.outputs {
            h.update(&out.commitment);
            h.update(&out.blinded_asset_tag);
            h.update(&out.note_pk);
            h.update(&(out.envelope_bytes.len() as u32).to_be_bytes());
            h.update(&out.envelope_bytes);
        }
        h.update(&(self.exits.len() as u16).to_be_bytes());
        for ex in &self.exits {
            h.update(&ex.asset_id.to_be_bytes());
            h.update(&ex.amount.to_be_bytes());
            let ab = ex.exit_address.as_bytes();
            h.update(&(ab.len() as u16).to_be_bytes());
            h.update(ab);
        }
        Ok(h.finalize())
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.version);
        out.extend_from_slice(&self.pool_id);

        out.extend_from_slice(&(self.inputs.len() as u16).to_be_bytes());
        for inp in &self.inputs {
            out.extend_from_slice(&(inp.ring_indices.len() as u16).to_be_bytes());
            for &idx in &inp.ring_indices {
                out.extend_from_slice(&idx.to_be_bytes());
            }
            out.extend_from_slice(&inp.c_in_blinded);
            out.extend_from_slice(&inp.nullifier);
            let rp = inp.proof.serialize();
            out.extend_from_slice(&(rp.len() as u32).to_be_bytes());
            out.extend_from_slice(&rp);
        }

        out.extend_from_slice(&(self.outputs.len() as u16).to_be_bytes());
        for o in &self.outputs {
            out.extend_from_slice(&o.commitment);
            out.extend_from_slice(&o.blinded_asset_tag);
            out.extend_from_slice(&o.note_pk);
            out.extend_from_slice(&(o.envelope_bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(&o.envelope_bytes);
            out.extend_from_slice(&o.range_proof.serialize());
            let sp = o.surjection_proof.serialize();
            out.extend_from_slice(&(sp.len() as u32).to_be_bytes());
            out.extend_from_slice(&sp);
        }

        out.extend_from_slice(&(self.exits.len() as u16).to_be_bytes());
        for ex in &self.exits {
            out.extend_from_slice(&ex.asset_id.to_be_bytes());
            out.extend_from_slice(&ex.amount.to_be_bytes());
            let ab = ex.exit_address.as_bytes();
            out.extend_from_slice(&(ab.len() as u16).to_be_bytes());
            out.extend_from_slice(ab);
        }

        let bp = self.balance_proof.serialize();
        out.extend_from_slice(&(bp.len() as u32).to_be_bytes());
        out.extend_from_slice(&bp);
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let version = cur.read_u8()?;
        if version != WIRE_VERSION_M2 {
            return Err(format!("unsupported M2 version: {}", version));
        }
        let pool_id = cur.read_32()?;

        let num_inputs = cur.read_u16()? as usize;
        if num_inputs > crate::shielded_v2::MAX_WIRE_INPUTS {
            return Err(format!("M2 num_inputs {} exceeds limit", num_inputs));
        }
        let mut inputs = Vec::with_capacity(num_inputs.min(cur.remaining() / 72));
        for _ in 0..num_inputs {
            let k = cur.read_u16()? as usize;
            if k > crate::shielded::MAX_WIRE_RING_SIZE || cur.remaining() < k.saturating_mul(4) {
                return Err(format!("M2 ring_indices count {} invalid", k));
            }
            let mut ring_indices = Vec::with_capacity(k);
            for _ in 0..k {
                ring_indices.push(cur.read_u32()?);
            }
            let c_in_blinded = cur.read_33()?;
            let nullifier = cur.read_33()?;
            let rp_len = cur.read_u32()? as usize;
            let proof = InputProofV2::deserialize(cur.read_exact(rp_len)?)?;
            inputs.push(DecoyInputM2 {
                ring_indices,
                c_in_blinded,
                nullifier,
                proof,
            });
        }

        let num_outputs = cur.read_u16()? as usize;
        if num_outputs > crate::shielded_v2::MAX_WIRE_OUTPUTS {
            return Err(format!("M2 num_outputs {} exceeds limit", num_outputs));
        }
        let mut outputs = Vec::with_capacity(num_outputs.min(cur.remaining() / 107));
        for _ in 0..num_outputs {
            let commitment = cur.read_33()?;
            let blinded_asset_tag = cur.read_33()?;
            let note_pk = cur.read_33()?;
            let ev_len = cur.read_u32()? as usize;
            if ev_len > crate::shielded_v2::MAX_WIRE_ENVELOPE_BYTES {
                return Err(format!("M2 envelope length {} exceeds limit", ev_len));
            }
            let envelope_bytes = cur.read_exact(ev_len)?.to_vec();
            let range_proof =
                BulletproofRangeProof::deserialize(cur.read_exact(BulletproofRangeProof::BYTE_LEN)?)?;
            let sp_len = cur.read_u32()? as usize;
            let surjection_proof = AssetSurjectionProof::deserialize(cur.read_exact(sp_len)?)?;
            outputs.push(BlindedOutputM2 {
                commitment,
                blinded_asset_tag,
                note_pk,
                envelope_bytes,
                range_proof,
                surjection_proof,
            });
        }

        let num_exits = cur.read_u16()? as usize;
        if num_exits > crate::shielded_v2::MAX_WIRE_EXITS {
            return Err(format!("M2 num_exits {} exceeds limit", num_exits));
        }
        let mut exits = Vec::with_capacity(num_exits.min(cur.remaining() / 14));
        for _ in 0..num_exits {
            let asset_id = cur.read_u32()?;
            let amount = cur.read_u64()?;
            let alen = cur.read_u16()? as usize;
            let exit_address = String::from_utf8(cur.read_exact(alen)?.to_vec())
                .map_err(|_| "invalid utf8 exit_address")?;
            exits.push(ShieldedExitV2 {
                asset_id,
                amount,
                exit_address,
            });
        }

        let bp_len = cur.read_u32()? as usize;
        let balance_proof = SchnorrProof::deserialize(cur.read_exact(bp_len)?)?;
        cur.finish()?;

        Ok(ShieldedTransferM2 {
            version,
            pool_id,
            inputs,
            outputs,
            exits,
            balance_proof,
        })
    }

    pub fn serialized_size(&self) -> usize {
        self.serialize().len()
    }
}

pub struct ProveM2Request {
    pub pool_id: [u8; 32],
    pub allowed_asset_ids: Vec<u32>,
    pub pool_notes: Vec<(AffinePoint, AffinePoint)>,
    pub inputs: Vec<DecoyInputWitnessM2>,
    pub outputs: Vec<BlindedOutputSpecM2>,
    pub exits: Vec<ShieldedExitV2>,
}

impl ProveM2Request {
    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let pool_id = cur.read_32()?;
        let acnt = cur.read_u16()? as usize;
        let mut allowed_asset_ids = Vec::with_capacity(acnt);
        for _ in 0..acnt {
            allowed_asset_ids.push(cur.read_u32()?);
        }
        let n_notes = cur.read_u32()? as usize;
        let mut pool_notes = Vec::with_capacity(n_notes);
        for _ in 0..n_notes {
            let c = AffinePoint::from_bytes(&cur.read_33()?)?;
            let p = AffinePoint::from_bytes(&cur.read_33()?)?;
            pool_notes.push((c, p));
        }
        let n_in = cur.read_u16()? as usize;
        let mut inputs = Vec::with_capacity(n_in);
        for _ in 0..n_in {
            let k = cur.read_u16()? as usize;
            let mut ring_indices = Vec::with_capacity(k);
            for _ in 0..k {
                ring_indices.push(cur.read_u32()?);
            }
            let secret_pos_in_ring = cur.read_u16()? as usize;
            let amount = cur.read_u64()?;
            let asset_id = cur.read_u32()?;
            let blinding = cur.read_scalar()?;
            let note_sk = cur.read_scalar()?;
            inputs.push(DecoyInputWitnessM2 {
                ring_indices,
                secret_pos_in_ring,
                amount,
                asset_id,
                blinding,
                note_sk,
            });
        }
        let n_out = cur.read_u16()? as usize;
        let mut outputs = Vec::with_capacity(n_out);
        for _ in 0..n_out {
            let amount = cur.read_u64()?;
            let asset_id = cur.read_u32()?;
            let r_a = cur.read_scalar()?;
            let r_v = cur.read_scalar()?;
            let note_pk = cur.read_33()?;
            let ev_len = cur.read_u32()? as usize;
            let envelope_bytes = cur.read_exact(ev_len)?.to_vec();
            outputs.push(BlindedOutputSpecM2 {
                amount,
                asset_id,
                note_pk,
                envelope_bytes,
                r_a: Some(r_a),
                r_v: Some(r_v),
            });
        }
        let n_ex = cur.read_u16()? as usize;
        let mut exits = Vec::with_capacity(n_ex);
        for _ in 0..n_ex {
            let asset_id = cur.read_u32()?;
            let amount = cur.read_u64()?;
            let alen = cur.read_u16()? as usize;
            let exit_address = String::from_utf8(cur.read_exact(alen)?.to_vec())
                .map_err(|_| "invalid utf8 exit_address")?;
            exits.push(ShieldedExitV2 {
                asset_id,
                amount,
                exit_address,
            });
        }
        Ok(ProveM2Request {
            pool_id,
            allowed_asset_ids,
            pool_notes,
            inputs,
            outputs,
            exits,
        })
    }
}

/// Prove a Milestone 2 transfer with decoy rings and fully blinded Confidential Asset tags.
/// Returns `(tx, output_total_g_blindings)` where `output_total_g_blindings[j] = v_j * r_a_j + r_v_j`
/// is the effective G-blinding of `C_out[j] = v_j * H_{asset_j} + total_blinding_j * G`.
pub fn prove_transfer_m2(
    pool_notes: &[(AffinePoint, AffinePoint)],
    pool_id: [u8; 32],
    allowed_asset_ids: &[u32],
    input_witnesses: &[DecoyInputWitnessM2],
    output_specs: &[BlindedOutputSpecM2],
    exits: &[ShieldedExitV2],
) -> Result<(ShieldedTransferM2, Vec<Scalar>), String> {
    if input_witnesses.is_empty() {
        return Err("M2 transfer requires at least one input".to_string());
    }
    if output_specs.is_empty() && exits.is_empty() {
        return Err("M2 transfer requires at least one output or exit".to_string());
    }

    let mut deltas = Vec::with_capacity(input_witnesses.len());
    let mut c_in_pts = Vec::with_capacity(input_witnesses.len());
    let mut nf_pts = Vec::with_capacity(input_witnesses.len());
    let mut input_shells = Vec::with_capacity(input_witnesses.len());
    let mut sum_in_blinding = Scalar::ZERO;

    for w in input_witnesses {
        if w.ring_indices.is_empty() || w.secret_pos_in_ring >= w.ring_indices.len() {
            return Err("invalid decoy ring_indices or secret_pos_in_ring".to_string());
        }
        // Validate strictly ascending unique indices and bounds for every ring member
        for pair in w.ring_indices.windows(2) {
            if pair[0] >= pair[1] {
                return Err("ring_indices must be strictly ascending and unique".to_string());
            }
        }
        if (*w.ring_indices.last().unwrap() as usize) >= pool_notes.len() {
            return Err("ring index out of bounds".to_string());
        }
        let real_note_idx = w.ring_indices[w.secret_pos_in_ring] as usize;
        let (c_k, _p_k) = pool_notes[real_note_idx];
        let delta = random_scalar_from_urandom();
        let c_in_blinded = point_add(c_k, mul_g_ct(delta));
        // P4-F7: M2 enforces a single canonical nullifier (Triptych linking tag J = sk^-1 * U)
        // by mandating power-of-two decoy rings >= 2. Non-power-of-two rings are rejected so a
        // note can never be double-spent across Triptych (J) and Linear (I) nullifier domains.
        if triptych_depth(w.ring_indices.len()).is_none() {
            return Err(format!(
                "M2 decoy ring size {} must be a power of two >= 2 (P4-F7 single-nullifier mandate)",
                w.ring_indices.len()
            ));
        }
        let nullifier = compute_triptych_nullifier(w.note_sk);

        sum_in_blinding = sum_in_blinding.add(w.blinding).add(delta);
        deltas.push(delta);
        c_in_pts.push(c_in_blinded);
        nf_pts.push(nullifier);
        input_shells.push(DecoyInputM2 {
            ring_indices: w.ring_indices.clone(),
            c_in_blinded: c_in_blinded.to_bytes(),
            nullifier: nullifier.to_bytes(),
            proof: InputProofV2::Linear(RingProof {
                c0: Scalar::ZERO,
                responses: Vec::new(),
            }),
        });
    }

    // Build outputs with blinded asset tags A_out = H_a + r_a*G, Bulletproofs over A_out,
    // and 1-of-K Asset Surjection Proofs hiding which asset a_j is committed.
    let first_nf = input_shells[0].nullifier;
    let mut outputs = Vec::with_capacity(output_specs.len());
    let mut total_out_blindings = Vec::with_capacity(output_specs.len());
    let mut sum_out_blinding = Scalar::ZERO;

    for (idx, spec) in output_specs.iter().enumerate() {
        let asset_pos = allowed_asset_ids
            .iter()
            .position(|&a| a == spec.asset_id)
            .ok_or_else(|| format!("output {} asset_id {} not in allowed_asset_ids", idx, spec.asset_id))?;

        let (a_out, r_a) = match spec.r_a {
            Some(ra) => (point_add(asset_generator(spec.asset_id), mul_g_ct(ra)), ra),
            None => blind_asset_tag(spec.asset_id),
        };
        let r_v = spec.r_v.unwrap_or_else(random_scalar_from_urandom);
        // C_out = v * A_out + r_v * G = v * H_asset + (v * r_a + r_v) * G
        let c_out = point_add(scalar_mul_ct(Scalar::from_u64(spec.amount), a_out), mul_g_ct(r_v));
        let total_g_blinding = Scalar::from_u64(spec.amount).mul(r_a).add(r_v);

        let mut ctx = Vec::with_capacity(32 + 33 + 2 + 33);
        ctx.extend_from_slice(&pool_id);
        ctx.extend_from_slice(&first_nf);
        ctx.extend_from_slice(&(idx as u16).to_be_bytes());
        ctx.extend_from_slice(&spec.note_pk);

        let bp = prove_bulletproof_64_with_base(spec.amount, r_v, a_out, &ctx);
        let surj = prove_asset_surjection(allowed_asset_ids, asset_pos, r_a, a_out, &ctx)?;

        sum_out_blinding = sum_out_blinding.add(total_g_blinding);
        total_out_blindings.push(total_g_blinding);
        outputs.push(BlindedOutputM2 {
            commitment: c_out.to_bytes(),
            blinded_asset_tag: a_out.to_bytes(),
            note_pk: spec.note_pk,
            envelope_bytes: spec.envelope_bytes.clone(),
            range_proof: bp,
            surjection_proof: surj,
        });
    }

    let mut tx = ShieldedTransferM2 {
        version: WIRE_VERSION_M2,
        pool_id,
        inputs: input_shells,
        outputs,
        exits: exits.to_vec(),
        balance_proof: SchnorrProof {
            r_point: [0u8; 33],
            s: Scalar::ZERO,
        },
    };
    let msg = tx.digest(pool_notes)?;

    for (i, w) in input_witnesses.iter().enumerate() {
        let decoy_ring: Vec<(AffinePoint, AffinePoint)> = w
            .ring_indices
            .iter()
            .map(|&idx| pool_notes[idx as usize])
            .collect();
        let mut inp_msg = Vec::with_capacity(34);
        inp_msg.extend_from_slice(&msg);
        inp_msg.extend_from_slice(&(i as u16).to_be_bytes());
        let depth = triptych_depth(decoy_ring.len()).ok_or_else(|| {
            format!(
                "M2 decoy ring size {} must be a power of two >= 2 (P4-F7)",
                decoy_ring.len()
            )
        })?;
        tx.inputs[i].proof = InputProofV2::Triptych(prove_triptych(
            &decoy_ring,
            depth,
            w.secret_pos_in_ring,
            deltas[i],
            w.note_sk,
            c_in_pts[i],
            nf_pts[i],
            &inp_msg,
        )?);
    }

    let dr = sum_in_blinding.sub(sum_out_blinding);
    tx.balance_proof = prove_schnorr(dr, &msg);
    Ok((tx, total_out_blindings))
}

pub fn verify_transfer_m2(
    pool_notes: &[(AffinePoint, AffinePoint)],
    expected_pool_id: &[u8; 32],
    allowed_asset_ids: &[u32],
    tx: &ShieldedTransferM2,
) -> Result<(), String> {
    if tx.version != WIRE_VERSION_M2 {
        return Err(format!("invalid M2 version: {}", tx.version));
    }
    if &tx.pool_id != expected_pool_id {
        return Err("pool_id mismatch".to_string());
    }
    if tx.inputs.is_empty() || (tx.outputs.is_empty() && tx.exits.is_empty()) {
        return Err("empty inputs or outputs/exits".to_string());
    }

    for (i, inp) in tx.inputs.iter().enumerate() {
        if inp.ring_indices.is_empty() {
            return Err(format!("input {} empty ring_indices", i));
        }
        for pair in inp.ring_indices.windows(2) {
            if pair[0] >= pair[1] {
                return Err(format!("input {} ring_indices not strictly ascending", i));
            }
        }
        if (*inp.ring_indices.last().unwrap() as usize) >= pool_notes.len() {
            return Err(format!("input {} ring index out of range", i));
        }
    }

    let msg = tx.digest(pool_notes)?;
    let mut seen_nullifiers: BTreeSet<[u8; 33]> = BTreeSet::new();
    let mut sum_in = AffinePoint::INFINITY;

    for (i, inp) in tx.inputs.iter().enumerate() {
        if !seen_nullifiers.insert(inp.nullifier) {
            return Err(format!("input {} duplicate nullifier", i));
        }
        let c_in = AffinePoint::from_bytes(&inp.c_in_blinded)?;
        let nf = AffinePoint::from_bytes(&inp.nullifier)?;
        if !c_in.is_on_curve() || !nf.is_on_curve() {
            return Err(format!("input {} off-curve point", i));
        }
        let decoy_ring: Vec<(AffinePoint, AffinePoint)> = inp
            .ring_indices
            .iter()
            .map(|&idx| pool_notes[idx as usize])
            .collect();
        let mut inp_msg = Vec::with_capacity(34);
        inp_msg.extend_from_slice(&msg);
        inp_msg.extend_from_slice(&(i as u16).to_be_bytes());
        let proof_ok = match &inp.proof {
            InputProofV2::Linear(_) => {
                // P4-F7: Linear input proofs are retired on M2 so every note has a single
                // canonical nullifier (Triptych linking tag J = sk^-1 * U) across all spends.
                false
            }
            InputProofV2::Triptych(tp) => {
                (tp.depth as usize) <= crate::triptych::MAX_DEPTH
                    && triptych_depth(decoy_ring.len()).is_some()
                    && decoy_ring.len() == (1usize << tp.depth)
                    && verify_triptych(&decoy_ring, c_in, nf, &inp_msg, tp)
            }
        };
        if !proof_ok {
            return Err(format!("input {} decoy membership/spend proof invalid", i));
        }
        sum_in = point_add(sum_in, c_in);
    }

    let first_nf = tx.inputs[0].nullifier;
    let mut sum_out = AffinePoint::INFINITY;

    for (idx, out) in tx.outputs.iter().enumerate() {
        let c_out = AffinePoint::from_bytes(&out.commitment)?;
        let a_out = AffinePoint::from_bytes(&out.blinded_asset_tag)?;
        let p_out = AffinePoint::from_bytes(&out.note_pk)?;
        if !c_out.is_on_curve() || !a_out.is_on_curve() || !p_out.is_on_curve() {
            return Err(format!("output {} off-curve point", idx));
        }
        let mut ctx = Vec::with_capacity(32 + 33 + 2 + 33);
        ctx.extend_from_slice(&tx.pool_id);
        ctx.extend_from_slice(&first_nf);
        ctx.extend_from_slice(&(idx as u16).to_be_bytes());
        ctx.extend_from_slice(&out.note_pk);

        if !verify_asset_surjection(allowed_asset_ids, a_out, &ctx, &out.surjection_proof) {
            return Err(format!("output {} asset surjection proof invalid", idx));
        }
        if !verify_bulletproof_64_with_base(c_out, a_out, &out.range_proof, &ctx) {
            return Err(format!("output {} 64-bit bulletproof invalid", idx));
        }
        sum_out = point_add(sum_out, c_out);
    }

    for (idx, ex) in tx.exits.iter().enumerate() {
        if ex.amount == 0 || ex.exit_address.is_empty() || !allowed_asset_ids.contains(&ex.asset_id) {
            return Err(format!("invalid exit {}", idx));
        }
        let h_asset = asset_generator(ex.asset_id);
        sum_out = point_add(sum_out, scalar_mul(Scalar::from_u64(ex.amount), h_asset));
    }

    let diff = point_sub(sum_in, sum_out);
    if !verify_schnorr(diff, &tx.balance_proof, &msg) {
        return Err("M2 blinded multi-asset value conservation proof invalid".to_string());
    }
    Ok(())
}
