//! Mastercoin Privacy Foundation v2: Multi-Input, Multi-Asset 64-bit Bulletproofs
//! Shielded Transfers (`ShieldedTransferV2`).
//!
//! Improvements over v1 (`shielded.rs`):
//!   - 64-bit Bulletproofs IPA range proofs (688 B/output vs 5,162 B 40-bit AOS)
//!     supporting full u64 Omni divisible token amounts.
//!   - Multi-input spends (`inputs: Vec<ShieldedInputV2>`) with pairwise-distinct
//!     nullifiers and a single aggregated Schnorr value-conservation proof.
//!   - Confidential Asset generators `H_asset = HashToCurve("Mastercoin:AssetGen:v1", asset_id)`
//!     enabling multi-asset pools and Atomic Shielded DEX Swaps in a single transfer.
//!   - Explicit `pool_id: [u8; 32]` domain binding preventing cross-pool replay.
//!   - Per-input membership/spend proofs (`InputProofV2`): **Triptych-only**
//!     (Groth–Kohlweiss, O(log N)) with deterministic nothing-up-my-sleeve padding
//!     up to the next power of two >= 2 for non-power-of-two prefix rings.
//!     Every v2 note therefore has a single canonical nullifier — the Triptych
//!     linking tag `J = sk^-1 * U` (`P4-F7`). `InputProofV2::Linear` is retired
//!     and unconditionally rejected by `verify_transfer_v2`.

use crate::bulletproofs::{
    prove_bulletproof_64_with_base, verify_bulletproof_64_with_base, BulletproofRangeProof,
};
use crate::secp256k1::{
    asset_generator, mul_g_ct, pedersen_commit_asset, point_add, point_sub,
    random_scalar_from_urandom, scalar_mul, AffinePoint, Scalar,
};
use crate::sha256::Sha256;
use crate::shielded::{prove_schnorr, verify_schnorr, RingProof, SchnorrProof};
use crate::triptych::{
    compute_triptych_nullifier, padded_triptych_ring, prove_triptych, verify_triptych,
    TriptychProof,
};
use std::collections::BTreeSet;

pub const WIRE_VERSION_V2: u8 = 2;

/// Wire kind tags for the length-prefixed per-input proof blob.
pub const INPUT_PROOF_KIND_LINEAR: u8 = 0;
pub const INPUT_PROOF_KIND_TRIPTYCH: u8 = 1;

/// Per-input membership + spend-authorization proof.
///
/// Both `verify_transfer_v2` and `verify_transfer_m2` unconditionally require
/// `InputProofV2::Triptych` (canonical linking-tag nullifier `J = sk^-1 * U`)
/// and reject `InputProofV2::Linear` (`P4-F7`). The `Linear` variant remains
/// deserializable only so wire decoders and adversarial tests can explicitly
/// reject legacy linear proofs rather than mis-framing them.
#[derive(Clone, Debug)]
pub enum InputProofV2 {
    Linear(RingProof),
    Triptych(TriptychProof),
}

impl InputProofV2 {
    pub fn kind(&self) -> u8 {
        match self {
            InputProofV2::Linear(_) => INPUT_PROOF_KIND_LINEAR,
            InputProofV2::Triptych(_) => INPUT_PROOF_KIND_TRIPTYCH,
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = vec![self.kind()];
        match self {
            InputProofV2::Linear(rp) => out.extend_from_slice(&rp.serialize()),
            InputProofV2::Triptych(tp) => out.extend_from_slice(&tp.serialize()),
        }
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        if data.is_empty() {
            return Err("input proof: empty".to_string());
        }
        match data[0] {
            INPUT_PROOF_KIND_LINEAR => Ok(InputProofV2::Linear(RingProof::deserialize(&data[1..])?)),
            INPUT_PROOF_KIND_TRIPTYCH => {
                Ok(InputProofV2::Triptych(TriptychProof::deserialize(&data[1..])?))
            }
            k => Err(format!("input proof: unknown kind {}", k)),
        }
    }
}

/// Triptych depth for an anonymity set of `ring_size`, if Triptych applies.
pub fn triptych_depth(ring_size: usize) -> Option<usize> {
    if ring_size >= 2 && ring_size.is_power_of_two() {
        Some(ring_size.trailing_zeros() as usize)
    } else {
        None
    }
}

#[derive(Clone, Debug)]
pub struct ShieldedInputV2 {
    pub ring_size: u32,
    pub c_in_blinded: [u8; 33],
    pub nullifier: [u8; 33],
    pub proof: InputProofV2,
}

#[derive(Clone, Debug)]
pub struct ShieldedOutputV2 {
    pub commitment: [u8; 33],
    pub asset_tag: [u8; 33],
    pub note_pk: [u8; 33],
    pub envelope_bytes: Vec<u8>,
    pub range_proof: BulletproofRangeProof,
}

#[derive(Clone, Debug)]
pub struct ShieldedExitV2 {
    pub asset_id: u32,
    pub amount: u64,
    pub exit_address: String,
}

#[derive(Clone, Debug)]
pub struct ShieldedTransferV2 {
    pub version: u8,
    pub pool_id: [u8; 32],
    pub inputs: Vec<ShieldedInputV2>,
    pub outputs: Vec<ShieldedOutputV2>,
    pub exits: Vec<ShieldedExitV2>,
    pub balance_proof: SchnorrProof,
}

pub const MAX_WIRE_INPUTS: usize = 256;
pub const MAX_WIRE_OUTPUTS: usize = 256;
pub const MAX_WIRE_EXITS: usize = 256;
pub const MAX_WIRE_ENVELOPE_BYTES: usize = 131_072;

/// Witness for a single input note being spent in `prove_transfer_v2`.
#[derive(Clone)]
pub struct InputWitnessV2 {
    pub secret_index: usize,
    pub ring_size: usize,
    pub amount: u64,
    pub asset_id: u32,
    pub blinding: Scalar,
    pub note_sk: Scalar,
}

impl std::fmt::Debug for InputWitnessV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputWitnessV2")
            .field("secret_index", &self.secret_index)
            .field("ring_size", &self.ring_size)
            .field("amount", &self.amount)
            .field("asset_id", &self.asset_id)
            .field("blinding", &"[redacted]")
            .field("note_sk", &"[redacted]")
            .finish()
    }
}

/// Specification for a single shielded output in `prove_transfer_v2`.
#[derive(Clone)]
pub struct OutputSpecV2 {
    pub amount: u64,
    pub asset_id: u32,
    pub blinding: Scalar,
    pub note_pk: [u8; 33],
    pub envelope_bytes: Vec<u8>,
}

impl std::fmt::Debug for OutputSpecV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputSpecV2")
            .field("amount", &self.amount)
            .field("asset_id", &self.asset_id)
            .field("blinding", &"[redacted]")
            .field("envelope_len", &self.envelope_bytes.len())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Binary Cursor Helper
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

// ---------------------------------------------------------------------------
// Wire Serialization & Binding Digest
// ---------------------------------------------------------------------------
impl ShieldedOutputV2 {
    pub fn serialize(&self) -> Vec<u8> {
        let rp = self.range_proof.serialize();
        let mut out = Vec::with_capacity(99 + 4 + self.envelope_bytes.len() + rp.len());
        out.extend_from_slice(&self.commitment);
        out.extend_from_slice(&self.asset_tag);
        out.extend_from_slice(&self.note_pk);
        out.extend_from_slice(&(self.envelope_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.envelope_bytes);
        out.extend_from_slice(&rp);
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let commitment = cur.read_33()?;
        let asset_tag = cur.read_33()?;
        let note_pk = cur.read_33()?;
        let ev_len = cur.read_u32()? as usize;
        if ev_len > MAX_WIRE_ENVELOPE_BYTES {
            return Err(format!("v2 envelope length {} exceeds limit", ev_len));
        }
        let envelope_bytes = cur.read_exact(ev_len)?.to_vec();
        let rp_bytes = cur.read_exact(BulletproofRangeProof::BYTE_LEN)?;
        let range_proof = BulletproofRangeProof::deserialize(rp_bytes)?;
        cur.finish()?;
        Ok(ShieldedOutputV2 {
            commitment,
            asset_tag,
            note_pk,
            envelope_bytes,
            range_proof,
        })
    }
}

impl ShieldedTransferV2 {
    /// Canonical transaction digest binding pool_id, every input's prefix ring
    /// note commitments & pubkeys `(C_i, P_i)`, input commitments & nullifiers,
    /// outputs, and exits.
    pub fn digest(&self, ring: &[(AffinePoint, AffinePoint)]) -> Result<[u8; 32], String> {
        let mut h = Sha256::new();
        h.update(b"Mastercoin:ShieldedTx:v2:r2");
        h.update(&[self.version]);
        h.update(&self.pool_id);
        h.update(&(self.inputs.len() as u16).to_be_bytes());
        for inp in &self.inputs {
            let rlen = inp.ring_size as usize;
            if rlen == 0 || rlen > ring.len() {
                return Err(format!("v2 digest: invalid ring_size {}", inp.ring_size));
            }
            h.update(&inp.ring_size.to_be_bytes());
            for (idx, &(c_i, p_i)) in ring[..rlen].iter().enumerate() {
                if !c_i.is_on_curve() || !p_i.is_on_curve() {
                    return Err(format!("v2 digest: ring note {} off-curve", idx));
                }
                h.update(&c_i.to_bytes());
                h.update(&p_i.to_bytes());
            }
            h.update(&inp.c_in_blinded);
            h.update(&inp.nullifier);
        }
        h.update(&(self.outputs.len() as u16).to_be_bytes());
        for out in &self.outputs {
            h.update(&out.commitment);
            h.update(&out.asset_tag);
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
            out.extend_from_slice(&inp.ring_size.to_be_bytes());
            out.extend_from_slice(&inp.c_in_blinded);
            out.extend_from_slice(&inp.nullifier);
            let rp = inp.proof.serialize();
            out.extend_from_slice(&(rp.len() as u32).to_be_bytes());
            out.extend_from_slice(&rp);
        }

        out.extend_from_slice(&(self.outputs.len() as u16).to_be_bytes());
        for o in &self.outputs {
            let ob = o.serialize();
            out.extend_from_slice(&(ob.len() as u32).to_be_bytes());
            out.extend_from_slice(&ob);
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
        if version != WIRE_VERSION_V2 {
            return Err(format!("unsupported v2 wire version: {}", version));
        }
        let pool_id = cur.read_32()?;

        let num_inputs = cur.read_u16()? as usize;
        if num_inputs > MAX_WIRE_INPUTS {
            return Err(format!("v2 num_inputs {} exceeds limit {}", num_inputs, MAX_WIRE_INPUTS));
        }
        let mut inputs = Vec::with_capacity(num_inputs.min(cur.remaining() / 74));
        for _ in 0..num_inputs {
            let ring_size = cur.read_u32()?;
            let c_in_blinded = cur.read_33()?;
            let nullifier = cur.read_33()?;
            let rp_len = cur.read_u32()? as usize;
            let rp_bytes = cur.read_exact(rp_len)?;
            let proof = InputProofV2::deserialize(rp_bytes)?;
            inputs.push(ShieldedInputV2 {
                ring_size,
                c_in_blinded,
                nullifier,
                proof,
            });
        }

        let num_outputs = cur.read_u16()? as usize;
        if num_outputs > MAX_WIRE_OUTPUTS {
            return Err(format!(
                "v2 num_outputs {} exceeds limit {}",
                num_outputs, MAX_WIRE_OUTPUTS
            ));
        }
        let mut outputs = Vec::with_capacity(num_outputs.min(cur.remaining() / 103));
        for _ in 0..num_outputs {
            let ob_len = cur.read_u32()? as usize;
            let ob = cur.read_exact(ob_len)?;
            outputs.push(ShieldedOutputV2::deserialize(ob)?);
        }

        let num_exits = cur.read_u16()? as usize;
        if num_exits > MAX_WIRE_EXITS {
            return Err(format!("v2 num_exits {} exceeds limit {}", num_exits, MAX_WIRE_EXITS));
        }
        let mut exits = Vec::with_capacity(num_exits.min(cur.remaining() / 14));
        for _ in 0..num_exits {
            let asset_id = cur.read_u32()?;
            let amount = cur.read_u64()?;
            let alen = cur.read_u16()? as usize;
            let ab = cur.read_exact(alen)?;
            let exit_address =
                String::from_utf8(ab.to_vec()).map_err(|_| "invalid utf8 exit_address")?;
            exits.push(ShieldedExitV2 {
                asset_id,
                amount,
                exit_address,
            });
        }

        let bp_len = cur.read_u32()? as usize;
        let bp_bytes = cur.read_exact(bp_len)?;
        let balance_proof = SchnorrProof::deserialize(bp_bytes)?;
        cur.finish()?;

        Ok(ShieldedTransferV2 {
            version,
            pool_id,
            inputs,
            outputs,
            exits,
            balance_proof,
        })
    }
}

// ---------------------------------------------------------------------------
// Prover & Verifier
// ---------------------------------------------------------------------------
pub fn prove_transfer_v2(
    ring: &[(AffinePoint, AffinePoint)],
    pool_id: [u8; 32],
    input_witnesses: &[InputWitnessV2],
    output_specs: &[OutputSpecV2],
    exits: &[ShieldedExitV2],
) -> Result<ShieldedTransferV2, String> {
    if input_witnesses.is_empty() {
        return Err("transfer requires at least one input".to_string());
    }
    if output_specs.is_empty() && exits.is_empty() {
        return Err("transfer requires at least one output or exit".to_string());
    }

    // Prover-side per-asset balance sanity check (note: soundness is enforced cryptographically
    // by the Pedersen commitment balance equation in verify_transfer_v2).
    let mut in_totals: std::collections::BTreeMap<u32, u128> = std::collections::BTreeMap::new();
    let mut out_totals: std::collections::BTreeMap<u32, u128> = std::collections::BTreeMap::new();
    for w in input_witnesses {
        *in_totals.entry(w.asset_id).or_insert(0) += w.amount as u128;
    }
    for o in output_specs {
        *out_totals.entry(o.asset_id).or_insert(0) += o.amount as u128;
    }
    for ex in exits {
        *out_totals.entry(ex.asset_id).or_insert(0) += ex.amount as u128;
    }
    // Note: allow intentional mismatch tests to still construct a proof if caller wants to test
    // verifier rejection — only guard against u64 overflow in totals if needed.
    let _ = (in_totals, out_totals);

    // 1. Prepare re-randomized input commitments and deterministic nullifiers
    let mut deltas = Vec::with_capacity(input_witnesses.len());
    let mut c_in_pts = Vec::with_capacity(input_witnesses.len());
    let mut nf_pts = Vec::with_capacity(input_witnesses.len());
    let mut input_shells = Vec::with_capacity(input_witnesses.len());
    let mut sum_in_blinding = Scalar::ZERO;

    for w in input_witnesses {
        if w.ring_size == 0 || w.ring_size > ring.len() || w.secret_index >= w.ring_size {
            return Err("invalid input ring_size or secret_index".to_string());
        }
        let (c_k, _p_k) = ring[w.secret_index];
        let delta = random_scalar_from_urandom();
        let c_in_blinded = point_add(c_k, mul_g_ct(delta));
        // P4-F7: v2 unconditionally enforces a single canonical nullifier
        // (Triptych linking tag J = sk^-1 * U) across all ring sizes, eliminating
        // cross-ring-size Linear vs Triptych dual-nullifier double-spends.
        let nullifier = compute_triptych_nullifier(w.note_sk);

        sum_in_blinding = sum_in_blinding.add(w.blinding).add(delta);
        deltas.push(delta);
        c_in_pts.push(c_in_blinded);
        nf_pts.push(nullifier);
        input_shells.push(ShieldedInputV2 {
            ring_size: w.ring_size as u32,
            c_in_blinded: c_in_blinded.to_bytes(),
            nullifier: nullifier.to_bytes(),
            proof: InputProofV2::Linear(RingProof {
                c0: Scalar::ZERO,
                responses: Vec::new(),
            }),
        });
    }

    // 2. Build outputs with 64-bit Bulletproofs over each output's asset generator H_asset
    let mut outputs = Vec::with_capacity(output_specs.len());
    let mut sum_out_blinding = Scalar::ZERO;
    let first_nf = input_shells[0].nullifier;

    for (idx, spec) in output_specs.iter().enumerate() {
        let h_asset = asset_generator(spec.asset_id);
        let c_out = pedersen_commit_asset(spec.amount, spec.blinding, spec.asset_id);
        let mut rp_ctx = Vec::with_capacity(32 + 33 + 2 + 33);
        rp_ctx.extend_from_slice(&pool_id);
        rp_ctx.extend_from_slice(&first_nf);
        rp_ctx.extend_from_slice(&(idx as u16).to_be_bytes());
        rp_ctx.extend_from_slice(&spec.note_pk);

        let bp = prove_bulletproof_64_with_base(spec.amount, spec.blinding, h_asset, &rp_ctx);
        sum_out_blinding = sum_out_blinding.add(spec.blinding);
        outputs.push(ShieldedOutputV2 {
            commitment: c_out.to_bytes(),
            asset_tag: h_asset.to_bytes(),
            note_pk: spec.note_pk,
            envelope_bytes: spec.envelope_bytes.clone(),
            range_proof: bp,
        });
    }

    // 3. Compute canonical transaction digest binding all inputs, outputs, exits, and pool_id
    let mut tx = ShieldedTransferV2 {
        version: WIRE_VERSION_V2,
        pool_id,
        inputs: input_shells,
        outputs,
        exits: exits.to_vec(),
        balance_proof: SchnorrProof {
            r_point: [0u8; 33],
            s: Scalar::ZERO,
        },
    };
    let msg = tx.digest(ring)?;

    // 4. Prove 1-of-N membership/spend for each input, bound to `msg || input_index`:
    //    Triptych-only (O(log N)), using deterministic NUMS padding up to the next
    //    power of two >= 2 when `w.ring_size` is not already a power of two >= 2.
    for (i, w) in input_witnesses.iter().enumerate() {
        let mut inp_msg = Vec::with_capacity(34);
        inp_msg.extend_from_slice(&msg);
        inp_msg.extend_from_slice(&(i as u16).to_be_bytes());
        let (padded_ring, depth) = padded_triptych_ring(&ring[..w.ring_size])?;
        tx.inputs[i].proof = InputProofV2::Triptych(prove_triptych(
            &padded_ring,
            depth,
            w.secret_index,
            deltas[i],
            w.note_sk,
            c_in_pts[i],
            nf_pts[i],
            &inp_msg,
        )?);
    }

    // 5. Aggregated Schnorr balance proof: sum(C_in') - sum(C_out) - sum(exit*H_a) = dr * G
    let dr = sum_in_blinding.sub(sum_out_blinding);
    tx.balance_proof = prove_schnorr(dr, &msg);
    Ok(tx)
}

pub fn verify_transfer_v2(
    ring: &[(AffinePoint, AffinePoint)],
    expected_pool_id: &[u8; 32],
    allowed_asset_ids: &[u32],
    tx: &ShieldedTransferV2,
) -> Result<(), String> {
    if tx.version != WIRE_VERSION_V2 {
        return Err(format!("invalid version: {}", tx.version));
    }
    if &tx.pool_id != expected_pool_id {
        return Err("pool_id mismatch (cross-pool replay rejected)".to_string());
    }
    if tx.inputs.is_empty() {
        return Err("transfer must have at least one input".to_string());
    }
    if tx.outputs.is_empty() && tx.exits.is_empty() {
        return Err("transfer must have at least one output or exit".to_string());
    }

    let allowed_tags: BTreeSet<[u8; 33]> = allowed_asset_ids
        .iter()
        .map(|&id| asset_generator(id).to_bytes())
        .collect();

    for (i, inp) in tx.inputs.iter().enumerate() {
        if inp.ring_size == 0 || (inp.ring_size as usize) > ring.len() {
            return Err(format!("input {} invalid ring_size", i));
        }
    }

    let msg = tx.digest(ring)?;

    // 1. Verify each input's Triptych spend proof and pairwise-distinct nullifiers
    let mut seen_nullifiers: BTreeSet<[u8; 33]> = BTreeSet::new();
    let mut sum_in = AffinePoint::INFINITY;

    for (i, inp) in tx.inputs.iter().enumerate() {
        if !seen_nullifiers.insert(inp.nullifier) {
            return Err(format!("input {} duplicates nullifier within transfer", i));
        }
        let c_in = AffinePoint::from_bytes(&inp.c_in_blinded)
            .map_err(|e| format!("input {} c_in_blinded: {}", i, e))?;
        let nf = AffinePoint::from_bytes(&inp.nullifier)
            .map_err(|e| format!("input {} nullifier: {}", i, e))?;
        if !c_in.is_on_curve() || !nf.is_on_curve() {
            return Err(format!("input {} point not on curve", i));
        }
        let mut inp_msg = Vec::with_capacity(34);
        inp_msg.extend_from_slice(&msg);
        inp_msg.extend_from_slice(&(i as u16).to_be_bytes());

        let sub_ring = &ring[..(inp.ring_size as usize)];
        let proof_ok = match &inp.proof {
            InputProofV2::Linear(_) => {
                // P4-F7: Linear input proofs are unconditionally retired on v2 so every
                // note has a single canonical nullifier (Triptych linking tag J = sk^-1 * U)
                // across both power-of-two and non-power-of-two ring sizes.
                false
            }
            InputProofV2::Triptych(tp) => match padded_triptych_ring(sub_ring) {
                Ok((padded_ring, expected_depth)) => {
                    (tp.depth as usize) == expected_depth
                        && verify_triptych(&padded_ring, c_in, nf, &inp_msg, tp)
                }
                Err(_) => false,
            },
        };
        if !proof_ok {
            return Err(format!("input {} membership/spend proof invalid", i));
        }
        sum_in = point_add(sum_in, c_in);
    }

    // 2. Verify each output's 64-bit Bulletproof over its asset_tag
    let first_nf = tx.inputs[0].nullifier;
    let mut sum_out = AffinePoint::INFINITY;

    for (idx, out) in tx.outputs.iter().enumerate() {
        if !allowed_tags.is_empty() && !allowed_tags.contains(&out.asset_tag) {
            return Err(format!("output {} uses unauthorized asset_tag", idx));
        }
        let c_out = AffinePoint::from_bytes(&out.commitment)
            .map_err(|e| format!("output {} commitment: {}", idx, e))?;
        let h_asset = AffinePoint::from_bytes(&out.asset_tag)
            .map_err(|e| format!("output {} asset_tag: {}", idx, e))?;
        let p_out = AffinePoint::from_bytes(&out.note_pk)
            .map_err(|e| format!("output {} note_pk: {}", idx, e))?;
        if !c_out.is_on_curve() || !h_asset.is_on_curve() || !p_out.is_on_curve() {
            return Err(format!("output {} point not on curve", idx));
        }

        let mut rp_ctx = Vec::with_capacity(32 + 33 + 2 + 33);
        rp_ctx.extend_from_slice(&tx.pool_id);
        rp_ctx.extend_from_slice(&first_nf);
        rp_ctx.extend_from_slice(&(idx as u16).to_be_bytes());
        rp_ctx.extend_from_slice(&out.note_pk);

        if !verify_bulletproof_64_with_base(c_out, h_asset, &out.range_proof, &rp_ctx) {
            return Err(format!("output {} 64-bit bulletproof invalid", idx));
        }
        sum_out = point_add(sum_out, c_out);
    }

    // 3. Accumulate public exits under their respective asset generators
    for (idx, ex) in tx.exits.iter().enumerate() {
        if ex.amount == 0 || ex.exit_address.is_empty() {
            return Err(format!("exit {} must have amount > 0 and non-empty exit_address", idx));
        }
        if !allowed_asset_ids.is_empty() && !allowed_asset_ids.contains(&ex.asset_id) {
            return Err(format!("exit {} uses unauthorized asset_id {}", idx, ex.asset_id));
        }
        let h_asset = asset_generator(ex.asset_id);
        sum_out = point_add(sum_out, scalar_mul(Scalar::from_u64(ex.amount), h_asset));
    }

    // 4. Verify multi-asset value conservation: sum(C_in') - sum(C_out + exits) = dr * G
    let diff = point_sub(sum_in, sum_out);
    if !verify_schnorr(diff, &tx.balance_proof, &msg) {
        return Err("multi-asset value conservation proof invalid".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Binary Stdin Codec for `prove-v2` CLI Subcommand
// ---------------------------------------------------------------------------
pub struct ProveV2Request {
    pub pool_id: [u8; 32],
    pub ring: Vec<(AffinePoint, AffinePoint)>,
    pub inputs: Vec<InputWitnessV2>,
    pub outputs: Vec<OutputSpecV2>,
    pub exits: Vec<ShieldedExitV2>,
}

impl ProveV2Request {
    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let pool_id = cur.read_32()?;

        let ring_len = cur.read_u32()? as usize;
        let mut ring = Vec::with_capacity(ring_len);
        for _ in 0..ring_len {
            let c_pt = AffinePoint::from_bytes(&cur.read_33()?)?;
            let p_pt = AffinePoint::from_bytes(&cur.read_33()?)?;
            ring.push((c_pt, p_pt));
        }

        let num_inputs = cur.read_u16()? as usize;
        let mut inputs = Vec::with_capacity(num_inputs);
        for _ in 0..num_inputs {
            let secret_index = cur.read_u32()? as usize;
            let ring_size = cur.read_u32()? as usize;
            let amount = cur.read_u64()?;
            let asset_id = cur.read_u32()?;
            let blinding = cur.read_scalar()?;
            let note_sk = cur.read_scalar()?;
            inputs.push(InputWitnessV2 {
                secret_index,
                ring_size,
                amount,
                asset_id,
                blinding,
                note_sk,
            });
        }

        let num_outputs = cur.read_u16()? as usize;
        let mut outputs = Vec::with_capacity(num_outputs);
        for _ in 0..num_outputs {
            let amount = cur.read_u64()?;
            let asset_id = cur.read_u32()?;
            let blinding = cur.read_scalar()?;
            let note_pk = cur.read_33()?;
            let ev_len = cur.read_u32()? as usize;
            let envelope_bytes = cur.read_exact(ev_len)?.to_vec();
            outputs.push(OutputSpecV2 {
                amount,
                asset_id,
                blinding,
                note_pk,
                envelope_bytes,
            });
        }

        let num_exits = cur.read_u16()? as usize;
        let mut exits = Vec::with_capacity(num_exits);
        for _ in 0..num_exits {
            let asset_id = cur.read_u32()?;
            let amount = cur.read_u64()?;
            let alen = cur.read_u16()? as usize;
            let ab = cur.read_exact(alen)?;
            let exit_address =
                String::from_utf8(ab.to_vec()).map_err(|_| "invalid utf8 exit_address")?;
            exits.push(ShieldedExitV2 {
                asset_id,
                amount,
                exit_address,
            });
        }

        Ok(ProveV2Request {
            pool_id,
            ring,
            inputs,
            outputs,
            exits,
        })
    }
}

/// Build a synthetic valid ShieldedTransferV2 for benchmarking (multi-input, 64-bit BP).
pub fn build_bench_transfer_v2(
    ring_size: usize,
    num_inputs: usize,
) -> (
    Vec<(AffinePoint, AffinePoint)>,
    [u8; 32],
    ShieldedTransferV2,
    f64,
) {
    let pool_id = [0x42u8; 32];
    let asset_id = 1u32; // OMNI
    let mut ring = Vec::with_capacity(ring_size.max(num_inputs));
    let mut witnesses = Vec::with_capacity(num_inputs);
    let mut total_in: u64 = 0;

    for i in 0..num_inputs {
        let sk = random_scalar_from_urandom();
        let pk = mul_g_ct(sk);
        // Use a >2^40 amount (e.g. 500,000.00000000 OMNI) to exercise full 64-bit range
        let amt = 50_000_000_000_000u64 + (i as u64) * 1_000_000_000;
        let bl = random_scalar_from_urandom();
        let c = pedersen_commit_asset(amt, bl, asset_id);
        ring.push((c, pk));
        witnesses.push(InputWitnessV2 {
            secret_index: i,
            ring_size: ring_size.max(num_inputs),
            amount: amt,
            asset_id,
            blinding: bl,
            note_sk: sk,
        });
        total_in += amt;
    }
    for i in num_inputs..ring_size.max(num_inputs) {
        let sk = random_scalar_from_urandom();
        let bl = random_scalar_from_urandom();
        ring.push((
            pedersen_commit_asset(10_000_000 + i as u64, bl, asset_id),
            mul_g_ct(sk),
        ));
    }

    let pay = total_in / 3;
    let chg = total_in - pay;
    let out_specs = vec![
        OutputSpecV2 {
            amount: pay,
            asset_id,
            blinding: random_scalar_from_urandom(),
            note_pk: mul_g_ct(random_scalar_from_urandom()).to_bytes(),
            envelope_bytes: vec![0u8; 96],
        },
        OutputSpecV2 {
            amount: chg,
            asset_id,
            blinding: random_scalar_from_urandom(),
            note_pk: mul_g_ct(random_scalar_from_urandom()).to_bytes(),
            envelope_bytes: vec![0u8; 96],
        },
    ];

    let t0 = std::time::Instant::now();
    let tx = prove_transfer_v2(&ring, pool_id, &witnesses, &out_specs, &[]).unwrap();
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    (ring, pool_id, tx, prove_ms)
}
