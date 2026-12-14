//! Zero-Knowledge Cross-Chain Adaptor Swap Locks & Non-Custodial 2-Party In-Pool Atomic DEX Swaps
//! for `mastercoin-shielded` (`swap_lock.rs`).
//!
//! Covers **any** shielded asset in the multi-asset pool — including **Shielded Bitcoin**
//! ([`crate::l1_bridge::BTC_ASSET_ID`] `= 0`), **Shielded MSC** (`1`), **Shielded USDT** (`31`),
//! and any user-issued **Shielded Smart Property** (`#N`) — while keeping asset IDs, amounts,
//! and sender/receiver graphs hidden behind M2 Triptych decoy rings, 64-bit Bulletproofs,
//! 1-of-K Blinded Asset Surjection Proofs, and Hybrid-PQ (`ML-KEM-768 + X25519`) `msc1...`
//! primary addresses & Monero-style PQ subaddresses:
//!
//! 1. **[`ShieldedAdaptorLockM2`] (Cross-Chain / Cross-Layer Adaptor Lock):**
//!    - Maker submits two pre-verified M2 branches spending the exact same canonical Triptych
//!      nullifier(s) `J = sk^-1 * U`:
//!      * **`claim_tx_unsigned` + [`AdaptorBalancePreSig`]**: pays Taker's `msc1...` address or
//!        subaddress (plus Maker's blinded change), with `Mastercoin:Balance:v1` bound to the
//!        secp256k1 adaptor point `T_secp = t * G`.
//!      * **`refund_tx`**: complete `ShieldedTransferM2` returning the shielded asset to Maker's
//!        `msc1...` address/subaddress, gated strictly by `pool.epoch >= refund_epoch`.
//!    - On `lock`, `ShieldedPoolState` immediately reserves the input nullifier(s) in its durable
//!      WAL (`WAL_REC_SWAP_LOCK`), making Maker front-running / double-spending impossible.
//!    - On `claim` (`pool.epoch < refund_epoch`), completing `s = s_hat + t (mod N)` produces a
//!      100% standard `ShieldedTransferM2` verified by `verify_transfer_m2`, minting Taker's
//!      shielded note and revealing `t` so Maker sweeps the counterparty leg (Monero `XMR`,
//!      Bitcoin `BTC`, Omni property, or Litecoin `LTC`).
//!    - On `refund` (`pool.epoch >= refund_epoch`), `refund_tx` settles into a standard
//!      `ShieldedTransferM2` back to Maker and permanently voids `claim`.
//!
//! 2. **[`DexPartyContributionM2`] & [`assemble_2party_atomic_dex_m2`] (In-Pool Shielded ↔ Shielded DEX):**
//!    - Enables two shielded holders (e.g. Shielded BTC `0` ↔ Shielded MSC `1` or Shielded USDT `31`)
//!      to co-sign a single multi-input, multi-output `ShieldedTransferM2` via 2-party Schnorr
//!      balance aggregation (`R = R_a + R_b`, `s = s_a + s_b`) + independent per-input Triptych
//!      proofs, **without either party revealing `note_sk`, input blindings, or `dr_i`**, and
//!      settling through unmodified `POST /v2/transfer` or `POST /v2/epoch/submit`.

use std::collections::BTreeSet;

use crate::bulletproofs::{prove_bulletproof_64_with_base, verify_bulletproof_64_with_base};
use crate::secp256k1::{
    asset_generator, hash_scalar, mul_g, mul_g_ct, point_add, point_add_ct, point_sub,
    random_scalar_from_urandom, scalar_mul, scalar_mul_ct, zeroize_u64s, AffinePoint, Scalar,
};
use crate::sha256::Sha256;
use crate::shielded::{verify_schnorr, RingProof, SchnorrProof};
use crate::shielded_m2::{
    verify_transfer_m2, BlindedOutputM2, BlindedOutputSpecM2, DecoyInputM2, DecoyInputWitnessM2,
    ShieldedTransferM2, WIRE_VERSION_M2,
};
use crate::shielded_v2::{triptych_depth, InputProofV2, ShieldedExitV2};
use crate::surjection::{blind_asset_tag, prove_asset_surjection, verify_asset_surjection};
use crate::triptych::{compute_triptych_nullifier, prove_triptych, verify_triptych};
use crate::zeroize::{ct_eq_bytes, SecretBytes, SecretScalar};

/// Maximum serialized byte size of a `ShieldedAdaptorLockM2` payload (512 KiB).
pub const MAX_WIRE_SWAP_LOCK_BYTES: usize = 512 * 1024;

/// Schnorr adaptor pre-signature over `Mastercoin:Balance:v1` binding a `ShieldedTransferM2`
/// balance excess point `P_bal = dr * G` to an adaptor point `T_secp = t * G`:
///
/// - `R_nonce = k * G`
/// - `R_total = R_nonce + T_secp = (k + t) * G`
/// - `e = H("Mastercoin:Balance:v1", claim_digest || P_bal || R_total)`
/// - `s_hat = k - e * dr (mod N)`
///
/// Completing with `t` yields `s = s_hat + t (mod N)` such that
/// `s * G + e * P_bal = R_nonce + T_secp = R_total` (a valid [`SchnorrProof`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptorBalancePreSig {
    pub r_nonce: [u8; 33],
    pub r_total: [u8; 33],
    pub s_hat: Scalar,
}

/// Deterministic swap identifier committing to `(pool_id, t_secp, refund_epoch, claim_digest, refund_digest)`.
pub fn compute_shielded_swap_id(
    pool_id: &[u8; 32],
    t_secp: &[u8; 33],
    refund_epoch: u32,
    claim_digest: &[u8; 32],
    refund_digest: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Mastercoin:ShieldedSwapLock:v1");
    h.update(pool_id);
    h.update(t_secp);
    h.update(&refund_epoch.to_be_bytes());
    h.update(claim_digest);
    h.update(refund_digest);
    h.finalize()
}

/// Produce a constant-time Schnorr adaptor pre-signature for `Mastercoin:Balance:v1`.
pub fn prove_adaptor_balance_presig(
    mut dr: Scalar,
    t_secp: AffinePoint,
    claim_digest: &[u8; 32],
) -> Result<AdaptorBalancePreSig, String> {
    let dr_sec = SecretScalar::new(dr);
    zeroize_u64s(&mut dr.0);
    if dr_sec.expose_ref().is_zero() {
        return Err("balance excess scalar dr must be non-zero".into());
    }
    if t_secp.infinity || !t_secp.is_on_curve() {
        return Err("adaptor point T_secp must be a valid non-infinity secp256k1 point".into());
    }
    let k_sec = SecretScalar::new(random_scalar_from_urandom());
    let r_nonce_pt = mul_g_ct(*k_sec.expose_ref());
    let r_total_pt = point_add_ct(r_nonce_pt, t_secp);
    if r_total_pt.infinity || !r_total_pt.is_on_curve() {
        return Err("degenerate R_nonce + T_secp point at infinity".into());
    }
    let r_nonce = r_nonce_pt.to_bytes();
    let r_total = r_total_pt.to_bytes();
    let pub_bytes = mul_g_ct(*dr_sec.expose_ref()).to_bytes();
    let e = hash_scalar(
        b"Mastercoin:Balance:v1",
        &[claim_digest, &pub_bytes, &r_total],
    );
    let s_hat = k_sec.expose_ref().sub(e.mul(*dr_sec.expose_ref()));
    Ok(AdaptorBalancePreSig {
        r_nonce,
        r_total,
        s_hat,
    })
}

/// Publicly verify a [`AdaptorBalancePreSig`] against `balance_pt = sum(C_in') - sum(C_out)`,
/// `t_secp`, and `claim_digest`.
pub fn verify_adaptor_balance_presig(
    balance_pt: AffinePoint,
    t_secp: AffinePoint,
    claim_digest: &[u8; 32],
    presig: &AdaptorBalancePreSig,
) -> bool {
    if t_secp.infinity || !t_secp.is_on_curve() {
        return false;
    }
    if balance_pt.infinity || !balance_pt.is_on_curve() {
        return false;
    }
    let r_nonce_pt = match AffinePoint::from_bytes(&presig.r_nonce) {
        Ok(p) if !p.infinity && p.is_on_curve() => p,
        _ => return false,
    };
    let r_total_pt = match AffinePoint::from_bytes(&presig.r_total) {
        Ok(p) if !p.infinity && p.is_on_curve() => p,
        _ => return false,
    };
    if point_add(r_nonce_pt, t_secp) != r_total_pt {
        return false;
    }
    let e = hash_scalar(
        b"Mastercoin:Balance:v1",
        &[claim_digest, &balance_pt.to_bytes(), &presig.r_total],
    );
    let lhs = point_add(mul_g(presig.s_hat), scalar_mul(e, balance_pt));
    lhs == r_nonce_pt
}

/// Complete a [`AdaptorBalancePreSig`] using the 32-byte big-endian adaptor secret `t`
/// (`T_secp = t * G`), yielding a standard [`SchnorrProof`] accepted by `verify_transfer_m2`.
pub fn complete_adaptor_balance_sig(
    presig: &AdaptorBalancePreSig,
    adaptor_secret_be: &[u8; 32],
    expected_t_secp: &[u8; 33],
) -> Result<SchnorrProof, String> {
    let t_raw = Scalar::from_be_bytes_exact(adaptor_secret_be)
        .ok_or_else(|| "adaptor secret is out of secp256k1 scalar range".to_string())?;
    let t_sec = SecretScalar::new(t_raw);
    if t_sec.expose_ref().is_zero() {
        return Err("adaptor secret must be non-zero".to_string());
    }
    let derived_t = mul_g_ct(*t_sec.expose_ref()).to_bytes();
    if !ct_eq_bytes(&derived_t, expected_t_secp) {
        return Err("adaptor secret does not match committed T_secp".to_string());
    }
    let s = presig.s_hat.add(*t_sec.expose_ref());
    Ok(SchnorrProof {
        r_point: presig.r_total,
        s,
    })
}

/// Extract the 32-byte big-endian adaptor secret `t = s - s_hat (mod N)` from a completed
/// balance [`SchnorrProof`] and verify `t * G == expected_t_secp`.
pub fn extract_adaptor_balance_secret(
    presig: &AdaptorBalancePreSig,
    completed: &SchnorrProof,
    balance_pt: AffinePoint,
    claim_digest: &[u8; 32],
    expected_t_secp: &[u8; 33],
) -> Result<SecretBytes<32>, String> {
    if !ct_eq_bytes(&completed.r_point, &presig.r_total) {
        return Err("completed balance signature R point does not match presig R_total".into());
    }
    if !verify_schnorr(balance_pt, completed, claim_digest) {
        return Err("completed balance signature failed Mastercoin:Balance:v1 verification".into());
    }
    let t_sec = SecretScalar::new(completed.s.sub(presig.s_hat));
    if t_sec.expose_ref().is_zero() {
        return Err("extracted adaptor secret is zero".into());
    }
    let derived_t = mul_g_ct(*t_sec.expose_ref()).to_bytes();
    if !ct_eq_bytes(&derived_t, expected_t_secp) {
        return Err("extracted adaptor secret does not match committed T_secp".into());
    }
    Ok(SecretBytes::new(t_sec.expose_ref().to_be_bytes()))
}

/// Verify every ZK proof of an M2 transfer (Triptych decoy membership/spend, 64-bit Bulletproofs,
/// 1-of-K Blinded Asset Surjection, distinct nullifiers, exit rules) EXCEPT the final
/// `balance_proof` Schnorr check, returning `(tx_digest, balance_excess_point)`.
pub fn verify_transfer_m2_zk_core(
    pool_notes: &[(AffinePoint, AffinePoint)],
    expected_pool_id: &[u8; 32],
    allowed_asset_ids: &[u32],
    tx: &ShieldedTransferM2,
) -> Result<([u8; 32], AffinePoint), String> {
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
            InputProofV2::Linear(_) => false,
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
        if ex.amount == 0
            || ex.exit_address.is_empty()
            || !allowed_asset_ids.contains(&ex.asset_id)
        {
            return Err(format!("invalid exit {}", idx));
        }
        let h_asset = asset_generator(ex.asset_id);
        sum_out = point_add(sum_out, scalar_mul(Scalar::from_u64(ex.amount), h_asset));
    }

    let diff = point_sub(sum_in, sum_out);
    Ok((msg, diff))
}

/// Prove an M2 shielded transfer whose balance proof is an [`AdaptorBalancePreSig`] locked to
/// `t_secp = t * G`.
pub fn prove_transfer_m2_adaptor(
    pool_notes: &[(AffinePoint, AffinePoint)],
    pool_id: [u8; 32],
    allowed_asset_ids: &[u32],
    input_witnesses: &[DecoyInputWitnessM2],
    output_specs: &[BlindedOutputSpecM2],
    exits: &[ShieldedExitV2],
    t_secp: AffinePoint,
) -> Result<(ShieldedTransferM2, AdaptorBalancePreSig, Vec<Scalar>), String> {
    if input_witnesses.is_empty() {
        return Err("M2 adaptor transfer requires at least one input".to_string());
    }
    if !exits.is_empty() {
        return Err("M2 adaptor swap lock transfers must not contain L1 exits".to_string());
    }
    if output_specs.is_empty() {
        return Err("M2 adaptor transfer requires at least one output".to_string());
    }

    let mut deltas: Vec<SecretScalar> = Vec::with_capacity(input_witnesses.len());
    let mut c_in_pts = Vec::with_capacity(input_witnesses.len());
    let mut nf_pts = Vec::with_capacity(input_witnesses.len());
    let mut input_shells = Vec::with_capacity(input_witnesses.len());
    let mut sum_in_blinding = SecretScalar::new(Scalar::ZERO);

    for w in input_witnesses {
        if w.ring_indices.is_empty() || w.secret_pos_in_ring >= w.ring_indices.len() {
            return Err("invalid decoy ring_indices or secret_pos_in_ring".to_string());
        }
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
        let delta_sec = SecretScalar::new(random_scalar_from_urandom());
        let c_in_blinded = point_add_ct(c_k, mul_g_ct(*delta_sec.expose_ref()));
        if triptych_depth(w.ring_indices.len()).is_none() {
            return Err(format!(
                "M2 decoy ring size {} must be a power of two >= 2 (P4-F7)",
                w.ring_indices.len()
            ));
        }
        let nullifier = compute_triptych_nullifier(w.note_sk);

        sum_in_blinding = SecretScalar::new(
            sum_in_blinding
                .expose_ref()
                .add(w.blinding)
                .add(*delta_sec.expose_ref()),
        );
        deltas.push(delta_sec);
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

    let first_nf = input_shells[0].nullifier;
    let mut outputs = Vec::with_capacity(output_specs.len());
    let mut total_out_blindings = Vec::with_capacity(output_specs.len());
    let mut sum_out_blinding = SecretScalar::new(Scalar::ZERO);

    for (idx, spec) in output_specs.iter().enumerate() {
        let asset_pos = allowed_asset_ids
            .iter()
            .position(|&a| a == spec.asset_id)
            .ok_or_else(|| {
                format!(
                    "output {} asset_id {} not in allowed_asset_ids",
                    idx, spec.asset_id
                )
            })?;

        let (a_out, r_a_sec) = match spec.r_a {
            Some(ra) => (
                point_add_ct(asset_generator(spec.asset_id), mul_g_ct(ra)),
                SecretScalar::new(ra),
            ),
            None => {
                let (pt, mut ra_raw) = blind_asset_tag(spec.asset_id);
                let sec = SecretScalar::new(ra_raw);
                zeroize_u64s(&mut ra_raw.0);
                (pt, sec)
            }
        };
        let r_v_sec = SecretScalar::new(spec.r_v.unwrap_or_else(random_scalar_from_urandom));
        let c_out = point_add_ct(
            scalar_mul_ct(Scalar::from_u64(spec.amount), a_out),
            mul_g_ct(*r_v_sec.expose_ref()),
        );
        let total_g_blinding = Scalar::from_u64(spec.amount)
            .mul(*r_a_sec.expose_ref())
            .add(*r_v_sec.expose_ref());

        let mut ctx = Vec::with_capacity(32 + 33 + 2 + 33);
        ctx.extend_from_slice(&pool_id);
        ctx.extend_from_slice(&first_nf);
        ctx.extend_from_slice(&(idx as u16).to_be_bytes());
        ctx.extend_from_slice(&spec.note_pk);

        let bp = prove_bulletproof_64_with_base(spec.amount, *r_v_sec.expose_ref(), a_out, &ctx);
        let surj = prove_asset_surjection(
            allowed_asset_ids,
            asset_pos,
            *r_a_sec.expose_ref(),
            a_out,
            &ctx,
        )?;

        sum_out_blinding = SecretScalar::new(sum_out_blinding.expose_ref().add(total_g_blinding));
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
        exits: Vec::new(),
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
            *deltas[i].expose_ref(),
            w.note_sk,
            c_in_pts[i],
            nf_pts[i],
            &inp_msg,
        )?);
    }

    let dr_sec = SecretScalar::new(
        sum_in_blinding
            .expose_ref()
            .sub(*sum_out_blinding.expose_ref()),
    );
    let presig = prove_adaptor_balance_presig(*dr_sec.expose_ref(), t_secp, &msg)?;
    tx.balance_proof = SchnorrProof {
        r_point: presig.r_total,
        s: presig.s_hat,
    };
    Ok((tx, presig, total_out_blindings))
}

/// Dual-branch zero-knowledge adaptor swap lock submitted to `ShieldedPoolServer`.
#[derive(Clone, Debug)]
pub struct ShieldedAdaptorLockM2 {
    pub swap_id: [u8; 32],
    pub t_secp: [u8; 33],
    pub refund_epoch: u32,
    pub presig: AdaptorBalancePreSig,
    pub claim_tx_unsigned: ShieldedTransferM2,
    pub refund_tx: ShieldedTransferM2,
}

impl ShieldedAdaptorLockM2 {
    pub const WIRE_MAGIC: [u8; 4] = *b"MSWL";
    pub const WIRE_VERSION: u8 = 1;

    /// Construct and locally check `swap_id` binding for `(claim_tx_unsigned, refund_tx)`.
    pub fn new(
        pool_notes: &[(AffinePoint, AffinePoint)],
        t_secp: [u8; 33],
        refund_epoch: u32,
        presig: AdaptorBalancePreSig,
        claim_tx_unsigned: ShieldedTransferM2,
        refund_tx: ShieldedTransferM2,
    ) -> Result<Self, String> {
        if claim_tx_unsigned.pool_id != refund_tx.pool_id {
            return Err("claim and refund pool_id mismatch".into());
        }
        let claim_digest = claim_tx_unsigned.digest(pool_notes)?;
        let refund_digest = refund_tx.digest(pool_notes)?;
        let swap_id = compute_shielded_swap_id(
            &claim_tx_unsigned.pool_id,
            &t_secp,
            refund_epoch,
            &claim_digest,
            &refund_digest,
        );
        Ok(Self {
            swap_id,
            t_secp,
            refund_epoch,
            presig,
            claim_tx_unsigned,
            refund_tx,
        })
    }

    /// Produce the finalized `ShieldedTransferM2` once `completed_sig` is supplied.
    pub fn finalize_claim_tx(&self, completed_sig: &SchnorrProof) -> ShieldedTransferM2 {
        let mut tx = self.claim_tx_unsigned.clone();
        tx.balance_proof = completed_sig.clone();
        tx
    }

    pub fn serialize(&self) -> Vec<u8> {
        let claim_bytes = self.claim_tx_unsigned.serialize();
        let refund_bytes = self.refund_tx.serialize();
        let mut out = Vec::with_capacity(
            4 + 1 + 32 + 33 + 4 + 33 + 33 + 32 + 4 + claim_bytes.len() + 4 + refund_bytes.len(),
        );
        out.extend_from_slice(&Self::WIRE_MAGIC);
        out.push(Self::WIRE_VERSION);
        out.extend_from_slice(&self.swap_id);
        out.extend_from_slice(&self.t_secp);
        out.extend_from_slice(&self.refund_epoch.to_be_bytes());
        out.extend_from_slice(&self.presig.r_nonce);
        out.extend_from_slice(&self.presig.r_total);
        out.extend_from_slice(&self.presig.s_hat.to_be_bytes());
        out.extend_from_slice(&(claim_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&claim_bytes);
        out.extend_from_slice(&(refund_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&refund_bytes);
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        if data.len() > MAX_WIRE_SWAP_LOCK_BYTES {
            return Err(format!(
                "ShieldedAdaptorLockM2 size {} exceeds max {}",
                data.len(),
                MAX_WIRE_SWAP_LOCK_BYTES
            ));
        }
        let min_hdr = 4 + 1 + 32 + 33 + 4 + 33 + 33 + 32 + 4 + 4;
        if data.len() < min_hdr {
            return Err("ShieldedAdaptorLockM2 truncated header".into());
        }
        if data[0..4] != Self::WIRE_MAGIC {
            return Err("invalid ShieldedAdaptorLockM2 magic".into());
        }
        if data[4] != Self::WIRE_VERSION {
            return Err(format!("unsupported ShieldedAdaptorLockM2 version {}", data[4]));
        }
        let mut pos = 5;
        let swap_id: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        let t_secp: [u8; 33] = data[pos..pos + 33].try_into().unwrap();
        pos += 33;
        let refund_epoch = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let r_nonce: [u8; 33] = data[pos..pos + 33].try_into().unwrap();
        pos += 33;
        let r_total: [u8; 33] = data[pos..pos + 33].try_into().unwrap();
        pos += 33;
        let s_hat_bytes: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        let s_hat = Scalar::from_be_bytes_exact(&s_hat_bytes)
            .ok_or_else(|| "presig s_hat >= secp256k1 order N".to_string())?;

        let claim_len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if claim_len == 0 || pos.saturating_add(claim_len).saturating_add(4) > data.len() {
            return Err("ShieldedAdaptorLockM2 invalid claim_tx length".into());
        }
        let claim_tx_unsigned = ShieldedTransferM2::deserialize(&data[pos..pos + claim_len])?;
        pos += claim_len;

        let refund_len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if refund_len == 0 || pos.saturating_add(refund_len) != data.len() {
            return Err("ShieldedAdaptorLockM2 invalid refund_tx length or trailing bytes".into());
        }
        let refund_tx = ShieldedTransferM2::deserialize(&data[pos..pos + refund_len])?;

        Ok(Self {
            swap_id,
            t_secp,
            refund_epoch,
            presig: AdaptorBalancePreSig {
                r_nonce,
                r_total,
                s_hat,
            },
            claim_tx_unsigned,
            refund_tx,
        })
    }
}

/// Lifecycle state of an adaptor swap lock inside [`crate::pool_server::ShieldedPoolState`].
#[derive(Clone, Debug)]
pub enum ShieldedSwapStatus {
    Locked,
    Claimed {
        completed_sig: SchnorrProof,
        claim_tx_digest: [u8; 32],
    },
    Refunded {
        refund_tx_digest: [u8; 32],
    },
}

/// Verified swap record stored in `ShieldedPoolState`.
#[derive(Clone, Debug)]
pub struct ShieldedPoolSwapRecord {
    pub lock: ShieldedAdaptorLockM2,
    pub claim_digest: [u8; 32],
    pub refund_digest: [u8; 32],
    pub claim_balance_pt: AffinePoint,
    pub status: ShieldedSwapStatus,
}

/// Verify every invariant of a [`ShieldedAdaptorLockM2`] against the current pool state
/// (without mutating state):
/// 1. `claim_tx_unsigned` and `refund_tx` spend the exact same non-empty canonical Triptych
///    nullifier set, all matching `decoy_ring_size`.
/// 2. `refund_tx` passes full `verify_transfer_m2` (Triptych + Bulletproofs + Surjection + Schnorr).
/// 3. `claim_tx_unsigned` passes full ZK core verification + `verify_adaptor_balance_presig`
///    against `t_secp`.
/// 4. `swap_id` matches `compute_shielded_swap_id(...)`.
pub fn verify_shielded_adaptor_lock(
    pool_notes: &[(AffinePoint, AffinePoint)],
    pool_id: &[u8; 32],
    allowed_assets: &[u32],
    decoy_ring_size: usize,
    lock: &ShieldedAdaptorLockM2,
) -> Result<([u8; 32], [u8; 32], AffinePoint), String> {
    if !lock.claim_tx_unsigned.exits.is_empty() || !lock.refund_tx.exits.is_empty() {
        return Err(
            "ShieldedAdaptorLockM2 branches must not contain L1 exits (in-pool notes only)".into(),
        );
    }
    let t_pt = AffinePoint::from_bytes(&lock.t_secp)
        .map_err(|e| format!("invalid lock t_secp: {e}"))?;
    if t_pt.infinity || !t_pt.is_on_curve() {
        return Err("lock t_secp must be a valid non-infinity secp256k1 point".into());
    }

    for (i, inp) in lock.claim_tx_unsigned.inputs.iter().enumerate() {
        if inp.ring_indices.len() != decoy_ring_size {
            return Err(format!(
                "claim input {} decoy ring size {} != pool decoy_ring_size {}",
                i,
                inp.ring_indices.len(),
                decoy_ring_size
            ));
        }
    }
    for (i, inp) in lock.refund_tx.inputs.iter().enumerate() {
        if inp.ring_indices.len() != decoy_ring_size {
            return Err(format!(
                "refund input {} decoy ring size {} != pool decoy_ring_size {}",
                i,
                inp.ring_indices.len(),
                decoy_ring_size
            ));
        }
    }

    let claim_nfs: BTreeSet<[u8; 33]> = lock
        .claim_tx_unsigned
        .inputs
        .iter()
        .map(|i| i.nullifier)
        .collect();
    let refund_nfs: BTreeSet<[u8; 33]> =
        lock.refund_tx.inputs.iter().map(|i| i.nullifier).collect();
    if claim_nfs.is_empty() || claim_nfs != refund_nfs {
        return Err("claim_tx and refund_tx must spend the exact same input nullifier set".into());
    }

    // Full verification of refund branch
    verify_transfer_m2(pool_notes, pool_id, allowed_assets, &lock.refund_tx)?;
    let refund_digest = lock.refund_tx.digest(pool_notes)?;

    // Full ZK verification of claim branch + adaptor balance pre-signature
    let (claim_digest, claim_bal_pt) =
        verify_transfer_m2_zk_core(pool_notes, pool_id, allowed_assets, &lock.claim_tx_unsigned)?;
    if !verify_adaptor_balance_presig(claim_bal_pt, t_pt, &claim_digest, &lock.presig) {
        return Err("claim_tx adaptor balance pre-signature invalid".into());
    }

    let expected_id = compute_shielded_swap_id(
        pool_id,
        &lock.t_secp,
        lock.refund_epoch,
        &claim_digest,
        &refund_digest,
    );
    if !ct_eq_bytes(&expected_id, &lock.swap_id) {
        return Err("swap_id does not match deterministic lock commitment".into());
    }

    Ok((claim_digest, refund_digest, claim_bal_pt))
}

// ============================================================================
// Non-Custodial 2-Party In-Pool Shielded <-> Shielded Atomic DEX Swap (M2)
// ============================================================================

/// Unforgeable capability token proving that the local [`crate::wallet_daemon::ShieldedWallet`]
/// decrypted and verified its expected incoming `(asset_id, amount)` Pedersen commitment inside
/// the counterparty's [`DexPartyPublicHalfM2`] outputs before Round-2 signing.
#[derive(Clone, Debug)]
pub struct DexCounterpartyPayoutVerified {
    pub(crate) counterparty_nullifier: [u8; 33],
    pub(crate) counterparty_outputs_hash: [u8; 32],
    pub(crate) verified_asset_id: u32,
    pub(crate) verified_amount: u64,
}

impl DexCounterpartyPayoutVerified {
    pub fn verified_asset_id(&self) -> u32 {
        self.verified_asset_id
    }

    pub fn verified_amount(&self) -> u64 {
        self.verified_amount
    }
}

/// Compute a canonical domain-separated SHA-256 commitment over every output of a
/// [`DexPartyPublicHalfM2`] so a [`DexCounterpartyPayoutVerified`] token minted for one
/// output set can never be replayed against a bait-and-switch output set spending the
/// same input nullifier.
pub fn hash_dex_party_outputs(outputs: &[BlindedOutputM2]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Mastercoin:DexOutputsHash:v1");
    h.update(&(outputs.len() as u64).to_be_bytes());
    for out in outputs {
        h.update(&out.commitment);
        h.update(&out.blinded_asset_tag);
        h.update(&out.note_pk);
        h.update(&(out.envelope_bytes.len() as u64).to_be_bytes());
        h.update(&out.envelope_bytes);
    }
    h.finalize()
}

/// Public Round-1 contribution from one party of a 2-party in-pool shielded atomic swap
/// (e.g. Maker swapping Shielded BTC `0` for Taker's Shielded MSC `1` or Shielded USDT `31`).
///
/// Uses 2-nonce MuSig2 (`nonce_point_1`, `nonce_point_2`) plus a domain-separated Schnorr
/// Proof-of-Knowledge (`balance_pok` under `Mastercoin:DexBalancePoK:v1`) and per-party
/// Pedersen excess verification (`P_i == C_in_blinded_i - sum(C_out_i)`), preventing rogue-key
/// cancellation, infinity injection, and Drijvers/ROS concurrent-session attacks while keeping
/// `note_sk`, input blindings, and `dr_i` completely private.
#[derive(Clone, Debug)]
pub struct DexPartyPublicHalfM2 {
    pub input_shell: DecoyInputM2,
    pub outputs: Vec<BlindedOutputM2>,
    pub balance_pub_share: [u8; 33], // P_i = dr_i * G == C_in_blinded_i - sum(C_out_i)
    pub balance_pok: SchnorrProof,   // Schnorr PoK of dr_i under Mastercoin:DexBalancePoK:v1
    pub nonce_point_1: [u8; 33],     // R_{i,1} = k_{i,1} * G
    pub nonce_point_2: [u8; 33],     // R_{i,2} = k_{i,2} * G
}

/// Private Round-1 state retained locally by a party until Round-2 signing.
/// Secret scalars are heap-boxed in [`SecretScalar`] and zeroized on [`Drop`].
pub struct DexPartySecretStateM2 {
    ring_indices: Vec<u32>,
    secret_pos_in_ring: usize,
    delta: SecretScalar,
    note_sk: SecretScalar,
    c_in_pt: AffinePoint,
    nf_pt: AffinePoint,
    dr_share: SecretScalar,
    k_nonce_1: SecretScalar,
    k_nonce_2: SecretScalar,
}

/// Round-2 completed proof share from one party (`Triptych` input proof + partial Schnorr scalar `s_i`).
#[derive(Clone, Debug)]
pub struct DexPartySignatureShareM2 {
    pub triptych_proof: InputProofV2,
    pub s_share: Scalar,
}

fn dex_balance_pok_context(
    pool_id: &[u8; 32],
    nullifier: &[u8; 33],
    c_in_blinded: &[u8; 33],
) -> [u8; 98] {
    let mut out = [0u8; 98];
    out[0..32].copy_from_slice(pool_id);
    out[32..65].copy_from_slice(nullifier);
    out[65..98].copy_from_slice(c_in_blinded);
    out
}

fn prove_dex_balance_pok(
    dr: &SecretScalar,
    pub_bytes: &[u8; 33],
    context: &[u8],
) -> Result<SchnorrProof, String> {
    if dr.expose_ref().is_zero() {
        return Err("DEX party balance excess dr_i must be non-zero".into());
    }
    let k = SecretScalar::new(random_scalar_from_urandom());
    let r_pt = mul_g_ct(*k.expose_ref());
    if r_pt.infinity || !r_pt.is_on_curve() {
        return Err("degenerate DEX PoK nonce point".into());
    }
    let r_bytes = r_pt.to_bytes();
    let e = hash_scalar(
        b"Mastercoin:DexBalancePoK:v1",
        &[context, pub_bytes, &r_bytes],
    );
    let s = k.expose_ref().sub(e.mul(*dr.expose_ref()));
    Ok(SchnorrProof {
        r_point: r_bytes,
        s,
    })
}

fn verify_dex_balance_pok(pub_pt: AffinePoint, proof: &SchnorrProof, context: &[u8]) -> bool {
    if pub_pt.infinity || !pub_pt.is_on_curve() {
        return false;
    }
    let r_pt = match AffinePoint::from_bytes(&proof.r_point) {
        Ok(p) if !p.infinity && p.is_on_curve() => p,
        _ => return false,
    };
    let e = hash_scalar(
        b"Mastercoin:DexBalancePoK:v1",
        &[context, &pub_pt.to_bytes(), &proof.r_point],
    );
    let lhs = point_add(mul_g(proof.s), scalar_mul(e, pub_pt));
    lhs == r_pt
}

/// Publicly verify every Round-1 invariant of a [`DexPartyPublicHalfM2`]:
/// 1. Non-infinity, on-curve `c_in_blinded`, `nullifier`, `balance_pub_share`, `nonce_point_1`, `nonce_point_2`.
/// 2. Valid 64-bit Bulletproof + 1-of-K Blinded Asset Surjection Proof on every output in `half.outputs`.
/// 3. Per-party Pedersen commitment excess identity `balance_pub_share == c_in_blinded - sum(outputs)`.
/// 4. Valid `Mastercoin:DexBalancePoK:v1` Schnorr Proof-of-Knowledge of `dr_i`.
pub fn verify_dex_party_public_half(
    pool_id: &[u8; 32],
    allowed_asset_ids: &[u32],
    first_input_nullifier: &[u8; 33],
    output_index_offset: usize,
    half: &DexPartyPublicHalfM2,
) -> Result<(AffinePoint, AffinePoint, AffinePoint), String> {
    if half.outputs.is_empty() {
        return Err("DEX party public half must contain at least one output".into());
    }
    let c_in = AffinePoint::from_bytes(&half.input_shell.c_in_blinded)
        .map_err(|e| format!("DEX c_in_blinded: {e}"))?;
    let nf = AffinePoint::from_bytes(&half.input_shell.nullifier)
        .map_err(|e| format!("DEX nullifier: {e}"))?;
    if c_in.infinity || !c_in.is_on_curve() || nf.infinity || !nf.is_on_curve() {
        return Err("DEX input c_in_blinded and nullifier must be non-infinity curve points".into());
    }

    let p_share = AffinePoint::from_bytes(&half.balance_pub_share)
        .map_err(|e| format!("DEX balance_pub_share: {e}"))?;
    let r1 = AffinePoint::from_bytes(&half.nonce_point_1)
        .map_err(|e| format!("DEX nonce_point_1: {e}"))?;
    let r2 = AffinePoint::from_bytes(&half.nonce_point_2)
        .map_err(|e| format!("DEX nonce_point_2: {e}"))?;
    if p_share.infinity
        || !p_share.is_on_curve()
        || r1.infinity
        || !r1.is_on_curve()
        || r2.infinity
        || !r2.is_on_curve()
    {
        return Err(
            "DEX balance_pub_share and MuSig2 nonce points must be non-infinity curve points"
                .into(),
        );
    }

    let mut sum_out = AffinePoint::INFINITY;
    for (local_idx, out) in half.outputs.iter().enumerate() {
        let global_idx = output_index_offset + local_idx;
        let c_out = AffinePoint::from_bytes(&out.commitment)
            .map_err(|e| format!("DEX output {} commitment: {e}", global_idx))?;
        let a_out = AffinePoint::from_bytes(&out.blinded_asset_tag)
            .map_err(|e| format!("DEX output {} asset tag: {e}", global_idx))?;
        let p_out = AffinePoint::from_bytes(&out.note_pk)
            .map_err(|e| format!("DEX output {} note_pk: {e}", global_idx))?;
        if c_out.infinity
            || !c_out.is_on_curve()
            || a_out.infinity
            || !a_out.is_on_curve()
            || p_out.infinity
            || !p_out.is_on_curve()
        {
            return Err(format!(
                "DEX output {} contains infinity or off-curve point",
                global_idx
            ));
        }

        let mut ctx = Vec::with_capacity(32 + 33 + 2 + 33);
        ctx.extend_from_slice(pool_id);
        ctx.extend_from_slice(first_input_nullifier);
        ctx.extend_from_slice(&(global_idx as u16).to_be_bytes());
        ctx.extend_from_slice(&out.note_pk);

        if !verify_asset_surjection(allowed_asset_ids, a_out, &ctx, &out.surjection_proof) {
            return Err(format!(
                "DEX output {} asset surjection proof invalid",
                global_idx
            ));
        }
        if !verify_bulletproof_64_with_base(c_out, a_out, &out.range_proof, &ctx) {
            return Err(format!(
                "DEX output {} 64-bit bulletproof invalid",
                global_idx
            ));
        }
        sum_out = point_add(sum_out, c_out);
    }

    let expected_p = point_sub(c_in, sum_out);
    if expected_p.infinity || expected_p != p_share {
        return Err(
            "DEX party balance_pub_share does not match Pedersen commitment excess C_in - sum(C_out)"
                .into(),
        );
    }

    let pok_ctx = dex_balance_pok_context(
        pool_id,
        &half.input_shell.nullifier,
        &half.input_shell.c_in_blinded,
    );
    if !verify_dex_balance_pok(p_share, &half.balance_pok, &pok_ctx) {
        return Err("DEX party balance_pok failed Mastercoin:DexBalancePoK:v1 verification".into());
    }

    Ok((p_share, r1, r2))
}

fn compute_dex_musig2_agg_nonce(
    msg: &[u8; 32],
    p_total: AffinePoint,
    maker_half: &DexPartyPublicHalfM2,
    r_a1: AffinePoint,
    r_a2: AffinePoint,
    taker_half: &DexPartyPublicHalfM2,
    r_b1: AffinePoint,
    r_b2: AffinePoint,
) -> Result<(Scalar, AffinePoint), String> {
    let r_1 = point_add(r_a1, r_b1);
    let r_2 = point_add(r_a2, r_b2);
    if r_1.infinity || r_2.infinity {
        return Err("degenerate infinity R_1 or R_2 sum in DEX MuSig2 aggregation".into());
    }
    let p_total_bytes = p_total.to_bytes();
    let b = hash_scalar(
        b"Mastercoin:DexMuSig2Coeff:v1",
        &[
            msg,
            &p_total_bytes,
            &maker_half.nonce_point_1,
            &maker_half.nonce_point_2,
            &taker_half.nonce_point_1,
            &taker_half.nonce_point_2,
        ],
    );
    let r_total = point_add(r_1, scalar_mul(b, r_2));
    if r_total.infinity || !r_total.is_on_curve() {
        return Err("degenerate infinity R_total in DEX MuSig2 aggregation".into());
    }
    Ok((b, r_total))
}

/// Round 1 of a non-custodial 2-party in-pool shielded swap:
/// builds this party's blinded input shell, proves Bulletproof + 1-of-K Asset Surjection on
/// this party's outputs, proves knowledge of `dr_i` (`Mastercoin:DexBalancePoK:v1`), and
/// commits two fresh MuSig2 nonces `(R_{i,1}, R_{i,2})`.
pub fn dex_party_round1_prepare(
    pool_notes: &[(AffinePoint, AffinePoint)],
    pool_id: [u8; 32],
    allowed_asset_ids: &[u32],
    witness: &DecoyInputWitnessM2,
    party_output_specs: &[BlindedOutputSpecM2],
    first_input_nullifier: &[u8; 33],
    output_index_offset: usize,
) -> Result<(DexPartyPublicHalfM2, DexPartySecretStateM2), String> {
    if party_output_specs.is_empty() {
        return Err("DEX party must produce at least one output".into());
    }
    if witness.ring_indices.is_empty() || witness.secret_pos_in_ring >= witness.ring_indices.len() {
        return Err("invalid decoy ring_indices or secret_pos_in_ring".into());
    }
    for pair in witness.ring_indices.windows(2) {
        if pair[0] >= pair[1] {
            return Err("ring_indices must be strictly ascending".into());
        }
    }
    if (*witness.ring_indices.last().unwrap() as usize) >= pool_notes.len() {
        return Err("ring index out of bounds".into());
    }
    if triptych_depth(witness.ring_indices.len()).is_none() {
        return Err("M2 decoy ring size must be a power of two >= 2 (P4-F7)".into());
    }

    let real_idx = witness.ring_indices[witness.secret_pos_in_ring] as usize;
    let (c_k, _) = pool_notes[real_idx];
    let delta_sec = SecretScalar::new(random_scalar_from_urandom());
    let c_in_pt = point_add_ct(c_k, mul_g_ct(*delta_sec.expose_ref()));
    let nf_pt = compute_triptych_nullifier(witness.note_sk);

    let sum_in_bl = SecretScalar::new(witness.blinding.add(*delta_sec.expose_ref()));
    let mut sum_out_bl = SecretScalar::new(Scalar::ZERO);
    let mut outputs = Vec::with_capacity(party_output_specs.len());

    for (local_idx, spec) in party_output_specs.iter().enumerate() {
        let global_idx = output_index_offset + local_idx;
        let asset_pos = allowed_asset_ids
            .iter()
            .position(|&a| a == spec.asset_id)
            .ok_or_else(|| format!("asset_id {} not in allowed_asset_ids", spec.asset_id))?;
        let (a_out, r_a_sec) = match spec.r_a {
            Some(ra) => (
                point_add_ct(asset_generator(spec.asset_id), mul_g_ct(ra)),
                SecretScalar::new(ra),
            ),
            None => {
                let (pt, mut ra_raw) = blind_asset_tag(spec.asset_id);
                let sec = SecretScalar::new(ra_raw);
                zeroize_u64s(&mut ra_raw.0);
                (pt, sec)
            }
        };
        let r_v_sec = SecretScalar::new(spec.r_v.unwrap_or_else(random_scalar_from_urandom));
        let c_out = point_add_ct(
            scalar_mul_ct(Scalar::from_u64(spec.amount), a_out),
            mul_g_ct(*r_v_sec.expose_ref()),
        );
        let total_g_bl = SecretScalar::new(
            Scalar::from_u64(spec.amount)
                .mul(*r_a_sec.expose_ref())
                .add(*r_v_sec.expose_ref()),
        );
        sum_out_bl = SecretScalar::new(sum_out_bl.expose_ref().add(*total_g_bl.expose_ref()));

        let mut ctx = Vec::with_capacity(32 + 33 + 2 + 33);
        ctx.extend_from_slice(&pool_id);
        ctx.extend_from_slice(first_input_nullifier);
        ctx.extend_from_slice(&(global_idx as u16).to_be_bytes());
        ctx.extend_from_slice(&spec.note_pk);

        let bp = prove_bulletproof_64_with_base(spec.amount, *r_v_sec.expose_ref(), a_out, &ctx);
        let surj = prove_asset_surjection(
            allowed_asset_ids,
            asset_pos,
            *r_a_sec.expose_ref(),
            a_out,
            &ctx,
        )?;
        outputs.push(BlindedOutputM2 {
            commitment: c_out.to_bytes(),
            blinded_asset_tag: a_out.to_bytes(),
            note_pk: spec.note_pk,
            envelope_bytes: spec.envelope_bytes.clone(),
            range_proof: bp,
            surjection_proof: surj,
        });
    }

    let dr_sec = SecretScalar::new(sum_in_bl.expose_ref().sub(*sum_out_bl.expose_ref()));
    let k1_sec = SecretScalar::new(random_scalar_from_urandom());
    let k2_sec = SecretScalar::new(random_scalar_from_urandom());
    let p_pt = mul_g_ct(*dr_sec.expose_ref());
    let r1_pt = mul_g_ct(*k1_sec.expose_ref());
    let r2_pt = mul_g_ct(*k2_sec.expose_ref());
    if p_pt.infinity || r1_pt.infinity || r2_pt.infinity {
        return Err("degenerate infinity point in DEX Round-1 preparation".into());
    }
    let balance_pub_share = p_pt.to_bytes();
    let nonce_point_1 = r1_pt.to_bytes();
    let nonce_point_2 = r2_pt.to_bytes();
    let c_in_bytes = c_in_pt.to_bytes();
    let nf_bytes = nf_pt.to_bytes();
    let pok_ctx = dex_balance_pok_context(&pool_id, &nf_bytes, &c_in_bytes);
    let balance_pok = prove_dex_balance_pok(&dr_sec, &balance_pub_share, &pok_ctx)?;

    let pub_half = DexPartyPublicHalfM2 {
        input_shell: DecoyInputM2 {
            ring_indices: witness.ring_indices.clone(),
            c_in_blinded: c_in_bytes,
            nullifier: nf_bytes,
            proof: InputProofV2::Linear(RingProof {
                c0: Scalar::ZERO,
                responses: Vec::new(),
            }),
        },
        outputs,
        balance_pub_share,
        balance_pok,
        nonce_point_1,
        nonce_point_2,
    };
    let sec_state = DexPartySecretStateM2 {
        ring_indices: witness.ring_indices.clone(),
        secret_pos_in_ring: witness.secret_pos_in_ring,
        delta: delta_sec,
        note_sk: SecretScalar::new(witness.note_sk),
        c_in_pt,
        nf_pt,
        dr_share: dr_sec,
        k_nonce_1: k1_sec,
        k_nonce_2: k2_sec,
    };
    Ok((pub_half, sec_state))
}

/// Round 2 of a non-custodial 2-party in-pool shielded swap:
/// 1. Requires an unforgeable [`DexCounterpartyPayoutVerified`] token proving the signer decrypted
///    and verified their expected incoming `(asset_id, amount)` inside the counterparty's outputs.
/// 2. Verifies BOTH parties' public halves (Bulletproofs, 1-of-K Asset Surjection proofs,
///    Pedersen excess `P_i == C_in_i - sum(C_out_i)`, Schnorr PoKs, and non-infinity MuSig2 nonces).
/// 3. Computes this party's Triptych proof and 2-nonce MuSig2 Schnorr balance share
///    `s_i = (k_{i,1} + b * k_{i,2}) - e * dr_i (mod N)`. Consumes and scrubs `sec_state` on drop.
pub fn dex_party_round2_sign(
    pool_notes: &[(AffinePoint, AffinePoint)],
    pool_id: [u8; 32],
    allowed_asset_ids: &[u32],
    maker_half: &DexPartyPublicHalfM2,
    taker_half: &DexPartyPublicHalfM2,
    input_index: usize,
    payout_verified: &DexCounterpartyPayoutVerified,
    sec_state: DexPartySecretStateM2,
) -> Result<DexPartySignatureShareM2, String> {
    if input_index > 1 {
        return Err("2-party DEX swap input_index must be 0 or 1".into());
    }
    if ct_eq_bytes(
        &maker_half.input_shell.nullifier,
        &taker_half.input_shell.nullifier,
    ) {
        return Err("maker and taker DEX input nullifiers must be distinct".into());
    }
    let (my_half, counterparty_half) = if input_index == 0 {
        (maker_half, taker_half)
    } else {
        (taker_half, maker_half)
    };
    if !ct_eq_bytes(
        &sec_state.nf_pt.to_bytes(),
        &my_half.input_shell.nullifier,
    ) {
        return Err("sec_state nullifier does not match signer's public half".into());
    }
    if payout_verified.verified_amount == 0
        || !ct_eq_bytes(
            &payout_verified.counterparty_nullifier,
            &counterparty_half.input_shell.nullifier,
        )
        || !ct_eq_bytes(
            &payout_verified.counterparty_outputs_hash,
            &hash_dex_party_outputs(&counterparty_half.outputs),
        )
    {
        return Err(
            "counterparty payout verification token does not match counterparty public half or outputs"
                .into(),
        );
    }

    let first_nf = &maker_half.input_shell.nullifier;
    let (p_a, r_a1, r_a2) =
        verify_dex_party_public_half(&pool_id, allowed_asset_ids, first_nf, 0, maker_half)?;
    let (p_b, r_b1, r_b2) = verify_dex_party_public_half(
        &pool_id,
        allowed_asset_ids,
        first_nf,
        maker_half.outputs.len(),
        taker_half,
    )?;

    let mut outputs = Vec::with_capacity(maker_half.outputs.len() + taker_half.outputs.len());
    outputs.extend_from_slice(&maker_half.outputs);
    outputs.extend_from_slice(&taker_half.outputs);
    let shell_tx = ShieldedTransferM2 {
        version: WIRE_VERSION_M2,
        pool_id,
        inputs: vec![maker_half.input_shell.clone(), taker_half.input_shell.clone()],
        outputs,
        exits: Vec::new(),
        balance_proof: SchnorrProof {
            r_point: [0u8; 33],
            s: Scalar::ZERO,
        },
    };
    let msg = shell_tx.digest(pool_notes)?;

    let p_total = point_add(p_a, p_b);
    if p_total.infinity || !p_total.is_on_curve() {
        return Err("degenerate infinity P_total in 2-party Schnorr balance aggregation".into());
    }
    let (b_coeff, r_total) = compute_dex_musig2_agg_nonce(
        &msg, p_total, maker_half, r_a1, r_a2, taker_half, r_b1, r_b2,
    )?;
    let e = hash_scalar(
        b"Mastercoin:Balance:v1",
        &[&msg, &p_total.to_bytes(), &r_total.to_bytes()],
    );
    let k_eff = SecretScalar::new(
        sec_state
            .k_nonce_1
            .expose_ref()
            .add(b_coeff.mul(*sec_state.k_nonce_2.expose_ref())),
    );
    let s_share = k_eff
        .expose_ref()
        .sub(e.mul(*sec_state.dr_share.expose_ref()));

    let decoy_ring: Vec<(AffinePoint, AffinePoint)> = sec_state
        .ring_indices
        .iter()
        .map(|&idx| pool_notes[idx as usize])
        .collect();
    let depth = triptych_depth(decoy_ring.len())
        .ok_or_else(|| "M2 decoy ring size must be power of two >= 2".to_string())?;
    let mut inp_msg = Vec::with_capacity(34);
    inp_msg.extend_from_slice(&msg);
    inp_msg.extend_from_slice(&(input_index as u16).to_be_bytes());
    let tp = prove_triptych(
        &decoy_ring,
        depth,
        sec_state.secret_pos_in_ring,
        *sec_state.delta.expose_ref(),
        *sec_state.note_sk.expose_ref(),
        sec_state.c_in_pt,
        sec_state.nf_pt,
        &inp_msg,
    )?;

    Ok(DexPartySignatureShareM2 {
        triptych_proof: InputProofV2::Triptych(tp),
        s_share,
    })
}

/// Assemble and verify the final 2-party atomic multi-asset [`ShieldedTransferM2`] from Maker's
/// and Taker's public halves and signature shares. The resulting transaction is indistinguishable
/// from any multi-input M2 transfer and settles atomically on unmodified `ShieldedPoolState`.
pub fn assemble_2party_atomic_dex_m2(
    pool_notes: &[(AffinePoint, AffinePoint)],
    pool_id: [u8; 32],
    allowed_asset_ids: &[u32],
    maker_half: &DexPartyPublicHalfM2,
    taker_half: &DexPartyPublicHalfM2,
    maker_sig: DexPartySignatureShareM2,
    taker_sig: DexPartySignatureShareM2,
) -> Result<ShieldedTransferM2, String> {
    let first_nf = &maker_half.input_shell.nullifier;
    let (p_a, r_a1, r_a2) =
        verify_dex_party_public_half(&pool_id, allowed_asset_ids, first_nf, 0, maker_half)?;
    let (p_b, r_b1, r_b2) = verify_dex_party_public_half(
        &pool_id,
        allowed_asset_ids,
        first_nf,
        maker_half.outputs.len(),
        taker_half,
    )?;
    let p_total = point_add(p_a, p_b);
    if p_total.infinity || !p_total.is_on_curve() {
        return Err("degenerate infinity P_total".into());
    }

    let mut inp0 = maker_half.input_shell.clone();
    inp0.proof = maker_sig.triptych_proof;
    let mut inp1 = taker_half.input_shell.clone();
    inp1.proof = taker_sig.triptych_proof;

    let mut outputs = Vec::with_capacity(maker_half.outputs.len() + taker_half.outputs.len());
    outputs.extend_from_slice(&maker_half.outputs);
    outputs.extend_from_slice(&taker_half.outputs);

    let mut tx = ShieldedTransferM2 {
        version: WIRE_VERSION_M2,
        pool_id,
        inputs: vec![inp0, inp1],
        outputs,
        exits: Vec::new(),
        balance_proof: SchnorrProof {
            r_point: [0u8; 33],
            s: Scalar::ZERO,
        },
    };
    let msg = tx.digest(pool_notes)?;
    let (_b_coeff, r_total) = compute_dex_musig2_agg_nonce(
        &msg, p_total, maker_half, r_a1, r_a2, taker_half, r_b1, r_b2,
    )?;
    tx.balance_proof = SchnorrProof {
        r_point: r_total.to_bytes(),
        s: maker_sig.s_share.add(taker_sig.s_share),
    };
    verify_transfer_m2(pool_notes, &pool_id, allowed_asset_ids, &tx)?;
    Ok(tx)
}
