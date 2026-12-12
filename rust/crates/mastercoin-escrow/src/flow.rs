//! Wallet-level Omni Class C escrow lifecycle transaction builders (`COMMERCE-PRIMITIVES.md` §1):
//!
//! 1. **Funding (§1.2):** Ordinary Class C Type 0 `SimpleSend` from buyer to the P2SH escrow address.
//! 2. **Pre-signed `nLockTime` refund (§1.6.1):** Constructed *before* broadcasting funding, spending
//!    the escrow P2SH output back to the buyer with `tx.lock_time = refund_locktime` and
//!    `sequence = 0xFFFF_FFFE` so Bitcoin consensus enforces the deadline.
//! 3. **Happy-path / dispute release (§1.2–§1.3):**
//!    - Without agent fee: Class C Type 0 `SimpleSend` to seller (or buyer on dispute refund).
//!    - With agent fee: Class C Type 7 `SendToMany` paying `(amount - agent_fee)` to seller and
//!      `agent_fee` to agent in a single atomic transaction.
//! 4. **Dispute split (§1.3):** Class C Type 7 `SendToMany` splitting `amount` across buyer,
//!    seller, and optional agent fee.
//!
//! All escrow spends place the escrow P2SH output at `vin[0]` (establishing the escrow address
//! as the Omni sender under modern Omni `vin[0]` rules) and accept an optional separate fee-payer
//! input (`vin[1]`) so the escrow UTXO itself only needs to hold Omni dust.

use mastercoin_tx::builder::{
    build_simple_send, BuildSimpleSendRequest, BuiltTransaction, SpendingKind, UtxoInput,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::sighash::{sign_p2pkh_input, sign_p2sh_p2wpkh_input};
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::dust::{omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::omni_class_c_script;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};
use mastercoin_wire::vsize::{fee_sats, output_size_for_script};

use crate::multisig::{
    assemble_p2sh_multisig_script_sig, estimate_p2sh_multisig_input_bytes, sign_p2sh_multisig_input,
    EscrowScript, EscrowTopology, PartialSig,
};

/// Non-final sequence number required by Bitcoin consensus so `nLockTime` is enforced.
pub const LOCKTIME_ENABLED_SEQUENCE: u32 = 0xFFFF_FFFE;

/// Agreed off-protocol terms for a single wallet-level escrow trade.
#[derive(Debug, Clone)]
pub struct EscrowTerms {
    pub network: Network,
    pub property_id: u32,
    pub amount: u64,
    pub topology: EscrowTopology,
    pub buyer_address: Address,
    pub seller_address: Address,
    /// Optional agent fee paid out of `amount` on release (0 = no fee).
    pub agent_fee_amount: u64,
    pub agent_fee_address: Option<Address>,
    /// Bitcoin `nLockTime` (block height < 500_000_000 or UNIX timestamp >= 500_000_000)
    /// after which the pre-signed buyer refund becomes valid (§1.6.1).
    pub refund_locktime: u32,
}

impl EscrowTerms {
    /// Validate terms and derive the P2SH `EscrowScript`.
    pub fn validate_and_script(&self) -> Result<EscrowScript, String> {
        if self.property_id == 0 {
            return Err("property_id must be non-zero".to_string());
        }
        if self.amount == 0 {
            return Err("escrow amount must be non-zero".to_string());
        }
        if self.agent_fee_amount >= self.amount {
            return Err(format!(
                "agent_fee_amount ({}) must be strictly less than escrow amount ({})",
                self.agent_fee_amount, self.amount
            ));
        }
        if self.agent_fee_amount > 0 && self.agent_fee_address.is_none() {
            return Err("agent_fee_address is required when agent_fee_amount > 0".to_string());
        }
        if self.buyer_address.network != self.network || self.seller_address.network != self.network
        {
            return Err("buyer_address and seller_address must match escrow network".to_string());
        }
        if let Some(ref fee_addr) = self.agent_fee_address {
            if fee_addr.network != self.network {
                return Err("agent_fee_address must match escrow network".to_string());
            }
        }
        self.topology.to_escrow_script(self.network)
    }
}

/// Result of building the funding transaction: includes the funding `OutPoint` at `vout = 1`
/// so the buyer can immediately construct the pre-signed `nLockTime` refund before broadcast.
#[derive(Debug, Clone)]
pub struct EscrowFundingResult {
    pub escrow_script: EscrowScript,
    pub built: BuiltTransaction,
    pub escrow_outpoint: OutPoint,
    pub escrow_output_value_sats: u64,
}

/// An unsigned escrow spend transaction (release, refund, or split) ready for M-of-N co-signing.
#[derive(Debug, Clone)]
pub struct EscrowSpendDraft {
    pub escrow_script: EscrowScript,
    pub tx: Transaction,
    pub payload_hex: String,
    pub fee_utxo: Option<UtxoInput>,
    pub fee_sats: u64,
    pub change_sats: u64,
    pub modeled_vsize: usize,
}

/// Build (and optionally sign) the buyer's funding transaction: an ordinary Class C
/// Type 0 `SimpleSend` to the derived P2SH escrow address (§1.2 step 3).
pub fn build_funding_tx(
    terms: &EscrowTerms,
    buyer_inputs: Vec<UtxoInput>,
    fee_inputs: Vec<UtxoInput>,
    change_address: Address,
    fee_rate_sat_vb: u64,
    escrow_btc_sats: Option<u64>,
) -> Result<EscrowFundingResult, String> {
    let escrow_script = terms.validate_and_script()?;
    let built = build_simple_send(&BuildSimpleSendRequest {
        property_id: terms.property_id,
        amount: terms.amount,
        recipient: escrow_script.address.clone(),
        sender_inputs: buyer_inputs,
        fee_inputs,
        change_address,
        fee_rate_sat_vb,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: escrow_btc_sats,
    })?;

    // Output layout from mastercoin-tx: vout[0] = OP_RETURN, vout[1] = escrow P2SH reference output
    let txid = mastercoin_wire::hash::sha256d(&built.tx.serialize_legacy());
    let escrow_outpoint = OutPoint { txid, vout: 1 };
    let escrow_output_value_sats = built.reference_sats;

    Ok(EscrowFundingResult {
        escrow_script,
        built,
        escrow_outpoint,
        escrow_output_value_sats,
    })
}

/// Estimate vsize for a transaction whose `vin[0]` is an M-of-N P2SH multisig input
/// and optional `vin[1]` is a standard fee-payer input.
fn estimate_escrow_spend_vsize(
    m: u8,
    n: u8,
    fee_utxo: Option<&UtxoInput>,
    output_sizes: &[usize],
) -> usize {
    let multisig_in_bytes = estimate_p2sh_multisig_input_bytes(m, n);
    let outs_bytes: usize = output_sizes.iter().sum();
    let base_overhead = 4 + 1 + 1 + 4; // version + vin_count + vout_count + locktime

    match fee_utxo {
        None => base_overhead + multisig_in_bytes + outs_bytes,
        Some(u) => match u.kind {
            SpendingKind::P2pkh => {
                // Legacy P2PKH input: ~148 vB
                base_overhead + multisig_in_bytes + 148 + outs_bytes
            }
            SpendingKind::P2shP2wpkh => {
                // Non-witness: 36 + 1 + 23 + 4 = 64 bytes; witness: 1 + 73 + 1 + 33 + 1 = 109 bytes
                // Plus 2-byte segwit marker+flag + 1-byte empty witness for vin[0]
                let non_witness = base_overhead + multisig_in_bytes + 64 + outs_bytes;
                let witness = 2 + 1 + 109;
                let weight = non_witness * 4 + witness;
                weight.div_ceil(4)
            }
        },
    }
}

/// Internal helper to construct an unsigned escrow spend carrying `payload` and 1+ reference outputs.
#[allow(clippy::too_many_arguments)]
fn build_escrow_spend_draft(
    escrow_script: EscrowScript,
    escrow_outpoint: OutPoint,
    escrow_value_sats: u64,
    payload: OmniPayload,
    ref_outputs: Vec<(&Address, u64)>,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
    lock_time: u32,
    sequence: u32,
) -> Result<EscrowSpendDraft, String> {
    if fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".to_string());
    }
    let payload_bytes = payload.encode();
    let payload_hex = mastercoin_wire::hex::encode(&payload_bytes);
    let op_return_script =
        omni_class_c_script(&payload_bytes, true).map_err(|e| e.to_string())?;

    let mut total_in = escrow_value_sats;
    if let Some(ref fu) = fee_utxo {
        total_in = total_in
            .checked_add(fu.value_sats)
            .ok_or_else(|| "input value overflow".to_string())?;
    }

    let mut fixed_outputs = Vec::with_capacity(1 + ref_outputs.len());
    fixed_outputs.push(TxOut {
        value: 0,
        script_pubkey: op_return_script,
    });
    let mut ref_sats_total = 0u64;
    for (addr, requested_sats) in ref_outputs {
        let spk = addr.script_pubkey();
        let min_dust = omni_dust_threshold(&spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
        let sats = if requested_sats == 0 {
            min_dust
        } else if requested_sats < min_dust {
            return Err(format!(
                "reference output {} sat is below Omni dust threshold {} sat",
                requested_sats, min_dust
            ));
        } else {
            requested_sats
        };
        ref_sats_total = ref_sats_total
            .checked_add(sats)
            .ok_or_else(|| "reference output value overflow".to_string())?;
        fixed_outputs.push(TxOut {
            value: sats,
            script_pubkey: spk,
        });
    }

    let change_spk = change_address.script_pubkey();
    let min_change_dust = omni_dust_threshold(&change_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);

    let base_out_sizes: Vec<usize> = fixed_outputs
        .iter()
        .map(|o| output_size_for_script(o.script_pubkey.len()))
        .collect();
    let mut with_change_sizes = base_out_sizes.clone();
    with_change_sizes.push(output_size_for_script(change_spk.len()));

    let vsize_with_change = estimate_escrow_spend_vsize(
        escrow_script.m,
        escrow_script.n,
        fee_utxo.as_ref(),
        &with_change_sizes,
    );
    let fee_with_change = fee_sats(vsize_with_change, fee_rate_sat_vb);

    let (outputs, change_sats, actual_fee, modeled_vsize) = if total_in
        >= ref_sats_total
            .saturating_add(fee_with_change)
            .saturating_add(min_change_dust)
    {
        let change = total_in - ref_sats_total - fee_with_change;
        let mut outs = fixed_outputs;
        outs.push(TxOut {
            value: change,
            script_pubkey: change_spk,
        });
        (outs, change, fee_with_change, vsize_with_change)
    } else {
        let vsize_no_change = estimate_escrow_spend_vsize(
            escrow_script.m,
            escrow_script.n,
            fee_utxo.as_ref(),
            &base_out_sizes,
        );
        let min_fee = fee_sats(vsize_no_change, fee_rate_sat_vb);
        let required = ref_sats_total.saturating_add(min_fee);
        if total_in < required {
            return Err(format!(
                "insufficient funds for escrow spend: total_in={} sat, required={} sat (refs={} + fee={} at {} sat/vB for {} vB)",
                total_in, required, ref_sats_total, min_fee, fee_rate_sat_vb, vsize_no_change
            ));
        }
        let fee = total_in - ref_sats_total;
        (fixed_outputs, 0, fee, vsize_no_change)
    };

    let mut inputs = vec![TxIn {
        previous_output: escrow_outpoint,
        script_sig: Vec::new(),
        sequence,
        witness: Vec::new(),
    }];
    if let Some(ref fu) = fee_utxo {
        inputs.push(TxIn {
            previous_output: fu.outpoint.clone(),
            script_sig: Vec::new(),
            sequence,
            witness: Vec::new(),
        });
    }

    let tx = Transaction {
        version: 2,
        inputs,
        outputs,
        lock_time,
    };

    Ok(EscrowSpendDraft {
        escrow_script,
        tx,
        payload_hex,
        fee_utxo,
        fee_sats: actual_fee,
        change_sats,
        modeled_vsize,
    })
}

/// Build an unsigned **release** transaction paying the seller (and optional agent fee).
///
/// - When `terms.agent_fee_amount == 0`: uses Class C Type 0 `SimpleSend` to `seller_address`.
/// - When `terms.agent_fee_amount > 0`: uses Class C Type 7 `SendToMany` paying
///   `amount - agent_fee_amount` to `vout[1]` (seller) and `agent_fee_amount` to `vout[2]` (agent).
pub fn build_release_tx(
    terms: &EscrowTerms,
    escrow_outpoint: OutPoint,
    escrow_value_sats: u64,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
) -> Result<EscrowSpendDraft, String> {
    let escrow_script = terms.validate_and_script()?;
    if terms.agent_fee_amount == 0 {
        let payload = OmniPayload::SimpleSend {
            property_id: terms.property_id,
            amount: terms.amount,
        };
        build_escrow_spend_draft(
            escrow_script,
            escrow_outpoint,
            escrow_value_sats,
            payload,
            vec![(&terms.seller_address, 0)],
            fee_utxo,
            change_address,
            fee_rate_sat_vb,
            0,
            DEFAULT_SEQUENCE,
        )
    } else {
        let agent_addr = terms
            .agent_fee_address
            .as_ref()
            .ok_or_else(|| "agent_fee_address required".to_string())?;
        let seller_net = terms.amount - terms.agent_fee_amount;
        // vout[0] = OP_RETURN, vout[1] = seller, vout[2] = agent
        let payload = OmniPayload::SendToMany {
            property_id: terms.property_id,
            outputs: vec![(1, seller_net), (2, terms.agent_fee_amount)],
        };
        build_escrow_spend_draft(
            escrow_script,
            escrow_outpoint,
            escrow_value_sats,
            payload,
            vec![(&terms.seller_address, 0), (agent_addr, 0)],
            fee_utxo,
            change_address,
            fee_rate_sat_vb,
            0,
            DEFAULT_SEQUENCE,
        )
    }
}

/// Build an unsigned **pre-signed `nLockTime` buyer refund** transaction (`COMMERCE-PRIMITIVES.md` §1.6.1).
///
/// Sets `tx.lock_time = terms.refund_locktime` and `sequence = LOCKTIME_ENABLED_SEQUENCE (0xFFFFFFFE)`
/// so Bitcoin consensus rejects the transaction until the deadline is reached.
/// For an immediate dispute refund (agent + buyer, no wait), pass `override_locktime: Some(0)`.
pub fn build_refund_tx(
    terms: &EscrowTerms,
    escrow_outpoint: OutPoint,
    escrow_value_sats: u64,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
    override_locktime: Option<u32>,
) -> Result<EscrowSpendDraft, String> {
    let escrow_script = terms.validate_and_script()?;
    let lock_time = override_locktime.unwrap_or(terms.refund_locktime);
    let sequence = if lock_time > 0 {
        LOCKTIME_ENABLED_SEQUENCE
    } else {
        DEFAULT_SEQUENCE
    };
    let payload = OmniPayload::SimpleSend {
        property_id: terms.property_id,
        amount: terms.amount,
    };
    build_escrow_spend_draft(
        escrow_script,
        escrow_outpoint,
        escrow_value_sats,
        payload,
        vec![(&terms.buyer_address, 0)],
        fee_utxo,
        change_address,
        fee_rate_sat_vb,
        lock_time,
        sequence,
    )
}

/// Build an unsigned **dispute split** transaction (`COMMERCE-PRIMITIVES.md` §1.3) using
/// Class C Type 7 `SendToMany` across buyer, seller, and optional agent fee.
#[allow(clippy::too_many_arguments)]
pub fn build_split_tx(
    terms: &EscrowTerms,
    escrow_outpoint: OutPoint,
    escrow_value_sats: u64,
    buyer_share: u64,
    seller_share: u64,
    agent_fee: u64,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
) -> Result<EscrowSpendDraft, String> {
    let escrow_script = terms.validate_and_script()?;
    let sum = buyer_share
        .checked_add(seller_share)
        .and_then(|s| s.checked_add(agent_fee))
        .ok_or_else(|| "split amounts overflow".to_string())?;
    if sum != terms.amount {
        return Err(format!(
            "split sum {} (buyer={} + seller={} + agent={}) must equal escrow amount {}",
            sum, buyer_share, seller_share, agent_fee, terms.amount
        ));
    }

    let mut ref_outputs: Vec<(&Address, u64)> = Vec::new();
    let mut stm_entries: Vec<(u8, u64)> = Vec::new();
    let mut next_vout = 1u8; // vout[0] is OP_RETURN

    if buyer_share > 0 {
        ref_outputs.push((&terms.buyer_address, 0));
        stm_entries.push((next_vout, buyer_share));
        next_vout += 1;
    }
    if seller_share > 0 {
        ref_outputs.push((&terms.seller_address, 0));
        stm_entries.push((next_vout, seller_share));
        next_vout += 1;
    }
    if agent_fee > 0 {
        let agent_addr = terms
            .agent_fee_address
            .as_ref()
            .ok_or_else(|| "agent_fee_address is required for non-zero agent_fee".to_string())?;
        ref_outputs.push((agent_addr, 0));
        stm_entries.push((next_vout, agent_fee));
    }

    let payload = OmniPayload::SendToMany {
        property_id: terms.property_id,
        outputs: stm_entries,
    };
    build_escrow_spend_draft(
        escrow_script,
        escrow_outpoint,
        escrow_value_sats,
        payload,
        ref_outputs,
        fee_utxo,
        change_address,
        fee_rate_sat_vb,
        0,
        DEFAULT_SEQUENCE,
    )
}

/// Produce one participant's partial signature on `vin[0]` (the escrow P2SH input).
pub fn sign_escrow_input(draft: &EscrowSpendDraft, sk: &SecretKey) -> Result<PartialSig, String> {
    sign_p2sh_multisig_input(&draft.tx, 0, &draft.escrow_script, sk)
}

/// Finalize an `EscrowSpendDraft` by assembling the M-of-N P2SH multisig `scriptSig` on `vin[0]`
/// and signing the optional fee-payer input (`vin[1]`) if present.
pub fn finalize_escrow_spend(
    draft: &EscrowSpendDraft,
    partial_sigs: &[PartialSig],
    fee_signer: Option<&SecretKey>,
) -> Result<Transaction, String> {
    let mut tx = draft.tx.clone();
    let script_sig =
        assemble_p2sh_multisig_script_sig(&tx, 0, &draft.escrow_script, partial_sigs)?;
    tx.inputs[0].script_sig = script_sig;

    if let Some(ref fu) = draft.fee_utxo {
        let sk = fee_signer
            .or(fu.secret_key.as_ref())
            .ok_or_else(|| "fee_utxo present but no signing key provided".to_string())?;
        match fu.kind {
            SpendingKind::P2shP2wpkh => sign_p2sh_p2wpkh_input(&mut tx, 1, fu.value_sats, sk)?,
            SpendingKind::P2pkh => sign_p2pkh_input(&mut tx, 1, sk)?,
        }
    }

    Ok(tx)
}
