//! Wallet-level Omni Class C escrow lifecycle transaction builders (`COMMERCE-PRIMITIVES.md` §1):
//!
//! 1. **Funding (§1.2):** Ordinary Class C Type 0 `SimpleSend` from buyer to the P2SH escrow address.
//! 2. **Pre-signed `nLockTime` refund (§1.6.1):** Constructed *before* broadcasting funding, spending
//!    the escrow P2SH output back to the buyer with `tx.lock_time = refund_locktime` and
//!    `sequence = 0xFFFF_FFFE` so Bitcoin consensus enforces the deadline.
//! 3. **Happy-path / dispute release (§1.2–§1.3):**
//!    - Without agent fee: single Class C Type 0 `SimpleSend` to seller.
//!    - With agent fee: two chained Class C Type 0 `SimpleSend` transactions (leg 1 pays
//!      `amount - agent_fee` to seller and returns the escrow continuation UTXO at `vout[1]`;
//!      leg 2 spends `vout[1]` to pay `agent_fee` to agent). Mainnet-ready on v0.12.0.1 today.
//! 4. **Dispute split (§1.3):** Ordered chain of Class C Type 0 `SimpleSend` legs across buyer,
//!    seller, and optional agent fee, chained via the escrow continuation output at `vout[1]`.
//!
//! All escrow spends:
//! - Place the escrow P2SH output at `vin[0]` (establishing the escrow address as the Omni sender
//!   under modern Omni `vin[0]` rules) and accept an optional separate fee-payer input (`vin[1]`).
//! - Place the Omni reference recipient output **last** (highest `vout`) after any BTC change or
//!   escrow continuation output, ensuring `omnicored` (`omnicore.cpp` highest-vout rule) always
//!   resolves `strReference` to the intended recipient even when `change_address != escrow_address`.

use mastercoin_tx::builder::{
    build_simple_send, BuildSimpleSendRequest, BuiltTransaction, SpendingKind, UtxoInput,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::sighash::{sign_p2pkh_input, sign_p2sh_p2wpkh_input};
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::dust::{
    get_dust_threshold, omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
};
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::omni_class_c_script;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE, MAX_MONEY_SATS};
use mastercoin_wire::vsize::{fee_sats, output_size_for_script};

use crate::multisig::{
    assemble_p2sh_multisig_script_sig, estimate_p2sh_multisig_input_bytes, sign_p2sh_multisig_input,
    EscrowScript, EscrowTopology, PartialSig,
};

/// Non-final sequence number required by Bitcoin consensus so `nLockTime` is enforced.
pub const LOCKTIME_ENABLED_SEQUENCE: u32 = 0xFFFF_FFFE;

const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

fn networks_compatible(a: Network, b: Network) -> bool {
    (a == Network::Mainnet) == (b == Network::Mainnet)
}

/// A single recipient payout leg in a chained Type 0 `SimpleSend` settlement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementLeg {
    pub recipient: Address,
    pub amount: u64,
}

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
        if self.amount == 0 || self.amount > MAX_INT_8_BYTES {
            return Err("escrow amount must be in 1..=MAX_INT_8_BYTES".to_string());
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
        if !networks_compatible(self.buyer_address.network, self.network)
            || !networks_compatible(self.seller_address.network, self.network)
        {
            return Err("buyer_address and seller_address must match escrow network".to_string());
        }
        if let Some(ref fee_addr) = self.agent_fee_address {
            if !networks_compatible(fee_addr.network, self.network) {
                return Err("agent_fee_address must match escrow network".to_string());
            }
        }
        self.topology.to_escrow_script(self.network)
    }
}

/// Result of building the signed funding transaction: includes the funding `OutPoint` at the
/// highest `vout` (`vout = 2` when buyer BTC change is present, `vout = 1` when change is omitted)
/// so the buyer can immediately construct the pre-signed `nLockTime` refund before broadcast.
#[derive(Debug, Clone)]
pub struct EscrowFundingResult {
    pub escrow_script: EscrowScript,
    pub built: BuiltTransaction,
    pub escrow_outpoint: OutPoint,
    pub escrow_output_value_sats: u64,
}

/// An unsigned escrow spend transaction (release, refund, or split leg) ready for M-of-N co-signing.
#[derive(Debug, Clone)]
pub struct EscrowSpendDraft {
    pub escrow_script: EscrowScript,
    pub tx: Transaction,
    pub payload_hex: String,
    pub fee_utxo: Option<UtxoInput>,
    pub fee_sats: u64,
    pub change_sats: u64,
    pub modeled_vsize: usize,
    /// When `Some(vout)`, this is an intermediate chained settlement leg whose output at `vout`
    /// returns BTC to the escrow P2SH address so the next Type 0 leg can spend it.
    pub continuation_vout: Option<u32>,
    /// Satoshi value locked in the continuation output (`0` on a final leg).
    pub continuation_value_sats: u64,
}

/// Compute the legacy Bitcoin txid (`sha256d` of the non-witness serialization).
///
/// Per BIP-141, SegWit witness stacks are excluded from `txid`, whereas legacy `scriptSig`s
/// (such as P2PKH or P2SH multisig inputs) ARE included in `txid` and must be signed before
/// deriving any child outpoint that spends this transaction.
pub fn txid_of(tx: &Transaction) -> [u8; 32] {
    mastercoin_wire::hash::sha256d(&tx.serialize_legacy())
}

/// Extract the `(OutPoint, value_sats)` of the escrow continuation output from a finalized
/// intermediate leg so the caller can immediately construct the next chained Type 0 leg.
pub fn next_continuation_outpoint(
    finalized_tx: &Transaction,
    draft: &EscrowSpendDraft,
) -> Result<(OutPoint, u64), String> {
    if finalized_tx.inputs.is_empty() || finalized_tx.inputs[0].script_sig.is_empty() {
        return Err(
            "intermediate leg vin[0] P2SH multisig scriptSig must be finalized before deriving continuation outpoint (unsigned P2SH inputs mutate txid)"
                .to_string(),
        );
    }
    let vout = draft
        .continuation_vout
        .ok_or_else(|| "draft is a final leg with no escrow continuation output".to_string())?;
    let out = finalized_tx
        .outputs
        .get(vout as usize)
        .ok_or_else(|| format!("continuation vout {} out of range", vout))?;
    if out.script_pubkey != draft.escrow_script.script_pubkey {
        return Err("continuation output scriptPubKey does not match escrow address".to_string());
    }
    Ok((
        OutPoint {
            txid: txid_of(finalized_tx),
            vout,
        },
        out.value,
    ))
}

/// Build and sign the buyer's funding transaction: an ordinary Class C Type 0 `SimpleSend`
/// to the derived P2SH escrow address (§1.2 step 3).
///
/// Requires all funding inputs to be signed (`built.signed == true`) so the returned
/// `escrow_outpoint.txid` is immutable and safe for pre-signing the `nLockTime` buyer refund.
pub fn build_funding_tx(
    terms: &EscrowTerms,
    buyer_inputs: Vec<UtxoInput>,
    fee_inputs: Vec<UtxoInput>,
    change_address: Address,
    fee_rate_sat_vb: u64,
    escrow_btc_sats: Option<u64>,
) -> Result<EscrowFundingResult, String> {
    let escrow_script = terms.validate_and_script()?;
    if !networks_compatible(change_address.network, terms.network) {
        return Err("change_address network must match escrow network".to_string());
    }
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

    if !built.signed {
        return Err(
            "escrow funding transaction must be fully signed before deriving escrow_outpoint (unsigned inputs mutate txid and break pre-signed nLockTime refunds)"
                .to_string(),
        );
    }

    // Output layout from mastercoin-tx:
    // - without change: vout[0] = OP_RETURN, vout[1] = escrow P2SH reference output
    // - with change:    vout[0] = OP_RETURN, vout[1] = BTC change, vout[2] = escrow P2SH reference output
    let vout_idx = built
        .tx
        .outputs
        .len()
        .checked_sub(1)
        .ok_or_else(|| "funding tx has no outputs".to_string())?;
    if built.tx.outputs[vout_idx].script_pubkey != escrow_script.script_pubkey {
        return Err("funding tx final output does not match escrow P2SH scriptPubKey".to_string());
    }
    // Issue #271 Tier-1 enforcement: a long-lived escrow lock must be funded into a
    // hash-locked output (P2SH / P2SH-P2WSH), never a raw-key-at-rest P2TR output.
    crate::funding_policy::ensure_long_lived_funding_script_allowed(
        &built.tx.outputs[vout_idx].script_pubkey,
        false,
    )?;

    let txid = txid_of(&built.tx);
    let escrow_outpoint = OutPoint {
        txid,
        vout: vout_idx as u32,
    };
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
            SpendingKind::P2wpkh => {
                // Non-witness: 36 + 1 + 0 + 4 = 41 bytes; witness: 109 bytes
                let non_witness = base_overhead + multisig_in_bytes + 41 + outs_bytes;
                let witness = 2 + 1 + 109;
                let weight = non_witness * 4 + witness;
                weight.div_ceil(4)
            }
            SpendingKind::P2tr => {
                // Non-witness: 36 + 1 + 0 + 4 = 41 bytes; witness: 1 (count) + 1 (len) + 64 (sig) = 66 bytes
                let non_witness = base_overhead + multisig_in_bytes + 41 + outs_bytes;
                let witness = 2 + 1 + 66;
                let weight = non_witness * 4 + witness;
                weight.div_ceil(4)
            }
        },
    }
}

/// Internal helper to construct an unsigned Class C Type 0 `SimpleSend` escrow spend.
///
/// Output ordering enforces `omnicored`'s highest-vout `strReference` rule:
/// - **Intermediate leg (`continuation_to_escrow == true`):**
///   `vout[0] = OP_RETURN`, `vout[1] = escrow_script.address` (continuation UTXO),
///   `vout[2] = recipient` (highest vout -> Omni reference address).
/// - **Final leg (`continuation_to_escrow == false`):**
///   `vout[0] = OP_RETURN`, optional `vout[1] = change_address`, `vout[last] = recipient`
///   (highest vout -> Omni reference address even when `change_address != escrow_address`).
#[allow(clippy::too_many_arguments)]
fn build_escrow_simple_send(
    escrow_script: EscrowScript,
    escrow_outpoint: OutPoint,
    escrow_value_sats: u64,
    property_id: u32,
    amount: u64,
    recipient: &Address,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
    lock_time: u32,
    sequence: u32,
    continuation_to_escrow: bool,
) -> Result<EscrowSpendDraft, String> {
    if fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".to_string());
    }
    if amount == 0 || amount > MAX_INT_8_BYTES {
        return Err("settlement leg amount must be in 1..=MAX_INT_8_BYTES".to_string());
    }
    if !networks_compatible(recipient.network, escrow_script.address.network) {
        return Err("recipient address network must match escrow network".to_string());
    }
    if !networks_compatible(change_address.network, escrow_script.address.network) {
        return Err("change_address network must match escrow network".to_string());
    }

    let payload = OmniPayload::SimpleSend {
        property_id,
        amount,
    };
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
    if total_in > MAX_MONEY_SATS {
        return Err("total input value exceeds MAX_MONEY".to_string());
    }

    let recipient_spk = recipient.script_pubkey();
    let ref_sats = omni_dust_threshold(&recipient_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);

    let op_ret_out = TxOut {
        value: 0,
        script_pubkey: op_return_script,
    };
    let ref_out = TxOut {
        value: ref_sats,
        script_pubkey: recipient_spk,
    };

    let op_ret_size = output_size_for_script(op_ret_out.script_pubkey.len());
    let ref_size = output_size_for_script(ref_out.script_pubkey.len());

    let (outputs, change_sats, actual_fee, modeled_vsize, continuation_vout, continuation_value_sats) =
        if continuation_to_escrow {
            let cont_spk = escrow_script.script_pubkey.clone();
            let min_cont_dust =
                omni_dust_threshold(&cont_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
            let sizes = [op_ret_size, output_size_for_script(cont_spk.len()), ref_size];
            let vsize = estimate_escrow_spend_vsize(
                escrow_script.m,
                escrow_script.n,
                fee_utxo.as_ref(),
                &sizes,
            );
            let fee = fee_sats(vsize, fee_rate_sat_vb);
            let required = ref_sats
                .saturating_add(fee)
                .saturating_add(min_cont_dust);
            if total_in < required {
                return Err(format!(
                    "insufficient funds for intermediate escrow leg: total_in={} sat, required={} sat (ref={} + fee={} + min_continuation={})",
                    total_in, required, ref_sats, fee, min_cont_dust
                ));
            }
            let cont_sats = total_in - ref_sats - fee;
            let outs = vec![
                op_ret_out,
                TxOut {
                    value: cont_sats,
                    script_pubkey: cont_spk,
                },
                ref_out,
            ];
            (outs, 0, fee, vsize, Some(1), cont_sats)
        } else {
            let change_spk = change_address.script_pubkey();
            let min_change_dust =
                get_dust_threshold(&change_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
            let with_change_sizes = [
                op_ret_size,
                output_size_for_script(change_spk.len()),
                ref_size,
            ];
            let vsize_with_change = estimate_escrow_spend_vsize(
                escrow_script.m,
                escrow_script.n,
                fee_utxo.as_ref(),
                &with_change_sizes,
            );
            let fee_with_change = fee_sats(vsize_with_change, fee_rate_sat_vb);

            if total_in
                >= ref_sats
                    .saturating_add(fee_with_change)
                    .saturating_add(min_change_dust)
            {
                let change = total_in - ref_sats - fee_with_change;
                // Place BTC change BEFORE recipient so recipient is the highest vout (Omni strReference).
                let outs = vec![
                    op_ret_out,
                    TxOut {
                        value: change,
                        script_pubkey: change_spk,
                    },
                    ref_out,
                ];
                (outs, change, fee_with_change, vsize_with_change, None, 0)
            } else {
                let no_change_sizes = [op_ret_size, ref_size];
                let vsize_no_change = estimate_escrow_spend_vsize(
                    escrow_script.m,
                    escrow_script.n,
                    fee_utxo.as_ref(),
                    &no_change_sizes,
                );
                let min_fee = fee_sats(vsize_no_change, fee_rate_sat_vb);
                let required = ref_sats.saturating_add(min_fee);
                if total_in < required {
                    return Err(format!(
                        "insufficient funds for escrow spend: total_in={} sat, required={} sat (ref={} + fee={} at {} sat/vB for {} vB)",
                        total_in, required, ref_sats, min_fee, fee_rate_sat_vb, vsize_no_change
                    ));
                }
                let fee = total_in - ref_sats;
                (vec![op_ret_out, ref_out], 0, fee, vsize_no_change, None, 0)
            }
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
        continuation_vout,
        continuation_value_sats,
    })
}

/// Build an unsigned **release** transaction paying the seller (Class C Type 0 `SimpleSend`).
///
/// - When `terms.agent_fee_amount == 0`: builds the single final `SimpleSend` of `terms.amount`
///   to `seller_address` (`continuation_vout = None`).
/// - When `terms.agent_fee_amount > 0`: builds **leg 1 of 2** — a Type 0 `SimpleSend` of
///   `amount - agent_fee_amount` to `seller_address`, returning the remaining BTC to the escrow
///   P2SH address at `vout[1]` (`continuation_vout = Some(1)`). After finalizing leg 1, pass its
///   continuation outpoint (via `next_continuation_outpoint`) into `build_release_agent_fee_tx`.
///
/// **Co-signing & Non-Atomicity Note (`COMMERCE-PRIMITIVES.md` §1.3):** Because two chained
/// Type 0 `SimpleSend` transactions are not atomic at the Bitcoin mempool layer, the co-signers
/// (especially the agent in a dispute release, or buyer+seller when paying a voluntary agent fee)
/// MUST exchange signatures on **both** finalized leg 1 and leg 2 *before* broadcasting leg 1.
pub fn build_release_tx(
    terms: &EscrowTerms,
    escrow_outpoint: OutPoint,
    escrow_value_sats: u64,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
) -> Result<EscrowSpendDraft, String> {
    let escrow_script = terms.validate_and_script()?;
    let has_agent_fee = terms.agent_fee_amount > 0;
    let seller_net = terms.amount - terms.agent_fee_amount;
    build_escrow_simple_send(
        escrow_script,
        escrow_outpoint,
        escrow_value_sats,
        terms.property_id,
        seller_net,
        &terms.seller_address,
        fee_utxo,
        change_address,
        fee_rate_sat_vb,
        0,
        DEFAULT_SEQUENCE,
        has_agent_fee,
    )
}

/// Build **leg 2 of 2** of a release with agent fee: a Class C Type 0 `SimpleSend` of
/// `terms.agent_fee_amount` from the leg-1 escrow continuation outpoint to `agent_fee_address`.
pub fn build_release_agent_fee_tx(
    terms: &EscrowTerms,
    continuation_outpoint: OutPoint,
    continuation_value_sats: u64,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
) -> Result<EscrowSpendDraft, String> {
    let escrow_script = terms.validate_and_script()?;
    if terms.agent_fee_amount == 0 {
        return Err("terms.agent_fee_amount is 0; no second release leg needed".to_string());
    }
    let agent_addr = terms
        .agent_fee_address
        .as_ref()
        .ok_or_else(|| "agent_fee_address required".to_string())?;
    build_escrow_simple_send(
        escrow_script,
        continuation_outpoint,
        continuation_value_sats,
        terms.property_id,
        terms.agent_fee_amount,
        agent_addr,
        fee_utxo,
        change_address,
        fee_rate_sat_vb,
        0,
        DEFAULT_SEQUENCE,
        false,
    )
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
    build_escrow_simple_send(
        escrow_script,
        escrow_outpoint,
        escrow_value_sats,
        terms.property_id,
        terms.amount,
        &terms.buyer_address,
        fee_utxo,
        change_address,
        fee_rate_sat_vb,
        lock_time,
        sequence,
        false,
    )
}

/// Validate a dispute split ruling (`COMMERCE-PRIMITIVES.md` §1.3) and return the ordered
/// non-zero Type 0 `SimpleSend` payout legs (`buyer`, `seller`, `agent`).
pub fn plan_split_legs(
    terms: &EscrowTerms,
    buyer_share: u64,
    seller_share: u64,
    agent_fee: u64,
) -> Result<Vec<SettlementLeg>, String> {
    terms.validate_and_script()?;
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

    let mut legs = Vec::new();
    if buyer_share > 0 {
        legs.push(SettlementLeg {
            recipient: terms.buyer_address.clone(),
            amount: buyer_share,
        });
    }
    if seller_share > 0 {
        legs.push(SettlementLeg {
            recipient: terms.seller_address.clone(),
            amount: seller_share,
        });
    }
    if agent_fee > 0 {
        let agent_addr = terms
            .agent_fee_address
            .as_ref()
            .ok_or_else(|| "agent_fee_address is required for non-zero agent_fee".to_string())?;
        legs.push(SettlementLeg {
            recipient: agent_addr.clone(),
            amount: agent_fee,
        });
    }
    if legs.is_empty() {
        return Err("split must have at least one non-zero leg".to_string());
    }
    Ok(legs)
}

/// Build one leg of a multi-recipient Type 0 `SimpleSend` settlement chain (dispute split or
/// custom payout schedule). Set `is_final_leg = false` for all legs except the last so BTC is
/// carried forward into the escrow continuation output at `vout[1]`.
#[allow(clippy::too_many_arguments)]
pub fn build_settlement_leg(
    terms: &EscrowTerms,
    leg: &SettlementLeg,
    is_final_leg: bool,
    escrow_outpoint: OutPoint,
    escrow_value_sats: u64,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
) -> Result<EscrowSpendDraft, String> {
    let escrow_script = terms.validate_and_script()?;
    build_escrow_simple_send(
        escrow_script,
        escrow_outpoint,
        escrow_value_sats,
        terms.property_id,
        leg.amount,
        &leg.recipient,
        fee_utxo,
        change_address,
        fee_rate_sat_vb,
        0,
        DEFAULT_SEQUENCE,
        !is_final_leg,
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
            SpendingKind::P2wpkh => mastercoin_tx::sign_p2wpkh_input(&mut tx, 1, fu.value_sats, sk)?,
            SpendingKind::P2tr => {
                let total_out: u64 = tx.outputs.iter().map(|o| o.value).sum();
                let escrow_sats = total_out
                    .checked_add(draft.fee_sats)
                    .and_then(|t| t.checked_sub(fu.value_sats))
                    .ok_or_else(|| "unable to derive escrow input prevout value for P2TR fee signing".to_string())?;
                let prevouts = [
                    mastercoin_tx::PrevOut {
                        value_sats: escrow_sats,
                        script_pubkey: draft.escrow_script.script_pubkey.clone(),
                    },
                    mastercoin_tx::PrevOut {
                        value_sats: fu.value_sats,
                        script_pubkey: mastercoin_wire::script::p2tr_script_pubkey(&sk.taproot_output_xonly()),
                    },
                ];
                mastercoin_tx::sign_p2tr_keypath_input(&mut tx, 1, &prevouts, sk)?;
            }
        }
    }

    Ok(tx)
}
